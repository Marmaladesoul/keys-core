//! `account-vault-secrets`: a vault's secrets, sealed per member device in
//! the account's fleet document, read and opened through the seam over real
//! document sync.
//!
//! Alice creates the account, its fleet document and a vault document, and
//! writes the vault's first epoch with its first members, herself and Bob:
//! for each, the vault document's write ticket sealed to the member's relay
//! key, and the vault's keyfile key and the key its master password is
//! sealed under sealed to its vault key; and the password, once. She says
//! she holds the vault, keyfile and all. Carol is enrolled
//! too, but isn't a member. Bob opens his ticket with his relay key (what a
//! locked device can do), joins the vault document with it and says so in a
//! holding statement; then, as if unlocked, opens the keyfile key and the
//! password with his vault key, stores them (the key as a raw keyfile,
//! `--member-keyfile`, and `--member-password`) and says he holds the
//! epoch's keyfile.
//!
//! Each case adds one thing:
//! - `switched-on`: Alice switches the vault onto Carol;
//! - `wrong-device`: Carol rewrites Bob's record to name herself;
//! - `wrong-epoch`, `wrong-vault`: a thief with Alice's signing key (it is
//!   readable after a device's first unlock) but not her vault key moves
//!   Alice's record for Bob to the vault's next epoch, or to another vault;
//! - `swapped`: the same thief writes Bob a record whose ticket envelope is
//!   Alice's factors envelope;
//! - `own-secrets`: Carol, a current device, tries to seal Bob a write
//!   ticket for a document of her own, then the vault's own while she is no
//!   member; then, the vault switched onto her, seals him the vault's
//!   secrets beside Alice's;
//! - `rekeyed`: the vault moves to epoch 2 with a new document, sealed for
//!   Alice alone.
//!
//! Output is one `who: what` line per event, for scenarios to grep.

use std::path::Path;
use std::sync::Arc;

use anyhow::{Context, Result, bail};
use keys_ffi::keys_iroh_sync::DownloadPolicy;
use keys_ffi::vault_secrets_layout::{
    DOC_ID_AT, EPOCH_AT, MEMBER_AT, SEALED_FACTORS_AT as FACTORS_AT,
    SEALED_TICKET_LENGTH_AT as TICKET_LENGTH_AT,
};
use keys_ffi::{
    AccountFfiError, DeviceSyncKeys, DeviceVaultKey, FleetKey, FleetMemberState, FleetReadResult,
    FleetRecordInput, PairingAccountKeys, SignedVaultEpoch, generate_pairing_account,
};

use crate::account_net::{
    Device, Fleet, FleetState, Names, Written, signed_epoch_records, unhex, wait_for_all,
};
use crate::pairing::kebab;
use crate::sync_serve::write_whole;

/// The vault, and another for a record moved to it.
const VAULT_ID: [u8; 16] = [0x7a; 16];
const OTHER_VAULT_ID: [u8; 16] = [0x7b; 16];

/// What else happens.
#[derive(Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
pub enum SecretsCase {
    /// The vault created with Alice and Bob as its members.
    Created,
    /// Alice switches the vault onto Carol.
    SwitchedOn,
    /// Carol rewrites Bob's record to name herself.
    WrongDevice,
    /// A thief with Alice's signing key moves her record for Bob to the next
    /// epoch.
    WrongEpoch,
    /// The same thief moves it to another vault.
    WrongVault,
    /// The same thief gives Bob Alice's factors envelope as his ticket.
    Swapped,
    /// Carol tries to seal Bob a ticket for her own document, and the
    /// vault's before she is a member; then, a member, seals him the vault's
    /// secrets.
    OwnSecrets,
    /// The vault re-keyed for Alice alone.
    Rekeyed,
}

/// A device in the fleet, with its vault key as a client reads it back.
struct Member {
    device: Device,
    vault_key: Arc<DeviceVaultKey>,
    fleet: FleetState,
}

impl Member {
    async fn start(name: &'static str) -> Result<Self> {
        let device = Device::start(name).await?;
        let vault_key = DeviceVaultKey::from_stored(device.keys.vault_stored_form())?;
        Ok(Self {
            device,
            vault_key,
            fleet: FleetState::default(),
        })
    }

    fn name(&self) -> &'static str {
        self.device.name
    }

    fn id(&self) -> Vec<u8> {
        self.device.keys.device_id()
    }

    async fn write_signed_by(
        &self,
        fleet: &Fleet,
        keys: &DeviceSyncKeys,
        record: FleetRecordInput,
    ) -> Result<Written> {
        self.fleet
            .write(&self.device.node, &self.device.author, fleet, keys, record)
            .await
    }

    async fn write(&self, fleet: &Fleet, record: FleetRecordInput) -> Result<Written> {
        self.write_signed_by(fleet, &self.device.sync_keys, record)
            .await
    }

    async fn read(&self, world: &World) -> Result<FleetReadResult> {
        let read = self.read_quietly(world).await?;
        print_view(self.name(), &read, &world.names);
        Ok(read)
    }

    async fn read_quietly(&self, world: &World) -> Result<FleetReadResult> {
        self.fleet
            .read(&self.device.node, self.name(), &world.fleet, &world.names)
            .await
    }

    /// Opens what it can of its secrets for `vault`: the ticket with its
    /// relay key, the keyfile key and the password with its vault key.
    fn open(&self, read: &FleetReadResult, vault: &[u8]) -> Opened {
        let ticket = read
            .secrets
            .open_ticket(vault.to_vec(), self.device.sync_keys.clone())
            .ok();
        let keyfile_key = read.secrets.open_keyfile_key(
            vault.to_vec(),
            self.device.sync_keys.clone(),
            self.vault_key.clone(),
        );
        let keyfile_key = keyfile_key.ok();
        let password = read
            .secrets
            .open_password(
                vault.to_vec(),
                self.device.sync_keys.clone(),
                self.vault_key.clone(),
            )
            .ok()
            .flatten();
        println!(
            "{}: opened ticket={} keyfile-key={} password={}",
            self.name(),
            yes(ticket.is_some()),
            yes(keyfile_key.is_some()),
            yes(password.is_some()),
        );
        Opened {
            ticket,
            keyfile_key,
            password,
        }
    }

    /// What it says it holds of the vault at epoch 1.
    async fn holds(&self, world: &World, has_secrets: bool) -> Result<Written> {
        self.write(
            &world.fleet,
            FleetRecordInput::Holding {
                vault_id: VAULT_ID.to_vec(),
                epoch: 1,
                doc_id: unhex(&world.vault_doc)?,
                has_secrets,
                own_head: None,
                peer_heads: Vec::new(),
                released: false,
            },
        )
        .await
    }

    async fn wait_for(&self, world: &World, written: &[Written]) -> Result<()> {
        wait_for_all(&self.device.node, self.name(), &world.fleet.doc, written).await
    }
}

struct Opened {
    ticket: Option<Vec<u8>>,
    keyfile_key: Option<Vec<u8>>,
    password: Option<Vec<u8>>,
}

fn yes(opened: bool) -> &'static str {
    if opened { "yes" } else { "no" }
}

fn print_view(who: &str, read: &FleetReadResult, names: &Names) {
    for vault in &read.vaults {
        let which = if vault.vault_id == VAULT_ID {
            "family"
        } else {
            "other"
        };
        println!("{who}: vault {which} epoch={}", vault.epoch);
        for member in &vault.members {
            let mut sealers: Vec<&str> = member.sealers.iter().map(|s| names.device(s)).collect();
            sealers.sort_unstable();
            println!(
                "{who}: member {which} device={} sealers={} state={}",
                names.device(&member.device_id),
                sealers.join(","),
                state(member.state),
            );
        }
    }
    for refusal in &read.refused {
        println!(
            "{who}: refused author={} reason={}",
            names.author(&refusal.author),
            kebab(&format!("{:?}", refusal.reason))
        );
    }
}

fn state(state: FleetMemberState) -> &'static str {
    match state {
        FleetMemberState::WaitingToSync => "waiting-to-sync",
        FleetMemberState::NeedsUnlock => "needs-unlock",
        FleetMemberState::Ready => "ready",
        FleetMemberState::Released => "released",
    }
}

/// The account, its fleet, the vault and its three devices.
struct World {
    account: Arc<PairingAccountKeys>,
    fleet: Fleet,
    names: Names,
    alice: Member,
    bob: Member,
    carol: Member,
    /// The vault document's id at epoch 1, and its write ticket.
    vault_doc: String,
    vault_ticket: String,
    /// The vault's keyfile and password, as the vault itself is keyed with
    /// them.
    keyfile: Vec<u8>,
    password: Vec<u8>,
    /// Alice's record for Bob at epoch 1, as she sealed it.
    for_bob: Vec<u8>,
}

impl World {
    /// Epoch `epoch` of `vault` on the document `ticket` writes to, made by
    /// Alice.
    fn epoch(&self, vault: &[u8], ticket: &str, epoch: u64) -> Result<SignedVaultEpoch> {
        Ok(self.account.sign_vault_epoch(
            vault.to_vec(),
            ticket.as_bytes().to_vec(),
            epoch,
            self.keyfile.clone(),
            self.password.clone(),
            self.alice.device.enrol(&self.account)?,
        )?)
    }

    /// Writes what Alice made of an epoch.
    async fn write_epoch(&self, signed: SignedVaultEpoch) -> Result<Vec<Written>> {
        let mut written = Vec::new();
        for record in signed_epoch_records(signed) {
            written.push(self.alice.write(&self.fleet, record).await?);
        }
        Ok(written)
    }

    /// `sealer`'s record of the vault's secrets for `member`, at the epoch
    /// `sealer` reads.
    async fn seal(&self, sealer: &Member, member: &Member, ticket: &str) -> Result<Vec<u8>> {
        let read = sealer.read_quietly(self).await?;
        Ok(read.secrets.seal_for(
            VAULT_ID.to_vec(),
            member.id(),
            sealer.device.sync_keys.clone(),
            sealer.vault_key.clone(),
            ticket.as_bytes().to_vec(),
        )?)
    }
}

/// Carol's own secrets for Bob: what the seam refuses her (a ticket for her
/// own document; the vault's, while she isn't a member), then, once the vault
/// is switched onto her, the vault's secrets beside Alice's.
async fn own_secrets(world: &World) -> Result<()> {
    let carol = &world.carol;
    let own_doc = carol.device.node.create_doc().await?;
    let own_ticket = carol.device.node.share_doc(own_doc, true).await?;
    refused_as(
        world.seal(carol, &world.bob, &own_ticket).await,
        &AccountFfiError::VaultTicketInvalid,
        "carol: seal refused ticket=her-own-document",
    )?;
    refused_as(
        world.seal(carol, &world.bob, &world.vault_ticket).await,
        &AccountFfiError::VaultSecretsNotOpened,
        "carol: seal refused not-a-member",
    )?;
    switch_onto_carol(world).await?;
    let own = world.seal(carol, &world.bob, &world.vault_ticket).await?;
    let written = carol.write(&world.fleet, secrets(own)).await?;
    world.bob.wait_for(world, &[written]).await?;
    let read = world.bob.read(world).await?;
    let opened = world.bob.open(&read, &VAULT_ID);
    if opened.ticket.as_deref() == Some(world.vault_ticket.as_bytes()) {
        println!("bob: ticket is the vault document's");
    }
    Ok(())
}

/// Prints `refused` if `sealed` failed with exactly `expected`; any other
/// outcome is the case failing.
fn refused_as(sealed: Result<Vec<u8>>, expected: &AccountFfiError, refused: &str) -> Result<()> {
    match sealed {
        Ok(_) => bail!("sealed, but expected {expected:?}"),
        Err(error) => match error.downcast_ref::<AccountFfiError>() {
            Some(actual) if std::mem::discriminant(actual) == std::mem::discriminant(expected) => {
                println!("{refused}");
                Ok(())
            }
            _ => Err(error.context(format!("expected {expected:?}"))),
        },
    }
}

fn secrets(bytes: Vec<u8>) -> FleetRecordInput {
    FleetRecordInput::VaultSecrets { secrets: bytes }
}

fn epoch_input(vault_epoch: Vec<u8>) -> FleetRecordInput {
    FleetRecordInput::VaultEpoch { vault_epoch }
}

/// Account creation on Alice, then the vault with Alice and Bob as its
/// first members; Bob and Carol enrolled; everything synced to both.
async fn create(keyfile: Vec<u8>, password: Vec<u8>) -> Result<World> {
    let account = generate_pairing_account()?.keys;
    let alice = Member::start("alice").await?;
    let bob = Member::start("bob").await?;
    let carol = Member::start("carol").await?;
    let names = Names::of(&[&alice.device, &bob.device, &carol.device]);
    let fleet = Fleet {
        identity: account.public_keys().identity,
        recovery: account.public_keys().recovery,
        key: FleetKey::generate()?,
        doc: alice.device.node.create_doc().await?,
    };
    let vault_doc = alice.device.node.create_doc().await?;
    let vault_ticket = alice.device.node.share_doc(vault_doc.clone(), true).await?;
    let fleet_ticket = alice.device.node.share_doc(fleet.doc.clone(), true).await?;
    for joiner in [&bob, &carol] {
        joiner
            .device
            .node
            .join_doc(fleet_ticket.clone(), DownloadPolicy::Everything)
            .await?;
    }
    let mut world = World {
        account,
        fleet,
        names,
        alice,
        bob,
        carol,
        vault_doc,
        vault_ticket,
        keyfile,
        password,
        for_bob: Vec::new(),
    };
    println!("alice: vault ticket bytes={}", world.vault_ticket.len());

    let mut written = Vec::new();
    for member in [&world.alice, &world.bob, &world.carol] {
        let enrolment = member.device.enrol(&world.account)?;
        written.push(
            member
                .write(&world.fleet, FleetRecordInput::Enrolment { enrolment })
                .await?,
        );
    }
    let epoch = world.epoch(&VAULT_ID, &world.vault_ticket, 1)?;
    written.extend(world.write_epoch(epoch).await?);
    world.for_bob = world
        .seal(&world.alice, &world.bob, &world.vault_ticket)
        .await?;
    written.push(
        world
            .alice
            .write(&world.fleet, secrets(world.for_bob.clone()))
            .await?,
    );
    // The vault's creator holds it, keyfile and all, from the start.
    written.push(world.alice.holds(&world, true).await?);
    for member in [&world.alice, &world.bob, &world.carol] {
        member.wait_for(&world, &written).await?;
    }
    Ok(world)
}

/// Bob's first sync and unlock: opens the ticket, joins the vault document
/// with it, says so; opens the keyfile key and password, stores them, says
/// so.
async fn bob_joins(world: &World, stores: &MemberStores<'_>) -> Result<()> {
    let bob = &world.bob;
    let read = bob.read(world).await?;
    let Opened {
        ticket,
        keyfile_key,
        password,
    } = bob.open(&read, &VAULT_ID);
    let ticket = ticket.context("Bob's ticket didn't open")?;
    let joined = bob
        .device
        .node
        .join_doc(
            String::from_utf8(ticket).context("a ticket is text")?,
            DownloadPolicy::Everything,
        )
        .await?;
    if joined != world.vault_doc {
        bail!("Bob's ticket joined another document");
    }
    println!("bob: joined the vault document");
    let locked = bob.holds(world, false).await?;
    world.alice.wait_for(world, &[locked]).await?;
    world.alice.read(world).await?;

    let keyfile_key = keyfile_key.context("Bob's keyfile key didn't open")?;
    let password = password.context("the vault's password didn't open for Bob")?;
    // These files stand in for Bob's key store. A client must not copy this: it
    // never stores a password opened this way (see the seam's `open_password`).
    for (path, secret) in [(stores.keyfile, keyfile_key), (stores.password, password)] {
        write_whole(path, &secret)?;
    }
    let unlocked = bob.holds(world, true).await?;
    world.alice.wait_for(world, &[unlocked]).await?;
    world.alice.read(world).await?;
    Ok(())
}

/// Alice switches the vault onto Carol, and Carol has it.
async fn switch_onto_carol(world: &World) -> Result<()> {
    let for_carol = world
        .seal(&world.alice, &world.carol, &world.vault_ticket)
        .await?;
    let written = world.alice.write(&world.fleet, secrets(for_carol)).await?;
    world.carol.wait_for(world, &[written]).await
}

/// Carol, or a thief writing as Alice, writes `record` and Bob reads it.
async fn written_then_read(
    world: &World,
    writer: &Member,
    keys: &DeviceSyncKeys,
    record: Vec<u8>,
) -> Result<FleetReadResult> {
    let written = writer
        .write_signed_by(&world.fleet, keys, secrets(record))
        .await?;
    world.bob.wait_for(world, &[written]).await?;
    world.bob.read(world).await
}

/// Alice's record for Bob, with `range` replaced by `with`.
fn rewritten(world: &World, range: std::ops::Range<usize>, with: &[u8]) -> Vec<u8> {
    let mut bytes = world.for_bob.clone();
    bytes[range].copy_from_slice(with);
    bytes
}

async fn play(case: SecretsCase, world: &World, stores: &MemberStores<'_>) -> Result<()> {
    for member in [&world.alice, &world.bob, &world.carol] {
        let read = member.read(world).await?;
        if member.name() == "carol" {
            member.open(&read, &VAULT_ID);
        }
    }
    bob_joins(world, stores).await?;
    // A thief with Alice's signing key: her sync keys, read back as a
    // client reads them after the device's first unlock.
    let thief = DeviceSyncKeys::from_stored(world.alice.device.keys.sync_stored_form())?;
    match case {
        SecretsCase::Created => {}
        SecretsCase::SwitchedOn => {
            switch_onto_carol(world).await?;
            let read = world.carol.read(world).await?;
            world.carol.open(&read, &VAULT_ID);
        }
        SecretsCase::WrongDevice => {
            let carol = &world.carol;
            let renamed = rewritten(world, MEMBER_AT..EPOCH_AT, &carol.id());
            let written = carol.write(&world.fleet, secrets(renamed)).await?;
            carol.wait_for(world, &[written]).await?;
            let read = carol.read(world).await?;
            carol.open(&read, &VAULT_ID);
        }
        SecretsCase::WrongEpoch => {
            let alice = &world.alice.device.node;
            let next = alice.create_doc().await?;
            let next_ticket = alice.share_doc(next.clone(), true).await?;
            let epoch = world.epoch(&VAULT_ID, &next_ticket, 2)?.vault_epoch;
            let moved = world.alice.write(&world.fleet, epoch_input(epoch)).await?;
            world.bob.wait_for(world, &[moved]).await?;
            let mut later = rewritten(world, EPOCH_AT..FACTORS_AT, &2u64.to_be_bytes());
            later[DOC_ID_AT..MEMBER_AT].copy_from_slice(&unhex(&next)?);
            let read = written_then_read(world, &world.alice, &thief, later).await?;
            world.bob.open(&read, &VAULT_ID);
        }
        SecretsCase::WrongVault => {
            let other = world
                .epoch(&OTHER_VAULT_ID, &world.vault_ticket, 1)?
                .vault_epoch;
            let written = world.alice.write(&world.fleet, epoch_input(other)).await?;
            world.bob.wait_for(world, &[written]).await?;
            let elsewhere = rewritten(world, 0..DOC_ID_AT, &OTHER_VAULT_ID);
            let read = written_then_read(world, &world.alice, &thief, elsewhere).await?;
            world.bob.open(&read, &OTHER_VAULT_ID);
        }
        SecretsCase::Swapped => {
            let factors_envelope = &world.for_bob[FACTORS_AT..TICKET_LENGTH_AT];
            let mut swapped = world.for_bob[..TICKET_LENGTH_AT].to_vec();
            let length = u16::try_from(factors_envelope.len()).expect("an envelope's length fits");
            swapped.extend_from_slice(&length.to_be_bytes());
            swapped.extend_from_slice(factors_envelope);
            let read = written_then_read(world, &world.alice, &thief, swapped).await?;
            world.bob.open(&read, &VAULT_ID);
        }
        SecretsCase::OwnSecrets => own_secrets(world).await?,
        SecretsCase::Rekeyed => {
            let next = world.alice.device.node.create_doc().await?;
            let next_ticket = world
                .alice
                .device
                .node
                .share_doc(next.clone(), true)
                .await?;
            let epoch = world.epoch(&VAULT_ID, &next_ticket, 2)?;
            let written = world.write_epoch(epoch).await?;
            world.bob.wait_for(world, &written).await?;
            let read = world.bob.read(world).await?;
            world.bob.open(&read, &VAULT_ID);
            let read = world.alice.read(world).await?;
            world.alice.open(&read, &VAULT_ID);
        }
    }
    Ok(())
}

/// Where Bob stores what he opens: the keyfile's key, as a raw keyfile, and
/// the vault's password.
pub struct MemberStores<'a> {
    pub keyfile: &'a Path,
    pub password: &'a Path,
}

/// `account-vault-secrets`: run one case end to end. `vault_keyfile` and
/// `password` are the vault's; Bob stores what he opens in `stores`.
pub async fn run(
    case: SecretsCase,
    vault_keyfile: &Path,
    password: String,
    stores: &MemberStores<'_>,
) -> Result<()> {
    let keyfile = std::fs::read(vault_keyfile)
        .with_context(|| format!("read keyfile {}", vault_keyfile.display()))?;
    let world = create(keyfile, password.into_bytes()).await?;
    play(case, &world, stores).await?;
    println!("result: done");
    Ok(())
}
