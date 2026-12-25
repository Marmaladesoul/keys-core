//! `account-last-copy`: the last-copy guard through the seam, over real
//! document sync. Before a device switches a vault's sync off, where each
//! other device that holds the vault stands with that device's latest
//! changes, from each device's own holding statement in the fleet document.
//!
//! Alice creates the account, its fleet document and a vault document, and
//! writes the vault's first epoch with every device as a member. She holds
//! the vault, keyfile and all, and her present copy is `PRESENT`. Bob says
//! he holds it with Alice's present copy; Carol, with an earlier copy of
//! Alice's; Dave holds the copy but not the keyfile (Keys not yet unlocked
//! there). Bob and Dave say when they were last seen. Alice then asks the
//! guard where the copies are, relaunches with only her stores (memory
//! gone, nothing kept from her last read) and asks again.
//!
//! Each case changes one thing:
//! - `none-up-to-date`: Bob too has only an earlier copy of Alice's;
//! - `waiting`: only Alice and Bob are members, and Bob holds nothing yet;
//! - `other-document`: Bob's holding names the epoch's number but another
//!   document;
//! - `removed`: Bob is removed from the account;
//! - `rekeyed`: the vault moves to epoch 2 with a new document, sealed for
//!   Alice and Bob, and nobody has said they hold it yet;
//! - `released`: Bob lets the vault go (its sync switched off there), so his
//!   latest holding is released and holds nothing;
//! - `back-on`: Bob lets it go, relaunches from his stores, and is switched
//!   on again: his fresh holding says he has Alice's present copy.
//!
//! Output is one `who: what` line per event, for scenarios to grep.

use std::sync::Arc;

use anyhow::{Result, bail};
use keys_ffi::keys_iroh_sync::DownloadPolicy;
use keys_ffi::{
    DeviceVaultKey, FleetCopyState, FleetKey, FleetLastCopy, FleetMemberState, FleetReadResult,
    FleetRecordInput, PairingAccountKeys, PeerHead, generate_pairing_account,
};

use crate::account_net::{
    Device, Fleet, FleetState, Names, Written, signed_epoch_records, unhex, wait_for_all,
};
use crate::pairing::kebab;

/// The vault.
const VAULT_ID: [u8; 16] = [0x7c; 16];
/// Alice's present copy of the vault, and one she had before it.
const PRESENT: [u8; 32] = [0x51; 32];
const EARLIER: [u8; 32] = [0x50; 32];
/// When Bob and Dave last said they were seen, in microseconds since the
/// Unix epoch.
const BOB_SEEN: u64 = 1_764_000_000_000_000;
const DAVE_SEEN: u64 = 1_764_100_000_000_000;
/// The vault's keyfile: any bytes will do, since nothing here opens it.
const KEYFILE: &[u8] = b"keyhole last-copy keyfile";
/// Likewise its password.
const PASSWORD: &[u8] = b"keyhole last-copy password";

/// What changes.
#[derive(Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
pub enum LastCopyCase {
    /// Bob up to date, Carol behind, Dave still setting up.
    Honest,
    /// Bob too has only an earlier copy of Alice's.
    NoneUpToDate,
    /// Bob a member that holds nothing yet; nobody else a member.
    Waiting,
    /// Bob's holding names another document at the epoch's number.
    OtherDocument,
    /// Bob removed from the account.
    Removed,
    /// The vault re-keyed for Alice and Bob, held by nobody else yet.
    Rekeyed,
    /// Bob lets the vault go.
    Released,
    /// Bob lets the vault go, relaunches, and holds it again.
    BackOn,
}

/// A device in the fleet.
struct Member {
    device: Device,
    fleet: FleetState,
}

impl Member {
    async fn start(name: &'static str) -> Result<Self> {
        let device = Device::start(name).await?;
        Ok(Self {
            device,
            fleet: FleetState::default(),
        })
    }

    fn id(&self) -> Vec<u8> {
        self.device.keys.device_id()
    }

    async fn write(&self, fleet: &Fleet, record: FleetRecordInput) -> Result<Written> {
        self.fleet
            .write(
                &self.device.node,
                &self.device.author,
                fleet,
                &self.device.sync_keys,
                record,
            )
            .await
    }

    async fn read(&self, world: &World) -> Result<FleetReadResult> {
        self.fleet
            .read(
                &self.device.node,
                self.device.name,
                &world.fleet,
                &world.names,
            )
            .await
    }

    /// What it says it holds of the vault at `epoch` in document `doc`.
    async fn holds(
        &self,
        world: &World,
        (epoch, doc): (u64, &str),
        has_secrets: bool,
        own_head: Option<[u8; 32]>,
        peer_heads: Vec<(Vec<u8>, [u8; 32])>,
    ) -> Result<Written> {
        self.write(
            &world.fleet,
            FleetRecordInput::Holding {
                vault_id: VAULT_ID.to_vec(),
                epoch,
                doc_id: unhex(doc)?,
                has_secrets,
                own_head: own_head.map(|head| head.to_vec()),
                peer_heads: peer_heads
                    .into_iter()
                    .map(|(device_id, head)| PeerHead {
                        device_id,
                        head_hash: head.to_vec(),
                    })
                    .collect(),
                released: false,
            },
        )
        .await
    }

    /// It lets the vault at `epoch` in document `doc` go: a released
    /// holding, naming nothing, written before it would take its copy out of sync.
    async fn releases(&self, world: &World, (epoch, doc): (u64, &str)) -> Result<Written> {
        self.write(
            &world.fleet,
            FleetRecordInput::Holding {
                vault_id: VAULT_ID.to_vec(),
                epoch,
                doc_id: unhex(doc)?,
                has_secrets: false,
                own_head: None,
                peer_heads: Vec::new(),
                released: true,
            },
        )
        .await
    }

    async fn seen(&self, world: &World, last_seen: u64) -> Result<Written> {
        self.write(
            &world.fleet,
            FleetRecordInput::DeviceInfo {
                platform: "macos".to_owned(),
                paired_at: 1,
                last_seen,
            },
        )
        .await
    }
}

/// The account, its fleet, the vault and its four devices.
struct World {
    account: Arc<PairingAccountKeys>,
    fleet: Fleet,
    names: Names,
    alice: Member,
    bob: Member,
    carol: Member,
    dave: Member,
    vault_doc: String,
}

impl World {
    fn others(&self) -> [&Member; 3] {
        [&self.bob, &self.carol, &self.dave]
    }

    /// Alice's secrets record for `member` at the epoch she reads, carrying
    /// `ticket`.
    async fn seal(&self, member: &Member, ticket: &str) -> Result<FleetRecordInput> {
        let read = self.alice.read(self).await?;
        let secrets = read.secrets.seal_for(
            VAULT_ID.to_vec(),
            member.id(),
            self.alice.device.sync_keys.clone(),
            DeviceVaultKey::from_stored(self.alice.device.keys.vault_stored_form())?,
            ticket.as_bytes().to_vec(),
        )?;
        Ok(FleetRecordInput::VaultSecrets { secrets })
    }

    /// The vault's epoch `epoch` through document `doc`, signed by the
    /// account and written by Alice, with her own secrets there.
    async fn epoch(&self, doc: &str, epoch: u64) -> Result<Vec<Written>> {
        let ticket = self
            .alice
            .device
            .node
            .share_doc(doc.to_owned(), true)
            .await?;
        let signed = self.account.sign_vault_epoch(
            VAULT_ID.to_vec(),
            ticket.into_bytes(),
            epoch,
            KEYFILE.to_vec(),
            PASSWORD.to_vec(),
            self.alice.device.enrol(&self.account)?,
        )?;
        let mut written = Vec::new();
        for record in signed_epoch_records(signed) {
            written.push(self.alice.write(&self.fleet, record).await?);
        }
        Ok(written)
    }

    /// Alice switches the vault onto each of `members` at the epoch she
    /// reads, through document `doc`.
    async fn switch_on(&self, doc: &str, members: &[&Member]) -> Result<Vec<Written>> {
        let ticket = self
            .alice
            .device
            .node
            .share_doc(doc.to_owned(), true)
            .await?;
        let mut written = Vec::new();
        for member in members {
            let record = self.seal(member, &ticket).await?;
            written.push(self.alice.write(&self.fleet, record).await?);
        }
        Ok(written)
    }
}

pub async fn run(case: LastCopyCase) -> Result<()> {
    let mut world = create().await?;
    hold(&world, case).await?;
    change(&mut world, case).await?;

    let read = world.alice.read(&world).await?;
    let before = report(&world, &read)?;
    for line in &before {
        println!("alice: {line}");
    }

    // A relaunch: the node from its stores, memory gone, nothing kept.
    world.alice.device.relaunch(&world.fleet.doc).await?;
    world.alice.fleet = FleetState::default();
    println!("alice: relaunched");
    let read = world.alice.read(&world).await?;
    let after = report(&world, &read)?;
    if after != before {
        bail!("the report changed across the relaunch: {before:?} then {after:?}");
    }
    println!("alice: the same after relaunching");
    Ok(())
}

/// The vault switched onto its members and what each says it holds, synced
/// to Alice.
async fn hold(world: &World, case: LastCopyCase) -> Result<()> {
    let epoch_1 = (1, world.vault_doc.as_str());
    let alice = world.alice.id();
    let members: Vec<&Member> = match case {
        LastCopyCase::Waiting => vec![&world.bob],
        _ => vec![&world.bob, &world.carol, &world.dave],
    };
    let mut written = world.switch_on(&world.vault_doc, &members).await?;
    written.push(
        world
            .alice
            .holds(world, epoch_1, true, Some(PRESENT), Vec::new())
            .await?,
    );
    let bob_has = if case == LastCopyCase::NoneUpToDate {
        EARLIER
    } else {
        PRESENT
    };
    let other_doc;
    let bob_holds = match case {
        LastCopyCase::Waiting => None,
        LastCopyCase::OtherDocument => {
            other_doc = world.bob.device.node.create_doc().await?;
            Some((1, other_doc.as_str()))
        }
        _ => Some(epoch_1),
    };
    if let Some(at) = bob_holds {
        written.push(
            world
                .bob
                .holds(world, at, true, None, vec![(alice.clone(), bob_has)])
                .await?,
        );
    }
    written.push(world.bob.seen(world, BOB_SEEN).await?);
    written.push(
        world
            .carol
            .holds(world, epoch_1, true, None, vec![(alice.clone(), EARLIER)])
            .await?,
    );
    written.push(
        world
            .dave
            .holds(world, epoch_1, false, None, vec![(alice.clone(), PRESENT)])
            .await?,
    );
    written.push(world.dave.seen(world, DAVE_SEEN).await?);
    wait_for_all(
        &world.alice.device.node,
        "alice",
        &world.fleet.doc,
        &written,
    )
    .await
}

/// The case's one change, synced to Alice. Waited for apart from what came
/// before it, since a re-key writes Alice's secrets into the slots of her
/// epoch 1 ones, and a fresh holding into a release's.
async fn change(world: &mut World, case: LastCopyCase) -> Result<()> {
    let doc = world.vault_doc.clone();
    let epoch_1 = (1, doc.as_str());
    let alice = world.alice.id();
    let mut written = Vec::new();
    match case {
        LastCopyCase::Removed => {
            let tombstone = world.account.sign_device_tombstone(world.bob.id())?;
            written.push(
                world
                    .alice
                    .write(&world.fleet, FleetRecordInput::Tombstone { tombstone })
                    .await?,
            );
            println!("alice: removed bob");
        }
        LastCopyCase::Rekeyed => {
            let next_doc = world.alice.device.node.create_doc().await?;
            written.extend(world.epoch(&next_doc, 2).await?);
            written.extend(world.switch_on(&next_doc, &[&world.bob]).await?);
            println!("alice: re-keyed the vault to epoch 2");
        }
        LastCopyCase::Released => {
            written.push(world.bob.releases(world, epoch_1).await?);
            println!("bob: released the vault");
        }
        LastCopyCase::BackOn => {
            // The fresh holding takes the released one's slot, so Alice
            // waits for each in turn.
            let released = world.bob.releases(world, epoch_1).await?;
            println!("bob: released the vault");
            let alice_node = &world.alice.device.node;
            wait_for_all(alice_node, "alice", &world.fleet.doc, &[released]).await?;
            world.bob.device.relaunch(&world.fleet.doc).await?;
            world.bob.fleet = FleetState::default();
            println!("bob: relaunched");
            written.push(
                world
                    .bob
                    .holds(world, epoch_1, true, None, vec![(alice.clone(), PRESENT)])
                    .await?,
            );
            println!("bob: holds the vault again");
        }
        _ => {}
    }
    wait_for_all(
        &world.alice.device.node,
        "alice",
        &world.fleet.doc,
        &written,
    )
    .await
}

/// The entries the read refused, the members that say they let the vault
/// go, then the guard's report for the vault, one line per fact, with names.
fn report(world: &World, read: &FleetReadResult) -> Result<Vec<String>> {
    let mut refused: Vec<String> = read
        .refused
        .iter()
        .map(|refusal| {
            format!(
                "refused author={} reason={}",
                world.names.author(&refusal.author),
                kebab(&format!("{:?}", refusal.reason))
            )
        })
        .collect();
    refused.sort_unstable();
    let mut released: Vec<String> = read
        .vaults
        .iter()
        .filter(|vault| vault.vault_id == VAULT_ID)
        .flat_map(|vault| &vault.members)
        .filter(|member| member.state == FleetMemberState::Released)
        .map(|member| format!("released device={}", world.names.device(&member.device_id)))
        .collect();
    released.sort_unstable();
    refused.extend(released);
    let report = read
        .copies
        .last_copy(VAULT_ID.to_vec(), world.alice.id(), PRESENT.to_vec())?;
    let facts = match report {
        FleetLastCopy::OnlyHere => vec!["only here".to_owned()],
        FleetLastCopy::Elsewhere {
            copies,
            up_to_date_elsewhere,
        } => {
            let mut lines: Vec<String> = copies
                .iter()
                .map(|copy| {
                    let state = match copy.state {
                        FleetCopyState::UpToDate => "up-to-date",
                        FleetCopyState::Behind => "behind",
                        FleetCopyState::StillSettingUp => "still-setting-up",
                    };
                    let seen = copy
                        .last_seen
                        .map_or_else(|| "never".to_owned(), |at| at.to_string());
                    format!(
                        "copy device={} state={state} last-seen={seen}",
                        world.names.device(&copy.device_id)
                    )
                })
                .collect();
            lines.sort_unstable();
            lines.push(format!(
                "up-to-date-elsewhere={}",
                if up_to_date_elsewhere { "yes" } else { "no" }
            ));
            lines
        }
    };
    refused.extend(facts);
    Ok(refused)
}

/// Account creation on Alice, with Bob, Carol and Dave enrolled, the vault
/// document created and its first epoch written; everything synced to
/// Alice.
async fn create() -> Result<World> {
    let account = generate_pairing_account()?.keys;
    let alice = Member::start("alice").await?;
    let bob = Member::start("bob").await?;
    let carol = Member::start("carol").await?;
    let dave = Member::start("dave").await?;
    let names = Names::of(&[&alice.device, &bob.device, &carol.device, &dave.device]);
    let fleet = Fleet {
        identity: account.public_keys().identity,
        recovery: account.public_keys().recovery,
        key: FleetKey::generate()?,
        doc: alice.device.node.create_doc().await?,
    };
    let vault_doc = alice.device.node.create_doc().await?;
    let fleet_ticket = alice.device.node.share_doc(fleet.doc.clone(), true).await?;
    for joiner in [&bob, &carol, &dave] {
        joiner
            .device
            .node
            .join_doc(fleet_ticket.clone(), DownloadPolicy::Everything)
            .await?;
    }
    let world = World {
        account,
        fleet,
        names,
        alice,
        bob,
        carol,
        dave,
        vault_doc,
    };
    let mut written = Vec::new();
    for member in std::iter::once(&world.alice).chain(world.others()) {
        let enrolment = member.device.enrol(&world.account)?;
        written.push(
            member
                .write(&world.fleet, FleetRecordInput::Enrolment { enrolment })
                .await?,
        );
    }
    written.extend(world.epoch(&world.vault_doc, 1).await?);
    for member in std::iter::once(&world.alice).chain(world.others()) {
        wait_for_all(
            &member.device.node,
            member.device.name,
            &world.fleet.doc,
            &written,
        )
        .await?;
    }
    Ok(world)
}
