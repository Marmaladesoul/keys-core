//! `account-people`: the People index in the fleet document, over real
//! document sync and real pairing, through the seam.
//!
//! Alice's account has two devices, a Mac and a phone, each a node of its
//! own on the loopback interface, sharing the account's fleet document.
//! Bob (another account, one device) and Mallory (a stranger's device) are
//! nodes too. What the People index has to carry is the connection's state
//! across devices and relaunches:
//!
//! - Alice's Mac issues an invite to Bob through its node's invite book and
//!   records it in the fleet document, with her name for him. Her phone
//!   reads him as invited.
//! - The Mac relaunches with its stores and a fresh process's memory: it
//!   reads the fleet, hands its invites to its node's invite book, and only
//!   then answers knocks. Bob knocks: opened. The Mac records the opener;
//!   the phone reads him as awaiting verification, with where to dial.
//! - The Mac relaunches again having lost every store (`rm -rf`): it rejoins
//!   the fleet document from the phone and gets its invite back from the
//!   account's data alone, opener included. Bob's knock is answered as
//!   before; Mallory's isn't.
//! - The phone, which never issued the invite, dials the opener from what
//!   the fleet says and verifies; it pins Bob's keys from the verified
//!   session. The Mac reads him as connected and retires its invite, so the
//!   next knock is told nothing is outstanding, and its next launch
//!   restores nothing.
//!
//! The other cases each add one thing that must not work, or the other
//! direction (Bob invites Alice).
//!
//! Output is one `who: what` line per event, for scenarios to grep.

use std::cell::RefCell;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, bail};
use keys_ffi::keys_iroh_sync::{
    DownloadPolicy, PairingInviteRecord, PairingKnockAnswer, PairingParsedLink, pairing_parse_link,
};
use keys_ffi::{
    AccountFfiError, DeviceSyncKeys, FleetInviteKnock, FleetKey, FleetPersonRecord,
    FleetPersonState, FleetReadResult, FleetRecordInput, PairingAccountKeys, PairingDeviceKeys,
    PairingSession, SignedPersonPin, generate_pairing_account, new_person_id,
};

use crate::account_net::{Fleet, FleetState, Names, Written, unhex, wait_for_all};
use crate::pairing::{hex, kebab};
use crate::pairing_net::{Party, knock, verify_person};

/// How long Alice's invites last: a week.
const INVITE_LIFETIME_SECS: u64 = 7 * 24 * 60 * 60;
/// Leading bytes of an id shown in a trace line.
const ID_PREFIX_BYTES: usize = 4;
/// Each inviter's name for themself, as their invite carries it.
const ALICE_SELF_NAME: &str = "Alice";
const BOB_SELF_NAME: &str = "Bob";
/// What the typing side sends first on a verified session.
const SESSION_HELLO: &str = "hello";
/// Alice's own name for Bob.
const NAME_FOR_BOB: &str = "Bob from work";

/// What else happens.
#[derive(Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
pub enum PeopleCase {
    /// Invite, two relaunches (the second with every store wiped), knock,
    /// verification from the other device, pin.
    Honest,
    /// The phone cancels the Mac's invite before Bob opens it.
    Cancelled,
    /// Bob invites Alice: her phone opens the invite and knocks, and the
    /// verification runs on the phone.
    Inbound,
    /// Writers without the account key or a current device's own author
    /// try to change Bob: a name under the Mac's author signed by a key
    /// that is no device's, a pin signed by another account, and the
    /// phone's record of an invite naming the Mac's endpoint.
    Forged,
    /// The account removes the Mac, the invite's only issuer.
    Removed,
    /// The phone cancels while the Mac completes the verification: the pin
    /// stands.
    Race,
}

/// Who each id in output belongs to.
#[derive(Default)]
struct Who(RefCell<Vec<(&'static str, Vec<u8>)>>);

impl Who {
    fn add(&self, name: &'static str, id: Vec<u8>) {
        self.0.borrow_mut().push((name, id));
    }

    fn name(&self, id: &[u8]) -> &'static str {
        self.0
            .borrow()
            .iter()
            .find(|(_, known)| known == id)
            .map_or("unknown", |(name, _)| *name)
    }
}

/// A device of Alice's account: a node that pairs and syncs the fleet.
struct Member {
    party: Party,
    keys: Arc<PairingDeviceKeys>,
    sync_keys: Arc<DeviceSyncKeys>,
    /// The author its enrolment binds. A store wiped is a new author on
    /// the node, which the enrolment doesn't bind: such a device only reads.
    author: Vec<u8>,
    fleet: FleetState,
}

impl Member {
    async fn start(name: &'static str) -> Result<Self> {
        let party = Party::start(name).await?;
        let author = unhex(&party.node.author_id().await?)?;
        let keys = PairingDeviceKeys::generate()?;
        let sync_keys = DeviceSyncKeys::from_stored(keys.sync_stored_form())?;
        Ok(Self {
            party,
            keys,
            sync_keys,
            author,
            fleet: FleetState::default(),
        })
    }

    fn name(&self) -> &'static str {
        self.party.name
    }

    /// Quits and starts again with its stores, as a client relaunching
    /// does: the fleet document is resumed from the store, not rejoined.
    async fn relaunch(&mut self, fleet: &Fleet) -> Result<()> {
        self.party.relaunch().await?;
        self.party.node.open_existing_doc(fleet.doc.clone()).await?;
        println!("{}: relaunched", self.name());
        Ok(())
    }

    fn device_id(&self) -> Vec<u8> {
        self.keys.device_id()
    }

    fn enrol(&self, account: &PairingAccountKeys) -> Result<FleetRecordInput> {
        Ok(FleetRecordInput::Enrolment {
            enrolment: account.enrol_device(
                self.keys.clone(),
                self.party.id(),
                self.author.clone(),
            )?,
        })
    }

    async fn write(&self, fleet: &Fleet, record: FleetRecordInput) -> Result<Written> {
        self.write_signed_by(fleet, &self.sync_keys, record).await
    }

    async fn write_signed_by(
        &self,
        fleet: &Fleet,
        keys: &DeviceSyncKeys,
        record: FleetRecordInput,
    ) -> Result<Written> {
        self.fleet
            .write(&self.party.node, &self.author, fleet, keys, record)
            .await
    }

    async fn wait_for(&self, fleet: &Fleet, written: &[Written]) -> Result<()> {
        wait_for_all(&self.party.node, self.name(), &fleet.doc, written).await
    }

    async fn read(&self, world: &World) -> Result<FleetReadResult> {
        let read = self
            .fleet
            .read(&self.party.node, self.name(), &world.fleet, &world.names)
            .await?;
        print_people(self.name(), &read, &world.who);
        Ok(read)
    }

    /// At launch, as a client does: read the fleet, then open the node's
    /// invite book with this device's live invites. Until then the node
    /// answers no knock.
    async fn launch(&self, world: &World) -> Result<FleetReadResult> {
        let read = self.read(world).await?;
        let stored: Vec<PairingInviteRecord> = read
            .people
            .invites_to_restore(self.device_id())?
            .into_iter()
            .map(|record| PairingInviteRecord {
                invite_id: record.invite_id,
                expires_at_unix: record.expires_at_unix,
                opened_by: record.opened_by,
            })
            .collect();
        let restored = stored.len();
        let left_out = self.party.open_invite_book(stored)?;
        println!(
            "{}: invite book open restored={restored} left-out={left_out}",
            self.name()
        );
        for record in self.party.node.pairing_invites()? {
            println!(
                "{}: book invite={} opened-by={}",
                self.name(),
                short(&record.invite_id),
                record
                    .opened_by
                    .as_deref()
                    .map_or("nobody", |opener| world.who.name(opener))
            );
        }
        Ok(read)
    }

    /// After a read, as a client does: retire from the node's invite book
    /// the invites this device issued whose Person is settled.
    fn retire_spent(&self, read: &FleetReadResult) -> Result<()> {
        for invite_id in read.people.invites_to_retire(self.device_id())? {
            let was = self.party.node.pairing_retire_invite(invite_id.clone())?;
            println!(
                "{}: retired invite={} was-outstanding={}",
                self.name(),
                short(&invite_id),
                yes(was)
            );
        }
        Ok(())
    }

    /// Issues an invite to the Person `person` through this device's node
    /// and records it in the fleet, with the account's name for them.
    async fn invite(
        &self,
        world: &World,
        person: &[u8],
        name: &str,
    ) -> Result<(IssuedLink, Vec<Written>)> {
        let issued = self.party.node.pairing_issue_invite(
            world.account.identity_id(),
            ALICE_SELF_NAME.to_owned(),
            INVITE_LIFETIME_SECS,
        )?;
        println!(
            "{}: issued invite={}",
            self.name(),
            short(&issued.invite_id)
        );
        let written = vec![
            self.write(
                &world.fleet,
                FleetRecordInput::IssuedInvite {
                    person_id: person.to_vec(),
                    link: issued.link.clone(),
                    opened_by: None,
                },
            )
            .await?,
            self.write(
                &world.fleet,
                FleetRecordInput::PersonName {
                    person_id: person.to_vec(),
                    name: name.to_owned(),
                },
            )
            .await?,
        ];
        Ok((
            IssuedLink {
                invite_id: issued.invite_id,
                link: issued.link,
            },
            written,
        ))
    }

    /// Records, for each invite opening the node's listener has been told
    /// of, the opener against the Person it is to, as a client does.
    async fn record_openings(&self, world: &World, read: &FleetReadResult) -> Result<Vec<Written>> {
        let mut written = Vec::new();
        for (invite_id, opener) in self.party.openings().await {
            let Some(person) = read
                .people
                .person_for_issued_invite(self.device_id(), invite_id.clone())?
            else {
                println!(
                    "{}: opening of an invite no Person has invite={}",
                    self.name(),
                    short(&invite_id)
                );
                continue;
            };
            let link = issued_invites(read.people.person(person.clone())?.as_ref())
                .into_iter()
                .find(|invite| invite.invite_id == invite_id)
                .map(|invite| invite.link)
                .context("the invite's own record")?;
            println!(
                "{}: records opening invite={} opened-by={}",
                self.name(),
                short(&invite_id),
                world.who.name(&opener)
            );
            written.push(
                self.write(
                    &world.fleet,
                    FleetRecordInput::IssuedInvite {
                        person_id: person,
                        link,
                        opened_by: Some(opener),
                    },
                )
                .await?,
            );
        }
        Ok(written)
    }

    /// Verifies `person` as the typing side against `display` (who shows
    /// the code expecting `expected`), and pins the keys the session
    /// verified.
    async fn verify_and_pin(
        &self,
        world: &World,
        display: (&Party, &Arc<PairingAccountKeys>, Option<Vec<u8>>),
        person: &[u8],
    ) -> Result<Vec<Written>> {
        let paired = verify_person(display, (&self.party, &world.account), 0, None)
            .await?
            .context("the verification didn't complete")?;
        // The name the user reads as they verify: it goes over even if another
        // device cancels the invite meanwhile.
        self.pin(world, person, Some(NAME_FOR_BOB), &paired.type_session)
            .await
    }

    /// The account's pin of whoever `session` verified, invited as
    /// `person`, made from what this device reads now.
    async fn sign_pin(
        &self,
        world: &World,
        person: &[u8],
        session: &Arc<PairingSession>,
    ) -> Result<SignedPersonPin> {
        let node = &self.party.node;
        let read = self
            .fleet
            .read(node, self.name(), &world.fleet, &world.names)
            .await?;
        Ok(world.account.sign_person_pin(
            Arc::clone(&self.sync_keys),
            read.people,
            person.to_vec(),
            None,
            Arc::clone(session),
            now_micros()?,
        )?)
    }

    /// Pins whoever `session` verified, invited as `person`: first the name
    /// they were invited under (`called`), for the id their keys give, then
    /// the pin.
    async fn pin(
        &self,
        world: &World,
        person: &[u8],
        called: Option<&str>,
        session: &Arc<PairingSession>,
    ) -> Result<Vec<Written>> {
        let signed = self.sign_pin(world, person, session).await?;
        let name = world.who.name(person);
        world.who.add(name, signed.person_id.clone());
        println!("{}: pins person={name}", self.name());
        let mut written = Vec::new();
        if let Some(called) = called {
            let named = FleetRecordInput::PersonName {
                person_id: signed.person_id,
                name: called.to_owned(),
            };
            written.push(self.write(&world.fleet, named).await?);
        }
        let pin = FleetRecordInput::PersonPin { pin: signed.pin };
        written.push(self.write(&world.fleet, pin).await?);
        Ok(written)
    }

    async fn retire(&self, world: &World, person: &[u8]) -> Result<Written> {
        let retired = world.account.sign_person_retired(person.to_vec())?;
        println!("{}: retires person={}", self.name(), world.who.name(person));
        self.write(&world.fleet, FleetRecordInput::PersonRetired { retired })
            .await
    }
}

/// An invite as its issuer was handed it.
struct IssuedLink {
    invite_id: Vec<u8>,
    link: String,
}

/// Everything a case shares.
struct World {
    account: Arc<PairingAccountKeys>,
    fleet: Fleet,
    names: Names,
    who: Who,
}

fn yes(flag: bool) -> &'static str {
    if flag { "yes" } else { "no" }
}

fn short(id: &[u8]) -> String {
    hex(&id[..ID_PREFIX_BYTES.min(id.len())])
}

fn now_micros() -> Result<u64> {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .context("the clock is before the Unix epoch")?;
    u64::try_from(now.as_micros()).context("the clock is out of range")
}

fn issued_invites(person: Option<&FleetPersonRecord>) -> Vec<keys_ffi::FleetIssuedInvite> {
    match person.map(|p| &p.state) {
        Some(
            FleetPersonState::Invited { invites }
            | FleetPersonState::AwaitingVerification { invites },
        ) => invites.clone(),
        _ => Vec::new(),
    }
}

fn knock_name(knock: FleetInviteKnock) -> &'static str {
    match knock {
        FleetInviteKnock::Unanswered => "unanswered",
        FleetInviteKnock::Opened => "opened",
        FleetInviteKnock::NotOutstanding => "not-outstanding",
    }
}

fn print_people(who_reads: &str, read: &FleetReadResult, who: &Who) {
    let people = read.people.list();
    for person in &people {
        let p = who.name(&person.person_id);
        let name = person.name.as_deref().unwrap_or("-");
        match &person.state {
            FleetPersonState::Connected { pin } | FleetPersonState::VerifyAgain { pin } => {
                let state = if matches!(person.state, FleetPersonState::Connected { .. }) {
                    "connected"
                } else {
                    "verify-again"
                };
                println!("{who_reads}: person {p} name={name} state={state}");
                println!(
                    "{who_reads}: pin person={p} identity={} verified-by={}",
                    who.name(&pin.keys.identity),
                    who.name(&pin.verified_by)
                );
            }
            FleetPersonState::AwaitingVerification { invites }
            | FleetPersonState::Invited { invites } => {
                let state = if matches!(person.state, FleetPersonState::Invited { .. }) {
                    "invited"
                } else {
                    "awaiting-verification"
                };
                println!("{who_reads}: person {p} name={name} state={state}");
                for invite in invites {
                    // The link, read back, is the invite as issued.
                    let link_ok = matches!(
                        pairing_parse_link(invite.link.clone()),
                        Ok(PairingParsedLink::Person { invite: parsed })
                            if parsed.invite_id == invite.invite_id
                    );
                    println!(
                        "{who_reads}: issued person={p} by={} invite={} opened-by={} link-ok={}",
                        who.name(&invite.issued_by),
                        short(&invite.invite_id),
                        invite
                            .opened_by
                            .as_deref()
                            .map_or("nobody", |opener| who.name(opener)),
                        yes(link_ok)
                    );
                }
            }
            FleetPersonState::TheyInvited { invites } => {
                println!("{who_reads}: person {p} name={name} state=they-invited");
                for invite in invites {
                    println!(
                        "{who_reads}: received person={p} by={} knock={} inviter={} inviter-name={:?}",
                        who.name(&invite.received_by),
                        knock_name(invite.knock),
                        who.name(&invite.inviter_identity_id),
                        invite.inviter_name
                    );
                }
            }
        }
    }
    println!("{who_reads}: people {}", people.len());
    for refusal in &read.refused {
        println!(
            "{who_reads}: refused author={} reason={}",
            who.name(&refusal.author),
            kebab(&format!("{:?}", refusal.reason))
        );
    }
}

/// Of `written`, the last write to each document key: a write to a key
/// its author wrote before replaces that entry, so only the last is there
/// to sync.
fn latest_per_slot(written: &[Written]) -> Vec<Written> {
    let mut latest: Vec<Written> = Vec::new();
    for write in written {
        latest.retain(|w| !(w.author == write.author && w.key == write.key));
        latest.push(write.clone());
    }
    latest
}

/// The opener of `person`'s invite, as the fleet says: where to dial.
fn opener_of(read: &FleetReadResult, person: &[u8]) -> Result<Option<Vec<u8>>> {
    Ok(
        issued_invites(read.people.person(person.to_vec())?.as_ref())
            .into_iter()
            .find_map(|invite| invite.opened_by),
    )
}

/// Bob opens Alice's invite and knocks on the device it names.
async fn bob_knocks(bob: &Party, link: &str) -> Result<Option<PairingKnockAnswer>> {
    let PairingParsedLink::Person { invite } = pairing_parse_link(link.to_owned())? else {
        bail!("an invite link parsed as something else");
    };
    knock(bob, invite.target, &invite.invite_id).await
}

/// `account-people`: run one case end to end.
#[allow(clippy::too_many_lines)] // one scripted story per case, told in order
pub async fn run(case: PeopleCase) -> Result<()> {
    let account = generate_pairing_account()?.keys;
    let bob_account = generate_pairing_account()?.keys;
    let mut mac = Member::start("alice-mac").await?;
    let phone = Member::start("alice-phone").await?;
    let bob = Party::start("bob").await?;
    let mallory = Party::start("mallory").await?;
    let person_bob = new_person_id()?;
    // Alice's Person for Bob when it is Bob who invites: minted as she
    // opens his invite.
    let person_inviting = new_person_id()?;

    let who = Who::default();
    for member in [&mac, &phone] {
        who.add(member.name(), member.device_id());
        who.add(member.name(), member.author.clone());
        who.add(member.name(), member.party.id());
    }
    who.add("bob", bob.id());
    who.add("mallory", mallory.id());
    who.add("bob", person_bob.clone());
    who.add("bob", person_inviting.clone());
    who.add("bob", bob_account.public_keys().identity);
    who.add("bob", bob_account.identity_id());
    who.add("alice", account.public_keys().identity);
    who.add("alice", account.identity_id());
    let names = Names::from_parts(
        [&mac, &phone]
            .iter()
            .map(|m| (m.name(), m.author.clone(), m.device_id()))
            .collect(),
    );

    // Account creation on the Mac, and the phone enrolled into it.
    let fleet = Fleet {
        identity: account.public_keys().identity,
        recovery: account.public_keys().recovery,
        key: FleetKey::generate()?,
        doc: mac.party.node.create_doc().await?,
    };
    let mut from_mac = vec![mac.write(&fleet, mac.enrol(&account)?).await?];
    let ticket = mac.party.node.share_doc(fleet.doc.clone(), true).await?;
    phone
        .party
        .node
        .join_doc(
            ticket.clone(),
            DownloadPolicy::NothingExcept {
                key_prefixes: Vec::new(),
            },
        )
        .await?;
    let from_phone = vec![phone.write(&fleet, phone.enrol(&account)?).await?];
    let world = World {
        account,
        fleet,
        names,
        who,
    };
    let fleet = &world.fleet;
    phone.wait_for(fleet, &from_mac).await?;
    mac.wait_for(fleet, &from_phone).await?;

    if case == PeopleCase::Inbound {
        inbound(&world, &mac, &phone, &bob, &bob_account, &person_inviting).await?;
        return finish([mac, phone], [bob, mallory]).await;
    }

    // The Mac invites Bob; the phone reads him as invited.
    let (invite, written) = mac.invite(&world, &person_bob, NAME_FOR_BOB).await?;
    from_mac.extend(written.clone());
    phone.wait_for(fleet, &written).await?;
    phone.read(&world).await?;

    match case {
        PeopleCase::Cancelled => {
            // Cancelled from the phone, before Bob opens it.
            let retired = phone.retire(&world, &person_bob).await?;
            mac.wait_for(fleet, &[retired]).await?;
            let read = mac.read(&world).await?;
            mac.retire_spent(&read)?;
            bob_knocks(&bob, &invite.link).await?;
            // Final: the Mac writing its invite again brings nobody back.
            let again = mac
                .write(
                    fleet,
                    FleetRecordInput::IssuedInvite {
                        person_id: person_bob.clone(),
                        link: invite.link.clone(),
                        opened_by: Some(bob.id()),
                    },
                )
                .await?;
            phone.wait_for(fleet, &[again]).await?;
            phone.read(&world).await?;
            mac.relaunch(fleet).await?;
            mac.launch(&world).await?;
            return finish([mac, phone], [bob, mallory]).await;
        }
        PeopleCase::Removed => {
            let tombstone = world.account.sign_device_tombstone(mac.device_id())?;
            phone
                .write(fleet, FleetRecordInput::Tombstone { tombstone })
                .await?;
            phone.read(&world).await?;
            return finish([mac, phone], [bob, mallory]).await;
        }
        PeopleCase::Honest | PeopleCase::Forged | PeopleCase::Race | PeopleCase::Inbound => {}
    }

    // The Mac relaunches: memory gone, stores kept. Its node answers no
    // knock until the client has read the fleet and opened the book.
    mac.relaunch(&world.fleet).await?;
    bob_knocks(&bob, &invite.link).await?;
    let read = mac.launch(&world).await?;
    bob_knocks(&bob, &invite.link).await?;
    let recorded = mac.record_openings(&world, &read).await?;
    phone.wait_for(fleet, &recorded).await?;
    let read = phone.read(&world).await?;
    let opener = opener_of(&read, &person_bob)?.context("the phone sees who opened it")?;
    println!("alice-phone: dials opener={}", world.who.name(&opener));
    from_mac.extend(recorded);

    if case == PeopleCase::Forged {
        // A thief with the Mac's store, signing with a key that is no
        // device's, names Bob under the Mac's author.
        let thief = DeviceSyncKeys::from_stored(PairingDeviceKeys::generate()?.sync_stored_form())?;
        let mut forged = vec![
            mac.write_signed_by(
                fleet,
                &thief,
                FleetRecordInput::PersonName {
                    person_id: person_bob.clone(),
                    name: "Mallory".to_owned(),
                },
            )
            .await?,
        ];
        // Someone with the fleet key pins Mallory's keys as Bob's, signed by
        // an account that isn't Alice's.
        let other = generate_pairing_account()?.keys;
        let paired = verify_person(
            (&mallory, &bob_account, None),
            (&phone.party, &other),
            0,
            None,
        )
        .await?
        .context("the other account's verification")?;
        let signed = other.sign_person_pin(
            Arc::clone(&phone.sync_keys),
            Arc::clone(&read.people),
            person_bob.clone(),
            None,
            Arc::clone(&paired.type_session),
            now_micros()?,
        )?;
        let sealed = phone.sync_keys.seal_fleet_record(
            fleet.key.clone(),
            other.public_keys().identity,
            unhex(&fleet.doc)?,
            crate::account_net::sequence(phone.fleet.last_sequence.get())?,
            FleetRecordInput::PersonPin { pin: signed.pin },
        )?;
        forged.push(
            crate::account_net::write_raw(
                &phone.party.node,
                &phone.author,
                fleet,
                sealed.key,
                sealed.value,
            )
            .await?,
        );
        // The phone records the Mac's invite as one it issued itself.
        let issued = issued_invites(read.people.person(person_bob.clone())?.as_ref());
        forged.push(
            phone
                .write(
                    fleet,
                    FleetRecordInput::IssuedInvite {
                        person_id: new_person_id()?,
                        link: issued[0].link.clone(),
                        opened_by: None,
                    },
                )
                .await?,
        );
        mac.wait_for(fleet, &forged).await?;
        mac.read(&world).await?;
        return finish([mac, phone], [bob, mallory]).await;
    }

    if case == PeopleCase::Race {
        // The phone cancels while the Mac, not yet having seen it, verifies
        // and pins.
        let retired = phone.retire(&world, &person_bob).await?;
        let pinned = mac
            .verify_and_pin(
                &world,
                (&bob, &bob_account, Some(world.account.identity_id())),
                &person_bob,
            )
            .await?;
        mac.wait_for(fleet, &[retired]).await?;
        phone.wait_for(fleet, &pinned).await?;
        let read = mac.read(&world).await?;
        mac.retire_spent(&read)?;
        phone.read(&world).await?;
        return finish([mac, phone], [bob, mallory]).await;
    }

    // The Mac loses every store and relaunches: all it knows comes back
    // from the account's fleet document, through the phone.
    mac.party.relaunch_with_stores_wiped().await?;
    println!("alice-mac: relaunched with every store wiped");
    mac.fleet = FleetState::default();
    // Rejoined from a ticket its sibling shares, as a fresh install would be.
    let ticket = phone
        .party
        .node
        .share_doc(world.fleet.doc.clone(), true)
        .await?;
    mac.party
        .node
        .join_doc(
            ticket,
            DownloadPolicy::NothingExcept {
                key_prefixes: Vec::new(),
            },
        )
        .await?;
    mac.wait_for(&world.fleet, &latest_per_slot(&from_mac))
        .await?;
    mac.launch(&world).await?;
    bob_knocks(&bob, &invite.link).await?;
    knock(&mallory, mac.party.target(), &invite.invite_id).await?;
    // The author went with the store, and the Mac's enrolment binds the old
    // one: what it writes now doesn't count until it is enrolled again.
    mac.author = unhex(&mac.party.node.author_id().await?)?;
    println!("alice-mac: renames person=bob under its new author");
    let renamed = mac
        .write(
            &world.fleet,
            FleetRecordInput::PersonName {
                person_id: person_bob.clone(),
                name: "Bobby".to_owned(),
            },
        )
        .await?;
    phone.wait_for(&world.fleet, &[renamed]).await?;

    // The phone, which never issued the invite, verifies Bob at the opener
    // the fleet named, and pins him.
    let pinned = phone
        .verify_and_pin(
            &world,
            (&bob, &bob_account, Some(world.account.identity_id())),
            &person_bob,
        )
        .await?;
    mac.wait_for(&world.fleet, &pinned).await?;
    let read = mac.read(&world).await?;
    mac.retire_spent(&read)?;
    bob_knocks(&bob, &invite.link).await?;
    phone.read(&world).await?;
    mac.relaunch(&world.fleet).await?;
    mac.launch(&world).await?;
    finish([mac, phone], [bob, mallory]).await
}

/// Bob invites Alice. Her phone opens the invite, records it, knocks and
/// records the answer; her Mac reads it as "they invited". Bob's device
/// calls the phone, which shows the code expecting the identity the invite
/// claimed, and pins Bob.
async fn inbound(
    world: &World,
    mac: &Member,
    phone: &Member,
    bob: &Party,
    bob_account: &Arc<PairingAccountKeys>,
    person: &[u8],
) -> Result<()> {
    let fleet = &world.fleet;
    let issued = bob.node.pairing_issue_invite(
        bob_account.identity_id(),
        BOB_SELF_NAME.to_owned(),
        INVITE_LIFETIME_SECS,
    )?;
    let PairingParsedLink::Person { invite } = pairing_parse_link(issued.link.clone())? else {
        bail!("an invite link parsed as something else");
    };
    let received = |knock| FleetRecordInput::ReceivedInvite {
        person_id: person.to_vec(),
        link: issued.link.clone(),
        knock,
    };
    phone
        .write(fleet, received(FleetInviteKnock::Unanswered))
        .await?;
    let knock_state = match knock(&phone.party, invite.target.clone(), &invite.invite_id).await? {
        Some(PairingKnockAnswer::Opened) => FleetInviteKnock::Opened,
        Some(PairingKnockAnswer::NotOutstanding) => FleetInviteKnock::NotOutstanding,
        None => FleetInviteKnock::Unanswered,
    };
    let recorded = phone.write(fleet, received(knock_state)).await?;
    mac.wait_for(fleet, &[recorded]).await?;
    let read = mac.read(world).await?;
    let Some(FleetPersonRecord {
        state: FleetPersonState::TheyInvited { invites },
        ..
    }) = read.people.person(person.to_vec())?
    else {
        bail!("the Mac doesn't see Bob's invite");
    };
    // Bob, having heard the knock, calls the device that knocked, which
    // shows the code expecting the identity the invite claimed. The first
    // time, the connection ends before Bob's device sends on the session:
    // the phone, the displaying side, can't tell that Bob has the pairing,
    // so it can't pin.
    let expected = Some(invites[0].inviter_identity_id.clone());
    let unconfirmed = verify_person(
        (&phone.party, &world.account, expected.clone()),
        (bob, bob_account),
        0,
        None,
    )
    .await?
    .context("the verification didn't complete")?;
    let refused = phone
        .sign_pin(world, person, &unconfirmed.display_session)
        .await;
    match refused {
        Err(error) => println!(
            "alice-phone: pin refused reason={}",
            kebab(&format!("{:?}", error.downcast::<AccountFfiError>()?))
        ),
        Ok(_) => bail!("a pin was made before the other side confirmed the pairing"),
    }
    // Bob calls again, and this time his device sends on the session.
    let hello = SESSION_HELLO.to_owned();
    let paired = verify_person(
        (&phone.party, &world.account, expected),
        (bob, bob_account),
        0,
        Some(&hello),
    )
    .await?
    .context("the verification didn't complete")?;
    let pinned = phone
        .pin(world, person, None, &paired.display_session)
        .await?;
    mac.wait_for(fleet, &pinned).await?;
    mac.read(world).await?;
    phone.read(world).await?;
    Ok(())
}

async fn finish(members: [Member; 2], others: [Party; 2]) -> Result<()> {
    for member in members {
        member.party.node.shutdown().await?;
    }
    for party in others {
        party.node.shutdown().await?;
    }
    println!("result: done");
    Ok(())
}
