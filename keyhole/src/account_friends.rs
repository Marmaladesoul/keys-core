//! `account-friends`: the document an account shares with a verified
//! Person, through the sync service as a client drives it.
//!
//! Alice's account has two devices, a Mac and a phone; Bob's has one. Each
//! is a sync service of its own on the loopback interface, with a device
//! directory as `sync-serve` keeps one and no vault. The Mac verifies Bob
//! over a real Person pairing, on the services' own nodes, and the two
//! exchange the friendship's frames on the session that verified them; the
//! phone is told nothing but what the fleet document says.
//!
//! What it proves is that both accounts end up agreeing on who is at the
//! other end, and go on agreeing: over relaunches, a device lost and
//! replaced, a move of the fleet document, an end from either side, and a
//! stranger who has the document's ticket but not the friendship's key.
//!
//! Output is one `who: what` line per event, for scenarios to grep.

use std::path::PathBuf;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, bail, ensure};
use keys_account::friendship::FriendshipBootstrap;
use keys_ffi::keys_iroh_sync::{
    DownloadPolicy, PairingLink, PairingListener, PairingRole, PairingTarget, PairingTransportKind,
};
use keys_ffi::{
    DeviceSyncKeys, FleetPeople, FleetPersonState, FleetRecordInput, PairingAccountKeys,
    PairingPayloadKind, PairingSession, SyncFriendship, SyncFriendshipPhase, SyncFriendshipProblem,
    SyncService, SyncVerbError, new_person_id, read_friendship_welcome,
};

use crate::account::{ACCOUNT_FILE, DEVICE_SYNC_FILE, read};
use crate::account_net::{SYNC_POLL, SYNC_WAIT};
use crate::account_pair::{Reach, device_id_at};
use crate::pairing::{hex, kebab};
use crate::pairing_net::{Paired, Party, PersonSide, Scratch, verify_over, yes};
use crate::sync_account::{AccountSetup, AccountSource, make_device, set_up};
use crate::sync_serve::{RemoveDevice, start_without_vaults};
use crate::sync_succession::{RekeyedTo, remove_device, take_up_move};

const PERSON: PairingTransportKind = PairingTransportKind::Person;
/// The names Alice and Bob go by.
pub(crate) const ALICE: &str = "Alice";
pub(crate) const BOB: &str = "Bob";
/// What Bob changes his to.
const BOB_RENAMED: &str = "Robert";
/// Far more entries than a friendship has.
const FLOOD_ENTRIES: usize = 1200;
/// More writers than one read looks at that it doesn't know.
const STRANGERS: usize = 20;

/// What happens once the friendship is made.
#[derive(Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
pub enum FriendsCase {
    /// Every device relaunches, Bob's while Alice's are off, and he renames
    /// himself.
    Honest,
    /// Alice's phone is lost with everything on it. A new one joins the
    /// account, and the Mac removes the lost one, which moves the fleet
    /// document.
    NewPhone,
    /// Alice ends the friendship, then Bob does; the Mac then removes the
    /// phone.
    Ended,
    /// Mallory, who has the document's ticket but not the friendship's key,
    /// writes over every record in it and floods it.
    Stranger,
}

/// One device: its directory and the sync service running on it.
pub(crate) struct Device {
    pub(crate) name: &'static str,
    pub(crate) dir: PathBuf,
    peers: PathBuf,
    pub(crate) service: Arc<SyncService>,
}

impl Device {
    pub(crate) fn start(name: &'static str, scratch: &Scratch) -> Result<Self> {
        let dir = scratch.0.join(name);
        let peers = scratch.0.join("peers");
        std::fs::create_dir_all(&peers)?;
        make_device(&dir)?;
        let service = start_without_vaults(&dir, &peers)?;
        Ok(Self {
            name,
            dir,
            peers,
            service,
        })
    }

    /// Starts the account, or comes by one, as `setup` says.
    pub(crate) async fn set_up(
        &self,
        source: AccountSource,
        add_device: Option<PathBuf>,
    ) -> Result<()> {
        let setup = AccountSetup {
            source,
            add_device,
            flipped: false,
            sheet: None,
        };
        set_up(&self.service, &self.dir, &setup, Reach::Loopback).await?;
        self.service.set_desired(Vec::new()).await?;
        Ok(())
    }

    pub(crate) async fn quit(&self) {
        self.service.shutdown().await;
        println!("{}: quit", self.name);
    }

    pub(crate) async fn relaunch(&mut self) -> Result<()> {
        self.service = start_without_vaults(&self.dir, &self.peers)?;
        self.set_up(AccountSource::Stored, None).await?;
        let deadline = tokio::time::Instant::now() + SYNC_WAIT;
        while self.people().is_err() {
            ensure!(
                tokio::time::Instant::now() < deadline,
                "{}: never read its own store",
                self.name
            );
            tokio::time::sleep(SYNC_POLL).await;
        }
        println!("{}: relaunched", self.name);
        Ok(())
    }

    pub(crate) fn account(&self) -> Result<Arc<PairingAccountKeys>> {
        Ok(PairingAccountKeys::from_stored(read(
            &self.dir,
            ACCOUNT_FILE,
        )?)?)
    }

    /// The account's People, as this device last read them.
    pub(crate) fn people(&self) -> Result<Arc<FleetPeople>> {
        let read = self.service.account_status().read;
        Ok(read.context("the fleet wasn't read")?.people)
    }

    /// Pins the account `session` verified, giving the Person's id.
    async fn pin(&self, session: &Arc<PairingSession>) -> Result<Vec<u8>> {
        self.pin_as(None, session).await
    }

    /// [`Self::pin`], refused if `again` is given and the keys verified
    /// aren't that Person's.
    pub(crate) async fn pin_as(
        &self,
        again: Option<&[u8]>,
        session: &Arc<PairingSession>,
    ) -> Result<Vec<u8>> {
        let signed = self.account()?.sign_person_pin(
            DeviceSyncKeys::from_stored(read(&self.dir, DEVICE_SYNC_FILE)?)?,
            self.people()?,
            new_person_id()?,
            again.map(<[u8]>::to_vec),
            Arc::clone(session),
            now_micros()?,
        )?;
        self.service
            .write_fleet(FleetRecordInput::PersonPin { pin: signed.pin })
            .await?;
        println!("{}: pinned", self.name);
        Ok(signed.person_id)
    }

    fn friend(&self, person: &[u8]) -> Option<SyncFriendship> {
        self.service
            .friendships()
            .into_iter()
            .find(|f| f.person_id == person)
    }

    /// Waits until the friendship with `person` is as `is_so` says, then
    /// prints it.
    pub(crate) async fn wait_for(
        &self,
        what: &str,
        person: &[u8],
        is_so: impl Fn(&SyncFriendship) -> bool,
    ) -> Result<()> {
        let deadline = tokio::time::Instant::now() + SYNC_WAIT;
        loop {
            let friend = self.friend(person);
            if let Some(friend) = friend.as_ref().filter(|f| is_so(f)) {
                println!("{}: {what}: {}", self.name, describe(friend));
                return Ok(());
            }
            if tokio::time::Instant::now() >= deadline {
                bail!(
                    "{}: never saw {what}; last: {}",
                    self.name,
                    friend.as_ref().map_or("none".to_owned(), describe)
                );
            }
            tokio::time::sleep(SYNC_POLL).await;
        }
    }

    /// Waits until the friend named `name` is read with `devices` devices.
    pub(crate) async fn wait_for_friend(
        &self,
        person: &[u8],
        name: &str,
        devices: usize,
    ) -> Result<()> {
        self.wait_for("friend", person, |f| {
            f.phase == SyncFriendshipPhase::Open
                && f.their_name.as_deref() == Some(name)
                && f.their_devices.len() == devices
        })
        .await
    }

    /// Waits until the account lists no friendship with `person`.
    pub(crate) async fn wait_for_none(&self, person: &[u8]) -> Result<()> {
        let deadline = tokio::time::Instant::now() + SYNC_WAIT;
        while self.friend(person).is_some() {
            ensure!(
                tokio::time::Instant::now() < deadline,
                "{}: the friendship never went",
                self.name
            );
            tokio::time::sleep(SYNC_POLL).await;
        }
        println!("{}: no friend", self.name);
        Ok(())
    }

    /// Unlocks and tells the friends what they lack, until nothing is owed,
    /// as a client does at an unlock.
    pub(crate) async fn tend(&self, name: &str) -> Result<()> {
        let mut written = 0;
        loop {
            let tended = asked(|| async {
                self.service
                    .tend_friendships(self.account_keys()?, Some(name.to_owned()))
                    .await
            })
            .await?;
            written += tended.written;
            if tended.written == 0 && tended.waiting == 0 {
                println!("{}: tended wrote-any={}", self.name, yes(written > 0));
                return Ok(());
            }
            tokio::time::sleep(SYNC_POLL).await;
        }
    }

    /// The account's keys, as a verb's closure takes them.
    fn account_keys(&self) -> std::result::Result<Arc<PairingAccountKeys>, SyncVerbError> {
        self.account().map_err(|_| SyncVerbError::NoAccount)
    }

    pub(crate) async fn end(&self, person: &[u8]) -> Result<()> {
        let told = asked(|| async {
            self.service
                .end_friendship(person.to_vec(), self.account_keys()?)
                .await
        })
        .await?;
        println!("{}: ended told={}", self.name, yes(told));
        Ok(())
    }

    /// Asks for a friendship with `person`, which is refused, and prints why.
    pub(crate) async fn is_refused(&self, person: &[u8]) -> Result<()> {
        let asked = asked(|| async {
            self.service
                .start_friendship(person.to_vec(), self.account_keys()?, None)
                .await
        });
        let Err(error) = asked.await else {
            bail!("{}: the friendship was started", self.name);
        };
        let Some(SyncVerbError::FriendshipRefused { reason }) = error.downcast_ref() else {
            return Err(error);
        };
        let reason = kebab(&format!("{reason:?}"));
        println!("{}: friendship refused reason={reason}", self.name);
        Ok(())
    }

    /// Takes up the account's move, once told of it.
    pub(crate) async fn take_up_move(&self) -> Result<()> {
        let deadline = tokio::time::Instant::now() + SYNC_WAIT;
        let mut awaited = None;
        let mut named = false;
        // Under new account keys it is stored only once they are taken up.
        while !named || awaited.is_some() {
            named |= take_up_move(&self.service, &self.dir, &mut awaited).await?;
            if named && awaited.is_none() {
                break;
            }
            ensure!(
                tokio::time::Instant::now() < deadline,
                "{}: never told of the move",
                self.name
            );
            tokio::time::sleep(SYNC_POLL).await;
        }
        println!("{}: took up the move", self.name);
        Ok(())
    }

    /// Whether the account's People still hold `person` as connected.
    fn knows(&self, person: &[u8]) -> Result<bool> {
        let known = self.people()?.person(person.to_vec())?;
        Ok(matches!(
            known.map(|p| p.state),
            Some(FleetPersonState::Connected { .. })
        ))
    }
}

fn describe(friend: &SyncFriendship) -> String {
    format!(
        "name={} devices={} they-ended={} phase={}",
        friend.their_name.as_deref().unwrap_or("none"),
        friend.their_devices.len(),
        yes(friend.they_ended),
        kebab(&format!("{:?}", friend.phase))
    )
}

/// Asks until the fleet has been read enough to answer, as a client does.
async fn asked<T, F>(ask: impl Fn() -> F) -> Result<T>
where
    F: Future<Output = std::result::Result<T, SyncVerbError>>,
{
    let deadline = tokio::time::Instant::now() + SYNC_WAIT;
    loop {
        match ask().await {
            Err(SyncVerbError::FleetUnread | SyncVerbError::MoveInFlight)
                if tokio::time::Instant::now() < deadline =>
            {
                tokio::time::sleep(SYNC_POLL).await;
            }
            answer => return Ok(answer?),
        }
    }
}

fn now_micros() -> Result<u64> {
    let since = SystemTime::now().duration_since(UNIX_EPOCH)?;
    Ok(u64::try_from(since.as_micros())?)
}

/// Alice's two devices and Bob's, friends.
struct World {
    /// Dropped last, with every directory in it.
    scratch: Scratch,
    mac: Device,
    phone: Device,
    bob: Device,
    /// Bob in Alice's account, and Alice in his.
    person_bob: Vec<u8>,
    person_alice: Vec<u8>,
    /// The friendship frame's payload, as the Mac sent it.
    bootstrap: Vec<u8>,
}

/// Adds the fresh `new` to the account `trusted` is in.
pub(crate) async fn add_device(trusted: &Device, new: &Device, room: PathBuf) -> Result<()> {
    std::fs::create_dir_all(&room)?;
    let join = AccountSource::Join {
        rendezvous: room.clone(),
        name: new.name.to_owned(),
    };
    tokio::try_join!(
        trusted.set_up(AccountSource::Stored, Some(room)),
        new.set_up(join, None),
    )?;
    println!("{}: in the account", new.name);
    Ok(())
}

/// A verification that went through, and the links it ran on.
pub(crate) struct Verification {
    pub(crate) paired: Paired,
    typing_link: Arc<PairingLink>,
    showing_link: Arc<PairingLink>,
    /// Dropped, it would end the showing side's link.
    _listener: Arc<PairingListener>,
}

/// `typing` verifies the account of `showing`, whose device shows the code.
pub(crate) async fn verify(typing: &Device, showing: &Device) -> Result<Verification> {
    let (typing_node, showing_node) = (
        typing.service.account_node().await?,
        showing.service.account_node().await?,
    );
    let listener = showing_node.pairing_listen(PairingRole::Display, PERSON)?;
    let target = PairingTarget {
        endpoint_id: showing_node.endpoint_id(),
        relay_url: None,
        direct_addresses: Vec::new(),
    };
    let typing_link = typing_node.pairing_call(target, PERSON).await?;
    let showing_link = listener.next_link().await?;
    let (typing_account, showing_account) = (typing.account()?, showing.account()?);
    let paired = verify_over(
        &PersonSide {
            name: showing.name,
            endpoint_id: showing_node.endpoint_id(),
            account: &showing_account,
            expected_identity: None,
            link: &showing_link,
        },
        &PersonSide {
            name: typing.name,
            endpoint_id: typing_node.endpoint_id(),
            account: &typing_account,
            expected_identity: None,
            link: &typing_link,
        },
        0,
        None,
    )
    .await?
    .context("the verification didn't complete")?;
    Ok(Verification {
        paired,
        typing_link,
        showing_link,
        _listener: listener,
    })
}

/// What making the friendship gave.
pub(crate) struct Befriended {
    /// Bob in Alice's account, and Alice in his.
    pub(crate) person_bob: Vec<u8>,
    pub(crate) person_alice: Vec<u8>,
    /// The friendship frame's payload, as the Mac sent it.
    pub(crate) bootstrap: Vec<u8>,
}

/// The Mac verifies Bob, typing the code his device shows, and the two make
/// the friendship on that session.
pub(crate) async fn befriend(mac: &Device, bob: &Device) -> Result<Befriended> {
    let Verification {
        paired,
        typing_link: mac_link,
        showing_link: bob_link,
        _listener,
    } = verify(mac, bob).await?;
    let person_bob = mac.pin(&paired.type_session).await?;
    let bootstrap = asked(|| async {
        mac.service
            .start_friendship(
                person_bob.clone(),
                mac.account_keys()?,
                Some(ALICE.to_owned()),
            )
            .await
    })
    .await?;
    println!("{}: friendship started", mac.name);
    let received = paired
        .send_typed(&bob_link, PairingPayloadKind::Friendship, bootstrap.clone())
        .await?;
    // The inviter's frame is also what says they have the pairing, so only
    // now can Bob pin.
    let person_alice = bob.pin(&paired.display_session).await?;
    let joined = asked(|| async {
        bob.service
            .join_friendship(
                person_alice.clone(),
                bob.account_keys()?,
                received.clone(),
                Some(BOB.to_owned()),
            )
            .await
    })
    .await?;
    println!(
        "{}: friendship joined with={}",
        bob.name,
        joined.their_name.as_deref().unwrap_or("none")
    );
    let welcome = paired
        .send_shown(&mac_link, PairingPayloadKind::Profile, joined.welcome)
        .await?;
    println!(
        "{}: welcomed by={}",
        mac.name,
        read_friendship_welcome(welcome)?
            .as_deref()
            .unwrap_or("none")
    );
    Ok(Befriended {
        person_bob,
        person_alice,
        bootstrap,
    })
}

impl World {
    async fn new() -> Result<Self> {
        let scratch = Scratch::new("friends")?;
        let mac = Device::start("alice-mac", &scratch)?;
        let phone = Device::start("alice-phone", &scratch)?;
        let bob = Device::start("bob", &scratch)?;
        for device in [&mac, &bob] {
            let name = device.name.to_owned();
            device.set_up(AccountSource::Create { name }, None).await?;
        }
        Box::pin(add_device(&mac, &phone, scratch.0.join("room-phone"))).await?;
        let Befriended {
            person_bob,
            person_alice,
            bootstrap,
        } = Box::pin(befriend(&mac, &bob)).await?;
        mac.tend(ALICE).await?;
        bob.tend(BOB).await?;
        let world = Self {
            scratch,
            mac,
            phone,
            bob,
            person_bob,
            person_alice,
            bootstrap,
        };
        world.mac.wait_for_friend(&world.person_bob, BOB, 1).await?;
        world
            .phone
            .wait_for_friend(&world.person_bob, BOB, 1)
            .await?;
        world
            .bob
            .wait_for_friend(&world.person_alice, ALICE, 2)
            .await?;
        println!("friends");
        Ok(world)
    }

    async fn honest(&mut self) -> Result<()> {
        for device in [&self.mac, &self.phone, &self.bob] {
            device.quit().await;
        }
        // Nobody else is there to tell Bob anything.
        self.bob.relaunch().await?;
        self.bob
            .wait_for_friend(&self.person_alice, ALICE, 2)
            .await?;
        self.bob.tend(BOB_RENAMED).await?;
        for device in [&mut self.mac, &mut self.phone] {
            device.relaunch().await?;
            device
                .wait_for_friend(&self.person_bob, BOB_RENAMED, 1)
                .await?;
        }
        self.mac.tend(ALICE).await
    }

    async fn new_phone(&mut self) -> Result<()> {
        let lost = self.scratch.0.join("lost-phone.id");
        std::fs::write(&lost, hex(&device_id_at(&self.phone.dir)?))?;
        self.phone.quit().await;
        std::fs::remove_dir_all(&self.phone.dir)?;
        println!("{}: lost", self.phone.name);

        self.phone = Device::start("alice-new-phone", &self.scratch)?;
        Box::pin(add_device(
            &self.mac,
            &self.phone,
            self.scratch.0.join("room-new-phone"),
        ))
        .await?;
        self.phone.wait_for_friend(&self.person_bob, BOB, 1).await?;
        self.mac
            .wait_for("owed", &self.person_bob, |f| f.owed)
            .await?;
        // Any device of the account can tell him, the new one too.
        self.phone.tend(ALICE).await?;
        self.bob
            .wait_for_friend(&self.person_alice, ALICE, 3)
            .await?;

        let removing = RemoveDevice::alone(lost.clone());
        remove_device(
            &self.mac.service,
            &self.mac.dir,
            &removing,
            RekeyedTo::default(),
            Vec::new(),
        )
        .await?;
        self.take_up_moves().await?;
        for device in [&self.mac, &self.phone] {
            device.wait_for_friend(&self.person_bob, BOB, 1).await?;
        }
        self.mac.tend(ALICE).await?;
        self.bob
            .wait_for_friend(&self.person_alice, ALICE, 2)
            .await?;
        // The document is still where Bob writes.
        self.bob.tend(BOB_RENAMED).await?;
        for device in [&self.mac, &self.phone] {
            device
                .wait_for_friend(&self.person_bob, BOB_RENAMED, 1)
                .await?;
        }
        Ok(())
    }

    /// Alice's devices each take up the account's move, once told of it.
    async fn take_up_moves(&self) -> Result<()> {
        for device in [&self.mac, &self.phone] {
            device.take_up_move().await?;
        }
        Ok(())
    }

    async fn ended(&mut self) -> Result<()> {
        self.mac.end(&self.person_bob).await?;
        for device in [&self.mac, &self.phone] {
            device.wait_for_none(&self.person_bob).await?;
            println!(
                "{}: knows bob={}",
                device.name,
                yes(device.knows(&self.person_bob)?)
            );
        }
        self.bob
            .wait_for("told", &self.person_alice, |f| f.they_ended)
            .await?;
        self.bob.quit().await;
        self.bob.relaunch().await?;
        self.bob
            .wait_for("told", &self.person_alice, |f| f.they_ended)
            .await?;
        self.bob.end(&self.person_alice).await?;
        self.bob.wait_for_none(&self.person_alice).await?;

        // He stays gone when the fleet document moves.
        let phone = self.phone.dir.clone();
        let removing = RemoveDevice::alone(phone.clone());
        remove_device(
            &self.mac.service,
            &self.mac.dir,
            &removing,
            RekeyedTo::default(),
            Vec::new(),
        )
        .await?;
        self.mac.take_up_move().await?;
        self.mac.is_refused(&self.person_bob).await?;
        println!(
            "{}: knows bob={}",
            self.mac.name,
            yes(self.mac.knows(&self.person_bob)?)
        );
        Ok(())
    }

    async fn stranger(&mut self) -> Result<()> {
        let place = FriendshipBootstrap::decode(&self.bootstrap)
            .context("the friendship's place")?
            .place;
        let mallory = Party::start("mallory").await?;
        let doc = mallory
            .node
            .join_doc(
                String::from_utf8(place.ticket.to_vec())?,
                DownloadPolicy::Everything,
            )
            .await?;
        // Garbage under every key anyone has written, as many writers, and
        // then under her own.
        let entries = mallory.node.list_entries(doc.clone()).await?;
        ensure!(!entries.is_empty(), "mallory read no entries");
        for _ in 0..STRANGERS {
            for entry in &entries {
                mallory
                    .node
                    .set_entry(
                        doc.clone(),
                        entry.key.clone(),
                        entry.hash_hex.clone().into(),
                    )
                    .await?;
            }
            mallory.node.replace_author().await?;
        }
        for index in 0..FLOOD_ENTRIES {
            let key = format!("mallory-{index}").into_bytes();
            mallory
                .node
                .set_entry(doc.clone(), key, index.to_le_bytes().to_vec())
                .await?;
        }
        println!("mallory: wrote over the document");
        self.mac
            .wait_for("flooded", &self.person_bob, |f| {
                f.problems.contains(&SyncFriendshipProblem::TooManyEntries)
            })
            .await?;
        self.bob.tend(BOB_RENAMED).await?;
        for device in [&self.mac, &self.phone] {
            device
                .wait_for_friend(&self.person_bob, BOB_RENAMED, 1)
                .await?;
        }
        self.bob
            .wait_for_friend(&self.person_alice, ALICE, 2)
            .await?;
        self.mac
            .wait_for("went through it", &self.person_bob, |f| {
                f.problems.is_empty()
            })
            .await?;
        mallory.node.shutdown().await?;
        Ok(())
    }
}

pub async fn run(case: FriendsCase) -> Result<()> {
    let mut world = Box::pin(World::new()).await?;
    match case {
        FriendsCase::Honest => world.honest().await?,
        FriendsCase::NewPhone => Box::pin(world.new_phone()).await?,
        FriendsCase::Ended => Box::pin(world.ended()).await?,
        FriendsCase::Stranger => Box::pin(world.stranger()).await?,
    }
    for device in [&world.mac, &world.phone, &world.bob] {
        device.service.shutdown().await;
    }
    println!("done");
    Ok(())
}
