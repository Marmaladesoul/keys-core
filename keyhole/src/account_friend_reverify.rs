//! `account-friend-reverify`: who an account's People are verified by, as
//! its own devices come and go, through the sync service as a client drives
//! it.
//!
//! Alice's account has a Mac, a phone and, in some cases, an iPad. Bob and
//! the others are people with accounts of their own. A verification counts
//! while the device that made it is in the account, and a Person's id is
//! made from their keys: each case changes one of the two and says what
//! Alice's devices then read, over a relaunch wherever something is kept.
//!
//! Output is one `who: what` line per event, for scenarios to grep.

use anyhow::{Context, Result, bail, ensure};
use keys_account::friendship::{FriendshipBootstrap, FriendshipPlace};
use keys_ffi::{AccountFfiError, FleetPersonState, FleetRecordInput};

use crate::account::{RECOVERY_CODE_FILE, read};
use crate::account_friends::{ALICE, BOB, Befriended, Device, add_device, befriend, verify};
use crate::account_net::{SYNC_POLL, SYNC_WAIT};
use crate::account_pair::{self, FLEET_DOC_FILE, device_id_at};
use crate::pairing::{hex, kebab};
use crate::pairing_net::Scratch;
use crate::sync_account::AccountSource;
use crate::sync_serve::RemoveDevice;
use crate::sync_succession::{LostOrStolenArgs, RekeyedTo, lost_or_stolen, remove_device};

const CAROL: &str = "Carol";
const DAVE: &str = "Dave";
/// Whoever a device verified and wrote in Bob's place, or its name for him.
const OTHER: &str = "Not Bob";

#[derive(Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
pub enum ReverifyCase {
    /// The phone verified Bob and the Mac Carol. The Mac removes the phone,
    /// then verifies Bob itself.
    RemovedVerifier,
    /// The phone verified Bob. The Mac removes it, and an iPad added after is
    /// the first to verify him again.
    NewDevice,
    /// The phone and the Mac have both verified Bob. The Mac removes the
    /// phone.
    TwoVerifiers,
    /// The iPad verified Bob and is off while the Mac removes the phone.
    Asleep,
    /// The phone verified Carol and the Mac Bob. The Mac runs Lost or Stolen
    /// with the recovery code, keeping the iPad, then verifies Bob again.
    Lost,
    /// The phone, removed while it was off, verifies Dave before it hears of
    /// that, and the iPad reads it before it hears either.
    LateWord,
    /// Bob starts again with a new account, and Alice verifies him.
    NewAccount,
    /// The phone writes its word on someone else in the place of its word on
    /// Bob, and an iPad is added after.
    ChangedKeys,
    /// The Mac and the iPad have both verified Bob. With the iPad off, he and
    /// Alice end the friendship, verify each other again, and the Mac removes
    /// the phone.
    Remade,
}

/// Alice's devices, and who she knows.
struct World {
    /// Dropped last, with every directory in it.
    scratch: Scratch,
    mac: Device,
    phone: Device,
}

impl Device {
    /// Verifies the account of `other` in person and pins it under `name`:
    /// the name first, as a client writes them.
    async fn verifies(&self, other: &Self, name: &str) -> Result<Vec<u8>> {
        let verified = verify(self, other).await?;
        let person = self.pin_as(None, &verified.paired.type_session).await?;
        self.names(&person, name).await?;
        println!("{}: verified {name}", self.name);
        Ok(person)
    }

    async fn names(&self, person: &[u8], name: &str) -> Result<()> {
        let named = FleetRecordInput::PersonName {
            person_id: person.to_vec(),
            name: name.to_owned(),
        };
        Ok(self.service.write_fleet(named).await?)
    }

    /// What this device reads of `person`: their state, name and the device
    /// that verified them, if one of `devices`.
    fn reads(&self, person: &[u8], devices: &[&Self]) -> Result<String> {
        let Some(known) = self.people()?.person(person.to_vec())? else {
            return Ok("gone".to_owned());
        };
        let (state, pin) = match known.state {
            FleetPersonState::Connected { pin } => ("connected", pin),
            FleetPersonState::VerifyAgain { pin } => ("verify-again", pin),
            _ => return Ok("invited".to_owned()),
        };
        let mut by = "unknown";
        for device in devices {
            if device_id_at(&device.dir)? == pin.verified_by {
                by = device.name;
            }
        }
        Ok(format!(
            "{state} name={} verified-by={by}",
            known.name.as_deref().unwrap_or("none")
        ))
    }

    /// Waits until this device reads `person` as `expected`, then prints it.
    async fn wait_to_read(
        &self,
        who: &str,
        person: &[u8],
        devices: &[&Self],
        expected: &str,
    ) -> Result<()> {
        let deadline = tokio::time::Instant::now() + SYNC_WAIT;
        loop {
            let seen = self.reads(person, devices);
            if seen.as_deref().is_ok_and(|seen| seen == expected) {
                println!("{}: reads {who} {expected}", self.name);
                return Ok(());
            }
            ensure!(
                tokio::time::Instant::now() < deadline,
                "{}: never read {who} as {expected}; last: {seen:?}",
                self.name
            );
            tokio::time::sleep(SYNC_POLL).await;
        }
    }

    async fn removes(&self, other: &Self) -> Result<()> {
        let removing = RemoveDevice::alone(other.dir.clone());
        remove_device(
            &self.service,
            &self.dir,
            &removing,
            RekeyedTo::default(),
            Vec::new(),
        )
        .await?;
        println!("{}: removed {}", self.name, other.name);
        self.take_up_move().await
    }

    /// Quits and starts again, reading what its stores kept.
    async fn reopen(&mut self) -> Result<()> {
        self.quit().await;
        self.relaunch().await
    }
}

impl World {
    async fn new() -> Result<Self> {
        let scratch = Scratch::new("reverify")?;
        let mac = person("alice-mac", &scratch).await?;
        let phone = Device::start("alice-phone", &scratch)?;
        Box::pin(add_device(&mac, &phone, scratch.0.join("room-phone"))).await?;
        Ok(Self {
            scratch,
            mac,
            phone,
        })
    }

    async fn add_ipad(&self) -> Result<Device> {
        let ipad = Device::start("alice-ipad", &self.scratch)?;
        let room = self.scratch.0.join("room-ipad");
        Box::pin(add_device(&self.mac, &ipad, room)).await?;
        Ok(ipad)
    }

    async fn removed_verifier(&mut self) -> Result<()> {
        let bob = person("bob", &self.scratch).await?;
        let carol = person("carol", &self.scratch).await?;
        let Befriended { person_bob, .. } = Box::pin(befriend(&self.phone, &bob)).await?;
        self.phone.names(&person_bob, BOB).await?;
        self.phone.tend(ALICE).await?;
        bob.tend(BOB).await?;
        let person_carol = Box::pin(self.mac.verifies(&carol, CAROL)).await?;
        self.mac.wait_for_friend(&person_bob, BOB, 1).await?;
        let by_phone = "connected name=Bob verified-by=alice-phone";
        self.mac
            .wait_to_read("bob", &person_bob, &[&self.phone], by_phone)
            .await?;

        self.phone.quit().await;
        self.mac.removes(&self.phone).await?;
        self.mac.reopen().await?;
        let again = "verify-again name=Bob verified-by=alice-phone";
        self.mac
            .wait_to_read("bob", &person_bob, &[&self.phone], again)
            .await?;
        let carol_stays = "connected name=Carol verified-by=alice-mac";
        self.mac
            .wait_to_read("carol", &person_carol, &[&self.mac], carol_stays)
            .await?;

        let same = Box::pin(self.mac.verifies(&bob, BOB)).await?;
        ensure!(same == person_bob, "the same keys gave another Person");
        println!("alice-mac: the same person");
        self.mac.tend(ALICE).await?;
        self.mac.reopen().await?;
        let by_mac = "connected name=Bob verified-by=alice-mac";
        self.mac
            .wait_to_read("bob", &person_bob, &[&self.mac], by_mac)
            .await?;
        // In the document they had: Bob was never asked for anything.
        self.mac.wait_for_friend(&person_bob, BOB, 1).await?;
        bob.quit().await;
        carol.quit().await;
        Ok(())
    }

    async fn new_device(&mut self) -> Result<()> {
        let bob = person("bob", &self.scratch).await?;
        let Befriended { person_bob, .. } = Box::pin(befriend(&self.phone, &bob)).await?;
        self.phone.names(&person_bob, BOB).await?;
        self.phone.tend(ALICE).await?;
        bob.tend(BOB).await?;
        self.mac.wait_for_friend(&person_bob, BOB, 1).await?;
        self.phone.quit().await;
        self.mac.removes(&self.phone).await?;

        let ipad = self.add_ipad().await?;
        let again = "verify-again name=Bob verified-by=alice-phone";
        ipad.wait_to_read("bob", &person_bob, &[&self.phone], again)
            .await?;
        let same = Box::pin(ipad.verifies(&bob, BOB)).await?;
        ensure!(same == person_bob, "the same keys gave another Person");
        // The Mac has the friendship, so the iPad makes no other.
        ipad.is_refused(&person_bob).await?;
        self.mac.wait_for_friend(&person_bob, BOB, 1).await?;
        self.mac.tend(ALICE).await?;
        ipad.wait_for_friend(&person_bob, BOB, 1).await?;
        ipad.quit().await;
        bob.quit().await;
        Ok(())
    }

    async fn two_verifiers(&mut self) -> Result<()> {
        let bob = person("bob", &self.scratch).await?;
        let Befriended { person_bob, .. } = Box::pin(befriend(&self.phone, &bob)).await?;
        bob.tend(BOB).await?;
        // Read first, so the Mac's word is on the same Person.
        let by_phone = "connected name=none verified-by=alice-phone";
        self.mac
            .wait_to_read("bob", &person_bob, &[&self.phone], by_phone)
            .await?;
        self.mac.wait_for_friend(&person_bob, BOB, 1).await?;
        let same = Box::pin(self.mac.verifies(&bob, BOB)).await?;
        ensure!(same == person_bob, "the same keys gave another Person");
        self.phone.quit().await;
        self.mac.removes(&self.phone).await?;
        self.mac.tend(ALICE).await?;
        self.mac.reopen().await?;
        let by_mac = "connected name=Bob verified-by=alice-mac";
        self.mac
            .wait_to_read("bob", &person_bob, &[&self.mac], by_mac)
            .await?;
        self.mac.wait_for_friend(&person_bob, BOB, 1).await?;
        bob.quit().await;
        Ok(())
    }

    async fn asleep(&mut self) -> Result<()> {
        let mut ipad = self.add_ipad().await?;
        let bob = person("bob", &self.scratch).await?;
        let person_bob = Box::pin(ipad.verifies(&bob, BOB)).await?;
        let by_ipad = "connected name=Bob verified-by=alice-ipad";
        self.mac
            .wait_to_read("bob", &person_bob, &[&ipad], by_ipad)
            .await?;
        ipad.quit().await;
        self.phone.quit().await;
        self.mac.removes(&self.phone).await?;
        self.mac.reopen().await?;
        self.mac
            .wait_to_read("bob", &person_bob, &[&ipad], by_ipad)
            .await?;
        ipad.relaunch().await?;
        ipad.take_up_move().await?;
        ipad.wait_to_read("bob", &person_bob, &[&ipad], by_ipad)
            .await?;
        ipad.quit().await;
        bob.quit().await;
        Ok(())
    }

    async fn lost(&mut self) -> Result<()> {
        let mut ipad = self.add_ipad().await?;
        let bob = person("bob", &self.scratch).await?;
        let carol = person("carol", &self.scratch).await?;
        let Befriended { person_bob, .. } = Box::pin(befriend(&self.mac, &bob)).await?;
        self.mac.names(&person_bob, BOB).await?;
        self.mac.tend(ALICE).await?;
        bob.tend(BOB).await?;
        self.mac.wait_for_friend(&person_bob, BOB, 1).await?;
        let person_carol = Box::pin(self.phone.verifies(&carol, CAROL)).await?;
        let by_phone = "connected name=Carol verified-by=alice-phone";
        for device in [&self.mac, &ipad] {
            device
                .wait_to_read("carol", &person_carol, &[&self.phone], by_phone)
                .await?;
        }
        self.phone.quit().await;
        let args = LostOrStolenArgs {
            keep: vec![ipad.dir.clone()],
            recovery_code: Some(self.mac.dir.join(RECOVERY_CODE_FILE)),
            new_recovery_code: None,
            rekey: false,
            leave_out: Vec::new(),
        };
        lost_or_stolen(&self.mac.service, &self.mac.dir, "", &args, None).await?;
        for device in [&self.mac, &ipad] {
            device.take_up_move().await?;
        }
        let by_mac = "connected name=Bob verified-by=alice-mac";
        for device in [&mut self.mac, &mut ipad] {
            device.reopen().await?;
        }
        for device in [&self.mac, &ipad] {
            device
                .wait_to_read("bob", &person_bob, &[&self.mac], by_mac)
                .await?;
            device
                .wait_to_read("carol", &person_carol, &[], "gone")
                .await?;
        }
        // He knows the account by its old keys, so nothing there reads as his
        // any more, and nothing is waited for: they start over.
        self.mac.tend(ALICE).await?;
        let verified = Box::pin(verify(&self.mac, &bob)).await?;
        let session = &verified.paired.type_session;
        self.mac.pin_as(Some(&person_bob), session).await?;
        self.mac.is_refused(&person_bob).await?;
        ipad.quit().await;
        bob.quit().await;
        carol.quit().await;
        Ok(())
    }

    async fn late_word(&mut self) -> Result<()> {
        let mut ipad = self.add_ipad().await?;
        self.phone.quit().await;
        ipad.quit().await;
        self.mac.removes(&self.phone).await?;
        self.mac.quit().await;

        // Neither has heard: only each other is there.
        self.phone.relaunch().await?;
        ipad.relaunch().await?;
        let dave = person("dave", &self.scratch).await?;
        let person_dave = Box::pin(self.phone.verifies(&dave, DAVE)).await?;
        let by_phone = "connected name=Dave verified-by=alice-phone";
        ipad.wait_to_read("dave", &person_dave, &[&self.phone], by_phone)
            .await?;

        self.mac.relaunch().await?;
        ipad.take_up_move().await?;
        // Something the Mac writes after reaches the iPad, so what it had to
        // say of Dave would have reached the Mac too.
        let carol = person("carol", &self.scratch).await?;
        for (writer, reader) in [(&self.mac, &ipad), (&ipad, &self.mac)] {
            let person_carol = Box::pin(writer.verifies(&carol, CAROL)).await?;
            let by_writer = format!("connected name=Carol verified-by={}", writer.name);
            reader
                .wait_to_read("carol", &person_carol, &[writer], &by_writer)
                .await?;
        }
        for device in [&self.mac, &ipad] {
            device
                .wait_to_read("dave", &person_dave, &[], "gone")
                .await?;
        }
        ipad.quit().await;
        carol.quit().await;
        dave.quit().await;
        Ok(())
    }

    async fn new_account(&mut self) -> Result<()> {
        let bob = person("bob", &self.scratch).await?;
        let Befriended { person_bob, .. } = Box::pin(befriend(&self.mac, &bob)).await?;
        self.mac.names(&person_bob, BOB).await?;
        let by_mac = "connected name=Bob verified-by=alice-mac";
        self.mac
            .wait_to_read("bob", &person_bob, &[&self.mac], by_mac)
            .await?;
        bob.quit().await;

        let bob_anew = person("bob-anew", &self.scratch).await?;
        let verified = Box::pin(verify(&self.mac, &bob_anew)).await?;
        let session = &verified.paired.type_session;
        match self.mac.pin_as(Some(&person_bob), session).await {
            Ok(_) => bail!("other keys were pinned as Bob's"),
            Err(error) => println!(
                "alice-mac: pin refused reason={}",
                kebab(&format!("{:?}", error.downcast::<AccountFfiError>()?))
            ),
        }
        self.mac
            .wait_to_read("bob", &person_bob, &[&self.mac], by_mac)
            .await?;

        // Alice replaces him.
        self.mac.end(&person_bob).await?;
        let person_anew = self.mac.pin_as(None, session).await?;
        self.mac.names(&person_anew, BOB).await?;
        self.mac.reopen().await?;
        for device in [&self.mac, &self.phone] {
            device
                .wait_to_read("bob-anew", &person_anew, &[&self.mac], by_mac)
                .await?;
            device.wait_to_read("bob", &person_bob, &[], "gone").await?;
        }
        bob_anew.quit().await;
        Ok(())
    }

    async fn changed_keys(&mut self) -> Result<()> {
        let bob = person("bob", &self.scratch).await?;
        let other = person("other", &self.scratch).await?;
        let person_bob = Box::pin(self.mac.verifies(&bob, BOB)).await?;
        let by_mac = "connected name=Bob verified-by=alice-mac";
        self.phone
            .wait_to_read("bob", &person_bob, &[&self.mac], by_mac)
            .await?;

        for whom in [&bob, &other] {
            let verified = Box::pin(verify(&self.phone, whom)).await?;
            let session = &verified.paired.type_session;
            self.phone.pin_as(None, session).await?;
        }
        self.phone.quit().await;
        put_last_in_place_of_the_one_before(&self.phone).await?;
        println!("alice-phone: wrote its word on another as its word on bob");
        self.phone.relaunch().await?;

        // Someone it names after shows that what came before arrived.
        let marker = Box::pin(self.phone.verifies(&other, OTHER)).await?;
        let by_phone = "connected name=Not Bob verified-by=alice-phone";
        let ipad = self.add_ipad().await?;
        self.mac.reopen().await?;
        for device in [&self.mac, &ipad] {
            device
                .wait_to_read("other", &marker, &[&self.phone], by_phone)
                .await?;
            device
                .wait_to_read("bob", &person_bob, &[&self.mac], by_mac)
                .await?;
            device.wait_for_refusal().await?;
        }
        ipad.quit().await;
        bob.quit().await;
        other.quit().await;
        Ok(())
    }

    async fn remade(&mut self) -> Result<()> {
        let mut ipad = self.add_ipad().await?;
        let bob = person("bob", &self.scratch).await?;
        let first = Box::pin(befriend(&self.mac, &bob)).await?;
        self.mac.names(&first.person_bob, BOB).await?;
        self.mac.tend(ALICE).await?;
        bob.tend(BOB).await?;
        ipad.wait_for_friend(&first.person_bob, BOB, 1).await?;
        // Under a name of its own, the last thing it writes before it is off.
        let same = Box::pin(ipad.verifies(&bob, OTHER)).await?;
        ensure!(
            same == first.person_bob,
            "the same keys gave another Person"
        );
        let by_ipad = "connected name=Not Bob verified-by=alice-ipad";
        self.mac
            .wait_to_read("bob", &first.person_bob, &[&ipad], by_ipad)
            .await?;
        ipad.quit().await;

        self.mac.end(&first.person_bob).await?;
        self.mac.wait_for_none(&first.person_bob).await?;
        bob.end(&first.person_alice).await?;
        bob.wait_for_none(&first.person_alice).await?;
        let anew = Box::pin(befriend(&self.mac, &bob)).await?;
        ensure!(
            anew.person_bob != first.person_bob && anew.person_alice != first.person_alice,
            "a Person removed came back under the same id"
        );
        let (was, is) = (place_in(&first)?, place_in(&anew)?);
        ensure!(
            was.doc_id != is.doc_id && *was.ticket != *is.ticket,
            "the friendship was made in the document it had"
        );
        println!("alice-mac: another person in another document");
        self.mac.names(&anew.person_bob, BOB).await?;
        self.mac.tend(ALICE).await?;
        bob.tend(BOB).await?;

        self.phone.quit().await;
        self.mac.removes(&self.phone).await?;
        ipad.relaunch().await?;
        ipad.take_up_move().await?;
        for device in [&mut self.mac, &mut ipad] {
            device.reopen().await?;
        }
        let by_mac = "connected name=Bob verified-by=alice-mac";
        for device in [&self.mac, &ipad] {
            device
                .wait_to_read("bob-anew", &anew.person_bob, &[&self.mac], by_mac)
                .await?;
            device
                .wait_to_read("bob", &first.person_bob, &[], "gone")
                .await?;
            device.wait_for_none(&first.person_bob).await?;
            device.wait_for_friend(&anew.person_bob, BOB, 1).await?;
        }
        ipad.quit().await;
        bob.quit().await;
        Ok(())
    }
}

/// Where the friendship `made` is.
fn place_in(made: &Befriended) -> Result<FriendshipPlace> {
    let bootstrap = FriendshipBootstrap::decode(&made.bootstrap);
    Ok(bootstrap.context("the friendship's place")?.place)
}

/// Writes the value of the last entry `device`, which isn't running, wrote to
/// its fleet document in the place of the one it wrote before.
async fn put_last_in_place_of_the_one_before(device: &Device) -> Result<()> {
    let stopped = account_pair::Device::open(&device.dir, device.name).await?;
    let doc = String::from_utf8(read(&device.dir, FLEET_DOC_FILE)?)?;
    stopped.node.open_existing_doc(doc.clone()).await?;
    let mut own = stopped.node.list_entries(doc.clone()).await?;
    let author = hex(&stopped.author);
    own.retain(|entry| entry.author == author);
    own.sort_by_key(|entry| entry.timestamp_micros);
    let [.., before, last] = own.as_slice() else {
        bail!("{} wrote fewer than two entries", device.name);
    };
    ensure!(
        before.size_bytes == last.size_bytes,
        "the last two entries aren't both pins"
    );
    let value = stopped
        .node
        .fetch_blob(doc.clone(), last.hash_hex.clone(), last.size_bytes)
        .await?;
    stopped
        .node
        .set_entry(doc, before.key.clone(), value)
        .await?;
    stopped.node.shutdown().await?;
    Ok(())
}

impl Device {
    /// Waits until this device reads an entry and refuses it, then prints
    /// why.
    async fn wait_for_refusal(&self) -> Result<()> {
        let deadline = tokio::time::Instant::now() + SYNC_WAIT;
        loop {
            let read = self.service.account_status().read;
            if let Some(refused) = read.as_ref().and_then(|read| read.refused.first()) {
                let reason = kebab(&format!("{:?}", refused.reason));
                println!("{}: refused reason={reason}", self.name);
                return Ok(());
            }
            ensure!(
                tokio::time::Instant::now() < deadline,
                "{}: never refused an entry",
                self.name
            );
            tokio::time::sleep(SYNC_POLL).await;
        }
    }
}

/// A device with an account of its own.
async fn person(name: &'static str, scratch: &Scratch) -> Result<Device> {
    let device = Device::start(name, scratch)?;
    let source = AccountSource::Create {
        name: name.to_owned(),
    };
    device.set_up(source, None).await?;
    Ok(device)
}

pub async fn run(case: ReverifyCase) -> Result<()> {
    let mut world = Box::pin(World::new()).await?;
    match case {
        ReverifyCase::RemovedVerifier => Box::pin(world.removed_verifier()).await?,
        ReverifyCase::NewDevice => Box::pin(world.new_device()).await?,
        ReverifyCase::TwoVerifiers => Box::pin(world.two_verifiers()).await?,
        ReverifyCase::Asleep => Box::pin(world.asleep()).await?,
        ReverifyCase::Lost => Box::pin(world.lost()).await?,
        ReverifyCase::LateWord => Box::pin(world.late_word()).await?,
        ReverifyCase::NewAccount => Box::pin(world.new_account()).await?,
        ReverifyCase::ChangedKeys => Box::pin(world.changed_keys()).await?,
        ReverifyCase::Remade => Box::pin(world.remade()).await?,
    }
    for device in [&world.mac, &world.phone] {
        device.service.shutdown().await;
    }
    println!("done");
    Ok(())
}
