//! The actor's part in the account's friendships ([`crate::friends`]):
//! which document each is on, its session, and making, joining, tending and
//! ending one.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use keys_account::DeviceEnrolment;
use keys_account::fleet::{
    DeviceId, FleetPerson, FleetRead, FriendshipLink, PersonId, PersonPin, PersonRemoved,
    PersonState, RemovedPerson,
};
use keys_account::friendship::{
    FriendRecord, FriendSide, Friendship, FriendshipPlace, FriendshipRead,
};
use keys_pairing::verified_once::VerifiedOnce;
use keys_pairing::{AccountKeys, AccountPublicKeys};
use tokio::sync::oneshot;
use tokio::time::Instant;
use zeroize::Zeroizing;

use super::moving::LetGo;
use super::{AccountRecord, Actor, Input, OwnWrites, Reply, SealedFleetWrite, answer};
use crate::budget::backoff;
use crate::config::LISTING_REST_FACTOR;
use crate::fleet::{Allowances, Fetching, ReadFailure};
use crate::friends::{
    self, FriendDoc, FriendReadInput, FriendReadOutcome, FriendshipPhase, FriendshipProblem,
    FriendshipRefused, FriendshipStatus, PersonEnded, ReadAgain, Sweep, Tended,
};
use crate::ids::{AuthorId, DocId, NodeId};
use crate::service::VerbError;
use crate::state_file::{FriendshipRecord, FriendshipState, MAX_FRIENDSHIPS};
use crate::transport::{Transport, TransportBinder, TransportError};

/// How many devices write each removal of a Person, so one device's store
/// can't suppress it.
const REMOVAL_WRITERS: usize = 2;

/// The account's friendships on this device.
#[derive(Default)]
pub(super) struct Friends {
    holding: friends::HoldingPlaces,
    /// A session for each friendship the fleet links and this device
    /// follows, and each ended one it still serves.
    sessions: BTreeMap<PersonId, Session>,
    /// Links the fleet document has that this device doesn't follow.
    unfollowed: BTreeMap<PersonId, FriendshipPhase>,
    /// Where the friendships are that this device made or joined itself
    /// since it named the account, whether or not a fleet read has their
    /// links yet. Never one only the fleet gave: whoever writes a link
    /// chooses its place.
    placed: BTreeMap<PersonId, FriendshipPlace>,
    /// The keys this device pinned for each Person since it named the
    /// account: what its own verifications gave, whatever pin the fleet
    /// document says counts.
    pinned: BTreeMap<PersonId, AccountPublicKeys>,
    /// People whose friendship is being made or joined.
    arriving: BTreeSet<PersonId>,
}

type IdentityKey = [u8; keys_pairing::keys::SIGNING_PUBLIC_KEY_BYTES];

/// What a session's document is open for.
enum Purpose {
    Read(Box<FriendDoc>),
    /// Ended: only served. What the last read here wanted is fetched, so
    /// this device can serve the end; `None` if there was none this run.
    Serve(Option<Arc<FriendshipRead>>),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SessionPhase {
    Closed,
    Opening,
    Open,
    Waiting { retry_at: Instant },
}

struct Session {
    doc: DocId,
    purpose: Purpose,
    phase: SessionPhase,
    /// An open or a read is in flight.
    busy: bool,
    /// The document may have changed since the last read.
    dirty: bool,
    /// Results for any other are stale.
    generation: u64,
    attempt: u32,
    read_retry_at: Option<Instant>,
    read_not_before: Option<Instant>,
    read: Option<Arc<FriendshipRead>>,
    /// How far reads have gone through the writers this device doesn't know.
    sweep: Sweep,
    problems: BTreeSet<FriendshipProblem>,
    last_read_ms: Option<u64>,
    /// This device's writes there, as [`super::AccountSlot::own_writes`]
    /// says of the fleet's.
    own_writes: OwnWrites,
    /// Held by each write under way.
    writes: Arc<()>,
    /// Its fetches and their allowances, from read to read and on to
    /// serving it once it ends.
    fetching: Arc<tokio::sync::Mutex<Fetching>>,
    /// Its fetches under way began on a node that is gone: the next read
    /// ends them, but keeps the allowances.
    fetches_stale: bool,
    /// The signatures its reads have found good. In memory only, dropped
    /// with the session.
    verified: Arc<Mutex<VerifiedOnce>>,
}

impl Session {
    fn new(doc: DocId, purpose: Purpose, generation: u64) -> Self {
        Self {
            doc,
            purpose,
            phase: SessionPhase::Closed,
            busy: false,
            dirty: true,
            generation,
            attempt: 0,
            read_retry_at: None,
            read_not_before: None,
            read: None,
            sweep: Sweep::default(),
            problems: BTreeSet::new(),
            last_read_ms: None,
            // The first read lists whatever an earlier run wrote.
            own_writes: OwnWrites::Read,
            writes: Arc::default(),
            fetching: Arc::new(tokio::sync::Mutex::new(Fetching::friendship())),
            fetches_stale: false,
            verified: Arc::default(),
        }
    }

    /// Whether it reads a friendship of these two identities.
    fn is_between(&self, ours: &IdentityKey, theirs: &IdentityKey) -> bool {
        matches!(&self.purpose, Purpose::Read(friend)
            if friend.friendship.ours() == ours && friend.friendship.theirs() == theirs)
    }

    fn back_off(&mut self, tunables: &crate::config::Tunables) -> Instant {
        let delay = backoff(tunables, self.attempt, &self.doc.0);
        self.attempt = self.attempt.saturating_add(1);
        Instant::now() + delay
    }

    fn status(&self, person: PersonId, owed: bool) -> FriendshipStatus {
        FriendshipStatus {
            person,
            phase: match self.phase {
                SessionPhase::Closed | SessionPhase::Opening => FriendshipPhase::Opening,
                SessionPhase::Open => FriendshipPhase::Open,
                SessionPhase::Waiting { .. } => FriendshipPhase::Waiting,
            },
            read: self.read.clone(),
            owed,
            problems: self.problems.iter().copied().collect(),
            last_read_ms: self.last_read_ms,
        }
    }
}

/// A friendship made or joined, for the actor to record and link.
pub(crate) struct Arrived {
    person: PersonId,
    account: Arc<AccountKeys>,
    place: Result<FriendshipPlace, VerbError>,
    reply: Reply<FriendshipPlace>,
}

impl<B: TransportBinder> Actor<B> {
    // ---- documents -------------------------------------------------------

    fn friendship_records(&self) -> impl Iterator<Item = (&PersonId, &FriendshipRecord)> {
        self.state.fleet.iter().flat_map(|f| f.friendships.iter())
    }

    /// Every friendship's document.
    pub(super) fn friendship_docs(&self) -> impl Iterator<Item = DocId> + '_ {
        self.friendship_records().map(|(_, r)| r.doc)
    }

    pub(super) fn is_a_friendships(&self, doc: DocId) -> bool {
        self.friendship_docs().any(|d| d == doc)
    }

    /// Whether a friendship is being made or joined, its document held by
    /// nothing yet.
    pub(super) fn friendship_arriving(&self) -> bool {
        !self.friends.arriving.is_empty()
    }

    /// Ends every session, for another account named or none. Their
    /// documents are the caller's to let go of.
    pub(super) fn forget_friend_sessions(&mut self) {
        self.friends.sessions.clear();
        self.friends.unfollowed.clear();
        self.friends.placed.clear();
        self.friends.pinned.clear();
    }

    /// This device pins a Person it has verified.
    pub(super) fn person_pinned(&mut self, pin: &PersonPin) {
        self.friends
            .pinned
            .insert(pin.person_id(), pin.keys().clone());
    }

    /// Every session starts over on the next node.
    pub(super) fn reset_friend_sessions(&mut self, generation: u64) {
        for session in self.friends.sessions.values_mut() {
            session.generation = generation;
            session.phase = SessionPhase::Closed;
            session.busy = false;
            session.dirty = true;
            session.fetches_stale = true;
        }
    }

    pub(super) fn dirty_friend_sessions(&mut self) {
        for session in self.friends.sessions.values_mut() {
            session.dirty = true;
        }
    }

    /// Notes that `doc` may have changed, if it is a friendship's.
    pub(super) fn friendship_changed(&mut self, doc: DocId) -> bool {
        let session = self.friends.sessions.values_mut().find(|s| s.doc == doc);
        session.is_some_and(|session| {
            session.dirty = true;
            true
        })
    }

    pub(super) fn friendship_wakes(&self) -> Vec<Instant> {
        let now = Instant::now();
        let mut wakes = Vec::new();
        for session in self.friends.sessions.values() {
            if let SessionPhase::Waiting { retry_at } = session.phase {
                wakes.push(retry_at);
            }
            wakes.extend(session.read_retry_at);
            if session.dirty {
                wakes.extend(session.read_not_before);
            }
        }
        wakes.extend(
            self.friendship_records()
                .filter_map(|(_, r)| match r.state {
                    FriendshipState::Ended { at_ms } => Some(now + self.serve_ended_for(at_ms)?),
                    FriendshipState::Kept(_) => None,
                }),
        );
        wakes
    }

    /// How much longer a friendship that ended at `at_ms` is served; `None`
    /// once it isn't.
    fn serve_ended_for(&self, at_ms: u64) -> Option<Duration> {
        let window = self.config.tunables.ended_friendship_serve_window;
        let window_ms = u64::try_from(window.as_millis()).unwrap_or(u64::MAX);
        let now = self.now_ms();
        let ends = at_ms.saturating_add(window_ms);
        (ends > now).then(|| Duration::from_millis(ends - now))
    }

    // ---- the reconcile ---------------------------------------------------

    pub(super) fn reconcile_friends(&mut self, now: Instant) {
        let bound = self.bound();
        if let Some((transport, _)) = &bound {
            self.follow_friendships(transport);
        }
        self.drop_served_friendships();
        let Some((transport, _)) = bound else {
            return;
        };
        let people: Vec<PersonId> = self.friends.sessions.keys().copied().collect();
        for person in people {
            let Some(session) = self.friends.sessions.get(&person) else {
                continue;
            };
            if session.busy {
                continue;
            }
            match session.phase {
                SessionPhase::Closed => self.open_friendship(person, Arc::clone(&transport)),
                SessionPhase::Waiting { retry_at } if retry_at <= now => {
                    self.open_friendship(person, Arc::clone(&transport));
                }
                SessionPhase::Open
                    if (session.dirty || session.read_retry_at.is_some_and(|at| at <= now))
                        && session.read_not_before.is_none_or(|at| at <= now) =>
                {
                    self.read_friendship(person, Arc::clone(&transport), now);
                }
                SessionPhase::Open | SessionPhase::Opening | SessionPhase::Waiting { .. } => {}
            }
        }
    }

    /// Makes the sessions what the latest fleet read says: one for each
    /// friendship it links that this device follows, and for each it ended.
    fn follow_friendships(&mut self, transport: &B::Transport) {
        let Some(account) = &self.account else {
            return;
        };
        let Some((read, _)) = &account.read else {
            return;
        };
        let read = Arc::clone(read);
        let ours = account.config.identity;
        let before = std::mem::take(&mut self.friends.unfollowed);
        let mut verified = BTreeSet::new();
        for person in &read.view.people.people {
            let PersonState::Connected(pin) = &person.state else {
                continue;
            };
            let id = person.person_id;
            verified.insert(id);
            let Some(place) = self.place_of(person) else {
                continue;
            };
            // Ended, and this read lacks the removal: it stays ended.
            if self.recorded_doc(&id).is_some() && !self.keeps(&id) {
                continue;
            }
            let theirs = pin.keys().identity;
            if let Err(phase) = self.take_up_place(&id, place, transport) {
                self.friends.unfollowed.insert(id, phase);
                // One already going, on the place this device keeps to, goes
                // on: that link takes nothing from it. Only the fleet's link
                // has the key, so the next run can't open it again.
                if let Some(session) = self.friends.sessions.get(&id)
                    && !session.is_between(&ours, &theirs)
                {
                    self.friends.sessions.remove(&id);
                }
                continue;
            }
            let friendship = Friendship::new(&ours, &theirs);
            let same = self.friends.sessions.get(&id).is_some_and(|s| {
                matches!(&s.purpose, Purpose::Read(friend)
                    if friend.friendship == friendship && friend.place == *place)
            });
            if !same {
                let generation = self.next_generation();
                let friend = FriendDoc {
                    friendship,
                    place: place.clone(),
                };
                self.friends.sessions.insert(
                    id,
                    Session::new(friend.doc(), Purpose::Read(Box::new(friend)), generation),
                );
                self.account_version += 1;
            }
        }
        if self.friends.unfollowed != before {
            self.account_version += 1;
        }
        for removed in &read.view.people.removed {
            self.stop_reading(&removed.removal.person_id());
        }
        self.forget_those_gone(&read);
        self.serve_ended();
        // Paused until a current device has verified them: the document stays
        // on record.
        let before = self.friends.sessions.len();
        self.friends.sessions.retain(|person, session| {
            verified.contains(person) || matches!(session.purpose, Purpose::Serve(_))
        });
        if self.friends.sessions.len() != before {
            self.account_version += 1;
        }
    }

    /// Where `person`'s friendship is: the place a current device's link
    /// gives, or the one a device no longer in the account left, if this
    /// device has the friendship there on record already.
    fn place_of<'p>(&self, person: &'p FleetPerson) -> Option<&'p FriendshipPlace> {
        if let Some(link) = &person.friendship {
            return Some(link.place());
        }
        let left = person.left_link.as_ref()?.place();
        let fleet = self.state.fleet.as_ref()?;
        let recorded = fleet.friendships.get(&person.person_id)?;
        (left.fingerprint() == recorded.place).then_some(left)
    }

    /// Whether `person` has a friendship that only a device no longer in the
    /// account linked, and this one can't tell is theirs. Their own devices
    /// keep to it, so a second one would reach nobody.
    fn is_left_elsewhere(&self, person: &PersonId) -> bool {
        let read = self.account.as_ref().and_then(|a| a.read.as_ref());
        read.and_then(|(read, _)| read.view.people.person(person))
            .is_some_and(|p| p.left_link.is_some())
    }

    /// Forgets the friendship of each Person the account's document has
    /// nothing of, once the document it moved here from is no longer served:
    /// their removal was read by whichever device moved it, and not brought
    /// over. Should they be there after all, a link to it is taken up as a
    /// new device's is.
    fn forget_those_gone(&mut self, read: &FleetRead) {
        let moved = (self.state.fleet.as_ref()).is_some_and(|f| f.took_up_at_ms.is_some());
        if !moved || self.serve_window_left().is_some() || self.complete_read().is_none() {
            return;
        }
        let people = &read.view.people.people;
        let gone: Vec<(PersonId, DocId)> = self
            .friendship_records()
            .filter(|(person, r)| {
                matches!(r.state, FriendshipState::Kept(_))
                    && !people.iter().any(|p| p.person_id == **person)
            })
            .map(|(person, r)| (*person, r.doc))
            .collect();
        for (person, doc) in gone {
            self.forget_friendship(&person, doc);
        }
    }

    /// Forgets `person`'s friendship and deletes its document, which needs
    /// the node.
    fn forget_friendship(&mut self, person: &PersonId, doc: DocId) {
        self.friends.placed.remove(person);
        self.friends.sessions.remove(person);
        if let Some(fleet) = self.state.fleet.as_mut() {
            fleet.friendships.remove(person);
        }
        self.state_changed();
        self.let_go_of(doc, LetGo::Drop);
    }

    /// Takes up the place a link gives, if this device follows it there:
    /// `Err` says why not.
    fn take_up_place(
        &mut self,
        person: &PersonId,
        place: &FriendshipPlace,
        transport: &B::Transport,
    ) -> Result<(), FriendshipPhase> {
        let doc = DocId(place.doc_id);
        let known = self
            .state
            .fleet
            .as_ref()
            .and_then(|f| f.friendships.get(person));
        if let Some(record) = known {
            return if record.place == place.fingerprint() {
                Ok(())
            } else {
                Err(FriendshipPhase::Elsewhere)
            };
        }
        // Whoever writes a link chooses the document: never one of a vault,
        // the fleet or another friendship, and only with a ticket for it,
        // without which nothing could ever be read there.
        if place.epoch != 0
            || self.doc_taken(doc)
            || transport.write_ticket_document(&place.ticket) != Some(doc)
        {
            return Err(FriendshipPhase::Elsewhere);
        }
        if self.no_room_for(person) {
            return Err(FriendshipPhase::NoRoom);
        }
        self.record_friendship(*person, place);
        Ok(())
    }

    /// Whether `doc` is already some vault's, the account's, or a
    /// friendship's: a vault's this device doesn't sync too, as it may yet.
    pub(super) fn doc_taken(&self, doc: DocId) -> bool {
        let read = self.account.as_ref().and_then(|a| a.read.as_ref());
        self.still_wanted(doc)
            || read.is_some_and(|(read, _)| read.view.vaults.iter().any(|v| v.doc_id == doc.0))
    }

    /// The document on record for `person`'s friendship.
    fn recorded_doc(&self, person: &PersonId) -> Option<DocId> {
        let fleet = self.state.fleet.as_ref()?;
        fleet.friendships.get(person).map(|r| r.doc)
    }

    /// Whether `person`'s friendship is on record and hasn't ended.
    fn keeps(&self, person: &PersonId) -> bool {
        self.friendship_records()
            .any(|(p, r)| p == person && matches!(r.state, FriendshipState::Kept(_)))
    }

    /// Whether `doc` can't be `person`'s friendship's, as something else has
    /// it. One recorded for them already is theirs: an earlier run was cut
    /// short before it wrote the link.
    fn taken_by_another(&self, person: &PersonId, doc: DocId) -> bool {
        self.recorded_doc(person) != Some(doc) && self.doc_taken(doc)
    }

    /// Whether this device keeps, or is about to, as many friendships as it
    /// can without `person`'s.
    fn no_room_for(&self, person: &PersonId) -> bool {
        let arriving = self.friends.arriving.iter();
        let others = self
            .friendship_records()
            .map(|(recorded, _)| recorded)
            .chain(arriving)
            .filter(|other| *other != person)
            .collect::<BTreeSet<_>>();
        others.len() >= MAX_FRIENDSHIPS
    }

    fn record_friendship(&mut self, person: PersonId, place: &FriendshipPlace) {
        if let Some(fleet) = self.state.fleet.as_mut() {
            fleet.friendships.insert(
                person,
                FriendshipRecord {
                    place: place.fingerprint(),
                    doc: DocId(place.doc_id),
                    state: FriendshipState::Kept(BTreeSet::new()),
                },
            );
            self.state_changed();
        }
    }

    /// The account removed `person`: from now on their friendship's document
    /// is only served.
    fn stop_reading(&mut self, person: &PersonId) {
        self.friends.placed.remove(person);
        let now = self.now_ms();
        let Some(record) = self
            .state
            .fleet
            .as_mut()
            .and_then(|f| f.friendships.get_mut(person))
        else {
            return;
        };
        match record.state {
            FriendshipState::Kept(_) => {
                record.state = FriendshipState::Ended { at_ms: now };
                self.state_changed();
            }
            // A clock that was ahead then, or was set back since, doesn't
            // stretch the window.
            FriendshipState::Ended { at_ms } if at_ms > now => {
                record.state = FriendshipState::Ended { at_ms: now };
                self.state_changed();
            }
            FriendshipState::Ended { .. } => {}
        }
    }

    /// Gives each ended friendship a session that only serves it.
    fn serve_ended(&mut self) {
        let ended: Vec<(PersonId, DocId)> = self
            .friendship_records()
            .filter(|(_, r)| matches!(r.state, FriendshipState::Ended { .. }))
            .map(|(person, r)| (*person, r.doc))
            .collect();
        for (person, doc) in ended {
            let (last, fetching) = match self.friends.sessions.get(&person) {
                Some(session) => match &session.purpose {
                    Purpose::Serve(_) => continue,
                    // Its allowances go on, not afresh.
                    Purpose::Read(_) => (
                        session.read.clone(),
                        Some((Arc::clone(&session.fetching), session.fetches_stale)),
                    ),
                },
                None => (None, None),
            };
            let generation = self.next_generation();
            let mut serving = Session::new(doc, Purpose::Serve(last), generation);
            if let Some((fetching, stale)) = fetching {
                serving.fetching = fetching;
                serving.fetches_stale = stale;
            }
            self.friends.sessions.insert(person, serving);
            self.account_version += 1;
        }
    }

    /// Deletes each ended friendship's document once its window is over.
    fn drop_served_friendships(&mut self) {
        // Deleting it needs the node: until then it stays on record.
        if self.bound().is_none() {
            return;
        }
        let over: Vec<(PersonId, DocId)> = self
            .friendship_records()
            .filter(|(_, r)| {
                matches!(r.state, FriendshipState::Ended { at_ms }
                    if self.serve_ended_for(at_ms).is_none())
            })
            .map(|(person, r)| (*person, r.doc))
            .collect();
        for (person, doc) in over {
            self.forget_friendship(&person, doc);
        }
    }

    // ---- the session -----------------------------------------------------

    fn open_friendship(&mut self, person: PersonId, transport: Arc<B::Transport>) {
        let generation = self.next_generation();
        // The ticket names only the device that made the document, which may
        // have left the account since.
        let ours = self.our_other_nodes();
        let Some(session) = self.friends.sessions.get_mut(&person) else {
            return;
        };
        session.generation = generation;
        session.busy = true;
        session.phase = SessionPhase::Opening;
        self.account_version += 1;
        let doc = session.doc;
        let ticket = match &session.purpose {
            Purpose::Read(friend) => Some(friend.place.ticket.clone()),
            Purpose::Serve(_) => None,
        };
        let timeout = self.config.tunables.transport_call_timeout;
        let me = self.me.clone();
        tokio::spawn(async move {
            let opened = tokio::time::timeout(timeout, transport.open_doc(doc))
                .await
                .unwrap_or(Err(TransportError::Failed));
            let result = match (opened, ticket) {
                (Err(TransportError::DocMissing), Some(ticket)) => {
                    join(&*transport, doc, &ticket, ours, timeout).await
                }
                (opened, _) => opened,
            };
            Self::send(
                &me,
                Input::FriendshipOpened {
                    person,
                    generation,
                    result,
                },
            );
        });
    }

    pub(super) fn friendship_opened(
        &mut self,
        person: &PersonId,
        generation: u64,
        result: Result<(), TransportError>,
    ) {
        if result == Err(TransportError::NodeLost) {
            // A call begun on a node already gone says nothing of this one.
            if self.friend_session(person, generation).is_some() {
                self.node_lost();
            }
            return;
        }
        let tunables = self.config.tunables.clone();
        let Some(session) = self.friend_session(person, generation) else {
            return;
        };
        session.busy = false;
        session.phase = if result.is_ok() {
            session.attempt = 0;
            session.dirty = true;
            SessionPhase::Open
        } else {
            SessionPhase::Waiting {
                retry_at: session.back_off(&tunables),
            }
        };
        self.account_version += 1;
    }

    fn friend_session(&mut self, person: &PersonId, generation: u64) -> Option<&mut Session> {
        self.friends
            .sessions
            .get_mut(person)
            .filter(|s| s.generation == generation)
    }

    /// The nodes of this account's other devices.
    fn our_other_nodes(&self) -> Vec<NodeId> {
        let me = self.enrolled().map(|(_, me)| me.device_id());
        let devices = self.roster.iter().flat_map(|r| r.devices());
        devices
            .filter(|device| Some(device.device_id()) != me)
            .map(|device| NodeId(device.endpoint_id()))
            .collect()
    }

    /// This account's devices and the authors they write as, this node's
    /// included.
    fn our_devices_and_writers(
        &self,
        transport: &B::Transport,
    ) -> (BTreeSet<DeviceId>, BTreeSet<AuthorId>) {
        let devices = self.roster.iter().flat_map(|r| r.devices());
        let mut writers = BTreeSet::from([transport.author_id()]);
        let mut ids = BTreeSet::new();
        for device in devices {
            ids.insert(device.device_id());
            writers.insert(AuthorId(device.author_id()));
        }
        (ids, writers)
    }

    #[allow(clippy::too_many_lines)]
    fn read_friendship(&mut self, person: PersonId, transport: Arc<B::Transport>, now: Instant) {
        let generation = self.next_generation();
        let (our_devices, our_writers) = self.our_devices_and_writers(&transport);
        let kept = self
            .state
            .fleet
            .as_ref()
            .and_then(|f| f.friendships.get(&person))
            .and_then(|r| match &r.state {
                FriendshipState::Kept(kept) => Some(kept.clone()),
                FriendshipState::Ended { .. } => None,
            })
            .unwrap_or_default();
        let tunables = &self.config.tunables;
        let (call_timeout, patience, deadline) = (
            tunables.transport_call_timeout,
            tunables.fleet_fetch_patience,
            tunables.friendship_read_deadline,
        );
        let interval = tunables.fleet_read_interval;
        let allowances = friendship_allowances(tunables);
        let me = self.me.clone();
        let Some(session) = self.friends.sessions.get_mut(&person) else {
            return;
        };
        session.generation = generation;
        session.busy = true;
        if session.dirty {
            session.sweep.changed();
        }
        session.dirty = false;
        session.read_retry_at = None;
        session.read_not_before = Some(now + interval);
        if session.own_writes != OwnWrites::Read {
            // (The session's own handle is the only one left.)
            session.own_writes = if Arc::strong_count(&session.writes) == 1 {
                OwnWrites::BeingRead
            } else {
                OwnWrites::Unread
            };
        }
        let (doc, fetching) = (session.doc, Arc::clone(&session.fetching));
        let fetches_stale = std::mem::take(&mut session.fetches_stale);
        match &session.purpose {
            Purpose::Read(friend) => {
                let input = FriendReadInput {
                    friend: (**friend).clone(),
                    our_devices,
                    our_writers,
                    kept,
                    turn: session.sweep.turn(),
                    call_timeout,
                    patience,
                    deadline,
                    fetching,
                    fetches_stale,
                    allowances,
                    holding: self.friends.holding.clone(),
                    verified: Arc::clone(&session.verified),
                };
                tokio::spawn(async move {
                    let result = friends::read(transport, input)
                        .await
                        .map(Some)
                        .map(Box::new);
                    Self::send(
                        &me,
                        Input::FriendshipRead {
                            person,
                            generation,
                            result,
                        },
                    );
                });
            }
            Purpose::Serve(None) => session.busy = false,
            Purpose::Serve(Some(last)) => {
                let last = Arc::clone(last);
                tokio::spawn(async move {
                    let held = friends::hold(
                        transport,
                        doc,
                        last,
                        our_writers,
                        call_timeout,
                        patience,
                        deadline,
                        fetching,
                        fetches_stale,
                        allowances,
                    );
                    let result = held.await.map(|()| Box::new(None));
                    Self::send(
                        &me,
                        Input::FriendshipRead {
                            person,
                            generation,
                            result,
                        },
                    );
                });
            }
        }
    }

    /// Takes in a read, or `Ok(None)` from a pass that only fetched what an
    /// ended friendship's document is served for.
    pub(super) fn friendship_read(
        &mut self,
        person: &PersonId,
        generation: u64,
        result: Result<Box<Option<FriendReadOutcome>>, ReadFailure>,
    ) {
        if result.as_ref().err() == Some(&ReadFailure::Transport(TransportError::NodeLost)) {
            // A read begun on a node already gone says nothing of this one.
            if self.friend_session(person, generation).is_some() {
                self.node_lost();
            }
            return;
        }
        let tunables = self.config.tunables.clone();
        let now_ms = self.now_ms();
        let Some(session) = self.friend_session(person, generation) else {
            return;
        };
        session.busy = false;
        let outcome = match result.map(|outcome| *outcome) {
            Ok(Some(outcome)) => outcome,
            Ok(None) => {
                session.attempt = 0;
                return;
            }
            Err(ReadFailure::Transport(TransportError::DocMissing)) => {
                // Joined again from the link's ticket.
                session.phase = SessionPhase::Closed;
                self.account_version += 1;
                return;
            }
            Err(failure) => {
                // A mismatch takes nothing: what was kept stays.
                if failure == ReadFailure::Mismatch {
                    session.problems.insert(FriendshipProblem::Mismatch);
                }
                session.read_retry_at = Some(session.back_off(&tunables));
                self.account_version += 1;
                return;
            }
        };
        session.problems.clear();
        if outcome.incomplete {
            session.problems.insert(FriendshipProblem::Incomplete);
        }
        let new = session.read.as_deref() != Some(&outcome.read);
        // Listing them is work for as long as somebody goes on writing.
        let rested = Instant::now() + outcome.listing * LISTING_REST_FACTOR;
        session.read_not_before = session.read_not_before.max(Some(rested));
        let (got_to, roll) = (outcome.got_to, outcome.roll);
        if let Some(covered_at) = outcome.unfunded {
            // Only the writers it doesn't know wait; a change still reads,
            // and what was missed is tried again as it would be.
            session.sweep.unfunded(roll);
            if new {
                session.sweep.changed();
            }
            let again = if outcome.incomplete {
                covered_at.min(session.back_off(&tunables))
            } else {
                covered_at
            };
            session.read_retry_at = session.read_not_before.max(Some(again));
        } else {
            match session.sweep.read(got_to, roll, outcome.incomplete, new) {
                ReadAgain::No => session.attempt = 0,
                ReadAgain::Next => session.read_retry_at = session.read_not_before,
                ReadAgain::Later => session.read_retry_at = Some(session.back_off(&tunables)),
            }
        }
        if outcome.overflowed || outcome.unfunded.is_some() || session.sweep.under_way() {
            session.problems.insert(FriendshipProblem::TooManyEntries);
        }
        session.last_read_ms = Some(now_ms);
        if session.own_writes == OwnWrites::BeingRead {
            session.own_writes = OwnWrites::Read;
        }
        let kept: BTreeSet<_> = outcome.read.kept.iter().cloned().collect();
        session.read = Some(Arc::new(outcome.read));
        self.account_version += 1;
        if let Some(FriendshipRecord {
            state: FriendshipState::Kept(before),
            ..
        }) = self
            .state
            .fleet
            .as_mut()
            .and_then(|f| f.friendships.get_mut(person))
            && *before != kept
        {
            *before = kept;
            self.state_changed();
        }
    }

    // ---- verbs -----------------------------------------------------------

    /// Makes `person`'s friendship: a document, its key and its link. Asked
    /// again, it gives the place it made. A place the fleet links that this
    /// device didn't make or join itself is refused, not given: whoever
    /// writes a link chooses its place.
    pub(super) fn start_friendship(
        &mut self,
        person: PersonId,
        account: Arc<AccountKeys>,
        reply: Reply<FriendshipPlace>,
    ) {
        let (transport, place) = match self.friendship_asked(&person) {
            Ok(asked) => asked,
            Err(e) => {
                let _ = reply.send(Err(e));
                return;
            }
        };
        if let Some(place) = place {
            if self.friends.placed.get(&person) != Some(&place) {
                let refused = if self.hears_from(&person) {
                    FriendshipRefused::AlreadyFriends.into()
                } else if self.about_to_read(&person) {
                    VerbError::FleetUnread
                } else {
                    FriendshipRefused::VerifyAgain.into()
                };
                let _ = reply.send(Err(refused));
                return;
            }
            return self.link_friendship(person, &account, place, reply);
        }
        if self.is_left_elsewhere(&person) {
            let _ = reply.send(Err(FriendshipRefused::OnAnotherDevice.into()));
            return;
        }
        self.friends.arriving.insert(person);
        let me = self.me.clone();
        let timeout = self.config.tunables.transport_call_timeout;
        tokio::spawn(async move {
            let made = async {
                let doc = answer(timeout, transport.create_doc()).await?;
                let ticket = answer(timeout, transport.share_ticket(doc)).await?;
                FriendshipPlace::first(doc.0, Zeroizing::new(ticket.into_bytes()))
                    .map_err(|_| VerbError::Unsealable)
            };
            let place = made.await;
            Self::friendship_arrives(&me, person, account, place, reply);
        });
    }

    /// Joins the friendship at `place`, which the inviter gave over the
    /// verified session, and links it.
    pub(super) fn join_friendship(
        &mut self,
        person: PersonId,
        account: Arc<AccountKeys>,
        place: FriendshipPlace,
        reply: Reply<FriendshipPlace>,
    ) {
        let doc = DocId(place.doc_id);
        let asked = self
            .friendship_asked(&person)
            .and_then(|(transport, had)| match had {
                Some(had) if had == place => Ok((transport, had)),
                Some(_) => Err(FriendshipRefused::VerifyAgain.into()),
                None if place.epoch != 0
                    || self.taken_by_another(&person, doc)
                    || transport.write_ticket_document(&place.ticket) != Some(doc) =>
                {
                    Err(FriendshipRefused::BadPlace.into())
                }
                None => Ok((transport, place)),
            });
        let (transport, place) = match asked {
            Ok(asked) => asked,
            Err(e) => {
                let _ = reply.send(Err(e));
                return;
            }
        };
        self.friends.arriving.insert(person);
        let me = self.me.clone();
        let timeout = self.config.tunables.transport_call_timeout;
        tokio::spawn(async move {
            let joined = join(&*transport, doc, &place.ticket, Vec::new(), timeout).await;
            let place = joined.map(|()| place).map_err(VerbError::Transport);
            Self::friendship_arrives(&me, person, account, place, reply);
        });
    }

    fn friendship_arrives(
        me: &tokio::sync::mpsc::WeakUnboundedSender<Input<B::Transport>>,
        person: PersonId,
        account: Arc<AccountKeys>,
        place: Result<FriendshipPlace, VerbError>,
        reply: Reply<FriendshipPlace>,
    ) {
        Self::send(
            me,
            Input::FriendshipArrived(Box::new(Arrived {
                person,
                account,
                place,
                reply,
            })),
        );
    }

    /// The node, and the place `person`'s friendship already has here, for a
    /// friendship asked for.
    fn friendship_asked(
        &self,
        person: &PersonId,
    ) -> Result<(Arc<B::Transport>, Option<FriendshipPlace>), VerbError> {
        let account = self.account.as_ref().ok_or(VerbError::NoAccount)?;
        let (transport, _) = self.enrolled().ok_or_else(|| self.not_enrolled())?;
        if let Some(refused) = self.fleet_write_refused() {
            return Err(refused);
        }
        let read = self.complete_read().ok_or(VerbError::FleetUnread)?;
        if self.friends.arriving.contains(person) {
            return Err(FriendshipRefused::InFlight.into());
        }
        if read.view.people.is_removed(person) {
            return Err(FriendshipRefused::NoSuchPerson.into());
        }
        if self.friends.unfollowed.contains_key(person) {
            return Err(FriendshipRefused::VerifyAgain.into());
        }
        // The pin that counts may be this device's own write, not read back
        // yet.
        let unless_unread = |refused: FriendshipRefused| {
            if account.own_writes == OwnWrites::Read {
                refused.into()
            } else {
                VerbError::FleetUnread
            }
        };
        let known = self.verified_here(read, person).map_err(unless_unread)?;
        let placed = self.friends.placed.get(person).cloned();
        let place = placed.or_else(|| self.place_of(known).cloned());
        if place.is_none()
            && account.own_writes != OwnWrites::Read
            && self.recorded_doc(person).is_some()
        {
            // Made in an earlier run, whose link may not be read yet.
            return Err(VerbError::FleetUnread);
        }
        if place.is_none() && self.no_room_for(person) {
            return Err(FriendshipRefused::TooMany.into());
        }
        Ok((transport, place))
    }

    /// `person`, if `read` has them verified and this device pinned those
    /// keys itself: only that says who it verified.
    fn verified_here<'r>(
        &self,
        read: &'r FleetRead,
        person: &PersonId,
    ) -> Result<&'r FleetPerson, FriendshipRefused> {
        let mut people = read.view.people.people.iter();
        let known = people.find(|p| p.person_id == *person);
        let Some((known, PersonState::Connected(pin))) = known.map(|p| (p, &p.state)) else {
            return Err(FriendshipRefused::NoSuchPerson);
        };
        if self.friends.pinned.get(person) != Some(pin.keys()) {
            return Err(FriendshipRefused::VerifyAgain);
        }
        Ok(known)
    }

    pub(super) fn friendship_arrived(&mut self, arrived: Arrived) {
        let Arrived {
            person,
            account,
            place,
            reply,
        } = arrived;
        self.friends.arriving.remove(&person);
        let place = match place {
            Ok(place) => place,
            Err(e) => {
                let _ = reply.send(Err(e));
                return;
            }
        };
        if self.follows(&person, &place) {
            // Another device's link to the same place was read first.
            self.link_friendship(person, &account, place, reply);
            return;
        }
        let doc = DocId(place.doc_id);
        // The account may have changed meanwhile, the Person have been
        // removed, or another device's link to another place have been read
        // first.
        let refused = match self.account.as_ref().map(|named| (named, &named.read)) {
            None => Some(VerbError::NoAccount),
            Some((named, _)) if named.config.identity != account.identity_public_key() => {
                Some(VerbError::Superseded)
            }
            Some((_, None)) => Some(VerbError::FleetUnread),
            Some((_, Some((read, _)))) => match self.verified_here(read, &person) {
                Err(refused) => Some(refused.into()),
                Ok(_) if self.friends.sessions.contains_key(&person) => {
                    Some(FriendshipRefused::VerifyAgain.into())
                }
                Ok(_) if self.taken_by_another(&person, doc) => {
                    Some(FriendshipRefused::BadPlace.into())
                }
                Ok(_) => None,
            },
        };
        if let Some(refused) = refused {
            self.let_go_of(doc, LetGo::Drop);
            let _ = reply.send(Err(refused));
            return;
        }
        // One made in an earlier run that never got its link, which nobody
        // else knows of, or one whose key went with its last link.
        let replaced = self.recorded_doc(&person).filter(|had| *had != doc);
        self.record_friendship(person, &place);
        if let Some(replaced) = replaced {
            self.let_go_of(replaced, LetGo::Drop);
        }
        self.friends.placed.insert(person, place.clone());
        self.link_friendship(person, &account, place, reply);
    }

    /// Whether `person`'s account has said something where this device reads
    /// their friendship, and hasn't ended it.
    fn hears_from(&self, person: &PersonId) -> bool {
        let session = self.friends.sessions.get(person);
        session
            .and_then(|s| s.read.as_ref())
            .is_some_and(|read| !read.theirs.ended && read.theirs != FriendSide::default())
    }

    /// Whether `person`'s friendship is about to be read for the first time,
    /// as when they have just been verified again.
    fn about_to_read(&self, person: &PersonId) -> bool {
        self.friends.sessions.get(person).is_some_and(|s| {
            s.read.is_none()
                && matches!(s.purpose, Purpose::Read(_))
                && !matches!(s.phase, SessionPhase::Waiting { .. })
                && !s.problems.contains(&FriendshipProblem::Mismatch)
        })
    }

    /// Whether this device reads `person`'s friendship at `place`.
    fn follows(&self, person: &PersonId, place: &FriendshipPlace) -> bool {
        self.friends
            .sessions
            .get(person)
            .is_some_and(|s| matches!(&s.purpose, Purpose::Read(f) if f.place == *place))
    }

    /// Each friendship this device reads that no current device links, and
    /// where it is: a link of this device's own is owed.
    fn unlinked(&self) -> impl Iterator<Item = (PersonId, &FriendshipPlace)> {
        let read = self.account.as_ref().and_then(|a| a.read.as_ref());
        let people = read
            .into_iter()
            .flat_map(|(read, _)| &read.view.people.people);
        people.filter(|p| p.friendship.is_none()).filter_map(|p| {
            match &self.friends.sessions.get(&p.person_id)?.purpose {
                Purpose::Read(friend) => Some((p.person_id, &friend.place)),
                Purpose::Serve(_) => None,
            }
        })
    }

    /// Writes the link to `place`, unless this device follows a current
    /// device's there, and answers with the place.
    fn link_friendship(
        &mut self,
        person: PersonId,
        account: &AccountKeys,
        place: FriendshipPlace,
        reply: Reply<FriendshipPlace>,
    ) {
        let linked = !self.unlinked().any(|(unlinked, _)| unlinked == person);
        if linked && self.follows(&person, &place) {
            let _ = reply.send(Ok(place));
            return;
        }
        let write = self.seal_link(person, account, &place);
        Self::finish_fleet_write(write, reply, || place);
    }

    fn seal_link(
        &mut self,
        person: PersonId,
        account: &AccountKeys,
        place: &FriendshipPlace,
    ) -> Result<(Arc<B::Transport>, SealedFleetWrite), VerbError> {
        let (_, device) = self.enrolled().ok_or_else(|| self.not_enrolled())?;
        let link = FriendshipLink::sign(account, &device, &person, place.clone())
            .map_err(|_| VerbError::Unsealable)?;
        self.seal_for_friends(&AccountRecord::FriendshipLink(link))
    }

    fn seal_for_friends(
        &mut self,
        record: &AccountRecord,
    ) -> Result<(Arc<B::Transport>, SealedFleetWrite), VerbError> {
        if let Some(refused) = self.fleet_write_refused() {
            return Err(refused);
        }
        let (transport, _) = self.enrolled().ok_or_else(|| self.not_enrolled())?;
        Ok((transport, self.seal_fleet(record)?))
    }

    fn finish_fleet_write<R: Send + 'static>(
        write: Result<(Arc<B::Transport>, SealedFleetWrite), VerbError>,
        reply: Reply<R>,
        done: impl FnOnce() -> R + Send + 'static,
    ) {
        match write {
            Err(e) => {
                let _ = reply.send(Err(e));
            }
            Ok((transport, sealed)) => {
                tokio::spawn(async move {
                    let _ = reply.send(sealed.put(transport).await.map(|()| done()));
                });
            }
        }
    }

    /// Writes what each friendship is owed; see
    /// [`crate::SyncService::tend_friendships`].
    pub(super) fn tend_friendships(
        &mut self,
        account: Arc<AccountKeys>,
        name: Option<&str>,
        reply: Reply<Tended>,
    ) {
        let identity = match self.ready_to_tend() {
            Ok(identity) => identity,
            Err(e) => {
                let _ = reply.send(Err(e));
                return;
            }
        };
        if identity != account.identity_public_key() {
            let _ = reply.send(Err(VerbError::Unsealable));
            return;
        }
        let Some((transport, _)) = self.bound() else {
            let _ = reply.send(Err(self.not_enrolled()));
            return;
        };
        // Read with the fleet document, which has been read. Until that shows
        // this device's own enrolment, it would find nothing owed.
        let roster = self.roster.clone().filter(|_| self.own_fleet_writes_read());
        let Some(roster) = roster else {
            let _ = reply.send(Err(VerbError::FleetUnread));
            return;
        };
        // Made or joined here, and not read back from the fleet yet.
        let unread = self
            .friends
            .placed
            .keys()
            .filter(|person| {
                !self.friends.sessions.contains_key(*person)
                    && !self.friends.unfollowed.contains_key(*person)
            })
            .count();
        let mut tended = Tended {
            written: 0,
            waiting: unread + self.friends.arriving.len(),
        };
        let unlinked: Vec<_> = (self.unlinked())
            .map(|(person, place)| (person, place.clone()))
            .collect();
        let links: Vec<_> = unlinked
            .into_iter()
            .map(|(person, place)| self.seal_link(person, &account, &place))
            .collect();
        let mut writes: Vec<(FriendDoc, Arc<()>, Vec<FriendRecord>)> = Vec::new();
        for session in self.friends.sessions.values_mut() {
            let Purpose::Read(friend) = &session.purpose else {
                continue;
            };
            // Nothing here will ever read as theirs: they are verified anew.
            if session.problems.contains(&FriendshipProblem::Mismatch) {
                continue;
            }
            // A read that missed entries will do: a record written on less
            // than its account's latest is outranked, and owed again. If it
            // had to be whole, whoever fills the document could keep a
            // removed device on the list.
            let read = session.read.as_ref().filter(|_| {
                session.phase == SessionPhase::Open && session.own_writes == OwnWrites::Read
            });
            let Some(read) = read else {
                tended.waiting += 1;
                continue;
            };
            // The status says so when there are too many devices to list.
            let mut records = friends::owed(read, &roster).unwrap_or_default();
            records.extend(friends::owed_profile(read, name));
            if !records.is_empty() {
                session.own_writes = OwnWrites::Unread;
                session.dirty = true;
                writes.push(((**friend).clone(), Arc::clone(&session.writes), records));
            }
        }
        if !writes.is_empty() {
            self.account_version += 1;
        }
        let timeout = self.config.tunables.transport_call_timeout;
        tokio::spawn(async move {
            let mut failed = None;
            for link in links {
                let written = match link {
                    Ok((transport, sealed)) => sealed.put(transport).await,
                    Err(e) => Err(e),
                };
                match written {
                    Ok(()) => tended.written += 1,
                    Err(e) => failed = Some(e),
                }
            }
            for (friend, in_flight, records) in writes {
                for record in records {
                    match friends::write(&*transport, &friend, &account, &record, timeout).await {
                        Ok(()) => tended.written += 1,
                        Err(e) => failed = Some(VerbError::from(e)),
                    }
                }
                drop(in_flight);
            }
            let _ = reply.send(failed.map_or(Ok(tended), Err));
        });
    }

    /// The account's identity, if its fleet document has been read in full:
    /// a device list written from less could leave a device out.
    fn ready_to_tend(&self) -> Result<IdentityKey, VerbError> {
        let account = self.account.as_ref().ok_or(VerbError::NoAccount)?;
        self.enrolled().ok_or_else(|| self.not_enrolled())?;
        match self.account_unsettled() {
            Some(unsettled) => Err(unsettled),
            None => Ok(account.config.identity),
        }
    }

    /// Removes a Person verified, or to be verified again: the end in their
    /// friendship's document,
    /// then the removal in the fleet's.
    pub(super) fn end_friendship(
        &mut self,
        person: PersonId,
        account: &Arc<AccountKeys>,
        reply: Reply<PersonEnded>,
    ) {
        let known = self.ready_to_tend().and_then(|identity| {
            if identity != account.identity_public_key() {
                return Err(VerbError::Unsealable);
            }
            let verified = (self.complete_read())
                .and_then(|read| read.view.people.person(&person))
                .is_some_and(|p| {
                    matches!(
                        p.state,
                        PersonState::Connected(_) | PersonState::VerifyAgain(_)
                    )
                });
            if self.friends.arriving.contains(&person) {
                Err(FriendshipRefused::InFlight.into())
            // One on record goes the same way, whatever became of their pin.
            } else if verified || self.keeps(&person) {
                Ok(())
            } else {
                Err(FriendshipRefused::NoSuchPerson.into())
            }
        });
        let word_of = known.and_then(|()| {
            let read = self.complete_read().ok_or(VerbError::FleetUnread)?;
            Ok(read.view.word_on(&person))
        });
        let write = word_of.and_then(|word_of| {
            let (transport, _) = self.enrolled().ok_or_else(|| self.not_enrolled())?;
            let removals = (PersonRemoved::sign(account, &person, &word_of).into_iter())
                .map(|removal| self.seal_for_friends(&AccountRecord::PersonRemoved(removal)))
                .map(|write| write.map(|(_, removal)| removal))
                .collect::<Result<Vec<_>, _>>()?;
            Ok((transport, removals))
        });
        let (transport, removals) = match write {
            Ok(write) => write,
            Err(e) => {
                let _ = reply.send(Err(e));
                return;
            }
        };
        let friend = self.friends.sessions.get(&person).and_then(|s| {
            let Purpose::Read(friend) = &s.purpose else {
                return None;
            };
            let open =
                s.phase == SessionPhase::Open && !s.problems.contains(&FriendshipProblem::Mismatch);
            open.then(|| (**friend).clone())
        });
        let account = Arc::clone(account);
        let timeout = self.config.tunables.transport_call_timeout;
        tokio::spawn(async move {
            // The end first: once the removal is read, nothing here has the
            // key to write it with. The removal goes ahead without it.
            let told = match friend {
                Some(friend) => friends::write(
                    &*transport,
                    &friend,
                    &account,
                    &FriendRecord::Ended,
                    timeout,
                )
                .await
                .is_ok(),
                None => false,
            };
            let mut written = Ok(());
            for removal in removals {
                written = written.and(removal.put(Arc::clone(&transport)).await);
            }
            let _ = reply.send(written.map(|()| PersonEnded { told }));
        });
    }

    /// Whether the latest fleet read lists all this device wrote there.
    fn own_fleet_writes_read(&self) -> bool {
        (self.account.as_ref()).is_some_and(|a| a.own_writes == OwnWrites::Read)
    }

    /// Writes again each removal of a Person that too few current devices
    /// have written, so nobody can bring the Person back by suppressing one
    /// device's entries. It is signed by the account already, so this needs
    /// no unlock.
    pub(super) fn restate_removals(&mut self) {
        let settled = self.own_fleet_writes_read();
        let (Some(read), Some((_, me))) = (self.complete_read(), self.enrolled()) else {
            return;
        };
        if !settled || self.fleet_write_refused().is_some() {
            return;
        }
        let me = me.device_id();
        let current: BTreeSet<DeviceId> = read
            .view
            .roster
            .devices()
            .iter()
            .map(DeviceEnrolment::device_id)
            .collect();
        if !current.contains(&me) {
            return;
        }
        let thin = |removed: &&RemovedPerson| {
            !removed.written_by.contains(&me)
                && removed.written_by.intersection(&current).count() < REMOVAL_WRITERS
        };
        let again: Vec<PersonRemoved> = read
            .view
            .people
            .removed
            .iter()
            .filter(thin)
            .map(|removed| removed.removal.clone())
            .collect();
        for removal in again {
            let write = self.seal_for_friends(&AccountRecord::PersonRemoved(removal));
            // One that fails is tried again after the next read.
            let (reply, _) = oneshot::channel();
            Self::finish_fleet_write(write, reply, || ());
        }
    }

    // ---- status ----------------------------------------------------------

    pub(super) fn friendship_statuses(&self) -> Vec<FriendshipStatus> {
        let unlinked: BTreeSet<PersonId> = self.unlinked().map(|(person, _)| person).collect();
        let mut statuses: Vec<FriendshipStatus> = self
            .friends
            .sessions
            .iter()
            .filter(|(_, session)| matches!(session.purpose, Purpose::Read(_)))
            .map(|(person, session)| {
                let owed = session
                    .read
                    .as_ref()
                    .zip(self.roster.as_ref())
                    .map_or(Ok(Vec::new()), |(read, roster)| friends::owed(read, roster));
                let is_owed =
                    unlinked.contains(person) || owed.as_ref().is_ok_and(|owed| !owed.is_empty());
                let mut status = session.status(*person, is_owed);
                status.problems.extend(owed.err());
                if let Some(phase) = self.friends.unfollowed.get(person) {
                    status.phase = *phase;
                }
                status
            })
            .chain(
                self.friends
                    .unfollowed
                    .iter()
                    .filter(|(person, _)| !self.friends.sessions.contains_key(*person))
                    .map(|(person, phase)| FriendshipStatus {
                        person: *person,
                        phase: *phase,
                        read: None,
                        owed: false,
                        problems: Vec::new(),
                        last_read_ms: None,
                    }),
            )
            .collect();
        statuses.sort_by_key(|status| status.person);
        statuses
    }
}

/// Joins `doc` by `ticket`, which must be a write ticket for that document,
/// dialling `also` as well as the ticket's nodes.
async fn join<T: Transport>(
    transport: &T,
    doc: DocId,
    ticket: &[u8],
    also: Vec<NodeId>,
    timeout: Duration,
) -> Result<(), TransportError> {
    if transport.write_ticket_document(ticket) != Some(doc) {
        return Err(TransportError::InvalidTicket);
    }
    let ticket = String::from_utf8(ticket.to_vec()).map_err(|_| TransportError::InvalidTicket)?;
    tokio::time::timeout(timeout, transport.join_doc(ticket, also))
        .await
        .unwrap_or(Err(TransportError::Failed))
        .map(|_| ())
}

/// What a friendship's fetches may cost: the friend's known devices one
/// allowance between them, its unknown writers another.
fn friendship_allowances(tunables: &crate::config::Tunables) -> Allowances {
    Allowances {
        writer: tunables.friendship_friend_allowance,
        others: tunables.friendship_others_allowance,
    }
}
