//! The published side of the core: the status snapshot clients read, and
//! the notifications and activity lines sent to the observer.
//!
//! Reading status never touches the actor: the actor writes a snapshot here
//! after each change, and [`Board::vault`] and [`Board::node`] read it. The
//! observer is called from the blocking pool by one notifier at a time,
//! never while anything here is locked, so an observer that reads status
//! or calls a verb from inside its callback can't deadlock the core.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::sync::{Arc, Mutex, PoisonError, RwLock};

use crate::activity::{ActivityKind, SyncActivity};
use crate::fleet::AccountStatus;
use crate::host::SyncObserver;
use crate::ids::VaultId;
use crate::status::{NodePhase, NodeStatus, VaultSyncStatus};

/// What waits to be told to the observer.
#[derive(Default)]
struct Pending {
    changed: BTreeSet<Option<VaultId>>,
    activity: VecDeque<SyncActivity>,
    dropped: u64,
    /// A notifier is delivering; new items join its next pass.
    delivering: bool,
}

pub(crate) struct Board {
    vaults: RwLock<BTreeMap<VaultId, VaultSyncStatus>>,
    node: RwLock<NodeStatus>,
    /// The account's status, with the actor's version of it: a new version
    /// is a change.
    account: RwLock<(u64, AccountStatus)>,
    pending: Mutex<Pending>,
    observer: Arc<dyn SyncObserver>,
    activity_capacity: usize,
}

impl Board {
    pub(crate) fn new(observer: Arc<dyn SyncObserver>, activity_capacity: usize) -> Arc<Self> {
        Arc::new(Self {
            vaults: RwLock::new(BTreeMap::new()),
            node: RwLock::new(NodeStatus {
                phase: NodePhase::Unbound,
                problems: Vec::new(),
            }),
            account: RwLock::new((0, AccountStatus::none())),
            pending: Mutex::new(Pending::default()),
            observer,
            activity_capacity,
        })
    }

    pub(crate) fn vault(&self, vault: &VaultId) -> VaultSyncStatus {
        self.vaults
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .get(vault)
            .cloned()
            .unwrap_or_else(VaultSyncStatus::off)
    }

    pub(crate) fn node(&self) -> NodeStatus {
        self.node
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    pub(crate) fn account(&self) -> AccountStatus {
        self.account
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .1
            .clone()
    }

    /// Publishes the account's status at `version`, telling the observer
    /// (as a node change) if the version is new.
    pub(crate) fn set_account(
        self: &Arc<Self>,
        version: u64,
        status: impl FnOnce() -> AccountStatus,
    ) {
        let changed = {
            let mut account = self.account.write().unwrap_or_else(PoisonError::into_inner);
            if account.0 == version {
                false
            } else {
                *account = (version, status());
                true
            }
        };
        if changed {
            self.notify(None);
        }
    }

    /// Publishes `status` for `vault`, telling the observer if it changed.
    pub(crate) fn set_vault(self: &Arc<Self>, vault: &VaultId, status: VaultSyncStatus) {
        let changed = {
            let mut vaults = self.vaults.write().unwrap_or_else(PoisonError::into_inner);
            if vaults.get(vault) == Some(&status) {
                false
            } else {
                vaults.insert(vault.clone(), status);
                true
            }
        };
        if changed {
            self.notify(Some(vault.clone()));
        }
    }

    /// Drops a vault's status (it was removed).
    pub(crate) fn clear_vault(self: &Arc<Self>, vault: &VaultId) {
        let removed = self
            .vaults
            .write()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(vault)
            .is_some();
        if removed {
            self.notify(Some(vault.clone()));
        }
    }

    pub(crate) fn set_node(self: &Arc<Self>, status: NodeStatus) {
        let changed = {
            let mut node = self.node.write().unwrap_or_else(PoisonError::into_inner);
            if *node == status {
                false
            } else {
                *node = status;
                true
            }
        };
        if changed {
            self.notify(None);
        }
    }

    /// Queues a line of activity, dropping the oldest if the client has
    /// fallen behind.
    pub(crate) fn activity(self: &Arc<Self>, line: SyncActivity) {
        {
            let mut pending = self.pending.lock().unwrap_or_else(PoisonError::into_inner);
            if pending.activity.len() >= self.activity_capacity {
                pending.activity.pop_front();
                pending.dropped += 1;
            }
            pending.activity.push_back(line);
        }
        self.deliver();
    }

    fn notify(self: &Arc<Self>, which: Option<VaultId>) {
        self.pending
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .changed
            .insert(which);
        self.deliver();
    }

    /// Starts a notifier unless one is running; it drains everything
    /// pending, including what arrives while it works.
    fn deliver(self: &Arc<Self>) {
        {
            let mut pending = self.pending.lock().unwrap_or_else(PoisonError::into_inner);
            if pending.delivering {
                return;
            }
            pending.delivering = true;
        }
        let board = Arc::clone(self);
        let spawned = tokio::runtime::Handle::try_current()
            .map(|handle| handle.spawn_blocking(move || board.drain()));
        if spawned.is_err() {
            // No runtime (the service is going away): nothing to deliver on.
            self.pending
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .delivering = false;
        }
    }

    fn drain(&self) {
        loop {
            let (changed, activity, dropped) = {
                let mut pending = self.pending.lock().unwrap_or_else(PoisonError::into_inner);
                if pending.changed.is_empty() && pending.activity.is_empty() && pending.dropped == 0
                {
                    pending.delivering = false;
                    return;
                }
                (
                    std::mem::take(&mut pending.changed),
                    std::mem::take(&mut pending.activity),
                    std::mem::take(&mut pending.dropped),
                )
            };
            // Nothing is locked while the observer runs.
            let observer = &self.observer;
            let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                if dropped > 0 {
                    observer.activity(SyncActivity {
                        at_ms: activity.front().map_or(0, |line| line.at_ms),
                        vault_token: None,
                        kind: ActivityKind::LinesDropped,
                        peer_prefix: None,
                        hash_prefix: None,
                        count: Some(dropped),
                    });
                }
                for line in activity {
                    observer.activity(line);
                }
                for which in changed {
                    observer.status_changed(which);
                }
            }));
        }
    }
}
