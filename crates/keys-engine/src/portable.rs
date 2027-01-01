//! In-process carrier for taking an entry to another vault.
//!
//! [`Engine::export_entry`](crate::Engine::export_entry) reads an entry whole
//! into a [`PortableEntry`]: everything a save would write for it, history
//! and other apps' settings included, with the secrets revealed and the bytes
//! of every attachment and custom icon it refers to.
//! [`Engine::import_moved_entry`](crate::Engine::import_moved_entry) writes it
//! all into the target vault, and
//! [`Engine::import_entry`](crate::Engine::import_entry) writes a copy of it
//! as it is now: a new entry, made now, with no history.
//!
//! To move an entry: export it, import it, **save the target**, and only then
//! delete the original, with
//! [`Engine::delete_moved_entry`](crate::Engine::delete_moved_entry). Deleting
//! it first could leave it in neither file.
//! Settle a conflict held on it before that: the other side's version isn't
//! exported, and goes with the original.
//!
//! **An imported entry always gets a new UUID**, also when it is moved. Its
//! dates come with it, so under its old UUID it could be no newer than a
//! deletion record for that UUID, and a merge deletes an entry that is no newer
//! than its deletion record. The vault it goes back to holds such a record,
//! and another replica of any vault may hold one this replica hasn't seen
//! yet. No deletion record can name a new UUID. The scenario
//! `move-to-another-vault.sh` shows such a merge.
//!
//! The carrier is **in-process only**: it isn't `Serialize`able, its `Debug`
//! shows none of its contents, and the passwords and custom fields of every
//! version are wiped when it is dropped.

use std::collections::{HashMap, HashSet};

use chrono::{DateTime, Utc};
use keepass_core::model::{Binary, CustomIcon, Entry, EntryId, GroupId};
use keepass_core::protector::FieldProtector;
use rusqlite::{Connection, Transaction, TransactionBehavior, params};
use uuid::Uuid;
use zeroize::Zeroize;

use crate::error::EngineError;
use crate::mutations;
use crate::util::sql::{entry_exists, group_exists};

/// An entry with everything it refers to, for another vault to take. Made by
/// [`Engine::export_entry`](crate::Engine::export_entry).
pub struct PortableEntry {
    /// The entry and its history, secrets in plaintext.
    entry: Entry,
    /// The attachments the entry and its history refer to.
    binaries: Vec<Binary>,
    /// The custom icons the entry and its history refer to.
    icons: Vec<CustomIcon>,
    /// When the entry was last used, which a KDBX entry has no field for.
    last_used_at: Option<i64>,
    modified_at: i64,
}

impl std::fmt::Debug for PortableEntry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("PortableEntry(..)")
    }
}

impl Drop for PortableEntry {
    fn drop(&mut self) {
        self.for_each_version(wipe);
    }
}

/// What an import makes of the carrier.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum ImportAs {
    /// The same entry, in another vault: its history and dates come too.
    Moved,
    /// A new entry that starts out as this one is now.
    Copy,
}

/// Read the entry `entry_uuid` whole, from one snapshot of the mirror.
///
/// It is read as a save writes it, times in whole seconds included. So, as in
/// a save, an old version's attachment whose bytes the mirror hasn't got is
/// left out. The list of versions deleted from its history is left out too: it
/// only means something to copies under the same UUID.
pub(crate) fn export_entry(
    conn: &Connection,
    protector: &dyn FieldProtector,
    entry_uuid: Uuid,
) -> Result<PortableEntry, EngineError> {
    let uuid_str = entry_uuid.to_string();
    let session_key = mutations::session_key(protector)?;
    let tx = Transaction::new_unchecked(conn, TransactionBehavior::Deferred)?;
    if !entry_exists(&tx, &uuid_str)? {
        return Err(EngineError::NotFound { entity: "entry" });
    }

    let live = mutations::build_live_snapshot(&tx, &uuid_str)?;
    let history = crate::projection::load_entry_history(&tx, entry_uuid)?;
    let mut portable = PortableEntry {
        entry: Entry::empty(EntryId(entry_uuid)),
        binaries: Vec::new(),
        icons: Vec::new(),
        last_used_at: live.last_used_at,
        modified_at: live.modified_at,
    };
    portable.entry = crate::projection::snapshots_to_entry(
        entry_uuid,
        &live,
        &history,
        &session_key,
        &tx,
        &mut portable.binaries,
        &mut HashMap::new(),
    )?;

    let used = portable.icons_used();
    portable.icons = crate::meta::read_custom_icons(&tx)?;
    portable.icons.retain(|icon| used.contains(&icon.uuid));
    Ok(portable)
}

/// Write `portable` to the group `target_group_uuid` as the entry
/// `entry_uuid`, which must be a new UUID (see the module docs). Returns
/// whether the vault gained a custom icon.
///
/// All of it is one transaction, so a failure part-way writes nothing.
///
/// - Secrets are sealed under this vault's protector, history's too.
/// - Attachments are refused ([`EngineError::VaultTooLarge`]) if they don't
///   all fit in `limit`, those of old versions included. Their names are taken
///   as they are, even ones a fresh add would refuse: the entry has them.
/// - Icons join this vault's pool, or the same picture already there is used.
///   One the source had no picture for falls back to the entry's built-in icon.
/// - The history isn't trimmed to this vault's limits: that waits for the
///   entry's next edit or merge here, as it does for an entry read from a file.
/// - The group it was in before is left behind: it is in the other vault.
#[allow(clippy::too_many_arguments)]
pub(crate) fn import_entry(
    conn: &mut Connection,
    fingerprint_key: &[u8; 32],
    protector: &dyn FieldProtector,
    target_group_uuid: Uuid,
    mut portable: PortableEntry,
    import_as: ImportAs,
    now: i64,
    entry_uuid: Uuid,
    limit: usize,
) -> Result<bool, EngineError> {
    let session_key = mutations::session_key(protector)?;
    let now_time = DateTime::from_timestamp_millis(now);
    portable.entry.id = EntryId(entry_uuid);
    if import_as == ImportAs::Copy {
        portable.start_afresh(now_time);
    }
    portable.entry.times.location_changed = now_time;
    portable.for_each_version(|version| version.previous_parent_group = None);

    let tx = conn.transaction()?;
    let group = target_group_uuid.to_string();
    if !group_exists(&tx, &group)? {
        return Err(EngineError::NotFound { entity: "group" });
    }
    mutations::ensure_room_for(&tx, &portable.attachment_bytes(), limit)?;

    let icons_added = portable.rehome_icons(&tx)?;
    let is_recycled = mutations::group_in_bin_subtree(&tx, &group)?;
    let binaries: Vec<&[u8]> = portable
        .binaries
        .iter()
        .map(|b| b.data.as_slice())
        .collect();
    crate::ingest::insert_entry(
        &tx,
        &portable.entry,
        GroupId(target_group_uuid),
        is_recycled,
        fingerprint_key,
        &session_key,
        &binaries,
    )?;
    crate::ingest::mark_protected_blobs(&tx, &portable.binaries)?;
    // The insert takes it from the last access, all a file has to go by.
    tx.execute(
        "UPDATE entry SET last_used_at = ?1 WHERE uuid = ?2",
        params![portable.last_used_at, entry_uuid.to_string()],
    )?;
    tx.commit()?;
    Ok(icons_added)
}

impl PortableEntry {
    /// When the entry was last modified (epoch milliseconds), as the mirror it
    /// was read from has it, for
    /// [`Engine::delete_moved_entry`](crate::Engine::delete_moved_entry).
    #[must_use]
    pub fn modified_at(&self) -> i64 {
        self.modified_at
    }

    /// The entry as it is now, then its old versions.
    fn versions(&self) -> impl Iterator<Item = &Entry> {
        std::iter::once(&self.entry).chain(&self.entry.history)
    }

    fn for_each_version(&mut self, mut change: impl FnMut(&mut Entry)) {
        self.entry.history.iter_mut().for_each(&mut change);
        change(&mut self.entry);
    }

    /// Make it a new entry, made `now`: no history, and never used.
    fn start_afresh(&mut self, now: Option<DateTime<Utc>>) {
        self.entry.history.iter_mut().for_each(wipe);
        self.entry.history.clear();
        let times = &mut self.entry.times;
        times.creation_time = now;
        times.last_modification_time = now;
        times.last_access_time = now;
        times.usage_count = 0;
        self.last_used_at = None;
    }

    /// The bytes of every attachment, those of old versions included.
    fn attachment_bytes(&self) -> Vec<&[u8]> {
        self.versions()
            .flat_map(|version| &version.attachments)
            .filter_map(|attachment| self.binaries.get(attachment.ref_id as usize))
            .map(|binary| binary.data.as_slice())
            .collect()
    }

    /// Put the icons in the pool of the vault `tx` writes, and point every
    /// version at them there. Returns whether the pool grew.
    fn rehome_icons(&mut self, tx: &Transaction<'_>) -> Result<bool, EngineError> {
        let used = self.icons_used();
        let mut grew = false;
        let mut rehomed: HashMap<Uuid, Uuid> = HashMap::new();
        for icon in self.icons.iter().filter(|icon| used.contains(&icon.uuid)) {
            let (uuid, added) = crate::meta::rehome_custom_icon(tx, icon)?;
            grew |= added;
            rehomed.insert(icon.uuid, uuid);
        }
        self.for_each_version(|version| {
            version.custom_icon_uuid = version
                .custom_icon_uuid
                .and_then(|uuid| rehomed.get(&uuid).copied());
        });
        Ok(grew)
    }

    fn icons_used(&self) -> HashSet<Uuid> {
        self.versions()
            .filter_map(|version| version.custom_icon_uuid)
            .collect()
    }
}

/// Wipe the secrets of one version.
fn wipe(version: &mut Entry) {
    version.password.zeroize();
    for field in &mut version.custom_fields {
        field.value.zeroize();
    }
}

#[cfg(test)]
mod tests {
    use crate::quiet::CHANGED_AT_KEY;
    use keepass_core::error::SaveTooLarge;
    use keepass_core::model::{
        Attachment, AutoTypeAssociation, CustomDataItem, CustomField, UnknownElement, Vault,
    };
    use keepass_core::protector::{ProtectorError, SessionKey};
    use keepass_merge::TOMBSTONE_CUSTOM_DATA_KEY;

    use super::*;

    const PROTECTED_BYTES: &[u8] = b"protected in the source's file";
    const UNSTORABLE_NAME: &str = "bad\u{1}.txt";
    const NOW_MS: i64 = 1_800_000_000_000;
    const NO_LIMIT: usize = keepass_core::crypto::compression::DEFAULT_LIMIT_BYTES;

    /// Each vault seals under its own key, so what is carried across still
    /// sealed for the source can't be read in the target.
    #[derive(Debug)]
    struct VaultKey(u8);

    impl FieldProtector for VaultKey {
        fn acquire_session_key(&self) -> Result<SessionKey, ProtectorError> {
            Ok(SessionKey::from_bytes([self.0; 32]))
        }
    }

    const SOURCE_KEY: VaultKey = VaultKey(1);
    const TARGET_KEY: VaultKey = VaultKey(2);

    /// A vault with only a root group, and that group.
    fn empty_vault() -> (Connection, Uuid) {
        let mut conn = Connection::open_in_memory().expect("in-memory db");
        crate::migrations::apply_pending(&mut conn).expect("migrate");
        conn.execute_batch("PRAGMA foreign_keys = ON")
            .expect("foreign keys");
        let root = Uuid::new_v4();
        conn.execute(
            "INSERT INTO \"group\" (uuid, parent_uuid, name, created_at, modified_at) \
             VALUES (?1, NULL, 'root', 0, 0)",
            params![root.to_string()],
        )
        .expect("root group");
        (conn, root)
    }

    fn at(secs: i64) -> Option<DateTime<Utc>> {
        DateTime::from_timestamp(secs, 0)
    }

    /// One version of an entry with every part a file can hold set, and told
    /// apart from other versions by `n`.
    fn full_version(id: Uuid, n: u32, icon: Uuid) -> Entry {
        let secs = 1_000_000 * i64::from(n);
        let mut e = Entry::empty(EntryId(id));
        e.title = format!("title {n}");
        e.username = format!("user {n}");
        e.password = format!("password {n}");
        e.url = format!("https://example.com/{n}");
        e.notes = format!("notes {n}");
        e.custom_fields = vec![
            CustomField::new("Secret", format!("secret {n}"), true),
            CustomField::new("Plain", format!("plain {n}"), false),
        ];
        e.tags = vec!["zebra".into(), format!("tag {n}")];
        e.foreground_color = format!("#00000{n}");
        e.background_color = format!("#10000{n}");
        e.override_url = format!("cmd://{n}");
        e.custom_icon_uuid = Some(icon);
        e.icon_id = n;
        e.custom_data = vec![CustomDataItem::new(
            "other-app".into(),
            format!("data {n}"),
            at(secs + 5),
        )];
        e.quality_check = false;
        e.previous_parent_group = Some(GroupId(Uuid::from_u128(u128::from(n))));
        e.auto_type.enabled = false;
        e.auto_type.data_transfer_obfuscation = 1;
        e.auto_type.default_sequence = format!("{{PASSWORD}}{n}");
        e.auto_type.associations = vec![AutoTypeAssociation::new("window", "{USERNAME}")];
        e.unknown_xml = vec![UnknownElement::new(
            "Future".into(),
            format!("<Future>{n}</Future>").into_bytes(),
        )];
        e.times.creation_time = at(1);
        e.times.last_modification_time = at(secs);
        e.times.last_access_time = at(secs + 1);
        e.times.expiry_time = at(secs + 2);
        e.times.expires = n == 2;
        e.times.usage_count = u64::from(n);
        e.times.location_changed = at(secs + 3);
        e
    }

    /// An entry with two old versions, each with an attachment and an icon
    /// that only it has.
    fn full_vault() -> (Connection, Uuid) {
        let (conn, root) = empty_vault();
        let id = Uuid::new_v4();
        let binaries = [
            Binary::new(b"first".to_vec(), false),
            Binary::new(b"second".to_vec(), false),
            Binary::new(PROTECTED_BYTES.to_vec(), true),
        ];
        let mut versions: Vec<Entry> = (0_u32..)
            .zip(&binaries)
            .map(|(n, _)| {
                let icon = CustomIcon::new(
                    Uuid::new_v4(),
                    vec![u8::try_from(n).unwrap(); 8],
                    format!("icon {n}"),
                    at(i64::from(n) + 50),
                );
                conn.execute(
                    "INSERT INTO meta_custom_icon (uuid, name, bytes, last_modified_at) \
                     VALUES (?1, ?2, ?3, ?4)",
                    params![
                        icon.uuid.to_string(),
                        icon.name,
                        icon.data,
                        icon.last_modified.map(|d| d.timestamp_millis())
                    ],
                )
                .expect("icon");
                let mut version = full_version(id, n + 1, icon.uuid);
                version.attachments = vec![Attachment::new("file.txt", n)];
                version
            })
            .collect();
        let mut entry = versions.pop().expect("a live version");
        entry.attachments.push(Attachment::new(UNSTORABLE_NAME, 0));
        entry.history = versions;
        entry.custom_data.push(CustomDataItem::new(
            TOMBSTONE_CUSTOM_DATA_KEY.into(),
            "[]".into(),
            None,
        ));
        entry.custom_data.push(CustomDataItem::new(
            CHANGED_AT_KEY.into(),
            r#"{"expiry":1}"#.into(),
            None,
        ));
        insert(&conn, &entry, root, &SOURCE_KEY, &binaries);
        (conn, id)
    }

    fn insert(conn: &Connection, e: &Entry, group: Uuid, key: &VaultKey, binaries: &[Binary]) {
        let session = key.acquire_session_key().expect("key");
        let bytes: Vec<&[u8]> = binaries.iter().map(|b| b.data.as_slice()).collect();
        crate::ingest::insert_entry(conn, e, GroupId(group), false, &[0; 32], &session, &bytes)
            .expect("insert");
        crate::ingest::mark_protected_blobs(conn, binaries).expect("protect");
    }

    fn import(
        conn: &mut Connection,
        root: Uuid,
        portable: PortableEntry,
        import_as: ImportAs,
        limit: usize,
    ) -> Result<Uuid, EngineError> {
        let id = Uuid::new_v4();
        import_entry(
            conn,
            &[0; 32],
            &TARGET_KEY,
            root,
            portable,
            import_as,
            NOW_MS,
            id,
            limit,
        )?;
        Ok(id)
    }

    /// The vault as a save would write it, in the file's own form, so that
    /// everything a file keeps for an entry is compared.
    fn projected(conn: &Connection, key: &VaultKey) -> Vault {
        crate::projection::project(conn, key).expect("project")
    }

    /// What a version says and holds, apart from where it is: its attachments
    /// by content and its icon by picture, which each vault numbers its own way.
    type Held = (Entry, Vec<(String, Vec<u8>, bool)>, Option<CustomIcon>);

    fn held(vault: &Vault, version: &Entry) -> Held {
        let mut e = version.clone();
        e.id = EntryId(Uuid::nil());
        e.history.clear();
        e.custom_fields.sort_by(|a, b| a.key.cmp(&b.key));
        let mut files: Vec<_> = std::mem::take(&mut e.attachments)
            .into_iter()
            .map(|a| {
                let binary = &vault.binaries[a.ref_id as usize];
                (a.name, binary.data.clone(), binary.protected)
            })
            .collect();
        files.sort();
        let icon = e.custom_icon_uuid.take().map(|uuid| {
            let mut icon = vault
                .meta
                .custom_icons
                .iter()
                .find(|icon| icon.uuid == uuid)
                .expect("the icon is in the pool")
                .clone();
            icon.uuid = Uuid::nil();
            icon
        });
        (e, files, icon)
    }

    fn all_held(vault: &Vault) -> Vec<Held> {
        let entry = &vault.root.entries[0];
        std::iter::once(entry)
            .chain(&entry.history)
            .map(|version| held(vault, version))
            .collect()
    }

    #[test]
    fn a_moved_entry_arrives_whole() {
        let (source, id) = full_vault();
        let (mut target, root) = empty_vault();
        source
            .execute("UPDATE entry SET last_used_at = 77000", [])
            .expect("last used");
        let before = projected(&source, &SOURCE_KEY);

        let portable = export_entry(&source, &SOURCE_KEY, id).expect("export");
        let new_id = import(&mut target, root, portable, ImportAs::Moved, NO_LIMIT).expect("move");

        let after = projected(&target, &TARGET_KEY);
        assert_eq!(after.root.entries[0].id.0, new_id);
        // All that may differ: where it was in the source, and the lists of
        // versions deleted from its history there and of when values changed.
        let mut expected = all_held(&before);
        for (version, ..) in &mut expected {
            version.previous_parent_group = None;
        }
        expected[0].0.times.location_changed = DateTime::from_timestamp_millis(NOW_MS);
        expected[0].0.custom_data.retain(|item| {
            ![TOMBSTONE_CUSTOM_DATA_KEY, CHANGED_AT_KEY].contains(&item.key.as_str())
        });
        assert_eq!(expected.len(), 3, "the entry and two old versions");
        assert_eq!(all_held(&after), expected);

        let last_used: i64 = target
            .query_row("SELECT last_used_at FROM entry", [], |r| r.get(0))
            .expect("last used");
        assert_eq!(last_used, 77000);
        let name: String = target
            .query_row(
                "SELECT attachment_name FROM entry_attachment ORDER BY attachment_name",
                [],
                |r| r.get(0),
            )
            .expect("name");
        assert_eq!(name, UNSTORABLE_NAME, "its names are kept as they are");
        assert_eq!(
            all_held(&projected(&source, &SOURCE_KEY)),
            all_held(&before),
            "the source is as it was"
        );
    }

    #[test]
    fn moving_there_and_back_changes_nothing() {
        let (mut source, id) = full_vault();
        let (mut target, target_root) = empty_vault();
        let source_root: Uuid = projected(&source, &SOURCE_KEY).root.id.0;

        let portable = export_entry(&source, &SOURCE_KEY, id).expect("export");
        let there = import(
            &mut target,
            target_root,
            portable,
            ImportAs::Moved,
            NO_LIMIT,
        )
        .expect("move there");
        let moved = all_held(&projected(&target, &TARGET_KEY));
        mutations::delete_entry(&mut source, id, NOW_MS).expect("delete the original");

        let portable = export_entry(&target, &TARGET_KEY, there).expect("export");
        let back = Uuid::new_v4();
        import_entry(
            &mut source,
            &[0; 32],
            &SOURCE_KEY,
            source_root,
            portable,
            ImportAs::Moved,
            NOW_MS,
            back,
            NO_LIMIT,
        )
        .expect("move back");

        let returned = projected(&source, &SOURCE_KEY);
        assert_eq!(all_held(&returned), moved);
        assert_eq!(returned.root.entries.len(), 1);
        assert_eq!(returned.root.entries[0].id.0, back);
    }

    #[test]
    fn a_copy_is_a_new_entry_without_history() {
        let (source, id) = full_vault();
        let (mut target, root) = empty_vault();
        let portable = export_entry(&source, &SOURCE_KEY, id).expect("export");
        import(&mut target, root, portable, ImportAs::Copy, NO_LIMIT).expect("copy");

        let before = projected(&source, &SOURCE_KEY);
        let after = projected(&target, &TARGET_KEY);
        let copied = all_held(&after);
        assert_eq!(copied.len(), 1, "no history");
        let mut expected = all_held(&before).swap_remove(0);
        let now = DateTime::from_timestamp_millis(NOW_MS);
        let entry = &mut expected.0;
        entry.previous_parent_group = None;
        entry.custom_data.retain(|item| {
            ![TOMBSTONE_CUSTOM_DATA_KEY, CHANGED_AT_KEY].contains(&item.key.as_str())
        });
        entry.times.creation_time = now;
        entry.times.last_modification_time = now;
        entry.times.last_access_time = now;
        entry.times.location_changed = now;
        entry.times.usage_count = 0;
        assert_eq!(copied[0], expected);
        assert_eq!(after.meta.custom_icons.len(), 1, "only the icon it uses");
        let last_used: Option<i64> = target
            .query_row("SELECT last_used_at FROM entry", [], |r| r.get(0))
            .expect("last used");
        assert_eq!(last_used, None);
    }

    /// The room is counted with the old versions' attachments, and a copy,
    /// which leaves them behind, needs none for them.
    #[test]
    fn old_versions_attachments_count_toward_the_room() {
        let (source, id) = full_vault();
        let (mut target, root) = empty_vault();
        let mut limit_for = |room: usize, import_as| {
            let limit = mutations::XML_ALLOWANCE_BYTES + room;
            let portable = export_entry(&source, &SOURCE_KEY, id).expect("export");
            import(&mut target, root, portable, import_as, limit)
        };
        let all = b"first".len() + b"second".len() + PROTECTED_BYTES.len();
        let live = b"first".len() + PROTECTED_BYTES.len();

        match limit_for(all - 1, ImportAs::Moved) {
            Err(EngineError::VaultTooLarge(SaveTooLarge::Payload { size, limit })) => {
                assert_eq!((size, limit), (all, all - 1));
            }
            other => panic!("expected VaultTooLarge, got {other:?}"),
        }
        limit_for(live, ImportAs::Copy).expect("a copy needs room only for its own");
        limit_for(all, ImportAs::Moved).expect("fits exactly");
    }

    /// Whichever write fails, nothing of the entry is left behind: here the
    /// last one, an old version, after the icons, the row and the files.
    #[test]
    fn a_failed_import_writes_nothing() {
        let (source, id) = full_vault();
        let (mut target, root) = empty_vault();
        target
            .execute_batch(
                "CREATE TRIGGER no_history BEFORE INSERT ON entry_history \
                 WHEN NEW.history_index = 1 BEGIN SELECT RAISE(ABORT, 'test'); END;",
            )
            .expect("trigger");
        let portable = export_entry(&source, &SOURCE_KEY, id).expect("export");
        let result = import(&mut target, root, portable, ImportAs::Moved, NO_LIMIT);
        assert!(matches!(result, Err(EngineError::Sqlite(_))), "{result:?}");
        for table in [
            "entry",
            "entry_history",
            "entry_attachment",
            "attachment_blob",
            "meta_custom_icon",
        ] {
            let rows: i64 = target
                .query_row(&format!("SELECT COUNT(*) FROM {table}"), [], |r| r.get(0))
                .expect("count");
            assert_eq!(rows, 0, "{table}");
        }
    }

    /// A move carries every old version, whatever the target's limit. The
    /// limit applies there from the entry's next edit, as to any entry.
    #[test]
    fn a_lower_history_limit_waits_for_the_next_edit() {
        let (source, id) = full_vault();
        let (mut target, root) = empty_vault();
        crate::meta::write_history_max_items(&target, 1).expect("limit");
        let portable = export_entry(&source, &SOURCE_KEY, id).expect("export");
        let moved = import(&mut target, root, portable, ImportAs::Moved, NO_LIMIT).expect("move");
        let versions = |conn: &Connection| {
            crate::projection::load_entry_history(conn, moved)
                .expect("history")
                .into_iter()
                .map(|version| version.title)
                .collect::<Vec<_>>()
        };
        assert_eq!(versions(&target), ["title 1", "title 2"]);

        let update = crate::model::EntryUpdate {
            notes: Some("edited".into()),
            ..Default::default()
        };
        mutations::update_entry(&mut target, &[0; 32], &TARGET_KEY, moved, update, NOW_MS)
            .expect("edit");
        assert_eq!(versions(&target), ["title 3"]);
    }

    /// A mirror from before a field was kept in one table only can hold a name
    /// as a plain field and a protected one. Both arrive, named as the file
    /// would name them.
    #[test]
    fn a_name_held_plain_and_protected_keeps_both_values() {
        let (source, id) = full_vault();
        let (mut target, root) = empty_vault();
        source
            .execute(
                "INSERT INTO entry_custom_field (entry_uuid, field_name, value) \
                 VALUES (?1, 'Secret', 'the plain one')",
                params![id.to_string()],
            )
            .expect("same name, plain");
        let portable = export_entry(&source, &SOURCE_KEY, id).expect("export");
        import(&mut target, root, portable, ImportAs::Moved, NO_LIMIT).expect("move");

        let after = projected(&target, &TARGET_KEY);
        let value = |name: &str| {
            let fields = &after.root.entries[0].custom_fields;
            let field = fields.iter().find(|f| f.key == name).expect(name);
            (field.value.clone(), field.protected)
        };
        assert_eq!(value("Secret"), ("secret 3".to_owned(), true));
        assert_eq!(value("Secret (2)"), ("the plain one".to_owned(), false));
    }

    /// A file that can't be read fails the export. An entry exported without
    /// it would look whole, and the original would then be deleted.
    #[test]
    fn an_unreadable_attachment_fails_the_export() {
        let (source, id) = full_vault();
        source
            .execute_batch(
                "PRAGMA ignore_check_constraints = ON; \
                 UPDATE attachment_blob SET size = 'not a number'",
            )
            .expect("damage");
        let result = export_entry(&source, &SOURCE_KEY, id);
        assert!(matches!(result, Err(EngineError::Sqlite(_))), "{result:?}");
    }

    #[test]
    fn the_debug_form_shows_nothing_of_the_entry() {
        let (source, id) = full_vault();
        let portable = export_entry(&source, &SOURCE_KEY, id).expect("export");
        assert_eq!(format!("{portable:?}"), "PortableEntry(..)");
    }
}
