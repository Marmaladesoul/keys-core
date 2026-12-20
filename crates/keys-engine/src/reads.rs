//! Read-side query implementations for the public [`Engine`] surface.
//!
//! Houses the SQL for the entry-listing methods (task 3.1) — keeps
//! [`crate::engine`] focused on lifecycle/wiring while the row-mapping
//! logic lives next to the schema it reads.
//!
//! ## Ordering
//!
//! `list_entries` orders by `entry.modified_at DESC` (most-recently
//! modified first). That mirrors how the Swift entry list pane orders
//! today and is the most useful default for the detail pane caller.
//! Smart folders and future sort-aware variants can override.
//!
//! ## Pagination
//!
//! [`Pagination::all()`] sets `limit = u64::MAX`. We map that onto
//! `SQLite`'s `LIMIT -1` sentinel ("no limit") so the planner doesn't
//! waste effort trying to honour `u64::MAX` as a literal. Any other
//! value clamps into the `i64` `SQLite` parameter type — values above
//! `i64::MAX` saturate to "no limit", which is consistent with the
//! `all()` semantics.
//!
//! ## Custom fields
//!
//! [`EntryFull::custom_fields`] surfaces both flavours: protected slots
//! (from `entry_protected`, with `is_protected = true`) and
//! non-protected slots (from `entry_custom_field`, migration 0002,
//! with `is_protected = false`). The canonical `Password` slot is
//! filtered out — callers fetch that via `reveal_password`.
//!
//! [`Engine`]: crate::Engine
//! [`Pagination::all()`]: crate::Pagination::all
//! [`EntryFull::custom_fields`]: crate::EntryFull::custom_fields

use std::cmp::Reverse;

use rusqlite::{Connection, OptionalExtension, params};
use uuid::Uuid;

use crate::error::EngineError;
use crate::history_snapshot::HistorySnapshotIo;
use crate::model::{
    AttachmentRef, CustomFieldRef, EntryFull, EntrySummary, GroupNode, HistoricEntry, IconRef,
    Pagination, RecycleBinFilter, SearchScope, StrengthBucket,
};
use crate::url_matcher;
use crate::util::codec::hex_to_bytes;
use crate::util::row::{builtin_icon_index, parse_optional_uuid_col, parse_uuid_col};

/// The text of [`BIN_SUBTREE_CTE`], as a macro so [`ENTRY_IN_BIN`] can
/// `concat!` the same walk rather than restate it.
macro_rules! bin_subtree_cte {
    () => {
        "WITH RECURSIVE bin_subtree(uuid) AS ( \
             SELECT uuid FROM \"group\" WHERE is_recycle_bin = 1 \
             UNION \
             SELECT g.uuid FROM \"group\" g \
                 JOIN bin_subtree b ON g.parent_uuid = b.uuid \
         ) "
    };
}

/// Recursive CTE naming every group in the recycle-bin subtree (the
/// `is_recycle_bin` group and all its descendants). Bin membership is
/// decided against this — entry ancestry — never the per-entry
/// `is_recycled` flag; see [`entry_count_excluding_recycle_bin`] for
/// why the flag is stale on a warm mirror after a group recycle. `UNION`
/// (not `UNION ALL`) ends the walk in a damaged tree with a parent loop,
/// as [`SUBTREE_GROUPS_CTE`] does.
pub(crate) const BIN_SUBTREE_CTE: &str = bin_subtree_cte!();

/// The text of [`ENTRY_IN_BIN`], as a macro so [`SUMMARY_COLUMNS`] can
/// `concat!` it.
macro_rules! entry_in_bin {
    () => {
        concat!(
            "(entry.group_uuid IN (",
            bin_subtree_cte!(),
            "SELECT uuid FROM bin_subtree))"
        )
    };
}

/// SQL expression, true when the row's `entry` sits in the Recycle Bin or
/// any group under it: [`BIN_SUBTREE_CTE`] as a self-contained subquery,
/// so a select list carries it without its statement declaring the CTE.
/// SQLite evaluates the uncorrelated subquery once per statement.
pub(crate) const ENTRY_IN_BIN: &str = entry_in_bin!();

/// SQL fragment listing the columns `EntrySummary` needs, plus the
/// correlated attachment-count subquery and [`ENTRY_IN_BIN`]. Kept as a
/// constant so every summary read stays in lock-step.
pub(crate) const SUMMARY_COLUMNS: &str = concat!(
    "uuid, group_uuid, title, username, url, url_host, notes, \
    created_at, modified_at, accessed_at, last_used_at, \
    password_strength_bucket, password_entropy, \
    icon_index, icon_custom_uuid, \
    (SELECT COUNT(*) FROM entry_attachment ea WHERE ea.entry_uuid = entry.uuid) \
        AS attachment_count, \
    has_totp, ",
    entry_in_bin!()
);

/// WHERE fragment excluding entries whose group sits in the
/// [`BIN_SUBTREE_CTE`] subtree. Kept beside the CTE so the clause and
/// the CTE's column name can't drift apart across its call sites.
pub(crate) const BIN_MEMBER_EXCLUDE_CLAUSE: &str =
    " AND entry.group_uuid NOT IN (SELECT uuid FROM bin_subtree)";

pub(crate) fn list_entries(
    conn: &Connection,
    group: Option<Uuid>,
    page: Pagination,
) -> Result<Vec<EntrySummary>, EngineError> {
    let (limit, offset) = clamp_page(page);

    let rows = if let Some(group_uuid) = group {
        let sql = format!(
            "SELECT {SUMMARY_COLUMNS} FROM entry \
             WHERE group_uuid = ?1 \
             ORDER BY modified_at DESC, uuid ASC \
             LIMIT ?2 OFFSET ?3"
        );
        let mut stmt = conn.prepare(&sql)?;
        stmt.query_map(
            params![group_uuid.to_string(), limit, offset],
            row_to_summary,
        )?
        .collect::<Result<Vec<_>, _>>()?
    } else {
        let sql = format!(
            "SELECT {SUMMARY_COLUMNS} FROM entry \
             ORDER BY modified_at DESC, uuid ASC \
             LIMIT ?1 OFFSET ?2"
        );
        let mut stmt = conn.prepare(&sql)?;
        stmt.query_map(params![limit, offset], row_to_summary)?
            .collect::<Result<Vec<_>, _>>()?
    };

    Ok(rows)
}

pub(crate) fn entry(conn: &Connection, uuid: Uuid) -> Result<Option<EntryFull>, EngineError> {
    let uuid_str = uuid.to_string();

    // Recycled is bin-subtree membership, as every other read decides it:
    // the stored `is_recycled` column is not read, as a group moved into
    // (or out of) the bin leaves its entries' columns as they were.
    let mut stmt = conn.prepare(&format!(
        "SELECT uuid, group_uuid, title, username, url, url_host, notes, \
                created_at, modified_at, accessed_at, last_used_at, expires_at, \
                {ENTRY_IN_BIN}, \
                password_strength_bucket, password_entropy, \
                icon_index, icon_custom_uuid, has_totp \
         FROM entry WHERE uuid = ?1"
    ))?;

    let row = stmt
        .query_row(params![uuid_str], |r| {
            Ok(EntryFullRow {
                uuid: parse_uuid_col(r, 0)?,
                group_uuid: parse_uuid_col(r, 1)?,
                title: r.get(2)?,
                username: r.get(3)?,
                url: r.get(4)?,
                url_host: r.get(5)?,
                notes: r.get(6)?,
                created_at: r.get(7)?,
                modified_at: r.get(8)?,
                accessed_at: r.get(9)?,
                last_used_at: r.get(10)?,
                expires_at: r.get(11)?,
                is_recycled: r.get::<_, i64>(12)? != 0,
                password_strength_bucket: r.get(13)?,
                password_entropy: r.get(14)?,
                icon_index: r.get(15)?,
                icon_custom_uuid: parse_optional_uuid_col(r, 16)?,
                has_totp: r.get::<_, i64>(17)? != 0,
            })
        })
        .optional()?;

    let Some(row) = row else { return Ok(None) };

    let tags = load_tags_for(conn, &uuid_str)?;
    let attachments = load_attachments_for(conn, &uuid_str)?;
    let custom_fields = load_custom_fields_for(conn, &uuid_str)?;
    let history_count = load_history_count_for(conn, &uuid_str)?;
    let custom_data = load_entry_custom_data_for(conn, &uuid_str)?;

    Ok(Some(EntryFull {
        uuid: row.uuid,
        group_uuid: row.group_uuid,
        title: row.title,
        username: row.username,
        url: row.url,
        url_host: row.url_host,
        notes: row.notes,
        created_at: row.created_at,
        modified_at: row.modified_at,
        accessed_at: row.accessed_at,
        last_used_at: row.last_used_at,
        expires_at: row.expires_at,
        is_recycled: row.is_recycled,
        password_strength_bucket: row
            .password_strength_bucket
            .and_then(strength_bucket_from_i64),
        password_entropy: row.password_entropy,
        icon: icon_ref_from(row.icon_index, row.icon_custom_uuid),
        has_totp: row.has_totp,
        custom_fields,
        tags,
        attachments,
        history_count,
        custom_data,
    }))
}

/// Return the full group tree as a flat list, ordered so the root
/// group (NULL `parent_uuid`) comes first, then siblings by
/// `sort_order` (with `name` as a tie-breaker for legacy rows that
/// haven't been re-ingested since migration 0004 and therefore all
/// share the default `sort_order = 0`).
///
/// `entry_count_direct` is a plain count of the entries whose
/// `group_uuid` matches the row — location alone decides attribution,
/// never the per-entry `is_recycled` flag. Recycling an entry moves it
/// into the bin group, so it counts there; recycling a *group* only
/// re-parents the group under the bin, entries still inside, so they
/// keep counting on that group (a client wanting "how much is in the
/// Trash?" sums the bin subtree). The bin-subtree membership rule the
/// other read paths splice in via [`BIN_SUBTREE_CTE`] needs no clause
/// here: for a direct count an entry's bin membership is exactly its
/// own group's, so "exclude bin members, except under the bin" filters
/// nothing. Filtering on `is_recycled` instead did filter — wrongly:
/// the flag is warm-stale after a group recycle (see
/// [`entry_count_excluding_recycle_bin`]), so entries buried under one
/// counted warm but dropped out of *every* group's count after a
/// reopen re-derived the flag — the same vault reporting different
/// counts warm vs cold.
pub(crate) fn group_tree(conn: &Connection) -> Result<Vec<GroupNode>, EngineError> {
    let mut stmt = conn.prepare(
        "SELECT uuid, parent_uuid, name, icon_index, icon_custom_uuid, is_recycle_bin, \
                sort_order, \
                (SELECT COUNT(*) FROM entry \
                 WHERE entry.group_uuid = \"group\".uuid) \
                    AS entry_count_direct \
         FROM \"group\" \
         ORDER BY (parent_uuid IS NOT NULL), sort_order ASC, name ASC, uuid ASC",
    )?;

    let rows = stmt
        .query_map([], |r| {
            let sort_order_i64: i64 = r.get(6)?;
            let count_i64: i64 = r.get(7)?;
            Ok(GroupNode {
                uuid: parse_uuid_col(r, 0)?,
                parent_uuid: parse_optional_uuid_col(r, 1)?,
                name: r.get(2)?,
                icon: icon_ref_from(r.get(3)?, parse_optional_uuid_col(r, 4)?),
                is_recycle_bin: r.get::<_, i64>(5)? != 0,
                sort_order: u32_from_db_column(sort_order_i64, 6)?,
                entry_count_direct: u32_from_db_column(count_i64, 7)?,
            })
        })?
        .collect::<Result<Vec<_>, _>>()?;

    Ok(rows)
}

/// Defensive iteration cap for `is_descendant_of`'s `parent_uuid` walk.
///
/// A real vault is a tree, so the walk terminates at the root after at
/// most `<tree depth>` steps. The cap exists to guard against malformed
/// vaults that contain a cycle (`parent_uuid` chain that never reaches
/// `NULL`). 1024 is comfortably above any realistic group nesting depth
/// — `KeePass` UIs become unusable long before that — and keeps the
/// worst-case unbounded.
const MAX_ANCESTRY_WALK: usize = 1024;

/// Return the parent group's UUID for `child_uuid`, or `Ok(None)` if
/// `child_uuid` is the root group.
///
/// Returns [`EngineError::NotFound`] (`entity = "group"`) if no group
/// with that UUID exists.
pub(crate) fn group_parent_uuid(
    conn: &Connection,
    child_uuid: Uuid,
) -> Result<Option<Uuid>, EngineError> {
    let row: Option<Option<String>> = conn
        .query_row(
            "SELECT parent_uuid FROM \"group\" WHERE uuid = ?1",
            params![child_uuid.to_string()],
            |r| r.get(0),
        )
        .optional()?;

    match row {
        None => Err(EngineError::NotFound { entity: "group" }),
        Some(None) => Ok(None),
        Some(Some(s)) => Uuid::parse_str(&s).map(Some).map_err(|e| {
            rusqlite::Error::FromSqlConversionFailure(0, rusqlite::types::Type::Text, Box::new(e))
                .into()
        }),
    }
}

/// Walk `group_uuid`'s `parent_uuid` chain; return `true` if it passes
/// through `ancestor_uuid`. Not inclusive — a group is not its own
/// descendant.
///
/// Returns [`EngineError::NotFound`] (`entity = "group"`) if
/// `group_uuid` doesn't match any row. A non-existent `ancestor_uuid`
/// is not an error: the walk just terminates at root with `false`.
///
/// Capped at [`MAX_ANCESTRY_WALK`] iterations as a defensive guard
/// against `parent_uuid` cycles in malformed user vaults; a cycle
/// returns `false` rather than spinning.
pub(crate) fn is_descendant_of(
    conn: &Connection,
    group_uuid: Uuid,
    ancestor_uuid: Uuid,
) -> Result<bool, EngineError> {
    if group_uuid == ancestor_uuid {
        // Per chosen semantics: a group is not its own descendant.
        // Still validate that the group exists so the "not found"
        // contract holds.
        let exists: Option<i64> = conn
            .query_row(
                "SELECT 1 FROM \"group\" WHERE uuid = ?1",
                params![group_uuid.to_string()],
                |r| r.get(0),
            )
            .optional()?;
        return if exists.is_some() {
            Ok(false)
        } else {
            Err(EngineError::NotFound { entity: "group" })
        };
    }

    let mut stmt = conn.prepare("SELECT parent_uuid FROM \"group\" WHERE uuid = ?1")?;
    let mut current = group_uuid;

    for _ in 0..MAX_ANCESTRY_WALK {
        let row: Option<Option<String>> = stmt
            .query_row(params![current.to_string()], |r| r.get(0))
            .optional()?;
        match row {
            // First lookup miss → caller's `group_uuid` doesn't exist.
            // Subsequent misses are impossible (each `parent_uuid` we
            // followed came from an existing row); if one does happen
            // due to a referential-integrity break, treat it as "walk
            // ended" and return false.
            None if current == group_uuid => {
                return Err(EngineError::NotFound { entity: "group" });
            }
            // Reached the root without matching, or hit a dangling
            // `parent_uuid` (treat the same as "walk ended").
            None | Some(None) => return Ok(false),
            Some(Some(parent_str)) => {
                let parent = Uuid::parse_str(&parent_str).map_err(|e| {
                    EngineError::from(rusqlite::Error::FromSqlConversionFailure(
                        0,
                        rusqlite::types::Type::Text,
                        Box::new(e),
                    ))
                })?;
                if parent == ancestor_uuid {
                    return Ok(true);
                }
                current = parent;
            }
        }
    }
    // Cap hit — treat as "no, with a clean conscience". A real vault
    // can't reach this; a vault with a cycle does, and `false` is the
    // safer default than spinning or panicking.
    Ok(false)
}

/// Recursive CTE that expands a group's subtree from live `parent_uuid`
/// edges — the single source of truth for "which groups sit under this
/// root". `?1` binds the root UUID. Two projections consume it below:
/// the group UUIDs directly, and the entries joined onto those groups.
///
/// `UNION` (not `UNION ALL`) is what keeps it cycle-safe: a malformed
/// vault with a `parent_uuid` cycle can't spin, because a group already
/// in `subtree` is never re-added. There are finitely many groups, so
/// the recursion always terminates.
const SUBTREE_GROUPS_CTE: &str = "WITH RECURSIVE subtree(uuid) AS ( \
         SELECT uuid FROM \"group\" WHERE uuid = ?1 \
         UNION \
         SELECT g.uuid FROM \"group\" g \
             JOIN subtree s ON g.parent_uuid = s.uuid \
     )";

/// `NotFound` unless a group row with `uuid` exists. Lets the subtree
/// readers reject a missing root explicitly rather than folding it into
/// an empty result — an empty set is a legitimate answer (a real group
/// with no entries), so overloading it to also mean "no such group"
/// would be an in-band sentinel a caller can't safely disambiguate.
fn require_group_exists(conn: &Connection, uuid: Uuid) -> Result<(), EngineError> {
    let exists: Option<i64> = conn
        .query_row(
            "SELECT 1 FROM \"group\" WHERE uuid = ?1",
            params![uuid.to_string()],
            |r| r.get(0),
        )
        .optional()?;
    if exists.is_some() {
        Ok(())
    } else {
        Err(EngineError::NotFound { entity: "group" })
    }
}

/// Return every group UUID inside the subtree rooted at `root_uuid`,
/// **including `root_uuid` itself** (inclusive — the counterpart to the
/// exclusive [`is_descendant_of`]). Ordered by UUID for a deterministic
/// result.
///
/// Membership is derived purely from `parent_uuid` ancestry, so it is
/// correct the instant a group is re-parented (e.g. a warm recycle that
/// moves a group under the bin) — it never consults the per-entry
/// `is_recycled` flag, which lags such a move until the next
/// ingest/reconcile.
///
/// # Errors
///
/// - [`EngineError::NotFound`] (`entity = "group"`) if `root_uuid`
///   doesn't match any group row.
/// - [`EngineError::Sqlite`] on query failure.
pub(crate) fn group_uuids_in_subtree(
    conn: &Connection,
    root_uuid: Uuid,
) -> Result<Vec<Uuid>, EngineError> {
    require_group_exists(conn, root_uuid)?;
    let sql = format!("{SUBTREE_GROUPS_CTE} SELECT uuid FROM subtree ORDER BY uuid");
    let mut stmt = conn.prepare(&sql)?;
    let rows = stmt
        .query_map(params![root_uuid.to_string()], |r| parse_uuid_col(r, 0))?
        .collect::<Result<Vec<_>, _>>()?;
    Ok(rows)
}

/// Return every entry UUID located anywhere inside the subtree rooted at
/// `root_uuid` (root group included), ordered by UUID.
///
/// Like [`group_uuids_in_subtree`], membership follows group ancestry
/// alone, so an entry buried in a freshly-recycled subgroup is reported
/// immediately — before its `is_recycled` flag catches up. A single
/// query joins entries onto the subtree; no per-group round trip.
///
/// # Errors
///
/// - [`EngineError::NotFound`] (`entity = "group"`) if `root_uuid`
///   doesn't match any group row.
/// - [`EngineError::Sqlite`] on query failure.
pub(crate) fn entry_uuids_in_subtree(
    conn: &Connection,
    root_uuid: Uuid,
) -> Result<Vec<Uuid>, EngineError> {
    require_group_exists(conn, root_uuid)?;
    let sql = format!(
        "{SUBTREE_GROUPS_CTE} \
         SELECT e.uuid FROM entry e JOIN subtree s ON e.group_uuid = s.uuid \
         ORDER BY e.uuid"
    );
    let mut stmt = conn.prepare(&sql)?;
    let rows = stmt
        .query_map(params![root_uuid.to_string()], |r| parse_uuid_col(r, 0))?
        .collect::<Result<Vec<_>, _>>()?;
    Ok(rows)
}

/// Case-insensitive substring search across entry fields, scoped by
/// [`SearchScope`].
///
/// # Matching semantics
///
/// The query is trimmed and split on whitespace into tokens. An entry
/// matches when **every** token appears as a case-insensitive
/// substring of at least one in-scope field — i.e. tokens AND, fields
/// OR. This is what users intuitively expect from a text box:
/// typing `manag` finds entries titled `Management` and typing `one
/// two` finds an entry titled `Tone and Atwog`.
///
/// # Scope
///
/// - [`SearchScope::AnyField`] — title, username, url, notes, tag
///   names, and non-protected custom fields (both the field name and
///   its value).
/// - [`SearchScope::TitleOnly`] — title only.
/// - [`SearchScope::NotesOnly`] — notes only.
///
/// Protected fields (passwords, custom protected fields) are never
/// searched — they live encrypted in `entry_protected`, out of reach
/// of a plaintext `LIKE`.
///
/// # Recycle bin
///
/// `bin` decides how the recycle bin participates — an explicit caller
/// choice, never an implicit policy (a "Deleted items" view must be
/// able to search *inside* the bin). Bin membership is decided by
/// bin-subtree **ancestry** (a recursive walk down from the
/// `is_recycle_bin` group), not the per-entry `is_recycled` flag:
/// recycling a *group* re-parents it under the bin but leaves its
/// descendant entries' `is_recycled = 0` in the live mirror until the
/// next ingest re-derives the flag, so a flag-based filter would leak
/// those buried entries into live search results in exactly the
/// warm-mirror state a client searches right after the mutation (same
/// rationale as [`entry_count_excluding_recycle_bin`]).
///
/// The bin is the designated bin group whether or not the bin is enabled: a vault
/// file may designate a bin with the bin disabled, recycles still move into
/// it (`mutations::bin_for_recycling`), and `KeePassXC` counts its contents
/// as recycled. With no bin group nothing is recycled:
/// [`RecycleBinFilter::ExcludeRecycled`] and
/// [`RecycleBinFilter::IncludeRecycled`] both match every entry, and
/// [`RecycleBinFilter::RecycledOnly`] returns nothing.
///
/// # Empty query
///
/// Empty / whitespace-only queries return an empty Vec without
/// touching the database.
///
/// # Ordering
///
/// Alphabetical by title (case-insensitive), then by uuid for
/// determinism. There's no relevance ranking — substring match is
/// binary and the client re-sorts by user preference anyway.
pub(crate) fn search(
    conn: &Connection,
    query: &str,
    scope: SearchScope,
    bin: RecycleBinFilter,
    page: Pagination,
) -> Result<Vec<EntrySummary>, EngineError> {
    let trimmed = query.trim();
    if trimmed.is_empty() {
        return Ok(Vec::new());
    }

    // Resolve the bin filter to a (CTE, extra WHERE clause) pair up
    // front. `NOT IN` an empty subtree (no bin group) is true for every
    // row, and `IN` it is false — both correct: nothing is recycled.
    let (cte, bin_clause) = match bin {
        RecycleBinFilter::IncludeRecycled => ("", ""),
        RecycleBinFilter::ExcludeRecycled => (BIN_SUBTREE_CTE, BIN_MEMBER_EXCLUDE_CLAUSE),
        RecycleBinFilter::RecycledOnly => (
            BIN_SUBTREE_CTE,
            " AND entry.group_uuid IN (SELECT uuid FROM bin_subtree)",
        ),
    };

    let tokens: Vec<String> = trimmed
        .split_whitespace()
        .map(|t| format!("%{}%", escape_like(t)))
        .collect();
    if tokens.is_empty() {
        return Ok(Vec::new());
    }

    let (limit, offset) = clamp_page(page);

    // Build a per-token clause that ANDs across tokens, ORs across
    // fields inside the scope. `?n` placeholders for each token's
    // LIKE pattern; trailing two placeholders are limit/offset.
    let per_token_clause: &str = match scope {
        SearchScope::AnyField => {
            // Non-protected custom fields (`entry_custom_field`) are the
            // extra attributes a client shows below the canonical columns;
            // matching both their name and value is what "Any Field" means
            // to a user staring at one on the entry. Protected custom
            // fields live encrypted in `entry_protected` and are absent
            // here by construction, so this clause can't leak them.
            "(entry.title    LIKE ?{n} ESCAPE '\\' COLLATE NOCASE \
              OR entry.username LIKE ?{n} ESCAPE '\\' COLLATE NOCASE \
              OR entry.url      LIKE ?{n} ESCAPE '\\' COLLATE NOCASE \
              OR entry.notes    LIKE ?{n} ESCAPE '\\' COLLATE NOCASE \
              OR EXISTS ( \
                  SELECT 1 FROM entry_tag et \
                  JOIN tag t ON t.id = et.tag_id \
                  WHERE et.entry_uuid = entry.uuid \
                    AND t.name LIKE ?{n} ESCAPE '\\' COLLATE NOCASE \
              ) \
              OR EXISTS ( \
                  SELECT 1 FROM entry_custom_field ecf \
                  WHERE ecf.entry_uuid = entry.uuid \
                    AND (ecf.field_name LIKE ?{n} ESCAPE '\\' COLLATE NOCASE \
                         OR ecf.value   LIKE ?{n} ESCAPE '\\' COLLATE NOCASE) \
              ))"
        }
        SearchScope::TitleOnly => "(entry.title LIKE ?{n} ESCAPE '\\' COLLATE NOCASE)",
        SearchScope::NotesOnly => "(entry.notes LIKE ?{n} ESCAPE '\\' COLLATE NOCASE)",
    };

    let where_clause = tokens
        .iter()
        .enumerate()
        .map(|(i, _)| per_token_clause.replace("?{n}", &format!("?{}", i + 1)))
        .collect::<Vec<_>>()
        .join(" AND ");

    let limit_placeholder = tokens.len() + 1;
    let offset_placeholder = tokens.len() + 2;

    let sql = format!(
        "{cte}SELECT {SUMMARY_COLUMNS} \
         FROM entry \
         WHERE ({where_clause}){bin_clause} \
         ORDER BY entry.title COLLATE NOCASE ASC, entry.uuid ASC \
         LIMIT ?{limit_placeholder} OFFSET ?{offset_placeholder}"
    );

    let mut stmt = conn.prepare(&sql)?;
    let mut params: Vec<&dyn rusqlite::ToSql> =
        tokens.iter().map(|t| t as &dyn rusqlite::ToSql).collect();
    params.push(&limit);
    params.push(&offset);

    let rows = stmt
        .query_map(rusqlite::params_from_iter(params), row_to_summary)?
        .collect::<Result<Vec<_>, _>>()?;
    Ok(rows)
}

/// Find entries matching an `AutoFill` service identifier.
///
/// The identifier can be a bare host (`google.com`), a `host:port`, a
/// full URL (`https://accounts.google.com/signin?...`), or anything in
/// between. It is reduced to a [`url_matcher::Site`], the same host
/// normalisation and Public Suffix List lookup behind
/// [`url_matcher::credential_domain`], and each entry's stored host is
/// matched against it in two tiers, most specific first:
///
/// 1. **Same host**: the entry's host, `www.` stripped, equals the
///    identifier's.
/// 2. **Same site**: the entry's host has the identifier's registrable
///    domain. `accounts.google.com` finds an entry saved as
///    `google.com` and vice versa, while one hosted tenant
///    (`alice.github.io`, `bucket.s3.amazonaws.com`) never finds
///    another's, nor the suffix's own operator (`console.amazonaws.com`).
///    An IP literal, a single-label host and a public suffix have no
///    registrable domain, so they match on the same host only.
///
/// Web URLs (`http`, `https`, or no scheme) and other URLs never match
/// each other: an entry saved as `androidapp://com.example.app` is not
/// offered on the web host `com.example.app`, which its app's owner need
/// not own, and an `androidapp://` identifier gets no web entry. A
/// non-web entry matches only an identifier with the same scheme and the
/// same host.
///
/// An entry's host is its indexed `url_host`, under its stored URL's
/// scheme. When that is empty because the stored URL has no scheme
/// (`example.com/login`), the stored URL is read as a bare web host by
/// the same normalisation, unless it carries user-info
/// (`mailto:help@example.com` names no site). Nothing matches on a
/// substring of the URL, and an identifier with no host matches nothing.
///
/// Recycled entries are excluded — by bin-subtree **membership**, not
/// the per-entry `is_recycled` flag, the bin being the designated bin
/// group whether or not the bin is enabled (see [`search`]). Same
/// warm-mirror rationale as [`search`]'s recycle-bin notes: a flag
/// filter would keep serving entries buried in a just-recycled group
/// until the next ingest re-derives the flag from ancestry — exactly
/// the in-session state a client fills from right after the mutation.
///
/// Results are ordered by tier, then `last_used_at DESC NULLS LAST`,
/// then `modified_at DESC`, then `uuid ASC` for determinism, and capped
/// at `limit` rows.
pub(crate) fn search_by_service(
    conn: &Connection,
    identifier: &str,
    limit: usize,
) -> Result<Vec<EntrySummary>, EngineError> {
    let Some(site) = url_matcher::site(identifier) else {
        return Ok(Vec::new());
    };
    if limit == 0 {
        return Ok(Vec::new());
    }

    // Bin exclusion is by subtree membership, spliced in as a leading
    // CTE. `NOT IN` an empty subtree (no bin group) is true for every
    // row — correct: nothing is recycled.

    // The WHERE clause only narrows the candidates on the indexed
    // `url_host` column; `service_tier` makes the match. A stored URL
    // with no scheme has an empty `url_host` and can only be judged
    // there, so every such row is a candidate, which is why this scan
    // reads only the columns the match and the ordering need. A stored
    // `www.` host is the same host, and `%.<domain>` catches subdomains
    // (`www.` included); the domain comes from a parsed host, but
    // escape it anyway as defence in depth.
    let mut host_params = vec![site.host.clone(), format!("www.{}", site.host)];
    let domain_clause = if let Some(domain) = &site.registrable {
        host_params.push(domain.clone());
        host_params.push(format!("%.{}", escape_like(domain)));
        "OR entry.url_host = ?3 OR entry.url_host LIKE ?4 ESCAPE '\\'"
    } else {
        ""
    };
    let sql = format!(
        "{BIN_SUBTREE_CTE}SELECT entry.uuid, entry.url_host, entry.url, entry.last_used_at, \
                entry.modified_at \
         FROM entry \
         WHERE (entry.url_host = ?1 OR entry.url_host = ?2 {domain_clause} \
                OR (entry.url_host = '' AND entry.url <> '')){BIN_MEMBER_EXCLUDE_CLAUSE}"
    );

    let mut stmt = conn.prepare(&sql)?;
    let mut rows = stmt.query(rusqlite::params_from_iter(&host_params))?;
    let mut ranked = Vec::new();
    while let Some(r) = rows.next()? {
        let url_host: String = r.get(1)?;
        let url: String = r.get(2)?;
        if let Some(tier) = service_tier(&site, &url_host, &url) {
            let last_used_at: Option<i64> = r.get(3)?;
            let modified_at: i64 = r.get(4)?;
            ranked.push((tier, last_used_at, modified_at, parse_uuid_col(r, 0)?));
        }
    }
    // `Reverse` of an `Option` puts `None` last: most recently used
    // first, never used last.
    ranked.sort_by_key(|&(tier, last_used_at, modified_at, uuid)| {
        (tier, Reverse(last_used_at), Reverse(modified_at), uuid)
    });
    ranked.truncate(limit);

    // One statement per hit, so the summary's bin walk runs per hit (at
    // most `limit` times; indexed). It always reads false here, as the
    // candidate scan above already left out everything in the bin.
    let mut summary = conn.prepare(&format!(
        "SELECT {SUMMARY_COLUMNS} FROM entry WHERE uuid = ?1"
    ))?;
    ranked
        .into_iter()
        .map(|(.., uuid)| Ok(summary.query_row(params![uuid.to_string()], row_to_summary)?))
        .collect()
}

/// How closely an entry matches a service identifier's site, best
/// first. See [`search_by_service`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum ServiceTier {
    SameHost,
    SameSite,
}

/// The tier at which an entry with `url_host` and `url` matches
/// `site`, or `None`. Sites named by different kinds of URL never match
/// (see [`url_matcher::Scheme`]); a non-web site has no registrable
/// domain, so it matches on the same host only.
fn service_tier(site: &url_matcher::Site, url_host: &str, url: &str) -> Option<ServiceTier> {
    let entry = url_matcher::stored_site(url_host, url)?;
    if entry.scheme != site.scheme {
        return None;
    }
    if entry.host == site.host {
        return Some(ServiceTier::SameHost);
    }
    let same_site = entry.registrable.is_some() && entry.registrable == site.registrable;
    same_site.then_some(ServiceTier::SameSite)
}

/// Escape a string for use in a `LIKE` pattern with `ESCAPE '\\'`.
/// `%` and `_` are LIKE-wildcards; `\` is the chosen escape character.
fn escape_like(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        if matches!(c, '\\' | '%' | '_') {
            out.push('\\');
        }
        out.push(c);
    }
    out
}

/// Return every unique tag name in use across the vault, sorted
/// alphabetically (case-sensitive `ORDER BY name ASC`, matching the
/// `tag.name` collation).
///
/// The `tag` table is authoritative: every mutation that can orphan a
/// tag row (`set_tags`, `delete_entry`, `delete_group`) runs an
/// in-transaction GC sweep, so a plain `SELECT name FROM tag` cannot
/// surface zombies — if it's in `tag`, at least one `entry_tag` row
/// references it.
///
/// Tag names are normalised at ingest time (whitespace stripped,
/// empties dropped, deduplicated) so this method doesn't re-normalise.
pub(crate) fn list_tags(conn: &Connection) -> Result<Vec<String>, EngineError> {
    let mut stmt = conn.prepare("SELECT name FROM tag ORDER BY name ASC")?;
    let rows = stmt
        .query_map([], |r| r.get::<_, String>(0))?
        .collect::<Result<Vec<_>, _>>()?;
    Ok(rows)
}

/// Return `(tag_name, entry_count)` pairs for every tag with at least
/// one referencing entry, sorted by tag name `COLLATE NOCASE`.
///
/// Includes recycle-bin entries in the count — preserves the legacy
/// Swift `TagListStore::usageCount` behaviour. The `INNER JOIN` against
/// `entry_tag` naturally drops tags with zero references; orphan-row GC
/// in `set_tags`/`delete_entry`/`delete_group` keeps the `tag` table
/// authoritative, but the JOIN is defensive regardless.
pub(crate) fn tag_usage_counts(conn: &Connection) -> Result<Vec<(String, u64)>, EngineError> {
    let mut stmt = conn.prepare(
        "SELECT t.name, COUNT(et.entry_uuid) AS n \
         FROM tag t \
         JOIN entry_tag et ON et.tag_id = t.id \
         JOIN entry e ON e.uuid = et.entry_uuid \
         GROUP BY t.id \
         ORDER BY t.name COLLATE NOCASE ASC",
    )?;
    let rows = stmt
        .query_map([], |r| {
            let name: String = r.get(0)?;
            let count: i64 = r.get(1)?;
            Ok((name, u64_from_db_column(count, 1)?))
        })?
        .collect::<Result<Vec<_>, _>>()?;
    Ok(rows)
}

pub(crate) fn entry_count(conn: &Connection, group: Option<Uuid>) -> Result<u64, EngineError> {
    let count: i64 = if let Some(uuid) = group {
        conn.query_row(
            "SELECT COUNT(*) FROM entry WHERE group_uuid = ?1",
            params![uuid.to_string()],
            |r| r.get(0),
        )?
    } else {
        conn.query_row("SELECT COUNT(*) FROM entry", [], |r| r.get(0))?
    };
    Ok(u64_from_db_column(count, 0)?)
}

/// Count of entries *outside* the recycle bin — the "live" entry count a
/// client shows on a vault tile / an "All Items" collection, without
/// hydrating a single entry.
///
/// Exclusion is by bin-subtree **membership** (the recursive CTE), not
/// the per-entry `is_recycled` flag. Recycling an entry directly sets
/// `is_recycled`, but recycling a *group* only re-parents it under the
/// bin — its descendant entries keep `is_recycled = 0` in the live
/// mirror until the next ingest re-derives the flag from ancestry. So a
/// flag-based `COUNT(... WHERE is_recycled = 0)` transiently over-counts
/// entries stranded inside a just-recycled group — exactly the
/// warm-mirror state a client reads right after the mutation, when the
/// tile is meant to update. Membership is correct in that state and
/// matches the entry list's own exclusion (it filters by the bin group's
/// descendants), so a tile count and the list it summarises never
/// disagree.
///
/// The bin is the designated bin group whether or not the bin is enabled
/// (see [`search`]); with no bin group every entry is live.
pub(crate) fn entry_count_excluding_recycle_bin(conn: &Connection) -> Result<u64, EngineError> {
    // `NOT IN` an empty subtree (no bin group) is true for every row, so a
    // binless vault counts all entries — correct, nothing is recycled.
    let count: i64 = conn.query_row(
        &format!(
            "{BIN_SUBTREE_CTE}SELECT COUNT(*) FROM entry \
             WHERE group_uuid NOT IN (SELECT uuid FROM bin_subtree)"
        ),
        [],
        |r| r.get(0),
    )?;
    Ok(u64_from_db_column(count, 0)?)
}

/// Return the historical snapshots of an entry, ordered oldest-first.
///
/// `EngineError::NotFound { entity: "entry" }` if the entry itself
/// doesn't exist; `Ok(vec![])` if it exists but has no history rows.
pub(crate) fn history(conn: &Connection, uuid: Uuid) -> Result<Vec<HistoricEntry>, EngineError> {
    let uuid_str = uuid.to_string();

    // Distinguish "entry doesn't exist" from "entry exists but has no
    // history" — the bare history query can't tell us, and the FFI
    // surface wants a NotFound for the missing-entry case.
    let entry_exists: bool = conn
        .query_row(
            "SELECT 1 FROM entry WHERE uuid = ?1",
            params![uuid_str],
            |r| r.get::<_, i64>(0),
        )
        .optional()?
        .is_some();
    if !entry_exists {
        return Err(EngineError::NotFound { entity: "entry" });
    }

    let mut stmt = conn.prepare(
        "SELECT history_index, snapshot_json FROM entry_history \
         WHERE entry_uuid = ?1 \
         ORDER BY history_index ASC",
    )?;
    let rows = stmt
        .query_map(params![uuid_str], |r| {
            let idx: i64 = r.get(0)?;
            let json: String = r.get(1)?;
            Ok((idx, json))
        })?
        .collect::<Result<Vec<_>, _>>()?;

    let mut out: Vec<HistoricEntry> = Vec::with_capacity(rows.len());
    for (idx, json) in rows {
        let snap: HistorySnapshotIo = serde_json::from_str(&json)
            .map_err(|e| EngineError::Reveal(crate::error::RevealError::Json(e)))?;
        // Build CustomFieldRef list sorted by name for deterministic
        // ordering (matches EntryFull.custom_fields).
        let mut custom_fields: Vec<CustomFieldRef> = snap
            .custom_fields
            .into_iter()
            .map(|(name, raw)| CustomFieldRef {
                name,
                is_protected: raw.protected,
            })
            .collect();
        custom_fields.sort_by(|a, b| a.name.cmp(&b.name));
        let icon_custom_uuid = snap
            .icon_custom_uuid
            .as_deref()
            .and_then(|s| Uuid::parse_str(s).ok());
        let icon = icon_ref_from(snap.icon_index.map(i64::from), icon_custom_uuid);
        let attachments: Vec<AttachmentRef> = snap
            .attachments
            .into_iter()
            .map(|a| AttachmentRef {
                name: a.name,
                size: a.size,
            })
            .collect();
        let mut custom_data: Vec<crate::model::CustomDataItemRef> = snap
            .custom_data
            .into_iter()
            .map(|cd| crate::model::CustomDataItemRef {
                key: cd.key,
                value: cd.value,
                last_modified_at: cd.last_modified_at,
            })
            .collect();
        custom_data.sort_by(|a, b| a.key.cmp(&b.key));
        out.push(HistoricEntry {
            history_index: u32_from_db_column(idx, 0)?,
            title: snap.title,
            username: snap.username,
            url: snap.url,
            url_host: snap.url_host,
            notes: snap.notes,
            icon,
            created_at: snap.created_at,
            modified_at: snap.modified_at,
            accessed_at: snap.accessed_at,
            last_used_at: snap.last_used_at,
            expires_at: snap.expires_at,
            password_strength_bucket: snap
                .password_strength_bucket
                .map(i64::from)
                .and_then(strength_bucket_from_i64),
            password_entropy: snap.password_entropy,
            custom_fields,
            tags: snap.tags,
            attachments,
            custom_data,
        });
    }
    Ok(out)
}

/// `(row count, total payload bytes)` of the content-addressed
/// `attachment_blob` pool — the observability surface for blob-pool GC
/// (a pool that only ever grows is the bug keyhole's GC scenario pins).
pub(crate) fn attachment_blob_stats(conn: &Connection) -> Result<(u64, u64), EngineError> {
    let (count, bytes): (i64, i64) = conn.query_row(
        "SELECT COUNT(*), COALESCE(SUM(size), 0) FROM attachment_blob",
        [],
        |r| Ok((r.get(0)?, r.get(1)?)),
    )?;
    Ok((
        u64::try_from(count).unwrap_or(0),
        u64::try_from(bytes).unwrap_or(0),
    ))
}

/// Fetch the raw bytes of a named attachment on an entry.
///
/// `EngineError::NotFound { entity: "attachment" }` if no matching
/// `entry_attachment` row exists — covers both the missing-entry and
/// missing-attachment-name cases (callers don't need to distinguish).
pub(crate) fn attachment_bytes(
    conn: &Connection,
    uuid: Uuid,
    attachment_name: &str,
) -> Result<Vec<u8>, EngineError> {
    let bytes: Option<Vec<u8>> = conn
        .query_row(
            "SELECT b.bytes FROM entry_attachment a \
             JOIN attachment_blob b ON b.sha256 = a.blob_sha256 \
             WHERE a.entry_uuid = ?1 AND a.attachment_name = ?2",
            params![uuid.to_string(), attachment_name],
            |r| r.get::<_, Vec<u8>>(0),
        )
        .optional()?;
    bytes.ok_or(EngineError::NotFound {
        entity: "attachment",
    })
}

/// Fetch the raw bytes of a named attachment as it existed in a
/// specific history snapshot of an entry.
///
/// Resolution chain:
///
/// 1. Look up `entry_history.snapshot_json` for `(entry_uuid,
///    history_index)`.
/// 2. Deserialise its `attachments` list, find the named attachment,
///    grab its `sha256_hex`.
/// 3. Look up `attachment_blob` by that SHA-256 → bytes.
///
/// `EngineError::NotFound { entity: "attachment" }` for every miss
/// along the chain — missing entry, missing history index, missing
/// attachment name in the snapshot, empty `sha256_hex` (pre-widening
/// snapshots), or a dangling blob reference. Callers don't need to
/// distinguish; the UI surface treats all of them the same way.
pub(crate) fn history_attachment_bytes(
    conn: &Connection,
    uuid: Uuid,
    history_index: u32,
    attachment_name: &str,
) -> Result<Vec<u8>, EngineError> {
    let json: Option<String> = conn
        .query_row(
            "SELECT snapshot_json FROM entry_history \
             WHERE entry_uuid = ?1 AND history_index = ?2",
            params![uuid.to_string(), i64::from(history_index)],
            |r| r.get::<_, String>(0),
        )
        .optional()?;
    let Some(json) = json else {
        return Err(EngineError::NotFound {
            entity: "attachment",
        });
    };
    let snap: HistorySnapshotIo = serde_json::from_str(&json)
        .map_err(|e| EngineError::Reveal(crate::error::RevealError::Json(e)))?;
    let Some(att) = snap
        .attachments
        .into_iter()
        .find(|a| a.name == attachment_name)
    else {
        return Err(EngineError::NotFound {
            entity: "attachment",
        });
    };
    if att.sha256_hex.is_empty() {
        // Pre-widening snapshot — sha256 wasn't recorded, so the bytes
        // can't be resolved deterministically. Treat as missing.
        return Err(EngineError::NotFound {
            entity: "attachment",
        });
    }
    let sha_bytes = hex_to_bytes(&att.sha256_hex).ok_or(EngineError::NotFound {
        entity: "attachment",
    })?;
    let bytes: Option<Vec<u8>> = conn
        .query_row(
            "SELECT bytes FROM attachment_blob WHERE sha256 = ?1",
            params![sha_bytes],
            |r| r.get::<_, Vec<u8>>(0),
        )
        .optional()?;
    bytes.ok_or(EngineError::NotFound {
        entity: "attachment",
    })
}

// ────────────────────────── helpers ──────────────────────────

struct EntryFullRow {
    uuid: Uuid,
    group_uuid: Uuid,
    title: String,
    username: String,
    url: String,
    url_host: String,
    notes: String,
    created_at: i64,
    modified_at: i64,
    accessed_at: i64,
    last_used_at: Option<i64>,
    expires_at: Option<i64>,
    is_recycled: bool,
    password_strength_bucket: Option<i64>,
    password_entropy: Option<f64>,
    icon_index: Option<i64>,
    icon_custom_uuid: Option<Uuid>,
    has_totp: bool,
}

pub(crate) fn row_to_summary(r: &rusqlite::Row<'_>) -> rusqlite::Result<EntrySummary> {
    let attachment_count_i64: i64 = r.get(15)?;
    let has_totp_i64: i64 = r.get(16)?;
    let is_recycled_i64: i64 = r.get(17)?;
    Ok(EntrySummary {
        uuid: parse_uuid_col(r, 0)?,
        group_uuid: parse_uuid_col(r, 1)?,
        title: r.get(2)?,
        username: r.get(3)?,
        url: r.get(4)?,
        url_host: r.get(5)?,
        notes: r.get(6)?,
        created_at: r.get(7)?,
        modified_at: r.get(8)?,
        accessed_at: r.get(9)?,
        last_used_at: r.get(10)?,
        password_strength_bucket: r
            .get::<_, Option<i64>>(11)?
            .and_then(strength_bucket_from_i64),
        password_entropy: r.get(12)?,
        icon: icon_ref_from(r.get(13)?, parse_optional_uuid_col(r, 14)?),
        attachment_count: u32_from_db_column(attachment_count_i64, 15)?,
        has_totp: has_totp_i64 != 0,
        is_recycled: is_recycled_i64 != 0,
    })
}

fn load_tags_for(conn: &Connection, entry_uuid: &str) -> Result<Vec<String>, EngineError> {
    let mut stmt = conn.prepare(
        "SELECT t.name FROM tag t \
         JOIN entry_tag et ON et.tag_id = t.id \
         WHERE et.entry_uuid = ?1 \
         ORDER BY t.name",
    )?;
    let rows = stmt
        .query_map(params![entry_uuid], |r| r.get::<_, String>(0))?
        .collect::<Result<Vec<_>, _>>()?;
    Ok(rows)
}

fn load_attachments_for(
    conn: &Connection,
    entry_uuid: &str,
) -> Result<Vec<AttachmentRef>, EngineError> {
    let mut stmt = conn.prepare(
        "SELECT ea.attachment_name, ab.size \
         FROM entry_attachment ea \
         JOIN attachment_blob ab ON ab.sha256 = ea.blob_sha256 \
         WHERE ea.entry_uuid = ?1 \
         ORDER BY ea.attachment_name",
    )?;
    let rows = stmt
        .query_map(params![entry_uuid], |r| {
            let name: String = r.get(0)?;
            let size: i64 = r.get(1)?;
            Ok(AttachmentRef {
                name,
                size: u64_from_db_column(size, 1)?,
            })
        })?
        .collect::<Result<Vec<_>, _>>()?;
    Ok(rows)
}

/// Load custom-field metadata. Returns the union of:
///
/// * Protected slots from `entry_protected` (excluding the canonical
///   `Password` row, which is exposed separately via
///   `reveal_password`) with `is_protected = true`.
/// * Non-protected slots from `entry_custom_field` (migration 0002)
///   with `is_protected = false`.
///
/// Results are sorted by name ascending across both sources. Every write
/// keeps a field in one of the two tables, but a mirror written before that
/// rule can hold a name in both: the plain row is listed first, so a client
/// that saves the list back keeps the protected one (the later one wins),
/// as a vault file reader names `Pin` the protected one too.
fn load_custom_fields_for(
    conn: &Connection,
    entry_uuid: &str,
) -> Result<Vec<CustomFieldRef>, EngineError> {
    let mut stmt = conn.prepare(
        "SELECT field_name, 1 AS is_protected FROM entry_protected \
         WHERE entry_uuid = ?1 AND field_name != 'Password' \
         UNION ALL \
         SELECT field_name, 0 AS is_protected FROM entry_custom_field \
         WHERE entry_uuid = ?1 \
         ORDER BY field_name, is_protected",
    )?;
    let rows = stmt
        .query_map(params![entry_uuid], |r| {
            Ok(CustomFieldRef {
                name: r.get(0)?,
                is_protected: r.get::<_, i64>(1)? != 0,
            })
        })?
        .collect::<Result<Vec<_>, _>>()?;
    Ok(rows)
}

/// Read the value of a single non-protected custom field by name.
///
/// Queries `entry_custom_field` directly (no AES-GCM unwrap). Returns
/// `Ok(None)` when the row is absent — either because the field is
/// protected (stored in `entry_protected` instead) or doesn't exist.
pub(crate) fn non_protected_custom_field(
    conn: &Connection,
    uuid: Uuid,
    field_name: &str,
) -> Result<Option<String>, EngineError> {
    let value: Option<String> = conn
        .query_row(
            "SELECT value FROM entry_custom_field \
             WHERE entry_uuid = ?1 AND field_name = ?2",
            params![uuid.to_string(), field_name],
            |r| r.get::<_, String>(0),
        )
        .optional()?;
    Ok(value)
}

fn load_entry_custom_data_for(
    conn: &Connection,
    entry_uuid: &str,
) -> Result<Vec<crate::model::CustomDataItemRef>, EngineError> {
    let mut stmt = conn.prepare(
        "SELECT key, value, last_modified_at FROM entry_custom_data \
         WHERE entry_uuid = ?1 \
         ORDER BY key",
    )?;
    let rows = stmt.query_map(params![entry_uuid], |r| {
        Ok(crate::model::CustomDataItemRef {
            key: r.get::<_, String>(0)?,
            value: r.get::<_, String>(1)?,
            last_modified_at: r.get::<_, Option<i64>>(2)?,
        })
    })?;
    let mut out = Vec::new();
    for r in rows {
        out.push(r?);
    }
    Ok(out)
}

fn load_history_count_for(conn: &Connection, entry_uuid: &str) -> Result<u32, EngineError> {
    let count: i64 = conn.query_row(
        "SELECT COUNT(*) FROM entry_history WHERE entry_uuid = ?1",
        params![entry_uuid],
        |r| r.get(0),
    )?;
    Ok(u32_from_db_column(count, 0)?)
}

/// Decode an `i64` column value as `u32`, surfacing out-of-range as a
/// `rusqlite::Error::IntegralValueOutOfRange` so the caller's `?`
/// converts it (via the workspace's `From<rusqlite::Error> for EngineError`
/// impl) into a typed corruption signal rather than the previous silent
/// `unwrap_or(sentinel)` substitution.
///
/// `column` is the column index for diagnostic context; pass the
/// `query_map` column the value originated from.
pub(crate) fn u32_from_db_column(value: i64, column: usize) -> rusqlite::Result<u32> {
    u32::try_from(value).map_err(|_| rusqlite::Error::IntegralValueOutOfRange(column, value))
}

/// `u64` flavour of [`u32_from_db_column`] — used for `COUNT(*)` and
/// attachment-size columns where the legitimate range is the non-negative
/// half of `i64`.
pub(crate) fn u64_from_db_column(value: i64, column: usize) -> rusqlite::Result<u64> {
    u64::try_from(value).map_err(|_| rusqlite::Error::IntegralValueOutOfRange(column, value))
}

fn strength_bucket_from_i64(v: i64) -> Option<StrengthBucket> {
    match v {
        0 => Some(StrengthBucket::VeryWeak),
        1 => Some(StrengthBucket::Weak),
        2 => Some(StrengthBucket::Reasonable),
        3 => Some(StrengthBucket::Strong),
        4 => Some(StrengthBucket::VeryStrong),
        _ => None,
    }
}

fn icon_ref_from(icon_index: Option<i64>, icon_custom_uuid: Option<Uuid>) -> IconRef {
    // Custom icon wins if present (KDBX semantics: a custom-icon UUID
    // overrides the built-in index for rendering). Otherwise fall back
    // to the built-in index, defaulting to 0 (the standard "key" icon)
    // when both columns are NULL.
    //
    // The built-in index saturates via `builtin_icon_index` (out-of-range
    // is an ingest invariant violation, not corruption — see there).
    if let Some(uuid) = icon_custom_uuid {
        IconRef::Custom(uuid)
    } else {
        IconRef::Builtin(builtin_icon_index(icon_index))
    }
}

/// Map [`Pagination`] onto `SQLite`'s `(limit, offset)` parameter pair.
///
/// `u64::MAX` (from [`Pagination::all`]) maps to `-1`, `SQLite`'s
/// "no limit" sentinel. Any value above `i64::MAX` saturates the same
/// way — callers asking for billions of rows almost certainly meant
/// "everything". Other values pass through as `i64`.
///
/// Offset is clamped to `i64::MAX`; an offset beyond that returns
/// zero rows naturally.
///
/// [`Pagination::all`]: crate::Pagination::all
pub(crate) fn clamp_page(page: Pagination) -> (i64, i64) {
    let limit = if page.limit == u64::MAX {
        -1
    } else {
        i64::try_from(page.limit).unwrap_or(-1)
    };
    let offset = i64::try_from(page.offset).unwrap_or(i64::MAX);
    (limit, offset)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn clamp_page_maps_all_to_no_limit() {
        let (l, o) = clamp_page(Pagination::all());
        assert_eq!(l, -1);
        assert_eq!(o, 0);
    }

    #[test]
    fn clamp_page_passes_finite_values_through() {
        let (l, o) = clamp_page(Pagination {
            offset: 50,
            limit: 25,
        });
        assert_eq!(l, 25);
        assert_eq!(o, 50);
    }

    #[test]
    fn strength_bucket_round_trips_known_values() {
        assert_eq!(strength_bucket_from_i64(0), Some(StrengthBucket::VeryWeak));
        assert_eq!(
            strength_bucket_from_i64(4),
            Some(StrengthBucket::VeryStrong)
        );
        assert_eq!(strength_bucket_from_i64(99), None);
    }

    #[test]
    fn escape_like_escapes_wildcards() {
        assert_eq!(escape_like("plain"), "plain");
        assert_eq!(escape_like("50%"), "50\\%");
        assert_eq!(escape_like("a_b"), "a\\_b");
        assert_eq!(escape_like("c\\d"), "c\\\\d");
    }

    #[test]
    fn icon_ref_prefers_custom_over_builtin() {
        let u = Uuid::new_v4();
        assert_eq!(icon_ref_from(Some(5), Some(u)), IconRef::Custom(u));
        assert_eq!(icon_ref_from(Some(5), None), IconRef::Builtin(5));
        assert_eq!(icon_ref_from(None, None), IconRef::Builtin(0));
    }

    // -----------------------------------------------------------------------
    // Corruption-class column decoders.
    //
    // Replace the prior `u32::try_from(i64).unwrap_or(sentinel)` pattern,
    // which silently masked DB corruption as either 0 or u32::MAX.
    // -----------------------------------------------------------------------

    #[test]
    fn u32_from_db_column_accepts_zero() {
        assert_eq!(u32_from_db_column(0, 0).unwrap(), 0);
    }

    #[test]
    fn u32_from_db_column_accepts_max() {
        assert_eq!(
            u32_from_db_column(i64::from(u32::MAX), 0).unwrap(),
            u32::MAX
        );
    }

    #[test]
    fn u32_from_db_column_rejects_negative() {
        let err = u32_from_db_column(-1, 7).unwrap_err();
        match err {
            rusqlite::Error::IntegralValueOutOfRange(col, val) => {
                assert_eq!(col, 7);
                assert_eq!(val, -1);
            }
            other => panic!("expected IntegralValueOutOfRange; got {other:?}"),
        }
    }

    #[test]
    fn u32_from_db_column_rejects_above_u32_max() {
        let just_over = i64::from(u32::MAX) + 1;
        let err = u32_from_db_column(just_over, 7).unwrap_err();
        assert!(matches!(
            err,
            rusqlite::Error::IntegralValueOutOfRange(7, v) if v == just_over,
        ));
    }

    #[test]
    fn u64_from_db_column_accepts_zero_and_max() {
        assert_eq!(u64_from_db_column(0, 0).unwrap(), 0);
        assert_eq!(u64_from_db_column(i64::MAX, 0).unwrap(), i64::MAX as u64);
    }

    #[test]
    fn u64_from_db_column_rejects_negative_count() {
        // `COUNT(*)` in SQLite is always non-negative — a negative value
        // here means the column was hand-set to something out of range,
        // i.e. DB corruption. Pin the error shape so the surfaced
        // diagnostic doesn't regress.
        let err = u64_from_db_column(-5, 1).unwrap_err();
        assert!(matches!(
            err,
            rusqlite::Error::IntegralValueOutOfRange(1, -5),
        ));
    }

    /// Pinned upstream guarantee: `From<rusqlite::Error> for EngineError`
    /// must wrap `IntegralValueOutOfRange` as `EngineError::Sqlite`, so
    /// the typed-corruption signal threads cleanly through the public
    /// surface. If that wrapping ever changes, this test catches it.
    #[test]
    fn integral_value_out_of_range_threads_through_engine_error() {
        let r = u32_from_db_column(-1, 0);
        let engine: Result<u32, EngineError> = r.map_err(EngineError::from);
        assert!(matches!(engine, Err(EngineError::Sqlite(_))));
    }
}
