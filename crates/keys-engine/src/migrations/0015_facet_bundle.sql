-- 0015 — the facet bundle: every Entry / Group facet a KDBX can carry that
-- has no column of its own (AutoType, colours, OverrideURL, QualityCheck,
-- usage counts, a disabled expiry date, group display and search settings,
-- group CustomData, unknown XML, ...), so a save that rebuilds the file
-- from the mirror loses none of them.
--
-- One JSON document per object (see `facets.rs` for the shape). A row exists
-- only when the object's facets differ from the defaults Keys itself would
-- write, so an object with no row has default facets.
--
-- The bundle is the facets' permanent home: a facet Keys later learns to
-- edit is read and written here, never moved to a column of its own.

CREATE TABLE entry_facets (
    entry_uuid  TEXT NOT NULL PRIMARY KEY REFERENCES entry(uuid) ON DELETE CASCADE,
    facets_json TEXT NOT NULL
);

CREATE TABLE group_facets (
    group_uuid  TEXT NOT NULL PRIMARY KEY REFERENCES "group"(uuid) ON DELETE CASCADE,
    facets_json TEXT NOT NULL
);

-- A tombstone's unknown child elements, as a JSON array (empty for most).
ALTER TABLE meta_deleted_object ADD COLUMN unknown_xml_json TEXT NOT NULL DEFAULT '[]';

-- The binary pool's per-binary Protected flag (KDBX 4 inner header). The
-- pool is content-addressed, so the flag lives with the bytes.
ALTER TABLE attachment_blob ADD COLUMN protected INTEGER NOT NULL DEFAULT 0;
