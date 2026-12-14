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

-- Both bundle tables project into the KDBX, so a write to either moves the
-- persistence watermark (see 0012), like every other projected table.
CREATE TRIGGER mutation_seq_entry_facets_insert AFTER INSERT ON entry_facets
BEGIN UPDATE setting SET value = value + 1 WHERE key = 'persistence.mutation_seq'; END;
CREATE TRIGGER mutation_seq_entry_facets_update AFTER UPDATE ON entry_facets
BEGIN UPDATE setting SET value = value + 1 WHERE key = 'persistence.mutation_seq'; END;
CREATE TRIGGER mutation_seq_entry_facets_delete AFTER DELETE ON entry_facets
BEGIN UPDATE setting SET value = value + 1 WHERE key = 'persistence.mutation_seq'; END;

CREATE TRIGGER mutation_seq_group_facets_insert AFTER INSERT ON group_facets
BEGIN UPDATE setting SET value = value + 1 WHERE key = 'persistence.mutation_seq'; END;
CREATE TRIGGER mutation_seq_group_facets_update AFTER UPDATE ON group_facets
BEGIN UPDATE setting SET value = value + 1 WHERE key = 'persistence.mutation_seq'; END;
CREATE TRIGGER mutation_seq_group_facets_delete AFTER DELETE ON group_facets
BEGIN UPDATE setting SET value = value + 1 WHERE key = 'persistence.mutation_seq'; END;

-- The blob pool stays mirror-local (save-time GC must not re-dirty), but its
-- Protected flag projects: a flag that actually changes moves the watermark.
CREATE TRIGGER mutation_seq_attachment_blob_protected AFTER UPDATE OF protected ON attachment_blob
WHEN NEW.protected != OLD.protected
BEGIN UPDATE setting SET value = value + 1 WHERE key = 'persistence.mutation_seq'; END;
