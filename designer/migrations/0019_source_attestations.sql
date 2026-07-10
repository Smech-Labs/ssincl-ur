-- 0019 -- source_attestations.
--
-- Pin-time upstream signature provenance. When designer fetches a
-- source in GPG mode (an upstream-key.asc plus a detached .sig), the
-- verification result used to be discarded once the sha256 was derived.
-- Record it instead: the bytes at `sha256` carried a good signature
-- from `key_fpr`, created at `sig_created`, checked at `verified_at`.
--
-- Content-addressed by (sha256, source_name), not by target: the fact
-- is about the bytes, so it records identically whether or not a target
-- exists yet, and a later manifest-propagation slice looks it up by the
-- recipe's [[source]].sha256. `target_id` is advisory provenance (which
-- attach produced it), nullable, no FK -- the row outlives any target.
--
-- Local-only advisory data: the build path never re-checks it (that
-- would break hermetic offline rebuild). See
-- docs/design/upstream-signature-attestation.md.

CREATE TABLE IF NOT EXISTS source_attestations (
    sha256       TEXT NOT NULL,
    source_name  TEXT NOT NULL,
    verified_by  TEXT NOT NULL,
    key_fpr      TEXT NOT NULL,
    sig_created  TEXT,
    verified_at  TEXT NOT NULL,
    target_id    TEXT,
    PRIMARY KEY (sha256, source_name)
);

INSERT OR IGNORE INTO schema_version (version, applied_at)
    VALUES (19, strftime('%Y-%m-%dT%H:%M:%fZ', 'now'));
