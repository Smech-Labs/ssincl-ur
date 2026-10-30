-- docs/design/vulnerability-data.md "Every package has a decided identity":
-- advisory opinions on identity keys, append-only. Nothing reads them to
-- match or to gate.

CREATE TABLE cve_identity_opinions (
    id          TEXT PRIMARY KEY,
    source_name TEXT NOT NULL,
    id_kind     TEXT,
    id_key      TEXT,
    verdict     TEXT NOT NULL,
    confidence  REAL NOT NULL,
    rationale   TEXT NOT NULL,
    model       TEXT NOT NULL,
    filed_by    TEXT NOT NULL,
    filed_at    TEXT NOT NULL
);
CREATE INDEX cve_identity_opinions_pkg ON cve_identity_opinions(source_name, id_kind, id_key);
