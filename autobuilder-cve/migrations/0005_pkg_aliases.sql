-- OSV package-name aliases: distro feeds file a CVE under their own package
-- name (openssl3, libcurl, sqlite3, zlib1g) rather than the upstream name we
-- key on, so those records are never matched -- a false negative. This maps
-- an upstream source_name to the extra pkg_names its CVEs may appear under;
-- scan() unions them into the match query. Curation, kept in the journal
-- (like a verdict / line projection), not the recipe.
CREATE TABLE cve_pkg_aliases (
    source_name TEXT NOT NULL,   -- upstream name we scan by (e.g. openssl)
    alias       TEXT NOT NULL,   -- extra OSV pkg_name to also match (openssl3)
    set_by      TEXT NOT NULL,
    set_at      TEXT NOT NULL,
    PRIMARY KEY (source_name, alias)
);
