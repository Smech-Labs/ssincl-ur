-- Per-recipe version pack/unpack: optional Lua snippets that translate
-- between a dotted version and the form an upstream's download url
-- spells it (sqlite's 3.53.2 <-> 3530200). `pack` (dotted -> url form)
-- feeds the bump url deriver; `unpack` (url form -> dotted) is the
-- reverse, for an upstream that reports the packed integer. Both are
-- null for the overwhelming majority of recipes, whose urls spell the
-- version dotted.
ALTER TABLE upstreams ADD COLUMN pack TEXT;
ALTER TABLE upstreams ADD COLUMN unpack TEXT;
