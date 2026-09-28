-- Classify-time subpackage split for boost's compiled per-component
-- libraries. Headers are shared across components (a header under
-- boost/asio/ freely includes boost/system/error_code.hpp and friends)
-- and stay in the default glob-classified "dev" bucket -- every
-- reference distro checked (Fedora, Arch, Debian, Clear Linux) ships
-- one shared boost-devel headers package too, only the compiled libs
-- split per component.
--
-- The component name is embedded mid-filename (libboost_system.so),
-- not isolated in its own path segment, so the static glob classifier
-- (whose <L> capture only matches a whole segment) cannot extract it.
-- This is exactly the case docs/design/build.md's classify-pass
-- emit_package exists for.
--
-- Extending the set of packaged boost libraries is a one-line
-- BOOST_INCLUDE_LIBRARIES edit in recipe.toml -- this script picks up
-- any new libboost_<name>.* file automatically, no new classify rule
-- needed per addition.
local tree = source_tree()
for i = 1, #tree do
    local entry = tree[i]
    local path = entry.path
    local base = path:match("([^/]+)$")
    if base then
        local lib = base:match("^libboost_([%a_]+)%.so%.")
        if lib then
            emit_package(lib .. "/lib", { path })
        else
            lib = base:match("^libboost_([%a_]+)%.so$")
            if lib then
                emit_package(lib .. "/dev", { path })
            else
                lib = base:match("^libboost_([%a_]+)%.a$")
                if lib then
                    emit_package(lib .. "/staticdev", { path })
                end
            end
        end
    end
end
