for w in ('lib/a.so.1 lib/b.so.2'):gmatch('(%S+)%.so%.(%d+)') do emit_warning(w) end
local r = ('x.y.z'):gsub('%.', function(c) return '/' end)
emit_warning(string.format('%5.2f %q %s', 3.14159, 'q"', r))
local s = string.rep('a', 300)
string.find(s, '.-.-.-.-b')
