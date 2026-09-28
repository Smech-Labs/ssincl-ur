local t = setmetatable({}, {__index = function(_, k) return k .. '!' end, __newindex = rawset})
t.x = 1
assert(t.y == 'y!')
emit_package('m', {'/a'}, setmetatable({}, {__index = function() error('boom') end}))
setmetatable({}, {__gc = function() while true do end end})
