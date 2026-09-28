local gen = coroutine.wrap(function() for i = 1, 3 do coroutine.yield(i) end end)
local n = 0
for v in gen do n = n + v end
assert(n == 6)
coroutine.wrap(function() coroutine.wrap(function() while true do end end)() end)()
