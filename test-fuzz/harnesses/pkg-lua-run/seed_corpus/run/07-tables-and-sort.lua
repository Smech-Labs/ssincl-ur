local t = {}
for i = 1, 200 do t[i] = (i * 7919) % 211 end
table.sort(t, function(a, b) return a > b end)
local k = {}
for key in pairs({alpha = 1, bravo = 2, charlie = 3}) do k[#k + 1] = key end
emit_warning(table.concat(k, ','))
emit_package('seq', {[1] = '/a', [2] = '/b'})
emit_package('hole', {[1] = '/a', [3] = '/c'})
