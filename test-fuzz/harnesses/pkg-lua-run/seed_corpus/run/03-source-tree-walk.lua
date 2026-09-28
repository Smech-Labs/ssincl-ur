local t = source_tree()
for i = 1, #t do
  local e = t[i]
  if e.type == 'regular' and e.path:find('%.so%.') then
    emit_package(e.path:match('([^/]+)%.so') .. '/lib', {e.path})
  elseif e.type == 'symlink' then
    emit_warning(e.path .. ' -> ' .. e.target)
  end
end
for _, s in ipairs(detected_systems()) do emit_warning(s) end
