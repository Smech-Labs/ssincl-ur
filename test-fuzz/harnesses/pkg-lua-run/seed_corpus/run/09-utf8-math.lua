assert(utf8.len('caf\u{e9}') == 4)
emit_warning(utf8.char(72, 105))
emit_warning(tostring(math.maxinteger // 3) .. tostring(math.pi))
error({code = 1})
