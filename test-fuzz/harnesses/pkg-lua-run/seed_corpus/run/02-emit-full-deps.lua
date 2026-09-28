emit_package('foo/lib', {'/usr/lib/libfoo.so.1', '/usr/lib/libfoo.so.1.2'}, {requires = {bar = '1.0', ['baz/lib'] = '2'}, provides = {['foo/lib'] = true}, conflicts = {oldfoo = '0.9'}})
emit_license('MIT', {'/usr/share/licenses/foo/COPYING'})
emit_warning('split done')
