#![allow(dead_code)]

//! Synthetic minimal ELF images for tests: section-header-only objects
//! (no program headers) carrying an optional .dynamic (DT_SONAME +
//! DT_NEEDED) and an optional .note.gnu.build-id, in either class and
//! either byte order. Parseable by the `object` crate; not runnable.

pub struct Fixture<'a> {
    pub elf64: bool,
    pub big_endian: bool,
    pub dynamic: bool,
    pub soname: Option<&'a str>,
    pub needed: &'a [&'a str],
    pub extra_dyn: &'a [(i64, u64)],
    pub build_id: Option<&'a [u8]>,
    /// `.gnu_debuglink`: the debug file's basename and its CRC-32.
    pub debuglink: Option<(&'a str, u32)>,
    pub debuglink_raw: Option<&'a [u8]>,
    /// `.note.dlopen`: (owner, n_type, desc) per note.
    pub notes: &'a [(&'a str, u32, &'a [u8])],
}

impl Default for Fixture<'_> {
    fn default() -> Self {
        Fixture {
            elf64: true,
            big_endian: false,
            dynamic: true,
            soname: None,
            needed: &[],
            extra_dyn: &[],
            build_id: None,
            debuglink: None,
            debuglink_raw: None,
            notes: &[],
        }
    }
}

struct W {
    be: bool,
    buf: Vec<u8>,
}

impl W {
    fn u16(&mut self, v: u16) {
        let b = if self.be {
            v.to_be_bytes()
        } else {
            v.to_le_bytes()
        };
        self.buf.extend_from_slice(&b);
    }
    fn u32(&mut self, v: u32) {
        let b = if self.be {
            v.to_be_bytes()
        } else {
            v.to_le_bytes()
        };
        self.buf.extend_from_slice(&b);
    }
    fn u64(&mut self, v: u64) {
        let b = if self.be {
            v.to_be_bytes()
        } else {
            v.to_le_bytes()
        };
        self.buf.extend_from_slice(&b);
    }
}

struct Section {
    name_off: u32,
    sh_type: u32,
    content: Vec<u8>,
    sh_link: u32,
    sh_addralign: u64,
    sh_entsize: u64,
}

pub fn build(fx: &Fixture) -> Vec<u8> {
    let mut shstr = vec![0u8];
    let mut sections: Vec<Section> = vec![Section {
        name_off: 0,
        sh_type: 0,
        content: Vec::new(),
        sh_link: 0,
        sh_addralign: 0,
        sh_entsize: 0,
    }];

    let n_shstr = push_string(&mut shstr, ".shstrtab");
    let shstr_index = sections.len();
    sections.push(Section {
        name_off: n_shstr,
        sh_type: 3,
        content: Vec::new(),
        sh_link: 0,
        sh_addralign: 1,
        sh_entsize: 0,
    });

    if fx.dynamic {
        let mut dynstr = vec![0u8];
        let soname_off = fx.soname.map(|s| push_string(&mut dynstr, s));
        let needed_offsets: Vec<u32> = fx
            .needed
            .iter()
            .map(|n| push_string(&mut dynstr, n))
            .collect();

        let mut dynamic = W {
            be: fx.big_endian,
            buf: Vec::new(),
        };
        for (tag, val) in fx.extra_dyn {
            push_dyn(&mut dynamic, fx.elf64, *tag, *val);
        }
        if let Some(off) = soname_off {
            push_dyn(&mut dynamic, fx.elf64, 0xe, off as u64);
        }
        for off in &needed_offsets {
            push_dyn(&mut dynamic, fx.elf64, 0x1, *off as u64);
        }
        push_dyn(&mut dynamic, fx.elf64, 0x0, 0);

        let n_dynstr = push_string(&mut shstr, ".dynstr");
        let dynstr_index = sections.len() as u32;
        sections.push(Section {
            name_off: n_dynstr,
            sh_type: 3,
            content: dynstr,
            sh_link: 0,
            sh_addralign: 1,
            sh_entsize: 0,
        });

        let n_dynamic = push_string(&mut shstr, ".dynamic");
        sections.push(Section {
            name_off: n_dynamic,
            sh_type: 6,
            content: dynamic.buf,
            sh_link: dynstr_index,
            sh_addralign: if fx.elf64 { 8 } else { 4 },
            sh_entsize: if fx.elf64 { 16 } else { 8 },
        });
    }

    if let Some(id) = fx.build_id {
        let mut note = W {
            be: fx.big_endian,
            buf: Vec::new(),
        };
        note.u32(4);
        note.u32(id.len() as u32);
        note.u32(3);
        note.buf.extend_from_slice(b"GNU\0");
        note.buf.extend_from_slice(id);
        while note.buf.len() % 4 != 0 {
            note.buf.push(0);
        }
        let n_note = push_string(&mut shstr, ".note.gnu.build-id");
        sections.push(Section {
            name_off: n_note,
            sh_type: 7,
            content: note.buf,
            sh_link: 0,
            sh_addralign: 4,
            sh_entsize: 0,
        });
    }

    if !fx.notes.is_empty() {
        let mut note = W {
            be: fx.big_endian,
            buf: Vec::new(),
        };
        for (owner, n_type, desc) in fx.notes {
            note.u32(owner.len() as u32 + 1);
            note.u32(desc.len() as u32);
            note.u32(*n_type);
            note.buf.extend_from_slice(owner.as_bytes());
            note.buf.push(0);
            while note.buf.len() % 4 != 0 {
                note.buf.push(0);
            }
            note.buf.extend_from_slice(desc);
            while note.buf.len() % 4 != 0 {
                note.buf.push(0);
            }
        }
        let n_note = push_string(&mut shstr, ".note.dlopen");
        sections.push(Section {
            name_off: n_note,
            sh_type: 7,
            content: note.buf,
            sh_link: 0,
            sh_addralign: 4,
            sh_entsize: 0,
        });
    }

    let link = fx.debuglink.map(|(name, crc)| {
        let mut link = W {
            be: fx.big_endian,
            buf: Vec::new(),
        };
        link.buf.extend_from_slice(name.as_bytes());
        link.buf.push(0);
        while link.buf.len() % 4 != 0 {
            link.buf.push(0);
        }
        link.u32(crc);
        link
    });
    let link = link.or(fx.debuglink_raw.map(|raw| W {
        be: fx.big_endian,
        buf: raw.to_vec(),
    }));
    if let Some(link) = link {
        let n_link = push_string(&mut shstr, ".gnu_debuglink");
        sections.push(Section {
            name_off: n_link,
            sh_type: 1,
            content: link.buf,
            sh_link: 0,
            sh_addralign: 4,
            sh_entsize: 0,
        });
    }

    sections[shstr_index].content = shstr;

    let ehsize: u64 = if fx.elf64 { 64 } else { 52 };
    let shentsize: u64 = if fx.elf64 { 64 } else { 40 };
    let mut offsets = Vec::with_capacity(sections.len());
    let mut cursor = ehsize;
    for s in &sections {
        offsets.push(cursor);
        cursor += s.content.len() as u64;
    }
    let shoff = cursor;

    let mut w = W {
        be: fx.big_endian,
        buf: Vec::new(),
    };
    write_ehdr(&mut w, fx, shoff, sections.len() as u16, shstr_index as u16);
    for s in &sections {
        w.buf.extend_from_slice(&s.content);
    }
    for (s, off) in sections.iter().zip(&offsets) {
        write_shdr(&mut w, fx.elf64, s, *off);
    }
    debug_assert_eq!(
        w.buf.len() as u64,
        shoff + sections.len() as u64 * shentsize
    );
    w.buf
}

fn push_string(buf: &mut Vec<u8>, s: &str) -> u32 {
    let off = buf.len() as u32;
    buf.extend_from_slice(s.as_bytes());
    buf.push(0);
    off
}

fn push_dyn(w: &mut W, elf64: bool, tag: i64, val: u64) {
    if elf64 {
        w.u64(tag as u64);
        w.u64(val);
    } else {
        w.u32(tag as u32);
        w.u32(val as u32);
    }
}

fn write_ehdr(w: &mut W, fx: &Fixture, e_shoff: u64, e_shnum: u16, e_shstrndx: u16) {
    w.buf.extend_from_slice(b"\x7fELF");
    w.buf.push(if fx.elf64 { 2 } else { 1 });
    w.buf.push(if fx.big_endian { 2 } else { 1 });
    w.buf.push(1);
    w.buf.extend_from_slice(&[0u8; 9]);
    w.u16(3);
    w.u16(if fx.elf64 { 0x3e } else { 3 });
    w.u32(1);
    addr(w, fx.elf64, 0);
    addr(w, fx.elf64, 0);
    addr(w, fx.elf64, e_shoff);
    w.u32(0);
    w.u16(if fx.elf64 { 64 } else { 52 });
    w.u16(0);
    w.u16(0);
    w.u16(if fx.elf64 { 64 } else { 40 });
    w.u16(e_shnum);
    w.u16(e_shstrndx);
}

fn write_shdr(w: &mut W, elf64: bool, s: &Section, offset: u64) {
    w.u32(s.name_off);
    w.u32(s.sh_type);
    addr(w, elf64, 0);
    addr(w, elf64, 0);
    addr(w, elf64, offset);
    addr(w, elf64, s.content.len() as u64);
    w.u32(s.sh_link);
    w.u32(0);
    addr(w, elf64, s.sh_addralign);
    addr(w, elf64, s.sh_entsize);
}

fn addr(w: &mut W, elf64: bool, v: u64) {
    if elf64 {
        w.u64(v);
    } else {
        w.u32(v as u32);
    }
}
