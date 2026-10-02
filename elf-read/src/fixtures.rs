pub fn build_elf64(soname: Option<&str>, needed: &[&str]) -> Vec<u8> {
    let mut shstr = vec![0u8];
    let n_shstr = push_string(&mut shstr, ".shstrtab");
    let n_dynstr = push_string(&mut shstr, ".dynstr");
    let n_dynamic = push_string(&mut shstr, ".dynamic");

    let mut dynstr = vec![0u8];
    let soname_off = soname.map(|s| push_string(&mut dynstr, s));
    let needed_offsets: Vec<u32> = needed.iter().map(|n| push_string(&mut dynstr, n)).collect();

    let mut dynamic: Vec<u8> = Vec::new();
    if let Some(off) = soname_off {
        push_dyn64(&mut dynamic, 0xe, off as u64); // DT_SONAME
    }
    for off in &needed_offsets {
        push_dyn64(&mut dynamic, 0x1, *off as u64); // DT_NEEDED
    }
    push_dyn64(&mut dynamic, 0x0, 0); // DT_NULL

    let shstr_off = 64u64;
    let shstr_size = shstr.len() as u64;
    let dynstr_off = shstr_off + shstr_size;
    let dynstr_size = dynstr.len() as u64;
    let dynamic_off = dynstr_off + dynstr_size;
    let dynamic_size = dynamic.len() as u64;
    let shoff = dynamic_off + dynamic_size;

    let mut out: Vec<u8> = Vec::new();
    write_elf64_header(&mut out, shoff, 4, 1);
    out.extend_from_slice(&shstr);
    out.extend_from_slice(&dynstr);
    out.extend_from_slice(&dynamic);
    push_section_header_64(&mut out, 0, 0, 0, 0, 0, 0, 0, 0); // NULL
    push_section_header_64(&mut out, n_shstr, 3, shstr_off, shstr_size, 0, 0, 1, 0); // .shstrtab
    push_section_header_64(&mut out, n_dynstr, 3, dynstr_off, dynstr_size, 0, 0, 1, 0); // .dynstr
    push_section_header_64(&mut out, n_dynamic, 6, dynamic_off, dynamic_size, 2, 0, 8, 16); // .dynamic, sh_link=.dynstr
    out
}

/// An ELF64 LE object carrying one FDO dlopen-metadata note per payload in
/// a `.note.dlopen` section, and nothing else.
pub fn build_elf64_dlopen(payloads: &[&str]) -> Vec<u8> {
    let mut shstr = vec![0u8];
    let n_shstr = push_string(&mut shstr, ".shstrtab");
    let n_note = push_string(&mut shstr, ".note.dlopen");

    let mut note: Vec<u8> = Vec::new();
    for json in payloads {
        let desc_len = json.len() + 1;
        note.extend_from_slice(&4u32.to_le_bytes()); // n_namesz: "FDO\0"
        note.extend_from_slice(&(desc_len as u32).to_le_bytes());
        note.extend_from_slice(&0x407c_0c0au32.to_le_bytes());
        note.extend_from_slice(b"FDO\0");
        note.extend_from_slice(json.as_bytes());
        note.push(0);
        while note.len() % 4 != 0 {
            note.push(0);
        }
    }

    let shstr_off = 64u64;
    let shstr_size = shstr.len() as u64;
    let note_off = (shstr_off + shstr_size).next_multiple_of(4);
    let pad = (note_off - shstr_off - shstr_size) as usize;
    let note_size = note.len() as u64;
    let shoff = note_off + note_size;

    let mut out: Vec<u8> = Vec::new();
    write_elf64_header(&mut out, shoff, 3, 1);
    out.extend_from_slice(&shstr);
    out.extend(std::iter::repeat_n(0u8, pad));
    out.extend_from_slice(&note);
    push_section_header_64(&mut out, 0, 0, 0, 0, 0, 0, 0, 0); // NULL
    push_section_header_64(&mut out, n_shstr, 3, shstr_off, shstr_size, 0, 0, 1, 0); // .shstrtab
    push_section_header_64(&mut out, n_note, 7, note_off, note_size, 0, 0, 4, 0); // .note.dlopen
    out
}

pub fn build_elf32(soname: Option<&str>, needed: &[&str]) -> Vec<u8> {
    let mut shstr = vec![0u8];
    let n_shstr = push_string(&mut shstr, ".shstrtab");
    let n_dynstr = push_string(&mut shstr, ".dynstr");
    let n_dynamic = push_string(&mut shstr, ".dynamic");

    let mut dynstr = vec![0u8];
    let soname_off = soname.map(|s| push_string(&mut dynstr, s));
    let needed_offsets: Vec<u32> = needed.iter().map(|n| push_string(&mut dynstr, n)).collect();

    let mut dynamic: Vec<u8> = Vec::new();
    if let Some(off) = soname_off {
        push_dyn32(&mut dynamic, 0xe, off); // DT_SONAME
    }
    for off in &needed_offsets {
        push_dyn32(&mut dynamic, 0x1, *off); // DT_NEEDED
    }
    push_dyn32(&mut dynamic, 0x0, 0); // DT_NULL

    // ELF32 header is 52 bytes; section header is 40 bytes; Elf32_Dyn is 8.
    let shstr_off: u32 = 52;
    let shstr_size = shstr.len() as u32;
    let dynstr_off = shstr_off + shstr_size;
    let dynstr_size = dynstr.len() as u32;
    let dynamic_off = dynstr_off + dynstr_size;
    let dynamic_size = dynamic.len() as u32;
    let shoff = dynamic_off + dynamic_size;

    let mut out: Vec<u8> = Vec::new();
    write_elf32_header(&mut out, shoff, 4, 1);
    out.extend_from_slice(&shstr);
    out.extend_from_slice(&dynstr);
    out.extend_from_slice(&dynamic);
    push_section_header_32(&mut out, 0, 0, 0, 0, 0, 0, 0, 0);
    push_section_header_32(&mut out, n_shstr, 3, shstr_off, shstr_size, 0, 0, 1, 0);
    push_section_header_32(&mut out, n_dynstr, 3, dynstr_off, dynstr_size, 0, 0, 1, 0);
    push_section_header_32(&mut out, n_dynamic, 6, dynamic_off, dynamic_size, 2, 0, 4, 8);
    out
}

fn push_string(buf: &mut Vec<u8>, s: &str) -> u32 {
    let off = buf.len() as u32;
    buf.extend_from_slice(s.as_bytes());
    buf.push(0);
    off
}

fn push_dyn64(buf: &mut Vec<u8>, tag: u64, val: u64) {
    buf.extend_from_slice(&tag.to_le_bytes());
    buf.extend_from_slice(&val.to_le_bytes());
}

fn push_dyn32(buf: &mut Vec<u8>, tag: u32, val: u32) {
    buf.extend_from_slice(&tag.to_le_bytes());
    buf.extend_from_slice(&val.to_le_bytes());
}

fn write_elf64_header(buf: &mut Vec<u8>, e_shoff: u64, e_shnum: u16, e_shstrndx: u16) {
    buf.extend_from_slice(&[
        0x7f, b'E', b'L', b'F', // EI_MAG
        2, // EI_CLASS = ELFCLASS64
        1, // EI_DATA = ELFDATA2LSB
        1, // EI_VERSION
        0, 0, 0, 0, 0, 0, 0, 0, 0, // OS/ABI + pad
    ]);
    buf.extend_from_slice(&3u16.to_le_bytes()); // e_type = ET_DYN
    buf.extend_from_slice(&0x3eu16.to_le_bytes()); // e_machine = EM_X86_64
    buf.extend_from_slice(&1u32.to_le_bytes()); // e_version
    buf.extend_from_slice(&0u64.to_le_bytes()); // e_entry
    buf.extend_from_slice(&0u64.to_le_bytes()); // e_phoff
    buf.extend_from_slice(&e_shoff.to_le_bytes()); // e_shoff
    buf.extend_from_slice(&0u32.to_le_bytes()); // e_flags
    buf.extend_from_slice(&64u16.to_le_bytes()); // e_ehsize
    buf.extend_from_slice(&0u16.to_le_bytes()); // e_phentsize
    buf.extend_from_slice(&0u16.to_le_bytes()); // e_phnum
    buf.extend_from_slice(&64u16.to_le_bytes()); // e_shentsize
    buf.extend_from_slice(&e_shnum.to_le_bytes()); // e_shnum
    buf.extend_from_slice(&e_shstrndx.to_le_bytes()); // e_shstrndx
}

fn write_elf32_header(buf: &mut Vec<u8>, e_shoff: u32, e_shnum: u16, e_shstrndx: u16) {
    buf.extend_from_slice(&[
        0x7f, b'E', b'L', b'F', // EI_MAG
        1, // EI_CLASS = ELFCLASS32
        1, // EI_DATA = ELFDATA2LSB
        1, // EI_VERSION
        0, 0, 0, 0, 0, 0, 0, 0, 0, // OS/ABI + pad
    ]);
    buf.extend_from_slice(&3u16.to_le_bytes()); // e_type = ET_DYN
    buf.extend_from_slice(&3u16.to_le_bytes()); // e_machine = EM_386
    buf.extend_from_slice(&1u32.to_le_bytes()); // e_version
    buf.extend_from_slice(&0u32.to_le_bytes()); // e_entry
    buf.extend_from_slice(&0u32.to_le_bytes()); // e_phoff
    buf.extend_from_slice(&e_shoff.to_le_bytes()); // e_shoff
    buf.extend_from_slice(&0u32.to_le_bytes()); // e_flags
    buf.extend_from_slice(&52u16.to_le_bytes()); // e_ehsize
    buf.extend_from_slice(&0u16.to_le_bytes()); // e_phentsize
    buf.extend_from_slice(&0u16.to_le_bytes()); // e_phnum
    buf.extend_from_slice(&40u16.to_le_bytes()); // e_shentsize
    buf.extend_from_slice(&e_shnum.to_le_bytes()); // e_shnum
    buf.extend_from_slice(&e_shstrndx.to_le_bytes()); // e_shstrndx
}

#[allow(clippy::too_many_arguments)]
fn push_section_header_64(
    buf: &mut Vec<u8>,
    sh_name: u32,
    sh_type: u32,
    sh_offset: u64,
    sh_size: u64,
    sh_link: u32,
    sh_info: u32,
    sh_addralign: u64,
    sh_entsize: u64,
) {
    buf.extend_from_slice(&sh_name.to_le_bytes());
    buf.extend_from_slice(&sh_type.to_le_bytes());
    buf.extend_from_slice(&0u64.to_le_bytes()); // sh_flags
    buf.extend_from_slice(&0u64.to_le_bytes()); // sh_addr
    buf.extend_from_slice(&sh_offset.to_le_bytes());
    buf.extend_from_slice(&sh_size.to_le_bytes());
    buf.extend_from_slice(&sh_link.to_le_bytes());
    buf.extend_from_slice(&sh_info.to_le_bytes());
    buf.extend_from_slice(&sh_addralign.to_le_bytes());
    buf.extend_from_slice(&sh_entsize.to_le_bytes());
}

#[allow(clippy::too_many_arguments)]
fn push_section_header_32(
    buf: &mut Vec<u8>,
    sh_name: u32,
    sh_type: u32,
    sh_offset: u32,
    sh_size: u32,
    sh_link: u32,
    sh_info: u32,
    sh_addralign: u32,
    sh_entsize: u32,
) {
    buf.extend_from_slice(&sh_name.to_le_bytes());
    buf.extend_from_slice(&sh_type.to_le_bytes());
    buf.extend_from_slice(&0u32.to_le_bytes()); // sh_flags
    buf.extend_from_slice(&0u32.to_le_bytes()); // sh_addr
    buf.extend_from_slice(&sh_offset.to_le_bytes());
    buf.extend_from_slice(&sh_size.to_le_bytes());
    buf.extend_from_slice(&sh_link.to_le_bytes());
    buf.extend_from_slice(&sh_info.to_le_bytes());
    buf.extend_from_slice(&sh_addralign.to_le_bytes());
    buf.extend_from_slice(&sh_entsize.to_le_bytes());
}
