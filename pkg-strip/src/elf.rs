use object::read::elf::ElfFile;
use object::{elf, Endianness, Object};

use crate::error::Error;

/// True when `data` begins with the four-byte ELF magic.
pub fn is_elf(data: &[u8]) -> bool {
    data.len() >= 4 && data[..4] == *b"\x7fELF"
}

/// Read the GNU build-id from `.note.gnu.build-id`, lowercase-hex encoded.
///
/// `Ok(None)` for a non-ELF input or an ELF that carries no build-id note;
/// `Err` for ELF magic followed by bytes that fail to parse.
pub fn read_build_id(data: &[u8]) -> Result<Option<String>, Error> {
    if !is_elf(data) {
        return Ok(None);
    }
    // EI_CLASS at offset 4: 1 = ELFCLASS32, 2 = ELFCLASS64.
    let raw = match data.get(4) {
        Some(1) => {
            let f = ElfFile::<elf::FileHeader32<Endianness>>::parse(data).map_err(elf_err)?;
            f.build_id().map_err(elf_err)?.map(<[u8]>::to_vec)
        }
        Some(2) => {
            let f = ElfFile::<elf::FileHeader64<Endianness>>::parse(data).map_err(elf_err)?;
            f.build_id().map_err(elf_err)?.map(<[u8]>::to_vec)
        }
        _ => return Err(Error::Elf("invalid EI_CLASS".into())),
    };
    Ok(raw.map(hex::encode))
}

fn elf_err(e: object::Error) -> Error {
    Error::Elf(e.to_string())
}
