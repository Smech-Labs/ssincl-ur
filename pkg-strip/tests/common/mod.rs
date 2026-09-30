use std::path::Path;
use std::process::Command;

use pkg_strip::{debugedit_argv, eu_strip_argv, DebugEditor, Error, Separator};

pub struct EuStripSeparator;

impl Separator for EuStripSeparator {
    fn separate(&self, input: &Path, debug_out: &Path) -> Result<(), Error> {
        let argv = eu_strip_argv(input.to_str().unwrap(), debug_out.to_str().unwrap());
        let status = Command::new(&argv[0]).args(&argv[1..]).status().map_err(|source| {
            Error::Separator { input: input.to_path_buf(), message: format!("spawning eu-strip: {source}") }
        })?;
        if !status.success() {
            return Err(Error::Separator {
                input: input.to_path_buf(),
                message: format!("eu-strip exited with {status}"),
            });
        }
        Ok(())
    }
}

pub struct DebugeditEditor;

impl DebugEditor for DebugeditEditor {
    fn rewrite_and_list(
        &self,
        elf: &Path,
        base_dir: &str,
        dest_dir: &str,
        list_out: &Path,
    ) -> Result<(), Error> {
        let argv = debugedit_argv(elf.to_str().unwrap(), base_dir, dest_dir, list_out.to_str().unwrap());
        let status = Command::new(&argv[0]).args(&argv[1..]).status().map_err(|source| {
            Error::DebugEdit { input: elf.to_path_buf(), message: format!("spawning debugedit: {source}") }
        })?;
        if !status.success() {
            return Err(Error::DebugEdit {
                input: elf.to_path_buf(),
                message: format!("debugedit exited with {status}"),
            });
        }
        Ok(())
    }
}
