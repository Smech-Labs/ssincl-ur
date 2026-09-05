//! Compile-time pin on the whole exported surface.
//!
//! `compose-fhs` is `api_stable = false`, but `compose-disk` and
//! `pkg-cli` both build against it, so a shape change here breaks two
//! lanes at once. Every item below fails to compile if its shape moves:
//! signatures are pinned by fn-pointer coercion, the `Composer` impl by
//! trait-object coercion, `Error`'s variant set by a wildcard-free
//! `match`.

#![allow(dead_code)]

use std::path::Path;

use compose_core::{Closure, Composer, CompositionOutput, TriggerMode, TriggerResults};
use compose_fhs::{DEFAULT_MODE, Error, FhsComposer, PayloadStore, RepoIndex};

const _DEFAULT_MODE: TriggerMode = DEFAULT_MODE;

fn pin_inherent_signatures<'a, 'r: 'a, 's: 'a>(_witness: &'a FhsComposer<'r, 's>) {
    let _open: fn(
        &Path,
        &'r RepoIndex,
        &'s dyn PayloadStore,
    ) -> Result<FhsComposer<'r, 's>, Error> = FhsComposer::open;
    let _open_at: fn(
        &Path,
        &Path,
        &'r RepoIndex,
        &'s dyn PayloadStore,
    ) -> Result<FhsComposer<'r, 's>, Error> = FhsComposer::open_at;

    let _state_root: fn(&'a FhsComposer<'r, 's>) -> &'a Path = FhsComposer::state_root;
    let _target_root: fn(&'a FhsComposer<'r, 's>) -> &'a Path = FhsComposer::target_root;
    let _is_online: fn(&'a FhsComposer<'r, 's>) -> bool = FhsComposer::is_online;
    let _repo: fn(&'a FhsComposer<'r, 's>) -> &'a RepoIndex = FhsComposer::repo;
    let _store: fn(&'a FhsComposer<'r, 's>) -> &'a dyn PayloadStore = FhsComposer::store;
}

fn pin_composer_impl<'r, 's>(_witness: &FhsComposer<'r, 's>) {
    let _write_files: fn(&mut FhsComposer<'r, 's>, &Closure) -> Result<(), compose_core::Error> =
        <FhsComposer<'r, 's> as Composer>::write_files;
    let _apply_drops: fn(&mut FhsComposer<'r, 's>, &Closure) -> Result<(), compose_core::Error> =
        <FhsComposer<'r, 's> as Composer>::apply_drops;
    let _run_triggers: fn(
        &mut FhsComposer<'r, 's>,
        TriggerMode,
    ) -> Result<TriggerResults, compose_core::Error> =
        <FhsComposer<'r, 's> as Composer>::run_triggers;
    let _finalize: fn(FhsComposer<'r, 's>) -> Result<CompositionOutput, compose_core::Error> =
        <FhsComposer<'r, 's> as Composer>::finalize;
}

fn pin_composer_object<'a, 'r, 's>(c: &'a mut FhsComposer<'r, 's>) -> &'a mut dyn Composer {
    c
}

// `PayloadStore` and `RepoIndex` are re-exports, not local definitions.
// These coercions stop compiling if either becomes a local shim type.
fn pin_reexport_identity<'a>(s: &'a dyn pkg_install::PayloadStore, r: &'a pkg_resolve::RepoIndex) {
    let _s: &'a dyn PayloadStore = s;
    let _r: &'a RepoIndex = r;
}

fn assert_debug<T: std::fmt::Debug>() {}
fn assert_error<T: std::error::Error>() {}
fn assert_display<T: std::fmt::Display>() {}

#[test]
fn error_shape_is_pinned() {
    assert_debug::<Error>();
    assert_error::<Error>();
    assert_display::<Error>();

    // Wildcard-free: a new variant fails to compile.
    fn exhaustive(e: &Error) -> &'static str {
        match e {
            Error::WriteFilesSkipped => "write_files_skipped",
            Error::PkgInstall(_source) => "pkg_install",
        }
    }

    assert_eq!(exhaustive(&Error::WriteFilesSkipped), "write_files_skipped");
    assert_eq!(
        format!("{}", Error::WriteFilesSkipped),
        "compose-fhs: finalize called before write_files (no closure buffered)"
    );
}
