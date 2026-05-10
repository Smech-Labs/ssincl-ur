#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("test-vm scaffold: {0} is not yet wired to qemu")]
    NotImplemented(&'static str),
}
