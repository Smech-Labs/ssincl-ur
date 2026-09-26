use thiserror::Error;

#[derive(Debug, Error)]
pub enum Error {
    #[error("invalid public key encoding")]
    InvalidPublicKeyEncoding,
    #[error("invalid public key length")]
    InvalidPublicKeyLength,
    #[error("invalid public key")]
    InvalidPublicKey,
    #[error("invalid seed encoding")]
    InvalidSeedEncoding,
    #[error("invalid seed length")]
    InvalidSeedLength,
    #[error("invalid signature encoding")]
    InvalidSignatureEncoding,
    #[error("invalid signature length")]
    InvalidSignatureLength,
    #[error("unsupported signature algorithm")]
    UnsupportedAlgorithm,
    #[error("signature verification failed")]
    VerificationFailed,
    #[error("manifest names a different signer key")]
    SignerKeyMismatch,
}
