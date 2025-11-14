use super::signature_scheme::SignatureScheme;
use std::error::Error;

pub fn generate_keypair<S: SignatureScheme>() -> Result<(S::PublicKey, S::SecretKey), Box<dyn Error>> {
    Ok(S::keypair())
}

pub fn sign_data<S: SignatureScheme>(data: &[u8], sk: &S::SecretKey) -> Result<S::DetachedSignature, Box<dyn Error>> {
    Ok(S::detached_sign(data, sk))
}

pub fn verify_signature<S: SignatureScheme>(
    sig: &S::DetachedSignature,
    data: &[u8],
    pk: &S::PublicKey
) -> Result<bool, Box<dyn Error>> {
    match S::verify_detached_signature(sig, data, pk) {
        Ok(_) => Ok(true),
        Err(_) => Ok(false)
    }
}