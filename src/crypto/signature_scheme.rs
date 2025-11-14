use pqcrypto_traits::sign::{DetachedSignature, PublicKey, SecretKey};
use pqcrypto_traits::sign::VerificationError;

use pqcrypto_dilithium::dilithium2;
use pqcrypto_dilithium::dilithium3;
use pqcrypto_dilithium::dilithium5;
use pqcrypto_sphincsplus::{sphincssha2128fsimple, sphincssha2192fsimple, sphincssha2256fsimple};
use pqcrypto_falcon::{falcon512, falcon1024};

///pqcrypto crates don't share a common trait, so this is an implementation to flexibly use them

pub trait SignatureScheme {
    type PublicKey: PublicKey;
    type SecretKey: SecretKey;
    type DetachedSignature: DetachedSignature;

    fn keypair() -> (Self::PublicKey, Self::SecretKey);
    fn detached_sign(data: &[u8], sk: &Self::SecretKey) -> Self::DetachedSignature;
    fn verify_detached_signature(
        sig: &Self::DetachedSignature,
        data: &[u8],
        pk: &Self::PublicKey
    ) -> Result<(), VerificationError>;
}

macro_rules! impl_signature_scheme {
    ($name:ident, $module:ident) => {
        pub struct $name;

        impl SignatureScheme for $name {
            type PublicKey = $module::PublicKey;
            type SecretKey = $module::SecretKey;
            type DetachedSignature = $module::DetachedSignature;

            fn keypair() -> (Self::PublicKey, Self::SecretKey) {
                $module::keypair()
            }

            fn detached_sign(data: &[u8], sk: &Self::SecretKey) -> Self::DetachedSignature {
                $module::detached_sign(data, sk)
            }

            fn verify_detached_signature(
                sig: &Self::DetachedSignature,
                data: &[u8],
                pk: &Self::PublicKey
            ) -> Result<(), VerificationError> {
                $module::verify_detached_signature(sig, data, pk)
            }
        }
    };
}

//Can add other types of signature if needed
impl_signature_scheme!(Dilithium2, dilithium2);
impl_signature_scheme!(Dilithium3, dilithium3);
impl_signature_scheme!(Dilithium5, dilithium5);

impl_signature_scheme!(SphincsPlus128, sphincssha2128fsimple);
impl_signature_scheme!(SphincsPlus192, sphincssha2192fsimple);
impl_signature_scheme!(SphincsPlus256, sphincssha2256fsimple);

impl_signature_scheme!(Falcon512, falcon512);
impl_signature_scheme!(Falcon1024, falcon1024);