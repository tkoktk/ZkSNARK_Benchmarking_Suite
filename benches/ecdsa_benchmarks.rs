// use ark_ec::pairing::Pairing;
use criterion::black_box;
use rand::rngs::StdRng;
use rand::Rng;
use rand::SeedableRng;

use p256::ecdsa::{signature::Signer as P256Signer, signature::Verifier as P256Verifier, Signature as P256Signature, SigningKey as P256SigningKey, VerifyingKey as P256VerifyingKey};
use p384::ecdsa::{signature::Signer as P384Signer, signature::Verifier as P384Verifier, Signature as P384Signature, SigningKey as P384SigningKey, VerifyingKey as P384VerifyingKey};
use p521::ecdsa::{signature::Signer as P521Signer, signature::Verifier as P521Verifier, Signature as P521Signature, SigningKey as P521SigningKey, VerifyingKey as P521VerifyingKey};

pub trait EcdsaSignature {
    type SigningKey;
    type VerifyingKey;
    type Signature;

    fn generate_key(rng: &mut StdRng) -> Self::SigningKey;
    fn get_verifying_key(sk: &Self::SigningKey) -> Self::VerifyingKey;
    fn sign(sk: &Self::SigningKey, data: &[u8]) -> Self::Signature;
    fn verify(vk: &Self::VerifyingKey, data: &[u8], signature: &Self::Signature) -> Result<(), String>;
    fn signature_to_bytes(signature: &Self::Signature) -> Vec<u8>;
}

macro_rules! impl_ecdsa_operations {
    ($name:ident, $signing_key:ty, $verifying_key:ty, $signature:ty) => {
        pub struct $name;

        impl EcdsaSignature for $name {
            type SigningKey = $signing_key;
            type VerifyingKey = $verifying_key;
            type Signature = $signature;

            fn generate_key(rng: &mut StdRng) -> Self::SigningKey {
                Self::SigningKey::random(rng)
            }

            fn get_verifying_key(sk: &Self::SigningKey) -> Self::VerifyingKey {
                Self::VerifyingKey::from(sk)
            }

            fn sign(sk: &Self::SigningKey, data: &[u8]) -> Self::Signature {
                sk.sign(data)
            }

            fn verify(vk: &Self::VerifyingKey, data: &[u8], signature: &Self::Signature) -> Result<(), String> {
                vk.verify(data, signature).map_err(|e| e.to_string())
            }

            fn signature_to_bytes(signature: &Self::Signature) -> Vec<u8> {
                signature.to_bytes().to_vec()
            }
        }
    };
}

impl_ecdsa_operations!(EcdsaP256, P256SigningKey, P256VerifyingKey, P256Signature);
impl_ecdsa_operations!(EcdsaP384, P384SigningKey, P384VerifyingKey, P384Signature);
impl_ecdsa_operations!(EcdsaP521, P521SigningKey, P521VerifyingKey, P521Signature);

#[macro_export]
macro_rules! benchmark_ecdsa_sign{
    ($group:expr, $name:expr, $ecdsa_scheme:ty) => {
        $group.bench_function(format!("{}_sign", $name), |b| {
            let mut rng = StdRng::seed_from_u64(0u64);
            let test_data = (0..100).map(|_| rng.gen::<u8>()).collect::<Vec<_>>();
            let signing_key = <$ecdsa_scheme as EcdsaSignature>::generate_key(&mut rng);

            b.iter(|| {
                let signature = <$ecdsa_scheme as EcdsaSignature>::sign(&signing_key, &test_data);
                black_box(signature);
            });
        });
    }
}

// pub fn benchmark_ecdsa_sign<E: EcdsaSignature>(
//     group: &mut criterion::BenchmarkGroup<criterion::measurement::WallTime>,
//     name: &str
// ) {
//     group.bench_function(format!("{}_sign", name), |b| {
//         let mut rng = StdRng::seed_from_u64(0u64);
//         let test_data = (0..100).map(|_| rng.gen::<u8>()).collect::<Vec<_>>();
//         let signing_key = E::generate_key(&mut rng);
//
//         b.iter(|| {
//             let signature = E::sign(&signing_key, &test_data);
//             black_box(signature);
//         });
//     });
// }
#[macro_export]
macro_rules! benchmark_ecdsa_verify {
    ($group:expr, $name:expr, $ecdsa_scheme:ty) => {
        $group.bench_function(format!("{}_verify", $name), |b| {
            let mut rng = StdRng::seed_from_u64(0u64);
            let test_data = (0..100).map(|_| rng.gen::<u8>()).collect::<Vec<_>>();

            let signing_key = <$ecdsa_scheme as EcdsaSignature>::generate_key(&mut rng);
            let verifying_key = <$ecdsa_scheme as EcdsaSignature>::get_verifying_key(&signing_key);
            let signature = <$ecdsa_scheme as EcdsaSignature>::sign(&signing_key, &test_data);

            b.iter(|| {
                let result = <$ecdsa_scheme as EcdsaSignature>::verify(&verifying_key, &test_data, &signature);
                black_box(result).unwrap();
            });
        });
    };
}

pub fn benchmark_ecdsa_verify<E: EcdsaSignature>(
    group: &mut criterion::BenchmarkGroup<criterion::measurement::WallTime>,
    name: &str
) {
    group.bench_function(format!("{}_verify", name), |b| {
        let mut rng = StdRng::seed_from_u64(0u64);
        let test_data = (0..100).map(|_| rng.gen::<u8>()).collect::<Vec<_>>();

        let signing_key = E::generate_key(&mut rng);
        let verifying_key = E::get_verifying_key(&signing_key);
        let signature = E::sign(&signing_key, &test_data);

        b.iter(|| {
            let result = E::verify(&verifying_key, &test_data, &signature);
            black_box(result).unwrap();
        });
    });
}

#[macro_export]
macro_rules! benchmark_full_pipeline_ecdsa {
    ($group:expr, $name:expr, $field:ty, $engine:ty, $hasher:ty, $ecdsa_scheme:ty) => {
        $group.bench_function($name, |b| {

            use benchmark_zksnarks::crypto::utils;
            use $crate::EcdsaSignature;

            let mut rng = StdRng::seed_from_u64(0u64);

            let empty_circuit = create_empty_enhanced_circuit::<$field>();
            let (pk, _vk) = snark::setup_snark::<$engine, _>(
                empty_circuit.clone(),
                &mut rng
            ).unwrap();

            let sender_balance = <$field>::rand(&mut rng);
            let receiver_balance = <$field>::rand(&mut rng);
            let amount = <$field>::from(100u64);
            let sender_randomness = <$field>::rand(&mut rng);
            let receiver_randomness = <$field>::rand(&mut rng);
            let new_sender_randomness = <$field>::rand(&mut rng);
            let new_receiver_randomness = <$field>::rand(&mut rng);

            b.iter(|| {
                let sender_commitment = commitments::create_balance_commitment::<$field, $hasher>(&sender_balance, &sender_randomness);
                let receiver_commitment = commitments::create_balance_commitment::<$field, $hasher>(&receiver_balance, &receiver_randomness);

                let new_sender_balance = sender_balance - amount;
                let new_receiver_balance = receiver_balance + amount;

                let new_sender_commitment = commitments::create_balance_commitment::<$field, $hasher>(&new_sender_balance, &new_sender_randomness);
                let new_receiver_commitment = commitments::create_balance_commitment::<$field, $hasher>(&new_receiver_balance, &new_receiver_randomness);

                let nullifier = commitments::create_nullifier::<$hasher>(&sender_commitment);

                let circuit = EnhancedPaymentCircuit {
                    sender_balance: Some(sender_balance),
                    receiver_balance: Some(receiver_balance),
                    amount: Some(amount),
                    sender_randomness: Some(sender_randomness),
                    receiver_randomness: Some(receiver_randomness),
                    new_sender_randomness: Some(new_sender_randomness),
                    new_receiver_randomness: Some(new_receiver_randomness),

                    sender_commitment: Some(commitments::hash_to_field::<$field>(&sender_commitment)),
                    receiver_commitment: Some(commitments::hash_to_field::<$field>(&receiver_commitment)),
                    nullifier: Some(commitments::hash_to_field::<$field>(&nullifier)),
                    new_sender_commitment: Some(commitments::hash_to_field::<$field>(&new_sender_commitment)),
                    new_receiver_commitment: Some(commitments::hash_to_field::<$field>(&new_receiver_commitment))
                };

                let (proof, public_inputs) = snark::generate_proof::<$engine, _>(
                    circuit,
                    &pk,
                    &mut rng
                ).unwrap();

                let mut transaction_data = Vec::new();
                transaction_data.extend_from_slice(&nullifier);
                transaction_data.extend_from_slice(&sender_commitment);
                transaction_data.extend_from_slice(&receiver_commitment);
                transaction_data.extend_from_slice(&new_sender_commitment);
                transaction_data.extend_from_slice(&new_receiver_commitment);

                let proof_bytes = utils::to_bytes(&proof);
                transaction_data.extend_from_slice(&proof_bytes);

                let signing_key = <$ecdsa_scheme as EcdsaSignature>::generate_key(&mut rng);
                let signature = <$ecdsa_scheme as EcdsaSignature>::sign(&signing_key, &transaction_data);

                black_box((proof, public_inputs, signature));
            });
        });
    };
}