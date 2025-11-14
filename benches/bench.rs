use ark_bls12_381::{Bls12_381, Fr as BlsFr};
use ark_bw6_761::{Fr as BW6Fr, BW6_761};
use ark_ec::pairing::Pairing;
use ark_ff::{PrimeField, UniformRand};
use ark_mnt4_298::{Fr as MNT4Fr, MNT4_298};
use ark_mnt4_753::{Fr as MNT4BigFr, MNT4_753};
use ark_mnt6_298::{Fr as MNT6Fr, MNT6_298};
use criterion::{black_box, criterion_group, criterion_main, Criterion, PlotConfiguration};
use sha2::{Digest, Sha256, Sha384, Sha512};
use ark_serialize::CanonicalSerialize;

use rand::rngs::StdRng;
use rand::Rng;
use rand::SeedableRng;

use benchmark_zksnarks::circuits::enhanced_payment::EnhancedPaymentCircuit;
use benchmark_zksnarks::crypto::signature_scheme::{Dilithium2, Dilithium3, Dilithium5, Falcon1024, Falcon512, SphincsPlus128, SphincsPlus192, SphincsPlus256};
use benchmark_zksnarks::crypto::{commitments, signatures, snark};

use crate::ecdsa_benchmarks::EcdsaSignature;


mod ecdsa_benchmarks;

use ecdsa_benchmarks::{
    EcdsaP256, EcdsaP384, EcdsaP521
};

fn create_test_enhanced_circuit<F: PrimeField>() -> EnhancedPaymentCircuit<F> {
    let sender_balance = F::from(600u64);
    let receiver_balance = F::from(100u64);
    let amount = F::from(200u64);
    let sender_randomness = F::from(123456u64);
    let receiver_randomness = F::from(654321u64);
    let new_sender_randomness = F::from(789012u64);
    let new_receiver_randomness = F::from(210987u64);

    let sender_commitment = F::from(111111u64);
    let receiver_commitment = F::from(222222u64);
    let nullifier = F::from(333333u64);
    let new_sender_commitment = F::from(444444u64);
    let new_receiver_commitment = F::from(555555u64);

    EnhancedPaymentCircuit {
        sender_balance: Some(sender_balance),
        receiver_balance: Some(receiver_balance),
        amount: Some(amount),
        sender_randomness: Some(sender_randomness),
        receiver_randomness: Some(receiver_randomness),
        new_sender_randomness: Some(new_sender_randomness),
        new_receiver_randomness: Some(new_receiver_randomness),

        sender_commitment: Some(sender_commitment),
        receiver_commitment: Some(receiver_commitment),
        nullifier: Some(nullifier),
        new_sender_commitment: Some(new_sender_commitment),
        new_receiver_commitment: Some(new_receiver_commitment)
    }
}

fn create_empty_enhanced_circuit<F: PrimeField>() -> EnhancedPaymentCircuit<F> {
    EnhancedPaymentCircuit {
        sender_balance: None,
        receiver_balance: None,
        amount: None,
        sender_randomness: None,
        receiver_randomness: None,
        new_sender_randomness: None,
        new_receiver_randomness: None,

        sender_commitment: None,
        receiver_commitment: None,
        nullifier: None,
        new_sender_commitment: None,
        new_receiver_commitment: None
    }
}

macro_rules! benchmark_snark_setup {
    ($group:expr, $name:expr, $field:ty, $engine:ty) => {
        $group.bench_function($name, |b| {
            let mut rng = StdRng::seed_from_u64(0u64);
            let empty_circuit = create_empty_enhanced_circuit::<$field>();

            b.iter(|| {
                let (pk, vk) = snark::setup_snark::<$engine, _>(
                    empty_circuit.clone(),
                    &mut rng
                ).unwrap();
                black_box((pk, vk));
            });
        });
    };
}

macro_rules! benchmark_snark_prove {
    ($group:expr, $name:expr, $field:ty, $engine:ty) => {
        $group.bench_function($name, |b| {
            let mut rng = StdRng::seed_from_u64(0u64);
            let circuit = create_test_enhanced_circuit::<$field>();
            let empty_circuit = create_empty_enhanced_circuit::<$field>();

            let (pk, _) = snark::setup_snark::<$engine, _>(
                empty_circuit.clone(),
                &mut rng
            ).unwrap();

            b.iter(|| {
                let (proof, public_inputs) = snark::generate_proof::<$engine, _>(
                    circuit.clone(),
                    &pk,
                    &mut rng
                ).unwrap();
                black_box((proof, public_inputs));
            });
        });
    };
}

macro_rules! benchmark_snark_verify {
    ($group:expr, $name:expr, $field:ty, $engine:ty) => {
        $group.bench_function($name, |b| {
            let mut rng = StdRng::seed_from_u64(0u64);
            let circuit = create_test_enhanced_circuit::<$field>();
            let empty_circuit = create_empty_enhanced_circuit::<$field>();

            let (pk, vk) = snark::setup_snark::<$engine, _>(
                empty_circuit.clone(),
                &mut rng
            ).unwrap();

            let (proof, public_inputs) = snark::generate_proof::<$engine, _>(
                circuit.clone(),
                &pk,
                &mut rng
            ).unwrap();

            //Measure verification time
            b.iter(|| {
                let result = snark::verify_proof::<$engine>(
                    &vk,
                    &public_inputs,
                    &proof
                ).unwrap();
                black_box(result);
            });
        });
    };
}

macro_rules! benchmark_commitment {
    ($group:expr, $name:expr, $field:ty, $hasher:ty) => {
        $group.bench_function($name, |b| {
            let mut rng = StdRng::seed_from_u64(0u64);
            let balance = <$field>::rand(&mut rng);
            let randomness = <$field>::rand(&mut rng);

            b.iter(|| {
                let commitment = commitments::create_balance_commitment::<$field, $hasher>(&balance, &randomness);
                black_box(commitment);
            });
        });
    };
}

macro_rules! benchmark_signature_sign {
    ($group:expr, $name:expr, $scheme:ty) => {
        $group.bench_function(format!("{}_sign", $name), |b| {
            let mut rng = StdRng::seed_from_u64(0u64);

            // Create random 100 byte array for testing
            let test_data = (0..100).map(|_| rng.gen::<u8>()).collect::<Vec<_>>();

            let (_pk, sk) = signatures::generate_keypair::<$scheme>().unwrap();

            b.iter(|| {
                let signature = signatures::sign_data::<$scheme>(&test_data, &sk).unwrap();
                black_box(signature);
            });
        });
    };
}

macro_rules! benchmark_signature_verify {
    ($group:expr, $name:expr, $scheme:ty) => {
        $group.bench_function(format!("{}_verify", $name), |b| {
            let mut rng = StdRng::seed_from_u64(0u64);
            let test_data = (0..100).map(|_| rng.gen::<u8>()).collect::<Vec<_>>();

            let (pk, sk) = signatures::generate_keypair::<$scheme>().unwrap();
            let signature = signatures::sign_data::<$scheme>(&test_data, &sk).unwrap();

            b.iter(|| {
                let result = signatures::verify_signature::<$scheme>(&signature, &test_data, &pk).unwrap();
                black_box(result);
            });
        });
    };
}

macro_rules! benchmark_signature {
    ($group:expr, $name:expr, $scheme:ty) => {
        $group.bench_function(format!("{}_sign", $name), |b| {
            let mut rng = StdRng::seed_from_u64(0u64);

            // Create random 100 byte array for testing
            let test_data = (0..100).map(|_| rng.gen::<u8>()).collect::<Vec<_>>();

            let (pk, sk) = signatures::generate_keypair::<$scheme>().unwrap();

            b.iter(|| {
                let signature = signatures::sign_data::<$scheme>(&test_data, &sk).unwrap();
                black_box(signature);
            });
        });

        $group.bench_function(format!("{}_verify", $name), |b| {
            let mut rng = StdRng::seed_from_u64(0u64);
            let test_data = (0..100).map(|_| rng.gen::<u8>()).collect::<Vec<_>>();

            let (pk, sk) = signatures::generate_keypair::<$scheme>().unwrap();
            let signature = signatures::sign_data::<$scheme>(&test_data, &sk).unwrap();

            b.iter(|| {
                let result = signatures::verify_signature::<$scheme>(&signature, &test_data, &pk).unwrap();
                black_box(result);
            });
        });
    };
}

///This is a more realistic benchmark of an integrated system, but it doesn't account for blockchain network latency. The Trusted setup and Signature scheme keygen have already occured.
/// This is following the flow of the prototype system and measuring it:
macro_rules! benchmark_full_pipeline {
    ($group:expr, $name:expr, $field:ty, $engine:ty, $hasher:ty, $sig_scheme:ty) => {
        $group.bench_function($name, |b| {
            let mut rng = StdRng::seed_from_u64(0u64);

            let empty_circuit = create_empty_enhanced_circuit::<$field>();
            let (pk, vk) = snark::setup_snark::<$engine, _>(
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

            let (sig_pk, sig_sk) = signatures::generate_keypair::<$sig_scheme>().unwrap();

            b.iter(|| {
                // Step 1-3: Create commitments and calculate new balances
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

                let proof_verification = snark::verify_proof::<$engine>(
                    &vk,
                    &public_inputs,
                    &proof
                ).unwrap();

                let mut proof_bytes = Vec::new();
                proof.serialize_uncompressed(&mut proof_bytes).unwrap();

                let mut transaction_data = Vec::new();
                transaction_data.extend_from_slice(&nullifier);
                transaction_data.extend_from_slice(&new_sender_commitment);
                transaction_data.extend_from_slice(&new_receiver_commitment);
                transaction_data.extend_from_slice(&proof_bytes);

                let signature = signatures::sign_data::<$sig_scheme>(&transaction_data, &sig_sk).unwrap();

                let sig_verification = signatures::verify_signature::<$sig_scheme>(
                    &signature,
                    &transaction_data,
                    &sig_pk
                ).unwrap();

                assert!(proof_verification, "Proof verification failed");
                assert!(sig_verification, "Signature verification failed");

                black_box((proof, public_inputs, signature, proof_verification, sig_verification));
            });
        });
    };
}

fn bench_snark_setup(c: &mut Criterion) {
    let mut group = c.benchmark_group("SNARK Setup Times");

    //128-bit
    benchmark_snark_setup!(group, "Bls12_381", BlsFr, Bls12_381);
    //120
    benchmark_snark_setup!(group, "MNT4_298", MNT4Fr, MNT4_298);
    benchmark_snark_setup!(group, "MNT6_298", MNT6Fr, MNT6_298);
    //256-bit
    benchmark_snark_setup!(group, "MNT4_753", MNT4BigFr, MNT4_753);
    benchmark_snark_setup!(group, "BW6_761", BW6Fr, BW6_761);

    group.finish();
}

fn bench_snark_prove(c: &mut Criterion) {
    let mut group = c.benchmark_group("SNARK Proving Times");

    benchmark_snark_prove!(group, "Bls12_381", BlsFr, Bls12_381);
    benchmark_snark_prove!(group, "MNT4_298", MNT4Fr, MNT4_298);
    benchmark_snark_prove!(group, "MNT6_298", MNT6Fr, MNT6_298);
    benchmark_snark_prove!(group, "MNT4_753", MNT4BigFr, MNT4_753);
    benchmark_snark_prove!(group, "BW6_761", BW6Fr, BW6_761);

    group.finish();
}

fn bench_snark_verify(c: &mut Criterion) {
    let mut group = c.benchmark_group("SNARK Verification Times");

    benchmark_snark_verify!(group, "Bls12_381", BlsFr, Bls12_381);
    benchmark_snark_verify!(group, "MNT4_298", MNT4Fr, MNT4_298);
    benchmark_snark_verify!(group, "MNT6_298", MNT6Fr, MNT6_298);
    benchmark_snark_verify!(group, "MNT4_753", MNT4BigFr, MNT4_753);
    benchmark_snark_verify!(group, "BW6_761", BW6Fr, BW6_761);

    group.finish();
}

fn bench_commitments(c: &mut Criterion) {
    let mut group = c.benchmark_group("Balance Commitments");

    benchmark_commitment!(group, "SHA256_BLS", BlsFr, Sha256);
    benchmark_commitment!(group, "SHA384_BLS", BlsFr, Sha384);
    benchmark_commitment!(group, "SHA512_BLS", BlsFr, Sha512);

    group.finish();
}

fn bench_signatures(c: &mut Criterion) {
    {
        let mut sign_group_128 = c.benchmark_group("Signature_Sign_128");
        // benchmark_ecdsa_sign(&mut sign_group_128, "ECDSA_P256");

        benchmark_ecdsa_sign!(sign_group_128, "ECDSA_P256", EcdsaP256);

        benchmark_signature_sign!(sign_group_128, "Dilithium2", Dilithium2);
        benchmark_signature_sign!(sign_group_128, "SphincsPlus128", SphincsPlus128);
        benchmark_signature_sign!(sign_group_128, "Falcon512", Falcon512);

        sign_group_128.finish();
    }
    {
        let mut sign_group_192 = c.benchmark_group("Signature_Sign_192");
        benchmark_ecdsa_sign!(sign_group_192, "ECDSA_P384", EcdsaP384);
        benchmark_signature_sign!(sign_group_192, "Dilithium3", Dilithium3);
        benchmark_signature_sign!(sign_group_192, "SphincsPlus192", SphincsPlus192);
        sign_group_192.finish();
    }
    {
        let mut sign_group_256 = c.benchmark_group("Signature_Sign_256");
        benchmark_ecdsa_sign!(sign_group_256, "ECDSA_P521", EcdsaP521);
        benchmark_signature_sign!(sign_group_256, "Dilithium5", Dilithium5);
        benchmark_signature_sign!(sign_group_256, "SphincsPlus256", SphincsPlus256);
        benchmark_signature_sign!(sign_group_256, "Falcon1024", Falcon1024);
        sign_group_256.finish();
    }
    {
        let mut verify_group_128 = c.benchmark_group("Signature_Verify_128");

        benchmark_ecdsa_verify!(verify_group_128, "ECDSA_P256", EcdsaP256);
        benchmark_signature_verify!(verify_group_128, "Dilithium2", Dilithium2);
        benchmark_signature_verify!(verify_group_128, "SphincsPlus128", SphincsPlus128);
        benchmark_signature_verify!(verify_group_128, "Falcon512", Falcon512);

        verify_group_128.finish();
    }
    {
        let mut verify_group_192 = c.benchmark_group("Signature_Verify_192");
        benchmark_ecdsa_verify!(verify_group_192, "ECDSA_P384", EcdsaP384);
        benchmark_signature_verify!(verify_group_192, "Dilithium3", Dilithium3);
        benchmark_signature_verify!(verify_group_192, "SphincsPlus192", SphincsPlus192);
        verify_group_192.finish();
    }
    {
        let mut verify_group_256 = c.benchmark_group("Signature_Verify_256");
        benchmark_ecdsa_verify!(verify_group_256, "ECDSA_P521", EcdsaP521);
        benchmark_signature_verify!(verify_group_256, "Dilithium5", Dilithium5);
        benchmark_signature_verify!(verify_group_256, "SphincsPlus256", SphincsPlus256);
        benchmark_signature_verify!(verify_group_256, "Falcon1024", Falcon1024);
        verify_group_256.finish();
    }
}

fn bench_full_transaction(c: &mut Criterion) {
    {
        let mut group_128 = c.benchmark_group("Full_Transaction_128");

        benchmark_full_pipeline_ecdsa!(
            group_128,
            "BLS12_381+SHA256+ECDSA_P256",
            BlsFr,
            Bls12_381,
            Sha256,
            EcdsaP256
        );

        benchmark_full_pipeline!(
            group_128,
            "BLS12_381+SHA256+Dilithium2",
            BlsFr,
            Bls12_381,
            Sha256,
            Dilithium2
        );

        benchmark_full_pipeline!(
            group_128,
            "BLS12_381+SHA256+SphincsPlus128",
            BlsFr,
            Bls12_381,
            Sha256,
            SphincsPlus128
        );

        benchmark_full_pipeline!(
            group_128,
            "BLS12_381+SHA256+Falcon512",
            BlsFr,
            Bls12_381,
            Sha256,
            Falcon512
        );

        group_128.finish();
    }

    //Note: Benchmarking beyond 128 bits of security is pointless for zkSNARKs because their maximum curve security is around 128-bits of security.
    {
        let mut group_192 = c.benchmark_group("Full_Transaction_192");

        benchmark_full_pipeline_ecdsa!(
            group_192,
            "BLS12_381+SHA384+ECDSA_P384",
            BlsFr,
            Bls12_381,
            Sha384,
            EcdsaP384
        );

        benchmark_full_pipeline!(
            group_192,
            "BLS12_381+SHA384+Dilithium3",
            BlsFr,
            Bls12_381,
            Sha384,
            Dilithium3
        );

        benchmark_full_pipeline!(
            group_192,
            "BLS12_381+SHA384+SphincsPlus192",
            BlsFr,
            Bls12_381,
            Sha384,
            SphincsPlus192
        );

        group_192.finish();
    }
    {
        let mut group_256 = c.benchmark_group("Full_Transaction_256");

        benchmark_full_pipeline_ecdsa!(
            group_256,
            "BLS12_381+SHA512+ECDSA_P521",
            BlsFr,
            Bls12_381,
            Sha512,
            EcdsaP521
        );

        benchmark_full_pipeline!(
            group_256,
            "BLS12_381+SHA512+Dilithium5",
            BlsFr,
            Bls12_381,
            Sha512,
            Dilithium5
        );

        benchmark_full_pipeline!(
            group_256,
            "BLS12_381+SHA512+SphincsPlus256",
            BlsFr,
            Bls12_381,
            Sha512,
            SphincsPlus256
        );

        benchmark_full_pipeline!(
            group_256,
            "BLS12_381+SHA512+Falcon1024",
            BlsFr,
            Bls12_381,
            Sha512,
            Falcon1024
        );

        group_256.finish();
    }
}

criterion_group! {
    name = snark_benchmarks;
    config = Criterion::default().sample_size(50).measurement_time(std::time::Duration::from_secs(60));
    targets = bench_snark_setup, bench_snark_prove, bench_snark_verify
}

criterion_group! {
    name = crypto_benchmarks;
    config = Criterion::default().sample_size(50).measurement_time(std::time::Duration::from_secs(60));
    targets = bench_commitments, bench_signatures
}

criterion_group! {
    name = transaction_benchmarks;
    config = Criterion::default().sample_size(50).measurement_time(std::time::Duration::from_secs(90));
    targets = bench_full_transaction
}

criterion_main!(snark_benchmarks);