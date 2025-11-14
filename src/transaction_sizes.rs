use ark_bls12_381::{Bls12_381, Fr as BlsFr};
use ark_bw6_761::{Fr as BW6Fr, BW6_761};
use ark_ec::pairing::Pairing;
use ark_ff::{PrimeField, UniformRand};
use ark_serialize::CanonicalSerialize;
use sha2::{Digest, Sha256, Sha384, Sha512};

use rand::rngs::StdRng;
use rand::SeedableRng;

use benchmark_zksnarks::circuits::enhanced_payment::EnhancedPaymentCircuit;
use benchmark_zksnarks::crypto::signature_scheme::{Dilithium2, Dilithium3, Dilithium5, Falcon1024, Falcon512, SphincsPlus128, SphincsPlus192, SphincsPlus256};
use benchmark_zksnarks::crypto::{commitments, signatures, snark};
use p256::ecdsa::{signature::Signer as P256Signer, Signature as P256Signature, SigningKey as P256SigningKey};
use p384::ecdsa::{signature::Signer as P384Signer, Signature as P384Signature, SigningKey as P384SigningKey};
use p521::ecdsa::{signature::Signer as P521Signer, Signature as P521Signature, SigningKey as P521SigningKey};

struct TransactionSizes {
    scheme_name: String,
    security_level: String,

    sender_commitment_size: usize,
    receiver_commitment_size: usize,
    new_sender_commitment_size: usize,
    new_receiver_commitment_size: usize,

    nullifier_size: usize,
    proof_size: usize,
    signature_size: usize,

    total_commitment_size: usize,
    total_size: usize,
}

fn calculate_transaction_sizes<F, E, H>(scheme_name: &str, security_level: &str) -> TransactionSizes
where
    F: PrimeField,
    E: Pairing<ScalarField = F>,
    H: Digest,
{
    let mut rng = StdRng::seed_from_u64(42u64);

    let sender_balance = F::rand(&mut rng);
    let receiver_balance = F::rand(&mut rng);
    let amount = F::from(100u64);
    let sender_randomness = F::rand(&mut rng);
    let receiver_randomness = F::rand(&mut rng);
    let new_sender_randomness = F::rand(&mut rng);
    let new_receiver_randomness = F::rand(&mut rng);

    let sender_commitment = commitments::create_balance_commitment::<F, H>(&sender_balance, &sender_randomness);
    let receiver_commitment = commitments::create_balance_commitment::<F, H>(&receiver_balance, &receiver_randomness);

    let new_sender_balance = sender_balance - amount;
    let new_receiver_balance = receiver_balance + amount;

    let new_sender_commitment = commitments::create_balance_commitment::<F, H>(&new_sender_balance, &new_sender_randomness);
    let new_receiver_commitment = commitments::create_balance_commitment::<F, H>(&new_receiver_balance, &new_receiver_randomness);

    let nullifier = commitments::create_nullifier::<H>(&sender_commitment);

    let sender_commitment_size = sender_commitment.len();
    let receiver_commitment_size = receiver_commitment.len();
    let new_sender_commitment_size = new_sender_commitment.len();
    let new_receiver_commitment_size = new_receiver_commitment.len();
    let nullifier_size = nullifier.len();

    let total_commitment_size =
        sender_commitment_size +
            receiver_commitment_size +
            new_sender_commitment_size +
            new_receiver_commitment_size;

    let empty_circuit = EnhancedPaymentCircuit {
        sender_balance: None, receiver_balance: None, amount: None,
        sender_randomness: None, receiver_randomness: None,
        new_sender_randomness: None, new_receiver_randomness: None,
        sender_commitment: None, receiver_commitment: None, nullifier: None,
        new_sender_commitment: None, new_receiver_commitment: None,
    };

    let (pk, _vk) = snark::setup_snark::<E, _>(empty_circuit, &mut rng).unwrap();

    let circuit = EnhancedPaymentCircuit {
        sender_balance: Some(sender_balance),
        receiver_balance: Some(receiver_balance),
        amount: Some(amount),
        sender_randomness: Some(sender_randomness),
        receiver_randomness: Some(receiver_randomness),
        new_sender_randomness: Some(new_sender_randomness),
        new_receiver_randomness: Some(new_receiver_randomness),

        sender_commitment: Some(commitments::hash_to_field::<F>(&sender_commitment)),
        receiver_commitment: Some(commitments::hash_to_field::<F>(&receiver_commitment)),
        nullifier: Some(commitments::hash_to_field::<F>(&nullifier)),
        new_sender_commitment: Some(commitments::hash_to_field::<F>(&new_sender_commitment)),
        new_receiver_commitment: Some(commitments::hash_to_field::<F>(&new_receiver_commitment))
    };

    let (proof, _) = snark::generate_proof::<E, _>(circuit, &pk, &mut rng).unwrap();

    let mut proof_bytes = Vec::new();
    proof.serialize_uncompressed(&mut proof_bytes).unwrap();
    let proof_size = proof_bytes.len();

    let mut transaction_data = Vec::new();
    transaction_data.extend_from_slice(&sender_commitment);
    transaction_data.extend_from_slice(&receiver_commitment);
    transaction_data.extend_from_slice(&new_sender_commitment);
    transaction_data.extend_from_slice(&new_receiver_commitment);
    transaction_data.extend_from_slice(&nullifier);
    transaction_data.extend_from_slice(&proof_bytes);

    let signature_size = match scheme_name {
        "ECDSA_P256" => {
            let signing_key = P256SigningKey::random(&mut rng);
            let signature: P256Signature = signing_key.sign(&transaction_data);
            signature.to_bytes().len()
        },
        "ECDSA_P384" => {
            let signing_key = P384SigningKey::random(&mut rng);
            let signature: P384Signature = signing_key.sign(&transaction_data);
            signature.to_bytes().len()
        },
        "ECDSA_P521" => {
            let signing_key = P521SigningKey::random(&mut rng);
            let signature: P521Signature = signing_key.sign(&transaction_data);
            signature.to_bytes().len()
        },
        "Dilithium2" => {
            let (_, sk) = signatures::generate_keypair::<Dilithium2>().unwrap();
            let signature = signatures::sign_data::<Dilithium2>(&transaction_data, &sk).unwrap();
            pqcrypto_traits::sign::DetachedSignature::as_bytes(&signature).len()
        },
        "Dilithium3" => {
            let (_, sk) = signatures::generate_keypair::<Dilithium3>().unwrap();
            let signature = signatures::sign_data::<Dilithium3>(&transaction_data, &sk).unwrap();
            pqcrypto_traits::sign::DetachedSignature::as_bytes(&signature).len()
        },
        "Dilithium5" => {
            let (_, sk) = signatures::generate_keypair::<Dilithium5>().unwrap();
            let signature = signatures::sign_data::<Dilithium5>(&transaction_data, &sk).unwrap();
            pqcrypto_traits::sign::DetachedSignature::as_bytes(&signature).len()
        },
        "SphincsPlus128" => {
            let (_, sk) = signatures::generate_keypair::<SphincsPlus128>().unwrap();
            let signature = signatures::sign_data::<SphincsPlus128>(&transaction_data, &sk).unwrap();
            pqcrypto_traits::sign::DetachedSignature::as_bytes(&signature).len()
        },
        "SphincsPlus192" => {
            let (_, sk) = signatures::generate_keypair::<SphincsPlus192>().unwrap();
            let signature = signatures::sign_data::<SphincsPlus192>(&transaction_data, &sk).unwrap();
            pqcrypto_traits::sign::DetachedSignature::as_bytes(&signature).len()
        },
        "SphincsPlus256" => {
            let (_, sk) = signatures::generate_keypair::<SphincsPlus256>().unwrap();
            let signature = signatures::sign_data::<SphincsPlus256>(&transaction_data, &sk).unwrap();
            pqcrypto_traits::sign::DetachedSignature::as_bytes(&signature).len()
        },
        "Falcon512" => {
            let (_, sk) = signatures::generate_keypair::<Falcon512>().unwrap();
            let signature = signatures::sign_data::<Falcon512>(&transaction_data, &sk).unwrap();
            pqcrypto_traits::sign::DetachedSignature::as_bytes(&signature).len()
        },
        "Falcon1024" => {
            let (_, sk) = signatures::generate_keypair::<Falcon1024>().unwrap();
            let signature = signatures::sign_data::<Falcon1024>(&transaction_data, &sk).unwrap();
            pqcrypto_traits::sign::DetachedSignature::as_bytes(&signature).len()
        },
        _ => 0,
    };

    let total_size = total_commitment_size + nullifier_size + proof_size + signature_size;

    TransactionSizes {
        scheme_name: scheme_name.to_string(),
        security_level: security_level.to_string(),
        sender_commitment_size,
        receiver_commitment_size,
        new_sender_commitment_size,
        new_receiver_commitment_size,
        nullifier_size,
        proof_size,
        signature_size,
        total_commitment_size,
        total_size
    }
}

fn main() {
    println!("Calculating transaction size overhead for different signature schemes...\n");

    let mut results = Vec::new();

    // 128-bit security level
    results.push(calculate_transaction_sizes::<BlsFr, Bls12_381, Sha256>("ECDSA_P256", "128-bit"));
    results.push(calculate_transaction_sizes::<BlsFr, Bls12_381, Sha256>("Dilithium2", "128-bit"));
    results.push(calculate_transaction_sizes::<BlsFr, Bls12_381, Sha256>("SphincsPlus128", "128-bit"));
    results.push(calculate_transaction_sizes::<BlsFr, Bls12_381, Sha256>("Falcon512", "128-bit"));

    // 192-bit security level
    results.push(calculate_transaction_sizes::<BW6Fr, BW6_761, Sha384>("ECDSA_P384", "192-bit"));
    results.push(calculate_transaction_sizes::<BW6Fr, BW6_761, Sha384>("Dilithium3", "192-bit"));
    results.push(calculate_transaction_sizes::<BW6Fr, BW6_761, Sha384>("SphincsPlus192", "192-bit"));

    // 256-bit security level
    results.push(calculate_transaction_sizes::<BW6Fr, BW6_761, Sha512>("ECDSA_P521", "256-bit"));
    results.push(calculate_transaction_sizes::<BW6Fr, BW6_761, Sha512>("Dilithium5", "256-bit"));
    results.push(calculate_transaction_sizes::<BW6Fr, BW6_761, Sha512>("SphincsPlus256", "256-bit"));
    results.push(calculate_transaction_sizes::<BW6Fr, BW6_761, Sha512>("Falcon1024", "256-bit"));

    println!("| Security | Signature     | Commit. | Nullifier | Proof    | Signature | Total     |");
    println!("| Level    | Scheme        | Size    | Size      | Size     | Size      | Size      |");
    println!("|----------|---------------|---------|-----------|----------|-----------|-----------|");

    for r in &results {
        println!("| {:<8} | {:<13} | {:<7} | {:<9} | {:<8} | {:<9} | {:<9} |",
                 r.security_level,
                 r.scheme_name,
                 r.total_commitment_size,
                 r.nullifier_size,
                 r.proof_size,
                 r.signature_size,
                 r.total_size
        );
    }
}