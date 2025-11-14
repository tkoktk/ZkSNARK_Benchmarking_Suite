use ark_bls12_381::{Bls12_381, Fr as BlsFr};
use ark_ff::UniformRand;
use ark_relations::r1cs::{ConstraintSynthesizer, ConstraintSystem};
use ark_serialize::CanonicalSerialize;
use sha2::Sha256;

use rand::rngs::StdRng;
use rand::SeedableRng;

use benchmark_zksnarks::circuits::enhanced_payment::EnhancedPaymentCircuit;
use benchmark_zksnarks::crypto::signature_scheme::Falcon512;
use benchmark_zksnarks::crypto::{commitments, signatures, snark};

fn main() {
    let mut rng = StdRng::seed_from_u64(42u64);

    println!("Step 1: Initial Transaction Parameters\n");
    let sender_balance = BlsFr::from(600u64);
    let receiver_balance = BlsFr::from(100u64);
    let amount = BlsFr::from(200u64);
    println!("   Sender Balance:   {}", sender_balance);
    println!("   Receiver Balance: {}", receiver_balance);
    println!("   Transfer Amount:  {}\n", amount);
    println!("-----------------------------------");
    println!("Step 2: Generate Randomness for Commitments");
    println!("-------------------------------------------");
    let sender_randomness = BlsFr::rand(&mut rng);
    let receiver_randomness = BlsFr::rand(&mut rng);
    let new_sender_randomness = BlsFr::rand(&mut rng);
    let new_receiver_randomness = BlsFr::rand(&mut rng);

    println!("Step 3: Create Balance Commitments\n");

    let sender_commitment_bytes = commitments::create_balance_commitment::<BlsFr, Sha256>(&sender_balance, &sender_randomness);
    let receiver_commitment_bytes = commitments::create_balance_commitment::<BlsFr, Sha256>(&receiver_balance, &receiver_randomness);

    let new_sender_balance = sender_balance - amount;
    let new_receiver_balance = receiver_balance + amount;

    let new_sender_commitment_bytes = commitments::create_balance_commitment::<BlsFr, Sha256>(&new_sender_balance, &new_sender_randomness);
    let new_receiver_commitment_bytes = commitments::create_balance_commitment::<BlsFr, Sha256>(&new_receiver_balance, &new_receiver_randomness);

    println!("New sender balance:   {}", new_sender_balance);
    println!("New receiver balance: {}", new_receiver_balance);
    println!("(This would occur in the sender's wallet)");

    println!("\n-----------------------------------");
    println!("Step 4: Create Nullifier");
    println!("-------------------------");
    let nullifier_bytes = commitments::create_nullifier::<Sha256>(&sender_commitment_bytes);

    println!("Step 5: Prepare Payment Circuit");
    println!("--------------------------------");
    let enhanced_circuit = EnhancedPaymentCircuit {
        sender_balance: Some(sender_balance),
        receiver_balance: Some(receiver_balance),
        amount: Some(amount),
        sender_randomness: Some(sender_randomness),
        receiver_randomness: Some(receiver_randomness),
        new_sender_randomness: Some(new_sender_randomness),
        new_receiver_randomness: Some(new_receiver_randomness),

        sender_commitment: Some(commitments::hash_to_field::<BlsFr>(&sender_commitment_bytes)),
        receiver_commitment: Some(commitments::hash_to_field::<BlsFr>(&receiver_commitment_bytes)),
        nullifier: Some(commitments::hash_to_field::<BlsFr>(&nullifier_bytes)),
        new_sender_commitment: Some(commitments::hash_to_field::<BlsFr>(&new_sender_commitment_bytes)),
        new_receiver_commitment: Some(commitments::hash_to_field::<BlsFr>(&new_receiver_commitment_bytes))
    };

    let cs = ConstraintSystem::<BlsFr>::new_ref();
    enhanced_circuit.clone().generate_constraints(cs.clone()).unwrap();


    println!("Step 6: Trusted Setup (Groth16)\n");

    let empty_enhanced_circuit = EnhancedPaymentCircuit {
        sender_balance: None, receiver_balance: None, amount: None,
        sender_randomness: None, receiver_randomness: None,
        new_sender_randomness: None, new_receiver_randomness: None,
        sender_commitment: None, receiver_commitment: None, nullifier: None,
        new_sender_commitment: None, new_receiver_commitment: None,
    };

    // For demonstration purposes, we'll use a fixed seed for the RNG
    // and print some of the "toxic waste" that would normally be destroyed
    let mut setup_rng = StdRng::seed_from_u64(42u64);
    let toxic_waste = BlsFr::rand(&mut setup_rng); // This represents part of the "toxic waste"

    println!("Toxic waste sample (would be destroyed in production): {}", toxic_waste);

    let (proving_key, verification_key) = snark::setup_snark::<Bls12_381, _>(empty_enhanced_circuit, &mut rng).unwrap();

    println!("Proving key size: {} bytes", size_of_val(&proving_key));
    println!("Verification key size: {} bytes", size_of_val(&verification_key));
    println!("The proving key would be distributed to all user wallets to be able to create transactions");
    println!("The verification key would be known to all blockchain nodes to verify transaction proofs\n");

    println!("-----------------------------------");
    println!("Step 7: Generate and Verify Proof\n");

    let (proof, public_inputs) = snark::generate_proof::<Bls12_381, _>(enhanced_circuit.clone(), &proving_key, &mut rng).unwrap();

    let verification_result = snark::verify_proof::<Bls12_381>(&verification_key, &public_inputs, &proof).unwrap();
    println!("Proof Verification: {}", verification_result);

    if verification_result {
        println!("Proof Verification is successful and therefore all circuit constraints are satisfied");
    }

    println!("\n-----------------------------------");
    println!("Step 8: Transaction Data and Signature\n");

    let mut proof_bytes = Vec::new();
    proof.serialize_uncompressed(&mut proof_bytes).unwrap();

    let mut transaction_data = Vec::new();
    transaction_data.extend_from_slice(&nullifier_bytes);
    transaction_data.extend_from_slice(&new_sender_commitment_bytes);
    transaction_data.extend_from_slice(&new_receiver_commitment_bytes);
    transaction_data.extend_from_slice(&proof_bytes);

    //Dilithium2
    //SphincsPlus128
    //

    let (public_key, private_key) = signatures::generate_keypair::<Falcon512>().unwrap();

    println!("Falcon512 public key size: {} bytes", pqcrypto_traits::sign::PublicKey::as_bytes(&public_key).len());
    println!("Falcon512 private key size: {} bytes", pqcrypto_traits::sign::SecretKey::as_bytes(&private_key).len());
    println!("Each user would have their own Falcon512 key pair");
    println!("Public keys would be shared for verification, but private keys should be kept secret");

    let signature = signatures::sign_data::<Falcon512>(&transaction_data, &private_key).unwrap();

    let sig_verification = signatures::verify_signature::<Falcon512>(&signature, &transaction_data, &public_key).unwrap();
    println!("Signature Verification: {}\n", sig_verification);

    let signature_bytes = pqcrypto_traits::sign::DetachedSignature::as_bytes(&signature);
    println!("Falcon512 signature size: {} bytes\n", signature_bytes.len());

}