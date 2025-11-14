#[cfg(test)]
mod enhanced_payment_circuit_tests {
    use ark_bls12_381::{Bls12_381, Fr};
    use ark_ff::UniformRand;
    use ark_relations::r1cs::{ConstraintSynthesizer, ConstraintSystem};
    use benchmark_zksnarks::circuits::enhanced_payment::EnhancedPaymentCircuit;
    use benchmark_zksnarks::crypto::signature_scheme::SphincsPlus128;
    use benchmark_zksnarks::crypto::signatures;
    use benchmark_zksnarks::crypto::snark::{generate_proof, setup_snark, verify_proof, GetPublicInputs};
    use benchmark_zksnarks::crypto::commitments;
    use benchmark_zksnarks::crypto::commitments::hash_to_field;
    use rand::rngs::StdRng;
    use rand::SeedableRng;
    use sha2::Sha256;

    fn create_valid_circuit() -> EnhancedPaymentCircuit<Fr> {
        let mut rng = StdRng::seed_from_u64(0u64);

        let sender_balance = Fr::from(1000u64);
        let receiver_balance = Fr::from(500u64);
        let amount = Fr::from(300u64);
        let sender_randomness = Fr::rand(&mut rng);
        let receiver_randomness = Fr::rand(&mut rng);
        let new_sender_randomness = Fr::rand(&mut rng);
        let new_receiver_randomness = Fr::rand(&mut rng);

        let sender_commitment_bytes = commitments::create_balance_commitment::<Fr, Sha256>(&sender_balance, &sender_randomness);
        let receiver_commitment_bytes = commitments::create_balance_commitment::<Fr, Sha256>(&receiver_balance, &receiver_randomness);

        let new_sender_balance = sender_balance - amount;
        let new_receiver_balance = receiver_balance + amount;

        let new_sender_commitment_bytes = commitments::create_balance_commitment::<Fr, Sha256>(&new_sender_balance, &new_sender_randomness);
        let new_receiver_commitment_bytes = commitments::create_balance_commitment::<Fr, Sha256>(&new_receiver_balance, &new_receiver_randomness);

        let (sphincs_pk, sphincs_sk) =  signatures::generate_keypair::<SphincsPlus128>().unwrap();
        let (nullifier_bytes, _) = commitments::create_nullifier::<Sha256, SphincsPlus128>(&sender_commitment_bytes, &sphincs_sk);

        EnhancedPaymentCircuit {
            sender_balance: Some(sender_balance),
            receiver_balance: Some(receiver_balance),
            amount: Some(amount),
            sender_randomness: Some(sender_randomness),
            receiver_randomness: Some(receiver_randomness),
            new_sender_randomness: Some(new_sender_randomness),
            new_receiver_randomness: Some(new_receiver_randomness),

            sender_commitment: Some(hash_to_field::<Fr>(&sender_commitment_bytes)),
            receiver_commitment: Some(hash_to_field::<Fr>(&receiver_commitment_bytes)),
            nullifier: Some(hash_to_field::<Fr>(&nullifier_bytes)),
            new_sender_commitment: Some(hash_to_field::<Fr>(&new_sender_commitment_bytes)),
            new_receiver_commitment: Some(hash_to_field::<Fr>(&new_receiver_commitment_bytes))
        }
    }

    fn create_empty_circuit() -> EnhancedPaymentCircuit<Fr> {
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

    #[test]
    fn test_valid_payment_satisfies_constraints() {
        let circuit = create_valid_circuit();
        let cs = ConstraintSystem::<Fr>::new_ref();

        assert!(circuit.generate_constraints(cs.clone()).is_ok());
        assert!(cs.is_satisfied().unwrap());
    }

    #[test]
    fn test_zero_amount_fails() {
        let mut circuit = create_valid_circuit();
        circuit.amount = Some(Fr::from(0u64));

        let cs = ConstraintSystem::<Fr>::new_ref();

        //Trying to send 0 should result in a fail
        assert!(circuit.generate_constraints(cs.clone()).is_err());
    }

    #[test]
    fn test_insufficient_balance_fails() {
        let mut circuit = create_valid_circuit();
        //Make sender balance lower than the amount they're trying to send
        circuit.sender_balance = Some(Fr::from(200u64));
        circuit.amount = Some(Fr::from(300u64));

        let cs = ConstraintSystem::<Fr>::new_ref();

        //This should fail
        assert!(circuit.generate_constraints(cs.clone()).is_err());
    }

    ///Tests the following:
    /// 1: Valid Circuit with proper balances, check that it satisfies constraints
    /// 2: Circuit with sender balance < amount, check constraint generation returns an error
    /// 3: Circuit with amount = 0, check constraint generation returns an error
    #[test]
    fn test_balance_calculations() {
        let mut rng = StdRng::seed_from_u64(0u64);

        // Create a valid circuit
        let sender_balance = Fr::from(1000u64);
        let receiver_balance = Fr::from(500u64);
        let amount = Fr::from(300u64);
        let sender_randomness = Fr::rand(&mut rng);
        let receiver_randomness = Fr::rand(&mut rng);
        let new_sender_randomness = Fr::rand(&mut rng);
        let new_receiver_randomness = Fr::rand(&mut rng);

        // Create commitments (for public inputs)
        let sender_commitment_bytes = commitments::create_balance_commitment::<Fr, Sha256>(
            &sender_balance, &sender_randomness
        );
        let receiver_commitment_bytes = commitments::create_balance_commitment::<Fr, Sha256>(
            &receiver_balance, &receiver_randomness
        );

        // Calculate correct new balances
        let new_sender_balance = sender_balance - amount;
        let new_receiver_balance = receiver_balance + amount;

        // Create new commitments using the new balances
        let new_sender_commitment_bytes = commitments::create_balance_commitment::<Fr, Sha256>(&new_sender_balance, &new_sender_randomness);
        let new_receiver_commitment_bytes = commitments::create_balance_commitment::<Fr, Sha256>(&new_receiver_balance, &new_receiver_randomness);

        // Create nullifier
        let (sphincs_pk, sphincs_sk) = signatures::generate_keypair::<SphincsPlus128>().unwrap();
        let (nullifier_bytes, _) = commitments::create_nullifier::<Sha256, SphincsPlus128>(
            &sender_commitment_bytes, &sphincs_sk
        );

        let valid_circuit = EnhancedPaymentCircuit {
            sender_balance: Some(sender_balance),
            receiver_balance: Some(receiver_balance),
            amount: Some(amount),
            sender_randomness: Some(sender_randomness),
            receiver_randomness: Some(receiver_randomness),
            new_sender_randomness: Some(new_sender_randomness),
            new_receiver_randomness: Some(new_receiver_randomness),

            sender_commitment: Some(hash_to_field::<Fr>(&sender_commitment_bytes)),
            receiver_commitment: Some(hash_to_field::<Fr>(&receiver_commitment_bytes)),
            nullifier: Some(hash_to_field::<Fr>(&nullifier_bytes)),
            new_sender_commitment: Some(hash_to_field::<Fr>(&new_sender_commitment_bytes)),
            new_receiver_commitment: Some(hash_to_field::<Fr>(&new_receiver_commitment_bytes)),
        };

        let cs_valid = ConstraintSystem::<Fr>::new_ref();
        assert!(valid_circuit.generate_constraints(cs_valid.clone()).is_ok());
        assert!(cs_valid.is_satisfied().unwrap());

        // Balance < amount - should fail
        let insufficient_balance = Fr::from(200u64);
        let invalid_circuit = EnhancedPaymentCircuit {
            sender_balance: Some(insufficient_balance),
            receiver_balance: Some(receiver_balance),
            amount: Some(amount),
            sender_randomness: Some(sender_randomness),
            receiver_randomness: Some(receiver_randomness),
            new_sender_randomness: Some(new_sender_randomness),
            new_receiver_randomness: Some(new_receiver_randomness),

            sender_commitment: Some(hash_to_field::<Fr>(&sender_commitment_bytes)),
            receiver_commitment: Some(hash_to_field::<Fr>(&receiver_commitment_bytes)),
            nullifier: Some(hash_to_field::<Fr>(&nullifier_bytes)),
            new_sender_commitment: Some(hash_to_field::<Fr>(&new_sender_commitment_bytes)),
            new_receiver_commitment: Some(hash_to_field::<Fr>(&new_receiver_commitment_bytes)),
        };

        // Negative balance should fail
        let cs_invalid = ConstraintSystem::<Fr>::new_ref();
        assert!(invalid_circuit.generate_constraints(cs_invalid.clone()).is_err());

        // Test when amount is 0, should fail
        let zero_amount_circuit = EnhancedPaymentCircuit {
            sender_balance: Some(sender_balance),
            receiver_balance: Some(receiver_balance),
            amount: Some(Fr::from(0u64)),
            sender_randomness: Some(sender_randomness),
            receiver_randomness: Some(receiver_randomness),
            new_sender_randomness: Some(new_sender_randomness),
            new_receiver_randomness: Some(new_receiver_randomness),

            sender_commitment: Some(hash_to_field::<Fr>(&sender_commitment_bytes)),
            receiver_commitment: Some(hash_to_field::<Fr>(&receiver_commitment_bytes)),
            nullifier: Some(hash_to_field::<Fr>(&nullifier_bytes)),
            new_sender_commitment: Some(hash_to_field::<Fr>(&new_sender_commitment_bytes)),
            new_receiver_commitment: Some(hash_to_field::<Fr>(&new_receiver_commitment_bytes)),
        };
        //Should fail
        let cs_zero = ConstraintSystem::<Fr>::new_ref();
        assert!(zero_amount_circuit.generate_constraints(cs_zero.clone()).is_err());
    }

    ///Tests zkSNARK: Trusted Setup -> Generate proof -> Verify proof
    #[test]
    fn test_full_snark_pipeline() {
        let mut rng = StdRng::seed_from_u64(0u64);
        let circuit = create_valid_circuit();
        let empty_circuit = create_empty_circuit();

        let (pk, vk) = setup_snark::<Bls12_381, _>(
            empty_circuit,
            &mut rng
        ).expect("Failed to setup SNARK");

        let (proof, public_inputs) = generate_proof::<Bls12_381, _>(
            circuit.clone(),
            &pk,
            &mut rng
        ).expect("Failed to generate proof");

        let result = verify_proof::<Bls12_381>(
            &vk,
            &public_inputs,
            &proof
        ).expect("Failed to verify proof");

        assert!(result, "Proof verification failed");
    }

    #[test]
    fn test_public_inputs_extraction() {
        let circuit = create_valid_circuit();

        let public_inputs = circuit.get_public_inputs();

        assert_eq!(public_inputs.len(), 5); // 5 public inputs in enhanced circuit

        // Check the public inputs match the commitments and nullifier from the circuit
        assert_eq!(public_inputs[0], circuit.sender_commitment.unwrap());
        assert_eq!(public_inputs[1], circuit.receiver_commitment.unwrap());
        assert_eq!(public_inputs[2], circuit.nullifier.unwrap());
        assert_eq!(public_inputs[3], circuit.new_sender_commitment.unwrap());
        assert_eq!(public_inputs[4], circuit.new_receiver_commitment.unwrap());
    }

    #[test]
    fn test_missing_field_returns_empty_public_inputs() {
        let mut circuit = create_valid_circuit();
        circuit.sender_commitment = None;

        let public_inputs = circuit.get_public_inputs();

        assert!(public_inputs.is_empty());
    }

    #[test]
    fn test_commitment_consistency() {
        let circuit = create_valid_circuit();
        let rng = StdRng::seed_from_u64(0u64);

        // Recalculate commitments
        let sender_commitment_bytes = commitments::create_balance_commitment::<Fr, Sha256>(&circuit.sender_balance.unwrap(), &circuit.sender_randomness.unwrap());

        let new_sender_commitment_bytes = commitments::create_balance_commitment::<Fr, Sha256>(
            &(circuit.sender_balance.unwrap() - circuit.amount.unwrap()),
            &circuit.new_sender_randomness.unwrap());

        let recalculated_sender_commitment = hash_to_field::<Fr>(&sender_commitment_bytes);
        let recalculated_new_sender_commitment = hash_to_field::<Fr>(&new_sender_commitment_bytes);

        // Check that recalculated values match what's in the circuit - should pass
        assert_eq!(recalculated_sender_commitment, circuit.sender_commitment.unwrap());
        assert_eq!(recalculated_new_sender_commitment, circuit.new_sender_commitment.unwrap());
    }
}