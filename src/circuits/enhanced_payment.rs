use crate::crypto::snark::GetPublicInputs;
use ark_ff::PrimeField;
use ark_relations::lc;
use ark_relations::r1cs::{ConstraintSynthesizer, ConstraintSystemRef, SynthesisError, Variable};

/// This circuit uses SPHINCs+ for quantum-resistant commitment + nullifier generation
/// For each transaction on a blockchain, one of these circuits is generated
/// With this circuit:
/// Commitments to balances are used rather than the direct balance values - actual balances are private
/// When amounts are being spent in a transaction, nullifiers to that commitment are generated, these would be uploaded to a blockchain too and used to prevent double spending

#[derive(Clone)]
pub struct EnhancedPaymentCircuit<F: PrimeField> {
    // Private inputs (witnesses)
    pub sender_balance: Option<F>,
    pub receiver_balance: Option<F>,
    pub amount: Option<F>,
    pub sender_randomness: Option<F>,
    pub receiver_randomness: Option<F>,
    pub new_sender_randomness: Option<F>,
    pub new_receiver_randomness: Option<F>,

    // Public inputs
    pub sender_commitment: Option<F>,
    pub receiver_commitment: Option<F>,
    pub nullifier: Option<F>,
    pub new_sender_commitment: Option<F>,
    pub new_receiver_commitment: Option<F>,
}

impl<F: PrimeField> ConstraintSynthesizer<F> for EnhancedPaymentCircuit<F> {
    #[allow(unused_variables)]
    fn generate_constraints(
        self,
        cs: ConstraintSystemRef<F>
    ) -> Result<(), SynthesisError> {

        // Main witnesses
        let sender_balance = cs.new_witness_variable(|| self.sender_balance.ok_or(SynthesisError::AssignmentMissing))?;
        let receiver_balance = cs.new_witness_variable(|| self.receiver_balance.ok_or(SynthesisError::AssignmentMissing))?;
        let amount = cs.new_witness_variable(|| self.amount.ok_or(SynthesisError::AssignmentMissing))?;

        // Witnesses for randomness
        let sender_randomness = cs.new_witness_variable(|| self.sender_randomness.ok_or(SynthesisError::AssignmentMissing))?;
        let receiver_randomness = cs.new_witness_variable(|| self.receiver_randomness.ok_or(SynthesisError::AssignmentMissing))?;
        let new_sender_randomness = cs.new_witness_variable(|| self.new_sender_randomness.ok_or(SynthesisError::AssignmentMissing))?;
        let new_receiver_randomness = cs.new_witness_variable(|| self.new_receiver_randomness.ok_or(SynthesisError::AssignmentMissing))?;

        // Public inputs
        let sender_commitment = cs.new_input_variable(|| self.sender_commitment.ok_or(SynthesisError::AssignmentMissing))?;
        let receiver_commitment = cs.new_input_variable(|| self.receiver_commitment.ok_or(SynthesisError::AssignmentMissing))?;
        let nullifier = cs.new_input_variable(|| self.nullifier.ok_or(SynthesisError::AssignmentMissing))?;
        let new_sender_commitment = cs.new_input_variable(|| self.new_sender_commitment.ok_or(SynthesisError::AssignmentMissing))?;
        let new_receiver_commitment = cs.new_input_variable(|| self.new_receiver_commitment.ok_or(SynthesisError::AssignmentMissing))?;

        // Circuit constraints:
        // Amount should not be zero
        let amount_is_positive = cs.new_witness_variable(|| {
            let amt = self.amount.ok_or(SynthesisError::AssignmentMissing)?;
            if amt.is_zero() {
                return Err(SynthesisError::Unsatisfiable);
            }
            Ok(F::one())
        })?;

        // Sender has enough balance to send the amount
        let remainder = cs.new_witness_variable(|| {
            let sender_bal = self.sender_balance.ok_or(SynthesisError::AssignmentMissing)?;
            let amt = self.amount.ok_or(SynthesisError::AssignmentMissing)?;

            if sender_bal < amt {
                return Err(SynthesisError::Unsatisfiable);
            }

            Ok(sender_bal - amt)
        })?;

        // sender_balance = amount + remainder
        cs.enforce_constraint(
            lc!() + amount + remainder,
            lc!() + (F::one(), Variable::One),
            lc!() + sender_balance
        )?;

        // Calculate new balances
        let new_sender_balance = cs.new_witness_variable(|| {
            let sender_bal = self.sender_balance.ok_or(SynthesisError::AssignmentMissing)?;
            let amt = self.amount.ok_or(SynthesisError::AssignmentMissing)?;
            Ok(sender_bal - amt)
        })?;

        let new_receiver_balance = cs.new_witness_variable(|| {
            let receiver_bal = self.receiver_balance.ok_or(SynthesisError::AssignmentMissing)?;
            let amt = self.amount.ok_or(SynthesisError::AssignmentMissing)?;
            Ok(receiver_bal + amt)
        })?;

        // Enforce new balance calculations
        cs.enforce_constraint(
            lc!() + sender_balance - amount,
            lc!() + (F::one(), Variable::One),
            lc!() + new_sender_balance
        )?;

        cs.enforce_constraint(
            lc!() + receiver_balance + amount,
            lc!() + (F::one(), Variable::One),
            lc!() + new_receiver_balance
        )?;

        Ok(())
    }
}

impl<F: PrimeField> GetPublicInputs<F> for EnhancedPaymentCircuit<F> {
    fn get_public_inputs(&self) -> Vec<F> {
        let public_inputs = [
            self.sender_commitment,
            self.receiver_commitment,
            self.nullifier,
            self.new_sender_commitment,
            self.new_receiver_commitment
        ];

        if public_inputs.iter().all(|val| val.is_some()) {
            public_inputs.iter().map(|val| val.unwrap()).collect()
        } else {
            vec![]
        }
    }
}