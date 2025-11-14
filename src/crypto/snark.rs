use ark_crypto_primitives::snark::SNARK;
use ark_ec::pairing::Pairing;
use ark_groth16::{Groth16, Proof, ProvingKey, VerifyingKey};
use ark_relations::r1cs::ConstraintSynthesizer;
use ark_std::rand::RngCore;
use std::error::Error;
use rand::CryptoRng;
use rand::rngs::StdRng;

pub trait GetPublicInputs<F> {
    fn get_public_inputs(&self) -> Vec<F>;
}

///Groth16 Trusted setup - might change if we pivot to Marlin
pub fn setup_snark<E: Pairing, C: ConstraintSynthesizer<E::ScalarField>>(
    circuit: C,
    rng: &mut (impl RngCore + CryptoRng)
) -> Result<(ProvingKey<E>, VerifyingKey<E>), Box<dyn Error>> {
    let (pk, vk) = Groth16::<E>::circuit_specific_setup(circuit, rng)?;
    Ok((pk, vk))
}

pub fn generate_proof<E: Pairing, C: ConstraintSynthesizer<E::ScalarField> + GetPublicInputs<E::ScalarField>>(
    circuit: C,
    proving_key: &ProvingKey<E>,
    rng: &mut StdRng
) -> Result<(Proof<E>, Vec<E::ScalarField>), Box<dyn Error>> {

    //Grab inputs from circuit - means for each circuit we need to implement this
    let public_inputs = circuit.get_public_inputs();

    let proof = Groth16::<E>::prove(proving_key, circuit, rng)?;

    Ok((proof, public_inputs))
}

pub fn verify_proof<E: Pairing>(
    verifying_key: &VerifyingKey<E>,
    public_inputs: &[E::ScalarField],
    proof: &Proof<E>
) -> Result<bool, Box<dyn Error>> {
    let result = Groth16::<E>::verify(verifying_key, public_inputs, proof)?;
    Ok(result)
}