use ark_ff::PrimeField;
use sha2::Digest;

pub fn create_balance_commitment<F: PrimeField, D: Digest>(
    balance: &F,
    randomness: &F
) -> Vec<u8> {
    //Serialize balance and randomness
    let mut balance_bytes = crate::crypto::utils::to_bytes(balance);
    let randomness_bytes = crate::crypto::utils::to_bytes(randomness);

    balance_bytes.extend_from_slice(&randomness_bytes);

    let mut hasher = D::new();
    hasher.update(&balance_bytes);
    hasher.finalize().to_vec()
}

/// Generate a nullifier for a commitment
/// A nullifier is a receipt that is created from hashing a commitment, signing it then publishing it to the blockchain
/// There's no way to tell which  nullifiers belong to which commitments
/// Once a nullifier is published you can't spend the commitment again
pub fn create_nullifier<D: Digest>(
    commitment: &[u8],
) -> Vec<u8> {
    let mut hasher = D::new();
    hasher.update(commitment);
    hasher.finalize().to_vec()
}

pub fn field_to_commitment<F: PrimeField>(field_value: &F) -> Vec<u8> {
    crate::crypto::utils::to_bytes(field_value)
}

/// Converts a hash byte array to a field element
pub fn hash_to_field<F: PrimeField>(hash: &[u8]) -> F {
    let mut acc = F::from(0u64);
    for (i, byte) in hash.iter().take(8).enumerate() {
        acc += F::from(*byte as u64) * F::from(256u64).pow(&[i as u64]);
    }
    acc
}