use ark_serialize::CanonicalSerialize;

pub fn to_bytes<T: CanonicalSerialize>(value: &T) -> Vec<u8> {
    let mut bytes = Vec::new();
    let mut cursor = std::io::Cursor::new(&mut bytes);
    match value.serialize_uncompressed(&mut cursor) {
        Ok(_) => bytes,
        Err(_) => Vec::new() //Return empty vector on error
    }
}
