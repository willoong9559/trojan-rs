use hex;
use sha2::{Digest, Sha224};

// Hash password using SHA224
pub fn hash_password(password: &str) -> [u8; 28] {
    let mut hasher = Sha224::new();
    hasher.update(password.as_bytes());
    let result = hasher.finalize();
    let mut hash = [0u8; 28];
    hash.copy_from_slice(&result);
    hash
}

// Convert password to hex
pub fn password_to_hex(password: &str) -> [u8; 56] {
    let hash = hash_password(password);
    let hex_string = hex::encode(hash);
    let mut hex_bytes: [u8; 56] = [0u8; 56];
    hex_bytes.copy_from_slice(hex_string.as_bytes());
    hex_bytes
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_password_to_hex() {
        let password = "2bd334f9-fbc9-74ea-8ecb-bbb56771999d";
        let expected: [u8; 56] = [
            51, 55, 102, 100, 97, 48, 101, 98, 52, 52, 100, 50, 100, 55, 54, 100, 53, 53, 56, 100,
            101, 52, 53, 97, 55, 49, 56, 99, 53, 98, 54, 52, 98, 53, 48, 97, 102, 50, 50, 101, 53,
            57, 48, 57, 53, 100, 56, 52, 57, 54, 54, 99, 97, 50, 53, 100,
        ];

        let hex_bytes = password_to_hex(password);
        assert_eq!(hex_bytes, expected);
    }
}
