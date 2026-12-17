use sha2::{Digest, Sha256};
use std::time::{SystemTime, UNIX_EPOCH};

pub fn generate_salt_hex() -> String {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let pid = std::process::id();
    let mut hasher = Sha256::new();
    hasher.update(nanos.to_le_bytes());
    hasher.update(pid.to_le_bytes());
    let digest = hasher.finalize();
    hex_encode(&digest[..16])
}

pub fn hash_pin(pin: &str, salt_hex: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"USB_HDD_DISK_SECURITY_X_PIN_V1:");
    hasher.update(salt_hex.as_bytes());
    hasher.update(b":");
    hasher.update(pin.as_bytes());
    let digest = hasher.finalize();
    hex_encode(&digest)
}

pub fn verify_pin(pin: &str, salt_hex: &str, expected_hash_hex: &str) -> bool {
    let computed = hash_pin(pin, salt_hex);
    constant_time_eq(computed.as_bytes(), expected_hash_hex.as_bytes())
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff: u8 = 0;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

pub fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0F) as usize] as char);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pin_hash_and_verify_roundtrip() {
        let salt = "a1b2c3d4e5f60708";
        let h = hash_pin("1453", salt);
        assert!(verify_pin("1453", salt, &h));
        assert!(!verify_pin("1454", salt, &h));
        assert!(!verify_pin("1453", "different_salt", &h));
    }
}
