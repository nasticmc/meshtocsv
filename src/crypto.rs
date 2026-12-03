//! MeshCore group-channel crypto: channel hash, HMAC-SHA256 (2-byte MAC) and
//! AES-128-ECB decryption.

use aes::Aes128;
use aes::cipher::{BlockCipherDecrypt, KeyInit};
use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256};

pub const MAC_SIZE: usize = 2;

/// A group channel we can decrypt.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Channel {
    /// Slot index on the companion (None for channels added by the user).
    pub idx: Option<u8>,
    pub name: String,
    pub secret: [u8; 16],
    pub hash: u8,
}

impl Channel {
    pub fn new(idx: Option<u8>, name: impl Into<String>, secret: [u8; 16]) -> Self {
        let hash = Sha256::digest(secret)[0];
        Self {
            idx,
            name: name.into(),
            secret,
            hash,
        }
    }

    /// Hashtag channels (e.g. `#test`) derive their key from the name.
    pub fn hashtag(name: &str) -> Self {
        let name = if name.starts_with('#') {
            name.to_string()
        } else {
            format!("#{name}")
        };
        let digest = Sha256::digest(name.as_bytes());
        let mut secret = [0u8; 16];
        secret.copy_from_slice(&digest[..16]);
        Self::new(None, name, secret)
    }

    pub fn is_empty_slot(&self) -> bool {
        self.name.is_empty() || self.secret.iter().all(|&b| b == 0)
    }

    /// Parse a user channel spec:
    ///  * `#name`              hashtag channel
    ///  * `name=<hex|base64>`  channel with explicit 16-byte key
    pub fn parse_spec(spec: &str) -> Result<Self, String> {
        let spec = spec.trim();
        if spec.starts_with('#') && !spec.contains('=') {
            return Ok(Self::hashtag(spec));
        }
        let (name, key) = spec
            .split_once('=')
            .ok_or_else(|| format!("channel '{spec}': expected '#name' or 'name=KEY'"))?;
        let secret = parse_key(key.trim()).map_err(|e| format!("channel '{name}': {e}"))?;
        Ok(Self::new(None, name.trim(), secret))
    }
}

pub fn parse_key(key: &str) -> Result<[u8; 16], String> {
    use base64::Engine;
    let bytes = if key.len() == 32 && key.chars().all(|c| c.is_ascii_hexdigit()) {
        hex::decode(key).map_err(|e| e.to_string())?
    } else {
        base64::engine::general_purpose::STANDARD
            .decode(key)
            .map_err(|_| "key must be 32 hex chars or base64".to_string())?
    };
    if bytes.len() < 16 {
        return Err(format!("key must be 16 bytes, got {}", bytes.len()));
    }
    let mut out = [0u8; 16];
    out.copy_from_slice(&bytes[..16]);
    Ok(out)
}

/// Verify the 2-byte MAC and AES-128-ECB decrypt. `mac_and_data` is MAC
/// followed by ciphertext. Returns the plaintext (block padded) on success.
pub fn mac_then_decrypt(secret: &[u8; 16], mac_and_data: &[u8]) -> Option<Vec<u8>> {
    if mac_and_data.len() <= MAC_SIZE {
        return None;
    }
    let (mac, data) = mac_and_data.split_at(MAC_SIZE);
    if data.len() % 16 != 0 {
        return None;
    }
    // HMAC key is the 32-byte shared secret (16-byte key zero-padded)
    let mut key = [0u8; 32];
    key[..16].copy_from_slice(secret);
    let mut h = <Hmac<Sha256> as hmac::KeyInit>::new_from_slice(&key).ok()?;
    h.update(data);
    let tag = h.finalize().into_bytes();
    if tag[..MAC_SIZE] != *mac {
        return None;
    }
    let cipher = Aes128::new(secret.into());
    let mut out = data.to_vec();
    for block in out.as_chunks_mut::<16>().0 {
        cipher.decrypt_block(block.into());
    }
    Some(out)
}

#[cfg(test)]
pub fn encrypt_then_mac(secret: &[u8; 16], plain: &[u8]) -> Vec<u8> {
    use aes::cipher::BlockCipherEncrypt;
    let mut data = plain.to_vec();
    while !data.len().is_multiple_of(16) {
        data.push(0);
    }
    let cipher = Aes128::new(secret.into());
    for block in data.as_chunks_mut::<16>().0 {
        cipher.encrypt_block(block.into());
    }
    let mut key = [0u8; 32];
    key[..16].copy_from_slice(secret);
    let mut h = <Hmac<Sha256> as hmac::KeyInit>::new_from_slice(&key).unwrap();
    h.update(&data);
    let tag = h.finalize().into_bytes();
    let mut out = tag[..MAC_SIZE].to_vec();
    out.extend_from_slice(&data);
    out
}

pub const PUBLIC_CHANNEL_KEY: [u8; 16] = [
    0x8b, 0x33, 0x87, 0xe9, 0xc5, 0xcd, 0xea, 0x6a, 0xc9, 0xe5, 0xed, 0xba, 0xa1, 0x15, 0xcd, 0x72,
];

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn public_channel_hash() {
        let c = Channel::new(Some(0), "Public", PUBLIC_CHANNEL_KEY);
        assert_eq!(c.hash, 0x11);
    }

    #[test]
    fn roundtrip() {
        let enc = encrypt_then_mac(&PUBLIC_CHANNEL_KEY, b"hello world");
        let dec = mac_then_decrypt(&PUBLIC_CHANNEL_KEY, &enc).unwrap();
        assert_eq!(&dec[..11], b"hello world");
        let mut bad = enc.clone();
        bad[0] ^= 1;
        assert!(mac_then_decrypt(&PUBLIC_CHANNEL_KEY, &bad).is_none());
    }

    #[test]
    fn parse_specs() {
        let c = Channel::parse_spec("Public=8b3387e9c5cdea6ac9e5edbaa115cd72").unwrap();
        assert_eq!(c.secret, PUBLIC_CHANNEL_KEY);
        let c = Channel::parse_spec("Public=izOH6cXN6mrJ5e26oRXNcg==").unwrap();
        assert_eq!(c.secret, PUBLIC_CHANNEL_KEY);
        let c = Channel::parse_spec("#test").unwrap();
        assert_eq!(c.name, "#test");
        assert!(Channel::parse_spec("nokey").is_err());
    }
}
