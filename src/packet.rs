//! Parsing of raw MeshCore over-the-air packets (as delivered by the
//! companion's RX log push).

use sha2::{Digest, Sha256};

pub const ROUTE_TRANSPORT_FLOOD: u8 = 0;
pub const ROUTE_FLOOD: u8 = 1;
pub const ROUTE_DIRECT: u8 = 2;
pub const ROUTE_TRANSPORT_DIRECT: u8 = 3;

pub const PAYLOAD_REQ: u8 = 0x00;
pub const PAYLOAD_RESPONSE: u8 = 0x01;
pub const PAYLOAD_TXT_MSG: u8 = 0x02;
pub const PAYLOAD_ACK: u8 = 0x03;
pub const PAYLOAD_ADVERT: u8 = 0x04;
pub const PAYLOAD_GRP_TXT: u8 = 0x05;
pub const PAYLOAD_GRP_DATA: u8 = 0x06;
pub const PAYLOAD_ANON_REQ: u8 = 0x07;
pub const PAYLOAD_PATH: u8 = 0x08;
pub const PAYLOAD_TRACE: u8 = 0x09;
pub const PAYLOAD_MULTIPART: u8 = 0x0A;
pub const PAYLOAD_CONTROL: u8 = 0x0B;
pub const PAYLOAD_RAW_CUSTOM: u8 = 0x0F;

pub fn route_name(r: u8) -> &'static str {
    match r {
        ROUTE_TRANSPORT_FLOOD => "TRANSPORT_FLOOD",
        ROUTE_FLOOD => "FLOOD",
        ROUTE_DIRECT => "DIRECT",
        _ => "TRANSPORT_DIRECT",
    }
}

pub fn payload_name(t: u8) -> &'static str {
    match t {
        PAYLOAD_REQ => "REQ",
        PAYLOAD_RESPONSE => "RESPONSE",
        PAYLOAD_TXT_MSG => "TXT_MSG",
        PAYLOAD_ACK => "ACK",
        PAYLOAD_ADVERT => "ADVERT",
        PAYLOAD_GRP_TXT => "GRP_TXT",
        PAYLOAD_GRP_DATA => "GRP_DATA",
        PAYLOAD_ANON_REQ => "ANON_REQ",
        PAYLOAD_PATH => "PATH",
        PAYLOAD_TRACE => "TRACE",
        PAYLOAD_MULTIPART => "MULTIPART",
        PAYLOAD_CONTROL => "CONTROL",
        PAYLOAD_RAW_CUSTOM => "RAW_CUSTOM",
        _ => "UNKNOWN",
    }
}

#[derive(Debug, Clone)]
pub struct Packet {
    pub header: u8,
    pub transport_codes: Option<[u16; 2]>,
    pub path_len_byte: u8,
    /// Each hop's hash (1..3 bytes each).
    pub path: Vec<Vec<u8>>,
    pub payload: Vec<u8>,
}

impl Packet {
    pub fn parse(raw: &[u8]) -> Option<Packet> {
        let mut i = 0;
        let header = *raw.get(i)?;
        i += 1;
        let route = header & 0x03;
        let transport_codes = if route == ROUTE_TRANSPORT_FLOOD || route == ROUTE_TRANSPORT_DIRECT {
            let b = raw.get(i..i + 4)?;
            i += 4;
            Some([
                u16::from_le_bytes([b[0], b[1]]),
                u16::from_le_bytes([b[2], b[3]]),
            ])
        } else {
            None
        };
        let path_len_byte = *raw.get(i)?;
        i += 1;
        let hash_size = ((path_len_byte >> 6) + 1) as usize;
        let hash_count = (path_len_byte & 63) as usize;
        if hash_size == 4 {
            return None;
        }
        let path_bytes = raw.get(i..i + hash_size * hash_count)?;
        i += hash_size * hash_count;
        let path = path_bytes.chunks(hash_size).map(|c| c.to_vec()).collect();
        if i >= raw.len() {
            return None;
        }
        Some(Packet {
            header,
            transport_codes,
            path_len_byte,
            path,
            payload: raw[i..].to_vec(),
        })
    }

    pub fn route_type(&self) -> u8 {
        self.header & 0x03
    }
    pub fn payload_type(&self) -> u8 {
        (self.header >> 2) & 0x0F
    }
    pub fn payload_ver(&self) -> u8 {
        (self.header >> 6) & 0x03
    }

    /// Same hash the firmware uses to de-duplicate packets (first 8 bytes of
    /// SHA256(type [+ path_len for TRACE] + payload)), hex encoded.
    pub fn hash_hex(&self) -> String {
        let mut sha = Sha256::new();
        let t = self.payload_type();
        sha.update([t]);
        if t == PAYLOAD_TRACE {
            sha.update((self.path_len_byte as u16).to_le_bytes());
        }
        sha.update(&self.payload);
        hex::encode_upper(&sha.finalize()[..8])
    }

    pub fn path_string(&self) -> String {
        self.path
            .iter()
            .map(hex::encode_upper)
            .collect::<Vec<_>>()
            .join(">")
    }
}

/// Decoded ADVERT payload.
#[derive(Debug, Clone, Default)]
pub struct Advert {
    pub public_key: String,
    pub timestamp: u32,
    pub node_type: &'static str,
    pub lat: Option<f64>,
    pub lon: Option<f64>,
    pub name: String,
}

pub fn node_type_name(t: u8) -> &'static str {
    match t {
        1 => "CHAT",
        2 => "REPEATER",
        3 => "ROOM",
        4 => "SENSOR",
        _ => "NONE",
    }
}

pub fn parse_advert(p: &[u8]) -> Option<Advert> {
    // pub_key[32] timestamp[4] signature[64] app_data...
    if p.len() < 32 + 4 + 64 {
        return None;
    }
    let mut a = Advert {
        public_key: hex::encode_upper(&p[..32]),
        timestamp: u32::from_le_bytes(p[32..36].try_into().ok()?),
        ..Default::default()
    };
    let app = &p[100..];
    if let Some(&flags) = app.first() {
        a.node_type = node_type_name(flags & 0x0F);
        let mut i = 1;
        if flags & 0x10 != 0 && app.len() >= i + 8 {
            let lat = i32::from_le_bytes(app[i..i + 4].try_into().ok()?);
            let lon = i32::from_le_bytes(app[i + 4..i + 8].try_into().ok()?);
            a.lat = Some(lat as f64 / 1e6);
            a.lon = Some(lon as f64 / 1e6);
            i += 8;
        }
        if flags & 0x20 != 0 {
            i += 2;
        }
        if flags & 0x40 != 0 {
            i += 2;
        }
        if flags & 0x80 != 0 && app.len() > i {
            a.name = crate::protocol::cstr(&app[i..]);
        }
    } else {
        a.node_type = "NONE";
    }
    Some(a)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_flood_with_path() {
        // header: GRP_TXT(5)<<2 | FLOOD(1) = 0x15, path_len 2, path AA BB, payload
        let raw = [0x15, 0x02, 0xAA, 0xBB, 0x11, 0x01, 0x02, 0x03];
        let p = Packet::parse(&raw).unwrap();
        assert_eq!(p.payload_type(), PAYLOAD_GRP_TXT);
        assert_eq!(p.route_type(), ROUTE_FLOOD);
        assert_eq!(p.path_string(), "AA>BB");
        assert_eq!(p.payload, vec![0x11, 1, 2, 3]);
    }

    #[test]
    fn parse_two_byte_hashes_and_transport() {
        // TRANSPORT_FLOOD, codes, path_len: size 2 (1<<6) count 2
        let raw = [0x14, 1, 0, 2, 0, 0x42, 0xAA, 0xBB, 0xCC, 0xDD, 0x99];
        let p = Packet::parse(&raw).unwrap();
        assert_eq!(p.transport_codes, Some([1, 2]));
        assert_eq!(p.path_string(), "AABB>CCDD");
        assert_eq!(p.payload, vec![0x99]);
    }

    #[test]
    fn reject_truncated() {
        assert!(Packet::parse(&[0x15, 0x03, 0xAA]).is_none());
    }
}
