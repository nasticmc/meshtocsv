//! One CSV row per received packet, plus decoding of raw RX log entries.

use crate::crypto::{Channel, mac_then_decrypt};
use crate::packet::*;
use chrono::{DateTime, Local, TimeZone};
use serde::{Deserialize, Serialize};
use std::path::Path;

pub const TIME_FMT: &str = "%Y-%m-%d %H:%M:%S";

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct Record {
    pub received_at: String,
    pub packet_type: String,
    pub route: String,
    pub snr: f32,
    pub rssi: i16,
    pub hops: u8,
    pub path: String,
    pub channel: String,
    pub sender: String,
    pub message: String,
    pub sender_time: String,
    pub node_name: String,
    pub node_type: String,
    pub public_key: String,
    pub lat: String,
    pub lon: String,
    pub src_hash: String,
    pub dest_hash: String,
    pub packet_hash: String,
    pub raw_hex: String,
}

impl Record {
    pub const COLUMNS: &'static [&'static str] = &[
        "received_at",
        "packet_type",
        "route",
        "snr",
        "rssi",
        "hops",
        "path",
        "channel",
        "sender",
        "message",
        "sender_time",
        "node_name",
        "node_type",
        "public_key",
        "lat",
        "lon",
        "src_hash",
        "dest_hash",
        "packet_hash",
        "raw_hex",
    ];

    /// Column value by index, as text (used by the GUI table and search).
    pub fn field(&self, i: usize) -> String {
        match i {
            0 => self.received_at.clone(),
            1 => self.packet_type.clone(),
            2 => self.route.clone(),
            3 => format!("{:.2}", self.snr),
            4 => self.rssi.to_string(),
            5 => self.hops.to_string(),
            6 => self.path.clone(),
            7 => self.channel.clone(),
            8 => self.sender.clone(),
            9 => self.message.clone(),
            10 => self.sender_time.clone(),
            11 => self.node_name.clone(),
            12 => self.node_type.clone(),
            13 => self.public_key.clone(),
            14 => self.lat.clone(),
            15 => self.lon.clone(),
            16 => self.src_hash.clone(),
            17 => self.dest_hash.clone(),
            18 => self.packet_hash.clone(),
            19 => self.raw_hex.clone(),
            _ => String::new(),
        }
    }

    /// True if this row is a group text that was decrypted with a known channel.
    pub fn is_channel_message(&self) -> bool {
        self.packet_type == "GRP_TXT" && !self.message.is_empty()
    }
}

fn fmt_unix(ts: u32) -> String {
    match Local.timestamp_opt(ts as i64, 0) {
        chrono::LocalResult::Single(t) => t.format(TIME_FMT).to_string(),
        _ => String::new(),
    }
}

/// Decode a PUSH_CODE_LOG_RX_DATA frame body (snr*4, rssi, raw packet).
pub fn decode_rx_log(
    frame_body: &[u8],
    channels: &[Channel],
    received_at: DateTime<Local>,
) -> Option<Record> {
    if frame_body.len() < 3 {
        return None;
    }
    let snr = (frame_body[0] as i8) as f32 / 4.0;
    let rssi = (frame_body[1] as i8) as i16;
    let raw = &frame_body[2..];
    Some(decode_packet(raw, snr, rssi, channels, received_at))
}

pub fn decode_packet(
    raw: &[u8],
    snr: f32,
    rssi: i16,
    channels: &[Channel],
    received_at: DateTime<Local>,
) -> Record {
    let mut r = Record {
        received_at: received_at.format(TIME_FMT).to_string(),
        snr,
        rssi,
        raw_hex: hex::encode_upper(raw),
        ..Default::default()
    };
    let Some(p) = Packet::parse(raw) else {
        r.packet_type = "INVALID".into();
        return r;
    };
    let t = p.payload_type();
    r.packet_type = payload_name(t).into();
    r.route = route_name(p.route_type()).into();
    r.hops = p.path.len() as u8;
    r.path = p.path_string();
    r.packet_hash = p.hash_hex();
    let pl = &p.payload;

    match t {
        PAYLOAD_REQ | PAYLOAD_RESPONSE | PAYLOAD_TXT_MSG | PAYLOAD_PATH if pl.len() >= 2 => {
            r.dest_hash = format!("{:02X}", pl[0]);
            r.src_hash = format!("{:02X}", pl[1]);
        }
        PAYLOAD_ANON_REQ if pl.len() >= 33 => {
            r.dest_hash = format!("{:02X}", pl[0]);
            r.public_key = hex::encode_upper(&pl[1..33]);
            r.src_hash = format!("{:02X}", pl[1]);
        }
        PAYLOAD_ADVERT => {
            if let Some(a) = parse_advert(pl) {
                r.src_hash = a.public_key[..2].to_string();
                r.public_key = a.public_key;
                r.sender_time = fmt_unix(a.timestamp);
                r.node_type = a.node_type.into();
                r.node_name = a.name.clone();
                r.sender = a.name;
                r.lat = a.lat.map(|v| format!("{v:.6}")).unwrap_or_default();
                r.lon = a.lon.map(|v| format!("{v:.6}")).unwrap_or_default();
            }
        }
        PAYLOAD_GRP_TXT | PAYLOAD_GRP_DATA if pl.len() > 3 => {
            let hash = pl[0];
            r.channel = format!("?{hash:02X}");
            for ch in channels
                .iter()
                .filter(|c| c.hash == hash && !c.is_empty_slot())
            {
                let Some(data) = mac_then_decrypt(&ch.secret, &pl[1..]) else {
                    continue;
                };
                r.channel = ch.name.clone();
                if data.len() < 5 {
                    break;
                }
                if t == PAYLOAD_GRP_TXT {
                    let ts = u32::from_le_bytes(data[0..4].try_into().unwrap());
                    r.sender_time = fmt_unix(ts);
                    let text = crate::protocol::cstr(&data[5..]);
                    match text.split_once(": ") {
                        Some((s, m)) => {
                            r.sender = s.to_string();
                            r.message = m.to_string();
                        }
                        None => r.message = text,
                    }
                } else {
                    let data_type = u16::from_le_bytes([data[0], data[1]]);
                    let len = (data[2] as usize).min(data.len() - 3);
                    r.message = format!(
                        "data_type=0x{data_type:04X} {}",
                        hex::encode_upper(&data[3..3 + len])
                    );
                }
                break;
            }
        }
        PAYLOAD_ACK if pl.len() >= 4 => {
            r.message = format!("ack={}", hex::encode_upper(&pl[..4]));
        }
        _ => {}
    }
    r
}

/// Load all rows from a CSV file written by this tool.
pub fn load_csv(path: &Path) -> anyhow::Result<Vec<Record>> {
    let mut rdr = csv::ReaderBuilder::new().flexible(true).from_path(path)?;
    let mut out = Vec::new();
    for row in rdr.deserialize() {
        match row {
            Ok(r) => out.push(r),
            Err(_) => continue, // skip a partially written / corrupt line
        }
    }
    Ok(out)
}

pub fn write_csv(path: &Path, rows: &[&Record]) -> anyhow::Result<()> {
    let mut w = csv::Writer::from_path(path)?;
    for r in rows {
        w.serialize(r)?;
    }
    w.flush()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::*;

    fn grp_txt_packet(ch: &Channel, text: &str) -> Vec<u8> {
        let mut plain = 1_700_000_000u32.to_le_bytes().to_vec();
        plain.push(0);
        plain.extend_from_slice(text.as_bytes());
        let mut raw = vec![(PAYLOAD_GRP_TXT << 2) | ROUTE_FLOOD, 0x01, 0x5A, ch.hash];
        raw.extend(encrypt_then_mac(&ch.secret, &plain));
        raw
    }

    #[test]
    fn decode_channel_message() {
        let ch = Channel::new(Some(0), "Public", PUBLIC_CHANNEL_KEY);
        let raw = grp_txt_packet(&ch, "Alice: hello mesh");
        let mut body = vec![(-6i8 * 4) as u8, (-97i8) as u8];
        body.extend(&raw);
        let r = decode_rx_log(&body, &[ch], Local::now()).unwrap();
        assert_eq!(r.packet_type, "GRP_TXT");
        assert_eq!(r.channel, "Public");
        assert_eq!(r.sender, "Alice");
        assert_eq!(r.message, "hello mesh");
        assert_eq!(r.snr, -6.0);
        assert_eq!(r.rssi, -97);
        assert_eq!(r.path, "5A");
        assert!(r.is_channel_message());
    }

    #[test]
    fn unknown_channel_not_decrypted() {
        let ch = Channel::hashtag("#secret");
        let raw = grp_txt_packet(&ch, "Bob: hi");
        let r = decode_packet(&raw, 0.0, 0, &[], Local::now());
        assert_eq!(r.channel, format!("?{:02X}", ch.hash));
        assert!(!r.is_channel_message());
    }

    #[test]
    fn csv_roundtrip() {
        let dir = std::env::temp_dir().join(format!("meshtocsv-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("t.csv");
        let ch = Channel::hashtag("#test");
        let r = decode_packet(
            &grp_txt_packet(&ch, "Carol: a, \"quoted\" msg"),
            1.25,
            -80,
            &[ch],
            Local::now(),
        );
        write_csv(&path, &[&r]).unwrap();
        let back = load_csv(&path).unwrap();
        assert_eq!(back, vec![r]);
        std::fs::remove_dir_all(dir).ok();
    }
}
