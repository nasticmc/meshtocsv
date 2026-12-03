//! MeshCore companion-radio serial framing and command/response codes.
//!
//! Serial frames are `'<' len_lo len_hi payload` (app -> radio) and
//! `'>' len_lo len_hi payload` (radio -> app).

pub const FRAME_TO_RADIO: u8 = b'<';
pub const FRAME_FROM_RADIO: u8 = b'>';
pub const MAX_FRAME_SIZE: usize = 300;

// Commands (app -> radio)
pub const CMD_APP_START: u8 = 1;
pub const CMD_DEVICE_QUERY: u8 = 22;
pub const CMD_GET_CHANNEL: u8 = 31;

// Responses (radio -> app)
pub const RESP_CODE_OK: u8 = 0;
pub const RESP_CODE_ERR: u8 = 1;
pub const RESP_CODE_SELF_INFO: u8 = 5;
pub const RESP_CODE_DEVICE_INFO: u8 = 13;
pub const RESP_CODE_CHANNEL_INFO: u8 = 18;

// Push notifications (radio -> app, unsolicited). All have the high bit set.
pub const PUSH_CODE_LOG_RX_DATA: u8 = 0x88;

pub fn is_push(code: u8) -> bool {
    code >= 0x80
}

/// Wrap a command payload into a serial frame.
pub fn encode_frame(payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(payload.len() + 3);
    out.push(FRAME_TO_RADIO);
    out.extend_from_slice(&(payload.len() as u16).to_le_bytes());
    out.extend_from_slice(payload);
    out
}

pub fn cmd_device_query(app_target_ver: u8) -> Vec<u8> {
    encode_frame(&[CMD_DEVICE_QUERY, app_target_ver])
}

pub fn cmd_app_start(app_name: &str) -> Vec<u8> {
    let mut p = vec![CMD_APP_START, 3, 0, 0, 0, 0, 0, 0];
    p.extend_from_slice(app_name.as_bytes());
    encode_frame(&p)
}

pub fn cmd_get_channel(idx: u8) -> Vec<u8> {
    encode_frame(&[CMD_GET_CHANNEL, idx])
}

/// Incremental decoder for frames coming from the radio. Any bytes outside a
/// frame (e.g. debug text printed by the firmware) are skipped.
#[derive(Default)]
pub struct FrameDecoder {
    buf: Vec<u8>,
}

impl FrameDecoder {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn push(&mut self, data: &[u8]) {
        self.buf.extend_from_slice(data);
    }

    /// Return the next complete frame payload, if any.
    pub fn next_frame(&mut self) -> Option<Vec<u8>> {
        loop {
            // resync on start marker
            match self.buf.iter().position(|&b| b == FRAME_FROM_RADIO) {
                Some(0) => {}
                Some(n) => {
                    self.buf.drain(..n);
                }
                None => {
                    self.buf.clear();
                    return None;
                }
            }
            if self.buf.len() < 3 {
                return None;
            }
            let len = u16::from_le_bytes([self.buf[1], self.buf[2]]) as usize;
            if len == 0 || len > MAX_FRAME_SIZE {
                // not a real frame header, skip this marker byte
                self.buf.drain(..1);
                continue;
            }
            if self.buf.len() < 3 + len {
                return None;
            }
            let frame = self.buf[3..3 + len].to_vec();
            self.buf.drain(..3 + len);
            return Some(frame);
        }
    }
}

/// Parsed RESP_CODE_DEVICE_INFO.
#[derive(Debug, Clone, Default)]
pub struct DeviceInfo {
    pub firmware_ver_code: u8,
    pub max_channels: u8,
    pub build_date: String,
    pub model: String,
    pub version: String,
}

pub fn cstr(bytes: &[u8]) -> String {
    let end = bytes.iter().position(|&b| b == 0).unwrap_or(bytes.len());
    String::from_utf8_lossy(&bytes[..end]).trim().to_string()
}

pub fn parse_device_info(f: &[u8]) -> Option<DeviceInfo> {
    if f.first() != Some(&RESP_CODE_DEVICE_INFO) || f.len() < 2 {
        return None;
    }
    let mut info = DeviceInfo {
        firmware_ver_code: f[1],
        max_channels: 8,
        ..Default::default()
    };
    if f.len() >= 4 {
        info.max_channels = f[3];
    }
    if f.len() >= 8 + 12 {
        info.build_date = cstr(&f[8..20]);
    }
    if f.len() >= 20 + 40 {
        info.model = cstr(&f[20..60]);
    }
    if f.len() >= 60 + 20 {
        info.version = cstr(&f[60..80]);
    } else if f.len() > 60 {
        info.version = cstr(&f[60..]);
    }
    Some(info)
}

/// Node name from RESP_CODE_SELF_INFO.
pub fn parse_self_info_name(f: &[u8]) -> Option<String> {
    // code, adv_type, tx_power, max_tx_power, pubkey[32], lat[4], lon[4],
    // multi_acks, advert_loc_policy, telemetry, manual_add, freq[4], bw[4], sf, cr, name...
    const NAME_OFS: usize = 1 + 1 + 1 + 1 + 32 + 4 + 4 + 1 + 1 + 1 + 1 + 4 + 4 + 1 + 1;
    if f.first() != Some(&RESP_CODE_SELF_INFO) || f.len() < NAME_OFS {
        return None;
    }
    Some(cstr(&f[NAME_OFS..]))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decoder_handles_noise_and_split_frames() {
        let mut d = FrameDecoder::new();
        d.push(b"boot noise\r\n>\x03");
        assert!(d.next_frame().is_none());
        d.push(b"\x00\x88\x01");
        assert!(d.next_frame().is_none());
        d.push(b"\x02>\x01\x00\x0a");
        assert_eq!(d.next_frame().unwrap(), vec![0x88, 1, 2]);
        assert_eq!(d.next_frame().unwrap(), vec![0x0a]);
        assert!(d.next_frame().is_none());
    }

    #[test]
    fn encode() {
        assert_eq!(cmd_get_channel(2), vec![b'<', 2, 0, 31, 2]);
    }
}
