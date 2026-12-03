//! Serial connection to a MeshCore USB companion radio.

use crate::crypto::Channel;
use crate::protocol::*;
use anyhow::{Context, Result, anyhow, bail};
use std::io::{Read, Write};
use std::time::{Duration, Instant};

pub const DEFAULT_BAUD: u32 = 115_200;

#[derive(Debug, Clone)]
pub struct PortInfo {
    pub name: String,
    pub description: String,
}

/// List serial ports, USB ones first.
pub fn list_ports() -> Vec<PortInfo> {
    let mut ports: Vec<_> = serialport::available_ports()
        .unwrap_or_default()
        .into_iter()
        .map(|p| {
            let description = match &p.port_type {
                serialport::SerialPortType::UsbPort(u) => {
                    let mut d = format!("USB {:04x}:{:04x}", u.vid, u.pid);
                    if let Some(m) = &u.manufacturer {
                        d.push_str(&format!(" {m}"));
                    }
                    if let Some(prod) = &u.product {
                        d.push_str(&format!(" {prod}"));
                    }
                    d
                }
                serialport::SerialPortType::BluetoothPort => "Bluetooth".into(),
                serialport::SerialPortType::PciPort => "PCI".into(),
                serialport::SerialPortType::Unknown => String::new(),
            };
            PortInfo {
                name: p.port_name,
                description,
            }
        })
        .collect();
    ports.sort_by_key(|p| (!p.description.starts_with("USB"), p.name.clone()));
    ports
}

pub struct Companion {
    port: Box<dyn serialport::SerialPort>,
    decoder: FrameDecoder,
    /// Push frames received while waiting for a command response.
    pub pending_pushes: Vec<Vec<u8>>,
}

#[derive(Debug, Clone)]
pub struct Handshake {
    pub device: DeviceInfo,
    pub node_name: String,
    pub channels: Vec<Channel>,
}

impl Companion {
    pub fn open(path: &str, baud: u32) -> Result<Self> {
        let port = serialport::new(path, baud)
            .timeout(Duration::from_millis(100))
            .open()
            .with_context(|| format!("opening serial port {path}"))?;
        Ok(Self {
            port,
            decoder: FrameDecoder::new(),
            pending_pushes: Vec::new(),
        })
    }

    pub fn send(&mut self, frame: &[u8]) -> Result<()> {
        self.port.write_all(frame)?;
        self.port.flush()?;
        Ok(())
    }

    /// Read until one complete frame is available or `timeout` elapses.
    pub fn read_frame(&mut self, timeout: Duration) -> Result<Option<Vec<u8>>> {
        let deadline = Instant::now() + timeout;
        let mut buf = [0u8; 512];
        loop {
            if let Some(f) = self.decoder.next_frame() {
                return Ok(Some(f));
            }
            if Instant::now() >= deadline {
                return Ok(None);
            }
            match self.port.read(&mut buf) {
                Ok(0) => bail!("serial port closed"),
                Ok(n) => self.decoder.push(&buf[..n]),
                Err(e) if e.kind() == std::io::ErrorKind::TimedOut => {}
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
                Err(e) => return Err(e).context("reading serial port"),
            }
        }
    }

    /// Send a command and wait for the first non-push response. Push frames
    /// that arrive meanwhile are stored in `pending_pushes`.
    pub fn request(&mut self, frame: &[u8], timeout: Duration) -> Result<Vec<u8>> {
        self.send(frame)?;
        let deadline = Instant::now() + timeout;
        loop {
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                bail!("timed out waiting for response from companion");
            }
            if let Some(f) = self.read_frame(left)? {
                if f.first().copied().is_some_and(is_push) {
                    self.pending_pushes.push(f);
                } else {
                    return Ok(f);
                }
            }
        }
    }

    /// Identify the device and read its configured channels.
    pub fn handshake(&mut self) -> Result<Handshake> {
        // Some boards reset when the port is opened; retry the query a few times.
        let mut device = None;
        for _ in 0..4 {
            match self.request(&cmd_device_query(3), Duration::from_millis(2500)) {
                Ok(f) => {
                    if let Some(d) = parse_device_info(&f) {
                        device = Some(d);
                        break;
                    }
                }
                Err(_) => continue,
            }
        }
        let device = device.ok_or_else(|| {
            anyhow!("no response from companion (is this a MeshCore USB companion?)")
        })?;

        let f = self.request(&cmd_app_start("meshtocsv"), Duration::from_secs(3))?;
        let node_name = parse_self_info_name(&f).unwrap_or_default();

        let mut channels = Vec::new();
        let max = if device.max_channels == 0 {
            8
        } else {
            device.max_channels
        };
        for idx in 0..max {
            let f = self.request(&cmd_get_channel(idx), Duration::from_secs(3))?;
            match f.first() {
                Some(&RESP_CODE_CHANNEL_INFO) if f.len() >= 2 + 32 + 16 => {
                    let name = cstr(&f[2..34]);
                    let mut secret = [0u8; 16];
                    secret.copy_from_slice(&f[34..50]);
                    let ch = Channel::new(Some(f[1]), name, secret);
                    if !ch.is_empty_slot() {
                        channels.push(ch);
                    }
                }
                Some(&RESP_CODE_ERR) => break,
                _ => {}
            }
        }
        Ok(Handshake {
            device,
            node_name,
            channels,
        })
    }
}
