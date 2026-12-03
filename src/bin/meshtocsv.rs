//! Headless logger: `meshtocsv capture --port COM3 --out logs`

use clap::{Parser, Subcommand};
use meshtocsv::capture::{self, CaptureConfig, CaptureEvent};
use meshtocsv::companion::{DEFAULT_BAUD, list_ports};
use meshtocsv::crypto::Channel;
use std::path::PathBuf;

#[derive(Parser)]
#[command(version, about = "Dump the MeshCore companion RX log to CSV")]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// List available serial ports
    Ports,
    /// Connect to the companion and log received packets to CSV
    Capture {
        /// Serial port, e.g. COM3 or /dev/ttyUSB0 (auto-detects if only one USB port)
        #[arg(short, long)]
        port: Option<String>,
        #[arg(short, long, default_value_t = DEFAULT_BAUD)]
        baud: u32,
        /// Output directory; files are named <prefix>-YYYY-MM-DD.csv
        #[arg(short, long, default_value = "meshtocsv-logs")]
        out: PathBuf,
        #[arg(long, default_value = "rxlog")]
        prefix: String,
        /// Log every packet type (adverts, DMs, acks, ...) not just channel messages
        #[arg(short, long)]
        all: bool,
        /// Extra channel to decode: '#hashtag' or 'name=<hex or base64 key>' (repeatable)
        #[arg(short = 'c', long = "channel")]
        channels: Vec<String>,
        /// Only log these channel names (repeatable; default all configured)
        #[arg(long = "only")]
        only: Vec<String>,
    },
}

fn main() -> anyhow::Result<()> {
    match Cli::parse().cmd {
        Cmd::Ports => {
            for p in list_ports() {
                println!("{}\t{}", p.name, p.description);
            }
        }
        Cmd::Capture {
            port,
            baud,
            out,
            prefix,
            all,
            channels,
            only,
        } => {
            let port = match port {
                Some(p) => p,
                None => {
                    let usb: Vec<_> = list_ports()
                        .into_iter()
                        .filter(|p| p.description.starts_with("USB"))
                        .collect();
                    match usb.as_slice() {
                        [one] => one.name.clone(),
                        [] => anyhow::bail!("no USB serial port found; use --port"),
                        _ => anyhow::bail!(
                            "several USB serial ports found ({}); use --port",
                            usb.iter()
                                .map(|p| p.name.as_str())
                                .collect::<Vec<_>>()
                                .join(", ")
                        ),
                    }
                }
            };
            let extra_channels = channels
                .iter()
                .map(|s| Channel::parse_spec(s))
                .collect::<Result<Vec<_>, _>>()
                .map_err(anyhow::Error::msg)?;
            let handle = capture::start(CaptureConfig {
                port,
                baud,
                out_dir: out,
                file_prefix: prefix,
                all_packets: all,
                extra_channels,
                only_channels: only,
            });
            for ev in handle.events.iter() {
                match ev {
                    CaptureEvent::Status(s) => eprintln!("{s}"),
                    CaptureEvent::Connected(hs) => {
                        eprintln!(
                            "Connected to '{}' ({} {} fw {})",
                            hs.node_name,
                            hs.device.model,
                            hs.device.version,
                            hs.device.firmware_ver_code
                        );
                        for c in &hs.channels {
                            let idx = c.idx.map(|i| i.to_string()).unwrap_or("+".into());
                            eprintln!("  channel [{idx}] {} (hash {:02X})", c.name, c.hash);
                        }
                    }
                    CaptureEvent::Disconnected(e) => eprintln!("Disconnected: {e} (retrying)"),
                    CaptureEvent::FileOpened(p) => eprintln!("Writing {}", p.display()),
                    CaptureEvent::Row(r) => {
                        if r.channel.is_empty() || r.message.is_empty() {
                            println!(
                                "{} {:<9} snr={:>6.2} rssi={:>4} path={} {}{}",
                                r.received_at,
                                r.packet_type,
                                r.snr,
                                r.rssi,
                                r.path,
                                r.channel,
                                r.node_name
                            );
                        } else {
                            println!(
                                "{} [{}] {}: {} (snr={:.2} rssi={})",
                                r.received_at, r.channel, r.sender, r.message, r.snr, r.rssi
                            );
                        }
                    }
                    CaptureEvent::Stopped => break,
                }
            }
        }
    }
    Ok(())
}
