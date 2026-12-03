//! Background capture: connects to the companion, decodes the RX log and
//! appends rows to a daily CSV file. Reconnects automatically.

use crate::companion::{Companion, Handshake};
use crate::crypto::Channel;
use crate::protocol::PUSH_CODE_LOG_RX_DATA;
use crate::record::{Record, decode_rx_log};
use anyhow::Result;
use chrono::{Local, NaiveDate};
use crossbeam_channel::{Receiver, Sender, unbounded};
use std::fs::{File, OpenOptions};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread::JoinHandle;
use std::time::Duration;

#[derive(Debug, Clone)]
pub struct CaptureConfig {
    pub port: String,
    pub baud: u32,
    pub out_dir: PathBuf,
    pub file_prefix: String,
    /// Log every packet type, not just messages on known channels.
    pub all_packets: bool,
    /// Extra channels to decode in addition to those on the companion.
    pub extra_channels: Vec<Channel>,
    /// Only decode/log these channel names (empty = all known channels).
    pub only_channels: Vec<String>,
}

#[derive(Debug, Clone)]
#[allow(clippy::large_enum_variant)]
pub enum CaptureEvent {
    Status(String),
    Connected(Handshake),
    Disconnected(String),
    FileOpened(PathBuf),
    Row(Record),
    Stopped,
}

pub struct CaptureHandle {
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
    pub events: Receiver<CaptureEvent>,
}

impl CaptureHandle {
    pub fn stop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
    pub fn is_running(&self) -> bool {
        self.thread.as_ref().is_some_and(|t| !t.is_finished())
    }
}

impl Drop for CaptureHandle {
    fn drop(&mut self) {
        self.stop();
    }
}

pub fn start(cfg: CaptureConfig) -> CaptureHandle {
    let stop = Arc::new(AtomicBool::new(false));
    let (tx, rx) = unbounded();
    let s = stop.clone();
    let thread = std::thread::spawn(move || {
        run(cfg, s, &tx);
        let _ = tx.send(CaptureEvent::Stopped);
    });
    CaptureHandle {
        stop,
        thread: Some(thread),
        events: rx,
    }
}

/// Appends rows to `<dir>/<prefix>-YYYY-MM-DD.csv`, switching file at midnight.
pub struct DailyCsvWriter {
    dir: PathBuf,
    prefix: String,
    current: Option<(NaiveDate, PathBuf, csv::Writer<File>)>,
}

impl DailyCsvWriter {
    pub fn new(dir: &Path, prefix: &str) -> Self {
        Self {
            dir: dir.to_path_buf(),
            prefix: prefix.to_string(),
            current: None,
        }
    }

    pub fn path_for(&self, date: NaiveDate) -> PathBuf {
        self.dir
            .join(format!("{}-{}.csv", self.prefix, date.format("%Y-%m-%d")))
    }

    /// Write a row; returns Some(path) when a new file was opened.
    pub fn write(&mut self, r: &Record) -> Result<Option<PathBuf>> {
        let today = Local::now().date_naive();
        let mut opened = None;
        if self.current.as_ref().map(|c| c.0) != Some(today) {
            std::fs::create_dir_all(&self.dir)?;
            let path = self.path_for(today);
            let exists = path.metadata().map(|m| m.len() > 0).unwrap_or(false);
            let file = OpenOptions::new().create(true).append(true).open(&path)?;
            let w = csv::WriterBuilder::new()
                .has_headers(!exists)
                .from_writer(file);
            self.current = Some((today, path.clone(), w));
            opened = Some(path);
        }
        let w = &mut self.current.as_mut().unwrap().2;
        w.serialize(r)?;
        w.flush()?;
        Ok(opened)
    }
}

fn sleep_unless_stopped(stop: &AtomicBool, d: Duration) {
    let step = Duration::from_millis(100);
    let mut waited = Duration::ZERO;
    while waited < d && !stop.load(Ordering::SeqCst) {
        std::thread::sleep(step);
        waited += step;
    }
}

fn run(cfg: CaptureConfig, stop: Arc<AtomicBool>, tx: &Sender<CaptureEvent>) {
    let mut writer = DailyCsvWriter::new(&cfg.out_dir, &cfg.file_prefix);
    while !stop.load(Ordering::SeqCst) {
        let _ = tx.send(CaptureEvent::Status(format!(
            "Connecting to {}...",
            cfg.port
        )));
        if let Err(e) = session(&cfg, &stop, tx, &mut writer) {
            let _ = tx.send(CaptureEvent::Disconnected(format!("{e:#}")));
            sleep_unless_stopped(&stop, Duration::from_secs(3));
        }
    }
}

fn session(
    cfg: &CaptureConfig,
    stop: &AtomicBool,
    tx: &Sender<CaptureEvent>,
    writer: &mut DailyCsvWriter,
) -> Result<()> {
    let mut dev = Companion::open(&cfg.port, cfg.baud)?;
    let hs = dev.handshake()?;

    let mut channels: Vec<Channel> = hs.channels.clone();
    for c in &cfg.extra_channels {
        if !channels.iter().any(|x| x.secret == c.secret) {
            channels.push(c.clone());
        }
    }
    if !cfg.only_channels.is_empty() {
        channels.retain(|c| {
            cfg.only_channels
                .iter()
                .any(|n| n.eq_ignore_ascii_case(&c.name))
        });
    }
    let mut hs_report = hs.clone();
    hs_report.channels = channels.clone();
    let _ = tx.send(CaptureEvent::Connected(hs_report));

    let mut handle = |frame: Vec<u8>| -> Result<()> {
        if frame.first() != Some(&PUSH_CODE_LOG_RX_DATA) {
            return Ok(());
        }
        let Some(rec) = decode_rx_log(&frame[1..], &channels, Local::now()) else {
            return Ok(());
        };
        let on_channel = rec.packet_type.starts_with("GRP_") && !rec.channel.starts_with('?');
        if cfg.all_packets || on_channel {
            if let Some(p) = writer.write(&rec)? {
                let _ = tx.send(CaptureEvent::FileOpened(p));
            }
            let _ = tx.send(CaptureEvent::Row(rec));
        }
        Ok(())
    };

    for f in std::mem::take(&mut dev.pending_pushes) {
        handle(f)?;
    }
    while !stop.load(Ordering::SeqCst) {
        if let Some(f) = dev.read_frame(Duration::from_millis(250))? {
            handle(f)?;
        }
    }
    Ok(())
}
