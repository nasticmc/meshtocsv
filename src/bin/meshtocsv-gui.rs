//! Desktop GUI: capture from a companion and search the resulting CSV files.
#![cfg_attr(windows, windows_subsystem = "windows")]

use eframe::egui;
use egui_extras::{Column, TableBuilder};
use meshtocsv::capture::{self, CaptureConfig, CaptureEvent, CaptureHandle};
use meshtocsv::companion::{DEFAULT_BAUD, Handshake, PortInfo, list_ports};
use meshtocsv::crypto::Channel;
use meshtocsv::record::{Record, load_csv, write_csv};
use std::collections::{BTreeSet, VecDeque};
use std::path::{Path, PathBuf};
use std::time::Duration;

const LIVE_ROWS: usize = 2000;

fn main() -> eframe::Result<()> {
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_title("MeshCore RX log to CSV")
            .with_inner_size([1200.0, 760.0]),
        ..Default::default()
    };
    eframe::run_native(
        "meshtocsv",
        options,
        Box::new(|_cc| Ok(Box::new(App::default()))),
    )
}

#[derive(PartialEq, Clone, Copy)]
enum Tab {
    Capture,
    Browse,
}

struct App {
    tab: Tab,
    capture: CaptureTab,
    browse: BrowseTab,
}

impl Default for App {
    fn default() -> Self {
        Self {
            tab: Tab::Capture,
            capture: CaptureTab::default(),
            browse: BrowseTab::default(),
        }
    }
}

impl eframe::App for App {
    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        self.capture.poll();
        if self.capture.is_running() {
            ui.ctx().request_repaint_after(Duration::from_millis(200));
        }
        egui::Panel::top("tabs").show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.selectable_value(&mut self.tab, Tab::Capture, "Capture");
                ui.selectable_value(&mut self.tab, Tab::Browse, "Browse / Search");
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    let (txt, color) = if self.capture.is_running() {
                        (
                            format!("Capturing - {} rows", self.capture.row_count),
                            egui::Color32::LIGHT_GREEN,
                        )
                    } else {
                        ("Idle".to_string(), egui::Color32::GRAY)
                    };
                    ui.colored_label(color, txt);
                });
            });
        });
        egui::CentralPanel::default().show(ui, |ui| match self.tab {
            Tab::Capture => {
                if let Some(open) = self.capture.ui(ui) {
                    self.browse.load_paths(&[open]);
                    self.tab = Tab::Browse;
                }
            }
            Tab::Browse => self.browse.ui(ui),
        });
    }
}

// ---------------------------------------------------------------- capture

struct CaptureTab {
    ports: Vec<PortInfo>,
    port: String,
    baud: u32,
    out_dir: String,
    prefix: String,
    all_packets: bool,
    extra_channels: String,
    only_channels: String,
    handle: Option<CaptureHandle>,
    status: String,
    handshake: Option<Handshake>,
    current_file: Option<PathBuf>,
    live: VecDeque<Record>,
    row_count: u64,
}

impl Default for CaptureTab {
    fn default() -> Self {
        let ports = list_ports();
        let port = ports.first().map(|p| p.name.clone()).unwrap_or_default();
        let out_dir = dirs_default().display().to_string();
        Self {
            ports,
            port,
            baud: DEFAULT_BAUD,
            out_dir,
            prefix: "rxlog".into(),
            all_packets: false,
            extra_channels: String::new(),
            only_channels: String::new(),
            handle: None,
            status: "Not connected".into(),
            handshake: None,
            current_file: None,
            live: VecDeque::new(),
            row_count: 0,
        }
    }
}

fn dirs_default() -> PathBuf {
    std::env::current_dir()
        .unwrap_or_default()
        .join("meshtocsv-logs")
}

impl CaptureTab {
    fn is_running(&self) -> bool {
        self.handle.as_ref().is_some_and(|h| h.is_running())
    }

    fn poll(&mut self) {
        let Some(h) = &self.handle else { return };
        while let Ok(ev) = h.events.try_recv() {
            match ev {
                CaptureEvent::Status(s) => self.status = s,
                CaptureEvent::Connected(hs) => {
                    self.status = format!("Connected to '{}' - listening", hs.node_name);
                    self.handshake = Some(hs);
                }
                CaptureEvent::Disconnected(e) => {
                    self.status = format!("Disconnected: {e} - retrying...");
                    self.handshake = None;
                }
                CaptureEvent::FileOpened(p) => self.current_file = Some(p),
                CaptureEvent::Row(r) => {
                    self.row_count += 1;
                    self.live.push_back(r);
                    if self.live.len() > LIVE_ROWS {
                        self.live.pop_front();
                    }
                }
                CaptureEvent::Stopped => self.status = "Stopped".into(),
            }
        }
    }

    fn start(&mut self) {
        let mut extra = Vec::new();
        for line in self
            .extra_channels
            .lines()
            .map(str::trim)
            .filter(|l| !l.is_empty())
        {
            match Channel::parse_spec(line) {
                Ok(c) => extra.push(c),
                Err(e) => {
                    self.status = e;
                    return;
                }
            }
        }
        let only = self
            .only_channels
            .split(',')
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect();
        self.live.clear();
        self.row_count = 0;
        self.handshake = None;
        self.handle = Some(capture::start(CaptureConfig {
            port: self.port.clone(),
            baud: self.baud,
            out_dir: PathBuf::from(&self.out_dir),
            file_prefix: self.prefix.clone(),
            all_packets: self.all_packets,
            extra_channels: extra,
            only_channels: only,
        }));
    }

    /// Returns a file path if the user asked to open it in the browser.
    fn ui(&mut self, ui: &mut egui::Ui) -> Option<PathBuf> {
        let mut open = None;
        let running = self.is_running();

        egui::Panel::left("capture_settings")
            .resizable(true)
            .default_size(340.0)
            .show(ui, |ui| {
                egui::ScrollArea::vertical().show(ui, |ui| {
                    ui.heading("Connection");
                    ui.add_enabled_ui(!running, |ui| {
                        egui::Grid::new("conn").num_columns(2).show(ui, |ui| {
                            ui.label("Serial port");
                            ui.horizontal(|ui| {
                                egui::ComboBox::from_id_salt("port")
                                    .selected_text(self.port.clone())
                                    .width(170.0)
                                    .show_ui(ui, |ui| {
                                        for p in &self.ports {
                                            let label = if p.description.is_empty() {
                                                p.name.clone()
                                            } else {
                                                format!("{}  ({})", p.name, p.description)
                                            };
                                            ui.selectable_value(
                                                &mut self.port,
                                                p.name.clone(),
                                                label,
                                            );
                                        }
                                    });
                                if ui
                                    .button("Refresh")
                                    .on_hover_text("Refresh port list")
                                    .clicked()
                                {
                                    self.ports = list_ports();
                                }
                            });
                            ui.end_row();
                            ui.label("Port (manual)");
                            ui.text_edit_singleline(&mut self.port);
                            ui.end_row();
                            ui.label("Baud");
                            ui.add(egui::DragValue::new(&mut self.baud).range(9600..=921_600));
                            ui.end_row();
                        });

                        ui.separator();
                        ui.heading("Output");
                        egui::Grid::new("out").num_columns(2).show(ui, |ui| {
                            ui.label("Folder");
                            ui.horizontal(|ui| {
                                ui.add(
                                    egui::TextEdit::singleline(&mut self.out_dir)
                                        .desired_width(190.0),
                                );
                                if ui.button("Browse...").clicked()
                                    && let Some(d) = rfd::FileDialog::new().pick_folder()
                                {
                                    self.out_dir = d.display().to_string();
                                }
                            });
                            ui.end_row();
                            ui.label("File prefix");
                            ui.text_edit_singleline(&mut self.prefix);
                            ui.end_row();
                        });
                        ui.label(
                            egui::RichText::new(format!(
                                "Files: {}-YYYY-MM-DD.csv (one per day)",
                                self.prefix
                            ))
                            .weak(),
                        );
                        ui.checkbox(
                            &mut self.all_packets,
                            "Log all packet types (adverts, DMs, ACKs, paths...)",
                        )
                        .on_hover_text("Off: only messages on the configured channels are logged");

                        ui.separator();
                        ui.heading("Channels");
                        ui.label("Channels configured on the companion are read automatically.");
                        ui.label("Extra channels (one per line, '#hashtag' or 'name=KEY'):");
                        ui.add(
                            egui::TextEdit::multiline(&mut self.extra_channels)
                                .desired_rows(3)
                                .hint_text("#test\nMyGroup=0123456789abcdef0123456789abcdef"),
                        );
                        ui.label("Only log channels (comma separated, empty = all):");
                        ui.text_edit_singleline(&mut self.only_channels);
                    });

                    ui.separator();
                    ui.horizontal(|ui| {
                        if running {
                            if ui.button("Stop capture").clicked() {
                                if let Some(mut h) = self.handle.take() {
                                    h.stop();
                                }
                                self.status = "Stopped".into();
                                self.handshake = None;
                            }
                        } else if ui
                            .add_enabled(!self.port.is_empty(), egui::Button::new("Start capture"))
                            .clicked()
                        {
                            self.start();
                        }
                    });
                    ui.label(&self.status);

                    if let Some(hs) = &self.handshake {
                        ui.separator();
                        ui.heading("Device");
                        ui.label(format!("Node: {}", hs.node_name));
                        ui.label(format!("Model: {}", hs.device.model));
                        ui.label(format!(
                            "Firmware: {} ({}) v{}",
                            hs.device.version, hs.device.build_date, hs.device.firmware_ver_code
                        ));
                        ui.label("Decoding channels:");
                        for c in &hs.channels {
                            let idx = c.idx.map(|i| format!("[{i}]")).unwrap_or("[+]".into());
                            ui.monospace(format!("{idx} {}  (hash {:02X})", c.name, c.hash));
                        }
                    }
                    if let Some(f) = &self.current_file {
                        ui.separator();
                        ui.label("Writing to:");
                        ui.monospace(f.display().to_string());
                        if ui.button("Open in Browse tab").clicked() {
                            open = Some(f.clone());
                        }
                    }
                });
            });

        egui::CentralPanel::default().show(ui, |ui| {
            ui.heading(format!("Live log ({} rows this session)", self.row_count));
            let rows: Vec<&Record> = self.live.iter().collect();
            record_table(ui, "live", &rows, &LIVE_COLUMNS, None, true);
        });
        open
    }
}

const LIVE_COLUMNS: [usize; 9] = [0, 1, 3, 4, 7, 8, 9, 6, 11];

/// Draw a table of records. Returns the clicked row index.
fn record_table(
    ui: &mut egui::Ui,
    id: &str,
    rows: &[&Record],
    cols: &[usize],
    selected: Option<usize>,
    stick_to_bottom: bool,
) -> Option<usize> {
    let mut clicked = None;
    egui::ScrollArea::horizontal()
        .id_salt(("hscroll", id))
        .show(ui, |ui| {
            let mut tb = TableBuilder::new(ui)
                .id_salt(id)
                .striped(true)
                .resizable(true)
                .stick_to_bottom(stick_to_bottom)
                .sense(egui::Sense::click())
                .min_scrolled_height(0.0);
            for &c in cols {
                let w = match Record::COLUMNS[c] {
                    "received_at" | "sender_time" => 140.0,
                    "message" => 320.0,
                    "public_key" | "raw_hex" => 260.0,
                    "snr" | "rssi" | "hops" => 50.0,
                    _ => 100.0,
                };
                tb = tb.column(Column::initial(w).at_least(30.0).clip(true));
            }
            tb.header(22.0, |mut h| {
                for &c in cols {
                    h.col(|ui| {
                        ui.strong(Record::COLUMNS[c]);
                    });
                }
            })
            .body(|body| {
                body.rows(20.0, rows.len(), |mut row| {
                    let i = row.index();
                    row.set_selected(selected == Some(i));
                    let r = rows[i];
                    for &c in cols {
                        row.col(|ui| {
                            ui.add(egui::Label::new(r.field(c)).truncate().selectable(false));
                        });
                    }
                    if row.response().clicked() {
                        clicked = Some(i);
                    }
                });
            });
        });
    clicked
}

// ---------------------------------------------------------------- browse

struct BrowseTab {
    path_input: String,
    files: Vec<PathBuf>,
    rows: Vec<Record>,
    filtered: Vec<usize>,
    dirty: bool,
    search: String,
    /// 0 = any column, n = Record::COLUMNS[n-1]
    search_field: usize,
    case_sensitive: bool,
    type_filter: String,
    channel_filter: String,
    sender_filter: String,
    date_from: String,
    date_to: String,
    min_snr: String,
    messages_only: bool,
    types: Vec<String>,
    channels: Vec<String>,
    visible: Vec<bool>,
    selected: Option<usize>,
    status: String,
    auto_reload: bool,
    last_reload: std::time::Instant,
}

impl Default for BrowseTab {
    fn default() -> Self {
        let mut visible = vec![false; Record::COLUMNS.len()];
        for c in [0, 1, 3, 4, 5, 6, 7, 8, 9, 11, 12] {
            visible[c] = true;
        }
        Self {
            path_input: dirs_default().display().to_string(),
            files: vec![],
            rows: vec![],
            filtered: vec![],
            dirty: true,
            search: String::new(),
            search_field: 0,
            case_sensitive: false,
            type_filter: String::new(),
            channel_filter: String::new(),
            sender_filter: String::new(),
            date_from: String::new(),
            date_to: String::new(),
            min_snr: String::new(),
            messages_only: false,
            types: vec![],
            channels: vec![],
            visible,
            selected: None,
            status: "Open a CSV file or a folder of CSV files.".into(),
            auto_reload: false,
            last_reload: std::time::Instant::now(),
        }
    }
}

fn csv_files_in(dir: &Path) -> Vec<PathBuf> {
    let mut v: Vec<PathBuf> = std::fs::read_dir(dir)
        .map(|rd| {
            rd.filter_map(|e| e.ok().map(|e| e.path()))
                .filter(|p| p.extension().is_some_and(|e| e.eq_ignore_ascii_case("csv")))
                .collect()
        })
        .unwrap_or_default();
    v.sort();
    v
}

impl BrowseTab {
    fn load_paths(&mut self, paths: &[PathBuf]) {
        let mut files = Vec::new();
        for p in paths {
            if p.is_dir() {
                files.extend(csv_files_in(p));
            } else {
                files.push(p.clone());
            }
        }
        self.files = files;
        self.reload();
    }

    fn reload(&mut self) {
        self.last_reload = std::time::Instant::now();
        self.rows.clear();
        let mut errors = Vec::new();
        for f in &self.files {
            match load_csv(f) {
                Ok(mut r) => self.rows.append(&mut r),
                Err(e) => errors.push(format!("{}: {e}", f.display())),
            }
        }
        self.rows.sort_by(|a, b| a.received_at.cmp(&b.received_at));
        self.types = self
            .rows
            .iter()
            .map(|r| r.packet_type.clone())
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        self.channels = self
            .rows
            .iter()
            .filter(|r| !r.channel.is_empty())
            .map(|r| r.channel.clone())
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        self.status = format!(
            "Loaded {} rows from {} file(s)",
            self.rows.len(),
            self.files.len()
        );
        if !errors.is_empty() {
            self.status
                .push_str(&format!(" - errors: {}", errors.join("; ")));
        }
        self.selected = None;
        self.dirty = true;
    }

    fn apply_filter(&mut self) {
        let norm = |s: &str| {
            if self.case_sensitive {
                s.to_string()
            } else {
                s.to_lowercase()
            }
        };
        let terms: Vec<String> = self.search.split_whitespace().map(norm).collect();
        let sender = norm(self.sender_filter.trim());
        let from = self.date_from.trim();
        let to = self.date_to.trim();
        let min_snr: Option<f32> = self.min_snr.trim().parse().ok();
        self.filtered = (0..self.rows.len())
            .filter(|&i| {
                let r = &self.rows[i];
                if self.messages_only && r.message.is_empty() {
                    return false;
                }
                if !self.type_filter.is_empty() && r.packet_type != self.type_filter {
                    return false;
                }
                if !self.channel_filter.is_empty() && r.channel != self.channel_filter {
                    return false;
                }
                if !sender.is_empty()
                    && !norm(&r.sender).contains(&sender)
                    && !norm(&r.node_name).contains(&sender)
                {
                    return false;
                }
                if !from.is_empty() && r.received_at.as_str() < from {
                    return false;
                }
                if !to.is_empty() && &r.received_at[..to.len().min(r.received_at.len())] > to {
                    return false;
                }
                if min_snr.is_some_and(|m| r.snr < m) {
                    return false;
                }
                if !terms.is_empty() {
                    let hay = if self.search_field == 0 {
                        norm(
                            &(0..Record::COLUMNS.len())
                                .map(|c| r.field(c))
                                .collect::<Vec<_>>()
                                .join("\u{1}"),
                        )
                    } else {
                        norm(&r.field(self.search_field - 1))
                    };
                    if !terms.iter().all(|t| hay.contains(t.as_str())) {
                        return false;
                    }
                }
                true
            })
            .collect();
        self.selected = None;
        self.dirty = false;
    }

    fn ui(&mut self, ui: &mut egui::Ui) {
        if self.auto_reload && !self.files.is_empty() {
            if self.last_reload.elapsed() >= Duration::from_secs(5) {
                let sel = self.selected;
                self.reload();
                self.apply_filter();
                self.selected = sel;
            }
            ui.ctx().request_repaint_after(Duration::from_secs(1));
        }
        // --- file controls
        egui::Panel::top("browse_files").show(ui, |ui| {
            ui.horizontal(|ui| {
                if ui.button("Open files...").clicked()
                    && let Some(f) = rfd::FileDialog::new()
                        .add_filter("CSV", &["csv"])
                        .pick_files()
                {
                    self.load_paths(&f);
                }
                if ui.button("Open folder...").clicked()
                    && let Some(d) = rfd::FileDialog::new().pick_folder()
                {
                    self.load_paths(&[d]);
                }
                ui.label("or path:");
                let resp =
                    ui.add(egui::TextEdit::singleline(&mut self.path_input).desired_width(360.0));
                if ui.button("Load").clicked()
                    || (resp.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)))
                {
                    let p = PathBuf::from(self.path_input.trim());
                    self.load_paths(&[p]);
                }
                if ui
                    .add_enabled(!self.files.is_empty(), egui::Button::new("Reload"))
                    .clicked()
                {
                    self.reload();
                }
            });
            ui.label(egui::RichText::new(&self.status).weak());
        });

        // --- filters
        egui::Panel::top("browse_filters").show(ui, |ui| {
            let mut changed = false;
            ui.horizontal_wrapped(|ui| {
                ui.label("Search:");
                changed |= ui
                    .add(
                        egui::TextEdit::singleline(&mut self.search)
                            .hint_text("words...")
                            .desired_width(220.0),
                    )
                    .changed();
                ui.label("in");
                let field_name = if self.search_field == 0 {
                    "any column"
                } else {
                    Record::COLUMNS[self.search_field - 1]
                };
                egui::ComboBox::from_id_salt("field")
                    .selected_text(field_name)
                    .show_ui(ui, |ui| {
                        changed |= ui
                            .selectable_value(&mut self.search_field, 0, "any column")
                            .changed();
                        for (i, c) in Record::COLUMNS.iter().enumerate() {
                            changed |= ui
                                .selectable_value(&mut self.search_field, i + 1, *c)
                                .changed();
                        }
                    });
                changed |= ui
                    .checkbox(&mut self.case_sensitive, "Aa")
                    .on_hover_text("Case sensitive")
                    .changed();
                ui.separator();
                ui.label("Type:");
                changed |= combo_filter(ui, "type", &mut self.type_filter, &self.types);
                ui.label("Channel:");
                changed |= combo_filter(ui, "channel", &mut self.channel_filter, &self.channels);
                ui.label("Sender/node:");
                changed |= ui
                    .add(egui::TextEdit::singleline(&mut self.sender_filter).desired_width(110.0))
                    .changed();
            });
            ui.horizontal_wrapped(|ui| {
                ui.label("From:");
                changed |= ui
                    .add(
                        egui::TextEdit::singleline(&mut self.date_from)
                            .hint_text("YYYY-MM-DD [HH:MM]")
                            .desired_width(130.0),
                    )
                    .changed();
                ui.label("To:");
                changed |= ui
                    .add(
                        egui::TextEdit::singleline(&mut self.date_to)
                            .hint_text("YYYY-MM-DD [HH:MM]")
                            .desired_width(130.0),
                    )
                    .changed();
                ui.label("Min SNR:");
                changed |= ui
                    .add(egui::TextEdit::singleline(&mut self.min_snr).desired_width(50.0))
                    .changed();
                changed |= ui
                    .checkbox(&mut self.messages_only, "Only rows with a message")
                    .changed();
                if ui.button("Clear filters").clicked() {
                    self.search.clear();
                    self.search_field = 0;
                    self.type_filter.clear();
                    self.channel_filter.clear();
                    self.sender_filter.clear();
                    self.date_from.clear();
                    self.date_to.clear();
                    self.min_snr.clear();
                    self.messages_only = false;
                    changed = true;
                }
                ui.separator();
                ui.menu_button("Columns", |ui| {
                    for (i, c) in Record::COLUMNS.iter().enumerate() {
                        ui.checkbox(&mut self.visible[i], *c);
                    }
                });
                if ui
                    .add_enabled(
                        !self.filtered.is_empty(),
                        egui::Button::new("Export results..."),
                    )
                    .clicked()
                    && let Some(p) = rfd::FileDialog::new()
                        .add_filter("CSV", &["csv"])
                        .set_file_name("export.csv")
                        .save_file()
                {
                    let rows: Vec<&Record> = self.filtered.iter().map(|&i| &self.rows[i]).collect();
                    self.status = match write_csv(&p, &rows) {
                        Ok(()) => format!("Exported {} rows to {}", rows.len(), p.display()),
                        Err(e) => format!("Export failed: {e}"),
                    };
                }
            });
            if changed {
                self.dirty = true;
            }
        });
        if self.dirty {
            self.apply_filter();
        }

        // --- details of the selected row
        if let Some(sel) = self
            .selected
            .and_then(|s| self.filtered.get(s))
            .map(|&i| self.rows[i].clone())
        {
            egui::Panel::bottom("details")
                .resizable(true)
                .default_size(200.0)
                .show(ui, |ui| {
                    ui.horizontal(|ui| {
                        ui.heading("Row details");
                        if ui.button("Close").clicked() {
                            self.selected = None;
                        }
                    });
                    egui::ScrollArea::vertical().show(ui, |ui| {
                        egui::Grid::new("detail_grid")
                            .num_columns(2)
                            .striped(true)
                            .show(ui, |ui| {
                                for (i, c) in Record::COLUMNS.iter().enumerate() {
                                    let v = sel.field(i);
                                    if v.is_empty() {
                                        continue;
                                    }
                                    ui.strong(*c);
                                    ui.add(
                                        egui::Label::new(egui::RichText::new(v).monospace()).wrap(),
                                    );
                                    ui.end_row();
                                }
                            });
                    });
                });
        }

        egui::CentralPanel::default().show(ui, |ui| {
            ui.label(format!(
                "{} of {} rows",
                self.filtered.len(),
                self.rows.len()
            ));
            let cols: Vec<usize> = (0..Record::COLUMNS.len())
                .filter(|&i| self.visible[i])
                .collect();
            let rows: Vec<&Record> = self.filtered.iter().map(|&i| &self.rows[i]).collect();
            if let Some(c) = record_table(ui, "browse", &rows, &cols, self.selected, false) {
                self.selected = if self.selected == Some(c) {
                    None
                } else {
                    Some(c)
                };
            }
        });
    }
}

fn combo_filter(ui: &mut egui::Ui, id: &str, value: &mut String, options: &[String]) -> bool {
    let mut changed = false;
    let text = if value.is_empty() {
        "(all)".to_string()
    } else {
        value.clone()
    };
    egui::ComboBox::from_id_salt(id)
        .selected_text(text)
        .show_ui(ui, |ui| {
            changed |= ui.selectable_value(value, String::new(), "(all)").changed();
            for o in options {
                changed |= ui.selectable_value(value, o.clone(), o).changed();
            }
        });
    changed
}
