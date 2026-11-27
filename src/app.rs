use crate::analysis::{self, Finding, LinkCheck, ReportInput};
use crate::api::{Client, Credentials, KeyKind};
use crate::config::Settings;
use crate::data::{Data, fetch};
use crate::theme::{self, Role, chip, dialog, field_label};
use eframe::egui::{self, Color32, CornerRadius, Margin, RichText};
use std::sync::mpsc::{Receiver, Sender, channel};
use std::time::{Duration, Instant};

#[derive(Clone, Copy, PartialEq)]
pub enum View {
    Overview,
    Timeline,
    Events,
    Report,
}

pub enum Msg {
    Connected(Result<Client, String>),
    Loaded(Result<(Client, Data), String>),
    Error(String),
}

pub struct Toast {
    pub text: String,
    pub error: bool,
    pub at: Instant,
}

pub struct Account {
    pub open: bool,
    pub key: String,
    pub error: Option<String>,
    pub busy: bool,
}

pub struct App {
    pub settings: Settings,
    /// the client moves into the loader thread and comes back with the data
    client: Option<Client>,
    pub account: Account,
    tx: Sender<Msg>,
    rx: Receiver<Msg>,
    pub ctx: egui::Context,
    pub loading: bool,
    signed_in: bool,

    pub data: Option<Data>,
    pub findings: Vec<Finding>,
    pub heat: [[u32; 24]; 7],
    pub links: Option<LinkCheck>,
    pub loaded_at: Option<Instant>,
    pub verified_at: Option<Instant>,

    pub view: View,
    pub filter: String,
    pub only_flagged: bool,
    pub selected: Option<String>,
    pub focus: Option<Finding>,
    pub report: String,
    pub auto: bool,
    pub toast: Option<Toast>,
    sized: bool,
}

impl App {
    pub fn new(cc: &eframe::CreationContext) -> Self {
        let settings = Settings::load();
        theme::apply(&cc.egui_ctx, settings.seed, settings.dark);
        let (tx, rx) = channel();
        let mut app = Self {
            settings,
            client: None,
            account: Account { open: false, key: String::new(), error: None, busy: false },
            tx,
            rx,
            ctx: cc.egui_ctx.clone(),
            loading: false,
            signed_in: false,
            data: None,
            findings: vec![],
            heat: [[0; 24]; 7],
            links: None,
            loaded_at: None,
            verified_at: None,
            view: View::Overview,
            filter: String::new(),
            only_flagged: false,
            selected: None,
            focus: None,
            report: String::new(),
            auto: true,
            toast: None,
            sized: false,
        };
        let env_key = std::env::var("ONECLAW_API_KEY").ok().filter(|k| !k.trim().is_empty());
        match env_key.or_else(|| (app.settings.remember && !app.settings.api_key.is_empty()).then(|| app.settings.api_key.clone())) {
            Some(k) => app.connect(k, false),
            None => app.account.open = true,
        }
        app
    }

    pub fn info(&mut self, t: impl Into<String>) {
        self.toast = Some(Toast { text: t.into(), error: false, at: Instant::now() });
    }

    pub fn error(&mut self, t: impl Into<String>) {
        self.toast = Some(Toast { text: t.into(), error: true, at: Instant::now() });
    }

    pub fn connected(&self) -> bool {
        self.signed_in
    }

    pub fn connect(&mut self, key: String, from_form: bool) {
        if from_form {
            self.settings.api_key = if self.settings.remember { key.trim().to_string() } else { String::new() };
            self.settings.save();
        }
        self.account.busy = true;
        self.account.error = None;
        let creds = Credentials {
            base_url: std::env::var("ONECLAW_BASE_URL").unwrap_or_else(|_| self.settings.base_url.trim().to_string()),
            kind: if key.trim().starts_with("ocv_") { KeyKind::Agent } else { self.settings.kind },
            api_key: key.trim().to_string(),
        };
        let (tx, ctx) = (self.tx.clone(), self.ctx.clone());
        std::thread::spawn(move || {
            let mut c = Client::new(creds);
            let r = c.login().map(|_| c);
            let _ = tx.send(Msg::Connected(r));
            ctx.request_repaint();
        });
    }

    pub fn load(&mut self) {
        let Some(mut c) = self.client.take() else { return };
        self.loading = true;
        let days = self.settings.days;
        let (tx, ctx) = (self.tx.clone(), self.ctx.clone());
        std::thread::spawn(move || {
            let r = fetch(&mut c, days);
            let _ = tx.send(Msg::Loaded(match r {
                Ok(d) => Ok((c, d)),
                Err(e) => {
                    let _ = tx.send(Msg::Error(e.clone()));
                    Ok((c, Data::empty()))
                }
            }));
            ctx.request_repaint();
        });
    }

    pub fn rebuild_report(&mut self) {
        let Some(d) = &self.data else { return };
        self.report = analysis::report(&ReportInput {
            org: &format!("{} vaults", d.vaults),
            from: &d.from,
            to: &d.to,
            verify: d.verify.as_ref().ok(),
            links: self.links.as_ref(),
            events: &d.events,
            findings: &self.findings,
            names: &d.names,
        });
    }

    pub fn save_report(&mut self) {
        let dir = directories::UserDirs::new()
            .and_then(|u| u.document_dir().map(|d| d.to_path_buf()).or_else(|| Some(u.home_dir().to_path_buf())))
            .unwrap_or_else(|| std::path::PathBuf::from("."));
        let p = dir.join(format!("1claw-audit-{}.md", chrono::Local::now().format("%Y-%m-%d")));
        match std::fs::write(&p, &self.report) {
            Ok(_) => self.info(format!("Saved {}", p.display())),
            Err(e) => self.error(format!("couldn't save: {e}")),
        }
    }

    /// rerun the detectors after a rule change, no refetch needed
    pub fn reanalyse(&mut self) {
        let Some(d) = &self.data else { return };
        self.findings = d.findings(Data::rules(&self.settings));
        self.rebuild_report();
    }

    fn handle(&mut self, m: Msg) {
        match m {
            Msg::Connected(Ok(c)) => {
                self.client = Some(c);
                self.signed_in = true;
                self.account = Account { open: false, key: String::new(), error: None, busy: false };
                self.load();
            }
            Msg::Connected(Err(e)) => {
                self.account.busy = false;
                self.account.error = Some(e);
                self.account.open = true;
            }
            Msg::Loaded(Ok((c, d))) => {
                self.loading = false;
                if !self.signed_in {
                    return; // disconnected while it was loading
                }
                self.client = Some(c);
                self.loaded_at = Some(Instant::now());
                if d.from.is_empty() {
                    return; // fetch failed, error already shown
                }
                let was_valid = self.data.as_ref().and_then(|d| d.verify.as_ref().ok()).map(|v| v.chain_valid);
                let now_valid = d.verify.as_ref().ok().map(|v| v.chain_valid);
                if was_valid != now_valid || self.verified_at.is_none() {
                    self.verified_at = Some(Instant::now());
                }
                self.heat = analysis::heatmap(&d.events);
                self.findings = d.findings(Data::rules(&self.settings));
                self.links = d.links();
                let high = self.findings.iter().filter(|f| f.sev == analysis::Sev::High).count();
                if now_valid == Some(false) {
                    self.error("⚠ Audit chain is BROKEN, someone may have tampered with the log");
                } else if high > 0 && self.toast.is_none() {
                    self.error(format!("{high} high severity finding{}", if high == 1 { "" } else { "s" }));
                }
                self.data = Some(d);
                self.rebuild_report();
            }
            Msg::Loaded(Err(e)) | Msg::Error(e) => {
                self.loading = false;
                self.error(e);
            }
        }
    }

    // --- chrome ---

    fn top_bar(&mut self, ctx: &egui::Context) {
        let sc = theme::scheme(ctx);
        egui::TopBottomPanel::top("top")
            .show_separator_line(false)
            .exact_height(60.0)
            .frame(sc.panel(sc.surface_container_low).inner_margin(Margin::symmetric(16, 0)))
            .show(ctx, |ui| {
                ui.horizontal_centered(|ui| {
                    theme::icon_tile(ui, &sc, "⛓", 36.0);
                    ui.label(RichText::new("Audit Chain").size(19.0).color(sc.on_surface));
                    ui.label(RichText::new("for 1Claw").color(sc.on_surface_variant));
                    ui.allocate_ui_with_layout(egui::vec2(ui.available_width(), 40.0), egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        ui.menu_button(RichText::new("🎨").size(16.0).color(sc.on_surface_variant), |ui| self.palette_menu(ui, ctx));
                        if self.connected() {
                            let b = egui::Button::new(RichText::new("✔  1Claw connected").color(sc.on_success_container))
                                .fill(sc.success_container)
                                .corner_radius(CornerRadius::same(18))
                                .min_size(egui::vec2(0.0, 34.0));
                            if ui.add(b).clicked() {
                                self.account.open = true;
                            }
                            if ui.add(sc.text_button("⟳", sc.on_surface_variant)).on_hover_text("Reload (F5)").clicked() {
                                self.load();
                            }
                            let mut d = self.settings.days;
                            theme::segmented(ui, &sc, &mut d, &[(30, "30 d"), (7, "7 d"), (1, "24 h")]);
                            if d != self.settings.days {
                                self.settings.days = d;
                                self.settings.save();
                                self.load();
                            }
                        } else if ui.add(sc.filled("🔑  Connect 1Claw").min_size(egui::vec2(0.0, 36.0))).clicked() {
                            self.account.open = true;
                        }
                        if self.loading || self.account.busy {
                            ui.add(egui::Spinner::new().color(sc.primary));
                        }
                    });
                });
            });
    }

    fn palette_menu(&mut self, ui: &mut egui::Ui, ctx: &egui::Context) {
        let sc = theme::scheme(ctx);
        ui.label(RichText::new("Color").small().color(sc.on_surface_variant));
        ui.horizontal(|ui| {
            for (seed, name) in theme::SEEDS {
                let c = Color32::from_rgb(seed[0], seed[1], seed[2]);
                if theme::swatch(ui, c, *seed == self.settings.seed, sc.on_surface).on_hover_text(*name).clicked() {
                    self.settings.seed = *seed;
                    theme::apply(ctx, self.settings.seed, self.settings.dark);
                    self.settings.save();
                }
            }
        });
        ui.horizontal(|ui| {
            for (dark, lab) in [(false, "☀ Light"), (true, "🌙 Dark")] {
                if ui.selectable_label(self.settings.dark == dark, lab).clicked() {
                    self.settings.dark = dark;
                    theme::apply(ctx, self.settings.seed, dark);
                    self.settings.save();
                }
            }
        });
    }

    fn account_dialog(&mut self, ctx: &egui::Context) {
        if !self.account.open {
            return;
        }
        let sc = theme::scheme(ctx);
        let mut close = self.signed_in && ctx.input(|i| i.key_pressed(egui::Key::Escape));
        let mut go = None;
        let mut disconnect = false;
        dialog(ctx, "1Claw account", |ui| {
            ui.set_width(430.0);
            if self.connected() {
                ui.horizontal(|ui| {
                    chip(ui, &sc, "connected", Role::Success);
                    ui.label(RichText::new(format!("{} events loaded", self.data.as_ref().map_or(0, |d| d.events.len()))).color(sc.on_surface_variant));
                });
                ui.add_space(14.0);
                ui.allocate_ui_with_layout(egui::vec2(ui.available_width(), 40.0), egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if ui.add(sc.filled("Done")).clicked() {
                        close = true;
                    }
                    if ui.add(sc.text_button("Disconnect", sc.error)).clicked() {
                        disconnect = true;
                    }
                });
                return;
            }
            ui.label(RichText::new("Reading the org audit log needs a personal key (1ck_) with audit access.").color(sc.on_surface_variant));
            ui.add_space(10.0);
            field_label(ui, &sc, "API key");
            let r = ui.add(
                egui::TextEdit::singleline(&mut self.account.key)
                    .password(true)
                    .hint_text("1ck_... or ocv_...")
                    .margin(Margin::symmetric(14, 10))
                    .desired_width(f32::INFINITY),
            );
            ui.checkbox(&mut self.settings.remember, "Remember me")
                .on_hover_text("Keeps the key in the settings file (plain text, readable only by you).");
            egui::CollapsingHeader::new(RichText::new("Advanced").color(sc.on_surface_variant)).show(ui, |ui| {
                field_label(ui, &sc, "API base URL");
                ui.add(egui::TextEdit::singleline(&mut self.settings.base_url).margin(Margin::symmetric(14, 10)).desired_width(f32::INFINITY));
            });
            if let Some(e) = &self.account.error {
                ui.add_space(6.0);
                egui::Frame::new().fill(sc.error_container).corner_radius(CornerRadius::same(12)).inner_margin(Margin::symmetric(12, 8)).show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    ui.label(RichText::new(format!("⚠ {e}")).color(sc.on_error_container));
                });
            }
            ui.add_space(12.0);
            ui.allocate_ui_with_layout(egui::vec2(ui.available_width(), 40.0), egui::Layout::right_to_left(egui::Align::Center), |ui| {
                let ok = !self.account.key.trim().is_empty() && !self.account.busy;
                let enter = r.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
                if (ui.add_enabled(ok, sc.filled(if self.account.busy { "Connecting..." } else { "Connect" })).clicked() || enter) && ok {
                    go = Some(self.account.key.clone());
                }
            });
        });
        if let Some(k) = go {
            self.connect(k, true);
        }
        if disconnect {
            self.client = None;
            self.signed_in = false;
            self.data = None;
            self.settings.api_key.clear();
            self.settings.save();
        }
        if close {
            self.account.open = false;
            self.settings.save();
        }
    }

    fn snackbar(&mut self, ctx: &egui::Context) {
        let Some(t) = &self.toast else { return };
        if t.at.elapsed() >= Duration::from_secs(if t.error { 8 } else { 5 }) {
            self.toast = None;
            return;
        }
        ctx.request_repaint_after(Duration::from_millis(250));
        let sc = theme::scheme(ctx);
        let (bg, fg) = if t.error { (sc.error_container, sc.on_error_container) } else { (sc.on_surface, sc.surface) };
        let mut dismiss = false;
        egui::Area::new(egui::Id::new("snackbar"))
            .anchor(egui::Align2::CENTER_BOTTOM, [0.0, -20.0])
            .order(egui::Order::Foreground)
            .show(ctx, |ui| {
                egui::Frame::new().fill(bg).corner_radius(CornerRadius::same(10)).inner_margin(Margin::symmetric(16, 12)).shadow(ctx.style().visuals.popup_shadow).show(ui, |ui| {
                    ui.set_max_width(560.0);
                    ui.horizontal(|ui| {
                        ui.label(RichText::new(&t.text).color(fg));
                        ui.add_space(12.0);
                        if ui.add(sc.text_button("Dismiss", if t.error { sc.error } else { sc.primary_container })).clicked() {
                            dismiss = true;
                        }
                    });
                });
            });
        if dismiss {
            self.toast = None;
        }
    }
}

impl eframe::App for App {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        while let Ok(m) = self.rx.try_recv() {
            self.handle(m);
        }
        if !self.sized {
            self.sized = true;
            let r = ctx.screen_rect();
            if r.width() < 800.0 || r.height() < 500.0 {
                ctx.send_viewport_cmd(egui::ViewportCommand::InnerSize(egui::vec2(1280.0, 800.0)));
            }
        }
        if ctx.input(|i| i.key_pressed(egui::Key::F5)) {
            self.load();
        }
        // auto refresh every 30 s so it works as a wall screen
        if self.auto && self.client.is_some() && !self.loading && self.loaded_at.is_some_and(|t| t.elapsed() >= Duration::from_secs(30)) {
            self.load();
        }
        if self.auto {
            ctx.request_repaint_after(Duration::from_secs(1));
        }

        self.top_bar(ctx);
        crate::ui::show(self, ctx);
        self.account_dialog(ctx);
        self.snackbar(ctx);
    }
}
