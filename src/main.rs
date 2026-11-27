// no windows_subsystem attribute: the binary doubles as a CLI

mod analysis;
mod api;
mod app;
mod cli;
mod config;
mod data;
mod theme;
mod ui;

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if let Some(code) = cli::run(&args) {
        std::process::exit(code);
    }
    let opts = eframe::NativeOptions {
        viewport: eframe::egui::ViewportBuilder::default()
            .with_title("Audit Chain")
            .with_app_id("audit-chain")
            .with_inner_size([1280.0, 800.0])
            .with_min_inner_size([860.0, 540.0]),
        ..Default::default()
    };
    if let Err(e) = eframe::run_native("Audit Chain", opts, Box::new(|cc| Ok(Box::new(app::App::new(cc))))) {
        eprintln!("audit-chain: {e}");
        std::process::exit(1);
    }
}
