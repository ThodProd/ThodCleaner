#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod actions;
mod model;
mod paths;
mod pup;
mod reports;
mod scan;
mod store;
mod tools;
mod ui;
mod updates;
mod util;
mod worker;

use eframe::egui::{IconData, ViewportBuilder};

fn main() {
    if let Err(error) = run() {
        let message = error.to_string();
        eprintln!("{message}");
        rfd::MessageDialog::new()
            .set_title("ThodCleaner")
            .set_description(message)
            .set_level(rfd::MessageLevel::Error)
            .show();
        std::process::exit(1);
    }
}

fn run() -> Result<(), Box<dyn std::error::Error>> {
    let paths = paths::Paths::resolve()?;
    let settings = store::load_settings(&paths);
    let mut viewport = ViewportBuilder::default()
        .with_title("ThodCleaner")
        .with_app_id("ThodCleaner")
        .with_inner_size([
            settings.window_w.clamp(1040.0, 3840.0),
            settings.window_h.clamp(660.0, 2160.0),
        ])
        .with_min_inner_size([1040.0, 660.0])
        .with_decorations(false)
        .with_resizable(true)
        .with_maximized(settings.maximized);
    if let Ok(image) = image::load_from_memory_with_format(
        include_bytes!("../assets/thodcleaner.ico"),
        image::ImageFormat::Ico,
    ) {
        let image = image.into_rgba8();
        viewport = viewport.with_icon(IconData {
            width: image.width(),
            height: image.height(),
            rgba: image.into_raw(),
        });
    }
    let native = eframe::NativeOptions {
        viewport,
        centered: true,
        ..Default::default()
    };
    eframe::run_native(
        "ThodCleaner",
        native,
        Box::new(move |context| {
            Ok(Box::new(ui::App::new(context, paths, settings)))
        }),
    )
    .map_err(|error| error.to_string())?;
    Ok(())
}
