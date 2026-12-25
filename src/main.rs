#![windows_subsystem = "windows"]
#![cfg_attr(not(windows), allow(dead_code))]

mod api;
mod app;
mod edit;
mod icons;
mod indicator;
mod model;
mod path;
mod theme;
mod view;
#[cfg(windows)]
mod win;

fn main() {
    #[cfg(windows)]
    win::run();
    #[cfg(not(windows))]
    eprintln!("VirusTotal Tray runs on Windows only. Here you can run its tests.");
}
