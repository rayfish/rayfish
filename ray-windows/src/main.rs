#![cfg_attr(windows, windows_subsystem = "windows")]
//! The Rayfish desktop app for Windows; on other systems the binary only
//! renders preview screenshots.

#[cfg(windows)]
mod app;
#[cfg(any(windows, test))]
#[cfg_attr(not(windows), allow(dead_code))]
mod backend;
mod forms;
#[cfg_attr(not(windows), allow(dead_code))]
mod model;
#[cfg(any(not(windows), test))]
#[cfg_attr(windows, allow(dead_code))]
mod preview;
#[cfg(windows)]
mod service;
#[cfg_attr(not(windows), allow(dead_code))]
mod ui;
mod window;

#[cfg(not(windows))]
fn main() {
    use std::path::PathBuf;

    let args = std::env::args().collect::<Vec<_>>();
    if let Some(index) = args.iter().position(|arg| arg == "--preview-screenshot")
        && let Some(path) = args.get(index + 1)
    {
        let has = |flag| args.iter().any(|arg| arg == flag);
        let page = if has("--settings") || has("--ssh-settings") || has("--ssh-editor") {
            ui::Page::Settings
        } else if has("--firewall") {
            ui::Page::Firewall
        } else if has("--devices") {
            ui::Page::Devices
        } else {
            ui::Page::Networks
        };
        let state = if has("--loading") {
            preview::PreviewState::Loading
        } else if has("--unavailable") {
            preview::PreviewState::Unavailable
        } else if has("--stale") {
            preview::PreviewState::Stale
        } else if has("--joining") {
            preview::PreviewState::Joining
        } else if has("--reconnecting") {
            preview::PreviewState::Reconnecting
        } else if has("--ssh-editor") {
            preview::PreviewState::SshEditor
        } else if has("--ssh-settings") {
            preview::PreviewState::SshSettings
        } else {
            preview::PreviewState::Normal
        };
        if let Err(error) = preview::run(
            PathBuf::from(path),
            has("--populated"),
            page,
            state,
            has("--minimum"),
        ) {
            eprintln!("{error:#}");
            std::process::exit(1);
        }
    } else {
        eprintln!("rayfish-app is only available on Windows");
    }
}

#[cfg(windows)]
fn main() {
    if let Err(error) = app::run() {
        app::show_error(&format!("Rayfish could not start.\n\n{error:#}"));
    }
}
