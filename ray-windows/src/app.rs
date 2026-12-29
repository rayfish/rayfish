//! One app instance runs per Windows session, closing the window only hides it,
//! and Quit exits only after the disconnect succeeds.

use std::io::Error as IoError;
use std::mem::size_of_val;
use std::ptr::{null, null_mut};
use std::sync::mpsc::{Receiver, RecvTimeoutError, Sender, channel, sync_channel};
use std::thread;
use std::time::{Duration, Instant};

use anyhow::{Context, Result};
use eframe::egui::{Context as UiContext, ViewportCommand};
use ray_proto::ipc::IpcMessage;
use tray_icon::menu::{Menu, MenuEvent, MenuId, MenuItem, PredefinedMenuItem};
use tray_icon::{Icon, TrayIcon, TrayIconBuilder};
use windows_sys::Win32::Foundation::{CloseHandle, ERROR_ALREADY_EXISTS, GetLastError, HANDLE};
use windows_sys::Win32::Graphics::Dwm::{DWMWA_USE_IMMERSIVE_DARK_MODE, DwmSetWindowAttribute};
use windows_sys::Win32::System::Threading::CreateMutexW;
use windows_sys::Win32::UI::WindowsAndMessaging::{
    FindWindowW, MB_ICONERROR, MB_OK, MessageBoxW, PostMessageW, SW_RESTORE, SetForegroundWindow,
    ShowWindow, WM_PAINT,
};

use crate::backend::{Update, Work, WorkId, Worker};
use crate::ui::{Action, Dashboard, OutputKind};

const REFRESH_INTERVAL: Duration = Duration::from_secs(5);

struct AppInstance(HANDLE);

impl AppInstance {
    fn acquire() -> Result<Option<Self>> {
        let name = wide("Local\\RayfishDesktopApp");
        // SAFETY: name is terminated and no security attributes are supplied.
        let handle = unsafe { CreateMutexW(null(), 0, name.as_ptr()) };
        if handle.is_null() {
            return Err(IoError::last_os_error()).context("creating the app mutex");
        }
        // SAFETY: GetLastError is read immediately after CreateMutexW.
        if unsafe { GetLastError() } == ERROR_ALREADY_EXISTS {
            // SAFETY: This is the handle just returned by CreateMutexW.
            unsafe {
                CloseHandle(handle);
            }
            show_existing_window();
            return Ok(None);
        }
        Ok(Some(Self(handle)))
    }
}

impl Drop for AppInstance {
    fn drop(&mut self) {
        // SAFETY: This instance owns the mutex handle.
        unsafe {
            CloseHandle(self.0);
        }
    }
}

#[derive(Clone, Copy)]
enum MenuAction {
    Show,
    Toggle,
    Quit,
}

struct WindowsApp {
    dashboard: Dashboard,
    worker: Worker,
    active_work: Option<WorkId>,
    events: Receiver<MenuAction>,
    state_item: MenuItem,
    connection_item: MenuItem,
    _tray: TrayIcon,
    _instance: AppInstance,
    next_refresh: Instant,
    /// Dropping it stops the refresh timer.
    _ticker: Sender<()>,
    result_kind: Option<OutputKind>,
    quitting: bool,
}

pub(crate) fn run() -> Result<()> {
    let Some(instance) = AppInstance::acquire()? else {
        return Ok(());
    };
    let executable = std::env::current_exe().context("finding the desktop executable")?;
    let ray = executable.with_file_name("ray.exe");
    let options = crate::window::options()?;
    eframe::run_native(
        "Rayfish",
        options,
        Box::new(move |cc| {
            let dashboard = Dashboard::new(&cc.egui_ctx)?;
            dark_caption();
            let (event_sender, events) = sync_channel(16);
            let state_item =
                MenuItem::with_id(MenuId::new("state"), "Rayfish: Checking...", false, None);
            let connection_id = MenuId::new("connection");
            let open_id = MenuId::new("open");
            let quit_id = MenuId::new("quit");
            let connection_item = MenuItem::with_id(connection_id.clone(), "Connect", false, None);
            let open = MenuItem::with_id(open_id.clone(), "Open Rayfish", true, None);
            let quit = MenuItem::with_id(quit_id.clone(), "Disconnect and Quit", true, None);
            let menu = Menu::new();
            menu.append_items(&[
                &state_item,
                &connection_item,
                &PredefinedMenuItem::separator(),
                &open,
                &PredefinedMenuItem::separator(),
                &quit,
            ])?;
            let image = image::load_from_memory(include_bytes!(
                "../../macos/Rayfish/Assets.xcassets/AppIcon.appiconset/icon-64.png"
            ))?
            .into_rgba8();
            let (width, height) = image.dimensions();
            let tray = TrayIconBuilder::new()
                .with_tooltip("Rayfish")
                .with_icon(Icon::from_rgba(image.into_raw(), width, height)?)
                .with_menu(Box::new(menu))
                .with_menu_on_left_click(true)
                .build()?;
            let ctx = cc.egui_ctx.clone();
            MenuEvent::set_event_handler(Some(move |event: MenuEvent| {
                let action = if event.id == open_id {
                    MenuAction::Show
                } else if event.id == connection_id {
                    MenuAction::Toggle
                } else if event.id == quit_id {
                    MenuAction::Quit
                } else {
                    return;
                };
                if matches!(action, MenuAction::Show) {
                    show_existing_window();
                    ctx.send_viewport_cmd(ViewportCommand::Visible(true));
                }
                // Repeated tray clicks beyond the bounded queue are deliberately ignored.
                let _ = event_sender.try_send(action);
                wake_ui(&ctx);
            }));
            let ctx = cc.egui_ctx.clone();
            let worker = Worker::start(ray, executable, move || wake_ui(&ctx))?;
            let ctx = cc.egui_ctx.clone();
            let ticker = ticker(move || wake_ui(&ctx))?;
            let mut app = WindowsApp {
                dashboard,
                worker,
                active_work: None,
                events,
                state_item,
                connection_item,
                _tray: tray,
                _instance: instance,
                next_refresh: Instant::now(),
                _ticker: ticker,
                result_kind: None,
                quitting: false,
            };
            app.submit(Work::Initialize)?;
            Ok(Box::new(app))
        }),
    )
    .map_err(|error| anyhow::anyhow!("starting the Rayfish desktop window: {error}"))
}

impl WindowsApp {
    fn submit(&mut self, work: Work) -> Result<()> {
        if self.dashboard.busy {
            anyhow::bail!("Wait for the current operation to finish.");
        }
        let refreshing = matches!(work, Work::Refresh | Work::Initialize);
        self.active_work = Some(if self.active_work.is_some() {
            self.worker.interrupt(work)?
        } else {
            self.worker.submit(work)?
        });
        self.dashboard.busy = !refreshing;
        self.dashboard.refreshing = refreshing;
        if !refreshing {
            self.dashboard.error = None;
            self.dashboard.notice = None;
        }
        Ok(())
    }

    fn toggle(&mut self) -> Result<()> {
        if self.dashboard.active() {
            self.interrupt(Work::Disconnect)
        } else {
            self.submit(Work::Request(Box::new(IpcMessage::Up { hostname: None })))
        }
    }

    fn interrupt(&mut self, work: Work) -> Result<()> {
        self.active_work = Some(self.worker.interrupt(work)?);
        self.dashboard.operation_interrupted();
        self.dashboard.busy = true;
        self.dashboard.refreshing = false;
        self.result_kind = None;
        Ok(())
    }

    fn updated(&mut self, update: Update, ctx: &UiContext) {
        if self.active_work != Some(update.id) {
            return;
        }
        self.active_work = None;
        self.dashboard.busy = false;
        self.dashboard.refreshing = false;
        self.next_refresh = Instant::now() + REFRESH_INTERVAL;
        if update.quit {
            self.quitting = true;
            request_close(ctx);
            return;
        }
        match update.snapshot {
            Ok(snapshot) => {
                self.dashboard.snapshot = Some(snapshot);
                self.dashboard.status_error = None;
            }
            Err(error) => {
                self.dashboard.status_error = Some(error);
            }
        }
        if let Some(output) = update.output {
            if output.is_err() {
                show_existing_window();
                ctx.send_viewport_cmd(ViewportCommand::Visible(true));
            }
            let kind = self.result_kind.take();
            self.dashboard.command_finished(output, kind);
        }
    }
}

impl eframe::App for WindowsApp {
    fn update(&mut self, ctx: &UiContext, _frame: &mut eframe::Frame) {
        if self.quitting {
            return;
        }
        if ctx.input(|input| input.viewport().close_requested()) && !self.quitting {
            ctx.send_viewport_cmd(ViewportCommand::CancelClose);
            ctx.send_viewport_cmd(ViewportCommand::Visible(false));
        }
        match self.worker.take_update() {
            Ok(Some(update)) => self.updated(update, ctx),
            Ok(None) => {}
            Err(error) => self.dashboard.error = Some(format!("{error:#}")),
        }
        if self.quitting {
            return;
        }
        while let Ok(event) = self.events.try_recv() {
            let result = match event {
                MenuAction::Show => {
                    ctx.send_viewport_cmd(ViewportCommand::Visible(true));
                    ctx.send_viewport_cmd(ViewportCommand::Minimized(false));
                    ctx.send_viewport_cmd(ViewportCommand::Focus);
                    Ok(())
                }
                MenuAction::Toggle => self.toggle(),
                MenuAction::Quit => self.interrupt(Work::Quit),
            };
            if let Err(error) = result {
                self.dashboard.error = Some(format!("{error:#}"));
            }
        }
        for action in self.dashboard.draw(ctx) {
            let result = match action {
                Action::Refresh => self.submit(Work::Initialize),
                Action::Toggle => self.toggle(),
                Action::Run(request) => self.submit(Work::Request(Box::new(request))),
                Action::RunBatch(requests) => self.submit(Work::Batch(requests)),
                Action::Join { request, hostname } => {
                    self.submit(Work::Request(Box::new(request))).map(|()| {
                        self.dashboard.begin_join(hostname);
                        ctx.request_repaint();
                    })
                }
                Action::ShowResult { kind, request } => self
                    .submit(Work::Request(Box::new(request)))
                    .map(|()| self.result_kind = Some(kind)),
                Action::Console(args) => self
                    .submit(Work::Console(args))
                    .map(|()| self.result_kind = Some(OutputKind::Command)),
                Action::Startup(enabled) => self.submit(Work::Startup(enabled)),
            };
            if let Err(error) = result {
                self.dashboard.error = Some(format!("{error:#}"));
            }
        }
        if Instant::now() >= self.next_refresh && self.active_work.is_none() {
            self.next_refresh = Instant::now() + REFRESH_INTERVAL;
            if let Err(error) = self.submit(Work::Refresh) {
                self.dashboard.error = Some(format!("{error:#}"));
            }
        }
        let active = self.dashboard.active();
        let state = if self.dashboard.status_error.is_some() {
            "Service unavailable"
        } else if self.dashboard.snapshot.is_none() {
            "Connecting to service..."
        } else if active {
            "Connected"
        } else {
            "Standby"
        };
        self.state_item.set_text(format!("Rayfish: {state}"));
        self.connection_item
            .set_text(if active { "Disconnect" } else { "Connect" });
        self.connection_item
            .set_enabled(!self.dashboard.busy || active);
        ctx.request_repaint_after(REFRESH_INTERVAL);
    }
}

/// Call `tick` every [`REFRESH_INTERVAL`] until the returned sender is dropped.
///
/// `request_repaint_after` does not paint a hidden window, so without this the
/// tray keeps the state it had when the window was closed.
fn ticker(tick: impl Fn() + Send + 'static) -> Result<Sender<()>> {
    let (stop, stopped) = channel::<()>();
    thread::Builder::new()
        .name("refresh-ticker".into())
        .spawn(move || {
            while stopped.recv_timeout(REFRESH_INTERVAL) == Err(RecvTimeoutError::Timeout) {
                tick();
            }
        })
        .context("starting the refresh timer")?;
    Ok(stop)
}

fn request_close(ctx: &UiContext) {
    ctx.send_viewport_cmd(ViewportCommand::Close);
    // Close becomes an input event for the next eframe update. A hidden root
    // needs another native paint to consume it and finish the event loop.
    wake_ui(ctx);
}

fn wake_ui(ctx: &UiContext) {
    ctx.request_repaint();
    let title = ctx.input(|input| input.viewport().title.clone());
    let title = wide(title.as_deref().unwrap_or("Rayfish"));
    // SAFETY: The title is terminated, and PostMessage validates the handle.
    // Hidden windows do not receive the normal repaint used by eframe to
    // deliver updates. An explicit paint also processes tray commands and
    // worker completions while the window is hidden.
    unsafe {
        let window = FindWindowW(null(), title.as_ptr());
        if !window.is_null() && PostMessageW(window, WM_PAINT, 0, 0) == 0 {
            eprintln!(
                "Could not wake the desktop window: {}",
                IoError::last_os_error()
            );
        }
    }
}

fn show_existing_window() {
    let title = wide("Rayfish");
    // SAFETY: The title is terminated and these APIs validate the window handle.
    unsafe {
        let window = FindWindowW(null(), title.as_ptr());
        if !window.is_null() {
            ShowWindow(window, SW_RESTORE);
            SetForegroundWindow(window);
        }
    }
}

fn dark_caption() {
    let title = wide("Rayfish");
    let dark = 1_i32;
    // SAFETY: Both buffers outlive the synchronous calls, and the caption
    // belongs to this app's window. Older Windows versions may reject the
    // optional dark-caption attribute; that does not prevent startup.
    unsafe {
        let window = FindWindowW(null(), title.as_ptr());
        if !window.is_null() {
            let _ = DwmSetWindowAttribute(
                window,
                DWMWA_USE_IMMERSIVE_DARK_MODE as u32,
                (&dark as *const i32).cast(),
                size_of_val(&dark) as u32,
            );
        }
    }
}

fn wide(value: &str) -> Vec<u16> {
    value.encode_utf16().chain(Some(0)).collect()
}

pub(crate) fn show_error(message: &str) {
    let message = wide(message);
    let title = wide("Rayfish");
    // SAFETY: Both strings are terminated, and a null owner is allowed during startup.
    unsafe {
        MessageBoxW(
            null_mut(),
            message.as_ptr(),
            title.as_ptr(),
            MB_OK | MB_ICONERROR,
        );
    }
}

#[cfg(test)]
mod tests {
    use std::mem::zeroed;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::mpsc::{RecvTimeoutError, SyncSender};
    use std::thread::{self, JoinHandle};

    use windows_sys::Win32::Foundation::HWND;
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        CreateWindowExW, DestroyWindow, IsWindowVisible, MSG, PM_REMOVE, PeekMessageW, SW_SHOW,
        ShowWindowAsync, WM_CLOSE,
    };
    use winit::platform::windows::EventLoopBuilderExtWindows;

    use super::*;

    const CLOSE_TEST_TITLE: &str = "Rayfish hidden quit regression";
    const CLOSE_DEADLINE: Duration = Duration::from_secs(30);

    #[test]
    fn tray_and_worker_updates_wake_a_hidden_window() {
        let class = wide("STATIC");
        let title = wide("Rayfish");
        // SAFETY: STATIC is a system window class. The strings and message
        // buffer outlive these calls, and the test destroys the window it owns.
        unsafe {
            let window = CreateWindowExW(
                0,
                class.as_ptr(),
                title.as_ptr(),
                0,
                0,
                0,
                100,
                100,
                null_mut(),
                null_mut(),
                null_mut(),
                null(),
            );
            assert!(!window.is_null());
            assert_eq!(IsWindowVisible(window), 0);
            wake_ui(&UiContext::default());
            let mut message: MSG = zeroed();
            assert_ne!(
                PeekMessageW(&mut message, window, WM_PAINT, WM_PAINT, PM_REMOVE),
                0
            );
            assert_eq!(IsWindowVisible(window), 0);
            assert_ne!(DestroyWindow(window), 0);
        }
    }

    #[derive(Default)]
    struct CloseObservations {
        hidden: AtomicBool,
        close_event: AtomicBool,
        timed_out: AtomicBool,
        thread_panicked: AtomicBool,
    }

    enum ClosePhase {
        Hide,
        Hidden,
        Waiting,
        Closing,
    }

    struct CloseProbe {
        phase: ClosePhase,
        observations: Arc<CloseObservations>,
        hidden: Option<SyncSender<()>>,
        quit: Receiver<()>,
        finished: Option<SyncSender<()>>,
        worker: Option<JoinHandle<()>>,
        watchdog: Option<JoinHandle<()>>,
    }

    impl eframe::App for CloseProbe {
        fn update(&mut self, ctx: &UiContext, _frame: &mut eframe::Frame) {
            match self.phase {
                ClosePhase::Hide => {
                    ctx.send_viewport_cmd(ViewportCommand::Visible(false));
                    self.phase = ClosePhase::Hidden;
                    wake_ui(ctx);
                }
                ClosePhase::Hidden => {
                    let window = close_test_window();
                    assert!(!window.is_null(), "the eframe root window must exist");
                    // SAFETY: The lookup returned the live window owned by this test.
                    assert_eq!(
                        unsafe { IsWindowVisible(window) },
                        0,
                        "the test must exercise a hidden root"
                    );
                    self.observations.hidden.store(true, Ordering::Release);
                    self.hidden.take().unwrap().send(()).unwrap();
                    self.phase = ClosePhase::Waiting;
                }
                ClosePhase::Waiting => {
                    if self.quit.try_recv().is_ok() {
                        self.phase = ClosePhase::Closing;
                        request_close(ctx);
                        return;
                    }
                }
                ClosePhase::Closing => {
                    if ctx.input(|input| input.viewport().close_requested()) {
                        self.observations.close_event.store(true, Ordering::Release);
                    }
                    return;
                }
            }
            eframe::egui::CentralPanel::default().show(ctx, |ui| {
                ui.label("Hidden root quit regression");
            });
        }
    }

    impl Drop for CloseProbe {
        fn drop(&mut self) {
            // Dropping these senders also releases the threads if eframe exits early.
            drop(self.hidden.take());
            drop(self.finished.take());
            for handle in [self.worker.take(), self.watchdog.take()]
                .into_iter()
                .flatten()
            {
                if handle.join().is_err() {
                    self.observations
                        .thread_panicked
                        .store(true, Ordering::Release);
                }
            }
        }
    }

    fn close_test_window() -> HWND {
        let title = wide(CLOSE_TEST_TITLE);
        // SAFETY: The title is terminated and the returned handle is only used with
        // APIs that validate it. The unique name cannot target the installed app.
        unsafe { FindWindowW(null(), title.as_ptr()) }
    }

    #[test]
    fn hidden_root_consumes_the_background_quit_close_event_and_exits() {
        let observations = Arc::new(CloseObservations::default());
        let observed = Arc::clone(&observations);
        let mut options = crate::window::options().unwrap();
        options.viewport = options
            .viewport
            .with_title(CLOSE_TEST_TITLE)
            .with_inner_size([240.0, 120.0]);
        options.run_and_return = true;
        options.event_loop_builder = Some(Box::new(|builder| {
            builder.with_any_thread(true);
        }));
        let result = eframe::run_native(
            CLOSE_TEST_TITLE,
            options,
            Box::new(move |cc| {
                let (hidden, hidden_ready) = sync_channel(1);
                let (quit_sender, quit) = sync_channel(1);
                let ctx = cc.egui_ctx.clone();
                let worker = thread::spawn(move || {
                    if hidden_ready.recv_timeout(CLOSE_DEADLINE).is_ok()
                        && quit_sender.send(()).is_ok()
                    {
                        wake_ui(&ctx);
                    }
                });
                let (finished, done) = sync_channel(1);
                let watchdog_observed = Arc::clone(&observed);
                let watchdog = thread::spawn(move || {
                    if matches!(
                        done.recv_timeout(CLOSE_DEADLINE),
                        Err(RecvTimeoutError::Timeout)
                    ) {
                        watchdog_observed.timed_out.store(true, Ordering::Release);
                        // A broken close sequence must fail the test, not leave its GUI
                        // running. Show and close only the uniquely named test window.
                        let window = close_test_window();
                        if !window.is_null() {
                            // SAFETY: These asynchronous APIs validate the window handle.
                            unsafe {
                                ShowWindowAsync(window, SW_SHOW);
                                PostMessageW(window, WM_CLOSE, 0, 0);
                            }
                        }
                    }
                });
                Ok(Box::new(CloseProbe {
                    phase: ClosePhase::Hide,
                    observations: Arc::clone(&observed),
                    hidden: Some(hidden),
                    quit,
                    finished: Some(finished),
                    worker: Some(worker),
                    watchdog: Some(watchdog),
                }))
            }),
        );
        result.unwrap();
        assert!(
            !observations.timed_out.load(Ordering::Acquire),
            "the hidden eframe root did not exit before its watchdog"
        );
        assert!(!observations.thread_panicked.load(Ordering::Acquire));
        assert!(
            observations.hidden.load(Ordering::Acquire),
            "the root never entered the hidden state"
        );
        assert!(
            observations.close_event.load(Ordering::Acquire),
            "eframe did not consume the quit Close event"
        );
    }
}
