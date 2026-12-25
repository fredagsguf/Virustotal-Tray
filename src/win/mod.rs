//! The window, the tray icon and the message loop.

mod access;
mod draw;
mod http;
mod system;

use crate::api::{self, Downloads, Event, Pipeline, Poller};
use crate::app::{App, Effect, Job, Key, Message, Mods, Page};
use crate::edit::Edit;
use crate::model::unix_now;
use crate::theme::{Color, Theme};
use crate::view::{self, Id, Style};
use accesskit::{Action, ActionData, ActionHandler, ActionRequest, ActivationHandler, TreeUpdate};
use draw::Draw;
use std::cell::RefCell;
use std::sync::mpsc::{Receiver, Sender, channel};
use std::sync::{Arc, Mutex};
use std::time::Instant;
use windows::Wdk::System::SystemServices::RtlGetVersion;
use windows::Win32::Foundation::*;
use windows::Win32::Graphics::Dwm::*;
use windows::Win32::Graphics::Gdi::*;
use windows::Win32::System::Com::{DVASPECT_CONTENT, FORMATETC, IDataObject, TYMED_HGLOBAL};
use windows::Win32::System::DataExchange::COPYDATASTRUCT;
use windows::Win32::System::LibraryLoader::{GetModuleHandleW, GetProcAddress, LOAD_LIBRARY_SEARCH_SYSTEM32, LoadLibraryExW};
use windows::Win32::System::Ole::*;
use windows::Win32::System::SystemInformation::OSVERSIONINFOW;
use windows::Win32::System::SystemServices::MODIFIERKEYS_FLAGS;
use windows::Win32::System::Threading::CreateMutexW;
use windows::Win32::UI::Controls::{LIM_LARGE, LIM_SMALL, LoadIconMetric, MARGINS, WM_MOUSELEAVE};
use windows::Win32::UI::HiDpi::{GetDpiForWindow, GetSystemMetricsForDpi};
use windows::Win32::UI::Input::KeyboardAndMouse::*;
use windows::Win32::UI::Shell::*;
use windows::Win32::UI::WindowsAndMessaging::*;
use windows::core::{HSTRING, PCSTR, PCWSTR, Ref, Result, implement, w};

const CLASS: PCWSTR = w!("VirusTotalTray.Window");
const WM_TRAY: u32 = WM_APP + 1;
/// A worker or the Downloads watcher has something in the channel.
const WM_EVENT: u32 = WM_APP + 2;
/// `lparam` is a boxed list of paths.
const WM_FILES: u32 = WM_APP + 3;
/// `lparam` is a boxed request from a screen reader.
const WM_ACTION: u32 = WM_APP + 4;
const WM_FIRST_RUN: u32 = WM_APP + 5;
/// Enter on the focused tray icon. Missing from the `windows` crate.
const NIN_KEYSELECT: u32 = NIN_SELECT + 1;
const COPYDATA_FILES: usize = 0x5654;

const TIMER_ANIMATE: usize = 1;
const TIMER_CARET: usize = 2;
const TIMER_POLL: usize = 3;
const TIMER_DOWNLOADS: usize = 4;
const TIMER_AGE: usize = 5;

const MENU_OPEN: usize = 1;
const MENU_FILE: usize = 2;
const MENU_LOOKUP: usize = 3;
const MENU_COPIED: usize = 4;
const MENU_SETTINGS: usize = 5;
const MENU_STARTUP: usize = 6;
const MENU_QUIT: usize = 7;
const MENU_REPORT: usize = 8;
const MENU_RESCAN: usize = 9;
const MENU_COPY: usize = 10;

const WM_POPUPSYSTEMMENU: u32 = 0x0313;

enum Incoming {
    Event(Event),
    Download(String),
}

struct Window {
    hwnd: HWND,
    app: App,
    draw: Draw,
    theme: Theme,
    clear: Color,
    scale: f32,
    /// Client area in pixels.
    size: (i32, i32),
    placed: bool,
    active: bool,
    caret_on: bool,
    /// The key press that moved the focus must not also type a letter.
    eat_char: bool,
    high_surrogate: Option<u16>,
    tracking: bool,
    /// The same, for the title bar buttons.
    title_tracking: bool,
    started: Instant,
    animations: bool,
    timers: [Option<u32>; 6],
    api_key: Arc<Mutex<String>>,
    files: Sender<Job>,
    lookups: Sender<Job>,
    incoming: Receiver<Incoming>,
    outgoing: Sender<Incoming>,
    poller: Poller,
    downloads: Downloads,
    watcher: Option<system::Watcher>,
    access: accesskit_windows::Adapter,
    access_events: Vec<accesskit_windows::QueuedEvents>,
    icon: HICON,
    tooltip: String,
    /// The scan the last notification was about.
    notified: String,
    taskbar_created: u32,
}

thread_local! {
    static WINDOW: RefCell<Option<Window>> = const { RefCell::new(None) };
}

/// Runs `f` on the window state. Returns `None` before it exists, and when Windows calls back
/// in while the state is in use; such messages get default handling.
fn with<R>(f: impl FnOnce(&mut Window) -> R) -> Option<R> {
    WINDOW.with(|cell| cell.try_borrow_mut().ok()?.as_mut().map(f))
}

pub fn run() {
    if let Err(error) = start() {
        system::log(&format!("start: {error}"));
        system::message(&format!("VirusTotal Tray could not start.\n\n{}", error.message()));
    }
}

fn start() -> Result<()> {
    let arguments: Vec<String> = std::env::args_os().skip(1).map(|a| a.to_string_lossy().into_owned()).collect();
    let in_tray = arguments.iter().any(|a| a == "--tray");
    let paths: Vec<String> = arguments
        .iter()
        .filter(|a| *a != "--tray")
        .filter_map(|a| std::path::absolute(a).ok())
        .map(|p| p.to_string_lossy().into_owned())
        .collect();
    unsafe {
        // Version 1 uses the same name, so the two never run side by side.
        let _mutex = CreateMutexW(None, false, w!("Local\\VirusTotalTray"))?;
        if GetLastError() == ERROR_ALREADY_EXISTS {
            hand_over(&paths);
            return Ok(());
        }
        _ = SetCurrentProcessExplicitAppUserModelID(w!("VirusTotalTray.Panel"));
        OleInitialize(None)?;
        system::adopt_old_folders();
        system::refresh_startup();
        system::remove_leftovers();
        allow_dark_menus();
        let hwnd = create_window()?;
        let ready = with(|w| w.app.key_set).unwrap_or(false);
        if !paths.is_empty() {
            post_files(hwnd, paths);
        } else if !in_tray || !ready {
            _ = PostMessageW(Some(hwnd), WM_FIRST_RUN, WPARAM(usize::from(in_tray)), LPARAM(0));
        }
        let mut message = MSG::default();
        while GetMessageW(&mut message, None, 0, 0).0 > 0 {
            _ = TranslateMessage(&message);
            DispatchMessageW(&message);
        }
        OleUninitialize();
    }
    Ok(())
}

/// Gives the paths to the instance that is already running, or asks it to open.
unsafe fn hand_over(paths: &[String]) {
    unsafe {
        // It may still be starting.
        let running = (0..15).find_map(|attempt| {
            if attempt > 0 {
                std::thread::sleep(std::time::Duration::from_millis(200));
            }
            FindWindowW(CLASS, PCWSTR::null()).ok()
        });
        let Some(hwnd) = running else {
            return system::message(
                "An older version of VirusTotal Tray is running. Quit it from its tray icon, then start this one again.",
            );
        };
        let mut process = 0;
        GetWindowThreadProcessId(hwnd, Some(&mut process));
        _ = AllowSetForegroundWindow(process);
        let text: Vec<u16> = paths.join("\n").encode_utf16().collect();
        let data = COPYDATASTRUCT { dwData: COPYDATA_FILES, cbData: text.len() as u32 * 2, lpData: text.as_ptr() as _ };
        SendMessageW(hwnd, WM_COPYDATA, None, Some(LPARAM(&raw const data as isize)));
    }
}

fn windows_build() -> u32 {
    let mut version = OSVERSIONINFOW { dwOSVersionInfoSize: size_of::<OSVERSIONINFOW>() as u32, ..Default::default() };
    _ = unsafe { RtlGetVersion(&mut version) };
    version.dwBuildNumber
}

/// Lets the tray menu follow dark mode. Windows has no documented call for this; Explorer and
/// many other programs use this one, which has kept its ordinal since Windows 10 1903.
fn allow_dark_menus() {
    if windows_build() < 18362 {
        return;
    }
    unsafe {
        let Ok(library) = LoadLibraryExW(w!("uxtheme.dll"), None, LOAD_LIBRARY_SEARCH_SYSTEM32) else { return };
        if let Some(function) = GetProcAddress(library, PCSTR(135 as *const u8)) {
            let set_preferred_app_mode: extern "system" fn(i32) -> i32 = std::mem::transmute(function);
            const ALLOW_DARK: i32 = 1;
            set_preferred_app_mode(ALLOW_DARK);
        }
    }
}

unsafe fn create_window() -> Result<HWND> {
    unsafe {
        let instance: HINSTANCE = GetModuleHandleW(None)?.into();
        // Resource 1 is the owl.
        let resource = PCWSTR(std::ptr::without_provenance(1));
        let icon = LoadIconMetric(Some(instance), resource, LIM_SMALL)?;
        let class = WNDCLASSEXW {
            cbSize: size_of::<WNDCLASSEXW>() as u32,
            style: CS_DBLCLKS,
            lpfnWndProc: Some(window_proc),
            hInstance: instance,
            hIcon: LoadIconMetric(Some(instance), resource, LIM_LARGE)?,
            hIconSm: icon,
            hCursor: LoadCursorW(None, IDC_ARROW)?,
            lpszClassName: CLASS,
            ..Default::default()
        };
        RegisterClassExW(&class);
        let (x, y) = (CW_USEDEFAULT, CW_USEDEFAULT);
        // With a system menu, Windows would draw its own title bar buttons on the Mica backdrop,
        // behind the ones in the scene.
        let style = WS_OVERLAPPEDWINDOW & !WS_SYSMENU;
        let hwnd =
            CreateWindowExW(Default::default(), CLASS, w!("VirusTotal Tray"), style, x, y, 440, 700, None, None, Some(instance), None)?;

        let mut app = App::new();
        app.settings = system::load_settings();
        app.load(system::load_history());
        app.startup = system::startup_enabled();
        let api_key = Arc::new(Mutex::new(load_key(&mut app)));
        app.key_set = !api_key.lock().unwrap().is_empty();

        let (outgoing, incoming) = channel();
        let files = worker(hwnd, &api_key, &outgoing);
        let lookups = worker(hwnd, &api_key, &outgoing);
        let (theme, _) = system::system_theme();
        let window = Window {
            hwnd,
            app,
            draw: Draw::new()?,
            clear: theme.background,
            theme,
            scale: GetDpiForWindow(hwnd) as f32 / 96.0,
            size: (0, 0),
            placed: false,
            active: false,
            caret_on: true,
            eat_char: false,
            high_surrogate: None,
            tracking: false,
            title_tracking: false,
            started: Instant::now(),
            animations: system::animations_enabled(),
            timers: [None; 6],
            api_key,
            files,
            lookups,
            incoming,
            outgoing,
            poller: Poller::default(),
            downloads: Downloads::default(),
            watcher: None,
            access: accesskit_windows::Adapter::new(accesskit_windows::HWND(hwnd.0), false, Actions(hwnd.0 as isize)),
            access_events: Vec::new(),
            icon,
            tooltip: String::new(),
            notified: String::new(),
            taskbar_created: RegisterWindowMessageW(w!("TaskbarCreated")),
        };
        WINDOW.with(|cell| *cell.borrow_mut() = Some(window));
        let drop_target: IDropTarget = DropTarget.into();
        RegisterDragDrop(hwnd, &drop_target)?;
        with(Window::apply_theme);
        // Asks for the borders again, now that the title bar is ours.
        let flags = SWP_FRAMECHANGED | SWP_NOMOVE | SWP_NOSIZE | SWP_NOZORDER | SWP_NOACTIVATE;
        SetWindowPos(hwnd, None, 0, 0, 0, 0, flags)?;
        with(Window::add_tray_icon);
        with(Window::sync_watcher);
        after();
        Ok(hwnd)
    }
}

/// Opens the saved key. Keys that older versions stored differently are saved again.
fn load_key(app: &mut App) -> String {
    let (key, again) = if !app.settings.api_key_protected.is_empty() {
        match system::unprotect_key(&app.settings.api_key_protected) {
            Some(found) => found,
            None => {
                system::log("settings: the saved API key could not be decrypted for this Windows user");
                app.notice = "The saved API key could not be opened for this Windows user. Enter it again.".into();
                return String::new();
            }
        }
    } else {
        (app.settings.api_key.trim().to_string(), true)
    };
    if !valid_key(&key) {
        return String::new();
    }
    if again && let Ok(text) = system::protect_key(&key) {
        app.settings.api_key_protected = text;
        if let Err(error) = system::save_settings(&app.settings) {
            system::log(&format!("settings: {error}"));
        }
    }
    key
}

/// The key goes into a request header, so nothing but letters and digits may pass.
fn valid_key(key: &str) -> bool {
    (16..=256).contains(&key.len()) && key.bytes().all(|b| b.is_ascii_alphanumeric())
}

fn api_base() -> String {
    #[cfg(feature = "dev")]
    if let Ok(base) = std::env::var("VT_TRAY_API") {
        return base;
    }
    "https://www.virustotal.com/api/v3".into()
}

/// A thread that runs jobs in order. Files and lookups have one each, so checking a URL does
/// not wait for a large upload.
fn worker(hwnd: HWND, key: &Arc<Mutex<String>>, outgoing: &Sender<Incoming>) -> Sender<Job> {
    let (sender, jobs) = channel();
    let (hwnd, key, outgoing) = (hwnd.0 as isize, key.clone(), outgoing.clone());
    std::thread::spawn(move || {
        let emit = |event| tell(hwnd, &outgoing, Incoming::Event(event));
        let mut client = None;
        let base = api_base();
        while let Ok(job) = jobs.recv() {
            if client.is_none() {
                client = http::Client::new(key.clone()).inspect_err(|e| system::log(&e.to_string())).ok();
            }
            let is_file = matches!(job, Job::File(_));
            if let Some(http) = &client {
                let pipeline = Pipeline { http, base: &base, emit: &emit };
                match job {
                    Job::File(scan) => pipeline.file(scan),
                    Job::Indicator(scan) => pipeline.indicator(scan),
                    Job::Rescan(scan) => pipeline.rescan(scan),
                    Job::Poll(scan) => {
                        if let Err(error) = pipeline.poll(scan) {
                            system::log(&format!("poll: {error}"));
                        }
                    }
                }
            }
            if is_file {
                emit(Event::JobDone);
            }
        }
    });
    sender
}

fn tell(hwnd: isize, outgoing: &Sender<Incoming>, incoming: Incoming) {
    if outgoing.send(incoming).is_ok() {
        _ = unsafe { PostMessageW(Some(HWND(hwnd as _)), WM_EVENT, WPARAM(0), LPARAM(0)) };
    }
}

unsafe fn post_files(hwnd: HWND, paths: Vec<String>) {
    let paths = Box::into_raw(Box::new(paths));
    unsafe {
        if PostMessageW(Some(hwnd), WM_FILES, WPARAM(0), LPARAM(paths as isize)).is_err() {
            drop(Box::from_raw(paths));
        }
    }
}

// ---- screen readers ----

struct Actions(isize);

impl ActionHandler for Actions {
    fn do_action(&mut self, request: ActionRequest) {
        // This can be another thread, or this one in the middle of something.
        let request = Box::into_raw(Box::new(request));
        unsafe {
            if PostMessageW(Some(HWND(self.0 as _)), WM_ACTION, WPARAM(0), LPARAM(request as isize)).is_err() {
                drop(Box::from_raw(request));
            }
        }
    }
}

struct FirstTree(Option<TreeUpdate>);

impl ActivationHandler for FirstTree {
    fn request_initial_tree(&mut self) -> Option<TreeUpdate> {
        self.0.take()
    }
}

// ---- drag and drop ----

#[implement(IDropTarget)]
struct DropTarget;

const FILES: FORMATETC = FORMATETC {
    cfFormat: 15, // CF_HDROP
    ptd: std::ptr::null_mut(),
    dwAspect: DVASPECT_CONTENT.0,
    lindex: -1,
    tymed: TYMED_HGLOBAL.0 as u32,
};

fn drop_highlight(on: bool) {
    with(|w| w.app.drop_target = on);
    after();
}

impl IDropTarget_Impl for DropTarget_Impl {
    fn DragEnter(&self, data: Ref<IDataObject>, _: MODIFIERKEYS_FLAGS, _: &POINTL, effect: *mut DROPEFFECT) -> Result<()> {
        let files = data.as_ref().is_some_and(|d| unsafe { d.QueryGetData(&FILES) }.is_ok());
        drop_highlight(files);
        unsafe { *effect = if files { DROPEFFECT_COPY } else { DROPEFFECT_NONE } };
        Ok(())
    }

    fn DragOver(&self, _: MODIFIERKEYS_FLAGS, _: &POINTL, effect: *mut DROPEFFECT) -> Result<()> {
        let files = with(|w| w.app.drop_target).unwrap_or(false);
        unsafe { *effect = if files { DROPEFFECT_COPY } else { DROPEFFECT_NONE } };
        Ok(())
    }

    fn DragLeave(&self) -> Result<()> {
        drop_highlight(false);
        Ok(())
    }

    fn Drop(&self, data: Ref<IDataObject>, _: MODIFIERKEYS_FLAGS, _: &POINTL, effect: *mut DROPEFFECT) -> Result<()> {
        drop_highlight(false);
        unsafe {
            *effect = DROPEFFECT_NONE;
            if let Some(data) = data.as_ref() {
                let mut medium = data.GetData(&FILES)?;
                let paths = system::dropped(HDROP(medium.u.hGlobal.0));
                ReleaseStgMedium(&mut medium);
                *effect = DROPEFFECT_COPY;
                // Later, so Explorer does not hang while a question is on screen.
                if let Some(hwnd) = with(|w| w.hwnd) {
                    post_files(hwnd, paths);
                }
            }
        }
        Ok(())
    }
}

// ---- state ----

impl Window {
    fn apply_theme(&mut self) {
        let (theme, contrast) = system::system_theme();
        let build = windows_build();
        let set = |attribute, value: u32| unsafe { DwmSetWindowAttribute(self.hwnd, attribute, (&raw const value).cast(), 4).is_ok() };
        set(DWMWA_USE_IMMERSIVE_DARK_MODE, u32::from(theme.dark && !contrast));
        // Windows 11 22H2 and later can draw the window on Mica, as its own apps do.
        let backdrop = if contrast { DWMSBT_NONE } else { DWMSBT_MAINWINDOW };
        let mica = build >= 22621 && set(DWMWA_SYSTEMBACKDROP_TYPE, backdrop.0 as u32) && !contrast;
        // Without Mica one row is enough to keep the shadow and the top border.
        let edge = if mica { -1 } else { 0 };
        let top = if mica { -1 } else { 1 };
        let margins = MARGINS { cxLeftWidth: edge, cxRightWidth: edge, cyTopHeight: top, cyBottomHeight: edge };
        let mica = unsafe { DwmExtendFrameIntoClientArea(self.hwnd, &margins) }.is_ok() && mica;
        self.clear = if mica { Color(0) } else { theme.background };
        self.theme = theme;
        self.animations = system::animations_enabled();
    }

    fn visible(&self) -> bool {
        unsafe { IsWindowVisible(self.hwnd).as_bool() && !IsIconic(self.hwnd).as_bool() }
    }

    /// Rebuilds the scene after any change and sets up the timers it needs.
    fn refresh(&mut self) {
        let visible = self.visible();
        if visible {
            let (w, h) = (self.size.0 as f32 / self.scale, self.size.1 as f32 / self.scale);
            // The second pass uses scroll offsets clamped by the first.
            let (scene, scroll) = view::build(&self.app, &self.theme, &mut self.draw, w, h, self.active);
            self.app.scene = scene;
            self.app.scroll = scroll;
            let app = &self.app;
            let update = || access::tree(&app.scene, app.focus, self.scale, &app.lookup.text);
            self.access_events.extend(self.access.update_if_active(update));
            unsafe { _ = InvalidateRect(Some(self.hwnd), None, false) };
        }
        self.sync_timers(visible);
        self.sync_tooltip();
    }

    fn sync_timers(&mut self, visible: bool) {
        let blink = unsafe { GetCaretBlinkTime() };
        let animate = visible && self.animations && self.app.scene.animated().is_some();
        let caret = visible && self.app.scene.caret.is_some() && blink != u32::MAX;
        let wanted = [
            (TIMER_ANIMATE, animate, 33),
            (TIMER_CARET, caret, blink),
            (TIMER_POLL, self.app.scans.iter().any(api::polls), Poller::EVERY.as_millis() as u32),
            (TIMER_DOWNLOADS, self.downloads.waiting(), 1000),
            // Keeps "5m ago" true.
            (TIMER_AGE, visible, 60_000),
        ];
        for (id, on, every) in wanted {
            let every = on.then_some(every);
            if self.timers[id] != every {
                self.timers[id] = every;
                unsafe {
                    match every {
                        Some(every) => _ = SetTimer(Some(self.hwnd), id, every, None),
                        None => _ = KillTimer(Some(self.hwnd), id),
                    }
                }
            }
        }
    }

    fn timer(&mut self, id: usize) -> bool {
        match id {
            TIMER_ANIMATE => {
                if let Some(rect) = self.app.scene.animated() {
                    self.invalidate(rect);
                }
                false
            }
            TIMER_CARET => {
                self.caret_on ^= true;
                if let Some(rect) = self.app.scene.caret {
                    self.invalidate(rect);
                }
                false
            }
            TIMER_POLL => {
                self.app.expire_rescans(unix_now());
                if self.app.key_set
                    && let Some(scan) = self.poller.next(Instant::now(), &self.app.scans)
                {
                    _ = self.lookups.send(Job::Poll(scan.clone()));
                }
                true
            }
            // The rest is a job for `settle_downloads`, which may ask a question.
            TIMER_DOWNLOADS => false,
            _ => true,
        }
    }

    fn invalidate(&self, rect: view::Rect) {
        let k = self.scale;
        let area = RECT {
            left: (rect.x * k).floor() as i32 - 1,
            top: (rect.y * k).floor() as i32 - 1,
            right: (rect.right() * k).ceil() as i32 + 1,
            bottom: (rect.bottom() * k).ceil() as i32 + 1,
        };
        unsafe { _ = InvalidateRect(Some(self.hwnd), Some(&area), false) };
    }

    fn paint(&mut self, dc: HDC, dirty: RECT) {
        let time = if self.animations { self.started.elapsed().as_secs_f32() } else { 0.8 };
        let Window { draw, app, theme, .. } = self;
        let painted = draw.paint(dc, self.size, self.scale, dirty, &app.scene, theme, self.clear, time, self.caret_on);
        if let Err(error) = painted {
            system::log(&format!("paint: {error}"));
        }
    }

    // ---- tray icon ----

    fn tray_data(&self) -> NOTIFYICONDATAW {
        NOTIFYICONDATAW { cbSize: size_of::<NOTIFYICONDATAW>() as u32, hWnd: self.hwnd, uID: 1, ..Default::default() }
    }

    fn add_tray_icon(&mut self) {
        let mut data = self.tray_data();
        data.uFlags = NIF_MESSAGE | NIF_ICON | NIF_TIP | NIF_SHOWTIP;
        data.uCallbackMessage = WM_TRAY;
        data.hIcon = self.icon;
        self.tooltip = self.app.tooltip();
        fill(&mut data.szTip, &self.tooltip);
        data.Anonymous.uVersion = NOTIFYICON_VERSION_4;
        unsafe {
            _ = Shell_NotifyIconW(NIM_ADD, &data);
            _ = Shell_NotifyIconW(NIM_SETVERSION, &data);
        }
    }

    fn sync_tooltip(&mut self) {
        let text = self.app.tooltip();
        if text != self.tooltip {
            let mut data = self.tray_data();
            data.uFlags = NIF_TIP | NIF_SHOWTIP;
            fill(&mut data.szTip, &text);
            unsafe { _ = Shell_NotifyIconW(NIM_MODIFY, &data) };
            self.tooltip = text;
        }
    }

    fn notify(&mut self, message: Message) {
        let mut data = self.tray_data();
        data.uFlags = NIF_INFO;
        let (text, icon) = match message {
            Message::Info(text) => (text, NIIF_INFO),
            Message::Warning { text, scan } => {
                self.notified = scan;
                (text, NIIF_WARNING)
            }
        };
        fill(&mut data.szInfoTitle, "VirusTotal Tray");
        fill(&mut data.szInfo, &text);
        data.dwInfoFlags = icon | NIIF_RESPECT_QUIET_TIME;
        unsafe { _ = Shell_NotifyIconW(NIM_MODIFY, &data) };
    }

    // ---- Downloads ----

    fn sync_watcher(&mut self) {
        if !self.app.settings.watch_downloads {
            self.watcher = None;
            self.downloads.clear();
        } else if self.watcher.is_none() {
            let (hwnd, outgoing) = (self.hwnd.0 as isize, self.outgoing.clone());
            match system::Watcher::downloads(move |path| tell(hwnd, &outgoing, Incoming::Download(path))) {
                Ok(watcher) => self.watcher = Some(watcher),
                Err(error) => self.app.notice = error,
            }
        }
    }

    fn receive(&mut self) {
        while let Ok(incoming) = self.incoming.try_recv() {
            match incoming {
                Incoming::Event(event) => self.app.event(event),
                Incoming::Download(path) => self.downloads.add(path),
            }
        }
    }

    fn mouse(&mut self, lparam: LPARAM) -> (f32, f32) {
        let (x, y) = point(lparam);
        (x as f32 / self.scale, y as f32 / self.scale)
    }

    fn save_key(&mut self, key: String) {
        if !valid_key(&key) {
            self.app.notice = "That does not look like an API key. Copy it again from your VirusTotal account.".into();
            return;
        }
        let saved = system::protect_key(&key).map_err(|e| e.message()).and_then(|text| {
            self.app.settings.api_key_protected = text;
            system::save_settings(&self.app.settings).map_err(|e| e.to_string())
        });
        match saved {
            Ok(()) => {
                *self.api_key.lock().unwrap() = key;
                self.app.key_saved();
            }
            Err(error) => self.app.notice = format!("The API key could not be saved. {error}"),
        }
    }
}

fn fill<const N: usize>(target: &mut [u16; N], text: &str) {
    let mut at = 0;
    for c in text.chars() {
        if at + c.len_utf16() >= N {
            break;
        }
        at += c.encode_utf16(&mut target[at..]).len();
    }
}

fn point(lparam: LPARAM) -> (i32, i32) {
    (lparam.0 as i16 as i32, (lparam.0 >> 16) as i16 as i32)
}

fn mods() -> Mods {
    let down = |key: VIRTUAL_KEY| unsafe { GetKeyState(key.0 as i32) } < 0;
    // AltGr arrives as Ctrl+Alt and types characters such as @.
    Mods { ctrl: down(VK_CONTROL) && !down(VK_MENU), shift: down(VK_SHIFT) }
}

fn key(code: WPARAM) -> Option<Key> {
    Some(match VIRTUAL_KEY(code.0 as u16) {
        VK_TAB => Key::Tab,
        VK_RETURN => Key::Enter,
        VK_SPACE => Key::Space,
        VK_ESCAPE => Key::Escape,
        VK_LEFT => Key::Left,
        VK_RIGHT => Key::Right,
        VK_UP => Key::Up,
        VK_DOWN => Key::Down,
        VK_HOME => Key::Home,
        VK_END => Key::End,
        VK_PRIOR => Key::PageUp,
        VK_NEXT => Key::PageDown,
        VK_BACK => Key::Backspace,
        VK_DELETE => Key::Delete,
        VIRTUAL_KEY(letter @ 0x41..=0x5A) => Key::Char((letter as u8).to_ascii_lowercase() as char),
        _ => return None,
    })
}

// ---- what happens after a message ----

/// Carries out the effects a message caused, then redraws. The state is not borrowed while a
/// dialog, a menu or anything else that sends messages runs.
fn after() {
    loop {
        let effects = with(|w| w.app.take_effects()).unwrap_or_default();
        if effects.is_empty() {
            break;
        }
        for effect in effects {
            perform(effect);
        }
    }
    let events = with(|w| {
        w.refresh();
        std::mem::take(&mut w.access_events)
    });
    for event in events.into_iter().flatten() {
        event.raise();
    }
}

fn perform(effect: Effect) {
    let Some(hwnd) = with(|w| w.hwnd) else { return };
    match effect {
        Effect::PickFiles => add_files(system::pick_files(hwnd), false),
        Effect::PasteFiles => {
            let files = system::paste_files(hwnd);
            if !files.is_empty() {
                add_files(files, false);
            } else if let Some(text) = system::paste_text(hwnd) {
                with(|w| w.app.paste(&text));
            }
        }
        Effect::Paste => {
            if let Some(text) = system::paste_text(hwnd) {
                with(|w| w.app.paste(&text));
            }
        }
        Effect::Copy(text) => system::copy_text(hwnd, &text),
        Effect::OpenUrl(url) => http::open_url(&url),
        Effect::SaveKey(key) => _ = with(|w| w.save_key(key)),
        Effect::SaveSettings => {
            with(|w| {
                if let Err(error) = system::save_settings(&w.app.settings) {
                    w.app.notice = format!("The settings could not be saved. {error}");
                }
                w.sync_watcher();
            });
        }
        Effect::SaveHistory => _ = with(|w| system::save_history(&w.app.scans)),
        Effect::SetStartup(on) => {
            let result = system::set_startup(on);
            with(|w| {
                w.app.startup = system::startup_enabled();
                if let Err(error) = result {
                    w.app.notice = format!("Start with Windows could not be changed. {error}");
                }
            });
        }
        Effect::Run(job) => {
            with(|w| _ = if matches!(job, Job::File(_)) { &w.files } else { &w.lookups }.send(job));
        }
        Effect::Notify(message) => _ = with(|w| w.notify(message)),
        Effect::Minimize => system_command(hwnd, SC_MINIMIZE),
        Effect::Maximize => system_command(hwnd, if unsafe { IsZoomed(hwnd) }.as_bool() { SC_RESTORE } else { SC_MAXIMIZE }),
        Effect::Hide => hide(hwnd),
        Effect::Menu(x, y) => row_menu(hwnd, x, y),
    }
}

fn add_files(paths: Vec<String>, watched: bool) {
    if paths.is_empty() {
        return;
    }
    // Ask first, with the state free: the question runs its own message loop.
    let Some(hwnd) = with(|w| w.hwnd) else { return };
    let large = |path: &String| system::file_size(path).is_some_and(|s| s > api::ASK_ABOVE && s <= api::MAX_FILE);
    let paths: Vec<String> =
        paths.into_iter().filter(|path| !large(path) || system::confirm_large(hwnd, path.rsplit('\\').next().unwrap_or(path))).collect();
    let known = paths.iter().any(|path| system::file_size(path).is_some());
    with(|w| {
        w.app.add_files(paths, watched, system::file_size, |_| true);
        if !known && !watched {
            w.notify(Message::Info("There are no files to scan. Folders are not supported.".into()));
        }
    });
}

fn show(hwnd: HWND) {
    let place = with(|w| !std::mem::replace(&mut w.placed, true)).unwrap_or(false);
    unsafe {
        if place {
            place_window(hwnd);
        }
        _ = ShowWindow(hwnd, if IsIconic(hwnd).as_bool() { SW_RESTORE } else { SW_SHOW });
        _ = SetForegroundWindow(hwnd);
    }
}

/// Bottom right, just above the tray, on the screen with the pointer.
unsafe fn place_window(hwnd: HWND) {
    unsafe {
        let mut pointer = POINT::default();
        _ = GetCursorPos(&mut pointer);
        let mut screen = MONITORINFO { cbSize: size_of::<MONITORINFO>() as u32, ..Default::default() };
        _ = GetMonitorInfoW(MonitorFromPoint(pointer, MONITOR_DEFAULTTOPRIMARY), &mut screen);
        let area = screen.rcWork;
        // Move there first: the DPI of that screen decides the size.
        let flags = SWP_NOACTIVATE | SWP_NOZORDER;
        _ = SetWindowPos(hwnd, None, area.left, area.top, 0, 0, flags | SWP_NOSIZE);
        let k = GetDpiForWindow(hwnd) as f32 / 96.0;
        let margin = (12.0 * k) as i32;
        let w = ((436.0 * k) as i32).min(area.right - area.left - 2 * margin);
        let h = ((720.0 * k) as i32).min(area.bottom - area.top - 2 * margin);
        _ = SetWindowPos(hwnd, None, area.right - w - margin, area.bottom - h - margin, w, h, flags);
    }
}

fn hide(hwnd: HWND) {
    unsafe { _ = ShowWindow(hwnd, SW_HIDE) };
    // Hidden is the normal state of a tray app, so give the memory back.
    with(|w| {
        w.draw.release();
        w.app.scene = Default::default();
        w.app.hover = None;
        if w.app.page == Page::Settings {
            w.app.key.clear();
        }
    });
}

struct Menu(HMENU);

impl Menu {
    fn new() -> Result<Self> {
        unsafe { CreatePopupMenu() }.map(Menu)
    }

    fn add(&self, id: usize, text: &str, flags: MENU_ITEM_FLAGS) {
        _ = unsafe { AppendMenuW(self.0, MF_STRING | flags, id, &HSTRING::from(text)) };
    }

    fn line(&self) {
        _ = unsafe { AppendMenuW(self.0, MF_SEPARATOR, 0, PCWSTR::null()) };
    }

    fn show(&self, hwnd: HWND, x: i32, y: i32) -> usize {
        unsafe {
            // Without this the menu stays open when the user clicks elsewhere.
            _ = SetForegroundWindow(hwnd);
            let flags = TPM_RETURNCMD | TPM_RIGHTBUTTON | TPM_NONOTIFY;
            let picked = TrackPopupMenuEx(self.0, flags.0, x, y, hwnd, None).0;
            _ = PostMessageW(Some(hwnd), WM_NULL, WPARAM(0), LPARAM(0));
            picked as usize
        }
    }
}

impl Drop for Menu {
    fn drop(&mut self) {
        _ = unsafe { DestroyMenu(self.0) };
    }
}

fn tray_menu(hwnd: HWND, x: i32, y: i32) {
    let Ok(menu) = Menu::new() else { return };
    let startup = system::startup_enabled();
    menu.add(MENU_OPEN, "&Open", MF_ENABLED);
    menu.add(MENU_FILE, "Scan &file…", MF_ENABLED);
    menu.add(MENU_LOOKUP, "Scan &URL or IP", MF_ENABLED);
    menu.add(MENU_COPIED, "Scan &copied files", MF_ENABLED);
    menu.line();
    menu.add(MENU_SETTINGS, "&Settings", MF_ENABLED);
    menu.add(MENU_STARTUP, "Start with &Windows", if startup { MF_CHECKED } else { MF_UNCHECKED });
    menu.line();
    menu.add(MENU_QUIT, "&Quit", MF_ENABLED);
    _ = unsafe { SetMenuDefaultItem(menu.0, MENU_OPEN as u32, 0) };
    match menu.show(hwnd, x, y) {
        MENU_OPEN => show(hwnd),
        MENU_FILE => {
            show(hwnd);
            with(|w| w.app.activate(Id::File));
        }
        MENU_LOOKUP => {
            show(hwnd);
            with(|w| {
                w.app.page = Page::Scans;
                w.app.set_focus(Id::Lookup);
            });
        }
        MENU_COPIED => {
            let files = system::paste_files(hwnd);
            if files.is_empty() {
                with(|w| w.notify(Message::Info("Copy files in File Explorer, then try again.".into())));
            } else {
                show(hwnd);
                add_files(files, false);
            }
        }
        MENU_SETTINGS => {
            show(hwnd);
            with(|w| w.app.activate(Id::Settings));
        }
        MENU_STARTUP => perform(Effect::SetStartup(!startup)),
        MENU_QUIT => _ = unsafe { DestroyWindow(hwnd) },
        _ => {}
    }
}

fn row_menu(hwnd: HWND, x: f32, y: f32) {
    // The scene must show the row's own buttons before the menu copies them.
    after();
    let Some((items, scale)) = with(|w| {
        let offered = [(Id::Open, MENU_REPORT), (Id::Rescan, MENU_RESCAN), (Id::Copy, MENU_COPY)];
        let label = |id| w.app.scene.widget(id).map(|b| b.label.clone());
        let items: Vec<_> = offered.into_iter().filter_map(|(id, command)| Some((id, command, label(id)?))).collect();
        (items, w.scale)
    }) else {
        return;
    };
    let Ok(menu) = Menu::new() else { return };
    for (_, command, label) in &items {
        menu.add(*command, label, MF_ENABLED);
    }
    let mut at = POINT { x: (x * scale) as i32, y: (y * scale) as i32 };
    unsafe { _ = ClientToScreen(hwnd, &mut at) };
    let picked = menu.show(hwnd, at.x, at.y);
    if let Some((id, ..)) = items.iter().find(|(_, command, _)| *command == picked) {
        with(|w| w.app.activate(*id));
    }
}

// ---- title bar ----

fn system_command(hwnd: HWND, command: u32) {
    _ = unsafe { PostMessageW(Some(hwnd), WM_SYSCOMMAND, WPARAM(command as usize), LPARAM(0)) };
}

/// The menu that Windows shows for a title bar.
fn window_menu(hwnd: HWND, x: i32, y: i32) {
    let Ok(menu) = Menu::new() else { return };
    let zoomed = unsafe { IsZoomed(hwnd) }.as_bool();
    let when = |on| if on { MF_ENABLED } else { MF_GRAYED };
    menu.add(SC_RESTORE as usize, "&Restore", when(zoomed));
    menu.add(SC_MOVE as usize, "&Move", when(!zoomed));
    menu.add(SC_SIZE as usize, "&Size", when(!zoomed));
    menu.add(SC_MINIMIZE as usize, "Mi&nimize", MF_ENABLED);
    menu.add(SC_MAXIMIZE as usize, "Ma&ximize", when(!zoomed));
    menu.line();
    menu.add(SC_CLOSE as usize, "&Close\tAlt+F4", MF_ENABLED);
    let picked = menu.show(hwnd, x, y);
    if picked != 0 {
        system_command(hwnd, picked as u32);
    }
}

/// How far a maximized window reaches past the edge of the screen; also the resize border.
fn frame_width(hwnd: HWND) -> i32 {
    unsafe {
        let dpi = GetDpiForWindow(hwnd);
        GetSystemMetricsForDpi(SM_CYSIZEFRAME, dpi) + GetSystemMetricsForDpi(SM_CXPADDEDBORDER, dpi)
    }
}

/// Gives the space of the standard title bar to the window contents. The other borders stay, so
/// Windows still handles the shadow, the rounded corners, resizing and snapping.
///
/// Works on a copy: no reference may exist while `default` lets Windows write to the rectangle.
unsafe fn remove_title_bar(hwnd: HWND, sizes: *mut NCCALCSIZE_PARAMS, default: impl FnOnce()) {
    let area = unsafe { &raw mut (*sizes).rgrc[0] };
    let top = unsafe { area.read() }.top;
    default();
    let mut inner = unsafe { area.read() };
    inner.top = top;
    if unsafe { IsZoomed(hwnd) }.as_bool() {
        inner.top += frame_width(hwnd);
        // A hidden taskbar only slides in if a strip of the screen stays free for it.
        unsafe {
            let mut screen = MONITORINFO { cbSize: size_of::<MONITORINFO>() as u32, ..Default::default() };
            _ = GetMonitorInfoW(MonitorFromWindow(hwnd, MONITOR_DEFAULTTONEAREST), &mut screen);
            let mut bar =
                APPBARDATA { cbSize: size_of::<APPBARDATA>() as u32, uEdge: ABE_BOTTOM, rc: screen.rcMonitor, ..Default::default() };
            if SHAppBarMessage(ABM_GETAUTOHIDEBAREX, &mut bar) != 0 {
                inner.bottom -= 2;
            }
        }
    }
    unsafe { area.write(inner) };
}

/// Which part of a title bar is at this point of the screen.
fn title_bar_hit(hwnd: HWND, lparam: LPARAM) -> u32 {
    let (x, y) = client_point(hwnd, lparam);
    with(|w| match w.app.scene.at(x as f32 / w.scale, y as f32 / w.scale) {
        Some(Id::Minimize) => HTMINBUTTON,
        // Shows the snap layouts of Windows 11.
        Some(Id::Maximize) => HTMAXBUTTON,
        Some(Id::Close) => HTCLOSE,
        _ if !w.app.maximized && y < frame_width(hwnd) => HTTOP,
        _ if (y as f32) < view::TITLE * w.scale => HTCAPTION,
        _ => HTCLIENT,
    })
    .unwrap_or(HTCLIENT)
}

fn client_point(hwnd: HWND, lparam: LPARAM) -> (i32, i32) {
    let (x, y) = point(lparam);
    let mut at = POINT { x, y };
    unsafe { _ = ScreenToClient(hwnd, &mut at) };
    (at.x, at.y)
}

fn is_title_button(part: WPARAM) -> bool {
    matches!(part.0 as u32, HTMINBUTTON | HTMAXBUTTON | HTCLOSE)
}

fn tray_event(hwnd: HWND, event: u32, x: i32, y: i32) {
    match event {
        NIN_SELECT | NIN_KEYSELECT => {
            if with(|w| w.visible()).unwrap_or(false) {
                hide(hwnd)
            } else {
                show(hwnd)
            }
        }
        WM_CONTEXTMENU => tray_menu(hwnd, x, y),
        WM_MBUTTONUP => _ = with(|w| w.app.step(1)),
        NIN_BALLOONUSERCLICK => {
            show(hwnd);
            with(|w| {
                let scan = w.notified.clone();
                w.app.page = Page::Scans;
                if w.app.scans.iter().any(|s| s.id == scan) {
                    w.app.select(&scan);
                }
            });
        }
        _ => {}
    }
}

fn accessibility_action(request: ActionRequest) {
    with(|w| {
        let Some(id) = access::find(&w.app.scene, request.target_node) else { return };
        match (request.action, request.data) {
            (Action::Focus, _) => w.app.set_focus(id),
            (Action::Click, _) => w.app.activate(id),
            (Action::SetValue, Some(ActionData::Value(text))) if id == Id::Lookup => w.app.lookup.set(&text),
            _ => {}
        }
    });
}

extern "system" fn window_proc(hwnd: HWND, message: u32, wparam: WPARAM, lparam: LPARAM) -> LRESULT {
    let default = || unsafe { DefWindowProcW(hwnd, message, wparam, lparam) };
    // Each arm that breaks out with a value is done; the others changed state and fall through.
    match message {
        WM_PAINT => {
            let mut paint = PAINTSTRUCT::default();
            unsafe {
                let dc = BeginPaint(hwnd, &mut paint);
                with(|w| w.paint(dc, paint.rcPaint));
                _ = EndPaint(hwnd, &paint);
            }
            return LRESULT(0);
        }
        WM_ERASEBKGND => return LRESULT(1),
        WM_GETOBJECT => {
            let answer = with(|w| {
                let app = &w.app;
                let tree = access::tree(&app.scene, app.focus, w.scale, &app.lookup.text);
                let (wparam, lparam) = (accesskit_windows::WPARAM(wparam.0), accesskit_windows::LPARAM(lparam.0));
                w.access.handle_wm_getobject(wparam, lparam, &mut FirstTree(Some(tree)))
            });
            return match answer.flatten() {
                Some(answer) => LRESULT(Into::<accesskit_windows::LRESULT>::into(answer).0),
                None => default(),
            };
        }
        WM_NCCALCSIZE if wparam.0 != 0 => {
            unsafe { remove_title_bar(hwnd, lparam.0 as *mut NCCALCSIZE_PARAMS, || _ = default()) };
            return LRESULT(0);
        }
        WM_NCHITTEST => {
            let part = default();
            return if part.0 as u32 == HTCLIENT { LRESULT(title_bar_hit(hwnd, lparam) as isize) } else { part };
        }
        WM_NCMOUSEMOVE => {
            let (x, y) = client_point(hwnd, lparam);
            let changed = with(|w| {
                if !std::mem::replace(&mut w.title_tracking, true) {
                    let flags = TME_LEAVE | TME_NONCLIENT;
                    let mut track =
                        TRACKMOUSEEVENT { cbSize: size_of::<TRACKMOUSEEVENT>() as u32, dwFlags: flags, hwndTrack: hwnd, dwHoverTime: 0 };
                    _ = unsafe { TrackMouseEvent(&mut track) };
                }
                w.app.mouse_move(x as f32 / w.scale, y as f32 / w.scale, |_, _| 0)
            });
            if changed == Some(true) {
                after();
            }
            return default();
        }
        WM_NCMOUSELEAVE => {
            with(|w| {
                w.title_tracking = false;
                w.app.hover = None;
                w.app.pressed = None;
            });
        }
        WM_NCLBUTTONDOWN | WM_NCLBUTTONDBLCLK if is_title_button(wparam) => {
            let (x, y) = client_point(hwnd, lparam);
            with(|w| w.app.mouse_down(x as f32 / w.scale, y as f32 / w.scale, false, false, |_, _| 0));
        }
        WM_NCLBUTTONUP if is_title_button(wparam) => {
            let (x, y) = client_point(hwnd, lparam);
            with(|w| w.app.mouse_up(x as f32 / w.scale, y as f32 / w.scale));
        }
        WM_NCLBUTTONDBLCLK if wparam.0 as u32 == HTCAPTION => perform(Effect::Maximize),
        // By default Windows would wait here for its own menu, which this window does not have.
        WM_NCRBUTTONDOWN if wparam.0 as u32 == HTCAPTION => return LRESULT(0),
        WM_NCRBUTTONUP if wparam.0 as u32 == HTCAPTION => {
            let (x, y) = point(lparam);
            window_menu(hwnd, x, y);
        }
        WM_POPUPSYSTEMMENU => {
            let (x, y) = point(lparam);
            window_menu(hwnd, x, y);
        }
        WM_SYSCHAR if wparam.0 == usize::from(b' ') => {
            let mut at = POINT { x: 0, y: (view::TITLE * unsafe { GetDpiForWindow(hwnd) } as f32 / 96.0) as i32 };
            unsafe { _ = ClientToScreen(hwnd, &mut at) };
            window_menu(hwnd, at.x, at.y);
        }
        WM_GETMINMAXINFO => {
            let k = unsafe { GetDpiForWindow(hwnd) } as f32 / 96.0;
            let info = unsafe { &mut *(lparam.0 as *mut MINMAXINFO) };
            info.ptMinTrackSize = POINT { x: (390.0 * k) as i32, y: (420.0 * k) as i32 };
            return LRESULT(0);
        }
        WM_TIMER if wparam.0 == TIMER_DOWNLOADS => {
            let ready = with(|w| w.downloads.settle(system::file_size)).unwrap_or_default();
            add_files(ready, true);
        }
        WM_TIMER => {
            if !with(|w| w.timer(wparam.0)).unwrap_or(false) {
                return LRESULT(0);
            }
        }
        WM_SIZE => {
            with(|w| {
                w.size = (lparam.0 as u16 as i32, (lparam.0 >> 16) as u16 as i32);
                w.app.maximized = wparam.0 as u32 == SIZE_MAXIMIZED;
            });
        }
        WM_SHOWWINDOW => {
            // Runs before the window is on screen, so the first frame is complete.
            unsafe { _ = PostMessageW(Some(hwnd), WM_NULL, WPARAM(1), LPARAM(0)) };
            return default();
        }
        WM_NULL if wparam.0 == 1 => {}
        WM_DPICHANGED => {
            with(|w| w.scale = (wparam.0 & 0xFFFF) as f32 / 96.0);
            let area = unsafe { *(lparam.0 as *const RECT) };
            let (w, h) = (area.right - area.left, area.bottom - area.top);
            _ = unsafe { SetWindowPos(hwnd, None, area.left, area.top, w, h, SWP_NOZORDER | SWP_NOACTIVATE) };
        }
        WM_SETTINGCHANGE | WM_THEMECHANGED | WM_SYSCOLORCHANGE | WM_DWMCOLORIZATIONCOLORCHANGED => {
            with(Window::apply_theme);
        }
        WM_SETFOCUS | WM_KILLFOCUS => {
            let active = message == WM_SETFOCUS;
            with(|w| {
                w.active = active;
                w.caret_on = true;
                w.access_events.extend(w.access.update_window_focus_state(active));
            });
        }
        WM_MOUSEMOVE => {
            let changed = with(|w| {
                if !std::mem::replace(&mut w.tracking, true) {
                    let mut track = TRACKMOUSEEVENT {
                        cbSize: size_of::<TRACKMOUSEEVENT>() as u32,
                        dwFlags: TME_LEAVE,
                        hwndTrack: hwnd,
                        dwHoverTime: 0,
                    };
                    _ = unsafe { TrackMouseEvent(&mut track) };
                }
                let (x, y) = w.mouse(lparam);
                let Window { app, draw, .. } = w;
                app.mouse_move(x, y, |edit, x| hit(draw, edit, x))
            });
            if changed != Some(true) {
                return LRESULT(0);
            }
        }
        WM_MOUSELEAVE => {
            with(|w| {
                w.tracking = false;
                w.app.hover = None;
            });
        }
        WM_LBUTTONDOWN | WM_LBUTTONDBLCLK => {
            unsafe { SetCapture(hwnd) };
            with(|w| {
                w.caret_on = true;
                let (x, y) = w.mouse(lparam);
                let Window { app, draw, .. } = w;
                app.mouse_down(x, y, message == WM_LBUTTONDBLCLK, mods().shift, |edit, x| hit(draw, edit, x));
            });
        }
        WM_LBUTTONUP => {
            unsafe { _ = ReleaseCapture() };
            with(|w| {
                let (x, y) = w.mouse(lparam);
                w.app.mouse_up(x, y);
            });
        }
        WM_RBUTTONUP => {
            with(|w| {
                let (x, y) = w.mouse(lparam);
                w.app.right_click(x, y);
            });
        }
        WM_MOUSEWHEEL => {
            let (x, y) = point(lparam);
            let mut at = POINT { x, y };
            unsafe { _ = ScreenToClient(hwnd, &mut at) };
            let notches = (wparam.0 >> 16) as i16 as f32 / WHEEL_DELTA as f32;
            with(|w| w.app.wheel(at.x as f32 / w.scale, at.y as f32 / w.scale, notches));
        }
        WM_SETCURSOR if lparam.0 as u16 as u32 == HTCLIENT => {
            let text = with(|w| matches!(w.app.hover, Some(Id::Lookup | Id::KeyInput))).unwrap_or(false);
            unsafe { SetCursor(LoadCursorW(None, if text { IDC_IBEAM } else { IDC_ARROW }).ok()) };
            return LRESULT(1);
        }
        WM_KEYDOWN => {
            let Some(key) = key(wparam) else { return default() };
            with(|w| {
                w.eat_char = w.app.edit().is_none();
                w.caret_on = true;
                w.app.key(key, mods());
            });
        }
        WM_CHAR => {
            with(|w| {
                if w.eat_char {
                    return;
                }
                let unit = wparam.0 as u16;
                if (0xD800..0xDC00).contains(&unit) {
                    w.high_surrogate = Some(unit);
                    return;
                }
                let units = w.high_surrogate.take().into_iter().chain([unit]);
                for c in char::decode_utf16(units).flatten() {
                    w.app.char(c);
                }
            });
        }
        WM_CLOSE => hide(hwnd),
        WM_DESTROY => {
            unsafe { _ = RevokeDragDrop(hwnd) };
            // Taking the state out also stops the Downloads watcher.
            if let Some(window) = WINDOW.with(|cell| cell.borrow_mut().take()) {
                unsafe { _ = Shell_NotifyIconW(NIM_DELETE, &window.tray_data()) };
                system::save_history(&window.app.scans);
            }
            unsafe { PostQuitMessage(0) };
            return LRESULT(0);
        }
        WM_COPYDATA => {
            let data = unsafe { &*(lparam.0 as *const COPYDATASTRUCT) };
            if data.dwData != COPYDATA_FILES || data.cbData > 4 << 20 {
                return LRESULT(0);
            }
            let text = if data.cbData == 0 {
                String::new()
            } else {
                // Copied by bytes, as nothing promises an aligned pointer.
                let bytes = unsafe { std::slice::from_raw_parts(data.lpData.cast::<u8>(), data.cbData as usize) };
                let units: Vec<u16> = bytes.as_chunks().0.iter().map(|pair| u16::from_ne_bytes(*pair)).collect();
                String::from_utf16_lossy(&units)
            };
            // Answer at once; the sender waits.
            unsafe { post_files(hwnd, text.lines().map(String::from).collect()) };
            return LRESULT(1);
        }
        WM_FILES => {
            let paths = unsafe { *Box::from_raw(lparam.0 as *mut Vec<String>) };
            show(hwnd);
            add_files(paths, false);
        }
        WM_ACTION => accessibility_action(unsafe { *Box::from_raw(lparam.0 as *mut ActionRequest) }),
        WM_FIRST_RUN => {
            // Started by hand: show the window. Started with Windows: stay in the tray.
            if wparam.0 == 0 {
                show(hwnd);
            }
        }
        WM_EVENT => _ = with(Window::receive),
        WM_TRAY => tray_event(hwnd, lparam.0 as u16 as u32, wparam.0 as i16 as i32, (wparam.0 >> 16) as i16 as i32),
        _ => {
            if with(|w| w.taskbar_created) == Some(message) {
                // Explorer restarted and forgot the icon.
                with(Window::add_tray_icon);
            }
            return default();
        }
    }
    after();
    LRESULT(0)
}

fn hit(draw: &mut Draw, edit: &Edit, x: f32) -> usize {
    edit.offset_of_shown(draw.hit(&edit.shown(), Style::Body, x))
}
