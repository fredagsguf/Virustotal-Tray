//! Everything Windows offers besides the window itself: files, keys, dialogs, clipboard.

use crate::model::{Scan, Settings, format_iso, parse_history, unix_now};
use crate::theme::{Accent, Color, Contrast, Theme};
use std::ffi::c_void;
use std::io::Write;
use std::os::windows::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use windows::Win32::Foundation::*;
use windows::Win32::Graphics::Gdi::{
    COLOR_BTNFACE, COLOR_GRAYTEXT, COLOR_HIGHLIGHT, COLOR_HIGHLIGHTTEXT, COLOR_HOTLIGHT, COLOR_WINDOW, COLOR_WINDOWTEXT, GetSysColor,
    SYS_COLOR_INDEX,
};
use windows::Win32::Security::Cryptography::*;
use windows::Win32::Storage::FileSystem::*;
use windows::Win32::System::Com::*;
use windows::Win32::System::DataExchange::*;
use windows::Win32::System::IO::{CancelIoEx, GetOverlappedResult, OVERLAPPED};
use windows::Win32::System::Memory::*;
use windows::Win32::System::Registry::*;
use windows::Win32::System::Threading::{CreateEventW, INFINITE, SetEvent, WaitForMultipleObjects};
use windows::Win32::UI::Accessibility::{HCF_HIGHCONTRASTON, HIGHCONTRASTW};
use windows::Win32::UI::Controls::*;
use windows::Win32::UI::Shell::*;
use windows::Win32::UI::WindowsAndMessaging::*;
use windows::core::{BOOL, GUID, HSTRING, Interface, PCWSTR, Result, w};

const CF_UNICODETEXT: u32 = 13;
const CF_HDROP: u32 = 15;

// ---- folders and files ----

fn known_folder(id: &GUID) -> Option<PathBuf> {
    unsafe {
        let text = SHGetKnownFolderPath(id, KF_FLAG_DEFAULT, None).ok()?;
        let path = text.to_string().ok().map(PathBuf::from);
        CoTaskMemFree(Some(text.0 as *const c_void));
        path
    }
}

fn settings_dir() -> &'static Path {
    static DIR: OnceLock<PathBuf> = OnceLock::new();
    DIR.get_or_init(|| known_folder(&FOLDERID_RoamingAppData).unwrap_or_default().join("VirusTotal-Tray"))
}

fn data_dir() -> &'static Path {
    static DIR: OnceLock<PathBuf> = OnceLock::new();
    DIR.get_or_init(|| known_folder(&FOLDERID_LocalAppData).unwrap_or_default().join("VirusTotal-Tray"))
}

pub fn log(message: &str) {
    let write = || -> std::io::Result<()> {
        std::fs::create_dir_all(data_dir())?;
        let path = data_dir().join("tray.log");
        // Start over rather than grow forever.
        let large = path.metadata().is_ok_and(|m| m.len() > 512 * 1024);
        let mut file = std::fs::OpenOptions::new().create(true).write(true).append(!large).truncate(large).open(path)?;
        writeln!(file, "{}  {message}", format_iso(unix_now()))
    };
    _ = write();
}

/// Replaces a file in one step, so a crash cannot leave half of it.
fn write_file(path: &Path, text: &str) -> std::io::Result<()> {
    std::fs::create_dir_all(path.parent().unwrap_or(path))?;
    let temporary = path.with_extension("json.tmp");
    std::fs::write(&temporary, text)?;
    std::fs::rename(temporary, path)
}

fn read_text(path: &Path) -> Option<String> {
    let text = std::fs::read_to_string(path).ok()?;
    Some(text.trim_start_matches('\u{feff}').to_string())
}

pub fn load_history() -> Vec<Scan> {
    let Some(text) = read_text(&data_dir().join("history.json")) else { return Vec::new() };
    parse_history(&text).unwrap_or_else(|error| {
        log(&format!("history: {error}"));
        Vec::new()
    })
}

pub fn save_history(scans: &[Scan]) {
    let text = serde_json::to_string(scans).unwrap_or_default();
    if let Err(error) = write_file(&data_dir().join("history.json"), &text) {
        log(&format!("history: {error}"));
    }
}

pub fn load_settings() -> Settings {
    let Some(text) = read_text(&settings_dir().join("settings.json")) else { return Settings::default() };
    serde_json::from_str(&text).unwrap_or_else(|error| {
        log(&format!("settings: {error}"));
        Settings::default()
    })
}

pub fn save_settings(settings: &Settings) -> std::io::Result<()> {
    let text = serde_json::to_string(settings).unwrap_or_default();
    write_file(&settings_dir().join("settings.json"), &text)
}

/// The size of a file; `None` for folders and anything that is not there.
pub fn file_size(path: &str) -> Option<u64> {
    std::fs::metadata(path).ok().filter(|m| m.is_file()).map(|m| m.len())
}

/// Moves data from the app's first name, before anything is read.
pub fn adopt_old_folders() {
    for new in [settings_dir(), data_dir()] {
        let old = new.with_file_name("VirusTotal-Hotbar");
        if old.exists() && !new.exists() {
            _ = std::fs::rename(old, new);
        }
    }
}

/// Removes what only version 1 used. Its Edge profile alone can be hundreds of megabytes.
pub fn remove_leftovers() {
    std::thread::spawn(|| {
        for folder in ["edge", "inbox"] {
            _ = std::fs::remove_dir_all(data_dir().join(folder));
        }
        for entry in std::fs::read_dir(data_dir()).into_iter().flatten().flatten() {
            let name = entry.file_name().to_string_lossy().to_lowercase();
            if name.starts_with("virustotal") && name.ends_with(".ico") {
                _ = std::fs::remove_file(entry.path());
            }
        }
    });
}

// ---- the API key ----

const ENTROPY: &str = "VirusTotal-Tray";
const OLD_ENTROPY: &str = "VirusTotal-Hotbar";

fn blob(data: &[u8]) -> CRYPT_INTEGER_BLOB {
    CRYPT_INTEGER_BLOB { cbData: data.len() as u32, pbData: data.as_ptr().cast_mut() }
}

unsafe fn take(blob: CRYPT_INTEGER_BLOB) -> Vec<u8> {
    unsafe {
        let data = std::slice::from_raw_parts_mut(blob.pbData, blob.cbData as usize);
        let copy = data.to_vec();
        data.fill(0);
        _ = LocalFree(Some(HLOCAL(blob.pbData.cast())));
        copy
    }
}

pub fn protect_key(key: &str) -> Result<String> {
    unsafe {
        let mut out = CRYPT_INTEGER_BLOB::default();
        let entropy = blob(ENTROPY.as_bytes());
        CryptProtectData(&blob(key.as_bytes()), PCWSTR::null(), Some(&entropy), None, None, CRYPTPROTECT_UI_FORBIDDEN, &mut out)?;
        let data = take(out);
        let mut length = 0;
        let flags = CRYPT_STRING(CRYPT_STRING_BASE64.0 | CRYPT_STRING_NOCRLF);
        CryptBinaryToStringW(&data, flags, None, &mut length).ok()?;
        let mut text = vec![0u16; length as usize];
        CryptBinaryToStringW(&data, flags, Some(windows::core::PWSTR(text.as_mut_ptr())), &mut length).ok()?;
        Ok(String::from_utf16_lossy(&text[..length as usize]))
    }
}

/// The key, and whether it was stored in an old way and should be saved again.
pub fn unprotect_key(text: &str) -> Option<(String, bool)> {
    let text: Vec<u16> = text.encode_utf16().collect();
    let mut length = 0;
    let mut data;
    unsafe {
        CryptStringToBinaryW(&text, CRYPT_STRING_BASE64, None, &mut length, None, None).ok()?;
        data = vec![0u8; length as usize];
        CryptStringToBinaryW(&text, CRYPT_STRING_BASE64, Some(data.as_mut_ptr()), &mut length, None, None).ok()?;
    }
    data.truncate(length as usize);
    [ENTROPY, OLD_ENTROPY].iter().find_map(|entropy| unsafe {
        let mut out = CRYPT_INTEGER_BLOB::default();
        CryptUnprotectData(&blob(&data), None, Some(&blob(entropy.as_bytes())), None, None, CRYPTPROTECT_UI_FORBIDDEN, &mut out).ok()?;
        Some((String::from_utf8(take(out)).ok()?.trim().to_string(), *entropy == OLD_ENTROPY))
    })
}

// ---- start with Windows ----

fn startup_link(name: &str) -> Option<PathBuf> {
    Some(known_folder(&FOLDERID_Startup)?.join(name))
}

const LINK: &str = "VirusTotal Tray.lnk";

pub fn startup_enabled() -> bool {
    startup_link(LINK).is_some_and(|path| path.exists())
}

pub fn set_startup(on: bool) -> std::result::Result<(), String> {
    let path = startup_link(LINK).ok_or("The Startup folder could not be found.")?;
    if !on {
        return std::fs::remove_file(path).map_err(|e| e.to_string());
    }
    let link = || -> Result<()> {
        let exe = std::env::current_exe().map_err(|_| windows::core::Error::from_thread())?;
        unsafe {
            let link: IShellLinkW = CoCreateInstance(&ShellLink, None, CLSCTX_INPROC_SERVER)?;
            link.SetPath(&HSTRING::from(exe.as_path()))?;
            link.SetArguments(w!("--tray"))?;
            link.SetDescription(w!("VirusTotal Tray"))?;
            if let Some(folder) = exe.parent() {
                link.SetWorkingDirectory(&HSTRING::from(folder))?;
            }
            link.cast::<IPersistFile>()?.Save(&HSTRING::from(path.as_path()), true)
        }
    };
    link().map_err(|e| e.message())
}

/// Points an existing shortcut, also one from version 1, at this program.
pub fn refresh_startup() {
    let old = startup_link("VirusTotal Hotbar.lnk").filter(|path| path.exists());
    if startup_enabled() || old.is_some() {
        if let Err(error) = set_startup(true) {
            return log(&format!("startup: {error}"));
        }
        if let Some(old) = old {
            _ = std::fs::remove_file(old);
        }
    }
}

// ---- dialogs ----

pub fn pick_files(owner: HWND) -> Vec<String> {
    let pick = || -> Result<Vec<String>> {
        unsafe {
            let dialog: IFileOpenDialog = CoCreateInstance(&FileOpenDialog, None, CLSCTX_INPROC_SERVER)?;
            dialog.SetOptions(dialog.GetOptions()? | FOS_ALLOWMULTISELECT | FOS_FORCEFILESYSTEM | FOS_FILEMUSTEXIST)?;
            dialog.SetTitle(w!("Scan with VirusTotal"))?;
            dialog.SetOkButtonLabel(w!("Scan"))?;
            dialog.Show(Some(owner))?;
            let items = dialog.GetResults()?;
            let mut paths = Vec::new();
            for index in 0..items.GetCount()? {
                let name = items.GetItemAt(index)?.GetDisplayName(SIGDN_FILESYSPATH)?;
                paths.push(String::from_utf16_lossy(name.as_wide()));
                CoTaskMemFree(Some(name.0 as *const c_void));
            }
            Ok(paths)
        }
    };
    // Cancel is an error too, and needs no message.
    pick().unwrap_or_default()
}

pub fn confirm_large(owner: HWND, name: &str) -> bool {
    let title = HSTRING::from(format!("Upload {name}?"));
    let buttons = [
        TASKDIALOG_BUTTON { nButtonID: IDYES.0, pszButtonText: w!("Upload") },
        TASKDIALOG_BUTTON { nButtonID: IDNO.0, pszButtonText: w!("Skip file") },
    ];
    let mut config = TASKDIALOGCONFIG {
        cbSize: size_of::<TASKDIALOGCONFIG>() as u32,
        hwndParent: owner,
        dwFlags: TDF_ALLOW_DIALOG_CANCELLATION | TDF_POSITION_RELATIVE_TO_WINDOW | TDF_SIZE_TO_CONTENT,
        pszWindowTitle: w!("VirusTotal Tray"),
        pszMainInstruction: PCWSTR(title.as_ptr()),
        pszContent: w!("The file is larger than 200 MB. Files that large often scan poorly."),
        cButtons: buttons.len() as u32,
        pButtons: buttons.as_ptr(),
        nDefaultButton: IDNO.0,
        ..Default::default()
    };
    config.Anonymous1.pszMainIcon = TD_WARNING_ICON;
    let mut pressed = 0;
    unsafe { TaskDialogIndirect(&config, Some(&mut pressed), None, None) }.is_ok() && pressed == IDYES.0
}

pub fn message(text: &str) {
    unsafe { MessageBoxW(None, &HSTRING::from(text), w!("VirusTotal Tray"), MB_OK | MB_ICONINFORMATION) };
}

// ---- clipboard ----

struct Clipboard;

impl Clipboard {
    fn open(owner: HWND) -> Option<Self> {
        // Another program may hold it for a moment.
        (0..5).find_map(|attempt| {
            if attempt > 0 {
                std::thread::sleep(std::time::Duration::from_millis(15));
            }
            unsafe { OpenClipboard(Some(owner)) }.ok().map(|()| Clipboard)
        })
    }
}

impl Drop for Clipboard {
    fn drop(&mut self) {
        _ = unsafe { CloseClipboard() };
    }
}

pub fn copy_text(owner: HWND, text: &str) {
    let Some(_open) = Clipboard::open(owner) else { return };
    let units: Vec<u16> = text.encode_utf16().chain([0]).collect();
    unsafe {
        _ = EmptyClipboard();
        let Ok(memory) = GlobalAlloc(GMEM_MOVEABLE, units.len() * 2) else { return };
        let target = GlobalLock(memory).cast::<u16>();
        if !target.is_null() {
            std::ptr::copy_nonoverlapping(units.as_ptr(), target, units.len());
            _ = GlobalUnlock(memory);
            // The clipboard owns the memory from here on.
            if SetClipboardData(CF_UNICODETEXT, Some(HANDLE(memory.0))).is_ok() {
                return;
            }
        }
        _ = GlobalFree(Some(memory));
    }
}

pub fn paste_text(owner: HWND) -> Option<String> {
    let _open = Clipboard::open(owner)?;
    unsafe {
        let memory = HGLOBAL(GetClipboardData(CF_UNICODETEXT).ok()?.0);
        let text = GlobalLock(memory).cast::<u16>();
        if text.is_null() {
            return None;
        }
        let units = std::slice::from_raw_parts(text, GlobalSize(memory) / 2);
        let end = units.iter().position(|u| *u == 0).unwrap_or(units.len());
        let result = String::from_utf16_lossy(&units[..end.min(8192)]);
        _ = GlobalUnlock(memory);
        Some(result)
    }
}

pub fn paste_files(owner: HWND) -> Vec<String> {
    let Some(_open) = Clipboard::open(owner) else { return Vec::new() };
    unsafe { GetClipboardData(CF_HDROP) }.map_or(Vec::new(), |data| dropped(HDROP(data.0)))
}

pub fn dropped(drop: HDROP) -> Vec<String> {
    unsafe {
        let count = DragQueryFileW(drop, u32::MAX, None);
        (0..count)
            .map(|index| {
                let mut name = vec![0u16; DragQueryFileW(drop, index, None) as usize + 1];
                let length = DragQueryFileW(drop, index, Some(&mut name));
                String::from_utf16_lossy(&name[..length as usize])
            })
            .collect()
    }
}

// ---- appearance ----

fn registry(key: PCWSTR, value: PCWSTR, kind: REG_ROUTINE_FLAGS, out: &mut [u8]) -> bool {
    let mut size = out.len() as u32;
    let data = Some(out.as_mut_ptr().cast());
    unsafe { RegGetValueW(HKEY_CURRENT_USER, key, value, kind, None, data, Some(&mut size)) }.is_ok()
}

fn accent() -> Accent {
    let mut palette = [0u8; 32];
    let key = w!("Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\Accent");
    if !registry(key, w!("AccentPalette"), RRF_RT_REG_BINARY, &mut palette) {
        return Accent::default();
    }
    let shade = |index: usize| {
        let c = &palette[index * 4..];
        Color(0xFF00_0000 | u32::from(c[0]) << 16 | u32::from(c[1]) << 8 | u32::from(c[2]))
    };
    // Lightest to darkest: light 3, 2, 1, the accent itself, dark 1, 2, 3.
    Accent { light3: shade(0), light2: shade(1), dark1: shade(4), dark2: shade(5) }
}

pub fn system_theme() -> (Theme, bool) {
    let mut contrast = HIGHCONTRASTW { cbSize: size_of::<HIGHCONTRASTW>() as u32, ..Default::default() };
    let asked =
        unsafe { SystemParametersInfoW(SPI_GETHIGHCONTRAST, contrast.cbSize, Some((&raw mut contrast).cast()), Default::default()) };
    if asked.is_ok() && contrast.dwFlags.contains(HCF_HIGHCONTRASTON) {
        let color = |index: SYS_COLOR_INDEX| {
            let c = unsafe { GetSysColor(index) };
            Color(0xFF00_0000 | (c & 0xFF) << 16 | c & 0xFF00 | c >> 16 & 0xFF)
        };
        let window = color(COLOR_WINDOW);
        let dark = window.argb()[1..].iter().sum::<f32>() < 1.5;
        let colors = Contrast {
            window,
            text: color(COLOR_WINDOWTEXT),
            gray: color(COLOR_GRAYTEXT),
            highlight: color(COLOR_HIGHLIGHT),
            highlight_text: color(COLOR_HIGHLIGHTTEXT),
            link: color(COLOR_HOTLIGHT),
            button: color(COLOR_BTNFACE),
        };
        return (Theme::contrast(dark, &colors), true);
    }
    let mut light = [1u8, 0, 0, 0];
    let key = w!("Software\\Microsoft\\Windows\\CurrentVersion\\Themes\\Personalize");
    registry(key, w!("AppsUseLightTheme"), RRF_RT_REG_DWORD, &mut light);
    (Theme::new(light[0] == 0, accent()), false)
}

pub fn animations_enabled() -> bool {
    let mut on = BOOL(1);
    _ = unsafe { SystemParametersInfoW(SPI_GETCLIENTAREAANIMATION, 0, Some((&raw mut on).cast()), Default::default()) };
    on.as_bool()
}

// ---- Downloads ----

/// Reports files that appear in a folder. Stops when dropped.
pub struct Watcher {
    stop: isize,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl Watcher {
    pub fn downloads(found: impl Fn(String) + Send + 'static) -> std::result::Result<Self, String> {
        const MISSING: &str = "The Downloads folder could not be found.";
        let folder = known_folder(&FOLDERID_Downloads).ok_or(MISSING)?;
        let name: Vec<u16> = folder.as_os_str().encode_wide().chain([0]).collect();
        let (directory, stop) = unsafe {
            let directory = CreateFileW(
                PCWSTR(name.as_ptr()),
                FILE_LIST_DIRECTORY.0,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                None,
                OPEN_EXISTING,
                FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OVERLAPPED,
                None,
            )
            .map_err(|_| MISSING)?;
            let stop = CreateEventW(None, true, false, PCWSTR::null()).map_err(|e| e.message())?;
            (directory.0 as isize, stop.0 as isize)
        };
        let thread = std::thread::spawn(move || {
            let (directory, stop) = (HANDLE(directory as _), HANDLE(stop as _));
            if let Err(error) = unsafe { watch(directory, stop, &folder, &found) } {
                log(&format!("downloads: {error}"));
            }
            _ = unsafe { CloseHandle(directory) };
        });
        Ok(Watcher { stop, thread: Some(thread) })
    }
}

impl Drop for Watcher {
    fn drop(&mut self) {
        let stop = HANDLE(self.stop as _);
        _ = unsafe { SetEvent(stop) };
        if let Some(thread) = self.thread.take() {
            _ = thread.join();
        }
        _ = unsafe { CloseHandle(stop) };
    }
}

unsafe fn watch(directory: HANDLE, stop: HANDLE, folder: &Path, found: &dyn Fn(String)) -> Result<()> {
    // u32 storage: the records need four-byte alignment.
    let mut buffer = vec![0u32; 8 * 1024];
    unsafe {
        let changed = CreateEventW(None, false, false, PCWSTR::null())?;
        loop {
            let mut request = OVERLAPPED { hEvent: changed, ..Default::default() };
            let size = (buffer.len() * 4) as u32;
            let filter = FILE_NOTIFY_CHANGE_FILE_NAME;
            ReadDirectoryChangesW(directory, buffer.as_mut_ptr().cast(), size, false, filter, None, Some(&mut request), None)?;
            if WaitForMultipleObjects(&[stop, changed], false, INFINITE) == WAIT_OBJECT_0 {
                // Windows writes to the buffer until the request has really ended.
                let mut unused = 0;
                _ = CancelIoEx(directory, Some(&request));
                _ = GetOverlappedResult(directory, &request, &mut unused, true);
                return CloseHandle(changed);
            }
            let mut length = 0;
            GetOverlappedResult(directory, &request, &mut length, false)?;
            // Length 0 means too much happened at once to list it.
            let mut at = 0usize;
            while at + 12 <= length as usize {
                let record = buffer.as_ptr().cast::<u8>().add(at).cast::<u32>();
                let (next, action, bytes) = (*record, *record.add(1), *record.add(2));
                if action == FILE_ACTION_ADDED.0 || action == FILE_ACTION_RENAMED_NEW_NAME.0 {
                    let name = std::slice::from_raw_parts(record.add(3).cast::<u16>(), bytes as usize / 2);
                    found(folder.join(String::from_utf16_lossy(name)).to_string_lossy().into_owned());
                }
                if next == 0 {
                    break;
                }
                at += next as usize;
            }
        }
    }
}
