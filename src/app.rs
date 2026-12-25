//! What the app knows and how it reacts. No Windows calls here: a reaction that needs the
//! system is returned as an [`Effect`], which the window carries out afterwards.

use crate::api::{self, ASK_ABOVE, Event};
use crate::edit::{Edit, Move};
use crate::indicator;
use crate::model::*;
use crate::view::{Id, Scene};
use std::collections::VecDeque;

pub const COMMUNITY: &str = "Submissions are shared with the VirusTotal community.";
const RESCAN_PATIENCE: i64 = 15 * 60;
const LINE: f32 = 56.0;

#[derive(Clone, Debug)]
pub enum Job {
    File(Scan),
    Indicator(Scan),
    Rescan(Scan),
    Poll(Scan),
}

#[derive(Clone, Debug, PartialEq)]
pub enum Message {
    Info(String),
    Warning { text: String, scan: String },
}

#[allow(clippy::large_enum_variant)] // A few at a time, never stored.
#[derive(Clone, Debug)]
pub enum Effect {
    Minimize,
    /// Or back to the size before.
    Maximize,
    PickFiles,
    PasteFiles,
    Paste,
    Copy(String),
    OpenUrl(String),
    SaveKey(String),
    SaveSettings,
    SaveHistory,
    SetStartup(bool),
    Run(Job),
    Notify(Message),
    Hide,
    /// Context menu at a point in the window.
    Menu(f32, f32),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Key {
    Tab,
    Enter,
    Space,
    Escape,
    Left,
    Right,
    Up,
    Down,
    Home,
    End,
    PageUp,
    PageDown,
    Backspace,
    Delete,
    Char(char),
}

#[derive(Clone, Copy, Default, Debug, PartialEq)]
pub struct Mods {
    pub ctrl: bool,
    pub shift: bool,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum Filter {
    #[default]
    All,
    Flagged,
    Clean,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Page {
    #[default]
    Scans,
    Settings,
}

enum Drag {
    Text,
    /// The pane, and the pointer's offset inside the thumb.
    Thumb(usize, f32),
}

#[derive(Default)]
pub struct App {
    pub scans: Vec<Scan>,
    pub settings: Settings,
    pub key_set: bool,
    pub startup: bool,
    pub notice: String,
    pub page: Page,
    pub filter: Filter,
    pub selected: String,
    pub all_hits: bool,
    pub details: bool,
    pub lookup: Edit,
    pub key: Edit,
    pub lookup_error: bool,
    pub hover: Option<Id>,
    pub pressed: Option<Id>,
    pub focus: Option<Id>,
    /// Focus came from the keyboard, so show the focus ring.
    pub focus_ring: bool,
    pub drop_target: bool,
    pub maximized: bool,
    pub scroll: [f32; 2],
    pub queue: VecDeque<Scan>,
    pub scene: Scene,
    drag: Option<Drag>,
    busy: bool,
    next_id: u64,
    effects: Vec<Effect>,
}

impl App {
    pub fn new() -> Self {
        App { key: Edit::password(), ..Default::default() }
    }

    pub fn load(&mut self, scans: Vec<Scan>) {
        self.scans = scans;
        self.selected = self.scans.first().map(|s| s.id.clone()).unwrap_or_default();
    }

    pub fn take_effects(&mut self) -> Vec<Effect> {
        std::mem::take(&mut self.effects)
    }

    fn effect(&mut self, effect: Effect) {
        self.effects.push(effect);
    }

    pub fn current(&self) -> Option<&Scan> {
        self.scans.iter().find(|s| s.id == self.selected)
    }

    pub fn visible(&self) -> impl Iterator<Item = &Scan> {
        self.scans.iter().filter(|scan| match self.filter {
            Filter::All => true,
            Filter::Flagged => matches!(scan.verdict(), Verdict::Malicious | Verdict::Suspicious),
            Filter::Clean => scan.verdict() == Verdict::Clean,
        })
    }

    /// The status bar and tray tooltip text while something runs.
    pub fn activity(&self) -> Option<String> {
        let scan = self.scans.iter().find(|s| s.active())?;
        let verb = match scan.status {
            Status::Hashing => "Hashing",
            Status::Checking => "Checking",
            Status::Uploading => "Uploading",
            _ if scan.rescan_queued() => "Rescan queued for",
            _ => "Scanning",
        };
        let mut text = format!("{verb} {}", scan.name);
        if let Some(percent) = scan.progress {
            text += &format!(" · {percent}%");
        }
        if !self.queue.is_empty() {
            text += &format!(" · {} waiting", self.queue.len());
        }
        Some(text)
    }

    pub fn tooltip(&self) -> String {
        if let Some(activity) = self.activity() {
            return activity;
        }
        match self.scans.first() {
            Some(scan) if scan.verdict() == Verdict::Malicious => format!("{} flagged · {}", scan.stats.malicious, scan.name),
            Some(scan) if scan.verdict() == Verdict::Suspicious => format!("Suspicious · {}", scan.name),
            Some(scan) if scan.verdict() == Verdict::Clean => format!("Clean · {}", scan.name),
            _ => "VirusTotal Tray".into(),
        }
    }

    // ---- scanning ----

    /// Queues files. `size_of` returns `None` for folders and missing paths; `confirm` asks
    /// about files so large that VirusTotal often scans them poorly.
    pub fn add_files(
        &mut self,
        paths: Vec<String>,
        watched: bool,
        size_of: impl Fn(&str) -> Option<u64>,
        mut confirm: impl FnMut(&str) -> bool,
    ) -> usize {
        let mut added = 0;
        for path in paths {
            let Some(size) = size_of(&path) else { continue };
            let busy = |s: &Scan| s.kind == Kind::File && s.path.eq_ignore_ascii_case(&path);
            if self.queue.iter().any(busy) || self.scans.iter().any(|s| s.active() && !s.rescan_queued() && busy(s)) {
                continue;
            }
            let name = path.rsplit(['\\', '/']).next().unwrap_or(&path).to_string();
            if size > ASK_ABOVE && size <= api::MAX_FILE && !confirm(&name) {
                continue;
            }
            self.next_id += 1;
            self.queue.push_back(Scan {
                // The time keeps it apart from an interrupted scan in the history.
                id: format!("new-{}-{}", unix_now(), self.next_id),
                name,
                path,
                size: Some(size),
                status: Status::Hashing,
                watched,
                ..Default::default()
            });
            added += 1;
        }
        if added > 0 {
            if !self.key_set && !watched {
                self.ask_for_key();
            } else if self.key_set && !watched {
                self.page = Page::Scans;
            }
            self.start_next();
        }
        added
    }

    fn start_next(&mut self) {
        if self.busy || !self.key_set {
            return;
        }
        if let Some(mut scan) = self.queue.pop_front() {
            self.busy = true;
            scan.scanned_at = format_iso(unix_now());
            self.effect(Effect::Run(Job::File(scan)));
        }
    }

    pub fn submit_lookup(&mut self) {
        let Some(found) = indicator::parse(&self.lookup.text) else {
            self.lookup_error = !self.lookup.text.trim().is_empty();
            self.set_focus(Id::Lookup);
            return;
        };
        if !self.key_set {
            self.ask_for_key();
            return;
        }
        self.lookup.clear();
        self.lookup_error = false;
        let url = found.kind == Kind::Url;
        let sha256 = if url { api::sha256_text(&found.value) } else { String::new() };
        let scan = Scan {
            id: if url { sha256.clone() } else { found.value.clone() },
            kind: found.kind,
            name: found.value.clone(),
            path: if url { found.value } else { String::new() },
            sha256,
            type_description: if url { "URL" } else { "IP address" }.into(),
            status: Status::Checking,
            scanned_at: format_iso(unix_now()),
            ..Default::default()
        };
        self.effect(Effect::Run(Job::Indicator(scan)));
    }

    fn rescan(&mut self) {
        if !self.key_set {
            return self.ask_for_key();
        }
        let id = self.selected.clone();
        let Some(scan) = self.scans.iter_mut().find(|s| s.id == id && !s.active() && s.api_id().is_some()) else { return };
        scan.status = Status::Scanning;
        scan.phase = "queued".into();
        scan.source = "rescan".into();
        scan.error.clear();
        scan.scanned_at = format_iso(unix_now());
        let job = Job::Rescan(scan.clone());
        self.effect(Effect::Run(job));
    }

    pub fn ask_for_key(&mut self) {
        self.page = Page::Settings;
        self.scroll[0] = 0.0;
        self.set_focus(Id::KeyInput);
    }

    pub fn key_saved(&mut self) {
        self.key_set = true;
        self.key.clear();
        self.notice.clear();
        self.page = Page::Scans;
        self.focus = None;
        self.start_next();
    }

    /// Applies what a worker reports.
    pub fn event(&mut self, event: Event) {
        match event {
            Event::Update { replaces, scan } => self.upsert(&replaces, *scan),
            Event::Finished { replaces, scan } => {
                self.notify(&scan);
                self.upsert(&replaces, *scan);
            }
            Event::Progress { id, percent } => {
                if let Some(scan) = self.scans.iter_mut().find(|s| s.id == id) {
                    scan.progress = Some(percent);
                }
            }
            Event::Notice(text) => self.notice = text,
            Event::JobDone => {
                self.busy = false;
                self.start_next();
            }
        }
    }

    fn upsert(&mut self, replaces: &str, scan: Scan) {
        let known = self.scans.iter().position(|s| s.id == replaces);
        let selected = known.is_none() || self.selected == replaces || self.selected == scan.id;
        self.scans.retain(|s| s.id != replaces && s.id != scan.id);
        if selected {
            if self.selected != replaces {
                self.all_hits = false;
            }
            self.selected = scan.id.clone();
        }
        let at = known.unwrap_or(0).min(self.scans.len());
        self.scans.insert(at, scan);
        self.scans.truncate(HISTORY_LIMIT);
        self.effect(Effect::SaveHistory);
    }

    fn notify(&mut self, scan: &Scan) {
        let text = match scan.verdict() {
            Verdict::Error => format!("{}: {}", scan.name, scan.error),
            Verdict::Malicious if scan.watched && !self.settings.notify_flagged => return,
            Verdict::Malicious => {
                let n = scan.stats.malicious;
                format!("{}: {n} engine{} flagged", scan.name, if n == 1 { "" } else { "s" })
            }
            Verdict::Suspicious if scan.watched && self.settings.notify_flagged => {
                format!("{}: flagged as suspicious", scan.name)
            }
            _ => return,
        };
        self.effect(Effect::Notify(Message::Warning { text, scan: scan.id.clone() }));
    }

    /// Gives up on rescans VirusTotal never started.
    pub fn expire_rescans(&mut self, now: i64) {
        let late = |s: &Scan| s.rescan_queued() && parse_iso(&s.scanned_at).is_none_or(|t| now - t > RESCAN_PATIENCE);
        let mut expired = false;
        for scan in self.scans.iter_mut().filter(|s| late(s)) {
            scan.status = Status::Completed;
            scan.phase.clear();
            scan.analysis_id.clear();
            expired = true;
        }
        if expired {
            self.notice = "VirusTotal has not started the rescan. Showing the previous report.".into();
            self.effect(Effect::SaveHistory);
        }
    }

    // ---- input ----

    pub fn select(&mut self, id: &str) {
        if self.selected != id {
            self.selected = id.into();
            self.all_hits = false;
            // With two panes, only the report starts over.
            self.scroll[if self.scene.wide() { 1 } else { 0 }] = 0.0;
        }
    }

    pub fn step(&mut self, by: isize) {
        let ids: Vec<String> = self.visible().map(|s| s.id.clone()).collect();
        if ids.is_empty() {
            return;
        }
        let at = ids.iter().position(|id| *id == self.selected).map_or(0, |i| i as isize + by);
        self.select(&ids[at.rem_euclid(ids.len() as isize) as usize]);
    }

    pub fn set_focus(&mut self, id: Id) {
        self.focus = Some(id);
        self.focus_ring = false;
        if let Some(edit) = self.edit() {
            edit.select_all();
        }
    }

    /// The text field that has the focus.
    pub fn edit(&mut self) -> Option<&mut Edit> {
        match self.focus? {
            Id::Lookup => Some(&mut self.lookup),
            Id::KeyInput => Some(&mut self.key),
            _ => None,
        }
    }

    pub fn activate(&mut self, id: Id) {
        if self.scene.widget(id).is_some_and(|w| w.disabled) {
            return;
        }
        match id {
            Id::Minimize => self.effect(Effect::Minimize),
            Id::Maximize => self.effect(Effect::Maximize),
            Id::Close => self.effect(Effect::Hide),
            Id::Lookup | Id::KeyInput => self.set_focus(id),
            Id::LookupGo => self.submit_lookup(),
            Id::File if self.key_set => self.effect(Effect::PickFiles),
            Id::File | Id::AddKey => self.ask_for_key(),
            Id::Settings => {
                self.page = Page::Settings;
                self.scroll[0] = 0.0;
                self.focus = None;
            }
            Id::Back => self.leave_settings(),
            Id::DismissNotice => self.notice.clear(),
            Id::KeySave => {
                let key = self.key.text.trim().to_string();
                if key.is_empty() { self.set_focus(Id::KeyInput) } else { self.effect(Effect::SaveKey(key)) }
            }
            Id::KeyGet => self.effect(Effect::OpenUrl("https://www.virustotal.com/gui/my-apikey".into())),
            Id::Watch => {
                self.settings.watch_downloads ^= true;
                self.effect(Effect::SaveSettings);
            }
            Id::Notify => {
                self.settings.notify_flagged ^= true;
                self.effect(Effect::SaveSettings);
            }
            Id::Startup => self.effect(Effect::SetStartup(!self.startup)),
            Id::Open | Id::MoreHits => {
                if let Some(url) = self.current().and_then(Scan::report_url) {
                    self.effect(Effect::OpenUrl(url));
                }
            }
            Id::Rescan => self.rescan(),
            Id::Copy => {
                if let Some(text) = self.current().and_then(Scan::copy_text).map(String::from) {
                    self.effect(Effect::Copy(text));
                }
            }
            Id::AllHits => self.all_hits ^= true,
            Id::Details => self.details ^= true,
            Id::Filter(filter) => self.filter = filter,
            Id::Row(index) => {
                let id = self.visible().nth(index).map(|s| s.id.clone());
                if let Some(id) = id {
                    self.select(&id);
                }
            }
            Id::Thumb(_) | Id::Text(_) => {}
        }
    }

    fn leave_settings(&mut self) {
        self.page = Page::Scans;
        self.key.clear();
        self.scroll[0] = 0.0;
        self.focus = None;
    }

    pub fn mouse_move(&mut self, x: f32, y: f32, hit: impl FnOnce(&Edit, f32) -> usize) -> bool {
        match self.drag {
            Some(Drag::Text) => {
                let area = self.focus.and_then(|id| self.scene.text_area(id));
                if let (Some(area), Some(edit)) = (area, self.edit()) {
                    let at = hit(edit, x - area.x);
                    edit.place(at, true);
                }
                true
            }
            Some(Drag::Thumb(pane, grab)) => {
                if let Some(p) = self.scene.panes.get(pane) {
                    self.scroll[pane] = p.scroll_for_thumb(y - grab);
                }
                true
            }
            None => {
                let hover = self.scene.at(x, y);
                std::mem::replace(&mut self.hover, hover) != hover
            }
        }
    }

    pub fn mouse_down(&mut self, x: f32, y: f32, double: bool, extend: bool, hit: impl FnOnce(&Edit, f32) -> usize) {
        let id = self.scene.at(x, y);
        self.pressed = id;
        self.focus_ring = false;
        match id {
            Some(Id::Thumb(pane)) => {
                if let Some(thumb) = self.scene.widget(Id::Thumb(pane)) {
                    self.drag = Some(Drag::Thumb(pane, y - thumb.rect.y));
                }
            }
            Some(id @ (Id::Lookup | Id::KeyInput)) => {
                let was = self.focus.replace(id) == Some(id);
                let Some(area) = self.scene.text_area(id) else { return };
                let Some(edit) = self.edit() else { return };
                if double {
                    edit.select_all();
                } else {
                    let at = hit(edit, x - area.x);
                    edit.place(at, extend && was);
                    self.drag = Some(Drag::Text);
                }
            }
            // Moving or resizing the window is no reason to leave a field.
            Some(Id::Minimize | Id::Maximize | Id::Close) => {}
            id => self.focus = id.filter(|id| self.scene.widget(*id).is_some_and(|w| w.focusable())),
        }
    }

    pub fn mouse_up(&mut self, x: f32, y: f32) {
        let pressed = self.pressed.take();
        if self.drag.take().is_none()
            && let Some(id) = pressed
            && self.scene.at(x, y) == Some(id)
        {
            self.activate(id);
        }
    }

    pub fn right_click(&mut self, x: f32, y: f32) {
        if let Some(id @ Id::Row(_)) = self.scene.at(x, y) {
            self.activate(id);
            self.effect(Effect::Menu(x, y));
        }
    }

    pub fn wheel(&mut self, x: f32, y: f32, notches: f32) {
        if let Some(pane) = self.scene.panes.iter().position(|p| p.rect.contains(x, y)) {
            self.scroll_by(pane, -notches * LINE * 1.5);
        }
    }

    fn scroll_by(&mut self, pane: usize, by: f32) {
        if let Some(p) = self.scene.panes.get(pane) {
            self.scroll[pane] = (self.scroll[pane] + by).clamp(0.0, p.max_scroll());
        }
    }

    pub fn char(&mut self, c: char) {
        if !c.is_control()
            && let Some(edit) = self.edit()
        {
            edit.insert(c.encode_utf8(&mut [0; 4]));
            self.lookup_error = false;
        }
    }

    pub fn paste(&mut self, text: &str) {
        if self.edit().is_none() {
            self.set_focus(Id::Lookup);
        }
        if let Some(edit) = self.edit() {
            edit.insert(text.trim());
            self.lookup_error = false;
        }
    }

    pub fn key(&mut self, key: Key, mods: Mods) {
        if key == Key::Tab {
            return self.tab(mods.shift);
        }
        if self.edit().is_some() {
            return self.edit_key(key, mods);
        }
        let report = usize::from(self.scene.wide());
        let page = self.scene.panes.get(report).map_or(0.0, |p| p.rect.h * 0.85);
        match (key, mods.ctrl) {
            (Key::Enter | Key::Space, _) => {
                if let Some(id) = self.focus {
                    self.activate(id);
                }
            }
            (Key::Escape, _) if self.page == Page::Settings => self.leave_settings(),
            (Key::Escape, _) => self.effect(Effect::Hide),
            (Key::Char('v'), true) => self.effect(Effect::PasteFiles),
            (Key::Char('c'), true) => self.activate(Id::Copy),
            (Key::Char('o'), true) => self.activate(Id::File),
            _ if mods.ctrl => {}
            // In the list, up and down walk through the rows as in any Windows list.
            (Key::Up | Key::Down, _) if matches!(self.focus, Some(Id::Row(_))) => {
                self.step(if key == Key::Up { -1 } else { 1 });
                let row = self.visible().position(|s| s.id == self.selected);
                self.focus = row.map(Id::Row);
                self.focus_ring = true;
                self.reveal_focus();
            }
            (Key::PageUp, _) => self.scroll_by(report, -page),
            (Key::PageDown, _) => self.scroll_by(report, page),
            (Key::Home, _) => self.scroll[report] = 0.0,
            (Key::End, _) => self.scroll_by(report, f32::MAX),
            (Key::Char('j') | Key::Down, _) => self.scroll_by(report, LINE),
            (Key::Char('k') | Key::Up, _) => self.scroll_by(report, -LINE),
            _ if self.page == Page::Settings => {}
            (Key::Char('h') | Key::Left, _) => self.step(-1),
            (Key::Char('l') | Key::Right, _) => self.step(1),
            (Key::Char('s'), _) => self.activate(Id::File),
            (Key::Char('u'), _) => self.set_focus(Id::Lookup),
            _ => {}
        }
    }

    fn edit_key(&mut self, key: Key, mods: Mods) {
        let focus = self.focus;
        let Some(edit) = self.edit() else { return };
        let go = match (key, mods.ctrl) {
            (Key::Left, false) => Some(Move::Left),
            (Key::Left, true) => Some(Move::WordLeft),
            (Key::Right, false) => Some(Move::Right),
            (Key::Right, true) => Some(Move::WordRight),
            (Key::Home, _) => Some(Move::Home),
            (Key::End, _) => Some(Move::End),
            _ => None,
        };
        if let Some(to) = go {
            return edit.go(to, mods.shift);
        }
        match (key, mods.ctrl) {
            (Key::Backspace, ctrl) => edit.delete(if ctrl { Move::WordLeft } else { Move::Left }),
            (Key::Delete, ctrl) => edit.delete(if ctrl { Move::WordRight } else { Move::Right }),
            (Key::Char('a'), true) => edit.select_all(),
            (Key::Char('z'), true) => edit.undo(),
            (Key::Char(c @ ('c' | 'x')), true) => {
                // As in Windows' own password boxes, a masked value cannot be copied out.
                if !edit.password && !edit.selected().is_empty() {
                    let text = edit.selected().to_string();
                    if c == 'x' {
                        edit.insert("");
                    }
                    self.effect(Effect::Copy(text));
                }
            }
            (Key::Char('v'), true) => self.effect(Effect::Paste),
            (Key::Enter, _) => self.activate(if focus == Some(Id::Lookup) { Id::LookupGo } else { Id::KeySave }),
            (Key::Escape, _) => self.focus = None,
            _ => {}
        }
    }

    fn tab(&mut self, back: bool) {
        let stops: Vec<Id> = self.scene.widgets.iter().filter(|w| w.focusable()).map(|w| w.id).collect();
        if stops.is_empty() {
            return;
        }
        let at = self.focus.and_then(|id| stops.iter().position(|s| *s == id));
        let next = match (at, back) {
            (None, false) => 0,
            (None, true) => stops.len() - 1,
            (Some(i), false) => (i + 1) % stops.len(),
            (Some(i), true) => (i + stops.len() - 1) % stops.len(),
        };
        self.set_focus(stops[next]);
        self.focus_ring = true;
        self.reveal_focus();
    }

    /// Scrolls so the focused control is in view.
    fn reveal_focus(&mut self) {
        let Some(rect) = self.focus.and_then(|id| self.scene.widget(id)).map(|w| w.rect) else { return };
        for (i, pane) in self.scene.panes.iter().enumerate() {
            if rect.x < pane.rect.x || rect.x >= pane.rect.right() || !self.scene.scrolls(self.focus) {
                continue;
            }
            let over = rect.bottom() + 8.0 - pane.rect.bottom();
            let under = pane.rect.y + 8.0 - rect.y;
            let by = if under > 0.0 { -under } else { over.max(0.0) };
            self.scroll[i] = (self.scroll[i] + by).clamp(0.0, pane.max_scroll());
            return;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn app() -> App {
        let mut app = App::new();
        app.key_set = true;
        app
    }

    fn add(app: &mut App, names: &[&str]) -> usize {
        app.add_files(names.iter().map(|n| format!("C:\\x\\{n}")).collect(), false, |_| Some(10), |_| true)
    }

    fn jobs(app: &mut App) -> Vec<Job> {
        app.take_effects().into_iter().filter_map(|e| if let Effect::Run(job) = e { Some(job) } else { None }).collect()
    }

    #[test]
    fn files_run_one_at_a_time() {
        let mut app = app();
        assert_eq!(add(&mut app, &["a", "b", "B"]), 2);
        let [Job::File(first)] = &jobs(&mut app)[..] else { panic!() };
        assert_eq!(first.name, "a");
        assert!(jobs(&mut app).is_empty());
        app.event(Event::JobDone);
        assert_eq!(jobs(&mut app).len(), 1);
    }

    #[test]
    fn files_wait_for_a_key() {
        let mut app = App::new();
        add(&mut app, &["a"]);
        assert!(jobs(&mut app).is_empty());
        assert_eq!((app.page, app.focus), (Page::Settings, Some(Id::KeyInput)));
        app.key_saved();
        assert_eq!((jobs(&mut app).len(), app.page), (1, Page::Scans));
    }

    #[test]
    fn large_files_ask_first() {
        let mut app = app();
        let sizes = |p: &str| match p {
            "big" => Some(ASK_ABOVE + 1),
            "folder" => None,
            _ => Some(api::MAX_FILE + 1),
        };
        // Over the hard limit there is nothing to ask: the scan itself reports the limit.
        let paths = ["big", "folder", "huge"].map(String::from).to_vec();
        assert_eq!(app.add_files(paths, false, sizes, |name| name != "big"), 1);
    }

    #[test]
    fn hashing_swaps_the_temporary_entry() {
        let mut app = app();
        let old = Scan { id: "sha".into(), name: "old".into(), status: Status::Completed, ..Default::default() };
        app.load(vec![Scan { id: "other".into(), ..Default::default() }, old]);
        let temp = Scan { id: "new-1".into(), status: Status::Hashing, ..Default::default() };
        app.event(Event::Update { replaces: "new-1".into(), scan: Box::new(temp.clone()) });
        assert_eq!((app.selected.as_str(), app.scans.len()), ("new-1", 3));
        let hashed = Scan { id: "sha".into(), name: "new".into(), ..temp };
        app.event(Event::Update { replaces: "new-1".into(), scan: Box::new(hashed) });
        let ids: Vec<_> = app.scans.iter().map(|s| (s.id.as_str(), s.name.as_str())).collect();
        assert_eq!(ids, [("sha", "new"), ("other", "")]);
        assert_eq!(app.selected, "sha");
    }

    #[test]
    fn background_updates_keep_the_selection() {
        let mut app = app();
        let scan = |id: &str| Scan { id: id.into(), ..Default::default() };
        app.load(vec![scan("a"), scan("b")]);
        app.event(Event::Update { replaces: "b".into(), scan: Box::new(scan("b")) });
        assert_eq!((app.selected.as_str(), app.scans[1].id.as_str()), ("a", "b"));
    }

    #[test]
    fn notifications() {
        let stats = |malicious, suspicious| Stats { malicious, suspicious, ..Default::default() };
        let scan =
            |watched, stats| Scan { id: "x".into(), name: "f".into(), status: Status::Completed, watched, stats, ..Default::default() };
        let told = |notify, scan: Scan| {
            let mut app = app();
            app.settings.notify_flagged = notify;
            app.event(Event::Finished { replaces: "x".into(), scan: Box::new(scan) });
            app.take_effects().iter().any(|e| matches!(e, Effect::Notify(_)))
        };
        assert!(told(false, scan(false, stats(1, 0))));
        assert!(!told(false, scan(false, stats(0, 1))));
        assert!(!told(false, scan(true, stats(1, 0))));
        assert!(told(true, scan(true, stats(1, 0))) && told(true, scan(true, stats(0, 1))));
        assert!(!told(true, scan(true, stats(0, 0))));
    }

    #[test]
    fn rescan_expires() {
        let mut app = app();
        let sha = "ab".repeat(32);
        let stats = Stats { harmless: 4, ..Default::default() };
        app.load(vec![Scan { id: sha.clone(), sha256: sha, status: Status::Completed, stats, ..Default::default() }]);
        app.rescan();
        assert!(app.scans[0].rescan_queued() && app.scans[0].has_report());
        app.expire_rescans(unix_now());
        assert!(app.scans[0].active());
        app.expire_rescans(unix_now() + RESCAN_PATIENCE + 5);
        assert!(!app.scans[0].active() && !app.notice.is_empty());
    }

    #[test]
    fn lookup_field() {
        let mut app = app();
        app.set_focus(Id::Lookup);
        "nonsense".chars().for_each(|c| app.char(c));
        app.key(Key::Enter, Mods::default());
        assert!(app.lookup_error && jobs(&mut app).is_empty());
        app.key(Key::Char('a'), Mods { ctrl: true, shift: false });
        app.paste("example.com\n");
        app.key(Key::Enter, Mods::default());
        assert!(!app.lookup_error && app.lookup.text.is_empty());
        assert!(matches!(&jobs(&mut app)[..], [Job::Indicator(scan)] if scan.path == "https://example.com/"));
    }
}
