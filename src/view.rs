//! Builds the window contents: what to draw, what can be clicked and what a screen reader
//! hears. Units are device-independent pixels.

use crate::api::KEY_REJECTED;
use crate::app::{App, COMMUNITY, Filter, Page};
use crate::edit::Edit;
use crate::icons::Icon;
use crate::model::*;
use crate::theme::{Color, Theme};

/// Wide enough for the list and the report side by side.
const TWO_PANES: f32 = 720.0;
const LIST_WIDTH: f32 = 300.0;
const MARGIN: f32 = 16.0;
/// The title bar. Windows gives its own the same height.
pub const TITLE: f32 = 32.0;
const TITLE_BUTTON: f32 = 46.0;
const TOP: f32 = TITLE + 48.0;
const FOOT: f32 = 28.0;
const ROW: f32 = 52.0;
const RADIUS: f32 = 4.0;

#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct Rect {
    pub x: f32,
    pub y: f32,
    pub w: f32,
    pub h: f32,
}

pub fn rect(x: f32, y: f32, w: f32, h: f32) -> Rect {
    Rect { x, y, w, h }
}

impl Rect {
    pub fn right(&self) -> f32 {
        self.x + self.w
    }
    pub fn bottom(&self) -> f32 {
        self.y + self.h
    }
    pub fn contains(&self, x: f32, y: f32) -> bool {
        x >= self.x && x < self.right() && y >= self.y && y < self.bottom()
    }
    pub fn overlaps(&self, other: &Rect) -> bool {
        self.x < other.right() && other.x < self.right() && self.y < other.bottom() && other.y < self.bottom()
    }
    pub fn inset(&self, by: f32) -> Rect {
        rect(self.x + by, self.y + by, self.w - 2.0 * by, self.h - 2.0 * by)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Id {
    Minimize,
    Maximize,
    Close,
    Lookup,
    LookupGo,
    File,
    Settings,
    Back,
    AddKey,
    DismissNotice,
    KeyInput,
    KeySave,
    KeyGet,
    Watch,
    Notify,
    Startup,
    Open,
    Rescan,
    Copy,
    AllHits,
    MoreHits,
    Details,
    Filter(Filter),
    Row(usize),
    Thumb(usize),
    /// Plain text, listed for screen readers only.
    Text(usize),
}

/// The Windows type ramp.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Style {
    Caption,
    Body,
    Strong,
    Subtitle,
    Code,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Role {
    Button,
    /// A title bar button: not a Tab stop, as everywhere in Windows.
    Caption,
    Link,
    Switch,
    Tab,
    Row,
    Input,
    Expander,
    Label,
    Heading,
    /// Read out when it changes.
    Live,
    None,
}

#[derive(Clone, Debug)]
pub struct Widget {
    pub id: Id,
    pub rect: Rect,
    pub role: Role,
    pub label: String,
    /// On, selected or expanded, for the roles that have such a state.
    pub on: bool,
    pub disabled: bool,
}

impl Widget {
    pub fn focusable(&self) -> bool {
        !self.disabled && !matches!(self.role, Role::Label | Role::Heading | Role::Live | Role::Caption | Role::None)
    }
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Align {
    Left,
    Center,
    Right,
}

#[derive(Clone, Debug)]
pub enum Item {
    Fill {
        rect: Rect,
        radius: f32,
        color: Color,
    },
    Stroke {
        rect: Rect,
        radius: f32,
        color: Color,
        width: f32,
    },
    /// One line, trimmed with an ellipsis, centred vertically; or wrapped from the top.
    Text {
        rect: Rect,
        text: String,
        style: Style,
        color: Color,
        align: Align,
        wrap: bool,
    },
    Icon {
        rect: Rect,
        icon: Icon,
        color: Color,
    },
    Logo(Rect),
    /// `None` runs an indeterminate animation.
    Progress {
        rect: Rect,
        value: Option<f32>,
        color: Color,
    },
    Clip(Rect),
    Unclip,
}

impl Item {
    pub fn rect(&self) -> Option<Rect> {
        match self {
            Item::Fill { rect, .. } | Item::Stroke { rect, .. } | Item::Text { rect, .. } => Some(*rect),
            Item::Icon { rect, .. } | Item::Progress { rect, .. } => Some(*rect),
            Item::Logo(rect) => Some(*rect),
            Item::Clip(_) | Item::Unclip => None,
        }
    }
}

#[derive(Clone, Debug, Default)]
pub struct Pane {
    pub rect: Rect,
    pub content: f32,
}

impl Pane {
    pub fn max_scroll(&self) -> f32 {
        (self.content - self.rect.h).max(0.0)
    }

    fn thumb(&self, scroll: f32) -> Option<Rect> {
        let max = self.max_scroll();
        if max < 1.0 {
            return None;
        }
        let track = self.rect.h - 8.0;
        let height = (track * self.rect.h / self.content).max(32.0);
        let y = self.rect.y + 4.0 + (track - height) * (scroll / max).clamp(0.0, 1.0);
        Some(rect(self.rect.right() - 12.0, y, 12.0, height))
    }

    pub fn scroll_for_thumb(&self, y: f32) -> f32 {
        let track = self.rect.h - 8.0;
        let height = (track * self.rect.h / self.content).max(32.0);
        let at = (y - self.rect.y - 4.0) / (track - height).max(1.0);
        at.clamp(0.0, 1.0) * self.max_scroll()
    }
}

#[derive(Default)]
pub struct Scene {
    pub items: Vec<Item>,
    pub widgets: Vec<Widget>,
    pub panes: Vec<Pane>,
    /// The caret and where the text of each field starts.
    pub caret: Option<Rect>,
    texts: Vec<(Id, Rect)>,
    /// Widgets from this range live inside a scrolling pane.
    scrolling: std::ops::Range<usize>,
}

impl Scene {
    pub fn wide(&self) -> bool {
        self.panes.len() > 1
    }

    pub fn widget(&self, id: Id) -> Option<&Widget> {
        self.widgets.iter().find(|w| w.id == id)
    }

    pub fn text_area(&self, id: Id) -> Option<Rect> {
        self.texts.iter().find(|(i, _)| *i == id).map(|(_, r)| *r)
    }

    pub fn scrolls(&self, id: Option<Id>) -> bool {
        id.is_some_and(|id| self.widgets[self.scrolling.clone()].iter().any(|w| w.id == id))
    }

    pub fn at(&self, x: f32, y: f32) -> Option<Id> {
        let (index, widget) = self
            .widgets
            .iter()
            .enumerate()
            .rfind(|(_, w)| w.rect.contains(x, y) && !matches!(w.role, Role::Label | Role::Heading | Role::Live))?;
        if self.scrolling.contains(&index) && !self.panes.iter().any(|p| p.rect.contains(x, y)) {
            return None;
        }
        Some(widget.id)
    }

    /// The part of the window that moves while something runs.
    pub fn animated(&self) -> Option<Rect> {
        self.items.iter().find_map(|item| match item {
            Item::Progress { rect, value: None, .. } => Some(*rect),
            _ => None,
        })
    }
}

pub trait Measure {
    fn size(&mut self, text: &str, style: Style, width: Option<f32>) -> (f32, f32);
    fn caret(&mut self, text: &str, style: Style, at: usize) -> f32;
}

struct Ui<'a> {
    m: &'a mut dyn Measure,
    t: &'a Theme,
    app: &'a App,
    out: Scene,
    active: bool,
}

/// Lays out the window. Returns the scene and the scroll offsets clamped to the content.
pub fn build(app: &App, theme: &Theme, m: &mut dyn Measure, w: f32, h: f32, active: bool) -> (Scene, [f32; 2]) {
    let mut ui = Ui { m, t: theme, app, out: Scene::default(), active };
    let mut scroll = app.scroll;
    ui.title_bar(w);
    if app.page == Page::Settings {
        ui.settings_head();
    } else {
        ui.command_bar(w);
    }
    let from = ui.out.widgets.len();
    let body = rect(0.0, TOP, w, (h - TOP - FOOT).max(0.0));
    if app.page == Page::Settings {
        scroll[0] = ui.pane(body, scroll[0], |ui, x, y, w| {
            let width = w.min(640.0);
            ui.settings(x, y, width)
        });
    } else if w >= TWO_PANES {
        let list = rect(0.0, body.y, LIST_WIDTH, body.h);
        let report = rect(LIST_WIDTH, body.y, w - LIST_WIDTH, body.h);
        scroll[0] = ui.pane(list, scroll[0], Ui::recent);
        scroll[1] = ui.pane(report, scroll[1], |ui, x, y, w| {
            let y = ui.info_bars(x, y, w);
            ui.report(x, y, w, body.h)
        });
    } else {
        scroll[0] = ui.pane(body, scroll[0], |ui, x, y, w| {
            let y = ui.info_bars(x, y, w);
            let y = ui.report(x, y, w, body.h);
            if ui.app.scans.is_empty() { y } else { ui.recent(x, y + 12.0, w) }
        });
    }
    ui.out.scrolling = from..ui.out.widgets.len();
    ui.foot(w, h);
    if app.drop_target {
        ui.drop_overlay(w, h);
    }
    (ui.out, scroll)
}

impl Ui<'_> {
    // ---- primitives ----

    fn fill(&mut self, rect: Rect, radius: f32, color: Color) {
        self.out.items.push(Item::Fill { rect, radius, color });
    }

    fn stroke(&mut self, rect: Rect, radius: f32, color: Color) {
        self.out.items.push(Item::Stroke { rect, radius, color, width: 1.0 });
    }

    fn icon(&mut self, x: f32, y: f32, size: f32, icon: Icon, color: Color) {
        self.out.items.push(Item::Icon { rect: rect(x, y, size, size), icon, color });
    }

    fn put(&mut self, rect: Rect, text: impl Into<String>, style: Style, color: Color, align: Align) {
        self.out.items.push(Item::Text { rect, text: text.into(), style, color, align, wrap: false });
    }

    /// One line of text for the eye and the screen reader.
    fn line(&mut self, rect: Rect, text: impl Into<String>, style: Style, color: Color, role: Role) {
        let text = text.into();
        self.say(rect, &text, role);
        self.put(rect, text, style, color, Align::Left);
    }

    /// Wrapped text; returns its height.
    fn wrapped(&mut self, x: f32, y: f32, w: f32, text: &str, style: Style, color: Color) -> f32 {
        let height = self.m.size(text, style, Some(w)).1;
        let area = rect(x, y, w, height);
        self.say(area, text, Role::Label);
        self.out.items.push(Item::Text { rect: area, text: text.into(), style, color, align: Align::Left, wrap: true });
        height
    }

    fn say(&mut self, rect: Rect, text: &str, role: Role) {
        let id = Id::Text(self.out.widgets.len());
        self.out.widgets.push(Widget { id, rect, role, label: text.into(), on: false, disabled: false });
    }

    fn width(&mut self, text: &str, style: Style) -> f32 {
        self.m.size(text, style, None).0.ceil()
    }

    fn widget(&mut self, id: Id, rect: Rect, role: Role, label: &str, on: bool, disabled: bool) {
        self.out.widgets.push(Widget { id, rect, role, label: label.into(), on, disabled });
        if self.app.focus == Some(id) && self.app.focus_ring && self.active && role != Role::Input {
            let color = self.t.focus;
            self.out.items.push(Item::Stroke { rect: rect.inset(-2.0), radius: RADIUS + 2.0, color, width: 2.0 });
        }
    }

    fn hot(&self, id: Id) -> (bool, bool) {
        let hover = self.app.hover == Some(id);
        (hover && self.app.pressed.is_none(), hover && self.app.pressed == Some(id))
    }

    /// Transparent until the pointer is over it.
    fn subtle(&mut self, id: Id, area: Rect, radius: f32) {
        match self.hot(id) {
            (_, true) => self.fill(area, radius, self.t.subtle_press),
            (true, _) => self.fill(area, radius, self.t.subtle_hover),
            _ => {}
        }
    }

    fn icon_button(&mut self, id: Id, area: Rect, icon: Icon, size: f32, label: &str) {
        self.subtle(id, area, RADIUS);
        let color = if self.hot(id).1 { self.t.text2 } else { self.t.text };
        self.icon(area.x + (area.w - size) / 2.0, area.y + (area.h - size) / 2.0, size, icon, color);
        self.widget(id, area, Role::Button, label, false, false);
    }

    fn button_width(&mut self, icon: Option<Icon>, label: &str) -> f32 {
        self.width(label, Style::Body) + 24.0 + if icon.is_some() { 24.0 } else { 0.0 }
    }

    fn button(&mut self, id: Id, x: f32, y: f32, icon: Option<Icon>, label: &str, accent: bool) -> f32 {
        let w = self.button_width(icon, label);
        let area = rect(x, y, w, 32.0);
        let (hover, press) = self.hot(id);
        let t = self.t;
        let text = if accent {
            self.fill(
                area,
                RADIUS,
                t.accent.fade(if press {
                    0.8
                } else if hover {
                    0.9
                } else {
                    1.0
                }),
            );
            t.on_accent
        } else {
            self.fill(
                area,
                RADIUS,
                if press {
                    t.control_press
                } else if hover {
                    t.control_hover
                } else {
                    t.control
                },
            );
            self.stroke(area, RADIUS, t.control_stroke);
            if !press {
                // The slightly darker lower edge that lifts a Windows button.
                self.fill(rect(x + 2.0, y + 31.0, w - 4.0, 1.0), 0.0, t.control_edge);
            }
            if press { t.text2 } else { t.text }
        };
        let mut left = x + 12.0;
        if let Some(icon) = icon {
            self.icon(left, y + 8.0, 16.0, icon, text);
            left += 24.0;
        }
        self.put(rect(left, y, w, 32.0), label, Style::Body, text, Align::Left);
        self.widget(id, area, Role::Button, label, false, false);
        w
    }

    fn link(&mut self, id: Id, x: f32, y: f32, label: &str) -> f32 {
        let w = self.width(label, Style::Body) + 24.0;
        let area = rect(x, y, w, 32.0);
        self.subtle(id, area, RADIUS);
        self.put(rect(x + 12.0, y, w, 32.0), label, Style::Body, self.t.accent_text, Align::Left);
        self.widget(id, area, Role::Link, label, false, false);
        w
    }

    fn input(&mut self, id: Id, area: Rect, edit: &Edit, placeholder: &str, right: f32, invalid: bool) {
        let t = self.t;
        let focused = self.app.focus == Some(id) && self.active;
        let hover = self.app.hover == Some(id);
        self.fill(
            area,
            RADIUS,
            if focused {
                t.input_focus
            } else if hover {
                t.control_hover
            } else {
                t.control
            },
        );
        self.stroke(area, RADIUS, t.control_stroke);
        let line = if invalid {
            t.critical
        } else if focused {
            t.accent
        } else {
            t.strong
        };
        let thick = if focused || invalid { 2.0 } else { 1.0 };
        self.fill(rect(area.x + 1.0, area.bottom() - thick, area.w - 2.0, thick), thick / 2.0, line);

        let mut inner = rect(area.x + 11.0, area.y, area.w - 11.0 - right, area.h);
        self.out.items.push(Item::Clip(rect(inner.x - 1.0, inner.y, inner.w + 2.0, inner.h)));
        let shown = edit.shown();
        if shown.is_empty() {
            self.put(inner, placeholder, Style::Body, if focused { t.text3 } else { t.text2 }, Align::Left);
        }
        let caret = self.m.caret(&shown, Style::Body, edit.to_shown(edit.caret));
        if focused {
            // Keep the caret in view when the text is longer than the field.
            inner.x -= (caret - inner.w + 2.0).max(0.0);
        }
        let middle = area.y + area.h / 2.0;
        let (from, to) = edit.selection();
        if focused && from != to {
            let a = self.m.caret(&shown, Style::Body, edit.to_shown(from));
            let b = self.m.caret(&shown, Style::Body, edit.to_shown(to));
            self.fill(rect(inner.x + a, middle - 10.0, b - a, 20.0), 0.0, t.accent.fade(0.4));
        }
        if !shown.is_empty() {
            self.put(rect(inner.x, inner.y, 100_000.0, inner.h), shown, Style::Body, t.text, Align::Left);
        }
        self.out.items.push(Item::Unclip);
        if focused {
            self.out.caret = Some(rect(inner.x + caret, middle - 9.0, 1.0, 18.0));
        }
        self.out.texts.push((id, inner));
        self.widget(id, rect(area.x, area.y, area.w - right + 11.0, area.h), Role::Input, placeholder, false, false);
    }

    fn card(&mut self, area: Rect, color: Color) {
        self.fill(area, RADIUS, color);
        self.stroke(area, RADIUS, self.t.card_stroke);
    }

    /// Draws a card whose height is known only after its content has been laid out.
    fn card_around(&mut self, x: f32, y: f32, w: f32, color: Color, content: impl FnOnce(&mut Self) -> f32) -> f32 {
        let at = self.out.items.len();
        let bottom = content(self);
        let area = rect(x, y, w, bottom - y);
        let stroke = self.t.card_stroke;
        self.out.items.splice(
            at..at,
            [Item::Fill { rect: area, radius: RADIUS, color }, Item::Stroke { rect: area, radius: RADIUS, color: stroke, width: 1.0 }],
        );
        bottom
    }

    fn pane(&mut self, area: Rect, scroll: f32, content: impl FnOnce(&mut Self, f32, f32, f32) -> f32) -> f32 {
        let (items, widgets) = (self.out.items.len(), self.out.widgets.len());
        self.out.items.push(Item::Clip(area));
        let bottom = content(self, area.x + MARGIN, area.y + 4.0, area.w - 2.0 * MARGIN);
        let pane = Pane { rect: area, content: bottom - area.y + 12.0 };
        let scroll = scroll.clamp(0.0, pane.max_scroll());
        // Lay out at the top, then move everything: the offset can only be clamped now.
        if scroll > 0.0 {
            for item in &mut self.out.items[items + 1..] {
                match item {
                    Item::Fill { rect, .. } | Item::Stroke { rect, .. } | Item::Text { rect, .. } => rect.y -= scroll,
                    Item::Icon { rect, .. } | Item::Progress { rect, .. } | Item::Clip(rect) | Item::Logo(rect) => rect.y -= scroll,
                    Item::Unclip => {}
                }
            }
            for widget in &mut self.out.widgets[widgets..] {
                widget.rect.y -= scroll;
            }
            for (_, area) in self.out.texts.iter_mut() {
                area.y -= scroll;
            }
            if let Some(caret) = self.out.caret.as_mut().filter(|_| self.app.focus == Some(Id::KeyInput)) {
                caret.y -= scroll;
            }
        }
        self.out.items.push(Item::Unclip);
        if let Some(thumb) = pane.thumb(scroll) {
            let id = Id::Thumb(self.out.panes.len());
            let wide = self.app.hover == Some(id) || self.app.pressed == Some(id);
            let w = if wide { 6.0 } else { 2.0 };
            self.fill(rect(thumb.right() - w - 3.0, thumb.y, w, thumb.h), w / 2.0, self.t.strong);
            self.widget(id, thumb, Role::None, "", false, false);
        }
        self.out.panes.push(pane);
        scroll
    }

    // ---- title bar ----

    fn title_bar(&mut self, w: f32) {
        let t = self.t;
        let text = if self.active { t.text } else { t.text3 };
        self.out.items.push(Item::Logo(rect(MARGIN, 8.0, 16.0, 16.0)));
        self.put(rect(MARGIN + 28.0, 0.0, 200.0, TITLE), "VirusTotal Tray", Style::Caption, text, Align::Left);
        let (icon, label) = if self.app.maximized { (Icon::Restore, "Restore") } else { (Icon::Maximize, "Maximize") };
        let buttons = [(Id::Minimize, Icon::Minimize, "Minimize"), (Id::Maximize, icon, label), (Id::Close, Icon::Clear, "Close")];
        for (i, (id, icon, label)) in buttons.into_iter().enumerate() {
            let area = rect(w - TITLE_BUTTON * (3 - i) as f32, 0.0, TITLE_BUTTON, TITLE);
            let (hover, press) = self.hot(id);
            let mut color = if hover {
                t.text
            } else if press {
                t.text2
            } else {
                text
            };
            if id == Id::Close && (hover || press) {
                self.fill(area, 0.0, t.close.fade(if press { 0.9 } else { 1.0 }));
                color = t.on_close;
            } else {
                self.subtle(id, area, 0.0);
            }
            self.icon(area.x + 17.0, 10.0, 12.0, icon, color);
            self.widget(id, area, Role::Caption, label, false, false);
        }
    }

    // ---- scans ----

    fn command_bar(&mut self, w: f32) {
        let app = self.app;
        let gear = rect(w - MARGIN - 32.0, TITLE + 8.0, 32.0, 32.0);
        let file = self.button_width(Some(Icon::DocumentAdd), "Scan file");
        let input = rect(MARGIN, TITLE + 8.0, gear.x - 4.0 - file - 8.0 - MARGIN, 32.0);
        self.input(Id::Lookup, input, &app.lookup, "URL or IP address", 36.0, app.lookup_error);
        self.icon_button(Id::LookupGo, rect(input.right() - 32.0, TITLE + 11.0, 28.0, 26.0), Icon::Go, 16.0, "Scan URL or IP address");
        self.button(Id::File, input.right() + 8.0, TITLE + 8.0, Some(Icon::DocumentAdd), "Scan file", true);
        self.icon_button(Id::Settings, gear, Icon::Settings, 20.0, "Settings");
    }

    fn info_bars(&mut self, x: f32, mut y: f32, w: f32) -> f32 {
        let (app, t) = (self.app, self.t);
        if app.lookup_error {
            y = self.info_bar(x, y, w, Icon::Failed, t.critical, t.critical_fill, "Enter a URL or an IP address.", None);
        }
        if !app.key_set {
            let text = "Add a VirusTotal API key to start scanning.";
            y = self.info_bar(x, y, w, Icon::Caution, t.caution, t.caution_fill, text, Some((Id::AddKey, "Add key")));
        } else if app.notice == KEY_REJECTED {
            y = self.info_bar(x, y, w, Icon::Failed, t.critical, t.critical_fill, &app.notice, Some((Id::AddKey, "Replace key")));
        } else if !app.notice.is_empty() {
            y = self.info_bar(x, y, w, Icon::Info, t.accent, t.card, &app.notice, Some((Id::DismissNotice, "")));
        }
        y
    }

    #[allow(clippy::too_many_arguments)]
    fn info_bar(&mut self, x: f32, y: f32, w: f32, icon: Icon, color: Color, fill: Color, text: &str, action: Option<(Id, &str)>) -> f32 {
        let right = match action {
            Some((_, "")) => 40.0,
            Some((_, label)) => self.button_width(None, label) + 16.0,
            None => 12.0,
        };
        let inner = w - 44.0 - right;
        let height = self.m.size(text, Style::Body, Some(inner)).1.max(20.0) + 28.0;
        let area = rect(x, y, w, height);
        self.card(area, fill);
        self.icon(x + 16.0, y + 16.0, 16.0, icon, color);
        self.wrapped(x + 44.0, y + 14.0, inner, text, Style::Body, self.t.text);
        match action {
            Some((id, "")) => self.icon_button(id, rect(area.right() - 36.0, y + 8.0, 32.0, 32.0), Icon::Clear, 12.0, "Dismiss"),
            Some((id, label)) => {
                self.button(id, area.right() - right + 8.0, y + (height - 32.0) / 2.0, None, label, false);
            }
            None => {}
        }
        area.bottom() + 8.0
    }

    fn report(&mut self, x: f32, y: f32, w: f32, room: f32) -> f32 {
        let Some(scan) = self.app.current() else {
            return self.empty(x, y, w, room);
        };
        let t = self.t;
        let verdict = scan.verdict();
        let color = verdict_color(t, verdict);
        let fill = match verdict {
            Verdict::Malicious => t.critical_fill,
            Verdict::Suspicious => t.caution_fill,
            _ => t.card,
        };
        let (left, inner) = (x + 16.0, w - 32.0);

        let y = self.card_around(x, y, w, fill, |ui| {
            let mut y = y + 16.0;
            let icon = match verdict {
                Verdict::Clean => Icon::Shield,
                Verdict::Malicious => Icon::Danger,
                Verdict::Suspicious => Icon::Warning,
                Verdict::Error => Icon::Failed,
                Verdict::Pending => Icon::Search,
            };
            ui.icon(left, y, 32.0, icon, if verdict == Verdict::Pending { t.text2 } else { color });
            let ratio = if scan.has_report() { ratio(scan) } else { String::new() };
            let ratio_w = ui.width(&ratio, Style::Subtitle);
            ui.put(rect(left, y, inner, 32.0), ratio.clone(), Style::Subtitle, color, Align::Right);
            let head = rect(left + 44.0, y, inner - 44.0 - ratio_w - 8.0, 32.0);
            ui.line(head, headline(scan), Style::Subtitle, t.text, Role::Live);
            if !ratio.is_empty() {
                let flagged = scan.stats.malicious.max(if scan.stats.malicious == 0 { scan.stats.suspicious } else { 0 });
                let text = format!("{flagged} of {} engines", scan.stats.total());
                ui.say(rect(left + inner - ratio_w, y, ratio_w, 32.0), &text, Role::Label);
            }
            y += 42.0;
            ui.line(rect(left, y, inner, 20.0), &scan.name, Style::Strong, t.text, Role::Label);
            y += 22.0;
            let about = about(scan);
            if !about.is_empty() {
                y += ui.wrapped(left, y, inner, &about, Style::Caption, t.text2);
            }
            y += 12.0;

            if scan.active() {
                let value = scan.progress.map(|p| f32::from(p) / 100.0);
                ui.out.items.push(Item::Progress { rect: rect(left, y, inner, 3.0), value, color: t.accent });
                y += 15.0;
            }
            if scan.has_report() && scan.stats.total() > 0 {
                y = ui.meter(left, y, inner, scan);
            }
            ui.actions(left, y, inner, scan)
        });
        let y = self.hits(x, y + 4.0, w, scan);
        self.details(x, y, w, scan)
    }

    /// How the engines voted, as one bar with a legend.
    fn meter(&mut self, x: f32, y: f32, w: f32, scan: &Scan) -> f32 {
        let t = self.t;
        let s = &scan.stats;
        let other = s.total() - s.malicious - s.suspicious - s.clean();
        let parts = [
            (s.malicious, "malicious", t.critical),
            (s.suspicious, "suspicious", t.caution),
            (s.clean(), "clean", t.success),
            (other, "no result", t.strong),
        ];
        let count = parts.iter().filter(|p| p.0 > 0).count() as f32;
        let mut at = x;
        let mut legend = x;
        for (n, label, color) in parts {
            if n > 0 {
                // One hit among seventy must still be visible.
                let room = w - 2.0 * (count - 1.0) - 4.0 * count;
                let part = 4.0 + room * n as f32 / s.total() as f32;
                self.fill(rect(at, y, part, 4.0), 2.0, color);
                at += part + 2.0;
            }
            if n > 0 || label != "no result" {
                self.fill(rect(legend, y + 18.0, 6.0, 6.0), 3.0, color);
                let text = format!("{n} {label}");
                let width = self.width(&text, Style::Caption);
                self.line(rect(legend + 10.0, y + 12.0, width + 2.0, 18.0), text, Style::Caption, t.text2, Role::Label);
                legend += width + 22.0;
            }
        }
        y + 42.0
    }

    fn actions(&mut self, x: f32, y: f32, w: f32, scan: &Scan) -> f32 {
        let copy = match scan.kind {
            Kind::File => "Copy hash",
            Kind::Url => "Copy URL",
            Kind::Ip => "Copy IP",
        };
        let known = scan.api_id().is_some();
        let buttons = [
            (Id::Open, Icon::Open, "Open report", known && scan.has_report()),
            (Id::Rescan, Icon::Sync, "Rescan", known && !scan.active()),
            (Id::Copy, Icon::Copy, copy, scan.copy_text().is_some()),
        ];
        let (mut left, mut top, mut any) = (x, y, false);
        for (id, icon, label, show) in buttons {
            if !show {
                continue;
            }
            let width = self.button_width(Some(icon), label);
            if any && left + width > x + w {
                left = x;
                top += 40.0;
            }
            self.button(id, left, top, Some(icon), label, false);
            left += width + 8.0;
            any = true;
        }
        if any { top + 48.0 } else { y + 4.0 }
    }

    fn hits(&mut self, x: f32, y: f32, w: f32, scan: &Scan) -> f32 {
        if !scan.has_report() || scan.hits.is_empty() {
            return y;
        }
        let (app, t) = (self.app, self.t);
        let bottom = self.card_around(x, y, w, t.card, |ui| {
            ui.line(rect(x + 16.0, y, w - 32.0, 40.0), "Detections", Style::Strong, t.text, Role::Heading);
            let mut y = y + 40.0;
            let shown = if app.all_hits { scan.hits.len() } else { 3 };
            for hit in scan.hits.iter().take(shown) {
                ui.fill(rect(x + 1.0, y, w - 2.0, 1.0), 0.0, t.divider);
                let bad = hit.category == "malicious";
                let result = if hit.result.is_empty() { &hit.category } else { &hit.result };
                ui.fill(rect(x + 16.0, y + 15.0, 6.0, 6.0), 3.0, if bad { t.critical } else { t.caution });
                let engine = (w - 48.0) * 0.42;
                ui.put(rect(x + 30.0, y, engine, 36.0), &hit.engine, Style::Body, t.text, Align::Left);
                let area = rect(x + 38.0 + engine, y, w - engine - 54.0, 36.0);
                ui.put(area, result, Style::Body, t.text2, Align::Right);
                ui.say(rect(x, y, w, 36.0), &format!("{}: {result}, {}", hit.engine, hit.category), Role::Label);
                y += 36.0;
            }
            if scan.hits.len() > 3 {
                ui.fill(rect(x + 1.0, y, w - 2.0, 1.0), 0.0, t.divider);
                let label = if app.all_hits { "Show fewer".to_string() } else { format!("Show all {}", scan.hits.len()) };
                let used = ui.link(Id::AllHits, x + 4.0, y + 4.0, &label);
                let found = scan.stats.malicious + scan.stats.suspicious;
                if app.all_hits && found as usize > scan.hits.len() && scan.api_id().is_some() {
                    let more = format!("{} more on VirusTotal", found as usize - scan.hits.len());
                    ui.link(Id::MoreHits, x + 4.0 + used, y + 4.0, &more);
                }
                y += 40.0;
            }
            y
        });
        bottom + 4.0
    }

    fn details(&mut self, x: f32, y: f32, w: f32, scan: &Scan) -> f32 {
        let hash = scan.sha256.len() == 64;
        if !hash && scan.path.is_empty() {
            return y;
        }
        let (open, t) = (self.app.details, self.t);
        self.card_around(x, y, w, t.card, |ui| {
            let head = rect(x, y, w, 40.0);
            ui.subtle(Id::Details, head, RADIUS);
            ui.put(rect(x + 16.0, y, w, 40.0), "Details", Style::Strong, t.text, Align::Left);
            let chevron = if open { Icon::ChevronUp } else { Icon::ChevronDown };
            ui.icon(x + w - 32.0, y + 12.0, 16.0, chevron, t.text);
            ui.widget(Id::Details, head, Role::Expander, "Details", open, false);
            let mut y = y + 40.0;
            if open {
                ui.fill(rect(x + 1.0, y, w - 2.0, 1.0), 0.0, t.divider);
                y += 12.0;
                let place = if scan.kind == Kind::Url { "URL" } else { "Location" };
                for (label, text, style) in [("SHA-256", &scan.sha256, Style::Code), (place, &scan.path, Style::Body)] {
                    if text.is_empty() {
                        continue;
                    }
                    ui.line(rect(x + 16.0, y, w - 32.0, 16.0), label, Style::Caption, t.text2, Role::Label);
                    y += 18.0;
                    y += ui.wrapped(x + 16.0, y, w - 32.0, text, style, t.text) + 12.0;
                }
            }
            y
        })
    }

    fn recent(&mut self, x: f32, y: f32, w: f32) -> f32 {
        let (app, t) = (self.app, self.t);
        self.line(rect(x, y, 80.0, 32.0), "Recent", Style::Strong, t.text, Role::Heading);
        if app.scans.len() > 1 {
            let count = |test: fn(Verdict) -> bool| app.scans.iter().filter(|s| test(s.verdict())).count();
            let flagged = count(|v| matches!(v, Verdict::Malicious | Verdict::Suspicious));
            let labels = [
                (Filter::All, "All".to_string()),
                (Filter::Flagged, format!("Flagged {flagged}")),
                (Filter::Clean, format!("Clean {}", count(|v| v == Verdict::Clean))),
            ];
            let widths = labels.each_ref().map(|(_, text)| self.width(text, Style::Body) + 16.0);
            let mut left = x + w - widths.iter().sum::<f32>() + 8.0;
            for ((filter, label), width) in labels.iter().zip(widths) {
                let (id, on) = (Id::Filter(*filter), app.filter == *filter);
                let area = rect(left, y, width, 32.0);
                let color = if on || self.hot(id).0 { t.text } else { t.text2 };
                self.put(area, label, Style::Body, color, Align::Center);
                if on {
                    self.fill(rect(left + (width - 16.0) / 2.0, y + 28.0, 16.0, 3.0), 1.5, t.accent);
                }
                self.widget(id, area, Role::Tab, label, on, false);
                left += width;
            }
        }
        let mut y = y + 38.0;
        for (index, scan) in app.visible().enumerate() {
            let id = Id::Row(index);
            let area = rect(x - 4.0, y, w + 8.0, ROW - 2.0);
            let selected = scan.id == app.selected;
            if selected {
                self.fill(area, RADIUS, t.subtle_hover);
                self.fill(rect(area.x, y + (area.h - 16.0) / 2.0, 3.0, 16.0), 1.5, t.accent);
            }
            self.subtle(id, area, RADIUS);
            let icon = match scan.kind {
                Kind::File => Icon::File,
                Kind::Url => Icon::Globe,
                Kind::Ip => Icon::Server,
            };
            self.icon(x + 8.0, y + 15.0, 20.0, icon, t.text2);
            let verdict = scan.verdict();
            let result = match verdict {
                Verdict::Error => "Failed".into(),
                Verdict::Pending => scan.progress.map_or("…".into(), |p| format!("{p}%")),
                _ => ratio(scan),
            };
            let result_w = self.width(&result, Style::Strong);
            let end = x + w - 8.0;
            let color = if verdict == Verdict::Pending { t.text2 } else { verdict_color(t, verdict) };
            self.put(rect(end - result_w - 2.0, y, result_w + 2.0, area.h), result, Style::Strong, color, Align::Right);
            let text_w = end - result_w - 12.0 - (x + 40.0);
            self.put(rect(x + 40.0, y + 6.0, text_w, 20.0), &scan.name, Style::Body, t.text, Align::Left);
            let sub = about(scan);
            self.put(rect(x + 40.0, y + 27.0, text_w, 16.0), &sub, Style::Caption, t.text2, Align::Left);
            let label = format!("{}, {}, {sub}", scan.name, headline(scan));
            self.widget(id, area, Role::Row, &label, selected, false);
            y += ROW;
        }
        if app.visible().next().is_none() {
            let text = if app.filter == Filter::Flagged { "No flagged scans." } else { "No clean scans." };
            self.line(rect(x, y, w, 32.0), text, Style::Body, t.text2, Role::Label);
            y += 32.0;
        }
        y
    }

    fn empty(&mut self, x: f32, y: f32, w: f32, room: f32) -> f32 {
        let t = self.t;
        let height = (room - (y - TOP) - 16.0).max(180.0);
        let top = y + (height - 132.0) / 2.0;
        self.icon(x + (w - 40.0) / 2.0, top, 40.0, Icon::Drop, t.text2);
        self.say(rect(x, top + 52.0, w, 28.0), "Drop files here to scan them", Role::Heading);
        self.put(rect(x, top + 52.0, w, 28.0), "Drop files here to scan them", Style::Subtitle, t.text, Align::Center);
        for (i, text) in
            ["Press S to pick a file, or U to enter a URL or an IP address.", "You can also copy files in Explorer and press Ctrl+V."]
                .iter()
                .enumerate()
        {
            let area = rect(x, top + 88.0 + 20.0 * i as f32, w, 20.0);
            self.say(area, text, Role::Label);
            self.put(area, *text, Style::Caption, t.text2, Align::Center);
        }
        y + height
    }

    fn drop_overlay(&mut self, w: f32, h: f32) {
        let t = self.t;
        let area = rect(8.0, TITLE, w - 16.0, h - TITLE - 8.0);
        self.fill(area, 8.0, t.flyout.fade(0.96));
        self.out.items.push(Item::Stroke { rect: area.inset(1.0), radius: 7.0, color: t.accent, width: 2.0 });
        self.icon((w - 40.0) / 2.0, h / 2.0 - 52.0, 40.0, Icon::Drop, t.accent);
        self.put(rect(0.0, h / 2.0, w, 28.0), "Drop to scan", Style::Subtitle, t.text, Align::Center);
    }

    fn foot(&mut self, w: f32, h: f32) {
        let text = self.app.activity().unwrap_or_else(|| COMMUNITY.into());
        self.fill(rect(0.0, h - FOOT, w, 1.0), 0.0, self.t.divider);
        let area = rect(MARGIN, h - FOOT + 1.0, w - 2.0 * MARGIN, FOOT - 1.0);
        self.line(area, text, Style::Caption, self.t.text2, Role::Label);
    }

    // ---- settings ----

    fn settings_head(&mut self) {
        self.icon_button(Id::Back, rect(12.0, TITLE + 8.0, 32.0, 32.0), Icon::Back, 20.0, "Back");
        self.line(rect(52.0, TITLE + 8.0, 200.0, 32.0), "Settings", Style::Subtitle, self.t.text, Role::Heading);
    }

    fn settings(&mut self, x: f32, y: f32, w: f32) -> f32 {
        let (app, t) = (self.app, self.t);
        let y = self.card_around(x, y, w, t.card, |ui| {
            let about = if app.key_set {
                "Saved, and encrypted for your Windows account."
            } else {
                "Scans run on your own free VirusTotal account. Windows encrypts the key for your account."
            };
            let y = ui.setting_text(x, y, w - 60.0, Icon::Key, "API key", about) + 12.0;
            let save = ui.button_width(None, "Save");
            let hint = if app.key_set { "Paste a new key to replace it" } else { "Paste your API key" };
            ui.input(Id::KeyInput, rect(x + 52.0, y, w - 68.0 - save - 8.0, 32.0), &app.key, hint, 8.0, false);
            ui.button(Id::KeySave, x + w - 16.0 - save, y, None, "Save", !app.key_set);
            ui.link(Id::KeyGet, x + 40.0, y + 36.0, "Get a key from virustotal.com");
            y + 76.0
        });
        if !app.notice.is_empty() {
            let end = self.info_bar(x, y + 4.0, w, Icon::Failed, t.critical, t.critical_fill, &app.notice, None);
            return self.switches(x, end - 4.0, w);
        }
        self.switches(x, y + 4.0, w)
    }

    fn switches(&mut self, x: f32, y: f32, w: f32) -> f32 {
        let s = &self.app.settings;
        let y = self.switch(
            Id::Watch,
            x,
            y,
            w,
            Icon::Download,
            "Watch Downloads",
            "Scan new files in your Downloads folder. Files that VirusTotal does not know are uploaded and shared.",
            s.watch_downloads,
            false,
        );
        let y = self.switch(
            Id::Notify,
            x,
            y,
            w,
            Icon::Alert,
            "Notify when flagged",
            "Show a notification when a downloaded file is malicious or suspicious.",
            s.notify_flagged && s.watch_downloads,
            !s.watch_downloads,
        );
        let y = self.switch(
            Id::Startup,
            x,
            y,
            w,
            Icon::Power,
            "Start with Windows",
            "Wait in the notification area after you sign in.",
            self.app.startup,
            false,
        );
        let text = concat!("VirusTotal Tray ", env!("CARGO_PKG_VERSION"), ". An independent app, not made or endorsed by VirusTotal.");
        y + 8.0 + self.wrapped(x, y + 8.0, w, text, Style::Caption, self.t.text2)
    }

    /// The icon, title and description of a settings card; returns the bottom of the text.
    fn setting_text(&mut self, x: f32, y: f32, right: f32, icon: Icon, title: &str, about: &str) -> f32 {
        let t = self.t;
        let left = x + 52.0;
        self.icon(x + 16.0, y + 16.0, 20.0, icon, t.text);
        self.line(rect(left, y + 14.0, right - 52.0, 20.0), title, Style::Body, t.text, Role::Label);
        y + 35.0 + self.wrapped(left, y + 35.0, right - 52.0 + 44.0, about, Style::Caption, t.text2)
    }

    #[allow(clippy::too_many_arguments)]
    fn switch(&mut self, id: Id, x: f32, y: f32, w: f32, icon: Icon, title: &str, about: &str, on: bool, disabled: bool) -> f32 {
        let t = self.t;
        let bottom = self.card_around(x, y, w, t.card, |ui| ui.setting_text(x, y, w - 140.0, icon, title, about) + 14.0);
        let middle = (y + bottom) / 2.0;
        let track = rect(x + w - 56.0, middle - 10.0, 40.0, 20.0);
        let (hover, press) = self.hot(id);
        let word = if disabled { t.disabled } else { t.text };
        self.put(rect(track.x - 40.0, middle - 10.0, 30.0, 20.0), if on { "On" } else { "Off" }, Style::Body, word, Align::Right);
        let size = if disabled {
            12.0
        } else if press || hover {
            14.0
        } else {
            12.0
        };
        let knob = |center: f32| rect(center - size / 2.0, middle - size / 2.0, size, size);
        if on {
            self.fill(track, 10.0, t.accent.fade(if hover { 0.9 } else { 1.0 }));
            self.fill(knob(track.right() - 10.0), size / 2.0, t.on_accent);
        } else {
            let color = if disabled { t.disabled } else { t.strong };
            self.fill(track, 10.0, if hover && !disabled { t.subtle_hover } else { t.subtle_press });
            self.stroke(track, 10.0, color);
            self.fill(knob(track.x + 10.0), size / 2.0, if disabled { t.disabled } else { t.text2 });
        }
        self.widget(id, track.inset(-4.0), Role::Switch, title, on, disabled);
        bottom + 4.0
    }
}

fn verdict_color(t: &Theme, verdict: Verdict) -> Color {
    match verdict {
        Verdict::Clean => t.success,
        Verdict::Suspicious => t.caution,
        Verdict::Malicious | Verdict::Error => t.critical,
        Verdict::Pending => t.text2,
    }
}

fn ratio(scan: &Scan) -> String {
    let s = &scan.stats;
    let flagged = if s.malicious > 0 { s.malicious } else { s.suspicious };
    if s.total() == 0 { "0".into() } else { format!("{flagged}/{}", s.total()) }
}

pub fn headline(scan: &Scan) -> String {
    match scan.verdict() {
        Verdict::Error => "Scan failed".into(),
        Verdict::Pending => match scan.status {
            Status::Hashing => "Hashing".into(),
            Status::Checking => "Checking".into(),
            Status::Uploading => scan.progress.map_or("Uploading".into(), |p| format!("Uploading {p}%")),
            _ => "Scanning".into(),
        },
        Verdict::Malicious if scan.stats.malicious == 1 => "1 engine flagged".into(),
        Verdict::Malicious => format!("{} engines flagged", scan.stats.malicious),
        Verdict::Suspicious => format!("{} flagged as suspicious", scan.stats.suspicious),
        Verdict::Clean => "Clean".into(),
    }
}

/// The line under the name: why it failed, what it waits for, or what it is.
fn about(scan: &Scan) -> String {
    if scan.status == Status::Error {
        return if scan.error.is_empty() { "Scan failed".into() } else { scan.error.clone() };
    }
    if scan.active() {
        return match scan.status {
            Status::Hashing => "Reading the file",
            Status::Checking => "Looking for an existing report",
            Status::Uploading => "Sending the file to VirusTotal",
            _ if scan.rescan_queued() => "Rescan queued",
            _ => "Waiting for the engines",
        }
        .into();
    }
    let source = match scan.source.as_str() {
        "uploaded" => "Uploaded",
        "submitted" => "Submitted",
        "known" => "Already on VirusTotal",
        "rescan" => "Rescanned",
        _ => "",
    };
    let label = if scan.threat_label.is_empty() { source } else { &scan.threat_label };
    let size = scan.size.filter(|_| scan.kind == Kind::File).map(format_size).unwrap_or_default();
    let ago = format_ago(&scan.scanned_at, unix_now());
    // "3m ago" stays together when the line wraps.
    let [size, ago] = [size, ago].map(|part| part.replace(' ', "\u{a0}"));
    [label, &scan.type_description, &size, &ago].into_iter().filter(|p| !p.is_empty()).collect::<Vec<_>>().join(" · ")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::theme::Accent;

    struct Mono;
    impl Measure for Mono {
        fn size(&mut self, text: &str, _: Style, width: Option<f32>) -> (f32, f32) {
            let full = text.chars().count() as f32 * 7.0;
            let lines = width.map_or(1.0, |w| (full / w).ceil().max(1.0));
            (full.min(width.unwrap_or(full)), lines * 16.0)
        }
        fn caret(&mut self, text: &str, _: Style, at: usize) -> f32 {
            text[..at].chars().count() as f32 * 7.0
        }
    }

    fn sample() -> App {
        let mut app = App::new();
        app.key_set = true;
        let hit = |n: usize| Hit { engine: format!("Engine {n}"), category: "malicious".into(), result: "Trojan.Generic".into() };
        let scan = |n: u32| Scan {
            id: format!("{n:064x}"),
            sha256: format!("{n:064x}"),
            name: format!("a rather long file name number {n}.exe"),
            path: format!("C:\\Users\\x\\Downloads\\{n}.exe"),
            status: Status::Completed,
            stats: Stats { malicious: n % 3, harmless: 60, ..Default::default() },
            hits: (0..12).map(hit).collect(),
            ..Default::default()
        };
        app.load((0..30).map(scan).collect());
        app.details = true;
        app
    }

    fn lay_out(app: &mut App, w: f32, h: f32) {
        let (scene, scroll) = build(app, &Theme::new(true, Accent::default()), &mut Mono, w, h, true);
        (app.scene, app.scroll) = (scene, scroll);
    }

    #[test]
    fn everything_stays_inside_the_window() {
        for width in [360.0, 420.0, 719.0, 720.0, 1400.0] {
            for page in [Page::Scans, Page::Settings] {
                let mut app = sample();
                app.page = page;
                lay_out(&mut app, width, 640.0);
                for w in &app.scene.widgets {
                    assert!(w.rect.x >= 0.0 && w.rect.right() <= width, "{width} {:?} {:?} {}", w.id, w.rect, w.label);
                    assert!(w.role == Role::None || !w.label.is_empty(), "{:?} needs a name", w.id);
                }
                assert_eq!(app.scene.wide(), page == Page::Scans && width >= TWO_PANES);
            }
        }
    }

    #[test]
    fn scroll_is_clamped_and_hits_follow() {
        let mut app = sample();
        app.scroll[0] = f32::MAX;
        lay_out(&mut app, 420.0, 640.0);
        let max = app.scene.panes[0].max_scroll();
        assert!(max > 0.0 && app.scroll[0] == max);
        let last = app.scene.widget(Id::Row(29)).unwrap().rect;
        assert!(last.bottom() <= 640.0 - FOOT);
        assert_eq!(app.scene.at(last.x + 5.0, last.y + 5.0), Some(Id::Row(29)));
        // Rows scrolled under the command bar cannot be clicked there.
        assert!(!matches!(app.scene.at(5.0, 20.0), Some(Id::Row(_))));
        assert_eq!(app.scene.panes[0].scroll_for_thumb(app.scene.panes[0].rect.y + 4.0), 0.0);
    }

    #[test]
    fn title_bar_buttons_work_on_every_page() {
        use crate::app::Effect;
        let mut app = sample();
        app.focus = Some(Id::Lookup);
        for page in [Page::Scans, Page::Settings] {
            app.page = page;
            lay_out(&mut app, 420.0, 640.0);
            assert_eq!(app.scene.at(419.0, 0.0), Some(Id::Close), "the corner must close");
            assert_eq!(app.scene.at(200.0, 10.0), None, "the rest of the bar moves the window");
            app.mouse_down(330.0, 10.0, false, false, |_, _| 0);
            app.mouse_up(330.0, 10.0);
            assert!(matches!(app.take_effects()[..], [Effect::Maximize]));
            assert_eq!(app.focus, Some(Id::Lookup));
        }
    }

    #[test]
    fn keyboard_reaches_every_control() {
        use crate::app::{Key, Mods};
        let mut app = sample();
        lay_out(&mut app, 420.0, 640.0);
        let stops = app.scene.widgets.iter().filter(|w| w.focusable()).count();
        for _ in 0..stops {
            app.key(Key::Tab, Mods::default());
            lay_out(&mut app, 420.0, 640.0);
            let at = app.scene.widget(app.focus.unwrap()).unwrap().rect;
            assert!(at.y >= 0.0 && at.bottom() <= 640.0, "{:?} {at:?}", app.focus);
        }
        assert_eq!(app.focus, Some(Id::Row(29)));
    }
}
