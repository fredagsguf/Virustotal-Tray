//! Draws a scene with Direct2D's software renderer into a bitmap. That starts instantly, loads
//! no graphics driver and keeps the alpha channel, so the Mica backdrop shows through.

use crate::icons::Icon;
use crate::path::{self, P, Segment};
use crate::theme::{Color, Theme};
use crate::view::{Align, Item, Measure, Rect, Scene, Style};
use std::collections::HashMap;
use windows::Win32::Foundation::RECT;
use windows::Win32::Graphics::Direct2D::Common::*;
use windows::Win32::Graphics::Direct2D::*;
use windows::Win32::Graphics::DirectWrite::*;
use windows::Win32::Graphics::Dxgi::Common::DXGI_FORMAT_B8G8R8A8_UNORM;
use windows::Win32::Graphics::Gdi::*;
use windows::core::{BOOL, HSTRING, Result, w};
use windows_numerics::{Matrix3x2, Vector2};

struct Buffer {
    dc: HDC,
    bitmap: HBITMAP,
    old: HGDIOBJ,
    size: (i32, i32),
}

impl Drop for Buffer {
    fn drop(&mut self) {
        unsafe {
            SelectObject(self.dc, self.old);
            _ = DeleteObject(self.bitmap.into());
            _ = DeleteDC(self.dc);
        }
    }
}

type TextKey = (String, Style, u32, u32, u8);

pub struct Draw {
    d2d: ID2D1Factory,
    write: IDWriteFactory,
    /// Family, size, line height and weight for each style.
    fonts: [(HSTRING, f32, f32, DWRITE_FONT_WEIGHT); 5],
    formats: HashMap<Style, (IDWriteTextFormat, IDWriteInlineObject)>,
    layouts: HashMap<TextKey, IDWriteTextLayout>,
    icons: HashMap<Icon, ID2D1PathGeometry>,
    logo: Vec<(Color, ID2D1PathGeometry)>,
    target: Option<(ID2D1DCRenderTarget, ID2D1SolidColorBrush)>,
    buffer: Option<Buffer>,
}

fn d2d_rect(r: &Rect) -> D2D_RECT_F {
    D2D_RECT_F { left: r.x, top: r.y, right: r.right(), bottom: r.bottom() }
}

fn d2d_color(c: Color) -> D2D1_COLOR_F {
    let [a, r, g, b] = c.argb();
    D2D1_COLOR_F { r, g, b, a }
}

impl Draw {
    pub fn new() -> Result<Self> {
        unsafe {
            let d2d: ID2D1Factory = D2D1CreateFactory(D2D1_FACTORY_TYPE_SINGLE_THREADED, None)?;
            let write: IDWriteFactory = DWriteCreateFactory(DWRITE_FACTORY_TYPE_SHARED)?;
            let mut installed = None;
            write.GetSystemFontCollection(&mut installed, false)?;
            // Windows 11 fonts first, then what Windows 10 has.
            let pick = |names: &[&str]| {
                let has = |name: &&&str| {
                    let (mut index, mut found) = (0, BOOL(0));
                    installed.as_ref().is_some_and(|c: &IDWriteFontCollection| {
                        c.FindFamilyName(&HSTRING::from(**name), &mut index, &mut found).is_ok() && found.as_bool()
                    })
                };
                HSTRING::from(*names.iter().find(has).unwrap_or(&names[names.len() - 1]))
            };
            let text = pick(&["Segoe UI Variable Text", "Segoe UI"]);
            let small = pick(&["Segoe UI Variable Small", "Segoe UI"]);
            let display = pick(&["Segoe UI Variable Display", "Segoe UI"]);
            let code = pick(&["Cascadia Mono", "Consolas"]);
            let (regular, semibold) = (DWRITE_FONT_WEIGHT_NORMAL, DWRITE_FONT_WEIGHT_SEMI_BOLD);
            Ok(Draw {
                d2d,
                write,
                fonts: [
                    (small, 12.0, 16.0, regular),
                    (text.clone(), 14.0, 20.0, regular),
                    (text, 14.0, 20.0, semibold),
                    (display, 20.0, 28.0, semibold),
                    (code, 12.0, 18.0, regular),
                ],
                formats: HashMap::new(),
                layouts: HashMap::new(),
                icons: HashMap::new(),
                logo: Vec::new(),
                target: None,
                buffer: None,
            })
        }
    }

    /// Frees everything that is only needed while the window is on screen.
    pub fn release(&mut self) {
        self.buffer = None;
        self.target = None;
        self.layouts = HashMap::new();
        self.icons = HashMap::new();
        self.logo = Vec::new();
    }

    fn format(&mut self, style: Style) -> Result<(IDWriteTextFormat, IDWriteInlineObject)> {
        if let Some(found) = self.formats.get(&style) {
            return Ok(found.clone());
        }
        let (family, size, line, weight) = &self.fonts[style as usize];
        let format = unsafe {
            let (slant, stretch) = (DWRITE_FONT_STYLE_NORMAL, DWRITE_FONT_STRETCH_NORMAL);
            let format = self.write.CreateTextFormat(family, None, *weight, slant, stretch, *size, w!("en-us"))?;
            format.SetLineSpacing(DWRITE_LINE_SPACING_METHOD_UNIFORM, *line, line * 0.78)?;
            let sign = self.write.CreateEllipsisTrimmingSign(&format)?;
            (format, sign)
        };
        self.formats.insert(style, format.clone());
        Ok(format)
    }

    /// `height` 0 wraps the text; otherwise it is one line, centred and trimmed.
    fn layout(&mut self, text: &str, style: Style, width: f32, height: f32, align: Align) -> Result<IDWriteTextLayout> {
        let key = (text.to_string(), style, width.to_bits(), height.to_bits(), align as u8);
        if let Some(found) = self.layouts.get(&key) {
            return Ok(found.clone());
        }
        if self.layouts.len() > 600 {
            self.layouts.clear();
        }
        let (format, sign) = self.format(style)?;
        let utf16: Vec<u16> = text.encode_utf16().collect();
        let layout = unsafe {
            let layout = self.write.CreateTextLayout(&utf16, &format, width.max(0.0), height.max(1.0))?;
            layout.SetTextAlignment(match align {
                Align::Left => DWRITE_TEXT_ALIGNMENT_LEADING,
                Align::Center => DWRITE_TEXT_ALIGNMENT_CENTER,
                Align::Right => DWRITE_TEXT_ALIGNMENT_TRAILING,
            })?;
            if height > 0.0 {
                layout.SetParagraphAlignment(DWRITE_PARAGRAPH_ALIGNMENT_CENTER)?;
                layout.SetWordWrapping(DWRITE_WORD_WRAPPING_NO_WRAP)?;
                let trim = DWRITE_TRIMMING { granularity: DWRITE_TRIMMING_GRANULARITY_CHARACTER, ..Default::default() };
                layout.SetTrimming(&trim, &sign)?;
            }
            layout
        };
        self.layouts.insert(key, layout.clone());
        Ok(layout)
    }

    /// The start and width of each group of characters that belong together, with byte offsets.
    fn clusters(&mut self, text: &str, style: Style) -> Vec<(usize, f32, f32)> {
        let Ok(layout) = self.layout(text, style, 100_000.0, 32.0, Align::Left) else { return Vec::new() };
        let mut metrics = vec![DWRITE_CLUSTER_METRICS::default(); text.encode_utf16().count()];
        let mut count = 0;
        if unsafe { layout.GetClusterMetrics(Some(&mut metrics), &mut count) }.is_err() {
            return Vec::new();
        }
        let mut chars = text.char_indices();
        let mut x = 0.0;
        metrics[..count as usize]
            .iter()
            .map(|cluster| {
                let start = text.len() - chars.as_str().len();
                let mut units = cluster.length as usize;
                while units > 0 {
                    units -= chars.next().map_or(units, |(_, c)| c.len_utf16().min(units));
                }
                x += cluster.width;
                (start, x - cluster.width, cluster.width)
            })
            .collect()
    }

    /// The byte offset of the character boundary nearest to `x`.
    pub fn hit(&mut self, text: &str, style: Style, x: f32) -> usize {
        let clusters = self.clusters(text, style);
        clusters.iter().find(|(_, left, width)| x < left + width / 2.0).map_or(text.len(), |(at, ..)| *at)
    }

    fn geometry(&self, data: &str) -> Result<ID2D1PathGeometry> {
        unsafe {
            let geometry = self.d2d.CreatePathGeometry()?;
            let sink = geometry.Open()?;
            sink.SetFillMode(D2D1_FILL_MODE_WINDING);
            trace(data, &sink);
            sink.Close()?;
            Ok(geometry)
        }
    }

    fn icon(&mut self, icon: Icon) -> Result<ID2D1PathGeometry> {
        if let Some(found) = self.icons.get(&icon) {
            return Ok(found.clone());
        }
        let geometry = self.geometry(icon.path().1)?;
        self.icons.insert(icon, geometry.clone());
        Ok(geometry)
    }

    /// Redraws `dirty` (in pixels) and copies it to the window.
    #[allow(clippy::too_many_arguments)]
    pub fn paint(
        &mut self,
        dc: HDC,
        size: (i32, i32),
        scale: f32,
        dirty: RECT,
        scene: &Scene,
        theme: &Theme,
        clear: Color,
        time: f32,
        caret: bool,
    ) -> Result<()> {
        if size.0 <= 0 || size.1 <= 0 {
            return Ok(());
        }
        if self.buffer.as_ref().is_none_or(|b| b.size != size) {
            self.buffer = None;
            self.buffer = Some(unsafe { new_buffer(size)? });
        }
        if self.target.is_none() {
            let properties = D2D1_RENDER_TARGET_PROPERTIES {
                r#type: D2D1_RENDER_TARGET_TYPE_SOFTWARE,
                pixelFormat: D2D1_PIXEL_FORMAT { format: DXGI_FORMAT_B8G8R8A8_UNORM, alphaMode: D2D1_ALPHA_MODE_PREMULTIPLIED },
                ..Default::default()
            };
            unsafe {
                let target = self.d2d.CreateDCRenderTarget(&properties)?;
                target.SetTextAntialiasMode(D2D1_TEXT_ANTIALIAS_MODE_GRAYSCALE);
                let brush = target.CreateSolidColorBrush(&D2D1_COLOR_F::default(), None)?;
                self.target = Some((target, brush));
            }
        }
        let (Some(buffer), Some((target, brush))) = (&self.buffer, self.target.clone()) else { return Ok(()) };
        let memory = buffer.dc;
        let visible = Rect {
            x: dirty.left as f32 / scale,
            y: dirty.top as f32 / scale,
            w: (dirty.right - dirty.left) as f32 / scale,
            h: (dirty.bottom - dirty.top) as f32 / scale,
        };
        unsafe {
            target.BindDC(memory, &RECT { left: 0, top: 0, right: size.0, bottom: size.1 })?;
            target.SetDpi(96.0 * scale, 96.0 * scale);
            target.BeginDraw();
            target.SetTransform(&Matrix3x2::identity());
            target.PushAxisAlignedClip(&d2d_rect(&visible), D2D1_ANTIALIAS_MODE_ALIASED);
            target.Clear(Some(&d2d_color(clear)));
            let mut result = Ok(());
            for item in &scene.items {
                if item.rect().is_none_or(|r| r.inset(-3.0).overlaps(&visible)) {
                    result = result.and(self.item(&target, &brush, item, time));
                }
            }
            if let Some(rect) = scene.caret.filter(|_| caret) {
                brush.SetColor(&d2d_color(theme.text));
                target.FillRectangle(&d2d_rect(&rect), &brush);
            }
            target.PopAxisAlignedClip();
            if let Err(error) = target.EndDraw(None, None).and(result) {
                self.target = None;
                return Err(error);
            }
            let (w, h) = (dirty.right - dirty.left, dirty.bottom - dirty.top);
            BitBlt(dc, dirty.left, dirty.top, w, h, Some(memory), dirty.left, dirty.top, SRCCOPY)
        }
    }

    unsafe fn item(&mut self, target: &ID2D1DCRenderTarget, brush: &ID2D1SolidColorBrush, item: &Item, time: f32) -> Result<()> {
        let rounded = |r: &Rect, radius: f32| D2D1_ROUNDED_RECT { rect: d2d_rect(r), radiusX: radius, radiusY: radius };
        unsafe {
            match item {
                Item::Fill { rect, radius, color } => {
                    brush.SetColor(&d2d_color(*color));
                    if *radius > 0.0 {
                        target.FillRoundedRectangle(&rounded(rect, *radius), brush);
                    } else {
                        target.FillRectangle(&d2d_rect(rect), brush);
                    }
                }
                Item::Stroke { rect, radius, color, width } => {
                    brush.SetColor(&d2d_color(*color));
                    target.DrawRoundedRectangle(&rounded(&rect.inset(width / 2.0), radius - width / 2.0), brush, *width, None);
                }
                Item::Text { rect, text, style, color, align, wrap } => {
                    let layout = self.layout(text, *style, rect.w, if *wrap { 0.0 } else { rect.h }, *align)?;
                    brush.SetColor(&d2d_color(*color));
                    target.DrawTextLayout(Vector2 { x: rect.x, y: rect.y }, &layout, brush, D2D1_DRAW_TEXT_OPTIONS_NONE);
                }
                Item::Icon { rect, icon, color } => {
                    let geometry = self.icon(*icon)?;
                    let k = rect.w / icon.path().0;
                    brush.SetColor(&d2d_color(*color));
                    target.SetTransform(&Matrix3x2 { m11: k, m12: 0.0, m21: 0.0, m22: k, m31: rect.x, m32: rect.y });
                    target.FillGeometry(&geometry, brush, None);
                    target.SetTransform(&Matrix3x2::identity());
                }
                Item::Logo(rect) => {
                    if self.logo.is_empty() {
                        let layers = path::layers(include_str!("../../assets/owl-small.svg"));
                        self.logo = layers.map(|(color, data)| Ok((Color(color), self.geometry(data)?))).collect::<Result<_>>()?;
                    }
                    let k = rect.w / 24.0;
                    target.SetTransform(&Matrix3x2 { m11: k, m12: 0.0, m21: 0.0, m22: k, m31: rect.x, m32: rect.y });
                    for (color, geometry) in &self.logo {
                        brush.SetColor(&d2d_color(*color));
                        target.FillGeometry(geometry, brush, None);
                    }
                    target.SetTransform(&Matrix3x2::identity());
                }
                Item::Progress { rect, value, color } => {
                    brush.SetColor(&d2d_color(color.fade(0.25)));
                    target.FillRoundedRectangle(&rounded(rect, rect.h / 2.0), brush);
                    let (from, to) = match value {
                        Some(value) => (0.0, value.clamp(0.0, 1.0)),
                        None => {
                            let t = (time / 1.6).fract();
                            let ease = t * t * (3.0 - 2.0 * t);
                            ((ease * 1.4 - 0.4).max(0.0), (ease * 1.4).min(1.0))
                        }
                    };
                    let bar = Rect { x: rect.x + rect.w * from, w: rect.w * (to - from), ..*rect };
                    brush.SetColor(&d2d_color(*color));
                    target.FillRoundedRectangle(&rounded(&bar, rect.h / 2.0), brush);
                }
                Item::Clip(rect) => target.PushAxisAlignedClip(&d2d_rect(rect), D2D1_ANTIALIAS_MODE_ALIASED),
                Item::Unclip => target.PopAxisAlignedClip(),
            }
        }
        Ok(())
    }
}

impl Measure for Draw {
    fn size(&mut self, text: &str, style: Style, width: Option<f32>) -> (f32, f32) {
        let height = if width.is_some() { 0.0 } else { 32.0 };
        let mut metrics = DWRITE_TEXT_METRICS::default();
        if let Ok(layout) = self.layout(text, style, width.unwrap_or(100_000.0), height, Align::Left) {
            _ = unsafe { layout.GetMetrics(&mut metrics) };
        }
        (metrics.widthIncludingTrailingWhitespace, metrics.height.ceil())
    }

    fn caret(&mut self, text: &str, style: Style, at: usize) -> f32 {
        self.clusters(text, style).iter().filter(|(start, ..)| *start < at).map(|(.., width)| width).sum()
    }
}

unsafe fn new_buffer(size: (i32, i32)) -> Result<Buffer> {
    let info = BITMAPINFO {
        bmiHeader: BITMAPINFOHEADER {
            biSize: size_of::<BITMAPINFOHEADER>() as u32,
            biWidth: size.0,
            biHeight: -size.1,
            biPlanes: 1,
            biBitCount: 32,
            ..Default::default()
        },
        ..Default::default()
    };
    unsafe {
        let dc = CreateCompatibleDC(None);
        let mut bits = std::ptr::null_mut();
        match CreateDIBSection(Some(dc), &info, DIB_RGB_COLORS, &mut bits, None, 0) {
            Ok(bitmap) => Ok(Buffer { dc, old: SelectObject(dc, bitmap.into()), bitmap, size }),
            Err(error) => {
                _ = DeleteDC(dc);
                Err(error)
            }
        }
    }
}

fn trace(data: &str, sink: &ID2D1GeometrySink) {
    let point = |(x, y): P| Vector2 { x, y };
    let mut open = false;
    let close = |open: &mut bool| {
        if std::mem::take(open) {
            unsafe { sink.EndFigure(D2D1_FIGURE_END_CLOSED) };
        }
    };
    for segment in path::parse(data) {
        unsafe {
            match segment {
                Segment::Move(to) => {
                    close(&mut open);
                    sink.BeginFigure(point(to), D2D1_FIGURE_BEGIN_FILLED);
                    open = true;
                }
                Segment::Line(to) => sink.AddLine(point(to)),
                Segment::Cubic(a, b, to) => {
                    sink.AddBezier(&D2D1_BEZIER_SEGMENT { point1: point(a), point2: point(b), point3: point(to) });
                }
                Segment::Close => close(&mut open),
            }
        }
    }
    close(&mut open);
}
