//! Colours from the WinUI 3 (Fluent 2) resource dictionaries, as ARGB.

#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub struct Color(pub u32);

impl Color {
    pub fn argb(self) -> [f32; 4] {
        [24, 16, 8, 0].map(|shift| (self.0 >> shift & 0xFF) as f32 / 255.0)
    }

    pub fn fade(self, by: f32) -> Color {
        let alpha = ((self.0 >> 24) as f32 * by) as u32;
        Color(alpha << 24 | self.0 & 0xFF_FFFF)
    }
}

#[derive(Clone, Debug)]
pub struct Theme {
    pub dark: bool,
    pub background: Color,
    pub text: Color,
    pub text2: Color,
    pub text3: Color,
    pub disabled: Color,
    pub card: Color,
    pub card_stroke: Color,
    pub control: Color,
    pub control_hover: Color,
    pub control_press: Color,
    pub control_stroke: Color,
    pub control_edge: Color,
    pub input_focus: Color,
    pub strong: Color,
    pub subtle_hover: Color,
    pub subtle_press: Color,
    pub divider: Color,
    pub accent: Color,
    pub on_accent: Color,
    pub accent_text: Color,
    pub success: Color,
    pub caution: Color,
    pub critical: Color,
    pub caution_fill: Color,
    pub critical_fill: Color,
    pub flyout: Color,
    pub focus: Color,
    pub close: Color,
    pub on_close: Color,
}

/// The user's accent colour in the shades Windows derives from it.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Accent {
    pub light3: Color,
    pub light2: Color,
    pub dark1: Color,
    pub dark2: Color,
}

impl Default for Accent {
    fn default() -> Self {
        Accent { light3: Color(0xFF99EBFF), light2: Color(0xFF60CDFF), dark1: Color(0xFF005FB8), dark2: Color(0xFF003E92) }
    }
}

/// System colours for a contrast theme.
pub struct Contrast {
    pub window: Color,
    pub text: Color,
    pub gray: Color,
    pub highlight: Color,
    pub highlight_text: Color,
    pub link: Color,
    pub button: Color,
}

impl Theme {
    pub fn new(dark: bool, accent: Accent) -> Self {
        let c = Color;
        if dark {
            Theme {
                dark,
                background: c(0xFF202020),
                text: c(0xFFFFFFFF),
                text2: c(0xC9FFFFFF),
                text3: c(0x8BFFFFFF),
                disabled: c(0x5DFFFFFF),
                card: c(0x0DFFFFFF),
                card_stroke: c(0x19000000),
                control: c(0x0FFFFFFF),
                control_hover: c(0x15FFFFFF),
                control_press: c(0x08FFFFFF),
                control_stroke: c(0x12FFFFFF),
                control_edge: c(0x18FFFFFF),
                input_focus: c(0xB31E1E1E),
                strong: c(0x8BFFFFFF),
                subtle_hover: c(0x0FFFFFFF),
                subtle_press: c(0x0AFFFFFF),
                divider: c(0x15FFFFFF),
                accent: accent.light2,
                on_accent: c(0xFF000000),
                accent_text: accent.light3,
                success: c(0xFF6CCB5F),
                caution: c(0xFFFCE100),
                critical: c(0xFFFF99A4),
                caution_fill: c(0xFF433519),
                critical_fill: c(0xFF442726),
                flyout: c(0xFF2C2C2C),
                focus: c(0xFFFFFFFF),
                close: c(0xFFC42B1C),
                on_close: c(0xFFFFFFFF),
            }
        } else {
            Theme {
                dark,
                background: c(0xFFF3F3F3),
                text: c(0xE4000000),
                text2: c(0x9E000000),
                text3: c(0x8F000000),
                disabled: c(0x5C000000),
                card: c(0xB3FFFFFF),
                card_stroke: c(0x0F000000),
                control: c(0xB3FFFFFF),
                control_hover: c(0x80F9F9F9),
                control_press: c(0x4DF9F9F9),
                control_stroke: c(0x0F000000),
                control_edge: c(0x29000000),
                input_focus: c(0xFFFFFFFF),
                strong: c(0x72000000),
                subtle_hover: c(0x09000000),
                subtle_press: c(0x06000000),
                divider: c(0x0F000000),
                accent: accent.dark1,
                on_accent: c(0xFFFFFFFF),
                accent_text: accent.dark2,
                success: c(0xFF0F7B0F),
                caution: c(0xFF9D5D00),
                critical: c(0xFFC42B1C),
                caution_fill: c(0xFFFFF4CE),
                critical_fill: c(0xFFFDE7E9),
                flyout: c(0xFFF9F9F9),
                focus: c(0xE4000000),
                close: c(0xFFC42B1C),
                on_close: c(0xFFFFFFFF),
            }
        }
    }

    /// Contrast themes: only the user's own colours, with borders instead of tints.
    pub fn contrast(dark: bool, c: &Contrast) -> Self {
        Theme {
            dark,
            background: c.window,
            text: c.text,
            text2: c.text,
            text3: c.text,
            disabled: c.gray,
            card: c.window,
            card_stroke: c.text,
            control: c.button,
            control_hover: c.button,
            control_press: c.button,
            control_stroke: c.text,
            control_edge: c.text,
            input_focus: c.window,
            strong: c.text,
            subtle_hover: c.button,
            subtle_press: c.button,
            divider: c.text,
            accent: c.highlight,
            on_accent: c.highlight_text,
            accent_text: c.link,
            success: c.text,
            caution: c.text,
            critical: c.text,
            caution_fill: c.window,
            critical_fill: c.window,
            flyout: c.window,
            focus: c.text,
            close: c.highlight,
            on_close: c.highlight_text,
        }
    }
}
