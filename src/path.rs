//! Reads SVG path data. Everything becomes moves, lines and cubic curves.

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Segment {
    Move(P),
    Line(P),
    Cubic(P, P, P),
    Close,
}

pub type P = (f32, f32);

/// The `<path fill="#rrggbb" d="…"/>` elements of an SVG file, back to front.
pub fn layers(svg: &str) -> impl Iterator<Item = (u32, &str)> {
    svg.split("<path fill=\"#").skip(1).filter_map(|path| {
        let (color, rest) = path.split_once("\" d=\"")?;
        Some((0xFF00_0000 | u32::from_str_radix(color, 16).ok()?, rest.split_once('"')?.0))
    })
}

struct Reader<'a>(&'a [u8]);

impl Reader<'_> {
    fn skip(&mut self) {
        while let [b' ' | b',' | b'\n', rest @ ..] = self.0 {
            self.0 = rest;
        }
    }

    fn command(&mut self) -> Option<u8> {
        self.skip();
        let first = *self.0.first()?;
        first.is_ascii_alphabetic().then(|| {
            self.0 = &self.0[1..];
            first
        })
    }

    fn number(&mut self) -> f32 {
        self.skip();
        let (mut dot, mut end) = (false, 0);
        for (i, c) in self.0.iter().enumerate() {
            match c {
                b'0'..=b'9' => {}
                b'-' if i == 0 => {}
                b'.' if !dot => dot = true,
                _ => break,
            }
            end = i + 1;
        }
        let (text, rest) = self.0.split_at(end);
        self.0 = rest;
        std::str::from_utf8(text).ok().and_then(|t| t.parse().ok()).unwrap_or(0.0)
    }

    fn point(&mut self, origin: P) -> P {
        (origin.0 + self.number(), origin.1 + self.number())
    }

    /// Arc flags may be written without separators: `a1 1 0 011 1`.
    fn flag(&mut self) -> bool {
        self.skip();
        let set = self.0.first() == Some(&b'1');
        self.0 = self.0.get(1..).unwrap_or_default();
        set
    }
}

pub fn parse(data: &str) -> Vec<Segment> {
    let mut read = Reader(data.as_bytes());
    let mut out = Vec::new();
    let (mut at, mut start, mut control) = ((0.0, 0.0), (0.0, 0.0), (0.0, 0.0));
    let (mut command, mut previous) = (b'M', b' ');
    loop {
        match read.command() {
            Some(next) => command = next,
            None if read.0.is_empty() => return out,
            // More coordinates after a move are lines.
            None if command.eq_ignore_ascii_case(&b'm') => command -= 1,
            None => {}
        }
        let origin = if command.is_ascii_lowercase() { at } else { (0.0, 0.0) };
        let kind = command.to_ascii_uppercase();
        if previous == b'Z' && !matches!(kind, b'M' | b'Z') {
            out.push(Segment::Move(at));
        }
        // The smooth commands continue the last curve.
        let mirrored = |curves: [u8; 2]| {
            if curves.contains(&previous) { (2.0 * at.0 - control.0, 2.0 * at.1 - control.1) } else { at }
        };
        match kind {
            b'M' => {
                at = read.point(origin);
                start = at;
                out.push(Segment::Move(at));
            }
            b'L' => {
                at = read.point(origin);
                out.push(Segment::Line(at));
            }
            b'H' => {
                at.0 = origin.0 + read.number();
                out.push(Segment::Line(at));
            }
            b'V' => {
                at.1 = origin.1 + read.number();
                out.push(Segment::Line(at));
            }
            b'C' | b'S' => {
                let first = if kind == b'C' { read.point(origin) } else { mirrored(*b"CS") };
                control = read.point(origin);
                at = read.point(origin);
                out.push(Segment::Cubic(first, control, at));
            }
            b'Q' | b'T' => {
                control = if kind == b'Q' { read.point(origin) } else { mirrored(*b"QT") };
                let end = read.point(origin);
                let toward = |p: P| (p.0 + (control.0 - p.0) * 2.0 / 3.0, p.1 + (control.1 - p.1) * 2.0 / 3.0);
                out.push(Segment::Cubic(toward(at), toward(end), end));
                at = end;
            }
            b'A' => {
                let radii = (read.number(), read.number());
                let angle = read.number();
                let (large, sweep) = (read.flag(), read.flag());
                let end = read.point(origin);
                arc(&mut out, at, radii, angle, large, sweep, end);
                at = end;
            }
            b'Z' => {
                at = start;
                out.push(Segment::Close);
            }
            _ => return out,
        }
        previous = kind;
    }
}

/// The conversion from the SVG specification, appendix B.2.4, in curves of at most 90 degrees.
fn arc(out: &mut Vec<Segment>, from: P, radii: P, angle: f32, large: bool, sweep: bool, to: P) {
    let (mut rx, mut ry) = (radii.0.abs(), radii.1.abs());
    if rx == 0.0 || ry == 0.0 || from == to {
        return out.push(Segment::Line(to));
    }
    let (sin, cos) = angle.to_radians().sin_cos();
    let half = ((from.0 - to.0) / 2.0, (from.1 - to.1) / 2.0);
    let (x, y) = (cos * half.0 + sin * half.1, cos * half.1 - sin * half.0);
    let too_small = (x / rx).powi(2) + (y / ry).powi(2);
    if too_small > 1.0 {
        rx *= too_small.sqrt();
        ry *= too_small.sqrt();
    }
    let below = (rx * y).powi(2) + (ry * x).powi(2);
    let k = (((rx * ry).powi(2) - below) / below).max(0.0).sqrt() * if large == sweep { -1.0 } else { 1.0 };
    let (cx, cy) = (k * rx * y / ry, -k * ry * x / rx);
    let first = ((y - cy) / ry).atan2((x - cx) / rx);
    let mut turn = ((-y - cy) / ry).atan2((-x - cx) / rx) - first;
    if sweep && turn < 0.0 {
        turn += std::f32::consts::TAU;
    } else if !sweep && turn > 0.0 {
        turn -= std::f32::consts::TAU;
    }
    let center = (cos * cx - sin * cy + (from.0 + to.0) / 2.0, sin * cx + cos * cy + (from.1 + to.1) / 2.0);
    let place = |x: f32, y: f32| (center.0 + cos * rx * x - sin * ry * y, center.1 + sin * rx * x + cos * ry * y);
    let count = (turn.abs() / std::f32::consts::FRAC_PI_2 - 0.001).ceil().max(1.0);
    let step = turn / count;
    let handle = 4.0 / 3.0 * (step / 4.0).tan();
    for i in 0..count as u32 {
        let (s1, c1) = (first + step * i as f32).sin_cos();
        let (s2, c2) = (first + step * (i + 1) as f32).sin_cos();
        let end = if i + 1 == count as u32 { to } else { place(c2, s2) };
        out.push(Segment::Cubic(place(c1 - handle * s1, s1 + handle * c1), place(c2 + handle * s2, s2 - handle * c2), end));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::icons::Icon;

    #[test]
    fn the_owl_has_all_its_layers() {
        let svg = include_str!("../assets/owl-small.svg");
        assert_eq!(layers(svg).count(), svg.matches("<path").count());
        assert!(layers(svg).all(|(_, d)| parse(d).len() > 2));
    }

    #[test]
    fn half_circle() {
        let out = parse("M0 0a1 1 0 012 0z");
        assert_eq!((out.len(), out[0], out[3]), (4, Segment::Move((0.0, 0.0)), Segment::Close));
        let Segment::Cubic(.., top) = out[1] else { panic!() };
        assert!((top.0 - 1.0).abs() < 1e-5 && (top.1 + 1.0).abs() < 1e-5, "{top:?}");
    }

    #[test]
    fn repeated_and_smooth() {
        assert_eq!(
            parse("m1 1 2 0h-1V5"),
            [Segment::Move((1.0, 1.0)), Segment::Line((3.0, 1.0)), Segment::Line((2.0, 1.0)), Segment::Line((2.0, 5.0)),]
        );
        assert_eq!(parse("M0 0c0 1 1 2 2 2s2 1 2 2")[2], Segment::Cubic((3.0, 2.0), (4.0, 3.0), (4.0, 4.0)));
    }

    #[test]
    fn icons_stay_in_their_box() {
        for icon in [Icon::Settings, Icon::DocumentAdd, Icon::Shield, Icon::Danger, Icon::Globe, Icon::Sync, Icon::Key] {
            let (size, data) = icon.path();
            for segment in parse(data) {
                if let Segment::Move(p) | Segment::Line(p) | Segment::Cubic(.., p) = segment {
                    assert!((0.0..=size).contains(&p.0) && (0.0..=size).contains(&p.1), "{icon:?} {p:?}");
                }
            }
        }
    }
}
