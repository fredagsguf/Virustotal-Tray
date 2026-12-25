//! A single-line text field: text, selection and undo. Drawing and measuring live elsewhere.

#[derive(Default)]
pub struct Edit {
    pub text: String,
    /// Byte offsets, always on character boundaries.
    pub caret: usize,
    pub anchor: usize,
    pub password: bool,
    undo: Vec<(String, usize)>,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Move {
    Left,
    Right,
    WordLeft,
    WordRight,
    Home,
    End,
}

const MASK: char = '●';

impl Edit {
    pub fn password() -> Self {
        Edit { password: true, ..Default::default() }
    }

    /// The text as shown: a password is masked.
    pub fn shown(&self) -> String {
        if self.password { MASK.to_string().repeat(self.text.chars().count()) } else { self.text.clone() }
    }

    /// Converts an offset in `text` to one in `shown()`.
    pub fn to_shown(&self, at: usize) -> usize {
        if self.password { self.text[..at].chars().count() * MASK.len_utf8() } else { at }
    }

    pub fn offset_of_shown(&self, at: usize) -> usize {
        if !self.password {
            return self.snap(at);
        }
        self.text.char_indices().nth(at / MASK.len_utf8()).map_or(self.text.len(), |(i, _)| i)
    }

    fn snap(&self, at: usize) -> usize {
        let mut at = at.min(self.text.len());
        while !self.text.is_char_boundary(at) {
            at -= 1;
        }
        at
    }

    pub fn selection(&self) -> (usize, usize) {
        (self.caret.min(self.anchor), self.caret.max(self.anchor))
    }

    pub fn selected(&self) -> &str {
        let (from, to) = self.selection();
        &self.text[from..to]
    }

    pub fn set(&mut self, text: &str) {
        self.select_all();
        self.insert(text);
    }

    pub fn clear(&mut self) {
        *self = Edit { password: self.password, ..Default::default() };
    }

    pub fn select_all(&mut self) {
        self.anchor = 0;
        self.caret = self.text.len();
    }

    pub fn place(&mut self, at: usize, extend: bool) {
        self.caret = self.snap(at);
        if !extend {
            self.anchor = self.caret;
        }
    }

    /// Replaces the selection. Line breaks and control characters from a paste are dropped.
    pub fn insert(&mut self, text: &str) {
        let clean: String = text.chars().filter(|c| !c.is_control()).take(4096).collect();
        let (from, to) = self.selection();
        if clean.is_empty() && from == to {
            return;
        }
        self.undo.push((self.text.clone(), self.caret));
        if self.undo.len() > 50 {
            self.undo.remove(0);
        }
        self.text.replace_range(from..to, &clean);
        self.place(from + clean.len(), false);
    }

    pub fn delete(&mut self, to: Move) {
        if self.caret == self.anchor {
            self.caret = self.target(to);
        }
        self.insert("");
    }

    pub fn undo(&mut self) {
        if let Some((text, caret)) = self.undo.pop() {
            self.text = text;
            self.place(caret, false);
        }
    }

    pub fn go(&mut self, to: Move, extend: bool) {
        let (from, until) = self.selection();
        let at = match to {
            Move::Left if !extend && from != until => from,
            Move::Right if !extend && from != until => until,
            _ => self.target(to),
        };
        self.place(at, extend);
    }

    fn target(&self, to: Move) -> usize {
        let (before, after) = self.text.split_at(self.caret);
        let word = |c: char| c.is_alphanumeric();
        match to {
            Move::Left => before.char_indices().next_back().map_or(0, |(i, _)| i),
            Move::Right => self.caret + after.chars().next().map_or(0, char::len_utf8),
            // Masked text must not give away where its words end.
            Move::Home | Move::WordLeft if to == Move::Home || self.password => 0,
            Move::End | Move::WordRight if to == Move::End || self.password => self.text.len(),
            Move::WordLeft => before.trim_end_matches(|c| !word(c)).trim_end_matches(word).len(),
            _ => self.text.len() - after.trim_start_matches(word).trim_start_matches(|c| !word(c)).len(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn editing() {
        let mut edit = Edit::default();
        edit.insert("https://exæmple.com\r\n");
        assert_eq!(edit.text, "https://exæmple.com");
        edit.go(Move::WordLeft, true);
        assert_eq!(edit.selected(), "com");
        edit.insert("dk");
        edit.go(Move::WordLeft, false);
        edit.go(Move::WordLeft, false);
        edit.go(Move::Right, false);
        edit.go(Move::Right, false);
        edit.delete(Move::Right);
        assert_eq!(edit.text, "https://exmple.dk");
        edit.undo();
        assert_eq!(edit.text, "https://exæmple.dk");
        edit.select_all();
        edit.delete(Move::Left);
        assert_eq!((edit.text.as_str(), edit.caret), ("", 0));
        edit.delete(Move::Left);
        edit.go(Move::WordRight, true);
    }

    #[test]
    fn password_offsets() {
        let mut edit = Edit { password: true, ..Default::default() };
        edit.insert("aæb");
        assert_eq!(edit.shown(), "●●●");
        assert_eq!(edit.to_shown(3), 6);
        assert_eq!(edit.offset_of_shown(6), 3);
        edit.go(Move::WordLeft, false);
        assert_eq!(edit.caret, 0);
    }
}
