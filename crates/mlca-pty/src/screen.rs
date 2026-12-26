use mlca_protocol::{AttentionHint, SnapshotFlags};

/// Streaming ANSI escape-sequence scanner detecting screen-invalidating events
/// even when sequences are split across arbitrary PTY read chunk boundaries (`docs/03 §1.2`).
#[derive(Debug, Default)]
struct ScreenGenScanner {
    state: ScanState,
}

#[derive(Debug, Default)]
enum ScanState {
    #[default]
    Normal,
    Esc,
    Csi(Vec<u8>),
}

impl ScreenGenScanner {
    /// Returns true if `chunk` contained a clear-screen (`\x1b[2J`, `\x1b[3J`),
    /// full terminal reset (`\x1bc`), or alternate screen transition (`\x1b[?1049h/l`, `\x1b[?1047h/l`, `\x1b[?47h/l`).
    fn scan(&mut self, chunk: &[u8]) -> bool {
        let mut invalidated = false;
        for &b in chunk {
            match &mut self.state {
                ScanState::Normal => {
                    if b == 0x1b {
                        self.state = ScanState::Esc;
                    }
                }
                ScanState::Esc => match b {
                    b'[' => {
                        self.state = ScanState::Csi(Vec::with_capacity(16));
                    }
                    b'c' => {
                        // RIS: Full terminal reset (`\x1bc`)
                        invalidated = true;
                        self.state = ScanState::Normal;
                    }
                    0x1b => {
                        self.state = ScanState::Esc;
                    }
                    _ => {
                        self.state = ScanState::Normal;
                    }
                },
                ScanState::Csi(buf) => {
                    if (0x40..=0x7E).contains(&b) {
                        // Final CSI byte
                        let params = std::str::from_utf8(buf).unwrap_or("");
                        if is_screen_invalidating_csi(params, b) {
                            invalidated = true;
                        }
                        self.state = ScanState::Normal;
                    } else if b == 0x1b {
                        self.state = ScanState::Esc;
                    } else if buf.len() < 32 {
                        buf.push(b);
                    } else {
                        // Defensive bound on malformed CSI parameter length.
                        self.state = ScanState::Normal;
                    }
                }
            }
        }
        invalidated
    }
}

fn is_screen_invalidating_csi(params: &str, final_byte: u8) -> bool {
    match final_byte {
        b'J' => params == "2" || params == "3",
        b'h' | b'l' => {
            if let Some(priv_params) = params.strip_prefix('?') {
                priv_params
                    .split(';')
                    .any(|p| matches!(p, "47" | "1047" | "1049"))
            } else {
                false
            }
        }
        _ => false,
    }
}

/// Maximum scrollback lines embedded before the active viewport in `0x03 SCREEN_SNAPSHOT`
/// when not in Alternate Screen (`docs/03 §2.2`).
const MAX_SNAPSHOT_SCROLLBACK_LINES: usize = 128;

/// Headless `vt100` screen matrix coupled with monotonic `screen_gen` epoch tracking (`docs/01 §2.2`, `docs/03 §1.2`).
pub struct TerminalScreen {
    parser: vt100::Parser,
    cols: u16,
    rows: u16,
    screen_gen: u64,
    scanner: ScreenGenScanner,
}

impl std::fmt::Debug for TerminalScreen {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TerminalScreen")
            .field("cols", &self.cols)
            .field("rows", &self.rows)
            .field("screen_gen", &self.screen_gen)
            .field("alt_screen", &self.parser.screen().alternate_screen())
            .finish()
    }
}

impl TerminalScreen {
    pub fn new(cols: u16, rows: u16) -> Self {
        let cols = cols.max(1);
        let rows = rows.max(1);
        Self {
            parser: vt100::Parser::new(rows, cols, 256),
            cols,
            rows,
            screen_gen: 1, // Starts at 1 on session creation (`docs/03 §1.2`)
            scanner: ScreenGenScanner::default(),
        }
    }

    pub fn cols(&self) -> u16 {
        self.cols
    }

    pub fn rows(&self) -> u16 {
        self.rows
    }

    pub fn screen_gen(&self) -> u64 {
        self.screen_gen
    }

    pub fn is_alt_screen(&self) -> bool {
        self.parser.screen().alternate_screen()
    }

    /// Processes incoming raw PTY stdout bytes, advancing `screen_gen` if a clear-screen,
    /// terminal reset, or alternate screen transition occurred. Returns true if `screen_gen` changed.
    pub fn process(&mut self, chunk: &[u8]) -> bool {
        let was_alt = self.parser.screen().alternate_screen();
        let seq_invalidated = self.scanner.scan(chunk);
        self.parser.process(chunk);
        let now_alt = self.parser.screen().alternate_screen();

        if seq_invalidated || was_alt != now_alt {
            self.screen_gen = self.screen_gen.saturating_add(1);
            true
        } else {
            false
        }
    }

    /// Resizes the headless `vt100` screen; increments `screen_gen` if dimensions actually changed.
    pub fn resize(&mut self, cols: u16, rows: u16) -> bool {
        let cols = cols.max(1);
        let rows = rows.max(1);
        if cols == self.cols && rows == self.rows {
            return false;
        }
        self.cols = cols;
        self.rows = rows;
        self.parser.set_size(rows, cols);
        self.screen_gen = self.screen_gen.saturating_add(1);
        true
    }

    /// Clears and replaces the headless `vt100::Parser` viewport and scrollback buffer
    /// when a session closes (`docs/02 §5`).
    pub fn clear_and_reset(&mut self) {
        self.parser.process(b"\x1bc\x1b[3J");
        self.parser = vt100::Parser::new(self.rows, self.cols, 0);
        self.scanner = ScreenGenScanner::default();
        self.screen_gen = self.screen_gen.saturating_add(1);
    }

    /// Exports a self-contained ANSI screen reset + visible scrollback tail (when not in alt screen)
    /// + full active viewport redraw payload (`0x03 SCREEN_SNAPSHOT`, `docs/03 §2.2`).
    pub fn export_snapshot(&mut self) -> (Vec<u8>, SnapshotFlags) {
        let alt = self.parser.screen().alternate_screen();

        // Collect bounded styled scrollback lines (oldest -> newest) strictly when NOT in alternate screen.
        // Note: `vt100` 0.15 `visible_rows()` requires `scrollback_offset <= rows`, so cap strictly at `self.rows`.
        let mut scrollback_lines: Vec<Vec<u8>> = Vec::new();
        if !alt {
            self.parser.set_scrollback(usize::MAX);
            let total_sb = self.parser.screen().scrollback();
            let take_sb = total_sb
                .min(self.rows as usize)
                .min(MAX_SNAPSHOT_SCROLLBACK_LINES);
            if take_sb > 0 {
                self.parser.set_scrollback(take_sb);
                scrollback_lines.extend(
                    self.parser
                        .screen()
                        .rows_formatted(0, self.cols)
                        .take(take_sb),
                );
            }
            self.parser.set_scrollback(0);
        }

        let formatted = self.parser.screen().state_formatted();

        let sb_est: usize = scrollback_lines.iter().map(|l| l.len() + 16).sum();
        let mut payload = Vec::with_capacity(64 + sb_est + formatted.len());

        // Full visual reset & synchronize alt-screen mode cleanly before replaying scrollback + viewport.
        payload.extend_from_slice(b"\x1bc");
        if alt {
            payload.extend_from_slice(b"\x1b[?1049h");
        } else if !scrollback_lines.is_empty() {
            let k = scrollback_lines.len();
            // Paint each scrollback row directly at its matching 1-based viewport row `1..=k`
            // (valid because `k <= self.rows`), then scroll all `k` rows cleanly into scrollback.
            for (idx, line) in scrollback_lines.iter().enumerate() {
                payload.extend_from_slice(format!("\x1b[{};1H\x1b[0m", idx + 1).as_bytes());
                payload.extend_from_slice(line);
            }
            payload.extend_from_slice(format!("\x1b[{};1H\x1b[0m", self.rows).as_bytes());
            for _ in 0..k {
                payload.push(b'\n');
            }
        }
        payload.extend_from_slice(&formatted);

        (payload, SnapshotFlags::new(false, alt))
    }

    /// Non-authoritative weak attention hint detector (`docs/01 §3`, `docs/03 §4.1`).
    /// Strictly inspects tail screen lines in daemon memory and NEVER returns or logs terminal text.
    pub fn detect_weak_attention_hint(&self) -> AttentionHint {
        let contents = self.parser.screen().contents();
        let tail_lines: Vec<&str> = contents
            .lines()
            .rev()
            .map(str::trim)
            .filter(|l| !l.is_empty())
            .take(5)
            .collect();

        for line in tail_lines {
            let lower = line.to_ascii_lowercase();
            if lower.contains("[y/n]")
                || lower.contains("(y/n)")
                || lower.contains("(yes/no)")
                || lower.contains("press enter")
                || lower.contains("press any key")
                || lower.contains("enter to confirm")
                || lower.contains("esc to cancel")
                || lower.contains("select an option")
                || lower.contains("approve")
                || lower.contains("allow once")
                || lower.contains("allow always")
                || lower.contains("do you want to")
                || lower.contains("would you like to")
                || lower.contains("proceed")
                || lower.contains("continue?")
                || lower.contains("confirm")
                || line.contains("是否继续")
                || line.contains("请确认")
                || line.ends_with('?')
                || line.ends_with('？')
                || line.starts_with('›')
                || line.starts_with('❯')
            {
                return AttentionHint::MaybeWaitingInput;
            }
        }
        AttentionHint::None
    }

    /// Returns visible plain-text contents strictly for in-crate verification tests.
    #[cfg(test)]
    pub fn contents_for_test(&self) -> String {
        self.parser.screen().contents()
    }

    #[cfg(test)]
    pub fn scrollback_len_for_test(&mut self) -> usize {
        self.parser.set_scrollback(usize::MAX);
        let len = self.parser.screen().scrollback();
        self.parser.set_scrollback(0);
        len
    }

    #[cfg(test)]
    pub fn scrollback_row_for_test(&mut self, offset_from_bottom: usize) -> String {
        self.parser.set_scrollback(offset_from_bottom);
        let row = self
            .parser
            .screen()
            .rows(0, self.cols)
            .next()
            .unwrap_or_default();
        self.parser.set_scrollback(0);
        row
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn screen_gen_bumps_on_clear_alt_screen_and_resize_even_across_chunks() {
        let mut s = TerminalScreen::new(80, 24);
        assert_eq!(s.screen_gen(), 1);

        assert!(!s.process(b"hello world\r\n"));
        assert_eq!(s.screen_gen(), 1);

        // Clear screen split across two chunks: "\x1b[" + "2J"
        assert!(!s.process(b"\x1b["));
        assert!(s.process(b"2J"));
        assert_eq!(s.screen_gen(), 2);

        // Enter Alternate Screen
        assert!(s.process(b"\x1b[?1049hTUI Screen"));
        assert_eq!(s.screen_gen(), 3);
        assert!(s.is_alt_screen());

        // Exit Alternate Screen
        assert!(s.process(b"\x1b[?1049l"));
        assert_eq!(s.screen_gen(), 4);
        assert!(!s.is_alt_screen());

        // Resize changes screen_gen
        assert!(s.resize(100, 30));
        assert_eq!(s.screen_gen(), 5);
        // Same size no-op does not bump
        assert!(!s.resize(100, 30));
        assert_eq!(s.screen_gen(), 5);
    }

    #[test]
    fn snapshot_roundtrip_matches_vt100_matrix_exactly() {
        let mut src = TerminalScreen::new(60, 12);
        src.process(b"Line 1: alpha\r\n\x1b[32mLine 2: green\x1b[0m\r\nPrompt [y/N]? ");
        assert_eq!(
            src.detect_weak_attention_hint(),
            AttentionHint::MaybeWaitingInput
        );

        let (snap_bytes, flags) = src.export_snapshot();
        assert!(!flags.is_alt_screen());

        let mut dst = TerminalScreen::new(60, 12);
        dst.process(b"stale garbage from before disconnect");
        dst.process(&snap_bytes);

        assert_eq!(dst.contents_for_test(), src.contents_for_test());
    }

    #[test]
    fn snapshot_preserves_scrollback_tail_and_exact_viewport_when_not_alt_screen() {
        // Test Case A: scrollback larger than viewport height (exercises vt100 cap safety!)
        let mut src = TerminalScreen::new(40, 6);
        for i in 1..=80 {
            let line = format!("HIST_LINE_{i:02}\r\n");
            src.process(line.as_bytes());
        }
        src.process(b"ACTIVE_PROMPT> ");

        let src_sb = src.scrollback_len_for_test();
        assert!(src_sb >= 70, "expected >= 70 scrollback lines, got {src_sb}");

        let (snap_bytes, flags) = src.export_snapshot();
        assert!(!flags.is_alt_screen());

        let mut dst = TerminalScreen::new(40, 6);
        dst.process(b"OLD_STALE_DATA\r\n");
        dst.process(&snap_bytes);

        assert_eq!(dst.contents_for_test(), src.contents_for_test());
        assert_eq!(dst.scrollback_len_for_test(), 6);
        assert_eq!(dst.scrollback_row_for_test(1), src.scrollback_row_for_test(1));
        assert_eq!(dst.scrollback_row_for_test(6), src.scrollback_row_for_test(6));

        // Test Case B: scrollback smaller than viewport height (2 scrollback lines on 6-row screen)
        let mut src_small = TerminalScreen::new(40, 6);
        for i in 1..=7 {
            src_small.process(format!("SMALL_{i}\r\n").as_bytes());
        }
        src_small.process(b"END>");
        let small_sb = src_small.scrollback_len_for_test();
        assert_eq!(small_sb, 2);

        let (snap_small, _) = src_small.export_snapshot();
        let mut dst_small = TerminalScreen::new(40, 6);
        dst_small.process(&snap_small);
        assert_eq!(dst_small.contents_for_test(), src_small.contents_for_test());
        assert_eq!(dst_small.scrollback_len_for_test(), 2);
        assert_eq!(
            dst_small.scrollback_row_for_test(1),
            src_small.scrollback_row_for_test(1)
        );
        assert_eq!(
            dst_small.scrollback_row_for_test(2),
            src_small.scrollback_row_for_test(2)
        );
    }

    #[test]
    fn weak_attention_hint_detects_target_cli_prompts_without_exposing_text() {
        for sample in [
            b"Do you want to run this command? (y/n)" as &[u8],
            b"Enter to confirm  Esc to cancel",
            b"Allow always / Allow once",
            b"\xe2\x9d\xaf Ready for instruction",
            "是否继续执行？".as_bytes(),
        ] {
            let mut s = TerminalScreen::new(80, 12);
            s.process(sample);
            assert_eq!(
                s.detect_weak_attention_hint(),
                AttentionHint::MaybeWaitingInput,
                "expected weak hint for {:?}",
                String::from_utf8_lossy(sample)
            );
        }

        let mut quiet = TerminalScreen::new(80, 12);
        quiet.process(b"Compiling mlca-daemon v0.1.0\r\nFinished dev target in 1.2s\r\n");
        assert_eq!(quiet.detect_weak_attention_hint(), AttentionHint::None);
    }

    #[test]
    fn clear_and_reset_wipes_viewport_and_scrollback() {
        let mut s = TerminalScreen::new(40, 6);
        for i in 1..=20 {
            s.process(format!("SENSITIVE_SCROLL_{i:02}\r\n").as_bytes());
        }
        s.process(b"SENSITIVE_VIEWPORT_SECRET");
        assert!(s.scrollback_len_for_test() > 0);
        let prev_gen = s.screen_gen();

        s.clear_and_reset();
        assert!(s.screen_gen() > prev_gen);
        assert_eq!(s.scrollback_len_for_test(), 0);
        assert!(s.contents_for_test().trim().is_empty());

        let (snap, _) = s.export_snapshot();
        let snap_text = String::from_utf8_lossy(&snap);
        assert!(!snap_text.contains("SENSITIVE_"));
    }
}
