use crate::{
    dto::{ReleaseFile, TransferProgress},
    terminal::{
        actions::{
            MAX_LOG_ENTRIES, MAX_LOG_LINE_CHARS, format_bytes, format_duration, format_utc_hms,
            sanitize_terminal_text, stage_label, wrap_plain_line,
        },
        dto::{
            TerminalLogEntry, TerminalLogSeverity, TerminalOperationHeader, TerminalOutcomeSummary,
            TerminalStageRow, TerminalStageStatus,
        },
        models::TerminalCapabilities,
    },
};
use std::{
    io::Write,
    time::{Instant, SystemTime, UNIX_EPOCH},
};

const UNICODE_SPINNER: [&str; 10] = ["⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"];
const ASCII_SPINNER: [&str; 4] = ["|", "/", "-", "\\"];

pub struct TerminalRenderer<W: Write> {
    writer: W,
    caps: TerminalCapabilities,
    show_logs: bool,
    stages: Vec<TerminalStageRow>,
    logs: Vec<TerminalLogEntry>,
    active_inline_progress: bool,
    cursor_hidden: bool,
    spinner_tick: usize,
    last_non_tty_bucket: Option<(ReleaseFile, u8)>,
    last_unknown_non_tty_file: Option<ReleaseFile>,
    started_at: Instant,
}

impl<W: Write> TerminalRenderer<W> {
    pub fn new(mut writer: W, caps: TerminalCapabilities, show_logs: bool) -> Self {
        let mut cursor_hidden = false;
        if caps.is_tty {
            let _ = write!(writer, "\x1b[?25l");
            let _ = writer.flush();
            cursor_hidden = true;
        }
        Self {
            writer,
            caps,
            show_logs,
            stages: Vec::new(),
            logs: Vec::new(),
            active_inline_progress: false,
            cursor_hidden,
            spinner_tick: 0,
            last_non_tty_bucket: None,
            last_unknown_non_tty_file: None,
            started_at: Instant::now(),
        }
    }

    pub fn capabilities(&self) -> TerminalCapabilities {
        self.caps
    }

    pub fn stages(&self) -> &[TerminalStageRow] {
        &self.stages
    }

    pub fn logs(&self) -> &[TerminalLogEntry] {
        &self.logs
    }

    pub fn writer(&self) -> &W {
        &self.writer
    }

    pub fn render_header(&mut self, header: &TerminalOperationHeader) {
        let width = self.caps.width as usize;
        let rule_char = if self.caps.unicode_enabled {
            '─'
        } else {
            '-'
        };
        let rule: String = std::iter::repeat_n(rule_char, width).collect();
        self.write_rule(&rule);

        let title = format!(
            "RoxiProxy Installer · {} · {}",
            sanitize_terminal_text(&header.component, 48),
            sanitize_terminal_text(&header.operation, 48)
        );
        self.write_wrapped_styled(&title, "\x1b[1;36m");

        let version = header
            .version
            .as_deref()
            .map(|v| sanitize_terminal_text(v, 48))
            .unwrap_or_else(|| "unspecified".to_string());
        let target = sanitize_terminal_text(&header.target, 32);
        let trust = sanitize_terminal_text(&header.trust_badge, 48);
        let meta = format!("Version: {version} | Target: {target} | Trust: {trust}");
        self.write_wrapped_plain(&meta);

        if let Some(source) = header.source.as_deref() {
            let source_clean = sanitize_terminal_text(source, 160);
            self.write_wrapped_plain(&format!("Source: {source_clean}"));
        }
        self.write_rule(&rule);
        let _ = self.writer.flush();
    }

    pub fn init_stages(&mut self, planned: &[(&str, &str)]) {
        self.stages = planned
            .iter()
            .map(|(code, label)| TerminalStageRow {
                code: (*code).to_string(),
                label: (*label).to_string(),
                status: TerminalStageStatus::Pending,
                detail: None,
            })
            .collect();
    }

    pub fn on_stage(&mut self, stage: &str) {
        self.clear_inline_progress();
        let clean_stage = sanitize_terminal_text(stage, 64);
        let label = stage_label(stage).to_string();
        let target_status = if matches!(stage, "installed" | "service_ready") {
            TerminalStageStatus::Done
        } else {
            TerminalStageStatus::Running
        };

        for row in &mut self.stages {
            if row.status == TerminalStageStatus::Running && row.code != clean_stage {
                row.status = TerminalStageStatus::Done;
            }
        }
        if let Some(row) = self.stages.iter_mut().find(|r| r.code == clean_stage) {
            row.status = target_status;
            row.label = label.clone();
        } else {
            self.stages.push(TerminalStageRow {
                code: clean_stage.clone(),
                label: label.clone(),
                status: target_status,
                detail: None,
            });
        }

        let severity = if target_status == TerminalStageStatus::Done {
            TerminalLogSeverity::Success
        } else {
            TerminalLogSeverity::Info
        };
        self.push_log_entry(severity, &clean_stage, &label);
        self.render_stage_line(target_status, &label, None);
        if self.show_logs {
            let line = self.format_latest_log_line();
            if let Some(text) = line {
                self.write_wrapped_plain(&text);
            }
        }
        let _ = self.writer.flush();
    }

    pub fn on_stage_skipped(&mut self, stage: &str, reason: &str) {
        self.clear_inline_progress();
        let clean_stage = sanitize_terminal_text(stage, 64);
        let clean_reason = sanitize_terminal_text(reason, MAX_LOG_LINE_CHARS);
        let label = stage_label(stage).to_string();
        if let Some(row) = self.stages.iter_mut().find(|r| r.code == clean_stage) {
            row.status = TerminalStageStatus::Skipped;
            row.detail = Some(clean_reason.clone());
        } else {
            self.stages.push(TerminalStageRow {
                code: clean_stage.clone(),
                label: label.clone(),
                status: TerminalStageStatus::Skipped,
                detail: Some(clean_reason.clone()),
            });
        }
        self.push_log_entry(TerminalLogSeverity::Info, &clean_stage, &clean_reason);
        self.render_stage_line(TerminalStageStatus::Skipped, &label, Some(&clean_reason));
        let _ = self.writer.flush();
    }

    pub fn on_transfer(&mut self, progress: &TransferProgress) {
        if !progress.valid() {
            return;
        }
        let width = self.caps.width as usize;
        let file = progress.file.name();
        match progress.total {
            Some(total) => {
                let pct = ((progress.received as u128 * 100) / (total as u128)).min(100) as u8;
                let bucket = if progress.complete { 4 } else { pct / 25 };
                if !self.caps.is_tty {
                    let prev = self.last_non_tty_bucket;
                    if prev == Some((progress.file, bucket)) && !progress.complete {
                        return;
                    }
                    self.last_non_tty_bucket = Some((progress.file, bucket));
                }
                let bar_width = if width >= 72 {
                    20
                } else if width >= 54 {
                    14
                } else {
                    10
                };
                let filled = ((bar_width as u128 * progress.received as u128) / (total as u128))
                    .min(bar_width as u128) as usize;
                let (fill_ch, empty_ch) = if self.caps.unicode_enabled {
                    ('█', '░')
                } else {
                    ('#', '.')
                };
                let mut bar = String::with_capacity(bar_width * 3);
                for _ in 0..filled {
                    bar.push(fill_ch);
                }
                for _ in filled..bar_width {
                    bar.push(empty_ch);
                }
                let mut line = format!(
                    "[{bar}] {pct:3}% {file} {}/{}",
                    format_bytes(progress.received),
                    format_bytes(total)
                );
                if let Some(rate) = progress.bytes_per_second {
                    line.push_str(&format!(" ({}/s)", format_bytes(rate)));
                }
                if let Some(eta) = progress.eta_seconds
                    && !progress.complete
                {
                    line.push_str(&format!(" ETA {}", format_duration(eta)));
                }
                if self.caps.is_tty {
                    let fitted = fit_single_line(&line, width);
                    if progress.complete {
                        let _ = writeln!(self.writer, "\r\x1b[2K{fitted}");
                        self.active_inline_progress = false;
                    } else {
                        let _ = write!(self.writer, "\r\x1b[2K{fitted}");
                        self.active_inline_progress = true;
                    }
                } else {
                    self.write_wrapped_plain(&line);
                }
            }
            None => {
                if !self.caps.is_tty {
                    if self.last_unknown_non_tty_file == Some(progress.file) && !progress.complete {
                        return;
                    }
                    self.last_unknown_non_tty_file = Some(progress.file);
                }
                let spinner = if self.caps.unicode_enabled {
                    let frame = UNICODE_SPINNER[self.spinner_tick % UNICODE_SPINNER.len()];
                    self.spinner_tick = self.spinner_tick.wrapping_add(1);
                    frame
                } else {
                    let frame = ASCII_SPINNER[self.spinner_tick % ASCII_SPINNER.len()];
                    self.spinner_tick = self.spinner_tick.wrapping_add(1);
                    frame
                };
                let status = if progress.complete {
                    "complete"
                } else {
                    "size unknown"
                };
                let line = format!(
                    "{spinner} {file} {} ({status})",
                    format_bytes(progress.received)
                );
                if self.caps.is_tty {
                    let fitted = fit_single_line(&line, width);
                    if progress.complete {
                        let _ = writeln!(self.writer, "\r\x1b[2K{fitted}");
                        self.active_inline_progress = false;
                    } else {
                        let _ = write!(self.writer, "\r\x1b[2K{fitted}");
                        self.active_inline_progress = true;
                    }
                } else {
                    self.write_wrapped_plain(&line);
                }
            }
        }
        let _ = self.writer.flush();
    }

    pub fn record_log(&mut self, severity: TerminalLogSeverity, code: &str, message: &str) {
        let clean_code = sanitize_terminal_text(code, 64);
        let clean_message = sanitize_terminal_text(message, MAX_LOG_LINE_CHARS);
        self.push_log_entry(severity, &clean_code, &clean_message);
        if self.show_logs {
            self.clear_inline_progress();
            if let Some(line) = self.format_latest_log_line() {
                self.write_wrapped_plain(&line);
                let _ = self.writer.flush();
            }
        }
    }

    pub fn render_summary(&mut self, summary: &TerminalOutcomeSummary) {
        self.clear_inline_progress();
        for row in &mut self.stages {
            if row.status == TerminalStageStatus::Running {
                row.status = if summary.succeeded {
                    TerminalStageStatus::Done
                } else {
                    TerminalStageStatus::Failed
                };
            }
        }
        let width = self.caps.width as usize;
        let rule_char = if self.caps.unicode_enabled {
            '─'
        } else {
            '-'
        };
        let rule: String = std::iter::repeat_n(rule_char, width).collect();
        self.write_rule(&rule);

        let tag = if summary.reused {
            if self.caps.unicode_enabled {
                "○"
            } else {
                "[REUSED]"
            }
        } else if summary.succeeded {
            if self.caps.unicode_enabled {
                "✓"
            } else {
                "[OK]"
            }
        } else if self.caps.unicode_enabled {
            "✗"
        } else {
            "[FAIL]"
        };
        let style = if summary.reused {
            "\x1b[1;36m"
        } else if summary.succeeded {
            "\x1b[1;32m"
        } else {
            "\x1b[1;31m"
        };
        let headline = format!(
            "{tag} {}",
            sanitize_terminal_text(&summary.headline, MAX_LOG_LINE_CHARS)
        );
        self.write_wrapped_styled(&headline, style);

        let elapsed = format_duration(self.started_at.elapsed().as_secs());
        let mut meta = format!("Elapsed: {elapsed}");
        if let Some(version) = summary.version.as_deref() {
            meta.push_str(&format!(
                " | Version: {}",
                sanitize_terminal_text(version, 48)
            ));
        }
        if let Some(detail) = summary.detail.as_deref() {
            meta.push_str(&format!(
                " | Detail: {}",
                sanitize_terminal_text(detail, 64)
            ));
        }
        self.write_wrapped_plain(&meta);

        if let Some(code) = summary.error_code.as_deref() {
            let clean_code = sanitize_terminal_text(code, 64);
            self.write_wrapped_plain(&format!("Error code: {clean_code}"));
        }
        if let Some(hint) = summary.recovery_hint.as_deref() {
            let clean_hint = sanitize_terminal_text(hint, MAX_LOG_LINE_CHARS);
            self.write_wrapped_plain(&format!("Next step: {clean_hint}"));
        } else if let Some(next) = summary.next_step.as_deref() {
            let clean_next = sanitize_terminal_text(next, MAX_LOG_LINE_CHARS);
            self.write_wrapped_plain(&format!("Next step: {clean_next}"));
        }
        self.write_rule(&rule);
        self.finish();
    }

    pub fn finish(&mut self) {
        self.clear_inline_progress();
        if self.cursor_hidden {
            let _ = write!(self.writer, "\x1b[?25h\x1b[0m");
            self.cursor_hidden = false;
        }
        let _ = self.writer.flush();
    }

    fn clear_inline_progress(&mut self) {
        if self.active_inline_progress {
            let _ = write!(self.writer, "\r\x1b[2K");
            self.active_inline_progress = false;
        }
    }

    fn render_stage_line(
        &mut self,
        status: TerminalStageStatus,
        label: &str,
        detail: Option<&str>,
    ) {
        let (glyph, color) = match (status, self.caps.unicode_enabled) {
            (TerminalStageStatus::Done, true) => ("✓", "\x1b[32m"),
            (TerminalStageStatus::Done, false) => ("[OK]", "\x1b[32m"),
            (TerminalStageStatus::Skipped, true) => ("○", "\x1b[36m"),
            (TerminalStageStatus::Skipped, false) => ("[SKIP]", "\x1b[36m"),
            (TerminalStageStatus::Failed, true) => ("✗", "\x1b[31m"),
            (TerminalStageStatus::Failed, false) => ("[FAIL]", "\x1b[31m"),
            (TerminalStageStatus::Recovering, true) => ("↻", "\x1b[33m"),
            (TerminalStageStatus::Recovering, false) => ("[REC]", "\x1b[33m"),
            (TerminalStageStatus::Running, true) => ("▸", "\x1b[34m"),
            (TerminalStageStatus::Running, false) => ("[RUN]", "\x1b[34m"),
            (TerminalStageStatus::Pending, true) => ("·", ""),
            (TerminalStageStatus::Pending, false) => ("[...]", ""),
        };
        let mut line = format!("{glyph} {}", sanitize_terminal_text(label, 120));
        if let Some(reason) = detail {
            line.push_str(&format!(
                " ({})",
                sanitize_terminal_text(reason, MAX_LOG_LINE_CHARS)
            ));
        }
        if !color.is_empty() {
            self.write_wrapped_styled(&line, color);
        } else {
            self.write_wrapped_plain(&line);
        }
    }

    fn push_log_entry(&mut self, severity: TerminalLogSeverity, code: &str, message: &str) {
        let unix_secs = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        if self.logs.len() >= MAX_LOG_ENTRIES {
            self.logs.remove(0);
        }
        self.logs.push(TerminalLogEntry {
            timestamp_utc: format_utc_hms(unix_secs),
            severity,
            code: code.to_string(),
            message: message.to_string(),
        });
    }

    fn format_latest_log_line(&self) -> Option<String> {
        let entry = self.logs.last()?;
        let level = match entry.severity {
            TerminalLogSeverity::Info => "INFO",
            TerminalLogSeverity::Success => "OK",
            TerminalLogSeverity::Warning => "WARN",
            TerminalLogSeverity::Error => "ERR",
        };
        Some(format!(
            "[{}] [{level}] {} ({})",
            entry.timestamp_utc, entry.message, entry.code
        ))
    }

    fn write_rule(&mut self, rule: &str) {
        if self.caps.color_enabled {
            let _ = writeln!(self.writer, "\x1b[2m{rule}\x1b[0m");
        } else {
            let _ = writeln!(self.writer, "{rule}");
        }
    }

    fn write_wrapped_plain(&mut self, text: &str) {
        let clean = sanitize_terminal_text(text, 512);
        for line in wrap_plain_line(&clean, self.caps.width as usize) {
            let _ = writeln!(self.writer, "{line}");
        }
    }

    fn write_wrapped_styled(&mut self, text: &str, ansi_prefix: &str) {
        let clean = sanitize_terminal_text(text, 512);
        for line in wrap_plain_line(&clean, self.caps.width as usize) {
            if self.caps.color_enabled {
                let _ = writeln!(self.writer, "{ansi_prefix}{line}\x1b[0m");
            } else {
                let _ = writeln!(self.writer, "{line}");
            }
        }
    }
}

impl<W: Write> Drop for TerminalRenderer<W> {
    fn drop(&mut self) {
        if self.cursor_hidden {
            let _ = write!(self.writer, "\x1b[?25h\x1b[0m");
            let _ = self.writer.flush();
            self.cursor_hidden = false;
        }
    }
}

fn fit_single_line(text: &str, width: usize) -> String {
    let clean = sanitize_terminal_text(text, 512);
    let max_w = width.max(1);
    if clean.chars().count() <= max_w {
        clean
    } else if max_w <= 3 {
        clean.chars().take(max_w).collect()
    } else {
        let mut out: String = clean.chars().take(max_w - 3).collect();
        out.push_str("...");
        out
    }
}
