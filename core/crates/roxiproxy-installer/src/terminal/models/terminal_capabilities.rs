pub const MIN_TERMINAL_WIDTH: u16 = 40;
pub const MAX_TERMINAL_WIDTH: u16 = 200;
pub const DEFAULT_TERMINAL_WIDTH: u16 = 80;

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TerminalRenderOptions {
    pub human: bool,
    pub show_logs: bool,
    pub no_color: bool,
    pub ascii_only: bool,
    pub width_override: Option<u16>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TerminalCapabilities {
    pub is_tty: bool,
    pub color_enabled: bool,
    pub unicode_enabled: bool,
    pub width: u16,
}

impl TerminalCapabilities {
    pub fn detect(
        is_tty: bool,
        no_color_env: bool,
        term_env: Option<&str>,
        cols_env: Option<&str>,
        opts: &TerminalRenderOptions,
    ) -> Self {
        let dumb = matches!(term_env, Some(t) if t.eq_ignore_ascii_case("dumb"));
        let effective_tty = is_tty && !dumb;
        let color_enabled = effective_tty && !no_color_env && !opts.no_color;
        let unicode_enabled = !opts.ascii_only && !dumb;
        let width = opts
            .width_override
            .or_else(|| cols_env.and_then(|v| v.parse::<u16>().ok()))
            .unwrap_or(DEFAULT_TERMINAL_WIDTH)
            .clamp(MIN_TERMINAL_WIDTH, MAX_TERMINAL_WIDTH);
        Self {
            is_tty: effective_tty,
            color_enabled,
            unicode_enabled,
            width,
        }
    }

    pub fn detect_from_env(is_tty: bool, opts: &TerminalRenderOptions) -> Self {
        let no_color_env = std::env::var_os("NO_COLOR").is_some_and(|v| !v.is_empty());
        let term_env = std::env::var("TERM").ok();
        let cols_env = std::env::var("COLUMNS").ok();
        Self::detect(
            is_tty,
            no_color_env,
            term_env.as_deref(),
            cols_env.as_deref(),
            opts,
        )
    }
}
