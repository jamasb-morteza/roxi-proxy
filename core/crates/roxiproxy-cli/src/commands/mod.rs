use clap::{Parser, Subcommand};

#[derive(Debug, Parser)]
#[command(name = "roxiproxy", version = roxiproxy_core::CORE_VERSION)]
#[command(about = "RoxiProxy Core")]
pub struct Cli {
    #[arg(long, global = true)]
    pub json: bool,
    #[command(subcommand)]
    pub command: Command,
}

#[derive(Debug, Subcommand)]
pub enum Command {
    /// Resolve storage paths without creating files.
    Paths,
    /// Inspect or initialize local configuration.
    Config {
        #[command(subcommand)]
        command: ConfigCommand,
    },
    /// Check configuration, installation candidates and actual daemon IPC.
    Doctor,
    /// Inspect installed binary candidates without executing them.
    #[cfg(target_os = "linux")]
    Discover,
    /// Report daemon status, using actual IPC when available.
    #[cfg(target_os = "linux")]
    Status,
    /// Report live read-only status of the privileged network helper socket.
    #[cfg(target_os = "linux")]
    HelperStatus,
    /// Require a compatible daemon handshake and ping.
    #[cfg(target_os = "linux")]
    Ping,
    /// List planned provider capabilities, without claiming runtime support.
    Providers,
    /// Inspect engine candidates and package metadata without executing candidates.
    #[cfg(target_os = "linux")]
    Engines,
    /// Probe an exact saved native profile via an explicitly chosen HTTPS destination.
    #[cfg(target_os = "linux")]
    ProbeNative {
        id: String,
        #[arg(long)]
        revision: u64,
        #[arg(long)]
        host: String,
        #[arg(long, default_value_t = 443)]
        port: u16,
        #[arg(long,default_value_t=5000,value_parser=clap::value_parser!(u64).range(100..=30000))]
        timeout_ms: u64,
        #[arg(long)]
        consent: bool,
    },
    /// List saved profile metadata through read-only IPC v4.
    #[cfg(target_os = "linux")]
    Profiles {
        #[arg(long,default_value_t=25,value_parser=clap::value_parser!(u16).range(1..=50))]
        limit: u16,
        #[arg(long)]
        after: Option<String>,
    },
    /// Local profile metadata administration (no connection activation).
    #[cfg(target_os = "linux")]
    Profile {
        #[command(subcommand)]
        command: ProfileAdminCommand,
    },
    /// Observe live same-user descendant sockets and stable TCP byte deltas (read-only).
    #[cfg(target_os = "linux")]
    ApplicationTraffic {
        pid: u32,
        #[arg(long)]
        start_ticks: u64,
        #[arg(long)]
        local_proxy_port: Option<u16>,
        #[arg(long, default_value_t = 1000)]
        interval_ms: u64,
    },
    /// Send one unauthenticated MTProto transport challenge through a selected local SOCKS5 port.
    #[cfg(target_os = "linux")]
    TelegramTransport {
        #[arg(long)]
        local_proxy_port: u16,
        #[arg(long)]
        dc: std::net::Ipv4Addr,
        #[arg(long, default_value_t = 5000)]
        timeout_ms: u64,
        #[arg(long)]
        consent: bool,
    },
    /// Discover desktop applications and manage explicit per-app proxy policies.
    #[cfg(target_os = "linux")]
    Application {
        #[command(subcommand)]
        command: ApplicationAdminCommand,
    },
    /// Local profile group metadata administration.
    #[cfg(target_os = "linux")]
    Group {
        #[command(subcommand)]
        command: GroupAdminCommand,
    },
    /// Local subscription source metadata and stable profile references; no fetch.
    #[cfg(target_os = "linux")]
    Subscription {
        #[command(subcommand)]
        command: SubscriptionAdminCommand,
    },
    /// List profile-bound instances without certifying route readiness (IPC v5).
    #[cfg(target_os = "linux")]
    Connections,
    /// Stop exactly the observed connection incarnation.
    #[cfg(target_os = "linux")]
    StopConnection {
        instance_id: String,
        #[arg(long)]
        incarnation: String,
        #[arg(long)]
        profile_id: String,
        #[arg(long)]
        revision: u64,
        #[arg(long)]
        consent: bool,
    },
    /// Manage scoped native diagnostic sessions (not app-facing proxy routing).
    #[cfg(target_os = "linux")]
    NativeDiagnostic {
        #[command(subcommand)]
        command: NativeDiagnosticCommand,
    },
    /// List actual daemon-owned engine instances (IPC v3).
    #[cfg(target_os = "linux")]
    Instances,
    /// Run a real bounded HTTPS probe for a saved Core profile (Native, OpenSSH, or external engine; IPC v8).
    #[cfg(target_os = "linux")]
    ProbeProfile {
        id: String,
        #[arg(long)]
        revision: u64,
        #[arg(long)]
        consent: bool,
    },
    /// Manage persistent owner-only local SOCKS5 endpoints for saved profiles (IPC v9).
    #[cfg(target_os = "linux")]
    Endpoint {
        #[command(subcommand)]
        command: EndpointCommand,
    },
    /// Manage the user GSettings desktop SOCKS5 proxy backed by Rust Core (no root needed).
    #[cfg(target_os = "linux")]
    DesktopProxy {
        #[command(subcommand)]
        command: DesktopProxyCommand,
    },
    /// Manage opt-in whole-device TUN routing via the privileged network helper v2.
    #[cfg(target_os = "linux")]
    Tun {
        #[command(subcommand)]
        command: TunCommand,
    },
    /// Manage persistent `Always use` desktop launchers backed by Rust Core (with backup/restore).
    #[cfg(target_os = "linux")]
    AppLauncher {
        #[command(subcommand)]
        command: AppLauncherCommand,
    },
    /// Launch a desktop application once through a saved Core profile endpoint (no shell, no root).
    #[cfg(target_os = "linux")]
    AppLaunch {
        app_id: String,
        #[arg(long, conflicts_with = "follow_policy")]
        profile: Option<String>,
        #[arg(long, conflicts_with = "follow_policy")]
        revision: Option<u64>,
        /// Resolve the effective profile live from Core app/group policy.
        #[arg(long, default_value_t = false)]
        follow_policy: bool,
        #[arg(long, default_value = "auto")]
        electron: String,
        #[arg(long)]
        consent: bool,
        #[arg(last = true)]
        args: Vec<String>,
    },
    /// Probe the Core route assigned to a saved desktop application (no direct fallback).
    #[cfg(target_os = "linux")]
    ProbeApp { app_id: String },
    /// Submit an explicit choice for an active native launch-recovery overlay request.
    #[cfg(target_os = "linux")]
    ResolveRecovery {
        request_id: String,
        selection: String,
    },
    /// Request termination of an owned instance; poll list to confirm exit.
    #[cfg(target_os = "linux")]
    StopInstance {
        id: String,
        #[arg(long)]
        consent: bool,
    },
    /// Collect a bounded number of daemon events, including the initial snapshot.
    #[cfg(target_os = "linux")]
    Events {
        #[arg(long, default_value_t = 1, value_parser = clap::value_parser!(u8).range(1..=64))]
        count: u8,
        #[arg(long, default_value_t = 5000, value_parser = clap::value_parser!(u64).range(100..=30000))]
        wait_ms: u64,
    },
    /// Inspect, configure, or plan per-app, group, and whole-device routing policies.
    #[cfg(target_os = "linux")]
    Routing {
        #[command(subcommand)]
        command: RoutingAdminCommand,
    },
    /// Preview or apply read-only migration from legacy omarchy-app-proxy state.
    #[cfg(target_os = "linux")]
    Migrate {
        #[command(subcommand)]
        command: MigrateCommand,
    },
}

#[cfg(target_os = "linux")]
#[derive(Debug, Subcommand)]
pub enum MigrateCommand {
    /// Read-only discovery, validation, and sanitized preview of legacy state.json.
    PreviewLegacy {
        #[arg(long)]
        legacy_dir: Option<std::path::PathBuf>,
    },
    /// Back up legacy state.json and convert atomically into Core SQLite v12.
    ApplyLegacy {
        #[arg(long)]
        legacy_dir: Option<std::path::PathBuf>,
        #[arg(long)]
        review_token: String,
        #[arg(long)]
        consent: bool,
    },
}

#[derive(Debug, Subcommand)]
pub enum ConfigCommand {
    Show,
    Validate,
    Init,
}

#[cfg(target_os = "linux")]
#[cfg(target_os = "linux")]
#[derive(Debug, Subcommand)]
pub enum EndpointCommand {
    /// Start or reuse a persistent loopback SOCKS5 endpoint for a saved Core profile.
    Start {
        id: String,
        #[arg(long)]
        revision: u64,
        #[arg(long)]
        consent: bool,
    },
}

#[cfg(target_os = "linux")]
#[derive(Debug, Subcommand)]
pub enum DesktopProxyCommand {
    /// Read-only status of the Rust Core-managed desktop SOCKS5 proxy.
    Status,
    /// Enable the desktop SOCKS5 proxy using a saved Core profile.
    On {
        id: String,
        #[arg(long)]
        revision: u64,
        #[arg(long)]
        consent: bool,
    },
    /// Restore previous desktop proxy settings and stop the owned Core endpoint.
    Off {
        #[arg(long)]
        consent: bool,
    },
}

#[cfg(target_os = "linux")]
#[derive(Debug, Subcommand)]
pub enum TunCommand {
    /// Read-only status of whole-device TUN routing from the privileged helper v2.
    Status,
    /// Enable whole-device TUN routing through a saved Core profile endpoint.
    On {
        id: String,
        #[arg(long)]
        revision: u64,
        #[arg(long, default_value = "global")]
        route_mode: String,
        #[arg(long)]
        consent: bool,
    },
    /// Disable whole-device TUN routing and restore host routes.
    Off {
        #[arg(long)]
        consent: bool,
    },
}

#[cfg(target_os = "linux")]
#[derive(Debug, Subcommand)]
pub enum AppLauncherCommand {
    /// Read-only list of Core-managed persistent desktop launchers.
    Status,
    /// Install or update a Core-managed `Always use` desktop launcher with private backup.
    Install {
        app_id: String,
        #[arg(long, conflicts_with = "follow_policy")]
        profile: Option<String>,
        #[arg(long, conflicts_with = "follow_policy")]
        revision: Option<u64>,
        /// Bind the launcher to live Core app/group policy instead of a fixed profile.
        #[arg(long, default_value_t = false)]
        follow_policy: bool,
        #[arg(long, default_value = "auto")]
        electron: String,
        #[arg(long)]
        consent: bool,
    },
    /// Install `--follow-policy` launchers for members of a Core app group without individual overrides.
    SyncGroup {
        group_id: String,
        #[arg(long, default_value = "auto")]
        electron: String,
        #[arg(long)]
        consent: bool,
    },
    /// Remove a Core-managed desktop launcher and restore any backed-up previous file.
    Remove {
        app_id: String,
        #[arg(long)]
        consent: bool,
    },
}

#[derive(Debug, Subcommand)]
pub enum NativeDiagnosticCommand {
    MonitorStatus,
    MonitorEnable {
        #[command(flatten)]
        identity: DiagnosticIdentityArgs,
        #[arg(long,default_value_t=60,value_parser=clap::value_parser!(u32).range(30..=3600))]
        interval_seconds: u32,
        #[arg(long)]
        consent: bool,
    },
    MonitorDisable {
        #[command(flatten)]
        identity: DiagnosticIdentityArgs,
        #[arg(long)]
        consent: bool,
    },
    ProbeGroup {
        group_id: String,
        #[arg(long)]
        revision: u64,
        #[arg(long)]
        consent: bool,
    },
    List,
    Start {
        instance_id: String,
        #[arg(long)]
        profile_id: String,
        #[arg(long)]
        revision: u64,
        #[arg(long)]
        host: String,
        #[arg(long, default_value_t = 443)]
        port: u16,
        #[arg(long)]
        consent: bool,
    },
    Probe {
        #[command(flatten)]
        identity: DiagnosticIdentityArgs,
        #[arg(long)]
        consent: bool,
    },
    Stop {
        #[command(flatten)]
        identity: DiagnosticIdentityArgs,
        #[arg(long)]
        consent: bool,
    },
}
#[cfg(target_os = "linux")]
#[derive(Debug, clap::Args)]
pub struct DiagnosticIdentityArgs {
    pub instance_id: String,
    #[arg(long)]
    pub incarnation: String,
    #[arg(long)]
    pub profile_id: String,
    #[arg(long)]
    pub revision: u64,
}

#[cfg(target_os = "linux")]
#[derive(Debug, Subcommand)]
pub enum ProfileAdminCommand {
    /// Explicitly enable daemon exact-session history (schema v8).
    InitSessionHistory {
        #[arg(long)]
        consent: bool,
    },
    /// Query an exact daemon incarnation's historical observations.
    SessionHistory {
        id: String,
        #[arg(long)]
        revision: u64,
        #[arg(long)]
        instance_id: String,
        #[arg(long)]
        incarnation: String,
        #[arg(long)]
        host: String,
        #[arg(long, default_value_t = 443)]
        port: u16,
        #[arg(long,default_value_t=25,value_parser=clap::value_parser!(u16).range(1..=50))]
        limit: u16,
        #[arg(long)]
        before: Option<i64>,
    },
    /// Explicitly enable local native probe history (schema v7).
    InitProbeHistory {
        #[arg(long)]
        consent: bool,
    },
    /// Read exact profile/revision/destination native probe history.
    ProbeHistory {
        id: String,
        #[arg(long)]
        revision: u64,
        #[arg(long)]
        host: String,
        #[arg(long, default_value_t = 443)]
        port: u16,
        #[arg(long,default_value_t=25,value_parser=clap::value_parser!(u16).range(1..=50))]
        limit: u16,
        #[arg(long)]
        before: Option<i64>,
    },
    /// Read-only metadata similarity report from a bounded versioned JSON batch.
    PreviewImport,
    /// Append reviewed new metadata only, using an existing store and exact review token.
    ApplyImport {
        #[arg(long)]
        review_token: String,
        #[arg(long)]
        consent: bool,
    },
    /// Review explicit metadata replacements by stable ID and current revision.
    PreviewReimport,
    /// Apply exactly reviewed metadata changes without replacing credentials.
    ApplyReimport {
        #[arg(long)]
        review_token: String,
        #[arg(long)]
        consent: bool,
    },
    Show {
        id: String,
    },
    /// Read a bounded ProfileSpec JSON from stdin. Does not accept credentials.
    Create {
        #[arg(long)]
        consent: bool,
    },
    /// Validate a bounded manual connection JSON payload from stdin without writing.
    PreviewManual,
    /// Read-only SSH host-key discovery (ed25519 preferred, modern rsa 2048-4096 fallback).
    SshDiscoverHostKey {
        #[arg(long)]
        host: String,
        #[arg(long)]
        port: u16,
    },
    /// Save a reviewed manual connection from stdin with encrypted credentials.
    CreateManual {
        #[arg(long)]
        review_token: String,
        #[arg(long)]
        consent: bool,
    },
    /// Preview inline share links (stdin, base64, or --file) without writing or fetching URLs.
    PreviewLinks {
        #[arg(long)]
        file: Option<std::path::PathBuf>,
        #[arg(long)]
        label: Option<String>,
    },
    /// Atomically import reviewed share links with encrypted credentials.
    ApplyLinks {
        #[arg(long)]
        file: Option<std::path::PathBuf>,
        #[arg(long)]
        label: Option<String>,
        #[arg(long)]
        review_token: String,
        #[arg(long)]
        consent: bool,
    },
    /// Read-only preview of profiles from a local Throne or v2rayN SQLite database.
    PreviewClient {
        client: String,
        #[arg(long)]
        path: Option<std::path::PathBuf>,
    },
    /// Atomically import reviewed profiles from a local Throne or v2rayN SQLite database.
    ApplyClient {
        client: String,
        #[arg(long)]
        path: Option<std::path::PathBuf>,
        #[arg(long)]
        review_token: String,
        #[arg(long)]
        consent: bool,
    },
    /// Replace metadata with exact revision; retain credential only for same endpoint.
    Update {
        id: String,
        #[arg(long)]
        revision: u64,
        #[arg(long)]
        consent: bool,
    },
    /// Rename a saved profile while preserving its endpoint and encrypted credential.
    Rename {
        id: String,
        #[arg(long)]
        revision: u64,
        #[arg(long)]
        label: String,
        #[arg(long)]
        consent: bool,
    },
    Delete {
        id: String,
        #[arg(long)]
        revision: u64,
        #[arg(long)]
        consent: bool,
    },
}

#[cfg(target_os = "linux")]
#[derive(Debug, Subcommand)]
pub enum GroupAdminCommand {
    /// Explicitly initialize or migrate the profile store to group schema v2.
    Init {
        #[arg(long)]
        consent: bool,
    },
    Create {
        #[arg(long)]
        label: String,
        #[arg(long)]
        consent: bool,
    },
    Show {
        id: String,
    },
    List {
        #[arg(long,default_value_t=25,value_parser=clap::value_parser!(u16).range(1..=50))]
        limit: u16,
        #[arg(long)]
        after: Option<String>,
    },
    Rename {
        id: String,
        #[arg(long)]
        revision: u64,
        #[arg(long)]
        label: String,
        #[arg(long)]
        consent: bool,
    },
    /// Replace the complete membership set. No member arguments clears it.
    ReplaceMembers {
        id: String,
        #[arg(long)]
        revision: u64,
        #[arg(long)]
        member: Vec<String>,
        #[arg(long)]
        consent: bool,
    },
    /// Delete only the group and its memberships, not profiles.
    Delete {
        id: String,
        #[arg(long)]
        revision: u64,
        #[arg(long)]
        consent: bool,
    },
}

#[cfg(target_os = "linux")]
#[derive(Debug, Subcommand)]
pub enum SubscriptionAdminCommand {
    /// Enable preservation of detached item identities (schema v6).
    InitDetached {
        #[arg(long)]
        consent: bool,
    },
    /// List detached references that can be reviewed for restoration.
    Detached {
        id: String,
        #[arg(long,default_value_t=25,value_parser=clap::value_parser!(u16).range(1..=50))]
        limit: u16,
        #[arg(long)]
        after: Option<String>,
    },
    /// Explicitly enable saved review policies (schema v5).
    InitPolicy {
        #[arg(long)]
        consent: bool,
    },
    ShowPolicy {
        id: String,
    },
    SetPolicy {
        id: String,
        #[arg(long)]
        revision: i64,
        #[arg(long)]
        enabled: bool,
        #[arg(long)]
        interval_seconds: u64,
        #[arg(long)]
        retry_base_seconds: u64,
        #[arg(long)]
        retry_limit: u8,
        #[arg(long)]
        consent: bool,
    },
    /// Assess an enabled saved policy without starting a worker.
    AssessPolicy {
        id: String,
    },
    /// Explicitly enable durable refresh history (upgrade existing v3 to v4).
    InitHistory {
        #[arg(long)]
        consent: bool,
    },
    /// Read bounded refresh attempt history without migrating storage.
    History {
        id: String,
        #[arg(long,default_value_t=25,value_parser=clap::value_parser!(u16).range(1..=50))]
        limit: u16,
        #[arg(long)]
        before: Option<u64>,
    },
    /// Review a complete local metadata snapshot without writing.
    PreviewRefresh {
        /// Read this explicit local metadata file instead of stdin.
        #[arg(long)]
        file: Option<std::path::PathBuf>,
    },
    /// Assess when a new local refresh review is due. Does not start a worker.
    RefreshSchedule {
        id: String,
        #[arg(long, default_value_t = 3600)]
        interval_seconds: u64,
        #[arg(long, default_value_t = 30)]
        retry_base_seconds: u64,
        #[arg(long, default_value_t = 3)]
        retry_limit: u8,
    },
    /// Apply a reviewed snapshot transactionally; detach removed items only.
    ApplyRefresh {
        /// Reread this explicit local metadata file and verify the review token.
        #[arg(long)]
        file: Option<std::path::PathBuf>,
        #[arg(long)]
        review_token: String,
        #[arg(long)]
        consent: bool,
    },
    /// Preview VLESS subscription links or fetch an HTTPS URL read from stdin.
    PreviewImport,
    /// Apply an exact reviewed VLESS subscription import.
    ApplyImport {
        #[arg(long)]
        review_token: String,
        #[arg(long)]
        consent: bool,
    },
    /// Explicitly upgrade an existing v2 profile store to v3.
    Init {
        #[arg(long)]
        consent: bool,
    },
    Create {
        #[arg(long)]
        label: String,
        #[arg(long)]
        consent: bool,
    },
    Show {
        id: String,
    },
    List {
        #[arg(long,default_value_t=25,value_parser=clap::value_parser!(u16).range(1..=50))]
        limit: u16,
        #[arg(long)]
        after: Option<String>,
    },
    Rename {
        id: String,
        #[arg(long)]
        revision: u64,
        #[arg(long)]
        label: String,
        #[arg(long)]
        consent: bool,
    },
    /// Replace the entire reference set with non-secret ITEM_KEY=PROFILE_ID entries.
    ReplaceReferences {
        id: String,
        #[arg(long)]
        revision: u64,
        #[arg(long)]
        reference: Vec<String>,
        #[arg(long)]
        consent: bool,
    },
    /// Remove only source metadata and references; preserve all profiles.
    Delete {
        id: String,
        #[arg(long)]
        revision: u64,
        #[arg(long)]
        consent: bool,
    },
}

#[cfg(target_os = "linux")]
#[derive(Debug, Subcommand)]
pub enum ApplicationAdminCommand {
    /// Explicitly migrate the existing profile store from schema v8 to v9.
    Init {
        #[arg(long)]
        consent: bool,
    },
    /// Read-only desktop/runtime/process discovery and saved app policy inventory.
    List {
        /// Skip 32 MiB ELF runtime scanning for fast UI refreshes.
        #[arg(long)]
        fast: bool,
    },
    /// Add one discovered application to the managed catalog.
    Add {
        id: String,
        #[arg(long)]
        consent: bool,
    },
    Rename {
        id: String,
        #[arg(long)]
        revision: u64,
        #[arg(long)]
        label: String,
        #[arg(long)]
        consent: bool,
    },
    Remove {
        id: String,
        #[arg(long)]
        revision: u64,
        #[arg(long)]
        consent: bool,
    },
    GroupCreate {
        #[arg(long)]
        label: String,
        #[arg(long)]
        consent: bool,
    },
    GroupRename {
        id: String,
        #[arg(long)]
        revision: u64,
        #[arg(long)]
        label: String,
        #[arg(long)]
        consent: bool,
    },
    GroupDelete {
        id: String,
        #[arg(long)]
        revision: u64,
        #[arg(long)]
        consent: bool,
    },
    GroupAssign {
        id: String,
        #[arg(long)]
        revision: u64,
        #[arg(long)]
        group: Option<String>,
        #[arg(long)]
        consent: bool,
    },
    SetRule {
        id: String,
        #[arg(long)]
        revision: u64,
        #[arg(long, default_value = "application_proxy")]
        mode: String,
        #[arg(long)]
        profile_id: Option<String>,
        #[arg(long)]
        profile_revision: Option<u64>,
        #[arg(long, default_value = "auto")]
        compatibility: String,
        #[arg(long)]
        consent: bool,
    },
    ClearRule {
        id: String,
        #[arg(long)]
        revision: u64,
        #[arg(long)]
        consent: bool,
    },
    SetGroupRule {
        id: String,
        #[arg(long)]
        revision: u64,
        #[arg(long, default_value = "application_proxy")]
        mode: String,
        #[arg(long)]
        profile_id: Option<String>,
        #[arg(long)]
        profile_revision: Option<u64>,
        #[arg(long, default_value = "auto")]
        compatibility: String,
        #[arg(long)]
        consent: bool,
    },
    ClearGroupRule {
        id: String,
        #[arg(long)]
        revision: u64,
        #[arg(long)]
        consent: bool,
    },
    /// Inspect effective policy and launch prerequisites without executing anything.
    PlanLaunch { id: String },
    /// List saved app IDs for preflight selection (25 per page).
    PreflightApps {
        #[arg(long)]
        after: Option<String>,
    },
    /// Review one native profile and HTTPS destination without contacting it.
    PreviewPreflight {
        #[command(flatten)]
        input: ApplicationPreflightArgs,
    },
    /// Perform one reviewed diagnostic probe; never launch an app or change a rule.
    Preflight {
        #[command(flatten)]
        input: ApplicationPreflightArgs,
        #[arg(long)]
        review_token: String,
        #[arg(long)]
        consent: bool,
    },
    /// Explicitly migrate the existing v9 application store to schema v10 for per-app environment policies.
    EnvInit {
        #[arg(long)]
        consent: bool,
    },
    /// List redacted per-app environment override rules (never emits override values).
    EnvList { id: String },
    /// Set a per-app environment variable override by reading its value from stdin.
    EnvSet {
        id: String,
        #[arg(long)]
        revision: u64,
        #[arg(long)]
        var: String,
        #[arg(long)]
        value_stdin: bool,
        #[arg(long)]
        consent: bool,
    },
    /// Record an explicit per-app unset override for one environment variable.
    EnvUnset {
        id: String,
        #[arg(long)]
        revision: u64,
        #[arg(long)]
        var: String,
        #[arg(long)]
        consent: bool,
    },
    /// Record an explicit per-app inherit override for one environment variable.
    EnvInherit {
        id: String,
        #[arg(long)]
        revision: u64,
        #[arg(long)]
        var: String,
        #[arg(long)]
        consent: bool,
    },
    /// Remove a saved per-app environment variable override.
    EnvRemove {
        id: String,
        #[arg(long)]
        revision: u64,
        #[arg(long)]
        var: String,
        #[arg(long)]
        consent: bool,
    },
    /// Read-only inspection of launch environment conflicts and policies (never emits values).
    EnvInspect { id: String },
    /// Read-only XDG identity, static launcher chain, and instance separation report.
    InspectIdentity { id: String },
    /// Read-only observation of same-UID running instances separated by profile/payload.
    InspectInstances { id: String },
    /// Preview generated managed launcher policy manifest without writing to disk.
    PreviewManagedLauncher { id: String },
    /// Read-only status and on-disk drift report of managed desktop launchers.
    LauncherStatus,
    /// Guarded application execution entrypoint (fail-closed while production RP-06B gate is disabled).
    GuardedLaunch {
        id: String,
        #[arg(long)]
        expected_revision: u64,
        #[arg(long)]
        expected_identity_digest: String,
        #[arg(long)]
        explicit_direct: bool,
        #[arg(long)]
        consent: bool,
        #[arg(last = true)]
        targets: Vec<String>,
    },
}

#[cfg(target_os = "linux")]
#[derive(Debug, clap::Args)]
pub struct ApplicationPreflightArgs {
    pub id: String,
    #[arg(long)]
    pub profile_id: String,
    #[arg(long)]
    pub profile_revision: u64,
    #[arg(long)]
    pub host: String,
    #[arg(long, default_value_t = 443)]
    pub port: u16,
    #[arg(long,default_value_t=5000,value_parser=clap::value_parser!(u64).range(100..=30000))]
    pub timeout_ms: u64,
    #[arg(long)]
    pub alternative: bool,
}

#[cfg(target_os = "linux")]
#[derive(Debug, Subcommand)]
pub enum RoutingAdminCommand {
    /// Initialize rule storage after routing init (schema 11).
    RulesInit {
        #[arg(long)]
        consent: bool,
    },
    /// Show saved rules and conflicts.
    RulesShow,
    RulesAdd {
        #[arg(long)]
        expected_revision: u64,
        #[arg(long, default_value = "whole_device")]
        scope: String,
        #[arg(long)]
        action: String,
        #[arg(long)]
        matcher: String,
        #[arg(long, default_value_t = 100)]
        priority: u32,
        #[arg(long)]
        consent: bool,
    },
    RulesRemove {
        #[arg(long)]
        expected_revision: u64,
        #[arg(long)]
        rule_id: String,
        #[arg(long)]
        consent: bool,
    },
    RulesSet {
        #[arg(long)]
        expected_revision: u64,
        #[arg(long)]
        mode: String,
        #[arg(long,action=clap::ArgAction::Set)]
        local_bypass: bool,
        #[arg(long,action=clap::ArgAction::Set)]
        iran_bypass: bool,
        #[arg(long)]
        dns_strategy: String,
        #[arg(long)]
        consent: bool,
    },
    /// Simulate a destination without resolving names or changing routes.
    RulesEvaluate {
        #[arg(long, required_unless_present = "ip")]
        domain: Option<String>,
        #[arg(long)]
        ip: Option<std::net::IpAddr>,
        #[arg(long,value_parser=clap::value_parser!(u16).range(1..))]
        port: Option<u16>,
        #[arg(long)]
        udp: bool,
        #[arg(long)]
        dns: bool,
        #[arg(long, conflicts_with = "group")]
        app: Option<String>,
        #[arg(long)]
        group: Option<String>,
    },

    /// Explicitly migrate the existing v10 store to schema v11 for whole-device routing policy.
    Init {
        #[arg(long)]
        consent: bool,
    },
    /// Read-only inspection of the saved whole-device routing policy (requires no app detection).
    WholeDeviceShow,
    /// Configure the standalone whole-device default routing policy against an existing profile revision.
    WholeDeviceSet {
        #[arg(long)]
        profile_id: String,
        #[arg(long)]
        profile_revision: u64,
        #[arg(long)]
        expected_revision: u64,
        #[arg(long, default_value_t = true, action = clap::ArgAction::Set)]
        lan_bypass: bool,
        #[arg(long, default_value_t = true, action = clap::ArgAction::Set)]
        allow_ipv6: bool,
        #[arg(long, default_value_t = true, action = clap::ArgAction::Set)]
        allow_udp: bool,
        #[arg(long, default_value_t = false, action = clap::ArgAction::Set)]
        allow_quic: bool,
        #[arg(long, default_value = "provider_only")]
        dns_mode: String,
        #[arg(long)]
        consent: bool,
    },
    /// Disable and clear the saved whole-device default routing policy.
    WholeDeviceClear {
        #[arg(long)]
        expected_revision: u64,
        #[arg(long)]
        consent: bool,
    },
    /// Compute deterministic precedence and capability-verdict plan across app, group, and whole-device scopes.
    Plan {
        #[arg(long = "app")]
        app_ids: Vec<String>,
    },
    /// Read-only inspection of observable routing states and fail-closed readiness without network mutation.
    Observe {
        #[arg(long = "app")]
        app_ids: Vec<String>,
    },
}
