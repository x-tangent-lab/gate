//! The `gate` command: serves the address that its configuration names as an
//! HTTP and SOCKS 5 allowlist proxy, prints structured or plain-text events,
//! reloads `-c` config files on `SIGHUP`, optionally accepts dynamic control
//! commands over a `--control` Unix socket, and shuts down cleanly on `SIGINT`
//! or `SIGTERM`.

mod control;

use std::env;
use std::error::Error;
use std::ffi::OsString;
use std::fs;
use std::io::{self, Write};
use std::net::{IpAddr, SocketAddr, TcpListener};
use std::os::fd::{FromRawFd, OwnedFd};
use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::ptr;
use std::str::FromStr;
use std::thread;
use std::time::Duration;

use clic::{Clic, Format, LogLevel, Outcome, ParseOptions, Secret, Verbosity, Written};
use gate::vsock::{self, VsockListener};
use gate::{
    Credentials, EndReason, Event, Gate, Keepalive, Proxy, Refusal, Report, Rule, Stats, Upstream,
};
use rustix::event::{PollFd, PollFlags, poll};
use rustix::io::Errno;

use crate::control::{Action, ControlServer};

/// Serve an HTTP and SOCKS 5 proxy that allows listed destinations and refuses
/// the rest.
#[derive(Clic)]
#[clic(name = "gate", version, overrides = "both")]
struct Cli {
    #[clic(flatten)]
    verbosity: Verbosity,
    /// Output format for lifecycle and connection events (`text` or `json`).
    #[clic(default = Format::Text)]
    format: Format,
    /// Gracefully drain active connections for up to this duration on SIGINT/SIGTERM.
    drain: Option<Span>,
    /// Optional Unix control socket (`0o600`) for live `rules`/`allow`/`deny`/`stats`/`drain`.
    control: Option<clic::Path>,
    /// Address to listen on: IP:port (port `0` picks a free port), Unix path
    /// starting with `/` or `.`, or `vsock://<cid>:<port>`.
    listen: Written,
    /// Independent `SO_REUSEPORT` serving loops for a TCP listener.
    #[clic(default = 1, min = 1)]
    workers: usize,
    /// Octal permission mode for a listening Unix socket (e.g. `"0660"`).
    mode: Option<FileMode>,
    /// Proxy rules, limits, and optional upstream proxy.
    proxy: ProxyArgs,
}

/// Proxy configuration table (`[proxy]`).
#[derive(Clic)]
struct ProxyArgs {
    /// Rules for destinations allowed through (names, `*.domain`, IPs, CIDRs, `*`).
    #[clic(default)]
    allow: Vec<RuleArg>,
    /// Rules for destinations explicitly denied (overrides `allow`).
    #[clic(default)]
    deny: Vec<RuleArg>,
    /// How long a client may take to send its request (default `10s`).
    request_limit: Option<Span>,
    /// How long each address of a destination may take to accept (default `10s`).
    connect_limit: Option<Span>,
    /// Maximum number of connections served at the same time.
    #[clic(default = 64, min = 1)]
    max_connections: usize,
    /// Quiet time across both directions before a joined connection ends.
    idle_limit: Option<Span>,
    /// Hard lifetime ceiling for a joined connection even while bytes flow.
    max_duration: Option<Span>,
    /// Maximum cumulative bytes carried across both directions per connection.
    max_bytes: Option<u64>,
    /// Enable TCP keepalive probing after this idle period.
    keepalive: Option<Span>,
    /// Local IP address to bind outbound TCP connections to.
    source: Option<IpAddr>,
    /// Upstream HTTP or SOCKS 5 proxy (`[http://|socks5h://|socks5://][user:pass@]host:port`).
    through: Option<UpstreamArg>,
    /// Username for the upstream proxy when not embedded in `through`.
    through_username: Option<String>,
    /// Password for the upstream proxy (redacted in `--print-config`).
    through_password: Option<Secret<String>>,
}

/// A validated allow/deny rule wrapper for `clic`.
#[derive(Clone)]
struct RuleArg(Rule);

impl FromStr for RuleArg {
    type Err = gate::NotARule;

    fn from_str(text: &str) -> Result<RuleArg, Self::Err> {
        text.parse().map(RuleArg)
    }
}

clic::impl_value_from_str!(RuleArg, "rule");

/// A validated upstream proxy wrapper for `clic`.
#[derive(Clone)]
struct UpstreamArg(Upstream);

impl FromStr for UpstreamArg {
    type Err = gate::NotAnUpstream;

    fn from_str(text: &str) -> Result<UpstreamArg, Self::Err> {
        text.parse().map(UpstreamArg)
    }
}

clic::impl_value_from_str!(UpstreamArg, "upstream");

/// A human-readable duration, such as `"300ms"`, `"10s"`, or `"5m"`.
#[derive(Clone, Copy)]
struct Span(Duration);

impl FromStr for Span {
    type Err = humantime::DurationError;

    fn from_str(text: &str) -> Result<Span, Self::Err> {
        humantime::parse_duration(text).map(Span)
    }
}

clic::impl_value_from_str!(Span, "duration");

/// Octal permission bits for a listening Unix socket, such as `"0660"`.
#[derive(Clone, Copy, PartialEq, Eq)]
struct FileMode(u32);

impl FromStr for FileMode {
    type Err = String;

    fn from_str(text: &str) -> Result<FileMode, Self::Err> {
        let digits = text
            .strip_prefix("0o")
            .or_else(|| text.strip_prefix("0O"))
            .unwrap_or(text);
        if digits.is_empty() || !digits.bytes().all(|b| matches!(b, b'0'..=b'7')) {
            return Err(format!(
                "`{text}` is not a valid octal mode (expected e.g. `0660`)"
            ));
        }
        let bits = u32::from_str_radix(digits, 8)
            .map_err(|_| format!("mode `{text}` exceeds 0777 (expected 0000..=0777)"))?;
        if bits > 0o777 {
            return Err(format!("mode `{text}` exceeds 0777 (expected 0000..=0777)"));
        }
        Ok(FileMode(bits))
    }
}

clic::impl_value_from_str!(FileMode, "octal mode");

/// Validated listening target parsed from `Cli::listen`.
enum Listen {
    Tcp(SocketAddr),
    Unix(PathBuf),
    Vsock(vsock::Addr),
}

/// Validated startup configuration ready to bind.
struct Checked {
    listen: Listen,
    workers: usize,
    mode: Option<u32>,
    proxy: Proxy,
}

/// Owned Unix socket file guard that unlinks the socket on drop only if the
/// path still refers to the exact `(dev, ino)` created by this process.
pub(crate) struct SocketFile {
    path: PathBuf,
    dev: u64,
    ino: u64,
}

impl Drop for SocketFile {
    fn drop(&mut self) {
        if let Ok(meta) = fs::symlink_metadata(&self.path)
            && meta.dev() == self.dev
            && meta.ino() == self.ino
        {
            let _ = fs::remove_file(&self.path);
        }
    }
}

/// Formatting and verbosity settings for stdout event lines.
#[derive(Clone, Copy)]
struct Output {
    quiet: bool,
    json: bool,
}

impl Output {
    fn listening(self, place: &str) {
        if self.quiet {
            return;
        }
        if self.json {
            say(&format!(
                r#"{{"event":"listening","place":"{}"}}"#,
                json_escape(place)
            ));
        } else {
            say(&format!("listening on {place}"));
        }
    }

    fn reloaded(self) {
        if self.quiet {
            return;
        }
        if self.json {
            say(r#"{"event":"reloaded"}"#);
        } else {
            say("reloaded");
        }
    }

    fn report(self, report: &Report) {
        if self.quiet {
            return;
        }
        if !self.json {
            say(&report.to_string());
            return;
        }
        let mut fields = String::new();
        let event_name = match &report.event {
            Event::Allowed { .. } => "allowed",
            Event::Refused(_) => "refused",
            Event::Ended { .. } => "ended",
            _ => "unknown",
        };
        fields.push_str(&format!(
            r#"{{"event":"{event_name}","connection":{}"#,
            report.connection
        ));
        if let Some(peer) = &report.peer {
            fields.push_str(&format!(r#","peer":"{}""#, json_escape(peer)));
        }
        if let Some(identity) = &report.identity {
            fields.push_str(&format!(r#","identity":"{}""#, json_escape(identity)));
        }
        if let Some(protocol) = report.protocol {
            fields.push_str(&format!(r#","protocol":"{protocol}""#));
        }
        if let Some(destination) = &report.destination {
            fields.push_str(&format!(
                r#","destination":"{}""#,
                json_escape(&destination.to_string())
            ));
        }
        match &report.event {
            Event::Allowed {
                resolved: Some(ip), ..
            } => {
                fields.push_str(&format!(r#","resolved":"{ip}""#));
            }
            Event::Allowed { .. } => {}
            Event::Refused(why) => {
                let kind = match why {
                    Refusal::Unreadable => "unreadable",
                    Refusal::AuthRequired => "auth-required",
                    Refusal::NotATunnel => "not-a-tunnel",
                    Refusal::NotListed => "not-listed",
                    Refusal::Denied => "denied",
                    Refusal::Local => "local",
                    Refusal::Unreachable(_) => "unreachable",
                    _ => "unknown",
                };
                fields.push_str(&format!(r#","reason":"{kind}""#));
                if let Refusal::Unreachable(error) = why {
                    fields.push_str(&format!(
                        r#","error":"{}""#,
                        json_escape(&error.to_string())
                    ));
                }
            }
            Event::Ended {
                sent,
                received,
                duration,
                reason,
                ..
            } => {
                let reason = match reason {
                    EndReason::Eof => "eof",
                    EndReason::Idle => "idle",
                    EndReason::MaxDuration => "max-duration",
                    EndReason::MaxBytes => "max-bytes",
                    EndReason::Broken => "broken",
                    EndReason::Closed => "closed",
                    EndReason::Stopped => "stopped",
                    _ => "unknown",
                };
                fields.push_str(&format!(
                    r#","sent":{sent},"received":{received},"duration_ms":{},"reason":"{reason}""#,
                    duration.as_millis()
                ));
            }
            _ => {}
        }
        fields.push('}');
        say(&fields);
    }
}

/// Active running gate instance(s) owned by the main thread.
pub(crate) struct Running {
    gates: Vec<Gate>,
    socket: Option<SocketFile>,
    mode: Option<u32>,
    output: Output,
}

impl Running {
    pub(crate) fn current_rules(&self) -> (Vec<Rule>, Vec<Rule>) {
        self.gates
            .first()
            .map(Gate::current_rules)
            .unwrap_or_default()
    }

    pub(crate) fn set_allow(&self, allow: Vec<Rule>) {
        for gate in &self.gates {
            gate.allow(allow.clone());
        }
    }

    pub(crate) fn set_deny(&self, deny: Vec<Rule>) {
        for gate in &self.gates {
            gate.deny(deny.clone());
        }
    }

    fn set_rules(&self, allow: Vec<Rule>, deny: Vec<Rule>) {
        for gate in &self.gates {
            gate.rules(allow.clone(), deny.clone());
        }
    }

    pub(crate) fn stats(&self) -> Stats {
        let mut total = Stats::default();
        for gate in &self.gates {
            let s = gate.stats();
            total.active += s.active;
            total.accepted += s.accepted;
            total.joined += s.joined;
            total.sent += s.sent;
            total.received += s.received;
        }
        total
    }

    fn reload(&mut self, args: &[OsString], vars: &[(OsString, OsString)]) -> Result<(), String> {
        let parsed = match Cli::parse_with(
            args,
            vars.iter().map(|(k, v)| (k, v)),
            ParseOptions::default(),
        ) {
            Ok(Outcome::Run(parsed)) => parsed,
            Ok(Outcome::Exit { .. }) => return Ok(()),
            Err(error) => return Err(error.to_string()),
        };
        let checked = validate(parsed.value)?;
        if let (Some(file), Some(new_mode)) = (&self.socket, checked.mode)
            && self.mode != Some(new_mode)
        {
            fs::set_permissions(&file.path, fs::Permissions::from_mode(new_mode))
                .map_err(|err| format!("{}: {err}", file.path.display()))?;
            self.mode = Some(new_mode);
        }
        self.set_rules(checked.proxy.allow, checked.proxy.deny);
        self.output.reloaded();
        Ok(())
    }

    fn stop(self, drain: Option<Option<Duration>>) {
        let Running { gates, socket, .. } = self;
        if let Some(timeout) = drain {
            let mut handles = Vec::with_capacity(gates.len());
            for gate in gates {
                handles.push(thread::spawn(move || gate.drain(timeout)));
            }
            for handle in handles {
                let _ = handle.join();
            }
        } else {
            drop(gates);
        }
        drop(socket);
    }
}

fn main() -> ExitCode {
    let args: Vec<OsString> = env::args_os().skip(1).collect();
    let vars: Vec<(OsString, OsString)> = env::vars_os().collect();
    let parsed = match Cli::parse_with(
        &args,
        vars.iter().map(|(k, v)| (k, v)),
        ParseOptions::default(),
    ) {
        Ok(Outcome::Run(parsed)) => parsed,
        Ok(Outcome::Exit { stdout, code }) => {
            let _ = io::stdout().write_all(stdout.as_bytes());
            let _ = io::stdout().flush();
            return ExitCode::from(code);
        }
        Err(error) => {
            eprintln!("gate: {error}");
            return ExitCode::from(error.exit_code());
        }
    };
    for warning in &parsed.warnings {
        eprintln!("gate: {warning}");
    }
    let has_config_files = !parsed.files.is_empty();
    let output = Output {
        quiet: parsed.value.verbosity.level == LogLevel::Quiet,
        json: matches!(parsed.value.format, Format::Json),
    };
    let mut drain: Option<Option<Duration>> = parsed.value.drain.map(|s| Some(s.0));
    let control_path = parsed
        .value
        .control
        .as_ref()
        .map(|p| p.0.components().collect::<PathBuf>());

    // Block SIGINT, SIGTERM, and SIGHUP before any serving thread is spawned
    // so every thread inherits the mask and this thread receives them via
    // `signalfd`.
    let signals = match watch_signals() {
        Ok(fd) => fd,
        Err(error) => {
            eprintln!("gate: {error}");
            return ExitCode::FAILURE;
        }
    };

    let (mut running, control_server) = match startup(parsed.value, control_path.as_deref(), output)
    {
        Ok(started) => started,
        Err(error) => {
            eprintln!("gate: {error}");
            return ExitCode::FAILURE;
        }
    };

    run_event_loop(
        &signals,
        control_server.as_ref(),
        &mut running,
        has_config_files,
        &args,
        &vars,
        &mut drain,
    );

    drop(control_server);
    running.stop(drain);
    ExitCode::SUCCESS
}

fn validate(cli: Cli) -> Result<Checked, String> {
    let listen = parse_listen(&cli.listen)?;
    if cli.workers > 1 && !matches!(listen, Listen::Tcp(_)) {
        return Err("`workers` > 1 is only supported for TCP listeners".into());
    }
    if cli.mode.is_some() && !matches!(listen, Listen::Unix(_)) {
        return Err("`mode` is only supported for Unix socket listeners".into());
    }
    let proxy = build_proxy(cli.proxy)?;
    Ok(Checked {
        listen,
        workers: cli.workers,
        mode: cli.mode.map(|m| m.0),
        proxy,
    })
}

fn parse_listen(written: &Written) -> Result<Listen, String> {
    if written.text.starts_with("vsock://") {
        let addr: vsock::Addr = written
            .text
            .parse()
            .map_err(|err| format!("invalid `listen` `{}`: {err}", written.text))?;
        return Ok(Listen::Vsock(addr));
    }
    if written.text.starts_with(['/', '.']) {
        let path: PathBuf = written.resolve().components().collect();
        return Ok(Listen::Unix(path));
    }
    let addr: SocketAddr = written
        .text
        .parse()
        .map_err(|err| format!("invalid `listen` `{}`: {err}", written.text))?;
    Ok(Listen::Tcp(addr))
}

fn build_proxy(args: ProxyArgs) -> Result<Proxy, String> {
    let mut through = args.through.map(|u| u.0);
    if args.through_username.is_some() || args.through_password.is_some() {
        let Some(upstream) = through else {
            return Err(
                "`proxy.through_username` / `proxy.through_password` require `proxy.through`"
                    .into(),
            );
        };
        if upstream.credentials().is_some() {
            return Err(
                "specify upstream credentials either in `proxy.through` or via `proxy.through_username`/`proxy.through_password`, not both".into(),
            );
        }
        let Some(username) = args.through_username else {
            return Err("`proxy.through_password` requires `proxy.through_username`".into());
        };
        let password = args
            .through_password
            .map(|secret| secret.expose().to_owned())
            .unwrap_or_default();
        let credentials = Credentials::new(username, password).map_err(|err| {
            format!("invalid `proxy.through_username`/`proxy.through_password`: {err}")
        })?;
        through = Some(upstream.with_credentials(credentials));
    }
    let mut proxy = Proxy::new()
        .allow(args.allow.into_iter().map(|r| r.0))
        .deny(args.deny.into_iter().map(|r| r.0))
        .max_connections(args.max_connections);
    if let Some(limit) = args.request_limit {
        proxy = proxy.request_limit(limit.0);
    }
    if let Some(limit) = args.connect_limit {
        proxy = proxy.connect_limit(limit.0);
    }
    if let Some(limit) = args.idle_limit {
        proxy = proxy.idle_limit(limit.0);
    }
    if let Some(limit) = args.max_duration {
        proxy = proxy.max_duration(limit.0);
    }
    if let Some(limit) = args.max_bytes {
        proxy = proxy.max_bytes(limit);
    }
    if let Some(idle) = args.keepalive {
        proxy = proxy.keepalive(Keepalive::from_idle(idle.0));
    }
    if let Some(source) = args.source {
        proxy = proxy.source(source);
    }
    if let Some(upstream) = through {
        proxy = proxy.through(upstream);
    }
    Ok(proxy)
}

fn startup(
    cli: Cli,
    control_path: Option<&Path>,
    output: Output,
) -> Result<(Running, Option<ControlServer>), Box<dyn Error>> {
    let checked = validate(cli)?;
    let control = match control_path {
        Some(path) => {
            let bound = ControlServer::bind(path)
                .map_err(|error| format!("{}: {error}", path.display()))?;
            Some(bound)
        }
        None => None,
    };

    let (gates, socket, place) = match checked.listen {
        Listen::Tcp(addr) => {
            let listeners =
                bind_tcp_workers(addr, checked.workers).map_err(|err| format!("{addr}: {err}"))?;
            let place = listeners[0].local_addr()?.to_string();
            let total_workers = listeners.len();
            let mut gates = Vec::with_capacity(total_workers);
            for (index, listener) in listeners.into_iter().enumerate() {
                let mut proxy = checked.proxy.clone();
                proxy.max_connections = worker_share(proxy.max_connections, total_workers, index);
                gates.push(gate::serve(listener, proxy, move |report| {
                    output.report(&report);
                })?);
            }
            (gates, None, place)
        }
        Listen::Unix(path) => {
            let (listener, file) = listen_at(&path, checked.mode)
                .map_err(|err| format!("{}: {err}", path.display()))?;
            let place = file.path.display().to_string();
            let gate = gate::serve(listener, checked.proxy, move |report| {
                output.report(&report);
            })?;
            (vec![gate], Some(file), place)
        }
        Listen::Vsock(addr) => {
            let listener = VsockListener::bind(addr).map_err(|err| format!("{addr}: {err}"))?;
            let place = listener.local_addr()?.to_string();
            let gate = gate::serve(listener, checked.proxy, move |report| {
                output.report(&report);
            })?;
            (vec![gate], None, place)
        }
    };

    output.listening(&place);
    Ok((
        Running {
            gates,
            socket,
            mode: checked.mode,
            output,
        },
        control,
    ))
}

fn run_event_loop(
    signals: &OwnedFd,
    control: Option<&ControlServer>,
    running: &mut Running,
    has_config_files: bool,
    args: &[OsString],
    vars: &[(OsString, OsString)],
    drain: &mut Option<Option<Duration>>,
) {
    loop {
        let mut watch = Vec::with_capacity(2);
        watch.push(PollFd::new(signals, PollFlags::IN));
        if let Some(ctl) = control {
            watch.push(PollFd::new(ctl, PollFlags::IN));
        }
        match poll(&mut watch, None) {
            Ok(_) => {}
            Err(Errno::INTR) => continue,
            Err(_) => return,
        }
        if !watch[0].revents().is_empty() {
            match read_signal(signals) {
                Some(sig) if sig == libc::SIGHUP as u32 => {
                    if !has_config_files {
                        eprintln!("gate: SIGHUP ignored: no config file was given");
                    } else if let Err(error) = running.reload(args, vars) {
                        eprintln!("gate: reload failed: {error}");
                    }
                }
                Some(_) => return,
                None => {}
            }
        }
        if let Some(ctl) = control
            && watch.get(1).is_some_and(|p| !p.revents().is_empty())
            && let Action::Drain(timeout) = ctl.accept_and_serve(running)
        {
            *drain = Some(timeout.or_else(|| drain.flatten()));
            return;
        }
    }
}

fn bind_tcp_workers(addr: SocketAddr, workers: usize) -> io::Result<Vec<TcpListener>> {
    if workers <= 1 {
        return Ok(vec![TcpListener::bind(addr)?]);
    }
    let first = wire::tcp::bind_reuseport(addr)?;
    let actual = first.local_addr()?;
    let mut all = Vec::with_capacity(workers);
    all.push(first);
    for _ in 1..workers {
        all.push(wire::tcp::bind_reuseport(actual)?);
    }
    Ok(all)
}

/// Splits `max_connections` evenly across `workers` so their capacities sum
/// to `max_connections`.
fn worker_share(max_connections: usize, workers: usize, index: usize) -> usize {
    (max_connections / workers) + usize::from(index < max_connections % workers)
}

/// Listens at the path of a Unix socket. A stale socket left by an earlier
/// crashed process is removed first; any other existing entry is untouched.
pub(crate) fn listen_at(path: &Path, mode: Option<u32>) -> io::Result<(UnixListener, SocketFile)> {
    let left = fs::symlink_metadata(path).is_ok_and(|found| found.file_type().is_socket());
    let refused = |error: io::Error| error.kind() == io::ErrorKind::ConnectionRefused;
    if left && UnixStream::connect(path).is_err_and(refused) {
        fs::remove_file(path)?;
    }
    let listener = UnixListener::bind(path)?;
    let meta = fs::symlink_metadata(path)?;
    let file = SocketFile {
        path: path.to_path_buf(),
        dev: meta.dev(),
        ino: meta.ino(),
    };
    if let Some(bits) = mode {
        fs::set_permissions(path, fs::Permissions::from_mode(bits))?;
    }
    Ok((listener, file))
}

/// Blocks `SIGINT`, `SIGTERM`, and `SIGHUP` for this process and returns a
/// non-blocking `signalfd` that receives them.
fn watch_signals() -> io::Result<OwnedFd> {
    // SAFETY: `sigset_t` is initialized by `sigemptyset` and populated with
    // standard signals before passing to `pthread_sigmask` and `signalfd`.
    unsafe {
        let mut mask: libc::sigset_t = std::mem::zeroed();
        if libc::sigemptyset(&raw mut mask) != 0
            || libc::sigaddset(&raw mut mask, libc::SIGINT) != 0
            || libc::sigaddset(&raw mut mask, libc::SIGTERM) != 0
            || libc::sigaddset(&raw mut mask, libc::SIGHUP) != 0
        {
            return Err(io::Error::last_os_error());
        }
        let err = libc::pthread_sigmask(libc::SIG_BLOCK, &raw const mask, ptr::null_mut());
        if err != 0 {
            return Err(io::Error::from_raw_os_error(err));
        }
        let fd = libc::signalfd(-1, &raw const mask, libc::SFD_CLOEXEC | libc::SFD_NONBLOCK);
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(OwnedFd::from_raw_fd(fd))
    }
}

/// Reads one pending signal number from `signals`, or `None` if nothing is ready.
fn read_signal(signals: &OwnedFd) -> Option<u32> {
    let mut raw = [0u8; size_of::<libc::signalfd_siginfo>()];
    loop {
        match rustix::io::read(signals, &mut raw) {
            Ok(n) if n == raw.len() => {
                // SAFETY: `raw` holds a complete `signalfd_siginfo` written by the kernel.
                let info: libc::signalfd_siginfo =
                    unsafe { ptr::read_unaligned(raw.as_ptr().cast()) };
                return Some(info.ssi_signo);
            }
            Ok(_) => return None,
            Err(Errno::INTR) => {}
            Err(_) => return None,
        }
    }
}

/// Escapes a string for JSON output without pulling in `serde`.
fn json_escape(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                use std::fmt::Write as _;
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out
}

/// Prints one line. A reader that has left is not an error.
fn say(line: &str) {
    let _ = writeln!(io::stdout(), "{line}");
}
