//! The `gate` command: serves the address that its configuration names as an
//! HTTP and SOCKS 5 allowlist proxy, prints structured or plain-text events
//! over a bounded non-blocking stdout writer, reloads `-c` config files on
//! `SIGHUP`, optionally accepts dynamic control commands over a non-blocking
//! `--control` Unix socket, and shuts down cleanly (with two-stage drain
//! escalation) on `SIGINT` or `SIGTERM`.

mod control;
mod duration;
mod output;

use std::env;
use std::error::Error;
use std::ffi::OsString;
use std::fs;
use std::io::{self, Write};
use std::mem;
use std::net::{IpAddr, SocketAddr, TcpListener};
use std::os::fd::{AsFd, BorrowedFd, FromRawFd, OwnedFd};
use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
#[cfg(target_os = "linux")]
use std::ptr;
use std::str::FromStr;
#[cfg(not(target_os = "linux"))]
use std::sync::atomic::{AtomicI32, Ordering};
use std::sync::{Arc, PoisonError, RwLock};
use std::thread;
use std::time::Duration;

use clic::{Clic, Format, LogLevel, Outcome, ParseOptions, Secret, Verbosity, Written};
#[cfg(target_os = "linux")]
use gate::vsock::{self, VsockListener};
use gate::{
    Authenticator, Credentials, Gate, Handle, Keepalive, Listener, Proxy, Rule, Server,
    ServerEvent, Stats, Upstream,
};
#[cfg(target_os = "linux")]
use rustix::event::{EventfdFlags, eventfd};
use rustix::event::{PollFd, PollFlags, poll};
use rustix::io::Errno;

use crate::control::{Action, ControlServer};
use crate::output::Output;

/// Serve an HTTP and SOCKS 5 proxy that allows listed destinations and refuses
/// the rest.
#[derive(Clic)]
#[clic(
    name = "gate",
    version,
    overrides = "both",
    remap("proxy.allow" => "allow", short = 'a'),
)]
struct Cli {
    #[clic(flatten)]
    verbosity: Verbosity,
    /// Output format for lifecycle and connection events (`text` or `json`).
    #[clic(default = Format::Text)]
    format: Format,
    /// Gracefully drain active connections for up to this duration on SIGINT/SIGTERM.
    #[clic(short = 'd')]
    drain: Option<Span>,
    /// Optional Unix control socket (`0o600`) for live `rules`/`allow`/`deny`/`stats`/`close`/`drain`.
    control: Option<clic::Path>,
    /// Address to listen on: IP:port (port `0` picks a free port), Unix path
    /// starting with `/` or `.`, or `vsock://<cid>:<port>`.
    #[clic(short = 'l')]
    listen: Written,
    /// Independent `SO_REUSEPORT` serving loops for a TCP listener.
    #[clic(default = 1, min = 1, short = 'w')]
    workers: usize,
    /// Octal permission mode for a listening Unix socket (e.g. `"0660"`).
    mode: Option<FileMode>,
    /// Proxy rules, limits, authentication, and optional upstream proxy.
    proxy: ProxyArgs,
}

/// Proxy configuration table (`[proxy]`).
#[derive(Clic)]
struct ProxyArgs {
    /// Rules for destinations allowed through (names, `*.domain`, IPs, CIDRs, `*`, ports/ranges).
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
    /// Upstream HTTP or SOCKS 5 proxy (`[http|socks5h|socks5][+unix|+vsock]://[user:pass@]<target>`).
    through: Option<UpstreamArg>,
    /// Username for the upstream proxy when not embedded in `through`.
    through_username: Option<String>,
    /// Password for the upstream proxy (redacted in `--print-config`).
    through_password: Option<Secret<String>>,
    /// Require clients to authenticate with this username (HTTP Basic and SOCKS 5 RFC 1929).
    client_username: Option<String>,
    /// Required password for authenticating clients (redacted in `--print-config`).
    client_password: Option<Secret<String>>,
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
    type Err = String;

    fn from_str(text: &str) -> Result<Span, Self::Err> {
        crate::duration::parse(text).map(Span)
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
    #[cfg(target_os = "linux")]
    Vsock(vsock::Addr),
}

/// Validated startup configuration ready to bind.
struct Checked {
    listen: Listen,
    workers: usize,
    mode: Option<u32>,
    proxy: Proxy,
    client_auth: Option<Credentials>,
}

/// Live-rotatable single-credential authenticator shared across workers.
struct StaticAuth {
    expected: RwLock<Credentials>,
}

impl StaticAuth {
    fn new(credentials: Credentials) -> StaticAuth {
        StaticAuth {
            expected: RwLock::new(credentials),
        }
    }

    fn update(&self, credentials: Credentials) {
        *self
            .expected
            .write()
            .unwrap_or_else(PoisonError::into_inner) = credentials;
    }
}

impl Authenticator for StaticAuth {
    fn authenticate(&self, username: &str, password: &str) -> Option<String> {
        let guard = self.expected.read().unwrap_or_else(PoisonError::into_inner);
        let user_ok = constant_time_eq(username.as_bytes(), guard.username().as_bytes());
        let pass_ok = constant_time_eq(password.as_bytes(), guard.password().as_bytes());
        (user_ok && pass_ok).then(|| username.to_owned())
    }
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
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

/// Active running gate instance(s) owned by the main thread.
pub(crate) struct Running {
    gates: Vec<Gate>,
    client_auth: Option<Arc<StaticAuth>>,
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

    pub(crate) fn close(&self, connection: u64) {
        for gate in &self.gates {
            gate.close(connection);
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
            Ok(_) => return Ok(()),
            Err(error) => return Err(error.to_string()),
        };
        let checked = validate(parsed.value)?;
        match (&self.client_auth, checked.client_auth) {
            (Some(auth), Some(next)) => auth.update(next),
            (None, None) => {}
            _ => {
                eprintln!("gate: reload note: enabling or disabling client auth requires restart");
            }
        }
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

    /// Stops all serving gates. When `drain` is `Some(timeout)`, runs drain on
    /// background threads while continuing to poll `signals` so a second
    /// `SIGINT` or `SIGTERM` escalates immediately via [`Handle::stop`] without
    /// skipping final report delivery or Unix socket cleanup.
    fn stop(self, signals: &SignalWatcher, drain: Option<Option<Duration>>) {
        let Running { gates, socket, .. } = self;
        match drain {
            None => drop(gates),
            Some(timeout) => drain_with_escalation(gates, signals, timeout),
        }
        drop(socket);
    }
}

fn drain_with_escalation(gates: Vec<Gate>, signals: &SignalWatcher, timeout: Option<Duration>) {
    if gates.is_empty() {
        return;
    }
    let handles: Vec<Handle> = gates.iter().map(Gate::handle).collect();
    let Ok(done_wake) = Notify::new() else {
        // Fallback if the wakeup descriptor cannot be allocated.
        for gate in gates {
            let _ = gate.drain(timeout);
        }
        return;
    };
    let done_wake = Arc::new(done_wake);
    let notify_fd = Arc::clone(&done_wake);
    let spawned = thread::Builder::new().spawn(move || {
        let mut workers = Vec::with_capacity(gates.len());
        for gate in gates {
            workers.push(thread::spawn(move || gate.drain(timeout)));
        }
        for worker in workers {
            let _ = worker.join();
        }
        notify_fd.notify();
    });
    let Ok(drainer) = spawned else {
        for handle in &handles {
            handle.stop();
        }
        return;
    };

    let mut escalated = false;
    loop {
        let mut watch = [
            PollFd::new(signals, PollFlags::IN),
            PollFd::new(&*done_wake, PollFlags::IN),
        ];
        match poll(&mut watch, None) {
            Ok(_) => {}
            Err(Errno::INTR) => continue,
            Err(_) => {
                for handle in &handles {
                    handle.stop();
                }
                break;
            }
        }
        let sig_ready = !watch[0].revents().is_empty();
        let done_ready = !watch[1].revents().is_empty();
        if done_ready {
            break;
        }
        if sig_ready
            && let Some(sig) = signals.read_signal()
            && sig != libc::SIGHUP as u32
            && !escalated
        {
            for handle in &handles {
                handle.stop();
            }
            escalated = true;
        }
    }
    let _ = drainer.join();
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
        Ok(Outcome::Exit { stdout, code, .. }) => {
            let _ = io::stdout().write_all(stdout.as_bytes());
            let _ = io::stdout().flush();
            return ExitCode::from(code);
        }
        Ok(_) => return ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("gate: {error}");
            return ExitCode::from(error.exit_code());
        }
    };
    for warning in &parsed.warnings {
        eprintln!("gate: {warning}");
    }
    let has_config_files = !parsed.files.is_empty();
    let quiet = parsed.value.verbosity.level == LogLevel::Quiet;
    let json = matches!(parsed.value.format, Format::Json);
    let mut drain: Option<Option<Duration>> = parsed.value.drain.map(|s| Some(s.0));
    let control_path = parsed
        .value
        .control
        .as_ref()
        .map(|p| p.0.components().collect::<PathBuf>());

    // Install SIGINT, SIGTERM, and SIGHUP handling before any serving or writer
    // thread is spawned (`signalfd` on Linux, self-pipe handler on macOS).
    let signals = match SignalWatcher::new() {
        Ok(watcher) => watcher,
        Err(error) => {
            eprintln!("gate: {error}");
            return ExitCode::FAILURE;
        }
    };

    let (mut running, mut control_server, output) =
        match startup(parsed.value, control_path.as_deref(), quiet, json) {
            Ok(started) => started,
            Err(error) => {
                eprintln!("gate: {error}");
                return ExitCode::FAILURE;
            }
        };

    run_event_loop(
        &signals,
        control_server.as_mut(),
        &mut running,
        has_config_files,
        &args,
        &vars,
        &mut drain,
    );

    drop(control_server);
    running.stop(&signals, drain);
    output.finish();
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
    let (proxy, client_auth) = build_proxy(cli.proxy)?;
    Ok(Checked {
        listen,
        workers: cli.workers,
        mode: cli.mode.map(|m| m.0),
        proxy,
        client_auth,
    })
}

fn parse_listen(written: &Written) -> Result<Listen, String> {
    if written.text.starts_with("vsock://") {
        #[cfg(target_os = "linux")]
        {
            let addr: vsock::Addr = written
                .text
                .parse()
                .map_err(|err| format!("invalid `listen` `{}`: {err}", written.text))?;
            return Ok(Listen::Vsock(addr));
        }
        #[cfg(not(target_os = "linux"))]
        {
            return Err(format!(
                "invalid `listen` `{}`: `vsock://` is only supported on Linux",
                written.text
            ));
        }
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

fn build_proxy(args: ProxyArgs) -> Result<(Proxy, Option<Credentials>), String> {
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

    let client_auth = match (args.client_username, args.client_password) {
        (Some(username), password) => {
            let password = password
                .map(|secret| secret.expose().to_owned())
                .unwrap_or_default();
            let credentials = Credentials::new(username, password).map_err(|err| {
                format!("invalid `proxy.client_username`/`proxy.client_password`: {err}")
            })?;
            Some(credentials)
        }
        (None, Some(_)) => {
            return Err("`proxy.client_password` requires `proxy.client_username`".into());
        }
        (None, None) => None,
    };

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
    Ok((proxy, client_auth))
}

fn serve_listener<L: Listener>(
    listener: L,
    proxy: Proxy,
    client_auth: Option<&Arc<StaticAuth>>,
    output: Output,
) -> io::Result<Gate> {
    let mut server = Server::new(proxy)
        .on_report(move |report| output.report(&report))
        .on_server_event(|event| match event {
            ServerEvent::AcceptError(err) => eprintln!("gate: accept error: {err}"),
            ServerEvent::WorkerSpawnFailed(err) => {
                eprintln!("gate: worker spawn failed: {err}");
            }
            ServerEvent::DecisionPanicked { connection, .. } => {
                eprintln!("gate: decision panicked on connection {connection}");
            }
            _ => {}
        });
    if let Some(auth) = client_auth {
        server = server.authenticator(Arc::clone(auth));
    }
    server.serve(listener)
}

fn startup(
    cli: Cli,
    control_path: Option<&Path>,
    quiet: bool,
    json: bool,
) -> Result<(Running, Option<ControlServer>, Output), Box<dyn Error>> {
    let checked = validate(cli)?;
    let control = match control_path {
        Some(path) => {
            let bound = ControlServer::bind(path)
                .map_err(|error| format!("{}: {error}", path.display()))?;
            Some(bound)
        }
        None => None,
    };
    let output = Output::new(quiet, json)?;
    let client_auth = checked
        .client_auth
        .map(|creds| Arc::new(StaticAuth::new(creds)));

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
                gates.push(serve_listener(
                    listener,
                    proxy,
                    client_auth.as_ref(),
                    output.clone(),
                )?);
            }
            (gates, None, place)
        }
        Listen::Unix(path) => {
            let (listener, file) = listen_at(&path, checked.mode)
                .map_err(|err| format!("{}: {err}", path.display()))?;
            let place = file.path.display().to_string();
            let gate = serve_listener(
                listener,
                checked.proxy,
                client_auth.as_ref(),
                output.clone(),
            )?;
            (vec![gate], Some(file), place)
        }
        #[cfg(target_os = "linux")]
        Listen::Vsock(addr) => {
            let listener = VsockListener::bind(addr).map_err(|err| format!("{addr}: {err}"))?;
            let place = listener.local_addr()?.to_string();
            let gate = serve_listener(
                listener,
                checked.proxy,
                client_auth.as_ref(),
                output.clone(),
            )?;
            (vec![gate], None, place)
        }
    };

    output.listening(&place);
    Ok((
        Running {
            gates,
            client_auth,
            socket,
            mode: checked.mode,
            output: output.clone(),
        },
        control,
        output,
    ))
}

fn run_event_loop(
    signals: &SignalWatcher,
    mut control: Option<&mut ControlServer>,
    running: &mut Running,
    has_config_files: bool,
    args: &[OsString],
    vars: &[(OsString, OsString)],
    drain: &mut Option<Option<Duration>>,
) {
    let mut ctl_revents: Vec<PollFlags> = Vec::new();
    loop {
        let extra = control.as_ref().map_or(0, |c| 1 + c.client_count());
        let mut watch = Vec::with_capacity(1 + extra);
        watch.push(PollFd::new(signals, PollFlags::IN));
        if let Some(ctl) = control.as_deref() {
            ctl.push_poll_fds(&mut watch);
        }
        match poll(&mut watch, None) {
            Ok(_) => {}
            Err(Errno::INTR) => continue,
            Err(_) => return,
        }
        let sig_ready = !watch[0].revents().is_empty();
        ctl_revents.clear();
        ctl_revents.extend(watch[1..].iter().map(PollFd::revents));
        drop(watch);

        if sig_ready {
            match signals.read_signal() {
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
        if let Some(ctl) = control.as_deref_mut()
            && let Action::Drain(timeout) = ctl.handle_events(&ctl_revents, running)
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

/// Non-blocking wakeup descriptor for drain completion (`eventfd` on Linux,
/// non-blocking close-on-exec self-pipe on macOS).
struct Notify {
    #[cfg(target_os = "linux")]
    fd: OwnedFd,
    #[cfg(not(target_os = "linux"))]
    read_fd: OwnedFd,
    #[cfg(not(target_os = "linux"))]
    write_fd: OwnedFd,
}

impl Notify {
    fn new() -> io::Result<Notify> {
        #[cfg(target_os = "linux")]
        {
            let fd = eventfd(0, EventfdFlags::CLOEXEC | EventfdFlags::NONBLOCK)?;
            Ok(Notify { fd })
        }
        #[cfg(not(target_os = "linux"))]
        {
            let (read_fd, write_fd) = pipe_cloexec_nonblock()?;
            Ok(Notify { read_fd, write_fd })
        }
    }

    fn notify(&self) {
        #[cfg(target_os = "linux")]
        {
            let one = 1u64.to_ne_bytes();
            loop {
                match rustix::io::write(&self.fd, &one) {
                    Ok(_) | Err(Errno::AGAIN) => return,
                    Err(Errno::INTR) => {}
                    Err(_) => return,
                }
            }
        }
        #[cfg(not(target_os = "linux"))]
        {
            let one = [1u8];
            loop {
                match rustix::io::write(&self.write_fd, &one) {
                    Ok(_) | Err(Errno::AGAIN) => return,
                    Err(Errno::INTR) => {}
                    Err(_) => return,
                }
            }
        }
    }
}

impl AsFd for Notify {
    fn as_fd(&self) -> BorrowedFd<'_> {
        #[cfg(target_os = "linux")]
        {
            self.fd.as_fd()
        }
        #[cfg(not(target_os = "linux"))]
        {
            self.read_fd.as_fd()
        }
    }
}

/// Delivers `SIGINT`, `SIGTERM`, and `SIGHUP` to the main `poll` loop
/// (`signalfd` on Linux, async-signal-safe self-pipe handler on macOS).
struct SignalWatcher {
    #[cfg(target_os = "linux")]
    fd: OwnedFd,
    #[cfg(not(target_os = "linux"))]
    read_fd: OwnedFd,
    #[cfg(not(target_os = "linux"))]
    _write_fd: OwnedFd,
}

#[cfg(not(target_os = "linux"))]
static SIGNAL_WRITE_FD: AtomicI32 = AtomicI32::new(-1);

#[cfg(not(target_os = "linux"))]
extern "C" fn handle_signal(sig: libc::c_int) {
    let fd = SIGNAL_WRITE_FD.load(Ordering::Acquire);
    if fd >= 0 {
        let byte = sig as u8;
        // SAFETY: `write(2)` is async-signal-safe and `byte` lives on the stack.
        let _ = unsafe { libc::write(fd, (&raw const byte).cast(), 1) };
    }
}

#[cfg(not(target_os = "linux"))]
impl Drop for SignalWatcher {
    fn drop(&mut self) {
        SIGNAL_WRITE_FD.store(-1, Ordering::Release);
    }
}

impl SignalWatcher {
    fn new() -> io::Result<SignalWatcher> {
        #[cfg(target_os = "linux")]
        {
            // SAFETY: `sigset_t` is initialized by `sigemptyset` and populated with
            // standard signals before passing to `pthread_sigmask` and `signalfd`.
            unsafe {
                let mut mask: libc::sigset_t = mem::zeroed();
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
                let fd =
                    libc::signalfd(-1, &raw const mask, libc::SFD_CLOEXEC | libc::SFD_NONBLOCK);
                if fd < 0 {
                    return Err(io::Error::last_os_error());
                }
                Ok(SignalWatcher {
                    fd: OwnedFd::from_raw_fd(fd),
                })
            }
        }
        #[cfg(not(target_os = "linux"))]
        {
            use std::os::fd::AsRawFd;
            let (read_fd, write_fd) = pipe_cloexec_nonblock()?;
            SIGNAL_WRITE_FD.store(write_fd.as_raw_fd(), Ordering::Release);
            // SAFETY: `sigaction` installs an async-signal-safe handler writing
            // one byte to the non-blocking self-pipe.
            unsafe {
                let mut action: libc::sigaction = mem::zeroed();
                action.sa_sigaction = handle_signal as *const () as libc::sighandler_t;
                action.sa_flags = 0;
                if libc::sigemptyset(&raw mut action.sa_mask) != 0 {
                    SIGNAL_WRITE_FD.store(-1, Ordering::Release);
                    return Err(io::Error::last_os_error());
                }
                for sig in [libc::SIGINT, libc::SIGTERM, libc::SIGHUP] {
                    if libc::sigaction(sig, &raw const action, std::ptr::null_mut()) != 0 {
                        SIGNAL_WRITE_FD.store(-1, Ordering::Release);
                        return Err(io::Error::last_os_error());
                    }
                }
            }
            Ok(SignalWatcher {
                read_fd,
                _write_fd: write_fd,
            })
        }
    }

    fn read_signal(&self) -> Option<u32> {
        #[cfg(target_os = "linux")]
        {
            let mut raw = [0u8; size_of::<libc::signalfd_siginfo>()];
            loop {
                match rustix::io::read(&self.fd, &mut raw) {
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
        #[cfg(not(target_os = "linux"))]
        {
            let mut byte = [0u8; 1];
            loop {
                match rustix::io::read(&self.read_fd, &mut byte) {
                    Ok(1) => return Some(u32::from(byte[0])),
                    Ok(_) => return None,
                    Err(Errno::INTR) => {}
                    Err(_) => return None,
                }
            }
        }
    }
}

impl AsFd for SignalWatcher {
    fn as_fd(&self) -> BorrowedFd<'_> {
        #[cfg(target_os = "linux")]
        {
            self.fd.as_fd()
        }
        #[cfg(not(target_os = "linux"))]
        {
            self.read_fd.as_fd()
        }
    }
}

#[cfg(not(target_os = "linux"))]
fn pipe_cloexec_nonblock() -> io::Result<(OwnedFd, OwnedFd)> {
    let mut fds = [0 as libc::c_int; 2];
    // SAFETY: `fds` is a valid 2-element `c_int` array.
    if unsafe { libc::pipe(fds.as_mut_ptr()) } != 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `pipe` succeeded and returned two freshly opened descriptors.
    let read_fd = unsafe { OwnedFd::from_raw_fd(fds[0]) };
    let write_fd = unsafe { OwnedFd::from_raw_fd(fds[1]) };
    for fd in [&read_fd, &write_fd] {
        use std::os::fd::AsRawFd;
        let raw = fd.as_raw_fd();
        // SAFETY: `F_SETFD` and `FIONBIO` are safe on valid pipe fds.
        if unsafe { libc::fcntl(raw, libc::F_SETFD, libc::FD_CLOEXEC) } != 0 {
            return Err(io::Error::last_os_error());
        }
        let on: libc::c_int = 1;
        if unsafe { libc::ioctl(raw, libc::FIONBIO, &raw const on) } != 0 {
            return Err(io::Error::last_os_error());
        }
    }
    Ok((read_fd, write_fd))
}
