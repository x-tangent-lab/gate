//! Optional Unix control socket for inspecting and mutating a running `gate`
//! command (`rules`, `allow`, `deny`, `stats`, `drain`).
//!
//! Speaks a simple newline-delimited protocol over an owner-only (`0o600`)
//! Unix stream socket:
//!
//! - `rules` -> `ok <allow_count> <deny_count>` followed by `allow <rule>` and
//!   `deny <rule>` lines
//! - `allow [<rule>...]` -> `ok <count>` | `err <reason>`
//! - `deny [<rule>...]` -> `ok <count>` | `err <reason>`
//! - `stats` -> `ok active=<n> accepted=<n> joined=<n> sent=<n> received=<n>`
//! - `drain [<duration>]` -> `ok draining` | `err <reason>`

use std::io::{self, BufRead, BufReader, ErrorKind, Write};
use std::os::fd::{AsFd, BorrowedFd};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::Path;
use std::time::Duration;

use gate::Rule;

use crate::{Running, SocketFile, listen_at};

/// Maximum length of a single control command line.
const MAX_LINE: usize = 8192;

/// Read/write timeout for one control client so a stalled peer cannot block
/// the main signal/control loop.
const CLIENT_TIMEOUT: Duration = Duration::from_secs(2);

/// Bound Unix control socket and its inode-checked cleanup guard.
///
/// Field order matters: `listener` drops before `_file`.
pub(crate) struct ControlServer {
    listener: UnixListener,
    _file: SocketFile,
}

/// Outcome of serving queued control clients.
pub(crate) enum Action {
    Continue,
    Drain(Option<Duration>),
}

impl ControlServer {
    /// Binds an owner-only (`0o600`) non-blocking control Unix socket at `path`.
    pub(crate) fn bind(path: &Path) -> io::Result<ControlServer> {
        let (listener, file) = listen_at(path, Some(0o600))?;
        listener.set_nonblocking(true)?;
        Ok(ControlServer {
            listener,
            _file: file,
        })
    }

    /// Accepts all currently queued control clients and serves their commands.
    pub(crate) fn accept_and_serve(&self, running: &mut Running) -> Action {
        loop {
            match self.listener.accept() {
                Ok((stream, _)) => {
                    if let Action::Drain(timeout) = serve_client(stream, running) {
                        return Action::Drain(timeout);
                    }
                }
                Err(err)
                    if matches!(err.kind(), ErrorKind::WouldBlock | ErrorKind::Interrupted) =>
                {
                    return Action::Continue;
                }
                Err(_) => return Action::Continue,
            }
        }
    }
}

impl AsFd for ControlServer {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.listener.as_fd()
    }
}

fn serve_client(stream: UnixStream, running: &mut Running) -> Action {
    if stream.set_nonblocking(false).is_err()
        || stream.set_read_timeout(Some(CLIENT_TIMEOUT)).is_err()
        || stream.set_write_timeout(Some(CLIENT_TIMEOUT)).is_err()
    {
        return Action::Continue;
    }
    let mut reader = BufReader::new(&stream);
    let mut writer = &stream;
    let mut line = Vec::new();
    loop {
        line.clear();
        match read_bounded_line(&mut reader, &mut line) {
            Ok(LineRead::Eof) => return Action::Continue,
            Ok(LineRead::TooLong) => {
                let _ = writeln!(writer, "err command line exceeds {MAX_LINE} bytes");
                let _ = writer.flush();
                return Action::Continue;
            }
            Ok(LineRead::Line) => {}
            Err(_) => return Action::Continue,
        }
        let Ok(text) = std::str::from_utf8(&line) else {
            let _ = writeln!(writer, "err command must be valid UTF-8");
            let _ = writer.flush();
            continue;
        };
        let trimmed = text.trim();
        if trimmed.is_empty() {
            continue;
        }
        let (reply, action) = handle_command(trimmed, running);
        if writer.write_all(reply.as_bytes()).is_err() || writer.flush().is_err() {
            return action;
        }
        if matches!(action, Action::Drain(_)) {
            return action;
        }
    }
}

enum LineRead {
    Eof,
    Line,
    TooLong,
}

fn read_bounded_line(
    reader: &mut BufReader<&UnixStream>,
    out: &mut Vec<u8>,
) -> io::Result<LineRead> {
    loop {
        let available = reader.fill_buf()?;
        if available.is_empty() {
            return Ok(if out.is_empty() {
                LineRead::Eof
            } else {
                LineRead::Line
            });
        }
        if let Some(pos) = available.iter().position(|&b| b == b'\n') {
            if out.len() + pos > MAX_LINE {
                reader.consume(pos + 1);
                return Ok(LineRead::TooLong);
            }
            out.extend_from_slice(&available[..pos]);
            reader.consume(pos + 1);
            return Ok(LineRead::Line);
        }
        if out.len() + available.len() > MAX_LINE {
            let len = available.len();
            reader.consume(len);
            return Ok(LineRead::TooLong);
        }
        let len = available.len();
        out.extend_from_slice(available);
        reader.consume(len);
    }
}

fn handle_command(line: &str, running: &mut Running) -> (String, Action) {
    let tokens = match split_tokens(line) {
        Ok(tokens) => tokens,
        Err(err) => return (format!("err {err}\n"), Action::Continue),
    };
    let Some((cmd, rest)) = tokens.split_first() else {
        return (String::new(), Action::Continue);
    };
    match cmd.as_str() {
        "rules" => (handle_rules(rest, running), Action::Continue),
        "allow" => (handle_allow(rest, running), Action::Continue),
        "deny" => (handle_deny(rest, running), Action::Continue),
        "stats" => (handle_stats(rest, running), Action::Continue),
        "drain" => handle_drain(rest),
        other => (
            format!("err unknown command `{other}` (expected: rules, allow, deny, stats, drain)\n"),
            Action::Continue,
        ),
    }
}

fn handle_rules(args: &[String], running: &Running) -> String {
    if !args.is_empty() {
        return "err usage: rules\n".into();
    }
    let (allow, deny) = running.current_rules();
    let mut out = format!("ok {} {}\n", allow.len(), deny.len());
    for rule in allow {
        out.push_str(&format!("allow {rule}\n"));
    }
    for rule in deny {
        out.push_str(&format!("deny {rule}\n"));
    }
    out
}

fn handle_allow(args: &[String], running: &Running) -> String {
    let rules = match parse_rules(args) {
        Ok(rules) => rules,
        Err(err) => return format!("err {err}\n"),
    };
    let count = rules.len();
    running.set_allow(rules);
    format!("ok {count}\n")
}

fn handle_deny(args: &[String], running: &Running) -> String {
    let rules = match parse_rules(args) {
        Ok(rules) => rules,
        Err(err) => return format!("err {err}\n"),
    };
    let count = rules.len();
    running.set_deny(rules);
    format!("ok {count}\n")
}

fn parse_rules(args: &[String]) -> Result<Vec<Rule>, String> {
    args.iter()
        .map(|text| text.parse::<Rule>().map_err(|err| err.to_string()))
        .collect()
}

fn handle_stats(args: &[String], running: &Running) -> String {
    if !args.is_empty() {
        return "err usage: stats\n".into();
    }
    let s = running.stats();
    format!(
        "ok active={} accepted={} joined={} sent={} received={}\n",
        s.active, s.accepted, s.joined, s.sent, s.received
    )
}

fn handle_drain(args: &[String]) -> (String, Action) {
    if args.len() > 1 {
        return ("err usage: drain [<duration>]\n".into(), Action::Continue);
    }
    let timeout = match args.first() {
        Some(text) => match humantime::parse_duration(text) {
            Ok(dur) => Some(dur),
            Err(err) => {
                return (
                    format!("err invalid `drain` duration `{text}`: {err}\n"),
                    Action::Continue,
                );
            }
        },
        None => None,
    };
    ("ok draining\n".into(), Action::Drain(timeout))
}

/// Splits a whitespace-delimited command line, honoring single and double quotes.
fn split_tokens(line: &str) -> Result<Vec<String>, String> {
    let mut out = Vec::new();
    let mut current = String::new();
    let mut in_token = false;
    let mut quote: Option<char> = None;
    let mut chars = line.chars().peekable();
    while let Some(ch) = chars.next() {
        match quote {
            Some(q) if ch == q => quote = None,
            Some('"') if ch == '\\' => {
                if let Some(escaped) = chars.next() {
                    current.push(escaped);
                } else {
                    return Err("unterminated escape sequence".into());
                }
            }
            Some(_) => current.push(ch),
            None if ch == '\'' || ch == '"' => {
                quote = Some(ch);
                in_token = true;
            }
            None if ch.is_whitespace() => {
                if in_token {
                    out.push(std::mem::take(&mut current));
                    in_token = false;
                }
            }
            None => {
                current.push(ch);
                in_token = true;
            }
        }
    }
    if quote.is_some() {
        return Err("unterminated quote".into());
    }
    if in_token {
        out.push(current);
    }
    Ok(out)
}
