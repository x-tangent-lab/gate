//! Optional non-blocking multiplexed Unix control socket for inspecting and
//! mutating a running `gate` command (`rules`, `allow`, `deny`, `stats`,
//! `close`, `drain`).
//!
//! Speaks a simple newline-delimited protocol over an owner-only (`0o600`)
//! Unix stream socket:
//!
//! - `rules` -> `ok <allow_count> <deny_count>` followed by `allow <rule>` and
//!   `deny <rule>` lines
//! - `allow [<rule>...]` -> `ok <count>` | `err <reason>`
//! - `deny [<rule>...]` -> `ok <count>` | `err <reason>`
//! - `stats` -> `ok active=<n> accepted=<n> joined=<n> sent=<n> received=<n>`
//! - `close <connection>` -> `ok <connection>` | `err <reason>`
//! - `drain [<duration>]` -> `ok draining` | `err <reason>`

use std::io::{self, ErrorKind, Read, Write};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::Path;
use std::time::Duration;

use gate::Rule;
use rustix::event::{PollFd, PollFlags};

use crate::{Running, SocketFile, listen_at};

/// Maximum length of a single control command line.
const MAX_LINE: usize = 8192;

/// Maximum number of concurrent connected control clients.
const MAX_CLIENTS: usize = 64;

/// Maximum queued unread reply bytes per control client.
const MAX_OUTBUF: usize = 256 * 1024;

/// Outcome of handling ready control-socket events.
pub(crate) enum Action {
    Continue,
    Drain(Option<Duration>),
}

/// Bound Unix control socket, its non-blocking clients, and its inode-checked
/// cleanup guard.
///
/// Field order matters: `clients` and `listener` drop before `_file`.
pub(crate) struct ControlServer {
    clients: Vec<ControlClient>,
    listener: UnixListener,
    _file: SocketFile,
}

impl ControlServer {
    /// Binds an owner-only (`0o600`) non-blocking control Unix socket at `path`.
    pub(crate) fn bind(path: &Path) -> io::Result<ControlServer> {
        let (listener, file) = listen_at(path, Some(0o600))?;
        listener.set_nonblocking(true)?;
        Ok(ControlServer {
            clients: Vec::new(),
            listener,
            _file: file,
        })
    }

    /// Number of currently connected control clients.
    pub(crate) fn client_count(&self) -> usize {
        self.clients.len()
    }

    /// Registers the control listener and all active clients into `watch`.
    ///
    /// Pushes `1 + self.clients.len()` entries: index `0` is the listener
    /// (armed only while below [`MAX_CLIENTS`]), followed by each client in
    /// order.
    pub(crate) fn push_poll_fds<'a>(&'a self, watch: &mut Vec<PollFd<'a>>) {
        let listen_flags = if self.clients.len() < MAX_CLIENTS {
            PollFlags::IN
        } else {
            PollFlags::empty()
        };
        watch.push(PollFd::new(&self.listener, listen_flags));
        for client in &self.clients {
            watch.push(PollFd::new(&client.stream, client.poll_flags()));
        }
    }

    /// Processes ready events returned by `poll` for the entries pushed by
    /// [`push_poll_fds`](Self::push_poll_fds).
    pub(crate) fn handle_events(&mut self, revents: &[PollFlags], running: &mut Running) -> Action {
        let mut drain_requested: Option<Option<Duration>> = None;
        let mut idx = 0usize;
        self.clients.retain_mut(|client| {
            let flags = revents.get(1 + idx).copied().unwrap_or(PollFlags::empty());
            idx += 1;
            if flags.is_empty() {
                return true;
            }
            let (keep, action) = client.handle_event(flags, running);
            if let Action::Drain(timeout) = action
                && drain_requested.is_none()
            {
                drain_requested = Some(timeout);
            }
            keep
        });

        if let Some(timeout) = drain_requested {
            return Action::Drain(timeout);
        }

        if revents.first().is_some_and(|f| f.contains(PollFlags::IN)) {
            while self.clients.len() < MAX_CLIENTS {
                match self.listener.accept() {
                    Ok((stream, _)) => {
                        if stream.set_nonblocking(true).is_ok() {
                            self.clients.push(ControlClient::new(stream));
                        }
                    }
                    Err(err)
                        if matches!(err.kind(), ErrorKind::WouldBlock | ErrorKind::Interrupted) =>
                    {
                        break;
                    }
                    Err(_) => break,
                }
            }
        }

        Action::Continue
    }
}

struct ControlClient {
    stream: UnixStream,
    inbuf: Vec<u8>,
    outbuf: Vec<u8>,
    out_offset: usize,
    closing: bool,
}

impl ControlClient {
    fn new(stream: UnixStream) -> ControlClient {
        ControlClient {
            stream,
            inbuf: Vec::new(),
            outbuf: Vec::new(),
            out_offset: 0,
            closing: false,
        }
    }

    fn has_pending_output(&self) -> bool {
        self.out_offset < self.outbuf.len()
    }

    fn poll_flags(&self) -> PollFlags {
        let mut flags = PollFlags::empty();
        if !self.closing && self.outbuf.len().saturating_sub(self.out_offset) < MAX_OUTBUF {
            flags |= PollFlags::IN;
        }
        if self.has_pending_output() {
            flags |= PollFlags::OUT;
        }
        flags
    }

    /// Writes as much queued output as the socket accepts without blocking.
    /// Returns `false` if the socket broke and the client should be closed.
    fn flush_output(&mut self) -> bool {
        while self.out_offset < self.outbuf.len() {
            match self.stream.write(&self.outbuf[self.out_offset..]) {
                Ok(0) => return false,
                Ok(n) => self.out_offset += n,
                Err(err) if err.kind() == ErrorKind::Interrupted => {}
                Err(err) if err.kind() == ErrorKind::WouldBlock => return true,
                Err(_) => return false,
            }
        }
        self.outbuf.clear();
        self.out_offset = 0;
        true
    }

    /// Appends `reply` and attempts an immediate non-blocking flush.
    /// Returns `false` if the client exceeded `MAX_OUTBUF` or the socket broke.
    fn enqueue_reply(&mut self, reply: &str) -> bool {
        if reply.is_empty() {
            return true;
        }
        if self.out_offset > 0 && self.out_offset == self.outbuf.len() {
            self.outbuf.clear();
            self.out_offset = 0;
        }
        if self.outbuf.len().saturating_sub(self.out_offset) + reply.len() > MAX_OUTBUF {
            return false;
        }
        self.outbuf.extend_from_slice(reply.as_bytes());
        self.flush_output()
    }

    /// Services ready I/O on this client without blocking. Returns `(keep, action)`.
    fn handle_event(&mut self, revents: PollFlags, running: &mut Running) -> (bool, Action) {
        if revents.contains(PollFlags::OUT) && !self.flush_output() {
            return (false, Action::Continue);
        }
        let mut action = Action::Continue;
        if !self.closing && revents.intersects(PollFlags::IN | PollFlags::HUP | PollFlags::ERR) {
            let mut chunk = [0u8; 4096];
            loop {
                match self.stream.read(&mut chunk) {
                    Ok(0) => {
                        if !self.inbuf.is_empty() {
                            let trailing = std::mem::take(&mut self.inbuf);
                            let (ok, line_action) = self.process_line(&trailing, running);
                            if matches!(line_action, Action::Drain(_)) {
                                action = line_action;
                            }
                            if !ok {
                                return (false, action);
                            }
                        }
                        self.closing = true;
                        break;
                    }
                    Ok(n) => {
                        self.inbuf.extend_from_slice(&chunk[..n]);
                        let (ok, lines_action) = self.drain_lines(running);
                        if matches!(lines_action, Action::Drain(_)) {
                            action = lines_action;
                        }
                        if !ok {
                            return (false, action);
                        }
                        if self.closing || matches!(action, Action::Drain(_)) {
                            break;
                        }
                    }
                    Err(err) if err.kind() == ErrorKind::Interrupted => {}
                    Err(err) if err.kind() == ErrorKind::WouldBlock => break,
                    Err(_) => return (false, action),
                }
            }
        }
        if self.closing {
            if !self.flush_output() {
                return (false, action);
            }
            return (self.has_pending_output(), action);
        }
        (true, action)
    }

    fn drain_lines(&mut self, running: &mut Running) -> (bool, Action) {
        let mut start = 0usize;
        while let Some(rel) = self.inbuf[start..].iter().position(|&b| b == b'\n') {
            if rel > MAX_LINE {
                self.inbuf.clear();
                self.closing = true;
                return (
                    self.enqueue_reply(&format!("err command line exceeds {MAX_LINE} bytes\n")),
                    Action::Continue,
                );
            }
            let line = self.inbuf[start..start + rel].to_vec();
            start += rel + 1;
            let (ok, action) = self.process_line(&line, running);
            if !ok || matches!(action, Action::Drain(_)) {
                self.inbuf.drain(..start);
                return (ok, action);
            }
        }
        if start > 0 {
            self.inbuf.drain(..start);
        }
        if self.inbuf.len() > MAX_LINE {
            self.inbuf.clear();
            self.closing = true;
            return (
                self.enqueue_reply(&format!("err command line exceeds {MAX_LINE} bytes\n")),
                Action::Continue,
            );
        }
        (true, Action::Continue)
    }

    fn process_line(&mut self, bytes: &[u8], running: &mut Running) -> (bool, Action) {
        let Ok(text) = std::str::from_utf8(bytes) else {
            return (
                self.enqueue_reply("err command must be valid UTF-8\n"),
                Action::Continue,
            );
        };
        let trimmed = text.trim();
        if trimmed.is_empty() {
            return (true, Action::Continue);
        }
        let (reply, action) = handle_command(trimmed, running);
        let ok = self.enqueue_reply(&reply);
        (ok, action)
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
        "close" => (handle_close(rest, running), Action::Continue),
        "drain" => handle_drain(rest),
        other => (
            format!(
                "err unknown command `{other}` (expected: rules, allow, deny, stats, close, drain)\n"
            ),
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

fn handle_close(args: &[String], running: &Running) -> String {
    if args.len() != 1 {
        return "err usage: close <connection>\n".into();
    }
    let id = match args[0].parse::<u64>() {
        Ok(id) if id >= 1 => id,
        _ => return format!("err invalid connection number `{}`\n", args[0]),
    };
    running.close(id);
    format!("ok {id}\n")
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn split_tokens_handles_quotes_escapes_and_errors() {
        assert_eq!(split_tokens("").unwrap(), Vec::<String>::new());
        assert_eq!(split_tokens("   \t  ").unwrap(), Vec::<String>::new());
        assert_eq!(
            split_tokens(r#"allow "example.com:443" '*.example.org:8000-8999'"#).unwrap(),
            vec!["allow", "example.com:443", "*.example.org:8000-8999"]
        );
        assert_eq!(
            split_tokens(r#"say "a\"b\\c" 'a\b' "" ''"#).unwrap(),
            vec!["say", r#"a"b\c"#, r"a\b", "", ""]
        );
        assert!(split_tokens(r#"allow "unclosed"#).is_err());
        assert!(split_tokens("allow 'unclosed").is_err());
        assert!(split_tokens(r#"allow "dangling\"#).is_err());
    }
}
