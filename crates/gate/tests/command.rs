//! The `gate` command, run as a user runs it: config files, environment
//! variables, CLI overrides, text and JSON output, `SIGHUP` reload, `SIGTERM`
//! draining, Unix socket permissions, `--control` socket, and error handling.

use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{Shutdown, SocketAddr, TcpListener, TcpStream};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::thread;
use std::time::Duration;

use trial::Trial;

mod support;
mod trial;

/// Longer than anything here takes, so that a failure is not a hang.
const PATIENCE: Duration = Duration::from_secs(5);

fn tmp_path(name: &str) -> PathBuf {
    Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("gate-cmd-{}-{name}", std::process::id()))
}

fn gate_cmd() -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_gate"));
    // Isolate from any ambient `GATE_*` variables in the host environment.
    for (k, _) in std::env::vars_os() {
        if k.to_string_lossy().starts_with("GATE_") {
            cmd.env_remove(k);
        }
    }
    cmd
}

/// Starts `gate` with `-c <file>` holding `text`, plus additional CLI args.
fn start_with_file(name: &str, text: &str, extra: &[&str]) -> (PathBuf, Trial) {
    let file = tmp_path(&format!("{name}.toml"));
    fs::write(&file, text).unwrap();
    let mut command = gate_cmd();
    command.arg("-c").arg(&file).args(extra);
    let trial = trial::start(&mut command).unwrap();
    (file, trial)
}

/// Starts a loopback server that sends `b"hello"` and closes on each accept.
fn hello_server() -> SocketAddr {
    let server = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = server.local_addr().unwrap();
    thread::spawn(move || {
        for connection in server.incoming().flatten() {
            let _ = (&connection).write_all(b"hello");
        }
    });
    addr
}

/// Sends `request` to the proxy and returns all that comes back.
fn ask(proxy: SocketAddr, request: &str) -> String {
    let mut client = TcpStream::connect(proxy).unwrap();
    client.set_read_timeout(Some(PATIENCE)).unwrap();
    client.write_all(request.as_bytes()).unwrap();
    let mut answer = String::new();
    client.read_to_string(&mut answer).unwrap();
    answer
}

/// Sends a single command line over the Unix `--control` socket and returns
/// the complete response lines until EOF or the expected count.
fn control_cmd(path: &Path, line: &str) -> Vec<String> {
    let mut stream = UnixStream::connect(path).unwrap();
    stream.set_read_timeout(Some(PATIENCE)).unwrap();
    writeln!(stream, "{line}").unwrap();
    stream.shutdown(Shutdown::Write).unwrap();
    BufReader::new(stream).lines().map(|l| l.unwrap()).collect()
}

#[test]
fn it_serves_from_config_overrides_and_reports_text_and_json() {
    let destination = hello_server();
    let file = "[proxy]\nallow = [\"example.org:443\"]\n";
    let list = format!("proxy.allow=[\"{destination}\"]");
    let (_path, gate) = start_with_file("reports", file, &["listen=127.0.0.1:0", &list]);

    let line = || gate.line().expect("a line");
    let listening = line();
    let proxy: SocketAddr = listening
        .strip_prefix("listening on ")
        .expect("where")
        .parse()
        .unwrap();
    assert_ne!(proxy.port(), 0);

    let refused = ask(proxy, "CONNECT example.org:443 HTTP/1.1\r\n\r\n");
    assert!(refused.starts_with("HTTP/1.1 403 "), "{refused}");
    assert_eq!(line(), "1 refused example.org:443 not listed");

    let through = ask(proxy, &format!("CONNECT {destination} HTTP/1.1\r\n\r\n"));
    assert!(through.ends_with("\r\n\r\nhello"), "{through}");
    assert_eq!(line(), format!("2 allowed {destination}"));
    assert_eq!(line(), format!("2 ended {destination} sent 0 received 5"));

    let unreadable = ask(proxy, "hello\r\n\r\n");
    assert!(unreadable.starts_with("HTTP/1.1 400 "), "{unreadable}");
    assert_eq!(line(), "3 refused - unreadable request");

    gate.signal(libc::SIGTERM);
    let (status, _) = gate.ended().expect("clean exit on SIGTERM");
    assert_eq!(status, Some(0));

    // Verify JSON NDJSON output and env var configuration.
    let mut cmd = gate_cmd();
    cmd.args(["--format", "json", "listen=127.0.0.1:0"])
        .env("GATE_PROXY__ALLOW", format!(r#"["{destination}"]"#));
    let json_gate = trial::start(&mut cmd).unwrap();
    let first: serde_json::Value = serde_json::from_str(&json_gate.line().unwrap()).unwrap();
    assert_eq!(first["event"], "listening");
    let proxy: SocketAddr = first["place"].as_str().unwrap().parse().unwrap();

    let through = ask(proxy, &format!("CONNECT {destination} HTTP/1.1\r\n\r\n"));
    assert!(through.ends_with("hello"));
    let allowed: serde_json::Value = serde_json::from_str(&json_gate.line().unwrap()).unwrap();
    assert_eq!(allowed["event"], "allowed");
    assert_eq!(allowed["protocol"], "connect");
    assert_eq!(allowed["resolved"], "127.0.0.1");
    let ended: serde_json::Value = serde_json::from_str(&json_gate.line().unwrap()).unwrap();
    assert_eq!(ended["event"], "ended");
    assert_eq!(ended["received"], 5);
    assert_eq!(ended["reason"], "eof");
    assert!(ended["duration_ms"].is_u64());

    json_gate.signal(libc::SIGTERM);
    assert_eq!(json_gate.ended().unwrap().0, Some(0));

    // Verify `--print-config` redacts `through_password`.
    let out = gate_cmd()
        .args([
            "listen=127.0.0.1:0",
            "proxy.through=http://proxy.example:8080",
            "proxy.through_username=alice",
            "--print-config",
        ])
        .env("GATE_PROXY__THROUGH_PASSWORD", "super-secret")
        .output()
        .unwrap();
    assert!(out.status.success());
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("<redacted>"), "{stdout}");
    assert!(!stdout.contains("super-secret"), "{stdout}");
}

#[test]
fn invalid_configurations_serve_nothing_and_report_errors() {
    let holder = TcpListener::bind("127.0.0.1:0").unwrap();
    let taken = holder.local_addr().unwrap();
    let free = "listen = \"127.0.0.1:0\"";
    let list = "allow = [\"example.com:443\"]";
    let file = |top: &str, proxy: &str| format!("{top}\n[proxy]\n{proxy}\n");

    for (name, text, extra, expected_code, said) in [
        (
            "unknown-top",
            file("listn = \"127.0.0.1:0\"", list),
            &[][..],
            1,
            "listn",
        ),
        ("unknown-proxy", file(free, "alow = []"), &[], 1, "alow"),
        (
            "bad-rule",
            file(free, "allow = [\"example.com\"]"),
            &[],
            1,
            "example.com",
        ),
        (
            "wildcard-through",
            file(free, "through = \"*:*\""),
            &[],
            1,
            "*:*",
        ),
        (
            "taken-port",
            file(&format!("listen = \"{taken}\""), list),
            &[],
            1,
            &taken.to_string(),
        ),
        (
            "mode-on-tcp",
            file(&format!("{free}\nmode = \"0600\""), list),
            &[],
            1,
            "`mode` is only supported for Unix",
        ),
        (
            "workers-on-unix",
            file("listen = \"./x.sock\"\nworkers = 2", list),
            &[],
            1,
            "`workers` > 1 is only supported for TCP",
        ),
        (
            "unknown-flag",
            file(free, list),
            &["--definitely-unknown"],
            2,
            "unknown option",
        ),
        #[cfg(not(target_os = "linux"))]
        (
            "vsock-on-non-linux",
            file("listen = \"vsock://1:1080\"", list),
            &[],
            1,
            "only supported on Linux",
        ),
    ] {
        let (_path, gate) = start_with_file(name, &text, extra);
        assert_eq!(gate.line(), None, "{name}");
        let (status, complaint) = gate.ended().expect("the command ends");
        assert_eq!(status, Some(expected_code), "{name}: {complaint}");
        assert!(complaint.contains(said), "{name}: {complaint}");
    }
}

#[test]
fn sighup_reloads_config_rules_and_keeps_active_rules_on_error() {
    let destination = hello_server();
    let text = |allow: &str, deny: &str| {
        format!("listen = \"127.0.0.1:0\"\n[proxy]\nallow = [{allow}]\ndeny = [{deny}]\n")
    };
    let (file, gate) = start_with_file("sighup", &text("", ""), &[]);

    let line = || gate.line().expect("a line");
    let proxy: SocketAddr = line()
        .strip_prefix("listening on ")
        .unwrap()
        .parse()
        .unwrap();
    let request = format!("CONNECT {destination} HTTP/1.1\r\n\r\n");

    assert!(ask(proxy, &request).starts_with("HTTP/1.1 403 "));
    assert_eq!(line(), format!("1 refused {destination} not listed"));

    // Update config to allow the destination and send SIGHUP.
    fs::write(&file, text(&format!("\"{destination}\""), "")).unwrap();
    gate.signal(libc::SIGHUP);
    assert_eq!(line(), "reloaded");
    assert!(ask(proxy, &request).starts_with("HTTP/1.1 200 "));
    assert_eq!(line(), format!("2 allowed {destination}"));
    assert_eq!(line(), format!("2 ended {destination} sent 0 received 5"));

    // Corrupt config and send SIGHUP: active rules stay unchanged.
    fs::write(&file, text("\"not a rule\"", "")).unwrap();
    gate.signal(libc::SIGHUP);
    // Give the event loop a moment to process SIGHUP before testing.
    thread::sleep(Duration::from_millis(100));
    assert!(ask(proxy, &request).starts_with("HTTP/1.1 200 "));
    assert_eq!(line(), format!("3 allowed {destination}"));
    assert_eq!(line(), format!("3 ended {destination} sent 0 received 5"));

    // Update config to add a deny rule overriding allow.
    fs::write(
        &file,
        text("\"127.0.0.0/8:*\"", &format!("\"{destination}\"")),
    )
    .unwrap();
    gate.signal(libc::SIGHUP);
    assert_eq!(line(), "reloaded");
    assert!(ask(proxy, &request).starts_with("HTTP/1.1 403 "));
    assert_eq!(line(), format!("4 refused {destination} denied"));

    gate.signal(libc::SIGTERM);
    let (status, complaint) = gate.ended().unwrap();
    assert_eq!(status, Some(0));
    assert!(complaint.contains("reload failed"), "{complaint}");

    // Without `-c`, SIGHUP prints an ignore notice and keeps running.
    let mut cmd = gate_cmd();
    cmd.args(["listen=127.0.0.1:0"]);
    let no_file = trial::start(&mut cmd).unwrap();
    assert!(no_file.line().unwrap().starts_with("listening on "));
    no_file.signal(libc::SIGHUP);
    thread::sleep(Duration::from_millis(100));
    no_file.signal(libc::SIGTERM);
    let (status, complaint) = no_file.ended().unwrap();
    assert_eq!(status, Some(0));
    assert!(
        complaint.contains("SIGHUP ignored: no config file was given"),
        "{complaint}"
    );
}

#[test]
fn sigterm_with_drain_flushes_active_connection_and_exits_cleanly() {
    // Echo server that stays open until client shuts down write half.
    let server = TcpListener::bind("127.0.0.1:0").unwrap();
    let dst = server.local_addr().unwrap();
    thread::spawn(move || {
        if let Ok((mut conn, _)) = server.accept() {
            let mut buf = [0u8; 64];
            while let Ok(n) = conn.read(&mut buf) {
                if n == 0 {
                    break;
                }
                let _ = conn.write_all(&buf[..n].to_ascii_uppercase());
            }
        }
    });

    let mut cmd = gate_cmd();
    cmd.args([
        "--drain",
        "5s",
        "listen=127.0.0.1:0",
        &format!("proxy.allow=[\"{dst}\"]"),
    ]);
    let gate = trial::start(&mut cmd).unwrap();
    let proxy: SocketAddr = gate
        .line()
        .unwrap()
        .strip_prefix("listening on ")
        .unwrap()
        .parse()
        .unwrap();

    let mut client = TcpStream::connect(proxy).unwrap();
    client.set_read_timeout(Some(PATIENCE)).unwrap();
    write!(client, "CONNECT {dst} HTTP/1.1\r\n\r\n").unwrap();
    let mut head = Vec::new();
    let mut b = [0u8];
    while !head.ends_with(b"\r\n\r\n") {
        client.read_exact(&mut b).unwrap();
        head.push(b[0]);
    }
    assert!(head.starts_with(b"HTTP/1.1 200 "));
    assert_eq!(gate.line().unwrap(), format!("1 allowed {dst}"));

    // Signal SIGTERM: listener closes while the active connection finishes cleanly.
    gate.signal(libc::SIGTERM);
    thread::sleep(Duration::from_millis(100));
    assert!(TcpStream::connect(proxy).is_err());

    client.write_all(b"drain").unwrap();
    client.shutdown(Shutdown::Write).unwrap();
    let mut reply = String::new();
    client.read_to_string(&mut reply).unwrap();
    assert_eq!(reply, "DRAIN");
    assert_eq!(
        gate.line().unwrap(),
        format!("1 ended {dst} sent 5 received 5")
    );
    assert_eq!(gate.ended().unwrap().0, Some(0));
}

#[test]
fn control_socket_mutates_rules_reports_stats_and_drains() {
    let destination = hello_server();
    let dir = support::SocketDir::new("cmd", "ctl");
    let ctl = dir.join("ctl.sock");
    let mut cmd = gate_cmd();
    cmd.args([
        "--control",
        ctl.to_str().unwrap(),
        "listen=127.0.0.1:0",
        "workers=2",
    ]);
    let gate = trial::start(&mut cmd).unwrap();
    let proxy: SocketAddr = gate
        .line()
        .unwrap()
        .strip_prefix("listening on ")
        .unwrap()
        .parse()
        .unwrap();

    // Control socket has 0600 permissions.
    let mode = fs::metadata(&ctl).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o600);

    assert_eq!(control_cmd(&ctl, "rules"), vec!["ok 0 0"]);
    assert!(
        control_cmd(&ctl, "allow bad-rule")[0].starts_with("err "),
        "invalid rule rejected"
    );

    // Add allow rule live across both SO_REUSEPORT workers.
    assert_eq!(
        control_cmd(&ctl, &format!("allow {destination}")),
        vec!["ok 1"]
    );
    assert_eq!(
        control_cmd(&ctl, "rules"),
        vec!["ok 1 0", &format!("allow {destination}")]
    );

    for _ in 0..4 {
        let resp = ask(proxy, &format!("CONNECT {destination} HTTP/1.1\r\n\r\n"));
        assert!(resp.ends_with("hello"), "{resp}");
    }

    // Add deny rule and verify refusal.
    assert_eq!(
        control_cmd(&ctl, &format!("deny {destination}")),
        vec!["ok 1"]
    );
    let resp = ask(proxy, &format!("CONNECT {destination} HTTP/1.1\r\n\r\n"));
    assert!(resp.starts_with("HTTP/1.1 403 "), "{resp}");

    // Wait briefly for the event loop to record `accepted=5` and the refused
    // worker to finish decrementing `active`.
    let expected = "ok active=0 accepted=5 joined=4 sent=0 received=20";
    let deadline = std::time::Instant::now() + PATIENCE;
    let stats = loop {
        let stats = control_cmd(&ctl, "stats");
        assert_eq!(stats.len(), 1);
        if stats[0].starts_with(expected) || std::time::Instant::now() >= deadline {
            break stats;
        }
        thread::sleep(Duration::from_millis(10));
    };
    assert!(stats[0].starts_with(expected), "{stats:?}");

    assert_eq!(control_cmd(&ctl, "drain 2s"), vec!["ok draining"]);
    assert_eq!(gate.ended().unwrap().0, Some(0));
    assert!(!ctl.exists(), "control socket removed on exit");
}

#[test]
fn unix_listener_applies_mode_reloads_mode_and_cleans_up_socket() {
    let destination = hello_server();
    let dir = support::SocketDir::new("cmd", "unix");
    let sock = dir.join("listen.sock");
    let make_toml = |mode: &str| {
        format!(
            "listen = \"{}\"\nmode = \"{mode}\"\n[proxy]\nallow = [\"{destination}\"]\n",
            sock.display()
        )
    };
    let (file, gate) = start_with_file("unix", &make_toml("0660"), &[]);
    let listening = gate.line().unwrap();
    assert_eq!(listening, format!("listening on {}", sock.display()));
    assert_eq!(
        fs::metadata(&sock).unwrap().permissions().mode() & 0o777,
        0o660
    );

    // Proxy a CONNECT request over the Unix listener.
    let mut client = UnixStream::connect(&sock).unwrap();
    client.set_read_timeout(Some(PATIENCE)).unwrap();
    write!(client, "CONNECT {destination} HTTP/1.1\r\n\r\n").unwrap();
    let mut answer = String::new();
    client.read_to_string(&mut answer).unwrap();
    assert!(answer.ends_with("hello"), "{answer}");

    // Update mode via SIGHUP in place.
    fs::write(&file, make_toml("0600")).unwrap();
    gate.signal(libc::SIGHUP);
    // Drain allowed/ended lines until reloaded.
    let mut saw_reloaded = false;
    for _ in 0..4 {
        if gate.line().as_deref() == Some("reloaded") {
            saw_reloaded = true;
            break;
        }
    }
    assert!(saw_reloaded);
    assert_eq!(
        fs::metadata(&sock).unwrap().permissions().mode() & 0o777,
        0o600
    );

    gate.signal(libc::SIGTERM);
    assert_eq!(gate.ended().unwrap().0, Some(0));
    assert!(!sock.exists(), "Unix socket removed on clean exit");
}

#[test]
fn short_flags_client_auth_and_secret_redaction_work() {
    let destination = hello_server();

    // `--print-config` redacts `client_password`.
    let out = gate_cmd()
        .args([
            "-l",
            "127.0.0.1:0",
            "-w",
            "2",
            "-d",
            "2s",
            "-a",
            &format!(r#"["{destination}"]"#),
            "proxy.client_username=alice",
            "--print-config",
        ])
        .env("GATE_PROXY__CLIENT_PASSWORD", "top-secret-client")
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let printed = String::from_utf8_lossy(&out.stdout);
    assert!(printed.contains("<redacted>"), "{printed}");
    assert!(!printed.contains("top-secret-client"), "{printed}");

    // Start with short flags `-l`, `-d`, `-a`, JSON output, and client auth.
    let mut cmd = gate_cmd();
    cmd.args([
        "--format",
        "json",
        "-l",
        "127.0.0.1:0",
        "-d",
        "2s",
        "-a",
        &format!(r#"["{destination}"]"#),
        "proxy.client_username=alice",
    ])
    .env("GATE_PROXY__CLIENT_PASSWORD", "secret");
    let gate = trial::start(&mut cmd).unwrap();
    let first: serde_json::Value = serde_json::from_str(&gate.line().unwrap()).unwrap();
    let proxy: SocketAddr = first["place"].as_str().unwrap().parse().unwrap();

    // Without auth -> 407 and `"reason": "auth-required"`.
    let unauth = ask(proxy, &format!("CONNECT {destination} HTTP/1.1\r\n\r\n"));
    assert!(unauth.starts_with("HTTP/1.1 407 "), "{unauth}");
    let refused: serde_json::Value = serde_json::from_str(&gate.line().unwrap()).unwrap();
    assert_eq!(refused["event"], "refused");
    assert_eq!(refused["reason"], "auth-required");

    // With Basic auth (`alice:secret` -> `YWxpY2U6c2VjcmV0`) -> 200 and `"identity": "alice"`.
    let authed = ask(
        proxy,
        &format!(
            "CONNECT {destination} HTTP/1.1\r\nProxy-Authorization: Basic YWxpY2U6c2VjcmV0\r\n\r\n"
        ),
    );
    assert!(authed.ends_with("hello"), "{authed}");
    let allowed: serde_json::Value = serde_json::from_str(&gate.line().unwrap()).unwrap();
    assert_eq!(allowed["event"], "allowed");
    assert_eq!(allowed["identity"], "alice");
    let ended: serde_json::Value = serde_json::from_str(&gate.line().unwrap()).unwrap();
    assert_eq!(ended["event"], "ended");
    assert_eq!(ended["identity"], "alice");
    assert_eq!(ended["reason"], "eof");

    gate.signal(libc::SIGTERM);
    assert_eq!(gate.ended().unwrap().0, Some(0));
}

#[test]
fn control_close_multiplexes_around_stalled_client_and_double_sigterm_escalates_drain() {
    // Silent server holding connections open until closed.
    let server = TcpListener::bind("127.0.0.1:0").unwrap();
    let dst = server.local_addr().unwrap();
    let (hold_tx, _hold_rx) = std::sync::mpsc::channel();
    thread::spawn(move || {
        for conn in server.incoming().flatten() {
            let _ = hold_tx.send(conn);
        }
    });

    let dir = support::SocketDir::new("cmd", "multi");
    let ctl = dir.join("ctl.sock");
    let mut cmd = gate_cmd();
    cmd.args([
        "--format",
        "json",
        "--control",
        ctl.to_str().unwrap(),
        "-d",
        "30s",
        "-l",
        "127.0.0.1:0",
        "-a",
        &format!(r#"["{dst}"]"#),
    ]);
    let gate = trial::start(&mut cmd).unwrap();
    let first: serde_json::Value = serde_json::from_str(&gate.line().unwrap()).unwrap();
    let proxy: SocketAddr = first["place"].as_str().unwrap().parse().unwrap();

    let open_tunnel = || {
        let mut c = TcpStream::connect(proxy).unwrap();
        c.set_read_timeout(Some(PATIENCE)).unwrap();
        write!(c, "CONNECT {dst} HTTP/1.1\r\n\r\n").unwrap();
        let mut head = Vec::new();
        let mut b = [0u8];
        while !head.ends_with(b"\r\n\r\n") {
            c.read_exact(&mut b).unwrap();
            head.push(b[0]);
        }
        assert!(head.starts_with(b"HTTP/1.1 200 "));
        c
    };

    let mut c1 = open_tunnel();
    let a1: serde_json::Value = serde_json::from_str(&gate.line().unwrap()).unwrap();
    assert_eq!(a1["connection"], 1);
    let mut c2 = open_tunnel();
    let a2: serde_json::Value = serde_json::from_str(&gate.line().unwrap()).unwrap();
    assert_eq!(a2["connection"], 2);

    // Connect a stalled control client that sends a partial line without `\n`.
    let mut stalled = UnixStream::connect(&ctl).unwrap();
    stalled.write_all(b"sta").unwrap();

    // A second control client MUST NOT be blocked by `stalled`, and `close 1`
    // evicts connection 1 cleanly!
    assert_eq!(control_cmd(&ctl, "close 1"), vec!["ok 1"]);
    let mut buf = Vec::new();
    c1.read_to_end(&mut buf).unwrap();
    let e1: serde_json::Value = serde_json::from_str(&gate.line().unwrap()).unwrap();
    assert_eq!(e1["event"], "ended");
    assert_eq!(e1["connection"], 1);
    assert_eq!(e1["reason"], "closed");

    // First SIGTERM starts a 30s drain (listener closes while connection 2 stays open).
    let started = std::time::Instant::now();
    gate.signal(libc::SIGTERM);
    thread::sleep(Duration::from_millis(100));
    assert!(TcpStream::connect(proxy).is_err());

    // Second SIGTERM escalates immediately via Handle::stop() instead of waiting 30s!
    gate.signal(libc::SIGTERM);
    c2.read_to_end(&mut buf).unwrap();
    let e2: serde_json::Value = serde_json::from_str(&gate.line().unwrap()).unwrap();
    assert_eq!(e2["event"], "ended");
    assert_eq!(e2["connection"], 2);
    assert_eq!(e2["reason"], "stopped");
    assert_eq!(gate.ended().unwrap().0, Some(0));
    assert!(started.elapsed() < Duration::from_secs(3));
    assert!(!ctl.exists());
    drop(stalled);
}

#[test]
fn stalled_stdout_pipe_does_not_block_proxy_or_clean_shutdown() {
    use std::process::Stdio;

    let destination = hello_server();
    let dir = support::SocketDir::new("cmd", "stalled");
    let ctl = dir.join("ctl.sock");
    let mut child = gate_cmd()
        .args([
            "--control",
            ctl.to_str().unwrap(),
            "-l",
            "127.0.0.1:0",
            "-a",
            &format!(r#"["{destination}"]"#),
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();

    // Read only the first line (`listening on ...`) and then STOP reading stdout
    // so the OS pipe fills up completely under heavy traffic!
    let mut stdout = BufReader::new(child.stdout.take().unwrap());
    let mut listening = String::new();
    stdout.read_line(&mut listening).unwrap();
    let proxy: SocketAddr = listening
        .trim()
        .strip_prefix("listening on ")
        .unwrap()
        .parse()
        .unwrap();

    // Generate > 5,000 events (exceeding the 64 KiB pipe + 4096-line queue).
    for _ in 0..2_600 {
        let resp = ask(proxy, &format!("CONNECT {destination} HTTP/1.1\r\n\r\n"));
        assert!(resp.ends_with("hello"));
    }

    // Even with stdout completely stalled, SIGTERM shuts down promptly (bounded flush).
    let started = std::time::Instant::now();
    // SAFETY: valid child PID owned by this test.
    unsafe {
        libc::kill(child.id() as libc::pid_t, libc::SIGTERM);
    }
    let status = child.wait().unwrap();
    assert!(status.success(), "{status:?}");
    assert!(started.elapsed() < Duration::from_secs(3));
    assert!(!ctl.exists());
    drop(stdout);
}
