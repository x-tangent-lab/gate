//! Adversarial robustness tests that deliberately try to break `gate`:
//! thread/fd accounting under 240 live HTTP & SOCKS 5 tunnels, hard TCP `RST`
//! storms under backpressure, fragmented and malformed protocol corpora,
//! panics inside `Authenticator`/`Policy`/`Dialer`/`on_report` hooks, live
//! rule reloads and `Handle::close` under continuous fire, and Linux
//! `AF_VSOCK` loopback when available.

use std::io::{ErrorKind, Read, Write};
use std::net::{IpAddr, Shutdown, SocketAddr, TcpListener, TcpStream};
use std::os::fd::AsRawFd;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, RwLock};
use std::thread;
use std::time::{Duration, Instant};

use gate::{
    Decision, Destination, DialContext, Dialed, Dialer, DirectDialer, Policy, Proxy, Refusal,
    Request, Rule, Server, ServerEvent,
};
#[cfg(target_os = "linux")]
use gate::{Upstream, UpstreamScheme, vsock};

mod support;

const PATIENCE: Duration = Duration::from_secs(10);

/// Serializes exact process-wide fd/thread accounting tests against parallel
/// stress tests in this binary.
static PROCESS_LOCK: RwLock<()> = RwLock::new(());

fn open_fds() -> usize {
    support::open_fds()
}

fn thread_count() -> usize {
    support::thread_count(None)
}

/// Sets `SO_LINGER(on=1, linger=0)` so dropping the socket sends an immediate
/// TCP `RST` rather than a graceful `FIN`.
fn abort_on_drop(stream: &TcpStream) {
    let linger = libc::linger {
        l_onoff: 1,
        l_linger: 0,
    };
    // SAFETY: `SO_LINGER` takes a `libc::linger`.
    let rc = unsafe {
        libc::setsockopt(
            stream.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_LINGER,
            std::ptr::from_ref(&linger).cast(),
            size_of::<libc::linger>() as libc::socklen_t,
        )
    };
    assert_eq!(rc, 0);
}

fn small_buf(fd: std::os::fd::RawFd, opt: libc::c_int) {
    let size: libc::c_int = 16 * 1024;
    // SAFETY: `SO_RCVBUF`/`SO_SNDBUF` take a `c_int`.
    let _ = unsafe {
        libc::setsockopt(
            fd,
            libc::SOL_SOCKET,
            opt,
            std::ptr::from_ref(&size).cast(),
            size_of::<libc::c_int>() as libc::socklen_t,
        )
    };
}

/// Single-threaded non-blocking TCP echo server so the test harness itself
/// adds only 1 thread regardless of how many connections are open.
fn single_thread_tcp_echo(stop: Arc<AtomicBool>) -> (SocketAddr, thread::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    listener.set_nonblocking(true).unwrap();
    let handle = thread::spawn(move || {
        let mut conns: Vec<(TcpStream, Vec<u8>)> = Vec::new();
        let mut buf = [0u8; 8192];
        while !stop.load(Ordering::Relaxed) {
            while let Ok((stream, _)) = listener.accept() {
                let _ = stream.set_nonblocking(true);
                conns.push((stream, Vec::new()));
            }
            let mut progressed = false;
            conns.retain_mut(|(stream, out)| {
                loop {
                    match stream.read(&mut buf) {
                        Ok(0) => return false,
                        Ok(n) => {
                            out.extend_from_slice(&buf[..n]);
                            progressed = true;
                        }
                        Err(e) if e.kind() == ErrorKind::WouldBlock => break,
                        Err(_) => return false,
                    }
                }
                while !out.is_empty() {
                    match stream.write(out) {
                        Ok(0) => return false,
                        Ok(n) => {
                            out.drain(..n);
                            progressed = true;
                        }
                        Err(e) if e.kind() == ErrorKind::WouldBlock => break,
                        Err(_) => return false,
                    }
                }
                true
            });
            if !progressed {
                thread::sleep(Duration::from_millis(2));
            }
        }
    });
    (addr, handle)
}

fn open_http_tunnel(proxy: SocketAddr, dst: SocketAddr) -> TcpStream {
    let mut c = TcpStream::connect(proxy).unwrap();
    c.set_read_timeout(Some(PATIENCE)).unwrap();
    write!(c, "CONNECT {dst} HTTP/1.1\r\nHost: {dst}\r\n\r\n").unwrap();
    let mut head = Vec::new();
    let mut b = [0u8];
    while !head.ends_with(b"\r\n\r\n") {
        c.read_exact(&mut b).unwrap();
        head.push(b[0]);
    }
    assert!(
        head.starts_with(b"HTTP/1.1 200 "),
        "{}",
        String::from_utf8_lossy(&head)
    );
    c
}

fn open_socks5_tunnel(proxy: SocketAddr, dst: SocketAddr) -> TcpStream {
    let mut c = TcpStream::connect(proxy).unwrap();
    c.set_read_timeout(Some(PATIENCE)).unwrap();
    c.write_all(&[5, 1, 0]).unwrap();
    let mut chosen = [0u8; 2];
    c.read_exact(&mut chosen).unwrap();
    assert_eq!(chosen, [5, 0]);
    let IpAddr::V4(v4) = dst.ip() else {
        panic!("expected IPv4 dst");
    };
    let mut req = vec![5, 1, 0, 1];
    req.extend_from_slice(&v4.octets());
    req.extend_from_slice(&dst.port().to_be_bytes());
    c.write_all(&req).unwrap();
    let mut reply = [0u8; 10];
    c.read_exact(&mut reply).unwrap();
    assert_eq!(reply[..2], [5, 0]);
    c
}

/// Proves O(1) threads under 240 simultaneously active HTTP + SOCKS 5 tunnels
/// and zero leaked file descriptors after clean drain.
#[test]
fn o1_threads_under_high_fanout_and_zero_fd_leaks() {
    let _exclusive = PROCESS_LOCK.write().unwrap();
    let _ = support::raise_nofile_limit(4_096);
    let baseline_fds = open_fds();
    let baseline_threads = thread_count();

    let stop = Arc::new(AtomicBool::new(false));
    let (backend, srv) = single_thread_tcp_echo(Arc::clone(&stop));

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let proxy_addr = listener.local_addr().unwrap();
    let gate = Server::new(
        Proxy::new()
            .allow([Rule::from(Destination::try_from(backend).unwrap())])
            .max_connections(512)
            .request_limit(PATIENCE)
            .connect_limit(PATIENCE),
    )
    .serve(listener)
    .unwrap();

    let mut clients: Vec<TcpStream> = Vec::with_capacity(240);
    for i in 0..120 {
        let mut c = open_http_tunnel(proxy_addr, backend);
        let msg = format!("ht-{i:04}");
        c.write_all(msg.as_bytes()).unwrap();
        let mut echo = [0u8; 7];
        c.read_exact(&mut echo).unwrap();
        assert_eq!(&echo, msg.as_bytes());
        clients.push(c);
    }
    for i in 0..120 {
        let mut c = open_socks5_tunnel(proxy_addr, backend);
        let msg = format!("sk-{i:04}");
        c.write_all(msg.as_bytes()).unwrap();
        let mut echo = [0u8; 7];
        c.read_exact(&mut echo).unwrap();
        assert_eq!(&echo, msg.as_bytes());
        clients.push(c);
    }

    let peak_threads = thread_count();
    assert!(
        peak_threads.saturating_sub(baseline_threads) < 40,
        "expected O(1) threads for 240 open proxy tunnels, saw +{} (baseline {baseline_threads}, peak {peak_threads})",
        peak_threads.saturating_sub(baseline_threads)
    );
    assert_eq!(gate.stats().active, 240);

    for (i, c) in clients.iter_mut().enumerate() {
        let msg = format!("ok-{i:04}");
        c.write_all(msg.as_bytes()).unwrap();
        let mut echo = [0u8; 7];
        c.read_exact(&mut echo).unwrap();
        assert_eq!(&echo, msg.as_bytes());
    }

    drop(clients);
    let stats = gate.drain(Some(PATIENCE));
    assert_eq!(stats.active, 0);
    assert_eq!(stats.joined, 240);
    assert_eq!(stats.sent, 240 * 14);
    assert_eq!(stats.received, 240 * 14);

    stop.store(true, Ordering::Relaxed);
    srv.join().unwrap();

    let final_fds = open_fds();
    assert_eq!(
        final_fds,
        baseline_fds,
        "leaked {} file descriptors (baseline {baseline_fds}, final {final_fds})",
        final_fds.saturating_sub(baseline_fds)
    );
}

/// Blasts hard TCP `RST` resets during backpressured proxy transfers while
/// checksummed HTTP `CONNECT` and SOCKS 5 tunnels share the same `epoll` loop
/// and `splice(2)` pipe.
#[test]
fn rst_storms_during_backpressure_never_corrupt_proxy_tunnels() {
    let _shared = PROCESS_LOCK.read().unwrap();

    let backend = TcpListener::bind("127.0.0.1:0").unwrap();
    small_buf(backend.as_raw_fd(), libc::SO_RCVBUF);
    let backend_addr = backend.local_addr().unwrap();
    let stop_backend = Arc::new(AtomicBool::new(false));
    let stop_flag = Arc::clone(&stop_backend);
    backend.set_nonblocking(true).unwrap();
    let backend_handle = thread::spawn(move || {
        while !stop_flag.load(Ordering::Relaxed) {
            match backend.accept() {
                Ok((mut conn, _)) => {
                    let _ = conn.set_nonblocking(false);
                    small_buf(conn.as_raw_fd(), libc::SO_SNDBUF);
                    thread::spawn(move || {
                        let mut buf = [0u8; 8192];
                        while let Ok(n) = conn.read(&mut buf) {
                            if n == 0 {
                                break;
                            }
                            if conn.write_all(&buf[..n]).is_err() {
                                break;
                            }
                        }
                    });
                }
                Err(e) if e.kind() == ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(2));
                }
                Err(_) => break,
            }
        }
    });

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let proxy_addr = listener.local_addr().unwrap();
    let gate = Server::new(
        Proxy::new()
            .allow([Rule::from(Destination::try_from(backend_addr).unwrap())])
            .max_connections(64)
            .idle_limit(Duration::from_secs(3))
            .request_limit(PATIENCE)
            .connect_limit(PATIENCE),
    )
    .serve(listener)
    .unwrap();

    thread::scope(|scope| {
        // 4 threads blasting hard RSTs mid-handshake and mid-transfer.
        for t in 0..4 {
            scope.spawn(move || {
                let garbage = vec![0xAAu8; 64 * 1024];
                for i in 0..20 {
                    if let Ok(mut c) = TcpStream::connect(proxy_addr) {
                        abort_on_drop(&c);
                        let _ = c.set_nonblocking(true);
                        if (t + i) % 2 == 0 {
                            let req = format!("CONNECT {backend_addr} HTTP/1.1\r\n\r\n");
                            let _ = c.write(req.as_bytes());
                            let _ = c.write(&garbage);
                        } else {
                            let _ = c.write(&[5, 1, 0, 5, 1, 0, 1, 127, 0, 0, 1]);
                        }
                        // Drop immediately -> hard TCP RST.
                    }
                }
            });
        }
        // 4 threads running strict integrity-checked HTTP & SOCKS 5 tunnels.
        for worker in 0u8..4 {
            scope.spawn(move || {
                for iter in 0u8..10 {
                    let pattern = 0x20u8.wrapping_add(worker * 16 + iter);
                    let payload = vec![pattern; 96 * 1024];
                    let mut c = if iter % 2 == 0 {
                        open_http_tunnel(proxy_addr, backend_addr)
                    } else {
                        open_socks5_tunnel(proxy_addr, backend_addr)
                    };
                    let mut writer = c.try_clone().unwrap();
                    let sent = payload.clone();
                    let w = thread::spawn(move || {
                        writer.write_all(&sent).unwrap();
                        writer.shutdown(Shutdown::Write).unwrap();
                    });
                    let mut got = Vec::with_capacity(payload.len());
                    c.read_to_end(&mut got).unwrap();
                    w.join().unwrap();
                    assert_eq!(
                        got.len(),
                        payload.len(),
                        "length mismatch worker {worker} iter {iter}"
                    );
                    assert!(
                        got.iter().all(|&b| b == pattern),
                        "byte corruption on worker {worker} iter {iter}"
                    );
                }
            });
        }
    });

    let stats = gate.drain(Some(PATIENCE));
    assert_eq!(stats.active, 0);
    stop_backend.store(true, Ordering::Relaxed);
    backend_handle.join().unwrap();
}

/// Throws adversarial, smuggling, truncated, oversized, and 1-byte fragmented
/// HTTP and SOCKS 5 frames at a live authenticated `Gate` and verifies every
/// bad request is cleanly refused while valid fragmented pipelined requests
/// succeed intact.
#[test]
fn adversarial_http_and_socks_corpus_and_fragmented_reads() {
    let _shared = PROCESS_LOCK.read().unwrap();
    let stop = Arc::new(AtomicBool::new(false));
    let (backend, srv) = single_thread_tcp_echo(Arc::clone(&stop));

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let proxy_addr = listener.local_addr().unwrap();
    let gate = Server::new(
        Proxy::new()
            .allow([Rule::from(Destination::try_from(backend).unwrap())])
            .request_limit(Duration::from_millis(400))
            .connect_limit(PATIENCE),
    )
    .authenticator_fn(|u, p| (u == "u" && p == "p").then(|| u.to_owned()))
    .serve(listener)
    .unwrap();

    // 1. Adversarial raw byte payloads: every one must close promptly without crashing.
    let mut bad_payloads: Vec<Vec<u8>> = vec![
        b"".to_vec(),
        b"\r\n\r\n".to_vec(),
        b"CONNECT \xff:443 HTTP/1.1\r\n\r\n".to_vec(),
        b"CONNECT 127.1:80 HTTP/1.1\r\nProxy-Authorization: Basic dTpw\r\n\r\n".to_vec(),
        b"CONNECT 0177.0.0.1:80 HTTP/1.1\r\nProxy-Authorization: Basic dTpw\r\n\r\n".to_vec(),
        b"CONNECT 0x7f000001:80 HTTP/1.1\r\nProxy-Authorization: Basic dTpw\r\n\r\n".to_vec(),
        b"GET http://127.0.0.1/a\nHost:evil HTTP/1.1\r\nProxy-Authorization: Basic dTpw\r\n\r\n"
            .to_vec(),
        b"GET http://127.0.0.1/ HTTP/1.1\r\n Folded: bad\r\n\r\n".to_vec(),
        b"CONNECT 127.0.0.1:80 HTTP/1.1\r\nX-Nul: a\0b\r\n\r\n".to_vec(),
        b"CONNECT 127.0.0.1:80 HTTP/1.1\r\nProxy-Authorization: Basic dTpw\r\nProxy-Authorization: Basic dTpw\r\n\r\n".to_vec(),
        // Corrupt / truncated SOCKS 5 frames.
        vec![5],
        vec![5, 0],
        vec![5, 1, 0],
        vec![5, 1, 2, 2, 1, b'u', 1, b'p'], // bad RFC 1929 version 2
        vec![5, 1, 2, 1, 1, 0xff, 1, b'p'], // invalid UTF-8 username
        vec![5, 1, 2, 1, 1, b'u', 1, b'x'], // wrong password
        vec![5, 1, 2, 1, 1, b'u', 1, b'p', 5, 1, 0, 9, 0, 0], // unknown ATYP 9
        vec![5, 1, 2, 1, 1, b'u', 1, b'p', 5, 1, 0, 1, 127, 0, 0, 1, 0, 0], // port 0
        vec![5, 1, 2, 1, 1, b'u', 1, b'p', 4, 1, 0, 1, 127, 0, 0, 1, 0, 80], // wrong version 4
    ];
    // Oversized 8193-byte HTTP head.
    let mut oversized = format!("CONNECT {backend} HTTP/1.1\r\nX-Pad: ").into_bytes();
    oversized.resize(8193 - 4, b'a');
    oversized.extend_from_slice(b"\r\n\r\n");
    assert_eq!(oversized.len(), 8193);
    bad_payloads.push(oversized);

    for payload in &bad_payloads {
        let mut c = TcpStream::connect(proxy_addr).unwrap();
        c.set_read_timeout(Some(PATIENCE)).unwrap();
        let _ = c.write_all(payload);
        let _ = c.shutdown(Shutdown::Write);
        let mut resp = Vec::new();
        let _ = c.read_to_end(&mut resp);
    }

    // 2. 1-byte fragmented HTTP CONNECT + pipelined payload (Basic `u:p` -> `dTpw`).
    let mut c = TcpStream::connect(proxy_addr).unwrap();
    c.set_read_timeout(Some(PATIENCE)).unwrap();
    let req = format!("CONNECT {backend} HTTP/1.1\r\nProxy-Authorization: Basic dTpw\r\n\r\nFRAG!");
    for byte in req.as_bytes() {
        c.write_all(&[*byte]).unwrap();
    }
    let mut head = Vec::new();
    let mut b = [0u8];
    while !head.ends_with(b"\r\n\r\n") {
        c.read_exact(&mut b).unwrap();
        head.push(b[0]);
    }
    assert!(head.starts_with(b"HTTP/1.1 200 "));
    let mut echo = [0u8; 5];
    c.read_exact(&mut echo).unwrap();
    assert_eq!(&echo, b"FRAG!");
    drop(c);

    // 3. 1-byte fragmented SOCKS 5 RFC 1929 auth + CONNECT + pipelined payload.
    let mut c = TcpStream::connect(proxy_addr).unwrap();
    c.set_read_timeout(Some(PATIENCE)).unwrap();
    for byte in [5u8, 1, 2] {
        c.write_all(&[byte]).unwrap();
    }
    let mut chosen = [0u8; 2];
    c.read_exact(&mut chosen).unwrap();
    assert_eq!(chosen, [5, 2]);
    let IpAddr::V4(v4) = backend.ip() else {
        unreachable!();
    };
    let mut rest = vec![1, 1, b'u', 1, b'p', 5, 1, 0, 1];
    rest.extend_from_slice(&v4.octets());
    rest.extend_from_slice(&backend.port().to_be_bytes());
    rest.extend_from_slice(b"SOCK!");
    for byte in rest {
        c.write_all(&[byte]).unwrap();
    }
    let mut auth_ans = [0u8; 2];
    c.read_exact(&mut auth_ans).unwrap();
    assert_eq!(auth_ans, [1, 0]);
    let mut reply = [0u8; 10];
    c.read_exact(&mut reply).unwrap();
    assert_eq!(reply[..2], [5, 0]);
    let mut echo = [0u8; 5];
    c.read_exact(&mut echo).unwrap();
    assert_eq!(&echo, b"SOCK!");
    drop(c);

    let stats = gate.drain(Some(PATIENCE));
    assert_eq!(stats.active, 0);
    assert_eq!(stats.joined, 2);
    stop.store(true, Ordering::Relaxed);
    srv.join().unwrap();
}

/// Panics inside `Authenticator`, `Policy::decide`, `Policy::check_resolved`,
/// `Dialer::dial`, and `on_report` never leak connection slots, never wedge
/// `max_connections`, and emit `ServerEvent::DecisionPanicked` for hook panics.
#[test]
fn panicking_hooks_never_leak_slots_or_hang() {
    support::silence_expected_panics();
    let _shared = PROCESS_LOCK.read().unwrap();
    let stop = Arc::new(AtomicBool::new(false));
    let (backend, srv) = single_thread_tcp_echo(Arc::clone(&stop));

    struct ChaosPolicy;
    impl Policy for ChaosPolicy {
        fn decide(&self, req: &Request<'_>) -> Decision {
            if req.destination.host() == "panic-decide.test" {
                panic!("{}boom in Policy::decide", support::EXPECTED_PANIC_PREFIX);
            }
            Decision::Defer
        }

        fn check_resolved(&self, req: &Request<'_>, _ip: IpAddr) -> Option<bool> {
            if req.destination.host() == "localhost" {
                panic!(
                    "{}boom in Policy::check_resolved",
                    support::EXPECTED_PANIC_PREFIX
                );
            }
            None
        }
    }

    struct ChaosDialer;
    impl Dialer for ChaosDialer {
        fn dial(&self, ctx: &DialContext<'_>) -> Result<Dialed, Refusal> {
            if ctx.request.destination.host() == "panic-dial.test" {
                panic!("{}boom in Dialer::dial", support::EXPECTED_PANIC_PREFIX);
            }
            DirectDialer.dial(ctx)
        }
    }

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let proxy_addr = listener.local_addr().unwrap();
    let panicked = Arc::new(AtomicUsize::new(0));
    let panicked_ev = Arc::clone(&panicked);
    let gate = Server::new(
        Proxy::new()
            .allow([
                Rule::from(Destination::try_from(backend).unwrap()),
                Rule::name("localhost", backend.port()).unwrap(),
                Rule::name("panic-dial.test", backend.port()).unwrap(),
            ])
            .max_connections(3)
            .request_limit(PATIENCE)
            .connect_limit(PATIENCE),
    )
    .authenticator_fn(|u, p| {
        if u == "panic-auth" {
            panic!("{}boom in Authenticator", support::EXPECTED_PANIC_PREFIX);
        }
        (u == "ok" && p == "ok").then(|| u.to_owned())
    })
    .policy(ChaosPolicy)
    .dialer(ChaosDialer)
    .on_report(|_| panic!("{}boom in on_report", support::EXPECTED_PANIC_PREFIX))
    .on_server_event(move |ev| {
        if matches!(ev, ServerEvent::DecisionPanicked { .. }) {
            panicked_ev.fetch_add(1, Ordering::Relaxed);
        }
    })
    .serve(listener)
    .unwrap();

    // Trigger 12 panics across all 4 decision hooks (4x max_connections = 3!).
    let triggers = [
        // Basic `panic-auth:x` -> `cGFuaWMtYXV0aDp4`
        format!(
            "CONNECT {backend} HTTP/1.1\r\nProxy-Authorization: Basic cGFuaWMtYXV0aDp4\r\n\r\n"
        ),
        // Basic `ok:ok` -> `b2s6b2s=`
        format!(
            "CONNECT panic-decide.test:{} HTTP/1.1\r\nProxy-Authorization: Basic b2s6b2s=\r\n\r\n",
            backend.port()
        ),
        format!(
            "CONNECT localhost:{} HTTP/1.1\r\nProxy-Authorization: Basic b2s6b2s=\r\n\r\n",
            backend.port()
        ),
        format!(
            "CONNECT panic-dial.test:{} HTTP/1.1\r\nProxy-Authorization: Basic b2s6b2s=\r\n\r\n",
            backend.port()
        ),
    ];
    for _round in 0..3 {
        for req in &triggers {
            let mut c = TcpStream::connect(proxy_addr).unwrap();
            c.set_read_timeout(Some(PATIENCE)).unwrap();
            let _ = c.write_all(req.as_bytes());
            let mut sink = Vec::new();
            let _ = c.read_to_end(&mut sink);
        }
    }

    // All 3 connection slots must still be completely usable concurrently!
    let mut alive = Vec::new();
    for _ in 0..3 {
        let mut c = TcpStream::connect(proxy_addr).unwrap();
        c.set_read_timeout(Some(PATIENCE)).unwrap();
        write!(
            c,
            "CONNECT {backend} HTTP/1.1\r\nProxy-Authorization: Basic b2s6b2s=\r\n\r\n"
        )
        .unwrap();
        let mut head = Vec::new();
        let mut b = [0u8];
        while !head.ends_with(b"\r\n\r\n") {
            c.read_exact(&mut b).unwrap();
            head.push(b[0]);
        }
        assert!(head.starts_with(b"HTTP/1.1 200 "));
        c.write_all(b"good").unwrap();
        let mut echo = [0u8; 4];
        c.read_exact(&mut echo).unwrap();
        assert_eq!(&echo, b"good");
        alive.push(c);
    }
    drop(alive);

    let stats = gate.drain(Some(PATIENCE));
    assert_eq!(stats.active, 0);
    assert_eq!(stats.joined, 3);
    assert_eq!(panicked.load(Ordering::Relaxed), 12);
    stop.store(true, Ordering::Relaxed);
    srv.join().unwrap();
}

/// Continuously hammers live rule replacement, `Handle::close`, `Handle::stats`,
/// and repeated `Drop`/`drain` cycles under concurrent HTTP & SOCKS 5 fire.
#[test]
fn concurrent_rule_reloads_handle_close_and_drop_drain_under_fire() {
    let _shared = PROCESS_LOCK.read().unwrap();
    let stop = Arc::new(AtomicBool::new(false));
    let (backend, srv) = single_thread_tcp_echo(Arc::clone(&stop));
    let allow_rule = Rule::from(Destination::try_from(backend).unwrap());

    for round in 0..8 {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let proxy_addr = listener.local_addr().unwrap();
        let gate = Server::new(
            Proxy::new()
                .allow([allow_rule.clone()])
                .max_connections(32)
                .idle_limit(Duration::from_secs(5))
                .request_limit(Duration::from_millis(500))
                .connect_limit(Duration::from_millis(500)),
        )
        .serve(listener)
        .unwrap();
        let handle = gate.handle();

        let fire_stop = Arc::new(AtomicBool::new(false));
        let mut workers = Vec::new();
        // Traffic threads.
        for t in 0..3 {
            let fire_stop = Arc::clone(&fire_stop);
            workers.push(thread::spawn(move || {
                while !fire_stop.load(Ordering::Relaxed) {
                    if let Ok(mut c) =
                        TcpStream::connect_timeout(&proxy_addr, Duration::from_millis(50))
                    {
                        let _ = c.set_read_timeout(Some(Duration::from_millis(50)));
                        let _ = c.set_write_timeout(Some(Duration::from_millis(50)));
                        if t % 2 == 0 {
                            let _ = write!(c, "CONNECT {backend} HTTP/1.1\r\n\r\nping");
                        } else {
                            let _ = c.write_all(&[5, 1, 0]);
                        }
                        let mut buf = [0u8; 64];
                        let _ = c.read(&mut buf);
                    }
                }
            }));
        }
        // Control thread hammering rules(), stats(), and close().
        let ctl_stop = Arc::clone(&fire_stop);
        let ctl_handle = handle.clone();
        let ctl_rule = allow_rule.clone();
        workers.push(thread::spawn(move || {
            let mut n = 0u64;
            while !ctl_stop.load(Ordering::Relaxed) {
                n += 1;
                if n.is_multiple_of(2) {
                    ctl_handle.rules(vec![ctl_rule.clone()], vec![]);
                } else {
                    ctl_handle.rules(vec![], vec![ctl_rule.clone()]);
                }
                let s = ctl_handle.stats();
                if s.accepted > 0 {
                    ctl_handle.close(s.accepted);
                }
                thread::yield_now();
            }
        }));

        thread::sleep(Duration::from_millis(25));
        let started = Instant::now();
        if round % 2 == 0 {
            drop(gate);
        } else {
            let _ = gate.drain(Some(Duration::from_millis(40)));
        }
        assert!(started.elapsed() < PATIENCE, "round {round} hung on stop");

        fire_stop.store(true, Ordering::Relaxed);
        for w in workers {
            w.join().unwrap();
        }
    }

    stop.store(true, Ordering::Relaxed);
    srv.join().unwrap();
}

/// Tests `VsockListener` and `+vsock://` upstream proxies over Linux
/// `AF_VSOCK` loopback (`CID_LOCAL`) when supported by the host kernel.
/// Fails when `REQUIRE_VSOCK` is set and loopback vsock is unavailable.
#[cfg(target_os = "linux")]
#[test]
fn vsock_loopback_listener_and_upstream_if_available() {
    let _shared = PROCESS_LOCK.read().unwrap();
    let require_vsock = std::env::var_os("REQUIRE_VSOCK").is_some();
    let outer_listener =
        match vsock::VsockListener::bind(vsock::Addr::new(vsock::CID_LOCAL, vsock::PORT_ANY)) {
            Ok(l) => l,
            Err(err) if require_vsock => {
                panic!("vsock_loopback is required when REQUIRE_VSOCK is set: {err}");
            }
            Err(_) => return,
        };
    let outer_addr = outer_listener.local_addr().unwrap();
    // Verify loopback dial actually works (kernel may allow bind without `vsock_loopback`).
    if let Err(err) = vsock::VsockStream::connect_timeout(outer_addr, Duration::from_millis(200)) {
        if require_vsock {
            panic!("vsock_loopback is required when REQUIRE_VSOCK is set: {err}");
        }
        return;
    }

    let stop = Arc::new(AtomicBool::new(false));
    let (backend, srv) = single_thread_tcp_echo(Arc::clone(&stop));
    let rule = Rule::from(Destination::try_from(backend).unwrap());

    let outer_gate = Server::new(Proxy::new().allow([rule.clone()]))
        .serve(outer_listener)
        .unwrap();

    // Inner TCP gate forwarding over `http+vsock://` AND `socks5h+vsock://`.
    for scheme in [UpstreamScheme::Http, UpstreamScheme::Socks5h] {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let proxy_addr = listener.local_addr().unwrap();
        let upstream = Upstream::vsock(scheme, outer_addr).unwrap();
        let inner = Server::new(
            Proxy::new()
                .allow([rule.clone()])
                .through(upstream)
                .request_limit(PATIENCE)
                .connect_limit(PATIENCE),
        )
        .serve(listener)
        .unwrap();

        let mut c = open_http_tunnel(proxy_addr, backend);
        c.write_all(b"vsock-ok").unwrap();
        let mut echo = [0u8; 8];
        c.read_exact(&mut echo).unwrap();
        assert_eq!(&echo, b"vsock-ok");
        drop(c);
        assert_eq!(inner.drain(Some(PATIENCE)).joined, 1);
    }

    assert_eq!(outer_gate.drain(Some(PATIENCE)).active, 0);
    stop.store(true, Ordering::Relaxed);
    srv.join().unwrap();
}
