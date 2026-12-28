//! Release-mode end-to-end throughput, handshake/ruleset latency, and resource
//! footprint benchmarks.
//!
//! Run with:
//! `cargo test --release --all-features --test bench -- --ignored --nocapture --test-threads=1`

use std::fs;
use std::io::{ErrorKind, Read, Write};
use std::net::{IpAddr, Shutdown, SocketAddr, TcpListener, TcpStream};
use std::os::fd::FromRawFd;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use gate::{Destination, Proxy, Rule, RuleSet, Server, Verdict};

fn rss_kib(pid: &str) -> u64 {
    let status = fs::read_to_string(format!("/proc/{pid}/status")).unwrap();
    for line in status.lines() {
        if let Some(rest) = line.strip_prefix("VmRSS:") {
            return rest
                .split_whitespace()
                .next()
                .and_then(|n| n.parse().ok())
                .unwrap_or(0);
        }
    }
    0
}

fn threads_of(pid: &str) -> usize {
    let status = fs::read_to_string(format!("/proc/{pid}/status")).unwrap();
    for line in status.lines() {
        if let Some(rest) = line.strip_prefix("Threads:") {
            return rest.trim().parse().unwrap_or(0);
        }
    }
    0
}

fn bind_reuseport_v4(port: u16) -> TcpListener {
    // SAFETY: standard Linux IPv4 socket/setsockopt/bind/listen setup.
    unsafe {
        let fd = libc::socket(libc::AF_INET, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0);
        assert!(fd >= 0);
        let one: libc::c_int = 1;
        assert_eq!(
            libc::setsockopt(
                fd,
                libc::SOL_SOCKET,
                libc::SO_REUSEADDR,
                std::ptr::from_ref(&one).cast(),
                size_of::<libc::c_int>() as libc::socklen_t,
            ),
            0
        );
        assert_eq!(
            libc::setsockopt(
                fd,
                libc::SOL_SOCKET,
                libc::SO_REUSEPORT,
                std::ptr::from_ref(&one).cast(),
                size_of::<libc::c_int>() as libc::socklen_t,
            ),
            0
        );
        let sa = libc::sockaddr_in {
            sin_family: libc::AF_INET as libc::sa_family_t,
            sin_port: port.to_be(),
            sin_addr: libc::in_addr {
                s_addr: u32::from_ne_bytes([127, 0, 0, 1]),
            },
            sin_zero: [0; 8],
        };
        assert_eq!(
            libc::bind(
                fd,
                std::ptr::from_ref(&sa).cast(),
                size_of::<libc::sockaddr_in>() as libc::socklen_t,
            ),
            0
        );
        assert_eq!(libc::listen(fd, 1024), 0);
        TcpListener::from_raw_fd(fd)
    }
}

fn tcp_sink_server() -> (SocketAddr, Arc<AtomicU64>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let total = Arc::new(AtomicU64::new(0));
    let total_bg = Arc::clone(&total);
    thread::spawn(move || {
        for stream in listener.incoming().flatten() {
            let total_bg = Arc::clone(&total_bg);
            thread::spawn(move || {
                let mut stream = stream;
                let mut buf = vec![0u8; 256 * 1024];
                loop {
                    match stream.read(&mut buf) {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            total_bg.fetch_add(n as u64, Ordering::Relaxed);
                        }
                    }
                }
                let _ = stream.write_all(b"OK");
            });
        }
    });
    (addr, total)
}

fn open_http_connect(proxy: SocketAddr, dst: SocketAddr) -> TcpStream {
    let mut c = TcpStream::connect(proxy).unwrap();
    write!(c, "CONNECT {dst} HTTP/1.1\r\nHost: {dst}\r\n\r\n").unwrap();
    let mut head = Vec::new();
    let mut b = [0u8];
    while !head.ends_with(b"\r\n\r\n") {
        c.read_exact(&mut b).unwrap();
        head.push(b[0]);
    }
    assert!(head.starts_with(b"HTTP/1.1 200 "));
    c
}

fn open_socks5_connect(proxy: SocketAddr, dst: SocketAddr) -> TcpStream {
    let mut c = TcpStream::connect(proxy).unwrap();
    c.write_all(&[5, 1, 0]).unwrap();
    let mut chosen = [0u8; 2];
    c.read_exact(&mut chosen).unwrap();
    assert_eq!(chosen, [5, 0]);
    let IpAddr::V4(v4) = dst.ip() else {
        panic!("expected IPv4");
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

fn stream_bulk(mut client: TcpStream, total_bytes: u64, chunk: &[u8]) {
    let mut left = total_bytes;
    while left > 0 {
        let n = (left as usize).min(chunk.len());
        client.write_all(&chunk[..n]).unwrap();
        left -= n as u64;
    }
    client.shutdown(Shutdown::Write).unwrap();
    let mut ack = [0u8; 2];
    client.read_exact(&mut ack).unwrap();
    assert_eq!(&ack, b"OK");
}

/// Measures single-stream HTTP `CONNECT`, single-stream SOCKS 5, and 4-worker
/// `SO_REUSEPORT` bulk throughput through `gate`'s `epoll` + `splice(2)` loop.
#[test]
#[ignore]
fn bench_http_and_socks5_bulk_throughput() {
    let (sink, _) = tcp_sink_server();
    let chunk = vec![0x5Au8; 256 * 1024];
    let allow = [Rule::from(Destination::try_from(sink).unwrap())];

    // 1. Single-stream 512 MiB through HTTP CONNECT.
    let bytes_single: u64 = 512 * 1024 * 1024;
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let gate = Server::new(Proxy::new().allow(allow.clone()))
        .serve(listener)
        .unwrap();

    let started = Instant::now();
    stream_bulk(open_http_connect(addr, sink), bytes_single, &chunk);
    let elapsed = started.elapsed();
    let gib_s = (bytes_single as f64 / (1024.0 * 1024.0 * 1024.0)) / elapsed.as_secs_f64();
    println!(
        "[bench] HTTP CONNECT 1-stream splice: 512 MiB in {:.3}s => {:.2} GiB/s ({:.1} Gbps)",
        elapsed.as_secs_f64(),
        gib_s,
        gib_s * 8.589_934_592
    );

    // 2. Single-stream 512 MiB through SOCKS 5 on the same Gate.
    let started = Instant::now();
    stream_bulk(open_socks5_connect(addr, sink), bytes_single, &chunk);
    let elapsed = started.elapsed();
    let gib_s = (bytes_single as f64 / (1024.0 * 1024.0 * 1024.0)) / elapsed.as_secs_f64();
    println!(
        "[bench] SOCKS 5 1-stream splice: 512 MiB in {:.3}s => {:.2} GiB/s ({:.1} Gbps)",
        elapsed.as_secs_f64(),
        gib_s,
        gib_s * 8.589_934_592
    );
    let stats = gate.drain(Some(Duration::from_secs(5)));
    assert_eq!(stats.sent, bytes_single * 2);

    // 3. 4 parallel streams x 256 MiB (1 GiB total) across 4 SO_REUSEPORT workers.
    let first = bind_reuseport_v4(0);
    let multi_addr = first.local_addr().unwrap();
    let mut listeners = vec![first];
    for _ in 1..4 {
        listeners.push(bind_reuseport_v4(multi_addr.port()));
    }
    let gates: Vec<_> = listeners
        .into_iter()
        .map(|l| {
            Server::new(Proxy::new().allow(allow.clone()))
                .serve(l)
                .unwrap()
        })
        .collect();

    let per_stream: u64 = 256 * 1024 * 1024;
    let total_bytes = per_stream * 4;
    let started = Instant::now();
    thread::scope(|scope| {
        for _ in 0..4 {
            let chunk = &chunk;
            scope.spawn(move || {
                stream_bulk(open_http_connect(multi_addr, sink), per_stream, chunk);
            });
        }
    });
    let elapsed = started.elapsed();
    let gib_s = (total_bytes as f64 / (1024.0 * 1024.0 * 1024.0)) / elapsed.as_secs_f64();
    println!(
        "[bench] HTTP CONNECT 4-worker SO_REUSEPORT: 1.00 GiB in {:.3}s => {:.2} GiB/s ({:.1} Gbps)",
        elapsed.as_secs_f64(),
        gib_s,
        gib_s * 8.589_934_592
    );
    let sent: u64 = gates
        .into_iter()
        .map(|g| g.drain(Some(Duration::from_secs(5))).sent)
        .sum();
    assert_eq!(sent, total_bytes);
}

/// Measures pure `RuleSet::check` throughput and end-to-end handshake latency
/// (p50/p95/p99) for a 5-rule vs 10,000-rule indexed `RuleSet`.
#[test]
#[ignore]
fn bench_handshake_and_ruleset_latency() {
    // 1. Pure RuleSet::check throughput on 10,000 rules.
    let mut large_rules = Vec::with_capacity(10_000);
    for i in 0..5_000u32 {
        large_rules.push(Rule::name(&format!("svc-{i}.example.test"), 443).unwrap());
        large_rules.push(Rule::subdomain(&format!("tenant-{i}.internal.test"), 8000).unwrap());
    }
    let set = RuleSet::new(
        large_rules.clone(),
        vec![Rule::name("blocked.example.test", 443).unwrap()],
    );
    let lookups = 200_000u32;
    let started = Instant::now();
    let mut hits = 0u32;
    for i in 0..lookups {
        let host = match i % 4 {
            0 => "svc-4999.example.test",
            1 => "api.v2.tenant-2500.internal.test",
            2 => "blocked.example.test",
            _ => "unknown.other.test",
        };
        let port = if i % 4 == 1 { 8000 } else { 443 };
        if set.check(host, port) == Verdict::Allowed {
            hits += 1;
        }
    }
    let elapsed = started.elapsed();
    assert_eq!(hits, lookups / 2);
    println!(
        "[bench] RuleSet::check (10,000 rules): {lookups} lookups in {:.3}ms => {:.2}M lookups/s",
        elapsed.as_secs_f64() * 1000.0,
        (lookups as f64 / elapsed.as_secs_f64()) / 1_000_000.0
    );

    // 2. End-to-end HTTP CONNECT + 1-byte echo latency: 5 rules vs 10,000 rules.
    let backend = TcpListener::bind("127.0.0.1:0").unwrap();
    let to = backend.local_addr().unwrap();
    let stop = Arc::new(AtomicBool::new(false));
    let stop_bg = Arc::clone(&stop);
    backend.set_nonblocking(true).unwrap();
    let srv = thread::spawn(move || {
        while !stop_bg.load(Ordering::Relaxed) {
            match backend.accept() {
                Ok((mut c, _)) => {
                    let _ = c.set_nonblocking(false);
                    let mut b = [0u8; 1];
                    if c.read_exact(&mut b).is_ok() {
                        let _ = c.write_all(&b);
                    }
                }
                Err(e) if e.kind() == ErrorKind::WouldBlock => thread::yield_now(),
                Err(_) => break,
            }
        }
    });

    let target_rule = Rule::from(Destination::try_from(to).unwrap());
    let mut small = vec![target_rule.clone()];
    for i in 0..4 {
        small.push(Rule::name(&format!("s{i}.example.test"), 443).unwrap());
    }
    let mut big = large_rules;
    big.push(target_rule);

    for (label, rules) in [("5 rules", small), ("10,001 rules", big)] {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let gate = Server::new(Proxy::new().allow(rules).max_connections(128))
            .serve(listener)
            .unwrap();

        let samples = 300usize;
        let mut times = Vec::with_capacity(samples);
        for _ in 0..samples {
            let t0 = Instant::now();
            let mut c = open_http_connect(addr, to);
            c.write_all(b"x").unwrap();
            let mut b = [0u8; 1];
            c.read_exact(&mut b).unwrap();
            assert_eq!(b[0], b'x');
            times.push(t0.elapsed());
        }
        times.sort();
        let p50 = times[samples / 2].as_micros();
        let p95 = times[(samples * 95) / 100].as_micros();
        let p99 = times[(samples * 99) / 100].as_micros();
        println!(
            "[bench] HTTP CONNECT handshake latency ({label}): p50={p50}us p95={p95}us p99={p99}us"
        );
        assert_eq!(
            gate.drain(Some(Duration::from_secs(5))).joined,
            samples as u64
        );
    }

    stop.store(true, Ordering::Relaxed);
    srv.join().unwrap();
}

fn raise_nofile_limit(desired: u64) -> u64 {
    let mut lim = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: `getrlimit` writes into `lim`.
    if unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut lim) } != 0 {
        return 1024;
    }
    let target = desired.min(lim.rlim_max);
    if target > lim.rlim_cur {
        lim.rlim_cur = target;
        // SAFETY: `setrlimit` reads `lim` with `rlim_cur <= rlim_max`.
        let _ = unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &lim) };
        let _ = unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut lim) };
    }
    lim.rlim_cur
}

/// Holds up to 500 concurrent HTTP + SOCKS 5 tunnels (bounded by process
/// `RLIMIT_NOFILE`) and reports thread and RSS footprint.
#[test]
#[ignore]
fn bench_high_fanout_footprint() {
    let nofile = raise_nofile_limit(8_192);
    // Each tunnel in one process uses 4 fds (client, proxy-in, proxy-out, backend).
    let avail = nofile.saturating_sub(128) as usize;
    let total = 500usize.min(avail / 4);
    let http_n = total / 2;
    let socks_n = total - http_n;

    let rss_before = rss_kib("self");
    let threads_before = threads_of("self");

    let stop = Arc::new(AtomicBool::new(false));
    let backend = TcpListener::bind("127.0.0.1:0").unwrap();
    let to = backend.local_addr().unwrap();
    backend.set_nonblocking(true).unwrap();
    let stop_bg = Arc::clone(&stop);
    let srv = thread::spawn(move || {
        let mut conns: Vec<TcpStream> = Vec::new();
        let mut buf = [0u8; 64];
        while !stop_bg.load(Ordering::Relaxed) {
            while let Ok((c, _)) = backend.accept() {
                let _ = c.set_nonblocking(true);
                conns.push(c);
            }
            let mut busy = false;
            conns.retain_mut(|c| match c.read(&mut buf) {
                Ok(0) => false,
                Ok(n) => {
                    busy = true;
                    c.write_all(&buf[..n]).is_ok()
                }
                Err(e) if e.kind() == ErrorKind::WouldBlock => true,
                Err(_) => false,
            });
            if !busy {
                thread::sleep(Duration::from_millis(2));
            }
        }
    });

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let gate = Server::new(
        Proxy::new()
            .allow([Rule::from(Destination::try_from(to).unwrap())])
            .max_connections(total + 64),
    )
    .serve(listener)
    .unwrap();

    let mut clients = Vec::with_capacity(total);
    for _ in 0..http_n {
        let mut c = open_http_connect(addr, to);
        c.write_all(b"hi").unwrap();
        let mut b = [0u8; 2];
        c.read_exact(&mut b).unwrap();
        clients.push(c);
    }
    for _ in 0..socks_n {
        let mut c = open_socks5_connect(addr, to);
        c.write_all(b"hi").unwrap();
        let mut b = [0u8; 2];
        c.read_exact(&mut b).unwrap();
        clients.push(c);
    }

    let rss_peak = rss_kib("self");
    let threads_peak = threads_of("self");
    let rss_delta = rss_peak.saturating_sub(rss_before);
    println!(
        "[bench] High fan-out ({http_n} HTTP + {socks_n} SOCKS 5 = {total} open): +{} threads, +{} KiB RSS (~{:.1} KiB/conn)",
        threads_peak.saturating_sub(threads_before),
        rss_delta,
        rss_delta as f64 / total as f64
    );
    assert_eq!(gate.stats().active, total);

    drop(clients);
    let stats = gate.drain(Some(Duration::from_secs(5)));
    assert_eq!(stats.active, 0);
    stop.store(true, Ordering::Relaxed);
    srv.join().unwrap();
}

/// Benchmarks the real `gate` CLI binary end-to-end (`-q`, `-w 4`) on a
/// 512 MiB HTTP `CONNECT` stream and reports the `gate` process's own RSS and
/// thread count.
#[cfg(feature = "command")]
#[test]
#[ignore]
fn bench_cli_e2e_throughput() {
    use std::process::{Command, Stdio};

    let (sink, _) = tcp_sink_server();
    let probe = TcpListener::bind("127.0.0.1:0").unwrap();
    let listen = probe.local_addr().unwrap();
    drop(probe);

    let mut child = Command::new(env!("CARGO_BIN_EXE_gate"))
        .args([
            "-q".to_owned(),
            "-l".to_owned(),
            listen.to_string(),
            "-w".to_owned(),
            "4".to_owned(),
            "-a".to_owned(),
            format!(r#"["{sink}"]"#),
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();

    let client = loop {
        match TcpStream::connect(listen) {
            Ok(mut c) => {
                write!(c, "CONNECT {sink} HTTP/1.1\r\nHost: {sink}\r\n\r\n").unwrap();
                let mut head = Vec::new();
                let mut b = [0u8];
                while !head.ends_with(b"\r\n\r\n") {
                    c.read_exact(&mut b).unwrap();
                    head.push(b[0]);
                }
                assert!(head.starts_with(b"HTTP/1.1 200 "));
                break c;
            }
            Err(_) => thread::sleep(Duration::from_millis(10)),
        }
    };

    let bytes: u64 = 512 * 1024 * 1024;
    let chunk = vec![0x77u8; 256 * 1024];
    let started = Instant::now();
    stream_bulk(client, bytes, &chunk);
    let elapsed = started.elapsed();

    let pid = child.id().to_string();
    let rss = rss_kib(&pid);
    let threads = threads_of(&pid);
    let gib_s = (bytes as f64 / (1024.0 * 1024.0 * 1024.0)) / elapsed.as_secs_f64();
    println!(
        "[bench] gate CLI E2E (-q, -w 4): 512 MiB in {:.3}s => {:.2} GiB/s | gate RSS={} KiB, threads={}",
        elapsed.as_secs_f64(),
        gib_s,
        rss,
        threads
    );

    let _ = child.kill();
    let _ = child.wait();
}
