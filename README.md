# relay

Connect each connection accepted on a socket to its destination, or refuse it, and copy the bytes both ways.

## Scope

- Serve a listening TCP socket it is given, in whatever network that socket lives, as an HTTP proxy. A client asks to connect to a destination with `CONNECT host:port`, which is what a program sends when `HTTPS_PROXY` names the proxy. Or it asks for a page over plain HTTP by the address of the page, as in `GET http://example.com/`, which is what a program sends when `HTTP_PROXY` names the proxy.
- Serve clients of SOCKS 5 on the same socket, which the first byte of a connection tells from the others. A client asks to connect to a destination, by its name or by its address, and is judged by the same list.
- Pass a request for a page on to the server of the page, as a server takes it: with the path in the place of the address, with the host that the address names, whatever the client wrote for one, and without the headers that were for the proxy. That server answers the client itself, and closes: a connection carries one such request.
- Let a connection through when its host and port are on the caller's list. An entry of the list is a name, every name under a name, an address, or every host, each with one port or with every port.
- Look names up on its own side, so the client needs no name service.
- Reach an address on this machine or on a private network only when the list holds that address itself, so that a listed name cannot be pointed at a local service.
- Copy the bytes both ways as they are, until both sides have finished sending or one of them breaks, or until neither has sent anything for as long as the caller allows.
- Serve no more connections at the same time than the caller allows. The clients that come meanwhile wait.
- Refuse everything else, with the answer that SOCKS has for it, or with an HTTP status: 403 for a destination that is not allowed, 502 for one that cannot be reached, 405 for a request that names no destination, and 400 for a request it cannot read or that does not come in time.
- Tell the caller what happens to each connection: it was let through, it was refused and why, it ended and how many bytes it carried each way.
- Go out through another HTTP proxy when it is told of one, for a host that reaches nothing by itself: each destination that the list lets through is asked of that proxy, which looks its name up and connects to it.
- Take a new list while it serves. What is asked for afterwards is judged by it, and a connection that was let through before goes on.
- Stop when the caller drops it: the listening socket closes and every connection ends.

It is built on the `port-forward` crate, which serves the socket and copies the bytes. The relay adds what a proxy is: it reads the request, decides with the list, connects, answers and reports.

## What it does not do

- Read what a connection carries, beyond the head of a request for a page. Encryption stays between the client and its destination.
- Carry UDP, or the traffic of a program that does not use a proxy.
- Say who it is to the proxy that it goes out through, or go out through one that speaks SOCKS.
- Check which address a name leads to when it goes out through another proxy, which is the one that looks the name up. An address that a client asks for as such is still checked.
- Ask a client of SOCKS who it is, listen for a connection on its behalf, or speak an earlier version of SOCKS.

## What it must not know

Sandboxes, agents, or anything of a project that uses it. A caller gives it a listening socket and a list. Where the socket lives and who connects to it is the caller's business.

## The command

The crate is a library, and a command that does the same from a description. `relay serve` is followed by that description as a chain, which the `cli-support` crate reads: TOML files and operations on single keys, applied in order. It serves the address that the description names as the proxy that it describes, until it is killed.

```text
relay serve relay.toml
relay serve relay.toml proxy.idle_limit=5m
relay serve listen=127.0.0.1:3128 'proxy.allow=["example.com:443"]'
```

**The description** holds what the library is given, under the same names:

- `listen`: the address to listen on, such as `"127.0.0.1:3128"`. With port 0, the system chooses a free one.
- `[proxy]`:
  - `allow`: the destinations it lets connections through to. Each is a host, a colon and a port: `"example.com:443"` for a name, `"*.example.com:443"` for every name under a name, `"192.0.2.7:443"` or `"[2001:db8::7]:443"` for an address. A `*` in the place of the port stands for every port, as in `"example.com:*"`, and a `*` alone in the place of the host for every host, as in `"*:443"`. So `"*:*"` is everything, but what is on this machine or on a private network: an address there is let through only when the list holds that address itself.
  - `request_limit`: how long a client may take to send its request. Without this key it is `"10s"`.
  - `connect_limit`: how long each address of a destination may take to accept the connection. Without this key it is `"10s"`.
  - `max_connections`: how many connections it serves at the same time. Without this key it is 64.
  - `idle_limit`: how long a connection that was let through may be quiet, both ways together, before it ends. Without this key, it may be quiet for as long as it likes.
  - `through`: another HTTP proxy to go out through, as a host, a colon and a port, such as `"proxy.example.com:8080"`. Without this key, the relay connects to the destinations itself.

A key that is none of these is an error, and nothing is served.

**The command**

- Prints where it listens, then one line for each thing that happens to a connection, as it happens. Each line starts with the number of the connection, and a `-` stands for a destination that could not be read:

  ```text
  listening on 127.0.0.1:3128
  1 allowed example.com:443
  1 ended example.com:443 sent 517 received 4096
  2 refused example.org:443 not listed
  3 refused - unreadable request
  ```

- Takes the list of its chain again when one of the files of the chain changes, within a second or so, and prints `list read again`. No connection ends for that. The other keys are those of its start. A chain that has become wrong changes nothing: the command says what is wrong on its error output and goes on with the list it had.
- Ends every connection when it is killed.
- Ends with 1 when it cannot serve what it is given.

A program goes through the relay when its environment names it, as in `HTTPS_PROXY=http://127.0.0.1:3128`, or `ALL_PROXY=socks5h://127.0.0.1:3128` for one that speaks SOCKS. With the `h`, the program leaves names to the relay, which is what a list of names needs.

**What a description cannot say**, and only the library does:

- Serve a socket that exists already, such as one that listens in another network.
- Give the reports to the code of a caller.

**In a build**, the command and what reads its chain come with the feature `command`, which is on by default. The feature `serde` alone makes a `Proxy` readable from any format that `serde` knows, and writable to it in the form it is read from, as are the reports of a relay. With neither, the crate is the library and depends on `port-forward` alone.

## Requirements

A Unix system. It has only been run on Linux.

## Examples

Each example is a file, with the commands that run it and what they print: a line that starts with `$` is typed in a shell, in the folder that holds the file. The same thing done with the library follows, folded. `cargo test` runs both.

The destinations are servers on the loopback, so the examples need no internet. The commands use `python3` for a web server, and `curl` for a client.

### Let the destinations of a list through, and refuse the rest

```toml
# relay.toml
listen = "127.0.0.1:3129"

[proxy]
# A web server of this machine, by its address and by a name that leads to
# it. An address of this machine is reached only when the list holds that
# address itself, whichever name a client asks for. Then one name, and every
# name under another, both on port 443 alone.
allow = ["127.0.0.1:8733", "localhost:8733", "example.com:443", "*.example.net:443"]
```

The relay serves three kinds of client on one port. With `-p`, `curl` asks for a connection, as a program does for an `https` address when `HTTPS_PROXY` names the proxy. Without it, `curl` asks for the page itself, as a program does for an `http` address when `HTTP_PROXY` names the proxy. With `--socks5-hostname`, it speaks SOCKS 5 and leaves names to the relay. Each gets the page.

Then four requests that the list does not hold: a page and a connection of SOCKS for another name, a connection to another name, and one to a listed name on another port. The name `localhost` is let through, since its address is listed too.

Operations start two more relays from the same file. One has `localhost` alone on its list: it refuses it, since that name leads to this machine and its address is not listed. The other goes out through the first, as a relay does on a host that reaches nothing by itself.

Last, the lines that the first relay printed, sorted by the number of their connection. Each connection that was let through also says, when it ends, how many bytes it carried each way, which depends on the versions of `curl` and of `python3`: one such line is cut short here, and the others are left out.

```console
$ echo "a page of the server" > page.txt
$ python3 -m http.server --bind 127.0.0.1 8733 > /dev/null 2>&1 & server=$!
$ until curl -sf -o /dev/null http://127.0.0.1:8733/; do sleep 0.1; done
$ relay serve relay.toml > reports.txt & relay=$!
$ until grep -q listening reports.txt; do sleep 0.1; done
$ curl -sf -p -x 127.0.0.1:3129 http://127.0.0.1:8733/page.txt
a page of the server
$ curl -sf -x 127.0.0.1:3129 http://127.0.0.1:8733/page.txt
a page of the server
$ curl -sf --socks5-hostname 127.0.0.1:3129 http://127.0.0.1:8733/page.txt
a page of the server
$ curl -s -o /dev/null -w '%{http_code}\n' -x 127.0.0.1:3129 http://example.org/
403
$ curl -s --socks5-hostname 127.0.0.1:3129 http://example.org/ || echo refused
refused
$ curl -s -o /dev/null -w '%{http_connect}\n' -p -x 127.0.0.1:3129 http://example.org:443/
403
$ curl -s -o /dev/null -w '%{http_connect}\n' -p -x 127.0.0.1:3129 http://example.com:80/
403
$ curl -s -o /dev/null -w '%{http_connect}\n' -p -x 127.0.0.1:3129 http://localhost:8733/
200
$ relay serve relay.toml listen=127.0.0.1:3130 'proxy.allow=["localhost:8733"]' > alone.txt & alone=$!
$ until grep -q listening alone.txt; do sleep 0.1; done
$ curl -s -o /dev/null -w '%{http_connect}\n' -p -x 127.0.0.1:3130 http://localhost:8733/
403
$ relay serve relay.toml listen=127.0.0.1:3131 proxy.through=127.0.0.1:3129 > inside.txt & inside=$!
$ until grep -q listening inside.txt; do sleep 0.1; done
$ curl -sf -p -x 127.0.0.1:3131 http://127.0.0.1:8733/page.txt
a page of the server
$ until grep -q "^9 ended" reports.txt; do sleep 0.1; done
$ grep -v ended reports.txt | sort -n
listening on 127.0.0.1:3129
1 allowed 127.0.0.1:8733
2 allowed 127.0.0.1:8733
3 allowed 127.0.0.1:8733
4 refused example.org:80 not listed
5 refused example.org:80 not listed
6 refused example.org:443 not listed
7 refused example.com:80 not listed
8 allowed localhost:8733
9 allowed 127.0.0.1:8733
$ grep "^1 ended" reports.txt | cut -d " " -f 1-4
1 ended 127.0.0.1:8733 sent
$ kill $server $relay $alone $inside
```

<details>
<summary>The same with the library</summary>

```rust
use std::error::Error;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::mpsc;
use std::thread;
use std::time::Duration;

use relay::{Destination, Event, Proxy, Refusal, Relay, Report};

/// Serves a proxy with this list on a free port of the loopback, which goes
/// out through another proxy if one is given. The relay calls `report` from
/// its own threads, so its reports are sent to this one.
fn serve(
    allow: Vec<Destination>,
    through: Option<SocketAddr>,
    reports: mpsc::Sender<Report>,
) -> Result<(SocketAddr, Relay), Box<dyn Error>> {
    let proxy = Proxy {
        allow,
        request_limit: Duration::from_secs(10),
        connect_limit: Duration::from_secs(10),
        max_connections: 64,
        idle_limit: None,
        through: through.map(|other| Destination {
            host: other.ip().to_string(),
            port: other.port(),
        }),
    };
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let address = listener.local_addr()?;
    let relay = relay::serve(listener, proxy, move |report| {
        let _ = reports.send(report);
    })?;
    Ok((address, relay))
}

/// Sends these bytes to a proxy, and returns all that comes back.
fn ask(proxy: SocketAddr, bytes: &[u8]) -> Result<String, Box<dyn Error>> {
    let mut client = TcpStream::connect(proxy)?;
    client.write_all(bytes)?;
    let mut answer = String::new();
    client.read_to_string(&mut answer)?;
    Ok(answer)
}

fn main() -> Result<(), Box<dyn Error>> {
    // A server of this machine that answers the first line it is sent.
    let server = TcpListener::bind("127.0.0.1:0")?;
    let port = server.local_addr()?.port();
    thread::spawn(move || {
        for connection in server.incoming().flatten() {
            let mut line = String::new();
            let _ = BufReader::new(&connection).read_line(&mut line);
            let _ = (&connection).write_all(format!("got: {line}").as_bytes());
        }
    });
    let listed = |host: &str, port| Destination {
        host: host.into(),
        port,
    };
    // The server by its address and by a name that leads to it, then one
    // name, and every name under another, both on port 443 alone.
    let allow = vec![
        listed("127.0.0.1", port),
        listed("localhost", port),
        listed("example.com", 443),
        listed("*.example.net", 443),
    ];
    let (reports, told) = mpsc::channel();
    let (proxy, first_relay) = serve(allow, None, reports.clone())?;
    let connect = |proxy, to: &str| ask(proxy, format!("CONNECT {to} HTTP/1.1\r\n\r\nping\r\n").as_bytes());
    let through = "HTTP/1.1 200 Connection established\r\n\r\ngot: ping\r\n";

    // A client asks for a connection, as a program does when `HTTPS_PROXY`
    // names the proxy. What it sends after its request goes to the server.
    assert_eq!(connect(proxy, &format!("127.0.0.1:{port}"))?, through);

    // A client names the page by its address, as a program does when
    // `HTTP_PROXY` names the proxy. The server gets its path.
    let page = format!("GET http://127.0.0.1:{port}/page.txt HTTP/1.1\r\n\r\n");
    assert_eq!(ask(proxy, page.as_bytes())?, "got: GET /page.txt HTTP/1.1\r\n");

    // A client of SOCKS 5 offers to say nothing of who it is, which the
    // relay takes. Then it asks to connect to an IPv4 address.
    let mut client = TcpStream::connect(proxy)?;
    client.write_all(&[5, 1, 0])?;
    let mut way = [0; 2];
    client.read_exact(&mut way)?;
    assert_eq!(way, [5, 0]);
    let mut request = vec![5, 1, 0, 1, 127, 0, 0, 1];
    request.extend(port.to_be_bytes());
    client.write_all(&request)?;
    let mut answer = [0; 10];
    client.read_exact(&mut answer)?;
    assert_eq!(answer[..2], [5, 0]);
    client.write_all(b"ping\r\n")?;
    let mut greeting = String::new();
    client.read_to_string(&mut greeting)?;
    assert_eq!(greeting, "got: ping\r\n");
    // The connection ends once both sides have closed it.
    drop(client);

    // Another name, then a listed name with another port, are refused. The
    // proxy answers, and closes the connection.
    let refused = |proxy, to: &str| {
        let asked = ask(proxy, format!("CONNECT {to} HTTP/1.1\r\n\r\n").as_bytes());
        asked.map(|answer| answer.starts_with("HTTP/1.1 403 Forbidden\r\n"))
    };
    assert!(refused(proxy, "example.org:443")?);
    assert!(refused(proxy, "example.com:80")?);
    // `localhost` leads to this machine, and is let through since its
    // address is listed too. With the name alone on a list, it is refused.
    assert_eq!(connect(proxy, &format!("localhost:{port}"))?, through);
    let (lone, lone_relay) = serve(vec![listed("localhost", port)], None, mpsc::channel().0)?;
    assert!(refused(lone, &format!("localhost:{port}"))?);

    // A relay that goes out through the first one.
    let allow = vec![listed("127.0.0.1", port)];
    let (inside, inside_relay) = serve(allow, Some(proxy), mpsc::channel().0)?;
    assert_eq!(connect(inside, &format!("127.0.0.1:{port}"))?, through);

    // A relay that stops makes its last reports first. What the first one
    // told, then: each connection that was let through and its end, and
    // the two refusals.
    drop((first_relay, lone_relay, inside_relay));
    drop(reports);
    let told: Vec<Report> = told.iter().collect();
    assert_eq!(told.len(), 12);
    let refused: Vec<u64> = told
        .iter()
        .filter(|report| matches!(report.event, Event::Refused(Refusal::NotListed)))
        .map(|report| report.connection)
        .collect();
    assert_eq!(refused, [4, 5]);
    for connection in [1, 2, 3, 6, 7] {
        let of = told.iter().filter(|report| report.connection == connection);
        let events: Vec<&Event> = of.map(|report| &report.event).collect();
        assert!(matches!(events[..], [Event::Allowed, Event::Ended { .. }]));
    }
    // The relay inside asked the first one for the server.
    let asked = told.iter().find(|report| report.connection == 7);
    assert_eq!(asked.and_then(|report| report.destination.clone()), Some(listed("127.0.0.1", port)));
    // The end of the first connection says the bytes it carried each way:
    // `ping` and the answer.
    let ended = told.iter().find_map(|report| match report.event {
        Event::Ended { sent, received } if report.connection == 1 => Some((sent, received)),
        _ => None,
    });
    assert_eq!(ended, Some((6, 11)));
    Ok(())
}
```

</details>

### Learn what a program needs, then hold it to that

```toml
# learn.toml
listen = "127.0.0.1:3135"

[proxy]
# Every host that is not on this machine or on a private network, with every
# port. Then this machine's loopback, which the first entry does not stand
# for, with every port too.
allow = ["*:*", "127.0.0.1:*"]
```

A program is run once behind a relay that lets everything through, and what the relay prints is the list that the program needs. Here the program asks for a web server of this machine. Then the file is given that list alone: the relay takes it within a second or so, while it serves and without ending a connection, and from then on refuses the rest.

```console
$ python3 -m http.server --bind 127.0.0.1 8741 > /dev/null 2>&1 & server=$!
$ until curl -sf -o /dev/null http://127.0.0.1:8741/; do sleep 0.1; done
$ relay serve learn.toml > asked.txt & relay=$!
$ until grep -q listening asked.txt; do sleep 0.1; done
$ curl -s -o /dev/null -w '%{http_connect}\n' -p -x 127.0.0.1:3135 http://127.0.0.1:8741/
200
$ grep allowed asked.txt
1 allowed 127.0.0.1:8741
$ sed -i 's/^allow = .*/allow = ["127.0.0.1:8741"]/' learn.toml
$ until grep -q "list read again" asked.txt; do sleep 0.1; done
$ curl -s -o /dev/null -w '%{http_connect}\n' -p -x 127.0.0.1:3135 http://127.0.0.1:8741/
200
$ curl -s -o /dev/null -w '%{http_connect}\n' -p -x 127.0.0.1:3135 http://127.0.0.1:8742/
403
$ kill $server $relay
```

<details>
<summary>The same with the library</summary>

```rust
use std::error::Error;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::mpsc;
use std::time::Duration;

use relay::{Destination, EVERY_PORT, Event, Proxy};

/// Asks the proxy for a port of this machine, and returns the status of
/// its answer.
fn ask(proxy: SocketAddr, port: u16) -> Result<String, Box<dyn Error>> {
    let mut client = TcpStream::connect(proxy)?;
    write!(client, "CONNECT 127.0.0.1:{port} HTTP/1.1\r\n\r\n")?;
    let mut answer = [0; 12];
    client.read_exact(&mut answer)?;
    Ok(String::from_utf8(answer[9..].to_vec())?)
}

fn main() -> Result<(), Box<dyn Error>> {
    // A server of this machine, which a program asks for.
    let server = TcpListener::bind("127.0.0.1:0")?;
    let port = server.local_addr()?.port();

    // Every host that is not on this machine or on a private network, then
    // this machine's loopback, both with every port.
    let entry = |host: &str| Destination {
        host: host.into(),
        port: EVERY_PORT,
    };
    let proxy = Proxy {
        allow: vec![entry("*"), entry("127.0.0.1")],
        request_limit: Duration::from_secs(10),
        connect_limit: Duration::from_secs(10),
        max_connections: 64,
        idle_limit: None,
        through: None,
    };
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let address = listener.local_addr()?;
    let (reports, asked) = mpsc::channel();
    let relay = relay::serve(listener, proxy, move |report| {
        let _ = reports.send(report);
    })?;
    assert_eq!(ask(address, port)?, "200");

    // What was asked for is what a list for this program needs.
    let report = asked.recv()?;
    assert!(matches!(report.event, Event::Allowed));
    let needed = report.destination.unwrap();
    assert_eq!(needed.to_string(), format!("127.0.0.1:{port}"));

    // The same relay, with that list alone: the rest is refused.
    relay.allow(vec![needed]);
    assert_eq!(ask(address, port)?, "200");
    assert_eq!(ask(address, port + 1)?, "403");
    Ok(())
}
```

</details>
