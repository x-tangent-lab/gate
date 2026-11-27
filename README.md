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

The destinations are servers on the loopback, so the examples need no internet. The commands use `python3` for a web server, and `curl` for a client: with `-p`, it asks the proxy for a connection to the server, as a program does for an `https` address.

### Let a connection through

```toml
# through.toml
listen = "127.0.0.1:3129"

[proxy]
# A web server of this machine. An address of this machine is reached only
# when the list holds that address itself.
allow = ["127.0.0.1:8733"]
```

The page of the server comes through the proxy. It is asked for again until both listen.

```console
$ python3 -m http.server --bind 127.0.0.1 8733 > /dev/null 2>&1 & server=$!
$ relay serve through.toml > /dev/null & relay=$!
$ until curl -sf -p -x 127.0.0.1:3129 -o page.html http://127.0.0.1:8733/; do sleep 0.1; done
$ grep -c "Directory listing" page.html
2
$ kill $server $relay
```

<details>
<summary>The same with the library</summary>

```rust
use std::error::Error;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::thread;
use std::time::Duration;

use relay::{Destination, Proxy};

fn main() -> Result<(), Box<dyn Error>> {
    // The destination: a server that greets whoever connects.
    let server = TcpListener::bind("127.0.0.1:0")?;
    let port = server.local_addr()?.port();
    thread::spawn(move || {
        if let Ok((mut connection, _)) = server.accept() {
            let _ = connection.write_all(b"hello from the destination\n");
        }
    });

    // The proxy, on a listening socket of the caller's choice.
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let address = listener.local_addr()?;
    let proxy = Proxy {
        allow: vec![Destination {
            host: "127.0.0.1".into(),
            port,
        }],
        request_limit: Duration::from_secs(10),
        connect_limit: Duration::from_secs(10),
        max_connections: 64,
        idle_limit: None,
        through: None,
    };
    let _relay = relay::serve(listener, proxy, |_report| {})?;

    // A client asks the proxy for the destination, as a program does when
    // `HTTPS_PROXY` names the proxy.
    let mut client = TcpStream::connect(address)?;
    client.write_all(format!("CONNECT 127.0.0.1:{port} HTTP/1.1\r\n\r\n").as_bytes())?;
    let mut client = BufReader::new(client);
    let mut answer = String::new();
    client.read_line(&mut answer)?;
    assert_eq!(answer, "HTTP/1.1 200 Connection established\r\n");
    // An empty line ends the answer.
    client.read_line(&mut answer)?;

    // From here on, the client talks to the destination.
    let mut greeting = String::new();
    client.read_to_string(&mut greeting)?;
    assert_eq!(greeting, "hello from the destination\n");
    Ok(())
}
```

</details>

### Let a request for a page through

```toml
# page.toml
listen = "127.0.0.1:3137"

[proxy]
allow = ["127.0.0.1:8747"]
```

Without `-p`, `curl` asks the proxy for the page itself, as a program does for an `http` address when `HTTP_PROXY` names the proxy. The relay passes the request on to the server, which answers.

```console
$ echo "a page of the server" > page.txt
$ python3 -m http.server --bind 127.0.0.1 8747 > /dev/null 2>&1 & server=$!
$ relay serve page.toml > /dev/null & relay=$!
$ until curl -sf -x 127.0.0.1:3137 http://127.0.0.1:8747/page.txt; do sleep 0.1; done
a page of the server
$ curl -s -o /dev/null -w '%{http_code}\n' -x 127.0.0.1:3137 http://example.org/
403
$ kill $server $relay
```

<details>
<summary>The same with the library</summary>

```rust
use std::error::Error;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::thread;
use std::time::Duration;

use relay::{Destination, Proxy};

fn main() -> Result<(), Box<dyn Error>> {
    // A server that says which request it got, and closes.
    let server = TcpListener::bind("127.0.0.1:0")?;
    let port = server.local_addr()?.port();
    thread::spawn(move || {
        let (mut connection, _) = server.accept().unwrap();
        let mut request = [0u8; 512];
        let count = connection.read(&mut request).unwrap();
        let first = request[..count].split(|byte| *byte == b'\r').next().unwrap();
        let _ = connection.write_all(b"HTTP/1.0 200 OK\r\n\r\nasked: ");
        let _ = connection.write_all(first);
    });

    let proxy = Proxy {
        allow: vec![Destination {
            host: "127.0.0.1".into(),
            port,
        }],
        request_limit: Duration::from_secs(10),
        connect_limit: Duration::from_secs(10),
        max_connections: 64,
        idle_limit: None,
        through: None,
    };
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let address = listener.local_addr()?;
    let _relay = relay::serve(listener, proxy, |_report| {})?;

    // The client names the page by its address. The server gets its path.
    let mut client = TcpStream::connect(address)?;
    write!(client, "GET http://127.0.0.1:{port}/page.txt HTTP/1.1\r\n\r\n")?;
    let mut answer = String::new();
    client.read_to_string(&mut answer)?;
    assert_eq!(answer, "HTTP/1.0 200 OK\r\n\r\nasked: GET /page.txt HTTP/1.1");
    Ok(())
}
```

</details>

### Serve a client that speaks SOCKS

```toml
# socks.toml
listen = "127.0.0.1:3138"

[proxy]
allow = ["127.0.0.1:8749"]
```

The same relay serves both kinds of client. With `--socks5-hostname`, `curl` speaks SOCKS 5 and leaves names to the proxy.

```console
$ echo "a page of the server" > socks.txt
$ python3 -m http.server --bind 127.0.0.1 8749 > /dev/null 2>&1 & server=$!
$ relay serve socks.toml > /dev/null & relay=$!
$ until curl -sf --socks5-hostname 127.0.0.1:3138 http://127.0.0.1:8749/socks.txt; do sleep 0.1; done
a page of the server
$ curl -s --socks5-hostname 127.0.0.1:3138 http://example.org/ || echo "refused"
refused
$ kill $server $relay
```

<details>
<summary>The same with the library</summary>

```rust
use std::error::Error;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::thread;
use std::time::Duration;

use relay::{Destination, Proxy};

fn main() -> Result<(), Box<dyn Error>> {
    // A server that greets whoever connects.
    let server = TcpListener::bind("127.0.0.1:0")?;
    let port = server.local_addr()?.port();
    thread::spawn(move || {
        let (mut connection, _) = server.accept().unwrap();
        let _ = connection.write_all(b"hello");
    });

    let proxy = Proxy {
        allow: vec![Destination {
            host: "127.0.0.1".into(),
            port,
        }],
        request_limit: Duration::from_secs(10),
        connect_limit: Duration::from_secs(10),
        max_connections: 64,
        idle_limit: None,
        through: None,
    };
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let address = listener.local_addr()?;
    let _relay = relay::serve(listener, proxy, |_report| {})?;

    // A client of SOCKS 5 offers to say nothing of who it is, which the
    // relay takes. Then it asks to connect to an IPv4 address.
    let mut client = TcpStream::connect(address)?;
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

    // The connection now leads to the server.
    let mut greeting = String::new();
    client.read_to_string(&mut greeting)?;
    assert_eq!(greeting, "hello");
    Ok(())
}
```

</details>

### Go out through another proxy

A host inside some networks reaches nothing by itself: everything goes out through the proxy of the network. A relay on such a host is told of that proxy. Here another relay stands for it.

```toml
# network.toml
# The proxy of the network, which reaches the server.
listen = "127.0.0.1:3140"

[proxy]
allow = ["127.0.0.1:8753"]
```

```toml
# inside.toml
listen = "127.0.0.1:3139"

[proxy]
allow = ["127.0.0.1:8753"]
through = "127.0.0.1:3140"
```

The client asks the relay, which asks the proxy of the network. What that one printed shows that the connection went through it.

```console
$ echo "a page of the server" > through.txt
$ python3 -m http.server --bind 127.0.0.1 8753 > /dev/null 2>&1 & server=$!
$ relay serve network.toml > network.txt & network=$!
$ relay serve inside.toml > /dev/null & relay=$!
$ until curl -sf -p -x 127.0.0.1:3139 http://127.0.0.1:8753/through.txt; do sleep 0.1; done
a page of the server
$ grep -c "allowed 127.0.0.1:8753" network.txt
1
$ kill $server $network $relay
```

<details>
<summary>The same with the library</summary>

```rust
use std::error::Error;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::mpsc;
use std::thread;
use std::time::Duration;

use relay::{Destination, Proxy, Relay};

/// Serves a free port of the loopback as a proxy with this list, which
/// goes out through this other proxy if there is one. `asked` is told each
/// destination that comes to it.
fn serve(
    allow: &Destination,
    through: Option<SocketAddr>,
    asked: mpsc::Sender<String>,
) -> Result<(SocketAddr, Relay), Box<dyn Error>> {
    let proxy = Proxy {
        allow: vec![allow.clone()],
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
        if let (relay::Event::Allowed, Some(destination)) = (report.event, report.destination) {
            let _ = asked.send(destination.to_string());
        }
    })?;
    Ok((address, relay))
}

fn main() -> Result<(), Box<dyn Error>> {
    // A server that greets whoever connects.
    let server = TcpListener::bind("127.0.0.1:0")?;
    let port = server.local_addr()?.port();
    thread::spawn(move || {
        let (mut connection, _) = server.accept().unwrap();
        let _ = connection.write_all(b"hello");
    });
    let destination = Destination {
        host: "127.0.0.1".into(),
        port,
    };

    // The proxy of the network, and a relay that goes out through it.
    let (teller, asked_of_the_network) = mpsc::channel();
    let (network, _network) = serve(&destination, None, teller)?;
    let (teller, _asked) = mpsc::channel();
    let (address, _relay) = serve(&destination, Some(network), teller)?;

    let mut client = TcpStream::connect(address)?;
    write!(client, "CONNECT {destination} HTTP/1.1\r\n\r\n")?;
    let mut answer = String::new();
    client.read_to_string(&mut answer)?;
    assert_eq!(answer, "HTTP/1.1 200 Connection established\r\n\r\nhello");
    // The proxy of the network was asked for the destination.
    assert_eq!(asked_of_the_network.recv()?, destination.to_string());
    Ok(())
}
```

</details>

### Refuse a destination that is not on the list

```toml
# refuse.toml
listen = "127.0.0.1:3130"

[proxy]
# One name, and every name under another.
allow = ["example.com:443", "*.example.net:443"]
```

Another name, then a listed name with another port: the proxy answers 403 to each.

```console
$ relay serve refuse.toml > reports.txt & relay=$!
$ until grep -q listening reports.txt; do sleep 0.1; done
$ curl -s -o /dev/null -w "%{http_connect}\n" -p -x 127.0.0.1:3130 http://example.org:443/
403
$ curl -s -o /dev/null -w "%{http_connect}\n" -p -x 127.0.0.1:3130 http://example.com:80/
403
$ kill $relay
```

<details>
<summary>The same with the library</summary>

```rust
use std::error::Error;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::time::Duration;

use relay::{Destination, Proxy};

fn main() -> Result<(), Box<dyn Error>> {
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let address = listener.local_addr()?;
    let proxy = Proxy {
        // One name, and every name under another.
        allow: vec![
            Destination {
                host: "example.com".into(),
                port: 443,
            },
            Destination {
                host: "*.example.net".into(),
                port: 443,
            },
        ],
        request_limit: Duration::from_secs(10),
        connect_limit: Duration::from_secs(10),
        max_connections: 64,
        idle_limit: None,
        through: None,
    };
    let _relay = relay::serve(listener, proxy, |_report| {})?;

    // Another name, then a listed name with another port.
    for target in ["example.org:443", "example.com:80"] {
        let mut client = TcpStream::connect(address)?;
        client.write_all(format!("CONNECT {target} HTTP/1.1\r\n\r\n").as_bytes())?;
        // The proxy answers and closes the connection.
        let mut answer = String::new();
        client.read_to_string(&mut answer)?;
        assert!(answer.starts_with("HTTP/1.1 403 Forbidden\r\n"));
    }
    Ok(())
}
```

</details>

### See what happens to each connection

```toml
# reports.toml
listen = "127.0.0.1:3131"

[proxy]
allow = ["127.0.0.1:8735"]
```

The first connection asks for a destination that is not on the list, and the second one is let through.

```console
$ python3 -m http.server --bind 127.0.0.1 8735 > /dev/null 2>&1 & server=$!
$ until curl -sf -o /dev/null http://127.0.0.1:8735/; do sleep 0.1; done
$ relay serve reports.toml > reports.txt & relay=$!
$ until grep -q listening reports.txt; do sleep 0.1; done
$ curl -s -o /dev/null -p -x 127.0.0.1:3131 http://example.org:443/
$ curl -s -o /dev/null -p -x 127.0.0.1:3131 http://127.0.0.1:8735/
$ until grep -q ended reports.txt; do sleep 0.1; done
$ head -3 reports.txt
listening on 127.0.0.1:3131
1 refused example.org:443 not listed
2 allowed 127.0.0.1:8735
$ tail -1 reports.txt | cut -d " " -f 1-4
2 ended 127.0.0.1:8735 sent
$ kill $server $relay
```

The last line goes on with the bytes that the connection carried each way, which depend on the versions of `curl` and of `python3`.

<details>
<summary>The same with the library</summary>

```rust
use std::error::Error;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::mpsc;
use std::thread;
use std::time::Duration;

use relay::{Destination, Event, Proxy, Refusal};

fn main() -> Result<(), Box<dyn Error>> {
    // The destination sends five bytes and closes.
    let server = TcpListener::bind("127.0.0.1:0")?;
    let port = server.local_addr()?.port();
    thread::spawn(move || {
        if let Ok((mut connection, _)) = server.accept() {
            let _ = connection.write_all(b"hello");
        }
    });
    let destination = Destination {
        host: "127.0.0.1".into(),
        port,
    };

    let listener = TcpListener::bind("127.0.0.1:0")?;
    let address = listener.local_addr()?;
    let proxy = Proxy {
        allow: vec![destination.clone()],
        request_limit: Duration::from_secs(10),
        connect_limit: Duration::from_secs(10),
        max_connections: 64,
        idle_limit: None,
        through: None,
    };
    // The relay calls this from its own threads, so the reports are sent to
    // this one.
    let (sender, reports) = mpsc::channel();
    let _relay = relay::serve(listener, proxy, move |report| {
        let _ = sender.send(report);
    })?;

    // The first connection asks for a destination that is not on the list.
    let mut client = TcpStream::connect(address)?;
    client.write_all(b"CONNECT example.org:443 HTTP/1.1\r\n\r\n")?;
    let report = reports.recv()?;
    assert_eq!(report.connection, 1);
    let asked = Destination {
        host: "example.org".into(),
        port: 443,
    };
    assert_eq!(report.destination, Some(asked));
    assert!(matches!(report.event, Event::Refused(Refusal::NotListed)));

    // The second one is let through, receives the five bytes and leaves.
    let mut client = TcpStream::connect(address)?;
    client.write_all(format!("CONNECT 127.0.0.1:{port} HTTP/1.1\r\n\r\n").as_bytes())?;
    let report = reports.recv()?;
    assert_eq!(report.connection, 2);
    assert_eq!(report.destination, Some(destination));
    assert!(matches!(report.event, Event::Allowed));
    client.read_to_string(&mut String::new())?;
    drop(client);
    let report = reports.recv()?;
    assert!(matches!(
        report.event,
        Event::Ended {
            sent: 0,
            received: 5
        }
    ));
    Ok(())
}
```

</details>

### Let everything through, to see what is asked for

```toml
# everything.toml
listen = "127.0.0.1:3135"

[proxy]
# Every host that is not on this machine or on a private network, with every
# port. Then this machine's loopback, which the first entry does not stand
# for, with every port too.
allow = ["*:*", "127.0.0.1:*"]
```

A program is run once behind such a proxy, and what the proxy prints is the list that the program needs. Here the program asks for a web server of this machine, which the second entry lets through.

```console
$ python3 -m http.server --bind 127.0.0.1 8741 > /dev/null 2>&1 & server=$!
$ until curl -sf -o /dev/null http://127.0.0.1:8741/; do sleep 0.1; done
$ relay serve everything.toml > asked.txt & relay=$!
$ until grep -q listening asked.txt; do sleep 0.1; done
$ curl -s -o /dev/null -p -x 127.0.0.1:3135 http://127.0.0.1:8741/
$ until grep -q ended asked.txt; do sleep 0.1; done
$ grep allowed asked.txt
1 allowed 127.0.0.1:8741
$ kill $server $relay
```

<details>
<summary>The same with the library</summary>

```rust
use std::error::Error;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::mpsc;
use std::time::Duration;

use relay::{Destination, EVERY_PORT, Event, Proxy};

fn main() -> Result<(), Box<dyn Error>> {
    // A server of this machine, which nothing has to reach here.
    let server = TcpListener::bind("127.0.0.1:0")?;
    let port = server.local_addr()?.port();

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
    let _relay = relay::serve(listener, proxy, move |report| {
        let _ = reports.send(report);
    })?;

    let mut client = TcpStream::connect(address)?;
    write!(client, "CONNECT 127.0.0.1:{port} HTTP/1.1\r\n\r\n")?;
    let mut answer = [0; 12];
    client.read_exact(&mut answer)?;
    assert_eq!(&answer, b"HTTP/1.1 200");

    // What was asked for is what a list for this client needs.
    let report = asked.recv()?;
    assert!(matches!(report.event, Event::Allowed));
    assert_eq!(report.destination.unwrap().to_string(), format!("127.0.0.1:{port}"));
    Ok(())
}
```

</details>

### Change the list while it serves

```toml
# changing.toml
listen = "127.0.0.1:3136"

[proxy]
allow = []
```

The web server is refused at first. Then the file is given a list that holds it, and the same request is let through, by the same relay.

```console
$ python3 -m http.server --bind 127.0.0.1 8745 > /dev/null 2>&1 & server=$!
$ until curl -sf -o /dev/null http://127.0.0.1:8745/; do sleep 0.1; done
$ relay serve changing.toml > changing.txt & relay=$!
$ until grep -q listening changing.txt; do sleep 0.1; done
$ curl -s -o /dev/null -w '%{http_connect}\n' -p -x 127.0.0.1:3136 http://127.0.0.1:8745/
403
$ sed -i 's/allow = \[\]/allow = ["127.0.0.1:8745"]/' changing.toml
$ until grep -q "list read again" changing.txt; do sleep 0.1; done
$ curl -s -o /dev/null -w '%{http_connect}\n' -p -x 127.0.0.1:3136 http://127.0.0.1:8745/
200
$ kill $server $relay
```

<details>
<summary>The same with the library</summary>

```rust
use std::error::Error;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::time::Duration;

use relay::{Destination, Proxy};

/// Asks the proxy for a destination, and returns the status of its answer.
fn ask(proxy: SocketAddr, port: u16) -> Result<String, Box<dyn Error>> {
    let mut client = TcpStream::connect(proxy)?;
    write!(client, "CONNECT 127.0.0.1:{port} HTTP/1.1\r\n\r\n")?;
    let mut answer = [0; 12];
    client.read_exact(&mut answer)?;
    Ok(String::from_utf8(answer[9..].to_vec())?)
}

fn main() -> Result<(), Box<dyn Error>> {
    // A server of this machine.
    let server = TcpListener::bind("127.0.0.1:0")?;
    let port = server.local_addr()?.port();

    let proxy = Proxy {
        allow: Vec::new(),
        request_limit: Duration::from_secs(10),
        connect_limit: Duration::from_secs(10),
        max_connections: 64,
        idle_limit: None,
        through: None,
    };
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let address = listener.local_addr()?;
    let relay = relay::serve(listener, proxy, |_| {})?;
    assert_eq!(ask(address, port)?, "403");

    // The same relay, with a list that holds the server.
    relay.allow(vec![Destination {
        host: "127.0.0.1".into(),
        port,
    }]);
    assert_eq!(ask(address, port)?, "200");
    Ok(())
}
```

</details>

### List the address of a name that leads to this machine

```toml
# name-alone.toml
listen = "127.0.0.1:3132"

[proxy]
# `localhost` is on the list, but it leads to this machine, and its address
# is not on the list.
allow = ["localhost:8737"]
```

```toml
# name-and-address.toml
listen = "127.0.0.1:3133"

[proxy]
# With the address on the list as well, the connection is let through.
allow = ["localhost:8737", "127.0.0.1:8737"]
```

```console
$ python3 -m http.server --bind 127.0.0.1 8737 > /dev/null 2>&1 & server=$!
$ until curl -sf -o /dev/null http://127.0.0.1:8737/; do sleep 0.1; done
$ relay serve name-alone.toml > alone.txt & alone=$!
$ relay serve name-and-address.toml > both.txt & both=$!
$ until grep -q listening alone.txt && grep -q listening both.txt; do sleep 0.1; done
$ curl -s -o /dev/null -w "%{http_connect}\n" -p -x 127.0.0.1:3132 http://localhost:8737/
403
$ curl -s -o /dev/null -w "%{http_connect}\n" -p -x 127.0.0.1:3133 http://localhost:8737/
200
$ kill $server $alone $both
```

<details>
<summary>The same with the library</summary>

```rust
use std::error::Error;
use std::io::{BufRead, BufReader, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::time::Duration;

use relay::{Destination, Proxy, Relay};

fn main() -> Result<(), Box<dyn Error>> {
    // A service that only this machine should reach.
    let service = TcpListener::bind("127.0.0.1:0")?;
    let port = service.local_addr()?.port();
    let listed = |host: &str| Destination {
        host: host.into(),
        port,
    };

    // `localhost` is on the list, but it leads to this machine, and its
    // address is not on the list.
    let (address, _relay) = serve(vec![listed("localhost")])?;
    assert_eq!(ask(address, port)?, "HTTP/1.1 403 Forbidden\r\n");

    // With the address on the list as well, the connection is let through.
    let (address, _relay) = serve(vec![listed("localhost"), listed("127.0.0.1")])?;
    assert_eq!(ask(address, port)?, "HTTP/1.1 200 Connection established\r\n");
    Ok(())
}

/// Serves a proxy with this list on a free port of the loopback.
fn serve(allow: Vec<Destination>) -> Result<(SocketAddr, Relay), Box<dyn Error>> {
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let address = listener.local_addr()?;
    let proxy = Proxy {
        allow,
        request_limit: Duration::from_secs(10),
        connect_limit: Duration::from_secs(10),
        max_connections: 64,
        idle_limit: None,
        through: None,
    };
    Ok((address, relay::serve(listener, proxy, |_report| {})?))
}

/// Asks the proxy for `localhost` at this port, and returns the first line
/// of its answer.
fn ask(proxy: SocketAddr, port: u16) -> Result<String, Box<dyn Error>> {
    let mut client = TcpStream::connect(proxy)?;
    client.write_all(format!("CONNECT localhost:{port} HTTP/1.1\r\n\r\n").as_bytes())?;
    let mut answer = String::new();
    BufReader::new(client).read_line(&mut answer)?;
    Ok(answer)
}
```

</details>
