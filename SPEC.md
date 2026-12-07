# gate

Connect each connection accepted on a socket to its destination, or refuse it, and copy the bytes both ways. It serves the socket as a proxy that lets a connection through when its host and port are on the caller's list.

This describes the crate as it is on `main` on 7 December 2026.

## Scope

What it does:

- Serves a listening TCP socket that it is given as a proxy, in whatever network that socket lives.
- Serves three kinds of client on that one socket: one that asks to connect with `CONNECT host:port`, one that asks for a page over plain HTTP by the address of the page, and one that speaks SOCKS 5.
- Lets a connection through when its host and port are on the caller's list, and refuses everything else.
- Looks names up on its own side, so the client needs no name service.
- Reaches an address on this machine or on a private network only when the list holds that address itself.
- Copies the bytes both ways as they are.
- Tells the caller what happens to each connection.
- Goes out through another HTTP proxy when it is told of one.
- Takes a new list while it serves.
- Stops when the caller drops it.
- Is a library, and a command that does the same from a description.

It is built on the `wire` crate, which serves the socket and copies the bytes. The gate adds what a proxy is: it reads the request, decides with the list, connects, answers and reports.

What it does not do:

- Read what a connection carries, beyond the head of a request for a page. Encryption stays between the client and its destination.
- Carry UDP, or the traffic of a program that does not use a proxy.
- Say who it is to the proxy that it goes out through, or go out through one that speaks SOCKS.
- Check which address a name leads to when it goes out through another proxy, which is the one that looks the name up.
- Ask a client of SOCKS who it is, listen for a connection on its behalf, or speak an earlier version of SOCKS.

What it must not know:

- Anything of its caller. A caller gives it a listening socket and a list. Where the socket lives and who connects to it is the caller's business.

## Rules

### The socket and its connections

- The caller gives the gate a TCP socket that listens already. The gate opens none itself.
- The gate serves the socket on threads of its own, and each connection on a thread of that connection.
- It numbers the connections from 1, in the order it accepted them.
- It serves no more connections at the same time than `max_connections`. A client that comes while that many are open waits until one of them has ended.
- A connection counts from the moment it is accepted until it ends: while its request is read, while its destination is opened, and while its bytes are copied.

### What a client sends first

- The first byte of a connection tells what the client speaks: a byte of 5 is SOCKS 5, and anything else is HTTP. The gate looks at that byte without taking it.
- A client has `request_limit` to send its whole request, counted from the moment the gate takes the connection. A client that sends one byte at a time, each in time, is still refused when the whole has not come in time.
- A client that sends nothing in time is answered as a client of HTTP.
- The gate takes nothing from the connection after the request. What the client sends right after its request, even in the same piece, goes to the destination.
- Once the request is read, `request_limit` no longer holds.
- A program goes through the gate when its environment names it, as in `HTTPS_PROXY=http://127.0.0.1:3128`, or `ALL_PROXY=socks5h://127.0.0.1:3128` for one that speaks SOCKS. With the `h`, the program leaves names to the gate, which is what a list of names needs.

### A request of HTTP

- A request ends with an empty line. The gate reads up to that line and no further.
- The gate gives a request up once more than 8192 bytes have come without that end.
- A request is text. Its first line is a method, a target and a version, with one space between them. The version is `HTTP/1.0` or `HTTP/1.1`.
- A request that is not so cannot be read: bytes that are not text, a first line that is not three words or that has two spaces together, another version.
- The method `CONNECT` makes it a request to connect. Any other method makes it a request for a page.

### A request to connect

- The target of a request to connect is a host, a colon and a port, as in `CONNECT example.com:443 HTTP/1.1`. This is what a program sends when `HTTPS_PROXY` names the proxy.
- The port is written with digits only, and is from 1 to 65535.
- The host is a name, an IPv4 address, or an IPv6 address between brackets.
- A name is made of the letters of ASCII, digits, `-`, `.` and `_`. It is not empty and has at most 253 characters. The gate drops a final dot and puts the name in lower case.
- An IPv6 address is put in its usual form: `[2001:DB8:0:0::7]:80` asks for the address `2001:db8::7`.
- A target that is none of this cannot be read:
  - one with no host or no port;
  - a port that is 0, above 65535, signed or not a number;
  - a host with a `/` or a `@` in it;
  - an IPv6 address without its brackets;
  - brackets around a name.
- The headers of a request to connect change nothing.
- Once the way to the destination is open, the gate answers `HTTP/1.1 200 Connection established` and an empty line. Then it copies the bytes.

### A request for a page

- The target of a request for a page is the address of the page, which starts with `http://`, in capitals or not, as in `GET http://example.com/ HTTP/1.1`. This is what a program sends when `HTTP_PROXY` names the proxy.
- The host of the address is what stands before the first `/` or `?`. It is read as the host of a request to connect is, with a port or without one. A page with no port is on port 80.
- An address with no host, or with a user before its host as in `http://user@example.com/`, cannot be read.
- A request with any other target names no destination, and is refused for that:
  - a path alone, as in `GET / HTTP/1.1`;
  - an address that is not over plain HTTP, as in `GET https://example.com/ HTTP/1.1`;
  - a host and a port alone;
  - `OPTIONS * HTTP/1.1`.
- The gate passes the request on to the destination before anything else, as the server of the page takes it:
  - The first line has the method and the version that the client wrote, and the path in the place of the address. A page with no path has the path `/`. A `?` that follows the host directly comes after that `/`.
  - A `Host` header comes next. It holds the host that the address names, as the address writes it, with its port when it has one. What the client wrote for one is dropped, so that a request cannot be for another site than the one that was let through.
  - The client's headers follow in their order, without the ones that were for the proxy: `host`, `connection`, `keep-alive`, `proxy-connection` and `proxy-authorization`, in capitals or not. A line that starts with a space or a tab goes on with the header before it, and is kept or dropped with it.
  - `Connection: close` comes last, then the empty line.
- That server answers the client itself, and closes: a connection carries one such request.
- What follows the head of the request, such as the body of a `POST`, is copied to the destination with the bytes of the connection.
- The gate writes no answer of its own to a request for a page that went on. It answers one that it refuses. One that it cannot write to the destination is refused as not reachable.

### A client of SOCKS 5

- The gate speaks version 5 of SOCKS (RFC 1928).
- The client first offers the ways it has to say who it is. The gate takes one way only, the one that asks for nothing. It answers with the bytes 5 and 0, and reads the request.
- A client that does not offer that way is answered with the bytes 5 and `0xff`, then with the reply to a request that cannot be read, and is closed.
- The request names its destination by an IPv4 address, by an IPv6 address, or by a name. A name is read as one of HTTP is: the same characters, at most 253 of them, put in lower case.
- Of what a client can ask for, the gate does one thing: connect. A request for anything else, such as to listen for a connection, is refused as one that names no destination.
- A request with another version, another kind of address, a name that is not one, or the port 0 cannot be read.
- The offer and the request together come within `request_limit`.
- The destination is judged by the same list as one of HTTP.
- An answer to a request is ten bytes: the version, the reply, and an address and a port that are left empty. They stand for the address the gate connected from, which no client needs.

### A destination as text

- A destination is a host and a port. As text it is the host, a colon and the port, as in `example.com:443`. An IPv6 address stands between brackets, as in `[2001:db8::7]:443`.
- The port is written with digits only, and is from 1 to 65535.
- In a list, a `*` in the place of the port stands for every port. In a `Destination` that is the port `EVERY_PORT`, which is 0. No connection is ever asked for with it.
- The host is kept as it is written. An IPv6 address between brackets is put in its usual form: `[2001:DB8:0:0::7]:443` has the host `2001:db8::7`.
- A destination that is written as text reads back as the same destination.
- A text is not a destination when it lacks a host or a port, when its port is 0, above 65535, signed or a word, when its host has a colon outside brackets, or when its brackets do not hold an IPv6 address.
- Such a text is refused with these words, with the text in the place of `example.com`: "`example.com` is not a host, a colon and a port, which is from 1 to 65535, or `*` in a list".

### The list

- The list holds destinations. A destination is on the list when one entry stands for its host and for its port.
- A destination that is not on the list is refused. An empty list lets nothing through.
- An entry stands for one port, or for every port when its port is `*`.
- The host of an entry is one of four:

| The host of an entry | Stands for | Does not stand for |
|---|---|---|
| A name, such as `example.com` | That name | `www.example.com`, `notexample.com`, `example.com.evil.test` |
| `*.` and a name, such as `*.example.com` | Every name under that name, however deep: `www.example.com`, `a.b.example.com` | The name itself, `example.com`; `notexample.com`; `www.example.com.evil.test` |
| An address, such as `192.0.2.7` or `2001:db8::7` | That address | Any other address |
| `*` alone | Every name, and every address that is not local | An address that is local |

- Names are compared without regard to case. A final dot of an entry is dropped.
- A `*` anywhere else in a host stands for nothing: the entries `*example.com`, `www.*.com` and `*.` let nothing through.
- No entry for names stands for an address: `*.0.0.1` does not stand for `127.0.0.1`.
- An address is compared as an address, not as text: `2001:db8:0:0:0:0:0:7` is `2001:db8::7`. An IPv4 address that is written as IPv6, such as `::ffff:192.0.2.7`, is that IPv4 address.
- So `example.com:*` is every port of one name, `*:443` is one port of every host, and `*:*` is everything but what is local.
- A destination that the list does not hold is refused before any name is looked up and before anything is connected to.

### Local addresses

- An address is local when it is on this machine or on a network that is not the public one:
  - Over IPv4: the loopback (127.0.0.0/8), the private ranges (10.0.0.0/8, 172.16.0.0/12 and 192.168.0.0/16), the shared range (100.64.0.0/10), the link-local range (169.254.0.0/16), 0.0.0.0/8, multicast (224.0.0.0/4) and broadcast (255.255.255.255).
  - Over IPv6: the loopback (::1), the unspecified address (::), and the unique local (fc00::/7), link-local (fe80::/10) and multicast (ff00::/8) ranges.
- A local address is reached only when the list holds that address itself, with a port that stands for the one asked for. This holds whether the client asked for the address or for a name that leads to it.
- A client that asks for a local address that the list does not hold is refused as not listed, also when the list holds `*`.
- A client that asks for a name on the list is let through to the addresses that the name leads to, but the local ones that the list does not hold. When none is left, it is refused, and the reason says that the address is local.
- A listed name can then not be pointed at a service that only this machine or its network should reach.
- The gate connects to the address that it just checked, so the name cannot lead somewhere else in between.

### Reaching a destination

- The gate looks a name up itself. A name that cannot be looked up is not reachable.
- It tries the addresses in the order that the lookup gives them, and keeps the first that accepts the connection.
- Each address has `connect_limit` to accept.
- When none accepts, the destination is not reachable, and the refusal holds the error of the last address tried.

### Going out through another proxy

- With `through`, the gate connects to no destination itself. It asks the other proxy, which speaks HTTP, for each destination that its own list lets through.
- The list decides first. What it does not hold is refused, and never reaches the other proxy.
- The gate looks the name of the other proxy up, and tries each of its addresses, each with `connect_limit`. The other proxy is reached wherever it is, on the list or not.
- When the other proxy cannot be reached, the destination is not reachable.
- For a request to connect, of HTTP or of SOCKS, the gate sends the other proxy a `CONNECT` for the destination. It then waits for the answer, for up to `connect_limit` more. Any status in the 200s opens the way.
- Any other status makes the destination not reachable, and the error says "the proxy it goes out through answered" and the status. No whole answer in time makes it not reachable too, and the error says "the proxy it goes out through said nothing".
- A request for a page is not asked for first. It goes on to the other proxy as a proxy takes it, with the address of the page in the place of the path, and that proxy answers the client. The gate reports the connection as let through, whatever that proxy answers.
- The other proxy looks the names up, so the gate cannot see which address a name leads to. A name on the list is let through whatever it leads to.
- An address that a client asks for as such is still checked: a local one is let through only when the list holds it.

### What a client is told

| What happened | The `Refusal` | Answer of HTTP | Reply of SOCKS | In a line |
|---|---|---|---|---|
| The request cannot be read, or does not come in time | `Unreadable` | `HTTP/1.1 400 Bad Request` | 1 | `unreadable request` |
| The request names no destination | `NotATunnel` | `HTTP/1.1 405 Method Not Allowed`, with `Allow: CONNECT` | 7 | `not a request for a destination` |
| The destination is not on the list | `NotListed` | `HTTP/1.1 403 Forbidden` | 2 | `not listed` |
| The destination is on the list, and every address it leads to is local and not on the list itself | `Local` | `HTTP/1.1 403 Forbidden` | 2 | `local address not listed` |
| The destination cannot be reached | `Unreachable`, with the error | `HTTP/1.1 502 Bad Gateway` | 4 | `unreachable: ` and the error |

- A connection that is let through gets the reply 0 of SOCKS, or the 200 of a request to connect.
- Each answer of HTTP to a refusal says `Content-Length: 0`.
- The gate closes a connection that it refuses.
- A client that has left gets no answer. Its refusal is reported all the same.

### Copying the bytes

- Once a connection is let through, the gate copies what each side sends to the other, as it is.
- Bytes go on as they come, without waiting for a full packet.
- A side that has finished sending ends that way only: the other side is told, and may still send.
- The connection ends when both sides have finished sending, or when one of them breaks.
- With `idle_limit`, it also ends once neither side has sent anything for that long, both ways together. A side that takes nothing for that long ends it too.
- Without `idle_limit`, a connection may be quiet for as long as it likes.
- `idle_limit` holds from the moment the connection is let through. Before that, `request_limit` and `connect_limit` do.

### Reports

- The gate tells the caller three things of a connection: it was let through, it was refused and why, it ended and how many bytes it carried each way.
- A report holds the number of the connection, the destination it asked for, and what happened.
- The destination is as the gate read it: a name in lower case, an address in its usual form. There is none when the request could not be read, or named no destination.
- A connection that is let through has two reports: one when the way is open, and one when it ends. A connection that is refused has one.
- The bytes are counted from the moment the connection is let through: `sent` from the client to the destination, and `received` from the destination to the client. The request, the answer of the gate, and the head of a request for a page are not counted.
- The function of the caller is called from the threads of the gate. Two calls may run at the same time, and the reports of two connections come in any order. A connection waits while the function runs for it.
- A report is written as one line, whose parts have one space between them:

| What happened | The line |
|---|---|
| Let through | The number, `allowed`, the destination |
| Refused | The number, `refused`, the destination, why |
| Ended | The number, `ended`, the destination, `sent`, the bytes from the client, `received`, the bytes from the destination |

- In a line, a `-` stands for the destination when there is none. Why a connection was refused is the text in the last column of the table of refusals.

### A new list

- The caller can replace the list while the gate serves.
- A connection is judged by the list as it is when the gate takes the connection, before its request is read.
- A connection that was let through before goes on, whatever the new list says of its destination.
- Nothing else of a proxy changes while it serves.

### Stopping

- The gate stops when the caller drops it: the listening socket closes and every connection ends.
- The last reports are made before the drop returns.
- A client that has not sent its request yet is closed at once: the drop does not wait for `request_limit`.
- A connection that is still being opened ends within `connect_limit`.

### A proxy and its reports as data

- With the feature `serde`, a `Proxy` is read from any format that `serde` knows, and written to it in the form it is read from.
- Its keys have the names of its fields. A key that is none of them is an error.
- `allow` must be there. Each other key may be left out. The table of the command's description says what then stands for it.
- A destination is its text, in the list and in `through`.
- A limit of time is a text that `humantime-serde` reads, such as `"10s"`.
- A report is read and written too: the number of the connection, its destination if it has one, and what happened. What happened, and why a connection was refused, have their names in lower case with a hyphen between the words.
- The error of a destination that could not be reached is written as what it says. One that is read back says the same, and has no kind.

## The library

- Serve a listening TCP socket as a proxy, with `serve`. It takes the socket, a `Proxy` and a function of the caller. It gives a `Gate`, or the error when it cannot start to serve.
- Describe the proxy with a `Proxy`: its list `allow`, and `request_limit`, `connect_limit`, `max_connections`, `idle_limit` and `through`. In code each one is given. The values that stand for a missing one exist only when a proxy is read from data.
- Name a host and a port with a `Destination`, which has a `host` and a `port`: an entry of the list, the proxy to go out through, or what a report says was asked for.
- Read a `Destination` from text, and write it as text. A text that is not one gives a `NotADestination`, which says what is wrong.
- Write an entry for every port with `EVERY_PORT`.
- Be told what happens to each connection: the function gets a `Report`, which has the `connection`, the `destination` and the `event`.
- Tell the events apart with `Event`: `Allowed`, `Refused` with a `Refusal`, and `Ended` with `sent` and `received`.
- Tell the refusals apart with `Refusal`: `Unreadable`, `NotATunnel`, `NotListed`, `Local`, and `Unreachable` with the error.
- Write a `Report` or a `Refusal` as text: a report is the one line that the rules give.
- Replace the list while the gate serves, with `allow` of the `Gate`.
- Stop the gate by dropping the `Gate`.

The features in `Cargo.toml`:

- `serde`: a `Proxy` and a `Destination` are read from data and written as data, and so are the reports of a gate. It brings in `serde` and `humantime-serde`.
- `command`: the `gate` command and what reads its chain. It turns `serde` on, and brings in `clic`.
- `default` is `command`.
- With neither feature, the crate is the library and depends on `wire` alone.

## The command

The command has one verb, `serve`.

```text
gate serve [<file> | <operation>]...
```

`gate serve` is followed by its description as a chain, which the `clic` crate reads. It serves the address that the description names as the proxy that it describes, until it is killed.

**The chain**

- A chain is any number of arguments, each a TOML file or an operation on one key, applied in order. The description is read once, from what the whole chain leaves.
- A file is laid over what came before it. A table is merged with the table of the same key, and anything else takes the place of what was there. The list `allow` is replaced whole.
- An operation works on a path: the keys that lead to a value, joined by dots. `proxy.idle_limit=5m` puts a value at a path. With a `+` before it, nothing may be there yet. With a `~` before it, something must be there already. A `-` and a path removes what is there, which must be something.
- The value of an operation is read as what its key takes: a text as it is typed, or a number, as in `listen=127.0.0.1:3128`. A value that is written as TOML is read as TOML, as in `'proxy.allow=["example.com:443"]'`.
- An argument that is not written as an operation is a file.
- The command takes no option.

**The description** holds what the library is given, under the same names.

| Key | In | What it holds | Must be given | Without it |
|---|---|---|---|---|
| `listen` | The top | The address to listen on, as a text: an address, a colon and a port, such as `"127.0.0.1:3128"`. A name is refused. With port 0, the system chooses a free one. | Yes | |
| `allow` | `[proxy]` | The list: texts, each a destination, such as `"example.com:443"`, `"*.example.com:443"`, `"192.0.2.7:443"`, `"[2001:db8::7]:443"`, `"example.com:*"` or `"*:443"` | Yes | |
| `request_limit` | `[proxy]` | A time as a text: how long a client may take to send its request | No | `"10s"` |
| `connect_limit` | `[proxy]` | A time as a text: how long each address of a destination may take to accept the connection | No | `"10s"` |
| `max_connections` | `[proxy]` | A whole number: how many connections it serves at the same time | No | 64 |
| `idle_limit` | `[proxy]` | A time as a text: how long a connection that was let through may be quiet, both ways together, before it ends | No | It may be quiet for as long as it likes |
| `through` | `[proxy]` | A text: another HTTP proxy to go out through, as a host, a colon and a port, such as `"proxy.example.com:8080"` | No | The gate connects to the destinations itself |

- A key that is none of these is an error, and nothing is served.

**What it prints**

- On its output, first `listening on` and the address it listens on. When `listen` has port 0, this line tells the port.
- Then one line for each report, as it happens. The rules give the three forms of the line.
- `list read again`, each time it takes the list again.
- On its error output, `gate: ` and what is wrong.
- A reader of its output that has left is not an error.

**The list, read again**

- Once a second, the command looks at each file of its chain: when it was last written and how long it is, or that it is not there. At its start it notes this before it reads the files, so that no change is missed.
- When one of them differs, it reads the whole chain again, files and operations.
- From a chain that is right, it takes the list alone, and prints `list read again`. It prints this also when the list is the same as before.
- The other keys are those of its start. A new `listen` or a new limit changes nothing.
- The whole description has to be right, not the list alone. A chain that has become wrong changes nothing: the command says what is wrong on its error output, and goes on with the list it had.
- No connection ends for a new list.
- A chain with no file is never read again.

**How it ends**

- It ends with 1 when it cannot serve what it is given, and says why on its error output:
  - no verb, or another one than `serve`, for which it says how it is used;
  - a file that cannot be read;
  - an operation that cannot be done;
  - a key that the description does not have;
  - a key that must be given and is not;
  - a value that its key does not take, such as an entry of the list that is not a destination;
  - an address that it cannot listen on, such as one that is taken, for which the message starts with that address.
- It ends with no other code. Once it serves, it does not end by itself, so it never ends with 0.
- It ends when it is killed, and every connection ends with it.

**What a description cannot say**, and only the library does:

- Serve a socket that exists already, such as one that listens in another network.
- Give the reports to the code of a caller.

**Examples**

The README holds two examples, each as a file with its commands and with the same done with the library. The tests run the code alone. The files and the commands are copied here as they are. A line that starts with `$` is typed in a shell, in the folder that holds the file. The destinations are servers on the loopback. The commands use `python3` for a web server, and `curl` for a client.

Let the destinations of a list through, and refuse the rest:

```toml
# gate.toml
listen = "127.0.0.1:3129"

[proxy]
# A web server of this machine, by its address and by a name that leads to
# it. An address of this machine is reached only when the list holds that
# address itself, whichever name a client asks for. Then one name, and every
# name under another, both on port 443 alone.
allow = ["127.0.0.1:8733", "localhost:8733", "example.com:443", "*.example.net:443"]
```

The gate serves three kinds of client on one port. With `-p`, `curl` asks for a connection, as a program does for an `https` address when `HTTPS_PROXY` names the proxy. Without it, `curl` asks for the page itself, as a program does for an `http` address when `HTTP_PROXY` names the proxy. With `--socks5-hostname`, it speaks SOCKS 5 and leaves names to the gate. Each gets the page.

Then four requests that the list does not hold: a page and a connection of SOCKS for another name, a connection to another name, and one to a listed name on another port. The name `localhost` is let through, since its address is listed too.

Operations start two more gates from the same file. One has `localhost` alone on its list: it refuses it, since that name leads to this machine and its address is not listed. The other goes out through the first, as a gate does on a host that reaches nothing by itself.

Last, the lines that the first gate printed, sorted by the number of their connection. Each connection that was let through also says, when it ends, how many bytes it carried each way, which depends on the versions of `curl` and of `python3`: one such line is cut short here, and the others are left out.

```console
$ echo "a page of the server" > page.txt
$ python3 -m http.server --bind 127.0.0.1 8733 > /dev/null 2>&1 & server=$!
$ until curl -sf -o /dev/null http://127.0.0.1:8733/; do sleep 0.1; done
$ gate serve gate.toml > reports.txt & gate=$!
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
$ gate serve gate.toml listen=127.0.0.1:3130 'proxy.allow=["localhost:8733"]' > alone.txt & alone=$!
$ until grep -q listening alone.txt; do sleep 0.1; done
$ curl -s -o /dev/null -w '%{http_connect}\n' -p -x 127.0.0.1:3130 http://localhost:8733/
403
$ gate serve gate.toml listen=127.0.0.1:3131 proxy.through=127.0.0.1:3129 > inside.txt & inside=$!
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
$ kill $server $gate $alone $inside
```

Learn what a program needs, then hold it to that:

```toml
# learn.toml
listen = "127.0.0.1:3135"

[proxy]
# Every host that is not on this machine or on a private network, with every
# port. Then this machine's loopback, which the first entry does not stand
# for, with every port too.
allow = ["*:*", "127.0.0.1:*"]
```

A program is run once behind a gate that lets everything through, and what the gate prints is the list that the program needs. Here the program asks for a web server of this machine. Then the file is given that list alone: the gate takes it within a second or so, while it serves and without ending a connection, and from then on refuses the rest.

```console
$ python3 -m http.server --bind 127.0.0.1 8741 > /dev/null 2>&1 & server=$!
$ until curl -sf -o /dev/null http://127.0.0.1:8741/; do sleep 0.1; done
$ gate serve learn.toml > asked.txt & gate=$!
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
$ kill $server $gate
```

## Requirements and limits

- A Unix system. It has only been run on Linux.
- The commands of the README's examples need `python3` and `curl`. No test runs them.
- A request of HTTP is given up once more than 8192 bytes have come without its end. So is the answer of the proxy that the gate goes out through.
- A name has at most 253 characters, and only the letters of ASCII, digits, `-`, `.` and `_`.
- A connection carries one request for a page, and a page is asked for over plain HTTP only.
- `listen` takes one address, and no name.
- The command looks at its files once a second, so it takes a new list within a second or so. A change that leaves a file's time and length as they were is not seen.
- A list of host names can be bypassed by domain fronting: a client that asks for an allowed name and then speaks to another site behind the same server is let through.

## Files

- `Cargo.toml`: the features, the command, and what the crate depends on.
- `README.md`: the scope, the command and the examples. It is also the documentation of the library.
- `src/lib.rs`: what a caller uses: a destination, a proxy, a report, a gate, and `serve`. It has no header of its own: its top is the README.
- `src/allow.rs`: the list of a proxy: what is on it, and which addresses must be on it themselves.
- `src/http.rs`: the HTTP that a proxy speaks with its client: reading the request for a destination, which asks to connect to it or for a page of it, and answering it.
- `src/proxy.rs`: what a proxy does with one connection before any byte is copied: it reads the connection's request, decides whether its destination is allowed, connects to it, and answers.
- `src/socks.rs`: the SOCKS that a proxy speaks with its client, in its version 5: reading the request to connect to a destination, and answering it.
- `src/text.rs`: a destination as text: a host, a colon and a port, with an IPv6 address between brackets.
- `src/read.rs`: what reading from data needs besides the names of the fields: what stands for a limit of a proxy that the data leaves out, and an error from what it says. It is built with the feature `serde`.
- `src/write.rs`: what writing a report as data needs besides the names of its fields. It is built with the feature `serde`.
- `src/main.rs`: the `gate` command: it serves the address that its description names as the proxy that it describes, prints what happens to each connection, and takes the list again each time a file of its chain changes.
- `tests/gate.rs`: each test serves a real listening socket on the loopback as a proxy, and talks to it as a client would.
- `tests/command.rs`: the `gate` command, run as a user runs it: what it prints for each connection, and what it refuses to serve.
- `tests/data.rs`: a proxy and the reports of a gate as data: what is written is read back the same.
- `tests/trial/mod.rs`: starts a command in a test, gives the lines it prints as they come, and kills it when the test lets go of it.

## Tests

The tests need no internet: the proxies and the destinations are on the loopback. The tests of the command start it with `tests/trial/mod.rs`.

- **The list** (in `src/allow.rs`). What each kind of entry stands for and what it does not: a name, every name under a name, a `*` inside a name, a `*` alone, an entry for every port, an address, an IPv4 address written as IPv6. Which addresses are local and which are public, with the edges of the private ranges and of the shared range.
- **A destination as text** (in `src/text.rs`). Every kind of host with every kind of port reads back from its text as itself. Texts that lack a host or a port are refused.
- **A request of HTTP** (in `src/http.rs`). Addresses of both families are read. A request that names no destination is told from one that cannot be read, over many malformed first lines. A request for a page goes on with its path, with port 80 when it has none, with the host of its address, without the headers that were for the proxy and their continued lines, and with the order to close. Both forms of it, for a server and for a proxy, differ by the address alone.
- **Refusals by the list** (in `tests/gate.rs`). A destination that is not listed gets 403, and nothing is connected to. A listed name that leads to this machine is refused when its address is not listed. The entry for everything opens nothing of this machine, by address or by name, until the address is listed.
- **A new list** (in `tests/gate.rs`). What is asked for after it is judged by it, and a connection that was let through before still carries bytes.
- **Limits** (in `tests/gate.rs`). A quiet connection ends after `idle_limit` and reports what it carried. A request of 8193 bytes with no end gets 400. A request that comes one byte at a time gets 400 once `request_limit` has passed.
- **A request for a page** (in `tests/gate.rs`). It reaches its server as that server takes it, with the body that follows it, and the server's answer reaches the client. A page of a destination that is not listed gets 403, and a path alone gets 405.
- **SOCKS 5** (in `tests/gate.rs`). It is served on the same socket as HTTP, by the same list, for an address of either family and for a name. Bytes go both ways. Each refusal has the reply of the protocol, and a client that only offers a password is told that no way is taken.
- **Another proxy** (in `tests/gate.rs`). A connection and a request for a page go through two gates. What the inner list does not hold never reaches the outer one. What the outer one refuses is not reachable, with its status in the error.
- **Bytes and reports** (in `tests/gate.rs`). What a client sends in the same piece as its request reaches the destination. Each report has the right number, destination and count of bytes each way.
- **Stopping** (in `tests/gate.rs`). The last reports are made before the drop returns. The drop does not wait for a client that has not asked yet.
- **The command** (in `tests/command.rs`). It prints where it listens, with a port that the system chose, then the line of each report. Its description is what its chain leaves. A wrong key, a wrong entry, a taken address and an operation that cannot be done each end it with 1, with what is wrong on its error output and nothing served. It takes the list again when its file changes, and keeps the list it had when the file has become wrong.
- **As data** (in `tests/data.rs`). A proxy with every kind of entry, with its limits and without them, is read back as it was written. So is a report of each thing that can happen, and the error of a destination that could not be reached keeps what it says.
- **The README.** `cargo test` runs its examples in code as tests of the documentation. No test reads the files of its examples or types their commands. One did until 7 December 2026: the decisions say why it is gone.

## Decisions

- **The library is frozen.** Nothing in it changes without the owner's yes: not to fix a bug, not to add a feature. Whoever finds something wrong or missing says what it is and what the change would be, and waits. This is the owner's rule of 26 November 2026: "those libraries should be stable from now on. do not make a change to those libraries without my approval (bug fixing, adding feature, etc)".
- **The crate is called `gate`.** It was `relay` until 7 December 2026. The owner asked "how should we rename relay ?", was proposed `gate`, and answered: "ok, let's use gate". The crate, its library, its command and the type of what serves took the name. Nothing else changed: the proxy, the keys of a description and the lines of a report are as they were.
- **An independent library.** Another project could use it, so it is a solution of its own, with its own tests, and it knows nothing of the projects that use it. The owner's rule, in `AGENTS.md`.
- **A generic solution.** By the owner's rule, an independent library does not assume who uses it: when it can offer everything its mechanism allows, it does. Before the freeze, the libraries went through a round of generic features, which the owner approved one by one.
- **A proxy with a list of what is allowed.** What is not on the list is refused. The owner agreed in November 2026 that a program which is confined goes out only through a proxy with such a list, with the network off otherwise.
- **A library and a command.** By the owner's rule, a crate that does a job is both. The command does the job from a description that holds what the library is given, under the same names, and it can do nothing that the library cannot.
- **A chain.** The command takes its description as a chain of TOML files and operations, which the owner designed on 26 November 2026, because one TOML file for each call does not suit what changes at each call. In the owner's words, the arguments are "just a list of strings, multiple toml / override can be chained". No key has a `--` before it. A list of plain values, such as `allow`, stays a list and is replaced whole.
- **One place for each thing.** By the owner's rule, every piece of logic lives in one place. Serving a socket and copying bytes are in the `wire` crate, and the gate holds only what a proxy is.
- **It names no other component.** Its README, its comments, its messages and its examples name no other component, but the libraries it is built on. The one line that may is the line of the README that says what the crate must not know. Where the crate has a limit, it states the limit and stops. This is the owner's rule, recalled on 25 November 2026: "What did I say about not spilling information between library / crates ?"
- **Few examples.** By the owner's rule, a README shows a few toy examples, each showing several capabilities, with comments that name each one. An example is a file for the command, with the same in code folded below it. The tests run the code.
- **Tests.** By the owner's rule, the tests cover what is critical or difficult and nothing else, with the edge cases, and check properties in place of single examples. The crate is tested on its own.
- **A repository of its own, and no `test-support`.** On 5 December 2026 the owner wrote of the libraries: "I'm thinking about moving the libraries to their own individual repo, to make sure they are developped independently, with their initial spec." On 7 December 2026 the owner was asked: "Shall I move `gate` to its own repo now, the same way as `wire`? That means its three command tests are kept with their helper inside, the README test is dropped, there is no `test-support`, and the tag is `v0.1.0`." The owner answered: "yes move it ! that's the whole point of renaming it". `test-support` is a crate of the repository that this crate came from. The tests of the command used it to start the command and to read what it prints: what they need of it is now `tests/trial/mod.rs`. One more test typed the commands that the README shows and compared what they print: it is removed, and nothing takes its place.

Not confirmed by the owner:

- That the freeze covers the README and the tests of the crate is a reading that the owner was told and did not correct.
- The `~` of an operation that must change what is there. The owner asked for the operation. The sign was chosen for them, and they have not objected.
- An operation with `~` needs its exact path to be there, so it refuses a key that the files leave out: `~proxy.idle_limit=5m` is refused with "nothing is at `proxy.idle_limit`".
- The value of an operation is read as what its key takes, and as TOML when it is written as TOML.
- That the rule on naming no other component also covers the toy names of examples is a reading, not the owner's words.
- The type of what serves was `Relay` and is `Gate`, as the crate. The owner chose the name of the crate, and was not asked about the type.

## Not built

Nothing is planned.

## Open

Nothing is open.
