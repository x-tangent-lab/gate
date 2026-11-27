//! The `relay` command, run as a user runs it: what it prints for each
//! connection, and what it refuses to serve.

use std::fs;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::Path;
use std::process::Command;
use std::thread;
use std::time::Duration;

use test_support::trial::{self, Trial};

/// Longer than anything here takes, so that a failure is not a hang.
const PATIENCE: Duration = Duration::from_secs(5);

/// Starts the command on a file that holds this text, followed by these
/// operations.
fn start(name: &str, text: &str, operations: &[&str]) -> Trial {
    let file = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("command-{name}.toml"));
    fs::write(&file, text).unwrap();
    let mut command = Command::new(env!("CARGO_BIN_EXE_relay"));
    trial::start(command.arg("serve").arg(&file).args(operations)).unwrap()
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

/// The command says where it listens, which its description may leave to
/// the system, then one line for each thing that happens to a connection,
/// as it happens. Its description is what its chain leaves: here a file
/// gives a list, and operations replace the list and say where to listen.
#[test]
fn it_says_where_it_listens_and_what_happens_to_each_connection() {
    // A destination that sends five bytes and closes.
    let server = TcpListener::bind("127.0.0.1:0").unwrap();
    let destination = server.local_addr().unwrap();
    thread::spawn(move || {
        for connection in server.incoming() {
            let _ = connection.unwrap().write_all(b"hello");
        }
    });
    let file = "[proxy]\nallow = [\"example.org:443\"]\n";
    let list = format!("proxy.allow=[\"{destination}\"]");
    let relay = start("reports", file, &["listen=127.0.0.1:0", &list]);

    let line = || relay.line().expect("a line");
    let listening = line();
    let proxy = listening.strip_prefix("listening on ").expect("where");
    let proxy: SocketAddr = proxy.parse().unwrap();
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
}

/// A key that the description does not have, an entry of the list that is
/// not a destination, an address that is taken, and an operation that
/// cannot be done each end the command. It says what is wrong, and has
/// served nothing.
#[test]
fn a_description_that_is_wrong_serves_nothing_and_says_what_is_wrong() {
    let holder = TcpListener::bind("127.0.0.1:0").unwrap();
    let taken = holder.local_addr().unwrap();
    let file = |listen: &str, proxy: &str| format!("{listen}\n[proxy]\n{proxy}\n");
    let free = "listen = \"127.0.0.1:0\"";
    let list = "allow = [\"example.com:443\"]";
    for (name, text, operation, said) in [
        ("top", file("listn = \"127.0.0.1:0\"", list), "", "`listn`"),
        ("proxy", file(free, "alow = []"), "", "`alow`"),
        (
            "entry",
            file(free, "allow = [\"example.com\"]"),
            "",
            "`example.com` is not a host",
        ),
        (
            "taken",
            file(&format!("listen = \"{taken}\""), list),
            "",
            &taken.to_string(),
        ),
        // An operation that is wrong is named as it was typed.
        (
            "typed",
            file(free, list),
            "proxy.max_connections=many",
            "`proxy.max_connections=many`: ",
        ),
        (
            "absent",
            file(free, list),
            "~proxy.idle_limit=5m",
            "nothing is at `proxy.idle_limit`",
        ),
    ] {
        let operations: &[&str] = if operation.is_empty() {
            &[]
        } else {
            &[operation]
        };
        let relay = start(name, &text, operations);
        assert_eq!(relay.line(), None, "{name}");
        let (status, complaint) = relay.ended().expect("the command ends");
        assert_eq!(status, Some(1), "{name}");
        assert!(complaint.contains(said), "{name}: {complaint}");
    }
}

/// The command takes the list of its file again when the file changes, and
/// says so. A file that has become wrong changes nothing: the command goes
/// on with the list it had.
#[test]
fn it_takes_the_list_of_its_file_again_when_the_file_changes() {
    let server = TcpListener::bind("127.0.0.1:0").unwrap();
    let destination = server.local_addr().unwrap();
    thread::spawn(move || {
        for connection in server.incoming() {
            let _ = connection.unwrap().write_all(b"hello");
        }
    });
    let text = |list: &str| format!("listen = \"127.0.0.1:0\"\n[proxy]\nallow = [{list}]\n");
    let relay = start("changes", &text(""), &[]);
    let file = Path::new(env!("CARGO_TARGET_TMPDIR")).join("command-changes.toml");

    let line = || relay.line().expect("a line");
    let listening = line();
    let proxy: SocketAddr = listening
        .strip_prefix("listening on ")
        .unwrap()
        .parse()
        .unwrap();
    let request = format!("CONNECT {destination} HTTP/1.1\r\n\r\n");
    assert!(ask(proxy, &request).starts_with("HTTP/1.1 403 "));
    assert_eq!(line(), format!("1 refused {destination} not listed"));

    fs::write(&file, text(&format!("\"{destination}\""))).unwrap();
    assert_eq!(line(), "list read again");
    assert!(ask(proxy, &request).starts_with("HTTP/1.1 200 "));
    assert_eq!(line(), format!("2 allowed {destination}"));
    assert_eq!(line(), format!("2 ended {destination} sent 0 received 5"));

    // Long enough for the command to have looked at the file again.
    fs::write(&file, text("\"not a destination\"")).unwrap();
    thread::sleep(Duration::from_millis(1500));
    assert!(ask(proxy, &request).starts_with("HTTP/1.1 200 "));
    assert_eq!(line(), format!("3 allowed {destination}"));
}
