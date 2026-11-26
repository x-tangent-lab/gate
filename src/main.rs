//! The `relay` command: serves the address that a file names as the proxy
//! that the file describes, prints what happens to each connection, and
//! takes the list of the file again each time the file changes.

use std::env;
use std::error::Error;
use std::fs;
use std::io::{self, Write};
use std::net::{SocketAddr, TcpListener};
use std::path::Path;
use std::process::ExitCode;
use std::thread;
use std::time::{Duration, SystemTime};

use relay::Proxy;
use serde::Deserialize;

/// What a file describes.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Serve {
    /// The address to listen on. With port 0, the system chooses a free one.
    listen: SocketAddr,
    proxy: Proxy,
}

fn main() -> ExitCode {
    let failure = match cli_support::file("relay", "serve", env::args_os().skip(1)) {
        Ok(file) => serve(&file).to_string(),
        Err(usage) => usage,
    };
    eprintln!("relay: {failure}");
    ExitCode::FAILURE
}

/// Serves what a file describes, until the command is killed. Returns only
/// why it cannot.
fn serve(file: &Path) -> Box<dyn Error> {
    // The state of the file is noted before the file is read, so that no
    // change is missed.
    let mut seen = written(file);
    let relay = match start(file) {
        Ok(relay) => relay,
        Err(error) => return error,
    };
    // The relay serves on its own threads. This one gives it the list of
    // the file again each time the file changes: the other keys are those
    // of the start.
    loop {
        thread::sleep(Duration::from_secs(1));
        let now = written(file);
        if now == seen {
            continue;
        }
        seen = now;
        match cli_support::read::<Serve>(file) {
            Ok(Serve { proxy, .. }) => {
                relay.allow(proxy.allow);
                say("list read again");
            }
            // The list stays as it was.
            Err(error) => eprintln!("relay: {error}"),
        }
    }
}

/// What tells that a file has changed: when it was last written, and how
/// long it is. It is `None` for a file that is not there.
fn written(file: &Path) -> Option<(SystemTime, u64)> {
    let file = fs::metadata(file).ok()?;
    Some((file.modified().ok()?, file.len()))
}

/// Starts to serve what a file describes, and says where it listens.
fn start(file: &Path) -> Result<relay::Relay, Box<dyn Error>> {
    let Serve { listen, proxy } = cli_support::read(file)?;
    let listener = TcpListener::bind(listen).map_err(|error| format!("{listen}: {error}"))?;
    say(&format!("listening on {}", listener.local_addr()?));
    Ok(relay::serve(listener, proxy, |report| {
        say(&report.to_string());
    })?)
}

/// Prints one line. A reader that has left is not an error.
fn say(line: &str) {
    let _ = writeln!(io::stdout(), "{line}");
}
