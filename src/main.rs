//! The `relay` command: serves the address that its description names as
//! the proxy that it describes, prints what happens to each connection,
//! and takes the list again each time a file of its chain changes.

use std::env;
use std::error::Error;
use std::ffi::OsString;
use std::fs;
use std::io::{self, Write};
use std::net::{SocketAddr, TcpListener};
use std::path::PathBuf;
use std::process::ExitCode;
use std::thread;
use std::time::{Duration, SystemTime};

use relay::Proxy;
use serde::Deserialize;

/// What the command is given.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Serve {
    /// The address to listen on. With port 0, the system chooses a free one.
    listen: SocketAddr,
    proxy: Proxy,
}

fn main() -> ExitCode {
    let failure = match cli_support::chain("relay", &["serve"], env::args_os().skip(1)) {
        Ok((_, chain)) => serve(&chain).to_string(),
        Err(usage) => usage,
    };
    eprintln!("relay: {failure}");
    ExitCode::FAILURE
}

/// Serves what a chain describes, until the command is killed. Returns
/// only why it cannot.
fn serve(chain: &[OsString]) -> Box<dyn Error> {
    // The state of the files is noted before they are read, so that no
    // change is missed.
    let files = cli_support::files(chain);
    let mut seen = written(&files);
    let relay = match start(chain) {
        Ok(relay) => relay,
        Err(error) => return error,
    };
    // The relay serves on its own threads. This one gives it the list of
    // the chain again each time one of its files changes: the other keys
    // are those of the start.
    loop {
        thread::sleep(Duration::from_secs(1));
        let now = written(&files);
        if now == seen {
            continue;
        }
        seen = now;
        match cli_support::described::<Serve>(chain) {
            Ok(Serve { proxy, .. }) => {
                relay.allow(proxy.allow);
                say("list read again");
            }
            // The list stays as it was.
            Err(error) => eprintln!("relay: {error}"),
        }
    }
}

/// What tells that one of these files has changed: for each, when it was
/// last written and how long it is, or `None` when it is not there.
fn written(files: &[PathBuf]) -> Vec<Option<(SystemTime, u64)>> {
    let state = |file: &PathBuf| {
        let file = fs::metadata(file).ok()?;
        Some((file.modified().ok()?, file.len()))
    };
    files.iter().map(state).collect()
}

/// Starts to serve what a chain describes, and says where it listens.
fn start(chain: &[OsString]) -> Result<relay::Relay, Box<dyn Error>> {
    let Serve { listen, proxy } = cli_support::described(chain)?;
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
