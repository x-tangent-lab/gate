//! The `relay` command: serves the address that a file names as the proxy
//! that the file describes, and prints what happens to each connection.

use std::env;
use std::error::Error;
use std::io::{self, Write};
use std::net::{SocketAddr, TcpListener};
use std::path::Path;
use std::process::ExitCode;
use std::thread;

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
    match start(file) {
        // The relay serves on its own threads, and ends with the command.
        Ok(_relay) => loop {
            thread::park();
        },
        Err(error) => error,
    }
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
