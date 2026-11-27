//! What reading from data needs besides the names of the fields: what
//! stands for a limit of a proxy that the data leaves out, and an error
//! from what it says.

use std::io;
use std::time::Duration;

use serde::{Deserialize, Deserializer};

/// How long a client may take to send its request, and an address to accept
/// a connection.
pub(crate) fn ten_seconds() -> Duration {
    Duration::from_secs(10)
}

/// How many connections are served at the same time.
pub(crate) fn sixty_four() -> usize {
    64
}

/// An error that says what the data holds.
pub(crate) fn error<'de, D: Deserializer<'de>>(data: D) -> Result<io::Error, D::Error> {
    String::deserialize(data).map(io::Error::other)
}
