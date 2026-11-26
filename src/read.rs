//! What stands for a limit of a proxy that the data leaves out.

use std::time::Duration;

/// How long a client may take to send its request, and an address to accept
/// a connection.
pub(crate) fn ten_seconds() -> Duration {
    Duration::from_secs(10)
}

/// How many connections are served at the same time.
pub(crate) fn sixty_four() -> usize {
    64
}
