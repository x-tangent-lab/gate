//! What reading from data needs besides the names of the fields: what
//! stands for a limit of a proxy that the data leaves out, keepalive
//! shorthand, and an error from what it says.

use std::io;
use std::time::Duration;

use serde::{Deserialize, Deserializer};
use wire::tcp::Keepalive;

use crate::{DEFAULT_CONNECT_LIMIT, DEFAULT_MAX_CONNECTIONS, DEFAULT_REQUEST_LIMIT};

/// Default request timeout when omitted in serialized data.
pub(crate) fn request_limit() -> Duration {
    DEFAULT_REQUEST_LIMIT
}

/// Default per-address connect timeout when omitted in serialized data.
pub(crate) fn connect_limit() -> Duration {
    DEFAULT_CONNECT_LIMIT
}

/// Default concurrency limit when omitted in serialized data.
pub(crate) fn max_connections() -> usize {
    DEFAULT_MAX_CONNECTIONS
}

/// An error that says what the data holds.
pub(crate) fn error<'de, D: Deserializer<'de>>(data: D) -> Result<io::Error, D::Error> {
    String::deserialize(data).map(io::Error::other)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct KeepaliveRepr {
    #[serde(with = "humantime_serde")]
    idle: Duration,
    #[serde(with = "humantime_serde")]
    interval: Duration,
    count: u32,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum KeepaliveInput {
    Idle(#[serde(with = "humantime_serde")] Duration),
    Full(KeepaliveRepr),
}

/// Reads an optional TCP keepalive specification, accepting either a duration
/// shorthand (converted via [`Keepalive::from_idle`]) or a full `{ idle,
/// interval, count }` table.
pub(crate) fn keepalive<'de, D: Deserializer<'de>>(data: D) -> Result<Option<Keepalive>, D::Error> {
    let input = Option::<KeepaliveInput>::deserialize(data)?;
    Ok(input.map(|value| match value {
        KeepaliveInput::Idle(idle) => Keepalive::from_idle(idle),
        KeepaliveInput::Full(full) => Keepalive {
            idle: full.idle,
            interval: full.interval,
            count: full.count,
        },
    }))
}
