//! What reading from data needs besides the names of the fields: what
//! stands for a limit of a proxy that the data leaves out, keepalive
//! shorthand, and an error from what it says.

use std::io;
use std::time::Duration;

use serde::{Deserialize, Deserializer};
use wire::{EndReason, Keepalive};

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
    #[serde(with = "crate::duration::serde_duration")]
    idle: Duration,
    #[serde(with = "crate::duration::serde_duration")]
    interval: Duration,
    count: u32,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum KeepaliveInput {
    Idle(#[serde(with = "crate::duration::serde_duration")] Duration),
    Full(KeepaliveRepr),
}

/// Reads an optional TCP keepalive specification, accepting either a duration
/// shorthand (converted via [`Keepalive::from_idle`]) or a full `{ idle,
/// interval, count }` table.
pub(crate) fn keepalive<'de, D: Deserializer<'de>>(data: D) -> Result<Option<Keepalive>, D::Error> {
    let input = Option::<KeepaliveInput>::deserialize(data)?;
    Ok(input.map(|value| match value {
        KeepaliveInput::Idle(idle) => Keepalive::from_idle(idle),
        KeepaliveInput::Full(full) => Keepalive::new(full.idle, full.interval, full.count),
    }))
}

/// Reads a kebab-case [`EndReason`].
pub(crate) fn end_reason<'de, D: Deserializer<'de>>(data: D) -> Result<EndReason, D::Error> {
    let text = String::deserialize(data)?;
    match text.as_str() {
        "eof" => Ok(EndReason::Eof),
        "idle" => Ok(EndReason::Idle),
        "max-duration" => Ok(EndReason::MaxDuration),
        "max-bytes" => Ok(EndReason::MaxBytes),
        "broken" => Ok(EndReason::Broken),
        "closed" => Ok(EndReason::Closed),
        "stopped" => Ok(EndReason::Stopped),
        other => Err(serde::de::Error::unknown_variant(
            other,
            &[
                "eof",
                "idle",
                "max-duration",
                "max-bytes",
                "broken",
                "closed",
                "stopped",
            ],
        )),
    }
}
