//! What writing a proxy or report as data needs besides the names of its
//! fields.

use std::io;
use std::time::Duration;

use serde::{Serialize, Serializer};
use wire::{EndReason, Keepalive};

/// An error, as what it says.
pub(crate) fn error<S: Serializer>(error: &io::Error, data: S) -> Result<S::Ok, S::Error> {
    data.collect_str(error)
}

#[derive(Serialize)]
struct KeepaliveRepr {
    #[serde(with = "crate::duration::serde_duration")]
    idle: Duration,
    #[serde(with = "crate::duration::serde_duration")]
    interval: Duration,
    count: u32,
}

/// Writes an optional TCP keepalive specification in full `{ idle, interval,
/// count }` form so round-trips preserve every parameter.
pub(crate) fn keepalive<S: Serializer>(
    value: &Option<Keepalive>,
    data: S,
) -> Result<S::Ok, S::Error> {
    let repr = value.map(|k| KeepaliveRepr {
        idle: k.idle,
        interval: k.interval,
        count: k.count,
    });
    repr.serialize(data)
}

/// Writes an [`EndReason`] in kebab-case.
pub(crate) fn end_reason<S: Serializer>(reason: &EndReason, data: S) -> Result<S::Ok, S::Error> {
    let text = match reason {
        EndReason::Eof => "eof",
        EndReason::Idle => "idle",
        EndReason::MaxDuration => "max-duration",
        EndReason::MaxBytes => "max-bytes",
        EndReason::Broken => "broken",
        EndReason::Closed => "closed",
        EndReason::Stopped => "stopped",
        _ => "unknown",
    };
    data.serialize_str(text)
}
