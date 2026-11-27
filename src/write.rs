//! What writing a report as data needs besides the names of its fields.

use std::io;

use serde::Serializer;

/// An error, as what it says.
pub(crate) fn error<S: Serializer>(error: &io::Error, data: S) -> Result<S::Ok, S::Error> {
    data.collect_str(error)
}
