//! Zero-dependency human-readable duration parsing and formatting shared by
//! the `serde` data layer and the `gate` command (`--drain`, `[proxy]`
//! limits, and `--control` `drain` commands).

use std::fmt::Write as _;
use std::time::Duration;

/// Parses a human-readable duration such as `"300ms"`, `"10s"`, `"1m 30s"`,
/// or `"2s500ms"`.
pub(crate) fn parse(text: &str) -> Result<Duration, String> {
    let mut rest = text.trim();
    if rest.is_empty() {
        return Err("empty duration (expected e.g. `300ms`, `10s`, or `2m`)".into());
    }
    let mut total = Duration::ZERO;
    while !rest.is_empty() {
        let digits_end = rest
            .find(|c: char| !c.is_ascii_digit())
            .unwrap_or(rest.len());
        if digits_end == 0 {
            return Err(format!(
                "`{text}` is not a valid duration (expected number and unit like `10s`)"
            ));
        }
        let amount: u64 = rest[..digits_end]
            .parse()
            .map_err(|_| format!("duration `{text}` overflows"))?;
        rest = rest[digits_end..].trim_start();
        let unit_end = rest
            .find(|c: char| c.is_ascii_digit() || c.is_whitespace())
            .unwrap_or(rest.len());
        if unit_end == 0 {
            return Err(format!(
                "`{text}` is missing a duration unit (expected `ns`, `us`, `ms`, `s`, `m`, `h`, `d`, or `w`)"
            ));
        }
        let unit = &rest[..unit_end];
        let part = match unit {
            "ns" | "nsec" | "nsecs" => Duration::from_nanos(amount),
            "us" | "µs" | "μs" | "usec" | "usecs" => Duration::from_micros(amount),
            "ms" | "msec" | "msecs" => Duration::from_millis(amount),
            "s" | "sec" | "secs" | "second" | "seconds" => Duration::from_secs(amount),
            "m" | "min" | "mins" | "minute" | "minutes" => amount
                .checked_mul(60)
                .map(Duration::from_secs)
                .ok_or_else(|| format!("duration `{text}` overflows"))?,
            "h" | "hr" | "hrs" | "hour" | "hours" => amount
                .checked_mul(3_600)
                .map(Duration::from_secs)
                .ok_or_else(|| format!("duration `{text}` overflows"))?,
            "d" | "day" | "days" => amount
                .checked_mul(86_400)
                .map(Duration::from_secs)
                .ok_or_else(|| format!("duration `{text}` overflows"))?,
            "w" | "week" | "weeks" => amount
                .checked_mul(604_800)
                .map(Duration::from_secs)
                .ok_or_else(|| format!("duration `{text}` overflows"))?,
            other => {
                return Err(format!(
                    "unknown duration unit `{other}` in `{text}` (expected `ns`, `us`, `ms`, `s`, `m`, `h`, `d`, or `w`)"
                ));
            }
        };
        total = total
            .checked_add(part)
            .ok_or_else(|| format!("duration `{text}` overflows"))?;
        rest = rest[unit_end..].trim_start();
    }
    Ok(total)
}

/// Formats `duration` losslessly into a canonical human-readable string that
/// [`parse`] reads back to the exact same [`Duration`].
#[allow(dead_code)]
pub(crate) fn format(duration: Duration) -> String {
    if duration.is_zero() {
        return "0s".into();
    }
    let secs = duration.as_secs();
    let nanos = duration.subsec_nanos();
    let days = secs / 86_400;
    let rem = secs % 86_400;
    let hours = rem / 3_600;
    let rem = rem % 3_600;
    let mins = rem / 60;
    let s = rem % 60;
    let ms = u64::from(nanos / 1_000_000);
    let rem_ns = nanos % 1_000_000;
    let us = u64::from(rem_ns / 1_000);
    let ns = u64::from(rem_ns % 1_000);

    let mut out = String::new();
    for (value, unit) in [
        (days, "d"),
        (hours, "h"),
        (mins, "m"),
        (s, "s"),
        (ms, "ms"),
        (us, "us"),
        (ns, "ns"),
    ] {
        if value > 0 {
            if !out.is_empty() {
                out.push(' ');
            }
            let _ = write!(out, "{value}{unit}");
        }
    }
    out
}

#[cfg(feature = "serde")]
#[allow(dead_code)]
pub(crate) mod serde_duration {
    use std::time::Duration;

    use serde::{Deserialize, Deserializer, Serializer};

    pub(crate) fn serialize<S: Serializer>(
        duration: &Duration,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&super::format(*duration))
    }

    pub(crate) fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<Duration, D::Error> {
        let text = String::deserialize(deserializer)?;
        super::parse(&text).map_err(serde::de::Error::custom)
    }
}

#[cfg(feature = "serde")]
#[allow(dead_code)]
pub(crate) mod serde_opt_duration {
    use std::time::Duration;

    use serde::{Deserialize, Deserializer, Serializer};

    pub(crate) fn serialize<S: Serializer>(
        duration: &Option<Duration>,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        match duration {
            Some(value) => serializer.serialize_some(&super::format(*value)),
            None => serializer.serialize_none(),
        }
    }

    pub(crate) fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<Option<Duration>, D::Error> {
        let raw = Option::<String>::deserialize(deserializer)?;
        raw.map(|text| super::parse(&text).map_err(serde::de::Error::custom))
            .transpose()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_formats_and_round_trips_durations() {
        let cases = [
            ("0s", Duration::ZERO),
            ("1ns", Duration::from_nanos(1)),
            ("42us", Duration::from_micros(42)),
            ("42µs", Duration::from_micros(42)),
            ("250ms", Duration::from_millis(250)),
            ("10s", Duration::from_secs(10)),
            ("2m 30s", Duration::from_secs(150)),
            ("1h30m", Duration::from_secs(5_400)),
            ("1d 2h 3m 4s 5ms 6us 7ns", Duration::new(93_784, 5_006_007)),
            ("1w", Duration::from_secs(604_800)),
            ("2500ms", Duration::from_millis(2_500)),
        ];
        for (text, expected) in cases {
            assert_eq!(parse(text).unwrap(), expected, "parse({text})");
            let rendered = format(expected);
            assert_eq!(parse(&rendered).unwrap(), expected, "roundtrip({rendered})");
        }
        let max_rendered = format(Duration::MAX);
        assert_eq!(parse(&max_rendered).unwrap(), Duration::MAX);
    }

    #[test]
    fn rejects_invalid_durations() {
        for bad in [
            "",
            "   ",
            "10",
            "-5s",
            "abc",
            "10x",
            "999999999999999999999999s",
            "999999999999999999d",
        ] {
            assert!(parse(bad).is_err(), "expected error for `{bad}`");
        }
    }
}
