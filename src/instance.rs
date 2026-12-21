//! What an instance registers with (ADR 0009; docs/contract.md, "Edge API", "Registration").

use std::collections::HashMap;
use std::net::IpAddr;

use crate::Error;

pub(crate) const MAX_NAME: usize = 256;
const MAX_PARAMS: usize = 32;
const MAX_KEY: usize = 64;
const MAX_VALUE: usize = 256;

/// Validates the configured name and params and returns what the instance registers with: the name, defaulting to
/// the hostname, and params with the well-known ones the SDK fills (all but `ip`, found at registration) where none
/// is set. A default that is not in its well-known format is omitted.
pub(crate) fn describe(
    name: Option<String>,
    params: HashMap<String, String>,
    started: std::time::SystemTime,
) -> Result<(String, HashMap<String, String>), Error> {
    let host = hostname();
    let name = match name {
        Some(n) if valid_text(&n, MAX_NAME) => n,
        Some(_) => {
            return Err(Error::config(format!(
                "instance name is not 1-{MAX_NAME} bytes of UTF-8 without control characters"
            )));
        }
        None => host.clone().filter(|h| valid_text(h, MAX_NAME)).unwrap_or_else(|| "unknown".into()),
    };
    let mut out = HashMap::with_capacity(params.len() + 6);
    for (k, v) in params {
        check_param(&k, &v).map_err(|e| Error::config(format!("instance params: {e}")))?;
        out.insert(k, v);
    }
    let defaults = [
        ("host", host.unwrap_or_default()),
        ("pid", std::process::id().to_string()),
        ("started_at", rfc3339_utc(started)),
        ("sdk", "rust".to_owned()),
        ("sdk_version", env!("CARGO_PKG_VERSION").to_owned()),
    ];
    for (k, v) in defaults {
        if !out.contains_key(k) && check_param(k, &v).is_ok() {
            out.insert(k.to_owned(), v);
        }
    }
    let n = out.len() + usize::from(!out.contains_key("ip"));
    if n > MAX_PARAMS {
        return Err(Error::config(format!(
            "instance params: {n} params with the SDK's well-known ones, more than {MAX_PARAMS}"
        )));
    }
    Ok((name, out))
}

fn hostname() -> Option<String> {
    #[cfg(unix)]
    {
        let mut buf = [0u8; 256];
        // SAFETY: gethostname writes at most buf.len() bytes into buf.
        if unsafe { libc_gethostname(buf.as_mut_ptr().cast(), buf.len()) } == 0 {
            let end = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
            return String::from_utf8(buf[..end].to_vec()).ok().filter(|s| !s.is_empty());
        }
        None
    }
    #[cfg(not(unix))]
    {
        std::env::var("COMPUTERNAME").ok().filter(|s| !s.is_empty())
    }
}

#[cfg(unix)]
unsafe extern "C" {
    #[link_name = "gethostname"]
    fn libc_gethostname(name: *mut std::ffi::c_char, len: usize) -> i32;
}

/// `t` in RFC 3339, UTC, whole seconds.
fn rfc3339_utc(t: std::time::SystemTime) -> String {
    let secs = t.duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_secs()) as i64;
    let (days, rem) = (secs.div_euclid(86_400), secs.rem_euclid(86_400));
    // Civil from days (Howard Hinnant's algorithm).
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    format!("{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}Z", rem / 3600, rem % 3600 / 60, rem % 60)
}

/// Whether `s` is 1 to `max` bytes without control characters.
pub(crate) fn valid_text(s: &str, max: usize) -> bool {
    !s.is_empty() && s.len() <= max && !s.chars().any(char::is_control)
}

/// Whether `s` is 1-64 of `[a-z0-9_.-]`, the form of param keys and of the `sdk` param.
fn valid_key(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= MAX_KEY
        && s.bytes().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, b'_' | b'.' | b'-'))
}

fn lower_hex(s: &str) -> bool {
    s.bytes().all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
}

/// Checks a param, and the format of a well-known one. Errors name the key, never the value.
pub(crate) fn check_param(k: &str, v: &str) -> Result<(), String> {
    if !valid_key(k) {
        return Err(format!("key {k:?} is not 1-{MAX_KEY} of [a-z0-9_.-]"));
    }
    if !valid_text(v, MAX_VALUE) {
        return Err(format!("{k} is not 1-{MAX_VALUE} bytes of UTF-8 without control characters"));
    }
    let ok = match k {
        "host" | "sdk_version" => !v.chars().any(char::is_whitespace),
        "ip" => v.parse::<IpAddr>().is_ok_and(|a| canonical_ip(a).to_string() == v),
        "pid" => v.parse::<u32>().is_ok_and(|n| n > 0) && !v.starts_with('0') && !v.starts_with('+'),
        "started_at" => rfc3339(v),
        "sdk" => valid_key(v),
        "machine_id" => v.len() == 32 && lower_hex(v),
        "commit" => (v.len() == 40 || v.len() == 64) && lower_hex(v),
        _ => true,
    };
    if ok { Ok(()) } else { Err(format!("{k} is not in its well-known format (docs/contract.md, \"Edge API\")")) }
}

/// An IPv4-mapped IPv6 address as IPv4.
pub(crate) fn canonical_ip(a: IpAddr) -> IpAddr {
    match a {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(a, IpAddr::V4),
        a => a,
    }
}

/// Whether `s` is an RFC 3339 date-time: `YYYY-MM-DDTHH:MM:SS[.frac](Z|±HH:MM)`.
fn rfc3339(s: &str) -> bool {
    let b = s.as_bytes();
    let digits = |r: std::ops::Range<usize>| b.get(r).is_some_and(|d| d.iter().all(u8::is_ascii_digit));
    if b.len() < 20 || !digits(0..4) || b[4] != b'-' || !digits(5..7) || b[7] != b'-' || !digits(8..10) {
        return false;
    }
    if !matches!(b[10], b'T' | b't') || !digits(11..13) || b[13] != b':' || !digits(14..16) || b[16] != b':' {
        return false;
    }
    if !digits(17..19) {
        return false;
    }
    let num = |r: std::ops::Range<usize>| s[r].parse::<u32>().unwrap();
    let (mo, d, h, mi, sec) = (num(5..7), num(8..10), num(11..13), num(14..16), num(17..19));
    if !(1..=12).contains(&mo) || !(1..=31).contains(&d) || h > 23 || mi > 59 || sec > 60 {
        return false;
    }
    let mut i = 19;
    if b[i] == b'.' {
        i += 1;
        let start = i;
        while i < b.len() && b[i].is_ascii_digit() {
            i += 1;
        }
        if i == start {
            return false;
        }
    }
    match &b[i..] {
        [b'Z' | b'z'] => true,
        [b'+' | b'-', ..] => b.len() == i + 6 && digits(i + 1..i + 3) && b[i + 3] == b':' && digits(i + 4..i + 6),
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_and_overrides() {
        let started = std::time::UNIX_EPOCH + std::time::Duration::from_secs(1_765_360_042);
        let params = HashMap::from([("region".to_owned(), "eu-west".to_owned()), ("sdk".to_owned(), "custom".to_owned())]);
        let (name, p) = describe(Some("web-1".into()), params, started).unwrap();
        assert_eq!(name, "web-1");
        assert_eq!(p["started_at"], "2025-12-10T09:47:22Z");
        assert_eq!(p["sdk"], "custom");
        assert_eq!(p["region"], "eu-west");
        assert_eq!(p["pid"], std::process::id().to_string());
        assert!(!p.contains_key("ip"));
    }

    #[test]
    fn invalid_params() {
        let now = std::time::SystemTime::now();
        for (k, v) in [("Region", "x"), ("ip", "::ffff:10.0.0.1"), ("pid", "012"), ("commit", "abc"), ("host", "a b")] {
            let params = HashMap::from([(k.to_owned(), v.to_owned())]);
            assert!(describe(None, params, now).is_err(), "{k}={v}");
        }
        assert!(describe(Some("bad\nname".into()), HashMap::new(), now).is_err());
        let many: HashMap<_, _> = (0..27).map(|i| (format!("k{i}"), "v".to_owned())).collect();
        assert!(describe(None, many, now).is_err());
    }

    #[test]
    fn well_known_formats() {
        assert!(check_param("ip", "10.0.0.1").is_ok());
        assert!(check_param("ip", "2001:db8::1").is_ok());
        assert!(check_param("started_at", "2025-12-10T09:47:22.5+01:00").is_ok());
        assert!(check_param("started_at", "2025-12-10 09:47:22Z").is_err());
        assert!(check_param("commit", &"a".repeat(40)).is_ok());
    }
}
