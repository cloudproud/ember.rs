//! Redaction settings (docs/contract.md, "Redaction"). edge-core validates and applies the rules. Before that,
//! the span exporter also checks the rules on SQL attributes it replaces.

use std::ffi::OsString;
use std::path::Path;

use prost::Message;
use zeroize::{Zeroize, Zeroizing};

use crate::{Error, pb};

/// Bytes of an identity key, surrounding whitespace excluded.
const IDENTITY_KEY_BYTES: std::ops::RangeInclusive<usize> = 32..=1024;

/// The rules of `EMBER_REDACT`. Text that is not UTF-8 is an error: ignoring it would send what it was to redact.
pub(crate) fn rules_from_env() -> Result<String, Error> {
    std::env::var_os("EMBER_REDACT")
        .unwrap_or_default()
        .into_string()
        .map_err(|_| Error::config("EMBER_REDACT is not valid UTF-8"))
}

/// The identity key: the text of `EMBER_IDENTITY_KEY`, or the file `EMBER_IDENTITY_KEY_FILE` names.
pub(crate) fn identity_key_from_env() -> Result<Option<Zeroizing<Vec<u8>>>, Error> {
    identity_key(std::env::var_os("EMBER_IDENTITY_KEY"), std::env::var_os("EMBER_IDENTITY_KEY_FILE"))
}

/// Errors name the file, never its contents.
fn identity_key(text: Option<OsString>, file: Option<OsString>) -> Result<Option<Zeroizing<Vec<u8>>>, Error> {
    let text = text.filter(|v| !v.is_empty()).map(|v| Zeroizing::new(v.into_encoded_bytes()));
    match (text, file.filter(|v| !v.is_empty())) {
        (Some(_), Some(_)) => Err(Error::config("set EMBER_IDENTITY_KEY or EMBER_IDENTITY_KEY_FILE, not both")),
        (None, Some(path)) => {
            let path = Path::new(&path);
            let key = std::fs::read(path)
                .map(Zeroizing::new)
                .map_err(|e| Error::config(format!("read EMBER_IDENTITY_KEY_FILE {}: {e}", path.display())))?;
            if key.trim_ascii().is_empty() {
                return Err(Error::config(format!("EMBER_IDENTITY_KEY_FILE {} is empty", path.display())));
            }
            Ok(Some(key))
        }
        (text, None) => Ok(text),
    }
}

/// The encoded `Redaction` for every producer, or `None` without settings. Rules are checked by edge-core only.
pub(crate) fn encode(rules: String, identity_key: Option<&[u8]>) -> Result<Option<Zeroizing<Vec<u8>>>, Error> {
    let key = identity_key.map(<[u8]>::trim_ascii);
    if key.is_some_and(|k| !IDENTITY_KEY_BYTES.contains(&k.len())) {
        return Err(Error::config(format!(
            "the identity key (EMBER_IDENTITY_KEY or Config::identity_key) is not {}-{} bytes",
            IDENTITY_KEY_BYTES.start(),
            IDENTITY_KEY_BYTES.end()
        )));
    }
    if rules.is_empty() && key.is_none() {
        return Ok(None);
    }
    let mut settings = pb::Redaction { rules, identity_key: key.unwrap_or_default().to_vec() };
    let encoded = Zeroizing::new(settings.encode_to_vec());
    settings.identity_key.zeroize();
    Ok(Some(encoded))
}

#[cfg(test)]
mod tests {
    use super::*;

    const KEY: &str = "0123456789abcdef0123456789abcdef";

    #[test]
    fn identity_keys_from_the_environment() {
        let dir = std::env::temp_dir().join(format!("ember-{}", crate::request_id()));
        std::fs::create_dir(&dir).unwrap();
        let file = |name: &str, text: &str| {
            std::fs::write(dir.join(name), text).unwrap();
            Some(dir.join(name).into_os_string())
        };
        let good = file("good", &format!(" {KEY}\n"));
        let from_file = identity_key(Some("".into()), good.clone()).unwrap().unwrap();
        let settings = encode(String::new(), Some(&from_file)).unwrap().unwrap();
        assert_eq!(pb::Redaction::decode(settings.as_slice()).unwrap().identity_key, KEY.as_bytes());
        assert_eq!(identity_key(Some(KEY.into()), None).unwrap().unwrap().as_slice(), KEY.as_bytes());
        assert!(identity_key(None, Some("".into())).unwrap().is_none());

        let both = identity_key(Some(KEY.into()), good).unwrap_err();
        assert!(!both.to_string().contains(KEY));
        assert!(identity_key(None, file("empty", " \n")).is_err());
        assert!(identity_key(None, Some(dir.join("absent").into_os_string())).is_err());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn identity_key_length() {
        for (n, valid) in [(0, false), (31, false), (32, true), (1024, true), (1025, false)] {
            let key = format!("{}\n", "k".repeat(n));
            assert_eq!(encode(String::new(), Some(key.as_bytes())).is_ok(), valid, "{n}");
        }
    }
}
