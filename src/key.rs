//! Connection keys (ADR 0010; docs/contract.md, "Connection key").

use std::fmt;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use ed25519_dalek::SigningKey;
use prost::Message;
use zeroize::{Zeroize, Zeroizing};

use crate::Error;
use crate::pb;

/// Starts the text form of a connection key.
const PREFIX: &str = "emberkey1_";
/// Bounds the text form, surrounding whitespace excluded.
const MAX_TEXT: usize = 4096;
/// Bounds a federated identity's token file path.
const MAX_TOKEN_FILE: usize = 4096;
/// Bounds a federated identity token (docs/contract.md, "Edge API", "Enrollment").
pub(crate) const MAX_ENROLLMENT_TOKEN: usize = 8 << 10;

/// Supplies a federated identity's tokens: one per registration, never concurrently, on Ember's background thread.
pub type TokenSource = Arc<dyn Fn() -> Result<String, Box<dyn std::error::Error + Send + Sync>> + Send + Sync>;

/// A connection key: the base URL of the platform's edge API and the enrollment credential instances register with
/// (an enrollment key or a federated identity). Read it with [`Key::parse`], [`Key::read_file`] or
/// [`Key::from_env`]. `Debug` and `Display` show only the credential id and platform URL, never key bytes or
/// tokens.
#[derive(Clone)]
pub struct Key {
    pub(crate) platform_url: reqwest::Url,
    pub(crate) credential: String,
    pub(crate) enrollment: Enrollment,
}

#[derive(Clone)]
pub(crate) enum Enrollment {
    /// An enrollment key, whose private key signs the registration.
    Key(Arc<SigningKey>),
    /// A federated identity whose registration carries a token; `None` until [`Key::with_token`] when the key names
    /// no token file.
    Federated(Option<TokenSource>),
}

impl Key {
    /// Decodes and validates the text form (`emberkey1_…`), surrounding whitespace ignored. Errors never quote the
    /// text.
    pub fn parse(text: &str) -> Result<Key, Error> {
        parse(text.as_bytes()).map_err(|e| match e {
            None => Error::config("connection key is not set (empty text)"),
            Some(e) => Error::config(format!("connection key: {e}")),
        })
    }

    /// Reads a file holding the text form [`Key::parse`] accepts. Errors name the file, never its contents.
    pub fn read_file(path: impl AsRef<Path>) -> Result<Key, Error> {
        let path = path.as_ref();
        let text = Zeroizing::new(
            std::fs::read(path).map_err(|e| Error::config(format!("read connection key {}: {e}", path.display())))?,
        );
        parse(&text).map_err(|e| match e {
            None => Error::config(format!("connection key file {} is empty", path.display())),
            Some(e) => Error::config(format!("connection key file {}: {e}", path.display())),
        })
    }

    /// The key from the environment: the text of `EMBER_KEY`, else the file `EMBER_KEY_FILE` names. `Ok(None)`
    /// when neither is set.
    pub fn from_env() -> Result<Option<Key>, Error> {
        if let Some(text) = std::env::var_os("EMBER_KEY").filter(|v| !v.is_empty()) {
            let text = Zeroizing::new(text.into_encoded_bytes());
            return parse(&text).map(Some).map_err(|e| match e {
                None => Error::config("EMBER_KEY is empty"),
                Some(e) => Error::config(format!("EMBER_KEY: {e}")),
            });
        }
        match std::env::var_os("EMBER_KEY_FILE").filter(|v| !v.is_empty()) {
            Some(path) => Key::read_file(PathBuf::from(path)).map(Some),
            None => Ok(None),
        }
    }

    /// Returns this federated identity's key with its tokens from `token` instead of its token file, such as tokens
    /// of a cloud metadata endpoint. `token` must return a JWT of at most 8 KiB its issuer signed for the
    /// credential's audience. It is called for every registration, so that it can return a fresh token.
    pub fn with_token<F, E>(mut self, token: F) -> Result<Key, Error>
    where
        F: Fn() -> Result<String, E> + Send + Sync + 'static,
        E: Into<Box<dyn std::error::Error + Send + Sync>>,
    {
        if matches!(self.enrollment, Enrollment::Key(_)) {
            return Err(Error::config("with_token needs a federated identity's connection key, not an enrollment key's"));
        }
        self.enrollment = Enrollment::Federated(Some(Arc::new(move || token().map_err(Into::into))));
        Ok(self)
    }

    /// The id of the key's enrollment credential, a UUID.
    pub fn credential(&self) -> &str {
        &self.credential
    }

    /// The base URL of the platform's edge API.
    pub fn platform_url(&self) -> &str {
        self.platform_url.as_str()
    }

    #[cfg(test)]
    pub(crate) fn token_source(&self) -> Option<&TokenSource> {
        match &self.enrollment {
            Enrollment::Federated(t) => t.as_ref(),
            Enrollment::Key(_) => None,
        }
    }
}

impl fmt::Display for Key {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "connection key for credential {} at {}", self.credential, self.platform_url)
    }
}

impl fmt::Debug for Key {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, f)
    }
}

/// Decodes the text form. `Err(None)` is empty text; error texts never quote the key.
fn parse(text: &[u8]) -> Result<Key, Option<String>> {
    let text = text.trim_ascii();
    if text.is_empty() {
        return Err(None);
    }
    let fail = |s: &str| Err(Some(s.to_owned()));
    if text.len() > MAX_TEXT {
        return Err(Some(format!("longer than {MAX_TEXT} bytes")));
    }
    let Some(b64) = text.strip_prefix(PREFIX.as_bytes()) else {
        return Err(Some(format!("does not start with {PREFIX}")));
    };
    if !b64.iter().all(|c| c.is_ascii_alphanumeric() || *c == b'-' || *c == b'_') {
        return fail("not unpadded base64url");
    }
    let Ok(raw) = URL_SAFE_NO_PAD.decode(b64).map(Zeroizing::new) else {
        return fail("not unpadded base64url");
    };
    if raw.len() < 4 {
        return fail("truncated");
    }
    let (msg, sum) = raw.split_at(raw.len() - 4);
    if crc32fast::hash(msg).to_be_bytes() != sum {
        return fail("checksum mismatch");
    }
    let Ok(mut m) = pb::ConnectionKey::decode(msg) else {
        return fail("message does not decode");
    };
    let key = from_message(&m);
    if let Some(pb::connection_key::Enrollment::EnrollmentSeed(seed)) = &mut m.enrollment {
        seed.zeroize();
    }
    key.map_err(|e| Some(e.to_owned()))
}

fn from_message(m: &pb::ConnectionKey) -> Result<Key, &'static str> {
    if m.platform_url.is_empty() {
        return Err("no platform URL");
    }
    let url = platform_url(&m.platform_url)?;
    let c = &m.credential;
    if c.len() != 16 {
        return Err("credential is not 16 bytes");
    }
    let credential = format_uuid(c.as_slice().try_into().unwrap());
    let enrollment = match &m.enrollment {
        Some(pb::connection_key::Enrollment::EnrollmentSeed(seed)) => {
            let seed: &[u8; 32] = seed.as_slice().try_into().map_err(|_| "enrollment seed is not 32 bytes")?;
            Enrollment::Key(Arc::new(SigningKey::from_bytes(seed)))
        }
        Some(pb::connection_key::Enrollment::Federated(f)) => {
            let path = &f.token_file;
            if path.len() > MAX_TOKEN_FILE {
                return Err("token file path is too long");
            }
            if path.contains('\0') {
                return Err("token file contains NUL");
            }
            Enrollment::Federated((!path.is_empty()).then(|| token_file(PathBuf::from(path))))
        }
        None => return Err("no enrollment credential"),
    };
    Ok(Key { platform_url: url, credential, enrollment })
}

/// Parses and checks a platform URL, from a key or an override: http or https, with a host, and no user
/// information, query or fragment.
pub(crate) fn platform_url(text: &str) -> Result<reqwest::Url, &'static str> {
    let url = reqwest::Url::parse(text).map_err(|_| "platform URL does not parse")?;
    if url.scheme() != "http" && url.scheme() != "https" {
        return Err("platform URL is not http or https");
    }
    if url.host_str().is_none_or(str::is_empty) {
        return Err("platform URL has no host");
    }
    if !url.username().is_empty() || url.password().is_some() {
        return Err("platform URL has user information");
    }
    if url.query().is_some() {
        return Err("platform URL has a query");
    }
    if url.fragment().is_some() {
        return Err("platform URL has a fragment");
    }
    Ok(url)
}

/// Reads the token file at every registration, such as a Kubernetes projected service account token the kubelet
/// rotates in place. Errors name the file, never its contents.
fn token_file(path: PathBuf) -> TokenSource {
    Arc::new(move || {
        use std::io::Read as _;
        let f = std::fs::File::open(&path).map_err(|e| format!("read enrollment token {}: {e}", path.display()))?;
        let mut b = Zeroizing::new(Vec::new());
        f.take(MAX_ENROLLMENT_TOKEN as u64 + 512)
            .read_to_end(&mut b)
            .map_err(|e| format!("read enrollment token {}: {e}", path.display()))?;
        let token = b.trim_ascii();
        if token.is_empty() {
            return Err(format!("enrollment token file {} is empty", path.display()).into());
        }
        if token.len() > MAX_ENROLLMENT_TOKEN {
            return Err(format!("enrollment token file {} holds more than {MAX_ENROLLMENT_TOKEN} bytes", path.display())
                .into());
        }
        Ok(String::from_utf8_lossy(token).into_owned())
    })
}

/// A UUID in canonical lowercase text form.
pub(crate) fn format_uuid(b: &[u8; 16]) -> String {
    let mut s = String::with_capacity(36);
    for (i, byte) in b.iter().enumerate() {
        if matches!(i, 4 | 6 | 8 | 10) {
            s.push('-');
        }
        s.push(char::from_digit((byte >> 4) as u32, 16).unwrap());
        s.push(char::from_digit((byte & 15) as u32, 16).unwrap());
    }
    s
}

/// Whether `s` is a UUID in canonical lowercase text form.
pub(crate) fn valid_uuid(s: &str) -> bool {
    s.len() == 36
        && s.bytes().enumerate().all(|(i, c)| match i {
            8 | 13 | 18 | 23 => c == b'-',
            _ => c.is_ascii_digit() || (b'a'..=b'f').contains(&c),
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn vectors() -> serde_json::Value {
        serde_json::from_str(include_str!("../tests/vectors/keys.json")).unwrap()
    }

    #[test]
    fn valid_keys() {
        for v in vectors()["valid"].as_array().unwrap() {
            let name = v["name"].as_str().unwrap();
            let text = v["text"].as_str().unwrap();
            for t in [text.to_owned(), format!("\n {text}\r\n")] {
                let k = Key::parse(&t).unwrap_or_else(|e| panic!("{name}: {e}"));
                assert_eq!(k.platform_url.as_str().trim_end_matches('/'), v["platform_url"].as_str().unwrap(), "{name}");
                assert_eq!(k.credential(), v["credential"].as_str().unwrap(), "{name}");
                match (&k.enrollment, v.get("enrollment_public_key")) {
                    (Enrollment::Key(sk), Some(public)) => {
                        let got: String = sk.verifying_key().as_bytes().iter().map(|b| format!("{b:02x}")).collect();
                        assert_eq!(got, public.as_str().unwrap(), "{name}");
                    }
                    (Enrollment::Federated(token), None) => {
                        assert_eq!(token.is_some(), !v["token_file"].as_str().unwrap().is_empty(), "{name}");
                    }
                    _ => panic!("{name}: wrong enrollment"),
                }
                let shown = format!("{k:?} {k}");
                assert!(!shown.contains(text), "{name}: printed the key");
            }
        }
    }

    #[test]
    fn invalid_keys() {
        for v in vectors()["invalid"].as_array().unwrap() {
            let name = v["name"].as_str().unwrap();
            let text = v["text"].as_str().unwrap();
            let err = Key::parse(text).err().unwrap_or_else(|| panic!("{name}: accepted"));
            if text.len() > 12 {
                assert!(!err.to_string().contains(&text[10..]), "{name}: error quotes the key");
            }
        }
    }

    #[test]
    fn with_token_only_for_federated() {
        let v = vectors();
        let enrollment = Key::parse(v["valid"][0]["text"].as_str().unwrap()).unwrap();
        assert!(enrollment.with_token(|| Ok::<_, std::io::Error>("t".into())).is_err());
        let federated = Key::parse(v["valid"][3]["text"].as_str().unwrap()).unwrap();
        assert!(federated.token_source().is_none());
        let federated = federated.with_token(|| Ok::<_, std::io::Error>("t".into())).unwrap();
        assert_eq!(federated.token_source().unwrap()().unwrap(), "t");
    }
}
