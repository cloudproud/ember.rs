//! Request signatures: the RFC 9421 profile of the edge API (docs/contract.md, "Edge API", "Signatures").

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use ed25519_dalek::{Signer as _, SigningKey};
use sha2::{Digest, Sha256};

/// The headers that sign a POST.
pub(crate) struct Signed {
    pub content_digest: String,
    pub signature_input: String,
    pub signature: String,
}

/// Signs a POST to `path` with `body`, covering `@method`, `@path`, `content-digest` and, when given,
/// `idempotency-key`, with `key` under `keyid` at the Unix time `created`.
pub(crate) fn sign(path: &str, body: &[u8], idempotency_key: Option<&str>, keyid: &str, key: &SigningKey, created: i64)
-> Signed {
    let content_digest = format!("sha-256=:{}:", STANDARD.encode(Sha256::digest(body)));
    let mut base = format!("\"@method\": POST\n\"@path\": {path}\n\"content-digest\": {content_digest}\n");
    let mut params = String::from(r#"("@method" "@path" "content-digest""#);
    if let Some(k) = idempotency_key {
        base.push_str("\"idempotency-key\": ");
        base.push_str(k.trim());
        base.push('\n');
        params.push_str(r#" "idempotency-key""#);
    }
    params.push_str(&format!(r#");created={created};keyid="{keyid}";alg="ed25519""#));
    base.push_str("\"@signature-params\": ");
    base.push_str(&params);
    let signature = format!("edge=:{}:", STANDARD.encode(key.sign(base.as_bytes()).to_bytes()));
    Signed { content_digest, signature_input: format!("edge={params}"), signature }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(s: &str) -> Vec<u8> {
        (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
    }

    #[test]
    fn vectors() {
        let v: serde_json::Value = serde_json::from_str(include_str!("../tests/vectors/signatures.json")).unwrap();
        for c in v["cases"].as_array().unwrap() {
            let name = c["name"].as_str().unwrap();
            assert_eq!(c["method"], "POST", "{name}");
            let key = SigningKey::from_bytes(&hex(c["seed"].as_str().unwrap()).try_into().unwrap());
            let idempotency = c["headers"].get("idempotency-key").and_then(|v| v.as_str());
            let s = sign(
                c["path"].as_str().unwrap(),
                &hex(c["body_hex"].as_str().unwrap()),
                idempotency,
                c["keyid"].as_str().unwrap(),
                &key,
                c["created"].as_i64().unwrap(),
            );
            let e = &c["expect"];
            assert_eq!(s.content_digest, e["content-digest"].as_str().unwrap(), "{name}");
            assert_eq!(s.signature_input, e["signature-input"].as_str().unwrap(), "{name}");
            assert_eq!(s.signature, e["signature"].as_str().unwrap(), "{name}");
        }
    }
}
