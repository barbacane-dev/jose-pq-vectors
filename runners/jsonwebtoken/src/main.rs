//! Runs the vectors through jsonwebtoken. A token is checked as `decode` checks
//! it, without the claims: the header is parsed, its `alg` must be the key's,
//! then the signature is verified. Build with `--features aws_lc_rs` or
//! `--features rust_crypto`.

use std::str::FromStr;

use jsonwebtoken::jwk::{Jwk, ThumbprintHash};
use jsonwebtoken::{crypto, decode_header, Algorithm, DecodingKey};
use serde_json::Value;

fn verify(jwk: &Value, token: &str) -> Result<(), String> {
    let jwk: Jwk = serde_json::from_value(jwk.clone()).map_err(|e| format!("jwk: {e}"))?;
    let key = DecodingKey::from_jwk(&jwk).map_err(|e| format!("key: {e}"))?;
    let key_alg = jwk
        .common
        .key_algorithm
        .ok_or("jwk: no alg")?
        .to_string();
    let key_alg = Algorithm::from_str(&key_alg).map_err(|e| format!("jwk alg: {e}"))?;
    let header = decode_header(token).map_err(|e| format!("header: {e}"))?;
    if header.alg != key_alg {
        return Err(format!("header alg {:?} is not the key's {key_alg:?}", header.alg));
    }
    let (message, signature) = token.rsplit_once('.').ok_or("not a JWS")?;
    match crypto::verify(signature, message.as_bytes(), &key, header.alg) {
        Ok(true) => Ok(()),
        Ok(false) => Err("signature does not verify".into()),
        Err(e) => Err(format!("verify: {e}")),
    }
}

fn thumbprint(jwk: &Value) -> Result<String, String> {
    let jwk: Jwk = serde_json::from_value(jwk.clone()).map_err(|e| format!("jwk: {e}"))?;
    jwk.thumbprint(ThumbprintHash::SHA256).map_err(|e| format!("thumbprint: {e}"))
}

fn main() {
    let mut counts = [0usize; 3]; // as expected, not as expected, not supported
    for path in std::env::args().skip(1) {
        let data: Value = serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
        for test in data["tests"].as_array().unwrap() {
            let id = test["id"].as_str().unwrap();
            let (ok, got) = match test["kind"].as_str().unwrap() {
                "verify" => {
                    let got = verify(&test["jwk"], test["jws"].as_str().unwrap());
                    let valid = got.is_ok();
                    (valid == (test["expected"] == "valid"), got.err().unwrap_or_else(|| "valid".into()))
                }
                "thumbprint" => match thumbprint(&test["jwk"]) {
                    Ok(t) => (t == test["thumbprint"].as_str().unwrap(), t),
                    Err(e) => (false, e),
                },
                _ => {
                    counts[2] += 1;
                    println!("n/a  {id}: private JWKs cannot be imported");
                    continue;
                }
            };
            counts[if ok { 0 } else { 1 }] += 1;
            let level = test["level"].as_str().unwrap_or("");
            println!("{} {id} [{}{}]: {got}", if ok { "ok  " } else { "FAIL" }, test["expected"].as_str().unwrap_or("match"), if level.is_empty() { String::new() } else { format!(", {level}") });
        }
    }
    println!("{} as expected, {} not, {} not supported", counts[0], counts[1], counts[2]);
}
