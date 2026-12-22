# Differential test against Cloudflare's `web-bot-auth` crate

`TestDifferential` in `differential_test.go` checks every request of `corpus.json` with Aegis and compares the
answers with those of Cloudflare's [`web-bot-auth`](https://crates.io/crates/web-bot-auth) crate 0.9.0, which are in
`crate-0.9.0.json`. Every request where the two disagree is listed in that test with its reason.

## `corpus.json`

One case per request: method, URL, header lines, the public keys with the URL that serves each, the Unix time at which
the request is checked, the accepted algorithms when they are not the default, and a digest, the hex SHA-256 of the
case's JSON without the digest. `TestDifferentialCorpus` in
`differential_corpus_test.go` writes it and fails when the file differs from what it would write. To regenerate it:

```sh
go test -run TestDifferentialCorpus -update .
```

The cases whose `source` names a file under `testdata/cloudflare/` are the signed requests of those Cloudflare test
vectors, with method, URL and header lines unmodified, and their keys without private members and `kid`. Copyright (c) 2025 Cloudflare, Inc., licensed under
the Apache License, Version 2.0, in [../cloudflare/LICENSE](../cloudflare/LICENSE). The other cases are signed by the
generator with fixed keys.

## `crate-0.9.0.json`

One JSON line per case, in corpus order: the case name, its digest, whether the crate verifies the request, and the
crate's error text when it does not. `TestDifferential` fails when a digest is not that of the case in `corpus.json`,
so the file has to be regenerated whenever the corpus changes. A local harness that is not in this repository writes it. It depends on `web-bot-auth` 0.9.0
exactly and, for each case:

1. puts every key of the case in a `KeyRing` with `try_import_jwk`, because the crate does not fetch keys. The default
   backend imports only Ed25519 and ML-DSA-44 keys, so an RSA key stays out.
2. calls `WebBotAuthVerifier::parse`, or `parse_with_algorithms` when the case lists algorithms.
3. applies the time checks of `WebBotAuthVerifier::verify` at the case's time, because `verify` reads the system
   clock, and then `verify_ignore_expiry`, which runs the rest of `verify`.

The harness answers the crate's component lookups itself, for `@method`, `@authority`, `@path`, `@target-uri` and
header fields with or without `key`, which are all the corpus covers.

To regenerate it, put the two files below at `testenv/difftest/Cargo.toml` and `testenv/difftest/src/main.rs` and run,
from the repository root, in Docker:

```sh
docker volume create aegis-difftest-cargo
docker run --rm -i -v "$PWD":/src:ro -v "$PWD/testenv/difftest":/src/testenv/difftest \
  -v aegis-difftest-cargo:/cargo -e CARGO_HOME=/cargo/home -e CARGO_TARGET_DIR=/cargo/target \
  -w /src/testenv/difftest \
  rust:1.100.1-slim-bookworm@sha256:47145dcd375f5f2a29b245a79009b5a341c6001cf42e9bff5f5e5ab9f4abf16a \
  cargo run --quiet --release < testdata/differential/corpus.json > testdata/differential/crate-0.9.0.json
```

Cargo resolved `base64` 0.23.1, `ed25519-dalek` 3.0.0, `indexmap` 2.15.0, `ml-dsa` 0.1.3, `regex` 1.13.2, `serde`
1.0.230, `serde_json` 1.0.157, `sfv` 0.16.1, `sha2` 0.11.3, `time` 0.3.55 and `url` 2.5.9 for the committed
file.

`Cargo.toml`:

```toml
[package]
name = "difftest"
version = "0.1.0"
edition = "2024"
publish = false

[dependencies]
web-bot-auth = "=0.9.0"
serde = { version = "1", features = ["derive"] }
serde_json = "1"
sfv = "0.16"
time = "0.3"
url = "2"
```

`src/main.rs`:

```rust
//! Reads Aegis's differential corpus on stdin, checks each request with
//! web-bot-auth 0.9.0 and prints one JSON line per case.

use std::io::Read;

use serde::Deserialize;
use sfv::FieldType;
use time::UtcDateTime;
use web_bot_auth::components::{CoveredComponent, DerivedComponent, HTTPField, HTTPFieldParameters};
use web_bot_auth::keyring::{Algorithm, KeyRing, Thumbprintable};
use web_bot_auth::message_signatures::SignedMessage;
use web_bot_auth::{ImplementationError, WebBotAuthError, WebBotAuthVerifier};

#[derive(Deserialize)]
struct Case {
    name: String,
    digest: String,
    method: String,
    url: String,
    headers: Vec<(String, String)>,
    keys: Vec<ServedKey>,
    now: i64,
    #[serde(default)]
    algorithms: Vec<String>,
}

#[derive(Deserialize)]
struct ServedKey {
    jwk: serde_json::Value,
}

struct Request<'a> {
    case: &'a Case,
    url: url::Url,
}

impl SignedMessage for Request<'_> {
    fn lookup_component(&self, component: &CoveredComponent) -> Vec<String> {
        match component {
            CoveredComponent::Derived(derived) => {
                derived_value(&self.case.method, &self.url, derived).into_iter().collect()
            }
            CoveredComponent::HTTP(HTTPField { name, parameters }) => {
                let lines: Vec<String> = self
                    .case
                    .headers
                    .iter()
                    .filter(|(field, _)| field.eq_ignore_ascii_case(name))
                    .map(|(_, value)| value.clone())
                    .collect();
                match parameters.0.as_slice() {
                    [] => lines,
                    [HTTPFieldParameters::Key(key)] => {
                        dictionary_member(&lines.join(", "), key).into_iter().collect()
                    }
                    // The corpus covers no field with sf, bs, tr or req, and a
                    // request has no trailers and no request of its own.
                    _ => vec![],
                }
            }
        }
    }
}

// RFC 9421 Section 2.2, for the derived components the corpus covers.
fn derived_value(method: &str, url: &url::Url, derived: &DerivedComponent) -> Option<String> {
    match derived {
        DerivedComponent::Method { req: false } => Some(method.to_string()),
        DerivedComponent::Authority { req: false } => {
            let host = url.host_str()?;
            Some(match url.port() {
                Some(port) => format!("{host}:{port}"),
                None => host.to_string(),
            })
        }
        DerivedComponent::TargetUri { req: false } => Some(url.as_str().to_string()),
        DerivedComponent::Path { req: false } => Some(url.path().to_string()),
        _ => None,
    }
}

// RFC 9421 Section 2.1.2, the serialized value of one dictionary member.
fn dictionary_member(field: &str, key: &str) -> Option<String> {
    let dictionary = sfv::Parser::new(field)
        .parse_dictionary::<sfv::Dictionary>()
        .ok()?;
    let entry = dictionary.get(key)?;
    sfv::List::from(vec![entry.clone()]).serialize()
}

fn check(case: &Case) -> Result<(), String> {
    let url = url::Url::parse(&case.url).map_err(|e| format!("corpus URL: {e}"))?;
    let message = Request { case, url };

    // The caller supplies the keys, because the crate does not fetch. A key
    // the default backend cannot import, such as RSA, stays out.
    let mut keyring = KeyRing::default();
    for key in &case.keys {
        let jwk: Thumbprintable =
            serde_json::from_value(key.jwk.clone()).map_err(|e| format!("corpus key: {e}"))?;
        let _ = keyring.try_import_jwk(&jwk);
    }

    let verifier = if case.algorithms.is_empty() {
        WebBotAuthVerifier::parse(&message)
    } else {
        let algorithms = case
            .algorithms
            .iter()
            .map(|name| name.parse::<Algorithm>())
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| format!("corpus algorithms: {e:?}"))?;
        WebBotAuthVerifier::parse_with_algorithms(&message, &algorithms)
    }
    .map_err(|e| e.to_string())?;

    // The verify method reads the system clock. These are its time checks, in
    // its order, at the case's time, followed by the rest of verify.
    let details = &verifier.get_parsed_label().base.parameters.details;
    let now = UtcDateTime::from_unix_timestamp(case.now).map_err(|e| format!("corpus now: {e}"))?;
    let at = |t: Option<i64>| t.and_then(|t| UtcDateTime::from_unix_timestamp(t).ok());
    if at(details.created).is_none_or(|created| now < created) {
        return Err(ImplementationError::WebBotAuth(WebBotAuthError::SignatureCreatedInFuture).to_string());
    }
    if at(details.expires).is_none_or(|expires| now >= expires) {
        return Err(ImplementationError::WebBotAuth(WebBotAuthError::SignatureIsExpired).to_string());
    }
    verifier
        .verify_ignore_expiry(&keyring, None)
        .map(|_| ())
        .map_err(|e| e.to_string())
}

fn main() {
    let mut input = String::new();
    std::io::stdin().read_to_string(&mut input).expect("read the corpus");
    let cases: Vec<Case> = serde_json::from_str(&input).expect("parse the corpus");
    for case in &cases {
        let (pass, error) = match check(case) {
            Ok(()) => (true, String::new()),
            Err(error) => (false, error),
        };
        println!(
            "{}",
            serde_json::json!({"name": case.name, "digest": case.digest, "pass": pass, "error": error})
        );
    }
}
```
