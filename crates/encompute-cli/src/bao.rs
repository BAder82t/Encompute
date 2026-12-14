//! The KV-v2 client of the party-state anchor (OpenBao or HashiCorp Vault).
//!
//! The rules follow the root-key provider's: https, or plain http on loopback
//! only; the token from `BAO_TOKEN_FILE` (permission checked) or
//! `BAO_TOKEN`/`VAULT_TOKEN`, never an argument; redirects never followed; each
//! request bounded by 10 s. `BAO_CACERT`, `BAO_CLIENT_CERT` and
//! `BAO_CLIENT_KEY` (or the `VAULT_` names) give a private CA (which REPLACES
//! the public roots) and a client certificate; a bundle that cannot be read is
//! an error, never a fall back to other roots.

use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use encompute_ir::{Code, Error, Result};
use rustls::client::WebPkiServerVerifier;
use rustls::crypto::ring;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::{ClientConfig, RootCertStore};
use zeroize::Zeroizing;

use crate::state_anchor::{AdvanceError, AnchorStore, Mark, MarkRead};

fn config(msg: impl Into<String>) -> Error {
    Error::new(Code::InsecureConfiguration, msg)
}

/// A mount or key segment: letters, digits, `-`, `_`, `.`.
fn name_ok(s: &str) -> bool {
    !s.is_empty()
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
}

/// A party ID as a path segment: itself when a plain name, else its SHA-256.
fn segment(party: &str) -> String {
    if name_ok(party) && party.len() <= 128 && party != "." && party != ".." {
        party.to_owned()
    } else {
        format!(
            "sha256-{}",
            encompute_verification::service::sha256_hex(party.as_bytes())
        )
    }
}

fn loopback(addr: &str) -> bool {
    // The loopback host must end the authority: `http://127.0.0.1.evil` and
    // `http://127.0.0.1:1@evil` are not loopback.
    let ends = |rest: &str| {
        let port = rest.split('/').next().unwrap_or_default();
        port.is_empty()
            || port
                .strip_prefix(':')
                .is_some_and(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()))
    };
    ["http://127.0.0.1", "http://localhost", "http://[::1]"]
        .iter()
        .any(|p| addr.strip_prefix(p).is_some_and(ends))
}

fn load_certs(path: &Path) -> Result<Vec<CertificateDer<'static>>> {
    let certs = CertificateDer::pem_file_iter(path)
        .map_err(|e| config(format!("{}: {e}", path.display())))?
        .collect::<std::result::Result<Vec<_>, _>>()
        .map_err(|e| config(format!("{}: {e}", path.display())))?;
    if certs.is_empty() {
        return Err(config(format!(
            "{}: no certificates in the file",
            path.display()
        )));
    }
    Ok(certs)
}

/// The TLS settings from the environment, or `None` when none is set (the
/// public web roots, no client certificate).
pub(crate) fn tls_from_env() -> Result<Option<Arc<ClientConfig>>> {
    let var = |names: &[&str]| {
        names
            .iter()
            .find_map(|n| std::env::var(n).ok().filter(|v| !v.is_empty()))
    };
    let ca = var(&["BAO_CACERT", "VAULT_CACERT"]);
    let cert = var(&["BAO_CLIENT_CERT", "VAULT_CLIENT_CERT"]);
    let key = var(&["BAO_CLIENT_KEY", "VAULT_CLIENT_KEY"]);
    if ca.is_none() && cert.is_none() && key.is_none() {
        return Ok(None);
    }
    let client = match (&cert, &key) {
        (Some(c), Some(k)) => Some((Path::new(c.as_str()), Path::new(k.as_str()))),
        (None, None) => None,
        _ => {
            return Err(config(
                "set both BAO_CLIENT_CERT and BAO_CLIENT_KEY (or neither)",
            ))
        }
    };
    let mut store = RootCertStore::empty();
    match &ca {
        Some(p) => {
            let (added, _) = store.add_parsable_certificates(load_certs(Path::new(p))?);
            if added == 0 {
                return Err(config(format!(
                    "{p}: none of the certificates in the file could be used as a trust anchor"
                )));
            }
        }
        None => store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned()),
    }
    let provider = Arc::new(ring::default_provider());
    let verifier = WebPkiServerVerifier::builder_with_provider(Arc::new(store), provider.clone())
        .build()
        .map_err(|e| config(format!("tls: {e}")))?;
    let b = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| config(format!("tls: {e}")))?
        .dangerous()
        .with_custom_certificate_verifier(verifier);
    let c = match client {
        None => b.with_no_client_auth(),
        Some((c, k)) => b
            .with_client_auth_cert(
                load_certs(c)?,
                PrivateKeyDer::from_pem_file(k)
                    .map_err(|e| config(format!("{}: {e}", k.display())))?,
            )
            .map_err(|e| config(format!("client certificate {}: {e}", c.display())))?,
    };
    Ok(Some(Arc::new(c)))
}

#[cfg(unix)]
fn check_token_file(p: &Path) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    let m = std::fs::metadata(p).map_err(|e| config(format!("{}: {e}", p.display())))?;
    if m.permissions().mode() & 0o077 != 0 {
        return Err(config(format!(
            "{} must not be readable by group or others (chmod 600)",
            p.display()
        )));
    }
    Ok(())
}

#[cfg(not(unix))]
fn check_token_file(_: &Path) -> Result<()> {
    Ok(())
}

/// The mark in a KV-v2 engine at
/// `MOUNT/data/encompute/parties/PARTY/IDENTITY/state-generation`, advanced
/// with `options.cas`. The token needs create, read and update on that one
/// path, and no delete.
pub(crate) struct KvAnchor {
    addr: String,
    token: Zeroizing<String>,
    agent: ureq::Agent,
    path: String,
}

impl KvAnchor {
    pub(crate) fn new(
        addr: &str,
        token: Zeroizing<String>,
        tls: Option<Arc<ClientConfig>>,
        mount: &str,
        party: &str,
        identity: &str,
    ) -> Result<Self> {
        let addr = addr.trim_end_matches('/').to_owned();
        if !addr.starts_with("https://") && !loopback(&addr) {
            return Err(config(format!(
                "OpenBao/Vault address {addr} must use https (plain http only on loopback)"
            )));
        }
        if token.is_empty() {
            return Err(config("no OpenBao/Vault token"));
        }
        if !name_ok(mount) || !name_ok(identity) {
            return Err(config("malformed KV mount or identity"));
        }
        // Redirects are never followed: ureq would carry X-Vault-Token to the
        // origin a redirect names. A 3xx is an error.
        let b = ureq::AgentBuilder::new()
            .timeout(Duration::from_secs(10))
            .redirects(0);
        let agent = match tls {
            Some(c) => b.tls_config(c).build(),
            None => b.build(),
        };
        Ok(Self {
            addr,
            token,
            agent,
            path: format!(
                "{mount}/data/encompute/parties/{}/{identity}/state-generation",
                segment(party)
            ),
        })
    }

    /// From `BAO_ADDR`/`VAULT_ADDR`, the token from `BAO_TOKEN_FILE` or
    /// `BAO_TOKEN`/`VAULT_TOKEN`, TLS from `BAO_CACERT` and `BAO_CLIENT_*`.
    pub(crate) fn from_env(mount: &str, party: &str, identity: &str) -> Result<Self> {
        let var = |names: &[&str]| names.iter().find_map(|n| std::env::var(n).ok());
        let addr = var(&["BAO_ADDR", "VAULT_ADDR"])
            .ok_or_else(|| config("set BAO_ADDR (or VAULT_ADDR) for --state-anchor bao-kv"))?;
        let token = match var(&["BAO_TOKEN_FILE", "VAULT_TOKEN_FILE"]) {
            Some(f) => {
                check_token_file(Path::new(&f))?;
                Zeroizing::new(
                    std::fs::read_to_string(&f)
                        .map_err(|e| config(format!("{f}: {e}")))?
                        .trim()
                        .to_owned(),
                )
            }
            None => Zeroizing::new(var(&["BAO_TOKEN", "VAULT_TOKEN"]).ok_or_else(|| {
                config("set BAO_TOKEN_FILE (or BAO_TOKEN) for --state-anchor bao-kv")
            })?),
        };
        Self::new(&addr, token, tls_from_env()?, mount, party, identity)
    }

    fn url(&self) -> String {
        format!("{}/v1/{}", self.addr, self.path)
    }

    fn errors(r: ureq::Response) -> String {
        r.into_json::<serde_json::Value>()
            .ok()
            .and_then(|v| {
                v["errors"].as_array().map(|a| {
                    a.iter()
                        .filter_map(|x| x.as_str())
                        .collect::<Vec<_>>()
                        .join("; ")
                })
            })
            .unwrap_or_default()
    }

    fn ok_body(r: ureq::Response) -> std::result::Result<serde_json::Value, String> {
        let status = r.status();
        if !(200..300).contains(&status) {
            return Err(format!("answered {status} (redirects are not followed)"));
        }
        r.into_json().map_err(|e| e.to_string())
    }
}

impl AnchorStore for KvAnchor {
    fn describe(&self) -> String {
        self.url()
    }

    fn read(&self) -> std::result::Result<MarkRead, String> {
        let v = match self
            .agent
            .get(&self.url())
            .set("X-Vault-Token", &self.token)
            .call()
        {
            Ok(r) => Self::ok_body(r)?,
            // Never written. (A deleted key also answers 404; its next write,
            // from version 0, then conflicts: it fails closed.)
            Err(ureq::Error::Status(404, _)) => {
                return Ok(MarkRead {
                    mark: None,
                    version: 0,
                })
            }
            Err(ureq::Error::Status(c, r)) => {
                return Err(format!("refused ({c}): {}", Self::errors(r)))
            }
            Err(e) => return Err(e.to_string()),
        };
        let version = v["data"]["metadata"]["version"]
            .as_u64()
            .ok_or("no version in the answer")?;
        let mark: Mark = serde_json::from_value(v["data"]["data"].clone())
            .map_err(|e| format!("malformed mark: {e}"))?;
        Ok(MarkRead {
            mark: Some(mark),
            version,
        })
    }

    fn advance(&self, mark: &Mark, expected: u64) -> std::result::Result<u64, AdvanceError> {
        let body = serde_json::json!({"options": {"cas": expected}, "data": mark});
        match self
            .agent
            .post(&self.url())
            .set("X-Vault-Token", &self.token)
            .send_json(body)
        {
            Ok(r) => Self::ok_body(r).map_err(AdvanceError::Unavailable)?["data"]["version"]
                .as_u64()
                .ok_or_else(|| AdvanceError::Unavailable("no version in the answer".into())),
            Err(ureq::Error::Status(400, r)) => {
                let e = Self::errors(r);
                if e.contains("check-and-set") {
                    Err(AdvanceError::Conflict)
                } else {
                    Err(AdvanceError::Unavailable(format!("refused (400): {e}")))
                }
            }
            Err(ureq::Error::Status(c, r)) => Err(AdvanceError::Unavailable(format!(
                "refused ({c}): {}",
                Self::errors(r)
            ))),
            Err(e) => Err(AdvanceError::Unavailable(e.to_string())),
        }
    }
}
