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

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Mutex;

    /// A fake KV-v2 engine: one key, with a version, the way OpenBao and Vault
    /// answer `options.cas` writes.
    #[derive(Default)]
    struct Kv {
        version: u64,
        data: Option<serde_json::Value>,
        /// Soft-deleted: reads answer 404, the version is kept.
        deleted: bool,
        /// Answer every request with this redirect.
        redirect: Option<String>,
        /// (method, path, token) of each request.
        seen: Vec<(String, String, String)>,
    }

    const TOKEN: &str = "good-token";

    fn respond(s: &mut impl Write, status: &str, extra: &str, body: &str) {
        let _ = write!(
            s,
            "HTTP/1.1 {status}\r\nContent-Type: application/json\r\n{extra}Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        let _ = s.flush();
    }

    /// Reads one request from `s`: (method, path, token, body).
    fn request(s: &mut impl Read) -> Option<(String, String, String, Vec<u8>)> {
        let mut buf = vec![];
        let mut chunk = [0u8; 1024];
        loop {
            match s.read(&mut chunk) {
                Ok(0) | Err(_) => return None,
                Ok(n) => buf.extend_from_slice(&chunk[..n]),
            }
            if let Some(h) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                let head = String::from_utf8_lossy(&buf[..h]).into_owned();
                let len = head
                    .lines()
                    .find_map(|l| {
                        l.to_lowercase()
                            .strip_prefix("content-length:")
                            .map(str::to_owned)
                    })
                    .and_then(|v| v.trim().parse::<usize>().ok())
                    .unwrap_or(0);
                if buf.len() >= h + 4 + len {
                    let mut first = head.lines().next()?.split(' ');
                    let (m, p) = (first.next()?.to_owned(), first.next()?.to_owned());
                    let token = head
                        .lines()
                        .find_map(|l| {
                            let (k, v) = l.split_once(':')?;
                            k.eq_ignore_ascii_case("x-vault-token")
                                .then(|| v.trim().to_owned())
                        })
                        .unwrap_or_default();
                    return Some((m, p, token, buf[h + 4..h + 4 + len].to_vec()));
                }
            }
        }
    }

    fn kv_answer(kv: &Mutex<Kv>, m: &str, p: &str, token: &str, body: &[u8]) -> (String, String) {
        let mut kv = kv.lock().unwrap();
        kv.seen.push((m.into(), p.into(), token.into()));
        if let Some(to) = &kv.redirect {
            return (
                format!("307 Temporary Redirect\r\nLocation: {to}"),
                String::new(),
            );
        }
        if token != TOKEN {
            return (
                "403 Forbidden".into(),
                r#"{"errors":["permission denied"]}"#.into(),
            );
        }
        if m == "GET" {
            return match (&kv.data, kv.deleted) {
                (Some(d), false) => (
                    "200 OK".into(),
                    serde_json::json!({"data": {"data": d, "metadata": {"version": kv.version}}})
                        .to_string(),
                ),
                _ => ("404 Not Found".into(), r#"{"errors":[]}"#.into()),
            };
        }
        let v: serde_json::Value = serde_json::from_slice(body).unwrap();
        if v["options"]["cas"].as_u64() != Some(kv.version) {
            return (
                "400 Bad Request".into(),
                r#"{"errors":["check-and-set parameter did not match the current version"]}"#
                    .into(),
            );
        }
        kv.version += 1;
        kv.data = Some(v["data"].clone());
        kv.deleted = false;
        (
            "200 OK".into(),
            serde_json::json!({"data": {"version": kv.version}}).to_string(),
        )
    }

    /// The fake KV on a loopback port.
    fn serve_kv() -> (u16, std::sync::Arc<Mutex<Kv>>) {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        let kv: std::sync::Arc<Mutex<Kv>> = Default::default();
        let k = kv.clone();
        std::thread::spawn(move || {
            for s in l.incoming() {
                let Ok(mut s) = s else { continue };
                if let Some((m, p, t, b)) = request(&mut s) {
                    let (status, body) = kv_answer(&k, &m, &p, &t, &b);
                    let (status, extra) = match status.split_once("\r\n") {
                        Some((a, b)) => (a.to_owned(), format!("{b}\r\n")),
                        None => (status, String::new()),
                    };
                    respond(&mut s, &status, &extra, &body);
                }
            }
        });
        (port, kv)
    }

    fn anchor(port: u16, token: &str) -> KvAnchor {
        KvAnchor::new(
            &format!("http://127.0.0.1:{port}"),
            Zeroizing::new(token.into()),
            None,
            "secret",
            "hospital-a",
            "aa",
        )
        .unwrap()
    }

    fn mark(g: u64) -> Mark {
        Mark {
            party: "hospital-a".into(),
            identity: "aa".into(),
            generation: g,
            state_sha256: format!("sha256:{g}"),
        }
    }

    #[test]
    fn the_kv_anchor_creates_at_cas_0_and_a_second_cas_0_conflicts() {
        let (port, kv) = serve_kv();
        let a = anchor(port, TOKEN);
        assert!(a.read().unwrap().mark.is_none());
        assert_eq!(a.advance(&mark(1), 0).unwrap(), 1);
        // A second copy writing from "none" loses.
        assert!(matches!(
            a.advance(&mark(1), 0),
            Err(AdvanceError::Conflict)
        ));
        let r = a.read().unwrap();
        assert_eq!((r.mark.unwrap().generation, r.version), (1, 1));
        // The correct version succeeds (the decisive control).
        assert_eq!(a.advance(&mark(2), 1).unwrap(), 2);
        assert!(matches!(
            a.advance(&mark(3), 1),
            Err(AdvanceError::Conflict)
        ));
        // The key, and the token on every request.
        let seen = kv.lock().unwrap().seen.clone();
        assert!(seen.iter().all(|(_, p, t)| p
            == "/v1/secret/data/encompute/parties/hospital-a/aa/state-generation"
            && t == TOKEN));
    }

    /// A real OpenBao (the services CI job): `ENCOMPUTE_TEST_BAO_ADDR` and
    /// `ENCOMPUTE_TEST_BAO_TOKEN`, skipped without them unless
    /// `ENCOMPUTE_REQUIRE_SERVICES` is set.
    fn openbao() -> Option<(String, String)> {
        match (
            std::env::var("ENCOMPUTE_TEST_BAO_ADDR"),
            std::env::var("ENCOMPUTE_TEST_BAO_TOKEN"),
        ) {
            (Ok(a), Ok(t)) => Some((a, t)),
            _ if std::env::var("ENCOMPUTE_REQUIRE_SERVICES").is_ok() => {
                panic!("ENCOMPUTE_REQUIRE_SERVICES is set but ENCOMPUTE_TEST_BAO_ADDR is not")
            }
            _ => {
                eprintln!("SKIPPED: set ENCOMPUTE_TEST_BAO_ADDR and ENCOMPUTE_TEST_BAO_TOKEN");
                None
            }
        }
    }

    /// INV-427 negative, on OpenBao's own KV-v2 engine (the dev server's
    /// `secret` mount): the first write is at cas 0 and a second one from
    /// none conflicts; a stale cas conflicts and the current one succeeds
    /// (the control); a soft-deleted key reads as none and a write from none
    /// still conflicts, so a deleted anchor fails closed.
    #[test]
    fn kv_anchor_on_openbao() {
        let Some((addr, token)) = openbao() else {
            return;
        };
        let mut id = [0u8; 16];
        getrandom::getrandom(&mut id).unwrap();
        let identity: String = id.iter().map(|b| format!("{b:02x}")).collect();
        let a = KvAnchor::new(
            &addr,
            Zeroizing::new(token.clone()),
            None,
            "secret",
            "hospital-a",
            &identity,
        )
        .unwrap();
        let mark = |g: u64| Mark {
            identity: identity.clone(),
            ..mark(g)
        };
        let r = a.read().unwrap();
        assert!(r.mark.is_none() && r.version == 0);
        assert_eq!(a.advance(&mark(1), 0).unwrap(), 1);
        assert!(matches!(
            a.advance(&mark(1), 0),
            Err(AdvanceError::Conflict)
        ));
        let r = a.read().unwrap();
        assert_eq!(r.version, 1);
        assert!(r.mark.unwrap() == mark(1));
        assert!(matches!(
            a.advance(&mark(2), 0),
            Err(AdvanceError::Conflict)
        ));
        assert_eq!(a.advance(&mark(2), 1).unwrap(), 2);
        assert!(matches!(
            a.advance(&mark(3), 1),
            Err(AdvanceError::Conflict)
        ));
        assert_eq!(a.read().unwrap().mark.unwrap().generation, 2);
        // Soft-delete the latest version, as someone with delete rights could.
        ureq::delete(&a.url())
            .set("X-Vault-Token", &token)
            .call()
            .unwrap();
        let r = a.read().unwrap();
        assert!(r.mark.is_none() && r.version == 0);
        assert!(matches!(
            a.advance(&mark(3), 0),
            Err(AdvanceError::Conflict)
        ));
        // A wrong token is unavailable, never a conflict or a mark.
        let wrong = KvAnchor::new(
            &addr,
            Zeroizing::new("not-a-token".into()),
            None,
            "secret",
            "hospital-a",
            &identity,
        )
        .unwrap();
        assert!(wrong.read().is_err());
        assert!(matches!(
            wrong.advance(&mark(3), 2),
            Err(AdvanceError::Unavailable(_))
        ));
    }

    #[test]
    fn a_soft_deleted_key_reads_as_none_but_a_cas_0_write_conflicts() {
        let (port, kv) = serve_kv();
        let a = anchor(port, TOKEN);
        a.advance(&mark(1), 0).unwrap();
        kv.lock().unwrap().deleted = true;
        let r = a.read().unwrap();
        assert!(r.mark.is_none() && r.version == 0);
        assert!(matches!(
            a.advance(&mark(1), 0),
            Err(AdvanceError::Conflict)
        ));
    }

    #[test]
    fn a_refusal_is_unavailable_not_a_conflict_and_a_redirect_is_not_followed() {
        let (port, _) = serve_kv();
        let a = anchor(port, "wrong");
        let e = a.read().unwrap_err();
        assert!(e.contains("403"), "{e}");
        match a.advance(&mark(1), 0) {
            Err(AdvanceError::Unavailable(m)) => assert!(m.contains("403"), "{m}"),
            other => panic!("{other:?}"),
        }
        // A redirect to a second server: its answer is an error, and the
        // second server (which would see the token) gets no request.
        let (other_port, other) = serve_kv();
        let (port, kv) = serve_kv();
        kv.lock().unwrap().redirect = Some(format!("http://127.0.0.1:{other_port}/v1/x"));
        let a = anchor(port, TOKEN);
        let e = a.read().unwrap_err();
        assert!(e.contains("307"), "{e}");
        assert!(a.advance(&mark(1), 0).is_err());
        assert!(
            other.lock().unwrap().seen.is_empty(),
            "the redirect was followed"
        );
        // Nothing listening: unavailable.
        let free = TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        assert!(anchor(free, TOKEN).read().is_err());
    }

    #[test]
    fn http_is_refused_except_on_loopback_and_a_token_is_required() {
        let new = |addr: &str, t: &str| {
            KvAnchor::new(addr, Zeroizing::new(t.into()), None, "secret", "a", "aa").err()
        };
        for bad in [
            "http://vault.internal:8200",
            "http://127.0.0.1.evil:8200",
            "http://127.0.0.1:1@evil",
            "http://localhost.evil",
        ] {
            let e = new(bad, "t").unwrap_or_else(|| panic!("{bad} was accepted"));
            assert_eq!(e.code.as_str(), "ENC2605", "{bad}");
        }
        assert!(new("https://vault.internal:8200", "t").is_none());
        assert!(new("http://127.0.0.1:8200", "t").is_none());
        assert!(new("http://[::1]:8200", "t").is_none());
        assert_eq!(new("https://v", "").unwrap().code.as_str(), "ENC2605");
        // A party that is not a plain name is replaced by its SHA-256.
        assert_eq!(segment("hospital-a"), "hospital-a");
        assert!(segment("a/b?c").starts_with("sha256-"));
        assert!(segment("..").starts_with("sha256-"));
    }

    // --- TLS: BAO_CACERT and BAO_CLIENT_* -------------------------------------

    use rcgen::{
        BasicConstraints, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, Issuer,
        KeyPair, KeyUsagePurpose,
    };
    use rustls::server::WebPkiClientVerifier;

    struct Ca {
        issuer: Issuer<'static, KeyPair>,
        der: CertificateDer<'static>,
        pem: String,
    }

    fn ca(name: &str) -> Ca {
        let key = KeyPair::generate().unwrap();
        let mut p = CertificateParams::new(Vec::<String>::new()).unwrap();
        p.distinguished_name.push(DnType::CommonName, name);
        p.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        p.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        let cert = p.self_signed(&key).unwrap();
        Ca {
            der: cert.der().clone(),
            pem: cert.pem(),
            issuer: Issuer::new(p, key),
        }
    }

    /// (certificate PEM, key PEM, key DER) for `names`, signed by `ca`.
    fn leaf(
        ca: &Ca,
        names: &[&str],
        client: bool,
    ) -> (String, String, Vec<u8>, CertificateDer<'static>) {
        let key = KeyPair::generate().unwrap();
        let mut p = CertificateParams::new(names.iter().map(|s| s.to_string()).collect::<Vec<_>>())
            .unwrap();
        p.distinguished_name.push(DnType::CommonName, "leaf");
        p.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        p.extended_key_usages = vec![if client {
            ExtendedKeyUsagePurpose::ClientAuth
        } else {
            ExtendedKeyUsagePurpose::ServerAuth
        }];
        let cert = p.signed_by(&key, &ca.issuer).unwrap();
        (
            cert.pem(),
            key.serialize_pem(),
            key.serialize_der(),
            cert.der().clone(),
        )
    }

    /// An HTTPS stand-in that answers every request 404 (a key never
    /// written); `served` counts completed requests.
    fn serve_tls(server: &Ca, client_ca: Option<&Ca>) -> (u16, std::sync::Arc<AtomicUsize>) {
        let (_, _, key, der) = leaf(server, &["localhost"], false);
        let provider = Arc::new(ring::default_provider());
        let b = rustls::ServerConfig::builder_with_provider(provider.clone())
            .with_safe_default_protocol_versions()
            .unwrap();
        let b = match client_ca {
            None => b.with_no_client_auth(),
            Some(c) => {
                let mut roots = RootCertStore::empty();
                roots.add(c.der.clone()).unwrap();
                b.with_client_cert_verifier(
                    WebPkiClientVerifier::builder_with_provider(Arc::new(roots), provider)
                        .build()
                        .unwrap(),
                )
            }
        };
        let config = Arc::new(
            b.with_single_cert(vec![der], PrivateKeyDer::try_from(key).unwrap())
                .unwrap(),
        );
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        let served = Arc::new(AtomicUsize::new(0));
        let count = served.clone();
        std::thread::spawn(move || {
            for s in l.incoming() {
                let Ok(mut s) = s else { continue };
                let (config, count) = (config.clone(), count.clone());
                std::thread::spawn(move || {
                    let mut conn = rustls::ServerConnection::new(config).unwrap();
                    let mut t = rustls::Stream::new(&mut conn, &mut s);
                    if request(&mut t).is_none() {
                        return;
                    }
                    respond(&mut t, "404 Not Found", "", r#"{"errors":[]}"#);
                    count.fetch_add(1, Ordering::SeqCst);
                    conn.send_close_notify();
                    let _ = conn.complete_io(&mut s);
                });
            }
        });
        (port, served)
    }

    static ENV: Mutex<()> = Mutex::new(());

    fn clear() {
        for n in [
            "BAO_CACERT",
            "VAULT_CACERT",
            "BAO_CLIENT_CERT",
            "BAO_CLIENT_KEY",
            "VAULT_CLIENT_CERT",
            "VAULT_CLIENT_KEY",
        ] {
            std::env::remove_var(n);
        }
    }

    /// A read through a client built from the environment's TLS settings.
    fn read_tls(port: u16) -> std::result::Result<bool, String> {
        let tls = tls_from_env().map_err(|e| e.message)?;
        let a = KvAnchor::new(
            &format!("https://localhost:{port}"),
            Zeroizing::new(TOKEN.into()),
            tls,
            "secret",
            "hospital-a",
            "aa",
        )
        .map_err(|e| e.message)?;
        a.read().map(|r| r.mark.is_none())
    }

    #[test]
    fn a_private_ca_and_a_client_certificate_are_honoured_and_never_fall_back() {
        let _env = ENV.lock().unwrap_or_else(|e| e.into_inner());
        let private = ca("private-ca");
        let other = ca("other-ca");
        let clients = ca("client-ca");
        let dir = std::env::temp_dir().join(format!("enc-bao-tls-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let put = |n: &str, c: &str| {
            let p = dir.join(n);
            std::fs::write(&p, c).unwrap();
            p.to_str().unwrap().to_owned()
        };
        let (port, served) = serve_tls(&private, None);
        let (mtls, mtls_served) = serve_tls(&private, Some(&clients));
        let (ccert, ckey, _, _) = leaf(&clients, &[], true);
        let (cert_file, key_file) = (put("c.crt", &ccert), put("c.key", &ckey));

        // Nothing set: the public roots, so a private CA is not trusted.
        clear();
        let e = read_tls(port).unwrap_err();
        assert!(
            e.contains("UnknownIssuer") || e.contains("invalid peer certificate"),
            "{e}"
        );
        assert_eq!(served.load(Ordering::SeqCst), 0);
        // The private CA, by either name: reached (a key never written).
        std::env::set_var("BAO_CACERT", put("ca.pem", &private.pem));
        assert_eq!(read_tls(port), Ok(true));
        clear();
        std::env::set_var("VAULT_CACERT", put("ca2.pem", &private.pem));
        assert_eq!(read_tls(port), Ok(true));
        // Another CA: refused. An unreadable or empty bundle: an error, never
        // the public roots.
        clear();
        std::env::set_var("BAO_CACERT", put("other.pem", &other.pem));
        assert!(read_tls(port).is_err());
        std::env::set_var("BAO_CACERT", dir.join("missing.pem"));
        assert!(read_tls(port).unwrap_err().contains("missing.pem"));
        std::env::set_var("BAO_CACERT", put("empty.pem", ""));
        assert!(read_tls(port).unwrap_err().contains("no certificates"));
        // Mutual TLS: without the client certificate, refused; with it, served.
        std::env::set_var("BAO_CACERT", put("ca3.pem", &private.pem));
        assert!(read_tls(mtls).is_err());
        assert_eq!(mtls_served.load(Ordering::SeqCst), 0);
        std::env::set_var("BAO_CLIENT_CERT", &cert_file);
        std::env::set_var("BAO_CLIENT_KEY", &key_file);
        assert_eq!(read_tls(mtls), Ok(true));
        // One of the pair alone is a configuration error.
        std::env::remove_var("BAO_CLIENT_KEY");
        assert!(read_tls(mtls).unwrap_err().contains("BAO_CLIENT_KEY"));
        clear();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn a_token_file_with_loose_permissions_is_refused_as_configuration() {
        use std::os::unix::fs::PermissionsExt;
        let _env = ENV.lock().unwrap_or_else(|e| e.into_inner());
        clear();
        let dir = std::env::temp_dir().join(format!("enc-bao-token-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let f = dir.join("token");
        std::fs::write(&f, "good-token\n").unwrap();
        std::env::set_var("BAO_ADDR", "http://127.0.0.1:1");
        std::env::set_var("BAO_TOKEN_FILE", &f);
        std::fs::set_permissions(&f, std::fs::Permissions::from_mode(0o644)).unwrap();
        let e = KvAnchor::from_env("secret", "a", "aa")
            .err()
            .expect("loose");
        assert_eq!(e.code.as_str(), "ENC2605", "{}", e.message);
        assert!(e.message.contains("must not be readable"), "{}", e.message);
        // Control: the same file at 0600 is read.
        std::fs::set_permissions(&f, std::fs::Permissions::from_mode(0o600)).unwrap();
        assert!(KvAnchor::from_env("secret", "a", "aa").is_ok());
        // No token at all is a configuration error too.
        std::env::remove_var("BAO_TOKEN_FILE");
        std::env::remove_var("BAO_TOKEN");
        std::env::remove_var("VAULT_TOKEN");
        let e = KvAnchor::from_env("secret", "a", "aa")
            .err()
            .expect("no token");
        assert_eq!(e.code.as_str(), "ENC2605");
        std::env::remove_var("BAO_ADDR");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
