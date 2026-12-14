//! Configuration, from the environment only.
//!
//! Secrets are injected as environment variables or, preferably, mounted
//! files (`*_FILE`); never command-line arguments (visible in process
//! lists) and never config files in a repository.
//!
//! `ENCOMPUTE_ENV` must say `production` or `development`: an unset or
//! misspelt value refuses to start rather than meaning development.
//! `ENCOMPUTE_ENV=production` fails closed: it refuses development tokens,
//! a development state anchor, missing signing keys, default database
//! credentials, and plain-HTTP identity providers, and serves `/metrics`
//! only to a scraper presenting the metrics token (unless told otherwise).
//!
//! The database connection is encrypted by the connection string itself
//! (`sslmode`, `sslrootcert`, `sslcert`, `sslkey`: see `pgtls`). Without
//! `sslmode` it stays plaintext, as before. Production mode starts with any
//! setting but prints a warning when the server is not verified (anything
//! weaker than `verify-full`); version 0.4 will refuse that.

use std::path::PathBuf;

use zeroize::Zeroizing;

use encompute_ir::{Code, Error, Result};

fn insecure(msg: impl Into<String>) -> Error {
    Error::new(Code::InsecureConfiguration, msg)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Env {
    Production,
    Development,
}

impl Env {
    pub fn is_production(self) -> bool {
        self == Env::Production
    }
}

/// An OpenID Connect issuer whose ID tokens the control plane accepts.
#[derive(Clone, Debug)]
pub struct OidcIssuer {
    pub issuer: String,
    pub audience: String,
    /// Where to fetch the JSON Web Key Set (usually `{issuer}/.well-known/jwks.json`
    /// via discovery); or a local JWKS file.
    pub jwks: JwksSource,
}

#[derive(Clone, Debug)]
pub enum JwksSource {
    Url(String),
    File(PathBuf),
    Inline(String),
}

/// Where the state anchor (signed privacy and audit roots) lives: outside
/// the database, so restoring an old database backup cannot roll it back.
#[derive(Clone, Debug)]
pub enum AnchorConfig {
    /// A directory on a separate volume.
    Dir(PathBuf),
    /// OpenBao/Vault KV v2 with check-and-set versions.
    OpenBaoKv {
        addr: String,
        mount: String,
        path: String,
        token: Zeroizing<String>,
    },
}

/// Who may read `GET /metrics`.
#[derive(Clone)]
pub enum MetricsAccess {
    /// Anyone who reaches the port (expose it on an internal network only).
    Public,
    /// Scrapers presenting `Authorization: Bearer <token>`.
    Token(Zeroizing<String>),
    /// Nobody (production without a metrics token or an explicit opt-in).
    Closed,
}

impl std::fmt::Debug for MetricsAccess {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            MetricsAccess::Public => "Public",
            MetricsAccess::Token(_) => "Token",
            MetricsAccess::Closed => "Closed",
        })
    }
}

impl MetricsAccess {
    /// The default: public in development, closed in production.
    pub fn default_for(env: Env) -> Self {
        if env.is_production() {
            MetricsAccess::Closed
        } else {
            MetricsAccess::Public
        }
    }
}

pub struct Config {
    pub env: Env,
    pub listen: String,
    /// This service's ID (the recipient name in signed requests).
    pub service_id: String,
    pub database_url: Zeroizing<String>,
    /// The control plane's signing key seed (job grants, audit
    /// checkpoints, anchors, messages).
    pub signing_key_file: Option<PathBuf>,
    pub oidc: Vec<OidcIssuer>,
    /// Development tokens (HS256 from this secret). Refused in production.
    pub dev_token_secret: Option<Zeroizing<String>>,
    pub anchor: AnchorConfig,
    /// Audit checkpoint every this many events.
    pub audit_checkpoint_every: u64,
    /// The longest identity token lifetime (`exp - iat`) accepted.
    pub max_token_lifetime_secs: u64,
    /// Who may read `/metrics`.
    pub metrics: MetricsAccess,
}

impl std::fmt::Debug for Config {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Config")
            .field("env", &self.env)
            .field("listen", &self.listen)
            .field("service_id", &self.service_id)
            .field("oidc", &self.oidc)
            .finish_non_exhaustive()
    }
}

/// Where a secret came from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SecretSource {
    Unset,
    /// `NAME_FILE`.
    File,
    /// The plain variable `NAME`.
    Plain,
    /// Both are set: the file is used and the plain variable is ignored.
    FileOverPlain,
}

/// A secret from `NAME_FILE` (preferred) or `NAME`, read through `env`,
/// with the source it came from.
pub fn secret_from(
    name: &str,
    env: &dyn Fn(&str) -> Option<String>,
) -> Result<(Option<Zeroizing<String>>, SecretSource)> {
    if let Some(f) = env(&format!("{name}_FILE")) {
        let s =
            std::fs::read_to_string(&f).map_err(|e| insecure(format!("{name}_FILE={f}: {e}")))?;
        let src = if env(name).is_some() {
            SecretSource::FileOverPlain
        } else {
            SecretSource::File
        };
        return Ok((Some(Zeroizing::new(s.trim().to_owned())), src));
    }
    Ok(match env(name) {
        Some(v) => (Some(Zeroizing::new(v)), SecretSource::Plain),
        None => (None, SecretSource::Unset),
    })
}

/// A secret from `NAME_FILE` (preferred) or `NAME`.
pub fn secret(name: &str) -> Result<Option<Zeroizing<String>>> {
    Ok(secret_from(name, &|n| std::env::var(n).ok())?.0)
}

/// The start-up warnings for the secrets read: production mode only.
/// They name the variable, never its value.
pub fn startup_warnings(env: Env, read: &[(&str, SecretSource)]) -> Vec<String> {
    if !env.is_production() {
        return vec![];
    }
    read.iter()
        .filter_map(|(name, src)| match src {
            SecretSource::Plain => Some(format!(
                "{name} is set as a plain environment variable. Use {name}_FILE (a mounted secret) instead; version 0.4 will refuse the plain variable."
            )),
            SecretSource::FileOverPlain => Some(format!(
                "both {name}_FILE and {name} are set. {name}_FILE is used and {name} is ignored; remove {name}. Version 0.4 will refuse the plain variable."
            )),
            _ => None,
        })
        .collect()
}

/// The start-up warning for a database connection that does not verify the
/// server: production mode only, for anything weaker than `verify-full`
/// (including plain, `prefer` and `require`). A unix socket never leaves the
/// host and is exempt. It names the setting, never the connection string.
pub fn database_tls_warning(env: Env, database_url: &str) -> Option<String> {
    if !env.is_production() {
        return None;
    }
    let (rest, tls) = crate::pgtls::split(database_url).ok()?;
    if tls.mode == crate::pgtls::SslMode::VerifyFull {
        return None;
    }
    let local = rest.parse::<postgres::Config>().ok().is_some_and(|c| {
        !c.get_hosts().is_empty()
            && c.get_hosts()
                .iter()
                .all(|h| matches!(h, postgres::config::Host::Unix(_)))
    });
    if local {
        return None;
    }
    Some(
        "ENCOMPUTE_DATABASE_URL does not verify the database server (sslmode is not verify-full). \
         Set sslmode=verify-full with sslrootcert (and sslcert and sslkey if the server wants a client certificate). \
         Version 0.4 will refuse this unless ENCOMPUTE_ALLOW_UNVERIFIED_DATABASE_TLS or ENCOMPUTE_ALLOW_PLAINTEXT_DATABASE is set."
            .to_owned(),
    )
}

const DEFAULT_PASSWORDS: [&str; 8] = [
    "postgres",
    "password",
    "encompute",
    "changeme",
    "admin",
    "secret",
    "test",
    "encompute-test",
];

/// The password of a connection string, as the database driver itself
/// reads it (`postgres://user:password@host/db`, a `?password=` query
/// parameter, percent-encoding, or `key=value` with quoting).
fn db_password(url: &str) -> Result<Option<String>> {
    let (rest, _) = crate::pgtls::split(url)?;
    let c: postgres::Config = rest
        .parse()
        .map_err(|_| insecure("ENCOMPUTE_DATABASE_URL is not a valid connection string"))?;
    Ok(c.get_password()
        .map(|p| String::from_utf8_lossy(p).into_owned()))
}

impl Config {
    /// Reads the environment; production mode prints one start-up warning
    /// for each plain secret variable in use.
    pub fn from_env() -> Result<Self> {
        let (c, warnings) = Self::from_env_noting()?;
        for w in warnings {
            eprintln!("warning: {w}");
        }
        Ok(c)
    }

    /// Like [`Config::from_env`], returning the start-up warnings instead
    /// of printing them.
    pub fn from_env_noting() -> Result<(Self, Vec<String>)> {
        let sys = |n: &str| std::env::var(n).ok();
        let mut read: Vec<(&str, SecretSource)> = vec![];
        // Explicit only: an unset variable must not silently mean the
        // mode without production's checks.
        let env = match std::env::var("ENCOMPUTE_ENV").as_deref() {
            Ok("production") => Env::Production,
            Ok("development") => Env::Development,
            Ok(other) => {
                return Err(insecure(format!(
                    "ENCOMPUTE_ENV={other}: use production or development"
                )))
            }
            Err(_) => {
                return Err(insecure(
                    "set ENCOMPUTE_ENV to production (or development, for local trials only)",
                ))
            }
        };
        let (database_url, src) = secret_from("ENCOMPUTE_DATABASE_URL", &sys)?;
        read.push(("ENCOMPUTE_DATABASE_URL", src));
        let database_url = database_url.ok_or_else(|| {
            insecure("set ENCOMPUTE_DATABASE_URL_FILE (or ENCOMPUTE_DATABASE_URL)")
        })?;
        let mut oidc = vec![];
        if let Ok(issuer) = std::env::var("ENCOMPUTE_OIDC_ISSUER") {
            let audience = std::env::var("ENCOMPUTE_OIDC_AUDIENCE")
                .map_err(|_| insecure("ENCOMPUTE_OIDC_AUDIENCE is required with an issuer"))?;
            let jwks = if let Ok(f) = std::env::var("ENCOMPUTE_OIDC_JWKS_FILE") {
                JwksSource::File(f.into())
            } else {
                JwksSource::Url(
                    std::env::var("ENCOMPUTE_OIDC_JWKS_URL").unwrap_or_else(|_| {
                        format!("{}/.well-known/jwks.json", issuer.trim_end_matches('/'))
                    }),
                )
            };
            oidc.push(OidcIssuer {
                issuer,
                audience,
                jwks,
            });
        }
        let anchor = if let Ok(addr) = std::env::var("ENCOMPUTE_ANCHOR_BAO_ADDR") {
            AnchorConfig::OpenBaoKv {
                addr,
                mount: std::env::var("ENCOMPUTE_ANCHOR_BAO_MOUNT")
                    .unwrap_or_else(|_| "secret".into()),
                path: std::env::var("ENCOMPUTE_ANCHOR_BAO_PATH")
                    .unwrap_or_else(|_| "encompute/control-anchor".into()),
                token: {
                    let (t, src) = secret_from("ENCOMPUTE_ANCHOR_BAO_TOKEN", &sys)?;
                    read.push(("ENCOMPUTE_ANCHOR_BAO_TOKEN", src));
                    t.ok_or_else(|| insecure("set ENCOMPUTE_ANCHOR_BAO_TOKEN_FILE"))?
                },
            }
        } else {
            AnchorConfig::Dir(
                std::env::var("ENCOMPUTE_ANCHOR_DIR")
                    .map_err(|_| insecure("set ENCOMPUTE_ANCHOR_DIR or ENCOMPUTE_ANCHOR_BAO_ADDR"))?
                    .into(),
            )
        };
        let (dev_token_secret, src) = secret_from("ENCOMPUTE_DEV_TOKEN_SECRET", &sys)?;
        read.push(("ENCOMPUTE_DEV_TOKEN_SECRET", src));
        let (metrics_token, src) = secret_from("ENCOMPUTE_METRICS_TOKEN", &sys)?;
        read.push(("ENCOMPUTE_METRICS_TOKEN", src));
        let c = Config {
            env,
            listen: std::env::var("ENCOMPUTE_LISTEN").unwrap_or_else(|_| "127.0.0.1:8770".into()),
            service_id: std::env::var("ENCOMPUTE_SERVICE_ID")
                .unwrap_or_else(|_| "control-plane".into()),
            database_url,
            signing_key_file: std::env::var("ENCOMPUTE_SIGNING_KEY_FILE")
                .ok()
                .map(Into::into),
            oidc,
            dev_token_secret,
            anchor,
            audit_checkpoint_every: std::env::var("ENCOMPUTE_AUDIT_CHECKPOINT_EVERY")
                .ok()
                .and_then(|v| v.parse().ok())
                .unwrap_or(100),
            max_token_lifetime_secs: match std::env::var("ENCOMPUTE_MAX_TOKEN_LIFETIME_SECS") {
                Ok(v) => v.parse().ok().filter(|n| *n > 0).ok_or_else(|| {
                    insecure(
                        "ENCOMPUTE_MAX_TOKEN_LIFETIME_SECS must be a positive number of seconds",
                    )
                })?,
                Err(_) => crate::authn::DEFAULT_MAX_TOKEN_LIFETIME_SECS,
            },
            metrics: match (
                metrics_token,
                std::env::var("ENCOMPUTE_METRICS_PUBLIC").as_deref(),
            ) {
                (Some(t), _) if !t.is_empty() => MetricsAccess::Token(t),
                (_, Ok("true")) => MetricsAccess::Public,
                (_, Ok("false")) | (_, Err(_)) => MetricsAccess::default_for(env),
                (_, Ok(other)) => {
                    return Err(insecure(format!(
                        "ENCOMPUTE_METRICS_PUBLIC={other}: use true or false"
                    )))
                }
            },
        };
        c.validate()?;
        let mut warnings = startup_warnings(env, &read);
        warnings.extend(database_tls_warning(env, &c.database_url));
        Ok((c, warnings))
    }

    /// Production mode refuses every insecure fallback.
    pub fn validate(&self) -> Result<()> {
        encompute_verification::service::check_service_id(&self.service_id)
            .map_err(|e| insecure(e.message))?;
        if !self.env.is_production() {
            return Ok(());
        }
        if self.dev_token_secret.is_some() {
            return Err(insecure(
                "production mode refuses development tokens: unset ENCOMPUTE_DEV_TOKEN_SECRET",
            ));
        }
        if self.oidc.is_empty() {
            return Err(insecure(
                "production mode needs an OIDC issuer (ENCOMPUTE_OIDC_ISSUER, ENCOMPUTE_OIDC_AUDIENCE)",
            ));
        }
        for o in &self.oidc {
            if !o.issuer.starts_with("https://") {
                return Err(insecure(format!("OIDC issuer {} must use https", o.issuer)));
            }
            if let JwksSource::Url(u) = &o.jwks {
                if !u.starts_with("https://") {
                    return Err(insecure(format!("JWKS URL {u} must use https")));
                }
            }
        }
        if self.signing_key_file.is_none() {
            return Err(insecure(
                "production mode needs a persistent signing key (ENCOMPUTE_SIGNING_KEY_FILE, a mounted secret)",
            ));
        }
        match db_password(&self.database_url)? {
            None => {}
            Some(p) if p.is_empty() || DEFAULT_PASSWORDS.contains(&p.as_str()) => {
                return Err(insecure(
                    "production mode refuses default or empty database credentials",
                ))
            }
            Some(_) => {}
        }
        if let AnchorConfig::OpenBaoKv { addr, .. } = &self.anchor {
            if !addr.starts_with("https://") {
                return Err(insecure(format!("anchor store {addr} must use https")));
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn prod() -> Config {
        Config {
            env: Env::Production,
            listen: "0.0.0.0:8770".into(),
            service_id: "control-plane".into(),
            database_url: Zeroizing::new(
                "postgres://encompute:Xk3!long-random@db/encompute".into(),
            ),
            signing_key_file: Some("/run/secrets/control-key".into()),
            oidc: vec![OidcIssuer {
                issuer: "https://login.example".into(),
                audience: "encompute".into(),
                jwks: JwksSource::Url("https://login.example/jwks".into()),
            }],
            dev_token_secret: None,
            anchor: AnchorConfig::Dir("/var/lib/encompute/anchor".into()),
            audit_checkpoint_every: 100,
            max_token_lifetime_secs: 3600,
            metrics: MetricsAccess::Closed,
        }
    }

    #[test]
    fn production_warns_when_the_database_server_is_not_verified() {
        let base = "postgres://encompute:Xk3!long-random@db/encompute";
        let warn = |url: &str, env: Env| database_tls_warning(env, url);
        for q in [
            "",
            "?sslmode=disable",
            "?sslmode=prefer",
            "?sslmode=require",
            "?sslmode=require&sslrootcert=/ca.pem",
            "?sslmode=verify-ca&sslrootcert=/ca.pem",
        ] {
            let w = warn(&format!("{base}{q}"), Env::Production).unwrap_or_default();
            assert!(w.contains("sslmode"), "{q}: {w}");
            assert!(w.contains("sslmode is not verify-full"), "{q}");
            assert!(w.contains("0.4"), "{q}");
            assert!(w.contains("ENCOMPUTE_ALLOW_UNVERIFIED_DATABASE_TLS"), "{q}");
            assert!(w.contains("ENCOMPUTE_ALLOW_PLAINTEXT_DATABASE"), "{q}");
            // Never the connection string, the user or the password.
            assert!(!w.contains("Xk3") && !w.contains("db/encompute"), "{q}");
        }
        // The warning only; the configuration still validates (0.3 refuses nothing new).
        let mut c = prod();
        c.database_url = Zeroizing::new(base.into());
        assert!(c.validate().is_ok());
        // Verified, a unix socket, and development: no warning.
        assert!(warn(
            &format!("{base}?sslmode=verify-full&sslrootcert=/ca.pem"),
            Env::Production
        )
        .is_none());
        assert!(warn(
            "host=/var/run/postgresql user=e password=Xk3!long-random",
            Env::Production
        )
        .is_none());
        assert!(warn(base, Env::Development).is_none());
        assert!(warn(&format!("{base}?sslmode=prefer"), Env::Development).is_none());
    }

    #[test]
    fn production_refuses_insecure_fallbacks() {
        prod().validate().unwrap();
        let refused = |f: fn(&mut Config)| {
            let mut c = prod();
            f(&mut c);
            assert_eq!(c.validate().unwrap_err().code, Code::InsecureConfiguration);
        };
        refused(|c| c.dev_token_secret = Some(Zeroizing::new("dev".into())));
        refused(|c| c.oidc.clear());
        refused(|c| c.oidc[0].issuer = "http://login.example".into());
        refused(|c| c.oidc[0].jwks = JwksSource::Url("http://login.example/jwks".into()));
        refused(|c| c.signing_key_file = None);
        refused(|c| c.database_url = Zeroizing::new("postgres://encompute:postgres@db/x".into()));
        refused(|c| c.database_url = Zeroizing::new("host=db user=e password=changeme".into()));
        // Review finding CP-A-8(d) (ENC-SF-2026-060): the driver also reads the password from
        // the query string, percent-encoded, or quoted.
        refused(|c| {
            c.database_url =
                Zeroizing::new("postgres://encompute@db/encompute?password=changeme".into())
        });
        refused(|c| {
            c.database_url = Zeroizing::new("postgres://encompute:chang%65me@db/encompute".into())
        });
        refused(|c| c.database_url = Zeroizing::new("host=db user=e password='postgres'".into()));
        refused(|c| c.database_url = Zeroizing::new("postgres://encompute:@db/encompute".into()));
        refused(|c| c.database_url = Zeroizing::new("not a :// connection string ' ".into()));
        refused(|c| {
            c.anchor = AnchorConfig::OpenBaoKv {
                addr: "http://bao:8200".into(),
                mount: "secret".into(),
                path: "a".into(),
                token: Zeroizing::new("t".into()),
            }
        });
        // Development mode accepts all of it.
        let mut c = prod();
        c.env = Env::Development;
        c.dev_token_secret = Some(Zeroizing::new("dev".into()));
        c.oidc.clear();
        c.signing_key_file = None;
        c.validate().unwrap();
    }
}

#[cfg(test)]
mod env_tests {
    use super::*;

    /// Review finding CP-A-8(e) (ENC-SF-2026-060): an unset ENCOMPUTE_ENV refuses to start
    /// instead of silently meaning development. (One test touches the
    /// process environment, so nothing races it.)
    #[test]
    fn unset_or_misspelt_environment_refuses_to_start() {
        std::env::set_var(
            "ENCOMPUTE_DATABASE_URL",
            // Verified, so the only warnings below are the plain secrets.
            "postgres://u:Xk3!long-random@db/x?sslmode=verify-full&sslrootcert=/ca.pem",
        );
        std::env::set_var("ENCOMPUTE_ANCHOR_DIR", "/tmp/encompute-env-test-anchor");
        std::env::remove_var("ENCOMPUTE_ENV");
        let e = Config::from_env().unwrap_err();
        assert_eq!(e.code, Code::InsecureConfiguration);
        assert!(e.message.contains("ENCOMPUTE_ENV"), "{e}");
        std::env::set_var("ENCOMPUTE_ENV", "prod");
        assert_eq!(
            Config::from_env().unwrap_err().code,
            Code::InsecureConfiguration
        );
        std::env::set_var("ENCOMPUTE_ENV", "development");
        let c = Config::from_env().unwrap();
        assert_eq!(c.env, Env::Development);
        assert!(matches!(c.metrics, MetricsAccess::Public));
        assert_eq!(
            c.max_token_lifetime_secs,
            crate::authn::DEFAULT_MAX_TOKEN_LIFETIME_SECS
        );
        std::env::set_var("ENCOMPUTE_METRICS_TOKEN", "scrape-secret");
        assert!(matches!(
            Config::from_env().unwrap().metrics,
            MetricsAccess::Token(_)
        ));
        std::env::remove_var("ENCOMPUTE_METRICS_TOKEN");
        std::env::set_var("ENCOMPUTE_MAX_TOKEN_LIFETIME_SECS", "0");
        assert!(Config::from_env().is_err());
        std::env::remove_var("ENCOMPUTE_MAX_TOKEN_LIFETIME_SECS");
        // Production mode: the same plain variables are accepted, each
        // with one warning naming it (never its value).
        let key =
            std::env::temp_dir().join(format!("encompute-plainwarn-key-{}", std::process::id()));
        std::fs::write(&key, "k").unwrap();
        std::env::set_var("ENCOMPUTE_ENV", "production");
        std::env::set_var("ENCOMPUTE_OIDC_ISSUER", "https://login.example");
        std::env::set_var("ENCOMPUTE_OIDC_AUDIENCE", "encompute");
        std::env::set_var("ENCOMPUTE_SIGNING_KEY_FILE", &key);
        std::env::set_var("ENCOMPUTE_METRICS_TOKEN", "scrape-secret-value");
        let (c, w) = Config::from_env_noting().unwrap();
        assert_eq!(c.env, Env::Production);
        assert_eq!(w.len(), 2, "{w:?}");
        assert!(w.iter().any(|m| m.contains("ENCOMPUTE_DATABASE_URL_FILE")));
        assert!(w.iter().any(|m| m.contains("ENCOMPUTE_METRICS_TOKEN_FILE")));
        for m in &w {
            assert!(
                !m.contains("scrape-secret-value") && !m.contains("Xk3!long"),
                "{m}"
            );
        }
        // Development mode: no warnings.
        std::env::set_var("ENCOMPUTE_ENV", "development");
        assert!(Config::from_env_noting().unwrap().1.is_empty());
        std::fs::remove_file(&key).unwrap();
        for v in [
            "ENCOMPUTE_OIDC_ISSUER",
            "ENCOMPUTE_OIDC_AUDIENCE",
            "ENCOMPUTE_SIGNING_KEY_FILE",
            "ENCOMPUTE_METRICS_TOKEN",
            "ENCOMPUTE_ENV",
            "ENCOMPUTE_DATABASE_URL",
            "ENCOMPUTE_ANCHOR_DIR",
            "ENCOMPUTE_MAX_TOKEN_LIFETIME_SECS",
        ] {
            std::env::remove_var(v);
        }
    }
}

#[cfg(test)]
mod plain_secret_tests {
    use super::*;

    fn env_of(pairs: &[(&str, &str)]) -> impl Fn(&str) -> Option<String> {
        let m: std::collections::HashMap<String, String> = pairs
            .iter()
            .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
            .collect();
        move |k| m.get(k).cloned()
    }

    #[test]
    fn the_source_of_a_secret_is_reported() {
        let none = secret_from("NAME", &env_of(&[])).unwrap();
        assert!(none.0.is_none());
        assert_eq!(none.1, SecretSource::Unset);
        let plain = secret_from("NAME", &env_of(&[("NAME", "abc")])).unwrap();
        assert_eq!(plain.0.as_deref().map(String::as_str), Some("abc"));
        assert_eq!(plain.1, SecretSource::Plain);
        // An unreadable file is still an error, as before.
        let e = secret_from("NAME", &env_of(&[("NAME_FILE", "/nonexistent/x")])).unwrap_err();
        assert_eq!(e.code, Code::InsecureConfiguration);
    }

    #[test]
    fn a_file_wins_over_a_plain_variable() {
        let f = std::env::temp_dir().join(format!("encompute-plain-secret-{}", std::process::id()));
        std::fs::write(&f, "from-file\n").unwrap();
        let p = f.to_str().unwrap();
        let r = secret_from("NAME", &env_of(&[("NAME_FILE", p), ("NAME", "from-env")])).unwrap();
        assert_eq!(r.0.as_deref().map(String::as_str), Some("from-file"));
        assert_eq!(r.1, SecretSource::FileOverPlain);
        let r = secret_from("NAME", &env_of(&[("NAME_FILE", p)])).unwrap();
        assert_eq!(r.1, SecretSource::File);
        std::fs::remove_file(&f).unwrap();
    }

    #[test]
    fn warnings_name_the_variable_and_never_its_value() {
        let w = startup_warnings(
            Env::Production,
            &[
                ("A_TOKEN", SecretSource::Plain),
                ("B_TOKEN", SecretSource::File),
                ("C_TOKEN", SecretSource::FileOverPlain),
                ("D_TOKEN", SecretSource::Unset),
            ],
        );
        assert_eq!(w.len(), 2, "{w:?}");
        assert!(
            w[0].contains("A_TOKEN_FILE") && w[0].contains("0.4"),
            "{}",
            w[0]
        );
        assert!(
            w[1].contains("C_TOKEN_FILE") && w[1].contains("ignored"),
            "{}",
            w[1]
        );
    }

    #[test]
    fn development_mode_adds_no_warnings() {
        let w = startup_warnings(
            Env::Development,
            &[
                ("A_TOKEN", SecretSource::Plain),
                ("C_TOKEN", SecretSource::FileOverPlain),
            ],
        );
        assert!(w.is_empty());
    }
}
