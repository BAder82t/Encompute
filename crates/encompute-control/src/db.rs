//! PostgreSQL: the control plane's only store. Versioned migrations are
//! embedded in the binary and applied in order under an advisory lock; an
//! applied migration whose text changed is refused rather than re-run.

use std::cell::{Cell, RefCell};
use std::collections::BTreeSet;
use std::sync::{Arc, Mutex, MutexGuard};

use postgres::Transaction;
use r2d2_postgres::PostgresConnectionManager;
use sha2::{Digest, Sha256};
use tokio_postgres_rustls::MakeRustlsConnect;

use encompute_ir::{Code, Error, Result};
use encompute_verification::hex;

pub type Pool = r2d2::Pool<PostgresConnectionManager<MakeRustlsConnect>>;
pub type Conn = r2d2::PooledConnection<PostgresConnectionManager<MakeRustlsConnect>>;

/// Every migration, in order. Never edit one that has shipped: add another.
pub const MIGRATIONS: &[(i32, &str, &str)] = &[
    (1, "initial", include_str!("../migrations/0001_initial.sql")),
    (
        2,
        "evaluator_profiles",
        include_str!("../migrations/0002_evaluator_profiles.sql"),
    ),
    (
        3,
        "consent_bound_sharing",
        include_str!("../migrations/0003_consent_bound_sharing.sql"),
    ),
    (
        4,
        "approval_identity",
        include_str!("../migrations/0004_approval_identity.sql"),
    ),
    (
        5,
        "audit_event_signatures",
        include_str!("../migrations/0005_audit_event_signatures.sql"),
    ),
];

/// Serializes migrations across control-plane replicas.
const MIGRATION_LOCK: i64 = 0x656e_636f_6d70_7574; // "encomput"

/// A database error, with PostgreSQL's message and SQLSTATE when there is one.
pub fn db_err<E: std::fmt::Display + 'static>(e: E) -> Error {
    let any: &dyn std::any::Any = &e;
    if let Some(pe) = any.downcast_ref::<postgres::Error>() {
        if let Some(d) = pe.as_db_error() {
            return Error::new(
                Code::Remote,
                format!("database: {} (SQLSTATE {})", d.message(), d.code().code()),
            );
        }
    }
    if let Some(pe) = any.downcast_ref::<postgres::Error>() {
        return Error::new(Code::Remote, format!("database: {}", with_causes(pe)));
    }
    Error::new(Code::Remote, format!("database: {e}"))
}

/// An error with its causes (`a: b: c`): the driver's message for a failed
/// TLS handshake is only "error performing TLS handshake"; the reason (an
/// unknown issuer, an expired certificate, a name mismatch) is its source.
fn with_causes(e: &(dyn std::error::Error + 'static)) -> String {
    let mut out = e.to_string();
    let mut cur = e.source();
    while let Some(c) = cur {
        let msg = c.to_string();
        if !out.contains(&msg) {
            out.push_str(": ");
            out.push_str(&msg);
        }
        cur = c.source();
    }
    out
}

/// Deadlocks and serialization failures: the transaction rolled back and
/// may simply run again.
fn retryable(e: &Error) -> bool {
    e.code == Code::Remote
        && (e.message.contains("SQLSTATE 40P01") || e.message.contains("SQLSTATE 40001"))
}

#[derive(Clone)]
pub struct Db {
    pool: Pool,
    /// What this process knows of its own audit events. Process memory,
    /// which a database writer cannot touch.
    audit: Arc<Mutex<AuditMemory>>,
}

/// Audit events: position and hash. Two at one position are two events (one
/// of them is gone from the chain then).
pub type Written = BTreeSet<(i64, String)>;

/// How long a statement waits for a lock, and how long it takes at all: a
/// session that holds a lock, or a slow trigger, cannot stop an operation for
/// longer, or use up the pool. Set at every checkout, because code in the
/// database can lift them for the rest of a session. The third ends a
/// transaction whose client is gone without a word, so that the server does
/// not keep its locks (see [`notice_a_lost_connection`]).
const LIMITS: &str = "SET lock_timeout = '10s'; SET statement_timeout = '30s'; \
     SET idle_in_transaction_session_timeout = '60s'";

#[derive(Default)]
struct AuditMemory {
    /// Committed, and not yet found in the chain again.
    written: Written,
    /// The newest event committed, never forgotten: the chain cannot end
    /// before it.
    newest: Option<(i64, String)>,
    /// Why the database did not store an event it was given.
    dropped: Option<String>,
}

thread_local! {
    /// The audit events of the transaction this thread is in.
    static APPENDED: RefCell<AuditMemory> = const {
        RefCell::new(AuditMemory { written: BTreeSet::new(), newest: None, dropped: None })
    };
    /// Whether this thread is in a [`Db::tx`].
    static IN_TX: Cell<bool> = const { Cell::new(false) };
}

/// The newest audit event this process knows to be in the chain: the last
/// one appended in the current [`Db::tx`], or committed before it began.
pub(crate) fn newest_appended() -> Option<(i64, String)> {
    IN_TX
        .get()
        .then(|| APPENDED.with_borrow(|m| m.newest.clone()))
        .flatten()
}

/// Notes an audit event appended in the current [`Db::tx`]: once that
/// commits, the event is one this process knows it wrote.
pub(crate) fn note_appended(seq: i64, hash: &str) {
    APPENDED.with_borrow_mut(|m| {
        m.newest = Some((seq, hash.to_owned()));
        m.written.insert((seq, hash.to_owned()));
    });
}

/// Notes, in the current [`Db::tx`], an audit event found as the chain's end
/// while the head is locked: nothing is linked to a chain that ends before
/// it, and every later check asks for it.
pub(crate) fn note_checked(seq: i64, hash: &str) {
    if seq > 0 {
        note_appended(seq, hash);
    }
}

/// Notes that the database did not store an audit event of the current
/// [`Db::tx`], whether or not anyone looks at the error.
pub(crate) fn note_dropped(why: &str) {
    APPENDED.with_borrow_mut(|m| m.dropped = Some(why.to_owned()));
}

/// Has the system close a connection the server no longer answers on after
/// about a minute. `LIMITS` are kept by the server, so they do not end a wait
/// for a server that is gone (a firewall that dropped the connection, a host
/// that lost power): with the driver's defaults that takes over two hours. A
/// value set in the connection string is kept (but an idle time of 7200
/// seconds, the driver's own, cannot be told from one that is not set).
fn notice_a_lost_connection(config: &mut postgres::Config) {
    use std::time::Duration;
    let driver_default = postgres::Config::new().get_keepalives_idle();
    if config.get_keepalives_idle() == driver_default {
        config.keepalives_idle(Duration::from_secs(30));
    }
    if config.get_keepalives_interval().is_none() {
        config.keepalives_interval(Duration::from_secs(10));
    }
    if config.get_keepalives_retries().is_none() {
        config.keepalives_retries(3);
    }
    // Keepalives are not sent while a request is unacknowledged. Linux only;
    // the driver ignores it elsewhere.
    if config.get_tcp_user_timeout().is_none() {
        config.tcp_user_timeout(Duration::from_secs(60));
    }
}

impl Db {
    pub fn connect(url: &str) -> Result<Self> {
        let (rest, tls) = crate::pgtls::split(url)?;
        let mut config: postgres::Config = rest.parse().map_err(db_err)?;
        // The driver refuses plaintext whenever sslmode asks for TLS: a
        // server without TLS fails here instead of being used unencrypted.
        config.ssl_mode(tls.driver_mode());
        notice_a_lost_connection(&mut config);
        let connector = tls.connector()?;
        let probe = connector.clone();
        let probe_config = config.clone();
        let manager = PostgresConnectionManager::new(config, connector);
        let pool = r2d2::Pool::builder()
            .max_size(16)
            // Open connections on demand (r2d2 otherwise opens all of them).
            .min_idle(Some(1))
            .connection_timeout(std::time::Duration::from_secs(10))
            .build(manager);
        let pool = match pool {
            Ok(p) => p,
            Err(e) => {
                // The pool only says it timed out. One direct attempt
                // brings back the driver's own reason (a certificate that
                // is not trusted, a server without TLS, a wrong password).
                // The attempt has no deadline of its own (a server that
                // accepts and never answers would hang it), so it runs on
                // a thread and is given the pool's own 10 s.
                let (tx, rx) = std::sync::mpsc::channel();
                std::thread::spawn(move || {
                    let _ = tx.send(probe_config.connect(probe).map(|_| ()));
                });
                return Err(match rx.recv_timeout(std::time::Duration::from_secs(10)) {
                    Ok(Err(cause)) => db_err(cause),
                    _ => db_err(e),
                });
            }
        };
        Ok(Self {
            pool,
            audit: Default::default(),
        })
    }

    pub fn conn(&self) -> Result<Conn> {
        let mut c = self.pool.get().map_err(db_err)?;
        c.batch_execute(LIMITS).map_err(db_err)?;
        Ok(c)
    }

    /// Runs `f` in a transaction, committing on `Ok`; retried (at most
    /// three times) when PostgreSQL aborts it for a deadlock or a
    /// serialization failure.
    pub fn tx<T>(&self, mut f: impl FnMut(&mut Transaction<'_>) -> Result<T>) -> Result<T> {
        let mut attempt = 0;
        loop {
            let mut c = self.conn()?;
            let mut t = c.transaction().map_err(db_err)?;
            // A transaction within another one's closure keeps its own.
            let outer = APPENDED.replace(AuditMemory {
                newest: self.audit_memory().newest.clone(),
                ..Default::default()
            });
            let nested = IN_TX.replace(true);
            let r = f(&mut t).and_then(|out| t.commit().map_err(db_err).map(|_| out));
            IN_TX.set(nested);
            let mut mine = APPENDED.replace(outer);
            if r.is_err() {
                mine.written.clear();
            }
            if !mine.written.is_empty() || mine.dropped.is_some() {
                let mut m = self.audit_memory();
                m.newest = m.newest.take().max(mine.written.last().cloned());
                m.written.append(&mut mine.written);
                m.dropped = mine.dropped.or(m.dropped.take());
            }
            match r {
                Err(e) if retryable(&e) && attempt < 3 => {
                    attempt += 1;
                    std::thread::sleep(std::time::Duration::from_millis(10 * attempt));
                }
                other => return other,
            }
        }
    }

    fn audit_memory(&self) -> MutexGuard<'_, AuditMemory> {
        self.audit.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// The audit events this process committed and has not checked since:
    /// the chain must hold every one of them.
    pub fn written(&self) -> Written {
        self.audit_memory().written.clone()
    }

    /// The position of the newest audit event this process committed.
    pub fn newest_written(&self) -> i64 {
        self.audit_memory().newest.as_ref().map_or(0, |(s, _)| *s)
    }

    /// Drops `checked` events, now part of a checked chain.
    pub fn forget_written(&self, checked: &Written) {
        self.audit_memory().written.retain(|e| !checked.contains(e));
    }

    /// Why the database did not store an audit event, if that happened since
    /// the last call.
    pub fn take_dropped(&self) -> Option<String> {
        self.audit_memory().dropped.take()
    }

    /// Applies pending migrations; returns the schema version.
    pub fn migrate(&self) -> Result<i32> {
        self.migrate_to(i32::MAX)
    }

    /// Applies pending migrations up to version `target` (upgrade tests
    /// build an older schema with it); returns the schema version.
    pub fn migrate_to(&self, target: i32) -> Result<i32> {
        let mut c = self.conn()?;
        // This migration, or another process's, may take longer.
        c.batch_execute(
            "SET lock_timeout = 0; SET statement_timeout = 0; \
             SET idle_in_transaction_session_timeout = 0",
        )
        .map_err(db_err)?;
        c.execute("SELECT pg_advisory_lock($1)", &[&MIGRATION_LOCK])
            .map_err(db_err)?;
        let r = migrate_locked(&mut c, target);
        let _ = c.execute("SELECT pg_advisory_unlock($1)", &[&MIGRATION_LOCK]);
        r
    }

    /// The applied schema version; an error if the database is newer than
    /// this binary or any applied migration differs from ours.
    pub fn schema_version(&self) -> Result<i32> {
        let mut c = self.conn()?;
        check_applied(&mut c)
    }

    /// Whether the database answers (readiness).
    pub fn ping(&self) -> bool {
        self.conn()
            .and_then(|mut c| c.simple_query("SELECT 1").map_err(db_err))
            .is_ok()
    }
}

fn checksum(sql: &str) -> String {
    hex(&Sha256::digest(sql.as_bytes()))
}

fn check_applied(c: &mut Conn) -> Result<i32> {
    c.batch_execute(
        "CREATE TABLE IF NOT EXISTS schema_migrations (
             version    INTEGER PRIMARY KEY,
             name       TEXT NOT NULL,
             checksum   TEXT NOT NULL,
             applied_at TIMESTAMPTZ NOT NULL DEFAULT now())",
    )
    .map_err(db_err)?;
    let rows = c
        .query(
            "SELECT version, checksum FROM schema_migrations ORDER BY version",
            &[],
        )
        .map_err(db_err)?;
    let mut version = 0;
    for r in rows {
        let v: i32 = r.get(0);
        let sum: String = r.get(1);
        let Some((_, name, sql)) = MIGRATIONS.iter().find(|m| m.0 == v) else {
            return Err(Error::new(
                Code::Incompatible,
                format!("the database schema (version {v}) is newer than this control plane"),
            ));
        };
        if checksum(sql) != sum {
            return Err(Error::new(
                Code::Incompatible,
                format!("applied migration {v} ({name}) differs from this release's"),
            ));
        }
        version = v;
    }
    Ok(version)
}

fn migrate_locked(c: &mut Conn, target: i32) -> Result<i32> {
    let mut version = check_applied(c)?;
    for (v, name, sql) in MIGRATIONS {
        if *v <= version {
            continue;
        }
        if *v > target {
            break;
        }
        let mut t = c.transaction().map_err(db_err)?;
        t.batch_execute(sql)
            .map_err(|e| db_err(format!("migration {v} ({name}): {e}")))?;
        t.execute(
            "INSERT INTO schema_migrations (version, name, checksum) VALUES ($1, $2, $3)",
            &[v, name, &checksum(sql)],
        )
        .map_err(db_err)?;
        t.commit().map_err(db_err)?;
        version = *v;
    }
    Ok(version)
}

#[cfg(test)]
mod tests {
    use super::notice_a_lost_connection;
    use std::time::Duration;

    fn config(url: &str) -> postgres::Config {
        let mut c = url.parse().unwrap();
        notice_a_lost_connection(&mut c);
        c
    }

    #[test]
    fn a_lost_connection_is_noticed_within_about_a_minute() {
        let c = config("postgres://u@h/d");
        assert!(c.get_keepalives());
        let probes = c.get_keepalives_interval().unwrap() * c.get_keepalives_retries().unwrap();
        assert_eq!(c.get_keepalives_idle() + probes, Duration::from_secs(60));
        assert_eq!(c.get_tcp_user_timeout(), Some(&Duration::from_secs(60)));
    }

    #[test]
    fn the_connection_string_decides_when_it_names_a_value() {
        let c = config(
            "host=h user=u keepalives_idle=5 keepalives_interval=6 \
             keepalives_retries=7 tcp_user_timeout=8",
        );
        assert_eq!(c.get_keepalives_idle(), Duration::from_secs(5));
        assert_eq!(c.get_keepalives_interval(), Some(Duration::from_secs(6)));
        assert_eq!(c.get_keepalives_retries(), Some(7));
        assert_eq!(c.get_tcp_user_timeout(), Some(&Duration::from_secs(8)));
        assert!(!config("host=h user=u keepalives=0").get_keepalives());
    }
}
