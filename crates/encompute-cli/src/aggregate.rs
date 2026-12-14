//! `encompute aggregate`: secure aggregation rounds (ADR-012).
//!
//! Every party builds the aggregation spec from its own copy of the
//! artifact and the consortium's `parties.json`, and joins only a round of
//! exactly that spec.

use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::Duration;

use clap::{Args, Subcommand};
use encompute_ir::confidentiality::PartyId;
use encompute_ir::{Code, Error, Result};
use encompute_runtime::attestation::{AttestationPolicy, AttestationRecord};
use encompute_runtime::secagg::service::{
    join_checked, CoordinatorService, ParticipantClient, PartyState,
};
use encompute_runtime::secagg::{
    identity_of, party_key_from_seed, verify_aggregation_receipt, AggregateAsset,
    AggregationReceipt, AggregationSpec, PartyIdentity, RoundCoordinator,
};

use crate::attest::TrustArgs;
use crate::state_anchor::{
    open_binding, parent_dir, sha256, AnchorRecord, AnchorStore, Binding, Opened, SaveFailure,
    SaveStage, Seen, Spec, FENCE,
};
use crate::{load, short};

mod outbox;
use outbox::Outbox;

fn io(p: &Path, e: std::io::Error) -> Error {
    Error::new(Code::Artifact, format!("{}: {e}", p.display()))
}

fn read(p: &Path) -> Result<Vec<u8>> {
    std::fs::read(p).map_err(|e| io(p, e))
}

fn json<T: for<'de> serde::Deserialize<'de>>(p: &Path) -> Result<T> {
    serde_json::from_slice(&read(p)?)
        .map_err(|e| Error::new(Code::AggregationPlan, format!("{}: {e}", p.display())))
}

fn write_private(p: &Path, bytes: &[u8]) -> Result<()> {
    use std::io::Write;
    let mut o = std::fs::OpenOptions::new();
    o.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        o.mode(0o600);
    }
    o.open(p)
        .and_then(|mut f| f.write_all(bytes))
        .map_err(|e| io(p, e))
}

/// An identity key file (32-byte seed, mode 0600), created if missing.
fn key_file(p: &Path) -> Result<ed25519_dalek::SigningKey> {
    if p.exists() {
        let seed: [u8; 32] = read(p)?
            .try_into()
            .map_err(|_| Error::new(Code::AggregationUnauthorized, "a key file is 32 bytes"))?;
        return Ok(party_key_from_seed(&seed));
    }
    let mut seed = zeroize::Zeroizing::new([0u8; 32]);
    getrandom::getrandom(seed.as_mut())
        .map_err(|e| Error::new(Code::AggregationProtocol, format!("no randomness: {e}")))?;
    write_private(p, seed.as_ref())?;
    Ok(party_key_from_seed(&seed))
}

/// A party's `--state`: the last round joined and, per budgeted asset, the
/// last privacy-ledger checkpoint seen. (A bare number is the old format.)
#[derive(Default, serde::Serialize, serde::Deserialize)]
pub(crate) struct PartyStateFile {
    pub(crate) sequence: Option<u64>,
    #[serde(default)]
    pub(crate) checkpoints: std::collections::BTreeMap<String, encompute_runtime::dp::Checkpoint>,
}

#[cfg(test)]
impl PartyStateFile {
    pub(crate) fn read(p: &Path) -> Result<Self> {
        let text = String::from_utf8(read(p)?)
            .map_err(|_| Error::new(Code::AggregationBinding, "state file is not UTF-8"))?;
        if let Ok(n) = text.trim().parse::<u64>() {
            return Ok(Self {
                sequence: Some(n),
                ..Self::default()
            });
        }
        serde_json::from_str(&text)
            .map_err(|e| Error::new(Code::AggregationBinding, format!("{}: {e}", p.display())))
    }
}

/// The largest round sequence a coordinator may use or a party accepts:
/// exactly representable in every JSON reader, and far from overflow. A
/// party that recorded `u64::MAX` could never join that spec again.
const MAX_SEQUENCE: u64 = (1 << 53) - 1;

/// The `--state` file as `aggregate join` keeps it (review finding SA-2):
/// the last round joined *per aggregation spec* (`sequences`, keyed by the
/// spec ID) next to the older global `sequence`, which stays a floor for
/// every spec. Each update runs under an exclusive lock on `STATE.lock`,
/// re-reads the file, only ever raises what it records, and replaces the
/// file atomically (temporary file, fsync, rename): concurrent joins and
/// crashes can neither lose a round nor tear the file.
///
/// A join also records, just before its masked input is sent, its round's
/// charge to the party's asset as `pending`, and never drops it (a round
/// that fails before costs nothing): the budget check counts
/// it unless the ledger shown holds the round's own reservation with the
/// same charge, so a round that fails, is killed or whose receipt is
/// withheld stays counted (fail-closed), and no receipt, even one from a
/// substitute ledger, erases it. The file grows by one entry per round.
/// An asset whose receipt
/// was refused is `unresolved`: no later join of a round in which any
/// participant's asset is unresolved runs until the owner resolves it
/// (advisory GHSA-j974-rrjp-mqwq).
#[derive(Default, serde::Serialize, serde::Deserialize)]
struct JoinState {
    #[serde(flatten)]
    base: PartyStateFile,
    #[serde(default, skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    sequences: std::collections::BTreeMap<String, u64>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pending: Vec<encompute_runtime::dp::PendingCharge>,
    #[serde(default, skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    unresolved: std::collections::BTreeMap<String, String>,
    /// Format 2 (anchored): where this state stands in its anchor's chain.
    /// Written as `format: 2` and `anchor`, with `sequence` holding the
    /// fence (see [`FENCE`]) and the number in `sequence_floor`.
    #[serde(skip)]
    anchor: Option<AnchorRecord>,
}

/// Checks that `text` is a party state this build reads (as `encompute
/// migrate` does): any state `aggregate join` has written, 0.3.5's included.
pub(crate) fn check_party_state(path: &Path, text: &str) -> Result<()> {
    JoinState::parse(path, text).map(|_| ())
}

impl JoinState {
    fn read(p: &Path) -> Result<Self> {
        Ok(Self::read_hashed(p)?.0)
    }

    /// The state and the SHA-256 of the file's exact bytes (none: no file).
    fn read_hashed(p: &Path) -> Result<(Self, Option<String>)> {
        if !p.exists() {
            return Ok((Self::default(), None));
        }
        let bytes = read(p)?;
        let hash = sha256(&bytes);
        let text = String::from_utf8(bytes)
            .map_err(|_| Error::new(Code::AggregationBinding, "state file is not UTF-8"))?;
        Ok((Self::parse(p, &text)?, Some(hash)))
    }

    /// A bare number (version 0), JSON (version 1, as 0.3.5 writes it) or
    /// anchored JSON (version 2).
    fn parse(p: &Path, text: &str) -> Result<Self> {
        let bad = |e: &dyn std::fmt::Display| {
            Error::new(Code::AggregationBinding, format!("{}: {e}", p.display()))
        };
        if let Ok(n) = text.trim().parse::<u64>() {
            return Ok(Self {
                base: PartyStateFile {
                    sequence: Some(n),
                    ..PartyStateFile::default()
                },
                ..Self::default()
            });
        }
        let mut v: serde_json::Value = serde_json::from_str(text).map_err(|e| bad(&e))?;
        let Some(format) = v.get("format").cloned() else {
            return serde_json::from_value(v).map_err(|e| bad(&e));
        };
        if format != 2 {
            return Err(bad(&format!(
                "state format {format} is not one this Encompute reads (it reads 1 and 2): use a                  newer Encompute"
            )));
        }
        let o = v.as_object_mut().expect("has a format key");
        if o.get("sequence").and_then(|s| s.as_str()) != Some(FENCE) {
            return Err(bad(&"an anchored state must hold the fence in `sequence`"));
        }
        o.remove("format");
        let floor = o
            .remove("sequence_floor")
            .unwrap_or(serde_json::Value::Null);
        o.insert("sequence".into(), floor);
        let anchor = o
            .remove("anchor")
            .ok_or_else(|| bad(&"an anchored state needs `anchor`"))?;
        let mut st: Self = serde_json::from_value(v).map_err(|e| bad(&e))?;
        st.anchor = Some(serde_json::from_value(anchor).map_err(|e| bad(&e))?);
        Ok(st)
    }

    /// The bytes written: for an unanchored state exactly 0.3.5's; for an
    /// anchored one format 2.
    fn to_bytes(&self) -> Vec<u8> {
        let Some(a) = &self.anchor else {
            return serde_json::to_vec_pretty(self).expect("JSON");
        };
        let mut v = serde_json::to_value(self).expect("JSON");
        let o = v.as_object_mut().expect("an object");
        let floor = o.remove("sequence").unwrap_or(serde_json::Value::Null);
        o.insert("sequence".into(), FENCE.into());
        o.insert("sequence_floor".into(), floor);
        o.insert("format".into(), 2.into());
        o.insert("anchor".into(), serde_json::to_value(a).expect("JSON"));
        serde_json::to_vec_pretty(&v).expect("JSON")
    }

    /// The last round of `spec_id` joined: never below the older global
    /// sequence.
    fn last_sequence(&self, spec_id: &str) -> Option<u64> {
        match (self.base.sequence, self.sequences.get(spec_id).copied()) {
            (Some(a), Some(b)) => Some(a.max(b)),
            (a, b) => a.or(b),
        }
    }

    fn record_sequence(&mut self, spec_id: &str, n: u64) {
        let e = self.sequences.entry(spec_id.to_owned()).or_insert(n);
        *e = (*e).max(n);
    }

    /// Keeps the furthest checkpoint seen of each asset's ledger: an older
    /// checkpoint never replaces a newer one. A checkpoint at the recorded
    /// sequence number with another root is a forked ledger (two ledgers
    /// where this party saw one): refused, and nothing is replaced
    /// (advisory GHSA-j974-rrjp-mqwq).
    fn record_checkpoint(
        &mut self,
        asset: &str,
        cp: encompute_runtime::dp::Checkpoint,
    ) -> Result<()> {
        match self.base.checkpoints.get(asset) {
            Some(old) if old.seq == cp.seq && old.root != cp.root => Err(Error::new(
                Code::PrivacyLedger,
                format!(
                    "asset {asset}'s ledger is forked: this round's receipt shows entry {} with \
                     root {}, but this --state recorded root {} at that entry: two ledgers exist \
                     where one was seen",
                    cp.seq, cp.root, old.root
                ),
            )),
            Some(old) if old.seq >= cp.seq => Ok(()),
            _ => {
                self.base.checkpoints.insert(asset.to_owned(), cp);
                Ok(())
            }
        }
    }

    /// Records round `round_id`'s ledger checkpoints (`charged`, from its
    /// receipt), all or none. Each must advance: past the checkpoint the
    /// join checked the round's ledgers against (`checked`), and by at
    /// least the round's reservation and commit past the ledger the
    /// coordinator showed before the round (`shown`). A receipt that does
    /// not advance comes from a ledger other than the one shown (moved
    /// aside, replaced or reset at release): recording nothing would forget
    /// a release that happened. And by compare-and-set: every charged
    /// asset's checkpoint in the state must still be the one in `checked`;
    /// otherwise something wrote the state during the round, and writing
    /// over it could replace a newer checkpoint with an older or forked one.
    ///
    /// Recorded or refused, the round's pending charges stay: the advance
    /// is checked, not that the new entries chain from the ledger shown, so
    /// a substitute ledger at least as long as the one shown is recorded, and
    /// dropping the charges on its word would let it erase them. A charge
    /// stops counting separately only while the ledger shown to a join
    /// holds the round's own reservation with the same charge
    /// ([`encompute_runtime::dp::PendingCharge`]). Refused, every asset
    /// concerned is also marked unresolved, and the error says so; the
    /// caller writes the state either way.
    fn record_round(
        &mut self,
        round_id: &str,
        checked: &std::collections::BTreeMap<String, encompute_runtime::dp::Checkpoint>,
        shown: &std::collections::BTreeMap<String, encompute_runtime::dp::Checkpoint>,
        charged: &[(String, encompute_runtime::dp::Checkpoint)],
    ) -> Result<()> {
        let mut refused = vec![];
        for (asset, cp) in charged {
            let old = checked.get(asset);
            let why = if self.base.checkpoints.get(asset) != old {
                Some(
                    "its checkpoint in --state changed during this round (written by another \
                     process)"
                        .to_owned(),
                )
            } else if let Some(s) = shown.get(asset).filter(|s| cp.seq < s.seq + 2) {
                Some(format!(
                    "the receipt shows its ledger at entry {}, but the ledger shown before the \
                     round had {} entries and a release appends two: the coordinator charged \
                     another ledger than the one it showed (moved, replaced or reset)",
                    cp.seq, s.seq
                ))
            } else if let Some(old) = old.filter(|o| cp.seq <= o.seq) {
                Some(format!(
                    "the receipt shows its ledger at entry {} (root {}), which does not advance \
                     past entry {} (root {}) recorded in --state",
                    cp.seq, cp.root, old.seq, old.root
                ))
            } else if !shown.contains_key(asset) {
                Some("the coordinator did not show its ledger before the round".to_owned())
            } else {
                None
            };
            if let Some(why) = why {
                refused.push((asset.clone(), why));
            }
        }
        if refused.is_empty() {
            for (asset, cp) in charged {
                self.record_checkpoint(asset, cp.clone())?;
            }
            // The round's pending charges are kept: this checks how far the
            // ledger advanced, not that it is the one shown, and a
            // substitute long enough passes (review round 2, N1).
            return Ok(());
        }
        let mut msg = vec![];
        for (asset, why) in refused {
            msg.push(format!("asset {asset}: {why}"));
            self.unresolved
                .insert(asset, format!("round {round_id}: {why}"));
        }
        Err(Error::new(
            Code::PrivacyLedger,
            format!(
                "this round's receipt is refused and its checkpoints are not recorded: {}. The \
                 round may have been released: its charge stays counted against this party's \
                 budget, and these assets are marked unresolved in --state; no round charging \
                 them is joined until the owner checks the ledger and resolves them (see \
                 ENC2202 in docs/errors.md)",
                msg.join("; ")
            ),
        ))
    }

    /// Refuses a round of `spec` that charges an asset left unresolved by
    /// a refused receipt.
    fn check_resolved(&self, spec: &AggregationSpec) -> Result<()> {
        for p in &spec.plan.participants {
            if let Some(why) = self.unresolved.get(&p.asset) {
                return Err(Error::new(
                    Code::PrivacyLedger,
                    format!(
                        "asset {}'s ledger is unresolved in this --state ({why}): a release may \
                         not be counted. Check the ledger with the coordinator's operator, then \
                         resolve it (see ENC2202 in docs/errors.md) before joining",
                        p.asset
                    ),
                ));
            }
        }
        Ok(())
    }

    /// Replaces `p` atomically: a temporary file (mode 0600) in the same
    /// directory, fsynced, renamed over `p`, and the directory fsynced.
    #[cfg(test)]
    fn write(&self, p: &Path) -> Result<()> {
        write_atomic(p, &self.to_bytes())
    }
}

/// How `write_atomic_staged` failed.
enum WriteFail {
    /// The file was not replaced.
    Before(Error),
    /// The file was replaced; only the sync of its directory failed.
    Replaced(Error),
}

impl WriteFail {
    fn into_error(self) -> Error {
        match self {
            Self::Before(e) | Self::Replaced(e) => e,
        }
    }
}

/// Replaces `p` with `bytes`: a temporary file, fsynced, renamed, and the
/// directory fsynced.
fn write_atomic(p: &Path, bytes: &[u8]) -> Result<()> {
    write_atomic_staged(p, bytes).map_err(WriteFail::into_error)
}

/// As [`write_atomic`], saying whether the file was replaced when it fails.
fn write_atomic_staged(p: &Path, bytes: &[u8]) -> std::result::Result<(), WriteFail> {
    use std::io::Write;
    {
        let tmp = sibling(p, "tmp");
        let _ = std::fs::remove_file(&tmp);
        let mut o = std::fs::OpenOptions::new();
        o.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            o.mode(0o600);
        }
        o.open(&tmp)
            .and_then(|mut f| {
                f.write_all(bytes)?;
                f.sync_all()
            })
            .map_err(|e| WriteFail::Before(io(&tmp, e)))?;
        std::fs::rename(&tmp, p).map_err(|e| WriteFail::Before(io(p, e)))?;
        #[cfg(unix)]
        {
            let dir = parent_dir(p);
            std::fs::File::open(dir)
                .and_then(|d| d.sync_all())
                .map_err(|e| {
                    let err = io(dir, e);
                    WriteFail::Replaced(Error::new(
                        err.code,
                        format!(
                            "{} was replaced, but its directory could not be synced: {}",
                            p.display(),
                            err.message
                        ),
                    ))
                })?;
        }
        Ok(())
    }
}

impl JoinState {
    /// Takes the state's exclusive lock (`STATE.lock`, beside the state:
    /// the state file itself is replaced by each write), waiting up to
    /// `wait` while another process holds it. The lock is held until the
    /// returned file is dropped or the process exits. A lock that cannot be
    /// taken, or not within `wait`, is an error: nothing runs without it.
    /// With `say`, a wait is announced.
    fn lock(p: &Path, wait: Duration, say: bool) -> Result<std::fs::File> {
        let lock_path = sibling(p, "lock");
        let lock = std::fs::OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .open(&lock_path)
            .map_err(|e| io(&lock_path, e))?;
        let start = std::time::Instant::now();
        let mut said = false;
        loop {
            match lock.try_lock() {
                Ok(()) => return Ok(lock),
                Err(std::fs::TryLockError::WouldBlock) => {}
                Err(std::fs::TryLockError::Error(e)) => return Err(io(&lock_path, e)),
            }
            if say && !said {
                eprintln!(
                    "waiting for another join with this --state to finish ({} is locked)",
                    lock_path.display()
                );
                said = true;
            }
            let left = wait.saturating_sub(start.elapsed());
            if left.is_zero() {
                return Err(Error::new(
                    Code::AggregationBinding,
                    format!(
                        "another join with this --state is still running after {} s ({} is \
                         locked): nothing was sent. Retry when it has finished, or raise \
                         --lock-timeout",
                        wait.as_secs(),
                        lock_path.display()
                    ),
                ));
            }
            std::thread::sleep(left.min(Duration::from_millis(100)));
        }
    }

    /// Runs `f` on the current state under the state's exclusive lock and
    /// writes the result. (`aggregate join` holds the lock for its whole
    /// round instead.)
    #[cfg(test)]
    fn update<T>(p: &Path, f: impl FnOnce(&mut Self) -> Result<T>) -> Result<T> {
        let lock = Self::lock(p, Duration::from_secs(3600), false)?;
        let mut st = Self::read(p)?;
        let out = f(&mut st)?;
        st.write(p)?;
        drop(lock);
        Ok(out)
    }
}

/// `STATE.<ext>` next to the state file.
fn sibling(p: &Path, ext: &str) -> PathBuf {
    let mut s = p.as_os_str().to_owned();
    s.push(".");
    s.push(ext);
    PathBuf::from(s)
}

/// A party's `--state` with its anchor, if it has one: every write of an
/// anchored state makes the file durable first, then advances the anchor by
/// compare-and-set (design section 3.2).
struct StateStore {
    path: PathBuf,
    bind: Option<Binding>,
}

impl StateStore {
    /// Reads the state and applies the opening rules. With an anchor, a
    /// state one write ahead advances it, and an unanchored or missing one
    /// is bound (written as generation 1). Nothing has been sent yet: every
    /// refusal here comes before the first request to the coordinator.
    fn open(
        path: &Path,
        anchor: Option<Box<dyn AnchorStore>>,
        party: &str,
        identity: &str,
    ) -> Result<(Self, JoinState)> {
        let (mut st, hash) = JoinState::read_hashed(path)?;
        let Some(store) = anchor else {
            if let Some(a) = &st.anchor {
                return Err(Error::new(
                    Code::PrivacyLedger,
                    format!(
                        "--state is anchored (bound at {}): pass --state-anchor (or set \
                         ENCOMPUTE_STATE_ANCHOR). Nothing was sent.",
                        a.at
                    ),
                ));
            }
            return Ok((
                Self {
                    path: path.to_owned(),
                    bind: None,
                },
                st,
            ));
        };
        let seen = Seen {
            hash: hash.as_deref(),
            anchor: st.anchor.as_ref(),
        };
        let (bind, verdict) = open_binding(store, party, identity, &seen)?;
        let mut me = Self {
            path: path.to_owned(),
            bind: Some(bind),
        };
        let b = me.bind.as_mut().expect("just set");
        match verdict {
            Opened::Accept => {}
            Opened::Advance => {
                let a = st.anchor.as_ref().expect("an anchored state");
                let first = b.generation == 0;
                b.advance(
                    a.generation,
                    hash.as_deref().unwrap_or_default(),
                    "nothing was sent",
                )?;
                if first {
                    // An interrupted first bind: the anchor holds no mark yet.
                    eprintln!(
                        "state anchor created at {} from --state as found ({}): check that this \
                         is your latest --state (generation {})",
                        b.at(),
                        hash.as_deref().unwrap_or("no file"),
                        a.generation
                    );
                }
            }
            Opened::FirstBind => {
                b.held = hash.clone();
                let at = b.at();
                me.save(&mut st, "nothing was sent").map_err(|f| f.error)?;
                eprintln!(
                    "state anchor created at {at} from --state as found ({}): check that this is \
                     your latest --state (generation 1)",
                    hash.as_deref().unwrap_or("no file")
                );
            }
        }
        Ok((me, st))
    }

    fn anchored(&self) -> bool {
        self.bind.is_some()
    }

    /// Writes `st`. Anchored: re-read the file (its hash must be the one
    /// held, or someone wrote it outside the lock and nothing is written),
    /// write generation + 1 chained to the hash held, then advance the
    /// anchor. `tail` ends the message of an anchor failure.
    fn save(&mut self, st: &mut JoinState, tail: &str) -> std::result::Result<(), SaveFailure> {
        let not_written = |error| SaveFailure {
            stage: SaveStage::NotWritten,
            error,
        };
        let Some(b) = self.bind.as_mut() else {
            return write_atomic_staged(&self.path, &st.to_bytes()).map_err(|f| match f {
                WriteFail::Before(error) => not_written(error),
                WriteFail::Replaced(error) => SaveFailure {
                    stage: SaveStage::Replaced,
                    error,
                },
            });
        };
        let now = match std::fs::read(&self.path) {
            Ok(bytes) => Some(sha256(&bytes)),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
            Err(e) => return Err(not_written(io(&self.path, e))),
        };
        if now != b.held {
            return Err(not_written(Error::new(
                Code::PrivacyLedger,
                "--state changed on disk during this join (written outside STATE.lock): nothing \
                 was written",
            )));
        }
        let generation = b.generation + 1;
        st.anchor = Some(AnchorRecord {
            party: b.party.clone(),
            identity: b.identity.clone(),
            generation,
            previous: b.held.clone(),
            at: b.at(),
        });
        let bytes = st.to_bytes();
        write_atomic_staged(&self.path, &bytes).map_err(|f| match f {
            WriteFail::Before(error) => not_written(error),
            WriteFail::Replaced(error) => SaveFailure {
                stage: SaveStage::Replaced,
                error,
            },
        })?;
        b.advance(generation, &sha256(&bytes), tail)
            .map_err(|error| SaveFailure {
                stage: SaveStage::AnchorBehind,
                error,
            })
    }
}

/// What fixes the spec: the same flags on every side.
#[derive(Args, Clone)]
pub struct SpecArgs {
    /// The aggregation program's artifact (or `.eir`).
    model: PathBuf,
    /// The consortium's party identities (from `aggregate identity`).
    #[arg(long)]
    parties: PathBuf,
    /// The aggregated output (default: the only one).
    #[arg(long)]
    output: Option<String>,
    /// The training program's execution spec ID contributions come from.
    #[arg(long)]
    training_spec: Option<String>,
    /// Require attested contribution workloads under this policy.
    #[arg(long)]
    attestation_policy: Option<PathBuf>,
    /// Require an attested coordinator under this policy (from `aggregate
    /// coordinator-policy`): parties contribute only to a coordinator that
    /// provably runs the approved plan and privacy configuration.
    #[arg(long)]
    coordinator_policy: Option<PathBuf>,
    /// The approved confidential execution plan (from `encompute plan
    /// -o`): the round is bound to its ID and must provide its mechanisms.
    #[arg(long)]
    plan: Option<PathBuf>,
}

impl SpecArgs {
    fn spec(&self) -> Result<AggregationSpec> {
        let m = load(&self.model)?;
        let plan = m.aggregation_plan(self.output.as_deref())?;
        let ids: Vec<PartyIdentity> = json(&self.parties)?;
        let mut ordered = vec![];
        for p in &plan.participants {
            ordered.push(
                ids.iter()
                    .find(|i| i.party == p.party)
                    .cloned()
                    .ok_or_else(|| {
                        Error::new(
                            Code::AggregationPlan,
                            format!(
                                "{} lists no identity for {}",
                                self.parties.display(),
                                p.party
                            ),
                        )
                    })?,
            );
        }
        let approved = match &self.plan {
            Some(p) => Some(crate::plan::approved(p, m.program(), &plan.output)?),
            None => None,
        };
        let plan = match &approved {
            Some((id, _)) => plan.with_execution_plan(id),
            None => plan,
        };
        let mut spec = AggregationSpec::new(plan, ordered)?;
        spec.training_execution_spec_id = self.training_spec.clone();
        if let Some(p) = &self.attestation_policy {
            spec.attestation = Some(json::<AttestationPolicy>(p)?);
        }
        if let Some(p) = &self.coordinator_policy {
            spec.coordinator_attestation = Some(json::<AttestationPolicy>(p)?);
        }
        if let Some((_, step)) = &approved {
            crate::plan::check_round(step, &spec)?;
        }
        spec.validate()?;
        Ok(spec)
    }
}

#[derive(Subcommand)]
pub enum AggregateCmd {
    /// Create (or show) a party's aggregation identity key; prints the
    /// entry for the consortium's parties.json.
    Identity {
        #[arg(long)]
        party: String,
        #[arg(long)]
        key: PathBuf,
    },
    /// Coordinate one round: collect masked contributions, release only the
    /// aggregate (to `--out`) with a signed receipt.
    Serve {
        #[command(flatten)]
        spec: SpecArgs,
        /// The coordinator's receipt-signing key (created if missing).
        #[arg(long)]
        key: PathBuf,
        #[arg(long, default_value = "127.0.0.1:8770")]
        listen: String,
        /// This round's number; must increase from round to round.
        #[arg(long, default_value_t = 1)]
        sequence: u64,
        /// Seconds a stage waits for late parties before counting them as
        /// dropped.
        #[arg(long, default_value_t = 60)]
        stage_timeout: u64,
        #[arg(short, long, default_value = "aggregate.json")]
        out: PathBuf,
        /// Privacy ledger directory (required for DP aggregations; keep it
        /// across rounds and restarts).
        #[arg(long)]
        ledger: Option<PathBuf>,
        /// Record the finished round in this trust bundle.
        #[arg(long)]
        trust_bundle: Option<PathBuf>,
        #[arg(long, default_value = "aggregation-receipt.json")]
        receipt: PathBuf,
        #[command(flatten)]
        trust: TrustArgs,
        /// How the coordinator attests itself, when the spec requires it.
        #[command(flatten)]
        attester: crate::attest::AttesterArgs,
        /// Report this round to a control plane (ENCOMPUTE_CONTROL_URL,
        /// ENCOMPUTE_SERVICE_ID, ENCOMPUTE_SERVICE_KEY_FILE): its privacy
        /// events for these assets (`LEDGER_ASSET=CONTROL_ASSET_ID`,
        /// repeatable) and its duration. Messages the control plane does not
        /// accept after the release (the commits and the round's completion)
        /// wait in `control-outbox.json` in --ledger, and are delivered when
        /// a coordinator starts and by `aggregate flush`.
        #[arg(long = "control-asset")]
        control_assets: Vec<String>,
    },
    /// Deliver the messages a coordinator queued while the control plane
    /// was unreachable (ENCOMPUTE_CONTROL_URL, ENCOMPUTE_SERVICE_ID,
    /// ENCOMPUTE_SERVICE_KEY_FILE), in order, removing each once the control
    /// plane accepted it. Exits non-zero while any is left.
    Flush {
        /// The coordinator's privacy ledger directory (its outbox is
        /// control-outbox.json there).
        #[arg(long, required_unless_present = "outbox")]
        ledger: Option<PathBuf>,
        /// The outbox file, if it is not in --ledger.
        #[arg(long)]
        outbox: Option<PathBuf>,
        /// List the queued messages and deliver nothing.
        #[arg(long, conflicts_with = "discard")]
        list: bool,
        /// Remove the queued message with this ID (from --list) without
        /// sending it, and deliver nothing: for a message the control plane
        /// refuses for good, which holds back every later one.
        #[arg(long)]
        discard: Option<String>,
    },
    /// Print the attestation policy a coordinator must satisfy: this plan,
    /// its confidentiality and privacy policies, on these images and TEEs.
    CoordinatorPolicy {
        model: PathBuf,
        #[arg(long)]
        output: Option<String>,
        #[arg(long, required = true)]
        image: Vec<String>,
        /// intel_tdx, amd_sev_snp, amd_sev (mock for development).
        #[arg(long, required = true)]
        tee: Vec<String>,
        #[arg(long)]
        development: bool,
        /// The approved confidential execution plan the rounds run under.
        #[arg(long)]
        plan: Option<PathBuf>,
    },
    /// Contribute this party's private vector to the coordinator's round.
    Join {
        #[command(flatten)]
        spec: SpecArgs,
        #[arg(long)]
        coordinator: String,
        #[arg(long)]
        party: String,
        #[arg(long)]
        key: PathBuf,
        /// JSON array of numbers: this party's contribution (`-`: stdin).
        #[arg(long)]
        values: PathBuf,
        /// Records the last round joined and refuses older or repeated
        /// ones: keep it across runs. It is written before contributing, so
        /// a round that fails midway cannot be rejoined; the coordinator
        /// starts a new round (higher --sequence) instead. Rerunning a round
        /// with different survivors would let a coordinator subtract two
        /// aggregates and recover this party's vector.
        #[arg(long)]
        state: PathBuf,
        /// Keeps the generation of --state where a restored copy cannot hide:
        /// `bao-kv:MOUNT` (OpenBao or Vault KV-v2; BAO_ADDR and BAO_TOKEN_FILE)
        /// or `file:PATH` (on another volume). Also ENCOMPUTE_STATE_ANCHOR.
        /// Before it contacts the coordinator, a join refuses a --state older
        /// than its anchor, a forked, missing or another party's one. Once a
        /// state is anchored, it is never used without it.
        #[arg(long)]
        state_anchor: Option<String>,
        /// Attestation record of the workload holding the party key.
        #[arg(long)]
        attestation: Option<PathBuf>,
        #[arg(long, default_value_t = 600)]
        timeout: u64,
        /// Seconds to wait for another join with the same --state to finish
        /// (joins that share a --state run one at a time); then this join
        /// fails and sends nothing.
        #[arg(long, default_value_t = 600)]
        lock_timeout: u64,
        /// Providers trusted for the coordinator's attestation.
        #[command(flatten)]
        trust: TrustArgs,
    },
    /// Show what `--state` counts: the pending charges (one per round whose
    /// input this party sent) and the assets left unresolved. Read-only.
    Pending {
        #[arg(long)]
        state: PathBuf,
        /// Check the state against its anchor (see `aggregate join`).
        #[arg(long)]
        state_anchor: Option<String>,
        /// Print JSON.
        #[arg(long)]
        json: bool,
    },
    /// Record that you checked an unresolved asset's ledger with the
    /// coordinator's operator, so later rounds charging it can be joined.
    /// The round's charge stays counted in `--state`. On an anchored state
    /// this is a chained write that advances the anchor. Run it with no join
    /// running.
    Resolve {
        #[arg(long)]
        state: PathBuf,
        /// The unresolved asset (see `aggregate pending`).
        #[arg(long)]
        asset: String,
        #[arg(long)]
        party: String,
        #[arg(long)]
        key: PathBuf,
        #[arg(long)]
        state_anchor: Option<String>,
        /// Seconds to wait for a join with the same --state to finish.
        #[arg(long, default_value_t = 600)]
        lock_timeout: u64,
    },
    /// Check an aggregation receipt (and the aggregate, if you hold it).
    Verify {
        receipt: PathBuf,
        #[command(flatten)]
        spec: SpecArgs,
        #[arg(long)]
        aggregate: Option<PathBuf>,
        /// The coordinator key (hex) you trust.
        #[arg(long)]
        trust_coordinator: Option<String>,
    },
}

fn print_manifest(r: &AggregationReceipt) {
    let m = &r.manifest;
    let join = |v: &[PartyId]| {
        if v.is_empty() {
            "none".to_owned()
        } else {
            v.iter().map(|p| p.as_str()).collect::<Vec<_>>().join(", ")
        }
    };
    println!("{:<16}encround1:{}", "Round", short(&m.round_id));
    println!("{:<16}encagg1:{}", "Spec", short(&m.spec_id));
    if let Some(p) = &m.policy_id {
        println!("{:<16}encpolicy1:{}", "Policy", short(p));
    }
    println!("{:<16}{} v{}", "Protocol", m.protocol, m.protocol_version);
    println!("{:<16}{}", "Contributors", join(&m.contributors));
    println!("{:<16}{}", "Dropped", join(&m.dropped));
    println!(
        "{:<16}{} (threshold {}, private against {} colluding)",
        "Minimum", m.minimum, m.threshold, m.max_colluding
    );
    println!(
        "{:<16}{} x {} values, fixed point clip [{}, {}] scale {} mod 2^{}",
        "Encoding",
        m.function.name(),
        m.vector_len,
        m.codec.clip_min,
        m.codec.clip_max,
        m.codec.scale,
        m.codec.modulus_bits
    );
}

pub fn aggregate(cmd: AggregateCmd) -> Result<ExitCode> {
    match cmd {
        AggregateCmd::Identity { party, key } => {
            let party = PartyId::new(&party)?;
            let k = key_file(&key)?;
            println!(
                "{}",
                serde_json::to_string(&identity_of(&party, &k)).expect("JSON")
            );
            Ok(ExitCode::SUCCESS)
        }
        AggregateCmd::Serve {
            spec,
            key,
            listen,
            sequence,
            stage_timeout,
            out,
            ledger,
            trust_bundle,
            receipt,
            trust,
            attester,
            control_assets,
        } => {
            let started = std::time::Instant::now();
            if sequence == 0 || sequence > MAX_SEQUENCE {
                return Err(Error::new(
                    Code::AggregationBinding,
                    format!("--sequence must be between 1 and {MAX_SEQUENCE}"),
                ));
            }
            let spec = spec.spec()?;
            let verifier = match &spec.attestation {
                Some(_) => Some(trust.verifier(None)?),
                None => None,
            };
            let now = encompute_runtime::attestation::unix_now();
            let mut coord = RoundCoordinator::open(spec, sequence, key_file(&key)?, verifier, now)?;
            if let Some(dir) = &ledger {
                std::fs::create_dir_all(dir).map_err(|e| io(dir, e))?;
                coord = coord.with_ledger(dir)?;
            } else if coord.spec.plan.dp.is_some()
                || coord
                    .spec
                    .plan
                    .participants
                    .iter()
                    .any(|p| p.budget.is_some())
            {
                // Every aggregate of a budgeted asset is a release, charged
                // to its ledger (review finding DP-1).
                return Err(Error::new(
                    Code::PrivacyLedger,
                    "an aggregation of privacy-budgeted assets needs --ledger DIR",
                ));
            }
            if coord.spec.coordinator_attestation.is_some() {
                let record = coord.attest(attester.attester()?.as_ref())?;
                eprintln!("coordinator attested (record {})", short(&record.id()?));
            }
            let round_id = coord.round_id()?;
            // With a control plane, its configuration is checked before the
            // round starts: parties never contribute to a round whose
            // release could not be reserved.
            let sender = match std::env::var("ENCOMPUTE_CONTROL_URL") {
                Ok(_) => {
                    // Every budgeted contributor's asset must map to its
                    // control-plane asset, or its spend would never be
                    // reserved there (review finding SA-1).
                    let budgeted: Vec<&str> = coord
                        .spec
                        .plan
                        .participants
                        .iter()
                        .filter(|p| p.budget.is_some())
                        .map(|p| p.asset.as_str())
                        .collect();
                    control_mapping(&control_assets, &budgeted)?;
                    let me = service_signer()?;
                    Some((control_sender(&round_id, me.clone())?, me))
                }
                Err(_) => None,
            };
            let outbox = match (&ledger, &sender) {
                (Some(l), Some((_, me))) => Some(Outbox::beside(l, me.clone())),
                _ => None,
            };
            // Earlier rounds' queued messages go first. A damaged outbox
            // stops the start (before any party contributes); an
            // unreachable control plane does not: the round's own
            // reservations then refuse its release.
            if let (Some(ob), Some(_)) = (&outbox, &sender) {
                let d = deliver_outbox(ob)?;
                if d.sent > 0 || d.left > 0 {
                    eprintln!(
                        "outbox {}: {} delivered, {} still queued",
                        ob.path().display(),
                        d.sent,
                        d.left
                    );
                }
                if let Some(e) = d.stopped {
                    eprintln!("outbox delivery stopped: {e}");
                }
            }
            let svc = CoordinatorService::new(coord, Duration::from_secs(stage_timeout))?;
            let server = encompute_verification::http::Server::http(&listen)
                .map_err(|e| Error::new(Code::Remote, format!("{listen}: {e}")))?;
            svc.spawn(server);
            eprintln!(
                "aggregation round encround1:{} on http://{listen}",
                short(&round_id)
            );
            let (asset, r) = svc.run_to_completion()?;
            let written = std::cell::Cell::new(false);
            let write_output = || -> Result<()> {
                written.set(true);
                std::fs::write(&out, serde_json::to_vec_pretty(&asset).expect("JSON"))
                    .map_err(|e| io(&out, e))?;
                std::fs::write(&receipt, r.to_bytes()?).map_err(|e| io(&receipt, e))?;
                if let Some(b) = &trust_bundle {
                    let mut g = crate::trust::open(b)?;
                    g.add_aggregation(r.clone())?;
                    crate::trust::save(b, &g)?;
                }
                Ok(())
            };
            // With a control plane, the round's privacy spend is reserved
            // there before the aggregate is written: a release never exists
            // without a durable reservation.
            let reported = if let Some((sender, _)) = sender {
                let charged: Vec<&str> = r
                    .manifest
                    .privacy
                    .iter()
                    .map(|p| p.asset_id.as_str())
                    .collect();
                let sent = release_after_reserve(
                    &round_id,
                    ledger.as_deref(),
                    &control_assets,
                    &charged,
                    started.elapsed().as_millis() as u64,
                    sender,
                    outbox.as_ref(),
                    write_output,
                );
                match sent {
                    Ok(n) => Some(n),
                    // Nothing was released: no receipt window is needed.
                    Err(e) if !written.get() => return Err(e),
                    // Released, but reporting after the release failed: let
                    // participants collect the receipt, then report the error.
                    Err(e) => {
                        eprintln!("{e}");
                        std::thread::sleep(Duration::from_secs(2));
                        return Err(e);
                    }
                }
            } else {
                write_output()?;
                None
            };
            println!("AGGREGATION COMPLETE");
            print_manifest(&r);
            println!(
                "{:<16}{} ({} values)",
                "Aggregate",
                out.display(),
                asset.values.len()
            );
            println!("{:<16}{}", "Receipt", receipt.display());
            if let Some(n) = reported {
                println!(
                    "{:<16}{} privacy events reported to the control plane",
                    "Control plane", n.sent
                );
                if n.queued > 0 {
                    let ob = outbox.as_ref().expect("queued only with an outbox");
                    println!(
                        "{:<16}{} messages queued in {} (the control plane did not accept them; \
                         `encompute aggregate flush` delivers them)",
                        "Outbox",
                        n.queued,
                        ob.path().display()
                    );
                }
            }
            // Let participants collect the receipt before exiting.
            std::thread::sleep(Duration::from_secs(2));
            Ok(ExitCode::SUCCESS)
        }
        AggregateCmd::CoordinatorPolicy {
            model,
            output,
            image,
            tee,
            development,
            plan: approved,
        } => {
            let m = load(&model)?;
            let mut plan = m.aggregation_plan(output.as_deref())?;
            if let Some(p) = &approved {
                let (id, _) = crate::plan::approved(p, m.program(), &plan.output)?;
                plan = plan.with_execution_plan(&id);
            }
            let mut p = AttestationPolicy::new(&plan.id()?, plan.policy_id.as_deref());
            p.privacy_policy_id = plan.privacy_policy_id.clone();
            p.artifact_digest = Some(plan.program_id.clone());
            p.allowed_images = image;
            p.allowed_tee = tee
                .iter()
                .map(|t| crate::attest::tee(t))
                .collect::<Result<_>>()?;
            p.allow_development = development;
            p.validate()?;
            println!("{}", serde_json::to_string_pretty(&p).expect("JSON"));
            Ok(ExitCode::SUCCESS)
        }
        AggregateCmd::Join {
            spec,
            coordinator,
            party,
            key,
            values,
            state,
            state_anchor,
            attestation,
            timeout,
            lock_timeout,
            trust,
        } => {
            let approved = spec.spec()?;
            let anchor_spec = Spec::from_flag_or_env(state_anchor.as_deref())?;
            let verifier = match &approved.coordinator_attestation {
                Some(_) => Some(trust.verifier(Some(&format!("encagg1:{}", approved.id()?)))?),
                None => None,
            };
            let party = PartyId::new(&party)?;
            // `-`: read from stdin, so a training worker's update never
            // touches the disk.
            let values: Vec<f64> = if values.as_os_str() == "-" {
                let mut s = String::new();
                std::io::Read::read_to_string(&mut std::io::stdin(), &mut s)
                    .map_err(|e| Error::new(Code::BadInput, format!("stdin: {e}")))?;
                serde_json::from_str(&s)
                    .map_err(|e| Error::new(Code::BadInput, format!("stdin: {e}")))?
            } else {
                json(&values)?
            };
            let spec_id = approved.id()?;
            let asset = approved.plan.participant(&party).map(|p| p.asset.clone());
            let attestation = match &attestation {
                Some(p) => Some(AttestationRecord::from_bytes(&read(p)?)?),
                None => None,
            };
            let identity = key_file(&key)?;
            let identity_hex = identity_of(&party, &identity).public_key;
            let client = ParticipantClient::new(&coordinator, Duration::from_secs(timeout));
            // The state's lock is held for the whole join: from reading the
            // ledger checkpoints, through the round, until the new ones are
            // written (or the join fails). A second join with this --state
            // waits, then checks the ledgers against this round's
            // checkpoints. Released before the round, it let two rounds on
            // copies of one ledger both pass the check against the same
            // checkpoint, and one of the two charges was never counted
            // (advisory GHSA-j974-rrjp-mqwq). Two joins also cannot both
            // accept the same round (review finding SA-2).
            let lock = JoinState::lock(&state, Duration::from_secs(lock_timeout), true)?;
            let anchor_store = anchor_spec
                .as_ref()
                .map(|s| s.open(party.as_str(), &identity_hex, &state))
                .transpose()?;
            let (mut store, mut st) =
                StateStore::open(&state, anchor_store, party.as_str(), &identity_hex)?;
            st.check_resolved(&approved)?;
            let checked = st.base.checkpoints.clone();
            let seen = asset.as_ref().and_then(|a| checked.get(a).cloned());
            let p = join_checked(
                &client,
                &approved,
                &party,
                identity,
                &values,
                PartyState {
                    attestation,
                    last_sequence: st.last_sequence(&spec_id),
                    seen,
                    verifier: verifier.as_ref(),
                    known: checked.clone(),
                    pending: st.pending.clone(),
                },
            )?;
            if p.round.sequence > MAX_SEQUENCE {
                return Err(Error::new(
                    Code::AggregationBinding,
                    format!(
                        "round {} is beyond the largest sequence {MAX_SEQUENCE}: refused",
                        p.round.sequence
                    ),
                ));
            }
            // Written before contributing: a round this party may have
            // contributed to is never joined again, even if this join fails.
            st.record_sequence(&spec_id, p.round.sequence);
            store
                .save(&mut st, "nothing was sent")
                .map_err(|f| f.error)?;
            // The round's charge to this party's asset, written (still
            // under the lock) just before the masked input leaves, the
            // first message that depends on the values: from then on it is
            // counted whatever happens, and never dropped (advisory
            // GHSA-j974-rrjp-mqwq). A round that fails before (at the keys
            // or the shares) costs nothing.
            let round_id = p.round.id()?;
            let mut charges = vec![];
            if let Some(release) =
                approved
                    .plan
                    .release_spec(&round_id, None, std::slice::from_ref(&party))?
            {
                for c in &release.charged {
                    charges.push(release.pending(c)?);
                }
            }
            if !store.anchored() && !charges.is_empty() {
                eprintln!(
                    "--state has no anchor: a restore of an older copy is not detected (see \
                     KNOWN_LIMITATIONS.md)"
                );
            }
            let shown = p.shown.clone();
            let coordinator_key = p.round.coordinator_key.clone();
            let r = client.participate_with(p, || {
                st.pending.extend(charges);
                store
                    .save(
                        &mut st,
                        "the masked input was not sent, and this round's charge stays counted in \
                         --state",
                    )
                    .map_err(|f| f.error)
            })?;
            verify_aggregation_receipt(&r, &approved, None, None)?;
            // Remember where this asset's ledger stands: a later ledger must
            // extend it (rollback and reset detection).
            // Remember where every budgeted asset's ledger stands (all are
            // signed into the receipt): a later ledger must extend each, so
            // this party also protects the others' budgets.
            let mut spent = None;
            for pr in &r.manifest.privacy {
                encompute_runtime::dp::verify_privacy_receipt(
                    pr,
                    Some(&coordinator_key),
                    None,
                    None,
                )?;
                if Some(&pr.asset_id) == asset.as_ref() {
                    spent = Some(format!(
                        "{:<16}epsilon {} spent of {} (this round {})",
                        "Privacy", pr.cumulative_epsilon, pr.budget_epsilon, pr.epsilon_cost
                    ));
                }
            }
            let charged: Vec<_> = r
                .manifest
                .privacy
                .iter()
                .map(|pr| {
                    (
                        pr.asset_id.clone(),
                        encompute_runtime::dp::Checkpoint {
                            seq: pr.ledger_seq,
                            root: pr.ledger_root.clone(),
                        },
                    )
                })
                .collect();
            // Still under the lock: re-read, record the round (each
            // checkpoint must advance; compare-and-set on the ones this join
            // checked) or mark its assets unresolved, then write and unlock.
            let mut st = JoinState::read(&state)?;
            let recorded = st.record_round(&round_id, &checked, &shown, &charged);
            let saved = store.save(
                &mut st,
                "the round was released and recorded in --state: the next join advances the \
                 anchor",
            );
            drop(lock);
            if let Err(f) = saved {
                if let Err(r) = &recorded {
                    eprintln!("{r}");
                }
                let error = match f.stage {
                    SaveStage::AnchorBehind => f.error,
                    SaveStage::Replaced => Error::new(
                        f.error.code,
                        format!(
                            "the round was released and recorded in --state, but: {}",
                            f.error.message
                        ),
                    ),
                    SaveStage::NotWritten => Error::new(
                        f.error.code,
                        format!(
                            "the round was released, but --state was not updated: {}",
                            f.error.message
                        ),
                    ),
                };
                // Released and recorded: the receipt still belongs to the
                // user, whatever stayed behind.
                if f.stage != SaveStage::NotWritten && recorded.is_ok() {
                    println!("CONTRIBUTION ACCEPTED (only the aggregate is released)");
                    print_manifest(&r);
                    if let Some(line) = &spent {
                        println!("{line}");
                    }
                }
                return Err(error);
            }
            recorded?;
            println!("CONTRIBUTION ACCEPTED (only the aggregate is released)");
            print_manifest(&r);
            if let Some(line) = spent {
                println!("{line}");
            }
            Ok(ExitCode::SUCCESS)
        }
        AggregateCmd::Flush {
            ledger,
            outbox,
            list,
            discard,
        } => {
            // The entries are checked under the service key that queued them.
            let me = service_signer()?;
            let ob = match (outbox, ledger) {
                (Some(f), _) => Outbox::at(f, me),
                (None, Some(d)) => Outbox::beside(&d, me),
                (None, None) => unreachable!("clap requires one"),
            };
            if list {
                let entries = ob.read()?;
                println!("{:<16}{}", "Outbox", ob.path().display());
                println!("{:<16}{}", "Queued", entries.len());
                for e in &entries {
                    println!("  {} {} (round {})", e.id, e.kind, short(&e.round));
                }
                return Ok(ExitCode::SUCCESS);
            }
            if let Some(id) = discard {
                let e = ob.discard(&id)?;
                println!(
                    "DISCARDED {} {} (round {}); it was not sent: {}",
                    e.id,
                    e.kind,
                    e.round,
                    serde_json::to_string(&e.payload).expect("JSON")
                );
                return Ok(ExitCode::SUCCESS);
            }
            let d = deliver_outbox(&ob)?;
            println!(
                "{:<16}{} delivered, {} still queued ({})",
                "Outbox",
                d.sent,
                d.left,
                ob.path().display()
            );
            match d.stopped {
                Some(e) => Err(e),
                None => Ok(ExitCode::SUCCESS),
            }
        }
        AggregateCmd::Pending {
            state,
            state_anchor,
            json,
        } => {
            if !state.exists() {
                return Err(io(
                    &state,
                    std::io::Error::new(std::io::ErrorKind::NotFound, "no such state file"),
                ));
            }
            let (st, hash) = JoinState::read_hashed(&state)?;
            let spec = Spec::from_flag_or_env(state_anchor.as_deref())?;
            let freshness = match (&st.anchor, &spec) {
                (Some(a), Some(spec)) => {
                    let store = spec.open(&a.party, &a.identity, &state)?;
                    let seen = Seen {
                        hash: hash.as_deref(),
                        anchor: Some(a),
                    };
                    open_binding(store, &a.party, &a.identity, &seen)?;
                    format!("generation {}, checked against its anchor", a.generation)
                }
                (Some(a), None) => format!(
                    "generation {}, NOT checked against its anchor (pass --state-anchor)",
                    a.generation
                ),
                (None, _) => "not anchored".to_owned(),
            };
            if json {
                let v = serde_json::json!({
                    "anchor": freshness,
                    "pending": st.pending,
                    "unresolved": st.unresolved,
                });
                println!("{}", serde_json::to_string_pretty(&v).expect("JSON"));
            } else {
                println!("{:<16}{freshness}", "State");
                println!("{:<16}{}", "Pending", st.pending.len());
                for c in &st.pending {
                    println!(
                        "  round {} charges asset {} (event {})",
                        short(&c.round_id),
                        c.asset_id,
                        short(&c.event_id)
                    );
                }
                println!("{:<16}{}", "Unresolved", st.unresolved.len());
                for (asset, why) in &st.unresolved {
                    println!("  {asset}: {why}");
                }
            }
            Ok(ExitCode::SUCCESS)
        }
        AggregateCmd::Resolve {
            state,
            asset,
            party,
            key,
            state_anchor,
            lock_timeout,
        } => {
            let party = PartyId::new(&party)?;
            if !key.exists() {
                return Err(io(
                    &key,
                    std::io::Error::new(std::io::ErrorKind::NotFound, "no such key file"),
                ));
            }
            let identity_hex = identity_of(&party, &key_file(&key)?).public_key;
            let spec = Spec::from_flag_or_env(state_anchor.as_deref())?;
            // Nothing is written (no state, no anchor) on a path that will
            // refuse: a missing --state, or an asset that is not unresolved.
            if !state.exists() {
                return Err(io(
                    &state,
                    std::io::Error::new(std::io::ErrorKind::NotFound, "no such state file"),
                ));
            }
            let lock = JoinState::lock(&state, Duration::from_secs(lock_timeout), true)?;
            if !JoinState::read(&state)?.unresolved.contains_key(&asset) {
                return Err(Error::new(
                    Code::PrivacyLedger,
                    format!("asset {asset} is not unresolved in this --state: nothing changed"),
                ));
            }
            let anchor_store = spec
                .as_ref()
                .map(|s| s.open(party.as_str(), &identity_hex, &state))
                .transpose()?;
            let (mut store, mut st) =
                StateStore::open(&state, anchor_store, party.as_str(), &identity_hex)?;
            let Some(why) = st.unresolved.remove(&asset) else {
                return Err(Error::new(
                    Code::PrivacyLedger,
                    format!("asset {asset} is not unresolved in this --state: nothing changed"),
                ));
            };
            store
                .save(&mut st, "nothing was changed")
                .map_err(|f| f.error)?;
            drop(lock);
            println!("RESOLVED {asset} (was: {why})");
            println!(
                "{} charge(s) stay counted in --state; `aggregate pending` lists them",
                st.pending.len()
            );
            Ok(ExitCode::SUCCESS)
        }
        AggregateCmd::Verify {
            receipt,
            spec,
            aggregate,
            trust_coordinator,
        } => {
            let spec = spec.spec()?;
            let r = AggregationReceipt::from_bytes(&read(&receipt)?)?;
            let asset: Option<AggregateAsset> = aggregate.as_deref().map(json).transpose()?;
            print_manifest(&r);
            match verify_aggregation_receipt(
                &r,
                &spec,
                trust_coordinator.as_deref(),
                asset.as_ref(),
            ) {
                Ok(()) => {
                    println!(
                        "{:<16}{}",
                        "Coordinator",
                        if trust_coordinator.is_some() {
                            "trusted (--trust-coordinator)"
                        } else {
                            "NOT CHECKED (no --trust-coordinator)"
                        }
                    );
                    if asset.is_some() {
                        println!("{:<16}matches the receipt", "Aggregate");
                    }
                    println!("AGGREGATION RECEIPT VERIFIED");
                    Ok(ExitCode::SUCCESS)
                }
                Err(e) => {
                    println!("INVALID: {e}");
                    Ok(ExitCode::from(1))
                }
            }
        }
    }
}

fn env_set(k: &str) -> Result<String> {
    std::env::var(k).map_err(|_| Error::new(Code::InsecureConfiguration, format!("set {k}")))
}

/// The coordinator's service key (ENCOMPUTE_SERVICE_ID,
/// ENCOMPUTE_SERVICE_KEY_FILE): it seals every control-plane message and
/// keys the outbox's message IDs.
fn service_signer() -> Result<std::sync::Arc<encompute_verification::ServiceSigner>> {
    Ok(std::sync::Arc::new(
        encompute_verification::ServiceSigner::from_file(
            &env_set("ENCOMPUTE_SERVICE_ID")?,
            Path::new(&env_set("ENCOMPUTE_SERVICE_KEY_FILE")?),
        )?,
    ))
}

/// A signed-message sender to the control plane for this round.
fn control_sender(
    round_id: &str,
    me: std::sync::Arc<encompute_verification::ServiceSigner>,
) -> Result<impl FnMut(&str, serde_json::Value) -> Result<()>> {
    use encompute_verification::service::{seal_with_id, signed_call, Scope};
    let url = env_set("ENCOMPUTE_CONTROL_URL")?;
    let control = std::env::var("ENCOMPUTE_CONTROL_ID").unwrap_or_else(|_| "control-plane".into());
    let agent = ureq::AgentBuilder::new()
        .timeout(Duration::from_secs(30))
        .build();
    let round_id = round_id.to_owned();
    Ok(
        move |kind: &str, payload: serde_json::Value| -> Result<()> {
            // The message ID follows from the round, kind and payload under
            // the service key: a message sent again (a retry, or from the
            // outbox later) has the same ID, and the control plane applies
            // it once; nobody without the key can compute it first.
            let id = outbox::message_id(&me, &round_id, kind, &payload)?;
            let m = seal_with_id(
                &me,
                kind,
                &control,
                Scope {
                    round: Some(round_id.clone()),
                    ..Scope::default()
                },
                &payload,
                24 * 3600,
                Some(id),
            )?;
            let body = serde_json::to_value(&m).expect("serializable");
            signed_call(
                &agent,
                &me,
                &url,
                &control,
                "POST",
                "/v1/messages",
                &Default::default(),
                &body,
            )
            .map(|_| ())
        },
    )
}

/// Delivers the outbox through the control plane named by the environment.
fn deliver_outbox(ob: &Outbox) -> Result<outbox::Delivery> {
    type Send = Box<dyn FnMut(&str, serde_json::Value) -> Result<()>>;
    let mut senders: std::collections::BTreeMap<String, Send> = Default::default();
    ob.deliver(|e| {
        if !senders.contains_key(&e.round) {
            senders.insert(
                e.round.clone(),
                Box::new(control_sender(&e.round, ob.signer())?),
            );
        }
        let send = senders.get_mut(&e.round).expect("inserted");
        send_retrying(send, &e.kind, e.payload.clone())
    })
}

/// Tries a control-plane message a few times: privacy events are
/// idempotent (the control plane charges a duplicate event once).
fn send_retrying(
    send: &mut impl FnMut(&str, serde_json::Value) -> Result<()>,
    kind: &str,
    payload: serde_json::Value,
) -> Result<()> {
    const ATTEMPTS: u32 = 3;
    let mut attempt = 1;
    loop {
        match send(kind, payload.clone()) {
            Ok(()) => return Ok(()),
            Err(e) if attempt >= ATTEMPTS => return Err(e),
            Err(_) => {
                std::thread::sleep(Duration::from_millis(250 * u64::from(attempt)));
                attempt += 1;
            }
        }
    }
}

/// Parses `--control-asset LEDGER_ASSET=CONTROL_ASSET_ID` values strictly
/// and requires one for every asset in `budgeted` (review finding SA-1: a
/// malformed or missing mapping used to be skipped, so that asset's spend
/// was released without a control-plane reservation).
fn control_mapping<'a>(
    control_assets: &'a [String],
    budgeted: &[&str],
) -> Result<std::collections::BTreeMap<&'a str, &'a str>> {
    let bad = |m: String| Error::new(Code::InsecureConfiguration, m);
    let mut map = std::collections::BTreeMap::new();
    for m in control_assets {
        let (local, remote) = m
            .split_once('=')
            .filter(|(l, r)| !l.trim().is_empty() && !r.trim().is_empty())
            .ok_or_else(|| {
                bad(format!(
                    "--control-asset {m:?} is not LEDGER_ASSET=CONTROL_ASSET_ID"
                ))
            })?;
        if map.insert(local, remote).is_some() {
            return Err(bad(format!("--control-asset maps {local} more than once")));
        }
    }
    let missing: Vec<&str> = budgeted
        .iter()
        .copied()
        .filter(|a| !map.contains_key(a))
        .collect();
    if !missing.is_empty() {
        return Err(bad(format!(
            "with a control plane, every privacy-budgeted asset needs --control-asset \
             LEDGER_ASSET=CONTROL_ASSET_ID, so its spend is reserved there before release; \
             missing: {}",
            missing.join(", ")
        )));
    }
    Ok(map)
}

/// Releases a finished round through the control plane, as signed
/// messages, in an order that never releases unrecorded privacy spend:
/// 1. every reservation of this round (for the mapped assets; the control
///    plane enforces the budget again and records the spend durably);
/// 2. only then `write_output` (the release);
/// 3. the commits and the round's duration.
///
/// Every asset the round `charged` must be mapped and have its local
/// ledger, holding this round's reservation; otherwise nothing is sent or
/// released.
///
/// If a reservation fails (after retries) nothing is written, and the
/// noisy aggregate is dropped with the process. If a later message fails,
/// the release exists but its spend is already recorded as reserved. With
/// an `outbox`, that message and the ones after it are queued durably
/// (before this returns) and delivered later, in order; the round succeeds.
/// Without one, or if the outbox cannot be written, the error says so, and
/// resending is safe.
#[allow(clippy::too_many_arguments)]
fn release_after_reserve(
    round_id: &str,
    ledger: Option<&Path>,
    control_assets: &[String],
    charged: &[&str],
    duration_ms: u64,
    mut send: impl FnMut(&str, serde_json::Value) -> Result<()>,
    outbox: Option<&Outbox>,
    write_output: impl FnOnce() -> Result<()>,
) -> Result<Reported> {
    use encompute_runtime::dp::PrivacyEvent;
    let map = control_mapping(control_assets, charged)?;
    let (mut reserves, mut commits) = (vec![], vec![]);
    let mut reserved = std::collections::BTreeSet::new();
    if !charged.is_empty() && ledger.is_none() {
        return Err(Error::new(
            Code::PrivacyLedger,
            "the round charged privacy budgets but the coordinator has no --ledger",
        ));
    }
    if let Some(dir) = ledger {
        for (local, remote) in &map {
            let path = dir.join(format!("{local}.ledger"));
            if !path.exists() {
                if charged.contains(local) {
                    return Err(Error::new(
                        Code::PrivacyLedger,
                        format!(
                            "asset {local} was charged, but its ledger {} is missing: nothing \
                             is released",
                            path.display()
                        ),
                    ));
                }
                continue;
            }
            let view = encompute_runtime::dp::ledger::read(&path)?;
            let mine: std::collections::BTreeSet<String> = view
                .entries
                .iter()
                .filter_map(|e| match &e.event {
                    PrivacyEvent::Reserve {
                        event_id,
                        round_id: Some(r),
                        ..
                    } if r == round_id => Some(event_id.clone()),
                    _ => None,
                })
                .collect();
            for e in &view.entries {
                if mine.contains(e.event.event_id()) {
                    let m = serde_json::json!({"asset": remote, "event": e.event});
                    match e.event {
                        PrivacyEvent::Reserve { .. } => {
                            reserved.insert(*local);
                            reserves.push(m)
                        }
                        PrivacyEvent::Commit { .. } => commits.push(m),
                    }
                }
            }
        }
    }
    // The reserved assets are exactly the charged ones, or nothing is
    // released.
    let unreserved: Vec<&str> = charged
        .iter()
        .copied()
        .filter(|a| !reserved.contains(a))
        .collect();
    if !unreserved.is_empty() {
        return Err(Error::new(
            Code::PrivacyLedger,
            format!(
                "no reservation of this round in the ledger of {}: nothing is released",
                unreserved.join(", ")
            ),
        ));
    }
    let mut sent = reserves.len();
    for m in reserves {
        send_retrying(&mut send, "privacy.event", m).map_err(|e| {
            Error::new(
                e.code,
                format!(
                    "the control plane did not record this round's privacy reservation, so \
                     the aggregate was not released: {}",
                    e.message
                ),
            )
        })?;
    }
    let after: Vec<(&str, serde_json::Value)> = commits
        .into_iter()
        .map(|m| ("privacy.event", m))
        .chain([(
            "secagg.round.completed",
            serde_json::json!({"duration_ms": duration_ms}),
        )])
        .collect();
    let pending = |e: Error| {
        Error::new(
            e.code,
            format!(
                "the aggregate was released and its privacy spend is reserved at the control \
                 plane, but the round's completion was not delivered (resending is safe): {}",
                e.message
            ),
        )
    };
    let Some(ob) = outbox else {
        write_output()?;
        for (kind, payload) in &after {
            send_retrying(&mut send, kind, payload.clone()).map_err(pending)?;
            if *kind == "privacy.event" {
                sent += 1;
            }
        }
        return Ok(Reported { sent, queued: 0 });
    };
    // Written ahead (review finding OB-F2): what follows the release is in
    // the outbox before the release, so a coordinator that stops while it
    // sends them, or an outbox another process holds then, loses none. If
    // they cannot be queued, nothing is released.
    ob.append(round_id, &after).map_err(|e| {
        Error::new(
            e.code,
            format!(
                "the round's messages could not be queued durably, so the aggregate was not \
                 released (its reservations are recorded at the control plane): {}",
                e.message
            ),
        )
    })?;
    write_output()?;
    // Delivered in order, each removed once accepted. An earlier round's
    // message still queued goes first, so this round's wait behind it
    // (`aggregate flush` delivers them all).
    let delivered = ob.deliver(|e| {
        if e.round != round_id {
            return Err(Error::new(
                Code::Remote,
                format!(
                    "a message of an earlier round ({}) is queued first",
                    short(&e.round)
                ),
            ));
        }
        send_retrying(&mut send, &e.kind, e.payload.clone())
    });
    let why = match delivered {
        Ok(d) => d.stopped,
        Err(e) => Some(e),
    };
    // Counted from the file (review finding N8): a concurrent flush may
    // have delivered some of this round's messages.
    let left: Option<std::collections::BTreeSet<String>> = ob
        .read()
        .ok()
        .map(|es| es.into_iter().map(|e| e.id).collect());
    let me = ob.signer();
    let mut queued = 0;
    for (kind, payload) in &after {
        let id = outbox::message_id(&me, round_id, kind, payload)?;
        // Unreadable now: count it as still queued.
        if left.as_ref().is_none_or(|l| l.contains(&id)) {
            queued += 1;
        } else if *kind == "privacy.event" {
            sent += 1;
        }
    }
    if let Some(e) = why {
        eprintln!(
            "the control plane did not accept the round's messages ({}); {} messages are queued \
             in {}",
            e.message,
            queued,
            ob.path().display()
        );
    }
    Ok(Reported { sent, queued })
}

/// What a round reported to the control plane.
#[derive(Debug)]
struct Reported {
    /// Privacy events the control plane recorded.
    sent: usize,
    /// Messages waiting in the outbox.
    queued: usize,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_outbox(dir: &Path) -> Outbox {
        Outbox::beside(
            dir,
            std::sync::Arc::new(
                encompute_verification::ServiceSigner::from_seed("secagg-1", &[9; 32]).unwrap(),
            ),
        )
    }
    use encompute_ir::confidentiality::{
        DpKind, DpMechanism, FixedPointCodec, PrivacyBudget, PrivacyUnit,
    };
    use encompute_runtime::dp::{release, Charged, Csprng, ReleaseSpec};
    use std::cell::RefCell;

    const ROUND: &str = "ab";
    const CHARGED: [&str; 2] = ["gradient-a", "gradient-b"];

    /// A ledger directory holding one DP release of round `ROUND`, charged
    /// to gradient-a and gradient-b.
    fn released_ledgers(name: &str) -> PathBuf {
        let d =
            std::env::temp_dir().join(format!("encompute-cli-sf10-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        let budget = PrivacyBudget {
            unit: PrivacyUnit::Patient,
            epsilon: 10.0,
            delta: 1e-6,
        };
        let spec = ReleaseSpec {
            round_id: ROUND.into(),
            output: "g".into(),
            policy_id: None,
            privacy_policy_id: "bb".repeat(32),
            execution_spec_id: None,
            mechanism: DpMechanism {
                kind: DpKind::DiscreteGaussian,
                clip_norm: 1.0,
                noise_multiplier: 5.0,
                sampling_rate: None,
                preset: None,
            },
            codec: FixedPointCodec {
                clip_min: -1.0,
                clip_max: 1.0,
                scale: 256,
                modulus_bits: 32,
            },
            vector_len: 4,
            charged: ["gradient-a", "gradient-b"]
                .map(|a| Charged {
                    asset_id: a.into(),
                    budget: budget.clone(),
                })
                .to_vec(),
        };
        release(
            &spec,
            &d,
            &[1, 2, 3, 4],
            &mut Csprng::from_os().unwrap(),
            &ed25519_dalek::SigningKey::from_bytes(&[4; 32]),
        )
        .unwrap();
        d
    }

    fn is_reserve(m: &serde_json::Value) -> bool {
        m["event"]["kind"] == "reserve"
    }

    /// SF-10: whichever control-plane message fails, either nothing is
    /// released, or every reservation of the round was recorded first.
    #[test]
    fn release_never_precedes_the_control_plane_reservation() {
        let dir = released_ledgers("order");
        let assets = ["gradient-a=ds-a".to_owned(), "gradient-b=ds-b".to_owned()];
        // Messages in order: 2 reservations, 2 commits, the completion.
        for fail_at in 0..5 {
            let recorded = RefCell::new(vec![]);
            let released = RefCell::new(false);
            let send = |kind: &str, p: serde_json::Value| -> Result<()> {
                // Fails persistently at message `fail_at` (every retry).
                if recorded.borrow().len() == fail_at {
                    return Err(Error::new(Code::Remote, "control plane down"));
                }
                recorded.borrow_mut().push((kind.to_owned(), p));
                Ok(())
            };
            let r =
                release_after_reserve(ROUND, Some(&dir), &assets, &CHARGED, 7, send, None, || {
                    // The release: every reservation is already recorded.
                    let rec = recorded.borrow();
                    let reserved = rec.iter().filter(|(_, p)| is_reserve(p)).count();
                    assert_eq!(
                        reserved, 2,
                        "released before the reservations were recorded"
                    );
                    *released.borrow_mut() = true;
                    Ok(())
                });
            assert!(r.is_err(), "failure at message {fail_at} was not reported");
            let released = *released.borrow();
            assert_eq!(released, fail_at >= 2, "fail at {fail_at}");
            if released {
                assert!(r.unwrap_err().message.contains("reserved"));
            }
        }
        // A transient failure is retried; everything is delivered once.
        let recorded = RefCell::new(vec![]);
        let flaky = RefCell::new(true);
        let send = |kind: &str, _: serde_json::Value| -> Result<()> {
            if std::mem::replace(&mut *flaky.borrow_mut(), false) {
                return Err(Error::new(Code::Remote, "timeout"));
            }
            recorded.borrow_mut().push(kind.to_owned());
            Ok(())
        };
        let released = RefCell::new(false);
        let sent =
            release_after_reserve(ROUND, Some(&dir), &assets, &CHARGED, 7, send, None, || {
                *released.borrow_mut() = true;
                Ok(())
            })
            .unwrap();
        assert_eq!((sent.sent, sent.queued), (4, 0));
        assert!(*released.borrow());
        assert_eq!(recorded.borrow().len(), 5);
    }

    /// A message that fails after the release is queued, with every one
    /// after it, in order; a reservation that fails queues nothing and
    /// releases nothing; an outbox that cannot be written is an error.
    #[test]
    fn a_failure_after_the_release_queues_the_rest_in_order() {
        let dir = released_ledgers("outbox");
        let assets = ["gradient-a=ds-a".to_owned(), "gradient-b=ds-b".to_owned()];
        // Messages in order: 2 reservations, 2 commits, the completion.
        for fail_at in 0..5 {
            let ob_dir = std::env::temp_dir().join(format!(
                "encompute-cli-outbox-unit-{fail_at}-{}",
                std::process::id()
            ));
            let _ = std::fs::remove_dir_all(&ob_dir);
            let ob = test_outbox(&ob_dir);
            let recorded = RefCell::new(vec![]);
            let released = RefCell::new(false);
            let send = |kind: &str, p: serde_json::Value| -> Result<()> {
                if recorded.borrow().len() == fail_at {
                    return Err(Error::new(Code::Remote, "control plane down"));
                }
                recorded.borrow_mut().push((kind.to_owned(), p));
                Ok(())
            };
            let r = release_after_reserve(
                ROUND,
                Some(&dir),
                &assets,
                &CHARGED,
                7,
                send,
                Some(&ob),
                || {
                    *released.borrow_mut() = true;
                    Ok(())
                },
            );
            let queued = ob.read().unwrap();
            if fail_at < 2 {
                // A reservation failed: fail closed, nothing queued.
                assert!(r.is_err() && !*released.borrow(), "fail at {fail_at}");
                assert!(queued.is_empty());
            } else {
                let r = r.unwrap();
                assert!(*released.borrow());
                assert_eq!(r.queued, 5 - fail_at, "fail at {fail_at}");
                assert_eq!(queued.len(), r.queued);
                // What was not sent is queued, in the order it would have
                // been sent, and the completion is last.
                assert_eq!(queued.last().unwrap().kind, "secagg.round.completed");
                assert_eq!(r.sent, fail_at.min(4));
                assert_eq!(
                    queued.iter().filter(|e| e.kind == "privacy.event").count(),
                    4 - fail_at.min(4)
                );
            }
        }
        // An outbox that cannot be written does not hide the failure.
        let blocked =
            std::env::temp_dir().join(format!("encompute-cli-blocked-{}", std::process::id()));
        std::fs::write(&blocked, b"a file, not a directory").unwrap();
        let ob = test_outbox(&blocked);
        let send = |kind: &str, _: serde_json::Value| -> Result<()> {
            if kind == "secagg.round.completed" {
                return Err(Error::new(Code::Remote, "control plane down"));
            }
            Ok(())
        };
        let released = RefCell::new(false);
        let e = release_after_reserve(
            ROUND,
            Some(&dir),
            &assets,
            &CHARGED,
            7,
            send,
            Some(&ob),
            || {
                *released.borrow_mut() = true;
                Ok(())
            },
        )
        .map(|_| ())
        .unwrap_err();
        assert!(
            e.message.contains("could not be queued durably"),
            "{}",
            e.message
        );
        // Written ahead: what cannot be queued is not released (OB-F2).
        assert!(!*released.borrow());
    }

    /// Review finding OB-F2: the messages that follow a release are in the
    /// outbox before the release, so a coordinator killed while it sends
    /// them (here: a panic during the first commit) loses none.
    #[test]
    fn a_coordinator_killed_after_the_release_loses_no_message() {
        let dir = released_ledgers("killed");
        let assets = ["gradient-a=ds-a".to_owned(), "gradient-b=ds-b".to_owned()];
        let ob_dir =
            std::env::temp_dir().join(format!("encompute-cli-killed-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&ob_dir);
        let ob = test_outbox(&ob_dir);
        let released = RefCell::new(false);
        let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            release_after_reserve(
                ROUND,
                Some(&dir),
                &assets,
                &CHARGED,
                7,
                |_: &str, p: serde_json::Value| -> Result<()> {
                    if p["event"]["kind"] == "commit" {
                        panic!("killed while sending the first commit");
                    }
                    Ok(())
                },
                Some(&ob),
                || {
                    *released.borrow_mut() = true;
                    Ok(())
                },
            )
        }));
        assert!(r.is_err(), "the coordinator was not killed");
        assert!(*released.borrow());
        let queued = ob.read().unwrap();
        assert_eq!(
            queued.iter().map(|e| e.kind.as_str()).collect::<Vec<_>>(),
            ["privacy.event", "privacy.event", "secagg.round.completed"],
            "the messages after the release were lost"
        );
        assert!(queued[..2]
            .iter()
            .all(|e| e.payload["event"]["kind"] == "commit"));
    }

    /// Review finding SA-1 (ENC-SF-2026-048): with a control plane, a budgeted asset whose
    /// `--control-asset` mapping is missing, misspelt or malformed, or whose
    /// local ledger is missing, used to be skipped: its spend was released
    /// with no control-plane reservation. Now nothing is sent or released.
    #[test]
    fn unmapped_budgeted_assets_release_nothing() {
        let dir = released_ledgers("unmapped");
        let cases: [&[&str]; 5] = [
            &[],
            &["gradient-a=ds-a"],
            &["gradient-a=ds-a", "gradient-b"],
            &["gradient-a=ds-a", "gradient-b="],
            &["gradient-a=ds-a", "gradient-bb=ds-b"],
        ];
        for assets in cases {
            let assets: Vec<String> = assets.iter().map(|a| a.to_string()).collect();
            let sent = RefCell::new(0);
            let released = RefCell::new(false);
            let r = release_after_reserve(
                ROUND,
                Some(&dir),
                &assets,
                &CHARGED,
                7,
                |_: &str, _: serde_json::Value| {
                    *sent.borrow_mut() += 1;
                    Ok(())
                },
                None,
                || {
                    *released.borrow_mut() = true;
                    Ok(())
                },
            );
            assert!(r.is_err(), "{assets:?} was released");
            assert_eq!(*sent.borrow(), 0, "{assets:?}");
            assert!(!*released.borrow(), "{assets:?}");
        }
        // Mapped, but the charged asset's ledger is missing, or there is no
        // ledger directory at all.
        let empty = std::env::temp_dir().join(format!("encompute-cli-sa1-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&empty);
        std::fs::create_dir_all(&empty).unwrap();
        let assets = ["gradient-a=ds-a".to_owned(), "gradient-b=ds-b".to_owned()];
        for ledger in [Some(empty.as_path()), None] {
            let released = RefCell::new(false);
            let r = release_after_reserve(
                ROUND,
                ledger,
                &assets,
                &CHARGED,
                7,
                |_: &str, _: serde_json::Value| Ok(()),
                None,
                || {
                    *released.borrow_mut() = true;
                    Ok(())
                },
            );
            assert!(r.is_err() && !*released.borrow());
        }
        // A charged asset with no reservation of this round is refused too.
        let r = release_after_reserve(
            "cd",
            Some(&dir),
            &assets,
            &CHARGED,
            7,
            |_: &str, _: serde_json::Value| Ok(()),
            None,
            || panic!("released without a reservation"),
        );
        assert!(r.is_err());
        // Before the round: every budgeted asset must be mapped.
        assert!(control_mapping(&assets[..1], &CHARGED).is_err());
        assert!(control_mapping(&["gradient-a".to_owned()], &[]).is_err());
        assert_eq!(control_mapping(&assets, &CHARGED).unwrap().len(), 2);
    }

    fn state_path(name: &str) -> PathBuf {
        let d =
            std::env::temp_dir().join(format!("encompute-cli-sa2-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d.join("party.state")
    }

    /// Review finding SA-2 (ENC-SF-2026-071): concurrent joins sharing one `--state` file
    /// used to read, then write it without a lock, so one could lose the
    /// other's round (and a replay would be accepted). Under the lock every
    /// update sees the previous one.
    #[test]
    fn concurrent_state_updates_are_never_lost() {
        let p = state_path("race");
        let threads: Vec<_> = (0..8)
            .map(|_| {
                let p = p.clone();
                std::thread::spawn(move || {
                    for _ in 0..5 {
                        JoinState::update(&p, |st| {
                            let next = st.last_sequence("spec").unwrap_or(0) + 1;
                            std::thread::sleep(Duration::from_millis(1));
                            st.record_sequence("spec", next);
                            Ok(())
                        })
                        .unwrap();
                    }
                })
            })
            .collect();
        for t in threads {
            t.join().unwrap();
        }
        assert_eq!(JoinState::read(&p).unwrap().last_sequence("spec"), Some(40));
        assert!(!sibling(&p, "tmp").exists(), "no temporary file is left");
    }

    /// Review finding SA-2 (ENC-SF-2026-071): the state only ever moves forward, per spec,
    /// and older files keep protecting every spec.
    #[test]
    fn state_is_monotonic_and_per_spec() {
        let p = state_path("mono");
        JoinState::update(&p, |st| {
            st.record_sequence("a", 7);
            st.record_sequence("a", 3);
            st.record_checkpoint(
                "gradient-a",
                encompute_runtime::dp::Checkpoint {
                    seq: 10,
                    root: "r10".into(),
                },
            )?;
            st.record_checkpoint(
                "gradient-a",
                encompute_runtime::dp::Checkpoint {
                    seq: 4,
                    root: "r4".into(),
                },
            )?;
            Ok(())
        })
        .unwrap();
        let st = JoinState::read(&p).unwrap();
        assert_eq!(st.last_sequence("a"), Some(7));
        assert_eq!(st.base.checkpoints["gradient-a"].seq, 10);
        // Another spec's rounds are not blocked by spec a's.
        assert_eq!(st.last_sequence("b"), None);
        // The file stays readable as the older format (by `migrate`).
        PartyStateFile::read(&p).unwrap();
        // An older bare-number file is a floor for every spec.
        std::fs::write(&p, "12\n").unwrap();
        let st = JoinState::read(&p).unwrap();
        assert_eq!(st.last_sequence("a"), Some(12));
        assert_eq!(st.last_sequence("b"), Some(12));
        // A failed update writes nothing.
        let r: Result<()> = JoinState::update(&p, |st| {
            st.record_sequence("a", 99);
            Err(Error::new(Code::AggregationBinding, "refused"))
        });
        assert!(r.is_err());
        assert_eq!(JoinState::read(&p).unwrap().last_sequence("a"), Some(12));
    }

    fn cp(seq: u64, root: &str) -> encompute_runtime::dp::Checkpoint {
        encompute_runtime::dp::Checkpoint {
            seq,
            root: root.into(),
        }
    }

    /// Advisory GHSA-j974-rrjp-mqwq: a receipt's checkpoint at the recorded
    /// sequence number with another root is a forked ledger. It used to
    /// replace the recorded one (the later write won); now it is refused,
    /// naming the fork, and the recorded checkpoint stays. An older
    /// checkpoint never replaces a newer one.
    #[test]
    fn a_forked_checkpoint_is_refused_and_an_older_one_never_recorded() {
        let mut st = JoinState::default();
        st.record_checkpoint("gradient-a", cp(4, "r4")).unwrap();
        let e = st.record_checkpoint("gradient-a", cp(4, "f4")).unwrap_err();
        assert_eq!(e.code, Code::PrivacyLedger);
        assert!(e.message.contains("forked"), "{}", e.message);
        assert!(e.message.contains("r4") && e.message.contains("f4"));
        assert_eq!(st.base.checkpoints["gradient-a"], cp(4, "r4"));
        // The same checkpoint again changes nothing; an older one is kept
        // out; a newer one is recorded.
        st.record_checkpoint("gradient-a", cp(4, "r4")).unwrap();
        st.record_checkpoint("gradient-a", cp(2, "r2")).unwrap();
        assert_eq!(st.base.checkpoints["gradient-a"], cp(4, "r4"));
        st.record_checkpoint("gradient-a", cp(6, "r6")).unwrap();
        assert_eq!(st.base.checkpoints["gradient-a"], cp(6, "r6"));
        // A whole round is recorded only if no checkpoint is forked.
        let checked = st.base.checkpoints.clone();
        let shown = shown(&[("gradient-a", 4), ("gradient-b", 0)]);
        let r = st.record_round(
            "r",
            &checked,
            &shown,
            &[
                ("gradient-b".into(), cp(2, "b2")),
                ("gradient-a".into(), cp(6, "f6")),
            ],
        );
        assert_eq!(r.unwrap_err().code, Code::PrivacyLedger);
        assert_eq!(st.base.checkpoints["gradient-a"], cp(6, "r6"));
        assert!(!st.base.checkpoints.contains_key("gradient-b"));
    }

    fn shown(
        at: &[(&str, u64)],
    ) -> std::collections::BTreeMap<String, encompute_runtime::dp::Checkpoint> {
        at.iter()
            .map(|(a, seq)| (a.to_string(), cp(*seq, &format!("s{seq}"))))
            .collect()
    }

    fn pending(round: &str, asset: &str) -> encompute_runtime::dp::PendingCharge {
        encompute_runtime::dp::PendingCharge {
            round_id: round.into(),
            asset_id: asset.into(),
            privacy_policy_id: "pp".into(),
            event_id: format!("{round}-{asset}"),
            sensitivity: 4096,
            sigma2: 1 << 30,
            sampling_rate: None,
        }
    }

    /// Advisory GHSA-j974-rrjp-mqwq (review finding F1): a receipt whose
    /// checkpoint does not advance, past the checkpoint the join checked and
    /// by a reservation and a commit past the ledger the coordinator showed,
    /// came from another ledger (moved aside, replaced or reset at release).
    /// It used to be accepted with nothing recorded, so the release was
    /// never counted. Now it is refused, the asset is left unresolved, and
    /// the round's pending charge stays counted. A receipt that advances is
    /// recorded and also keeps every pending charge (review round 2, N1):
    /// it may come from a substitute ledger long enough to pass, and only a
    /// ledger shown to a later join that holds the round's own reservation
    /// stands in for the charge.
    #[test]
    fn a_receipt_that_does_not_advance_the_checkpoint_is_refused_and_left_unresolved() {
        let fresh = || {
            let mut st = JoinState::default();
            st.record_checkpoint("gradient-a", cp(4, "r4")).unwrap();
            st.pending.push(pending("r3", "gradient-a"));
            st
        };
        let at4 = shown(&[("gradient-a", 4), ("gradient-b", 4)]);
        let cases: [(&str, std::collections::BTreeMap<_, _>, u64, &str); 4] = [
            // A fresh ledger charged at release: the receipt is at entry 2.
            (
                "moved aside",
                at4.clone(),
                2,
                "another ledger than the one it showed",
            ),
            // One entry past the ledger shown: not a reservation and a commit.
            (
                "one entry",
                at4.clone(),
                5,
                "another ledger than the one it showed",
            ),
            // Shown an older ledger, charged one that does not pass --state.
            ("stale", shown(&[("gradient-a", 0)]), 4, "does not advance"),
            // Not shown at all.
            ("not shown", shown(&[]), 6, "did not show its ledger"),
        ];
        for (case, shown, seq, why) in cases {
            let mut st = fresh();
            let checked = st.base.checkpoints.clone();
            let e = st
                .record_round(
                    "r3",
                    &checked,
                    &shown,
                    &[("gradient-a".into(), cp(seq, "x"))],
                )
                .unwrap_err();
            assert_eq!(e.code, Code::PrivacyLedger, "{case}");
            assert!(e.message.contains(why), "{case}: {}", e.message);
            assert!(e.message.contains("stays counted"), "{case}: {}", e.message);
            assert_eq!(st.base.checkpoints["gradient-a"], cp(4, "r4"), "{case}");
            assert!(st.unresolved["gradient-a"].contains("round r3"), "{case}");
            assert_eq!(st.pending, vec![pending("r3", "gradient-a")], "{case}");
        }
        // Advancing, even far past the ledger shown (a substitute at least
        // as long as the ledger shown): recorded, and no charge is dropped, neither
        // the one of the asset it records nor one it does not show.
        for seq in [6, 40] {
            let mut st = fresh();
            st.pending.push(pending("r3", "gradient-c"));
            let checked = st.base.checkpoints.clone();
            st.record_round("r3", &checked, &at4, &[("gradient-a".into(), cp(seq, "r"))])
                .unwrap();
            assert_eq!(st.base.checkpoints["gradient-a"], cp(seq, "r"));
            assert!(st.unresolved.is_empty());
            assert_eq!(
                st.pending,
                vec![pending("r3", "gradient-a"), pending("r3", "gradient-c")],
                "a recorded receipt dropped a pending charge (receipt at {seq})"
            );
        }
    }

    /// Advisory GHSA-j974-rrjp-mqwq: a round's checkpoints are recorded by
    /// compare-and-set on the checkpoints the join checked. If the state
    /// changed during the round, nothing is written over it.
    #[test]
    fn a_round_is_recorded_only_over_the_checkpoints_it_checked() {
        let p = state_path("cas");
        JoinState::update(&p, |st| st.record_checkpoint("gradient-a", cp(4, "r4"))).unwrap();
        let checked = JoinState::read(&p).unwrap().base.checkpoints;
        // Another process records a later checkpoint during the round.
        JoinState::update(&p, |st| st.record_checkpoint("gradient-a", cp(8, "r8"))).unwrap();
        let at4 = shown(&[("gradient-a", 4)]);
        let r = JoinState::update(&p, |st| {
            st.record_round("r", &checked, &at4, &[("gradient-a".into(), cp(6, "x6"))])
        });
        assert_eq!(r.unwrap_err().code, Code::PrivacyLedger);
        assert_eq!(
            JoinState::read(&p).unwrap().base.checkpoints["gradient-a"],
            cp(8, "r8")
        );
        // Unchanged since the check: recorded.
        let checked = JoinState::read(&p).unwrap().base.checkpoints;
        let at8 = shown(&[("gradient-a", 8)]);
        JoinState::update(&p, |st| {
            st.record_round("r", &checked, &at8, &[("gradient-a".into(), cp(10, "r10"))])
        })
        .unwrap();
        assert_eq!(
            JoinState::read(&p).unwrap().base.checkpoints["gradient-a"],
            cp(10, "r10")
        );
    }

    /// Advisory GHSA-j974-rrjp-mqwq: while a join holds the state's lock
    /// (for its whole round), another join with the same state waits.
    #[test]
    fn a_join_holding_the_state_lock_excludes_every_other() {
        let p = state_path("held");
        let lock = JoinState::lock(&p, Duration::from_secs(60), false).unwrap();
        let released = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let waiter = {
            let (p, released) = (p.clone(), released.clone());
            std::thread::spawn(move || {
                JoinState::update(&p, |st| {
                    // Runs only once the first join has finished.
                    assert!(released.load(std::sync::atomic::Ordering::SeqCst));
                    st.record_sequence("spec", 2);
                    Ok(())
                })
                .unwrap();
            })
        };
        std::thread::sleep(Duration::from_millis(300));
        assert!(!waiter.is_finished(), "the second join did not wait");
        released.store(true, std::sync::atomic::Ordering::SeqCst);
        drop(lock);
        waiter.join().unwrap();
        assert_eq!(JoinState::read(&p).unwrap().last_sequence("spec"), Some(2));
    }

    // --- the state anchor (INV-426, INV-427, INV-428) ---------------------------

    use crate::state_anchor::testing::MemAnchor;
    use crate::state_anchor::Mark;

    /// 0.3.5's reader, verbatim: `sequence` is a number, unknown fields are
    /// accepted.
    #[derive(Default, serde::Deserialize)]
    struct Legacy035 {
        #[allow(dead_code)]
        sequence: Option<u64>,
        #[serde(default)]
        #[allow(dead_code)]
        checkpoints: std::collections::BTreeMap<String, encompute_runtime::dp::Checkpoint>,
        #[serde(default)]
        #[allow(dead_code)]
        sequences: std::collections::BTreeMap<String, u64>,
        #[serde(default)]
        #[allow(dead_code)]
        pending: Vec<encompute_runtime::dp::PendingCharge>,
        #[serde(default)]
        #[allow(dead_code)]
        unresolved: std::collections::BTreeMap<String, String>,
    }

    fn dir(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("enc-anchor-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    fn charge(round: &str) -> encompute_runtime::dp::PendingCharge {
        encompute_runtime::dp::PendingCharge {
            round_id: round.into(),
            asset_id: "gradient-a".into(),
            privacy_policy_id: "bb".into(),
            event_id: format!("e-{round}"),
            sensitivity: 1,
            sigma2: 4,
            sampling_rate: None,
        }
    }

    fn boxed(m: &MemAnchor) -> Option<Box<dyn AnchorStore>> {
        Some(Box::new(m.clone()))
    }

    fn open(p: &Path, m: &MemAnchor) -> Result<(StateStore, JoinState)> {
        StateStore::open(p, boxed(m), "hospital-a", "aa")
    }

    /// A state at generation 3 with one pending charge, in anchor `m`.
    fn anchored_state(name: &str) -> (PathBuf, MemAnchor, StateStore, JoinState) {
        let p = dir(name).join("a.state");
        let m = MemAnchor::default();
        let (mut store, mut st) = open(&p, &m).unwrap();
        st.record_sequence("spec", 1);
        store
            .save(&mut st, "t")
            .unwrap_or_else(|f| panic!("{}", f.error));
        st.pending.push(charge("r1"));
        store
            .save(&mut st, "t")
            .unwrap_or_else(|f| panic!("{}", f.error));
        (p, m, store, st)
    }

    #[test]
    fn unanchored_output_is_0_3_5s_and_an_anchored_one_is_refused_by_its_reader() {
        let mut st = JoinState::default();
        st.record_sequence("spec", 2);
        st.pending.push(charge("r1"));
        // Unanchored: the bytes 0.3.5 writes for this state (its derived
        // serializer: `sequence`, `checkpoints`, then the flat fields).
        let v1 = st.to_bytes();
        let fixed = r#"{
  "sequence": null,
  "checkpoints": {},
  "sequences": {
    "spec": 2
  },
  "pending": [
    {
      "round_id": "r1",
      "asset_id": "gradient-a",
      "privacy_policy_id": "bb",
      "event_id": "e-r1",
      "sensitivity": 1,
      "sigma2": 4,
      "sampling_rate": null
    }
  ]
}"#;
        assert_eq!(String::from_utf8(v1.clone()).unwrap(), fixed);
        assert!(!String::from_utf8_lossy(&v1).contains("format"));
        serde_json::from_slice::<Legacy035>(&v1).expect("0.3.5 reads a format 1 state");
        // Anchored: the same reader refuses it, before it could join.
        let d = dir("fence");
        let (mut store, mut anchored) = open(&d.join("a.state"), &MemAnchor::default()).unwrap();
        anchored.pending.push(charge("r1"));
        store
            .save(&mut anchored, "t")
            .unwrap_or_else(|f| panic!("{}", f.error));
        let v2 = std::fs::read(d.join("a.state")).unwrap();
        let err = serde_json::from_slice::<Legacy035>(&v2)
            .err()
            .expect("refused");
        assert!(err.to_string().contains("expected u64"), "{err}");
        // And this build reads it back, charges and all.
        let back = JoinState::read(&d.join("a.state")).unwrap();
        assert_eq!(back.pending.len(), 1);
        assert_eq!(back.anchor.unwrap().generation, 2);
    }

    /// A directory that can be written into but not opened: the rename
    /// succeeds and the directory sync fails.
    #[cfg(unix)]
    #[test]
    fn a_replace_whose_directory_cannot_be_synced_is_its_own_stage() {
        use std::os::unix::fs::PermissionsExt;
        let d = dir("unsynced");
        let p = d.join("a.state");
        let (mut store, mut st) = StateStore::open(&p, None, "hospital-a", "aa").unwrap();
        st.record_sequence("spec", 1);
        std::fs::set_permissions(&d, std::fs::Permissions::from_mode(0o300)).unwrap();
        let f = store.save(&mut st, "t").expect_err("the sync fails");
        let staged = write_atomic_staged(&d.join("b"), b"x");
        std::fs::set_permissions(&d, std::fs::Permissions::from_mode(0o700)).unwrap();
        assert_eq!(f.stage, SaveStage::Replaced, "{}", f.error.message);
        assert!(
            f.error
                .message
                .contains("was replaced, but its directory could not be synced"),
            "{}",
            f.error.message
        );
        assert!(matches!(staged, Err(WriteFail::Replaced(_))));
        // The replace itself happened: the round is in the file.
        assert_eq!(JoinState::read(&p).unwrap().last_sequence("spec"), Some(1));
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn a_crash_at_each_point_recovers() {
        // P0, P8: file and anchor agree.
        let (p, m, _, _) = anchored_state("crash-agree");
        let (_, st) = open(&p, &m).unwrap();
        assert_eq!(st.pending.len(), 1);
        // P3/P5/P7: the file renamed, the anchor not advanced (the anchor goes
        // down at the compare-and-set): the next join accepts the state one
        // ahead, advances the anchor, and counts the charge.
        let (p, m, mut store, mut st) = anchored_state("crash-ahead");
        m.inner.borrow_mut().down = false;
        st.pending.push(charge("r2"));
        // The anchor is unreachable only at `advance`: probe flips it.
        let flip = m.clone();
        m.inner.borrow_mut().probe = Some(Box::new(move |_| {}));
        flip.inner.borrow_mut().down = true;
        let f = store
            .save(&mut st, "the masked input was not sent")
            .expect_err("fails");
        assert_eq!(f.stage, SaveStage::AnchorBehind);
        assert!(
            f.error.message.contains("state anchor unavailable"),
            "{}",
            f.error.message
        );
        assert!(f.error.message.contains("masked input was not sent"));
        // The anchor is back; the file is one ahead and chained.
        m.inner.borrow_mut().down = false;
        let (_, st) = open(&p, &m).unwrap();
        assert_eq!(st.pending.len(), 2, "the charge is counted");
        assert_eq!(m.inner.borrow().rec.as_ref().unwrap().1.generation, 4);
        // P2: a temporary file only; it is removed by the next write.
        let (p, m, mut store, mut st) = anchored_state("crash-tmp");
        std::fs::write(sibling(&p, "tmp"), b"half a state").unwrap();
        let (_, st2) = open(&p, &m).unwrap();
        assert_eq!(st2.pending.len(), 1);
        store
            .save(&mut st, "t")
            .unwrap_or_else(|f| panic!("{}", f.error));
        // Negative control: the same file with the anchor two ahead is
        // refused, so acceptance depends on the chain.
        let (p, m, mut store, mut st) = anchored_state("crash-two");
        let behind = m.inner.borrow().rec.clone().unwrap();
        st.pending.push(charge("r2"));
        store
            .save(&mut st, "t")
            .unwrap_or_else(|f| panic!("{}", f.error));
        st.pending.push(charge("r3"));
        store
            .save(&mut st, "t")
            .unwrap_or_else(|f| panic!("{}", f.error));
        m.inner.borrow_mut().rec = Some(behind);
        let e = open(&p, &m).err().expect("two ahead is refused");
        assert_eq!(e.code.as_str(), "ENC2202");
        assert!(
            e.message.contains("more than one write ahead"),
            "{}",
            e.message
        );
    }

    #[test]
    fn the_file_is_durable_before_the_anchor_advances() {
        let (p, m, mut store, mut st) = anchored_state("durable");
        let path = p.clone();
        let seen = std::rc::Rc::new(std::cell::Cell::new(false));
        let s2 = seen.clone();
        m.inner.borrow_mut().probe = Some(Box::new(move |mark| {
            // At `advance`, the file on disk already hashes to the new mark.
            let on_disk = sha256(&std::fs::read(&path).unwrap());
            assert_eq!(on_disk, mark.state_sha256);
            s2.set(true);
        }));
        st.pending.push(charge("r2"));
        store
            .save(&mut st, "t")
            .unwrap_or_else(|f| panic!("{}", f.error));
        assert!(seen.get(), "the probe never ran");
        // Negative control: a writer that advances the anchor before it writes
        // the file (the reverse order) trips the same probe.
        let (p, m, _, _) = anchored_state("durable-rev");
        let path = p.clone();
        m.inner.borrow_mut().probe = Some(Box::new(move |mark| {
            let on_disk = sha256(&std::fs::read(&path).unwrap());
            assert_eq!(
                on_disk, mark.state_sha256,
                "the anchor ran ahead of the file"
            );
        }));
        let cur = m.inner.borrow().rec.clone().unwrap();
        let next = Mark {
            generation: cur.1.generation + 1,
            state_sha256: "sha256:not-yet-on-disk".into(),
            ..cur.1
        };
        let tripped = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _ = m.advance(&next, cur.0);
        }));
        assert!(tripped.is_err(), "the probe cannot see the wrong order");
    }

    #[test]
    fn a_write_over_a_changed_file_writes_nothing() {
        let (p, m, mut store, mut st) = anchored_state("changed");
        let before = std::fs::read(&p).unwrap();
        let mark_before = m.inner.borrow().rec.clone().unwrap();
        // Someone outside the lock writes the file.
        let mut other = before.clone();
        other.extend_from_slice(b"\n");
        std::fs::write(&p, &other).unwrap();
        st.pending.push(charge("r2"));
        let f = store.save(&mut st, "t").expect_err("refused");
        assert_eq!(f.stage, SaveStage::NotWritten);
        assert!(
            f.error.message.contains("changed on disk"),
            "{}",
            f.error.message
        );
        assert_eq!(
            std::fs::read(&p).unwrap(),
            other,
            "the file was overwritten"
        );
        assert_eq!(m.inner.borrow().rec.clone().unwrap().0, mark_before.0);
        // Negative control: an unchanged file is written.
        std::fs::write(&p, &before).unwrap();
        store
            .save(&mut st, "t")
            .unwrap_or_else(|f| panic!("{}", f.error));
        assert_ne!(std::fs::read(&p).unwrap(), before);
    }

    #[test]
    fn an_older_copy_a_fork_and_a_second_copy_are_refused_before_any_write() {
        let (p, m, mut store, mut st) = anchored_state("older");
        let old = std::fs::read(&p).unwrap();
        st.pending.push(charge("r2"));
        store
            .save(&mut st, "t")
            .unwrap_or_else(|f| panic!("{}", f.error));
        // Restore the older copy: refused, nothing written.
        let newest = std::fs::read(&p).unwrap();
        std::fs::write(&p, &old).unwrap();
        let e = open(&p, &m).err().expect("older");
        assert_eq!(e.code.as_str(), "ENC2202");
        assert!(e.message.contains("older copy"), "{}", e.message);
        assert_eq!(std::fs::read(&p).unwrap(), old);
        // A second copy of the newest state: its compare-and-set loses.
        std::fs::write(&p, &newest).unwrap();
        let (mut a, mut sa) = open(&p, &m).unwrap();
        let q = p.with_file_name("copy.state");
        std::fs::write(&q, &newest).unwrap();
        let (mut b, mut sb) = open(&q, &m).unwrap();
        sa.pending.push(charge("ra"));
        a.save(&mut sa, "t")
            .unwrap_or_else(|f| panic!("{}", f.error));
        sb.pending.push(charge("rb"));
        let f = b.save(&mut sb, "t").expect_err("the loser stops");
        assert!(
            f.error.message.contains("another copy"),
            "{}",
            f.error.message
        );
        // And the loser's file is now a fork of the anchor: refused.
        let e = open(&q, &m).err().expect("fork");
        assert!(
            e.message.contains("SHA-256 differs") || e.message.contains("not chained"),
            "{}",
            e.message
        );
    }

    #[test]
    fn an_anchored_state_needs_its_anchor_and_a_0_3_5_state_binds_keeping_its_charges() {
        let (p, m, _, _) = anchored_state("needs");
        let e = StateStore::open(&p, None, "hospital-a", "aa")
            .err()
            .expect("refused");
        assert_eq!(e.code.as_str(), "ENC2202");
        assert!(e.message.contains("pass --state-anchor"), "{}", e.message);
        // An empty anchor; another party's anchor.
        let e = open(&p, &MemAnchor::default()).err().expect("empty anchor");
        assert!(e.message.contains("no anchor"), "{}", e.message);
        let e = StateStore::open(&p, boxed(&m), "hospital-b", "aa")
            .err()
            .expect("party");
        assert!(e.message.contains("belongs to"), "{}", e.message);
        // With its own anchor it is accepted.
        open(&p, &m).unwrap();
        // A 0.3.5 state (format 1, with pending) binds and keeps every charge;
        // without an anchor it stays format 1, byte for byte.
        let d = dir("bind035");
        let q = d.join("a.state");
        let mut old = JoinState::default();
        old.record_sequence("spec", 4);
        old.pending.extend([charge("r1"), charge("r2")]);
        old.write(&q).unwrap();
        let bytes = std::fs::read(&q).unwrap();
        let (mut plain, mut st) = StateStore::open(&q, None, "hospital-a", "aa").unwrap();
        plain
            .save(&mut st, "t")
            .unwrap_or_else(|f| panic!("{}", f.error));
        assert_eq!(
            std::fs::read(&q).unwrap(),
            bytes,
            "unanchored output changed"
        );
        let m = MemAnchor::default();
        let (_, st) = open(&q, &m).unwrap();
        assert_eq!(st.pending.len(), 2);
        let mark = m.inner.borrow().rec.clone().unwrap().1;
        assert_eq!(mark.generation, 1);
        let bound = JoinState::read(&q).unwrap();
        assert_eq!(
            bound.anchor.as_ref().unwrap().previous,
            Some(sha256(&bytes))
        );
        assert_eq!(bound.pending.len(), 2);
        assert_eq!(bound.last_sequence("spec"), Some(4));
    }

    #[test]
    fn an_interrupted_first_bind_is_accepted_and_a_deleted_anchor_is_not() {
        // P1: the file is written at generation 1, the anchor has none.
        let d = dir("p1");
        let p = d.join("a.state");
        let m = MemAnchor::default();
        let (mut store, mut st) = open(&p, &m).unwrap();
        st.pending.push(charge("r1"));
        store
            .save(&mut st, "t")
            .unwrap_or_else(|f| panic!("{}", f.error));
        // Rewind the anchor to "none" as after a crash before the first
        // compare-and-set: generation 2 > 1, so this is the deleted case.
        m.inner.borrow_mut().rec = None;
        let e = open(&p, &m).err().expect("deleted anchor");
        assert!(e.message.contains("no anchor"), "{}", e.message);
        // The interrupted bind itself: generation 1 and no anchor.
        let d = dir("p1b");
        let p = d.join("a.state");
        let m = MemAnchor::default();
        let st = JoinState {
            anchor: Some(AnchorRecord {
                party: "hospital-a".into(),
                identity: "aa".into(),
                generation: 1,
                previous: None,
                at: "memory:test".into(),
            }),
            ..JoinState::default()
        };
        st.write(&p).unwrap();
        open(&p, &m).unwrap();
        assert_eq!(m.inner.borrow().rec.as_ref().unwrap().1.generation, 1);
    }
}
