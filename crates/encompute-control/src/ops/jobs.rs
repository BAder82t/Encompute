//! Plans, jobs, evaluators and scheduling.
//!
//! A job moves through explicit, validated states. The control plane never
//! sees inputs or outputs: the client encrypts, sends ciphertexts to the
//! scheduled evaluator with the job's grant, decrypts, and reports the
//! evaluator's signed receipt with its own commitments to the exact bytes.
//! The evaluator asks the control plane before starting (so a job revoked
//! or cancelled after scheduling never starts), and reports completion as a
//! signed message.

use std::time::SystemTime;

use postgres::{GenericClient, Transaction};
use serde_json::{json, Value};

use encompute_evaluator::{compile_program, execution_spec, transcript_for, CompiledProgram, Ids};
use encompute_ir::{Code, Error, Program, Result};
use encompute_planner::{
    plan_or_fail, verify_plan, verify_plan_with, BackendCatalog, ConfidentialExecutionPlan,
    Infrastructure, PlanFloor, PlanningContext, Preferences, Profile, ProgramFacts,
};
use encompute_verification::service::{now, sha256_hex, verify_signed, JOB_GRANT};
use encompute_verification::{
    verify_receipt, EvaluatorIdentity, ExecutionSpec, ExpectedExecution, SignedExecutionReceipt,
};

use crate::audit::{self, Outcome};
use crate::authn::PrincipalKind;
use crate::authz::{
    asset_visible, conflict, forbidden, not_found, project_role_orgs, project_visible, require,
};
use crate::control::{Control, Ctx, Negatives};
use crate::db::db_err;
use crate::log::LogLine;
use crate::model::{
    bad, check_name, new_id, CompleteJob, CreatePlan, EvaluatorStatus, JobGrant, JobState, JobView,
    MessageEnvelope, RegisterEvaluator, Role, ServiceKind, SubmitJob, JOB_GRANT_TTL_SECS,
    JOB_GRANT_VERSION, PLATFORM_ORG,
};
use crate::ops::{revalidate, Authority};

/// Evaluators silent for longer are unhealthy.
pub const HEARTBEAT_TIMEOUT_SECS: u64 = 90;

/// The scheduler's cost of one bootstrapped gate on one core, in
/// milliseconds: OpenFHE BinFHE at STD128 (GINX) measures about 55 ms per
/// gate. A ranking constant: placement compares evaluators by it, it
/// promises no latency.
pub const GATE_MS: u64 = 55;

/// A job's scheduling work: its bootstrapped gates, and at least one unit
/// (CKKS jobs and plans made before estimates count one each, so load still
/// spreads).
fn work_units(estimated_gates: u64) -> u64 {
    estimated_gates.max(1)
}

/// Estimated completion time (ms) of a job of `gates` on an evaluator
/// already holding `queued_units` of work, running
/// `min(max_parallel_gates, logical_cores)` gates at a time (whichever it
/// advertised; one when it advertised neither). The machine profile is
/// self-reported: it steers placement, never a security decision.
pub fn estimated_ms(
    queued_units: u64,
    gates: u64,
    logical_cores: Option<i32>,
    max_parallel_gates: Option<i32>,
) -> u64 {
    let parallel = match (max_parallel_gates, logical_cores) {
        (Some(p), Some(c)) => p.min(c),
        (Some(n), None) | (None, Some(n)) => n,
        (None, None) => 1,
    }
    .max(1) as u64;
    queued_units
        .saturating_add(work_units(gates))
        .saturating_mul(GATE_MS)
        / parallel
}

/// Bootstrapped gates a compiled program costs (exact programs); 0 for
/// CKKS, or when the count is unavailable.
fn estimated_gates(c: &CompiledProgram) -> u64 {
    c.exact()
        .and_then(|e| encompute_exact::bits::gate_count(&e.plan).ok())
        .unwrap_or(0)
}

/// The parameter profile a job needs from its evaluator.
pub fn job_profile(c: &CompiledProgram) -> String {
    match c.exact() {
        Some(e) => e.profile.profile.clone(),
        None => encompute_evaluator::CKKS_PROFILE.into(),
    }
}

/// What the compiler knows about a program, for the planner.
fn facts(program: &Program) -> Result<ProgramFacts> {
    use encompute_analysis::Semantics;
    let semantics = encompute_analysis::semantics(program)?;
    let (name, fhe_supported, proof_covered, (binfhe_ms, bgv_ms)) = match semantics {
        Semantics::Approximate => (
            "approximate",
            encompute_ckks::compile(program).is_ok(),
            false,
            (None, None),
        ),
        Semantics::Exact => match encompute_exact::compile(program) {
            Ok(c) => (
                "exact",
                true,
                encompute_evaluator::proof_coverable(&c.plan),
                // The estimates the evaluator's compiler selects the backend by.
                encompute_evaluator::exact_estimates(&c.plan),
            ),
            Err(_) => ("exact", false, false, (None, None)),
        },
    };
    Ok(ProgramFacts {
        semantics: name.into(),
        fhe_supported,
        proof_covered,
        operations: program.nodes().len() as u64,
        binfhe_ms,
        bgv_ms,
    })
}

/// The backends the control plane accepts in a plan: every production
/// backend it schedules, never a research one. (Which of them the
/// deployment offers right now changes as evaluators register; a stored
/// plan stays valid meanwhile.)
fn accepted_catalog() -> BackendCatalog {
    BackendCatalog {
        ckks: true,
        tfhe: false,
        openfhe_exact: true,
        bgv: true,
        verified_execution: true,
    }
}

/// A plan's stored document.
#[derive(serde::Serialize, serde::Deserialize)]
struct PlanDoc {
    plan_id: String,
    plan: ConfidentialExecutionPlan,
    scheme: String,
    backend: String,
    backend_version: String,
    profile: String,
    proof_required: bool,
    /// Bootstrapped gates (exact programs; 0 for CKKS). Absent from plans
    /// made before schema version 2.
    #[serde(default)]
    estimated_gates: u64,
}

/// What a job's program declares about its sources: its purpose, and the
/// registered assets its secret inputs are bound to (a program names a
/// registered asset by its ID in an `asset` declaration). The bound assets
/// are the job's authoritative sources: the server derives them from the
/// program, and never takes a request's list as provenance.
struct SourceBinding {
    purpose: Option<String>,
    assets: std::collections::BTreeSet<String>,
}

impl SourceBinding {
    fn of(c: &mut impl GenericClient, program: &Program) -> Result<Self> {
        let conf = program.confidentiality();
        let named: Vec<String> = conf
            .map(|c| {
                c.inputs
                    .values()
                    .cloned()
                    .collect::<std::collections::BTreeSet<_>>()
            })
            .unwrap_or_default()
            .into_iter()
            .collect();
        let assets = if named.is_empty() {
            Default::default()
        } else {
            c.query("SELECT id FROM assets WHERE id = ANY($1)", &[&named])
                .map_err(db_err)?
                .iter()
                .map(|r| r.get(0))
                .collect()
        };
        Ok(Self {
            purpose: conf.and_then(|c| c.purpose.clone()),
            assets,
        })
    }

    /// The job's sources, as recorded: the program's bound assets, in order.
    fn sources(&self) -> Vec<String> {
        self.assets.iter().cloned().collect()
    }

    /// The request must state the program's purpose, and list exactly the
    /// registered assets the program binds, each once: nothing the program
    /// reads may be left out, nothing it does not read may be added or
    /// stand in (another version of a dataset is another asset), and a
    /// program that binds none lists none. The job record, revocation,
    /// audit and the trust report follow these sources.
    /// Refusals carry their audit reason.
    fn check(
        &self,
        purpose: &str,
        sources: &[String],
    ) -> std::result::Result<(), (&'static str, Error)> {
        if let Some(p) = &self.purpose {
            if p != purpose {
                return Err((
                    "purpose_mismatch",
                    forbidden(format!(
                        "the request's purpose {purpose:?} is not the one the program declares, {p:?}"
                    )),
                ));
            }
        }
        let mut seen = std::collections::BTreeSet::new();
        if let Some(a) = sources.iter().find(|a| !seen.insert(a.as_str())) {
            return Err((
                "duplicate_source",
                forbidden(format!("asset {a} is listed as a source more than once")),
            ));
        }
        if let Some(a) = self.assets.iter().find(|a| !sources.contains(a)) {
            return Err((
                "unlisted_source",
                forbidden(format!(
                    "the program reads asset {a}, which the job does not list as a source"
                )),
            ));
        }
        if let Some(a) = sources.iter().find(|a| !self.assets.contains(*a)) {
            let why = if self.assets.is_empty() {
                "the program binds no input to a registered asset, so the job lists no source"
            } else {
                "the program reads no input from it"
            };
            return Err((
                "undeclared_source",
                forbidden(format!("asset {a} is listed as a source, but {why}")),
            ));
        }
        Ok(())
    }
}

struct JobRow {
    id: String,
    organization: String,
    project: String,
    plan: String,
    spec_id: String,
    program_id: String,
    purpose: String,
    sources: Vec<String>,
    requested_output: String,
    scheme: String,
    backend: String,
    profile: String,
    state: JobState,
    evaluator: Option<String>,
    grant: Option<JobGrant>,
    receipt: Option<Value>,
    evidence: Option<Value>,
    error: Option<String>,
    initiated_by: String,
    created_at: SystemTime,
    estimated_gates: u64,
    estimated_ms: Option<u64>,
}

fn job_row(c: &mut impl GenericClient, id: &str, lock: bool) -> Result<Option<JobRow>> {
    let q = format!(
        "SELECT id, organization_id, project_id, plan_id, spec_id, program_id, purpose, source_assets,
                requested_output, scheme, backend, profile, state, evaluator_id, job_grant, receipt,
                evidence, error, initiated_by, created_at, estimated_gates, estimated_ms
           FROM jobs WHERE id = $1 {}",
        if lock { "FOR UPDATE" } else { "" }
    );
    let Some(r) = c.query_opt(&q, &[&id]).map_err(db_err)? else {
        return Ok(None);
    };
    Ok(Some(JobRow {
        id: r.get(0),
        organization: r.get(1),
        project: r.get(2),
        plan: r.get(3),
        spec_id: r.get(4),
        program_id: r.get(5),
        purpose: r.get(6),
        sources: serde_json::from_value(r.get(7)).unwrap_or_default(),
        requested_output: r.get(8),
        scheme: r.get(9),
        backend: r.get(10),
        profile: r.get(11),
        state: JobState::parse(r.get(12))?,
        evaluator: r.get(13),
        grant: r
            .get::<_, Option<Value>>(14)
            .and_then(|v| serde_json::from_value(v).ok()),
        receipt: r.get(15),
        evidence: r.get(16),
        error: r.get(17),
        initiated_by: r.get(18),
        created_at: r.get(19),
        estimated_gates: r.get::<_, i64>(20).max(0) as u64,
        estimated_ms: r.get::<_, Option<i64>>(21).map(|v| v.max(0) as u64),
    }))
}

/// Whether `p` may see the job: its organization's members, and the
/// owners of its source assets.
fn job_visible(c: &mut impl GenericClient, ctx: &Ctx, j: &JobRow) -> Result<()> {
    if ctx.principal.member_of(&j.organization) {
        return Ok(());
    }
    if matches!(ctx.principal.service_kind(), Some(ServiceKind::Evaluator))
        && j.evaluator.as_deref() == Some(ctx.actor())
    {
        return Ok(());
    }
    let orgs: Vec<String> = ctx.principal.organizations().into_iter().collect();
    let owns = c
        .query_opt(
            "SELECT 1 FROM assets WHERE id = ANY($1) AND organization_id = ANY($2) LIMIT 1",
            &[&j.sources, &orgs],
        )
        .map_err(db_err)?;
    if owns.is_some() {
        Ok(())
    } else {
        Err(not_found("job", &j.id))
    }
}

/// How `actor` appears to a viewer outside the submitting organization:
/// itself when it is the viewer's own or a platform service (evaluators,
/// the control plane, the scheduler), otherwise only its organization and
/// kind (`modelco/user`, `modelco/service`).
fn actor_label(c: &mut impl GenericClient, ctx: &Ctx, actor: &str) -> Result<String> {
    let owner = c
        .query_opt(
            "SELECT organization_id, 'user' FROM users WHERE id = $1
             UNION ALL
             SELECT organization_id, 'service' FROM service_accounts WHERE id = $1
             LIMIT 1",
            &[&actor],
        )
        .map_err(db_err)?
        .map(|r| (r.get::<_, Option<String>>(0), r.get::<_, String>(1)));
    Ok(match owner {
        Some((Some(org), kind)) if org != PLATFORM_ORG && !ctx.principal.member_of(&org) => {
            format!("{org}/{kind}")
        }
        // A platform principal, the viewer's own, or not a principal (the
        // control plane itself, an operator's recovery).
        _ => actor.to_owned(),
    })
}

/// How long one round of deliveries may take before it leaves the rest to
/// the next one (a send under way is finished, 30 s at most): the other
/// background work waits meanwhile.
const DELIVERY_ROUND: std::time::Duration = std::time::Duration::from_secs(30);
/// A recipient whose failure took this long hangs, and gets no further
/// message in the round.
const SILENT_AFTER: std::time::Duration = std::time::Duration::from_secs(3);

impl Control {
    fn catalog(&self, c: &mut impl GenericClient) -> Result<BackendCatalog> {
        let backends: Vec<String> = c
            .query(
                // What the deployment offers (a draining or briefly silent
                // evaluator does not change which plans are possible;
                // scheduling checks health).
                "SELECT DISTINCT jsonb_array_elements_text(backends) FROM evaluators",
                &[],
            )
            .map_err(db_err)?
            .iter()
            .map(|r| r.get(0))
            .collect();
        let has = |b: &str| backends.iter().any(|x| x == b);
        Ok(BackendCatalog {
            ckks: has("openfhe"),
            // The control plane never plans research backends.
            tfhe: false,
            openfhe_exact: has("openfhe-exact"),
            bgv: has("openfhe"),
            verified_execution: has("vfhe"),
        })
    }

    // --- plans ------------------------------------------------------------------

    /// Checks a plan (one just made, or one loaded from the database) for
    /// its program. In production also against the control plane's own
    /// floor, never the context the plan declares about itself: the
    /// compiler's facts for the program, production backends only (never a
    /// research one), production attestation only, and at least the
    /// standard profile.
    pub fn verify_stored_plan(
        &self,
        program: &Program,
        plan: &ConfidentialExecutionPlan,
    ) -> Result<()> {
        if !self.env.is_production() {
            return verify_plan(program, plan);
        }
        verify_plan_with(
            program,
            plan,
            &PlanFloor {
                facts: Some(facts(program)?),
                catalog: Some(accepted_catalog()),
                ..PlanFloor::production(Profile::Standard)
            },
        )
    }

    pub fn create_plan(&self, ctx: &Ctx, r: CreatePlan) -> Result<Value> {
        if r.program.len() > 4 << 20 {
            return Err(bad("program too large"));
        }
        // Authorized before any parsing or compiling: a caller outside the
        // project costs no compilation.
        let mut c = self.db.conn()?;
        let project = project_visible(&mut *c, &ctx.principal, &r.project)?;
        let orgs = project_role_orgs(
            &ctx.principal,
            &project,
            &[Role::MlDeveloper, Role::OrganizationAdmin],
        );
        let Some(org) = orgs.first().cloned() else {
            return Err(forbidden(
                "planning needs ml_developer in a project member organization",
            ));
        };
        drop(c);
        let program = encompute_ir::parse(&r.program)?;
        let compiled = compile_program(&program)?;
        let ids = Ids::of(&program, &compiled);
        let target = compiled.target_backend();
        let spec = execution_spec(&ids, &compiled, target);
        let mut c = self.db.conn()?;
        let key_broker = c
            .query_opt(
                "SELECT 1 FROM service_accounts WHERE kind = 'keybroker' AND status = 'active' LIMIT 1",
                &[],
            )
            .map_err(db_err)?
            .is_some();
        let pctx = PlanningContext {
            profile: Profile::Standard,
            catalog: self.catalog(&mut *c)?,
            infrastructure: Infrastructure {
                tees: vec![],
                key_broker,
                host_cloud: true,
                host_region: None,
            },
            preferences: Preferences::default(),
            facts: facts(&program)?,
            training: None,
        };
        drop(c);
        let plan = match plan_or_fail(&program, &pctx) {
            Ok(p) => p,
            Err(e) => {
                self.metrics.inc("encompute_plans_failed_total", "planning");
                self.audit_denied(
                    ctx.draft("plan.failed", "project", &r.project, Outcome::Failed)
                        .org(&org)
                        .project(&r.project)
                        .r#ref("program", ids.program_id.clone()),
                );
                return Err(e);
            }
        };
        self.verify_stored_plan(&program, &plan)?;
        let plan_id = plan.id()?.to_string();
        let (backend, backend_version) = target.label();
        let doc = PlanDoc {
            plan_id: plan_id.clone(),
            plan,
            scheme: compiled.scheme().into(),
            backend: backend.into(),
            backend_version: backend_version.into(),
            profile: job_profile(&compiled),
            proof_required: compiled.proof_required(),
            estimated_gates: estimated_gates(&compiled),
        };
        let id = new_id("pln");
        self.db.tx(|t| {
            revalidate(t, &ctx.principal, &Authority::principal().project(&r.project))?;
            t.execute(
                "INSERT INTO plans (id, organization_id, project_id, program_id, spec_id, program, document, created_by)
                 VALUES ($1, $2, $3, $4, $5, $6, $7, $8)",
                &[
                    &id,
                    &org,
                    &r.project,
                    &ids.program_id,
                    &spec.id().hex(),
                    &program.to_string(),
                    &serde_json::to_value(&doc).expect("serializable"),
                    &ctx.actor(),
                ],
            )
            .map_err(db_err)?;
            audit::append(
                t,
                &self.signer,
                ctx.draft("plan.created", "plan", &id, Outcome::Succeeded)
                    .org(&org)
                    .project(&r.project)
                    .r#ref("plan_id", plan_id.clone())
                    .r#ref("program", ids.program_id.clone())
                    .r#ref("spec", spec.id().hex()),
            )?;
            Ok(())
        })?;
        Ok(json!({
            "id": id, "project": r.project, "organization": org, "plan_id": plan_id,
            "program_id": ids.program_id, "spec_id": spec.id().hex(),
            "scheme": doc.scheme, "backend": doc.backend, "profile": doc.profile,
            "mechanisms": doc.plan.selected_mechanisms,
            "estimated_gates": doc.estimated_gates,
            "estimated_single_core_ms": doc.estimated_gates.saturating_mul(GATE_MS),
        }))
    }

    /// The program, compiled spec and plan document of a stored plan.
    fn load_plan(
        &self,
        c: &mut impl GenericClient,
        plan: &str,
    ) -> Result<(Program, CompiledProgram, ExecutionSpec, PlanDocView)> {
        let r = c
            .query_opt(
                "SELECT program, document FROM plans WHERE id = $1",
                &[&plan],
            )
            .map_err(db_err)?
            .ok_or_else(|| not_found("plan", plan))?;
        let program = encompute_ir::parse(r.get(0))?;
        let compiled = compile_program(&program)?;
        let spec = execution_spec(
            &Ids::of(&program, &compiled),
            &compiled,
            compiled.target_backend(),
        );
        let doc: PlanDoc = serde_json::from_value(r.get(1)).map_err(db_err)?;
        Ok((program, compiled, spec, PlanDocView { doc }))
    }

    // --- jobs -------------------------------------------------------------------

    /// Records a state transition (validated) in the caller's transaction.
    pub fn transition_in(
        &self,
        t: &mut Transaction<'_>,
        actor: &str,
        _request: &str,
        job: &str,
        to: JobState,
        reason: Option<&str>,
    ) -> Result<()> {
        let r = t
            .query_one("SELECT state FROM jobs WHERE id = $1 FOR UPDATE", &[&job])
            .map_err(db_err)?;
        let from = JobState::parse(r.get(0))?;
        if !from.can_go_to(to) {
            return Err(conflict(format!(
                "job {job} cannot go from {} to {}",
                from.as_str(),
                to.as_str()
            )));
        }
        let seq: i32 = t
            .query_one(
                "SELECT count(*)::int + 1 FROM job_transitions WHERE job_id = $1",
                &[&job],
            )
            .map_err(db_err)?
            .get(0);
        t.execute(
            "INSERT INTO job_transitions (job_id, seq, from_state, to_state, actor, reason)
             VALUES ($1, $2, $3, $4, $5, $6)",
            &[&job, &seq, &from.as_str(), &to.as_str(), &actor, &reason],
        )
        .map_err(db_err)?;
        t.execute(
            "UPDATE jobs SET state = $2, updated_at = now(), error = COALESCE($3, error) WHERE id = $1",
            &[&job, &to.as_str(), &(if to == JobState::Failed { reason } else { None })],
        )
        .map_err(db_err)?;
        self.metrics.inc("encompute_jobs_total", to.as_str());
        Ok(())
    }

    /// Submits a job. `idempotency_key` makes retries safe: the same key
    /// and request return the same job; the same key with another request
    /// is a conflict. Nothing security-sensitive happens twice.
    pub fn submit_job(
        &self,
        ctx: &Ctx,
        r: SubmitJob,
        idempotency_key: &str,
        request_digest: &str,
    ) -> Result<(Value, bool)> {
        check_name("Idempotency-Key", idempotency_key)?;
        check_name("purpose", &r.purpose)?;
        check_name("requested_output", &r.requested_output)?;
        for attempt in 0..3 {
            match self.submit_once(ctx, &r, idempotency_key, request_digest) {
                Err(e) if e.code == Code::Remote && e.message.contains("unique") && attempt < 2 => {
                    continue
                }
                other => {
                    if let Ok((ref v, true)) = other {
                        let id = v["id"].as_str().unwrap_or_default().to_owned();
                        let _ = self.schedule_job(&id);
                        return Ok((self.job_view(ctx, &id)?, true));
                    }
                    return other;
                }
            }
        }
        Err(conflict("concurrent submissions with this Idempotency-Key"))
    }

    fn submit_once(
        &self,
        ctx: &Ctx,
        r: &SubmitJob,
        key: &str,
        digest: &str,
    ) -> Result<(Value, bool)> {
        let denied = std::cell::RefCell::new(None);
        let out = self.db.tx(|t| {
            // The caller's account, roles and project membership, locked and
            // re-read in this transaction before anything is read for the job.
            revalidate(t, &ctx.principal, &Authority::principal().project(&r.project))?;
            let project = project_visible(t, &ctx.principal, &r.project)?;
            let orgs = project_role_orgs(&ctx.principal, &project, &[Role::MlDeveloper]);
            let Some(org) = orgs.first().cloned() else {
                return Err(forbidden("submitting a job needs ml_developer in a project member organization"));
            };
            if let Some(row) = t
                .query_opt(
                    "SELECT id, request_digest FROM jobs WHERE organization_id = $1 AND idempotency_key = $2",
                    &[&org, &key],
                )
                .map_err(db_err)?
            {
                let (id, d): (String, String) = (row.get(0), row.get(1));
                if d != digest {
                    return Err(conflict("this Idempotency-Key was used for a different request"));
                }
                return Ok((json!({"id": id}), false));
            }
            let plan = t
                .query_opt(
                    "SELECT spec_id, program_id, document, program FROM plans WHERE id = $1 AND project_id = $2",
                    &[&r.plan, &r.project],
                )
                .map_err(db_err)?
                .ok_or_else(|| not_found("plan", &r.plan))?;
            let doc: PlanDoc = serde_json::from_value(plan.get(2)).map_err(db_err)?;
            // What the job is for, and which registered assets it reads, are
            // the program's declarations (bound into its program and spec
            // IDs), never only the request's word.
            let program = encompute_ir::parse(plan.get::<_, &str>(3))?;
            let binding = SourceBinding::of(t, &program)?;
            // A listed asset the program does not bind is refused below;
            // one the caller cannot see is not found, as anywhere else (the
            // refusal never tells an unknown ID from a hidden one).
            for a in r.source_assets.iter().filter(|a| !binding.assets.contains(*a)) {
                asset_visible(t, &ctx.principal, a)?;
            }
            if let Err((why, e)) = binding.check(&r.purpose, &r.source_assets) {
                *denied.borrow_mut() = Some(("plan", r.plan.clone(), org.clone(), why));
                return Err(e);
            }
            // From here on the sources are the derived set (equal to the
            // request's list, which only confirms it).
            let sources = binding.sources();
            if let Some(pol) = &r.policy {
                let ok = t
                    .query_opt(
                        "SELECT 1 FROM policies WHERE id = $1 AND project_id = $2 AND status = 'approved'",
                        &[pol, &r.project],
                    )
                    .map_err(db_err)?;
                if ok.is_none() {
                    return Err(not_found("approved policy", pol));
                }
            }
            let mut needs_approval = std::collections::BTreeSet::new();
            // Lock the source assets and the approvals covering them (shared)
            // until this transaction ends: a concurrent revocation or
            // withdrawal either commits first (and is seen here) or waits,
            // then finds this job and fails it.
            let mut authority = Authority::principal().project(&r.project).assets(&sources);
            if !sources.is_empty() {
                // (a job over no registered asset has no approvals to lock)
                authority = authority.approvals(&r.project, &r.purpose, &org);
            }
            revalidate(t, &ctx.principal, &authority)?;
            for a in &sources {
                let asset = asset_visible(t, &ctx.principal, a)?;
                if asset.status == "revoked" {
                    *denied.borrow_mut() = Some(("asset", a.clone(), org.clone(), "revoked"));
                    return Err(conflict(format!("asset {a} is revoked")));
                }
                if asset.organization != org {
                    // Another organization's approval is for a purpose: the
                    // program must declare which.
                    if binding.purpose.is_none() {
                        *denied.borrow_mut() = Some(("asset", a.clone(), org.clone(), "no_declared_purpose"));
                        return Err(forbidden(format!(
                            "asset {a} belongs to {}: a program using it declares its purpose \
                             (`purpose \"...\"` on its `program` line)",
                            asset.organization
                        )));
                    }
                    // ...and reads it by its registered ID: another
                    // organization's approval never covers a source the
                    // program does not declare.
                    if !binding.assets.contains(a) {
                        *denied.borrow_mut() = Some(("asset", a.clone(), org.clone(), "undeclared_source"));
                        return Err(forbidden(format!(
                            "asset {a} belongs to {}: a program using it binds an input to it \
                             (`asset \"{a}\" ...` and `input ... asset \"{a}\"`)",
                            asset.organization
                        )));
                    }
                    // Approved for this project and purpose while the
                    // submitting organization was a member.
                    let approved = t
                        .query_opt(
                            "SELECT 1 FROM asset_approval_members
                              WHERE asset_id = $1 AND project_id = $2 AND purpose = $3 AND organization_id = $4",
                            &[a, &r.project, &r.purpose, &org],
                        )
                        .map_err(db_err)?;
                    if approved.is_none() {
                        *denied.borrow_mut() = Some(("asset", a.clone(), org.clone(), "not_approved"));
                        return Err(forbidden(format!(
                            "asset {a} is not approved by its owner for this project and purpose {:?}",
                            r.purpose
                        )));
                    }
                    if asset.policy["require_job_approval"] == json!(true) {
                        needs_approval.insert(asset.organization.clone());
                    }
                }
            }
            let id = new_id("job");
            t.execute(
                "INSERT INTO jobs (id, organization_id, project_id, plan_id, spec_id, program_id, policy_id, purpose,
                     source_assets, requested_output, scheme, backend, profile, state, initiated_by,
                     idempotency_key, request_digest, estimated_gates)
                 VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, 'created', $14, $15, $16, $17)",
                &[
                    &id,
                    &org,
                    &r.project,
                    &r.plan,
                    &plan.get::<_, String>(0),
                    &plan.get::<_, String>(1),
                    &r.policy,
                    &r.purpose,
                    &json!(sources),
                    &r.requested_output,
                    &doc.scheme,
                    &doc.backend,
                    &doc.profile,
                    &ctx.actor(),
                    &key,
                    &digest,
                    &(doc.estimated_gates.min(i64::MAX as u64) as i64),
                ],
            )
            .map_err(|e| {
                if e.code() == Some(&postgres::error::SqlState::UNIQUE_VIOLATION) {
                    Error::new(Code::Remote, "unique idempotency key race")
                } else {
                    db_err(e)
                }
            })?;
            let a = ctx.actor();
            self.transition_in(t, a, &ctx.request_id, &id, JobState::Planning, None)?;
            self.transition_in(t, a, &ctx.request_id, &id, JobState::Planned, None)?;
            let next = if needs_approval.is_empty() {
                JobState::Authorized
            } else {
                JobState::WaitingForApproval
            };
            self.transition_in(t, a, &ctx.request_id, &id, next, None)?;
            audit::append(
                t,
                &self.signer,
                ctx.draft("job.created", "job", &id, Outcome::Succeeded)
                    .org(&org)
                    .project(&r.project)
                    .r#ref("plan", r.plan.clone())
                    .r#ref("plan_id", doc.plan_id.clone())
                    .r#ref("spec", plan.get::<_, String>(0))
                    .r#ref("state", next.as_str()),
            )?;
            Ok((json!({"id": id}), true))
        });
        if let (Err(_), Some((rtype, rid, org, why))) = (&out, denied.into_inner()) {
            self.metrics.inc("encompute_key_release_denied_total", why);
            self.audit_denied(
                ctx.draft("job.denied", rtype, &rid, Outcome::Denied)
                    .org(&org)
                    .project(&r.project)
                    .r#ref("reason", why),
            );
        }
        out
    }

    pub fn job_view(&self, ctx: &Ctx, id: &str) -> Result<Value> {
        let mut c = self.db.conn()?;
        let j = job_row(&mut *c, id, false)?.ok_or_else(|| not_found("job", id))?;
        job_visible(&mut *c, ctx, &j)?;
        // The evaluator's URL and receipt key, like the grant, go only to
        // the submitting organization (the one that runs the job).
        let submitter = ctx.principal.member_of(&j.organization);
        let (url, receipt_key, parallel): (Option<String>, Option<String>, Option<i32>) =
            match &j.evaluator {
                Some(e) if submitter => c
                    .query_opt(
                        "SELECT url, receipt_key, max_parallel_gates FROM evaluators WHERE id = $1",
                        &[e],
                    )
                    .map_err(db_err)?
                    .map_or((None, None, None), |r| {
                        (Some(r.get(0)), Some(r.get(1)), r.get(2))
                    }),
                _ => (None, None, None),
            };
        // Who acted is the submitting organization's own business: other
        // viewers (its source assets' owners) see the actor's organization
        // and kind, never another organization's user or account IDs.
        let mut labels = std::collections::BTreeMap::new();
        let mut label = |c: &mut postgres::Client, actor: String| -> Result<String> {
            if submitter {
                return Ok(actor);
            }
            if let Some(l) = labels.get(&actor) {
                return Ok(String::clone(l));
            }
            let l = actor_label(c, ctx, &actor)?;
            labels.insert(actor, l.clone());
            Ok(l)
        };
        let rows = c
            .query(
                "SELECT from_state, to_state, actor, COALESCE(reason, '') FROM job_transitions WHERE job_id = $1 ORDER BY seq",
                &[&id],
            )
            .map_err(db_err)?;
        let mut transitions = vec![];
        for r in &rows {
            let mut t: std::collections::BTreeMap<String, String> =
                [("from", 0), ("to", 1), ("actor", 2), ("reason", 3)]
                    .into_iter()
                    .map(|(k, i)| (k.to_owned(), r.get::<_, String>(i)))
                    .collect();
            let actor = t.remove("actor").unwrap_or_default();
            t.insert("actor".into(), label(&mut c, actor)?);
            transitions.push(t);
        }
        let initiated_by = label(&mut c, j.initiated_by.clone())?;
        // The grant goes only to the submitting organization.
        let grant = if submitter { j.grant.clone() } else { None };
        let v = JobView {
            id: j.id,
            organization: j.organization,
            project: j.project,
            plan: j.plan,
            spec_id: j.spec_id,
            program_id: j.program_id,
            purpose: j.purpose,
            source_assets: j.sources,
            requested_output: j.requested_output,
            scheme: j.scheme,
            backend: j.backend,
            profile: j.profile,
            state: j.state,
            evaluator: j.evaluator,
            evaluator_url: url,
            evaluator_receipt_key: receipt_key,
            grant,
            error: j.error,
            initiated_by,
            transitions,
            estimated_gates: j.estimated_gates,
            estimated_ms: j.estimated_ms,
            evaluator_parallel_gates: parallel.map(|p| p.max(1) as u32),
        };
        Ok(serde_json::to_value(v).expect("serializable"))
    }

    pub fn list_jobs(&self, ctx: &Ctx, project: Option<&str>) -> Result<Value> {
        let orgs: Vec<String> = ctx.principal.organizations().into_iter().collect();
        let mut c = self.db.conn()?;
        let rows = c
            .query(
                "SELECT id, project_id, state, backend, created_at FROM jobs
                  WHERE organization_id = ANY($1) AND ($2::text IS NULL OR project_id = $2)
                  ORDER BY created_at DESC LIMIT 200",
                &[&orgs, &project],
            )
            .map_err(db_err)?;
        Ok(Value::Array(
            rows.iter()
                .map(|r| {
                    json!({"id": r.get::<_, String>(0), "project": r.get::<_, String>(1),
                           "state": r.get::<_, String>(2), "backend": r.get::<_, String>(3)})
                })
                .collect(),
        ))
    }

    pub fn cancel_job(&self, ctx: &Ctx, id: &str) -> Result<Value> {
        self.db
            .tx(|t| {
                revalidate(t, &ctx.principal, &Authority::principal().job_lock(id))?;
                let j = job_row(t, id, true)?.ok_or_else(|| not_found("job", id))?;
                if !ctx.principal.member_of(&j.organization) {
                    return Err(not_found("job", id));
                }
                require(
                    &ctx.principal,
                    &j.organization,
                    &[
                        Role::MlDeveloper,
                        Role::OrganizationAdmin,
                        Role::SecurityAdmin,
                    ],
                    "cancelling a job",
                )?;
                self.transition_in(
                    t,
                    ctx.actor(),
                    &ctx.request_id,
                    id,
                    JobState::Cancelled,
                    Some("cancelled"),
                )?;
                audit::append(
                    t,
                    &self.signer,
                    ctx.draft("job.cancelled", "job", id, Outcome::Succeeded)
                        .org(&j.organization)
                        .project(&j.project),
                )?;
                Ok((
                    json!({"id": id, "state": "cancelled"}),
                    Negatives {
                        ended_jobs: vec![id.to_owned()],
                        ..Negatives::default()
                    },
                ))
            })
            .and_then(|(v, neg)| {
                // Anchored before acknowledging, from what this call wrote:
                // a restored database cannot bring the job back.
                self.anchor_negatives(&neg)?;
                Ok(v)
            })
    }

    /// An owner approves a job that uses its asset (assets whose policy
    /// sets `require_job_approval`).
    pub fn approve_job(&self, ctx: &Ctx, id: &str) -> Result<Value> {
        let out = self.db.tx(|t| {
            revalidate(t, &ctx.principal, &Authority::principal().job_lock(id))?;
            let j = job_row(t, id, true)?.ok_or_else(|| not_found("job", id))?;
            job_visible(t, ctx, &j)?;
            if j.state != JobState::WaitingForApproval {
                return Err(conflict(format!("job {id} is {}, not waiting for approval", j.state.as_str())));
            }
            let required: Vec<String> = t
                .query(
                    "SELECT DISTINCT organization_id FROM assets
                      WHERE id = ANY($1) AND organization_id <> $2 AND policy->>'require_job_approval' = 'true'",
                    &[&j.sources, &j.organization],
                )
                .map_err(db_err)?
                .iter()
                .map(|r| r.get(0))
                .collect();
            // An owner's consent is a person's, in the owning organization
            // itself: never a service account (an automation key), nor a
            // user homed elsewhere who holds a role there.
            if !matches!(ctx.principal.kind, PrincipalKind::User { .. }) {
                return Err(forbidden("jobs are approved by people (the assets' owners), not services"));
            }
            let mine: Vec<&String> = required
                .iter()
                .filter(|o| ctx.principal.organization.as_deref() == Some(o.as_str()))
                .filter(|o| ctx.principal.any_role(o, &[Role::DataOwner, Role::ModelOwner, Role::OrganizationAdmin]))
                .collect();
            if mine.is_empty() {
                return Err(forbidden("only the owners of this job's assets approve it"));
            }
            for o in &mine {
                t.execute(
                    "INSERT INTO job_approvals (job_id, organization_id, approved_by) VALUES ($1, $2, $3) ON CONFLICT DO NOTHING",
                    &[&id, o, &ctx.actor()],
                )
                .map_err(db_err)?;
                audit::append(t, &self.signer, ctx.draft("job.approved", "job", id, Outcome::Succeeded).org(o).project(&j.project))?;
            }
            let approved: i64 = t
                .query_one(
                    "SELECT count(*) FROM job_approvals WHERE job_id = $1 AND organization_id = ANY($2)",
                    &[&id, &required],
                )
                .map_err(db_err)?
                .get(0);
            if approved as usize == required.len() {
                self.transition_in(t, ctx.actor(), &ctx.request_id, id, JobState::Authorized, None)?;
                audit::append(t, &self.signer, ctx.draft("job.authorized", "job", id, Outcome::Succeeded).org(&j.organization).project(&j.project))?;
            }
            Ok(())
        });
        out?;
        let _ = self.schedule_job(id);
        self.job_view(ctx, id)
    }

    // --- scheduling ---------------------------------------------------------------

    /// Places authorized jobs on compatible, ready evaluators.
    pub fn schedule_pending(&self) -> Result<()> {
        let ids: Vec<String> = self
            .db
            .conn()?
            .query(
                "SELECT id FROM jobs WHERE state = 'authorized' ORDER BY created_at LIMIT 100",
                &[],
            )
            .map_err(db_err)?
            .iter()
            .map(|r| r.get(0))
            .collect();
        for id in ids {
            self.schedule_job(&id)?;
        }
        Ok(())
    }

    /// Schedules one authorized job: only an evaluator that registered the
    /// job's backend and parameter profile, is ready, heard from recently,
    /// and has capacity. Among those, the one with the lowest estimated
    /// completion time ([`estimated_ms`]: its queued and running work plus
    /// this job, over its advertised parallelism); ties go to the lowest
    /// evaluator ID. Returns whether it was placed.
    pub fn schedule_job(&self, id: &str) -> Result<bool> {
        self.db.tx(|t| {
            let Some(j) = job_row(t, id, true)? else { return Ok(false) };
            if j.state != JobState::Authorized {
                return Ok(false);
            }
            // Hard constraints first (backend, profile, health, freshness,
            // capacity); cost only orders what is left.
            let candidates = t
                .query(
                    "SELECT e.id, e.capacity,
                            (SELECT count(*) FROM jobs x WHERE x.evaluator_id = e.id AND x.state IN ('queued', 'running', 'verifying')),
                            (SELECT COALESCE(sum(GREATEST(x.estimated_gates, 1)), 0)::bigint FROM jobs x
                              WHERE x.evaluator_id = e.id AND x.state IN ('queued', 'running')),
                            e.logical_cores, e.max_parallel_gates
                       FROM evaluators e
                      WHERE e.status = 'ready'
                        AND e.backends ? $1 AND e.profiles ? $2
                        AND e.last_heartbeat > now() - make_interval(secs => $3)
                      ORDER BY e.id",
                    &[&j.backend, &j.profile, &(HEARTBEAT_TIMEOUT_SECS as f64)],
                )
                .map_err(db_err)?;
            let Some((estimate, evaluator)) = candidates
                .iter()
                .filter(|r| r.get::<_, i64>(2) < r.get::<_, i32>(1) as i64)
                .map(|r| {
                    let est = estimated_ms(
                        r.get::<_, i64>(3).max(0) as u64,
                        j.estimated_gates,
                        r.get(4),
                        r.get(5),
                    );
                    (est, r.get::<_, String>(0))
                })
                .min()
            else {
                return Ok(false);
            };
            let t0 = now();
            let mut g = JobGrant {
                version: JOB_GRANT_VERSION,
                job_id: j.id.clone(),
                organization: j.organization.clone(),
                project: j.project.clone(),
                plan_id: j.plan.clone(),
                spec_id: j.spec_id.clone(),
                program_id: j.program_id.clone(),
                evaluator: evaluator.clone(),
                backend: j.backend.clone(),
                profile: j.profile.clone(),
                issued_at: t0,
                expires_at: t0 + JOB_GRANT_TTL_SECS,
                issuer: self.service_id.clone(),
                issuer_public_key: self.signer.public_key_hex(),
                signature: String::new(),
            };
            g.signature = self.signer.sign(JOB_GRANT, &g.unsigned())?;
            t.execute(
                "UPDATE jobs SET evaluator_id = $2, job_grant = $3, estimated_ms = $4 WHERE id = $1",
                &[
                    &id,
                    &evaluator,
                    &serde_json::to_value(&g).expect("serializable"),
                    &(estimate.min(i64::MAX as u64) as i64),
                ],
            )
            .map_err(db_err)?;
            self.transition_in(t, &self.service_id, "scheduler", id, JobState::Queued, None)?;
            audit::append(
                t,
                &self.signer,
                audit::AuditDraft::new(&self.service_id, "scheduler", "job.scheduled", "job", id, Outcome::Succeeded)
                    .org(&j.organization)
                    .project(&j.project)
                    .r#ref("evaluator", evaluator.clone())
                    .r#ref("profile", j.profile.clone())
                    .r#ref("estimated_gates", j.estimated_gates.to_string())
                    .r#ref("estimated_ms", estimate.to_string()),
            )?;
            Ok(true)
        })
    }

    /// The scheduled evaluator asks to start: allowed only if the job is
    /// still queued for it, its grant is valid, and no source asset was
    /// revoked. Never replays a started job.
    pub fn start_job(&self, ctx: &Ctx, id: &str) -> Result<Value> {
        if ctx.principal.service_kind() != Some(ServiceKind::Evaluator) {
            return Err(forbidden("only the scheduled evaluator starts a job"));
        }
        let r = self.db.tx(|t| {
            // The evaluator's account, then the job's source assets (shared),
            // before the job row: the order a revocation takes (asset, then
            // the jobs it fails). The status read below follows the locks.
            revalidate(
                t,
                &ctx.principal,
                &Authority::principal().job_sources(id).job_lock(id),
            )?;
            let j = job_row(t, id, true)?.ok_or_else(|| not_found("job", id))?;
            if j.evaluator.as_deref() != Some(ctx.actor()) {
                return Err(not_found("job", id));
            }
            if j.state != JobState::Queued {
                return Err(conflict(format!(
                    "job {id} is {}: it does not start (again)",
                    j.state.as_str()
                )));
            }
            let g = j.grant.clone().ok_or_else(|| conflict("no grant"))?;
            if now() > g.expires_at {
                return Err(conflict("the job's grant expired"));
            }
            let revoked: i64 = t
                .query_one(
                    "SELECT count(*) FROM assets WHERE id = ANY($1) AND status = 'revoked'",
                    &[&j.sources],
                )
                .map_err(db_err)?
                .get(0);
            if revoked > 0 {
                self.transition_in(
                    t,
                    ctx.actor(),
                    &ctx.request_id,
                    id,
                    JobState::Failed,
                    Some("a source asset was revoked"),
                )?;
                audit::append(
                    t,
                    &self.signer,
                    ctx.draft("job.failed", "job", id, Outcome::Failed)
                        .org(&j.organization)
                        .project(&j.project)
                        .r#ref("reason", "revoked_asset"),
                )?;
                return Ok(Err(conflict("a source asset was revoked")));
            }
            self.transition_in(t, ctx.actor(), &ctx.request_id, id, JobState::Running, None)?;
            audit::append(
                t,
                &self.signer,
                ctx.draft("job.started", "job", id, Outcome::Succeeded)
                    .org(&j.organization)
                    .project(&j.project)
                    .r#ref("evaluator", ctx.actor().to_owned()),
            )?;
            Ok(Ok(json!({"id": id, "state": "running", "grant": g})))
        })?;
        r
    }

    /// The evaluator's signed receipt for a job it ran (message or call).
    pub fn evaluator_completed(
        &self,
        principal: &crate::authn::Principal,
        evaluator: &str,
        request: &str,
        id: &str,
        receipt: &Value,
        eval_seconds: Option<f64>,
    ) -> Result<Value> {
        let out = self.db.tx(|t| {
            // The evaluator's account (as for the same report sent as a
            // message), then the job row, before the effect.
            revalidate(t, principal, &Authority::principal().job_lock(id))?;
            self.evaluator_completed_in(t, evaluator, request, id, receipt)
        })?;
        if let Some(s) = eval_seconds {
            self.metrics
                .observe("encompute_evaluation_duration_seconds", "all", s);
        }
        Ok(out)
    }

    fn evaluator_completed_in(
        &self,
        t: &mut Transaction<'_>,
        evaluator: &str,
        request: &str,
        id: &str,
        receipt: &Value,
    ) -> Result<Value> {
        let signed: SignedExecutionReceipt =
            serde_json::from_value(receipt.clone()).map_err(|e| bad(format!("receipt: {e}")))?;
        {
            let j = job_row(t, id, true)?.ok_or_else(|| not_found("job", id))?;
            if j.evaluator.as_deref() != Some(evaluator) {
                return Err(not_found("job", id));
            }
            let key: String = t
                .query_one(
                    "SELECT receipt_key FROM evaluators WHERE id = $1",
                    &[&evaluator],
                )
                .map_err(db_err)?
                .get(0);
            let ident = EvaluatorIdentity::from_public_key_hex(&key)?;
            signed.verify_signature(&ident)?;
            if signed.receipt.spec_id != j.spec_id || signed.receipt.program_id != j.program_id {
                return Err(Error::new(
                    Code::Receipt,
                    "the receipt is for another execution spec or program",
                ));
            }
            if let Some(prev) = &j.receipt {
                if prev != receipt {
                    return Err(conflict(
                        "the evaluator already reported another receipt for this job",
                    ));
                }
                return Ok(json!({"id": id, "state": j.state, "duplicate": true}));
            }
            t.execute(
                "UPDATE jobs SET receipt = $2 WHERE id = $1",
                &[&id, receipt],
            )
            .map_err(db_err)?;
            if j.state == JobState::Running {
                self.transition_in(t, evaluator, request, id, JobState::Verifying, None)?;
            }
            audit::append(
                t,
                &self.signer,
                audit::AuditDraft::new(
                    evaluator,
                    request,
                    "job.executed",
                    "job",
                    id,
                    Outcome::Succeeded,
                )
                .org(&j.organization)
                .project(&j.project)
                .r#ref("execution", signed.receipt.execution_id.clone()),
            )?;
            Ok(json!({"id": id, "state": "verifying"}))
        }
    }

    /// The client reports the receipt it received with its commitments to
    /// the exact bytes it sent and got; the control plane verifies every
    /// binding against the job's spec and the registered evaluator key.
    pub fn complete_job(&self, ctx: &Ctx, id: &str, r: CompleteJob) -> Result<Value> {
        let res = self.db.tx(|t| {
            revalidate(t, &ctx.principal, &Authority::principal().job_lock(id))?;
            let j = job_row(t, id, true)?.ok_or_else(|| not_found("job", id))?;
            if !ctx.principal.member_of(&j.organization) {
                return Err(not_found("job", id));
            }
            require(
                &ctx.principal,
                &j.organization,
                &[Role::MlDeveloper],
                "completing a job",
            )?;
            if !matches!(j.state, JobState::Running | JobState::Verifying) {
                if j.state == JobState::Succeeded && j.receipt.as_ref() == Some(&r.receipt) {
                    return Ok(Ok(
                        json!({"id": id, "state": "succeeded", "duplicate": true}),
                    ));
                }
                return Err(conflict(format!("job {id} is {}", j.state.as_str())));
            }
            let signed: SignedExecutionReceipt = serde_json::from_value(r.receipt.clone())
                .map_err(|e| bad(format!("receipt: {e}")))?;
            let evaluator = j
                .evaluator
                .clone()
                .ok_or_else(|| conflict("no evaluator"))?;
            let key: String = t
                .query_one(
                    "SELECT receipt_key FROM evaluators WHERE id = $1",
                    &[&evaluator],
                )
                .map_err(db_err)?
                .get(0);
            let (_, compiled, spec, doc) = self.load_plan(t, &j.plan)?;
            let transcript = transcript_for(&compiled, &spec).map(|x| x.id().hex());
            let ident = EvaluatorIdentity::from_public_key_hex(&key)?;
            let check = verify_receipt(
                &signed,
                &ExpectedExecution {
                    spec: &spec,
                    key_id: &r.key_id,
                    request_commitment: &r.request_commitment,
                    output_commitment: &r.output_commitment,
                    transcript_hash: transcript.as_deref(),
                    proof_expected: doc.doc.proof_required,
                    trusted_evaluator: &ident,
                },
            );
            let evaluator_receipt_differs = j.receipt.as_ref().is_some_and(|x| x != &r.receipt);
            let evidence = json!({
                "request_commitment": r.request_commitment,
                "output_commitment": r.output_commitment,
                "key_id": r.key_id,
            });
            match (check, evaluator_receipt_differs) {
                (Ok(_), false) => {
                    t.execute(
                        "UPDATE jobs SET receipt = $2, evidence = $3 WHERE id = $1",
                        &[&id, &r.receipt, &evidence],
                    )
                    .map_err(db_err)?;
                    if j.state == JobState::Running {
                        self.transition_in(
                            t,
                            ctx.actor(),
                            &ctx.request_id,
                            id,
                            JobState::Verifying,
                            None,
                        )?;
                    }
                    self.transition_in(
                        t,
                        ctx.actor(),
                        &ctx.request_id,
                        id,
                        JobState::Succeeded,
                        None,
                    )?;
                    audit::append(
                        t,
                        &self.signer,
                        ctx.draft("job.succeeded", "job", id, Outcome::Succeeded)
                            .org(&j.organization)
                            .project(&j.project)
                            .r#ref("evaluator", evaluator.clone())
                            .r#ref("execution", signed.receipt.execution_id.clone()),
                    )?;
                    let secs = SystemTime::now()
                        .duration_since(j.created_at)
                        .unwrap_or_default()
                        .as_secs_f64();
                    self.metrics
                        .observe("encompute_job_duration_seconds", &j.backend, secs);
                    Ok(Ok(json!({"id": id, "state": "succeeded"})))
                }
                (check, _) => {
                    let why = match check {
                        Err(e) => e.message,
                        Ok(_) => "the client's receipt differs from the one the evaluator reported"
                            .into(),
                    };
                    t.execute(
                        "UPDATE jobs SET evidence = $2 WHERE id = $1",
                        &[&id, &evidence],
                    )
                    .map_err(db_err)?;
                    self.transition_in(
                        t,
                        ctx.actor(),
                        &ctx.request_id,
                        id,
                        JobState::Failed,
                        Some(&why),
                    )?;
                    audit::append(
                        t,
                        &self.signer,
                        ctx.draft("trust.failed", "job", id, Outcome::Failed)
                            .org(&j.organization)
                            .project(&j.project),
                    )?;
                    Ok(Err(Error::new(Code::Receipt, why)))
                }
            }
        })?;
        if res.is_err() {
            self.metrics
                .inc("encompute_trust_failures_total", "receipt");
        }
        res
    }

    /// The trust report of a job, rebuilt from its signed evidence and the
    /// trusted keys every time: never a stored "trusted" flag.
    pub fn trust_report(&self, ctx: &Ctx, id: &str) -> Result<Value> {
        let mut c = self.db.conn()?;
        let j = job_row(&mut *c, id, false)?.ok_or_else(|| not_found("job", id))?;
        job_visible(&mut *c, ctx, &j)?;
        let mut checks = vec![];
        let mut ok = true;
        let mut check = |name: &str, r: Result<String>| match r {
            Ok(d) => checks.push(json!({"check": name, "status": "VERIFIED", "detail": d})),
            Err(e) => {
                ok = false;
                checks.push(json!({"check": name, "status": "FAILED", "detail": e.message}));
            }
        };
        let (program, compiled, spec, doc) = self.load_plan(&mut *c, &j.plan)?;
        check(
            "plan",
            self.verify_stored_plan(&program, &doc.doc.plan)
                .map(|_| format!("plan {} satisfies its requirements", doc.doc.plan_id)),
        );
        check(
            "execution spec",
            if spec.id().hex() == j.spec_id {
                Ok(spec.id().to_string())
            } else {
                Err(conflict(
                    "the job's spec ID does not match its plan's program",
                ))
            },
        );
        let grant = j.grant.clone();
        check(
            "job grant",
            match &grant {
                None => Err(conflict("the job was never scheduled")),
                Some(g) => (|| {
                    if g.issuer_public_key != self.signer.public_key_hex() {
                        return Err(forbidden("the grant was not issued by this control plane"));
                    }
                    verify_signed(&g.issuer_public_key, JOB_GRANT, &g.unsigned(), &g.signature)?;
                    if g.job_id != j.id
                        || g.spec_id != j.spec_id
                        || Some(&g.evaluator) != j.evaluator.as_ref()
                    {
                        return Err(conflict(
                            "the grant does not bind this job, spec and evaluator",
                        ));
                    }
                    Ok(format!("signed for evaluator {}", g.evaluator))
                })(),
            },
        );
        let receipt_status = match (&j.receipt, &j.evidence, &j.evaluator) {
            (Some(rv), Some(ev), Some(e)) => (|| {
                let signed: SignedExecutionReceipt =
                    serde_json::from_value(rv.clone()).map_err(|x| bad(x.to_string()))?;
                let key: String = c
                    .query_one("SELECT receipt_key FROM evaluators WHERE id = $1", &[e])
                    .map_err(db_err)?
                    .get(0);
                let ident = EvaluatorIdentity::from_public_key_hex(&key)?;
                let s = |k: &str| ev[k].as_str().unwrap_or_default().to_owned();
                let transcript = transcript_for(&compiled, &spec).map(|x| x.id().hex());
                verify_receipt(
                    &signed,
                    &ExpectedExecution {
                        spec: &spec,
                        key_id: &s("key_id"),
                        request_commitment: &s("request_commitment"),
                        output_commitment: &s("output_commitment"),
                        transcript_hash: transcript.as_deref(),
                        proof_expected: doc.doc.proof_required,
                        trusted_evaluator: &ident,
                    },
                )?;
                Ok(format!(
                    "signed by registered evaluator {e}; binds the request and response bytes"
                ))
            })(),
            _ => Err(conflict("no verified receipt yet")),
        };
        check("receipt", receipt_status);
        // The job's sources are the assets its program binds (derived at
        // submission); a recorded list that differs from the program's
        // bindings fails the report rather than being trusted.
        let derived = SourceBinding::of(&mut *c, &program)?.sources();
        let mut recorded = j.sources.clone();
        recorded.sort();
        let named = if derived.is_empty() {
            "none (the program binds no input to a registered asset)".to_owned()
        } else {
            derived.join(", ")
        };
        if recorded != derived {
            ok = false;
            checks.push(json!({"check": "source assets", "status": "FAILED",
                "detail": format!("the job records sources {:?}, but its program binds {named}", j.sources)}));
        } else {
            let revoked: Vec<String> = c
                .query(
                    "SELECT id FROM assets WHERE id = ANY($1) AND status = 'revoked'",
                    &[&derived],
                )
                .map_err(db_err)?
                .iter()
                .map(|r| r.get(0))
                .collect();
            let note = if revoked.is_empty() {
                "no source asset is revoked".to_owned()
            } else {
                format!("revoked since: {}", revoked.join(", "))
            };
            checks.push(json!({"check": "source assets",
                "status": if revoked.is_empty() { "VERIFIED" } else { "REVOKED" },
                "sources": derived,
                "detail": format!("the program's bound assets: {named}; {note}")}));
        }
        let verdict = if ok && j.state == JobState::Succeeded {
            "SATISFIED"
        } else {
            "NOT SATISFIED"
        };
        if verdict != "SATISFIED" && j.state == JobState::Succeeded {
            self.metrics.inc("encompute_trust_failures_total", "report");
            self.audit_denied(
                ctx.draft("trust.failed", "job", id, Outcome::Failed)
                    .org(&j.organization)
                    .project(&j.project),
            );
        }
        Ok(json!({
            "job": id, "state": j.state, "verdict": verdict,
            "scheme": j.scheme, "backend": j.backend, "profile": j.profile,
            "execution_proof": if doc.doc.proof_required { "REQUIRED" } else { "NOT PRESENT (a receipt is a signed claim, not a proof)" },
            "checks": checks,
        }))
    }

    // --- evaluators -----------------------------------------------------------------

    pub fn register_evaluator(&self, ctx: &Ctx, r: RegisterEvaluator) -> Result<Value> {
        if ctx.principal.service_kind() != Some(ServiceKind::Evaluator) || ctx.actor() != r.id {
            return Err(forbidden(
                "an evaluator registers itself, with its own service identity",
            ));
        }
        check_name("url", &r.url)?;
        EvaluatorIdentity::from_public_key_hex(&r.receipt_key)
            .map_err(|_| bad("receipt_key must be an Ed25519 public key"))?;
        if r.capacity <= 0 || r.capacity > 10_000 {
            return Err(bad("capacity must be 1-10000"));
        }
        if r.backends.iter().any(|b| b == "tfhe-rs") {
            return Err(Error::new(
                Code::InsecureConfiguration,
                "research backends are not scheduled by the control plane",
            ));
        }
        for b in r.backends.iter().chain(&r.profiles) {
            check_name("backend/profile", b)?;
        }
        // The machine profile is self-reported and only ever steers
        // placement; validated for sanity, not trusted.
        if let Some(m) = &r.cpu_model {
            check_name("cpu_model", m)?;
        }
        if let Some(p) = &r.benchmark_profile {
            check_name("benchmark_profile", p)?;
        }
        for (what, v) in [
            ("logical_cores", r.logical_cores),
            ("max_parallel_gates", r.max_parallel_gates),
        ] {
            if v.is_some_and(|n| !(1..=65_536).contains(&n)) {
                return Err(bad(format!("{what} must be 1-65536")));
            }
        }
        if r.memory_bytes.is_some_and(|n| n <= 0) {
            return Err(bad("memory_bytes must be positive"));
        }
        let out = self.db.tx(|t| {
            revalidate(t, &ctx.principal, &Authority::principal())?;
            let status: String = t.query_one(
                "INSERT INTO evaluators (id, service_account, url, receipt_key, backends, profiles, openfhe_version, capacity, status,
                                         cpu_model, logical_cores, memory_bytes, benchmark_profile, max_parallel_gates)
                 VALUES ($1, $1, $2, $3, $4, $5, $6, $7, 'ready', $8, $9, $10, $11, $12)
                 ON CONFLICT (id) DO UPDATE SET url = $2, receipt_key = $3, backends = $4, profiles = $5,
                     openfhe_version = $6, capacity = $7, last_heartbeat = now(),
                     -- An operator's drain holds across the evaluator's restarts.
                     status = CASE WHEN evaluators.status = 'draining' THEN 'draining' ELSE 'ready' END,
                     cpu_model = $8, logical_cores = $9, memory_bytes = $10, benchmark_profile = $11,
                     max_parallel_gates = $12
                 RETURNING status",
                &[
                    &r.id, &r.url, &r.receipt_key, &json!(r.backends), &json!(r.profiles), &r.openfhe_version, &r.capacity,
                    &r.cpu_model, &r.logical_cores, &r.memory_bytes, &r.benchmark_profile, &r.max_parallel_gates,
                ],
            )
            .map_err(|e| {
                if e.code() == Some(&postgres::error::SqlState::UNIQUE_VIOLATION) {
                    conflict("this receipt key belongs to another evaluator")
                } else {
                    db_err(e)
                }
            })?
            .get(0);
            // An evaluator registers when its process starts: a job it was
            // running and never reported died with the old process. It
            // fails now (never replayed) rather than staying "running"
            // forever behind the new process's heartbeats.
            let lost: Vec<(String, String)> = t
                .query(
                    "SELECT id, organization_id FROM jobs
                      WHERE evaluator_id = $1 AND state = 'running' AND receipt IS NULL
                      FOR UPDATE",
                    &[&r.id],
                )
                .map_err(db_err)?
                .iter()
                .map(|x| (x.get(0), x.get(1)))
                .collect();
            for (job, _) in &lost {
                self.transition_in(
                    t,
                    ctx.actor(),
                    &ctx.request_id,
                    job,
                    JobState::Failed,
                    Some("the evaluator restarted while running it; not replayed"),
                )?;
            }
            for (job, org) in &lost {
                audit::append(
                    t,
                    &self.signer,
                    ctx.draft("job.failed", "job", job, Outcome::Failed)
                        .org(org)
                        .r#ref("reason", "evaluator_restarted"),
                )?;
            }
            let mut d = ctx
                .draft("evaluator.registered", "evaluator", &r.id, Outcome::Succeeded)
                .org(PLATFORM_ORG)
                .r#ref("backends", r.backends.join("+"))
                .r#ref("profiles", r.profiles.join("+"))
                .r#ref("openfhe", r.openfhe_version.clone())
                // Which receipt key clients will be told to trust.
                .r#ref("receipt_key_sha256", sha256_hex(r.receipt_key.as_bytes()));
            if let Some(p) = &r.benchmark_profile {
                d = d.r#ref("benchmark_profile", p.clone());
            }
            audit::append(t, &self.signer, d)?;
            let neg = Negatives {
                ended_jobs: lost.iter().map(|(job, _)| job.clone()).collect(),
                ..Negatives::default()
            };
            Ok((json!({"id": r.id, "status": status, "control_public_key": self.signer.public_key_hex()}), neg))
        })?;
        // The jobs it failed are anchored before it is acknowledged.
        self.anchor_negatives(&out.1)?;
        Ok(out.0)
    }

    /// Heartbeat / status: the evaluator itself (ready, busy, draining,
    /// unhealthy) or a platform operator (draining, ready).
    pub fn evaluator_status(&self, ctx: &Ctx, id: &str, r: EvaluatorStatus) -> Result<Value> {
        self.db.tx(|t| {
            revalidate(t, &ctx.principal, &Authority::principal())?;
            self.evaluator_status_in(t, ctx, id, &r)
        })
    }

    fn evaluator_status_in(
        &self,
        t: &mut Transaction<'_>,
        ctx: &Ctx,
        id: &str,
        r: &EvaluatorStatus,
    ) -> Result<Value> {
        let own = ctx.principal.service_kind() == Some(ServiceKind::Evaluator) && ctx.actor() == id;
        let operator = ctx.principal.has_role(PLATFORM_ORG, Role::Operator);
        let allowed = match r.status.as_str() {
            "ready" | "draining" => own || operator,
            "busy" | "unhealthy" => own,
            _ => return Err(bad("status is ready, busy, draining or unhealthy")),
        };
        if !allowed {
            return Err(forbidden(
                "an evaluator reports its own status; operators may drain it",
            ));
        }
        {
            let current: String = t
                .query_opt(
                    "SELECT status FROM evaluators WHERE id = $1 FOR UPDATE",
                    &[&id],
                )
                .map_err(db_err)?
                .ok_or_else(|| not_found("evaluator", id))?
                .get(0);
            // An operator's drain holds until an operator lifts it: the
            // evaluator's own "ready" heartbeat does not undo it.
            let status = if own && !operator && current == "draining" && r.status == "ready" {
                "draining".to_owned()
            } else {
                r.status.clone()
            };
            t.execute(
                "UPDATE evaluators SET status = $2, last_heartbeat = CASE WHEN $3 THEN now() ELSE last_heartbeat END WHERE id = $1",
                &[&id, &status, &own],
            )
            .map_err(db_err)?;
            let r = EvaluatorStatus { status };
            if r.status == "draining" || !own {
                audit::append(
                    t,
                    &self.signer,
                    ctx.draft("evaluator.status", "evaluator", id, Outcome::Succeeded)
                        .org(PLATFORM_ORG)
                        .r#ref("status", r.status.clone()),
                )?;
            }
            let running: i64 = t
                .query_one("SELECT count(*) FROM jobs WHERE evaluator_id = $1 AND state IN ('queued', 'running', 'verifying')", &[&id])
                .map_err(db_err)?
                .get(0);
            Ok(json!({"id": id, "status": r.status, "jobs_in_flight": running}))
        }
    }

    pub fn list_evaluators(&self, ctx: &Ctx) -> Result<Value> {
        require(
            &ctx.principal,
            PLATFORM_ORG,
            &[Role::Operator, Role::OrganizationAdmin],
            "listing evaluators",
        )?;
        let mut c = self.db.conn()?;
        Ok(Value::Array(
            c.query(
                "SELECT id, url, backends, profiles, openfhe_version, capacity, status,
                        cpu_model, logical_cores, memory_bytes, benchmark_profile, max_parallel_gates
                   FROM evaluators ORDER BY id",
                &[],
            )
                .map_err(db_err)?
                .iter()
                .map(|r| {
                    json!({"id": r.get::<_, String>(0), "url": r.get::<_, String>(1), "backends": r.get::<_, Value>(2),
                           "profiles": r.get::<_, Value>(3), "openfhe_version": r.get::<_, String>(4),
                           "capacity": r.get::<_, i32>(5), "status": r.get::<_, String>(6),
                           "cpu_model": r.get::<_, Option<String>>(7),
                           "logical_cores": r.get::<_, Option<i32>>(8),
                           "memory_bytes": r.get::<_, Option<i64>>(9),
                           "benchmark_profile": r.get::<_, Option<String>>(10),
                           "max_parallel_gates": r.get::<_, Option<i32>>(11)})
                })
                .collect(),
        ))
    }

    /// Marks silent evaluators unhealthy, and resolves jobs stranded by a
    /// restart or a lost evaluator: queued jobs whose grant expired are
    /// re-authorized (they never started); running jobs on an evaluator
    /// that is gone fail (never replayed).
    pub fn expire_evaluators(&self) -> Result<()> {
        self.db.tx(|t| {
            t.execute(
                "UPDATE evaluators SET status = 'unhealthy'
                  WHERE status IN ('ready', 'busy') AND last_heartbeat < now() - make_interval(secs => $1)",
                &[&(HEARTBEAT_TIMEOUT_SECS as f64)],
            )
            .map_err(db_err)?;
            let stale: Vec<(String, String, String)> = t
                .query(
                    "SELECT j.id, j.state, j.organization_id FROM jobs j
                       LEFT JOIN evaluators e ON e.id = j.evaluator_id
                      WHERE (j.state = 'queued' AND (j.job_grant->>'expires_at')::bigint < $1)
                         OR (j.state = 'running' AND e.status = 'unhealthy'
                             AND (j.job_grant->>'expires_at')::bigint < $1)",
                    &[&(now() as i64)],
                )
                .map_err(db_err)?
                .iter()
                .map(|r| (r.get(0), r.get(1), r.get(2)))
                .collect();
            for (id, state, org) in stale {
                if state == "queued" {
                    // Never started: cancel the grant by failing the job; the
                    // client resubmits (with a new idempotency key).
                    self.transition_in(t, &self.service_id, "recovery", &id, JobState::Failed, Some("the grant expired before the evaluator started"))?;
                } else {
                    self.transition_in(t, &self.service_id, "recovery", &id, JobState::Failed, Some("the evaluator was lost while running; not replayed"))?;
                }
                audit::append(
                    t,
                    &self.signer,
                    audit::AuditDraft::new(&self.service_id, "recovery", "job.failed", "job", &id, Outcome::Failed).org(&org),
                )?;
            }
            Ok(())
        })
    }

    // --- messages and the outbox ------------------------------------------------------

    /// A signed message from a service, applied once.
    pub fn receive_message(&self, ctx: &Ctx, m: &MessageEnvelope) -> Result<Value> {
        if m.sender != ctx.actor() {
            return Err(Error::new(
                Code::ServiceAuthentication,
                "the message's sender is not the calling service",
            ));
        }
        let pk: String = self
            .db
            .conn()?
            .query_one(
                "SELECT public_key FROM service_accounts WHERE id = $1",
                &[&m.sender],
            )
            .map_err(db_err)?
            .get(0);
        crate::transport::open(m, &pk, &self.service_id, now())?;
        let duplicate = |t: &mut Transaction<'_>| -> Result<Option<Value>> {
            Ok(t.query_opt(
                "SELECT outcome FROM inbox WHERE consumer = $1 AND message_id = $2",
                &[&self.service_id, &m.message_id],
            )
            .map_err(db_err)?
            .map(|r| {
                let mut v: Value = r.get(0);
                v["duplicate"] = json!(true);
                v
            }))
        };
        if m.kind == "privacy.event" {
            // The ledger applies an event once by its event ID, under the
            // ledger row's lock, in its own transaction (and anchors it
            // after commit): a concurrent duplicate finds the entry. The
            // inbox is not consulted first: a message ID another sender
            // used (any service account may send some kinds) must never
            // stand in for a privacy event (review finding OB-F1).
            let asset = m.payload["asset"]
                .as_str()
                .ok_or_else(|| bad("privacy.event names no asset"))?;
            let event = serde_json::from_value(m.payload["event"].clone())
                .map_err(|e| bad(format!("event: {e}")))?;
            let outcome = self.privacy_spend(ctx, asset, event)?;
            self.db
                .conn()?
                .execute(
                    "INSERT INTO inbox (consumer, message_id, outcome) VALUES ($1, $2, $3) ON CONFLICT DO NOTHING",
                    &[&self.service_id, &m.message_id, &outcome],
                )
                .map_err(db_err)?;
            return Ok(outcome);
        }
        // One transaction: the inbox row first (a concurrent delivery of
        // the same message waits on it, then finds it), then the effect.
        let outcome = self.db.tx(|t| {
            revalidate(t, &ctx.principal, &Authority::principal())?;
            let fresh = t
                .execute(
                    "INSERT INTO inbox (consumer, message_id, outcome) VALUES ($1, $2, 'null') ON CONFLICT DO NOTHING",
                    &[&self.service_id, &m.message_id],
                )
                .map_err(db_err)?;
            if fresh == 0 {
                return duplicate(t)?.ok_or_else(|| conflict("message is being applied"));
            }
            let outcome = match m.kind.as_str() {
                "job.completed" => {
                    let job = m
                        .job
                        .as_deref()
                        .ok_or_else(|| bad("job.completed names no job"))?;
                    self.evaluator_completed_in(
                        t,
                        &m.sender,
                        &ctx.request_id,
                        job,
                        &m.payload["receipt"],
                    )?
                }
                "evaluator.heartbeat" => self.evaluator_status_in(
                    t,
                    ctx,
                    &m.sender,
                    &EvaluatorStatus {
                        status: m.payload["status"].as_str().unwrap_or("ready").into(),
                    },
                )?,
                "key.release" => {
                    if ctx.principal.service_kind() != Some(ServiceKind::Keybroker) {
                        return Err(forbidden("key releases are reported by key brokers"));
                    }
                    let asset = m.payload["asset"]
                        .as_str()
                        .ok_or_else(|| bad("key.release names no asset"))?;
                    let allowed = m.payload["allowed"].as_bool().unwrap_or(false);
                    // A broker reports on the assets of its own organization
                    // (the platform's brokers: on any organization's).
                    let mapped = t
                        .query_opt(
                            "SELECT id, organization_id FROM assets WHERE key_ref->>'broker' = $1 AND key_ref->>'key_ref' = $2
                                AND ($3::text IS NULL OR organization_id = $3)
                              ORDER BY id LIMIT 1",
                            &[&m.sender, &asset, &ctx.principal.organization],
                        )
                        .map_err(db_err)?
                        .map(|r| (r.get::<_, String>(0), r.get::<_, String>(1)));
                    let (resource, org) = match &mapped {
                        Some((id, org)) => (id.clone(), Some(org.clone())),
                        None => (asset.to_owned(), None),
                    };
                    let mut d = ctx
                        .draft(
                            if allowed {
                                "key.release.allowed"
                            } else {
                                "key.release.denied"
                            },
                            "asset",
                            &resource,
                            if allowed {
                                Outcome::Allowed
                            } else {
                                Outcome::Denied
                            },
                        )
                        .r#ref("broker", m.sender.clone());
                    if let Some(o) = &org {
                        d = d.org(o);
                    }
                    if let Some(reason) = m.payload["reason"].as_str() {
                        d = d.r#ref("reason", reason.to_owned());
                    }
                    audit::append(t, &self.signer, d)?;
                    json!({"recorded": true})
                }
                "secagg.round.completed" => json!({"recorded": true}),
                other => return Err(bad(format!("unknown message kind {other:?}"))),
            };
            t.execute(
                "UPDATE inbox SET outcome = $3 WHERE consumer = $1 AND message_id = $2",
                &[&self.service_id, &m.message_id, &outcome],
            )
            .map_err(db_err)?;
            Ok(outcome)
        })?;
        // Metrics for a message applied now (not for a duplicate).
        if outcome.get("duplicate").is_none() {
            match m.kind.as_str() {
                "job.completed" => {
                    if let Some(ms) = m.payload["evaluation_ms"].as_u64() {
                        self.metrics.observe(
                            "encompute_evaluation_duration_seconds",
                            "all",
                            ms as f64 / 1000.0,
                        );
                    }
                }
                "key.release" if m.payload["allowed"].as_bool() != Some(true) => {
                    self.metrics
                        .inc("encompute_key_release_denied_total", "broker");
                }
                "secagg.round.completed" => {
                    if let Some(ms) = m.payload["duration_ms"].as_u64() {
                        self.metrics.observe(
                            "encompute_secagg_round_duration_seconds",
                            "all",
                            ms as f64 / 1000.0,
                        );
                    }
                }
                _ => {}
            }
        }
        Ok(outcome)
    }

    /// Delivers pending outbox messages (at least once).
    pub fn deliver_outbox(&self) -> Result<()> {
        let pending: Vec<(String, String, Value)> = self
            .db
            .conn()?
            .query(
                "SELECT message_id, url, envelope FROM outbox WHERE delivered_at IS NULL AND attempts < 100
                  ORDER BY attempts, created_at LIMIT 200",
                &[],
            )
            .map_err(db_err)?
            .iter()
            .map(|r| (r.get(0), r.get(1), r.get(2)))
            .collect();
        let anchored = self.anchor.snapshot();
        let began = std::time::Instant::now();
        let mut silent = std::collections::BTreeSet::new();
        for (id, url, env) in pending {
            if began.elapsed() > DELIVERY_ROUND {
                break;
            }
            if silent.contains(&url) {
                continue;
            }
            let m: MessageEnvelope = serde_json::from_value(env).map_err(db_err)?;
            // A key broker learns of a revocation only once the anchor holds
            // it: a restored database cannot then un-revoke an asset whose
            // key the broker already destroyed without it being noticed.
            if m.kind == "asset.revoked"
                && !m.payload["asset"]
                    .as_str()
                    .is_some_and(|a| anchored.revoked.contains(a))
            {
                continue;
            }
            let at = std::time::Instant::now();
            let r = self.transport.send(&url, &m);
            if r.is_err() && at.elapsed() > SILENT_AFTER {
                silent.insert(url.clone());
            }
            let mut c = self.db.conn()?;
            match r {
                Ok(()) => c.execute("UPDATE outbox SET delivered_at = now(), attempts = attempts + 1 WHERE message_id = $1", &[&id]),
                Err(e) => {
                    LogLine::new(&self.service_id, "outbox_retry").id("message", Some(&id)).field("error", &e.message).emit();
                    c.execute(
                        "UPDATE outbox SET attempts = attempts + 1, last_error = $2 WHERE message_id = $1",
                        &[&id, &e.message],
                    )
                }
            }
            .map_err(db_err)?;
        }
        Ok(())
    }
}

/// A loaded plan's document.
struct PlanDocView {
    doc: PlanDoc,
}
