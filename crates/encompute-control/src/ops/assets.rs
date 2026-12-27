//! The asset registry (metadata only), sharing approvals, revocation,
//! lineage, and privacy ledgers.

use std::collections::BTreeSet;

use serde_json::{json, Value};

use encompute_ir::{Code, Error, Result};
use encompute_privacy::{Genesis, LedgerView, PrivacyEvent};
use encompute_verification::canonical::canonical_json;
use encompute_verification::service::sha256_hex;

use crate::audit::{self, Outcome};
use crate::authz::{
    asset_row, asset_visible, conflict, forbidden, not_found, project_visible, require, AssetRow,
};
use crate::control::{load_ledger, runtime_rollback, Control, Ctx, Negatives};
use crate::db::db_err;
use crate::model::{
    bad, check_digest, check_name, check_storage_uri, new_id, ApproveAsset, AssetKind, KeyRef,
    RegisterAsset, Role, ServiceKind,
};
use crate::ops::{revalidate, Authority};
use crate::transport::{seal, Scope};

fn owner_roles(kind: &str) -> &'static [Role] {
    match kind {
        "dataset" => &[Role::DataOwner, Role::OrganizationAdmin],
        "model" | "adapter" | "checkpoint" => &[Role::ModelOwner, Role::OrganizationAdmin],
        _ => &[
            Role::DataOwner,
            Role::ModelOwner,
            Role::MlDeveloper,
            Role::OrganizationAdmin,
        ],
    }
}

/// Deletes the approvals `approvals` selects and the grants (covered
/// organizations) `grants` selects, both over `params`, and records each
/// one's ID as withdrawn: the state anchor keeps them withdrawn, so a
/// restored database that still holds one is refused. Returns how many
/// approvals were deleted, and the IDs recorded (approvals and grants), for
/// the caller to anchor.
pub(crate) fn withdraw_grants(
    t: &mut postgres::Transaction<'_>,
    actor: &str,
    approvals: &str,
    grants: &str,
    params: &[&(dyn postgres::types::ToSql + Sync)],
) -> Result<(u64, Vec<String>)> {
    // The grants first: those of the deleted approvals would otherwise go
    // by the cascade, unrecorded.
    let g = t
        .query(
            &format!(
                "WITH d AS (DELETE FROM asset_approval_members
                             WHERE {grants}
                                OR (asset_id, project_id, purpose) IN
                                   (SELECT asset_id, project_id, purpose FROM asset_approvals WHERE {approvals})
                            RETURNING grant_id, asset_id, project_id, purpose, organization_id)
                 SELECT grant_id, asset_id, project_id, purpose, organization_id FROM d"
            ),
            params,
        )
        .map_err(db_err)?;
    let a = t
        .query(
            &format!(
                "DELETE FROM asset_approvals WHERE {approvals}
                 RETURNING approval_id, asset_id, project_id, purpose"
            ),
            params,
        )
        .map_err(db_err)?;
    for r in &g {
        t.execute(
            "INSERT INTO withdrawn_grants (id, kind, asset_id, project_id, purpose, organization_id, withdrawn_by)
             VALUES ($1, 'grant', $2, $3, $4, $5, $6) ON CONFLICT DO NOTHING",
            &[
                &r.get::<_, String>(0),
                &r.get::<_, String>(1),
                &r.get::<_, String>(2),
                &r.get::<_, String>(3),
                &r.get::<_, String>(4),
                &actor,
            ],
        )
        .map_err(db_err)?;
    }
    for r in &a {
        t.execute(
            "INSERT INTO withdrawn_grants (id, kind, asset_id, project_id, purpose, withdrawn_by)
             VALUES ($1, 'approval', $2, $3, $4, $5) ON CONFLICT DO NOTHING",
            &[
                &r.get::<_, String>(0),
                &r.get::<_, String>(1),
                &r.get::<_, String>(2),
                &r.get::<_, String>(3),
                &actor,
            ],
        )
        .map_err(db_err)?;
    }
    let ids = g
        .iter()
        .chain(a.iter())
        .map(|r| r.get::<_, String>(0))
        .collect();
    Ok((a.len() as u64, ids))
}

/// An asset as its owner's members see it.
pub fn asset_json(a: &AssetRow) -> Value {
    json!({
        "id": a.id, "organization": a.organization, "kind": a.kind, "name": a.name,
        "digest": a.digest, "status": a.status, "lineage_root": a.lineage_root,
        "parents": a.parents, "key_ref": a.key_ref, "policy": a.policy,
        "size_bytes": a.size_bytes, "media_type": a.media_type, "storage_uri": a.storage_uri,
    })
}

/// An asset as another organization it is shared with sees it: what
/// identifies it and whether it can be used, never where it is stored,
/// which key protects it, its size or its owner's full policy. Of the
/// policy only `require_job_approval` is shown (a submitter needs to know
/// the owner approves each job).
pub fn shared_asset_json(a: &AssetRow) -> Value {
    let mut policy = serde_json::Map::new();
    if let Some(v) = a.policy.get("require_job_approval") {
        policy.insert("require_job_approval".into(), v.clone());
    }
    json!({
        "id": a.id, "organization": a.organization, "kind": a.kind, "name": a.name,
        "digest": a.digest, "status": a.status, "lineage_root": a.lineage_root,
        "parents": a.parents, "policy": policy,
    })
}

/// The view of `a` for `p`: in full to its owner's members, redacted to
/// everyone else.
pub fn asset_view(p: &crate::authn::Principal, a: &AssetRow) -> Value {
    if p.member_of(&a.organization) {
        asset_json(a)
    } else {
        shared_asset_json(a)
    }
}

impl Control {
    pub fn register_asset(&self, ctx: &Ctx, r: RegisterAsset) -> Result<Value> {
        require(
            &ctx.principal,
            &r.organization,
            owner_roles(r.kind.as_str()),
            &format!("registering a {}", r.kind.as_str()),
        )?;
        check_name("asset name", &r.name)?;
        check_digest("digest", &r.digest)?;
        if let Some(u) = &r.storage_uri {
            check_storage_uri(u)?;
        }
        if let Some(k) = &r.key_ref {
            check_name("key_ref.broker", &k.broker)?;
            check_name("key_ref.key_ref", &k.key_ref)?;
        }
        if r.privacy_budget.is_some() && r.kind != AssetKind::Dataset {
            return Err(bad("privacy budgets apply to datasets"));
        }
        let id = new_id("ast");
        let policy = if r.policy.is_null() {
            json!({})
        } else {
            r.policy.clone()
        };
        let out = self.db.tx(|t| {
            revalidate(t, &ctx.principal, &Authority::principal().assets(&r.parents))?;
            // Parents must be visible and not revoked.
            let mut roots = BTreeSet::new();
            for p in &r.parents {
                let a = asset_visible(t, &ctx.principal, p)?;
                if a.status == "revoked" {
                    return Err(conflict(format!("parent {p} is revoked")));
                }
                roots.insert(a.lineage_root);
            }
            let lineage_root = match roots.len() {
                1 => roots.into_iter().next().expect("one"),
                _ => id.clone(),
            };
            // A broker key belongs to one organization: another
            // organization's asset naming it could have it revoked. The
            // advisory lock is the broker ID's, the same one registering a
            // service account takes (`crate::ops::keybroker_lock`): it
            // serializes this check against a concurrent registration of
            // the broker, and against concurrent registrations naming the
            // same key (same key, same broker). It is the only advisory
            // lock either transaction takes, before the audit head.
            if let Some(k) = &r.key_ref {
                crate::ops::keybroker_lock(t, &k.broker)?;
                // The broker, once registered, is the platform's or this
                // organization's own: another tenant's service account of
                // that name never receives this asset's revocation.
                let broker = t
                    .query_opt(
                        "SELECT kind, organization_id FROM service_accounts WHERE id = $1",
                        &[&k.broker],
                    )
                    .map_err(db_err)?
                    .map(|r| (r.get::<_, String>(0), r.get::<_, Option<String>>(1)));
                if let Some((kind, owner)) = broker {
                    if kind != "keybroker" || owner.as_ref().is_some_and(|o| o != &r.organization) {
                        return Err(conflict(format!(
                            "{} is not a key broker of the platform or of {}",
                            k.broker, r.organization
                        )));
                    }
                }
                let taken = t
                    .query_opt(
                        "SELECT 1 FROM assets WHERE key_ref->>'broker' = $1 AND key_ref->>'key_ref' = $2
                            AND organization_id <> $3 LIMIT 1",
                        &[&k.broker, &k.key_ref, &r.organization],
                    )
                    .map_err(db_err)?;
                if taken.is_some() {
                    return Err(conflict(format!(
                        "key {} at broker {} belongs to another organization",
                        k.key_ref, k.broker
                    )));
                }
            }
            t.execute(
                "INSERT INTO assets (id, organization_id, kind, name, digest, size_bytes, media_type,
                     storage_uri, policy, lineage_root, parents, key_ref, status, created_by)
                 VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, 'active', $13)",
                &[
                    &id,
                    &r.organization,
                    &r.kind.as_str(),
                    &r.name,
                    &r.digest,
                    &r.size_bytes,
                    &r.media_type,
                    &r.storage_uri,
                    &policy,
                    &lineage_root,
                    &json!(r.parents),
                    &r.key_ref.as_ref().map(|k| json!(k)),
                    &ctx.actor(),
                ],
            )
            .map_err(|e| {
                if e.code() == Some(&postgres::error::SqlState::UNIQUE_VIOLATION) {
                    conflict(format!("asset {} exists in {}", r.name, r.organization))
                } else {
                    db_err(e)
                }
            })?;
            let mut d = ctx
                .draft("asset.registered", "asset", &id, Outcome::Succeeded)
                .org(&r.organization)
                .r#ref("kind", r.kind.as_str())
                .r#ref("digest", r.digest.clone());
            if let Some(k) = &r.key_ref {
                d = d
                    .r#ref("key_provider", k.provider.clone())
                    .r#ref("key_version", k.key_version.to_string())
                    .r#ref(
                        "key_sha256",
                        super::delivery::key_hash(&r.organization, &k.broker, &k.key_ref),
                    );
            }
            let registered = audit::append(t, &self.signer, d)?;
            let mut ledger = None;
            if let Some(budget) = &r.privacy_budget {
                budget.validate()?;
                let genesis = Genesis {
                    version: encompute_privacy::ledger::LEDGER_VERSION,
                    asset_id: id.clone(),
                    budget: budget.clone(),
                    privacy_policy_id: sha256_hex(&canonical_json(&policy)?),
                };
                t.execute(
                    "INSERT INTO privacy_ledgers (asset_id, organization_id, genesis) VALUES ($1, $2, $3)",
                    &[&id, &r.organization, &serde_json::to_value(&genesis).expect("serializable")],
                )
                .map_err(db_err)?;
                audit::append(
                    t,
                    &self.signer,
                    ctx.draft("privacy.ledger.created", "asset", &id, Outcome::Succeeded)
                        .org(&r.organization),
                )?;
                // What the transaction committed, to be anchored exactly:
                // the checkpoint of an empty ledger is the hash of the whole
                // genesis, budget included.
                ledger = Some(LedgerView { genesis, entries: vec![] }.checkpoint()?);
            }
            let view = json!({"id": id, "organization": r.organization, "lineage_root": lineage_root});
            Ok((view, ledger, registered))
        })?;
        self.revocations().see(&out.2);
        if let Some(genesis) = &out.1 {
            // Not acknowledged until the anchor holds the genesis: no spend
            // is accepted on a ledger the anchor does not hold. If the
            // anchor store fails here, this process remembers the genesis it
            // committed and anchors it again on the next tick.
            self.pending_genesis
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .insert(id.clone(), genesis.clone());
            self.anchor_committed(&id, genesis, true)?;
            self.pending_genesis
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .remove(&id);
        }
        Ok(out.0)
    }

    pub fn get_asset(&self, ctx: &Ctx, id: &str) -> Result<Value> {
        let mut c = self.db.conn()?;
        let a = asset_visible(&mut *c, &ctx.principal, id)?;
        let approvals = c
            .query(
                "SELECT project_id, purpose FROM asset_approvals WHERE asset_id = $1 ORDER BY 1, 2",
                &[&id],
            )
            .map_err(db_err)?
            .iter()
            .map(|r| json!({"project": r.get::<_, String>(0), "purpose": r.get::<_, String>(1)}))
            .collect::<Vec<_>>();
        let mut v = asset_view(&ctx.principal, &a);
        // Only the owner sees where else its asset is approved.
        if ctx.principal.member_of(&a.organization) {
            v["approvals"] = json!(approvals);
        }
        Ok(v)
    }

    pub fn list_assets(&self, ctx: &Ctx) -> Result<Value> {
        let orgs: Vec<String> = ctx.principal.organizations().into_iter().collect();
        let mut c = self.db.conn()?;
        let ids: Vec<String> = c
            .query(
                "SELECT id FROM assets WHERE organization_id = ANY($1)
                 UNION
                 SELECT am.asset_id FROM asset_approval_members am
                   JOIN project_members pm ON pm.project_id = am.project_id
                    AND pm.organization_id = am.organization_id AND pm.status = 'active'
                  WHERE am.organization_id = ANY($1)
                 ORDER BY 1",
                &[&orgs],
            )
            .map_err(db_err)?
            .iter()
            .map(|r| r.get(0))
            .collect();
        let mut out = vec![];
        for id in ids {
            if let Some(a) = asset_row(&mut *c, &id)? {
                out.push(asset_view(&ctx.principal, &a));
            }
        }
        Ok(Value::Array(out))
    }

    /// The owner approves its asset for a project and purpose. Ownership
    /// never moves; the approval is the only way another organization sees
    /// or uses it, and it covers the organizations that are project members
    /// now: one that joins later sees and uses nothing of it until the
    /// owner approves again.
    pub fn approve_asset(&self, ctx: &Ctx, id: &str, r: ApproveAsset) -> Result<Value> {
        check_name("purpose", &r.purpose)?;
        self.db.tx(|t| {
            let asset = [id.to_owned()];
            revalidate(
                t,
                &ctx.principal,
                &Authority::principal().project(&r.project).assets(&asset),
            )?;
            let a = asset_row(t, id)?.ok_or_else(|| not_found("asset", id))?;
            if !ctx.principal.member_of(&a.organization) {
                return Err(not_found("asset", id));
            }
            require(&ctx.principal, &a.organization, owner_roles(&a.kind), "approving an asset")?;
            if a.status == "revoked" {
                return Err(conflict(format!("asset {id} is revoked")));
            }
            let p = project_visible(t, &ctx.principal, &r.project)?;
            if !p.members.contains(&a.organization) {
                return Err(forbidden("the asset's owner must be a member of the project"));
            }
            // A new approval (and each organization it newly covers) gets a
            // new ID: one withdrawn before is never the same approval again.
            t.execute(
                "INSERT INTO asset_approvals (asset_id, project_id, purpose, approved_by, approval_id)
                 VALUES ($1, $2, $3, $4, $5)
                 ON CONFLICT (asset_id, project_id, purpose) DO NOTHING",
                &[&id, &r.project, &r.purpose, &ctx.actor(), &new_id("apv")],
            )
            .map_err(db_err)?;
            let active: Vec<String> = t
                .query(
                    "SELECT organization_id FROM project_members
                      WHERE project_id = $1 AND status = 'active' ORDER BY 1",
                    &[&r.project],
                )
                .map_err(db_err)?
                .iter()
                .map(|r| r.get(0))
                .collect();
            for o in &active {
                t.execute(
                    "INSERT INTO asset_approval_members (asset_id, project_id, purpose, organization_id, grant_id)
                     VALUES ($1, $2, $3, $4, $5)
                     ON CONFLICT (asset_id, project_id, purpose, organization_id) DO NOTHING",
                    &[&id, &r.project, &r.purpose, o, &new_id("apg")],
                )
                .map_err(db_err)?;
            }
            let members = p.members.join("+");
            audit::append(
                t,
                &self.signer,
                ctx.draft("asset.approved", "asset", id, Outcome::Succeeded)
                    .org(&a.organization)
                    .project(&r.project)
                    .r#ref("purpose", r.purpose.clone())
                    .r#ref("members", if members.len() <= 256 { members } else { p.members.len().to_string() }),
            )?;
            Ok(json!({"asset": id, "project": r.project, "purpose": r.purpose, "members": p.members}))
        })
    }

    /// The owner withdraws an approval: the project's other members no
    /// longer see or use the asset for that purpose, and their jobs using
    /// it there that have not started fail (running ones finish).
    pub fn withdraw_asset_approval(&self, ctx: &Ctx, id: &str, r: ApproveAsset) -> Result<Value> {
        check_name("purpose", &r.purpose)?;
        let out = self.db.tx(|t| {
            revalidate(t, &ctx.principal, &Authority::principal())?;
            let a = asset_row(t, id)?.ok_or_else(|| not_found("asset", id))?;
            if !ctx.principal.member_of(&a.organization) {
                return Err(not_found("asset", id));
            }
            require(&ctx.principal, &a.organization, owner_roles(&a.kind), "withdrawing an asset approval")?;
            // Serializes with submissions (they hold the asset row shared).
            t.execute("SELECT 1 FROM assets WHERE id = $1 FOR UPDATE", &[&id])
                .map_err(db_err)?;
            let (n, withdrawn) = withdraw_grants(
                t,
                ctx.actor(),
                "asset_id = $1 AND project_id = $2 AND purpose = $3",
                "asset_id = $1 AND project_id = $2 AND purpose = $3",
                &[&id, &r.project, &r.purpose],
            )?;
            if n == 0 {
                return Err(not_found("approval of asset", id));
            }
            let failed = self.fail_unstarted_jobs(
                t,
                ctx,
                "SELECT id, organization_id FROM jobs
                  WHERE source_assets ? $1 AND project_id = $2 AND purpose = $3 AND organization_id <> $4
                    AND state IN ('created', 'planning', 'planned', 'waiting_for_approval', 'authorized', 'queued')
                  ORDER BY id FOR UPDATE",
                &[&id, &r.project, &r.purpose, &a.organization],
                "the owner withdrew its approval of a source asset",
                ("withdrawn_asset", id),
            )?;
            audit::append(
                t,
                &self.signer,
                ctx.draft("asset.approval_withdrawn", "asset", id, Outcome::Succeeded)
                    .org(&a.organization)
                    .project(&r.project)
                    .r#ref("purpose", r.purpose.clone()),
            )?;
            let neg = Negatives {
                withdrawn_grants: withdrawn,
                ended_jobs: failed.clone(),
                ..Negatives::default()
            };
            Ok((json!({"asset": id, "project": r.project, "purpose": r.purpose, "withdrawn": true, "failed_jobs": failed}), neg))
        })?;
        // Anchored before acknowledging, from what this transaction wrote.
        self.anchor_negatives(&out.1)?;
        Ok(out.0)
    }

    /// Fails the jobs `sql` selects (and locks) with `params`: not yet
    /// running ones, in the caller's transaction, each audited with `r#ref`.
    pub(crate) fn fail_unstarted_jobs(
        &self,
        t: &mut postgres::Transaction<'_>,
        ctx: &Ctx,
        sql: &str,
        params: &[&(dyn postgres::types::ToSql + Sync)],
        reason: &str,
        r#ref: (&str, &str),
    ) -> Result<Vec<String>> {
        let jobs: Vec<(String, String)> = t
            .query(sql, params)
            .map_err(db_err)?
            .iter()
            .map(|r| (r.get(0), r.get(1)))
            .collect();
        for (job, org) in &jobs {
            self.transition_in(
                t,
                ctx.actor(),
                &ctx.request_id,
                job,
                crate::model::JobState::Failed,
                Some(reason),
            )?;
            audit::append(
                t,
                &self.signer,
                ctx.draft("job.failed", "job", job, Outcome::Failed)
                    .org(org)
                    .r#ref(r#ref.0, r#ref.1.to_owned()),
            )?;
        }
        Ok(jobs.into_iter().map(|j| j.0).collect())
    }

    /// Revokes an asset: no new job may use it, jobs not yet running that
    /// use it fail, and its key broker is told to destroy the key (no new
    /// key release). Derived assets are found through lineage. The
    /// revocation is anchored before it is acknowledged, so restoring an
    /// older database cannot silently make the asset usable again.
    pub fn revoke_asset(&self, ctx: &Ctx, id: &str) -> Result<Value> {
        let mut waits = None;
        let mut again = false;
        // Another process may have registered it a moment ago.
        if !self.revocations().registered(id) {
            self.read_new_events(id)?;
        }
        let r = self.db.tx(|t| {
            (waits, again) = (None, false);
            revalidate(t, &ctx.principal, &Authority::principal())?;
            let a = asset_row(t, id)?.ok_or_else(|| not_found("asset", id))?;
            if !ctx.principal.member_of(&a.organization) {
                return Err(not_found("asset", id));
            }
            let mut roles = owner_roles(&a.kind).to_vec();
            roles.push(Role::SecurityAdmin);
            require(&ctx.principal, &a.organization, &roles, "revoking an asset")?;
            let mut neg = Negatives {
                revoked: vec![id.to_owned()],
                ..Negatives::default()
            };
            // Shown as revoked, but no audit event says so, or none says what
            // became of its key: someone changed the row, or the revocation
            // was rolled back, and its key broker was never told.
            let earlier = self.anchor.snapshot().recorded_revocations();
            let recorded = {
                let known = self.revocations();
                known.is_revoked(id, &earlier) && !known.lost_message(id, &earlier)
            };
            if a.status == "revoked" && recorded {
                return Ok((json!({"id": id, "status": "revoked", "already": true}), neg));
            }
            again = a.status == "revoked";
            let reason = again.then_some("shown_as_revoked_without_a_record");
            let (failed, w) = self.revoke_in(t, ctx.actor(), &ctx.request_id, &a, reason)?;
            waits = w;
            neg.ended_jobs = failed.clone();
            Ok((
                json!({"id": id, "status": "revoked", "failed_jobs": failed}),
                neg,
            ))
        })?;
        // Anchored before acknowledging (a retry, "already", re-anchors),
        // with the jobs it failed, from what this transaction wrote or read
        // as revoked; the broker's revocation message is sent only once the
        // revocation is anchored (see `deliver_outbox`).
        // What was written is known before that: a caller who tries again
        // because the anchor store failed finds it recorded.
        self.revocations().wrote(id, waits);
        self.anchor_negatives(&r.1)?;
        let r = r.0;
        if again {
            crate::log::LogLine::new(&self.service_id, "revocation_without_record")
                .field("asset", id)
                .field(
                    "action",
                    "the database showed the asset as revoked, but no audit event says so, or none names a message to its key broker: it was revoked now, and its key broker is told",
                )
                .emit();
        }
        // And the events that say so, with the one that says its key broker
        // is to be told: cut off the end of the chain while the service is
        // stopped, they would be forgotten. One that fails is made good by the
        // background work; the revocation itself stands.
        if let Err(e) = self.checkpoint_audit() {
            self.checkpoint_owed
                .store(true, std::sync::atomic::Ordering::Relaxed);
            crate::log::LogLine::new(&self.service_id, "audit_checkpoint_failed")
                .field("error", &e.message)
                .emit();
        }
        self.metrics
            .inc("encompute_key_release_denied_total", "revoked");
        let _ = self.deliver_waiting();
        Ok(r)
    }

    /// Revokes `a` in the caller's transaction (authorization done): marks
    /// it revoked, fails the jobs not yet running that use it, and queues
    /// the key broker's revocation. Returns the failed jobs, and the message
    /// that waits. `reason`
    /// annotates the audit event (recovery re-applying an anchored
    /// revocation).
    pub(crate) fn revoke_in(
        &self,
        t: &mut postgres::Transaction<'_>,
        actor: &str,
        request_id: &str,
        a: &crate::authz::AssetRow,
        reason: Option<&str>,
    ) -> Result<(Vec<String>, Option<super::delivery::Message>)> {
        let id = a.id.as_str();
        t.execute(
            "UPDATE assets SET status = 'revoked', revoked_at = now() WHERE id = $1",
            &[&id],
        )
        .map_err(db_err)?;
        // Jobs that have not started cannot start now. (Rows are locked
        // before the audit chain: every transaction takes the audit head
        // last, so no two wait on each other.)
        let jobs: Vec<(String, String, String)> = t
            .query(
                "SELECT id, state, organization_id FROM jobs
                  WHERE source_assets ? $1
                    AND state IN ('created', 'planning', 'planned', 'waiting_for_approval', 'authorized', 'queued')
                  FOR UPDATE",
                &[&id],
            )
            .map_err(db_err)?
            .iter()
            .map(|r| (r.get(0), r.get(1), r.get(2)))
            .collect();
        let draft = |action, rtype, rid: &str, outcome| {
            audit::AuditDraft::new(actor, request_id, action, rtype, rid, outcome)
        };
        let mut d = draft("asset.revoked", "asset", id, Outcome::Succeeded).org(&a.organization);
        if let Some(r) = reason {
            d = d.r#ref("reason", r.to_owned());
        }
        audit::append(t, &self.signer, d)?;
        for (job, _, org) in &jobs {
            self.transition_in(
                t,
                actor,
                request_id,
                job,
                crate::model::JobState::Failed,
                Some("a source asset was revoked"),
            )?;
            audit::append(
                t,
                &self.signer,
                draft("job.failed", "job", job, Outcome::Failed)
                    .org(org)
                    .r#ref("revoked_asset", id),
            )?;
        }
        let jobs = jobs.into_iter().map(|j| j.0).collect();
        // Tell the key broker (at least once, idempotent there).
        let key = a
            .key_ref
            .clone()
            .and_then(|k| serde_json::from_value::<KeyRef>(k).ok());
        let shown = key
            .as_ref()
            .map(|k| super::delivery::key_hash(&a.organization, &k.broker, &k.key_ref));
        let changed = self.revocations().key_changed(id, shown.as_deref())
            || (key.is_none() && a.key_ref.is_some());
        // After a recovery that lost events the key may have been replaced, and
        // the event that says so is gone: an operator finishes this one. That
        // holds for every later recovery too.
        let held = reason == Some(super::delivery::REAPPLIED) && self.revocations().has_gap();
        let broker = match &key {
            Some(k) => k.broker.as_str(),
            None if changed => "unknown",
            None => return Ok((jobs, None)),
        };
        let event = |t: &mut postgres::Transaction<'_>,
                     action,
                     message: &str,
                     address: Option<&String>|
         -> Result<super::delivery::Waiting> {
            let mut d = draft(action, "asset", id, Outcome::Succeeded)
                .org(&a.organization)
                .r#ref("broker", audit::name_reference(broker))
                .r#ref("message", message.to_owned());
            if let Some(u) = address {
                d = d.r#ref("address_sha256", u.clone());
            }
            if changed {
                d = d.r#ref("key_changed", "true");
            }
            if held {
                d = d.r#ref("held", "events_lost");
            }
            let e = audit::append(t, &self.signer, d)?;
            Ok(super::delivery::Waiting::of(&e))
        };
        // The row does not show the key the asset was registered with: which
        // one to revoke, only an operator can find out. The revocation waits,
        // and is reported, until then.
        let Some(k) = key.as_ref().filter(|_| !changed) else {
            let message = crate::model::new_id("msg");
            let w = event(t, "key.revocation.waiting", &message, None)?;
            crate::log::LogLine::new(&self.service_id, "key_revocation_held")
                .id("message", Some(&message))
                .field("asset", id)
                .field(
                    "action",
                    "the database does not show the key this asset was registered with, so no key broker is told: stop the broker, revoke the asset's key in its own state, start it again, then run `encompute-control resolve-revocation --operator NAME --message ID` (see docs/deployment.md)",
                )
                .emit();
            return Ok((jobs, Some((message, w))));
        };
        // Without an address (none registered, or the account disabled) the
        // message waits, and is reported, like one the broker does not take:
        // the broker still holds the key.
        let url: Option<String> = t
            .query_opt(
                "SELECT url FROM service_accounts WHERE id = $1 AND kind = 'keybroker' AND status = 'active'
                    AND (organization_id IS NULL OR organization_id = $2)",
                &[&k.broker, &a.organization],
            )
            .map_err(db_err)?
            .and_then(|r| r.get::<_, Option<String>>(0))
            .filter(|u| !u.is_empty());
        let m = seal(
            &self.signer,
            "asset.revoked",
            &k.broker,
            Scope {
                organization: Some(a.organization.clone()),
                ..Scope::default()
            },
            &json!({"asset": id, "key_ref": k.key_ref, "key_version": k.key_version}),
            super::delivery::VALID_FOR,
        )?;
        t.execute(
            "INSERT INTO outbox (message_id, recipient, url, envelope) VALUES ($1, $2, $3, $4)",
            &[
                &m.message_id,
                &k.broker,
                &url.as_deref().unwrap_or(""),
                &serde_json::to_value(&m).expect("serializable"),
            ],
        )
        .map_err(db_err)?;
        let address = url.as_deref().map(super::delivery::address_hash);
        let action = if address.is_some() {
            "key.revocation.sent"
        } else {
            "key.revocation.waiting"
        };
        let w = event(t, action, &m.message_id, address.as_ref())?;
        Ok((jobs, Some((m.message_id, w))))
    }

    /// Lineage: ancestors and descendants the caller may see; others are
    /// counted, not named.
    pub fn lineage(&self, ctx: &Ctx, id: &str) -> Result<Value> {
        let mut c = self.db.conn()?;
        let a = asset_visible(&mut *c, &ctx.principal, id)?;
        let mut ancestors = vec![];
        let mut hidden = 0usize;
        let mut todo: Vec<String> = a.parents.clone();
        let mut seen = BTreeSet::new();
        while let Some(p) = todo.pop() {
            if !seen.insert(p.clone()) || seen.len() > 10_000 {
                continue;
            }
            match asset_visible(&mut *c, &ctx.principal, &p) {
                Ok(x) => {
                    todo.extend(x.parents.clone());
                    ancestors.push(json!({"id": x.id, "kind": x.kind, "status": x.status, "organization": x.organization}));
                }
                Err(_) => hidden += 1,
            }
        }
        let mut descendants = vec![];
        let mut todo = vec![id.to_owned()];
        let mut seen = BTreeSet::new();
        while let Some(p) = todo.pop() {
            if !seen.insert(p.clone()) || seen.len() > 10_000 {
                continue;
            }
            let kids: Vec<String> = c
                .query("SELECT id FROM assets WHERE parents ? $1", &[&p])
                .map_err(db_err)?
                .iter()
                .map(|r| r.get(0))
                .collect();
            for k in kids {
                match asset_visible(&mut *c, &ctx.principal, &k) {
                    Ok(x) => {
                        descendants.push(json!({"id": x.id, "kind": x.kind, "status": x.status, "organization": x.organization}));
                        todo.push(k);
                    }
                    Err(_) => hidden += 1,
                }
            }
        }
        Ok(json!({
            "asset": id, "lineage_root": a.lineage_root, "status": a.status,
            "ancestors": ancestors, "descendants": descendants, "not_visible": hidden,
        }))
    }

    // --- privacy --------------------------------------------------------------

    pub fn privacy_view(&self, ctx: &Ctx, asset: &str) -> Result<Value> {
        let mut c = self.db.conn()?;
        let a = asset_row(&mut *c, asset)?.ok_or_else(|| not_found("asset", asset))?;
        if !ctx.principal.member_of(&a.organization) {
            return Err(not_found("asset", asset));
        }
        require(
            &ctx.principal,
            &a.organization,
            &[
                Role::DataOwner,
                Role::Auditor,
                Role::OrganizationAdmin,
                Role::SecurityAdmin,
            ],
            "reading a privacy ledger",
        )?;
        let view = load_ledger(&mut *c, asset)?
            .ok_or_else(|| not_found("privacy ledger for asset", asset))?;
        view.verify()?;
        let frozen: Option<String> = c
            .query_one(
                "SELECT frozen_reason FROM privacy_ledgers WHERE asset_id = $1",
                &[&asset],
            )
            .map_err(db_err)?
            .get(0);
        // Frozen in the anchor holds even where the database forgot it.
        let frozen = frozen.or_else(|| {
            self.anchor
                .snapshot()
                .frozen
                .contains(asset)
                .then(|| "frozen in the state anchor after a detected rollback".to_owned())
        });
        let cost = view.cost()?;
        let cp = view.checkpoint()?;
        Ok(json!({
            "asset": asset,
            "budget": view.genesis.budget,
            "spent": {"epsilon": cost.epsilon, "delta": cost.delta},
            "entries": view.entries.len(),
            "root": cp.root,
            "frozen": frozen,
        }))
    }

    /// The whole ledger (entries), for audits and recovery exports.
    pub fn privacy_export(&self, ctx: &Ctx, asset: &str) -> Result<Value> {
        let mut c = self.db.conn()?;
        let a = asset_row(&mut *c, asset)?.ok_or_else(|| not_found("asset", asset))?;
        if !ctx.principal.member_of(&a.organization) {
            return Err(not_found("asset", asset));
        }
        require(
            &ctx.principal,
            &a.organization,
            &[Role::Auditor, Role::DataOwner],
            "exporting a privacy ledger",
        )?;
        let view = load_ledger(&mut *c, asset)?
            .ok_or_else(|| not_found("privacy ledger for asset", asset))?;
        Ok(serde_json::to_value(&view).expect("serializable"))
    }

    /// The owner authorizes a SecAgg service to record privacy events for
    /// its asset (the only way a platform service may spend its budget).
    pub fn authorize_privacy_spender(
        &self,
        ctx: &Ctx,
        asset: &str,
        service: &str,
    ) -> Result<Value> {
        self.db.tx(|t| {
            revalidate(t, &ctx.principal, &Authority::principal())?;
            let a = asset_row(t, asset)?.ok_or_else(|| not_found("asset", asset))?;
            if !ctx.principal.member_of(&a.organization) {
                return Err(not_found("asset", asset));
            }
            require(
                &ctx.principal,
                &a.organization,
                &[Role::DataOwner, Role::OrganizationAdmin],
                "authorizing a privacy spender",
            )?;
            let kind: Option<String> = t
                .query_opt(
                    "SELECT kind FROM service_accounts WHERE id = $1 AND status = 'active'",
                    &[&service],
                )
                .map_err(db_err)?
                .map(|r| r.get(0));
            if kind.as_deref() != Some("secagg") {
                return Err(bad("privacy spenders are active SecAgg services"));
            }
            let n = t
                .execute(
                    "INSERT INTO privacy_spenders (asset_id, service_id, granted_by) VALUES ($1, $2, $3)
                     ON CONFLICT DO NOTHING",
                    &[&asset, &service, &ctx.actor()],
                )
                .map_err(|e| {
                    if e.code() == Some(&postgres::error::SqlState::FOREIGN_KEY_VIOLATION) {
                        not_found("privacy ledger for asset", asset)
                    } else {
                        db_err(e)
                    }
                })?;
            if n > 0 {
                audit::append(
                    t,
                    &self.signer,
                    ctx.draft("privacy.spender.authorized", "asset", asset, Outcome::Succeeded)
                        .org(&a.organization)
                        .r#ref("service", service.to_owned()),
                )?;
            }
            Ok(json!({"asset": asset, "service": service}))
        })
    }

    /// Records a privacy event (a reservation before a noisy release, or
    /// its commit). Race-safe (the ledger row is locked), idempotent (the
    /// same event again returns the stored entry), and anchored before it
    /// returns: committed spending is never forgotten.
    pub fn privacy_spend(&self, ctx: &Ctx, asset: &str, event: PrivacyEvent) -> Result<Value> {
        let res = self.db.tx(|t| {
            // The asset (shared) comes before the ledger row in the lock order.
            let spent = [asset.to_owned()];
            revalidate(t, &ctx.principal, &Authority::principal().assets(&spent))?;
            let row = t
                .query_opt(
                    "SELECT organization_id, frozen_reason FROM privacy_ledgers WHERE asset_id = $1 FOR UPDATE",
                    &[&asset],
                )
                .map_err(db_err)?
                .ok_or_else(|| not_found("privacy ledger for asset", asset))?;
            let org: String = row.get(0);
            let frozen: Option<String> = row.get(1);
            // A SecAgg service spends only on assets whose owner authorized
            // it; people and automation only within their own organization.
            let authorized_service =
                matches!(ctx.principal.service_kind(), Some(ServiceKind::Secagg))
                    && t.query_opt(
                        "SELECT 1 FROM privacy_spenders WHERE asset_id = $1 AND service_id = $2",
                        &[&asset, &ctx.actor()],
                    )
                    .map_err(db_err)?
                    .is_some();
            if !authorized_service {
                if !ctx.principal.member_of(&org) {
                    return Err(not_found("privacy ledger for asset", asset));
                }
                if !ctx.principal.any_role(&org, &[Role::DataOwner, Role::Operator]) {
                    return Err(forbidden(
                        "privacy spending is done by the owner's data owners, or SecAgg services the owner authorized",
                    ));
                }
            }
            let a = asset_row(t, asset)?.ok_or_else(|| not_found("asset", asset))?;
            let view = load_ledger(t, asset)?.ok_or_else(|| not_found("privacy ledger for asset", asset))?;
            // The database must still extend the anchored ledger: one rolled
            // back, reset or rewritten while the service runs is refused now,
            // not only at the next start. (Everything anchored committed
            // before this transaction took the ledger's lock.)
            let anchored = self.anchor.snapshot();
            if let Some(cp) = anchored.ledgers.get(asset) {
                view.extends(cp).map_err(|e| {
                    self.rollback_alarm("privacy", asset);
                    runtime_rollback("PRIVACY", format!("the privacy ledger of {asset}: {}", e.message))
                })?;
            } else if !anchored.frozen.contains(asset) {
                // A ledger the anchor never recorded: its genesis (the
                // cap) is authenticated by nothing outside the database.
                self.rollback_alarm("privacy-unanchored", asset);
                return Err(Error::new(
                    Code::PrivacyLedger,
                    format!("PRIVACY STATE ROLLBACK: the privacy ledger of {asset} is not anchored: its genesis was never recorded in the state anchor (a creation that was not acknowledged, or a ledger row written into the database), so its budget is not authenticated. REFUSED: an operator checks the genesis against the owner's records, then runs `encompute-control anchor-ledgers --operator NAME --asset {asset}` (see docs/deployment.md)"),
                ));
            }
            // Duplicate delivery: the same event is already recorded.
            if let Some(e) = view.entries.iter().find(|e| {
                e.event.event_id() == event.event_id()
                    && std::mem::discriminant(&e.event) == std::mem::discriminant(&event)
            }) {
                if e.event == event {
                    return Ok((json!({"seq": e.seq, "hash": e.hash, "duplicate": true}), org, view.checkpoint()?));
                }
                return Err(conflict(format!("event {} was recorded with other contents", event.event_id())));
            }
            // After the duplicate check: an event recorded before the asset
            // was revoked is still answered as recorded when it is re-sent.
            if a.status == "revoked" {
                return Err(conflict(format!("asset {asset} is revoked")));
            }
            // Frozen in the database or in the anchor: the anchor's freeze
            // holds whatever the database says.
            if frozen.is_some() || anchored.frozen.contains(asset) {
                return Err(Error::new(
                    Code::PrivacyBudgetExceeded,
                    "this privacy ledger is frozen after a detected rollback: treated as exhausted",
                ));
            }
            if let PrivacyEvent::Reserve { mechanism, .. } = &event {
                check_reservation(&view.genesis, &event, self.env.is_production())?;
                view.check(event.rho()?, mechanism.sampling_rate)?;
            }
            let (next, entry) = view.append_event(event.clone())?;
            t.execute(
                "INSERT INTO privacy_entries (asset_id, seq, entry) VALUES ($1, $2, $3)",
                &[&asset, &(entry.seq as i64), &serde_json::to_value(&entry).expect("serializable")],
            )
            .map_err(db_err)?;
            let action = match &event {
                PrivacyEvent::Reserve { .. } => "privacy.spent",
                PrivacyEvent::Commit { .. } => "privacy.committed",
            };
            audit::append(
                t,
                &self.signer,
                ctx.draft(action, "asset", asset, Outcome::Succeeded)
                    .org(&org)
                    .r#ref("event", event.event_id().to_owned())
                    .r#ref("seq", entry.seq.to_string()),
            )?;
            Ok((json!({"seq": entry.seq, "hash": entry.hash, "duplicate": false}), org, next.checkpoint()?))
        });
        match res {
            Ok((v, _org, committed)) => {
                // Anchored before acknowledging (a retry re-anchors): the
                // ledger must still hold the entry this call committed (or
                // returned as a duplicate), and the anchor records that
                // entry, not whatever the database shows now.
                self.anchor_committed(asset, &committed, false)?;
                Ok(v)
            }
            Err(e) => {
                if matches!(e.code, Code::PrivacyBudgetExceeded) {
                    self.metrics.inc("encompute_privacy_denied_total", "budget");
                    let org = self
                        .db
                        .conn()
                        .ok()
                        .and_then(|mut c| asset_row(&mut *c, asset).ok().flatten())
                        .map(|a| a.organization);
                    let mut d = ctx.draft("privacy.denied", "asset", asset, Outcome::Denied);
                    if let Some(o) = org {
                        d = d.org(&o);
                    }
                    self.audit_denied(d.r#ref("event", event.event_id().to_owned()));
                }
                Err(e)
            }
        }
    }
}

/// The least L2 sensitivity (code units) a reservation's own mechanism and
/// noise imply, for a ledger accounting privacy `unit`s.
///
/// The control plane does not hold the release's codec, so it cannot
/// recompute the charge; it bounds it instead, with the release's own
/// rule ([`encompute_privacy::release::sensitivity`]). A release's noise
/// variance is `sigma2 = ceil((noise_multiplier * clip_norm * scale)^2)`, so
/// `clip_norm * scale` exceeds `sqrt(sigma2 - 1) / noise_multiplier`; the
/// sensitivity of a release with that (or any larger) clipped scale is at
/// least the one computed here.
pub fn least_sensitivity(
    unit: &encompute_ir::confidentiality::PrivacyUnit,
    mechanism: &encompute_ir::confidentiality::DpMechanism,
    sigma2: u64,
    vector_len: usize,
) -> u64 {
    // A hair below the bound, so floating-point rounding never refuses an
    // honest release.
    let scaled_clip =
        (sigma2.saturating_sub(1) as f64).sqrt() / mechanism.noise_multiplier * (1.0 - 1e-12);
    let at_bound = encompute_ir::confidentiality::DpMechanism {
        clip_norm: scaled_clip,
        ..mechanism.clone()
    };
    let unit_scale = encompute_ir::confidentiality::FixedPointCodec {
        clip_min: -1.0,
        clip_max: 1.0,
        scale: 1,
        modulus_bits: 64,
    };
    encompute_privacy::release::sensitivity(unit, &at_bound, &unit_scale, vector_len)
}

/// A reservation must be internally consistent before it is charged: a
/// valid mechanism, a positive noise variance and vector length, production
/// randomness in production mode, and a declared sensitivity no smaller
/// than its own noise implies ([`least_sensitivity`]). A spender that
/// under-declares its sensitivity to be charged less is refused (ENC2204).
pub fn check_reservation(
    genesis: &encompute_privacy::Genesis,
    event: &PrivacyEvent,
    production: bool,
) -> Result<()> {
    let PrivacyEvent::Reserve {
        mechanism,
        sensitivity,
        sigma2,
        vector_len,
        rng,
        ..
    } = event
    else {
        return Ok(());
    };
    let refused = |m: String| Err(Error::new(Code::PrivacyMechanism, m));
    mechanism.validate()?;
    if *sensitivity == 0 || *sigma2 == 0 || *vector_len == 0 {
        return refused(
            "a reservation needs a positive sensitivity, noise variance and vector length".into(),
        );
    }
    if production && rng != encompute_privacy::CSPRNG {
        return refused(format!(
            "production mode charges only releases drawn with {}",
            encompute_privacy::CSPRNG
        ));
    }
    let least = least_sensitivity(&genesis.budget.unit, mechanism, *sigma2, *vector_len);
    if *sensitivity < least {
        return refused(format!(
            "the reservation declares sensitivity {sensitivity}, but its noise (sigma2 {sigma2}, noise multiplier {}) implies at least {least} for {:?}-level units: it would be charged too little",
            mechanism.noise_multiplier, genesis.budget.unit
        ));
    }
    Ok(())
}
