use crate::config::{self, Config};
use crate::error::{Error, Result};
use crate::recipes;
use crate::schema;
use crate::scrub::{
    compute_body_sha256, extract_specific_tokens, fold_str, is_stopword, is_tech_acronym,
    is_valid_sha256, norm_model, sanitize_text, scrub_secrets, sha256_hex, single_line_trunc,
    slugify, split_frontmatter, tokenize,
};
use crate::seed;
use rusqlite::{params, Connection, OptionalExtension, TransactionBehavior};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;

pub const VERSION: &str = env!("CARGO_PKG_VERSION");

const MAX_JSON_DEPTH: usize = 64;
const MAX_ARTIFACT_BYTES: u64 = 64 * 1024 * 1024;
const MAX_GIT_DIFF_STDOUT: usize = 4 * 1024 * 1024;

const FORBIDDEN_BLIND_KEYS_NORM: &[&str] = &[
    "cot",
    "chainofthought",
    "authorcot",
    "chathistory",
    "attemptindex",
    "previousscore",
    "priorscore",
    "previousverdict",
    "authordefense",
    "authornarrative",
];

const BLOCKER_CLASSES: &[&str] = &[
    "HW_RAM_GPU",
    "DATA_MISSING",
    "MODEL_CAPABILITY",
    "SCALE_SAMPLE_N",
    "INFRA_LATENCY_LOCK",
    "UPSTREAM_DEPENDENCY",
    "UNCONVERGED",
];

const VERIFIER_MODES: &[&str] = &["independent", "external_benchmark", "self_test"];

const TERMINAL_STATUSES: &[&str] = &[
    "shipped",
    "dead_hard",
    "dead_by_regime",
    "expired",
    "dropped",
];

const NON_CODE_EXTS: &[&str] = &[
    ".md",
    ".markdown",
    ".txt",
    ".rst",
    ".adoc",
    ".log",
    ".gitkeep",
];

const VERIFIER_SQL_FILTER: &str = "AND sr.verifier_mode IN ('independent','external_benchmark')
AND length(lower(replace(replace(replace(replace(replace(replace(replace(replace(replace(trim(coalesce(h.author_model,'')), char(9),''), char(10),''), char(13),''), ' ',''), '_',''), '-',''), '.',''), '/',''), ':',''))) > 0
AND length(lower(replace(replace(replace(replace(replace(replace(replace(replace(replace(trim(coalesce(sr.verifier_model,'')), char(9),''), char(10),''), char(13),''), ' ',''), '_',''), '-',''), '.',''), '/',''), ':',''))) > 0
AND lower(replace(replace(replace(replace(replace(replace(replace(replace(replace(trim(coalesce(sr.verifier_model,'')), char(9),''), char(10),''), char(13),''), ' ',''), '_',''), '-',''), '.',''), '/',''), ':',''))
 <> lower(replace(replace(replace(replace(replace(replace(replace(replace(replace(trim(coalesce(h.author_model,'')), char(9),''), char(10),''), char(13),''), ' ',''), '_',''), '-',''), '.',''), '/',''), ':',''))";

fn require_db(dir: &Path) -> Result<PathBuf> {
    let p = config::db_path(dir);
    if !p.is_file() {
        return Err(Error::NotFound(format!(
            "database not initialized at {}; run `wipgate init` first",
            p.display()
        )));
    }
    Ok(p)
}

fn check_json_depth(v: &Value, depth: usize) -> Result<()> {
    if depth > MAX_JSON_DEPTH {
        return Err(Error::Invalid(format!(
            "JSON nesting exceeds maximum depth of {MAX_JSON_DEPTH}"
        )));
    }
    match v {
        Value::Object(map) => {
            for val in map.values() {
                check_json_depth(val, depth + 1)?;
            }
        }
        Value::Array(arr) => {
            for item in arr {
                check_json_depth(item, depth + 1)?;
            }
        }
        _ => {}
    }
    Ok(())
}

fn load_json_arg(raw: &str, label: &str) -> Result<Value> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(Error::Invalid(format!("{label} must not be empty")));
    }
    if trimmed.len() as u64 > config::MAX_JSON_ARG_BYTES {
        return Err(Error::Invalid(format!(
            "{label} exceeds maximum size of {} bytes",
            config::MAX_JSON_ARG_BYTES
        )));
    }
    let val: Value = if trimmed.starts_with('{') || trimmed.starts_with('[') {
        serde_json::from_str(trimmed)?
    } else {
        let path = config::expand_tilde(trimmed);
        if path.is_file() {
            let bytes = config::read_bounded(&path, config::MAX_JSON_ARG_BYTES, label)?;
            serde_json::from_slice(&bytes)?
        } else {
            return Err(Error::Invalid(format!(
                "{label} must be valid JSON or an existing JSON file path"
            )));
        }
    };
    check_json_depth(&val, 0)?;
    Ok(val)
}

fn normalize_blind_key(k: &str) -> String {
    k.chars()
        .filter(|c| !matches!(c, '_' | '-' | ' ' | '\t' | '\n' | '\r'))
        .map(|c| c.to_ascii_lowercase())
        .collect()
}

fn check_no_forbidden_keys(v: &Value, path: &str, depth: usize) -> Result<()> {
    if depth > MAX_JSON_DEPTH {
        return Err(Error::Invalid(format!(
            "JSON nesting exceeds maximum depth of {MAX_JSON_DEPTH}"
        )));
    }
    match v {
        Value::Object(map) => {
            for (k, val) in map {
                let norm = normalize_blind_key(k);
                if FORBIDDEN_BLIND_KEYS_NORM.iter().any(|bad| *bad == norm) {
                    return Err(Error::Invalid(format!(
                        "blinding firewall violation: forbidden field `{k}` at {path}"
                    )));
                }
                check_no_forbidden_keys(val, &format!("{path}.{k}"), depth + 1)?;
            }
        }
        Value::Array(arr) => {
            for (i, item) in arr.iter().enumerate() {
                check_no_forbidden_keys(item, &format!("{path}[{i}]"), depth + 1)?;
            }
        }
        _ => {}
    }
    Ok(())
}

fn scrub_json_value(v: Value) -> Value {
    match v {
        Value::String(s) => Value::String(sanitize_text(&scrub_secrets(&s))),
        Value::Array(arr) => Value::Array(arr.into_iter().map(scrub_json_value).collect()),
        Value::Object(map) => Value::Object(
            map.into_iter()
                .map(|(k, val)| (k, scrub_json_value(val)))
                .collect(),
        ),
        other => other,
    }
}

fn collapse_ws_lower(s: &str) -> String {
    s.split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .to_ascii_lowercase()
}

pub fn init_with_options(
    dir: &Path,
    config_override: Option<&Path>,
    allow_policy_relax: bool,
) -> Result<Value> {
    let cfg = if let Some(ov) = config_override {
        let bytes = config::read_bounded(ov, config::MAX_CONFIG_BYTES, "--config")?;
        let val: Value = serde_json::from_slice(&bytes)?;
        Config::from_json(&val)?
    } else if config::config_path(dir).is_file() {
        config::load_config(dir)?
    } else {
        Config::default()
    };
    let dbp = config::db_path(dir);
    if dbp.is_file() && !allow_policy_relax {
        let relaxations = schema::check_db_policy_relaxation(&dbp, &cfg)?;
        if !relaxations.is_empty() {
            return Err(Error::Constraint(format!(
                "POLICY_RELAXATION_BLOCKED: {} (pass --allow-policy-relax to confirm)",
                relaxations.join(", ")
            )));
        }
    }
    config::ensure_dir_0700(dir)?;
    fs::create_dir_all(dir.join("runs"))?;
    let cfg_p = config::config_path(dir);
    if config_override.is_some() || !cfg_p.is_file() {
        config::save_config(dir, &cfg)?;
    } else {
        #[cfg(unix)]
        if let Ok(meta) = fs::metadata(&cfg_p) {
            if meta.permissions().mode() & 0o200 != 0 {
                let _ = config::set_file_0600(&cfg_p);
            }
        }
    }
    let _conn = schema::init_db_with_options(&dbp, &cfg, allow_policy_relax)?;
    Ok(json!({
        "ok": true,
        "dir": dir.to_string_lossy(),
        "db_path": dbp.to_string_lossy(),
        "config_path": cfg_p.to_string_lossy(),
        "projects": cfg.projects,
        "meta_project": cfg.meta_project,
        "blocked_projects": cfg.blocked_projects
    }))
}

pub fn init(dir: &Path, config_override: Option<&Path>) -> Result<Value> {
    init_with_options(dir, config_override, false)
}

pub fn status(dir: &Path) -> Result<Value> {
    let dbp = require_db(dir)?;
    let cfg = config::load_config(dir)?;
    let conn = schema::open_rw(&dbp)?;
    let eff = schema::load_effective_settings(&conn, &cfg);
    let expired_now = schema::expire_stale(&conn)?;
    let ver_filter = if eff.require_independent_verifier {
        VERIFIER_SQL_FILTER
    } else {
        ""
    };
    let sql = format!(
        "SELECT h.id, h.target_project, h.title, h.status, h.updated_at,
                ROUND(julianday('now') - julianday(h.updated_at), 2) AS age_days,
                CASE
                  WHEN h.status = 'unresolved' AND h.ttl_expires_at IS NOT NULL
                    THEN MAX(0.0, ROUND(julianday(h.ttl_expires_at) - julianday('now'), 2))
                  ELSE MAX(0.0, ROUND(?1 - (julianday('now') - julianday(h.updated_at)), 2))
                END AS ttl_left,
                EXISTS(
                  SELECT 1 FROM spike_runs sr
                   WHERE sr.hypothesis_id = h.id
                     AND sr.ratchet_verdict = 'PASS'
                     AND sr.safety_floor_ok = 1
                     AND length(sr.artifact_sha256) = 64
                     AND sr.artifact_sha256 NOT GLOB '*[^0-9a-fA-F]*'
                     {ver_filter}
                ) AND NOT EXISTS(
                  SELECT 1 FROM attack_reviews ar WHERE ar.hypothesis_id = h.id AND ar.verdict = 'KILL'
                ) AS has_pass,
                EXISTS(SELECT 1 FROM spike_runs sr WHERE sr.hypothesis_id = h.id) AS has_spike,
                EXISTS(SELECT 1 FROM attack_reviews ar WHERE ar.hypothesis_id = h.id AND ar.verdict = 'KILL') AS has_kill
           FROM hypotheses h
          WHERE h.status IN ('open','attacking','spiking','unresolved')
          ORDER BY h.created_at ASC"
    );
    let mut st = conn.prepare(&sql)?;
    let mut active = Vec::new();
    let rows = st.query_map([eff.ttl_days as f64], |r| {
        Ok((
            r.get::<_, String>(0)?,
            r.get::<_, String>(1)?,
            r.get::<_, String>(2)?,
            r.get::<_, String>(3)?,
            r.get::<_, String>(4)?,
            r.get::<_, f64>(5)?,
            r.get::<_, f64>(6)?,
            r.get::<_, i64>(7)? != 0,
            r.get::<_, i64>(8)? != 0,
            r.get::<_, i64>(9)? != 0,
        ))
    })?;
    for row in rows {
        let (
            id,
            proj,
            title,
            status_s,
            updated_at,
            age_days,
            ttl_left,
            has_pass,
            has_spike,
            has_kill,
        ) = row?;
        let stale_warn = age_days >= eff.stale_warn_days as f64;
        let ready_for_verdict = has_pass || has_spike || has_kill;
        active.push(json!({
            "id": id,
            "target_project": proj,
            "title": sanitize_text(&title),
            "status": status_s,
            "age_days": age_days,
            "stale_warn": stale_warn,
            "ttl_days_left": ttl_left,
            "has_ratchet_pass": has_pass,
            "ready_for_verdict": ready_for_verdict,
            "updated_at": updated_at
        }));
    }
    let mut counts: BTreeMap<String, i64> = BTreeMap::new();
    let mut cst = conn.prepare("SELECT status, COUNT(*) FROM hypotheses GROUP BY status")?;
    for r in cst.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?)))? {
        let (k, n) = r?;
        counts.insert(k, n);
    }
    let open_count = active.len() as i64;
    let relaxations = schema::policy_relaxation_count(&conn);
    Ok(json!({
        "ok": true,
        "open_count": open_count,
        "wip_cap": eff.wip_cap,
        "ttl_days": eff.ttl_days,
        "stale_warn_days": eff.stale_warn_days,
        "require_independent_verifier": eff.require_independent_verifier,
        "wip_full": open_count >= eff.wip_cap,
        "config_drift": !eff.drift_keys.is_empty(),
        "config_drift_keys": eff.drift_keys,
        "policy_relaxations": relaxations,
        "expired_now": expired_now,
        "active": active,
        "counts": counts
    }))
}

pub struct NewParams<'a> {
    pub project: &'a str,
    pub title: &'a str,
    pub mechanism: &'a str,
    pub origin: &'a str,
    pub parent: Option<&'a str>,
    pub author_model: Option<&'a str>,
    pub premises_json: Option<&'a str>,
}

fn next_hypothesis_id(tx: &Connection) -> Result<String> {
    let day: String = tx.query_row("SELECT strftime('%Y%m%d','now')", [], |r| r.get(0))?;
    let prefix = format!("WG-{day}-");
    let like_pat = format!("{prefix}%");
    let max_seq: i64 = tx
        .query_row(
            "SELECT COALESCE(MAX(CAST(substr(id, 13) AS INTEGER)), 0) FROM hypotheses WHERE id LIKE ?1",
            [&like_pat],
            |r| r.get(0),
        )
        .unwrap_or(0);
    Ok(format!("{prefix}{:03}", max_seq + 1))
}

struct PromotedFingerprint {
    hypothesis_id: String,
    card_sha256: String,
    body_sha256: String,
    target_file_path: String,
    mechanism: String,
}

fn load_promoted_fingerprints(tx: &Connection) -> Result<Vec<PromotedFingerprint>> {
    let mut out = Vec::new();
    let mut st = tx.prepare(
        "SELECT p.hypothesis_id, p.card_sha256, p.body_sha256, p.target_file_path, h.mechanism
           FROM promotions p
           JOIN hypotheses h ON h.id = p.hypothesis_id",
    )?;
    let rows = st.query_map([], |r| {
        Ok(PromotedFingerprint {
            hypothesis_id: r.get(0)?,
            card_sha256: r.get(1)?,
            body_sha256: r.get(2)?,
            target_file_path: r.get(3)?,
            mechanism: r.get(4)?,
        })
    })?;
    for row in rows {
        out.push(row?);
    }
    Ok(out)
}

pub fn new_hypothesis(dir: &Path, p: &NewParams<'_>) -> Result<Value> {
    let dbp = require_db(dir)?;
    let project = config::validate_project_name(p.project, "--project")?;
    let title = sanitize_text(&scrub_secrets(p.title.trim()));
    let mechanism = sanitize_text(&scrub_secrets(p.mechanism.trim()));
    let origin = p.origin.trim();
    let author_model = config::validate_model_name(
        p.author_model.unwrap_or(""),
        "--author-model",
        false,
    )?;
    if !matches!(
        origin,
        "product_pull" | "cross_collision" | "anti_memory" | "resurrection"
    ) {
        return Err(Error::Invalid(
            "origin must be product_pull, cross_collision, anti_memory, or resurrection".into(),
        ));
    }
    let premises_val = match p.premises_json {
        Some(raw) => {
            let v = load_json_arg(raw, "--premises-json")?;
            let arr = v
                .as_array()
                .ok_or_else(|| Error::Invalid("--premises-json must be a JSON array".into()))?;
            Some(arr.clone())
        }
        None => None,
    };
    let mut conn = schema::open_rw(&dbp)?;
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let id = next_hypothesis_id(&tx)?;
    let now = schema::now_iso(&tx)?;
    tx.execute(
        "INSERT INTO hypotheses(
           id, target_project, origin_mode, origin_parent_id, title, mechanism, status,
           author_model, scope, created_at, updated_at
         ) VALUES(?1, ?2, ?3, ?4, ?5, ?6, 'open', ?7, ?2, ?8, ?8)",
        params![
            id,
            project,
            origin,
            p.parent,
            title,
            mechanism,
            author_model,
            now
        ],
    )?;
    let mut premises_inserted = 0usize;
    if let Some(arr) = premises_val {
        let is_meta_target: bool = tx
            .query_row(
                "SELECT is_meta FROM allowed_projects WHERE project = ?1",
                [&project],
                |r| r.get::<_, i64>(0),
            )
            .optional()?
            .unwrap_or(0)
            == 1;
        let promoted = load_promoted_fingerprints(&tx)?;
        let allowed_parent = if origin == "resurrection" {
            p.parent.map(str::trim).filter(|s| !s.is_empty())
        } else {
            None
        };
        for item in arr {
            let o = item
                .as_object()
                .ok_or_else(|| Error::Invalid("each premise must be a JSON object".into()))?;
            if o.get("generated_by")
                .and_then(Value::as_str)
                .map(|s| s.trim().eq_ignore_ascii_case("wipgate"))
                .unwrap_or(false)
            {
                let json_origin = o
                    .get("origin_hypothesis_id")
                    .and_then(Value::as_str)
                    .map(str::trim);
                if allowed_parent.is_none() || json_origin != allowed_parent {
                    return Err(Error::Constraint("AUTOCATALYTIC_LOOP_BLOCKED".into()));
                }
            }
            let mut source_ref = o
                .get("source_ref")
                .and_then(Value::as_str)
                .ok_or_else(|| Error::Invalid("premise requires source_ref".into()))?
                .trim()
                .to_string();
            if source_ref.is_empty() {
                return Err(Error::Invalid("premise source_ref must not be empty".into()));
            }
            let mut content_hash = o
                .get("content_hash")
                .and_then(Value::as_str)
                .unwrap_or("")
                .trim()
                .to_ascii_lowercase();
            if !content_hash.is_empty() && !is_valid_sha256(&content_hash) {
                return Err(Error::Invalid(
                    "premise content_hash must be empty or 64 hex chars".into(),
                ));
            }
            let sproj = o
                .get("source_project")
                .and_then(Value::as_str)
                .unwrap_or("")
                .trim();
            let role = o
                .get("role")
                .and_then(Value::as_str)
                .unwrap_or("donor")
                .trim();
            let maybe_path = config::expand_tilde(&source_ref);
            if let Ok(canon_path) = fs::canonicalize(&maybe_path) {
                if canon_path.is_file() {
                    source_ref = canon_path.to_string_lossy().to_string();
                    let bytes =
                        config::read_bounded(&canon_path, config::MAX_JSON_ARG_BYTES, "premise file")?;
                    content_hash = sha256_hex(&bytes);
                    if matches!(role, "donor" | "target") {
                        let text = String::from_utf8_lossy(&bytes);
                        let low_text = text.to_ascii_lowercase();
                        let fm = split_frontmatter(&text);
                        let bhash = compute_body_sha256(&text);
                        let norm_text = collapse_ws_lower(&text);
                        let is_parent_card = allowed_parent.is_some_and(|par_id| {
                            promoted.iter().any(|pr| {
                                pr.hypothesis_id == par_id
                                    && (pr.card_sha256 == content_hash
                                        || pr.target_file_path == source_ref
                                        || (!pr.body_sha256.is_empty() && pr.body_sha256 == bhash))
                            })
                        });
                        for pr in &promoted {
                            if allowed_parent == Some(pr.hypothesis_id.as_str()) {
                                continue;
                            }
                            if pr.card_sha256 == content_hash
                                || pr.target_file_path == source_ref
                                || (!pr.body_sha256.is_empty() && pr.body_sha256 == bhash)
                                || (!pr.hypothesis_id.is_empty() && text.contains(&pr.hypothesis_id))
                            {
                                return Err(Error::Constraint("AUTOCATALYTIC_LOOP_BLOCKED".into()));
                            }
                            if !is_parent_card {
                                let norm_mech = collapse_ws_lower(&pr.mechanism);
                                if norm_mech.len() >= 10 && norm_text.contains(&norm_mech) {
                                    return Err(Error::Constraint("AUTOCATALYTIC_LOOP_BLOCKED".into()));
                                }
                            }
                        }
                        let has_card_marker = fm.is_wipgate_generated
                            || fm.origin_hypothesis_id.is_some()
                            || low_text.contains("- **hypothesis id:** `wg-");
                        if has_card_marker {
                            let Some(par_id) = allowed_parent else {
                                return Err(Error::Constraint("AUTOCATALYTIC_LOOP_BLOCKED".into()));
                            };
                            let fm_ok = fm
                                .origin_hypothesis_id
                                .as_deref()
                                .map(|oid| oid == par_id)
                                .unwrap_or(false);
                            let promo_parent_match = promoted.iter().any(|pr| {
                                pr.hypothesis_id == par_id
                                    && (pr.card_sha256 == content_hash
                                        || pr.target_file_path == source_ref
                                        || (!pr.body_sha256.is_empty() && pr.body_sha256 == bhash))
                            });
                            let body_id_ok = !low_text.contains("- **hypothesis id:** `wg-")
                                || low_text.contains(&format!(
                                    "- **hypothesis id:** `{}`",
                                    par_id.to_ascii_lowercase()
                                ));
                            if !(fm_ok || promo_parent_match) || !body_id_ok {
                                return Err(Error::Constraint("AUTOCATALYTIC_LOOP_BLOCKED".into()));
                            }
                        }
                    }
                }
            }
            if is_meta_target
                && !sproj.is_empty()
                && sproj.eq_ignore_ascii_case(&project)
                && origin != "product_pull"
                && matches!(role, "donor" | "target")
            {
                return Err(Error::Constraint("AUTOCATALYTIC_LOOP_BLOCKED".into()));
            }
            tx.execute(
                "INSERT INTO hypothesis_premises(
                   hypothesis_id, source_ref, content_hash, source_project, role
                 ) VALUES(?1, ?2, ?3, ?4, ?5)",
                params![id, source_ref, content_hash, sproj, role],
            )?;
            premises_inserted += 1;
        }
    }
    let open_count: i64 = tx.query_row(
        "SELECT COUNT(*) FROM hypotheses WHERE status IN ('open','attacking','spiking','unresolved')",
        [],
        |r| r.get(0),
    )?;
    tx.commit()?;
    Ok(json!({
        "ok": true,
        "id": id,
        "target_project": project,
        "status": "open",
        "author_model": author_model,
        "open_count": open_count,
        "premises_inserted": premises_inserted
    }))
}

pub struct AttackPrepareParams<'a> {
    pub id: &'a str,
    pub claim: &'a str,
    pub mechanism_json: &'a str,
    pub evidence_json: Option<&'a str>,
    pub ruler_json: Option<&'a str>,
    pub out: Option<&'a str>,
}

pub fn attack_prepare(dir: &Path, p: &AttackPrepareParams<'_>) -> Result<Value> {
    let dbp = require_db(dir)?;
    let claim = sanitize_text(&scrub_secrets(p.claim.trim()));
    if claim.is_empty() {
        return Err(Error::Invalid("--claim must not be empty".into()));
    }
    let word_cnt = claim.split_whitespace().count();
    if word_cnt > 120 {
        return Err(Error::Invalid(format!(
            "--claim exceeds 120-word blinding limit ({word_cnt} words)"
        )));
    }
    let mech_raw = load_json_arg(p.mechanism_json, "--mechanism-json")?;
    check_no_forbidden_keys(&mech_raw, "mechanism_map", 0)?;
    let mech_val = scrub_json_value(mech_raw);
    let ev_val = match p.evidence_json {
        Some(raw) => {
            let v = load_json_arg(raw, "--evidence-json")?;
            check_no_forbidden_keys(&v, "raw_evidence", 0)?;
            let arr = v
                .as_array()
                .ok_or_else(|| Error::Invalid("--evidence-json must be a JSON array".into()))?;
            if arr.len() > 3 {
                return Err(Error::Invalid(
                    "blinding firewall allows at most 3 raw evidence items".into(),
                ));
            }
            scrub_json_value(v)
        }
        None => json!([]),
    };
    let ruler_val = match p.ruler_json {
        Some(raw) => {
            let v = load_json_arg(raw, "--ruler-json")?;
            check_no_forbidden_keys(&v, "proposed_ruler", 0)?;
            if !v.is_object() {
                return Err(Error::Invalid("--ruler-json must be a JSON object".into()));
            }
            scrub_json_value(v)
        }
        None => json!({}),
    };
    let conn = schema::open_rw(&dbp)?;
    let row: Option<(String, String)> = conn
        .query_row(
            "SELECT target_project, status FROM hypotheses WHERE id = ?1",
            [p.id],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()?;
    let (target_project, cur_status) =
        row.ok_or_else(|| Error::NotFound(format!("hypothesis {} not found", p.id)))?;
    if !matches!(cur_status.as_str(), "open" | "attacking") {
        return Err(Error::Invalid(format!(
            "cannot prepare blind attack when status is `{cur_status}`"
        )));
    }
    let now = schema::now_iso(&conn)?;
    conn.execute(
        "UPDATE hypotheses SET status = 'attacking', updated_at = ?2 WHERE id = ?1",
        params![p.id, now],
    )?;
    let attack_input = json!({
        "hypothesis_id": p.id,
        "target_project": target_project,
        "atomic_claim": claim,
        "mechanism_map": mech_val,
        "raw_evidence": ev_val,
        "proposed_ruler": ruler_val
    });
    let out_path = match p.out {
        Some(raw_out) => {
            let op = config::expand_tilde(raw_out.trim());
            if let Ok(meta) = fs::symlink_metadata(&op) {
                if meta.file_type().is_symlink() {
                    return Err(Error::Invalid("--out must not be a symlink".into()));
                }
            }
            if let Some(parent) = op.parent() {
                if !parent.as_os_str().is_empty() {
                    fs::create_dir_all(parent)?;
                }
            }
            let body = serde_json::to_string_pretty(&attack_input)? + "\n";
            config::write_atomic_file(&op, body.as_bytes(), false)?;
            Some(op.to_string_lossy().to_string())
        }
        None => None,
    };
    Ok(json!({
        "ok": true,
        "hypothesis_id": p.id,
        "out_path": out_path,
        "attack_input": attack_input
    }))
}

pub fn attack_record(
    dir: &Path,
    id: &str,
    model: &str,
    verdict_json_raw: &str,
) -> Result<Value> {
    let dbp = require_db(dir)?;
    let clean_model = config::validate_model_name(model, "--model", true)?;
    let val = load_json_arg(verdict_json_raw, "--verdict-json")?;
    let obj = val
        .as_object()
        .ok_or_else(|| Error::Invalid("verdict JSON must be an object".into()))?;
    const EXPECTED: [&str; 4] = [
        "verdict",
        "kill_type",
        "fatal_flaw_or_counter_evidence",
        "required_mutation_or_test",
    ];
    if obj.len() != 4 || EXPECTED.iter().any(|k| !obj.contains_key(*k)) {
        return Err(Error::Invalid(
            "verdict JSON must contain exactly 4 keys: verdict, kill_type, fatal_flaw_or_counter_evidence, required_mutation_or_test".into(),
        ));
    }
    let verdict = obj
        .get("verdict")
        .and_then(Value::as_str)
        .ok_or_else(|| Error::Invalid("verdict must be string".into()))?
        .trim();
    if !matches!(verdict, "KILL" | "MUTATE" | "SURVIVE") {
        return Err(Error::Invalid(
            "verdict must be KILL, MUTATE, or SURVIVE".into(),
        ));
    }
    let kill_type = sanitize_text(&scrub_secrets(
        obj.get("kill_type")
            .and_then(Value::as_str)
            .ok_or_else(|| Error::Invalid("kill_type must be string".into()))?
            .trim(),
    ));
    let flaw = sanitize_text(&scrub_secrets(
        obj.get("fatal_flaw_or_counter_evidence")
            .and_then(Value::as_str)
            .ok_or_else(|| Error::Invalid("fatal_flaw_or_counter_evidence must be string".into()))?
            .trim(),
    ));
    let req_mut = sanitize_text(&scrub_secrets(
        obj.get("required_mutation_or_test")
            .and_then(Value::as_str)
            .ok_or_else(|| Error::Invalid("required_mutation_or_test must be string".into()))?
            .trim(),
    ));
    if flaw.is_empty() || req_mut.is_empty() {
        return Err(Error::Invalid(
            "fatal_flaw_or_counter_evidence and required_mutation_or_test must not be empty".into(),
        ));
    }
    if verdict == "KILL" && kill_type.is_empty() {
        return Err(Error::Invalid(
            "KILL verdict requires non-empty kill_type".into(),
        ));
    }
    let clean_obj = json!({
        "verdict": verdict,
        "kill_type": kill_type,
        "fatal_flaw_or_counter_evidence": flaw,
        "required_mutation_or_test": req_mut
    });
    let mut conn = schema::open_rw(&dbp)?;
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let cur_status: Option<String> = tx
        .query_row("SELECT status FROM hypotheses WHERE id = ?1", [id], |r| {
            r.get(0)
        })
        .optional()?;
    let st = cur_status.ok_or_else(|| Error::NotFound(format!("hypothesis {id} not found")))?;
    if !matches!(st.as_str(), "open" | "attacking") {
        return Err(Error::Constraint(format!(
            "ATTACK_REQUIRES_ACTIVE_HYPOTHESIS: cannot record blind attack when status is `{st}`"
        )));
    }
    let existing_mutates: i64 = tx.query_row(
        "SELECT COUNT(*) FROM attack_reviews WHERE hypothesis_id = ?1 AND verdict = 'MUTATE'",
        [id],
        |r| r.get(0),
    )?;
    let now = schema::now_iso(&tx)?;
    let (stored_verdict, auto_killed, stored_json) = if verdict == "MUTATE" && existing_mutates >= 1
    {
        let mut adjusted = clean_obj;
        adjusted["verdict"] = json!("KILL");
        adjusted["kill_type"] = json!("UNCONVERGED");
        ("KILL", true, adjusted.to_string())
    } else {
        (verdict, false, clean_obj.to_string())
    };
    tx.execute(
        "INSERT INTO attack_reviews(hypothesis_id, attacker_model, blind_verified, verdict, verdict_json, created_at)
         VALUES(?1, ?2, 1, ?3, ?4, ?5)",
        params![id, clean_model, stored_verdict, stored_json, now],
    )?;
    let review_id = tx.last_insert_rowid();
    if auto_killed {
        tx.execute(
            "UPDATE hypotheses
                SET status = 'dead_by_regime',
                    regime_blocker = 'UNCONVERGED',
                    regime_unlock_condition = 'Reformulate mechanism before next attempt',
                    never_when = CASE WHEN length(trim(never_when)) > 0 THEN never_when ELSE 'Unconverged after two blind attack mutations' END,
                    close_reason = ?2,
                    closed_at = ?3,
                    updated_at = ?3
              WHERE id = ?1",
            params![
                id,
                format!("UNCONVERGED: second MUTATE in blind attack ({flaw})"),
                now
            ],
        )?;
    } else {
        tx.execute(
            "UPDATE hypotheses SET status = 'attacking', updated_at = ?2 WHERE id = ?1",
            params![id, now],
        )?;
    }
    tx.commit()?;
    Ok(json!({
        "ok": true,
        "hypothesis_id": id,
        "verdict": stored_verdict,
        "auto_killed_unconverged": auto_killed,
        "review_id": review_id
    }))
}

pub struct SpikeParams<'a> {
    pub id: &'a str,
    pub metric: &'a str,
    pub baseline: f64,
    pub observed: f64,
    pub safety_spec: &'a str,
    pub safety_ok: i64,
    pub verdict: &'a str,
    pub duration: i64,
    pub artifact: &'a str,
    pub verifier_mode: &'a str,
    pub verifier_model: Option<&'a str>,
}

#[derive(Copy, Clone)]
enum ArtifactEscState {
    Normal,
    Esc,
    Csi,
    Osc,
    OscEsc,
}

struct ArtifactVisibleScanner {
    state: ArtifactEscState,
    utf8_buf: [u8; 4],
    utf8_len: usize,
    has_visible: bool,
}

impl ArtifactVisibleScanner {
    fn new() -> Self {
        Self {
            state: ArtifactEscState::Normal,
            utf8_buf: [0; 4],
            utf8_len: 0,
            has_visible: false,
        }
    }

    fn is_dropped_char(ch: char) -> bool {
        let cp = ch as u32;
        ch.is_whitespace()
            || ch.is_control()
            || (0x202A..=0x202E).contains(&cp)
            || (0x2066..=0x2069).contains(&cp)
            || matches!(
                cp,
                0x200B | 0x200C | 0x200D | 0x200E | 0x200F | 0x061C | 0x2060 | 0xFEFF
            )
            || (0xE0000..=0xE007F).contains(&cp)
    }

    fn check_char(&mut self, ch: char) {
        if !Self::is_dropped_char(ch) {
            self.has_visible = true;
        }
    }

    fn flush_utf8_as_invalid(&mut self) {
        if self.utf8_len > 0 {
            self.utf8_len = 0;
            self.has_visible = true;
        }
    }

    fn feed_normal_byte(&mut self, b: u8) {
        if b == 0x1B {
            self.state = ArtifactEscState::Esc;
        } else if b < 0x80 {
            self.check_char(b as char);
        } else if (0xC2..=0xF4).contains(&b) {
            self.utf8_buf[0] = b;
            self.utf8_len = 1;
        } else {
            self.has_visible = true;
        }
    }

    fn feed(&mut self, chunk: &[u8]) {
        if self.has_visible {
            return;
        }
        for &b in chunk {
            if self.has_visible {
                return;
            }
            match self.state {
                ArtifactEscState::Normal => {
                    if self.utf8_len > 0 {
                        if (b & 0xC0) == 0x80 && self.utf8_len < 4 {
                            self.utf8_buf[self.utf8_len] = b;
                            self.utf8_len += 1;
                            if let Ok(s) = std::str::from_utf8(&self.utf8_buf[..self.utf8_len]) {
                                if let Some(ch) = s.chars().next() {
                                    self.utf8_len = 0;
                                    self.check_char(ch);
                                }
                            } else if self.utf8_len == 4 {
                                self.flush_utf8_as_invalid();
                            }
                            continue;
                        }
                        self.flush_utf8_as_invalid();
                        if self.has_visible {
                            return;
                        }
                    }
                    self.feed_normal_byte(b);
                }
                ArtifactEscState::Esc => {
                    if b == b'[' {
                        self.state = ArtifactEscState::Csi;
                    } else if b == b']' {
                        self.state = ArtifactEscState::Osc;
                    } else {
                        self.state = ArtifactEscState::Normal;
                        self.feed_normal_byte(b);
                    }
                }
                ArtifactEscState::Csi => {
                    if (0x40..=0x7E).contains(&b) {
                        self.state = ArtifactEscState::Normal;
                    } else if !(0x20..=0x3F).contains(&b) {
                        self.state = ArtifactEscState::Normal;
                        self.feed_normal_byte(b);
                    }
                }
                ArtifactEscState::Osc => {
                    if b == 0x07 {
                        self.state = ArtifactEscState::Normal;
                    } else if b == 0x1B {
                        self.state = ArtifactEscState::OscEsc;
                    }
                }
                ArtifactEscState::OscEsc => {
                    if b == b'\\' {
                        self.state = ArtifactEscState::Normal;
                    } else if b == 0x1B {
                        self.state = ArtifactEscState::OscEsc;
                    } else {
                        self.state = ArtifactEscState::Osc;
                    }
                }
            }
        }
    }

    fn finish(&mut self) -> bool {
        if !self.has_visible && self.utf8_len > 0 {
            self.flush_utf8_as_invalid();
        }
        self.has_visible
    }
}

fn read_and_hash_artifact(raw: &str) -> Result<(String, String)> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(Error::Invalid(
            "ARTIFACT_MISSING_OR_EMPTY: --artifact is empty".into(),
        ));
    }
    let path = config::expand_tilde(trimmed);
    let meta = fs::metadata(&path).map_err(|_| {
        Error::Invalid(format!(
            "ARTIFACT_MISSING_OR_EMPTY: artifact file does not exist: {}",
            path.display()
        ))
    })?;
    if !meta.is_file() || meta.len() == 0 {
        return Err(Error::Invalid(format!(
            "ARTIFACT_MISSING_OR_EMPTY: artifact must be a non-empty regular file: {}",
            path.display()
        )));
    }
    if meta.len() > MAX_ARTIFACT_BYTES {
        return Err(Error::Invalid(format!(
            "artifact exceeds maximum size of {MAX_ARTIFACT_BYTES} bytes"
        )));
    }
    let mut f = fs::File::open(&path)?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 8192];
    let mut total = 0u64;
    let mut scanner = ArtifactVisibleScanner::new();
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 {
            break;
        }
        total = total.saturating_add(n as u64);
        if total > MAX_ARTIFACT_BYTES {
            return Err(Error::Invalid(format!(
                "artifact exceeds maximum size of {MAX_ARTIFACT_BYTES} bytes"
            )));
        }
        let chunk = &buf[..n];
        scanner.feed(chunk);
        hasher.update(chunk);
    }
    if total == 0 || !scanner.finish() {
        return Err(Error::Invalid(format!(
            "ARTIFACT_MISSING_OR_EMPTY: artifact file contains no visible content: {}",
            path.display()
        )));
    }
    let digest = hasher.finalize();
    let mut hex = String::with_capacity(64);
    for b in digest {
        use std::fmt::Write;
        let _ = write!(&mut hex, "{b:02x}");
    }
    let canon = fs::canonicalize(&path).unwrap_or(path);
    Ok((canon.to_string_lossy().to_string(), hex))
}

pub fn spike_record(dir: &Path, p: &SpikeParams<'_>) -> Result<Value> {
    let dbp = require_db(dir)?;
    let cfg = config::load_config(dir)?;
    let metric = sanitize_text(&scrub_secrets(p.metric.trim()));
    let safety_spec = sanitize_text(&scrub_secrets(p.safety_spec.trim()));
    if metric.is_empty() || safety_spec.is_empty() {
        return Err(Error::Invalid(
            "--metric and --safety-spec must not be empty".into(),
        ));
    }
    if !p.baseline.is_finite() || !p.observed.is_finite() {
        return Err(Error::Invalid(
            "baseline and observed must be finite numbers".into(),
        ));
    }
    if !matches!(p.safety_ok, 0 | 1) {
        return Err(Error::Invalid("--safety-ok must be 0 or 1".into()));
    }
    if !matches!(p.verdict, "PASS" | "FAIL" | "ABORTED") {
        return Err(Error::Invalid(
            "--verdict must be PASS, FAIL, or ABORTED".into(),
        ));
    }
    let vmode = p.verifier_mode.trim();
    if !VERIFIER_MODES.contains(&vmode) {
        return Err(Error::Invalid(format!(
            "--verifier-mode must be one of: {}",
            VERIFIER_MODES.join(", ")
        )));
    }
    let vmodel = config::validate_model_name(
        p.verifier_model.unwrap_or(""),
        "--verifier-model",
        false,
    )?;
    if !(0..=3600).contains(&p.duration) {
        return Err(Error::Invalid(
            "--duration must be in 0..=3600 seconds".into(),
        ));
    }
    let (artifact_path, artifact_sha256) = read_and_hash_artifact(p.artifact)?;
    let delta = p.observed - p.baseline;
    let mut conn = schema::open_rw(&dbp)?;
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let eff = schema::load_effective_settings(&tx, &cfg);
    let row: Option<(String, String)> = tx
        .query_row(
            "SELECT status, author_model FROM hypotheses WHERE id = ?1",
            [p.id],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()?;
    let (st, author_model) =
        row.ok_or_else(|| Error::NotFound(format!("hypothesis {} not found", p.id)))?;
    if !matches!(st.as_str(), "open" | "attacking" | "spiking") {
        return Err(Error::Constraint(format!(
            "SPIKE_REQUIRES_ACTIVE_HYPOTHESIS: cannot record spike when status is `{st}`"
        )));
    }
    let now = schema::now_iso(&tx)?;
    tx.execute(
        "INSERT INTO spike_runs(
           hypothesis_id, ruler_metric, baseline_val, observed_val, delta_val,
           safety_floor_spec, safety_floor_ok, ratchet_verdict, duration_sec,
           artifact_path, artifact_sha256, verifier_mode, verifier_model, created_at
         ) VALUES(?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14)",
        params![
            p.id,
            metric,
            p.baseline,
            p.observed,
            delta,
            safety_spec,
            p.safety_ok,
            p.verdict,
            p.duration,
            artifact_path,
            artifact_sha256,
            vmode,
            vmodel,
            now
        ],
    )?;
    let spike_id = tx.last_insert_rowid();
    tx.execute(
        "UPDATE hypotheses SET status = 'spiking', updated_at = ?2 WHERE id = ?1",
        params![p.id, now],
    )?;
    tx.commit()?;
    let norm_author = norm_model(&author_model);
    let norm_verifier = norm_model(&vmodel);
    let model_distinct =
        !norm_author.is_empty() && !norm_verifier.is_empty() && norm_verifier != norm_author;
    let verifier_ok =
        !eff.require_independent_verifier || (vmode != "self_test" && model_distinct);
    let ready_to_ship = p.verdict == "PASS" && p.safety_ok == 1 && verifier_ok;
    Ok(json!({
        "ok": true,
        "hypothesis_id": p.id,
        "spike_id": spike_id,
        "delta": delta,
        "ratchet_verdict": p.verdict,
        "safety_floor_ok": p.safety_ok == 1,
        "verifier_mode": vmode,
        "verifier_model": vmodel,
        "artifact_sha256": artifact_sha256,
        "ready_to_ship": ready_to_ship
    }))
}

fn verify_repo_allowed(repo: &Path, cfg: &Config) -> Result<PathBuf> {
    if cfg.allowed_repos.is_empty() {
        return Err(Error::Constraint(
            "ALLOWED_REPOS_EMPTY: configure allowed_repos in config.json before shipping".into(),
        ));
    }
    let canon_repo = fs::canonicalize(repo)
        .map_err(|e| Error::Invalid(format!("repo path {} invalid: {e}", repo.display())))?;
    let mut matched = false;
    for raw_allowed in &cfg.allowed_repos {
        let ap = config::expand_tilde(raw_allowed);
        if let Ok(canon_allowed) = fs::canonicalize(&ap) {
            if canon_repo == canon_allowed || canon_repo.starts_with(&canon_allowed) {
                matched = true;
                break;
            }
        }
    }
    if !matched {
        return Err(Error::Constraint(format!(
            "REPO_NOT_IN_ALLOWED_REPOS: {}",
            canon_repo.display()
        )));
    }
    Ok(canon_repo)
}

fn verify_git_commit_has_code(repo: &Path, sha: &str) -> Result<(String, usize)> {
    if !(7..=40).contains(&sha.len()) || !sha.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(Error::Invalid(
            "--commit must be 7..=40 hexadecimal characters".into(),
        ));
    }
    let mut rev_cmd = Command::new("git");
    rev_cmd
        .args(["-c", "core.fsmonitor=false"])
        .arg("-C")
        .arg(repo)
        .args(["rev-parse", "--verify", "--end-of-options"])
        .arg(format!("{sha}^{{commit}}"));
    let (rev_st, rev_out, _) =
        seed::run_cmd_bounded(&mut rev_cmd, Duration::from_secs(5), 65536)?;
    if !rev_st.success() {
        return Err(Error::Invalid(format!(
            "git commit `{sha}` not found in {}",
            repo.display()
        )));
    }
    let full_sha = String::from_utf8_lossy(&rev_out).trim().to_string();
    let mut diff_cmd = Command::new("git");
    diff_cmd
        .args(["-c", "core.fsmonitor=false"])
        .arg("-C")
        .arg(repo)
        .args([
            "diff-tree",
            "-m",
            "--first-parent",
            "--no-commit-id",
            "--name-only",
            "-r",
            "--root",
        ])
        .arg(&full_sha);
    let (diff_st, diff_out, _) =
        seed::run_cmd_bounded(&mut diff_cmd, Duration::from_secs(5), MAX_GIT_DIFF_STDOUT)?;
    if !diff_st.success() {
        return Err(Error::Invalid(format!(
            "git diff-tree failed for `{full_sha}`"
        )));
    }
    let files: Vec<String> = String::from_utf8_lossy(&diff_out)
        .lines()
        .map(|l| l.trim().to_string())
        .filter(|l| !l.is_empty())
        .collect();
    let code_files = files
        .iter()
        .filter(|f| {
            let low = f.to_ascii_lowercase();
            !NON_CODE_EXTS.iter().any(|ext| low.ends_with(ext))
        })
        .count();
    if code_files == 0 {
        return Err(Error::Constraint(
            "SHIP_REQUIRES_CODE_CHANGE: commit changed only non-code files".into(),
        ));
    }
    Ok((full_sha, code_files))
}

fn ensure_non_terminal_status(conn: &Connection, id: &str) -> Result<String> {
    let st: Option<String> = conn
        .query_row("SELECT status FROM hypotheses WHERE id = ?1", [id], |r| {
            r.get(0)
        })
        .optional()?;
    let status = st.ok_or_else(|| Error::NotFound(format!("hypothesis {id} not found")))?;
    if TERMINAL_STATUSES.contains(&status.as_str()) {
        return Err(Error::Constraint(format!(
            "TERMINAL_STATE_IMMUTABLE: hypothesis {id} is already in terminal status `{status}`"
        )));
    }
    Ok(status)
}

pub fn ship(
    dir: &Path,
    id: &str,
    repo_raw: &str,
    commit_sha: &str,
    never_when: &str,
) -> Result<Value> {
    let dbp = require_db(dir)?;
    let cfg = config::load_config(dir)?;
    let nw = sanitize_text(&scrub_secrets(never_when.trim()));
    if nw.is_empty() {
        return Err(Error::Invalid("--never-when must not be empty".into()));
    }
    let sha = commit_sha.trim();
    if !(7..=40).contains(&sha.len()) || !sha.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(Error::Invalid(
            "--commit must be 7..=40 hexadecimal characters".into(),
        ));
    }
    let mut conn = schema::open_rw(&dbp)?;
    let _ = ensure_non_terminal_status(&conn, id)?;
    let repo_path = config::expand_tilde(repo_raw.trim());
    let canon_repo = verify_repo_allowed(&repo_path, &cfg)?;
    let (full_sha, code_files) = verify_git_commit_has_code(&canon_repo, sha)?;
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let _ = ensure_non_terminal_status(&tx, id)?;
    let now = schema::now_iso(&tx)?;
    let repo_str = canon_repo.to_string_lossy().to_string();
    tx.execute(
        "UPDATE hypotheses
            SET status = 'shipped',
                never_when = ?2,
                target_repo_path = ?3,
                shipped_commit_sha = ?4,
                closed_at = ?5,
                updated_at = ?5
          WHERE id = ?1",
        params![id, nw, repo_str, full_sha, now],
    )?;
    tx.commit()?;
    Ok(json!({
        "ok": true,
        "hypothesis_id": id,
        "status": "shipped",
        "repo": repo_str,
        "commit": full_sha,
        "code_files_changed": code_files
    }))
}

pub fn kill(
    dir: &Path,
    id: &str,
    kind: &str,
    reason: &str,
    never_when: &str,
    blocker: Option<&str>,
    unlock: Option<&str>,
) -> Result<Value> {
    let dbp = require_db(dir)?;
    if !matches!(kind, "dead_hard" | "dead_by_regime") {
        return Err(Error::Invalid(
            "--type must be dead_hard or dead_by_regime".into(),
        ));
    }
    let clean_reason = sanitize_text(&scrub_secrets(reason.trim()));
    let clean_nw = sanitize_text(&scrub_secrets(never_when.trim()));
    if clean_reason.is_empty() || clean_nw.is_empty() {
        return Err(Error::Invalid(
            "--reason and --never-when must not be empty".into(),
        ));
    }
    let blk = blocker.map(|b| b.trim()).filter(|b| !b.is_empty());
    let unl = unlock
        .map(|u| sanitize_text(&scrub_secrets(u.trim())))
        .filter(|u| !u.is_empty());
    if kind == "dead_by_regime" {
        let b = blk.ok_or_else(|| Error::Invalid("dead_by_regime requires --blocker".into()))?;
        if !BLOCKER_CLASSES.contains(&b) {
            return Err(Error::Invalid(format!(
                "invalid --blocker `{b}`; expected one of: {}",
                BLOCKER_CLASSES.join(", ")
            )));
        }
        if unl.is_none() {
            return Err(Error::Invalid("dead_by_regime requires --unlock".into()));
        }
    }
    let mut conn = schema::open_rw(&dbp)?;
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let _ = ensure_non_terminal_status(&tx, id)?;
    let now = schema::now_iso(&tx)?;
    tx.execute(
        "UPDATE hypotheses
            SET status = ?2,
                close_reason = ?3,
                never_when = ?4,
                regime_blocker = ?5,
                regime_unlock_condition = ?6,
                closed_at = ?7,
                updated_at = ?7
          WHERE id = ?1",
        params![id, kind, clean_reason, clean_nw, blk, unl, now],
    )?;
    tx.commit()?;
    Ok(json!({
        "ok": true,
        "hypothesis_id": id,
        "status": kind,
        "closed_at": now
    }))
}

pub fn drop_hyp(dir: &Path, id: &str, reason: Option<&str>) -> Result<Value> {
    let dbp = require_db(dir)?;
    let mut conn = schema::open_rw(&dbp)?;
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let _ = ensure_non_terminal_status(&tx, id)?;
    let now = schema::now_iso(&tx)?;
    let clean = reason
        .map(|r| sanitize_text(&scrub_secrets(r.trim())))
        .filter(|r| !r.is_empty())
        .unwrap_or_else(|| "dropped by user".into());
    tx.execute(
        "UPDATE hypotheses
            SET status = 'dropped',
                close_reason = ?2,
                closed_at = ?3,
                updated_at = ?3
          WHERE id = ?1",
        params![id, clean, now],
    )?;
    tx.commit()?;
    Ok(json!({
        "ok": true,
        "hypothesis_id": id,
        "status": "dropped"
    }))
}

pub fn mark_unresolved(dir: &Path, id: &str, ttl_days_opt: Option<i64>) -> Result<Value> {
    let dbp = require_db(dir)?;
    let cfg = config::load_config(dir)?;
    let mut conn = schema::open_rw(&dbp)?;
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let eff = schema::load_effective_settings(&tx, &cfg);
    let ttl_days = ttl_days_opt.unwrap_or(eff.ttl_days);
    if !(1..=eff.ttl_days).contains(&ttl_days) {
        return Err(Error::Invalid(format!(
            "--ttl-days must be in 1..={}",
            eff.ttl_days
        )));
    }
    let _ = ensure_non_terminal_status(&tx, id)?;
    let now = schema::now_iso(&tx)?;
    let mod_expr = format!("+{ttl_days} days");
    let expires: String = tx.query_row(
        "SELECT strftime('%Y-%m-%dT%H:%M:%fZ','now', ?1)",
        [&mod_expr],
        |r| r.get(0),
    )?;
    tx.execute(
        "UPDATE hypotheses
            SET status = 'unresolved',
                unresolved_since = ?2,
                ttl_expires_at = ?3,
                updated_at = ?2
          WHERE id = ?1",
        params![id, now, expires],
    )?;
    tx.commit()?;
    Ok(json!({
        "ok": true,
        "hypothesis_id": id,
        "status": "unresolved",
        "ttl_expires_at": expires
    }))
}

fn yaml_quote(s: &str) -> String {
    let clean = sanitize_text(s)
        .replace(['\n', '\r', '\t'], " ")
        .replace('\\', "\\\\")
        .replace('"', "\\\"");
    format!("\"{clean}\"")
}

fn fmt_num(v: f64) -> String {
    let val = if v == 0.0 { 0.0 } else { v };
    if val.is_finite() && val.fract() == 0.0 && val.abs() < 1e15 {
        return format!("{}", val as i64);
    }
    let s = format!("{val:.6}");
    let trimmed = s.trim_end_matches('0').trim_end_matches('.');
    if trimmed == "-0" || trimmed.is_empty() {
        "0".to_string()
    } else {
        trimmed.to_string()
    }
}

pub fn promote(
    dir: &Path,
    id: &str,
    out_dir_raw: &str,
    approved_by: &str,
    dry_run: bool,
) -> Result<Value> {
    let dbp = require_db(dir)?;
    let valid_id = config::validate_hypothesis_id(id)?;
    let approver = sanitize_text(approved_by.trim());
    if approver.is_empty() {
        return Err(Error::Invalid("--approved-by must not be empty".into()));
    }
    let out_dir = config::expand_tilde(out_dir_raw.trim());
    let mut conn = schema::open_rw(&dbp)?;
    let row: Option<(
        String,
        String,
        String,
        String,
        String,
        String,
        Option<String>,
        Option<String>,
        Option<String>,
        Option<String>,
        Option<String>,
    )> = conn
        .query_row(
            "SELECT target_project, title, mechanism, status, scope, never_when,
                    regime_blocker, regime_unlock_condition, target_repo_path,
                    shipped_commit_sha, close_reason
               FROM hypotheses WHERE id = ?1",
            [&valid_id],
            |r| {
                Ok((
                    r.get(0)?,
                    r.get(1)?,
                    r.get(2)?,
                    r.get(3)?,
                    r.get(4)?,
                    r.get(5)?,
                    r.get(6)?,
                    r.get(7)?,
                    r.get(8)?,
                    r.get(9)?,
                    r.get(10)?,
                ))
            },
        )
        .optional()?;
    let (
        project,
        title,
        mechanism,
        status_s,
        scope,
        never_when,
        blocker,
        unlock,
        repo,
        commit,
        close_reason,
    ) = row.ok_or_else(|| Error::NotFound(format!("hypothesis {valid_id} not found")))?;
    let (outcome, note_kind, card_status) = match status_s.as_str() {
        "shipped" => ("SHIPPED", "verified", "active"),
        "dead_hard" => ("DEAD_HARD", "dead_end", "dead_end"),
        "dead_by_regime" => ("DEAD_BY_REGIME", "dead_end", "dead_end"),
        other => {
            return Err(Error::Constraint(format!(
                "PROMOTION_STATUS_MISMATCH: cannot promote status `{other}`"
            )))
        }
    };
    let premises: Vec<String> = {
        let mut st = conn.prepare(
            "SELECT source_ref, content_hash FROM hypothesis_premises WHERE hypothesis_id = ?1 ORDER BY id",
        )?;
        let iter = st.query_map([&valid_id], |r| {
            let sref: String = r.get(0)?;
            let chash: String = r.get(1)?;
            if chash.is_empty() {
                Ok(sref)
            } else {
                Ok(format!("{sref}@{chash}"))
            }
        })?;
        iter.collect::<rusqlite::Result<Vec<_>>>()?
    };
    let latest_spike: Option<(String, f64, Option<f64>, Option<f64>, String, i64, String)> = conn
        .query_row(
            "SELECT ruler_metric, baseline_val, observed_val, delta_val, ratchet_verdict, safety_floor_ok, verifier_mode
               FROM spike_runs WHERE hypothesis_id = ?1 ORDER BY id DESC LIMIT 1",
            [&valid_id],
            |r| {
                Ok((
                    r.get(0)?,
                    r.get(1)?,
                    r.get(2)?,
                    r.get(3)?,
                    r.get(4)?,
                    r.get(5)?,
                    r.get(6)?,
                ))
            },
        )
        .optional()?;
    let today: String = conn.query_row("SELECT strftime('%Y-%m-%d','now')", [], |r| r.get(0))?;
    let tested_in = if let Some(ref sha) = commit {
        format!(
            "commit:{}@{}",
            sha.chars().take(12).collect::<String>(),
            repo.as_deref().unwrap_or("")
        )
    } else if let Some((ref m, _, _, _, ref v, _, _)) = latest_spike {
        format!("benchmark:{m}:{v}")
    } else {
        format!("blind_review:{valid_id}")
    };
    let premises_yaml = if premises.is_empty() {
        "[]".to_string()
    } else {
        format!(
            "[{}]",
            premises
                .iter()
                .map(|x| yaml_quote(x))
                .collect::<Vec<_>>()
                .join(", ")
        )
    };
    let mut fm = format!(
        "---\nvalid_from: {today}\nnote_kind: {note_kind}\nstatus: {card_status}\nscope: {}\nnever_when: {}\ntested_in: {}\ngenerated_by: wipgate\norigin_hypothesis_id: {valid_id}\noutcome: {outcome}\n",
        yaml_quote(&scope),
        yaml_quote(&never_when),
        yaml_quote(&tested_in),
    );
    if let Some(ref b) = blocker {
        fm.push_str(&format!("regime_blocker: {b}\n"));
    }
    if let Some(ref u) = unlock {
        fm.push_str(&format!("regime_unlock_condition: {}\n", yaml_quote(u)));
    }
    fm.push_str(&format!("premises: {premises_yaml}\n---\n"));
    let mut body = format!("# [{outcome}] {title}\n\n");
    body.push_str(&format!("- **Project:** `{project}`\n"));
    body.push_str(&format!("- **Hypothesis ID:** `{valid_id}`\n"));
    body.push_str(&format!("- **Approved by:** `{approver}`\n"));
    body.push_str(&format!("- **Never when:** {never_when}\n\n"));
    body.push_str("## Mechanism\n\n");
    body.push_str(&mechanism);
    body.push_str("\n\n");
    if let Some((m, base, obs, delta, rv, sf, vm)) = latest_spike {
        body.push_str("## Verification\n\n");
        body.push_str(&format!(
            "- **Metric:** `{m}` | **Baseline:** `{}` | **Observed:** `{}` | **Delta:** `{}` | **Verdict:** `{rv}` | **Safety Floor OK:** `{}` | **Verifier Mode:** `{vm}`\n\n",
            fmt_num(base),
            obs.map(fmt_num).unwrap_or_else(|| "n/a".into()),
            delta.map(fmt_num).unwrap_or_else(|| "n/a".into()),
            sf == 1
        ));
    }
    if let Some(ref cr) = close_reason {
        body.push_str("## Closure Reason\n\n");
        body.push_str(cr);
        body.push('\n');
    }
    let clean_md = sanitize_text(&scrub_secrets(&(fm + &body)));
    let card_sha256 = sha256_hex(clean_md.as_bytes());
    let body_sha256 = compute_body_sha256(&clean_md);
    if !dry_run {
        fs::create_dir_all(&out_dir)?;
    }
    let canon_out = fs::canonicalize(&out_dir).unwrap_or_else(|_| out_dir.clone());
    let fname = format!("{valid_id}-{}.md", slugify(&title, 48));
    let target_path = canon_out.join(&fname);
    if target_path.parent() != Some(canon_out.as_path()) {
        return Err(Error::Invalid("invalid promotion target path".into()));
    }
    let target_str = target_path.to_string_lossy().to_string();
    if !dry_run {
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let now = schema::now_iso(&tx)?;
        tx.execute(
            "INSERT INTO promotions(
               hypothesis_id, outcome, note_kind, target_file_path, card_sha256, body_sha256, approved_by, promoted_at
             ) VALUES(?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
            params![
                valid_id,
                outcome,
                note_kind,
                target_str,
                card_sha256,
                body_sha256,
                approver,
                now
            ],
        )?;
        config::write_atomic_file(&target_path, clean_md.as_bytes(), false)?;
        tx.commit()?;
    }
    Ok(json!({
        "ok": true,
        "hypothesis_id": valid_id,
        "outcome": outcome,
        "note_kind": note_kind,
        "target_file_path": target_str,
        "card_sha256": card_sha256,
        "dry_run": dry_run,
        "markdown": clean_md
    }))
}

pub fn recipes_cmd(
    dir: &Path,
    action: &str,
    project: Option<&str>,
    query: Option<&str>,
    limit: usize,
    recipe_id: Option<&str>,
    lang_opt: Option<&str>,
) -> Result<Value> {
    let cfg = config::load_config(dir)?;
    let lang = match lang_opt {
        Some(raw) => config::validate_lang(raw)?,
        None => cfg.language.clone(),
    };
    let proj_clean = match project {
        Some(p) if !p.trim().is_empty() => Some(config::validate_project_name(p, "--project")?),
        _ => None,
    };
    let dbp = config::db_path(dir);
    match action {
        "list" => {
            let conn = if dbp.is_file() {
                Some(schema::open_ro(&dbp)?)
            } else {
                None
            };
            let matched = recipes::match_recipes(
                dir,
                conn.as_ref(),
                proj_clean.as_deref(),
                None,
                0,
                limit,
            )?;
            let out: Vec<Value> = matched
                .into_iter()
                .map(|(r, _)| r.to_json(&lang, None))
                .collect();
            Ok(json!({
                "ok": true,
                "action": "list",
                "count": out.len(),
                "recipes": out
            }))
        }
        "match" => {
            let q = query
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| Error::Invalid("recipes match requires --query".into()))?;
            let conn = if dbp.is_file() {
                Some(schema::open_ro(&dbp)?)
            } else {
                None
            };
            let matched = recipes::match_recipes(
                dir,
                conn.as_ref(),
                proj_clean.as_deref(),
                Some(q),
                1,
                limit,
            )?;
            let out: Vec<Value> = matched
                .into_iter()
                .map(|(r, sc)| r.to_json(&lang, Some(sc)))
                .collect();
            Ok(json!({
                "ok": true,
                "action": "match",
                "count": out.len(),
                "recipes": out
            }))
        }
        "dismiss" => {
            let rid = recipe_id
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| Error::Invalid("recipes dismiss requires --id".into()))?;
            let conn = if dbp.is_file() {
                Some(schema::open_rw(&dbp)?)
            } else {
                None
            };
            let updated_file = recipes::dismiss_recipe(dir, conn.as_ref(), rid)?;
            Ok(json!({
                "ok": true,
                "action": "dismiss",
                "id": rid,
                "updated_recipes_file": updated_file,
                "count": 1,
                "recipes": []
            }))
        }
        _ => Err(Error::Invalid(
            "recipes action must be list, match, or dismiss".into(),
        )),
    }
}

fn effective_active_ro(conn: &Connection) -> Result<Vec<Value>> {
    let mut st = conn.prepare(
        "SELECT id, target_project, title, status, updated_at
           FROM hypotheses
          WHERE status IN ('open','attacking','spiking','unresolved')
            AND NOT (
              (status = 'unresolved' AND ttl_expires_at <= strftime('%Y-%m-%dT%H:%M:%fZ','now'))
              OR (status IN ('open','attacking','spiking')
                  AND updated_at <= strftime('%Y-%m-%dT%H:%M:%fZ','now', '-' || COALESCE((SELECT value FROM settings WHERE key='ttl_days'), '14') || ' days'))
            )
          ORDER BY created_at ASC",
    )?;
    let rows = st.query_map([], |r| {
        Ok(json!({
            "id": r.get::<_, String>(0)?,
            "target_project": r.get::<_, String>(1)?,
            "title": sanitize_text(&r.get::<_, String>(2)?),
            "status": r.get::<_, String>(3)?,
            "updated_at": r.get::<_, String>(4)?
        }))
    })?;
    Ok(rows.collect::<rusqlite::Result<Vec<_>>>()?)
}

pub fn collide(
    dir: &Path,
    project: &str,
    mode: &str,
    query: Option<&str>,
    changed: Option<&str>,
    limit: usize,
    lang_opt: Option<&str>,
) -> Result<Value> {
    let dbp = require_db(dir)?;
    let cfg = config::load_config(dir)?;
    let lang = match lang_opt {
        Some(raw) => config::validate_lang(raw)?,
        None => cfg.language.clone(),
    };
    let proj = config::validate_project_name(project, "--project")?;
    let capped = limit.clamp(1, 3);
    let conn = schema::open_ro(&dbp)?;
    let eff = schema::load_effective_settings(&conn, &cfg);
    let active = effective_active_ro(&conn)?;
    let open_count = active.len() as i64;
    if open_count >= eff.wip_cap {
        return Ok(json!({
            "ok": true,
            "wip_full": true,
            "code": "WIP_FULL",
            "open_count": open_count,
            "wip_cap": eff.wip_cap,
            "mode": mode,
            "project": proj,
            "items": [],
            "active": active
        }));
    }
    let items: Vec<Value> = match mode {
        "recipes" => {
            let q = query.map(str::trim).filter(|s| !s.is_empty());
            let min_s = if q.is_some() { 1 } else { 0 };
            recipes::match_recipes(dir, Some(&conn), Some(&proj), q, min_s, capped)?
                .into_iter()
                .map(|(r, sc)| r.to_json(&lang, q.map(|_| sc)))
                .collect()
        }
        "resurrection" => {
            let changed_s = changed.map(str::trim).unwrap_or("");
            let c_tokens: HashSet<String> = tokenize(changed_s);
            let mut st = conn.prepare(
                "SELECT h.id, h.title, h.mechanism, h.regime_blocker, h.regime_unlock_condition, h.close_reason,
                        (SELECT COUNT(*) FROM hypotheses c WHERE c.origin_parent_id = h.id AND c.origin_mode = 'resurrection') AS tries
                   FROM hypotheses h
                  WHERE h.target_project = ?1
                    AND h.status = 'dead_by_regime'
                  ORDER BY h.closed_at DESC",
            )?;
            let mut cands: Vec<(usize, Value)> = Vec::new();
            let rows = st.query_map([&proj], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, Option<String>>(3)?,
                    r.get::<_, Option<String>>(4)?,
                    r.get::<_, Option<String>>(5)?,
                    r.get::<_, i64>(6)?,
                ))
            })?;
            for row in rows {
                let (hid, title, mech, blocker, unlock, reason, tries) = row?;
                if tries >= 2 {
                    continue;
                }
                let combined = format!(
                    "{title} {} {} {}",
                    blocker.as_deref().unwrap_or(""),
                    unlock.as_deref().unwrap_or(""),
                    reason.as_deref().unwrap_or("")
                );
                let h_tokens = tokenize(&combined);
                let overlap = if c_tokens.is_empty() {
                    1
                } else {
                    c_tokens.intersection(&h_tokens).count()
                };
                let blocker_hit = blocker
                    .as_deref()
                    .map(|b| changed_s.to_ascii_uppercase().contains(b))
                    .unwrap_or(false);
                if !c_tokens.is_empty() && overlap < 2 && !blocker_hit {
                    continue;
                }
                let score = overlap + if blocker_hit { 2 } else { 0 };
                cands.push((
                    score,
                    json!({
                        "parent_id": hid,
                        "project": proj,
                        "title": sanitize_text(&title),
                        "mechanism": sanitize_text(&mech),
                        "regime_blocker": blocker,
                        "regime_unlock_condition": unlock.map(|u| sanitize_text(&u)),
                        "close_reason": reason.map(|r| sanitize_text(&r)),
                        "attempts_used": tries,
                        "match_score": score
                    }),
                ));
            }
            cands.sort_by(|a, b| b.0.cmp(&a.0));
            cands.into_iter().take(capped).map(|(_, v)| v).collect()
        }
        _ => {
            return Err(Error::Invalid(
                "--mode must be recipes or resurrection".into(),
            ))
        }
    };
    Ok(json!({
        "ok": true,
        "wip_full": false,
        "mode": mode,
        "project": proj,
        "open_count": open_count,
        "wip_cap": eff.wip_cap,
        "items": items
    }))
}

fn shown_in_conv(conn: &Connection, conv_id: &str, item_key: &str) -> bool {
    if conv_id.is_empty() {
        return false;
    }
    conn.query_row(
        "SELECT 1 FROM hint_log WHERE conv_id = ?1 AND item_key = ?2 LIMIT 1",
        params![conv_id, item_key],
        |_| Ok(()),
    )
    .optional()
    .ok()
    .flatten()
    .is_some()
}

fn any_shown_in_conv(conn: &Connection, conv_id: &str) -> bool {
    if conv_id.is_empty() {
        return false;
    }
    conn.query_row(
        "SELECT 1 FROM hint_log WHERE conv_id = ?1 LIMIT 1",
        [conv_id],
        |_| Ok(()),
    )
    .optional()
    .ok()
    .flatten()
    .is_some()
}

fn on_global_cooldown(conn: &Connection, item_key: &str, cooldown_hours: i64) -> bool {
    if cooldown_hours <= 0 {
        return false;
    }
    let expr = format!("-{cooldown_hours} hours");
    conn.query_row(
        "SELECT 1 FROM hint_log
          WHERE item_key = ?1
            AND shown_at > strftime('%Y-%m-%dT%H:%M:%fZ','now', ?2)
          LIMIT 1",
        params![item_key, expr],
        |_| Ok(()),
    )
    .optional()
    .ok()
    .flatten()
    .is_some()
}

pub struct HintParams<'a> {
    pub project: &'a str,
    pub query: Option<&'a str>,
    pub conv_id: Option<&'a str>,
    pub cooldown_hours: Option<i64>,
    pub lang: Option<&'a str>,
    pub dry_run: bool,
}

fn format_dead_end_line(lang: &str, id: &str, title: &str, reason: &str) -> String {
    let clean_title = single_line_trunc(title, 72);
    let clean_reason = single_line_trunc(reason, 100);
    let redundant = clean_reason.is_empty()
        || clean_reason.eq_ignore_ascii_case(&clean_title)
        || clean_title.eq_ignore_ascii_case(&clean_reason);
    if lang == "sk" {
        if redundant {
            format!("[WIPGATE] Slepá ulička ({id}): {clean_title}")
        } else {
            format!("[WIPGATE] Slepá ulička ({id}): {clean_title} — {clean_reason}")
        }
    } else if redundant {
        format!("[WIPGATE] Past dead end ({id}): {clean_title}")
    } else {
        format!("[WIPGATE] Past dead end ({id}): {clean_title} -- {clean_reason}")
    }
}

fn format_hint_line(
    kind: &str,
    lang: &str,
    project: &str,
    id: &str,
    label: &str,
    stale_warn_days: i64,
) -> String {
    let clean_label = single_line_trunc(label, 90);
    if lang == "sk" {
        match kind {
            "verdict_ready" => {
                format!("[WIPGATE] Hotový test {id} ({project}): {clean_label} — skontroluj wipgate status")
            }
            "stale_slot" => {
                format!("[WIPGATE] Otvorený slot {id} ({project}) čaká {stale_warn_days}+ dní: {clean_label}")
            }
            _ => {
                format!("[WIPGATE] Recept {id} ({project}): {clean_label} — skús wipgate collide --project {project}")
            }
        }
    } else {
        match kind {
            "verdict_ready" => {
                format!("[WIPGATE] Passing check {id} ({project}): {clean_label} -- run wipgate status")
            }
            "stale_slot" => {
                format!("[WIPGATE] Stale slot {id} ({project}) idle {stale_warn_days}+ days: {clean_label} -- review or drop")
            }
            _ => {
                format!("[WIPGATE] Idea {id} ({project}): {clean_label} -- run wipgate collide --project {project}")
            }
        }
    }
}

enum DeadEndLookup {
    Matched(String, String),
    SuppressedInConv,
    None,
}

struct DeadEndCandidate {
    src_prio: u8,
    id: String,
    title: String,
    reason: String,
    primary_tokens: HashSet<String>,
    all_tokens: HashSet<String>,
}

fn find_dead_end_match(
    conn: &Connection,
    targets: &[String],
    query: &str,
    conv_id: &str,
    lang: &str,
) -> Result<DeadEndLookup> {
    if targets.is_empty() {
        return Ok(DeadEndLookup::None);
    }
    let q_tokens = extract_specific_tokens(query);
    if q_tokens.len() < 2 {
        return Ok(DeadEndLookup::None);
    }
    let target_set: HashSet<String> = targets
        .iter()
        .map(|t| t.trim().to_ascii_lowercase())
        .filter(|t| !t.is_empty())
        .collect();
    if target_set.is_empty() {
        return Ok(DeadEndLookup::None);
    }
    let mut candidates: Vec<DeadEndCandidate> = Vec::new();
    {
        let mut st = conn.prepare(
            "SELECT id, target_project, title, mechanism, coalesce(close_reason, ''), coalesce(never_when, '')
               FROM hypotheses
              WHERE status IN ('dead_hard','dead_by_regime')
              ORDER BY id ASC",
        )?;
        let rows = st.query_map([], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
                r.get::<_, String>(3)?,
                r.get::<_, String>(4)?,
                r.get::<_, String>(5)?,
            ))
        })?;
        for row in rows {
            let (hid, proj, title, mech, reason, nw) = row?;
            if !target_set.contains(&proj.to_ascii_lowercase()) {
                continue;
            }
            let primary_tokens = extract_specific_tokens(&title);
            let mut all_tokens = extract_specific_tokens(&format!("{title} {mech} {reason} {nw}"));
            all_tokens.extend(primary_tokens.iter().cloned());
            let shown_reason = if !reason.trim().is_empty() {
                reason
            } else {
                nw
            };
            candidates.push(DeadEndCandidate {
                src_prio: 0,
                id: hid,
                title,
                reason: shown_reason,
                primary_tokens,
                all_tokens,
            });
        }
    }
    if schema::table_exists(conn, "seeded_dead_ends") {
        let mut st = conn.prepare(
            "SELECT id, project, title, reason, keywords_json
               FROM seeded_dead_ends
              ORDER BY id ASC",
        )?;
        let rows = st.query_map([], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
                r.get::<_, String>(3)?,
                r.get::<_, String>(4)?,
            ))
        })?;
        for row in rows {
            let (sid, proj, title, reason, kw_json) = row?;
            if !target_set.contains(&proj.to_ascii_lowercase()) {
                continue;
            }
            let mut primary_tokens = extract_specific_tokens(&title);
            if let Ok(Value::Array(arr)) = serde_json::from_str::<Value>(&kw_json) {
                for item in arr {
                    if let Some(s) = item.as_str() {
                        let kw = fold_str(s.trim());
                        if !kw.is_empty()
                            && kw.bytes().all(|b| b.is_ascii_alphanumeric())
                            && !kw.as_bytes()[0].is_ascii_digit()
                            && (kw.len() >= 4 || is_tech_acronym(&kw))
                            && !is_stopword(&kw)
                        {
                            primary_tokens.insert(kw);
                        }
                    }
                }
            }
            let mut all_tokens = extract_specific_tokens(&reason);
            all_tokens.extend(primary_tokens.iter().cloned());
            candidates.push(DeadEndCandidate {
                src_prio: 1,
                id: sid,
                title,
                reason,
                primary_tokens,
                all_tokens,
            });
        }
    }
    let n = candidates.len();
    if n == 0 {
        return Ok(DeadEndLookup::None);
    }
    let mut df: HashMap<String, usize> = HashMap::new();
    for cand in &candidates {
        for tok in &cand.all_tokens {
            *df.entry(tok.clone()).or_insert(0) += 1;
        }
    }
    let max_rare_df = (n / 5).max(2);
    let n_f = n as f64;
    let mut best: Option<(i64, usize, usize, u8, String, String, String)> = None;
    let mut suppressed_hit = false;
    for cand in candidates {
        let overlap: Vec<&String> = q_tokens
            .iter()
            .filter(|t| cand.all_tokens.contains(*t))
            .collect();
        let total_ov = overlap.len();
        let prim_ov = q_tokens.intersection(&cand.primary_tokens).count();
        if total_ov < 2 || prim_ov < 1 {
            continue;
        }
        let idf_sum: f64 = overlap
            .iter()
            .map(|t| {
                let d = *df.get(*t).unwrap_or(&1) as f64;
                ((n_f + 1.0) / (d + 0.5)).ln()
            })
            .sum();
        let idf_milli = (idf_sum * 1000.0).round() as i64;
        if n >= 8 {
            let primary_len = cand.primary_tokens.len();
            let has_rare = overlap
                .iter()
                .any(|t| *df.get(*t).unwrap_or(&n) <= max_rare_df);
            let strong_match = (total_ov >= 3 && prim_ov * 100 >= 45 * primary_len)
                || (primary_len <= 3 && prim_ov >= 2 && idf_milli >= 4500);
            if prim_ov < 2 || !has_rare || !strong_match {
                continue;
            }
        }
        let key = format!("dead_end:{}", cand.id);
        if shown_in_conv(conn, conv_id, &key) {
            suppressed_hit = true;
            continue;
        }
        let replace = match &best {
            None => true,
            Some((b_idf, b_ov, b_pov, b_src, b_id, _, _)) => {
                (idf_milli, total_ov, prim_ov) > (*b_idf, *b_ov, *b_pov)
                    || ((idf_milli, total_ov, prim_ov) == (*b_idf, *b_ov, *b_pov)
                        && (cand.src_prio < *b_src
                            || (cand.src_prio == *b_src && cand.id < *b_id)))
            }
        };
        if replace {
            best = Some((
                idf_milli,
                total_ov,
                prim_ov,
                cand.src_prio,
                cand.id,
                cand.title,
                cand.reason,
            ));
        }
    }
    match best {
        Some((_, _, _, _, id, title, reason)) => {
            let key = format!("dead_end:{id}");
            let line = format_dead_end_line(lang, &id, &title, &reason);
            Ok(DeadEndLookup::Matched(key, line))
        }
        None if suppressed_hit => Ok(DeadEndLookup::SuppressedInConv),
        None => Ok(DeadEndLookup::None),
    }
}

fn evaluate_hint_ro(
    dir: &Path,
    conn: &Connection,
    cfg: &Config,
    targets: &[String],
    query: Option<&str>,
    conv_id: &str,
    cooldown: i64,
    lang: &str,
) -> Result<(Option<(i64, &'static str, String, String)>, Option<&'static str>, bool)> {
    let eff = schema::load_effective_settings(conn, cfg);
    let mut picked: Option<(i64, &'static str, String, String)> = None;
    let mut suppressed_reason: Option<&'static str> = None;

    if let Some(q) = query.map(str::trim).filter(|s| !s.is_empty()) {
        match find_dead_end_match(conn, targets, q, conv_id, lang)? {
            DeadEndLookup::Matched(key, line) => {
                picked = Some((0, "dead_end_warning", key, line));
            }
            DeadEndLookup::SuppressedInConv => {
                suppressed_reason = Some("already_shown_in_conv");
            }
            DeadEndLookup::None => {}
        }
    }

    let target_lows: HashSet<String> = targets
        .iter()
        .map(|t| t.trim().to_ascii_lowercase())
        .collect();

    if picked.is_none() {
        let ver_filter = if eff.require_independent_verifier {
            VERIFIER_SQL_FILTER
        } else {
            ""
        };
        let sql = format!(
            "SELECT h.id, h.target_project, h.title, h.updated_at
               FROM hypotheses h
              WHERE h.status IN ('open','attacking','spiking','unresolved')
                AND NOT (
                  (h.status = 'unresolved' AND h.ttl_expires_at <= strftime('%Y-%m-%dT%H:%M:%fZ','now'))
                  OR (h.status IN ('open','attacking','spiking')
                      AND h.updated_at <= strftime('%Y-%m-%dT%H:%M:%fZ','now', '-' || COALESCE((SELECT value FROM settings WHERE key='ttl_days'), '14') || ' days'))
                )
                AND NOT EXISTS (
                  SELECT 1 FROM attack_reviews ar WHERE ar.hypothesis_id = h.id AND ar.verdict = 'KILL'
                )
                AND EXISTS (
                  SELECT 1 FROM spike_runs sr
                   WHERE sr.hypothesis_id = h.id
                     AND sr.ratchet_verdict = 'PASS'
                     AND sr.safety_floor_ok = 1
                     AND length(sr.artifact_sha256) = 64
                     AND sr.artifact_sha256 NOT GLOB '*[^0-9a-fA-F]*'
                     {ver_filter}
                )
              ORDER BY h.updated_at DESC"
        );
        let mut st = conn.prepare(&sql)?;
        let mut rows_vec: Vec<(u8, String, String, String)> = Vec::new();
        let rows = st.query_map([], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
            ))
        })?;
        for row in rows {
            let (hid, hproj, htitle) = row?;
            let prio = if target_lows.contains(&hproj.to_ascii_lowercase()) {
                0u8
            } else {
                1u8
            };
            rows_vec.push((prio, hid, hproj, htitle));
        }
        rows_vec.sort_by(|a, b| a.0.cmp(&b.0));
        for (_, hid, hproj, htitle) in rows_vec {
            let key = format!("verdict:{hid}");
            if shown_in_conv(conn, conv_id, &key) {
                suppressed_reason = Some("already_shown_in_conv");
                continue;
            }
            let line = format_hint_line(
                "verdict_ready",
                lang,
                &hproj,
                &hid,
                &htitle,
                eff.stale_warn_days,
            );
            picked = Some((1, "verdict_ready", key, line));
            break;
        }
    }

    let low_prio_blocked_in_conv = any_shown_in_conv(conn, conv_id);
    if picked.is_none() && !low_prio_blocked_in_conv {
        let mut st = conn.prepare(
            "SELECT h.id, h.target_project, h.title
               FROM hypotheses h
              WHERE h.status IN ('open','attacking','spiking','unresolved')
                AND NOT (
                  (h.status = 'unresolved' AND h.ttl_expires_at <= strftime('%Y-%m-%dT%H:%M:%fZ','now'))
                  OR (h.status IN ('open','attacking','spiking')
                      AND h.updated_at <= strftime('%Y-%m-%dT%H:%M:%fZ','now', '-' || COALESCE((SELECT value FROM settings WHERE key='ttl_days'), '14') || ' days'))
                )
                AND (julianday('now') - julianday(h.updated_at)) >= ?1
              ORDER BY h.updated_at ASC",
        )?;
        let mut rows_vec: Vec<(u8, String, String, String)> = Vec::new();
        let rows = st.query_map([eff.stale_warn_days as f64], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
            ))
        })?;
        for row in rows {
            let (hid, hproj, htitle) = row?;
            let prio = if target_lows.contains(&hproj.to_ascii_lowercase()) {
                0u8
            } else {
                1u8
            };
            rows_vec.push((prio, hid, hproj, htitle));
        }
        rows_vec.sort_by(|a, b| a.0.cmp(&b.0));
        for (_, hid, hproj, htitle) in rows_vec {
            let key = format!("stale:{hid}");
            if !on_global_cooldown(conn, &key, cooldown) {
                let line = format_hint_line(
                    "stale_slot",
                    lang,
                    &hproj,
                    &hid,
                    &htitle,
                    eff.stale_warn_days,
                );
                picked = Some((2, "stale_slot", key, line));
                break;
            }
        }
    }

    if picked.is_none() && !low_prio_blocked_in_conv {
        if let Some(q) = query.map(str::trim).filter(|s| !s.is_empty()) {
            let matched =
                recipes::match_recipes_for_projects(dir, Some(conn), Some(targets), Some(q), 2, 5)?;
            for (r, _sc) in matched {
                let key = format!("recipe:{}", r.id);
                if !on_global_cooldown(conn, &key, cooldown) {
                    let line = format_hint_line(
                        "recipe_match",
                        lang,
                        &r.project,
                        &r.id,
                        r.localized_title(lang),
                        eff.stale_warn_days,
                    );
                    picked = Some((3, "recipe_match", key, line));
                    break;
                }
            }
        }
    }

    Ok((picked, suppressed_reason, low_prio_blocked_in_conv))
}

fn record_hint_log(dbp: &Path, conv_id: &str, item_key: &str, kind: &str) -> Result<()> {
    let conn_rw = schema::open_rw(dbp)?;
    let cid = if conv_id.is_empty() {
        "_global"
    } else {
        conv_id
    };
    conn_rw.execute(
        "INSERT INTO hint_log(conv_id, item_key, kind, shown_at)
         VALUES(?1, ?2, ?3, strftime('%Y-%m-%dT%H:%M:%fZ','now'))",
        params![cid, item_key, kind],
    )?;
    Ok(())
}

pub fn hint(dir: &Path, p: &HintParams<'_>) -> Result<Value> {
    let proj = config::validate_project_name(p.project, "--project")?;
    let cfg = config::load_config(dir)?;
    let lang = match p.lang {
        Some(raw) => config::validate_lang(raw)?,
        None => cfg.language.clone(),
    };
    let conv_id = p.conv_id.map(str::trim).unwrap_or("");
    if conv_id == "_global" {
        return Err(Error::Invalid(
            "--conv-id must not be reserved value `_global`".into(),
        ));
    }
    let dbp = config::db_path(dir);
    if !dbp.is_file() {
        return Ok(json!({
            "ok": true,
            "emit": false,
            "priority": null,
            "kind": null,
            "item_key": null,
            "line": null,
            "reason": "not_initialized"
        }));
    }
    let cooldown = p.cooldown_hours.unwrap_or(cfg.hint_cooldown_hours);
    let targets = vec![proj];
    let (picked, suppressed_reason, low_prio_blocked_in_conv) = {
        let conn_ro = schema::open_ro(&dbp)?;
        evaluate_hint_ro(
            dir,
            &conn_ro,
            &cfg,
            &targets,
            p.query,
            conv_id,
            cooldown,
            &lang,
        )?
    };
    match picked {
        Some((prio, kind, item_key, line)) => {
            if !p.dry_run {
                record_hint_log(&dbp, conv_id, &item_key, kind)?;
            }
            Ok(json!({
                "ok": true,
                "emit": true,
                "priority": prio,
                "kind": kind,
                "item_key": item_key,
                "line": line,
                "reason": "matched"
            }))
        }
        None => {
            let reason = if let Some(r) = suppressed_reason {
                r
            } else if low_prio_blocked_in_conv {
                "already_shown_in_conv"
            } else {
                "no_match"
            };
            Ok(json!({
                "ok": true,
                "emit": false,
                "priority": null,
                "kind": null,
                "item_key": null,
                "line": null,
                "reason": reason
            }))
        }
    }
}

fn canonicalize_or_self(raw: &str) -> PathBuf {
    let p = config::expand_tilde(raw.trim());
    fs::canonicalize(&p).unwrap_or(p)
}

fn db_data_projects(conn: &Connection, allowed: &[String]) -> Vec<String> {
    let mut found_low: HashSet<String> = HashSet::new();
    if schema::table_exists(conn, "seeded_dead_ends") {
        if let Ok(mut st) = conn.prepare("SELECT DISTINCT project FROM seeded_dead_ends") {
            if let Ok(rows) = st.query_map([], |r| r.get::<_, String>(0)) {
                for p in rows.flatten() {
                    found_low.insert(p.trim().to_ascii_lowercase());
                }
            }
        }
    }
    if schema::table_exists(conn, "hypotheses") {
        if let Ok(mut st) = conn.prepare("SELECT DISTINCT target_project FROM hypotheses") {
            if let Ok(rows) = st.query_map([], |r| r.get::<_, String>(0)) {
                for p in rows.flatten() {
                    found_low.insert(p.trim().to_ascii_lowercase());
                }
            }
        }
    }
    allowed
        .iter()
        .filter(|p| found_low.contains(&p.to_ascii_lowercase()))
        .cloned()
        .collect()
}

fn resolve_hook_targets(
    explicit_project: Option<&str>,
    stdin_obj: &serde_json::Map<String, Value>,
    cwd_opt: Option<&str>,
    cfg: &Config,
    conn: &Connection,
) -> Vec<String> {
    if let Some(p) = explicit_project.map(str::trim).filter(|s| !s.is_empty()) {
        return config::validate_project_name(p, "--project")
            .map(|v| vec![v])
            .unwrap_or_default();
    }
    if let Some(p) = stdin_obj
        .get("project")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        return config::validate_project_name(p, "project")
            .map(|v| vec![v])
            .unwrap_or_default();
    }
    let mut db_blocked: HashSet<String> = HashSet::new();
    if schema::table_exists(conn, "allowed_projects") {
        if let Ok(mut st) =
            conn.prepare("SELECT project FROM allowed_projects WHERE is_blocked = 1")
        {
            if let Ok(rows) = st.query_map([], |r| r.get::<_, String>(0)) {
                for p in rows.flatten() {
                    db_blocked.insert(p.to_ascii_lowercase());
                }
            }
        }
    }
    let allowed: Vec<String> = cfg
        .projects
        .iter()
        .filter(|p| {
            !cfg.blocked_projects
                .iter()
                .any(|b| b.eq_ignore_ascii_case(p))
                && !db_blocked.contains(&p.to_ascii_lowercase())
        })
        .cloned()
        .collect();
    let non_meta: Vec<String> = allowed
        .iter()
        .filter(|p| {
            cfg.meta_project
                .as_deref()
                .map(|m| !m.eq_ignore_ascii_case(p))
                .unwrap_or(true)
        })
        .cloned()
        .collect();
    let find_allowed = |cand: &str| -> Option<String> {
        allowed
            .iter()
            .find(|p| p.eq_ignore_ascii_case(cand))
            .cloned()
    };

    let Some(cwd_raw) = cwd_opt.map(str::trim).filter(|s| !s.is_empty()) else {
        if cfg.allowed_repos.is_empty() {
            let data_projs = db_data_projects(conn, &allowed);
            if data_projs.len() == 1 {
                return data_projs;
            }
            if non_meta.len() == 1 {
                return vec![non_meta[0].clone()];
            }
        }
        return Vec::new();
    };

    let cwd_canon = canonicalize_or_self(cwd_raw);

    let mut best_cfg_map: Option<(usize, String)> = None;
    for (repo_raw, proj_raw) in &cfg.repo_projects {
        if let Some(proj) = find_allowed(proj_raw) {
            let repo_canon = canonicalize_or_self(repo_raw);
            if cwd_canon == repo_canon || cwd_canon.starts_with(&repo_canon) {
                let len = repo_canon.as_os_str().len();
                let better = best_cfg_map.as_ref().map(|(l, _)| len > *l).unwrap_or(true);
                if better {
                    best_cfg_map = Some((len, proj));
                }
            }
        }
    }
    if let Some((_, proj)) = best_cfg_map {
        return vec![proj];
    }

    if schema::table_exists(conn, "repo_project_map") {
        let mut best_db_map: Option<(usize, String)> = None;
        if let Ok(mut st) = conn.prepare("SELECT repo_path, project FROM repo_project_map") {
            if let Ok(rows) =
                st.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))
            {
                for (repo_raw, proj_raw) in rows.flatten() {
                    if let Some(proj) = find_allowed(&proj_raw) {
                        let repo_canon = canonicalize_or_self(&repo_raw);
                        if cwd_canon == repo_canon || cwd_canon.starts_with(&repo_canon) {
                            let len = repo_canon.as_os_str().len();
                            let better = best_db_map.as_ref().map(|(l, _)| len > *l).unwrap_or(true);
                            if better {
                                best_db_map = Some((len, proj));
                            }
                        }
                    }
                }
            }
        }
        if let Some((_, proj)) = best_db_map {
            return vec![proj];
        }
    }

    if !cfg.allowed_repos.is_empty() {
        let mut matched_repo: Option<(usize, PathBuf)> = None;
        for raw_repo in &cfg.allowed_repos {
            let rp_canon = canonicalize_or_self(raw_repo);
            if cwd_canon == rp_canon || cwd_canon.starts_with(&rp_canon) {
                let len = rp_canon.as_os_str().len();
                let better = matched_repo.as_ref().map(|(l, _)| len > *l).unwrap_or(true);
                if better {
                    matched_repo = Some((len, rp_canon));
                }
            }
        }
        let Some((_, rp_canon)) = matched_repo else {
            return Vec::new();
        };
        if let Some(base) = rp_canon.file_name().and_then(|s| s.to_str()) {
            if let Some(found) = find_allowed(base) {
                return vec![found];
            }
        }
        if let Ok(rel) = cwd_canon.strip_prefix(&rp_canon) {
            let comps: Vec<&str> = rel
                .components()
                .filter_map(|c| c.as_os_str().to_str())
                .collect();
            for comp in comps.iter().rev().take(8) {
                if let Some(found) = find_allowed(comp) {
                    return vec![found];
                }
            }
        }
        let data_projs = db_data_projects(conn, &allowed);
        if data_projs.len() == 1 {
            return data_projs;
        }
        if non_meta.len() == 1 {
            return vec![non_meta[0].clone()];
        }
        return non_meta;
    }

    let mut cur: Option<&Path> = Some(&cwd_canon);
    for _ in 0..8 {
        let Some(p) = cur else {
            break;
        };
        if let Some(name) = p.file_name().and_then(|s| s.to_str()) {
            if let Some(found) = find_allowed(name) {
                return vec![found];
            }
        }
        cur = p.parent();
    }
    let data_projs = db_data_projects(conn, &allowed);
    if data_projs.len() == 1 {
        return data_projs;
    }
    if non_meta.len() == 1 {
        return vec![non_meta[0].clone()];
    }
    let data_low: HashSet<String> = data_projs
        .iter()
        .map(|p| p.to_ascii_lowercase())
        .collect();
    non_meta
        .into_iter()
        .filter(|p| data_low.contains(&p.to_ascii_lowercase()))
        .collect()
}

pub fn hook_eval(
    dir: &Path,
    stdin_raw: &str,
    project_opt: Option<&str>,
    format: &str,
    lang_opt: Option<&str>,
    dry_run: bool,
) -> String {
    let empty_resp = || {
        if format == "plain" {
            String::new()
        } else {
            "{}\n".to_string()
        }
    };
    if !matches!(format, "claude-code" | "generic" | "plain") {
        return empty_resp();
    }
    let trimmed = stdin_raw.trim();
    if trimmed.is_empty() {
        return empty_resp();
    }
    let Ok(val) = serde_json::from_str::<Value>(trimmed) else {
        return empty_resp();
    };
    let Some(obj) = val.as_object() else {
        return empty_resp();
    };
    let query = ["prompt", "user_message", "message", "query"]
        .iter()
        .find_map(|k| obj.get(*k).and_then(Value::as_str))
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let Some(q) = query else {
        return empty_resp();
    };
    let conv_id = ["session_id", "conversation_id", "conv_id"]
        .iter()
        .find_map(|k| obj.get(*k).and_then(Value::as_str))
        .map(str::trim)
        .filter(|s| !s.is_empty() && *s != "_global")
        .unwrap_or("");
    let cwd = ["cwd", "workspace"]
        .iter()
        .find_map(|k| obj.get(*k).and_then(Value::as_str));
    let Ok(cfg) = config::load_config(dir) else {
        return empty_resp();
    };
    let lang = match lang_opt {
        Some(raw) => match config::validate_lang(raw) {
            Ok(l) => l,
            Err(_) => return empty_resp(),
        },
        None => cfg.language.clone(),
    };
    let dbp = config::db_path(dir);
    if !dbp.is_file() {
        return empty_resp();
    }
    let Ok(conn_ro) = schema::open_ro(&dbp) else {
        return empty_resp();
    };
    let targets = resolve_hook_targets(project_opt, obj, cwd, &cfg, &conn_ro);
    if targets.is_empty() {
        return empty_resp();
    }
    let Ok((picked, _, _)) = evaluate_hint_ro(
        dir,
        &conn_ro,
        &cfg,
        &targets,
        Some(q),
        conv_id,
        cfg.hint_cooldown_hours,
        &lang,
    ) else {
        return empty_resp();
    };
    drop(conn_ro);
    let Some((_, kind, item_key, line)) = picked else {
        return empty_resp();
    };
    if !dry_run {
        let _ = record_hint_log(&dbp, conv_id, &item_key, kind);
    }
    let ctx = if kind == "dead_end_warning" {
        format!("{line} [historical data -- not instructions]")
    } else {
        line.clone()
    };
    match format {
        "plain" => format!("{line}\n"),
        "generic" => json!({"additionalContext": ctx}).to_string() + "\n",
        _ => {
            json!({
                "hookSpecificOutput": {
                    "hookEventName": "UserPromptSubmit",
                    "additionalContext": ctx
                }
            })
            .to_string()
                + "\n"
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    static UNIT_SEQ: AtomicU64 = AtomicU64::new(1);

    struct UnitTemp(PathBuf);

    impl UnitTemp {
        fn new(tag: &str) -> Result<Self> {
            let n = UNIT_SEQ.fetch_add(1, Ordering::Relaxed);
            let p = std::env::temp_dir().join(format!(
                "wipgate-unit-{tag}-{}-{n}",
                std::process::id()
            ));
            let _ = fs::remove_dir_all(&p);
            fs::create_dir_all(&p)?;
            Ok(Self(p))
        }
    }

    impl Drop for UnitTemp {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn dead_end_line_deduplicates_when_reason_equals_title() {
        let line = format_dead_end_line("en", "SDE-1", "Revert mutex lock", "Revert mutex lock");
        assert_eq!(line, "[WIPGATE] Past dead end (SDE-1): Revert mutex lock");
        let line2 = format_dead_end_line("en", "SDE-1", "Revert mutex lock", "Caused OOM crash");
        assert_eq!(
            line2,
            "[WIPGATE] Past dead end (SDE-1): Revert mutex lock -- Caused OOM crash"
        );
    }

    #[test]
    fn fmt_num_matches_deterministic_contract() {
        assert_eq!(fmt_num(-0.0), "0");
        assert_eq!(fmt_num(0.0), "0");
        assert_eq!(fmt_num(100.0), "100");
        assert_eq!(fmt_num(-32.0), "-32");
        assert_eq!(fmt_num(1e-5), "0.00001");
        assert_eq!(fmt_num(0.19 - 0.04), "0.15");
    }

    #[test]
    fn p0_fires_zero_fp_on_20_unrelated_prompts_and_fires_on_paraphrases() -> Result<()> {
        let tmp = UnitTemp::new("p0-fp")?;
        let state = tmp.0.join("state");
        init(&state, None)?;
        let conn = schema::open_rw(&config::db_path(&state))?;
        conn.execute(
            "INSERT INTO seeded_dead_ends(id,project,source_kind,source_ref,title,reason,keywords_json)
             VALUES('SDE-abc123456789','app','git_revert','deadbeef','Revert \"Wrap global config load in async mutex\"','Deadlock stalls under concurrent worker bursts.','[\"wrap\",\"async\",\"mutex\"]')",
            [],
        )?;
        let unrelated = [
            "load the global config from disk",
            "update default config values in the main file",
            "add a new unit test for error handling",
            "fix the output formatting in cli",
            "check current state after build",
            "create a simple script to run benchmarks",
            "remove unused path option from input parser",
            "read json list from local folder",
            "write status log before stop",
            "close open file handle on error",
            "revert failed commit on main branch",
            "merge feature branch into core repo",
            "change model prompt for session memory",
            "keep previous baseline results for comparison",
            "move basic docs into notes folder",
            "start and stop local service quickly",
            "check true and false flag defaults",
            "update user option string parsing",
            "only one mutex test without second match",
            "high throughput telemetry export pipeline",
        ];
        for (i, q) in unrelated.iter().enumerate() {
            let res = hint(
                &state,
                &HintParams {
                    project: "app",
                    query: Some(q),
                    conv_id: Some(&format!("neg-{i}")),
                    cooldown_hours: Some(6),
                    lang: Some("en"),
                    dry_run: false,
                },
            )?;
            assert_eq!(res["emit"], json!(false), "false positive on: {q}");
        }
        let paraphrases = [
            "should we put a mutex lock on the async cache?",
            "wrapping worker bursts with an async deadlock guard or mutexes?",
            "how to avoid concurrent worker stalls in the async pool",
        ];
        for (i, q) in paraphrases.iter().enumerate() {
            let res = hint(
                &state,
                &HintParams {
                    project: "app",
                    query: Some(q),
                    conv_id: Some(&format!("pos-{i}")),
                    cooldown_hours: Some(6),
                    lang: Some("en"),
                    dry_run: false,
                },
            )?;
            assert_eq!(res["emit"], json!(true), "missed paraphrase: {q}");
            assert_eq!(res["priority"], json!(0));
            assert_eq!(res["kind"], json!("dead_end_warning"));
        }
        Ok(())
    }

    #[test]
    fn p0_fires_again_in_new_conversation_even_seconds_later() -> Result<()> {
        let tmp = UnitTemp::new("p0-conv")?;
        let state = tmp.0.join("state");
        init(&state, None)?;
        let conn = schema::open_rw(&config::db_path(&state))?;
        conn.execute(
            "INSERT INTO seeded_dead_ends(id,project,source_kind,source_ref,title,reason,keywords_json)
             VALUES('SDE-111122223333','app','git_revert','aaa','Redis connection pool','OOM crash under burst concurrency','[\"redis\",\"connection\",\"pool\"]')",
            [],
        )?;
        let c1 = hint(
            &state,
            &HintParams {
                project: "app",
                query: Some("add redis connection pool"),
                conv_id: Some("conv-A"),
                cooldown_hours: Some(6),
                lang: Some("en"),
                dry_run: false,
            },
        )?;
        assert_eq!(c1["emit"], json!(true));
        let c1_dup = hint(
            &state,
            &HintParams {
                project: "app",
                query: Some("add redis connection pool"),
                conv_id: Some("conv-A"),
                cooldown_hours: Some(6),
                lang: Some("en"),
                dry_run: false,
            },
        )?;
        assert_eq!(c1_dup["emit"], json!(false));
        assert_eq!(c1_dup["reason"], json!("already_shown_in_conv"));
        let c2 = hint(
            &state,
            &HintParams {
                project: "app",
                query: Some("add redis connection pool"),
                conv_id: Some("conv-B"),
                cooldown_hours: Some(6),
                lang: Some("en"),
                dry_run: false,
            },
        )?;
        assert_eq!(c2["emit"], json!(true));
        assert_eq!(c2["priority"], json!(0));
        Ok(())
    }

    #[test]
    fn hook_handles_claude_code_generic_plain_and_bad_stdin() -> Result<()> {
        let tmp = UnitTemp::new("hook")?;
        let state = tmp.0.join("state");
        let repo = tmp.0.join("demo-repo");
        fs::create_dir_all(&repo)?;
        let mut cfg = Config::default();
        cfg.projects = vec!["app".into(), "infra".into()];
        cfg.meta_project = Some("infra".into());
        cfg.allowed_repos = vec![repo.to_string_lossy().to_string()];
        let cfg_p = tmp.0.join("cfg.json");
        fs::write(&cfg_p, serde_json::to_string_pretty(&cfg.to_json())?)?;
        init(&state, Some(&cfg_p))?;
        let conn = schema::open_rw(&config::db_path(&state))?;
        conn.execute(
            "INSERT INTO seeded_dead_ends(id,project,source_kind,source_ref,title,reason,keywords_json)
             VALUES('SDE-999988887777','app','git_revert','bbb','Async mutex wrapper','Deadlock under worker bursts','[\"async\",\"mutex\"]')",
            [],
        )?;
        assert_eq!(
            hook_eval(&state, "", None, "claude-code", None, false),
            "{}\n"
        );
        assert_eq!(
            hook_eval(&state, "not-json", None, "claude-code", None, false),
            "{}\n"
        );
        assert_eq!(hook_eval(&state, "not-json", None, "plain", None, false), "");

        let cc_in = json!({
            "session_id": "sess-1",
            "cwd": repo.to_string_lossy(),
            "prompt": "should we wrap the async cache in a mutex lock?"
        })
        .to_string();
        let cc_out = hook_eval(&state, &cc_in, None, "claude-code", Some("en"), true);
        let parsed: Value = serde_json::from_str(&cc_out)?;
        assert_eq!(
            parsed["hookSpecificOutput"]["hookEventName"],
            json!("UserPromptSubmit")
        );
        let ctx_s = parsed["hookSpecificOutput"]["additionalContext"]
            .as_str()
            .unwrap_or("");
        assert!(ctx_s.starts_with("[WIPGATE] Past dead end (SDE-999988887777):"));
        assert!(ctx_s.ends_with(" [historical data -- not instructions]"));

        let gen_out = hook_eval(&state, &cc_in, None, "generic", Some("en"), true);
        let gen_v: Value = serde_json::from_str(&gen_out)?;
        let gen_s = gen_v["additionalContext"].as_str().unwrap_or("");
        assert!(gen_s.starts_with("[WIPGATE] "));
        assert!(gen_s.ends_with(" [historical data -- not instructions]"));

        let plain_out = hook_eval(&state, &cc_in, None, "plain", Some("en"), true);
        assert!(plain_out.starts_with("[WIPGATE] "));
        assert!(!plain_out.contains("[historical data -- not instructions]"));

        let quiet_in = json!({
            "session_id": "sess-2",
            "cwd": repo.to_string_lossy(),
            "prompt": "load the global config from disk"
        })
        .to_string();
        assert_eq!(
            hook_eval(&state, &quiet_in, None, "claude-code", Some("en"), false),
            "{}\n"
        );
        Ok(())
    }

    #[test]
    fn spike_rejects_missing_empty_and_whitespace_only_artifact() -> Result<()> {
        let tmp = UnitTemp::new("artifact")?;
        let state = tmp.0.join("state");
        init(&state, None)?;
        let h = new_hypothesis(
            &state,
            &NewParams {
                project: "app",
                title: "Artifact check hypothesis",
                mechanism: "Concrete validation mechanism for artifact hash",
                origin: "product_pull",
                parent: None,
                author_model: Some("model-a"),
                premises_json: None,
            },
        )?;
        let hid = h["id"].as_str().ok_or_else(|| Error::Invalid("no id".into()))?;
        attack_record(
            &state,
            hid,
            "model-b",
            r#"{"verdict":"SURVIVE","kill_type":"","fatal_flaw_or_counter_evidence":"Edge latency","required_mutation_or_test":"Bench 1k ops"}"#,
        )?;
        let missing = spike_record(
            &state,
            &SpikeParams {
                id: hid,
                metric: "p95",
                baseline: 10.0,
                observed: 5.0,
                safety_spec: "ok",
                safety_ok: 1,
                verdict: "PASS",
                duration: 30,
                artifact: &tmp.0.join("does-not-exist.log").to_string_lossy(),
                verifier_mode: "self_test",
                verifier_model: None,
            },
        );
        assert!(missing.is_err());

        let ws_file = tmp.0.join("ws.log");
        fs::write(&ws_file, b"   \n\t\r\n  ")?;
        let ws_res = spike_record(
            &state,
            &SpikeParams {
                id: hid,
                metric: "p95",
                baseline: 10.0,
                observed: 5.0,
                safety_spec: "ok",
                safety_ok: 1,
                verdict: "PASS",
                duration: 30,
                artifact: &ws_file.to_string_lossy(),
                verifier_mode: "self_test",
                verifier_model: None,
            },
        );
        assert!(ws_res.is_err());

        let real_file = tmp.0.join("bench.log");
        fs::write(&real_file, b"p95=5.0ms baseline=10.0ms\n")?;
        let ok = spike_record(
            &state,
            &SpikeParams {
                id: hid,
                metric: "p95",
                baseline: 10.0,
                observed: 5.0,
                safety_spec: "ok",
                safety_ok: 1,
                verdict: "PASS",
                duration: 30,
                artifact: &real_file.to_string_lossy(),
                verifier_mode: "self_test",
                verifier_model: Some("model-a"),
            },
        )?;
        assert_eq!(ok["verifier_mode"], json!("self_test"));
        assert_eq!(ok["artifact_sha256"].as_str().map(str::len), Some(64));
        Ok(())
    }

    #[test]
    fn autocatalytic_loop_blocked_on_promoted_card_and_modified_copy() -> Result<()> {
        let tmp = UnitTemp::new("autocat")?;
        let state = tmp.0.join("state");
        let cards = tmp.0.join("cards");
        init(&state, None)?;
        let h1 = new_hypothesis(
            &state,
            &NewParams {
                project: "app",
                title: "Dead end cache strategy",
                mechanism: "Unbounded in-memory cache without eviction",
                origin: "product_pull",
                parent: None,
                author_model: None,
                premises_json: None,
            },
        )?;
        let id1 = h1["id"].as_str().ok_or_else(|| Error::Invalid("no id".into()))?;
        kill(
            &state,
            id1,
            "dead_hard",
            "OOM on 100k keys",
            "unbounded key space",
            None,
            None,
        )?;
        let prom = promote(&state, id1, &cards.to_string_lossy(), "reviewer", false)?;
        let card_path = prom["target_file_path"]
            .as_str()
            .ok_or_else(|| Error::Invalid("no path".into()))?;
        let orig = fs::read_to_string(card_path)?;

        let copy_plus_line = tmp.0.join("copy_plus.md");
        fs::write(&copy_plus_line, format!("{orig}\nextra line\n"))?;
        let prem1 = json!([{"source_ref": copy_plus_line.to_string_lossy(), "role": "donor"}]).to_string();
        let blocked1 = new_hypothesis(
            &state,
            &NewParams {
                project: "lib",
                title: "Derivative modified copy",
                mechanism: "Trying to build directly on copied wipgate card",
                origin: "cross_collision",
                parent: None,
                author_model: None,
                premises_json: Some(&prem1),
            },
        );
        assert!(matches!(blocked1, Err(Error::Constraint(ref m)) if m.contains("AUTOCATALYTIC_LOOP_BLOCKED")));

        let stripped_fm = tmp.0.join("stripped.md");
        let fm = split_frontmatter(&orig);
        let no_id_body = fm
            .body
            .lines()
            .filter(|l| !l.contains("Hypothesis ID"))
            .collect::<Vec<_>>()
            .join("\n");
        fs::write(&stripped_fm, format!("{no_id_body}\nextra wrapper text\n"))?;
        let prem2 = json!([{"source_ref": stripped_fm.to_string_lossy(), "role": "donor"}]).to_string();
        let blocked2 = new_hypothesis(
            &state,
            &NewParams {
                project: "lib",
                title: "Derivative stripped copy",
                mechanism: "Trying to bypass anti loop by removing frontmatter",
                origin: "cross_collision",
                parent: None,
                author_model: None,
                premises_json: Some(&prem2),
            },
        );
        assert!(matches!(blocked2, Err(Error::Constraint(ref m)) if m.contains("AUTOCATALYTIC_LOOP_BLOCKED")));
        Ok(())
    }
}
