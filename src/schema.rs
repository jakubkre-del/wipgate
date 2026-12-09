use crate::config::{self, Config};
use crate::error::{Error, Result};
use rusqlite::{params, Connection, OpenFlags, OptionalExtension, TransactionBehavior};
use std::collections::{HashMap, HashSet};
use std::path::Path;
use std::time::Duration;

pub const TABLES_SQL: &str = "
CREATE TABLE IF NOT EXISTS settings (
  key TEXT PRIMARY KEY CHECK(key IN (
    'wip_cap','meta_wip_cap','ttl_days','stale_warn_days','require_independent_verifier'
  )),
  value TEXT NOT NULL CHECK(
    (key = 'wip_cap' AND length(value) > 0 AND value NOT GLOB '*[^0-9]*' AND CAST(value AS INTEGER) BETWEEN 1 AND 10)
    OR (key = 'meta_wip_cap' AND length(value) > 0 AND value NOT GLOB '*[^0-9]*' AND CAST(value AS INTEGER) BETWEEN 0 AND 10)
    OR (key = 'ttl_days' AND length(value) > 0 AND value NOT GLOB '*[^0-9]*' AND CAST(value AS INTEGER) BETWEEN 1 AND 365)
    OR (key = 'stale_warn_days' AND length(value) > 0 AND value NOT GLOB '*[^0-9]*' AND CAST(value AS INTEGER) BETWEEN 1 AND 365)
    OR (key = 'require_independent_verifier' AND value IN ('0','1'))
  )
);

CREATE TABLE IF NOT EXISTS allowed_projects (
  project TEXT PRIMARY KEY CHECK(length(trim(project)) BETWEEN 1 AND 64),
  is_meta INTEGER NOT NULL DEFAULT 0 CHECK(is_meta IN (0,1)),
  is_blocked INTEGER NOT NULL DEFAULT 0 CHECK(is_blocked IN (0,1)),
  CHECK(NOT (is_meta = 1 AND is_blocked = 1))
);

CREATE TABLE IF NOT EXISTS hypotheses (
  id TEXT PRIMARY KEY,
  target_project TEXT NOT NULL REFERENCES allowed_projects(project),
  origin_mode TEXT NOT NULL CHECK(origin_mode IN (
    'product_pull','cross_collision','anti_memory','resurrection'
  )),
  origin_parent_id TEXT REFERENCES hypotheses(id),
  title TEXT NOT NULL CHECK(
    length(trim(replace(replace(replace(title, char(9), ' '), char(10), ' '), char(13), ' '))) BETWEEN 5 AND 180
  ),
  mechanism TEXT NOT NULL CHECK(
    length(trim(replace(replace(replace(mechanism, char(9), ' '), char(10), ' '), char(13), ' '))) >= 10
  ),
  status TEXT NOT NULL DEFAULT 'open' CHECK(status IN (
    'open','attacking','spiking','unresolved',
    'shipped','dead_hard','dead_by_regime','expired','dropped'
  )),
  author_model TEXT NOT NULL DEFAULT '',
  scope TEXT NOT NULL CHECK(scope = target_project),
  never_when TEXT NOT NULL DEFAULT '',
  regime_blocker TEXT CHECK(regime_blocker IS NULL OR regime_blocker IN (
    'HW_RAM_GPU','DATA_MISSING','MODEL_CAPABILITY',
    'SCALE_SAMPLE_N','INFRA_LATENCY_LOCK','UPSTREAM_DEPENDENCY','UNCONVERGED'
  )),
  regime_unlock_condition TEXT,
  target_repo_path TEXT,
  shipped_commit_sha TEXT,
  created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')),
  updated_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')),
  unresolved_since TEXT,
  ttl_expires_at TEXT,
  closed_at TEXT,
  close_reason TEXT,
  CHECK(origin_mode <> 'resurrection' OR origin_parent_id IS NOT NULL),
  CHECK(status <> 'unresolved' OR (
    unresolved_since IS NOT NULL AND ttl_expires_at IS NOT NULL AND ttl_expires_at > unresolved_since
  )),
  CHECK(status <> 'shipped' OR (
    length(trim(never_when)) > 0
    AND length(trim(coalesce(target_repo_path,''))) > 0
    AND length(trim(coalesce(shipped_commit_sha,''))) BETWEEN 7 AND 40
    AND shipped_commit_sha NOT GLOB '*[^0-9a-fA-F]*'
  )),
  CHECK(status <> 'dead_by_regime' OR (
    regime_blocker IS NOT NULL AND length(trim(coalesce(regime_unlock_condition,''))) > 0
  )),
  CHECK(status NOT IN ('dead_hard','dead_by_regime')
        OR (length(trim(coalesce(close_reason,''))) > 0 AND length(trim(never_when)) > 0))
);

CREATE TABLE IF NOT EXISTS hypothesis_premises (
  id INTEGER PRIMARY KEY,
  hypothesis_id TEXT NOT NULL REFERENCES hypotheses(id) ON DELETE CASCADE,
  source_ref TEXT NOT NULL,
  content_hash TEXT NOT NULL DEFAULT '',
  source_project TEXT NOT NULL DEFAULT '',
  role TEXT NOT NULL CHECK(role IN ('donor','target','prior_art','dead_end_guard')),
  UNIQUE(hypothesis_id, source_ref, role)
);

CREATE TABLE IF NOT EXISTS attack_reviews (
  id INTEGER PRIMARY KEY,
  hypothesis_id TEXT NOT NULL REFERENCES hypotheses(id) ON DELETE CASCADE,
  attacker_model TEXT NOT NULL,
  blind_verified INTEGER NOT NULL CHECK(blind_verified = 1),
  verdict TEXT NOT NULL CHECK(verdict IN ('KILL','MUTATE','SURVIVE')),
  verdict_json TEXT NOT NULL CHECK(json_valid(verdict_json)),
  created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now'))
);

CREATE TABLE IF NOT EXISTS spike_runs (
  id INTEGER PRIMARY KEY,
  hypothesis_id TEXT NOT NULL REFERENCES hypotheses(id) ON DELETE CASCADE,
  ruler_metric TEXT NOT NULL,
  baseline_val REAL NOT NULL,
  observed_val REAL,
  delta_val REAL,
  safety_floor_spec TEXT NOT NULL,
  safety_floor_ok INTEGER NOT NULL CHECK(safety_floor_ok IN (0,1)),
  ratchet_verdict TEXT NOT NULL CHECK(ratchet_verdict IN ('PASS','FAIL','ABORTED')),
  duration_sec INTEGER NOT NULL CHECK(duration_sec >= 0 AND duration_sec <= 3600),
  artifact_path TEXT NOT NULL,
  artifact_sha256 TEXT NOT NULL CHECK(length(artifact_sha256) = 64 AND artifact_sha256 NOT GLOB '*[^0-9a-fA-F]*'),
  verifier_mode TEXT NOT NULL DEFAULT 'self_test' CHECK(verifier_mode IN ('independent','external_benchmark','self_test')),
  verifier_model TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now'))
);

CREATE TABLE IF NOT EXISTS promotions (
  id INTEGER PRIMARY KEY,
  hypothesis_id TEXT NOT NULL UNIQUE REFERENCES hypotheses(id),
  outcome TEXT NOT NULL CHECK(outcome IN ('SHIPPED','DEAD_HARD','DEAD_BY_REGIME')),
  note_kind TEXT NOT NULL CHECK(note_kind IN ('verified','dead_end')),
  target_file_path TEXT NOT NULL,
  card_sha256 TEXT NOT NULL CHECK(length(card_sha256) = 64 AND card_sha256 NOT GLOB '*[^0-9a-fA-F]*'),
  body_sha256 TEXT NOT NULL DEFAULT '',
  approved_by TEXT NOT NULL CHECK(length(trim(approved_by)) > 0),
  promoted_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')),
  CHECK((outcome = 'SHIPPED' AND note_kind = 'verified')
     OR (outcome IN ('DEAD_HARD','DEAD_BY_REGIME') AND note_kind = 'dead_end'))
);

CREATE TABLE IF NOT EXISTS hint_log (
  id INTEGER PRIMARY KEY,
  conv_id TEXT NOT NULL,
  item_key TEXT NOT NULL,
  kind TEXT NOT NULL,
  shown_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now'))
);

CREATE TABLE IF NOT EXISTS dismissed_recipes (
  recipe_id TEXT PRIMARY KEY,
  dismissed_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now'))
);

CREATE TABLE IF NOT EXISTS seeded_dead_ends (
  id TEXT PRIMARY KEY,
  project TEXT NOT NULL,
  source_kind TEXT NOT NULL CHECK(source_kind IN ('git_revert','markdown','manual')),
  source_ref TEXT NOT NULL,
  title TEXT NOT NULL,
  reason TEXT NOT NULL,
  keywords_json TEXT NOT NULL CHECK(json_valid(keywords_json)),
  files_json TEXT NOT NULL DEFAULT '[]' CHECK(json_valid(files_json)),
  simhash TEXT NOT NULL DEFAULT '',
  cluster_id TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')),
  UNIQUE(project, source_kind, source_ref)
);

CREATE TABLE IF NOT EXISTS repo_project_map (
  repo_path TEXT PRIMARY KEY,
  project TEXT NOT NULL,
  updated_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now'))
);

CREATE TABLE IF NOT EXISTS policy_audit (
  id INTEGER PRIMARY KEY,
  setting_key TEXT NOT NULL,
  old_value TEXT NOT NULL,
  new_value TEXT NOT NULL,
  relaxed INTEGER NOT NULL CHECK(relaxed IN (0,1)),
  changed_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now'))
);
";

pub const INDEXES_SQL: &str = "
CREATE INDEX IF NOT EXISTS idx_hyp_status_ttl ON hypotheses(status, ttl_expires_at, updated_at);
CREATE UNIQUE INDEX IF NOT EXISTS idx_hyp_shipped_commit_unique ON hypotheses(target_repo_path, shipped_commit_sha) WHERE status = 'shipped';
CREATE INDEX IF NOT EXISTS idx_prem_ref ON hypothesis_premises(source_ref, content_hash);
CREATE INDEX IF NOT EXISTS idx_promo_hash ON promotions(card_sha256, target_file_path);
CREATE INDEX IF NOT EXISTS idx_promo_body_hash ON promotions(body_sha256);
CREATE INDEX IF NOT EXISTS idx_hint_conv ON hint_log(conv_id, item_key, shown_at);
CREATE INDEX IF NOT EXISTS idx_hint_item ON hint_log(item_key, shown_at);
CREATE INDEX IF NOT EXISTS idx_seeded_proj ON seeded_dead_ends(project);
";

pub const TRIGGERS_SQL: &str = "
DROP TRIGGER IF EXISTS trg_target_project_immutable;
DROP TRIGGER IF EXISTS trg_attack_max_one_mutate;
DROP TRIGGER IF EXISTS trg_hyp_insert_open_only;
DROP TRIGGER IF EXISTS trg_hyp_immutable_fields;
DROP TRIGGER IF EXISTS trg_resurrection_guard;
DROP TRIGGER IF EXISTS trg_wip_and_meta_cap_insert;
DROP TRIGGER IF EXISTS trg_wip_and_meta_cap_reopen;
DROP TRIGGER IF EXISTS trg_terminal_state_immutable;
DROP TRIGGER IF EXISTS trg_attack_guard;
DROP TRIGGER IF EXISTS trg_spike_requires_survive;
DROP TRIGGER IF EXISTS trg_shipped_requires_ratchet;
DROP TRIGGER IF EXISTS trg_no_self_origin_loop;
DROP TRIGGER IF EXISTS trg_promote_matches_status;
DROP TRIGGER IF EXISTS trg_policy_audit_append_only_upd;
DROP TRIGGER IF EXISTS trg_policy_audit_append_only_del;

CREATE TRIGGER trg_hyp_insert_open_only BEFORE INSERT ON hypotheses
WHEN NEW.status <> 'open'
BEGIN
  SELECT RAISE(ABORT, 'NEW_HYPOTHESIS_MUST_START_OPEN');
END;

CREATE TRIGGER trg_hyp_immutable_fields BEFORE UPDATE ON hypotheses
WHEN NEW.target_project <> OLD.target_project
  OR NEW.author_model <> OLD.author_model
  OR NEW.origin_mode <> OLD.origin_mode
  OR coalesce(NEW.origin_parent_id,'') <> coalesce(OLD.origin_parent_id,'')
BEGIN
  SELECT CASE
    WHEN NEW.target_project <> OLD.target_project
      THEN RAISE(ABORT, 'TARGET_PROJECT_IMMUTABLE')
    WHEN NEW.author_model <> OLD.author_model
      THEN RAISE(ABORT, 'AUTHOR_MODEL_IMMUTABLE')
    ELSE RAISE(ABORT, 'ORIGIN_IMMUTABLE')
  END;
END;

CREATE TRIGGER trg_resurrection_guard BEFORE INSERT ON hypotheses
WHEN NEW.origin_mode = 'resurrection'
BEGIN
  SELECT CASE
    WHEN NOT EXISTS (
      SELECT 1 FROM hypotheses p WHERE p.id = NEW.origin_parent_id AND p.status = 'dead_by_regime'
    )
    THEN RAISE(ABORT, 'RESURRECTION_REQUIRES_DEAD_BY_REGIME_PARENT')
    WHEN (
      SELECT COUNT(*) FROM hypotheses c
       WHERE c.origin_parent_id = NEW.origin_parent_id AND c.origin_mode = 'resurrection'
    ) >= 2
    THEN RAISE(ABORT, 'RESURRECTION_MAX_TWO_ATTEMPTS')
  END;
END;

CREATE TRIGGER trg_wip_and_meta_cap_insert BEFORE INSERT ON hypotheses
WHEN NEW.status = 'open'
BEGIN
  SELECT CASE
    WHEN NOT EXISTS (
      SELECT 1 FROM allowed_projects ap
       WHERE ap.project = NEW.target_project AND ap.is_blocked = 0
    )
    THEN RAISE(ABORT, 'BLOCKED_OR_UNKNOWN_PROJECT')
    WHEN COALESCE((SELECT value FROM settings WHERE key='require_independent_verifier'),'0') = '1'
     AND length(lower(replace(replace(replace(replace(replace(replace(replace(replace(replace(trim(coalesce(NEW.author_model,'')), char(9),''), char(10),''), char(13),''), ' ',''), '_',''), '-',''), '.',''), '/',''), ':',''))) = 0
    THEN RAISE(ABORT, 'AUTHOR_MODEL_REQUIRED')
  END;
  UPDATE hypotheses
     SET status = 'expired',
         closed_at = strftime('%Y-%m-%dT%H:%M:%fZ','now'),
         updated_at = strftime('%Y-%m-%dT%H:%M:%fZ','now'),
         close_reason = coalesce(close_reason, 'TTL_EXPIRED')
   WHERE (status = 'unresolved' AND ttl_expires_at <= strftime('%Y-%m-%dT%H:%M:%fZ','now'))
      OR (status IN ('open','attacking','spiking')
          AND updated_at <= strftime('%Y-%m-%dT%H:%M:%fZ','now', '-' || COALESCE((SELECT value FROM settings WHERE key='ttl_days'), '14') || ' days'));
  SELECT CASE
    WHEN (SELECT COUNT(*) FROM hypotheses WHERE status IN ('open','attacking','spiking','unresolved'))
         >= CAST(COALESCE((SELECT value FROM settings WHERE key='wip_cap'), '3') AS INTEGER)
      THEN RAISE(ABORT, 'WIP_CAP_EXCEEDED')
    WHEN EXISTS (SELECT 1 FROM allowed_projects ap WHERE ap.project = NEW.target_project AND ap.is_meta = 1)
     AND (
       SELECT COUNT(*) FROM hypotheses h
       JOIN allowed_projects ap ON ap.project = h.target_project
        WHERE ap.is_meta = 1 AND h.status IN ('open','attacking','spiking','unresolved')
     ) >= CAST(COALESCE((SELECT value FROM settings WHERE key='meta_wip_cap'), '1') AS INTEGER)
      THEN RAISE(ABORT, 'META_CAP_EXCEEDED')
  END;
END;

CREATE TRIGGER trg_wip_and_meta_cap_reopen BEFORE UPDATE OF status ON hypotheses
WHEN OLD.status NOT IN ('open','attacking','spiking','unresolved')
 AND NEW.status IN ('open','attacking','spiking','unresolved')
BEGIN
  SELECT CASE
    WHEN NOT EXISTS (
      SELECT 1 FROM allowed_projects ap
       WHERE ap.project = NEW.target_project AND ap.is_blocked = 0
    )
    THEN RAISE(ABORT, 'BLOCKED_OR_UNKNOWN_PROJECT')
    WHEN COALESCE((SELECT value FROM settings WHERE key='require_independent_verifier'),'0') = '1'
     AND length(lower(replace(replace(replace(replace(replace(replace(replace(replace(replace(trim(coalesce(NEW.author_model,'')), char(9),''), char(10),''), char(13),''), ' ',''), '_',''), '-',''), '.',''), '/',''), ':',''))) = 0
    THEN RAISE(ABORT, 'AUTHOR_MODEL_REQUIRED')
  END;
  UPDATE hypotheses
     SET status = 'expired',
         closed_at = strftime('%Y-%m-%dT%H:%M:%fZ','now'),
         updated_at = strftime('%Y-%m-%dT%H:%M:%fZ','now'),
         close_reason = coalesce(close_reason, 'TTL_EXPIRED')
   WHERE (status = 'unresolved' AND ttl_expires_at <= strftime('%Y-%m-%dT%H:%M:%fZ','now'))
      OR (status IN ('open','attacking','spiking')
          AND updated_at <= strftime('%Y-%m-%dT%H:%M:%fZ','now', '-' || COALESCE((SELECT value FROM settings WHERE key='ttl_days'), '14') || ' days'));
  SELECT CASE
    WHEN (SELECT COUNT(*) FROM hypotheses WHERE status IN ('open','attacking','spiking','unresolved'))
         >= CAST(COALESCE((SELECT value FROM settings WHERE key='wip_cap'), '3') AS INTEGER)
      THEN RAISE(ABORT, 'WIP_CAP_EXCEEDED')
    WHEN EXISTS (SELECT 1 FROM allowed_projects ap WHERE ap.project = NEW.target_project AND ap.is_meta = 1)
     AND (
       SELECT COUNT(*) FROM hypotheses h
       JOIN allowed_projects ap ON ap.project = h.target_project
        WHERE ap.is_meta = 1 AND h.status IN ('open','attacking','spiking','unresolved')
     ) >= CAST(COALESCE((SELECT value FROM settings WHERE key='meta_wip_cap'), '1') AS INTEGER)
      THEN RAISE(ABORT, 'META_CAP_EXCEEDED')
  END;
END;

CREATE TRIGGER trg_attack_guard BEFORE INSERT ON attack_reviews
BEGIN
  SELECT CASE
    WHEN NOT EXISTS (
      SELECT 1 FROM hypotheses h
       WHERE h.id = NEW.hypothesis_id
         AND h.status IN ('open','attacking')
    )
    THEN RAISE(ABORT, 'ATTACK_REQUIRES_ACTIVE_HYPOTHESIS')
    WHEN EXISTS (
      SELECT 1 FROM attack_reviews ar
       WHERE ar.hypothesis_id = NEW.hypothesis_id
         AND ar.verdict = 'KILL'
    )
    THEN RAISE(ABORT, 'ATTACK_ALREADY_KILLED')
    WHEN NEW.verdict = 'MUTATE'
     AND (SELECT COUNT(*) FROM attack_reviews WHERE hypothesis_id = NEW.hypothesis_id AND verdict = 'MUTATE') >= 1
    THEN RAISE(ABORT, 'MAX_ONE_MUTATE_EXCEEDED')
    WHEN length(lower(replace(replace(replace(replace(replace(replace(replace(replace(replace(trim(coalesce(NEW.attacker_model,'')), char(9),''), char(10),''), char(13),''), ' ',''), '_',''), '-',''), '.',''), '/',''), ':',''))) = 0
    THEN RAISE(ABORT, 'ATTACKER_MODEL_REQUIRED')
    WHEN (SELECT length(lower(replace(replace(replace(replace(replace(replace(replace(replace(replace(trim(coalesce(author_model,'')), char(9),''), char(10),''), char(13),''), ' ',''), '_',''), '-',''), '.',''), '/',''), ':',''))) FROM hypotheses WHERE id = NEW.hypothesis_id) > 0
     AND lower(replace(replace(replace(replace(replace(replace(replace(replace(replace(trim(coalesce(NEW.attacker_model,'')), char(9),''), char(10),''), char(13),''), ' ',''), '_',''), '-',''), '.',''), '/',''), ':',''))
       = (SELECT lower(replace(replace(replace(replace(replace(replace(replace(replace(replace(trim(coalesce(author_model,'')), char(9),''), char(10),''), char(13),''), ' ',''), '_',''), '-',''), '.',''), '/',''), ':','')) FROM hypotheses WHERE id = NEW.hypothesis_id)
    THEN RAISE(ABORT, 'CRITIC_SAME_MODEL_AS_AUTHOR')
    WHEN COALESCE((SELECT value FROM settings WHERE key='require_independent_verifier'),'0') = '1'
     AND (SELECT length(lower(replace(replace(replace(replace(replace(replace(replace(replace(replace(trim(coalesce(author_model,'')), char(9),''), char(10),''), char(13),''), ' ',''), '_',''), '-',''), '.',''), '/',''), ':',''))) FROM hypotheses WHERE id = NEW.hypothesis_id) = 0
    THEN RAISE(ABORT, 'AUTHOR_MODEL_REQUIRED')
  END;
END;

CREATE TRIGGER trg_spike_requires_survive BEFORE INSERT ON spike_runs
BEGIN
  SELECT CASE
    WHEN NOT EXISTS (
      SELECT 1 FROM hypotheses h
       WHERE h.id = NEW.hypothesis_id
         AND h.status IN ('open','attacking','spiking')
    )
    THEN RAISE(ABORT, 'SPIKE_REQUIRES_ACTIVE_HYPOTHESIS')
    WHEN EXISTS (
      SELECT 1 FROM attack_reviews ar
       WHERE ar.hypothesis_id = NEW.hypothesis_id
         AND ar.verdict = 'KILL'
    )
    THEN RAISE(ABORT, 'ATTACK_ALREADY_KILLED')
    WHEN NOT EXISTS (
      SELECT 1 FROM attack_reviews ar
       WHERE ar.hypothesis_id = NEW.hypothesis_id
         AND ar.verdict = 'SURVIVE'
    )
    THEN RAISE(ABORT, 'SPIKE_REQUIRES_BLIND_ATTACK_SURVIVE')
  END;
END;

CREATE TRIGGER trg_shipped_requires_ratchet BEFORE UPDATE OF status ON hypotheses
WHEN NEW.status = 'shipped'
BEGIN
  SELECT CASE
    WHEN EXISTS (
      SELECT 1 FROM attack_reviews ar
       WHERE ar.hypothesis_id = NEW.id
         AND ar.verdict = 'KILL'
    )
    THEN RAISE(ABORT, 'ATTACK_ALREADY_KILLED')
    WHEN NOT EXISTS (
      SELECT 1 FROM spike_runs sr
       WHERE sr.hypothesis_id = NEW.id
         AND sr.ratchet_verdict = 'PASS'
         AND sr.safety_floor_ok = 1
         AND length(sr.artifact_sha256) = 64
         AND sr.artifact_sha256 NOT GLOB '*[^0-9a-fA-F]*'
    )
    THEN RAISE(ABORT, 'SHIPPED_REQUIRES_RATCHET_PASS')
    WHEN COALESCE((SELECT value FROM settings WHERE key='require_independent_verifier'), '0') = '1'
     AND NOT EXISTS (
       SELECT 1 FROM spike_runs sr
        WHERE sr.hypothesis_id = NEW.id
          AND sr.ratchet_verdict = 'PASS'
          AND sr.safety_floor_ok = 1
          AND length(sr.artifact_sha256) = 64
          AND sr.artifact_sha256 NOT GLOB '*[^0-9a-fA-F]*'
          AND sr.verifier_mode IN ('independent','external_benchmark')
          AND length(lower(replace(replace(replace(replace(replace(replace(replace(replace(replace(trim(coalesce(NEW.author_model,'')), char(9),''), char(10),''), char(13),''), ' ',''), '_',''), '-',''), '.',''), '/',''), ':',''))) > 0
          AND length(lower(replace(replace(replace(replace(replace(replace(replace(replace(replace(trim(coalesce(sr.verifier_model,'')), char(9),''), char(10),''), char(13),''), ' ',''), '_',''), '-',''), '.',''), '/',''), ':',''))) > 0
          AND lower(replace(replace(replace(replace(replace(replace(replace(replace(replace(trim(coalesce(sr.verifier_model,'')), char(9),''), char(10),''), char(13),''), ' ',''), '_',''), '-',''), '.',''), '/',''), ':',''))
           <> lower(replace(replace(replace(replace(replace(replace(replace(replace(replace(trim(coalesce(NEW.author_model,'')), char(9),''), char(10),''), char(13),''), ' ',''), '_',''), '-',''), '.',''), '/',''), ':',''))
     )
    THEN RAISE(ABORT, 'SHIP_REQUIRES_INDEPENDENT_VERIFIER')
  END;
END;

CREATE TRIGGER trg_terminal_state_immutable BEFORE UPDATE ON hypotheses
WHEN OLD.status IN ('shipped','dead_hard','dead_by_regime','expired','dropped')
BEGIN
  SELECT RAISE(ABORT, 'TERMINAL_STATE_IMMUTABLE');
END;

CREATE TRIGGER trg_no_self_origin_loop BEFORE INSERT ON hypothesis_premises
WHEN NEW.role IN ('donor','target')
BEGIN
  SELECT CASE
    WHEN EXISTS (
      SELECT 1 FROM promotions p
       WHERE (
         (length(NEW.content_hash) = 64 AND (p.card_sha256 = NEW.content_hash OR p.body_sha256 = NEW.content_hash))
         OR p.target_file_path = NEW.source_ref
       )
        AND NOT EXISTS (
          SELECT 1 FROM hypotheses h
           WHERE h.id = NEW.hypothesis_id
             AND h.origin_mode = 'resurrection'
             AND h.origin_parent_id = p.hypothesis_id
        )
    )
    THEN RAISE(ABORT, 'AUTOCATALYTIC_LOOP_BLOCKED')
    WHEN length(trim(NEW.source_project)) > 0
     AND EXISTS (
       SELECT 1 FROM hypotheses h
       JOIN allowed_projects ap ON ap.project = h.target_project
        WHERE h.id = NEW.hypothesis_id
          AND ap.is_meta = 1
          AND lower(trim(NEW.source_project)) = lower(trim(h.target_project))
          AND h.origin_mode <> 'product_pull'
     )
    THEN RAISE(ABORT, 'AUTOCATALYTIC_LOOP_BLOCKED')
  END;
END;

CREATE TRIGGER trg_promote_matches_status BEFORE INSERT ON promotions
BEGIN
  SELECT CASE
    WHEN NOT EXISTS (
      SELECT 1 FROM hypotheses h WHERE h.id = NEW.hypothesis_id AND upper(h.status) = NEW.outcome
    )
    THEN RAISE(ABORT, 'PROMOTION_STATUS_MISMATCH')
  END;
END;

CREATE TRIGGER trg_policy_audit_append_only_upd BEFORE UPDATE ON policy_audit
BEGIN
  SELECT RAISE(ABORT, 'POLICY_AUDIT_APPEND_ONLY');
END;

CREATE TRIGGER trg_policy_audit_append_only_del BEFORE DELETE ON policy_audit
BEGIN
  SELECT RAISE(ABORT, 'POLICY_AUDIT_APPEND_ONLY');
END;
";

#[derive(Debug, Clone)]
pub struct EffectiveSettings {
    pub wip_cap: i64,
    pub meta_wip_cap: i64,
    pub ttl_days: i64,
    pub stale_warn_days: i64,
    pub require_independent_verifier: bool,
    pub drift_keys: Vec<String>,
}

pub fn open_rw(path: &Path) -> Result<Connection> {
    let conn = Connection::open(path)?;
    conn.busy_timeout(Duration::from_millis(2000))?;
    conn.execute_batch("PRAGMA foreign_keys = ON; PRAGMA journal_mode = WAL;")?;
    Ok(conn)
}

fn percent_encode_uri_path(path: &Path) -> String {
    let raw = path.to_string_lossy();
    let mut out = String::with_capacity(raw.len());
    for b in raw.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'/' | b'-' | b'_' | b'.' | b'~' => {
                out.push(b as char);
            }
            _ => {
                use std::fmt::Write;
                let _ = write!(&mut out, "%{b:02X}");
            }
        }
    }
    out
}

pub fn open_ro(path: &Path) -> Result<Connection> {
    if let Ok(conn) = Connection::open_with_flags(
        path,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    ) {
        let _ = conn.busy_timeout(Duration::from_millis(1000));
        if conn
            .query_row("SELECT 1 FROM sqlite_master LIMIT 1", [], |r| {
                r.get::<_, i64>(0)
            })
            .optional()
            .is_ok()
        {
            return Ok(conn);
        }
    }
    let uri = format!("file:{}?mode=ro&immutable=1", percent_encode_uri_path(path));
    let conn = Connection::open_with_flags(
        uri,
        OpenFlags::SQLITE_OPEN_READ_ONLY
            | OpenFlags::SQLITE_OPEN_URI
            | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )?;
    conn.busy_timeout(Duration::from_millis(1000))?;
    Ok(conn)
}

pub fn table_exists(conn: &Connection, name: &str) -> bool {
    conn.query_row(
        "SELECT 1 FROM sqlite_master WHERE type='table' AND name=?1",
        [name],
        |r| r.get::<_, i64>(0),
    )
    .optional()
    .ok()
    .flatten()
    .is_some()
}

pub fn table_columns(conn: &Connection, table: &str) -> Result<HashSet<String>> {
    let mut cols = HashSet::new();
    let sql = format!("PRAGMA table_info({table})");
    let mut st = conn.prepare(&sql)?;
    let rows = st.query_map([], |r| r.get::<_, String>(1))?;
    for r in rows {
        cols.insert(r?);
    }
    Ok(cols)
}

fn is_valid_v2_setting(key: &str, value: &str) -> bool {
    match key {
        "wip_cap" => value
            .parse::<i64>()
            .map(|n| (1..=10).contains(&n) && value.bytes().all(|b| b.is_ascii_digit()))
            .unwrap_or(false),
        "meta_wip_cap" => value
            .parse::<i64>()
            .map(|n| (0..=10).contains(&n) && value.bytes().all(|b| b.is_ascii_digit()))
            .unwrap_or(false),
        "ttl_days" | "stale_warn_days" => value
            .parse::<i64>()
            .map(|n| (1..=365).contains(&n) && value.bytes().all(|b| b.is_ascii_digit()))
            .unwrap_or(false),
        "require_independent_verifier" => matches!(value, "0" | "1"),
        _ => false,
    }
}

fn read_settings_map(conn: &Connection) -> Result<HashMap<String, String>> {
    let mut map = HashMap::new();
    if !table_exists(conn, "settings") {
        return Ok(map);
    }
    let mut st = conn.prepare("SELECT key, value FROM settings")?;
    let rows = st.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))?;
    for r in rows {
        let (k, v) = r?;
        map.insert(k, v);
    }
    Ok(map)
}

fn read_blocked_projects(conn: &Connection) -> Result<HashSet<String>> {
    let mut set = HashSet::new();
    if !table_exists(conn, "allowed_projects") {
        return Ok(set);
    }
    let mut st = conn.prepare("SELECT project FROM allowed_projects WHERE is_blocked = 1")?;
    let rows = st.query_map([], |r| r.get::<_, String>(0))?;
    for r in rows {
        set.insert(r?);
    }
    Ok(set)
}

fn read_meta_projects(conn: &Connection) -> Result<HashSet<String>> {
    let mut set = HashSet::new();
    if !table_exists(conn, "allowed_projects") {
        return Ok(set);
    }
    let mut st = conn.prepare("SELECT project FROM allowed_projects WHERE is_meta = 1")?;
    let rows = st.query_map([], |r| r.get::<_, String>(0))?;
    for r in rows {
        set.insert(r?);
    }
    Ok(set)
}

pub fn detect_policy_relaxations(conn: &Connection, cfg: &Config) -> Result<Vec<String>> {
    let old = read_settings_map(conn)?;
    let old_blocked = read_blocked_projects(conn)?;
    let old_meta = read_meta_projects(conn)?;
    let mut relaxations = Vec::new();
    if let Some(v) = old.get("wip_cap").and_then(|s| s.parse::<i64>().ok()) {
        if cfg.wip_cap > v {
            relaxations.push(format!("wip_cap ({v} -> {})", cfg.wip_cap));
        }
    }
    if let Some(v) = old.get("meta_wip_cap").and_then(|s| s.parse::<i64>().ok()) {
        if cfg.meta_wip_cap > v {
            relaxations.push(format!("meta_wip_cap ({v} -> {})", cfg.meta_wip_cap));
        }
    }
    if let Some(v) = old.get("ttl_days").and_then(|s| s.parse::<i64>().ok()) {
        if cfg.ttl_days > v {
            relaxations.push(format!("ttl_days ({v} -> {})", cfg.ttl_days));
        }
    }
    if old.get("require_independent_verifier").map(String::as_str) == Some("1")
        && !cfg.require_independent_verifier
    {
        relaxations.push("require_independent_verifier (1 -> 0)".to_string());
    }
    for p in &cfg.projects {
        if !cfg.blocked_projects.iter().any(|b| b == p) {
            if old_blocked.contains(p) {
                relaxations.push(format!("unblock_project:{p}"));
            }
            if old_meta.contains(p) && cfg.meta_project.as_deref() != Some(p.as_str()) {
                relaxations.push(format!("drop_meta_project:{p}"));
            }
        }
    }
    Ok(relaxations)
}

pub fn check_db_policy_relaxation(path: &Path, cfg: &Config) -> Result<Vec<String>> {
    if !path.is_file() {
        return Ok(Vec::new());
    }
    let conn = open_ro(path)?;
    detect_policy_relaxations(&conn, cfg)
}

pub fn migrate_schema(conn: &mut Connection) -> Result<()> {
    conn.execute_batch("PRAGMA foreign_keys = OFF;")?;
    let res = (|| -> Result<()> {
        conn.execute_batch(TABLES_SQL)?;
        let settings_ddl: Option<String> = conn
            .query_row(
                "SELECT sql FROM sqlite_master WHERE type='table' AND name='settings'",
                [],
                |r| r.get(0),
            )
            .optional()?;
        if let Some(ddl) = settings_ddl {
            if !ddl.contains("require_independent_verifier") || !ddl.contains("BETWEEN 1 AND 10") {
                let existing = read_settings_map(conn)?;
                conn.execute_batch(
                    "DROP TABLE settings;
                     CREATE TABLE settings (
                       key TEXT PRIMARY KEY CHECK(key IN (
                         'wip_cap','meta_wip_cap','ttl_days','stale_warn_days','require_independent_verifier'
                       )),
                       value TEXT NOT NULL CHECK(
                         (key = 'wip_cap' AND length(value) > 0 AND value NOT GLOB '*[^0-9]*' AND CAST(value AS INTEGER) BETWEEN 1 AND 10)
                         OR (key = 'meta_wip_cap' AND length(value) > 0 AND value NOT GLOB '*[^0-9]*' AND CAST(value AS INTEGER) BETWEEN 0 AND 10)
                         OR (key = 'ttl_days' AND length(value) > 0 AND value NOT GLOB '*[^0-9]*' AND CAST(value AS INTEGER) BETWEEN 1 AND 365)
                         OR (key = 'stale_warn_days' AND length(value) > 0 AND value NOT GLOB '*[^0-9]*' AND CAST(value AS INTEGER) BETWEEN 1 AND 365)
                         OR (key = 'require_independent_verifier' AND value IN ('0','1'))
                       )
                     );",
                )?;
                for (k, v) in existing {
                    if is_valid_v2_setting(&k, &v) {
                        conn.execute(
                            "INSERT OR REPLACE INTO settings(key, value) VALUES(?1, ?2)",
                            params![k, v],
                        )?;
                    }
                }
            }
        }
        let hyp_cols = table_columns(conn, "hypotheses")?;
        if !hyp_cols.contains("author_model") {
            conn.execute_batch(
                "ALTER TABLE hypotheses ADD COLUMN author_model TEXT NOT NULL DEFAULT '';",
            )?;
        }
        let prem_cols = table_columns(conn, "hypothesis_premises")?;
        if !prem_cols.contains("source_ref") {
            conn.execute_batch(
                "ALTER TABLE hypothesis_premises ADD COLUMN source_ref TEXT NOT NULL DEFAULT '';",
            )?;
        }
        if !prem_cols.contains("content_hash") {
            conn.execute_batch(
                "ALTER TABLE hypothesis_premises ADD COLUMN content_hash TEXT NOT NULL DEFAULT '';",
            )?;
        }
        if !prem_cols.contains("source_project") {
            conn.execute_batch(
                "ALTER TABLE hypothesis_premises ADD COLUMN source_project TEXT NOT NULL DEFAULT '';",
            )?;
        }
        if prem_cols.contains("vault_source_id") {
            conn.execute_batch(
                "UPDATE hypothesis_premises SET source_ref = CAST(vault_source_id AS TEXT)
                  WHERE source_ref = '' AND vault_source_id IS NOT NULL;",
            )?;
        }
        let spike_cols = table_columns(conn, "spike_runs")?;
        if !spike_cols.contains("artifact_sha256") {
            conn.execute_batch(
                "ALTER TABLE spike_runs ADD COLUMN artifact_sha256 TEXT NOT NULL DEFAULT '';",
            )?;
        }
        if !spike_cols.contains("verifier_mode") {
            conn.execute_batch(
                "ALTER TABLE spike_runs ADD COLUMN verifier_mode TEXT NOT NULL DEFAULT 'self_test';",
            )?;
        }
        if !spike_cols.contains("verifier_model") {
            conn.execute_batch(
                "ALTER TABLE spike_runs ADD COLUMN verifier_model TEXT NOT NULL DEFAULT '';",
            )?;
        }
        let promo_cols = table_columns(conn, "promotions")?;
        if !promo_cols.contains("body_sha256") {
            conn.execute_batch(
                "ALTER TABLE promotions ADD COLUMN body_sha256 TEXT NOT NULL DEFAULT '';",
            )?;
        }
        let sde_cols = table_columns(conn, "seeded_dead_ends")?;
        if !sde_cols.contains("files_json") {
            conn.execute_batch(
                "ALTER TABLE seeded_dead_ends ADD COLUMN files_json TEXT NOT NULL DEFAULT '[]' CHECK(json_valid(files_json));",
            )?;
        }
        if !sde_cols.contains("simhash") {
            conn.execute_batch(
                "ALTER TABLE seeded_dead_ends ADD COLUMN simhash TEXT NOT NULL DEFAULT '';",
            )?;
        }
        if !sde_cols.contains("cluster_id") {
            conn.execute_batch(
                "ALTER TABLE seeded_dead_ends ADD COLUMN cluster_id TEXT NOT NULL DEFAULT '';",
            )?;
        }
        conn.execute_batch(TRIGGERS_SQL)?;
        conn.execute_batch(INDEXES_SQL)?;
        conn.execute_batch("PRAGMA user_version = 2;")?;
        Ok(())
    })();
    let _ = conn.execute_batch("PRAGMA foreign_keys = ON;");
    res
}

pub fn init_db_with_options(
    path: &Path,
    cfg: &Config,
    allow_policy_relax: bool,
) -> Result<Connection> {
    if path.is_file() && !allow_policy_relax {
        let relaxations = check_db_policy_relaxation(path, cfg)?;
        if !relaxations.is_empty() {
            return Err(Error::Constraint(format!(
                "POLICY_RELAXATION_BLOCKED: {} (pass --allow-policy-relax to confirm)",
                relaxations.join(", ")
            )));
        }
    }
    let mut conn = open_rw(path)?;
    migrate_schema(&mut conn)?;
    sync_config_with_options(&mut conn, cfg, allow_policy_relax)?;
    config::set_file_0600(path)?;
    Ok(conn)
}

pub fn init_db(path: &Path, cfg: &Config) -> Result<Connection> {
    init_db_with_options(path, cfg, false)
}

fn is_setting_relaxed(key: &str, old_val: &str, new_val: &str) -> bool {
    match key {
        "wip_cap" | "meta_wip_cap" | "ttl_days" => {
            match (old_val.parse::<i64>().ok(), new_val.parse::<i64>().ok()) {
                (Some(o), Some(n)) => n > o,
                _ => false,
            }
        }
        "require_independent_verifier" => old_val == "1" && new_val == "0",
        _ => false,
    }
}

pub fn sync_config_with_options(
    conn: &mut Connection,
    cfg: &Config,
    allow_policy_relax: bool,
) -> Result<()> {
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let relaxations = detect_policy_relaxations(&tx, cfg)?;
    if !relaxations.is_empty() && !allow_policy_relax {
        return Err(Error::Constraint(format!(
            "POLICY_RELAXATION_BLOCKED: {} (pass --allow-policy-relax to confirm)",
            relaxations.join(", ")
        )));
    }
    let old_settings = read_settings_map(&tx)?;
    let old_blocked = read_blocked_projects(&tx)?;
    let old_meta = read_meta_projects(&tx)?;
    let pairs = [
        ("wip_cap", cfg.wip_cap.to_string()),
        ("meta_wip_cap", cfg.meta_wip_cap.to_string()),
        ("ttl_days", cfg.ttl_days.to_string()),
        ("stale_warn_days", cfg.stale_warn_days.to_string()),
        (
            "require_independent_verifier",
            if cfg.require_independent_verifier {
                "1".to_string()
            } else {
                "0".to_string()
            },
        ),
    ];
    for (k, v) in pairs {
        if let Some(old_v) = old_settings.get(k) {
            if old_v != &v {
                let relaxed = if is_setting_relaxed(k, old_v, &v) {
                    1i64
                } else {
                    0i64
                };
                tx.execute(
                    "INSERT INTO policy_audit(setting_key, old_value, new_value, relaxed)
                     VALUES(?1, ?2, ?3, ?4)",
                    params![k, old_v, v, relaxed],
                )?;
            }
        }
        tx.execute(
            "INSERT INTO settings(key, value) VALUES(?1, ?2)
             ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            params![k, v],
        )?;
    }
    let mut active_allowed = HashSet::new();
    for p in &cfg.projects {
        if cfg.blocked_projects.iter().any(|b| b == p) {
            continue;
        }
        if old_blocked.contains(p) {
            tx.execute(
                "INSERT INTO policy_audit(setting_key, old_value, new_value, relaxed)
                 VALUES(?1, 'blocked', 'allowed', 1)",
                [format!("unblock_project:{p}")],
            )?;
        }
        if old_meta.contains(p) && cfg.meta_project.as_deref() != Some(p.as_str()) {
            tx.execute(
                "INSERT INTO policy_audit(setting_key, old_value, new_value, relaxed)
                 VALUES(?1, 'meta', 'non_meta', 1)",
                [format!("drop_meta_project:{p}")],
            )?;
        }
        let is_meta = if cfg.meta_project.as_deref() == Some(p.as_str()) {
            1i64
        } else {
            0i64
        };
        tx.execute(
            "INSERT INTO allowed_projects(project, is_meta, is_blocked) VALUES(?1, ?2, 0)
             ON CONFLICT(project) DO UPDATE SET is_meta = excluded.is_meta, is_blocked = 0",
            params![p, is_meta],
        )?;
        active_allowed.insert(p.as_str());
    }
    for b in &cfg.blocked_projects {
        tx.execute(
            "INSERT INTO allowed_projects(project, is_meta, is_blocked) VALUES(?1, 0, 1)
             ON CONFLICT(project) DO UPDATE SET is_meta = 0, is_blocked = 1",
            params![b],
        )?;
    }
    let existing_projs: Vec<String> = {
        let mut st = tx.prepare("SELECT project FROM allowed_projects")?;
        let rows = st.query_map([], |r| r.get::<_, String>(0))?;
        rows.collect::<rusqlite::Result<Vec<_>>>()?
    };
    for existing in existing_projs {
        if !active_allowed.contains(existing.as_str()) {
            tx.execute(
                "UPDATE allowed_projects SET is_meta = 0, is_blocked = 1 WHERE project = ?1",
                [&existing],
            )?;
        }
    }
    tx.commit()?;
    Ok(())
}

pub fn sync_config(conn: &mut Connection, cfg: &Config) -> Result<()> {
    sync_config_with_options(conn, cfg, false)
}

pub fn load_effective_settings(conn: &Connection, cfg: &Config) -> EffectiveSettings {
    let map = read_settings_map(conn).unwrap_or_default();
    let wip_cap = map
        .get("wip_cap")
        .and_then(|s| s.parse::<i64>().ok())
        .filter(|n| (1..=10).contains(n))
        .unwrap_or(cfg.wip_cap);
    let meta_wip_cap = map
        .get("meta_wip_cap")
        .and_then(|s| s.parse::<i64>().ok())
        .filter(|n| (0..=10).contains(n))
        .unwrap_or(cfg.meta_wip_cap);
    let ttl_days = map
        .get("ttl_days")
        .and_then(|s| s.parse::<i64>().ok())
        .filter(|n| (1..=365).contains(n))
        .unwrap_or(cfg.ttl_days);
    let stale_warn_days = map
        .get("stale_warn_days")
        .and_then(|s| s.parse::<i64>().ok())
        .filter(|n| (1..=365).contains(n))
        .unwrap_or(cfg.stale_warn_days);
    let require_independent_verifier = map
        .get("require_independent_verifier")
        .map(|s| s == "1")
        .unwrap_or(cfg.require_independent_verifier);
    let mut drift_keys = Vec::new();
    if meta_wip_cap != cfg.meta_wip_cap {
        drift_keys.push("meta_wip_cap".to_string());
    }
    if require_independent_verifier != cfg.require_independent_verifier {
        drift_keys.push("require_independent_verifier".to_string());
    }
    if stale_warn_days != cfg.stale_warn_days {
        drift_keys.push("stale_warn_days".to_string());
    }
    if ttl_days != cfg.ttl_days {
        drift_keys.push("ttl_days".to_string());
    }
    if wip_cap != cfg.wip_cap {
        drift_keys.push("wip_cap".to_string());
    }
    EffectiveSettings {
        wip_cap,
        meta_wip_cap,
        ttl_days,
        stale_warn_days,
        require_independent_verifier,
        drift_keys,
    }
}

pub fn policy_relaxation_count(conn: &Connection) -> i64 {
    if !table_exists(conn, "policy_audit") {
        return 0;
    }
    conn.query_row(
        "SELECT COUNT(*) FROM policy_audit WHERE relaxed = 1",
        [],
        |r| r.get(0),
    )
    .unwrap_or(0)
}

pub fn expire_stale(conn: &Connection) -> Result<usize> {
    let n = conn.execute(
        "UPDATE hypotheses
            SET status = 'expired',
                closed_at = strftime('%Y-%m-%dT%H:%M:%fZ','now'),
                updated_at = strftime('%Y-%m-%dT%H:%M:%fZ','now'),
                close_reason = coalesce(close_reason, 'TTL_EXPIRED')
          WHERE (status = 'unresolved' AND ttl_expires_at <= strftime('%Y-%m-%dT%H:%M:%fZ','now'))
             OR (status IN ('open','attacking','spiking')
                 AND updated_at <= strftime('%Y-%m-%dT%H:%M:%fZ','now', '-' || COALESCE((SELECT value FROM settings WHERE key='ttl_days'), '14') || ' days'))",
        [],
    )?;
    Ok(n)
}

pub fn now_iso(conn: &Connection) -> Result<String> {
    Ok(conn.query_row("SELECT strftime('%Y-%m-%dT%H:%M:%fZ','now')", [], |r| r.get(0))?)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mem_db(cfg: &Config) -> Result<Connection> {
        let mut conn = Connection::open_in_memory()?;
        migrate_schema(&mut conn)?;
        sync_config(&mut conn, cfg)?;
        Ok(conn)
    }

    #[test]
    fn creates_twelve_tables_thirteen_triggers_and_eight_indexes() -> Result<()> {
        let conn = mem_db(&Config::default())?;
        let tables: i64 = conn.query_row(
            "SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'",
            [],
            |r| r.get(0),
        )?;
        let triggers: i64 = conn.query_row(
            "SELECT COUNT(*) FROM sqlite_master WHERE type='trigger'",
            [],
            |r| r.get(0),
        )?;
        let indexes: i64 = conn.query_row(
            "SELECT COUNT(*) FROM sqlite_master WHERE type='index' AND name NOT LIKE 'sqlite_%'",
            [],
            |r| r.get(0),
        )?;
        let uv: i64 = conn.query_row("PRAGMA user_version", [], |r| r.get(0))?;
        assert_eq!(tables, 12);
        assert_eq!(triggers, 13);
        assert_eq!(indexes, 8);
        assert_eq!(uv, 2);
        Ok(())
    }

    #[test]
    fn dynamic_ttl_30_days_survives_day_15_and_expires_day_31() -> Result<()> {
        let mut cfg = Config::default();
        cfg.ttl_days = 30;
        let conn = mem_db(&cfg)?;
        conn.execute(
            "INSERT INTO hypotheses(id,target_project,origin_mode,title,mechanism,status,scope,updated_at)
             VALUES('WG-1','app','product_pull','Day fifteen item','Concrete mechanism description','open','app',strftime('%Y-%m-%dT%H:%M:%fZ','now','-15 days'))",
            [],
        )?;
        assert_eq!(expire_stale(&conn)?, 0);
        let st15: String =
            conn.query_row("SELECT status FROM hypotheses WHERE id='WG-1'", [], |r| r.get(0))?;
        assert_eq!(st15, "open");
        conn.execute(
            "UPDATE hypotheses SET updated_at = strftime('%Y-%m-%dT%H:%M:%fZ','now','-31 days') WHERE id='WG-1'",
            [],
        )?;
        assert_eq!(expire_stale(&conn)?, 1);
        let st31: String =
            conn.query_row("SELECT status FROM hypotheses WHERE id='WG-1'", [], |r| r.get(0))?;
        assert_eq!(st31, "expired");
        Ok(())
    }

    #[test]
    fn trigger_enforces_independent_verifier_critic_separation_and_immutability() -> Result<()> {
        let mut cfg = Config::default();
        cfg.require_independent_verifier = true;
        let conn = mem_db(&cfg)?;
        let h64 = "a".repeat(64);
        let empty_author = conn.execute(
            "INSERT INTO hypotheses(id,target_project,origin_mode,title,mechanism,status,author_model,scope)
             VALUES('WG-0','app','product_pull','Missing author item','Concrete mechanism description','open','','app')",
            [],
        );
        assert!(empty_author.is_err());

        conn.execute(
            "INSERT INTO hypotheses(id,target_project,origin_mode,title,mechanism,status,author_model,scope)
             VALUES('WG-1','app','product_pull','Verify model separation','Concrete mechanism description','open','model-alpha','app')",
            [],
        )?;
        let mut_author = conn.execute(
            "UPDATE hypotheses SET author_model = '' WHERE id = 'WG-1'",
            [],
        );
        assert!(mut_author.is_err());

        let self_critic = conn.execute(
            "INSERT INTO attack_reviews(hypothesis_id,attacker_model,blind_verified,verdict,verdict_json)
             VALUES('WG-1','MODEL_ALPHA',1,'SURVIVE','{\"verdict\":\"SURVIVE\"}')",
            [],
        );
        assert!(self_critic.is_err());

        conn.execute(
            "INSERT INTO attack_reviews(hypothesis_id,attacker_model,blind_verified,verdict,verdict_json)
             VALUES('WG-1','model-beta',1,'SURVIVE','{\"verdict\":\"SURVIVE\"}')",
            [],
        )?;
        conn.execute(
            "INSERT INTO spike_runs(hypothesis_id,ruler_metric,baseline_val,observed_val,delta_val,safety_floor_spec,safety_floor_ok,ratchet_verdict,duration_sec,artifact_path,artifact_sha256,verifier_mode,verifier_model)
             VALUES('WG-1','m',1.0,2.0,1.0,'ok',1,'PASS',10,'art.txt',?1,'independent','model_alpha')",
            [&h64],
        )?;
        let same_model = conn.execute(
            "UPDATE hypotheses SET status='shipped', never_when='never', target_repo_path='/repo', shipped_commit_sha='abcdef1' WHERE id='WG-1'",
            [],
        );
        assert!(same_model.is_err());
        conn.execute(
            "INSERT INTO spike_runs(hypothesis_id,ruler_metric,baseline_val,observed_val,delta_val,safety_floor_spec,safety_floor_ok,ratchet_verdict,duration_sec,artifact_path,artifact_sha256,verifier_mode,verifier_model)
             VALUES('WG-1','m',1.0,2.0,1.0,'ok',1,'PASS',10,'art.txt',?1,'independent','model-beta')",
            [&h64],
        )?;
        conn.execute(
            "UPDATE hypotheses SET status='shipped', never_when='never', target_repo_path='/repo', shipped_commit_sha='abcdef1' WHERE id='WG-1'",
            [],
        )?;
        let reopen_term = conn.execute(
            "UPDATE hypotheses SET status='dropped' WHERE id='WG-1'",
            [],
        );
        assert!(reopen_term.is_err());
        Ok(())
    }

    #[test]
    fn dynamic_wip_cap_from_settings_allows_custom_limit() -> Result<()> {
        let mut cfg = Config::default();
        cfg.wip_cap = 2;
        let conn = mem_db(&cfg)?;
        for i in 1..=2 {
            conn.execute(
                "INSERT INTO hypotheses(id,target_project,origin_mode,title,mechanism,status,scope)
                 VALUES(?1,'app','product_pull','Hypothesis item','Concrete mechanism description','open','app')",
                [format!("WG-{i}")],
            )?;
        }
        let third = conn.execute(
            "INSERT INTO hypotheses(id,target_project,origin_mode,title,mechanism,status,scope)
             VALUES('WG-3','app','product_pull','Third blocked item','Concrete mechanism description','open','app')",
            [],
        );
        assert!(third.is_err());
        Ok(())
    }

    #[test]
    fn migrates_legacy_v0_database_idempotently() -> Result<()> {
        let mut conn = Connection::open_in_memory()?;
        conn.execute_batch(
            "CREATE TABLE allowed_projects (project TEXT PRIMARY KEY, is_meta INTEGER NOT NULL DEFAULT 0, is_blocked INTEGER NOT NULL DEFAULT 0);
             INSERT INTO allowed_projects VALUES('app', 0, 0);
             CREATE TABLE hypotheses (
               id TEXT PRIMARY KEY,
               target_project TEXT NOT NULL,
               origin_mode TEXT NOT NULL,
               origin_parent_id TEXT,
               title TEXT NOT NULL,
               mechanism TEXT NOT NULL,
               status TEXT NOT NULL DEFAULT 'open',
               scope TEXT NOT NULL,
               never_when TEXT NOT NULL DEFAULT '',
               regime_blocker TEXT,
               regime_unlock_condition TEXT,
               target_repo_path TEXT,
               shipped_commit_sha TEXT,
               created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')),
               updated_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')),
               unresolved_since TEXT,
               ttl_expires_at TEXT,
               closed_at TEXT,
               close_reason TEXT
             );
             CREATE TABLE hypothesis_premises (
               id INTEGER PRIMARY KEY,
               hypothesis_id TEXT NOT NULL,
               vault_source_id INTEGER,
               role TEXT NOT NULL
             );
             INSERT INTO hypotheses(id,target_project,origin_mode,title,mechanism,status,scope)
             VALUES('WG-20250101-001','app','product_pull','Legacy v0 item','Legacy mechanism body text','open','app');
             INSERT INTO hypothesis_premises(hypothesis_id, vault_source_id, role)
             VALUES('WG-20250101-001', 42, 'donor');
             CREATE TRIGGER trg_target_project_immutable BEFORE UPDATE OF target_project ON hypotheses
             BEGIN SELECT RAISE(ABORT, 'OLD'); END;",
        )?;
        migrate_schema(&mut conn)?;
        migrate_schema(&mut conn)?;
        sync_config(&mut conn, &Config::default())?;
        let sref: String = conn.query_row(
            "SELECT source_ref FROM hypothesis_premises WHERE hypothesis_id='WG-20250101-001'",
            [],
            |r| r.get(0),
        )?;
        assert_eq!(sref, "42");
        let triggers: i64 = conn.query_row(
            "SELECT COUNT(*) FROM sqlite_master WHERE type='trigger'",
            [],
            |r| r.get(0),
        )?;
        assert_eq!(triggers, 13);
        Ok(())
    }

    #[test]
    fn migrates_legacy_seeded_dead_ends_preserving_schema_counts() -> Result<()> {
        let mut conn = Connection::open_in_memory()?;
        conn.execute_batch(
            "CREATE TABLE seeded_dead_ends (
               id TEXT PRIMARY KEY,
               project TEXT NOT NULL,
               source_kind TEXT NOT NULL CHECK(source_kind IN ('git_revert','markdown','manual')),
               source_ref TEXT NOT NULL,
               title TEXT NOT NULL,
               reason TEXT NOT NULL,
               keywords_json TEXT NOT NULL CHECK(json_valid(keywords_json)),
               created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')),
               UNIQUE(project, source_kind, source_ref)
             );
             INSERT INTO seeded_dead_ends(id, project, source_kind, source_ref, title, reason, keywords_json)
             VALUES('SDE-1', 'app', 'git_revert', 'deadbeef', 'Old revert', 'Old reason', '[\"old\"]');",
        )?;
        migrate_schema(&mut conn)?;
        migrate_schema(&mut conn)?;
        let cols = table_columns(&conn, "seeded_dead_ends")?;
        assert!(cols.contains("files_json"));
        assert!(cols.contains("simhash"));
        assert!(cols.contains("cluster_id"));
        let files_val: String = conn.query_row(
            "SELECT files_json FROM seeded_dead_ends WHERE id='SDE-1'",
            [],
            |r| r.get(0),
        )?;
        assert_eq!(files_val, "[]");
        let tables: i64 = conn.query_row(
            "SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'",
            [],
            |r| r.get(0),
        )?;
        let triggers: i64 = conn.query_row(
            "SELECT COUNT(*) FROM sqlite_master WHERE type='trigger'",
            [],
            |r| r.get(0),
        )?;
        let indexes: i64 = conn.query_row(
            "SELECT COUNT(*) FROM sqlite_master WHERE type='index' AND name NOT LIKE 'sqlite_%'",
            [],
            |r| r.get(0),
        )?;
        assert_eq!(tables, 12);
        assert_eq!(triggers, 13);
        assert_eq!(indexes, 8);
        Ok(())
    }
}
