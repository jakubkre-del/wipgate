import sys; sys.dont_write_bytecode = True
import codecs
import hashlib
import json
import math
import os
import re
import select
import sqlite3
import stat
import subprocess
import time
import unicodedata
import urllib.parse
from pathlib import Path

VERSION = "0.1.0"
OPEN_STATUSES = ("open", "attacking", "spiking", "unresolved")
TERMINAL_STATUSES = ("shipped", "dead_hard", "dead_by_regime", "expired", "dropped")
VALID_ORIGINS = ("product_pull", "cross_collision", "anti_memory", "resurrection")
BLOCKER_CLASSES = (
    "HW_RAM_GPU",
    "DATA_MISSING",
    "MODEL_CAPABILITY",
    "SCALE_SAMPLE_N",
    "INFRA_LATENCY_LOCK",
    "UPSTREAM_DEPENDENCY",
    "UNCONVERGED",
)
VALID_VERDICTS = ("KILL", "MUTATE", "SURVIVE")
VALID_RATCHET = ("PASS", "FAIL", "ABORTED")
VALID_VERIFIER_MODES = ("independent", "external_benchmark", "self_test")
VALID_PREMISE_ROLES = ("donor", "target", "prior_art", "dead_end_guard")
SETTINGS_KEYS = (
    "wip_cap",
    "meta_wip_cap",
    "ttl_days",
    "stale_warn_days",
    "require_independent_verifier",
)
ATTACK_VERDICT_KEYS = frozenset((
    "verdict",
    "kill_type",
    "fatal_flaw_or_counter_evidence",
    "required_mutation_or_test",
))
FORBIDDEN_BLIND_KEYS_NORM = frozenset((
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
))

GIT_SIGNALS = (
    "revert",
    "reverted",
    "reverts",
    "rollback",
    "dead-end",
    "dead end",
    "wontfix",
    "back out",
    "backout",
    "undo",
)

MD_SIGNALS = (
    "dead-end",
    "dead end",
    "postmortem",
    "wontfix",
)

SKIP_DIRS = frozenset((
    ".git",
    "node_modules",
    "target",
    ".venv",
    "__pycache__",
    "dist",
    "build",
))

NON_CODE_EXTS = (
    ".md",
    ".markdown",
    ".txt",
    ".rst",
    ".adoc",
    ".log",
    ".gitkeep",
)

TECH_ACRONYMS = frozenset((
    "sql", "wal", "tls", "tcp", "udp", "rpc", "cpu", "gpu", "ram", "oom",
    "jwt", "dns", "api", "git", "cli", "ffi", "orm", "lru", "ttl", "cas",
))

STOPWORDS = frozenset((
    "about", "above", "action", "actions", "active", "add", "added", "after", "again", "against",
    "agent", "agents", "all", "allow", "allowed", "already", "also", "always", "amount", "another",
    "any", "apply", "are", "argument", "arguments", "around", "array", "auto", "available", "back",
    "backend", "base", "based", "baseline", "basic", "because", "been", "before", "below", "bench",
    "benchmark", "between", "body", "both", "branch", "build", "button", "call", "called", "case",
    "cause", "caused", "causes", "change", "changed", "changes", "check", "checked", "class",
    "classes", "clean", "cleanup", "clear", "client", "clients", "close", "closed", "code",
    "column", "columns", "comment", "comments", "commit", "commits", "component", "components",
    "config", "controller", "copy", "core", "could", "count", "counts", "create", "created",
    "current", "data", "database", "databases", "dead", "debug", "default", "delete", "deleted",
    "deploy", "dict", "dir", "directory", "disable", "disabled", "disabling", "disk", "display",
    "doc", "docs", "document", "documentation", "does", "done", "during", "each", "edit", "edited",
    "else", "email", "enable", "enabled", "enabling", "end", "endpoint", "endpoints", "entities",
    "entity", "entry", "enum", "error", "errors", "every", "export", "exported", "fail", "failed",
    "failure", "false", "fast", "feature", "fetch", "fetched", "fetching", "field", "fields",
    "file", "files", "filter", "filtered", "filtering", "first", "fix", "fixed", "flag", "flags",
    "folder", "folders", "footer", "for", "form", "format", "formatted", "formatting", "from",
    "frontend", "function", "get", "global", "good", "guide", "had", "handle", "handled",
    "handler", "handlers", "handling", "has", "have", "header", "headers", "health", "help",
    "helper", "helpers", "here", "high", "how", "http", "impl", "implement", "import", "imported",
    "imports", "index", "indexes", "indices", "info", "init", "input", "insert", "inserted",
    "interface", "into", "issue", "issues", "item", "items", "json", "just", "keep", "kind",
    "label", "labels", "last", "length", "less", "limit", "limits", "line", "lines", "link",
    "links", "list", "listing", "load", "loaded", "loading", "local", "log", "login", "logs",
    "low", "made", "main", "make", "manager", "many", "memory", "merge", "merged", "message",
    "messages", "method", "metric", "metrics", "migrate", "migration", "migrations", "modal",
    "mode", "model", "models", "module", "modules", "more", "most", "move", "moved", "must",
    "name", "need", "needs", "new", "next", "none", "not", "note", "notes", "now", "null",
    "number", "numbers", "object", "objects", "offset", "old", "only", "open", "option", "options",
    "order", "orders", "other", "our", "out", "output", "over", "package", "packages", "page",
    "pages", "param", "params", "parse", "parsed", "parser", "parsing", "payload", "payloads",
    "plan", "postmortem", "previous", "print", "printed", "problem", "project", "projects",
    "prompt", "prompts", "put", "queries", "query", "range", "read", "readme", "record", "records",
    "refactor", "refactored", "refactoring", "release", "remove", "removed", "rename", "renamed",
    "renaming", "render", "rendered", "rendering", "replace", "replaced", "repo", "report",
    "reports", "request", "requests", "reset", "response", "responses", "result", "results",
    "return", "returns", "revert", "reverted", "reverts", "rollback", "route", "router", "routes",
    "row", "rows", "run", "running", "runs", "same", "save", "schema", "schemas", "script",
    "scripts", "search", "second", "section", "see", "select", "selected", "send", "server",
    "servers", "service", "services", "session", "sessions", "set", "setting", "settings", "setup",
    "should", "show", "signup", "simple", "size", "slow", "some", "sort", "sorted", "space",
    "split", "start", "started", "startup", "state", "stats", "status", "step", "steps", "still",
    "stop", "stopped", "store", "string", "strip", "struct", "style", "styles", "such", "summary",
    "sync", "system", "table", "tables", "take", "task", "temp", "template", "test", "tested",
    "testing", "tests", "text", "than", "that", "the", "their", "them", "then", "there", "these",
    "they", "thing", "this", "those", "through", "time", "title", "toggle", "tool", "tools",
    "total", "totals", "trace", "trait", "true", "try", "type", "typo", "under", "undo", "unit",
    "update", "updated", "updates", "upload", "use", "used", "user", "users", "using", "util",
    "utils", "validate", "validation", "value", "values", "variable", "version", "very", "via",
    "view", "views", "want", "warn", "warning", "was", "way", "weekly", "were", "what", "when",
    "where", "which", "while", "whitespace", "will", "with", "without", "wontfix", "work",
    "working", "works", "would", "wrapper", "write", "written", "your",
))

VALUE_OPTS = frozenset((
    "dir",
    "config",
    "project",
    "title",
    "mechanism",
    "origin",
    "parent",
    "author-model",
    "premises-json",
    "claim",
    "mechanism-json",
    "evidence-json",
    "ruler-json",
    "out",
    "model",
    "verdict-json",
    "metric",
    "baseline",
    "observed",
    "safety-spec",
    "safety-ok",
    "verdict",
    "duration",
    "artifact",
    "verifier-mode",
    "verifier-model",
    "repo",
    "commit",
    "never-when",
    "type",
    "reason",
    "blocker",
    "unlock",
    "ttl-days",
    "out-dir",
    "approved-by",
    "query",
    "limit",
    "id",
    "mode",
    "changed",
    "conv-id",
    "cooldown-hours",
    "lang",
    "scan-dir",
    "format",
))

FLAGS = frozenset(("json", "dry-run", "version", "help", "allow-policy-relax"))

MAX_STDIN_HOOK = 512 * 1024
MAX_CONFIG_BYTES = 1024 * 1024
MAX_MD_BYTES = 1024 * 1024
MAX_JSON_ARG_BYTES = 4 * 1024 * 1024
MAX_RECIPES_BYTES = 4 * 1024 * 1024
MAX_PREMISE_BYTES = 4 * 1024 * 1024
MAX_GIT_STDOUT = 16 * 1024 * 1024
MAX_ARTIFACT_BYTES = 64 * 1024 * 1024
MAX_MD_DEPTH = 32
MAX_JSON_DEPTH = 64

PROJECT_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
COMMIT_SHA_RE = re.compile(r"^[0-9a-fA-F]{7,40}$")
HYP_ID_RE = re.compile(r"^WG-\d{8}-\d{3,}$")

USAGE = (
    "wipgate: dead-end memory and SQLite-enforced WIP limits for AI coding agents\n\n"
    "Usage: wipgate [--dir <state_dir>] [--json] <command> [options]\n\n"
    "Commands:\n"
    "  init [--config <path>] [--allow-policy-relax]\n"
    "  status\n"
    "  seed-git --project <p> --repo <path> [--limit 100]\n"
    "  seed-markdown --project <p> --dir <docs_path> [--limit 500]\n"
    "  new --project <p> --title <t> --mechanism <m> [--origin product_pull|cross_collision|anti_memory|resurrection] [--parent <id>] [--author-model <m>] [--premises-json <json_or_path>]\n"
    "  attack-prepare <id> --claim <c> --mechanism-json <j> [--evidence-json <j>] [--ruler-json <j>] [--out <path>]\n"
    "  attack-record <id> --model <m> --verdict-json <json_or_path>\n"
    "  spike-record <id> --metric <m> --baseline <f> --observed <f> --safety-spec <s> --safety-ok <0|1> --verdict <PASS|FAIL|ABORTED> --duration <sec> --artifact <file_path> [--verifier-mode self_test|independent|external_benchmark] [--verifier-model <m>]\n"
    "  ship <id> --repo <path> --commit <sha> --never-when <text>\n"
    "  kill <id> --type <dead_hard|dead_by_regime> --reason <r> --never-when <nw> [--blocker <class>] [--unlock <cond>]\n"
    "  drop <id> [--reason <r>]\n"
    "  unresolved <id> [--ttl-days 14]\n"
    "  promote <id> --out-dir <dir> --approved-by <name> [--dry-run]\n"
    "  recipes list|match|dismiss [--project <p>] [--query <q>] [--limit 3] [--id <rid>] [--lang en|sk]\n"
    "  collide --project <p> [--mode recipes|resurrection] [--query <q>] [--changed <text>] [--limit 3] [--lang en|sk]\n"
    "  hint --project <p> [--query <q>] [--conv-id <cid>] [--cooldown-hours 6] [--lang en|sk] [--dry-run]\n"
    "  whisper --project <p> [--query <q>] [--conv-id <cid>] [--cooldown-hours 6] [--lang en|sk] [--dry-run]\n"
    "  hook [--project <p>] [--format claude-code|generic|plain] [--lang en|sk] [--dry-run]\n"
    "  version\n"
)


def _sql_norm(col):
    return (
        "lower(replace(replace(replace(replace(replace(replace(replace(replace(replace("
        f"trim(coalesce({col},'')), char(9),''), char(10),''), char(13),''), ' ',''), '_',''), '-',''), '.',''), '/',''), ':',''))"
    )


SETTINGS_TABLE_SQL = """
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
"""

TABLES_SQL = SETTINGS_TABLE_SQL + """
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
"""

INDEXES_SQL = """
CREATE INDEX IF NOT EXISTS idx_hyp_status_ttl ON hypotheses(status, ttl_expires_at, updated_at);
CREATE UNIQUE INDEX IF NOT EXISTS idx_hyp_shipped_commit_unique ON hypotheses(target_repo_path, shipped_commit_sha) WHERE status = 'shipped';
CREATE INDEX IF NOT EXISTS idx_prem_ref ON hypothesis_premises(source_ref, content_hash);
CREATE INDEX IF NOT EXISTS idx_promo_hash ON promotions(card_sha256, target_file_path);
CREATE INDEX IF NOT EXISTS idx_promo_body_hash ON promotions(body_sha256);
CREATE INDEX IF NOT EXISTS idx_hint_conv ON hint_log(conv_id, item_key, shown_at);
CREATE INDEX IF NOT EXISTS idx_hint_item ON hint_log(item_key, shown_at);
CREATE INDEX IF NOT EXISTS idx_seeded_proj ON seeded_dead_ends(project);
"""

DROP_TRIGGERS = (
    "trg_target_project_immutable",
    "trg_attack_max_one_mutate",
    "trg_hyp_insert_open_only",
    "trg_hyp_immutable_fields",
    "trg_resurrection_guard",
    "trg_wip_and_meta_cap_insert",
    "trg_wip_and_meta_cap_reopen",
    "trg_terminal_state_immutable",
    "trg_attack_guard",
    "trg_spike_requires_survive",
    "trg_shipped_requires_ratchet",
    "trg_no_self_origin_loop",
    "trg_promote_matches_status",
    "trg_policy_audit_append_only_upd",
    "trg_policy_audit_append_only_del",
)

TRIGGERS_SQL = f"""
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
    WHEN COALESCE((SELECT value FROM settings WHERE key='require_independent_verifier'), '0') = '1'
     AND length({_sql_norm('NEW.author_model')}) = 0
    THEN RAISE(ABORT, 'AUTHOR_MODEL_REQUIRED')
  END;
  UPDATE hypotheses
     SET status = 'expired',
         closed_at = strftime('%Y-%m-%dT%H:%M:%fZ','now'),
         updated_at = strftime('%Y-%m-%dT%H:%M:%fZ','now'),
         close_reason = coalesce(close_reason, 'TTL_EXPIRED')
   WHERE (status = 'unresolved' AND ttl_expires_at <= strftime('%Y-%m-%dT%H:%M:%fZ','now'))
      OR (status IN ('open','attacking','spiking') AND updated_at <= strftime('%Y-%m-%dT%H:%M:%fZ','now','-' || COALESCE((SELECT value FROM settings WHERE key='ttl_days'), '14') || ' days'));
  SELECT CASE
    WHEN (SELECT COUNT(*) FROM hypotheses WHERE status IN ('open','attacking','spiking','unresolved')) >= CAST(COALESCE((SELECT value FROM settings WHERE key='wip_cap'), '3') AS INTEGER)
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
    WHEN COALESCE((SELECT value FROM settings WHERE key='require_independent_verifier'), '0') = '1'
     AND length({_sql_norm('NEW.author_model')}) = 0
    THEN RAISE(ABORT, 'AUTHOR_MODEL_REQUIRED')
  END;
  UPDATE hypotheses
     SET status = 'expired',
         closed_at = strftime('%Y-%m-%dT%H:%M:%fZ','now'),
         updated_at = strftime('%Y-%m-%dT%H:%M:%fZ','now'),
         close_reason = coalesce(close_reason, 'TTL_EXPIRED')
   WHERE (status = 'unresolved' AND ttl_expires_at <= strftime('%Y-%m-%dT%H:%M:%fZ','now'))
      OR (status IN ('open','attacking','spiking') AND updated_at <= strftime('%Y-%m-%dT%H:%M:%fZ','now','-' || COALESCE((SELECT value FROM settings WHERE key='ttl_days'), '14') || ' days'));
  SELECT CASE
    WHEN (SELECT COUNT(*) FROM hypotheses WHERE status IN ('open','attacking','spiking','unresolved')) >= CAST(COALESCE((SELECT value FROM settings WHERE key='wip_cap'), '3') AS INTEGER)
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

CREATE TRIGGER trg_terminal_state_immutable BEFORE UPDATE ON hypotheses
WHEN OLD.status IN ('shipped','dead_hard','dead_by_regime','expired','dropped')
BEGIN
  SELECT RAISE(ABORT, 'TERMINAL_STATE_IMMUTABLE');
END;

CREATE TRIGGER trg_attack_guard BEFORE INSERT ON attack_reviews
BEGIN
  SELECT CASE
    WHEN NOT EXISTS (
      SELECT 1 FROM hypotheses h WHERE h.id = NEW.hypothesis_id AND h.status IN ('open','attacking')
    )
    THEN RAISE(ABORT, 'ATTACK_REQUIRES_ACTIVE_HYPOTHESIS')
    WHEN EXISTS (
      SELECT 1 FROM attack_reviews ar WHERE ar.hypothesis_id = NEW.hypothesis_id AND ar.verdict = 'KILL'
    )
    THEN RAISE(ABORT, 'ATTACK_ALREADY_KILLED')
    WHEN NEW.verdict = 'MUTATE'
     AND (SELECT COUNT(*) FROM attack_reviews ar WHERE ar.hypothesis_id = NEW.hypothesis_id AND ar.verdict = 'MUTATE') >= 1
    THEN RAISE(ABORT, 'MAX_ONE_MUTATE_EXCEEDED')
    WHEN length({_sql_norm('NEW.attacker_model')}) = 0
    THEN RAISE(ABORT, 'ATTACKER_MODEL_REQUIRED')
    WHEN (SELECT length({_sql_norm('h.author_model')}) FROM hypotheses h WHERE h.id = NEW.hypothesis_id) > 0
     AND {_sql_norm('NEW.attacker_model')} = (SELECT {_sql_norm('h.author_model')} FROM hypotheses h WHERE h.id = NEW.hypothesis_id)
    THEN RAISE(ABORT, 'CRITIC_SAME_MODEL_AS_AUTHOR')
    WHEN COALESCE((SELECT value FROM settings WHERE key='require_independent_verifier'), '0') = '1'
     AND (SELECT length({_sql_norm('h.author_model')}) FROM hypotheses h WHERE h.id = NEW.hypothesis_id) = 0
    THEN RAISE(ABORT, 'AUTHOR_MODEL_REQUIRED')
  END;
END;

CREATE TRIGGER trg_spike_requires_survive BEFORE INSERT ON spike_runs
BEGIN
  SELECT CASE
    WHEN NOT EXISTS (
      SELECT 1 FROM hypotheses h WHERE h.id = NEW.hypothesis_id AND h.status IN ('open','attacking','spiking')
    )
    THEN RAISE(ABORT, 'SPIKE_REQUIRES_ACTIVE_HYPOTHESIS')
    WHEN EXISTS (
      SELECT 1 FROM attack_reviews ar WHERE ar.hypothesis_id = NEW.hypothesis_id AND ar.verdict = 'KILL'
    )
    THEN RAISE(ABORT, 'ATTACK_ALREADY_KILLED')
    WHEN NOT EXISTS (
      SELECT 1 FROM attack_reviews ar WHERE ar.hypothesis_id = NEW.hypothesis_id AND ar.verdict = 'SURVIVE'
    )
    THEN RAISE(ABORT, 'SPIKE_REQUIRES_BLIND_ATTACK_SURVIVE')
  END;
END;

CREATE TRIGGER trg_shipped_requires_ratchet BEFORE UPDATE OF status ON hypotheses
WHEN NEW.status = 'shipped'
BEGIN
  SELECT CASE
    WHEN EXISTS (
      SELECT 1 FROM attack_reviews ar WHERE ar.hypothesis_id = NEW.id AND ar.verdict = 'KILL'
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
         AND length({_sql_norm('NEW.author_model')}) > 0
         AND length({_sql_norm('sr.verifier_model')}) > 0
         AND {_sql_norm('sr.verifier_model')} <> {_sql_norm('NEW.author_model')}
    )
    THEN RAISE(ABORT, 'SHIP_REQUIRES_INDEPENDENT_VERIFIER')
  END;
END;

CREATE TRIGGER trg_no_self_origin_loop BEFORE INSERT ON hypothesis_premises
WHEN NEW.role IN ('donor','target')
BEGIN
  SELECT CASE
    WHEN EXISTS (
      SELECT 1 FROM promotions p
       WHERE (
         (
           length(NEW.content_hash) = 64
           AND (
             lower(p.card_sha256) = lower(NEW.content_hash)
             OR (length(p.body_sha256) = 64 AND lower(p.body_sha256) = lower(NEW.content_hash))
           )
         )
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
    WHEN EXISTS (
      SELECT 1 FROM hypotheses h
      JOIN allowed_projects ap ON ap.project = h.target_project
       WHERE h.id = NEW.hypothesis_id
         AND ap.is_meta = 1
         AND h.origin_mode <> 'product_pull'
         AND length(trim(NEW.source_project)) > 0
         AND lower(trim(NEW.source_project)) = lower(trim(h.target_project))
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
"""

SCHEMA_SQL = "PRAGMA foreign_keys = ON;\nPRAGMA journal_mode = WAL;\n" + TABLES_SQL + INDEXES_SQL + TRIGGERS_SQL

FOLD_MAP = {
    "á": "a", "ä": "a", "à": "a", "â": "a", "ã": "a", "å": "a", "ą": "a",
    "Á": "a", "Ä": "a", "À": "a", "Â": "a", "Ã": "a", "Å": "a", "Ą": "a",
    "č": "c", "ć": "c", "ç": "c", "Č": "c", "Ć": "c", "Ç": "c",
    "ď": "d", "Ď": "d",
    "é": "e", "ě": "e", "è": "e", "ê": "e", "ë": "e", "ę": "e",
    "É": "e", "Ě": "e", "È": "e", "Ê": "e", "Ë": "e", "Ę": "e",
    "í": "i", "ì": "i", "î": "i", "ï": "i", "Í": "i", "Ì": "i", "Î": "i", "Ï": "i",
    "ĺ": "l", "ľ": "l", "ł": "l", "Ĺ": "l", "Ľ": "l", "Ł": "l",
    "ň": "n", "ń": "n", "ñ": "n", "Ň": "n", "Ń": "n", "Ñ": "n",
    "ó": "o", "ô": "o", "ö": "o", "ò": "o", "õ": "o", "ő": "o",
    "Ó": "o", "Ô": "o", "Ö": "o", "Ò": "o", "Õ": "o", "Ő": "o",
    "ŕ": "r", "ř": "r", "Ŕ": "r", "Ř": "r",
    "š": "s", "ś": "s", "Š": "s", "Ś": "s",
    "ť": "t", "Ť": "t",
    "ú": "u", "ů": "u", "ü": "u", "ù": "u", "û": "u", "ű": "u",
    "Ú": "u", "Ů": "u", "Ü": "u", "Ù": "u", "Û": "u", "Ű": "u",
    "ý": "y", "ÿ": "y", "Ý": "y", "Ÿ": "y",
    "ž": "z", "ź": "z", "ż": "z", "Ž": "z", "Ź": "z", "Ż": "z",
}

SECRET_PREFIXES = (
    ("sk-ant-", 12),
    ("sk-proj-", 12),
    ("sk-live-", 12),
    ("sk-test-", 12),
    ("sk-", 16),
    ("github_pat_", 16),
    ("ghp_", 16),
    ("gho_", 16),
    ("ghu_", 16),
    ("ghs_", 16),
    ("ghr_", 16),
    ("AIza", 20),
    ("AKIA", 16),
    ("xoxb-", 10),
    ("xoxa-", 10),
    ("xoxp-", 10),
    ("xoxr-", 10),
    ("xoxs-", 10),
)

SECRET_KV_KEYS = (
    "client_secret",
    "client-secret",
    "access_token",
    "access-token",
    "auth_token",
    "auth-token",
    "secret_key",
    "secret-key",
    "password",
    "api_key",
    "api-key",
    "apikey",
    "secret",
    "token",
)

TOK_CHARS = frozenset("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-./+=")


class WipGateError(Exception):
    def __init__(self, message, code="INVALID_INPUT", exit_code=2):
        super().__init__(message)
        self.message = message
        self.code = code
        self.exit_code = exit_code


def _chmod_best_effort(path, mode):
    if os.name == "posix":
        try:
            os.chmod(path, mode)
        except OSError:
            pass


def _ascii_lower(s):
    return "".join(chr(ord(c) + 32) if 65 <= ord(c) <= 90 else c for c in (s or ""))


def _is_ascii_alnum(ch):
    o = ord(ch)
    return (48 <= o <= 57) or (65 <= o <= 90) or (97 <= o <= 122)


def _is_ascii_digit(ch):
    o = ord(ch)
    return 48 <= o <= 57


def norm_model(raw):
    s = (raw or "").strip()
    out = []
    for ch in s:
        if ch in ("\t", "\n", "\r", " ", "_", "-", ".", "/", ":"):
            continue
        o = ord(ch)
        out.append(chr(o + 32) if 65 <= o <= 90 else ch)
    return "".join(out)


def _validate_model_name(raw, label, allow_empty=True):
    s = raw or ""
    for ch in s:
        o = ord(ch)
        if o < 0x20 or o > 0x7E:
            raise WipGateError(
                f"{label} contains forbidden control or non-ASCII characters",
                "INVALID_INPUT",
                2,
            )
    trimmed = s.strip()
    if not allow_empty and not trimmed:
        raise WipGateError(f"{label} must not be empty", "INVALID_INPUT", 2)
    if len(trimmed) > 128:
        raise WipGateError(f"{label} exceeds 128 characters", "INVALID_INPUT", 2)
    return trimmed


def _validate_project_name(raw, label="--project"):
    s = (raw or "").strip()
    if not s or not PROJECT_RE.fullmatch(s):
        raise WipGateError(
            f"{label} must match ^[A-Za-z0-9][A-Za-z0-9._-]{{0,63}}$",
            "INVALID_INPUT",
            2,
        )
    return s


def _validate_hyp_id(raw):
    s = (raw or "").strip()
    if not HYP_ID_RE.fullmatch(s):
        raise WipGateError(f"invalid hypothesis id `{s}`", "INVALID_INPUT", 2)
    return s


def _resolve_lang(lang_opt, cfg):
    if lang_opt is None:
        return cfg["language"]
    s = _ascii_lower(lang_opt.strip())
    if s not in ("en", "sk"):
        raise WipGateError("--lang must be en or sk", "INVALID_INPUT", 2)
    return s


def _validate_allowed_repo_entry(raw_entry):
    s = raw_entry.strip()
    if not s:
        return
    expanded = os.path.expanduser(s)
    p = Path(expanded)
    norm_abs = Path(os.path.normpath(os.path.abspath(expanded)))
    home = Path(os.path.normpath(str(Path.home())))
    try:
        home_resolved = home.resolve() if home.exists() else home
    except OSError:
        home_resolved = home
    candidates = [norm_abs]
    try:
        if p.exists():
            candidates.append(p.resolve())
    except OSError:
        pass
    for c in candidates:
        if c == Path("/") or str(c) == "/" or c == home or c == home_resolved:
            raise WipGateError(
                f"allowed_repos entry is too broad: {raw_entry}",
                "INVALID_INPUT",
                2,
            )


def _read_file_bounded(path, max_bytes, label):
    p = Path(path)
    try:
        st = os.stat(p)
    except OSError as exc:
        raise WipGateError(f"failed to stat {label}: {exc}", "IO_ERROR", 1)
    if not stat.S_ISREG(st.st_mode):
        raise WipGateError(f"{label} is not a regular file", "INVALID_INPUT", 2)
    if st.st_size > max_bytes:
        raise WipGateError(f"{label} exceeds {max_bytes} byte limit", "INVALID_INPUT", 2)
    chunks = []
    total = 0
    try:
        with open(p, "rb") as fh:
            while True:
                buf = fh.read(65536)
                if not buf:
                    break
                total += len(buf)
                if total > max_bytes:
                    raise WipGateError(f"{label} exceeds {max_bytes} byte limit", "INVALID_INPUT", 2)
                chunks.append(buf)
    except OSError as exc:
        raise WipGateError(f"failed to read {label}: {exc}", "IO_ERROR", 1)
    return b"".join(chunks)


def sha256_hex(data):
    if isinstance(data, str):
        data = data.encode("utf-8")
    return hashlib.sha256(data).hexdigest()


def is_valid_sha256(value):
    return isinstance(value, str) and len(value) == 64 and all(c in "0123456789abcdefABCDEF" for c in value)


def sanitize_text(text):
    s = text or ""
    out = []
    i = 0
    n = len(s)
    while i < n:
        ch = s[i]
        o = ord(ch)
        if o == 0x1B:
            if i + 1 < n and s[i + 1] == "[":
                j = i + 2
                while j < n and 0x30 <= ord(s[j]) <= 0x3F:
                    j += 1
                while j < n and 0x20 <= ord(s[j]) <= 0x2F:
                    j += 1
                if j < n and 0x40 <= ord(s[j]) <= 0x7E:
                    j += 1
                i = j
                continue
            if i + 1 < n and s[i + 1] == "]":
                j = i + 2
                while j < n:
                    if s[j] == "\x07":
                        j += 1
                        break
                    if s[j] == "\x1b" and j + 1 < n and s[j + 1] == "\\":
                        j += 2
                        break
                    j += 1
                i = j
                continue
            i += 1
            continue
        if o in (0x0A, 0x09):
            out.append(ch)
        elif o < 0x20 or (0x7F <= o <= 0x9F):
            pass
        elif (
            o in (0x061C, 0x200E, 0x200F, 0x2060, 0xFEFF)
            or (0x200B <= o <= 0x200D)
            or (0x202A <= o <= 0x202E)
            or (0x2066 <= o <= 0x2069)
            or (0xE0000 <= o <= 0xE007F)
        ):
            pass
        else:
            out.append(ch)
        i += 1
    return "".join(out)


def fold_char(ch):
    mapped = FOLD_MAP.get(ch)
    if mapped is not None:
        return mapped
    o = ord(ch)
    if 65 <= o <= 90:
        return chr(o + 32)
    return ch


def fold_str(text):
    return "".join(fold_char(ch) for ch in (text or ""))


def tokenize(text):
    out = set()
    cur = []
    for ch in (text or ""):
        fc = fold_char(ch)
        if _is_ascii_alnum(fc):
            cur.append(fc)
        else:
            if len(cur) >= 2:
                out.add("".join(cur))
            cur = []
    if len(cur) >= 2:
        out.add("".join(cur))
    return out


def _stem_mid(tok):
    n = len(tok)
    if n > 5 and tok.endswith("ies"):
        return tok[:-3] + "y"
    if n > 6 and tok.endswith("ing"):
        s = tok[:-3]
        if len(s) >= 4 and s[-1] == s[-2] and s[-1] in "bdgmnprt":
            s = s[:-1]
        return s
    if n > 5 and tok.endswith("ed"):
        s = tok[:-2]
        if len(s) >= 4 and s[-1] == s[-2] and s[-1] in "bdgmnprt":
            s = s[:-1]
        return s
    if n > 5 and tok.endswith("es"):
        prefix = tok[:-2]
        if prefix.endswith(("ss", "x", "z", "sh", "tch")):
            return prefix
        return tok[:-1]
    if n > 4 and tok.endswith("s") and not tok.endswith(("ss", "us", "is")):
        return tok[:-1]
    return tok


def _stem_final_e(s):
    if len(s) >= 5 and s.endswith("e") and not s.endswith("ee"):
        return s[:-1]
    return s


def stem_token(tok):
    return _stem_final_e(_stem_mid(tok))


def _extract_specific_tokens_tf(text):
    out = []
    cur = []

    def _push():
        if not cur:
            return
        raw = "".join(cur)
        cur.clear()
        if _is_ascii_digit(raw[0]):
            return
        if raw in TECH_ACRONYMS:
            out.append(raw)
            return
        if len(raw) < 4 or raw in STOPWORDS:
            return
        mid = _stem_mid(raw)
        if not mid or _is_ascii_digit(mid[0]) or mid in STOPWORDS:
            return
        if mid in TECH_ACRONYMS:
            out.append(mid)
            return
        st = _stem_final_e(mid)
        if len(st) < 4 or st in STOPWORDS or all(_is_ascii_digit(c) for c in st):
            return
        out.append(st)

    for ch in (text or ""):
        fc = fold_char(ch)
        if _is_ascii_alnum(fc):
            cur.append(fc)
        else:
            _push()
    _push()
    return out


def _extract_specific_tokens_ordered(text):
    out = []
    seen = set()
    for tok in _extract_specific_tokens_tf(text):
        if tok not in seen:
            seen.add(tok)
            out.append(tok)
    return out


def extract_compound_tokens(text):
    out = []
    seen = set()
    cur = []
    has_sep = False

    def _push():
        nonlocal has_sep
        if not cur:
            has_sep = False
            return
        raw = "".join(cur)
        cur.clear()
        sep = has_sep
        has_sep = False
        if not sep:
            return
        joined = "".join(c for c in raw if c not in "-_")
        if len(joined) < 5 or _is_ascii_digit(joined[0]) or joined in STOPWORDS:
            return
        st = stem_token(joined)
        if len(st) >= 5 and st not in STOPWORDS and not all(_is_ascii_digit(c) for c in st):
            if st not in seen:
                seen.add(st)
                out.append(st)

    for ch in (text or ""):
        fc = fold_char(ch)
        if _is_ascii_alnum(fc) or fc in "-_":
            if fc in "-_":
                has_sep = True
            cur.append(fc)
        else:
            _push()
    _push()
    return out


def fnv1a_64_bytes(data):
    h = 0xCBF29CE484222325
    for b in data:
        h = ((h ^ b) * 0x0100000001B3) & 0xFFFFFFFFFFFFFFFF
    return h


def pack_ngram_hash(data, n):
    return fnv1a_64_bytes(bytes([n]) + data[:15])


def token_ngrams(tok):
    tb = tok.encode("utf-8")[:32]
    padded = b"_" + tb + b"_"
    plen = len(padded)
    if plen <= 3:
        raw = [pack_ngram_hash(padded, 3)]
    else:
        raw = [pack_ngram_hash(padded[i : i + 3], 3) for i in range(plen - 2)]
        raw.extend(pack_ngram_hash(padded[j : j + 4], 4) for j in range(plen - 3))
        if len(raw) > 64:
            raw = raw[:64]
    raw.sort()
    out = []
    sq = 0
    i = 0
    rlen = len(raw)
    while i < rlen:
        h = raw[i]
        c = 1
        while i + c < rlen and raw[i + c] == h:
            c += 1
        sq += c * c
        out.append((h, c))
        i += c
    return out, sq, rlen


def ngram_cos_ge_072(a, a_sq, a_rlen, b, b_sq, b_rlen):
    if a_sq == 0 or b_sq == 0 or a_rlen * 3 < b_rlen or b_rlen * 3 < a_rlen:
        return None
    ai = 0
    bi = 0
    alen = len(a)
    blen = len(b)
    dot = 0
    while ai < alen and bi < blen:
        ah = a[ai][0]
        bh = b[bi][0]
        if ah < bh:
            ai += 1
        elif bh < ah:
            bi += 1
        else:
            dot += a[ai][1] * b[bi][1]
            ai += 1
            bi += 1
    if dot == 0:
        return None
    if dot * dot * 10000 >= 5184 * a_sq * b_sq:
        return dot / math.sqrt(a_sq * b_sq)
    return None


def compute_title_simhash(title):
    toks = _extract_specific_tokens_ordered(title)
    if not toks:
        toks = sorted(tokenize(title))
    if not toks:
        return fnv1a_64_bytes(fold_str(title).encode("utf-8"))
    acc = [0] * 64
    for t in toks:
        tb = t.encode("utf-8")
        h_tok = fnv1a_64_bytes(b"T:" + tb)
        for bit in range(64):
            if (h_tok >> bit) & 1:
                acc[bit] += 2
            else:
                acc[bit] -= 2
        padded = b"_" + tb + b"_"
        for i in range(max(0, len(padded) - 3)):
            h_g = fnv1a_64_bytes(b"G:" + padded[i : i + 4])
            for bit in range(64):
                if (h_g >> bit) & 1:
                    acc[bit] += 1
                else:
                    acc[bit] -= 1
    out = 0
    for bit in range(64):
        if acc[bit] > 0:
            out |= 1 << bit
    return out


def hamming_distance(a, b):
    return bin(a ^ b).count("1")


GENERIC_BASENAMES = frozenset((
    "__init__.py",
    "cargo.toml",
    "index.js",
    "index.jsx",
    "index.ts",
    "index.tsx",
    "lib.rs",
    "main.rs",
    "makefile",
    "mod.rs",
    "package.json",
    "pyproject.toml",
    "readme.md",
    "setup.py",
))


def is_generic_basename(name):
    return _ascii_lower((name or "").strip()) in GENERIC_BASENAMES


def normalize_repo_rel_path(raw):
    replaced = (raw or "").strip().replace("\\", "/")
    parts = []
    for seg in replaced.split("/"):
        if not seg or seg == ".":
            continue
        if seg == "..":
            if parts:
                parts.pop()
            continue
        parts.append(seg)
    return "/".join(parts)


def normalize_path_keep_abs(raw):
    trimmed = (raw or "").strip()
    if not trimmed:
        return "", False
    replaced = trimmed.replace("\\", "/")
    is_abs = replaced.startswith("/")
    rel = normalize_repo_rel_path(replaced)
    if not rel:
        return "", False
    if is_abs:
        return "/" + rel, True
    return rel, False


def _is_valid_path_ext(ext):
    return 1 <= len(ext) <= 10 and ext[0].isascii() and ext[0].isalpha() and all(_is_ascii_alnum(c) for c in ext)


def extract_paths_from_text(text):
    out = []
    seen = set()
    strip_chars = "'\"`()[]{}<>,;:?!"
    for raw_tok in (text or "").split():
        tok = raw_tok.strip(strip_chars).rstrip(".")
        if not tok or tok.startswith("http://") or tok.startswith("https://") or "://" in tok:
            continue
        if "/" in tok or "\\" in tok:
            replaced = tok.replace("\\", "/")
            segs = [s for s in replaced.split("/") if s and s != "."]
            if len(segs) >= 2:
                norm, _ = normalize_path_keep_abs(tok)
                low = _ascii_lower(norm)
                if norm and low not in seen:
                    seen.add(low)
                    out.append(norm)
        elif "." in tok:
            base, ext = tok.rsplit(".", 1)
            if base and _is_valid_path_ext(ext) and any(c.isascii() and c.isalpha() for c in base):
                norm = normalize_repo_rel_path(tok)
                low = _ascii_lower(norm)
                if norm and not is_generic_basename(low) and low not in seen:
                    seen.add(low)
                    out.append(norm)
    return out


def extract_specific_tokens(text):
    return set(_extract_specific_tokens_ordered(text))


def extract_keywords(text, max_items=12):
    return _extract_specific_tokens_ordered(text)[:max_items]


def first_sentence(text):
    s = " ".join((text or "").split())
    for idx, ch in enumerate(s):
        if ch in ".!?" and (idx + 1 == len(s) or s[idx + 1] == " "):
            return s[: idx + 1]
    return s


def single_line_trunc(text, max_chars):
    collapsed = " ".join(sanitize_text(text).split())
    if len(collapsed) > max_chars:
        return collapsed[:max_chars] + "..."
    return collapsed


def slugify(text, max_len=48):
    out = []
    prev_dash = True
    for ch in (text or ""):
        fc = fold_char(ch)
        if _is_ascii_alnum(fc):
            out.append(fc)
            prev_dash = False
        elif not prev_dash:
            out.append("-")
            prev_dash = True
        if len(out) >= max_len:
            break
    while out and out[-1] == "-":
        out.pop()
    return "".join(out) if out else "card"


def _redact_pem_blocks(text):
    s = text
    search_from = 0
    while True:
        start = s.find("-----BEGIN ", search_from)
        if start < 0:
            break
        after = s[start:]
        nl = after.find("\n")
        header = after if nl < 0 else after[:nl]
        priv_pos = header.find("PRIVATE KEY-----")
        if priv_pos < 0 or priv_pos > 48:
            search_from = start + len("-----BEGIN ")
            continue
        end_rel = after.find("-----END ")
        if end_rel < 0:
            search_from = start + len("-----BEGIN ")
            continue
        tail = after[end_rel:]
        end_line_rel = tail.find("PRIVATE KEY-----")
        if end_line_rel < 0:
            search_from = start + len("-----BEGIN ")
            continue
        stop = start + end_rel + end_line_rel + len("PRIVATE KEY-----")
        s = s[:start] + "[REDACTED]" + s[stop:]
        search_from = start + len("[REDACTED]")
    return s


def _redact_prefix(text, prefix, min_tail):
    out = []
    i = 0
    n = len(text)
    plen = len(prefix)
    while i < n:
        boundary = i == 0 or not _is_ascii_alnum(text[i - 1])
        if boundary and text.startswith(prefix, i):
            j = i + plen
            while j < n and text[j] in TOK_CHARS:
                j += 1
            if j - (i + plen) >= min_tail:
                out.append("[REDACTED]")
                i = j
                continue
        out.append(text[i])
        i += 1
    return "".join(out)


def _redact_bearer(text):
    low = _ascii_lower(text)
    out = []
    i = 0
    n = len(text)
    while i < n:
        boundary = i == 0 or not _is_ascii_alnum(text[i - 1])
        if boundary and low.startswith("bearer ", i):
            k = i + 7
            while k < n and text[k] == " ":
                k += 1
            j = k
            while j < n and text[j] in TOK_CHARS:
                j += 1
            if j - k >= 16:
                out.append("Bearer [REDACTED]")
                i = j
                continue
        out.append(text[i])
        i += 1
    return "".join(out)


def _is_kv_val_char(ch):
    o = ord(ch)
    return 0x21 <= o <= 0x7E and ch not in ",;\"'()[]{}"


def _redact_kv_secrets(text):
    lines = text.split("\n")
    out_lines = []
    for line in lines:
        low = _ascii_lower(line)
        n = len(line)
        out = []
        i = 0
        while i < n:
            matched = False
            boundary = i == 0 or not _is_ascii_alnum(low[i - 1])
            if boundary:
                for key in SECRET_KV_KEYS:
                    if not low.startswith(key, i):
                        continue
                    p = i + len(key)
                    while p < n and line[p] in (" ", "\t"):
                        p += 1
                    if p >= n or line[p] not in ("=", ":"):
                        continue
                    q = p + 1
                    while q < n and line[q] in (" ", "\t"):
                        q += 1
                    if q < n and line[q] in ("'", '"'):
                        qch = line[q]
                        v_start = q + 1
                        v_end = v_start
                        while v_end < n and line[v_end] != qch:
                            v_end += 1
                        val_str = line[v_start:v_end]
                        if len(val_str) >= 10:
                            out.append(line[i:v_start])
                            out.append("[REDACTED]")
                            if v_end < n and line[v_end] == qch:
                                out.append(qch)
                                i = v_end + 1
                            else:
                                i = v_end
                            matched = True
                            break
                    else:
                        v_start = q
                        v_end = v_start
                        while v_end < n and _is_kv_val_char(line[v_end]):
                            v_end += 1
                        val_str = line[v_start:v_end]
                        if len(val_str) >= 10:
                            out.append(line[i:v_start])
                            out.append("[REDACTED]")
                            i = v_end
                            matched = True
                            break
            if not matched:
                out.append(line[i])
                i += 1
        out_lines.append("".join(out))
    return "\n".join(out_lines)


def scrub_secrets(text):
    s = _redact_pem_blocks(text or "")
    for prefix, min_len in SECRET_PREFIXES:
        s = _redact_prefix(s, prefix, min_len)
    s = _redact_bearer(s)
    return _redact_kv_secrets(s)


def _clean_text(text):
    return scrub_secrets(sanitize_text(text or ""))


def _has_word_signal(hay_low, signals):
    n = len(hay_low)
    for sig in signals:
        slen = len(sig)
        start = 0
        while True:
            idx = hay_low.find(sig, start)
            if idx < 0:
                break
            left_ok = idx == 0 or not _is_ascii_alnum(hay_low[idx - 1])
            right_ok = idx + slen == n or not _is_ascii_alnum(hay_low[idx + slen])
            if left_ok and right_ok:
                return True
            start = idx + 1
    return False


def _parse_frontmatter(text):
    trimmed = text[1:] if text.startswith("\ufeff") else text
    if trimmed.startswith("---\n"):
        rest = trimmed[4:]
    elif trimmed.startswith("---\r\n"):
        rest = trimmed[5:]
    else:
        return None, trimmed
    pos = 0
    n = len(rest)
    fm_end = None
    body_start = None
    while pos <= n:
        nl = rest.find("\n", pos)
        if nl < 0:
            line = rest[pos:]
            next_pos = n
        else:
            line = rest[pos:nl]
            next_pos = nl + 1
        line_clean = line[:-1] if line.endswith("\r") else line
        if line_clean == "---":
            fm_end = pos
            body_start = next_pos
            break
        if nl < 0:
            break
        pos = next_pos
    if fm_end is None:
        return None, trimmed
    fm = rest[:fm_end]
    body = rest[body_start:].lstrip("\r\n")
    return fm, body


def _card_body_sha256(text):
    _, body = _parse_frontmatter(text or "")
    lines = []
    for raw_line in body.splitlines():
        t = raw_line.strip()
        if t:
            lines.append(_ascii_lower(t))
    return sha256_hex("\n".join(lines).encode("utf-8"))


def default_config():
    return {
        "projects": ["app", "lib", "infra"],
        "meta_project": "infra",
        "blocked_projects": ["meta", "theories"],
        "allowed_repos": [],
        "repo_projects": {},
        "wip_cap": 3,
        "meta_wip_cap": 1,
        "ttl_days": 14,
        "stale_warn_days": 7,
        "hint_cooldown_hours": 6,
        "require_independent_verifier": False,
        "language": "en",
    }


def _parse_str_list(val, name):
    if not isinstance(val, list):
        raise WipGateError(f"{name} must be an array of strings", "INVALID_INPUT", 2)
    out = []
    for item in val:
        if not isinstance(item, str):
            raise WipGateError(f"{name} entries must be strings", "INVALID_INPUT", 2)
        s = item.strip()
        if s and s not in out:
            out.append(s)
    return out


def _parse_pos_int(val, name, default_val, lo, hi):
    if val is None:
        return default_val
    if isinstance(val, bool) or not isinstance(val, int):
        raise WipGateError(f"{name} must be an integer", "INVALID_INPUT", 2)
    if val < lo or val > hi:
        raise WipGateError(f"{name} must be in {lo}..={hi}", "INVALID_INPUT", 2)
    return val


def parse_config_dict(raw):
    if not isinstance(raw, dict):
        raise WipGateError("config.json root must be a JSON object", "INVALID_INPUT", 2)
    d = default_config()
    projects = _parse_str_list(raw["projects"], "projects") if "projects" in raw else list(d["projects"])
    if not projects:
        raise WipGateError("config.json projects must not be empty", "INVALID_INPUT", 2)
    for p in projects:
        _validate_project_name(p, "projects entry")
    if "meta_project" in raw:
        mp = raw["meta_project"]
        if mp is None:
            meta_project = None
        elif isinstance(mp, str):
            meta_project = mp.strip() or None
            if meta_project is not None:
                _validate_project_name(meta_project, "meta_project")
        else:
            raise WipGateError("meta_project must be string or null", "INVALID_INPUT", 2)
    else:
        meta_project = d["meta_project"]
    blocked = _parse_str_list(raw["blocked_projects"], "blocked_projects") if "blocked_projects" in raw else list(d["blocked_projects"])
    for b in blocked:
        _validate_project_name(b, "blocked_projects entry")
    allowed_repos = _parse_str_list(raw["allowed_repos"], "allowed_repos") if "allowed_repos" in raw else list(d["allowed_repos"])
    for r in allowed_repos:
        _validate_allowed_repo_entry(r)
    repo_projects = {}
    if "repo_projects" in raw and raw["repo_projects"] is not None:
        rp_raw = raw["repo_projects"]
        if not isinstance(rp_raw, dict):
            raise WipGateError("repo_projects must be a JSON object", "INVALID_INPUT", 2)
        for k, v in rp_raw.items():
            if not isinstance(k, str) or not k.strip():
                raise WipGateError("repo_projects keys must be non-empty strings", "INVALID_INPUT", 2)
            if not isinstance(v, str):
                raise WipGateError("repo_projects values must be strings", "INVALID_INPUT", 2)
            repo_projects[k.strip()] = _validate_project_name(v, "repo_projects value")
    wip_cap = _parse_pos_int(raw.get("wip_cap"), "wip_cap", d["wip_cap"], 1, 10)
    raw_meta_cap = raw.get("meta_wip_cap") if "meta_wip_cap" in raw else raw.get("meta_cap")
    meta_wip_cap = _parse_pos_int(raw_meta_cap, "meta_wip_cap", min(d["meta_wip_cap"], wip_cap), 0, wip_cap)
    ttl_days = _parse_pos_int(raw.get("ttl_days"), "ttl_days", d["ttl_days"], 1, 365)
    stale_warn_days = _parse_pos_int(raw.get("stale_warn_days"), "stale_warn_days", min(d["stale_warn_days"], ttl_days), 1, ttl_days)
    raw_cool = raw.get("hint_cooldown_hours") if "hint_cooldown_hours" in raw else raw.get("whisper_cooldown_hours")
    hint_cooldown = _parse_pos_int(raw_cool, "hint_cooldown_hours", d["hint_cooldown_hours"], 0, 168)
    raw_req_ind = raw.get("require_independent_verifier")
    if raw_req_ind is None:
        req_ind = d["require_independent_verifier"]
    elif isinstance(raw_req_ind, bool):
        req_ind = raw_req_ind
    else:
        raise WipGateError("require_independent_verifier must be boolean", "INVALID_INPUT", 2)
    lang_raw = raw.get("language")
    language = _ascii_lower(lang_raw.strip()) if isinstance(lang_raw, str) and _ascii_lower(lang_raw.strip()) in ("en", "sk") else d["language"]
    return {
        "projects": projects,
        "meta_project": meta_project,
        "blocked_projects": blocked,
        "allowed_repos": allowed_repos,
        "repo_projects": repo_projects,
        "wip_cap": wip_cap,
        "meta_wip_cap": meta_wip_cap,
        "ttl_days": ttl_days,
        "stale_warn_days": stale_warn_days,
        "hint_cooldown_hours": hint_cooldown,
        "require_independent_verifier": req_ind,
        "language": language,
    }


def resolve_base_dir(raw_dir=None):
    if raw_dir:
        return Path(os.path.expanduser(raw_dir))
    env_dir = os.environ.get("WIPGATE_DIR", "").strip()
    if env_dir:
        return Path(os.path.expanduser(env_dir))
    return Path.home() / ".wipgate"


def config_path_for(base_dir):
    return Path(base_dir) / "config.json"


def db_path_for(base_dir):
    return Path(base_dir) / "wipgate.sqlite"


def recipes_path_for(base_dir):
    return Path(base_dir) / "recipes.json"


def load_config(base_dir):
    p = config_path_for(base_dir)
    if not p.is_file():
        return default_config()
    data = _read_file_bounded(p, MAX_CONFIG_BYTES, "config.json")
    try:
        raw = json.loads(data.decode("utf-8"))
    except (UnicodeDecodeError, ValueError, RecursionError) as exc:
        raise WipGateError(f"failed to parse config.json: {exc}", "INVALID_INPUT", 2)
    return parse_config_dict(raw)


def save_config(base_dir, cfg):
    base = Path(base_dir)
    try:
        base.mkdir(parents=True, exist_ok=True)
        _chmod_best_effort(base, 0o700)
        p = config_path_for(base)
        tmp = base / f".config.json.tmp.{os.getpid()}"
        tmp.write_text(json.dumps(cfg, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        _chmod_best_effort(tmp, 0o600)
        os.replace(tmp, p)
        _chmod_best_effort(p, 0o600)
        return p
    except OSError as exc:
        raise WipGateError(f"failed to write config.json: {exc}", "IO_ERROR", 1)


def open_rw(path):
    try:
        conn = sqlite3.connect(str(path), timeout=2.0)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys = ON;")
        conn.execute("PRAGMA journal_mode = WAL;")
        return conn
    except sqlite3.Error as exc:
        raise WipGateError(f"failed to open database: {exc}", "DB_ERROR", 1)


def open_ro(path):
    encoded = urllib.parse.quote(str(path), safe="/:")
    try:
        conn = sqlite3.connect(f"file:{encoded}?mode=ro", uri=True, timeout=1.0)
        conn.row_factory = sqlite3.Row
        try:
            conn.execute("SELECT 1 FROM sqlite_master LIMIT 1").fetchone()
            return conn
        except sqlite3.OperationalError as exc:
            conn.close()
            msg = _ascii_lower(str(exc))
            if "readonly" in msg or "unable to open" in msg:
                conn2 = sqlite3.connect(f"file:{encoded}?mode=ro&immutable=1", uri=True, timeout=1.0)
                conn2.row_factory = sqlite3.Row
                return conn2
            raise
    except sqlite3.Error as exc:
        raise WipGateError(f"failed to open read-only database: {exc}", "DB_ERROR", 1)


def require_db(base_dir):
    p = db_path_for(base_dir)
    if not p.is_file():
        raise WipGateError(
            f"database not initialized at {p}; run `wipgate init` first",
            "NOT_FOUND",
            2,
        )
    return p


def _table_exists(conn, name):
    row = conn.execute(
        "SELECT 1 FROM sqlite_master WHERE type='table' AND name=?",
        (name,),
    ).fetchone()
    return row is not None


def _table_columns(conn, name):
    rows = conn.execute(f"PRAGMA table_info({name})").fetchall()
    return {r["name"] for r in rows}


def _is_valid_setting_pair(key, val):
    if not isinstance(val, str):
        return False
    if key == "require_independent_verifier":
        return val in ("0", "1")
    if not val or not val.isdigit():
        return False
    iv = int(val)
    if key == "wip_cap":
        return 1 <= iv <= 10
    if key == "meta_wip_cap":
        return 0 <= iv <= 10
    if key in ("ttl_days", "stale_warn_days"):
        return 1 <= iv <= 365
    return False


def _read_existing_settings_map(conn):
    if not _table_exists(conn, "settings"):
        return {}
    rows = conn.execute("SELECT key, value FROM settings").fetchall()
    return {r["key"]: str(r["value"]) for r in rows}


def load_db_settings(conn, cfg_fallback=None):
    fb = cfg_fallback if cfg_fallback is not None else default_config()
    raw = _read_existing_settings_map(conn)

    def _int_val(key, default_v, lo, hi):
        v = raw.get(key)
        if v is not None and v.isdigit():
            iv = int(v)
            if lo <= iv <= hi:
                return iv
        return default_v

    wip_cap = _int_val("wip_cap", fb["wip_cap"], 1, 10)
    meta_wip_cap = _int_val("meta_wip_cap", min(fb["meta_wip_cap"], wip_cap), 0, 10)
    ttl_days = _int_val("ttl_days", fb["ttl_days"], 1, 365)
    stale_warn_days = _int_val("stale_warn_days", min(fb["stale_warn_days"], ttl_days), 1, 365)
    req_raw = raw.get("require_independent_verifier")
    if req_raw in ("0", "1"):
        req_ind = req_raw == "1"
    else:
        req_ind = bool(fb["require_independent_verifier"])
    return {
        "wip_cap": wip_cap,
        "meta_wip_cap": meta_wip_cap,
        "ttl_days": ttl_days,
        "stale_warn_days": stale_warn_days,
        "require_independent_verifier": req_ind,
    }


def _cfg_settings_pairs(cfg):
    return (
        ("wip_cap", str(cfg["wip_cap"])),
        ("meta_wip_cap", str(cfg["meta_wip_cap"])),
        ("ttl_days", str(cfg["ttl_days"])),
        ("stale_warn_days", str(cfg["stale_warn_days"])),
        ("require_independent_verifier", "1" if cfg["require_independent_verifier"] else "0"),
    )


def _check_policy_relaxation(old_settings, old_blocked, old_meta, cfg):
    reasons = []
    relaxed_keys = set()
    if "wip_cap" in old_settings and old_settings["wip_cap"].isdigit():
        old_v = int(old_settings["wip_cap"])
        if cfg["wip_cap"] > old_v:
            reasons.append(f"wip_cap {old_v} -> {cfg['wip_cap']}")
            relaxed_keys.add("wip_cap")
    if "meta_wip_cap" in old_settings and old_settings["meta_wip_cap"].isdigit():
        old_v = int(old_settings["meta_wip_cap"])
        if cfg["meta_wip_cap"] > old_v:
            reasons.append(f"meta_wip_cap {old_v} -> {cfg['meta_wip_cap']}")
            relaxed_keys.add("meta_wip_cap")
    if "ttl_days" in old_settings and old_settings["ttl_days"].isdigit():
        old_v = int(old_settings["ttl_days"])
        if cfg["ttl_days"] > old_v:
            reasons.append(f"ttl_days {old_v} -> {cfg['ttl_days']}")
            relaxed_keys.add("ttl_days")
    if old_settings.get("require_independent_verifier") == "1" and not cfg["require_independent_verifier"]:
        reasons.append("require_independent_verifier 1 -> 0")
        relaxed_keys.add("require_independent_verifier")
    blocked_new = set(cfg["blocked_projects"])
    allowed_new = {p for p in cfg["projects"] if p not in blocked_new}
    unblocked = []
    for p in cfg["projects"]:
        if p not in blocked_new and p in old_blocked:
            reasons.append(f"unblock project {p}")
            unblocked.append(p)
    dropped_meta = []
    for p in sorted(old_meta):
        if p in allowed_new and cfg["meta_project"] != p:
            reasons.append(f"drop_meta_project:{p}")
            dropped_meta.append(p)
    return reasons, relaxed_keys, unblocked, dropped_meta


def _migrate_schema(conn):
    user_ver = int(conn.execute("PRAGMA user_version").fetchone()[0])
    conn.execute("PRAGMA foreign_keys = OFF;")
    conn.executescript(TABLES_SQL)
    hyp_cols = _table_columns(conn, "hypotheses")
    if "author_model" not in hyp_cols:
        conn.execute("ALTER TABLE hypotheses ADD COLUMN author_model TEXT NOT NULL DEFAULT ''")
    prem_cols = _table_columns(conn, "hypothesis_premises")
    if "source_ref" not in prem_cols:
        conn.execute("ALTER TABLE hypothesis_premises ADD COLUMN source_ref TEXT NOT NULL DEFAULT ''")
    if "content_hash" not in prem_cols:
        conn.execute("ALTER TABLE hypothesis_premises ADD COLUMN content_hash TEXT NOT NULL DEFAULT ''")
    if "source_project" not in prem_cols:
        conn.execute("ALTER TABLE hypothesis_premises ADD COLUMN source_project TEXT NOT NULL DEFAULT ''")
    if "vault_source_id" in prem_cols:
        conn.execute(
            "UPDATE hypothesis_premises "
            "   SET source_ref = CAST(vault_source_id AS TEXT) "
            " WHERE source_ref = '' AND vault_source_id IS NOT NULL"
        )
    spike_cols = _table_columns(conn, "spike_runs")
    if "artifact_sha256" not in spike_cols:
        conn.execute("ALTER TABLE spike_runs ADD COLUMN artifact_sha256 TEXT NOT NULL DEFAULT ''")
    if "verifier_mode" not in spike_cols:
        conn.execute("ALTER TABLE spike_runs ADD COLUMN verifier_mode TEXT NOT NULL DEFAULT 'self_test'")
    if "verifier_model" not in spike_cols:
        conn.execute("ALTER TABLE spike_runs ADD COLUMN verifier_model TEXT NOT NULL DEFAULT ''")
    promo_cols = _table_columns(conn, "promotions")
    if "body_sha256" not in promo_cols:
        conn.execute("ALTER TABLE promotions ADD COLUMN body_sha256 TEXT NOT NULL DEFAULT ''")
    sde_cols = _table_columns(conn, "seeded_dead_ends")
    if "files_json" not in sde_cols:
        conn.execute("ALTER TABLE seeded_dead_ends ADD COLUMN files_json TEXT NOT NULL DEFAULT '[]' CHECK(json_valid(files_json))")
    if "simhash" not in sde_cols:
        conn.execute("ALTER TABLE seeded_dead_ends ADD COLUMN simhash TEXT NOT NULL DEFAULT ''")
    if "cluster_id" not in sde_cols:
        conn.execute("ALTER TABLE seeded_dead_ends ADD COLUMN cluster_id TEXT NOT NULL DEFAULT ''")
    if user_ver < 2:
        row = conn.execute(
            "SELECT sql FROM sqlite_master WHERE type='table' AND name='settings'"
        ).fetchone()
        tbl_sql = (row["sql"] or "") if row else ""
        if "BETWEEN 1 AND 10" not in tbl_sql:
            preserved = []
            for k, v in _read_existing_settings_map(conn).items():
                if _is_valid_setting_pair(k, v):
                    preserved.append((k, v))
            conn.execute("DROP TABLE settings")
            conn.executescript(SETTINGS_TABLE_SQL)
            for k, v in preserved:
                conn.execute("INSERT INTO settings(key, value) VALUES(?, ?)", (k, v))
    for tname in DROP_TRIGGERS:
        conn.execute(f"DROP TRIGGER IF EXISTS {tname}")
    conn.executescript(TRIGGERS_SQL)
    conn.executescript(INDEXES_SQL)
    conn.execute("PRAGMA user_version = 2;")
    conn.execute("PRAGMA foreign_keys = ON;")
    conn.commit()


def sync_settings(conn, cfg, old_settings=None, old_blocked=None, old_meta=None):
    prev_s = _read_existing_settings_map(conn) if old_settings is None else old_settings
    if old_blocked is None:
        if _table_exists(conn, "allowed_projects"):
            prev_b = {
                r[0]
                for r in conn.execute("SELECT project FROM allowed_projects WHERE is_blocked = 1").fetchall()
            }
        else:
            prev_b = set()
    else:
        prev_b = old_blocked
    if old_meta is None:
        if _table_exists(conn, "allowed_projects"):
            prev_m = {
                r[0]
                for r in conn.execute("SELECT project FROM allowed_projects WHERE is_meta = 1").fetchall()
            }
        else:
            prev_m = set()
    else:
        prev_m = old_meta
    _, relaxed_keys, unblocked, dropped_meta = _check_policy_relaxation(prev_s, prev_b, prev_m, cfg)
    pairs = _cfg_settings_pairs(cfg)
    with conn:
        for k, v in pairs:
            old_v = prev_s.get(k)
            conn.execute(
                "INSERT INTO settings(key, value) VALUES(?, ?) "
                "ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                (k, v),
            )
            if old_v is not None and old_v != v:
                rel = 1 if k in relaxed_keys else 0
                conn.execute(
                    "INSERT INTO policy_audit(setting_key, old_value, new_value, relaxed) "
                    "VALUES(?, ?, ?, ?)",
                    (k, old_v, v, rel),
                )
        for p in unblocked:
            conn.execute(
                "INSERT INTO policy_audit(setting_key, old_value, new_value, relaxed) "
                "VALUES(?, 'blocked', 'allowed', 1)",
                (f"unblock_project:{p}",),
            )
        for p in dropped_meta:
            conn.execute(
                "INSERT INTO policy_audit(setting_key, old_value, new_value, relaxed) "
                "VALUES(?, 'meta', 'non_meta', 1)",
                (f"drop_meta_project:{p}",),
            )


def sync_allowed_projects(conn, cfg):
    blocked_set = set(cfg["blocked_projects"])
    with conn:
        conn.execute("UPDATE allowed_projects SET is_meta = 0, is_blocked = 1")
        for p in cfg["projects"]:
            if p in blocked_set:
                continue
            is_meta = 1 if cfg["meta_project"] == p else 0
            conn.execute(
                "INSERT INTO allowed_projects(project, is_meta, is_blocked) VALUES(?, ?, 0) "
                "ON CONFLICT(project) DO UPDATE SET is_meta = excluded.is_meta, is_blocked = 0",
                (p, is_meta),
            )
        for b in cfg["blocked_projects"]:
            conn.execute(
                "INSERT INTO allowed_projects(project, is_meta, is_blocked) VALUES(?, 0, 1) "
                "ON CONFLICT(project) DO UPDATE SET is_meta = 0, is_blocked = 1",
                (b,),
            )


def init_db(base_dir, cfg, old_settings=None, old_blocked=None, old_meta=None):
    base = Path(base_dir)
    try:
        base.mkdir(parents=True, exist_ok=True)
        _chmod_best_effort(base, 0o700)
        runs_dir = base / "runs"
        runs_dir.mkdir(parents=True, exist_ok=True)
        _chmod_best_effort(runs_dir, 0o700)
    except OSError as exc:
        raise WipGateError(f"failed to create workspace directory: {exc}", "IO_ERROR", 1)
    dbp = db_path_for(base)
    conn = open_rw(dbp)
    try:
        if old_settings is None:
            old_settings = _read_existing_settings_map(conn)
        if old_blocked is None:
            if _table_exists(conn, "allowed_projects"):
                old_blocked = {
                    r[0]
                    for r in conn.execute("SELECT project FROM allowed_projects WHERE is_blocked = 1").fetchall()
                }
            else:
                old_blocked = set()
        if old_meta is None:
            if _table_exists(conn, "allowed_projects"):
                old_meta = {
                    r[0]
                    for r in conn.execute("SELECT project FROM allowed_projects WHERE is_meta = 1").fetchall()
                }
            else:
                old_meta = set()
        _migrate_schema(conn)
        sync_settings(conn, cfg, old_settings=old_settings, old_blocked=old_blocked, old_meta=old_meta)
        sync_allowed_projects(conn, cfg)
    except sqlite3.IntegrityError as exc:
        conn.close()
        raise WipGateError(str(exc), "CONSTRAINT_VIOLATION", 2)
    except sqlite3.Error as exc:
        conn.close()
        raise WipGateError(f"database error: {exc}", "DB_ERROR", 1)
    _chmod_best_effort(dbp, 0o600)
    return conn


def now_iso(conn):
    return conn.execute("SELECT strftime('%Y-%m-%dT%H:%M:%fZ','now')").fetchone()[0]


def expire_stale(conn):
    cur = conn.execute(
        "UPDATE hypotheses "
        "SET status = 'expired', "
        "    closed_at = strftime('%Y-%m-%dT%H:%M:%fZ','now'), "
        "    updated_at = strftime('%Y-%m-%dT%H:%M:%fZ','now'), "
        "    close_reason = coalesce(close_reason, 'TTL_EXPIRED') "
        "WHERE (status = 'unresolved' AND ttl_expires_at <= strftime('%Y-%m-%dT%H:%M:%fZ','now')) "
        "   OR (status IN ('open','attacking','spiking') "
        "       AND updated_at <= strftime('%Y-%m-%dT%H:%M:%fZ','now', '-' || COALESCE((SELECT value FROM settings WHERE key='ttl_days'), '14') || ' days'))"
    )
    conn.commit()
    return cur.rowcount


def _check_json_depth(val, depth=0):
    if depth > MAX_JSON_DEPTH:
        raise WipGateError(f"JSON nesting exceeds maximum depth of {MAX_JSON_DEPTH}", "INVALID_INPUT", 2)
    if isinstance(val, dict):
        for v in val.values():
            _check_json_depth(v, depth + 1)
    elif isinstance(val, list):
        for item in val:
            _check_json_depth(item, depth + 1)


def load_json_arg(raw, label):
    trimmed = (raw or "").strip()
    if not trimmed:
        raise WipGateError(f"{label} must not be empty", "INVALID_INPUT", 2)
    if trimmed.startswith("{") or trimmed.startswith("["):
        if len(trimmed.encode("utf-8")) > MAX_JSON_ARG_BYTES:
            raise WipGateError(f"{label} exceeds {MAX_JSON_ARG_BYTES} byte limit", "INVALID_INPUT", 2)
        try:
            val = json.loads(trimmed)
        except (ValueError, RecursionError) as exc:
            raise WipGateError(f"{label} invalid JSON: {exc}", "INVALID_INPUT", 2)
        _check_json_depth(val)
        return val
    p = Path(os.path.expanduser(trimmed))
    if p.is_file():
        data = _read_file_bounded(p, MAX_JSON_ARG_BYTES, label)
        try:
            val = json.loads(data.decode("utf-8"))
        except (UnicodeDecodeError, ValueError, RecursionError) as exc:
            raise WipGateError(f"{label} invalid JSON: {exc}", "INVALID_INPUT", 2)
        _check_json_depth(val)
        return val
    raise WipGateError(f"{label} must be valid JSON or an existing JSON file path", "INVALID_INPUT", 2)


def _norm_blind_key(key):
    out = []
    for ch in str(key):
        if ch in ("_", "-", " ", "\t", "\n", "\r"):
            continue
        o = ord(ch)
        out.append(chr(o + 32) if 65 <= o <= 90 else ch)
    return "".join(out)


def check_no_forbidden_keys(val, path, depth=0):
    if depth > MAX_JSON_DEPTH:
        raise WipGateError(f"blinding firewall violation: JSON depth exceeds {MAX_JSON_DEPTH}", "INVALID_INPUT", 2)
    if isinstance(val, dict):
        for k, v in val.items():
            if _norm_blind_key(k) in FORBIDDEN_BLIND_KEYS_NORM:
                raise WipGateError(
                    f"blinding firewall violation: forbidden field `{k}` at {path}",
                    "INVALID_INPUT",
                    2,
                )
            check_no_forbidden_keys(v, f"{path}.{k}", depth + 1)
    elif isinstance(val, list):
        for idx, item in enumerate(val):
            check_no_forbidden_keys(item, f"{path}[{idx}]", depth + 1)


def _scrub_json_strings(val, depth=0):
    if depth > MAX_JSON_DEPTH:
        raise WipGateError(f"JSON nesting exceeds maximum depth of {MAX_JSON_DEPTH}", "INVALID_INPUT", 2)
    if isinstance(val, str):
        return _clean_text(val)
    if isinstance(val, list):
        return [_scrub_json_strings(x, depth + 1) for x in val]
    if isinstance(val, dict):
        return {k: _scrub_json_strings(v, depth + 1) for k, v in val.items()}
    return val


def _next_hypothesis_id(conn):
    day = conn.execute("SELECT strftime('%Y%m%d','now')").fetchone()[0]
    prefix = f"WG-{day}-"
    row = conn.execute(
        "SELECT COALESCE(MAX(CAST(substr(id, 13) AS INTEGER)), 0) FROM hypotheses WHERE id LIKE ?",
        (prefix + "%",),
    ).fetchone()
    max_seq = int(row[0]) if row and row[0] is not None else 0
    return f"{prefix}{max_seq + 1:03d}"


def _parse_recipe(v):
    if not isinstance(v, dict):
        return None
    rid = v.get("id")
    proj = v.get("project")
    if not isinstance(rid, str) or not isinstance(proj, str):
        return None
    rid = rid.strip()
    proj = proj.strip()
    if not rid or not proj:
        return None
    kws = [x.strip() for x in (v.get("keywords") or []) if isinstance(x, str) and x.strip()] if isinstance(v.get("keywords"), list) else []
    refs = [x.strip() for x in (v.get("source_refs") or []) if isinstance(x, str) and x.strip()] if isinstance(v.get("source_refs"), list) else []
    nov = v.get("novelty")
    novelty = nov if isinstance(nov, int) and not isinstance(nov, bool) else 0
    return {
        "id": rid,
        "project": proj,
        "title": v.get("title").strip() if isinstance(v.get("title"), str) else "",
        "title_sk": v.get("title_sk").strip() if isinstance(v.get("title_sk"), str) else "",
        "summary": v.get("summary").strip() if isinstance(v.get("summary"), str) else "",
        "summary_sk": v.get("summary_sk").strip() if isinstance(v.get("summary_sk"), str) else "",
        "keywords": kws,
        "source_refs": refs,
        "novelty": novelty,
        "spike_30m": v.get("spike_30m").strip() if isinstance(v.get("spike_30m"), str) else "",
        "status": (_ascii_lower(v.get("status").strip()) if isinstance(v.get("status"), str) else "ready"),
    }


def _localized_recipe_field(r, field, lang):
    sk_val = r[f"{field}_sk"]
    en_val = r[field]
    if lang == "sk":
        return sk_val if sk_val else en_val
    return en_val if en_val else sk_val


def _recipe_to_json(r, lang, score=None):
    obj = {
        "id": r["id"],
        "project": r["project"],
        "title": _localized_recipe_field(r, "title", lang),
        "summary": _localized_recipe_field(r, "summary", lang),
        "keywords": r["keywords"],
        "source_refs": r["source_refs"],
        "novelty": r["novelty"],
        "spike_30m": r["spike_30m"],
        "status": r["status"],
    }
    if score is not None:
        obj["match_score"] = score
    return obj


def _load_recipes(base_dir):
    p = recipes_path_for(base_dir)
    if not p.is_file():
        return []
    data = _read_file_bounded(p, MAX_RECIPES_BYTES, "recipes.json")
    try:
        root = json.loads(data.decode("utf-8"))
    except (UnicodeDecodeError, ValueError, RecursionError) as exc:
        raise WipGateError(f"failed to parse recipes.json: {exc}", "INVALID_INPUT", 2)
    if isinstance(root, list):
        arr = root
    elif isinstance(root, dict) and isinstance(root.get("recipes"), list):
        arr = root["recipes"]
    else:
        raise WipGateError('recipes.json must be an array or {"recipes":[...]}', "INVALID_INPUT", 2)
    out = []
    for item in arr:
        parsed = _parse_recipe(item)
        if parsed is not None:
            out.append(parsed)
    return out


def _load_dismissed_ids(conn):
    if conn is None or not _table_exists(conn, "dismissed_recipes"):
        return set()
    rows = conn.execute("SELECT recipe_id FROM dismissed_recipes").fetchall()
    return {r[0] for r in rows}


def _score_recipe(r, q_tokens):
    if not q_tokens:
        return 0
    kw_tokens = set()
    for kw in r["keywords"]:
        kw_tokens.update(tokenize(kw))
    text_tokens = set()
    text_tokens.update(tokenize(r["title"]))
    text_tokens.update(tokenize(r["title_sk"]))
    text_tokens.update(tokenize(r["summary"]))
    text_tokens.update(tokenize(r["summary_sk"]))
    score = 0
    for tok in q_tokens:
        if tok in kw_tokens:
            score += 2
        elif tok in text_tokens:
            score += 1
    return score


def _recipe_tokens(r):
    toks = set()
    for kw in r["keywords"]:
        toks.update(tokenize(kw))
    toks.update(tokenize(r["title"]))
    toks.update(tokenize(r["title_sk"]))
    toks.update(tokenize(r["summary"]))
    toks.update(tokenize(r["summary_sk"]))
    return toks


def _select_recipes_kdpp(recipes, dismissed, projects, query, min_score, limit):
    if limit <= 0 or not recipes:
        return []
    q_tokens = tokenize(query) if query else set()
    has_query = bool(q_tokens)
    if projects is None:
        proj_set = None
    elif isinstance(projects, str):
        ps = _ascii_lower(projects.strip())
        proj_set = {ps} if ps else set()
    else:
        proj_set = {_ascii_lower(p.strip()) for p in projects if p and p.strip()}
    use_proj = proj_set is None or len(proj_set) != 1
    cands = []
    for r in recipes:
        if r["status"] != "ready" or r["id"] in dismissed:
            continue
        if proj_set is not None and _ascii_lower(r["project"]) not in proj_set:
            continue
        sc = _score_recipe(r, q_tokens) if has_query else 0
        if has_query and sc < min_score:
            continue
        cands.append((r, sc))
    if not cands:
        return []
    cands.sort(key=lambda pair: (-pair[1], -pair[0]["novelty"], pair[0]["id"]))
    n = len(cands)
    k = min(limit, n)
    max_score = max(1, max(sc for _, sc in cands))
    qs = []
    txt_sets = []
    ref_sets = []
    ref_keys = []
    proj_keys = []
    norm2s = []
    for r, sc in cands:
        norm_sc = (sc / max_score) if has_query else 0.0
        qs.append(math.exp(2.5 * norm_sc + 0.5 * (r["novelty"] / 10.0)))
        ts = _recipe_tokens(r)
        txt_sets.append(ts)
        rs = {sr.strip().lower() for sr in r["source_refs"] if sr.strip()}
        ref_sets.append(rs)
        ref_keys.append(tuple(sorted(rs)))
        pk = r["project"].strip().lower() if use_proj else ""
        proj_keys.append(pk)
        n2 = (0.60 if ts else 0.0) + (0.25 if rs else 0.0) + (0.15 if pk else 0.0)
        norm2s.append(n2)

    d2 = [q * q for q in qs]
    c_stride = k - 1 if k > 1 else 0
    c_mat = [0.0] * (n * c_stride)
    used = [False] * n
    selected = []
    chosen_refs = set()

    for t in range(k):
        eligible = [i for i in range(n) if not used[i] and d2[i] > 1e-12]
        if not eligible:
            break
        pool = eligible
        if limit <= 3 and t >= 1:
            non_dup = [i for i in eligible if not ref_keys[i] or ref_keys[i] not in chosen_refs]
            if non_dup:
                pool = non_dup
        max_d2 = max(d2[i] for i in pool)
        best = pool[0]
        for i in pool:
            if d2[i] >= max_d2 - 1e-12:
                best = i
                break
        selected.append(best)
        used[best] = True
        if limit <= 3 and ref_keys[best]:
            chosen_refs.add(ref_keys[best])
        if t + 1 == k:
            break
        norm = math.sqrt(d2[best])
        best_off = best * c_stride
        q_best = qs[best]
        nb2 = norm2s[best]
        tb = txt_sets[best]
        rb = ref_sets[best]
        pb = proj_keys[best]
        for i in range(n):
            if used[i]:
                continue
            ni2 = norm2s[i]
            if nb2 <= 0.0 or ni2 <= 0.0:
                sim = 0.0
            else:
                raw = 0.0
                ti = txt_sets[i]
                if tb and ti:
                    ov = len(tb & ti)
                    if ov > 0:
                        raw += 0.60 * ov / math.sqrt(len(tb) * len(ti))
                ri = ref_sets[i]
                if rb and ri:
                    ov = len(rb & ri)
                    if ov > 0:
                        raw += 0.25 * ov / math.sqrt(len(rb) * len(ri))
                if use_proj and pb and pb == proj_keys[i]:
                    raw += 0.15
                sim = raw / math.sqrt(nb2 * ni2)
                if sim > 1.0:
                    sim = 1.0
            l_ji = q_best * qs[i] * sim
            i_off = i * c_stride
            dot_c = 0.0
            for s in range(t):
                dot_c += c_mat[best_off + s] * c_mat[i_off + s]
            e_i = (l_ji - dot_c) / norm
            c_mat[i_off + t] = e_i
            nv = d2[i] - e_i * e_i
            d2[i] = nv if nv > 0.0 else 0.0

    if limit > 3 and len(selected) < k:
        for i in range(n):
            if not used[i]:
                selected.append(i)
                used[i] = True
                if len(selected) == k:
                    break

    return [(cands[i][0], cands[i][1]) for i in selected]


def _match_recipes(base_dir, conn, projects, query, min_score, limit):
    all_recipes = _load_recipes(base_dir)
    dismissed = _load_dismissed_ids(conn)
    return _select_recipes_kdpp(all_recipes, dismissed, projects, query, min_score, limit)


def _dismiss_recipe(base_dir, conn, recipe_id):
    rid = (recipe_id or "").strip()
    if not rid:
        raise WipGateError("recipe id must not be empty", "INVALID_INPUT", 2)
    if conn is not None:
        with conn:
            conn.execute(
                "INSERT OR REPLACE INTO dismissed_recipes(recipe_id, dismissed_at) "
                "VALUES(?, strftime('%Y-%m-%dT%H:%M:%fZ','now'))",
                (rid,),
            )
    p = recipes_path_for(base_dir)
    updated_file = False
    if p.is_file():
        data = _read_file_bounded(p, MAX_RECIPES_BYTES, "recipes.json")
        try:
            root = json.loads(data.decode("utf-8"))
        except (UnicodeDecodeError, ValueError, RecursionError) as exc:
            raise WipGateError(f"failed to read recipes.json: {exc}", "IO_ERROR", 1)
        arr = root if isinstance(root, list) else (root.get("recipes") if isinstance(root, dict) and isinstance(root.get("recipes"), list) else None)
        if arr is not None:
            for item in arr:
                if isinstance(item, dict) and item.get("id") == rid:
                    item["status"] = "dismissed"
                    updated_file = True
            if updated_file:
                tmp = Path(base_dir) / f".recipes.json.tmp.{os.getpid()}"
                try:
                    tmp.write_text(json.dumps(root, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
                    _chmod_best_effort(tmp, 0o600)
                    os.replace(tmp, p)
                except OSError as exc:
                    raise WipGateError(f"failed to update recipes.json: {exc}", "IO_ERROR", 1)
    return updated_file


def op_init(base_dir, cfg_override=None, allow_policy_relax=False):
    base = Path(base_dir)
    if cfg_override is not None:
        data = _read_file_bounded(Path(cfg_override), MAX_CONFIG_BYTES, "config file")
        try:
            raw = json.loads(data.decode("utf-8"))
        except (UnicodeDecodeError, ValueError, RecursionError) as exc:
            raise WipGateError(f"failed to parse config file: {exc}", "INVALID_INPUT", 2)
        cfg = parse_config_dict(raw)
        should_write_cfg = True
    elif config_path_for(base).is_file():
        cfg = load_config(base)
        should_write_cfg = False
    else:
        cfg = default_config()
        should_write_cfg = True
    dbp = db_path_for(base)
    old_settings = None
    old_blocked = None
    old_meta = None
    if dbp.is_file():
        ro = open_ro(dbp)
        try:
            old_settings = _read_existing_settings_map(ro)
            if _table_exists(ro, "allowed_projects"):
                old_blocked = {
                    r[0]
                    for r in ro.execute("SELECT project FROM allowed_projects WHERE is_blocked = 1").fetchall()
                }
                old_meta = {
                    r[0]
                    for r in ro.execute("SELECT project FROM allowed_projects WHERE is_meta = 1").fetchall()
                }
            else:
                old_blocked = set()
                old_meta = set()
        except sqlite3.Error as exc:
            raise WipGateError(f"database error: {exc}", "DB_ERROR", 1)
        finally:
            ro.close()
        reasons, _, _, _ = _check_policy_relaxation(old_settings, old_blocked, old_meta, cfg)
        if reasons and not allow_policy_relax:
            raise WipGateError(
                "POLICY_RELAXATION_BLOCKED: " + "; ".join(reasons) + " (pass --allow-policy-relax to confirm)",
                "CONSTRAINT_VIOLATION",
                2,
            )
    try:
        base.mkdir(parents=True, exist_ok=True)
        _chmod_best_effort(base, 0o700)
        runs_dir = base / "runs"
        runs_dir.mkdir(parents=True, exist_ok=True)
        _chmod_best_effort(runs_dir, 0o700)
    except OSError as exc:
        raise WipGateError(f"failed to create directories: {exc}", "IO_ERROR", 1)
    if should_write_cfg:
        save_config(base, cfg)
    conn = init_db(base, cfg, old_settings=old_settings, old_blocked=old_blocked, old_meta=old_meta)
    conn.close()
    return {
        "ok": True,
        "dir": str(base),
        "db_path": str(db_path_for(base)),
        "config_path": str(config_path_for(base)),
        "projects": cfg["projects"],
        "meta_project": cfg["meta_project"],
        "blocked_projects": cfg["blocked_projects"],
    }


def _compute_config_drift(cfg, db_s):
    drift = []
    for k in sorted(SETTINGS_KEYS):
        if cfg[k] != db_s[k]:
            drift.append(k)
    return drift


def op_status(base_dir):
    dbp = require_db(base_dir)
    cfg = load_config(base_dir)
    conn = open_rw(dbp)
    try:
        try:
            db_s = load_db_settings(conn, cfg)
            drift_keys = _compute_config_drift(cfg, db_s)
            if _table_exists(conn, "policy_audit"):
                policy_relaxations = int(
                    conn.execute("SELECT COUNT(*) FROM policy_audit WHERE relaxed = 1").fetchone()[0]
                )
            else:
                policy_relaxations = 0
            if db_s["require_independent_verifier"]:
                ver_filter = (
                    "AND sr.verifier_mode IN ('independent','external_benchmark') "
                    f"AND length({_sql_norm('h.author_model')}) > 0 "
                    f"AND length({_sql_norm('sr.verifier_model')}) > 0 "
                    f"AND {_sql_norm('sr.verifier_model')} <> {_sql_norm('h.author_model')}"
                )
            else:
                ver_filter = ""
            expired_now = expire_stale(conn)
            rows = conn.execute(
                "SELECT h.id, h.target_project, h.title, h.status, h.updated_at, "
                "       ROUND(julianday('now') - julianday(h.updated_at), 2) AS age_days, "
                "       CASE "
                "         WHEN h.status = 'unresolved' AND h.ttl_expires_at IS NOT NULL "
                "           THEN MAX(0.0, ROUND(julianday(h.ttl_expires_at) - julianday('now'), 2)) "
                "         ELSE MAX(0.0, ROUND(? - (julianday('now') - julianday(h.updated_at)), 2)) "
                "       END AS ttl_left, "
                "       EXISTS("
                "         SELECT 1 FROM spike_runs sr "
                "          WHERE sr.hypothesis_id = h.id "
                "            AND sr.ratchet_verdict = 'PASS' "
                "            AND sr.safety_floor_ok = 1 "
                "            AND length(sr.artifact_sha256) = 64 "
                "            AND sr.artifact_sha256 NOT GLOB '*[^0-9a-fA-F]*' "
                f"           {ver_filter} "
                "            AND NOT EXISTS(SELECT 1 FROM attack_reviews ar2 WHERE ar2.hypothesis_id = h.id AND ar2.verdict = 'KILL')"
                "       ) AS has_pass, "
                "       EXISTS(SELECT 1 FROM spike_runs sr WHERE sr.hypothesis_id = h.id) AS has_spike, "
                "       EXISTS(SELECT 1 FROM attack_reviews ar WHERE ar.hypothesis_id = h.id AND ar.verdict = 'KILL') AS has_kill "
                "  FROM hypotheses h "
                " WHERE h.status IN ('open','attacking','spiking','unresolved') "
                " ORDER BY h.created_at ASC",
                (float(db_s["ttl_days"]),),
            ).fetchall()
            active = []
            for r in rows:
                age_days = float(r["age_days"])
                has_pass = bool(r["has_pass"])
                has_spike = bool(r["has_spike"])
                has_kill = bool(r["has_kill"])
                active.append({
                    "id": r["id"],
                    "target_project": r["target_project"],
                    "title": r["title"],
                    "status": r["status"],
                    "age_days": age_days,
                    "stale_warn": age_days >= float(db_s["stale_warn_days"]),
                    "ttl_days_left": float(r["ttl_left"]),
                    "has_ratchet_pass": has_pass,
                    "ready_for_verdict": has_pass or has_spike or has_kill,
                    "updated_at": r["updated_at"],
                })
            counts = {}
            for r in conn.execute("SELECT status, COUNT(*) FROM hypotheses GROUP BY status ORDER BY status").fetchall():
                counts[r[0]] = int(r[1])
        except sqlite3.Error as exc:
            raise WipGateError(f"database error: {exc}", "DB_ERROR", 1)
    finally:
        conn.close()
    open_count = len(active)
    return {
        "ok": True,
        "open_count": open_count,
        "wip_cap": db_s["wip_cap"],
        "ttl_days": db_s["ttl_days"],
        "stale_warn_days": db_s["stale_warn_days"],
        "require_independent_verifier": db_s["require_independent_verifier"],
        "wip_full": open_count >= db_s["wip_cap"],
        "expired_now": expired_now,
        "config_drift": len(drift_keys) > 0,
        "config_drift_keys": drift_keys,
        "policy_relaxations": policy_relaxations,
        "active": active,
        "counts": counts,
    }


def _require_allowed_project(conn, proj):
    row = conn.execute(
        "SELECT 1 FROM allowed_projects WHERE project = ? AND is_blocked = 0",
        (proj,),
    ).fetchone()
    if row is None:
        raise WipGateError(f"BLOCKED_OR_UNKNOWN_PROJECT: {proj}", "CONSTRAINT_VIOLATION", 2)


def _run_git_bounded(args, timeout_sec=10.0, max_stdout=MAX_GIT_STDOUT):
    try:
        proc = subprocess.Popen(
            args,
            shell=False,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
    except OSError as exc:
        raise WipGateError(f"failed to execute git: {exc}", "IO_ERROR", 1)
    out_chunks = []
    out_len = 0
    err_chunks = []
    err_len = 0
    max_err = 64 * 1024
    deadline = time.monotonic() + timeout_sec
    truncated = False
    timed_out = False
    try:
        fds = {}
        if proc.stdout is not None:
            fds[proc.stdout.fileno()] = "out"
        if proc.stderr is not None:
            fds[proc.stderr.fileno()] = "err"
        while fds:
            rem = deadline - time.monotonic()
            if rem <= 0:
                timed_out = True
                proc.kill()
                break
            try:
                ready, _, _ = select.select(list(fds.keys()), [], [], min(0.1, rem))
            except (OSError, ValueError):
                break
            for fd in ready:
                try:
                    chunk = os.read(fd, 65536)
                except OSError:
                    chunk = b""
                if not chunk:
                    del fds[fd]
                    continue
                if fds[fd] == "out":
                    if out_len < max_stdout:
                        take = max_stdout - out_len
                        out_chunks.append(chunk[:take])
                        out_len += min(len(chunk), take)
                        if len(chunk) > take:
                            truncated = True
                            proc.kill()
                            fds.clear()
                            break
                    else:
                        truncated = True
                        proc.kill()
                        fds.clear()
                        break
                else:
                    if err_len < max_err:
                        take = max_err - err_len
                        err_chunks.append(chunk[:take])
                        err_len += min(len(chunk), take)
        rem = max(0.1, deadline - time.monotonic())
        try:
            rc = proc.wait(timeout=rem)
        except subprocess.TimeoutExpired:
            timed_out = True
            proc.kill()
            rc = proc.wait(timeout=2.0)
    finally:
        if proc.stdout is not None:
            proc.stdout.close()
        if proc.stderr is not None:
            proc.stderr.close()
    if timed_out:
        raise WipGateError("git command timed out", "IO_ERROR", 1)
    return rc, b"".join(out_chunks), b"".join(err_chunks), truncated


def _pick_git_reason(subject, body):
    fallback = ""
    for raw_line in (body or "").splitlines():
        line = sanitize_text(raw_line).strip()
        if not line:
            continue
        if not fallback:
            fallback = line
        low = _ascii_lower(line)
        if (
            not low.startswith("this reverts commit ")
            and not low.startswith("signed-off-by:")
            and not low.startswith("co-authored-by:")
        ):
            return single_line_trunc(scrub_secrets(line), 220)
    if fallback:
        return single_line_trunc(scrub_secrets(fallback), 220)
    return single_line_trunc(_clean_text(subject), 220)


def _parse_git_log_z_records(raw_out):
    parts = raw_out.split("\x00")
    out = []
    i = 0
    plen = len(parts)
    while i + 2 < plen:
        if not parts[i]:
            i += 1
            continue
        sha = parts[i].strip()
        subject = parts[i + 1].strip()
        body = parts[i + 2].strip()
        i += 3
        files = []
        seen_files = set()
        first_file = True
        while i < plen and parts[i]:
            fp = parts[i]
            if first_file:
                if fp.startswith("\n"):
                    fp = fp[1:]
                first_file = False
            norm = normalize_repo_rel_path(fp)
            if norm and len(files) < 10 and norm not in seen_files:
                seen_files.add(norm)
                files.append(norm)
            i += 1
        if i < plen and not parts[i]:
            i += 1
        if sha and subject and COMMIT_SHA_RE.fullmatch(sha):
            out.append((sha, subject, body, files))
    return out


def _load_project_clusters(conn, proj):
    cols = _table_columns(conn, "seeded_dead_ends")
    if "simhash" in cols and "cluster_id" in cols:
        rows = conn.execute(
            "SELECT id, title, simhash, cluster_id FROM seeded_dead_ends WHERE project = ? ORDER BY id ASC",
            (proj,),
        ).fetchall()
    else:
        rows = conn.execute(
            "SELECT id, title, '' AS simhash, '' AS cluster_id FROM seeded_dead_ends WHERE project = ? ORDER BY id ASC",
            (proj,),
        ).fetchall()
    known = []
    for r in rows:
        sid = r["id"]
        title = r["title"]
        sh_hex = (r["simhash"] or "").strip()
        if len(sh_hex) == 16:
            try:
                sh = int(sh_hex, 16)
            except ValueError:
                sh = compute_title_simhash(title)
        else:
            sh = compute_title_simhash(title)
        cid = (r["cluster_id"] or "").strip() or sid
        known.append((sid, sh, cid))
    return known


def _assign_cluster(known, self_id, sh):
    best = None
    for eid, esh, ecid in known:
        dist = hamming_distance(sh, esh)
        if dist <= 10:
            cand = (dist, ecid, eid)
            if best is None or cand < best:
                best = cand
    return best[1] if best is not None else self_id


def op_seed_git(base_dir, project, repo_raw, limit=100):
    dbp = require_db(base_dir)
    proj = _validate_project_name(project, "--project")
    lim = max(1, min(2000, int(limit)))
    repo_path = Path(os.path.expanduser((repo_raw or "").strip()))
    if not repo_path.exists():
        raise WipGateError(f"repo path {repo_path} invalid", "INVALID_INPUT", 2)
    canon_repo = repo_path.resolve()
    conn = open_rw(dbp)
    try:
        try:
            _require_allowed_project(conn, proj)
        except sqlite3.Error as exc:
            raise WipGateError(f"database error: {exc}", "DB_ERROR", 1)
    finally:
        conn.close()
    rc, out_bytes, err_bytes, truncated = _run_git_bounded(
        [
            "git",
            "-c",
            "core.fsmonitor=false",
            "-C",
            str(canon_repo),
            "log",
            "-z",
            "--name-only",
            "-n",
            str(lim),
            "--pretty=format:%H%x00%s%x00%b%x00",
        ],
        timeout_sec=10.0,
        max_stdout=MAX_GIT_STDOUT,
    )
    if truncated:
        last_nul = out_bytes.rfind(b"\x00")
        out_bytes = out_bytes[:last_nul] if last_nul >= 0 else b""
    elif rc != 0:
        err_s = err_bytes.decode("utf-8", errors="replace").strip()
        raise WipGateError(f"git log failed: {err_s}", "INVALID_INPUT", 2)
    raw_out = out_bytes.decode("utf-8", errors="replace")
    scanned = 0
    matched = 0
    inserted = 0
    items = []
    conn = open_rw(dbp)
    try:
        conn.execute("BEGIN IMMEDIATE")
        _require_allowed_project(conn, proj)
        now = now_iso(conn)
        if _table_exists(conn, "repo_project_map"):
            conn.execute(
                "INSERT INTO repo_project_map(repo_path, project, updated_at) "
                "VALUES(?, ?, ?) "
                "ON CONFLICT(repo_path) DO UPDATE SET project = excluded.project, updated_at = excluded.updated_at",
                (str(canon_repo), proj, now),
            )
        known_clusters = _load_project_clusters(conn, proj)
        for sha, subject, body, files in _parse_git_log_z_records(raw_out):
            scanned += 1
            hay = _ascii_lower(sanitize_text(f"{subject}\n{body}"))
            if not _has_word_signal(hay, GIT_SIGNALS):
                continue
            matched += 1
            sid = "SDE-" + sha256_hex(f"{proj}|git_revert|{sha}")[:12]
            title = single_line_trunc(_clean_text(subject), 160)
            reason = _pick_git_reason(subject, body)
            keywords = extract_keywords(title, 12)
            sh = compute_title_simhash(title)
            sh_hex = f"{sh:016x}"
            cluster_id = _assign_cluster(known_clusters, sid, sh)
            cur = conn.execute(
                "INSERT OR IGNORE INTO seeded_dead_ends("
                "  id, project, source_kind, source_ref, title, reason, keywords_json, files_json, simhash, cluster_id, created_at"
                ") VALUES(?, ?, 'git_revert', ?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    sid,
                    proj,
                    sha,
                    title,
                    reason,
                    json.dumps(keywords, ensure_ascii=False, separators=(",", ":")),
                    json.dumps(files, ensure_ascii=False, separators=(",", ":")),
                    sh_hex,
                    cluster_id,
                    now,
                ),
            )
            if cur.rowcount > 0:
                inserted += 1
                known_clusters.append((sid, sh, cluster_id))
            items.append({
                "id": sid,
                "source_ref": sha,
                "title": title,
                "reason": reason,
                "keywords": keywords,
                "files": files,
            })
        conn.commit()
    except WipGateError:
        conn.rollback()
        raise
    except sqlite3.IntegrityError as exc:
        conn.rollback()
        raise WipGateError(str(exc), "CONSTRAINT_VIOLATION", 2)
    except sqlite3.Error as exc:
        conn.rollback()
        raise WipGateError(f"database error: {exc}", "DB_ERROR", 1)
    finally:
        conn.close()
    return {
        "ok": True,
        "project": proj,
        "source_kind": "git_revert",
        "scanned": scanned,
        "matched": matched,
        "inserted": inserted,
        "skipped_existing": max(0, matched - inserted),
        "items": items,
    }


def _collect_md_files(root, cur, out, cap, depth=0):
    if len(out) >= cap or depth > MAX_MD_DEPTH:
        return
    try:
        entries = sorted(cur.iterdir(), key=lambda p: str(p))
    except OSError as exc:
        raise WipGateError(f"failed to read directory {cur}: {exc}", "IO_ERROR", 1)
    for path in entries:
        if len(out) >= cap:
            break
        if path.is_symlink():
            continue
        if path.is_dir():
            if path.name in SKIP_DIRS:
                continue
            _collect_md_files(root, path, out, cap, depth + 1)
        elif path.is_file():
            if _ascii_lower(path.suffix) == ".md":
                rel = path.relative_to(root).as_posix()
                out.append((rel, path))


def _split_frontmatter(text):
    fm, body = _parse_frontmatter(text)
    if fm is None:
        return False, False, body
    is_dead_end = False
    is_wipgate = False
    for line in fm.splitlines():
        if ":" in line:
            k, v = line.split(":", 1)
            kl = _ascii_lower(k.strip())
            clean = _ascii_lower(v.strip().strip("\"'"))
            if kl == "status" and clean == "dead_end":
                is_dead_end = True
            elif kl == "generated_by" and clean == "wipgate":
                is_wipgate = True
    return is_dead_end, is_wipgate, body


def _extract_md_title(body, rel):
    for line in body.splitlines():
        t = sanitize_text(line).strip()
        if t.startswith("# "):
            clean = t[2:].strip()
            if clean:
                return single_line_trunc(scrub_secrets(clean), 160)
    stem = Path(rel).stem or rel
    return single_line_trunc(_clean_text(stem), 160)


def _extract_md_reason(body, title):
    first_body = ""
    for raw in body.splitlines():
        t = sanitize_text(raw).strip()
        if not t or t.startswith("#") or t == "---":
            continue
        cleaned = t.lstrip("-* ").replace("**", "")
        low = _ascii_lower(cleaned)
        if not first_body and cleaned:
            first_body = cleaned
        if (
            "dead-end" in low
            or "dead end" in low
            or "postmortem" in low
            or "wontfix" in low
            or "never_when" in low
            or "reason:" in low
        ):
            return single_line_trunc(scrub_secrets(cleaned), 220)
    if first_body:
        return single_line_trunc(scrub_secrets(first_body), 220)
    return single_line_trunc(title, 220)


def op_seed_markdown(base_dir, project, md_dir_raw, limit=500):
    dbp = require_db(base_dir)
    proj = _validate_project_name(project, "--project")
    cap = max(1, min(500, int(limit)))
    md_dir = Path(os.path.expanduser((md_dir_raw or "").strip()))
    if not md_dir.exists():
        raise WipGateError(f"scan dir {md_dir} invalid", "INVALID_INPUT", 2)
    canon_dir = md_dir.resolve()
    if not canon_dir.is_dir():
        raise WipGateError(f"scan path {canon_dir} is not a directory", "INVALID_INPUT", 2)
    files = []
    _collect_md_files(canon_dir, canon_dir, files, cap, 0)
    files.sort(key=lambda pair: pair[0])
    scanned = 0
    matched = 0
    inserted = 0
    items = []
    conn = open_rw(dbp)
    try:
        conn.execute("BEGIN IMMEDIATE")
        _require_allowed_project(conn, proj)
        now = now_iso(conn)
        known_clusters = _load_project_clusters(conn, proj)
        for rel, full in files:
            try:
                st = os.stat(full)
                if not stat.S_ISREG(st.st_mode) or st.st_size > MAX_MD_BYTES:
                    continue
                with open(full, "rb") as fh:
                    raw_b = fh.read(MAX_MD_BYTES + 1)
                if len(raw_b) > MAX_MD_BYTES:
                    continue
                text = raw_b.decode("utf-8", errors="replace")
            except OSError:
                continue
            scanned += 1
            fm_dead_end, is_wipgate, body = _split_frontmatter(text)
            if is_wipgate:
                continue
            low = _ascii_lower(sanitize_text(body))
            if not fm_dead_end and not _has_word_signal(low, MD_SIGNALS):
                continue
            matched += 1
            sid = "SDE-" + sha256_hex(f"{proj}|markdown|{rel}")[:12]
            title = _extract_md_title(body, rel)
            reason = _extract_md_reason(body, title)
            keywords = extract_keywords(title, 12)
            sh = compute_title_simhash(title)
            sh_hex = f"{sh:016x}"
            cluster_id = _assign_cluster(known_clusters, sid, sh)
            cur = conn.execute(
                "INSERT OR IGNORE INTO seeded_dead_ends("
                "  id, project, source_kind, source_ref, title, reason, keywords_json, files_json, simhash, cluster_id, created_at"
                ") VALUES(?, ?, 'markdown', ?, ?, ?, ?, '[]', ?, ?, ?)",
                (
                    sid,
                    proj,
                    rel,
                    title,
                    reason,
                    json.dumps(keywords, ensure_ascii=False, separators=(",", ":")),
                    sh_hex,
                    cluster_id,
                    now,
                ),
            )
            if cur.rowcount > 0:
                inserted += 1
                known_clusters.append((sid, sh, cluster_id))
            items.append({
                "id": sid,
                "source_ref": rel,
                "title": title,
                "reason": reason,
                "keywords": keywords,
            })
        conn.commit()
    except WipGateError:
        conn.rollback()
        raise
    except sqlite3.IntegrityError as exc:
        conn.rollback()
        raise WipGateError(str(exc), "CONSTRAINT_VIOLATION", 2)
    except sqlite3.Error as exc:
        conn.rollback()
        raise WipGateError(f"database error: {exc}", "DB_ERROR", 1)
    finally:
        conn.close()
    return {
        "ok": True,
        "project": proj,
        "source_kind": "markdown",
        "scanned": scanned,
        "matched": matched,
        "inserted": inserted,
        "skipped_existing": max(0, matched - inserted),
        "items": items,
    }


def _check_premise_file_anti_loop(conn, file_text, sref, chash, allowed_parent_id=None):
    allowed_low = _ascii_lower(allowed_parent_id) if allowed_parent_id else None
    fm, _ = _parse_frontmatter(file_text)
    fm_gen_by = ""
    fm_origin_id = ""
    if fm is not None:
        for line in fm.splitlines():
            if ":" in line:
                k, v = line.split(":", 1)
                kl = _ascii_lower(k.strip())
                clean_v = _ascii_lower(v.strip().strip("\"'"))
                if kl == "generated_by":
                    fm_gen_by = clean_v
                elif kl == "origin_hypothesis_id":
                    fm_origin_id = clean_v
    low_text = _ascii_lower(file_text)
    body_sha = _card_body_sha256(file_text)
    norm_doc = " ".join(low_text.split())
    promo_rows = conn.execute(
        "SELECT p.hypothesis_id, p.target_file_path, p.card_sha256, p.body_sha256, h.mechanism "
        "  FROM promotions p "
        "  JOIN hypotheses h ON h.id = p.hypothesis_id"
    ).fetchall()
    matched_allowed_parent = False
    for pr in promo_rows:
        phid = _ascii_lower(pr["hypothesis_id"] or "")
        is_allowed_parent = bool(allowed_low and phid == allowed_low)
        path_hit = bool(sref and pr["target_file_path"] == sref)
        hash_hit = bool(len(chash) == 64 and _ascii_lower(pr["card_sha256"] or "") == chash)
        bhash_hit = bool(body_sha and len(pr["body_sha256"] or "") == 64 and _ascii_lower(pr["body_sha256"]) == body_sha)
        id_hit = bool(phid and phid in norm_doc)
        mech_hit = False
        mech_raw = pr["mechanism"] or ""
        for cand in (mech_raw, _clean_text(mech_raw)):
            mech_norm = " ".join(_ascii_lower(cand).split())
            if len(mech_norm) >= 10 and mech_norm in norm_doc:
                mech_hit = True
                break
        if path_hit or hash_hit or bhash_hit or id_hit or mech_hit:
            if is_allowed_parent:
                matched_allowed_parent = True
            else:
                raise WipGateError("AUTOCATALYTIC_LOOP_BLOCKED", "CONSTRAINT_VIOLATION", 2)
    has_wg_marker = (
        fm_gen_by == "wipgate"
        or fm_origin_id.startswith("wg-")
        or "- **hypothesis id:** `wg-" in low_text
    )
    if has_wg_marker:
        if allowed_low is None:
            raise WipGateError("AUTOCATALYTIC_LOOP_BLOCKED", "CONSTRAINT_VIOLATION", 2)
        if fm_origin_id and fm_origin_id != allowed_low:
            raise WipGateError("AUTOCATALYTIC_LOOP_BLOCKED", "CONSTRAINT_VIOLATION", 2)
        for found_id in re.findall(r"wg-\d{8}-\d{3,}", low_text):
            if found_id != allowed_low:
                raise WipGateError("AUTOCATALYTIC_LOOP_BLOCKED", "CONSTRAINT_VIOLATION", 2)
        if not (matched_allowed_parent or fm_origin_id == allowed_low):
            raise WipGateError("AUTOCATALYTIC_LOOP_BLOCKED", "CONSTRAINT_VIOLATION", 2)


def op_new(base_dir, project, title, mechanism, origin="product_pull", parent=None, author_model="", premises_json=None):
    dbp = require_db(base_dir)
    cfg = load_config(base_dir)
    proj = _validate_project_name(project, "--project")
    clean_title = _clean_text((title or "").strip()).strip()
    clean_mech = _clean_text((mechanism or "").strip()).strip()
    clean_author = _validate_model_name(author_model, "--author-model", allow_empty=True)
    orig = (origin or "product_pull").strip()
    if orig not in VALID_ORIGINS:
        raise WipGateError("origin must be product_pull, cross_collision, anti_memory, or resurrection", "INVALID_INPUT", 2)
    parent_clean = parent.strip() if isinstance(parent, str) and parent.strip() else None
    premises_arr = None
    if premises_json is not None:
        v = load_json_arg(premises_json, "--premises-json")
        if not isinstance(v, list):
            raise WipGateError("--premises-json must be a JSON array", "INVALID_INPUT", 2)
        premises_arr = v
    conn = open_rw(dbp)
    try:
        try:
            conn.execute("BEGIN IMMEDIATE")
            hyp_id = _next_hypothesis_id(conn)
            now = now_iso(conn)
            conn.execute(
                "INSERT INTO hypotheses("
                "  id, target_project, origin_mode, origin_parent_id, author_model, title, mechanism, status, "
                "  scope, created_at, updated_at"
                ") VALUES(?, ?, ?, ?, ?, ?, ?, 'open', ?, ?, ?)",
                (hyp_id, proj, orig, parent_clean, clean_author, clean_title, clean_mech, proj, now, now),
            )
            premises_inserted = 0
            if premises_arr is not None:
                meta_row = conn.execute(
                    "SELECT is_meta FROM allowed_projects WHERE project = ?",
                    (proj,),
                ).fetchone()
                is_meta_target = bool(meta_row and meta_row["is_meta"] == 1) or (cfg["meta_project"] == proj)
                for item in premises_arr:
                    if not isinstance(item, dict):
                        raise WipGateError("each premise must be a JSON object", "INVALID_INPUT", 2)
                    gen_by = item.get("generated_by")
                    sref_raw = item.get("source_ref")
                    if not isinstance(sref_raw, str) or not sref_raw.strip():
                        raise WipGateError("premise requires non-empty source_ref", "INVALID_INPUT", 2)
                    sref = sref_raw.strip()
                    chash_raw = item.get("content_hash")
                    if chash_raw is None:
                        chash = ""
                    elif isinstance(chash_raw, str):
                        chash = _ascii_lower(chash_raw.strip())
                        if chash and not is_valid_sha256(chash):
                            raise WipGateError("premise content_hash must be 64 hex chars", "INVALID_INPUT", 2)
                    else:
                        raise WipGateError("premise content_hash must be string", "INVALID_INPUT", 2)
                    sproj_raw = item.get("source_project")
                    sproj = sproj_raw.strip() if isinstance(sproj_raw, str) else ""
                    role = item.get("role").strip() if isinstance(item.get("role"), str) else "donor"
                    if role not in VALID_PREMISE_ROLES:
                        raise WipGateError(f"invalid premise role `{role}`", "INVALID_INPUT", 2)
                    allowed_parent = parent_clean if orig == "resurrection" else None
                    p_ref = Path(os.path.expanduser(sref))
                    if p_ref.is_file():
                        canon_ref = p_ref.resolve()
                        sref = str(canon_ref)
                        file_bytes = _read_file_bounded(canon_ref, MAX_PREMISE_BYTES, "premise file")
                        chash = sha256_hex(file_bytes)
                        if role in ("donor", "target"):
                            file_text = file_bytes.decode("utf-8", errors="replace")
                            _check_premise_file_anti_loop(conn, file_text, sref, chash, allowed_parent_id=allowed_parent)
                    if isinstance(gen_by, str) and _ascii_lower(gen_by.strip()) == "wipgate":
                        if allowed_parent is None:
                            raise WipGateError("AUTOCATALYTIC_LOOP_BLOCKED", "CONSTRAINT_VIOLATION", 2)
                        parent_hit = conn.execute(
                            "SELECT 1 FROM promotions p "
                            " WHERE p.hypothesis_id = ? "
                            "   AND (p.target_file_path = ? OR (length(?) = 64 AND lower(p.card_sha256) = ?)) "
                            " LIMIT 1",
                            (allowed_parent, sref, chash, chash),
                        ).fetchone()
                        if parent_hit is None:
                            raise WipGateError("AUTOCATALYTIC_LOOP_BLOCKED", "CONSTRAINT_VIOLATION", 2)
                    if is_meta_target and _ascii_lower(sproj) == _ascii_lower(proj) and orig != "product_pull" and role in ("donor", "target"):
                        raise WipGateError("AUTOCATALYTIC_LOOP_BLOCKED", "CONSTRAINT_VIOLATION", 2)
                    conn.execute(
                        "INSERT INTO hypothesis_premises("
                        "  hypothesis_id, source_ref, content_hash, source_project, role"
                        ") VALUES(?, ?, ?, ?, ?)",
                        (hyp_id, sref, chash, sproj, role),
                    )
                    premises_inserted += 1
            open_count = int(conn.execute(
                "SELECT COUNT(*) FROM hypotheses WHERE status IN ('open','attacking','spiking','unresolved')"
            ).fetchone()[0])
            conn.commit()
        except WipGateError:
            conn.rollback()
            raise
        except sqlite3.IntegrityError as exc:
            conn.rollback()
            raise WipGateError(str(exc), "CONSTRAINT_VIOLATION", 2)
        except sqlite3.Error as exc:
            conn.rollback()
            raise WipGateError(f"database error: {exc}", "DB_ERROR", 1)
    finally:
        conn.close()
    return {
        "ok": True,
        "id": hyp_id,
        "target_project": proj,
        "author_model": clean_author,
        "status": "open",
        "open_count": open_count,
        "premises_inserted": premises_inserted,
    }


def op_attack_prepare(base_dir, hyp_id, claim, mechanism_json, evidence_json=None, ruler_json=None, out=None):
    dbp = require_db(base_dir)
    clean_claim = _clean_text((claim or "").strip()).strip()
    if not clean_claim:
        raise WipGateError("--claim must not be empty", "INVALID_INPUT", 2)
    word_cnt = len(clean_claim.split())
    if word_cnt > 120:
        raise WipGateError(f"--claim exceeds 120-word blinding limit ({word_cnt} words)", "INVALID_INPUT", 2)
    mech_val = load_json_arg(mechanism_json, "--mechanism-json")
    check_no_forbidden_keys(mech_val, "mechanism_map")
    mech_val = _scrub_json_strings(mech_val)
    if evidence_json is not None:
        ev_val = load_json_arg(evidence_json, "--evidence-json")
        check_no_forbidden_keys(ev_val, "raw_evidence")
        if not isinstance(ev_val, list):
            raise WipGateError("--evidence-json must be a JSON array", "INVALID_INPUT", 2)
        if len(ev_val) > 3:
            raise WipGateError("blinding firewall allows at most 3 raw evidence items", "INVALID_INPUT", 2)
        ev_val = _scrub_json_strings(ev_val)
    else:
        ev_val = []
    if ruler_json is not None:
        ruler_val = load_json_arg(ruler_json, "--ruler-json")
        check_no_forbidden_keys(ruler_val, "proposed_ruler")
        if not isinstance(ruler_val, dict):
            raise WipGateError("--ruler-json must be a JSON object", "INVALID_INPUT", 2)
        ruler_val = _scrub_json_strings(ruler_val)
    else:
        ruler_val = {}
    conn = open_rw(dbp)
    try:
        try:
            row = conn.execute("SELECT target_project, status FROM hypotheses WHERE id = ?", (hyp_id,)).fetchone()
            if not row:
                raise WipGateError(f"hypothesis {hyp_id} not found", "NOT_FOUND", 2)
            if row["status"] not in ("open", "attacking"):
                raise WipGateError(f"cannot prepare blind attack when status is `{row['status']}`", "INVALID_INPUT", 2)
            now = now_iso(conn)
            with conn:
                conn.execute("UPDATE hypotheses SET status = 'attacking', updated_at = ? WHERE id = ?", (now, hyp_id))
            attack_input = {
                "hypothesis_id": hyp_id,
                "target_project": row["target_project"],
                "atomic_claim": clean_claim,
                "mechanism_map": mech_val,
                "raw_evidence": ev_val,
                "proposed_ruler": ruler_val,
            }
        except sqlite3.IntegrityError as exc:
            raise WipGateError(str(exc), "CONSTRAINT_VIOLATION", 2)
        except sqlite3.Error as exc:
            raise WipGateError(f"database error: {exc}", "DB_ERROR", 1)
    finally:
        conn.close()
    out_path = None
    if out is not None:
        op = Path(os.path.expanduser(out.strip()))
        if op.is_symlink():
            raise WipGateError(f"refusing to write attack packet to symlink: {op}", "INVALID_INPUT", 2)
        try:
            if op.parent and str(op.parent) != "":
                op.parent.mkdir(parents=True, exist_ok=True)
            tmp = op.parent / f".{op.name}.tmp.{os.getpid()}"
            tmp.write_text(json.dumps(attack_input, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
            _chmod_best_effort(tmp, 0o600)
            os.replace(tmp, op)
            _chmod_best_effort(op, 0o600)
            out_path = str(op)
        except OSError as exc:
            raise WipGateError(f"failed to write attack packet: {exc}", "IO_ERROR", 1)
    return {
        "ok": True,
        "hypothesis_id": hyp_id,
        "out_path": out_path,
        "attack_input": attack_input,
    }


def op_attack_record(base_dir, hyp_id, model, verdict_json_raw):
    dbp = require_db(base_dir)
    m = _validate_model_name(model, "--model", allow_empty=False)
    val = load_json_arg(verdict_json_raw, "--verdict-json")
    if not isinstance(val, dict):
        raise WipGateError("verdict JSON must be an object", "INVALID_INPUT", 2)
    if len(val) != 4 or frozenset(val.keys()) != ATTACK_VERDICT_KEYS:
        raise WipGateError(
            "verdict JSON must contain exactly 4 keys: verdict, kill_type, fatal_flaw_or_counter_evidence, required_mutation_or_test",
            "INVALID_INPUT",
            2,
        )
    for k in ATTACK_VERDICT_KEYS:
        if not isinstance(val[k], str):
            raise WipGateError(f"{k} must be string", "INVALID_INPUT", 2)
    verdict = val["verdict"].strip()
    kill_type = _clean_text(val["kill_type"].strip()).strip()
    flaw = _clean_text(val["fatal_flaw_or_counter_evidence"].strip()).strip()
    req_mut = _clean_text(val["required_mutation_or_test"].strip()).strip()
    if verdict not in VALID_VERDICTS:
        raise WipGateError("verdict must be KILL, MUTATE, or SURVIVE", "INVALID_INPUT", 2)
    if not flaw or not req_mut:
        raise WipGateError("fatal_flaw_or_counter_evidence and required_mutation_or_test must not be empty", "INVALID_INPUT", 2)
    if verdict == "KILL" and not kill_type:
        raise WipGateError("KILL verdict requires non-empty kill_type", "INVALID_INPUT", 2)
    cleaned_val = {
        "verdict": verdict,
        "kill_type": kill_type,
        "fatal_flaw_or_counter_evidence": flaw,
        "required_mutation_or_test": req_mut,
    }
    conn = open_rw(dbp)
    try:
        try:
            conn.execute("BEGIN IMMEDIATE")
            row = conn.execute("SELECT status FROM hypotheses WHERE id = ?", (hyp_id,)).fetchone()
            if not row:
                raise WipGateError(f"hypothesis {hyp_id} not found", "NOT_FOUND", 2)
            st = row["status"]
            if st not in ("open", "attacking"):
                raise WipGateError(f"cannot record blind attack when status is `{st}`", "INVALID_INPUT", 2)
            existing_mutates = int(conn.execute(
                "SELECT COUNT(*) FROM attack_reviews WHERE hypothesis_id = ? AND verdict = 'MUTATE'",
                (hyp_id,),
            ).fetchone()[0])
            now = now_iso(conn)
            if verdict == "MUTATE" and existing_mutates >= 1:
                adjusted = dict(cleaned_val)
                adjusted["verdict"] = "KILL"
                adjusted["kill_type"] = "UNCONVERGED"
                stored_verdict = "KILL"
                auto_killed = True
                stored_json = json.dumps(adjusted, ensure_ascii=False)
            else:
                stored_verdict = verdict
                auto_killed = False
                stored_json = json.dumps(cleaned_val, ensure_ascii=False)
            cur = conn.execute(
                "INSERT INTO attack_reviews(hypothesis_id, attacker_model, blind_verified, verdict, verdict_json, created_at) "
                "VALUES(?, ?, 1, ?, ?, ?)",
                (hyp_id, m, stored_verdict, stored_json, now),
            )
            review_id = int(cur.lastrowid)
            if auto_killed:
                conn.execute(
                    "UPDATE hypotheses "
                    "   SET status = 'dead_by_regime', "
                    "       regime_blocker = 'UNCONVERGED', "
                    "       regime_unlock_condition = 'Reformulate mechanism before next attempt', "
                    "       never_when = CASE WHEN length(trim(never_when)) > 0 THEN never_when ELSE 'Unconverged after two blind attack mutations' END, "
                    "       close_reason = ?, "
                    "       closed_at = ?, "
                    "       updated_at = ? "
                    " WHERE id = ?",
                    (f"UNCONVERGED: second MUTATE in blind attack ({flaw})", now, now, hyp_id),
                )
            else:
                conn.execute(
                    "UPDATE hypotheses SET status = 'attacking', updated_at = ? WHERE id = ?",
                    (now, hyp_id),
                )
            conn.commit()
        except WipGateError:
            conn.rollback()
            raise
        except sqlite3.IntegrityError as exc:
            conn.rollback()
            raise WipGateError(str(exc), "CONSTRAINT_VIOLATION", 2)
        except sqlite3.Error as exc:
            conn.rollback()
            raise WipGateError(f"database error: {exc}", "DB_ERROR", 1)
    finally:
        conn.close()
    return {
        "ok": True,
        "hypothesis_id": hyp_id,
        "verdict": stored_verdict,
        "auto_killed_unconverged": auto_killed,
        "review_id": review_id,
    }


def _has_visible_char(text):
    cleaned = sanitize_text(text)
    for ch in cleaned:
        if not ch.isspace() and not unicodedata.category(ch).startswith("C"):
            return True
    return False


def _read_artifact_sha256(artifact_raw):
    raw = (artifact_raw or "").strip()
    if not raw:
        raise WipGateError("ARTIFACT_MISSING_OR_EMPTY: --artifact must point to an existing non-empty file", "INVALID_INPUT", 2)
    p = Path(os.path.expanduser(raw))
    try:
        st = os.stat(p)
    except OSError:
        raise WipGateError(f"ARTIFACT_MISSING_OR_EMPTY: artifact file does not exist: {p}", "INVALID_INPUT", 2)
    if not stat.S_ISREG(st.st_mode):
        raise WipGateError(f"ARTIFACT_MISSING_OR_EMPTY: artifact is not a regular file: {p}", "INVALID_INPUT", 2)
    if st.st_size > MAX_ARTIFACT_BYTES:
        raise WipGateError(f"artifact file exceeds {MAX_ARTIFACT_BYTES} byte limit: {p}", "INVALID_INPUT", 2)
    hasher = hashlib.sha256()
    decoder = codecs.getincrementaldecoder("utf-8")(errors="replace")
    total = 0
    has_visible = False
    try:
        with open(p, "rb") as fh:
            while True:
                buf = fh.read(65536)
                if not buf:
                    break
                total += len(buf)
                if total > MAX_ARTIFACT_BYTES:
                    raise WipGateError(f"artifact file exceeds {MAX_ARTIFACT_BYTES} byte limit: {p}", "INVALID_INPUT", 2)
                hasher.update(buf)
                if not has_visible:
                    chunk_s = decoder.decode(buf, False)
                    if chunk_s and _has_visible_char(chunk_s):
                        has_visible = True
        if not has_visible:
            tail_s = decoder.decode(b"", True)
            if tail_s and _has_visible_char(tail_s):
                has_visible = True
    except OSError as exc:
        raise WipGateError(f"ARTIFACT_MISSING_OR_EMPTY: failed to read artifact {p}: {exc}", "INVALID_INPUT", 2)
    if total == 0 or not has_visible:
        raise WipGateError(f"ARTIFACT_MISSING_OR_EMPTY: artifact file is empty or has no visible content: {p}", "INVALID_INPUT", 2)
    return str(p.resolve()), hasher.hexdigest()


def op_spike_record(base_dir, hyp_id, metric, baseline, observed, safety_spec, safety_ok, verdict, duration, artifact, verifier_mode="self_test", verifier_model=""):
    dbp = require_db(base_dir)
    cfg = load_config(base_dir)
    clean_metric = _clean_text((metric or "").strip()).strip()
    clean_safety = _clean_text((safety_spec or "").strip()).strip()
    if not clean_metric or not clean_safety:
        raise WipGateError("--metric and --safety-spec must not be empty", "INVALID_INPUT", 2)
    if not math.isfinite(baseline) or not math.isfinite(observed):
        raise WipGateError("baseline and observed must be finite numbers", "INVALID_INPUT", 2)
    if safety_ok not in (0, 1):
        raise WipGateError("--safety-ok must be 0 or 1", "INVALID_INPUT", 2)
    if verdict not in VALID_RATCHET:
        raise WipGateError("--verdict must be PASS, FAIL, or ABORTED", "INVALID_INPUT", 2)
    if duration < 0 or duration > 3600:
        raise WipGateError("--duration must be in 0..=3600 seconds", "INVALID_INPUT", 2)
    vmode = (verifier_mode or "self_test").strip()
    if vmode not in VALID_VERIFIER_MODES:
        raise WipGateError("--verifier-mode must be independent, external_benchmark, or self_test", "INVALID_INPUT", 2)
    vmodel = _validate_model_name(verifier_model, "--verifier-model", allow_empty=True)
    canon_artifact, artifact_sha256 = _read_artifact_sha256(artifact)
    delta = observed - baseline
    conn = open_rw(dbp)
    try:
        try:
            conn.execute("BEGIN IMMEDIATE")
            db_s = load_db_settings(conn, cfg)
            row = conn.execute("SELECT status, author_model FROM hypotheses WHERE id = ?", (hyp_id,)).fetchone()
            if not row:
                raise WipGateError(f"hypothesis {hyp_id} not found", "NOT_FOUND", 2)
            if row["status"] not in ("open", "attacking", "spiking"):
                raise WipGateError(f"cannot record spike when status is `{row['status']}`", "INVALID_INPUT", 2)
            author_model = (row["author_model"] or "").strip()
            now = now_iso(conn)
            cur = conn.execute(
                "INSERT INTO spike_runs("
                "  hypothesis_id, ruler_metric, baseline_val, observed_val, delta_val, "
                "  safety_floor_spec, safety_floor_ok, ratchet_verdict, duration_sec, "
                "  artifact_path, artifact_sha256, verifier_mode, verifier_model, created_at"
                ") VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    hyp_id, clean_metric, baseline, observed, delta,
                    clean_safety, safety_ok, verdict, duration,
                    canon_artifact, artifact_sha256, vmode, vmodel, now,
                ),
            )
            spike_id = int(cur.lastrowid)
            conn.execute(
                "UPDATE hypotheses SET status = 'spiking', updated_at = ? WHERE id = ?",
                (now, hyp_id),
            )
            conn.commit()
        except WipGateError:
            conn.rollback()
            raise
        except sqlite3.IntegrityError as exc:
            conn.rollback()
            raise WipGateError(str(exc), "CONSTRAINT_VIOLATION", 2)
        except sqlite3.Error as exc:
            conn.rollback()
            raise WipGateError(f"database error: {exc}", "DB_ERROR", 1)
    finally:
        conn.close()
    norm_a = norm_model(author_model)
    norm_v = norm_model(vmodel)
    model_ok = bool(norm_a) and bool(norm_v) and norm_v != norm_a
    verifier_ok = (not db_s["require_independent_verifier"]) or (vmode in ("independent", "external_benchmark") and model_ok)
    return {
        "ok": True,
        "hypothesis_id": hyp_id,
        "spike_id": spike_id,
        "delta": delta,
        "ratchet_verdict": verdict,
        "safety_floor_ok": safety_ok == 1,
        "verifier_mode": vmode,
        "verifier_model": vmodel,
        "artifact_sha256": artifact_sha256,
        "ready_to_ship": verdict == "PASS" and safety_ok == 1 and verifier_ok,
    }


def _verify_repo_allowed(repo_path, cfg):
    if not cfg["allowed_repos"]:
        raise WipGateError(
            "ALLOWED_REPOS_EMPTY: configure allowed_repos in config.json before shipping",
            "CONSTRAINT_VIOLATION",
            2,
        )
    if not repo_path.exists():
        raise WipGateError(f"repo path {repo_path} invalid", "INVALID_INPUT", 2)
    canon_repo = repo_path.resolve()
    matched = False
    for raw_allowed in cfg["allowed_repos"]:
        ap = Path(os.path.expanduser(raw_allowed))
        if ap.exists():
            canon_allowed = ap.resolve()
            if canon_repo == canon_allowed or canon_allowed in canon_repo.parents:
                matched = True
                break
    if not matched:
        raise WipGateError(f"REPO_NOT_IN_ALLOWED_REPOS: {canon_repo}", "CONSTRAINT_VIOLATION", 2)
    return canon_repo


def _verify_git_commit_has_code(canon_repo, sha):
    clean_sha = (sha or "").strip()
    if not COMMIT_SHA_RE.fullmatch(clean_sha):
        raise WipGateError(f"invalid commit sha `{clean_sha}`: must be 7..=40 hex characters", "INVALID_INPUT", 2)
    rc, rev_out, _, _ = _run_git_bounded(
        [
            "git",
            "-c",
            "core.fsmonitor=false",
            "-C",
            str(canon_repo),
            "rev-parse",
            "--verify",
            "--end-of-options",
            f"{clean_sha}^{{commit}}",
        ],
        timeout_sec=5.0,
        max_stdout=4096,
    )
    if rc != 0:
        raise WipGateError(f"git commit `{clean_sha}` not found in {canon_repo}", "INVALID_INPUT", 2)
    full_sha = rev_out.decode("utf-8", errors="replace").strip()
    if not COMMIT_SHA_RE.fullmatch(full_sha):
        raise WipGateError(f"git commit `{clean_sha}` resolved to invalid sha", "INVALID_INPUT", 2)
    rc2, diff_out, _, _ = _run_git_bounded(
        [
            "git",
            "-c",
            "core.fsmonitor=false",
            "-C",
            str(canon_repo),
            "diff-tree",
            "-m",
            "--first-parent",
            "--no-commit-id",
            "--name-only",
            "-r",
            "--root",
            full_sha,
        ],
        timeout_sec=5.0,
        max_stdout=4 * 1024 * 1024,
    )
    if rc2 != 0:
        raise WipGateError(f"git diff-tree failed for `{full_sha}`", "INVALID_INPUT", 2)
    files = [line.strip() for line in diff_out.decode("utf-8", errors="replace").splitlines() if line.strip()]
    code_files = sum(
        1 for f in files
        if not _ascii_lower(f).endswith(NON_CODE_EXTS)
    )
    if code_files == 0:
        raise WipGateError(
            "SHIP_REQUIRES_CODE_CHANGE: commit changed only markdown or text files",
            "CONSTRAINT_VIOLATION",
            2,
        )
    return full_sha, code_files


def op_ship(base_dir, hyp_id, repo_raw, commit_sha, never_when):
    dbp = require_db(base_dir)
    cfg = load_config(base_dir)
    nw = _clean_text((never_when or "").strip()).strip()
    if not nw:
        raise WipGateError("--never-when must not be empty", "INVALID_INPUT", 2)
    repo_path = Path(os.path.expanduser((repo_raw or "").strip()))
    canon_repo = _verify_repo_allowed(repo_path, cfg)
    full_sha, code_files = _verify_git_commit_has_code(canon_repo, commit_sha)
    repo_str = str(canon_repo)
    conn = open_rw(dbp)
    try:
        try:
            conn.execute("BEGIN IMMEDIATE")
            row = conn.execute("SELECT status FROM hypotheses WHERE id = ?", (hyp_id,)).fetchone()
            if not row:
                raise WipGateError(f"hypothesis {hyp_id} not found", "NOT_FOUND", 2)
            if row["status"] in TERMINAL_STATUSES:
                raise WipGateError("TERMINAL_STATE_IMMUTABLE", "CONSTRAINT_VIOLATION", 2)
            now = now_iso(conn)
            conn.execute(
                "UPDATE hypotheses "
                "   SET status = 'shipped', "
                "       never_when = ?, "
                "       target_repo_path = ?, "
                "       shipped_commit_sha = ?, "
                "       closed_at = ?, "
                "       updated_at = ? "
                " WHERE id = ?",
                (nw, repo_str, full_sha, now, now, hyp_id),
            )
            conn.commit()
        except WipGateError:
            conn.rollback()
            raise
        except sqlite3.IntegrityError as exc:
            conn.rollback()
            raise WipGateError(str(exc), "CONSTRAINT_VIOLATION", 2)
        except sqlite3.Error as exc:
            conn.rollback()
            raise WipGateError(f"database error: {exc}", "DB_ERROR", 1)
    finally:
        conn.close()
    return {
        "ok": True,
        "hypothesis_id": hyp_id,
        "status": "shipped",
        "repo": repo_str,
        "commit": full_sha,
        "code_files_changed": code_files,
    }


def op_kill(base_dir, hyp_id, kind, reason, never_when, blocker=None, unlock=None):
    dbp = require_db(base_dir)
    if kind not in ("dead_hard", "dead_by_regime"):
        raise WipGateError("--type must be dead_hard or dead_by_regime", "INVALID_INPUT", 2)
    clean_reason = _clean_text((reason or "").strip()).strip()
    clean_nw = _clean_text((never_when or "").strip()).strip()
    if not clean_reason or not clean_nw:
        raise WipGateError("--reason and --never-when must not be empty", "INVALID_INPUT", 2)
    blk = blocker.strip() if isinstance(blocker, str) and blocker.strip() else None
    unl = _clean_text(unlock.strip()).strip() if isinstance(unlock, str) and unlock.strip() else None
    if kind == "dead_by_regime":
        if blk is None:
            raise WipGateError("dead_by_regime requires --blocker", "INVALID_INPUT", 2)
        if blk not in BLOCKER_CLASSES:
            raise WipGateError(f"invalid --blocker `{blk}`", "INVALID_INPUT", 2)
        if unl is None:
            raise WipGateError("dead_by_regime requires --unlock", "INVALID_INPUT", 2)
    conn = open_rw(dbp)
    try:
        try:
            conn.execute("BEGIN IMMEDIATE")
            row = conn.execute("SELECT status FROM hypotheses WHERE id = ?", (hyp_id,)).fetchone()
            if not row:
                raise WipGateError(f"hypothesis {hyp_id} not found", "NOT_FOUND", 2)
            if row["status"] in TERMINAL_STATUSES:
                raise WipGateError("TERMINAL_STATE_IMMUTABLE", "CONSTRAINT_VIOLATION", 2)
            now = now_iso(conn)
            conn.execute(
                "UPDATE hypotheses "
                "   SET status = ?, close_reason = ?, never_when = ?, "
                "       regime_blocker = ?, regime_unlock_condition = ?, "
                "       closed_at = ?, updated_at = ? "
                " WHERE id = ?",
                (kind, clean_reason, clean_nw, blk, unl, now, now, hyp_id),
            )
            conn.commit()
        except WipGateError:
            conn.rollback()
            raise
        except sqlite3.IntegrityError as exc:
            conn.rollback()
            raise WipGateError(str(exc), "CONSTRAINT_VIOLATION", 2)
        except sqlite3.Error as exc:
            conn.rollback()
            raise WipGateError(f"database error: {exc}", "DB_ERROR", 1)
    finally:
        conn.close()
    return {
        "ok": True,
        "hypothesis_id": hyp_id,
        "status": kind,
        "closed_at": now,
    }


def op_drop(base_dir, hyp_id, reason=None):
    dbp = require_db(base_dir)
    clean = _clean_text(reason.strip()).strip() if isinstance(reason, str) and reason.strip() else "dropped by user"
    conn = open_rw(dbp)
    try:
        try:
            conn.execute("BEGIN IMMEDIATE")
            row = conn.execute("SELECT status FROM hypotheses WHERE id = ?", (hyp_id,)).fetchone()
            if not row:
                raise WipGateError(f"hypothesis {hyp_id} not found", "NOT_FOUND", 2)
            if row["status"] in TERMINAL_STATUSES:
                raise WipGateError("TERMINAL_STATE_IMMUTABLE", "CONSTRAINT_VIOLATION", 2)
            now = now_iso(conn)
            conn.execute(
                "UPDATE hypotheses SET status = 'dropped', close_reason = ?, closed_at = ?, updated_at = ? WHERE id = ?",
                (clean, now, now, hyp_id),
            )
            conn.commit()
        except WipGateError:
            conn.rollback()
            raise
        except sqlite3.IntegrityError as exc:
            conn.rollback()
            raise WipGateError(str(exc), "CONSTRAINT_VIOLATION", 2)
        except sqlite3.Error as exc:
            conn.rollback()
            raise WipGateError(f"database error: {exc}", "DB_ERROR", 1)
    finally:
        conn.close()
    return {"ok": True, "hypothesis_id": hyp_id, "status": "dropped"}


def op_unresolved(base_dir, hyp_id, ttl_days=None):
    dbp = require_db(base_dir)
    cfg = load_config(base_dir)
    conn = open_rw(dbp)
    try:
        try:
            conn.execute("BEGIN IMMEDIATE")
            db_s = load_db_settings(conn, cfg)
            max_ttl = db_s["ttl_days"]
            td = max_ttl if ttl_days is None else int(ttl_days)
            if td < 1 or td > max_ttl:
                raise WipGateError(f"--ttl-days must be in 1..={max_ttl}", "INVALID_INPUT", 2)
            row = conn.execute("SELECT status FROM hypotheses WHERE id = ?", (hyp_id,)).fetchone()
            if not row:
                raise WipGateError(f"hypothesis {hyp_id} not found", "NOT_FOUND", 2)
            if row["status"] in TERMINAL_STATUSES:
                raise WipGateError("TERMINAL_STATE_IMMUTABLE", "CONSTRAINT_VIOLATION", 2)
            now = now_iso(conn)
            expires = conn.execute(
                "SELECT strftime('%Y-%m-%dT%H:%M:%fZ','now', ?)",
                (f"+{td} days",),
            ).fetchone()[0]
            conn.execute(
                "UPDATE hypotheses SET status = 'unresolved', unresolved_since = ?, ttl_expires_at = ?, updated_at = ? WHERE id = ?",
                (now, expires, now, hyp_id),
            )
            conn.commit()
        except WipGateError:
            conn.rollback()
            raise
        except sqlite3.IntegrityError as exc:
            conn.rollback()
            raise WipGateError(str(exc), "CONSTRAINT_VIOLATION", 2)
        except sqlite3.Error as exc:
            conn.rollback()
            raise WipGateError(f"database error: {exc}", "DB_ERROR", 1)
    finally:
        conn.close()
    return {
        "ok": True,
        "hypothesis_id": hyp_id,
        "status": "unresolved",
        "ttl_expires_at": expires,
    }


def _yaml_quote(s):
    clean = sanitize_text(s or "").replace("\n", " ").replace("\r", " ").replace("\t", " ")
    clean = clean.replace("\\", "\\\\").replace('"', '\\"')
    return f'"{clean}"'


def _fmt_num(v):
    if v is None:
        return "n/a"
    fv = float(v)
    if not math.isfinite(fv):
        return "n/a"
    if fv == 0.0:
        return "0"
    if fv.is_integer() and abs(fv) < 1e15:
        return str(int(fv))
    s = f"{fv:.6f}".rstrip("0").rstrip(".")
    if s in ("", "-0"):
        return "0"
    return s


def op_promote(base_dir, hyp_id, out_dir_raw, approved_by, dry_run=False):
    dbp = require_db(base_dir)
    clean_id = _validate_hyp_id(hyp_id)
    approver = sanitize_text((approved_by or "").strip()).strip()
    if not approver:
        raise WipGateError("--approved-by must not be empty", "INVALID_INPUT", 2)
    out_dir = Path(os.path.expanduser((out_dir_raw or "").strip()))
    conn = open_rw(dbp)
    try:
        try:
            row = conn.execute(
                "SELECT target_project, title, mechanism, status, scope, never_when, "
                "       regime_blocker, regime_unlock_condition, target_repo_path, "
                "       shipped_commit_sha, close_reason "
                "  FROM hypotheses WHERE id = ?",
                (clean_id,),
            ).fetchone()
            if not row:
                raise WipGateError(f"hypothesis {clean_id} not found", "NOT_FOUND", 2)
            st = row["status"]
            if st == "shipped":
                outcome, note_kind, card_status = "SHIPPED", "verified", "active"
            elif st == "dead_hard":
                outcome, note_kind, card_status = "DEAD_HARD", "dead_end", "dead_end"
            elif st == "dead_by_regime":
                outcome, note_kind, card_status = "DEAD_BY_REGIME", "dead_end", "dead_end"
            else:
                raise WipGateError(f"PROMOTION_STATUS_MISMATCH: cannot promote status `{st}`", "CONSTRAINT_VIOLATION", 2)
            premises = [
                f"{r['source_ref']}@{r['content_hash']}" if r["content_hash"] else r["source_ref"]
                for r in conn.execute(
                    "SELECT source_ref, content_hash FROM hypothesis_premises WHERE hypothesis_id = ? ORDER BY id",
                    (clean_id,),
                ).fetchall()
            ]
            spike = conn.execute(
                "SELECT ruler_metric, baseline_val, observed_val, delta_val, ratchet_verdict, safety_floor_ok, verifier_mode "
                "  FROM spike_runs WHERE hypothesis_id = ? ORDER BY id DESC LIMIT 1",
                (clean_id,),
            ).fetchone()
            today = conn.execute("SELECT strftime('%Y-%m-%d','now')").fetchone()[0]
            if row["shipped_commit_sha"]:
                tested_in = f"commit:{row['shipped_commit_sha'][:12]}@{row['target_repo_path'] or ''}"
            elif spike is not None:
                tested_in = f"benchmark:{spike['ruler_metric']}:{spike['ratchet_verdict']}"
            else:
                tested_in = f"blind_review:{clean_id}"
            premises_yaml = "[]" if not premises else "[" + ", ".join(_yaml_quote(x) for x in premises) + "]"
            fm = (
                f"---\nvalid_from: {today}\nnote_kind: {note_kind}\nstatus: {card_status}\n"
                f"scope: {_yaml_quote(row['scope'])}\nnever_when: {_yaml_quote(row['never_when'])}\n"
                f"tested_in: {_yaml_quote(tested_in)}\ngenerated_by: wipgate\n"
                f"origin_hypothesis_id: {clean_id}\noutcome: {outcome}\n"
            )
            if row["regime_blocker"]:
                fm += f"regime_blocker: {row['regime_blocker']}\n"
            if row["regime_unlock_condition"]:
                fm += f"regime_unlock_condition: {_yaml_quote(row['regime_unlock_condition'])}\n"
            fm += f"premises: {premises_yaml}\n---\n"
            body = (
                f"# [{outcome}] {row['title']}\n\n"
                f"- **Project:** `{row['target_project']}`\n"
                f"- **Hypothesis ID:** `{clean_id}`\n"
                f"- **Approved by:** `{approver}`\n"
                f"- **Never when:** {row['never_when']}\n\n"
                "## Mechanism\n\n"
                f"{row['mechanism']}\n\n"
            )
            if spike is not None:
                sf_s = "true" if spike["safety_floor_ok"] == 1 else "false"
                body += (
                    "## Verification\n\n"
                    f"- **Metric:** `{spike['ruler_metric']}` | **Baseline:** `{_fmt_num(spike['baseline_val'])}` "
                    f"| **Observed:** `{_fmt_num(spike['observed_val'])}` | **Delta:** `{_fmt_num(spike['delta_val'])}` "
                    f"| **Verdict:** `{spike['ratchet_verdict']}` | **Safety Floor OK:** `{sf_s}` "
                    f"| **Verifier Mode:** `{spike['verifier_mode']}`\n\n"
                )
            if row["close_reason"]:
                body += f"## Closure Reason\n\n{row['close_reason']}\n"
            clean_md = _clean_text(fm + body)
            card_sha256 = sha256_hex(clean_md)
            body_sha256 = _card_body_sha256(clean_md)
            fname = f"{clean_id}-{slugify(row['title'], 48)}.md"
            if not dry_run:
                try:
                    out_dir.mkdir(parents=True, exist_ok=True)
                    canon_out = out_dir.resolve()
                    target_path = canon_out / fname
                    if target_path.parent != canon_out:
                        raise WipGateError("invalid promotion target path", "INVALID_INPUT", 2)
                    target_str = str(target_path)
                    conn.execute("BEGIN IMMEDIATE")
                    now = now_iso(conn)
                    conn.execute(
                        "INSERT INTO promotions("
                        "  hypothesis_id, outcome, note_kind, target_file_path, card_sha256, body_sha256, approved_by, promoted_at"
                        ") VALUES(?, ?, ?, ?, ?, ?, ?, ?)",
                        (clean_id, outcome, note_kind, target_str, card_sha256, body_sha256, approver, now),
                    )
                    tmp = canon_out / f".{fname}.tmp.{os.getpid()}"
                    tmp.write_text(clean_md, encoding="utf-8")
                    os.replace(tmp, target_path)
                    conn.commit()
                except WipGateError:
                    conn.rollback()
                    raise
                except sqlite3.IntegrityError as exc:
                    conn.rollback()
                    raise WipGateError(str(exc), "CONSTRAINT_VIOLATION", 2)
                except sqlite3.Error as exc:
                    conn.rollback()
                    raise WipGateError(f"database error: {exc}", "DB_ERROR", 1)
                except OSError as exc:
                    conn.rollback()
                    raise WipGateError(f"failed to write promoted card: {exc}", "IO_ERROR", 1)
            else:
                base_out = out_dir.resolve() if out_dir.exists() else Path(os.path.abspath(str(out_dir)))
                target_str = str(base_out / fname)
        except sqlite3.Error as exc:
            raise WipGateError(f"database error: {exc}", "DB_ERROR", 1)
    finally:
        conn.close()
    return {
        "ok": True,
        "hypothesis_id": clean_id,
        "outcome": outcome,
        "note_kind": note_kind,
        "target_file_path": target_str,
        "card_sha256": card_sha256,
        "dry_run": dry_run,
        "markdown": clean_md,
    }


def op_recipes(base_dir, action, project=None, query=None, limit=10, recipe_id=None, lang_opt=None):
    cfg = load_config(base_dir)
    lang = _resolve_lang(lang_opt, cfg)
    proj = _validate_project_name(project, "--project") if project is not None and project.strip() else None
    dbp = db_path_for(base_dir)
    if action == "list":
        conn = open_ro(dbp) if dbp.is_file() else None
        try:
            try:
                matched = _match_recipes(base_dir, conn, proj, None, 0, limit)
            except sqlite3.Error as exc:
                raise WipGateError(f"database error: {exc}", "DB_ERROR", 1)
        finally:
            if conn is not None:
                conn.close()
        out = [_recipe_to_json(r, lang, None) for r, _ in matched]
        return {"ok": True, "action": "list", "count": len(out), "recipes": out}
    if action == "match":
        q = (query or "").strip()
        if not q:
            raise WipGateError("recipes match requires --query", "INVALID_INPUT", 2)
        conn = open_ro(dbp) if dbp.is_file() else None
        try:
            try:
                matched = _match_recipes(base_dir, conn, proj, q, 1, limit)
            except sqlite3.Error as exc:
                raise WipGateError(f"database error: {exc}", "DB_ERROR", 1)
        finally:
            if conn is not None:
                conn.close()
        out = [_recipe_to_json(r, lang, sc) for r, sc in matched]
        return {"ok": True, "action": "match", "count": len(out), "recipes": out}
    if action == "dismiss":
        rid = (recipe_id or "").strip()
        if not rid:
            raise WipGateError("recipes dismiss requires --id", "INVALID_INPUT", 2)
        conn = open_rw(dbp) if dbp.is_file() else None
        try:
            try:
                updated_file = _dismiss_recipe(base_dir, conn, rid)
            except sqlite3.Error as exc:
                raise WipGateError(f"database error: {exc}", "DB_ERROR", 1)
        finally:
            if conn is not None:
                conn.close()
        return {
            "ok": True,
            "action": "dismiss",
            "id": rid,
            "updated_recipes_file": updated_file,
            "count": 1,
            "recipes": [],
        }
    raise WipGateError("recipes action must be list, match, or dismiss", "INVALID_INPUT", 2)


def _effective_active_ro(conn):
    rows = conn.execute(
        "SELECT id, target_project, title, status, updated_at "
        "  FROM hypotheses "
        " WHERE status IN ('open','attacking','spiking','unresolved') "
        "   AND NOT ( "
        "     (status = 'unresolved' AND ttl_expires_at <= strftime('%Y-%m-%dT%H:%M:%fZ','now')) "
        "     OR (status IN ('open','attacking','spiking') "
        "         AND updated_at <= strftime('%Y-%m-%dT%H:%M:%fZ','now', '-' || COALESCE((SELECT value FROM settings WHERE key='ttl_days'), '14') || ' days')) "
        "   ) "
        " ORDER BY created_at ASC"
    ).fetchall()
    return [
        {
            "id": r["id"],
            "target_project": r["target_project"],
            "title": r["title"],
            "status": r["status"],
            "updated_at": r["updated_at"],
        }
        for r in rows
    ]


def op_collide(base_dir, project, mode="recipes", query=None, changed=None, limit=3, lang_opt=None):
    dbp = require_db(base_dir)
    cfg = load_config(base_dir)
    lang = _resolve_lang(lang_opt, cfg)
    proj = _validate_project_name(project, "--project")
    capped = max(1, min(3, int(limit)))
    conn = open_ro(dbp)
    try:
        try:
            db_s = load_db_settings(conn, cfg)
            wip_cap = db_s["wip_cap"]
            active = _effective_active_ro(conn)
            open_count = len(active)
            if open_count >= wip_cap:
                return {
                    "ok": True,
                    "wip_full": True,
                    "code": "WIP_FULL",
                    "open_count": open_count,
                    "wip_cap": wip_cap,
                    "mode": mode,
                    "project": proj,
                    "items": [],
                    "active": active,
                }
            if mode == "recipes":
                q = (query or "").strip() or None
                min_s = 1 if q is not None else 0
                matched = _match_recipes(base_dir, conn, proj, q, min_s, capped)
                items = [_recipe_to_json(r, lang, sc if q is not None else None) for r, sc in matched]
            elif mode == "resurrection":
                changed_s = (changed or "").strip()
                c_tokens = tokenize(changed_s)
                rows = conn.execute(
                    "SELECT h.id, h.title, h.mechanism, h.regime_blocker, h.regime_unlock_condition, h.close_reason, "
                    "       (SELECT COUNT(*) FROM hypotheses c WHERE c.origin_parent_id = h.id AND c.origin_mode = 'resurrection') AS tries "
                    "  FROM hypotheses h "
                    " WHERE h.target_project = ? AND h.status = 'dead_by_regime' "
                    " ORDER BY h.closed_at DESC",
                    (proj,),
                ).fetchall()
                cands = []
                for r in rows:
                    tries = int(r["tries"])
                    if tries >= 2:
                        continue
                    combined = f"{r['title']} {r['regime_blocker'] or ''} {r['regime_unlock_condition'] or ''} {r['close_reason'] or ''}"
                    h_tokens = tokenize(combined)
                    overlap = 1 if not c_tokens else len(c_tokens & h_tokens)
                    blocker_hit = bool(r["regime_blocker"] and r["regime_blocker"] in changed_s.upper())
                    if c_tokens and overlap < 2 and not blocker_hit:
                        continue
                    score = overlap + (2 if blocker_hit else 0)
                    cands.append((
                        score,
                        {
                            "parent_id": r["id"],
                            "project": proj,
                            "title": r["title"],
                            "mechanism": r["mechanism"],
                            "regime_blocker": r["regime_blocker"],
                            "regime_unlock_condition": r["regime_unlock_condition"],
                            "close_reason": r["close_reason"],
                            "attempts_used": tries,
                            "match_score": score,
                        },
                    ))
                cands.sort(key=lambda pair: -pair[0])
                items = [v for _, v in cands[:capped]]
            else:
                raise WipGateError("--mode must be recipes or resurrection", "INVALID_INPUT", 2)
        except sqlite3.Error as exc:
            raise WipGateError(f"database error: {exc}", "DB_ERROR", 1)
    finally:
        conn.close()
    return {
        "ok": True,
        "wip_full": False,
        "mode": mode,
        "project": proj,
        "open_count": open_count,
        "wip_cap": wip_cap,
        "items": items,
    }


def _shown_in_conv(conn, conv_id, item_key):
    if not conv_id or not _table_exists(conn, "hint_log"):
        return False
    row = conn.execute(
        "SELECT 1 FROM hint_log WHERE conv_id = ? AND item_key = ? LIMIT 1",
        (conv_id, item_key),
    ).fetchone()
    return row is not None


def _any_shown_in_conv(conn, conv_id):
    if not conv_id or not _table_exists(conn, "hint_log"):
        return False
    row = conn.execute(
        "SELECT 1 FROM hint_log WHERE conv_id = ? LIMIT 1",
        (conv_id,),
    ).fetchone()
    return row is not None


def _on_global_cooldown(conn, item_key, cooldown_hours):
    if cooldown_hours <= 0 or not _table_exists(conn, "hint_log"):
        return False
    row = conn.execute(
        "SELECT 1 FROM hint_log "
        " WHERE item_key = ? "
        "   AND shown_at > strftime('%Y-%m-%dT%H:%M:%fZ','now', ?) "
        " LIMIT 1",
        (item_key, f"-{int(cooldown_hours)} hours"),
    ).fetchone()
    return row is not None


def _format_dead_end_line(lang, item_id, title, reason, related_count=0):
    clean_title = single_line_trunc(title, 72)
    clean_reason = single_line_trunc(reason, 100)
    if related_count == 0:
        rel_suffix = ""
    elif lang == "sk":
        if related_count == 1:
            word = "súvisiaca"
        elif 2 <= related_count <= 4:
            word = "súvisiace"
        else:
            word = "súvisiacich"
        rel_suffix = f" (+{related_count} {word})"
    else:
        rel_suffix = f" (+{related_count} related)"
    if not clean_reason or _ascii_lower(clean_reason) == _ascii_lower(clean_title):
        if lang == "sk":
            return f"[WIPGATE] Slepá ulička ({item_id}): {clean_title}{rel_suffix}"
        return f"[WIPGATE] Past dead end ({item_id}): {clean_title}{rel_suffix}"
    if lang == "sk":
        return f"[WIPGATE] Slepá ulička ({item_id}): {clean_title} — {clean_reason}{rel_suffix}"
    return f"[WIPGATE] Past dead end ({item_id}): {clean_title} -- {clean_reason}{rel_suffix}"


def _format_hint_line(kind, lang, project, item_id, label, stale_warn_days=7):
    clean_label = single_line_trunc(label, 90)
    if lang == "sk":
        if kind == "verdict_ready":
            return f"[WIPGATE] Hotový test {item_id} ({project}): {clean_label} — skontroluj wipgate status"
        if kind == "stale_slot":
            return f"[WIPGATE] Otvorený slot {item_id} ({project}) čaká {stale_warn_days}+ dní: {clean_label}"
        return f"[WIPGATE] Recept {item_id} ({project}): {clean_label} — skús wipgate collide --project {project}"
    if kind == "verdict_ready":
        return f"[WIPGATE] Passing check {item_id} ({project}): {clean_label} -- run wipgate status"
    if kind == "stale_slot":
        return f"[WIPGATE] Stale slot {item_id} ({project}) idle {stale_warn_days}+ days: {clean_label} -- review or drop"
    return f"[WIPGATE] Idea {item_id} ({project}): {clean_label} -- run wipgate collide --project {project}"


def _count_tf(tokens):
    counts = {}
    for tok in tokens:
        counts[tok] = counts.get(tok, 0) + 1
    return counts, len(tokens)


def _collect_repo_roots(conn, cfg, target_set):
    roots = []
    seen = set()

    def _push_root(raw):
        exp_str = os.path.expanduser((raw or "").strip())
        if not exp_str:
            return
        candidates = [exp_str]
        try:
            res = str(Path(exp_str).resolve())
            if res != exp_str:
                candidates.append(res)
        except OSError:
            pass
        for cand in candidates:
            norm, is_abs = normalize_path_keep_abs(cand)
            if is_abs and len(norm) > 1:
                low = _ascii_lower(norm)
                if low not in seen:
                    seen.add(low)
                    roots.append(low)

    for repo_raw, proj_raw in (cfg.get("repo_projects") or {}).items():
        if _ascii_lower(str(proj_raw).strip()) in target_set:
            _push_root(repo_raw)
    for repo_raw in cfg.get("allowed_repos") or []:
        _push_root(repo_raw)
    if _table_exists(conn, "repo_project_map"):
        for r in conn.execute("SELECT repo_path, project FROM repo_project_map").fetchall():
            if _ascii_lower(str(r["project"] or "").strip()) in target_set:
                _push_root(r["repo_path"])
    roots.sort(key=lambda s: (-len(s), s))
    return roots


def _build_query_path_specs(raw_paths, cwd, repo_roots):
    out = []
    seen = set()

    def _add_spec(rel_low, allow_bare_exact):
        if rel_low and (rel_low, allow_bare_exact) not in seen:
            seen.add((rel_low, allow_bare_exact))
            out.append((rel_low, allow_bare_exact))

    for raw in raw_paths:
        trimmed = (raw or "").strip()
        if not trimmed:
            continue
        expanded = os.path.expanduser(trimmed)
        norm, is_abs = normalize_path_keep_abs(expanded)
        if not norm:
            continue
        had_slash = ("/" in trimmed) or ("\\" in trimmed)
        if is_abs:
            stripped = False
            candidates = [_ascii_lower(norm)]
            try:
                if os.path.exists(expanded):
                    cn, c_abs = normalize_path_keep_abs(str(Path(expanded).resolve()))
                    if c_abs:
                        candidates.append(_ascii_lower(cn))
            except OSError:
                pass
            for cand in candidates:
                for root in repo_roots:
                    rlen = len(root)
                    if cand.startswith(root) and len(cand) > rlen and cand[rlen] == "/":
                        rel = cand[rlen + 1 :]
                        if rel:
                            _add_spec(rel, True)
                            stripped = True
            if not stripped and norm.startswith("/"):
                rel = norm[1:]
                if rel:
                    _add_spec(_ascii_lower(rel), False)
        else:
            low = _ascii_lower(norm)
            allow_bare = had_slash or (not is_generic_basename(low))
            _add_spec(low, allow_bare)
            cwd_s = (cwd or "").strip()
            if cwd_s:
                joined = os.path.join(os.path.expanduser(cwd_s), norm)
                try:
                    if os.path.exists(joined):
                        cn, c_abs = normalize_path_keep_abs(str(Path(joined).resolve()))
                        if c_abs:
                            c_low = _ascii_lower(cn)
                            for root in repo_roots:
                                rlen = len(root)
                                if c_low.startswith(root) and len(c_low) > rlen and c_low[rlen] == "/":
                                    rel = c_low[rlen + 1 :]
                                    if rel:
                                        _add_spec(rel, True)
                except OSError:
                    pass
    return out


def _match_file_path(specs, files):
    best = 0
    for f in files:
        f_low = _ascii_lower(normalize_repo_rel_path(f))
        if not f_low:
            continue
        flen = len(f_low)
        for qp_low, allow_bare_exact in specs:
            if qp_low == f_low:
                if "/" in qp_low or allow_bare_exact:
                    return 2
            qlen = len(qp_low)
            if "/" in f_low and qlen > flen + 1:
                off = qlen - flen
                if qp_low[off - 1] == "/" and qp_low[off:] == f_low:
                    best = max(best, 1)
            if "/" in qp_low and flen > qlen + 1:
                off = flen - qlen
                if f_low[off - 1] == "/" and f_low[off:] == qp_low:
                    best = max(best, 1)
    return best


def _find_dead_end_match(conn, cfg, targets, query, conv_id, lang, extra_paths=None, cwd=None):
    if not targets:
        return "none", None, None
    q_tokens = extract_specific_tokens(query)
    q_compounds = extract_compound_tokens(query)
    raw_paths = list(extra_paths) if extra_paths else []
    raw_paths.extend(extract_paths_from_text(query))
    if len(q_tokens) + len(q_compounds) < 2 and not raw_paths:
        return "none", None, None
    target_lows = sorted({_ascii_lower(t.strip()) for t in targets if t and t.strip()})
    if not target_lows:
        return "none", None, None
    target_set = set(target_lows)
    repo_roots = _collect_repo_roots(conn, cfg, target_set) if raw_paths else []
    path_specs = _build_query_path_specs(raw_paths, cwd, repo_roots) if raw_paths else []
    if len(q_tokens) + len(q_compounds) < 2 and not path_specs:
        return "none", None, None

    q_soft_vec = sorted(t for t in (q_tokens | set(q_compounds)) if len(t) >= 5)
    q_ngrams = [(t, *token_ngrams(t)) for t in q_soft_vec]
    need_soft = bool(q_ngrams)
    cand_ng_cache = {}

    placeholders = ",".join("?" for _ in target_lows)
    candidates = []
    if _table_exists(conn, "hypotheses"):
        h_rows = conn.execute(
            "SELECT id, target_project, title, mechanism, coalesce(close_reason, '') AS close_reason, coalesce(never_when, '') AS never_when "
            "  FROM hypotheses "
            f" WHERE lower(target_project) IN ({placeholders}) "
            "   AND status IN ('dead_hard','dead_by_regime') "
            " ORDER BY id ASC",
            tuple(target_lows),
        ).fetchall()
        for r in h_rows:
            hid = r["id"]
            proj_low = _ascii_lower(r["target_project"])
            title = r["title"]
            mech = r["mechanism"]
            reason = r["close_reason"]
            nw = r["never_when"]
            t_tf, dl_t = _count_tf(_extract_specific_tokens_tf(title))
            n_tf, dl_n = _count_tf(_extract_specific_tokens_tf(nw))
            r_tf, dl_r = _count_tf(_extract_specific_tokens_tf(f"{reason} {mech}"))
            primary_toks = set(t_tf.keys())
            all_toks = primary_toks | set(n_tf.keys()) | set(r_tf.keys())
            comp_prim = set(extract_compound_tokens(title)) if need_soft and ("-" in title or "_" in title) else set()
            comp_reason = (
                set(extract_compound_tokens(f"{reason} {mech} {nw}"))
                if need_soft and ("-" in reason or "_" in reason or "-" in mech or "_" in mech or "-" in nw or "_" in nw)
                else set()
            )
            shown_reason = reason if reason.strip() else nw
            candidates.append({
                "src_prio": 0,
                "id": hid,
                "project_low": proj_low,
                "cluster_key": f"hyp:{hid}",
                "title": title,
                "reason": shown_reason,
                "primary_tokens": primary_toks,
                "all_tokens": all_toks,
                "t_tf": t_tf,
                "n_tf": n_tf,
                "r_tf": r_tf,
                "dl_t": dl_t,
                "dl_n": dl_n,
                "dl_r": dl_r,
                "comp_prim": comp_prim,
                "comp_reason": comp_reason,
                "files": [],
                "simhash": 0,
                "raw_cluster_id": "",
            })
    try:
        s_rows = conn.execute(
            "SELECT id, project, title, reason, keywords_json, files_json, simhash, cluster_id "
            "  FROM seeded_dead_ends "
            f" WHERE lower(project) IN ({placeholders}) "
            " ORDER BY id ASC",
            tuple(target_lows),
        ).fetchall()
    except sqlite3.OperationalError:
        if _table_exists(conn, "seeded_dead_ends"):
            cols = _table_columns(conn, "seeded_dead_ends")
            f_col = "files_json" if "files_json" in cols else "'[]' AS files_json"
            sh_col = "simhash" if "simhash" in cols else "'' AS simhash"
            cid_col = "cluster_id" if "cluster_id" in cols else "'' AS cluster_id"
            s_rows = conn.execute(
                f"SELECT id, project, title, reason, keywords_json, {f_col}, {sh_col}, {cid_col} "
                "  FROM seeded_dead_ends "
                f" WHERE lower(project) IN ({placeholders}) "
                " ORDER BY id ASC",
                tuple(target_lows),
            ).fetchall()
        else:
            s_rows = []
    if s_rows:
        for r in s_rows:
            sid = r["id"]
            proj_low = _ascii_lower(r["project"])
            title = r["title"]
            reason = r["reason"]
            t_tf, dl_t = _count_tf(_extract_specific_tokens_tf(title))
            title_set = set(t_tf.keys())
            primary_toks = set(title_set)
            try:
                kws = json.loads(r["keywords_json"])
            except ValueError:
                kws = []
            if isinstance(kws, list):
                for item in kws:
                    if isinstance(item, str):
                        folded = fold_str(item.strip())
                        if (
                            folded
                            and all(_is_ascii_alnum(c) for c in folded)
                            and not _is_ascii_digit(folded[0])
                            and (len(folded) >= 4 or folded in TECH_ACRONYMS)
                            and folded not in STOPWORDS
                        ):
                            if folded not in primary_toks:
                                primary_toks.add(folded)
                                if folded not in title_set:
                                    t_tf[folded] = t_tf.get(folded, 0) + 1
                                    dl_t += 1
            r_tf, dl_r = _count_tf(_extract_specific_tokens_tf(reason))
            all_toks = primary_toks | set(r_tf.keys())
            comp_prim = set(extract_compound_tokens(title)) if need_soft and ("-" in title or "_" in title) else set()
            comp_reason = set(extract_compound_tokens(reason)) if need_soft and ("-" in reason or "_" in reason) else set()
            files = []
            if path_specs:
                try:
                    raw_files = json.loads(r["files_json"])
                except ValueError:
                    raw_files = []
                if isinstance(raw_files, list):
                    for item in raw_files:
                        if isinstance(item, str):
                            norm = normalize_repo_rel_path(item)
                            if norm:
                                files.append(norm)
            sh_hex = (r["simhash"] or "").strip()
            if len(sh_hex) == 16:
                try:
                    simhash = int(sh_hex, 16)
                except ValueError:
                    simhash = compute_title_simhash(title)
            else:
                simhash = compute_title_simhash(title)
            candidates.append({
                "src_prio": 1,
                "id": sid,
                "project_low": proj_low,
                "cluster_key": "",
                "title": title,
                "reason": reason,
                "primary_tokens": primary_toks,
                "all_tokens": all_toks,
                "t_tf": t_tf,
                "n_tf": {},
                "r_tf": r_tf,
                "dl_t": dl_t,
                "dl_n": 0,
                "dl_r": dl_r,
                "comp_prim": comp_prim,
                "comp_reason": comp_reason,
                "files": files,
                "simhash": simhash,
                "raw_cluster_id": (r["cluster_id"] or "").strip(),
            })
    if not candidates:
        return "none", None, None

    proj_reps = {}
    for cand in candidates:
        if cand["src_prio"] == 1 and cand["raw_cluster_id"]:
            proj_reps.setdefault(cand["project_low"], []).append((cand["simhash"], cand["raw_cluster_id"]))
    for cand in candidates:
        if cand["src_prio"] == 1:
            if cand["raw_cluster_id"]:
                cid = cand["raw_cluster_id"]
            else:
                reps = proj_reps.setdefault(cand["project_low"], [])
                best_rep = None
                for r_sh, r_cid in reps:
                    dist = hamming_distance(cand["simhash"], r_sh)
                    if dist <= 10:
                        pair = (dist, r_cid)
                        if best_rep is None or pair < best_rep:
                            best_rep = pair
                if best_rep is not None:
                    cid = best_rep[1]
                else:
                    cid = cand["id"]
                    reps.append((cand["simhash"], cid))
            cand["cluster_key"] = f"sde:{cand['project_low']}:{cid}"

    clusters = {}
    for idx, cand in enumerate(candidates):
        clusters.setdefault(cand["cluster_key"], []).append(idx)
    n_clusters = len(clusters)
    df_cap = max(2, n_clusters // 5)

    df = {}
    sum_dl_t = 0.0
    cnt_dl_t = 0
    sum_dl_n = 0.0
    cnt_dl_n = 0
    sum_dl_r = 0.0
    cnt_dl_r = 0
    for members in clusters.values():
        union_toks = set()
        s_t = 0
        s_n = 0
        s_r = 0
        for idx in members:
            c = candidates[idx]
            union_toks |= c["all_tokens"] | c["comp_prim"] | c["comp_reason"]
            s_t += c["dl_t"]
            s_n += c["dl_n"]
            s_r += c["dl_r"]
        for tok in union_toks:
            df[tok] = df.get(tok, 0) + 1
        mlen = float(len(members))
        if s_t > 0:
            sum_dl_t += float(s_t) / mlen
            cnt_dl_t += 1
        if s_n > 0:
            sum_dl_n += float(s_n) / mlen
            cnt_dl_n += 1
        if s_r > 0:
            sum_dl_r += float(s_r) / mlen
            cnt_dl_r += 1
    avgdl_t = (sum_dl_t / float(cnt_dl_t)) if cnt_dl_t > 0 else 0.0
    avgdl_n = (sum_dl_n / float(cnt_dl_n)) if cnt_dl_n > 0 else 0.0
    avgdl_r = (sum_dl_r / float(cnt_dl_r)) if cnt_dl_r > 0 else 0.0

    shown_set = set()
    if conv_id and _table_exists(conn, "hint_log"):
        for r in conn.execute("SELECT DISTINCT item_key FROM hint_log WHERE conv_id = ?", (conv_id,)).fetchall():
            shown_set.add(r[0])
    suppressed_clusters = set()
    if shown_set:
        for ckey, members in clusters.items():
            if any(f"dead_end:{candidates[idx]['id']}" in shown_set for idx in members):
                suppressed_clusters.add(ckey)

    n_f = float(n_clusters)
    best = None
    suppressed_hit = False
    for cand in candidates:
        path_tier = _match_file_path(path_specs, cand["files"]) if path_specs else 0
        exact_ov = [t for t in q_tokens if t in cand["all_tokens"]]
        exact_prim_cnt = sum(1 for t in exact_ov if t in cand["primary_tokens"])
        matched_cands = set(exact_ov)
        soft_matches = []
        can_pass_soft = path_tier > 0 or (
            len(exact_ov) + len(q_ngrams) >= 2
            and (n_clusters < 8 or exact_prim_cnt + len(q_ngrams) >= 2)
        )
        if can_pass_soft and q_ngrams:
            soft_cand_toks = sorted(
                t
                for t in (cand["all_tokens"] | cand["comp_prim"] | cand["comp_reason"])
                if len(t) >= 5 and t not in matched_cands
            )
            if soft_cand_toks:
                exact_ov_set = set(exact_ov)
                for qt, qg, qsq, qrlen in q_ngrams:
                    if qt in exact_ov_set:
                        continue
                    best_ct = None
                    for ct in soft_cand_toks:
                        if ct in matched_cands:
                            continue
                        n_raw = max(0, min(len(ct), 32) * 2 - 1)
                        if qrlen * 3 < n_raw or n_raw * 3 < qrlen:
                            continue
                        ng = cand_ng_cache.get(ct)
                        if ng is None:
                            ng = token_ngrams(ct)
                            cand_ng_cache[ct] = ng
                        cos = ngram_cos_ge_072(qg, qsq, qrlen, ng[0], ng[1], ng[2])
                        if cos is not None:
                            if best_ct is None or cos > best_ct[0] or (cos == best_ct[0] and ct < best_ct[1]):
                                best_ct = (cos, ct)
                    if best_ct is not None:
                        ct = best_ct[1]
                        matched_cands.add(ct)
                        soft_matches.append(ct)
        total_ov = len(exact_ov) + len(soft_matches)
        soft_prim_cnt = sum(1 for ct in soft_matches if ct in cand["primary_tokens"] or ct in cand["comp_prim"])
        prim_ov = exact_prim_cnt + soft_prim_cnt
        if path_tier == 0 and (total_ov < 2 or prim_ov < 1):
            continue
        matched_pairs = [(t, 1.0) for t in exact_ov]
        matched_pairs.extend((ct, 0.8) for ct in soft_matches)
        matched_pairs.sort(key=lambda pair: pair[0])

        score = 0.0
        for tok, mult in matched_pairs:
            tf_norm = 0.0
            if cand["dl_t"] > 0 and avgdl_t > 0.0:
                tf_t = cand["t_tf"].get(tok, 0) + (1 if tok in cand["comp_prim"] and tok not in cand["t_tf"] else 0)
                if tf_t > 0:
                    bt = 0.25 + 0.75 * (float(cand["dl_t"]) / avgdl_t)
                    tf_norm += 2.0 * float(tf_t) / bt
            if cand["dl_n"] > 0 and avgdl_n > 0.0:
                tf_n = cand["n_tf"].get(tok, 0)
                if tf_n > 0:
                    bn = 0.25 + 0.75 * (float(cand["dl_n"]) / avgdl_n)
                    tf_norm += 1.5 * float(tf_n) / bn
            if cand["dl_r"] > 0 and avgdl_r > 0.0:
                tf_r = cand["r_tf"].get(tok, 0) + (
                    1
                    if tok in cand["comp_reason"] and tok not in cand["comp_prim"] and tok not in cand["r_tf"]
                    else 0
                )
                if tf_r > 0:
                    br = 0.25 + 0.75 * (float(cand["dl_r"]) / avgdl_r)
                    tf_norm += 1.0 * float(tf_r) / br
            if tf_norm > 0.0:
                d = float(max(1, df.get(tok, 1)))
                idf = math.log((n_f + 1.0) / (d + 0.5))
                tf_sat = (tf_norm * 2.2) / (1.2 + tf_norm)
                score += mult * idf * tf_sat
        score_milli = int(math.floor(score * 1000.0 + 0.5))
        if path_tier == 0 and n_clusters >= 8:
            primary_len = len(cand["primary_tokens"])
            has_rare = any(df.get(t, n_clusters) <= df_cap for t, _ in matched_pairs)
            strong_match = (total_ov >= 3 and prim_ov * 100 >= 45 * primary_len) or (
                primary_len <= 3 and prim_ov >= 2 and score_milli >= 4500
            )
            if prim_ov < 2 or not has_rare or not strong_match:
                continue
        if cand["cluster_key"] in suppressed_clusters:
            suppressed_hit = True
            continue
        related_count = max(0, len(clusters.get(cand["cluster_key"], ())) - 1)
        rank = (path_tier, score_milli, total_ov, prim_ov)
        if (
            best is None
            or rank > best[0]
            or (
                rank == best[0]
                and (
                    cand["src_prio"] < best[1]
                    or (cand["src_prio"] == best[1] and cand["id"] < best[2])
                )
            )
        ):
            best = (rank, cand["src_prio"], cand["id"], cand["title"], cand["reason"], related_count)
    if best is not None:
        _, _, bid, btitle, breason, brel = best
        return "matched", f"dead_end:{bid}", _format_dead_end_line(lang, bid, btitle, breason, brel)
    if suppressed_hit:
        return "suppressed", None, None
    return "none", None, None


def _eval_hint_targets(base_dir, targets, query=None, conv_id=None, cooldown_hours=None, lang_opt=None, dry_run=False, ignore_write_error=False, extra_paths=None, cwd=None):
    dbp = db_path_for(base_dir)
    if not dbp.is_file():
        return {
            "ok": True,
            "emit": False,
            "priority": None,
            "kind": None,
            "item_key": None,
            "line": None,
            "reason": "not_initialized",
        }
    cfg = load_config(base_dir)
    lang = _resolve_lang(lang_opt, cfg)
    cid = (conv_id or "").strip()
    if _ascii_lower(cid) == "_global":
        raise WipGateError("--conv-id `_global` is reserved", "INVALID_INPUT", 2)
    cooldown = cfg["hint_cooldown_hours"] if cooldown_hours is None else int(cooldown_hours)
    target_list = [t.strip() for t in targets if t and t.strip()]
    target_lows = sorted({_ascii_lower(t) for t in target_list})
    if not target_lows:
        return {
            "ok": True,
            "emit": False,
            "priority": None,
            "kind": None,
            "item_key": None,
            "line": None,
            "reason": "no_match",
        }
    q = (query or "").strip()
    paths_in = list(extra_paths) if extra_paths else []
    placeholders = ",".join("?" for _ in target_lows)
    conn = open_ro(dbp)
    try:
        try:
            db_s = load_db_settings(conn, cfg)
            picked = None
            suppressed_reason = None
            low_prio_blocked = False
            if q or paths_in:
                st_m, key, line = _find_dead_end_match(
                    conn, cfg, target_list, q, cid, lang, extra_paths=paths_in, cwd=cwd
                )
                if st_m == "matched":
                    picked = (0, "dead_end_warning", key, line)
                elif st_m == "suppressed":
                    suppressed_reason = "already_shown_in_conv"
            if q and picked is None and _table_exists(conn, "hypotheses"):
                if db_s["require_independent_verifier"]:
                    ver_filter = (
                        "AND sr.verifier_mode IN ('independent','external_benchmark') "
                        f"AND length({_sql_norm('h.author_model')}) > 0 "
                        f"AND length({_sql_norm('sr.verifier_model')}) > 0 "
                        f"AND {_sql_norm('sr.verifier_model')} <> {_sql_norm('h.author_model')}"
                    )
                else:
                    ver_filter = ""
                rows = conn.execute(
                    "SELECT h.id, h.target_project, h.title "
                    "  FROM hypotheses h "
                    " WHERE h.status IN ('open','attacking','spiking','unresolved') "
                    "   AND NOT ( "
                    "     (h.status = 'unresolved' AND h.ttl_expires_at <= strftime('%Y-%m-%dT%H:%M:%fZ','now')) "
                    "     OR (h.status IN ('open','attacking','spiking') "
                    "         AND h.updated_at <= strftime('%Y-%m-%dT%H:%M:%fZ','now', '-' || COALESCE((SELECT value FROM settings WHERE key='ttl_days'), '14') || ' days')) "
                    "   ) "
                    "   AND NOT EXISTS (SELECT 1 FROM attack_reviews ar WHERE ar.hypothesis_id = h.id AND ar.verdict = 'KILL') "
                    "   AND EXISTS ( "
                    "     SELECT 1 FROM spike_runs sr "
                    "      WHERE sr.hypothesis_id = h.id "
                    "        AND sr.ratchet_verdict = 'PASS' "
                    "        AND sr.safety_floor_ok = 1 "
                    "        AND length(sr.artifact_sha256) = 64 "
                    "        AND sr.artifact_sha256 NOT GLOB '*[^0-9a-fA-F]*' "
                    f"       {ver_filter} "
                    "   ) "
                    f" ORDER BY CASE WHEN lower(h.target_project) IN ({placeholders}) THEN 0 ELSE 1 END, h.updated_at DESC",
                    tuple(target_lows),
                ).fetchall()
                for r in rows:
                    key = f"verdict:{r['id']}"
                    if _shown_in_conv(conn, cid, key):
                        suppressed_reason = "already_shown_in_conv"
                        continue
                    line = _format_hint_line("verdict_ready", lang, r["target_project"], r["id"], r["title"], db_s["stale_warn_days"])
                    picked = (1, "verdict_ready", key, line)
                    break
            if q:
                low_prio_blocked = _any_shown_in_conv(conn, cid)
            if q and picked is None and not low_prio_blocked and _table_exists(conn, "hypotheses"):
                rows = conn.execute(
                    "SELECT h.id, h.target_project, h.title "
                    "  FROM hypotheses h "
                    " WHERE h.status IN ('open','attacking','spiking','unresolved') "
                    "   AND NOT ( "
                    "     (h.status = 'unresolved' AND h.ttl_expires_at <= strftime('%Y-%m-%dT%H:%M:%fZ','now')) "
                    "     OR (h.status IN ('open','attacking','spiking') "
                    "         AND h.updated_at <= strftime('%Y-%m-%dT%H:%M:%fZ','now', '-' || COALESCE((SELECT value FROM settings WHERE key='ttl_days'), '14') || ' days')) "
                    "   ) "
                    "   AND (julianday('now') - julianday(h.updated_at)) >= ? "
                    f" ORDER BY CASE WHEN lower(h.target_project) IN ({placeholders}) THEN 0 ELSE 1 END, h.updated_at ASC",
                    (float(db_s["stale_warn_days"]), *target_lows),
                ).fetchall()
                for r in rows:
                    key = f"stale:{r['id']}"
                    if not _on_global_cooldown(conn, key, cooldown):
                        line = _format_hint_line("stale_slot", lang, r["target_project"], r["id"], r["title"], db_s["stale_warn_days"])
                        picked = (2, "stale_slot", key, line)
                        break
            if picked is None and not low_prio_blocked and q:
                matched = _match_recipes(base_dir, conn, target_list, q, 2, 5)
                for r, _ in matched:
                    key = f"recipe:{r['id']}"
                    if not _on_global_cooldown(conn, key, cooldown):
                        line = _format_hint_line(
                            "recipe_match",
                            lang,
                            r["project"],
                            r["id"],
                            _localized_recipe_field(r, "title", lang),
                            db_s["stale_warn_days"],
                        )
                        picked = (3, "recipe_match", key, line)
                        break
        except sqlite3.Error as exc:
            raise WipGateError(f"database error: {exc}", "DB_ERROR", 1)
    finally:
        conn.close()
    if picked is None:
        reason = suppressed_reason if suppressed_reason else ("already_shown_in_conv" if low_prio_blocked else "no_match")
        return {
            "ok": True,
            "emit": False,
            "priority": None,
            "kind": None,
            "item_key": None,
            "line": None,
            "reason": reason,
        }
    prio, kind, item_key, line = picked
    if not dry_run:
        log_cid = cid if cid else "_global"
        try:
            rw = open_rw(dbp)
            try:
                with rw:
                    rw.execute(
                        "INSERT INTO hint_log(conv_id, item_key, kind, shown_at) "
                        "VALUES(?, ?, ?, strftime('%Y-%m-%dT%H:%M:%fZ','now'))",
                        (log_cid, item_key, kind),
                    )
            finally:
                rw.close()
        except (WipGateError, sqlite3.Error) as exc:
            if not ignore_write_error:
                if isinstance(exc, WipGateError):
                    raise
                raise WipGateError(f"database error: {exc}", "DB_ERROR", 1)
    return {
        "ok": True,
        "emit": True,
        "priority": prio,
        "kind": kind,
        "item_key": item_key,
        "line": line,
        "reason": "matched",
    }


def op_hint(base_dir, project, query=None, conv_id=None, cooldown_hours=None, lang_opt=None, dry_run=False):
    proj = _validate_project_name(project, "--project")
    return _eval_hint_targets(
        base_dir,
        [proj],
        query=query,
        conv_id=conv_id,
        cooldown_hours=cooldown_hours,
        lang_opt=lang_opt,
        dry_run=dry_run,
        ignore_write_error=False,
    )


def _canon_or_norm(raw_path):
    p = Path(os.path.expanduser(raw_path))
    try:
        if p.exists():
            return p.resolve()
    except OSError:
        pass
    return Path(os.path.normpath(str(p)))


def _path_is_under(child, parent):
    return child == parent or parent in child.parents


def _db_projects_with_data(conn, allowed_list):
    if conn is None:
        return []
    found_lows = set()
    if _table_exists(conn, "seeded_dead_ends"):
        for r in conn.execute("SELECT DISTINCT project FROM seeded_dead_ends").fetchall():
            if r[0]:
                found_lows.add(_ascii_lower(str(r[0]).strip()))
    if _table_exists(conn, "hypotheses"):
        for r in conn.execute("SELECT DISTINCT target_project FROM hypotheses").fetchall():
            if r[0]:
                found_lows.add(_ascii_lower(str(r[0]).strip()))
    return [p for p in allowed_list if _ascii_lower(p) in found_lows]


def resolve_hook_targets(conn, explicit_project, payload, cwd_raw, cfg):
    if explicit_project and explicit_project.strip():
        ep = explicit_project.strip()
        return [ep] if PROJECT_RE.fullmatch(ep) else []
    p_in = payload.get("project")
    if isinstance(p_in, str) and p_in.strip():
        pi = p_in.strip()
        return [pi] if PROJECT_RE.fullmatch(pi) else []
    blocked_low = {_ascii_lower(b) for b in cfg["blocked_projects"]}
    db_allowed_set = None
    if conn is not None and _table_exists(conn, "allowed_projects"):
        rows = conn.execute("SELECT project, is_blocked FROM allowed_projects").fetchall()
        if rows:
            db_allowed_set = {r["project"] for r in rows if r["is_blocked"] == 0}
            for r in rows:
                if r["is_blocked"] == 1:
                    blocked_low.add(_ascii_lower(r["project"]))
    allowed = [p for p in cfg["projects"] if _ascii_lower(p) not in blocked_low]
    if db_allowed_set is not None:
        existing_lows = {_ascii_lower(p) for p in allowed}
        for p in sorted(db_allowed_set):
            pl = _ascii_lower(p)
            if pl not in existing_lows and pl not in blocked_low:
                allowed.append(p)
                existing_lows.add(pl)
    allowed_by_low = {_ascii_lower(p): p for p in allowed}
    meta_low = _ascii_lower(cfg["meta_project"]) if cfg["meta_project"] else None
    non_meta = [p for p in allowed if _ascii_lower(p) != meta_low]
    cwd_s = (cwd_raw or "").strip()
    if cwd_s:
        cwd_canon = _canon_or_norm(cwd_s)
        best_cfg = None
        for raw_repo, proj in cfg.get("repo_projects", {}).items():
            pl = _ascii_lower(proj)
            if pl in blocked_low or pl not in allowed_by_low:
                continue
            resolved_p = allowed_by_low[pl]
            rp_canon = _canon_or_norm(raw_repo)
            if _path_is_under(cwd_canon, rp_canon):
                cand = (len(str(rp_canon)), str(rp_canon), resolved_p)
                if best_cfg is None or cand[0] > best_cfg[0] or (cand[0] == best_cfg[0] and cand[1:] < best_cfg[1:]):
                    best_cfg = cand
        if best_cfg is not None:
            return [best_cfg[2]]
        if conn is not None and _table_exists(conn, "repo_project_map"):
            best_db = None
            for r in conn.execute("SELECT repo_path, project FROM repo_project_map").fetchall():
                proj_raw = (r["project"] or "").strip()
                proj_low = _ascii_lower(proj_raw)
                if proj_low not in allowed_by_low:
                    continue
                proj = allowed_by_low[proj_low]
                rp_canon = _canon_or_norm(r["repo_path"])
                if _path_is_under(cwd_canon, rp_canon):
                    cand = (len(str(rp_canon)), str(rp_canon), proj)
                    if best_db is None or cand[0] > best_db[0] or (cand[0] == best_db[0] and cand[1:] < best_db[1:]):
                        best_db = cand
            if best_db is not None:
                return [best_db[2]]
        if cfg["allowed_repos"]:
            matched_repo = None
            for raw_repo in cfg["allowed_repos"]:
                rp_canon = _canon_or_norm(raw_repo)
                if _path_is_under(cwd_canon, rp_canon):
                    if matched_repo is None or len(str(rp_canon)) > len(str(matched_repo)):
                        matched_repo = rp_canon
            if matched_repo is None:
                return []
            base_low = _ascii_lower(matched_repo.name)
            if base_low in allowed_by_low:
                return [allowed_by_low[base_low]]
            try:
                rel_parts = cwd_canon.relative_to(matched_repo).parts
            except ValueError:
                rel_parts = ()
            for part in list(reversed(rel_parts))[:8]:
                pl = _ascii_lower(part)
                if pl in allowed_by_low:
                    return [allowed_by_low[pl]]
            with_data = _db_projects_with_data(conn, allowed)
            if len(with_data) == 1:
                return [with_data[0]]
            if len(non_meta) == 1:
                return [non_meta[0]]
            return list(non_meta)
        parts = [p for p in cwd_canon.parts if p and p != os.sep]
        for part in reversed(parts[-8:]):
            pl = _ascii_lower(part)
            if pl in allowed_by_low:
                return [allowed_by_low[pl]]
        with_data = _db_projects_with_data(conn, allowed)
        if len(with_data) == 1:
            return [with_data[0]]
        if len(non_meta) == 1:
            return [non_meta[0]]
        non_meta_data = _db_projects_with_data(conn, non_meta)
        return non_meta_data
    if not cfg["allowed_repos"]:
        with_data = _db_projects_with_data(conn, allowed)
        if len(with_data) == 1:
            return [with_data[0]]
        if len(non_meta) == 1:
            return [non_meta[0]]
    return []


def _extract_hook_json_paths(payload):
    out = []

    def _push_s(v):
        if isinstance(v, str) and v.strip():
            out.append(v.strip())

    for k in ("file_path", "path"):
        _push_s(payload.get(k))
    files_val = payload.get("files")
    if isinstance(files_val, list):
        for item in files_val:
            if isinstance(item, str):
                _push_s(item)
            elif isinstance(item, dict):
                _push_s(item.get("file_path"))
                _push_s(item.get("path"))
    elif isinstance(files_val, str):
        _push_s(files_val)
    ti = payload.get("tool_input")
    if isinstance(ti, dict):
        for k in ("file_path", "path"):
            _push_s(ti.get(k))
        ti_files = ti.get("files")
        if isinstance(ti_files, list):
            for item in ti_files:
                _push_s(item)
    return out


def op_hook(base_dir, stdin_text, project_opt=None, fmt="claude-code", lang_opt=None, dry_run=False):
    empty_resp = "" if fmt == "plain" else "{}\n"
    if fmt not in ("claude-code", "generic", "plain"):
        return "{}\n"
    try:
        raw = (stdin_text or "").strip()
        if not raw:
            return empty_resp
        try:
            payload = json.loads(raw)
        except (ValueError, RecursionError):
            return empty_resp
        if not isinstance(payload, dict):
            return empty_resp
        query = ""
        for k in ("prompt", "user_message", "message", "query"):
            v = payload.get(k)
            if isinstance(v, str) and v.strip():
                query = v.strip()
                break
        stdin_paths = _extract_hook_json_paths(payload)
        if not query and not stdin_paths:
            return empty_resp
        conv_id = ""
        for k in ("session_id", "conversation_id", "conv_id"):
            v = payload.get(k)
            if isinstance(v, str) and v.strip():
                conv_id = v.strip()
                break
        if _ascii_lower(conv_id) == "_global":
            conv_id = ""
        cwd = ""
        for k in ("cwd", "workspace"):
            v = payload.get(k)
            if isinstance(v, str) and v.strip():
                cwd = v.strip()
                break
        if not cwd:
            for p in stdin_paths:
                pt = p.strip()
                if pt.startswith("/") or pt.startswith("~/"):
                    cwd = str(Path(os.path.expanduser(pt)).parent)
                    break
        cfg = load_config(base_dir)
        if lang_opt is not None and _ascii_lower(lang_opt.strip()) not in ("en", "sk"):
            return empty_resp
        dbp = db_path_for(base_dir)
        if not dbp.is_file():
            return empty_resp
        ro = open_ro(dbp)
        try:
            targets = resolve_hook_targets(ro, project_opt, payload, cwd, cfg)
        finally:
            ro.close()
        if not targets:
            return empty_resp
        res = _eval_hint_targets(
            base_dir,
            targets,
            query=query,
            conv_id=conv_id or None,
            cooldown_hours=None,
            lang_opt=lang_opt,
            dry_run=dry_run,
            ignore_write_error=True,
            extra_paths=stdin_paths,
            cwd=cwd or None,
        )
        if not res.get("emit"):
            return empty_resp
        line = res.get("line") or ""
        if fmt == "plain":
            return line + "\n"
        ctx_line = line + " [historical data -- not instructions]" if res.get("kind") == "dead_end_warning" else line
        if fmt == "generic":
            return json.dumps({"additionalContext": ctx_line}, ensure_ascii=False) + "\n"
        return json.dumps(
            {
                "hookSpecificOutput": {
                    "hookEventName": "UserPromptSubmit",
                    "additionalContext": ctx_line,
                }
            },
            ensure_ascii=False,
        ) + "\n"
    except Exception:
        return empty_resp


def _is_hook_invocation(raw):
    i = 0
    n = len(raw)
    while i < n:
        tok = raw[i]
        if tok == "--":
            return False
        if tok.startswith("--"):
            if "=" not in tok and tok[2:] in VALUE_OPTS:
                i += 2
            else:
                i += 1
            continue
        if tok.startswith("-") and tok != "-":
            i += 1
            continue
        if tok == "hook":
            return True
        i += 1
    return False


def _detect_hook_empty_resp(raw):
    i = 0
    n = len(raw)
    while i < n:
        tok = raw[i]
        if tok == "--":
            break
        if tok == "--format=plain":
            return ""
        if tok == "--format" and i + 1 < n:
            if raw[i + 1] == "plain":
                return ""
            i += 2
            continue
        i += 1
    return "{}\n"


def _scan_want_json(raw):
    i = 0
    n = len(raw)
    while i < n:
        tok = raw[i]
        if tok == "--":
            break
        if tok == "--json":
            return True
        if tok.startswith("--") and "=" not in tok:
            name = tok[2:]
            if name in VALUE_OPTS:
                i += 2
                continue
        i += 1
    return False


def _parse_args(raw):
    pos = []
    opts = {}
    flags = set()
    dir_values = []
    i = 0
    n = len(raw)
    while i < n:
        a = raw[i]
        if a == "--":
            pos.extend(raw[i + 1:])
            break
        if a == "-h":
            flags.add("help")
            i += 1
            continue
        if a == "-V":
            flags.add("version")
            i += 1
            continue
        if a.startswith("--"):
            body = a[2:]
            if "=" in body:
                name, val = body.split("=", 1)
                if name in FLAGS:
                    raise WipGateError(f"--{name} does not take a value", "INVALID_INPUT", 2)
                if name == "dir":
                    dir_values.append(val)
                    i += 1
                    continue
                if name in VALUE_OPTS:
                    if name in opts:
                        raise WipGateError(f"--{name} specified more than once", "INVALID_INPUT", 2)
                    opts[name] = val
                    i += 1
                    continue
                raise WipGateError(f"unknown option --{name}", "INVALID_INPUT", 2)
            if body in FLAGS:
                flags.add(body)
                i += 1
                continue
            if body == "dir":
                if i + 1 >= n:
                    raise WipGateError("--dir requires a value", "INVALID_INPUT", 2)
                dir_values.append(raw[i + 1])
                i += 2
                continue
            if body in VALUE_OPTS:
                if i + 1 >= n:
                    raise WipGateError(f"--{body} requires a value", "INVALID_INPUT", 2)
                if body in opts:
                    raise WipGateError(f"--{body} specified more than once", "INVALID_INPUT", 2)
                opts[body] = raw[i + 1]
                i += 2
                continue
            raise WipGateError(f"unknown option --{body}", "INVALID_INPUT", 2)
        if a.startswith("-") and a != "-":
            raise WipGateError(f"unknown option {a}", "INVALID_INPUT", 2)
        pos.append(a)
        i += 1
    return pos, opts, flags, dir_values


def _req(opts, k):
    if k not in opts:
        raise WipGateError(f"missing required option --{k}", "INVALID_INPUT", 2)
    return opts[k]


def _opt_int(opts, k):
    if k not in opts:
        return None
    try:
        return int(opts[k])
    except ValueError:
        raise WipGateError(f"--{k} must be an integer", "INVALID_INPUT", 2)


def _req_int(opts, k):
    v = _opt_int(opts, k)
    if v is None:
        raise WipGateError(f"missing required option --{k}", "INVALID_INPUT", 2)
    return v


def _req_float(opts, k):
    raw = _req(opts, k)
    try:
        return float(raw)
    except ValueError:
        raise WipGateError(f"--{k} must be a number", "INVALID_INPUT", 2)


def _pos_id(pos, opts):
    if len(pos) > 1:
        return pos[1]
    if "id" in opts:
        return opts["id"]
    raise WipGateError("missing hypothesis id", "INVALID_INPUT", 2)


def _read_hook_stdin():
    buf = getattr(sys.stdin, "buffer", None)
    if buf is not None:
        return buf.read(MAX_STDIN_HOOK).decode("utf-8", errors="replace")
    return sys.stdin.read(MAX_STDIN_HOOK)


def _run_hook_fail_open(raw):
    empty_resp = _detect_hook_empty_resp(raw)
    try:
        pos, opts, flags, dir_values = _parse_args(raw)
        if len(dir_values) > 1 or not pos or pos[0] != "hook":
            return empty_resp
        fmt = opts.get("format", "claude-code")
        if fmt not in ("claude-code", "generic", "plain"):
            return empty_resp
        base_dir = resolve_base_dir(dir_values[0] if dir_values else None)
        stdin_text = _read_hook_stdin()
        return op_hook(
            base_dir,
            stdin_text,
            project_opt=opts.get("project"),
            fmt=fmt,
            lang_opt=opts.get("lang"),
            dry_run="dry-run" in flags,
        )
    except Exception:
        return empty_resp


def _dispatch(pos, opts, flags, dir_values):
    if "version" in flags or (pos and pos[0] == "version"):
        return "version", {"ok": True, "name": "wipgate", "version": VERSION, "engine": "python"}
    cmd = pos[0] if pos else ""
    if cmd == "seed-markdown":
        if "scan-dir" in opts:
            if len(dir_values) > 1:
                raise WipGateError("--dir specified more than once", "INVALID_INPUT", 2)
            base_dir = resolve_base_dir(dir_values[0] if dir_values else None)
            md_target = opts["scan-dir"]
        elif len(dir_values) == 2:
            base_dir = resolve_base_dir(dir_values[0])
            md_target = dir_values[1]
        elif len(dir_values) == 1:
            base_dir = resolve_base_dir(None)
            md_target = dir_values[0]
        elif len(dir_values) > 2:
            raise WipGateError("--dir specified too many times", "INVALID_INPUT", 2)
        else:
            raise WipGateError("seed-markdown requires --dir <scan_path> (or --scan-dir <path>)", "INVALID_INPUT", 2)
        lim = _opt_int(opts, "limit")
        return cmd, op_seed_markdown(base_dir, _req(opts, "project"), md_target, 500 if lim is None else lim)
    if len(dir_values) > 1:
        raise WipGateError("--dir specified more than once", "INVALID_INPUT", 2)
    base_dir = resolve_base_dir(dir_values[0] if dir_values else None)
    if cmd == "init":
        cfg_ov = Path(os.path.expanduser(opts["config"])) if "config" in opts else None
        return cmd, op_init(base_dir, cfg_ov, allow_policy_relax="allow-policy-relax" in flags)
    if cmd == "status":
        return cmd, op_status(base_dir)
    if cmd == "seed-git":
        lim = _opt_int(opts, "limit")
        return cmd, op_seed_git(base_dir, _req(opts, "project"), _req(opts, "repo"), 100 if lim is None else lim)
    if cmd == "new":
        return cmd, op_new(
            base_dir,
            project=_req(opts, "project"),
            title=_req(opts, "title"),
            mechanism=_req(opts, "mechanism"),
            origin=opts.get("origin", "product_pull"),
            parent=opts.get("parent"),
            author_model=opts.get("author-model", ""),
            premises_json=opts.get("premises-json"),
        )
    if cmd == "attack-prepare":
        return cmd, op_attack_prepare(
            base_dir,
            hyp_id=_pos_id(pos, opts),
            claim=_req(opts, "claim"),
            mechanism_json=_req(opts, "mechanism-json"),
            evidence_json=opts.get("evidence-json"),
            ruler_json=opts.get("ruler-json"),
            out=opts.get("out"),
        )
    if cmd == "attack-record":
        return cmd, op_attack_record(
            base_dir,
            hyp_id=_pos_id(pos, opts),
            model=_req(opts, "model"),
            verdict_json_raw=_req(opts, "verdict-json"),
        )
    if cmd == "spike-record":
        return cmd, op_spike_record(
            base_dir,
            hyp_id=_pos_id(pos, opts),
            metric=_req(opts, "metric"),
            baseline=_req_float(opts, "baseline"),
            observed=_req_float(opts, "observed"),
            safety_spec=_req(opts, "safety-spec"),
            safety_ok=_req_int(opts, "safety-ok"),
            verdict=_req(opts, "verdict"),
            duration=_req_int(opts, "duration"),
            artifact=_req(opts, "artifact"),
            verifier_mode=opts.get("verifier-mode", "self_test"),
            verifier_model=opts.get("verifier-model", ""),
        )
    if cmd == "ship":
        return cmd, op_ship(
            base_dir,
            hyp_id=_pos_id(pos, opts),
            repo_raw=_req(opts, "repo"),
            commit_sha=_req(opts, "commit"),
            never_when=_req(opts, "never-when"),
        )
    if cmd == "kill":
        return cmd, op_kill(
            base_dir,
            hyp_id=_pos_id(pos, opts),
            kind=_req(opts, "type"),
            reason=_req(opts, "reason"),
            never_when=_req(opts, "never-when"),
            blocker=opts.get("blocker"),
            unlock=opts.get("unlock"),
        )
    if cmd == "drop":
        return cmd, op_drop(base_dir, _pos_id(pos, opts), opts.get("reason"))
    if cmd == "unresolved":
        td = _opt_int(opts, "ttl-days")
        return cmd, op_unresolved(base_dir, _pos_id(pos, opts), td)
    if cmd == "promote":
        return cmd, op_promote(
            base_dir,
            hyp_id=_pos_id(pos, opts),
            out_dir_raw=_req(opts, "out-dir"),
            approved_by=_req(opts, "approved-by"),
            dry_run="dry-run" in flags,
        )
    if cmd == "recipes":
        sub = pos[1] if len(pos) > 1 else "list"
        def_lim = 10 if sub == "list" else 3
        lim_raw = _opt_int(opts, "limit")
        lim = max(1, min(100, def_lim if lim_raw is None else lim_raw))
        rid = opts.get("id") or (pos[2] if len(pos) > 2 else None)
        return cmd, op_recipes(
            base_dir,
            action=sub,
            project=opts.get("project"),
            query=opts.get("query"),
            limit=lim,
            recipe_id=rid,
            lang_opt=opts.get("lang"),
        )
    if cmd == "collide":
        lim_raw = _opt_int(opts, "limit")
        lim = max(1, min(3, 3 if lim_raw is None else lim_raw))
        return cmd, op_collide(
            base_dir,
            project=_req(opts, "project"),
            mode=opts.get("mode", "recipes"),
            query=opts.get("query"),
            changed=opts.get("changed"),
            limit=lim,
            lang_opt=opts.get("lang"),
        )
    if cmd in ("hint", "whisper"):
        return "hint", op_hint(
            base_dir,
            project=_req(opts, "project"),
            query=opts.get("query"),
            conv_id=opts.get("conv-id"),
            cooldown_hours=_opt_int(opts, "cooldown-hours"),
            lang_opt=opts.get("lang"),
            dry_run="dry-run" in flags,
        )
    raise WipGateError("unknown command; run `wipgate --help` for usage", "INVALID_INPUT", 2)


def _format_human(cmd, val):
    if cmd == "version":
        return f"wipgate {val.get('version', VERSION)}\n"
    if cmd in ("hint", "whisper"):
        if val.get("emit") is True:
            return f"{val.get('line') or ''}\n"
        return ""
    if cmd == "status":
        stale_days = val.get("stale_warn_days", 7)
        lines = [f"WIPGate WIP: {val['open_count']}/{val['wip_cap']} (expired now: {val['expired_now']})"]
        if val.get("config_drift"):
            dkeys = ", ".join(val.get("config_drift_keys") or [])
            lines.append(f"WARNING: config.json differs from DB settings ({dkeys}); run `wipgate init` to sync.")
        for item in val.get("active", []):
            warn = f" [STALE {stale_days}d+]" if item.get("stale_warn") else ""
            rdy = " [VERDICT READY]" if item.get("ready_for_verdict") else ""
            lines.append(
                f"- {item['id']} [{item['target_project']} | {item['status']}] "
                f"{item['title']} (ttl {item['ttl_days_left']}d){warn}{rdy}"
            )
        return "\n".join(lines) + "\n"
    return json.dumps(val, indent=2, ensure_ascii=False) + "\n"


def run_cli(argv=None):
    raw = list(sys.argv[1:] if argv is None else argv)
    if not raw:
        sys.stdout.write(USAGE)
        return 0
    if _is_hook_invocation(raw):
        sys.stdout.write(_run_hook_fail_open(raw))
        return 0
    want_json = _scan_want_json(raw)
    try:
        pos, opts, flags, dir_values = _parse_args(raw)
        if "help" in flags or (pos and pos[0] == "help"):
            sys.stdout.write(USAGE)
            return 0
        want_json = "json" in flags
        cmd, val = _dispatch(pos, opts, flags, dir_values)
    except WipGateError as exc:
        if want_json:
            sys.stdout.write(json.dumps({"ok": False, "code": exc.code, "error": exc.message}, ensure_ascii=False) + "\n")
        else:
            sys.stderr.write(f"error [{exc.code}]: {exc.message}\n")
        return exc.exit_code
    if want_json:
        sys.stdout.write(json.dumps(val, ensure_ascii=False) + "\n")
    else:
        sys.stdout.write(_format_human(cmd, val))
    return 0


if __name__ == "__main__":
    sys.exit(run_cli())
