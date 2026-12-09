import sys; sys.dont_write_bytecode = True
import ast
import io
import json
import os
import sqlite3
import stat
import subprocess
import tempfile
import tokenize
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT / "python"))
import wipgate

UNRELATED_PROMPTS = [
    "load the global config from disk",
    "update default config files and run tests",
    "refactor cli option parser for help text",
    "add unit test for empty json payload",
    "fix typo in readme installation section",
    "export csv summary of weekly build times",
    "bump rust edition and format imports",
    "validate email header format in signup form",
    "handle missing environment variable gracefully",
    "print version string with short flag",
    "sort output directory entries alphabetically",
    "add pagination offset to user listing api",
    "strip trailing whitespace before saving file",
    "parse iso date string in utc timezone",
    "return http 404 when record is absent",
    "add dark mode toggle to settings modal",
    "compress backup archive before upload",
    "retry transient dns lookup failure once",
    "check disk space before starting migration",
    "log request id on startup health check",
    "rename the customers table column",
    "add email column to customers table",
    "export monthly orders csv",
]


def _run_git(repo, *args):
    res = subprocess.run(
        ["git", "-C", str(repo), *args],
        shell=False,
        capture_output=True,
        text=True,
        check=True,
    )
    return res.stdout.strip()


def _init_git_repo(path):
    path.mkdir(parents=True, exist_ok=True)
    _run_git(path, "init", "-q")
    _run_git(path, "config", "user.email", "test@example.com")
    _run_git(path, "config", "user.name", "Test User")
    (path / "README.md").write_text("# Demo\n", encoding="utf-8")
    _run_git(path, "add", ".")
    _run_git(path, "commit", "-q", "-m", "docs: initial readme")
    md_sha = _run_git(path, "rev-parse", "HEAD")
    (path / "src").mkdir(exist_ok=True)
    (path / "src" / "engine.py").write_text("def run():\n    return 1\n", encoding="utf-8")
    _run_git(path, "add", ".")
    _run_git(path, "commit", "-q", "-m", "feat: add engine module")
    code_sha = _run_git(path, "rev-parse", "HEAD")
    return md_sha, code_sha


def _make_workspace(
    tmp_root,
    allowed_repos=None,
    require_indep=False,
    ttl_days=14,
    wip_cap=3,
    meta_wip_cap=1,
    projects=None,
    repo_projects=None,
):
    ws = Path(tmp_root) / "ws"
    cfg_path = Path(tmp_root) / "cfg.json"
    cfg = wipgate.default_config()
    if projects is not None:
        cfg["projects"] = list(projects)
    if allowed_repos is not None:
        cfg["allowed_repos"] = [str(r) for r in allowed_repos]
    if repo_projects is not None:
        cfg["repo_projects"] = dict(repo_projects)
    cfg["require_independent_verifier"] = bool(require_indep)
    cfg["ttl_days"] = int(ttl_days)
    cfg["wip_cap"] = int(wip_cap)
    cfg["meta_wip_cap"] = int(meta_wip_cap)
    cfg_path.write_text(json.dumps(cfg), encoding="utf-8")
    wipgate.op_init(ws, cfg_path)
    return ws


def _run_py_cli(args, stdin_bytes=None):
    return subprocess.run(
        [sys.executable, "-B", str(REPO_ROOT / "python" / "wipgate.py"), *args],
        input=stdin_bytes,
        shell=False,
        capture_output=True,
        timeout=15,
    )


class WipGateUnitTests(unittest.TestCase):
    def test_init_defaults_schema_v2_permissions_and_config_validation(self):
        self.assertEqual(len(wipgate.STOPWORDS), 492)
        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp) / "state"
            res = wipgate.op_init(ws)
            self.assertTrue(res["ok"])
            self.assertEqual(res["projects"], ["app", "lib", "infra"])
            self.assertEqual(res["meta_project"], "infra")
            self.assertEqual(res["blocked_projects"], ["meta", "theories"])
            cfg = wipgate.load_config(ws)
            self.assertNotIn("knowledge_socket", cfg)
            self.assertEqual(cfg["repo_projects"], {})
            self.assertFalse(cfg["require_independent_verifier"])
            self.assertEqual(cfg["hint_cooldown_hours"], 6)
            if os.name == "posix":
                self.assertEqual(stat.S_IMODE(ws.stat().st_mode), 0o700)
                self.assertEqual(stat.S_IMODE(wipgate.config_path_for(ws).stat().st_mode), 0o600)
                self.assertEqual(stat.S_IMODE(wipgate.db_path_for(ws).stat().st_mode), 0o600)
            conn = wipgate.open_ro(wipgate.db_path_for(ws))
            try:
                tables = conn.execute(
                    "SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'"
                ).fetchone()[0]
                triggers = conn.execute(
                    "SELECT COUNT(*) FROM sqlite_master WHERE type='trigger'"
                ).fetchone()[0]
                indexes = conn.execute(
                    "SELECT COUNT(*) FROM sqlite_master WHERE type='index' AND name NOT LIKE 'sqlite_%'"
                ).fetchone()[0]
                user_ver = conn.execute("PRAGMA user_version").fetchone()[0]
                self.assertEqual(tables, 12)
                self.assertEqual(triggers, 13)
                self.assertEqual(indexes, 8)
                self.assertEqual(user_ver, 2)
            finally:
                conn.close()
            parsed = wipgate.parse_config_dict({
                "projects": ["app", "infra"],
                "meta_project": "infra",
                "repo_projects": {"/tmp/r1": "app"},
                "wip_cap": 5,
                "meta_cap": 2,
                "ttl_days": 30,
                "whisper_cooldown_hours": 12,
            })
            self.assertEqual(parsed["wip_cap"], 5)
            self.assertEqual(parsed["meta_wip_cap"], 2)
            self.assertEqual(parsed["ttl_days"], 30)
            self.assertEqual(parsed["hint_cooldown_hours"], 12)
            self.assertEqual(parsed["repo_projects"], {"/tmp/r1": "app"})

            with self.assertRaises(wipgate.WipGateError):
                wipgate.parse_config_dict({"wip_cap": 11})
            for bad_repo in ("/", "///", "~", str(Path.home())):
                with self.assertRaises(wipgate.WipGateError) as ctx_r:
                    wipgate.parse_config_dict({"allowed_repos": [bad_repo]})
                self.assertIn("too broad", ctx_r.exception.message)
            for bad_proj in ("bad/proj", "bad\nproj", "-bad", ""):
                with self.assertRaises(wipgate.WipGateError):
                    wipgate.parse_config_dict({"projects": [bad_proj]})

    def test_v0_and_v1_migration_to_v2_is_idempotent(self):
        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp) / "legacy_v0"
            ws.mkdir(parents=True)
            dbp = wipgate.db_path_for(ws)
            conn = sqlite3.connect(str(dbp))
            try:
                conn.executescript(
                    """
                    CREATE TABLE allowed_projects (
                      project TEXT PRIMARY KEY,
                      is_meta INTEGER NOT NULL DEFAULT 0,
                      is_blocked INTEGER NOT NULL DEFAULT 0
                    );
                    INSERT INTO allowed_projects VALUES('app', 0, 0), ('infra', 1, 0), ('meta', 0, 1);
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
                    INSERT INTO hypotheses(id,target_project,origin_mode,title,mechanism,status,scope)
                    VALUES('WG-20260101-001','app','product_pull','Legacy slot one','Migrated from old v0 schema','open','app');
                    CREATE TABLE hypothesis_premises (
                      id INTEGER PRIMARY KEY,
                      hypothesis_id TEXT NOT NULL,
                      vault_source_id INTEGER,
                      role TEXT NOT NULL
                    );
                    INSERT INTO hypothesis_premises(hypothesis_id, vault_source_id, role)
                    VALUES('WG-20260101-001', 42, 'donor');
                    CREATE TABLE attack_reviews (
                      id INTEGER PRIMARY KEY,
                      hypothesis_id TEXT NOT NULL,
                      attacker_model TEXT NOT NULL,
                      blind_verified INTEGER NOT NULL,
                      verdict TEXT NOT NULL,
                      verdict_json TEXT NOT NULL,
                      created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now'))
                    );
                    CREATE TABLE spike_runs (
                      id INTEGER PRIMARY KEY,
                      hypothesis_id TEXT NOT NULL,
                      ruler_metric TEXT NOT NULL,
                      baseline_val REAL NOT NULL,
                      observed_val REAL,
                      delta_val REAL,
                      safety_floor_spec TEXT NOT NULL,
                      safety_floor_ok INTEGER NOT NULL,
                      ratchet_verdict TEXT NOT NULL,
                      duration_sec INTEGER NOT NULL,
                      artifact_path TEXT NOT NULL,
                      created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now'))
                    );
                    CREATE TABLE promotions (
                      id INTEGER PRIMARY KEY,
                      hypothesis_id TEXT NOT NULL UNIQUE,
                      outcome TEXT NOT NULL,
                      note_kind TEXT NOT NULL,
                      target_file_path TEXT NOT NULL,
                      card_sha256 TEXT NOT NULL,
                      approved_by TEXT NOT NULL,
                      promoted_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now'))
                    );
                    CREATE TABLE hint_log (
                      id INTEGER PRIMARY KEY,
                      conv_id TEXT NOT NULL,
                      item_key TEXT NOT NULL,
                      kind TEXT NOT NULL,
                      shown_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now'))
                    );
                    CREATE TABLE dismissed_recipes (
                      recipe_id TEXT PRIMARY KEY,
                      dismissed_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now'))
                    );
                    CREATE TRIGGER trg_target_project_immutable BEFORE UPDATE OF target_project ON hypotheses
                    BEGIN SELECT RAISE(ABORT, 'OLD'); END;
                    CREATE TRIGGER trg_attack_max_one_mutate BEFORE INSERT ON attack_reviews
                    BEGIN SELECT RAISE(ABORT, 'OLD'); END;
                    """
                )
                conn.commit()
            finally:
                conn.close()

            wipgate.op_init(ws)
            wipgate.op_init(ws)
            conn = wipgate.open_ro(dbp)
            try:
                self.assertEqual(conn.execute("PRAGMA user_version").fetchone()[0], 2)
                tables = conn.execute(
                    "SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'"
                ).fetchone()[0]
                triggers = conn.execute(
                    "SELECT COUNT(*) FROM sqlite_master WHERE type='trigger'"
                ).fetchone()[0]
                indexes = conn.execute(
                    "SELECT COUNT(*) FROM sqlite_master WHERE type='index' AND name NOT LIKE 'sqlite_%'"
                ).fetchone()[0]
                self.assertEqual(tables, 12)
                self.assertEqual(triggers, 13)
                self.assertEqual(indexes, 8)
                old_trgs = conn.execute(
                    "SELECT name FROM sqlite_master WHERE type='trigger' AND name IN ('trg_target_project_immutable','trg_attack_max_one_mutate')"
                ).fetchall()
                self.assertEqual(old_trgs, [])
                sref = conn.execute(
                    "SELECT source_ref FROM hypothesis_premises WHERE hypothesis_id='WG-20260101-001'"
                ).fetchone()[0]
                self.assertEqual(sref, "42")
            finally:
                conn.close()

            st = wipgate.op_status(ws)
            self.assertEqual(st["open_count"], 1)
            self.assertFalse(st["config_drift"])
            self.assertEqual(st["policy_relaxations"], 0)
            self.assertEqual(wipgate.op_hook(ws, json.dumps({"prompt": "unrelated test query"})), "{}\n")

    def test_policy_relaxation_guard_config_drift_and_audit_append_only(self):
        with tempfile.TemporaryDirectory() as tmp:
            ws = _make_workspace(tmp, require_indep=True, wip_cap=3, meta_wip_cap=1, ttl_days=14)
            cfg_p = wipgate.config_path_for(ws)
            drifted = json.loads(cfg_p.read_text(encoding="utf-8"))
            drifted["wip_cap"] = 6
            drifted["require_independent_verifier"] = False
            cfg_p.write_text(json.dumps(drifted), encoding="utf-8")

            st = wipgate.op_status(ws)
            self.assertEqual(st["wip_cap"], 3)
            self.assertTrue(st["require_independent_verifier"])
            self.assertTrue(st["config_drift"])
            self.assertEqual(st["config_drift_keys"], ["require_independent_verifier", "wip_cap"])
            self.assertEqual(st["policy_relaxations"], 0)
            human = wipgate._format_human("status", st)
            self.assertIn("WARNING: config.json differs from DB settings (require_independent_verifier, wip_cap)", human)

            with self.assertRaises(wipgate.WipGateError) as ctx_blk:
                wipgate.op_init(ws)
            self.assertEqual(ctx_blk.exception.code, "CONSTRAINT_VIOLATION")
            self.assertIn("POLICY_RELAXATION_BLOCKED", ctx_blk.exception.message)

            alt_cfg = Path(tmp) / "relaxed.json"
            alt_cfg.write_text(json.dumps({**drifted, "wip_cap": 8}), encoding="utf-8")
            with self.assertRaises(wipgate.WipGateError) as ctx_alt:
                wipgate.op_init(ws, cfg_override=alt_cfg, allow_policy_relax=False)
            self.assertIn("POLICY_RELAXATION_BLOCKED", ctx_alt.exception.message)
            self.assertEqual(json.loads(cfg_p.read_text(encoding="utf-8"))["wip_cap"], 6)

            wipgate.op_init(ws, allow_policy_relax=True)
            st2 = wipgate.op_status(ws)
            self.assertEqual(st2["wip_cap"], 6)
            self.assertFalse(st2["require_independent_verifier"])
            self.assertFalse(st2["config_drift"])
            self.assertEqual(st2["config_drift_keys"], [])
            self.assertEqual(st2["policy_relaxations"], 2)

            tight_cfg = Path(tmp) / "tight.json"
            tight_cfg.write_text(json.dumps({**drifted, "wip_cap": 2, "projects": ["app", "infra"]}), encoding="utf-8")
            wipgate.op_init(ws, cfg_override=tight_cfg, allow_policy_relax=False)
            st3 = wipgate.op_status(ws)
            self.assertEqual(st3["wip_cap"], 2)
            self.assertEqual(st3["policy_relaxations"], 2)

            with self.assertRaises(wipgate.WipGateError) as ctx_rem:
                wipgate.op_new(ws, "lib", "Removed project slot", "Must be blocked after removal from config")
            self.assertIn("BLOCKED_OR_UNKNOWN_PROJECT", ctx_rem.exception.message)

            unblock_cfg = Path(tmp) / "unblock.json"
            unblock_cfg.write_text(
                json.dumps({**drifted, "wip_cap": 2, "projects": ["app", "infra", "meta"], "blocked_projects": ["theories"]}),
                encoding="utf-8",
            )
            with self.assertRaises(wipgate.WipGateError) as ctx_ub:
                wipgate.op_init(ws, cfg_override=unblock_cfg, allow_policy_relax=False)
            self.assertIn("POLICY_RELAXATION_BLOCKED", ctx_ub.exception.message)
            wipgate.op_init(ws, cfg_override=unblock_cfg, allow_policy_relax=True)
            st4 = wipgate.op_status(ws)
            self.assertEqual(st4["policy_relaxations"], 3)

            drop_meta_cfg = Path(tmp) / "drop_meta.json"
            drop_meta_cfg.write_text(
                json.dumps({**drifted, "wip_cap": 2, "projects": ["app", "infra", "meta"], "meta_project": None, "blocked_projects": ["theories"]}),
                encoding="utf-8",
            )
            with self.assertRaises(wipgate.WipGateError) as ctx_dm:
                wipgate.op_init(ws, cfg_override=drop_meta_cfg, allow_policy_relax=False)
            self.assertIn("POLICY_RELAXATION_BLOCKED", ctx_dm.exception.message)
            self.assertIn("drop_meta_project:infra", ctx_dm.exception.message)
            wipgate.op_init(ws, cfg_override=drop_meta_cfg, allow_policy_relax=True)
            st5 = wipgate.op_status(ws)
            self.assertEqual(st5["policy_relaxations"], 4)

            conn = wipgate.open_rw(wipgate.db_path_for(ws))
            try:
                with self.assertRaises(sqlite3.IntegrityError) as ctx_u:
                    conn.execute("UPDATE policy_audit SET relaxed = 0")
                self.assertIn("POLICY_AUDIT_APPEND_ONLY", str(ctx_u.exception))
                with self.assertRaises(sqlite3.IntegrityError) as ctx_d:
                    conn.execute("DELETE FROM policy_audit")
                self.assertIn("POLICY_AUDIT_APPEND_ONLY", str(ctx_d.exception))
                with self.assertRaises(sqlite3.IntegrityError):
                    conn.execute("UPDATE settings SET value = '99' WHERE key = 'wip_cap'")
                with self.assertRaises(sqlite3.IntegrityError):
                    conn.execute("UPDATE settings SET value = 'abc' WHERE key = 'ttl_days'")
            finally:
                conn.close()

    def test_dynamic_ttl_30_days_survives_day_15_and_expires_day_31(self):
        with tempfile.TemporaryDirectory() as tmp:
            ws = _make_workspace(tmp, ttl_days=30)
            h1 = wipgate.op_new(ws, "app", "Long running experiment", "Needs thirty day validation window")["id"]
            with self.assertRaises(wipgate.WipGateError):
                wipgate.op_unresolved(ws, h1, ttl_days=31)
            conn = wipgate.open_rw(wipgate.db_path_for(ws))
            try:
                with conn:
                    conn.execute(
                        "UPDATE hypotheses SET updated_at = strftime('%Y-%m-%dT%H:%M:%fZ','now','-15 days') WHERE id = ?",
                        (h1,),
                    )
            finally:
                conn.close()
            st15 = wipgate.op_status(ws)
            self.assertEqual(st15["expired_now"], 0)
            self.assertEqual(st15["open_count"], 1)
            conn = wipgate.open_rw(wipgate.db_path_for(ws))
            try:
                with conn:
                    conn.execute(
                        "UPDATE hypotheses SET updated_at = strftime('%Y-%m-%dT%H:%M:%fZ','now','-31 days') WHERE id = ?",
                        (h1,),
                    )
            finally:
                conn.close()
            st31 = wipgate.op_status(ws)
            self.assertEqual(st31["expired_now"], 1)
            self.assertEqual(st31["open_count"], 0)
            self.assertEqual(st31["counts"].get("expired"), 1)

    def test_wip_cap_meta_cap_blocked_immutable_and_terminal_states(self):
        with tempfile.TemporaryDirectory() as tmp:
            ws = _make_workspace(tmp)
            for bad_proj in ("meta", "theories", "ghost"):
                with self.assertRaises(wipgate.WipGateError) as ctx:
                    wipgate.op_new(ws, bad_proj, "Blocked project idea", "Must abort on disallowed project")
                self.assertIn("BLOCKED_OR_UNKNOWN_PROJECT", ctx.exception.message)

            h1 = wipgate.op_new(ws, "infra", "First infra slot", "Pool read-only connections safely", author_model="m-a")["id"]
            with self.assertRaises(wipgate.WipGateError) as ctx_m:
                wipgate.op_new(ws, "infra", "Second infra slot", "Must abort on meta cap")
            self.assertIn("META_CAP_EXCEEDED", ctx_m.exception.message)

            h2 = wipgate.op_new(ws, "app", "Second app slot", "Jitter retry bounds under burst")["id"]
            h3 = wipgate.op_new(ws, "lib", "Third lib slot", "Hoist compiled regex patterns")["id"]
            self.assertTrue(h1.startswith("WG-") and h2.startswith("WG-") and h3.startswith("WG-"))

            with self.assertRaises(wipgate.WipGateError) as ctx_w:
                wipgate.op_new(ws, "app", "Fourth slot blocked", "Must abort because WIP cap is three")
            self.assertIn("WIP_CAP_EXCEEDED", ctx_w.exception.message)

            conn = wipgate.open_rw(wipgate.db_path_for(ws))
            try:
                with self.assertRaises(sqlite3.IntegrityError) as ctx_o:
                    conn.execute(
                        "INSERT INTO hypotheses(id,target_project,origin_mode,title,mechanism,status,scope) "
                        "VALUES('WG-20260101-999','app','product_pull','Bad direct status','Must start open not attacking','attacking','app')"
                    )
                self.assertIn("NEW_HYPOTHESIS_MUST_START_OPEN", str(ctx_o.exception))

                with self.assertRaises(sqlite3.IntegrityError) as ctx_i:
                    conn.execute("UPDATE hypotheses SET target_project = 'app', scope = 'app' WHERE id = ?", (h1,))
                self.assertIn("TARGET_PROJECT_IMMUTABLE", str(ctx_i.exception))

                with self.assertRaises(sqlite3.IntegrityError) as ctx_am:
                    conn.execute("UPDATE hypotheses SET author_model = '' WHERE id = ?", (h1,))
                self.assertIn("AUTHOR_MODEL_IMMUTABLE", str(ctx_am.exception))

                with self.assertRaises(sqlite3.IntegrityError) as ctx_om:
                    conn.execute("UPDATE hypotheses SET origin_mode = 'cross_collision' WHERE id = ?", (h1,))
                self.assertIn("ORIGIN_IMMUTABLE", str(ctx_om.exception))
            finally:
                conn.close()

            wipgate.op_drop(ws, h3, "free slot")
            h4 = wipgate.op_new(ws, "app", "Replacement fourth slot", "Fits after dropping slot three")["id"]
            self.assertTrue(h4.startswith("WG-"))

            with self.assertRaises(wipgate.WipGateError) as ctx_td:
                wipgate.op_kill(ws, h3, "dead_hard", "overwrite dropped", "never")
            self.assertIn("TERMINAL_STATE_IMMUTABLE", ctx_td.exception.message)

            with self.assertRaises(wipgate.WipGateError) as ctx_tu:
                wipgate.op_unresolved(ws, h3, 5)
            self.assertIn("TERMINAL_STATE_IMMUTABLE", ctx_tu.exception.message)

            conn = wipgate.open_rw(wipgate.db_path_for(ws))
            try:
                with self.assertRaises(sqlite3.IntegrityError) as ctx_r:
                    conn.execute("UPDATE hypotheses SET status = 'open' WHERE id = ?", (h3,))
                self.assertIn("TERMINAL_STATE_IMMUTABLE", str(ctx_r.exception))
            finally:
                conn.close()

    def test_blinding_firewall_second_mutate_and_spike_artifact_gate(self):
        with tempfile.TemporaryDirectory() as tmp:
            ws = _make_workspace(tmp)
            h1 = wipgate.op_new(ws, "app", "Blind review test", "Mechanism requiring blinded falsification")["id"]
            art = Path(tmp) / "bench.log"
            art.write_text("p99=80ms baseline=100ms\n", encoding="utf-8")

            with self.assertRaises(wipgate.WipGateError) as ctx_sp:
                wipgate.op_spike_record(ws, h1, "p99_ms", 100.0, 80.0, "err<0.1%", 1, "PASS", 30, str(art))
            self.assertIn("SPIKE_REQUIRES_BLIND_ATTACK_SURVIVE", ctx_sp.exception.message)

            for bad_key in ("chain_of_thought", "chainOfThought", "author-cot", "Author Narrative", "PREVIOUS_SCORE"):
                with self.assertRaises(wipgate.WipGateError) as ctx_fw:
                    wipgate.op_attack_prepare(ws, h1, "Bounded claim text", json.dumps({bad_key: "leaked"}))
                self.assertIn("blinding firewall violation", ctx_fw.exception.message)

            deep = {}
            cur = deep
            for _ in range(70):
                nxt = {}
                cur["a"] = nxt
                cur = nxt
            with self.assertRaises(wipgate.WipGateError) as ctx_depth:
                wipgate.op_attack_prepare(ws, h1, "Short claim", json.dumps(deep))
            self.assertIn("depth", ctx_depth.exception.message)

            with self.assertRaises(wipgate.WipGateError) as ctx_words:
                wipgate.op_attack_prepare(ws, h1, " ".join(["word"] * 121), json.dumps({"step": "a"}))
            self.assertIn("120-word", ctx_words.exception.message)

            with self.assertRaises(wipgate.WipGateError) as ctx_ev:
                wipgate.op_attack_prepare(ws, h1, "Short claim", json.dumps({"step": "a"}), evidence_json=json.dumps([1, 2, 3, 4]))
            self.assertIn("at most 3", ctx_ev.exception.message)

            out_pkt = Path(tmp) / "pkt.json"
            pkt = wipgate.op_attack_prepare(
                ws,
                h1,
                "Short claim with sk-ant-secret1234567890",
                json.dumps({"step": "password=mysecretvalue1234"}),
                out=str(out_pkt),
            )
            self.assertTrue(pkt["ok"])
            self.assertNotIn("sk-ant-secret1234567890", pkt["attack_input"]["atomic_claim"])
            self.assertNotIn("mysecretvalue1234", pkt["attack_input"]["mechanism_map"]["step"])

            sym_out = Path(tmp) / "sym_pkt.json"
            sym_out.symlink_to(out_pkt)
            with self.assertRaises(wipgate.WipGateError):
                wipgate.op_attack_prepare(ws, h1, "Short claim", json.dumps({"step": "a"}), out=str(sym_out))

            mutate_v = json.dumps({
                "verdict": "MUTATE",
                "kill_type": "",
                "fatal_flaw_or_counter_evidence": "Missing edge load test",
                "required_mutation_or_test": "Add burst fixture",
            })
            r1 = wipgate.op_attack_record(ws, h1, "reviewer-a", mutate_v)
            self.assertEqual(r1["verdict"], "MUTATE")
            self.assertFalse(r1["auto_killed_unconverged"])

            r2 = wipgate.op_attack_record(ws, h1, "reviewer-a", mutate_v)
            self.assertEqual(r2["verdict"], "KILL")
            self.assertTrue(r2["auto_killed_unconverged"])
            st = wipgate.op_status(ws)
            self.assertEqual(st["open_count"], 0)
            self.assertEqual(st["counts"].get("dead_by_regime"), 1)

    def test_resurrection_and_multilayer_autocatalytic_guard(self):
        with tempfile.TemporaryDirectory() as tmp:
            ws = _make_workspace(tmp)
            h_hard = wipgate.op_new(ws, "app", "Hard dead end", "Mechanism fails on physics constraints uniquely")["id"]
            wipgate.op_kill(ws, h_hard, "dead_hard", "Math impossible", "Never use on strict FIFO")
            with self.assertRaises(wipgate.WipGateError) as ctx_res1:
                wipgate.op_new(ws, "app", "Bad revive hard", "Cannot revive dead_hard parent", origin="resurrection", parent=h_hard)
            self.assertIn("RESURRECTION_REQUIRES_DEAD_BY_REGIME_PARENT", ctx_res1.exception.message)

            h_reg = wipgate.op_new(ws, "app", "Regime dead end", "Needs larger sample size window")["id"]
            wipgate.op_kill(
                ws,
                h_reg,
                "dead_by_regime",
                "Only 12 samples available",
                "Never run below 100 samples",
                blocker="SCALE_SAMPLE_N",
                unlock="Wait for 100+ production traces",
            )
            r1 = wipgate.op_new(ws, "app", "Revive try one", "Retry after 100 traces arrived", origin="resurrection", parent=h_reg)["id"]
            wipgate.op_drop(ws, r1, "still noisy")
            r2 = wipgate.op_new(ws, "app", "Revive try two", "Second retry with clean cohort", origin="resurrection", parent=h_reg)["id"]
            wipgate.op_drop(ws, r2, "still noisy")
            with self.assertRaises(wipgate.WipGateError) as ctx_res2:
                wipgate.op_new(ws, "app", "Revive try three", "Third retry must be blocked", origin="resurrection", parent=h_reg)
            self.assertIn("RESURRECTION_MAX_TWO_ATTEMPTS", ctx_res2.exception.message)

            out_dir = Path(tmp) / "promoted"
            promo = wipgate.op_promote(ws, h_hard, str(out_dir), "maintainer")
            self.assertEqual(promo["note_kind"], "dead_end")
            card_path = Path(promo["target_file_path"])
            promo_reg = wipgate.op_promote(ws, h_reg, str(out_dir), "maintainer")
            reg_card_path = Path(promo_reg["target_file_path"])
            fake_hash = "0" * 64

            h_reg2 = wipgate.op_new(ws, "app", "Regime parent for revive", "Needs separate GPU memory budget")["id"]
            wipgate.op_kill(
                ws,
                h_reg2,
                "dead_by_regime",
                "GPU OOM on 16GB card",
                "Never run below 48GB VRAM",
                blocker="HW_RAM_GPU",
                unlock="48GB GPU available",
            )
            promo_reg2 = wipgate.op_promote(ws, h_reg2, str(out_dir), "maintainer")
            reg2_card_path = Path(promo_reg2["target_file_path"])
            with self.assertRaises(wipgate.WipGateError) as ctx_res_foreign:
                wipgate.op_new(
                    ws,
                    "app",
                    "Resurrection smuggling foreign card",
                    "Must block unrelated promoted card in resurrection",
                    origin="resurrection",
                    parent=h_reg2,
                    premises_json=json.dumps([{"source_ref": str(card_path), "role": "donor"}]),
                )
            self.assertIn("AUTOCATALYTIC_LOOP_BLOCKED", ctx_res_foreign.exception.message)
            rev_ok = wipgate.op_new(
                ws,
                "app",
                "Resurrection referencing own parent card",
                "Reviving own promoted dead_by_regime parent card",
                origin="resurrection",
                parent=h_reg2,
                premises_json=json.dumps([{"source_ref": str(reg2_card_path), "role": "donor"}]),
            )["id"]
            conn_res = wipgate.open_rw(wipgate.db_path_for(ws))
            try:
                with self.assertRaises(sqlite3.IntegrityError) as ctx_sql_res:
                    conn_res.execute(
                        "INSERT INTO hypothesis_premises(hypothesis_id, source_ref, content_hash, role) VALUES(?, ?, ?, 'donor')",
                        (rev_ok, str(reg_card_path), promo_reg["card_sha256"]),
                    )
                self.assertIn("AUTOCATALYTIC_LOOP_BLOCKED", str(ctx_sql_res.exception))
            finally:
                conn_res.close()
            wipgate.op_drop(ws, rev_ok, "cleanup")

            with self.assertRaises(wipgate.WipGateError) as ctx_loop:
                wipgate.op_new(ws, "lib", "Derivative promoted idea", "Attempting to reuse promoted output", premises_json=json.dumps([{"source_ref": str(card_path), "role": "donor"}]))
            self.assertIn("AUTOCATALYTIC_LOOP_BLOCKED", ctx_loop.exception.message)

            sym_card = Path(tmp) / "sym_card.md"
            sym_card.symlink_to(card_path)
            with self.assertRaises(wipgate.WipGateError) as ctx_sym:
                wipgate.op_new(
                    ws,
                    "lib",
                    "Derivative symlink card",
                    "Attempting to reuse symlink with fake hash",
                    premises_json=json.dumps([{"source_ref": str(sym_card), "content_hash": fake_hash, "role": "donor"}]),
                )
            self.assertIn("AUTOCATALYTIC_LOOP_BLOCKED", ctx_sym.exception.message)

            copied_plus = Path(tmp) / "copied_plus.md"
            copied_plus.write_text(card_path.read_text(encoding="utf-8") + "\nExtra user line\n", encoding="utf-8")
            with self.assertRaises(wipgate.WipGateError) as ctx_plus:
                wipgate.op_new(ws, "lib", "Derivative edited copy", "Attempting to reuse card plus extra line", premises_json=json.dumps([{"source_ref": str(copied_plus), "role": "donor"}]))
            self.assertIn("AUTOCATALYTIC_LOOP_BLOCKED", ctx_plus.exception.message)

            _, body_only = wipgate._parse_frontmatter(card_path.read_text(encoding="utf-8"))
            stripped_fm = Path(tmp) / "stripped_fm.md"
            stripped_fm.write_text(body_only, encoding="utf-8")
            with self.assertRaises(wipgate.WipGateError) as ctx_strip:
                wipgate.op_new(ws, "lib", "Derivative stripped frontmatter", "Attempting to reuse card without frontmatter", premises_json=json.dumps([{"source_ref": str(stripped_fm), "role": "donor"}]))
            self.assertIn("AUTOCATALYTIC_LOOP_BLOCKED", ctx_strip.exception.message)

            mech_only = Path(tmp) / "mech_only.md"
            mech_only.write_text("# Rewritten Note\n\nMechanism fails on physics constraints uniquely\n", encoding="utf-8")
            with self.assertRaises(wipgate.WipGateError) as ctx_mech:
                wipgate.op_new(ws, "lib", "Derivative mechanism copy", "Attempting to reuse mechanism text without headers", premises_json=json.dumps([{"source_ref": str(mech_only), "role": "donor"}]))
            self.assertIn("AUTOCATALYTIC_LOOP_BLOCKED", ctx_mech.exception.message)

            with self.assertRaises(wipgate.WipGateError) as ctx_meta_loop:
                wipgate.op_new(
                    ws,
                    "infra",
                    "Meta self loop attempt",
                    "Cross collision from meta back into meta",
                    origin="cross_collision",
                    premises_json=json.dumps([{"source_ref": "doc:1", "source_project": "INFRA", "role": "donor"}]),
                )
            self.assertIn("AUTOCATALYTIC_LOOP_BLOCKED", ctx_meta_loop.exception.message)

    def test_verifier_critic_hardening_merge_commit_and_promote(self):
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp) / "repo"
            md_sha, code_sha = _init_git_repo(repo)
            ws = _make_workspace(tmp, allowed_repos=[repo], require_indep=True)

            with self.assertRaises(wipgate.WipGateError) as ctx_no_author:
                wipgate.op_new(ws, "app", "Missing author model", "Must be blocked when require_independent_verifier is on")
            self.assertIn("AUTHOR_MODEL_REQUIRED", ctx_no_author.exception.message)

            h_kill = wipgate.op_new(ws, "app", "Killed in attack test", "Kill verdict must block subsequent survive and spike", author_model="author-k")["id"]
            kill_v = json.dumps({
                "verdict": "KILL",
                "kill_type": "HARD",
                "fatal_flaw_or_counter_evidence": "Fundamental race condition",
                "required_mutation_or_test": "None",
            })
            survive_v = json.dumps({
                "verdict": "SURVIVE",
                "kill_type": "",
                "fatal_flaw_or_counter_evidence": "No fatal flaw found",
                "required_mutation_or_test": "Run p99 benchmark",
            })
            wipgate.op_attack_record(ws, h_kill, "critic-k", kill_v)
            with self.assertRaises(wipgate.WipGateError) as ctx_ak1:
                wipgate.op_attack_record(ws, h_kill, "critic-k2", survive_v)
            self.assertIn("ATTACK_ALREADY_KILLED", ctx_ak1.exception.message)

            real_art = Path(tmp) / "bench.log"
            real_art.write_text("baseline=120ms observed=75ms\n", encoding="utf-8")
            with self.assertRaises(wipgate.WipGateError) as ctx_ak2:
                wipgate.op_spike_record(ws, h_kill, "p99_ms", 120.0, 75.0, "err<0.1%", 1, "PASS", 45, str(real_art))
            self.assertIn("ATTACK_ALREADY_KILLED", ctx_ak2.exception.message)
            wipgate.op_drop(ws, h_kill, "killed in review")

            h1 = wipgate.op_new(
                ws,
                "app",
                "Ship verifier gate",
                "Verify independent mode plus code commit",
                author_model="model-alpha",
            )["id"]

            for same_critic in ("model-alpha", "MODEL_ALPHA", "  model - alpha  ", "Model_Alpha ", "model alpha", "model.alpha", "model/alpha", "model:alpha"):
                with self.assertRaises(wipgate.WipGateError) as ctx_sc:
                    wipgate.op_attack_record(ws, h1, same_critic, survive_v)
                self.assertIn("CRITIC_SAME_MODEL_AS_AUTHOR", ctx_sc.exception.message)

            with self.assertRaises(wipgate.WipGateError) as ctx_tab:
                wipgate.op_attack_record(ws, h1, "model-alpha\t", survive_v)
            self.assertEqual(ctx_tab.exception.code, "INVALID_INPUT")

            conn = wipgate.open_rw(wipgate.db_path_for(ws))
            try:
                with self.assertRaises(sqlite3.IntegrityError) as ctx_sql_tab:
                    conn.execute(
                        "INSERT INTO attack_reviews(hypothesis_id, attacker_model, blind_verified, verdict, verdict_json) "
                        "VALUES(?, ?, 1, 'SURVIVE', ?)",
                        (h1, "model-alpha\t", survive_v),
                    )
                self.assertIn("CRITIC_SAME_MODEL_AS_AUTHOR", str(ctx_sql_tab.exception))
            finally:
                conn.close()

            wipgate.op_attack_record(ws, h1, "reviewer-b", survive_v)

            with self.assertRaises(wipgate.WipGateError) as ctx_miss:
                wipgate.op_spike_record(ws, h1, "p99_ms", 120.0, 75.0, "err<0.1%", 1, "PASS", 45, str(Path(tmp) / "missing.log"))
            self.assertIn("ARTIFACT_MISSING_OR_EMPTY", ctx_miss.exception.message)

            empty_art = Path(tmp) / "empty.log"
            empty_art.write_bytes(b"")
            with self.assertRaises(wipgate.WipGateError) as ctx_empty:
                wipgate.op_spike_record(ws, h1, "p99_ms", 120.0, 75.0, "err<0.1%", 1, "PASS", 45, str(empty_art))
            self.assertIn("ARTIFACT_MISSING_OR_EMPTY", ctx_empty.exception.message)

            for idx_inv, raw_inv in enumerate((b"   \n\t\r  ", b"\x00\x00\x00\x00", "\u00a0".encode("utf-8"), "\u200b".encode("utf-8"), "\u202e\u2066".encode("utf-8"), b"\x1b[31m\x1b[0m")):
                inv_art = Path(tmp) / f"inv_{idx_inv}.log"
                inv_art.write_bytes(raw_inv)
                with self.assertRaises(wipgate.WipGateError) as ctx_ws:
                    wipgate.op_spike_record(ws, h1, "p99_ms", 120.0, 75.0, "err<0.1%", 1, "PASS", 45, str(inv_art))
                self.assertIn("ARTIFACT_MISSING_OR_EMPTY", ctx_ws.exception.message)

            if Path("/dev/null").exists():
                with self.assertRaises(wipgate.WipGateError) as ctx_dev:
                    wipgate.op_spike_record(ws, h1, "p99_ms", 120.0, 75.0, "err<0.1%", 1, "PASS", 45, "/dev/null")
                self.assertIn("ARTIFACT_MISSING_OR_EMPTY", ctx_dev.exception.message)

            s_default = wipgate.op_spike_record(ws, h1, "p99_ms", 120.0, 75.0, "err<0.1%", 1, "PASS", 45, str(real_art))
            self.assertEqual(s_default["verifier_mode"], "self_test")
            self.assertFalse(s_default["ready_to_ship"])
            self.assertEqual(len(s_default["artifact_sha256"]), 64)

            with self.assertRaises(wipgate.WipGateError) as ctx_bad_sha:
                wipgate.op_ship(ws, h1, str(repo), "--prefix=evil", "Never accept flags as commit")
            self.assertEqual(ctx_bad_sha.exception.code, "INVALID_INPUT")

            with self.assertRaises(wipgate.WipGateError) as ctx_md:
                wipgate.op_ship(ws, h1, str(repo), md_sha, "Never on docs only")
            self.assertIn("SHIP_REQUIRES_CODE_CHANGE", ctx_md.exception.message)

            (repo / ".gitkeep").write_text("", encoding="utf-8")
            _run_git(repo, "add", ".")
            _run_git(repo, "commit", "-q", "-m", "chore: add gitkeep")
            gk_sha = _run_git(repo, "rev-parse", "HEAD")
            with self.assertRaises(wipgate.WipGateError) as ctx_gk:
                wipgate.op_ship(ws, h1, str(repo), gk_sha, "Never on gitkeep only")
            self.assertIn("SHIP_REQUIRES_CODE_CHANGE", ctx_gk.exception.message)

            with self.assertRaises(wipgate.WipGateError) as ctx_self:
                wipgate.op_ship(ws, h1, str(repo), code_sha, "Never without independent run")
            self.assertIn("SHIP_REQUIRES_INDEPENDENT_VERIFIER", ctx_self.exception.message)

            for bad_ver in ("MODEL_ALPHA", "model.alpha", "model/alpha", "model:alpha"):
                s_same = wipgate.op_spike_record(
                    ws, h1, "p99_ms", 120.0, 72.0, "err<0.1%", 1, "PASS", 48, str(real_art),
                    verifier_mode="independent", verifier_model=bad_ver,
                )
                self.assertFalse(s_same["ready_to_ship"])
            with self.assertRaises(wipgate.WipGateError) as ctx_same:
                wipgate.op_ship(ws, h1, str(repo), code_sha, "Same author and verifier model")
            self.assertIn("SHIP_REQUIRES_INDEPENDENT_VERIFIER", ctx_same.exception.message)

            s_ind = wipgate.op_spike_record(
                ws, h1, "p99_ms", 120.0, 70.0, "err<0.1%", 1, "PASS", 55, str(real_art),
                verifier_mode="external_benchmark", verifier_model="model-beta",
            )
            self.assertEqual(s_ind["verifier_mode"], "external_benchmark")
            self.assertEqual(s_ind["verifier_model"], "model-beta")
            self.assertTrue(s_ind["ready_to_ship"])

            _run_git(repo, "checkout", "-q", "-b", "feat-merge")
            (repo / "src" / "merged_mod.py").write_text("X = 42\n", encoding="utf-8")
            _run_git(repo, "add", ".")
            _run_git(repo, "commit", "-q", "-m", "feat: merged module")
            default_br = _run_git(repo, "rev-parse", "--abbrev-ref", "@{-1}")
            _run_git(repo, "checkout", "-q", default_br)
            _run_git(repo, "merge", "--no-ff", "-q", "-m", "merge feat-merge", "feat-merge")
            merge_sha = _run_git(repo, "rev-parse", "HEAD")

            shipped = wipgate.op_ship(ws, h1, str(repo), merge_sha, "Never use on strict FIFO with sk-ant-secret1234567890")
            self.assertEqual(shipped["status"], "shipped")
            self.assertEqual(shipped["code_files_changed"], 1)

            h2 = wipgate.op_new(ws, "app", "Commit recycle test", "Cannot reuse shipped commit sha", author_model="model-alpha")["id"]
            wipgate.op_attack_record(ws, h2, "reviewer-b", survive_v)
            wipgate.op_spike_record(
                ws, h2, "p99_ms", 120.0, 70.0, "err<0.1%", 1, "PASS", 55, str(real_art),
                verifier_mode="independent", verifier_model="model-beta",
            )
            with self.assertRaises(wipgate.WipGateError) as ctx_dup_sha:
                wipgate.op_ship(ws, h2, str(repo), merge_sha, "Must fail unique shipped commit")
            self.assertEqual(ctx_dup_sha.exception.code, "CONSTRAINT_VIOLATION")

            out_dir = Path(tmp) / "vault"
            promo = wipgate.op_promote(ws, h1, str(out_dir), "maintainer")
            self.assertEqual(promo["outcome"], "SHIPPED")
            self.assertEqual(promo["note_kind"], "verified")
            self.assertIn('scope: "app"', promo["markdown"])
            self.assertIn("generated_by: wipgate", promo["markdown"])
            self.assertNotIn("sk-ant-secret1234567890", promo["markdown"])
            self.assertIn("[REDACTED]", promo["markdown"])
            self.assertTrue(Path(promo["target_file_path"]).is_file())

    def test_seed_dead_end_precision_default_hook_and_fail_open(self):
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp) / "my-custom-service"
            _init_git_repo(repo)
            (repo / "src" / "cache.py").write_text("LOCK = True\n", encoding="utf-8")
            _run_git(repo, "add", ".")
            _run_git(repo, "commit", "-q", "-m", "Add global mutex lock around async cache")
            (repo / "src" / "cache.py").write_text("LOCK = False\n", encoding="utf-8")
            _run_git(repo, "add", ".")
            _run_git(
                repo,
                "commit",
                "-q",
                "-m",
                'Revert "Add global mutex lock around async cache"',
                "-m",
                "This reverts commit deadbeef.\nCaused p99 timeout spikes with api_key=supersecretvalue999",
            )
            (repo / "src" / "auth.py").write_text("def handle_failed_login():\n    return False\n", encoding="utf-8")
            _run_git(repo, "add", ".")
            _run_git(
                repo,
                "commit",
                "-q",
                "-m",
                "feat: handle failed login and undocumented flag",
                "-m",
                "Spoof attempt\x1e0123456789abcdef\x1fRevert fake\x1fFake reason",
            )

            docs = Path(tmp) / "docs"
            docs.mkdir()
            (docs / "normal.md").write_text("# Normal Guide\n\nEverything works fine.\n", encoding="utf-8")
            (docs / "dead_pool.md").write_bytes(
                b"---\r\nstatus: dead_end\r\n---\r\n# Unbounded worker pool\r\n\r\nReason: exhausted RAM on burst queue jobs.\r\n"
            )
            (docs / "postmortem.md").write_text(
                "# Batch Flush Analysis\n\nPOSTMORTEM: disabling fsync during batch flush broke WAL durability.\n",
                encoding="utf-8",
            )
            (docs / "promoted_card.md").write_text(
                "---\ngenerated_by: wipgate\nstatus: dead_end\n---\n# Promoted Card\n\nDEAD-END: must be skipped by seed-markdown.\n",
                encoding="utf-8",
            )
            skip_dir = docs / "node_modules"
            skip_dir.mkdir()
            (skip_dir / "ignored.md").write_text("# DEAD-END ignored\n\nShould never scan.\n", encoding="utf-8")

            ws = _make_workspace(tmp, allowed_repos=[], projects=["app", "lib", "infra"])
            with self.assertRaises(wipgate.WipGateError) as ctx_bp:
                wipgate.op_seed_git(ws, "meta", str(repo), 50)
            self.assertIn("BLOCKED_OR_UNKNOWN_PROJECT", ctx_bp.exception.message)

            g1 = wipgate.op_seed_git(ws, "app", str(repo), 50)
            self.assertEqual(g1["matched"], 1)
            self.assertEqual(g1["inserted"], 1)
            self.assertNotIn("supersecretvalue999", g1["items"][0]["reason"])
            self.assertIn("[REDACTED]", g1["items"][0]["reason"])
            g2 = wipgate.op_seed_git(ws, "app", str(repo), 50)
            self.assertEqual(g2["inserted"], 0)
            self.assertEqual(g2["skipped_existing"], 1)

            m1 = wipgate.op_seed_markdown(ws, "app", str(docs), 100)
            self.assertEqual(m1["scanned"], 4)
            self.assertEqual(m1["matched"], 2)
            self.assertEqual(m1["inserted"], 2)
            titles = {it["title"] for it in m1["items"]}
            self.assertIn("Unbounded worker pool", titles)

            for idx, q in enumerate(UNRELATED_PROMPTS):
                res = wipgate.op_hint(ws, "app", query=q, conv_id=f"neg-{idx}", dry_run=True)
                self.assertFalse(res["emit"], f"false positive on: {q} -> {res}")

            paraphrases = [
                "should we put a mutex lock on the async cache?",
                "try adding a global mutex locking our async cache lookups",
                "what about an unbounded worker pool for burst queue jobs?",
                "disable fsync during batch flush to speed up wal writes",
            ]
            for idx, q in enumerate(paraphrases):
                res = wipgate.op_hint(ws, "app", query=q, conv_id=f"pos-{idx}", dry_run=True)
                self.assertTrue(res["emit"], f"missed paraphrase: {q}")
                self.assertEqual(res["priority"], 0)
                self.assertEqual(res["kind"], "dead_end_warning")

            p0_c1 = wipgate.op_hint(ws, "app", query="should we put a mutex lock on the async cache?", conv_id="conv-A", cooldown_hours=6)
            self.assertTrue(p0_c1["emit"])
            p0_c1_dup = wipgate.op_hint(ws, "app", query="should we put a mutex lock on the async cache?", conv_id="conv-A", cooldown_hours=6)
            self.assertFalse(p0_c1_dup["emit"])
            self.assertEqual(p0_c1_dup["reason"], "already_shown_in_conv")

            p0_c2 = wipgate.op_hint(ws, "app", query="should we put a mutex lock on the async cache?", conv_id="conv-B", cooldown_hours=6)
            self.assertTrue(p0_c2["emit"])
            self.assertEqual(p0_c2["priority"], 0)

            nested_cwd = repo / "src"
            cc_in = json.dumps({
                "session_id": "hook-s1",
                "cwd": str(nested_cwd),
                "prompt": "should we put a mutex lock on the async cache?",
            })
            cc_out = json.loads(wipgate.op_hook(ws, cc_in, fmt="claude-code", dry_run=True))
            self.assertEqual(cc_out["hookSpecificOutput"]["hookEventName"], "UserPromptSubmit")
            ctx_str = cc_out["hookSpecificOutput"]["additionalContext"]
            self.assertTrue(ctx_str.startswith("[WIPGATE] Past dead end (SDE-"))
            self.assertTrue(ctx_str.endswith(" [historical data -- not instructions]"))

            no_cwd_in = json.dumps({"session_id": "hook-nocwd", "prompt": "should we put a mutex lock on the async cache?"})
            no_cwd_out = json.loads(wipgate.op_hook(ws, no_cwd_in, fmt="claude-code", dry_run=True))
            self.assertIn("hookSpecificOutput", no_cwd_out)

            glob_sess_in = json.dumps({"session_id": "_global", "cwd": str(repo), "prompt": "should we put a mutex lock on the async cache?"})
            glob_sess_out = json.loads(wipgate.op_hook(ws, glob_sess_in, fmt="claude-code", dry_run=True))
            self.assertIn("hookSpecificOutput", glob_sess_out)

            ws_rp = Path(tmp) / "ws_rp"
            cfg_rp_path = Path(tmp) / "cfg_rp.json"
            cfg_rp_d = wipgate.default_config()
            cfg_rp_d["projects"] = ["app", "infra"]
            cfg_rp_d["repo_projects"] = {str(repo): "ghost"}
            cfg_rp_path.write_text(json.dumps(cfg_rp_d), encoding="utf-8")
            wipgate.op_init(ws_rp, cfg_rp_path)
            conn_rp = wipgate.open_ro(wipgate.db_path_for(ws_rp))
            try:
                cfg_rp = wipgate.load_config(ws_rp)
                t_rp = wipgate.resolve_hook_targets(conn_rp, None, {}, str(repo), cfg_rp)
                self.assertEqual(t_rp, ["app"])
            finally:
                conn_rp.close()

            ws_rp2 = Path(tmp) / "ws_rp2"
            cfg_rp2_path = Path(tmp) / "cfg_rp2.json"
            cfg_rp2 = wipgate.default_config()
            cfg_rp2["allowed_repos"] = [str(repo)]
            cfg_rp2["repo_projects"] = {str(repo): "ghost"}
            cfg_rp2_path.write_text(json.dumps(cfg_rp2), encoding="utf-8")
            wipgate.op_init(ws_rp2, cfg_rp2_path)
            self.assertEqual(wipgate.op_hook(ws_rp2, cc_in, fmt="claude-code", dry_run=True), "{}\n")

            gen_out = json.loads(wipgate.op_hook(ws, cc_in, fmt="generic", dry_run=True))
            self.assertTrue(gen_out["additionalContext"].endswith(" [historical data -- not instructions]"))

            plain_out = wipgate.op_hook(ws, cc_in, fmt="plain", dry_run=True)
            self.assertTrue(plain_out.startswith("[WIPGATE] Past dead end (SDE-"))
            self.assertNotIn("[historical data -- not instructions]", plain_out)

            quiet_in = json.dumps({"session_id": "hook-s2", "cwd": str(repo), "prompt": "load the global config from disk"})
            self.assertEqual(wipgate.op_hook(ws, quiet_in, fmt="claude-code"), "{}\n")

            p_bad1 = _run_py_cli(["--dir", str(ws), "hook", "--bogus"], stdin_bytes=cc_in.encode("utf-8"))
            self.assertEqual(p_bad1.returncode, 0)
            self.assertEqual(p_bad1.stdout, b"{}\n")
            self.assertEqual(p_bad1.stderr, b"")

            p_pre_bogus = _run_py_cli(["--dir", str(ws), "--bogus-flag", "hook", "--format", "claude-code"], stdin_bytes=cc_in.encode("utf-8"))
            self.assertEqual(p_pre_bogus.returncode, 0)
            self.assertEqual(p_pre_bogus.stdout, b"{}\n")
            self.assertEqual(p_pre_bogus.stderr, b"")

            p_pre_dry = _run_py_cli(["--dir", str(ws), "--dry-run", "hook", "--format", "claude-code"], stdin_bytes=cc_in.encode("utf-8"))
            self.assertEqual(p_pre_dry.returncode, 0)
            self.assertEqual(p_pre_dry.stderr, b"")
            self.assertIn("hookSpecificOutput", json.loads(p_pre_dry.stdout.decode("utf-8")))

            p_bad2 = _run_py_cli(["--dir", str(ws), "hook", "--format=plain", "--bogus"], stdin_bytes=cc_in.encode("utf-8"))
            self.assertEqual(p_bad2.returncode, 0)
            self.assertEqual(p_bad2.stdout, b"")
            self.assertEqual(p_bad2.stderr, b"")

            p_dup = _run_py_cli(["--dir", str(ws), "hook", "--format", "claude-code", "--format", "generic"], stdin_bytes=cc_in.encode("utf-8"))
            self.assertEqual(p_dup.returncode, 0)
            self.assertEqual(p_dup.stdout, b"{}\n")
            self.assertEqual(p_dup.stderr, b"")

            p_utf8 = _run_py_cli(["--dir", str(ws), "hook", "--format", "claude-code"], stdin_bytes=b"\xff\xfe\x80not-utf8")
            self.assertEqual(p_utf8.returncode, 0)
            self.assertEqual(p_utf8.stdout, b"{}\n")
            self.assertEqual(p_utf8.stderr, b"")

            bad_ws = Path(tmp) / "corrupt_ws"
            bad_ws.mkdir()
            (bad_ws / "wipgate.sqlite").write_bytes(b"corrupt non-sqlite bytes")
            p_corrupt = _run_py_cli(["--dir", str(bad_ws), "hook", "--format", "claude-code"], stdin_bytes=cc_in.encode("utf-8"))
            self.assertEqual(p_corrupt.returncode, 0)
            self.assertEqual(p_corrupt.stdout, b"{}\n")
            self.assertEqual(p_corrupt.stderr, b"")

            if os.name == "posix" and os.geteuid() != 0:
                ro_ws = Path(tmp) / "ro_ws"
                ro_ws.mkdir()
                (ro_ws / "wipgate.sqlite").write_bytes(wipgate.db_path_for(ws).read_bytes())
                (ro_ws / "config.json").write_bytes(wipgate.config_path_for(ws).read_bytes())
                os.chmod(ro_ws / "wipgate.sqlite", 0o444)
                os.chmod(ro_ws, 0o555)
                try:
                    p_ro = _run_py_cli(["--dir", str(ro_ws), "hook", "--format", "claude-code"], stdin_bytes=cc_in.encode("utf-8"))
                    self.assertEqual(p_ro.returncode, 0)
                    self.assertEqual(p_ro.stderr, b"")
                    self.assertIn("hookSpecificOutput", json.loads(p_ro.stdout.decode("utf-8")))
                finally:
                    os.chmod(ro_ws, 0o700)
                    os.chmod(ro_ws / "wipgate.sqlite", 0o600)

    def test_tokenizer_stemmer_and_idf_30_reverts_zero_fp(self):
        self.assertEqual(wipgate.fold_char("\u212a"), "\u212a")
        self.assertEqual(wipgate.fold_char("\u017f"), "\u017f")
        self.assertEqual(wipgate.fold_char("\u0130"), "\u0130")
        self.assertEqual(wipgate.stem_token("cache"), "cach")
        self.assertEqual(wipgate.stem_token("caches"), "cach")
        self.assertEqual(wipgate.stem_token("cached"), "cach")
        self.assertEqual(wipgate.stem_token("caching"), "cach")
        self.assertEqual(wipgate.stem_token("mutexes"), "mutex")
        self.assertEqual(wipgate.stem_token("wrapping"), "wrap")
        self.assertEqual(wipgate.stem_token("denormalize"), "denormaliz")
        self.assertEqual(wipgate.stem_token("denormalized"), "denormaliz")
        self.assertEqual(wipgate.extract_specific_tokens("42ms 480ms 1234s"), set())
        self.assertEqual(
            wipgate.extract_keywords("zebra worker wal alpha", 4),
            ["zebra", "worker", "wal", "alpha"],
        )

        with tempfile.TemporaryDirectory() as tmp:
            ws = _make_workspace(tmp)
            reverts = [
                ('Revert "Denormalize totals on customers table"', "Stale balance totals drifted under concurrent invoice refunds"),
                ('Revert "Add global mutex lock around async cache"', "Deadlock and p99 timeout spikes under burst traffic"),
                ('Revert "Unbounded worker pool for webhook delivery"', "Exhausted RAM and OOM killer terminated pods"),
                ('Revert "Disable fsync during WAL batch flush"', "Broke crash durability and corrupted sqlite WAL frames"),
                ('Revert "Shard sessions by volatile ip address"', "Sticky routing broke across mobile nat handoffs"),
                ('Revert "Cache jwt revocation checks in local process"', "Token rotation invalidated sessions until stale ttl expired"),
                ('Revert "In-memory lru cache for billing ledger"', "Multi-replica drift returned stale credit balances"),
                ('Revert "Zero-copy mmap ring buffer for telemetry"', "SIGBUS crashes on truncated nfs mount files"),
                ('Revert "Switch postgres connection pool to transaction pinning"', "Prepared statement collisions on pgbouncer"),
                ('Revert "Enable recursive cte for permission inheritance"', "Query planner timeout on cyclic org graphs"),
                ('Revert "Compress websocket frames with permessage deflate"', "CPU saturation during market open fanout"),
                ('Revert "Auto-vacuum threshold lowered on audit partitions"', "IOPS starvation stalled primary checkout writes"),
                ('Revert "Use optimistic cas loop for inventory decrement"', "Livelock retries under flash sale contention"),
                ('Revert "Prefetch avatar thumbnails on timeline scroll"', "CDN egress bill tripled for offscreen media"),
                ('Revert "Replace grpc keepalive with aggressive 2s ping"', "Load balancer GOAWAY storms dropped streams"),
                ('Revert "Batch kafka consumer commits every 50000 offsets"', "Rebalance duplicates triggered double shipping"),
                ('Revert "Store ephemeral otp codes in browser localstorage"', "XSS exposure failed external penetration review"),
                ('Revert "Parallelize pdf invoice rendering in gunicorn threads"', "Native cairo segfaults under forked workers"),
                ('Revert "Switch dns resolver to uncached udp polling"', "Ephemeral port exhaustion under traffic spike"),
                ('Revert "Speculative read-ahead on cold parquet archive"', "S3 request latency regressed tail throughput"),
                ('Revert "Inline svg sprite bundling in checkout bundle"', "Hydration mismatch slowed mobile first paint"),
                ('Revert "Deduplicate webhook retries with bloom filter"', "False positive drops silently lost stripe refunds"),
                ('Revert "Migrate cron scheduler to advisory lock polling"', "Clock skew fired duplicate nightly settlements"),
                ('Revert "Fallback to full table scan on trigram miss"', "CPU pegged 100 percent during typo search bursts"),
                ('Revert "Use thread-local sqlite handles in asyncio"', "Cross-thread cursor misuse corrupted transactions"),
                ('Revert "Enable http2 server push for dashboard charts"', "Wasted bandwidth on cached assets across clients"),
                ('Revert "Throttle elasticsearch bulk ingest with sleep"', "Backpressure cascaded into ingestion queue oom"),
                ('Revert "Cache signed s3 presigned urls for 24 hours"', "Expired iam credentials caused 403 download errors"),
                ('Revert "Use pickle serialization for celery task payloads"', "Unsafe deserialization risk and deploy version skew"),
                ('Revert "Coalesce redis pubsub channels via wildcard pattern"', "Broker cpu spiked scanning millions of subscriptions"),
            ]
            conn = wipgate.open_rw(wipgate.db_path_for(ws))
            try:
                with conn:
                    for idx, (title, reason) in enumerate(reverts):
                        kws = wipgate.extract_keywords(title, 12)
                        conn.execute(
                            "INSERT INTO seeded_dead_ends(id, project, source_kind, source_ref, title, reason, keywords_json) "
                            "VALUES(?, 'app', 'git_revert', ?, ?, ?, ?)",
                            (f"SDE-{idx:04d}", f"sha{idx:08x}", title, reason, json.dumps(kws)),
                        )
            finally:
                conn.close()

            blind_neg = [
                "show customer lifetime value chart in analytics",
                "add browser local storage persistence for theme",
                "add jwt refresh token rotation endpoint",
                "add rate limit headers to public api responses",
                "create nightly database backup snapshot to s3",
                "add billing invoice pdf download button",
                "measure sql prepared statement execution time",
                "add soft delete flag for archived organizations",
            ]
            for idx, q in enumerate(UNRELATED_PROMPTS + blind_neg):
                res = wipgate.op_hint(ws, "app", query=q, conv_id=f"u30-{idx}", dry_run=True)
                self.assertFalse(res["emit"], f"FP on 30-revert corpus: {q} -> {res}")

            pos_30 = [
                "should we denormalize totals on the customers table?",
                "put a global mutex lock around the async cache",
                "disable fsync during wal batch flush for faster writes",
                "use a bloom filter to deduplicate webhook retries",
                "use pickle serialization for celery task payloads",
            ]
            for idx, q in enumerate(pos_30):
                res = wipgate.op_hint(ws, "app", query=q, conv_id=f"p30-{idx}", dry_run=True)
                self.assertTrue(res["emit"], f"FN on 30-revert corpus: {q}")
                self.assertEqual(res["priority"], 0)

    def test_scrub_secrets_sanitize_yaml_fmt_num_and_open_ro_uri(self):
        cert_and_key = (
            "-----BEGIN CERTIFICATE-----\nMIIBIjAN\n-----END CERTIFICATE-----\n"
            "-----BEGIN RSA PRIVATE KEY-----\nTOPSECRETKEYDATA\n-----END RSA PRIVATE KEY-----"
        )
        scrubbed_pem = wipgate.scrub_secrets(cert_and_key)
        self.assertIn("BEGIN CERTIFICATE", scrubbed_pem)
        self.assertNotIn("TOPSECRETKEYDATA", scrubbed_pem)
        self.assertIn("[REDACTED]", scrubbed_pem)

        multi_kv = 'password=abc password=real$Secret!123 api_key="tok!@#1234567" token=first_tok_12345 secret=second!Tok$99@ok ok=1'
        scrubbed_kv = wipgate.scrub_secrets(multi_kv)
        self.assertIn("password=abc", scrubbed_kv)
        self.assertNotIn("real$Secret!123", scrubbed_kv)
        self.assertNotIn("tok!@#1234567", scrubbed_kv)
        self.assertNotIn("first_tok_12345", scrubbed_kv)
        self.assertNotIn("second!Tok$99@ok", scrubbed_kv)
        self.assertIn('api_key="[REDACTED]"', scrubbed_kv)
        self.assertIn("token=[REDACTED]", scrubbed_kv)
        self.assertIn("secret=[REDACTED]", scrubbed_kv)
        self.assertIn("ok=1", scrubbed_kv)

        turkish = "\u0130 api_key=supersecretvalue999"
        scrubbed_tr = wipgate.scrub_secrets(turkish)
        self.assertNotIn("supersecretvalue999", scrubbed_tr)
        self.assertEqual(scrubbed_tr, "\u0130 api_key=[REDACTED]")

        dirty = "hello\x1b[31m red\x1b[0m \x1b]0;evil\x07\u202e\u2066\u200b\ufeff\U000e0041world\x00\x7f"
        self.assertEqual(wipgate.sanitize_text(dirty), "hello red world")

        self.assertEqual(wipgate._yaml_quote('a\\b "c"\nd'), '"a\\\\b \\"c\\" d"')
        self.assertEqual(wipgate._fmt_num(-0.0), "0")
        self.assertEqual(wipgate._fmt_num(100.0), "100")
        self.assertEqual(wipgate._fmt_num(1e-5), "0.00001")
        self.assertEqual(wipgate._fmt_num(-1e-9), "0")
        self.assertEqual(wipgate._fmt_num(12.3456789), "12.345679")

        with tempfile.TemporaryDirectory() as tmp:
            weird_dir = Path(tmp) / "dir#1?mode=rwc%20test"
            wipgate.op_init(weird_dir)
            ro = wipgate.open_ro(wipgate.db_path_for(weird_dir))
            try:
                cnt = ro.execute("SELECT COUNT(*) FROM settings").fetchone()[0]
                self.assertGreaterEqual(cnt, 5)
                with self.assertRaises(sqlite3.OperationalError):
                    ro.execute("INSERT INTO dismissed_recipes(recipe_id) VALUES('X')")
            finally:
                ro.close()

    def test_cli_parser_edge_cases(self):
        with tempfile.TemporaryDirectory() as tmp:
            ws = _make_workspace(tmp)
            p_help_val = _run_py_cli([
                f"--dir={ws}", "hint", "--project=app", "--query", "help", "--dry-run", "--json",
            ])
            self.assertEqual(p_help_val.returncode, 0)
            js = json.loads(p_help_val.stdout.decode("utf-8"))
            self.assertTrue(js["ok"])
            self.assertFalse(js["emit"])

            h1 = wipgate.op_new(ws, "app", "CLI flag edge test", "Reason containing literal --json")["id"]
            p_json_val = _run_py_cli(["--dir", str(ws), "drop", h1, "--reason", "--json"])
            self.assertEqual(p_json_val.returncode, 0)
            self.assertIn('"status": "dropped"', p_json_val.stdout.decode("utf-8"))

            p_short = _run_py_cli(["--dir", str(ws), "status", "-x"])
            self.assertEqual(p_short.returncode, 2)

            p_lang = _run_py_cli(["--dir", str(ws), "hint", "--project", "app", "--lang", "fr", "--json"])
            self.assertEqual(p_lang.returncode, 2)

            p_glob = _run_py_cli(["--dir", str(ws), "hint", "--project", "app", "--conv-id", "_global", "--json"])
            self.assertEqual(p_glob.returncode, 2)

            p_dup_dir = _run_py_cli(["--dir", str(ws), "--dir", str(ws), "status", "--json"])
            self.assertEqual(p_dup_dir.returncode, 2)

    def test_collide_zero_persistence_and_recipes_dismiss(self):
        with tempfile.TemporaryDirectory() as tmp:
            ws = _make_workspace(tmp)
            wipgate.recipes_path_for(ws).write_text(json.dumps([
                {
                    "id": "REC-A",
                    "project": "app",
                    "title": "Jittered retry queue",
                    "summary": "Decorrelated retry jitter",
                    "keywords": ["jitter", "retry"],
                    "source_refs": ["src:1"],
                    "novelty": 8,
                    "spike_30m": "Load test",
                    "status": "ready",
                }
            ]), encoding="utf-8")
            conn = wipgate.open_ro(wipgate.db_path_for(ws))
            try:
                dv_before = conn.execute("PRAGMA data_version").fetchone()[0]
                cnt_before = conn.execute("SELECT COUNT(*) FROM hypotheses").fetchone()[0]
            finally:
                conn.close()

            col = wipgate.op_collide(ws, "app", mode="recipes", query="jitter retry", limit=3)
            self.assertTrue(col["ok"])
            self.assertEqual(len(col["items"]), 1)

            conn = wipgate.open_ro(wipgate.db_path_for(ws))
            try:
                dv_after = conn.execute("PRAGMA data_version").fetchone()[0]
                cnt_after = conn.execute("SELECT COUNT(*) FROM hypotheses").fetchone()[0]
            finally:
                conn.close()
            self.assertEqual(dv_before, dv_after)
            self.assertEqual(cnt_before, cnt_after)

            dis = wipgate.op_recipes(ws, "dismiss", recipe_id="REC-A")
            self.assertTrue(dis["updated_recipes_file"])
            col2 = wipgate.op_collide(ws, "app", mode="recipes", query="jitter retry", limit=3)
            self.assertEqual(len(col2["items"]), 0)

    def test_w1a_soft_ngram_bm25f_simhash_and_hook_paths(self):
        with tempfile.TemporaryDirectory() as tmp:
            ws = _make_workspace(tmp, allowed_repos=[], projects=["app", "lib", "infra"])
            repo = Path(tmp) / "svc-repo"
            _init_git_repo(repo)
            (repo / "src").mkdir(exist_ok=True)
            (repo / "pkg").mkdir(exist_ok=True)
            (repo / "src" / "async_cache.py").write_text("v = 1\n", encoding="utf-8")
            _run_git(repo, "add", ".")
            _run_git(
                repo,
                "commit",
                "-q",
                "-m",
                'Revert "Add global mutex lock around async cache"',
                "-m",
                "Deadlock under burst load.",
            )
            (repo / "src" / "mod.rs").write_text("pub fn x() {}\n", encoding="utf-8")
            (repo / "pkg" / "__init__.py").write_text("x = 1\n", encoding="utf-8")
            _run_git(repo, "add", ".")
            _run_git(
                repo,
                "commit",
                "-q",
                "-m",
                'Revert "Split package module exports"',
                "-m",
                "Circular startup import.",
            )
            for i in range(12):
                (repo / "src" / f"m{i:02d}.py").write_text(f"v={i}\n", encoding="utf-8")
            _run_git(repo, "add", ".")
            _run_git(
                repo,
                "commit",
                "-q",
                "-m",
                'Revert "Bounded queue backpressure"',
                "-m",
                "Exhausted memory without backpressure.",
            )
            (repo / "src" / "async_cache.py").write_text("v = 2\n", encoding="utf-8")
            _run_git(repo, "add", ".")
            _run_git(
                repo,
                "commit",
                "-q",
                "-m",
                'Rollback "Add global mutex lock around async cache"',
                "-m",
                "Repeated deadlock incident.",
            )

            sg = wipgate.op_seed_git(ws, "app", str(repo), 50)
            self.assertEqual(sg["inserted"], 4)
            bp_item = next(it for it in sg["items"] if "backpressure" in it["title"])
            self.assertEqual(len(bp_item["files"]), 10)

            h1 = wipgate.op_hook(
                ws,
                json.dumps({
                    "session_id": "py-hp-1",
                    "cwd": str(repo),
                    "tool_input": {"file_path": str(repo / "src" / "async_cache.py")},
                    "prompt": "clean this up",
                }),
                dry_run=True,
            )
            self.assertIn("(+1 related)", h1)

            h_only_path = wipgate.op_hook(
                ws,
                json.dumps({
                    "session_id": "py-hp-2",
                    "cwd": str(repo),
                    "path": "src/async_cache.py",
                }),
                dry_run=True,
            )
            self.assertIn("async cache", h_only_path)

            h_prompt_path = wipgate.op_hook(
                ws,
                json.dumps({
                    "session_id": "py-hp-3",
                    "cwd": str(repo),
                    "prompt": "refactor src/async_cache.py",
                }),
                dry_run=True,
            )
            self.assertIn("async cache", h_prompt_path)

            h_gen = wipgate.op_hook(
                ws,
                json.dumps({
                    "session_id": "py-hn-1",
                    "cwd": str(repo),
                    "prompt": "check mod.rs and __init__.py",
                }),
                dry_run=True,
            )
            self.assertEqual(h_gen, "{}\n")

            conn = wipgate.open_rw(wipgate.db_path_for(ws))
            try:
                with conn:
                    long_reason = "During burst traffic adding a redis sentinel pool caused severe deadlock stalls. " + (
                        "redis sentinel pool deadlock contention regression " * 14
                    )
                    conn.execute(
                        "INSERT INTO seeded_dead_ends(id, project, source_kind, source_ref, title, reason, keywords_json, files_json, simhash, cluster_id) "
                        "VALUES('SDE-LONG', 'app', 'git_revert', 'longref', 'Postmortem service latency regression', ?, '[\"regression\"]', '[]', ?, 'SDE-LONG')",
                        (long_reason, f"{wipgate.compute_title_simhash('Postmortem service latency regression'):016x}"),
                    )
                    conn.execute(
                        "INSERT INTO seeded_dead_ends(id, project, source_kind, source_ref, title, reason, keywords_json, files_json, simhash, cluster_id) "
                        "VALUES('SDE-SHORT', 'app', 'git_revert', 'shortref', 'Revert \"Redis sentinel pool\"', 'Caused p99 deadlock.', '[\"redi\",\"sentinel\",\"pool\"]', '[]', ?, 'SDE-SHORT')",
                        (f"{wipgate.compute_title_simhash('Revert \"Redis sentinel pool\"'):016x}",),
                    )
                    conn.execute(
                        "INSERT INTO seeded_dead_ends(id, project, source_kind, source_ref, title, reason, keywords_json, files_json, simhash, cluster_id) "
                        "VALUES('SDE-WAL', 'app', 'git_revert', 'walref', 'Revert \"Disable fsync during WAL batch flush\"', 'Corrupted trailing journal frames.', '[\"fsync\",\"wal\",\"batch\",\"flush\"]', '[]', ?, 'SDE-WAL')",
                        (f"{wipgate.compute_title_simhash('Revert \"Disable fsync during WAL batch flush\"'):016x}",),
                    )
                    conn.execute(
                        "INSERT INTO seeded_dead_ends(id, project, source_kind, source_ref, title, reason, keywords_json, files_json, simhash, cluster_id) "
                        "VALUES('SDE-RW', 'app', 'git_revert', 'rwref', 'Revert \"Use single rwlock token bucket for API rate limiter\"', 'Writer starvation froze burst throttling.', '[\"rwlock\",\"token\",\"bucket\",\"rate\",\"limiter\"]', '[]', ?, 'SDE-RW')",
                        (f"{wipgate.compute_title_simhash('Revert \"Use single rwlock token bucket for API rate limiter\"'):016x}",),
                    )
                    for idx in range(5):
                        t = f"Revert \"Unrelated subsystem tuning number {idx} patch\""
                        conn.execute(
                            "INSERT INTO seeded_dead_ends(id, project, source_kind, source_ref, title, reason, keywords_json, files_json, simhash, cluster_id) "
                            "VALUES(?, 'app', 'git_revert', ?, ?, 'Unrelated failure', '[\"unrelated\",\"subsystem\"]', '[]', ?, ?)",
                            (f"SDE-BG-{idx}", f"bg{idx}", t, f"{wipgate.compute_title_simhash(t):016x}", f"SDE-BG-{idx}"),
                        )
            finally:
                conn.close()

            bm_res = wipgate.op_hint(ws, "app", query="add redis sentinel pool", conv_id="py-bm", dry_run=True)
            self.assertTrue(bm_res["emit"])
            self.assertEqual(bm_res["item_key"], "dead_end:SDE-SHORT")

            bp_res = wipgate.op_hint(ws, "app", query="add back-pressure to the queue", conv_id="py-bp", dry_run=True)
            self.assertTrue(bp_res["emit"])
            self.assertIn("backpressure", bp_res["line"])

            fd_res = wipgate.op_hint(ws, "app", query="disable fdatasync during wal batch flush", conv_id="py-fd", dry_run=True)
            self.assertTrue(fd_res["emit"])
            self.assertEqual(fd_res["item_key"], "dead_end:SDE-WAL")

            rw_res = wipgate.op_hint(ws, "app", query="use rw_lock for token bucket rate limiter", conv_id="py-rw", dry_run=True)
            self.assertTrue(rw_res["emit"])
            self.assertEqual(rw_res["item_key"], "dead_end:SDE-RW")

    def test_kdpp_dedup_twins_and_project_weight_modes(self):
        with tempfile.TemporaryDirectory() as tmp:
            ws = _make_workspace(tmp, allowed_repos=[], projects=["alpha", "beta", "gamma", "delta", "infra"])
            wipgate.recipes_path_for(ws).write_text(json.dumps({"recipes": [
                {
                    "id": "RCP-A-05",
                    "project": "alpha",
                    "title": "Kiefer-Wolfowitz NPMLE for short panels",
                    "summary": "Empirical Bayes variance shrinkage across cohorts",
                    "keywords": ["npmle", "shrinkage", "conformal", "bayes"],
                    "source_refs": ["REF-094-A", "REF-147"],
                    "novelty": 4,
                    "spike_30m": "15m EM check",
                    "status": "ready",
                },
                {
                    "id": "RCP-B-04",
                    "project": "beta",
                    "title": "Kiefer-Wolfowitz NPMLE shrinkage for sparse buckets",
                    "summary": "Stabilize small-sample variance on low counts",
                    "keywords": ["npmle", "shrinkage", "conformal", "buckets"],
                    "source_refs": ["REF-147", "ref-094-a"],
                    "novelty": 4,
                    "spike_30m": "20m cohort shrinkage check",
                    "status": "ready",
                },
                {
                    "id": "RCP-A-CLONE",
                    "project": "alpha",
                    "title": "Kiefer-Wolfowitz NPMLE for short panels",
                    "summary": "Empirical Bayes variance shrinkage across cohorts",
                    "keywords": ["npmle", "shrinkage", "conformal", "bayes"],
                    "source_refs": ["REF-094-A", "REF-147"],
                    "novelty": 4,
                    "spike_30m": "15m EM check",
                    "status": "ready",
                },
                {
                    "id": "RCP-C-01",
                    "project": "gamma",
                    "title": "Mondrian conformal band for cold starts",
                    "summary": "Per-bucket coverage guarantee with drift reset",
                    "keywords": ["conformal", "mondrian", "drift"],
                    "source_refs": ["REF-042", "REF-147"],
                    "novelty": 6,
                    "spike_30m": "25m cross-val test",
                    "status": "ready",
                },
                {
                    "id": "RCP-A-09",
                    "project": "alpha",
                    "title": "Kernelised Bregman distribution audit",
                    "summary": "Compare full predictive distributions without point bias",
                    "keywords": ["conformal", "kfbd", "bregman"],
                    "source_refs": ["REF-227", "REF-169"],
                    "novelty": 4,
                    "spike_30m": "20m jackknife check",
                    "status": "ready",
                },
                {
                    "id": "RCP-D-02",
                    "project": "delta",
                    "title": "Calibrated compaction stop gate",
                    "summary": "Measure information loss before dropping raw span",
                    "keywords": ["conformal", "compaction", "loss"],
                    "source_refs": ["REF-047-B", "REF-147"],
                    "novelty": 5,
                    "spike_30m": "25m 50q eval",
                    "status": "ready",
                },
            ]}), encoding="utf-8")

            cross = wipgate.op_recipes(ws, "match", project=None, query="npmle shrinkage conformal", limit=3)
            cross_ids = [r["id"] for r in cross["recipes"]]
            self.assertEqual(len(cross_ids), 3)
            self.assertEqual(cross_ids[0], "RCP-A-05")
            self.assertNotIn("RCP-B-04", cross_ids)
            self.assertNotIn("RCP-A-CLONE", cross_ids)
            ref_sets = {
                tuple(sorted({x.strip().lower() for x in r["source_refs"] if x.strip()}))
                for r in cross["recipes"]
            }
            self.assertEqual(len(ref_sets), 3)

            in_proj = wipgate.op_recipes(ws, "match", project="alpha", query="npmle conformal", limit=3)
            self.assertEqual([r["id"] for r in in_proj["recipes"]], ["RCP-A-05", "RCP-A-09"])

            expanded = wipgate.op_recipes(ws, "match", project="alpha", query="npmle conformal", limit=10)
            self.assertEqual([r["id"] for r in expanded["recipes"]], ["RCP-A-05", "RCP-A-09", "RCP-A-CLONE"])

            items = wipgate._load_recipes(ws)
            multi = wipgate._select_recipes_kdpp(items, set(), ["alpha", "gamma"], "npmle conformal", 1, 3)
            self.assertEqual([r["id"] for r, _ in multi], ["RCP-A-05", "RCP-C-01", "RCP-A-09"])

            two_only = wipgate.op_recipes(ws, "match", project=None, query="bayes buckets", limit=3)
            self.assertEqual([r["id"] for r in two_only["recipes"]], ["RCP-A-05", "RCP-B-04"])

    def test_zero_comments_and_zero_docstrings_in_python_sources(self):
        targets = [
            REPO_ROOT / "python" / "wipgate.py",
            REPO_ROOT / "python" / "test_wipgate.py",
            REPO_ROOT / "tests" / "parity_test.py",
            REPO_ROOT / "scripts" / "bench_hint.py",
        ]
        for path in targets:
            if not path.exists():
                continue
            src = path.read_text(encoding="utf-8")
            first_line = src.splitlines()[0] if src.splitlines() else ""
            self.assertIn("sys.dont_write_bytecode = True", first_line, f"missing bytecode guard in {path}")
            comments = [
                tok for tok in tokenize.generate_tokens(io.StringIO(src).readline)
                if tok.type == tokenize.COMMENT
            ]
            self.assertEqual(comments, [], f"found comments in {path}: {comments}")
            tree = ast.parse(src)
            for node in ast.walk(tree):
                if isinstance(node, (ast.Module, ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)):
                    self.assertIsNone(ast.get_docstring(node, clean=False), f"found docstring in {path}")


if __name__ == "__main__":
    unittest.main()
