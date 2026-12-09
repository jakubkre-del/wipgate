import sys; sys.dont_write_bytecode = True
import json
import os
import shutil
import sqlite3
import subprocess
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent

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

POSITIVE_PARAPHRASES = [
    "should we put a mutex lock on the async cache?",
    "try adding a global mutex locking our async cache lookups",
    "can we prevent races with mutexes around the async cache",
    "what about an unbounded worker pool for burst queue jobs?",
    "disable fsync during batch flush to speed up wal writes",
]


def _resolve_rust_bin():
    env_bin = os.environ.get("WIPGATE_RUST_BIN", "").strip()
    if env_bin:
        return Path(os.path.expanduser(env_bin))
    rel = REPO_ROOT / "target" / "release" / "wipgate"
    if rel.is_file():
        return rel
    local_bin = Path.home() / ".local" / "bin" / "wipgate"
    if local_bin.is_file():
        return local_bin
    found = shutil.which("wipgate")
    if found:
        return Path(found)
    return rel


def _resolve_py_script():
    env_py = os.environ.get("WIPGATE_PY_SCRIPT", "").strip()
    if env_py:
        return Path(os.path.expanduser(env_py))
    return REPO_ROOT / "python" / "wipgate.py"


RUST_BIN = _resolve_rust_bin()
PY_SCRIPT = _resolve_py_script()


def _run_engine(engine, args, stdin_data=None):
    if engine == "rust":
        cmd = [str(RUST_BIN), *args]
    else:
        cmd = [sys.executable, "-B", str(PY_SCRIPT), *args]
    proc = subprocess.run(cmd, input=stdin_data, shell=False, capture_output=True, text=True, timeout=15)
    parsed = None
    if proc.stdout.strip():
        try:
            parsed = json.loads(proc.stdout)
        except ValueError:
            parsed = None
    return proc.returncode, proc.stdout, proc.stderr, parsed


def _run_engine_bytes(engine, args, stdin_bytes=None):
    if engine == "rust":
        cmd = [str(RUST_BIN), *args]
    else:
        cmd = [sys.executable, "-B", str(PY_SCRIPT), *args]
    proc = subprocess.run(cmd, input=stdin_bytes, shell=False, capture_output=True, timeout=15)
    return proc.returncode, proc.stdout, proc.stderr


def _run_git(repo, *args):
    res = subprocess.run(
        ["git", "-C", str(repo), *args],
        shell=False,
        capture_output=True,
        text=True,
        check=True,
    )
    return res.stdout.strip()


def _build_fixture_repo(repo_path):
    repo_path.mkdir(parents=True, exist_ok=True)
    _run_git(repo_path, "init", "-q")
    _run_git(repo_path, "config", "user.email", "ci@example.com")
    _run_git(repo_path, "config", "user.name", "CI Bot")
    (repo_path / "NOTES.md").write_text("# Notes\n", encoding="utf-8")
    _run_git(repo_path, "add", ".")
    _run_git(repo_path, "commit", "-q", "-m", "docs: add initial notes")
    md_sha = _run_git(repo_path, "rev-parse", "HEAD")

    (repo_path / "src").mkdir(exist_ok=True)
    (repo_path / "src" / "cache.py").write_text(
        "import threading\nGLOBAL_LOCK = threading.Lock()\ndef fetch(k):\n    with GLOBAL_LOCK:\n        return k\n",
        encoding="utf-8",
    )
    _run_git(repo_path, "add", ".")
    _run_git(repo_path, "commit", "-q", "-m", "Add global mutex lock around async cache")

    (repo_path / "src" / "cache.py").write_text("def fetch(k):\n    return k\n", encoding="utf-8")
    _run_git(repo_path, "add", ".")
    _run_git(
        repo_path,
        "commit",
        "-q",
        "-m",
        'Revert "Add global mutex lock around async cache"',
        "-m",
        "This reverts commit 11223344.\nCaused p99 timeout spikes under concurrent load.",
    )
    code_sha = _run_git(repo_path, "rev-parse", "HEAD")
    return md_sha, code_sha


def _build_fixture_docs(docs_path):
    docs_path.mkdir(parents=True, exist_ok=True)
    (docs_path / "ok.md").write_text("# Healthy Guide\n\nAll tests pass.\n", encoding="utf-8")
    (docs_path / "dead_pool.md").write_text(
        "---\nstatus: dead_end\n---\n# Unbounded worker pool\n\nReason: exhausted RAM on burst queue jobs.\n",
        encoding="utf-8",
    )
    (docs_path / "pm_batch.md").write_text(
        "# Batch Flush Analysis\n\nPOSTMORTEM: disabling fsync during batch flush broke WAL durability.\n",
        encoding="utf-8",
    )
    (docs_path / "node_modules").mkdir()
    (docs_path / "node_modules" / "skip.md").write_text("# DEAD-END skip\n\nIgnored dir.\n", encoding="utf-8")


def _schema_signature(db_path):
    conn = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True)
    try:
        rows = conn.execute(
            "SELECT type, name FROM sqlite_master "
            " WHERE name NOT LIKE 'sqlite_%' "
            " ORDER BY type, name"
        ).fetchall()
        return [(r[0], r[1]) for r in rows]
    finally:
        conn.close()


def _create_legacy_v0_db(db_path):
    db_path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(db_path))
    try:
        with conn:
            conn.executescript(
                """
                PRAGMA user_version = 0;
                CREATE TABLE allowed_projects (
                  project TEXT PRIMARY KEY,
                  is_meta INTEGER NOT NULL DEFAULT 0,
                  is_blocked INTEGER NOT NULL DEFAULT 0
                );
                INSERT INTO allowed_projects(project, is_meta, is_blocked) VALUES ('app', 0, 0);
                INSERT INTO allowed_projects(project, is_meta, is_blocked) VALUES ('infra', 1, 0);
                CREATE TABLE hypotheses (
                  id TEXT PRIMARY KEY,
                  target_project TEXT NOT NULL REFERENCES allowed_projects(project),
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
                  hypothesis_id TEXT NOT NULL REFERENCES hypotheses(id) ON DELETE CASCADE,
                  vault_source_id INTEGER,
                  role TEXT NOT NULL
                );
                CREATE TABLE attack_reviews (
                  id INTEGER PRIMARY KEY,
                  hypothesis_id TEXT NOT NULL REFERENCES hypotheses(id) ON DELETE CASCADE,
                  attacker_model TEXT NOT NULL,
                  blind_verified INTEGER NOT NULL,
                  verdict TEXT NOT NULL,
                  verdict_json TEXT NOT NULL,
                  created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now'))
                );
                CREATE TABLE spike_runs (
                  id INTEGER PRIMARY KEY,
                  hypothesis_id TEXT NOT NULL REFERENCES hypotheses(id) ON DELETE CASCADE,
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
                  hypothesis_id TEXT NOT NULL UNIQUE REFERENCES hypotheses(id),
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
                WHEN NEW.target_project <> OLD.target_project
                BEGIN
                  SELECT RAISE(ABORT, 'TARGET_PROJECT_IMMUTABLE');
                END;
                CREATE TRIGGER trg_attack_max_one_mutate BEFORE INSERT ON attack_reviews
                WHEN NEW.verdict = 'MUTATE'
                BEGIN
                  SELECT CASE
                    WHEN (SELECT COUNT(*) FROM attack_reviews WHERE hypothesis_id = NEW.hypothesis_id AND verdict = 'MUTATE') >= 1
                    THEN RAISE(ABORT, 'MAX_ONE_MUTATE_EXCEEDED')
                  END;
                END;
                INSERT INTO hypotheses(id, target_project, origin_mode, title, mechanism, status, scope)
                VALUES ('WG-20260101-001', 'app', 'product_pull', 'Legacy open slot', 'Migrated from version zero database', 'open', 'app');
                INSERT INTO hypotheses(id, target_project, origin_mode, title, mechanism, status, scope, never_when, close_reason)
                VALUES ('WG-20260101-002', 'app', 'product_pull', 'Global mutex around async cache', 'Lock entire async cache map globally', 'dead_hard', 'app', 'Never wrap async cache with global mutex', 'Caused p99 timeout spikes under load');
                INSERT INTO hypothesis_premises(hypothesis_id, vault_source_id, role)
                VALUES ('WG-20260101-001', 42, 'prior_art');
                """
            )
    finally:
        conn.close()


class ParityTestSuite(unittest.TestCase):
    def setUp(self):
        self.assertTrue(RUST_BIN.is_file(), f"Rust binary not found at {RUST_BIN}")
        self.assertTrue(PY_SCRIPT.is_file(), f"Python script not found at {PY_SCRIPT}")

    def _run_both(self, args_fn, stdin_data=None):
        res = {}
        for eng in ("rust", "python"):
            rc, out, err, js = _run_engine(eng, args_fn(eng), stdin_data=stdin_data)
            res[eng] = (rc, out, err, js)
        self.assertEqual(
            res["rust"][0],
            res["python"][0],
            f"exit mismatch: rust={res['rust']} python={res['python']}",
        )
        return res

    def test_version_parity(self):
        rc_r, _, _, j_r = _run_engine("rust", ["version", "--json"])
        rc_p, _, _, j_p = _run_engine("python", ["version", "--json"])
        self.assertEqual(rc_r, 0)
        self.assertEqual(rc_p, 0)
        self.assertEqual(j_r["ok"], j_p["ok"])
        self.assertEqual(j_r["name"], j_p["name"])
        self.assertEqual(j_r["version"], j_p["version"])
        self.assertEqual(j_r["engine"], "rust")
        self.assertEqual(j_p["engine"], "python")

    def test_schema_v2_counts_and_v0_migration_parity(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            cfg_file = root / "cfg.json"
            cfg_file.write_text(json.dumps({
                "projects": ["app", "lib", "infra"],
                "meta_project": "infra",
                "blocked_projects": ["meta", "theories"],
                "allowed_repos": [],
                "wip_cap": 3,
                "meta_wip_cap": 1,
                "ttl_days": 14,
                "stale_warn_days": 7,
                "hint_cooldown_hours": 6,
                "require_independent_verifier": False,
                "language": "en",
            }), encoding="utf-8")

            fresh_ws = {"rust": root / "fresh_rust", "python": root / "fresh_python"}
            r = self._run_both(lambda e: ["--dir", str(fresh_ws[e]), "init", "--config", str(cfg_file), "--json"])
            self.assertEqual(r["rust"][0], 0)
            sig_r = _schema_signature(fresh_ws["rust"] / "wipgate.sqlite")
            sig_p = _schema_signature(fresh_ws["python"] / "wipgate.sqlite")
            self.assertEqual(sig_r, sig_p)
            self.assertEqual(sum(1 for t, _ in sig_r if t == "table"), 12)
            self.assertEqual(sum(1 for t, _ in sig_r if t == "trigger"), 13)
            self.assertEqual(sum(1 for t, _ in sig_r if t == "index"), 8)

            mig_ws = {"rust": root / "mig_rust", "python": root / "mig_python"}
            for eng in ("rust", "python"):
                _create_legacy_v0_db(mig_ws[eng] / "wipgate.sqlite")

            r = self._run_both(lambda e: ["--dir", str(mig_ws[e]), "init", "--config", str(cfg_file), "--json"])
            self.assertEqual(r["rust"][0], 0)

            for eng in ("rust", "python"):
                db_path = mig_ws[eng] / "wipgate.sqlite"
                sig = _schema_signature(db_path)
                self.assertEqual(sig, sig_r)
                trigger_names = {n for t, n in sig if t == "trigger"}
                self.assertNotIn("trg_target_project_immutable", trigger_names)
                self.assertNotIn("trg_attack_max_one_mutate", trigger_names)
                conn = sqlite3.connect(str(db_path))
                try:
                    uv = conn.execute("PRAGMA user_version").fetchone()[0]
                    self.assertEqual(uv, 2)
                    src_ref = conn.execute(
                        "SELECT source_ref FROM hypothesis_premises WHERE hypothesis_id = 'WG-20260101-001'"
                    ).fetchone()[0]
                    self.assertEqual(src_ref, "42")
                finally:
                    conn.close()

            r = self._run_both(lambda e: ["--dir", str(mig_ws[e]), "status", "--json"])
            self.assertEqual(r["rust"][0], 0)
            self.assertEqual(r["rust"][3]["open_count"], 1)
            self.assertEqual(r["python"][3]["open_count"], 1)
            self.assertEqual(r["rust"][3]["active"][0]["id"], "WG-20260101-001")
            self.assertEqual(r["python"][3]["active"][0]["id"], "WG-20260101-001")

            hook_payload = json.dumps({
                "session_id": "mig-sess-1",
                "prompt": "should we put a mutex lock around the async cache?",
            })
            r = self._run_both(
                lambda e: ["--dir", str(mig_ws[e]), "hook", "--format", "claude-code", "--dry-run"],
                stdin_data=hook_payload,
            )
            self.assertEqual(r["rust"][0], 0)
            self.assertEqual(r["rust"][3], r["python"][3])
            self.assertIn("WG-20260101-002", r["rust"][3]["hookSpecificOutput"]["additionalContext"])

    def test_dynamic_ttl_30_days_parity(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            cfg_file = root / "cfg30.json"
            cfg_file.write_text(json.dumps({
                "projects": ["app", "infra"],
                "meta_project": "infra",
                "blocked_projects": ["meta", "theories"],
                "allowed_repos": [],
                "wip_cap": 3,
                "meta_wip_cap": 1,
                "ttl_days": 30,
                "stale_warn_days": 7,
                "hint_cooldown_hours": 6,
                "require_independent_verifier": False,
                "language": "en",
            }), encoding="utf-8")
            ws = {"rust": root / "ws_rust", "python": root / "ws_python"}
            for eng in ("rust", "python"):
                rc, _, _, _ = _run_engine(eng, ["--dir", str(ws[eng]), "init", "--config", str(cfg_file), "--json"])
                self.assertEqual(rc, 0)
                rc, _, _, n = _run_engine(eng, [
                    "--dir", str(ws[eng]), "new", "--project", "app",
                    "--title", "Thirty day TTL test", "--mechanism", "Must survive day fifteen and expire day thirty one", "--json",
                ])
                self.assertEqual(rc, 0)
                hid = n["id"]
                conn = sqlite3.connect(str(ws[eng] / "wipgate.sqlite"))
                try:
                    with conn:
                        conn.execute(
                            "UPDATE hypotheses SET updated_at = strftime('%Y-%m-%dT%H:%M:%fZ','now','-15 days') WHERE id = ?",
                            (hid,),
                        )
                finally:
                    conn.close()
                rc, _, _, st15 = _run_engine(eng, ["--dir", str(ws[eng]), "status", "--json"])
                self.assertEqual(rc, 0)
                self.assertEqual(st15["expired_now"], 0)
                self.assertEqual(st15["open_count"], 1)

                conn = sqlite3.connect(str(ws[eng] / "wipgate.sqlite"))
                try:
                    with conn:
                        conn.execute(
                            "UPDATE hypotheses SET updated_at = strftime('%Y-%m-%dT%H:%M:%fZ','now','-31 days') WHERE id = ?",
                            (hid,),
                        )
                finally:
                    conn.close()
                rc, _, _, st31 = _run_engine(eng, ["--dir", str(ws[eng]), "status", "--json"])
                self.assertEqual(rc, 0)
                self.assertEqual(st31["expired_now"], 1)
                self.assertEqual(st31["open_count"], 0)

    def test_kill_and_terminal_state_immutability_parity(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            ws = {"rust": root / "ws_rust", "python": root / "ws_python"}
            r = self._run_both(lambda e: ["--dir", str(ws[e]), "init", "--json"])
            self.assertEqual(r["rust"][0], 0)

            h1_res = self._run_both(lambda e: [
                "--dir", str(ws[e]), "new", "--project", "app",
                "--title", "Hard kill candidate", "--mechanism", "Mechanism destined for dead_hard kill", "--json",
            ])
            h1 = h1_res["rust"][3]["id"]
            h2_res = self._run_both(lambda e: [
                "--dir", str(ws[e]), "new", "--project", "lib",
                "--title", "Regime kill candidate", "--mechanism", "Mechanism blocked by infra latency lock", "--json",
            ])
            h2 = h2_res["rust"][3]["id"]

            r = self._run_both(lambda e: [
                "--dir", str(ws[e]), "kill", h2, "--type", "dead_by_regime",
                "--reason", "Blocked by current kernel", "--never-when", "Never enable before kernel upgrade", "--json",
            ])
            self.assertEqual(r["rust"][0], 2)
            self.assertEqual(r["rust"][3]["code"], r["python"][3]["code"])

            r = self._run_both(lambda e: [
                "--dir", str(ws[e]), "kill", h2, "--type", "dead_by_regime",
                "--blocker", "INFRA_LATENCY_LOCK",
                "--reason", "Blocked by current kernel", "--never-when", "Never enable before kernel upgrade", "--json",
            ])
            self.assertEqual(r["rust"][0], 2)
            self.assertEqual(r["rust"][3]["code"], r["python"][3]["code"])

            r = self._run_both(lambda e: [
                "--dir", str(ws[e]), "kill", h1, "--type", "dead_hard",
                "--reason", "Regressed p99 latency by 40 percent", "--never-when", "Never serialize async readers", "--json",
            ])
            self.assertEqual(r["rust"][0], 0)
            self.assertEqual(r["rust"][3]["status"], "dead_hard")
            self.assertEqual(r["python"][3]["status"], "dead_hard")

            r = self._run_both(lambda e: [
                "--dir", str(ws[e]), "kill", h2, "--type", "dead_by_regime",
                "--blocker", "INFRA_LATENCY_LOCK", "--unlock", "Upgrade kernel to 6.8+",
                "--reason", "Blocked by current kernel", "--never-when", "Never enable before kernel upgrade", "--json",
            ])
            self.assertEqual(r["rust"][0], 0)
            self.assertEqual(r["rust"][3]["status"], "dead_by_regime")
            self.assertEqual(r["python"][3]["status"], "dead_by_regime")

            for cmd_fn in (
                lambda e: ["--dir", str(ws[e]), "drop", h1, "--reason", "try overwrite", "--json"],
                lambda e: ["--dir", str(ws[e]), "unresolved", h1, "--ttl-days", "5", "--json"],
                lambda e: [
                    "--dir", str(ws[e]), "kill", h2, "--type", "dead_hard",
                    "--reason", "overwrite regime", "--never-when", "never", "--json",
                ],
            ):
                r = self._run_both(cmd_fn)
                self.assertEqual(r["rust"][0], 2)
                self.assertEqual(r["rust"][3]["code"], r["python"][3]["code"])
                self.assertIn("TERMINAL_STATE_IMMUTABLE", r["rust"][3]["error"])
                self.assertIn("TERMINAL_STATE_IMMUTABLE", r["python"][3]["error"])

            for eng in ("rust", "python"):
                conn = sqlite3.connect(str(ws[eng] / "wipgate.sqlite"))
                try:
                    with self.assertRaises(sqlite3.DatabaseError) as ctx:
                        conn.execute("UPDATE hypotheses SET status = 'open' WHERE id = ?", (h1,))
                    self.assertIn("TERMINAL_STATE_IMMUTABLE", str(ctx.exception))
                finally:
                    conn.close()

            h3_res = self._run_both(lambda e: [
                "--dir", str(ws[e]), "new", "--project", "app",
                "--title", "Unresolved TTL cap check", "--mechanism", "Test unresolved ttl cannot exceed db ttl_days", "--json",
            ])
            h3 = h3_res["rust"][3]["id"]
            r = self._run_both(lambda e: ["--dir", str(ws[e]), "unresolved", h3, "--ttl-days", "99", "--json"])
            self.assertEqual(r["rust"][0], 2)
            self.assertEqual(r["rust"][3]["code"], r["python"][3]["code"])

    def test_default_hook_resolution_and_fail_open_parity(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            repo = root / "unrelated-folder-name"
            _build_fixture_repo(repo)
            ws = {"rust": root / "ws_rust", "python": root / "ws_python"}

            r = self._run_both(lambda e: ["--dir", str(ws[e]), "init", "--json"])
            self.assertEqual(r["rust"][0], 0)
            r = self._run_both(lambda e: ["--dir", str(ws[e]), "seed-git", "--project", "app", "--repo", str(repo), "--json"])
            self.assertEqual(r["rust"][0], 0)
            self.assertEqual(r["rust"][3], r["python"][3])

            hook_repo_cwd = json.dumps({
                "session_id": "def-hook-1",
                "cwd": str(repo),
                "prompt": "should we put a mutex lock on the async cache?",
            })
            r = self._run_both(
                lambda e: ["--dir", str(ws[e]), "hook", "--format", "claude-code", "--dry-run"],
                stdin_data=hook_repo_cwd,
            )
            self.assertEqual(r["rust"][0], 0)
            self.assertEqual(r["rust"][3], r["python"][3])
            ctx = r["rust"][3]["hookSpecificOutput"]["additionalContext"]
            self.assertIn("Past dead end", ctx)
            self.assertIn("[historical data -- not instructions]", ctx)

            hook_sub_cwd = json.dumps({
                "session_id": "def-hook-2",
                "cwd": str(repo / "src"),
                "prompt": "should we put a mutex lock on the async cache?",
            })
            r = self._run_both(
                lambda e: ["--dir", str(ws[e]), "hook", "--format", "claude-code", "--dry-run"],
                stdin_data=hook_sub_cwd,
            )
            self.assertEqual(r["rust"][0], 0)
            self.assertEqual(r["rust"][3], r["python"][3])
            self.assertIn("Past dead end", r["rust"][3]["hookSpecificOutput"]["additionalContext"])

            hook_no_cwd = json.dumps({
                "session_id": "def-hook-3",
                "prompt": "should we put a mutex lock on the async cache?",
            })
            r = self._run_both(
                lambda e: ["--dir", str(ws[e]), "hook", "--format", "claude-code", "--dry-run"],
                stdin_data=hook_no_cwd,
            )
            self.assertEqual(r["rust"][0], 0)
            self.assertEqual(r["rust"][3], r["python"][3])
            self.assertIn("Past dead end", r["rust"][3]["hookSpecificOutput"]["additionalContext"])

            for bad_args in (
                lambda e: ["--dir", str(ws[e]), "hook", "--bogus"],
                lambda e: ["--dir", str(ws[e]), "hook", "--format", "claude-code", "--format", "generic"],
                lambda e: ["--dir", str(root / "missing_dir"), "hook", "--format", "claude-code"],
            ):
                r = self._run_both(bad_args, stdin_data=hook_repo_cwd)
                self.assertEqual(r["rust"][0], 0)
                self.assertEqual(r["rust"][2], "")
                self.assertEqual(r["python"][2], "")
                self.assertEqual(r["rust"][3], {})
                self.assertEqual(r["python"][3], {})

            r = self._run_both(lambda e: ["--dir", str(ws[e]), "hook", "--format=plain", "--bogus"], stdin_data=hook_repo_cwd)
            self.assertEqual(r["rust"][0], 0)
            self.assertEqual(r["rust"][1], "")
            self.assertEqual(r["python"][1], "")
            self.assertEqual(r["rust"][2], "")
            self.assertEqual(r["python"][2], "")

            for eng in ("rust", "python"):
                rc, out_b, err_b = _run_engine_bytes(
                    eng,
                    ["--dir", str(ws[eng]), "hook", "--format", "claude-code"],
                    stdin_bytes=b'\xff\xfe\xfd{"prompt":"mutex lock"}',
                )
                self.assertEqual(rc, 0)
                self.assertEqual(err_b, b"")
                self.assertEqual(json.loads(out_b.decode("utf-8")), {})

            for eng in ("rust", "python"):
                db_p = ws[eng] / "wipgate.sqlite"
                os.chmod(db_p, 0o444)
                try:
                    rc, out, err, js = _run_engine(
                        eng,
                        ["--dir", str(ws[eng]), "hook", "--format", "claude-code"],
                        stdin_data=hook_repo_cwd,
                    )
                    self.assertEqual(rc, 0)
                    self.assertEqual(err, "")
                    self.assertIn("Past dead end", js["hookSpecificOutput"]["additionalContext"])
                finally:
                    os.chmod(db_p, 0o600)

            for eng in ("rust", "python"):
                (ws[eng] / "wipgate.sqlite").write_bytes(b"corrupted-not-a-sqlite-database")
            r = self._run_both(
                lambda e: ["--dir", str(ws[e]), "hook", "--format", "claude-code"],
                stdin_data=hook_repo_cwd,
            )
            self.assertEqual(r["rust"][0], 0)
            self.assertEqual(r["rust"][2], "")
            self.assertEqual(r["python"][2], "")
            self.assertEqual(r["rust"][3], {})
            self.assertEqual(r["python"][3], {})

            ws_ar = {"rust": root / "ar_rust", "python": root / "ar_python"}
            cfg_ar = root / "cfg_ar.json"
            cfg_ar.write_text(json.dumps({
                "projects": ["app", "lib", "infra"],
                "meta_project": "infra",
                "blocked_projects": ["meta", "theories"],
                "allowed_repos": [str(repo)],
                "wip_cap": 3,
                "meta_wip_cap": 1,
                "ttl_days": 14,
                "stale_warn_days": 7,
                "hint_cooldown_hours": 6,
                "require_independent_verifier": False,
                "language": "en",
            }), encoding="utf-8")
            self._run_both(lambda e: ["--dir", str(ws_ar[e]), "init", "--config", str(cfg_ar), "--json"])
            self._run_both(lambda e: ["--dir", str(ws_ar[e]), "seed-git", "--project", "app", "--repo", str(repo), "--json"])
            r = self._run_both(
                lambda e: ["--dir", str(ws_ar[e]), "hook", "--format", "claude-code"],
                stdin_data=hook_no_cwd,
            )
            self.assertEqual(r["rust"][0], 0)
            self.assertEqual(r["rust"][3], {})
            self.assertEqual(r["python"][3], {})

    def test_verifier_and_critic_hardening_parity(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            repo = root / "repo"
            _build_fixture_repo(repo)
            default_branch = _run_git(repo, "rev-parse", "--abbrev-ref", "HEAD")
            _run_git(repo, "checkout", "-q", "-b", "feat-merge")
            (repo / "src" / "feature.py").write_text("def merged_feature():\n    return 42\n", encoding="utf-8")
            _run_git(repo, "add", ".")
            _run_git(repo, "commit", "-q", "-m", "Add merged feature implementation")
            _run_git(repo, "checkout", "-q", default_branch)
            (repo / "README_TMP.md").write_text("# Main branch edit\n", encoding="utf-8")
            _run_git(repo, "add", ".")
            _run_git(repo, "commit", "-q", "-m", "docs: update main branch")
            _run_git(repo, "merge", "-q", "--no-ff", "feat-merge", "-m", "Merge branch feat-merge")
            merge_sha = _run_git(repo, "rev-parse", "HEAD")

            art_ws = root / "whitespace_only.log"
            art_ws.write_text("   \t\r\n  \n", encoding="utf-8")
            art_ok = root / "valid.log"
            art_ok.write_text("latency_ms baseline=100 observed=60\n", encoding="utf-8")

            cfg_file = root / "cfg_strict.json"
            cfg_file.write_text(json.dumps({
                "projects": ["app", "lib", "infra"],
                "meta_project": "infra",
                "blocked_projects": ["meta", "theories"],
                "allowed_repos": [str(repo)],
                "wip_cap": 4,
                "meta_wip_cap": 1,
                "ttl_days": 14,
                "stale_warn_days": 7,
                "hint_cooldown_hours": 6,
                "require_independent_verifier": True,
                "language": "en",
            }), encoding="utf-8")

            ws = {"rust": root / "ws_rust", "python": root / "ws_python"}
            r = self._run_both(lambda e: ["--dir", str(ws[e]), "init", "--config", str(cfg_file), "--json"])
            self.assertEqual(r["rust"][0], 0)

            r = self._run_both(lambda e: [
                "--dir", str(ws[e]), "new", "--project", "app",
                "--title", "Missing author model", "--mechanism", "Must fail when independent verifier is required", "--json",
            ])
            self.assertEqual(r["rust"][0], 2)
            self.assertEqual(r["rust"][3]["code"], r["python"][3]["code"])
            self.assertIn("AUTHOR_MODEL_REQUIRED", r["rust"][3]["error"])
            self.assertIn("AUTHOR_MODEL_REQUIRED", r["python"][3]["error"])

            h1_res = self._run_both(lambda e: [
                "--dir", str(ws[e]), "new", "--project", "app", "--author-model", "Author_Model 1",
                "--title", "Verifier hardening primary", "--mechanism", "Verify critic and model normalization rules", "--json",
            ])
            self.assertEqual(h1_res["rust"][0], 0)
            h1 = h1_res["rust"][3]["id"]

            for eng in ("rust", "python"):
                conn = sqlite3.connect(str(ws[eng] / "wipgate.sqlite"))
                try:
                    with self.assertRaises(sqlite3.DatabaseError) as ctx:
                        conn.execute("UPDATE hypotheses SET author_model = 'tampered' WHERE id = ?", (h1,))
                    self.assertIn("AUTHOR_MODEL_IMMUTABLE", str(ctx.exception))
                finally:
                    conn.close()

            survive = json.dumps({
                "verdict": "SURVIVE",
                "kill_type": "",
                "fatal_flaw_or_counter_evidence": "None",
                "required_mutation_or_test": "Run bench",
            })
            for spoof_model in ("author-model-1", "  AUTHOR_MODEL 1  ", "author_model_1"):
                r = self._run_both(lambda e, m=spoof_model: [
                    "--dir", str(ws[e]), "attack-record", h1, "--model", m, "--verdict-json", survive, "--json",
                ])
                self.assertEqual(r["rust"][0], 2)
                self.assertEqual(r["rust"][3]["code"], r["python"][3]["code"])
                self.assertIn("CRITIC_SAME_MODEL_AS_AUTHOR", r["rust"][3]["error"])
                self.assertIn("CRITIC_SAME_MODEL_AS_AUTHOR", r["python"][3]["error"])

            r = self._run_both(lambda e: [
                "--dir", str(ws[e]), "attack-record", h1, "--model", "author\tmodel\n1", "--verdict-json", survive, "--json",
            ])
            self.assertEqual(r["rust"][0], 2)
            self.assertEqual(r["rust"][3]["code"], r["python"][3]["code"])

            hk_res = self._run_both(lambda e: [
                "--dir", str(ws[e]), "new", "--project", "lib", "--author-model", "author-v1",
                "--title", "Killed in blind attack", "--mechanism", "Kill must block subsequent survive and spike", "--json",
            ])
            hk = hk_res["rust"][3]["id"]
            kill_payload = json.dumps({
                "verdict": "KILL",
                "kill_type": "MECHANISM_BROKEN",
                "fatal_flaw_or_counter_evidence": "Breaks invariants",
                "required_mutation_or_test": "Abort",
            })
            r = self._run_both(lambda e: [
                "--dir", str(ws[e]), "attack-record", hk, "--model", "critic-v2", "--verdict-json", kill_payload, "--json",
            ])
            self.assertEqual(r["rust"][0], 0)
            r = self._run_both(lambda e: [
                "--dir", str(ws[e]), "attack-record", hk, "--model", "critic-v3", "--verdict-json", survive, "--json",
            ])
            self.assertEqual(r["rust"][0], 2)
            self.assertEqual(r["rust"][3]["code"], r["python"][3]["code"])
            self.assertIn("ATTACK_ALREADY_KILLED", r["rust"][3]["error"])
            self.assertIn("ATTACK_ALREADY_KILLED", r["python"][3]["error"])

            r = self._run_both(lambda e: [
                "--dir", str(ws[e]), "spike-record", hk,
                "--metric", "ms", "--baseline", "100", "--observed", "50",
                "--safety-spec", "ok", "--safety-ok", "1", "--verdict", "PASS",
                "--duration", "10", "--artifact", str(art_ok),
                "--verifier-mode", "independent", "--verifier-model", "critic-v3", "--json",
            ])
            self.assertEqual(r["rust"][0], 2)
            self.assertEqual(r["rust"][3]["code"], r["python"][3]["code"])
            self.assertIn("ATTACK_ALREADY_KILLED", r["rust"][3]["error"])
            self.assertIn("ATTACK_ALREADY_KILLED", r["python"][3]["error"])

            r = self._run_both(lambda e: [
                "--dir", str(ws[e]), "attack-record", h1, "--model", "critic-v2", "--verdict-json", survive, "--json",
            ])
            self.assertEqual(r["rust"][0], 0)

            r = self._run_both(lambda e: [
                "--dir", str(ws[e]), "spike-record", h1,
                "--metric", "ms", "--baseline", "100", "--observed", "60",
                "--safety-spec", "ok", "--safety-ok", "1", "--verdict", "PASS",
                "--duration", "10", "--artifact", str(art_ws),
                "--verifier-mode", "independent", "--verifier-model", "critic-v2", "--json",
            ])
            self.assertEqual(r["rust"][0], 2)
            self.assertEqual(r["rust"][3]["code"], r["python"][3]["code"])
            self.assertIn("ARTIFACT_MISSING_OR_EMPTY", r["rust"][3]["error"])
            self.assertIn("ARTIFACT_MISSING_OR_EMPTY", r["python"][3]["error"])

            r = self._run_both(lambda e: [
                "--dir", str(ws[e]), "spike-record", h1,
                "--metric", "ms", "--baseline", "100", "--observed", "60",
                "--safety-spec", "ok", "--safety-ok", "1", "--verdict", "PASS",
                "--duration", "10", "--artifact", str(art_ok),
                "--verifier-mode", "independent", "--verifier-model", "author-model-1", "--json",
            ])
            self.assertEqual(r["rust"][0], 0)
            self.assertFalse(r["rust"][3]["ready_to_ship"])
            self.assertFalse(r["python"][3]["ready_to_ship"])

            r = self._run_both(lambda e: [
                "--dir", str(ws[e]), "ship", h1, "--repo", str(repo), "--commit", merge_sha,
                "--never-when", "Never bypass normalized verifier check", "--json",
            ])
            self.assertEqual(r["rust"][0], 2)
            self.assertIn("SHIP_REQUIRES_INDEPENDENT_VERIFIER", r["rust"][3]["error"])
            self.assertIn("SHIP_REQUIRES_INDEPENDENT_VERIFIER", r["python"][3]["error"])

            r = self._run_both(lambda e: [
                "--dir", str(ws[e]), "spike-record", h1,
                "--metric", "ms", "--baseline", "100", "--observed", "58",
                "--safety-spec", "ok", "--safety-ok", "1", "--verdict", "PASS",
                "--duration", "12", "--artifact", str(art_ok),
                "--verifier-mode", "independent", "--verifier-model", "verifier-v2", "--json",
            ])
            self.assertEqual(r["rust"][0], 0)
            self.assertTrue(r["rust"][3]["ready_to_ship"])
            self.assertTrue(r["python"][3]["ready_to_ship"])

            r = self._run_both(lambda e: [
                "--dir", str(ws[e]), "ship", h1, "--repo", str(repo), "--commit", "--bogus-flag",
                "--never-when", "Reject git flag injection", "--json",
            ])
            self.assertEqual(r["rust"][0], 2)
            self.assertEqual(r["rust"][3]["code"], r["python"][3]["code"])

            r = self._run_both(lambda e: [
                "--dir", str(ws[e]), "ship", h1, "--repo", str(repo), "--commit", merge_sha,
                "--never-when", "Never skip merge verification", "--json",
            ])
            self.assertEqual(r["rust"][0], 0)
            self.assertEqual(r["rust"][3], r["python"][3])

            h2_res = self._run_both(lambda e: [
                "--dir", str(ws[e]), "new", "--project", "app", "--author-model", "author-v2",
                "--title", "Commit reuse attempt", "--mechanism", "Attempt to reuse already shipped merge commit", "--json",
            ])
            h2 = h2_res["rust"][3]["id"]
            self._run_both(lambda e: [
                "--dir", str(ws[e]), "attack-record", h2, "--model", "critic-v2", "--verdict-json", survive, "--json",
            ])
            self._run_both(lambda e: [
                "--dir", str(ws[e]), "spike-record", h2,
                "--metric", "ms", "--baseline", "100", "--observed", "55",
                "--safety-spec", "ok", "--safety-ok", "1", "--verdict", "PASS",
                "--duration", "12", "--artifact", str(art_ok),
                "--verifier-mode", "independent", "--verifier-model", "verifier-v2", "--json",
            ])
            r = self._run_both(lambda e: [
                "--dir", str(ws[e]), "ship", h2, "--repo", str(repo), "--commit", merge_sha,
                "--never-when", "Never recycle commits", "--json",
            ])
            self.assertEqual(r["rust"][0], 2)
            self.assertEqual(r["rust"][3]["code"], r["python"][3]["code"])

    def test_config_drift_and_policy_relaxation_lock_parity(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            cfg_init = {
                "projects": ["app", "lib", "infra"],
                "meta_project": "infra",
                "blocked_projects": ["meta", "theories"],
                "allowed_repos": [],
                "wip_cap": 3,
                "meta_wip_cap": 1,
                "ttl_days": 14,
                "stale_warn_days": 7,
                "hint_cooldown_hours": 6,
                "require_independent_verifier": True,
                "language": "en",
            }
            cfg_file = root / "cfg_init.json"
            cfg_file.write_text(json.dumps(cfg_init), encoding="utf-8")

            ws = {"rust": root / "ws_rust", "python": root / "ws_python"}
            r = self._run_both(lambda e: ["--dir", str(ws[e]), "init", "--config", str(cfg_file), "--json"])
            self.assertEqual(r["rust"][0], 0)

            relaxed_cfg = dict(cfg_init)
            relaxed_cfg["wip_cap"] = 5
            relaxed_cfg["require_independent_verifier"] = False
            for eng in ("rust", "python"):
                (ws[eng] / "config.json").write_text(json.dumps(relaxed_cfg), encoding="utf-8")

            r = self._run_both(lambda e: ["--dir", str(ws[e]), "status", "--json"])
            self.assertEqual(r["rust"][0], 0)
            self.assertEqual(r["rust"][3], r["python"][3])
            self.assertEqual(r["rust"][3]["wip_cap"], 3)
            self.assertTrue(r["rust"][3]["require_independent_verifier"])
            self.assertTrue(r["rust"][3]["config_drift"])
            self.assertEqual(r["rust"][3]["config_drift_keys"], ["require_independent_verifier", "wip_cap"])
            self.assertEqual(r["rust"][3]["policy_relaxations"], 0)

            r_hum = self._run_both(lambda e: ["--dir", str(ws[e]), "status"])
            self.assertEqual(r_hum["rust"][0], 0)
            self.assertEqual(r_hum["rust"][1], r_hum["python"][1])
            self.assertIn("WARNING: config.json differs from DB settings", r_hum["rust"][1])

            r = self._run_both(lambda e: ["--dir", str(ws[e]), "init", "--json"])
            self.assertEqual(r["rust"][0], 2)
            self.assertEqual(r["rust"][3]["code"], r["python"][3]["code"])
            self.assertIn("POLICY_RELAXATION_BLOCKED", r["rust"][3]["error"])
            self.assertIn("POLICY_RELAXATION_BLOCKED", r["python"][3]["error"])

            r = self._run_both(lambda e: ["--dir", str(ws[e]), "init", "--allow-policy-relax", "--json"])
            self.assertEqual(r["rust"][0], 0)

            r = self._run_both(lambda e: ["--dir", str(ws[e]), "status", "--json"])
            self.assertEqual(r["rust"][0], 0)
            self.assertEqual(r["rust"][3], r["python"][3])
            self.assertEqual(r["rust"][3]["wip_cap"], 5)
            self.assertFalse(r["rust"][3]["require_independent_verifier"])
            self.assertFalse(r["rust"][3]["config_drift"])
            self.assertEqual(r["rust"][3]["config_drift_keys"], [])
            self.assertEqual(r["rust"][3]["policy_relaxations"], 2)

            for eng in ("rust", "python"):
                conn = sqlite3.connect(str(ws[eng] / "wipgate.sqlite"))
                try:
                    cnt = conn.execute("SELECT COUNT(*) FROM policy_audit WHERE relaxed = 1").fetchone()[0]
                    self.assertEqual(cnt, 2)
                    with self.assertRaises(sqlite3.DatabaseError) as ctx_u:
                        conn.execute("UPDATE policy_audit SET relaxed = 0")
                    self.assertIn("POLICY_AUDIT_APPEND_ONLY", str(ctx_u.exception))
                    with self.assertRaises(sqlite3.DatabaseError) as ctx_d:
                        conn.execute("DELETE FROM policy_audit")
                    self.assertIn("POLICY_AUDIT_APPEND_ONLY", str(ctx_d.exception))
                finally:
                    conn.close()

            unblock_cfg = dict(relaxed_cfg)
            unblock_cfg["projects"] = ["app", "lib", "infra", "theories"]
            unblock_cfg["blocked_projects"] = ["meta"]
            unblock_file = root / "cfg_unblock.json"
            unblock_file.write_text(json.dumps(unblock_cfg), encoding="utf-8")
            r = self._run_both(lambda e: ["--dir", str(ws[e]), "init", "--config", str(unblock_file), "--json"])
            self.assertEqual(r["rust"][0], 2)
            self.assertIn("POLICY_RELAXATION_BLOCKED", r["rust"][3]["error"])
            self.assertIn("POLICY_RELAXATION_BLOCKED", r["python"][3]["error"])

            bad_cap_file = root / "cfg_bad_cap.json"
            bad_cap_cfg = dict(cfg_init)
            bad_cap_cfg["wip_cap"] = 20
            bad_cap_file.write_text(json.dumps(bad_cap_cfg), encoding="utf-8")
            r = self._run_both(lambda e: ["--dir", str(root / f"bad_cap_{e}"), "init", "--config", str(bad_cap_file), "--json"])
            self.assertEqual(r["rust"][0], 2)
            self.assertEqual(r["rust"][3]["code"], r["python"][3]["code"])

            bad_repo_file = root / "cfg_bad_repo.json"
            bad_repo_cfg = dict(cfg_init)
            bad_repo_cfg["allowed_repos"] = ["/"]
            bad_repo_file.write_text(json.dumps(bad_repo_cfg), encoding="utf-8")
            r = self._run_both(lambda e: ["--dir", str(root / f"bad_repo_{e}"), "init", "--config", str(bad_repo_file), "--json"])
            self.assertEqual(r["rust"][0], 2)
            self.assertEqual(r["rust"][3]["code"], r["python"][3]["code"])

    def test_anti_loop_hardening_parity(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            repo = root / "repo"
            _, code_sha = _build_fixture_repo(repo)
            art = root / "bench.log"
            art.write_text("p99_ms baseline=100 observed=70\n", encoding="utf-8")
            cfg_file = root / "cfg.json"
            cfg_file.write_text(json.dumps({
                "projects": ["app", "lib", "infra"],
                "meta_project": "infra",
                "blocked_projects": ["meta", "theories"],
                "allowed_repos": [str(repo)],
                "wip_cap": 3,
                "meta_wip_cap": 1,
                "ttl_days": 14,
                "stale_warn_days": 7,
                "hint_cooldown_hours": 6,
                "require_independent_verifier": False,
                "language": "en",
            }), encoding="utf-8")
            ws = {"rust": root / "ws_rust", "python": root / "ws_python"}
            promo_out = {"rust": root / "promo_rust", "python": root / "promo_python"}

            self._run_both(lambda e: ["--dir", str(ws[e]), "init", "--config", str(cfg_file), "--json"])
            h1_res = self._run_both(lambda e: [
                "--dir", str(ws[e]), "new", "--project", "app", "--author-model", "author-a",
                "--title", "Adaptive token bucket shaper",
                "--mechanism", "Replace fixed sleep window with adaptive token bucket shaper across outbound bursts", "--json",
            ])
            h1 = h1_res["rust"][3]["id"]
            survive = json.dumps({
                "verdict": "SURVIVE",
                "kill_type": "",
                "fatal_flaw_or_counter_evidence": "Clean",
                "required_mutation_or_test": "Bench",
            })
            self._run_both(lambda e: ["--dir", str(ws[e]), "attack-record", h1, "--model", "critic-b", "--verdict-json", survive, "--json"])
            self._run_both(lambda e: [
                "--dir", str(ws[e]), "spike-record", h1,
                "--metric", "p99_ms", "--baseline", "100", "--observed", "70",
                "--safety-spec", "err<0.1%", "--safety-ok", "1", "--verdict", "PASS",
                "--duration", "30", "--artifact", str(art), "--json",
            ])
            self._run_both(lambda e: [
                "--dir", str(ws[e]), "ship", h1, "--repo", str(repo), "--commit", code_sha,
                "--never-when", "Never use on unbounded buffers", "--json",
            ])
            pr = self._run_both(lambda e: [
                "--dir", str(ws[e]), "promote", h1, "--out-dir", str(promo_out[e]), "--approved-by", "ci", "--json",
            ])
            self.assertEqual(pr["rust"][0], 0)
            self.assertEqual(pr["rust"][3]["card_sha256"], pr["python"][3]["card_sha256"])

            cards = {"rust": Path(pr["rust"][3]["target_file_path"]), "python": Path(pr["python"][3]["target_file_path"])}
            variants = {"rust": [], "python": []}
            for eng in ("rust", "python"):
                card = cards[eng]
                raw_text = card.read_text(encoding="utf-8")

                extra_copy = root / f"copy_extra_{eng}.md"
                extra_copy.write_text(raw_text + "\nOne extra benign line.\n", encoding="utf-8")

                sym_link = root / f"symlink_{eng}.md"
                os.symlink(card, sym_link)

                rel_like = str(card.parent / ".." / card.parent.name / card.name)

                parts = raw_text.split("---\n", 2)
                stripped_body = parts[2] if len(parts) == 3 else raw_text
                no_fm = root / f"no_frontmatter_{eng}.md"
                no_fm.write_text(stripped_body, encoding="utf-8")

                variants[eng] = [
                    {"source_ref": str(extra_copy), "role": "donor"},
                    {"source_ref": str(sym_link), "role": "donor"},
                    {"source_ref": rel_like, "content_hash": "0" * 64, "role": "donor"},
                    {"source_ref": str(no_fm), "role": "donor"},
                ]

            for idx in range(4):
                r = self._run_both(lambda e, i=idx: [
                    "--dir", str(ws[e]), "new", "--project", "lib",
                    "--title", f"Loop bypass variant {i}",
                    "--mechanism", "Must trigger autocatalytic loop protection on every variant",
                    "--premises-json", json.dumps([variants[e][i]]), "--json",
                ])
                self.assertEqual(r["rust"][0], 2)
                self.assertEqual(r["rust"][3]["code"], r["python"][3]["code"])
                self.assertIn("AUTOCATALYTIC_LOOP_BLOCKED", r["rust"][3]["error"])
                self.assertIn("AUTOCATALYTIC_LOOP_BLOCKED", r["python"][3]["error"])

            r = self._run_both(lambda e: [
                "--dir", str(ws[e]), "seed-markdown", "--project", "app", "--dir", str(promo_out[e]), "--json",
            ])
            self.assertEqual(r["rust"][0], 0)
            self.assertEqual(r["rust"][3], r["python"][3])
            self.assertEqual(r["rust"][3]["inserted"], 0)

    def test_sanitization_secret_scrubbing_and_cli_parity(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            repo = root / "dirty-repo"
            (repo / "src").mkdir(parents=True)
            _run_git(repo, "init", "-q")
            _run_git(repo, "config", "user.email", "sec@example.com")
            _run_git(repo, "config", "user.name", "Sec Test")
            (repo / "src" / "auth.py").write_text("x = 1\n", encoding="utf-8")
            _run_git(repo, "add", ".")
            dirty_subject = 'Revert "\x1b[31mAdd shared\u202e token\u200b cache\x1b[0m\x1e\x1f"'
            dirty_body = (
                "Leak api_key=first_secret_12345 password=sec!ond$Secret@99 osc \x1b]0;pwn\x07 bidi \u2066override\ufeff"
            )
            _run_git(repo, "commit", "-q", "-m", dirty_subject, "-m", dirty_body)

            ws = {"rust": root / "ws_rust", "python": root / "ws_python"}
            self._run_both(lambda e: ["--dir", str(ws[e]), "init", "--json"])
            r = self._run_both(lambda e: ["--dir", str(ws[e]), "seed-git", "--project", "app", "--repo", str(repo), "--json"])
            self.assertEqual(r["rust"][0], 0)
            self.assertEqual(r["rust"][3], r["python"][3])
            self.assertEqual(r["rust"][3]["inserted"], 1)

            item = r["rust"][3]["items"][0]
            combined = item["title"] + "\n" + item["reason"]
            for forbidden in (
                "first_secret_12345",
                "sec!ond$Secret@99",
                "\x1b",
                "\u202e",
                "\u2066",
                "\u200b",
                "\ufeff",
                "\x1e",
                "\x1f",
            ):
                self.assertNotIn(forbidden, combined)
            self.assertGreaterEqual(combined.count("[REDACTED"), 2)

            pem_mech = (
                "Check PEM scrubbing after certificate block:\n"
                "-----BEGIN CERTIFICATE-----\nCERTBODYDATA\n-----END CERTIFICATE-----\n"
                "-----BEGIN RSA PRIVATE KEY-----\nTOPSECRETKEYDATA\n-----END RSA PRIVATE KEY-----\n"
                "Inline token=first_tok_12345 secret=second!Tok$99@ok"
            )
            h_pem = self._run_both(lambda e: [
                "--dir", str(ws[e]), "new", "--project=app",
                "--title=PEM and multi-secret scrubbing test",
                "--mechanism", pem_mech, "--json",
            ])
            self.assertEqual(h_pem["rust"][0], 0)
            self.assertEqual(h_pem["rust"][3], h_pem["python"][3])
            hp_id = h_pem["rust"][3]["id"]
            self._run_both(lambda e: [
                "--dir", str(ws[e]), "kill", hp_id, "--type", "dead_hard",
                "--reason", "Scrubbing verification complete",
                "--never-when", "Never log raw PEM or KV secrets", "--json",
            ])
            pr_pem = self._run_both(lambda e: [
                "--dir", str(ws[e]), "promote", hp_id,
                "--out-dir", str(root / f"pem_out_{e}"), "--approved-by", "sec", "--dry-run", "--json",
            ])
            self.assertEqual(pr_pem["rust"][0], 0)
            self.assertEqual(pr_pem["rust"][3]["markdown"], pr_pem["python"][3]["markdown"])
            self.assertEqual(pr_pem["rust"][3]["card_sha256"], pr_pem["python"][3]["card_sha256"])
            md_pem = pr_pem["rust"][3]["markdown"]
            self.assertIn("-----BEGIN CERTIFICATE-----", md_pem)
            self.assertIn("[REDACTED]", md_pem)
            self.assertNotIn("TOPSECRETKEYDATA", md_pem)
            self.assertNotIn("first_tok_12345", md_pem)
            self.assertNotIn("second!Tok$99@ok", md_pem)

            h_res = self._run_both(lambda e: [
                "--dir", str(ws[e]), "new", "--project=app",
                "--title", "help", "--mechanism", "Wait this title is short", "--json",
            ])
            self.assertEqual(h_res["rust"][0], 2)
            self.assertIsNotNone(h_res["rust"][3])
            self.assertEqual(h_res["rust"][3]["code"], h_res["python"][3]["code"])

            h_ok = self._run_both(lambda e: [
                "--dir", str(ws[e]), "new", "--project=app",
                "--title=Test help keyword in title",
                "--mechanism=Verify parser treats help inside option value as data", "--json",
            ])
            self.assertEqual(h_ok["rust"][0], 0)
            self.assertEqual(h_ok["rust"][3], h_ok["python"][3])
            hid = h_ok["rust"][3]["id"]

            r = self._run_both(lambda e: [
                "--dir", str(ws[e]), "attack-prepare", hid,
                "--claim", "Check blinding firewall key normalization",
                "--mechanism-json", '{"Chain-Of-Thought":"leaked"}', "--json",
            ])
            self.assertEqual(r["rust"][0], 2)
            self.assertEqual(r["rust"][3]["code"], r["python"][3]["code"])

            r = self._run_both(lambda e: [
                "--dir", str(ws[e]), "hint", "--project", "app", "--conv-id", "_global", "--query", "test", "--json",
            ])
            self.assertEqual(r["rust"][0], 2)
            self.assertEqual(r["rust"][3]["code"], r["python"][3]["code"])

            r = self._run_both(lambda e: [
                "--dir", str(ws[e]), "hint", "--project", "app", "--lang", "fr", "--query", "test", "--json",
            ])
            self.assertEqual(r["rust"][0], 2)
            self.assertEqual(r["rust"][3]["code"], r["python"][3]["code"])

    def test_full_blackbox_lifecycle_parity(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            repo = root / "repo"
            docs = root / "docs"
            md_sha, code_sha = _build_fixture_repo(repo)
            _build_fixture_docs(docs)

            artifact_ok = root / "bench_result.log"
            artifact_ok.write_text("p99_ms baseline=100 observed=68 err_rate=0.00\n", encoding="utf-8")
            artifact_empty = root / "empty.log"
            artifact_empty.write_bytes(b"")

            cfg_data = {
                "projects": ["app", "lib", "infra"],
                "meta_project": "infra",
                "blocked_projects": ["meta", "theories"],
                "allowed_repos": [str(repo)],
                "wip_cap": 3,
                "meta_wip_cap": 1,
                "ttl_days": 14,
                "stale_warn_days": 7,
                "hint_cooldown_hours": 6,
                "require_independent_verifier": True,
                "language": "en",
            }
            cfg_file = root / "config.json"
            cfg_file.write_text(json.dumps(cfg_data), encoding="utf-8")

            ws = {"rust": root / "ws_rust", "python": root / "ws_python"}
            promo_out = {"rust": root / "promo_rust", "python": root / "promo_python"}

            r = self._run_both(lambda e: ["--dir", str(ws[e]), "init", "--config", str(cfg_file), "--json"])
            self.assertEqual(r["rust"][0], 0)
            self.assertEqual(r["rust"][3]["projects"], r["python"][3]["projects"])
            self.assertEqual(r["rust"][3]["blocked_projects"], r["python"][3]["blocked_projects"])
            sig_r = _schema_signature(ws["rust"] / "wipgate.sqlite")
            sig_p = _schema_signature(ws["python"] / "wipgate.sqlite")
            self.assertEqual(sig_r, sig_p)

            r = self._run_both(lambda e: ["--dir", str(ws[e]), "seed-git", "--project", "app", "--repo", str(repo), "--json"])
            self.assertEqual(r["rust"][0], 0)
            self.assertEqual(r["rust"][3], r["python"][3])

            r = self._run_both(lambda e: ["--dir", str(ws[e]), "seed-git", "--project", "app", "--repo", str(repo), "--json"])
            self.assertEqual(r["rust"][3], r["python"][3])
            self.assertEqual(r["rust"][3]["inserted"], 0)
            self.assertEqual(r["rust"][3]["skipped_existing"], 1)

            r = self._run_both(lambda e: ["--dir", str(ws[e]), "seed-markdown", "--project", "app", "--dir", str(docs), "--json"])
            self.assertEqual(r["rust"][0], 0)
            self.assertEqual(r["rust"][3], r["python"][3])

            for idx, q in enumerate(UNRELATED_PROMPTS):
                r = self._run_both(lambda e, q=q, idx=idx: [
                    "--dir", str(ws[e]), "hint", "--project", "app",
                    "--query", q, "--conv-id", f"neg-{idx}", "--dry-run", "--json",
                ])
                self.assertEqual(r["rust"][3], r["python"][3])
                self.assertFalse(r["rust"][3]["emit"], f"FP on {q}")

            for idx, q in enumerate(POSITIVE_PARAPHRASES):
                r = self._run_both(lambda e, q=q, idx=idx: [
                    "--dir", str(ws[e]), "hint", "--project", "app",
                    "--query", q, "--conv-id", f"pos-{idx}", "--dry-run", "--json",
                ])
                self.assertEqual(r["rust"][3], r["python"][3])
                self.assertTrue(r["rust"][3]["emit"], f"FN on {q}")
                self.assertEqual(r["rust"][3]["priority"], 0)

            r = self._run_both(lambda e: [
                "--dir", str(ws[e]), "hint", "--project", "app",
                "--query", "should we put a mutex lock on the async cache?", "--conv-id", "conv-A", "--json",
            ])
            self.assertEqual(r["rust"][3], r["python"][3])
            self.assertTrue(r["rust"][3]["emit"])

            r = self._run_both(lambda e: [
                "--dir", str(ws[e]), "whisper", "--project", "app",
                "--query", "should we put a mutex lock on the async cache?", "--conv-id", "conv-A", "--json",
            ])
            self.assertEqual(r["rust"][3], r["python"][3])
            self.assertFalse(r["rust"][3]["emit"])
            self.assertEqual(r["rust"][3]["reason"], "already_shown_in_conv")

            r = self._run_both(lambda e: [
                "--dir", str(ws[e]), "hint", "--project", "app",
                "--query", "should we put a mutex lock on the async cache?", "--conv-id", "conv-B", "--json",
            ])
            self.assertEqual(r["rust"][3], r["python"][3])
            self.assertTrue(r["rust"][3]["emit"])
            self.assertEqual(r["rust"][3]["priority"], 0)

            hook_pos = json.dumps({
                "session_id": "hook-sess-1",
                "cwd": str(repo),
                "prompt": "should we put a mutex lock on the async cache?",
            })
            r = self._run_both(lambda e: ["--dir", str(ws[e]), "hook", "--project", "app", "--format", "claude-code", "--dry-run"], stdin_data=hook_pos)
            self.assertEqual(r["rust"][0], 0)
            self.assertEqual(r["rust"][3], r["python"][3])
            self.assertEqual(r["rust"][3]["hookSpecificOutput"]["hookEventName"], "UserPromptSubmit")

            r = self._run_both(lambda e: ["--dir", str(ws[e]), "hook", "--project", "app", "--format", "generic", "--dry-run"], stdin_data=hook_pos)
            self.assertEqual(r["rust"][3], r["python"][3])

            r = self._run_both(lambda e: ["--dir", str(ws[e]), "hook", "--project", "app", "--format", "plain", "--dry-run"], stdin_data=hook_pos)
            self.assertEqual(r["rust"][1], r["python"][1])

            hook_neg = json.dumps({
                "session_id": "hook-sess-2",
                "cwd": str(repo),
                "prompt": "load the global config from disk",
            })
            r = self._run_both(lambda e: ["--dir", str(ws[e]), "hook", "--project", "app", "--format", "claude-code"], stdin_data=hook_neg)
            self.assertEqual(r["rust"][3], {})
            self.assertEqual(r["python"][3], {})

            r = self._run_both(lambda e: ["--dir", str(ws[e]), "hook", "--format", "claude-code"], stdin_data="not-json")
            self.assertEqual(r["rust"][0], 0)
            self.assertEqual(r["rust"][3], {})
            self.assertEqual(r["python"][3], {})

            for eng in ("rust", "python"):
                (ws[eng] / "recipes.json").write_text(json.dumps([
                    {
                        "id": "REC-1",
                        "project": "app",
                        "title": "Bounded queue backpressure",
                        "summary": "Prevent unbounded memory growth",
                        "keywords": ["backpressure", "bounded"],
                        "source_refs": ["doc:1"],
                        "novelty": 7,
                        "spike_30m": "Bench 10k msgs",
                        "status": "ready",
                    }
                ]), encoding="utf-8")

            r = self._run_both(lambda e: ["--dir", str(ws[e]), "recipes", "list", "--project", "app", "--json"])
            self.assertEqual(r["rust"][3], r["python"][3])
            r = self._run_both(lambda e: ["--dir", str(ws[e]), "recipes", "match", "--project", "app", "--query", "bounded backpressure", "--json"])
            self.assertEqual(r["rust"][3], r["python"][3])
            r = self._run_both(lambda e: ["--dir", str(ws[e]), "recipes", "dismiss", "--id", "REC-1", "--json"])
            self.assertEqual(r["rust"][3], r["python"][3])
            r = self._run_both(lambda e: ["--dir", str(ws[e]), "recipes", "list", "--project", "app", "--json"])
            self.assertEqual(r["rust"][3]["count"], 0)
            self.assertEqual(r["python"][3]["count"], 0)

            r = self._run_both(lambda e: [
                "--dir", str(ws[e]), "new", "--project", "theories", "--author-model", "author-v1",
                "--title", "Blocked theory slot", "--mechanism", "Must abort on blocked project", "--json",
            ])
            self.assertEqual(r["rust"][0], 2)
            self.assertEqual(r["rust"][3]["code"], r["python"][3]["code"])
            self.assertIn("BLOCKED_OR_UNKNOWN_PROJECT", r["rust"][3]["error"])
            self.assertIn("BLOCKED_OR_UNKNOWN_PROJECT", r["python"][3]["error"])

            h1_res = self._run_both(lambda e: [
                "--dir", str(ws[e]), "new", "--project", "app", "--author-model", "author-v1",
                "--title", "Decorrelated jitter backoff", "--mechanism", "Bound retry jitter under burst traffic", "--json",
            ])
            self.assertEqual(h1_res["rust"][3], h1_res["python"][3])
            h1 = h1_res["rust"][3]["id"]

            h2_res = self._run_both(lambda e: [
                "--dir", str(ws[e]), "new", "--project", "infra", "--author-model", "author-v1",
                "--title", "Read-only WAL pool", "--mechanism", "Reuse WAL connections for read bursts", "--json",
            ])
            self.assertEqual(h2_res["rust"][3], h2_res["python"][3])
            h2 = h2_res["rust"][3]["id"]

            r = self._run_both(lambda e: [
                "--dir", str(ws[e]), "new", "--project", "infra", "--author-model", "author-v1",
                "--title", "Second infra meta slot", "--mechanism", "Must abort due to meta cap", "--json",
            ])
            self.assertEqual(r["rust"][0], 2)
            self.assertEqual(r["rust"][3]["code"], r["python"][3]["code"])
            self.assertIn("META_CAP_EXCEEDED", r["rust"][3]["error"])
            self.assertIn("META_CAP_EXCEEDED", r["python"][3]["error"])

            h3_res = self._run_both(lambda e: [
                "--dir", str(ws[e]), "new", "--project", "lib", "--author-model", "author-v1",
                "--title", "Precompile regex parser", "--mechanism", "Hoist regex objects out of hot loop", "--json",
            ])
            self.assertEqual(h3_res["rust"][3], h3_res["python"][3])
            h3 = h3_res["rust"][3]["id"]

            r = self._run_both(lambda e: ["--dir", str(ws[e]), "status", "--json"])
            self.assertEqual(r["rust"][3]["open_count"], r["python"][3]["open_count"])
            self.assertEqual(r["rust"][3]["wip_full"], r["python"][3]["wip_full"])
            self.assertEqual(r["rust"][3]["stale_warn_days"], r["python"][3]["stale_warn_days"])
            self.assertEqual(r["rust"][3]["ttl_days"], r["python"][3]["ttl_days"])
            self.assertEqual(r["rust"][3]["config_drift"], r["python"][3]["config_drift"])

            r = self._run_both(lambda e: ["--dir", str(ws[e]), "unresolved", h3, "--ttl-days", "7", "--json"])
            self.assertEqual(r["rust"][0], 0)
            self.assertEqual(r["rust"][3]["status"], r["python"][3]["status"])

            r = self._run_both(lambda e: [
                "--dir", str(ws[e]), "new", "--project", "app", "--author-model", "author-v1",
                "--title", "Fourth WIP overflow", "--mechanism", "Must abort because WIP cap is three", "--json",
            ])
            self.assertEqual(r["rust"][0], 2)
            self.assertEqual(r["rust"][3]["code"], r["python"][3]["code"])
            self.assertIn("WIP_CAP_EXCEEDED", r["rust"][3]["error"])
            self.assertIn("WIP_CAP_EXCEEDED", r["python"][3]["error"])

            r = self._run_both(lambda e: ["--dir", str(ws[e]), "drop", h3, "--reason", "parked for now", "--json"])
            self.assertEqual(r["rust"][3], r["python"][3])

            r = self._run_both(lambda e: [
                "--dir", str(ws[e]), "attack-prepare", h1,
                "--claim", "Jitter bounds tail latency under 10x burst",
                "--mechanism-json", '{"step":"decorrelated_jitter"}', "--json",
            ])
            self.assertEqual(r["rust"][3], r["python"][3])

            mutate_payload = json.dumps({
                "verdict": "MUTATE",
                "kill_type": "",
                "fatal_flaw_or_counter_evidence": "Missing burst fixture",
                "required_mutation_or_test": "Add synthetic spike",
            })
            r = self._run_both(lambda e: [
                "--dir", str(ws[e]), "attack-record", h2, "--model", "critic-x", "--verdict-json", mutate_payload, "--json",
            ])
            self.assertEqual(r["rust"][3], r["python"][3])
            r = self._run_both(lambda e: [
                "--dir", str(ws[e]), "attack-record", h2, "--model", "critic-x", "--verdict-json", mutate_payload, "--json",
            ])
            self.assertEqual(r["rust"][3], r["python"][3])
            self.assertTrue(r["rust"][3]["auto_killed_unconverged"])

            survive_payload = json.dumps({
                "verdict": "SURVIVE",
                "kill_type": "",
                "fatal_flaw_or_counter_evidence": "None found",
                "required_mutation_or_test": "Measure p99 latency",
            })
            r = self._run_both(lambda e: [
                "--dir", str(ws[e]), "attack-record", h1, "--model", "critic-y", "--verdict-json", survive_payload, "--json",
            ])
            self.assertEqual(r["rust"][3], r["python"][3])

            r = self._run_both(lambda e: [
                "--dir", str(ws[e]), "spike-record", h1,
                "--metric", "p99_ms", "--baseline", "100", "--observed", "72",
                "--safety-spec", "err<0.1%", "--safety-ok", "1", "--verdict", "PASS",
                "--duration", "40", "--artifact", str(root / "missing.log"), "--json",
            ])
            self.assertEqual(r["rust"][0], 2)
            self.assertEqual(r["rust"][3]["code"], r["python"][3]["code"])
            self.assertIn("ARTIFACT_MISSING_OR_EMPTY", r["rust"][3]["error"])
            self.assertIn("ARTIFACT_MISSING_OR_EMPTY", r["python"][3]["error"])

            r = self._run_both(lambda e: [
                "--dir", str(ws[e]), "spike-record", h1,
                "--metric", "p99_ms", "--baseline", "100", "--observed", "72",
                "--safety-spec", "err<0.1%", "--safety-ok", "1", "--verdict", "PASS",
                "--duration", "40", "--artifact", str(artifact_empty), "--json",
            ])
            self.assertEqual(r["rust"][0], 2)
            self.assertIn("ARTIFACT_MISSING_OR_EMPTY", r["rust"][3]["error"])
            self.assertIn("ARTIFACT_MISSING_OR_EMPTY", r["python"][3]["error"])

            r = self._run_both(lambda e: [
                "--dir", str(ws[e]), "spike-record", h1,
                "--metric", "p99_ms", "--baseline", "100", "--observed", "72",
                "--safety-spec", "err<0.1%", "--safety-ok", "1", "--verdict", "PASS",
                "--duration", "40", "--artifact", str(artifact_ok), "--json",
            ])
            self.assertEqual(r["rust"][0], 0)
            self.assertEqual(r["rust"][3], r["python"][3])
            self.assertEqual(r["rust"][3]["verifier_mode"], "self_test")
            self.assertFalse(r["rust"][3]["ready_to_ship"])

            r = self._run_both(lambda e: [
                "--dir", str(ws[e]), "ship", h1, "--repo", str(repo), "--commit", md_sha,
                "--never-when", "Never use on strict FIFO", "--json",
            ])
            self.assertEqual(r["rust"][0], 2)
            self.assertEqual(r["rust"][3]["code"], r["python"][3]["code"])
            self.assertIn("SHIP_REQUIRES_CODE_CHANGE", r["rust"][3]["error"])
            self.assertIn("SHIP_REQUIRES_CODE_CHANGE", r["python"][3]["error"])

            r = self._run_both(lambda e: [
                "--dir", str(ws[e]), "ship", h1, "--repo", str(repo), "--commit", code_sha,
                "--never-when", "Never use on strict FIFO", "--json",
            ])
            self.assertEqual(r["rust"][0], 2)
            self.assertEqual(r["rust"][3]["code"], r["python"][3]["code"])
            self.assertIn("SHIP_REQUIRES_INDEPENDENT_VERIFIER", r["rust"][3]["error"])
            self.assertIn("SHIP_REQUIRES_INDEPENDENT_VERIFIER", r["python"][3]["error"])

            r = self._run_both(lambda e: [
                "--dir", str(ws[e]), "spike-record", h1,
                "--metric", "p99_ms", "--baseline", "100", "--observed", "70",
                "--safety-spec", "err<0.1%", "--safety-ok", "1", "--verdict", "PASS",
                "--duration", "45", "--artifact", str(artifact_ok),
                "--verifier-mode", "independent", "--verifier-model", "author-v1", "--json",
            ])
            self.assertEqual(r["rust"][3], r["python"][3])
            self.assertFalse(r["rust"][3]["ready_to_ship"])

            r = self._run_both(lambda e: [
                "--dir", str(ws[e]), "ship", h1, "--repo", str(repo), "--commit", code_sha,
                "--never-when", "Same author and verifier model must fail", "--json",
            ])
            self.assertEqual(r["rust"][0], 2)
            self.assertIn("SHIP_REQUIRES_INDEPENDENT_VERIFIER", r["rust"][3]["error"])
            self.assertIn("SHIP_REQUIRES_INDEPENDENT_VERIFIER", r["python"][3]["error"])

            r = self._run_both(lambda e: [
                "--dir", str(ws[e]), "spike-record", h1,
                "--metric", "p99_ms", "--baseline", "100", "--observed", "68",
                "--safety-spec", "err<0.1%", "--safety-ok", "1", "--verdict", "PASS",
                "--duration", "50", "--artifact", str(artifact_ok),
                "--verifier-mode", "independent", "--verifier-model", "verifier-v2", "--json",
            ])
            self.assertEqual(r["rust"][0], 0)
            self.assertEqual(r["rust"][3], r["python"][3])
            self.assertTrue(r["rust"][3]["ready_to_ship"])

            r = self._run_both(lambda e: [
                "--dir", str(ws[e]), "ship", h1, "--repo", str(repo), "--commit", code_sha,
                "--never-when", "Never use on strict FIFO queues", "--json",
            ])
            self.assertEqual(r["rust"][0], 0)
            self.assertEqual(r["rust"][3], r["python"][3])

            r = self._run_both(lambda e: [
                "--dir", str(ws[e]), "promote", h1, "--out-dir", str(promo_out[e]), "--approved-by", "ci", "--json",
            ])
            self.assertEqual(r["rust"][0], 0)
            self.assertEqual(r["rust"][3]["markdown"], r["python"][3]["markdown"])
            self.assertEqual(r["rust"][3]["card_sha256"], r["python"][3]["card_sha256"])

            r = self._run_both(lambda e, card_r=r["rust"][3]["target_file_path"], card_p=r["python"][3]["target_file_path"]: [
                "--dir", str(ws[e]), "new", "--project", "lib", "--author-model", "author-v1",
                "--title", "Derivative from promoted card", "--mechanism", "Must trigger AUTOCATALYTIC_LOOP_BLOCKED",
                "--premises-json", json.dumps([{"source_ref": card_r if e == "rust" else card_p, "role": "donor"}]), "--json",
            ])
            self.assertEqual(r["rust"][0], 2)
            self.assertEqual(r["rust"][3]["code"], r["python"][3]["code"])
            self.assertIn("AUTOCATALYTIC_LOOP_BLOCKED", r["rust"][3]["error"])
            self.assertIn("AUTOCATALYTIC_LOOP_BLOCKED", r["python"][3]["error"])

            for eng in ("rust", "python"):
                conn = sqlite3.connect(f"file:{ws[eng] / 'wipgate.sqlite'}?mode=ro", uri=True)
                try:
                    dv_before = conn.execute("PRAGMA data_version").fetchone()[0]
                finally:
                    conn.close()
                rc, _, _, js = _run_engine(eng, [
                    "--dir", str(ws[eng]), "collide", "--project", "app", "--mode", "recipes", "--json",
                ])
                self.assertEqual(rc, 0)
                self.assertFalse(js["wip_full"])
                conn = sqlite3.connect(f"file:{ws[eng] / 'wipgate.sqlite'}?mode=ro", uri=True)
                try:
                    dv_after = conn.execute("PRAGMA data_version").fetchone()[0]
                finally:
                    conn.close()
                self.assertEqual(dv_before, dv_after)

    def test_cross_engine_shared_database_interop(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            ws = root / "shared"
            repo = root / "repo"
            _, code_sha = _build_fixture_repo(repo)
            art = root / "interop_bench.log"
            art.write_text("ms baseline=10 observed=5\n", encoding="utf-8")
            cfg_file = root / "cfg.json"
            cfg_file.write_text(json.dumps({
                "projects": ["app", "lib", "infra"],
                "meta_project": "infra",
                "blocked_projects": ["meta", "theories"],
                "allowed_repos": [str(repo)],
                "wip_cap": 3,
                "meta_wip_cap": 1,
                "ttl_days": 14,
                "stale_warn_days": 7,
                "hint_cooldown_hours": 6,
                "require_independent_verifier": False,
                "language": "en",
            }), encoding="utf-8")

            rc, _, _, _ = _run_engine("rust", ["--dir", str(ws), "init", "--config", str(cfg_file), "--json"])
            self.assertEqual(rc, 0)
            rc, _, _, s_js = _run_engine("rust", ["--dir", str(ws), "seed-git", "--project", "app", "--repo", str(repo), "--json"])
            self.assertEqual(rc, 0)
            self.assertEqual(s_js["inserted"], 1)

            rc, _, _, h_js = _run_engine("python", [
                "--dir", str(ws), "hint", "--project", "app",
                "--query", "should we put a mutex lock on the async cache?", "--conv-id", "interop-1", "--json",
            ])
            self.assertEqual(rc, 0)
            self.assertTrue(h_js["emit"])
            self.assertEqual(h_js["priority"], 0)

            rc, _, _, n_js = _run_engine("python", [
                "--dir", str(ws), "new", "--project", "app",
                "--title", "Interop hypothesis test", "--mechanism", "Created in Python and shipped in Rust", "--json",
            ])
            self.assertEqual(rc, 0)
            hid = n_js["id"]

            survive = json.dumps({
                "verdict": "SURVIVE",
                "kill_type": "",
                "fatal_flaw_or_counter_evidence": "Clean",
                "required_mutation_or_test": "Bench",
            })
            rc, _, _, _ = _run_engine("rust", ["--dir", str(ws), "attack-record", hid, "--model", "m1", "--verdict-json", survive, "--json"])
            self.assertEqual(rc, 0)
            rc, _, _, _ = _run_engine("python", [
                "--dir", str(ws), "spike-record", hid, "--metric", "ms", "--baseline", "10", "--observed", "5",
                "--safety-spec", "ok", "--safety-ok", "1", "--verdict", "PASS", "--duration", "5",
                "--artifact", str(art), "--json",
            ])
            self.assertEqual(rc, 0)
            rc, _, _, sh_js = _run_engine("rust", [
                "--dir", str(ws), "ship", hid, "--repo", str(repo), "--commit", code_sha,
                "--never-when", "Never skip tests", "--json",
            ])
            self.assertEqual(rc, 0)
            self.assertEqual(sh_js["status"], "shipped")

            rc_r, _, _, pr_r = _run_engine("rust", ["--dir", str(ws), "promote", hid, "--out-dir", str(root / "p"), "--approved-by", "ops", "--dry-run", "--json"])
            rc_p, _, _, pr_p = _run_engine("python", ["--dir", str(ws), "promote", hid, "--out-dir", str(root / "p"), "--approved-by", "ops", "--dry-run", "--json"])
            self.assertEqual(rc_r, 0)
            self.assertEqual(rc_p, 0)
            self.assertEqual(pr_r["card_sha256"], pr_p["card_sha256"])

    def test_hotfix_v2_1_redteam_regressions_parity(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            repo = root / "repo-hotfix"
            _, code_sha = _build_fixture_repo(repo)
            other_repo = root / "repo-other"
            other_repo.mkdir()
            ws = {"rust": root / "ws_rust", "python": root / "ws_python"}
            promo_out = {"rust": root / "promo_rust", "python": root / "promo_python"}

            cfg_base = {
                "projects": ["app", "lib", "infra"],
                "meta_project": "infra",
                "blocked_projects": ["meta", "theories"],
                "allowed_repos": [str(repo)],
                "repo_projects": {},
                "wip_cap": 4,
                "meta_wip_cap": 1,
                "ttl_days": 14,
                "stale_warn_days": 7,
                "hint_cooldown_hours": 6,
                "require_independent_verifier": True,
                "language": "en",
            }
            cfg_file = root / "cfg.json"
            cfg_file.write_text(json.dumps(cfg_base), encoding="utf-8")

            r = self._run_both(lambda e: ["--dir", str(ws[e]), "init", "--config", str(cfg_file), "--json"])
            self.assertEqual(r["rust"][0], 0)
            r = self._run_both(lambda e: ["--dir", str(ws[e]), "seed-git", "--project", "app", "--repo", str(repo), "--json"])
            self.assertEqual(r["rust"][0], 0)

            hook_pos = json.dumps({
                "session_id": "hf-sess-1",
                "cwd": str(repo),
                "prompt": "should we put a mutex lock on the async cache?",
            })
            r = self._run_both(
                lambda e: ["--dir", str(ws[e]), "--bogus-flag", "hook", "--format", "claude-code"],
                stdin_data=hook_pos,
            )
            self.assertEqual(r["rust"][0], 0)
            self.assertEqual(r["rust"][2], "")
            self.assertEqual(r["python"][2], "")
            self.assertEqual(r["rust"][3], {})
            self.assertEqual(r["python"][3], {})

            r = self._run_both(
                lambda e: ["--dir", str(ws[e]), "--bogus-flag", "hook", "--format=plain"],
                stdin_data=hook_pos,
            )
            self.assertEqual(r["rust"][0], 0)
            self.assertEqual(r["rust"][1], "")
            self.assertEqual(r["python"][1], "")
            self.assertEqual(r["rust"][2], "")
            self.assertEqual(r["python"][2], "")

            r = self._run_both(
                lambda e: ["--dir", str(ws[e]), "--dry-run", "hook", "--format", "claude-code"],
                stdin_data=hook_pos,
            )
            self.assertEqual(r["rust"][0], 0)
            self.assertEqual(r["rust"][3], r["python"][3])
            self.assertIn("Past dead end", r["rust"][3]["hookSpecificOutput"]["additionalContext"])

            hook_global_sid = json.dumps({
                "session_id": "_global",
                "cwd": str(repo),
                "prompt": "should we put a mutex lock on the async cache?",
            })
            r = self._run_both(
                lambda e: ["--dir", str(ws[e]), "hook", "--format", "claude-code", "--dry-run"],
                stdin_data=hook_global_sid,
            )
            self.assertEqual(r["rust"][0], 0)
            self.assertEqual(r["rust"][3], r["python"][3])
            self.assertIn("Past dead end", r["rust"][3]["hookSpecificOutput"]["additionalContext"])

            cfg_rp = dict(cfg_base)
            cfg_rp["repo_projects"] = {str(other_repo): "ghost_proj"}
            for eng in ("rust", "python"):
                (ws[eng] / "config.json").write_text(json.dumps(cfg_rp), encoding="utf-8")
            hook_other = json.dumps({
                "session_id": "hf-sess-rp",
                "cwd": str(other_repo),
                "prompt": "should we put a mutex lock on the async cache?",
            })
            r = self._run_both(
                lambda e: ["--dir", str(ws[e]), "hook", "--format", "claude-code", "--dry-run"],
                stdin_data=hook_other,
            )
            self.assertEqual(r["rust"][0], 0)
            self.assertEqual(r["rust"][3], {})
            self.assertEqual(r["python"][3], {})

            cfg_rp_blocked = dict(cfg_base)
            cfg_rp_blocked["repo_projects"] = {str(other_repo): "THEORIES"}
            for eng in ("rust", "python"):
                (ws[eng] / "config.json").write_text(json.dumps(cfg_rp_blocked), encoding="utf-8")
            r = self._run_both(
                lambda e: ["--dir", str(ws[e]), "hook", "--format", "claude-code", "--dry-run"],
                stdin_data=hook_other,
            )
            self.assertEqual(r["rust"][0], 0)
            self.assertEqual(r["rust"][3], {})
            self.assertEqual(r["python"][3], {})

            for eng in ("rust", "python"):
                (ws[eng] / "config.json").write_text(json.dumps(cfg_base), encoding="utf-8")

            h1_res = self._run_both(lambda e: [
                "--dir", str(ws[e]), "new", "--project", "app", "--author-model", "author-v1",
                "--title", "Separator and invisible artifact test",
                "--mechanism", "Verify dot slash colon model norm and invisible artifacts", "--json",
            ])
            self.assertEqual(h1_res["rust"][0], 0)
            h1 = h1_res["rust"][3]["id"]

            survive = json.dumps({
                "verdict": "SURVIVE",
                "kill_type": "",
                "fatal_flaw_or_counter_evidence": "None",
                "required_mutation_or_test": "Bench",
            })
            for sep_model in ("author.v1", "author/v1", "author:v1"):
                r = self._run_both(lambda e, m=sep_model: [
                    "--dir", str(ws[e]), "attack-record", h1, "--model", m, "--verdict-json", survive, "--json",
                ])
                self.assertEqual(r["rust"][0], 2)
                self.assertEqual(r["rust"][3]["code"], r["python"][3]["code"])
                self.assertIn("CRITIC_SAME_MODEL_AS_AUTHOR", r["rust"][3]["error"])
                self.assertIn("CRITIC_SAME_MODEL_AS_AUTHOR", r["python"][3]["error"])

            r = self._run_both(lambda e: [
                "--dir", str(ws[e]), "attack-record", h1, "--model", "critic-v2", "--verdict-json", survive, "--json",
            ])
            self.assertEqual(r["rust"][0], 0)

            bad_artifacts = [
                ("nul.log", b"\x00\x00\x00"),
                ("nbsp.log", "\u00a0\u00a0".encode("utf-8")),
                ("zwsp.log", "\u200b\u200c\ufeff".encode("utf-8")),
                ("ansi.log", b"\x1b[31m\x1b[0m"),
            ]
            for fname, payload in bad_artifacts:
                apath = root / fname
                apath.write_bytes(payload)
                r = self._run_both(lambda e, ap=str(apath): [
                    "--dir", str(ws[e]), "spike-record", h1,
                    "--metric", "ms", "--baseline", "100", "--observed", "50",
                    "--safety-spec", "ok", "--safety-ok", "1", "--verdict", "PASS",
                    "--duration", "10", "--artifact", ap,
                    "--verifier-mode", "independent", "--verifier-model", "verifier-v2", "--json",
                ])
                self.assertEqual(r["rust"][0], 2)
                self.assertEqual(r["rust"][3]["code"], r["python"][3]["code"])
                self.assertIn("ARTIFACT_MISSING_OR_EMPTY", r["rust"][3]["error"])
                self.assertIn("ARTIFACT_MISSING_OR_EMPTY", r["python"][3]["error"])

            art_ok = root / "real.log"
            art_ok.write_text("ms baseline=100 observed=50\n", encoding="utf-8")
            for sep_model in ("author.v1", "author/v1", "author:v1"):
                r = self._run_both(lambda e, m=sep_model: [
                    "--dir", str(ws[e]), "spike-record", h1,
                    "--metric", "ms", "--baseline", "100", "--observed", "50",
                    "--safety-spec", "ok", "--safety-ok", "1", "--verdict", "PASS",
                    "--duration", "10", "--artifact", str(art_ok),
                    "--verifier-mode", "independent", "--verifier-model", m, "--json",
                ])
                self.assertEqual(r["rust"][0], 0)
                self.assertFalse(r["rust"][3]["ready_to_ship"])
                self.assertFalse(r["python"][3]["ready_to_ship"])

            r = self._run_both(lambda e: [
                "--dir", str(ws[e]), "ship", h1, "--repo", str(repo), "--commit", code_sha,
                "--never-when", "Separator spoofing must not ship", "--json",
            ])
            self.assertEqual(r["rust"][0], 2)
            self.assertIn("SHIP_REQUIRES_INDEPENDENT_VERIFIER", r["rust"][3]["error"])
            self.assertIn("SHIP_REQUIRES_INDEPENDENT_VERIFIER", r["python"][3]["error"])

            r = self._run_both(lambda e: [
                "--dir", str(ws[e]), "spike-record", h1,
                "--metric", "ms", "--baseline", "100", "--observed", "48",
                "--safety-spec", "ok", "--safety-ok", "1", "--verdict", "PASS",
                "--duration", "10", "--artifact", str(art_ok),
                "--verifier-mode", "independent", "--verifier-model", "verifier-v2", "--json",
            ])
            self.assertEqual(r["rust"][0], 0)
            self.assertTrue(r["rust"][3]["ready_to_ship"])
            self._run_both(lambda e: [
                "--dir", str(ws[e]), "ship", h1, "--repo", str(repo), "--commit", code_sha,
                "--never-when", "Never bypass verification", "--json",
            ])
            pr_other = self._run_both(lambda e: [
                "--dir", str(ws[e]), "promote", h1, "--out-dir", str(promo_out[e]), "--approved-by", "qa", "--json",
            ])
            self.assertEqual(pr_other["rust"][0], 0)

            hp_res = self._run_both(lambda e: [
                "--dir", str(ws[e]), "new", "--project", "lib", "--author-model", "author-p",
                "--title", "Regime dead parent hypothesis",
                "--mechanism", "Blocked by upstream hardware constraint until upgrade", "--json",
            ])
            hp = hp_res["rust"][3]["id"]
            self._run_both(lambda e: [
                "--dir", str(ws[e]), "kill", hp, "--type", "dead_by_regime",
                "--blocker", "HW_RAM_GPU", "--unlock", "Upgrade to 64GB host",
                "--reason", "Exceeded memory ceiling", "--never-when", "Never run on 16GB nodes", "--json",
            ])
            pr_parent = self._run_both(lambda e: [
                "--dir", str(ws[e]), "promote", hp, "--out-dir", str(promo_out[e]), "--approved-by", "qa", "--json",
            ])
            self.assertEqual(pr_parent["rust"][0], 0)

            r = self._run_both(lambda e, c_r=pr_other["rust"][3]["target_file_path"], c_p=pr_other["python"][3]["target_file_path"]: [
                "--dir", str(ws[e]), "new", "--project", "lib", "--author-model", "author-r",
                "--origin", "resurrection", "--parent", hp,
                "--title", "Resurrection citing unrelated card",
                "--mechanism", "Must block citing an unrelated promoted card during resurrection",
                "--premises-json", json.dumps([{"source_ref": c_r if e == "rust" else c_p, "role": "donor"}]), "--json",
            ])
            self.assertEqual(r["rust"][0], 2)
            self.assertEqual(r["rust"][3]["code"], r["python"][3]["code"])
            self.assertIn("AUTOCATALYTIC_LOOP_BLOCKED", r["rust"][3]["error"])
            self.assertIn("AUTOCATALYTIC_LOOP_BLOCKED", r["python"][3]["error"])

            r = self._run_both(lambda e, c_r=pr_parent["rust"][3]["target_file_path"], c_p=pr_parent["python"][3]["target_file_path"]: [
                "--dir", str(ws[e]), "new", "--project", "lib", "--author-model", "author-r",
                "--origin", "resurrection", "--parent", hp,
                "--title", "Resurrection citing own parent card",
                "--mechanism", "Legitimate resurrection referencing its own promoted parent card",
                "--premises-json", json.dumps([{"source_ref": c_r if e == "rust" else c_p, "role": "donor"}]), "--json",
            ])
            self.assertEqual(r["rust"][0], 0)
            self.assertEqual(r["rust"][3], r["python"][3])

            cfg_drop_meta = dict(cfg_base)
            cfg_drop_meta["meta_project"] = None
            cfg_drop_file = root / "cfg_drop_meta.json"
            cfg_drop_file.write_text(json.dumps(cfg_drop_meta), encoding="utf-8")

            r = self._run_both(lambda e: [
                "--dir", str(ws[e]), "init", "--config", str(cfg_drop_file), "--json",
            ])
            self.assertEqual(r["rust"][0], 2)
            self.assertEqual(r["rust"][3]["code"], r["python"][3]["code"])
            self.assertIn("POLICY_RELAXATION_BLOCKED", r["rust"][3]["error"])
            self.assertIn("POLICY_RELAXATION_BLOCKED", r["python"][3]["error"])

            r = self._run_both(lambda e: [
                "--dir", str(ws[e]), "init", "--config", str(cfg_drop_file), "--allow-policy-relax", "--json",
            ])
            self.assertEqual(r["rust"][0], 0)
            for eng in ("rust", "python"):
                conn = sqlite3.connect(str(ws[eng] / "wipgate.sqlite"))
                try:
                    row = conn.execute(
                        "SELECT old_value, new_value, relaxed FROM policy_audit WHERE setting_key = 'drop_meta_project:infra'"
                    ).fetchone()
                    self.assertEqual(row, ("meta", "non_meta", 1))
                finally:
                    conn.close()
            st = self._run_both(lambda e: ["--dir", str(ws[e]), "status", "--json"])
            self.assertEqual(st["rust"][0], 0)
            self.assertEqual(st["rust"][3]["policy_relaxations"], 1)
            self.assertEqual(st["python"][3]["policy_relaxations"], 1)

    def test_w1a_git_files_hook_paths_soft_ngram_bm25f_and_simhash_parity(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            repo = root / "w1a-repo"
            repo.mkdir(parents=True)
            _run_git(repo, "init", "-q")
            _run_git(repo, "config", "user.email", "ci@example.com")
            _run_git(repo, "config", "user.name", "CI Bot")

            (repo / "src").mkdir()
            (repo / "pkg").mkdir()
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

            (repo / "src" / "async_cache.py").write_text("v = 2\n", encoding="utf-8")
            _run_git(repo, "add", ".")
            _run_git(
                repo,
                "commit",
                "-q",
                "-m",
                'Rollback "Add global mutex lock around async cache"',
                "-m",
                "Second deadlock incident.",
            )

            (repo / "src" / "wal_flush.rs").write_text("fn f() {}\n", encoding="utf-8")
            _run_git(repo, "add", ".")
            _run_git(
                repo,
                "commit",
                "-q",
                "-m",
                'Revert "Disable fsync during WAL batch flush"',
                "-m",
                "Corrupted trailing journal frames after power loss.",
            )

            (repo / "src" / "rate_rwlock.rs").write_text("fn r() {}\n", encoding="utf-8")
            _run_git(repo, "add", ".")
            _run_git(
                repo,
                "commit",
                "-q",
                "-m",
                'Revert "Use single rwlock token bucket for API rate limiter"',
                "-m",
                "Writer starvation froze burst throttling.",
            )

            (repo / "src" / "mod.rs").write_text("pub fn m() {}\n", encoding="utf-8")
            (repo / "pkg" / "__init__.py").write_text("x = 1\n", encoding="utf-8")
            _run_git(repo, "add", ".")
            _run_git(
                repo,
                "commit",
                "-q",
                "-m",
                'Revert "Split package module entrypoints"',
                "-m",
                "Circular startup import failure.",
            )

            for i in range(12):
                (repo / "src" / f"q{i:02d}.py").write_text(f"v={i}\n", encoding="utf-8")
            _run_git(repo, "add", ".")
            _run_git(
                repo,
                "commit",
                "-q",
                "-m",
                'Revert "Bounded queue backpressure"',
                "-m",
                "Exhausted memory without backpressure limits.",
            )

            (repo / "src" / "postmortem.py").write_text("v = 1\n", encoding="utf-8")
            _run_git(repo, "add", ".")
            long_pm = "During burst traffic adding a global cache mutex lock caused severe deadlock stalls. " + (
                "global cache mutex lock deadlock contention regression " * 14
            )
            _run_git(
                repo,
                "commit",
                "-q",
                "-m",
                'Revert "Postmortem service throughput latency analysis"',
                "-m",
                long_pm,
            )

            for i in range(5):
                (repo / "src" / f"extra{i}.py").write_text(f"e={i}\n", encoding="utf-8")
                _run_git(repo, "add", ".")
                _run_git(
                    repo,
                    "commit",
                    "-q",
                    "-m",
                    f'Revert "Separate feature toggle number {i} flag"',
                    "-m",
                    f"Unrelated issue {i}.",
                )

            ws = {"rust": root / "ws_rust", "python": root / "ws_python"}
            r = self._run_both(lambda e: ["--dir", str(ws[e]), "init", "--json"])
            self.assertEqual(r["rust"][0], 0)

            sg = self._run_both(lambda e: ["--dir", str(ws[e]), "seed-git", "--project", "app", "--repo", str(repo), "--json"])
            self.assertEqual(sg["rust"][0], 0)
            self.assertEqual(sg["rust"][3], sg["python"][3])
            self.assertEqual(sg["rust"][3]["inserted"], 12)
            bp_item = next(it for it in sg["rust"][3]["items"] if "backpressure" in it["title"])
            self.assertEqual(len(bp_item["files"]), 10)

            sg_lib = self._run_both(lambda e: ["--dir", str(ws[e]), "seed-git", "--project", "lib", "--repo", str(repo), "--json"])
            self.assertEqual(sg_lib["rust"][0], 0)
            self.assertEqual(sg_lib["rust"][3]["inserted"], 12)

            for eng in ("rust", "python"):
                conn = sqlite3.connect(str(ws[eng] / "wipgate.sqlite"))
                try:
                    cids = [
                        row[0]
                        for row in conn.execute(
                            "SELECT DISTINCT cluster_id FROM seeded_dead_ends "
                            " WHERE project = 'app' AND title LIKE '%async cache%'"
                        ).fetchall()
                    ]
                    self.assertEqual(len(cids), 1)
                    cnt_refs = conn.execute(
                        "SELECT COUNT(DISTINCT source_ref) FROM seeded_dead_ends "
                        " WHERE project = 'app' AND title LIKE '%async cache%'"
                    ).fetchone()[0]
                    self.assertEqual(cnt_refs, 2)
                    lib_cids = [
                        row[0]
                        for row in conn.execute(
                            "SELECT DISTINCT cluster_id FROM seeded_dead_ends "
                            " WHERE project = 'lib' AND title LIKE '%async cache%'"
                        ).fetchall()
                    ]
                    self.assertEqual(len(lib_cids), 1)
                    self.assertNotEqual(cids[0], lib_cids[0])
                finally:
                    conn.close()

            for idx, q in enumerate((
                "should we add back-pressure to the queue?",
                "disable fdatasync during wal batch flush",
                "use rw_lock for token bucket rate limiter",
                "add global mutex lock around async cache",
            )):
                res = self._run_both(lambda e, q=q, idx=idx: [
                    "--dir", str(ws[e]), "hint", "--project", "app", "--query", q,
                    "--conv-id", f"par-pos-{idx}", "--dry-run", "--json",
                ])
                self.assertEqual(res["rust"][0], 0)
                self.assertEqual(res["rust"][3], res["python"][3])
                self.assertTrue(res["rust"][3]["emit"], f"missed: {q}")
                self.assertEqual(res["rust"][3]["priority"], 0)
                if "async cache" in q:
                    self.assertIn("(+1 related)", res["rust"][3]["line"])
                    self.assertNotIn("Postmortem", res["rust"][3]["line"])

            sk_res = self._run_both(lambda e: [
                "--dir", str(ws[e]), "hint", "--project", "app",
                "--query", "add global mutex lock around async cache",
                "--conv-id", "par-sk", "--lang", "sk", "--dry-run", "--json",
            ])
            self.assertEqual(sk_res["rust"][0], 0)
            self.assertEqual(sk_res["rust"][3], sk_res["python"][3])
            self.assertIn("(+1 súvisiaca)", sk_res["rust"][3]["line"])

            for payload in (
                {"session_id": "hp1", "cwd": str(repo), "file_path": "src/async_cache.py", "prompt": "clean up"},
                {"session_id": "hp2", "cwd": str(repo), "tool_input": {"file_path": str(repo / "src" / "async_cache.py")}, "prompt": "edit"},
                {"session_id": "hp3", "cwd": str(repo), "tool_input": {"path": "/external/src/async_cache.py"}, "prompt": "edit"},
                {"session_id": "hp4", "cwd": str(repo), "files": ["src/async_cache.py"], "prompt": "check"},
                {"session_id": "hp5", "cwd": str(repo), "path": "src/async_cache.py"},
                {"session_id": "hp6", "cwd": str(repo), "prompt": "please refactor src/async_cache.py"},
            ):
                hr = self._run_both(
                    lambda e: ["--dir", str(ws[e]), "hook", "--project", "app", "--format", "claude-code", "--dry-run"],
                    stdin_data=json.dumps(payload),
                )
                self.assertEqual(hr["rust"][0], 0)
                self.assertEqual(hr["rust"][3], hr["python"][3])
                ctx = hr["rust"][3]["hookSpecificOutput"]["additionalContext"]
                self.assertIn("async cache", ctx)
                self.assertIn("(+1 related)", ctx)

            for neg_payload in (
                {"session_id": "hn1", "cwd": str(repo), "prompt": "clean mod.rs and __init__.py"},
                {"session_id": "hn2", "cwd": str(repo), "file_path": "mod.rs", "prompt": "clean"},
                {"session_id": "hn3", "cwd": str(repo), "file_path": "/other/dir/mod.rs", "prompt": "clean"},
            ):
                hr = self._run_both(
                    lambda e: ["--dir", str(ws[e]), "hook", "--project", "app", "--format", "claude-code", "--dry-run"],
                    stdin_data=json.dumps(neg_payload),
                )
                self.assertEqual(hr["rust"][0], 0)
                self.assertEqual(hr["rust"][3], {})
                self.assertEqual(hr["python"][3], {})

            leg_ws = {"rust": root / "leg_rust", "python": root / "leg_python"}
            self._run_both(lambda e: ["--dir", str(leg_ws[e]), "init", "--json"])
            for eng in ("rust", "python"):
                conn = sqlite3.connect(str(leg_ws[eng] / "wipgate.sqlite"))
                try:
                    with conn:
                        conn.executescript(
                            """
                            DROP TABLE seeded_dead_ends;
                            CREATE TABLE seeded_dead_ends (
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
                            VALUES('SDE-OLD1', 'app', 'git_revert', 'oldsha1', 'Old revert', 'Old reason', '["old"]');
                            """
                        )
                finally:
                    conn.close()
            mig_res = self._run_both(lambda e: ["--dir", str(leg_ws[e]), "init", "--json"])
            self.assertEqual(mig_res["rust"][0], 0)
            sig_r = _schema_signature(leg_ws["rust"] / "wipgate.sqlite")
            sig_p = _schema_signature(leg_ws["python"] / "wipgate.sqlite")
            self.assertEqual(sig_r, sig_p)
            self.assertEqual(sum(1 for t, _ in sig_r if t == "table"), 12)
            self.assertEqual(sum(1 for t, _ in sig_r if t == "trigger"), 13)
            self.assertEqual(sum(1 for t, _ in sig_r if t == "index"), 8)

    def test_kdpp_duplicate_source_refs_twins_parity(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            ws = {"rust": root / "ws_rust", "python": root / "ws_python"}
            cfg_file = root / "cfg.json"
            cfg_file.write_text(json.dumps({
                "projects": ["alpha", "beta", "gamma", "delta", "infra"],
                "meta_project": "infra",
                "blocked_projects": ["meta", "theories"],
                "allowed_repos": [],
                "wip_cap": 3,
                "meta_wip_cap": 1,
                "ttl_days": 14,
                "stale_warn_days": 7,
                "hint_cooldown_hours": 6,
                "require_independent_verifier": False,
                "language": "en",
            }), encoding="utf-8")
            r = self._run_both(lambda e: ["--dir", str(ws[e]), "init", "--config", str(cfg_file), "--json"])
            self.assertEqual(r["rust"][0], 0)

            recipes_doc = {
                "recipes": [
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
                ]
            }
            for eng in ("rust", "python"):
                (ws[eng] / "recipes.json").write_text(json.dumps(recipes_doc), encoding="utf-8")

            cases = [
                (["recipes", "match", "--query", "npmle shrinkage conformal", "--limit", "3", "--json"], "cross top-3"),
                (["recipes", "match", "--project", "alpha", "--query", "npmle conformal", "--limit", "3", "--json"], "in-project top-3"),
                (["recipes", "match", "--project", "alpha", "--query", "npmle conformal", "--limit", "10", "--json"], "in-project limit 10"),
                (["recipes", "match", "--query", "bayes buckets", "--limit", "3", "--json"], "2-match recall"),
                (["recipes", "list", "--limit", "3", "--json"], "list top-3"),
                (["recipes", "list", "--limit", "10", "--json"], "list limit 10"),
                (["collide", "--project", "alpha", "--mode", "recipes", "--query", "npmle conformal", "--limit", "3", "--json"], "collide top-3"),
            ]
            for extra_args, label in cases:
                res = self._run_both(lambda e, ea=extra_args: ["--dir", str(ws[e]), *ea])
                self.assertEqual(res["rust"][0], 0, label)
                self.assertEqual(res["rust"][3], res["python"][3], f"parity mismatch for {label}")

            cross_res = self._run_both(
                lambda e: ["--dir", str(ws[e]), "recipes", "match", "--query", "npmle shrinkage conformal", "--limit", "3", "--json"]
            )
            cross_items = cross_res["rust"][3]["recipes"]
            self.assertEqual(len(cross_items), 3)
            self.assertEqual(cross_items[0]["id"], "RCP-A-05")
            cross_ids = [x["id"] for x in cross_items]
            self.assertNotIn("RCP-B-04", cross_ids)
            self.assertNotIn("RCP-A-CLONE", cross_ids)
            ref_sets = {
                tuple(sorted({s.strip().lower() for s in x["source_refs"] if s.strip()}))
                for x in cross_items
            }
            self.assertEqual(len(ref_sets), 3)

            in_res = self._run_both(
                lambda e: ["--dir", str(ws[e]), "recipes", "match", "--project", "alpha", "--query", "npmle conformal", "--limit", "3", "--json"]
            )
            self.assertEqual([x["id"] for x in in_res["rust"][3]["recipes"]], ["RCP-A-05", "RCP-A-09"])

            h_res = self._run_both(
                lambda e: [
                    "--dir", str(ws[e]), "hint", "--project", "alpha",
                    "--query", "npmle shrinkage conformal", "--conv-id", "kdpp-h1", "--dry-run", "--json",
                ]
            )
            self.assertEqual(h_res["rust"][0], 0)
            self.assertEqual(h_res["rust"][3], h_res["python"][3])
            self.assertEqual(h_res["rust"][3]["item_key"], "recipe:RCP-A-05")


if __name__ == "__main__":
    unittest.main()
