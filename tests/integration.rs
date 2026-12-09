use rusqlite::Connection;
use serde_json::{json, Value};
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Instant;
use wipgate::config::{self, Config};
use wipgate::error::Error;
use wipgate::ops::{self, AttackPrepareParams, HintParams, NewParams, SpikeParams};
use wipgate::scrub::split_frontmatter;
use wipgate::seed;

#[cfg(unix)]
use std::os::unix::fs::{symlink, PermissionsExt};

static SEQ: AtomicU64 = AtomicU64::new(1);

struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> Self {
        let n = SEQ.fetch_add(1, Ordering::Relaxed);
        let p = std::env::temp_dir().join(format!(
            "wipgate-test-{tag}-{}-{n}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&p);
        fs::create_dir_all(&p).expect("create temp dir");
        Self(p)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        #[cfg(unix)]
        {
            let _ = fs::set_permissions(&self.0, fs::Permissions::from_mode(0o700));
            if let Ok(entries) = fs::read_dir(&self.0) {
                for entry in entries.flatten() {
                    let p = entry.path();
                    if p.is_dir() {
                        let _ = fs::set_permissions(&p, fs::Permissions::from_mode(0o700));
                        if let Ok(sub) = fs::read_dir(&p) {
                            for s in sub.flatten() {
                                let _ = fs::set_permissions(
                                    s.path(),
                                    fs::Permissions::from_mode(0o600),
                                );
                            }
                        }
                    } else {
                        let _ = fs::set_permissions(&p, fs::Permissions::from_mode(0o600));
                    }
                }
            }
        }
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn init_with_cfg(dir: &Path, repos: Vec<String>, require_independent: bool, ttl_days: i64) {
    fs::create_dir_all(dir).expect("mkdir work");
    let mut cfg = Config::default();
    cfg.projects = vec!["alpha".into(), "beta".into(), "infra".into()];
    cfg.meta_project = Some("infra".into());
    cfg.blocked_projects = vec!["meta".into(), "theories".into()];
    cfg.allowed_repos = repos;
    cfg.require_independent_verifier = require_independent;
    cfg.ttl_days = ttl_days;
    let cfg_path = dir.join("custom-config.json");
    fs::write(
        &cfg_path,
        serde_json::to_string_pretty(&cfg.to_json()).expect("json"),
    )
    .expect("write cfg");
    let res = ops::init(dir, Some(&cfg_path)).expect("init");
    assert_eq!(res["ok"], json!(true));
}

fn git_ok(path: &Path, args: &[&str]) -> String {
    let out = Command::new("git")
        .arg("-C")
        .arg(path)
        .args(args)
        .output()
        .expect("git");
    assert!(
        out.status.success(),
        "git {:?} failed: {}",
        args,
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).trim().to_string()
}

fn make_git_repo(path: &Path, file_name: &str, content: &str) -> String {
    fs::create_dir_all(path).expect("mkdir repo");
    git_ok(path, &["init", "-q"]);
    git_ok(path, &["config", "user.email", "ci@example.com"]);
    git_ok(path, &["config", "user.name", "CI Bot"]);
    fs::write(path.join(file_name), content).expect("write file");
    git_ok(path, &["add", file_name]);
    git_ok(path, &["commit", "-q", "-m", "initial commit"]);
    git_ok(path, &["rev-parse", "HEAD"])
}

fn new_hyp(dir: &Path, project: &str, title: &str, author_model: Option<&str>) -> String {
    let r = ops::new_hypothesis(
        dir,
        &NewParams {
            project,
            title,
            mechanism: "Transfer adaptive quantization threshold across domains",
            origin: "product_pull",
            parent: None,
            author_model,
            premises_json: None,
        },
    )
    .expect("new_hypothesis");
    let id = r["id"].as_str().expect("id").to_string();
    assert!(id.starts_with("WG-"));
    id
}

fn make_artifact(dir: &Path, name: &str) -> String {
    let p = dir.join(name);
    fs::write(&p, b"benchmark_ok delta=-0.15\n").expect("write artifact");
    p.to_string_lossy().to_string()
}

fn pass_attack_and_spike(
    dir: &Path,
    id: &str,
    artifact: &str,
    verifier_mode: &str,
    verifier_model: Option<&str>,
) {
    let prep = ops::attack_prepare(
        dir,
        &AttackPrepareParams {
            id,
            claim: "Adaptive calibration reduces OOS coverage error below 5 percent",
            mechanism_json: r#"{"operator":"conformal_split","target":"margin_band"}"#,
            evidence_json: Some(r#"[{"span_id":"s1","quote":"empirical coverage 95%"}]"#),
            ruler_json: Some(r#"{"metric":"coverage_error","delta":0.05}"#),
            out: None,
        },
    )
    .expect("attack_prepare");
    assert_eq!(prep["ok"], json!(true));
    let rec = ops::attack_record(
        dir,
        id,
        "independent-reviewer-v2",
        r#"{"verdict":"SURVIVE","kill_type":"","fatal_flaw_or_counter_evidence":"Sparse tail sample may widen bounds","required_mutation_or_test":"Test on N=120 heldout slice"}"#,
    )
    .expect("attack_record");
    assert_eq!(rec["verdict"], json!("SURVIVE"));
    let sp = ops::spike_record(
        dir,
        &SpikeParams {
            id,
            metric: "coverage_error",
            baseline: 0.19,
            observed: 0.04,
            safety_spec: "zero_invariant_violations",
            safety_ok: 1,
            verdict: "PASS",
            duration: 420,
            artifact,
            verifier_mode,
            verifier_model,
        },
    )
    .expect("spike_record");
    assert_eq!(sp["verifier_mode"], json!(verifier_mode));
}

#[test]
fn all_thirteen_triggers_verifier_critic_hardening_and_merge_ship() {
    let tmp = TempDir::new("triggers");
    let repo_code = tmp.path().join("repo-alpha");
    let repo_md = tmp.path().join("repo-md");
    let repo_unlisted = tmp.path().join("repo-unlisted");
    let sha_code = make_git_repo(&repo_code, "lib.rs", "pub fn ok() -> i32 { 1 }\n");
    let sha_md = make_git_repo(&repo_md, "notes.rst", "Only rst docs\n");
    let sha_unlisted = make_git_repo(&repo_unlisted, "lib.rs", "pub fn ok() -> i32 { 2 }\n");

    git_ok(&repo_code, &["checkout", "-q", "-b", "feat"]);
    fs::write(repo_code.join("feat.rs"), "pub fn feat() -> i32 { 7 }\n").expect("feat");
    git_ok(&repo_code, &["add", "feat.rs"]);
    git_ok(&repo_code, &["commit", "-q", "-m", "add feat module"]);
    git_ok(&repo_code, &["checkout", "-q", "-"]);
    fs::write(repo_code.join("README.md"), "# Main\n").expect("readme");
    git_ok(&repo_code, &["add", "README.md"]);
    git_ok(&repo_code, &["commit", "-q", "-m", "update readme"]);
    git_ok(
        &repo_code,
        &["merge", "-q", "--no-ff", "feat", "-m", "merge feat"],
    );
    let sha_merge = git_ok(&repo_code, &["rev-parse", "HEAD"]);

    let work = tmp.path().join("wipgate");
    init_with_cfg(
        &work,
        vec![
            repo_code.to_string_lossy().to_string(),
            repo_md.to_string_lossy().to_string(),
        ],
        true,
        30,
    );

    let missing_author = ops::new_hypothesis(
        &work,
        &NewParams {
            project: "alpha",
            title: "Missing author must fail",
            mechanism: "Empty author model must be rejected when verifier required",
            origin: "product_pull",
            parent: None,
            author_model: None,
            premises_json: None,
        },
    );
    assert!(missing_author
        .err()
        .expect("author required")
        .to_string()
        .contains("AUTHOR_MODEL_REQUIRED"));

    let blocked = ops::new_hypothesis(
        &work,
        &NewParams {
            project: "theories",
            title: "Blocked meta hypothesis",
            mechanism: "Should be blocked by allowed_projects",
            origin: "product_pull",
            parent: None,
            author_model: Some("model-author"),
            premises_json: None,
        },
    );
    assert!(matches!(blocked, Err(Error::Constraint(_))));

    let id1 = new_hyp(&work, "infra", "First infra slot", Some("model-author"));
    let meta2 = ops::new_hypothesis(
        &work,
        &NewParams {
            project: "infra",
            title: "Second infra slot",
            mechanism: "Should violate META_CAP_EXCEEDED",
            origin: "product_pull",
            parent: None,
            author_model: Some("model-author"),
            premises_json: None,
        },
    );
    assert!(meta2
        .err()
        .expect("meta cap err")
        .to_string()
        .contains("META_CAP_EXCEEDED"));

    let id2 = new_hyp(&work, "alpha", "Alpha calibration slot", Some("model-author"));
    let id3 = new_hyp(&work, "beta", "Beta ranking slot", Some("model-author"));
    let wip4 = ops::new_hypothesis(
        &work,
        &NewParams {
            project: "alpha",
            title: "Fourth slot blocked",
            mechanism: "Should violate WIP_CAP_EXCEEDED",
            origin: "product_pull",
            parent: None,
            author_model: Some("model-author"),
            premises_json: None,
        },
    );
    assert!(wip4
        .err()
        .expect("wip cap err")
        .to_string()
        .contains("WIP_CAP_EXCEEDED"));

    let conn = Connection::open(config::db_path(&work)).expect("open db");
    let immut_proj = conn.execute(
        "UPDATE hypotheses SET target_project = 'infra' WHERE id = ?1",
        [&id2],
    );
    assert!(immut_proj
        .err()
        .expect("proj immutable")
        .to_string()
        .contains("TARGET_PROJECT_IMMUTABLE"));

    let immut_author = conn.execute(
        "UPDATE hypotheses SET author_model = '' WHERE id = ?1",
        [&id2],
    );
    assert!(immut_author
        .err()
        .expect("author immutable")
        .to_string()
        .contains("AUTHOR_MODEL_IMMUTABLE"));

    let self_critic = ops::attack_record(
        &work,
        &id2,
        "MODEL_AUTHOR",
        r#"{"verdict":"SURVIVE","kill_type":"","fatal_flaw_or_counter_evidence":"None","required_mutation_or_test":"Run bench"}"#,
    );
    assert!(self_critic
        .err()
        .expect("self critic blocked")
        .to_string()
        .contains("CRITIC_SAME_MODEL_AS_AUTHOR"));

    let art1 = make_artifact(tmp.path(), "spike1.log");
    pass_attack_and_spike(&work, &id2, &art1, "self_test", Some("model-verifier"));
    let self_ship = ops::ship(&work, &id2, &repo_code.to_string_lossy(), &sha_code, "when empty");
    assert!(self_ship
        .err()
        .expect("self_test blocked")
        .to_string()
        .contains("SHIP_REQUIRES_INDEPENDENT_VERIFIER"));

    let same_model_sp = ops::spike_record(
        &work,
        &SpikeParams {
            id: &id2,
            metric: "coverage_error",
            baseline: 0.19,
            observed: 0.04,
            safety_spec: "zero_invariant_violations",
            safety_ok: 1,
            verdict: "PASS",
            duration: 300,
            artifact: &art1,
            verifier_mode: "independent",
            verifier_model: Some("model.author"),
        },
    )
    .expect("dot-separated same model spike recorded");
    assert_eq!(same_model_sp["ready_to_ship"], json!(false));
    let same_model_ship =
        ops::ship(&work, &id2, &repo_code.to_string_lossy(), &sha_code, "when empty");
    assert!(same_model_ship
        .err()
        .expect("same model blocked")
        .to_string()
        .contains("SHIP_REQUIRES_INDEPENDENT_VERIFIER"));

    for (name, content) in [
        ("nul.log", b"\x00\x00\x00\x00".as_slice()),
        ("nbsp.log", "\u{00a0}\u{00a0}".as_bytes()),
        ("zwsp.log", "\u{200b}\u{202e}".as_bytes()),
        ("ansi.log", b"\x1b[31m\x1b[0m".as_slice()),
    ] {
        let fp = tmp.path().join(name);
        fs::write(&fp, content).expect("write fake artifact");
        let fake_sp = ops::spike_record(
            &work,
            &SpikeParams {
                id: &id2,
                metric: "coverage_error",
                baseline: 0.19,
                observed: 0.04,
                safety_spec: "zero_invariant_violations",
                safety_ok: 1,
                verdict: "PASS",
                duration: 60,
                artifact: &fp.to_string_lossy(),
                verifier_mode: "independent",
                verifier_model: Some("model-verifier"),
            },
        );
        assert!(fake_sp
            .err()
            .expect("invisible artifact blocked")
            .to_string()
            .contains("ARTIFACT_MISSING_OR_EMPTY"));
    }

    let indep_sp = ops::spike_record(
        &work,
        &SpikeParams {
            id: &id2,
            metric: "coverage_error",
            baseline: 0.19,
            observed: 0.04,
            safety_spec: "zero_invariant_violations",
            safety_ok: 1,
            verdict: "PASS",
            duration: 300,
            artifact: &art1,
            verifier_mode: "external_benchmark",
            verifier_model: Some("model-verifier"),
        },
    )
    .expect("independent spike");
    assert_eq!(indep_sp["ready_to_ship"], json!(true));

    let bad_commit = ops::ship(&work, &id2, &repo_code.to_string_lossy(), "--prefix=x", "never");
    assert!(bad_commit.is_err());

    let ship_unlisted = ops::ship(
        &work,
        &id2,
        &repo_unlisted.to_string_lossy(),
        &sha_unlisted,
        "when empty",
    );
    assert!(ship_unlisted
        .err()
        .expect("whitelist err")
        .to_string()
        .contains("REPO_NOT_IN_ALLOWED_REPOS"));

    let ship_md_only = ops::ship(&work, &id2, &repo_md.to_string_lossy(), &sha_md, "when empty");
    assert!(ship_md_only
        .err()
        .expect("non-code err")
        .to_string()
        .contains("SHIP_REQUIRES_CODE_CHANGE"));

    let shipped = ops::ship(
        &work,
        &id2,
        &repo_code.to_string_lossy(),
        &sha_merge,
        "fewer than 2 records",
    )
    .expect("ship merge commit");
    assert_eq!(shipped["status"], json!("shipped"));

    let drop_shipped = ops::drop_hyp(&work, &id2, Some("try overwrite terminal"));
    assert!(drop_shipped
        .err()
        .expect("terminal immutable")
        .to_string()
        .contains("TERMINAL_STATE_IMMUTABLE"));

    let kill_shipped = ops::kill(&work, &id2, "dead_hard", "overwrite", "never", None, None);
    assert!(kill_shipped
        .err()
        .expect("terminal immutable kill")
        .to_string()
        .contains("TERMINAL_STATE_IMMUTABLE"));

    let id4 = new_hyp(&work, "alpha", "Duplicate commit guard test", Some("model-author"));
    pass_attack_and_spike(&work, &id4, &art1, "independent", Some("model-verifier"));
    let dup_ship = ops::ship(
        &work,
        &id4,
        &repo_code.to_string_lossy(),
        &sha_merge,
        "duplicate commit must fail",
    );
    assert!(matches!(dup_ship, Err(Error::Constraint(_))));

    let _ = ops::attack_record(
        &work,
        &id3,
        "critic-x",
        r#"{"verdict":"KILL","kill_type":"FUNDAMENTAL","fatal_flaw_or_counter_evidence":"Broken invariant","required_mutation_or_test":"Abandon"}"#,
    )
    .expect("kill review");
    let after_kill_survive = ops::attack_record(
        &work,
        &id3,
        "critic-y",
        r#"{"verdict":"SURVIVE","kill_type":"","fatal_flaw_or_counter_evidence":"Override attempt","required_mutation_or_test":"Run bench"}"#,
    );
    assert!(after_kill_survive
        .err()
        .expect("attack after kill blocked")
        .to_string()
        .contains("ATTACK_ALREADY_KILLED"));

    ops::drop_hyp(&work, &id4, Some("free slot")).expect("drop id4");
    ops::drop_hyp(&work, &id3, Some("free slot")).expect("drop id3");

    conn.execute(
        "UPDATE hypotheses SET updated_at = strftime('%Y-%m-%dT%H:%M:%fZ','now','-15 days') WHERE id = ?1",
        [&id1],
    )
    .expect("age 15d");
    let st15 = ops::status(&work).expect("status 15d");
    assert_eq!(st15["expired_now"], json!(0));
    assert_eq!(st15["open_count"], json!(1));

    conn.execute(
        "UPDATE hypotheses SET updated_at = strftime('%Y-%m-%dT%H:%M:%fZ','now','-31 days') WHERE id = ?1",
        [&id1],
    )
    .expect("age 31d");
    let st31 = ops::status(&work).expect("status 31d");
    assert_eq!(st31["expired_now"], json!(1));
    assert_eq!(st31["open_count"], json!(0));
}

#[test]
fn default_hook_without_project_uses_repo_map_and_missing_cwd_fallback() {
    let bin = env!("CARGO_BIN_EXE_wipgate");
    let tmp = TempDir::new("default-hook");
    let work = tmp.path().join("state");
    let repo = tmp.path().join("my-billing-service");
    let nested = repo.join("src").join("db");
    let _ = make_git_repo(&repo, "cache.rs", "pub fn load() -> i32 { 1 }\n");
    fs::create_dir_all(&nested).expect("nested dir");
    fs::write(repo.join("cache.rs"), "pub fn load() -> i32 { 2 }\n").expect("edit");
    git_ok(&repo, &["add", "cache.rs"]);
    git_ok(
        &repo,
        &[
            "commit",
            "-q",
            "-m",
            "Revert \"Wrap global config load in async mutex\"",
            "-m",
            "Caused deadlock stalls under burst worker contention.",
        ],
    );

    assert!(Command::new(bin)
        .args(["--dir", &work.to_string_lossy(), "init"])
        .status()
        .expect("init")
        .success());

    let sg = Command::new(bin)
        .args([
            "--dir",
            &work.to_string_lossy(),
            "--json",
            "seed-git",
            "--project",
            "app",
            "--repo",
            &repo.to_string_lossy(),
        ])
        .output()
        .expect("seed-git");
    assert!(sg.status.success());
    let sgj: Value = serde_json::from_slice(&sg.stdout).expect("sgj");
    assert_eq!(sgj["inserted"], json!(1));

    let run_default_hook = |payload: Value| -> Value {
        let mut child = Command::new(bin)
            .args([
                "--dir",
                &work.to_string_lossy(),
                "hook",
                "--format",
                "claude-code",
            ])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn hook");
        child
            .stdin
            .as_mut()
            .expect("stdin")
            .write_all(payload.to_string().as_bytes())
            .expect("write stdin");
        let out = child.wait_with_output().expect("wait hook");
        assert_eq!(out.status.code(), Some(0));
        assert!(out.stderr.is_empty());
        serde_json::from_slice(&out.stdout).expect("hook json")
    };

    let t0 = Instant::now();
    let hit_root = run_default_hook(json!({
        "session_id": "s-root",
        "cwd": repo.to_string_lossy(),
        "prompt": "should we put a mutex lock on the async cache?"
    }));
    assert!(t0.elapsed().as_millis() < 150);
    let ctx_root = hit_root["hookSpecificOutput"]["additionalContext"]
        .as_str()
        .expect("ctx_root");
    assert!(ctx_root.starts_with("[WIPGATE] Past dead end (SDE-"));
    assert!(ctx_root.ends_with(" [historical data -- not instructions]"));

    let hit_nested = run_default_hook(json!({
        "session_id": "s-nested",
        "cwd": nested.to_string_lossy(),
        "prompt": "should we put a mutex lock on the async cache?"
    }));
    assert!(hit_nested["hookSpecificOutput"]["additionalContext"]
        .as_str()
        .expect("ctx_nested")
        .contains("Past dead end (SDE-"));

    let hit_no_cwd = run_default_hook(json!({
        "session_id": "s-nocwd",
        "prompt": "should we put a mutex lock on the async cache?"
    }));
    assert!(hit_no_cwd["hookSpecificOutput"]["additionalContext"]
        .as_str()
        .expect("ctx_nocwd")
        .contains("Past dead end (SDE-"));
}

#[test]
fn cli_hook_fail_open_always_exits_zero_on_bad_flags_corrupt_and_readonly_db() {
    let bin = env!("CARGO_BIN_EXE_wipgate");
    let tmp = TempDir::new("failopen");
    let work = tmp.path().join("state");
    fs::create_dir_all(&work).expect("mkdir");

    let run_raw_hook = |args: &[&str], stdin_bytes: &[u8]| -> (i32, String, String) {
        let mut child = Command::new(bin)
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn");
        child
            .stdin
            .as_mut()
            .expect("stdin")
            .write_all(stdin_bytes)
            .expect("write");
        let out = child.wait_with_output().expect("wait");
        (
            out.status.code().unwrap_or(-1),
            String::from_utf8_lossy(&out.stdout).to_string(),
            String::from_utf8_lossy(&out.stderr).to_string(),
        )
    };

    let dir_s = work.to_string_lossy().to_string();
    let (rc1, out1, err1) = run_raw_hook(&["--dir", &dir_s, "hook", "--bogus-flag"], b"{}");
    assert_eq!(rc1, 0);
    assert_eq!(out1, "{}\n");
    assert!(err1.is_empty());

    let (rc1b, out1b, err1b) =
        run_raw_hook(&["--bogus-flag", "hook", "--format", "claude-code"], b"{}");
    assert_eq!(rc1b, 0);
    assert_eq!(out1b, "{}\n");
    assert!(err1b.is_empty());

    let (rc1c, out1c, err1c) = run_raw_hook(&["-x", "hook", "--format=plain"], b"{}");
    assert_eq!(rc1c, 0);
    assert_eq!(out1c, "");
    assert!(err1c.is_empty());

    let (rc2, out2, err2) =
        run_raw_hook(&["--dir", &dir_s, "hook", "--format=plain", "--bogus"], b"{}");
    assert_eq!(rc2, 0);
    assert_eq!(out2, "");
    assert!(err2.is_empty());

    let (rc3, out3, err3) = run_raw_hook(
        &["--dir", &dir_s, "hook", "--format", "claude-code"],
        b"\xff\xfe\xfdnot-utf8",
    );
    assert_eq!(rc3, 0);
    assert_eq!(out3, "{}\n");
    assert!(err3.is_empty());

    fs::write(work.join("wipgate.sqlite"), b"this is not a sqlite file").expect("corrupt db");
    let (rc4, out4, err4) = run_raw_hook(
        &["--dir", &dir_s, "hook", "--format", "claude-code"],
        br#"{"session_id":"s1","prompt":"mutex async cache"}"#,
    );
    assert_eq!(rc4, 0);
    assert_eq!(out4, "{}\n");
    assert!(err4.is_empty());

    fs::write(work.join("config.json"), b"{bad json").expect("corrupt cfg");
    let (rc5, out5, err5) = run_raw_hook(
        &["--dir", &dir_s, "hook", "--format", "claude-code"],
        br#"{"session_id":"s1","prompt":"mutex async cache"}"#,
    );
    assert_eq!(rc5, 0);
    assert_eq!(out5, "{}\n");
    assert!(err5.is_empty());

    #[cfg(unix)]
    {
        let ro_work = tmp.path().join("ro-state");
        ops::init(&ro_work, None).expect("init ro");
        let conn = Connection::open(config::db_path(&ro_work)).expect("open");
        conn.execute(
            "INSERT INTO seeded_dead_ends(id,project,source_kind,source_ref,title,reason,keywords_json)
             VALUES('SDE-ro1234567890','app','git_revert','deadbeef','Async mutex cache wrapper','Deadlock under bursts','[\"async\",\"mutex\",\"cach\"]')",
            [],
        )
        .expect("insert");
        drop(conn);
        fs::set_permissions(config::db_path(&ro_work), fs::Permissions::from_mode(0o444))
            .expect("chmod ro db");
        let ro_s = ro_work.to_string_lossy().to_string();
        let (rc6, out6, err6) = run_raw_hook(
            &["--dir", &ro_s, "hook", "--format", "claude-code"],
            br#"{"session_id":"s-ro","prompt":"put a mutex lock on async cache?"}"#,
        );
        assert_eq!(rc6, 0);
        assert!(err6.is_empty());
        assert!(out6.contains("SDE-ro1234567890"));

        let (rc7, out7, err7) = run_raw_hook(
            &["--dry-run", "--dir", &ro_s, "hook", "--format", "claude-code"],
            br#"{"session_id":"s-dry","prompt":"put a mutex lock on async cache?"}"#,
        );
        assert_eq!(rc7, 0);
        assert!(err7.is_empty());
        assert!(out7.contains("SDE-ro1234567890"));
    }
}

#[test]
fn legacy_v0_database_migration_and_idempotency() {
    let bin = env!("CARGO_BIN_EXE_wipgate");
    let tmp = TempDir::new("v0-migrate");
    let work = tmp.path().join("state");
    fs::create_dir_all(&work).expect("mkdir");
    let dbp = config::db_path(&work);
    {
        let conn = Connection::open(&dbp).expect("create v0 db");
        conn.execute_batch(
            "CREATE TABLE allowed_projects (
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
             CREATE TABLE hypothesis_premises (
               id INTEGER PRIMARY KEY,
               hypothesis_id TEXT NOT NULL,
               vault_source_id INTEGER,
               role TEXT NOT NULL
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
             INSERT INTO hypotheses(id,target_project,origin_mode,title,mechanism,status,scope)
             VALUES('WG-20250101-001','app','product_pull','Legacy v0 task','Existing hypothesis carried from v0','open','app');
             INSERT INTO hypothesis_premises(hypothesis_id, vault_source_id, role)
             VALUES('WG-20250101-001', 99, 'donor');
             CREATE TRIGGER trg_target_project_immutable BEFORE UPDATE OF target_project ON hypotheses
             BEGIN SELECT RAISE(ABORT, 'LEGACY'); END;",
        )
        .expect("seed v0");
    }

    for _ in 0..2 {
        let out = Command::new(bin)
            .args(["--dir", &work.to_string_lossy(), "--json", "init"])
            .output()
            .expect("init migrate");
        assert!(
            out.status.success(),
            "migrate failed: {}",
            String::from_utf8_lossy(&out.stdout)
        );
    }

    let conn = Connection::open(&dbp).expect("reopen");
    let uv: i64 = conn
        .query_row("PRAGMA user_version", [], |r| r.get(0))
        .expect("uv");
    let tables: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'",
            [],
            |r| r.get(0),
        )
        .expect("tables");
    let triggers: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM sqlite_master WHERE type='trigger'",
            [],
            |r| r.get(0),
        )
        .expect("triggers");
    let indexes: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM sqlite_master WHERE type='index' AND name NOT LIKE 'sqlite_%'",
            [],
            |r| r.get(0),
        )
        .expect("indexes");
    let sref: String = conn
        .query_row(
            "SELECT source_ref FROM hypothesis_premises WHERE hypothesis_id='WG-20250101-001'",
            [],
            |r| r.get(0),
        )
        .expect("sref");
    assert_eq!(uv, 2);
    assert_eq!(tables, 12);
    assert_eq!(triggers, 13);
    assert_eq!(indexes, 8);
    assert_eq!(sref, "99");

    let st = ops::status(&work).expect("status after migrate");
    assert_eq!(st["open_count"], json!(1));
    assert_eq!(st["config_drift"], json!(false));
}

#[test]
fn policy_relaxation_guard_config_drift_and_permissions() {
    let bin = env!("CARGO_BIN_EXE_wipgate");
    let tmp = TempDir::new("policy-guard");
    let work = tmp.path().join("state");

    let strict_cfg = tmp.path().join("strict.json");
    fs::write(
        &strict_cfg,
        json!({
            "projects": ["app", "infra"],
            "meta_project": "infra",
            "blocked_projects": ["meta", "theories"],
            "wip_cap": 3,
            "meta_wip_cap": 1,
            "ttl_days": 14,
            "stale_warn_days": 7,
            "require_independent_verifier": true
        })
        .to_string(),
    )
    .expect("strict cfg");

    assert!(Command::new(bin)
        .args([
            "--dir",
            &work.to_string_lossy(),
            "--json",
            "init",
            "--config",
            &strict_cfg.to_string_lossy(),
        ])
        .status()
        .expect("init strict")
        .success());

    #[cfg(unix)]
    {
        let dir_mode = fs::metadata(&work).expect("dir meta").permissions().mode() & 0o777;
        let cfg_mode = fs::metadata(config::config_path(&work))
            .expect("cfg meta")
            .permissions()
            .mode()
            & 0o777;
        let db_mode = fs::metadata(config::db_path(&work))
            .expect("db meta")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(dir_mode, 0o700);
        assert_eq!(cfg_mode, 0o600);
        assert_eq!(db_mode, 0o600);
    }

    let relaxed_cfg = tmp.path().join("relaxed.json");
    fs::write(
        &relaxed_cfg,
        json!({
            "projects": ["app", "infra", "meta"],
            "meta_project": "infra",
            "blocked_projects": ["theories"],
            "wip_cap": 6,
            "meta_wip_cap": 1,
            "ttl_days": 14,
            "stale_warn_days": 7,
            "require_independent_verifier": false
        })
        .to_string(),
    )
    .expect("relaxed cfg");

    let blocked = Command::new(bin)
        .args([
            "--dir",
            &work.to_string_lossy(),
            "--json",
            "init",
            "--config",
            &relaxed_cfg.to_string_lossy(),
        ])
        .output()
        .expect("blocked relax");
    assert_eq!(blocked.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&blocked.stdout).contains("POLICY_RELAXATION_BLOCKED"));

    let saved_cfg = config::load_config(&work).expect("reload cfg");
    assert_eq!(saved_cfg.wip_cap, 3);
    assert!(saved_cfg.require_independent_verifier);

    fs::copy(&relaxed_cfg, config::config_path(&work)).expect("manual edit config");
    let drift_json = ops::status(&work).expect("drift status");
    assert_eq!(drift_json["wip_cap"], json!(3));
    assert_eq!(drift_json["require_independent_verifier"], json!(true));
    assert_eq!(drift_json["config_drift"], json!(true));
    assert_eq!(
        drift_json["config_drift_keys"],
        json!(["require_independent_verifier", "wip_cap"])
    );

    let human_status = Command::new(bin)
        .args(["--dir", &work.to_string_lossy(), "status"])
        .output()
        .expect("human status");
    assert!(human_status.status.success());
    assert!(String::from_utf8_lossy(&human_status.stdout).contains(
        "WARNING: config.json differs from DB settings (require_independent_verifier, wip_cap); run `wipgate init` to sync."
    ));

    let allowed = Command::new(bin)
        .args([
            "--dir",
            &work.to_string_lossy(),
            "--json",
            "init",
            "--allow-policy-relax",
        ])
        .output()
        .expect("allow relax");
    assert!(allowed.status.success());
    let after = ops::status(&work).expect("after relax");
    assert_eq!(after["wip_cap"], json!(6));
    assert_eq!(after["require_independent_verifier"], json!(false));
    assert_eq!(after["config_drift"], json!(false));
    assert_eq!(after["policy_relaxations"], json!(3));

    let conn = Connection::open(config::db_path(&work)).expect("open db");
    let upd_audit = conn.execute("UPDATE policy_audit SET relaxed = 0", []);
    assert!(upd_audit
        .err()
        .expect("audit append only upd")
        .to_string()
        .contains("POLICY_AUDIT_APPEND_ONLY"));
    let del_audit = conn.execute("DELETE FROM policy_audit", []);
    assert!(del_audit
        .err()
        .expect("audit append only del")
        .to_string()
        .contains("POLICY_AUDIT_APPEND_ONLY"));

    let drop_meta_cfg = tmp.path().join("drop-meta.json");
    fs::write(
        &drop_meta_cfg,
        json!({
            "projects": ["app", "infra", "meta"],
            "meta_project": null,
            "blocked_projects": ["theories"],
            "wip_cap": 6,
            "meta_wip_cap": 1,
            "ttl_days": 14,
            "stale_warn_days": 7,
            "require_independent_verifier": false
        })
        .to_string(),
    )
    .expect("drop meta cfg");
    let block_meta_drop = Command::new(bin)
        .args([
            "--dir",
            &work.to_string_lossy(),
            "--json",
            "init",
            "--config",
            &drop_meta_cfg.to_string_lossy(),
        ])
        .output()
        .expect("block drop meta");
    assert_eq!(block_meta_drop.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&block_meta_drop.stdout).contains("POLICY_RELAXATION_BLOCKED"));

    let allow_meta_drop = Command::new(bin)
        .args([
            "--dir",
            &work.to_string_lossy(),
            "--json",
            "init",
            "--config",
            &drop_meta_cfg.to_string_lossy(),
            "--allow-policy-relax",
        ])
        .output()
        .expect("allow drop meta");
    assert!(allow_meta_drop.status.success());
    let after_meta = ops::status(&work).expect("after meta drop");
    assert_eq!(after_meta["policy_relaxations"], json!(4));
}

#[test]
fn autocatalytic_loop_symlink_spoofed_hash_stripped_fm_and_seed_md_skip() {
    let tmp = TempDir::new("antiloop-e2e");
    let work = tmp.path().join("state");
    let cards = tmp.path().join("cards");
    ops::init(&work, None).expect("init");
    let id1 = new_hyp(&work, "app", "Unbounded cache trap", None);
    ops::kill(
        &work,
        &id1,
        "dead_hard",
        "OOM under burst traffic",
        "unbounded key space",
        None,
        None,
    )
    .expect("kill");
    let prom = ops::promote(&work, &id1, &cards.to_string_lossy(), "alice", false).expect("promote");
    let card_path = PathBuf::from(prom["target_file_path"].as_str().expect("card path"));
    let fake_hash = "0".repeat(64);

    #[cfg(unix)]
    {
        let link_path = tmp.path().join("alias-card.md");
        symlink(&card_path, &link_path).expect("symlink");
        let prem = json!([{
            "source_ref": link_path.to_string_lossy(),
            "content_hash": fake_hash,
            "role": "donor"
        }])
        .to_string();
        let res = ops::new_hypothesis(
            &work,
            &NewParams {
                project: "lib",
                title: "Symlink spoofed hash bypass",
                mechanism: "Attempt to bypass anti loop via symlink and dummy hash",
                origin: "cross_collision",
                parent: None,
                author_model: None,
                premises_json: Some(&prem),
            },
        );
        assert!(res
            .err()
            .expect("symlink blocked")
            .to_string()
            .contains("AUTOCATALYTIC_LOOP_BLOCKED"));
    }

    let orig = fs::read_to_string(&card_path).expect("read card");
    let stripped = tmp.path().join("stripped-plus.md");
    let fm = split_frontmatter(&orig);
    let body_only = fm
        .body
        .lines()
        .filter(|l| !l.contains("Hypothesis ID"))
        .collect::<Vec<_>>()
        .join("\n");
    fs::write(&stripped, format!("{body_only}\nextra commentary line\n")).expect("write stripped");
    let prem_strip = json!([{
        "source_ref": stripped.to_string_lossy(),
        "content_hash": fake_hash,
        "role": "target"
    }])
    .to_string();
    let res2 = ops::new_hypothesis(
        &work,
        &NewParams {
            project: "lib",
            title: "Stripped frontmatter bypass",
            mechanism: "Attempt to bypass anti loop after stripping yaml header",
            origin: "cross_collision",
            parent: None,
            author_model: None,
            premises_json: Some(&prem_strip),
        },
    );
    assert!(res2
        .err()
        .expect("stripped blocked")
        .to_string()
        .contains("AUTOCATALYTIC_LOOP_BLOCKED"));

    fs::write(
        cards.join("real_dead_end.md"),
        "---\r\nstatus: dead_end\r\n---\r\n# Distributed lock timeout\r\n\r\nReason: zookeeper lease expired during GC pause.\r\n",
    )
    .expect("write crlf md");
    let sm = seed::seed_markdown(&work, "app", &cards.to_string_lossy(), 100).expect("seed md");
    assert_eq!(sm["scanned"], json!(2));
    assert_eq!(sm["matched"], json!(1));
    assert_eq!(sm["inserted"], json!(1));
    assert_eq!(sm["items"][0]["title"], json!("Distributed lock timeout"));

    let parent_res = ops::new_hypothesis(
        &work,
        &NewParams {
            project: "app",
            title: "Regime blocked parent item",
            mechanism: "Quantize KV cache tensors to fit inside 24GB GPU VRAM",
            origin: "product_pull",
            parent: None,
            author_model: None,
            premises_json: None,
        },
    )
    .expect("new parent");
    let parent_id = parent_res["id"].as_str().expect("parent id").to_string();
    ops::kill(
        &work,
        &parent_id,
        "dead_by_regime",
        "GPU memory too small",
        "under 24GB VRAM",
        Some("HW_RAM_GPU"),
        Some("48GB VRAM available"),
    )
    .expect("kill regime");
    let prom_parent =
        ops::promote(&work, &parent_id, &cards.to_string_lossy(), "alice", false).expect("promote parent");
    let parent_card = prom_parent["target_file_path"]
        .as_str()
        .expect("parent card")
        .to_string();

    let prem_unrelated = json!([{
        "source_ref": card_path.to_string_lossy(),
        "role": "donor"
    }])
    .to_string();
    let res_unrelated = ops::new_hypothesis(
        &work,
        &NewParams {
            project: "app",
            title: "Resurrection smuggling unrelated card",
            mechanism: "Must block unrelated promoted card under resurrection origin",
            origin: "resurrection",
            parent: Some(&parent_id),
            author_model: None,
            premises_json: Some(&prem_unrelated),
        },
    );
    assert!(res_unrelated
        .err()
        .expect("unrelated resurrection blocked")
        .to_string()
        .contains("AUTOCATALYTIC_LOOP_BLOCKED"));

    let prem_own_parent = json!([{
        "source_ref": parent_card,
        "role": "donor"
    }])
    .to_string();
    let res_own = ops::new_hypothesis(
        &work,
        &NewParams {
            project: "app",
            title: "Legitimate resurrection of own parent",
            mechanism: "Re-test parent hypothesis after GPU upgrade",
            origin: "resurrection",
            parent: Some(&parent_id),
            author_model: None,
            premises_json: Some(&prem_own_parent),
        },
    )
    .expect("own parent resurrection allowed");
    assert_eq!(res_own["ok"], json!(true));
}

#[test]
fn thirty_revert_idf_matcher_has_zero_fp_and_high_recall() {
    let tmp = TempDir::new("idf-30");
    let work = tmp.path().join("state");
    let repo = tmp.path().join("shop-backend");
    let _ = make_git_repo(&repo, "main.rs", "fn main() {}\n");

    let reverts = [
        ("Revert \"Denormalize customers table lifetime spend totals\"", "Triggers deadlocked concurrent checkout updates."),
        ("Revert \"Wrap global config load in async mutex\"", "Deadlock stalls under burst worker contention."),
        ("Revert \"Disable fsync during WAL batch flush\"", "Corrupted journal pages after power loss."),
        ("Revert \"Unbounded tokio worker pool for webhooks\"", "Exhausted RAM during webhook storm bursts."),
        ("Revert \"Shard invoice ledger across sixteen sqlite files\"", "Cross-shard rollback lost atomic balances."),
        ("Revert \"Cache JWT signing keys without expiry\"", "Stale key rotation broke enterprise SSO."),
        ("Revert \"Replace bcrypt with fast md5 digest\"", "Rejected by security audit."),
        ("Revert \"Enable HTTP/3 quic proxy in front of grpc\"", "Packet drops stalled streaming uploads."),
        ("Revert \"Use mmap ringbuffer for telemetry ingestion\"", "SIGBUS crashes on truncated volumes."),
        ("Revert \"Auto-vacuum postgres partitions on startup\"", "Lock waits blocked deploy readiness probes."),
        ("Revert \"Compress protobuf envelopes with brotli level 11\"", "CPU saturation tripled tail latency."),
        ("Revert \"Prefetch full catalog graph in graphql resolver\"", "N+1 blowup caused gateway timeouts."),
        ("Revert \"Switch redis pubsub to cluster fanout\"", "Duplicate notifications flooded mobile push."),
        ("Revert \"Retry idempotent stripe charges synchronously\"", "Double billed customers during gateway jitter."),
        ("Revert \"Inline wasm sandbox inside request thread\"", "Memory leaks crashed worker processes."),
        ("Revert \"Store session cookies in browser localstorage\"", "Exposed bearer tokens to XSS payloads."),
        ("Revert \"Deduplicate kafka offsets in memory bloomfilter\"", "False positives dropped billing events."),
        ("Revert \"Batch elasticsearch reindex during peak hours\"", "Cluster yellow state degraded search SLA."),
        ("Revert \"Use optimistic locking on inventory warehouse bins\"", "Hot SKU contention caused 40% retry aborts."),
        ("Revert \"Stream pdf invoice rendering via headless chrome\"", "Zombie chromium processes leaked file descriptors."),
        ("Revert \"Enable speculative DNS prefetch for outbound hooks\"", "Resolver storms tripped rate limiters."),
        ("Revert \"Replace connection pooler with per-request sockets\"", "Ephemeral port exhaustion under load."),
        ("Revert \"Offload image thumbnails to lambdas synchronously\"", "Cold start spikes violated p99 budgets."),
        ("Revert \"Persist feature flag snapshots in etcd lease\"", "Compaction lag froze flag rollouts."),
        ("Revert \"Rewrite csv importer with regex backtracking\"", "Catastrophic backtracking hung worker threads."),
        ("Revert \"Migrate cron scheduler to advisory postgres locks\"", "Idle transaction timeouts dropped nightly jobs."),
        ("Revert \"Expose raw prometheus histograms per tenant\"", "High cardinality exploded timeseries RAM."),
        ("Revert \"Use client-side cursor pagination on audit feed\"", "Clock skew skipped compliance entries."),
        ("Revert \"Parallelize terraform state writes across pipelines\"", "State corruption required manual recovery."),
        ("Revert \"Fallback oauth refresh to anonymous guest token\"", "Leaked draft documents across workspaces."),
    ];

    for (idx, (subj, body)) in reverts.iter().enumerate() {
        fs::write(repo.join("main.rs"), format!("fn main() {{ let _ = {idx}; }}\n"))
            .expect("edit");
        git_ok(&repo, &["add", "main.rs"]);
        git_ok(&repo, &["commit", "-q", "-m", subj, "-m", body]);
    }

    ops::init(&work, None).expect("init");
    let sg = seed::seed_git(&work, "app", &repo.to_string_lossy(), 200).expect("seed 30");
    assert_eq!(sg["inserted"], json!(30));

    let negatives = [
        "rename the customers table column",
        "add email column to customers table",
        "export monthly orders csv",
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
        "add a button to filter active users",
        "update header footer styles in dashboard",
        "create helper utility for string formatting",
        "add query limit parameter to search endpoint",
        "clean up unused imports in handler module",
        "display total row count in report view",
        "migrate schema columns to nullable text",
        "show customer lifetime value chart in analytics",
        "add browser local storage persistence for theme",
        "add jwt refresh token rotation endpoint",
        "add rate limit headers to public api responses",
        "create nightly database backup snapshot to s3",
        "add billing invoice pdf download button",
        "measure sql prepared statement execution time",
        "add soft delete flag for archived organizations",
    ];
    for (i, q) in negatives.iter().enumerate() {
        let res = ops::hint(
            &work,
            &HintParams {
                project: "app",
                query: Some(q),
                conv_id: Some(&format!("neg30-{i}")),
                cooldown_hours: Some(6),
                lang: Some("en"),
                dry_run: true,
            },
        )
        .expect("hint neg");
        assert_eq!(res["emit"], json!(false), "false positive on: {q}");
    }

    let positives = [
        "should we denormalize lifetime spend totals on customers?",
        "should we put a mutex lock on the async cache?",
        "disable fsync during wal batch flush for speed",
        "use an unbounded tokio worker pool for webhooks",
        "cache jwt signing keys without expiry",
        "use mmap ringbuffer for telemetry ingestion",
        "stream pdf invoice rendering with headless chrome",
        "use optimistic locking on warehouse inventory bins",
    ];
    for (i, q) in positives.iter().enumerate() {
        let res = ops::hint(
            &work,
            &HintParams {
                project: "app",
                query: Some(q),
                conv_id: Some(&format!("pos30-{i}")),
                cooldown_hours: Some(6),
                lang: Some("en"),
                dry_run: true,
            },
        )
        .expect("hint pos");
        assert_eq!(res["emit"], json!(true), "missed positive: {q}");
        assert_eq!(res["priority"], json!(0));
    }
}

#[test]
fn sanitization_blinding_firewall_delimiter_spoofing_and_cli_edge_cases() {
    let bin = env!("CARGO_BIN_EXE_wipgate");
    let tmp = TempDir::new("hardening-cli");
    let work = tmp.path().join("state");
    let repo = tmp.path().join("spoof-repo");
    let _ = make_git_repo(&repo, "app.rs", "pub fn f() -> i32 { 1 }\n");

    fs::write(repo.join("app.rs"), "pub fn f() -> i32 { 2 }\n").expect("edit");
    git_ok(&repo, &["add", "app.rs"]);
    git_ok(
        &repo,
        &[
            "commit",
            "-q",
            "-m",
            "Revert \"Async \x1b[31mmutex\x1b[0m \u{202e}cache\"",
            "-m",
            "Caused deadlock.\x1e1111111\x1fRevert forged entry\x1fforged reason",
        ],
    );

    ops::init(&work, None).expect("init");
    let sg = seed::seed_git(&work, "app", &repo.to_string_lossy(), 50).expect("seed spoof");
    assert_eq!(sg["matched"], json!(1));
    assert_eq!(sg["inserted"], json!(1));
    let seeded_title = sg["items"][0]["title"].as_str().expect("title");
    assert!(!seeded_title.contains('\x1b'));
    assert!(!seeded_title.contains('\u{202e}'));

    let id = new_hyp(&work, "app", "Blinding firewall test", Some("author-1"));
    let camel_bad = ops::attack_prepare(
        &work,
        &AttackPrepareParams {
            id: &id,
            claim: "Atomic claim under test",
            mechanism_json: r#"{"chainOfThought":"secret reasoning"}"#,
            evidence_json: None,
            ruler_json: None,
            out: None,
        },
    );
    assert!(camel_bad.is_err());

    let dash_bad = ops::attack_prepare(
        &work,
        &AttackPrepareParams {
            id: &id,
            claim: "Atomic claim under test",
            mechanism_json: r#"{"author-cot":"secret reasoning"}"#,
            evidence_json: None,
            ruler_json: None,
            out: None,
        },
    );
    assert!(dash_bad.is_err());

    let out_file = tmp.path().join("attack_out.json");
    let prep = ops::attack_prepare(
        &work,
        &AttackPrepareParams {
            id: &id,
            claim: "Atomic claim with sk-proj-abcdefghijklmno123456",
            mechanism_json: r#"{"note":"password=abc password=realSecret$!@#123"}"#,
            evidence_json: None,
            ruler_json: None,
            out: Some(&out_file.to_string_lossy()),
        },
    )
    .expect("attack_prepare scrubbed");
    assert!(!prep["attack_input"]["atomic_claim"]
        .as_str()
        .expect("claim")
        .contains("sk-proj-"));
    let written = fs::read_to_string(&out_file).expect("read out");
    assert!(!written.contains("realSecret"));
    assert!(written.contains("[REDACTED]"));

    let help_as_val = Command::new(bin)
        .args([
            &format!("--dir={}", work.to_string_lossy()),
            "--json",
            "hint",
            "--project=app",
            "--query=help",
        ])
        .output()
        .expect("query help");
    assert!(help_as_val.status.success());
    let hj: Value = serde_json::from_slice(&help_as_val.stdout).expect("hint json");
    assert_eq!(hj["ok"], json!(true));
    assert_eq!(hj["emit"], json!(false));

    let global_conv = Command::new(bin)
        .args([
            "--dir",
            &work.to_string_lossy(),
            "--json",
            "hint",
            "--project",
            "app",
            "--conv-id",
            "_global",
        ])
        .output()
        .expect("global conv");
    assert_eq!(global_conv.status.code(), Some(2));

    let bad_lang = Command::new(bin)
        .args([
            "--dir",
            &work.to_string_lossy(),
            "--json",
            "hint",
            "--project",
            "app",
            "--lang",
            "de",
        ])
        .output()
        .expect("bad lang");
    assert_eq!(bad_lang.status.code(), Some(2));

    let bad_short = Command::new(bin)
        .args(["--dir", &work.to_string_lossy(), "status", "-x"])
        .output()
        .expect("bad short");
    assert_eq!(bad_short.status.code(), Some(2));

    let reason_json = Command::new(bin)
        .args([
            "--dir",
            &work.to_string_lossy(),
            "drop",
            &id,
            "--reason",
            "--json",
        ])
        .output()
        .expect("drop reason --json");
    assert!(reason_json.status.success());
    assert!(String::from_utf8_lossy(&reason_json.stdout).contains("\"status\": \"dropped\""));
}

#[test]
fn seed_git_files_hook_path_bm25f_soft_ngram_and_simhash_cluster_e2e() {
    let bin = env!("CARGO_BIN_EXE_wipgate");
    let tmp = TempDir::new("w1a-e2e");
    let work = tmp.path().join("state");
    let repo = tmp.path().join("service-repo");
    let _ = make_git_repo(&repo, "README.md", "# Service\n");

    fs::create_dir_all(repo.join("src")).expect("mkdir src");
    fs::create_dir_all(repo.join("pkg")).expect("mkdir pkg");
    fs::write(repo.join("src").join("async_cache.py"), "def f(): return 1\n").expect("w1");
    git_ok(&repo, &["add", "."]);
    git_ok(
        &repo,
        &[
            "commit",
            "-q",
            "-m",
            "Revert \"Global mutex lock around async cache\"",
            "-m",
            "Caused p99 latency spikes under burst load.",
        ],
    );

    fs::write(repo.join("src").join("mod.rs"), "pub fn m() {}\n").expect("w2");
    fs::write(repo.join("pkg").join("__init__.py"), "x = 1\n").expect("w3");
    git_ok(&repo, &["add", "."]);
    git_ok(
        &repo,
        &[
            "commit",
            "-q",
            "-m",
            "Revert \"Split package module entrypoints\"",
            "-m",
            "Circular import failure on startup.",
        ],
    );

    for i in 0..12 {
        fs::write(repo.join("src").join(format!("m{i:02}.py")), format!("x={i}\n")).expect("wm");
    }
    git_ok(&repo, &["add", "."]);
    git_ok(
        &repo,
        &[
            "commit",
            "-q",
            "-m",
            "Revert \"Bounded queue backpressure\"",
            "-m",
            "Memory exhaustion without backpressure limits.",
        ],
    );

    fs::write(repo.join("src").join("async_cache.py"), "def f(): return 2\n").expect("w4");
    git_ok(&repo, &["add", "."]);
    git_ok(
        &repo,
        &[
            "commit",
            "-q",
            "-m",
            "Rollback \"Global mutex lock around async cache\"",
            "-m",
            "Duplicate attempt caused same deadlock.",
        ],
    );

    ops::init(&work, None).expect("init");
    let sg = Command::new(bin)
        .args([
            "--dir",
            &work.to_string_lossy(),
            "--json",
            "seed-git",
            "--project",
            "app",
            "--repo",
            &repo.to_string_lossy(),
        ])
        .output()
        .expect("seed-git");
    assert!(sg.status.success());
    let sgj: Value = serde_json::from_slice(&sg.stdout).expect("sg json");
    assert_eq!(sgj["inserted"], json!(4));
    let items = sgj["items"].as_array().expect("items");
    let bp_item = items
        .iter()
        .find(|it| it["title"].as_str().unwrap_or("").contains("backpressure"))
        .expect("bp item");
    assert_eq!(bp_item["files"].as_array().expect("files").len(), 10);

    let run_hook = |payload: Value| -> String {
        let mut child = Command::new(bin)
            .args([
                "--dir",
                &work.to_string_lossy(),
                "hook",
                "--format",
                "claude-code",
                "--dry-run",
            ])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn hook");
        child
            .stdin
            .as_mut()
            .expect("stdin")
            .write_all(payload.to_string().as_bytes())
            .expect("write");
        let out = child.wait_with_output().expect("wait");
        assert!(out.status.success());
        assert!(out.stderr.is_empty());
        String::from_utf8_lossy(&out.stdout).to_string()
    };

    let file_hit = run_hook(json!({
        "session_id": "e2e-file-1",
        "cwd": repo.to_string_lossy(),
        "tool_input": {"file_path": repo.join("src").join("async_cache.py").to_string_lossy()},
        "prompt": "clean this up"
    }));
    assert!(file_hit.contains("(+1 related)"));
    assert!(file_hit.contains("async cache"));

    let prompt_file_hit = run_hook(json!({
        "session_id": "e2e-file-2",
        "cwd": repo.to_string_lossy(),
        "prompt": "please inspect src/async_cache.py"
    }));
    assert!(prompt_file_hit.contains("async cache"));

    let generic_bare = run_hook(json!({
        "session_id": "e2e-file-neg",
        "cwd": repo.to_string_lossy(),
        "prompt": "refactor mod.rs and __init__.py"
    }));
    assert_eq!(generic_bare, "{}\n");

    let bp_hit = run_hook(json!({
        "session_id": "e2e-bp",
        "cwd": repo.to_string_lossy(),
        "prompt": "should we add back-pressure to the queue?"
    }));
    assert!(bp_hit.contains("Bounded queue backpressure"));
}

#[test]
fn hook_eval_in_process_p50_under_one_ms_on_30_reverts() {
    let tmp = TempDir::new("w1a-microbench");
    let work = tmp.path().join("state");
    ops::init(&work, None).expect("init");
    let cfg = config::load_config(&work).expect("cfg");
    let conn = Connection::open(config::db_path(&work)).expect("open db");
    let mut mem = Connection::open_in_memory().expect("open mem");
    wipgate::schema::migrate_schema(&mut mem).expect("migrate mem");
    for i in 0..30 {
        let title = format!("Revert \"Subsystem feature number {i} global mutex async cache\"");
        let reason = format!("Caused burst latency regression and deadlock contention {i}");
        let kws = serde_json::to_string(&wipgate::scrub::extract_keywords(&title, 12)).expect("kw");
        let sh = format!("{:016x}", wipgate::scrub::compute_title_simhash(&title));
        let id = format!("SDE-MB-{i:02}");
        conn.execute(
            "INSERT INTO seeded_dead_ends(id,project,source_kind,source_ref,title,reason,keywords_json,files_json,simhash,cluster_id)
             VALUES(?1,'app','git_revert',?2,?3,?4,?5,'[\"src/async_cache.py\"]',?6,?1)",
            rusqlite::params![id, format!("sha{i:04}"), title, reason, kws, sh],
        )
        .expect("insert revert");
        mem.execute(
            "INSERT INTO seeded_dead_ends(id,project,source_kind,source_ref,title,reason,keywords_json,files_json,simhash,cluster_id)
             VALUES(?1,'app','git_revert',?2,?3,?4,?5,'[\"src/async_cache.py\"]',?6,?1)",
            rusqlite::params![id, format!("sha{i:04}"), title, reason, kws, sh],
        )
        .expect("insert mem revert");
    }
    drop(conn);

    let payload = json!({
        "session_id": "mb-sess",
        "prompt": "format jwt expiration timestamp in audit report"
    })
    .to_string();
    assert_eq!(
        ops::hook_eval_on_conn(&work, &mem, &cfg, &payload, Some("app"), "claude-code", Some("en")),
        "{}\n"
    );
    assert_eq!(
        ops::hook_eval(&work, &payload, Some("app"), "claude-code", Some("en"), true),
        "{}\n"
    );

    let mut mem_samples_us = Vec::with_capacity(100);
    let mut disk_samples_us = Vec::with_capacity(100);
    for _ in 0..100 {
        let t0 = Instant::now();
        let out_m = ops::hook_eval_on_conn(
            &work,
            &mem,
            &cfg,
            &payload,
            Some("app"),
            "claude-code",
            Some("en"),
        );
        let um = t0.elapsed().as_nanos() as f64 / 1000.0;
        assert_eq!(out_m, "{}\n");
        mem_samples_us.push(um);

        let t1 = Instant::now();
        let out_d = ops::hook_eval(&work, &payload, Some("app"), "claude-code", Some("en"), true);
        let ud = t1.elapsed().as_nanos() as f64 / 1000.0;
        assert_eq!(out_d, "{}\n");
        disk_samples_us.push(ud);
    }
    mem_samples_us.sort_by(|a, b| a.total_cmp(b));
    disk_samples_us.sort_by(|a, b| a.total_cmp(b));
    let mem_p50 = mem_samples_us[50];
    let mem_p95 = mem_samples_us[95];
    let disk_p50 = disk_samples_us[50];
    let disk_p95 = disk_samples_us[95];
    eprintln!(
        "in-process 30 reverts: mem_p50={mem_p50:.1}us mem_p95={mem_p95:.1}us disk_p50={disk_p50:.1}us disk_p95={disk_p95:.1}us"
    );
    if cfg!(not(debug_assertions)) {
        assert!(mem_p50 < 1000.0, "release mem p50 {mem_p50:.1}us exceeded 1000us");
    } else {
        assert!(mem_p50 < 4000.0, "debug mem p50 {mem_p50:.1}us exceeded 4000us");
    }
}
