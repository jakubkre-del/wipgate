use serde_json::{json, Value};
use std::collections::{HashMap, HashSet};
use std::io::{Read, Write};
use std::panic;
use std::path::PathBuf;
use wipgate::config;
use wipgate::error::{Error, Result};
use wipgate::ops::{self, AttackPrepareParams, HintParams, NewParams, SpikeParams, VERSION};
use wipgate::seed;

const MAX_STDIN_HOOK: u64 = 512 * 1024;

const VALUE_OPTS: &[&str] = &[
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
];

const FLAGS: &[&str] = &["json", "dry-run", "version", "help", "allow-policy-relax"];

struct Args {
    pos: Vec<String>,
    opts: HashMap<String, String>,
    flags: HashSet<String>,
    dir_values: Vec<String>,
}

fn is_hook_invocation(raw: &[String]) -> bool {
    let mut i = 0usize;
    while i < raw.len() {
        let a = raw[i].as_str();
        if a == "--" {
            return false;
        }
        if let Some(rest) = a.strip_prefix("--") {
            if !rest.contains('=') && VALUE_OPTS.contains(&rest) {
                i += 2;
                continue;
            }
            i += 1;
            continue;
        }
        if a.starts_with('-') && a.len() > 1 {
            i += 1;
            continue;
        }
        if a == "hook" {
            return true;
        }
        i += 1;
    }
    false
}

fn best_effort_hook_format(raw: &[String]) -> &'static str {
    let mut i = 0usize;
    while i < raw.len() {
        let a = raw[i].as_str();
        if a == "--" {
            break;
        }
        if let Some(val) = a.strip_prefix("--format=") {
            return if val == "plain" {
                "plain"
            } else {
                "claude-code"
            };
        }
        if a == "--format" {
            if let Some(next) = raw.get(i + 1) {
                return if next == "plain" {
                    "plain"
                } else {
                    "claude-code"
                };
            }
            break;
        }
        if let Some(rest) = a.strip_prefix("--") {
            if !rest.contains('=') && VALUE_OPTS.contains(&rest) {
                i += 2;
                continue;
            }
        }
        i += 1;
    }
    "claude-code"
}

fn has_json_flag_best_effort(raw: &[String]) -> bool {
    let mut i = 0usize;
    while i < raw.len() {
        let a = raw[i].as_str();
        if a == "--" {
            break;
        }
        if a == "--json" {
            return true;
        }
        if let Some(rest) = a.strip_prefix("--") {
            if !rest.contains('=') && VALUE_OPTS.contains(&rest) {
                i += 2;
                continue;
            }
        }
        i += 1;
    }
    false
}

fn parse_args(raw: Vec<String>) -> Result<Args> {
    let mut pos = Vec::new();
    let mut opts = HashMap::new();
    let mut flags = HashSet::new();
    let mut dir_values = Vec::new();
    let mut it = raw.into_iter();
    while let Some(a) = it.next() {
        if a == "--" {
            pos.extend(it);
            break;
        }
        if a == "-h" {
            flags.insert("help".into());
            continue;
        }
        if a == "-V" {
            flags.insert("version".into());
            continue;
        }
        if let Some(rest) = a.strip_prefix("--") {
            let (name, inline_val) = match rest.split_once('=') {
                Some((k, v)) => (k, Some(v.to_string())),
                None => (rest, None),
            };
            if FLAGS.contains(&name) {
                if inline_val.is_some() {
                    return Err(Error::Invalid(format!(
                        "flag --{name} does not take a value"
                    )));
                }
                flags.insert(name.to_string());
            } else if name == "dir" {
                let val = match inline_val {
                    Some(v) => v,
                    None => it
                        .next()
                        .ok_or_else(|| Error::Invalid("--dir requires a value".into()))?,
                };
                dir_values.push(val);
            } else if VALUE_OPTS.contains(&name) {
                let val = match inline_val {
                    Some(v) => v,
                    None => it
                        .next()
                        .ok_or_else(|| Error::Invalid(format!("--{name} requires a value")))?,
                };
                if opts.insert(name.to_string(), val).is_some() {
                    return Err(Error::Invalid(format!("--{name} specified more than once")));
                }
            } else {
                return Err(Error::Invalid(format!("unknown option --{name}")));
            }
        } else if a.starts_with('-') && a.len() > 1 {
            return Err(Error::Invalid(format!("unknown option {a}")));
        } else {
            pos.push(a);
        }
    }
    Ok(Args {
        pos,
        opts,
        flags,
        dir_values,
    })
}

impl Args {
    fn opt(&self, k: &str) -> Option<&str> {
        self.opts.get(k).map(String::as_str)
    }

    fn req(&self, k: &str) -> Result<&str> {
        self.opt(k)
            .ok_or_else(|| Error::Invalid(format!("missing required option --{k}")))
    }

    fn opt_i64(&self, k: &str) -> Result<Option<i64>> {
        self.opt(k)
            .map(|s| {
                s.parse::<i64>()
                    .map_err(|_| Error::Invalid(format!("--{k} must be an integer")))
            })
            .transpose()
    }

    fn req_i64(&self, k: &str) -> Result<i64> {
        self.opt_i64(k)?
            .ok_or_else(|| Error::Invalid(format!("missing required option --{k}")))
    }

    fn req_f64(&self, k: &str) -> Result<f64> {
        self.req(k)?
            .parse::<f64>()
            .map_err(|_| Error::Invalid(format!("--{k} must be a number")))
    }

    fn work_dir(&self, cmd: &str) -> Result<PathBuf> {
        if cmd == "seed-markdown" {
            if self.dir_values.len() > 2
                || (self.dir_values.len() == 2 && self.opt("scan-dir").is_some())
            {
                return Err(Error::Invalid("--dir specified more than once".into()));
            }
            if self.dir_values.len() == 2 {
                return Ok(config::expand_tilde(&self.dir_values[0]));
            }
            if self.dir_values.len() == 1 && self.opt("scan-dir").is_some() {
                return Ok(config::expand_tilde(&self.dir_values[0]));
            }
            return Ok(config::default_dir());
        }
        if self.dir_values.len() > 1 {
            return Err(Error::Invalid("--dir specified more than once".into()));
        }
        Ok(self
            .dir_values
            .first()
            .map(|s| config::expand_tilde(s))
            .unwrap_or_else(config::default_dir))
    }

    fn scan_dir_for_seed_markdown(&self) -> Result<&str> {
        if let Some(sd) = self.opt("scan-dir") {
            return Ok(sd);
        }
        if self.dir_values.len() >= 2 {
            return Ok(&self.dir_values[1]);
        }
        if self.dir_values.len() == 1 {
            return Ok(&self.dir_values[0]);
        }
        Err(Error::Invalid(
            "seed-markdown requires --dir <scan_path> (or --scan-dir <path>)".into(),
        ))
    }

    fn pos_id(&self) -> Result<&str> {
        self.pos
            .get(1)
            .map(String::as_str)
            .or_else(|| self.opt("id"))
            .ok_or_else(|| Error::Invalid("missing hypothesis id".into()))
    }
}

const USAGE: &str = "wipgate: dead-end memory and SQLite-enforced WIP limits for AI coding agents

Usage: wipgate [--dir <state_dir>] [--json] <command> [options]

Commands:
  init [--config <path>] [--allow-policy-relax]
  status
  seed-git --project <p> --repo <path> [--limit 100]
  seed-markdown --project <p> --dir <docs_path> [--limit 500]
  new --project <p> --title <t> --mechanism <m> [--origin product_pull|cross_collision|anti_memory|resurrection] [--parent <id>] [--author-model <m>] [--premises-json <path>]
  attack-prepare <id> --claim <c> --mechanism-json <j> [--evidence-json <j>] [--ruler-json <j>] [--out <path>]
  attack-record <id> --model <m> --verdict-json <json_or_path>
  spike-record <id> --metric <m> --baseline <f> --observed <f> --safety-spec <s> --safety-ok <0|1> --verdict <PASS|FAIL|ABORTED> --duration <sec> --artifact <file> [--verifier-mode self_test|independent|external_benchmark] [--verifier-model <m>]
  ship <id> --repo <path> --commit <sha> --never-when <text>
  kill <id> --type <dead_hard|dead_by_regime> --reason <r> --never-when <nw> [--blocker <class>] [--unlock <cond>]
  drop <id> [--reason <r>]
  unresolved <id> [--ttl-days <n>]
  promote <id> --out-dir <dir> --approved-by <name> [--dry-run]
  recipes list|match|dismiss [--project <p>] [--query <q>] [--limit 3] [--id <rid>] [--lang en|sk]
  collide --project <p> [--mode recipes|resurrection] [--query <q>] [--changed <text>] [--limit 3] [--lang en|sk]
  hint --project <p> [--query <q>] [--conv-id <cid>] [--cooldown-hours 6] [--lang en|sk] [--dry-run]
  whisper --project <p> [--query <q>] [--conv-id <cid>] [--cooldown-hours 6] [--lang en|sk] [--dry-run]
  hook [--project <p>] [--format claude-code|generic|plain] [--lang en|sk] [--dry-run]
  version
";

fn run_hook_fail_open(raw: Vec<String>) -> String {
    let fallback_fmt = best_effort_hook_format(&raw);
    let fallback = if fallback_fmt == "plain" {
        String::new()
    } else {
        "{}\n".to_string()
    };
    let attempt = panic::catch_unwind(move || {
        let Ok(a) = parse_args(raw) else {
            return fallback.clone();
        };
        let format = a.opt("format").unwrap_or("claude-code");
        let empty = if format == "plain" {
            String::new()
        } else {
            "{}\n".to_string()
        };
        if a.pos.first().map(String::as_str) != Some("hook") {
            return empty;
        }
        let Ok(dir) = a.work_dir("hook") else {
            return empty;
        };
        let mut buf = Vec::new();
        let stdin = std::io::stdin();
        let _ = stdin.lock().take(MAX_STDIN_HOOK).read_to_end(&mut buf);
        let text = String::from_utf8_lossy(&buf);
        ops::hook_eval(
            &dir,
            &text,
            a.opt("project"),
            format,
            a.opt("lang"),
            a.flags.contains("dry-run"),
        )
    });
    match attempt {
        Ok(out) => out,
        Err(_) => {
            if fallback_fmt == "plain" {
                String::new()
            } else {
                "{}\n".to_string()
            }
        }
    }
}

fn dispatch(a: &Args) -> Result<Value> {
    if a.flags.contains("version") || a.pos.first().map(String::as_str) == Some("version") {
        return Ok(json!({
            "ok": true,
            "name": "wipgate",
            "version": VERSION,
            "engine": "rust"
        }));
    }
    let cmd = a.pos.first().map(String::as_str).unwrap_or("");
    let dir = a.work_dir(cmd)?;
    match cmd {
        "init" => {
            let cfg_ov = a.opt("config").map(config::expand_tilde);
            ops::init_with_options(
                &dir,
                cfg_ov.as_deref(),
                a.flags.contains("allow-policy-relax"),
            )
        }
        "status" => ops::status(&dir),
        "seed-git" => seed::seed_git(
            &dir,
            a.req("project")?,
            a.req("repo")?,
            a.opt_i64("limit")?.unwrap_or(100),
        ),
        "seed-markdown" => seed::seed_markdown(
            &dir,
            a.req("project")?,
            a.scan_dir_for_seed_markdown()?,
            a.opt_i64("limit")?.unwrap_or(500),
        ),
        "new" => ops::new_hypothesis(
            &dir,
            &NewParams {
                project: a.req("project")?,
                title: a.req("title")?,
                mechanism: a.req("mechanism")?,
                origin: a.opt("origin").unwrap_or("product_pull"),
                parent: a.opt("parent"),
                author_model: a.opt("author-model"),
                premises_json: a.opt("premises-json"),
            },
        ),
        "attack-prepare" => ops::attack_prepare(
            &dir,
            &AttackPrepareParams {
                id: a.pos_id()?,
                claim: a.req("claim")?,
                mechanism_json: a.req("mechanism-json")?,
                evidence_json: a.opt("evidence-json"),
                ruler_json: a.opt("ruler-json"),
                out: a.opt("out"),
            },
        ),
        "attack-record" => {
            ops::attack_record(&dir, a.pos_id()?, a.req("model")?, a.req("verdict-json")?)
        }
        "spike-record" => ops::spike_record(
            &dir,
            &SpikeParams {
                id: a.pos_id()?,
                metric: a.req("metric")?,
                baseline: a.req_f64("baseline")?,
                observed: a.req_f64("observed")?,
                safety_spec: a.req("safety-spec")?,
                safety_ok: a.req_i64("safety-ok")?,
                verdict: a.req("verdict")?,
                duration: a.req_i64("duration")?,
                artifact: a.req("artifact")?,
                verifier_mode: a.opt("verifier-mode").unwrap_or("self_test"),
                verifier_model: a.opt("verifier-model"),
            },
        ),
        "ship" => ops::ship(
            &dir,
            a.pos_id()?,
            a.req("repo")?,
            a.req("commit")?,
            a.req("never-when")?,
        ),
        "kill" => ops::kill(
            &dir,
            a.pos_id()?,
            a.req("type")?,
            a.req("reason")?,
            a.req("never-when")?,
            a.opt("blocker"),
            a.opt("unlock"),
        ),
        "drop" => ops::drop_hyp(&dir, a.pos_id()?, a.opt("reason")),
        "unresolved" => ops::mark_unresolved(&dir, a.pos_id()?, a.opt_i64("ttl-days")?),
        "promote" => ops::promote(
            &dir,
            a.pos_id()?,
            a.req("out-dir")?,
            a.req("approved-by")?,
            a.flags.contains("dry-run"),
        ),
        "recipes" => {
            let sub = a.pos.get(1).map(String::as_str).unwrap_or("list");
            let def_lim = if sub == "list" { 10 } else { 3 };
            let lim = a.opt_i64("limit")?.unwrap_or(def_lim).clamp(1, 100) as usize;
            ops::recipes_cmd(
                &dir,
                sub,
                a.opt("project"),
                a.opt("query"),
                lim,
                a.opt("id").or_else(|| a.pos.get(2).map(String::as_str)),
                a.opt("lang"),
            )
        }
        "collide" => {
            let lim = a.opt_i64("limit")?.unwrap_or(3).clamp(1, 3) as usize;
            ops::collide(
                &dir,
                a.req("project")?,
                a.opt("mode").unwrap_or("recipes"),
                a.opt("query"),
                a.opt("changed"),
                lim,
                a.opt("lang"),
            )
        }
        "hint" | "whisper" => ops::hint(
            &dir,
            &HintParams {
                project: a.req("project")?,
                query: a.opt("query"),
                conv_id: a.opt("conv-id"),
                cooldown_hours: a.opt_i64("cooldown-hours")?,
                lang: a.opt("lang"),
                dry_run: a.flags.contains("dry-run"),
            },
        ),
        _ => Err(Error::Invalid(
            "unknown command; run `wipgate --help` for usage".into(),
        )),
    }
}

fn format_human(cmd: &str, v: &Value) -> String {
    match cmd {
        "version" => format!("wipgate {}\n", v["version"].as_str().unwrap_or(VERSION)),
        "hint" | "whisper" => {
            if v["emit"].as_bool() == Some(true) {
                format!("{}\n", v["line"].as_str().unwrap_or(""))
            } else {
                String::new()
            }
        }
        "status" => {
            let mut out = format!(
                "WIPGate WIP: {}/{} (expired now: {})\n",
                v["open_count"], v["wip_cap"], v["expired_now"]
            );
            if v["config_drift"].as_bool() == Some(true) {
                let keys: Vec<&str> = v["config_drift_keys"]
                    .as_array()
                    .map(|a| a.iter().filter_map(Value::as_str).collect())
                    .unwrap_or_default();
                out.push_str(&format!(
                    "WARNING: config.json differs from DB settings ({}); run `wipgate init` to sync.\n",
                    keys.join(", ")
                ));
            }
            let stale_days = v["stale_warn_days"].as_i64().unwrap_or(7);
            if let Some(arr) = v["active"].as_array() {
                for item in arr {
                    let warn = if item["stale_warn"].as_bool() == Some(true) {
                        format!(" [STALE {stale_days}d+]")
                    } else {
                        String::new()
                    };
                    let rdy = if item["ready_for_verdict"].as_bool() == Some(true) {
                        " [VERDICT READY]"
                    } else {
                        ""
                    };
                    out.push_str(&format!(
                        "- {} [{} | {}] {} (ttl {}d){}{}\n",
                        item["id"].as_str().unwrap_or(""),
                        item["target_project"].as_str().unwrap_or(""),
                        item["status"].as_str().unwrap_or(""),
                        item["title"].as_str().unwrap_or(""),
                        item["ttl_days_left"],
                        warn,
                        rdy
                    ));
                }
            }
            out
        }
        _ => serde_json::to_string_pretty(v).unwrap_or_else(|_| v.to_string()) + "\n",
    }
}

fn emit_error(e: &Error, want_json: bool) -> ! {
    if want_json {
        let err_val = json!({
            "ok": false,
            "code": e.code(),
            "error": e.to_string()
        });
        let _ = std::io::stdout().write_all((err_val.to_string() + "\n").as_bytes());
    } else {
        let _ = writeln!(std::io::stderr(), "error [{}]: {e}", e.code());
    }
    std::process::exit(e.exit_code());
}

fn main() {
    let raw: Vec<String> = std::env::args().skip(1).collect();
    if raw.is_empty() {
        let _ = std::io::stdout().write_all(USAGE.as_bytes());
        std::process::exit(0);
    }
    if is_hook_invocation(&raw) {
        let out = run_hook_fail_open(raw);
        let _ = std::io::stdout().write_all(out.as_bytes());
        std::process::exit(0);
    }
    let fallback_json = has_json_flag_best_effort(&raw);
    match parse_args(raw) {
        Ok(a) => {
            if a.flags.contains("help") || a.pos.first().map(String::as_str) == Some("help") {
                let _ = std::io::stdout().write_all(USAGE.as_bytes());
                std::process::exit(0);
            }
            let want_json = a.flags.contains("json");
            let cmd = if a.flags.contains("version") {
                "version".to_string()
            } else {
                a.pos.first().cloned().unwrap_or_default()
            };
            match dispatch(&a) {
                Ok(val) => {
                    let text = if want_json {
                        val.to_string() + "\n"
                    } else {
                        format_human(&cmd, &val)
                    };
                    let _ = std::io::stdout().write_all(text.as_bytes());
                    std::process::exit(0);
                }
                Err(e) => emit_error(&e, want_json),
            }
        }
        Err(e) => emit_error(&e, fallback_json),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_args_supports_equals_and_dual_dir_for_seed_markdown() -> Result<()> {
        let raw: Vec<String> = [
            "--dir=/tmp/state",
            "seed-markdown",
            "--project=app",
            "--dir",
            "/tmp/docs",
        ]
        .into_iter()
        .map(String::from)
        .collect();
        let a = parse_args(raw)?;
        assert_eq!(a.work_dir("seed-markdown")?, PathBuf::from("/tmp/state"));
        assert_eq!(a.scan_dir_for_seed_markdown()?, "/tmp/docs");
        assert_eq!(a.opt("project"), Some("app"));
        Ok(())
    }

    #[test]
    fn parse_args_rejects_unknown_short_flags_and_duplicate_dir() -> Result<()> {
        assert!(parse_args(vec!["--vault-version".into(), "1".into()]).is_err());
        assert!(parse_args(vec!["status".into(), "-x".into()]).is_err());
        assert!(parse_args(vec!["--json=true".into(), "status".into()]).is_err());
        let dup_dir = parse_args(vec![
            "--dir".into(),
            "/a".into(),
            "--dir".into(),
            "/b".into(),
            "status".into(),
        ])?;
        assert!(dup_dir.work_dir("status").is_err());
        let help_val = parse_args(vec![
            "hint".into(),
            "--project".into(),
            "app".into(),
            "--query".into(),
            "help".into(),
        ])?;
        assert!(!help_val.flags.contains("help"));
        assert_eq!(help_val.opt("query"), Some("help"));
        let json_val = parse_args(vec![
            "drop".into(),
            "WG-20260101-001".into(),
            "--reason".into(),
            "--json".into(),
        ])?;
        assert!(!json_val.flags.contains("json"));
        assert_eq!(json_val.opt("reason"), Some("--json"));
        Ok(())
    }

    #[test]
    fn hook_detection_handles_global_opts_before_hook() {
        assert!(is_hook_invocation(&["hook".into(), "--bogus".into()]));
        assert!(is_hook_invocation(&[
            "--dir".into(),
            "/tmp/s".into(),
            "hook".into(),
            "--format=plain".into()
        ]));
        assert!(is_hook_invocation(&[
            "--dir=/tmp/s".into(),
            "--json".into(),
            "hook".into()
        ]));
        assert!(is_hook_invocation(&[
            "--bogus-flag".into(),
            "hook".into(),
            "--format".into(),
            "claude-code".into()
        ]));
        assert!(is_hook_invocation(&[
            "--dry-run".into(),
            "hook".into(),
            "--format".into(),
            "claude-code".into()
        ]));
        assert!(is_hook_invocation(&[
            "-x".into(),
            "hook".into()
        ]));
        assert!(!is_hook_invocation(&[
            "hint".into(),
            "--query".into(),
            "hook".into()
        ]));
        assert_eq!(
            best_effort_hook_format(&["hook".into(), "--format=plain".into(), "--bad".into()]),
            "plain"
        );
    }

    #[test]
    fn format_human_includes_drift_warning_and_dynamic_stale_warn_days() {
        let v = json!({
            "open_count": 1,
            "wip_cap": 3,
            "stale_warn_days": 5,
            "expired_now": 0,
            "config_drift": true,
            "config_drift_keys": ["require_independent_verifier", "wip_cap"],
            "active": [{
                "id": "WG-20260101-001",
                "target_project": "app",
                "status": "open",
                "title": "Test",
                "ttl_days_left": 9.0,
                "stale_warn": true,
                "ready_for_verdict": false
            }]
        });
        let s = format_human("status", &v);
        assert!(s.contains("[STALE 5d+]"));
        assert!(s.contains(
            "WARNING: config.json differs from DB settings (require_independent_verifier, wip_cap); run `wipgate init` to sync."
        ));
    }
}
