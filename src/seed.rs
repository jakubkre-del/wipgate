use crate::config;
use crate::error::{Error, Result};
use crate::schema;
use crate::scrub::{
    compute_title_simhash, extract_keywords, hamming_distance, has_word_signal,
    normalize_repo_rel_path, sanitize_text, scrub_secrets, sha256_hex, single_line_trunc,
    split_frontmatter,
};
use rusqlite::{params, Connection, OptionalExtension, TransactionBehavior};
use serde_json::{json, Value};
use std::collections::HashSet;
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitStatus, Stdio};
use std::thread;
use std::time::{Duration, Instant};

const GIT_SIGNALS: &[&str] = &[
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
];

const MD_SIGNALS: &[&str] = &["dead-end", "dead end", "postmortem", "wontfix"];

const SKIP_DIRS: &[&str] = &[
    ".git",
    "node_modules",
    "target",
    ".venv",
    "__pycache__",
    "dist",
    "build",
];

const MAX_GIT_STDOUT_BYTES: usize = 16 * 1024 * 1024;
const MAX_MD_FILE_BYTES: u64 = 1024 * 1024;
const MAX_MD_DEPTH: usize = 32;

pub(crate) fn run_cmd_bounded(
    cmd: &mut Command,
    timeout: Duration,
    max_stdout: usize,
) -> Result<(ExitStatus, Vec<u8>, Vec<u8>)> {
    cmd.stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = cmd
        .spawn()
        .map_err(|e| Error::Io(format!("failed to execute command: {e}")))?;
    let stdout_pipe = child
        .stdout
        .take()
        .ok_or_else(|| Error::Io("failed to capture command stdout".into()))?;
    let stderr_pipe = child
        .stderr
        .take()
        .ok_or_else(|| Error::Io("failed to capture command stderr".into()))?;
    let stdout_limit = (max_stdout as u64).saturating_add(1);
    let out_handle = thread::spawn(move || {
        let mut buf = Vec::new();
        let _ = stdout_pipe.take(stdout_limit).read_to_end(&mut buf);
        buf
    });
    let err_handle = thread::spawn(move || {
        let mut buf = Vec::new();
        let _ = stderr_pipe.take(65536).read_to_end(&mut buf);
        buf
    });
    let deadline = Instant::now() + timeout;
    let status = loop {
        match child.try_wait() {
            Ok(Some(st)) => break st,
            Ok(None) => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    let _ = out_handle.join();
                    let _ = err_handle.join();
                    return Err(Error::Io("git command timed out".into()));
                }
                thread::sleep(Duration::from_millis(10));
            }
            Err(e) => {
                let _ = child.kill();
                let _ = child.wait();
                let _ = out_handle.join();
                let _ = err_handle.join();
                return Err(Error::Io(format!("failed waiting on git command: {e}")));
            }
        }
    };
    let stdout = out_handle
        .join()
        .map_err(|_| Error::Io("failed to read git stdout".into()))?;
    let stderr = err_handle
        .join()
        .map_err(|_| Error::Io("failed to read git stderr".into()))?;
    if stdout.len() > max_stdout {
        return Err(Error::Invalid(format!(
            "git output exceeds {max_stdout} byte limit"
        )));
    }
    Ok((status, stdout, stderr))
}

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

fn ensure_project_allowed(conn: &Connection, proj: &str) -> Result<()> {
    let allowed: Option<i64> = conn
        .query_row(
            "SELECT 1 FROM allowed_projects WHERE project = ?1 AND is_blocked = 0",
            [proj],
            |r| r.get(0),
        )
        .optional()?;
    if allowed.is_none() {
        return Err(Error::Constraint("BLOCKED_OR_UNKNOWN_PROJECT".into()));
    }
    Ok(())
}

fn sde_id(project: &str, source_kind: &str, source_ref: &str) -> String {
    let raw = format!("{project}|{source_kind}|{source_ref}");
    let hex = sha256_hex(raw.as_bytes());
    format!("SDE-{}", &hex[..12])
}

fn pick_git_reason(subject: &str, body: &str) -> String {
    let mut fallback = String::new();
    for raw_line in body.lines() {
        let line = raw_line.trim();
        if line.is_empty() {
            continue;
        }
        if fallback.is_empty() {
            fallback = line.to_string();
        }
        let low = line.to_ascii_lowercase();
        if !low.starts_with("this reverts commit ")
            && !low.starts_with("signed-off-by:")
            && !low.starts_with("co-authored-by:")
        {
            return single_line_trunc(&scrub_secrets(line), 220);
        }
    }
    if !fallback.is_empty() {
        single_line_trunc(&scrub_secrets(&fallback), 220)
    } else {
        single_line_trunc(&scrub_secrets(subject), 220)
    }
}

fn parse_git_log_z_records(raw: &str) -> Vec<(String, String, String, Vec<String>)> {
    let parts: Vec<&str> = raw.split('\0').collect();
    let mut out = Vec::new();
    let mut i = 0usize;
    while i + 2 < parts.len() {
        if parts[i].is_empty() {
            i += 1;
            continue;
        }
        let sha = parts[i].trim().to_string();
        let subject = parts[i + 1].trim().to_string();
        let body = parts[i + 2].trim().to_string();
        i += 3;
        let mut files = Vec::new();
        let mut seen_files: HashSet<String> = HashSet::new();
        let mut first_file = true;
        while i < parts.len() && !parts[i].is_empty() {
            let mut fp = parts[i];
            if first_file {
                fp = fp.strip_prefix('\n').unwrap_or(fp);
                first_file = false;
            }
            let norm = normalize_repo_rel_path(fp);
            if !norm.is_empty() && files.len() < 10 && seen_files.insert(norm.clone()) {
                files.push(norm);
            }
            i += 1;
        }
        if i < parts.len() && parts[i].is_empty() {
            i += 1;
        }
        if (7..=40).contains(&sha.len())
            && sha.bytes().all(|b| b.is_ascii_hexdigit())
            && !subject.is_empty()
        {
            out.push((sha, subject, body, files));
        }
    }
    out
}

fn load_project_clusters(conn: &Connection, proj: &str) -> Result<Vec<(String, u64, String)>> {
    let mut known = Vec::new();
    let cols = schema::table_columns(conn, "seeded_dead_ends")?;
    let has_sh = cols.contains("simhash");
    let has_cid = cols.contains("cluster_id");
    let sql = match (has_sh, has_cid) {
        (true, true) => {
            "SELECT id, title, simhash, cluster_id FROM seeded_dead_ends WHERE project = ?1 ORDER BY id ASC"
        }
        _ => "SELECT id, title, '', '' FROM seeded_dead_ends WHERE project = ?1 ORDER BY id ASC",
    };
    let mut st = conn.prepare(sql)?;
    let rows = st.query_map([proj], |r| {
        Ok((
            r.get::<_, String>(0)?,
            r.get::<_, String>(1)?,
            r.get::<_, String>(2)?,
            r.get::<_, String>(3)?,
        ))
    })?;
    for row in rows {
        let (id, title, sh_hex, cid) = row?;
        let sh = if sh_hex.len() == 16 {
            u64::from_str_radix(&sh_hex, 16).unwrap_or_else(|_| compute_title_simhash(&title))
        } else {
            compute_title_simhash(&title)
        };
        let eff_cid = if cid.trim().is_empty() {
            id.clone()
        } else {
            cid
        };
        known.push((id, sh, eff_cid));
    }
    Ok(known)
}

fn assign_cluster(known: &[(String, u64, String)], self_id: &str, sh: u64) -> String {
    let mut best: Option<(u32, &str, &str)> = None;
    for (eid, esh, ecid) in known {
        let dist = hamming_distance(sh, *esh);
        if dist <= 10 {
            let cand = (dist, ecid.as_str(), eid.as_str());
            let better = best.map(|b| cand < b).unwrap_or(true);
            if better {
                best = Some(cand);
            }
        }
    }
    best.map(|(_, cid, _)| cid.to_string())
        .unwrap_or_else(|| self_id.to_string())
}

pub fn seed_git(dir: &Path, project: &str, repo_raw: &str, limit: i64) -> Result<Value> {
    let dbp = require_db(dir)?;
    let proj = config::validate_project_name(project, "--project")?;
    let lim = limit.clamp(1, 2000);
    let repo = config::expand_tilde(repo_raw.trim());
    let canon_repo = fs::canonicalize(&repo)
        .map_err(|e| Error::Invalid(format!("repo path {} invalid: {e}", repo.display())))?;
    let mut conn = schema::open_rw(&dbp)?;
    ensure_project_allowed(&conn, &proj)?;
    let mut cmd = Command::new("git");
    cmd.args(["-c", "core.fsmonitor=false"])
        .arg("-C")
        .arg(&canon_repo)
        .args(["log", "-z", "--name-only", "-n"])
        .arg(lim.to_string())
        .arg("--pretty=format:%H%x00%s%x00%b%x00");
    let (status, stdout, stderr) =
        run_cmd_bounded(&mut cmd, Duration::from_secs(10), MAX_GIT_STDOUT_BYTES)?;
    if !status.success() {
        let err_s = String::from_utf8_lossy(&stderr).trim().to_string();
        return Err(Error::Invalid(format!("git log failed: {err_s}")));
    }
    let raw = String::from_utf8_lossy(&stdout);
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let now = schema::now_iso(&tx)?;
    let canon_repo_str = canon_repo.to_string_lossy().to_string();
    if schema::table_exists(&tx, "repo_project_map") {
        tx.execute(
            "INSERT INTO repo_project_map(repo_path, project, updated_at)
             VALUES(?1, ?2, ?3)
             ON CONFLICT(repo_path) DO UPDATE SET project = excluded.project, updated_at = excluded.updated_at",
            params![canon_repo_str, proj, now],
        )?;
    }
    let mut known_clusters = load_project_clusters(&tx, &proj)?;
    let mut scanned = 0usize;
    let mut matched = 0usize;
    let mut inserted = 0usize;
    let mut items = Vec::new();
    for (sha, subject, body, files) in parse_git_log_z_records(&raw) {
        scanned += 1;
        let hay = sanitize_text(&format!("{subject}\n{body}")).to_ascii_lowercase();
        if !GIT_SIGNALS.iter().any(|sig| has_word_signal(&hay, sig)) {
            continue;
        }
        matched += 1;
        let id = sde_id(&proj, "git_revert", &sha);
        let title = single_line_trunc(&scrub_secrets(&subject), 160);
        let reason = pick_git_reason(&subject, &body);
        let kws = extract_keywords(&title, 12);
        let kw_json = serde_json::to_string(&kws)?;
        let files_json = serde_json::to_string(&files)?;
        let sh = compute_title_simhash(&title);
        let sh_hex = format!("{sh:016x}");
        let cluster_id = assign_cluster(&known_clusters, &id, sh);
        let n = tx.execute(
            "INSERT OR IGNORE INTO seeded_dead_ends(
               id, project, source_kind, source_ref, title, reason, keywords_json, files_json, simhash, cluster_id, created_at
             ) VALUES(?1, ?2, 'git_revert', ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
            params![id, proj, sha, title, reason, kw_json, files_json, sh_hex, cluster_id, now],
        )?;
        if n > 0 {
            inserted += 1;
            known_clusters.push((id.clone(), sh, cluster_id));
        }
        items.push(json!({
            "id": id,
            "source_ref": sha,
            "title": title,
            "reason": reason,
            "keywords": kws,
            "files": files
        }));
    }
    tx.commit()?;
    Ok(json!({
        "ok": true,
        "project": proj,
        "source_kind": "git_revert",
        "scanned": scanned,
        "matched": matched,
        "inserted": inserted,
        "skipped_existing": matched.saturating_sub(inserted),
        "items": items
    }))
}

fn collect_md_files(
    root: &Path,
    cur: &Path,
    depth: usize,
    out: &mut Vec<(String, PathBuf)>,
    cap: usize,
) -> Result<()> {
    if out.len() >= cap || depth > MAX_MD_DEPTH {
        return Ok(());
    }
    let mut entries: Vec<PathBuf> = fs::read_dir(cur)?
        .filter_map(|e| e.ok().map(|x| x.path()))
        .collect();
    entries.sort();
    for path in entries {
        if out.len() >= cap {
            break;
        }
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if meta.file_type().is_symlink() {
            continue;
        }
        if meta.is_dir() {
            let name = path
                .file_name()
                .map(|s| s.to_string_lossy().to_string())
                .unwrap_or_default();
            if SKIP_DIRS.contains(&name.as_str()) {
                continue;
            }
            collect_md_files(root, &path, depth + 1, out, cap)?;
        } else if meta.is_file() {
            if meta.len() > MAX_MD_FILE_BYTES {
                continue;
            }
            let is_md = path
                .extension()
                .and_then(|e| e.to_str())
                .map(|e| e.eq_ignore_ascii_case("md"))
                .unwrap_or(false);
            if is_md {
                let rel = path
                    .strip_prefix(root)
                    .unwrap_or(&path)
                    .to_string_lossy()
                    .replace('\\', "/");
                out.push((rel, path));
            }
        }
    }
    Ok(())
}

fn extract_md_title(body: &str, rel: &str) -> String {
    for line in body.lines() {
        let t = line.trim();
        if let Some(rest) = t.strip_prefix("# ") {
            let clean = rest.trim();
            if !clean.is_empty() {
                return single_line_trunc(&scrub_secrets(clean), 160);
            }
        }
    }
    let stem = Path::new(rel)
        .file_stem()
        .map(|s| s.to_string_lossy().to_string())
        .unwrap_or_else(|| rel.to_string());
    single_line_trunc(&scrub_secrets(&stem), 160)
}

fn extract_md_reason(body: &str, title: &str) -> String {
    let mut first_body = String::new();
    for raw in body.lines() {
        let t = raw.trim();
        if t.is_empty() || t.starts_with('#') || t == "---" {
            continue;
        }
        let cleaned = t.trim_start_matches(['-', '*', ' ']).replace("**", "");
        let low = cleaned.to_ascii_lowercase();
        if first_body.is_empty() && !cleaned.is_empty() {
            first_body = cleaned.clone();
        }
        if low.contains("dead-end")
            || low.contains("dead end")
            || low.contains("postmortem")
            || low.contains("wontfix")
            || low.contains("never_when")
            || low.contains("reason:")
        {
            return single_line_trunc(&scrub_secrets(&cleaned), 220);
        }
    }
    if !first_body.is_empty() {
        single_line_trunc(&scrub_secrets(&first_body), 220)
    } else {
        single_line_trunc(title, 220)
    }
}

pub fn seed_markdown(dir: &Path, project: &str, scan_dir_raw: &str, limit: i64) -> Result<Value> {
    let dbp = require_db(dir)?;
    let proj = config::validate_project_name(project, "--project")?;
    let cap = limit.clamp(1, 500) as usize;
    let scan_dir = config::expand_tilde(scan_dir_raw.trim());
    let canon_dir = fs::canonicalize(&scan_dir)
        .map_err(|e| Error::Invalid(format!("scan dir {} invalid: {e}", scan_dir.display())))?;
    if !canon_dir.is_dir() {
        return Err(Error::Invalid(format!(
            "scan path {} is not a directory",
            canon_dir.display()
        )));
    }
    let mut conn = schema::open_rw(&dbp)?;
    ensure_project_allowed(&conn, &proj)?;
    let mut files = Vec::new();
    collect_md_files(&canon_dir, &canon_dir, 0, &mut files, cap)?;
    files.sort_by(|a, b| a.0.cmp(&b.0));
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let now = schema::now_iso(&tx)?;
    let mut known_clusters = load_project_clusters(&tx, &proj)?;
    let mut scanned = 0usize;
    let mut matched = 0usize;
    let mut inserted = 0usize;
    let mut items = Vec::new();
    for (rel, path) in files {
        let Ok(bytes) = config::read_bounded(&path, MAX_MD_FILE_BYTES, "markdown file") else {
            continue;
        };
        let text = String::from_utf8_lossy(&bytes);
        scanned += 1;
        let fm = split_frontmatter(&text);
        if fm.is_wipgate_generated {
            continue;
        }
        let low = sanitize_text(&text).to_ascii_lowercase();
        let has_signal = fm.is_dead_end || MD_SIGNALS.iter().any(|sig| has_word_signal(&low, sig));
        if !has_signal {
            continue;
        }
        matched += 1;
        let id = sde_id(&proj, "markdown", &rel);
        let title = extract_md_title(fm.body, &rel);
        let reason = extract_md_reason(fm.body, &title);
        let kws = extract_keywords(&title, 12);
        let kw_json = serde_json::to_string(&kws)?;
        let sh = compute_title_simhash(&title);
        let sh_hex = format!("{sh:016x}");
        let cluster_id = assign_cluster(&known_clusters, &id, sh);
        let n = tx.execute(
            "INSERT OR IGNORE INTO seeded_dead_ends(
               id, project, source_kind, source_ref, title, reason, keywords_json, files_json, simhash, cluster_id, created_at
             ) VALUES(?1, ?2, 'markdown', ?3, ?4, ?5, ?6, '[]', ?7, ?8, ?9)",
            params![id, proj, rel, title, reason, kw_json, sh_hex, cluster_id, now],
        )?;
        if n > 0 {
            inserted += 1;
            known_clusters.push((id.clone(), sh, cluster_id));
        }
        items.push(json!({
            "id": id,
            "source_ref": rel,
            "title": title,
            "reason": reason,
            "keywords": kws
        }));
    }
    tx.commit()?;
    Ok(json!({
        "ok": true,
        "project": proj,
        "source_kind": "markdown",
        "scanned": scanned,
        "matched": matched,
        "inserted": inserted,
        "skipped_existing": matched.saturating_sub(inserted),
        "items": items
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pick_git_reason_skips_reverts_commit_boilerplate() {
        let reason = pick_git_reason(
            "Revert \"Async mutex around cache\"",
            "This reverts commit 1234567890abcdef.\n\nCaused deadlock under burst worker contention.\n",
        );
        assert_eq!(reason, "Caused deadlock under burst worker contention.");
    }

    #[test]
    fn word_boundary_signals_ignore_undocumented_and_failed_login() {
        let hay1 = "fix undocumented helper for handle failed login";
        assert!(!GIT_SIGNALS.iter().any(|sig| has_word_signal(hay1, sig)));
        let hay2 = "revert \"add async mutex cache\"";
        assert!(GIT_SIGNALS.iter().any(|sig| has_word_signal(hay2, sig)));
        let hay3 = "back out denormalized order totals";
        assert!(GIT_SIGNALS.iter().any(|sig| has_word_signal(hay3, sig)));
    }

    #[test]
    fn split_frontmatter_and_extract_title_handle_crlf() {
        let doc = "---\r\nstatus: dead_end\r\n---\r\n# Title CRLF\r\nBody text.\r\n";
        let fm = split_frontmatter(doc);
        assert!(fm.is_dead_end);
        assert!(!fm.is_wipgate_generated);
        assert_eq!(extract_md_title(fm.body, "fallback.md"), "Title CRLF");
    }

    #[test]
    fn parse_git_log_z_records_handles_empty_commits_spoofed_body_and_cap_ten() {
        let sha1 = "a".repeat(40);
        let sha2 = "b".repeat(40);
        let sha3 = "c".repeat(40);
        let files_12: Vec<String> = (0..12).map(|i| format!("src/f{i:02}.rs")).collect();
        let raw = format!(
            "{sha1}\0empty commit\0\0\0{sha2}\0Revert multi\0===WG_FILES===\nfake.rs\n\0\n{}\0\0{sha3}\0Revert last\0reason\0\nsrc/last.py\0",
            files_12.join("\0")
        );
        let recs = parse_git_log_z_records(&raw);
        assert_eq!(recs.len(), 3);
        assert_eq!(recs[0].3, Vec::<String>::new());
        assert_eq!(recs[1].3.len(), 10);
        assert_eq!(recs[1].3[0], "src/f00.rs");
        assert_eq!(recs[1].3[9], "src/f09.rs");
        assert_eq!(recs[2].3, vec!["src/last.py"]);
    }
}
