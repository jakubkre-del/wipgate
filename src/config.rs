use crate::error::{Error, Result};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::path::{Component, Path, PathBuf};

#[cfg(unix)]
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};

pub const MAX_CONFIG_BYTES: u64 = 1024 * 1024;
pub const MAX_JSON_ARG_BYTES: u64 = 4 * 1024 * 1024;
pub const MAX_RECIPES_BYTES: u64 = 4 * 1024 * 1024;

#[derive(Debug, Clone)]
pub struct Config {
    pub projects: Vec<String>,
    pub meta_project: Option<String>,
    pub blocked_projects: Vec<String>,
    pub allowed_repos: Vec<String>,
    pub repo_projects: BTreeMap<String, String>,
    pub wip_cap: i64,
    pub meta_wip_cap: i64,
    pub ttl_days: i64,
    pub stale_warn_days: i64,
    pub hint_cooldown_hours: i64,
    pub require_independent_verifier: bool,
    pub language: String,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            projects: vec!["app".into(), "lib".into(), "infra".into()],
            meta_project: Some("infra".into()),
            blocked_projects: vec!["meta".into(), "theories".into()],
            allowed_repos: Vec::new(),
            repo_projects: BTreeMap::new(),
            wip_cap: 3,
            meta_wip_cap: 1,
            ttl_days: 14,
            stale_warn_days: 7,
            hint_cooldown_hours: 6,
            require_independent_verifier: false,
            language: "en".into(),
        }
    }
}

pub fn validate_project_name(raw: &str, label: &str) -> Result<String> {
    let s = raw.trim();
    let bytes = s.as_bytes();
    if bytes.is_empty() || bytes.len() > 64 {
        return Err(Error::Invalid(format!(
            "{label} must be 1..=64 ASCII characters"
        )));
    }
    if !bytes[0].is_ascii_alphanumeric() {
        return Err(Error::Invalid(format!(
            "{label} must start with an ASCII letter or digit"
        )));
    }
    if !bytes
        .iter()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    {
        return Err(Error::Invalid(format!(
            "{label} contains invalid characters; allowed [A-Za-z0-9._-]"
        )));
    }
    Ok(s.to_string())
}

pub fn validate_hypothesis_id(raw: &str) -> Result<String> {
    let s = raw.trim();
    let Some(rest) = s.strip_prefix("WG-") else {
        return Err(Error::Invalid(format!("invalid hypothesis id `{s}`")));
    };
    let Some((day, seq)) = rest.split_once('-') else {
        return Err(Error::Invalid(format!("invalid hypothesis id `{s}`")));
    };
    if day.len() != 8
        || !day.bytes().all(|b| b.is_ascii_digit())
        || seq.len() < 3
        || !seq.bytes().all(|b| b.is_ascii_digit())
    {
        return Err(Error::Invalid(format!("invalid hypothesis id `{s}`")));
    }
    Ok(s.to_string())
}

pub fn validate_lang(raw: &str) -> Result<String> {
    let s = raw.trim().to_ascii_lowercase();
    if matches!(s.as_str(), "en" | "sk") {
        Ok(s)
    } else {
        Err(Error::Invalid("--lang must be en or sk".into()))
    }
}

pub fn validate_model_name(raw: &str, label: &str, required: bool) -> Result<String> {
    let s = raw.trim();
    if s.is_empty() {
        if required {
            return Err(Error::Invalid(format!("{label} must not be empty")));
        }
        return Ok(String::new());
    }
    if s.len() > 128 {
        return Err(Error::Invalid(format!("{label} exceeds 128 characters")));
    }
    if !s.bytes().all(|b| (0x20..=0x7E).contains(&b)) {
        return Err(Error::Invalid(format!(
            "{label} must contain only printable ASCII characters"
        )));
    }
    Ok(s.to_string())
}

fn normalize_lexical(p: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for comp in p.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                if !out.pop() && !out.has_root() {
                    out.push("..");
                }
            }
            other => out.push(other.as_os_str()),
        }
    }
    out
}

pub fn validate_allowed_repo(raw: &str, label: &str) -> Result<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(Error::Invalid(format!("{label} entry must not be empty")));
    }
    if trimmed == "/" || trimmed == "~" || trimmed == "~/" {
        return Err(Error::Invalid(format!(
            "{label} entry is too broad: {trimmed}"
        )));
    }
    let expanded = expand_tilde(trimmed);
    let norm = normalize_lexical(&expanded);
    let canon = fs::canonicalize(&expanded).ok();
    if norm == Path::new("/") || canon.as_deref() == Some(Path::new("/")) {
        return Err(Error::Invalid(format!(
            "{label} entry is too broad: {trimmed}"
        )));
    }
    if let Ok(home_raw) = std::env::var("HOME") {
        if !home_raw.trim().is_empty() {
            let home_p = PathBuf::from(home_raw.trim());
            let home_norm = normalize_lexical(&home_p);
            let home_canon = fs::canonicalize(&home_p).ok();
            let hits_home = norm == home_norm
                || (home_canon.is_some() && canon == home_canon)
                || home_canon.as_deref() == Some(norm.as_path())
                || canon.as_deref() == Some(home_norm.as_path());
            if hits_home {
                return Err(Error::Invalid(format!(
                    "{label} entry is too broad: {trimmed}"
                )));
            }
        }
    }
    Ok(trimmed.to_string())
}

impl Config {
    pub fn to_json(&self) -> Value {
        json!({
            "projects": self.projects,
            "meta_project": self.meta_project,
            "blocked_projects": self.blocked_projects,
            "allowed_repos": self.allowed_repos,
            "repo_projects": self.repo_projects,
            "wip_cap": self.wip_cap,
            "meta_wip_cap": self.meta_wip_cap,
            "ttl_days": self.ttl_days,
            "stale_warn_days": self.stale_warn_days,
            "hint_cooldown_hours": self.hint_cooldown_hours,
            "require_independent_verifier": self.require_independent_verifier,
            "language": self.language
        })
    }

    pub fn from_json(v: &Value) -> Result<Self> {
        let obj = v
            .as_object()
            .ok_or_else(|| Error::Invalid("config.json root must be a JSON object".into()))?;
        let def = Self::default();
        let projects = match obj.get("projects") {
            Some(val) => parse_project_list(val, "projects")?,
            None => def.projects.clone(),
        };
        if projects.is_empty() {
            return Err(Error::Invalid("config.json projects must not be empty".into()));
        }
        let meta_project = match obj.get("meta_project") {
            Some(Value::Null) => None,
            Some(val) => {
                let s = val
                    .as_str()
                    .ok_or_else(|| Error::Invalid("meta_project must be string or null".into()))?
                    .trim();
                if s.is_empty() {
                    None
                } else {
                    Some(validate_project_name(s, "meta_project")?)
                }
            }
            None => def.meta_project.clone(),
        };
        let blocked_projects = match obj.get("blocked_projects") {
            Some(val) => parse_project_list(val, "blocked_projects")?,
            None => def.blocked_projects.clone(),
        };
        let allowed_repos = match obj.get("allowed_repos") {
            Some(val) => {
                let raw_list = parse_str_list(val, "allowed_repos")?;
                let mut checked = Vec::with_capacity(raw_list.len());
                for item in raw_list {
                    checked.push(validate_allowed_repo(&item, "allowed_repos")?);
                }
                checked
            }
            None => def.allowed_repos.clone(),
        };
        let repo_projects = match obj.get("repo_projects") {
            None | Some(Value::Null) => BTreeMap::new(),
            Some(val) => {
                let map = val
                    .as_object()
                    .ok_or_else(|| Error::Invalid("repo_projects must be a JSON object".into()))?;
                let mut out = BTreeMap::new();
                for (k, v) in map {
                    let repo = validate_allowed_repo(k, "repo_projects")?;
                    let proj_raw = v.as_str().ok_or_else(|| {
                        Error::Invalid("repo_projects values must be strings".into())
                    })?;
                    let proj = validate_project_name(proj_raw, "repo_projects value")?;
                    out.insert(repo, proj);
                }
                out
            }
        };
        let wip_cap = parse_pos_i64(obj.get("wip_cap"), "wip_cap", def.wip_cap, 1, 10)?;
        let meta_wip_cap = parse_pos_i64(
            obj.get("meta_wip_cap").or_else(|| obj.get("meta_cap")),
            "meta_wip_cap",
            def.meta_wip_cap.min(wip_cap),
            0,
            wip_cap,
        )?;
        let ttl_days = parse_pos_i64(obj.get("ttl_days"), "ttl_days", def.ttl_days, 1, 365)?;
        let stale_warn_days = parse_pos_i64(
            obj.get("stale_warn_days"),
            "stale_warn_days",
            def.stale_warn_days.min(ttl_days),
            1,
            ttl_days,
        )?;
        let hint_cooldown_hours = parse_pos_i64(
            obj.get("hint_cooldown_hours")
                .or_else(|| obj.get("whisper_cooldown_hours")),
            "hint_cooldown_hours",
            def.hint_cooldown_hours,
            0,
            168,
        )?;
        let require_independent_verifier = match obj.get("require_independent_verifier") {
            None | Some(Value::Null) => def.require_independent_verifier,
            Some(val) => val.as_bool().ok_or_else(|| {
                Error::Invalid("require_independent_verifier must be boolean".into())
            })?,
        };
        let language = match obj.get("language") {
            None | Some(Value::Null) => def.language.clone(),
            Some(val) => {
                let s = val
                    .as_str()
                    .ok_or_else(|| Error::Invalid("language must be en or sk".into()))?;
                validate_lang(s)?
            }
        };
        Ok(Self {
            projects,
            meta_project,
            blocked_projects,
            allowed_repos,
            repo_projects,
            wip_cap,
            meta_wip_cap,
            ttl_days,
            stale_warn_days,
            hint_cooldown_hours,
            require_independent_verifier,
            language,
        })
    }
}

fn parse_str_list(val: &Value, name: &str) -> Result<Vec<String>> {
    let arr = val
        .as_array()
        .ok_or_else(|| Error::Invalid(format!("{name} must be an array of strings")))?;
    let mut out = Vec::with_capacity(arr.len());
    for item in arr {
        let s = item
            .as_str()
            .ok_or_else(|| Error::Invalid(format!("{name} entries must be strings")))?
            .trim()
            .to_string();
        if !s.is_empty() && !out.contains(&s) {
            out.push(s);
        }
    }
    Ok(out)
}

fn parse_project_list(val: &Value, name: &str) -> Result<Vec<String>> {
    let raw = parse_str_list(val, name)?;
    let mut out = Vec::with_capacity(raw.len());
    for item in raw {
        let clean = validate_project_name(&item, name)?;
        if !out.contains(&clean) {
            out.push(clean);
        }
    }
    Ok(out)
}

fn parse_pos_i64(val: Option<&Value>, name: &str, default: i64, lo: i64, hi: i64) -> Result<i64> {
    match val {
        None | Some(Value::Null) => Ok(default),
        Some(v) => {
            if v.is_boolean() {
                return Err(Error::Invalid(format!("{name} must be an integer")));
            }
            let n = v
                .as_i64()
                .ok_or_else(|| Error::Invalid(format!("{name} must be an integer")))?;
            if !(lo..=hi).contains(&n) {
                return Err(Error::Invalid(format!("{name} must be in {lo}..={hi}")));
            }
            Ok(n)
        }
    }
}

pub fn ensure_dir_0700(dir: &Path) -> Result<()> {
    fs::create_dir_all(dir)?;
    #[cfg(unix)]
    {
        fs::set_permissions(dir, fs::Permissions::from_mode(0o700))?;
    }
    Ok(())
}

pub fn set_file_0600(path: &Path) -> Result<()> {
    #[cfg(unix)]
    {
        if path.is_file() {
            fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
        }
    }
    #[cfg(not(unix))]
    let _ = path;
    Ok(())
}

pub fn write_atomic_file(path: &Path, bytes: &[u8], mode_0600: bool) -> Result<()> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let fname = path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("file");
    let tmp = parent.join(format!(".{fname}.tmp.{}", std::process::id()));
    let mut opts = OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    if mode_0600 {
        opts.mode(0o600);
    }
    #[cfg(not(unix))]
    let _ = mode_0600;
    let mut f = opts.open(&tmp)?;
    f.write_all(bytes)?;
    f.sync_all()?;
    drop(f);
    #[cfg(unix)]
    if mode_0600 {
        fs::set_permissions(&tmp, fs::Permissions::from_mode(0o600))?;
    }
    fs::rename(&tmp, path)?;
    Ok(())
}

pub fn read_bounded(path: &Path, max_bytes: u64, label: &str) -> Result<Vec<u8>> {
    let meta = fs::metadata(path)?;
    if !meta.is_file() {
        return Err(Error::Invalid(format!("{label} must be a regular file")));
    }
    if meta.len() > max_bytes {
        return Err(Error::Invalid(format!(
            "{label} exceeds maximum size of {max_bytes} bytes"
        )));
    }
    let f = fs::File::open(path)?;
    let mut buf = Vec::new();
    f.take(max_bytes + 1).read_to_end(&mut buf)?;
    if buf.len() as u64 > max_bytes {
        return Err(Error::Invalid(format!(
            "{label} exceeds maximum size of {max_bytes} bytes"
        )));
    }
    Ok(buf)
}

pub fn default_dir() -> PathBuf {
    if let Ok(raw) = std::env::var("WIPGATE_DIR") {
        let t = raw.trim();
        if !t.is_empty() {
            return expand_tilde(t);
        }
    }
    if let Ok(home) = std::env::var("HOME") {
        if !home.is_empty() {
            return PathBuf::from(home).join(".wipgate");
        }
    }
    PathBuf::from(".wipgate")
}

pub fn expand_tilde(raw: &str) -> PathBuf {
    if let Some(rest) = raw.strip_prefix("~/") {
        if let Ok(home) = std::env::var("HOME") {
            if !home.is_empty() {
                return PathBuf::from(home).join(rest);
            }
        }
    } else if raw == "~" {
        if let Ok(home) = std::env::var("HOME") {
            if !home.is_empty() {
                return PathBuf::from(home);
            }
        }
    }
    PathBuf::from(raw)
}

pub fn config_path(dir: &Path) -> PathBuf {
    dir.join("config.json")
}

pub fn db_path(dir: &Path) -> PathBuf {
    dir.join("wipgate.sqlite")
}

pub fn recipes_path(dir: &Path) -> PathBuf {
    dir.join("recipes.json")
}

pub fn load_config(dir: &Path) -> Result<Config> {
    let p = config_path(dir);
    if !p.is_file() {
        return Ok(Config::default());
    }
    let bytes = read_bounded(&p, MAX_CONFIG_BYTES, "config.json")?;
    let val: Value = serde_json::from_slice(&bytes)?;
    Config::from_json(&val)
}

pub fn save_config(dir: &Path, cfg: &Config) -> Result<PathBuf> {
    ensure_dir_0700(dir)?;
    let p = config_path(dir);
    let body = serde_json::to_string_pretty(&cfg.to_json())? + "\n";
    write_atomic_file(&p, body.as_bytes(), true)?;
    Ok(p)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_config_is_clean_and_has_no_legacy_socket() -> Result<()> {
        let cfg = Config::default();
        let val = cfg.to_json();
        let obj = val
            .as_object()
            .ok_or_else(|| Error::Invalid("expected object".into()))?;
        assert!(!obj.contains_key("knowledge_socket"));
        assert!(obj.contains_key("repo_projects"));
        assert_eq!(cfg.blocked_projects, vec!["meta", "theories"]);
        assert_eq!(cfg.wip_cap, 3);
        assert_eq!(cfg.meta_wip_cap, 1);
        assert_eq!(cfg.ttl_days, 14);
        assert!(!cfg.require_independent_verifier);
        Ok(())
    }

    #[test]
    fn parses_aliases_and_custom_caps_and_ttl() -> Result<()> {
        let raw = json!({
            "projects": ["svc", "ops"],
            "meta_project": "ops",
            "meta_cap": 2,
            "wip_cap": 5,
            "ttl_days": 30,
            "whisper_cooldown_hours": 12,
            "require_independent_verifier": true,
            "repo_projects": {"/tmp/my-repo": "svc"}
        });
        let cfg = Config::from_json(&raw)?;
        assert_eq!(cfg.wip_cap, 5);
        assert_eq!(cfg.meta_wip_cap, 2);
        assert_eq!(cfg.ttl_days, 30);
        assert_eq!(cfg.hint_cooldown_hours, 12);
        assert!(cfg.require_independent_verifier);
        assert_eq!(cfg.repo_projects.get("/tmp/my-repo").map(String::as_str), Some("svc"));
        Ok(())
    }

    #[test]
    fn rejects_empty_projects_overbroad_repos_and_invalid_caps() {
        assert!(Config::from_json(&json!({"projects": []})).is_err());
        assert!(Config::from_json(&json!({"wip_cap": 0})).is_err());
        assert!(Config::from_json(&json!({"wip_cap": 11})).is_err());
        assert!(Config::from_json(&json!({"ttl_days": 0})).is_err());
        assert!(Config::from_json(&json!({"require_independent_verifier": "yes"})).is_err());
        assert!(Config::from_json(&json!({"allowed_repos": ["/"]})).is_err());
        assert!(Config::from_json(&json!({"allowed_repos": ["~"]})).is_err());
        assert!(Config::from_json(&json!({"projects": ["bad\nproj"]})).is_err());
        assert!(Config::from_json(&json!({"language": "de"})).is_err());
        assert!(validate_hypothesis_id("WG-20260101-001").is_ok());
        assert!(validate_hypothesis_id("../escape").is_err());
        assert!(validate_model_name("model-v1", "--model", true).is_ok());
        assert!(validate_model_name("model\u{200b}v1", "--model", true).is_err());
        assert!(validate_model_name("model\tv1", "--model", true).is_err());
    }
}
