use crate::config::{self, recipes_path};
use crate::error::{Error, Result};
use crate::scrub::{sanitize_text, tokenize};
use rusqlite::{Connection, OptionalExtension};
use serde_json::{json, Value};
use std::collections::HashSet;
use std::path::Path;

#[derive(Debug, Clone)]
pub struct Recipe {
    pub id: String,
    pub project: String,
    pub title: String,
    pub title_sk: String,
    pub summary: String,
    pub summary_sk: String,
    pub keywords: Vec<String>,
    pub source_refs: Vec<String>,
    pub novelty: i64,
    pub spike_30m: String,
    pub status: String,
}

impl Recipe {
    pub fn localized_title(&self, lang: &str) -> &str {
        if lang == "sk" {
            if !self.title_sk.is_empty() {
                &self.title_sk
            } else {
                &self.title
            }
        } else if !self.title.is_empty() {
            &self.title
        } else {
            &self.title_sk
        }
    }

    pub fn localized_summary(&self, lang: &str) -> &str {
        if lang == "sk" {
            if !self.summary_sk.is_empty() {
                &self.summary_sk
            } else {
                &self.summary
            }
        } else if !self.summary.is_empty() {
            &self.summary
        } else {
            &self.summary_sk
        }
    }

    pub fn to_json(&self, lang: &str, score: Option<usize>) -> Value {
        let mut obj = json!({
            "id": self.id,
            "project": self.project,
            "title": self.localized_title(lang),
            "summary": self.localized_summary(lang),
            "keywords": self.keywords,
            "source_refs": self.source_refs,
            "novelty": self.novelty,
            "spike_30m": self.spike_30m,
            "status": self.status
        });
        if let Some(sc) = score {
            obj["match_score"] = json!(sc);
        }
        obj
    }
}

fn parse_str_vec(v: Option<&Value>) -> Vec<String> {
    v.and_then(Value::as_array)
        .map(|a| {
            a.iter()
                .filter_map(Value::as_str)
                .map(|s| sanitize_text(s).trim().to_string())
                .filter(|s| !s.is_empty())
                .collect()
        })
        .unwrap_or_default()
}

fn parse_recipe(v: &Value) -> Option<Recipe> {
    let o = v.as_object()?;
    let id = sanitize_text(o.get("id").and_then(Value::as_str)?)
        .trim()
        .to_string();
    let project = sanitize_text(o.get("project").and_then(Value::as_str)?)
        .trim()
        .to_string();
    if id.is_empty() || project.is_empty() {
        return None;
    }
    let title = sanitize_text(o.get("title").and_then(Value::as_str).unwrap_or(""))
        .trim()
        .to_string();
    let title_sk = sanitize_text(o.get("title_sk").and_then(Value::as_str).unwrap_or(""))
        .trim()
        .to_string();
    let summary = sanitize_text(o.get("summary").and_then(Value::as_str).unwrap_or(""))
        .trim()
        .to_string();
    let summary_sk = sanitize_text(o.get("summary_sk").and_then(Value::as_str).unwrap_or(""))
        .trim()
        .to_string();
    let status = o
        .get("status")
        .and_then(Value::as_str)
        .unwrap_or("ready")
        .trim()
        .to_ascii_lowercase();
    let novelty = o.get("novelty").and_then(Value::as_i64).unwrap_or(0);
    let spike_30m = sanitize_text(o.get("spike_30m").and_then(Value::as_str).unwrap_or(""))
        .trim()
        .to_string();
    Some(Recipe {
        id,
        project,
        title,
        title_sk,
        summary,
        summary_sk,
        keywords: parse_str_vec(o.get("keywords")),
        source_refs: parse_str_vec(o.get("source_refs")),
        novelty,
        spike_30m,
        status,
    })
}

pub fn load_recipes(dir: &Path) -> Result<Vec<Recipe>> {
    let p = recipes_path(dir);
    if !p.is_file() {
        return Ok(Vec::new());
    }
    let bytes = config::read_bounded(&p, config::MAX_RECIPES_BYTES, "recipes.json")?;
    let root: Value = serde_json::from_slice(&bytes)?;
    let arr = match &root {
        Value::Array(a) => a,
        Value::Object(m) => m
            .get("recipes")
            .and_then(Value::as_array)
            .ok_or_else(|| {
                Error::Invalid("recipes.json must be an array or {\"recipes\":[...]}".into())
            })?,
        _ => {
            return Err(Error::Invalid(
                "recipes.json must be an array or object".into(),
            ))
        }
    };
    Ok(arr.iter().filter_map(parse_recipe).collect())
}

pub fn load_dismissed_ids(conn: Option<&Connection>) -> HashSet<String> {
    let mut set = HashSet::new();
    let Some(c) = conn else {
        return set;
    };
    let has_tbl: Option<i64> = c
        .query_row(
            "SELECT 1 FROM sqlite_master WHERE type='table' AND name='dismissed_recipes'",
            [],
            |r| r.get(0),
        )
        .optional()
        .ok()
        .flatten();
    if has_tbl.is_none() {
        return set;
    }
    if let Ok(mut st) = c.prepare("SELECT recipe_id FROM dismissed_recipes") {
        if let Ok(rows) = st.query_map([], |r| r.get::<_, String>(0)) {
            for r in rows.flatten() {
                set.insert(r);
            }
        }
    }
    set
}

pub fn score_recipe(r: &Recipe, q_tokens: &HashSet<String>) -> usize {
    if q_tokens.is_empty() {
        return 0;
    }
    let mut kw_tokens = HashSet::new();
    for kw in &r.keywords {
        kw_tokens.extend(tokenize(kw));
    }
    let mut text_tokens = HashSet::new();
    text_tokens.extend(tokenize(&r.title));
    text_tokens.extend(tokenize(&r.title_sk));
    text_tokens.extend(tokenize(&r.summary));
    text_tokens.extend(tokenize(&r.summary_sk));
    let mut score = 0usize;
    for tok in q_tokens {
        if kw_tokens.contains(tok) {
            score += 2;
        } else if text_tokens.contains(tok) {
            score += 1;
        }
    }
    score
}

pub fn match_recipes_for_projects(
    dir: &Path,
    conn: Option<&Connection>,
    projects: Option<&[String]>,
    query: Option<&str>,
    min_score: usize,
    limit: usize,
) -> Result<Vec<(Recipe, usize)>> {
    let all = load_recipes(dir)?;
    let dismissed = load_dismissed_ids(conn);
    let q_tokens = query.map(tokenize).unwrap_or_default();
    let proj_set: Option<HashSet<String>> = projects.map(|ps| {
        ps.iter()
            .map(|p| p.trim().to_ascii_lowercase())
            .filter(|p| !p.is_empty())
            .collect()
    });
    let mut scored: Vec<(Recipe, usize)> = Vec::new();
    for r in all {
        if r.status != "ready" || dismissed.contains(&r.id) {
            continue;
        }
        if let Some(ref wants) = proj_set {
            if !wants.contains(&r.project.to_ascii_lowercase()) {
                continue;
            }
        }
        let sc = if q_tokens.is_empty() {
            0
        } else {
            score_recipe(&r, &q_tokens)
        };
        if !q_tokens.is_empty() && sc < min_score {
            continue;
        }
        scored.push((r, sc));
    }
    scored.sort_by(|a, b| {
        b.1.cmp(&a.1)
            .then_with(|| b.0.novelty.cmp(&a.0.novelty))
            .then_with(|| a.0.id.cmp(&b.0.id))
    });
    scored.truncate(limit);
    Ok(scored)
}

pub fn match_recipes(
    dir: &Path,
    conn: Option<&Connection>,
    project: Option<&str>,
    query: Option<&str>,
    min_score: usize,
    limit: usize,
) -> Result<Vec<(Recipe, usize)>> {
    let single: Option<Vec<String>> = project.map(|p| vec![p.to_string()]);
    match_recipes_for_projects(dir, conn, single.as_deref(), query, min_score, limit)
}

pub fn dismiss_recipe(dir: &Path, conn: Option<&Connection>, recipe_id: &str) -> Result<bool> {
    let rid = recipe_id.trim();
    if rid.is_empty() {
        return Err(Error::Invalid("recipe id must not be empty".into()));
    }
    if let Some(c) = conn {
        c.execute(
            "INSERT OR REPLACE INTO dismissed_recipes(recipe_id, dismissed_at)
             VALUES(?1, strftime('%Y-%m-%dT%H:%M:%fZ','now'))",
            [rid],
        )?;
    }
    let p = recipes_path(dir);
    let mut updated_file = false;
    if p.is_file() {
        let bytes = config::read_bounded(&p, config::MAX_RECIPES_BYTES, "recipes.json")?;
        let mut root: Value = serde_json::from_slice(&bytes)?;
        let arr_opt = match &mut root {
            Value::Array(a) => Some(a),
            Value::Object(m) => m.get_mut("recipes").and_then(Value::as_array_mut),
            _ => None,
        };
        if let Some(arr) = arr_opt {
            for item in arr.iter_mut() {
                if item.get("id").and_then(Value::as_str) == Some(rid) {
                    item["status"] = json!("dismissed");
                    updated_file = true;
                }
            }
            if updated_file {
                let body = serde_json::to_string_pretty(&root)? + "\n";
                config::write_atomic_file(&p, body.as_bytes(), false)?;
            }
        }
    }
    Ok(updated_file)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scores_keywords_higher_than_title_and_localizes() {
        let r = Recipe {
            id: "R-1".into(),
            project: "app".into(),
            title: "Bounded queue".into(),
            title_sk: "Ohranicena fronta".into(),
            summary: "Prevents stall".into(),
            summary_sk: "Brani zaseknutiu".into(),
            keywords: vec!["backpressure".into(), "bounded".into()],
            source_refs: vec![],
            novelty: 7,
            spike_30m: "bench".into(),
            status: "ready".into(),
        };
        let q = tokenize("backpressure stall");
        assert_eq!(score_recipe(&r, &q), 3);
        assert_eq!(r.localized_title("en"), "Bounded queue");
        assert_eq!(r.localized_title("sk"), "Ohranicena fronta");
        assert_eq!(r.localized_summary("sk"), "Brani zaseknutiu");
    }
}
