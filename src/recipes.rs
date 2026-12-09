use crate::config::{self, recipes_path};
use crate::error::{Error, Result};
use crate::scrub::{fold_char, sanitize_text, tokenize};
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

const FNV_OFFSET: u64 = 0xcbf29ce484222325;
const FNV_PRIME: u64 = 0x100000001b3;

fn fnv1a_lower_str(s: &str) -> u64 {
    let mut h = FNV_OFFSET;
    if s.is_ascii() {
        for &b in s.as_bytes() {
            h ^= b.to_ascii_lowercase() as u64;
            h = h.wrapping_mul(FNV_PRIME);
        }
    } else {
        let mut enc = [0u8; 4];
        for ch in s.chars() {
            for lc in ch.to_lowercase() {
                for &b in lc.encode_utf8(&mut enc).as_bytes() {
                    h ^= b as u64;
                    h = h.wrapping_mul(FNV_PRIME);
                }
            }
        }
    }
    h
}

fn push_token_hashes<F: FnMut(u64)>(s: &str, mut on_hash: F) {
    let mut h = FNV_OFFSET;
    let mut len = 0usize;
    if s.is_ascii() {
        for &b in s.as_bytes() {
            let lb = b.to_ascii_lowercase();
            if lb.is_ascii_alphanumeric() {
                h ^= lb as u64;
                h = h.wrapping_mul(FNV_PRIME);
                len += 1;
            } else {
                if len >= 2 {
                    on_hash(h);
                }
                h = FNV_OFFSET;
                len = 0;
            }
        }
    } else {
        for ch in s.chars() {
            let fc = fold_char(ch);
            if fc.is_ascii_alphanumeric() {
                h ^= fc as u64;
                h = h.wrapping_mul(FNV_PRIME);
                len += 1;
            } else {
                if len >= 2 {
                    on_hash(h);
                }
                h = FNV_OFFSET;
                len = 0;
            }
        }
    }
    if len >= 2 {
        on_hash(h);
    }
}

fn dedup_sorted_tail_u64(pool: &mut Vec<u64>, start: usize) -> (usize, usize) {
    if start >= pool.len() {
        return (start, start);
    }
    pool[start..].sort_unstable();
    let mut write = start;
    let mut prev: Option<u64> = None;
    for read in start..pool.len() {
        let v = pool[read];
        if prev != Some(v) {
            pool[write] = v;
            write += 1;
            prev = Some(v);
        }
    }
    pool.truncate(write);
    (start, write)
}

fn sorted_overlap_u64(a: &[u64], b: &[u64]) -> usize {
    let mut i = 0usize;
    let mut j = 0usize;
    let mut cnt = 0usize;
    while i < a.len() && j < b.len() {
        let av = a[i];
        let bv = b[j];
        if av == bv {
            cnt += 1;
            i += 1;
            j += 1;
        } else if av < bv {
            i += 1;
        } else {
            j += 1;
        }
    }
    cnt
}

struct CandFeat {
    ridx: usize,
    sc: usize,
    tok_start: usize,
    tok_end: usize,
    ref_start: usize,
    ref_end: usize,
    proj_hash: u64,
    has_proj: bool,
    norm2: f64,
}

pub struct PreparedCatalog<'a> {
    recipes: &'a [Recipe],
    tok_pool: Vec<u64>,
    ref_pool: Vec<u64>,
    cands: Vec<CandFeat>,
    has_query: bool,
    use_proj: bool,
}

pub fn prepare_kdpp_catalog<'a>(
    recipes: &'a [Recipe],
    dismissed: &HashSet<String>,
    projects: Option<&[String]>,
    query: Option<&str>,
    min_score: usize,
) -> PreparedCatalog<'a> {
    let proj_set: Option<HashSet<String>> = projects.map(|ps| {
        ps.iter()
            .map(|p| p.trim().to_ascii_lowercase())
            .filter(|p| !p.is_empty())
            .collect()
    });
    let use_proj = proj_set.as_ref().map(|s| s.len() != 1).unwrap_or(true);

    let mut q_hashes: Vec<u64> = Vec::new();
    if let Some(q) = query {
        push_token_hashes(q, |h| q_hashes.push(h));
        q_hashes.sort_unstable();
        q_hashes.dedup();
    }
    let has_query = !q_hashes.is_empty();
    let mut hits: Vec<u8> = vec![0; q_hashes.len()];

    let mut tok_pool: Vec<u64> = Vec::with_capacity(recipes.len() * 24);
    let mut ref_pool: Vec<u64> = Vec::with_capacity(recipes.len() * 2);
    let mut cands: Vec<CandFeat> = Vec::with_capacity(recipes.len());

    for (ridx, r) in recipes.iter().enumerate() {
        if r.status != "ready" || dismissed.contains(&r.id) {
            continue;
        }
        if let Some(ref wants) = proj_set {
            if !wants.contains(&r.project.to_ascii_lowercase()) {
                continue;
            }
        }
        if has_query {
            hits.fill(0);
        }
        let t_start = tok_pool.len();
        for kw in &r.keywords {
            push_token_hashes(kw, |h| {
                if has_query {
                    for (qi, &qh) in q_hashes.iter().enumerate() {
                        if qh == h {
                            hits[qi] = 2;
                            break;
                        }
                    }
                }
                tok_pool.push(h);
            });
        }
        for field in [&r.title, &r.title_sk, &r.summary, &r.summary_sk] {
            push_token_hashes(field, |h| {
                if has_query {
                    for (qi, &qh) in q_hashes.iter().enumerate() {
                        if qh == h {
                            if hits[qi] == 0 {
                                hits[qi] = 1;
                            }
                            break;
                        }
                    }
                }
                tok_pool.push(h);
            });
        }
        let sc = if has_query {
            let s: usize = hits.iter().map(|&h| h as usize).sum();
            if s < min_score {
                tok_pool.truncate(t_start);
                continue;
            }
            s
        } else {
            0
        };
        let (tok_start, tok_end) = dedup_sorted_tail_u64(&mut tok_pool, t_start);
        let r_start = ref_pool.len();
        for sr in &r.source_refs {
            let trimmed = sr.trim();
            if !trimmed.is_empty() {
                ref_pool.push(fnv1a_lower_str(trimmed));
            }
        }
        let (ref_start, ref_end) = dedup_sorted_tail_u64(&mut ref_pool, r_start);
        let pt = r.project.trim();
        let (has_proj, proj_hash) = if use_proj && !pt.is_empty() {
            (true, fnv1a_lower_str(pt))
        } else {
            (false, 0)
        };
        let norm2 = (if tok_end > tok_start { 0.60 } else { 0.0 })
            + (if ref_end > ref_start { 0.25 } else { 0.0 })
            + (if has_proj { 0.15 } else { 0.0 });
        cands.push(CandFeat {
            ridx,
            sc,
            tok_start,
            tok_end,
            ref_start,
            ref_end,
            proj_hash,
            has_proj,
            norm2,
        });
    }

    cands.sort_by(|a, b| {
        b.sc.cmp(&a.sc)
            .then_with(|| recipes[b.ridx].novelty.cmp(&recipes[a.ridx].novelty))
            .then_with(|| recipes[a.ridx].id.cmp(&recipes[b.ridx].id))
    });

    PreparedCatalog {
        recipes,
        tok_pool,
        ref_pool,
        cands,
        has_query,
        use_proj,
    }
}

fn has_matching_ref(cat: &PreparedCatalog<'_>, selected: &[usize], cand_idx: usize) -> bool {
    let ci = &cat.cands[cand_idx];
    let ri = &cat.ref_pool[ci.ref_start..ci.ref_end];
    !ri.is_empty()
        && selected.iter().any(|&sidx| {
            let cs = &cat.cands[sidx];
            ri == &cat.ref_pool[cs.ref_start..cs.ref_end]
        })
}

pub fn select_kdpp_from_prepared(cat: &PreparedCatalog<'_>, limit: usize) -> Vec<(usize, usize)> {
    let n = cat.cands.len();
    if limit == 0 || n == 0 {
        return Vec::new();
    }
    let k = limit.min(n);
    let max_score = cat.cands.iter().map(|c| c.sc).max().unwrap_or(0).max(1);

    let mut qs: Vec<f64> = Vec::with_capacity(n);
    let mut d2: Vec<f64> = Vec::with_capacity(n);
    for c in &cat.cands {
        let norm_sc = if cat.has_query {
            (c.sc as f64) / (max_score as f64)
        } else {
            0.0
        };
        let qv = (2.5 * norm_sc + 0.5 * (cat.recipes[c.ridx].novelty as f64) / 10.0).exp();
        qs.push(qv);
        d2.push(qv * qv);
    }

    let c_stride = k.saturating_sub(1);
    let mut c_mat: Vec<f64> = vec![0.0; n * c_stride];
    let mut selected: Vec<usize> = Vec::with_capacity(k);

    for t in 0..k {
        let mut max_d2 = f64::NEG_INFINITY;
        let mut any_non_dup = false;
        if limit <= 3 && t >= 1 {
            for i in 0..n {
                if d2[i] <= 1e-12 {
                    continue;
                }
                if !has_matching_ref(cat, &selected, i) {
                    any_non_dup = true;
                    if d2[i] > max_d2 {
                        max_d2 = d2[i];
                    }
                }
            }
        }
        if !any_non_dup {
            for i in 0..n {
                if d2[i] > 1e-12 && d2[i] > max_d2 {
                    max_d2 = d2[i];
                }
            }
        }
        if max_d2 <= 1e-12 {
            break;
        }
        let thresh = max_d2 - 1e-12;
        let mut best_opt: Option<usize> = None;
        for i in 0..n {
            if d2[i] > 1e-12 && d2[i] >= thresh {
                if any_non_dup && has_matching_ref(cat, &selected, i) {
                    continue;
                }
                best_opt = Some(i);
                break;
            }
        }
        let Some(best) = best_opt else {
            break;
        };

        let norm = d2[best].sqrt();
        selected.push(best);
        d2[best] = -1.0;
        if t + 1 == k {
            break;
        }

        let best_off = best * c_stride;
        let q_best = qs[best];
        let cb = &cat.cands[best];
        let nb2 = cb.norm2;
        let tb = &cat.tok_pool[cb.tok_start..cb.tok_end];
        let rb = &cat.ref_pool[cb.ref_start..cb.ref_end];
        let pb = cb.proj_hash;
        let has_pb = cb.has_proj;

        for i in 0..n {
            if d2[i] < 0.0 {
                continue;
            }
            let ci = &cat.cands[i];
            let ni2 = ci.norm2;
            let sim = if nb2 <= 0.0 || ni2 <= 0.0 {
                0.0
            } else {
                let mut raw = 0.0;
                let ti = &cat.tok_pool[ci.tok_start..ci.tok_end];
                if !tb.is_empty() && !ti.is_empty() {
                    let ov = sorted_overlap_u64(tb, ti);
                    if ov > 0 {
                        raw += 0.60 * (ov as f64) / ((tb.len() as f64) * (ti.len() as f64)).sqrt();
                    }
                }
                let ri = &cat.ref_pool[ci.ref_start..ci.ref_end];
                if !rb.is_empty() && !ri.is_empty() {
                    let ov = sorted_overlap_u64(rb, ri);
                    if ov > 0 {
                        raw += 0.25 * (ov as f64) / ((rb.len() as f64) * (ri.len() as f64)).sqrt();
                    }
                }
                if cat.use_proj && has_pb && ci.has_proj && pb == ci.proj_hash {
                    raw += 0.15;
                }
                (raw / (nb2 * ni2).sqrt()).min(1.0)
            };
            let l_ji = q_best * qs[i] * sim;
            let i_off = i * c_stride;
            let mut dot_c = 0.0;
            for s in 0..t {
                dot_c += c_mat[best_off + s] * c_mat[i_off + s];
            }
            let e_i = (l_ji - dot_c) / norm;
            c_mat[i_off + t] = e_i;
            d2[i] = (d2[i] - e_i * e_i).max(0.0);
        }
    }

    if limit > 3 && selected.len() < k {
        for i in 0..n {
            if d2[i] >= 0.0 {
                selected.push(i);
                d2[i] = -1.0;
                if selected.len() == k {
                    break;
                }
            }
        }
    }

    selected
        .into_iter()
        .map(|i| {
            let c = &cat.cands[i];
            (c.ridx, c.sc)
        })
        .collect()
}

pub fn select_recipes_kdpp(
    recipes: &[Recipe],
    dismissed: &HashSet<String>,
    projects: Option<&[String]>,
    query: Option<&str>,
    min_score: usize,
    limit: usize,
) -> Vec<(Recipe, usize)> {
    if limit == 0 || recipes.is_empty() {
        return Vec::new();
    }
    let cat = prepare_kdpp_catalog(recipes, dismissed, projects, query, min_score);
    select_kdpp_from_prepared(&cat, limit)
        .into_iter()
        .map(|(ridx, sc)| (recipes[ridx].clone(), sc))
        .collect()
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
    Ok(select_recipes_kdpp(
        &all,
        &dismissed,
        projects,
        query,
        min_score,
        limit,
    ))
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

    #[test]
    fn kdpp_dedup_twins_and_project_weight_modes() {
        let mk = |id: &str, proj: &str, kw: &[&str], refs: &[&str], nov: i64| Recipe {
            id: id.into(),
            project: proj.into(),
            title: "Conformal calibration".into(),
            title_sk: String::new(),
            summary: "Empirical shrinkage guard".into(),
            summary_sk: String::new(),
            keywords: kw.iter().map(|s| (*s).to_string()).collect(),
            source_refs: refs.iter().map(|s| (*s).to_string()).collect(),
            novelty: nov,
            spike_30m: "15m check".into(),
            status: "ready".into(),
        };
        let items = vec![
            mk("RCP-A-05", "alpha", &["npmle", "shrinkage", "conformal"], &["REF-094-A", "REF-147"], 4),
            mk("RCP-B-04", "beta", &["npmle", "shrinkage", "conformal"], &["REF-147", "ref-094-a"], 4),
            mk("RCP-A-CLONE", "alpha", &["npmle", "shrinkage", "conformal"], &["REF-094-A", "REF-147"], 4),
            mk("RCP-C-01", "gamma", &["conformal", "mondrian"], &["REF-042", "REF-147"], 6),
            mk("RCP-A-09", "alpha", &["conformal", "kfbd"], &["REF-227", "REF-169"], 4),
        ];
        let dis = HashSet::new();

        let cross = select_recipes_kdpp(&items, &dis, None, Some("npmle shrinkage conformal"), 1, 3);
        let cross_ids: Vec<&str> = cross.iter().map(|(r, _)| r.id.as_str()).collect();
        assert_eq!(cross_ids.len(), 3);
        assert_eq!(cross_ids[0], "RCP-A-05");
        assert!(!cross_ids.contains(&"RCP-B-04"));
        assert!(!cross_ids.contains(&"RCP-A-CLONE"));

        let multi = vec!["alpha".to_string(), "gamma".to_string()];
        let multi_res = select_recipes_kdpp(&items, &dis, Some(&multi), Some("npmle conformal"), 1, 3);
        let multi_ids: Vec<&str> = multi_res.iter().map(|(r, _)| r.id.as_str()).collect();
        assert_eq!(multi_ids, vec!["RCP-A-05", "RCP-C-01", "RCP-A-09"]);

        let single = vec!["alpha".to_string()];
        let single_res = select_recipes_kdpp(&items, &dis, Some(&single), Some("npmle conformal"), 1, 3);
        let single_ids: Vec<&str> = single_res.iter().map(|(r, _)| r.id.as_str()).collect();
        assert_eq!(single_ids, vec!["RCP-A-05", "RCP-A-09"]);

        let single_exp = select_recipes_kdpp(&items, &dis, Some(&single), Some("npmle conformal"), 1, 10);
        let exp_ids: Vec<&str> = single_exp.iter().map(|(r, _)| r.id.as_str()).collect();
        assert_eq!(exp_ids, vec!["RCP-A-05", "RCP-A-09", "RCP-A-CLONE"]);
    }
}
