use sha2::{Digest, Sha256};
use std::collections::HashSet;

pub const TECH_ACRONYMS: &[&str] = &[
    "sql", "wal", "tls", "tcp", "udp", "rpc", "cpu", "gpu", "ram", "oom", "jwt", "dns", "api",
    "git", "cli", "ffi", "orm", "lru", "ttl", "cas",
];

pub const STOPWORDS: &[&str] = &[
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
];

pub struct FrontmatterInfo<'a> {
    pub is_dead_end: bool,
    pub is_wipgate_generated: bool,
    pub origin_hypothesis_id: Option<String>,
    pub body: &'a str,
}

pub fn sha256_hex(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    let out = hasher.finalize();
    let mut hex = String::with_capacity(64);
    for b in out {
        use std::fmt::Write;
        let _ = write!(&mut hex, "{b:02x}");
    }
    hex
}

pub fn is_valid_sha256(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

pub fn norm_model(s: &str) -> String {
    s.trim()
        .chars()
        .filter(|c| !matches!(c, '\t' | '\n' | '\r' | ' ' | '_' | '-' | '.' | '/' | ':'))
        .map(|c| c.to_ascii_lowercase())
        .collect()
}

pub fn sanitize_text(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let bytes = input.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == 0x1B {
            if i + 1 < bytes.len() && bytes[i + 1] == b'[' {
                i += 2;
                while i < bytes.len() && (0x30..=0x3F).contains(&bytes[i]) {
                    i += 1;
                }
                while i < bytes.len() && (0x20..=0x2F).contains(&bytes[i]) {
                    i += 1;
                }
                if i < bytes.len() && (0x40..=0x7E).contains(&bytes[i]) {
                    i += 1;
                }
                continue;
            }
            if i + 1 < bytes.len() && bytes[i + 1] == b']' {
                i += 2;
                while i < bytes.len() {
                    if bytes[i] == 0x07 {
                        i += 1;
                        break;
                    }
                    if bytes[i] == 0x1B && i + 1 < bytes.len() && bytes[i + 1] == b'\\' {
                        i += 2;
                        break;
                    }
                    i += 1;
                }
                continue;
            }
            i += 1;
            continue;
        }
        let Some(ch) = input[i..].chars().next() else {
            break;
        };
        i += ch.len_utf8();
        let cp = ch as u32;
        let drop = (cp <= 0x1F && ch != '\n' && ch != '\t')
            || cp == 0x7F
            || (0x80..=0x9F).contains(&cp)
            || (0x202A..=0x202E).contains(&cp)
            || (0x2066..=0x2069).contains(&cp)
            || matches!(
                cp,
                0x200B | 0x200C | 0x200D | 0x200E | 0x200F | 0x061C | 0x2060 | 0xFEFF
            )
            || (0xE0000..=0xE007F).contains(&cp);
        if !drop {
            out.push(ch);
        }
    }
    out
}

pub fn split_frontmatter(text: &str) -> FrontmatterInfo<'_> {
    let trimmed = text.strip_prefix('\u{feff}').unwrap_or(text);
    let rest = match trimmed
        .strip_prefix("---\r\n")
        .or_else(|| trimmed.strip_prefix("---\n"))
    {
        Some(r) => r,
        None => {
            return FrontmatterInfo {
                is_dead_end: false,
                is_wipgate_generated: false,
                origin_hypothesis_id: None,
                body: trimmed,
            };
        }
    };
    let mut offset = 0usize;
    let mut close_start = None;
    let mut after_close = None;
    let bytes = rest.as_bytes();
    while offset < bytes.len() {
        let line_start = offset;
        while offset < bytes.len() && bytes[offset] != b'\n' {
            offset += 1;
        }
        let line_raw = &rest[line_start..offset];
        let line = line_raw.strip_suffix('\r').unwrap_or(line_raw);
        let next_off = if offset < bytes.len() {
            offset + 1
        } else {
            offset
        };
        if line == "---" {
            close_start = Some(line_start);
            after_close = Some(next_off);
            break;
        }
        offset = next_off;
    }
    let (Some(fm_end), Some(body_start)) = (close_start, after_close) else {
        return FrontmatterInfo {
            is_dead_end: false,
            is_wipgate_generated: false,
            origin_hypothesis_id: None,
            body: trimmed,
        };
    };
    let fm = &rest[..fm_end];
    let body = rest[body_start..].trim_start_matches(['\r', '\n']);
    let mut is_dead_end = false;
    let mut is_wipgate_generated = false;
    let mut origin_hypothesis_id = None;
    for line in fm.lines() {
        if let Some((k, v)) = line.split_once(':') {
            let key = k.trim().to_ascii_lowercase();
            let clean = v.trim().trim_matches(|c| c == '"' || c == '\'').trim();
            if key == "status" && clean.eq_ignore_ascii_case("dead_end") {
                is_dead_end = true;
            } else if key == "generated_by" && clean.eq_ignore_ascii_case("wipgate") {
                is_wipgate_generated = true;
            } else if key == "origin_hypothesis_id" && !clean.is_empty() {
                origin_hypothesis_id = Some(clean.to_string());
            }
        }
    }
    FrontmatterInfo {
        is_dead_end,
        is_wipgate_generated,
        origin_hypothesis_id,
        body,
    }
}

pub fn compute_body_sha256(text: &str) -> String {
    let fm = split_frontmatter(text);
    let mut lines = Vec::new();
    for line in fm.body.lines() {
        let t = line.trim();
        if !t.is_empty() {
            lines.push(t.to_ascii_lowercase());
        }
    }
    let normalized = lines.join("\n");
    sha256_hex(normalized.as_bytes())
}

pub fn fold_char(c: char) -> char {
    match c {
        'á' | 'ä' | 'à' | 'â' | 'ã' | 'å' | 'ą' | 'Á' | 'Ä' | 'À' | 'Â' | 'Ã' | 'Å' | 'Ą' => 'a',
        'č' | 'ć' | 'ç' | 'Č' | 'Ć' | 'Ç' => 'c',
        'ď' | 'Ď' => 'd',
        'é' | 'ě' | 'è' | 'ê' | 'ë' | 'ę' | 'É' | 'Ě' | 'È' | 'Ê' | 'Ë' | 'Ę' => 'e',
        'í' | 'ì' | 'î' | 'ï' | 'Í' | 'Ì' | 'Î' | 'Ï' => 'i',
        'ĺ' | 'ľ' | 'ł' | 'Ĺ' | 'Ľ' | 'Ł' => 'l',
        'ň' | 'ń' | 'ñ' | 'Ň' | 'Ń' | 'Ñ' => 'n',
        'ó' | 'ô' | 'ö' | 'ò' | 'õ' | 'ő' | 'Ó' | 'Ô' | 'Ö' | 'Ò' | 'Õ' | 'Ő' => 'o',
        'ŕ' | 'ř' | 'Ŕ' | 'Ř' => 'r',
        'š' | 'ś' | 'Š' | 'Ś' => 's',
        'ť' | 'Ť' => 't',
        'ú' | 'ů' | 'ü' | 'ù' | 'û' | 'ű' | 'Ú' | 'Ů' | 'Ü' | 'Ù' | 'Û' | 'Ű' => 'u',
        'ý' | 'ÿ' | 'Ý' | 'Ÿ' => 'y',
        'ž' | 'ź' | 'ż' | 'Ž' | 'Ź' | 'Ż' => 'z',
        other => other.to_ascii_lowercase(),
    }
}

pub fn fold_str(s: &str) -> String {
    s.chars().map(fold_char).collect()
}

pub fn tokenize(s: &str) -> HashSet<String> {
    let mut out = HashSet::new();
    let mut cur = String::new();
    for ch in s.chars() {
        let fc = fold_char(ch);
        if fc.is_ascii_alphanumeric() {
            cur.push(fc);
        } else if cur.len() >= 2 {
            out.insert(std::mem::take(&mut cur));
        } else {
            cur.clear();
        }
    }
    if cur.len() >= 2 {
        out.insert(cur);
    }
    out
}

fn strip_double_consonant(mut s: String) -> String {
    let bytes = s.as_bytes();
    if bytes.len() >= 4 {
        let last = bytes[bytes.len() - 1];
        let prev = bytes[bytes.len() - 2];
        if last == prev && matches!(last, b'b' | b'd' | b'g' | b'm' | b'n' | b'p' | b'r' | b't') {
            s.pop();
        }
    }
    s
}

fn stem_base(tok: &str) -> String {
    let n = tok.len();
    if n > 5 && tok.ends_with("ies") {
        let mut s = tok[..n - 3].to_string();
        s.push('y');
        return s;
    }
    if n > 6 && tok.ends_with("ing") {
        return strip_double_consonant(tok[..n - 3].to_string());
    }
    if n > 5 && tok.ends_with("ed") {
        return strip_double_consonant(tok[..n - 2].to_string());
    }
    if n > 5 && tok.ends_with("es") {
        let base = &tok[..n - 2];
        if base.ends_with("ss")
            || base.ends_with('x')
            || base.ends_with('z')
            || base.ends_with("sh")
            || base.ends_with("tch")
        {
            return base.to_string();
        }
        return tok[..n - 1].to_string();
    }
    if n > 4
        && tok.ends_with('s')
        && !tok.ends_with("ss")
        && !tok.ends_with("us")
        && !tok.ends_with("is")
    {
        return tok[..n - 1].to_string();
    }
    tok.to_string()
}

fn strip_final_e(s: String) -> String {
    if s.len() >= 5 && s.ends_with('e') && !s.ends_with("ee") {
        s[..s.len() - 1].to_string()
    } else {
        s
    }
}

pub fn stem_token(tok: &str) -> String {
    let mid = stem_base(tok);
    if is_stopword(&mid) {
        return mid;
    }
    strip_final_e(mid)
}

pub fn is_stopword(tok: &str) -> bool {
    STOPWORDS.binary_search(&tok).is_ok()
}

pub fn is_tech_acronym(tok: &str) -> bool {
    TECH_ACRONYMS.contains(&tok)
}

fn stem_specific_ascii(buf: &mut [u8], len: usize) -> Option<usize> {
    if len == 0 || buf[0].is_ascii_digit() {
        return None;
    }
    let raw = std::str::from_utf8(&buf[..len]).ok()?;
    if is_tech_acronym(raw) {
        return Some(len);
    }
    if len < 4 || is_stopword(raw) {
        return None;
    }
    let mid_len = if len > 5 && &buf[len - 3..len] == b"ies" {
        buf[len - 3] = b'y';
        len - 2
    } else if len > 6 && &buf[len - 3..len] == b"ing" {
        let mut l = len - 3;
        if l >= 4
            && buf[l - 1] == buf[l - 2]
            && matches!(buf[l - 1], b'b' | b'd' | b'g' | b'm' | b'n' | b'p' | b'r' | b't')
        {
            l -= 1;
        }
        l
    } else if len > 5 && &buf[len - 2..len] == b"ed" {
        let mut l = len - 2;
        if l >= 4
            && buf[l - 1] == buf[l - 2]
            && matches!(buf[l - 1], b'b' | b'd' | b'g' | b'm' | b'n' | b'p' | b'r' | b't')
        {
            l -= 1;
        }
        l
    } else if len > 5 && &buf[len - 2..len] == b"es" {
        let base = &buf[..len - 2];
        if base.ends_with(b"ss")
            || base.ends_with(b"x")
            || base.ends_with(b"z")
            || base.ends_with(b"sh")
            || base.ends_with(b"tch")
        {
            len - 2
        } else {
            len - 1
        }
    } else if len > 4
        && buf[len - 1] == b's'
        && !buf[..len].ends_with(b"ss")
        && !buf[..len].ends_with(b"us")
        && !buf[..len].ends_with(b"is")
    {
        len - 1
    } else {
        len
    };
    if mid_len != len {
        let mid = std::str::from_utf8(&buf[..mid_len]).ok()?;
        if mid_len == 0 || is_stopword(mid) {
            return None;
        }
        if is_tech_acronym(mid) {
            return Some(mid_len);
        }
    }
    if mid_len >= 5 && buf[mid_len - 1] == b'e' && !buf[..mid_len].ends_with(b"ee") {
        let st_len = mid_len - 1;
        let st = std::str::from_utf8(&buf[..st_len]).ok()?;
        if st_len < 4 || is_stopword(st) {
            return None;
        }
        return Some(st_len);
    }
    if mid_len < 4 {
        return None;
    }
    Some(mid_len)
}

pub fn push_specific_tokens_tf(s: &str, out: &mut Vec<(String, u16)>) -> usize {
    let mut dl = 0usize;
    let mut stack = [0u8; 128];
    let mut slen = 0usize;
    let mut over: Vec<u8> = Vec::new();
    let mut flush = |stack: &mut [u8; 128], slen: &mut usize, over: &mut Vec<u8>| {
        if *slen == 0 && over.is_empty() {
            return;
        }
        if over.is_empty() {
            let l = *slen;
            *slen = 0;
            if let Some(rl) = stem_specific_ascii(stack, l) {
                if let Ok(tok) = std::str::from_utf8(&stack[..rl]) {
                    dl += 1;
                    if let Some((_, c)) = out.iter_mut().find(|(k, _)| k == tok) {
                        *c = c.saturating_add(1);
                    } else {
                        out.push((tok.to_owned(), 1));
                    }
                }
            }
        } else {
            let mut v = std::mem::take(over);
            let l = v.len();
            if let Some(rl) = stem_specific_ascii(&mut v, l) {
                v.truncate(rl);
                if let Ok(tok) = String::from_utf8(v) {
                    dl += 1;
                    if let Some((_, c)) = out.iter_mut().find(|(k, _)| k == &tok) {
                        *c = c.saturating_add(1);
                    } else {
                        out.push((tok, 1));
                    }
                }
            }
        }
    };
    let mut push_fc = |fc: char| {
        if fc.is_ascii_alphanumeric() {
            let b = fc as u8;
            if over.is_empty() && slen < 128 {
                stack[slen] = b;
                slen += 1;
            } else {
                if over.is_empty() {
                    over.extend_from_slice(&stack[..slen]);
                    slen = 0;
                }
                over.push(b);
            }
        } else {
            flush(&mut stack, &mut slen, &mut over);
        }
    };
    if s.is_ascii() {
        for &b in s.as_bytes() {
            push_fc(b.to_ascii_lowercase() as char);
        }
    } else {
        for ch in s.chars() {
            push_fc(fold_char(ch));
        }
    }
    flush(&mut stack, &mut slen, &mut over);
    dl
}

pub fn extract_specific_tokens_tf(s: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut push_tok = |raw: &mut String| {
        if raw.is_empty() {
            return;
        }
        let tok = std::mem::take(raw);
        if tok.as_bytes()[0].is_ascii_digit() {
            return;
        }
        if is_tech_acronym(&tok) {
            out.push(tok);
            return;
        }
        if tok.len() < 4 || is_stopword(&tok) {
            return;
        }
        let mid = stem_base(&tok);
        if mid.is_empty() || mid.as_bytes()[0].is_ascii_digit() || is_stopword(&mid) {
            return;
        }
        if is_tech_acronym(&mid) {
            out.push(mid);
            return;
        }
        let st = strip_final_e(mid);
        if st.len() < 4 || is_stopword(&st) || st.bytes().all(|b| b.is_ascii_digit()) {
            return;
        }
        out.push(st);
    };
    for ch in s.chars() {
        let fc = fold_char(ch);
        if fc.is_ascii_alphanumeric() {
            cur.push(fc);
        } else {
            push_tok(&mut cur);
        }
    }
    push_tok(&mut cur);
    out
}

pub fn extract_specific_tokens_ordered(s: &str) -> Vec<String> {
    let mut seen = HashSet::new();
    let mut ordered = Vec::new();
    for tok in extract_specific_tokens_tf(s) {
        if seen.insert(tok.clone()) {
            ordered.push(tok);
        }
    }
    ordered
}

pub fn extract_compound_tokens(s: &str) -> Vec<String> {
    let mut seen = HashSet::new();
    let mut ordered = Vec::new();
    let mut cur = String::new();
    let mut has_sep = false;
    let mut push_comp = |raw: &mut String, had_sep: &mut bool| {
        if raw.is_empty() {
            *had_sep = false;
            return;
        }
        let tok = std::mem::take(raw);
        let sep = *had_sep;
        *had_sep = false;
        if !sep {
            return;
        }
        let joined: String = tok.chars().filter(|c| *c != '-' && *c != '_').collect();
        if joined.len() < 5 || joined.as_bytes()[0].is_ascii_digit() || is_stopword(&joined) {
            return;
        }
        let st = stem_token(&joined);
        if st.len() >= 5
            && !is_stopword(&st)
            && !st.bytes().all(|b| b.is_ascii_digit())
            && seen.insert(st.clone())
        {
            ordered.push(st);
        }
    };
    for ch in s.chars() {
        let fc = fold_char(ch);
        if fc.is_ascii_alphanumeric() || fc == '-' || fc == '_' {
            if fc == '-' || fc == '_' {
                has_sep = true;
            }
            cur.push(fc);
        } else {
            push_comp(&mut cur, &mut has_sep);
        }
    }
    push_comp(&mut cur, &mut has_sep);
    ordered
}

fn fnv1a_64_feed(mut h: u64, bytes: &[u8]) -> u64 {
    for &b in bytes {
        h ^= b as u64;
        h = h.wrapping_mul(0x0100_0000_01b3);
    }
    h
}

pub fn fnv1a_64_bytes(bytes: &[u8]) -> u64 {
    fnv1a_64_feed(0xcbf2_9ce4_8422_2325u64, bytes)
}

pub fn pack_ngram_hash(bytes: &[u8], n: u8) -> u64 {
    let mut buf = [0u8; 16];
    let len = bytes.len().min(15);
    buf[0] = n;
    buf[1..1 + len].copy_from_slice(&bytes[..len]);
    fnv1a_64_bytes(&buf[..1 + len])
}

#[derive(Clone, Copy)]
pub struct StackNgrams {
    pub hashes: [u64; 64],
    pub len: usize,
    pub sq: u64,
    pub sig: u64,
}

pub fn token_ngrams_stack(tok: &str) -> StackNgrams {
    let mut padded = [0u8; 34];
    padded[0] = b'_';
    let mut plen = 1usize;
    for b in tok.bytes().take(32) {
        padded[plen] = b;
        plen += 1;
    }
    padded[plen] = b'_';
    plen += 1;
    let slice = &padded[..plen];
    let mut hashes = [0u64; 64];
    let mut rlen = 0usize;
    let mut sig = 0u64;
    if plen <= 3 {
        let h = pack_ngram_hash(slice, 3);
        hashes[0] = h;
        sig |= 1u64 << ((h & 63) as u32);
        rlen = 1;
    } else {
        let mut i = 0usize;
        while i + 3 <= plen && rlen < 64 {
            let h = pack_ngram_hash(&slice[i..i + 3], 3);
            hashes[rlen] = h;
            sig |= 1u64 << ((h & 63) as u32);
            rlen += 1;
            i += 1;
        }
        let mut j = 0usize;
        while j + 4 <= plen && rlen < 64 {
            let h = pack_ngram_hash(&slice[j..j + 4], 4);
            hashes[rlen] = h;
            sig |= 1u64 << ((h & 63) as u32);
            rlen += 1;
            j += 1;
        }
    }
    hashes[..rlen].sort_unstable();
    let mut sq = 0u64;
    let mut k = 0usize;
    while k < rlen {
        let h = hashes[k];
        let mut c = 1u64;
        while k + (c as usize) < rlen && hashes[k + (c as usize)] == h {
            c += 1;
        }
        sq += c * c;
        k += c as usize;
    }
    StackNgrams {
        hashes,
        len: rlen,
        sq,
        sig,
    }
}

pub fn ngram_cos_ge_072(a: &StackNgrams, b: &StackNgrams) -> Option<f64> {
    if a.sq == 0
        || b.sq == 0
        || (a.sig & b.sig) == 0
        || a.len * 3 < b.len
        || b.len * 3 < a.len
    {
        return None;
    }
    let ah = &a.hashes[..a.len];
    let bh = &b.hashes[..b.len];
    let mut ai = 0usize;
    let mut bi = 0usize;
    let mut dot = 0u64;
    while ai < ah.len() && bi < bh.len() {
        let x = ah[ai];
        let y = bh[bi];
        if x < y {
            ai += 1;
            while ai < ah.len() && ah[ai] == x {
                ai += 1;
            }
        } else if y < x {
            bi += 1;
            while bi < bh.len() && bh[bi] == y {
                bi += 1;
            }
        } else {
            let mut ac = 1u64;
            ai += 1;
            while ai < ah.len() && ah[ai] == x {
                ac += 1;
                ai += 1;
            }
            let mut bc = 1u64;
            bi += 1;
            while bi < bh.len() && bh[bi] == y {
                bc += 1;
                bi += 1;
            }
            dot += ac * bc;
        }
    }
    if dot == 0 {
        return None;
    }
    let lhs = (dot as u128) * (dot as u128) * 10_000u128;
    let rhs = 5_184u128 * (a.sq as u128) * (b.sq as u128);
    if lhs >= rhs {
        Some((dot as f64) / ((a.sq as f64) * (b.sq as f64)).sqrt())
    } else {
        None
    }
}

fn simhash_add_feat(acc: &mut [i64; 64], prefix: &[u8], data: &[u8], weight: i64) {
    let h = fnv1a_64_feed(fnv1a_64_bytes(prefix), data);
    for (bit, slot) in acc.iter_mut().enumerate() {
        if (h >> bit) & 1 == 1 {
            *slot += weight;
        } else {
            *slot -= weight;
        }
    }
}

pub fn compute_title_simhash(title: &str) -> u64 {
    let mut toks = extract_specific_tokens_ordered(title);
    if toks.is_empty() {
        let mut fallback: Vec<String> = tokenize(title).into_iter().collect();
        fallback.sort();
        toks = fallback;
    }
    if toks.is_empty() {
        return fnv1a_64_bytes(fold_str(title).as_bytes());
    }
    let mut acc = [0i64; 64];
    for t in &toks {
        simhash_add_feat(&mut acc, b"T:", t.as_bytes(), 2);
        let mut padded = Vec::with_capacity(t.len() + 2);
        padded.push(b'_');
        padded.extend_from_slice(t.as_bytes());
        padded.push(b'_');
        for win in padded.windows(4) {
            simhash_add_feat(&mut acc, b"G:", win, 1);
        }
    }
    let mut out = 0u64;
    for (bit, &v) in acc.iter().enumerate() {
        if v > 0 {
            out |= 1u64 << bit;
        }
    }
    out
}

pub fn hamming_distance(a: u64, b: u64) -> u32 {
    (a ^ b).count_ones()
}

const GENERIC_BASENAMES: &[&str] = &[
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
];

pub fn is_generic_basename(name: &str) -> bool {
    let low = name.trim().to_ascii_lowercase();
    GENERIC_BASENAMES.binary_search(&low.as_str()).is_ok()
}

pub fn normalize_repo_rel_path(raw: &str) -> String {
    let replaced = raw.trim().replace('\\', "/");
    let mut parts: Vec<&str> = Vec::new();
    for seg in replaced.split('/') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." {
            parts.pop();
            continue;
        }
        parts.push(seg);
    }
    parts.join("/")
}

pub fn normalize_path_keep_abs(raw: &str) -> (String, bool) {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return (String::new(), false);
    }
    let replaced = trimmed.replace('\\', "/");
    let is_abs = replaced.starts_with('/');
    let rel = normalize_repo_rel_path(&replaced);
    if rel.is_empty() {
        return (String::new(), false);
    }
    if is_abs {
        (format!("/{rel}"), true)
    } else {
        (rel, false)
    }
}

fn is_valid_path_ext(ext: &str) -> bool {
    let bytes = ext.as_bytes();
    (1..=10).contains(&bytes.len())
        && bytes[0].is_ascii_alphabetic()
        && bytes.iter().all(|b| b.is_ascii_alphanumeric())
}

pub fn extract_paths_from_text(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();
    for raw_tok in text.split_whitespace() {
        let tok = raw_tok
            .trim_matches(|c: char| {
                matches!(
                    c,
                    '\'' | '"' | '`' | '(' | ')' | '[' | ']' | '{' | '}' | '<' | '>' | ',' | ';' | ':' | '?' | '!'
                )
            })
            .trim_end_matches('.');
        if tok.is_empty()
            || tok.starts_with("http://")
            || tok.starts_with("https://")
            || tok.contains("://")
        {
            continue;
        }
        if tok.contains('/') || tok.contains('\\') {
            let replaced = tok.replace('\\', "/");
            let segs: Vec<&str> = replaced
                .split('/')
                .filter(|s| !s.is_empty() && *s != ".")
                .collect();
            if segs.len() >= 2 {
                let (norm, _) = normalize_path_keep_abs(tok);
                let low = norm.to_ascii_lowercase();
                if !norm.is_empty() && seen.insert(low) {
                    out.push(norm);
                }
            }
        } else if let Some((base, ext)) = tok.rsplit_once('.') {
            if !base.is_empty()
                && is_valid_path_ext(ext)
                && base.bytes().any(|b| b.is_ascii_alphabetic())
            {
                let norm = normalize_repo_rel_path(tok);
                let low = norm.to_ascii_lowercase();
                if !norm.is_empty() && !is_generic_basename(&low) && seen.insert(low) {
                    out.push(norm);
                }
            }
        }
    }
    out
}

pub fn extract_specific_tokens(s: &str) -> HashSet<String> {
    extract_specific_tokens_ordered(s).into_iter().collect()
}

pub fn extract_keywords(s: &str, max_items: usize) -> Vec<String> {
    extract_specific_tokens_ordered(s)
        .into_iter()
        .take(max_items)
        .collect()
}

fn is_word_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

pub fn has_word_signal(hay_lower: &str, signal: &str) -> bool {
    if signal.is_empty() {
        return false;
    }
    let bytes = hay_lower.as_bytes();
    let mut start = 0usize;
    while let Some(rel) = hay_lower[start..].find(signal) {
        let pos = start + rel;
        let end = pos + signal.len();
        let left_ok = pos == 0 || !is_word_byte(bytes[pos - 1]);
        let right_ok = end == bytes.len() || !is_word_byte(bytes[end]);
        if left_ok && right_ok {
            return true;
        }
        start = pos + 1;
        while start < bytes.len() && !hay_lower.is_char_boundary(start) {
            start += 1;
        }
    }
    false
}

pub fn single_line_trunc(s: &str, max_chars: usize) -> String {
    let clean = sanitize_text(s);
    let collapsed = clean.split_whitespace().collect::<Vec<_>>().join(" ");
    let mut out = String::new();
    for (idx, ch) in collapsed.chars().enumerate() {
        if idx >= max_chars {
            out.push_str("...");
            break;
        }
        out.push(ch);
    }
    out
}

pub fn slugify(s: &str, max_len: usize) -> String {
    let mut out = String::new();
    let mut prev_dash = true;
    for ch in s.chars() {
        let fc = fold_char(ch);
        if fc.is_ascii_alphanumeric() {
            out.push(fc);
            prev_dash = false;
        } else if !prev_dash {
            out.push('-');
            prev_dash = true;
        }
        if out.len() >= max_len {
            break;
        }
    }
    while out.ends_with('-') {
        out.pop();
    }
    if out.is_empty() {
        "card".into()
    } else {
        out
    }
}

fn is_tok_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.' | b'+' | b'/' | b'=')
}

fn redact_pem_blocks(input: &str) -> String {
    let mut s = input.to_string();
    let mut cursor = 0usize;
    while cursor < s.len() {
        let Some(rel_start) = s[cursor..].find("-----BEGIN ") else {
            break;
        };
        let start = cursor + rel_start;
        let after_start = &s[start..];
        let header_end = after_start.find('\n').unwrap_or(after_start.len());
        let header = &after_start[..header_end];
        if let Some(priv_pos) = header.find("PRIVATE KEY-----") {
            if priv_pos <= 48 {
                if let Some(end_rel) = after_start.find("-----END ") {
                    let tail = &after_start[end_rel..];
                    if let Some(end_line_rel) = tail.find("PRIVATE KEY-----") {
                        let stop = start + end_rel + end_line_rel + "PRIVATE KEY-----".len();
                        s.replace_range(start..stop, "[REDACTED]");
                        cursor = start + "[REDACTED]".len();
                        continue;
                    }
                }
            }
        }
        cursor = start + "-----BEGIN ".len();
    }
    s
}

fn redact_prefix(input: &str, prefix: &str, min_tail: usize) -> String {
    let mut out = String::with_capacity(input.len());
    let bytes = input.as_bytes();
    let pbytes = prefix.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        let boundary = i == 0 || !bytes[i - 1].is_ascii_alphanumeric();
        if boundary && bytes[i..].starts_with(pbytes) {
            let mut j = i + pbytes.len();
            while j < bytes.len() && is_tok_char(bytes[j]) {
                j += 1;
            }
            if j - (i + pbytes.len()) >= min_tail {
                out.push_str("[REDACTED]");
                i = j;
                continue;
            }
        }
        if let Some(ch) = input[i..].chars().next() {
            out.push(ch);
            i += ch.len_utf8();
        } else {
            break;
        }
    }
    out
}

fn redact_bearer(input: &str) -> String {
    let low = input.to_ascii_lowercase();
    let mut out = String::with_capacity(input.len());
    let bytes = input.as_bytes();
    let lbytes = low.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        let boundary = i == 0 || !bytes[i - 1].is_ascii_alphanumeric();
        if boundary && lbytes[i..].starts_with(b"bearer ") {
            let mut k = i + 7;
            while k < bytes.len() && bytes[k] == b' ' {
                k += 1;
            }
            let mut j = k;
            while j < bytes.len() && is_tok_char(bytes[j]) {
                j += 1;
            }
            if j - k >= 16 {
                out.push_str("Bearer [REDACTED]");
                i = j;
                continue;
            }
        }
        if let Some(ch) = input[i..].chars().next() {
            out.push(ch);
            i += ch.len_utf8();
        } else {
            break;
        }
    }
    out
}

fn redact_kv_secrets(input: &str) -> String {
    const KEYS: &[&str] = &[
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
    ];
    let mut out = String::with_capacity(input.len());
    for (idx, line) in input.split('\n').enumerate() {
        if idx > 0 {
            out.push('\n');
        }
        let low = line.to_ascii_lowercase();
        let bytes = line.as_bytes();
        let lbytes = low.as_bytes();
        let mut i = 0usize;
        while i < bytes.len() {
            let boundary = i == 0 || !bytes[i - 1].is_ascii_alphanumeric();
            let mut matched = false;
            if boundary {
                for key in KEYS {
                    let kb = key.as_bytes();
                    if lbytes[i..].starts_with(kb) {
                        let mut p = i + kb.len();
                        if p < bytes.len()
                            && i > 0
                            && (bytes[p] == b'"' || bytes[p] == b'\'')
                            && bytes[i - 1] == bytes[p]
                        {
                            p += 1;
                        }
                        while p < bytes.len() && matches!(bytes[p], b' ' | b'\t') {
                            p += 1;
                        }
                        if p < bytes.len() && matches!(bytes[p], b'=' | b':') {
                            p += 1;
                            while p < bytes.len() && matches!(bytes[p], b' ' | b'\t') {
                                p += 1;
                            }
                            let v_start = p;
                            if v_start < bytes.len()
                                && (bytes[v_start] == b'"' || bytes[v_start] == b'\'')
                            {
                                let q = bytes[v_start];
                                let mut j = v_start + 1;
                                while j < bytes.len() {
                                    if bytes[j] == q && bytes[j - 1] != b'\\' {
                                        break;
                                    }
                                    j += 1;
                                }
                                let inner = &line[v_start + 1..j];
                                if inner.len() >= 10 && !inner.contains("[REDACTED]") {
                                    out.push_str(&line[i..=v_start]);
                                    out.push_str("[REDACTED]");
                                    if j < bytes.len() {
                                        out.push(q as char);
                                        i = j + 1;
                                    } else {
                                        i = j;
                                    }
                                    matched = true;
                                    break;
                                }
                            } else {
                                let mut j = v_start;
                                while j < bytes.len()
                                    && !bytes[j].is_ascii_whitespace()
                                    && !matches!(
                                        bytes[j],
                                        b'"' | b'\'' | b',' | b';' | b')' | b']' | b'}'
                                    )
                                {
                                    j += 1;
                                }
                                let val = &line[v_start..j];
                                if val.len() >= 10 && !val.contains("[REDACTED]") {
                                    out.push_str(&line[i..v_start]);
                                    out.push_str("[REDACTED]");
                                    i = j;
                                    matched = true;
                                    break;
                                }
                            }
                        }
                    }
                }
            }
            if matched {
                continue;
            }
            if let Some(ch) = line[i..].chars().next() {
                out.push(ch);
                i += ch.len_utf8();
            } else {
                break;
            }
        }
    }
    out
}

pub fn scrub_secrets(input: &str) -> String {
    let mut s = redact_pem_blocks(input);
    for (prefix, min_len) in [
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
    ] {
        s = redact_prefix(&s, prefix, min_len);
    }
    s = redact_bearer(&s);
    redact_kv_secrets(&s)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stopwords_array_is_strictly_sorted_for_binary_search() {
        assert_eq!(STOPWORDS.len(), 492);
        for pair in STOPWORDS.windows(2) {
            assert!(
                pair[0] < pair[1],
                "unsorted stopwords: {} vs {}",
                pair[0],
                pair[1]
            );
        }
    }

    #[test]
    fn generic_sentences_produce_empty_specific_tokens() {
        assert!(extract_specific_tokens("load the global config from disk").is_empty());
        assert!(extract_specific_tokens("update default config files and run tests").is_empty());
        assert!(extract_specific_tokens("revert failed commit after error check").is_empty());
        assert_eq!(
            extract_specific_tokens("rename the customers table column").len(),
            1
        );
    }

    #[test]
    fn stemmer_normalizes_inflections_and_preserves_tech_acronyms() {
        assert_eq!(stem_token("mutexes"), "mutex");
        assert_eq!(stem_token("locking"), "lock");
        assert_eq!(stem_token("stalls"), "stall");
        assert_eq!(stem_token("deadlocks"), "deadlock");
        assert_eq!(stem_token("retries"), "retry");
        assert_eq!(stem_token("status"), "status");
        assert_eq!(stem_token("cache"), "cach");
        assert_eq!(stem_token("caches"), "cach");
        assert_eq!(stem_token("cached"), "cach");
        assert_eq!(stem_token("caching"), "cach");
        assert_eq!(stem_token("wrapping"), "wrap");
        assert_eq!(stem_token("wrapped"), "wrap");
        assert_eq!(stem_token("denormalized"), "denormaliz");
        let toks = extract_specific_tokens(
            "should we put mutexes locking the async wal cache with oom retries 480ms 1234s?",
        );
        assert!(toks.contains("mutex"));
        assert!(toks.contains("lock"));
        assert!(toks.contains("async"));
        assert!(toks.contains("wal"));
        assert!(toks.contains("oom"));
        assert!(toks.contains("retry"));
        assert!(toks.contains("cach"));
        assert!(!toks.contains("480m"));
        assert!(!toks.contains("1234"));
    }

    #[test]
    fn extract_keywords_preserves_first_occurrence_order() {
        let kws = extract_keywords("worker wal backpressure async mutex", 3);
        assert_eq!(kws, vec!["worker", "wal", "backpressur"]);
    }

    #[test]
    fn scrub_secrets_redacts_tokens_pem_after_cert_and_multiple_kv() {
        let raw = "key=sk-proj-abcdefghijklmno123456 Bearer abcdefghijklmnopqrstuv password=abc password=$!@#*%secret99 token=first_tok_12345 secret=second!Tok$99@ok";
        let clean = scrub_secrets(raw);
        assert!(!clean.contains("sk-proj-"));
        assert!(!clean.contains("secret99"));
        assert!(!clean.contains("first_tok_12345"));
        assert!(!clean.contains("second!Tok$99@ok"));
        assert!(clean.contains("password=abc"));
        assert!(clean.contains("[REDACTED]"));
        assert_eq!(norm_model("Author_Model 1"), norm_model("author-model-1"));
        let pem = "-----BEGIN CERTIFICATE-----\nCERTDATA\n-----END CERTIFICATE-----\n-----BEGIN RSA PRIVATE KEY-----\nabc123\n-----END RSA PRIVATE KEY-----";
        let scrubbed_pem = scrub_secrets(pem);
        assert!(scrubbed_pem.contains("BEGIN CERTIFICATE"));
        assert!(!scrubbed_pem.contains("abc123"));
        assert!(scrubbed_pem.contains("[REDACTED]"));
    }

    #[test]
    fn sanitize_text_strips_ansi_bidi_zw_and_tags() {
        let dirty = "ok\x1b[31mred\x1b[0m\x1b]0;title\x07\u{202e}bidi\u{200b}zw\u{e0041}end\x00";
        assert_eq!(sanitize_text(dirty), "okredbidizwend");
    }

    #[test]
    fn split_frontmatter_handles_crlf_and_wipgate_marker() {
        let doc = "---\r\nstatus: dead_end\r\ngenerated_by: wipgate\r\norigin_hypothesis_id: WG-20260101-001\r\n---\r\n# Heading\r\nBody line\r\n";
        let fm = split_frontmatter(doc);
        assert!(fm.is_dead_end);
        assert!(fm.is_wipgate_generated);
        assert_eq!(
            fm.origin_hypothesis_id.as_deref(),
            Some("WG-20260101-001")
        );
        assert!(fm.body.starts_with("# Heading"));
    }

    #[test]
    fn compound_ngram_simhash_and_path_extraction_work() {
        assert_eq!(
            extract_compound_tokens("add back-pressure and rw_lock"),
            vec!["backpressur", "rwlock"]
        );
        let ga = token_ngrams_stack("backpressure");
        let gb = token_ngrams_stack("backpressur");
        assert!(ngram_cos_ge_072(&ga, &gb).is_some());
        let gf1 = token_ngrams_stack("currency");
        let gf2 = token_ngrams_stack("fsync");
        assert!(ngram_cos_ge_072(&gf1, &gf2).is_none());

        let h1 = compute_title_simhash("Revert \"Add global mutex lock around async cache\"");
        let h2 = compute_title_simhash("Rollback global mutex lock on async cache");
        let h3 = compute_title_simhash("Shorten Raft consensus election timeout to 150ms");
        assert!(hamming_distance(h1, h2) <= 10);
        assert!(hamming_distance(h1, h3) > 10);

        assert_eq!(
            normalize_repo_rel_path("./src//a/../async_cache.py"),
            "src/async_cache.py"
        );
        assert_eq!(
            extract_paths_from_text(
                "edit `src/async_cache.py`, mod.rs, __init__.py, 42.5ms, https://x.dev/a/b.py"
            ),
            vec!["src/async_cache.py"]
        );
        for pair in GENERIC_BASENAMES.windows(2) {
            assert!(pair[0] < pair[1], "unsorted generic basenames");
        }
    }
}
