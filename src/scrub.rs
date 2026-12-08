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

pub fn extract_specific_tokens_ordered(s: &str) -> Vec<String> {
    let mut seen = HashSet::new();
    let mut ordered = Vec::new();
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
            if seen.insert(tok.clone()) {
                ordered.push(tok);
            }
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
            if seen.insert(mid.clone()) {
                ordered.push(mid);
            }
            return;
        }
        let st = strip_final_e(mid);
        if st.len() < 4 || is_stopword(&st) || st.bytes().all(|b| b.is_ascii_digit()) {
            return;
        }
        if seen.insert(st.clone()) {
            ordered.push(st);
        }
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
    ordered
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
}
