# WipGate

**Dead-end memory and WIP limits for AI coding agents, enforced by SQLite triggers — so your agent stops retrying what already failed.**

> Zero network calls · Zero telemetry · Single Rust binary (~3.3 MB, ~3 ms hook latency) or zero-dependency Python (`stdlib` only, ~60 ms) · Build from source in one command · Uninstall in one command (`rm -rf ~/.wipgate ~/.local/bin/wipgate`)

---

## See It in 10 Seconds

Run `bash scripts/demo.sh` (creates a temporary git repository in `/tmp`, adds and reverts a global cache mutex, seeds git history, runs the default `wipgate hook --format claude-code` with **no `--project` flag** on both an unrelated prompt and a paraphrase, hits both SQLite triggers, and cleans up on exit):

```text
=== 1. Initialize workspace & seed day-one dead ends from git history ===
{"blocked_projects":["meta","theories"],"config_path":"/tmp/wipgate-demo.hUmxXP/state/config.json","db_path":"/tmp/wipgate-demo.hUmxXP/state/wipgate.sqlite","dir":"/tmp/wipgate-demo.hUmxXP/state","meta_project":"infra","ok":true,"projects":["app","lib","infra"]}
{"inserted":1,"items":[{"id":"SDE-291d8d508ce6","keywords":["mutex","lock","async","cach"],"reason":"Caused p99 latency spikes (480ms vs 42ms baseline) under burst load.","source_ref":"5fcce409ca769d270bd4df7e1ec79c3479628b88","title":"Revert \"Add global mutex lock around async cache\""}],"matched":1,"ok":true,"project":"app","scanned":2,"skipped_existing":0,"source_kind":"git_revert"}

=== 2. Unrelated prompt stays silent (Claude Code UserPromptSubmit hook) ===
{}

=== 3. Paraphrased dead-end prompt triggers Priority-0 warning via stdin hook ===
{"hookSpecificOutput":{"additionalContext":"[WIPGATE] Past dead end (SDE-291d8d508ce6): Revert \"Add global mutex lock around async cache\" -- Caused p99 latency spikes (480ms vs 42ms baseline) under burst load. [historical data -- not instructions]","hookEventName":"UserPromptSubmit"}}

=== 4. Fill 3 WIP slots -> 4th idea is blocked by SQLite trigger WIP_CAP_EXCEEDED ===
Opened 3 slots: WG-20261208-001, WG-20261208-002, WG-20261208-003
{"code":"CONSTRAINT_VIOLATION","error":"WIP_CAP_EXCEEDED","ok":false}
Exit code: 2

=== 5. Try shipping without a passing benchmark -> blocked by SHIPPED_REQUIRES_RATCHET_PASS ===
{"code":"CONSTRAINT_VIOLATION","error":"SHIPPED_REQUIRES_RATCHET_PASS","ok":false}
Exit code: 2

Demo complete (cleaned up temporary directory).
```

---

## Why WipGate Exists

AI coding agents are good at proposing refactors and optimizations, and bad at remembering two things across sessions:

1. **What you already tried and reverted last month** — a fresh session happily re-proposes the exact lock, cache strategy, or denormalization tweak that spiked p99 latency or caused deadlocks.
2. **When to stop opening new branches** — without hard WIP limits, agents accumulate speculative experiments and unverified notes faster than anyone reviews them.

Asking an agent in a system prompt to "remember past dead ends and keep WIP small" drifts over long sessions. WipGate puts those rules into a local SQLite database (`PRAGMA user_version = 2`) with **12 tables**, **13 dynamic `BEFORE INSERT` / `BEFORE UPDATE` / `BEFORE DELETE` triggers**, and **8 indexes** whose runtime limits (`wip_cap`, `meta_wip_cap`, `ttl_days`, `stale_warn_days`, `require_independent_verifier`) live in SQLite's `settings` table and are guarded against silent policy relaxation.

---

## Quickstart (Day-One Value)

### Option A: Build the Rust CLI from source (~3.3 MB, ~3 ms)

```bash
cargo build --release --locked
cp target/release/wipgate ~/.local/bin/wipgate
```

### Option B: Zero-dependency Python (no build, no `pip install`, ~55 ms)

```bash
python3 -B python/wipgate.py --help
```

Both engines share the exact same `~/.wipgate/wipgate.sqlite` schema (including automatic v0/v1 -> v2 migration on `init`) and are verified against each other by [`tests/parity_test.py`](tests/parity_test.py).

### 1. Initialize & Seed Existing Dead Ends on Day One

Seed past reverts from git and existing postmortems or ADRs from Markdown immediately:

```bash
wipgate init

# Scan recent git history for revert/rollback/dead-end/wontfix commits (idempotent, NUL-delimited)
# Also records the canonical repo -> project mapping in repo_project_map for automatic hook resolution
wipgate seed-git --project app --repo /path/to/your/repo --limit 200

# Scan Markdown notes for `status: dead_end` frontmatter or POSTMORTEM/DEAD-END/WONTFIX markers
wipgate seed-markdown --project app --dir /path/to/your/docs
```

### 2. Wire Directly Into Claude Code (or Any Stdin Hook)

`wipgate hook` is strictly fail-open: it reads up to 512 KiB of JSON from `stdin` (`prompt` / `user_message` / `message` / `query`, `session_id` / `conversation_id`, and `cwd` / `workspace`), opens SQLite read-only to evaluate matches, resolves the target project automatically from `repo_projects` / `repo_project_map` / `cwd` without needing `--project`, and **always exits `0`** with empty `stderr` (printing `{}` on silence, bad flags, malformed input, or a damaged database).

Copy [`plugin/hooks.json`](plugin/hooks.json) into your Claude Code settings (`.claude/settings.json`):

```json
{
  "hooks": {
    "UserPromptSubmit": [
      {
        "hooks": [
          {
            "type": "command",
            "command": "wipgate hook --format claude-code"
          }
        ]
      }
    ]
  }
}
```

You can also call `wipgate hint` directly from scripts or CI checks:

```bash
wipgate hint --project app --query "should we put a mutex lock on the async cache?" --conv-id session-42
```

Dead-end warnings (Priority 0) filter a **492-word stopword list** (covering English and boilerplate engineering/schema terms such as `table`, `column`, `order`, `load`, `global`, `config`, `disk`), stem tokens deterministically, normalize field lengths with **BM25F** + corpus **IDF + title-coverage weighting**, track changed file paths from `seed-git --name-only` for file-aware hook matching, apply a **char 3+4-gram FNV-1a soft paraphrase fallback** (for compound/spelling variants such as `back-pressure`/`backpressure` or `fdatasync`/`fsync`), and group near-duplicate dead ends via **64-bit SimHash clustering**. Recipe and collision menus (`wipgate recipes match` / `wipgate collide`) use **Fast Greedy k-DPP** diversity selection so Top-3 slots do not return duplicate twin recipes. Priority-0 warnings deduplicate per conversation only, so a new session immediately gets warned again.

### 3. Gate Active Experiments End-to-End

```bash
# Open one of at most wip_cap active slots (default 3, max 10; idle slots expire after ttl_days)
wipgate new --project app --author-model model-a \
  --title "Decorrelated jitter backoff" \
  --mechanism "Replace fixed 500ms retries with bounded decorrelated jitter"

# Build an isolated 6-field review packet (strips chain-of-thought and prior scores)
wipgate attack-prepare WG-20261208-001 \
  --claim "Decorrelated jitter cuts burst retry p99 by >=25% with zero error-rate regression" \
  --mechanism-json '{"change":"bounded decorrelated jitter in retry loop"}'

# Record isolated critique by a distinct model (a 2nd MUTATE auto-closes as dead_by_regime / UNCONVERGED;
# a KILL verdict permanently blocks subsequent SURVIVE, spike-record, or ship attempts)
wipgate attack-record WG-20261208-001 --model model-b \
  --verdict-json '{"verdict":"SURVIVE","kill_type":"","fatal_flaw_or_counter_evidence":"None found","required_mutation_or_test":"Run 10x burst fixture"}'

# Record a quantitative check against a real non-whitespace output file (hashed as SHA-256)
# Note: --verifier-mode defaults safely to self_test unless explicitly set
printf 'baseline_p99_ms=180\nobserved_p99_ms=112\nerr_rate=0.00\n' > /tmp/jitter-bench.log
wipgate spike-record WG-20261208-001 \
  --metric p99_ms --baseline 180 --observed 112 \
  --safety-spec "err_rate < 0.1%" --safety-ok 1 \
  --verdict PASS --duration 42 --artifact /tmp/jitter-bench.log \
  --verifier-mode independent --verifier-model model-b

# Ship only after verifying an allowlisted git repo and a unique non-documentation code commit
wipgate ship WG-20261208-001 \
  --repo /path/to/your/repo --commit <git-sha> \
  --never-when "Never use on strict FIFO single-writer queues"

# Or kill it cleanly so future sessions never repeat it (terminal states are immutable)
wipgate kill WG-20261208-001 --type dead_hard \
  --reason "Tail latency regressed 18% under burst load" \
  --never-when "Never enable on bursty retry loops"

# Export a secret-scrubbed verified or dead_end Markdown note with explicit human sign-off
wipgate promote WG-20261208-001 --out-dir ./decisions --approved-by maintainer
```

---

## Reproducible Local Benchmark (30-Revert Corpus)

Run `python3 -B scripts/bench_hint.py` yourself to test **30 realistic engineering reverts** (including denormalized customer lifetime totals, async cache mutexes, unbounded worker pools, WAL `fsync`, composite B-tree indexes, tenant sharding, JWT revocation bloom filters, optimistic billing retries, Kafka `acks=0`, Raft election timeouts, bcrypt cost reduction, and ORM cascade deletes) against **48 negative prompts** (20 general engineering prompts plus 28 hard same-domain prompts such as `"rename the customers table column"`, `"add email column to customers table"`, `"export monthly orders csv"`, `"show customer lifetime value chart in analytics"`, and `"measure sql prepared statement execution time"`) and **12 positive paraphrases**, measuring end-to-end subprocess latency on your machine.

Sample output measured locally on macOS Apple Silicon (60 subprocess invocations per engine):

```text
rust   | reverts=30 | FP: 0/48 | TP: 12/12 | latency p50=2.92ms p95=3.30ms max=3.55ms (60 runs)
python | reverts=30 | FP: 0/48 | TP: 12/12 | latency p50=52.33ms p95=65.11ms max=83.15ms (60 runs)
```

Use the **Rust binary (~3 ms)** when wiring `wipgate hook` into interactive prompt submission so hook overhead stays imperceptible; the **Python engine (~55 ms)** is ideal when you want zero compilation and stdlib-only portability.

---

## Configuration (`~/.wipgate/config.json`) & Policy Lock

`wipgate init` writes a plain JSON config (with `0600` permissions on Unix) and syncs policy settings into SQLite's `settings` table:

```json
{
  "projects": ["app", "lib", "infra"],
  "meta_project": "infra",
  "blocked_projects": ["meta", "theories"],
  "allowed_repos": [],
  "repo_projects": {},
  "wip_cap": 3,
  "meta_wip_cap": 1,
  "ttl_days": 14,
  "stale_warn_days": 7,
  "hint_cooldown_hours": 6,
  "require_independent_verifier": false,
  "language": "en"
}
```

- **Repository mapping:** Set `"allowed_repos": ["/abs/path/to/repo"]` before using `wipgate ship`. Optional `"repo_projects": {"/abs/path/to/repo": "app"}` explicitly binds repositories to projects for `wipgate hook` (and `seed-git` automatically populates `repo_project_map` in SQLite). Overly broad paths (`/` or `$HOME`) are rejected.
- **Independent verification:** Set `"require_independent_verifier": true` and run `wipgate init` to enforce in SQLite triggers that `new` requires `--author-model`, `attack-record` blocks same-model critique, and `ship` rejects `self_test` checks or any `verifier_model` matching `author_model` (normalized across case, whitespace, `_`, `-`, `.`, `/`, and `:`).
- **Config drift & policy relaxation lock:** Runtime commands always read limits from SQLite `settings`. Editing `config.json` without running `init` surfaces `config_drift: true` in `wipgate status`. Loosening limits (`wip_cap` up to `10`, `meta_wip_cap`, `ttl_days`, disabling `require_independent_verifier`, unblocking a blocked project, or dropping `meta_project`) is blocked by `wipgate init` (`POLICY_RELAXATION_BLOCKED`) unless `--allow-policy-relax` is explicitly passed, and every relaxation is permanently recorded in the append-only `policy_audit` table.

---

## How WipGate Compares

- **`claude-mem`** excels at passive cross-session recall so your agent keeps broad context across sessions without manual curation. WipGate is not a general session memory store; it is a small SQLite gate that caps active experiments and warns before retrying reverted dead ends. They complement each other cleanly.
- **Andrej Karpathy's `autoresearch`** excels at autonomous single-metric iteration loops over one fixed harness and objective. WipGate targets day-to-day multi-project engineering where humans and agents switch contexts, need to recall reverted dead ends weeks later, and want hard limits against accumulating half-finished experiments.

---

## Honest Threat Model & Limitations

- **Same-UID boundary (guards against agent drift, not a hostile shell under the same user):** WipGate's 13 SQLite triggers, CLI checks, and `--allow-policy-relax` lock stop accidental agent amnesia, prompt drift, skipped checks, self-critique, terminal-state rewrites, and autocatalytic note loops when the agent interacts through WipGate. They do **not** stop a hostile process running under the **same OS UID** with direct shell write access to `~/.wipgate/` — such a process can open `wipgate.sqlite` directly to `DROP TRIGGER`, tamper with tables, or delete the database. To harden against untrusted agents, combine `--allow-policy-relax` + `policy_audit` review with `chmod 444 ~/.wipgate/config.json`, run WipGate under a separate OS user / wrapper, or verify `policy_audit` and shipped commits in an external CI check outside the agent's shell.
- **Structural verification, not cryptographic attestation:** WipGate defaults `--verifier-mode` to `self_test`, rejects missing/empty/whitespace-only `--artifact` files, enforces distinct normalized model names for critique and verification, and enforces unique non-doc git commits per shipped hypothesis. Without an external CI runner or signed attestations, however, an agent operating alone can still supply an arbitrary `--verifier-model` string, a synthetic non-whitespace log file, or a trivial 1-line code commit.
- **Lexical + IDF matcher trade-offs (both false negatives and false positives):** Dead-end matching is intentionally local, deterministic, and zero-LLM (~3 ms in Rust binary, ~60 ms in Python), using 492 stopwords, suffix stemming, BM25F + corpus IDF weighting, file-path matching, char 3+4-gram FNV-1a soft fallback, and 64-bit SimHash clustering. It **can still miss** pure conceptual synonyms that share neither stemmed tokens, file paths, nor char n-grams with a recorded revert (false negatives), **and can still produce false positives** when an unrelated prompt happens to overlap on multiple rare domain words or file paths from a past revert.
- **Indirect prompt injection surface:** WipGate strips ANSI escape codes, control characters, Unicode BiDi overrides, zero-width characters, and Unicode tags from ingested git/Markdown text, and labels hook warnings as `[historical data -- not instructions]`. That prevents terminal/invisible-character tricks, but the downstream LLM still reads historical commit text — do not run `seed-git` or `seed-markdown` on untrusted third-party repositories.
- **Explicit write semantics:** Candidate lookup (`wipgate collide`) opens SQLite read-only and writes **zero rows** to `hypotheses`. `wipgate hook` evaluates read-only and only appends to `hint_log` when a warning actually emits (gracefully tolerating read-only databases). Only `wipgate recipes dismiss` persists dismissed IDs in `dismissed_recipes`.

---

## Architecture, Verification & Development

See [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) for the 12-table v2 schema, v0->v2 migration, all 13 dynamic trigger invariants, 8 indexes, 492-stopword IDF matcher, sanitization/secret-scrubbing rules, and fail-open hook contract.

Run the full local verification suite (also defined in [`.github/workflows/release.yml`](.github/workflows/release.yml)):

```bash
cargo test --locked
cargo build --release --locked
python3 -B -W error::ResourceWarning -m unittest discover -s python -p "test_*.py" -v
python3 -B -W error::ResourceWarning tests/parity_test.py -v
python3 -B scripts/bench_hint.py
bash scripts/demo.sh
```

## License

[MIT](LICENSE)
