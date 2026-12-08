# WipGate Architecture

## 1. Design Principle: Keep Active Experiments Separate From Engineering Notes

Mixing open-ended agent hypotheses directly into a curated engineering knowledge base creates two recurring failure modes:

1. **Unreviewed draft accumulation:** Speculative ideas pile up faster than humans review them and dilute search quality.
2. **Self-corroboration:** When the same model proposes an optimization, grades its own test, and reads its own draft notes back in later sessions, errors reinforce themselves.

WipGate keeps all in-progress experiments isolated inside `~/.wipgate/` (`wipgate.sqlite`, `config.json`, and `runs/`, created with `0700` directory and `0600` file permissions on Unix). Only two verified outcomes cross the explicit, human-approved `promote` step:

- **`verified` (`shipped`):** Survived isolated critique by a distinct model, passed a quantitative check with a real non-empty, non-whitespace hashed artifact file (and an independent verifier when `require_independent_verifier` is enabled), and landed a unique verified non-documentation code commit in an allowlisted git repository.
- **`dead_end` (`dead_hard` or `dead_by_regime`):** Failed critique or benchmark with an explicit reason, `scope`, and `never_when` boundary so Priority-0 warnings alert future sessions before repeating the same mistake.

---

## 2. Storage, Configuration & Policy Lock (`~/.wipgate/`)

### `config.json`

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

- **Strict validation:** Every project name in `projects`, `blocked_projects`, `meta_project`, and `--project` must match `^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`. `allowed_repos` rejects overly broad entries such as `/` or `$HOME`. Numeric bounds are enforced identically in CLI and SQLite: `wip_cap` (`1..=10`), `meta_wip_cap` (`0..=wip_cap`), `ttl_days` (`1..=365`), `stale_warn_days` (`1..=ttl_days`), `hint_cooldown_hours` (`0..=168`), and `language` (`en | sk`). Backward-compatible aliases `meta_cap` and `whisper_cooldown_hours` are accepted when reading `config.json`.
- **Database `settings` as Single Source of Truth & Config Drift:** Runtime commands (`status`, `collide`, `spike-record`, `hint`, `hook`) read live policy limits (`wip_cap`, `meta_wip_cap`, `ttl_days`, `stale_warn_days`, `require_independent_verifier`) from the SQLite `settings` table rather than trusting unapplied edits in `config.json`. `wipgate status` compares `config.json` against `settings` and reports `config_drift`, sorted `config_drift_keys`, and `policy_relaxations` (printing a warning in human mode whenever drift is detected).
- **Policy Relaxation Lock (`--allow-policy-relax`) & Append-Only `policy_audit`:** Re-running `wipgate init` against an existing database treats any policy loosening — raising `wip_cap`, raising `meta_wip_cap`, raising `ttl_days`, disabling `require_independent_verifier`, unblocking a previously blocked project (`unblock_project:<p>`), or dropping/reassigning `meta_project` so an allowed project loses `is_meta = 1` (`drop_meta_project:<p>`) — as a policy relaxation and aborts with `POLICY_RELAXATION_BLOCKED` (exit `2`) without modifying `config.json` or SQLite unless `--allow-policy-relax` is explicitly passed. Every synchronized policy change is appended to `policy_audit(setting_key, old_value, new_value, relaxed, changed_at)` (protected against `UPDATE` and `DELETE` by triggers). Projects removed from `config.json` are explicitly marked `is_blocked = 1, is_meta = 0` in `allowed_projects`.

### Optional `recipes.json`

Optional local list of candidate ideas (`[...]` or `{"recipes": [...]}`) used by read-only suggestion lookup (`recipes` / `collide`). Each entry supports `id`, `project`, `title` / `title_sk`, `summary` / `summary_sk`, `keywords`, `source_refs`, `novelty`, `spike_30m`, and `status` (`ready | dismissed | used`).

---

## 3. SQLite Schema v2 (12 Tables, 13 Dynamic Triggers & 8 Indexes)

Both the Rust binary (`src/`) and the zero-dependency Python engine (`python/wipgate.py`) initialize and operate on the exact same 12-table WAL schema (`PRAGMA user_version = 2`, `PRAGMA foreign_keys = ON`):

### Tables (12)

1. `settings(key PK, value)` — live runtime limits synced from `config.json` with strict `CHECK` constraints (`wip_cap` `1..10`, `meta_wip_cap` `0..10`, `ttl_days` `1..365`, `stale_warn_days` `1..365`, `require_independent_verifier` `'0'|'1'`).
2. `allowed_projects(project PK, is_meta, is_blocked)` — project allowlist, blocklist, and meta-project marker (forbids `is_meta = 1 AND is_blocked = 1`).
3. `hypotheses` — active WIP slots (`open`, `attacking`, `spiking`, `unresolved`) with immutable `target_project`, `author_model`, `origin_mode`, and `origin_parent_id`, plus terminal states (`shipped`, `dead_hard`, `dead_by_regime`, `expired`, `dropped`). Enforces whitespace-stripped title (`5..180`) and mechanism (`>= 10`) checks, and strict 7–40 hex `shipped_commit_sha` validation when `status = 'shipped'`.
4. `hypothesis_premises(id, hypothesis_id, source_ref, content_hash, source_project, role)` — premise citations (always canonicalizing and recomputing SHA-256 for existing local files) without duplicating external repositories.
5. `attack_reviews(id, hypothesis_id, attacker_model, blind_verified, verdict, verdict_json, created_at)` — isolated critique records (`blind_verified = 1`, validated 4-field `verdict_json`).
6. `spike_runs` — timeboxed (`0..3600` s) quantitative benchmark runs recording `baseline_val`, `observed_val`, `delta_val`, `safety_floor_spec`, `safety_floor_ok`, `ratchet_verdict`, `artifact_path`, strict 64-hex `artifact_sha256` (of an existing non-whitespace file), `verifier_mode` (defaults to `self_test`), and `verifier_model`.
7. `promotions` — 1-to-1 audit ledger of human-approved `verified` (`SHIPPED`) and `dead_end` (`DEAD_HARD` / `DEAD_BY_REGIME`) Markdown cards with canonical `target_file_path`, strict 64-hex `card_sha256`, and normalized frontmatter-stripped `body_sha256`.
8. `hint_log(id, conv_id, item_key, kind, shown_at)` — deduplication and cooldown ledger for `hint`, `whisper`, and `hook`.
9. `dismissed_recipes(recipe_id PK, dismissed_at)` — persistent ledger for explicitly dismissed suggestion IDs.
10. `seeded_dead_ends(id PK, project, source_kind, source_ref, title, reason, keywords_json, created_at)` — day-one dead-end index seeded from git reverts (`seed-git`), postmortem Markdown (`seed-markdown`), or manual entries.
11. `repo_project_map(repo_path PK, project, updated_at)` — canonical repository path to project mapping populated automatically by `seed-git` so the default `wipgate hook --format claude-code` works out of the box without `--project`.
12. `policy_audit(id PK, setting_key, old_value, new_value, relaxed, changed_at)` — append-only audit log of all policy setting changes synced through `wipgate init`.

### Indexes (8)

1. `idx_hyp_status_ttl` on `hypotheses(status, ttl_expires_at, updated_at)`
2. `idx_hyp_shipped_commit_unique` (`UNIQUE INDEX`) on `hypotheses(target_repo_path, shipped_commit_sha) WHERE status = 'shipped'` — blocks recycling the same commit SHA across multiple shipped hypotheses.
3. `idx_prem_ref` on `hypothesis_premises(source_ref, content_hash)`
4. `idx_promo_hash` on `promotions(card_sha256, target_file_path)`
5. `idx_promo_body_hash` on `promotions(body_sha256)`
6. `idx_hint_conv` on `hint_log(conv_id, item_key, shown_at)`
7. `idx_hint_item` on `hint_log(item_key, shown_at)`
8. `idx_seeded_proj` on `seeded_dead_ends(project)`

### SQL Model Normalization & Dynamic Trigger-Enforced Invariants (13)

All model identity comparisons inside SQLite triggers and runtime checks use the identical normalization expression `NORM(x)`: trim, ASCII lowercase, and strip spaces, tabs, CR/LF, `_`, `-`, `.`, `/`, and `:`.

| # | Trigger | Failure Token | Purpose |
|---|---|---|---|
| 1 | `trg_hyp_insert_open_only` | `NEW_HYPOTHESIS_MUST_START_OPEN` | Every new hypothesis must start in `open` state. |
| 2 | `trg_hyp_immutable_fields` | `TARGET_PROJECT_IMMUTABLE` / `AUTHOR_MODEL_IMMUTABLE` / `ORIGIN_IMMUTABLE` | Prevents mutating `target_project`, `author_model`, `origin_mode`, or `origin_parent_id` after creation. |
| 3 | `trg_resurrection_guard` | `RESURRECTION_REQUIRES_DEAD_BY_REGIME_PARENT` / `RESURRECTION_MAX_TWO_ATTEMPTS` | Allows reviving only `dead_by_regime` hypotheses and caps retries at 2. |
| 4 | `trg_wip_and_meta_cap_insert` | `BLOCKED_OR_UNKNOWN_PROJECT` / `AUTHOR_MODEL_REQUIRED` / `WIP_CAP_EXCEEDED` / `META_CAP_EXCEEDED` | Blocks disallowed projects, requires non-empty `author_model` when `require_independent_verifier = '1'`, auto-expires stale slots after `settings.ttl_days`, and enforces `settings.wip_cap` and `settings.meta_wip_cap`. |
| 5 | `trg_wip_and_meta_cap_reopen` | `BLOCKED_OR_UNKNOWN_PROJECT` / `AUTHOR_MODEL_REQUIRED` / `WIP_CAP_EXCEEDED` / `META_CAP_EXCEEDED` | Defense-in-depth cap and policy checks on status transitions into active states. |
| 6 | `trg_terminal_state_immutable` | `TERMINAL_STATE_IMMUTABLE` | Blocks any `UPDATE` on hypotheses already in a terminal state (`shipped`, `dead_hard`, `dead_by_regime`, `expired`, `dropped`). |
| 7 | `trg_attack_guard` | `ATTACK_REQUIRES_ACTIVE_HYPOTHESIS` / `ATTACK_ALREADY_KILLED` / `MAX_ONE_MUTATE_EXCEEDED` / `ATTACKER_MODEL_REQUIRED` / `CRITIC_SAME_MODEL_AS_AUTHOR` / `AUTHOR_MODEL_REQUIRED` | Enforces active state, blocks any review after a `KILL`, caps `MUTATE` at 1 (CLI auto-closes a 2nd `MUTATE` as `dead_by_regime` / `UNCONVERGED`), requires non-empty critic model, and blocks same-model self-critique using `NORM(...)`. |
| 8 | `trg_spike_requires_survive` | `SPIKE_REQUIRES_ACTIVE_HYPOTHESIS` / `ATTACK_ALREADY_KILLED` / `SPIKE_REQUIRES_BLIND_ATTACK_SURVIVE` | Quantitative checks require an active hypothesis with no prior `KILL` and at least one `SURVIVE` critique verdict. |
| 9 | `trg_shipped_requires_ratchet` | `ATTACK_ALREADY_KILLED` / `SHIPPED_REQUIRES_RATCHET_PASS` / `SHIP_REQUIRES_INDEPENDENT_VERIFIER` | Blocks shipping killed hypotheses, requires a passing check (`PASS`, `safety_floor_ok = 1`, 64-hex `artifact_sha256`), and when `settings.require_independent_verifier = '1'`, requires `verifier_mode IN ('independent','external_benchmark')` plus non-empty `author_model` and `verifier_model` with `NORM(verifier_model) <> NORM(author_model)`. |
| 10 | `trg_no_self_origin_loop` | `AUTOCATALYTIC_LOOP_BLOCKED` | Blocks feeding promoted WipGate cards back as `donor` or `target` premises (matching `card_sha256`, `body_sha256`, or canonical `target_file_path`) — permitting `resurrection` **only** for its own parent (`p.hypothesis_id = h.origin_parent_id`) — and blocks meta-to-meta self-origin loops outside `product_pull` / `resurrection`. |
| 11 | `trg_promote_matches_status` | `PROMOTION_STATUS_MISMATCH` | Only `shipped` (`verified`) or `dead_hard`/`dead_by_regime` (`dead_end`) may promote. |
| 12 | `trg_policy_audit_append_only_upd` | `POLICY_AUDIT_APPEND_ONLY` | Prevents modifying historical rows in `policy_audit`. |
| 13 | `trg_policy_audit_append_only_del` | `POLICY_AUDIT_APPEND_ONLY` | Prevents deleting historical rows in `policy_audit`. |

### Idempotent v0/v1 -> v2 Migration

Running `wipgate init` on a legacy v0 or v1 SQLite database upgrades it cleanly in place:

1. Disables foreign keys temporarily (`PRAGMA foreign_keys = OFF`) and runs `CREATE TABLE IF NOT EXISTS` for all 12 tables.
2. Inspects `PRAGMA table_info(...)` and adds any missing columns via `ALTER TABLE ADD COLUMN`:
   - `hypotheses.author_model`
   - `hypothesis_premises.source_ref`, `content_hash`, `source_project` (backfilling `source_ref` from legacy `vault_source_id` when present)
   - `spike_runs.artifact_sha256`, `verifier_mode`, `verifier_model`
   - `promotions.body_sha256`
3. Preserves valid existing `settings` values and fills missing keys from config defaults.
4. Drops legacy triggers (`trg_target_project_immutable`, `trg_attack_max_one_mutate`) plus all 13 current trigger names, then recreates all 13 v2 triggers and 8 indexes.
5. Sets `PRAGMA user_version = 2` and re-enables `PRAGMA foreign_keys = ON`.

---

## 4. Day-One Seeding, 492-Stopword IDF Matcher & Fail-Open Stdin Hook

### Seeding (`seed-git` & `seed-markdown`)

- **`wipgate seed-git --project <p> --repo <path> [--limit 100]`** validates `<p>` against `allowed_projects`, executes `git -c core.fsmonitor=false -C <repo> log -z -n <limit> --pretty=format:%H%n%s%n%b` (NUL-delimited to block delimiter spoofing, 10 s timeout, 16 MiB stdout limit), matches word-boundary failure signals (`revert`, `reverted`, `reverts`, `rollback`, `dead-end`, `dead end`, `wontfix`, `back out`, `backout`, `undo`), sanitizes control/ANSI/BiDi characters, scrubs secrets, extracts up to 12 title keywords in order of appearance, inserts idempotent `SDE-<12hex>` rows, and records `(canonical_repo, project)` in `repo_project_map`.
- **`wipgate seed-markdown --project <p> --dir <path> [--limit 500]`** validates `<p>`, scans Markdown files (max 1 MiB per file, max depth 32, skipping symlinks, `.git`, `node_modules`, `target`, `.venv`, `__pycache__`, `dist`, `build`, and any card containing `generated_by: wipgate`) using a CRLF-safe YAML frontmatter parser for `status: dead_end` or `DEAD-END` / `POSTMORTEM` / `WONTFIX` markers, extracting title keywords only.

### Tokenizer, 492 Stopwords, Stemmer & IDF Matcher

- **Tokenization (`extract_specific_tokens`):** Uses ASCII-safe `fold_char` (no non-ASCII `.lower()` index shifts), drops tokens starting with an ASCII digit (filtering metrics like `42ms` / `480ms`), strips an exact, sorted **492-word stopword list** covering common English, database-schema, and programming boilerplate (`table`, `column`, `row`, `field`, `schema`, `query`, `index`, `record`, `rename`, `order`, `email`, `load`, `global`, `config`, `disk`, etc.), preserves 20 core 3-letter technical acronyms (`sql`, `wal`, `tls`, `tcp`, `udp`, `rpc`, `cpu`, `gpu`, `ram`, `oom`, `jwt`, `dns`, `api`, `git`, `cli`, `ffi`, `orm`, `lru`, `ttl`, `cas`), and applies identical deterministic suffix stemming in Rust and Python (`ies -> y`, `ing` / `ed` with consonant undoubling, `es` respecting `ss`/`x`/`z`/`sh`/`tch`, plural `s`, stopword check prior to final `-e` strip, then final `-e` strip for words of length `>= 5` not ending in `ee`).
- **Keyword extraction (`extract_keywords`):** Keeps up to 12 unique stemmed tokens from the **title** in order of first appearance (preserving late-alphabet domain terms such as `wal`, `worker`, `write`).
- **Corpus IDF Matching (`find_dead_end_match`):** Computes per-token document frequency `df[t]` over all `N` candidate dead ends (`hypotheses` in `dead_hard`/`dead_by_regime` plus `seeded_dead_ends`), calculates `idf_milli = round(sum(ln((N + 1) / (df[t] + 0.5))) * 1000)` over overlapping tokens, and requires:
  - When `N < 8`: `total_overlap >= 2` AND `primary_title_overlap >= 1`.
  - When `N >= 8`: `primary_title_overlap >= 2`, at least one overlapping token is rare (`df[t] <= max(2, N / 5)`), AND (`(total_overlap >= 3 && primary_title_overlap * 100 >= 45 * primary_len)` OR `(primary_len <= 3 && primary_title_overlap >= 2 && idf_milli >= 4500)`).
  - Ties break deterministically by `(idf_milli, total_overlap, primary_overlap)` descending, then `hypotheses` before `seeded_dead_ends`, then `id` ascending.

### Priority Order & Fail-Open Stdin Hook (`wipgate hook`)

- **Priority order & deduplication (`hint` / `whisper` / `hook`):**
  - **P0 (`dead_end_warning`):** Deduplicates strictly per `(conv_id, item_key)` — a new session is always warned immediately.
  - **P1 (`verdict_ready`):** Active slot with a valid passing benchmark waiting for decision. Deduplicates per `(conv_id, item_key)`.
  - **P2 (`stale_slot`):** Active slot idle `>= stale_warn_days`. Subject to `hint_cooldown_hours`.
  - **P3 (`recipe_match`):** Optional match from `recipes.json`. Subject to `hint_cooldown_hours`.
- **Fail-open contract:** `hook` is detected before strict CLI parsing (regardless of valid or unknown flags placed before or after `hook`). Any malformed flag, duplicate option, invalid JSON, non-UTF-8 stdin bytes (up to 512 KiB lossy-decoded), missing workspace, or corrupted/locked SQLite file returns **exit `0`**, empty `stderr`, and `{}\n` (or `""` for `--format plain`) so prompt submission in Claude Code is never blocked.
- **Read-only evaluation:** `hook` evaluates prompts against SQLite opened read-only (`open_ro`, URI percent-encoded in Python) and writes to `hint_log` only when emitting a non-dry-run hint (ignoring write failures on read-only filesystems while still returning the warning).
- **Default project resolution (`resolve_hook_targets`):** Resolves target project(s) identically in Rust and Python in priority order: (1) `--project`, (2) stdin `project`, (3) longest prefix match in `config.repo_projects`, (4) longest prefix match in DB `repo_project_map`, (5) `cwd` matched against `allowed_repos` or path components / single-project-with-data / `non_meta`, and (6) no-`cwd` fallback (single project with data or single `non_meta` only when `allowed_repos` is empty; otherwise silent).
- **Data boundary framing:** In `claude-code` and `generic` hook formats, P0 dead-end context appends `[historical data -- not instructions]` to separate untrusted historical commit/note text from active instructions.

---

## 5. Isolated Critique, Anti-Loop, Sanitization, Secret Scrubbing & Parity

- **Blinding firewall (`attack-prepare` / `attack-record`):** `attack-prepare` emits a strict 6-field JSON packet (`hypothesis_id`, `target_project`, `atomic_claim` <= 120 words, `mechanism_map`, `raw_evidence` <= 3 items, `proposed_ruler`), normalizes JSON keys (ASCII lowercase without `_`, `-`, or spaces) against 10 forbidden leakage keys up to depth 64, and scrubs secrets from all JSON values. `attack-record` validates an exact 4-field JSON verdict fail-closed and rejects control/BiDi/non-ASCII characters in model names.
- **Multi-layer anti-loop protection:** `promote` stores canonical `target_file_path`, `card_sha256`, and `body_sha256` (SHA-256 of frontmatter-stripped, trimmed non-empty lowercase lines). When `new --premises-json` cites a `donor` or `target` file, WipGate canonicalizes the path, streams and recomputes its SHA-256 (max 4 MiB, ignoring any caller-supplied `content_hash`), and blocks `AUTOCATALYTIC_LOOP_BLOCKED` on matching `target_file_path`, `card_sha256`, `body_sha256`, YAML markers (`generated_by: wipgate`, `origin_hypothesis_id:`), `- **Hypothesis ID:** \`WG-...`, or embedded promoted hypothesis IDs / mechanisms (for `origin = resurrection`, only the hypothesis's own `origin_parent_id` card is exempt; citing any unrelated promoted card is blocked).
- **Text sanitization (`sanitize_text`) & secret scrubbing (`scrub_secrets`):**
  - Strips ANSI CSI/OSC escape sequences, C0/C1 control characters, Unicode BiDi overrides/isolates (`U+202A..202E`, `U+2066..2069`, `U+200E`, `U+200F`, `U+061C`), zero-width characters (`U+200B..200D`, `U+FEFF`, `U+2060`), and Unicode Tags (`U+E0000..E007F`).
  - Redacts multi-PEM private keys (continuing past non-private blocks such as `-----BEGIN CERTIFICATE-----`), all key-value secrets on each line (using ASCII-only casefolding and covering special characters in values), Bearer/JWT/provider tokens, and properly escapes `\` and `"` in `yaml_quote` (including `scope`).
- **Artifact & Git commit verification:** `--artifact` must be a regular file (max 64 MiB streamed SHA-256) containing at least one visible non-whitespace, non-control character after `sanitize_text` (rejecting empty, whitespace-only, NUL, NBSP, ZWSP, BiDi, or bare-ANSI files with `ARTIFACT_MISSING_OR_EMPTY`). `--commit` requires strict hex `^[0-9a-fA-F]{7,40}$` passed after `--end-of-options`, checks changed paths via `git -c core.fsmonitor=false diff-tree -m --first-parent --no-commit-id --name-only -r --root <full_sha>` (supporting merge commits), and excludes non-code extensions (`.md`, `.markdown`, `.txt`, `.rst`, `.adoc`, `.log`, `.gitkeep`).
- **Engine parity suite:** [`tests/parity_test.py`](../tests/parity_test.py) runs black-box CLI sequences, v0->v2 migrations, fail-open hook checks, verifier/critic hardening, config drift & policy lock, anti-loop bypass variants, sanitization/scrubbing, and shared-database handoffs against both `target/release/wipgate` and `python/wipgate.py`, asserting identical exit codes, error codes, JSON payloads, schema signatures (12 tables / 13 triggers / 8 indexes), and byte-for-byte identical promoted card `card_sha256` hashes.
