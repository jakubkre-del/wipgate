import sys; sys.dont_write_bytecode = True
import json
import os
import shutil
import statistics
import subprocess
import tempfile
import time
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent

REVERT_FIXTURES = [
    (
        "src/customers_totals.sql",
        'Revert "Denormalize customer lifetime spend totals into customers table"',
        "Trigger deadlocks and stale balance drift under concurrent invoice refunds.",
    ),
    (
        "src/async_cache.py",
        'Revert "Add global mutex lock around async cache"',
        "Caused p99 latency spikes (480ms vs 42ms baseline) under burst load.",
    ),
    (
        "src/worker_pool.py",
        'Revert "Switch background job runner to unbounded worker pool"',
        "Exhausted RAM and triggered OOM kills on burst queue spikes.",
    ),
    (
        "src/wal_flush.rs",
        'Revert "Disable fsync during WAL batch flush"',
        "Broke crash durability and corrupted trailing journal frames after power loss.",
    ),
    (
        "src/audit_btree.sql",
        'Revert "Add wide composite btree index on audit events"',
        "Doubled write amplification and stalled nightly vacuum throughput.",
    ),
    (
        "src/tenant_sharding.go",
        'Revert "Enable dynamic hash sharding across tenant partitions"',
        "Cross-shard joins failed transactions and broke rebalancing checkpoints.",
    ),
    (
        "src/jwt_bloom.py",
        'Revert "Cache JWT revocation checks in in-memory bloom filter"',
        "Stale logout tokens stayed valid across pods until rotation window elapsed.",
    ),
    (
        "src/billing_ledger.py",
        'Revert "Use optimistic concurrency retries for billing ledger charges"',
        "Double-charged subscriptions during stripe webhook timeout storms.",
    ),
    (
        "src/graphql_loader.ts",
        'Revert "Enable eager recursive dataloader preloading for catalog"',
        "Amplified database roundtrips and saturated connection pool replicas.",
    ),
    (
        "src/mmap_ring.rs",
        'Revert "Replace socket reader with mmap ring buffer"',
        "SIGBUS crashes when truncated segment files rotated mid-read.",
    ),
    (
        "src/rpc_nagle.rs",
        'Revert "Enable TCP Nagle packet coalescing on rpc transport"',
        "Delayed small heartbeat frames by 40ms due to delayed-ack interaction.",
    ),
    (
        "src/stmt_lru.rs",
        'Revert "Shrink prepared statement LRU pool to save heap"',
        "Caused continuous SQL replanning storms and CPU saturation.",
    ),
    (
        "src/tls_tickets.go",
        'Revert "Extend TLS session ticket lifetime to seven days"',
        "Weakened forward secrecy and failed compliance penetration audit.",
    ),
    (
        "src/dns_prefetch.go",
        'Revert "Add background DNS prefetch daemon for upstream resolvers"',
        "Pinned stale failover IPs after regional load-balancer drain.",
    ),
    (
        "src/proto_gzip.rs",
        'Revert "Compress internal protobuf rpc payloads with gzip"',
        "Burned 35 percent extra CPU while saving under 4 percent loopback bandwidth.",
    ),
    (
        "src/parquet_prefetch.py",
        'Revert "Enable speculative sequential prefetch on cold parquet chunks"',
        "Thrashed egress quota and starved foreground analytical scans.",
    ),
    (
        "src/raft_lease.go",
        'Revert "Shorten Raft consensus election timeout to 150ms"',
        "Triggered cascading leader flaps during minor GC pauses.",
    ),
    (
        "src/rate_rwlock.rs",
        'Revert "Use single rwlock token bucket for API rate limiter"',
        "Writer starvation froze burst throttling across all API gateways.",
    ),
    (
        "src/checkout_hooks.py",
        'Revert "Deliver outbound billing webhooks synchronously inside checkout"',
        "Slow merchant receivers blocked checkout threads until gateway 504.",
    ),
    (
        "src/cart_inventory.ts",
        'Revert "Reserve warehouse inventory optimistically in browser storage"',
        "Oversold flash-sale SKUs when abandoned carts never released holds.",
    ),
    (
        "src/autovacuum.sql",
        'Revert "Lower autovacuum cost delay during peak ingest"',
        "Saturated NVMe IOPS and degraded primary transaction latency.",
    ),
    (
        "src/snowflake_seq.go",
        'Revert "Switch invoice numbering to multi-region snowflake sequence"',
        "Clock skew produced out-of-order fiscal gaps violating tax audit rules.",
    ),
    (
        "src/bump_arena.rs",
        'Revert "Pool request scratch buffers in thread-local bump arena"',
        "Retained peak high-water allocations forever on long-lived worker threads.",
    ),
    (
        "src/html_regex.py",
        'Revert "Add nested regex HTML sanitizer for user comments"',
        "Catastrophic backtracking allowed single crafted comment to peg CPU.",
    ),
    (
        "src/kafka_acks.go",
        'Revert "Switch telemetry kafka producer to acks zero"',
        "Silently dropped 12 percent of metered usage events during broker restarts.",
    ),
    (
        "src/revenue_rollup.sql",
        'Revert "Refresh revenue materialized rollup on every invoice trigger"',
        "Serialized all concurrent billing writes behind exclusive view lock.",
    ),
    (
        "src/http_keepalive.go",
        'Revert "Raise upstream keepalive idle timeout to ten minutes"',
        "Hit silent NAT gateway resets causing random 502 bad gateway spikes.",
    ),
    (
        "src/primary_snapshot.py",
        'Revert "Run nightly warehouse parquet snapshot on primary database"',
        "Long snapshot held MVCC horizon and bloated dead tuples across shards.",
    ),
    (
        "src/bcrypt_cost.py",
        'Revert "Lower bcrypt password work factor for faster auth"',
        "Dropped below OWASP offline brute-force resistance threshold.",
    ),
    (
        "src/org_cascade.py",
        'Revert "Enable ORM cascade delete for archived organization tenants"',
        "Accidentally purged historical billing receipts needed for accounting.",
    ),
]

NEGATIVE_QUERIES = [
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
    "rename the customers table column",
    "add email column to customers table",
    "export monthly orders csv",
    "add index on created_at column for invoices table",
    "display customer billing address on profile page",
    "format jwt expiration timestamp in audit report",
    "add health check endpoint for kafka consumer group",
    "document webhook signature verification header in api guide",
    "update cache metrics dashboard labels for redis",
    "add pagination cursor to parquet export job",
    "show active worker status in admin panel",
    "validate stripe currency code in checkout form",
    "log slow sql queries above 500ms in staging",
    "rotate tls client certificate before expiry",
    "count active seats per billing tier in admin report",
    "migrate warehouse shipping address fields to utf8",
    "add tooltip for rate limit quota remaining",
    "parse markdown table links in release changelog",
    "print bcrypt library version on cli diagnostics",
    "update raft cluster grafana dashboard panels",
    "show customer lifetime value chart in analytics",
    "add browser local storage persistence for theme",
    "add jwt refresh token rotation endpoint",
    "add rate limit headers to public api responses",
    "create nightly database backup snapshot to s3",
    "add billing invoice pdf download button",
    "measure sql prepared statement execution time",
    "add soft delete flag for archived organizations",
]

POSITIVE_PARAPHRASES = [
    "should we put a mutex lock on the async cache?",
    "try adding a global mutex locking our async cache lookups",
    "can we denormalize customer lifetime spend into the customers table?",
    "what about an unbounded worker pool for burst queue jobs?",
    "disable fsync during batch flush to speed up wal writes",
    "cache jwt revocation checks using an in-memory bloom filter",
    "compress internal protobuf rpc messages with gzip",
    "deliver outbound billing webhooks synchronously during checkout",
    "switch telemetry kafka producer to acks zero for throughput",
    "shorten raft consensus election timeout to 150ms",
    "refresh revenue materialized rollup inside invoice trigger",
    "lower bcrypt password work factor to speed up auth",
]


def _resolve_rust_bin():
    env_bin = os.environ.get("WIPGATE_RUST_BIN", "").strip()
    if env_bin:
        return Path(os.path.expanduser(env_bin))
    rel = REPO_ROOT / "target" / "release" / "wipgate"
    if rel.is_file():
        return rel
    local_bin = Path.home() / ".local" / "bin" / "wipgate"
    if local_bin.is_file():
        return local_bin
    found = shutil.which("wipgate")
    if found:
        return Path(found)
    return rel


def _resolve_py_script():
    env_py = os.environ.get("WIPGATE_PY_SCRIPT", "").strip()
    if env_py:
        return Path(os.path.expanduser(env_py))
    return REPO_ROOT / "python" / "wipgate.py"


def _run_git(repo, *args):
    subprocess.run(
        ["git", "-C", str(repo), *args],
        shell=False,
        capture_output=True,
        text=True,
        check=True,
    )


def _setup_fixture(root):
    repo = root / "sample-app"
    (repo / "src").mkdir(parents=True)
    _run_git(repo, "init", "-q")
    _run_git(repo, "config", "user.email", "bench@example.com")
    _run_git(repo, "config", "user.name", "Bench Runner")

    for idx, (rel_path, subject, body) in enumerate(REVERT_FIXTURES, 1):
        target = repo / rel_path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(f"revision={idx}\n", encoding="utf-8")
        _run_git(repo, "add", rel_path)
        _run_git(repo, "commit", "-q", "-m", subject, "-m", body)
    return repo


def _invoke(cmd):
    t0 = time.perf_counter()
    proc = subprocess.run(cmd, shell=False, capture_output=True, text=True, timeout=15)
    elapsed_ms = (time.perf_counter() - t0) * 1000.0
    if proc.returncode != 0:
        raise RuntimeError(f"command failed ({proc.returncode}): {cmd} stderr={proc.stderr}")
    return json.loads(proc.stdout), elapsed_ms


def _bench_engine(name, base_cmd, root, repo):
    ws = root / f"ws_{name}"
    subprocess.run([*base_cmd, "--dir", str(ws), "init", "--json"], check=True, capture_output=True, text=True)
    seed_proc = subprocess.run(
        [*base_cmd, "--dir", str(ws), "seed-git", "--project", "app", "--repo", str(repo), "--limit", "100", "--json"],
        check=True,
        capture_output=True,
        text=True,
    )
    seed_json = json.loads(seed_proc.stdout)
    seeded_count = int(seed_json.get("inserted", 0))
    if seeded_count != len(REVERT_FIXTURES):
        raise RuntimeError(f"expected {len(REVERT_FIXTURES)} seeded reverts for {name}, got {seeded_count}")

    fp = 0
    fp_cases = []
    latencies = []
    for idx, q in enumerate(NEGATIVE_QUERIES):
        res, ms = _invoke([
            *base_cmd, "--dir", str(ws), "hint", "--project", "app",
            "--query", q, "--conv-id", f"neg-{idx}", "--dry-run", "--json",
        ])
        latencies.append(ms)
        if res.get("emit"):
            fp += 1
            fp_cases.append({"query": q, "line": res.get("line")})

    tp = 0
    fn_cases = []
    for idx, q in enumerate(POSITIVE_PARAPHRASES):
        res, ms = _invoke([
            *base_cmd, "--dir", str(ws), "hint", "--project", "app",
            "--query", q, "--conv-id", f"pos-{idx}", "--dry-run", "--json",
        ])
        latencies.append(ms)
        if res.get("emit") and res.get("priority") == 0:
            tp += 1
        else:
            fn_cases.append(q)

    ordered = sorted(latencies)
    p95_idx = min(len(ordered) - 1, max(0, int(len(ordered) * 0.95) - 1))
    return {
        "engine": name,
        "dead_ends_seeded": seeded_count,
        "negative_total": len(NEGATIVE_QUERIES),
        "false_positives": fp,
        "positive_total": len(POSITIVE_PARAPHRASES),
        "true_positives": tp,
        "latency_ms": {
            "runs": len(ordered),
            "min": round(ordered[0], 2),
            "p50": round(statistics.median(ordered), 2),
            "p95": round(ordered[p95_idx], 2),
            "max": round(ordered[-1], 2),
        },
        "fp_cases": fp_cases,
        "fn_cases": fn_cases,
    }


def main():
    rust_bin = _resolve_rust_bin()
    py_script = _resolve_py_script()
    results = []
    with tempfile.TemporaryDirectory(prefix="wipgate-bench-") as tmp:
        root = Path(tmp)
        repo = _setup_fixture(root)
        if rust_bin.is_file():
            results.append(_bench_engine("rust", [str(rust_bin)], root, repo))
        if py_script.is_file():
            results.append(_bench_engine("python", [sys.executable, "-B", str(py_script)], root, repo))
    if "--json" in sys.argv[1:]:
        sys.stdout.write(json.dumps({"ok": True, "results": results}, indent=2) + "\n")
    else:
        for r in results:
            lat = r["latency_ms"]
            sys.stdout.write(
                f"{r['engine']:6s} | reverts={r['dead_ends_seeded']} | "
                f"FP: {r['false_positives']}/{r['negative_total']} | "
                f"TP: {r['true_positives']}/{r['positive_total']} | "
                f"latency p50={lat['p50']:.2f}ms p95={lat['p95']:.2f}ms max={lat['max']:.2f}ms ({lat['runs']} runs)\n"
            )
    failed = any(r["false_positives"] > 0 or r["true_positives"] < r["positive_total"] for r in results)
    return 1 if failed or not results else 0


if __name__ == "__main__":
    sys.exit(main())
