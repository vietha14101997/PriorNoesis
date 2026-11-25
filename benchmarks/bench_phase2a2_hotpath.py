#!/usr/bin/env python3
"""Phase 2A.2 Hot-Path Performance Benchmark (Silent Hook + TS & Python AST-v2 1,000-shard Recall)."""

from __future__ import annotations

import json
import os
import sqlite3
import statistics
import subprocess
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
JEV_BIN = ROOT / "target" / "release" / "jev"
OUT_FILE = ROOT / "benchmarks" / "phase2a2_hotpath_results.json"


def run_timed(cmd: list[str], env: dict[str, str], stdin_text: str | None = None) -> float:
    t0 = time.perf_counter()
    proc = subprocess.run(
        cmd,
        input=stdin_text,
        text=True,
        capture_output=True,
        env=env,
        check=True,
    )
    _ = proc.stdout
    return (time.perf_counter() - t0) * 1000.0


def summarize(samples: list[float]) -> dict[str, float]:
    s = sorted(samples)
    p95_idx = min(len(s) - 1, max(0, int(len(s) * 0.95) - 1))
    return {
        "runs": len(s),
        "median_ms": round(statistics.median(s), 2),
        "p95_ms": round(s[p95_idx], 2),
        "min_ms": round(s[0], 2),
        "max_ms": round(s[-1], 2),
    }


def git_out(args: list[str]) -> str:
    return subprocess.run(
        ["git", "-C", str(ROOT), *args],
        text=True,
        capture_output=True,
        check=True,
    ).stdout.strip()


def inspect_corpus(db_path: Path, target_file: str) -> dict[str, int]:
    conn = sqlite3.connect(str(db_path))
    try:
        total_shards = conn.execute("SELECT COUNT(*) FROM memory_shards").fetchone()[0]
        active_shards = conn.execute(
            "SELECT COUNT(*) FROM memory_shards WHERE status = 'active'"
        ).fetchone()[0]
        active_anchors = conn.execute(
            """
            SELECT COUNT(*) FROM memory_anchors ma
            JOIN memory_shards ms ON ms.id = ma.shard_id
            WHERE ms.status = 'active'
            """
        ).fetchone()[0]
        ast_v2_anchors = conn.execute(
            """
            SELECT COUNT(*) FROM memory_anchors ma
            JOIN memory_shards ms ON ms.id = ma.shard_id
            WHERE ms.status = 'active' AND ma.fp_v2_ast IS NOT NULL
            """
        ).fetchone()[0]
        target_file_shards = conn.execute(
            """
            SELECT COUNT(DISTINCT ms.id) FROM memory_shards ms
            JOIN memory_anchors ma ON ma.shard_id = ms.id
            WHERE ms.status = 'active' AND ma.file_path = ?
            """,
            (target_file,),
        ).fetchone()[0]
    finally:
        conn.close()
    return {
        "total_shards": int(total_shards),
        "active_shards": int(active_shards),
        "active_anchors": int(active_anchors),
        "ast_v2_anchors": int(ast_v2_anchors),
        "target_file_shards": int(target_file_shards),
    }


def verify_recalled_top_k(cmd: list[str], env: dict[str, str]) -> int:
    proc = subprocess.run(cmd, text=True, capture_output=True, env=env, check=True)
    payload = json.loads(proc.stdout)
    return len(payload.get("shards", []))


def main() -> None:
    if not JEV_BIN.is_file():
        raise SystemExit(f"Release binary not found: {JEV_BIN}. Run `cargo build --release -p jev-cli` first.")

    with tempfile.TemporaryDirectory(prefix="jev_p2a2_bench_") as tmpdir:
        tmp = Path(tmpdir)
        cfg_dir = tmp / "cfg"
        cache_dir = tmp / "cache"
        repo = tmp / "repo"
        for d in (cfg_dir, cache_dir, repo):
            d.mkdir(parents=True, exist_ok=True)
        subprocess.run(["git", "-C", str(repo), "init", "-b", "main"], check=True, capture_output=True)
        (repo / "app.ts").write_text("export function run(x: number) { return x + 1; }\n", encoding="utf-8")
        (repo / "auth.py").write_text("def verify(x: str) -> bool:\n    return bool(x)\n", encoding="utf-8")

        base_env = os.environ.copy()
        base_env["JEV_CONFIG_DIR"] = str(cfg_dir)
        base_env["JEV_CACHE_DIR"] = str(cache_dir)

        results: dict[str, dict[str, float]] = {}

        # 1. Silent hook (Claude PostToolUse on Python file, 200 runs)
        hook_data = tmp / "data_hook"
        hook_data.mkdir(parents=True, exist_ok=True)
        hook_env = base_env.copy()
        hook_env["JEV_DATA_DIR"] = str(hook_data)
        hook_samples = []
        for i in range(200):
            payload = json.dumps({
                "hook_event_name": "PostToolUse",
                "session_id": "bench-p2a2-hook",
                "cwd": str(repo),
                "tool_name": "Read",
                "tool_input": {"file_path": "auth.py", "iter": i},
                "tool_response": {"stdout": "ok"},
            })
            hook_samples.append(run_timed([str(JEV_BIN), "hook"], hook_env, stdin_text=payload))
        results["silent_hook_claude_python"] = {
            **summarize(hook_samples),
            "corpus": {"active_shards": 0},
        }

        # 2. Memory recall 1,000 TS shards
        ts_data = tmp / "data_ts_1000"
        ts_data.mkdir(parents=True, exist_ok=True)
        ts_env = base_env.copy()
        ts_env["JEV_DATA_DIR"] = str(ts_data)
        for m in range(1000):
            fpath = repo / f"mod_{m % 20}.ts"
            if not fpath.exists():
                fpath.write_text("export function run(x: number) { return x + 1; }\n", encoding="utf-8")
            subprocess.run(
                [
                    str(JEV_BIN), "--offline", "memory", "remember",
                    "--repo", str(repo), "--kind", "HIDDEN_INVARIANT",
                    "--file", fpath.name, "--symbol", "run",
                    "--statement", f"TS benchmark invariant #{m} for {fpath.name} must remain pure",
                ],
                env=ts_env, capture_output=True, check=True,
            )
        ts_recall_cmd = [
            str(JEV_BIN), "--offline", "memory", "recall",
            "--repo", str(repo), "--file", "mod_0.ts", "--top", "5", "--json",
        ]
        ts_corpus = inspect_corpus(ts_data / "state.sqlite", "mod_0.ts")
        assert ts_corpus["active_shards"] == 1000, f"expected 1000 active TS shards, got {ts_corpus}"
        assert ts_corpus["target_file_shards"] == 50, f"expected 50 target TS shards, got {ts_corpus}"
        ts_corpus["recalled_top_k"] = verify_recalled_top_k(ts_recall_cmd, ts_env)
        results["memory_recall_1000_ts"] = {
            **summarize([run_timed(ts_recall_cmd, ts_env) for _ in range(20)]),
            "corpus": ts_corpus,
        }

        # 3. Memory recall 1,000 Python AST-v2 shards
        py_data = tmp / "data_py_1000"
        py_data.mkdir(parents=True, exist_ok=True)
        py_env = base_env.copy()
        py_env["JEV_DATA_DIR"] = str(py_data)
        for m in range(1000):
            fpath = repo / f"py_mod_{m % 20}.py"
            if not fpath.exists():
                fpath.write_text("def run(x: int) -> int:\n    return x + 1\n", encoding="utf-8")
            subprocess.run(
                [
                    str(JEV_BIN), "--offline", "memory", "remember",
                    "--repo", str(repo), "--kind", "HIDDEN_INVARIANT",
                    "--file", fpath.name, "--symbol", "run",
                    "--statement", f"Python AST-v2 benchmark invariant #{m} for {fpath.name} must remain pure",
                ],
                env=py_env, capture_output=True, check=True,
            )
        py_recall_cmd = [
            str(JEV_BIN), "--offline", "memory", "recall",
            "--repo", str(repo), "--file", "py_mod_0.py", "--top", "5", "--json",
        ]
        py_corpus = inspect_corpus(py_data / "state.sqlite", "py_mod_0.py")
        assert py_corpus["active_shards"] == 1000, f"expected 1000 active Python shards, got {py_corpus}"
        assert py_corpus["ast_v2_anchors"] == 1000, f"expected 1000 AST-v2 anchors, got {py_corpus}"
        assert py_corpus["target_file_shards"] == 50, f"expected 50 target Python shards, got {py_corpus}"
        py_corpus["recalled_top_k"] = verify_recalled_top_k(py_recall_cmd, py_env)
        results["memory_recall_1000_python_ast_v2"] = {
            **summarize([run_timed(py_recall_cmd, py_env) for _ in range(20)]),
            "corpus": py_corpus,
        }

        out = {
            "phase": "2A.2",
            "git_head_sha": git_out(["rev-parse", "HEAD"]),
            "git_tree_sha": git_out(["rev-parse", "HEAD^{tree}"]),
            "binary": str(JEV_BIN),
            "results": results,
        }
        OUT_FILE.write_text(json.dumps(out, indent=2) + "\n", encoding="utf-8")
        print(json.dumps(out, indent=2))


if __name__ == "__main__":
    main()
