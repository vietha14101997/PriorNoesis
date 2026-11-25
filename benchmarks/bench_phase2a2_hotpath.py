#!/usr/bin/env python3
"""Phase 2A.2 Hot-Path Performance Benchmark (Silent Hook + TS & Python AST-v2 1,000-shard Recall)."""

from __future__ import annotations

import json
import os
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
        results["silent_hook_claude_python"] = summarize(hook_samples)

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
        results["memory_recall_1000_ts"] = summarize([
            run_timed(
                [str(JEV_BIN), "--offline", "memory", "recall", "--repo", str(repo), "--file", "mod_0.ts", "--top", "5", "--json"],
                ts_env,
            )
            for _ in range(20)
        ])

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
        results["memory_recall_1000_python_ast_v2"] = summarize([
            run_timed(
                [str(JEV_BIN), "--offline", "memory", "recall", "--repo", str(repo), "--file", "py_mod_0.py", "--top", "5", "--json"],
                py_env,
            )
            for _ in range(20)
        ])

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
