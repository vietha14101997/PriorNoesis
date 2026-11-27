#!/usr/bin/env python3
"""Historical Phase 1 Rust Release Benchmark comparing against frozen Python v1.3.3 baseline.

Historical diagnostic preserved for reproducibility alongside `benchmarks/phase1_rust_results.json`.
Superseded for Phase 2A.* milestones (authoritative Phase 2A.6 results live in `benchmarks/phase2a6_results.json`).
"""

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
PY_BASELINE_FILE = ROOT / "benchmarks" / "baseline_python_results.json"
OUT_FILE = ROOT / "benchmarks" / "phase1_rust_results.json"


def run_timed(cmd: list[str], env: dict[str, str], stdin_text: str | None = None, cwd: Path | None = None) -> float:
    t0 = time.perf_counter()
    proc = subprocess.run(
        cmd,
        input=stdin_text,
        text=True,
        capture_output=True,
        env=env,
        cwd=str(cwd) if cwd else None,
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


def main() -> None:
    if not JEV_BIN.is_file():
        raise SystemExit(f"Release binary not found: {JEV_BIN}. Run `cargo build --release -p jev-cli` first.")

    with tempfile.TemporaryDirectory(prefix="jev_rust_bench_") as tmpdir:
        tmp = Path(tmpdir)
        cfg_dir = tmp / "cfg"
        data_dir = tmp / "data"
        cache_dir = tmp / "cache"
        repo = tmp / "repo"
        for d in (cfg_dir, data_dir, cache_dir, repo):
            d.mkdir(parents=True, exist_ok=True)
        subprocess.run(["git", "-C", str(repo), "init", "-b", "main"], check=True, capture_output=True)
        (repo / "app.ts").write_text("export function run(x: number) { return x + 1; }\n", encoding="utf-8")

        env = os.environ.copy()
        env["JEV_CONFIG_DIR"] = str(cfg_dir)
        env["JEV_DATA_DIR"] = str(data_dir)
        env["JEV_CACHE_DIR"] = str(cache_dir)

        results: dict[str, dict[str, float]] = {}

        # 1. Silent hook (Claude PostToolUse, 200 runs)
        hook_samples = []
        for i in range(200):
            payload = json.dumps({
                "hook_event_name": "PostToolUse",
                "session_id": "bench-rust-hook",
                "cwd": str(repo),
                "tool_name": "Read",
                "tool_input": {"file_path": "app.ts", "iter": i},
                "tool_response": {"stdout": "ok"},
            })
            hook_samples.append(run_timed([str(JEV_BIN), "hook"], env, stdin_text=payload))
        results["silent_hook_claude"] = summarize(hook_samples)

        # 2. Anchor quick-save --compact (20 runs)
        qs_samples = [
            run_timed(
                [
                    str(JEV_BIN),
                    "anchor",
                    "quick-save",
                    "--repo",
                    str(repo),
                    "--goal",
                    f"Benchmark quick-save iteration {i}",
                    "--pin",
                    "app.ts:L1 — entry",
                    "--next",
                    "Verify",
                    "--compact",
                ],
                env,
            )
            for i in range(20)
        ]
        results["anchor_quick_save_compact"] = summarize(qs_samples)

        # 3. JEV lint --strict (20 runs)
        lint_payload = json.dumps({"q1": {"type": "noul", "instructions": "Does app.ts return x + 1?"}})
        lint_samples = [
            run_timed([str(JEV_BIN), "lint", "--strict"], env, stdin_text=lint_payload)
            for _ in range(20)
        ]
        results["jev_lint_strict"] = summarize(lint_samples)

        # 4. Memory recall scaling (10 / 100 / 1000 shards)
        for idx, count in enumerate((10, 100, 1000)):
            sub_data = tmp / f"data_{count}"
            sub_data.mkdir(parents=True, exist_ok=True)
            sub_env = env.copy()
            sub_env["JEV_DATA_DIR"] = str(sub_data)
            for m in range(count):
                fpath = repo / f"mod_{m % 20}.ts"
                if not fpath.exists():
                    fpath.write_text("export function run(x: number) { return x + 1; }\n", encoding="utf-8")
                subprocess.run(
                    [
                        str(JEV_BIN),
                        "--offline",
                        "memory",
                        "remember",
                        "--repo",
                        str(repo),
                        "--kind",
                        "HIDDEN_INVARIANT",
                        "--file",
                        fpath.name,
                        "--symbol",
                        "run",
                        "--statement",
                        f"Benchmark invariant #{m} for {fpath.name} must remain pure",
                    ],
                    env=sub_env,
                    capture_output=True,
                    check=True,
                )
            rec_samples = [
                run_timed(
                    [
                        str(JEV_BIN),
                        "--offline",
                        "memory",
                        "recall",
                        "--repo",
                        str(repo),
                        "--file",
                        "mod_0.ts",
                        "--top",
                        "5",
                        "--json",
                    ],
                    sub_env,
                )
                for _ in range(20)
            ]
            results[f"memory_recall_{count}"] = summarize(rec_samples)

        comparison = {}
        if PY_BASELINE_FILE.is_file():
            py_data = json.loads(PY_BASELINE_FILE.read_text(encoding="utf-8"))
            mapping = {
                "silent_hook_claude": "anchor_hook_claude",
                "anchor_quick_save_compact": "anchor_quick_save_compact",
                "jev_lint_strict": "jev_lint_strict",
                "memory_recall_10": "memory_recall_10",
                "memory_recall_100": "memory_recall_100",
                "memory_recall_1000": "memory_recall_1000",
            }
            for rk, pk in mapping.items():
                if rk in results and pk in py_data:
                    py_p95 = py_data[pk]["p95_ms"]
                    ru_p95 = results[rk]["p95_ms"]
                    comparison[rk] = {
                        "python_p95_ms": py_p95,
                        "rust_p95_ms": ru_p95,
                        "speedup_p95_x": round(py_p95 / max(ru_p95, 0.01), 2),
                    }

        out = {
            "binary": str(JEV_BIN),
            "results": results,
            "vs_python_v1_3_3": comparison,
        }
        OUT_FILE.write_text(json.dumps(out, indent=2) + "\n", encoding="utf-8")
        print(json.dumps(out, indent=2))


if __name__ == "__main__":
    main()
