#!/usr/bin/env python3
"""Reproducible Python v1.3.3 baseline latency benchmark in isolated temp dirs."""
from __future__ import annotations

import json
import os
from pathlib import Path
import shutil
import statistics
import subprocess
import tempfile
import time

INSTALLER_SCRIPTS = Path("/Users/os_hanv/JEV_Suite/jev-suite-installer/scripts")


def measure(cmd: list[str], *, env: dict[str, str], stdin_text: str | None = None, runs: int = 10) -> dict[str, float]:
    times_ms: list[float] = []
    for _ in range(runs):
        t0 = time.perf_counter()
        proc = subprocess.run(cmd, env=env, input=stdin_text, capture_output=True, text=True, check=False)
        dt = (time.perf_counter() - t0) * 1000.0
        if proc.returncode != 0:
            raise RuntimeError(f"Command failed ({proc.returncode}): {' '.join(cmd)}\n{proc.stderr}")
        times_ms.append(dt)
    times_ms.sort()
    p95_idx = min(len(times_ms) - 1, max(0, int(round(0.95 * (len(times_ms) - 1)))))
    return {
        "runs": runs,
        "median_ms": round(statistics.median(times_ms), 2),
        "p95_ms": round(times_ms[p95_idx], 2),
        "min_ms": round(times_ms[0], 2),
        "max_ms": round(times_ms[-1], 2),
    }


def main() -> int:
    with tempfile.TemporaryDirectory(prefix="jev_p0_bench_") as tmp_s:
        tmp = Path(tmp_s)
        repo_copy = tmp / "repo_scripts"
        shutil.copytree(INSTALLER_SCRIPTS, repo_copy)

        pol = tmp / "policy.json"
        pol.write_text(json.dumps({"version": 1, "default_unconfigured_repo": "offline", "network_ceiling": "offline"}), encoding="utf-8")

        env = {
            **os.environ,
            "JEV_ANCHOR_DIR": str(tmp / "anchor"),
            "JEV_MEMORY_DIR": str(tmp / "memory"),
            "JEV_LOCATE_CACHE_DIR": str(tmp / "locate"),
            "JEV_USAGE_LOG": str(tmp / "suite" / "usage.jsonl"),
            "JEV_HOOK_COUNTERS_FILE": str(tmp / "suite" / "hook_counters.json"),
            "JEV_POLICY_FILE": str(pol),
        }

        results: dict[str, object] = {}

        # 1. anchor.py hook (silent PostToolUse - Claude)
        hook_payload = json.dumps({
            "hook_event_name": "PostToolUse",
            "session_id": "bench-sess-1",
            "cwd": str(repo_copy),
            "tool_name": "Read",
            "tool_input": {"file_path": str(repo_copy / "locate.py")},
            "tool_response": "ok",
        })
        results["anchor_hook_silent_claude"] = measure(
            ["python3", str(INSTALLER_SCRIPTS / "anchor.py"), "hook"],
            env=env, stdin_text=hook_payload, runs=10,
        )

        # 2. anchor.py quick-save --compact
        results["anchor_quick_save_compact"] = measure(
            [
                "python3", str(INSTALLER_SCRIPTS / "anchor.py"), "quick-save", "--compact",
                "--repo", str(repo_copy),
                "--goal", "Benchmark quick-save baseline latency",
                "--pin", "locate.py:L1 — baseline pin",
                "--next", "Verify rust port",
            ],
            env=env, runs=10,
        )

        # 3. jev_client.py lint --strict
        qfile = tmp / "questions.json"
        qfile.write_text(json.dumps({
            "questions": {
                "is_valid": {"type": "noul", "instructions": "Does the payload contain a valid token?"}
            }
        }), encoding="utf-8")
        results["jev_lint_strict"] = measure(
            ["python3", str(INSTALLER_SCRIPTS / "jev_client.py"), "lint", "--input", str(qfile), "--strict"],
            env=env, runs=10,
        )

        # 4. memory.py recall on 10, 100, 1000 shards
        mem_dir = tmp / "memory"
        mem_dir.mkdir(parents=True, exist_ok=True)
        # Seed 1 real shard to discover store_dir
        subprocess.run(
            [
                "python3", str(INSTALLER_SCRIPTS / "memory.py"), "remember",
                "--repo", str(repo_copy), "--kind", "HIDDEN_INVARIANT",
                "--statement", "Always release credential lock before retry.",
                "--file", "locate.py", "--no-jev", "--compact",
            ],
            env=env, capture_output=True, check=True,
        )
        store_files = list(mem_dir.rglob("shards.jsonl"))
        assert store_files, "Expected shards.jsonl"
        sfile = store_files[0]
        template = json.loads(sfile.read_text(encoding="utf-8").splitlines()[0])

        for n in (10, 100, 1000):
            rows = []
            for i in range(n):
                obj = dict(template)
                obj["id"] = f"mem_bench_{i:04d}"
                obj["statement"] = f"Invariant {i}: release lock before retry."
                rows.append(json.dumps(obj))
            sfile.write_text("\n".join(rows) + "\n", encoding="utf-8")
            results[f"memory_recall_{n}_shards"] = measure(
                [
                    "python3", str(INSTALLER_SCRIPTS / "memory.py"), "recall",
                    "--repo", str(repo_copy), "--file", "locate.py", "--top", "5",
                ],
                env=env, runs=10,
            )

        # 5. locate.py --no-jev (disk fallback, 5 runs)
        results["locate_no_jev_disk_fallback"] = measure(
            [
                "python3", str(INSTALLER_SCRIPTS / "locate.py"),
                "--repo", str(repo_copy),
                "--goal", "Enforce outbound data policy before HTTP call",
                "--terms", "policy,outbound", "--no-jev",
            ],
            env=env, runs=5,
        )

        print(json.dumps(results, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
PY