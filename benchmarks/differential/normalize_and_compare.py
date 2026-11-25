#!/usr/bin/env python3
"""Differential graph comparator for JEV Suite v2.0 (Track 1: Graphify, Track 2: Ground Truth)."""
from __future__ import annotations

import argparse
from collections import defaultdict
import json
from pathlib import Path
from typing import Any


def normalize_graph(raw: dict[str, Any]) -> dict[str, Any]:
    nodes = raw.get("nodes", [])
    links = raw.get("links") or raw.get("edges") or []
    by_id = {n["id"]: n for n in nodes if isinstance(n, dict) and "id" in n}

    symbols: set[tuple[str, str]] = set()
    comm_groups: dict[str, set[str]] = defaultdict(set)
    for n in nodes:
        if not isinstance(n, dict):
            continue
        sf = str(n.get("source_file") or "").replace("\\", "/").lstrip("./")
        lbl = str(n.get("label") or "").rstrip("()")
        if sf and lbl:
            symbols.add((sf, lbl))
            cid = str(n.get("community") if n.get("community") is not None else "none")
            comm_groups[cid].add(f"{sf}::{lbl}")

    edges_by_rel: dict[str, set[tuple[str, str]]] = defaultdict(set)
    for e in links:
        if not isinstance(e, dict):
            continue
        rel = str(e.get("relation") or "unknown")
        sn = by_id.get(e.get("source"))
        tn = by_id.get(e.get("target"))
        if not sn or not tn:
            continue
        s_key = f"{sn.get('source_file', '')}::{str(sn.get('label', '')).rstrip('()')}"
        t_key = f"{tn.get('source_file', '')}::{str(tn.get('label', '')).rstrip('()')}"
        edges_by_rel[rel].add((s_key, t_key))

    return {"symbols": symbols, "edges_by_rel": edges_by_rel, "comm_groups": comm_groups}


def prf1(pred: set[Any], gold: set[Any]) -> dict[str, float]:
    if not gold and not pred:
        return {"precision": 1.0, "recall": 1.0, "f1": 1.0}
    tp = len(pred & gold)
    p = tp / len(pred) if pred else 0.0
    r = tp / len(gold) if gold else 0.0
    f1 = (2 * p * r / (p + r)) if (p + r) > 0 else 0.0
    return {"precision": round(p, 4), "recall": round(r, 4), "f1": round(f1, 4)}


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--candidate", required=True)
    ap.add_argument("--reference", required=True)
    args = ap.parse_args()

    cand_raw = json.loads(Path(args.candidate).read_text(encoding="utf-8"))
    ref_raw = json.loads(Path(args.reference).read_text(encoding="utf-8"))
    cand = normalize_graph(cand_raw)

    if "symbols" in ref_raw and "edges" in ref_raw and "nodes" not in ref_raw:
        # Ground-truth schema
        gold_syms = {(s["file"], s["name"]) for s in ref_raw["symbols"]}
        gold_edges: dict[str, set[tuple[str, str]]] = defaultdict(set)
        for e in ref_raw["edges"]:
            gold_edges[e["relation"]].add((e["source"], e["target"]))
        report = {
            "mode": "ground_truth",
            "symbols": prf1(cand["symbols"], gold_syms),
            "edges_by_relation": {
                rel: prf1(cand["edges_by_rel"].get(rel, set()), gset)
                for rel, gset in sorted(gold_edges.items())
            },
        }
    else:
        ref = normalize_graph(ref_raw)
        all_rels = sorted(set(cand["edges_by_rel"]) | set(ref["edges_by_rel"]))
        report = {
            "mode": "graph_vs_graph",
            "symbols": prf1(cand["symbols"], ref["symbols"]),
            "edges_by_relation": {
                rel: prf1(cand["edges_by_rel"].get(rel, set()), ref["edges_by_rel"].get(rel, set()))
                for rel in all_rels
            },
        }
    print(json.dumps(report, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
