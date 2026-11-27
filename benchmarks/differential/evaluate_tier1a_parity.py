#!/usr/bin/env python3
"""Audited Dual-Track Tier 1A Parity & Community Agreement Evaluator (Phase 2A.6 W4/W7)."""
from __future__ import annotations

import argparse
from collections import Counter, defaultdict
import json
import math
from pathlib import Path
import subprocess
import sys
from typing import Any

HARD_STDOUT_CAP = 4096
MAX_PAGE_LIMIT = 50
MAX_RECORD_BYTES = 1024
MAX_PAGINATION_OFFSET = 2_147_483_647

SYMBOL_THRESHOLD = 0.98
EDGE_THRESHOLD = 0.95
ARI_THRESHOLD = 0.85
PAIRWISE_F1_THRESHOLD = 0.90

CORE_RELATIONS = ("calls", "imports_from", "inherits", "references")
DEFERRED_PHASE3_RELATIONS = {"rationale_for", "indirect_call"}
STRUCTURAL_GRAPHIFY_RELATIONS = {"contains", "method", "defines"}


def _json_bytes(obj: Any) -> int:
    return len(json.dumps(obj, separators=(",", ":")).encode("utf-8"))


def _truncate_str_for_json_budget(text: str, max_json_bytes: int) -> tuple[str, bool]:
    """Truncate text on codepoint boundaries so json.dumps(res) fits within max_json_bytes."""
    if _json_bytes(text) <= max_json_bytes:
        return text, False
    if max_json_bytes < 2:
        return "", bool(text)
    lo, hi = 0, len(text)
    best = ""
    while lo <= hi:
        mid = (lo + hi) // 2
        cand = text[:mid]
        if _json_bytes(cand) <= max_json_bytes:
            best = cand
            lo = mid + 1
        else:
            hi = mid - 1
    return best, True


def truncate_utf8_bytes(text: str, max_bytes: int) -> tuple[str, bool]:
    raw = text.encode("utf-8")
    if len(raw) <= max_bytes:
        return text, False
    cut = max_bytes
    while cut > 0 and (raw[cut] & 0xC0) == 0x80:
        cut -= 1
    return raw[:cut].decode("utf-8", errors="ignore"), True


def emit_bounded(payload: dict[str, Any], cap: int = HARD_STDOUT_CAP) -> None:
    payload = dict(payload)
    payload["host_measured_tokens"] = None
    payload["output_bytes"] = 0
    payload["estimated_tokens_heuristic"] = 0
    payload["truncated"] = False

    def _stamp(d: dict[str, Any]) -> bytes:
        d = dict(d)
        for _ in range(4):
            b = len(json.dumps(d, separators=(",", ":")).encode("utf-8"))
            d["output_bytes"] = b
            d["estimated_tokens_heuristic"] = b // 4
        return json.dumps(d, separators=(",", ":")).encode("utf-8")

    raw = _stamp(payload)
    if len(raw) + 1 <= cap:
        sys.stdout.write(raw.decode("utf-8") + "\n")
        return

    compact: dict[str, Any] = {
        "verdict": payload.get("verdict"),
        "report_status": payload.get("report_status"),
        "mode": payload.get("mode"),
        "corpus": payload.get("corpus"),
        "artifact_path": payload.get("artifact_path"),
        "failed_checks": list(payload.get("failed_checks") or [])[:5],
        "truncated": True,
        "host_measured_tokens": None,
        "output_bytes": 0,
        "estimated_tokens_heuristic": 0,
    }
    if "error_type" in payload:
        compact["error_type"] = payload.get("error_type")
    if "error" in payload:
        compact["error"] = payload.get("error")

    raw_c = _stamp(compact)
    if len(raw_c) + 1 > cap:
        for k in ("error", "artifact_path", "corpus", "error_type", "mode", "report_status", "verdict"):
            if k in compact and isinstance(compact[k], str) and len(_stamp(compact)) + 1 > cap:
                compact[k], _ = _truncate_str_for_json_budget(compact[k], 160)
        while compact.get("failed_checks") and len(_stamp(compact)) + 1 > cap:
            compact["failed_checks"].pop()
        if compact.get("failed_checks"):
            compact["failed_checks"] = [
                _truncate_str_for_json_budget(str(x), 120)[0] for x in compact["failed_checks"]
            ]
        raw_c = _stamp(compact)
        if len(raw_c) + 1 > cap:
            for k in ("artifact_path", "failed_checks", "error", "corpus", "error_type"):
                if k in compact and len(_stamp(compact)) + 1 > cap:
                    compact.pop(k, None)
            raw_c = _stamp(compact)
        if len(raw_c) + 1 > cap:
            minimal = {
                "verdict": str(payload.get("verdict") or "ERROR")[:32],
                "mode": str(payload.get("mode") or "unknown")[:32],
                "truncated": True,
                "host_measured_tokens": None,
                "output_bytes": 0,
                "estimated_tokens_heuristic": 0,
            }
            raw_c = _stamp(minimal)

    sys.stdout.write(raw_c.decode("utf-8") + "\n")


def compute_prf1_multiset(pred: Counter[Any], gold: Counter[Any]) -> dict[str, Any]:
    pred_n = sum(pred.values())
    gold_n = sum(gold.values())
    tp = sum((pred & gold).values())
    missing = sum((gold - pred).values())
    extra = sum((pred - gold).values())
    if gold_n == 0 and pred_n == 0:
        return {
            "gold": 0,
            "pred": 0,
            "tp": 0,
            "missing": 0,
            "extra": 0,
            "precision": None,
            "recall": None,
            "f1": None,
            "status": "NA_ZERO_DENOM",
        }
    if gold_n == 0 and pred_n > 0:
        return {
            "gold": 0,
            "pred": pred_n,
            "tp": 0,
            "missing": 0,
            "extra": extra,
            "precision": 0.0,
            "recall": None,
            "f1": 0.0,
            "status": "FAIL_SPURIOUS_EDGES",
        }
    p = tp / pred_n if pred_n else 0.0
    r = tp / gold_n
    f1 = (2.0 * p * r / (p + r)) if (p + r) > 0.0 else 0.0
    return {
        "gold": gold_n,
        "pred": pred_n,
        "tp": tp,
        "missing": missing,
        "extra": extra,
        "precision": round(p, 4),
        "recall": round(r, 4),
        "f1": round(f1, 4),
        "status": "COMPUTED",
    }


def compute_community_agreement(
    cand_comm: dict[str, str],
    ref_comm: dict[str, str],
    total_ref_symbols: int,
) -> dict[str, Any]:
    matched = sorted(set(cand_comm) & set(ref_comm))
    n = len(matched)
    cov = round(n / total_ref_symbols, 4) if total_ref_symbols > 0 else None
    if n < 2:
        return {
            "matched_symbol_count": n,
            "total_ref_symbols": total_ref_symbols,
            "matched_symbol_coverage": cov,
            "pairwise_precision": None,
            "pairwise_recall": None,
            "pairwise_f1": None,
            "ari": None,
            "status": "NA_LT2",
        }

    p_cand = 0
    p_ref = 0
    tp_pairs = 0
    contingency: dict[tuple[str, str], int] = defaultdict(int)
    a_counts: dict[str, int] = defaultdict(int)
    b_counts: dict[str, int] = defaultdict(int)

    for i in range(n):
        ki = matched[i]
        ci = cand_comm[ki]
        ri = ref_comm[ki]
        contingency[(ci, ri)] += 1
        a_counts[ci] += 1
        b_counts[ri] += 1
        for j in range(i + 1, n):
            kj = matched[j]
            same_c = ci == cand_comm[kj]
            same_r = ri == ref_comm[kj]
            if same_c:
                p_cand += 1
            if same_r:
                p_ref += 1
            if same_c and same_r:
                tp_pairs += 1

    if p_cand == 0 and p_ref == 0:
        pw_p = pw_r = pw_f1 = 1.0
    elif p_cand == 0 or p_ref == 0:
        pw_p = 1.0 if p_cand == 0 and p_ref == 0 else 0.0
        pw_r = 0.0 if p_ref > 0 else None
        pw_f1 = 0.0
    else:
        pw_p = tp_pairs / p_cand
        pw_r = tp_pairs / p_ref
        pw_f1 = (2.0 * pw_p * pw_r / (pw_p + pw_r)) if (pw_p + pw_r) > 0 else 0.0

    comb_n = math.comb(n, 2)
    sum_nij = sum(math.comb(c, 2) for c in contingency.values())
    sum_ai = sum(math.comb(c, 2) for c in a_counts.values())
    sum_bj = sum(math.comb(c, 2) for c in b_counts.values())
    expected = (sum_ai * sum_bj) / comb_n
    max_idx = 0.5 * (sum_ai + sum_bj)
    denom = max_idx - expected
    if denom == 0.0:
        ari = 1.0 if len(a_counts) == len(b_counts) else 0.0
    else:
        ari = (sum_nij - expected) / denom

    return {
        "matched_symbol_count": n,
        "total_ref_symbols": total_ref_symbols,
        "matched_symbol_coverage": cov,
        "pairwise_precision": round(pw_p, 4) if pw_p is not None else None,
        "pairwise_recall": round(pw_r, 4) if pw_r is not None else None,
        "pairwise_f1": round(pw_f1, 4),
        "ari": round(ari, 4),
        "status": "COMPUTED",
    }


def _norm_path(p: str) -> str:
    return p.replace("\\", "/").lstrip("./")


def _lang_from_path(p: str) -> str:
    lp = p.lower()
    if lp.endswith((".py", ".pyi")):
        return "python"
    if lp.endswith((".ts", ".tsx", ".mts", ".cts", ".d.ts", ".d.mts", ".d.cts")):
        return "typescript"
    if lp.endswith((".js", ".jsx", ".mjs", ".cjs")):
        return "javascript"
    if lp.endswith(".rs"):
        return "rust"
    return "unknown"


def _cand_symbol_identity(n: dict[str, Any], preserve_sig_hash: bool) -> str:
    lbl = str(n.get("label") or "").rstrip("()")
    if preserve_sig_hash:
        sh = str(n.get("sig_hash") or "").strip()
        if sh and f"#{sh}" not in lbl:
            return f"{lbl}#{sh}"
    return lbl


def _parse_line_num(val: Any) -> int | None:
    if isinstance(val, int) and val > 0:
        return val
    if isinstance(val, str):
        s = val.strip()
        if s.startswith("L") and s[1:].isdigit():
            n = int(s[1:])
            return n if n > 0 else None
        if s.isdigit():
            n = int(s)
            return n if n > 0 else None
    return None


def _fmt_line_evidence(sf: str, line: int | None) -> str:
    return f"{sf}:L{line}" if line and line > 0 else sf


def normalize_candidate(cand_raw: dict[str, Any], preserve_sig_hash: bool = True) -> dict[str, Any]:
    nodes = cand_raw.get("nodes", [])
    links = cand_raw.get("links") or cand_raw.get("edges") or []
    by_id = {n["id"]: n for n in nodes if isinstance(n, dict) and "id" in n}

    syms: Counter[tuple[str, str]] = Counter()
    syms_by_lang: dict[str, Counter[tuple[str, str]]] = defaultdict(Counter)
    comm_by_sym: dict[str, str] = {}
    sym_lines: dict[tuple[str, str], int] = {}
    for n in nodes:
        if not isinstance(n, dict):
            continue
        sf = _norm_path(str(n.get("source_file") or ""))
        lbl = _cand_symbol_identity(n, preserve_sig_hash)
        lang = str(n.get("language") or _lang_from_path(sf))
        is_mod = bool(n.get("is_module", False)) or lbl == "<module>"
        if sf and lbl and not is_mod:
            syms[(sf, lbl)] += 1
            syms_by_lang[lang][(sf, lbl)] += 1
            ln = _parse_line_num(n.get("start_line") or n.get("line") or n.get("source_location"))
            if ln is not None:
                sym_lines.setdefault((sf, lbl), ln)
            if n.get("community") is not None:
                comm_by_sym[f"{sf}::{lbl}"] = str(n["community"])

    edges_all: dict[str, Counter[tuple[str, str]]] = defaultdict(Counter)
    edges_cross: dict[str, Counter[tuple[str, str]]] = defaultdict(Counter)
    edges_by_lang_all: dict[tuple[str, str], Counter[tuple[str, str]]] = defaultdict(Counter)
    edges_by_lang_cross: dict[tuple[str, str], Counter[tuple[str, str]]] = defaultdict(Counter)
    edge_lines: dict[tuple[str, tuple[str, str]], int] = {}

    for e in links:
        if not isinstance(e, dict):
            continue
        rel = str(e.get("relation") or "unknown")
        sn = by_id.get(e.get("source"))
        tn = by_id.get(e.get("target"))
        if not sn or not tn:
            continue
        sf = _norm_path(str(sn.get("source_file") or ""))
        tf = _norm_path(str(tn.get("source_file") or ""))
        slbl = "<module>" if sn.get("is_module") else _cand_symbol_identity(sn, preserve_sig_hash)
        tlbl = "<module>" if tn.get("is_module") else _cand_symbol_identity(tn, preserve_sig_hash)
        pair = (f"{sf}::{slbl}", f"{tf}::{tlbl}")
        lang = str(e.get("language") or sn.get("language") or _lang_from_path(sf))
        is_cross = bool(e.get("cross_file", sf != tf))
        edges_all[rel][pair] += 1
        edges_by_lang_all[(lang, rel)][pair] += 1
        ln = _parse_line_num(e.get("site_line") or e.get("line") or e.get("source_location"))
        if ln is not None:
            edge_lines.setdefault((rel, pair), ln)
        if is_cross:
            edges_cross[rel][pair] += 1
            edges_by_lang_cross[(lang, rel)][pair] += 1

    return {
        "symbols": syms,
        "symbols_by_lang": syms_by_lang,
        "comm_by_sym": comm_by_sym,
        "edges_all": edges_all,
        "edges_cross": edges_cross,
        "edges_by_lang_all": edges_by_lang_all,
        "edges_by_lang_cross": edges_by_lang_cross,
        "sym_lines": sym_lines,
        "edge_lines": edge_lines,
    }


def evaluate_track2(
    cand_raw: dict[str, Any],
    ref_raw: dict[str, Any],
    corpus: str,
) -> dict[str, Any]:
    ref_has_sig = any("#" in s.get("name", "") for s in ref_raw.get("symbols", []))
    cand = normalize_candidate(cand_raw, preserve_sig_hash=True)

    gold_syms: Counter[tuple[str, str]] = Counter()
    gold_syms_by_lang: dict[str, Counter[tuple[str, str]]] = defaultdict(Counter)
    gold_comm: dict[str, str] = {}
    for s in ref_raw.get("symbols", []):
        sf = _norm_path(s["file"])
        nm = s["name"]
        lang = s.get("language") or ref_raw.get("language") or _lang_from_path(sf)
        gold_syms[(sf, nm)] += 1
        gold_syms_by_lang[lang][(sf, nm)] += 1
        if s.get("community") is not None:
            gold_comm[f"{sf}::{nm}"] = str(s["community"])
    _ = ref_has_sig

    gold_edges_all: dict[str, Counter[tuple[str, str]]] = defaultdict(Counter)
    gold_edges_cross: dict[str, Counter[tuple[str, str]]] = defaultdict(Counter)
    gold_by_lang_cross: dict[tuple[str, str], Counter[tuple[str, str]]] = defaultdict(Counter)

    for e in ref_raw.get("edges", []):
        rel = e["relation"]
        pair = (e["source"], e["target"])
        sf = pair[0].split("::", 1)[0]
        tf = pair[1].split("::", 1)[0]
        lang = e.get("language") or ref_raw.get("language") or _lang_from_path(sf)
        is_cross = bool(e.get("cross_file", sf != tf))
        gold_edges_all[rel][pair] += 1
        if is_cross:
            gold_edges_cross[rel][pair] += 1
            gold_by_lang_cross[(lang, rel)][pair] += 1

    overall_syms = compute_prf1_multiset(cand["symbols"], gold_syms)
    all_langs = sorted(set(cand["symbols_by_lang"]) | set(gold_syms_by_lang))
    per_lang_syms = {
        lang: compute_prf1_multiset(
            cand["symbols_by_lang"].get(lang, Counter()),
            gold_syms_by_lang.get(lang, Counter()),
        )
        for lang in all_langs
    }

    annotated_rels = set(ref_raw.get("annotated_relations") or gold_edges_all.keys())
    all_rels = sorted(set(CORE_RELATIONS) | set(cand["edges_all"]) | set(gold_edges_all))
    per_rel_all = {
        rel: compute_prf1_multiset(cand["edges_all"].get(rel, Counter()), gold_edges_all.get(rel, Counter()))
        for rel in all_rels
    }
    per_rel_cross = {
        rel: compute_prf1_multiset(cand["edges_cross"].get(rel, Counter()), gold_edges_cross.get(rel, Counter()))
        for rel in all_rels
    }

    per_lang_rel_cross: dict[str, dict[str, Any]] = {}
    for lang in all_langs:
        per_lang_rel_cross[lang] = {}
        for rel in all_rels:
            per_lang_rel_cross[lang][rel] = compute_prf1_multiset(
                cand["edges_by_lang_cross"].get((lang, rel), Counter()),
                gold_by_lang_cross.get((lang, rel), Counter()),
            )

    comm_metrics = compute_community_agreement(cand["comm_by_sym"], gold_comm, sum(gold_syms.values()))

    # Unresolved reference verification
    cand_unres = Counter(
        (
            _norm_path(str(u.get("file") or "")),
            str(u.get("kind") or ""),
            str(u.get("reason") or ""),
            str(u.get("raw_target") or ""),
        )
        for u in cand_raw.get("unresolved_references", [])
    )
    has_exp_unres = "expected_unresolved" in ref_raw
    exp_unres = Counter(
        (
            _norm_path(str(u.get("file") or "")),
            str(u.get("kind") or ""),
            str(u.get("reason") or ""),
            str(u.get("raw_target") or ""),
        )
        for u in ref_raw.get("expected_unresolved", [])
    )
    unexpected_unres = list((cand_unres - exp_unres).elements())
    missing_exp_unres = list((exp_unres - cand_unres).elements())
    unres_verif = {
        "checked": has_exp_unres,
        "expected_count": sum(exp_unres.values()),
        "actual_count": sum(cand_unres.values()),
        "unexpected": [{"file": f, "kind": k, "reason": r, "raw_target": t} for f, k, r, t in unexpected_unres],
        "missing_expected": [{"file": f, "kind": k, "reason": r, "raw_target": t} for f, k, r, t in missing_exp_unres],
        "status": "PASS" if (not has_exp_unres or (not unexpected_unres and not missing_exp_unres)) else "HOLD",
    }

    failed_checks: list[str] = []
    for lang, m in per_lang_syms.items():
        if m["gold"] == 0 and m["pred"] > 0:
            failed_checks.append(f"spurious_symbols:{lang}")
        elif m["gold"] > 0:
            for k in ("precision", "recall", "f1"):
                if (m[k] or 0.0) < SYMBOL_THRESHOLD:
                    failed_checks.append(f"symbol_{k}<{SYMBOL_THRESHOLD}:{lang}={m[k]}")

    for lang in all_langs:
        for rel in all_rels:
            m = per_lang_rel_cross[lang][rel]
            if m["status"] == "FAIL_SPURIOUS_EDGES":
                failed_checks.append(f"spurious_cross_edges:{lang}:{rel}={m['extra']}")
            elif rel in annotated_rels and m["gold"] > 0:
                for k in ("precision", "recall", "f1"):
                    if (m[k] or 0.0) < EDGE_THRESHOLD:
                        failed_checks.append(f"cross_edge_{k}<{EDGE_THRESHOLD}:{lang}:{rel}={m[k]}")

    for rel in all_rels:
        m_all = per_rel_all[rel]
        if m_all["status"] == "FAIL_SPURIOUS_EDGES":
            failed_checks.append(f"spurious_all_edges:{rel}={m_all['extra']}")

    if gold_comm:
        if comm_metrics["ari"] is None or comm_metrics["ari"] < ARI_THRESHOLD:
            failed_checks.append(f"community_ari<{ARI_THRESHOLD}:{comm_metrics['ari']}")
        if comm_metrics["pairwise_f1"] is None or comm_metrics["pairwise_f1"] < PAIRWISE_F1_THRESHOLD:
            failed_checks.append(f"community_pairwise_f1<{PAIRWISE_F1_THRESHOLD}:{comm_metrics['pairwise_f1']}")

    if has_exp_unres and (unexpected_unres or missing_exp_unres):
        failed_checks.append(f"unresolved_mismatch:unexpected={len(unexpected_unres)},missing={len(missing_exp_unres)}")

    ledger: list[dict[str, Any]] = []
    for sf, nm in sorted((gold_syms - cand["symbols"]).elements()):
        ledger.append({"corpus": corpus, "track": "track2", "kind": "symbol", "relation": "symbol", "item": f"{sf}::{nm}", "status": "MISSING_IN_JEV", "rule_id": "NONE", "evidence": sf})
    for sf, nm in sorted((cand["symbols"] - gold_syms).elements()):
        ledger.append({"corpus": corpus, "track": "track2", "kind": "symbol", "relation": "symbol", "item": f"{sf}::{nm}", "status": "EXTRA_IN_JEV", "rule_id": "NONE", "evidence": sf})
    for rel in all_rels:
        gset = gold_edges_all.get(rel, Counter())
        pset = cand["edges_all"].get(rel, Counter())
        for s, t in sorted((gset - pset).elements()):
            ledger.append({"corpus": corpus, "track": "track2", "kind": "edge", "relation": rel, "item": f"{s} -> {t}", "status": "MISSING_IN_JEV", "rule_id": "NONE", "evidence": s.split("::", 1)[0]})
        for s, t in sorted((pset - gset).elements()):
            ledger.append({"corpus": corpus, "track": "track2", "kind": "edge", "relation": rel, "item": f"{s} -> {t}", "status": "EXTRA_IN_JEV", "rule_id": "NONE", "evidence": s.split("::", 1)[0]})
    for f, k, r, t in unexpected_unres:
        ledger.append({"corpus": corpus, "track": "track2", "kind": "unresolved", "relation": k, "item": f"{f}::{t} ({r})", "status": "UNEXPECTED_UNRESOLVED", "rule_id": "NONE", "evidence": f})

    return {
        "schema_version": 1,
        "mode": "track2",
        "corpus": corpus,
        "verdict": "PASS" if not failed_checks else "HOLD",
        "thresholds": {
            "symbol_min": SYMBOL_THRESHOLD,
            "edge_min": EDGE_THRESHOLD,
            "ari_min": ARI_THRESHOLD,
            "pairwise_f1_min": PAIRWISE_F1_THRESHOLD,
        },
        "failed_checks": failed_checks,
        "symbols_overall": overall_syms,
        "symbols_by_language": per_lang_syms,
        "edges_all_by_relation": per_rel_all,
        "edges_cross_by_relation": per_rel_cross,
        "edges_cross_by_language_and_relation": per_lang_rel_cross,
        "community_agreement": comm_metrics,
        "unresolved_verification": unres_verif,
        "deviation_ledger": ledger,
    }


def normalize_graphify_audited(raw: dict[str, Any], is_rust: bool = False) -> dict[str, Any]:
    nodes = raw.get("nodes", [])
    links = raw.get("links") or raw.get("edges") or []
    by_id = {n["id"]: n for n in nodes if isinstance(n, dict) and "id" in n}

    method_owners: dict[str, set[str]] = defaultdict(set)
    for e in links:
        if isinstance(e, dict) and e.get("relation") == "method":
            src, tgt = e.get("source"), e.get("target")
            if isinstance(src, str) and isinstance(tgt, str):
                method_owners[tgt].add(src)

    def norm_node_label(nid: str) -> tuple[str, str, bool, bool, bool]:
        """Returns (sf, norm_label, is_mod, is_ambiguous_unmatched, is_external_stub)."""
        n = by_id[nid]
        sf = _norm_path(str(n.get("source_file") or ""))
        lbl = str(n.get("label") or "").rstrip("()")
        if not sf:
            return sf, lbl, False, False, True
        if not lbl:
            return sf, f"__EMPTY_LABEL__::{nid}", False, True, False
        is_mod = (
            lbl == sf
            or sf.endswith(f"/{lbl}")
            or sf.rsplit(".", 1)[0] == lbl
            or sf.rsplit("/", 1)[-1].rsplit(".", 1)[0] == lbl
        )
        if is_mod:
            return sf, "<module>", True, False, False
        if lbl.startswith("."):
            rest = lbl[1:]
            owners = method_owners.get(nid, set())
            if len(owners) == 1:
                owner_id = next(iter(owners))
                owner_lbl = str(by_id.get(owner_id, {}).get("label") or "").rstrip("()")
                file_lang = _lang_from_path(sf)
                sep = "::" if (file_lang == "rust" or (is_rust and file_lang == "unknown")) else "."
                return sf, f"{owner_lbl}{sep}{rest}", False, False, False
            # Preserve unmatched ambiguous node in denominators with deterministic sentinel
            return sf, f"__UNMATCHED_AMBIGUOUS__::{lbl}::{nid}", False, True, False
        return sf, lbl, False, False, False

    symbols: Counter[tuple[str, str]] = Counter()
    symbols_by_lang: dict[str, Counter[tuple[str, str]]] = defaultdict(Counter)
    comm_by_sym: dict[str, str] = {}
    sym_lines: dict[tuple[str, str], int] = {}
    unmatched_ambiguous: list[str] = []
    external_unmapped_nodes: list[str] = []
    rule_counts: dict[str, int] = defaultdict(int)

    for nid, n in by_id.items():
        sf, norm_lbl, is_mod, is_unmatched, is_ext = norm_node_label(nid)
        if is_ext:
            external_unmapped_nodes.append(f"{nid}:{norm_lbl}")
            continue
        if is_unmatched:
            unmatched_ambiguous.append(f"{sf}::{norm_lbl}")
        if not is_mod:
            symbols[(sf, norm_lbl)] += 1
            symbols_by_lang[_lang_from_path(sf)][(sf, norm_lbl)] += 1
            ln = _parse_line_num(n.get("source_location") or n.get("start_line") or n.get("line"))
            if ln is not None:
                sym_lines.setdefault((sf, norm_lbl), ln)
            if not is_unmatched and n.get("community") is not None:
                comm_by_sym[f"{sf}::{norm_lbl}"] = str(n["community"])
        if sf != str(n.get("source_file") or ""):
            rule_counts["R1_CANONICAL_PATH"] += 1
        if "." in norm_lbl or "::" in norm_lbl or norm_lbl == "<module>":
            rule_counts["R2_METHOD_AND_MODULE_RECONSTRUCTION"] += 1

    edges_all: dict[str, Counter[tuple[str, str]]] = defaultdict(Counter)
    edges_cross: dict[str, Counter[tuple[str, str]]] = defaultdict(Counter)
    edges_by_lang_cross: dict[tuple[str, str], Counter[tuple[str, str]]] = defaultdict(Counter)
    edge_lines: dict[tuple[str, tuple[str, str]], int] = {}
    deferred_edges: dict[str, set[tuple[str, str]]] = defaultdict(set)
    external_unmapped_edges = 0

    for e in links:
        if not isinstance(e, dict):
            continue
        rel_raw = str(e.get("relation") or "unknown")
        if rel_raw in STRUCTURAL_GRAPHIFY_RELATIONS:
            rule_counts["R3_FROZEN_RELATION_MAP"] += 1
            continue
        sid, tid = e.get("source"), e.get("target")
        if sid not in by_id or tid not in by_id:
            continue
        sf, slbl, _, _, s_ext = norm_node_label(sid)
        tf, tlbl, _, _, t_ext = norm_node_label(tid)
        if s_ext or t_ext:
            external_unmapped_edges += 1
            continue
        pair = (f"{sf}::{slbl}", f"{tf}::{tlbl}")
        if rel_raw in DEFERRED_PHASE3_RELATIONS:
            rule_counts["R4_DEFERRED_PHASE3_CLASSIFICATION"] += 1
            deferred_edges[rel_raw].add(pair)
            continue
        if rel_raw == "implements":
            rel = "inherits"
            rule_counts["R3_FROZEN_RELATION_MAP"] += 1
        elif rel_raw == "imports":
            rel = "imports_from"
            rule_counts["R3_FROZEN_RELATION_MAP"] += 1
        else:
            rel = rel_raw
        edges_all[rel][pair] += 1
        ln = _parse_line_num(e.get("source_location") or e.get("site_line") or e.get("line"))
        if ln is not None:
            edge_lines.setdefault((rel, pair), ln)
        if sf != tf:
            edges_cross[rel][pair] += 1
            edges_by_lang_cross[(_lang_from_path(sf), rel)][pair] += 1

    return {
        "symbols": symbols,
        "symbols_by_lang": symbols_by_lang,
        "comm_by_sym": comm_by_sym,
        "edges_all": edges_all,
        "edges_cross": edges_cross,
        "edges_by_lang_cross": edges_by_lang_cross,
        "sym_lines": sym_lines,
        "edge_lines": edge_lines,
        "deferred_edges": deferred_edges,
        "unmatched_ambiguous": sorted(set(unmatched_ambiguous)),
        "external_unmapped_nodes": sorted(set(external_unmapped_nodes)),
        "external_unmapped_edges": external_unmapped_edges,
        "rule_counts": dict(sorted(rule_counts.items())),
    }


def _reconcile_base_with_gt(
    cand_stripped_count: int,
    ref_stripped_count: int,
    cand_signed_variants: Counter[Any],
    gt_signed_variants: Counter[Any],
    gt_unsigned_count: int,
    is_signed_fn: Any,
) -> dict[str, int]:
    """Symmetric, single-consumption per-base GT accounting.

    Each GT occurrence (signed or unsigned) on a stripped base key is consumed at most once:
      1) Exact signed candidate hits consume matching signed GT occurrences.
      2) Unsigned candidate hits consume unsigned GT occurrences.
      3) Unmatched signed candidate hits against remaining unsigned GT occurrences:
         - Multiple distinct unmatched signed variants, count > remaining unsigned GT, or mixed
           signed+unsigned GT on the same base => AMBIGUOUS_OVERLOAD_UNADJUDICATED.
         - Single unambiguous signed candidate variant with unsigned-only GT => GT_CORROBORATED.
      4) Any unconsumed GT capacity (signed or unsigned) backs MISSING_IN_JEV as
         CANDIDATE_OMISSION_VS_GROUND_TRUTH (symmetrically catching wrong-signature JEV keys).
    """
    rem_signed = Counter(gt_signed_variants)
    rem_unsigned = gt_unsigned_count

    cand_unsigned = sum(cnt for key, cnt in cand_signed_variants.items() if not is_signed_fn(key))
    cand_signed_only = Counter(
        {key: cnt for key, cnt in cand_signed_variants.items() if is_signed_fn(key)}
    )

    valid_cand_hits = 0
    unmatched_signed: Counter[Any] = Counter()
    for sk, cnt in cand_signed_only.items():
        take = min(cnt, rem_signed.get(sk, 0))
        if take:
            rem_signed[sk] -= take
            if rem_signed[sk] == 0:
                del rem_signed[sk]
            valid_cand_hits += take
        if cnt > take:
            unmatched_signed[sk] = cnt - take

    take_u = min(cand_unsigned, rem_unsigned)
    rem_unsigned -= take_u
    valid_cand_hits += take_u

    ambig_extra = 0
    ambig_total = 0
    ambig_variants: Counter[Any] = Counter()
    confirmed_unmatched_signed: Counter[Any] = Counter()
    ambig_excess_unbacked = 0
    unmatched_signed_total = sum(unmatched_signed.values())
    if unmatched_signed_total > 0 and rem_unsigned > 0:
        has_mixed_gt = bool(gt_signed_variants)
        is_ambiguous = (
            has_mixed_gt
            or len(unmatched_signed) > 1
            or unmatched_signed_total > rem_unsigned
        )
        take_s_vs_u = min(unmatched_signed_total, rem_unsigned)
        rem_unsigned -= take_s_vs_u
        if is_ambiguous:
            ambig_extra = take_s_vs_u
            ambig_total = take_s_vs_u
            if len(unmatched_signed) == 1:
                only_sk, only_cnt = next(iter(unmatched_signed.items()))
                ambig_variants = Counter({only_sk: take_s_vs_u})
                if only_cnt > take_s_vs_u:
                    confirmed_unmatched_signed = Counter({only_sk: only_cnt - take_s_vs_u})
            else:
                ambig_variants = Counter(unmatched_signed)
                ambig_excess_unbacked = unmatched_signed_total - take_s_vs_u
        else:
            valid_cand_hits += take_s_vs_u
    else:
        confirmed_unmatched_signed = Counter(unmatched_signed)

    unmatched_unsigned = cand_unsigned - take_u
    rem_signed_total = sum(rem_signed.values())
    missing_sig_evidence_n = min(unmatched_unsigned, rem_signed_total)
    unmatched_unsigned_excess = unmatched_unsigned - missing_sig_evidence_n
    unconsumed_signed_omission_n = rem_signed_total - missing_sig_evidence_n

    extra_n = max(0, cand_stripped_count - ref_stripped_count)
    gt_extra = min(extra_n, max(0, valid_cand_hits - ref_stripped_count))
    ambig_out = min(extra_n - gt_extra, ambig_extra)
    cand_extra_not_gt = extra_n - gt_extra - ambig_out

    missing_n = max(0, ref_stripped_count - cand_stripped_count)
    gt_unmatched = rem_signed_total + rem_unsigned
    cand_omissions = min(missing_n, gt_unmatched)
    ref_extra_over_gt = missing_n - cand_omissions

    return {
        "gt_extra": gt_extra,
        "ambig_extra": ambig_out,
        "cand_extra_not_gt": cand_extra_not_gt,
        "cand_omissions": cand_omissions,
        "ref_extra_over_gt": ref_extra_over_gt,
        "identity_residuals": {
            "confirmed_unmatched_signed": confirmed_unmatched_signed,
            "has_gt_signed": bool(gt_signed_variants),
            "ambig_total": ambig_total,
            "ambig_variants": ambig_variants,
            "ambig_excess_unbacked": ambig_excess_unbacked,
            "missing_sig_evidence_n": missing_sig_evidence_n,
            "unmatched_unsigned_excess": unmatched_unsigned_excess,
            "rem_signed": rem_signed,
            "unconsumed_signed_omission_n": unconsumed_signed_omission_n,
            "rem_unsigned": rem_unsigned,
            "cand_stripped_count": cand_stripped_count,
            "ref_stripped_count": ref_stripped_count,
            "gt_total_count": sum(gt_signed_variants.values()) + gt_unsigned_count,
        },
    }


def _collect_gt_identity_diagnostics(
    corpus: str,
    kind: str,
    relation: str,
    base_key: Any,
    rec: dict[str, Any],
    fmt_key_fn: Any,
    fmt_base_fn: Any,
    evidence_str: str,
    evidence_origin: str,
) -> list[dict[str, Any]]:
    """Build independent GT identity diagnostics without altering stripped Track 1A/1B metrics."""
    res = rec["identity_residuals"]
    base_str = fmt_base_fn(base_key)
    expected_gt_map = {fmt_key_fn(gk): gc for gk, gc in sorted(res["rem_signed"].items())}
    out: list[dict[str, Any]] = []

    def _base_row(status: str, basis: str, tier: str, item_str: str, count: int, masked: bool) -> dict[str, Any]:
        return {
            "corpus": corpus,
            "track": "track1b",
            "kind": kind,
            "relation": relation,
            "item": item_str,
            "base_item": base_str,
            "status": status,
            "adjudication_basis": basis,
            "verification_tier": tier,
            "count": count,
            "stripped_cand_count": res["cand_stripped_count"],
            "stripped_ref_count": res["ref_stripped_count"],
            "gt_total_count": res["gt_total_count"],
            "masked_by_stripped_match": masked,
            "evidence_origin": evidence_origin,
            "evidence": evidence_str,
        }

    for sk, cnt in sorted(res["confirmed_unmatched_signed"].items()):
        if res["rem_signed"]:
            row = _base_row(
                "GT_CONFIRMED_SIGNATURE_MISMATCH_CANDIDATE",
                "CONFIRMED_SIGNATURE_MISMATCH_VS_GROUND_TRUTH",
                "GT_CORROBORATED_ONLY",
                fmt_key_fn(sk),
                cnt,
                res["cand_stripped_count"] <= res["ref_stripped_count"],
            )
            row["expected_gt_identities"] = expected_gt_map
        else:
            row = _base_row(
                "GT_CANDIDATE_EXTRA_NOT_IN_GROUND_TRUTH",
                "CANDIDATE_EXTRA_NOT_IN_GROUND_TRUTH",
                "GT_CORROBORATED_ONLY",
                fmt_key_fn(sk),
                cnt,
                res["cand_stripped_count"] <= res["ref_stripped_count"],
            )
        out.append(row)

    if res["ambig_total"] > 0:
        row = _base_row(
            "GT_OVERLOAD_AMBIGUITY_VS_GROUND_TRUTH",
            "AMBIGUOUS_OVERLOAD_UNADJUDICATED",
            "AMBIGUOUS_UNADJUDICATED",
            base_str,
            res["ambig_total"],
            rec["ambig_extra"] < res["ambig_total"],
        )
        row["candidate_identities"] = {
            fmt_key_fn(sk): sc for sk, sc in sorted(res["ambig_variants"].items())
        }
        row["excess_unbacked_count"] = res["ambig_excess_unbacked"]
        out.append(row)

    if res["missing_sig_evidence_n"] > 0:
        row = _base_row(
            "GT_MISSING_SIGNATURE_EVIDENCE_CANDIDATE",
            "MISSING_SIGNATURE_EVIDENCE_VS_SIGNED_GT",
            "MISSING_SIGNATURE_EVIDENCE",
            base_str,
            res["missing_sig_evidence_n"],
            res["cand_stripped_count"] == res["ref_stripped_count"],
        )
        row["expected_gt_identities"] = expected_gt_map
        out.append(row)

    if res["unmatched_unsigned_excess"] > 0:
        out.append(
            _base_row(
                "GT_CANDIDATE_EXTRA_NOT_IN_GROUND_TRUTH",
                "CANDIDATE_EXTRA_NOT_IN_GROUND_TRUTH",
                "GT_CORROBORATED_ONLY",
                base_str,
                res["unmatched_unsigned_excess"],
                res["cand_stripped_count"] <= res["ref_stripped_count"],
            )
        )

    if res["unconsumed_signed_omission_n"] > 0:
        masked_om = rec["cand_omissions"] < res["unconsumed_signed_omission_n"]
        if res["missing_sig_evidence_n"] == 0:
            for gk, gc in sorted(res["rem_signed"].items()):
                out.append(
                    _base_row(
                        "GT_SIGNATURE_OMISSION_VS_CANDIDATE",
                        "CANDIDATE_SIGNATURE_OMISSION_VS_GROUND_TRUTH",
                        "GT_CORROBORATED_ONLY",
                        fmt_key_fn(gk),
                        gc,
                        masked_om,
                    )
                )
        else:
            item_s = (
                fmt_key_fn(next(iter(res["rem_signed"].keys())))
                if len(res["rem_signed"]) == 1
                else base_str
            )
            row = _base_row(
                "GT_SIGNATURE_OMISSION_VS_CANDIDATE",
                "CANDIDATE_SIGNATURE_OMISSION_VS_GROUND_TRUTH",
                "GT_CORROBORATED_ONLY",
                item_s,
                res["unconsumed_signed_omission_n"],
                masked_om,
            )
            row["expected_gt_identities"] = expected_gt_map
            out.append(row)

    if res["rem_unsigned"] > 0:
        out.append(
            _base_row(
                "GT_UNSIGNED_OMISSION_VS_CANDIDATE",
                "CANDIDATE_OMISSION_VS_GROUND_TRUTH",
                "GT_CORROBORATED_ONLY",
                base_str,
                res["rem_unsigned"],
                rec["cand_omissions"] < (res["unconsumed_signed_omission_n"] + res["rem_unsigned"]),
            )
        )

    return out


def _classify_edge_policy_disagreement(
    rel: str,
    pair: tuple[str, str],
    status: str,
    cand: dict[str, Any],
    gt_edges_stripped: dict[str, Counter[tuple[str, str]]],
) -> str | None:
    s, t = pair
    sf = s.split("::", 1)[0]
    tf = t.split("::", 1)[0]
    if status == "MISSING_IN_JEV":
        # 1. Cross-relation swap: TS `import type` (Graphify: imports_from; JEV+GT: references)
        if (
            rel == "imports_from"
            and cand["edges_all"].get("references", Counter())[pair] > 0
            and gt_edges_stripped.get("references", Counter())[pair] > 0
            and gt_edges_stripped.get("imports_from", Counter())[pair] == 0
        ):
            return "cross_relation_import_type_vs_references"
        # 2. Module-vs-symbol imports_from granularity: Graphify emits file<module> -> file<module>,
        #    while JEV+GT emit file<module> -> file::symbol
        if (
            rel == "imports_from"
            and s.endswith("::<module>")
            and t.endswith("::<module>")
            and sf != tf
            and gt_edges_stripped.get("imports_from", Counter())[pair] == 0
        ):
            has_sym_import = any(
                cs == s
                and ct.startswith(f"{tf}::")
                and not ct.endswith("::<module>")
                and cand["edges_all"].get("imports_from", Counter())[(cs, ct)] > 0
                for (cs, ct), cnt in gt_edges_stripped.get("imports_from", Counter()).items()
                if cnt > 0
            )
            if has_sym_import:
                return "module_vs_symbol_import_granularity"
        # 3. Stage D Q2 constructor call policy: Graphify emits `fn -> Class`, while JEV+GT emit
        #    `fn -> Class.method` (JS/TS)
        if (
            rel == "calls"
            and _lang_from_path(sf) in ("javascript", "typescript")
            and "::" in t
            and gt_edges_stripped.get("calls", Counter())[pair] == 0
        ):
            cls_name = t.split("::", 1)[1]
            if cls_name and cls_name != "<module>" and "." not in cls_name:
                meth_prefix = f"{tf}::{cls_name}."
                has_meth_call = any(
                    cs == s
                    and ct.startswith(meth_prefix)
                    and cand["edges_all"].get("calls", Counter())[(cs, ct)] > 0
                    for (cs, ct), cnt in gt_edges_stripped.get("calls", Counter()).items()
                    if cnt > 0
                )
                if has_meth_call:
                    return "js_ts_constructor_call_policy"
    elif status == "EXTRA_IN_JEV":
        # Paired side of cross-relation import-type disagreement
        if (
            rel == "references"
            and gt_edges_stripped.get("references", Counter())[pair] > 0
        ):
            return None  # handled explicitly when paired ref['imports_from'] missing exists
    return None


def evaluate_track1(
    cand_path: Path,
    ref_path: Path,
    corpus: str,
    normalize_script: Path,
    is_rust: bool = False,
    ground_truth_path: Path | None = None,
) -> dict[str, Any]:
    raw_proc = subprocess.run(
        ["python3", str(normalize_script), "--candidate", str(cand_path), "--reference", str(ref_path)],
        capture_output=True,
        text=True,
        check=True,
    )
    track1a_raw = json.loads(raw_proc.stdout)

    cand_raw = json.loads(cand_path.read_text(encoding="utf-8"))
    ref_raw = json.loads(ref_path.read_text(encoding="utf-8"))
    # Track 1B compares against Graphify labels (which lack #sig_hash)
    cand = normalize_candidate(cand_raw, preserve_sig_hash=False)
    cand_sig = normalize_candidate(cand_raw, preserve_sig_hash=True)
    ref = normalize_graphify_audited(ref_raw, is_rust=is_rust)

    gt_syms_stripped: Counter[tuple[str, str]] = Counter()
    gt_syms_by_base_signed: dict[tuple[str, str], Counter[tuple[str, str]]] = defaultdict(Counter)
    gt_syms_by_base_unsigned: Counter[tuple[str, str]] = Counter()
    cand_syms_by_base_signed: dict[tuple[str, str], Counter[tuple[str, str]]] = defaultdict(Counter)

    gt_edges_stripped: dict[str, Counter[tuple[str, str]]] = defaultdict(Counter)
    gt_edges_by_base_signed: dict[str, dict[tuple[str, str], Counter[tuple[str, str]]]] = defaultdict(lambda: defaultdict(Counter))
    gt_edges_by_base_unsigned: dict[str, Counter[tuple[str, str]]] = defaultdict(Counter)
    cand_edges_by_base_signed: dict[str, dict[tuple[str, str], Counter[tuple[str, str]]]] = defaultdict(lambda: defaultdict(Counter))

    for (csf, cnm), cnt in cand_sig["symbols"].items():
        cand_syms_by_base_signed[(csf, cnm.split("#", 1)[0])][(csf, cnm)] += cnt
    for rel_k, pmap in cand_sig["edges_all"].items():
        for (cs, ct), cnt in pmap.items():
            base_pair = (cs.split("#", 1)[0], ct.split("#", 1)[0])
            cand_edges_by_base_signed[rel_k][base_pair][(cs, ct)] += cnt

    has_gt = ground_truth_path is not None
    if ground_truth_path is not None:
        gt_raw = json.loads(ground_truth_path.read_text(encoding="utf-8"))
        for s in gt_raw.get("symbols", []):
            sf = _norm_path(str(s["file"]))
            raw_nm = str(s["name"])
            base_k = (sf, raw_nm.split("#", 1)[0])
            gt_syms_stripped[base_k] += 1
            if "#" in raw_nm:
                gt_syms_by_base_signed[base_k][(sf, raw_nm)] += 1
            else:
                gt_syms_by_base_unsigned[base_k] += 1
        for e in gt_raw.get("edges", []):
            rel = str(e["relation"])
            raw_src = str(e["source"])
            raw_dst = str(e["target"])
            base_pair = (raw_src.split("#", 1)[0], raw_dst.split("#", 1)[0])
            gt_edges_stripped[rel][base_pair] += 1
            if "#" in raw_src or "#" in raw_dst:
                gt_edges_by_base_signed[rel][base_pair][(raw_src, raw_dst)] += 1
            else:
                gt_edges_by_base_unsigned[rel][base_pair] += 1

    sym_metrics = compute_prf1_multiset(cand["symbols"], ref["symbols"])
    all_langs = sorted(set(cand["symbols_by_lang"]) | set(ref["symbols_by_lang"]))
    syms_by_lang = {
        lang: compute_prf1_multiset(
            cand["symbols_by_lang"].get(lang, Counter()),
            ref["symbols_by_lang"].get(lang, Counter()),
        )
        for lang in all_langs
    }

    all_rels = sorted(set(CORE_RELATIONS) | set(cand["edges_all"]) | set(ref["edges_all"]))
    edge_all_metrics = {
        rel: compute_prf1_multiset(cand["edges_all"].get(rel, Counter()), ref["edges_all"].get(rel, Counter()))
        for rel in all_rels
    }
    edge_cross_metrics = {
        rel: compute_prf1_multiset(cand["edges_cross"].get(rel, Counter()), ref["edges_cross"].get(rel, Counter()))
        for rel in all_rels
    }
    edge_cross_by_lang_rel: dict[str, dict[str, Any]] = {}
    for lang in all_langs:
        edge_cross_by_lang_rel[lang] = {
            rel: compute_prf1_multiset(
                cand["edges_by_lang_cross"].get((lang, rel), Counter()),
                ref["edges_by_lang_cross"].get((lang, rel), Counter()),
            )
            for rel in all_rels
        }

    comm_metrics = compute_community_agreement(
        cand["comm_by_sym"], ref["comm_by_sym"], sum(ref["symbols"].values())
    )

    t1b_failed: list[str] = []
    for lang, m in syms_by_lang.items():
        if m["status"] == "FAIL_SPURIOUS_EDGES":
            t1b_failed.append(f"spurious_symbols:{lang}={m['extra']}")
        elif m["gold"] > 0 and ((m["precision"] or 0.0) < SYMBOL_THRESHOLD or (m["recall"] or 0.0) < SYMBOL_THRESHOLD):
            t1b_failed.append(f"symbol<{SYMBOL_THRESHOLD}:{lang}:P={m['precision']},R={m['recall']}")
    for lang in all_langs:
        for rel in CORE_RELATIONS:
            m = edge_cross_by_lang_rel[lang][rel]
            if m["status"] == "FAIL_SPURIOUS_EDGES":
                t1b_failed.append(f"spurious_cross_edges:{lang}:{rel}={m['extra']}")
            elif m["gold"] > 0 and ((m["precision"] or 0.0) < EDGE_THRESHOLD or (m["recall"] or 0.0) < EDGE_THRESHOLD):
                t1b_failed.append(f"cross_edge<{EDGE_THRESHOLD}:{lang}:{rel}:P={m['precision']},R={m['recall']}")

    ledger: list[dict[str, Any]] = []
    for item in ref["unmatched_ambiguous"]:
        ledger.append({
            "corpus": corpus,
            "track": "track1b",
            "kind": "symbol",
            "relation": "symbol",
            "item": item,
            "status": "UNMATCHED_AMBIGUOUS_METHOD",
            "adjudication": "GRAPHIFY_AMBIGUOUS_SCHEMA",
            "adjudication_basis": "GRAPHIFY_AMBIGUOUS_SCHEMA",
            "verification_tier": "AMBIGUOUS_UNADJUDICATED",
            "evidence_origin": "path_only",
            "rule_id": "R2_METHOD_AND_MODULE_RECONSTRUCTION",
            "evidence": item.split("::", 1)[0],
        })

    def _is_sym_signed(k: tuple[str, str]) -> bool:
        return "#" in k[1]

    def _is_edge_signed(p: tuple[str, str]) -> bool:
        return "#" in p[0] or "#" in p[1]

    sym_bases = sorted(
        set(cand["symbols"])
        | set(ref["symbols"])
        | set(gt_syms_by_base_signed)
        | set(gt_syms_by_base_unsigned)
    )
    sym_reconciled: dict[tuple[str, str], dict[str, Any]] = {}
    gt_identity_diagnostics: list[dict[str, Any]] = []
    if has_gt:
        for bk in sym_bases:
            rec = _reconcile_base_with_gt(
                cand["symbols"][bk],
                ref["symbols"][bk],
                cand_syms_by_base_signed.get(bk, Counter()),
                gt_syms_by_base_signed.get(bk, Counter()),
                gt_syms_by_base_unsigned.get(bk, 0),
                _is_sym_signed,
            )
            sym_reconciled[bk] = rec
            cand_ln = cand["sym_lines"].get(bk)
            ref_ln = ref["sym_lines"].get(bk)
            ln = cand_ln or ref_ln
            ev_orig = "candidate_line" if cand_ln else ("graphify_line" if ref_ln else "path_only")
            gt_identity_diagnostics.extend(
                _collect_gt_identity_diagnostics(
                    corpus,
                    "symbol",
                    "symbol",
                    bk,
                    rec,
                    lambda k: f"{k[0]}::{k[1]}",
                    lambda k: f"{k[0]}::{k[1]}",
                    _fmt_line_evidence(bk[0], ln),
                    ev_orig,
                )
            )

    sym_missing_queues: dict[tuple[str, str], list[str]] = {}
    for sf, nm in sorted((ref["symbols"] - cand["symbols"]).elements()):
        k = (sf, nm)
        if has_gt:
            if k not in sym_missing_queues:
                rec = sym_reconciled[k]
                sym_missing_queues[k] = (
                    ["CANDIDATE_OMISSION_VS_GROUND_TRUTH"] * rec["cand_omissions"]
                    + ["GT_CORROBORATED_GRAPHIFY_EXTRA"] * rec["ref_extra_over_gt"]
                )
            adj = sym_missing_queues[k].pop(0) if sym_missing_queues[k] else "GT_CORROBORATED_GRAPHIFY_EXTRA"
            basis = adj
            tier = "GT_CORROBORATED_ONLY"
        else:
            adj = "UNREVIEWED_MISSING_IN_JEV"
            basis = adj
            tier = "UNREVIEWED"
        ref_ln = ref["sym_lines"].get(k)
        cand_ln = cand["sym_lines"].get(k)
        ln = ref_ln or cand_ln
        ev_orig = "graphify_line" if ref_ln else ("candidate_line" if cand_ln else "path_only")
        ledger.append({
            "corpus": corpus,
            "track": "track1b",
            "kind": "symbol",
            "relation": "symbol",
            "item": f"{sf}::{nm}",
            "status": "MISSING_IN_JEV",
            "adjudication": adj,
            "adjudication_basis": basis,
            "verification_tier": tier,
            "evidence_origin": ev_orig,
            "rule_id": "R2_METHOD_AND_MODULE_RECONSTRUCTION",
            "evidence": _fmt_line_evidence(sf, ln),
        })

    sym_extra_queues: dict[tuple[str, str], list[str]] = {}
    for sf, nm in sorted((cand["symbols"] - ref["symbols"]).elements()):
        k = (sf, nm)
        if has_gt:
            if k not in sym_extra_queues:
                rec = sym_reconciled[k]
                sym_extra_queues[k] = (
                    ["VERIFIED_GRAPHIFY_OMISSION"] * rec["gt_extra"]
                    + ["AMBIGUOUS_OVERLOAD_UNADJUDICATED"] * rec["ambig_extra"]
                    + ["CANDIDATE_EXTRA_NOT_IN_GROUND_TRUTH"] * rec["cand_extra_not_gt"]
                )
            adj = sym_extra_queues[k].pop(0) if sym_extra_queues[k] else "CANDIDATE_EXTRA_NOT_IN_GROUND_TRUTH"
            if adj == "VERIFIED_GRAPHIFY_OMISSION":
                basis = "GT_CORROBORATED_CANDIDATE_EXTRA"
                tier = "GT_CORROBORATED_ONLY"
            elif adj == "AMBIGUOUS_OVERLOAD_UNADJUDICATED":
                basis = adj
                tier = "AMBIGUOUS_UNADJUDICATED"
            else:
                basis = adj
                tier = "GT_CORROBORATED_ONLY"
        else:
            adj = "UNREVIEWED_CANDIDATE_EXTRA"
            basis = adj
            tier = "UNREVIEWED"
        cand_ln = cand["sym_lines"].get(k)
        ref_ln = ref["sym_lines"].get(k)
        ln = cand_ln or ref_ln
        ev_orig = "candidate_line" if cand_ln else ("graphify_line" if ref_ln else "path_only")
        ledger.append({
            "corpus": corpus,
            "track": "track1b",
            "kind": "symbol",
            "relation": "symbol",
            "item": f"{sf}::{nm}",
            "status": "EXTRA_IN_JEV",
            "adjudication": adj,
            "adjudication_basis": basis,
            "verification_tier": tier,
            "evidence_origin": ev_orig,
            "rule_id": "R2_METHOD_AND_MODULE_RECONSTRUCTION",
            "evidence": _fmt_line_evidence(sf, ln),
        })

    # Pre-detect paired import_type cross-relation swaps (imports_from MISSING_IN_JEV <-> references EXTRA_IN_JEV)
    paired_import_type_swaps: set[tuple[str, str]] = set()
    if has_gt:
        imp_missing = ref["edges_all"].get("imports_from", Counter()) - cand["edges_all"].get("imports_from", Counter())
        ref_extra = cand["edges_all"].get("references", Counter()) - ref["edges_all"].get("references", Counter())
        for pair in imp_missing:
            if (
                ref_extra[pair] > 0
                and gt_edges_stripped.get("references", Counter())[pair] > 0
                and gt_edges_stripped.get("imports_from", Counter())[pair] == 0
            ):
                paired_import_type_swaps.add(pair)

    all_rels_for_gt = sorted(set(all_rels) | set(gt_edges_stripped)) if has_gt else all_rels
    for rel in all_rels_for_gt:
        gset = ref["edges_all"].get(rel, Counter())
        pset = cand["edges_all"].get(rel, Counter())
        gt_rel_signed = gt_edges_by_base_signed.get(rel, {})
        gt_rel_unsigned = gt_edges_by_base_unsigned.get(rel, Counter())
        pset_by_base = cand_edges_by_base_signed.get(rel, {})

        edge_bases = sorted(
            set(gset) | set(pset) | set(gt_rel_signed) | set(gt_rel_unsigned)
        )
        edge_reconciled: dict[tuple[str, str], dict[str, Any]] = {}
        if has_gt:
            for bp in edge_bases:
                rec = _reconcile_base_with_gt(
                    pset[bp],
                    gset[bp],
                    pset_by_base.get(bp, Counter()),
                    gt_rel_signed.get(bp, Counter()),
                    gt_rel_unsigned.get(bp, 0),
                    _is_edge_signed,
                )
                edge_reconciled[bp] = rec
                sf = bp[0].split("::", 1)[0]
                cand_ln = cand["edge_lines"].get((rel, bp))
                ref_ln = ref["edge_lines"].get((rel, bp))
                ln = cand_ln or ref_ln
                ev_orig = "candidate_line" if cand_ln else ("graphify_line" if ref_ln else "path_only")
                gt_identity_diagnostics.extend(
                    _collect_gt_identity_diagnostics(
                        corpus,
                        "edge",
                        rel,
                        bp,
                        rec,
                        lambda p: f"{p[0]} -> {p[1]}",
                        lambda p: f"{p[0]} -> {p[1]}",
                        _fmt_line_evidence(sf, ln),
                        ev_orig,
                    )
                )

        edge_missing_queues: dict[tuple[str, str], list[str]] = {}
        for s, t in sorted((gset - pset).elements()):
            pair = (s, t)
            policy_reason = None
            if has_gt:
                if pair not in edge_missing_queues:
                    rec = edge_reconciled[pair]
                    edge_missing_queues[pair] = (
                        ["CANDIDATE_OMISSION_VS_GROUND_TRUTH"] * rec["cand_omissions"]
                        + ["GT_CORROBORATED_GRAPHIFY_EXTRA"] * rec["ref_extra_over_gt"]
                    )
                adj = edge_missing_queues[pair].pop(0) if edge_missing_queues[pair] else "GT_CORROBORATED_GRAPHIFY_EXTRA"
                if adj == "GT_CORROBORATED_GRAPHIFY_EXTRA":
                    policy_reason = _classify_edge_policy_disagreement(rel, pair, "MISSING_IN_JEV", cand, gt_edges_stripped)
                    if policy_reason:
                        adj = "SEMANTIC_OR_POLICY_DISAGREEMENT"
                basis = adj
                tier = "STRUCTURAL_POLICY_DIFF" if policy_reason else "GT_CORROBORATED_ONLY"
            else:
                adj = "UNREVIEWED_MISSING_IN_JEV"
                basis = adj
                tier = "UNREVIEWED"
            sf = s.split("::", 1)[0]
            ref_ln = ref["edge_lines"].get((rel, pair))
            cand_ln = cand["edge_lines"].get((rel, pair))
            ln = ref_ln or cand_ln
            ev_orig = "graphify_line" if ref_ln else ("candidate_line" if cand_ln else "path_only")
            row = {
                "corpus": corpus,
                "track": "track1b",
                "kind": "edge",
                "relation": rel,
                "item": f"{s} -> {t}",
                "status": "MISSING_IN_JEV",
                "adjudication": adj,
                "adjudication_basis": basis,
                "verification_tier": tier,
                "evidence_origin": ev_orig,
                "rule_id": "R3_FROZEN_RELATION_MAP",
                "evidence": _fmt_line_evidence(sf, ln),
            }
            if policy_reason:
                row["policy_reason"] = policy_reason
            ledger.append(row)

        edge_extra_queues: dict[tuple[str, str], list[str]] = {}
        for s, t in sorted((pset - gset).elements()):
            pair = (s, t)
            policy_reason = None
            if has_gt:
                if pair not in edge_extra_queues:
                    rec = edge_reconciled[pair]
                    edge_extra_queues[pair] = (
                        ["VERIFIED_GRAPHIFY_OMISSION"] * rec["gt_extra"]
                        + ["AMBIGUOUS_OVERLOAD_UNADJUDICATED"] * rec["ambig_extra"]
                        + ["CANDIDATE_EXTRA_NOT_IN_GROUND_TRUTH"] * rec["cand_extra_not_gt"]
                    )
                adj = edge_extra_queues[pair].pop(0) if edge_extra_queues[pair] else "CANDIDATE_EXTRA_NOT_IN_GROUND_TRUTH"
                if adj == "VERIFIED_GRAPHIFY_OMISSION" and rel == "references" and pair in paired_import_type_swaps:
                    adj = "SEMANTIC_OR_POLICY_DISAGREEMENT"
                    policy_reason = "cross_relation_import_type_vs_references"
                if adj == "VERIFIED_GRAPHIFY_OMISSION":
                    basis = "GT_CORROBORATED_CANDIDATE_EXTRA"
                    tier = "GT_CORROBORATED_ONLY"
                elif adj == "SEMANTIC_OR_POLICY_DISAGREEMENT":
                    basis = adj
                    tier = "STRUCTURAL_POLICY_DIFF"
                elif adj == "AMBIGUOUS_OVERLOAD_UNADJUDICATED":
                    basis = adj
                    tier = "AMBIGUOUS_UNADJUDICATED"
                else:
                    basis = adj
                    tier = "GT_CORROBORATED_ONLY"
            else:
                adj = "UNREVIEWED_CANDIDATE_EXTRA"
                basis = adj
                tier = "UNREVIEWED"
            sf = s.split("::", 1)[0]
            cand_ln = cand["edge_lines"].get((rel, pair))
            ref_ln = ref["edge_lines"].get((rel, pair))
            ln = cand_ln or ref_ln
            ev_orig = "candidate_line" if cand_ln else ("graphify_line" if ref_ln else "path_only")
            row = {
                "corpus": corpus,
                "track": "track1b",
                "kind": "edge",
                "relation": rel,
                "item": f"{s} -> {t}",
                "status": "EXTRA_IN_JEV",
                "adjudication": adj,
                "adjudication_basis": basis,
                "verification_tier": tier,
                "evidence_origin": ev_orig,
                "rule_id": "R3_FROZEN_RELATION_MAP",
                "evidence": _fmt_line_evidence(sf, ln),
            }
            if policy_reason:
                row["policy_reason"] = policy_reason
            ledger.append(row)
    for rel, dset in sorted(ref["deferred_edges"].items()):
        for s, t in sorted(dset):
            ledger.append({
                "corpus": corpus,
                "track": "track1b",
                "kind": "edge",
                "relation": rel,
                "item": f"{s} -> {t}",
                "status": "DEFERRED_PHASE3_SCOPE",
                "adjudication": "DEFERRED_PHASE3_SCOPE",
                "adjudication_basis": "DEFERRED_PHASE3_SCOPE",
                "verification_tier": "DEFERRED_SCOPE",
                "evidence_origin": "path_only",
                "rule_id": "R4_DEFERRED_PHASE3_CLASSIFICATION",
                "evidence": s.split("::", 1)[0],
            })

    gt_identity_diagnostics.sort(
        key=lambda d: (d["kind"], d["relation"], d["status"], d["item"], d["base_item"])
    )
    gt_diag_counts = dict(sorted(Counter(d["status"] for d in gt_identity_diagnostics).items()))
    gt_diag_occ_counts: dict[str, int] = defaultdict(int)
    gt_basis_occ_counts: dict[str, int] = defaultdict(int)
    gt_tier_occ_counts: dict[str, int] = defaultdict(int)
    for d in gt_identity_diagnostics:
        gt_diag_occ_counts[d["status"]] += int(d["count"])
        gt_basis_occ_counts[d["adjudication_basis"]] += int(d["count"])
        gt_tier_occ_counts[d["verification_tier"]] += int(d["count"])

    adjudication_counts = dict(sorted(Counter(item["adjudication"] for item in ledger).items()))
    adjudication_basis_counts = dict(sorted(Counter(item["adjudication_basis"] for item in ledger).items()))
    verification_tier_counts = dict(sorted(Counter(item["verification_tier"] for item in ledger).items()))

    return {
        "schema_version": 1,
        "mode": "track1",
        "corpus": corpus,
        "report_status": "REPORTED",
        "verdict": "REPORTED",
        "track1b_threshold_verdict": "PASS" if not t1b_failed else "HOLD",
        "track1b_failed_checks": t1b_failed,
        "track1a_raw": track1a_raw,
        "track1b_audited": {
            "approved_rules": [
                "R1_CANONICAL_PATH",
                "R2_METHOD_AND_MODULE_RECONSTRUCTION",
                "R3_FROZEN_RELATION_MAP",
                "R4_DEFERRED_PHASE3_CLASSIFICATION",
            ],
            "rule_application_counts": ref["rule_counts"],
            "external_unmapped_nodes_count": len(ref["external_unmapped_nodes"]),
            "external_unmapped_edges_count": ref["external_unmapped_edges"],
            "ground_truth_corroboration_used": has_gt,
            "deviation_adjudication_counts": adjudication_counts,
            "adjudication_basis_counts": adjudication_basis_counts,
            "verification_tier_counts": verification_tier_counts,
            "gt_identity_diagnostics": gt_identity_diagnostics,
            "gt_identity_diagnostic_counts": gt_diag_counts,
            "gt_identity_diagnostic_occurrence_counts": dict(sorted(gt_diag_occ_counts.items())),
            "gt_identity_basis_occurrence_counts": dict(sorted(gt_basis_occ_counts.items())),
            "gt_identity_tier_occurrence_counts": dict(sorted(gt_tier_occ_counts.items())),
            "independently_source_verified_defect_count": 0,
            "legacy_adjudication_compat_note": (
                "VERIFIED_GRAPHIFY_OMISSION in deviation_adjudication_counts reflects "
                "verification_tier=GT_CORROBORATED_ONLY for frozen test compatibility."
            ),
            "symbols": sym_metrics,
            "symbols_by_language": syms_by_lang,
            "edges_by_relation": edge_all_metrics,
            "edges_cross_by_relation": edge_cross_metrics,
            "edges_cross_by_language_and_relation": edge_cross_by_lang_rel,
            "deferred_phase3_counts": {k: len(v) for k, v in sorted(ref["deferred_edges"].items())},
            "community_agreement": comm_metrics,
        },
        "deviation_ledger": ledger,
    }


_CORE_PRIORITY_FIELDS = (
    "corpus",
    "status",
    "adjudication",
    "kind",
    "relation",
    "track",
    "verification_tier",
    "rule_id",
    "adjudication_basis",
    "evidence_origin",
    "item",
    "evidence",
)


def bound_deviation_record(item: Any, max_bytes: int = MAX_RECORD_BYTES) -> dict[str, Any]:
    """Return a shallow-copied JSON-valid record whose complete serialized bytes <= max_bytes."""
    if not isinstance(item, dict):
        rec: dict[str, Any] = {"item": str(item), "record_truncated": True}
        was_truncated = True
    else:
        rec = dict(item)
        rec["record_truncated"] = False
        if _json_bytes(rec) <= max_bytes:
            return rec
        was_truncated = True

    rec["record_truncated"] = True

    # Step A: Trim or drop non-core extra fields first in deterministic reverse-sorted order.
    extra_keys = sorted((k for k in rec if k not in _CORE_PRIORITY_FIELDS and k != "record_truncated"), reverse=True)
    for k in extra_keys:
        if _json_bytes(rec) <= max_bytes:
            break
        val = rec[k]
        if isinstance(val, str):
            without = {kk: vv for kk, vv in rec.items() if kk != k}
            avail = max_bytes - _json_bytes(without) - (_json_bytes(k) + 2)
            if avail >= 32:
                rec[k], _ = _truncate_str_for_json_budget(val, avail)
                if _json_bytes(rec) <= max_bytes:
                    break
        rec.pop(k, None)

    # Step B: Trim evidence first (preserving item if evidence trim suffices; otherwise reserving item space).
    if _json_bytes(rec) > max_bytes and "evidence" in rec:
        ev_val = rec["evidence"]
        ev_str = ev_val if isinstance(ev_val, str) else json.dumps(ev_val, separators=(",", ":"))
        without = {kk: vv for kk, vv in rec.items() if kk != "evidence"}
        avail = max_bytes - _json_bytes(without) - (_json_bytes("evidence") + 2)
        if avail >= 16:
            trimmed, _ = _truncate_str_for_json_budget(ev_str, avail)
            rec["evidence"] = trimmed
        if _json_bytes(rec) > max_bytes:
            rec["evidence"], _ = _truncate_str_for_json_budget(ev_str, min(160, max(2, avail)))

    # Step C: Trim item to remaining budget.
    if _json_bytes(rec) > max_bytes and "item" in rec:
        it_val = rec["item"]
        it_str = it_val if isinstance(it_val, str) else json.dumps(it_val, separators=(",", ":"))
        without = {kk: vv for kk, vv in rec.items() if kk != "item"}
        avail = max_bytes - _json_bytes(without) - (_json_bytes("item") + 2)
        if avail >= 2:
            rec["item"], _ = _truncate_str_for_json_budget(it_str, avail)

    # Step D: Exact reverse-priority trim/drop pass across remaining core fields.
    if _json_bytes(rec) > max_bytes:
        for k in reversed(_CORE_PRIORITY_FIELDS):
            if _json_bytes(rec) <= max_bytes:
                break
            if k not in rec:
                continue
            val = rec[k]
            sval = val if isinstance(val, str) else json.dumps(val, separators=(",", ":"))
            without = {kk: vv for kk, vv in rec.items() if kk != k}
            avail = max_bytes - _json_bytes(without) - (_json_bytes(k) + 2)
            if avail >= 2:
                rec[k], _ = _truncate_str_for_json_budget(sval, avail)
            else:
                rec.pop(k, None)

    # Step E: Guaranteed valid-JSON minimal fallback within max_bytes.
    if _json_bytes(rec) > max_bytes:
        fallback: dict[str, Any] = {"record_truncated": True}
        for k in ("corpus", "status", "adjudication", "kind", "relation", "item", "evidence"):
            if isinstance(item, dict) and k in item:
                sval = item[k] if isinstance(item[k], str) else json.dumps(item[k], separators=(",", ":"))
                overhead = _json_bytes(fallback) + _json_bytes(k) + 2
                avail = max_bytes - overhead
                if avail >= 2:
                    fallback[k], _ = _truncate_str_for_json_budget(sval, min(avail, 128 if k not in ("item", "evidence") else avail))
        rec = fallback

    rec["record_truncated"] = was_truncated
    return rec


def expand_deviations(
    ledger_items: list[dict[str, Any]],
    offset: int,
    limit: int,
    max_page_bytes: int = HARD_STDOUT_CAP,
) -> dict[str, Any]:
    if isinstance(offset, bool) or not isinstance(offset, int) or offset < 0 or offset > MAX_PAGINATION_OFFSET:
        raise ValueError(f"offset must be an integer in [0, {MAX_PAGINATION_OFFSET}]")
    eff_limit = max(1, min(limit, MAX_PAGE_LIMIT))
    eff_offset = offset
    slice_items = ledger_items[eff_offset : eff_offset + eff_limit]
    page_items: list[dict[str, Any]] = []
    page_truncated = False

    def _build_page(items_list: list[dict[str, Any]], trunc_flag: bool) -> dict[str, Any]:
        next_off = eff_offset + len(items_list)
        rem = max(0, len(ledger_items) - next_off)
        return {
            "offset": eff_offset,
            "limit": eff_limit,
            "next_offset": next_off,
            "remaining_items": rem,
            "omitted_count": rem,
            "page_truncated": trunc_flag,
            "items": items_list,
        }

    for raw_item in slice_items:
        rec = bound_deviation_record(raw_item, MAX_RECORD_BYTES)
        cand_items = page_items + [rec]
        cand_page = _build_page(cand_items, True)
        if _json_bytes(cand_page) + 1 <= max_page_bytes:
            page_items.append(rec)
            continue
        if not page_items:
            # First record could only exceed max_page_bytes if max_page_bytes < MAX_RECORD_BYTES + envelope;
            # re-bound against available page budget so forward progress is still guaranteed.
            env_bytes = _json_bytes(_build_page([], True))
            rec = bound_deviation_record(raw_item, max(64, max_page_bytes - env_bytes - 4))
            cand_page = _build_page([rec], True)
            if _json_bytes(cand_page) + 1 <= max_page_bytes:
                page_items.append(rec)
                continue
        page_truncated = True
        break

    if len(page_items) < len(slice_items):
        page_truncated = True
    return _build_page(page_items, page_truncated)


def run_self_tests() -> int:
    # 1. Zero-denominator (0/0) reports None (N/A), never 1.0
    m0 = compute_prf1_multiset(Counter(), Counter())
    assert m0["precision"] is None and m0["recall"] is None and m0["status"] == "NA_ZERO_DENOM"

    # 2. Empty-gold + extra-pred scores precision=0.0 and FAILS gate
    cand_spurious = {
        "nodes": [
            {"id": "n1", "source_file": "a.py", "label": "f", "language": "python", "community": 1},
            {"id": "n2", "source_file": "b.py", "label": "g", "language": "python", "community": 1},
        ],
        "links": [{"source": "n1", "target": "n2", "relation": "inherits", "cross_file": True, "language": "python"}],
    }
    gt_empty_inh = {
        "language": "python",
        "annotated_relations": ["calls"],
        "symbols": [
            {"file": "a.py", "name": "f", "language": "python", "community": "c1"},
            {"file": "b.py", "name": "g", "language": "python", "community": "c1"},
        ],
        "edges": [],
    }
    r_spur = evaluate_track2(cand_spurious, gt_empty_inh, "self_test_spurious")
    assert r_spur["edges_cross_by_relation"]["inherits"]["precision"] == 0.0
    assert r_spur["verdict"] == "HOLD"

    # 3. Macro-averaging anti-gaming: 100% Python + 50% Rust MUST FAIL
    cand_macro = {
        "nodes": [
            {"id": "p1", "source_file": "a.py", "label": "p1", "language": "python", "community": 1},
            {"id": "r1", "source_file": "a.rs", "label": "r1", "language": "rust", "community": 2},
        ],
        "links": [],
    }
    gt_macro = {
        "language": "polyglot",
        "annotated_relations": [],
        "symbols": [
            {"file": "a.py", "name": "p1", "language": "python", "community": "p"},
            {"file": "a.rs", "name": "r1", "language": "rust", "community": "r"},
            {"file": "a.rs", "name": "r2", "language": "rust", "community": "r"},
        ],
        "edges": [],
    }
    r_macro = evaluate_track2(cand_macro, gt_macro, "self_test_macro")
    assert r_macro["symbols_by_language"]["python"]["recall"] == 1.0
    assert r_macro["symbols_by_language"]["rust"]["recall"] == 0.5
    assert r_macro["verdict"] == "HOLD"

    # 4. Single-relation failure (calls=1.0, inherits=0.5) MUST FAIL
    cand_rel = {
        "nodes": [
            {"id": "a", "source_file": "a.py", "label": "a", "language": "python", "community": 1},
            {"id": "b", "source_file": "b.py", "label": "b", "language": "python", "community": 1},
            {"id": "c", "source_file": "b.py", "label": "c", "language": "python", "community": 1},
        ],
        "links": [
            {"source": "a", "target": "b", "relation": "calls", "cross_file": True, "language": "python"},
            {"source": "a", "target": "b", "relation": "inherits", "cross_file": True, "language": "python"},
        ],
    }
    gt_rel = {
        "language": "python",
        "annotated_relations": ["calls", "inherits"],
        "symbols": [
            {"file": "a.py", "name": "a", "language": "python", "community": "c1"},
            {"file": "b.py", "name": "b", "language": "python", "community": "c1"},
            {"file": "b.py", "name": "c", "language": "python", "community": "c1"},
        ],
        "edges": [
            {"source": "a.py::a", "target": "b.py::b", "relation": "calls", "cross_file": True, "language": "python"},
            {"source": "a.py::a", "target": "b.py::b", "relation": "inherits", "cross_file": True, "language": "python"},
            {"source": "a.py::a", "target": "b.py::c", "relation": "inherits", "cross_file": True, "language": "python"},
        ],
    }
    r_rel = evaluate_track2(cand_rel, gt_rel, "self_test_rel")
    assert r_rel["edges_cross_by_relation"]["calls"]["f1"] == 1.0
    assert r_rel["edges_cross_by_relation"]["inherits"]["recall"] == 0.5
    assert r_rel["verdict"] == "HOLD"

    # 5. Community relabeling invariance
    ref_c = {"a": "c1", "b": "c1", "c": "c2", "d": "c2"}
    m1 = compute_community_agreement({"a": "1", "b": "1", "c": "2", "d": "2"}, ref_c, 4)
    m2 = compute_community_agreement({"a": "99", "b": "99", "c": "42", "d": "42"}, ref_c, 4)
    assert m1 == m2 and m1["ari"] == 1.0 and m1["pairwise_f1"] == 1.0

    # 6. Degenerate partitions (all-same & all-singleton) yield ARI == 0.0
    m_all1 = compute_community_agreement({"a": "1", "b": "1", "c": "1", "d": "1"}, ref_c, 4)
    m_sing = compute_community_agreement({"a": "1", "b": "2", "c": "3", "d": "4"}, ref_c, 4)
    assert m_all1["ari"] == 0.0 and m_sing["ari"] == 0.0

    # 7. W7 pagination, full serialized record cap, escaping, error & fallback bounds
    big_items = [
        {
            "corpus": "phase2a6_polyglot_workspace",
            "track": "track1b",
            "kind": "edge",
            "relation": "imports_from",
            "item": "x" * 2500,
            "status": "EXTRA_IN_JEV",
            "adjudication": "UNREVIEWED_CANDIDATE_EXTRA",
            "rule_id": "R2_METHOD_AND_MODULE_RECONSTRUCTION",
            "evidence": "ts/client.ts:L42",
        }
        for _ in range(10)
    ]
    page = expand_deviations(big_items, offset=0, limit=20)
    page_bytes = len((json.dumps(page, separators=(",", ":")) + "\n").encode("utf-8"))
    assert page_bytes <= HARD_STDOUT_CAP
    assert len(page["items"]) > 0
    assert all(
        it["record_truncated"] and _json_bytes(it) <= MAX_RECORD_BYTES
        for it in page["items"]
    )
    # Oversized evidence & escaping on first record
    esc_items = [
        {
            "corpus": "c",
            "status": "EXTRA",
            "item": "\"\\\n🚀" * 300,
            "evidence": "E" * 5000,
            "extra_blob": "B" * 2000,
        }
    ]
    esc_page = expand_deviations(esc_items, offset=0, limit=20)
    assert len((json.dumps(esc_page, separators=(",", ":")) + "\n").encode("utf-8")) <= HARD_STDOUT_CAP
    assert len(esc_page["items"]) == 1
    assert esc_page["items"][0]["record_truncated"] is True
    assert _json_bytes(esc_page["items"][0]) <= MAX_RECORD_BYTES
    # Empty ledger and past-end terminal page
    empty_page = expand_deviations([], offset=0, limit=20)
    assert empty_page["items"] == [] and empty_page["next_offset"] == 0 and empty_page["remaining_items"] == 0
    term_page = expand_deviations(big_items, offset=99, limit=20)
    assert term_page["items"] == [] and term_page["next_offset"] == 99 and term_page["remaining_items"] == 0
    # Reject oversized/negative offsets (W7-V01)
    for bad_off in (-1, 10**2100):
        raised = False
        try:
            expand_deviations([], offset=bad_off, limit=20)
        except ValueError:
            raised = True
        assert raised, f"expected ValueError for offset={bad_off}"
    # Multi-page forward progress across all 10 items
    seen_count = 0
    off = 0
    while off < len(big_items):
        pg = expand_deviations(big_items, offset=off, limit=50)
        assert len((json.dumps(pg, separators=(",", ":")) + "\n").encode("utf-8")) <= HARD_STDOUT_CAP
        assert pg["next_offset"] > off
        seen_count += len(pg["items"])
        off = pg["next_offset"]
    assert seen_count == len(big_items)

    # 8. Unmatched ambiguous Graphify .method() node & edge stay in Track 1B denominators
    ambig_graphify = {
        "nodes": [
            {"id": "c1", "source_file": "a.py", "label": "C1"},
            {"id": "c2", "source_file": "a.py", "label": "C2"},
            {"id": "m", "source_file": "a.py", "label": ".run()"},
            {"id": "caller", "source_file": "b.py", "label": "go"},
        ],
        "links": [
            {"source": "c1", "target": "m", "relation": "method"},
            {"source": "c2", "target": "m", "relation": "method"},
            {"source": "caller", "target": "m", "relation": "calls"},
        ],
    }
    norm_amb = normalize_graphify_audited(ambig_graphify)
    assert sum(norm_amb["symbols"].values()) == 4
    assert sum(norm_amb["edges_cross"]["calls"].values()) == 1

    # 9. Track 1B per-lang/per-relation cross-file reporting & threshold verdict
    import tempfile
    with tempfile.TemporaryDirectory() as td:
        cand_p = Path(td) / "cand.json"
        ref_p = Path(td) / "ref.json"
        cand_p.write_text(json.dumps({"nodes": [{"id": "a", "source_file": "a.py", "label": "go", "language": "python"}], "links": []}))
        ref_p.write_text(json.dumps(ambig_graphify))
        t1_rep = evaluate_track1(cand_p, ref_p, "self_t1", Path(__file__).with_name("normalize_and_compare.py"))
        assert t1_rep["report_status"] == "REPORTED"
        assert t1_rep["track1b_threshold_verdict"] == "HOLD"
        assert t1_rep["track1b_audited"]["edges_cross_by_language_and_relation"]["python"]["calls"]["gold"] == 1

    # 10. Canonical identity multiplicity (overloads with distinct sig_hash must not collapse)
    cand_ov = {
        "nodes": [
            {"id": "k1", "source_file": "svc.ts", "label": "Svc.run", "sig_hash": "sigA", "language": "typescript", "community": 1},
            {"id": "k2", "source_file": "svc.ts", "label": "Svc.run", "sig_hash": "sigB", "language": "typescript", "community": 1},
        ],
        "links": [],
    }
    gt_ov = {
        "language": "typescript",
        "annotated_relations": [],
        "symbols": [{"file": "svc.ts", "name": "Svc.run#sigA", "language": "typescript", "community": "c1"}],
        "edges": [],
    }
    r_ov = evaluate_track2(cand_ov, gt_ov, "self_test_overload")
    assert r_ov["symbols_overall"]["pred"] == 2
    assert r_ov["symbols_overall"]["tp"] == 1
    assert r_ov["symbols_overall"]["precision"] == 0.5
    assert r_ov["verdict"] == "HOLD"

    # 11. Unexpected unresolved_references entry fails Track 2
    cand_unres = {
        "nodes": [{"id": "a", "source_file": "a.py", "label": "f", "language": "python", "community": 1}],
        "links": [],
        "unresolved_references": [{"file": "a.py", "kind": "Call", "reason": "UnboundName", "raw_target": "missing_fn"}],
    }
    gt_unres = {
        "language": "python",
        "annotated_relations": [],
        "symbols": [{"file": "a.py", "name": "f", "language": "python", "community": "c1"}],
        "edges": [],
        "expected_unresolved": [],
    }
    r_unres = evaluate_track2(cand_unres, gt_unres, "self_test_unres")
    assert r_unres["unresolved_verification"]["status"] == "HOLD"
    assert r_unres["verdict"] == "HOLD"

    # 12. Track 1B zero-denominator spurious edges MUST yield HOLD
    with tempfile.TemporaryDirectory() as td2:
        cand_p2 = Path(td2) / "cand.json"
        ref_p2 = Path(td2) / "ref.json"
        gt_p2 = Path(td2) / "gt.json"
        cand_p2.write_text(json.dumps({
            "nodes": [
                {"id": "a", "source_file": "a.py", "label": "f", "language": "python", "community": 1},
                {"id": "b", "source_file": "b.py", "label": "g", "language": "python", "community": 1},
            ],
            "links": [
                {"source": "a", "target": "b", "relation": "references", "cross_file": True, "language": "python"},
            ],
        }))
        ref_p2.write_text(json.dumps({
            "nodes": [
                {"id": "a", "source_file": "a.py", "label": "f"},
                {"id": "b", "source_file": "b.py", "label": "g"},
            ],
            "links": [],
        }))
        gt_p2.write_text(json.dumps({
            "language": "python",
            "symbols": [
                {"file": "a.py", "name": "f", "language": "python", "community": "c1"},
                {"file": "b.py", "name": "g", "language": "python", "community": "c1"},
            ],
            "edges": [
                {"source": "a.py::f", "target": "b.py::g", "relation": "references", "cross_file": True, "language": "python"},
            ],
        }))
        t1_spur = evaluate_track1(cand_p2, ref_p2, "self_t1_spur", Path(__file__).with_name("normalize_and_compare.py"))
        assert t1_spur["track1b_threshold_verdict"] == "HOLD"
        assert "spurious_cross_edges:python:references=1" in t1_spur["track1b_failed_checks"]
        assert t1_spur["track1b_audited"]["deviation_adjudication_counts"]["UNREVIEWED_CANDIDATE_EXTRA"] == 1

        # 13. Ground-truth adjudication distinguishes verified Graphify omissions without changing denominators
        t1_gt = evaluate_track1(
            cand_p2,
            ref_p2,
            "self_t1_gt",
            Path(__file__).with_name("normalize_and_compare.py"),
            ground_truth_path=gt_p2,
        )
        assert t1_gt["track1b_threshold_verdict"] == "HOLD"
        assert t1_gt["track1b_audited"]["edges_cross_by_language_and_relation"]["python"]["references"] == t1_spur["track1b_audited"]["edges_cross_by_language_and_relation"]["python"]["references"]
        assert t1_gt["track1b_audited"]["deviation_adjudication_counts"]["VERIFIED_GRAPHIFY_OMISSION"] == 1

        # 14. Multiset excess adjudication (excess JEV copy vs GT -> CANDIDATE_EXTRA_NOT_IN_GROUND_TRUTH;
        #     excess Graphify copy vs GT -> GT_CORROBORATED_GRAPHIFY_EXTRA)
        cand_m = Path(td2) / "cand_m.json"
        ref_m = Path(td2) / "ref_m.json"
        gt_m = Path(td2) / "gt_m.json"
        cand_m.write_text(json.dumps({
            "nodes": [
                {"id": "a1", "source_file": "a.py", "start_line": 10, "label": "f", "language": "python", "community": 1},
                {"id": "a2", "source_file": "a.py", "start_line": 10, "label": "f", "language": "python", "community": 1},
                {"id": "b1", "source_file": "b.py", "start_line": 20, "label": "g", "language": "python", "community": 1},
            ],
            "links": [],
        }))
        ref_m.write_text(json.dumps({
            "nodes": [
                {"id": "b1", "source_file": "b.py", "label": "g", "source_location": "L20"},
                {"id": "b2", "source_file": "b.py", "label": "g", "source_location": "L21"},
            ],
            "links": [],
        }))
        gt_m.write_text(json.dumps({
            "language": "python",
            "symbols": [
                {"file": "a.py", "name": "f", "language": "python", "community": "c1"},
                {"file": "b.py", "name": "g", "language": "python", "community": "c1"},
            ],
            "edges": [],
        }))
        t1_multi = evaluate_track1(cand_m, ref_m, "self_t1_multi", Path(__file__).with_name("normalize_and_compare.py"), ground_truth_path=gt_m)
        adj_m = t1_multi["track1b_audited"]["deviation_adjudication_counts"]
        assert adj_m["VERIFIED_GRAPHIFY_OMISSION"] == 1
        assert adj_m["CANDIDATE_EXTRA_NOT_IN_GROUND_TRUTH"] == 1
        assert adj_m["GT_CORROBORATED_GRAPHIFY_EXTRA"] == 1
        assert t1_multi["track1b_audited"]["independently_source_verified_defect_count"] == 0
        assert any(d["evidence"] == "a.py:L10" and d["verification_tier"] == "GT_CORROBORATED_ONLY" for d in t1_multi["deviation_ledger"])

        # 15. #sig_hash overload mismatch vs GT must NOT be rewarded as VERIFIED_GRAPHIFY_OMISSION
        cand_s = Path(td2) / "cand_s.json"
        ref_s = Path(td2) / "ref_s.json"
        gt_s = Path(td2) / "gt_s.json"
        cand_s.write_text(json.dumps({
            "nodes": [{"id": "k1", "source_file": "svc.ts", "start_line": 5, "label": "Svc.run", "sig_hash": "sigB", "language": "typescript", "community": 1}],
            "links": [],
        }))
        ref_s.write_text(json.dumps({"nodes": [], "links": []}))
        gt_s.write_text(json.dumps({
            "language": "typescript",
            "symbols": [{"file": "svc.ts", "name": "Svc.run#sigA", "language": "typescript", "community": "c1"}],
            "edges": [],
        }))
        t1_sig = evaluate_track1(cand_s, ref_s, "self_t1_sig", Path(__file__).with_name("normalize_and_compare.py"), ground_truth_path=gt_s)
        adj_s = t1_sig["track1b_audited"]["deviation_adjudication_counts"]
        assert adj_s.get("VERIFIED_GRAPHIFY_OMISSION", 0) == 0
        assert adj_s["CANDIDATE_EXTRA_NOT_IN_GROUND_TRUTH"] == 1

        # WS1 Check 1: Per-file Rust `::` vs Python/TS `.` normalization in polyglot corpus (is_rust=False)
        poly_ref = {
            "nodes": [
                {"id": "rc", "source_file": "rs/src/lib.rs", "label": "Job"},
                {"id": "rm", "source_file": "rs/src/lib.rs", "label": ".run()"},
                {"id": "pc", "source_file": "py/api.py", "label": "Auth"},
                {"id": "pm", "source_file": "py/api.py", "label": ".check()"},
            ],
            "links": [
                {"source": "rc", "target": "rm", "relation": "method"},
                {"source": "pc", "target": "pm", "relation": "method"},
            ],
        }
        poly_norm = normalize_graphify_audited(poly_ref, is_rust=False)
        assert ("rs/src/lib.rs", "Job::run") in poly_norm["symbols"]
        assert ("py/api.py", "Auth.check") in poly_norm["symbols"]

        # WS1 Check 2: Mixed signed/unsigned GT on same base + single-consumption
        cand_mix = Path(td2) / "cand_mix.json"
        ref_mix = Path(td2) / "ref_mix.json"
        gt_mix = Path(td2) / "gt_mix.json"
        cand_mix.write_text(json.dumps({
            "nodes": [
                {"id": "k1", "source_file": "svc.ts", "start_line": 1, "label": "Svc.run", "sig_hash": "sigA", "language": "typescript"},
                {"id": "k2", "source_file": "svc.ts", "start_line": 2, "label": "Svc.run", "sig_hash": "sigX", "language": "typescript"},
            ],
            "links": [],
        }))
        ref_mix.write_text(json.dumps({"nodes": [], "links": []}))
        gt_mix.write_text(json.dumps({
            "language": "typescript",
            "symbols": [
                {"file": "svc.ts", "name": "Svc.run#sigA", "language": "typescript"},
                {"file": "svc.ts", "name": "Svc.run", "language": "typescript"},
            ],
            "edges": [],
        }))
        t1_mix = evaluate_track1(cand_mix, ref_mix, "ws1_mix", Path(__file__).with_name("normalize_and_compare.py"), ground_truth_path=gt_mix)
        adj_mix = t1_mix["track1b_audited"]["deviation_adjudication_counts"]
        assert adj_mix.get("VERIFIED_GRAPHIFY_OMISSION") == 1
        assert adj_mix.get("AMBIGUOUS_OVERLOAD_UNADJUDICATED") == 1

        # WS1 Check 3: Equal-cardinality wrong-signature symbol (stripped cand == ref == 1)
        # preserves frozen Track 1B stripped metrics/ledger while surfacing exact GT identity diagnostics.
        cand_sym_om = Path(td2) / "cand_sym_om.json"
        ref_sym_om = Path(td2) / "ref_sym_om.json"
        gt_sym_om = Path(td2) / "gt_sym_om.json"
        cand_sym_om.write_text(json.dumps({
            "nodes": [
                {"id": "k0", "source_file": "svc.ts", "start_line": 1, "label": "Svc", "language": "typescript"},
                {"id": "k1", "source_file": "svc.ts", "start_line": 2, "label": "Svc.run", "sig_hash": "wrongSig", "language": "typescript"},
            ],
            "links": [],
        }))
        ref_sym_om.write_text(json.dumps({
            "nodes": [
                {"id": "r1", "source_file": "svc.ts", "label": "Svc"},
                {"id": "r2", "source_file": "svc.ts", "label": ".run()"},
            ],
            "links": [{"source": "r1", "target": "r2", "relation": "method"}],
        }))
        gt_sym_om.write_text(json.dumps({
            "language": "typescript",
            "symbols": [
                {"file": "svc.ts", "name": "Svc", "language": "typescript"},
                {"file": "svc.ts", "name": "Svc.run#sigA", "language": "typescript"},
            ],
            "edges": [],
        }))
        t1_sym_om = evaluate_track1(cand_sym_om, ref_sym_om, "ws1_sym_om", Path(__file__).with_name("normalize_and_compare.py"), ground_truth_path=gt_sym_om)
        assert t1_sym_om["track1b_audited"]["symbols"]["f1"] == 1.0
        assert t1_sym_om["deviation_ledger"] == []
        sym_diags = t1_sym_om["track1b_audited"]["gt_identity_diagnostics"]
        assert [(d["status"], d["item"], d["count"], d["masked_by_stripped_match"]) for d in sym_diags] == [
            ("GT_CONFIRMED_SIGNATURE_MISMATCH_CANDIDATE", "svc.ts::Svc.run#wrongSig", 1, True),
            ("GT_SIGNATURE_OMISSION_VS_CANDIDATE", "svc.ts::Svc.run#sigA", 1, True),
        ]
        assert sym_diags[0]["adjudication_basis"] == "CONFIRMED_SIGNATURE_MISMATCH_VS_GROUND_TRUTH"
        assert sym_diags[0]["verification_tier"] == "GT_CORROBORATED_ONLY"
        assert sym_diags[0]["expected_gt_identities"] == {"svc.ts::Svc.run#sigA": 1}

        # WS1 Check 4: Equal-cardinality AND unequal-cardinality wrong-signature edges
        cand_eq_e = Path(td2) / "cand_eq_e.json"
        ref_eq_e = Path(td2) / "ref_eq_e.json"
        gt_eq_e = Path(td2) / "gt_eq_e.json"
        cand_eq_e.write_text(json.dumps({
            "nodes": [
                {"id": "a", "source_file": "a.ts", "label": "go", "language": "typescript"},
                {"id": "b", "source_file": "b.ts", "label": "Svc.run", "sig_hash": "wrong", "language": "typescript"},
            ],
            "links": [
                {"source": "a", "target": "b", "relation": "calls", "cross_file": True, "language": "typescript"},
            ],
        }))
        ref_eq_e.write_text(json.dumps({
            "nodes": [
                {"id": "a", "source_file": "a.ts", "label": "go"},
                {"id": "c", "source_file": "b.ts", "label": "Svc"},
                {"id": "m1", "source_file": "b.ts", "label": ".run()"},
            ],
            "links": [
                {"source": "c", "target": "m1", "relation": "method"},
                {"source": "a", "target": "m1", "relation": "calls"},
            ],
        }))
        gt_eq_e.write_text(json.dumps({
            "language": "typescript",
            "symbols": [
                {"file": "a.ts", "name": "go"},
                {"file": "b.ts", "name": "Svc.run#sig1"},
            ],
            "edges": [
                {"source": "a.ts::go", "target": "b.ts::Svc.run#sig1", "relation": "calls", "cross_file": True},
            ],
        }))
        t1_eq_e = evaluate_track1(cand_eq_e, ref_eq_e, "ws1_eq_e", Path(__file__).with_name("normalize_and_compare.py"), ground_truth_path=gt_eq_e)
        eq_e_diags = [d for d in t1_eq_e["track1b_audited"]["gt_identity_diagnostics"] if d["kind"] == "edge"]
        assert [(d["status"], d["item"], d["count"], d["masked_by_stripped_match"]) for d in eq_e_diags] == [
            ("GT_CONFIRMED_SIGNATURE_MISMATCH_CANDIDATE", "a.ts::go -> b.ts::Svc.run#wrong", 1, True),
            ("GT_SIGNATURE_OMISSION_VS_CANDIDATE", "a.ts::go -> b.ts::Svc.run#sig1", 1, True),
        ]

        cand_eo = Path(td2) / "cand_eo.json"
        ref_eo = Path(td2) / "ref_eo.json"
        gt_eo = Path(td2) / "gt_eo.json"
        cand_eo.write_text(json.dumps({
            "nodes": [
                {"id": "a", "source_file": "a.ts", "label": "go", "language": "typescript"},
                {"id": "b", "source_file": "b.ts", "label": "Svc.run", "sig_hash": "wrong", "language": "typescript"},
            ],
            "links": [
                {"source": "a", "target": "b", "relation": "calls", "cross_file": True, "language": "typescript"},
            ],
        }))
        ref_eo.write_text(json.dumps({
            "nodes": [
                {"id": "a", "source_file": "a.ts", "label": "go"},
                {"id": "c", "source_file": "b.ts", "label": "Svc"},
                {"id": "m1", "source_file": "b.ts", "label": ".run()"},
                {"id": "m2", "source_file": "b.ts", "label": ".run()"},
            ],
            "links": [
                {"source": "c", "target": "m1", "relation": "method"},
                {"source": "c", "target": "m2", "relation": "method"},
                {"source": "a", "target": "m1", "relation": "calls"},
                {"source": "a", "target": "m2", "relation": "calls"},
            ],
        }))
        gt_eo.write_text(json.dumps({
            "language": "typescript",
            "symbols": [
                {"file": "a.ts", "name": "go"},
                {"file": "b.ts", "name": "Svc.run#sig1"},
                {"file": "b.ts", "name": "Svc.run#sig2"},
            ],
            "edges": [
                {"source": "a.ts::go", "target": "b.ts::Svc.run#sig1", "relation": "calls", "cross_file": True},
                {"source": "a.ts::go", "target": "b.ts::Svc.run#sig2", "relation": "calls", "cross_file": True},
            ],
        }))
        t1_eo = evaluate_track1(cand_eo, ref_eo, "ws1_eo", Path(__file__).with_name("normalize_and_compare.py"), ground_truth_path=gt_eo)
        assert any(
            d["kind"] == "edge"
            and d["item"] == "a.ts::go -> b.ts::Svc.run"
            and d["adjudication"] == "CANDIDATE_OMISSION_VS_GROUND_TRUTH"
            for d in t1_eo["deviation_ledger"]
        )
        eo_diags = [d for d in t1_eo["track1b_audited"]["gt_identity_diagnostics"] if d["kind"] == "edge"]
        assert [(d["status"], d["item"], d["count"]) for d in eo_diags] == [
            ("GT_CONFIRMED_SIGNATURE_MISMATCH_CANDIDATE", "a.ts::go -> b.ts::Svc.run#wrong", 1),
            ("GT_SIGNATURE_OMISSION_VS_CANDIDATE", "a.ts::go -> b.ts::Svc.run#sig1", 1),
            ("GT_SIGNATURE_OMISSION_VS_CANDIDATE", "a.ts::go -> b.ts::Svc.run#sig2", 1),
        ]

        # WS1 Check 5: Duplicate edge occurrences + single consumption (1 GT edge backs only 1 extra, 2nd is CANDIDATE_EXTRA_NOT_IN_GROUND_TRUTH)
        cand_dup = Path(td2) / "cand_dup.json"
        ref_dup = Path(td2) / "ref_dup.json"
        gt_dup = Path(td2) / "gt_dup.json"
        cand_dup.write_text(json.dumps({
            "nodes": [
                {"id": "a", "source_file": "a.py", "label": "f", "language": "python"},
                {"id": "b", "source_file": "b.py", "label": "g", "language": "python"},
            ],
            "links": [
                {"source": "a", "target": "b", "relation": "calls", "cross_file": True, "site_line": 3},
                {"source": "a", "target": "b", "relation": "calls", "cross_file": True, "site_line": 4},
            ],
        }))
        ref_dup.write_text(json.dumps({
            "nodes": [
                {"id": "a", "source_file": "a.py", "label": "f"},
                {"id": "b", "source_file": "b.py", "label": "g"},
            ],
            "links": [],
        }))
        gt_dup.write_text(json.dumps({
            "language": "python",
            "symbols": [{"file": "a.py", "name": "f"}, {"file": "b.py", "name": "g"}],
            "edges": [{"source": "a.py::f", "target": "b.py::g", "relation": "calls", "cross_file": True}],
        }))
        t1_dup = evaluate_track1(cand_dup, ref_dup, "ws1_dup", Path(__file__).with_name("normalize_and_compare.py"), ground_truth_path=gt_dup)
        adj_dup = t1_dup["track1b_audited"]["deviation_adjudication_counts"]
        assert adj_dup["VERIFIED_GRAPHIFY_OMISSION"] == 1
        assert adj_dup["CANDIDATE_EXTRA_NOT_IN_GROUND_TRUTH"] == 1

        # WS1 Check 6: Structural semantic/policy disagreement (import type swap + module-vs-symbol + constructor call)
        cand_pol = Path(td2) / "cand_pol.json"
        ref_pol = Path(td2) / "ref_pol.json"
        gt_pol = Path(td2) / "gt_pol.json"
        cand_pol.write_text(json.dumps({
            "nodes": [
                {"id": "m1", "source_file": "a.ts", "label": "<module>", "is_module": True, "language": "typescript"},
                {"id": "f1", "source_file": "a.ts", "label": "go", "language": "typescript"},
                {"id": "m2", "source_file": "b.ts", "label": "<module>", "is_module": True, "language": "typescript"},
                {"id": "t1", "source_file": "b.ts", "label": "Ty", "language": "typescript"},
                {"id": "c1", "source_file": "b.ts", "label": "Cls", "language": "typescript"},
                {"id": "cm", "source_file": "b.ts", "label": "Cls.run", "language": "typescript"},
            ],
            "links": [
                {"source": "m1", "target": "t1", "relation": "references", "cross_file": True, "site_line": 1},
                {"source": "m1", "target": "c1", "relation": "imports_from", "cross_file": True, "site_line": 2},
                {"source": "f1", "target": "cm", "relation": "calls", "cross_file": True, "site_line": 5},
            ],
        }))
        ref_pol.write_text(json.dumps({
            "nodes": [
                {"id": "m1", "source_file": "a.ts", "label": "a.ts"},
                {"id": "f1", "source_file": "a.ts", "label": "go()"},
                {"id": "m2", "source_file": "b.ts", "label": "b.ts"},
                {"id": "t1", "source_file": "b.ts", "label": "Ty"},
                {"id": "c1", "source_file": "b.ts", "label": "Cls"},
            ],
            "links": [
                {"source": "m1", "target": "t1", "relation": "imports", "source_location": "L1"},
                {"source": "m1", "target": "m2", "relation": "imports", "source_location": "L2"},
                {"source": "f1", "target": "c1", "relation": "calls", "source_location": "L5"},
            ],
        }))
        gt_pol.write_text(json.dumps({
            "language": "typescript",
            "symbols": [
                {"file": "a.ts", "name": "go"},
                {"file": "b.ts", "name": "Ty"},
                {"file": "b.ts", "name": "Cls"},
                {"file": "b.ts", "name": "Cls.run"},
            ],
            "edges": [
                {"source": "a.ts::<module>", "target": "b.ts::Ty", "relation": "references", "cross_file": True},
                {"source": "a.ts::<module>", "target": "b.ts::Cls", "relation": "imports_from", "cross_file": True},
                {"source": "a.ts::go", "target": "b.ts::Cls.run", "relation": "calls", "cross_file": True},
            ],
        }))
        t1_pol = evaluate_track1(cand_pol, ref_pol, "ws1_pol", Path(__file__).with_name("normalize_and_compare.py"), ground_truth_path=gt_pol)
        pol_reasons = {d.get("policy_reason") for d in t1_pol["deviation_ledger"] if d.get("policy_reason")}
        assert pol_reasons == {
            "cross_relation_import_type_vs_references",
            "module_vs_symbol_import_granularity",
            "js_ts_constructor_call_policy",
        }

        # WS1 Check 7: Verification tier & evidence_origin separation (no independent source claim from GT alone)
        assert t1_pol["track1b_audited"]["independently_source_verified_defect_count"] == 0
        assert "STRUCTURAL_POLICY_DIFF" in t1_pol["track1b_audited"]["verification_tier_counts"]
        assert t1_spur["track1b_audited"]["verification_tier_counts"] == {"UNREVIEWED": 1}

        # WS1 Check 8: Equal-cardinality mixed signed/unsigned GT & overload ambiguity
        cand_eq_mix = Path(td2) / "cand_eq_mix.json"
        ref_eq_mix = Path(td2) / "ref_eq_mix.json"
        gt_eq_mix = Path(td2) / "gt_eq_mix.json"
        cand_eq_mix.write_text(json.dumps({
            "nodes": [
                {"id": "k1", "source_file": "svc.ts", "label": "Svc.run", "sig_hash": "sigA", "language": "typescript"},
                {"id": "k2", "source_file": "svc.ts", "label": "Svc.run", "sig_hash": "sigX", "language": "typescript"},
            ],
            "links": [],
        }))
        ref_eq_mix.write_text(json.dumps({
            "nodes": [
                {"id": "r1", "source_file": "svc.ts", "label": "Svc.run"},
                {"id": "r2", "source_file": "svc.ts", "label": "Svc.run"},
            ],
            "links": [],
        }))
        gt_eq_mix.write_text(json.dumps({
            "language": "typescript",
            "symbols": [
                {"file": "svc.ts", "name": "Svc.run#sigA", "language": "typescript"},
                {"file": "svc.ts", "name": "Svc.run", "language": "typescript"},
            ],
            "edges": [],
        }))
        t1_eq_mix = evaluate_track1(cand_eq_mix, ref_eq_mix, "ws1_eq_mix", Path(__file__).with_name("normalize_and_compare.py"), ground_truth_path=gt_eq_mix)
        assert t1_eq_mix["deviation_ledger"] == []
        mix_diags = t1_eq_mix["track1b_audited"]["gt_identity_diagnostics"]
        assert len(mix_diags) == 1
        assert mix_diags[0]["status"] == "GT_OVERLOAD_AMBIGUITY_VS_GROUND_TRUTH"
        assert mix_diags[0]["count"] == 1
        assert mix_diags[0]["candidate_identities"] == {"svc.ts::Svc.run#sigX": 1}
        assert mix_diags[0]["masked_by_stripped_match"] is True
        assert mix_diags[0]["verification_tier"] == "AMBIGUOUS_UNADJUDICATED"

        # Multi-variant overload ambiguity vs single unsigned GT slot
        cand_ov2 = Path(td2) / "cand_ov2.json"
        ref_ov2 = Path(td2) / "ref_ov2.json"
        gt_ov2 = Path(td2) / "gt_ov2.json"
        cand_ov2.write_text(json.dumps({
            "nodes": [
                {"id": "k1", "source_file": "svc.ts", "label": "f", "sig_hash": "sigA", "language": "typescript"},
                {"id": "k2", "source_file": "svc.ts", "label": "f", "sig_hash": "sigB", "language": "typescript"},
            ],
            "links": [],
        }))
        ref_ov2.write_text(json.dumps({
            "nodes": [
                {"id": "r1", "source_file": "svc.ts", "label": "f"},
                {"id": "r2", "source_file": "svc.ts", "label": "f"},
            ],
            "links": [],
        }))
        gt_ov2.write_text(json.dumps({
            "language": "typescript",
            "symbols": [{"file": "svc.ts", "name": "f", "language": "typescript"}],
            "edges": [],
        }))
        t1_ov2 = evaluate_track1(cand_ov2, ref_ov2, "ws1_ov2", Path(__file__).with_name("normalize_and_compare.py"), ground_truth_path=gt_ov2)
        ov2_diags = t1_ov2["track1b_audited"]["gt_identity_diagnostics"]
        assert len(ov2_diags) == 1
        assert ov2_diags[0]["status"] == "GT_OVERLOAD_AMBIGUITY_VS_GROUND_TRUTH"
        assert ov2_diags[0]["count"] == 1
        assert ov2_diags[0]["excess_unbacked_count"] == 1
        assert ov2_diags[0]["candidate_identities"] == {"svc.ts::f#sigA": 1, "svc.ts::f#sigB": 1}

        # WS1 Check 9: Duplicate signed occurrences & single consumption
        cand_dups = Path(td2) / "cand_dups.json"
        ref_dups = Path(td2) / "ref_dups.json"
        gt_dups = Path(td2) / "gt_dups.json"
        cand_dups.write_text(json.dumps({
            "nodes": [
                {"id": "k1", "source_file": "svc.ts", "label": "Svc.run", "sig_hash": "sigA", "language": "typescript"},
                {"id": "k2", "source_file": "svc.ts", "label": "Svc.run", "sig_hash": "sigA", "language": "typescript"},
            ],
            "links": [],
        }))
        ref_dups.write_text(json.dumps({
            "nodes": [
                {"id": "r1", "source_file": "svc.ts", "label": "Svc.run"},
                {"id": "r2", "source_file": "svc.ts", "label": "Svc.run"},
            ],
            "links": [],
        }))
        gt_dups.write_text(json.dumps({
            "language": "typescript",
            "symbols": [
                {"file": "svc.ts", "name": "Svc.run#sigA", "language": "typescript"},
                {"file": "svc.ts", "name": "Svc.run#sigB", "language": "typescript"},
            ],
            "edges": [],
        }))
        t1_dups = evaluate_track1(cand_dups, ref_dups, "ws1_dups", Path(__file__).with_name("normalize_and_compare.py"), ground_truth_path=gt_dups)
        dups_diags = t1_dups["track1b_audited"]["gt_identity_diagnostics"]
        assert [(d["status"], d["item"], d["count"]) for d in dups_diags] == [
            ("GT_CONFIRMED_SIGNATURE_MISMATCH_CANDIDATE", "svc.ts::Svc.run#sigA", 1),
            ("GT_SIGNATURE_OMISSION_VS_CANDIDATE", "svc.ts::Svc.run#sigB", 1),
        ]

        gt_dups_only_a = Path(td2) / "gt_dups_only_a.json"
        gt_dups_only_a.write_text(json.dumps({
            "language": "typescript",
            "symbols": [{"file": "svc.ts", "name": "Svc.run#sigA", "language": "typescript"}],
            "edges": [],
        }))
        t1_dups_a = evaluate_track1(cand_dups, ref_dups, "ws1_dups_a", Path(__file__).with_name("normalize_and_compare.py"), ground_truth_path=gt_dups_only_a)
        assert [(d["status"], d["item"], d["count"]) for d in t1_dups_a["track1b_audited"]["gt_identity_diagnostics"]] == [
            ("GT_CANDIDATE_EXTRA_NOT_IN_GROUND_TRUTH", "svc.ts::Svc.run#sigA", 1),
        ]

        # WS1 Check 10: Unsigned candidate vs signed GT -> missing signature evidence (NOT confirmed mismatch)
        cand_uns = Path(td2) / "cand_uns.json"
        ref_uns = Path(td2) / "ref_uns.json"
        gt_uns = Path(td2) / "gt_uns.json"
        cand_uns.write_text(json.dumps({
            "nodes": [{"id": "k1", "source_file": "svc.ts", "label": "Svc.run", "language": "typescript"}],
            "links": [],
        }))
        ref_uns.write_text(json.dumps({
            "nodes": [{"id": "r1", "source_file": "svc.ts", "label": "Svc.run"}],
            "links": [],
        }))
        gt_uns.write_text(json.dumps({
            "language": "typescript",
            "symbols": [{"file": "svc.ts", "name": "Svc.run#sigA", "language": "typescript"}],
            "edges": [],
        }))
        t1_uns = evaluate_track1(cand_uns, ref_uns, "ws1_uns", Path(__file__).with_name("normalize_and_compare.py"), ground_truth_path=gt_uns)
        uns_diags = t1_uns["track1b_audited"]["gt_identity_diagnostics"]
        assert [(d["status"], d["item"], d["count"], d["adjudication_basis"], d["verification_tier"]) for d in uns_diags] == [
            (
                "GT_MISSING_SIGNATURE_EVIDENCE_CANDIDATE",
                "svc.ts::Svc.run",
                1,
                "MISSING_SIGNATURE_EVIDENCE_VS_SIGNED_GT",
                "MISSING_SIGNATURE_EVIDENCE",
            ),
        ]
        assert uns_diags[0]["expected_gt_identities"] == {"svc.ts::Svc.run#sigA": 1}

    emit_bounded({
        "verdict": "PASS",
        "mode": "self-test",
        "checks_passed": 15,
        "checks_total": 15,
        "ws1_checks_passed": 10,
        "ws1_checks_total": 10,
    })
    return 0


class _CLIError(Exception):
    pass


class BoundedArgumentParser(argparse.ArgumentParser):
    def error(self, message: str) -> None:  # type: ignore[override]
        raise _CLIError(message)


def _parse_offset(raw: str) -> int:
    s = raw.strip()
    if not s or len(s) > 12 or not s.isdigit():
        raise _CLIError(f"--offset must be an integer in [0, {MAX_PAGINATION_OFFSET}]")
    val = int(s)
    if val < 0 or val > MAX_PAGINATION_OFFSET:
        raise _CLIError(f"--offset must be an integer in [0, {MAX_PAGINATION_OFFSET}]")
    return val


def _run_main() -> int:
    ap = BoundedArgumentParser()
    ap.add_argument("--candidate")
    ap.add_argument("--reference")
    ap.add_argument("--mode", choices=["track1", "track2"])
    ap.add_argument("--out")
    ap.add_argument("--corpus", default="unknown")
    ap.add_argument("--is-rust", action="store_true")
    ap.add_argument("--ground-truth")
    ap.add_argument("--normalize-script", default=str(Path(__file__).with_name("normalize_and_compare.py")))
    ap.add_argument("--expand-deviations", action="store_true")
    ap.add_argument("--ledger")
    ap.add_argument("--offset", type=_parse_offset, default=0)
    ap.add_argument("--limit", type=int, default=20)
    ap.add_argument("--self-test", action="store_true")
    args = ap.parse_args()

    if args.self_test:
        return run_self_tests()

    if args.expand_deviations:
        if not args.ledger:
            raise _CLIError("--ledger is required with --expand-deviations")
        raw = json.loads(Path(args.ledger).read_text(encoding="utf-8"))
        if isinstance(raw, dict):
            items = raw.get("deviation_ledger", [])
            if not isinstance(items, list):
                raise _CLIError("deviation_ledger must be a JSON list")
        elif isinstance(raw, list):
            items = raw
        else:
            raise _CLIError("ledger JSON must be an object or list")
        page = expand_deviations(items, args.offset, args.limit)
        sys.stdout.write(json.dumps(page, separators=(",", ":")) + "\n")
        return 0

    if not args.candidate or not args.reference or not args.mode:
        raise _CLIError("--candidate, --reference, and --mode are required")

    cand_path = Path(args.candidate)
    ref_path = Path(args.reference)
    if args.mode == "track2":
        report = evaluate_track2(
            json.loads(cand_path.read_text(encoding="utf-8")),
            json.loads(ref_path.read_text(encoding="utf-8")),
            corpus=args.corpus,
        )
    else:
        report = evaluate_track1(
            cand_path,
            ref_path,
            corpus=args.corpus,
            normalize_script=Path(args.normalize_script),
            is_rust=args.is_rust,
            ground_truth_path=Path(args.ground_truth) if args.ground_truth else None,
        )

    if args.out:
        out_p = Path(args.out)
        out_p.parent.mkdir(parents=True, exist_ok=True)
        out_p.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")

    summary = {
        "verdict": report["verdict"],
        "report_status": report.get("report_status", report["verdict"]),
        "mode": report["mode"],
        "corpus": report["corpus"],
        "artifact_path": args.out,
        "failed_checks": report.get("failed_checks", report.get("track1b_failed_checks", [])),
    }
    if report["mode"] == "track2":
        summary["symbols_overall"] = report["symbols_overall"]
        summary["community_agreement"] = report["community_agreement"]
        summary["unresolved_verification"] = report["unresolved_verification"]
        summary["ledger_count"] = len(report["deviation_ledger"])
    else:
        summary["track1b_threshold_verdict"] = report["track1b_threshold_verdict"]
        summary["track1b_symbols"] = report["track1b_audited"]["symbols"]
        summary["track1b_community"] = report["track1b_audited"]["community_agreement"]
        summary["ledger_count"] = len(report["deviation_ledger"])
    emit_bounded(summary)
    return 0


def main() -> int:
    mode_hint = "expand_deviations" if "--expand-deviations" in sys.argv else ("self-test" if "--self-test" in sys.argv else "cli")
    try:
        return _run_main()
    except _CLIError as exc:
        emit_bounded({
            "verdict": "ERROR",
            "report_status": "ERROR",
            "mode": mode_hint,
            "error_type": "CLIError",
            "error": str(exc),
        })
        return 2
    except Exception as exc:
        emit_bounded({
            "verdict": "ERROR",
            "report_status": "ERROR",
            "mode": mode_hint,
            "error_type": type(exc).__name__,
            "error": str(exc),
        })
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
