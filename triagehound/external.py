from __future__ import annotations

"""Orchestrate optional external analyzers after parsing.

Order matters: YARA/Sigma/Autoruns/RegRipper findings are inserted before the
advanced heuristics run, so the next stage sees and can escalate them. Plaso
(or the labelled built-in super-timeline fallback) runs last and adds events to
the Timeline tab.
"""

from collections import defaultdict
from pathlib import Path
from typing import Any

from .autoruns import run_autoruns
from .hayabusa import run_hayabusa
from .plaso import run_plaso
from .regripper import run_regripper
from .sigma import run_sigma
from .yara import run_yara


def _correlate_external(builder: Any) -> dict[str, Any]:
    """Escalate objects corroborated by independent external engines."""
    prefixes = ("sigma_", "hayabusa_", "yara_", "autoruns_", "regripper_")
    by_node: dict[str, dict[str, Any]] = defaultdict(lambda: {"sources": set(), "findings": []})
    for finding in builder.graph.findings.values():
        rule = str(finding.get("rule_id") or "")
        source = next((p.rstrip("_") for p in prefixes if rule.startswith(p)), "")
        if not source:
            continue
        for node_id in finding.get("node_ids") or []:
            node = builder.graph.nodes.get(node_id)
            if not node:
                continue
            item = by_node[node_id]
            item["sources"].add(source)
            item["findings"].append(finding)
    added = 0
    for node_id, item in by_node.items():
        if len(item["sources"]) < 2 or added >= 25:
            continue
        node = builder.graph.nodes[node_id]
        # Host-level corroboration is useful only when several independent
        # engines agree; non-host objects (files/processes) are stronger.
        if node.get("kind") == "Host" and len(item["sources"]) < 3:
            continue
        sources = sorted(item["sources"])
        severity = "high" if len(sources) >= 3 or node.get("kind") != "Host" else "medium"
        builder.add_artifact_record(
            id="record:correlation:" + node_id,
            artifact="Cross-engine correlation", action="CORRELATION",
            title="Подтверждение независимыми движками",
            host=str(node.get("host") or getattr(builder, "default_host", "") or ""),
            path=str(node.get("props", {}).get("path") or ""),
            name=",".join(sources),
            evidence=f"{node.get('label') or node_id}: {', '.join(sources)}",
            attrs={"sources": sources, "node_id": node_id,
                   "findings": [f.get("title") for f in item["findings"][:8]]},
            node_ids=[node_id],
        )
        builder.graph.add_finding(
            "external_corroboration", severity,
            "Совпадение независимых проверок",
            f"Объект {node.get('label') or node_id} подтверждён несколькими движками: "
            + ", ".join(sources) + f" ({len(item['findings'])} находок).",
            node_ids=[node_id],
            evidence={"artifact": "correlation", "sources": sources,
                      "findings": [f.get("title") for f in item["findings"][:8]]},
            recommendation="Сопоставить версии правил и проверить объект вручную: совпадение разных движков повышает приоритет.",
            dedupe_key=f"external_corr|{node_id}|{'|'.join(sources)}",
        )
        added += 1
    builder.graph.artifact_stat("Cross-engine correlation", rows=added, events=added, findings=added)
    return {"findings": added}


def run_external_analyzers(builder: Any, opts: Any, files: list[Any]) -> dict[str, Any]:
    if getattr(opts, "external", "auto") == "off":
        report = {"enabled": False, "reason": "external disabled (--external off)"}
        builder.graph.external_analysis = report
        return report
    input_dir = Path(opts.input_dir)
    case_dir = Path(opts.case_dir)
    report: dict[str, Any] = {"enabled": True, "mode": "auto"}

    try:
        report["yara"] = run_yara(
            builder, input_dir, files,
            rules_path=Path(opts.yara_rules) if getattr(opts, "yara_rules", "") else None,
            max_seconds=getattr(opts, "yara_timeout", 180),
            work_dir=case_dir,
        )
    except Exception as exc:
        report["yara"] = {"status": "error", "reason": f"{type(exc).__name__}: {exc}"[:500]}
        builder.graph.warnings.append(f"YARA: {type(exc).__name__}: {exc}")

    hayabusa_ok = False
    try:
        report["hayabusa"] = run_hayabusa(
            builder, input_dir,
            binary_path=getattr(opts, "hayabusa_path", "") or None,
            rules_path=getattr(opts, "hayabusa_rules", "") or None,
            max_seconds=getattr(opts, "hayabusa_timeout", 180),
        )
        hayabusa_ok = report["hayabusa"].get("status") == "ok"
    except Exception as exc:
        report["hayabusa"] = {"status": "error", "reason": f"{type(exc).__name__}: {exc}"[:500]}
        builder.graph.warnings.append(f"Hayabusa: {type(exc).__name__}: {exc}")

    try:
        # When Hayabusa successfully evaluated Windows EVTX, its validated
        # Sigma/Hayabusa engine becomes the Windows backend. The built-in
        # evaluator still handles Linux/UAC rules and remains the fallback.
        report["sigma"] = run_sigma(
            builder,
            max_seconds=getattr(opts, "sigma_timeout", 90),
            include_windows=not hayabusa_ok,
        )
    except Exception as exc:
        report["sigma"] = {"status": "error", "reason": f"{type(exc).__name__}: {exc}"[:500]}
        builder.graph.warnings.append(f"Sigma: {type(exc).__name__}: {exc}")

    try:
        report["regripper"] = run_regripper(
            builder, input_dir,
            rip_path=Path(opts.regripper_path) if getattr(opts, "regripper_path", "") else None,
            max_seconds=getattr(opts, "regripper_timeout", 90),
        )
    except Exception as exc:
        report["regripper"] = {"status": "error", "reason": f"{type(exc).__name__}: {exc}"[:500]}
        builder.graph.warnings.append(f"RegRipper: {type(exc).__name__}: {exc}")

    try:
        report["autoruns"] = run_autoruns(
            builder, input_dir,
            binary_path=getattr(opts, "autoruns_path", "") or None,
            max_seconds=getattr(opts, "autoruns_timeout", 150),
        )
    except Exception as exc:
        report["autoruns"] = {"status": "error", "reason": f"{type(exc).__name__}: {exc}"[:500]}
        builder.graph.warnings.append(f"Autoruns: {type(exc).__name__}: {exc}")

    try:
        report["correlation"] = _correlate_external(builder)
    except Exception as exc:
        report["correlation"] = {"status": "error", "reason": f"{type(exc).__name__}: {exc}"[:500]}
        builder.graph.warnings.append(f"External correlation: {type(exc).__name__}: {exc}")

    try:
        report["plaso"] = run_plaso(
            builder, input_dir, case_dir,
            timeout=getattr(opts, "plaso_timeout", 300),
        )
    except Exception as exc:
        report["plaso"] = {"status": "error", "reason": f"{type(exc).__name__}: {exc}"[:500]}
        builder.graph.warnings.append(f"Plaso: {type(exc).__name__}: {exc}")

    builder.graph.external_analysis = report
    return report
