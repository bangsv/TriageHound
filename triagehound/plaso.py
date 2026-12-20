from __future__ import annotations

"""Plaso / log2timeline integration with a deterministic built-in fallback.

Plaso is optional and large; TriageHound never installs it silently. If
``log2timeline.py`` and ``psort.py`` are available, they are run against the
collection and the resulting ``l2tcsv`` timeline is imported into the Timeline
tab. Without Plaso, a labelled built-in super-timeline is built from every
timestamped normalized record so the analyst still gets a single sorted view.
"""

import csv
import shutil
import subprocess
import time
from pathlib import Path
from typing import Any

from .util import parse_timestamp, truncate
from .builder import Observation


def _find_command(*names: str) -> str:
    for name in names:
        found = shutil.which(name)
        if found:
            return found
    return ""


def _timestamp_from_row(row: dict[str, str]) -> str:
    raw = (row.get("timestamp") or row.get("datetime") or
           " ".join(x for x in (row.get("date"), row.get("time")) if x)).strip()
    if not raw:
        return ""
    # l2tcsv uses e.g. "2025-11-01T19:28:55" or "2025-11-01 19:28:55".
    raw = raw.replace(" ", "T", 1)
    ts = parse_timestamp(raw)
    if ts:
        return ts.isoformat().replace("+00:00", "Z")
    return ""


def _run_plaso(builder: Any, input_dir: Path, work_dir: Path, timeout: int) -> dict[str, Any] | None:
    log2 = _find_command("log2timeline.py", "log2timeline")
    psort = _find_command("psort.py", "psort")
    if not log2 or not psort:
        return None
    work = work_dir / "plaso"
    work.mkdir(parents=True, exist_ok=True)
    storage = work / "timeline.plaso"
    csv_path = work / "timeline.csv"
    # Remove stale output from an earlier scan so a failed run is not mistaken
    # for freshly generated evidence.
    for old in (storage, csv_path):
        try:
            old.unlink()
        except OSError:
            pass
    try:
        proc = subprocess.run(
            [log2, "--quiet", "--status_view", "none", "--storage-file", str(storage), str(input_dir)],
            capture_output=True, timeout=timeout,
        )
        if proc.returncode != 0 or not storage.exists():
            return {"mode": "plaso", "status": "error", "reason": "log2timeline.py failed",
                    "stderr": (proc.stderr or b"").decode("utf-8", "replace")[:800],
                    "storage": str(storage)}
        proc2 = subprocess.run(
            [psort, "-o", "l2tcsv", "-w", str(csv_path), str(storage)],
            capture_output=True, timeout=timeout,
        )
        if proc2.returncode != 0 or not csv_path.exists():
            return {"mode": "plaso", "status": "error", "reason": "psort.py failed",
                    "stderr": (proc2.stderr or b"").decode("utf-8", "replace")[:800],
                    "storage": str(storage)}
    except subprocess.TimeoutExpired:
        return {"mode": "plaso", "status": "timeout", "reason": "Plaso превысил лимит времени"}
    except Exception as exc:
        return {"mode": "plaso", "status": "error", "reason": f"{type(exc).__name__}: {exc}"[:500]}
    return {"mode": "plaso", "status": "ok", "csv": str(csv_path), "storage": str(storage)}


def _import_l2tcsv(builder: Any, csv_path: Path) -> dict[str, Any]:
    host_default = getattr(builder, "default_host", "") or "unknown-host"
    count = 0
    timeline_count = 0
    records_added = 0
    try:
        with csv_path.open("r", encoding="utf-8-sig", errors="replace", newline="") as fh:
            reader = csv.DictReader(fh)
            for row in reader:
                ts = _timestamp_from_row(row)
                if not ts:
                    continue
                if count >= 6000:
                    break
                count += 1
                host = (row.get("host") or row.get("hostname") or host_default).strip() or host_default
                user = (row.get("user") or "").strip()
                short = (row.get("short") or row.get("type") or "Plaso event").strip()
                desc = (row.get("desc") or row.get("description") or "").strip()
                source = (row.get("source") or row.get("sourcetype") or "Plaso").strip()
                nodes = []
                host_id = builder.ensure_host(host)
                if host_id:
                    nodes.append(host_id)
                filename = (row.get("filename") or "").strip()
                if filename:
                    f_id, _ = builder.ensure_file(filename, host, ts)
                    if f_id:
                        nodes.append(f_id)
                rec_id = builder.add_artifact_record(
                    artifact="Plaso", action="TIMELINE_EVENT",
                    title=f"Plaso: {short}",
                    timestamp=ts, host=host, user=user, path=filename,
                    name=short, source=source,
                    evidence=desc[:4000],
                    attrs={k: v for k, v in row.items() if k and v not in (None, "")},
                    node_ids=nodes,
                )
                if rec_id:
                    records_added += 1
                    builder.graph.add_timeline(
                        timestamp=ts, artifact="Plaso", action="TIMELINE_EVENT",
                        title=f"Plaso: {short}", detail=desc[:1600],
                        host=host, user=user, node_ids=nodes,
                        severity="medium" if any(x in desc.casefold() for x in ("malware", "executed", "persistence", "powershell", "temp")) else "info",
                        source=source, record_id=rec_id,
                    )
                    timeline_count += 1
    except Exception as exc:
        return {"mode": "plaso", "status": "error", "reason": f"CSV import: {exc}"[:500]}
    builder.graph.artifact_stat("Plaso", rows=records_added, events=records_added)
    return {"mode": "plaso", "status": "ok", "records": records_added,
            "timeline_events": timeline_count}


def _fallback_supertimeline(builder: Any, max_events: int = 3000) -> dict[str, Any]:
    """Build a labelled super-timeline from already normalized records."""
    existing_ids = {str(t.get("record_id")) for t in builder.graph.timeline if t.get("record_id")}
    severity_of = {}
    for finding in builder.graph.findings.values():
        for nid in finding.get("node_ids", []):
            severity_of[nid] = max(severity_of.get(nid, 0), {"critical": 4, "high": 3, "medium": 2, "low": 1}.get(finding.get("severity"), 0))
    records = []
    for record in builder.graph.records:
        if not record.get("timestamp"):
            continue
        if str(record.get("id")) in existing_ids:
            continue
        records.append(record)
    records.sort(key=lambda r: (str(r.get("timestamp") or ""), str(r.get("title") or "")))
    if len(records) > max_events:
        # Keep high-signal records first; final sort restores chronology.
        def score(record: dict[str, Any]) -> tuple[int, int]:
            nodes = [severity_of.get(n, 0) for n in record.get("node_ids", [])]
            risk = max(nodes or [0])
            return (risk, 0)
        records = sorted(records, key=score, reverse=True)[:max_events]
        records.sort(key=lambda r: (str(r.get("timestamp") or ""), str(r.get("title") or "")))
    added = 0
    for record in records:
        nodes = [n for n in record.get("node_ids", []) if n in builder.graph.nodes]
        severity = "high" if any(severity_of.get(n, 0) >= 3 for n in nodes) else "low"
        title = str(record.get("title") or record.get("action") or "record")
        detail = str(record.get("cmdline") or record.get("evidence") or record.get("path") or "")[:1600]
        super_record_id = "record:supertimeline:" + str(record.get("id") or added)
        # Make the super-timeline inspectable in the artifact table too, not
        # only as Timeline rows. This also keeps artifact stats and records
        # consistent in the UI.
        builder.add_artifact_record(
            id=super_record_id, artifact="Supertimeline", action="TIMELINE_EVENT",
            title=title, timestamp=record.get("timestamp"), host=str(record.get("host") or ""),
            user=str(record.get("user") or ""), path=str(record.get("path") or ""),
            name="Supertimeline", source=str(record.get("source") or "Supertimeline"),
            evidence=detail,
            attrs={"source_record": record.get("id"), "source_artifact": record.get("artifact"),
                   "source_action": record.get("action"), "summary": False},
            node_ids=nodes,
        )
        builder.graph.add_timeline(
            timestamp=record.get("timestamp"), artifact="Supertimeline",
            action=record.get("action") or "RECORD",
            title=title,
            detail=detail,
            host=str(record.get("host") or ""), user=str(record.get("user") or ""),
            node_ids=nodes, severity=severity,
            source=str(record.get("source") or f"record:{record.get('id')}"),
            record_id=super_record_id,
        )
        added += 1
    builder.graph.artifact_stat("Supertimeline", rows=added, events=added)
    return {"mode": "builtin", "status": "ok", "records": 0, "timeline_events": added,
            "reason": "Plaso не установлен; собрана встроенная super-timeline из всех записей."}


def run_plaso(builder: Any, input_dir: Path, case_dir: Path, *,
              timeout: int = 300) -> dict[str, Any]:
    started = time.monotonic()
    result = _run_plaso(builder, input_dir, case_dir, timeout)
    if result and result.get("status") == "ok" and result.get("csv"):
        imported = _import_l2tcsv(builder, Path(result["csv"]))
        imported["storage"] = result.get("storage")
        imported["elapsed_seconds"] = round(time.monotonic() - started, 2)
        return imported
    if result:
        builder.graph.warnings.append(
            f"Plaso: {result.get('reason', 'ошибка')}; использована встроенная super-timeline."
        )
    fallback = _fallback_supertimeline(builder)
    fallback["elapsed_seconds"] = round(time.monotonic() - started, 2)
    fallback["plaso"] = result
    return fallback
