from __future__ import annotations

"""Optional Hayabusa (Yamato Security) integration.

Hayabusa is not redistributed here. When a ``hayabusa.exe``/``hayabusa``
binary is supplied via ``--hayabusa`` (or found in PATH / tools/hayabusa),
TriageHound runs its native EVTX engine and imports the CSV timeline as
normalized Hayabusa records and findings. If Hayabusa is unavailable or
fails, the built-in Sigma Windows engine remains in use.
"""

import csv
import hashlib
import shutil
import subprocess
import tempfile
import time
from pathlib import Path
from typing import Any

from .sigma import _severity
from .util import parse_timestamp, stable_id, to_iso, truncate

LEVEL_MAP = {
    "crit": "critical", "critical": "critical", "high": "high",
    "med": "medium", "medium": "medium", "low": "low",
    "info": "info", "informational": "info",
}


def _find_binary(explicit: str | Path | None = None) -> Path | None:
    candidates: list[Path] = []
    if explicit:
        p = Path(explicit)
        if p.is_dir():
            candidates.extend({p / "hayabusa.exe", p / "hayabusa", p / "hayabusa-4.5.2-win-x64.exe"})
        else:
            candidates.append(p)
    for name in ("hayabusa.exe", "hayabusa"):
        found = shutil.which(name)
        if found:
            candidates.append(Path(found))
    here = Path(__file__).parent
    candidates.extend([
        here / "tools" / "hayabusa" / "hayabusa.exe",
        here / "tools" / "hayabusa" / "hayabusa",
        Path.cwd() / "tools" / "hayabusa" / "hayabusa.exe",
    ])
    for item in candidates:
        try:
            if item.is_file():
                return item
        except OSError:
            continue
    return None


def _find_rules(binary: Path, explicit: str | Path | None = None) -> Path | None:
    if explicit:
        p = Path(explicit)
        return p if p.exists() else None
    for p in (
        binary.parent / "rules", binary.parent.parent / "rules",
        Path.cwd() / "rules", Path(__file__).parent / "rules" / "hayabusa",
    ):
        if p.is_dir():
            return p
    return None


def _find_evtx_dirs(input_dir: Path) -> list[Path]:
    dirs: set[Path] = set()
    try:
        for p in input_dir.rglob("*.evtx"):
            if p.is_file():
                dirs.add(p.parent)
    except OSError:
        pass
    # Prefer the canonical Logs directories and avoid many tiny nested dirs.
    return sorted(dirs, key=lambda p: (-sum(1 for _ in p.glob("*.evtx")), str(p)))


def _parse_level(value: str) -> str:
    return LEVEL_MAP.get(str(value or "").strip().lower(), "medium")


def _parse_timestamp(value: str) -> str:
    raw = str(value or "").strip()
    if not raw:
        return ""
    ts = parse_timestamp(raw)
    return to_iso(ts) if ts else raw


def _mitre(text: str) -> list[str]:
    import re
    return sorted({m.group(0).upper() for m in re.finditer(r"\bT\d{4}(?:\.\d{3})?\b", text or "")})


def _run_one(binary: Path, rules: Path | None, evtx_dir: Path, out: Path,
             timeout: int) -> tuple[int, str]:
    cmd = [str(binary), "dfir-timeline", "-d", str(evtx_dir), "-o", str(out),
           "-w", "-N", "-q", "-K", "-U"]
    if rules:
        cmd.extend(["-r", str(rules)])
    proc = subprocess.run(cmd, cwd=str(binary.parent), capture_output=True, timeout=timeout)
    err = (proc.stderr or b"").decode("utf-8", errors="replace")
    return proc.returncode, err


def run_hayabusa(builder: Any, input_dir: Path, *, binary_path: str | Path | None = None,
                 rules_path: str | Path | None = None,
                 max_seconds: int = 180) -> dict[str, Any]:
    started = time.monotonic()
    binary = _find_binary(binary_path)
    report: dict[str, Any] = {
        "mode": "hayabusa", "available": bool(binary),
        "binary": str(binary or ""), "rules_path": "", "evtx_dirs": 0,
        "rows": 0, "alerts": 0, "unique_rules": 0, "records": 0,
        "findings": 0, "errors": 0, "status": "unavailable",
        "elapsed_seconds": 0.0,
    }
    if not binary:
        report["reason"] = "hayabusa.exe не найден (--hayabusa или PATH)"
        return report
    rules = _find_rules(binary, rules_path)
    report["rules_path"] = str(rules or "")
    evtx_dirs = _find_evtx_dirs(input_dir)
    report["evtx_dirs"] = len(evtx_dirs)
    if not evtx_dirs:
        report["status"] = "unavailable"
        report["reason"] = "EVTX-файлы не найдены"
        return report
    work = Path(tempfile.mkdtemp(prefix="triagehound_hayabusa_"))
    outputs: list[Path] = []
    try:
        for idx, evtx_dir in enumerate(evtx_dirs[:20]):
            out = work / f"hayabusa_{idx}.csv"
            try:
                rc, err = _run_one(binary, rules, evtx_dir, out, max_seconds)
            except subprocess.TimeoutExpired:
                report["errors"] += 1
                builder.graph.warnings.append(f"Hayabusa: таймаут для {evtx_dir}")
                continue
            except Exception as exc:
                report["errors"] += 1
                builder.graph.warnings.append(f"Hayabusa: {evtx_dir}: {exc}")
                continue
            if rc != 0 and (not out.exists() or out.stat().st_size == 0):
                report["errors"] += 1
                report["last_error"] = (err.strip() or f"exit {rc}")[:500]
                continue
            if out.exists():
                outputs.append(out)

        if not outputs:
            report["status"] = "error"
            report["reason"] = report.get("last_error") or "Hayabusa не создал CSV"
            return report

        rows: list[dict[str, str]] = []
        for out in outputs:
            try:
                with out.open("r", encoding="utf-8-sig", errors="replace", newline="") as fh:
                    reader = csv.DictReader(fh)
                    if not reader.fieldnames:
                        continue
                    rows.extend(dict(r) for r in reader)
            except Exception as exc:
                report["errors"] += 1
                builder.graph.warnings.append(f"Hayabusa CSV: {exc}")

        host_default = getattr(builder, "default_host", "") or "unknown-host"
        host_cache: dict[str, str] = {}
        seen_findings: set[str] = set()
        for row in rows:
            title = str(row.get("RuleTitle") or "Hayabusa detection").strip()
            rule_id = str(row.get("RuleID") or "").strip()
            level = _parse_level(str(row.get("Level") or ""))
            host = str(row.get("Computer") or host_default).strip() or host_default
            timestamp = _parse_timestamp(str(row.get("Timestamp") or ""))
            channel = str(row.get("Channel") or "")
            event_id = str(row.get("EventID") or "")
            record_id = str(row.get("RecordID") or "")
            details = str(row.get("Details") or "")
            extra = str(row.get("ExtraFieldInfo") or "")
            if host not in host_cache:
                host_cache[host] = builder.ensure_host(host)
            host_id = host_cache[host]
            rid_hash = hashlib.sha1(
                f"{rule_id}|{host}|{timestamp}|{record_id}|{details}".encode("utf-8", "replace")
            ).hexdigest()[:16]
            detection_id = "record:hayabusa:" + rid_hash
            rec_id = builder.add_artifact_record(
                id=detection_id, artifact="Hayabusa", action="DETECTION",
                title=f"Hayabusa: {title}", timestamp=timestamp, host=host,
                event_id=event_id, channel=channel, name=rule_id,
                source="hayabusa", evidence=truncate(details, 4000),
                attrs={"rule_id": rule_id, "rule_title": title, "level": level,
                       "computer": host, "channel": channel, "event_id": event_id,
                       "record_id": record_id, "details": details[:2500],
                       "extra": extra[:2500]},
                node_ids=[host_id],
            )
            report["rows"] += 1
            report["records"] += 1
            if level in {"info"}:
                continue
            report["alerts"] += 1
            severity = _severity(level)
            key = f"hayabusa|{rule_id}|{host}|{timestamp}|{record_id}"
            if key in seen_findings:
                continue
            seen_findings.add(key)
            description = truncate(details or title, 900)
            if extra:
                description += " · " + truncate(extra, 500)
            builder.graph.add_finding(
                f"hayabusa_{rule_id}", severity, f"Hayabusa: {title}",
                description, node_ids=[host_id],
                evidence={"artifact": "Hayabusa", "rule_id": rule_id, "rule_title": title,
                          "level": level, "host": host, "channel": channel,
                          "event_id": event_id, "record_id": record_id,
                          "record_ref": rec_id, "details": details[:1500],
                          "extra": extra[:1500]},
                mitre=_mitre(extra + " " + details),
                recommendation="Проверить событие в исходном EVTX и сопоставить с процессом, пользователем и сетевыми соединениями.",
                dedupe_key=key, timestamp=timestamp or None,
            )
            report["findings"] += 1
        report["unique_rules"] = len({r.get("RuleID") for r in rows if r.get("RuleID")})
        if report["rows"]:
            builder.graph.artifact_stat("Hayabusa", rows=report["rows"],
                                        events=report["rows"], findings=report["findings"])
        report["status"] = "ok"
        return report
    finally:
        report["elapsed_seconds"] = round(time.monotonic() - started, 2)
        shutil.rmtree(work, ignore_errors=True)
