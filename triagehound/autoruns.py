from __future__ import annotations

"""Autoruns integration for offline KAPE collections.

Sysinternals Autoruns is intentionally not redistributed here. If
``autorunsc64.exe``/``autorunsc.exe`` is supplied via ``--autoruns`` or is on
PATH, it is executed against the offline Windows root (``-z``) and the CSV is
normalised into records/findings. Offline Autoruns requires an elevated
process and a complete Windows/System32/config and Users/<profile> tree. When
it cannot be used, the adapter emits an explicitly labelled fallback built from
the registry/autorun records already parsed by TriageHound.
"""

import csv
import shutil
import subprocess
import tempfile
from pathlib import Path
from typing import Any

from .graph import path_is_temp, path_is_user_writable

SUSPICIOUS_LAUNCH_RE = __import__("re").compile(
    r"(?i)(?:powershell|pwsh|cmd(?:\.exe)?\s+/[ck]|wscript|cscript|mshta|"
    r"rundll32|regsvr32|\\users\\public\\|\\temp\\|https?://|base64|"
    r"frombase64|iex\s*\(|downloadstring|start-bitstransfer|bitsadmin)"
)


def _find_binary(explicit: str | Path | None = None) -> Path | None:
    candidates: list[Path] = []
    if explicit:
        candidates.append(Path(explicit))
    for name in ("autorunsc64.exe", "autorunsc.exe", "autorunsc64", "autorunsc"):
        found = shutil.which(name)
        if found:
            candidates.append(Path(found))
    here = Path(__file__).parent
    candidates.extend([
        here / "tools" / "autoruns" / "autorunsc64.exe",
        here / "tools" / "autoruns" / "autorunsc.exe",
        Path.cwd() / "tools" / "autoruns" / "autorunsc64.exe",
    ])
    for item in candidates:
        if item.is_file():
            return item
    return None


def _windows_root(input_dir: Path) -> Path | None:
    for root in (input_dir, input_dir / "C", input_dir / "c"):
        if (root / "Windows" / "System32" / "config" / "SYSTEM").is_file():
            return root
    for config in input_dir.glob("**/Windows/System32/config"):
        root = config.parents[2]
        if (config / "SYSTEM").is_file():
            return root
    return None


def _profiles(root: Path) -> list[Path]:
    users = root / "Users"
    if not users.is_dir():
        return []
    return [p for p in sorted(users.iterdir()) if p.is_dir() and (p / "NTUSER.DAT").is_file()][:8]


def _row_value(row: dict[str, str], *names: str) -> str:
    low = {str(k).strip().casefold(): v for k, v in row.items() if k}
    for name in names:
        value = low.get(name.casefold())
        if value not in (None, ""):
            return str(value).strip()
    return ""


def _parse_csv(path: Path) -> list[dict[str, str]]:
    rows: list[dict[str, str]] = []
    try:
        raw = path.read_text(encoding="utf-8-sig", errors="replace")
    except OSError:
        return rows
    for dialect in (",", ";"):
        try:
            reader = csv.DictReader(raw.splitlines(), delimiter=dialect)
            parsed = [dict(row) for row in reader if any(str(v or "").strip() for v in row.values())]
            if parsed and any(k and "Entry" in str(k) for k in parsed[0].keys()):
                return parsed
        except csv.Error:
            continue
    return rows


def _run_offline(binary: Path, root: Path, profiles: list[Path], out_csv: Path,
                 timeout: int = 150) -> tuple[int, str]:
    cmd = [str(binary), "-accepteula", "-a", "*", "-c", "-h", "-s",
           "-nobanner", "-o", str(out_csv), "-z", str(root / "Windows")]
    profile = profiles[0] if profiles else None
    if profile:
        cmd.append(str(profile))
    proc = subprocess.run(cmd, capture_output=True, timeout=timeout)
    err = (proc.stderr or b"").decode("utf-8", errors="replace")
    return proc.returncode, err


def run_autoruns(builder: Any, input_dir: Path, *, binary_path: str | Path | None = None,
                 max_seconds: int = 150) -> dict[str, Any]:
    started = __import__("time").monotonic()
    binary = _find_binary(binary_path)
    report: dict[str, Any] = {
        "mode": "autoruns", "available": bool(binary), "binary": str(binary or ""),
        "offline": False, "hives": 0, "records": 0, "findings": 0,
        "profiles": [], "status": "skipped", "elapsed_seconds": 0.0,
    }
    if not binary:
        report["reason"] = "autorunsc64.exe не найден; используется fallback по распарсенным автозапускам"
        return _fallback(builder, report)
    root = _windows_root(input_dir.resolve())
    if not root:
        report["reason"] = "offline Windows root не найден"
        return _fallback(builder, report)
    profiles = _profiles(root)
    report["profiles"] = [p.name for p in profiles]
    out = Path(tempfile.mkstemp(prefix="triagehound_autoruns_", suffix=".csv")[1])
    try:
        rc, err = _run_offline(binary, root, profiles, out, timeout=max_seconds)
        if rc != 0 or not out.is_file():
            report["offline"] = False
            report["reason"] = (err.strip() or f"autorunsc exit code {rc}")[:500]
            builder.graph.warnings.append(
                "Autoruns: offline-запуск не удался (Autoruns требует прав администратора); "
                "использован fallback по распарсенным автозапускам."
            )
            return _fallback(builder, report)
        rows = _parse_csv(out)
        report["offline"] = True
        report["status"] = "ok"
        host = getattr(builder, "default_host", "") or "unknown-host"
        host_id = builder.ensure_host(host)
        for row in rows[:800]:
            entry = _row_value(row, "Entry")
            location = _row_value(row, "Entry Location")
            category = _row_value(row, "Category")
            profile = _row_value(row, "Profile")
            image = _row_value(row, "Image Path").strip().strip('"')
            launch = _row_value(row, "Launch String")
            signer = _row_value(row, "Signer")
            company = _row_value(row, "Company")
            path_val = image or launch
            if not entry and not path_val:
                continue
            # Strip command arguments from the image path for the graph/file
            # lookup, but keep the launch string as evidence.
            image_path = image.split()[0].strip('"') if image else ""
            file_id = ""
            if image_path and ("\\" in image_path or image_path.lower().endswith((".exe", ".dll", ".sys", ".com", ".bat", ".cmd", ".ps1"))):
                file_id, _, _ = builder.ensure_binary(image_path, host, None, props={"autorun": True})
            risky = bool(path_val and (path_is_temp(path_val) or path_is_user_writable(path_val)))
            suspicious = bool(SUSPICIOUS_LAUNCH_RE.search(launch or image))
            unsigned = bool(image and not signer and not company)
            severity = ""
            rule = ""
            if risky or suspicious:
                severity = "high"
                rule = "autoruns_suspicious"
            elif unsigned:
                severity = "medium"
                rule = "autoruns_unsigned"
            title = f"Autoruns: {entry or image_path or category or 'autostart'}"
            description = f"{category or 'Autostart'} · {location}"
            if launch:
                description += f" · {launch[:700]}"
            if signer:
                description += f" · подпись: {signer}"
            rec_id = builder.add_artifact_record(
                artifact="Autoruns", action="AUTORUN", title=title,
                host=host, path=image_path or path_val, name=entry,
                source=location or "Autoruns offline", evidence=description[:4000],
                attrs={"entry": entry, "location": location, "category": category,
                       "profile": profile, "signer": signer, "company": company,
                       "image_path": image_path, "launch": launch, "enabled": _row_value(row, "Enabled")},
                node_ids=[host_id, file_id],
            )
            report["records"] += 1
            if severity and rule:
                builder.graph.add_finding(
                    rule, severity, f"Autoruns: {entry or image_path}",
                    f"Автозапуск {entry or 'без имени'} ({category or '—'}) указывает на {path_val or '—'}."
                    + (f" Запуск: {launch[:600]}" if launch else ""),
                    node_ids=[host_id, file_id],
                    evidence={"artifact": "Autoruns", "entry": entry, "category": category,
                              "location": location, "launch": launch, "signer": signer,
                              "record_id": rec_id},
                    recommendation="Проверить издателя/подпись, путь и родительский установщик; сохранить запись до удаления.",
                    dedupe_key=f"autoruns|{rule}|{location}|{entry}|{path_val}",
                )
                report["findings"] += 1
        builder.graph.artifact_stat("Autoruns", rows=report["records"], events=report["records"],
                                    findings=report["findings"])
        return report
    except subprocess.TimeoutExpired:
        report["status"] = "timeout"
        report["reason"] = "Autoruns превысил лимит времени"
        return _fallback(builder, report)
    except Exception as exc:
        report["status"] = "error"
        report["reason"] = f"{type(exc).__name__}: {exc}"[:500]
        return _fallback(builder, report)
    finally:
        report["elapsed_seconds"] = round(__import__("time").monotonic() - started, 2)
        try:
            out.unlink(missing_ok=True)
        except OSError:
            pass


def _fallback(builder: Any, report: dict[str, Any]) -> dict[str, Any]:
    """Expose already-parsed autostart records when Autorunsc is unavailable."""
    host = getattr(builder, "default_host", "") or "unknown-host"
    host_id = builder.ensure_host(host)
    count = 0
    # Snapshot the list: add_artifact_record appends to graph.records.
    for record in list(builder.graph.records):
        action = str(record.get("action") or "").upper()
        artifact = str(record.get("artifact") or "")
        if not (action in {"AUTORUN", "WMI_PERSIST", "SERVICE_INSTALL", "TASK_CREATE"}
                or artifact in {"Registry (Autostart)", "Registry (Autostart/Run)"}):
            continue
        path = record.get("path") or record.get("name") or ""
        if not path:
            continue
        rec_id = builder.add_artifact_record(
            artifact="Autoruns (fallback)", action="AUTORUN",
            title=f"Autoruns fallback: {record.get('name') or record.get('title')}",
            timestamp=record.get("timestamp"), host=host, path=path,
            name=record.get("name") or "", source=record.get("source") or "parsed registry",
            evidence=f"{record.get('title')} · {record.get('cmdline') or record.get('evidence') or ''}"[:1500],
            attrs={"fallback": True, "source_artifact": artifact, "source_record": record.get("id")},
            node_ids=[host_id, *[n for n in record.get("node_ids", []) if n in builder.graph.nodes]],
        )
        if rec_id:
            count += 1
        if count >= 300:
            break
    report["fallback_records"] = count
    report["records"] = count
    report["status"] = "fallback"
    if count:
        builder.graph.artifact_stat("Autoruns (fallback)", rows=count, events=count)
    return report
