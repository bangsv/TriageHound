from __future__ import annotations

"""Optional YARA scanning of files collected by KAPE/UAC.

Rules are the open-source YARA-Rules/rules corpus shipped under
``triagehound/rules/yara``. The adapter uses the local ``yara`` CLI, stages
selected evidence files as hard links (so paths and spaces never need to be
put on a command line), parses the text output, and turns matches into normal
records/findings that participate in risk scoring and the DFIR heuristics.
"""

import hashlib
import os
import re
import shutil
import subprocess
import tempfile
import time
from pathlib import Path
from typing import Any, Iterable

YARA_RULES_DIR = Path(__file__).parent / "rules" / "yara"
RULE_LINE_RE = re.compile(r"^([A-Za-z_][A-Za-z0-9_]*)\s+\[([^\]]*)\]\s+(.+)$")
MATCH_STRING_RE = re.compile(r"^0x[0-9a-fA-F]+:\$([^:]+):\s?(.*)$")
POLICY_EXTENSIONS = {
    ".exe", ".dll", ".sys", ".scr", ".com", ".cpl", ".ocx", ".drv", ".so",
    ".ps1", ".psm1", ".bat", ".cmd", ".vbs", ".vbe", ".js", ".jse", ".hta",
    ".jar", ".lnk", ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx", ".pdf",
    ".rtf", ".zip", ".rar", ".7z", ".msi", ".iso", ".img", ".vhd", ".vhdx",
    ".bin", ".elf", ".sh", ".py", ".pl", ".php", ".jsp", ".asp", ".aspx",
}
SKIP_EXTENSIONS = {
    ".evtx", ".hve", ".log", ".csv", ".mft", ".json", ".xml", ".manifest",
    ".mui", ".cat", ".mum", ".inf", ".ini", ".toml", ".yaml", ".yml",
}
USER_PATH_HINTS = ("/home/", "/tmp/", "/opt/", "/usr/local/", "/var/www/", "/var/tmp/")
MAX_FILE_BYTES = 32 * 1024 * 1024
MAX_FILES = 1400


def _yara_binary() -> str:
    for name in ("yara", "yara64", "yara.exe", "yara64.exe"):
        found = shutil.which(name)
        if found:
            return found
    return ""


def _display_path(rel: str, linux: bool) -> str:
    rel = rel.replace("\\", "/").strip("/")
    parts = [part for part in rel.split("/") if part]
    if linux:
        return "/" + rel if rel else "/"
    if parts and len(parts[0]) == 1 and parts[0].isalpha():
        return parts[0].upper() + ":\\" + "\\".join(parts[1:])
    return "C:\\" + "\\".join(parts) if parts else rel


class _YaraFile:
    __slots__ = ("path", "rel")

    def __init__(self, path: Path, rel: str):
        self.path = path
        self.rel = rel


def _candidate_files(input_dir: Path, files: Iterable[Any], linux: bool) -> list[Any]:
    # Do not rely on discovery(): it intentionally keeps only recognized
    # forensic artifacts and would miss dropped executables (Venom's payload
    # DLLs live under CryptnetUrlCache, for example). Walk the evidence root
    # and apply conservative extension/path rules instead.
    candidates: list[Any] = []
    root = input_dir.resolve()
    try:
        walker = os.walk(root)
        for base, dirs, names in walker:
            base_path = Path(base)
            rel_base = base_path.relative_to(root).as_posix()
            for name in names:
                path = base_path / name
                try:
                    size = path.stat().st_size
                except OSError:
                    continue
                if size <= 0 or size > MAX_FILE_BYTES:
                    continue
                suffix = path.suffix.lower()
                if suffix in SKIP_EXTENSIONS:
                    continue
                rel = (rel_base + "/" + name).lstrip("/")
                relevant = suffix in POLICY_EXTENSIONS
                if linux:
                    low = "/" + rel.lower()
                    relevant = relevant or any(hint in low for hint in USER_PATH_HINTS)
                    if not relevant and ("/home/" in low or "/tmp/" in low or "/opt/" in low):
                        relevant = True
                if not relevant:
                    continue
                candidates.append(_YaraFile(path, rel))
    except OSError:
        return []

    def priority(af: Any) -> tuple[int, int, str]:
        rel = str(af.rel or "").replace("\\", "/").lower()
        score = 0
        if any(hint in "/" + rel for hint in USER_PATH_HINTS):
            score += 3
        if Path(str(af.path)).suffix.lower() in {".exe", ".dll", ".ps1", ".vbs", ".js", ".hta", ".lnk", ".docx", ".xlsm", ".zip", ".rar"}:
            score += 2
        try:
            size = af.path.stat().st_size
        except OSError:
            size = 0
        return (-score, size, rel)
    candidates.sort(key=priority)
    return candidates[:MAX_FILES]


UTILITY_RULES = {
    "ispe32", "ispe64", "isdll", "isconsole", "ispacked", "isdotnet", "ismsil",
    "isgo", "ispython", "isSigned", "issigned", "islinux", "iswindows", "isjava",
    "ismz", "ispe", "iself", "suspicious_packer_section",
}


def _severity(rule: str, tags: list[str]) -> str:
    text = (rule + " " + " ".join(tags)).casefold()
    if any(word in text for word in ("ransom", "backdoor", "trojan", "apt", "webshell", "credential", "mimikatz")):
        return "high"
    if any(word in text for word in ("malware", "exploit", "cve", "keylogger", "bot", "stealer", "rat")):
        return "medium"
    return "low"


def _is_utility(rule: str, tags: list[str]) -> bool:
    if rule.casefold() in {x.casefold() for x in UTILITY_RULES}:
        return True
    low_tags = {t.casefold() for t in tags}
    return "pecheck" in low_tags or "packer" in low_tags


SIGNAL_TAGS = {
    "malware", "ransomware", "ransom", "backdoor", "trojan", "apt", "webshell",
    "credential", "mimikatz", "rat", "stealer", "keylogger", "bot", "exploit",
    "cve", "suspicious", "downloader", "dropper", "loader", "shellcode",
}


def _is_high_signal(rule: str, tags: list[str]) -> bool:
    if _is_utility(rule, tags):
        return False
    low_tags = {t.casefold() for t in tags}
    if low_tags & SIGNAL_TAGS:
        return True
    low_rule = rule.casefold()
    return any(word in low_rule for word in (
        "malware", "ransom", "backdoor", "trojan", "apt", "webshell",
        "credential", "mimikatz", "stealer", "keylogger", "cve",
    ))


def _parse_matches(output: str, staged: dict[str, str], rules_path: Path) -> list[dict[str, Any]]:
    matches: dict[tuple[str, str], dict[str, Any]] = {}
    current: dict[str, Any] | None = None
    for raw_line in (output or "").splitlines():
        line = raw_line.rstrip("\r\n")
        if not line:
            continue
        m = RULE_LINE_RE.match(line)
        if m:
            rule, tags_raw, target = m.groups()
            target = target.strip().strip('"')
            rel = staged.get(target) or staged.get(os.path.normpath(target)) or staged.get(os.path.abspath(target))
            if rel is None:
                # YARA may print a relative staging path or a path with
                # different separators; match by basename as a last resort.
                base = os.path.basename(target)
                for key, value in staged.items():
                    if os.path.basename(key) == base:
                        rel = value
                        break
            if rel is None:
                current = None
                continue
            tags = [item.strip() for item in tags_raw.split(",") if item.strip()]
            key = (rule, rel)
            current = matches.setdefault(key, {
                "rule": rule, "tags": tags, "rel": rel, "strings": [],
            })
            continue
        sm = MATCH_STRING_RE.match(line)
        if sm and current is not None:
            if len(current["strings"]) < 12:
                current["strings"].append(f"{sm.group(1)} {sm.group(2)[:180]}")
    return list(matches.values())


def run_yara(builder: Any, input_dir: Path, files: Iterable[Any], *,
             rules_path: Path | None = None, max_seconds: int = 180,
             work_dir: Path | None = None) -> dict[str, Any]:
    started = time.monotonic()
    files = list(files)
    yara = _yara_binary()
    rules = Path(rules_path) if rules_path else YARA_RULES_DIR
    if rules.is_dir():
        index = rules / "index.yar"
        rule_file = index if index.exists() else next(iter(sorted(rules.glob("*.yar"))), rules)
    else:
        rule_file = rules
    linux = any(str(getattr(af, "kind", "")).startswith("uac") for af in files)
    report: dict[str, Any] = {
        "mode": "yara", "available": bool(yara), "binary": yara,
        "rules_path": str(rule_file), "files_scanned": 0, "matches": 0,
        "findings": 0, "elapsed_seconds": 0.0, "status": "skipped",
    }
    if not yara:
        report["reason"] = "yara CLI не найден в PATH"
        return report
    if not rule_file.is_file():
        report["reason"] = f"файл правил не найден: {rule_file}"
        return report
    candidates = _candidate_files(Path(input_dir), files, linux)
    if not candidates:
        report["reason"] = "нет подходящих файлов для YARA"
        return report
    # Stage selected files as hard links. This avoids the Windows YARA CLI's
    # scan-list encoding quirks and keeps evidence directories read-only.
    staging_dir = Path(tempfile.mkdtemp(prefix="triagehound_yara_", dir=str(work_dir) if work_dir else None))
    staged: dict[str, str] = {}
    source_by_rel: dict[str, Any] = {}
    try:
        for idx, af in enumerate(candidates):
            src = Path(af.path)
            rel = str(getattr(af, "rel", "") or src.name)
            dest = staging_dir / f"f{idx:05d}{src.suffix.lower()}"
            try:
                os.link(src, dest)
            except OSError:
                try:
                    shutil.copy2(src, dest)
                except OSError:
                    continue
            staged[str(dest)] = rel
            staged[str(dest.resolve())] = rel
            source_by_rel[rel] = af
            staged[dest.name] = rel
        if not staged:
            report["reason"] = "не удалось подготовить файлы для YARA"
            return report
        report["files_scanned"] = len(source_by_rel)
        cmd = [yara, "-w", "-g", "-s", "-r", "-z", str(MAX_FILE_BYTES),
               "-a", str(max(1, int(max_seconds))), str(rule_file), str(staging_dir)]
        proc = subprocess.run(cmd, cwd=str(rule_file.parent), capture_output=True, timeout=max_seconds + 30)
        output = (proc.stdout or b"").decode("utf-8", errors="replace")
        if proc.returncode != 0 and not output:
            report["status"] = "error"
            report["reason"] = (proc.stderr or b"").decode("utf-8", errors="replace")[:500]
            return report
        parsed = _parse_matches(output, staged, rule_file)
        report["matches"] = len(parsed)
        host = getattr(builder, "default_host", "") or "unknown-host"
        host_id = builder.ensure_host(host)
        for item in parsed:
            rel = item["rel"]
            af = source_by_rel.get(rel)
            display = _display_path(rel, linux)
            file_id, display, _ = builder.ensure_binary(display, host, None, props={"yara": True})
            sev = _severity(item["rule"], item["tags"])
            title = f"YARA: {item['rule']}"
            description = (f"Файл {display} соответствует YARA-правилу {item['rule']}."
                           f" Теги: {', '.join(item['tags']) or '—'}.")
            if item["strings"]:
                description += " Совпадения: " + "; ".join(item["strings"][:4])
            rec_id = builder.add_artifact_record(
                artifact="YARA", action="YARA_MATCH", title=title,
                timestamp=None, host=host, path=display, name=item["rule"],
                source=rel, evidence=description,
                attrs={"rule": item["rule"], "tags": item["tags"], "strings": item["strings"],
                       "sha256": _sha256(af.path) if af else ""},
                node_ids=[host_id, file_id],
            )
            if rec_id and _is_high_signal(item["rule"], item["tags"]):
                builder.graph.add_finding(
                    f"yara_{item['rule']}", sev, title,
                    description, node_ids=[host_id, file_id],
                    evidence={"artifact": "YARA", "rule": item["rule"],
                              "tags": item["tags"], "path": display,
                              "strings": item["strings"],
                              "record_id": rec_id},
                    recommendation="Проверить файл и его происхождение; сопоставить с запуском процесса и сетевыми соединениями.",
                    dedupe_key=f"yara|{item['rule']}|{display}",
                )
                report["findings"] += 1
        builder.graph.artifact_stat("YARA", rows=len(parsed), events=len(parsed), findings=report["findings"])
        report["status"] = "ok"
        return report
    except subprocess.TimeoutExpired:
        report["status"] = "timeout"
        report["reason"] = "YARA превысил лимит времени"
        return report
    except Exception as exc:  # keep a triage scan running if a rule corpus is bad
        report["status"] = "error"
        report["reason"] = f"{type(exc).__name__}: {exc}"[:500]
        return report
    finally:
        report["elapsed_seconds"] = round(time.monotonic() - started, 2)
        shutil.rmtree(staging_dir, ignore_errors=True)


def _sha256(path: Path) -> str:
    try:
        h = hashlib.sha256()
        with open(path, "rb") as fh:
            for chunk in iter(lambda: fh.read(1024 * 1024), b""):
                h.update(chunk)
                if fh.tell() > MAX_FILE_BYTES:
                    break
        return h.hexdigest()
    except OSError:
        return ""
