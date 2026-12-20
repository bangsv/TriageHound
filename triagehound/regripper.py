from __future__ import annotations

"""Run RegRipper 3.0's Windows CLI (rip.exe) against offline registry hives.

The executable and its permissively licensed plugins are vendored under
``triagehound/tools/regripper``. No Perl installation is required on Windows.
Output is parsed into normal RegRipper records and findings so registry
persistence signals influence the same risk/heuristic pipeline as RECmd.
"""

import hashlib
import re
import subprocess
from pathlib import Path
from typing import Any

RIP_DIR = Path(__file__).parent / "tools" / "regripper"
PLUGIN_LINE_RE = re.compile(r"^([A-Za-z0-9_.-]+)\s+v\.(\d[\w.-]*)")
SEPARATOR_RE = re.compile(r"^-{10,}\s*$")
SUSPICIOUS_RE = re.compile(
    r"(?i)(?:powershell|pwsh|cmd(?:\.exe)?\s+/[ck]|wscript|cscript|mshta|"
    r"rundll32|regsvr32|\\users\\public\\|\\temp\\|"
    r"https?://|base64|mimikatz|psexec|disableantispyware|disablerealtimemonitoring|"
    r"enablelua\s*=?\s*0|localaccounttokenfilterpolicy|alwaysinstallelevated|"
    r"defaultpassword|autoadminlogon|allowopenaif|exec\s+[a-z]:\\|"
    r"image file execution|appinit_dlls|\\currentversion\\run|debugger\s*=)"
)
NOT_FOUND_RE = re.compile(r"(?i)\bnot found\b|\bno such\b|\bnot present\b")
NOISE_RE = re.compile(
    r"(?i)(?:has no (?:values|subkeys)|analysis tip|gets contents|should be blank|"
    r"globally enables|mimikatz-style|^launching |^appinit_dlls$|"
    r"^loadappinit_dlls\s*:\s*0$|^\s*\([^)]*\)\s*$|^\s*value globally)"
)
# Only persistence/security-relevant plugins become findings. Cache plugins
# (appcompatcache/shimcache/prefetch/bam) are represented by RegRipper records
# and by their own parsers; re-flagging every cached path would drown triage.
FINDING_PLUGINS = {
    "run", "runonce", "runservices", "runservicesonce", "runonceex",
    "appinitdlls", "appcertdlls", "imagefileexecutionoptions", "winlogon",
    "userassist", "shellbags", "networklist", "putty",
    "winscp", "filezilla", "ssh", "sshhostkeys", "authorized_keys",
    "services", "svc", "svcdll", "usb", "usbstor", "usbdevices",
    "usbdevices2", "disableeventlog", "disablelastaccess", "disableremotescm",
    "rdpport", "remoteaccess", "portproxy", "terminalserver", "vnc",
    "radmin", "defender", "cred", "lsa", "sam", "ntds", "shares", "netlogon",
    "mountdev", "mountdev2", "firewall", "tasks",
}


def _windows_root(input_dir: Path) -> Path | None:
    candidates = [input_dir, input_dir / "C", input_dir / "c"]
    try:
        candidates.extend(p for p in input_dir.iterdir() if p.is_dir())
    except OSError:
        pass
    for root in candidates:
        if (root / "Windows" / "System32" / "config" / "SYSTEM").is_file():
            return root
    # Some collections nest the C: root one level deeper.
    for config in input_dir.glob("**/Windows/System32/config"):
        root = config.parents[2]
        if (config / "SYSTEM").is_file():
            return root
    return None


def _hive_candidates(root: Path) -> list[tuple[str, Path, str]]:
    hives: list[tuple[str, Path, str]] = []
    config = root / "Windows" / "System32" / "config"
    for name in ("SYSTEM", "SOFTWARE", "SAM", "SECURITY", "DEFAULT"):
        hive = config / name
        if hive.is_file():
            hives.append((name, hive, "System-wide"))
    users = root / "Users"
    if users.is_dir():
        for profile in sorted(p for p in users.iterdir() if p.is_dir()):
            hive = profile / "NTUSER.DAT"
            if hive.is_file():
                hives.append((f"NTUSER.DAT ({profile.name})", hive, profile.name))
    return hives


def _parse_blocks(output: str) -> list[tuple[str, str]]:
    # Plugin blocks begin with "<plugin> v.<version>"; the copyright banner is
    # intentionally ignored. Separator lines are not required for detection.
    blocks: list[tuple[str, str]] = []
    name = "regripper"
    lines: list[str] = []
    for line in (output or "").splitlines():
        m = PLUGIN_LINE_RE.match(line.strip())
        if m:
            if lines:
                blocks.append((name, "\n".join(lines).strip()))
            name = m.group(1)
            lines = [line]
        elif SEPARATOR_RE.match(line.strip()):
            if lines:
                blocks.append((name, "\n".join(lines).strip()))
            name = "regripper"
            lines = []
        elif lines:
            lines.append(line)
        elif line.strip() and not line.lower().startswith(("launching ", "copyright", "rip v")):
            lines = [line]
    if lines:
        blocks.append((name, "\n".join(lines).strip()))
    return [(n, b) for n, b in blocks if b]


def run_regripper(builder: Any, input_dir: Path, *, rip_path: Path | None = None,
                  max_seconds: int = 90) -> dict[str, Any]:
    started = __import__("time").monotonic()
    rip = Path(rip_path) if rip_path else RIP_DIR / "rip.exe"
    report: dict[str, Any] = {
        "mode": "regripper", "available": rip.is_file(),
        "binary": str(rip), "hives": 0, "plugins": 0, "records": 0,
        "findings": 0, "errors": 0, "status": "skipped", "elapsed_seconds": 0.0,
    }
    if not rip.is_file():
        report["reason"] = f"rip.exe не найден: {rip}"
        return report
    root = _windows_root(input_dir.resolve())
    if not root:
        report["reason"] = "offline Windows root не найден (нет Windows/System32/config/SYSTEM)"
        report["status"] = "unavailable"
        return report
    hives = _hive_candidates(root)
    if not hives:
        report["reason"] = "registry hives не найдены"
        return report
    host = getattr(builder, "default_host", "") or "unknown-host"
    host_id = builder.ensure_host(host)
    seen_findings: set[str] = set()
    report["status"] = "ok"
    for hive_name, hive, profile in hives:
        report["hives"] += 1
        try:
            proc = subprocess.run(
                [str(rip), "-r", str(hive), "-a"], cwd=str(rip.parent),
                capture_output=True, timeout=max_seconds,
            )
            text = (proc.stdout or b"").decode("utf-8", errors="replace")
            if not text:
                text = (proc.stderr or b"").decode("utf-8", errors="replace")
        except subprocess.TimeoutExpired:
            report["errors"] += 1
            builder.graph.warnings.append(f"RegRipper: таймаут для {hive_name}")
            continue
        except Exception as exc:
            report["errors"] += 1
            builder.graph.warnings.append(f"RegRipper: {hive_name}: {exc}")
            continue
        blocks = _parse_blocks(text)
        report["plugins"] += len(blocks)
        for plugin, block in blocks[:80]:
            body = block[:5000]
            if NOT_FOUND_RE.search(body) and len(body) < 180:
                continue
            title = f"RegRipper: {plugin} ({hive_name})"
            rec_id = builder.add_artifact_record(
                artifact="RegRipper", action="REGISTRY_ARTIFACT", title=title,
                host=host, path=str(hive), name=plugin, source=str(hive), evidence=body,
                attrs={"plugin": plugin, "hive": hive_name, "profile": profile,
                       "output": body[:2500]},
                node_ids=[host_id],
            )
            if rec_id:
                report["records"] += 1
            plugin_low = plugin.lower()
            if plugin_low not in FINDING_PLUGINS:
                continue
            for line in body.splitlines():
                line = line.strip()
                if not line or NOT_FOUND_RE.search(line) or NOISE_RE.search(line) or len(line) < 4:
                    continue
                if plugin_low == "appinitdlls":
                    # Only a non-empty AppInit_DLLs value or an enabled
                    # LoadAppInit_DLLs is interesting; the plugin prints its
                    # own explanatory text and empty/default values too.
                    if re.search(r"(?i)appinit_dlls\s*[:=]\s*(?:\{blank\}|$)", line):
                        continue
                    if re.search(r"(?i)loadappinit_dlls\s*[:=]\s*0\b", line):
                        continue
                    if not re.search(r"(?i)appinit_dlls\s*[:=]\s*\S", line):
                        continue
                # Require an actual key/value line for run-like plugins.
                if plugin_low.startswith("run") and not re.search(r"[:=]", line):
                    continue
                if not SUSPICIOUS_RE.search(line):
                    continue
                key = hashlib.sha1(f"{hive_name}|{plugin}|{line}".encode("utf-8", "replace")).hexdigest()[:16]
                if key in seen_findings:
                    continue
                seen_findings.add(key)
                severity = "high" if re.search(r"(?i)(mimikatz|psexec|disableantispyware|disablerealtimemonitoring|enablelua\s*=?\s*0|image file execution|appinit_dlls|\\temp\\|//)", line) else "medium"
                rule_id = "regripper_" + re.sub(r"[^a-z0-9_]+", "_", plugin.lower())[:60]
                builder.graph.add_finding(
                    rule_id,
                    severity, f"RegRipper: {plugin}",
                    f"Значение автозагрузки/конфигурации в {hive_name}: {line[:700]}",
                    node_ids=[host_id],
                    evidence={"artifact": "RegRipper", "plugin": plugin, "hive": hive_name,
                              "line": line[:800], "record_id": rec_id},
                    recommendation="Проверить ключ реестра и связанный файл; сохранить значение до изменения.",
                    dedupe_key=f"regripper|{key}",
                )
                report["findings"] += 1
                if report["findings"] >= 300:
                    break
            if report["records"] >= 400 or report["findings"] >= 300:
                break
        if report["records"] >= 400 or report["findings"] >= 300:
            break
    builder.graph.artifact_stat("RegRipper", rows=report["plugins"], events=report["plugins"],
                                findings=report["findings"])
    report["elapsed_seconds"] = round(__import__("time").monotonic() - started, 2)
    return report
