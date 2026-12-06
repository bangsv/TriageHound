from __future__ import annotations

import hashlib
import os
import re
import shutil
import subprocess
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Iterable, Optional

from .discovery import ArtifactFile, RAW_KINDS, discover
from .util import sanitize_filename

TOOL_EXES = {
    "evtx": "EvtxECmd.exe",
    "prefetch": "PECmd.exe",
    "amcache": "AmcacheParser.exe",
    "shimcache": "AppCompatCacheParser.exe",
    "srum": "SrumECmd.exe",
    "mft": "MFTECmd.exe",
    "recmd": "RECmd.exe",
    "jumplist": "JLECmd.exe",
    "lnk": "LECmd.exe",
    "shellbags": "SBECmd.exe",
}

SEARCH_SKIP = {
    "ghidra_12.2_PUBLIC", "ida", "ida64", "docs", "doc", "documentation",
    "node_modules", ".git", "windows", "winsxs", "driverstore", "system32",
}


@dataclass
class ToolStatus:
    root: str = ""
    tools: dict[str, str] = field(default_factory=dict)
    missing: dict[str, str] = field(default_factory=dict)
    runs: list[dict] = field(default_factory=list)
    generated: list[Path] = field(default_factory=list)
    log_dir: str = ""
    enabled: bool = False
    auto_ran: bool = False

    def as_dict(self) -> dict:
        return {
            "root": self.root,
            "found": sorted(self.tools),
            "missing": self.missing,
            "runs": self.runs,
            "generated": [str(p) for p in self.generated],
            "enabled": self.enabled,
            "auto_ran": self.auto_ran,
        }


def _candidate_roots(input_dir: Path, explicit: str = "") -> list[Path]:
    roots: list[Path] = []
    if explicit:
        roots.append(Path(explicit))
    env = os.environ.get("TRIAGEHOUND_EZ_TOOLS", "")
    if env:
        roots.append(Path(env))
    # The most common layout: <toolset>/KAPE/Modules/bin.
    for parent in [input_dir, *list(input_dir.parents)[:3]]:
        for rel in ("KAPE/Modules/bin", "Modules/bin", "EZTools", "Tools", "DFIR/Tools"):
            roots.append(parent / rel)
    for base in (r"C:\Tools", r"C:\DFIR", r"D:\Tools", r"D:\DFIR", r"E:\Tools", r"F:\Tools"):
        roots.append(Path(base))
    seen = []
    for root in roots:
        try:
            resolved = root.resolve()
        except OSError:
            continue
        if resolved not in seen and resolved.exists() and resolved.is_dir():
            seen.append(resolved)
    return seen


def needs_tools(files: list[ArtifactFile]) -> bool:
    """True when at least one raw artifact has no parsed counterpart."""
    kinds = {f.kind for f in files}
    if "evtx_raw" in kinds and "evtx_csv" not in kinds:
        return True
    if "prefetch_raw" in kinds and "prefetch_csv" not in kinds:
        return True
    if "amcache_raw" in kinds and "amcache_files" not in kinds:
        return True
    if "system_raw" in kinds and "shimcache" not in kinds:
        return True
    if "srum_raw" in kinds and not any(k.startswith("srum") for k in kinds if not k.endswith("_raw")):
        return True
    if "mft_raw" in kinds and "mft" not in kinds:
        return True
    if any(k in kinds for k in ("software_raw", "ntuser_raw", "system_raw")) and "recmd" not in kinds:
        return True
    if "usrclass_raw" in kinds and "shellbags" not in kinds:
        return True
    if "jumplist_raw" in kinds and "jumplist" not in kinds:
        return True
    if "lnk_raw" in kinds and "lnk" not in kinds:
        return True
    return False


def discover_tools(input_dir: Path, explicit: str = "") -> ToolStatus:
    status = ToolStatus()
    found: dict[str, str] = {}
    for root in _candidate_roots(input_dir, explicit):
        if len(found) == len(TOOL_EXES):
            break
        # Check the root itself first, then a bounded recursive search.
        for key, exe in TOOL_EXES.items():
            if key in found:
                continue
            direct = root / exe
            if direct.is_file():
                found[key] = str(direct)
        if len(found) == len(TOOL_EXES):
            break
        for current, dirs, files in os.walk(root):
            depth = len(Path(current).relative_to(root).parts)
            if depth >= 7:
                dirs[:] = []
            dirs[:] = [d for d in dirs if d.lower() not in SEARCH_SKIP]
            lower_files = {f.lower(): f for f in files}
            for key, exe in TOOL_EXES.items():
                if key not in found and exe.lower() in lower_files:
                    found[key] = str(Path(current) / lower_files[exe.lower()])
            if len(found) == len(TOOL_EXES):
                break
    status.tools = found
    if found:
        try:
            status.root = os.path.commonpath(list(found.values()))
            if Path(status.root).suffix.lower() == ".exe":
                status.root = str(Path(status.root).parent)
        except ValueError:
            status.root = str(Path(next(iter(found.values()))).parent)
    status.missing = {k: v for k, v in TOOL_EXES.items() if k not in found}
    return status


class ToolRunner:
    def __init__(self, status: ToolStatus, output_dir: Path, *, timeout: int = 3600) -> None:
        self.status = status
        self.output_dir = output_dir
        self.timeout = timeout
        self.log_dir = output_dir / "logs"
        self.log_dir.mkdir(parents=True, exist_ok=True)
        self.batch = Path(__file__).parent / "data" / "triagehound.reb"

    # ------------------------------------------------------------------
    def _safe(self, text: str) -> str:
        return sanitize_filename(text or "host")

    def _out(self, af: ArtifactFile, kind: str) -> Path:
        path = self.output_dir / self._safe(af.host) / kind
        path.mkdir(parents=True, exist_ok=True)
        return path

    def _run(self, key: str, args: list[str], cwd: Optional[Path] = None,
             out_dir: Optional[Path] = None) -> bool:
        exe = self.status.tools.get(key)
        if not exe:
            return False
        cmd = [exe, *args]
        stamp = time.strftime("%Y%m%d_%H%M%S")
        log_path = self.log_dir / f"{stamp}_{key}_{hashlib.sha1(' '.join(cmd).encode()).hexdigest()[:8]}.log"
        started = time.time()
        try:
            proc = subprocess.run(
                cmd, cwd=str(cwd or Path(exe).parent), capture_output=True, text=True,
                encoding="utf-8", errors="replace", timeout=self.timeout,
            )
            output = (proc.stdout or "") + "\n" + (proc.stderr or "")
            ok = proc.returncode == 0
        except (OSError, subprocess.TimeoutExpired) as exc:
            output = f"ERROR: {exc}"
            ok = False
        # EZ Tools frequently return exit code 0 even when a dirty hive or a
        # bad argument prevented any output. Treat "no CSV" as a failure so the
        # UI and CLI can report it accurately.
        if out_dir is not None:
            try:
                produced = list(out_dir.glob("*.csv"))
            except OSError:
                produced = []
            if not produced:
                ok = False
                output += "\n[TriageHound] No CSV output was produced by this run."
        duration = time.time() - started
        try:
            log_path.write_text(output[-200_000:], encoding="utf-8", errors="replace")
        except OSError:
            pass
        self.status.runs.append({
            "tool": key,
            "command": " ".join(f'"{x}"' if " " in x else x for x in cmd),
            "ok": ok,
            "seconds": round(duration, 2),
            "log": str(log_path),
        })
        return ok

    # ------------------------------------------------------------------
    def run_missing(self, files: list[ArtifactFile]) -> list[ArtifactFile]:
        """Run parsers for raw artifacts that do not already have CSV output."""
        if not self.status.tools:
            return []
        raw = [f for f in files if f.kind in RAW_KINDS]
        if not raw:
            self.status.auto_ran = True
            return []
        existing = {f.kind for f in files}
        by_kind: dict[str, list[ArtifactFile]] = {}
        for f in raw:
            by_kind.setdefault(f.kind, []).append(f)

        # EVTX: one pass per directory. Process each top/host independently.
        if "evtx_raw" in by_kind and "evtx_csv" not in existing:
            groups: dict[tuple[str, str], list[ArtifactFile]] = {}
            for af in by_kind["evtx_raw"]:
                groups.setdefault((af.host, str(af.path.parent)), []).append(af)
            for (host, directory), members in groups.items():
                out = self._out(members[0], "evtx")
                digest = hashlib.sha1(directory.encode("utf-8", "replace")).hexdigest()[:8]
                self._run("evtx", ["-d", directory, "--csv", str(out),
                                   "--csvf", f"evtx_{digest}.csv"], out_dir=out)

        if "prefetch_raw" in by_kind and "prefetch_csv" not in existing:
            groups: dict[tuple[str, str], list[ArtifactFile]] = {}
            for af in by_kind["prefetch_raw"]:
                groups.setdefault((af.host, str(af.path.parent)), []).append(af)
            for (host, directory), members in groups.items():
                out = self._out(members[0], "prefetch")
                digest = hashlib.sha1(directory.encode("utf-8", "replace")).hexdigest()[:8]
                self._run("prefetch", ["-d", directory, "--csv", str(out),
                                       "--csvf", f"prefetch_{digest}.csv"], out_dir=out)

        if "amcache_raw" in by_kind and "amcache_files" not in existing:
            for af in by_kind["amcache_raw"][:8]:
                out = self._out(af, "amcache")
                self._run("amcache", ["-f", str(af.path), "--nl", "--csv", str(out),
                                      "--csvf", f"amcache_{hashlib.sha1(str(af.path).encode()).hexdigest()[:8]}.csv"],
                          out_dir=out)

        if "system_raw" in by_kind and "shimcache" not in existing:
            for af in by_kind["system_raw"][:8]:
                out = self._out(af, "shimcache")
                self._run("shimcache", ["-f", str(af.path), "--nl", "--csv", str(out),
                                        "--csvf", f"shimcache_{hashlib.sha1(str(af.path).encode()).hexdigest()[:8]}.csv"],
                          out_dir=out)

        if "srum_raw" in by_kind and not any(
            k in existing for k in ("srum_network", "srum_app", "srum_timeline")
        ):
            for af in by_kind["srum_raw"][:8]:
                out = self._out(af, "srum")
                # Passing a dirty SOFTWARE hive can make SrumECmd abort. The
                # SRUM tables are still useful without the friendly app names,
                # so the hive is optional here.
                self._run("srum", ["-f", str(af.path), "--csv", str(out)], out_dir=out)

        if "mft_raw" in by_kind and "mft" not in existing:
            for af in by_kind["mft_raw"][:8]:
                out = self._out(af, "mft")
                self._run("mft", ["-f", str(af.path), "--csv", str(out),
                                  "--csvf", f"mft_{hashlib.sha1(str(af.path).encode()).hexdigest()[:8]}.csv"],
                          out_dir=out)

        # Targeted registry pass. RECmd can accept a directory, which is the
        # most efficient way to process a KAPE folder with many hives.
        hives = by_kind.get("software_raw", []) + by_kind.get("ntuser_raw", []) + by_kind.get("system_raw", [])
        if hives and "recmd" not in existing and self.status.tools.get("recmd") and self.batch.exists():
            for host in sorted({h.host for h in hives if h.host}):
                members = [h for h in hives if h.host == host]
                base = Path(os.path.commonpath([str(h.path.parent) for h in members])) if members else None
                if not base:
                    continue
                out = self.output_dir / self._safe(host) / "recmd"
                out.mkdir(parents=True, exist_ok=True)
                self._run("recmd", ["-d", str(base), "--nl", "--bn", str(self.batch), "--csv", str(out),
                                    "--csvf", f"recmd_{hashlib.sha1(str(base).encode()).hexdigest()[:8]}.csv"],
                          out_dir=out)

        # Shellbags / jumplists / LNK.
        if by_kind.get("usrclass_raw") and "shellbags" not in existing and self.status.tools.get("shellbags"):
            for host in sorted({h.host for h in by_kind["usrclass_raw"] if h.host}):
                members = [h for h in by_kind["usrclass_raw"] if h.host == host]
                base = Path(os.path.commonpath([str(h.path.parent) for h in members]))
                out = self.output_dir / self._safe(host) / "shellbags"
                out.mkdir(parents=True, exist_ok=True)
                self._run("shellbags", ["-d", str(base), "--nl", "--csv", str(out),
                                        "--csvf", f"shellbags_{hashlib.sha1(str(base).encode()).hexdigest()[:8]}.csv"],
                          out_dir=out)

        if by_kind.get("jumplist_raw") and "jumplist" not in existing and self.status.tools.get("jumplist"):
            for host in sorted({h.host for h in by_kind["jumplist_raw"] if h.host}):
                members = [h for h in by_kind["jumplist_raw"] if h.host == host]
                base = Path(os.path.commonpath([str(h.path.parent) for h in members]))
                out = self.output_dir / self._safe(host) / "jumplist"
                out.mkdir(parents=True, exist_ok=True)
                self._run("jumplist", ["-d", str(base), "--csv", str(out), "-q",
                                       "--csvf", f"jumplist_{hashlib.sha1(str(base).encode()).hexdigest()[:8]}.csv"],
                          out_dir=out)

        if by_kind.get("lnk_raw") and "lnk" not in existing and self.status.tools.get("lnk"):
            for host in sorted({h.host for h in by_kind["lnk_raw"] if h.host}):
                members = [h for h in by_kind["lnk_raw"] if h.host == host]
                base = Path(os.path.commonpath([str(h.path.parent) for h in members]))
                out = self.output_dir / self._safe(host) / "lnk"
                out.mkdir(parents=True, exist_ok=True)
                self._run("lnk", ["-d", str(base), "--csv", str(out), "-q",
                                  "--csvf", f"lnk_{hashlib.sha1(str(base).encode()).hexdigest()[:8]}.csv"],
                          out_dir=out)

        generated = discover(self.output_dir)
        # Remove nested duplicates of our own output if any.
        self.status.generated = [f.path for f in generated]
        self.status.auto_ran = True
        return generated
