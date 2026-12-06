from __future__ import annotations

import os
from collections import Counter, defaultdict
from dataclasses import dataclass
from pathlib import Path
from typing import Iterable, Optional

from .graph import normalize_host
from .util import open_csv, peek_csv_header

# Ordered parse priority. Earlier artifacts establish identities and hosts,
# later ones enrich them.
KIND_ORDER = {
    "uac_root": 5,
    "evtx_csv": 10,
    "prefetch_csv": 20,
    "shimcache": 30,
    "recmd": 40,
    "jumplist": 50,
    "lnk": 51,
    "shellbags": 52,
    "browser": 55,
    "amcache_files": 60,
    "amcache_devices": 61,
    "amcache_containers": 62,
    "amcache_drivers": 63,
    "srum_network": 70,
    "srum_app": 71,
    "srum_timeline": 72,
    "mft": 90,
    "usn": 91,
}

RAW_KINDS = {
    "evtx_raw": "Event Log (EVTX)",
    "prefetch_raw": "Prefetch",
    "amcache_raw": "Amcache",
    "system_raw": "SYSTEM",
    "software_raw": "SOFTWARE",
    "ntuser_raw": "NTUSER",
    "usrclass_raw": "UsrClass",
    "srum_raw": "SRUM",
    "mft_raw": "MFT",
    "usn": "USN Journal",
    "lnk_raw": "LNK",
    "jumplist_raw": "JumpList",
    "shellbags_raw": "ShellBags",
}

ARTIFACT_LABELS = {
    "uac_root": "UAC / Linux",
    "evtx_csv": "Event Log (EVTX)",
    "prefetch_csv": "Prefetch",
    "shimcache": "ShimCache / AppCompatCache",
    "recmd": "Registry (RECmd)",
    "jumplist": "JumpList",
    "lnk": "LNK",
    "shellbags": "ShellBags",
    "browser": "Browser",
    "amcache_files": "Amcache",
    "amcache_devices": "Amcache (PnP)",
    "amcache_containers": "Amcache (Container)",
    "amcache_drivers": "Amcache (Driver)",
    "srum_network": "SRUM (NetworkUsages)",
    "srum_app": "SRUM (AppResource)",
    "srum_timeline": "SRUM (AppTimeline)",
    "mft": "MFT",
    "usn": "USN Journal",
}

@dataclass
class ArtifactFile:
    path: Path
    rel: str
    kind: str
    size: int
    host: str = ""
    top: str = ""

    @property
    def artifact(self) -> str:
        return ARTIFACT_LABELS.get(self.kind, RAW_KINDS.get(self.kind, self.kind))


def _has(headers: Iterable[str], *names: str) -> bool:
    low = {h.casefold() for h in headers}
    return all(n.casefold() in low for n in names)


def classify(path: Path, headers: Optional[list[str]] = None) -> str:
    name = path.name.lower()
    suffix = path.suffix.lower()
    headers = headers or []
    h = headers

    if suffix in {".csv"}:
        if name.endswith("_timeline.csv") and "pecmd" in name:
            return "skip"
        if _has(h, "EventId", "Channel") and (_has(h, "TimeCreated") or _has(h, "Payload")):
            return "evtx_csv"
        if _has(h, "ExecutableName", "RunCount") or (_has(h, "ExecutableName", "LastRun")):
            return "prefetch_csv"
        if _has(h, "EntryNumber", "ParentPath", "FileName", "InUse"):
            return "mft"
        if _has(h, "DriverName", "DriverIsKernelMode") or ("driverbinaries" in name and _has(h, "DriverName")):
            return "amcache_drivers"
        if _has(h, "AppId", "EntryNumber") or ("jumplist" in name and _has(h, "Path")):
            return "jumplist"
        if _has(h, "SourceFile", "LocalPath", "Arguments") or _has(h, "TargetIDAbsolutePath"):
            return "lnk"
        if _has(h, "ShortcutTargetPath"):
            return "skip"  # installed shortcuts, not user activity
        if _has(h, "PrimaryCategory", "FriendlyName"):
            return "amcache_containers"
        if _has(h, "Compid", "Class") and (_has(h, "Enumerator") or _has(h, "BusReportedDescription")):
            return "amcache_devices"
        if _has(h, "FullPath", "SHA1") and (_has(h, "ApplicationName") or _has(h, "FileKeyLastWriteTimestamp")):
            return "amcache_files"
        if _has(h, "ExeInfo", "Timestamp"):
            if _has(h, "ConnectedTime") and not _has(h, "BytesReceived"):
                # SrumECmd's NetworkConnections table has no remote endpoint;
                # it adds no relationship that NetworkUsages does not cover.
                return "skip"
            if _has(h, "BytesReceived", "BytesSent"):
                return "srum_network"
            if _has(h, "InterfaceLuid"):
                return "srum_network"
            if _has(h, "BackgroundBytesRead") or _has(h, "ForegroundBytesRead"):
                return "srum_app"
            if _has(h, "DurationMs"):
                return "srum_timeline"
        if _has(h, "HivePath", "KeyPath", "ValueName") or (_has(h, "KeyPath", "ValueName") and "recmd" in name):
            return "recmd"
        if _has(h, "TargetPath") and (_has(h, "AppId") or "jumplist" in name or "jlecmd" in name):
            return "jumplist"
        if _has(h, "SourceFile", "TargetPath") and ("lnk" in name or "lecmd" in name or _has(h, "Arguments")):
            return "lnk"
        if _has(h, "ShellType") or ("sbecmd" in name and _has(h, "Path")):
            return "shellbags"
        if _has(h, "Executed", "Path") or "shimcache" in name or "appcompat" in name:
            return "shimcache"
        return "skip"

    if suffix == ".evtx":
        return "evtx_raw"
    if suffix == ".pf":
        return "prefetch_raw"
    if name.startswith("amcache.hve"):
        return "amcache_raw"
    if suffix == "" and name.startswith("system"):
        return "system_raw"
    if suffix == "" and name.startswith("software"):
        return "software_raw"
    if name.startswith("ntuser.dat"):
        return "ntuser_raw"
    if name.startswith("usrclass.dat"):
        return "usrclass_raw"
    if name.startswith("srudb.dat"):
        return "srum_raw"
    if name == "$mft":
        return "mft_raw"
    if name == "$j":
        return "usn"
    if suffix == ".lnk":
        return "lnk_raw"
    if suffix in {".automaticdestinations-ms", ".customdestinations-ms"}:
        return "jumplist_raw"
    if name in {"history", "places.sqlite"} or (suffix == ".sqlite" and "places" in name):
        return "browser"
    return "skip"


def discover(input_dir: Path, *, max_files: int = 250_000) -> list[ArtifactFile]:
    results: list[ArtifactFile] = []
    input_dir = input_dir.resolve()
    for root, dirs, files in os.walk(input_dir):
        # UAC collections are directories with uac.log + live_response. Treat
        # the whole collection as one parser input instead of 7k files.
        if "uac.log" in {f.lower() for f in files} and "live_response" in dirs:
            path = Path(root)
            rel = str(path.relative_to(input_dir)).replace("\\", "/") if path != input_dir else "."
            results.append(ArtifactFile(path=path, rel=rel, kind="uac_root", size=0,
                                        top=rel.split("/")[0]))
            dirs[:] = []
            continue
        # Do not descend into our own case output if it is inside the evidence
        # tree; also avoid common irrelevant heavyweight folders.
        dirs[:] = [d for d in dirs if d.lower() not in {
            "$recycle.bin", "system volume information", "node_modules", ".git",
            "__pycache__", "winsxs", "driverstore",
        }]
        for filename in files:
            path = Path(root) / filename
            try:
                size = path.stat().st_size
            except OSError:
                continue
            headers = []
            if filename.lower().endswith(".csv"):
                headers = peek_csv_header(path)
            kind = classify(path, headers)
            if kind == "skip":
                continue
            try:
                rel_path = path.relative_to(input_dir)
                rel = str(rel_path).replace("\\", "/")
            except ValueError:
                rel = path.name
            parts = rel.split("/")
            top = parts[0] if len(parts) > 1 else ""
            results.append(ArtifactFile(path=path, rel=rel, kind=kind, size=size, top=top))
            if len(results) >= max_files:
                return results
    results.sort(key=lambda f: (KIND_ORDER.get(f.kind, 999), f.rel.casefold()))
    return results


def infer_hosts(files: list[ArtifactFile], explicit_host: str = "") -> tuple[dict[str, str], dict[str, Counter], list[str]]:
    """Infer a host for each top-level subtree using Computer columns in EVTX.

    KAPE output is commonly organised as <case>/<host>/... or as one flat folder
    per acquisition. EVTX's Computer field is the most reliable cheap signal.
    """
    explicit_host = normalize_host(explicit_host)
    top_counts: dict[str, Counter] = defaultdict(Counter)
    global_counts: Counter = Counter()
    for af in files:
        if af.kind != "evtx_csv":
            continue
        try:
            for i, row in enumerate(open_csv(af.path, limit=60_000)):
                host = normalize_host(row.get("Computer", ""))
                if not host:
                    continue
                top_counts[af.top][host] += 1
                global_counts[host] += 1
        except OSError:
            continue
    top_host: dict[str, str] = {}
    for top, counts in top_counts.items():
        top_host[top] = counts.most_common(1)[0][0]
    fallback = global_counts.most_common(1)[0][0] if global_counts else ""
    if explicit_host:
        top_host = {top: explicit_host for top in top_host}
        fallback = explicit_host

    for af in files:
        if explicit_host:
            af.host = explicit_host
        elif af.top in top_host:
            af.host = top_host[af.top]
        elif fallback:
            af.host = fallback
        elif af.top and not af.top.lower().endswith((".csv", ".dat", ".hve")):
            af.host = af.top
        else:
            af.host = ""
    hosts = []
    if explicit_host:
        hosts = [explicit_host]
    else:
        seen = []
        for af in files:
            if af.host and af.host not in seen:
                seen.append(af.host)
        hosts = seen
    return top_host, top_counts, hosts


def summarize(files: list[ArtifactFile]) -> list[dict[str, object]]:
    out = []
    for af in files:
        out.append({
            "path": af.rel,
            "kind": af.kind,
            "artifact": af.artifact,
            "host": af.host,
            "size": af.size,
            "raw": af.kind.endswith("_raw") or af.kind == "browser",
        })
    return out
