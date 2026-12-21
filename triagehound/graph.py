from __future__ import annotations

import hashlib
import ntpath
import re
from collections import Counter, defaultdict
from typing import Any, Iterable, Optional

from .util import (
    is_public_ip,
    now_iso,
    parse_timestamp,
    stable_id,
    to_iso,
)

# ---------------------------------------------------------------------------
# Vocabulary
# ---------------------------------------------------------------------------

KINDS: dict[str, dict[str, Any]] = {
    "Host": {"ru": "Компьютер", "color": "#58c8ff", "glyph": "H", "order": 0},
    "User": {"ru": "Учётная запись", "color": "#ffd166", "glyph": "U", "order": 1},
    "Group": {"ru": "Группа", "color": "#a3e635", "glyph": "G", "order": 2},
    "Binary": {"ru": "Исполняемый файл", "color": "#ff6b8a", "glyph": "B", "order": 3},
    "Script": {"ru": "Скрипт", "color": "#fb923c", "glyph": "S", "order": 4},
    "File": {"ru": "Файл", "color": "#b8c2d6", "glyph": "F", "order": 5},
    "Service": {"ru": "Служба", "color": "#b388ff", "glyph": "V", "order": 6},
    "Task": {"ru": "Задача планировщика", "color": "#f59e0b", "glyph": "T", "order": 7},
    "Network": {"ru": "Сетевой объект", "color": "#34d399", "glyph": "N", "order": 8},
    "USB": {"ru": "USB-устройство", "color": "#f472b6", "glyph": "D", "order": 9},
    "Registry": {"ru": "Ключ реестра", "color": "#94a3b8", "glyph": "R", "order": 10},
    "Artifact": {"ru": "Артефакт", "color": "#c6a15b", "glyph": "A", "order": 3},
    "Process": {"ru": "Процесс", "color": "#e0a458", "glyph": "P", "order": 11},
    "Container": {"ru": "Контейнер", "color": "#5aa9a3", "glyph": "C", "order": 12},
    "Hash": {"ru": "Хеш", "color": "#22d3ee", "glyph": "#", "order": 13},
}

SEVERITY_WEIGHT = {
    "critical": 40,
    "high": 25,
    "medium": 12,
    "low": 5,
    "info": 1,
}

SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}

EDGE_LABELS = {
    "EXECUTED": "запустил",
    "OBSERVED": "обнаружен",
    "HAS_FILE": "содержит файл",
    "HAS_USER": "учётная запись",
    "OPENED": "открыл",
    "AUTORUN": "автозапуск",
    "HAS_SERVICE": "служба",
    "SERVICE_RUNS": "запускает",
    "HAS_TASK": "задача",
    "TASK_RUNS": "запускает",
    "SPAWNED": "породил",
    "CONNECTED": "соединение",
    "DNS_QUERY": "DNS-запрос",
    "VISITED": "посещал",
    "DOWNLOADED": "скачал",
    "REFERENCED": "ссылается",
    "AUTHENTICATED": "вход",
    "AUTH_FROM": "вход с",
    "FAILED_AUTH": "неудачный вход",
    "EXPLICIT_CRED": "явные учётные данные",
    "USED_CREDENTIALS": "использовал учётные данные",
    "CREATED_USER": "создал учётную запись",
    "DELETED_USER": "удалил учётную запись",
    "CHANGED_USER": "изменил учётную запись",
    "ADDED_MEMBER": "добавил в группу",
    "MEMBER_OF": "состоит в",
    "ISSUED_TASK": "создал задачу",
    "INSTALLED_SERVICE": "установил службу",
    "CLEARED_LOG": "очистил журнал",
    "DEFENDER_DETECT": "обнаружил угрозу",
    "WMI_PERSIST": "WMI-подписка",
    "USB_MOUNTED": "подключено к",
    "USB_USED": "использовал USB",
    "DETECTED": "детект",
    "RAN_SCRIPT": "выполнил скрипт",
    "SHARE": "сетевой ресурс",
    "CREATED_FILE": "создал файл",
    "ACCESSED": "обратился к",
    "INJECTED": "внедрился в",
    "BITS_JOB": "BITS-задание",
    "FIREWALL_RULE": "правило firewall",
    "HAS_PROCESS": "процесс",
    "RUN_AS": "запущен от",
    "RUNS_IMAGE": "образ",
    "LISTENS": "слушает",
    "CONTAINS": "содержит",
    "HAS_CONTAINER": "контейнер",
    "HTTP_REQUEST": "HTTP-запрос",
    "SUDO": "sudo",
    "MOUNTS": "монтирует",
    "OWNS": "владеет",
    "EXPOSES": "публикует порт",
    "HAS_HASH": "хеш файла",
    "HAS_ARTIFACT": "артефакт",
    "HAS_ADS": "ADS",
    "HAS_GROUP": "группа",
    "HAS_SERVICE": "служба",
    "USN_EVENT": "USN-событие",
}

# Node keys that should never become visible accounts.
_SKIP_USERS = {
    "system", "local service", "network service", "anonymous logon", "localsystem",
    "nt authority\\system", "nt authority\\local service", "nt authority\\network service",
    "nt authority\\anonymous logon", "nt authority\\localservice", "nt authority\\networkservice",
    "font driver host\\umfd-0", "font driver host\\umfd-1", "window manager\\dwm-1",
    "window manager\\dwm-2", "window manager\\dwm-3",
}

SYSTEM_NAMES = {
    "svchost.exe", "lsass.exe", "services.exe", "winlogon.exe", "wininit.exe",
    "csrss.exe", "smss.exe", "explorer.exe", "rundll32.exe", "regsvr32.exe",
    "powershell.exe", "pwsh.exe", "cmd.exe", "mshta.exe", "wscript.exe",
    "cscript.exe", "certutil.exe", "bitsadmin.exe", "schtasks.exe", "sc.exe",
    "net.exe", "net1.exe", "wmic.exe", "tasklist.exe", "whoami.exe",
}

USER_WRITABLE_MARKERS = (
    "\\users\\", "\\appdata\\", "\\temp\\", "\\tmp\\", "\\downloads\\",
    "\\programdata\\", "\\public\\", "\\$recycle.bin\\", "\\perflogs\\",
    "\\windows\\temp\\", "\\desktop\\", "\\documents\\", "\\startup\\",
)

EXEC_EXTS = {
    ".exe", ".dll", ".sys", ".scr", ".com", ".cpl", ".ocx", ".msi", ".msix",
    ".ps1", ".psm1", ".bat", ".cmd", ".vbs", ".vbe", ".js", ".jse", ".wsf",
    ".hta", ".jar", ".py", ".pl", ".sh", ".iso", ".img", ".lnk", ".pif",
}


# ---------------------------------------------------------------------------
# Canonicalisation
# ---------------------------------------------------------------------------

def normalize_host(value: Any) -> str:
    text = str(value or "").strip().strip('"')
    if not text or text in {"-", "localhost", "unknown"}:
        return ""
    text = text.rstrip(".")
    # Strip a NETBIOS/AD domain prefix from FQDN-like names only for display
    # reasons is risky; keep the full name but normalise case for matching.
    return text


def _strip_sid_suffix(text: str) -> str:
    return re.sub(r"\s*\((?:S-\d+-\d+(?:-\d+)*)\)\s*$", "", text).strip()


def normalize_user(value: Any, host: str = "") -> tuple[str, str, bool]:
    """Return (display, key, is_account).

    The key is case-insensitive and scoped to a host for local accounts.
    Machine/virtual accounts are rejected with is_account=False.
    """
    raw = _strip_sid_suffix(str(value or "").strip().strip('"'))
    raw = raw.replace(" (S-1-5-18)", "")
    if not raw or raw in {"-", "-\\-", "\\-", "N/A", "None", "null"}:
        return "", "", False
    raw = raw.strip("\\")
    if raw.lower().startswith("s-1-"):
        return raw, raw.lower(), False

    domain = ""
    name = raw
    if "\\" in raw:
        domain, name = raw.split("\\", 1)
    elif "/" in raw:
        domain, name = raw.split("/", 1)
    domain = domain.strip()
    name = name.strip()
    if not name or name == "-":
        return "", "", False

    low_name = name.lower()
    if low_name.endswith("$"):
        return "", "", False
    if low_name in {"system", "local service", "network service", "anonymous logon",
                    "defaultaccount", "defaultuser0", "wdagutilityaccount"} and not domain:
        # defaultuser0/WDAG can still matter, but system service identities add
        # little to an endpoint relationship graph.
        if low_name in {"system", "local service", "network service", "anonymous logon"}:
            return "", "", False
    if low_name.startswith(("umfd-", "dwm-")):
        return "", "", False
    if domain.lower() in {"font driver host", "window manager", "nt authority"}:
        return "", "", False
    if domain.lower() in {"workgroup", ".", "localhost"} or not domain:
        domain = host or ""
    elif host and domain.casefold() == host.casefold():
        domain = host

    key = f"{domain}\\{name}" if domain else name
    display = f"{domain}\\{name}" if domain else name
    if key.casefold() in _SKIP_USERS:
        return "", "", False
    return display, key.casefold(), True


def normalize_group(value: Any, host: str = "") -> tuple[str, str]:
    raw = _strip_sid_suffix(str(value or "").strip())
    if not raw or raw in {"-", "None"}:
        return "", ""
    domain, name = "", raw
    if "\\" in raw:
        domain, name = raw.split("\\", 1)
    if domain.lower() in {"workgroup", ".", "localhost"} or not domain:
        domain = host
    key = f"{domain}\\{name}" if domain else name
    return (f"{domain}\\{name}" if domain else name), key.casefold()


def has_drive(path: str) -> bool:
    return bool(re.match(r"^[a-zA-Z]:", path))


def normalize_path(value: Any, default_drive: str = "C:") -> tuple[str, str, bool]:
    """Return (display_path, key, path_known)."""
    text = str(value or "").strip().strip('"')
    if not text:
        return "", "", False
    text = text.split("\x00", 1)[0]
    # Take the first path out of comma-separated PE export fields.
    if ", \\VOLUME{" in text:
        text = text.split(", \\VOLUME{", 1)[0]
    if text.startswith("file:_"):
        text = text[6:]
    if text.startswith("\\??\\"):
        text = text[4:]
    if text.startswith("\\\\?\\"):
        text = text[4:]
    if text.startswith("\\\\"):
        # UNC path: keep as-is (double backslash).
        pass
    text = text.replace("/", "\\")
    volume = re.match(r"^\\?VOLUME\{[^}]+\}\\?(.*)$", text, flags=re.IGNORECASE)
    if volume:
        text = default_drive + "\\" + volume.group(1)
    device = re.match(r"^\\?Device\\HarddiskVolume\d+\\?(.*)$", text, flags=re.IGNORECASE)
    if device:
        text = default_drive + "\\" + device.group(1)
    text = re.sub(r"^\\SystemRoot\\?", lambda m: default_drive + "\\Windows\\", text, flags=re.IGNORECASE)
    text = re.sub(r"^SystemRoot\\?", lambda m: default_drive + "\\Windows\\", text, flags=re.IGNORECASE)
    text = re.sub(r"^%SystemRoot%\\?", lambda m: default_drive + "\\Windows\\", text, flags=re.IGNORECASE)
    text = re.sub(r"^%windir%\\?", lambda m: default_drive + "\\Windows\\", text, flags=re.IGNORECASE)
    text = re.sub(r"^%SystemDrive%\\?", lambda m: default_drive + "\\", text, flags=re.IGNORECASE)
    text = re.sub(r"^\\\\\?\\", "", text)

    if text.startswith("\\") and not text.startswith("\\\\"):
        text = default_drive + text
    elif not has_drive(text) and not text.startswith("\\\\"):
        low = text.lower()
        if low.startswith(("windows\\", "system32\\", "syswow64\\", "winsxs\\")):
            text = default_drive + "\\" + text
        elif low.startswith(("users\\", "programdata\\", "program files")):
            text = default_drive + "\\" + text
        else:
            # A bare file name. It is still useful as an execution fact, but
            # should not pretend to have a filesystem path.
            name = ntpath.basename(text)
            return name, "bare:" + name.casefold(), False

    if not has_drive(text):
        return text, text.casefold(), False
    text = ntpath.normpath(text)
    if len(text) == 2 and text[1] == ":":
        text += "\\"
    return text, text.casefold(), True


def path_is_user_writable(path: str) -> bool:
    low = "\\" + (path or "").lower().strip("\\") + "\\"
    return any(marker in low for marker in USER_WRITABLE_MARKERS)


def path_is_system(path: str) -> bool:
    low = (path or "").lower()
    return low.startswith(("c:\\windows\\", "c:\\program files\\", "c:\\program files (x86)\\", "\\\\?\\c:\\windows\\"))


def path_is_temp(path: str) -> bool:
    low = (path or "").lower()
    return "\\temp\\" in low or "\\tmp\\" in low or "\\windows\\temp\\" in low


def infer_user_from_path(path: str) -> str:
    match = re.search(r"\\users\\([^\\]+)\\?", path or "", re.IGNORECASE)
    if match:
        name = match.group(1)
        if name.lower() not in {"public", "default", "default user", "all users"}:
            return name
    match = re.search(r"\\documents and settings\\([^\\]+)\\?", path or "", re.IGNORECASE)
    if match:
        return match.group(1)
    return ""


def extension(path: str) -> str:
    return ntpath.splitext(path or "")[1].lower()


def basename(path: str) -> str:
    return ntpath.basename((path or "").replace("/", "\\"))


def is_executable_path(path: str) -> bool:
    return extension(path) in EXEC_EXTS


def host_scope(host: str, path_key: str) -> str:
    return f"{(host or 'unknown').casefold()}|{path_key}"


# ---------------------------------------------------------------------------
# Graph
# ---------------------------------------------------------------------------

class Graph:
    def __init__(self) -> None:
        self.nodes: dict[str, dict[str, Any]] = {}
        self.edges: dict[str, dict[str, Any]] = {}
        self.findings: dict[str, dict[str, Any]] = {}
        self.timeline: list[dict[str, Any]] = []
        self.records: list[dict[str, Any]] = []
        self.artifacts: dict[str, dict[str, Any]] = {}
        self.warnings: list[str] = []
        self.sources: list[dict[str, Any]] = []
        # Full MFT catalogue for the MFT Explorer view. Rows are stored as
        # compact arrays in finalize(); they deliberately stay separate from
        # normalised artifact records, which are curated and capped for the
        # timeline table.
        self.mft_entries: list[list[Any]] = []
        self.mft_sources: list[dict[str, Any]] = []
        self._mft_source_index: dict[tuple[str, str], int] = {}
        self.external_analysis: dict[str, Any] = {}
        self.hybrid_analysis: dict[str, Any] = {}
        self.started_at = now_iso()
        self.finished_at: Optional[str] = None
        self.observations = 0
        self.stats: Counter = Counter()
        self._timeline_keys: set[tuple] = set()

    # -- nodes ---------------------------------------------------------
    def add_node(
        self,
        kind: str,
        key: str,
        label: str = "",
        *,
        host: str = "",
        props: Optional[dict[str, Any]] = None,
        timestamp: Optional[str] = None,
        risk: int = 0,
    ) -> str:
        if kind not in KINDS:
            raise ValueError(f"Unknown node kind: {kind}")
        key = str(key or label)
        node_id = stable_id(kind, key)
        node = self.nodes.get(node_id)
        ts = to_iso(timestamp) if timestamp else None
        if node is None:
            node = {
                "id": node_id,
                "kind": kind,
                "key": key,
                "label": (label or key)[:300],
                "sublabel": "",
                "host": host or "",
                "props": {},
                "risk": int(max(0, min(100, risk))),
                "finding_ids": [],
                "first_seen": ts,
                "last_seen": ts,
                "count": 1,
                "degree": 0,
            }
            self.nodes[node_id] = node
        else:
            node["count"] += 1
            if ts:
                if not node["first_seen"] or ts < node["first_seen"]:
                    node["first_seen"] = ts
                if not node["last_seen"] or ts > node["last_seen"]:
                    node["last_seen"] = ts
            if host and not node.get("host"):
                node["host"] = host
            if risk:
                node["risk"] = min(100, max(node["risk"], int(risk)))
        if props:
            for k, v in props.items():
                if v is None or v == "":
                    continue
                if k not in node["props"] or node["props"][k] in (None, "", [], {}):
                    node["props"][k] = v
                elif isinstance(v, (int, float)) and isinstance(node["props"].get(k), (int, float)):
                    if k in {"run_count", "size", "count"}:
                        node["props"][k] = max(node["props"][k], v)
                elif k in {"aliases", "hashes", "tags", "publishers"}:
                    old = node["props"].setdefault(k, [])
                    if isinstance(old, list) and v not in old:
                        old.append(v)
        return node_id

    def get_node_by_key(self, kind: str, key: str) -> Optional[dict[str, Any]]:
        return self.nodes.get(stable_id(kind, key))

    def has_node_key(self, kind: str, key: str) -> bool:
        return stable_id(kind, key) in self.nodes

    def touch_node(self, node_id: str, timestamp: Optional[str] = None) -> None:
        node = self.nodes.get(node_id)
        if not node:
            return
        ts = to_iso(timestamp) if timestamp else None
        if ts:
            if not node["first_seen"] or ts < node["first_seen"]:
                node["first_seen"] = ts
            if not node["last_seen"] or ts > node["last_seen"]:
                node["last_seen"] = ts

    # -- edges ---------------------------------------------------------
    def add_edge(
        self,
        source: str,
        target: str,
        kind: str,
        *,
        timestamp: Optional[str] = None,
        evidence: Optional[dict[str, Any]] = None,
        props: Optional[dict[str, Any]] = None,
        risk: int = 0,
    ) -> str:
        if source not in self.nodes or target not in self.nodes:
            return ""
        edge_id = stable_id("edge", f"{source}|{kind}|{target}", 16)
        ts = to_iso(timestamp) if timestamp else None
        edge = self.edges.get(edge_id)
        if edge is None:
            edge = {
                "id": edge_id,
                "source": source,
                "target": target,
                "kind": kind,
                "label": EDGE_LABELS.get(kind, kind),
                "count": 1,
                "first_seen": ts,
                "last_seen": ts,
                "risk": int(max(0, min(100, risk))),
                "finding_ids": [],
                "props": {},
                "evidence": [],
            }
            self.edges[edge_id] = edge
        else:
            edge["count"] += 1
            if ts:
                if not edge["first_seen"] or ts < edge["first_seen"]:
                    edge["first_seen"] = ts
                if not edge["last_seen"] or ts > edge["last_seen"]:
                    edge["last_seen"] = ts
            if risk:
                edge["risk"] = min(100, max(edge["risk"], int(risk)))
        if props:
            for k, v in props.items():
                if v is None or v == "":
                    continue
                if k in {"logon_types", "ports", "protocols", "users"}:
                    old = edge["props"].setdefault(k, [])
                    if v not in old:
                        old.append(v)
                elif k not in edge["props"]:
                    edge["props"][k] = v
        if evidence and len(edge["evidence"]) < 14:
            cleaned = {k: v for k, v in evidence.items() if v not in (None, "", [], {})}
            signature = (cleaned.get("artifact"), cleaned.get("timestamp"), cleaned.get("event_id"),
                         cleaned.get("source"), cleaned.get("details"))
            if not any(
                (e.get("artifact"), e.get("timestamp"), e.get("event_id"), e.get("source"), e.get("details")) == signature
                for e in edge["evidence"]
            ):
                edge["evidence"].append(cleaned)
        return edge_id

    # -- findings ------------------------------------------------------
    def add_finding(
        self,
        rule_id: str,
        severity: str,
        title: str,
        description: str,
        *,
        node_ids: Iterable[str] = (),
        edge_ids: Iterable[str] = (),
        evidence: Optional[dict[str, Any]] = None,
        mitre: Iterable[str] = (),
        recommendation: str = "",
        dedupe_key: str = "",
        timestamp: Optional[str] = None,
    ) -> Optional[str]:
        severity = severity if severity in SEVERITY_WEIGHT else "info"
        nodes = [n for n in dict.fromkeys(node_ids) if n in self.nodes]
        edges = [e for e in dict.fromkeys(edge_ids) if e in self.edges]
        key = dedupe_key or f"{rule_id}|{'|'.join(sorted(nodes))}|{'|'.join(sorted(edges))}"
        finding_id = stable_id("finding", key, 16)
        ts = to_iso(timestamp) if timestamp else None
        finding = self.findings.get(finding_id)
        if finding is None:
            finding = {
                "id": finding_id,
                "rule_id": rule_id,
                "severity": severity,
                "title": title,
                "description": description,
                "recommendation": recommendation,
                "mitre": list(dict.fromkeys(mitre)),
                "node_ids": nodes,
                "edge_ids": edges,
                "count": 1,
                "first_seen": ts,
                "last_seen": ts,
                "evidence": [],
            }
            self.findings[finding_id] = finding
        else:
            finding["count"] += 1
            if ts:
                if not finding["first_seen"] or ts < finding["first_seen"]:
                    finding["first_seen"] = ts
                if not finding["last_seen"] or ts > finding["last_seen"]:
                    finding["last_seen"] = ts
            for n in nodes:
                if n not in finding["node_ids"]:
                    finding["node_ids"].append(n)
            for e in edges:
                if e not in finding["edge_ids"]:
                    finding["edge_ids"].append(e)
        if evidence and len(finding["evidence"]) < 24:
            cleaned = {k: v for k, v in evidence.items() if v not in (None, "", [], {})}
            if cleaned not in finding["evidence"]:
                finding["evidence"].append(cleaned)

        weight = SEVERITY_WEIGHT[severity]
        for nid in nodes:
            node = self.nodes.get(nid)
            if not node:
                continue
            node["risk"] = min(100, max(node["risk"], weight))
            if finding_id not in node["finding_ids"]:
                node["finding_ids"].append(finding_id)
        for eid in edges:
            edge = self.edges.get(eid)
            if not edge:
                continue
            edge["risk"] = min(100, max(edge["risk"], weight))
            if finding_id not in edge["finding_ids"]:
                edge["finding_ids"].append(finding_id)
        return finding_id

    # -- artifact records ---------------------------------------------
    def add_record(self, record: dict[str, Any]) -> str:
        """Store one normalised artifact observation for the explorer."""
        rid = str(record.get("id") or stable_id(
            "record",
            f"{record.get('artifact')}|{record.get('source')}|{record.get('timestamp')}|"
            f"{record.get('event_id')}|{record.get('action')}|{record.get('path')}|{len(self.records)}",
            16,
        ))
        record["id"] = rid
        record.setdefault("node_ids", [])
        record.setdefault("finding_ids", [])
        record.setdefault("risk", 0)
        self._link_artifact_node(record)
        self.records.append(record)
        return rid

    def _link_artifact_node(self, record: dict[str, Any]) -> None:
        """Make the source file a first-class graph object.

        This is what lets an analyst walk from an EVTX row or an Amcache
        entry to the exact file, and from a hash back to every artifact that
        observed it. It is deliberately cheap: one node per source file and
        one aggregated edge per host.
        """
        source = str(record.get("source") or "").strip()
        if not source:
            return
        host = str(record.get("host") or "").strip()
        label = ntpath.basename(source) or source
        key = f"{host.casefold()}|{source.casefold()}"
        artifact_id = self.add_node(
            "Artifact", key, label, host=host,
            props={"path": source, "artifact": record.get("artifact") or "Artifact",
                   "source": source, "record_count": 1},
        )
        node = self.nodes[artifact_id]
        node["props"]["record_count"] = int(node["props"].get("record_count") or 0) + 1
        if host:
            host_node = self.get_node_by_key("Host", host.casefold())
            host_id = host_node.get("id") if host_node else ""
            if host_id:
                self.add_edge(
                    host_id, artifact_id, "HAS_ARTIFACT",
                    evidence={"artifact": record.get("artifact") or "Artifact",
                              "source": source, "details": label},
                )
        ids = record.get("node_ids") or []
        if artifact_id not in ids:
            ids = [artifact_id] + ids
        # A hash that appears in an artifact gets an explicit artifact edge.
        for nid in ids:
            n = self.nodes.get(nid)
            if n and n.get("kind") == "Hash":
                self.add_edge(
                    artifact_id, nid, "CONTAINS",
                    evidence={"artifact": record.get("artifact") or "Artifact",
                              "source": source, "timestamp": record.get("timestamp"),
                              "details": f"hash {n.get('label')}"},
                )
        record["node_ids"] = ids

    # -- timeline ------------------------------------------------------
    def add_timeline(
        self,
        *,
        timestamp: Optional[str],
        artifact: str,
        action: str,
        title: str,
        detail: str = "",
        host: str = "",
        user: str = "",
        node_ids: Iterable[str] = (),
        severity: str = "info",
        source: str = "",
        record_id: str = "",
    ) -> None:
        ts = to_iso(timestamp) if timestamp else None
        if not ts:
            return
        nodes = tuple(n for n in dict.fromkeys(node_ids) if n in self.nodes)
        key = (ts, artifact, action, title, nodes)
        if key in self._timeline_keys:
            return
        self._timeline_keys.add(key)
        self.timeline.append({
            "timestamp": ts,
            "artifact": artifact,
            "action": action,
            "title": title[:260],
            "detail": detail[:2000],
            "host": host,
            "user": user,
            "node_ids": list(nodes),
            "severity": severity,
            "source": source,
            "record_id": record_id or None,
        })

    # -- artifacts -----------------------------------------------------
    def artifact_stat(self, artifact: str, **kwargs: Any) -> None:
        stat = self.artifacts.setdefault(artifact, {"name": artifact, "rows": 0, "events": 0, "files": 0})
        for key, value in kwargs.items():
            if isinstance(value, (int, float)):
                stat[key] = stat.get(key, 0) + value
            else:
                stat[key] = value

    # -- MFT catalogue -------------------------------------------------
    def add_mft_entry(self, row: list[Any], *, source: str = "", host: str = "") -> None:
        """Store one MFTECmd row for the Explorer without creating graph noise."""
        key = (host.casefold(), source.casefold())
        source_idx = self._mft_source_index.get(key)
        if source_idx is None:
            source_idx = len(self.mft_sources)
            self._mft_source_index[key] = source_idx
            self.mft_sources.append({
                "path": source,
                "host": host,
                "label": ntpath.basename(source) or source or "MFT",
            })
        self.mft_entries.append([*row, source_idx])

    # -- serialisation -------------------------------------------------
    def finalize(self, *, max_nodes: int = 4500, max_timeline: int = 6000,
                 max_records: int = 20000, max_mft_catalog: int = 300000) -> dict[str, Any]:
        self.finished_at = now_iso()
        for node in self.nodes.values():
            node["degree"] = 0
        for edge in self.edges.values():
            if edge["source"] in self.nodes:
                self.nodes[edge["source"]]["degree"] += 1
            if edge["target"] in self.nodes:
                self.nodes[edge["target"]]["degree"] += 1

        # Prune only if the graph is genuinely huge. Priority: findings,
        # execution evidence, connectivity, recency.
        pruned_nodes = 0
        pruned_edges = 0
        if max_nodes and len(self.nodes) > max_nodes:
            ranked = sorted(
                self.nodes.values(),
                key=lambda n: (
                    0 if n["finding_ids"] else 1,
                    0 if n["kind"] in {"Host", "User", "Group", "Service", "Task", "USB"} else 1,
                    -n["risk"],
                    -n["degree"],
                    n["kind"],
                    n["label"],
                ),
            )
            keep = {n["id"] for n in ranked[:max_nodes]}
            # Keep every node that has a finding.
            keep.update(n["id"] for n in self.nodes.values() if n["finding_ids"])
            pruned_nodes = len(self.nodes) - len(keep)
            self.nodes = {k: v for k, v in self.nodes.items() if k in keep}
            before = len(self.edges)
            self.edges = {k: e for k, e in self.edges.items()
                          if e["source"] in self.nodes and e["target"] in self.nodes}
            pruned_edges = before - len(self.edges)
            for finding in self.findings.values():
                finding["node_ids"] = [n for n in finding["node_ids"] if n in self.nodes]
                finding["edge_ids"] = [e for e in finding["edge_ids"] if e in self.edges]
            self.timeline = [t for t in self.timeline if all(n in self.nodes for n in t["node_ids"])]
            self.warnings.append(
                f"Граф ограничен {max_nodes} узлами: скрыто {pruned_nodes} узлов и {pruned_edges} связей. "
                "Увеличьте --max-nodes для полного графа."
            )

        # Recompute degrees after pruning.
        for node in self.nodes.values():
            node["degree"] = 0
        for edge in self.edges.values():
            self.nodes[edge["source"]]["degree"] += 1
            self.nodes[edge["target"]]["degree"] += 1

        # Stable sort and timeline cap.
        severity_rank = {k: v for k, v in SEVERITY_ORDER.items()}
        findings = list(self.findings.values())
        findings.sort(key=lambda f: (f["last_seen"] or "", f["title"]), reverse=True)
        findings.sort(key=lambda f: severity_rank.get(f["severity"], 9))
        timeline = sorted(
            self.timeline,
            key=lambda t: (t["timestamp"], t["artifact"], t["title"]),
        )
        if max_timeline and len(timeline) > max_timeline:
            # Keep the most significant events rather than an arbitrary prefix.
            priority = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
            timeline = sorted(
                timeline,
                key=lambda t: (priority.get(t["severity"], 9), t["timestamp"]),
            )[:max_timeline]
            timeline.sort(key=lambda t: t["timestamp"])

        sev_counts = Counter(f["severity"] for f in findings)
        kind_counts = Counter(n["kind"] for n in self.nodes.values())
        riskiest = sorted(self.nodes.values(), key=lambda n: (-n["risk"], -n["degree"]))[:12]
        score = min(100, sum(SEVERITY_WEIGHT.get(f["severity"], 0) for f in findings[:20]))
        host_values = sorted({
            n["host"] for n in self.nodes.values()
            if n.get("host") and n["host"].casefold() not in {"unknown-host", "unknown"}
        })
        if not host_values:
            host_values = sorted({n["label"] for n in self.nodes.values() if n["kind"] == "Host"})

        # Artifact records: resolve linked nodes, inherit the highest risk and
        # the most severe finding from those nodes, then cap the payload.
        sev_rank = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
        for record in self.records:
            node_ids = [nid for nid in dict.fromkeys(record.get("node_ids") or []) if nid in self.nodes]
            record["node_ids"] = node_ids
            risk = 0
            finding_ids: list[str] = []
            severity = ""
            # A host accumulates findings from all over the machine. Inheriting
            # them would mark every record on that host as "incident", so use
            # concrete objects first and fall back to the host only when the
            # record has no other linked entity.
            concrete = [nid for nid in node_ids
                        if self.nodes[nid].get("kind") not in {"Host", "Network"}]
            evidence_nodes = concrete or node_ids
            for nid in evidence_nodes:
                node = self.nodes[nid]
                risk = max(risk, int(node.get("risk") or 0))
                for fid in node.get("finding_ids") or []:
                    if fid not in finding_ids:
                        finding_ids.append(fid)
                        finding = self.findings.get(fid)
                        if finding:
                            current = finding.get("severity", "info")
                            if not severity or sev_rank.get(current, 9) < sev_rank.get(severity, 9):
                                severity = current
            record["risk"] = min(100, risk)
            record["finding_ids"] = finding_ids
            record["severity"] = severity or "info"
        records = sorted(self.records, key=lambda r: (r.get("timestamp") or "", r.get("id") or ""), reverse=True)
        if max_records and len(records) > max_records:
            records = sorted(
                records,
                key=lambda r: (
                    0 if r.get("finding_ids") else 1,
                    sev_rank.get(r.get("severity", "info"), 9),
                    -(r.get("risk") or 0),
                    r.get("timestamp") or "",
                ),
            )[:max_records]
            records.sort(key=lambda r: (r.get("timestamp") or "", r.get("id") or ""), reverse=True)
            self.warnings.append(
                f"Таблица артефактов ограничена {max_records} записями; полный граф и находки сохранены."
            )

        mft_total = len(self.mft_entries)
        mft_truncated = False
        mft_entries = self.mft_entries
        if max_mft_catalog and mft_total > max_mft_catalog:
            # Keep the catalogue ordered and predictable. The first entries
            # are metadata and high-value directories, and the normalised
            # records still contain every interesting/suspicious MFT file.
            mft_entries = self.mft_entries[:max_mft_catalog]
            mft_truncated = True
            self.warnings.append(
                f"Каталог MFT ограничен {max_mft_catalog} строками из {mft_total}; "
                "таблица нормализованных записей и находки сохранены полностью."
            )

        result = {
            "meta": {
                "app": "TriageHound",
                "schema": 2,
                "generated_at": self.finished_at,
                "scan_started": self.started_at,
                "hosts": host_values,
                "risk_score": score,
                "counts": {
                    "nodes": len(self.nodes),
                    "edges": len(self.edges),
                    "findings": len(findings),
                    "timeline": len(timeline),
                    "records": len(records),
                    "observations": self.observations,
                    "artifacts": len(self.artifacts),
                    "mft_entries": len(mft_entries),
                    "mft_total": mft_total,
                    "pruned_nodes": pruned_nodes,
                    "pruned_edges": pruned_edges,
                },
                "severity": {k: sev_counts.get(k, 0) for k in ("critical", "high", "medium", "low", "info")},
                "kinds": dict(kind_counts),
                "top_risk": [
                    {"id": n["id"], "label": n["label"], "kind": n["kind"], "risk": n["risk"]}
                    for n in riskiest
                ],
            },
            "nodes": sorted(self.nodes.values(), key=lambda n: (KINDS[n["kind"]]["order"], -n["risk"], -n["degree"])),
            "edges": sorted(self.edges.values(), key=lambda e: (-e["risk"], -e["count"])),
            "findings": findings,
            "timeline": timeline,
            "records": records,
            "artifacts": sorted(self.artifacts.values(), key=lambda a: a["name"]),
            "sources": self.sources,
            "warnings": self.warnings,
            "hybrid": getattr(self, "hybrid_analysis", {}) or {},
            "mft": mft_entries,
            "mft_sources": self.mft_sources,
            "mft_meta": {
                "schema": [
                    "entry", "parent", "sequence", "name", "extension", "size",
                    "in_use", "is_dir", "has_ads", "is_ads",
                    "created_si", "modified_si", "changed_si", "accessed_si",
                    "created_fn", "modified_fn", "changed_fn", "accessed_fn",
                    "flags", "zone_id", "parent_path", "source_index",
                ],
                "rows": mft_total,
                "stored": len(mft_entries),
                "truncated": mft_truncated,
            },
        }
        # IOC index is derived last from the final, pruned graph. Keeping it
        # server-side makes the Summary consistent between the live UI and the
        # standalone report and avoids brittle regex extraction in the browser.
        try:
            from .iocs import IOC_REVISION, build_ioc_index
            result["iocs"] = build_ioc_index(result)
            result["ioc_meta"] = {"revision": IOC_REVISION, "generated_at": now_iso()}
        except Exception as exc:  # pragma: no cover - defensive fallback
            self.warnings.append(f"Не удалось построить индекс IOC: {exc}")
            result["iocs"] = {}
        return result
