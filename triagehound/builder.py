from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any, Optional

from .graph import (
    EXEC_EXTS,
    KINDS,
    Graph,
    basename,
    extension,
    host_scope,
    infer_user_from_path,
    is_executable_path,
    normalize_group,
    normalize_host,
    normalize_path,
    normalize_user,
    path_is_system,
    path_is_temp,
    path_is_user_writable,
    SYSTEM_NAMES,
)
from .rules import RuleEngine

ARTIFACT_STAT_MAP = {
    "Registry (Autostart)": "Registry (RECmd)",
    "Registry (UserAssist)": "Registry (RECmd)",
    "Registry (Services)": "Registry (RECmd)",
    "Registry (USBSTOR)": "Registry (RECmd)",
    "Registry (BAM/DAM)": "Registry (RECmd)",
    "Registry (Defender)": "Registry (RECmd)",
    "ShimCache": "ShimCache / AppCompatCache",
}
from .util import (
    extract_domains,
    extract_ips,
    extract_urls,
    is_ip,
    is_public_ip,
    split_command_line,
    stable_id,
    to_iso,
    truncate,
)


@dataclass(slots=True)
class Observation:
    artifact: str
    action: str
    timestamp: Optional[str] = None
    host: str = ""
    user: str = ""
    path: str = ""
    path2: str = ""
    process: str = ""
    parent: str = ""
    cmdline: str = ""
    remote: str = ""
    remote_kind: str = ""
    port: str = ""
    name: str = ""
    target_user: str = ""
    group: str = ""
    sid: str = ""
    event_id: str = ""
    channel: str = ""
    source_file: str = ""
    evidence: str = ""
    attrs: dict[str, Any] = field(default_factory=dict)


ACTION_TITLES = {
    "EXECUTED": "Запуск",
    "PRESENT": "Обнаружен файл",
    "PROCESS_START": "Процесс",
    "CONNECT": "Соединение",
    "DNS": "DNS-запрос",
    "OPENED": "Открыт файл",
    "LOGON": "Вход",
    "FAILED_LOGON": "Неудачный вход",
    "EXPLICIT_CRED": "Явные учётные данные",
    "SERVICE_INSTALL": "Установка службы",
    "SERVICE_START": "Служба",
    "TASK_CREATE": "Задача планировщика",
    "TASK_RUN": "Запуск задачи",
    "AUTORUN": "Автозапуск",
    "WMI_PERSIST": "WMI-персистентность",
    "USB": "USB-устройство",
    "USB_USE": "Использование USB",
    "DEFENDER_DETECT": "Детект Defender",
    "DEFENDER_CONFIG": "Настройка Defender",
    "LOG_CLEAR": "Очистка журнала",
    "ACCOUNT_CREATE": "Создание учётной записи",
    "ACCOUNT_DELETE": "Удаление учётной записи",
    "ACCOUNT_CHANGE": "Изменение учётной записи",
    "GROUP_ADD": "Членство в группе",
    "SCRIPT": "Скрипт",
    "FILE_CREATE": "Создан файл",
    "INJECTION": "Внедрение в процесс",
    "LSASS_ACCESS": "Доступ к LSASS",
    "BITS": "BITS-задание",
    "SHARE": "Сетевой ресурс",
    "FIREWALL_RULE": "Правило firewall",
    "VISITED": "Посещение",
    "DOWNLOADED": "Скачивание",
}


def _clean_cmd(value: str) -> str:
    return re.sub(r"\s+", " ", (value or "").strip())[:6000]


def _json_safe(value: Any, depth: int = 0) -> Any:
    if depth > 3:
        return truncate(str(value), 1200)
    if value is None or isinstance(value, (bool, int, float)):
        return value
    if isinstance(value, str):
        return truncate(value, 4000)
    if isinstance(value, (list, tuple)):
        return [_json_safe(v, depth + 1) for v in value[:80]]
    if isinstance(value, dict):
        return {str(k): _json_safe(v, depth + 1) for k, v in list(value.items())[:80]}
    return truncate(str(value), 1200)


def _extract_image(value: str) -> str:
    """Pull an executable/driver path out of a service ImagePath value."""
    text = (value or "").strip()
    if not text:
        return ""
    exe, _ = split_command_line(text)
    if exe and extension(exe) in EXEC_EXTS:
        return exe
    match = re.search(r"([A-Za-z]:\\.+?\.(?:exe|sys|dll|bat|cmd|ps1))(?:\s|$)", text, re.IGNORECASE)
    if match:
        return match.group(1)
    return exe or text


def _remote_parts(value: str) -> tuple[str, str]:
    text = (value or "").strip().strip("[]")
    if not text or text in {"-", "*", "localhost", "127.0.0.1", "::1"}:
        return "", ""
    # IPv6 with port is not common in these CSVs; handle IPv4 and host:port.
    if text.count(":") == 1 and not text.startswith("http"):
        host, port = text.rsplit(":", 1)
        if port.isdigit():
            return host, port
    return text, ""


def _initial_path_risk(path: str) -> int:
    if not path:
        return 0
    low = path.lower()
    name = basename(low)
    score = 0
    # Ordinary installers/updaters are still tagged, but at a much lower base
    # score so they do not crowd the "top risk" view.
    benign_re = r"^(?:vc_?redist|vcredist|setup|installer|update|microsoftedge|onedrive|filecoauth|discord|kape|7z|winrar|python|code|teams|slack|zoom|chrome|firefox).*\.(?:exe|msi)$"
    if re.match(benign_re, name):
        return 8 if path_is_temp(path) else 4
    if path_is_user_writable(path):
        score += 12
    if path_is_temp(path):
        score += 12
    if "\\downloads\\" in low:
        score += 6
    if name in SYSTEM_NAMES and not path_is_system(path):
        score += 30
    if low.count(".") >= 3 and extension(low) in EXEC_EXTS:
        score += 15
    if re.search(r"(^|[\\_.-])(mimikatz|psexec|procdump|rubeus|sharphound|anydesk|ngrok|rustdesk|teamviewer)([\\_.-]|$)", low):
        score += 30
    return min(score, 45)


class Builder:
    def __init__(self, graph: Graph, case_name: str, default_host: str = "",
                 options: Any = None) -> None:
        self.graph = graph
        self.case_name = case_name
        self.default_host = normalize_host(default_host)
        self.options = options
        self.rule_engine = RuleEngine(self)
        # Complete raw EVTX events for Sigma; the normal parser deliberately
        # normalizes only selected event IDs for the graph.
        self.sigma_events: list[dict[str, Any]] = []
        self.sid_users: dict[str, str] = {}
        self._host_users: set[tuple[str, str]] = set()
        self._artifact_files: set[tuple[str, str]] = set()
        self._quick_nodes: dict[tuple[str, str], str] = {}
        self.obs_count = 0

    # ------------------------------------------------------------------
    # Low-level helpers
    # ------------------------------------------------------------------
    def _host(self, value: str) -> str:
        return normalize_host(value) or self.default_host or "unknown-host"

    def ensure_host(self, host: str, timestamp: Optional[str] = None) -> str:
        host = self._host(host)
        node_id = self.graph.add_node(
            "Host",
            host.casefold(),
            host,
            host=host,
            props={"hostname": host, "role": "endpoint"},
            timestamp=timestamp,
        )
        self._quick_nodes[("Host", host.casefold())] = node_id
        return node_id

    def ensure_user(
        self,
        user: str,
        host: str,
        timestamp: Optional[str] = None,
        *,
        sid: str = "",
        link_host: bool = True,
    ) -> str:
        display, key, ok = normalize_user(user, host)
        if not ok:
            if sid and sid in self.sid_users:
                return self.sid_users[sid]
            return ""
        node = self.graph.nodes.get(stable_id("User", key))
        node_id = self.graph.add_node(
            "User",
            key,
            display,
            host=host,
            props={
                "account": display,
                "domain": display.split("\\", 1)[0] if "\\" in display else "",
                "sid": sid or None,
                "is_local": bool(host and display.lower().startswith(host.lower() + "\\")),
            },
            timestamp=timestamp,
        )
        if sid:
            self.sid_users[sid] = node_id
            self.graph.nodes[node_id]["props"]["sid"] = sid
        if link_host and host:
            h_id = self.ensure_host(host, timestamp)
            pair = (h_id, node_id)
            if pair not in self._host_users:
                self.graph.add_edge(h_id, node_id, "HAS_USER", timestamp=timestamp)
                self._host_users.add(pair)
        return node_id

    def ensure_binary(
        self,
        path: str,
        host: str,
        timestamp: Optional[str] = None,
        *,
        props: Optional[dict[str, Any]] = None,
        kind: str = "",
    ) -> tuple[str, str, bool]:
        display, key, known = normalize_path(path)
        if not display:
            return "", "", False
        if not kind:
            kind = "Binary" if is_executable_path(display) else "File"
        scope = host_scope(host, key)
        node_id = self.graph.add_node(
            kind,
            scope,
            basename(display) or display,
            host=host,
            props={
                "path": display,
                "file_name": basename(display),
                "extension": extension(display),
                "directory": display.rsplit("\\", 1)[0] if "\\" in display else "",
                "path_known": known,
                **(props or {}),
            },
            timestamp=timestamp,
            risk=_initial_path_risk(display),
        )
        return node_id, display, known

    def ensure_file(self, path: str, host: str, timestamp: Optional[str] = None,
                    props: Optional[dict[str, Any]] = None) -> tuple[str, str]:
        kind = "Binary" if is_executable_path(path) else "File"
        node_id, display, _ = self.ensure_binary(path, host, timestamp, props=props, kind=kind)
        return node_id, display

    def ensure_hash(self, algorithm: str, value: str, host: str = "",
                    timestamp: Optional[str] = None,
                    props: Optional[dict[str, Any]] = None) -> str:
        algorithm = (algorithm or "hash").upper().replace(" ", "")
        value = (value or "").strip().lower()
        if not value or not re.fullmatch(r"[0-9a-f]{16,128}", value):
            return ""
        return self.graph.add_node(
            "Hash", f"hash:{algorithm}:{value}",
            f"{algorithm} {value[:16]}…", host=host,
            props={"algorithm": algorithm, "value": value, "short": value[:16],
                   "full_hash": value, **(props or {})},
            timestamp=timestamp,
        )

    def attach_hashes(self, binary_id: str, obs: Observation, host: str) -> list[str]:
        """Attach every hash carried by an observation to the binary and record."""
        if not binary_id:
            return []
        values: dict[str, str] = {}
        raw = obs.attrs.get("hashes") or obs.attrs.get("Hashes")
        event_data = obs.attrs.get("event_data") or {}
        if not raw and isinstance(event_data, dict):
            raw = event_data.get("Hashes") or event_data.get("hashes")
        text = str(raw or "")
        for algorithm, value in re.findall(
                r"(SHA1|SHA256|SHA-1|SHA-256|MD5|IMPHASH)\s*[=:]\s*([0-9a-fA-F]{16,64})",
                text, re.IGNORECASE):
            values[algorithm.upper().replace("-", "")] = value
        for key, algorithm in (("sha1", "SHA1"), ("sha256", "SHA256"),
                               ("md5", "MD5"), ("imphash", "IMPHASH")):
            value = obs.attrs.get(key) or (event_data.get(key) if isinstance(event_data, dict) else "")
            if value:
                values.setdefault(algorithm, str(value))
        hash_ids: list[str] = []
        for algorithm, value in values.items():
            hash_id = self.ensure_hash(algorithm, value, host, obs.timestamp)
            if not hash_id:
                continue
            hash_ids.append(hash_id)
            self.graph.add_edge(
                binary_id, hash_id, "HAS_HASH", timestamp=obs.timestamp,
                evidence=self._edge_evidence(obs, f"{algorithm}={value}"),
            )
        return hash_ids

    def ensure_network(self, value: str, timestamp: Optional[str] = None,
                       *, kind_hint: str = "") -> tuple[str, str]:
        value = (value or "").strip().strip("[]")
        if not value or value in {"-", "*"}:
            return "", ""
        port = ""
        if value.startswith(("http://", "https://")):
            net_type = "url"
            # Port separation for URLs is unnecessary for identity.
            label = re.sub(r"^https?://", "", value).split("/", 1)[0]
            key = "url:" + value
        else:
            value, port = _remote_parts(value)
            if not value:
                return "", ""
            if is_ip(value):
                net_type = "ip"
            elif "." in value:
                net_type = "domain"
            else:
                net_type = kind_hint or "hostname"
            label = value
            key = f"{net_type}:{value.casefold()}"
        node_id = self.graph.add_node(
            "Network",
            key,
            label,
            props={
                "value": value,
                "remote": value,
                "network_type": net_type,
                "port": port or None,
                "public": is_public_ip(value) if net_type == "ip" else None,
            },
            timestamp=timestamp,
            risk=8 if is_public_ip(value) else 0,
        )
        return node_id, label

    def ensure_service(self, host: str, name: str, timestamp: Optional[str] = None,
                       props: Optional[dict[str, Any]] = None) -> str:
        if not name:
            return ""
        key = f"{host.casefold()}|{name.casefold()}"
        return self.graph.add_node(
            "Service", key, name, host=host,
            props={"service_name": name, **(props or {})},
            timestamp=timestamp,
        )

    def ensure_task(self, host: str, name: str, timestamp: Optional[str] = None,
                    props: Optional[dict[str, Any]] = None) -> str:
        if not name:
            return ""
        key = f"{host.casefold()}|{name.casefold()}"
        label = name.rsplit("\\", 1)[-1] or name
        return self.graph.add_node(
            "Task", key, label, host=host,
            props={"task_name": name, **(props or {})},
            timestamp=timestamp,
        )

    def ensure_usb(self, host: str, name: str, timestamp: Optional[str] = None,
                   props: Optional[dict[str, Any]] = None) -> str:
        name = (name or "").strip()
        if not name:
            return ""
        key = f"usb|{name.casefold()}"
        return self.graph.add_node(
            "USB", key, name, host=host,
            props={"device": name, **(props or {})},
            timestamp=timestamp,
        )

    def ensure_group(self, group: str, host: str, timestamp: Optional[str] = None) -> str:
        display, key = normalize_group(group, host)
        if not display:
            return ""
        return self.graph.add_node(
            "Group", key, display, host=host,
            props={"group": display}, timestamp=timestamp,
        )

    # ------------------------------------------------------------------
    # Linux / UAC entities
    # ------------------------------------------------------------------
    def ensure_linux_user(self, name: str, host: str, *, uid: str = "", gid: str = "",
                          home: str = "", shell: str = "", system: bool = False,
                          timestamp: Optional[str] = None) -> str:
        if not name:
            return ""
        node_id = self.graph.add_node(
            "User", f"linux|{host.casefold()}|{name}", name, host=host,
            props={"account": name, "uid": uid, "gid": gid, "home": home,
                   "shell": shell, "os": "linux",
                   "system": bool(system or not uid or uid == "65534")},
            timestamp=timestamp,
        )
        h_id = self.ensure_host(host, timestamp)
        pair = (h_id, node_id)
        if pair not in self._host_users:
            self.graph.add_edge(h_id, node_id, "HAS_USER", timestamp=timestamp)
            self._host_users.add(pair)
        return node_id

    def ensure_linux_group(self, name: str, host: str, *, gid: str = "",
                           timestamp: Optional[str] = None) -> str:
        if not name:
            return ""
        return self.graph.add_node(
            "Group", f"linux|{host.casefold()}|{name}", name, host=host,
            props={"group": name, "gid": gid, "os": "linux"}, timestamp=timestamp,
        )

    def ensure_linux_file(self, path: str, host: str, *, executable: bool = False,
                          kind: str = "", props: Optional[dict[str, Any]] = None,
                          timestamp: Optional[str] = None) -> str:
        path = (path or "").strip().strip('"')
        if not path:
            return ""
        if not kind:
            kind = "Binary" if executable else "File"
        label = path.rstrip("/").rsplit("/", 1)[-1] or path
        return self.graph.add_node(
            kind, f"linux|{host.casefold()}|{path}", label, host=host,
            props={"path": path, "file_name": label, "os": "linux", **(props or {})},
            timestamp=timestamp,
        )

    def ensure_process(self, host: str, pid: str, *, user_id: str = "", command: str = "",
                       ppid: str = "", image_path: str = "", container_id: str = "",
                       timestamp: Optional[str] = None) -> str:
        pid = str(pid or "").strip()
        if not pid:
            return ""
        command = command or ""
        label = (image_path.rstrip("/").rsplit("/", 1)[-1] if image_path else
                 (command.split(None, 1)[0].rsplit("/", 1)[-1] if command else "process"))
        node_id = self.graph.add_node(
            "Process", f"linux|{host.casefold()}|{pid}", f"{label} [{pid}]", host=host,
            props={"pid": pid, "ppid": ppid, "command": command,
                   "executable": image_path, "container_id": container_id},
            timestamp=timestamp,
        )
        h_id = self.ensure_host(host, timestamp)
        if user_id:
            self.graph.add_edge(user_id, node_id, "RUN_AS", timestamp=timestamp,
                                evidence={"artifact": "Linux ps", "details": command[:300]})
        else:
            self.graph.add_edge(h_id, node_id, "HAS_PROCESS", timestamp=timestamp,
                                evidence={"artifact": "Linux ps", "details": command[:300]})
        if image_path:
            b_id = self.ensure_linux_file(image_path, host, executable=True,
                                          props={"executed": True}, timestamp=timestamp)
            if b_id:
                self.graph.add_edge(node_id, b_id, "RUNS_IMAGE", timestamp=timestamp)
        return node_id

    def ensure_container(self, host: str, container_id: str, name: str,
                         props: Optional[dict[str, Any]] = None,
                         timestamp: Optional[str] = None) -> str:
        cid = (container_id or name or "").strip()
        if not cid:
            return ""
        node_id = self.graph.add_node(
            "Container", f"linux|{host.casefold()}|{cid}", name or cid[:12], host=host,
            props={"container_id": cid, "name": name, **(props or {})},
            timestamp=timestamp,
        )
        h_id = self.ensure_host(host, timestamp)
        self.graph.add_edge(h_id, node_id, "HAS_CONTAINER", timestamp=timestamp)
        return node_id

    def ensure_linux_network(self, host: str, address: str, port: str,
                             *, listening: bool = False, process_id: str = "",
                             protocol: str = "tcp", timestamp: Optional[str] = None) -> str:
        address = (address or "").strip("[]")
        if not address:
            return ""
        if address in {"*", "0.0.0.0", "::"}:
            label = f":{port}" if port else address
        else:
            label = f"{address}:{port}" if port else address
        node_id = self.graph.add_node(
            "Network", f"linux|{host.casefold()}|{address}|{port}|{protocol}",
            label, host=host,
            props={"value": address, "remote": address, "port": port,
                   "protocol": protocol, "listening": listening, "os": "linux"},
            timestamp=timestamp,
        )
        h_id = self.ensure_host(host, timestamp)
        src = process_id or h_id
        if src:
            self.graph.add_edge(src, node_id, "LISTENS" if listening else "CONNECTED",
                                timestamp=timestamp)
        return node_id

    def _edge_evidence(self, obs: Observation, details: str = "") -> dict[str, Any]:
        return {
            "artifact": obs.artifact,
            "timestamp": to_iso(obs.timestamp) if obs.timestamp else None,
            "event_id": obs.event_id or None,
            "channel": obs.channel or None,
            "source": obs.source_file or None,
            "details": truncate(details or obs.evidence or obs.cmdline or obs.path2 or obs.path or obs.name, 320),
            "user": obs.user or None,
            "host": obs.host or None,
            "record_id": obs.attrs.get("_record_id") or None,
        }

    def _timeline(self, obs: Observation, title: str, detail: str = "",
                  node_ids: list[str] | None = None, severity: str = "info") -> None:
        self.graph.add_timeline(
            timestamp=obs.timestamp,
            artifact=obs.artifact,
            action=obs.action,
            title=title,
            detail=detail,
            host=self._host(obs.host),
            user=obs.user,
            node_ids=node_ids or [],
            severity=severity,
            source=obs.source_file,
            record_id=obs.attrs.get("_record_id") or "",
        )

    def _record_title(self, obs: Observation) -> str:
        label = ACTION_TITLES.get(obs.action, obs.action.replace("_", " ").title())
        subject = (obs.name or basename(obs.path or obs.path2) or obs.remote
                   or obs.target_user or obs.user or obs.event_id)
        if obs.action == "SCRIPT":
            subject = basename(obs.path) if obs.path else "PowerShell"
        if obs.action == "LOGON":
            subject = obs.user or obs.target_user or obs.remote
        if subject:
            return truncate(f"{label}: {subject}", 220)
        return label

    def _record_payload(self, obs: Observation, ctx: dict[str, Any], record_id: str) -> dict[str, Any]:
        node_keys = (
            "binary_id", "target_binary_id", "host_id", "user_id", "target_user_id",
            "service_id", "task_id", "network_id", "usb_id", "group_id",
            "script_id", "parent_id", "source_id", "hash_ids",
        )
        node_ids = []
        for key in node_keys:
            nid = ctx.get(key)
            values = nid if isinstance(nid, (list, tuple, set)) else [nid]
            for value in values:
                if value and value in self.graph.nodes and value not in node_ids:
                    node_ids.append(value)
        summary = (obs.cmdline or obs.evidence or obs.path or obs.path2
                   or obs.remote or obs.name or obs.target_user or "")
        attrs = {k: _json_safe(v) for k, v in obs.attrs.items() if not k.startswith("_")}
        path_display = normalize_path(obs.path)[0] if obs.path else ""
        path2_display = normalize_path(obs.path2)[0] if obs.path2 else ""
        if obs.path and path_display != obs.path:
            attrs.setdefault("raw_path", obs.path)
        if obs.path2 and path2_display != obs.path2:
            attrs.setdefault("raw_path2", obs.path2)
        return {
            "id": record_id,
            "artifact": obs.artifact,
            "action": obs.action,
            "title": self._record_title(obs),
            "timestamp": obs.timestamp,
            "host": obs.host or "",
            "user": obs.user or "",
            "path": path_display or obs.path or "",
            "path2": path2_display or obs.path2 or "",
            "process": obs.process or "",
            "parent": obs.parent or "",
            "cmdline": truncate(obs.cmdline, 8000),
            "remote": obs.remote or "",
            "remote_kind": obs.remote_kind or "",
            "port": obs.port or "",
            "name": obs.name or "",
            "target_user": obs.target_user or "",
            "group": obs.group or "",
            "sid": obs.sid or "",
            "event_id": obs.event_id or "",
            "channel": obs.channel or "",
            "source": obs.source_file or "",
            "evidence": truncate(obs.evidence, 4000),
            "summary": truncate(summary, 900),
            "attrs": attrs,
            "node_ids": node_ids,
        }

    def add_artifact_record(self, **kwargs: Any) -> str:
        """Add a record that is not produced through the Observation pipeline."""
        record_id = kwargs.get("id") or stable_id(
            "record",
            f"{kwargs.get('artifact')}|{kwargs.get('source')}|{kwargs.get('timestamp')}|"
            f"{kwargs.get('path')}|{kwargs.get('title')}|{self.obs_count}",
            16,
        )
        record = {
            "id": record_id,
            "artifact": kwargs.get("artifact", "Artifact"),
            "action": kwargs.get("action", "OBSERVED"),
            "title": kwargs.get("title", "Артефакт"),
            "timestamp": kwargs.get("timestamp"),
            "host": kwargs.get("host", ""),
            "user": kwargs.get("user", ""),
            "path": kwargs.get("path", ""),
            "path2": "",
            "process": kwargs.get("process", ""),
            "parent": kwargs.get("parent", ""),
            "cmdline": kwargs.get("cmdline", ""),
            "remote": "",
            "remote_kind": "",
            "port": "",
            "name": kwargs.get("name", ""),
            "target_user": "",
            "group": "",
            "sid": "",
            "event_id": kwargs.get("event_id", ""),
            "channel": "",
            "source": kwargs.get("source", ""),
            "evidence": kwargs.get("evidence", ""),
            "summary": kwargs.get("summary", kwargs.get("path", "")),
            "attrs": {k: _json_safe(v) for k, v in (kwargs.get("attrs") or {}).items()},
            "node_ids": list(dict.fromkeys(kwargs.get("node_ids") or [])),
        }
        return self.graph.add_record(record)

    def _actor_edge(self, actor_user: str, host_id: str, target: str, kind: str,
                    obs: Observation, *, props: Optional[dict[str, Any]] = None,
                    details: str = "") -> str:
        risk = _initial_path_risk(obs.path)
        if actor_user:
            return self.graph.add_edge(
                actor_user, target, kind, timestamp=obs.timestamp,
                evidence=self._edge_evidence(obs, details), props=props, risk=risk,
            )
        return self.graph.add_edge(
            host_id, target, kind, timestamp=obs.timestamp,
            evidence=self._edge_evidence(obs, details), props=props, risk=risk,
        )

    def add_network_references(self, binary_id: str, cmdline: str, host: str,
                               timestamp: Optional[str], obs: Observation) -> list[str]:
        if not binary_id or not cmdline:
            return []
        edges: list[str] = []
        for url in extract_urls(cmdline)[:6]:
            n_id, _ = self.ensure_network(url, timestamp)
            if n_id:
                edges.append(self.graph.add_edge(
                    binary_id, n_id, "REFERENCED", timestamp=timestamp,
                    evidence=self._edge_evidence(obs, url),
                    props={"url": url},
                ))
        # Add public IPs from command lines, but avoid local/private noise.
        for ip in extract_ips(cmdline)[:8]:
            if not is_public_ip(ip):
                continue
            n_id, _ = self.ensure_network(ip, timestamp)
            if n_id:
                edges.append(self.graph.add_edge(
                    binary_id, n_id, "REFERENCED", timestamp=timestamp,
                    evidence=self._edge_evidence(obs, ip),
                ))
        return edges

    # ------------------------------------------------------------------
    # Observation dispatcher
    # ------------------------------------------------------------------
    def observe(self, obs: Observation) -> None:
        if not obs or not obs.action:
            return
        self.obs_count += 1
        self.graph.observations += 1
        self.graph.artifact_stat(ARTIFACT_STAT_MAP.get(obs.artifact, obs.artifact), events=1)
        obs.timestamp = to_iso(obs.timestamp) if obs.timestamp else None
        obs.host = self._host(obs.host)
        record_id = stable_id(
            "record",
            f"{obs.artifact}|{obs.source_file}|{obs.timestamp}|{obs.event_id}|"
            f"{obs.action}|{obs.path}|{obs.user}|{self.obs_count}",
            16,
        )
        obs.attrs["_record_id"] = record_id
        handler = getattr(self, f"_handle_{obs.action.lower()}", None)
        if handler is None:
            return
        ctx = handler(obs) or {}
        if obs.sid:
            for key in ("user_id", "target_user_id"):
                nid = ctx.get(key)
                if nid:
                    self.sid_users[obs.sid] = nid
        ctx["obs"] = obs
        self.rule_engine.evaluate(obs, ctx)
        self.graph.add_record(self._record_payload(obs, ctx, record_id))

    def _ensure_artifact_records(self) -> None:
        """Never leave an artifact with statistics but an empty table.

        Most artifacts have normalized records; some are inventory summaries
        (UAC source/file counters, imported super-timelines, correlation
        results). For those, add one explicit summary record instead of
        showing “3000 events / 0 records” in the UI. Real per-row records
        (Sigma, YARA, Amcache inventory, etc.) are added by their producers.
        """
        counts: dict[str, int] = {}
        for record in self.graph.records:
            name = str(record.get("artifact") or "")
            canonical = ARTIFACT_STAT_MAP.get(name, name)
            counts[canonical] = counts.get(canonical, 0) + 1
        for name, stat in list(self.graph.artifacts.items()):
            if counts.get(name, 0):
                continue
            rows = int(stat.get("rows") or 0)
            events = int(stat.get("events") or 0)
            files = int(stat.get("files") or 0)
            if not (rows or events):
                continue
            host = self.default_host or (self.graph.meta_hosts[0] if getattr(self.graph, "meta_hosts", None) else "unknown-host")
            host_id = self.ensure_host(host) if host else ""
            self.add_artifact_record(
                artifact=name, action="INVENTORY",
                title=f"Инвентарь: {name}",
                host=host,
                source="artifact inventory",
                evidence=f"{rows} строк · {events} событий · {files} файлов",
                attrs={"rows": rows, "events": events, "files": files, "summary": True},
                node_ids=[host_id] if host_id else [],
            )

    def finish(self) -> None:
        self._ensure_artifact_records()
        self.rule_engine.finalize()
        # Cross-artifact, statistical and sequence heuristics run last, when
        # all records and parser-level findings are available.
        from .analytics import run_advanced_heuristics
        run_advanced_heuristics(self)
        # Hybrid stage runs last: it sees all heuristics, Sigma/YARA/Autoruns/
        # RegRipper findings and adds ML/LLM findings without removing any of
        # them. The local LLM is optional and degrades to a deterministic
        # fallback while keeping the trained ML models active.
        from .hybrid import run_hybrid_analysis
        run_hybrid_analysis(self, self.options)

    # ------------------------------------------------------------------
    # Handlers
    # ------------------------------------------------------------------
    def _handle_executed(self, obs: Observation) -> dict[str, Any]:
        host = self._host(obs.host)
        h_id = self.ensure_host(host, obs.timestamp)
        user = obs.user or infer_user_from_path(obs.path)
        u_id = self.ensure_user(user, host, obs.timestamp, sid=obs.sid)
        props = {
            "run_count": obs.attrs.get("run_count"),
            "last_run": obs.attrs.get("last_run"),
            "previous_runs": obs.attrs.get("previous_runs"),
            "hash": obs.attrs.get("hash"),
            "size": obs.attrs.get("size"),
            "version": obs.attrs.get("version"),
            "volume": obs.attrs.get("volume"),
            "executed": True,
            "first_seen": obs.timestamp,
        }
        b_id, display, known = self.ensure_binary(obs.path, host, obs.timestamp, props=props)
        if not b_id:
            return {}
        hash_ids = self.attach_hashes(b_id, obs, host)
        edge_id = self._actor_edge(u_id, h_id, b_id, "EXECUTED", obs,
                                   props={"run_count": obs.attrs.get("run_count"),
                                          "last_run": obs.attrs.get("last_run")},
                                   details=f"Запуск {display}")
        sev = "medium" if _initial_path_risk(display) >= 20 else "info"
        self._timeline(obs, f"Запуск: {basename(display)}",
                       display + (f" · {obs.evidence}" if obs.evidence else ""),
                       [b_id, u_id or h_id], severity=sev)
        return {"binary_id": b_id, "user_id": u_id, "host_id": h_id,
                "edge_ids": [edge_id], "path": display, "hash_ids": hash_ids}

    def _handle_present(self, obs: Observation) -> dict[str, Any]:
        host = self._host(obs.host)
        h_id = self.ensure_host(host, obs.timestamp)
        b_id, display, _ = self.ensure_binary(obs.path, host, obs.timestamp, props={
            "sha1": obs.attrs.get("sha1"), "sha256": obs.attrs.get("sha256"),
            "publisher": obs.attrs.get("publisher"), "product": obs.attrs.get("product"),
            "version": obs.attrs.get("version"), "size": obs.attrs.get("size"),
            "last_write": obs.attrs.get("last_write"),
        })
        if not b_id:
            return {}
        hash_ids = self.attach_hashes(b_id, obs, host)
        edge = self.graph.add_edge(h_id, b_id, "OBSERVED", timestamp=obs.timestamp,
                                   evidence=self._edge_evidence(obs, display))
        return {"binary_id": b_id, "host_id": h_id, "edge_ids": [edge],
                "path": display, "hash_ids": hash_ids}

    def _handle_process_start(self, obs: Observation) -> dict[str, Any]:
        host = self._host(obs.host)
        h_id = self.ensure_host(host, obs.timestamp)
        raw_path = obs.path
        if not raw_path or raw_path.lower() in {"registry", "-", "system"}:
            return {}
        user = obs.user or infer_user_from_path(obs.path)
        u_id = self.ensure_user(user, host, obs.timestamp, sid=obs.sid)
        b_id, display, _ = self.ensure_binary(obs.path, host, obs.timestamp, props={
            "executed": True, "command_line": _clean_cmd(obs.cmdline) or None,
            "pid": obs.attrs.get("pid"), "parent": obs.parent or None,
            "integrity": obs.attrs.get("integrity"),
        })
        if not b_id:
            return {}
        hash_ids = self.attach_hashes(b_id, obs, host)
        edge_ids = [self._actor_edge(u_id, h_id, b_id, "EXECUTED", obs,
                                     props={"command_line": truncate(obs.cmdline, 1000) or None},
                                     details=obs.cmdline or f"Запуск {display}")]
        parent_id = ""
        if obs.parent and obs.parent.lower() not in {"registry", "-", "system", "unknown"}:
            parent_id, _, _ = self.ensure_binary(obs.parent, host, obs.timestamp)
            if parent_id:
                edge_ids.append(self.graph.add_edge(
                    parent_id, b_id, "SPAWNED", timestamp=obs.timestamp,
                    evidence=self._edge_evidence(obs, obs.cmdline or display),
                    props={"command_line": truncate(obs.cmdline, 1200) or None,
                           "pid": obs.attrs.get("pid")},
                ))
        edge_ids.extend(self.add_network_references(b_id, obs.cmdline, host, obs.timestamp, obs))
        self._timeline(obs, f"Процесс: {basename(display)}",
                       (obs.cmdline or display)[:1600], [b_id, u_id or h_id, parent_id],
                       severity="medium" if _initial_path_risk(display) >= 20 else "info")
        return {"binary_id": b_id, "user_id": u_id, "host_id": h_id,
                "parent_id": parent_id, "edge_ids": edge_ids, "path": display,
                "cmdline": obs.cmdline, "hash_ids": hash_ids}

    def _handle_connect(self, obs: Observation) -> dict[str, Any]:
        host = self._host(obs.host)
        h_id = self.ensure_host(host, obs.timestamp)
        user = obs.user
        u_id = self.ensure_user(user, host, obs.timestamp) if user else ""
        b_id = ""
        display = ""
        if obs.process:
            b_id, display, _ = self.ensure_binary(obs.process, host, obs.timestamp,
                                                  props={"executed": True})
        n_id, _ = self.ensure_network(obs.remote or obs.path, obs.timestamp)
        if not n_id:
            return {}
        edge_ids = []
        if b_id:
            edge_ids.append(self.graph.add_edge(
                b_id, n_id, "CONNECTED", timestamp=obs.timestamp,
                evidence=self._edge_evidence(obs, f"{display} -> {obs.remote}"),
                props={"port": obs.port or None, "protocol": obs.attrs.get("protocol")},
                risk=10 if is_public_ip(obs.remote) else 0,
            ))
        elif u_id:
            edge_ids.append(self.graph.add_edge(
                u_id, n_id, "CONNECTED", timestamp=obs.timestamp,
                evidence=self._edge_evidence(obs, obs.remote),
            ))
        else:
            edge_ids.append(self.graph.add_edge(
                h_id, n_id, "CONNECTED", timestamp=obs.timestamp,
                evidence=self._edge_evidence(obs, obs.remote),
            ))
        self._timeline(obs, f"Соединение: {obs.remote}",
                       f"{display or host} → {obs.remote}:{obs.port}", [b_id or h_id, n_id],
                       severity="low" if is_public_ip(obs.remote) else "info")
        return {"binary_id": b_id, "network_id": n_id, "edge_ids": edge_ids, "user_id": u_id}

    def _handle_dns(self, obs: Observation) -> dict[str, Any]:
        host = self._host(obs.host)
        h_id = self.ensure_host(host, obs.timestamp)
        b_id, display, _ = self.ensure_binary(obs.process, host, obs.timestamp) if obs.process else ("", "", False)
        n_id, _ = self.ensure_network(obs.remote, obs.timestamp)
        if not n_id:
            return {}
        src = b_id or h_id
        edge = self.graph.add_edge(src, n_id, "DNS_QUERY", timestamp=obs.timestamp,
                                   evidence=self._edge_evidence(obs, f"{display} -> {obs.remote}"),
                                   props={"query": obs.remote})
        return {"binary_id": b_id, "network_id": n_id, "edge_ids": [edge], "host_id": h_id}

    def _handle_opened(self, obs: Observation) -> dict[str, Any]:
        host = self._host(obs.host)
        h_id = self.ensure_host(host, obs.timestamp)
        user = obs.user or infer_user_from_path(obs.path2) or infer_user_from_path(obs.path)
        u_id = self.ensure_user(user, host, obs.timestamp)
        target, display = self.ensure_file(obs.path2 or obs.path, host, obs.timestamp)
        if not target:
            return {}
        edge = self._actor_edge(u_id, h_id, target, "OPENED", obs,
                                details=f"Открыт {display}")
        self._timeline(obs, f"Открыт файл: {basename(display)}", display,
                       [target, u_id or h_id], severity="info")
        return {"binary_id": target, "user_id": u_id, "host_id": h_id,
                "edge_ids": [edge], "path": display}

    def _handle_logon(self, obs: Observation) -> dict[str, Any]:
        host = self._host(obs.host)
        h_id = self.ensure_host(host, obs.timestamp)
        target = obs.user or obs.target_user
        u_id = self.ensure_user(target, host, obs.timestamp, sid=obs.sid)
        if not u_id:
            return {}
        logon_type = str(obs.attrs.get("logon_type") or "")
        edge = self.graph.add_edge(u_id, h_id, "AUTHENTICATED", timestamp=obs.timestamp,
                                   evidence=self._edge_evidence(obs, f"LogonType {logon_type} {obs.remote}"),
                                   props={"logon_types": logon_type, "remote": obs.remote or None,
                                          "process": obs.process or None})
        n_id = ""
        if obs.remote:
            n_id, _ = self.ensure_network(obs.remote, obs.timestamp)
            if n_id:
                self.graph.add_edge(u_id, n_id, "AUTH_FROM", timestamp=obs.timestamp,
                                    evidence=self._edge_evidence(obs, obs.remote))
        if logon_type in {"10", "3"}:
            self._timeline(obs, f"Вход: {target}", f"Тип {logon_type} · {obs.remote or 'локально'}",
                           [u_id, h_id, n_id], severity="medium" if is_public_ip(obs.remote) else "info")
        return {"user_id": u_id, "host_id": h_id, "network_id": n_id,
                "edge_ids": [edge], "logon_type": logon_type}

    def _handle_failed_logon(self, obs: Observation) -> dict[str, Any]:
        host = self._host(obs.host)
        h_id = self.ensure_host(host, obs.timestamp)
        target = obs.user or obs.target_user
        u_id = self.ensure_user(target, host, obs.timestamp, sid=obs.sid)
        if not u_id:
            return {}
        edge = self.graph.add_edge(u_id, h_id, "FAILED_AUTH", timestamp=obs.timestamp,
                                   evidence=self._edge_evidence(obs, f"LogonType {obs.attrs.get('logon_type')} {obs.remote}"),
                                   props={"logon_type": obs.attrs.get("logon_type"), "remote": obs.remote or None})
        n_id = ""
        if obs.remote:
            n_id, _ = self.ensure_network(obs.remote, obs.timestamp)
        return {"user_id": u_id, "host_id": h_id, "network_id": n_id,
                "edge_ids": [edge], "remote": obs.remote}

    def _handle_explicit_cred(self, obs: Observation) -> dict[str, Any]:
        host = self._host(obs.host)
        h_id = self.ensure_host(host, obs.timestamp)
        actor = obs.user
        a_id = self.ensure_user(actor, host, obs.timestamp, sid=obs.sid)
        t_id = self.ensure_user(obs.target_user, host, obs.timestamp) if obs.target_user else ""
        edge_ids = []
        if a_id:
            edge_ids.append(self.graph.add_edge(
                a_id, h_id, "EXPLICIT_CRED", timestamp=obs.timestamp,
                evidence=self._edge_evidence(obs, f"Target: {obs.target_user} Server: {obs.remote}"),
                props={"target_server": obs.remote or None, "target_user": obs.target_user or None},
            ))
            if t_id:
                edge_ids.append(self.graph.add_edge(
                    a_id, t_id, "USED_CREDENTIALS", timestamp=obs.timestamp,
                    evidence=self._edge_evidence(obs, obs.target_user),
                ))
        n_id = ""
        if obs.remote and obs.remote.lower() not in {"localhost", "-"}:
            n_id, _ = self.ensure_network(obs.remote, obs.timestamp)
        self._timeline(obs, "Явный вход с учётными данными",
                       f"{actor} → {obs.target_user} @ {obs.remote}", [a_id, t_id, n_id],
                       severity="low")
        return {"user_id": a_id, "target_user_id": t_id, "host_id": h_id,
                "network_id": n_id, "edge_ids": edge_ids}

    def _handle_service_install(self, obs: Observation) -> dict[str, Any]:
        host = self._host(obs.host)
        h_id = self.ensure_host(host, obs.timestamp)
        actor = obs.user
        a_id = self.ensure_user(actor, host, obs.timestamp, sid=obs.sid) if actor else ""
        s_id = self.ensure_service(host, obs.name, obs.timestamp, props={
            "image_path": obs.path or None,
            "service_type": obs.attrs.get("service_type"),
            "start_type": obs.attrs.get("start_type"),
            "account": obs.attrs.get("account"),
            "source": obs.artifact,
        })
        if not s_id:
            return {}
        edge_ids = [self.graph.add_edge(h_id, s_id, "HAS_SERVICE", timestamp=obs.timestamp,
                                        evidence=self._edge_evidence(obs, obs.name))]
        if a_id:
            edge_ids.append(self.graph.add_edge(a_id, s_id, "INSTALLED_SERVICE", timestamp=obs.timestamp,
                                                evidence=self._edge_evidence(obs, obs.name)))
        b_id = ""
        if obs.path:
            b_id, display, _ = self.ensure_binary(obs.path, host, obs.timestamp,
                                                  props={"service_image": True, "executed": True})
            if b_id:
                edge_ids.append(self.graph.add_edge(s_id, b_id, "SERVICE_RUNS", timestamp=obs.timestamp,
                                                    evidence=self._edge_evidence(obs, display),
                                                    props={"image_path": display}))
        self._timeline(obs, f"Установлена служба: {obs.name}",
                       obs.path or obs.name, [s_id, b_id, a_id], severity="medium")
        return {"service_id": s_id, "binary_id": b_id, "user_id": a_id,
                "host_id": h_id, "edge_ids": edge_ids, "path": obs.path, "service_name": obs.name}

    def _handle_service_start(self, obs: Observation) -> dict[str, Any]:
        host = self._host(obs.host)
        h_id = self.ensure_host(host, obs.timestamp)
        s_id = self.ensure_service(host, obs.name, obs.timestamp, props={"image_path": obs.path or None})
        if not s_id:
            return {}
        b_id = ""
        edge_ids = []
        if obs.path:
            b_id, _, _ = self.ensure_binary(obs.path, host, obs.timestamp)
            if b_id:
                edge_ids.append(self.graph.add_edge(s_id, b_id, "SERVICE_RUNS", timestamp=obs.timestamp,
                                                    evidence=self._edge_evidence(obs, obs.name)))
        return {"service_id": s_id, "binary_id": b_id, "host_id": h_id, "edge_ids": edge_ids}

    def _handle_task_create(self, obs: Observation) -> dict[str, Any]:
        host = self._host(obs.host)
        h_id = self.ensure_host(host, obs.timestamp)
        actor = obs.user
        a_id = self.ensure_user(actor, host, obs.timestamp, sid=obs.sid) if actor else ""
        t_id = self.ensure_task(host, obs.name, obs.timestamp, props={
            "command": obs.path or None, "arguments": obs.attrs.get("arguments"),
            "author": actor or None, "source": obs.artifact,
        })
        if not t_id:
            return {}
        edge_ids = [self.graph.add_edge(h_id, t_id, "HAS_TASK", timestamp=obs.timestamp,
                                        evidence=self._edge_evidence(obs, obs.name))]
        if a_id:
            edge_ids.append(self.graph.add_edge(a_id, t_id, "ISSUED_TASK", timestamp=obs.timestamp,
                                                evidence=self._edge_evidence(obs, obs.name)))
        b_id = ""
        if obs.path:
            b_id, display, _ = self.ensure_binary(obs.path, host, obs.timestamp,
                                                  props={"scheduled": True})
            if b_id:
                edge_ids.append(self.graph.add_edge(t_id, b_id, "TASK_RUNS", timestamp=obs.timestamp,
                                                    evidence=self._edge_evidence(obs, display)))
        self._timeline(obs, f"Создана задача: {obs.name}",
                       obs.path or obs.name, [t_id, b_id, a_id], severity="medium")
        return {"task_id": t_id, "binary_id": b_id, "user_id": a_id,
                "host_id": h_id, "edge_ids": edge_ids, "path": obs.path, "task_name": obs.name}

    def _handle_task_run(self, obs: Observation) -> dict[str, Any]:
        host = self._host(obs.host)
        h_id = self.ensure_host(host, obs.timestamp)
        t_id = self.ensure_task(host, obs.name, obs.timestamp)
        if not t_id:
            return {}
        b_id, display, _ = self.ensure_binary(obs.path, host, obs.timestamp) if obs.path else ("", "", False)
        edge_ids = []
        if b_id:
            edge_ids.append(self.graph.add_edge(t_id, b_id, "TASK_RUNS", timestamp=obs.timestamp,
                                                evidence=self._edge_evidence(obs, display)))
            edge_ids.append(self.graph.add_edge(h_id, b_id, "EXECUTED", timestamp=obs.timestamp,
                                                evidence=self._edge_evidence(obs, f"Задача {obs.name}")))
        return {"task_id": t_id, "binary_id": b_id, "host_id": h_id, "edge_ids": edge_ids}

    def _handle_autorun(self, obs: Observation) -> dict[str, Any]:
        host = self._host(obs.host)
        h_id = self.ensure_host(host, obs.timestamp)
        exe, args = split_command_line(obs.path or obs.cmdline)
        if not exe:
            return {}
        b_id, display, _ = self.ensure_binary(exe, host, obs.timestamp,
                                              props={"autorun": True})
        if not b_id:
            return {}
        user = obs.user or infer_user_from_path(obs.path)
        u_id = self.ensure_user(user, host, obs.timestamp) if user else ""
        edge = self.graph.add_edge(h_id, b_id, "AUTORUN", timestamp=obs.timestamp,
                                   evidence=self._edge_evidence(obs, f"{obs.name}: {obs.path}"),
                                   props={"key": obs.name, "command": truncate(obs.path, 1000),
                                          "arguments": args or None, "user": user or None})
        self._timeline(obs, f"Автозапуск: {basename(display)}",
                       f"{obs.name} → {obs.path}", [b_id, h_id, u_id], severity="medium")
        return {"binary_id": b_id, "user_id": u_id, "host_id": h_id,
                "edge_ids": [edge], "key": obs.name, "command": obs.path}

    def _handle_wmi_persist(self, obs: Observation) -> dict[str, Any]:
        host = self._host(obs.host)
        h_id = self.ensure_host(host, obs.timestamp)
        b_id = ""
        display = ""
        if obs.path:
            b_id, display, _ = self.ensure_binary(obs.path, host, obs.timestamp,
                                                  props={"wmi_consumer": True})
        if not b_id:
            text = obs.evidence or obs.path or obs.name or "WMI subscription"
            b_id = self.graph.add_node("Script", "wmi:" + stable_id("wmi", text, 10),
                                       "WMI consumer", host=host,
                                       props={"text": truncate(text, 5000), "wmi": True},
                                       timestamp=obs.timestamp, risk=30)
            display = "WMI consumer"
        edge = self.graph.add_edge(h_id, b_id, "WMI_PERSIST", timestamp=obs.timestamp,
                                   evidence=self._edge_evidence(obs, f"{obs.name}: {display}"),
                                   props={"name": obs.name, "consumer": truncate(obs.evidence, 1000)})
        self._timeline(obs, "WMI-персистентность", f"{obs.name}: {display}", [b_id, h_id], "high")
        return {"binary_id": b_id, "host_id": h_id, "edge_ids": [edge], "path": display}

    def _handle_usb(self, obs: Observation) -> dict[str, Any]:
        host = self._host(obs.host)
        h_id = self.ensure_host(host, obs.timestamp)
        u_id = self.ensure_usb(host, obs.name or obs.path, obs.timestamp, props={
            "vid": obs.attrs.get("vid"), "pid": obs.attrs.get("pid"),
            "serial": obs.attrs.get("serial"), "friendly_name": obs.attrs.get("friendly_name"),
            "drive": obs.attrs.get("drive"),
        })
        if not u_id:
            return {}
        edge = self.graph.add_edge(u_id, h_id, "USB_MOUNTED", timestamp=obs.timestamp,
                                   evidence=self._edge_evidence(obs, obs.name or obs.path))
        s_id = ""
        if obs.user:
            s_id = self.ensure_user(obs.user, host, obs.timestamp)
            if s_id:
                self.graph.add_edge(s_id, u_id, "USB_USED", timestamp=obs.timestamp,
                                    evidence=self._edge_evidence(obs, obs.user))
        self._timeline(obs, "USB-устройство", obs.name or obs.path, [u_id, h_id, s_id], "low")
        return {"usb_id": u_id, "host_id": h_id, "user_id": s_id, "edge_ids": [edge]}

    def _handle_usb_use(self, obs: Observation) -> dict[str, Any]:
        host = self._host(obs.host)
        h_id = self.ensure_host(host, obs.timestamp)
        u_id = self.ensure_usb(host, obs.name or obs.path, obs.timestamp)
        if not u_id:
            return {}
        s_id = self.ensure_user(obs.user, host, obs.timestamp) if obs.user else ""
        edge = self.graph.add_edge(u_id, h_id, "USB_MOUNTED", timestamp=obs.timestamp,
                                   evidence=self._edge_evidence(obs, obs.name))
        if s_id:
            self.graph.add_edge(s_id, u_id, "USB_USED", timestamp=obs.timestamp,
                                evidence=self._edge_evidence(obs, obs.user))
        return {"usb_id": u_id, "host_id": h_id, "user_id": s_id, "edge_ids": [edge]}

    def _handle_defender_detect(self, obs: Observation) -> dict[str, Any]:
        host = self._host(obs.host)
        h_id = self.ensure_host(host, obs.timestamp)
        path = obs.path or obs.path2
        b_id, display, _ = self.ensure_binary(path, host, obs.timestamp,
                                              props={"detected": True, "threat": obs.name})
        if not b_id:
            return {}
        edge = self.graph.add_edge(h_id, b_id, "DEFENDER_DETECT", timestamp=obs.timestamp,
                                   evidence=self._edge_evidence(obs, obs.name),
                                   props={"threat": obs.name, "severity": obs.attrs.get("severity")},
                                   risk=40)
        self._timeline(obs, f"Defender: {obs.name or 'обнаружена угроза'}", display,
                       [b_id, h_id], "high")
        return {"binary_id": b_id, "host_id": h_id, "edge_ids": [edge],
                "path": display, "threat": obs.name}

    def _handle_defender_config(self, obs: Observation) -> dict[str, Any]:
        host = self._host(obs.host)
        h_id = self.ensure_host(host, obs.timestamp)
        self._timeline(obs, "Изменение настроек Defender", obs.evidence or obs.path,
                       [h_id], "medium")
        return {"host_id": h_id, "old": obs.attrs.get("old"), "new": obs.attrs.get("new"),
                "cmdline": obs.cmdline}

    def _handle_log_clear(self, obs: Observation) -> dict[str, Any]:
        host = self._host(obs.host)
        h_id = self.ensure_host(host, obs.timestamp)
        u_id = self.ensure_user(obs.user, host, obs.timestamp, sid=obs.sid) if obs.user else ""
        edge_ids = []
        if u_id:
            edge_ids.append(self.graph.add_edge(u_id, h_id, "CLEARED_LOG", timestamp=obs.timestamp,
                                                evidence=self._edge_evidence(obs, obs.channel)))
        self._timeline(obs, "Очистка журнала событий", f"{obs.channel} · {obs.user}",
                       [u_id, h_id], "critical")
        return {"user_id": u_id, "host_id": h_id, "edge_ids": edge_ids}

    def _handle_account_create(self, obs: Observation) -> dict[str, Any]:
        host = self._host(obs.host)
        h_id = self.ensure_host(host, obs.timestamp)
        a_id = self.ensure_user(obs.user, host, obs.timestamp, sid=obs.sid) if obs.user else ""
        t_id = self.ensure_user(obs.target_user or obs.name, host, obs.timestamp)
        edge_ids = []
        if a_id and t_id:
            edge_ids.append(self.graph.add_edge(a_id, t_id, "CREATED_USER", timestamp=obs.timestamp,
                                                evidence=self._edge_evidence(obs, obs.target_user)))
        self._timeline(obs, f"Создана учётная запись: {obs.target_user}",
                       f"Создатель: {obs.user}", [a_id, t_id], "high")
        return {"user_id": a_id, "target_user_id": t_id, "host_id": h_id,
                "edge_ids": edge_ids, "target_user": obs.target_user}

    def _handle_account_delete(self, obs: Observation) -> dict[str, Any]:
        host = self._host(obs.host)
        h_id = self.ensure_host(host, obs.timestamp)
        a_id = self.ensure_user(obs.user, host, obs.timestamp, sid=obs.sid) if obs.user else ""
        t_id = self.ensure_user(obs.target_user or obs.name, host, obs.timestamp)
        edge_ids = []
        if a_id and t_id:
            edge_ids.append(self.graph.add_edge(a_id, t_id, "DELETED_USER", timestamp=obs.timestamp,
                                                evidence=self._edge_evidence(obs, obs.target_user)))
        self._timeline(obs, f"Удалена учётная запись: {obs.target_user}",
                       f"Создатель: {obs.user}", [a_id, t_id], "high")
        return {"user_id": a_id, "target_user_id": t_id, "host_id": h_id,
                "edge_ids": edge_ids, "target_user": obs.target_user}

    def _handle_account_change(self, obs: Observation) -> dict[str, Any]:
        host = self._host(obs.host)
        h_id = self.ensure_host(host, obs.timestamp)
        a_id = self.ensure_user(obs.user, host, obs.timestamp, sid=obs.sid) if obs.user else ""
        t_id = self.ensure_user(obs.target_user or obs.name, host, obs.timestamp)
        edge_ids = []
        if a_id and t_id:
            edge_ids.append(self.graph.add_edge(a_id, t_id, "CHANGED_USER", timestamp=obs.timestamp,
                                                evidence=self._edge_evidence(obs, obs.name)))
        return {"user_id": a_id, "target_user_id": t_id, "host_id": h_id,
                "edge_ids": edge_ids, "target_user": obs.target_user}

    def _handle_group_add(self, obs: Observation) -> dict[str, Any]:
        host = self._host(obs.host)
        h_id = self.ensure_host(host, obs.timestamp)
        a_id = self.ensure_user(obs.user, host, obs.timestamp, sid=obs.sid) if obs.user else ""
        g_id = self.ensure_group(obs.group or obs.name, host, obs.timestamp)
        m_id = self.ensure_user(obs.target_user, host, obs.timestamp) if obs.target_user else ""
        edge_ids = []
        if g_id:
            if a_id:
                edge_ids.append(self.graph.add_edge(a_id, g_id, "ADDED_MEMBER", timestamp=obs.timestamp,
                                                    evidence=self._edge_evidence(obs, obs.target_user),
                                                    props={"member": obs.target_user or None}))
            if m_id:
                edge_ids.append(self.graph.add_edge(m_id, g_id, "MEMBER_OF", timestamp=obs.timestamp,
                                                    evidence=self._edge_evidence(obs, obs.target_user)))
        self._timeline(obs, "Изменение членства в группе",
                       f"{obs.target_user} → {obs.group}", [a_id, g_id, m_id], "high")
        return {"user_id": a_id, "group_id": g_id, "target_user_id": m_id,
                "host_id": h_id, "edge_ids": edge_ids, "group": obs.group,
                "member": obs.target_user}

    def _handle_script(self, obs: Observation) -> dict[str, Any]:
        host = self._host(obs.host)
        h_id = self.ensure_host(host, obs.timestamp)
        text = obs.cmdline or obs.evidence or ""
        digest = stable_id("script", text, 16)
        path = obs.path or ""
        if path:
            label = basename(path)
        else:
            low = text.lower()
            if "frombase64string" in low:
                label = "PowerShell · base64"
            elif "downloadstring" in low or "webclient" in low:
                label = "PowerShell · download"
            elif "invoke-expression" in low or re.search(r"\biex\b", low):
                label = "PowerShell · IEX"
            elif "set-psreadlineoption" in low:
                label = "PowerShell · anti-forensics"
            else:
                label = "PowerShell block"
            label += f" #{digest[-4:]}"
        s_id = self.graph.add_node(
            "Script", digest, label, host=host,
            props={"text": truncate(text, 8000), "path": path or None,
                   "message": obs.attrs.get("message"), "source": obs.artifact},
            timestamp=obs.timestamp, risk=15,
        )
        user = obs.user
        if not user and obs.sid:
            resolved = self.sid_users.get(obs.sid)
            if resolved:
                user = self.graph.nodes[resolved]["label"]
        u_id = self.ensure_user(user, host, obs.timestamp, sid=obs.sid) if user else ""
        src = u_id or h_id
        edge = self.graph.add_edge(src, s_id, "RAN_SCRIPT", timestamp=obs.timestamp,
                                   evidence=self._edge_evidence(obs, truncate(text, 300)),
                                   props={"path": path or None})
        self._timeline(obs, f"Скрипт: {label}", truncate(text, 1200), [s_id, u_id or h_id],
                       severity="low")
        return {"script_id": s_id, "user_id": u_id, "host_id": h_id,
                "edge_ids": [edge], "text": text, "path": path}

    def _handle_file_create(self, obs: Observation) -> dict[str, Any]:
        host = self._host(obs.host)
        h_id = self.ensure_host(host, obs.timestamp)
        f_id, display = self.ensure_file(obs.path, host, obs.timestamp)
        if not f_id:
            return {}
        src = ""
        if obs.process:
            src, _, _ = self.ensure_binary(obs.process, host, obs.timestamp,
                                           props={"executed": True})
        if not src:
            src = h_id
        edge = self.graph.add_edge(src, f_id, "CREATED_FILE", timestamp=obs.timestamp,
                                   evidence=self._edge_evidence(obs, display),
                                   props={"command_line": truncate(obs.cmdline, 1000) or None})
        if is_executable_path(display) or path_is_user_writable(display):
            self._timeline(obs, f"Создан файл: {basename(display)}", display,
                           [f_id, src], "low")
        return {"binary_id": f_id, "user_id": "", "host_id": h_id,
                "source_id": src, "edge_ids": [edge], "path": display}

    def _handle_injection(self, obs: Observation) -> dict[str, Any]:
        host = self._host(obs.host)
        h_id = self.ensure_host(host, obs.timestamp)
        src, src_display, _ = self.ensure_binary(obs.process or obs.path, host, obs.timestamp) if (obs.process or obs.path) else ("", "", False)
        dst, dst_display, _ = self.ensure_binary(obs.path2 or obs.remote, host, obs.timestamp) if (obs.path2 or obs.remote) else ("", "", False)
        edge_ids = []
        if src and dst:
            edge_ids.append(self.graph.add_edge(src, dst, "INJECTED", timestamp=obs.timestamp,
                                                evidence=self._edge_evidence(obs, f"{src_display} -> {dst_display}")))
        self._timeline(obs, "Возможное внедрение в процесс",
                       f"{src_display} → {dst_display}", [src, dst, h_id], "high")
        return {"binary_id": src, "target_binary_id": dst, "host_id": h_id, "edge_ids": edge_ids}

    def _handle_lsass_access(self, obs: Observation) -> dict[str, Any]:
        host = self._host(obs.host)
        h_id = self.ensure_host(host, obs.timestamp)
        src, _, _ = self.ensure_binary(obs.process or obs.path, host, obs.timestamp) if (obs.process or obs.path) else ("", "", False)
        dst, _, _ = self.ensure_binary(obs.path2 or obs.remote or r"C:\Windows\System32\lsass.exe", host, obs.timestamp)
        edge_ids = []
        if src and dst:
            edge_ids.append(self.graph.add_edge(src, dst, "ACCESSED", timestamp=obs.timestamp,
                                                evidence=self._edge_evidence(obs, obs.evidence)))
        self._timeline(obs, "Обращение к LSASS", obs.evidence or "", [src, dst, h_id], "critical")
        return {"binary_id": src, "target_binary_id": dst, "host_id": h_id,
                "edge_ids": edge_ids, "cmdline": obs.cmdline}

    def _handle_bits(self, obs: Observation) -> dict[str, Any]:
        host = self._host(obs.host)
        h_id = self.ensure_host(host, obs.timestamp)
        b_id = ""
        display = ""
        if obs.path:
            b_id, display, _ = self.ensure_binary(obs.path, host, obs.timestamp)
        if not b_id:
            return {}
        edge = self.graph.add_edge(h_id, b_id, "BITS_JOB", timestamp=obs.timestamp,
                                   evidence=self._edge_evidence(obs, obs.name))
        return {"binary_id": b_id, "host_id": h_id, "edge_ids": [edge], "cmdline": obs.cmdline}

    def _handle_share(self, obs: Observation) -> dict[str, Any]:
        host = self._host(obs.host)
        h_id = self.ensure_host(host, obs.timestamp)
        u_id = self.ensure_user(obs.user, host, obs.timestamp, sid=obs.sid) if obs.user else ""
        n_id = ""
        if obs.remote:
            n_id, _ = self.ensure_network(obs.remote, obs.timestamp)
        edge_ids = []
        if u_id and n_id:
            edge_ids.append(self.graph.add_edge(u_id, n_id, "SHARE", timestamp=obs.timestamp,
                                                evidence=self._edge_evidence(obs, obs.name),
                                                props={"share": obs.name}))
        return {"user_id": u_id, "network_id": n_id, "host_id": h_id, "edge_ids": edge_ids}

    def _handle_firewall_rule(self, obs: Observation) -> dict[str, Any]:
        host = self._host(obs.host)
        h_id = self.ensure_host(host, obs.timestamp)
        b_id = ""
        if obs.path:
            b_id, _, _ = self.ensure_binary(obs.path, host, obs.timestamp, props={"firewall_rule": True})
        edge_ids = []
        if b_id:
            edge_ids.append(self.graph.add_edge(h_id, b_id, "FIREWALL_RULE", timestamp=obs.timestamp,
                                                evidence=self._edge_evidence(obs, obs.name)))
        return {"binary_id": b_id, "host_id": h_id, "edge_ids": edge_ids, "rule": obs.name}

    def _handle_visited(self, obs: Observation) -> dict[str, Any]:
        host = self._host(obs.host)
        h_id = self.ensure_host(host, obs.timestamp)
        u_id = self.ensure_user(obs.user, host, obs.timestamp) if obs.user else ""
        url = obs.remote or obs.path
        n_id, _ = self.ensure_network(url, obs.timestamp)
        if not n_id:
            return {}
        src = u_id or h_id
        edge = self.graph.add_edge(src, n_id, "VISITED", timestamp=obs.timestamp,
                                   evidence=self._edge_evidence(obs, obs.path2 or url),
                                   props={"url": url, "title": obs.name})
        return {"user_id": u_id, "network_id": n_id, "host_id": h_id, "edge_ids": [edge]}

    def _handle_downloaded(self, obs: Observation) -> dict[str, Any]:
        host = self._host(obs.host)
        h_id = self.ensure_host(host, obs.timestamp)
        u_id = self.ensure_user(obs.user, host, obs.timestamp) if obs.user else ""
        f_id, display = self.ensure_file(obs.path, host, obs.timestamp)
        n_id = ""
        if obs.remote:
            n_id, _ = self.ensure_network(obs.remote, obs.timestamp)
        edge_ids = []
        src = u_id or h_id
        if f_id:
            edge_ids.append(self.graph.add_edge(src, f_id, "DOWNLOADED", timestamp=obs.timestamp,
                                                evidence=self._edge_evidence(obs, display)))
            if n_id:
                edge_ids.append(self.graph.add_edge(n_id, f_id, "DOWNLOADED", timestamp=obs.timestamp,
                                                    evidence=self._edge_evidence(obs, obs.remote)))
        self._timeline(obs, f"Загружен файл: {basename(display)}", display,
                       [f_id, n_id, src], "low")
        return {"binary_id": f_id, "user_id": u_id, "network_id": n_id,
                "host_id": h_id, "edge_ids": edge_ids, "path": display}
