from __future__ import annotations

import json
import os
import re
from collections import Counter, defaultdict
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Iterable, Optional

from ..builder import Builder
from ..graph import basename
from ..util import clean_value, to_iso, truncate

UTC = timezone.utc
HTTP_RE = re.compile(
    r'^(?P<ip>\S+) \S+ \S+ \[(?P<time>[^\]]+)\] "(?P<method>[A-Z]+) (?P<path>\S+) [^"]*" '
    r'(?P<status>\d{3}) (?P<size>\S+) "(?P<referer>[^"]*)" "(?P<agent>[^"]*)"'
)
SUSPICIOUS_CMD = re.compile(
    r"(?:bash\s+-i|/bin/sh\s+-i|nc\s+-e|ncat\s+-e|socat\s+.*exec|python[23]?\s+-c\s+.*(?:socket|pty|subprocess)|"
    r"perl\s+-e\s+.*socket|curl\s+.*\|\s*(?:sh|bash)|wget\s+.*\|\s*(?:sh|bash)|"
    r"base64\s+-d|chmod\s+\+x\s+/tmp|/dev/tcp/|mkfifo\s+/tmp|"
    r"useradd\s+|echo\s+.*authorized_keys|iptables\s+-F)",
    re.IGNORECASE,
)


def _read(path: Path, limit: int = 2_000_000) -> str:
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as fh:
            return fh.read(limit)
    except OSError:
        return ""


def _lines(path: Path, limit: int = 50_000) -> Iterable[str]:
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as fh:
            for i, line in enumerate(fh):
                if i >= limit:
                    break
                yield line.rstrip("\r\n")
    except OSError:
        return


def _artifact_for(rel: str) -> str:
    low = rel.lower()
    if "docker_container_logs" in low:
        return "UAC HTTP access"
    if "live_response/process" in low:
        return "UAC processes"
    if "live_response/network" in low:
        return "UAC network"
    if "live_response/containers" in low:
        return "UAC Docker"
    if "live_response/system" in low:
        return "UAC system"
    if "live_response/packages" in low:
        return "UAC packages"
    if "live_response/hardware" in low:
        return "UAC hardware"
    if "/var/log/" in low:
        return "UAC logs"
    if "/etc/" in low:
        return "UAC config"
    if "/home/" in low:
        return "UAC user files"
    if "bodyfile" in low:
        return "UAC bodyfile"
    if "hash_executables" in low:
        return "UAC hashes"
    if "/system/" in low:
        return "UAC security"
    if low.endswith("uac.log"):
        return "UAC collector"
    return "UAC filesystem"


def _rel(path: Path, input_root: Path) -> str:
    try:
        return path.resolve().relative_to(input_root.resolve()).as_posix()
    except (ValueError, OSError):
        return path.name


def _ts_from_http(value: str) -> Optional[str]:
    try:
        dt = datetime.strptime(value, "%d/%b/%Y:%H:%M:%S %z")
        return to_iso(dt)
    except ValueError:
        return None


def _parse_systemd_show(text: str) -> dict[str, str]:
    out = {}
    for line in text.splitlines():
        if "=" in line:
            k, v = line.split("=", 1)
            out[k.strip()] = v.strip()
    return out


class UACParser:
    def __init__(self, root: Path, builder: Builder, input_root: Path) -> None:
        self.root = root
        self.builder = builder
        self.g = builder.graph
        self.input_root = input_root
        self.host = "linux-host"
        self.host_id = ""
        self.sources: set[str] = {s.get("path", "") for s in self.g.sources}
        self.users: dict[str, str] = {}
        self.groups: dict[str, str] = {}
        self.processes: dict[str, str] = {}
        self.containers: dict[str, str] = {}
        self.container_ips: dict[str, str] = {}
        self.file_nodes: dict[str, str] = {}
        self.http_requests: list[dict[str, Any]] = []
        self.http_summary: dict[tuple[str, str], Counter] = defaultdict(Counter)
        self.auth_failures: dict[tuple[str, str], list[datetime]] = defaultdict(list)
        self.timestamps: list[str] = []

    # ------------------------------------------------------------------
    # infrastructure
    # ------------------------------------------------------------------
    def register_source(self, path: Path, artifact: Optional[str] = None) -> str:
        rel = _rel(path, self.input_root)
        if rel in self.sources:
            return rel
        self.sources.add(rel)
        try:
            size = path.stat().st_size
        except OSError:
            size = 0
        self.g.sources.append({
            "path": rel,
            "kind": "uac_file",
            "artifact": artifact or _artifact_for(rel),
            "host": self.host,
            "size": size,
            "raw": True,
            "viewable": True,
        })
        return rel

    def record(self, *, artifact: str, action: str, title: str, path: Path,
               timestamp: Optional[str] = None, user: str = "", node_ids: Iterable[str] = (),
               attrs: Optional[dict[str, Any]] = None, evidence: str = "", name: str = "",
               event_id: str = "") -> None:
        rel = self.register_source(path, artifact)
        self.builder.add_artifact_record(
            artifact=artifact, action=action, title=title, timestamp=timestamp,
            host=self.host, user=user, path="", name=name, source=rel,
            evidence=evidence, summary=evidence, node_ids=list(node_ids),
            attrs=attrs or {}, event_id=event_id,
        )

    def add_finding(self, rule: str, severity: str, title: str, description: str,
                    *, node_ids: Iterable[str] = (), timestamp: Optional[str] = None,
                    evidence: Optional[dict[str, Any]] = None, mitre: Iterable[str] = (),
                    recommendation: str = "", dedupe: str = "") -> None:
        self.g.add_finding(
            rule, severity, title, description, node_ids=list(node_ids),
            timestamp=timestamp, evidence=evidence, mitre=list(mitre),
            recommendation=recommendation, dedupe_key=dedupe or rule,
        )

    def _file(self, path: str) -> str:
        if path in self.file_nodes:
            return self.file_nodes[path]
        nid = self.builder.ensure_linux_file(path, self.host, executable=False,
                                             props={"reference": True})
        self.file_nodes[path] = nid
        return nid

    # ------------------------------------------------------------------
    def parse(self) -> dict[str, Any]:
        self._discover_sources()
        self._host()
        self._accounts()
        self._services()
        self._cron()
        self._processes()
        self._network()
        self._docker()
        self._auth()
        self._config_heuristics()
        self._security_files()
        self._hashes()
        self._packages()
        self._bodyfile_summary()
        self._http_findings()
        return {"host": self.host, "sources": len(self.sources),
                "records": len(self.g.records)}

    _artifact_counts: Counter

    def _discover_sources(self) -> None:
        count = 0
        for current, dirs, files in os.walk(self.root):
            dirs[:] = [d for d in dirs if d not in {".git", "__pycache__"}]
            for filename in files:
                p = Path(current) / filename
                try:
                    if p.stat().st_size > 200 * 1024 * 1024:
                        continue
                except OSError:
                    continue
                self.register_source(p)
                count += 1
        self._artifact_counts = Counter()
        for source in self.g.sources:
            self._artifact_counts[source.get("artifact", "UAC filesystem")] += 1
        self.g.artifact_stat("UAC files", files=count, rows=count)

    def _host(self) -> None:
        hostname_path = self.root / "live_response/network/hostname.txt"
        hostname = _read(hostname_path).strip().splitlines()
        if hostname:
            self.host = hostname[0].strip()[:120]
        uname = _read(self.root / "live_response/system/uname_-a.txt").strip()
        hostnamectl = _read(self.root / "live_response/network/hostnamectl.txt")
        self.host_id = self.builder.ensure_host(self.host)
        self.g.nodes[self.host_id]["props"].update({
            "os": "linux",
            "kernel": uname,
            "platform": "UAC",
            "hostnamectl": hostnamectl[:1000],
        })
        self.record(
            artifact="UAC system", action="HOST", title=f"Хост: {self.host}",
            path=hostname_path, node_ids=[self.host_id],
            attrs={"hostname": self.host, "uname": uname, "hostnamectl": hostnamectl[:1500]},
            evidence=f"{self.host} · {uname}",
        )

    # ------------------------------------------------------------------
    def _accounts(self) -> None:
        etc = self.root / "[root]" / "etc"
        passwd_path = etc / "passwd"
        group_path = etc / "group"
        for line in _lines(passwd_path):
            parts = line.split(":")
            if len(parts) < 7 or not parts[0]:
                continue
            name, _, uid, gid, gecos, home, shell = parts[:7]
            system = int(uid) < 1000 and uid != "0" if uid.isdigit() else False
            u_id = self.builder.ensure_linux_user(
                name, self.host, uid=uid, gid=gid, home=home, shell=shell,
                system=system,
            )
            self.users[name] = u_id
            self.record(
                artifact="UAC accounts", action="ACCOUNT", title=f"Учётная запись: {name}",
                path=passwd_path, node_ids=[u_id], user=name,
                attrs={"uid": uid, "gid": gid, "gecos": gecos, "home": home,
                       "shell": shell, "system": system},
                evidence=f"{name} · UID {uid} · {shell}",
            )
            if uid == "0" and name != "root":
                self.add_finding(
                    "linux_extra_root", "critical", "Дополнительный UID 0",
                    f"Учётная запись {name} имеет UID 0 (root-эквивалент).",
                    node_ids=[u_id], evidence={"artifact": "UAC accounts",
                                               "source": _rel(passwd_path, self.input_root),
                                               "details": f"{name}:x:{uid}:{gid}"},
                    mitre=["T1136.001"], recommendation="Проверить, кто создал запись, и удалить её после сбора доказательств.",
                    dedupe=f"uid0|{name}",
                )
        for line in _lines(group_path):
            parts = line.split(":")
            if len(parts) < 4:
                continue
            name, _, gid, members = parts[:4]
            g_id = self.builder.ensure_linux_group(name, self.host, gid=gid)
            self.groups[name] = g_id
            if g_id:
                self.g.add_edge(self.host_id, g_id, "HAS_GROUP",
                                evidence={"artifact": "UAC accounts",
                                          "source": _rel(group_path, self.input_root),
                                          "details": f"group {name} ({gid})"})
            for member in [m.strip() for m in members.split(",") if m.strip()]:
                u_id = self.users.get(member) or self.builder.ensure_linux_user(member, self.host)
                self.users[member] = u_id
                if u_id:
                    self.g.add_edge(u_id, g_id, "MEMBER_OF",
                                    evidence={"artifact": "UAC accounts",
                                              "source": _rel(group_path, self.input_root),
                                              "details": f"{member} → {name}"})
                    if name in {"sudo", "adm", "docker", "lxd", "disk"}:
                        self.record(
                            artifact="UAC accounts", action="GROUP",
                            title=f"Привилегированная группа: {name}",
                            path=group_path, node_ids=[u_id, g_id], user=member,
                            attrs={"group": name, "gid": gid, "member": member},
                            evidence=f"{member} входит в {name}",
                        )
        # SSH authorized keys are an important persistence vector.
        for key_file in self.root.glob("[root]/home/*/.ssh/authorized_keys"):
            text = _read(key_file).strip()
            user = key_file.parent.parent.name
            u_id = self.users.get(user, "")
            f_id = self.builder.ensure_linux_file(
                "/home/" + user + "/.ssh/authorized_keys", self.host,
                props={"authorized_keys": True},
            )
            if u_id:
                self.g.add_edge(u_id, f_id, "OWNS")
            self.record(
                artifact="UAC accounts", action="SSH_KEY",
                title=f"authorized_keys: {user}", path=key_file,
                node_ids=[u_id, f_id], user=user,
                attrs={"keys": len([x for x in text.splitlines() if x.strip() and not x.startswith("#")]),
                       "content": text[:3000]},
                evidence=text[:300] or "Файл пуст",
            )

    # ------------------------------------------------------------------
    def _services(self) -> None:
        units_path = self.root / "live_response/system/systemctl_list-units.txt"
        unit_files_path = self.root / "live_response/system/systemctl_list-unit-files.txt"
        enabled: dict[str, str] = {}
        for line in _lines(unit_files_path):
            parts = line.split()
            if len(parts) >= 2 and "." in parts[0]:
                enabled[parts[0]] = parts[1]
        active_units: set[str] = set()
        for line in _lines(units_path):
            parts = line.split(None, 4)
            if len(parts) < 5 or not parts[0].endswith((".service", ".timer", ".socket")):
                continue
            unit, load, active, sub, desc = parts
            if active not in {"active", "failed"} and load == "not-found":
                continue
            name = unit.rsplit(".", 1)[0]
            service = self.builder.ensure_service(self.host, name, props={
                "unit": unit, "active": active, "sub": sub, "description": desc,
                "enabled": enabled.get(unit, ""), "os": "linux",
            })
            if service:
                self.g.add_edge(self.host_id, service, "HAS_SERVICE",
                                evidence={"artifact": "UAC services",
                                          "source": _rel(units_path, self.input_root),
                                          "details": f"{unit} {active}/{sub}"})
            active_units.add(unit)
            self.record(
                artifact="UAC services", action="SERVICE", title=f"Служба: {name}",
                path=units_path, node_ids=[service], name=name,
                attrs={"unit": unit, "active": active, "sub": sub, "description": desc,
                       "enabled": enabled.get(unit, "")},
                evidence=f"{unit} · {active}/{sub} · {desc}",
            )
            self._service_exec(unit, service)
        status_path = self.root / "live_response/system/service_--status-all.txt"
        for line in _lines(status_path):
            m = re.match(r"\s*\[\s*([+\-?])\s*\]\s+(\S+)", line)
            if not m:
                continue
            state, name = m.group(1), m.group(2)
            if name in {u.rsplit(".", 1)[0] for u in active_units}:
                continue
            service = self.builder.ensure_service(self.host, name, props={
                "active": "active" if state == "+" else "inactive", "os": "linux",
            })
            if service:
                self.g.add_edge(self.host_id, service, "HAS_SERVICE",
                                evidence={"artifact": "UAC services",
                                          "source": _rel(status_path, self.input_root),
                                          "details": f"{name}: {state}"})
            self.record(
                artifact="UAC services", action="SERVICE", title=f"Служба: {name}",
                path=status_path, node_ids=[service], name=name,
                attrs={"state": state, "name": name},
                evidence=f"{name}: {'active' if state == '+' else 'inactive'}",
            )

    def _service_exec(self, unit: str, service_id: str) -> None:
        candidates = [
            self.root / "[root]" / "etc/systemd/system" / unit,
            self.root / "[root]" / "lib/systemd/system" / unit,
            self.root / "[root]" / "usr/lib/systemd/system" / unit,
        ]
        unit_file = next((p for p in candidates if p.exists()), None)
        if not unit_file:
            return
        text = _read(unit_file)
        execs = re.findall(r"^ExecStart\s*=\s*(?:-\S*@)?([^\s]+)(.*)$", text, re.MULTILINE)
        user = ""
        m = re.search(r"^User\s*=\s*(\S+)", text, re.MULTILINE)
        if m:
            user = m.group(1)
        for exe, rest in execs:
            exe = exe.lstrip("@-")
            if not exe.startswith("/"):
                continue
            b_id = self.builder.ensure_linux_file(exe, self.host, executable=True,
                                                  props={"service_unit": unit})
            self.g.add_edge(service_id, b_id, "SERVICE_RUNS",
                            evidence={"artifact": "UAC services",
                                      "source": _rel(unit_file, self.input_root),
                                      "details": f"{unit}: {exe} {rest}".strip()})
            if exe.startswith(("/tmp/", "/home/", "/opt/")):
                self.add_finding(
                    "linux_service_user_path", "high", "Служба из пользовательского каталога",
                    f"Юнит {unit} запускает {exe} из каталога, доступного пользователю.",
                    node_ids=[service_id, b_id],
                    evidence={"artifact": "UAC services", "source": _rel(unit_file, self.input_root),
                              "details": f"ExecStart={exe}"},
                    mitre=["T1543.002"],
                    recommendation="Проверить, кто изменил unit-файл, и сохранить его копию.",
                    dedupe=f"service_path|{unit}|{exe}",
                )

    # ------------------------------------------------------------------
    def _cron(self) -> None:
        cron_files = [self.root / "[root]" / "etc/crontab"]
        cron_files += list((self.root / "[root]" / "etc/cron.d").glob("*")) if (self.root / "[root]" / "etc/cron.d").exists() else []
        cron_files += list((self.root / "[root]" / "var/spool/cron/crontabs").glob("*")) if (self.root / "[root]" / "var/spool/cron/crontabs").exists() else []
        for path in cron_files:
            if not path.is_file():
                continue
            is_system = path.name == "crontab" or path.parent.name == "cron.d"
            for line_no, line in enumerate(_lines(path), 1):
                s = line.strip()
                if not s or s.startswith("#") or "=" in s.split(None, 1)[0]:
                    continue
                parts = s.split()
                if len(parts) < 6:
                    continue
                schedule = " ".join(parts[:5])
                if is_system:
                    user = parts[5]
                    command = " ".join(parts[6:])
                else:
                    user = path.name
                    command = " ".join(parts[5:])
                if not command:
                    continue
                exe = command.split(None, 1)[0].strip("'\"")
                task = self.builder.ensure_task(self.host, f"{path.name}:{line_no}:{schedule}",
                                                props={"schedule": schedule, "user": user,
                                                       "command": command, "source": _rel(path, self.input_root)})
                self.g.add_edge(self.host_id, task, "HAS_TASK",
                                evidence={"artifact": "UAC cron", "source": _rel(path, self.input_root),
                                          "details": f"{schedule} {user} {command}"})
                if user in self.users:
                    self.g.add_edge(self.users[user], task, "ISSUED_TASK")
                if exe.startswith("/"):
                    b_id = self.builder.ensure_linux_file(exe, self.host, executable=True,
                                                          props={"cron": True})
                    self.g.add_edge(task, b_id, "TASK_RUNS")
                self.record(
                    artifact="UAC cron", action="CRON", title=f"CRON: {basename(exe)}",
                    path=path, node_ids=[task], user=user,
                    attrs={"schedule": schedule, "command": command, "line": line_no},
                    evidence=command,
                )
                if SUSPICIOUS_CMD.search(command):
                    self.add_finding(
                        "linux_cron_suspicious", "high", "Подозрительная задача cron",
                        f"CRON-задача пользователя {user} запускает подозрительную команду: {truncate(command, 500)}",
                        node_ids=[task], evidence={"artifact": "UAC cron",
                                                   "source": _rel(path, self.input_root),
                                                   "details": command},
                        mitre=["T1053.003"], recommendation="Проверить автора изменения и удалить задачу после сбора доказательств.",
                        dedupe=f"cron|{path}|{line_no}",
                    )

    # ------------------------------------------------------------------
    def _processes(self) -> None:
        ps_path = self.root / "live_response/process/ps_-ef.txt"
        full_paths: dict[str, str] = {}
        for line in _lines(self.root / "live_response/process/running_processes_full_paths.txt"):
            m = re.search(r"/proc/(\d+)/exe\s*->\s*(.+)$", line)
            if m:
                full_paths[m.group(1)] = m.group(2).strip()
        cgroups: dict[str, str] = {}
        for line in _lines(self.root / "live_response/process/ps_-axo_pid_user_cgroup.txt"):
            parts = line.split(None, 2)
            if len(parts) == 3 and parts[0].isdigit():
                cgroups[parts[0]] = parts[2]
        entries: list[tuple[str, str, str, str, str]] = []
        for line in _lines(ps_path):
            if line.startswith("UID "):
                continue
            parts = line.split(None, 7)
            if len(parts) < 8:
                continue
            user, pid, ppid, _, _, _, _, cmd = parts
            if cmd.startswith("[") or pid == "0":
                continue
            exe = full_paths.get(pid, "")
            if not exe:
                token = cmd.split(None, 1)[0].lstrip("-")
                if token.startswith("/"):
                    exe = token
            container = ""
            cg = cgroups.get(pid, "")
            m = re.search(r"(?:docker[-/]|docker-)([0-9a-f]{12,64})", cg)
            if m:
                container = m.group(1)
            u_id = self.users.get(user) or self.builder.ensure_linux_user(user, self.host)
            self.users[user] = u_id
            p_id = self.builder.ensure_process(
                self.host, pid, user_id=u_id, command=cmd, ppid=ppid,
                image_path=exe, container_id=container,
            )
            self.processes[pid] = p_id
            self.record(
                artifact="UAC processes", action="PROCESS", title=f"Процесс: {cmd.split(None, 1)[0]} [{pid}]",
                path=ps_path, node_ids=[p_id], user=user,
                attrs={"pid": pid, "ppid": ppid, "user": user, "command": cmd,
                       "executable": exe, "container": container},
                evidence=cmd,
            )
            entries.append((pid, ppid, user, cmd, container))
            if SUSPICIOUS_CMD.search(cmd):
                self.add_finding(
                    "linux_suspicious_process", "high", "Подозрительная командная строка процесса",
                    f"Процесс {pid} пользователя {user}: {truncate(cmd, 600)}",
                    node_ids=[p_id, u_id], evidence={"artifact": "UAC processes",
                                                     "source": _rel(ps_path, self.input_root),
                                                     "details": cmd},
                    mitre=["T1059.004"], recommendation="Проверить родительский процесс, время запуска и сетевую активность.",
                    dedupe=f"proc|{pid}|{cmd[:80]}",
                )
        for pid, ppid, user, cmd, container in entries:
            p_id = self.processes.get(pid)
            parent = self.processes.get(ppid)
            if p_id and parent:
                self.g.add_edge(parent, p_id, "SPAWNED")
        # Link processes to Docker containers after the Docker pass.
        self._process_cgroups = cgroups

    def _link_container_processes(self) -> None:
        for pid, p_id in self.processes.items():
            prop = self.g.nodes.get(p_id, {}).get("props", {}).get("container_id", "")
            if not prop:
                continue
            for cid, c_id in self.containers.items():
                if cid.startswith(prop) or prop.startswith(cid):
                    self.g.add_edge(c_id, p_id, "CONTAINS")
                    break

    # ------------------------------------------------------------------
    def _network(self) -> None:
        for filename in ("ss_-tlnp.txt", "ss_-tanp.txt"):
            path = self.root / "live_response/network" / filename
            for line in _lines(path):
                if line.startswith("State"):
                    continue
                parts = line.split(None, 5)
                if len(parts) < 5:
                    continue
                state, _, _, local, peer = parts[:5]
                proc_text = parts[5] if len(parts) > 5 else ""
                local_addr, local_port = self._split_addr(local)
                peer_addr, peer_port = self._split_addr(peer)
                pid = self._pid_from_ss(proc_text)
                p_id = self.processes.get(pid, "")
                if state.upper() == "LISTEN":
                    n_id = self.builder.ensure_linux_network(
                        self.host, local_addr, local_port, listening=True,
                        process_id=p_id or self.host_id, timestamp=None,
                    )
                else:
                    if not peer_addr or peer_addr in {"0.0.0.0", "::", "*"}:
                        continue
                    n_id = self.builder.ensure_linux_network(
                        self.host, peer_addr, peer_port, listening=False,
                        process_id=p_id or self.host_id,
                    )
                if p_id and n_id:
                    self.g.add_edge(p_id, n_id, "LISTENS" if state.upper() == "LISTEN" else "CONNECTED",
                                    props={"state": state, "local": local, "peer": peer})
                self.record(
                    artifact="UAC network", action="NETWORK",
                    title=f"{state}: {local} → {peer}",
                    path=path, node_ids=[p_id, n_id] if p_id else [n_id],
                    attrs={"state": state, "local": local, "peer": peer, "process": proc_text},
                    evidence=f"{state} {local} {peer} {proc_text}",
                )

    @staticmethod
    def _split_addr(value: str) -> tuple[str, str]:
        value = value.strip()
        if value.startswith("[") and "]:" in value:
            addr, port = value[1:].split("]:", 1)
            return addr, port
        if value.count(":") > 1:
            return value, ""
        if ":" in value:
            return tuple(value.rsplit(":", 1))  # type: ignore[return-value]
        return value, ""

    @staticmethod
    def _pid_from_ss(text: str) -> str:
        m = re.search(r'pid=(\d+)', text)
        return m.group(1) if m else ""

    # ------------------------------------------------------------------
    def _docker(self) -> None:
        ls_path = self.root / "live_response/containers/docker_container_ls_--all_--size.txt"
        for line in _lines(ls_path):
            if line.startswith("CONTAINER ID"):
                continue
            parts = re.split(r"\s{2,}", line.strip())
            if len(parts) < 7:
                continue
            cid, image, command, created, status, ports, name = parts[:7]
            size = parts[7] if len(parts) > 7 else ""
            c_id = self.builder.ensure_container(self.host, cid, name, props={
                "image": image, "command": command, "created": created,
                "status": status, "ports": ports, "size": size,
            })
            self.containers[cid] = c_id
            self.record(
                artifact="UAC Docker", action="CONTAINER", title=f"Контейнер: {name}",
                path=ls_path, node_ids=[c_id], name=name,
                attrs={"container_id": cid, "image": image, "command": command,
                       "status": status, "ports": ports, "size": size},
                evidence=f"{image} · {status} · {ports}",
            )
            for m in re.finditer(r"(?:0\.0\.0\.0|\[::\]):(\d+)->(\d+)/tcp", ports):
                n_id = self.builder.ensure_linux_network(
                    self.host, "0.0.0.0", m.group(1), listening=True,
                    process_id=c_id,
                )
                if n_id:
                    self.g.add_edge(c_id, n_id, "EXPOSES",
                                    props={"host_port": m.group(1), "container_port": m.group(2)},
                                    evidence={"artifact": "UAC Docker", "details": ports})
                    if m.group(1) == "8088":
                        self.add_finding(
                            "container_exposed_port", "medium", "Контейнер опубликован наружу",
                            f"Контейнер {name} публикует порт {m.group(1)} на 0.0.0.0. "
                            "Сервис доступен всем сетевым интерфейсам хоста.",
                            node_ids=[c_id, n_id], timestamp=None,
                            evidence={"artifact": "UAC Docker",
                                      "source": _rel(ls_path, self.input_root),
                                      "details": ports},
                            mitre=["T1190"],
                            recommendation="Ограничить публикацию порта localhost/VPN и проверить журнал доступа.",
                            dedupe=f"exposed|{cid}|{m.group(1)}",
                        )
        inspect_paths = sorted((self.root / "live_response/containers").glob("docker_inspect_*.txt"))
        for path in inspect_paths:
            cid = path.stem.removeprefix("docker_inspect_")
            try:
                data = json.loads(_read(path, 10_000_000))
            except (ValueError, TypeError):
                continue
            if not isinstance(data, list):
                continue
            for item in data:
                if not isinstance(item, dict):
                    continue
                c_id = self.containers.get(cid) or self.containers.get(item.get("Id", "")[:12])
                if not c_id:
                    c_id = self.builder.ensure_container(
                        self.host, item.get("Id", cid), item.get("Name", "").lstrip("/"),
                        props={"image": item.get("Config", {}).get("Image", "")},
                    )
                    self.containers[cid] = c_id
                cfg = item.get("Config") or {}
                host_cfg = item.get("HostConfig") or {}
                nets = (item.get("NetworkSettings") or {}).get("Networks") or {}
                ip = next((n.get("IPAddress") for n in nets.values() if n.get("IPAddress")), "")
                ports = (item.get("NetworkSettings") or {}).get("Ports") or {}
                binds = host_cfg.get("Binds") or []
                self.g.nodes[c_id]["props"].update({
                    "image": cfg.get("Image", ""),
                    "state": (item.get("State") or {}).get("Status", ""),
                    "ip": ip,
                    "ports": json.dumps(ports, ensure_ascii=False)[:2000],
                    "binds": binds,
                    "privileged": bool(host_cfg.get("Privileged")),
                    "network_mode": host_cfg.get("NetworkMode", ""),
                    "pid_mode": host_cfg.get("PidMode", ""),
                    "restart_policy": (host_cfg.get("RestartPolicy") or {}).get("Name", ""),
                })
                if ip:
                    self.container_ips[cid] = ip
                for source in binds:
                    host_path = source.split(":", 1)[0]
                    f_id = self.builder.ensure_linux_file(host_path, self.host,
                                                          props={"mount": True})
                    self.g.add_edge(c_id, f_id, "MOUNTS",
                                    evidence={"artifact": "UAC Docker",
                                              "source": _rel(path, self.input_root),
                                              "details": source})
                if any("docker.sock" in b for b in binds):
                    self.add_finding(
                        "docker_socket_mount", "critical", "Docker socket внутри контейнера",
                        f"Контейнер {item.get('Name', cid).lstrip('/')} монтирует /var/run/docker.sock. "
                        "Это фактически даёт root на хосте.",
                        node_ids=[c_id], evidence={"artifact": "UAC Docker",
                                                   "source": _rel(path, self.input_root),
                                                   "details": "docker.sock bind mount"},
                        mitre=["T1610"], recommendation="Убрать socket из контейнера, пересоздать контейнер и проверить его образ.",
                        dedupe=f"dockersock|{cid}",
                    )
                if host_cfg.get("Privileged"):
                    self.add_finding(
                        "privileged_container", "high", "Привилегированный контейнер",
                        f"Контейнер {item.get('Name', cid).lstrip('/')} запущен с --privileged.",
                        node_ids=[c_id], evidence={"artifact": "UAC Docker",
                                                   "source": _rel(path, self.input_root),
                                                   "details": "Privileged=true"},
                        mitre=["T1610"], recommendation="Проверить необходимость привилегий и ограничить capabilities.",
                        dedupe=f"privileged|{cid}",
                    )
                self.record(
                    artifact="UAC Docker", action="CONTAINER_INSPECT",
                    title=f"Inspect: {item.get('Name', cid).lstrip('/')}",
                    path=path, node_ids=[c_id], attrs={"ip": ip, "ports": ports,
                                                       "binds": binds,
                                                       "privileged": host_cfg.get("Privileged")},
                    evidence=f"{cfg.get('Image')} · {ip} · {binds}",
                )
        # Docker top: process membership and container process trees.
        for path in sorted((self.root / "live_response/containers").glob("docker_top_*.txt")):
            cid = path.stem.removeprefix("docker_top_")
            c_id = self.containers.get(cid)
            if not c_id:
                continue
            for line in _lines(path):
                if line.startswith("UID "):
                    continue
                parts = line.split(None, 7)
                if len(parts) < 8:
                    continue
                user, pid, ppid, _, _, _, _, cmd = parts
                p_id = self.processes.get(pid)
                if not p_id:
                    u_id = self.users.get(user) or self.builder.ensure_linux_user(user, self.host)
                    p_id = self.builder.ensure_process(self.host, pid, user_id=u_id,
                                                       command=cmd, ppid=ppid,
                                                       container_id=cid)
                    self.processes[pid] = p_id
                self.g.add_edge(c_id, p_id, "CONTAINS")
                self.g.nodes[p_id]["props"]["container"] = self.g.nodes[c_id]["label"]
        self._link_container_processes()
        self._container_logs()

    def _container_logs(self) -> None:
        for path in sorted((self.root / "live_response/containers").glob("docker_container_logs_*.txt")):
            cid = path.stem.removeprefix("docker_container_logs_")
            c_id = self.containers.get(cid)
            is_static_count = 0
            for line in _lines(path):
                m = HTTP_RE.match(line)
                if not m:
                    # Capture exception/error lines from application logs.
                    if re.search(r"\b(ERROR|Traceback|Exception|FATAL|sql_json|SQL)\b", line, re.I):
                        self.record(
                            artifact="UAC application log", action="LOG",
                            title="Ошибка/предупреждение приложения",
                            path=path, node_ids=[c_id] if c_id else [],
                            evidence=line[:2000],
                            attrs={"line": line[:4000], "container_id": cid},
                        )
                    continue
                ip = m.group("ip")
                method = m.group("method")
                req_path = m.group("path")
                status = m.group("status")
                if req_path.startswith(("/static/", "/health", "/favicon")):
                    is_static_count += 1
                    continue
                ts = _ts_from_http(m.group("time"))
                self.timestamps.append(ts or "")
                if c_id:
                    n_id = self.builder.graph.add_node(
                        "Network", f"linux|{self.host.casefold()}|http_source|{ip}", ip,
                        host=self.host, props={"value": ip, "remote": ip, "http_source": True},
                    )
                    edge = self.g.add_edge(
                        n_id, c_id, "HTTP_REQUEST", timestamp=ts,
                        props={"methods": method, "paths": req_path,
                               "status": status, "agent": m.group("agent")[:200]},
                        evidence={"artifact": "UAC HTTP access", "timestamp": ts,
                                  "source": _rel(path, self.input_root),
                                  "details": f"{ip} {method} {req_path} → {status}"},
                        risk=20 if ip not in {"127.0.0.1"} else 0,
                    )
                else:
                    n_id = self.builder.graph.add_node(
                        "Network", f"linux|{self.host.casefold()}|http_source|{ip}", ip,
                        host=self.host, props={"value": ip, "remote": ip, "http_source": True},
                    )
                    self.g.add_edge(n_id, self.host_id, "HTTP_REQUEST", timestamp=ts,
                                    evidence={"artifact": "UAC HTTP access", "timestamp": ts,
                                              "source": _rel(path, self.input_root),
                                              "details": f"{ip} {method} {req_path} → {status}"})
                self.http_requests.append({
                    "ip": ip, "method": method, "path": req_path, "status": status,
                    "ts": ts, "agent": m.group("agent"), "size": m.group("size"),
                    "container": c_id, "source": _rel(path, self.input_root),
                    "path_obj": path,
                })
                self.http_summary[(ip, self.containers.get(cid, cid))][f"{method} {req_path} {status}"] += 1
                if method in {"POST", "PUT", "DELETE"} or int(status) >= 400 or "sql" in req_path.lower():
                    self.record(
                        artifact="UAC HTTP access", action="HTTP_REQUEST",
                        title=f"{method} {req_path}",
                        path=path, timestamp=ts, node_ids=[n_id, c_id] if c_id else [n_id],
                        attrs={"source_ip": ip, "method": method, "path": req_path,
                               "status": status, "size": m.group("size"),
                               "agent": m.group("agent"), "referer": m.group("referer"),
                               "container_id": cid},
                        evidence=f"{ip} → {method} {req_path} [{status}] {m.group('agent')}",
                    )
                    if method in {"POST", "PUT"} or int(status) >= 400:
                        self.g.add_timeline(
                            timestamp=ts, artifact="UAC HTTP access", action="HTTP_REQUEST",
                            title=f"HTTP {method} {req_path}", detail=f"{ip} · {status} · {m.group('agent')}",
                            host=self.host, node_ids=[n_id, c_id] if c_id else [n_id],
                            severity="medium" if ip != "127.0.0.1" else "info",
                            source=_rel(path, self.input_root),
                        )
        self._artifact_counts["UAC HTTP access"] += len(self.http_requests)

    def _http_findings(self) -> None:
        # Aggregate enumeration and exploit-like requests per source IP.
        by_ip = defaultdict(list)
        for req in self.http_requests:
            by_ip[req["ip"]].append(req)
        for ip, reqs in by_ip.items():
            if ip in {"127.0.0.1", "::1"}:
                continue
            agents = {r["agent"] for r in reqs}
            tool_agent = any(a.lower().startswith(("python-requests", "sqlmap", "nikto", "gobuster", "ffuf", "nmap", "curl")) for a in agents)
            browser_agent = not tool_agent and any(a.startswith("Mozilla/") for a in agents)
            sql_posts = [r for r in reqs if r["method"] == "POST" and "/superset/sql_json" in r["path"]]
            db_mutations = [r for r in reqs if r["method"] in {"PUT", "POST"} and "/api/v1/database" in r["path"]]
            enum_404 = [r for r in reqs if "/api/v1/database/" in r["path"] and r["status"] == "404"]
            involved = [self._network_node(ip)]
            for c_id in dict.fromkeys(r["container"] for r in reqs if r.get("container")):
                if c_id and c_id in self.g.nodes:
                    involved.append(c_id)
            involved.append(self.host_id)
            # Normal SQL Lab work from a browser is not an incident. Only
            # non-browser clients or automated enumeration become findings.
            if sql_posts and not browser_agent:
                self.add_finding(
                    "uac_http_sql", "critical", "SQL-запросы через веб-интерфейс Superset",
                    f"С IP {ip} отправлено {len(sql_posts)} POST-запросов к /superset/sql_json/. "
                    "Это может быть эксплуатация SQL Lab или попытка выполнения запросов от имени сервиса.",
                    node_ids=involved,
                    timestamp=sql_posts[0]["ts"],
                    evidence={"artifact": "UAC HTTP access", "source": sql_posts[0]["source"],
                              "details": f"{ip} POST /superset/sql_json/ x{len(sql_posts)}"},
                    mitre=["T1190", "T1505"], recommendation="Проверить содержимое SQL-запросов, журналы Superset и доступ к БД.",
                    dedupe=f"http_sql|{ip}",
                )
            if db_mutations and not browser_agent:
                self.add_finding(
                    "uac_http_db_mutation", "high", "Изменение подключения к БД через API",
                    f"С IP {ip} зафиксированы {len(db_mutations)} запросов PUT/POST к /api/v1/database. "
                    "Возможно изменение строки подключения или проверка эксплуатации.",
                    node_ids=involved,
                    timestamp=db_mutations[0]["ts"],
                    evidence={"artifact": "UAC HTTP access", "source": db_mutations[0]["source"],
                              "details": f"{ip}: {db_mutations[0]['method']} {db_mutations[0]['path']}"},
                    mitre=["T1190"], recommendation="Проверить конфигурацию database connections и секреты Superset.",
                    dedupe=f"http_db|{ip}",
                )
            if len(enum_404) >= 8:
                self.add_finding(
                    "uac_http_enum", "high", "Перебор объектов через API",
                    f"С IP {ip} получено {len(enum_404)} ответов 404 при переборе /api/v1/database/<id>.",
                    node_ids=involved,
                    timestamp=enum_404[0]["ts"],
                    evidence={"artifact": "UAC HTTP access", "source": enum_404[0]["source"],
                              "details": f"{ip}: {len(enum_404)} × 404"},
                    mitre=["T1595.002"], recommendation="Проверить, какие объекты перебирались, и заблокировать источник.",
                    dedupe=f"http_enum|{ip}",
                )
            if tool_agent:
                self.add_finding(
                    "uac_http_tooling", "medium", "Автоматизированный HTTP-клиент",
                    f"IP {ip} обращается к приложению с User-Agent {', '.join(sorted(agents))[:400]}.",
                    node_ids=involved,
                    timestamp=reqs[0]["ts"],
                    evidence={"artifact": "UAC HTTP access", "source": reqs[0]["source"],
                              "details": f"{ip}: {len(reqs)} запросов, UA={sorted(agents)[:5]}"},
                    mitre=["T1595"], recommendation="Сопоставить IP с рабочей станцией администратора или заблокировать.",
                    dedupe=f"http_agent|{ip}",
                )

    def _network_node(self, ip: str) -> str:
        return self.builder.graph.add_node(
            "Network", f"linux|{self.host.casefold()}|http_source|{ip}", ip,
            host=self.host, props={"value": ip, "remote": ip, "http_source": True},
        )

    # ------------------------------------------------------------------
    def _auth(self) -> None:
        path = self.root / "[root]" / "var/log/auth.log"
        for line in _lines(path):
            m = re.match(r"^(\S+)\s+\S+\s+(\S+?)(?:\[(\d+)\])?:\s+(.*)$", line)
            if not m:
                continue
            ts = to_iso(m.group(1))
            proc = m.group(2)
            message = m.group(4)
            accepted = re.search(r"Accepted (?:password|publickey) for (\S+) from (\S+) port (\d+)", message)
            failed = re.search(r"Failed password for (?:invalid user )?(\S+) from (\S+) port (\d+)", message)
            sudo = re.search(r"^\s*(\S+)\s*:\s*TTY=(\S+)\s*;\s*PWD=(\S+)\s*;\s*USER=(\S+)\s*;\s*COMMAND=(.+)$", message)
            if accepted:
                user, ip, port = accepted.groups()
                u_id = self.users.get(user) or self.builder.ensure_linux_user(user, self.host)
                self.users[user] = u_id
                n_id = self._network_node(ip)
                self.g.add_edge(u_id, self.host_id, "AUTHENTICATED", timestamp=ts,
                                props={"method": "ssh", "source": ip},
                                evidence={"artifact": "UAC auth", "timestamp": ts,
                                          "source": _rel(path, self.input_root),
                                          "details": message})
                self.g.add_edge(u_id, n_id, "AUTH_FROM", timestamp=ts)
                self.record(artifact="UAC auth", action="LOGON", title=f"SSH-вход: {user}",
                            path=path, timestamp=ts, user=user, node_ids=[u_id, n_id],
                            attrs={"message": message, "ip": ip, "port": port, "method": "password"},
                            evidence=f"{user} from {ip}:{port}")
                self.g.add_timeline(timestamp=ts, artifact="UAC auth", action="LOGON",
                                    title=f"SSH-вход: {user}", detail=f"{user} from {ip}",
                                    host=self.host, user=user, node_ids=[u_id, n_id],
                                    severity="medium", source=_rel(path, self.input_root))
            elif failed:
                user, ip, port = failed.groups()
                u_id = self.users.get(user) or self.builder.ensure_linux_user(user, self.host)
                n_id = self._network_node(ip)
                self.g.add_edge(u_id, self.host_id, "FAILED_AUTH", timestamp=ts,
                                props={"source": ip},
                                evidence={"artifact": "UAC auth", "timestamp": ts,
                                          "source": _rel(path, self.input_root),
                                          "details": message})
                dt = datetime.fromisoformat(ts.replace("Z", "+00:00")) if ts else None
                if dt:
                    self.auth_failures[(ip, user)].append(dt)
                self.record(artifact="UAC auth", action="FAILED_LOGON",
                            title=f"Неудачный SSH-вход: {user}", path=path,
                            timestamp=ts, user=user, node_ids=[u_id, n_id],
                            attrs={"message": message, "ip": ip, "port": port},
                            evidence=f"{user} from {ip}")
            elif sudo:
                actor, tty, pwd, target_user, command = sudo.groups()
                u_id = self.users.get(actor) or self.builder.ensure_linux_user(actor, self.host)
                exe = command.split(None, 1)[0].strip("'\"")
                b_id = self.builder.ensure_linux_file(exe, self.host, executable=True) if exe.startswith("/") else ""
                node_ids = [u_id, b_id] if b_id else [u_id]
                if b_id:
                    self.g.add_edge(u_id, b_id, "SUDO", timestamp=ts,
                                    props={"command": command, "target_user": target_user},
                                    evidence={"artifact": "UAC auth", "timestamp": ts,
                                              "source": _rel(path, self.input_root),
                                              "details": message})
                self.record(artifact="UAC auth", action="SUDO", title=f"sudo: {command[:100]}",
                            path=path, timestamp=ts, user=actor, node_ids=node_ids,
                            attrs={"tty": tty, "pwd": pwd, "target_user": target_user,
                                   "command": command},
                            evidence=message)
                self.g.add_timeline(timestamp=ts, artifact="UAC auth", action="SUDO",
                                    title=f"sudo: {basename(exe)}", detail=command[:600],
                                    host=self.host, user=actor, node_ids=node_ids,
                                    severity="info", source=_rel(path, self.input_root))
            elif re.search(r"useradd|new user|new group|password for", message):
                self.record(artifact="UAC auth", action="ACCOUNT_CHANGE",
                            title="Изменение учётных записей", path=path,
                            timestamp=ts, attrs={"message": message}, evidence=message)

    def _flush_auth_failures(self) -> None:
        for (ip, user), events in self.auth_failures.items():
            events.sort()
            if len(events) >= 5:
                n_id = self._network_node(ip)
                self.add_finding(
                    "uac_ssh_bruteforce", "high", "Серия неудачных SSH-входов",
                    f"{len(events)} неудачных попыток для {user} с {ip}.",
                    node_ids=[n_id], timestamp=events[0].isoformat().replace("+00:00", "Z"),
                    evidence={"artifact": "UAC auth",
                              "details": f"{user} from {ip}: {len(events)} failures"},
                    mitre=["T1110.001"], recommendation="Заблокировать источник и проверить успешные входы.",
                    dedupe=f"sshbrute|{ip}|{user}",
                )

    # ------------------------------------------------------------------
    def _config_heuristics(self) -> None:
        """Script-level Linux persistence/privilege checks from readable configs."""
        etc = self.root / "[root]" / "etc"
        if not etc.exists():
            return

        def cfg_finding(rule: str, severity: str, title: str, description: str,
                        path: Path, details: str, mitre: list[str],
                        recommendation: str, dedupe: str) -> None:
            self.add_finding(
                rule, severity, title, description,
                node_ids=[self.host_id],
                evidence={"artifact": "UAC config", "source": _rel(path, self.input_root),
                          "details": truncate(details, 800)},
                mitre=mitre, recommendation=recommendation, dedupe=dedupe,
            )

        sudo_files = [etc / "sudoers"]
        if (etc / "sudoers.d").is_dir():
            sudo_files.extend(p for p in (etc / "sudoers.d").glob("*") if p.is_file())
        for path in sudo_files:
            if not path.is_file():
                continue
            for line_no, line in enumerate(_lines(path), 1):
                stripped = line.strip()
                if not stripped or stripped.startswith("#") or "NOPASSWD" not in stripped:
                    continue
                cfg_finding(
                    "linux_sudo_nopasswd", "medium", "sudo без пароля (NOPASSWD)",
                    f"В sudoers разрешён запуск без пароля: {truncate(stripped, 500)}. "
                    "Если это не согласованный автоматизированный сценарий, такое правило снижает защиту от повышения привилегий.",
                    path, f"{path.name}:{line_no}: {stripped}", ["T1548.003", "T1078.003"],
                    "Проверить владельца правила и ограничить NOPASSWD конкретной безопасной командой.",
                    f"sudoers|{_rel(path, self.input_root)}|{line_no}",
                )
                break

        preload = etc / "ld.so.preload"
        if preload.is_file():
            entries = [line.strip() for line in _lines(preload)
                       if line.strip() and not line.strip().startswith("#")]
            if entries:
                cfg_finding(
                    "linux_ld_preload", "high", "Библиотека в /etc/ld.so.preload",
                    "В /etc/ld.so.preload указаны библиотеки: " + ", ".join(entries[:10]) +
                    ". Механизм загружает код во все динамические процессы и часто используется для rootkit/persistence.",
                    preload, "; ".join(entries[:10]), ["T1574.006", "T1547.001"],
                    "Проверить хеш и владельца библиотеки, сопоставить с базовой линией и удалить после сбора доказательств.",
                    f"ldpreload|{_rel(preload, self.input_root)}",
                )

        profile_files = [etc / "profile", etc / "bash.bashrc", etc / "rc.local",
                         self.root / "[root]" / "root/.bashrc", self.root / "[root]" / "root/.profile",
                         self.root / "[root]" / "root/.bash_profile"]
        if (etc / "profile.d").is_dir():
            profile_files.extend(p for p in (etc / "profile.d").glob("*.sh") if p.is_file())
        for home in self.root.glob("[root]/home/*"):
            if home.is_dir():
                for name in (".bashrc", ".profile", ".bash_profile", ".zshrc"):
                    if (home / name).is_file():
                        profile_files.append(home / name)
        pipe_shell = re.compile(r"(?:curl|wget)\b[^\n|]*\|\s*(?:ba|z|da)?sh\b", re.IGNORECASE)
        for path in profile_files:
            if not path.is_file():
                continue
            for line_no, line in enumerate(_lines(path), 1):
                stripped = line.strip()
                if not stripped or stripped.startswith("#"):
                    continue
                if SUSPICIOUS_CMD.search(stripped) or pipe_shell.search(stripped):
                    cfg_finding(
                        "linux_profile_persistence", "high", "Подозрительная автозагрузка через profile/rc",
                        f"В {path.name}:{line_no} найдена команда, характерная для persistence или reverse shell: "
                        f"{truncate(stripped, 500)}",
                        path, f"{path.name}:{line_no}: {stripped}", ["T1546.004", "T1059.004"],
                        "Проверить, кто изменял профиль, и сохранить копию файла до очистки.",
                        f"profilepersist|{_rel(path, self.input_root)}|{line_no}",
                    )

        pam_dir = etc / "pam.d"
        if pam_dir.is_dir():
            for path in sorted(pam_dir.glob("*")):
                if not path.is_file():
                    continue
                text = _read(path, 1_000_000)
                for line_no, line in enumerate(text.splitlines(), 1):
                    if line.strip().startswith("#") or "pam_exec.so" not in line:
                        continue
                    cfg_finding(
                        "linux_pam_exec", "high", "PAM pam_exec в конфигурации аутентификации",
                        f"В {path.name} подключён pam_exec.so: {truncate(line.strip(), 500)}. "
                        "PAM-хук может выполнять произвольную команду при входе и использоваться для backdoor/persistence.",
                        path, f"{path.name}:{line_no}: {line.strip()}", ["T1556.003"],
                        "Проверить, кто добавил правило pam_exec, и удалить его после сбора доказательств.",
                        f"pamexec|{_rel(path, self.input_root)}|{line_no}",
                    )

        at_dirs = [self.root / "[root]" / "var/spool/cron/atjobs",
                   self.root / "[root]" / "var/spool/at", self.root / "[root]" / "var/spool/atjobs"]
        for base in at_dirs:
            if not base.is_dir():
                continue
            for path in base.iterdir():
                if not path.is_file():
                    continue
                lines = [ln.strip() for ln in _lines(path) if ln.strip() and not ln.strip().startswith("#")]
                if lines:
                    cfg_finding(
                        "linux_at_job", "medium", "Задание at в очереди выполнения",
                        f"В очереди at обнаружено задание {path.name}: {truncate(' | '.join(lines[-3:]), 500)}. "
                        "Отложенные задания могут быть легитимными, но также используются для запуска payload.",
                        path, " | ".join(lines[-3:]), ["T1053.002"],
                        "Проверить владельца задания, время запуска и команду; при отсутствии заявки удалить.",
                        f"atjob|{_rel(path, self.input_root)}",
                    )

    # ------------------------------------------------------------------
    def _security_files(self) -> None:
        base = self.root / "system"
        for filename, prop, label in (
            ("suid.txt", "suid", "SUID"), ("sgid.txt", "sgid", "SGID"),
            ("getcap.txt", "capabilities", "capabilities"),
            ("world_writable_files.txt", "world_writable", "world-writable"),
            ("world_writable_directories.txt", "world_writable_dir", "world-writable dir"),
            ("hidden_files.txt", "hidden", "hidden"),
            ("hidden_directories.txt", "hidden_dir", "hidden dir"),
        ):
            path = base / filename
            for line in _lines(path):
                value = line.strip()
                if not value or value.startswith("#"):
                    continue
                if filename == "getcap.txt":
                    parts = value.split(None, 1)
                    if len(parts) != 2:
                        continue
                    fpath, caps = parts
                    props = {prop: caps}
                else:
                    fpath = value.split(" -> ")[0].strip()
                    props = {prop: True}
                if not fpath.startswith("/"):
                    continue
                f_id = self.builder.ensure_linux_file(fpath, self.host, props=props,
                                                      executable=fpath.endswith((".sh", "")))
                self.g.add_edge(self.host_id, f_id, "HAS_FILE",
                                evidence={"artifact": "UAC security",
                                          "source": _rel(path, self.input_root),
                                          "details": f"{label}: {fpath}"})
                self.record(
                    artifact="UAC security", action="FILE", title=f"{label}: {fpath}",
                    path=path, node_ids=[f_id], attrs={"path": fpath, label: value},
                    evidence=fpath,
                )
                if prop in {"suid", "sgid"} and any(x in fpath for x in ("/tmp/", "/home/", "/opt/", "/var/www/")):
                    self.add_finding(
                        "linux_suid_unusual", "high", f"{label} в нестандартном каталоге",
                        f"Файл {fpath} имеет {label} и находится в пользовательском/веб-каталоге.",
                        node_ids=[f_id], evidence={"artifact": "UAC security",
                                                   "source": _rel(path, self.input_root),
                                                   "details": value},
                        mitre=["T1548.001"], recommendation="Проверить владельца, хеш и происхождение файла.",
                        dedupe=f"{prop}|{fpath}",
                    )
                if prop in {"world_writable", "world_writable_dir"} and any(
                        x in fpath for x in ("/etc/", "/usr/", "/opt/", "/var/www/", "/root/")):
                    self.add_finding(
                        "linux_world_writable", "medium", "World-writable в системном каталоге",
                        f"Файл/каталог {fpath} доступен на запись всем.",
                        node_ids=[f_id], evidence={"artifact": "UAC security",
                                                   "source": _rel(path, self.input_root),
                                                   "details": value},
                        mitre=["T1222.002"], recommendation="Проверить права и легитимность изменения.",
                        dedupe=f"world|{fpath}",
                    )
        # Unknown owners are useful signals even without a graph edge.
        for name in ("user_name_unknown_files.txt", "group_name_unknown_files.txt"):
            path = base / name
            count = sum(1 for _ in _lines(path))
            if count:
                self.record(artifact="UAC security", action="FILE",
                            title=f"{name}: {count} записей", path=path,
                            attrs={"count": count}, evidence=f"{count} строк")

    def _hashes(self) -> None:
        total = unique = added = 0
        seen: set[str] = set()
        path_index = {
            node.get("props", {}).get("path"): node["id"]
            for node in self.g.nodes.values()
            if node.get("props", {}).get("path")
        }
        for filename, kind in (("hash_executables.md5", "md5"), ("hash_executables.sha1", "sha1")):
            path = self.root / "hash_executables" / filename
            for line in _lines(path):
                m = re.match(r"^([0-9a-fA-F]{32,40})\s{1,}(.+)$", line)
                if not m:
                    continue
                total += 1
                digest, fpath = m.groups()
                fpath = fpath.strip().strip('"')
                nid = path_index.get(fpath, "")
                if nid:
                    self.g.nodes[nid]["props"][kind] = digest
                token = f"{kind}:{digest.lower()}"
                if token in seen:
                    continue
                seen.add(token)
                unique += 1
                # Keep the hash inventory searchable in the IOC tab without
                # exploding the graph with 19k file nodes.
                if added < 1000:
                    hash_id = self.builder.ensure_hash(
                        kind, digest, self.host,
                        props={"path": fpath, "source": "UAC hash inventory"},
                    )
                    if hash_id:
                        self.g.add_edge(
                            self.host_id, hash_id, "HAS_HASH",
                            evidence={"artifact": "UAC hashes",
                                      "details": f"{digest} {fpath}"[:320]},
                        )
                        added += 1
        if total:
            self.record(
                artifact="UAC hashes", action="HASH",
                title=f"Инвентарь хешей исполняемых файлов ({total})",
                path=self.root / "hash_executables/hash_executables.sha1",
                attrs={"entries": total, "unique": unique, "graph_hashes": added,
                       "note": "Хеши привязаны к известным файлам и доступны в карточках объектов."},
                evidence=f"{total} записей MD5/SHA1 · {unique} уникальных · {added} в графе",
            )

    def _node_key_for_path(self, path: str) -> str:
        # Look up a node created by ensure_linux_file without relying on private IDs.
        for node in self.g.nodes.values():
            if node.get("props", {}).get("path") == path:
                return node["id"]
        return ""

    def _packages(self) -> None:
        dpkg = self.root / "live_response/packages/dpkg_-l.txt"
        packages = [line for line in _lines(dpkg) if line and not line.startswith("Desired=")]
        snap = self.root / "live_response/packages/snap_list.txt"
        snaps = list(_lines(snap))
        self.record(artifact="UAC packages", action="PACKAGES",
                    title="Установленные пакеты", path=dpkg,
                    attrs={"dpkg": len(packages), "snap": len(snaps)},
                    evidence=f"dpkg: {len(packages)} строк, snap: {len(snaps)}")

    def _bodyfile_summary(self) -> None:
        path = self.root / "bodyfile/bodyfile.txt"
        self.record(artifact="UAC bodyfile", action="BODYFILE",
                    title="Индекс файловой системы (bodyfile)", path=path,
                    attrs={"note": "Полный bodyfile доступен для просмотра через «Открыть файл»."},
                    evidence="bodyfile UAC")

    # ------------------------------------------------------------------
    def finalize(self) -> None:
        self._flush_auth_failures()
        self._artifact_counts["UAC processes"] += len(self.processes)
        self._artifact_counts["UAC accounts"] += len(self.users)
        self._artifact_counts["UAC Docker"] += len(self.containers)
        for artifact, count in self._artifact_counts.items():
            self.g.artifact_stat(artifact, events=count, files=1)
        self.g.artifact_stat("UAC / Linux", files=len(self.sources),
                             events=len(self.g.records), host=self.host,
                             os="linux")
        self.g.observations += len(self.g.records)


def parse_uac(root: Path, builder: Builder, input_root: Path) -> dict[str, Any]:
    parser = UACParser(root, builder, input_root)
    result = parser.parse()
    parser.finalize()
    return result
