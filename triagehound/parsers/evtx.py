from __future__ import annotations

import html
import json
import re
from typing import Any, Optional

from ..builder import Builder, Observation
from ..util import (
    clean_value,
    extract_urls,
    first_value,
    is_ip,
    is_public_ip,
    open_csv,
    parse_timestamp,
    pick,
    stable_id,
    to_iso,
    truncate,
)


def event_payload(row: dict[str, str]) -> dict[str, Any]:
    raw = row.get("Payload") or ""
    if not raw:
        return {}
    try:
        obj = json.loads(raw)
    except (ValueError, TypeError):
        return {}
    out: dict[str, Any] = {}
    ed = obj.get("EventData") if isinstance(obj, dict) else None
    data = ed.get("Data") if isinstance(ed, dict) else None
    if isinstance(data, dict):
        name = data.get("@Name", "")
        text = data.get("#text", "")
        if name:
            out[name] = text
    elif isinstance(data, list):
        for item in data:
            if not isinstance(item, dict):
                continue
            name = item.get("@Name", "")
            if name:
                out[name] = item.get("#text", "")
    elif isinstance(data, str) and data.strip():
        out["Data"] = data

    def walk(value: Any) -> None:
        if isinstance(value, dict):
            for key, val in value.items():
                if key.startswith("@"):
                    continue
                if isinstance(val, (str, int, float)):
                    out.setdefault(key, str(val))
                else:
                    walk(val)
        elif isinstance(value, list):
            for item in value:
                walk(item)

    if not out:
        walk(obj)
    # Merge EvtxECmd's convenient flattened fields where the payload is thin.
    return out


def _account(domain: str, name: str) -> str:
    domain = clean_value(domain)
    name = clean_value(name)
    if not name or name == "-":
        return ""
    if domain and domain not in {"-", "."}:
        return f"{domain}\\{name}"
    return name


def _clean_ip(value: str) -> str:
    text = clean_value(value)
    if not text or text in {"-", "*", "::1", "127.0.0.1", "0.0.0.0"}:
        return ""
    return text


def _clean_path(value: str) -> str:
    text = clean_value(value)
    text = re.sub(r"^(?:file|process|containerfile|webfile|registry):_", "", text, flags=re.IGNORECASE)
    text = text.strip('"')
    return text


def _task_xml_details(xml: str) -> dict[str, str]:
    if not xml:
        return {}
    # EvtxECmd may return escaped XML; unescape once or twice.
    for _ in range(2):
        if "&lt;" in xml:
            xml = html.unescape(xml)
    def grab(tag: str) -> str:
        m = re.search(rf"<{tag}>(.*?)</{tag}>", xml, re.IGNORECASE | re.DOTALL)
        if not m:
            return ""
        text = m.group(1)
        text = re.sub(r"^<!\[CDATA\[(.*?)\]\]>$", r"\1", text.strip(), flags=re.DOTALL)
        return clean_value(html.unescape(text))
    command = grab("Command")
    arguments = grab("Arguments")
    user_id = grab("UserId")
    return {"command": command, "arguments": arguments, "user_id": user_id, "xml": xml}


def _service_path(row: dict[str, str], payload: dict[str, Any]) -> str:
    return (clean_value(payload.get("ImagePath"))
            or clean_value(payload.get("ServiceFileName"))
            or pick(row, "ExecutableInfo"))


def _payload_name(payload: dict[str, Any], *names: str) -> str:
    for name in names:
        val = payload.get(name)
        if val:
            return clean_value(val)
    return ""


def parse_evtx_csv(path, builder: Builder, *, host_hint: str = "", source_rel: str = "",
                   max_rows: Optional[int] = None) -> dict[str, Any]:
    rows = 0
    events = 0
    errors = 0
    error_samples: list[str] = []
    hosts: dict[str, int] = {}
    with open(path, "r", encoding="utf-8-sig", errors="replace", newline="") as fh:
        import csv
        reader = csv.DictReader(fh)
        if not reader.fieldnames:
            return {"rows": 0, "events": 0}
        reader.fieldnames = [str(x).strip() for x in reader.fieldnames]
        for row in reader:
            rows += 1
            if max_rows and rows > max_rows:
                break
            try:
                eid = str(row.get("EventId") or "").strip()
                channel = clean_value(row.get("Channel"))
                host = clean_value(row.get("Computer")) or host_hint
                if host:
                    hosts[host] = hosts.get(host, 0) + 1
                raw_fields = event_payload(row)
                raw_record = _sigma_raw_record(
                    builder, row, eid, channel, host, source_rel, raw_fields,
                    to_iso(row.get("TimeCreated")), rows,
                )
                if raw_record and hasattr(builder, "sigma_events"):
                    builder.sigma_events.append(raw_record)
                obs = _parse_event(row, eid, channel, host, source_rel)
                if obs:
                    if raw_fields:
                        obs.attrs.setdefault("event_data", raw_fields)
                        obs.attrs.setdefault("payload_data", {
                            f"PayloadData{i}": clean_value(row.get(f"PayloadData{i}"))
                            for i in range(1, 7)
                            if clean_value(row.get(f"PayloadData{i}"))
                        })
                    builder.observe(obs)
                    events += 1
            except Exception as exc:
                errors += 1
                if len(error_samples) < 3:
                    error_samples.append(f"{type(exc).__name__}: {exc}")
    builder.graph.artifact_stat("Event Log (EVTX)", rows=rows,
                                files=1, errors=errors, hosts=len(hosts))
    if hosts:
        builder.graph.artifact_stat("Event Log (EVTX)", top_hosts=dict(sorted(hosts.items(), key=lambda x: -x[1])[:8]))
    if errors:
        builder.graph.warnings.append(
            f"EVTX {source_rel}: пропущено строк с ошибками — {errors}."
            + (" Примеры: " + "; ".join(error_samples) if error_samples else "")
        )
    return {"rows": rows, "events": events, "hosts": hosts}


def _sigma_raw_record(builder: Builder, row: dict[str, str], eid: str, channel: str,
                      host: str, source: str, raw_fields: dict[str, Any], ts: str,
                      row_no: int) -> Optional[dict[str, Any]]:
    """Keep a complete event for Sigma even when no graph handler exists."""
    try:
        host_id = builder.ensure_host(host) if host else ""
        record_id = stable_id(
            "record",
            f"evtxraw|{source}|{row_no}|{eid}|{row.get('RecordId') or ''}|{ts}", 16,
        )
        path = (raw_fields.get("NewProcessName") or raw_fields.get("Image")
                or raw_fields.get("TargetFilename") or raw_fields.get("ImagePath")
                or raw_fields.get("ServiceFileName") or "")
        return {
            "id": record_id, "artifact": "Event Log (EVTX)", "action": "RAW",
            "title": f"EVTX · EventID {eid} · {channel}".strip(" ·"),
            "timestamp": ts, "host": host, "user": raw_fields.get("TargetUserName") or raw_fields.get("SubjectUserName") or "",
            "path": path, "path2": "", "process": raw_fields.get("Image") or "",
            "parent": raw_fields.get("ParentImage") or "", "cmdline": raw_fields.get("CommandLine") or "",
            "remote": raw_fields.get("DestinationIp") or raw_fields.get("IpAddress") or "",
            "remote_kind": "", "port": raw_fields.get("DestinationPort") or "",
            "name": "", "target_user": "", "group": "", "sid": "", "event_id": eid,
            "channel": channel, "source": source, "evidence": f"{channel} · EventID {eid}",
            "summary": raw_fields.get("CommandLine") or raw_fields.get("NewProcessName") or "",
            "attrs": {
                "event_data": raw_fields,
                "Provider_Name": clean_value(row.get("Provider")),
                "payload_data": {
                    f"PayloadData{i}": clean_value(row.get(f"PayloadData{i}"))
                    for i in range(1, 7) if clean_value(row.get(f"PayloadData{i}"))
                },
            },
            "node_ids": [host_id] if host_id else [],
        }
    except Exception:
        return None


def _parse_event(row: dict[str, str], eid: str, channel: str, host: str,
                 source: str) -> Optional[Observation]:
    if not eid:
        return None
    payload = event_payload(row)
    ts = to_iso(row.get("TimeCreated"))
    provider = clean_value(row.get("Provider"))
    base = {
        "artifact": "Event Log (EVTX)",
        "timestamp": ts,
        "host": host,
        "event_id": eid,
        "channel": channel,
        "source_file": source,
        "evidence": f"{channel} · EventID {eid} · {provider}",
    }

    low_channel = channel.lower()

    # ---------------------------------------------------------------- Security
    if channel == "Security":
        if eid == "4624":
            target = _account(payload.get("TargetDomainName", ""), payload.get("TargetUserName", ""))
            logon_type = clean_value(payload.get("LogonType"))
            if logon_type in {"0", "4", "5"}:
                return None
            return Observation(
                **base, action="LOGON", user=target,
                remote=_clean_ip(payload.get("IpAddress", "")),
                process=_clean_path(payload.get("ProcessName", "")),
                sid=clean_value(payload.get("TargetUserSid")),
                attrs={"logon_type": logon_type,
                       "auth": payload.get("AuthenticationPackageName"),
                       "workstation": payload.get("WorkstationName"),
                       "logon_id": payload.get("TargetLogonId"),
                       "process": payload.get("ProcessName")},
            )
        if eid == "4625":
            target = _account(payload.get("TargetDomainName", ""), payload.get("TargetUserName", ""))
            return Observation(
                **base, action="FAILED_LOGON", user=target,
                remote=_clean_ip(payload.get("IpAddress", "")),
                sid=clean_value(payload.get("TargetUserSid")),
                attrs={"logon_type": payload.get("LogonType"),
                       "status": payload.get("Status"),
                       "sub_status": payload.get("SubStatus"),
                       "workstation": payload.get("WorkstationName"),
                       "process": payload.get("ProcessName")},
            )
        if eid == "4648":
            subject = _account(payload.get("SubjectDomainName", ""), payload.get("SubjectUserName", ""))
            target = _account(payload.get("TargetDomainName", ""), payload.get("TargetUserName", ""))
            server = clean_value(payload.get("TargetServerName"))
            return Observation(
                **base, action="EXPLICIT_CRED", user=subject, target_user=target,
                remote=server, sid=clean_value(payload.get("SubjectUserSid")),
                process=_clean_path(payload.get("ProcessName", "")),
                attrs={"target_info": payload.get("TargetInfo")},
            )
        if eid == "4688":
            process = _clean_path(payload.get("NewProcessName", ""))
            if not process or process.lower() in {"registry", "system", "-"}:
                return None
            subject = _account(payload.get("SubjectDomainName", ""), payload.get("SubjectUserName", ""))
            parent = _clean_path(payload.get("ParentProcessName", ""))
            return Observation(
                **base, action="PROCESS_START", user=subject, path=process,
                parent=parent, cmdline=clean_value(payload.get("CommandLine")),
                sid=clean_value(payload.get("SubjectUserSid")),
                attrs={"pid": payload.get("NewProcessId"),
                       "parent_pid": payload.get("ProcessId"),
                       "integrity": payload.get("MandatoryLabel"),
                       "token_elevation": payload.get("TokenElevationType")},
            )
        if eid in {"4720"}:
            return Observation(
                **base, action="ACCOUNT_CREATE",
                user=_account(payload.get("SubjectDomainName", ""), payload.get("SubjectUserName", "")),
                target_user=_account(payload.get("TargetDomainName", ""), payload.get("TargetUserName", "")),
                sid=clean_value(payload.get("SubjectUserSid")),
                attrs={"target_sid": payload.get("TargetSid")},
            )
        if eid in {"4726"}:
            return Observation(
                **base, action="ACCOUNT_DELETE",
                user=_account(payload.get("SubjectDomainName", ""), payload.get("SubjectUserName", "")),
                target_user=_account(payload.get("TargetDomainName", ""), payload.get("TargetUserName", "")),
                sid=clean_value(payload.get("SubjectUserSid")),
                attrs={"target_sid": payload.get("TargetSid")},
            )
        if eid in {"4722", "4723", "4724", "4725", "4738", "4740"}:
            return Observation(
                **base, action="ACCOUNT_CHANGE",
                user=_account(payload.get("SubjectDomainName", ""), payload.get("SubjectUserName", "")),
                target_user=_account(payload.get("TargetDomainName", ""), payload.get("TargetUserName", "")),
                sid=clean_value(payload.get("SubjectUserSid")),
                attrs={"change": eid},
            )
        if eid in {"4728", "4732", "4756"}:
            member = _account(payload.get("MemberDomainName", ""), payload.get("MemberName", ""))
            if not member:
                member = clean_value(payload.get("MemberSid"))
            group = _account(payload.get("TargetDomainName", ""), payload.get("TargetUserName", ""))
            return Observation(
                **base, action="GROUP_ADD",
                user=_account(payload.get("SubjectDomainName", ""), payload.get("SubjectUserName", "")),
                target_user=member, group=group, sid=clean_value(payload.get("SubjectUserSid")),
                attrs={"member_sid": payload.get("MemberSid"), "group_sid": payload.get("TargetSid")},
            )
        if eid == "1102":
            return Observation(
                **base, action="LOG_CLEAR",
                user=_account(payload.get("SubjectDomainName", ""), payload.get("SubjectUserName", "")),
                sid=clean_value(payload.get("SubjectUserSid")),
                attrs={"channel": channel},
            )
        if eid == "4697":
            service = _payload_name(payload, "ServiceName")
            return Observation(
                **base, action="SERVICE_INSTALL", name=service,
                path=_service_path(row, payload),
                user=_account(payload.get("SubjectDomainName", ""), payload.get("SubjectUserName", "")),
                sid=clean_value(payload.get("SubjectUserSid")),
                attrs={"service_type": payload.get("ServiceType"),
                       "start_type": payload.get("ServiceStartType") or payload.get("StartType"),
                       "account": payload.get("ServiceAccount") or payload.get("AccountName")},
            )
        if eid == "4698":
            details = _task_xml_details(payload.get("TaskContent", ""))
            return Observation(
                **base, action="TASK_CREATE",
                name=clean_value(payload.get("TaskName")),
                path=details.get("command", ""), cmdline=details.get("command", "") + " " + details.get("arguments", ""),
                user=_account(payload.get("SubjectDomainName", ""), payload.get("SubjectUserName", "")),
                sid=clean_value(payload.get("SubjectUserSid")),
                attrs={"arguments": details.get("arguments"),
                       "task_user": details.get("user_id"),
                       "xml": truncate(details.get("xml", ""), 6000)},
            )
        if eid == "5156":
            app = _clean_path(payload.get("Application", ""))
            dst = _clean_ip(payload.get("DestAddress", ""))
            if not dst or not is_public_ip(dst):
                return None
            return Observation(
                **base, action="CONNECT", path=app, process=app,
                remote=dst, port=clean_value(payload.get("DestPort")),
                attrs={"protocol": payload.get("Protocol"),
                       "direction": payload.get("Direction")},
            )
        if eid in {"5140", "5145"}:
            user = _account(payload.get("SubjectDomainName", ""), payload.get("SubjectUserName", ""))
            share = clean_value(payload.get("ShareName"))
            return Observation(
                **base, action="SHARE", user=user, name=share,
                remote=_clean_ip(payload.get("IpAddress", "")),
                sid=clean_value(payload.get("SubjectUserSid")),
                attrs={"share_path": payload.get("ShareLocalPath"),
                       "relative_target": payload.get("RelativeTargetName")},
            )
        return None

    # ------------------------------------------------------------------ System
    if channel == "System":
        if eid == "7045":
            return Observation(
                **base, action="SERVICE_INSTALL", name=clean_value(payload.get("ServiceName")),
                path=_service_path(row, payload),
                attrs={"service_type": payload.get("ServiceType"),
                       "start_type": payload.get("StartType"),
                       "account": payload.get("AccountName")},
            )
        if eid in {"1102", "104"}:
            return Observation(**base, action="LOG_CLEAR", attrs={"channel": channel})
        if eid == "2004":
            app = _clean_path(payload.get("ApplicationPath", ""))
            return Observation(
                **base, action="FIREWALL_RULE", name=clean_value(payload.get("RuleName")),
                path=app, attrs={"direction": payload.get("Direction"),
                                 "action": payload.get("Action"),
                                 "protocol": payload.get("Protocol"),
                                 "modifying_user": payload.get("ModifyingUser")},
            )
        return None

    # ----------------------------------------------------------------- Sysmon
    if low_channel.startswith("microsoft-windows-sysmon"):
        if eid == "1":
            return Observation(
                **base, action="PROCESS_START",
                path=_clean_path(payload.get("Image", "")),
                parent=_clean_path(payload.get("ParentImage", "")),
                cmdline=clean_value(payload.get("CommandLine")),
                user=clean_value(payload.get("User")),
                attrs={"pid": payload.get("ProcessId"),
                       "parent_pid": payload.get("ParentProcessId"),
                       "hashes": payload.get("Hashes"),
                       "integrity": payload.get("IntegrityLevel"),
                       "current_directory": payload.get("CurrentDirectory")},
            )
        if eid == "3":
            remote = _clean_ip(payload.get("DestinationIp", ""))
            if not remote:
                remote = clean_value(payload.get("DestinationHostname", ""))
            return Observation(
                **base, action="CONNECT",
                process=_clean_path(payload.get("Image", "")),
                remote=remote, port=clean_value(payload.get("DestinationPort")),
                user=clean_value(payload.get("User")),
                attrs={"protocol": payload.get("Protocol"),
                       "hostname": payload.get("DestinationHostname"),
                       "source_ip": payload.get("SourceIp")},
            )
        if eid == "11":
            target = _clean_path(payload.get("TargetFilename", ""))
            return Observation(
                **base, action="FILE_CREATE", path=target,
                process=_clean_path(payload.get("Image", "")),
                user=clean_value(payload.get("User")),
                attrs={"creation_utc": payload.get("CreationUtcTime")},
            )
        if eid == "22":
            return Observation(
                **base, action="DNS",
                process=_clean_path(payload.get("Image", "")),
                remote=clean_value(payload.get("QueryName", "")),
                user=clean_value(payload.get("User")),
                attrs={"status": payload.get("QueryStatus"), "results": payload.get("QueryResults")},
            )
        if eid == "10":
            target = _clean_path(payload.get("TargetImage", ""))
            if "lsass" not in target.lower():
                return None
            return Observation(
                **base, action="LSASS_ACCESS",
                process=_clean_path(payload.get("SourceImage", "")),
                path2=target, user=clean_value(payload.get("SourceUser")),
                attrs={"granted_access": payload.get("GrantedAccess"),
                       "call_trace": truncate(payload.get("CallTrace", ""), 1000)},
            )
        if eid in {"8", "25"}:
            return Observation(
                **base, action="INJECTION",
                process=_clean_path(payload.get("SourceImage", "") or payload.get("Image", "")),
                path2=_clean_path(payload.get("TargetImage", "")),
                user=clean_value(payload.get("SourceUser") or payload.get("User")),
                attrs={"technique": payload.get("Technique") or eid},
            )
        if eid in {"19", "20", "21"}:
            text = json.dumps(payload, ensure_ascii=False)
            name = _payload_name(payload, "Name", "EventNamespace")
            exe = ""
            m = re.search(r"(?:CommandLineTemplate|ExecutablePath|ScriptText)\s*[=:]\s*\"?([^\";]+)", text)
            if m:
                exe = m.group(1).strip()
            return Observation(
                **base, action="WMI_PERSIST", name=name or f"Sysmon {eid}",
                path=exe, evidence=truncate(text, 6000),
                attrs={"event_type": eid},
            )
        if eid in {"12", "13", "14"}:
            key = clean_value(payload.get("TargetObject", ""))
            value = clean_value(payload.get("Details", ""))
            low = key.lower()
            if "\\run" in low or "\\runonce" in low:
                return Observation(
                    **base, action="AUTORUN", name=key, path=value,
                    process=_clean_path(payload.get("Image", "")),
                    user=clean_value(payload.get("User")),
                )
            if "defender" in low and eid == "13":
                return Observation(
                    **{**base, "evidence": f"{key} = {value}"},
                    action="DEFENDER_CONFIG", path=key,
                    process=_clean_path(payload.get("Image", "")),
                    user=clean_value(payload.get("User")),
                    attrs={"new": value},
                )
        return None

    # ------------------------------------------------------------- PowerShell
    if low_channel.startswith("microsoft-windows-powershell"):
        if eid == "4104":
            text = clean_value(payload.get("ScriptBlockText", ""))
            if not text:
                return None
            return Observation(
                **base, action="SCRIPT", cmdline=text,
                path=clean_value(payload.get("Path", "")),
                sid=clean_value(row.get("UserId")),
                attrs={"message_number": payload.get("MessageNumber"),
                       "message_total": payload.get("MessageTotal"),
                       "script_block_id": payload.get("ScriptBlockId")},
            )
        return None

    # ---------------------------------------------------------- TaskScheduler
    if low_channel.startswith("microsoft-windows-taskscheduler"):
        if eid == "106":
            return Observation(
                **base, action="TASK_CREATE",
                name=clean_value(payload.get("TaskName")),
                user=clean_value(payload.get("UserContext")),
            )
        if eid == "200":
            return Observation(
                **base, action="TASK_RUN",
                name=clean_value(payload.get("TaskName")),
                path=_clean_path(payload.get("ActionName", "")),
                user=clean_value(payload.get("UserContext")),
            )
        return None

    # --------------------------------------------------------------- Defender
    if "defender" in low_channel:
        if eid in {"1116", "1117"}:
            raw_path = _payload_name(payload, "Path", "TargetName", "Resource")
            for prefix in ("file:_", "process:_", "containerfile:_", "webfile:_"):
                raw_path = raw_path.replace(prefix, "")
            threat = _payload_name(payload, "Threat Name", "ThreatName", "Threat")
            return Observation(
                **base, action="DEFENDER_DETECT", name=threat,
                path=_clean_path(raw_path),
                attrs={"severity": _payload_name(payload, "Severity", "ThreatSeverity"),
                       "action": _payload_name(payload, "Action Name", "ActionName"),
                       "process": _payload_name(payload, "Process Name", "ProcessName")},
            )
        if eid == "5001":
            return Observation(
                **{**base, "evidence": "Real-time protection disabled"},
                action="DEFENDER_CONFIG",
                attrs={"new": "Real-time protection disabled"},
            )
        if eid == "5007":
            old = _payload_name(payload, "Old Value", "OldValue")
            new = _payload_name(payload, "New Value", "NewValue")
            return Observation(
                **{**base, "evidence": f"{old} → {new}"},
                action="DEFENDER_CONFIG",
                attrs={"old": old, "new": new},
            )
        return None

    # ------------------------------------------------------------ RDP / Terminal
    if "terminalservices" in low_channel:
        if eid in {"21", "22", "25"}:
            address = clean_value(payload.get("Address", ""))
            if not address or address.upper() == "LOCAL":
                return None
            user = clean_value(payload.get("User", ""))
            return Observation(
                **base, action="LOGON", user=user, remote=_clean_ip(address),
                attrs={"logon_type": "10", "session_id": payload.get("SessionID"),
                       "source": "TerminalServices"},
            )
        if eid == "1149":
            address = clean_value(payload.get("Address", ""))
            user = clean_value(payload.get("User", ""))
            return Observation(
                **base, action="LOGON", user=user, remote=_clean_ip(address),
                attrs={"logon_type": "10", "auth": payload.get("AuthenticationPackage")},
            )
        return None

    # -------------------------------------------------------------- WMI-Activity
    if "wmi-activity" in low_channel and eid == "5861":
        text = " ".join(clean_value(payload.get(k)) for k in payload.keys())
        if not text:
            text = clean_value(row.get("PayloadData1")) + " " + clean_value(row.get("PayloadData2"))
        exe = ""
        m = re.search(r"(?:ExecutablePath|CommandLineTemplate|ScriptText)\s*=\s*\"([^\"]+)\"", text, re.IGNORECASE)
        if m:
            exe = m.group(1)
        else:
            m = re.search(r"([A-Za-z]:\\[^\";]+\.(?:exe|ps1|bat|cmd|vbs|js))", text, re.IGNORECASE)
            if m:
                exe = m.group(1)
        name = clean_value(row.get("PayloadData1")) or _payload_name(payload, "Name")
        return Observation(
            **{**base, "evidence": truncate(text, 7000)},
            action="WMI_PERSIST", name=name, path=exe,
        )

    # -------------------------------------------------------------------- BITS
    if "bits-client" in low_channel and eid == "3":
        return Observation(
            **base, action="BITS", name=clean_value(payload.get("jobTitle")),
            path=_clean_path(payload.get("processPath", "")),
            user=clean_value(payload.get("jobOwner", "")),
            attrs={"job_id": payload.get("jobId")},
        )

    return None

