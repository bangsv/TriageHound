from __future__ import annotations

import re
from typing import Any, Optional

from ..builder import Builder, Observation
from ..graph import infer_user_from_path, path_is_user_writable
from ..util import clean_value, open_csv, pick, rot13, truncate


def _user_from_row(row: dict[str, str], host: str) -> str:
    for col in ("HivePath", "SourceFile", "KeyPath"):
        value = pick(row, col)
        user = infer_user_from_path(value)
        if user:
            return user
    return ""


def _service_name(key: str) -> str:
    m = re.search(r"\\services\\([^\\]+)$", key, re.IGNORECASE)
    return m.group(1) if m else ""


def _usb_parts(key: str) -> tuple[str, str]:
    m = re.search(r"\\usbstor\\([^\\]+)(?:\\([^\\]+))?", key, re.IGNORECASE)
    if not m:
        return "", ""
    return m.group(1), m.group(2) or ""


def parse_recmd(path, builder: Builder, *, host_hint: str = "", source_rel: str = "",
                max_rows: Optional[int] = 400_000) -> dict[str, Any]:
    rows = events = 0
    seen: set[tuple[str, str, str]] = set()
    for row in open_csv(path, limit=max_rows):
        rows += 1
        key = pick(row, "KeyPath", "Path")
        value_name = pick(row, "ValueName", "Name")
        value_data = pick(row, "ValueData", "Data")
        value_type = pick(row, "ValueType", "Type")
        if not key:
            continue
        low = key.lower()
        timestamp = pick(row, "LastWriteTimestamp", "KeyLastWriteTimestamp", "Timestamp")
        user = _user_from_row(row, host_hint)
        seen_key = (low, value_name.lower(), value_data[:80])
        if seen_key in seen:
            continue
        seen.add(seen_key)

        # Run / RunOnce / RunServices autostarts.
        if re.search(r"\\run(?:once|services|servicesonce)?$", low) and value_name:
            if value_type.lower() in {"binary", "reg_binary"} or not value_data:
                continue
            obs = Observation(
                "Registry (RECmd)", "AUTORUN",
                timestamp=timestamp, host=host_hint, user=user,
                name=f"{key.rsplit(chr(92), 1)[-1]}\\{value_name}",
                path=value_data, source_file=source_rel,
                evidence=f"RECmd · {value_name}",
                attrs={"key": key, "value_type": value_type},
            )
            builder.observe(obs)
            events += 1
            continue

        # Service configuration.
        service = _service_name(key)
        if service and value_name.lower() == "imagepath":
            if not value_data:
                continue
            if not path_is_user_writable(value_data):
                continue
            obs = Observation(
                "Registry (Services)", "SERVICE_START",
                timestamp=timestamp, host=host_hint, name=service,
                path=value_data, source_file=source_rel,
                evidence=f"RECmd · служба {service}",
                attrs={"start_type": pick(row, "StartType")},
            )
            builder.observe(obs)
            events += 1
            continue

        # USBSTOR enumeration.
        if "\\enum\\usbstor\\" in low:
            device, serial = _usb_parts(key)
            if not device:
                continue
            if value_name.lower() not in {"friendlyname", "devicedesc", "deviceparameters", ""}:
                continue
            name = value_data if value_name.lower() in {"friendlyname", "devicedesc"} else device
            if not name or name.lower() in {"usb device", "disk"}:
                name = device
            obs = Observation(
                "Registry (USBSTOR)", "USB",
                timestamp=timestamp, host=host_hint, name=name,
                source_file=source_rel, evidence=f"USBSTOR · {device} · {serial}",
                attrs={"serial": serial, "device_key": device, "friendly_name": value_data},
            )
            builder.observe(obs)
            events += 1
            continue

        # UserAssist (ROT13 value names).
        if "\\userassist\\" in low and value_name:
            decoded = rot13(value_name)
            target = ""
            m = re.search(r"([A-Za-z]:\\[^{}\"|]+?\.(?:exe|msi|bat|cmd|ps1|lnk))", decoded, re.IGNORECASE)
            if m:
                target = m.group(1)
            if not target:
                m = re.search(r"([A-Za-z]:\\[^{}\"|]+)", decoded)
                if m:
                    target = m.group(1)
            if not target:
                target = decoded
            obs = Observation(
                "Registry (UserAssist)", "EXECUTED",
                timestamp=timestamp, host=host_hint, user=user,
                path=target, source_file=source_rel,
                evidence=f"UserAssist · {truncate(value_data, 120)}",
                attrs={"run_count": value_data, "decoded": decoded},
            )
            builder.observe(obs)
            events += 1
            continue

        # Defender exclusions / policy.
        if "\\windows defender\\exclusions\\" in low:
            obs = Observation(
                "Registry (Defender)", "DEFENDER_CONFIG",
                timestamp=timestamp, host=host_hint,
                path=value_data or value_name, source_file=source_rel,
                evidence=f"Defender exclusion: {key}\\{value_name} = {value_data}",
                attrs={"new": f"Exclusion {key}\\{value_name} = {value_data}"},
            )
            builder.observe(obs)
            events += 1
            continue

        # Winlogon / IFEO / AppInit autostarts.
        if (low.endswith("\\winlogon") and value_name.lower() in {"shell", "userinit"}) \
                or ("\\image file execution options\\" in low and value_name.lower() == "debugger") \
                or ("\\windows\\appinit_dlls" in low and value_name.lower() in {"appinit_dlls", "loadappinit_dlls"}):
            if not value_data:
                continue
            obs = Observation(
                "Registry (Autostart)", "AUTORUN",
                timestamp=timestamp, host=host_hint, user=user,
                name=f"{key.rsplit(chr(92), 1)[-1]}\\{value_name}",
                path=value_data, source_file=source_rel,
                evidence=f"RECmd · {key}\\{value_name}",
            )
            builder.observe(obs)
            events += 1
            continue

        # BAM / DAM execution records.
        if ("\\services\\bam\\state\\usersettings\\" in low or "\\services\\dam\\state\\usersettings\\" in low) and value_name:
            if not re.match(r"^(?:[A-Za-z]:\\|\\Device\\|\\VOLUME)", value_name, re.IGNORECASE):
                continue
            obs = Observation(
                "Registry (BAM/DAM)", "EXECUTED",
                timestamp=timestamp, host=host_hint, user=user,
                path=value_name, source_file=source_rel,
                evidence="BAM/DAM execution record",
                attrs={"bam_data": truncate(value_data, 80)},
            )
            builder.observe(obs)
            events += 1
            continue

    builder.graph.artifact_stat("Registry (RECmd)", rows=rows, files=1)
    return {"rows": rows, "events": events}

