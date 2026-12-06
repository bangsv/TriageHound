from __future__ import annotations

import re
import struct
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Optional

from ..builder import Builder
from ..graph import host_scope
from ..util import to_iso

UTC = timezone.utc
WIN_EPOCH = datetime(1601, 1, 1, tzinfo=UTC)

REASONS = (
    (0x00000001, "DATA_OVERWRITE"),
    (0x00000002, "DATA_EXTEND"),
    (0x00000004, "DATA_TRUNCATE"),
    (0x00000010, "FILE_CREATE"),
    (0x00000020, "FILE_DELETE"),
    (0x00000040, "EA_CHANGE"),
    (0x00000080, "SECURITY_CHANGE"),
    (0x00000100, "RENAME_OLD_NAME"),
    (0x00000200, "RENAME_NEW_NAME"),
    (0x00000400, "INDEXABLE_CHANGE"),
    (0x00000800, "BASIC_INFO_CHANGE"),
    (0x00001000, "HARD_LINK_CHANGE"),
    (0x00002000, "COMPRESSION_CHANGE"),
    (0x00004000, "ENCRYPTION_CHANGE"),
    (0x00008000, "OBJECT_ID_CHANGE"),
    (0x00010000, "REPARSE_POINT_CHANGE"),
    (0x00020000, "STREAM_CHANGE"),
    (0x00040000, "TRANSACTED_CHANGE"),
    (0x00080000, "INTEGRITY_CHANGE"),
    (0x80000000, "CLOSE"),
)
CREATE_REASONS = {
    "FILE_CREATE", "FILE_DELETE", "RENAME_OLD_NAME", "RENAME_NEW_NAME",
    "STREAM_CHANGE", "SECURITY_CHANGE", "REPARSE_POINT_CHANGE", "HARD_LINK_CHANGE",
}
# USN filenames are usually just a basename. Keep files that have investigative
# value; setup logs, language packs, boot fonts and component-store churn are
# counted but not turned into graph nodes.
USEFUL_EXTS = {
    ".exe", ".dll", ".lnk", ".ps1", ".psm1", ".bat", ".cmd", ".vbs", ".js",
    ".jse", ".hta", ".scr", ".msi", ".rar", ".zip", ".7z", ".iso", ".img",
    ".pdf", ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx", ".cab",
}
SYSTEM_NAMES = {
    "bootmgr", "bootmgr.efi", "bootmgfw.efi", "memtest.efi", "bcd", "bcd.log",
    "bcd.log1", "bcd.log2", "bcdcopy", "bcdcopy.log", "bootstat.dat",
    "bootres.dll", "boot.stl", "setupact.log", "setuperr.log",
    "setupapi.dev.log", "setupapi.offline.log", "diagerr.xml", "diagwrn.xml",
    "reagent.xml", "sessionid.xml", "checkpoint.info", "rollbackstate.dat",
    "winsipolicy.p7b", "securebootrecovery.efi", "kdstub.dll", "kdnet_uart16550.dll",
}
IMPORTANT_WORDS = ("edgeupdate", "msedgeupdate", "payload", "update", "startup",
                   "temp", "cv_", "resume", "cv.", "ransom", "lock")


def _filetime(value: int) -> Optional[str]:
    if value <= 0:
        return None
    try:
        return to_iso(WIN_EPOCH + timedelta(microseconds=value // 10))
    except (OverflowError, ValueError):
        return None


def _reasons(mask: int) -> list[str]:
    return [name for bit, name in REASONS if mask & bit]


def _rank(name: str, reasons: list[str]) -> int:
    low = name.casefold()
    ext = "." + low.rsplit(".", 1)[-1] if "." in low else ""
    score = 0
    if any(r in CREATE_REASONS for r in reasons):
        score += 30
    if ext in {".lnk", ".dll", ".ps1", ".js", ".hta", ".exe", ".rar", ".pdf"}:
        score += 20
    if any(word in low for word in IMPORTANT_WORDS):
        score += 45
    return score


def parse_usn(path, builder: Builder, *, host_hint: str = "", source_rel: str = "",
              max_records: int = 500_000, max_interesting: int = 2_000) -> dict[str, Any]:
    host = host_hint
    host_id = builder.ensure_host(host) if host else ""
    by_mft: dict[str, str] = {}
    for node in builder.graph.nodes.values():
        mft = str(node.get("props", {}).get("mft_entry") or "")
        if mft:
            by_mft[mft] = node["id"]
    rows = 0
    candidates: list[tuple[int, dict[str, Any]]] = []
    size = Path(path).stat().st_size
    with open(path, "rb") as fh:
        while fh.tell() + 60 <= size and rows < max_records:
            offset = fh.tell()
            head = fh.read(8)
            if len(head) < 8:
                break
            length, _major, _minor = struct.unpack_from("<IHH", head)
            if length < 60 or length > 4096 or offset + length > size:
                fh.seek(offset + 8)
                continue
            raw = head + fh.read(length - 8)
            rows += 1
            try:
                file_ref, parent_ref, _usn, stamp, reason, _source, _sec, _attrs, \
                    name_len, name_off = struct.unpack_from("<QQqQIIIIHH", raw, 8)
            except struct.error:
                continue
            if not (0 < name_len <= 1024 and name_off + name_len <= len(raw)):
                continue
            try:
                name = raw[name_off:name_off + name_len].decode("utf-16-le", errors="replace").strip("\\x00")
            except UnicodeDecodeError:
                continue
            if not name or name in {".", ".."}:
                continue
            reason_names = _reasons(reason)
            if not any(r in CREATE_REASONS for r in reason_names):
                continue
            low = name.casefold()
            ext = "." + low.rsplit(".", 1)[-1] if "." in low else ""
            if (low in SYSTEM_NAMES
                    or low.startswith(("$windows.", "kd_", "bootmgr.", "memtest."))
                    or "\\recovery\\" in low or "\\boot\\" in low):
                continue
            if ext not in USEFUL_EXTS and not any(word in low for word in IMPORTANT_WORDS):
                continue
            candidates.append((_rank(name, reason_names), {
                "name": name, "ext": ext, "file_ref": str(file_ref & 0xFFFFFFFFFFFF),
                "parent_ref": str(parent_ref & 0xFFFFFFFFFFFF),
                "timestamp": _filetime(stamp), "reasons": reason_names,
                "length": length,
            }))
    candidates.sort(key=lambda x: x[0], reverse=True)
    selected = candidates[:max_interesting]
    events = added = 0
    suspicious: dict[str, dict[str, Any]] = {}
    for score, item in selected:
        name = item["name"]
        entry = item["file_ref"]
        node_id = by_mft.get(entry)
        if not node_id:
            node_id = builder.graph.add_node(
                "File", f"usn|{host.casefold()}|{entry}|{name.casefold()}",
                name, host=host,
                props={"path": name, "file_name": name, "usn_file_ref": entry,
                       "usn_parent_ref": item["parent_ref"], "mft_entry": entry,
                       "usn_reasons": item["reasons"], "source_file": source_rel,
                       "path_known": False, "usn": True},
                timestamp=item["timestamp"], risk=15 if score >= 30 else 5,
            )
            added += 1
        else:
            props = builder.graph.nodes[node_id].setdefault("props", {})
            props.setdefault("usn_file_ref", entry)
            props.setdefault("usn_reasons", item["reasons"])
        parent_id = by_mft.get(item["parent_ref"], "")
        if parent_id and parent_id != node_id:
            builder.graph.add_edge(
                parent_id, node_id, "CONTAINS", timestamp=item["timestamp"],
                evidence={"artifact": "USN Journal", "source": source_rel,
                          "timestamp": item["timestamp"],
                          "details": f"{'|'.join(item['reasons'])} · {name}"},
            )
        if host_id:
            builder.graph.add_edge(
                host_id, node_id, "USN_EVENT", timestamp=item["timestamp"],
                evidence={"artifact": "USN Journal", "source": source_rel,
                          "timestamp": item["timestamp"],
                          "details": f"{'|'.join(item['reasons'])} · {name}"},
            )
        builder.add_artifact_record(
            artifact="USN Journal", action="USN",
            title=f"USN: {name}", timestamp=item["timestamp"], host=host,
            user="", path=name, name=name, source=source_rel,
            evidence=f"{'|'.join(item['reasons'])} · {name} · ref {entry}",
            summary=f"{'|'.join(item['reasons'])} · {name}",
            node_ids=[node_id, parent_id], event_id="USN",
            attrs={"reasons": item["reasons"], "file_ref": entry,
                   "parent_ref": item["parent_ref"], "source": source_rel,
                   "size": item["length"], "rank": score},
        )
        severity = "medium" if any(r in {"FILE_DELETE", "STREAM_CHANGE", "SECURITY_CHANGE"}
                                   for r in item["reasons"]) else "info"
        builder.graph.add_timeline(
            timestamp=item["timestamp"], artifact="USN Journal", action="USN",
            title=f"{'/'.join(item['reasons'])}: {name}",
            detail=f"{name} · ref {entry}", host=host,
            node_ids=[node_id], severity=severity, source=source_rel,
        )
        low_name = name.casefold()
        suspicious_name = (
            low_name in {"msedgeupdate.dll", "edgeupdate.lnk"}
            or low_name.startswith("msedgeupdate.")
            or low_name.startswith("cv_")
            or ("payload" in low_name and "payloadrestrictions" not in low_name
                and "hostguardian" not in low_name)
        )
        if suspicious_name:
            # A real $J repeats the same file many times during create/write/
            # rename/close. Aggregate into one finding per normalised name;
            # otherwise the analyst drowns in duplicate findings.
            group = low_name
            group = re.sub(r"\{[0-9a-f-]+\}", "", group)
            group = re.sub(r"\d+(?:\.\d+)+", "", group)
            group = re.sub(r"[^a-z0-9_.-]+", "", group)[:90]
            bucket = suspicious.setdefault(group, {
                "name": name, "count": 0, "first": item["timestamp"],
                "last": item["timestamp"], "node": node_id, "reasons": set(),
            })
            bucket["count"] += 1
            if item["timestamp"]:
                if not bucket["first"] or item["timestamp"] < bucket["first"]:
                    bucket["first"] = item["timestamp"]
                if not bucket["last"] or item["timestamp"] > bucket["last"]:
                    bucket["last"] = item["timestamp"]
            bucket["reasons"].update(item["reasons"])
        events += 1
    for group, bucket in suspicious.items():
        builder.graph.add_finding(
            "usn_suspicious_payload", "critical",
            "USN: создание/переименование подозрительного файла",
            f"В $J зафиксировано {bucket['count']} событий для «{bucket['name']}». "
            f"Причины: {', '.join(sorted(bucket['reasons']))}. Имя совпадает с "
            "полезной нагрузкой или точкой автозапуска.",
            node_ids=[bucket["node"]],
            timestamp=bucket["first"],
            evidence={"artifact": "USN Journal", "source": source_rel,
                      "timestamp": bucket["first"],
                      "details": f"{bucket['name']} · {bucket['count']} событий"},
            mitre=["T1105", "T1564.004"],
            recommendation="Сопоставить запись с MFT/$J, Prefetch и EVTX; извлечь файл и проверить хеш.",
            dedupe_key=f"usn_payload|{host.casefold()}|{group}",
        )
    builder.graph.artifact_stat("USN Journal", rows=rows, events=events,
                                files=1, added=added, selected=len(selected),
                                candidates=len(candidates))
    return {"rows": rows, "events": events, "added": added,
            "candidates": len(candidates)}
