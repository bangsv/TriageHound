from __future__ import annotations

from typing import Any, Optional

from ..builder import Builder, Observation
from ..graph import (EXEC_EXTS, basename, host_scope, infer_user_from_path,
                     normalize_path, path_is_user_writable)
from ..util import clean_value, open_csv, pick, to_iso

ARCHIVE_EXTS = {".zip", ".rar", ".7z", ".iso", ".img", ".vhd", ".vhdx", ".cab", ".tar", ".gz"}


def _number(value: Any, default: int = 0) -> int:
    text = str(value or "").replace(",", "").strip()
    try:
        return int(float(text))
    except (TypeError, ValueError, OverflowError):
        return default


def _flag(value: Any) -> int:
    return 1 if str(value or "").strip().casefold() in {"true", "1", "yes"} else 0


def _full_path(parent: str, name: str) -> str:
    parent = clean_value(parent)
    name = clean_value(name)
    if not name:
        return ""
    if parent in {"", "."}:
        return "C:\\" + name
    if parent.startswith(("C:\\", "c:\\")):
        return parent.rstrip("\\") + "\\" + name
    return "C:\\" + parent.strip("\\") + "\\" + name


def parse_mft(path, builder: Builder, *, host_hint: str = "", source_rel: str = "",
              max_rows: Optional[int] = 1_200_000,
              max_added: int = 3500,
              max_catalog: int = 300000) -> dict[str, Any]:
    rows = events = enriched = added = skipped = ads_events = 0
    host = host_hint
    existing: dict[str, str] = {}
    for node in builder.graph.nodes.values():
        if node["kind"] == "Binary":
            p = node["props"].get("path") or ""
            if p:
                existing[host_scope(node.get("host") or host, p.casefold())] = node["id"]
    host_id = builder.ensure_host(host) if host else ""

    def add_record(node_id: str, display: str, name: str, row: dict[str, str]) -> None:
        created = pick(row, "Created0x10", "Created0x30")
        builder.add_artifact_record(
            artifact="MFT",
            action="OBSERVED",
            title=f"MFT: {name or display}",
            timestamp=to_iso(created or pick(row, "LastModified0x10")),
            host=host,
            user=infer_user_from_path(display),
            path=display,
            name=name,
            source=source_rel,
            evidence=f"MFT entry {pick(row, 'EntryNumber')} · {display}",
            summary=display,
            node_ids=[node_id],
            attrs={
                "MFT entry": pick(row, "EntryNumber"),
                "Sequence": pick(row, "SequenceNumber"),
                "Size": pick(row, "FileSize"),
                "Created": created,
                "Modified": pick(row, "LastModified0x10", "LastModified0x30"),
                "Record changed": pick(row, "LastRecordChange0x10"),
                "Accessed": pick(row, "LastAccess0x10"),
                "Zone.Identifier": pick(row, "ZoneIdContents"),
                "ADS": pick(row, "HasAds"),
                "Parent": pick(row, "ParentPath"),
            },
        )

    for row in open_csv(path, limit=max_rows):
        rows += 1
        # Persist every MFTECmd row for MFT Explorer. This is intentionally
        # independent from the curated `records` list: directories, deleted
        # entries, system files and ordinary documents are exactly what an
        # MFT browser is useful for, while the graph should stay focused.
        if len(builder.graph.mft_entries) < max_catalog:
            entry_name = pick(row, "FileName")
            ext_value = pick(row, "Extension").strip().lower()
            if ext_value and not ext_value.startswith("."):
                ext_value = "." + ext_value
            flags = []
            if _flag(pick(row, "SI<FN")):
                flags.append("SI<FN")
            if _flag(pick(row, "Copied")):
                flags.append("Copied")
            builder.graph.add_mft_entry([
                _number(pick(row, "EntryNumber")),
                _number(pick(row, "ParentEntryNumber")),
                _number(pick(row, "SequenceNumber")),
                entry_name,
                ext_value,
                _number(pick(row, "FileSize")),
                _flag(pick(row, "InUse")),
                _flag(pick(row, "IsDirectory")),
                _flag(pick(row, "HasAds")),
                _flag(pick(row, "IsAds")),
                pick(row, "Created0x10"),
                pick(row, "LastModified0x10"),
                pick(row, "LastRecordChange0x10"),
                pick(row, "LastAccess0x10"),
                pick(row, "Created0x30"),
                pick(row, "LastModified0x30"),
                pick(row, "LastRecordChange0x30"),
                pick(row, "LastAccess0x30"),
                "|".join(flags),
                pick(row, "ZoneIdContents")[:500],
                pick(row, "ParentPath")[:1000],
            ], source=source_rel, host=host)
        if pick(row, "InUse").casefold() not in {"true", "1"}:
            continue
        if pick(row, "IsDirectory").casefold() in {"true", "1"}:
            continue
        is_ads = pick(row, "IsAds").casefold() in {"true", "1"}
        name = pick(row, "FileName")
        parent = pick(row, "ParentPath")
        full = _full_path(parent, name)
        if not full:
            continue
        low = full.lower()
        ext = "." + name.rsplit(".", 1)[-1].lower() if "." in name else ""
        is_exec = ext in EXEC_EXTS
        if not is_ads and not is_exec and not (path_is_user_writable(low) and ext in ARCHIVE_EXTS):
            continue
        # ADS is a first-class artifact: a stream can carry a payload or a
        # path-traversal name while the visible parent file looks harmless.
        if is_ads:
            base_path, stream = full.rsplit(":", 1) if ":" in full[2:] else (full, name)
            base_display, base_key, _ = normalize_path(base_path)
            stream = stream.strip("\\") or name
            stream_ext = "." + stream.rsplit(".", 1)[-1].lower() if "." in stream else ""
            interesting_ext = {".lnk", ".pdf", ".doc", ".docx", ".xls", ".xlsx",
                               ".dll", ".exe", ".ps1", ".js", ".hta", ".vbs",
                               ".rar", ".zip", ".7z", ".txt"}
            if (stream.casefold() in {"wofcompresseddata", "$data"} or stream.startswith("$")
                    or base_display.casefold().startswith("c:\\$")
                    or ads_events >= 300
                    or not (path_is_user_writable(base_display)
                            or stream_ext in interesting_ext
                            or any(x in base_display.casefold() for x in
                                   ("\\startup\\", "\\start menu\\", "\\temp\\", "\\downloads\\",
                                    "\\desktop\\", "\\programdata\\")))):
                skipped += 1
                continue
            ads_display = f"{base_display}:{stream}"
            ads_key = f"{base_key}|ads:{stream.casefold()}"
            ads_id = builder.graph.add_node(
                "File", ads_key, f"{basename(base_display)}:{stream}", host=host,
                props={"path": ads_display, "base_path": base_display, "stream": stream,
                       "ads": stream, "mft_entry": pick(row, "EntryNumber"),
                       "size": pick(row, "FileSize"), "source_file": source_rel,
                       "is_ads": True, "parent_path": pick(row, "ParentPath")},
                timestamp=pick(row, "Created0x10", "LastModified0x10"),
                risk=25,
            )
            base_id, _ = builder.ensure_file(base_path, host,
                                                pick(row, "Created0x10", "LastModified0x10"),
                                                props={"path_known": True})
            if base_id:
                builder.graph.add_edge(base_id, ads_id, "HAS_ADS",
                                       timestamp=pick(row, "Created0x10", "LastModified0x10"),
                                       evidence={"artifact": "MFT", "source": source_rel,
                                                 "details": f"ADS {stream} in {base_display}"[:320]})
            ads_low = ads_display.casefold()
            if any(x in ads_low for x in ("\\startup\\", "\\start menu\\", "\\temp\\", "..\\", ".._..")) \
                    or stream.casefold().endswith((".dll", ".lnk", ".ps1", ".exe")):
                builder.graph.add_finding(
                    "mft_ads_payload", "high", "Подозрительный NTFS ADS-поток",
                    f"В {base_display} обнаружен поток {stream}. ADS может скрывать "
                    "исполняемый файл, ярлык или полезную нагрузку.",
                    node_ids=[ads_id, base_id],
                    timestamp=to_iso(pick(row, "Created0x10", "LastModified0x10")),
                    evidence={"artifact": "MFT (ADS)", "source": source_rel,
                              "details": f"{base_display}:{stream}"},
                    mitre=["T1564.004"],
                    recommendation="Извлечь поток отдельно, посчитать хеш и проверить, кто создал его (USN/$J).",
                )
            builder.add_artifact_record(
                artifact="MFT (ADS)", action="ADS", title=f"ADS: {stream}",
                timestamp=to_iso(pick(row, "Created0x10", "LastModified0x10")),
                host=host, user=infer_user_from_path(base_path),
                path=ads_display, name=stream, source=source_rel,
                evidence=f"Поток {stream} у {base_display}",
                summary=f"{base_display} → {stream}",
                node_ids=[ads_id, base_id],
                attrs={"base_path": base_display, "stream": stream,
                       "size": pick(row, "FileSize"), "MFT entry": pick(row, "EntryNumber"),
                       "Created": pick(row, "Created0x10"),
                       "Modified": pick(row, "LastModified0x10"),
                       "Zone.Identifier": pick(row, "ZoneIdContents")},
            )
            ads_events += 1
            events += 1
            continue
        display, key, known = normalize_path(full)
        if not display:
            continue
        enrich = existing.get(host_scope(host, key))
        if enrich:
            node = builder.graph.nodes[enrich]
            node["props"].update({
                "mft_entry": pick(row, "EntryNumber"),
                "size": pick(row, "FileSize"),
                "created": pick(row, "Created0x10", "Created0x30"),
                "modified": pick(row, "LastModified0x10", "LastModified0x30"),
                "record_changed": pick(row, "LastRecordChange0x10"),
                "accessed": pick(row, "LastAccess0x10"),
                "zone_id": pick(row, "ZoneIdContents") or None,
                "ads": pick(row, "HasAds"),
                "source_file": source_rel,
            })
            add_record(enrich, display, name, row)
            enriched += 1
            continue
        # Only add new file nodes where they add investigation value.
        if not path_is_user_writable(display):
            skipped += 1
            continue
        if not (is_exec or ext in ARCHIVE_EXTS):
            continue
        if added >= max_added:
            skipped += 1
            continue
        node_id = builder.graph.add_node(
            "Binary" if is_exec else "File",
            host_scope(host, key),
            name,
            host=host,
            props={
                "path": display,
                "file_name": name,
                "extension": ext,
                "size": pick(row, "FileSize"),
                "mft_entry": pick(row, "EntryNumber"),
                "created": pick(row, "Created0x10", "Created0x30"),
                "modified": pick(row, "LastModified0x10", "LastModified0x30"),
                "record_changed": pick(row, "LastRecordChange0x10"),
                "accessed": pick(row, "LastAccess0x10"),
                "zone_id": pick(row, "ZoneIdContents") or None,
                "ads": pick(row, "HasAds"),
                "source_file": source_rel,
                "present": True,
            },
            timestamp=pick(row, "Created0x10", "LastModified0x10"),
            risk=15,
        )
        existing[host_scope(host, key)] = node_id
        if host_id:
            builder.graph.add_edge(
                host_id, node_id, "HAS_FILE",
                timestamp=pick(row, "Created0x10", "LastModified0x10"),
                evidence={"artifact": "MFT", "source": source_rel,
                          "details": f"MFT entry {pick(row, 'EntryNumber')} · {display}"[:320]},
            )
        add_record(node_id, display, name, row)
        added += 1
        events += 1
    if ads_events:
        builder.graph.artifact_stat("MFT (ADS)", rows=rows, events=ads_events, files=1)
    builder.graph.artifact_stat("MFT", rows=rows, events=events, files=1,
                                enriched=enriched, added=added, skipped=skipped,
                                ads=ads_events)
    return {"rows": rows, "events": events, "enriched": enriched,
            "added": added, "ads": ads_events}
