from __future__ import annotations

from typing import Any, Optional

from ..builder import Builder, Observation
from ..graph import basename
from ..util import clean_value, open_csv, pick


def _build_name_index(builder: Builder, host: str) -> dict[str, dict[str, Any]]:
    index: dict[str, dict[str, Any]] = {}
    for node in builder.graph.nodes.values():
        if node["kind"] != "Binary":
            continue
        if host and node.get("host") and node["host"].casefold() != host.casefold():
            continue
        path = node["props"].get("path") or ""
        name = basename(path).casefold()
        if name:
            index.setdefault(name, node)
    return index


def _handle_srum_rows(path, builder: Builder, host: str, source_rel: str, artifact: str,
                      max_rows: Optional[int], network: bool = False) -> dict[str, Any]:
    rows = events = 0
    index = _build_name_index(builder, host)
    for row in open_csv(path, limit=max_rows):
        rows += 1
        exe = pick(row, "ExeInfo", "ExeInfoDescription")
        if not exe:
            continue
        user = pick(row, "UserName") or pick(row, "SidType") or pick(row, "Sid")
        if not user or "unknown" in user.lower() or user.lower().endswith("$"):
            continue
        name = basename(exe.replace("/", "\\")).casefold()
        node = index.get(name)
        if not node:
            stem = name[:-4] if name.endswith(".exe") else name
            node = index.get(stem + ".exe") or index.get(stem)
        target_path = exe if ("\\" in exe or "/" in exe) else (node["props"].get("path") if node else "")
        bytes_sent = pick(row, "BytesSent", "ForegroundBytesWritten")
        bytes_recv = pick(row, "BytesReceived", "ForegroundBytesRead")
        if not target_path:
            # SRUM often stores a package/app identity instead of a path. Keep
            # the row as a first-class artifact record rather than dropping it.
            h_id = builder.ensure_host(host, pick(row, "Timestamp"))
            u_id = builder.ensure_user(user, host, pick(row, "Timestamp"))
            builder.add_artifact_record(
                artifact=artifact, action="SRUM_USAGE",
                title=f"SRUM: {exe}", timestamp=pick(row, "Timestamp"),
                host=host, user=user, source=source_rel,
                evidence=f"{exe} · {pick(row, 'ProfileName') or ''} sent={bytes_sent or '0'} recv={bytes_recv or '0'}",
                summary=f"{exe} · sent={bytes_sent or '0'} · recv={bytes_recv or '0'}",
                node_ids=[h_id, u_id], attrs={
                    "exe": exe, "app_id": pick(row, "AppId"), "user_sid": pick(row, "Sid"),
                    "sid_type": pick(row, "SidType"), "bytes_sent": bytes_sent,
                    "bytes_received": bytes_recv, "profile": pick(row, "ProfileName"),
                    "interface": pick(row, "InterfaceType"),
                },
            )
            events += 1
            continue
        obs = Observation(
            artifact, "EXECUTED",
            timestamp=pick(row, "Timestamp"),
            host=host, user=user, path=target_path, source_file=source_rel,
            evidence=f"SRUM · sent={bytes_sent or '0'} recv={bytes_recv or '0'}",
            attrs={"bytes_sent": bytes_sent, "bytes_received": bytes_recv,
                   "app_id": pick(row, "AppId"), "srum": True},
        )
        builder.observe(obs)
        events += 1
    builder.graph.artifact_stat(artifact, rows=rows, files=1)
    return {"rows": rows, "events": events}


def parse_srum_network_usages(path, builder: Builder, *, host_hint: str = "", source_rel: str = "",
                              max_rows: Optional[int] = None) -> dict[str, Any]:
    return _handle_srum_rows(path, builder, host_hint, source_rel, "SRUM (NetworkUsages)", max_rows, True)


def parse_srum_app_resource(path, builder: Builder, *, host_hint: str = "", source_rel: str = "",
                            max_rows: Optional[int] = None) -> dict[str, Any]:
    return _handle_srum_rows(path, builder, host_hint, source_rel, "SRUM (AppResource)", max_rows)


def parse_srum_timeline(path, builder: Builder, *, host_hint: str = "", source_rel: str = "",
                        max_rows: Optional[int] = None) -> dict[str, Any]:
    return _handle_srum_rows(path, builder, host_hint, source_rel, "SRUM (AppTimeline)", max_rows)

