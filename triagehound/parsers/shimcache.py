from __future__ import annotations

from typing import Any, Optional

from ..builder import Builder, Observation
from ..util import clean_value, open_csv, pick


def _path(row: dict[str, str]) -> str:
    return pick(row, "Path", "FullPath", "FileName", "Entry", "Value")


def parse_shimcache(path, builder: Builder, *, host_hint: str = "", source_rel: str = "",
                    max_rows: Optional[int] = None) -> dict[str, Any]:
    rows = events = 0
    for row in open_csv(path, limit=max_rows):
        rows += 1
        target = _path(row)
        if not target:
            continue
        executed_raw = pick(row, "Executed", "WasExecuted", "ExecutionFlag")
        executed = executed_raw.casefold() in {"true", "1", "yes", "executed"}
        last = pick(row, "LastModified", "LastUpdate", "LastModifiedTimestamp", "Timestamp")
        obs = Observation(
            "ShimCache", "EXECUTED" if executed else "PRESENT",
            timestamp=last,
            host=host_hint,
            path=target,
            source_file=source_rel,
            evidence=f"AppCompatCacheParser · Executed={executed_raw or 'unknown'}",
            attrs={"executed_flag": executed_raw,
                   "file_size": pick(row, "FileSize", "Size"),
                   "entry": pick(row, "EntryNumber", "Entry")},
        )
        builder.observe(obs)
        events += 1
    builder.graph.artifact_stat("ShimCache / AppCompatCache", rows=rows, files=1)
    return {"rows": rows, "events": events}

