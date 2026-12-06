from __future__ import annotations

from typing import Any, Optional

from ..builder import Builder, Observation
from ..util import clean_value, open_csv, pick


def parse_prefetch(path, builder: Builder, *, host_hint: str = "", source_rel: str = "",
                   max_rows: Optional[int] = None) -> dict[str, Any]:
    rows = 0
    events = 0
    seen: set[str] = set()
    for row in open_csv(path, limit=max_rows):
        rows += 1
        exe = pick(row, "ExecutableName")
        full = pick(row, "FullPath")
        if not full:
            full = exe
        if not full:
            continue
        key = full.casefold() + "|" + pick(row, "LastRun")
        if key in seen:
            continue
        seen.add(key)
        previous = [pick(row, f"PreviousRun{i}") for i in range(6)]
        obs = Observation(
            "Prefetch", "EXECUTED",
            timestamp=pick(row, "LastRun"),
            host=host_hint,
            path=full,
            source_file=source_rel,
            evidence=f"PECmd · RunCount={pick(row, 'RunCount')}",
            attrs={
                "run_count": pick(row, "RunCount"),
                "last_run": pick(row, "LastRun"),
                "previous_runs": [x for x in previous if x],
                "hash": pick(row, "Hash"),
                "size": pick(row, "Size"),
                "version": pick(row, "Version"),
                "volume": pick(row, "Volume0Serial"),
                "volume_name": pick(row, "Volume0Name"),
                "directories": len([x for x in pick(row, "Directories").split(",") if x.strip()]),
                "files_loaded": len([x for x in pick(row, "FilesLoaded").split(",") if x.strip()]),
            },
        )
        builder.observe(obs)
        events += 1
    builder.graph.artifact_stat("Prefetch", rows=rows, files=1)
    return {"rows": rows, "events": events}

