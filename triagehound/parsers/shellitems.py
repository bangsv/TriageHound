from __future__ import annotations

import re
from typing import Any, Optional

from ..builder import Builder, Observation
from ..graph import infer_user_from_path
from ..util import clean_value, open_csv, pick


def _drive_path(value: str) -> str:
    text = clean_value(value)
    m = re.search(r"([A-Za-z]:\\[^\r\n\t\"]+)", text)
    if m:
        return m.group(1).strip()
    return ""


def _target(row: dict[str, str]) -> str:
    # TargetIDAbsolutePath is often the only reliable target for LNK files
    # whose LocalPath is empty (for example malicious shortcuts created by an
    # archive extractor); check it before falling back to generic columns.
    for col in ("TargetPath", "TargetIDAbsolutePath", "LocalPath", "FullPath",
                "AbsolutePath", "Path", "Target", "TargetPathParsed"):
        value = _drive_path(pick(row, col))
        if value:
            return value
    # ShellBags often use a desktop-relative path such as
    # "Desktop\\My Computer" rather than a drive path.
    for col in ("AbsolutePath", "Value", "BagPath"):
        value = clean_value(pick(row, col))
        if value and value not in {"-", "My Computer"}:
            return value
    return ""


def parse_shellitems(path, builder: Builder, *, artifact: str, host_hint: str = "",
                     source_rel: str = "", max_rows: Optional[int] = 60_000) -> dict[str, Any]:
    rows = events = 0
    for row in open_csv(path, limit=max_rows):
        rows += 1
        target = _target(row)
        if not target:
            # Keep the shortcut itself visible even when all target blocks are
            # missing; the filename/Arguments are still evidence.
            target = _drive_path(pick(row, "SourceFile", "LnkName"))
        if not target:
            continue
        user = pick(row, "Username", "User", "Owner")
        if not user:
            user = infer_user_from_path(pick(row, "SourceFile", "LnkName", "Path")) or infer_user_from_path(target)
        timestamp = pick(row, "LastModified", "TargetModified", "Accessed", "LastAccess",
                         "LastWriteTime", "LastInteracted", "SourceModified",
                         "CreationTime", "LastWriteTimestamp")
        obs = Observation(
            artifact, "OPENED",
            timestamp=timestamp, host=host_hint, user=user,
            path=target, source_file=source_rel,
            evidence=f"{artifact} · {pick(row, 'AppId', 'Arguments', 'Description')}".strip(" ·"),
            attrs={"arguments": pick(row, "Arguments"),
                   "working_dir": pick(row, "WorkingDirectory"),
                   "app_id": pick(row, "AppId"),
                   "target": target,
                   "source": pick(row, "SourceFile", "LnkName")},
        )
        builder.observe(obs)
        events += 1
    builder.graph.artifact_stat(artifact, rows=rows, files=1)
    return {"rows": rows, "events": events}

