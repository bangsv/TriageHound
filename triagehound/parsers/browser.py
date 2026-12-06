from __future__ import annotations

import sqlite3
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Optional
from urllib.parse import urlsplit

from ..builder import Builder, Observation
from ..graph import infer_user_from_path
from ..util import clean_value, to_iso

EPOCH_1601 = datetime(1601, 1, 1, tzinfo=timezone.utc)
EPOCH_1970 = datetime(1970, 1, 1, tzinfo=timezone.utc)


def _chrome_time(value: Any) -> Optional[str]:
    try:
        n = int(value or 0)
    except (TypeError, ValueError):
        return None
    if n <= 0:
        return None
    try:
        return to_iso(EPOCH_1601 + timedelta(microseconds=n))
    except (OverflowError, ValueError):
        return None


def _unix_time(value: Any) -> Optional[str]:
    try:
        n = int(value or 0)
    except (TypeError, ValueError):
        return None
    if n <= 0:
        return None
    # Firefox uses microseconds since Unix epoch in moz_places.
    if n > 10**14:
        n = n / 1_000_000
    try:
        return to_iso(EPOCH_1970 + timedelta(seconds=n))
    except (OverflowError, ValueError):
        return None


def _domain(url: str) -> str:
    try:
        host = urlsplit(url).hostname or ""
    except ValueError:
        return ""
    return host.lower()


def _connect(path: Path) -> sqlite3.Connection:
    uri = f"file:{path.as_posix()}?mode=ro&immutable=1"
    conn = sqlite3.connect(uri, uri=True, timeout=2)
    conn.row_factory = sqlite3.Row
    return conn


def parse_browser(path: Path, builder: Builder, *, host_hint: str = "",
                  source_rel: str = "", limit: int = 2500) -> dict[str, Any]:
    name = path.name.lower()
    user = infer_user_from_path(str(path)) or ""
    rows = events = 0
    try:
        conn = _connect(path)
    except sqlite3.Error as exc:
        builder.graph.warnings.append(f"Браузерная БД {source_rel} не открыта: {exc}")
        return {"rows": 0, "events": 0}
    try:
        tables = {r[0].lower() for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        if "places.sqlite" in name or "moz_places" in tables:
            rows, events = _firefox(conn, builder, host_hint, source_rel, user, limit)
            artifact = "Browser (Firefox)"
        elif "urls" in tables:
            rows, events = _chromium(conn, builder, host_hint, source_rel, user, limit)
            artifact = "Browser (Chromium)"
        else:
            artifact = "Browser"
    finally:
        conn.close()
    builder.graph.artifact_stat(artifact, rows=rows, files=1)
    return {"rows": rows, "events": events, "artifact": artifact}


def _chromium(conn: sqlite3.Connection, builder: Builder, host: str, source: str,
              user: str, limit: int) -> tuple[int, int]:
    rows = events = 0
    try:
        cursor = conn.execute(
            "SELECT url, title, visit_count, last_visit_time FROM urls "
            "WHERE url LIKE 'http%' ORDER BY last_visit_time DESC LIMIT ?", (limit,)
        )
    except sqlite3.Error:
        return 0, 0
    for item in cursor:
        rows += 1
        url = clean_value(item["url"])
        domain = _domain(url)
        if not domain:
            continue
        obs = Observation(
            "Browser (Chromium)", "VISITED",
            timestamp=_chrome_time(item["last_visit_time"]),
            host=host, user=user, remote=domain, path2=url,
            name=clean_value(item["title"]), source_file=source,
            evidence=f"{domain} · visits={item['visit_count']}",
            attrs={"url": url, "visit_count": item["visit_count"]},
        )
        builder.observe(obs)
        events += 1
    # Download records.
    if "downloads" in {r[0].lower() for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}:
        try:
            for item in conn.execute(
                "SELECT target_path, tab_url, total_bytes, start_time FROM downloads "
                "ORDER BY start_time DESC LIMIT 800"
            ):
                target = clean_value(item["target_path"])
                if not target:
                    continue
                rows += 1
                obs = Observation(
                    "Browser (Chromium)", "DOWNLOADED",
                    timestamp=_chrome_time(item["start_time"]),
                    host=host, user=user, path=target,
                    remote=_domain(clean_value(item["tab_url"])), source_file=source,
                    evidence=f"Скачивание · {item['total_bytes']} байт",
                    attrs={"source_url": item["tab_url"], "size": item["total_bytes"]},
                )
                builder.observe(obs)
                events += 1
        except sqlite3.Error:
            pass
    return rows, events


def _firefox(conn: sqlite3.Connection, builder: Builder, host: str, source: str,
             user: str, limit: int) -> tuple[int, int]:
    rows = events = 0
    try:
        cursor = conn.execute(
            "SELECT url, title, visit_count, last_visit_date FROM moz_places "
            "WHERE url LIKE 'http%' ORDER BY last_visit_date DESC LIMIT ?", (limit,)
        )
    except sqlite3.Error:
        return 0, 0
    for item in cursor:
        rows += 1
        url = clean_value(item["url"])
        domain = _domain(url)
        if not domain:
            continue
        obs = Observation(
            "Browser (Firefox)", "VISITED",
            timestamp=_unix_time(item["last_visit_date"]),
            host=host, user=user, remote=domain, path2=url,
            name=clean_value(item["title"]), source_file=source,
            evidence=f"{domain} · visits={item['visit_count']}",
            attrs={"url": url, "visit_count": item["visit_count"]},
        )
        builder.observe(obs)
        events += 1
    return rows, events

