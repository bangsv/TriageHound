from __future__ import annotations

import csv
import hashlib
import ipaddress
import json
import os
import re
import tempfile
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Iterable, Iterator, Optional

UTC = timezone.utc

# ---------------------------------------------------------------------------
# Time helpers
# ---------------------------------------------------------------------------

_TS_FORMATS = (
    "%Y-%m-%d %H:%M:%S.%f",
    "%Y-%m-%d %H:%M:%S",
    "%Y-%m-%dT%H:%M:%S.%f",
    "%Y-%m-%dT%H:%M:%S",
    "%Y-%m-%dT%H:%M:%S.%fZ",
    "%Y-%m-%dT%H:%M:%SZ",
    "%m/%d/%Y %H:%M:%S.%f %z",
    "%m/%d/%Y %H:%M:%S %z",
    "%m/%d/%Y %H:%M:%S",
    "%m/%d/%Y %H:%M",
    "%d.%m.%Y %H:%M:%S",
    "%d.%m.%Y %H:%M",
)


def parse_timestamp(value: Any) -> Optional[datetime]:
    """Best-effort parser for timestamps found in DFIR CSV exports.

    Naive values are treated as UTC, which is how EvtxECmd/PECmd report them.
    """
    if value is None:
        return None
    if isinstance(value, datetime):
        return value if value.tzinfo else value.replace(tzinfo=UTC)
    text = str(value).strip().strip('"')
    if not text or text.lower() in {"-", "n/a", "none", "null", "0"}:
        return None
    # .NET sometimes uses 7 fractional digits; Python supports 6.
    text = re.sub(r"(\d{2}:\d{2}:\d{2}\.\d{6})\d+", r"\1", text)
    text = text.replace("Z", "+00:00") if text.endswith("Z") else text
    try:
        dt = datetime.fromisoformat(text)
        return dt if dt.tzinfo else dt.replace(tzinfo=UTC)
    except ValueError:
        pass
    for fmt in _TS_FORMATS:
        try:
            dt = datetime.strptime(text, fmt)
            return dt if dt.tzinfo else dt.replace(tzinfo=UTC)
        except ValueError:
            continue
    # Last resort: drop timezone name / extra suffix.
    m = re.match(r"(\d{4}-\d{2}-\d{2}[ T]\d{2}:\d{2}:\d{2})", text)
    if m:
        try:
            return datetime.strptime(m.group(1).replace("T", " "), "%Y-%m-%d %H:%M:%S").replace(tzinfo=UTC)
        except ValueError:
            return None
    return None


def to_iso(value: Any) -> Optional[str]:
    dt = parse_timestamp(value)
    if not dt:
        return None
    return dt.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def now_iso() -> str:
    return datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def human_time(iso: Optional[str], with_seconds: bool = True) -> str:
    if not iso:
        return "—"
    try:
        dt = datetime.fromisoformat(iso.replace("Z", "+00:00"))
        return dt.strftime("%Y-%m-%d %H:%M:%S" if with_seconds else "%Y-%m-%d %H:%M")
    except ValueError:
        return iso


# ---------------------------------------------------------------------------
# Filesystem / CSV
# ---------------------------------------------------------------------------

def open_csv(path: Path, limit: Optional[int] = None) -> Iterator[dict[str, str]]:
    """Yield CSV rows, robust to BOM, NULs and malformed rows."""
    with open(path, "r", encoding="utf-8-sig", errors="replace", newline="") as fh:
        reader = csv.DictReader(fh)
        if not reader.fieldnames:
            return
        # Strip BOM/spaces in column names, drop empty trailing columns.
        reader.fieldnames = [str(x).lstrip("\ufeff").strip() for x in reader.fieldnames]
        for i, row in enumerate(reader):
            if limit is not None and i >= limit:
                break
            if not row:
                continue
            clean: dict[str, str] = {}
            for k, v in row.items():
                if k is None:
                    continue
                if isinstance(v, list):
                    v = ",".join(str(x) for x in v)
                clean[str(k).strip()] = (v or "").strip() if isinstance(v, str) else ("" if v is None else str(v))
            yield clean


def peek_csv_header(path: Path) -> list[str]:
    try:
        with open(path, "r", encoding="utf-8-sig", errors="replace", newline="") as fh:
            reader = csv.reader(fh)
            return [x.strip().lstrip("\ufeff") for x in next(reader, [])]
    except (OSError, UnicodeError, csv.Error):
        return []


def write_json(path: Path, data: Any, pretty: bool = False) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix=path.name + ".", suffix=".tmp", dir=str(path.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as fh:
            if pretty:
                json.dump(data, fh, ensure_ascii=False, indent=2)
            else:
                json.dump(data, fh, ensure_ascii=False, separators=(",", ":"))
        os.replace(tmp, path)
    finally:
        if os.path.exists(tmp):
            try:
                os.unlink(tmp)
            except OSError:
                pass


def read_json(path: Path) -> Any:
    with open(path, "r", encoding="utf-8") as fh:
        return json.load(fh)


def stable_id(prefix: str, key: str, length: int = 14) -> str:
    digest = hashlib.sha1(key.casefold().encode("utf-8", "replace")).hexdigest()
    return f"{prefix}:{digest[:length]}"


def sha1_text(text: str) -> str:
    return hashlib.sha1(text.encode("utf-8", "replace")).hexdigest()


def human_size(num: Any) -> str:
    try:
        n = float(num)
    except (TypeError, ValueError):
        return "—"
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if abs(n) < 1024 or unit == "TB":
            return f"{n:.0f} {unit}" if unit == "B" else f"{n:.1f} {unit}"
        n /= 1024
    return "—"


def safe_int(value: Any, default: int = 0) -> int:
    try:
        return int(float(str(value).strip()))
    except (TypeError, ValueError):
        return default


def clean_value(value: Any) -> str:
    if value is None:
        return ""
    if isinstance(value, (dict, list)):
        return json.dumps(value, ensure_ascii=False)
    text = str(value).strip()
    return "" if text in {"-", "N/A", "n/a", "None", "null", "NULL"} else text


def first_value(row: dict[str, str], *names: str) -> str:
    lower = {k.casefold(): v for k, v in row.items()}
    for name in names:
        value = row.get(name)
        if value:
            return value
        value = lower.get(name.casefold())
        if value:
            return value
    return ""


def pick(row: dict[str, str], *names: str) -> str:
    return clean_value(first_value(row, *names))


# ---------------------------------------------------------------------------
# Network helpers
# ---------------------------------------------------------------------------

_IP_RE = re.compile(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.])")
_URL_RE = re.compile(r"https?://[^\s\"'<>)]{4,}", re.IGNORECASE)
_DOMAIN_RE = re.compile(r"\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?:[a-z]{2,24})\b", re.IGNORECASE)


def is_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value.strip("[]"))
        return True
    except ValueError:
        return False


def is_public_ip(value: str) -> bool:
    try:
        ip = ipaddress.ip_address(value.strip("[]"))
    except ValueError:
        return False
    return not (ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_multicast
                or ip.is_reserved or ip.is_unspecified)


def extract_ips(text: str) -> list[str]:
    result: list[str] = []
    for match in _IP_RE.findall(text or ""):
        try:
            ipaddress.ip_address(match)
        except ValueError:
            continue
        if match not in result:
            result.append(match)
    return result


def extract_urls(text: str) -> list[str]:
    return list(dict.fromkeys(_URL_RE.findall(text or "")))


def extract_domains(text: str) -> list[str]:
    result: list[str] = []
    for match in _DOMAIN_RE.findall(text or ""):
        low = match.lower()
        if low.endswith((".exe", ".dll", ".sys", ".ps1", ".txt", ".log", ".json", ".xml",
                          ".csv", ".html", ".htm", ".js", ".css", ".jpg", ".png", ".zip")):
            continue
        if low not in result:
            result.append(low)
    return result


def rot13(text: str) -> str:
    import codecs
    return codecs.decode(text, "rot_13")


# ---------------------------------------------------------------------------
# Russian pluralisation used by CLI/UI text
# ---------------------------------------------------------------------------

def plural_ru(n: int, one: str, few: str, many: str) -> str:
    n = abs(n)
    if n % 10 == 1 and n % 100 != 11:
        return one
    if 2 <= n % 10 <= 4 and not 12 <= n % 100 <= 14:
        return few
    return many


def elapsed_text(seconds: float) -> str:
    if seconds < 60:
        return f"{seconds:.1f} с"
    return f"{seconds / 60:.1f} мин"


def truncate(text: str, limit: int = 240) -> str:
    text = re.sub(r"\s+", " ", (text or "").strip())
    return text if len(text) <= limit else text[: limit - 1] + "…"


def sanitize_filename(name: str) -> str:
    name = re.sub(r'[<>:"/\\|?*\x00-\x1f]', "_", name).strip(" .")
    return name[:80] or "case"


def split_command_line(cmdline: str) -> tuple[Optional[str], str]:
    """Return (executable path, arguments) from a Windows command line."""
    text = (cmdline or "").strip()
    if not text:
        return None, ""
    if text.startswith('"'):
        end = text.find('"', 1)
        if end > 0:
            return text[1:end], text[end + 1:].strip()
    m = re.match(r"(.+?\.(?:exe|com|bat|cmd|ps1|vbs|js|msi|scr|dll|sys))(?:\s+|$)", text, re.IGNORECASE)
    if m:
        return m.group(1).strip('"'), text[m.end():].strip()
    parts = text.split(None, 1)
    return parts[0].strip('"'), parts[1] if len(parts) > 1 else ""


def day_key(iso: Optional[str]) -> str:
    return (iso or "")[:10]
