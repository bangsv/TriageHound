from __future__ import annotations

import re
from typing import Any, Optional

from ..builder import Builder, Observation
from ..graph import host_scope, normalize_path, path_is_user_writable
from ..util import clean_value, open_csv, pick


def _inventory_record(builder: Builder, artifact: str, row: dict, *, source_rel: str = "",
                      host_hint: str = "", row_no: int = 0) -> None:
    """Keep unselected Amcache rows inspectable instead of dropping them.

    The USB/file/driver filters intentionally focus graph findings, but the
    artifact table should still explain all rows counted in its header.
    """
    path = pick(row, "FullPath", "KeyName", "DriverName", "ModelName", "FriendlyName", "Model")
    title = f"{artifact}: {path or pick(row, 'FriendlyName') or 'запись'}"
    builder.add_artifact_record(
        id=f"record:amcache:{artifact}:{source_rel}:{row_no}",
        artifact=artifact, action="INVENTORY", title=title,
        host=host_hint, path=path, name=pick(row, "FriendlyName", "ModelName", "KeyName"),
        source=source_rel, evidence="Amcache: строка не прошла фильтр графа, сохранена как инвентарь",
        attrs={k: v for k, v in row.items() if v not in (None, "", [])},
    )


def _is_noise_path(path: str) -> bool:
    low = path.lower()
    return any(marker in low for marker in (
        "\\windows\\winsxs\\", "\\windows\\servicing\\", "\\windows\\assembly\\",
        "\\windows\\system32\\driverstore\\", "\\program files\\windowsapps\\",
        "\\windows\\system32\\catroot", "\\windows\\inf\\",
    ))


def _should_add_file(path: str, publisher: str, builder: Builder, host: str) -> bool:
    if path_is_user_writable(path):
        return True
    if not publisher:
        return True
    display, key, _ = normalize_path(path)
    if display and builder.graph.has_node_key("Binary", host_scope(host, key)):
        return True
    low = display.lower()
    return any(x in low for x in ("\\temp\\", "\\downloads\\", "\\public\\", "\\programdata\\"))


def parse_amcache_files(path, builder: Builder, *, host_hint: str = "", source_rel: str = "",
                        max_rows: Optional[int] = None) -> dict[str, Any]:
    rows = events = 0
    for row in open_csv(path, limit=max_rows):
        rows += 1
        full = pick(row, "FullPath")
        if not full or _is_noise_path(full):
            _inventory_record(builder, "Amcache", row, source_rel=source_rel, host_hint=host_hint, row_no=rows)
            continue
        if pick(row, "IsOsComponent").casefold() == "true":
            _inventory_record(builder, "Amcache", row, source_rel=source_rel, host_hint=host_hint, row_no=rows)
            continue
        publisher = pick(row, "Publisher")
        if not _should_add_file(full, publisher, builder, host_hint):
            _inventory_record(builder, "Amcache", row, source_rel=source_rel, host_hint=host_hint, row_no=rows)
            continue
        obs = Observation(
            "Amcache", "PRESENT",
            timestamp=pick(row, "FileKeyLastWriteTimestamp", "LinkDate"),
            host=host_hint,
            path=full,
            source_file=source_rel,
            evidence=f"Amcache · {pick(row, 'ProductName')} {pick(row, 'Version')}".strip(),
            attrs={
                "sha1": pick(row, "SHA1"),
                "sha256": pick(row, "Sha256", "SHA256"),
                "publisher": publisher,
                "product": pick(row, "ProductName", "Product"),
                "version": pick(row, "Version", "BinFileVersion"),
                "size": pick(row, "Size"),
                "last_write": pick(row, "FileKeyLastWriteTimestamp"),
                "link_date": pick(row, "LinkDate"),
                "description": pick(row, "Description"),
                "binary_type": pick(row, "BinaryType"),
            },
        )
        builder.observe(obs)
        events += 1
    builder.graph.artifact_stat("Amcache", rows=rows, files=1)
    if rows > events:
        builder.graph.artifact_stat("Amcache", events=rows - events)
    return {"rows": rows, "events": events}


def parse_amcache_devices(path, builder: Builder, *, host_hint: str = "", source_rel: str = "",
                          max_rows: Optional[int] = None) -> dict[str, Any]:
    rows = events = 0
    for row in open_csv(path, limit=max_rows):
        rows += 1
        text = " ".join([
            pick(row, "Enumerator"), pick(row, "Compid"), pick(row, "HWID"),
            pick(row, "Service"), pick(row, "Class"), pick(row, "Model"),
            pick(row, "BusReportedDescription"),
        ]).lower()
        class_low = pick(row, "Class").lower()
        service_low = pick(row, "Service").lower()
        # Only removable-storage-like devices. Host controllers, root hubs and
        # input devices are normal motherboard inventory, not incident evidence.
        storage = (
            class_low in {"diskdrive", "wpd", "portable", "volume", "usbstor"}
            or "usbstor" in text
            or service_low in {"usbstor", "disk", "wpd"}
            or "wpd" in text
        )
        if not storage:
            _inventory_record(builder, "Amcache (PnP)", row, source_rel=source_rel, host_hint=host_hint, row_no=rows)
            continue
        name = (pick(row, "Model") or pick(row, "BusReportedDescription")
                or pick(row, "Description") or pick(row, "Compid") or "USB device")
        if name.lower() in {"usb device", "unknown", "disk drive", "volume"}:
            _inventory_record(builder, "Amcache (PnP)", row, source_rel=source_rel, host_hint=host_hint, row_no=rows)
            continue
        if any(x in name.lower() for x in ("root hub", "host controller", "composite device",
                                           "input device", "pointing device", "usb hub")):
            _inventory_record(builder, "Amcache (PnP)", row, source_rel=source_rel, host_hint=host_hint, row_no=rows)
            continue
        vid = pid = serial = ""
        m = re.search(r"vid_([0-9a-f]{4}).*?pid_([0-9a-f]{4})", text)
        if m:
            vid, pid = m.group(1).upper(), m.group(2).upper()
        parent = pick(row, "ParentId")
        if "\\" in parent:
            parts = [p for p in parent.split("\\") if p]
            if parts:
                serial = parts[-1]
        obs = Observation(
            "Amcache (PnP)", "USB",
            timestamp=pick(row, "InstallDate", "FirstInstallDate", "KeyLastWriteTimestamp"),
            host=host_hint, name=name, source_file=source_rel,
            evidence=f"Amcache PnP · {pick(row, 'Class')}",
            attrs={"vid": vid, "pid": pid, "serial": serial,
                   "friendly_name": name,
                   "driver": pick(row, "DriverName"),
                   "class": pick(row, "Class")},
        )
        builder.observe(obs)
        events += 1
    builder.graph.artifact_stat("Amcache (PnP)", rows=rows, files=1)
    if rows > events:
        builder.graph.artifact_stat("Amcache (PnP)", events=rows - events)
    return {"rows": rows, "events": events}


def parse_amcache_containers(path, builder: Builder, *, host_hint: str = "", source_rel: str = "",
                             max_rows: Optional[int] = None) -> dict[str, Any]:
    rows = events = 0
    for row in open_csv(path, limit=max_rows):
        rows += 1
        category = (pick(row, "PrimaryCategory") + " " + pick(row, "Categories")).lower()
        name = pick(row, "FriendlyName") or pick(row, "ModelName")
        if not name:
            _inventory_record(builder, "Amcache (Container)", row, source_rel=source_rel, host_hint=host_hint, row_no=rows)
            continue
        if not any(x in category for x in ("usb", "wpd", "portable", "smartphone", "media player", "storage")):
            _inventory_record(builder, "Amcache (Container)", row, source_rel=source_rel, host_hint=host_hint, row_no=rows)
            continue
        if any(x in name.lower() for x in ("vmware", "virtual", "monitor", "display", "computer",
                                           "root hub", "host controller", "usb hub")):
            _inventory_record(builder, "Amcache (Container)", row, source_rel=source_rel, host_hint=host_hint, row_no=rows)
            continue
        if name.lower() in {"disk drive", "volume", "usb device"}:
            _inventory_record(builder, "Amcache (Container)", row, source_rel=source_rel, host_hint=host_hint, row_no=rows)
            continue
        obs = Observation(
            "Amcache (Container)", "USB",
            timestamp=pick(row, "KeyLastWriteTimestamp"),
            host=host_hint, name=name, source_file=source_rel,
            evidence=f"Amcache container · {pick(row, 'PrimaryCategory')}",
            attrs={"manufacturer": pick(row, "Manufacturer"),
                   "model": pick(row, "ModelName"),
                   "category": pick(row, "PrimaryCategory")},
        )
        builder.observe(obs)
        events += 1
    builder.graph.artifact_stat("Amcache (Container)", rows=rows, files=1)
    if rows > events:
        builder.graph.artifact_stat("Amcache (Container)", events=rows - events)
    return {"rows": rows, "events": events}


def parse_amcache_drivers(path, builder: Builder, *, host_hint: str = "", source_rel: str = "",
                          max_rows: Optional[int] = None) -> dict[str, Any]:
    rows = events = 0
    for row in open_csv(path, limit=max_rows):
        rows += 1
        image = pick(row, "KeyName", "DriverName")
        if not image:
            _inventory_record(builder, "Amcache (Driver)", row, source_rel=source_rel, host_hint=host_hint, row_no=rows)
            continue
        if pick(row, "DriverInBox").casefold() == "true":
            _inventory_record(builder, "Amcache (Driver)", row, source_rel=source_rel, host_hint=host_hint, row_no=rows)
            continue
        if "microsoft" in pick(row, "DriverCompany").lower():
            _inventory_record(builder, "Amcache (Driver)", row, source_rel=source_rel, host_hint=host_hint, row_no=rows)
            continue
        obs = Observation(
            "Amcache (Driver)", "PRESENT",
            timestamp=pick(row, "KeyLastWriteTimestamp", "DriverLastWriteTime"),
            host=host_hint, path=image, source_file=source_rel,
            evidence=f"Amcache driver · {pick(row, 'DriverCompany')}",
            attrs={"publisher": pick(row, "DriverCompany"),
                   "version": pick(row, "DriverVersion"),
                   "signed": pick(row, "DriverSigned"),
                   "service": pick(row, "Service")},
        )
        builder.observe(obs)
        events += 1
    builder.graph.artifact_stat("Amcache (Driver)", rows=rows, files=1)
    if rows > events:
        builder.graph.artifact_stat("Amcache (Driver)", events=rows - events)
    return {"rows": rows, "events": events}

