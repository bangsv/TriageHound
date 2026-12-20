from __future__ import annotations

import json
import re
from collections import defaultdict
from typing import Any, Callable, Iterable
from urllib.parse import urlsplit

from .util import now_iso

"""Build the IOC / unique-artifact summary from finalised case data.

The browser-side summary used to scan every record with broad regexes. That
worked for a demo but regularly promoted dotted file versions to IP addresses,
filenames to domains and arbitrary hex fragments to hashes. This module keeps
the same public shape as the old client index while making the provenance and
confidence explicit:

* structured fields (remote/address/URL attributes and network graph nodes)
  are trusted;
* free text is accepted only in a network/command context;
* URLs always contribute their hostname as a domain;
* IP scope (public/private/loopback/reserved) is computed server-side.
"""

IOC_SECTIONS = (
    "ips", "domains", "urls", "hashes", "users", "hosts", "services",
    "containers", "ports", "tasks", "artifacts", "executables",
)
IOC_REVISION = 2

IPV4_RE = re.compile(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.])")
URL_RE = re.compile(r"https?://[^\s\"'<>\\]+", re.IGNORECASE)
DOMAIN_RE = re.compile(
    r"(?<![a-z0-9_-])(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+"
    r"(?:[a-z]{2,24}|xn--[a-z0-9-]{2,59})(?![a-z0-9_-])",
    re.IGNORECASE,
)
HASH_RE = re.compile(r"(?<![0-9a-z])(?:[0-9a-f]{64}|[0-9a-f]{40}|[0-9a-f]{32})(?![0-9a-z])", re.IGNORECASE)
HASH_LENGTH = {32: "MD5", 40: "SHA1", 64: "SHA256"}

NETWORK_KEYS = re.compile(
    r"(?:^|_)(?:ip|ipv4|ipaddress|ip_address|remote|remote_ip|source_ip|dest_ip|"
    r"destination_ip|client_ip|server_ip|src|dst|address|host|hostname|domain|"
    r"sni|dns|server|client|peer|endpoint|url|uri|referrer|referer|origin|website|site)(?:$|_)",
    re.IGNORECASE,
)
IP_KEYS = re.compile(
    r"(?:^|_)(?:ip|ipv4|ipaddress|ip_address|remote_ip|source_ip|dest_ip|"
    r"destination_ip|client_ip|server_ip|src_ip|dst_ip|remotehost|host_ip|address)(?:$|_)",
    re.IGNORECASE,
)
DOMAIN_KEYS = re.compile(
    r"(?:^|_)(?:domain|host|hostname|sni|dns|query_name|referrer|referer|origin|"
    r"servername|targetservername|workstationname|server|site|remote|remotehost)(?:$|_)",
    re.IGNORECASE,
)
NETWORK_CONTEXT = re.compile(
    r"(?:https?://|(?<![a-z0-9])(?:domain|hostname|host|remote|source|destination|"
    r"src|dst|ip(?:v4)?|address|client|server|from|to|connect(?:ed|ion)?|ping|ssh|"
    r"telnet|rdp|smb|curl|wget|invoke-webrequest|downloadstring|nslookup|resolve|"
    r"dig|beacon|c2|callback|referer|referrer|origin|visited?|query)(?![a-z0-9]))",
    re.IGNORECASE,
)
VERSION_CONTEXT = re.compile(
    r"(?:file\s*version|product\s*version|version|ver\.|build|setup|installer|"
    r"edgeupdate|winrar|copilot|mozilla/\d|chrome/\d|\.exe\b|\.dll\b|\.sys\b|"
    r"\.js\b|\.json\b|\.msi\b|\.cab\b|\.manifest\b)",
    re.IGNORECASE,
)
BLOCKED_TLDS = {
    "exe", "dll", "sys", "ps1", "psm1", "psd1", "lnk", "bin", "dat", "log",
    "txt", "json", "xml", "csv", "html", "htm", "js", "ts", "py", "java",
    "class", "jar", "msi", "msix", "cab", "zip", "rar", "7z", "gz", "tar",
    "iso", "img", "vhd", "vhdx", "doc", "docx", "xls", "xlsx", "ppt", "pptx",
    "pdf", "png", "jpg", "jpeg", "gif", "bmp", "svg", "ico", "manifest",
    "config", "mui", "cat", "mum", "inf", "tmp", "bak", "old", "reg", "hiv",
    "evtx", "pcap", "raw", "db", "sqlite", "lock", "ini", "md", "yml", "yaml",
    "toml", "vbs", "vbe", "wsf", "wsh", "hta", "scr", "cpl", "ocx",
    "drv", "pf", "lnk2",
}
PRIVATE_NETS = (
    (0x0A000000, 0xFF000000, "private"),
    (0xAC100000, 0xFFF00000, "private"),
    (0xC0A80000, 0xFFFF0000, "private"),
    (0x7F000000, 0xFF000000, "loopback"),
    (0xA9FE0000, 0xFFFF0000, "link-local"),
    (0x64400000, 0xFFC00000, "carrier-grade-nat"),
    (0x00000000, 0xFF000000, "reserved"),
    (0xC0000200, 0xFFFFFF00, "documentation"),
    (0xC6336400, 0xFFFFFF00, "documentation"),
    (0xCB007100, 0xFFFFFF00, "documentation"),
    (0xE0000000, 0xF0000000, "multicast"),
    (0xF0000000, 0xF0000000, "reserved"),
)


def _ipv4_int(value: str) -> int | None:
    parts = value.split(".")
    if len(parts) != 4:
        return None
    nums = []
    for part in parts:
        if not part.isdigit() or len(part) > 3:
            return None
        n = int(part)
        if n < 0 or n > 255:
            return None
        nums.append(n)
    return (nums[0] << 24) | (nums[1] << 16) | (nums[2] << 8) | nums[3]


def ip_scope(value: str) -> str:
    n = _ipv4_int(value)
    if n is None:
        return ""
    for base, mask, label in PRIVATE_NETS:
        if n & mask == base:
            return label
    return "public"


def _valid_domain(value: str) -> bool:
    value = value.strip().strip(".").lower()
    if not value or len(value) > 253 or "." not in value:
        return False
    labels = value.split(".")
    if any(not label or len(label) > 63 or label.startswith("-") or label.endswith("-")
           for label in labels):
        return False
    tld = labels[-1]
    if tld in BLOCKED_TLDS or not (re.fullmatch(r"[a-z]{2,24}", tld) or tld.startswith("xn--")):
        return False
    if all(label.isdigit() for label in labels):
        return False
    return True


def _clean_url(value: str) -> str:
    value = str(value or "").strip().strip("<>\"'")
    return URL_RE.sub(lambda m: m.group(0), value).rstrip(".,;:!?)]}") if URL_RE.search(value) else ""


def _url_host(url: str) -> str:
    try:
        host = urlsplit(url).hostname or ""
    except ValueError:
        return ""
    return host.lower().rstrip(".")


def _domain_candidate(value: Any) -> str:
    text = str(value or "").strip().strip("\"'<>[]()").replace("\\", "/")
    if not text:
        return ""
    if "://" in text:
        url = _clean_url(text)
        if url:
            host = _url_host(url)
            return host if _valid_domain(host) else ""
    text = text.split("/", 1)[0]
    if text.count(":") == 1:
        host, port = text.rsplit(":", 1)
        if port.isdigit():
            text = host
    text = text.lstrip("*.").lower().rstrip(".")
    return text if _valid_domain(text) else ""


def _urls_in(text: str) -> Iterable[str]:
    for match in URL_RE.finditer(text or ""):
        url = _clean_url(match.group(0))
        if url:
            yield url


def _hash_ok(value: str) -> bool:
    value = value.lower()
    if len(value) not in HASH_LENGTH or len(set(value)) <= 2:
        return False
    return not (set(value) <= {"0"} or set(value) <= {"f"})


def _free_ip_ok(text: str, start: int, end: int, ip: str) -> bool:
    if ip in {"0.0.0.0", "255.255.255.255"}:
        return False
    before = text[max(0, start - 80):start].lower()
    after = text[end:end + 24]
    around = text[max(0, start - 80):min(len(text), end + 80)].lower()
    # A version/PE-resource number in a path or "version 1.2.3.4" context is
    # not an indicator. An explicit URL always wins.
    has_url = "://" in before[-16:] or "://" in around
    has_net = bool(NETWORK_CONTEXT.search(before[-70:]))
    has_cidr = bool(re.match(r"^/\d{1,2}\b", after))
    has_port = bool(re.match(r"^:\d{1,5}\b", after))
    if not (has_url or has_net or has_cidr or has_port):
        return False
    if not has_url and VERSION_CONTEXT.search(before[-80:] + " " + after):
        return False
    if not has_url and re.search(r"[\\/][^\s\\/]*$", before[-80:]):
        # path segment (e.g. C:\Program Files\App\1.2.3.4)
        return False
    return True


def _free_domain_ok(text: str, start: int, end: int) -> bool:
    before = text[max(0, start - 90):start].lower()
    around = text[max(0, start - 90):min(len(text), end + 60)].lower()
    if before.endswith(("\\", "/")) and not before.endswith("//"):
        return False
    if not NETWORK_CONTEXT.search(before[-80:]):
        return False
    if VERSION_CONTEXT.search(around) and "://" not in before[-20:]:
        # "setup.example.com" is still a domain, but a filename token such as
        # Microsoft.NET in a path is not. Requiring a network keyword already
        # removes most path cases; this is a second guard for .NET-like names.
        if re.search(r"(?:microsoft|framework|runtime|dotnet)\.net\b", around):
            return False
    return True


def _hosts_for(entry: dict[str, Any]) -> list[str]:
    hosts = {str(h).strip() for h in entry.get("_hosts", []) if str(h).strip()}
    if entry.get("host") and not entry.get("_hosts"):
        hosts.add(str(entry["host"]).strip())
    return sorted(hosts)


def _finish_entry(entry: dict[str, Any]) -> dict[str, Any]:
    hosts = _hosts_for(entry)
    entry.pop("_hosts", None)
    entry["hosts"] = hosts
    entry["host"] = ", ".join(hosts[:3]) + (f" +{len(hosts) - 3}" if len(hosts) > 3 else "")
    record_ids = sorted(set(entry.get("recordIds") or []))
    entry["recordIds"] = record_ids
    if record_ids:
        entry["records"] = len(record_ids)
    entry.setdefault("records", 0)
    if entry.get("category") == "ips":
        entry["scope"] = ip_scope(str(entry.get("value") or ""))
    return entry


def _merge(entries: list[dict[str, Any]], key_fn: Callable[[dict[str, Any]], str]) -> list[dict[str, Any]]:
    merged: dict[str, dict[str, Any]] = {}
    for source in entries:
        key = key_fn(source)
        old = merged.get(key)
        if old is None:
            item = dict(source)
            item["recordIds"] = list(item.get("recordIds") or [])
            item["_hosts"] = list(item.get("_hosts") or
                                  ([item["host"]] if item.get("host") and not item.get("hosts") else []))
            if item.get("hosts") and not item.get("_hosts"):
                item["_hosts"] = list(item["hosts"])
            item["links"] = list(item.get("links") or [])
            merged[key] = item
            continue
        ids = set(old.get("recordIds") or []) | set(source.get("recordIds") or [])
        old["recordIds"] = sorted(ids)
        old["records"] = len(ids) if ids else max(int(old.get("records") or 0), int(source.get("records") or 0))
        old["risk"] = max(int(old.get("risk") or 0), int(source.get("risk") or 0))
        old["findings"] = max(int(old.get("findings") or 0), int(source.get("findings") or 0))
        old["linkCount"] = max(int(old.get("linkCount") or 0), int(source.get("linkCount") or 0))
        for host in [*(source.get("_hosts") or []), *(source.get("hosts") or []),
                     source.get("host") if source.get("host") and not source.get("hosts") else ""]:
            if host and host not in old["_hosts"]:
                old["_hosts"].append(host)
        for link in source.get("links") or []:
            if link and link not in old["links"]:
                old["links"].append(link)
        if source.get("first") and (not old.get("first") or source["first"] < old["first"]):
            old["first"] = source["first"]
        if source.get("last") and (not old.get("last") or source["last"] > old["last"]):
            old["last"] = source["last"]
        if not old.get("node") and source.get("node"):
            old["node"] = source["node"]
            old["key"] = source.get("key") or old.get("key")
        if old.get("confidence") != "high" and source.get("confidence") == "high":
            old["confidence"] = "high"
        if not old.get("context") and source.get("context"):
            old["context"] = source["context"]
        if not old.get("algorithm") and source.get("algorithm"):
            old["algorithm"] = source["algorithm"]
    return [_finish_entry(item) for item in merged.values()]


def _section_data() -> dict[str, list[dict[str, Any]]]:
    return {key: [] for key in IOC_SECTIONS}


def build_ioc_index(data: dict[str, Any]) -> dict[str, list[dict[str, Any]]]:
    nodes = data.get("nodes") or []
    records = data.get("records") or []
    artifacts = data.get("artifacts") or []
    node_by_id = {n.get("id"): n for n in nodes if n.get("id")}
    records_by_node: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for record in records:
        for nid in record.get("node_ids") or []:
            records_by_node[nid].append(record)
    adjacency: dict[str, list[str]] = defaultdict(list)
    for edge in data.get("edges") or []:
        src, dst = edge.get("source"), edge.get("target")
        if src and dst:
            adjacency[src].append(dst)
            adjacency[dst].append(src)

    def node_entry(node: dict[str, Any], category: str, value: str) -> dict[str, Any]:
        records_for_node = records_by_node.get(node.get("id"), [])
        times = sorted(r.get("timestamp") for r in records_for_node if r.get("timestamp"))
        host_set = {r.get("host") for r in records_for_node if r.get("host")}
        if node.get("host"):
            host_set.add(node["host"])
        links = []
        for other_id in adjacency.get(node.get("id"), []):
            other = node_by_id.get(other_id)
            if other and other.get("id") != node.get("id") and other.get("label") not in links:
                links.append(other.get("label"))
        return {
            "key": node.get("id"), "node": node, "category": category,
            "value": value or node.get("label") or "",
            "label": node.get("label") or value or "",
            "risk": int(node.get("risk") or 0),
            "records": len(records_for_node),
            "recordIds": [r.get("id") for r in records_for_node if r.get("id")],
            "first": times[0] if times else "",
            "last": times[-1] if times else "",
            "hosts": sorted(host_set),
            "links": [str(x) for x in links if x][:8],
            "linkCount": len(links),
            "findings": len(node.get("finding_ids") or []),
            "confidence": "high",
        }

    result = _section_data()
    for node in nodes:
        kind = node.get("kind")
        props = node.get("props") or {}
        label = str(node.get("label") or "")
        if kind == "Network":
            value = str(props.get("value") or label)
            net_type = str(props.get("network_type") or "").lower()
            port = str(props.get("port") or "")
            if _ipv4_int(value) is not None:
                if value not in {"0.0.0.0", "255.255.255.255"}:
                    result["ips"].append(node_entry(node, "ips", value))
            if net_type == "url" or re.match(r"^https?://", value, re.I):
                result["urls"].append(node_entry(node, "urls", value))
                host = _url_host(value)
                if host and _valid_domain(host):
                    result["domains"].append(node_entry(node, "domains", host))
            elif value and not port and _valid_domain(value):
                result["domains"].append(node_entry(node, "domains", value.lower()))
            elif value and _valid_domain(value) and _ipv4_int(value) is None:
                # ensure_network stores a URL's bare hostname in props.value
                # and keeps the full URL on the original record.
                if net_type in {"domain", "hostname"} or "." in value:
                    result["domains"].append(node_entry(node, "domains", value.lower()))
            if port:
                endpoint = label if label.startswith(":") else (f"{value}:{port}" if value and ":" not in value else label)
                result["ports"].append(node_entry(node, "ports", endpoint))
        elif kind == "Hash":
            result["hashes"].append(node_entry(node, "hashes", str(props.get("value") or label)))
        elif kind == "User":
            result["users"].append(node_entry(node, "users", label))
        elif kind == "Host":
            result["hosts"].append(node_entry(node, "hosts", label))
        elif kind == "Service":
            result["services"].append(node_entry(node, "services", str(props.get("service_name") or label)))
        elif kind == "Container":
            result["containers"].append(node_entry(node, "containers", label))
        elif kind == "Task":
            result["tasks"].append(node_entry(node, "tasks", label))
        elif kind in {"Binary", "Script"}:
            result["executables"].append(node_entry(node, "executables", str(props.get("path") or label)))

    extras: dict[str, dict[str, dict[str, Any]]] = {
        "ips": {}, "domains": {}, "urls": {}, "hashes": {},
    }

    def add_extra(category: str, key: str, value: str, record: dict[str, Any],
                  *, confidence: str, algorithm: str = "") -> None:
        bucket = extras[category].get(key)
        if bucket is None:
            bucket = {
                "key": key, "node": None, "category": category, "value": value,
                "label": value, "risk": 0, "records": 0, "recordIds": [],
                "first": "", "last": "", "_hosts": [], "links": [], "linkCount": 0,
                "findings": 0, "confidence": confidence, "context": "", "algorithm": algorithm,
            }
            extras[category][key] = bucket
        record_id = record.get("id")
        if record_id and record_id not in bucket["recordIds"]:
            bucket["recordIds"].append(record_id)
        bucket["records"] = len(bucket["recordIds"])
        bucket["risk"] = max(int(bucket["risk"]), int(record.get("risk") or 0))
        bucket["findings"] = max(int(bucket["findings"]), len(record.get("finding_ids") or []))
        if confidence == "high":
            bucket["confidence"] = "high"
        host = record.get("host")
        if host and host not in bucket["_hosts"]:
            bucket["_hosts"].append(host)
        ts = record.get("timestamp") or ""
        if ts and (not bucket["first"] or ts < bucket["first"]):
            bucket["first"] = ts
        if ts and (not bucket["last"] or ts > bucket["last"]):
            bucket["last"] = ts
        artifact = record.get("artifact")
        if artifact and artifact not in bucket["links"] and len(bucket["links"]) < 8:
            bucket["links"].append(artifact)
        if not bucket["context"]:
            context = " · ".join(str(x) for x in (
                record.get("title"), record.get("remote"), record.get("cmdline"), record.get("path"),
            ) if x)
            if context:
                bucket["context"] = context[:260]

    text_fields = ("title", "summary", "evidence", "cmdline", "path", "path2", "name", "process", "remote")
    for record in records:
        fields = [str(record.get(k) or "") for k in text_fields]
        attrs = record.get("attrs") if isinstance(record.get("attrs"), dict) else {}
        attrs_text = json.dumps(attrs, ensure_ascii=False)
        text = " ".join([*fields, attrs_text])
        url_spans = [(m.start(), m.end()) for m in URL_RE.finditer(text)]

        # URLs and their hostnames. Any URL-shaped token is explicit enough.
        for source_text in [*fields, attrs_text]:
            for url in _urls_in(source_text):
                add_extra("urls", url.lower(), url, record, confidence="high")
                host = _url_host(url)
                if host and _ipv4_int(host) is not None:
                    add_extra("ips", host, host, record, confidence="high")
                elif host and _valid_domain(host):
                    add_extra("domains", host, host, record, confidence="high")

        # Structured network fields.
        remote = str(record.get("remote") or "").strip()
        if remote:
            for ip in IPV4_RE.findall(remote):
                if _ipv4_int(ip) is not None and ip not in {"0.0.0.0", "255.255.255.255"}:
                    add_extra("ips", ip, ip, record, confidence="high")
            domain = _domain_candidate(remote)
            if domain:
                add_extra("domains", domain, domain, record, confidence="high")
        def walk_structured(value: Any, key_hint: str = "") -> None:
            """Extract structured network fields at any nesting depth.

            EvtxECmd puts IpAddress/SourceIp/TargetServerName inside
            attrs.event_data, while UAC/Docker puts source_ip/ip in nested
            objects. Looking only at top-level attribute names silently
            dropped exactly those addresses from the Summary.
            """
            if isinstance(value, dict):
                for nested_key, nested_value in value.items():
                    walk_structured(nested_value, str(nested_key))
                return
            if isinstance(value, list):
                for item in value:
                    walk_structured(item, key_hint)
                return
            if not isinstance(value, str) or not value.strip():
                return
            low_key = key_hint.casefold()
            if IP_KEYS.search(low_key):
                for ip in IPV4_RE.findall(value):
                    if _ipv4_int(ip) is not None and ip not in {"0.0.0.0", "255.255.255.255"}:
                        add_extra("ips", ip, ip, record, confidence="high")
            if DOMAIN_KEYS.search(low_key) and "://" not in value:
                domain = _domain_candidate(value)
                if domain:
                    add_extra("domains", domain, domain, record, confidence="high")

        walk_structured(attrs)

        # Free-text IPs: require network context and reject version/path numbers.
        for match in IPV4_RE.finditer(text):
            ip = match.group(0)
            if _ipv4_int(ip) is None:
                continue
            if _free_ip_ok(text, match.start(), match.end(), ip):
                add_extra("ips", ip, ip, record, confidence="medium")

        # Free-text domains: only in a network/command context and never inside
        # a path fragment.
        for match in DOMAIN_RE.finditer(text):
            domain = match.group(0).lower().rstrip(".")
            if not _valid_domain(domain):
                continue
            if _free_domain_ok(text, match.start(), match.end()):
                add_extra("domains", domain, domain, record, confidence="medium")

        # Structured hash attributes.
        for attr_key, attr_value in attrs.items():
            if not isinstance(attr_value, str):
                continue
            key_low = str(attr_key).lower()
            if key_low in {"sha1", "sha256", "md5", "imphash", "hash"}:
                value = attr_value.strip().lower()
                if _hash_ok(value):
                    algorithm = {"sha1": "SHA1", "sha256": "SHA256", "md5": "MD5",
                                 "imphash": "IMPHASH", "hash": HASH_LENGTH.get(len(value), "HASH")}[key_low]
                    add_extra("hashes", f"{algorithm}|{value}", value, record, confidence="high", algorithm=algorithm)
            if key_low in {"hashes", "hash_values"}:
                for alg, value in re.findall(
                        r"(SHA1|SHA256|SHA-1|SHA-256|MD5|IMPHASH)\s*[=:]\s*([0-9a-fA-F]{32,64})",
                        attr_value, re.IGNORECASE):
                    value = value.lower()
                    if _hash_ok(value):
                        alg = alg.upper().replace("-", "")
                        add_extra("hashes", f"{alg}|{value}", value, record, confidence="high", algorithm=alg)

        # Free-text hashes. Length determines the algorithm. Standalone hex
        # tokens inside URLs (Bing cvid, base64 query parameters), GUID-like
        # folder names and bare build IDs are not treated as file hashes; we
        # require an explicit hash label immediately before the token.
        for match in HASH_RE.finditer(text):
            value = match.group(0).lower()
            if not _hash_ok(value):
                continue
            if any(start <= match.start() < end for start, end in url_spans):
                continue
            prefix = text[max(0, match.start() - 70):match.start()]
            if not re.search(r"(?:sha-?1|sha-?256|md5|imphash|hash(?:es)?)\b[^\n]{0,24}$", prefix, re.IGNORECASE):
                continue
            algorithm = HASH_LENGTH[len(value)]
            add_extra("hashes", f"{algorithm}|{value}", value, record, confidence="medium", algorithm=algorithm)

    # Merge graph-node entries with record-derived entries. Node data wins for
    # key/node fields, while records, hosts and links are unioned.
    for category in ("ips", "domains", "urls", "hashes"):
        result[category].extend(extras[category].values())
    result["ips"] = _merge(result["ips"], lambda e: str(e.get("value") or ""))
    result["domains"] = _merge(result["domains"], lambda e: str(e.get("value") or "").lower())
    result["urls"] = _merge(result["urls"], lambda e: str(e.get("value") or "").lower())
    result["hashes"] = _merge(result["hashes"], lambda e: str(e.get("value") or "").lower())
    result["users"] = _merge(result["users"], lambda e: f"{e.get('host', '')}|{e.get('value', '')}".casefold())
    result["hosts"] = _merge(result["hosts"], lambda e: str(e.get("value") or "").casefold())
    result["services"] = _merge(result["services"], lambda e: f"{e.get('host', '')}|{e.get('value', '')}".casefold())
    result["containers"] = _merge(result["containers"], lambda e: str(e.get("value") or "").casefold())
    result["ports"] = _merge(result["ports"], lambda e: f"{e.get('host', '')}|{e.get('value', '')}".casefold())
    result["tasks"] = _merge(result["tasks"], lambda e: f"{e.get('host', '')}|{e.get('value', '')}".casefold())
    result["executables"] = _merge(result["executables"], lambda e: str(e.get("value") or "").casefold())

    # Artifact inventory is not an IOC list, but belongs in the same Summary.
    record_counts: dict[str, int] = defaultdict(int)
    for record in records:
        artifact = str(record.get("artifact") or "")
        record_counts[artifact] += 1
    for artifact in artifacts:
        name = str(artifact.get("name") or "")
        count = record_counts.get(name, 0)
        if not count:
            count = sum(n for key, n in record_counts.items()
                        if key == name or key.startswith(name + " (") or
                        (name == "Registry (RECmd)" and key.startswith("Registry (")))
        result["artifacts"].append({
            "key": f"artifact|{name}", "node": None, "category": "artifacts",
            "value": name, "label": name, "records": count,
            "rows": int(artifact.get("rows") or 0), "events": int(artifact.get("events") or 0),
            "files": int(artifact.get("files") or 0), "risk": 0,
            "first": "", "last": "", "hosts": [], "host": "", "links": [],
            "linkCount": 0, "findings": 0, "confidence": "high",
        })

    for section in ("ips", "domains", "urls", "hashes", "users", "hosts", "services",
                    "containers", "ports", "tasks", "artifacts", "executables"):
        result[section].sort(key=lambda e: (
            -int(e.get("risk") or 0) if section != "artifacts" else 0,
            -int(e.get("findings") or 0) if section != "artifacts" else 0,
            -int(e.get("records") or 0),
            str(e.get("value") or ""),
        ))
    result["executables"] = result["executables"][:1500]
    return result


def ioc_counts(data: dict[str, Any]) -> dict[str, int]:
    result = data.get("iocs") if isinstance(data.get("iocs"), dict) else {}
    counts: dict[str, int] = {}
    for section in IOC_SECTIONS:
        counts[section] = len(result.get(section) or [])
    counts["public_ips"] = sum(
        1 for e in result.get("ips") or []
        if e.get("scope") == "public"
    )
    return counts


def ensure_ioc_index(data: dict[str, Any]) -> bool:
    """Rebuild a stale/missing Summary index without rewriting the case.

    Version 1.5.0 stored an index that only inspected top-level attributes and
    therefore could silently omit IP addresses inside EvtxECmd event_data.
    Serving a previously scanned case upgrades its IOC view in memory, so the
    Summary is correct even before the analyst chooses to rescan for the new
    heuristics.
    """
    meta = data.get("ioc_meta") if isinstance(data.get("ioc_meta"), dict) else {}
    if isinstance(data.get("iocs"), dict) and int(meta.get("revision") or 0) >= IOC_REVISION:
        return False
    data["iocs"] = build_ioc_index(data)
    data["ioc_meta"] = {"revision": IOC_REVISION, "generated_at": now_iso()}
    return True
