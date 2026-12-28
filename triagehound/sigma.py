from __future__ import annotations

"""A small, dependency-free Sigma evaluator for the EVTX records we parse.

The rule corpus is the open-source SigmaHQ Windows rule set, converted to JSON
by ``tools/build_sigma_rules.py`` (see triagehound/rules/sigma_windows.json).
The evaluator intentionally supports the Sigma subset used by that corpus:
field modifiers, wildcard strings, list selections, the common condition
operators (and/or/not, parentheses, 1 of ..., all of ...) and the usual
Windows Event Log field names. It is not a full sigma-cli replacement, but it
is deterministic, offline and fast enough for triage-sized event logs.
"""

import base64
import fnmatch
import ipaddress
import json
import re
from pathlib import Path
from typing import Any, Iterable

RULES_PATH = Path(__file__).parent / "rules" / "sigma_windows.json"
RULES_LINUX_PATH = Path(__file__).parent / "rules" / "sigma_linux.json"
MODIFIER_RE = re.compile(r"^([^|]+)(.*)$")

# Fields commonly present in EvtxECmd/Windows event records. Values are
# aliases (in priority order) that are copied into the Sigma event namespace.
FIELD_ALIASES: dict[str, tuple[str, ...]] = {
    "Image": ("Image", "NewProcessName", "ProcessName", "ImagePath", "Executable"),
    "CommandLine": ("CommandLine", "CommandLineArguments", "process_command_line"),
    "ParentImage": ("ParentImage", "ParentProcessName"),
    "ParentCommandLine": ("ParentCommandLine",),
    "User": ("User", "TargetUserName", "SubjectUserName", "AccountName"),
    "TargetUserName": ("TargetUserName", "User"),
    "SubjectUserName": ("SubjectUserName", "User"),
    "TargetImage": ("TargetImage", "TargetProcessName"),
    "ImageLoaded": ("ImageLoaded", "Image", "LoadedImage"),
    "TargetFilename": ("TargetFilename", "ObjectName", "FileName"),
    "TargetObject": ("TargetObject", "ObjectName", "RegistryKey"),
    "Details": ("Details", "NewValue", "NewData"),
    "Hashes": ("Hashes", "Hash"),
    "DestinationIp": ("DestinationIp", "IpAddress", "RemoteAddress", "peer"),
    "SourceIp": ("SourceIp", "IpAddress", "ClientAddress", "ip", "source_ip", "client_ip"),
    "DestinationPort": ("DestinationPort", "Port", "port", "remote_port"),
    "SourcePort": ("SourcePort", "source_port"),
    "Message": ("Message", "message"),
    "LogonType": ("LogonType", "LogonTypeName"),
    "ScriptBlockText": ("ScriptBlockText", "CommandLine", "Script"),
    "ScriptBlockId": ("ScriptBlockId",),
    "Path": ("Path", "ScriptPath", "TargetFilename"),
    "Provider_Name": ("Provider_Name", "ProviderName"),
    "ServiceName": ("ServiceName", "Service"),
    "TaskName": ("TaskName",),
    "OriginalFileName": ("OriginalFileName",),
    "Description": ("Description",),
    "Product": ("Product",),
    "Company": ("Company",),
    "Signed": ("Signed",),
    "SignatureStatus": ("SignatureStatus", "Signature"),
}

FILE_EVENT_IDS = {"11", "23", "26"}
REGISTRY_EVENT_IDS = {"12", "13", "14", "4657"}
PROCESS_CREATE_EVENT_IDS = {"1", "4688"}
PS_EVENT_IDS = {"4104", "4103", "400", "600"}


def _norm_key(key: Any) -> str:
    return str(key or "").strip().lower()


def _as_list(value: Any) -> list[Any]:
    if isinstance(value, (list, tuple, set)):
        return list(value)
    return [value]


def _values(event: dict[str, list[Any]], field: str) -> list[Any]:
    return event.get(_norm_key(field), [])


def _wildcard_match(text: str, pattern: Any) -> bool:
    if pattern is None:
        return not text
    if isinstance(pattern, bool):
        return str(text).lower() == str(pattern).lower()
    if isinstance(pattern, (int, float)):
        pattern = str(pattern)
    text = str(text)
    pattern = str(pattern)
    # Sigma wildcards are case-insensitive on Windows event fields.
    return fnmatch.fnmatchcase(text.casefold(), pattern.casefold())


def _replace_windash(value: str) -> list[str]:
    variants = {value}
    for dash in ("–", "—", "−"):
        variants.add(value.replace("-", dash))
    variants.add(value.replace("-", "/"))
    variants.add(value.replace("/", "-"))
    return list(variants)


def _base64_variants(value: str) -> list[str]:
    raw = value.encode("utf-8", errors="ignore")
    encoded = base64.b64encode(raw).decode("ascii")
    out = {encoded, encoded.rstrip("=")}
    # Sigma's base64offset modifier matches the value at any of three
    # alignment offsets inside a larger base64 string.
    for prefix in (b"", b" ", b"  "):
        token = base64.b64encode(prefix + raw).decode("ascii")
        out.add(token[2:] if prefix else token)
        out.add(token[3:] if prefix else token)
    return [x for x in out if x]


def _field_match(event: dict[str, list[Any]], field: str, expected: Any, modifiers: list[str]) -> bool:
    values = _values(event, field)
    mods = {m.lower() for m in modifiers if m}
    all_mod = "all" in mods
    exists_mod = "exists" in mods
    fieldref = "fieldref" in mods
    if exists_mod:
        want = bool(expected) if not isinstance(expected, str) else expected.lower() not in ("false", "0")
        return bool(values) == want
    if fieldref:
        refs = [str(v) for v in _as_list(expected)]
        return any(str(v) in [str(x) for x in _values(event, refs[0])] for v in values) if refs else False
    expected_values = _as_list(expected)
    if not values:
        # Sigma "Field: null" and empty-string filters mean the field is
        # absent on the event. Treating absent as a non-match makes negative
        # conditions like "not 1 of filter_*" fire on every event without
        # that field (the classic "Execution Of Non-Existing File" false
        # positive).
        return any(exp is None or exp == "" for exp in expected_values)
    results: list[bool] = []
    for ev in values:
        text = "" if ev is None else str(ev)
        for exp in expected_values:
            if "re" in mods:
                try:
                    ok = re.search(str(exp), text, re.IGNORECASE) is not None
                except re.error:
                    ok = False
            elif "cidr" in mods:
                try:
                    ok = ipaddress.ip_address(text).version == 4 and ipaddress.ip_address(text) in ipaddress.ip_network(str(exp), strict=False)
                except (ValueError, TypeError):
                    ok = False
            elif "base64offset" in mods or "base64" in mods:
                candidates = _base64_variants(str(exp)) if "base64offset" in mods else [base64.b64encode(str(exp).encode()).decode().rstrip("=")]
                ok = any(c and c.casefold() in text.casefold() for c in candidates)
            elif "windash" in mods:
                ok = any(_wildcard_match(text, v) for v in _replace_windash(str(exp)))
            elif "contains" in mods:
                ok = str(exp).casefold() in text.casefold()
            elif "startswith" in mods:
                ok = text.casefold().startswith(str(exp).casefold())
            elif "endswith" in mods:
                ok = text.casefold().endswith(str(exp).casefold())
            elif "lt" in mods or "lte" in mods or "gt" in mods or "gte" in mods:
                try:
                    a, b = float(text), float(str(exp))
                    ok = (a < b if "lt" in mods else a <= b if "lte" in mods else a > b if "gt" in mods else a >= b)
                except ValueError:
                    ok = False
            else:
                ok = _wildcard_match(text, exp)
            results.append(ok)
    if all_mod:
        return all(results) if results else False
    return any(results)


def _selection_matches(event: dict[str, list[Any]], selection: Any) -> bool:
    if isinstance(selection, dict):
        for raw_field, expected in selection.items():
            field = str(raw_field)
            mods: list[str] = []
            if "|" in field:
                field, mods = field.split("|", 1)[0], field.split("|", 1)[1].split("|")
            if not _field_match(event, field, expected, mods):
                return False
        return True
    if isinstance(selection, list):
        return any(_selection_matches(event, item) for item in selection)
    # Rare shorthand: selection: value (treated as a command-line keyword).
    return _field_match(event, "CommandLine", selection, [])


def _tokenize_condition(condition: str) -> list[str]:
    return re.findall(r"\(|\)|[A-Za-z0-9_.*\-]+", condition or "")


class SigmaRule:
    def __init__(self, data: dict[str, Any]):
        self.data = data
        self.id = str(data.get("id") or "")
        self.title = str(data.get("title") or "")
        self.level = str(data.get("level") or "medium").lower()
        self.tags = list(data.get("tags") or [])
        self.logsource = data.get("logsource") or {}
        self.category = str(self.logsource.get("category") or "").lower()
        self.service = str(self.logsource.get("service") or "").lower()
        self.product = str(self.logsource.get("product") or "").lower()
        self.detection = data.get("detection") or {}
        self.condition = str(self.detection.get("condition") or "")
        self.selections = {k: v for k, v in self.detection.items() if k != "condition"}
        self.description = str(data.get("description") or "")
        self.source = str(data.get("source") or "")
        self._tokens = _tokenize_condition(self.condition)

    def matches(self, event: dict[str, list[Any]]) -> bool:
        if not self.selections or not self._tokens:
            return False
        tokens = self._tokens
        pos = 0

        def current() -> str:
            return tokens[pos] if pos < len(tokens) else ""

        def take() -> str:
            nonlocal pos
            tok = current()
            pos += 1
            return tok

        def match_names(pattern: str) -> list[str]:
            if pattern == "them":
                return list(self.selections)
            return [k for k in self.selections if fnmatch.fnmatchcase(k, pattern)]

        def parse_primary() -> bool:
            nonlocal pos
            tok = current()
            if not tok:
                return False
            if tok == "(":
                take()
                value = parse_or()
                if current() == ")":
                    take()
                return value
            if tok == "not":
                take()
                return not parse_primary()
            # 1 of selection_* / all of ... / any of ...
            if tok in {"all", "any"} or tok.isdigit():
                count = None if tok in {"all", "any"} else int(tok)
                if pos + 1 < len(tokens) and tokens[pos + 1].lower() == "of":
                    take()
                    take()
                    pattern = take()
                    names = match_names(pattern)
                    values = [self._selection_match(n) for n in names]
                    if tok == "all":
                        return bool(values) and all(values)
                    if tok == "any":
                        return any(values)
                    return sum(1 for v in values if v) >= (count or 1)
                return False
            if tok == "of":
                take()
                return False
            take()
            if tok.lower() == "them":
                return any(self._selection_match(n) for n in self.selections)
            return self._selection_match(tok)

        def parse_and() -> bool:
            nonlocal pos
            value = parse_primary()
            while current().lower() == "and":
                take()
                rhs = parse_primary()
                value = value and rhs
            return value

        def parse_or() -> bool:
            nonlocal pos
            value = parse_and()
            while current().lower() == "or":
                take()
                rhs = parse_and()
                value = value or rhs
            return value

        try:
            return parse_or()
        except Exception:
            return False

    def _selection_match(self, name: str) -> bool:
        if name not in self.selections:
            return False
        return _selection_matches(self._event, self.selections[name])

    def evaluate(self, event: dict[str, list[Any]]) -> bool:
        # _selection_match needs the current event without threading it through
        # every parser closure (keeps the small recursive parser readable).
        self._event = event
        try:
            return self.matches(event)
        finally:
            self._event = {}


def load_rules(path: Path | None = None) -> tuple[list[SigmaRule], dict[str, Any]]:
    paths = [path] if path else [RULES_PATH, RULES_LINUX_PATH]
    rules: list[SigmaRule] = []
    meta: dict[str, Any] = {"sources": [], "rules_windows": 0, "rules_linux": 0}
    for item_path in paths:
        if not item_path or not item_path.exists():
            continue
        data = json.loads(item_path.read_text(encoding="utf-8"))
        batch = [SigmaRule(item) for item in data.get("rules", [])]
        rules.extend(batch)
        platform = str(data.get("platform") or ("linux" if "linux" in item_path.name else "windows"))
        meta["sources"].append({
            "source": data.get("source", ""), "platform": platform,
            "version": data.get("version", ""), "rules": len(batch),
        })
        if platform == "linux":
            meta["rules_linux"] += len(batch)
        else:
            meta["rules_windows"] += len(batch)
    if path:
        data = json.loads(path.read_text(encoding="utf-8"))
        meta.update({k: v for k, v in data.items() if k != "rules"})
    return rules, meta


def _record_categories(record: dict[str, Any]) -> set[str]:
    cats: set[str] = set()
    action = str(record.get("action") or "").upper()
    artifact = str(record.get("artifact") or "")
    eid = str(record.get("event_id") or "")
    if artifact != "Event Log (EVTX)":
        # UAC/Linux records are not EVTX, but SigmaHQ Linux rules use the
        # same process_creation/file_event/network_connection categories.
        if artifact == "UAC processes" or action in {"PROCESS", "SUDO", "CRON"}:
            cats.add("process_creation")
        if artifact == "UAC network":
            cats.add("network_connection")
        if artifact in {"UAC security", "UAC files", "UAC filesystem"} or action == "FILE":
            cats.add("file_event")
        if artifact == "UAC auth":
            cats.add("linux_auth")
        if artifact == "UAC cron":
            cats.add("cron")
        return cats
    channel = str(record.get("channel") or "").lower()
    sysmon = "sysmon" in channel
    security = channel == "security"
    powershell = "powershell" in channel
    # Event IDs are scoped by channel. Without this, e.g. any channel's
    # EventID 20 was treated as a Sysmon WMI subscription and every
    # provisioning/diagnostic event fired a WMI Sigma rule.
    if eid == "4688" or (sysmon and eid == "1") or action in {"PROCESS_START", "PROCESS_CREATE"}:
        cats.add("process_creation")
    if (powershell and eid in PS_EVENT_IDS) or action == "SCRIPT":
        cats.add("ps_script")
    if (security and eid in {"4624", "4625", "4648"}) or action in {"LOGON", "FAILED_LOGON", "EXPLICIT_CRED"}:
        cats.add("logon")
    if (sysmon and eid == "3") or (security and eid == "5156") or action == "CONNECT":
        cats.add("network_connection")
    if sysmon and eid == "22":
        cats.add("dns_query")
    if (sysmon and eid in {"12", "13", "14"}) or (security and eid == "4657") or action in {"DEFENDER_CONFIG", "AUTORUN"}:
        cats.add("registry_event")
    if (sysmon and eid in {"13", "14"}) or (security and eid == "4657") or action == "DEFENDER_CONFIG":
        cats.add("registry_set")
    if sysmon and eid == "12":
        cats.add("registry_add")
    if sysmon and eid == "14":
        cats.add("registry_delete")
    if sysmon and eid in FILE_EVENT_IDS:
        cats.add("file_event")
        if eid == "23":
            cats.add("file_delete")
    if sysmon and eid == "7":
        cats.add("image_load")
    if sysmon and eid == "6":
        cats.add("driver_load")
    if sysmon and eid in {"19", "20", "21"}:
        cats.add("wmi_event")
    if sysmon and eid in {"17", "18"}:
        cats.add("pipe_created")
    if sysmon and eid == "10":
        cats.add("process_access")
    if sysmon and eid == "8":
        cats.add("create_remote_thread")
    if sysmon and eid == "9":
        cats.add("raw_access_thread")
    if sysmon and eid == "15":
        cats.add("create_stream_hash")
    if sysmon and eid == "16":
        cats.add("sysmon_status")
    if sysmon and eid == "4":
        cats.add("sysmon_error")
    return cats


def _record_services(record: dict[str, Any]) -> set[str]:
    """Logsource services that can be matched by this normalized record."""
    artifact = str(record.get("artifact") or "")
    action = str(record.get("action") or "").upper()
    channel = str(record.get("channel") or "").lower()
    services: set[str] = set()
    if artifact == "Event Log (EVTX)":
        services.add(channel)
        if channel in {"security", "system", "application"}:
            services.add(channel)
        if "powershell" in channel:
            services.add("powershell")
        if "sysmon" in channel:
            services.add("sysmon")
        if "windows defender" in channel or "windefend" in channel:
            services.add("windefend")
        if "appxdeploymentserver" in channel:
            services.add("appxdeployment-server")
        if "firewall" in channel and "advanced security" in channel:
            services.add("firewall-as")
            services.add("firewall")
        for needle, service in (
            ("bits-client", "bits-client"), ("taskscheduler", "taskscheduler"),
            ("winrm", "winrm"), ("wmi-activity", "wmi-activity"),
            ("dns-client", "dns-client"), ("applocker", "applocker"),
            ("codeintegrity", "codeintegrity"), ("smbclient", "smbclient"),
            ("terminalservices", "terminalservices"),
        ):
            if needle in channel:
                services.add(service)
    elif artifact == "UAC auth" or artifact == "UAC application log":
        services.add("syslog")
        if action in {"LOGON", "FAILED_LOGON"}:
            services.add("sshd")
    elif artifact == "UAC cron":
        services.add("cron")
    return services


def _event_from_record(record: dict[str, Any]) -> dict[str, list[Any]]:
    event: dict[str, list[Any]] = {}

    def add(key: str, value: Any) -> None:
        if value is None or value == "" or value == [] or value == {}:
            return
        k = _norm_key(key)
        vals = _as_list(value)
        bucket = event.setdefault(k, [])
        for item in vals:
            if isinstance(item, (dict, list)):
                continue
            s = str(item)
            if s not in bucket:
                bucket.append(s)

    attrs = record.get("attrs") or {}
    event_data = attrs.get("event_data") if isinstance(attrs, dict) else {}
    if not isinstance(event_data, dict):
        event_data = {}
    # Include every raw field; Sigma field lookups are case-insensitive.
    # EvtxECmd preserves spaces in names such as "New Value"/"Old Value";
    # native Sigma rules expect NewValue/OldValue. Add compact aliases too.
    for key, value in event_data.items():
        add(str(key), value)
        compact_key = str(key).replace(" ", "").replace("_", "")
        if compact_key != str(key):
            add(compact_key, value)
    for key, value in attrs.items():
        if key in {"event_data", "payload_data"} or isinstance(value, dict):
            continue
        add(str(key), value)
    add("EventID", record.get("event_id"))
    add("Channel", record.get("channel"))
    add("Computer", record.get("host"))
    add("Provider_Name", attrs.get("Provider_Name") or attrs.get("provider_name") or record.get("channel"))

    # Canonical Sigma fields from the raw EventData/attributes aliases.
    for target, aliases in FIELD_ALIASES.items():
        for alias in aliases:
            if alias in event_data:
                add(target, event_data[alias])
            if alias in attrs and alias != "event_data":
                add(target, attrs[alias])

    # Normalized top-level values (also cover sources without EventData).
    linux = str(record.get("artifact") or "").startswith("UAC ")
    if linux:
        exe = str(attrs.get("executable") or attrs.get("exe") or attrs.get("image") or "")
        command = str(attrs.get("command") or attrs.get("cmdline") or record.get("cmdline") or "")
        if exe:
            add("Image", exe)
            add("exe", exe)
            add("comm", exe.rsplit("/", 1)[-1])
        if command:
            add("CommandLine", command)
            if not exe:
                add("Image", command.split(None, 1)[0].strip("'\""))
                add("exe", command.split(None, 1)[0].strip("'\""))
        for key, target in (("path", "TargetFilename"), ("target_path", "TargetFilename"),
                            ("pwd", "CurrentDirectory"), ("cwd", "CurrentDirectory")):
            if attrs.get(key):
                add(target, attrs[key])
        if record.get("user") or attrs.get("user"):
            add("User", record.get("user") or attrs.get("user"))
        if attrs.get("message") or record.get("evidence"):
            add("Message", attrs.get("message") or record.get("evidence"))
        for source_key in ("peer", "remote", "ip", "source_ip", "local"):
            value = attrs.get(source_key)
            if value:
                text = str(value)
                host, port = text, ""
                if text.count(":") == 1:
                    host, port = text.rsplit(":", 1)
                if source_key == "local":
                    add("SourceIp", host)
                else:
                    add("DestinationIp", host)
                    add("SourceIp", host)
                if port.isdigit():
                    add("DestinationPort", port)
    if record.get("path") and not linux:
        add("Image", record.get("path"))
        add("TargetFilename", record.get("path"))
        add("ImageLoaded", record.get("path"))
    if record.get("process"):
        add("Image", record.get("process"))
    if record.get("cmdline") and not linux:
        add("CommandLine", record.get("cmdline"))
        add("ScriptBlockText", record.get("cmdline"))
    if record.get("parent"):
        add("ParentImage", record.get("parent"))
    if record.get("remote"):
        add("DestinationIp", record.get("remote"))
        add("SourceIp", record.get("remote"))
    if record.get("port"):
        add("DestinationPort", record.get("port"))
    if record.get("user"):
        add("User", record.get("user"))
        add("TargetUserName", record.get("user"))
        add("SubjectUserName", record.get("user"))
    if record.get("target_user"):
        add("TargetUserName", record.get("target_user"))
    return event


def _severity(level: str) -> str:
    level = (level or "").lower()
    return {
        "critical": "critical", "high": "high", "medium": "medium",
        "low": "low", "informational": "info", "info": "info",
    }.get(level, "medium")


def _mitre(tags: Iterable[str]) -> list[str]:
    out: list[str] = []
    for tag in tags:
        m = re.match(r"attack\.(t\\d{4}(?:\\.\\d{3})?)", str(tag), re.IGNORECASE)
        if m:
            value = m.group(1).upper()
            if value not in out:
                out.append(value)
    return out


def run_sigma(builder: Any, *, max_seconds: float = 90.0, max_matches: int = 4000,
              include_windows: bool = True) -> dict[str, Any]:
    """Evaluate packaged Sigma rules against EVTX and UAC/Linux records.

    ``include_windows=False`` is used when Hayabusa already serves as the
    Windows backend; the built-in evaluator then still covers Linux/UAC rules.
    """
    import time
    from .util import to_iso, truncate

    rules, meta = load_rules()
    by_product: dict[str, list[SigmaRule]] = {"windows": [], "linux": []}
    for rule in rules:
        platform = rule.product if rule.product in ("windows", "linux") else ("linux" if "linux" in rule.source.lower() else "windows")
        by_product.setdefault(platform, []).append(rule)
    # Prefer the complete raw EVTX stream captured during EVTX parsing. The
    # graph records are curated (Security logon/process events, PowerShell
    # 4104, Sysmon, ...), so evaluating only those silently misses Defender
    # 5001/5007/5010, service 7045, MSI 1040/1042 and most other journal
    # events that Sigma rules target.
    windows_records = getattr(builder, "sigma_events", None) or [
        r for r in builder.graph.records if r.get("artifact") == "Event Log (EVTX)"
    ]
    linux_records = [r for r in builder.graph.records if str(r.get("artifact") or "").startswith("UAC ")]
    records = list(windows_records) + linux_records
    started = time.monotonic()
    matches: list[dict[str, Any]] = []
    rule_hits: dict[str, int] = {}
    errors = 0
    scanned = 0
    scanned_windows = 0
    scanned_linux = 0
    for record in records:
        if time.monotonic() - started > max_seconds:
            builder.graph.warnings.append(
                "Sigma: лимит времени исчерпан; проверена только часть журналов."
            )
            break
        platform = "windows" if record.get("artifact") == "Event Log (EVTX)" else "linux"
        if platform == "windows" and not include_windows:
            continue
        cats = _record_categories(record)
        services = _record_services(record)
        event = _event_from_record(record)
        scanned += 1
        if platform == "windows":
            scanned_windows += 1
        else:
            scanned_linux += 1
        for rule in by_product.get(platform, []):
            if rule.category and rule.category not in cats:
                continue
            # Service-qualified rules (Security/System/PowerShell/sshd/syslog/
            # auditd...) must not fire on unrelated journals. The 53 Linux
            # auditd rules simply have no source and produce no matches.
            if rule.service and rule.service not in services:
                continue
            try:
                if not rule.evaluate(event):
                    continue
            except Exception:
                errors += 1
                continue
            matches.append({"rule": rule, "record": record})
            rule_hits[rule.id] = rule_hits.get(rule.id, 0) + 1
            if len(matches) >= max_matches:
                builder.graph.warnings.append(
                    f"Sigma: достигнут лимит совпадений {max_matches}; часть отброшена."
                )
                break
        if len(matches) >= max_matches:
            break
    # One finding per rule + record; dedupe key includes the record id so the
    # same rule firing on many events becomes a single finding with a count.
    for item in matches:
        rule: SigmaRule = item["rule"]
        record = item["record"]
        nodes = [n for n in record.get("node_ids", []) if n in builder.graph.nodes]
        severity = _severity(rule.level)
        title = f"Sigma: {rule.title}"
        command = truncate(record.get("cmdline") or record.get("path") or "", 700)
        description = truncate(rule.description or "Сработало Sigma-правило.", 900)
        if command:
            description += f" · {command}"
        detail = {
            "artifact": "Sigma",
            "record_id": record.get("id"),
            "rule_id": rule.id,
            "level": rule.level,
            "category": rule.category,
            "tags": rule.tags,
            "source": rule.source,
            "timestamp": record.get("timestamp"),
            "host": record.get("host"),
            "details": command or record.get("title") or "",
        }
        # A Sigma hit must also be visible as a normal artifact record, not
        # only as a finding. Otherwise the Artifacts view shows the rule
        # summary with zero rows, which is exactly what analysts notice first.
        import hashlib
        sigma_record_id = "record:sigma:" + hashlib.sha1(
            f"{rule.id}|{record.get('id')}".encode("utf-8", "replace")
        ).hexdigest()[:16]
        builder.add_artifact_record(
            id=sigma_record_id, artifact="Sigma", action="SIGMA_MATCH",
            title=title, timestamp=record.get("timestamp"), host=record.get("host", ""),
            user=record.get("user", ""), path=record.get("path", ""), name=rule.id,
            source=record.get("source", ""), evidence=command,
            event_id=record.get("event_id", ""),
            attrs={
                "rule_id": rule.id, "rule_title": rule.title, "level": rule.level,
                "category": rule.category, "tags": rule.tags,
                "source_record": record.get("id"), "commandline": record.get("cmdline", ""),
                "record_artifact": record.get("artifact", ""),
                "rule_source": rule.source,
            },
            node_ids=nodes,
        )
        builder.graph.add_finding(
            f"sigma_{rule.id}", severity, title, description,
            node_ids=nodes, evidence=detail,
            mitre=_mitre(rule.tags),
            recommendation="Проверить событие в исходном журнале (EVTX/Linux log) и коррелировать с процессом, пользователем и сетевыми соединениями.",
            dedupe_key=f"sigma|{rule.id}|{record.get('id')}",
            timestamp=record.get("timestamp"),
        )
        # Annotate the normalized record for the Workbench/JSON consumers.
        try:
            record.setdefault("sigma_matches", []).append({
                "id": rule.id, "title": rule.title, "level": rule.level,
            })
        except Exception:
            pass
    unique_rules = len(rule_hits)
    top = sorted(rule_hits.items(), key=lambda kv: (-kv[1], kv[0]))[:20]
    report = {
        "mode": "builtin",
        "rules_total": len(rules),
        "rules_windows": len(by_product.get("windows", [])),
        "rules_linux": len(by_product.get("linux", [])),
        "rules_with_matches": unique_rules,
        "records_scanned": scanned,
        "records_windows": scanned_windows,
        "records_linux": scanned_linux,
        "matches": len(matches),
        "records": len(matches),
        "errors": errors,
        "ruleset": meta,
        "top_rules": [{"id": rid, "matches": count} for rid, count in top],
        "elapsed_seconds": round(time.monotonic() - started, 2),
    }
    builder.graph.artifact_stat("Sigma", rows=len(matches), events=len(matches), findings=unique_rules)
    return report
