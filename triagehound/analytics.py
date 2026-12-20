from __future__ import annotations

import base64
import binascii
import json
import math
import re
import statistics
from collections import Counter, defaultdict
from datetime import datetime, timedelta, timezone
from typing import Any, Iterable
from urllib.parse import urlsplit

from .graph import (
    SYSTEM_NAMES,
    basename,
    extension,
    path_is_temp,
    path_is_user_writable,
)
from .iocs import _ipv4_int, _valid_domain, ip_scope
from .util import is_public_ip, now_iso, parse_timestamp, sha1_text, to_iso, truncate


"""Cross-artifact, script-feasible DFIR heuristics.

The module is deliberately additive: it runs after parsers and RuleEngine have
finished, works only with data already present in the triage, and never makes
network/TI requests or executes evidence. Unavailable telemetry (PE imports,
raw pcap/TLS, EDR API callbacks, ML models) is documented as not applicable in
README instead of being emulated with misleading claims.
"""

URL_RE = re.compile(r"https?://[^\s\"'<>\\]+", re.IGNORECASE)
IPV4_RE = re.compile(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.])")
B64_RE = re.compile(r"(?<![A-Za-z0-9+/=])[A-Za-z0-9+/]{80,}={0,2}(?![A-Za-z0-9+/=])")
TOOL_UA_RE = re.compile(
    r"(?:masscan|zgrab|nuclei|whatweb|wpscan|dirbuster|wfuzz|hydra|acunetix|nessus|"
    r"openvas|go-http-client|winhttp|powershell|libwww-perl|ruby)",
    re.IGNORECASE,
)
SUSPICIOUS_TLDS = {
    "top", "xyz", "tk", "ml", "ga", "cf", "gq", "work", "click", "zip", "mov",
    "rest", "country", "stream", "download", "review", "racing", "win", "bid",
    "loan", "date", "faith", "party", "science", "accountant", "cam", "surf",
}
SUPPORTED_URL_EXTS = (".exe", ".dll", ".scr", ".msi", ".ps1", ".bat", ".cmd", ".vbs",
                      ".js", ".jse", ".hta", ".jar", ".lnk", ".iso", ".img", ".zip",
                      ".rar", ".7z")
RANSOM_EXTS = {
    ".locked", ".encrypted", ".crypt", ".enc", ".lockbit", ".conti", ".ryuk",
    ".dark", ".vvv", ".zepto", ".cerber", ".cryptolocker", ".cryptowall",
    ".wcry", ".wncry", ".wncryt", ".sage", ".dharma", ".phobos", ".makop",
    ".readme", ".decrypt",
}
BENIGN_CLOUD_PROCESSES = {
    "onedrive.exe", "dropbox.exe", "googledrivefs.exe", "googleupdate.exe",
    "teams.exe", "msedge.exe", "chrome.exe", "firefox.exe", "opera.exe",
    "steam.exe", "veeam.agent.service.exe", "acronisbackup.exe", "crashplan.exe",
    "carbonite.exe", "syncthing.exe", "wuauclt.exe", "usoclient.exe",
    "backup.exe", "backupagent.exe", "dropboxupdate.exe",
}
BEACON_SKIP_ACTORS = {
    "svchost.exe", "explorer.exe", "chrome.exe", "msedge.exe", "firefox.exe",
    "msedgewebview2.exe", "onedrive.exe", "teams.exe", "searchindexer.exe",
    "wmiprvse.exe", "system", "registry", "systemsettings.exe", "runtimebroker.exe",
    "backgroundtaskhost.exe", "microsoftedgeupdate.exe", "update.exe",
}
SHELL_CHILDREN = {
    "powershell.exe", "pwsh.exe", "cmd.exe", "wscript.exe", "cscript.exe",
    "mshta.exe", "rundll32.exe", "regsvr32.exe", "certutil.exe", "bitsadmin.exe",
    "installutil.exe", "msbuild.exe",
}
LINUX_SUSPICIOUS_PROCS = {
    "nc", "ncat", "netcat", "socat", "python", "python3", "perl", "ruby", "php",
    "node", "deno", "busybox", "bash", "sh", "curl", "wget", "socat",
}
LINUX_GTFOBINS = re.compile(
    r"(?:^|/|\s)(?:bash|sh|dash|zsh|fish|python[23]?|perl|ruby|php|vi|vim|nano|"
    r"less|more|find|awk|gawk|docker|chroot|mount|passwd|chmod\s+[+ug]*s|chown\s+root|"
    r"cat\s+/etc/shadow|useradd|usermod|visudo|pkexec)\b",
    re.IGNORECASE,
)
LINUX_DEFENSE_RE = re.compile(
    r"(history\s+-c|rm\s+-rf\s+/var/log|truncate\s+.*?/var/log|"
    r"setsid\s+.*?/var/log|setenforce\s+0|auditctl\s+-e\s+0|"
    r"systemctl\s+(?:stop|disable)\s+(?:auditd|apparmor|firewalld|ufw|rsyslog|syslog-ng)|"
    r"service\s+(?:auditd|apparmor|firewalld|ufw|rsyslog)\s+stop|"
    r"iptables\s+-F|ufw\s+disable)",
    re.IGNORECASE,
)
WINDOWS_DEFENSE_CMD_RE = re.compile(
    r"(?:takeown(?:\.exe)?\s+.*?(?:windows defender|\\windows\\system32|\\program files\\windows defender)|"
    r"icacls(?:\.exe)?\s+.*?(?:windows defender|\\windows\\system32|\\program files\\windows defender).*?/(?:grant|setowner|reset))",
    re.IGNORECASE,
)
WINDOWS_UAC_BYPASS_RE = re.compile(
    r"(?:(?:fodhelper|computerdefaults|sdclt)(?:\.exe)?.*?(?:reg(?:\.exe)?\s+add|ms-settings\\shell\\open\\command)|"
    r"ms-settings\\shell\\open\\command.*?delegateexecute)",
    re.IGNORECASE,
)
METADATA_KEY_MAP = {
    "publisher": "publisher", "companyname": "company", "company": "company",
    "signer": "signer", "signed": "signed", "signature": "signature",
    "signaturestatus": "signature_status", "originalfilename": "original_filename",
    "fileversion": "version", "productversion": "version", "version": "version",
    "productname": "product", "product": "product", "linkdate": "link_date",
    "description": "description",
}
EXPECTED_PUBLISHER = {
    "winword.exe": ("microsoft",), "excel.exe": ("microsoft",),
    "powerpnt.exe": ("microsoft",), "outlook.exe": ("microsoft",),
    "msaccess.exe": ("microsoft",), "mspub.exe": ("microsoft",),
    "visio.exe": ("microsoft",), "onenote.exe": ("microsoft",),
    "chrome.exe": ("google",), "msedge.exe": ("microsoft",),
    "firefox.exe": ("mozilla",), "code.exe": ("microsoft",),
    "teams.exe": ("microsoft",), "onedrive.exe": ("microsoft",),
    "svchost.exe": ("microsoft",), "lsass.exe": ("microsoft",),
    "services.exe": ("microsoft",), "winlogon.exe": ("microsoft",),
    "explorer.exe": ("microsoft",), "cmd.exe": ("microsoft",),
    "powershell.exe": ("microsoft",), "taskhostw.exe": ("microsoft",),
    "7zfm.exe": ("igor pavlov", "7-zip"), "winrar.exe": ("win.rar", "rarlab", "winrar"),
}
KNOWN_GOOD_PRODUCT_WORDS = ("microsoft", "google", "mozilla", "adobe", "apple", "oracle", "vmware", "intel", "nvidia", "amd", "realtek", "python", "jetbrains")
RANSOM_NOTE_RE = re.compile(
    r"^(?:how[_\s-]*to[_\s-]*recover|readme[_\s-]*restore|restore[_\s-]*files|"
    r"recover[_\s-]*files|read[_\s-]*me[_\s-]*for[_\s-]*decrypt|decrypt[_\s-]*instructions|"
    r"files[_\s-]*encrypted|your[_\s-]*files[_\s-]*are[_\s-]*encrypted|help[_\s-]*decrypt)",
    re.IGNORECASE,
)


def _shannon(value: str) -> float:
    if not value:
        return 0.0
    counts = Counter(value)
    length = len(value)
    return -sum((n / length) * math.log2(n / length) for n in counts.values())


def _as_int(value: Any) -> int:
    text = str(value or "").replace(",", "").strip()
    try:
        return int(float(text))
    except (TypeError, ValueError, OverflowError):
        return 0


def _normal_key(key: Any) -> str:
    return re.sub(r"[^a-z0-9]", "", str(key).casefold())


def _scalar(value: Any) -> str:
    if value is None:
        return ""
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, (str, int, float)):
        return str(value).strip()
    return ""


def _rm_urls(text: str) -> list[str]:
    urls = []
    for match in URL_RE.finditer(text or ""):
        url = match.group(0).rstrip(".,;:!?)]}\"'")
        if len(url) > 500:
            url = url[:500]
        urls.append(url)
    return urls


def _try_base64(token: str) -> bytes:
    try:
        raw = token + "=" * ((4 - len(token) % 4) % 4)
        return base64.b64decode(raw, validate=False)[:20000]
    except (binascii.Error, ValueError):
        return b""


def _extract_metadata(value: Any, out: dict[str, str]) -> None:
    if isinstance(value, dict):
        for key, nested in value.items():
            mapped = METADATA_KEY_MAP.get(_normal_key(key))
            scalar = _scalar(nested)
            if mapped and scalar and mapped not in out:
                out[mapped] = scalar
            if isinstance(nested, (dict, list)):
                _extract_metadata(nested, out)
    elif isinstance(value, list):
        for item in value:
            _extract_metadata(item, out)


def _is_ip(value: str) -> bool:
    return _ipv4_int(value) is not None


def _url_host(url: str) -> str:
    try:
        return (urlsplit(url).hostname or "").lower().rstrip(".")
    except ValueError:
        return ""


def _uac_proc_name(record: dict[str, Any]) -> str:
    process_text = str((record.get("attrs") or {}).get("process") or "")
    match = re.search(r'users:\(\("([^"]+)"', process_text)
    if match:
        return match.group(1)
    first = process_text.strip().split(None, 1)[0] if process_text.strip() else ""
    return basename(first).casefold()


class AdvancedHeuristics:
    def __init__(self, builder: Any) -> None:
        self.b = builder
        self.g = builder.graph
        self.records = self.g.records
        self._rule_counts: Counter = Counter()
        self._caps: dict[str, int] = {}
        self.metadata: dict[str, dict[str, str]] = defaultdict(dict)

    # ------------------------------------------------------------------
    # Infrastructure
    # ------------------------------------------------------------------
    def add(self, rule: str, severity: str, title: str, description: str, *,
            nodes: Iterable[str] = (), timestamp: str | None = None,
            evidence: dict[str, Any] | None = None, mitre: Iterable[str] = (),
            recommendation: str = "", dedupe: str = "", methods: Iterable[str] = (),
            cap: int = 80) -> str | None:
        if self._rule_counts[rule] >= cap:
            return None
        node_ids = [n for n in dict.fromkeys(nodes) if n and n in self.g.nodes]
        if not node_ids:
            return None
        fid = self.g.add_finding(
            rule, severity, title, description, node_ids=node_ids,
            timestamp=timestamp, evidence=evidence, mitre=list(mitre),
            recommendation=recommendation, dedupe_key=dedupe or rule,
        )
        if fid:
            self._rule_counts[rule] += 1
            finding = self.g.findings[fid]
            method_list = finding.setdefault("methods", [])
            for method in methods:
                if method not in method_list:
                    method_list.append(method)
        return fid

    @staticmethod
    def _evidence(record: dict[str, Any], details: str = "") -> dict[str, Any]:
        return {
            "artifact": record.get("artifact"), "timestamp": record.get("timestamp"),
            "event_id": record.get("event_id"), "channel": record.get("channel"),
            "source": record.get("source"), "user": record.get("user"),
            "host": record.get("host"),
            "details": truncate(details or record.get("evidence") or record.get("title") or "", 500),
        }

    @staticmethod
    def _record_text(record: dict[str, Any]) -> str:
        attrs = json.dumps(record.get("attrs") or {}, ensure_ascii=False)
        return " ".join(str(record.get(k) or "") for k in (
            "title", "summary", "evidence", "cmdline", "path", "path2", "process", "remote",
        )) + " " + attrs

    def _host_id(self, record: dict[str, Any]) -> str:
        for nid in record.get("node_ids") or []:
            node = self.g.nodes.get(nid)
            if node and node.get("kind") == "Host":
                return nid
        host = str(record.get("host") or "")
        if host:
            node = self.g.get_node_by_key("Host", host.casefold())
            if node:
                return str(node["id"])
        return ""

    def _host_for_finding(self, finding: dict[str, Any]) -> str:
        for ev in finding.get("evidence") or []:
            if ev.get("host"):
                return str(ev["host"])
        for nid in finding.get("node_ids") or []:
            node = self.g.nodes.get(nid)
            if node and node.get("kind") == "Host":
                return str(node.get("label") or "")
        for nid in finding.get("node_ids") or []:
            node = self.g.nodes.get(nid)
            if node and node.get("host"):
                return str(node["host"])
        return ""

    # ------------------------------------------------------------------
    # Main
    # ------------------------------------------------------------------
    def run(self) -> None:
        self._collect_metadata()
        self._strings_and_encoded_payloads()
        self._metadata_and_urls()
        self._network_flow_and_beacons()
        self._protocol_and_payloads()
        self._linux_behavior()
        self._filesystem_bursts_and_ransom_notes()
        self._lineage_and_anomalies()
        self._sequences_and_correlations()

    # ------------------------------------------------------------------
    # 1. Strings, Base64, obfuscation, anti-VM, delayed execution
    # ------------------------------------------------------------------
    def _strings_and_encoded_payloads(self) -> None:
        allowed_actions = {"SCRIPT", "PROCESS_START", "EXECUTED", "TASK_CREATE",
                           "SERVICE_INSTALL", "AUTORUN", "WMI_PERSIST", "CRON",
                           "SUDO", "PROCESS", "HTTP_REQUEST"}
        anti_vm_products = re.compile(
            r"(vboxservice|vmtoolsd|vmwaretray|vmwareuser|vgauthservice|qemu-ga|"
            r"qemu-system|sandboxie|sbiedll|wine_get_version|virtualbox guest|anti[_-]?vm)",
            re.IGNORECASE,
        )
        anti_vm_context = re.compile(
            r"(win32_computersystem|cpuid|hypervisor|get-wmiobject|wmic\s+computersystem|"
            r"systeminfo|dmidecode|/sys/class/dmi|systemd-detect-virt|virt-what)",
            re.IGNORECASE,
        )
        delay_re = re.compile(
            r"(?:start-sleep|sleep)\s+(?:-(?:seconds?|milliseconds?)\s+)?(\d+)"
            r"|\btimeout(?:\.exe)?\s+/t\s+(\d+)|\bping(?:\.exe)?\s+-n\s+(\d+)",
            re.IGNORECASE,
        )
        delay_payload = re.compile(
            r"(downloadstring|downloadfile|invoke-webrequest|invoke-expression|\biex\b|"
            r"frombase64|-enc(?:odedcommand)?|https?://|cmd(?:\.exe)?\s+/c|"
            r"mshta|wscript|regsvr32|rundll32|nc\s+-e|ncat\s+-e|/dev/tcp)",
            re.IGNORECASE,
        )
        for record in self.records:
            if record.get("action") not in allowed_actions and not (
                    str(record.get("artifact") or "").startswith("UAC ") and record.get("action") in allowed_actions):
                continue
            text = str(record.get("cmdline") or "") + " " + str(record.get("evidence") or "")
            if len(text.strip()) < 40:
                continue
            nodes = record.get("node_ids") or []
            seen_tokens: set[str] = set()
            for match in B64_RE.finditer(text[:30000]):
                token = match.group(0)
                if token in seen_tokens:
                    continue
                seen_tokens.add(token)
                if len(seen_tokens) > 4:
                    break
                entropy = _shannon(token)
                if entropy < 4.2:
                    continue
                raw = _try_base64(token)
                lower = raw.lower()
                magic = ("PE/MZ" if raw.startswith(b"MZ") else
                         "ZIP/Office" if raw.startswith(b"PK\x03\x04") else
                         "ELF" if raw.startswith(b"\x7fELF") else "")
                markers = [m for m in ("powershell", "invoke-expression", "downloadstring",
                                       "frombase64string", "cmd.exe", "/bin/sh", "/bin/bash",
                                       "wget ", "curl ", "net user", "certutil")
                           if m.encode() in lower[:20000]]
                if not magic and not markers and not (len(token) >= 180 and entropy >= 4.8):
                    continue
                severity = "high" if magic in {"PE/MZ", "ZIP/Office", "ELF"} or markers else "medium"
                detail = f"Base64-токен {len(token)} символов, энтропия {entropy:.2f}"
                if magic:
                    detail += f"; декодирован заголовок {magic}"
                if markers:
                    detail += "; после декодирования: " + ", ".join(markers[:6])
                if not magic and not markers:
                    detail += "; высокоэнтропийный длинный блок"
                self.add(
                    "encoded_payload_base64", severity,
                    "Base64-содержимое в команде или скрипте",
                    f"Обнаружен длинный Base64-блок ({len(token)} символов, энтропия {entropy:.2f}). "
                    + (f"После декодирования видны признаки {magic or 'команд/скриптов'}: {', '.join(markers[:6])}. "
                       if magic or markers else "Высокая длина и энтропия могут указывать на закодированную полезную нагрузку. ")
                    + "Проверьте декодированное содержимое в изолированной среде.",
                    nodes=nodes, timestamp=record.get("timestamp"),
                    evidence=self._evidence(record, detail),
                    mitre=["T1027", "T1140"], recommendation="Декодировать блок без запуска, проверить строки, хеши и дочерние процессы.",
                    dedupe=f"b64|{record.get('host')}|{sha1_text(token)[:16]}",
                    methods=["String Analysis", "Entropy Analysis", "Payload Analysis"], cap=35,
                )
            vm_hits = {m.group(1).casefold() for m in anti_vm_products.finditer(text)}
            if vm_hits and (len(vm_hits) >= 2 or anti_vm_context.search(text)) and len(text) < 12000:
                self.add(
                    "antivm_sandbox_probe", "medium",
                    "Признаки проверки виртуальной среды или песочницы",
                    "Команда или скрипт одновременно проверяет средства виртуализации/анализа: "
                    + ", ".join(sorted(vm_hits)[:6]) + ". Это может быть как легитимная диагностика, "
                    "так и попытка malware обнаружить исследовательскую среду.",
                    nodes=nodes, timestamp=record.get("timestamp"),
                    evidence=self._evidence(record, "anti-VM indicators: " + ", ".join(sorted(vm_hits)[:8])),
                    mitre=["T1497.001"], recommendation="Проверить, зачем скрипту сведения о гипервизоре, и запускать образец только в изолированной среде.",
                    dedupe=f"antivm|{record.get('host')}|{sha1_text(text)[:16]}",
                    methods=["String Analysis", "Anti-VM Detection Analysis"], cap=12,
                )
            delays = [next((g for g in m.groups() if g), "") for m in delay_re.finditer(text)]
            max_delay = max((_as_int(value) for value in delays if value), default=0)
            if max_delay >= 30 and delay_payload.search(text):
                self.add(
                    "delayed_payload_execution", "medium",
                    "Отложенное выполнение после длительной задержки",
                    f"В команде/скрипте обнаружена задержка не менее {max_delay} с вместе с загрузкой, "
                    "декодированием или запуском дочернего процесса. Это характерно для обхода песочницы по времени.",
                    nodes=nodes, timestamp=record.get("timestamp"),
                    evidence=self._evidence(record, f"delay={max_delay}; " + truncate(text, 300)),
                    mitre=["T1497.003"], recommendation="Проверить полный скрипт и действия, которые выполняются после задержки.",
                    dedupe=f"delay|{record.get('host')}|{sha1_text(text)[:16]}",
                    methods=["String Analysis", "Delayed Execution Analysis"], cap=15,
                )

    # ------------------------------------------------------------------
    # 2. Metadata, signature, URL, DGA/entropy
    # ------------------------------------------------------------------
    def _collect_metadata(self) -> None:
        for node in self.g.nodes.values():
            if node.get("kind") in {"Binary", "Script", "File"}:
                extracted: dict[str, str] = {}
                _extract_metadata(node.get("props") or {}, extracted)
                if extracted:
                    self.metadata[node["id"]].update({k: v for k, v in extracted.items() if v})
        for record in self.records:
            if record.get("artifact") not in {"Amcache", "Amcache (Driver)"}:
                continue
            extracted = {}
            _extract_metadata(record.get("attrs") or {}, extracted)
            if not extracted:
                continue
            for nid in record.get("node_ids") or []:
                node = self.g.nodes.get(nid)
                if node and node.get("kind") in {"Binary", "Script", "File"}:
                    bucket = self.metadata[nid]
                    for key, value in extracted.items():
                        if value and not bucket.get(key):
                            bucket[key] = value

    def _metadata_and_urls(self) -> None:
        now = parse_timestamp(now_iso())
        # Publisher / signature / metadata consistency.
        for node_id, meta in self.metadata.items():
            node = self.g.nodes.get(node_id)
            if not node or node.get("kind") not in {"Binary", "File"}:
                continue
            path = str(node.get("props", {}).get("path") or node.get("labels") or node.get("label") or "")
            name = basename(path).casefold()
            publisher_blob = " ".join(str(meta.get(k) or "") for k in (
                "publisher", "company", "signer", "signature", "signature_status",
            )).casefold()
            expected = EXPECTED_PUBLISHER.get(name)
            if expected and publisher_blob.strip() and not any(token in publisher_blob for token in expected):
                self.add(
                    "metadata_publisher_mismatch", "high",
                    "Издатель не соответствует известному имени файла",
                    f"Файл {basename(path)} имеет ожидаемого издателя {', '.join(expected)}, "
                    f"но в метаданных указан {publisher_blob.strip()[:240] or 'иной издатель'}. "
                    "Возможна маскировка под доверенную программу.",
                    nodes=[node_id], timestamp=node.get("first_seen"),
                    evidence={"artifact": "PE metadata", "details": f"{path} · publisher={publisher_blob.strip()[:240]}"},
                    mitre=["T1036.005"], recommendation="Проверить цифровую подпись, хеш и происхождение файла.",
                    dedupe=f"meta_publisher|{node_id}", methods=["Metadata Analysis", "Digital Signature Analysis"], cap=25,
                )
            signed_value = str(meta.get("signed") or "").casefold()
            if path.casefold().endswith(".sys") and signed_value in {"false", "0", "no"}:
                self.add(
                    "unsigned_driver_file", "medium", "Неподписанный драйвер",
                    f"Драйвер {path} отмечен как неподписанный. Неподписанные драйверы вне стандартного "
                    "хранилища часто используются для persistence или отключения защиты.",
                    nodes=[node_id], timestamp=node.get("first_seen"),
                    evidence={"artifact": "PE metadata", "details": f"{path} · signed={signed_value} · {meta.get('publisher', '')}"},
                    mitre=["T1543.003", "T1553.002"], recommendation="Проверить подпись, хеш и сервис, связанный с драйвером.",
                    dedupe=f"unsigned_driver|{node_id}", methods=["Digital Signature Analysis", "Metadata Analysis"], cap=25,
                )
            if path and path_is_user_writable(path) and name not in {"desktop.ini"} and extension(name) in {
                    ".exe", ".dll", ".sys", ".scr", ".cpl", ".ocx", ".msi"}:
                if "signed" in meta or "signature_status" in meta:
                    signed_bad = signed_value in {"false", "0", "no", "invalid", "revoked"}
                    if signed_bad and not any(word in str(meta.get("product") or "").casefold() for word in KNOWN_GOOD_PRODUCT_WORDS):
                        self.add(
                            "unsigned_user_binary", "low",
                            "Исполняемый файл без действительной подписи",
                            f"Файл {path} в пользовательском каталоге имеет признаки отсутствующей или "
                            "недействительной подписи. Это не приговор, но требует проверки происхождения.",
                            nodes=[node_id], timestamp=node.get("first_seen"),
                            evidence={"artifact": "PE metadata", "details": f"{path} · signed={signed_value or meta.get('signature_status', '')}"},
                            mitre=["T1553.002"], recommendation="Проверить подпись, хеш и контекст загрузки файла.",
                            dedupe=f"unsigned_user|{node_id}", methods=["Digital Signature Analysis", "Metadata Analysis"], cap=30,
                        )
            link_date = parse_timestamp(meta.get("link_date") or "")
            if link_date and now:
                # Reproducible Microsoft/third-party builds can legitimately
                # carry non-date linker values that look like future years.
                vendor_blob = (publisher_blob + " " + str(meta.get("product") or "")).casefold()
                if any(word in vendor_blob for word in KNOWN_GOOD_PRODUCT_WORDS):
                    link_date = None
            if link_date and now:
                if link_date.tzinfo is None:
                    link_date = link_date.replace(tzinfo=timezone.utc)
                if link_date > now + timedelta(days=365):
                    self.add(
                        "future_pe_link_timestamp", "medium", "Аномальная дата компиляции PE",
                        f"Метаданные {path} содержат дату компоновки {meta.get('link_date')}, которая находится в будущем. "
                        "Это может быть признаком модификации заголовка, сбоя часов или нестандартной сборки.",
                        nodes=[node_id], timestamp=node.get("first_seen"),
                        evidence={"artifact": "PE metadata", "details": f"{path} · link_date={meta.get('link_date')}"},
                        mitre=["T1070.006"], recommendation="Проверить подпись и сравнить временные метки PE с MFT.",
                        dedupe=f"future_link|{node_id}", methods=["Metadata Analysis", "Temporal Analysis"], cap=20,
                    )

        seen_urls: set[str] = set()
        host_evidence: dict[str, list[dict[str, Any]]] = defaultdict(list)
        for record in self.records:
            fields = [str(record.get(k) or "") for k in ("cmdline", "evidence", "path2", "remote", "summary")]
            attrs_text = json.dumps(record.get("attrs") or {}, ensure_ascii=False)
            for url in _rm_urls(" ".join([*fields, attrs_text])):
                key = url.lower()
                if key in seen_urls or len(seen_urls) > 4000:
                    continue
                seen_urls.add(key)
                host = _url_host(url)
                if not host:
                    continue
                host_evidence[host].append(record)
                if _is_ip(host):
                    self.add(
                        "url_ip_literal", "medium", "URL с IP-адресом вместо домена",
                        f"Обнаружен URL, использующий IP-адрес напрямую: {url[:300]}. "
                        "Это часто применяется для обхода DNS-блокировок и в C2-инфраструктуре.",
                        nodes=record.get("node_ids") or [], timestamp=record.get("timestamp"),
                        evidence=self._evidence(record, url),
                        mitre=["T1071.001", "T1090"], recommendation="Проверить владельца IP, порт, процесс и время соединения.",
                        dedupe=f"url_ip|{host}|{sha1_text(url)[:14]}",
                        methods=["URL Analysis", "Network Behavior Analysis", "Reputation Analysis"], cap=30,
                    )
                    continue
                if not _valid_domain(host):
                    continue
                tld = host.rsplit(".", 1)[-1]
                executable_path = urlsplit(url).path.lower().endswith(SUPPORTED_URL_EXTS)
                risks = []
                if "xn--" in host:
                    risks.append("punycode-домен")
                if tld in SUSPICIOUS_TLDS:
                    risks.append(f"подозрительная зона .{tld}")
                if "@" in urlsplit(url).netloc:
                    risks.append("учётные данные в URL")
                if executable_path:
                    risks.append("ссылка на исполняемый файл/архив")
                if len(risks) >= 2 or (executable_path and tld in SUSPICIOUS_TLDS):
                    self.add(
                        "url_suspicious_indicator", "high" if len(risks) >= 2 else "medium",
                        "Подозрительный URL",
                        f"URL {url[:300]} имеет признаки: {', '.join(risks)}. "
                        "Проверьте, открывался ли он, и был ли скачан/запущен файл.",
                        nodes=record.get("node_ids") or [], timestamp=record.get("timestamp"),
                        evidence=self._evidence(record, url),
                        mitre=["T1566.001", "T1204.002", "T1583.001"],
                        recommendation="Не открывать ссылку; проверить DNS/прокси-логи и загрузки пользователя.",
                        dedupe=f"url_risk|{sha1_text(url)[:16]}",
                        methods=["URL Analysis", "Reputation Analysis", "String Analysis"], cap=30,
                    )
            remote_field = str(record.get("remote") or "").strip().lower().rstrip(".")
            if remote_field and "://" not in remote_field and _valid_domain(remote_field):
                host_evidence[remote_field].append(record)

        # DGA / DNS-tunnel-like hostnames based on label length, entropy, digits,
        # vowel ratio and depth. Known two-label public domains are not flagged.
        scored: list[tuple[int, str, list[str], dict[str, float]]] = []
        for host, recs in host_evidence.items():
            labels = host.split(".")
            if len(labels) < 3 or len(host) < 20:
                continue
            main = max(labels[:-1], key=len)
            if len(main) < 14:
                continue
            entropy = _shannon(main)
            digits = sum(ch.isdigit() for ch in main) / len(main)
            vowels = sum(ch in "aeiou" for ch in main) / len(main)
            score = 0
            if len(main) >= 20:
                score += 1
            if len(main) >= 16 and entropy >= 3.7:
                score += 2
            if len(main) >= 12 and digits >= 0.25:
                score += 1
            if len(main) >= 16 and vowels < 0.20:
                score += 1
            if len(labels) >= 4 and len(host) >= 45:
                score += 2
            if labels[-1] in SUSPICIOUS_TLDS:
                score += 1
            if score >= 4:
                scored.append((score, host, labels, {"entropy": entropy, "digits": digits, "vowels": vowels}))
        for score, host, labels, values in sorted(scored, reverse=True)[:15]:
            recs = host_evidence[host]
            first = recs[0]
            self.add(
                "domain_dga_or_tunnel", "medium",
                "Домен похож на DGA или DNS-tunneling",
                f"Домен {host} имеет длинную метку ({len(max(labels[:-1], key=len))} симв.), "
                f"энтропию {values['entropy']:.2f}, долю цифр {values['digits']:.0%} и глубину {len(labels)}. "
                "Это эвристика, а не подтверждение: проверьте DNS-ответы, частоту и процесс-инициатор.",
                nodes=first.get("node_ids") or [], timestamp=first.get("timestamp"),
                evidence=self._evidence(first, f"{host} · score={score} · entropy={values['entropy']:.2f}"),
                mitre=["T1568.002", "T1071.004", "T1572"],
                recommendation="Проверить DNS-журналы, ответы, периодичность и репутацию домена во внешней TI.",
                dedupe=f"dga|{host}", methods=["DNS Analysis", "Network Entropy Analysis", "Statistical Analysis"], cap=15,
            )

    # ------------------------------------------------------------------
    # 3. Network flow and beaconing
    # ------------------------------------------------------------------
    def _network_flow_and_beacons(self) -> None:
        flows: dict[tuple[str, str], dict[str, Any]] = {}
        for record in self.records:
            if record.get("artifact") != "SRUM (NetworkUsages)":
                continue
            attrs = record.get("attrs") or {}
            sent = _as_int(attrs.get("bytes_sent"))
            recv = _as_int(attrs.get("bytes_received"))
            if not sent and not recv:
                match = re.search(r"sent=(\d+)\s+recv=(\d+)", str(record.get("evidence") or ""))
                if match:
                    sent, recv = int(match.group(1)), int(match.group(2))
            app_name = str(attrs.get("exe") or record.get("path") or record.get("process") or record.get("name") or "unknown")
            key = (str(record.get("host") or ""), app_name.casefold())
            bucket = flows.setdefault(key, {"name": app_name, "sent": 0, "recv": 0, "recs": []})
            bucket["sent"] += sent
            bucket["recv"] += recv
            bucket["recs"].append(record)
        for (_, _), flow in flows.items():
            sent, recv = flow["sent"], flow["recv"]
            name = basename(flow["name"]).casefold()
            if name in BENIGN_CLOUD_PROCESSES or sent < 50 * 1024 * 1024:
                continue
            if sent < recv * 3 or sent < (sent + recv) * 0.75:
                continue
            first = flow["recs"][0]
            self.add(
                "srum_outbound_anomaly", "medium", "Аномальный исходящий трафик по SRUM",
                f"Процесс {flow['name']} суммарно отправил {sent / 1048576:.1f} МБ и получил {recv / 1048576:.1f} МБ "
                "по данным SRUM NetworkUsages. Сильный перекос в отправку может указывать на эксфильтрацию, "
                "но также встречается у резервного копирования и синхронизации.",
                nodes=first.get("node_ids") or [], timestamp=first.get("timestamp"),
                evidence=self._evidence(first, f"{flow['name']} · sent={sent} recv={recv} · rows={len(flow['recs'])}"),
                mitre=["T1041", "T1048"], recommendation="Проверить получателя, период, процесс и легитимность объёма; при необходимости ограничить сеть.",
                dedupe=f"srum_out|{first.get('host')}|{name}", methods=["Flow Analysis", "Statistical Analysis", "Anomaly Detection"], cap=15,
            )

        groups: dict[tuple[str, str, str], list[tuple[datetime, dict[str, Any]]]] = defaultdict(list)
        for record in self.records:
            ts = parse_timestamp(record.get("timestamp"))
            if not ts:
                continue
            artifact = str(record.get("artifact") or "")
            action = str(record.get("action") or "")
            remote = str(record.get("remote") or "").strip()
            actor = ""
            if action in {"CONNECT", "DNS"} and remote:
                if remote.lower().startswith(("http://", "https://")):
                    remote = _url_host(remote)
                actor = basename(str(record.get("process") or (record.get("attrs") or {}).get("exe") or "")).casefold()
                actor = actor or action.lower()
            elif record.get("artifact") == "UAC HTTP access" and action == "HTTP_REQUEST":
                attrs = record.get("attrs") or {}
                remote = str(attrs.get("source_ip") or "").strip()
                if not remote:
                    match = IPV4_RE.search(str(record.get("evidence") or ""))
                    remote = match.group(0) if match else ""
                actor = "http:" + str(attrs.get("path") or record.get("title") or "").split("?", 1)[0]
            elif artifact == "UAC network" and action == "NETWORK":
                attrs = record.get("attrs") or {}
                if str(attrs.get("state") or "").upper() == "LISTEN":
                    continue
                peer = str(attrs.get("peer") or "")
                match = IPV4_RE.search(peer)
                remote = match.group(0) if match else ""
                actor = _uac_proc_name(record) or "network"
            else:
                continue
            if not remote or remote.lower() in {"localhost", "127.0.0.1", "::1"}:
                continue
            if actor in BEACON_SKIP_ACTORS:
                continue
            groups[(str(record.get("host") or ""), actor, remote.lower())].append((ts, record))

        for (host, actor, remote), events in groups.items():
            if len(events) < 6:
                continue
            times = sorted({event[0] for event in events})
            deltas = [(b - a).total_seconds() for a, b in zip(times, times[1:]) if (b - a).total_seconds() > 0]
            if len(deltas) < 5:
                continue
            median = statistics.median(deltas)
            if not (10 <= median <= 6 * 3600):
                continue
            if (times[-1] - times[0]).total_seconds() < median * 4:
                continue
            deviations = [abs(delta - median) / median for delta in deltas]
            regular_fraction = sum(dev <= 0.30 for dev in deviations) / len(deviations)
            mad_ratio = statistics.median(deviations)
            mean = statistics.fmean(deltas)
            cv = statistics.pstdev(deltas) / mean if mean else 9.0
            if regular_fraction < 0.60 or (mad_ratio > 0.30 and cv > 0.40):
                continue
            first_record = events[0][1]
            self.add(
                "periodic_network_beacon", "medium", "Периодические сетевые обращения (возможный beaconing)",
                f"Для {actor or 'процесса'} → {remote} обнаружено {len(events)} событий с медианным интервалом "
                f"{median:.0f} с; {regular_fraction:.0%} интервалов укладываются в ±30% от медианы. "
                "Регулярность может быть как C2-маяком, так и штатным мониторингом/health-check; проверьте контекст.",
                nodes=first_record.get("node_ids") or [], timestamp=first_record.get("timestamp"),
                evidence=self._evidence(first_record, f"{actor} → {remote} · events={len(events)} · median={median:.1f}s · regular={regular_fraction:.0%} · cv={cv:.2f}"),
                mitre=["T1071", "T1571", "T1102"],
                recommendation="Сопоставить процесс, домен/IP и расписание с легитимной задачей; проверить полезную нагрузку и длительность сессии.",
                dedupe=f"beacon|{host}|{actor}|{remote}",
                methods=["Beaconing Detection", "Temporal Analysis", "Frequency Analysis", "Network Behavior Analysis"], cap=15,
            )

    # ------------------------------------------------------------------
    # 4. HTTP protocol/payload and Linux behavior
    # ------------------------------------------------------------------
    def _protocol_and_payloads(self) -> None:
        traversal = re.compile(r"(?:\.\./|%2e%2e|/etc/passwd|win\.ini|/proc/self/environ)", re.IGNORECASE)
        sqli = re.compile(r"(?:union(?:\s+all)?\s+select|information_schema|sleep\(\d+\)|benchmark\(|xp_cmdshell|['\"]\s+or\s+['\"]?\d)", re.IGNORECASE)
        exploit = re.compile(r"(?:/\.env(?:$|[/?])|/\.git/config|/wp-admin|/phpmyadmin|/vendor/phpunit|/cgi-bin/|/actuator/|/shell\.(?:php|jsp|aspx)|/cmd\.(?:php|jsp|aspx)|/eval-stdin\.php|/boaform/|/GponForm/|/\.well-known/\.\./)", re.IGNORECASE)
        for record in self.records:
            if record.get("artifact") != "UAC HTTP access" and record.get("action") != "HTTP_REQUEST":
                continue
            attrs = record.get("attrs") or {}
            ip = str(attrs.get("source_ip") or "").strip()
            if not ip:
                match = IPV4_RE.search(str(record.get("evidence") or ""))
                ip = match.group(0) if match else ""
            if ip in {"", "127.0.0.1", "::1"}:
                continue
            path = str(attrs.get("path") or record.get("title") or "")
            method = str(attrs.get("method") or "").upper()
            agent = str(attrs.get("agent") or "")
            alert_kind = ""
            severity = "medium"
            if sqli.search(path):
                alert_kind, severity = "SQL-инъекция", "high"
            elif traversal.search(path):
                alert_kind, severity = "path traversal / чтение файлов", "high"
            elif "${jndi:" in path.lower():
                alert_kind, severity = "Log4Shell/JNDI", "high"
            elif exploit.search(path):
                alert_kind, severity = "известный эксплойт/webshell-путь", "high"
            if alert_kind:
                self.add(
                    "http_payload_anomaly", severity, f"HTTP: {alert_kind}",
                    f"Запрос от {ip}: {method} {path[:240]}. Обнаружены признаки {alert_kind}. "
                    "Проверьте ответ сервера, тело запроса и последующие действия.",
                    nodes=record.get("node_ids") or [], timestamp=record.get("timestamp"),
                    evidence=self._evidence(record, f"{ip} {method} {path[:300]} · {alert_kind}"),
                    mitre=["T1190", "T1059", "T1505.003"],
                    recommendation="Проверить WAF/access-логи, тело запроса и файлы веб-приложения; при подтверждении изолировать сервер.",
                    dedupe=f"httppayload|{record.get('host')}|{ip}|{alert_kind}|{sha1_text(path)[:12]}",
                    methods=["Protocol Anomaly Detection", "Payload Analysis", "String Analysis", "URL Analysis"], cap=30,
                )
            ua_match = TOOL_UA_RE.search(agent)
            if ua_match and not re.match(r"(?:python-requests|sqlmap|nikto|gobuster|ffuf|nmap|curl)", agent.strip(), re.IGNORECASE):
                self.add(
                    "http_tooling_extended", "medium", "Инструмент сканирования/эксплуатации HTTP",
                    f"IP {ip} использует User-Agent «{agent[:200]}» ({ua_match.group(0)}). "
                    "Обращения автоматизированного инструмента к приложению требуют проверки.",
                    nodes=record.get("node_ids") or [], timestamp=record.get("timestamp"),
                    evidence=self._evidence(record, f"{ip} · {method} {path[:220]} · UA={agent[:200]}"),
                    mitre=["T1595", "T1190"], recommendation="Сопоставить IP с санкционированным сканированием или заблокировать источник.",
                    dedupe=f"httptool2|{record.get('host')}|{ip}|{ua_match.group(0).casefold()}",
                    methods=["Protocol Anomaly Detection", "Reputation Analysis", "Frequency Analysis"], cap=20,
                )

    def _linux_behavior(self) -> None:
        privileged_groups = {"sudo", "admin", "adm", "wheel", "docker", "lxd", "disk"}
        detected_rule_re = {
            "UAC accounts": {"GROUP": "linux_privileged_group", "SSH_KEY": "linux_authorized_key"},
            "UAC processes": {"PROCESS": "linux_process_from_temp"},
            "UAC auth": {"SUDO": "linux_sudo_shell_escape"},
            "UAC network": {"NETWORK": "linux_suspicious_network"},
        }
        for record in self.records:
            artifact = str(record.get("artifact") or "")
            action = str(record.get("action") or "")
            attrs = record.get("attrs") or {}
            nodes = record.get("node_ids") or []
            if artifact == "UAC accounts" and action == "GROUP":
                group = str(attrs.get("group") or "").casefold()
                member = str(attrs.get("member") or record.get("user") or "?")
                if group in privileged_groups:
                    self.add(
                        "linux_privileged_group", "medium", "Учётная запись в привилегированной группе Linux",
                        f"Пользователь {member} входит в группу {group}. Для sudo, docker, disk и lxd это фактически "
                        "повышение привилегий; проверьте, действительно ли членство необходимо.",
                        nodes=nodes, timestamp=record.get("timestamp"), evidence=self._evidence(record, f"{member} → {group}"),
                        mitre=["T1098", "T1548.003"], recommendation="Сверить членство с инвентаризацией администраторов и политикой доступа.",
                        dedupe=f"linux_group|{record.get('host')}|{member}|{group}",
                        methods=["Privilege Escalation Analysis", "Account Behavior Analysis", "Persistence Analysis"], cap=25,
                    )
            elif artifact == "UAC accounts" and action == "SSH_KEY":
                keys = _as_int(attrs.get("keys"))
                if keys > 0:
                    user = str(record.get("user") or "")
                    severity = "high" if user == "root" else "low"
                    self.add(
                        "linux_authorized_key", severity, "SSH-ключ в authorized_keys",
                        f"Для пользователя {user or '?'} обнаружено ключей: {keys}. "
                        + ("Ключ root — критичный механизм удалённого доступа." if user == "root" else
                           "Проверьте владельца ключа и дату добавления; неизвестный ключ может быть точкой входа."),
                        nodes=nodes, timestamp=record.get("timestamp"), evidence=self._evidence(record, f"authorized_keys {user or '?'} keys={keys}"),
                        mitre=["T1098.004", "T1078.003"], recommendation="Сверить отпечатки ключей с известными администраторами, удалить лишние.",
                        dedupe=f"linux_key|{record.get('host')}|{user}", methods=["Persistence Analysis", "Account Behavior Analysis"], cap=20,
                    )
            cmd = str(attrs.get("command") or record.get("evidence") or "")
            if artifact == "UAC auth" and action == "SUDO" and LINUX_GTFOBINS.search(cmd):
                self.add(
                    "linux_sudo_shell_escape", "medium", "Потенциальный выход из ограниченного sudo",
                    f"Команда sudo «{truncate(cmd, 300)}» использует оболочку или известный GTFOBins-бинарник. "
                    "Если пользователю разрешён только ограниченный набор команд, это может дать root.",
                    nodes=[n for n in nodes if n] or [self._host_id(record)], timestamp=record.get("timestamp"),
                    evidence=self._evidence(record, cmd[:400]), mitre=["T1548.003"],
                    recommendation="Проверить sudoers и реальные команды пользователя; ограничить NOPASSWD/оболочки.",
                    dedupe=f"sudo_escape|{record.get('host')}|{sha1_text(cmd)[:14]}",
                    methods=["Privilege Escalation Analysis", "String Analysis", "Persistence Analysis"], cap=25,
                )
            if artifact in {"UAC processes", "UAC auth", "UAC cron", "UAC services"}:
                exe = str(attrs.get("executable") or attrs.get("exe") or "")
                if artifact == "UAC processes" and (
                        any(x in exe for x in ("/tmp/", "/dev/shm/", "/var/tmp/")) or
                        any(x in cmd for x in ("/tmp/", "/dev/shm/", "/var/tmp/")) or "(deleted)" in cmd):
                    self.add(
                        "linux_process_from_temp", "high", "Процесс Linux из временного каталога или удалённый бинарник",
                        f"Процесс {record.get('title') or ''} запущен из /tmp, /dev/shm, /var/tmp или исполняет удалённый файл: "
                        f"{truncate(cmd, 400)}. Это типично для вредоносной нагрузки и web shell.",
                        nodes=nodes or [self._host_id(record)], timestamp=record.get("timestamp"),
                        evidence=self._evidence(record, cmd[:400]), mitre=["T1036.005", "T1059.004"],
                        recommendation="Собрать файл и хеш до перезагрузки, проверить родителя, cron/systemd и сетевые соединения.",
                        dedupe=f"lin_temp_proc|{record.get('host')}|{record.get('id')}",
                        methods=["Process Behavior Analysis", "File System Behavior Analysis", "Metadata Analysis"], cap=30,
                    )
                defense = LINUX_DEFENSE_RE.search(cmd)
                if defense:
                    self.add(
                        "linux_defense_evasion", "high", "Ослабление защиты или очистка следов Linux",
                        f"Команда содержит признак обхода защиты/уничтожения следов: «{defense.group(0)}». "
                        f"Контекст: {truncate(cmd, 400)}",
                        nodes=nodes or [self._host_id(record)], timestamp=record.get("timestamp"),
                        evidence=self._evidence(record, cmd[:400]), mitre=["T1562.001", "T1070.006"],
                        recommendation="Проверить, кто выполнял команду, и восстановить политики аудита/межсетевого экрана.",
                        dedupe=f"lin_defense|{record.get('host')}|{sha1_text(cmd)[:14]}",
                        methods=["Defense Evasion Analysis", "String Analysis", "Process Behavior Analysis"], cap=25,
                    )
            if artifact == "UAC network" and action == "NETWORK":
                state = str(attrs.get("state") or "").upper()
                local = str(attrs.get("local") or "")
                peer = str(attrs.get("peer") or "")
                proc_name = _uac_proc_name(record)
                if state == "LISTEN" and re.match(r"^(?:0\.0\.0\.0|\[::\]|\*|:::)[:\]]", local):
                    if proc_name in LINUX_SUSPICIOUS_PROCS or any(x in local for x in ("/http.server", "/SimpleHTTPServer")):
                        self.add(
                            "linux_wildcard_listener", "medium", "Подозрительный процесс слушает все интерфейсы",
                            f"Процесс {proc_name or '?'} слушает {local} на всех интерфейсах. "
                            "Для интерпретаторов, netcat и временных HTTP-серверов это требует проверки.",
                            nodes=nodes or [self._host_id(record)], timestamp=record.get("timestamp"),
                            evidence=self._evidence(record, f"LISTEN {local} · {attrs.get('process', '')}"[:400]),
                            mitre=["T1571", "T1049"], recommendation="Проверить, кому нужен порт, и ограничить прослушивание localhost/файрволом.",
                            dedupe=f"lin_listen|{record.get('host')}|{local}|{proc_name}",
                            methods=["Network Behavior Analysis", "Process Behavior Analysis", "Anomaly Detection"], cap=20,
                        )
                elif state != "LISTEN":
                    peer_ip = (IPV4_RE.search(peer) or [None])[0]
                    if peer_ip and is_public_ip(peer_ip) and proc_name in LINUX_SUSPICIOUS_PROCS:
                        self.add(
                            "linux_suspicious_outbound", "high", "Исходящее соединение подозрительного Linux-процесса",
                            f"Процесс {proc_name} удерживает соединение с публичным адресом {peer}. "
                            "Сопоставьте имя процесса, путь и время со штатными задачами.",
                            nodes=nodes or [self._host_id(record)], timestamp=record.get("timestamp"),
                            evidence=self._evidence(record, f"{local} → {peer} · {attrs.get('process', '')}"[:400]),
                            mitre=["T1071", "T1041"], recommendation="Проверить процесс, его родителя и трафик; при подтверждении изолировать хост.",
                            dedupe=f"lin_out|{record.get('host')}|{proc_name}|{peer_ip}",
                            methods=["Network Behavior Analysis", "Flow Analysis", "Process Behavior Analysis"], cap=20,
                        )

    # ------------------------------------------------------------------
    # 5. File-system bursts and ransomware-like notes
    # ------------------------------------------------------------------
    def _filesystem_bursts_and_ransom_notes(self) -> None:
        buckets: dict[tuple[str, int], set[str]] = defaultdict(set)
        first_records: dict[tuple[str, int], dict[str, Any]] = {}
        for record in self.records:
            if record.get("artifact") != "USN Journal" or record.get("action") != "USN":
                continue
            ts = parse_timestamp(record.get("timestamp"))
            if not ts:
                continue
            name = basename(str(record.get("path") or record.get("name") or ""))
            ext = extension(name)
            if ext not in RANSOM_EXTS:
                continue
            reasons = (record.get("attrs") or {}).get("reasons") or []
            if isinstance(reasons, str):
                reasons = [reasons]
            if not any(r in {"RENAME_NEW_NAME", "FILE_CREATE", "DATA_EXTEND", "DATA_OVERWRITE"} for r in reasons):
                continue
            bucket_key = (str(record.get("host") or ""), int(ts.timestamp() // 600))
            buckets[bucket_key].add(name.casefold())
            first_records.setdefault(bucket_key, record)
        for (host, _bucket), names in buckets.items():
            if len(names) < 3:
                continue
            first = first_records[(host, _bucket)]
            self.add(
                "mass_file_encryption", "high", "Массовое переименование в зашифрованные файлы",
                f"За 10 минут зафиксировано {len(names)} уникальных файлов с расширениями, характерными "
                "для шифрования/вымогателей: " + ", ".join(sorted(ext for ext in {extension(n) for n in names})[:8]) + ".",
                nodes=first.get("node_ids") or [], timestamp=first.get("timestamp"),
                evidence=self._evidence(first, f"{len(names)} файлов: " + ", ".join(sorted(names)[:8])),
                mitre=["T1486", "T1485"], recommendation="Немедленно изолировать хост, остановить шифрование и проверить теневые копии/резервные копии.",
                dedupe=f"ransom_burst|{host}|{_bucket}",
                methods=["File System Behavior Analysis", "Frequency Analysis", "Anomaly Detection", "Temporal Analysis"], cap=15,
            )

        sources = self.g.mft_sources
        rows = self.g.mft_entries
        for row in rows:
            try:
                entry, _parent, _seq, name, ext, _size, in_use, is_dir, _has_ads, is_ads, *_rest = row
                flags, zone, parent_path, source_idx = row[18], row[19], str(row[20] or ""), int(row[21])
            except (IndexError, TypeError, ValueError):
                continue
            if not in_use or is_dir or is_ads:
                continue
            if extension(str(name or "")) not in {".txt", ".html", ".htm", ".hta", ".rtf", ".readme"}:
                continue
            if not RANSOM_NOTE_RE.search(str(name or "").rsplit(".", 1)[0]):
                continue
            source = sources[source_idx] if 0 <= source_idx < len(sources) else {}
            host = str(source.get("host") or "")
            full = (parent_path.rstrip("\\") + "\\" + str(name)).replace("/", "\\")
            low = full.casefold()
            if any(marker in low for marker in ("\\windows\\", "\\program files", "\\winsxs\\", "\\servicing\\")):
                continue
            host_node = self.g.get_node_by_key("Host", host.casefold()) if host else None
            if not host_node:
                continue
            self.add(
                "ransom_note_mft", "high", "MFT: файл-записка программы-вымогателя",
                f"В MFT присутствует файл «{name}» по пути {full}; имя соответствует типовой записке "
                "с требованиями восстановления/расшифровки. Проверьте соседние файлы и расширения.",
                nodes=[host_node["id"]], timestamp=to_iso(row[10] or row[14]) or None,
                evidence={"artifact": "MFT", "source": source.get("path"), "details": f"MFT entry {entry} · {full}"},
                mitre=["T1486", "T1491.001"], recommendation="Собрать записку как доказательство, проверить журнал USN/защиту и наличие резервных копий.",
                dedupe=f"ransom_note|{host}|{full.casefold()}",
                methods=["File System Behavior Analysis", "String Analysis", "Metadata Analysis"], cap=15,
            )

    # ------------------------------------------------------------------
    # 6. Lineage anomalies / command-based privilege & defense evasion
    # ------------------------------------------------------------------
    def _lineage_and_anomalies(self) -> None:
        pair_counts = Counter()
        for record in self.records:
            if record.get("action") == "PROCESS_START" and record.get("parent") and record.get("process"):
                pair_counts[(str(record.get("parent")).casefold(), str(record.get("process")).casefold())] += 1
        for record in self.records:
            action = str(record.get("action") or "")
            cmd = str(record.get("cmdline") or record.get("evidence") or "")
            if not cmd:
                continue
            if WINDOWS_UAC_BYPASS_RE.search(cmd):
                self.add(
                    "windows_uac_bypass_command", "high", "Команда обхода UAC через auto-elevated компонент",
                    f"Команда содержит признаки UAC bypass (fodhelper/computerdefaults/sdclt и ms-settings): {truncate(cmd, 400)}",
                    nodes=record.get("node_ids") or [], timestamp=record.get("timestamp"),
                    evidence=self._evidence(record, cmd[:400]), mitre=["T1548.002"],
                    recommendation="Проверить ветку HKCU\\Software\\Classes\\ms-settings, родительский процесс и пользователя.",
                    dedupe=f"uacbypass|{record.get('host')}|{sha1_text(cmd)[:14]}",
                    methods=["Privilege Escalation Analysis", "Registry Analysis", "String Analysis"], cap=20,
                )
            if WINDOWS_DEFENSE_CMD_RE.search(cmd):
                self.add(
                    "windows_defense_acl_tamper", "high", "Изменение прав на защищённые каталоги Windows",
                    f"Команда меняет владельца/ACL защищённого каталога: {truncate(cmd, 400)}. "
                    "Это может быть подготовкой к отключению Defender или подмене системных файлов.",
                    nodes=record.get("node_ids") or [], timestamp=record.get("timestamp"),
                    evidence=self._evidence(record, cmd[:400]), mitre=["T1222.001", "T1562.001"],
                    recommendation="Проверить, кто запускал команду, и восстановить исходные права/целостность.",
                    dedupe=f"acl_tamper|{record.get('host')}|{sha1_text(cmd)[:14]}",
                    methods=["Defense Evasion Analysis", "String Analysis", "Process Behavior Analysis"], cap=20,
                )
            if action == "PROCESS_START":
                parent = str(record.get("parent") or "")
                child = basename(str(record.get("process") or "")).casefold()
                parent_base = basename(parent).casefold()
                if child in SHELL_CHILDREN and parent_base not in {"explorer.exe", "cmd.exe", "powershell.exe", "pwsh.exe", "winword.exe", "excel.exe", "powerpnt.exe", "outlook.exe", "w3wp.exe"}:
                    if parent_base in {"winword.exe", "excel.exe", "powerpnt.exe", "outlook.exe", "w3wp.exe", "httpd.exe", "apache.exe", "nginx.exe", "php-cgi.exe", "spoolsv.exe", "sqlservr.exe"}:
                        continue  # already covered by the dedicated lineage rules
                    if path_is_temp(parent) or any(marker in parent.casefold() for marker in ("\\temp\\", "\\downloads\\", "\\users\\public\\")):
                        self.add(
                            "temp_parent_spawns_shell", "high", "Временный/загруженный родитель породил интерпретатор",
                            f"Процесс {parent_base} из {parent} запустил {child}. "
                            "Приложения из Temp/Downloads/Public обычно не должны порождать cmd/PowerShell/mshta.",
                            nodes=record.get("node_ids") or [], timestamp=record.get("timestamp"),
                            evidence=self._evidence(record, f"{parent} → {record.get('process')} · {truncate(cmd, 300)}"),
                            mitre=["T1059", "T1204.002", "T1036.005"],
                            recommendation="Проверить родительский файл, его подпись/хеш, дочерние процессы и сетевые соединения.",
                            dedupe=f"tempspawn|{record.get('host')}|{parent_base}|{child}|{record.get('user')}",
                            methods=["Process Behavior Analysis", "Anomaly Detection", "Sequence Analysis"], cap=25,
                        )

    # ------------------------------------------------------------------
    # 7. Sequence analysis, correlation, temporal analysis, scoring
    # ------------------------------------------------------------------
    def _sequences_and_correlations(self) -> None:
        # (a) Multiple persistence mechanisms on one host.
        persistence_types = {
            "service": re.compile(r"suspicious_service|linux_service_user_path|linux_service_suspicious|cron_suspicious"),
            "task": re.compile(r"suspicious_task|linux_cron_suspicious|linux_at_job|linux_profile_persistence"),
            "autorun": re.compile(r"suspicious_autorun"),
            "wmi": re.compile(r"wmi_persistence"),
            "startup": re.compile(r"mft_startup_file"),
            "ld_preload": re.compile(r"linux_ld_preload"),
            "ssh": re.compile(r"linux_authorized_key|linux_pam_exec"),
            "account": re.compile(r"account_created|linux_extra_root|privileged_group_change|linux_privileged_group"),
        }
        by_host: dict[str, dict[str, list[dict[str, Any]]]] = defaultdict(lambda: defaultdict(list))
        for finding in list(self.g.findings.values()):
            host = self._host_for_finding(finding)
            if not host:
                continue
            for kind, regex in persistence_types.items():
                if regex.search(str(finding.get("rule_id") or "")):
                    by_host[host.casefold()][kind].append(finding)
        for host_low, kinds in by_host.items():
            present = {kind: items for kind, items in kinds.items() if items}
            host_node = self.g.get_node_by_key("Host", host_low)
            if not host_node:
                continue
            if len(present) >= 3:
                node_ids = [host_node["id"]]
                details = []
                for kind, items in present.items():
                    details.append(f"{kind}: " + ", ".join(sorted({str(x.get('title')) for x in items})[:3]))
                    for finding in items[:2]:
                        for nid in finding.get("node_ids") or []:
                            if nid not in node_ids and len(node_ids) < 12:
                                node_ids.append(nid)
                self.add(
                    "multi_persistence_mechanisms", "high", "Несколько механизмов персистентности на хосте",
                    f"На хосте одновременно обнаружено {len(present)} типов закрепления: {', '.join(sorted(present))}. "
                    "Совокупность разных механизмов повышает уверенность в целенаправленном закреплении.",
                    nodes=node_ids, timestamp=None,
                    evidence={"artifact": "Correlation", "host": host_node.get("label"),
                              "details": truncate("; ".join(details), 800)},
                    mitre=["T1547", "T1543", "T1053", "T1098"],
                    recommendation="Составить инвентарь всех механизмов, сохранить их конфигурации и удалять только после сбора доказательств.",
                    dedupe=f"multipersistence|{host_low}",
                    methods=["Persistence Analysis", "Correlation Analysis", "Sequence Analysis"], cap=10,
                )

            # (b) Multi-stage host activity across execution/access/evasion/persistence.
            categories: dict[str, set[str]] = defaultdict(set)
            for finding in self.g.findings.values():
                if finding.get("rule_id") == "multi_stage_host_activity":
                    continue
                f_host = self._host_for_finding(finding)
                if not f_host or f_host.casefold() != host_low:
                    continue
                rule = str(finding.get("rule_id") or "")
                if re.search(r"powershell|exec_from_user|known_offensive|suspicious_service|suspicious_task|office_spawn|webserver_spawn|service_spawn|usn_suspicious|lnk_suspicious|vulnerable_winrar|base64|url_|domain_dga|periodic_|encoded_|antivm", rule):
                    categories["execution/delivery"].add(rule)
                if re.search(r"suspicious_service|suspicious_task|suspicious_autorun|wmi_persistence|mft_startup|linux_cron|linux_service_user_path|linux_profile|linux_ld_preload|linux_pam_exec|linux_authorized_key", rule):
                    categories["persistence"].add(rule)
                if re.search(r"defender|event_log|anti_forensics|logclear|defense|uac_bypass|acl_tamper", rule):
                    categories["defense_evasion"].add(rule)
                if re.search(r"credential|lsass|account_|group_|privileged|explicit_cred|external_logon|failed_logon|rdp_logon|linux_extra_root|linux_privileged", rule):
                    categories["access/credentials"].add(rule)
            if len(categories) >= 3:
                self.add(
                    "multi_stage_host_activity", "high", "Многоэтапная активность на хосте",
                    f"На хосте присутствуют находки из {len(categories)} направлений: "
                    + "; ".join(f"{cat} ({len(rules)} правил)" for cat, rules in sorted(categories.items()))
                    + ". Это корреляционный сигнал, а не доказательство единой атаки; проверьте время и причинно-следственные связи.",
                    nodes=[host_node["id"]], timestamp=None,
                    evidence={"artifact": "Correlation", "host": host_node.get("label"),
                              "details": "; ".join(f"{k}: {', '.join(sorted(v)[:6])}" for k, v in sorted(categories.items()))[:1200]},
                    mitre=["T1059", "T1547", "T1562", "T1078"],
                    recommendation="Восстановить хронологию по хосту, связать находки по объектам и проверить, не являются ли они разрозненной легитимной активностью.",
                    dedupe=f"multistage|{host_low}", methods=["Sequence Analysis", "Correlation Analysis", "Heuristic Scoring"], cap=10,
                )

        # (c) Browser/other download followed by execution of the same file.
        downloads = [r for r in self.records if r.get("action") == "DOWNLOADED" and r.get("path") and r.get("timestamp")]
        executions = [r for r in self.records if r.get("action") in {"PROCESS_START", "EXECUTED"}
                      and r.get("path") and extension(str(r.get("path"))) in {".exe", ".dll", ".scr", ".msi", ".ps1", ".bat", ".cmd", ".vbs", ".js", ".hta", ".lnk"}
                      and r.get("timestamp")]
        downloads.sort(key=lambda r: str(r.get("timestamp") or ""))
        for download in downloads:
            dts = parse_timestamp(download.get("timestamp"))
            if not dts:
                continue
            name = basename(str(download.get("path") or "")).casefold()
            dhost = str(download.get("host") or "").casefold()
            for execution in executions:
                if str(execution.get("host") or "").casefold() != dhost:
                    continue
                if basename(str(execution.get("path") or "")).casefold() != name:
                    continue
                ets = parse_timestamp(execution.get("timestamp"))
                if not ets or ets < dts or (ets - dts).total_seconds() > 7 * 86400:
                    continue
                self.add(
                    "downloaded_file_executed", "high", "Скачанный файл вскоре запущен",
                    f"Файл «{name}» был скачан {fmt_dt(download.get('timestamp'))} и запущен {fmt_dt(execution.get('timestamp'))}. "
                    "Проверьте источник загрузки, хеш и дочерние процессы.",
                    nodes=[*(download.get("node_ids") or []), *(execution.get("node_ids") or [])],
                    timestamp=execution.get("timestamp"),
                    evidence={"artifact": "Correlation", "host": execution.get("host"),
                              "details": f"download: {download.get('source')} {download.get('title')} → execution: {execution.get('title')} ({execution.get('path')})"[:900]},
                    mitre=["T1204.002", "T1105", "T1071.001"],
                    recommendation="Проверить, кто инициировал загрузку/запуск, и изолировать файл для анализа.",
                    dedupe=f"downloadexec|{dhost}|{download.get('id')}|{name}",
                    methods=["Sequence Analysis", "Correlation Analysis", "Process Behavior Analysis"], cap=20,
                )
                break

        # (d) Newly created account used for a later logon.
        created = [r for r in self.records if r.get("action") == "ACCOUNT_CREATE" and r.get("target_user") and r.get("timestamp")]
        logons = [r for r in self.records if r.get("action") == "LOGON" and (r.get("user") or r.get("target_user")) and r.get("timestamp")]
        for account in created:
            target = str(account.get("target_user") or "").rsplit("\\", 1)[-1].casefold()
            cts = parse_timestamp(account.get("timestamp"))
            if not target or not cts or target in {"defaultuser0", "defaultaccount", "wdagutilityaccount", "guest"}:
                continue
            for logon in logons:
                if str(logon.get("host") or "").casefold() != str(account.get("host") or "").casefold():
                    continue
                actor = str(logon.get("user") or logon.get("target_user") or "").rsplit("\\", 1)[-1].casefold()
                if actor != target:
                    continue
                lts = parse_timestamp(logon.get("timestamp"))
                if not lts or lts < cts or (lts - cts).total_seconds() > 7 * 86400:
                    continue
                remote_logon = str(logon.get("remote") or "")
                severity = "high" if (remote_logon and is_public_ip(remote_logon)) else "medium"
                self.add(
                    "new_account_used_for_logon", severity, "Новая учётная запись использована для входа",
                    f"Учётная запись {account.get('target_user')} создана {fmt_dt(account.get('timestamp'))}, "
                    f"после чего зафиксирован вход {fmt_dt(logon.get('timestamp'))}. Проверьте легитимность создания и входа.",
                    nodes=[*(account.get("node_ids") or []), *(logon.get("node_ids") or [])],
                    timestamp=logon.get("timestamp"),
                    evidence={"artifact": "Correlation", "host": account.get("host"),
                              "details": f"create: {account.get('title')} → logon: {logon.get('title')} ({logon.get('remote') or 'local'})"[:700]},
                    mitre=["T1136.001", "T1078", "T1078.002"],
                    recommendation="Сверить создание учётной записи с заявкой; проверить источник входа и действия пользователя.",
                    dedupe=f"acctlogon|{account.get('host')}|{account.get('id')}|{target}",
                    methods=["Sequence Analysis", "Correlation Analysis", "Account Behavior Analysis"], cap=20,
                )
                break

        # (e) Execution timestamp earlier than the file-creation timestamp.
        created_by_path: dict[str, tuple[datetime, dict[str, Any]]] = {}
        for node in self.g.nodes.values():
            if node.get("kind") not in {"Binary", "Script", "File"}:
                continue
            path = str((node.get("props") or {}).get("path") or "")
            created_raw = (node.get("props") or {}).get("created")
            cts = parse_timestamp(created_raw)
            if not path or not cts:
                continue
            key = str(node.get("host") or "").casefold() + "|" + path.replace("/", "\\").casefold()
            if key not in created_by_path or cts < created_by_path[key][0]:
                created_by_path[key] = (cts, {"node": node, "record": None})
        for record in self.records:
            if record.get("artifact") != "MFT":
                continue
            cts = parse_timestamp((record.get("attrs") or {}).get("Created"))
            path = str(record.get("path") or "")
            if not cts or not path:
                continue
            key = str(record.get("host") or "").casefold() + "|" + path.replace("/", "\\").casefold()
            if key not in created_by_path or cts < created_by_path[key][0]:
                created_by_path[key] = (cts, {"node": None, "record": record})
        exec_by_path: dict[str, tuple[datetime, dict[str, Any]]] = {}
        for record in self.records:
            if record.get("artifact") not in {"Prefetch", "Event Log (EVTX)"}:
                continue
            if record.get("action") not in {"EXECUTED", "PROCESS_START"}:
                continue
            ts = parse_timestamp(record.get("timestamp"))
            path = str(record.get("path") or "")
            if not ts or not path or not (record.get("artifact") == "Prefetch" or record.get("action") == "PROCESS_START"):
                continue
            key = str(record.get("host") or "").casefold() + "|" + path.replace("/", "\\").casefold()
            if key not in exec_by_path or ts < exec_by_path[key][0]:
                exec_by_path[key] = (ts, record)
        for key, (ets, exec_record) in exec_by_path.items():
            created_info = created_by_path.get(key)
            if not created_info:
                continue
            cts, origin = created_info
            if (ets + timedelta(seconds=600)).timestamp() <= cts.timestamp():
                source = origin.get("record") or {}
                self.add(
                    "temporal_exec_before_creation", "medium", "Время запуска раньше времени создания файла",
                    f"Событие запуска {fmt_dt(exec_record.get('timestamp'))} зафиксировано раньше MFT/Amcache-создания файла "
                    f"{fmt_dt(cts.isoformat().replace('+00:00', 'Z'))} для {exec_record.get('path')}. "
                    "Возможны подмена временных меток, копирование/восстановление или рассинхронизация часов.",
                    nodes=exec_record.get("node_ids") or [self._host_id(exec_record)], timestamp=exec_record.get("timestamp"),
                    evidence={"artifact": "Temporal analysis", "host": exec_record.get("host"), "source": source.get("source") or exec_record.get("source"),
                              "details": f"exec={exec_record.get('timestamp')} created={cts.isoformat()} path={exec_record.get('path')}"[:800]},
                    mitre=["T1070.006"], recommendation="Сверить $SI/$FN, журнал USN и системное время; проверить, не является ли запуск штатным обновлением.",
                    dedupe=f"temporalbirth|{key}", methods=["Temporal Analysis", "Metadata Analysis", "Correlation Analysis"], cap=25,
                )

        # (f) Events dated in the future (aggregated per host/artifact).
        now = parse_timestamp(now_iso())
        future: dict[tuple[str, str, str], list[dict[str, Any]]] = defaultdict(list)
        if now:
            for record in self.records:
                ts = parse_timestamp(record.get("timestamp"))
                if ts and (ts - now).total_seconds() > 86400:
                    future[(str(record.get("host") or ""), str(record.get("artifact") or ""), str(record.get("source") or ""))].append(record)
        for (_host, artifact, _source), recs in list(future.items())[:10]:
            first = recs[0]
            self.add(
                "future_timestamp_anomaly", "low", "События с датой в будущем",
                f"В артефакте {artifact} найдено {len(recs)} событий с временем позже времени сканирования более чем на сутки. "
                "Проверьте часовой пояс, сбои часов и возможную модификацию журналов/файлов.",
                nodes=first.get("node_ids") or [self._host_id(first)], timestamp=first.get("timestamp"),
                evidence=self._evidence(first, f"{len(recs)} событий; первое: {first.get('timestamp')}"),
                mitre=["T1070.006"], recommendation="Сверить время с NTP/часовым поясом хоста и другими артефактами.",
                dedupe=f"future_ts|{_host}|{artifact}|{_source}",
                methods=["Temporal Analysis", "Anomaly Detection"], cap=3,
            )


def fmt_dt(value: Any) -> str:
    return str(value or "—").replace("T", " ")[:19]


def run_advanced_heuristics(builder: Any) -> None:
    """Run all cross-artifact script-feasible heuristics once per scan."""
    AdvancedHeuristics(builder).run()
