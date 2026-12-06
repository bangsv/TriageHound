from __future__ import annotations

import re
from collections import defaultdict
from datetime import datetime, timedelta
from typing import Any, TYPE_CHECKING

from .graph import (
    SYSTEM_NAMES,
    basename,
    extension,
    path_is_system,
    path_is_temp,
    path_is_user_writable,
)
from .util import (
    parse_timestamp,
    sha1_text,
    to_iso,
    truncate,
)

if TYPE_CHECKING:  # pragma: no cover
    from .builder import Builder, Observation

DISCOVERY_TOOLS = {
    "whoami.exe", "net.exe", "net1.exe", "ipconfig.exe", "systeminfo.exe",
    "tasklist.exe", "quser.exe", "nltest.exe", "dsquery.exe", "adfind.exe",
    "arp.exe", "route.exe", "nslookup.exe", "ping.exe", "wmic.exe",
    "powershell.exe", "pwsh.exe", "hostname.exe", "query.exe", "klist.exe",
    "dir.exe", "tree.com", "where.exe", "ver.exe", "set.exe",
}

PRIVILEGED_GROUPS = {
    "administrators", "domain admins", "enterprise admins", "schema admins",
    "backup operators", "server operators", "account operators", "print operators",
    "remote desktop users", "hyper-v administrators", "dnsadmins", "exchange trusted subsystem",
    "administrator", "admin", "admins",
}

SUSPICIOUS_PROCESS_NAMES = {
    "mimikatz.exe", "mimi.exe", "psexec.exe", "psexesvc.exe", "procdump.exe",
    "procdump64.exe", "rubeus.exe", "sharphound.exe", "lazagne.exe",
    "cobaltstrike.exe", "beacon.exe", "meterpreter.exe", "nc.exe", "ncat.exe",
    "socat.exe", "chisel.exe", "ngrok.exe", "anydesk.exe", "rustdesk.exe",
    "teamviewer.exe", "screenconnect.exe", "splashtop.exe", "supremo.exe",
    "advanced_ip_scanner.exe", "netscan.exe", "pwdump.exe", "gsecdump.exe",
    "wce.exe", "fgdump.exe", "sharpdump.exe", "nanodump.exe", "dumpert.exe",
    "invoke-mimikatz.ps1", "bloodhound.exe", "adfind.exe",
}

BENIGN_USER_PATHS = re.compile(
    r"\\(microsoft\\edge|microsoft\\onedrive|microsoft\\teams|microsoft\\windowsapps|"
    r"discord|slack|zoom|code|jetbrains|python|nodejs|kape|winrar|7-zip|notepad\+\+|"
    r"google\\chrome|mozilla firefox|microsoft\\office|microsoft\\vscode|"
    r"microsoft\\winget|microsoft\\edgeupdate|microsoft\\edgecore)\\",
    re.IGNORECASE,
)

BENIGN_INSTALLERS = re.compile(
    r"^(setup|setup64|install|installer|update|updater|uninstall|unins\d*|"
    r"vcredist|vc_redist|msedge|microsoftedge|onedrive|discord|kape|winrar|7z|"
    r"python|code|teams|slack|zoom|chrome|firefox|notepad\+\+|git-|node-|"
    r"directx|dxsetup|dotnet|ndp\d|windowsdesktop-runtime)",
    re.IGNORECASE,
)

# A concise set of high-signal command patterns. Order matters: the first match
# wins for the generic command-line finding to avoid a wall of duplicates.
CMD_RULES: tuple[tuple[str, str, str, str, str, str], ...] = (
    (
        "credential_dump",
        "critical",
        "T1003",
        "Дамп учётных данных",
        r"(mimikatz|sekurlsa|lsadump|procdump(?:64)?\.exe.*(?:lsass|lsass\.exe)|comsvcs\.dll.*minidump|nanodump|dumpert|sharpdump)",
        "Обнаружена команда, характерная для извлечения учётных данных (LSASS/minidump).",
    ),
    (
        "shadow_copy_delete",
        "critical",
        "T1490",
        "Удаление теневых копий",
        r"(vssadmin(?:\.exe)?\s+delete\s+shadows|wmic\s+shadowcopy\s+delete|bcdedit.*(?:recoveryenabled\s+no|bootstatuspolicy\s+ignoreallfailures))",
        "Команда удаляет теневые копии или отключает восстановление — типовое действие перед шифрованием.",
    ),
    (
        "defense_tamper_cmd",
        "high",
        "T1562.001",
        "Отключение защиты через командную строку",
        r"(set-mppreference.*(?:disable|exclusion)|netsh\s+advfirewall.*\s+off|sc(?:\.exe)?\s+stop\s+(?:windefend|sense)|wevtutil\s+(?:cl|clear-log))",
        "Команда ослабляет защиту или уничтожает журналы событий.",
    ),
    (
        "download_certutil",
        "high",
        "T1105",
        "Загрузка через certutil",
        r"certutil(?:\.exe)?.*(?:-urlcache|-decode|-encode|https?://)",
        "Certutil используется как загрузчик или декодер полезной нагрузки.",
    ),
    (
        "download_bits",
        "high",
        "T1105",
        "Загрузка через BITS",
        r"bitsadmin(?:\.exe)?.*(?:/transfer|/addfile|https?://)",
        "BITS используется для загрузки файла в обход браузера.",
    ),
    (
        "mshta_remote",
        "high",
        "T1218.005",
        "Удалённый HTA/скрипт через mshta",
        r"mshta(?:\.exe)?.*(?:https?://|javascript:|vbscript:)",
        "mshta запускает удалённый или встроенный скрипт — распространённый LOLBin-паттерн.",
    ),
    (
        "regsvr32_scrobj",
        "high",
        "T1218.010",
        "Regsvr32 Squiblydoo",
        r"regsvr32(?:\.exe)?.*(?:/i:https?://|scrobj\.dll)",
        "Regsvr32 загружает удалённый scriptlet (Squiblydoo).",
    ),
    (
        "rundll32_remote",
        "high",
        "T1218.011",
        "Подозрительный rundll32",
        r"rundll32(?:\.exe)?.*(?:https?://|javascript:|\\temp\\|\\appdata\\|comsvcs|minidump)",
        "rundll32 запускает DLL/скрипт из подозрительного источника.",
    ),
    (
        "wmic_remote",
        "high",
        "T1047",
        "WMIC: удалённое выполнение",
        r"wmic(?:\.exe)?.*(?:process\s+call\s+create|/node:|shadowcopy\s+delete)",
        "WMIC используется для удалённого создания процесса или работы с теневыми копиями.",
    ),
    (
        "psexec",
        "high",
        "T1569.002",
        "PsExec-подобное выполнение",
        r"(psexec(?:64)?\.exe|psexesvc|\\\\[a-z0-9_.-]+\\admin\$\s+.*\.exe)",
        "Признаки PsExec / удалённого запуска службы.",
    ),
    (
        "remote_download_powershell",
        "high",
        "T1059.001",
        "PowerShell-загрузчик",
        r"(invoke-webrequest|invoke-restmethod|downloadstring|downloadfile|start-bitstransfer|net\.webclient)",
        "PowerShell обращается к сети для загрузки содержимого.",
    ),
)

PS_PATTERNS: tuple[tuple[str, int, str], ...] = (
    (r"-enc(?:odedcommand)?\b", 4, "encoded command"),
    (r"frombase64string", 3, "base64 decode"),
    (r"invoke-expression|\biex\b|iex\s*\(", 3, "Invoke-Expression"),
    (r"downloadstring|downloadfile|invoke-webrequest|start-bitstransfer|net\.webclient", 3, "download"),
    (r"reflection\.assembly|loadwithpartialname|assembly\]::load", 2, "reflection"),
    (r"-windowstyle\s+hidden|-w\s+hidden|-nop\b|-noprofile|-executionpolicy\s+bypass", 3, "hidden/bypass"),
    (r"set-psreadlineoption.*savenothing|scriptblocklogging|modulelogging", 3, "logging tamper"),
    (r"`[a-z]", 1, "backtick obfuscation"),
    (r"\[char\]|\-join|\[convert\]::frombase64", 1, "string obfuscation"),
    (r"lsass|minidump|comsvcs", 4, "credential dumping"),
    (r"vssadmin|bcdedit|wevtutil|schtasks|sc\s+create|reg\s+add|net\s+user", 2, "system discovery/persistence"),
)


class RuleEngine:
    def __init__(self, builder: "Builder") -> None:
        self.b = builder
        self.g = builder.graph
        self._seen: set[str] = set()
        self._failed_logons: dict[tuple[str, str, str], list[tuple[datetime, str, str]]] = defaultdict(list)
        self._discovery: dict[tuple[str, str], list[tuple[datetime, str, str]]] = defaultdict(list)

    # ------------------------------------------------------------------
    def _finding(self, rule: str, severity: str, title: str, description: str,
                 obs: "Observation", ctx: dict[str, Any], *,
                 nodes: list[str] | None = None,
                 edges: list[str] | None = None,
                 mitre: list[str] | None = None,
                 recommendation: str = "",
                 dedupe: str = "") -> None:
        node_ids = [n for n in (nodes or []) if n]
        if not node_ids:
            node_ids = [ctx.get("binary_id"), ctx.get("target_binary_id"), ctx.get("user_id"),
                        ctx.get("service_id"), ctx.get("task_id"), ctx.get("script_id"),
                        ctx.get("host_id")]
        node_ids = [n for n in node_ids if n]
        if not node_ids:
            return
        edge_ids = [e for e in (edges or ctx.get("edge_ids") or []) if e]
        key = dedupe or f"{rule}|{'|'.join(sorted(set(node_ids)))}"
        if key in self._seen:
            # Updating count for the same trigger is useful, but avoid bloating
            # one finding per identical observation.
            pass
        self._seen.add(key)
        evidence = {
            "artifact": obs.artifact,
            "timestamp": to_iso(obs.timestamp) if obs.timestamp else None,
            "event_id": obs.event_id or None,
            "channel": obs.channel or None,
            "source": obs.source_file or None,
            "details": truncate(obs.cmdline or obs.evidence or obs.path or obs.name, 500),
            "user": obs.user or None,
            "host": obs.host or None,
        }
        self.g.add_finding(
            rule, severity, title, description,
            node_ids=node_ids, edge_ids=edge_ids, evidence=evidence,
            mitre=mitre or [], recommendation=recommendation,
            dedupe_key=key, timestamp=obs.timestamp,
        )

    # ------------------------------------------------------------------
    def evaluate(self, obs: "Observation", ctx: dict[str, Any]) -> None:
        action = obs.action
        text = (obs.cmdline or obs.evidence or "")
        binary = basename(ctx.get("path") or obs.path or obs.process or "")
        low = text.lower()
        binary_low = binary.lower()

        if action in {"EXECUTED", "PROCESS_START", "SCRIPT", "TASK_CREATE", "SERVICE_INSTALL",
                      "AUTORUN", "WMI_PERSIST"}:
            if binary_low in {"powershell.exe", "pwsh.exe"} or action == "SCRIPT":
                self._powershell(obs, ctx, text)
            if text:
                self._command_patterns(obs, ctx, text)
            self._process_heuristics(obs, ctx, binary, text)

        if obs.artifact in {"LNK", "JumpList"}:
            self._lnk(obs, ctx)
        if obs.action in {"PRESENT", "OBSERVED"} and obs.artifact.startswith(("Amcache", "MFT", "ShimCache")):
            self._software_version(obs, ctx)

        if action == "SERVICE_INSTALL":
            self._service(obs, ctx)
        elif action == "TASK_CREATE":
            self._task(obs, ctx)
        elif action == "AUTORUN":
            self._autorun(obs, ctx)
        elif action == "WMI_PERSIST":
            self._wmi(obs, ctx)
        elif action == "DEFENDER_CONFIG":
            self._defender_config(obs, ctx)
        elif action == "DEFENDER_DETECT":
            self._defender_detect(obs, ctx)
        elif action == "LOG_CLEAR":
            self._log_clear(obs, ctx)
        elif action in {"ACCOUNT_CREATE", "ACCOUNT_DELETE", "ACCOUNT_CHANGE"}:
            self._account(obs, ctx)
        elif action == "GROUP_ADD":
            self._group(obs, ctx)
        elif action == "LOGON":
            self._logon(obs, ctx)
        elif action == "FAILED_LOGON":
            self._failed_logon(obs, ctx)
        elif action == "EXPLICIT_CRED":
            self._explicit_cred(obs, ctx)
        elif action == "LSASS_ACCESS":
            self._lsass(obs, ctx)
        elif action == "INJECTION":
            self._injection(obs, ctx)
        elif action == "FIREWALL_RULE":
            self._firewall(obs, ctx)
        elif action == "USB":
            self._usb(obs, ctx)

        if action in {"EXECUTED", "PROCESS_START"} and binary_low in DISCOVERY_TOOLS:
            ts = parse_timestamp(obs.timestamp)
            if ts:
                self._discovery[(obs.host or "").casefold(), (obs.user or "").casefold()].append(
                    (ts, binary_low, ctx.get("binary_id") or "")
                )

    # ------------------------------------------------------------------
    def _software_version(self, obs: "Observation", ctx: dict[str, Any]) -> None:
        product = str(obs.attrs.get("product") or obs.attrs.get("ProductName") or "").casefold()
        version = str(obs.attrs.get("version") or obs.attrs.get("Version") or "")
        if "winrar" not in product and "winrar" not in (obs.path or "").casefold():
            return
        try:
            parts = tuple(int(x) for x in re.findall(r"\d+", version)[:3])
        except ValueError:
            return
        if not parts:
            return
        # CVE-2025-8088 is fixed in WinRAR 7.13. 7.11/7.12 are affected.
        if parts < (7, 13):
            self._finding(
                "vulnerable_winrar", "high", "Уязвимый WinRAR (CVE-2025-8088)",
                f"Обнаружен WinRAR {version or 'неизвестной версии'} в {obs.path}. "
                "Версии до 7.13 уязвимы к path traversal через имена записей архива.",
                obs, ctx, nodes=[ctx.get("binary_id"), ctx.get("host_id")],
                mitre=["T1204.002"],
                recommendation="Проверить, какие архивы открывались до инцидента, и обновить WinRAR до 7.13+.",
                dedupe=f"winrar|{ctx.get('binary_id')}",
            )

    def _lnk(self, obs: "Observation", ctx: dict[str, Any]) -> None:
        args = str(obs.attrs.get("arguments") or "")
        target = str(obs.attrs.get("target") or obs.path or "")
        source = str(obs.attrs.get("source") or "")
        combined = f"{target} {args} {source}".lower()
        score = 0
        reasons: list[str] = []
        if any(x in combined for x in ("powershell", "pwsh", "mshta", "regsvr32",
                                      "rundll32", "certutil", "wscript", "cscript")):
            score += 4
            reasons.append("LOLBin в цели/аргументах")
        if any(x in combined for x in ("-enc", "-encodedcommand", "-w hidden", "-windowstyle hidden",
                                      "bypass", "downloadstring", "frombase64string", "http://", "https://")):
            score += 4
            reasons.append("обфускация/загрузка из сети")
        if any(x in combined for x in ("\\startup\\", "\\start menu\\programs\\startup\\",
                                      "\\appdata\\roaming\\microsoft\\windows\\start menu\\programs\\startup\\")):
            score += 4
            reasons.append("автозагрузка Startup")
        if "edgeupdate" in combined or "msedgeupdate" in combined:
            score += 3
            reasons.append("маскировка под Edge Update")
        if any(x in combined for x in ("\\temp\\", "\\downloads\\", "\\desktop\\cv", "\\programdata\\")):
            score += 2
            reasons.append("пользовательский/временный каталог")
        if score < 5:
            return
        severity = "critical" if score >= 10 else "high"
        nodes = [ctx.get("binary_id"), ctx.get("user_id"), ctx.get("host_id")]
        self._finding(
            "lnk_suspicious", severity, "Подозрительный ярлык LNK",
            f"Ярлык {source or target} ведёт на {target or 'неизвестную цель'} "
            f"с аргументами: {truncate(args, 500) or '—'}. Причины: "
            + ", ".join(dict.fromkeys(reasons)) + ".",
            obs, ctx, nodes=[n for n in nodes if n],
            mitre=["T1204.002", "T1547.001"] + (["T1059.001"] if "LOLBin" in reasons else []),
            recommendation="Проверить родительский архив/письмо, извлечь LNK целиком, проверить target, Arguments и запуск дочернего процесса.",
            dedupe=f"lnk|{ctx.get('binary_id')}|{sha1_text(combined)[:16]}",
        )

    def _powershell(self, obs: "Observation", ctx: dict[str, Any], text: str) -> None:
        low = text.lower()
        score = 0
        reasons: list[str] = []
        for pattern, weight, label in PS_PATTERNS:
            if re.search(pattern, low, re.IGNORECASE):
                score += weight
                reasons.append(label)
        if len(set(reasons)) >= 3:
            score += 2
        if score < 4:
            return
        severity = "critical" if score >= 9 else "high"
        script_id = ctx.get("script_id")
        binary_id = ctx.get("binary_id")
        node = script_id or binary_id
        if not node:
            return
        dedupe = f"powershell|{node}|{sha1_text(text)[:12]}" if script_id else f"powershell|{node}"
        self._finding(
            "powershell_suspicious", severity,
            "Подозрительный PowerShell",
            "Обнаружен PowerShell-код с признаками обфускации, загрузки из сети, "
            "обхода журналирования или доступа к учётным данным. Причины: "
            + ", ".join(dict.fromkeys(reasons)) + ".",
            obs, ctx, nodes=[node, ctx.get("user_id"), ctx.get("host_id")],
            mitre=["T1059.001", "T1027", "T1562.001"] if "logging tamper" in reasons else ["T1059.001", "T1027"],
            recommendation="Изолировать хост, собрать полный ScriptBlock/Transcript, проверить дочерние процессы и сетевое взаимодействие.",
            dedupe=dedupe,
        )

    def _command_patterns(self, obs: "Observation", ctx: dict[str, Any], text: str) -> None:
        low = text.lower()
        binary_id = ctx.get("binary_id")
        for rule, severity, mitre, title, pattern, description in CMD_RULES:
            if not re.search(pattern, low, re.IGNORECASE):
                continue
            dedupe = f"{rule}|{binary_id}|{sha1_text(text)[:16]}"
            self._finding(
                rule, severity, title, description, obs, ctx,
                nodes=[binary_id, ctx.get("script_id"), ctx.get("user_id"), ctx.get("host_id")],
                mitre=[mitre],
                recommendation="Проверить родительский процесс, командную строку целиком, сетевые соединения и последующие действия.",
                dedupe=dedupe,
            )
            break

    def _process_heuristics(self, obs: "Observation", ctx: dict[str, Any],
                            binary: str, text: str) -> None:
        path = ctx.get("path") or obs.path or ""
        if not path:
            return
        low_path = path.lower()
        binary_low = binary.lower()
        node = ctx.get("binary_id") or ctx.get("script_id")

        # Masquerading: a well-known system process name outside system dirs.
        # PECmd commonly supplies only an executable name (for example
        # ``SVCHOST.EXE``), not its on-disk path. A bare name is insufficient
        # evidence and previously produced high-severity false positives for
        # legitimate Windows binaries in every Prefetch collection.
        has_explicit_path = bool(re.search(r"[\\\\/]", path) or re.match(r"^[a-zA-Z]:", path))
        if binary_low in SYSTEM_NAMES and not path_is_system(path) and not low_path.startswith("c:\\windows\\"):
            if has_explicit_path:
                self._finding(
                    "masquerading", "high", "Маскировка системного процесса",
                    f"Процесс с именем {binary} запускается вне системного каталога: {path}. "
                    "Это может быть подмена доверенного имени.",
                    obs, ctx, nodes=[node, ctx.get("user_id"), ctx.get("host_id")],
                    mitre=["T1036.005"],
                    recommendation="Проверить подпись, хеш, родительский процесс и источник файла.",
                    dedupe=f"masquerade|{node}",
                )

        if binary_low in SUSPICIOUS_PROCESS_NAMES:
            self._finding(
                "known_offensive_tool", "high" if not binary_low.startswith(("mimikatz", "procdump", "nanodump", "dumpert")) else "critical",
                "Инструмент атакующего",
                f"Обнаружен запуск инструмента, часто используемого в атаках: {binary} ({path}).",
                obs, ctx, nodes=[node, ctx.get("user_id"), ctx.get("host_id")],
                mitre=["T1588.002"],
                recommendation="Проверить контекст запуска и не является ли это деятельностью красной команды/аналитика.",
                dedupe=f"offensive|{node}",
            )

        # User-writable execution. Downloads and known app directories are
        # suppressed to keep the signal usable on ordinary workstations.
        if path_is_user_writable(path) and not BENIGN_INSTALLERS.match(binary_low):
            # Windows built-in troubleshooters stage signed utility scripts in
            # Windows\Temp; these are extremely common on healthy hosts.
            if binary_low == "cl_utility.ps1" and "\\windows\\temp\\sdiag_" in low_path:
                return
            if "\\programdata\\microsoft\\" in low_path:
                return
            if BENIGN_USER_PATHS.search(low_path) and not path_is_temp(path):
                return
            if "\\downloads\\" in low_path and extension(binary) not in {".ps1", ".bat", ".cmd", ".vbs", ".js", ".hta"}:
                return
            severity = "high" if path_is_temp(path) or low_path.endswith((".ps1", ".bat", ".cmd", ".vbs", ".hta")) else "medium"
            self._finding(
                "exec_from_user_writable", severity,
                "Запуск из пользовательского каталога",
                f"Исполняемый файл запущен из каталога, доступного на запись пользователю: {path}. "
                "Такие пути часто используются для доставки полезной нагрузки.",
                obs, ctx, nodes=[node, ctx.get("user_id"), ctx.get("host_id")],
                mitre=["T1204", "T1547"],
                recommendation="Проверить происхождение файла, родительский процесс, подпись и сетевую активность.",
                dedupe=f"userwritable|{node}",
            )

    def _service(self, obs: "Observation", ctx: dict[str, Any]) -> None:
        path = ctx.get("path") or obs.path or ""
        name = ctx.get("service_name") or obs.name or ""
        low = path.lower()
        reasons = []
        if path_is_user_writable(path):
            reasons.append("образ в пользовательском каталоге")
        if path_is_temp(path):
            reasons.append("образ во временном каталоге")
        if re.search(r"\\(cmd|powershell|pwsh|mshta|rundll32|regsvr32)\.exe", low):
            reasons.append("в качестве образа используется LOLBin")
        if "psexesvc" in name.lower():
            reasons.append("имя PsExec-службы")
        if re.search(r"\.(bat|cmd|ps1|vbs|js|hta)$", low):
            reasons.append("скриптовый образ службы")
        if obs.attrs.get("start_type", "").lower() == "auto start" and path_is_user_writable(path):
            reasons.append("автостарт из пользовательского каталога")
        if not reasons:
            return
        self._finding(
            "suspicious_service", "high", "Подозрительная установка службы",
            f"Служба «{name}» создана с образом {path}. Причины: " + ", ".join(reasons) + ".",
            obs, ctx, nodes=[ctx.get("service_id"), ctx.get("binary_id"), ctx.get("user_id"), ctx.get("host_id")],
            mitre=["T1543.003"],
            recommendation="Проверить, кто создал службу, и изолировать хост при подтверждении. Снять службу после сбора доказательств.",
            dedupe=f"service|{ctx.get('service_id')}",
        )

    def _task(self, obs: "Observation", ctx: dict[str, Any]) -> None:
        path = ctx.get("path") or obs.path or ""
        low = path.lower()
        reasons = []
        if path_is_user_writable(path):
            reasons.append("команда в пользовательском каталоге")
        if re.search(r"(powershell|pwsh|mshta|rundll32|regsvr32|certutil|bitsadmin|cmd\.exe)", low):
            reasons.append("используется LOLBin/интерпретатор")
        if re.search(r"https?://", low):
            reasons.append("URL в команде")
        if not reasons:
            return
        self._finding(
            "suspicious_task", "high", "Подозрительная задача планировщика",
            f"Задача «{ctx.get('task_name') or obs.name}» запускает {path}. Причины: " + ", ".join(reasons) + ".",
            obs, ctx, nodes=[ctx.get("task_id"), ctx.get("binary_id"), ctx.get("user_id"), ctx.get("host_id")],
            mitre=["T1053.005"],
            recommendation="Выгрузить XML задачи, проверить автора и триггер, сохранить копию перед удалением.",
            dedupe=f"task|{ctx.get('task_id')}",
        )

    def _autorun(self, obs: "Observation", ctx: dict[str, Any]) -> None:
        command = ctx.get("command") or obs.path or ""
        low = command.lower()
        # OneDrive and Edge updater use Run/RunOnce for their own maintenance.
        # They are noisy and do not add value unless they execute a LOLBin or
        # a URL, so suppress the ordinary updater command lines.
        if ("onedrive" in low or "microsoftedgeupdate" in low) and not re.search(
                r"(powershell|pwsh|mshta|rundll32|regsvr32|certutil|https?://)", low):
            return
        reasons = []
        if path_is_user_writable(command):
            reasons.append("команда в пользовательском каталоге")
        if re.search(r"(powershell|pwsh|mshta|rundll32|regsvr32|certutil|bitsadmin)", low):
            reasons.append("LOLBin/интерпретатор")
        if re.search(r"https?://", low):
            reasons.append("URL в команде")
        if not reasons:
            return
        self._finding(
            "suspicious_autorun", "high", "Подозрительная автозагрузка",
            f"Ключ автозапуска «{ctx.get('key') or obs.name}» указывает на {command}. Причины: " + ", ".join(reasons) + ".",
            obs, ctx, nodes=[ctx.get("binary_id"), ctx.get("user_id"), ctx.get("host_id")],
            mitre=["T1547.001"],
            recommendation="Проверить ключ реестра и файл, сохранить значения до удаления.",
            dedupe=f"autorun|{ctx.get('key')}|{ctx.get('binary_id')}",
        )

    def _wmi(self, obs: "Observation", ctx: dict[str, Any]) -> None:
        text = f"{obs.name or ''} {obs.evidence or ''}".lower()
        if "scm event log" in text or "msft_scmeventlogevent" in text:
            return
        self._finding(
            "wmi_persistence", "high", "WMI-персистентность",
            "Обнаружена постоянная WMI-подписка (__EventFilter / CommandLineEventConsumer). "
            "Это скрытый механизм автозапуска.",
            obs, ctx, nodes=[ctx.get("binary_id"), ctx.get("host_id")],
            mitre=["T1546.003"],
            recommendation="Выгрузить WMI-репозиторий и перечислить __EventFilter, __EventConsumer, __FilterToConsumerBinding.",
            dedupe=f"wmi|{ctx.get('binary_id')}|{sha1_text(obs.evidence)[:10]}",
        )

    def _defender_config(self, obs: "Observation", ctx: dict[str, Any]) -> None:
        new_value = (ctx.get("new") or "").lower()
        evidence = (obs.evidence or "").lower()
        # Only the resulting value matters. Defender routinely logs benign
        # old→new transitions (e.g. TamperProtection 0x0 → 0x1), and the raw
        # evidence string contains both sides of the transition.
        combined = new_value or evidence
        bad = False
        reasons = []
        if "tamperprotection" in combined and re.search(r"tamperprotection\s*=\s*0x0", combined):
            bad = True
            reasons.append("отключена защита от изменений")
        if re.search(r"disablerealtimemonitoring\s*=\s*0x1", combined):
            bad = True
            reasons.append("отключён real-time protection")
        if re.search(r"disable(?:antispyware|antivirus)\s*=\s*0x1", combined):
            bad = True
            reasons.append("отключён антивирус")
        if re.search(r"disable(?:behavior|ioav|script|archive|removable|blockatfirstseen)[a-z]*\s*=\s*0x1", combined):
            bad = True
            reasons.append("отключена защитная функция")
        if "exclusion" in combined and ("path" in combined or "process" in combined or "extension" in combined):
            bad = True
            reasons.append("добавлено исключение")
        if "puaprotection = 0x0" in combined:
            bad = True
            reasons.append("отключена PUA-защита")
        if "real-time protection disabled" in evidence:
            bad = True
            reasons.append("отключён real-time protection")
        if not bad:
            return
        self._finding(
            "defender_tamper", "high", "Ослабление Microsoft Defender",
            "Изменены настройки Defender, снижающие уровень защиты. "
            "Подробные значения и время изменений — в доказательствах.",
            obs, ctx, nodes=[ctx.get("host_id")],
            mitre=["T1562.001"],
            recommendation="Проверить, кто вносил изменения, и восстановить политики безопасности.",
            dedupe=f"defender_tamper|{ctx.get('host_id')}",
        )

    def _defender_detect(self, obs: "Observation", ctx: dict[str, Any]) -> None:
        threat = obs.name or "угроза"
        severity = "critical" if str(obs.attrs.get("severity", "")).lower() in {"severe", "high", "5", "4"} else "high"
        self._finding(
            "defender_detection", severity, f"Microsoft Defender: {threat}",
            f"Defender зафиксировал угрозу «{threat}» в {ctx.get('path') or 'неизвестном объекте'}.",
            obs, ctx, nodes=[ctx.get("binary_id"), ctx.get("host_id")],
            mitre=["T1204"],
            recommendation="Проверить статус лечения, изолировать образец и найти источник доставки.",
            dedupe=f"defender|{ctx.get('binary_id')}|{threat}|{obs.timestamp}",
        )

    def _log_clear(self, obs: "Observation", ctx: dict[str, Any]) -> None:
        self._finding(
            "event_log_cleared", "critical", "Журнал событий очищен",
            f"Зафиксирована очистка журнала {obs.channel or ''}. Это действие уничтожает следы и часто сопровождает атаку.",
            obs, ctx, nodes=[ctx.get("user_id"), ctx.get("host_id")],
            mitre=["T1070.001"],
            recommendation="Собрать сохранённые копии журналов, проверить время и контекст очистки, искать другие следы anti-forensics.",
            dedupe=f"logclear|{ctx.get('host_id')}|{obs.timestamp}",
        )

    def _account(self, obs: "Observation", ctx: dict[str, Any]) -> None:
        actor = obs.user or ""
        target = obs.target_user or ""
        if not target:
            return
        # Machine accounts create built-in profiles during image preparation;
        # those are baseline noise unless a human did it.
        if actor.endswith("$"):
            return
        if obs.action == "ACCOUNT_CREATE":
            title = "Создана новая учётная запись"
            rule, sev = "account_created", "high"
            desc = f"Учётная запись {target} создана пользователем {actor or 'неизвестно'}."
            mitre = ["T1136.001"]
        elif obs.action == "ACCOUNT_DELETE":
            title = "Удалена учётная запись"
            rule, sev = "account_deleted", "high"
            desc = f"Учётная запись {target} удалена пользователем {actor or 'неизвестно'}."
            mitre = ["T1531"]
        else:
            title = "Изменена учётная запись"
            rule, sev = "account_changed", "medium"
            desc = f"Изменены атрибуты учётной записи {target} пользователем {actor or 'неизвестно'}."
            mitre = ["T1098"]
        self._finding(
            rule, sev, title, desc, obs, ctx,
            nodes=[ctx.get("user_id"), ctx.get("target_user_id"), ctx.get("host_id")],
            mitre=mitre,
            recommendation="Проверить легитимность изменения, права актора и последующие входы.",
            dedupe=f"{rule}|{ctx.get('target_user_id')}|{obs.timestamp}",
        )

    def _group(self, obs: "Observation", ctx: dict[str, Any]) -> None:
        actor = obs.user or ""
        if actor.endswith("$"):
            return
        group = (ctx.get("group") or "").lower()
        group_name = group.rsplit("\\", 1)[-1]
        member = ctx.get("member") or obs.target_user or ""
        if not member and not actor:
            return
        privileged = group_name in PRIVILEGED_GROUPS
        self._finding(
            "privileged_group_change" if privileged else "group_membership_change",
            "critical" if privileged else "medium",
            "Добавление в привилегированную группу" if privileged else "Изменение членства в группе",
            f"Пользователь {member or '?'} добавлен в группу {ctx.get('group') or '?'} актором {actor or '?'}.",
            obs, ctx,
            nodes=[ctx.get("user_id"), ctx.get("group_id"), ctx.get("target_user_id"), ctx.get("host_id")],
            mitre=["T1098", "T1078"],
            recommendation="Подтвердить изменение с владельцем системы; при отсутствии заявки — удалить из группы и проверить активность.",
            dedupe=f"group|{ctx.get('group_id')}|{ctx.get('target_user_id')}|{obs.timestamp}",
        )

    def _logon(self, obs: "Observation", ctx: dict[str, Any]) -> None:
        logon_type = str(ctx.get("logon_type") or obs.attrs.get("logon_type") or "")
        remote = obs.remote or ""
        from .util import is_public_ip
        if logon_type in {"3", "10"} and is_public_ip(remote):
            kind = "RDP" if logon_type == "10" else "сетевой"
            self._finding(
                "external_logon", "high", f"Вход с внешнего IP ({kind})",
                f"Учётная запись {obs.user or '?'} вошла с публичного адреса {remote} (LogonType {logon_type}).",
                obs, ctx, nodes=[ctx.get("user_id"), ctx.get("host_id"), ctx.get("network_id")],
                mitre=["T1078", "T1021.001"] if logon_type == "10" else ["T1078"],
                recommendation="Проверить географию/IP, MFA, источник подключения и действия сессии.",
                dedupe=f"external_logon|{ctx.get('user_id')}|{remote}|{logon_type}",
            )
        elif logon_type == "10":
            self._finding(
                "rdp_logon", "low", "RDP-сессия",
                f"Зафиксирован вход по RDP для {obs.user or '?'} с адреса {remote or 'локально'}.",
                obs, ctx, nodes=[ctx.get("user_id"), ctx.get("host_id"), ctx.get("network_id")],
                mitre=["T1021.001"],
                recommendation="Сверить сессию с графиком работ и журналом согласований.",
                dedupe=f"rdp|{ctx.get('user_id')}|{remote}|{str(obs.timestamp)[:13]}",
            )

    def _failed_logon(self, obs: "Observation", ctx: dict[str, Any]) -> None:
        ts = parse_timestamp(obs.timestamp)
        if not ts:
            return
        user = obs.user or ""
        remote = obs.remote or "local"
        key = ((obs.host or "").casefold(), user.casefold(), remote.casefold())
        self._failed_logons[key].append((ts, ctx.get("user_id") or "", ctx.get("host_id") or ""))

    def _explicit_cred(self, obs: "Observation", ctx: dict[str, Any]) -> None:
        server = obs.remote or ""
        if not server or server.lower() in {"localhost", "-", "127.0.0.1", "::1"}:
            return
        self._finding(
            "explicit_credentials", "medium", "Явное использование учётных данных",
            f"{obs.user or '?'} использовал явные учётные данные {obs.target_user or '?'} для {server}.",
            obs, ctx, nodes=[ctx.get("user_id"), ctx.get("target_user_id"), ctx.get("network_id"), ctx.get("host_id")],
            mitre=["T1021", "T1078"],
            recommendation="Проверить, ожидалось ли подключение, и не скомпрометированы ли использованные creds.",
            dedupe=f"explicit|{ctx.get('user_id')}|{server}|{obs.target_user}",
        )

    def _lsass(self, obs: "Observation", ctx: dict[str, Any]) -> None:
        self._finding(
            "lsass_access", "critical", "Доступ к памяти LSASS",
            "Зафиксировано обращение к процессу LSASS — возможна попытка извлечения паролей/хешей.",
            obs, ctx, nodes=[ctx.get("binary_id"), ctx.get("target_binary_id"), ctx.get("host_id")],
            mitre=["T1003.001"],
            recommendation="Немедленно изолировать хост, собрать дамп памяти и проверить учётные записи.",
            dedupe=f"lsass|{ctx.get('binary_id')}|{sha1_text(obs.evidence)[:10]}",
        )

    def _injection(self, obs: "Observation", ctx: dict[str, Any]) -> None:
        self._finding(
            "process_injection", "high", "Возможное внедрение в процесс",
            "Sysmon зафиксировал создание удалённого потока или изменение процесса.",
            obs, ctx, nodes=[ctx.get("binary_id"), ctx.get("target_binary_id"), ctx.get("host_id")],
            mitre=["T1055"],
            recommendation="Проверить образец, дамп процесса и сетевое взаимодействие.",
            dedupe=f"injection|{ctx.get('binary_id')}|{ctx.get('target_binary_id')}|{sha1_text(obs.evidence)[:10]}",
        )

    def _firewall(self, obs: "Observation", ctx: dict[str, Any]) -> None:
        path = ctx.get("path") or obs.path or ""
        if not path_is_user_writable(path):
            return
        self._finding(
            "firewall_rule", "high", "Правило firewall для подозрительного файла",
            f"Добавлено правило «{ctx.get('rule') or obs.name}» для {path}.",
            obs, ctx, nodes=[ctx.get("binary_id"), ctx.get("host_id")],
            mitre=["T1562.004"],
            recommendation="Проверить инициатора, направление и порт правила; откатить при необходимости.",
            dedupe=f"firewall|{ctx.get('binary_id')}|{ctx.get('rule')}",
        )

    def _usb(self, obs: "Observation", ctx: dict[str, Any]) -> None:
        name = (ctx.get("usb_id") and self.g.nodes.get(ctx["usb_id"], {}).get("label")) or obs.name or ""
        if not name:
            return
        self._finding(
            "usb_device", "low", "Подключено USB-устройство",
            f"В системе зафиксировано USB-устройство: {name}.",
            obs, ctx, nodes=[ctx.get("usb_id"), ctx.get("host_id")],
            mitre=["T1091"],
            recommendation="Сверить устройство с инвентаризацией; проверить файлы, скопированные с него.",
            dedupe=f"usb|{ctx.get('usb_id')}",
        )

    # ------------------------------------------------------------------
    def finalize(self) -> None:
        self._flush_failed_logons()
        self._flush_discovery()

    def _flush_failed_logons(self) -> None:
        window = timedelta(minutes=10)
        for (host, user, remote), events in self._failed_logons.items():
            events.sort(key=lambda x: x[0])
            for i, (start, _, _) in enumerate(events):
                chunk = [e for e in events[i:] if e[0] - start <= window]
                if len(chunk) < 5:
                    continue
                # Only one finding per burst window.
                if i > 0 and events[i - 1][0] >= start - window:
                    break
                node_ids = list(dict.fromkeys([e[1] for e in chunk if e[1]] + [e[2] for e in chunk if e[2]]))
                self.g.add_finding(
                    "failed_logon_burst", "high", "Серия неудачных входов",
                    f"{len(chunk)} неудачных попыток входа за 10 минут для {user or 'неизвестной учётной записи'}"
                    + (f" с {remote}" if remote and remote != "local" else "") + ".",
                    node_ids=node_ids, dedupe_key=f"bruteforce|{host}|{user}|{remote}|{start:%Y%m%d%H%M}",
                    mitre=["T1110"],
                    recommendation="Проверить источник, заблокировать при необходимости и проверить успешные входы после серии.",
                    timestamp=start.isoformat().replace("+00:00", "Z"),
                )
                break

    def _flush_discovery(self) -> None:
        window = timedelta(minutes=15)
        for (host, user), events in self._discovery.items():
            events.sort(key=lambda x: x[0])
            for i, (start, _, _) in enumerate(events):
                chunk = [e for e in events[i:] if e[0] - start <= window]
                tools = {e[1] for e in chunk}
                if len(tools) < 4:
                    continue
                if i > 0 and events[i - 1][0] >= start - window:
                    break
                node_ids = list(dict.fromkeys(e[2] for e in chunk if e[2]))
                self.g.add_finding(
                    "discovery_burst", "medium", "Всплеск разведки в системе",
                    "За 15 минут запущено несколько утилит разведки: " + ", ".join(sorted(tools)) + ".",
                    node_ids=node_ids, dedupe_key=f"discovery|{host}|{user}|{start:%Y%m%d%H%M}",
                    mitre=["T1082", "T1018", "T1087"],
                    recommendation="Проверить, кто инициировал команды, и собрать полные командные строки.",
                    timestamp=start.isoformat().replace("+00:00", "Z"),
                )
                break
