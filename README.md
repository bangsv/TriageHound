# TriageHound

**TriageHound** — локальная консоль SOC/DFIR, которая превращает Windows-триаж KAPE и Linux-триаж UAC в интерактивный граф связей в духе BloodHound: компьютеры, учётные записи, процессы, контейнеры, службы, задачи, USB, сетевые объекты и доказательства из артефактов. Внутри — три представления графа, MFT Explorer, таблица в духе Timeline Explorer с включающими и исключающими фильтрами, группировка и карточки программ, DFIR-обзор и масштабирование текста.

Данные не покидают машину аналитика: веб-интерфейс слушает только `127.0.0.1`, внешних запросов и телеметрии нет.

![Интерфейс TriageHound](docs/screenshot.png)

## Что умеет

- Читает **готовые CSV Eric Zimmerman Tools** и **сырые артефакты KAPE**.
- Сам запускает `EvtxECmd`, `PECmd`, `AmcacheParser`, `AppCompatCacheParser`, `SrumECmd`, `MFTECmd`, `RECmd`, `SBECmd`, `JLECmd`, `LECmd` (если они найдены).
- Разбирает **Linux/UAC**: процессы, пользователи и группы, systemd, cron, SSH/auth.log, сеть, Docker, HTTP access logs, SUID/SGID/capabilities, хеши, package inventory, bodyfile.
- Строит граф сущностей и типизированных связей, а не просто таблицу событий.
- Ищет взаимосвязи между выполнением, персистентностью, входами, USB, сетью, контейнерами и учётными записями.
- Применяет эвристики и правила MITRE ATT&CK, формирует находки с доказательствами.
- Запускает расширенный скриптовый DFIR-анализ: последовательности, корреляция, временные аномалии, beaconing, DGA/энтропия, метаданные/подписи, Base64/обфускация, HTTP-payload, сетевой трафик SRUM, Linux-конфигурации и GTFOBins. Полная матрица применимости 48 методов — в [docs/heuristics.md](docs/heuristics.md).
- Показывает кратчайший путь между двумя сущностями — как `Shortest Path` в BloodHound.
- Даёт **три режима чтения**: граф, компактное дерево и текстовое pstree-дерево.
- Открывает **MFT Explorer**: дерево каталогов, содержимое папки, поиск по полному каталогу, признаки удалённых файлов, ADS и `SI<FN`, а также $SI/$FN-метки выбранной записи.
- Показывает нормализованные записи в **четырёх форматах**: таблица, MFT Explorer, группы и карточки программ (Prefetch/Amcache/ShimCache).
- Умеет открывать **исходный файл артефакта** прямо в интерфейсе (текст + hex, поиск, hash, догрузка больших файлов).
- Строит **DFIR-обзор** и проверяет покрытие коллекции: какие ключевые артефакты есть, а каких не хватает для уверенных выводов.
- Работает локально и умеет собирать **один автономный HTML-отчёт**.
- Запускает **YARA** (523 файла правил), **Sigma** (2 879 Windows- и 249 Linux-правил, полный поток EVTX), **RegRipper 3.0**, **Autoruns** (при наличии `autorunsc64.exe`) и **Plaso/встроенную super-timeline**; их находки участвуют в общем риске и кросс-движковой корреляции. Внешние проверки отключаются `--external off`.
- Запускает **гибридный ML/LLM-анализ** по мотивам статьи Solar 4RAYS: статистические профили команд, обученный компактный классификатор риска (~45 КБ), KNN-эвристику по benign-прототипам, выборочные вердикты локальной LLM (Qwen3-0.6B/Qwen2.5-0.5B/SmolLM2-135M) и итоговый LLM-отчёт. Всё работает локально и добавляется поверх правил, внешних движков и эвристик, ничего не вырезая.

## Внешние проверки: YARA, Sigma, Autoruns, RegRipper, Plaso

Запускаются после разбора артефактов, но **до** расширенных эвристик. Поэтому их находки попадают в общий риск, связанные узлы графа и последующие корреляционные проверки.

- **YARA** — встроенная база [YARA-Rules/rules](https://github.com/Yara-Rules/rules) (523 `.yar`-файла, 6,4 МБ) в `triagehound/rules/yara`. Сканируются файлы с исполняемыми/скриптовыми/документными расширениями из дерева KAPE/UAC, включая пользовательские каталоги и payload-файлы без регистрации в discovery. Для каждого совпадения создаётся запись `YARA`; по значимым правилам — находка. Правила `PECheck`/упаковщики не засоряют Findings. Используется локальный CLI `yara` (PATH, `--yara-rules`). Ограничения: до 1400 файлов, 32 МБ на файл, 180 с; не сканируются сырые EVTX/MFT/hives.
- **Sigma** — 2879 Windows-правил и 249 Linux-правил [SigmaHQ/sigma](https://github.com/SigmaHQ/sigma) (`rules/sigma_windows.json`, `rules/sigma_linux.json`; правила `rules`, `rules-emerging-threats`, `rules-threat-hunting`). Встроенный оценщик поддерживает основные селекторы/модификаторы (`contains`, `startswith`, `endswith`, `re`, `base64offset`, `windash`, `cidr`, `all`, `1 of`, `all of`, `and/or/not`), разбивает правила по product/category/service/channel и читает **полный поток EVTX**, а не только нормализованные graph-записи. Для UAC/Linux сопоставляются process_creation, file_event, network_connection, auth/sshd, syslog и cron; auditd-правила требуют auditd-источник. Находки имеют префикс `sigma_`, MITRE-теги из `attack.tXXXX`. Правила Sigma остаются под Detection Rule License 1.1 (`rules/sigma_LICENSE.txt`). Подробное сравнение с Hayabusa/Chainsaw/rsigma/sigma2sql/Zircolite — в [docs/sigma_engines.md](docs/sigma_engines.md).
- **Autoruns** — если найден `autorunsc64.exe`/`autorunsc.exe` (`--autoruns` или PATH), выполняется offline-режим `autorunsc -a * -c -h -s -z <Windows> <Users/profile>`. Для offline-режима нужны права администратора; Sysinternals Autoruns не распространяется в архиве. Если бинарник недоступен или offline-запуск не удался, создаётся явно помеченный fallback `Autoruns (fallback)` из уже распарсенных автозапусков/служб/задач/WMI. Записи и находки `autoruns_*` участвуют в риске.
- **RegRipper** — встроенный [RegRipper 3.0](https://github.com/keydet89/RegRipper3.0) CLI `rip.exe` с плагинами и `p2x5124.dll` в `triagehound/tools/regripper`. Offline hives `SYSTEM/SOFTWARE/SAM/SECURITY/DEFAULT` и `Users/*/NTUSER.DAT` разбираются через `-a`; персистентные/защитные плагины создают записи `RegRipper` и находки `regripper_*`. Кэш-плагины остаются записями, но не Findings, чтобы не дублировать MFT/ShimCache.
- **Plaso / super timeline** — при наличии `log2timeline.py` и `psort.py` запускается Plaso, CSV `l2tcsv` импортируется в записи и Timeline как `Plaso`. Если Plaso не установлен, строится встроенная `Supertimeline` из всех timestamped-записей (приоритет находкам, лимит 3000 событий). Установка Plaso опциональна: `pip install plaso`; интерфейс Timeline остаётся тем же.
- **Кросс-движковая корреляция** — если один объект/хост подтверждён несколькими независимыми внешними движками, добавляется находка `external_corroboration` с повышенным риском.
- Всё отключается одним ключом `--external off`. Пути к правилам/бинарникам: `--yara-rules`, `--autoruns`, `--regripper`; таймауты — `--yara-timeout`, `--sigma-timeout`, `--autoruns-timeout`, `--regripper-timeout`, `--plaso-timeout`.


Пример:

```powershell
python triagehound.py scan "D:\Cases\CASE-01\KAPE" --ez-tools "C:\Tools\KAPE\Modules\bin" --external auto --serve
# отключить внешние проверки:
python triagehound.py scan "D:\Cases\CASE-01\KAPE" --external off
```

Статус и метрики внешних проверок сохраняются в `graph.json` (`external`), `case.json` и выводятся в итоговой сводке CLI. В графе и «Артефактах» появляются категории `YARA`, `Sigma`, `RegRipper`, `Autoruns`, `Supertimeline`; их записи открываются в Artifact Workbench. Для каждого артефакта со статистикой строк/событий создаётся нормализованная запись (или явная сводка инвентаря), поэтому счётчики строк, событий и записей не расходятся; Amcache PnP/Container/Driver сохраняют все строки, включая отфильтрованные для графа.

## Гибридный ML/LLM-анализ (v1.7)

Подробное описание, формулы, матрица рисков и ограничения — в [docs/hybrid_ai.md](docs/hybrid_ai.md). Кратко:

- **Обученная ML-модель** (`triagehound/ml.py`, `triagehound/data/command_model.json`, ~45 КБ): логистическая регрессия на 1024 хешированных признаках + 64-мерные KNN-прототипы. Обучение воспроизводится командой `python tools/train_command_model.py` по корпусу `triagehound/data/command_training.jsonl`; метрики test-выборки — accuracy 0.833, F1 0.839, ROC AUC 0.888.
- **KNN/статистические аномалии**: нормализация команд (IP/URL/пути/УЗ/B64/числа → плейсхолдеры), косинусное расстояние до benign-прототипов, редкость в кейсе, профили parent→child, УЗ, каталогов, часов и хешей. Команда, которую LLM считает benign, остаётся в списке аномалий как повод для ручной проверки.
- **Локальная LLM** (опционально): `--llm auto` сам находит llama.cpp + GGUF в `~/.triagehound/llm`, либо локальную Ollama, либо явный OpenAI-совместимый `--llm-url`. LLM получает только остаточные аномальные команды (по умолчанию до 5) и затем отдельный запрос на итоговый экспертный отчёт по агрегированной сводке. Если LLM недоступна, ML и эвристики продолжают работать, а отчёт явно помечается как детерминированный fallback.
- **Гибридный скоринг**: `1 − (1−0.95·rule)·(1−0.65·ml_risk)·(1−0.60·anomaly)·(1−0.85·llm_risk)`; новые находки `hybrid_command_corroboration`, `ml_anomalous_command`, `llm_risky_command`, `ml_behavior_anomaly`, `llm_case_assessment` получают теги `methods`.
- **Интеграция**: гибридный этап выполняется после `analytics.py`, Sigma/YARA/Autoruns/RegRipper/Plaso и видит их находки; результаты попадают в `graph.json` (`hybrid`), Artifacts (категория `AI / ML`) и новую вкладку **AI-анализ**, а также в блок «Гибридный AI-анализ» DFIR-обзора.

Установка и запуск:

```powershell
# один раз скачать локальный llama.cpp runtime и компактную модель (~420 МиБ)
python triagehound.py llm-install --model qwen3-0.6b
python triagehound.py llm-status

# полный гибридный скан
python triagehound.py scan <триаж> --out <кейс> --external auto --ml auto --llm auto

# быстро и полностью офлайн: только ML, без LLM
python triagehound.py scan <триаж> --out <кейс> --llm off

# явный локальный OpenAI-совместимый сервер (llama.cpp/Ollama/vLLM/LM Studio)
python triagehound.py scan <триаж> --out <кейс> --llm openai --llm-url http://127.0.0.1:8910/v1 --llm-model local
```

Параметры: `--ml {auto,off}`, `--ml-anomaly-threshold 0.55`, `--ml-risk-threshold 0.50`, `--ml-finding-threshold 0.62`, `--ml-max-findings 22`, `--llm {auto,off,local,openai}`, `--llm-model`, `--llm-url`, `--llm-home`, `--llm-max-commands 5`, `--llm-timeout 240`, `--llm-max-tokens 550`.

## Скриншоты

| Граф | Дерево |
|---|---|
| ![Граф](docs/screenshot.png) | ![Дерево](docs/tree.png) |

| Текстовое дерево | Artifact Workbench |
|---|---|
| ![Текст](docs/texttree.png) | ![Таблица](docs/workbench.png) |

| Исходный файл артефакта | Находки |
|---|---|
| ![Файл](docs/file.png) | ![Находки](docs/findings.png) |

| Артефакты и записи | Детали записи и связи |
|---|---|
| ![Артефакты](docs/artifacts.png) | ![Запись](docs/record.png) |

| Сводка уникальных артефактов |
|---|
| ![Сводка](docs/iocs.png) |

| MFT Explorer | DFIR-обзор и IOC |
|---|---|
| ![MFT Explorer](docs/mft_explorer.png) | ![DFIR-обзор](docs/dfir_overview.png) |

| Внешние проверки |
|---|
| ![Внешние проверки](docs/external_overview.png) |

| AI/ML-анализ: LLM-эксперт, ML-риск и аномалии |
|---|
| ![AI/ML-анализ](docs/ai_analysis.png) |

| Согласованность артефактов | Сравнение EVTX-движков |
|---|---|
| ![Согласованность](docs/artifact_counts.png) | [docs/sigma_engines.md](docs/sigma_engines.md) |

| Несколько include/exclude в одном столбце | Карточки программ |
|---|---|
| ![Несколько условий в столбце](docs/multi_filter.png) | ![Карточки программ](docs/program_cards.png) |

## Быстрый старт

Требования: Windows, Python **3.10+**. Обязательных сторонних Python-пакетов нет.

```powershell
cd F:\Dekstop\.A_Porgramm\program

# 1. Если KAPE уже создал CSV — просто разобрать каталог
python triagehound.py scan "D:\Cases\CASE-01\KAPE" --serve

# 2. Если в триаже сырые EVTX/hives/prefetch — указать каталог EZ Tools
python triagehound.py scan "D:\Cases\CASE-01\KAPE" `
    --ez-tools "C:\Tools\KAPE\Modules\bin" `
    --tools auto `
    --serve

# 3. Linux/UAC (например, коллекция WhaleSecret)
python triagehound.py scan "F:\Dekstop\HTB\WhaleSecret" `
    --out cases\WhaleSecret --serve
```

После скана откроется `http://127.0.0.1:8765/`.

Если `--ez-tools` не указан, TriageHound ищет утилиты в:
- переменной окружения `TRIAGEHOUND_EZ_TOOLS`;
- `KAPE\Modules\bin` рядом с каталогом триажа;
- `C:\Tools`, `C:\DFIR`, `D:\Tools`, `D:\DFIR` и соседних типовых каталогах.

Проверить, что нашлось:

```powershell
python triagehound.py tools "D:\Cases\CASE-01\KAPE"
```

## Команды

```text
python triagehound.py scan <каталог> [--out <кейс>] [--serve]
python triagehound.py serve <кейс> [--port 8765] [--no-open]
python triagehound.py report <кейс> [--out report.html]
python triagehound.py tools [<каталог>] [--ez-tools <bin>]
python triagehound.py llm-install [--model qwen3-0.6b|qwen2.5-0.5b|smollm2-135m]
python triagehound.py llm-status
```

Полезные опции `scan`:

| Опция | Смысл |
|---|---|
| `--tools auto` | запускать EZ Tools только если есть сырые артефакты без готовых CSV |
| `--tools run` | принудительно запустить парсеры для сырых артефактов |
| `--tools off` | использовать только существующие CSV |
| `--host NAME` | задать хост для артефактов без `Computer` |
| `--max-nodes N` | ограничить `graph.json` (по умолчанию 4500) |
| `--max-mft-rows N` | ограничить число строк MFT |
| `--no-report` | не создавать `report.html` |
| `--force` | перезаписать результаты в существующем кейсе |

## Поддерживаемые артефакты

| Артефакт | Источник | Что даёт графу |
|---|---|---|
| Event Log | `EvtxECmd` → CSV или raw `.evtx` | входы, 4688, службы, задачи, Defender, PowerShell, RDP, WMI, BITS, firewall, USB/PnP |
| Prefetch | `PECmd` | запуск программ, количество запусков, последнее время |
| ShimCache / AppCompatCache | `AppCompatCacheParser` | следы исполнения и присутствия файлов |
| Amcache | `AmcacheParser` | метаданные PE, хеши, издатель, PnP-устройства, драйверы |
| SRUM | `SrumECmd` | сетевая активность и использование приложений по пользователю |
| MFT | `MFTECmd` | файлы, временные метки, Zone.Identifier, NTFS ADS; **полный каталог** для MFT Explorer (каталоги, удалённые записи, системные файлы) |
| USN Journal | `$Extend\\$J` | создание/удаление/переименование/потоки файлов, включая уже удалённые |
| LNK / JumpList | `LECmd` / `JLECmd` | цель, аргументы, рабочий каталог, источник ярлыка, Startup/LOLBin |
| ShellBags | `SBECmd` | просмотренные пользователем папки и пути |
| Registry | `RECmd` + встроенный batch | Run/RunOnce, службы, UserAssist, BAM/DAM, USBSTOR, Defender exclusions, Winlogon/IFEO/AppInit |
| ShellBags | `SBECmd` | доступ к каталогам и файлам |
| JumpList / LNK | `JLECmd` / `LECmd` | недавно открытые файлы и связь «пользователь → файл» |
| Browser | Chromium `History`, Firefox `places.sqlite` | посещённые домены и скачанные файлы |
| USB | Amcache PnP + RECmd USBSTOR | подключённые накопители и пользователь |
| Defender | EVTX + реестр | детекты и попытки отключения защиты |
| UAC: процессы | `ps -ef`, `/proc/*/exe`, cgroups | процессы, PID/PPID, пользователь, исполняемый файл |
| UAC: учётные записи | `passwd`, `group`, `sudoers`, `authorized_keys` | локальные УЗ, группы, sudo, SSH-ключи |
| UAC: systemd/cron | unit-файлы, `systemctl`, crontab | службы, таймеры и задачи |
| UAC: сеть | `ss -tlnp`, `ss -tanp` | слушающие порты и установленные соединения |
| UAC: Docker | `docker ps/inspect/top/logs` | контейнеры, образы, порты, mount, процессы, HTTP-журнал |
| UAC: auth/logs | `auth.log`, syslog, last | SSH-входы, sudo, изменения УЗ |
| UAC: security | SUID/SGID/capabilities, world-writable, hidden files, hashes | привилегированные файлы и аномалии прав |
| UAC: bodyfile | Sleuth Kit bodyfile | индекс файловой системы, доступен через Source Inspector |

Сырые EVTX, hives, prefetch, `$MFT` и `SRUDB.dat` обрабатываются через EZ Tools. Для «грязных» hives парсеры запускаются с `--nl`, а неудачные запуски видны на вкладке **Источники**.

## Модель графа

Узлы:

`Host`, `User`, `Group`, `Binary`, `Script`, `File`, `Service`, `Task`, `Network`, `USB`, `Registry`, `Process`, `Container`, `Artifact`, `Hash`.

Основные связи:

- `User/Host → Binary` — `EXECUTED`;
- `User → File` — `OPENED`;
- `Host → Service` и `Service → Binary` — служба и её образ;
- `Host → Task` и `Task → Binary` — задача планировщика;
- `User → Host` — `AUTHENTICATED` / `FAILED_AUTH`;
- `User → Network` — `AUTH_FROM`;
- `Binary → Network` — `CONNECTED` / `DNS_QUERY` / `REFERENCED`;
- `User → Script` — `RAN_SCRIPT`;
- `Host → Binary` — `AUTORUN` / `WMI_PERSIST` / `DEFENDER_DETECT`;
- `USB → Host` и `User → USB` — подключение и использование;
- `Actor → User/Group` — создание, удаление, изменение членства;
- `User → Process` — `RUN_AS`, `Process → Process` — `SPAWNED`, `Process → Binary` — `RUNS_IMAGE`;
- `Host → Container` — `HAS_CONTAINER`, `Container → Process` — `CONTAINS`;
- `Network → Container/Host` — `HTTP_REQUEST`, `Container → Network` — `EXPOSES`;
- `User → Binary` — `SUDO`, `Host → File` — `HAS_FILE`;
- `Host → Artifact` — `HAS_ARTIFACT`, `Artifact → Hash` — `CONTAINS`, `Binary → Hash` — `HAS_HASH`;
- `File → File` — `HAS_ADS`, `Host → File` — `USN_EVENT`.

У каждого узла и ребра есть:
- `risk` 0–100;
- `first_seen` / `last_seen`;
- количество наблюдений;
- `evidence[]` с артефактом, EventID, временем и исходным файлом.

Находка связывает узлы/рёбра, содержит severity, MITRE ATT&CK, рекомендацию и доказательства.

## Правила

Реализованы проверки, среди которых:

- обфусцированный PowerShell, download cradle, anti-forensics;
- LOLBin-паттерны (`certutil`, `bitsadmin`, `mshta`, `rundll32`, `regsvr32`, `wmic`);
- подозрительные службы, задачи, Run-ключи, WMI-подписки;
- очистка журналов, отключение Defender, firewall-правила;
- цепочки процессов: Office → интерпретатор/LOLBin, веб-сервер → cmd/PowerShell, системная служба → оболочка;
- создание учётных записей и добавление в привилегированные группы;
- явные учётные данные, внешние RDP/сетевые входы, brute-force;
- LSASS/minidump, инъекции, теневые копии, PsExec;
- экспорт `HKLM\SAM|SYSTEM|SECURITY` через `reg save`, `ntdsutil`, удаление USN-журнала, `msiexec` по URL, `forfiles` → интерпретатор;
- PowerShell: AMSI bypass (`amsiInitFailed`/`AmsiUtils`), исключения Defender, очистка журналов и USN.
- запуск из Temp/AppData/ProgramData, маскировка системных имён, инструменты атакующих;
- всплеск разведки (`whoami`, `net`, `systeminfo`, …);
- USB-устройства;
- LNK/JumpList: Startup, LOLBin, `-enc`, `-w hidden`, URL в аргументах, маскировка под Edge Update;
- `$J`: создание/переименование/удаление подозрительных файлов (`msedgeupdate.dll`, `EdgeUpdate.lnk`, `CV_*`, payload/startup);
- MFT ADS: скрытые потоки и path traversal-имена;
- MFT: файлы в папке Startup, двойные расширения, Bidi/завершающие пробелы в имени, `Zone.Identifier` у загруженных файлов в Temp/Downloads/Startup, удалённые исполняемые файлы с подозрительными именами. `SI<FN` выводится как атрибут для ручной проверки, а не как автоматический приговор: он часто встречается при копировании и распаковке;
- WinRAR < 7.13 (CVE-2025-8088);
- Linux/UAC: SQL/HTTP-аномалии Superset, перебор `/api/v1/database/<id>`, автоматизированные клиенты (python-requests, nmap, sqlmap), подозрительные cron/процессы, reverse shell, SUID в пользовательских каталогах, world-writable в системных путях, Docker socket/privileged-контейнеры, внешние порты.

Это **эвристики для приоритизации**, а не приговор. Всегда проверяйте доказательства и контекст.

### Расширенная аналитика (`triagehound/analytics.py`)

После применения базовых правил TriageHound анализирует кейс целиком и добавляет находки с тегами `methods` (они видны в карточке находки в блоке **МЕТОДЫ АНАЛИЗА**):

- **Кодированные payload/строки**: Base64-блоки в командах и скриптах, энтропия токена, декодирование без запуска (PE/ZIP/ELF-заголовки, PowerShell/загрузчики), anti-VM-проверки, длительные задержки перед payload;
- **Метаданные и подписи**: несоответствие издателя известному имени файла, неподписанные драйверы/пользовательские бинарники, PE-link-date в будущем (с исключением известных вендоров);
- **URL и домены**: IP-literal URL, punycode, подозрительные TLD, исполняемые файлы в URL, DGA/DNS-tunneling-эвристика по длине, энтропии, доле цифр и глубине домена;
- **Сеть**: периодические соединения (beaconing) по timestamped CONNECT/DNS/UAC HTTP/UAC network, аномальный исходящий объём SRUM NetworkUsages, подозрительные Linux-listener/outbound;
- **HTTP/protocol**: traversal, SQLi-паттерны, JNDI, известные exploit/webshell-пути, расширенный набор сканирующих User-Agent;
- **Файловая система**: USN-всплеск переименований в зашифрованные расширения, ransomware-записки в MFT;
- **Linux/UAC**: `sudoers NOPASSWD`, `ld.so.preload`, profile/bashrc/rc.local-автозагрузка, `pam_exec`, at-jobs, привилегированные группы, `authorized_keys`, sudo GTFOBins, процессы из `/tmp`/`/dev/shm`, очистка следов и защит;
- **Корреляция и последовательности**: загрузка → запуск, создание учётной записи → вход, запуск раньше MFT-создания, события из будущего, несколько механизмов персистентности, многоэтапная активность хоста;
- **Windows-команды**: UAC bypass через `fodhelper`/`computerdefaults`/`sdclt` + `ms-settings`, изменение владельца/ACL защищённых каталогов.

Часть методов из списка неприменима к триажу без дополнительных данных (сырые PE/ELF-образцы, ETW/EDR-телеметрия, pcap/TLS, e-mail, ML-модели). Это явно зафиксировано в [docs/heuristics.md](docs/heuristics.md), чтобы не выдавать пороги за машинное обучение или внешнюю TI.

## Интерфейс

- **Граф** — фильтры по типам, риску, хосту; «Только инцидентные», «Скрыть одиночные», «Скрыть системные УЗ Linux», «Весь граф»; кластерная раскладка по типам, силовая раскладка, коллизии подписей подавляются.
- **Дерево** — иерархическая схема с корнем-хостом и поколениями слева направо; это фокусный обзор, кнопка «Вписать» и зум.
- **Текст** — полное дерево **всех** объектов кейса (не только видимых узлов): иерархия, `├─`/`└─`, связи, артефакты, хеши, объекты вне связей. Переключатель **«Все перекрёстные связи»** добавляет ссылки на объекты, уже показанные в другой ветке (например, EVTX → хеш).
- **Масштаб текста** — `A−` / `A+` в шапке, 85–140%, сохраняется в браузере.
- **Находки** — severity, описание, MITRE, связанные объекты, доказательства и автоматически собранная очередь IR: первые критичные/высокие гипотезы, следующий шаг и процент записей, привязанных к объектам графа.
- **Таймлайн** — хронология значимых событий с переходом к объекту.
- **Артефакты** — исследователь записей: EVTX/Prefetch/Amcache/ShimCache/SRUM/MFT/ADS/LNK/JumpList/ShellBags/USN/Registry, Linux/UAC процессы, auth, Docker, HTTP, файлы. Фильтры по категории, хосту, типу события, исходному файлу и поиску. Для MFT есть отдельная кнопка **MFT**.
- **Artifact Workbench** — полноэкранный просмотр в четырёх форматах:
  - **Таблица** (Timeline Explorer-style): нормализованные колонки, поиск, сортировка, «только инцидентные», перетаскивание ширины колонок и боковая карточка строки. **В одном столбце можно задать несколько условий**: в текстовом фильтре — `значение1 | значение2 | !исключить1 | !исключить2`; положительные значения объединяются по ИЛИ, каждое `!значение` исключается, разные столбцы объединяются по И. В столбцах-списках переключатель **`=` / `≠`** задаёт режим следующего выбранного значения; значения можно добавлять многократно. Каждое условие показывается отдельным чипом и снимается независимо; выбранные фильтры, поиск и сортировка применяются к CSV-экспорту.
  - **MFT Explorer**: двухпанельный просмотр, как в MFTECmd: слева ленивое дерево каталогов, в центре файлы выбранной папки или результаты поиска, справа полная карточка MFT-записи. Показывает `InUse/Deleted`, каталоги, ADS, `SI<FN`, размер, entry/sequence, Zone.Identifier и все метки $STANDARD_INFORMATION/$FILE_NAME; есть фильтры «только используемые», «только каталоги», «скрыть системные» и сортировка. Поиск идёт по всему каталогу MFT, включая удалённые записи.
  - **Группы**: сворачиваемые группы по EventID/каналу, артефакту, событию, хосту, пользователю, процессу, дню, пути или каталогу. Удобно для EVTX, реестра, LNK и USN.
  - **Карточки программ**: уникальные исполняемые файлы из Prefetch/Amcache/ShimCache с числом запусков, последним запуском, издателем, версией, хешем, риском и периодом наблюдений.
  Открывается из записи, карточки артефакта или файла источника; для raw EVTX/MFT/LNK автоматически подхватывает CSV, созданный EZ Tools.
- **Сводка** — вкладка с разделом **DFIR-обзор**, уникальными IOC и инвентарём артефактов. DFIR-обзор показывает приоритетные направления (выполнение/доставка, доступ/учётные данные, защита/anti-forensics, сеть), число критичных и высоких находок, публичные IP, хеши, долю записей с привязкой к графу и **покрытие коллекции** с конкретными пробелами (нет EVTX, MFT, USN, Prefetch, реестра и т. д.). IOC-индекс строится на сервере: IP/домены/URL/хеши извлекаются из структурированных полей и только из сетевого контекста свободного текста; версии файлов, имена в путях и служебные диапазоны не попадают в публичные IOC; каждый индикатор хранит записи, хосты, источники, уверенность и область IP. Есть фильтр «Только публичные IP». Клик открывает карточку объекта или его записи.
- **Детали объекта** — все свойства узла, полный список связей и доказательств; из доказательства можно перейти к исходной записи артефакта.
- **Source Inspector** — открывает сам файл источника с нумерацией строк, поиском, догрузкой и hex-режимом. Кнопка есть в записи и в списке файлов.
- **Навигация** — «Показать на графе», «Записи источника», «Записи артефактов» для выбранного объекта.
- **Поиск** — `Ctrl+K`, по меткам, путям, IP, командным строкам, тексту скриптов и записям артефактов.
- **Путь** — выберите узел → «Путь от» / «Путь до»; подсветится кратчайший маршрут.
- **Экспорт** — JSON графа, CSV находок, печать/PDF.

Управление мышью: колесо — зум, перетаскивание фона — панорама, перетаскивание узла — перемещение (в графе), двойной клик — фокус на окружении.

### Как провалиться в артефакт

1. Откройте вкладку **Артефакты**.
2. Выберите категорию слева или исходный файл, либо отфильтруйте таблицу.
3. Нажмите на запись — справа появятся все поля, `attrs`, путь, нормализованный и исходный, EventID, канал, пользователь, хост, командная строка, источник.
4. Внизу записи — связанные объекты и связи между ними. Кнопка **«Показать на графе»** подсветит их, **«Нормализованная таблица»** откроет Artifact Workbench, **«CSV для Timeline Explorer»** подготовит выгрузку, **«Открыть файл»** откроет Source Inspector.
5. В Source Inspector можно искать по содержимому, переключаться на hex и догружать большие файлы.
6. Из карточки объекта можно нажать **«Записи артефактов · N»** и увидеть только записи, которые относятся к этому объекту.
7. В блоке доказательств объекта каждая запись тоже кликабельна и открывает исходный артефакт.

Размер текста по умолчанию 110%, регулируется кнопками `A−` / `A+` и запоминается.

## Результаты скана

```text
cases/<имя>/
├── case.json        # краткие метаданные
├── graph.json       # полный граф + records (записи артефактов для drill-down)
├── report.html      # автономный HTML-отчёт
└── parsed/          # CSV, созданные EZ Tools (если запускались)
```

`graph.json` можно обрабатывать своими скриптами: это обычный JSON с `nodes`, `edges`, `findings`, `timeline`, `records`, `artifacts`, `iocs`, `mft` и `mft_sources`. Каждая запись `records[]` содержит нормализованные поля и `attrs`, а `node_ids` связывает её с объектами графа. `mft[]` — компактные массивы в порядке `mft_meta.schema`; `iocs` — готовый индекс для сводки и отчётов.

> Кейсы, созданные версией 1.0, не содержат `records`. Для новой вкладки «Артефакты» пересоздайте кейс командой `scan` — данные кейса при этом не затрагиваются.

> Кейсы до 1.5 не содержат `mft[]` и серверный `iocs`. Интерфейс откроется и построит IOC резервным способом, но **MFT Explorer** и полный каталог появятся только после пересканирования кейса. Кейсы 1.5.0 при запуске `serve`/`report` автоматически получают обновлённый IOC-индекс в памяти (включая IP из вложенных `event_data`), без перезаписи файлов кейса. Полный MFT увеличивает `graph.json` (в демонстрационном кейсе — примерно до 90 МБ на 240 тыс. строк); каталог ограничен 300 000 строками, а таблица записей и находки сохраняются полностью.

## Архитектура

```text
triagehound/
├── cli.py          # команды
├── discovery.py    # поиск и классификация артефактов
├── ez.py           # оркестрация Eric Zimmerman Tools
├── ingest.py       # пайплайн скана
├── builder.py      # нормализация наблюдений → узлы/рёбра
├── rules.py        # детекты и MITRE
├── graph.py        # модель графа, риск, pruning, сериализация, каталог MFT
├── iocs.py         # серверная индексация IOC и классификация IP
├── analytics.py    # расширенные скриптовые эвристики, корреляция, sequence/temporal/statistics
├── ml.py           # обученная компактная ML-модель, нормализатор команд, KNN-эмбеддинги
├── llm.py          # локальный llama.cpp/Ollama/OpenAI-совместимый клиент и установщик моделей
├── hybrid.py       # гибридный пайплайн: профили + ML + LLM + интеграция с findings/графом
├── data/           # command_model.json (~45 КБ) и обучающий корпус
├── external.py     # оркестрация YARA/Sigma/Autoruns/RegRipper/Plaso
├── yara.py         # YARA CLI: staging файлов, разбор совпадений, Findings
├── sigma.py        # встроенный Sigma-оценщик EVTX
├── regripper.py    # RegRipper rip.exe для offline hives
├── autoruns.py     # Autoruns/fallback автозапусков
├── plaso.py        # Plaso l2tcsv и встроенная Supertimeline
├── parsers/        # EVTX, Prefetch, Amcache, ShimCache, SRUM, MFT/ADS, LNK, USN, RECmd, Browser, UAC/Linux
├── web.py          # локальный HTTP-сервер + Source Inspector API
└── static/         # UI без внешних зависимостей
tools/
├── train_command_model.py  # воспроизводимое обучение ML-модели без внешних зависимостей
```

Добавление нового артефакта: новый модуль в `parsers/`, классификация в `discovery.py`, ветка в `_parse_file()` и правило в `rules.py`. Парсер создаёт `Observation`, остальную нормализацию и связи делает `Builder`.

## Ограничения

- Временные метки отображаются как в источнике (EvtxECmd/PECmd обычно UTC); для UAC часовой пояс может быть локальным для хоста.
- Сырые реестровые hive-файлы требуют EZ Tools; при `--tools off` обрабатываются только CSV.
- В граф MFT/Amcache попадают только значимые объекты (пользовательские каталоги, исполняемые файлы, архивы, ADS), чтобы не перегружать расследование. Полный каталог MFT хранится отдельно в `mft[]` (до 300 000 строк) и доступен в MFT Explorer.
- UAC поддерживает Linux-коллекции с `uac.log` + `live_response`; другие форматы UAC могут требовать доработки.
- Это не замена полному forensic-пакету: TriageHound помогает быстро увидеть связи и приоритеты, а не доказывает факт атаки.
- Нет встроенной отправки в Neo4j/BloodHound; экспорт JSON/CSV можно адаптировать под свой пайплайн.
- YARA/Sigma используют встроенные снимки открытых баз; для обновления замените `rules/` или укажите `--yara-rules`. Autoruns не входит в архив (лицензия Sysinternals) и требует прав администратора для offline-режима; без него используется fallback. Plaso устанавливается отдельно (`pip install plaso`), иначе строится встроенная Supertimeline.
- Source Inspector ищет по первым 200 КБ (догрузка доступна), а для очень больших бинарных файлов показывает hex-фрагмент.
- Локальная LLM не является источником истины: Qwen3-0.6B/другие компактные модели могут ошибаться в формулировках и вердиктах. В auto-режиме данные не покидают машину; LLM можно отключить `--llm off`, оставив обученный ML и KNN. Установка модели требует сети и выполняется только явной командой `llm-install`.
- Гибридный скан с Qwen3 в reasoning-режиме может занимать дополнительное время (десятки секунд на одну команду на CPU); ограничивайте `--llm-max-commands` и `--llm-timeout`.

## Безопасность

- Сервер слушает `127.0.0.1`.
- Нет CDN, внешних шрифтов и аналитики.
- Гибридный ML/LLM-этап в auto-режиме использует только localhost (llama.cpp/Ollama); сканирование и `serve` не загружают модели из сети. Явный не-localhost `--llm-url` передаёт выбранные аномальные команды и агрегированную сводку внешнему эндпоинту — используйте только осознанно.
- HTML-отчёт автономен и не требует сети.
- Содержимое артефактов экранируется при выводе в UI.
- Не запускайте TriageHound с правами выше необходимых; для чтения триажа достаточно обычного пользователя.

## Тесты

```powershell
python -m unittest discover -s tests -v
```

Тесты не используют реальные данные: создают минимальный синтетический Windows-триаж, MFT-каталог, UAC-коллекцию, проверяют привязку хешей, графовые связи, извлечение IOC (включая вложенные `event_data`/IP-literal URL) без ложных версий, новые эвристики цепочек процессов, credential dumping, MFT Startup, Base64/anti-VM/метаданные/beaconing/download→exec, Linux-конфигурации и HTTP-payload, а также нормализатор команд, качество обученной ML-модели, KNN-новизну, гибридный fallback, записи `AI / ML`, псевдо-LLM OpenAI-совместимый сервер и калибровку LLM-ответов.

## Лицензия

MIT. См. `LICENSE`.
