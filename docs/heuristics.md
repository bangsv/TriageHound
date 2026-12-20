# Эвристический анализ TriageHound: применимость 48 методов

Документ фиксирует, что реально реализовано скриптами по данным триажа **KAPE (Windows)** и **UAC (Linux)**, что работает в ограниченном объёме, а что невозможно без дополнительной телеметрии. TriageHound не отправляет данные во внешние TI-сервисы и не запускает найденные файлы.

Обозначения:

- **Да** — есть правило/аналитика, работающая по данным кейса.
- **Ограничено** — реализована только часть, доступная по имеющимся полям; ограничение указано в примечании.
- **Нет** — для метода нужны данные, которых нет в обрабатываемом триаже (сырые PE/ELF-образцы, ETW/EDR-телеметрия, pcap/TLS, письма, обучающие модели).

| № | Метод | Статус | Реализация в TriageHound и ограничения |
|---:|---|---|---|
| 1 | Structural Analysis | Нет | Нужны байты PE/ELF/Mach-O и разбор заголовков/секций; парсеры триажа образцы не анализируют. |
| 2 | API Import Analysis | Нет | Нет таблицы импортов PE/ELF; командные строки и метаданные не заменяют импорт-анализ. |
| 3 | String Analysis | Да | `CMD_RULES`, `PS_PATTERNS`, PowerShell/LOLBin-паттерны, UAC `SUSPICIOUS_CMD`, а также `analytics.py`: Base64, anti-VM, отложенное выполнение, подозрительные URL, HTTP-payload, sudo-команды и команды очистки следов. |
| 4 | Entropy Analysis | Ограничено | Энтропия Base64-блоков в командах/скриптах и меток доменов (DGA/DNS tunneling). Энтропия файлов на диске недоступна без сырых образцов. |
| 5 | Packer Detection | Нет | Нужны секции/импорты/сигнатуры упаковщиков сырого PE; по метаданным Amcache это достоверно не определяется. |
| 6 | Digital Signature Analysis | Ограничено | `metadata_publisher_mismatch`, `unsigned_driver_file`, `unsigned_user_binary` по `publisher/company/signed/signature_status` из Amcache/метаданных. Криптографическая проверка и отзыв сертификата не выполняются. |
| 7 | Metadata Analysis | Да | Несоответствие издателя имени файла, неподписанные драйверы/пользовательские бинарники, аномальная дата компоновки PE; MFT-метаданные, `SI<FN`, ADS, `Zone.Identifier`. |
| 8 | Fuzzy Hashing | Нет | Нет доступа к содержимому образцов и библиотеки нечёткого хеширования; имена/хеши не являются fuzzy-hash. |
| 9 | Code Similarity Analysis | Нет | Нет инструкций/байтов кода. |
| 10 | Process Behavior Analysis | Да | Lineage-правила (`office_spawns_shell`, `webserver_spawns_shell`, `service_spawns_shell`, `temp_parent_spawns_shell`), запуск из пользовательских каталогов, LOLBin/known offensive tools, Linux-процессы из `/tmp`, `/dev/shm`, удалённые бинарники, sudo/GTFOBins. |
| 11 | System Call Analysis | Нет | Syscall/ETW-телеметрии в триаже нет. |
| 12 | API Behavior Analysis | Нет | Вызовы Windows API (ETW/EDR) не входят в набор артефактов. |
| 13 | Memory Behavior Analysis | Нет | Дампы памяти, inspection памяти и RWX-телеметрия отсутствуют. |
| 14 | File System Behavior Analysis | Да | MFT Startup/двойные расширения/подозрительные имена/удалённые файлы/ransom-записки, USN-всплеск переименований в зашифрованные файлы, MFT-каталог и ADS. |
| 15 | Registry Analysis | Ограничено | Уже есть правила по Run/RunOnce, службам, UserAssist, BAM/DAM, USBSTOR, Defender-исключениям. Новые Windows-команды UAC bypass/ACL tamper учитывают реестровые пути, но отдельного полного разбора произвольных hive-ключей нет. |
| 16 | Persistence Analysis | Да | Windows: службы, задачи, Run-ключи, WMI, Startup MFT. Linux: cron, systemd unit `ExecStart`, `sudoers NOPASSWD`, `authorized_keys`, `ld.so.preload`, profile/bashrc/rc.local, `pam_exec`, at-jobs. Плюс `multi_persistence_mechanisms`. |
| 17 | Privilege Escalation Analysis | Да | Windows UAC bypass (`windows_uac_bypass_command`), Linux SUID/SGID в пользовательских путях, world-writable, привилегированные группы, sudo GTFOBins, UID 0, `NOPASSWD`. |
| 18 | Defense Evasion Analysis | Да | Defender tamper, очистка/отключение журналов, удаление USN, AMSI bypass, PowerShell hidden/encoded, `msiexec http`, `forfiles`, `reg save`, `ntdsutil`, Linux `setenforce 0`, остановка auditd/AppArmor/firewall, `history -c`, очистка `/var/log`, ACL tamper. |
| 19 | Account Behavior Analysis | Да | Windows: создание/удаление/изменение, привилегированные группы, вход с внешнего IP, brute-force, `new_account_used_for_logon`. Linux: UID 0, привилегированные группы, ключи `authorized_keys`, аномальные sudo-команды. |
| 20 | Network Behavior Analysis | Да | Соединения из EVTX/Sysmon, UAC network, подозрительные исходящие Linux-процессы, URL с IP, периодические соединения, аномальный исходящий трафик SRUM. |
| 21 | DNS Analysis | Ограничено | DGA/DNS-tunneling-эвристика по длине/энтропии/цифрам/глубине домена; DNS-запросы извлекаются из EVTX/Sysmon 22, браузерной истории и IOC-индекса. Содержимое DNS-пакетов и ответы в объёме pcap недоступны. |
| 22 | Beaconing Detection | Да | `periodic_network_beacon`: минимум 6 событий с временем, медиана 10 с–6 ч, ≥60% интервалов в ±30% медианы, проверка MAD/CV и длительности. Работает по timestamped CONNECT/DNS/UAC HTTP/network записям; без временных меток не применяется. |
| 23 | TLS Fingerprinting | Нет | Нет TLS ClientHello/ServerHello/ JA3/JA4; HTTPS URL даёт только домен/URL. |
| 24 | Protocol Anomaly Detection | Ограничено | HTTP: traversal, SQLi-паттерны, JNDI, известные exploit/webshell пути, автоматизированные User-Agent, существующие UAC SQL/API-правила. Другие протоколы и тела пакетов не разбираются. |
| 25 | Payload Analysis | Ограничено | Анализ текста команд/скриптов, Base64-декодирование без запуска, HTTP path/UA. Содержимое сетевых пакетов и вложений e-mail не анализируется. |
| 26 | Flow Analysis | Ограничено | `srum_outbound_anomaly` по суммарным `bytes_sent/bytes_received` SRUM NetworkUsages (порог 50 МБ, перекос ≥3:1) с исключением типовых облачных/бэкап-процессов. Это не flow-сенсор и не доказательство эксфильтрации. |
| 27 | Statistical Analysis | Да | Пороги/энтропия/доля цифр/регулярность/медиана/MAD/CV, всплески частоты, аномалии объёма SRUM, группировка по времени. Не полноценный UEBA-бейзлайн по многим хостам. |
| 28 | Anomaly Detection | Да | Аномалии метаданных, временных меток, редких/необычных родительских процессов, DGA, beaconing, исходящего трафика, Linux-сетевых слушателей. |
| 29 | Frequency Analysis | Да | Brute-force/SSH-перебор, discovery burst, HTTP-инструменты, USN-всплеск, высокая частота запросов; пороги в соответствующих правилах. |
| 30 | Sequence Analysis | Да | `downloaded_file_executed`, `new_account_used_for_logon`, `multi_stage_host_activity`, `multi_persistence_mechanisms`; временная причинность проверяется по timestamp, где он есть. |
| 31 | Correlation Analysis | Да | Связывание событий нескольких артефактов и сущностей графа: download→exec, account→logon, многоэтапная активность хоста, множественная персистентность, сетевые связи процессов. |
| 32 | Temporal Analysis | Да | `periodic_network_beacon`, `temporal_exec_before_creation`, `future_timestamp_anomaly`, `future_pe_link_timestamp`, MFT SI/FN-флаг для ручной проверки, USN-окна. |
| 33 | Network Entropy Analysis | Ограничено | Энтропия меток доменов/поддоменов для DGA/DNS-tunneling; энтропия payload сетевых пакетов недоступна. |
| 34 | Supervised Learning | Нет | Нет размеченного корпуса и обученной модели; инструмент локальный, без внешней TI/ML-инфраструктуры. |
| 35 | Unsupervised Learning | Нет | Не реализовано; пороговые/статистические эвристики — не кластеризация и не ML. |
| 36 | Semi-Supervised Learning | Нет | См. 34–35. |
| 37 | Deep Learning | Нет | См. 34–35. |
| 38 | Reputation Analysis | Ограничено | Офлайн-признаки: IP-literal URL, подозрительные TLD, punycode, известные offensive tools, несоответствие издателя, публичные IP. Внешняя репутация IP/доменов/сертификатов не запрашивается. |
| 39 | Sender Reputation Analysis | Нет | Почтовые отправители/заголовки не входят в парсеры KAPE/UAC. |
| 40 | Header Analysis | Нет | EML/MSG/заголовки писем не парсятся. |
| 41 | URL Analysis | Да | Индекс URL/доменов, `url_ip_literal`, `url_suspicious_indicator`, DGA-эвристика, URL в браузерной истории, HTTP-логах и командных строках. |
| 42 | Attachment Analysis | Ограничено | Косвенно: расширения/двойные расширения, Zone.Identifier, Startup, USN-создание исполняемых/архивов, браузерные загрузки. Содержимое вложений e-mail недоступно. |
| 43 | Language Analysis | Нет | Тексты писем/сообщений и лингвистические признаки не анализируются. |
| 44 | Impersonation Detection | Ограничено | Маскировка имени файла/издателя (`metadata_publisher_mismatch`, `masquerading`, двойные расширения), но не сходство имени отправителя с брендом/сотрудником. |
| 45 | Anti-VM Detection Analysis | Да | `antivm_sandbox_probe`: сочетание продуктов виртуализации/песочницы и контекста проверки (`Win32_ComputerSystem`, CPUID, hypervisor, DMI и т. п.) в командах/скриптах. |
| 46 | Delayed Execution Analysis | Да | `delayed_payload_execution`: `Start-Sleep`/`sleep`/`timeout /t`/`ping -n` ≥30 с вместе с загрузкой/декодированием/запуском; Linux at-jobs и cron как отложенные задания. |
| 47 | Mutex Analysis | Нет | Создание mutex/именованных объектов не входит в доступную телеметрию; строки команд не дают надёжного признака. |
| 48 | Heuristic Scoring | Да | Существующий риск узлов/кейса (`risk`, `risk_score`), severity-взвешивание, объединение находок по `dedupe_key`, теги `methods` у новых находок и агрегированные корреляционные правила. Это прозрачная эвристическая оценка, а не ML-вероятность. |

## Где смотреть в интерфейсе

- Вкладка **Находки** → карточка находки → блок **МЕТОДЫ АНАЛИЗА** (для правил, созданных расширенным аналитиком).
- Вкладка **Сводка** → **DFIR-обзор**: приоритетные направления, покрытие коллекции и гигиена доказательств.
- Вкладка **Артефакты** → запись → нормализованная таблица с фильтрами или MFT Explorer.

## Практические границы

Эвристики предназначены для приоритизации. Ни одна из них не доказывает атаку сама по себе: проверяйте источник, время, пользователя и связанные объекты. Правила с потенциально легитимной активностью (beaconing, исходящий трафик SRUM, sudo, DGA, анти-VM) имеют среднюю критичность и явно описывают альтернативные объяснения.
