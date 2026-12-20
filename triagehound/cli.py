from __future__ import annotations

import argparse
import os
import shutil
import sys
import time
from pathlib import Path

from . import APP_NAME, __version__
from .export import generate_report
from .ingest import ScanOptions, scan
from .util import human_size, plural_ru, sanitize_filename
from .web import serve_case


def _utf8_console() -> None:
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8", errors="replace")
        except (AttributeError, ValueError):
            pass


def _case_dir(input_dir: Path, name: str, out: str, force: bool) -> Path:
    if out:
        return Path(out).expanduser().resolve()
    base = Path.cwd() / "cases"
    target = base / sanitize_filename(name)
    if target.exists() and not force:
        target = base / f"{sanitize_filename(name)}_{time.strftime('%Y%m%d_%H%M%S')}"
    return target.resolve()


def _print_summary(result, report: Path | None) -> None:
    meta = result.graph_data["meta"]
    counts = meta["counts"]
    sev = meta["severity"]
    print()
    print("=" * 68)
    print(f"  {APP_NAME} {__version__}")
    print("=" * 68)
    print(f"  Кейс:       {meta.get('case_name')}")
    print(f"  Источник:   {meta.get('source_dir')}")
    print(f"  Хосты:      {', '.join(meta.get('hosts') or ['—'])}")
    print(f"  Артефакты:  {counts.get('artifacts', 0)}")
    print(f"  Наблюдения: {counts.get('observations', 0)}")
    print(f"  Узлы:       {counts.get('nodes', 0)}")
    print(f"  Связи:      {counts.get('edges', 0)}")
    print(f"  Находки:    {counts.get('findings', 0)}  "
          f"(critical {sev.get('critical', 0)}, high {sev.get('high', 0)}, "
          f"medium {sev.get('medium', 0)}, low {sev.get('low', 0)})")
    print(f"  Риск:       {meta.get('risk_score', 0)}/100")
    print(f"  Время:      {result.elapsed:.1f} с")
    ext = result.graph_data.get("external") or {}
    if ext.get("enabled"):
        y = ext.get("yara") or {}
        s = ext.get("sigma") or {}
        rr = ext.get("regripper") or {}
        ar = ext.get("autoruns") or {}
        pl = ext.get("plaso") or {}
        print(f"  YARA:       {y.get('matches', 0)} совпадений / {y.get('files_scanned', 0)} файлов ({y.get('status', '—')})")
        print(f"  Sigma:      {s.get('matches', 0)} совпадений / {s.get('records_scanned', 0)} событий ({s.get('mode', '—')})")
        print(f"  RegRipper:  {rr.get('findings', 0)} находок / {rr.get('records', 0)} записей ({rr.get('status', '—')})")
        print(f"  Autoruns:   {ar.get('records', 0)} записей, {ar.get('findings', 0)} находок ({ar.get('status', '—')})")
        print(f"  Supertimeline: {pl.get('timeline_events', 0)} событий ({pl.get('mode', '—')})")
    if ext.get("correlation"):
        print(f"  Корреляция: {ext['correlation'].get('findings', 0)} подтверждённых объектов")
    print(f"  Кейс:       {result.case_dir}")
    if report:
        print(f"  Отчёт:      {report}")
    if result.graph_data.get("warnings"):
        print("\n  Предупреждения:")
        for warning in result.graph_data["warnings"][:8]:
            print(f"   - {warning}")
    print("=" * 68)
    if sev.get("critical") or sev.get("high"):
        print("  Начните с вкладки «Находки» и критических объектов.")
    else:
        print("  Откройте граф и проверьте наиболее связанные сущности.")
    print()


def cmd_scan(args: argparse.Namespace) -> int:
    input_dir = Path(args.input).expanduser().resolve()
    name = args.name or input_dir.name or "case"
    case_dir = _case_dir(input_dir, name, args.out, args.force)
    if case_dir.exists() and args.force:
        # Only remove TriageHound-owned artifacts, never the evidence source.
        for filename in ("graph.json", "case.json", "report.html"):
            p = case_dir / filename
            if p.exists():
                p.unlink()
        parsed = case_dir / "parsed"
        if parsed.exists():
            shutil.rmtree(parsed, ignore_errors=True)
    case_dir.mkdir(parents=True, exist_ok=True)

    def progress(message: str) -> None:
        if not args.quiet:
            print(f"  {message}")

    opts = ScanOptions(
        input_dir=input_dir,
        case_dir=case_dir,
        name=name,
        host=args.host or "",
        tools=args.tools,
        ez_tools=args.ez_tools or "",
        max_nodes=args.max_nodes,
        max_mft_rows=args.max_mft_rows,
        external=args.external,
        yara_rules=args.yara_rules or "",
        yara_timeout=args.yara_timeout,
        sigma_timeout=args.sigma_timeout,
        autoruns_path=args.autoruns or "",
        autoruns_timeout=args.autoruns_timeout,
        regripper_path=args.regripper or "",
        regripper_timeout=args.regripper_timeout,
        plaso_timeout=args.plaso_timeout,
        verbose=args.verbose,
        progress=progress,
    )
    try:
        result = scan(opts)
    except KeyboardInterrupt:
        print("\nПрервано.", file=sys.stderr)
        return 130
    except Exception as exc:
        print(f"\nОшибка: {exc}", file=sys.stderr)
        if args.verbose:
            import traceback
            traceback.print_exc()
        return 1

    report = None
    if not args.no_report:
        try:
            report = generate_report(result.case_dir)
        except Exception as exc:
            print(f"Не удалось создать HTML-отчёт: {exc}", file=sys.stderr)

    _print_summary(result, report)
    if args.serve:
        serve_case(result.case_dir, port=args.port, open_browser=not args.no_open)
    return 0


def cmd_serve(args: argparse.Namespace) -> int:
    case_dir = Path(args.case).expanduser().resolve()
    try:
        serve_case(case_dir, port=args.port, open_browser=not args.no_open)
    except FileNotFoundError as exc:
        print(f"Ошибка: {exc}", file=sys.stderr)
        return 1
    except OSError as exc:
        print(f"Ошибка: {exc}", file=sys.stderr)
        return 1
    return 0


def cmd_report(args: argparse.Namespace) -> int:
    case_dir = Path(args.case).expanduser().resolve()
    try:
        out = generate_report(case_dir, Path(args.out).resolve() if args.out else None)
    except FileNotFoundError as exc:
        print(f"Ошибка: {exc}", file=sys.stderr)
        return 1
    print(f"Отчёт: {out} ({human_size(out.stat().st_size)})")
    return 0


def cmd_tools(args: argparse.Namespace) -> int:
    from .ez import discover_tools
    input_dir = Path(args.input).expanduser().resolve()
    status = discover_tools(input_dir, args.ez_tools or "")
    print(f"{APP_NAME}: поиск Eric Zimmerman Tools")
    print(f"Корень: {status.root or '—'}")
    if status.tools:
        print("\nНайдено:")
        for key, path in sorted(status.tools.items()):
            print(f"  {key:12s} {path}")
    if status.missing:
        print("\nНе найдено:")
        for key, exe in sorted(status.missing.items()):
            print(f"  {key:12s} {exe}")
    print("\nСовет: передайте --ez-tools <каталог> с exe-файлами, если автопоиск не сработал.")
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="triagehound",
        description="TriageHound — BloodHound-подобный граф связей из Windows KAPE/UAC триажа.",
    )
    p.add_argument("--version", action="version", version=f"{APP_NAME} {__version__}")
    sub = p.add_subparsers(dest="command", required=True)

    s = sub.add_parser("scan", help="разобрать триаж и построить граф")
    s.add_argument("input", help="каталог KAPE/UAC или каталог с CSV Eric Zimmerman Tools")
    s.add_argument("--out", "-o", help="каталог кейса (по умолчанию ./cases/<имя>)")
    s.add_argument("--name", help="имя кейса")
    s.add_argument("--host", help="принудительно задать имя хоста для артефактов без Computer")
    s.add_argument("--tools", choices=["auto", "run", "off"], default="auto",
                   help="auto: запускать EZ Tools только для сырых артефактов; run: запускать всегда; off: только CSV")
    s.add_argument("--ez-tools", help="каталог с EvtxECmd.exe/PECmd.exe/... (можно указать KAPE\\Modules\\bin)")
    s.add_argument("--max-nodes", type=int, default=4500, help="лимит узлов в graph.json")
    s.add_argument("--max-mft-rows", type=int, default=1_200_000, help="лимит строк MFT")
    s.add_argument("--external", choices=["auto", "off"], default="auto",
                   help="внешние проверки: YARA, Sigma, Autoruns, RegRipper, Plaso/supertimeline")
    s.add_argument("--yara-rules", help="каталог с index.yar или один .yar-файл (по умолчанию встроенная база YARA-Rules)")
    s.add_argument("--yara-timeout", type=int, default=180)
    s.add_argument("--sigma-timeout", type=int, default=90)
    s.add_argument("--autoruns", help="путь к autorunsc64.exe/autorunsc.exe; иначе поиск в PATH")
    s.add_argument("--autoruns-timeout", type=int, default=150)
    s.add_argument("--regripper", help="путь к rip.exe; по умолчанию встроенный RegRipper")
    s.add_argument("--regripper-timeout", type=int, default=90)
    s.add_argument("--plaso-timeout", type=int, default=300)
    s.add_argument("--no-report", action="store_true", help="не создавать report.html")
    s.add_argument("--serve", action="store_true", help="запустить локальный веб-интерфейс после скана")
    s.add_argument("--port", type=int, default=8765, help="порт веб-интерфейса")
    s.add_argument("--no-open", action="store_true", help="не открывать браузер")
    s.add_argument("--force", action="store_true", help="перезаписать graph.json/case.json в существующем кейсе")
    s.add_argument("--verbose", action="store_true")
    s.add_argument("--quiet", action="store_true")
    s.set_defaults(func=cmd_scan)

    v = sub.add_parser("serve", help="открыть кейс в локальном веб-интерфейсе")
    v.add_argument("case", help="каталог кейса с graph.json")
    v.add_argument("--port", type=int, default=8765)
    v.add_argument("--no-open", action="store_true")
    v.set_defaults(func=cmd_serve)

    r = sub.add_parser("report", help="собрать автономный HTML-отчёт")
    r.add_argument("case", help="каталог кейса")
    r.add_argument("--out", "-o", help="путь к HTML-файлу")
    r.set_defaults(func=cmd_report)

    t = sub.add_parser("tools", help="проверить наличие Eric Zimmerman Tools")
    t.add_argument("input", nargs="?", default=".", help="каталог триажа для автопоиска")
    t.add_argument("--ez-tools", help="каталог с утилитами")
    t.set_defaults(func=cmd_tools)
    return p


def main(argv: list[str] | None = None) -> int:
    _utf8_console()
    parser = build_parser()
    args = parser.parse_args(argv)
    return args.func(args)
