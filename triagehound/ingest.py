from __future__ import annotations

import time
import traceback
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable, Optional

from . import __version__
from .builder import Builder
from .discovery import ArtifactFile, discover, infer_hosts, summarize
from .ez import ToolRunner, ToolStatus, discover_tools, needs_tools
from .graph import Graph
from .parsers.amcache import (
    parse_amcache_containers,
    parse_amcache_devices,
    parse_amcache_drivers,
    parse_amcache_files,
)
from .parsers.browser import parse_browser
from .parsers.evtx import parse_evtx_csv
from .parsers.mft import parse_mft
from .parsers.prefetch import parse_prefetch
from .parsers.registry import parse_recmd
from .parsers.shellitems import parse_shellitems
from .parsers.shimcache import parse_shimcache
from .parsers.srum import parse_srum_app_resource, parse_srum_network_usages, parse_srum_timeline
from .parsers.uac import parse_uac
from .parsers.usn import parse_usn
from .util import now_iso, sanitize_filename, write_json


@dataclass
class ScanOptions:
    input_dir: Path
    case_dir: Path
    name: str = ""
    host: str = ""
    tools: str = "auto"          # auto | run | off
    ez_tools: str = ""
    max_nodes: int = 4500
    max_mft_rows: int = 1_200_000
    external: str = "auto"       # auto | off
    yara_rules: str = ""
    yara_timeout: int = 180
    sigma_timeout: int = 90
    autoruns_path: str = ""
    autoruns_timeout: int = 150
    regripper_path: str = ""
    regripper_timeout: int = 90
    plaso_timeout: int = 300
    # Hybrid ML/LLM stage (runs after heuristics and external analyzers).
    ml: str = "auto"                  # auto | off
    ml_anomaly_threshold: float = 0.55
    ml_risk_threshold: float = 0.50
    ml_finding_threshold: float = 0.62
    ml_max_findings: int = 22
    llm: str = "auto"                 # auto | off | local | openai
    llm_model: str = ""
    llm_url: str = ""
    llm_home: str = ""
    llm_max_commands: int = 5
    llm_timeout: float = 240.0
    llm_max_tokens: int = 550
    verbose: bool = False
    progress: Optional[Callable[[str], None]] = None


@dataclass
class ScanResult:
    case_dir: Path
    graph_data: dict
    tool_status: ToolStatus
    elapsed: float
    files: list[ArtifactFile] = field(default_factory=list)


def _log(opts: ScanOptions, message: str) -> None:
    if opts.progress:
        opts.progress(message)


def _parse_file(af: ArtifactFile, builder: Builder, opts: ScanOptions) -> None:
    if af.kind.endswith("_raw"):
        return
    kw = {"host_hint": af.host, "source_rel": af.rel}
    if af.kind == "uac_root":
        parse_uac(af.path, builder, opts.input_dir)
    elif af.kind == "evtx_csv":
        parse_evtx_csv(af.path, builder, **kw)
    elif af.kind == "prefetch_csv":
        parse_prefetch(af.path, builder, **kw)
    elif af.kind == "shimcache":
        parse_shimcache(af.path, builder, **kw)
    elif af.kind == "amcache_files":
        parse_amcache_files(af.path, builder, **kw)
    elif af.kind == "amcache_devices":
        parse_amcache_devices(af.path, builder, **kw)
    elif af.kind == "amcache_containers":
        parse_amcache_containers(af.path, builder, **kw)
    elif af.kind == "amcache_drivers":
        parse_amcache_drivers(af.path, builder, **kw)
    elif af.kind == "recmd":
        parse_recmd(af.path, builder, **kw)
    elif af.kind == "jumplist":
        parse_shellitems(af.path, builder, artifact="JumpList", **kw)
    elif af.kind == "lnk":
        parse_shellitems(af.path, builder, artifact="LNK", **kw)
    elif af.kind == "shellbags":
        parse_shellitems(af.path, builder, artifact="ShellBags", **kw)
    elif af.kind == "browser":
        parse_browser(af.path, builder, host_hint=af.host, source_rel=af.rel)
    elif af.kind == "srum_network":
        parse_srum_network_usages(af.path, builder, **kw)
    elif af.kind == "srum_app":
        parse_srum_app_resource(af.path, builder, **kw)
    elif af.kind == "srum_timeline":
        parse_srum_timeline(af.path, builder, **kw)
    elif af.kind == "mft":
        parse_mft(af.path, builder, max_rows=opts.max_mft_rows, **kw)
    elif af.kind == "usn":
        parse_usn(af.path, builder, **kw)
    else:
        raise ValueError(f"Неподдерживаемый тип артефакта: {af.kind}")


def scan(opts: ScanOptions) -> ScanResult:
    started = time.time()
    opts.input_dir = opts.input_dir.resolve()
    opts.case_dir = opts.case_dir.resolve()
    if not opts.input_dir.exists():
        raise FileNotFoundError(f"Каталог триажа не найден: {opts.input_dir}")
    opts.case_dir.mkdir(parents=True, exist_ok=True)
    name = opts.name or opts.input_dir.name or "case"
    known_hosts: list[str] = []

    _log(opts, "Поиск артефактов…")
    files = discover(opts.input_dir)
    if not files:
        raise RuntimeError("В каталоге не найдены поддерживаемые артефакты KAPE/UAC. "
                           "Проверьте путь или укажите каталог с CSV EvtxECmd/PECmd/Amcache.")
    _log(opts, f"Найдено файлов: {len(files)}")
    _, _, known_hosts = infer_hosts(files, opts.host)

    tool_status = ToolStatus()
    generated: list[ArtifactFile] = []
    if opts.tools != "off":
        _log(opts, "Поиск Eric Zimmerman Tools…")
        tool_status = discover_tools(opts.input_dir, opts.ez_tools)
        tool_status.enabled = True
        if tool_status.tools:
            _log(opts, "EZ Tools: " + ", ".join(sorted(tool_status.tools)))
            if opts.tools == "run" or (opts.tools == "auto" and needs_tools(files)):
                _log(opts, "Запуск парсеров для сырых артефактов (это может занять время)…")
                runner = ToolRunner(tool_status, opts.case_dir / "parsed")
                try:
                    generated = runner.run_missing(files)
                except Exception as exc:
                    tool_status.runs.append({"tool": "runner", "ok": False, "error": str(exc)})
                    generated = []
                for af in generated:
                    af.rel = "parsed/" + af.rel
                _log(opts, f"EZ Tools создали CSV: {len(generated)}")
        else:
            tool_status.missing = {k: v for k, v in tool_status.missing.items()}
            _log(opts, "EZ Tools не найдены — используются только готовые CSV.")

    all_files = files + generated
    seen_paths = set()
    source_files: list[ArtifactFile] = []
    for af in all_files:
        key = str(af.path.resolve()).casefold()
        if key in seen_paths:
            continue
        seen_paths.add(key)
        source_files.append(af)

    # Generated EVTX CSVs are the best host signal. Re-run inference over the
    # merged set so raw files under C:\ and generated files under parsed\C\
    # resolve to the actual Computer name instead of a drive letter.
    _, _, known_hosts = infer_hosts(source_files, opts.host)
    parse_files = [f for f in source_files if not f.kind.endswith("_raw")]
    raw_skipped = len(source_files) - len(parse_files)
    if not parse_files:
        raise RuntimeError(
            "Найдены только сырые артефакты, но готовых CSV нет. "
            "Укажите --ez-tools <каталог> и режим --tools run (или положите рядом CSV EvtxECmd/PECmd/...)."
        )

    # Sources are exposed to the UI.
    graph = Graph()
    graph.sources = summarize(source_files)
    if raw_skipped and not generated:
        graph.warnings.append(
            f"Сырые артефакты без CSV пропущены: {raw_skipped}. "
            "Для их разбора нужны Eric Zimmerman Tools (--ez-tools)."
        )

    builder = Builder(graph, name, opts.host or (known_hosts[0] if len(known_hosts) == 1 else ""), options=opts)
    total = len(parse_files)
    for idx, af in enumerate(parse_files, 1):
        label = af.artifact
        _log(opts, f"[{idx}/{total}] {label}: {af.rel}")
        try:
            _parse_file(af, builder, opts)
        except Exception as exc:
            graph.warnings.append(f"{af.rel}: ошибка разбора — {exc}")
            if opts.verbose:
                traceback.print_exc()

    # External engines run before advanced heuristics so their findings and
    # records can escalate existing chains (YARA/Sigma/Autoruns/RegRipper).
    external_report: dict = {}
    if opts.external != "off":
        from .external import run_external_analyzers
        _log(opts, "YARA / Sigma / Autoruns / RegRipper / Super timeline…")
        try:
            external_report = run_external_analyzers(builder, opts, source_files)
        except Exception as exc:
            external_report = {"enabled": True, "error": f"{type(exc).__name__}: {exc}"[:500]}
            graph.warnings.append(f"Внешние анализаторы: {type(exc).__name__}: {exc}")
            if opts.verbose:
                traceback.print_exc()
    else:
        external_report = {"enabled": False, "reason": "--external off"}
        graph.external_analysis = external_report
    builder.finish()

    _log(opts, "Построение графа и применение правил…")
    data = graph.finalize(max_nodes=opts.max_nodes)
    data["meta"].update({
        "case_name": name,
        "source_dir": str(opts.input_dir),
        "version": __version__,
        "hosts": data["meta"].get("hosts") or known_hosts,
        "inferred_hosts": known_hosts,
        "tool_mode": opts.tools,
        "elapsed_seconds": round(time.time() - started, 2),
    })
    data["tools"] = tool_status.as_dict()
    data["external"] = external_report
    if not tool_status.tools and opts.tools != "off":
        data["warnings"].append(
            "Eric Zimmerman Tools не найдены. Обработаны только готовые CSV. "
            "Укажите --ez-tools <каталог> для автоматического разбора сырых артефактов."
        )
    if generated:
        data["meta"]["parsed_with_ez_tools"] = True
    failed_runs = [r for r in tool_status.runs if not r.get("ok")]
    if failed_runs:
        data["warnings"].append(
            "Часть EZ Tools не создала CSV: " + ", ".join(sorted({str(r.get('tool')) for r in failed_runs}))
            + ". Подробности — в parsed/logs и на вкладке «Источники»."
        )

    write_json(opts.case_dir / "graph.json", data)
    case_meta = {
        "name": name,
        "source_dir": str(opts.input_dir),
        "created_at": now_iso(),
        "version": __version__,
        "counts": data["meta"]["counts"],
        "severity": data["meta"]["severity"],
        "hosts": data["meta"]["hosts"],
        "tools": data["tools"],
        "external": data.get("external", {}),
    }
    write_json(opts.case_dir / "case.json", case_meta, pretty=True)

    elapsed = time.time() - started
    return ScanResult(case_dir=opts.case_dir, graph_data=data, tool_status=tool_status,
                      elapsed=elapsed, files=parse_files)
