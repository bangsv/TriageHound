from __future__ import annotations

import html
import json
from pathlib import Path

from .iocs import ensure_ioc_index
from .util import read_json

STATIC_DIR = Path(__file__).parent / "static"


def generate_report(case_dir: Path, output: Path | None = None) -> Path:
    case_dir = case_dir.resolve()
    graph_path = case_dir / "graph.json"
    if not graph_path.exists():
        raise FileNotFoundError(f"graph.json не найден: {graph_path}")
    data = read_json(graph_path)
    # Standalone reports must also show IPs nested in EvtxECmd event_data,
    # even when generated from a case scanned by 1.5.0 before the IOC fix.
    ensure_ioc_index(data)
    index = (STATIC_DIR / "index.html").read_text(encoding="utf-8")
    css = (STATIC_DIR / "style.css").read_text(encoding="utf-8")
    js = (STATIC_DIR / "app.js").read_text(encoding="utf-8")
    title = f"{data.get('meta', {}).get('case_name', 'case')} · TriageHound"
    payload = json.dumps(data, ensure_ascii=False, separators=(",", ":")).replace("</", "<\\/")
    index = index.replace("<title>TriageHound</title>", f"<title>{html.escape(title)}</title>")
    index = index.replace(
        '<link rel="stylesheet" href="/static/style.css">',
        f"<style>\n{css}\n</style>",
    )
    index = index.replace(
        '<script src="/static/app.js"></script>',
        f'<script>window.__CASE_DATA__ = {payload};</script>\n<script>\n{js}\n</script>',
    )
    out = output or (case_dir / "report.html")
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(index, encoding="utf-8", newline="\n")
    return out
