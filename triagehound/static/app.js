(() => {
  'use strict';

  const $ = (id) => document.getElementById(id);
  const clamp = (v, a, b) => Math.max(a, Math.min(b, v));
  const esc = (v) => String(v ?? '').replace(/[&<>"']/g, (c) => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
  const fmtNum = (v) => Number(v || 0).toLocaleString('ru-RU');
  const fmtTime = (iso, seconds = true) => {
    if (!iso) return '—';
    const s = String(iso).replace('T', ' ');
    return seconds ? s.slice(0, 19) : s.slice(0, 16);
  };
  const short = (s, n = 60) => {
    s = String(s ?? '');
    return s.length > n ? s.slice(0, n - 1) + '…' : s;
  };

  const KIND_META = {
    Host:     { ru: 'Компьютер',       color: '#78a9a0', glyph: 'H', radius: 22 },
    User:     { ru: 'Учётная запись',  color: '#d6a45f', glyph: 'U', radius: 15 },
    Group:    { ru: 'Группа',          color: '#9ca46a', glyph: 'G', radius: 13 },
    Binary:   { ru: 'Исполняемый файл',color: '#c47b64', glyph: 'B', radius: 12 },
    Script:   { ru: 'Скрипт',          color: '#c98e58', glyph: 'S', radius: 11 },
    File:     { ru: 'Файл',            color: '#8e998f', glyph: 'F', radius: 10 },
    Service:  { ru: 'Служба',          color: '#9b8db0', glyph: 'V', radius: 12 },
    Task:     { ru: 'Задача',          color: '#b08a5e', glyph: 'T', radius: 12 },
    Network:  { ru: 'Сетевой объект',  color: '#7fa89f', glyph: 'N', radius: 11 },
    USB:      { ru: 'USB-устройство',  color: '#b47b8c', glyph: 'U', radius: 11 },
    Registry: { ru: 'Реестр',          color: '#88918a', glyph: 'R', radius: 10 },
    Process:  { ru: 'Процесс',         color: '#d0a15e', glyph: 'P', radius: 10 },
    Container:{ ru: 'Контейнер',       color: '#6fa7a0', glyph: 'C', radius: 13 },
    Artifact: { ru: 'Артефакт',        color: '#c6a15b', glyph: 'A', radius: 13 },
    Hash:     { ru: 'Хеш',             color: '#22d3ee', glyph: '#', radius: 10 },
  };
  const SEV = {
    critical: { ru: 'Критично', color: '#d5625b', order: 0 },
    high:     { ru: 'Высокий',  color: '#d88a50', order: 1 },
    medium:   { ru: 'Средний',  color: '#d6a45f', order: 2 },
    low:      { ru: 'Низкий',   color: '#d7a65c', order: 3 },
    info:     { ru: 'Инфо',     color: '#88918a', order: 4 },
  };
  const ARTIFACT_COLORS = {
    'Event Log (EVTX)': '#d7a65c',
    'Prefetch': '#d6a45f',
    'ShimCache / AppCompatCache': '#9b8db0',
    'Amcache': '#c47b64',
    'Amcache (PnP)': '#b47b8c',
    'Amcache (Container)': '#b47b8c',
    'Amcache (Driver)': '#a78bfa',
    'SRUM (NetworkUsages)': '#7fb0a4',
    'SRUM (AppResource)': '#7fb0a4',
    'SRUM (AppTimeline)': '#7fb0a4',
    'MFT': '#94a3b8',
    'MFT (ADS)': '#d88a50',
    'LNK': '#c6a15b',
    'USN Journal': '#9b8db0',
    'Registry (RECmd)': '#9ca46a',
    'ShellBags': '#c98e58',
    'LNK': '#c98e58',
    'JumpList': '#c98e58',
    'Browser (Chromium)': '#38bdf8',
    'Browser (Firefox)': '#fb7185',
  };
  const PROP_RU = {
    path: 'Путь', file_name: 'Имя файла', extension: 'Расширение', directory: 'Каталог',
    path_known: 'Путь известен', executed: 'Запускался', run_count: 'Количество запусков',
    last_run: 'Последний запуск', previous_runs: 'Предыдущие запуски', hash: 'Хеш',
    size: 'Размер', version: 'Версия', volume: 'Том', volume_name: 'Имя тома',
    first_seen: 'Первое наблюдение', host: 'Хост', command_line: 'Командная строка',
    pid: 'PID', integrity: 'Уровень целостности', parent: 'Родительский процесс',
    service_image: 'Образ службы', scheduled: 'Задача', autorun: 'Автозапуск',
    wmi_consumer: 'WMI-потребитель', detected: 'Детект', threat: 'Угроза',
    publisher: 'Издатель', product: 'Продукт', sha1: 'SHA1', sha256: 'SHA256',
    binary_type: 'Тип файла', service_name: 'Имя службы', task_name: 'Имя задачи',
    task_path: 'Путь задачи', command: 'Команда', arguments: 'Аргументы',
    mft_entry: 'MFT entry', created: 'Создан', modified: 'Изменён',
    record_changed: 'Запись изменена', accessed: 'Открыт', zone_id: 'Zone.Identifier',
    ads: 'ADS', source_file: 'Файл источника', device: 'Устройство', serial: 'Серийный номер',
    vid: 'VID', friendly_name: 'Имя устройства', drive: 'Диск',
    public: 'Публичный', network_type: 'Тип сети', url: 'URL', query: 'Запрос',
    logon_types: 'Типы входа', remote: 'Удалённый объект', port: 'Порт',
  };
  const ARTIFACT_GROUP = {
    'Registry (Autostart)': 'Registry (RECmd)',
    'Registry (UserAssist)': 'Registry (RECmd)',
    'Registry (Services)': 'Registry (RECmd)',
    'Registry (USBSTOR)': 'Registry (RECmd)',
    'Registry (BAM/DAM)': 'Registry (RECmd)',
    'Registry (Defender)': 'Registry (RECmd)',
    'ShimCache': 'ShimCache / AppCompatCache',
  };
  const ACTION_RU = {
    USN: 'USN-событие',
    ADS: 'ADS-поток',
    SRUM_USAGE: 'Использование SRUM',
    OBSERVED: 'Наблюдение', INVENTORY: 'Инвентарь', CORRELATION: 'Корреляция',
    SIGMA_MATCH: 'Sigma', TIMELINE_EVENT: 'Supertimeline', YARA_MATCH: 'YARA',
    HAS_HASH: 'Хеш',
    EXECUTED: 'Запуск', PRESENT: 'Обнаружение', PROCESS_START: 'Процесс',
    CONNECT: 'Соединение', DNS: 'DNS', OPENED: 'Открытие файла', LOGON: 'Вход',
    FAILED_LOGON: 'Неудачный вход', EXPLICIT_CRED: 'Явные creds',
    SERVICE_INSTALL: 'Служба', SERVICE_START: 'Служба', TASK_CREATE: 'Задача',
    TASK_RUN: 'Запуск задачи', AUTORUN: 'Автозапуск', WMI_PERSIST: 'WMI',
    USB: 'USB', USB_USE: 'USB', DEFENDER_DETECT: 'Defender',
    DEFENDER_CONFIG: 'Настройка Defender', LOG_CLEAR: 'Очистка журнала',
    ACCOUNT_CREATE: 'Учётная запись', ACCOUNT_DELETE: 'Учётная запись',
    ACCOUNT_CHANGE: 'Учётная запись', GROUP_ADD: 'Группа', SCRIPT: 'Скрипт',
    FILE_CREATE: 'Файл', INJECTION: 'Инъекция', LSASS_ACCESS: 'LSASS',
    BITS: 'BITS', SHARE: 'Ресурс', FIREWALL_RULE: 'Firewall',
    VISITED: 'Посещение', DOWNLOADED: 'Скачивание', OBSERVED: 'Файл',
  };
  // Compact column order used by graph.mft (see mft_meta.schema).
  const MFT_COL = {
    entry: 0, parent: 1, seq: 2, name: 3, ext: 4, size: 5, inUse: 6, isDir: 7,
    hasAds: 8, isAds: 9, createdSi: 10, modifiedSi: 11, changedSi: 12, accessedSi: 13,
    createdFn: 14, modifiedFn: 15, changedFn: 16, accessedFn: 17, flags: 18,
    zone: 19, parentPath: 20, source: 21,
  };

  const state = {
    data: null,
    nodes: [], edges: [], findings: [], timeline: [], records: [], artifacts: [], sources: [], warnings: [],
    nodeById: new Map(), edgeById: new Map(), findingById: new Map(), recordById: new Map(),
    adjacency: new Map(), findingsByNode: new Map(), recordsByNode: new Map(),
    artifactType: '', artifactHost: '', artifactAction: '', artifactSource: '',
    artifactQuery: '', recordLimit: 160, nodeFilter: '', sourceQuery: '',
    workbench: {
      rows: [], columns: [], source: '', artifact: '', query: '', sort: 'time_desc',
      flagged: false, limit: 1200, filters: {}, widths: {}, selected: '',
      mode: 'table', modes: { table: true, mft: false, groups: true, cards: false },
      groupBy: '', groupInitKey: '', collapsedGroups: new Set(), groupLimit: 60, cardLimit: 400,
    },
    mftEntries: [], mftSources: [], mftMeta: {}, mftIndex: null, mftStats: null,
    mftExplorer: {
      initialized: false, expanded: new Set(), selected: -1, currentDir: -1,
      treeLimit: 800, listLimit: 400, searchLimit: 400, inUseOnly: false,
      dirsOnly: false, hideSystem: false, sort: 'name',
    },
    navStack: [],
    restoringNav: false,
    kindEnabled: {},
    host: '',
    minRisk: 0,
    findingsOnly: false,
    hideIsolated: true,
    hideSystem: true,
    showAllEdges: false,
    focusId: null,
    focusDepth: 1,
    fullGraph: false,
    visibleNodes: new Set(),
    visibleEdges: [],
    layout: new Map(),
    selectedId: null,
    hoverId: null,
    path: { from: null, to: null, nodes: new Set(), edges: new Set(), active: false },
    highlightNodes: new Set(),
    tab: 'graph',
    viewMode: 'graph',
    hybrid: {}, aiFilter: 'candidates', aiQuery: '', aiSort: 'hybrid',
    layoutMode: 'clusters',
    clusterRings: [],
    textScale: 1,
    treeRoot: '',
    treeDepth: 4,
    treeLayout: new Map(),
    treeEdges: [],
    treeSearch: '',
    treeAllLinks: false,
    iocSection: 'overview',
    iocQuery: '',
    iocPublicOnly: false,
    iocData: null,
    iocSelected: '',
    keyProcessIds: new Set(),
    keyFindingIds: new Set(),
    severityFilter: new Set(Object.keys(SEV)),
    timelineFilter: '',
    searchIndex: -1,
    searchItems: [],
    sim: { active: false, alpha: 1, ticks: 0, raf: 0 },
    view: { scale: 1, tx: 0, ty: 0, dpr: 1, w: 0, h: 0 },
    dragging: null,
    panning: null,
    pointerDown: null,
    anim: 0,
    fitOnSettle: false,
    // Bounding boxes of labels painted during this frame. Keeping this state
    // in world coordinates lets the graph stay readable at every zoom level.
    labelBoxes: [],
  };

  const canvas = $('graphCanvas');
  const ctx = canvas.getContext('2d');
  const fileState = {
    path: '', mode: 'text', offset: 0, size: 0, text: '', hex: '',
    lineOffset: 0, truncated: false, query: '', data: null,
  };

  // =====================================================================
  // Loading
  // =====================================================================
  async function loadData() {
    if (window.__CASE_DATA__) return window.__CASE_DATA__;
    const res = await fetch('/graph.json', { cache: 'no-store' });
    if (!res.ok) throw new Error(`graph.json: HTTP ${res.status}`);
    return res.json();
  }

  function boot(data) {
    state.data = data;
    state.nodes = data.nodes || [];
    state.edges = data.edges || [];
    state.findings = data.findings || [];
    state.timeline = data.timeline || [];
    state.records = data.records || [];
    state.artifacts = data.artifacts || [];
    state.sources = data.sources || [];
    state.warnings = data.warnings || [];
    state.hybrid = data.hybrid || {};
    state.mftEntries = Array.isArray(data.mft) ? data.mft : [];
    state.mftSources = data.mft_sources || [];
    state.mftMeta = data.mft_meta || {};
    state.mftIndex = null;
    state.mftStats = null;
    buildIndexes();
    buildIOCIndex();
    state.keyProcessIds = new Set(
      state.nodes.filter(n => n.kind === 'Process')
        .sort((a, b) => (b.risk * 3 + b.degree) - (a.risk * 3 + a.degree))
        .slice(0, 7).map(n => n.id)
    );
    state.keyFindingIds = new Set(
      state.nodes.filter(n => (n.finding_ids || []).length)
        .sort((a, b) => (b.risk * 3 + b.degree) - (a.risk * 3 + a.degree))
        .slice(0, 12).map(n => n.id)
    );
    state.kindEnabled = Object.fromEntries(Object.keys(KIND_META).map(k => [k, true]));
    renderHeader();
    renderKindFilters();
    renderLegend();
    renderFindings();
    renderTimeline();
    renderSources();
    renderArtifactExplorer();
    renderAI();
    initTextZoom();
    initClock();
    initCanvas();
    applyFilters({ fit: true, reheat: true });
    setTimeout(() => {
      $('loadingOverlay').classList.add('hidden');
      if (!state.nodes.length) $('emptyState').hidden = false;
    }, 450);
    $('buildInfo').textContent = `TriageHound ${data.meta?.version || ''} · ${fmtTime(data.meta?.generated_at)}`;
    if (data.meta?.risk_score >= 70) {
      setTimeout(() => toast('Высокий сводный риск: проверьте критические находки'), 1100);
    }
  }

  function buildIndexes() {
    state.nodeById = new Map(state.nodes.map(n => [n.id, n]));
    state.edgeById = new Map(state.edges.map(e => [e.id, e]));
    state.findingById = new Map(state.findings.map(f => [f.id, f]));
    state.recordById = new Map(state.records.map(r => [r.id, r]));
    state.adjacency = new Map(state.nodes.map(n => [n.id, []]));
    for (const e of state.edges) {
      if (!state.adjacency.has(e.source) || !state.adjacency.has(e.target)) continue;
      state.adjacency.get(e.source).push({ edge: e, other: e.target, dir: 'out' });
      state.adjacency.get(e.target).push({ edge: e, other: e.source, dir: 'in' });
    }
    for (const n of state.nodes) {
      n.degree = state.adjacency.get(n.id)?.length || 0;
      n.risk = Number(n.risk || 0);
    }
    state.findingsByNode = new Map();
    for (const f of state.findings) {
      for (const id of f.node_ids || []) {
        if (!state.findingsByNode.has(id)) state.findingsByNode.set(id, []);
        state.findingsByNode.get(id).push(f);
      }
    }
    state.recordsByNode = new Map();
    for (const r of state.records) {
      for (const id of r.node_ids || []) {
        if (!state.recordsByNode.has(id)) state.recordsByNode.set(id, []);
        state.recordsByNode.get(id).push(r);
      }
    }
  }

  // =====================================================================
  // Header / sidebars
  // =====================================================================
  function renderHeader() {
    const meta = state.data.meta || {};
    $('caseName').textContent = meta.case_name || 'Без имени';
    $('caseName').title = meta.source_dir || '';
    $('riskScore').textContent = meta.risk_score ?? 0;
    $('riskOrb').style.setProperty('--score', (meta.risk_score ?? 0) + '%');
    $('findingsBadge').textContent = state.findings.length;
    $('hostChips').innerHTML = '';
    const hosts = meta.hosts || [];
    if (hosts.length > 1) {
      const all = document.createElement('button');
      all.className = 'host-chip active';
      all.dataset.host = '';
      all.innerHTML = '<span class="host-dot"></span>Все хосты';
      $('hostChips').appendChild(all);
    }
    hosts.forEach(h => {
      const b = document.createElement('button');
      b.className = 'host-chip' + (hosts.length === 1 ? ' active' : '');
      b.dataset.host = h;
      b.innerHTML = `<span class="host-dot"></span>${esc(h)}`;
      b.title = h;
      $('hostChips').appendChild(b);
    });
    $('hostChips').title = hosts.join(', ');
  }

  function renderKindFilters() {
    const counts = {};
    for (const n of state.nodes) counts[n.kind] = (counts[n.kind] || 0) + 1;
    const wrap = $('kindFilters');
    wrap.innerHTML = '';
    Object.entries(KIND_META).forEach(([kind, meta]) => {
      if (!counts[kind]) return;
      const row = document.createElement('label');
      row.className = 'kind-row';
      row.innerHTML = `<input type="checkbox" checked data-kind="${kind}">
        <i class="kind-swatch" style="background:${meta.color}"></i>
        <span class="kind-name">${meta.ru}</span>
        <span class="kind-count">${fmtNum(counts[kind])}</span>`;
      row.querySelector('input').addEventListener('change', (e) => {
        state.kindEnabled[kind] = e.target.checked;
        row.classList.toggle('off', !e.target.checked);
        applyFilters({ reheat: true });
      });
      wrap.appendChild(row);
    });
  }

  function renderLegend() {
    const types = ['Host','User','Binary','Process','Service','Container','Artifact','Task','Network','USB','Hash'];
    $('legend').innerHTML = types.map(k => `<div class="legend-item"><i class="legend-dot" style="background:${KIND_META[k].color}"></i>${KIND_META[k].ru}</div>`).join('');
  }

  function renderFindings() {
    const sev = state.data.meta?.severity || {};
    const critical = state.findings.filter(f => ['critical', 'high'].includes(f.severity));
    const linked = state.records.filter(r => (r.node_ids || []).length).length;
    const coverage = state.records.length ? Math.round(linked * 100 / state.records.length) : 0;
    $('findingsSummary').innerHTML = `
      <div class="score-box"><b style="color:var(--critical)">${fmtNum(sev.critical || 0)}</b><span>критично</span></div>
      <div class="score-box"><b style="color:var(--high)">${fmtNum(sev.high || 0)}</b><span>высокий</span></div>
      <div class="score-box"><b style="color:var(--medium)">${fmtNum(sev.medium || 0)}</b><span>средний</span></div>
      <div class="score-box"><b style="color:var(--low)">${fmtNum((sev.low || 0) + (sev.info || 0))}</b><span>низкий</span></div>`;
    $('severityFilters').innerHTML = Object.entries(SEV).map(([k, v]) =>
      `<button class="sev-filter ${state.severityFilter.has(k) ? 'active' : ''}" data-sev="${k}" style="--severity-color:${v.color}">${v.ru}</button>`
    ).join('');
    const list = state.findings.filter(f => state.severityFilter.has(f.severity));
    const playbook = critical.length ? `<div class="investigation-queue">
      <div class="iq-head"><b>ОЧЕРЕДЬ IR</b><span>${critical.length} приоритетных гипотез</span></div>
      <ol>${critical.slice(0, 3).map(f => `<li><b>${esc(f.title)}</b><span>${esc(f.recommendation || 'Открыть доказательства, проверить контекст и зафиксировать вывод.')}</span></li>`).join('')}</ol>
      <div class="iq-foot">Привязка доказательств: ${coverage}% (${fmtNum(linked)} из ${fmtNum(state.records.length)} записей связаны с объектами графа).</div>
    </div>` : `<div class="investigation-queue clean"><b>Очередь IR пуста</b><span>Критичных и высоких находок нет. Проверьте источники, покрытие коллекции и временные окна.</span></div>`;
    $('findingsList').innerHTML = playbook + (list.length ? list.map(f => {
      const sev = SEV[f.severity] || SEV.info;
      return `<div class="finding-card" data-finding="${f.id}" style="--severity-color:${sev.color}">
        <div class="fc-top"><span class="fc-sev">${sev.ru}</span><span class="fc-count">×${f.count || 1}</span></div>
        <div class="fc-title">${esc(f.title)}</div>
        <div class="fc-desc">${esc(f.description)}</div>
        <div class="fc-foot"><span>${esc((f.mitre || []).join(' · '))}</span><span class="fc-time">${fmtTime(f.last_seen, false)}</span></div>
      </div>`;
    }).join('') : `<div class="drawer-empty">Находок с выбранной критичностью нет.</div>`);
  }

  function renderTimeline() {
    const q = state.timelineFilter.toLowerCase();
    const items = state.timeline.filter(t => !q ||
      `${t.title} ${t.detail} ${t.artifact} ${t.user} ${t.host}`.toLowerCase().includes(q)
    ).slice(0, 420);
    $('timelineCount').textContent = `${items.length} / ${state.timeline.length}`;
    if (!items.length) {
      $('timelineList').innerHTML = `<div class="drawer-empty">Событий не найдено.</div>`;
      return;
    }
    let day = '';
    const html = [];
    items.forEach((t) => {
      const d = (t.timestamp || '').slice(0, 10);
      if (d !== day) {
        day = d;
        html.push(`<div class="tl-day">${d || 'без даты'}</div>`);
      }
      const color = (SEV[t.severity] || SEV.info).color;
      const idx = state.timeline.indexOf(t);
      html.push(`<div class="tl-item" data-tl-index="${idx}" style="--severity-color:${color}">
        <span class="tl-time">${(t.timestamp || '').slice(11, 19) || '—'}</span>
        <div class="tl-body"><i class="tl-dot"></i>
          <div class="tl-title">${esc(t.title)}</div>
          <div class="tl-meta">${esc(t.artifact)}${t.user ? ' · ' + esc(t.user) : ''}</div>
        </div>
      </div>`);
    });
    $('timelineList').innerHTML = html.join('');
    $('timelineList').querySelectorAll('[data-tl-index]').forEach(el => {
      el.addEventListener('click', () => {
        const ev = state.timeline[Number(el.dataset.tlIndex)];
        if (ev) openTimelineEvent(ev);
      });
    });
  }

  function fmtBytes(n) {
    n = Number(n || 0);
    if (!n) return '—';
    const units = ['B', 'KB', 'MB', 'GB', 'TB'];
    let i = 0;
    while (n >= 1024 && i < units.length - 1) { n /= 1024; i++; }
    return `${n >= 10 || i === 0 ? n.toFixed(0) : n.toFixed(1)} ${units[i]}`;
  }

  function artifactGroup(name) {
    return ARTIFACT_GROUP[name] || name;
  }

  function artifactColor(name) {
    return ARTIFACT_COLORS[artifactGroup(name)] || ARTIFACT_COLORS[name] || '#88918a';
  }

  function basename(path) {
    return String(path || '').split(/[\\/]/).pop() || path || '';
  }

  function recordSearchText(r) {
    return [
      r.title, r.summary, r.artifact, r.action, r.host, r.user, r.path, r.path2,
      r.process, r.parent, r.cmdline, r.remote, r.name, r.target_user, r.group,
      r.event_id, r.channel, r.source, r.evidence, JSON.stringify(r.attrs || {}),
    ].filter(Boolean).join(' ').toLowerCase();
  }

  const WB_BASE_COLUMNS = [
    { key: 'timestamp', label: 'ВРЕМЯ', cls: 'wb-time', get: r => fmtTime(r.timestamp) },
    { key: 'artifact', label: 'АРТЕФАКТ', get: r => r.artifact },
    { key: 'action', label: 'СОБЫТИЕ', get: r => ACTION_RU[r.action] || r.action },
    { key: 'event_id', label: 'EVENTID', get: r => r.event_id },
    { key: 'user', label: 'ПОЛЬЗОВАТЕЛЬ', get: r => r.user },
    { key: 'host', label: 'ХОСТ', get: r => r.host },
    { key: 'path', label: 'ОБЪЕКТ', get: r => r.path || r.path2 || r.title },
    { key: 'process', label: 'ПРОЦЕСС', get: r => r.process },
    { key: 'cmdline', label: 'КОМАНДНАЯ СТРОКА', get: r => r.cmdline },
    { key: 'remote', label: 'УДАЛЁННЫЙ', get: r => r.remote },
    { key: 'risk', label: 'РИСК', get: r => r.risk || 0, cls: 'wb-risk' },
  ];
  const WB_ATTR_LABELS = {
    sha1: 'SHA1', sha256: 'SHA256', md5: 'MD5', hashes: 'HASHES',
    arguments: 'АРГУМЕНТЫ', working_dir: 'РАБ. КАТАЛОГ', target: 'ЦЕЛЬ',
    publisher: 'ИЗДАТЕЛЬ', version: 'ВЕРСИЯ', size: 'РАЗМЕР',
    run_count: 'ЗАПУСКИ', last_run: 'ПОСЛЕДНИЙ ЗАПУСК', zone_id: 'ZONE.ID',
    ads: 'ADS', stream: 'ПОТОК', base_path: 'БАЗОВЫЙ ФАЙЛ', reasons: 'ПРИЧИНЫ USN',
    file_ref: 'FILE REF', parent_ref: 'PARENT REF', port: 'ПОРТ', status: 'СТАТУС',
    method: 'МЕТОД', agent: 'USER-AGENT', app_id: 'APPID', target_info: 'ЦЕЛЬ',
    integrity: 'INTEGRITY', parent_pid: 'PPID', pid: 'PID', logon_type: 'LOGON TYPE',
    command_line: 'КОМАНДНАЯ СТРОКА', service_name: 'СЛУЖБА', task_name: 'ЗАДАЧА',
  };

  function wbValue(record, key) {
    if (key.startsWith('attrs.')) return record.attrs?.[key.slice(6)];
    if (record[key] !== undefined) return record[key];
    return record.attrs?.[key];
  }

  function buildWorkbenchColumns(records) {
    const columns = [];
    for (const col of WB_BASE_COLUMNS) {
      if (col.key === 'cmdline' && !records.some(r => r.cmdline)) continue;
      if (col.key === 'remote' && !records.some(r => r.remote)) continue;
      if (col.key === 'risk' && !records.some(r => r.risk)) continue;
      columns.push(col);
    }
    const counts = new Map();
    for (const r of records) {
      for (const [k, v] of Object.entries(r.attrs || {})) {
        if (v === null || v === '' || typeof v === 'object') continue;
        counts.set(k, (counts.get(k) || 0) + 1);
      }
    }
    const ordered = [...counts.entries()]
      .filter(([k, n]) => n >= Math.max(2, Math.ceil(records.length * 0.18)) && !columns.some(c => c.key === k))
      .sort((a, b) => {
        const pa = WB_ATTR_LABELS[a[0]] ? 1 : 0, pb = WB_ATTR_LABELS[b[0]] ? 1 : 0;
        return pb - pa || b[1] - a[1];
      }).slice(0, 9);
    for (const [key] of ordered) {
      columns.push({
        key, label: (WB_ATTR_LABELS[key] || key).toUpperCase(),
        get: r => formatValue(r.attrs?.[key]),
      });
    }
    return columns;
  }

  function wbDefaultWidth(col) {
    const fixed = {
      timestamp: 158, artifact: 150, action: 126, event_id: 76, user: 150,
      host: 145, path: 300, process: 180, cmdline: 300, remote: 145, risk: 64,
    };
    return fixed[col.key] || 160;
  }

  function wbColumnValue(record, col) {
    return col.get ? col.get(record) : wbValue(record, col.key);
  }

  // A column filter is an expression: `значение1 | значение2 | !исключить1`.
  // Positive tokens are OR-ed inside one column, negative tokens must all be
  // absent, and different columns are AND-ed. `exclude` is the mode for the
  // next value selected from a dropdown (or appended by the UI).
  function wbFilterState(key) {
    const raw = state.workbench.filters?.[key];
    if (raw && typeof raw === 'object') {
      return { value: String(raw.value ?? ''), exclude: !!raw.exclude };
    }
    return { value: String(raw ?? ''), exclude: false };
  }

  function wbParseFilter(value) {
    const includes = [];
    const excludes = [];
    for (const part of String(value ?? '').split('|')) {
      let token = part.trim();
      if (!token) continue;
      const negative = token.startsWith('!');
      if (negative) token = token.slice(1).trim();
      if (!token) continue;
      (negative ? excludes : includes).push(token);
    }
    return { includes, excludes };
  }

  function wbRawFilterTokens(value) {
    return String(value ?? '').split('|').map(t => t.trim()).filter(Boolean);
  }

  function wbAddFilterToken(key, value, exclude) {
    const clean = String(value ?? '').replace(/\|/g, ' ').trim();
    if (!clean) return;
    const f = wbFilterState(key);
    const tokens = wbRawFilterTokens(f.value);
    const wanted = (exclude ? '!' : '') + clean.toLowerCase();
    if (!tokens.some(t => t.toLowerCase() === wanted)) tokens.push((exclude ? '!' : '') + clean);
    state.workbench.filters[key] = { value: tokens.join(' | '), exclude: f.exclude };
  }

  function wbRemoveFilterToken(key, tokenIndex) {
    const f = wbFilterState(key);
    const tokens = wbRawFilterTokens(f.value);
    if (tokenIndex >= 0 && tokenIndex < tokens.length) tokens.splice(tokenIndex, 1);
    if (tokens.length) state.workbench.filters[key] = { value: tokens.join(' | '), exclude: f.exclude };
    else delete state.workbench.filters[key];
  }

  function wbFilterIsActive(key) {
    const parsed = wbParseFilter(wbFilterState(key).value);
    return parsed.includes.length > 0 || parsed.excludes.length > 0;
  }

  function wbHasFilters() {
    return Object.keys(state.workbench.filters || {}).some(wbFilterIsActive);
  }

  function wbFilteredRows() {
    const wb = state.workbench;
    const q = wb.query.trim().toLowerCase();
    const filterEntries = Object.keys(wb.filters || {}).filter(wbFilterIsActive)
      .map(key => ({ key, parsed: wbParseFilter(wbFilterState(key).value) }));
    let rows = wb.rows.filter(r => !wb.flagged || (r.finding_ids || []).length);
    if (q) rows = rows.filter(r => recordSearchText(r).includes(q));
    if (filterEntries.length) {
      rows = rows.filter(r => filterEntries.every(({ key, parsed }) => {
        const col = wb.columns.find(c => c.key === key);
        const text = String(wbColumnValue(r, col || { key }) ?? '').toLowerCase();
        // OR among positive values of one column; every negative value must
        // be absent. Different columns are combined with AND.
        if (parsed.includes.length && !parsed.includes.some(v => text.includes(v.toLowerCase()))) return false;
        if (parsed.excludes.some(v => text.includes(v.toLowerCase()))) return false;
        return true;
      }));
    }
    const sort = wb.sort;
    rows = [...rows].sort((a, b) => {
      if (sort === 'time_asc') return String(a.timestamp || '').localeCompare(String(b.timestamp || ''));
      if (sort === 'risk_desc') return (b.risk || 0) - (a.risk || 0) || String(b.timestamp || '').localeCompare(String(a.timestamp || ''));
      if (sort === 'event_id') return String(a.event_id || '').localeCompare(String(b.event_id || ''), undefined, { numeric: true });
      return String(b.timestamp || '').localeCompare(String(a.timestamp || ''));
    });
    return rows;
  }

  function workbenchRows() {
    return wbFilteredRows();
  }

  function renderWorkbenchHead() {
    const wb = state.workbench;
    const cols = wb.columns;
    $('wbCols').innerHTML = cols.map(c =>
      `<col data-wb-col="${esc(c.key)}" style="width:${Math.round(wb.widths?.[c.key] || wbDefaultWidth(c))}px">`
    ).join('');
    $('wbHead').innerHTML = `<tr>${cols.map(c =>
      `<th data-wb-sort="${esc(c.key)}" title="Сортировать">${esc(c.label)}${wb.sort.startsWith(c.key) ? (wb.sort.endsWith('asc') ? ' ↑' : ' ↓') : ''}<span class="wb-resize" data-wb-resize="${esc(c.key)}" title="Потянуть для изменения ширины"></span></th>`
    ).join('')}</tr><tr class="wb-filter-row">${cols.map(c => {
      const f = wbFilterState(c.key);
      const parsed = wbParseFilter(f.value);
      const values = [...new Set(wb.rows.map(r => String(wbColumnValue(r, c) ?? '')).filter(v => v && v !== '—'))];
      const modeTitle = f.exclude ? 'Следующее значение: исключить (нажмите, чтобы включить)' : 'Следующее значение: включить (нажмите, чтобы исключить)';
      const modeBtn = `<button type="button" class="wb-filter-mode ${f.exclude ? 'is-exclude' : ''}" data-wb-filter-mode="${esc(c.key)}" title="${modeTitle}" aria-label="${modeTitle}">${f.exclude ? '≠' : '='}</button>`;
      const count = parsed.includes.length + parsed.excludes.length;
      if (values.length > 0 && values.length <= 14 && !['path', 'cmdline', 'title'].includes(c.key)) {
        return `<th><div class="wb-filter-cell ${f.exclude ? 'is-exclude' : ''}">${modeBtn}<select class="wb-filter" data-wb-filter="${esc(c.key)}" title="Добавить условие: ${esc(c.label)}. Уже задано: ${count}">
          <option value="">${count ? `+ условие (${count})` : 'Все'}</option>${values.sort((a, b) => a.localeCompare(b, 'ru')).map(v =>
            `<option value="${esc(v)}">${esc(short(v, 30))}</option>`).join('')}
        </select></div></th>`;
      }
      return `<th><div class="wb-filter-cell wb-filter-text"><input class="wb-filter" data-wb-filter="${esc(c.key)}" value="${esc(f.value)}" placeholder="знач.1 | знач.2 | !исключить" title="Несколько значений через |. Положительные — ИЛИ, с ! — исключить. Пример: MFT | USN | !MFT (ADS)" autocomplete="off"></div></th>`;
    }).join('')}</tr>`;
    $('wbClearFilters').hidden = !wbHasFilters();
  }

  function renderWorkbenchActiveFilters() {
    const wb = state.workbench;
    const chips = [];
    for (const key of Object.keys(wb.filters || {})) {
      const f = wbFilterState(key);
      const col = wb.columns.find(c => c.key === key);
      wbRawFilterTokens(f.value).forEach((token, idx) => {
        const negative = token.startsWith('!');
        const value = (negative ? token.slice(1) : token).trim();
        if (!value) return;
        chips.push(`<button type="button" class="wb-filter-chip ${negative ? 'exclude' : ''}" data-wb-filter-remove="${esc(key)}" data-wb-filter-token="${idx}" title="Убрать условие">
          <b>${esc(col?.label || key)}</b> ${negative ? 'НЕ содержит' : 'содержит'} «${esc(short(value, 34))}» <span>×</span></button>`);
      });
    }
    $('wbActiveFilters').innerHTML = chips.length
      ? `<span class="wb-filter-caption">УСЛОВИЯ (И):</span>${chips.join('')}`
      : '';
  }

  function renderWorkbenchDetail() {
    const wb = state.workbench;
    const host = $('wbDetail');
    const record = state.recordById.get(wb.selected || '');
    if (!record) {
      host.innerHTML = `<div class="wb-detail-empty"><b>Выберите строку</b><span>Здесь появятся полные значения, атрибуты и связи записи. Таблица при этом остаётся открытой.</span></div>`;
      return;
    }
    const fields = [
      ['Артефакт', record.artifact], ['Событие', ACTION_RU[record.action] || record.action],
      ['Время', fmtTime(record.timestamp)], ['Хост', record.host], ['Пользователь', record.user],
      ['EventID', record.event_id], ['Канал', record.channel], ['Объект', record.path || record.path2],
      ['Процесс', record.process], ['Родитель', record.parent], ['Удалённый', record.remote],
      ['Порт', record.port], ['Источник', record.source],
    ].filter(([, v]) => v !== null && v !== undefined && v !== '');
    const attrs = Object.entries(record.attrs || {}).filter(([, v]) =>
      v !== null && v !== '' && typeof v !== 'object');
    const nodes = (record.node_ids || []).map(id => state.nodeById.get(id)).filter(Boolean);
    host.innerHTML = `<div class="wb-detail-head">
      <div><div class="wb-detail-kicker">ROW INSPECTOR</div><h3>${esc(record.title || record.action)}</h3></div>
      <button class="wb-detail-close" data-wb-detail-close="1" title="Закрыть панель">×</button>
    </div>
    <div class="wb-detail-meta">${esc(fmtTime(record.timestamp))} · ${esc(record.host || '—')}${record.event_id ? ' · EventID ' + esc(record.event_id) : ''}</div>
    <div class="wb-detail-actions">
      <button class="detail-action" data-wb-detail-raw="1">Открыть файл</button>
      <button class="detail-action" data-wb-detail-copy="1">Копировать JSON</button>
    </div>
    <div class="wb-detail-section"><div class="wb-detail-section-title">ПОЛЯ</div>
      ${fields.map(([k, v]) => `<div class="wb-detail-field"><span>${esc(k)}</span><b>${esc(v)}</b></div>`).join('')}
    </div>
    ${record.cmdline ? `<div class="wb-detail-section"><div class="wb-detail-section-title">КОМАНДНАЯ СТРОКА</div><div class="wb-detail-pre">${esc(record.cmdline)}</div></div>` : ''}
    ${attrs.length ? `<div class="wb-detail-section"><div class="wb-detail-section-title">АТРИБУТЫ · ${attrs.length}</div>
      ${attrs.slice(0, 40).map(([k, v]) => `<div class="wb-detail-field"><span>${esc(k)}</span><b>${esc(formatValue(v))}</b></div>`).join('')}
    </div>` : ''}
    <div class="wb-detail-section"><div class="wb-detail-section-title">СВЯЗАННЫЕ ОБЪЕКТЫ · ${nodes.length}</div>
      <div class="wb-detail-links">${nodes.map(n =>
        `<button class="wb-detail-link" data-wb-detail-node="${n.id}" title="${esc(n.label)}">${esc(short(n.label, 34))}</button>`).join('') || '—'}</div>
    </div>`;
  }

  function renderWbStats(rows) {
    const times = rows.map(r => r.timestamp).filter(Boolean).sort();
    const flagged = rows.filter(r => (r.finding_ids || []).length).length;
    $('wbStats').innerHTML = `
      <span class="wb-stat"><b>${fmtNum(rows.length)}</b> записей</span>
      ${flagged ? `<span class="wb-stat wb-stat-flag"><b>${fmtNum(flagged)}</b> инцидентных</span>` : ''}
      <span class="wb-stat"><b>${fmtNum(new Set(rows.map(r => r.event_id).filter(Boolean)).size)}</b> EventID</span>
      <span class="wb-stat"><b>${fmtNum(new Set(rows.map(r => r.user).filter(Boolean)).size)}</b> пользователей</span>
      <span class="wb-stat"><b>${fmtNum(new Set(rows.map(r => r.host).filter(Boolean)).size)}</b> хостов</span>
      ${times.length ? `<span class="wb-stat">${esc(fmtTime(times[0]))} → ${esc(fmtTime(times[times.length - 1]))}</span>` : ''}`;
  }

  function renderWorkbenchBody() {
    const wb = state.workbench;
    const rows = wbFilteredRows();
    const shown = rows.slice(0, wb.limit || 1200);
    const cols = wb.columns;
    $('wbBody').innerHTML = shown.map(r => {
      const flagged = (r.finding_ids || []).length;
      return `<tr data-record="${r.id}" class="${wb.selected === r.id ? 'selected' : ''}">${cols.map(c => {
        let value = wbColumnValue(r, c);
        if (c.key === 'risk') {
          const risk = Number(value || 0);
          return `<td class="${risk >= 40 ? 'wb-risk-crit' : risk >= 25 ? 'wb-risk-hi' : 'wb-time'}">${flagged ? '● ' : ''}${esc(risk)}</td>`;
        }
        const text = value === null || value === undefined || value === '' ? '—' : String(value);
        return `<td class="${c.cls || ''}" title="${esc(text)}">${esc(text)}</td>`;
      }).join('')}</tr>`;
    }).join('') || `<tr><td colspan="${cols.length || 1}" class="wb-empty">Записей не найдено.</td></tr>`;
    $('wbCount').textContent = `${fmtNum(rows.length)} записей${rows.length > shown.length ? ` · показано ${fmtNum(shown.length)}` : ''}`;
    $('wbMore').hidden = rows.length <= shown.length;
    $('wbClearFilters').hidden = !wbHasFilters();
    renderWbStats(rows);
    renderWorkbenchDetail();
  }

  function applyWbModeUI() {
    const wb = state.workbench;
    const mode = wb.mode || 'table';
    const kicker = document.querySelector('#workbenchModal .wb-head .modal-kicker');
    if (kicker) {
      kicker.textContent = mode === 'mft' ? 'ARTIFACT WORKBENCH // MFT EXPLORER'
        : mode === 'groups' ? 'ARTIFACT WORKBENCH // GROUPED VIEW'
        : mode === 'cards' ? 'ARTIFACT WORKBENCH // PROGRAM CARDS'
        : 'ARTIFACT WORKBENCH // NORMALIZED TABLE';
    }
    $('wbTableWrap').hidden = mode !== 'table';
    $('wbMft').hidden = mode !== 'mft';
    $('wbGroups').hidden = mode !== 'groups';
    $('wbCards').hidden = mode !== 'cards';
    document.querySelectorAll('#wbViewSwitch [data-wb-mode]').forEach(btn => {
      const available = !!wb.modes?.[btn.dataset.wbMode];
      btn.hidden = !available;
      btn.classList.toggle('active', btn.dataset.wbMode === mode);
    });
    const usesRows = mode !== 'mft';
    document.querySelectorAll('.wb-table-only').forEach(el => { el.hidden = !usesRows; });
    $('wbActiveFilters').hidden = !usesRows;
    $('wbSearch').placeholder = mode === 'mft'
      ? 'Поиск по имени, пути, расширению, MFT entry, flags…'
      : mode === 'cards' ? 'Поиск по программе, пути, издателю, версии…'
      : mode === 'groups' ? 'Поиск по всем полям, затем группировка…'
      : 'Поиск по всем полям, EventID, пути, команде…';
    $('wbHint').textContent = mode === 'mft'
      ? '▸/▾ раскрывает каталог · клик по строке показывает запись MFT'
      : mode === 'cards' ? 'карточки уникальных программ · клик открывает запись'
      : mode === 'groups' ? 'клик по группе сворачивает её · клик по строке открывает запись'
      : 'клик по строке → полная карточка записи';
  }

  function defaultGroupBy(rows) {
    const uniq = key => new Set(rows.map(r => String(r[key] || '')).filter(Boolean)).size;
    if (rows.some(r => r.artifact === 'Event Log (EVTX)') && uniq('event_id') >= 2) return 'event_id';
    if (uniq('artifact') > 1) return 'artifact';
    if (rows.some(r => r.artifact.startsWith('Registry')) && uniq('action') >= 2) return 'action';
    if (uniq('event_id') >= 2) return 'event_id';
    if (rows.some(r => r.artifact === 'USN Journal')) return 'day';
    if (rows.some(r => r.artifact === 'MFT')) return 'parent';
    if (uniq('user') >= 2) return 'user';
    return 'day';
  }

  function wbGroupValue(record, key) {
    if (key === 'event_id') return `EventID ${record.event_id || '—'}${record.channel ? ' · ' + record.channel : ''}`;
    if (key === 'action') return ACTION_RU[record.action] || record.action || '—';
    if (key === 'day') return (record.timestamp || '').slice(0, 10) || 'без даты';
    if (key === 'path') return record.path || record.path2 || record.title || '—';
    if (key === 'parent') {
      const p = record.path || record.path2 || '';
      return p ? p.replace(/[\\/][^\\/]+$/, '') || p : '—';
    }
    return String(record[key] ?? '') || '—';
  }

  function renderWorkbenchGroups() {
    const wb = state.workbench;
    const rows = wbFilteredRows();
    const key = wb.groupBy || defaultGroupBy(wb.rows);
    wb.groupBy = key;
    const groupDefs = [
      ['event_id', 'EventID / канал'], ['artifact', 'Артефакт'], ['action', 'Событие'],
      ['host', 'Хост'], ['user', 'Пользователь'], ['process', 'Процесс'],
      ['day', 'День'], ['path', 'Путь'], ['parent', 'Каталог'],
    ];
    const groups = new Map();
    for (const r of rows) {
      const value = wbGroupValue(r, key);
      if (!groups.has(value)) groups.set(value, { value, label: value, rows: [], flagged: 0, risk: 0, first: '', last: '' });
      const g = groups.get(value);
      g.rows.push(r);
      if ((r.finding_ids || []).length) g.flagged += 1;
      g.risk = Math.max(g.risk, Number(r.risk || 0));
      if (r.timestamp && (!g.first || r.timestamp < g.first)) g.first = r.timestamp;
      if (r.timestamp && (!g.last || r.timestamp > g.last)) g.last = r.timestamp;
    }
    const list = [...groups.values()].sort((a, b) =>
      (b.rows.length - a.rows.length) || (b.flagged - a.flagged) || (b.risk - a.risk) ||
      String(a.label).localeCompare(String(b.label), 'ru'));
    if (wb.groupInitKey !== key) {
      wb.groupInitKey = key;
      // Open the largest groups first; keep the long tail collapsed so large
      // EVTX/USN tables remain scannable.
      wb.collapsedGroups = new Set(list.slice(6).map(g => g.value));
    }
    wb.currentGroups = list;
    const limit = wb.groupLimit || 60;
    const shownGroups = list.slice(0, 300);
    $('wbGroups').innerHTML = `<div class="wb-alt-toolbar">
      <label for="wbGroupBy">ГРУППИРОВАТЬ ПО</label>
      <select id="wbGroupBy" class="av-select">${groupDefs.map(([k, label]) =>
        `<option value="${k}"${k === key ? ' selected' : ''}>${label}</option>`).join('')}</select>
      <span class="wb-alt-note">${fmtNum(list.length)} групп · ${fmtNum(rows.length)} записей · строк в группе до ${limit}</span>
    </div>
    <div class="wb-groups">${shownGroups.map(g => {
      const idx = wb.currentGroups.indexOf(g);
      const collapsed = wb.collapsedGroups.has(g.value);
      const shown = g.rows.slice(0, limit);
      return `<section class="wb-group ${collapsed ? 'collapsed' : ''}">
        <button type="button" class="wb-group-head" data-wb-group-toggle="${idx}" aria-expanded="${!collapsed}">
          <span class="wb-group-caret">${collapsed ? '▸' : '▾'}</span>
          <span class="wb-group-name">${esc(g.label)}</span>
          <span class="wb-group-count">${fmtNum(g.rows.length)}</span>
          ${g.flagged ? `<span class="wb-group-flag">● ${fmtNum(g.flagged)}</span>` : ''}
          <span class="wb-group-range">${esc(fmtTime(g.first, false))}${g.last && g.last !== g.first ? ' → ' + esc(fmtTime(g.last, false)) : ''}</span>
        </button>
        ${collapsed ? '' : `<div class="wb-group-body">${shown.map(r => {
          const sev = SEV[r.severity] || SEV.info;
          return `<button type="button" class="wb-group-row ${wb.selected === r.id ? 'selected' : ''}" data-record="${r.id}">
            <span class="wb-group-time">${esc(fmtTime(r.timestamp, true).slice(11) || '—')}</span>
            <span class="wb-group-main"><b>${esc(r.title || ACTION_RU[r.action] || r.action)}</b><small>${esc(short(r.summary || r.path || r.cmdline || '—', 230))}</small></span>
            <span class="wb-group-meta">${r.host ? esc(r.host) : ''}${r.user ? ' · ' + esc(r.user) : ''}</span>
            <span class="wb-group-risk" style="color:${(r.finding_ids || []).length ? sev.color : 'var(--faint)'}">${(r.finding_ids || []).length ? '● ' : ''}${esc(r.risk || 0)}</span>
          </button>`;
        }).join('')}${g.rows.length > shown.length ? `<div class="wb-group-more">Показаны первые ${fmtNum(shown.length)} из ${fmtNum(g.rows.length)}. Уточните поиск или используйте таблицу с фильтрами.</div>` : ''}</div>`}
      </section>`;
    }).join('')}</div>${list.length > shownGroups.length ? `<div class="wb-alt-note wb-alt-more">Показаны первые ${shownGroups.length} групп из ${fmtNum(list.length)}. Используйте поиск или таблицу.</div>` : ''}`;
    $('wbCount').textContent = `${fmtNum(rows.length)} записей · ${fmtNum(list.length)} групп`;
    $('wbMore').hidden = true;
    $('wbClearFilters').hidden = !wbHasFilters();
    renderWbStats(rows);
    renderWorkbenchDetail();
  }

  function isInventoryArtifact(name) {
    return /^Prefetch$/.test(name) || /^Amcache/.test(name) || name === 'ShimCache' || name === 'ShimCache / AppCompatCache';
  }

  function renderWorkbenchCards() {
    const wb = state.workbench;
    const rows = wbFilteredRows();
    const groups = new Map();
    for (const r of rows) {
      const attrs = r.attrs || {};
      const path = String(r.path || attrs.path || attrs.FullPath || attrs.full_path || r.process || r.name || r.title || r.id);
      const key = path.toLowerCase();
      if (!groups.has(key)) groups.set(key, { key, path, rows: [], best: r, first: '', last: '', risk: 0 });
      const g = groups.get(key);
      g.rows.push(r);
      const risk = Number(r.risk || 0);
      const rtime = r.timestamp || '';
      if (risk > g.risk || (risk === g.risk && (r.finding_ids || []).length > (g.best.finding_ids || []).length) ||
          (risk === g.risk && rtime > (g.best.timestamp || ''))) { g.best = r; g.risk = risk; }
      if (rtime && (!g.first || rtime < g.first)) g.first = rtime;
      if (rtime && (!g.last || rtime > g.last)) g.last = rtime;
    }
    const list = [...groups.values()].sort((a, b) =>
      (b.risk - a.risk) || ((b.best.finding_ids || []).length - (a.best.finding_ids || []).length) ||
      String(b.last || '').localeCompare(String(a.last || '')) || String(a.path).localeCompare(String(b.path), 'ru'));
    const shown = list.slice(0, wb.cardLimit || 400);
    $('wbCards').innerHTML = shown.map(g => {
      const r = g.best;
      const a = r.attrs || {};
      const runCount = a.run_count ?? a.RunCount ?? a.runCount ?? a['Run count'];
      const lastRun = a.last_run ?? a.LastRun ?? a.lastRun ?? a['Last run'] ?? r.timestamp;
      const publisher = a.publisher ?? a.Publisher ?? a.Company ?? a.company ?? a.vendor;
      const version = a.version ?? a.Version ?? a.FileVersion ?? a.file_version;
      const hash = a.sha256 ?? a.sha1 ?? a.md5 ?? a.hash ?? a.hash_value ?? a.Hashes;
      const artifacts = [...new Set(g.rows.map(x => x.artifact).filter(Boolean))];
      const flagged = (r.finding_ids || []).length;
      const sev = SEV[r.severity] || SEV.info;
      return `<button type="button" class="wb-card ${wb.selected === r.id ? 'selected' : ''}" data-record="${r.id}" title="${esc(g.path)}">
        <div class="wb-card-top"><span class="wb-card-name">${esc(basename(g.path) || g.path)}</span>
          <span class="wb-card-risk" style="color:${flagged ? sev.color : 'var(--faint)'}">${flagged ? '● ' : ''}${esc(r.risk || 0)}</span></div>
        <div class="wb-card-path">${esc(short(g.path, 180))}</div>
        <div class="wb-card-facts">
          ${runCount !== undefined && runCount !== null && runCount !== '' ? `<span><b>Запуски</b>${esc(formatValue(runCount))}</span>` : ''}
          ${lastRun ? `<span><b>Последний запуск</b>${esc(fmtTime(lastRun))}</span>` : ''}
          ${publisher ? `<span><b>Издатель</b>${esc(short(String(publisher), 48))}</span>` : ''}
          ${version ? `<span><b>Версия</b>${esc(short(String(version), 34))}</span>` : ''}
          ${hash ? `<span class="wb-card-hash"><b>Хеш</b>${esc(short(String(hash), 46))}</span>` : ''}
          <span><b>Наблюдений</b>${fmtNum(g.rows.length)}</span>
          <span><b>Период</b>${esc(fmtTime(g.first, false))}${g.last && g.last !== g.first ? ' → ' + esc(fmtTime(g.last, false)) : ''}</span>
        </div>
        <div class="wb-card-foot"><span>${esc(artifacts.join(' · ') || r.artifact || '—')}</span><span>${r.host ? esc(r.host) : ''}</span></div>
      </button>`;
    }).join('') || `<div class="wb-empty">Программ не найдено.</div>`;
    $('wbCount').textContent = `${fmtNum(list.length)} уникальных программ · ${fmtNum(rows.length)} записей${list.length > shown.length ? ` · показано ${fmtNum(shown.length)}` : ''}`;
    $('wbMore').hidden = true;
    $('wbClearFilters').hidden = !wbHasFilters();
    const times = rows.map(r => r.timestamp).filter(Boolean).sort();
    $('wbStats').innerHTML = `
      <span class="wb-stat"><b>${fmtNum(list.length)}</b> программ</span>
      <span class="wb-stat"><b>${fmtNum(rows.length)}</b> записей</span>
      <span class="wb-stat"><b>${fmtNum(rows.filter(r => (r.finding_ids || []).length).length)}</b> инцидентных</span>
      <span class="wb-stat"><b>${fmtNum(new Set(rows.map(r => r.host).filter(Boolean)).size)}</b> хостов</span>
      ${times.length ? `<span class="wb-stat">${esc(fmtTime(times[0]))} → ${esc(fmtTime(times[times.length - 1]))}</span>` : ''}`;
    renderWorkbenchDetail();
  }

  function renderWorkbench() {
    const wb = state.workbench;
    applyWbModeUI();
    if (wb.mode === 'mft') {
      renderMftExplorer();
      return;
    }
    renderWorkbenchHead();
    renderWorkbenchActiveFilters();
    if (wb.mode === 'groups') renderWorkbenchGroups();
    else if (wb.mode === 'cards') renderWorkbenchCards();
    else renderWorkbenchBody();
  }

  function openWorkbench(opts = {}) {
    pushNav();
    const source = opts.source || '';
    const artifact = opts.artifact || '';
    let rows = opts.rows || state.records;
    let fallback = false;
    if (source) {
      rows = rows.filter(r => r.source === source);
      if (!rows.length && artifact) {
        // Raw EVTX/$MFT/LNK files are represented in the table by the CSV
        // emitted by the EZ tool, so map the raw source to that artifact.
        rows = (opts.rows || state.records).filter(r =>
          artifactGroup(r.artifact) === artifact || r.artifact === artifact);
        fallback = true;
      }
    } else if (artifact) {
      rows = rows.filter(r => artifactGroup(r.artifact) === artifact || r.artifact === artifact ||
        (artifact === 'UAC / Linux' && r.artifact.startsWith('UAC ')));
    }
    const columns = buildWorkbenchColumns(rows);
    const mftRelevant = state.mftEntries.length > 0 && (
      !artifact && !source ? true : artifact.startsWith('MFT') || /mft/i.test(source) ||
      rows.some(r => r.artifact.startsWith('MFT'))
    );
    const cardsAvailable = rows.some(r => isInventoryArtifact(r.artifact));
    const modes = { table: true, mft: mftRelevant, groups: true, cards: cardsAvailable };
    let mode = opts.mode && modes[opts.mode] ? opts.mode : 'table';
    const initialGroupBy = defaultGroupBy(rows);
    state.workbench = {
      rows, source, artifact, columns,
      query: '', sort: 'time_desc', flagged: false, limit: 1200,
      filters: {}, widths: Object.fromEntries(columns.map(c => [c.key, wbDefaultWidth(c)])),
      selected: '', mode, modes, groupBy: initialGroupBy, groupInitKey: '', collapsedGroups: new Set(),
      groupLimit: 60, cardLimit: 400, currentGroups: [],
    };
    $('wbSearch').value = '';
    $('wbSort').value = 'time_desc';
    $('wbFlagged').checked = false;
    $('mftInUse').checked = state.mftExplorer.inUseOnly;
    $('mftDirs').checked = state.mftExplorer.dirsOnly;
    $('mftHideSystem').checked = state.mftExplorer.hideSystem;
    $('mftSort').value = state.mftExplorer.sort;
    $('wbTitle').textContent = source ? basename(source) : artifact || 'Все записи';
    $('wbMeta').textContent = [
      artifact || (source ? 'нормализованные записи источника' : 'все артефакты'),
      source || '', `${fmtNum(rows.length)} записей`,
      mode === 'mft' ? `MFT Explorer: ${fmtNum(state.mftEntries.length)} строк каталога` : '',
      fallback ? 'связано через EZ-парсер' : '',
    ].filter(Boolean).join(' · ');
    $('wbRaw').disabled = !source;
    $('workbenchModal').hidden = false;
    if (mode === 'mft') resetMftExplorerView();
    renderWorkbench();
    updateNavButtons();
    requestAnimationFrame(() => {
      const wrap = $('wbTableWrap');
      if (wrap) wrap.scrollLeft = 0;
    });
  }

  // =====================================================================
  // MFT Explorer (MFTECmd-style folder tree + file list + raw entry detail)
  // =====================================================================
  function mftValue(row, key) {
    return row[MFT_COL[key]];
  }

  function parseMftNodeKey(value) {
    return /^-?\d+$/.test(String(value)) ? Number(value) : String(value);
  }

  function mftIsDir(row) {
    return !!row && Number(row[MFT_COL.isDir]) === 1;
  }

  function mftIsLive(row) {
    return !!row && Number(row[MFT_COL.inUse]) === 1;
  }

  function mftSourceEntry(sourceIdx) {
    return state.mftSources?.[Number(sourceIdx)] || { host: '', path: '', label: 'MFT' };
  }

  function mftSourceLabel(sourceIdx) {
    const src = mftSourceEntry(sourceIdx);
    const host = src.host || 'MFT';
    const name = src.path && /mft/i.test(src.path) ? '$MFT' : (src.label || '$MFT');
    return `${host} · ${name}`;
  }

  function ensureMftIndex() {
    if (state.mftIndex) return state.mftIndex;
    const rows = state.mftEntries || [];
    const bySource = new Map();
    const stats = { total: rows.length, inUse: 0, deleted: 0, dirs: 0, files: 0, ads: 0, siFn: 0, sources: state.mftSources?.length || 0 };
    for (let i = 0; i < rows.length; i++) {
      const row = rows[i];
      if (!Array.isArray(row)) continue;
      const src = Number(mftValue(row, 'source') ?? 0);
      const entry = Number(mftValue(row, 'entry') || 0);
      const parent = Number(mftValue(row, 'parent') || 0);
      if (!bySource.has(src)) bySource.set(src, { byEntry: new Map(), byParent: new Map(), all: [] });
      const source = bySource.get(src);
      source.all.push(i);
      // Prefer the real MFT record when ADS rows share an entry number.
      if (!source.byEntry.has(entry) || !Number(mftValue(row, 'isAds'))) source.byEntry.set(entry, i);
      if (!source.byParent.has(parent)) source.byParent.set(parent, []);
      source.byParent.get(parent).push(i);
      const live = mftIsLive(row);
      if (live) stats.inUse++; else stats.deleted++;
      if (mftIsDir(row)) stats.dirs++; else stats.files++;
      if (Number(mftValue(row, 'isAds')) || Number(mftValue(row, 'hasAds'))) stats.ads++;
      if (String(mftValue(row, 'flags') || '').includes('SI<FN')) stats.siFn++;
    }
    const roots = [];
    const orphanRows = new Map();
    for (const [src, source] of bySource) {
      const srcRoots = [];
      for (const [entry, idx] of source.byEntry) {
        if (Number(mftValue(rows[idx], 'parent')) === entry) srcRoots.push(idx);
      }
      srcRoots.sort((a, b) => Number(mftValue(rows[a], 'entry')) - Number(mftValue(rows[b], 'entry')));
      if (!srcRoots.length && source.all.length) {
        const first = source.all.slice().sort((a, b) => Number(mftValue(rows[a], 'entry')) - Number(mftValue(rows[b], 'entry')))[0];
        srcRoots.push(first);
      }
      roots.push(...srcRoots);
      const orphans = [];
      for (const idx of source.all) {
        const row = rows[idx];
        const entry = Number(mftValue(row, 'entry') || 0);
        const parent = Number(mftValue(row, 'parent') || 0);
        if (parent !== entry && !source.byEntry.has(parent)) orphans.push(idx);
      }
      if (orphans.length) {
        orphanRows.set(`orphan:${src}`, orphans);
        roots.push(`orphan:${src}`);
      }
    }
    const recordByEntry = new Map();
    for (const rec of state.records) {
      if (!String(rec.artifact || '').startsWith('MFT')) continue;
      const entry = rec.attrs?.['MFT entry'] ?? rec.attrs?.EntryNumber ?? rec.attrs?.entry;
      if (entry !== undefined && entry !== null && String(entry) !== '') recordByEntry.set(String(entry).trim(), rec);
    }
    state.mftIndex = { rows, bySource, roots, orphanRows, stats, recordByEntry, pathCache: new Map() };
    state.mftStats = stats;
    return state.mftIndex;
  }

  function mftChildren(node) {
    const idx = ensureMftIndex();
    if (typeof node === 'string') return idx.orphanRows.get(node) || [];
    const row = idx.rows[node];
    if (!row) return [];
    const src = idx.bySource.get(Number(mftValue(row, 'source') ?? 0));
    if (!src) return [];
    // Children are indexed by the directory's own EntryNumber. Using
    // ParentEntryNumber here returned the directory's siblings, so selecting
    // a folder appeared to change the path but never drilled deeper.
    return src.byParent.get(Number(mftValue(row, 'entry') || 0)) || [];
  }

  function mftHasChildren(node) {
    return mftChildren(node).some(child => child !== node);
  }

  function mftIsSystemPath(row) {
    const low = (String(mftValue(row, 'parentPath') || '') + '\\' + String(mftValue(row, 'name') || '')).toLowerCase();
    return low.includes('\\windows\\') || low.includes('\\program files\\') || low.includes('\\program files (x86)\\') ||
      low.includes('\\programdata\\microsoft\\') || low.includes('\\$extend\\') || low.includes('\\system volume information\\') ||
      low.startsWith('windows\\') || low.startsWith('program files\\');
  }

  function mftMatchesFilters(row) {
    const ex = state.mftExplorer;
    if (!row) return false;
    if (ex.inUseOnly && !mftIsLive(row)) return false;
    if (ex.dirsOnly && !mftIsDir(row)) return false;
    if (ex.hideSystem && mftIsSystemPath(row)) return false;
    const q = state.workbench.query.trim().toLowerCase();
    if (!q) return true;
    const hay = [
      mftValue(row, 'name'), mftValue(row, 'parentPath'), mftValue(row, 'ext'),
      mftValue(row, 'entry'), mftValue(row, 'seq'), mftValue(row, 'flags'), mftValue(row, 'zone'),
    ].join(' ').toLowerCase();
    return q.split(/\s+/).every(token => hay.includes(token));
  }

  function mftMatchedRows() {
    const idx = ensureMftIndex();
    const out = [];
    for (let i = 0; i < idx.rows.length; i++) if (mftMatchesFilters(idx.rows[i])) out.push(i);
    return out;
  }

  function mftSortIndices(indices, sort) {
    const rows = state.mftIndex.rows;
    return [...indices].sort((a, b) => {
      const ra = rows[a], rb = rows[b];
      const da = mftIsDir(ra) ? 0 : 1, db = mftIsDir(rb) ? 0 : 1;
      if (da !== db) return da - db;
      if (sort === 'size') return Number(mftValue(rb, 'size') || 0) - Number(mftValue(ra, 'size') || 0) ||
        String(mftValue(ra, 'name')).localeCompare(String(mftValue(rb, 'name')), 'ru');
      if (sort === 'modified') return String(mftValue(rb, 'modifiedSi') || '').localeCompare(String(mftValue(ra, 'modifiedSi') || '')) ||
        String(mftValue(ra, 'name')).localeCompare(String(mftValue(rb, 'name')), 'ru');
      if (sort === 'entry') return Number(mftValue(ra, 'entry') || 0) - Number(mftValue(rb, 'entry') || 0);
      return String(mftValue(ra, 'name')).localeCompare(String(mftValue(rb, 'name')), 'ru', { numeric: true });
    });
  }

  function mftFullPath(node, seen = new Set()) {
    const idx = ensureMftIndex();
    if (typeof node === 'string') return 'Записи без родителя';
    if (idx.pathCache.has(node)) return idx.pathCache.get(node);
    if (seen.has(node)) return String(mftValue(idx.rows[node], 'parentPath') || '');
    const row = idx.rows[node];
    if (!row) return '';
    const entry = Number(mftValue(row, 'entry') || 0);
    const parentEntry = Number(mftValue(row, 'parent') || 0);
    const name = String(mftValue(row, 'name') || '');
    let result;
    if (parentEntry === entry) {
      result = 'C:\\';
    } else {
      const src = idx.bySource.get(Number(mftValue(row, 'source') ?? 0));
      const parentIndex = src?.byEntry.get(parentEntry);
      let base = '';
      if (parentIndex !== undefined && parentIndex !== node) {
        const nextSeen = new Set(seen);
        nextSeen.add(node);
        base = mftFullPath(parentIndex, nextSeen);
      }
      if (!base) {
        base = String(mftValue(row, 'parentPath') || '').replace(/^\.\\/, '\\');
        base = base ? base.replace(/^\\?/, 'C:\\').replace(/^C:\\\\+/, 'C:\\') : 'C:\\';
      }
      result = base.replace(/[\\/]+$/, '') + '\\' + name;
      // Guard corrupted parent chains with a bounded fallback.
      if (result.length > 2000) {
        base = String(mftValue(row, 'parentPath') || '').replace(/^\.\\/, '\\');
        result = (base ? base.replace(/^\\?/, 'C:\\') : 'C:\\').replace(/[\\/]+$/, '') + '\\' + name;
      }
    }
    idx.pathCache.set(node, result);
    return result;
  }

  function resetMftExplorerView() {
    const idx = ensureMftIndex();
    const ex = state.mftExplorer;
    ex.expanded = new Set();
    ex.initialized = true;
    ex.treeLimit = 800;
    ex.listLimit = 400;
    ex.searchLimit = 400;
    idx.pathCache = new Map();
    for (const root of idx.roots) ex.expanded.add(root);
    const first = idx.roots.find(root => typeof root === 'number') ?? idx.roots[0] ?? -1;
    ex.selected = first;
    ex.currentDir = (typeof first === 'number' && mftIsDir(idx.rows[first])) ? first : -1;
  }

  function renderMftExplorer() {
    const idx = ensureMftIndex();
    const ex = state.mftExplorer;
    const rows = idx.rows;
    if (!ex.initialized) resetMftExplorerView();
    if (!rows.length) {
      $('mftTree').innerHTML = `<div class="mft-empty"><b>В кейсе нет каталога MFT</b><span>Перезапустите scan в версии 1.5+: парсер MFTECmd сохранит все строки, включая каталоги и удалённые записи.</span></div>`;
      $('mftList').innerHTML = '';
      $('mftTreeCount').textContent = '0';
      $('mftListCount').textContent = '0';
      $('mftPath').textContent = '—';
      $('wbCount').textContent = '0 записей MFT';
      $('wbMore').hidden = true;
      $('wbStats').innerHTML = '<span class="wb-stat">Каталог MFT отсутствует</span>';
      renderMftDetail();
      return;
    }
    const q = state.workbench.query.trim();
    const exMatches = q ? mftMatchedRows() : [];
    // Tree: filtered flat list while searching, lazy hierarchy otherwise.
    let treeItems = [];
    let treeTotal = 0;
    let treeTruncated = false;
    if (q) {
      const sorted = mftSortIndices(exMatches, ex.sort);
      treeTotal = sorted.length;
      treeItems = sorted.slice(0, ex.treeLimit).map(i => ({ node: i, depth: 0, hasChildren: mftHasChildren(i), expanded: false, flat: true }));
      treeTruncated = sorted.length > ex.treeLimit;
    } else {
      let stopped = false;
      const ancestors = new Set();
      const walk = (node, depth) => {
        if (stopped || depth > 96) return;
        if (treeItems.length >= ex.treeLimit) { stopped = true; treeTruncated = true; return; }
        if (typeof node === 'number') {
          const row = rows[node];
          if (!mftMatchesFilters(row)) return; // filters never hide a parent directory, because they only test its own row
          const has = mftHasChildren(node);
          const expanded = ex.expanded.has(node);
          treeItems.push({ node, depth, hasChildren: has, expanded });
          if (!has || !expanded || ancestors.has(node)) return;
          ancestors.add(node);
          for (const child of mftChildren(node)) {
            if (child !== node) walk(child, depth + 1);
            if (stopped) break;
          }
          ancestors.delete(node);
        } else {
          const expanded = ex.expanded.has(node);
          const kids = mftChildren(node);
          treeItems.push({ node, depth, hasChildren: kids.length > 0, expanded, synthetic: true });
          if (expanded) {
            ancestors.add(node);
            for (const child of kids) {
              walk(child, depth + 1);
              if (stopped) break;
            }
            ancestors.delete(node);
          }
        }
      };
      for (const root of idx.roots) { walk(root, 0); if (stopped) break; }
      treeTotal = treeItems.length + (stopped ? 1 : 0);
    }
    const treeHtml = treeItems.map(item => {
      const synthetic = item.synthetic;
      const row = synthetic ? null : rows[item.node];
      const live = synthetic ? true : mftIsLive(row);
      const dir = synthetic ? true : mftIsDir(row);
      const ads = !synthetic && Number(mftValue(row, 'isAds'));
      const flags = synthetic ? '' : String(mftValue(row, 'flags') || '');
      const isRoot = !synthetic && Number(mftValue(row, 'parent')) === Number(mftValue(row, 'entry'));
      const name = synthetic ? (item.node.startsWith('orphan:') ? `Без родителя · ${mftSourceLabel(item.node.split(':')[1])}` : String(item.node))
        : (isRoot ? mftSourceLabel(mftValue(row, 'source')) : String(mftValue(row, 'name') || '—'));
      const badges = [];
      if (!live) badges.push('<em class="mft-b mft-b-del">удалён</em>');
      if (ads) badges.push('<em class="mft-b mft-b-ads">ADS</em>');
      if (flags.includes('SI<FN')) badges.push('<em class="mft-b mft-b-flag">SI&lt;FN</em>');
      const selected = !synthetic && ex.selected === item.node;
      return `<button type="button" class="mft-node ${selected ? 'selected' : ''} ${live ? '' : 'is-deleted'}" data-mft-select="${esc(String(item.node))}" style="padding-left:${8 + item.depth * 13}px" title="${esc(synthetic ? name : mftFullPath(item.node))}">
        <span class="mft-caret" data-mft-toggle="${esc(String(item.node))}">${item.hasChildren ? (item.expanded ? '▾' : '▸') : '·'}</span>
        <span class="mft-kind-icon">${dir ? '▸' : '·'}</span>
        <span class="mft-node-name">${esc(name)}</span>
        ${badges.join('')}
      </button>`;
    }).join('') || `<div class="mft-empty">Ничего не найдено.</div>`;
    $('mftTree').innerHTML = treeHtml;
    $('mftTreeCount').textContent = q ? `${fmtNum(treeTotal)} совпадений${treeTruncated ? ' · показаны первые' : ''}` : `${fmtNum(treeItems.length)}${treeTruncated ? '+' : ''} узлов${treeTruncated ? ' · раскройте нужный каталог или используйте поиск' : ''}`;

    // Centre list: children of the selected folder, or search results.
    let listTitle = '';
    let listTotal = 0;
    let listIndices = [];
    if (q) {
      const sorted = mftSortIndices(exMatches, ex.sort);
      listTotal = sorted.length;
      listIndices = sorted.slice(0, ex.listLimit);
      listTitle = 'РЕЗУЛЬТАТЫ ПОИСКА ПО КАТАЛОГУ';
    } else {
      let dir = ex.currentDir;
      if (dir === -1) {
        // No folder selected yet: show the roots of each source.
        listIndices = idx.roots.filter(root => typeof root === 'number' && mftMatchesFilters(rows[root]));
        listTotal = listIndices.length;
        listTitle = 'КОРНИ ТОМОВ';
      } else {
        if (typeof dir === 'number' && dir >= 0 && (!rows[dir] || !mftIsDir(rows[dir]))) dir = ex.currentDir = -1;
        const children = mftChildren(dir).filter(child => child !== dir && mftMatchesFilters(rows[child]));
        const sorted = mftSortIndices(children, ex.sort);
        listTotal = sorted.length;
        listIndices = sorted.slice(0, ex.listLimit);
        listTitle = `СОДЕРЖИМОЕ: ${short(mftFullPath(dir), 70)}`;
      }
    }
    const listHtml = listIndices.length ? `<table class="mft-table"><thead><tr>
      <th class="mft-th-name">ИМЯ</th><th>РАЗМЕР</th><th>СОСТОЯНИЕ</th><th>СОЗДАН (SI)</th><th>ИЗМЕНЁН (SI)</th><th>ENTRY</th>
      </tr></thead><tbody>${listIndices.map(i => {
        const r = rows[i];
        const live = mftIsLive(r);
        const dir = mftIsDir(r);
        const flags = String(mftValue(r, 'flags') || '');
        const status = [dir ? 'каталог' : 'файл', !live ? 'удалён' : '', Number(mftValue(r, 'isAds')) ? 'ADS' : '', flags.includes('SI<FN') ? 'SI<FN' : ''].filter(Boolean).join(' · ');
        return `<tr data-mft-row="${i}" class="${ex.selected === i ? 'selected' : ''} ${live ? '' : 'is-deleted'}">
          <td class="mft-td-name" title="${esc(mftFullPath(i))}">${esc(String(mftValue(r, 'name') || '—'))}</td>
          <td>${dir ? '—' : esc(fmtBytes(mftValue(r, 'size')))}</td>
          <td><span class="mft-state ${live ? 'live' : 'dead'}">${esc(status || '—')}</span></td>
          <td>${esc(fmtTime(mftValue(r, 'createdSi')))}</td>
          <td>${esc(fmtTime(mftValue(r, 'modifiedSi')))}</td>
          <td>${esc(mftValue(r, 'entry'))}</td>
        </tr>`;
      }).join('')}</tbody></table>` : `<div class="mft-empty"><b>Записей не найдено</b><span>Измените поиск или снимите фильтры MFT.</span></div>`;
    $('mftList').innerHTML = listHtml;
    $('mftListTitle').textContent = listTitle;
    $('mftListCount').textContent = `${fmtNum(listTotal)}${listTotal > listIndices.length ? ` · показано ${fmtNum(listIndices.length)}` : ''}`;
    $('mftPath').textContent = q ? `Поиск: «${state.workbench.query}»` : (ex.currentDir === -1 ? 'Выберите каталог в дереве слева' : mftFullPath(ex.currentDir));
    $('mftMore').hidden = listTotal <= listIndices.length;
    const s = idx.stats;
    $('wbStats').innerHTML = `
      <span class="wb-stat"><b>${fmtNum(s.total)}</b> строк MFT</span>
      <span class="wb-stat"><b>${fmtNum(s.inUse)}</b> в использовании</span>
      <span class="wb-stat"><b>${fmtNum(s.deleted)}</b> удалённых</span>
      <span class="wb-stat"><b>${fmtNum(s.dirs)}</b> каталогов</span>
      <span class="wb-stat"><b>${fmtNum(s.ads)}</b> ADS</span>
      <span class="wb-stat"><b>${fmtNum(s.siFn)}</b> SI&lt;FN</span>`;
    $('wbCount').textContent = `${fmtNum(s.total)} записей MFT · ${fmtNum(listTotal)} в текущем списке`;
    renderMftDetail();
  }

  function renderMftDetail() {
    const idx = ensureMftIndex();
    const ex = state.mftExplorer;
    const host = $('wbDetail');
    if (typeof ex.selected !== 'number' || ex.selected < 0 || !idx.rows[ex.selected]) {
      host.innerHTML = `<div class="wb-detail-empty"><b>Выберите запись MFT</b><span>Слева — дерево каталогов, в центре — файлы выбранной папки или результаты поиска. Здесь появятся все временные метки $SI/$FN, флаги и полный путь.</span></div>`;
      return;
    }
    const row = idx.rows[ex.selected];
    const live = mftIsLive(row);
    const dir = mftIsDir(row);
    const path = mftFullPath(ex.selected);
    const flags = String(mftValue(row, 'flags') || '').split('|').filter(Boolean);
    const zone = String(mftValue(row, 'zone') || '');
    const record = idx.recordByEntry.get(String(mftValue(row, 'entry') ?? '').trim());
    const field = (label, value) => value !== null && value !== undefined && value !== ''
      ? `<div class="wb-detail-field"><span>${esc(label)}</span><b>${esc(value)}</b></div>` : '';
    const times = (title, a, b, c, d) => `<div class="wb-detail-section"><div class="wb-detail-section-title">${title}</div>
      ${field('Создан', fmtTime(a) === '—' ? '' : fmtTime(a))}
      ${field('Изменён', fmtTime(b) === '—' ? '' : fmtTime(b))}
      ${field('Запись изменена', fmtTime(c) === '—' ? '' : fmtTime(c))}
      ${field('Открыт', fmtTime(d) === '—' ? '' : fmtTime(d))}
    </div>`;
    host.innerHTML = `<div class="wb-detail-head">
      <div><div class="wb-detail-kicker">MFT EXPLORER // ENTRY ${esc(mftValue(row, 'entry'))}</div><h3>${esc(String(mftValue(row, 'name') || '—'))}</h3></div>
      <button class="wb-detail-close" data-wb-detail-close="1" title="Закрыть панель">×</button>
    </div>
    <div class="wb-detail-meta">${live ? '<span class="mft-state live">используется</span>' : '<span class="mft-state dead">удалён / не используется</span>'}${dir ? ' · каталог' : ' · файл'}${Number(mftValue(row, 'isAds')) ? ' · ADS-поток' : ''}${flags.length ? ' · ' + esc(flags.join(' · ')) : ''}</div>
    <div class="wb-detail-actions">
      <button class="detail-action" data-mft-copy-path="1">Копировать путь</button>
      ${record ? `<button class="detail-action" data-mft-open-record="${esc(record.id)}">Открыть запись</button>` : ''}
    </div>
    <div class="wb-detail-section"><div class="wb-detail-section-title">ПУТЬ</div><div class="wb-detail-pre">${esc(path)}</div></div>
    <div class="wb-detail-section"><div class="wb-detail-section-title">АТРИБУТЫ ЗАПИСИ</div>
      ${field('MFT entry', mftValue(row, 'entry'))}
      ${field('Sequence', mftValue(row, 'seq'))}
      ${field('Родительский entry', mftValue(row, 'parent'))}
      ${field('Тип', dir ? 'каталог' : 'файл')}
      ${field('Размер', dir ? '' : fmtBytes(mftValue(row, 'size')))}
      ${field('Расширение', mftValue(row, 'ext'))}
      ${field('Используется', live ? 'да' : 'нет')}
      ${field('Есть ADS', Number(mftValue(row, 'hasAds')) ? 'да' : '')}
      ${field('ADS-поток', Number(mftValue(row, 'isAds')) ? 'да' : '')}
      ${field('Флаги', flags.join(' · '))}
      ${field('Zone.Identifier', zone)}
      ${field('Источник', mftSourceLabel(mftValue(row, 'source')))}
    </div>
    ${times('$STANDARD_INFORMATION', mftValue(row, 'createdSi'), mftValue(row, 'modifiedSi'), mftValue(row, 'changedSi'), mftValue(row, 'accessedSi'))}
    ${times('$FILE_NAME', mftValue(row, 'createdFn'), mftValue(row, 'modifiedFn'), mftValue(row, 'changedFn'), mftValue(row, 'accessedFn'))}
    <div class="wb-detail-section"><div class="wb-detail-section-title">ИНТЕРПРЕТАЦИЯ</div>
      <div class="wb-detail-note">${flags.includes('SI<FN') ? 'Метки $SI отличаются от $FN. Это бывает при копировании/распаковке, но также используется для timestomping — проверьте контекст.' : 'Явного расхождения $SI/$FN по флагу MFTECmd нет.'}${!live ? ' Запись не используется: файл мог быть удалён или переиспользован; проверьте sequence и $UsnJrnl.' : ''}</div>
    </div>`;
  }

  function renderSources() {
    const recordCounts = {};
    for (const r of state.records) {
      const group = artifactGroup(r.artifact);
      recordCounts[group] = (recordCounts[group] || 0) + 1;
    }
    $('artifactTotal').textContent = fmtNum(state.artifacts.length);
    $('artifactList').innerHTML = state.artifacts.map(a => {
      const files = a.files || 0;
      const recs = recordCounts[a.name] || 0;
      return `<div class="artifact-card" data-artifact-type="${esc(a.name)}">
        <div class="artifact-card-top"><span class="artifact-name">${esc(a.name)}</span>
          <span class="artifact-badge">${fmtNum(recs)} зап.</span>
          ${a.name === 'MFT' && state.mftEntries.length ? `<button class="source-table-btn" data-mft-explorer="1" title="Открыть MFT Explorer: дерево каталогов и записи">MFT</button>` : ''}
          <button class="source-table-btn" data-workbench-artifact="${esc(a.name)}" title="Открыть нормализованную таблицу">таблица</button>
        </div>
        <div class="artifact-stats"><span>${fmtNum(a.rows)} строк</span><span>${fmtNum(a.events)} событий</span>${files ? `<span>${fmtNum(files)} файл.</span>` : ''}</div>
      </div>`;
    }).join('') || `<div class="drawer-empty">Нет статистики.</div>`;

    const sourceQ = state.sourceQuery.trim().toLowerCase();
    const sourceList = state.sources.filter(s => !sourceQ ||
      `${s.path} ${s.artifact} ${s.host || ''}`.toLowerCase().includes(sourceQ));
    $('sourceFileCount').textContent = `${fmtNum(sourceList.length)} / ${fmtNum(state.sources.length)}`;
    $('sourceFiles').innerHTML = sourceList.slice(0, 300).map(s =>
      `<div class="source-file-row" data-source="${esc(s.path)}">
        <div><b title="${esc(s.path)}">${esc(basename(s.path))}</b>
        <span>${esc(s.artifact)} · ${fmtBytes(s.size)}${s.host ? ' · ' + esc(s.host) : ''}${s.path.startsWith('parsed/') ? ' · EZ CSV' : s.raw ? ' · raw' : ''}</span></div>
        ${s.artifact === 'MFT' && state.mftEntries.length ? `<button class="source-open-btn" data-mft-explorer="1" title="Открыть MFT Explorer">MFT</button>` : ''}
        <button class="source-open-btn" data-workbench-source="${esc(s.path)}" data-workbench-artifact="${esc(s.artifact)}" title="Открыть нормализованную таблицу">таблица</button>
        <button class="source-open-btn" data-open-source="${esc(s.path)}" title="Открыть файл">файл</button>
      </div>`
    ).join('') || `<div class="drawer-empty">Нет файлов.</div>`;

    let extra = '';
    if (state.warnings.length) {
      extra += `<div class="source-warning"><b>Предупреждения сканера</b><br>${state.warnings.map(esc).join('<br>')}</div>`;
    }
    const runs = state.data.tools?.runs || [];
    if (runs.length) {
      extra += `<div class="tool-runs"><div class="panel-label">EZ TOOLS</div>` + runs.map(r =>
        `<div class="tool-run"><b>${esc(r.tool)}</b> <span class="${r.ok ? 'ok' : 'fail'}">${r.ok ? 'OK' : 'FAIL'}</span> · ${r.seconds ?? '?'}s<br>${esc(short(r.command || r.error || '', 170))}</div>`
      ).join('') + `</div>`;
    }
    $('sourceNotes').innerHTML = extra;
    syncSourceSelection();
  }

  // =====================================================================
  // IOC / unique-artifact summary
  // =====================================================================
  const IOC_SECTIONS = [
    ['overview', 'DFIR-обзор'],
    ['ips', 'IP-адреса'], ['domains', 'Домены'], ['urls', 'URL'],
    ['hashes', 'Хеши'], ['users', 'Учётные записи'], ['hosts', 'Хосты'],
    ['services', 'Службы'], ['containers', 'Контейнеры'], ['ports', 'Порты'],
    ['tasks', 'Задачи'], ['artifacts', 'Артефакты'], ['executables', 'Файлы и бинарники'],
  ];

  function isPrivateIp(value) {
    if (!/^\d{1,3}(?:\.\d{1,3}){3}$/.test(value)) return false;
    const p = value.split('.').map(Number);
    return p.every(n => n === 0) || (p[0] === 10) || (p[0] === 127) ||
      (p[0] === 192 && p[1] === 168) || (p[0] === 172 && p[1] >= 16 && p[1] <= 31) ||
      (p[0] === 169 && p[1] === 254) || p[0] >= 224;
  }

  function iocEntry(node, category, value) {
    const records = state.recordsByNode.get(node.id) || [];
    const times = records.map(r => r.timestamp).filter(Boolean).sort();
    const links = (state.adjacency.get(node.id) || [])
      .map(x => state.nodeById.get(x.other)).filter(Boolean)
      .filter(n => n.id !== node.id);
    return {
      key: node.id, node, category, value: value || node.label,
      label: node.label, risk: node.risk || 0, records: records.length,
      recordIds: records.map(r => r.id),
      first: times[0] || '', last: times[times.length - 1] || '',
      host: node.host || '', links: links.map(n => n.label).filter(Boolean).slice(0, 5),
      linkCount: links.length, findings: (node.finding_ids || []).length,
    };
  }

  function extractIp(value) {
    if (value === null || value === undefined) return '';
    const text = String(value);
    const m = text.match(/(?:\d{1,3}\.){3}\d{1,3}/);
    if (!m) return '';
    const parts = m[0].split('.').map(Number);
    return parts.every(n => n >= 0 && n <= 255) ? m[0] : '';
  }

  function collectIpValues(value, key = '') {
    const out = new Set();
    if (value === null || value === undefined) return out;
    if (typeof value === 'string') {
      if (/ip|address|remote|source|destination|client|server/i.test(key)) {
        const ip = extractIp(value);
        if (ip) out.add(ip);
      }
    } else if (Array.isArray(value)) {
      for (const item of value) for (const ip of collectIpValues(item, key)) out.add(ip);
    } else if (typeof value === 'object') {
      for (const [k, v] of Object.entries(value)) {
        for (const ip of collectIpValues(v, k)) out.add(ip);
      }
    }
    return out;
  }

  function collectHashValues(record) {
    const out = new Map();
    const add = (algorithm, value) => {
      const clean = String(value || '').trim().toLowerCase();
      if (/^[0-9a-f]{32,64}$/.test(clean)) out.set(`${algorithm}|${clean}`, { algorithm, value: clean });
    };
    for (const [key, algorithm] of [['sha1', 'SHA1'], ['sha256', 'SHA256'], ['md5', 'MD5']]) {
      add(algorithm, record.attrs?.[key]);
    }
    const raw = String(record.attrs?.hashes || record.attrs?.Hashes || '');
    for (const m of raw.matchAll(/(SHA1|SHA256|SHA-1|SHA-256|MD5)\s*[=:]\s*([0-9a-fA-F]{32,64})/gi)) {
      add(m[1].toUpperCase().replace('-', ''), m[2]);
    }
    return out;
  }

  function networkIpContext(record, ip) {
    if (!record || !ip) return false;
    if (String(record.remote || '').includes(ip)) return true;
    for (const value of collectIpValues(record.attrs || {}, 'attrs')) {
      if (value === ip) return true;
    }
    const fields = [record.cmdline, record.evidence, record.title, record.summary];
    for (const field of fields) {
      const text = String(field || '');
      let start = 0;
      while ((start = text.indexOf(ip, start)) >= 0) {
        const around = text.slice(Math.max(0, start - 100), Math.min(text.length, start + ip.length + 100))
          .toLowerCase();
        if (/(?:https?:\/\/|(?:^|[^a-z])(?:connect|remote|source|destination|src|dst|from|to|host|port|ping|ssh|curl|wget|nc|telnet|rdp|smb|c2|beacon)(?:[^a-z]|$))/.test(around)) {
          return true;
        }
        start += ip.length;
      }
    }
    return false;
  }

  function looksVersionLike(ip, text) {
    if (isPrivateIp(ip) || /^0\.0\.0\.0$/.test(ip)) return false;
    const idx = text.indexOf(ip);
    if (idx < 0) return false;
    const around = text.slice(Math.max(0, idx - 90), Math.min(text.length, idx + 90)).toLowerCase();
    return /(?:version|build|setup|edgeupdate|winrar|\.exe|\.dll|\.js|\.sys|copilot)/.test(around) &&
      !/(?:https?:\/\/|remote|source|destination|src|dst|ip\s*[=:]|from\s+)/.test(around);
  }

  function extractTextIocs(record) {
    const text = [
      record.title, record.summary, record.evidence, record.cmdline, record.path,
      record.path2, record.name, record.process, record.remote,
      record.attrs ? JSON.stringify(record.attrs) : '',
    ].filter(Boolean).join(' ');
    const ips = new Set();
    for (const m of text.matchAll(/\b(?:\d{1,3}\.){3}\d{1,3}\b/g)) {
      const parts = m[0].split('.').map(Number);
      if (parts.every(n => n >= 0 && n <= 255)) ips.add(m[0]);
    }
    const urls = new Set();
    for (const m of text.matchAll(/https?:\/\/[^\s"'<>]+/gi)) urls.add(m[0].replace(/[),.;]+$/, ''));
    const domains = new Set();
    for (const m of text.matchAll(/\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?:com|org|net|ru|io|local|internal|corp|cloud|dev|info|biz|edu|gov|su|xyz)\b/gi)) {
      domains.add(m[0].toLowerCase());
    }
    const hashes = new Map();
    for (const m of text.matchAll(/\b[0-9a-f]{32,64}\b/gi)) {
      const value = m[0].toLowerCase();
      if (value.length === 32) hashes.set(`md5|${value}`, { algorithm: 'MD5', value });
      else if (value.length === 40) hashes.set(`sha1|${value}`, { algorithm: 'SHA1', value });
      else if (value.length === 64) hashes.set(`sha256|${value}`, { algorithm: 'SHA256', value });
    }
    return { ips, urls, domains, hashes, text };
  }

  function dedupeIoc(list, keyFn) {
    const map = new Map();
    for (const entry of list) {
      const key = keyFn(entry);
      if (!map.has(key)) {
        map.set(key, { ...entry, recordIds: [...(entry.recordIds || [])], links: [...(entry.links || [])] });
        continue;
      }
      const old = map.get(key);
      const ids = new Set([...(old.recordIds || []), ...(entry.recordIds || [])]);
      old.recordIds = [...ids];
      old.records = ids.size || (old.records || 0) + (entry.records || 0);
      old.risk = Math.max(old.risk || 0, entry.risk || 0);
      old.findings = Math.max(old.findings || 0, entry.findings || 0);
      old.linkCount = Math.max(old.linkCount || 0, entry.linkCount || 0);
      if (entry.first && (!old.first || entry.first < old.first)) old.first = entry.first;
      if (entry.last && (!old.last || entry.last > old.last)) old.last = entry.last;
      for (const link of entry.links || []) if (!old.links.includes(link)) old.links.push(link);
      if (!old.node && entry.node) { old.node = entry.node; old.key = entry.key; }
    }
    return [...map.values()];
  }

  function buildIOCIndex() {
    // Prefer the server-side index generated by triagehound/iocs.py. It has
    // context-aware extraction, IP scope classification and provenance.
    const server = state.data?.iocs;
    if (server && typeof server === 'object' && Array.isArray(server.ips)) {
      const data = {};
      for (const [key] of IOC_SECTIONS) {
        if (key === 'overview') continue;
        data[key] = Array.isArray(server[key]) ? server[key] : [];
      }
      state.iocData = data;
      if (state.iocSection !== 'overview' && !(data[state.iocSection] || []).length) state.iocSection = 'overview';
      return;
    }
    buildIOCIndexFallback();
  }

  function buildIOCIndexFallback() {
    // Compatibility path for cases generated before 1.5. New scans use the
    // stricter server index above.
    const data = Object.fromEntries(IOC_SECTIONS.filter(([key]) => key !== 'overview').map(([key]) => [key, []]));
    for (const n of state.nodes) {
      if (n.kind === 'Network') {
        const value = String(n.props?.value || n.label || '');
        const type = String(n.props?.network_type || '').toLowerCase();
        const port = String(n.props?.port || (String(n.label).match(/^:(\d+)$/) || [])[1] || '');
        if ((/^\d{1,3}(?:\.\d{1,3}){3}$/.test(value) || type === 'ip') &&
            value !== '0.0.0.0') {
          data.ips.push(iocEntry(n, 'ips', value));
        }
        if (type !== 'url' && !/^https?:\/\//i.test(value) &&
            (type === 'domain' || type === 'hostname' || (value.includes('.') && !/^\d/.test(value)))) {
          data.domains.push(iocEntry(n, 'domains', value));
        }
        if (type === 'url' || /^https?:\/\//i.test(value)) {
          data.urls.push(iocEntry(n, 'urls', value));
        }
        if (port) {
          const endpoint = String(n.label).startsWith(':') ? n.label : `${value}:${port}`;
          data.ports.push(iocEntry(n, 'ports', endpoint));
        }
      } else if (n.kind === 'Hash') {
        data.hashes.push(iocEntry(n, 'hashes', n.props?.value || n.label));
      } else if (n.kind === 'User') {
        data.users.push(iocEntry(n, 'users', n.label));
      } else if (n.kind === 'Host') {
        data.hosts.push(iocEntry(n, 'hosts', n.label));
      } else if (n.kind === 'Service') {
        data.services.push(iocEntry(n, 'services', n.props?.service_name || n.label));
      } else if (n.kind === 'Container') {
        data.containers.push(iocEntry(n, 'containers', n.label));
      } else if (n.kind === 'Task') {
        data.tasks.push(iocEntry(n, 'tasks', n.label));
      } else if (n.kind === 'Binary' || n.kind === 'Script') {
        data.executables.push(iocEntry(n, 'executables', n.props?.path || n.label));
      }
    }
    data.executables.sort((a, b) => (b.risk * 3 + b.records) - (a.risk * 3 + a.records));
    data.executables = data.executables.slice(0, 500);

    // Network/IP/hash values can occur in records without a graph node (for
    // example a raw EVTX field or an SRUM row). Keep those as unique IOCs too.
    const knownIps = new Set(data.ips.map(e => e.value));
    const knownHashes = new Set(data.hashes.map(e => String(e.value).toLowerCase()));
    const knownDomains = new Set(data.domains.map(e => String(e.value).toLowerCase()));
    const knownUrls = new Set(data.urls.map(e => String(e.value).toLowerCase()));
    const extraIps = new Map();
    const extraHashes = new Map();
    const extraDomains = new Map();
    const extraUrls = new Map();
    const addExtra = (map, key, seed, record) => {
      if (!map.has(key)) map.set(key, { ...seed, records: [], risk: 0, links: [], versionLike: false, context: '' });
      const bucket = map.get(key);
      bucket.records.push(record);
      bucket.risk = Math.max(bucket.risk, record.risk || 0);
      if (record.artifact && !bucket.links.includes(record.artifact)) bucket.links.push(record.artifact);
      const context = [record.title, record.path, record.cmdline].filter(Boolean).join(' · ');
      if (!bucket.context && context) bucket.context = context.slice(0, 220);
      return bucket;
    };
    for (const record of state.records) {
      const extracted = extractTextIocs(record);
      const ipValues = new Set([...extracted.ips]);
      for (const ip of collectIpValues(record.remote, 'remote')) ipValues.add(ip);
      for (const ip of collectIpValues(record.attrs || {}, 'attrs')) ipValues.add(ip);
      for (const ip of ipValues) {
        if (knownIps.has(ip) || ip === '0.0.0.0') continue;
        const networkContext = networkIpContext(record, ip);
        // Public dotted versions such as 1.3.251.23 are common in Amcache,
        // ShimCache and filenames. Keep them out unless they occur in an
        // actual network field/command; private addresses and loopback stay.
        if (!networkContext && looksVersionLike(ip, extracted.text)) continue;
        const bucket = addExtra(extraIps, ip, { value: ip, host: record.host || '' }, record);
        bucket.versionLike = false;
        if (networkContext) bucket.context = bucket.context || record.remote || record.cmdline || '';
      }
      for (const [key, hash] of extracted.hashes) {
        if (knownHashes.has(hash.value)) continue;
        addExtra(extraHashes, key, hash, record);
      }
      for (const [key, hash] of collectHashValues(record)) {
        if (knownHashes.has(hash.value)) continue;
        addExtra(extraHashes, key, hash, record);
      }
      for (const domain of extracted.domains) {
        if (knownDomains.has(domain)) continue;
        addExtra(extraDomains, domain, { value: domain }, record);
      }
      for (const url of extracted.urls) {
        if (knownUrls.has(url.toLowerCase())) continue;
        addExtra(extraUrls, url.toLowerCase(), { value: url }, record);
      }
    }
    for (const [value, bucket] of extraIps) {
      const times = bucket.records.map(r => r.timestamp).filter(Boolean).sort();
      data.ips.push({ key: `ip|${value}`, node: null, category: 'ips', value,
        label: value, risk: bucket.risk, records: bucket.records.length,
        first: times[0] || '', last: times[times.length - 1] || '', host: bucket.host,
        links: bucket.links.slice(0, 5), linkCount: bucket.links.length,
        findings: 0, versionLike: bucket.versionLike, context: bucket.context,
        recordIds: bucket.records.map(r => r.id) });
    }
    for (const bucket of extraHashes.values()) {
      const times = bucket.records.map(r => r.timestamp).filter(Boolean).sort();
      data.hashes.push({ key: `hash|${bucket.algorithm}|${bucket.value}`, node: null,
        category: 'hashes', value: bucket.value, label: bucket.value,
        algorithm: bucket.algorithm, risk: bucket.risk, records: bucket.records.length,
        first: times[0] || '', last: times[times.length - 1] || '', host: '',
        links: bucket.links.slice(0, 5), linkCount: bucket.links.length,
        findings: 0, context: bucket.context, recordIds: bucket.records.map(r => r.id) });
    }
    for (const [value, bucket] of extraDomains) {
      const times = bucket.records.map(r => r.timestamp).filter(Boolean).sort();
      data.domains.push({ key: `domain|${value}`, node: null, category: 'domains', value,
        label: value, risk: bucket.risk, records: bucket.records.length,
        first: times[0] || '', last: times[times.length - 1] || '', host: '',
        links: bucket.links.slice(0, 5), linkCount: bucket.links.length,
        findings: 0, context: bucket.context, recordIds: bucket.records.map(r => r.id) });
    }
    for (const [value, bucket] of extraUrls) {
      const times = bucket.records.map(r => r.timestamp).filter(Boolean).sort();
      data.urls.push({ key: `url|${value}`, node: null, category: 'urls', value,
        label: value, risk: bucket.risk, records: bucket.records.length,
        first: times[0] || '', last: times[times.length - 1] || '', host: '',
        links: bucket.links.slice(0, 5), linkCount: bucket.links.length,
        findings: 0, context: bucket.context, recordIds: bucket.records.map(r => r.id) });
    }
    for (const a of state.artifacts || []) {
      const recs = state.records.filter(r => artifactGroup(r.artifact) === a.name || r.artifact === a.name);
      data.artifacts.push({
        category: 'artifacts', value: a.name, label: a.name, records: recs.length,
        rows: a.rows || 0, events: a.events || 0, files: a.files || 0,
        risk: 0, first: '', last: '', host: '', links: [], linkCount: 0, findings: 0,
      });
    }
    data.ips = dedupeIoc(data.ips, e => e.value);
    data.domains = dedupeIoc(data.domains, e => e.value.toLowerCase());
    data.urls = dedupeIoc(data.urls, e => e.value.toLowerCase());
    data.hashes = dedupeIoc(data.hashes, e => `${e.algorithm || e.node?.props?.algorithm || ''}|${e.value}`);
    data.users = dedupeIoc(data.users, e => `${e.host}|${e.value}`);
    data.hosts = dedupeIoc(data.hosts, e => e.value);
    data.services = dedupeIoc(data.services, e => `${e.host}|${e.value}`);
    data.containers = dedupeIoc(data.containers, e => e.value);
    data.ports = dedupeIoc(data.ports, e => `${e.host}|${e.value}`);
    data.tasks = dedupeIoc(data.tasks, e => `${e.host}|${e.value}`);
    data.artifacts = dedupeIoc(data.artifacts, e => e.value);
    data.executables = dedupeIoc(data.executables, e => e.node?.props?.path || e.value);
    for (const list of Object.values(data)) {
      list.sort((a, b) => (b.risk - a.risk) || (b.records - a.records) || String(a.value).localeCompare(String(b.value)));
    }
    if (state.iocSection === 'ips' && !data.ips.length) {
      state.iocSection = data.hashes.length ? 'hashes'
        : data.domains.length ? 'domains' : data.executables.length ? 'executables' : 'artifacts';
    }
    state.iocData = data;
  }

  function iocSectionDef(section) {
    const common = { ips: [['value', 'ИНДИКАТОР'], ['scope', 'ТИП'], ['confidence', 'ИСТОЧНИК'], ['risk', 'РИСК'], ['records', 'ЗАП.'], ['host', 'ХОСТ'], ['last', 'ПОСЛЕДНЕЕ'], ['links', 'СВЯЗИ']],
      domains: [['value', 'ДОМЕН'], ['confidence', 'ИСТОЧНИК'], ['risk', 'РИСК'], ['records', 'ЗАП.'], ['host', 'ХОСТ'], ['last', 'ПОСЛЕДНЕЕ'], ['links', 'СВЯЗИ']],
      urls: [['value', 'URL'], ['confidence', 'ИСТОЧНИК'], ['risk', 'РИСК'], ['records', 'ЗАП.'], ['host', 'ХОСТ'], ['last', 'ПОСЛЕДНЕЕ'], ['links', 'СВЯЗИ']],
      hashes: [['value', 'ХЕШ'], ['algorithm', 'АЛГОРИТМ'], ['confidence', 'ИСТОЧНИК'], ['path', 'ПУТЬ / КОНТЕКСТ'], ['records', 'ЗАП.'], ['links', 'ФАЙЛЫ/АРТЕФАКТЫ']],
      users: [['value', 'УЧЁТНАЯ ЗАПИСЬ'], ['uid', 'UID/SID'], ['system', 'СИСТЕМНАЯ'], ['records', 'ЗАП.'], ['host', 'ХОСТ'], ['links', 'СВЯЗИ']],
      hosts: [['value', 'ХОСТ'], ['records', 'ЗАП.'], ['links', 'СВЯЗИ'], ['last', 'ПОСЛЕДНЕЕ']],
      services: [['value', 'СЛУЖБА'], ['active', 'СОСТОЯНИЕ'], ['host', 'ХОСТ'], ['records', 'ЗАП.'], ['links', 'СВЯЗИ']],
      containers: [['value', 'КОНТЕЙНЕР'], ['image', 'ОБРАЗ'], ['status', 'СТАТУС'], ['records', 'ЗАП.'], ['links', 'СВЯЗИ']],
      ports: [['value', 'ПОРТ'], ['host', 'ХОСТ'], ['records', 'ЗАП.'], ['links', 'СВЯЗИ']],
      tasks: [['value', 'ЗАДАЧА'], ['host', 'ХОСТ'], ['records', 'ЗАП.'], ['links', 'СВЯЗИ']],
      artifacts: [['value', 'АРТЕФАКТ'], ['rows', 'СТРОК'], ['events', 'СОБЫТИЙ'], ['files', 'ФАЙЛОВ'], ['records', 'ЗАП.']],
      executables: [['value', 'ФАЙЛ'], ['path', 'ПУТЬ'], ['risk', 'РИСК'], ['records', 'ЗАП.'], ['host', 'ХОСТ'], ['links', 'СВЯЗИ']],
    };
    return { columns: common[section] || common.ips, label: (IOC_SECTIONS.find(([k]) => k === section) || ['', section])[1] };
  }

  function iocValue(entry, field) {
    if (field === 'scope') {
      if (entry.scope) {
        return { public: 'публичный', private: 'частный', loopback: 'loopback', 'link-local': 'link-local',
          'carrier-grade-nat': 'CGNAT', documentation: 'документационный', multicast: 'multicast',
          reserved: 'служебный' }[entry.scope] || entry.scope;
      }
      if (entry.category !== 'ips') return '';
      return entry.versionLike ? 'version-like'
        : /^\d+\.\d+\.\d+\.\d+$/.test(entry.value) && entry.value.split('.').every(n => Number(n) === 0)
          ? 'wildcard' : isPrivateIp(entry.value) ? 'private' : 'public';
    }
    if (field === 'confidence') return entry.confidence === 'high' ? 'структура' : entry.confidence === 'medium' ? 'из текста' : '';
    if (field === 'algorithm') return entry.algorithm || entry.node?.props?.algorithm || '';
    if (field === 'uid') return entry.node?.props?.uid || entry.node?.props?.sid || '';
    if (field === 'system') return entry.node?.props?.system ? 'да' : 'нет';
    if (field === 'active') return entry.node?.props?.active || entityState(entry.node);
    if (field === 'image') return entry.node?.props?.image || '';
    if (field === 'status') return entry.node?.props?.status || '';
    if (field === 'path') return entry.path || entry.node?.props?.path || entry.context || '';
    if (field === 'links') return entry.links?.join(', ') || '—';
    if (field === 'host') return entry.host || (entry.hosts || []).slice(0, 3).join(', ') || '';
    return entry[field] ?? '';
  }

  function entityState(node) {
    return node?.props?.active || node?.props?.status || node?.props?.state || '—';
  }

  function renderIOCSections() {
    const data = state.iocData || {};
    $('iocSections').innerHTML = IOC_SECTIONS.map(([key, label]) => {
      const count = key === 'overview'
        ? state.findings.filter(f => ['critical', 'high'].includes(f.severity)).length
        : (data[key] || []).length;
      return `<button class="ioc-section-btn ${state.iocSection === key ? 'active' : ''}" data-ioc-section="${key}">
        <span>${label}</span><em>${fmtNum(count)}</em></button>`;
    }).join('');
    $('iocTotal').textContent = fmtNum(Object.values(data).reduce((n, list) => n + list.length, 0));
  }

  function iocPriorityDomains() {
    return [
      {
        key: 'execution', title: 'Выполнение и доставка', color: '#d7a65c',
        note: 'PowerShell/LOLBin, Office и веб-серверы, автозапуск, подозрительные службы и задачи.',
        re: /powershell|office_spawn|webserver_spawn|service_spawn|known_offensive|exec_from_user|masquerad|suspicious_service|suspicious_task|suspicious_autorun|wmi_persist|vulnerable_winrar|lnk_|download_|mshta|regsvr32|rundll32|psexec|mft_startup|mft_double|mft_zone|mft_suspicious|usn_suspicious|msiexec|forfiles|firewall_rule/,
      },
      {
        key: 'access', title: 'Доступ и учётные данные', color: '#d5625b',
        note: 'Дампы LSASS/SAM/NTDS, явные creds, внешние входы, перебор, изменения учётных записей и групп.',
        re: /credential|lsass|explicit_cred|external_logon|failed_logon|account_|group_|privileged_group|process_injection|rdp_logon|sudo|uac_ssh|uac_auth/,
      },
      {
        key: 'defense', title: 'Защита и anti-forensics', color: '#b08a5e',
        note: 'Ослабление Defender, очистка журналов, удаление USN, удалённые подозрительные файлы.',
        re: /defender|logclear|event_log|anti_forensics|mft_deleted|timestomp|uac_anti|rootkit|hidd/,
      },
      {
        key: 'network', title: 'Сеть и внешние контакты', color: '#7fb0a4',
        note: 'Web shell, HTTP/SQL-аномалии, контейнеры, публичные IP и домены из индекса IOC.',
        re: /external_logon|network|http_|sql_|webserver|reverse|uac_http|uac_network|uac_docker|port/,
      },
    ];
  }

  function iocOverviewCoverage() {
    const arts = state.artifacts || [];
    const hasAny = re => arts.some(a => re.test(a.name));
    const linux = arts.some(a => /uac|linux/i.test(a.name));
    if (linux && !hasAny(/^Event Log/i)) {
      const uac = arts.filter(a => /^UAC/i.test(a.name) || /linux/i.test(a.name));
      return {
        linux: true,
        items: uac.map(a => ({
          label: a.name, present: true,
          detail: `${fmtNum(a.events || a.rows || 0)} событий${a.files ? ' · ' + fmtNum(a.files) + ' файл.' : ''}`,
          warning: '',
        })),
      };
    }
    const defs = [
      ['Журналы событий (EVTX)', /^Event Log/i, 'Нет EVTX: входы, службы, задачи и Defender не подтверждены журналами.'],
      ['MFT ($MFT)', /^MFT/i, 'Нет MFT: недоступны дерево каталогов, удалённые файлы и проверка полного пути.'],
      ['USN Journal ($J)', /^USN Journal/i, 'Нет $J: не видно переименований, удалений и потоков между снимками MFT.'],
      ['Prefetch (PECmd)', /^Prefetch/i, 'Нет Prefetch: исполнение подтверждается только EVTX/Amcache/ShimCache.'],
      ['Amcache', /^Amcache/i, 'Нет Amcache: отсутствуют издатель, версия, хеши и следы присутствия PE-файлов.'],
      ['ShimCache / AppCompatCache', /^ShimCache/i, 'Нет ShimCache: меньше подтверждений присутствия и запуска программ.'],
      ['SRUM (SrumECmd)', /^SRUM/i, 'Нет SRUM: сетевая активность и ресурсы приложений не подтверждены.'],
      ['Реестр (RECmd)', /^Registry/i, 'Нет реестра: Run/RunOnce, UserAssist, BAM, USBSTOR и Defender-исключения не проверены.'],
      ['LNK / JumpList / ShellBags', /^(LNK|JumpList|ShellBags)/i, 'Нет LNK/JumpList/ShellBags: хуже видна история открытия файлов пользователем.'],
      ['Браузерная история', /^Browser/i, 'Нет истории браузера: загрузки и посещённые домены могут быть неполными.'],
    ];
    return {
      linux: false,
      items: defs.map(([label, re, warning]) => {
        const matched = arts.filter(a => re.test(a.name));
        if (label.startsWith('MFT') && !state.mftEntries.length) {
          return {
            label, present: false, detail: '',
            warning: 'MFT-каталог не сохранён (кейс старой версии или MFT не разобран). Пересканируйте кейс для MFT Explorer.',
          };
        }
        const events = matched.reduce((n, a) => n + Number(a.events || a.rows || 0), 0);
        return {
          label, present: matched.length > 0,
          detail: matched.length ? `${fmtNum(events)} событий / строк · ${matched.map(a => a.name).join(', ')}` : '',
          warning,
        };
      }),
    };
  }

  function renderIocOverview() {
    const data = state.iocData;
    const priority = state.findings.filter(f => ['critical', 'high'].includes(f.severity));
    const mft = state.mftEntries.length ? ensureMftIndex().stats : null;
    const coverage = iocOverviewCoverage();
    const presentCount = coverage.items.filter(c => c.present).length;
    const linked = state.records.filter(r => (r.node_ids || []).length).length;
    const coveragePct = state.records.length ? Math.round(linked * 100 / state.records.length) : 0;
    const publicIps = data.ips.filter(e => e.scope === 'public' || (!e.scope && !e.versionLike && !isPrivateIp(e.value) && !/^0\.0\.0\.0$/.test(e.value))).length;
    const domainCards = iocPriorityDomains().map(def => {
      const matched = state.findings.filter(f => def.re.test(String(f.rule_id || '')));
      return `<div class="dfir-domain" style="--domain-color:${def.color}">
        <div class="dfir-domain-head"><span><i></i>${esc(def.title)}</span><b>${fmtNum(matched.length)}</b></div>
        <div class="dfir-domain-note">${esc(def.note)}</div>
        ${matched.length ? `<ul>${matched.slice(0, 4).map(f => `<li><span>${esc(short(f.title, 74))}</span><em style="color:${(SEV[f.severity] || SEV.info).color}">${(SEV[f.severity] || SEV.info).ru}</em></li>`).join('')}</ul>` : '<div class="dfir-muted">Явных находок этой группы нет — проверьте сырые записи и покрытие коллекции.</div>'}
      </div>`;
    }).join('');
    const coverageHtml = coverage.items.map(c => `<div class="dfir-coverage-row ${c.present ? 'ok' : 'gap'}">
      <span class="dfir-cov-mark">${c.present ? '✓' : '!'}</span>
      <div><b>${esc(c.label)}</b><small>${esc(c.present ? c.detail : c.warning)}</small></div>
    </div>`).join('') || '<div class="dfir-muted">Артефакты не обнаружены.</div>';
    const gaps = coverage.items.filter(c => !c.present).length;
    const ext = state.data?.external || {};
    const extEnabled = ext.enabled !== false && ext.enabled !== undefined;
    const extRows = [];
    if (extEnabled) {
      const y = ext.yara || {}, sg = ext.sigma || {}, rr = ext.regripper || {}, ar = ext.autoruns || {}, pl = ext.plaso || {};
      extRows.push(`<div class="dfir-check"><b>${fmtNum(y.matches || 0)}</b><span>YARA: совпадений на ${fmtNum(y.files_scanned || 0)} файлах (${esc(y.status || '—')})</span></div>`);
      extRows.push(`<div class="dfir-check"><b>${fmtNum(sg.matches || 0)}</b><span>Sigma: срабатываний на ${fmtNum(sg.records_scanned || 0)} событиях EVTX</span></div>`);
      extRows.push(`<div class="dfir-check"><b>${fmtNum(rr.findings || 0)}</b><span>RegRipper: находок из ${fmtNum(rr.records || 0)} записей (${esc(rr.status || '—')})</span></div>`);
      extRows.push(`<div class="dfir-check"><b>${fmtNum(ar.records || 0)}</b><span>Autoruns: записей автозапуска (${esc(ar.status || '—')})</span></div>`);
      extRows.push(`<div class="dfir-check"><b>${fmtNum(pl.timeline_events || 0)}</b><span>Supertimeline: событий (${esc(pl.mode || '—')})</span></div>`);
    }
    const externalHtml = extRows.length ? `<section class="dfir-card"><div class="dfir-card-head"><h3>Внешние проверки</h3><span>YARA · Sigma · Autoruns · RegRipper · Plaso</span></div>${extRows.join('')}</section>` : '';
    const hybrid = state.hybrid || {};
    const hc = hybrid.counts || {};
    const hllm = hybrid.llm || {};
    const hml = hybrid.ml || {};
    const hybridHtml = hybrid.enabled ? `<section class="dfir-card ai-overview-card">
      <div class="dfir-card-head"><h3>Гибридный AI-анализ</h3><span>эвристики + ML + локальная LLM</span></div>
      <div class="dfir-check"><b>${fmtNum(hc.unique_commands || 0)}</b><span>уникальных командных групп из ${fmtNum(hc.raw_commands || 0)} событий; ${fmtNum(hc.anomalies || 0)} аномалий-кандидатов</span></div>
      <div class="dfir-check"><b>${fmtNum(hc.llm_analyzed || 0)}</b><span>команд получили LLM-вердикт; бэкенд: ${esc(hllm.backend || '—')}, модель: ${esc(hllm.model || '—')}</span></div>
      <div class="dfir-check"><b>${fmtNum(hc.findings_added || 0)}</b><span>гибридных находок; ML-риск и KNN работают даже без LLM</span></div>
      <div class="dfir-note">${esc((hllm.expert || {}).executive_summary || 'LLM-эксперт ещё не запускалась или недоступна; ML-анализ и эвристики продолжают работать.')}</div>
      <div class="dfir-actions" style="margin-top:8px"><button class="detail-action" data-ioc-jump="ai">Открыть AI-анализ</button></div>
    </section>` : '';
    $('iocBody').innerHTML = `<div class="dfir-overview">
      <div class="dfir-hero">
        <div><div class="dfir-hero-kicker">DFIR TRIAGE OVERVIEW</div>
          <h3>Сначала проверьте приоритеты, затем — полноту коллекции</h3>
          <p>Обзор собирает находки по направлениям расследования, качество IOC и пробелы сбора. Он не заменяет проверку доказательств: категории могут пересекаться, а эвристики показывают приоритет, а не приговор.</p>
        </div>
        <div class="dfir-actions">
          <button class="detail-action" data-ioc-jump="findings">Открыть находки</button>
          ${mft ? '<button class="detail-action" data-ioc-jump="mft">MFT Explorer</button>' : ''}
          <button class="detail-action" data-ioc-jump="artifacts">Все артефакты</button>
        </div>
      </div>
      <div class="dfir-kpis">
        <div class="dfir-kpi critical"><b>${fmtNum(priority.filter(f => f.severity === 'critical').length)}</b><span>критичных находок</span><small>${fmtNum(priority.length)} critical + high</small></div>
        <div class="dfir-kpi"><b>${fmtNum(publicIps)}</b><span>публичных IP</span><small>${fmtNum(data.ips.length)} уникальных адресов</small></div>
        <div class="dfir-kpi"><b>${fmtNum(data.hashes.length)}</b><span>уникальных хешей</span><small>${fmtNum(data.domains.length)} доменов · ${fmtNum(data.urls.length)} URL</small></div>
        <div class="dfir-kpi"><b>${presentCount} / ${coverage.items.length}</b><span>семейств артефактов</span><small>${gaps ? fmtNum(gaps) + ' пробелов в коллекции' : 'ключевые источники присутствуют'}</small></div>
        <div class="dfir-kpi"><b>${mft ? fmtNum(mft.deleted) : '—'}</b><span>удалённых записей MFT</span><small>${mft ? fmtNum(mft.inUse) + ' в использовании · ' + fmtNum(mft.ads) + ' ADS' : 'MFT-каталог отсутствует'}</small></div>
      </div>
      <div class="ioc-section-title dfir-title"><h3>Приоритетные направления</h3><span>находки по группам правил</span></div>
      <div class="dfir-domain-grid">${domainCards}</div>
      <div class="dfir-two-col">
        <section class="dfir-card"><div class="dfir-card-head"><h3>Покрытие коллекции</h3><span>${presentCount} из ${coverage.items.length}</span></div>${coverageHtml}</section>
        <section class="dfir-card"><div class="dfir-card-head"><h3>Гигиена доказательств</h3><span>перед выводами</span></div>
          <div class="dfir-check"><b>${coveragePct}%</b><span>нормализованных записей связано с объектами графа (${fmtNum(linked)} из ${fmtNum(state.records.length)})</span></div>
          <div class="dfir-check"><b>${fmtNum(data.artifacts.length)}</b><span>семейств артефактов в инвентаре; ${fmtNum(state.sources.length)} файлов источников</span></div>
          <div class="dfir-check"><b>${mft ? fmtNum(mft.siFn) : '—'}</b><span>записей MFT с флагом SI&lt;FN — проверяйте в контексте копирования и распаковки</span></div>
          <div class="dfir-check"><b>${fmtNum((state.data.warnings || []).length)}</b><span>предупреждений сканера; смотрите вкладку «Артефакты» → источники</span></div>
          <div class="dfir-note"><b>Как читать IOC.</b> «структура» — адрес/URL/хеш из выделенного поля или сетевого узла; «из текста» — извлечено из командной строки или evidence по сетевому контексту. Версии файлов и имена в путях не считаются IP/доменами.</div>
        </section>
      </div>
      ${externalHtml}${hybridHtml}
    </div>`;
  }

  function renderIOC() {
    if (!state.iocData) buildIOCIndex();
    renderIOCSections();
    const data = state.iocData;
    const totalIps = data.ips.length;
    const publicIps = data.ips.filter(e => e.scope === 'public' ||
      (!e.scope && !e.versionLike && !isPrivateIp(e.value) && !/^0\.0\.0\.0$/.test(e.value))).length;
    const totalHashes = data.hashes.length;
    const totalArtifacts = data.artifacts.length;
    $('iocStats').innerHTML = `
      <div class="av-stat"><b>${fmtNum(totalIps)}</b><span>уникальных IP</span></div>
      <div class="av-stat"><b>${fmtNum(publicIps)}</b><span>публичных</span></div>
      <div class="av-stat"><b>${fmtNum(totalHashes)}</b><span>хешей</span></div>
      <div class="av-stat"><b>${fmtNum(totalArtifacts)}</b><span>артефактов</span></div>`;
    $('iocSubtitle').textContent = `${fmtNum(state.records.length)} записей · ${fmtNum(state.sources.length)} файлов · ${fmtNum(state.nodes.length)} объектов. Уникальные значения без дублей.`;
    $('iocPublicBtn').hidden = state.iocSection !== 'ips';
    $('iocPublicBtn').classList.toggle('active', state.iocPublicOnly);
    $('iocPublicBtn').textContent = state.iocPublicOnly ? 'Публичные IP: вкл' : 'Только публичные IP';
    if (state.iocSection === 'overview') {
      renderIocOverview();
      if (state.treeTextView) $('treeTextView').hidden = true;
      return;
    }
    const def = iocSectionDef(state.iocSection);
    const q = state.iocQuery.trim().toLowerCase();
    let rows = data[state.iocSection] || [];
    if (state.iocSection === 'ips' && state.iocPublicOnly) {
      rows = rows.filter(e => e.scope ? e.scope === 'public'
        : (!e.versionLike && !isPrivateIp(e.value) && !/^0\.0\.0\.0$/.test(e.value)));
    }
    if (q) rows = rows.filter(e => `${e.value} ${e.label} ${e.host || ''} ${e.hosts?.join(' ') || ''} ${e.links?.join(' ') || ''} ${e.context || ''}`.toLowerCase().includes(q));
    const ncol = def.columns.length;
    $('iocBody').innerHTML = `<div class="ioc-section-title"><h3>${esc(def.label)}</h3><span>${fmtNum(rows.length)} уникальных</span></div>
      <table class="ioc-table"><thead><tr>${def.columns.map(([k, label], i) =>
        `<th style="width:${i === 0 ? (ncol >= 7 ? '27%' : '38%') : i === 1 ? '12%' : `${Math.max(8, Math.floor((100 - (ncol >= 7 ? 39 : 50)) / (ncol - 2)))}%`}">${esc(label)}</th>`).join('')}</tr></thead>
      <tbody>${rows.slice(0, 1000).map(e => `<tr data-ioc-key="${esc(e.key || e.node?.id || e.value)}" data-ioc-node="${e.node?.id || ''}" data-ioc-artifact="${!e.node && e.category === 'artifacts' ? e.value : ''}" class="${state.iocSelected === (e.key || e.node?.id || e.value) ? 'selected' : ''}">
        ${def.columns.map(([field], i) => {
          const value = iocValue(e, field);
          const cls = i === 0 ? 'ioc-main' : field === 'risk' ? 'ioc-risk' : 'ioc-dim';
          return `<td class="${cls}" title="${esc(value)}">${esc(value || '—')}</td>`;
        }).join('')}</tr>`).join('') || `<tr><td colspan="${def.columns.length}" class="ioc-empty">Нет данных.</td></tr>`}</tbody></table>`;
    if (state.treeTextView) $('treeTextView').hidden = true;
  }

  function syncSourceSelection() {
    document.querySelectorAll('#artifactList .artifact-card').forEach(el => {
      el.classList.toggle('active', !!state.artifactType && el.dataset.artifactType === state.artifactType);
    });
    document.querySelectorAll('#sourceFiles .source-file-row').forEach(el => {
      el.classList.toggle('active', !!state.artifactSource && el.dataset.source === state.artifactSource);
    });
  }

  function renderArtifactExplorer() {
    const types = [...new Set(state.records.map(r => artifactGroup(r.artifact)))].sort((a, b) => a.localeCompare(b, 'ru'));
    const hosts = [...new Set(state.records.map(r => r.host).filter(Boolean))].sort();
    const actions = [...new Set(state.records.map(r => r.action))].sort();
    $('artifactTypeFilter').innerHTML = `<option value="">Все артефакты</option>` + types.map(v =>
      `<option value="${esc(v)}"${v === state.artifactType ? ' selected' : ''}>${esc(v)} (${state.records.filter(r => artifactGroup(r.artifact) === v).length})</option>`
    ).join('');
    $('artifactHostFilter').innerHTML = `<option value="">Все хосты</option>` + hosts.map(v =>
      `<option value="${esc(v)}"${v === state.artifactHost ? ' selected' : ''}>${esc(v)}</option>`
    ).join('');
    $('artifactActionFilter').innerHTML = `<option value="">Все события</option>` + actions.map(v =>
      `<option value="${esc(v)}"${v === state.artifactAction ? ' selected' : ''}>${esc(ACTION_RU[v] || v)}</option>`
    ).join('');
    const nodeName = state.nodeFilter ? state.nodeById.get(state.nodeFilter)?.label : '';
    const q = state.artifactQuery.trim().toLowerCase();
    const filtered = state.records.filter(r =>
      (!state.artifactType || artifactGroup(r.artifact) === state.artifactType) &&
      (!state.artifactHost || r.host === state.artifactHost) &&
      (!state.artifactAction || r.action === state.artifactAction) &&
      (!state.artifactSource || r.source === state.artifactSource) &&
      (!state.nodeFilter || (r.node_ids || []).includes(state.nodeFilter)) &&
      (!q || recordSearchText(r).includes(q))
    ).sort((a, b) =>
      ((b.finding_ids || []).length - (a.finding_ids || []).length) ||
      ((b.risk || 0) - (a.risk || 0)) ||
      String(b.timestamp || '').localeCompare(String(a.timestamp || ''))
    );
    const visible = filtered.slice(0, state.recordLimit);
    const flagged = filtered.filter(r => ['critical', 'high'].includes(r.severity)).length;
    $('avSubtitle').textContent = `${fmtNum(state.records.length)} записей из ${fmtNum(state.sources.length)} файлов. Выберите запись, чтобы увидеть все поля и связи.`;
    $('avStats').innerHTML = `
      <div class="av-stat"><b>${fmtNum(filtered.length)}</b><span>записей</span></div>
      <div class="av-stat"><b style="color:var(--high)">${fmtNum(flagged)}</b><span>инцидентных</span></div>
      <div class="av-stat"><b>${fmtNum(types.length)}</b><span>артефактов</span></div>`;

    const chips = [];
    if (state.artifactType) chips.push(['artifactType', state.artifactType]);
    if (state.artifactHost) chips.push(['artifactHost', state.artifactHost]);
    if (state.artifactAction) chips.push(['artifactAction', ACTION_RU[state.artifactAction] || state.artifactAction]);
    if (state.artifactSource) chips.push(['artifactSource', basename(state.artifactSource)]);
    if (state.nodeFilter) chips.push(['nodeFilter', `Объект: ${nodeName || state.nodeFilter}`]);
    if (state.artifactQuery) chips.push(['artifactQuery', `«${state.artifactQuery}»`]);
    $('artifactActiveFilters').innerHTML = chips.map(([key, label]) =>
      `<button class="av-filter-chip" data-clear-filter="${key}">${esc(label)} ×</button>`
    ).join('');

    if (!visible.length) {
      const oldCase = !state.records.length;
      $('artifactRecords').innerHTML = `<div class="av-empty">
        <b>${oldCase ? 'В кейсе нет записей артефактов' : 'Записей не найдено'}</b>
        <span>${oldCase
          ? 'Похоже, кейс создан старой версией TriageHound. Перезапустите scan, чтобы построить таблицу записей.'
          : 'Измените фильтр или сбросьте поиск.'}</span>
      </div>`;
    } else {
      $('artifactRecords').innerHTML = visible.map(r => {
        const color = artifactColor(r.artifact);
        const group = artifactGroup(r.artifact);
        const sev = SEV[r.severity] || SEV.info;
        const hasFinding = (r.finding_ids || []).length > 0;
        const time = (r.timestamp || '').slice(11, 19) || '—';
        const day = (r.timestamp || '').slice(0, 10) || 'без даты';
        return `<div class="av-row ${hasFinding ? 'flagged' : ''}" data-record="${r.id}">
          <div class="av-time">${time}<small>${day}</small></div>
          <div class="av-art">
            <span class="av-art-badge"><i style="background:${color}"></i>${esc(short(group, 26))}</span>
            <small>${r.event_id ? 'EventID ' + esc(r.event_id) : esc(r.artifact !== group ? r.artifact : basename(r.source))}</small>
          </div>
          <div class="av-content">
            <div class="av-title">${esc(r.title || r.action)}</div>
            <div class="av-summary">${esc(r.summary || r.path || r.cmdline || '—')}</div>
            <div class="av-meta">
              ${r.host ? `<span>${esc(r.host)}</span>` : ''}
              ${r.user ? `<span>${esc(r.user)}</span>` : ''}
              <span>${esc(ACTION_RU[r.action] || r.action)}</span>
            </div>
          </div>
          <div class="av-links" title="Связанных объектов: ${(r.node_ids || []).length}">
            ${hasFinding ? `<span class="av-link-dot" style="background:${sev.color}"></span>` : ''}
            <span class="av-link-count">${(r.node_ids || []).length} св.</span>
          </div>
        </div>`;
      }).join('');
    }
    $('artifactCount').textContent = `${fmtNum(filtered.length)} ${filtered.length === 1 ? 'запись' : 'записей'}${filtered.length > visible.length ? ` · показано ${fmtNum(visible.length)}` : ''}`;
    $('artifactMore').hidden = filtered.length <= visible.length;
    syncSourceSelection();
  }

  // =====================================================================
  // Hybrid AI / ML view
  // =====================================================================
  const AI_VERDICT_RU = { benign: 'benign / безопасно', suspicious: 'suspicious / подозрительно', malicious: 'malicious / вредоносно' };

  function aiRiskColor(score) {
    const n = Number(score || 0);
    return n >= 0.8 ? '#d5625b' : n >= 0.62 ? '#d88a50' : n >= 0.4 ? '#d7a65c' : '#8b9a8e';
  }

  function aiList(items, limit = 6) {
    const rows = (items || []).filter(Boolean).slice(0, limit);
    return rows.length ? `<ul>${rows.map(x => `<li>${esc(x)}</li>`).join('')}</ul>` : '';
  }

  function renderAiExpert(expert, llm) {
    if (!expert || !expert.executive_summary) return '';
    const isLlm = llm.expert_source === 'llm';
    const riskLabels = { low: 'Низкий', medium: 'Средний', high: 'Высокий', critical: 'Критический' };
    const riskColors = { low: '#7fb0a4', medium: '#d7a65c', high: '#d88a50', critical: '#d5625b' };
    const risk = String(expert.risk_level || 'medium');
    const color = riskColors[risk] || '#d7a65c';
    return `<section class="ai-expert-card ${isLlm ? 'from-llm' : 'fallback'}">
      <div class="ai-expert-head">
        <div><div class="av-kicker">${isLlm ? 'LLM EXPERT // AGGREGATED CASE REVIEW' : 'DETERMINISTIC FALLBACK // LLM НЕДОСТУПНА'}</div>
          <h3>${isLlm ? 'Итоговая оценка локального LLM-эксперта' : 'Детерминированная сводка по находкам и ML'}</h3></div>
        <div class="ai-expert-risk" style="--risk-color:${color}"><b>${esc(riskLabels[risk] || risk)}</b><span>риск · уверенность ${Math.round(Number(expert.confidence || 0) * 100)}%</span></div>
      </div>
      <p class="ai-expert-summary">${esc(expert.executive_summary)}</p>
      <div class="ai-expert-grid">
        <div><b>Ключевые риски</b>${aiList(expert.key_risks) || '<span class="av-muted">—</span>'}</div>
        <div><b>Рекомендуемые действия</b>${aiList(expert.recommended_actions) || '<span class="av-muted">—</span>'}</div>
        <div><b>Проверить на ложные срабатывания</b>${aiList(expert.false_positive_notes) || '<span class="av-muted">—</span>'}</div>
      </div>
    </section>`;
  }

  function renderAI() {
    const h = state.hybrid || {};
    const ml = h.ml || {};
    const llm = h.llm || {};
    const commands = Array.isArray(ml.commands) ? ml.commands : [];
    const anomalies = Array.isArray(ml.anomalies) ? ml.anomalies : [];
    const counts = h.counts || {};
    const thresholds = h.thresholds || { anomaly: 0.55, risk: 0.5, finding: 0.62 };
    const model = h.model || {};
    const badge = $('aiBadge');
    if (badge) {
      badge.textContent = fmtNum(counts.findings_added || 0);
      badge.hidden = !h.enabled;
    }
    $('aiPanelCount').textContent = h.enabled ? `${fmtNum(commands.length)} групп` : '';
    $('aiPanelSummary').innerHTML = h.enabled ? `
      <div class="dfir-check"><b>${fmtNum(commands.length)}</b><span>уникальных командных групп из ${fmtNum(counts.raw_commands || 0)} событий</span></div>
      <div class="dfir-check"><b>${fmtNum(counts.llm_analyzed || 0)}</b><span>команд получили LLM-вердикт</span></div>
      <div class="dfir-check"><b>${fmtNum(counts.findings_added || 0)}</b><span>гибридных находок добавлено к правилам и внешним движкам</span></div>
      <div class="hint-card"><b>Модель</b><p>${esc(model.type || 'ML')} · ${Number((model.size_bytes || 0) / 1024).toFixed(1)} КБ<br>${esc(model.trained_at || '')}<br>порог аномалии ${Number(thresholds.anomaly || 0.55).toFixed(2)} · ML-риска ${Number(thresholds.risk || 0.5).toFixed(2)}</p></div>` :
      `<div class="hint-card"><b>AI-анализ отсутствует</b><p>Кейс создан до версии 1.7 или ML отключён. Пересканируйте кейс с параметрами <code>--ml auto --llm auto</code>, чтобы получить ML/LLM-вердикты.</p></div>`;

    if (!h.enabled) {
      $('aiStats').innerHTML = '';
      $('aiLlmBanner').innerHTML = `<div class="ai-llm-banner-line neutral"><b>Нет данных гибридного анализа.</b><span>Пересканируйте кейс TriageHound 1.7+; существующие находки, граф и внешние движки не затронуты.</span></div>`;
      $('aiExpert').innerHTML = '';
      $('aiList').innerHTML = `<div class="mft-empty"><b>AI/ML-анализ ещё не выполнялся для этого кейса</b><span>Обученная модель, KNN/статистические профили и локальная LLM добавляют результаты на этапе scan. Старые кейсы остаются доступны во всех прежних вкладках.</span></div>`;
      $('aiProfileWrap').hidden = true;
      $('aiCount').textContent = '0 команд';
      return;
    }

    $('aiStats').innerHTML = `
      <div class="av-stat"><b>${fmtNum(commands.length)}</b><span>командных групп</span></div>
      <div class="av-stat"><b>${fmtNum(counts.anomalies || 0)}</b><span>аномалий-кандидатов</span></div>
      <div class="av-stat"><b>${fmtNum(counts.llm_analyzed || 0)}</b><span>LLM-вердиктов</span></div>
      <div class="av-stat"><b>${fmtNum(counts.findings_added || 0)}</b><span>гибридных находок</span></div>`;
    $('aiSubtitle').textContent = `${fmtNum(counts.raw_commands || 0)} командных событий · ${fmtNum(commands.length)} уникальных групп · модель ${model.version || '—'} (${Number((model.size_bytes || 0) / 1024).toFixed(1)} КБ) · гибридный риск = правила + ML + KNN/профиль + LLM.`;

    const llmOk = llm.expert_source === 'llm';
    const llmTitle = llmOk ? 'Локальная LLM-аналитика выполнена' : (llm.status === 'disabled' ? 'LLM-вердикты отключены' : 'LLM-вердикты недоступны — показан детерминированный fallback');
    const llmDetail = llmOk
      ? `${llm.backend || 'local'} · ${llm.model || '—'} · вызовов ${fmtNum(llm.calls || 0)}, успешно ${fmtNum(llm.success_calls || 0)} · ${Number(llm.elapsed_seconds || 0).toFixed(1)} с${llm.status === 'partial' ? ' · частично (часть команд без вердикта)' : ''}`
      : `${llm.reason || (llm.fallback ? 'LLM недоступна — ML и эвристики продолжат работу.' : '')}${llmOk ? '' : ' · установить локальную модель: python triagehound.py llm-install'}`;
    $('aiLlmBanner').innerHTML = `<div class="ai-llm-banner-line ${llmOk ? 'ok' : llm.status === 'disabled' ? 'neutral' : 'warn'}">
      <b>${esc(llmTitle)}</b><span>${esc(llmDetail)}</span></div>`;
    $('aiExpert').innerHTML = renderAiExpert(llm.expert, llm);

    const q = state.aiQuery.trim().toLowerCase();
    let rows = commands.filter(c => {
      const mode = state.aiFilter;
      if (mode === 'candidates' && !((c.anomaly_score || 0) >= thresholds.anomaly || (c.ml_risk || 0) >= thresholds.risk || c.llm || (c.rule_score || 0) > 0 || (c.hybrid_score || 0) >= thresholds.finding)) return false;
      if (mode === 'llm' && !c.llm) return false;
      if (mode === 'high' && !((c.hybrid_score || 0) >= 0.72 || ['high', 'critical'].includes(c.severity))) return false;
      if (mode === 'rules' && !((c.rule_score || 0) > 0 || (c.rule_findings || []).length)) return false;
      if (!q) return true;
      return [c.command, ...(c.commands || []), c.normalized, c.process, c.parent, c.host, ...(c.users || []),
        ...(c.anomaly_reasons || []), ...(c.rule_findings || []), ...(c.ml_indicators || []),
        c.llm?.summary, ...(c.llm?.reasons || [])].join(' ').toLowerCase().includes(q);
    });
    const sort = state.aiSort;
    rows = [...rows].sort((a, b) => {
      if (sort === 'ml') return (b.ml_risk || 0) - (a.ml_risk || 0);
      if (sort === 'anomaly') return (b.anomaly_score || 0) - (a.anomaly_score || 0);
      if (sort === 'recent') return String(b.first_seen || '').localeCompare(String(a.first_seen || ''));
      return (b.hybrid_score || 0) - (a.hybrid_score || 0);
    });
    const shown = rows.slice(0, 120);
    $('aiList').innerHTML = shown.map(c => {
      const sev = SEV[c.severity] || SEV.riskinfo || SEV.info;
      const llm = c.llm || {};
      const llmLine = llm.verdict
        ? `<div class="ai-llm-block"><div><b>LLM: ${esc(AI_VERDICT_RU[llm.verdict] || llm.verdict)}</b><span>риск ${esc(llm.risk)}/100 · уверенность ${Math.round(Number(llm.confidence || 0) * 100)}%</span></div>
            <p>${esc(llm.summary || '')}</p>${aiList(llm.reasons, 3)}${(llm.recommended_checks || []).length ? `<div class="ai-check-line"><b>Проверить:</b> ${esc((llm.recommended_checks || []).slice(0, 3).join(' · '))}</div>` : ''}</div>`
        : (c.rule_findings || []).length ? `<div class="ai-rule-line"><b>Связанные находки:</b> ${esc((c.rule_findings || []).slice(0, 4).join(' · '))}</div>` : '';
      const reasons = (c.anomaly_reasons || []).length
        ? `<div class="ai-reasons">${c.anomaly_reasons.slice(0, 6).map(r => `<span>${esc(r)}</span>`).join('')}</div>` : '';
      const nodes = (c.node_ids || []).filter(id => state.nodeById.has(id)).slice(0, 2);
      const actions = [
        c.finding_id ? `<button type="button" class="detail-action" data-ai-finding="${esc(c.finding_id)}">Находка</button>` : '',
        (c.record_ids || [])[0] && state.recordById.has(c.record_ids[0]) ? `<button type="button" class="detail-action" data-ai-record="${esc(c.record_ids[0])}">Запись</button>` : '',
        ...nodes.map(id => `<button type="button" class="detail-action" data-ai-node="${esc(id)}">${esc(short(state.nodeById.get(id)?.label || 'Объект', 28))}</button>`),
      ].filter(Boolean).join('');
      return `<article class="ai-card sev-${esc(c.severity || 'low')}" data-ai-card="${esc(c.id)}">
        <div class="ai-card-head">
          <div class="ai-card-title"><b>${esc(c.process || 'unknown')}</b><small>${esc(c.host || '—')} · родитель ${esc(c.parent || '—')} · ${esc((c.users || []).slice(0, 2).join(', ') || 'пользователь —')}</small></div>
          <div class="ai-card-score" style="--score-color:${aiRiskColor(c.hybrid_score)}"><b>${Math.round(Number(c.hybrid_score || 0) * 100)}</b><span>ГИБРИД</span><em style="color:${sev.color}">${esc(sev.ru)}</em></div>
        </div>
        <div class="ai-command" title="${esc(c.command || '')}">${esc(short(c.command || '—', 480))}</div>
        <div class="ai-metrics">
          <span><b>ML-риск</b>${Math.round(Number(c.ml_risk || 0) * 100)}%</span>
          <span><b>KNN / профиль</b>${Math.round(Number(c.anomaly_score || 0) * 100)}%</span>
          <span><b>Правила</b>${Math.round(Number(c.rule_score || 0) * 100)}%</span>
          <span><b>LLM</b>${llm.verdict ? `${esc(AI_VERDICT_RU[llm.verdict]?.split(' ')[0] || llm.verdict)} · ${esc(llm.risk)}` : 'не анализировалась'}</span>
          <span><b>Наблюдений</b>${fmtNum(c.count || 1)}</span>
          <span><b>Период</b>${esc(fmtTime(c.first_seen, false))}</span>
          <span><b>Источник</b>${esc(c.command_quality === 'image_only' ? 'образ процесса (CommandLine отсутствует)' : c.command_quality === 'script_block' ? 'ScriptBlock EVTX 4104' : 'командная строка')}</span>
        </div>
        ${(c.ml_indicators || []).length ? `<div class="ai-indicators"><b>ML-индикаторы:</b> ${esc(c.ml_indicators.slice(0, 7).join(' · '))}</div>` : ''}
        ${reasons}${llmLine}
        <div class="ai-card-foot"><span>${esc(c.artifact || '')}${c.normalized ? ' · ' + esc(short(c.normalized, 110)) : ''}</span><div class="ai-card-actions">${actions || '<span class="av-muted">нет связанных объектов</span>'}</div></div>
      </article>`;
    }).join('') || `<div class="mft-empty"><b>По текущему фильтру команд нет</b><span>Измените фильтр или поиск; ML/LLM-результаты по другим командам остаются в кейсе.</span></div>`;
    $('aiCount').textContent = `${fmtNum(rows.length)} команд${rows.length > shown.length ? ` · показано ${fmtNum(shown.length)}` : ''} · всего ${fmtNum(commands.length)} групп`;

    const standalone = anomalies.filter(a => a.type !== 'command');
    $('aiProfileWrap').hidden = standalone.length === 0;
    if (standalone.length) {
      $('aiProfileAnomalies').innerHTML = standalone.slice(0, 24).map(a => `<div class="ai-profile-card">
        <div><b>${esc(a.title || 'Аномалия профиля')}</b><span>${esc(a.host || '—')} · ${esc(a.type || '')} · score ${Math.round(Number(a.score || 0) * 100)}%</span></div>
        <p>${esc(a.detail || '')}</p>
        <div class="ai-card-actions">${(a.node_ids || []).filter(id => state.nodeById.has(id)).slice(0, 2).map(id => `<button type="button" class="detail-action" data-ai-node="${esc(id)}">${esc(short(state.nodeById.get(id)?.label || 'Объект', 28))}</button>`).join('')}${a.record_id && state.recordById.has(a.record_id) ? `<button type="button" class="detail-action" data-ai-record="${esc(a.record_id)}">Запись</button>` : ''}</div>
      </div>`).join('');
    }
  }

  function resetArtifactFilters() {
    state.artifactType = '';
    state.artifactHost = '';
    state.artifactAction = '';
    state.artifactSource = '';
    state.artifactQuery = '';
    state.nodeFilter = '';
    state.recordLimit = 160;
    $('artifactSearch').value = '';
    renderArtifactExplorer();
  }

  // =====================================================================
  // Filtering / selection
  // =====================================================================
  function eligible(n) {
    if (!state.kindEnabled[n.kind]) return false;
    if (state.host && n.host && n.host !== state.host) return false;
    if (state.host && !n.host && n.kind !== 'Host' && n.kind !== 'Network') return false;
    if (n.risk < state.minRisk) return false;
    if (state.hideSystem && n.props?.system) return false;
    if (state.findingsOnly && !(n.finding_ids || []).length && n.risk < 25) return false;
    return true;
  }

  function pickOverview(candidates) {
    const selected = new Set();
    const TARGET = 86;
    const add = (id) => {
      if (selected.size < TARGET) selected.add(id);
    };
    const byRisk = [...candidates].sort((a, b) => (b.risk - a.risk) || (b.degree - a.degree));
    // 1. Nodes with findings always make the first cut.
    byRisk.filter(n => (n.finding_ids || []).length).slice(0, 46).forEach(n => add(n.id));
    // 2. Hosts and human identities provide the frame.
    candidates.filter(n => n.kind === 'Host').forEach(n => add(n.id));
    candidates.filter(n => n.kind === 'User').sort((a, b) => b.degree - a.degree).slice(0, 10).forEach(n => add(n.id));
    // 3. High-risk infrastructure / persistence / network.
    for (const kind of ['Service', 'Task', 'USB', 'Network', 'Group', 'File', 'Registry']) {
      candidates.filter(n => n.kind === kind).sort((a, b) => (b.risk - a.risk) || (b.degree - a.degree)).slice(0, 5).forEach(n => add(n.id));
    }
    // 4. Artifact sources and hashes are first-class investigation pivots.
    candidates.filter(n => n.kind === 'Artifact').sort((a, b) => (b.degree - a.degree) || (b.risk - a.risk)).slice(0, 8).forEach(n => add(n.id));
    candidates.filter(n => n.kind === 'Hash').sort((a, b) => (b.degree - a.degree) || (b.risk - a.risk)).slice(0, 8).forEach(n => add(n.id));
    // 5. Containers and running processes: essential context on Linux/UAC.
    candidates.filter(n => n.kind === 'Container').sort((a, b) => b.degree - a.degree).slice(0, 8).forEach(n => add(n.id));
    candidates.filter(n => n.kind === 'Process').sort((a, b) => (b.risk * 2 + b.degree) - (a.risk * 2 + a.degree)).slice(0, 18).forEach(n => add(n.id));
    // 6. Executables and scripts: risk first, then connectivity.
    for (const kind of ['Binary', 'Script']) {
      candidates.filter(n => n.kind === kind).sort((a, b) => (b.risk * 3 + b.degree) - (a.risk * 3 + a.degree)).slice(0, 18).forEach(n => add(n.id));
    }
    // 6. Fill with useful entities, never with the rest of the system accounts.
    for (const n of byRisk) {
      if (selected.size >= TARGET) break;
      if (['User', 'Group', 'File', 'Registry'].includes(n.kind) && n.risk < 40) continue;
      add(n.id);
    }
    return selected;
  }

  function focusSet(rootId, depth = 1) {
    if (!state.nodeById.has(rootId)) return new Set();
    const selected = new Set([rootId]);
    let frontier = [rootId];
    for (let d = 0; d < depth; d++) {
      const next = [];
      for (const id of frontier) {
        for (const { other } of state.adjacency.get(id) || []) {
          if (!selected.has(other)) {
            selected.add(other);
            next.push(other);
          }
        }
      }
      frontier = next;
    }
    if (selected.size > 360) {
      const ranked = [...selected].map(id => state.nodeById.get(id)).sort((a, b) => {
        if (a.id === rootId) return -1;
        if (b.id === rootId) return 1;
        return (b.risk - a.risk) || (b.degree - a.degree);
      });
      return new Set(ranked.slice(0, 360).map(n => n.id));
    }
    return selected;
  }

  function applyFilters(opts = {}) {
    const candidates = state.nodes.filter(eligible);
    let selected;
    if (state.fullGraph) {
      const ranked = [...candidates].sort((a, b) =>
        ((b.finding_ids || []).length - (a.finding_ids || []).length) ||
        (b.risk - a.risk) || (b.degree - a.degree));
      const cap = 620;
      selected = new Set(ranked.slice(0, cap).map(n => n.id));
      if (ranked.length > cap) toast(`Показаны ${cap} из ${ranked.length} объектов — используйте фокус и фильтры`);
    } else if (state.focusId && state.nodeById.has(state.focusId)) {
      selected = focusSet(state.focusId, state.focusDepth);
      for (const id of candidates) if ((state.nodeById.get(id)?.finding_ids || []).length) selected.add(id);
    } else {
      selected = pickOverview(candidates);
    }
    if (state.path.active) {
      for (const id of state.path.nodes) selected.add(id);
    }
    for (const id of state.highlightNodes) if (state.nodeById.has(id)) selected.add(id);
    // Do not show nodes without any visible edge unless they are meaningful.
    const visible = new Set(selected);
    let visibleEdges = state.edges.filter(e => visible.has(e.source) && visible.has(e.target));
    if (state.hideIsolated) {
      const connected = new Set();
      for (const e of visibleEdges) { connected.add(e.source); connected.add(e.target); }
      for (const id of [...visible]) {
        const n = state.nodeById.get(id);
        if (!connected.has(id) && !(n.finding_ids || []).length && n.kind !== 'Host') visible.delete(id);
      }
      visibleEdges = state.edges.filter(e => visible.has(e.source) && visible.has(e.target));
    }
    if (!visible.size && candidates.length) {
      pickOverview(candidates).forEach(id => visible.add(id));
      visibleEdges = state.edges.filter(e => visible.has(e.source) && visible.has(e.target));
    }
    state.visibleNodes = visible;
    state.visibleEdges = visibleEdges;
    $('visibleCount').textContent = `${visible.size} / ${state.nodes.length}`;
    $('graphStats').textContent = `${fmtNum(visible.size)} узлов · ${fmtNum(visibleEdges.length)} связей`;
    $('emptyState').hidden = visible.size > 0;
    if (state.viewMode === 'tree') {
      buildTreeLayout();
      state.sim.active = false;
    } else if (state.layoutMode === 'clusters' && !state.focusId && !state.fullGraph) {
      clusterLayout();
      state.sim.active = false;
    } else {
      syncLayout();
      if (opts.reheat) reheat();
    }
    if (state.viewMode === 'text') renderTextTree();
    if (opts.fit) {
      state.fitOnSettle = state.viewMode === 'graph';
      setTimeout(fitGraph, 140);
    }
    draw();
  }

  function syncLayout() {
    const visible = [...state.visibleNodes].map(id => state.nodeById.get(id)).filter(Boolean);
    const keep = new Set(visible.map(n => n.id));
    for (const id of [...state.layout.keys()]) if (!keep.has(id)) state.layout.delete(id);
    const newNodes = visible.filter(n => !state.layout.has(n.id));
    for (const n of newNodes) {
      const neighbors = (state.adjacency.get(n.id) || []).map(x => state.layout.get(x.other)).filter(Boolean);
      let x, y;
      if (n.kind === 'Host') {
        x = (Math.random() - 0.5) * 40;
        y = (Math.random() - 0.5) * 40;
      } else if (neighbors.length) {
        const base = neighbors[(hash(n.id) % neighbors.length)];
        x = base.x + (Math.random() - 0.5) * 120;
        y = base.y + (Math.random() - 0.5) * 120;
      } else {
        const a = (hash(n.id) % 360) * Math.PI / 180;
        const r = 150 + (n.degree || 0) * 7 + (hash(n.id + 'r') % 90);
        x = Math.cos(a) * r;
        y = Math.sin(a) * r;
      }
      state.layout.set(n.id, { id: n.id, x, y, vx: 0, vy: 0 });
    }
  }

  function clusterLayout() {
    const visible = [...state.visibleNodes].map(id => state.nodeById.get(id)).filter(Boolean);
    const hosts = visible.filter(n => n.kind === 'Host');
    const order = ['User', 'Artifact', 'Service', 'Container', 'Task', 'Process',
                   'Network', 'Binary', 'Script', 'File', 'Hash', 'Group', 'USB', 'Registry'];
    const groups = new Map();
    for (const n of visible) {
      if (n.kind === 'Host') continue;
      if (!groups.has(n.kind)) groups.set(n.kind, []);
      groups.get(n.kind).push(n);
    }
    const positions = new Map();
    const rings = [];
    hosts.forEach((h, i) => {
      const a = hosts.length === 1 ? 0 : (i / hosts.length) * Math.PI * 2;
      const r = hosts.length === 1 ? 0 : 90;
      positions.set(h.id, { id: h.id, x: Math.cos(a) * r, y: Math.sin(a) * r, vx: 0, vy: 0 });
    });
    let kindIndex = 0;
    for (const kind of order) {
      const list = (groups.get(kind) || []).sort((a, b) =>
        (b.risk - a.risk) || (b.degree - a.degree) || a.label.localeCompare(b.label));
      if (!list.length) continue;
      // Large groups get two concentric sub-rings, keeping nodes (and labels)
      // apart without letting the ring count explode.
      const perRing = Math.max(8, Math.min(22, Math.ceil(list.length / 2)));
      for (let offset = 0; offset < list.length; offset += perRing) {
        const chunk = list.slice(offset, offset + perRing);
        const radius = 170 + kindIndex * 52 + (offset ? 38 : 0);
        const phase = -Math.PI / 2 + (kindIndex % 2) * (Math.PI / perRing);
        chunk.forEach((n, i) => {
          const angle = phase + (i / chunk.length) * Math.PI * 2;
          positions.set(n.id, {
            id: n.id, x: Math.cos(angle) * radius, y: Math.sin(angle) * radius,
            vx: 0, vy: 0,
          });
        });
        rings.push({ kind, radius, count: chunk.length });
      }
      kindIndex++;
    }
    // Keep any node without a known kind reachable.
    for (const n of visible) {
      if (!positions.has(n.id)) {
        const a = (hash(n.id) % 360) * Math.PI / 180;
        positions.set(n.id, { id: n.id, x: Math.cos(a) * 620, y: Math.sin(a) * 620, vx: 0, vy: 0 });
      }
    }
    state.layout = positions;
    state.clusterRings = rings;
  }

  function hash(s) {
    let h = 2166136261;
    for (let i = 0; i < s.length; i++) { h ^= s.charCodeAt(i); h = Math.imul(h, 16777619); }
    return h >>> 0;
  }

  // =====================================================================
  // Canvas / simulation
  // =====================================================================
  function initCanvas() {
    resizeCanvas();
    new ResizeObserver(resizeCanvas).observe($('stage'));
    requestAnimationFrame(loop);
  }

  function resizeCanvas() {
    const stage = $('stage');
    const rect = stage.getBoundingClientRect();
    const dpr = Math.min(2, window.devicePixelRatio || 1);
    state.view.w = rect.width;
    state.view.h = rect.height;
    state.view.dpr = dpr;
    canvas.width = Math.max(1, Math.floor(rect.width * dpr));
    canvas.height = Math.max(1, Math.floor(rect.height * dpr));
    draw();
  }

  function reheat() {
    const s = state.sim;
    s.active = true;
    s.alpha = 1;
    s.ticks = 0;
    if (!s.raf) s.raf = requestAnimationFrame(loop);
  }

  function stepSimulation() {
    const s = state.sim;
    const arr = [...state.visibleNodes].map(id => state.layout.get(id)).filter(Boolean);
    const n = arr.length;
    if (!n) { s.active = false; return; }
    const alpha = s.alpha;
    const map = new Map(arr.map(p => [p.id, p]));
    const radii = new Map(arr.map(p => [p.id, nodeRadius(state.nodeById.get(p.id))]));

    for (let i = 0; i < n; i++) {
      const a = arr[i];
      a.vx += (-a.x) * 0.0018;
      a.vy += (-a.y) * 0.0018;
      for (let j = i + 1; j < n; j++) {
        const b = arr[j];
        let dx = a.x - b.x;
        let dy = a.y - b.y;
        let d2 = dx * dx + dy * dy;
        if (d2 < 1) { dx = 0.4; dy = 0.4; d2 = 1; }
        if (d2 > 170000) continue;
        const d = Math.sqrt(d2);
        const kindBoost = (a.id && state.nodeById.get(a.id)?.kind === 'Host') ? 1.5 : 1;
        const f = Math.min(8, 6000 / d2) * kindBoost;
        const fx = (dx / d) * f;
        const fy = (dy / d) * f;
        a.vx += fx; a.vy += fy;
        b.vx -= fx; b.vy -= fy;
        const ra = radii.get(a.id) || 10;
        const rb = radii.get(b.id) || 10;
        const minD = ra + rb + 16;
        if (d < minD) {
          const push = (minD - d) * 0.045;
          a.vx += (dx / d) * push * 3;
          a.vy += (dy / d) * push * 3;
          b.vx -= (dx / d) * push * 3;
          b.vy -= (dy / d) * push * 3;
        }
      }
    }

    for (const e of state.visibleEdges) {
      const a = map.get(e.source), b = map.get(e.target);
      if (!a || !b) continue;
      const dx = b.x - a.x, dy = b.y - a.y;
      const d = Math.sqrt(dx * dx + dy * dy) || 1;
      const desired = (a.id && state.nodeById.get(a.id)?.kind === 'Host') || (b.id && state.nodeById.get(b.id)?.kind === 'Host') ? 135 : 92;
      const f = (d - desired) * 0.0065;
      const fx = (dx / d) * f, fy = (dy / d) * f;
      a.vx += fx; a.vy += fy;
      b.vx -= fx; b.vy -= fy;
    }

    for (const p of arr) {
      p.vx = clamp(p.vx, -14, 14);
      p.vy = clamp(p.vy, -14, 14);
      p.x += p.vx * alpha;
      p.y += p.vy * alpha;
      p.vx *= 0.78;
      p.vy *= 0.78;
    }
    s.alpha *= n > 380 ? 0.971 : 0.986;
    s.ticks++;
    if (s.alpha < 0.028 || s.ticks > (n > 380 ? 340 : 900)) s.active = false;
  }

  function nodeRadius(n) {
    if (!n) return 10;
    const base = KIND_META[n.kind]?.radius || 10;
    return base + Math.min(7, (n.degree || 0) * 0.45) + Math.min(5, (n.risk || 0) * 0.035);
  }

  function loop() {
    state.sim.raf = 0;
    if (state.sim.active) {
      stepSimulation();
      draw();
      state.sim.raf = requestAnimationFrame(loop);
    } else {
      if (state.fitOnSettle) {
        state.fitOnSettle = false;
        fitGraph();
      }
      draw();
    }
  }

  function draw() {
    const { w, h, dpr } = state.view;
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    ctx.clearRect(0, 0, w, h);
    drawGrid(w, h);

    const { scale, tx, ty } = state.view;
    const inv = 1 / Math.max(0.001, scale);
    ctx.save();
    ctx.setTransform(dpr * scale, 0, 0, dpr * scale, dpr * (w / 2 + tx), dpr * (h / 2 + ty));

    const positions = currentPositions();
    const pathActive = state.path.active;
    const pathNodes = state.path.nodes;
    const pathEdges = state.path.edges;
    const drawEdges = state.viewMode === 'tree'
      ? state.treeEdges.map(item => item.edge).filter(Boolean)
      : state.visibleEdges;

    // Edges
    ctx.lineCap = 'round';
    for (const e of drawEdges) {
      const a = positions.get(e.source), b = positions.get(e.target);
      if (!a || !b) continue;
      const n1 = state.nodeById.get(e.source), n2 = state.nodeById.get(e.target);
      if (!n1 || !n2) continue;
      const dim = pathActive && !pathEdges.has(e.id);
      const risk = Number(e.risk || 0);
      const structural = ['HAS_FILE', 'HAS_GROUP', 'HAS_SERVICE', 'HAS_USER',
                          'HAS_ARTIFACT', 'OBSERVED', 'USN_EVENT'].includes(e.kind);
      const structuralEdge = structural && (n1.kind === 'Host' || n2.kind === 'Host') && risk < 25;
      if (structuralEdge && !state.showAllEdges && !pathEdges.has(e.id)
          && n1.id !== state.selectedId && n2.id !== state.selectedId
          && n1.id !== state.hoverId && n2.id !== state.hoverId) continue;
      const faint = structuralEdge;
      let color = 'rgba(170, 176, 160, 0.22)';
      if (faint) color = 'rgba(170, 176, 160, 0.10)';
      if (risk >= 25) color = 'rgba(216, 138, 80, 0.58)';
      else if (risk >= 12) color = 'rgba(205, 176, 105, 0.4)';
      if (pathEdges.has(e.id)) color = 'rgba(215, 166, 92, 0.95)';
      ctx.strokeStyle = color;
      ctx.globalAlpha = dim ? 0.06 : (faint ? 0.22 : 1);
      ctx.lineWidth = (pathEdges.has(e.id) ? 2.2 : (faint ? 0.65 : 0.9) + Math.min(1.4, (e.count || 1) * 0.03)) / Math.max(0.55, scale);
      const ra = nodeRadius(n1) + 2, rb = nodeRadius(n2) + 3;
      const dx = b.x - a.x, dy = b.y - a.y;
      const d = Math.sqrt(dx * dx + dy * dy) || 1;
      const x1 = a.x + (dx / d) * ra, y1 = a.y + (dy / d) * ra;
      const x2 = b.x - (dx / d) * rb, y2 = b.y - (dy / d) * rb;
      ctx.beginPath();
      ctx.moveTo(x1, y1);
      ctx.lineTo(x2, y2);
      ctx.stroke();
      // Arrow
      if (scale > 0.42) {
        const ang = Math.atan2(dy, dx);
        const size = 4.2 / Math.max(0.75, scale);
        ctx.fillStyle = color;
        ctx.beginPath();
        ctx.moveTo(x2, y2);
        ctx.lineTo(x2 - Math.cos(ang - 0.45) * size, y2 - Math.sin(ang - 0.45) * size);
        ctx.lineTo(x2 - Math.cos(ang + 0.45) * size, y2 - Math.sin(ang + 0.45) * size);
        ctx.closePath();
        ctx.fill();
      }
      // Edge label on selected / path
      if ((pathEdges.has(e.id) || state.selectedId === e.source || state.selectedId === e.target) && scale > 0.55) {
        drawEdgeLabel(e, (x1 + x2) / 2, (y1 + y2) / 2, dim);
      }
    }

    // Nodes
    ctx.globalAlpha = 1;
    // Labels are painted in signal order. A selected/finding node gets first
    // claim on screen space; lower-value labels yield instead of overlapping.
    state.labelBoxes = [];
    const nodesToDraw = [...state.visibleNodes]
      .map(id => state.nodeById.get(id)).filter(Boolean)
      .sort((a, b) => labelPriority(b) - labelPriority(a));
    for (const n of nodesToDraw) {
      const p = positions.get(n.id);
      if (!n || !p) continue;
      const dim = pathActive && !pathNodes.has(n.id);
      drawNode(n, p, dim);
    }

    ctx.restore();
  }

  function labelPriority(n) {
    if (n.id === state.selectedId) return 10000;
    if (n.id === state.hoverId) return 9000;
    if ((n.finding_ids || []).length) return 5000 + n.risk;
    if (n.kind === 'Host') return 4000 + n.risk;
    return (n.risk || 0) * 10 + (n.degree || 0);
  }

  function drawGrid(w, h) {
    const scale = state.view.scale;
    const step = 44 * scale;
    if (step < 12) return;
    const ox = ((state.view.tx + w / 2) % step + step) % step;
    const oy = ((state.view.ty + h / 2) % step + step) % step;
    ctx.save();
    ctx.strokeStyle = 'rgba(207, 198, 177, 0.045)';
    ctx.lineWidth = 1;
    for (let x = ox; x < w; x += step) {
      ctx.beginPath(); ctx.moveTo(x, 0); ctx.lineTo(x, h); ctx.stroke();
    }
    for (let y = oy; y < h; y += step) {
      ctx.beginPath(); ctx.moveTo(0, y); ctx.lineTo(w, y); ctx.stroke();
    }
    ctx.restore();
  }

  function drawNode(n, p, dim) {
    const meta = KIND_META[n.kind] || KIND_META.File;
    const inv = 1 / Math.max(0.001, state.view.scale);
    const r = nodeRadius(n);
    const selected = state.selectedId === n.id;
    const hovered = state.hoverId === n.id;
    const pathNode = state.path.nodes.has(n.id);
    const alpha = dim ? 0.11 : 1;
    ctx.globalAlpha = alpha;

    if (n.risk >= 35 || selected || pathNode) {
      const severity = n.risk >= 40 ? '#d5625b' : n.risk >= 25 ? '#d88a50' : '#d7a65c';
      const pulse = selected ? 1 + Math.sin(performance.now() / 260) * 0.06 : 1;
      ctx.save();
      ctx.shadowColor = severity;
      ctx.shadowBlur = selected ? 24 : 16;
      ctx.beginPath();
      ctx.arc(p.x, p.y, r * pulse, 0, Math.PI * 2);
      ctx.strokeStyle = severity;
      ctx.lineWidth = selected ? 2.2 : 1.2;
      ctx.globalAlpha = dim ? 0.05 : (selected ? 0.95 : 0.55);
      ctx.stroke();
      ctx.restore();
      ctx.globalAlpha = alpha;
    }

    // Outer disc
    const grad = ctx.createRadialGradient(p.x - r * 0.4, p.y - r * 0.45, 1, p.x, p.y, r);
    grad.addColorStop(0, 'rgba(25, 39, 60, 1)');
    grad.addColorStop(1, 'rgba(8, 14, 24, 1)');
    ctx.beginPath();
    ctx.arc(p.x, p.y, r, 0, Math.PI * 2);
    ctx.fillStyle = grad;
    ctx.fill();
    ctx.strokeStyle = hovered ? '#ffffff' : meta.color;
    ctx.lineWidth = selected ? 2.5 : 1.7;
    ctx.stroke();

    // Risk arc
    if (n.risk > 0) {
      const start = -Math.PI / 2;
      const end = start + Math.PI * 2 * (Math.min(100, n.risk) / 100);
      ctx.beginPath();
      ctx.arc(p.x, p.y, r + 4.5, start, end);
      ctx.strokeStyle = n.risk >= 40 ? '#d5625b' : n.risk >= 25 ? '#d88a50' : n.risk >= 12 ? '#d6a45f' : 'rgba(215,166,92,.55)';
      ctx.lineWidth = 2;
      ctx.stroke();
    }

    // Glyph
    ctx.beginPath();
    ctx.arc(p.x, p.y, r * 0.58, 0, Math.PI * 2);
    ctx.fillStyle = 'rgba(255,255,255,0.045)';
    ctx.fill();
    ctx.fillStyle = meta.color;
    const glyphPx = Math.min(12 * inv * state.textScale, Math.max(9, r * 0.8));
    ctx.font = `800 ${glyphPx}px "Segoe UI", sans-serif`;
    ctx.textAlign = 'center';
    ctx.textBaseline = 'middle';
    ctx.fillText(meta.glyph, p.x, p.y + 0.5);

    // Labels are kept at a constant screen size. At low zoom show only the
    // high-signal labels; zooming in reveals the rest without turning the
    // overview into a wall of overlapping text.
    const showLabel = state.viewMode === 'tree' || selected || hovered
      || n.kind === 'Host'
      || (n.kind === 'User' && state.view.scale > 0.75)
      || (n.kind === 'Container' && state.view.scale > 1.0)
      || (n.kind === 'Process' && state.keyProcessIds.has(n.id) && state.view.scale > 1.0)
      || state.keyFindingIds.has(n.id)
      || state.view.scale > 1.15;
    if (showLabel) {
      const max = selected ? 42 : 29;
      const shortLabel = (n.kind === 'User' || n.kind === 'Group') && n.label.includes('\\')
        ? n.label.split('\\').pop()
        : (n.label || '');
      const displayLabel = selected || hovered ? (n.label || shortLabel) : shortLabel;
      const text = short(displayLabel, max);
      const fontPx = (selected ? 13.5 : 12.2) * inv * state.textScale;
      ctx.font = `${selected ? 650 : 550} ${fontPx}px "Segoe UI", sans-serif`;
      ctx.textAlign = 'center';
      ctx.textBaseline = 'top';
      const labelY = p.y + r + 7 * inv;
      const labelW = ctx.measureText(text).width;
      const labelH = (selected || hovered ? 33 : 16) * inv;
      const pad = 4 * inv;
      const box = { left: p.x - labelW / 2 - pad, right: p.x + labelW / 2 + pad,
        top: labelY - pad, bottom: labelY + labelH + pad };
      const force = selected || hovered;
      const collides = state.labelBoxes.some(b =>
        box.left < b.right && box.right > b.left && box.top < b.bottom && box.bottom > b.top);
      if (collides && !force) { ctx.globalAlpha = 1; return; }
      state.labelBoxes.push(box);
      ctx.lineWidth = 3.4 * inv;
      ctx.strokeStyle = 'rgba(7, 11, 20, 0.94)';
      ctx.strokeText(text, p.x, labelY);
      ctx.fillStyle = selected ? '#ffffff' : dim ? 'rgba(220,232,248,.2)' : 'rgba(224, 235, 250, 0.9)';
      ctx.fillText(text, p.x, labelY);
      if (selected || hovered) {
        const sub = n.kind === 'Host' ? 'HOST' : (meta.ru || '').toUpperCase();
        ctx.font = `600 ${9.2 * inv * state.textScale}px "Cascadia Code", Consolas, monospace`;
        ctx.fillStyle = 'rgba(150, 168, 195, 0.78)';
        ctx.fillText(sub, p.x, p.y + r + 24 * inv);
      }
    }
    ctx.globalAlpha = 1;
  }

  function drawEdgeLabel(e, x, y, dim) {
    const text = e.label || e.kind;
    const inv = 1 / Math.max(0.001, state.view.scale);
    ctx.save();
    ctx.font = `500 ${9.5 * inv * state.textScale}px "Segoe UI", sans-serif`;
    const w = ctx.measureText(text).width + 10 * inv;
    const h = 16 * inv;
    ctx.globalAlpha = dim ? 0.1 : 1;
    ctx.fillStyle = 'rgba(8, 14, 25, .88)';
    ctx.strokeStyle = 'rgba(215, 166, 92, .18)';
    ctx.lineWidth = inv;
    roundRect(x - w / 2, y - h / 2, w, h, 5 * inv);
    ctx.fill(); ctx.stroke();
    ctx.fillStyle = 'rgba(185, 214, 232, .9)';
    ctx.textAlign = 'center';
    ctx.textBaseline = 'middle';
    ctx.fillText(text, x, y + 0.5);
    ctx.restore();
  }

  function roundRect(x, y, w, h, r) {
    ctx.beginPath();
    ctx.moveTo(x + r, y);
    ctx.arcTo(x + w, y, x + w, y + h, r);
    ctx.arcTo(x + w, y + h, x, y + h, r);
    ctx.arcTo(x, y + h, x, y, r);
    ctx.arcTo(x, y, x + w, y, r);
    ctx.closePath();
  }

  // =====================================================================
  // Coordinates / interactions
  // =====================================================================
  function currentPositions() {
    return state.viewMode === 'tree' && state.treeLayout.size ? state.treeLayout : state.layout;
  }

  function screenToWorld(sx, sy) {
    const { w, h, scale, tx, ty } = state.view;
    return { x: (sx - w / 2 - tx) / scale, y: (sy - h / 2 - ty) / scale };
  }

  function hitNode(sx, sy) {
    const p = screenToWorld(sx, sy);
    let best = null;
    const positions = currentPositions();
    for (const id of state.visibleNodes) {
      const n = state.nodeById.get(id);
      const pos = positions.get(id);
      if (!n || !pos) continue;
      const r = nodeRadius(n) + 5;
      const dx = p.x - pos.x, dy = p.y - pos.y;
      if (dx * dx + dy * dy <= r * r) {
        best = n;
      }
    }
    return best;
  }

  function fitGraph() {
    const positions = currentPositions();
    const pos = [...state.visibleNodes].map(id => positions.get(id)).filter(Boolean);
    if (state.viewMode === 'tree') {
      for (const item of state.treeLayout.values()) pos.push(item);
    }
    if (!pos.length) return;
    let minX = Infinity, minY = Infinity, maxX = -Infinity, maxY = -Infinity;
    for (const p of pos) {
      const n = state.nodeById.get(p.id);
      const r = nodeRadius(n) + 22;
      minX = Math.min(minX, p.x - r); maxX = Math.max(maxX, p.x + r);
      minY = Math.min(minY, p.y - r); maxY = Math.max(maxY, p.y + r);
    }
    const bw = Math.max(80, maxX - minX), bh = Math.max(80, maxY - minY);
    const scale = clamp(Math.min((state.view.w - 130) / bw, (state.view.h - 150) / bh), 0.22, 1.6);
    state.view.scale = scale;
    state.view.tx = -((minX + maxX) / 2) * scale;
    state.view.ty = -((minY + maxY) / 2) * scale;
    $('zoomLabel').textContent = Math.round(scale * 100) + '%';
    draw();
  }

  function centerOn(id) {
    const p = currentPositions().get(id);
    if (!p) return;
    state.view.tx = -p.x * state.view.scale;
    state.view.ty = -p.y * state.view.scale;
    draw();
  }

  function zoomAt(factor, sx, sy) {
    state.fitOnSettle = false;
    const old = state.view.scale;
    const next = clamp(old * factor, 0.15, 3.2);
    if (next === old) return;
    const { w, h, tx, ty } = state.view;
    const wx = (sx - w / 2 - tx) / old;
    const wy = (sy - h / 2 - ty) / old;
    state.view.scale = next;
    state.view.tx = sx - w / 2 - wx * next;
    state.view.ty = sy - h / 2 - wy * next;
    $('zoomLabel').textContent = Math.round(next * 100) + '%';
    draw();
  }

  canvas.addEventListener('pointerdown', (e) => {
    const rect = canvas.getBoundingClientRect();
    const sx = e.clientX - rect.left, sy = e.clientY - rect.top;
    const n = hitNode(sx, sy);
    canvas.setPointerCapture(e.pointerId);
    state.pointerDown = { sx, sy, moved: false };
    if (n) {
      if (state.viewMode !== 'tree') {
        state.dragging = { id: n.id, ox: e.clientX, oy: e.clientY, moved: false };
      }
      state.selectedId = n.id;
      selectNode(n.id, false);
      if (state.viewMode === 'graph' && state.layoutMode === 'force') reheat();
    } else {
      state.panning = { sx: e.clientX, sy: e.clientY, tx: state.view.tx, ty: state.view.ty };
      canvas.classList.add('dragging');
    }
    hideTooltip();
  });

  canvas.addEventListener('pointermove', (e) => {
    const rect = canvas.getBoundingClientRect();
    const sx = e.clientX - rect.left, sy = e.clientY - rect.top;
    if (state.dragging) {
      const p = state.layout.get(state.dragging.id);
      if (p) {
        const dx = (e.clientX - state.dragging.ox) / state.view.scale;
        const dy = (e.clientY - state.dragging.oy) / state.view.scale;
        if (Math.abs(e.clientX - state.dragging.ox) + Math.abs(e.clientY - state.dragging.oy) > 2) state.dragging.moved = true;
        p.x += dx; p.y += dy; p.vx = 0; p.vy = 0;
        state.dragging.ox = e.clientX;
        state.dragging.oy = e.clientY;
        draw();
      }
      return;
    }
    if (state.panning) {
      state.view.tx = state.panning.tx + (e.clientX - state.panning.sx);
      state.view.ty = state.panning.ty + (e.clientY - state.panning.sy);
      draw();
      return;
    }
    const n = hitNode(sx, sy);
    if (n) {
      state.hoverId = n.id;
      canvas.style.cursor = 'pointer';
      showTooltip(n, e.clientX, e.clientY);
    } else {
      state.hoverId = null;
      canvas.style.cursor = '';
      hideTooltip();
    }
  });

  function endPointer(e) {
    if (state.dragging) {
      const moved = state.dragging.moved;
      state.dragging = null;
      if (!moved) selectNode(state.selectedId, true);
      if (state.viewMode === 'graph' && state.layoutMode === 'force') reheat();
    }
    if (state.panning) {
      state.panning = null;
      canvas.classList.remove('dragging');
    }
    state.pointerDown = null;
  }
  canvas.addEventListener('pointerup', endPointer);
  canvas.addEventListener('pointercancel', endPointer);
  canvas.addEventListener('pointerleave', () => { hideTooltip(); state.hoverId = null; draw(); });
  canvas.addEventListener('dblclick', (e) => {
    const rect = canvas.getBoundingClientRect();
    const n = hitNode(e.clientX - rect.left, e.clientY - rect.top);
    if (n) {
      state.focusId = n.id;
      state.focusDepth = 1;
      state.fullGraph = false;
      applyFilters({ reheat: true, fit: true });
      toast(`Фокус: ${short(n.label, 42)}`);
    }
  });
  canvas.addEventListener('wheel', (e) => {
    e.preventDefault();
    const rect = canvas.getBoundingClientRect();
    zoomAt(e.deltaY < 0 ? 1.14 : 0.88, e.clientX - rect.left, e.clientY - rect.top);
  }, { passive: false });

  function showTooltip(n, x, y) {
    const tip = $('tooltip');
    const meta = KIND_META[n.kind] || KIND_META.File;
    const path = n.props?.path || n.props?.value || '';
    tip.innerHTML = `<b>${esc(n.label)}</b><span style="color:${meta.color}">${esc(meta.ru)}</span>
      ${path ? `<div class="mono" style="font-size:9px;color:#8496ad;margin-top:3px">${esc(short(path, 145))}</div>` : ''}
      <div class="tip-meta">риск ${n.risk || 0} · связей ${n.degree || 0}${n.host ? ' · ' + esc(n.host) : ''}</div>`;
    tip.hidden = false;
    const tw = tip.offsetWidth, th = tip.offsetHeight;
    let left = x + 16, top = y + 16;
    if (left + tw > window.innerWidth - 10) left = x - tw - 12;
    if (top + th > window.innerHeight - 10) top = y - th - 12;
    tip.style.left = left + 'px';
    tip.style.top = top + 'px';
  }
  function hideTooltip() { $('tooltip').hidden = true; }

  // =====================================================================
  // Drawers / details
  // =====================================================================
  function selectNode(id, open = true) {
    state.selectedId = id;
    if (open) renderNodeDrawer(id);
    draw();
  }

  function openDrawer() {
    $('drawer').classList.add('open');
    $('drawer').setAttribute('aria-hidden', 'false');
    updateNavButtons();
  }
  function closeDrawer() {
    $('drawer').classList.remove('open');
    $('drawer').setAttribute('aria-hidden', 'true');
    state.selectedId = null;
    draw();
  }

  // ---------------------------------------------------------------------
  // Drill-down history
  // ---------------------------------------------------------------------
  function navSnapshot() {
    const wb = state.workbench;
    const f = fileState;
    return {
      tab: state.tab,
      viewMode: state.viewMode,
      selectedId: state.selectedId,
      drawerOpen: $('drawer').classList.contains('open'),
      drawerHTML: $('drawerContent').innerHTML,
      drawerScroll: $('drawerContent').scrollTop,
      workbenchOpen: !$('workbenchModal').hidden,
      workbenchTitle: $('wbTitle').textContent,
      workbenchMeta: $('wbMeta').textContent,
      workbench: {
        rows: wb.rows.slice(), columns: wb.columns.slice(),
        source: wb.source, artifact: wb.artifact, query: wb.query,
        sort: wb.sort, flagged: wb.flagged, limit: wb.limit,
        filters: { ...(wb.filters || {}) }, widths: { ...(wb.widths || {}) },
        selected: wb.selected || '',
      },
      fileOpen: !$('fileModal').hidden,
      file: {
        path: f.path, mode: f.mode, offset: f.offset, size: f.size,
        text: f.text, hex: f.hex, lineOffset: f.lineOffset,
        truncated: f.truncated, query: f.query, data: f.data,
      },
      artifactType: state.artifactType,
      artifactHost: state.artifactHost,
      artifactAction: state.artifactAction,
      artifactSource: state.artifactSource,
      artifactQuery: state.artifactQuery,
      recordLimit: state.recordLimit,
      nodeFilter: state.nodeFilter,
    };
  }

  function pushNav() {
    if (state.restoringNav) return;
    state.navStack.push(navSnapshot());
    if (state.navStack.length > 30) state.navStack.shift();
    updateNavButtons();
  }

  function updateNavButtons() {
    const visible = state.navStack.length > 0;
    const top = $('navBack');
    if (top) top.hidden = !visible;
    document.querySelectorAll('[data-nav-back]').forEach(b => { b.hidden = !visible; });
  }

  function backNav() {
    if (!state.navStack.length) return;
    const snap = state.navStack.pop();
    restoreNav(snap);
  }

  function restoreNav(snap) {
    if (!snap) return;
    state.restoringNav = true;
    state.viewMode = snap.viewMode;
    document.querySelectorAll('#viewSwitch button').forEach(b =>
      b.classList.toggle('active', b.dataset.view === snap.viewMode));
    const stage = $('stage');
    stage.classList.toggle('tree-mode', snap.viewMode === 'tree');
    stage.classList.toggle('text-mode', snap.viewMode === 'text');
    state.artifactType = snap.artifactType || '';
    state.artifactHost = snap.artifactHost || '';
    state.artifactAction = snap.artifactAction || '';
    state.artifactSource = snap.artifactSource || '';
    state.artifactQuery = snap.artifactQuery || '';
    state.recordLimit = snap.recordLimit || 160;
    state.nodeFilter = snap.nodeFilter || '';
    switchTab(snap.tab, { silent: true });
    if (snap.drawerOpen) {
      $('drawerContent').innerHTML = snap.drawerHTML;
      openDrawer();
      state.selectedId = snap.selectedId || null;
      requestAnimationFrame(() => { $('drawerContent').scrollTop = snap.drawerScroll || 0; });
    } else {
      closeDrawer();
    }
    Object.assign(state.workbench, snap.workbench);
    $('workbenchModal').hidden = !snap.workbenchOpen;
    if (snap.workbenchOpen) {
      $('wbTitle').textContent = snap.workbenchTitle || $('wbTitle').textContent;
      $('wbMeta').textContent = snap.workbenchMeta || $('wbMeta').textContent;
      renderWorkbench();
    }
    Object.assign(fileState, snap.file);
    $('fileModal').hidden = !snap.fileOpen;
    if (snap.fileOpen) {
      updateFileChrome();
      renderFileLines();
    }
    state.restoringNav = false;
    updateNavButtons();
    draw();
  }

  function nodeChip(n) {
    const meta = KIND_META[n.kind] || KIND_META.File;
    return `<span class="entity-chip" data-node="${n.id}"><i style="background:${meta.color}"></i><span>${esc(n.label)}</span></span>`;
  }

  function nodeFindings(n) {
    return state.findingsByNode.get(n.id) || [];
  }

  function renderNodeDrawer(id, opts = {}) {
    const n = state.nodeById.get(id);
    if (!n) return;
    if (opts.push !== false) pushNav();
    const meta = KIND_META[n.kind] || KIND_META.File;
    const findings = nodeFindings(n);
    const props = n.props || {};
    const path = props.path || '';
    const connections = (state.adjacency.get(id) || []).slice().sort((a, b) => {
      const r = (b.edge.risk || 0) - (a.edge.risk || 0);
      return r || (b.edge.count || 0) - (a.edge.count || 0);
    });
    const evidence = collectEvidence(id, 45);
    const isScript = n.kind === 'Script' && props.text;
    const hostLike = n.kind === 'Host';
    const recordCount = (state.recordsByNode.get(id) || []).length;
    const propEntries = Object.entries(props).filter(([k, v]) =>
      k !== 'text' && v !== null && v !== '' && !(Array.isArray(v) && !v.length)
    );
    const typeRows = [
      ['Тип', meta.ru],
      ['Хост', n.host || '—'],
      ['Впервые', fmtTime(n.first_seen)],
      ['Последний раз', fmtTime(n.last_seen)],
      ['Связей', fmtNum(n.degree)],
      ['Событий', fmtNum(n.count)],
    ];
    const html = `<div class="detail-top">
      <div><div class="detail-kind"><i class="dot" style="background:${meta.color}"></i>${esc(meta.ru)}</div></div>
      <button class="nav-back" data-nav-back hidden>← Назад</button><button class="drawer-close" data-close-drawer="1">×</button>
    </div>
    <h2 class="detail-title">${esc(n.label)}</h2>
    ${path ? `<div class="detail-sub mono">${esc(path)}</div>` : (props.value ? `<div class="detail-sub mono">${esc(props.value)}</div>` : '')}
    <div class="risk-line"><div class="risk-bar"><i style="width:${clamp(n.risk, 0, 100)}%"></i></div><span class="risk-num">${n.risk || 0}/100</span></div>
    <div class="detail-actions">
      <button class="detail-action" data-action="focus" data-id="${n.id}">Фокус</button>
      <button class="detail-action" data-action="path-from" data-id="${n.id}">Путь от</button>
      <button class="detail-action" data-action="path-to" data-id="${n.id}">Путь до</button>
      ${recordCount ? `<button class="detail-action" data-action="node-records" data-id="${n.id}">Записи артефактов · ${recordCount}</button>` : ''}
      <button class="detail-action" data-action="copy" data-copy="${esc(path || props.value || n.label)}">Копировать путь</button>
    </div>
    ${findings.length ? `<div class="detail-section"><div class="detail-section-title">НАХОДКИ <span>${findings.length}</span></div><div class="conn-list">${findings.map(f => {
      const sev = SEV[f.severity] || SEV.info;
      return `<div class="conn-row" data-finding="${f.id}"><span class="conn-risk" style="background:${sev.color}"></span><span class="conn-name">${esc(f.title)}</span><span class="conn-edge" style="color:${sev.color}">${sev.ru}</span></div>`;
    }).join('')}</div></div>` : ''}
    <div class="detail-section"><div class="detail-section-title">СВОЙСТВА</div>
      <div class="detail-grid">${typeRows.map(([k, v]) => `<div class="detail-cell"><span>${k}</span><b>${esc(v)}</b></div>`).join('')}</div>
    </div>
    ${path ? `<div class="detail-section"><div class="detail-section-title">ПУТЬ</div><div class="detail-path">${esc(path)}</div></div>` : ''}
    ${propEntries.length ? `<div class="detail-section"><div class="detail-section-title">ВСЕ СВОЙСТВА <span>${propEntries.length}</span></div><div class="attr-list">${propEntries.map(([k, v]) =>
      `<div class="attr-row"><span>${esc(PROP_RU[k] || k.replace(/_/g, ' '))}</span><b>${esc(formatValue(v))}</b></div>`
    ).join('')}</div></div>` : ''}
    ${isScript ? `<div class="detail-section"><div class="detail-section-title">СОДЕРЖИМОЕ <button class="copy-btn" data-action="copy" data-copy="${esc(props.text)}">copy</button></div><div class="script-box">${esc(props.text)}</div></div>` : ''}
    ${hostLike ? `<div class="detail-section"><div class="detail-section-title">СВОДКА ХОСТА</div><div class="detail-grid">${hostSummary(n)}</div></div>` : ''}
    <div class="detail-section"><div class="detail-section-title">СВЯЗИ <span>${connections.length}</span></div>
      <div class="conn-list">${connections.slice(0, 40).map(c => {
        const other = state.nodeById.get(c.other);
        if (!other) return '';
        const om = KIND_META[other.kind] || KIND_META.File;
        return `<div class="conn-row" data-node="${other.id}"><span class="conn-dir">${c.dir === 'out' ? '→' : '←'}</span><i class="conn-risk" style="background:${om.color}"></i><span class="conn-name">${esc(other.label)}</span><span class="conn-edge">${esc(c.edge.label || c.edge.kind)}</span></div>`;
      }).join('') || '<div class="drawer-empty">Связей нет.</div>'}
      ${connections.length > 40 ? `<div class="detail-sub">… ещё ${connections.length - 40}</div>` : ''}
      </div>
    </div>
    ${evidence.length ? `<div class="detail-section"><div class="detail-section-title">ДОКАЗАТЕЛЬСТВА <span>${evidence.length}</span></div>${evidence.map(ev => evidenceHtml(ev)).join('')}</div>` : ''}`;
    $('drawerContent').innerHTML = html;
    openDrawer();
  }

  function hostSummary(hostNode) {
    const ids = new Set([hostNode.id]);
    for (const { other, dir } of state.adjacency.get(hostNode.id) || []) if (dir === 'out') ids.add(other);
    const counts = { User: 0, Binary: 0, Service: 0, Task: 0, USB: 0, Network: 0 };
    for (const id of ids) {
      const n = state.nodeById.get(id);
      if (n && counts[n.kind] !== undefined) counts[n.kind]++;
    }
    return Object.entries(counts).map(([k, v]) => `<div class="detail-cell"><span>${KIND_META[k]?.ru || k}</span><b>${v}</b></div>`).join('');
  }

  function collectEvidence(id, limit) {
    const seen = new Set();
    const out = [];
    for (const { edge } of state.adjacency.get(id) || []) {
      for (const ev of edge.evidence || []) {
        const k = `${ev.artifact}|${ev.timestamp}|${ev.event_id}|${ev.source}|${ev.details}`;
        if (seen.has(k)) continue;
        seen.add(k);
        out.push(ev);
      }
    }
    out.sort((a, b) => String(b.timestamp || '').localeCompare(String(a.timestamp || '')));
    return out.slice(0, limit);
  }

  function formatValue(v) {
    if (v === null || v === undefined) return '—';
    if (typeof v === 'boolean') return v ? 'да' : 'нет';
    if (Array.isArray(v)) return v.length ? v.map(formatValue).join(', ') : '—';
    if (typeof v === 'object') return JSON.stringify(v, null, 1);
    return String(v);
  }

  function evidenceHtml(ev) {
    const clickable = !!ev.record_id && state.recordById.has(ev.record_id);
    return `<div class="evidence-item ${clickable ? 'clickable' : ''}"${clickable ? ` data-record="${ev.record_id}"` : ''}>
      <div class="evidence-head"><b>${esc(ev.artifact || 'artifact')}</b><span>${fmtTime(ev.timestamp)}</span></div>
      ${ev.details ? `<div class="evidence-detail">${esc(ev.details)}</div>` : ''}
      <div class="evidence-source">${ev.event_id ? 'EventID ' + esc(ev.event_id) + ' · ' : ''}${esc(ev.source || '')}${clickable ? ' · открыть запись →' : ''}</div>
    </div>`;
  }

  function renderRecordDrawer(id, opts = {}) {
    const r = state.recordById.get(id);
    if (!r) return;
    if (opts.push !== false) pushNav();
    const sev = SEV[r.severity] || SEV.info;
    const color = artifactColor(r.artifact);
    const nodes = (r.node_ids || []).map(nid => state.nodeById.get(nid)).filter(Boolean);
    const fields = [
      ['Артефакт', r.artifact],
      ['Событие', ACTION_RU[r.action] || r.action],
      ['Время', fmtTime(r.timestamp)],
      ['Хост', r.host],
      ['Пользователь', r.user],
      ['EventID', r.event_id],
      ['Канал', r.channel],
      ['Процесс', r.process],
      ['Родитель', r.parent],
      ['Цель', r.path2],
      ['Исходный путь', r.attrs?.raw_path],
      ['Исходная цель', r.attrs?.raw_path2],
      ['Удалённый объект', r.remote],
      ['Порт', r.port],
      ['Имя', r.name],
      ['Целевой пользователь', r.target_user],
      ['Группа', r.group],
      ['SID', r.sid],
    ].filter(([, v]) => v);
    const attrs = Object.entries(r.attrs || {}).filter(([k, v]) =>
      !['raw_path', 'raw_path2'].includes(k) && v !== null && v !== '' && !(Array.isArray(v) && !v.length)
    );
    const ids = new Set(r.node_ids || []);
    const seenEdges = new Set();
    const edgeRows = [];
    for (const nid of ids) {
      for (const { edge } of state.adjacency.get(nid) || []) {
        if (!ids.has(edge.source) || !ids.has(edge.target) || seenEdges.has(edge.id)) continue;
        seenEdges.add(edge.id);
        const source = state.nodeById.get(edge.source);
        const target = state.nodeById.get(edge.target);
        if (!source || !target) continue;
        edgeRows.push({ edge, source, target });
      }
    }
    const html = `<div class="detail-top">
      <div class="record-artifact"><i style="background:${color}"></i>${esc(r.artifact)} · ${esc(ACTION_RU[r.action] || r.action)}</div>
      <button class="nav-back" data-nav-back hidden>← Назад</button><button class="drawer-close" data-close-drawer="1">×</button>
    </div>
    <div class="record-headline">
      <h2 class="detail-title" style="margin-bottom:0">${esc(r.title || ACTION_RU[r.action] || 'Запись')}</h2>
      ${r.severity !== 'info' ? `<span class="record-severity" style="color:${sev.color}">${sev.ru}</span>` : ''}
    </div>
    <div class="detail-sub mono">${fmtTime(r.timestamp)}${r.host ? ' · ' + esc(r.host) : ''}${r.event_id ? ' · EventID ' + esc(r.event_id) : ''}</div>
    <div class="detail-actions">
      <button class="detail-action" data-action="record-graph" data-id="${r.id}">Показать на графе</button>
      <button class="detail-action" data-action="record-source" data-id="${r.id}">Нормализованная таблица</button>
      <button class="detail-action" data-action="record-csv" data-id="${r.id}">CSV для Timeline Explorer</button>
      <button class="detail-action" data-action="source-file" data-source="${esc(r.source)}">Открыть файл</button>
      <button class="detail-action" data-action="copy-record" data-id="${r.id}">Копировать JSON</button>
    </div>
    <div class="detail-section"><div class="detail-section-title">ПОЛЯ</div>
      <div class="record-fields">${fields.map(([k, v]) => `<div class="record-field"><span>${esc(k)}</span><b>${esc(v)}</b></div>`).join('')}</div>
    </div>
    ${r.path ? `<div class="detail-section"><div class="detail-section-title">ПУТЬ</div><div class="detail-path">${esc(r.path)}</div></div>` : ''}
    ${r.cmdline ? `<div class="detail-section"><div class="detail-section-title">КОМАНДНАЯ СТРОКА</div><div class="script-box">${esc(r.cmdline)}</div></div>` : ''}
    ${r.evidence && r.evidence !== r.summary ? `<div class="detail-section"><div class="detail-section-title">ОПИСАНИЕ</div><div class="script-box">${esc(r.evidence)}</div></div>` : ''}
    ${attrs.length ? `<div class="detail-section"><div class="detail-section-title">ВСЕ АТРИБУТЫ <span>${attrs.length}</span></div>
      <div class="attr-list">${attrs.map(([k, v]) => `<div class="attr-row"><span>${esc(k)}</span><b>${esc(formatValue(v))}</b></div>`).join('')}</div>
    </div>` : ''}
    <div class="detail-section"><div class="detail-section-title">ИСТОЧНИК</div>
      <div class="record-source">${esc(r.source || '—')}</div>
    </div>
    <div class="detail-section"><div class="detail-section-title">СВЯЗАННЫЕ ОБЪЕКТЫ <span>${nodes.length}</span></div>
      ${nodes.map(nodeChip).join('') || '<div class="detail-sub">Запись не привязана к объектам графа.</div>'}
    </div>
    ${edgeRows.length ? `<div class="detail-section"><div class="detail-section-title">СВЯЗИ МЕЖДУ ОБЪЕКТАМИ <span>${edgeRows.length}</span></div>
      <div class="conn-list">${edgeRows.map(({edge, source, target}) => `<div class="conn-row" data-node="${target.id}">
        <span class="conn-dir">→</span>
        <i class="conn-risk" style="background:${KIND_META[target.kind]?.color || '#fff'}"></i>
        <span class="conn-name">${esc(source.label)} → ${esc(target.label)}</span>
        <span class="conn-edge">${esc(edge.label || edge.kind)}</span>
      </div>`).join('')}</div>
    </div>` : ''}`;
    $('drawerContent').innerHTML = html;
    openDrawer();
  }

  function renderFindingDrawer(id) {
    const f = state.findingById.get(id);
    if (!f) return;
    pushNav();
    const sev = SEV[f.severity] || SEV.info;
    const nodes = (f.node_ids || []).map(nid => state.nodeById.get(nid)).filter(Boolean);
    const html = `<div class="detail-top">
      <div class="detail-kind"><i class="dot" style="background:${sev.color}"></i>НАХОДКА · ${sev.ru}</div>
      <button class="nav-back" data-nav-back hidden>← Назад</button><button class="drawer-close" data-close-drawer="1">×</button>
    </div>
    <div class="finding-detail">
      <h2 class="detail-title">${esc(f.title)}</h2>
      <div class="detail-sub mono">${esc(f.rule_id)} · обнаружено ${f.count || 1}× · ${fmtTime(f.first_seen)} → ${fmtTime(f.last_seen)}</div>
      <div class="detail-section"><p>${esc(f.description)}</p></div>
      ${f.recommendation ? `<div class="detail-section"><div class="detail-section-title">РЕКОМЕНДАЦИЯ</div><div class="recommend">${esc(f.recommendation)}</div></div>` : ''}
      ${(f.mitre || []).length ? `<div class="detail-section"><div class="detail-section-title">MITRE ATT&CK</div><div class="mitre-list">${f.mitre.map(m => `<span class="mitre-chip">${esc(m)}</span>`).join('')}</div></div>` : ''}
      ${(f.methods || []).length ? `<div class="detail-section"><div class="detail-section-title">МЕТОДЫ АНАЛИЗА</div><div class="mitre-list">${f.methods.map(m => `<span class="mitre-chip method-chip">${esc(m)}</span>`).join('')}</div></div>` : ''}
      <div class="detail-section"><div class="detail-section-title">СВЯЗАННЫЕ ОБЪЕКТЫ <span>${nodes.length}</span></div>${nodes.map(nodeChip).join('') || '<div class="detail-sub">—</div>'}</div>
      <div class="detail-section"><div class="detail-actions"><button class="detail-action" data-action="finding-focus" data-id="${f.id}">Показать все объекты</button></div></div>
      <div class="detail-section"><div class="detail-section-title">ДОКАЗАТЕЛЬСТВА <span>${(f.evidence || []).length}</span></div>${(f.evidence || []).map(evidenceHtml).join('') || '<div class="detail-sub">—</div>'}</div>
    </div>`;
    $('drawerContent').innerHTML = html;
    openDrawer();
  }

  function escapeRegExp(value) {
    return value.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  }

  function highlightLine(line, query) {
    const safe = esc(line);
    if (!query) return safe;
    try {
      return safe.replace(new RegExp(escapeRegExp(esc(query)), 'gi'), (m) => `<mark>${m}</mark>`);
    } catch (e) {
      return safe;
    }
  }

  function renderFileLines() {
    const viewer = $('fileViewer');
    if (fileState.mode === 'hex') {
      viewer.innerHTML = `<div class="file-hex">${esc(fileState.hex || 'Нет данных')}</div>`;
      $('fileHits').textContent = '';
      return;
    }
    const lines = fileState.text.split('\n');
    let hits = 0;
    const q = fileState.query.trim();
    const html = lines.map((line, i) => {
      if (q && line.toLowerCase().includes(q.toLowerCase())) hits++;
      return `<div class="file-code-line"><span class="ln">${fileState.lineOffset + i + 1}</span><code>${highlightLine(line, q)}</code></div>`;
    }).join('');
    viewer.innerHTML = html || `<div class="drawer-empty">Файл пуст.</div>`;
    $('fileHits').textContent = q ? `${hits} совпад.` : '';
  }

  function updateFileChrome() {
    $('fileTitle').textContent = basename(fileState.path) || 'Файл';
    $('fileMeta').textContent = `${fileState.path} · ${fmtBytes(fileState.size)}${fileState.data?.sha256 ? ' · SHA256 ' + fileState.data.sha256 : ''}`;
    $('fileTextMode').classList.toggle('active', fileState.mode === 'text');
    $('fileHexMode').classList.toggle('active', fileState.mode === 'hex');
    $('fileBanner').hidden = !fileState.data?.truncated && !fileState.data?.binary;
    $('fileBanner').textContent = fileState.data?.binary
      ? 'Бинарный файл: показан hex-дамп. Для текстового просмотра выберите другой артефакт.'
      : (fileState.data?.truncated ? 'Показан фрагмент файла. Используйте «Загрузить ещё», чтобы продолжить.' : '');
    $('fileMore').hidden = !fileState.data?.truncated;
    $('fileStatus').textContent = fileState.size
      ? `${fmtBytes(fileState.size)} · смещение ${fmtNum(fileState.offset)} · строк ${fmtNum(fileState.lineOffset + (fileState.mode === 'text' ? fileState.text.split('\n').length : 0))}`
      : '—';
  }

  async function openSourceFile(path) {
    if (!path) return;
    pushNav();
    fileState.path = path;
    fileState.mode = 'text';
    fileState.offset = 0;
    fileState.text = '';
    fileState.hex = '';
    fileState.lineOffset = 0;
    fileState.query = '';
    $('fileSearch').value = '';
    $('fileModal').hidden = false;
    updateNavButtons();
    $('fileViewer').innerHTML = `<div class="drawer-empty">Читаем файл…</div>`;
    if (window.__CASE_DATA__) {
      $('fileTitle').textContent = basename(path);
      $('fileMeta').textContent = path;
      $('fileBanner').hidden = false;
      $('fileBanner').textContent = 'Просмотр исходных файлов доступен при запуске через «triagehound serve». В автономном отчёте файлы не встроены.';
      $('fileViewer').innerHTML = '';
      return;
    }
    await loadSource(path, 0, false);
  }

  async function loadSource(path, offset, append, mode = fileState.mode) {
    const url = `/api/source?path=${encodeURIComponent(path)}&offset=${offset}&limit=200000&mode=${mode}`;
    try {
      const res = await fetch(url, { cache: 'no-store' });
      const data = await res.json();
      if (!data.ok) throw new Error(data.error || 'не удалось прочитать файл');
      fileState.data = data;
      fileState.size = data.size;
      fileState.mode = data.mode;
      fileState.offset = data.offset + Math.max(0, Math.min(data.limit, data.size - data.offset));
      fileState.truncated = data.truncated;
      if (data.mode === 'hex') {
        fileState.hex = append ? fileState.hex + '\n' + data.hex : data.hex;
        fileState.lineOffset = 0;
      } else {
        if (append) {
          fileState.lineOffset += fileState.text.split('\n').length - 1;
          fileState.text += (fileState.text && !fileState.text.endsWith('\n') ? '\n' : '') + data.text;
        } else {
          fileState.text = data.text;
          fileState.lineOffset = 0;
        }
      }
      updateFileChrome();
      renderFileLines();
    } catch (err) {
      $('fileViewer').innerHTML = `<div class="drawer-empty">${esc(String(err.message || err))}</div>`;
      $('fileStatus').textContent = 'Ошибка чтения';
    }
  }

  async function loadMoreSource() {
    if (!fileState.path || !fileState.truncated) return;
    await loadSource(fileState.path, fileState.offset, true);
  }

  function openTimelineEvent(ev) {
    pushNav();
    const nodeIds = ev.node_ids || [];
    const first = nodeIds.map(id => state.nodeById.get(id)).find(Boolean);
    if (first) {
      selectNode(first.id, false);
      centerOn(first.id);
    }
    const detail = `<div class="detail-top"><div class="detail-kind"><i class="dot" style="background:${(SEV[ev.severity] || SEV.info).color}"></i>СОБЫТИЕ</div><button class="nav-back" data-nav-back hidden>← Назад</button><button class="drawer-close" data-close-drawer="1">×</button></div>
      <h2 class="detail-title">${esc(ev.title)}</h2>
      <div class="detail-sub mono">${fmtTime(ev.timestamp)} · ${esc(ev.artifact)}</div>
      <div class="detail-section"><div class="detail-grid">
        <div class="detail-cell"><span>Хост</span><b>${esc(ev.host || '—')}</b></div>
        <div class="detail-cell"><span>Пользователь</span><b>${esc(ev.user || '—')}</b></div>
        <div class="detail-cell"><span>Источник</span><b>${esc(ev.source || '—')}</b></div>
        <div class="detail-cell"><span>Действие</span><b>${esc(ev.action || '—')}</b></div>
      </div></div>
      ${ev.detail ? `<div class="detail-section"><div class="detail-section-title">ДЕТАЛИ</div><div class="script-box">${esc(ev.detail)}</div></div>` : ''}
      ${ev.record_id ? `<div class="detail-section"><div class="detail-actions"><button class="detail-action" data-record="${ev.record_id}">Открыть запись артефакта</button></div></div>` : ''}
      <div class="detail-section"><div class="detail-section-title">СВЯЗАННЫЕ ОБЪЕКТЫ</div>${nodeIds.map(id => state.nodeById.get(id)).filter(Boolean).map(nodeChip).join('') || '<div class="detail-sub">—</div>'}</div>`;
    $('drawerContent').innerHTML = detail;
    openDrawer();
  }

  // =====================================================================
  // Path finding
  // =====================================================================
  function setPathEndpoint(kind, id) {
    state.path[kind] = id;
    const n = state.nodeById.get(id);
    toast(`${kind === 'from' ? 'Начало' : 'Конец'} пути: ${short(n?.label, 36)}`);
    if (state.path.from && state.path.to) runPath();
    else updatePathBanner();
  }

  function runPath() {
    const { from, to } = state.path;
    if (!from || !to) return;
    if (from === to) { toast('Выберите две разные сущности'); return; }
    let result = bfs(from, to, true);
    if (!result) result = bfs(from, to, false);
    if (!result) {
      toast('Путь не найден');
      state.path.nodes = new Set([from, to]);
      state.path.edges = new Set();
      state.path.active = false;
      return;
    }
    state.path.nodes = new Set(result.nodes);
    state.path.edges = new Set(result.edges);
    state.path.active = true;
    for (const id of result.nodes) {
      if (!state.layout.has(id)) {
        // ensure a position even if outside the overview
        state.layout.set(id, { id, x: (Math.random() - .5) * 160, y: (Math.random() - .5) * 160, vx: 0, vy: 0 });
      }
    }
    applyFilters({ reheat: true });
    updatePathBanner();
    setTimeout(() => {
      fitToIds(result.nodes);
      renderPathDrawer(result);
    }, 180);
  }

  function bfs(start, goal, directed) {
    const prev = new Map([[start, null]]);
    const prevEdge = new Map();
    const queue = [start];
    while (queue.length) {
      const cur = queue.shift();
      if (cur === goal) {
        const nodes = [], edges = [];
        let c = goal;
        while (c !== null && c !== undefined) {
          nodes.push(c);
          const pe = prevEdge.get(c);
          if (pe) edges.push(pe);
          c = prev.get(c);
        }
        return { nodes: nodes.reverse(), edges: edges.reverse() };
      }
      for (const { edge, other, dir } of state.adjacency.get(cur) || []) {
        if (directed && dir !== 'out') continue;
        if (prev.has(other)) continue;
        prev.set(other, cur);
        prevEdge.set(other, edge.id);
        queue.push(other);
      }
    }
    return null;
  }

  function updatePathBanner() {
    const b = $('pathBanner');
    const { from, to } = state.path;
    if (!from && !to) { b.hidden = true; return; }
    b.hidden = false;
    const fn = state.nodeById.get(from)?.label || '…';
    const tn = state.nodeById.get(to)?.label || '…';
    $('pathText').textContent = `${short(fn, 34)} → ${short(tn, 34)}${state.path.active ? ` · ${state.path.edges.size} шаг.` : ''}`;
  }

  function clearPath() {
    state.path = { from: null, to: null, nodes: new Set(), edges: new Set(), active: false };
    $('pathBanner').hidden = true;
    applyFilters({ reheat: false });
    draw();
  }

  function fitToIds(ids) {
    const positions = currentPositions();
    const pos = [...ids].map(id => positions.get(id)).filter(Boolean);
    if (!pos.length) return;
    let minX = Infinity, minY = Infinity, maxX = -Infinity, maxY = -Infinity;
    for (const p of pos) { minX = Math.min(minX, p.x); minY = Math.min(minY, p.y); maxX = Math.max(maxX, p.x); maxY = Math.max(maxY, p.y); }
    const bw = Math.max(120, maxX - minX), bh = Math.max(120, maxY - minY);
    state.view.scale = clamp(Math.min((state.view.w - 150) / bw, (state.view.h - 180) / bh), 0.3, 1.7);
    state.view.tx = -((minX + maxX) / 2) * state.view.scale;
    state.view.ty = -((minY + maxY) / 2) * state.view.scale;
    $('zoomLabel').textContent = Math.round(state.view.scale * 100) + '%';
    draw();
  }

  function renderPathDrawer(result) {
    const nodes = result.nodes.map(id => state.nodeById.get(id)).filter(Boolean);
    const html = `<div class="detail-top"><div class="detail-kind"><i class="dot" style="background:#d7a65c"></i>КРАТЧАЙШИЙ ПУТЬ</div><button class="nav-back" data-nav-back hidden>← Назад</button><button class="drawer-close" data-close-drawer="1">×</button></div>
      <h2 class="detail-title">${nodes.length - 1} шагов</h2>
      <div class="detail-sub">Связи между выбранными сущностями, направление учтено.</div>
      <div class="detail-section"><div class="detail-section-title">МАРШРУТ</div>
      ${nodes.map((n, i) => `<div class="conn-row" data-node="${n.id}" style="margin-bottom:3px"><span class="conn-dir">${i + 1}</span><i class="conn-risk" style="background:${KIND_META[n.kind]?.color || '#fff'}"></i><span class="conn-name">${esc(n.label)}</span><span class="conn-edge">${esc(KIND_META[n.kind]?.ru || '')}</span></div>`).join('')}</div>
      <div class="detail-section"><div class="detail-actions"><button class="detail-action" data-action="path-clear">Сбросить путь</button></div></div>`;
    $('drawerContent').innerHTML = html;
    openDrawer();
  }

  // =====================================================================
  // Search
  // =====================================================================
  function runSearch(q) {
    q = q.trim().toLowerCase();
    const box = $('searchResults');
    if (q.length < 2) { box.hidden = true; state.searchItems = []; return; }
    const nodeHits = [];
    for (const n of state.nodes) {
      let score = 0;
      const label = (n.label || '').toLowerCase();
      const props = n.props || {};
      if (label === q) score = 120;
      else if (label.startsWith(q)) score = 90;
      else if (label.includes(q)) score = 62;
      const hay = [props.path, props.value, props.command_line, props.text, props.service_name, props.task_name, n.host].filter(Boolean).join(' ').toLowerCase();
      if (!score && hay.includes(q)) score = 35;
      if (!score) continue;
      if ((n.finding_ids || []).length) score += 18;
      score += Math.min(16, n.risk * 0.16);
      nodeHits.push({ node: n, score });
    }
    nodeHits.sort((a, b) => b.score - a.score);
    const findingHits = state.findings.filter(f => `${f.title} ${f.description} ${f.rule_id} ${(f.mitre || []).join(' ')}`.toLowerCase().includes(q)).slice(0, 5);
    const recordHits = state.records.filter(r => recordSearchText(r).includes(q)).slice(0, 7);
    const items = [
      ...nodeHits.slice(0, 9).map(x => ({ type: 'node', node: x.node })),
      ...findingHits.map(f => ({ type: 'finding', finding: f })),
      ...recordHits.map(r => ({ type: 'record', record: r })),
    ];
    state.searchItems = items;
    state.searchIndex = items.length ? 0 : -1;
    if (!items.length) {
      box.innerHTML = `<div class="search-empty">Ничего не найдено</div>`;
    } else {
      let html = '';
      const nodes = items.filter(i => i.type === 'node');
      if (nodes.length) {
        html += '<div class="search-group-label">Объекты</div>';
        html += nodes.map((item, idx) => {
          const n = item.node;
          const m = KIND_META[n.kind] || KIND_META.File;
          return `<button class="search-result ${idx === state.searchIndex ? 'active' : ''}" data-node="${n.id}">
            <span class="sr-icon" style="background:${m.color}22;color:${m.color}">${m.glyph}</span>
            <span class="sr-text"><b>${esc(n.label)}</b><span>${esc(m.ru)}${n.host ? ' · ' + esc(n.host) : ''}${n.props?.path ? ' · ' + esc(short(n.props.path, 55)) : ''}</span></span>
          </button>`;
        }).join('');
      }
      const fs = items.filter(i => i.type === 'finding');
      if (fs.length) {
        html += '<div class="search-group-label">Находки</div>';
        html += fs.map(item => {
          const f = item.finding;
          const sev = SEV[f.severity] || SEV.info;
          return `<button class="search-result" data-finding="${f.id}">
            <span class="sr-icon" style="background:${sev.color}22;color:${sev.color}">!</span>
            <span class="sr-text"><b>${esc(f.title)}</b><span>${sev.ru} · ${esc(f.rule_id)}</span></span>
          </button>`;
        }).join('');
      }
      const rs = items.filter(i => i.type === 'record');
      if (rs.length) {
        html += '<div class="search-group-label">Записи артефактов</div>';
        html += rs.map(item => {
          const r = item.record;
          const color = artifactColor(r.artifact);
          return `<button class="search-result" data-record="${r.id}">
            <span class="sr-icon" style="background:${color}22;color:${color}">A</span>
            <span class="sr-text"><b>${esc(r.title || r.action)}</b><span>${esc(r.artifact)} · ${fmtTime(r.timestamp)} · ${esc(short(r.path || r.summary || '', 55))}</span></span>
          </button>`;
        }).join('');
      }
      box.innerHTML = html;
    }
    box.hidden = false;
  }

  function openSearchResult(index) {
    const item = state.searchItems[index];
    if (!item) return;
    if (item.type === 'node') {
      focusNode(item.node.id);
    } else if (item.type === 'finding') {
      renderFindingDrawer(item.finding.id);
    } else {
      renderRecordDrawer(item.record.id);
    }
    $('searchResults').hidden = true;
    $('globalSearch').blur();
  }

  function focusNode(id) {
    const n = state.nodeById.get(id);
    if (!n) return;
    state.fullGraph = false;
    state.highlightNodes = new Set();
    if (!state.visibleNodes.has(id)) {
      state.focusId = id;
      state.focusDepth = 1;
      applyFilters({ reheat: true });
      setTimeout(() => { selectNode(id, true); centerOn(id); fitGraph(); }, 200);
    } else {
      selectNode(id, true);
      centerOn(id);
    }
  }

  // =====================================================================
  // Text scale / tree views
  // =====================================================================
  const TREE_KIND_ORDER = {
    Host: 0, User: 1, Artifact: 2, Container: 3, Service: 4, Task: 5, Process: 6,
    Group: 7, Binary: 8, Script: 9, File: 10, Hash: 11, Network: 12, USB: 13, Registry: 14,
  };

  function initTextZoom() {
    const saved = Number(localStorage.getItem('triagehound.textScale') || '1.1');
    applyTextScale(Number.isFinite(saved) ? saved : 1.1, false);
    $('textMinus').addEventListener('click', () => applyTextScale(state.textScale - 0.05));
    $('textPlus').addEventListener('click', () => applyTextScale(state.textScale + 0.05));
  }

  function applyTextScale(scale, persist = true) {
    state.textScale = clamp(Math.round(scale * 100) / 100, 0.85, 1.4);
    document.documentElement.style.setProperty('--text-scale', String(state.textScale));
    $('textScaleLabel').textContent = `${Math.round(state.textScale * 100)}%`;
    if (persist) localStorage.setItem('triagehound.textScale', String(state.textScale));
    draw();
  }

  function initClock() {
    const tick = () => {
      const now = new Date();
      $('utcClock').textContent = now.toISOString().slice(11, 19) + ' UTC';
    };
    tick();
    setInterval(tick, 1000);
  }

  function treeRootCandidates(all = false) {
    if (state.treeRoot && state.nodeById.has(state.treeRoot)) {
      return [state.treeRoot];
    }
    const eligibleNodes = all ? state.nodes : state.nodes.filter(eligible);
    const hosts = eligibleNodes.filter(n => n.kind === 'Host');
    if (hosts.length) return hosts.map(n => n.id).slice(0, 16);
    return eligibleNodes.slice().sort((a, b) => b.degree - a.degree).slice(0, 8).map(n => n.id);
  }

  function buildTreeModel(rootIds, maxDepth, maxNodes, opts = {}) {
    const allowed = new Set((opts.all ? state.nodes : state.nodes.filter(eligible)).map(n => n.id));
    const roots = rootIds.filter(id => allowed.has(id));
    const nodeById = state.nodeById;
    const processByPid = new Map();
    for (const n of state.nodes) {
      if (n.kind === 'Process' && n.props?.pid) processByPid.set(String(n.props.pid), n.id);
    }
    const forcedParent = new Map();
    for (const n of state.nodes) {
      if (n.kind !== 'Process') continue;
      const ppid = String(n.props?.ppid || '');
      const parent = processByPid.get(ppid);
      if (parent && parent !== n.id) {
        forcedParent.set(n.id, parent);
        continue;
      }
      // Root process: place it under the user it runs as.
      const runAs = (state.adjacency.get(n.id) || []).find(x => x.edge.kind === 'RUN_AS');
      if (runAs) forcedParent.set(n.id, runAs.other);
    }
    const model = new Map();
    const queue = [];
    for (const id of roots) {
      if (!allowed.has(id) || model.has(id)) continue;
      model.set(id, { id, edge: null, depth: 0, children: [] });
      queue.push(id);
    }
    while (queue.length && (!maxNodes || model.size < maxNodes)) {
      const cur = queue.shift();
      const entry = model.get(cur);
      if (!entry || (Number.isFinite(maxDepth) && entry.depth >= maxDepth)) continue;
      const neighbours = (state.adjacency.get(cur) || [])
        .filter(x => allowed.has(x.other) && !model.has(x.other))
        .filter(x => !forcedParent.has(x.other) || forcedParent.get(x.other) === cur)
        .sort((a, b) => {
          const an = nodeById.get(a.other), bn = nodeById.get(b.other);
          return (TREE_KIND_ORDER[an.kind] ?? 20) - (TREE_KIND_ORDER[bn.kind] ?? 20)
            || (bn.risk - an.risk) || (bn.degree - an.degree);
        });
      const perKind = new Map();
      const childCap = { User: 20, Artifact: 16, Container: 10, Service: 8, Task: 8, Process: 36,
                         Group: 8, Binary: 12, Script: 10, File: 6, Hash: 10,
                         Network: 8, USB: 5, Registry: 5 };
      for (const item of neighbours) {
        if (maxNodes && model.size >= maxNodes) break;
        if (model.has(item.other)) continue;
        const kind = nodeById.get(item.other)?.kind || 'File';
        const count = perKind.get(kind) || 0;
        if (opts.caps !== false && count >= (childCap[kind] || 8)) continue;
        perKind.set(kind, count + 1);
        const child = { id: item.other, edge: item.edge, depth: entry.depth + 1, children: [] };
        entry.children.push(child);
        model.set(child.id, child);
        queue.push(child.id);
      }
    }
    const orphans = [...allowed].filter(id => !model.has(id)).map(id => nodeById.get(id)).filter(Boolean);
    return { model, roots: roots.filter(id => model.has(id)), orphans };
  }

  function buildTreeLayout() {
    const { model, roots } = buildTreeModel(treeRootCandidates(), state.treeDepth, 80);
    if (!model.size) {
      state.treeLayout = new Map();
      state.treeEdges = [];
      return;
    }
    const positions = new Map();
    const edges = [];
    let cursor = 0;
    // Restore the original left-to-right hierarchy: root on the left, each
    // generation one column to the right, siblings stacked vertically. This
    // is the representation analysts already know from the earlier UI.
    const place = (entry, depth) => {
      let y;
      if (!entry.children.length) {
        y = cursor++;
      } else {
        const ys = entry.children.map(child => place(child, depth + 1));
        y = (ys[0] + ys[ys.length - 1]) / 2;
      }
      positions.set(entry.id, {
        id: entry.id, x: depth * 290, y: y * 54, vx: 0, vy: 0,
      });
      if (entry.edge) edges.push({ edge: entry.edge, parent: null, child: entry.id });
      return y;
    };
    for (const rootId of roots) {
      const root = model.get(rootId);
      if (root) place(root, 0);
    }
    let minY = Infinity, maxY = -Infinity;
    for (const p of positions.values()) { minY = Math.min(minY, p.y); maxY = Math.max(maxY, p.y); }
    const mid = (minY + maxY) / 2;
    for (const p of positions.values()) p.y -= mid;
    // A tree edge is parent -> child; recover parent from entry map.
    const parentOf = new Map();
    for (const entry of model.values()) for (const child of entry.children) parentOf.set(child.id, entry.id);
    state.treeEdges = edges.map(item => ({ ...item, parent: parentOf.get(item.child) }));
    state.treeLayout = positions;
    state.visibleNodes = new Set(positions.keys());
    state.visibleEdges = state.treeEdges.map(item => item.edge).filter(Boolean);
    $('visibleCount').textContent = `${positions.size} / ${state.nodes.length}`;
    $('graphStats').textContent = `${fmtNum(positions.size)} узлов · фокус дерева · все объекты — в ТЕКСТ`;
    $('emptyState').hidden = positions.size > 0;
    state.sim.active = false;
    // A tree is meant to be read at a usable scale, not squeezed into the
    // canvas. Start at the roots and let the analyst pan/zoom; "Вписать"
    // still gives the full overview.
    const rootPos = positions.get(roots[0]);
    if (rootPos) {
      const scale = 0.82;
      state.view.scale = scale;
      state.view.tx = 96 - state.view.w / 2 - rootPos.x * scale;
      state.view.ty = -rootPos.y * scale;
      $('zoomLabel').textContent = Math.round(scale * 100) + '%';
    }
  }

  function nodeSearchText(n) {
    return [n.label, n.kind, n.host, n.props?.path, n.props?.command, n.props?.command_line,
            n.props?.value, n.props?.task_name, n.props?.service_name,
            (n.finding_ids || []).join(' ')].filter(Boolean).join(' ').toLowerCase();
  }

  function renderTextTree() {
    // The text tree is the complete inventory, not a graph neighbourhood.
    // Every node appears exactly once in the hierarchy or in the "outside
    // links" section, so an analyst can reach all 2k+ objects of a real
    // KAPE/UAC case without expanding the canvas.
    const { model, roots, orphans } = buildTreeModel(
      treeRootCandidates(true), Infinity, 0, { all: true, caps: false });
    const hostNodes = state.nodes.filter(n => n.kind === 'Host');
    const currentRoot = state.treeRoot;
    $('ttRoot').innerHTML = `<option value="">Все хосты / корни</option>` + hostNodes.map(n =>
      `<option value="${n.id}"${currentRoot === n.id ? ' selected' : ''}>${esc(n.label)}</option>`
    ).join('');
    $('ttDepth').value = String(state.treeDepth);
    const q = state.treeSearch.trim().toLowerCase();
    const parentOf = new Map();
    const childSet = new Map();
    for (const entry of model.values()) {
      childSet.set(entry.id, new Set(entry.children.map(c => c.id)));
      for (const child of entry.children) parentOf.set(child.id, entry.id);
    }
    const match = new Map();
    const matches = (id) => {
      if (match.has(id)) return match.get(id);
      const n = state.nodeById.get(id);
      let hit = !q || nodeSearchText(n).includes(q);
      for (const child of model.get(id)?.children || []) {
        if (matches(child.id)) hit = true;
      }
      match.set(id, hit);
      return hit;
    };
    const rows = [];
    let rendered = 0;
    let xrefs = 0;
    const MAX_ROWS = 15000;
    const renderNode = (id, prefix, isLast, depth) => {
      if (rendered >= MAX_ROWS || !matches(id)) return;
      const n = state.nodeById.get(id);
      const entry = model.get(id);
      if (!n) return;
      const meta = KIND_META[n.kind] || KIND_META.File;
      const branch = depth === 0 ? '▪' : (isLast ? '└─' : '├─');
      const edgeLabel = entry?.edge ? (entry.edge.label || entry.edge.kind) : '';
      const subtitle = n.props?.path || n.props?.command || '';
      const label = q ? highlightLine(n.label, state.treeSearch) : esc(n.label);
      rows.push(`<div class="tt-row" data-node="${n.id}">
        <span class="tt-prefix">${esc(prefix)}${branch}</span>
        <span class="tt-kind" style="color:${meta.color}">${meta.glyph}</span>
        <span class="tt-label">${label}</span>
        <span class="tt-edge">${esc(edgeLabel)}</span>
        ${n.risk ? `<span class="tt-risk" style="color:${n.risk >= 25 ? 'var(--high)' : 'var(--muted)'}">${n.risk}</span>` : ''}
        <span class="tt-sub">${esc(short(subtitle, 80))}</span>
      </div>`);
      rendered++;
      const childPrefix = prefix + (depth === 0 ? '' : (isLast ? '   ' : '│  '));
      entry.children.forEach((child, index) => {
        renderNode(child.id, childPrefix, index === entry.children.length - 1, depth + 1);
      });
      // Important cross-links that the tree already visited elsewhere:
      // Artifact -> Hash and Hash -> Artifact make the EVTX/Amcache hash
      // provenance visible even though each node has one canonical branch.
      if (n.kind === 'Artifact' || n.kind === 'Hash' || state.treeAllLinks) {
        const visited = childSet.get(n.id) || new Set();
        const parent = parentOf.get(n.id);
        const allowedXref = state.treeAllLinks
          ? ['CONTAINS', 'HAS_HASH', 'HAS_ARTIFACT', 'USN_EVENT', 'HAS_ADS',
             'CONNECTED', 'AUTH_FROM', 'HTTP_REQUEST', 'OBSERVED']
          : ['CONTAINS', 'HAS_HASH'];
        for (const adj of state.adjacency.get(n.id) || []) {
          if (xrefs >= (state.treeAllLinks ? 3000 : 600) || adj.other === parent || visited.has(adj.other)) continue;
          if (!allowedXref.includes(adj.edge.kind)) continue;
          const other = state.nodeById.get(adj.other);
          if (!other) continue;
          const om = KIND_META[other.kind] || KIND_META.File;
          rows.push(`<div class="tt-row tt-xref" data-node="${other.id}">
            <span class="tt-prefix">${esc(childPrefix)}↔</span>
            <span class="tt-kind" style="color:${om.color}">${om.glyph}</span>
            <span class="tt-label">${esc(short(other.label, 75))}</span>
            <span class="tt-edge">${esc(adj.edge.label || adj.edge.kind)}</span>
          </div>`);
          xrefs++;
        }
      }
    };
    roots.forEach((id, index) => renderNode(id, '', index === roots.length - 1, 0));
    const visibleOrphans = orphans.filter(n => !q || nodeSearchText(n).includes(q));
    if (visibleOrphans.length) {
      rows.push(`<div class="tt-section-head">ВНЕ СВЯЗЕЙ · ${fmtNum(visibleOrphans.length)} объектов</div>`);
      const byKind = new Map();
      for (const n of visibleOrphans) {
        if (!byKind.has(n.kind)) byKind.set(n.kind, []);
        byKind.get(n.kind).push(n);
      }
      for (const [kind, list] of [...byKind.entries()].sort((a, b) =>
        (TREE_KIND_ORDER[a[0]] ?? 20) - (TREE_KIND_ORDER[b[0]] ?? 20))) {
        const meta = KIND_META[kind] || KIND_META.File;
        rows.push(`<div class="tt-section-head tt-section-sub">${meta.glyph} ${esc(meta.ru)} · ${fmtNum(list.length)}</div>`);
        list.slice(0, 2500).forEach((n, i) => {
          if (rendered >= MAX_ROWS) return;
          const subtitle = n.props?.path || n.props?.command || '';
          rows.push(`<div class="tt-row" data-node="${n.id}">
            <span class="tt-prefix">  ${i === list.length - 1 ? '└─' : '├─'}</span>
            <span class="tt-kind" style="color:${meta.color}">${meta.glyph}</span>
            <span class="tt-label">${esc(n.label)}</span>
            <span class="tt-sub">${esc(short(subtitle, 80))}</span>
          </div>`);
          rendered++;
        });
      }
    }
    const total = model.size + orphans.length;
    $('treeTextContent').innerHTML = rows.join('') || `<div class="av-empty"><b>Нет объектов</b><span>Измените фильтр или корень дерева.</span></div>`;
    $('ttStats').innerHTML = `<div class="av-stat"><b>${fmtNum(total)}</b><span>объектов</span></div>
      <div class="av-stat"><b>${fmtNum(rendered)}</b><span>строк</span></div>
      <div class="av-stat"><b>${fmtNum(xrefs)}</b><span>связей</span></div>`;
    $('ttCount').textContent = `${fmtNum(total)} объектов из ${fmtNum(state.nodes.length)} · ${fmtNum(model.size)} в дереве · ${fmtNum(orphans.length)} вне связей`;
    $('treeTextContent').querySelectorAll('[data-node]').forEach(el => {
      el.addEventListener('click', () => selectNode(el.dataset.node, true));
    });
  }

  function switchViewMode(mode) {
    if (!['graph', 'tree', 'text'].includes(mode)) return;
    state.viewMode = mode;
    document.querySelectorAll('#viewSwitch button').forEach(b => b.classList.toggle('active', b.dataset.view === mode));
    const stage = $('stage');
    stage.classList.toggle('tree-mode', mode === 'tree');
    stage.classList.toggle('text-mode', mode === 'text');
    $('treeTextView').hidden = mode !== 'text';
    if (mode === 'text') {
      state.sim.active = false;
      $('graphStats').textContent = `${fmtNum(state.nodes.length)} объектов · полная текстовая иерархия`;
      renderTextTree();
      draw();
    } else {
      if (mode === 'tree') {
        state.sim.active = false;
        applyFilters({});
      } else {
        applyFilters({ fit: true, reheat: true });
      }
      draw();
    }
  }

  // =====================================================================
  // UI bindings
  // =====================================================================
  function bindUI() {
    document.querySelectorAll('.rail-tab').forEach(btn => {
      btn.addEventListener('click', () => { switchTab(btn.dataset.tab); toggleRail(false); });
    });
    $('railToggle').addEventListener('click', () => toggleRail());
    $('railBackdrop').addEventListener('click', () => toggleRail(false));
    document.querySelectorAll('#viewSwitch button').forEach(btn => {
      btn.addEventListener('click', () => switchViewMode(btn.dataset.view));
    });
    $('ttSearch').addEventListener('input', (e) => {
      state.treeSearch = e.target.value;
      renderTextTree();
    });
    $('ttAllLinks').addEventListener('change', (e) => {
      state.treeAllLinks = e.target.checked;
      renderTextTree();
    });
    $('ttDepth').addEventListener('change', (e) => {
      state.treeDepth = Number(e.target.value);
      if (state.viewMode === 'text') renderTextTree();
      else if (state.viewMode === 'tree') applyFilters({ fit: true });
    });
    $('ttRoot').addEventListener('change', (e) => {
      state.treeRoot = e.target.value;
      if (state.viewMode === 'text') renderTextTree();
      else if (state.viewMode === 'tree') applyFilters({ fit: true });
    });
    $('ttGraphBtn').addEventListener('click', () => switchViewMode('graph'));
    document.querySelectorAll('.host-chip').forEach(chip => {
      chip.addEventListener('click', () => {
        document.querySelectorAll('.host-chip').forEach(c => c.classList.remove('active'));
        chip.classList.add('active');
        state.host = chip.dataset.host || '';
        state.focusId = null;
        state.fullGraph = false;
        state.highlightNodes = new Set();
        applyFilters({ reheat: true, fit: true });
      });
    });
    $('riskRange').addEventListener('input', (e) => {
      state.minRisk = Number(e.target.value);
      $('riskValue').textContent = state.minRisk;
      applyFilters({ reheat: true });
    });
    $('findingsOnly').addEventListener('change', (e) => {
      state.findingsOnly = e.target.checked;
      applyFilters({ reheat: true, fit: true });
    });
    $('hideIsolated').addEventListener('change', (e) => {
      state.hideIsolated = e.target.checked;
      applyFilters({ reheat: false });
    });
    $('hideSystem').addEventListener('change', (e) => {
      state.hideSystem = e.target.checked;
      state.treeRoot = '';
      applyFilters({ reheat: true, fit: true });
    });
    $('showAllEdges').addEventListener('change', (e) => {
      state.showAllEdges = e.target.checked;
      draw();
    });
    $('fitBtn').addEventListener('click', fitGraph);
    $('fitBtn2').addEventListener('click', fitGraph);
    $('reheatBtn').addEventListener('click', () => {
      state.layoutMode = 'force';
      applyFilters({ fit: true, reheat: true });
      toast('Силовая раскладка');
    });
    $('clusterBtn').addEventListener('click', () => {
      state.layoutMode = 'clusters';
      state.focusId = null;
      applyFilters({ fit: true });
      toast('Кластерная раскладка по типам');
    });
    $('overviewBtn').addEventListener('click', () => {
      state.focusId = null;
      state.fullGraph = false;
      state.highlightNodes = new Set();
      applyFilters({ reheat: true, fit: true });
    });
    $('fullBtn').addEventListener('click', () => {
      state.fullGraph = true;
      state.focusId = null;
      state.highlightNodes = new Set();
      applyFilters({ reheat: true, fit: true });
      toast('Полный граф: раскладка может занять несколько секунд');
    });
    $('neighborsBtn').addEventListener('click', () => {
      if (!state.selectedId) { toast('Сначала выберите узел'); return; }
      if (state.focusId !== state.selectedId) {
        state.focusId = state.selectedId;
        state.focusDepth = 1;
      } else {
        state.focusDepth = Math.min(3, state.focusDepth + 1);
      }
      state.fullGraph = false;
      applyFilters({ reheat: true, fit: true });
      toast(`Окружение: ${['1-й', '2-й', '3-й'][state.focusDepth - 1]} уровень`);
    });
    $('emptyResetBtn').addEventListener('click', () => {
      state.minRisk = 0; state.findingsOnly = false; state.hideIsolated = true; state.hideSystem = true; state.showAllEdges = false; state.focusId = null; state.host = ''; state.fullGraph = false; state.highlightNodes = new Set();
      Object.keys(state.kindEnabled).forEach(k => state.kindEnabled[k] = true);
      $('riskRange').value = 0; $('riskValue').textContent = '0';
      $('findingsOnly').checked = false; $('hideIsolated').checked = true; $('hideSystem').checked = true; $('showAllEdges').checked = false;
      renderKindFilters();
      applyFilters({ reheat: true, fit: true });
    });
    $('zoomInBtn').addEventListener('click', () => zoomAt(1.25, state.view.w / 2, state.view.h / 2));
    $('zoomOutBtn').addEventListener('click', () => zoomAt(0.8, state.view.w / 2, state.view.h / 2));
    $('clearPathBtn').addEventListener('click', clearPath);
    $('exportBtn').addEventListener('click', (e) => { e.stopPropagation(); $('exportMenu').hidden = !$('exportMenu').hidden; });
    $('exportMenu').addEventListener('click', (e) => {
      const b = e.target.closest('[data-export]');
      if (!b) return;
      $('exportMenu').hidden = true;
      exportAs(b.dataset.export);
    });
    $('helpBtn').addEventListener('click', () => { $('helpModal').hidden = false; });
    document.querySelectorAll('[data-close-modal]').forEach(b => b.addEventListener('click', () => {
      const id = b.dataset.closeModal;
      if (id && $(id)) $(id).hidden = true;
    }));
    $('helpModal').addEventListener('click', (e) => { if (e.target === $('helpModal')) $('helpModal').hidden = true; });

    $('globalSearch').addEventListener('input', (e) => runSearch(e.target.value));
    $('searchResults').addEventListener('click', (e) => {
      const nodeEl = e.target.closest('[data-node]');
      if (nodeEl) {
        focusNode(nodeEl.dataset.node);
        $('searchResults').hidden = true;
        $('globalSearch').blur();
        return;
      }
      const findEl = e.target.closest('[data-finding]');
      if (findEl) {
        renderFindingDrawer(findEl.dataset.finding);
        $('searchResults').hidden = true;
        $('globalSearch').blur();
        return;
      }
      const recordEl = e.target.closest('[data-record]');
      if (recordEl) {
        renderRecordDrawer(recordEl.dataset.record);
        $('searchResults').hidden = true;
        $('globalSearch').blur();
      }
    });
    $('globalSearch').addEventListener('keydown', (e) => {
      if (e.key === 'ArrowDown' || e.key === 'ArrowUp') {
        e.preventDefault();
        if (!state.searchItems.length) return;
        state.searchIndex = (state.searchIndex + (e.key === 'ArrowDown' ? 1 : -1) + state.searchItems.length) % state.searchItems.length;
        runSearch($('globalSearch').value);
      } else if (e.key === 'Enter') {
        e.preventDefault();
        openSearchResult(state.searchIndex);
      } else if (e.key === 'Escape') {
        $('searchResults').hidden = true;
        $('globalSearch').blur();
      }
    });
    document.addEventListener('click', (e) => {
      const back = e.target.closest('[data-nav-back]');
      if (back) {
        e.preventDefault();
        e.stopPropagation();
        backNav();
        return;
      }
      if (!e.target.closest('.search-box')) $('searchResults').hidden = true;
      if (!e.target.closest('.top-menu-wrap')) $('exportMenu').hidden = true;
    });
    $('timelineSearch').addEventListener('input', (e) => { state.timelineFilter = e.target.value; renderTimeline(); });

    // Artifact explorer
    $('artifactSearch').addEventListener('input', (e) => {
      state.artifactQuery = e.target.value;
      state.recordLimit = 160;
      renderArtifactExplorer();
    });
    $('artifactTypeFilter').addEventListener('change', (e) => {
      state.artifactType = e.target.value;
      state.recordLimit = 160;
      renderArtifactExplorer();
    });
    $('artifactHostFilter').addEventListener('change', (e) => {
      state.artifactHost = e.target.value;
      state.recordLimit = 160;
      renderArtifactExplorer();
    });
    $('artifactActionFilter').addEventListener('change', (e) => {
      state.artifactAction = e.target.value;
      state.recordLimit = 160;
      renderArtifactExplorer();
    });
    $('artifactClear').addEventListener('click', resetArtifactFilters);
    $('artifactMore').addEventListener('click', () => {
      state.recordLimit += 240;
      renderArtifactExplorer();
    });
    $('artifactRecords').addEventListener('click', (e) => {
      const row = e.target.closest('[data-record]');
      if (row) renderRecordDrawer(row.dataset.record);
    });
    $('artifactActiveFilters').addEventListener('click', (e) => {
      const chip = e.target.closest('[data-clear-filter]');
      if (!chip) return;
      const key = chip.dataset.clearFilter;
      if (key === 'artifactType') state.artifactType = '';
      if (key === 'artifactHost') state.artifactHost = '';
      if (key === 'artifactAction') state.artifactAction = '';
      if (key === 'artifactSource') state.artifactSource = '';
      if (key === 'artifactQuery') { state.artifactQuery = ''; $('artifactSearch').value = ''; }
      if (key === 'nodeFilter') state.nodeFilter = '';
      state.recordLimit = 160;
      renderArtifactExplorer();
    });
    $('artifactList').addEventListener('click', (e) => {
      if (e.target.closest('[data-mft-explorer]')) {
        e.stopPropagation();
        openWorkbench({ artifact: 'MFT', mode: 'mft' });
        return;
      }
      const tableBtn = e.target.closest('[data-workbench-artifact]');
      if (tableBtn) {
        e.stopPropagation();
        openWorkbench({ artifact: tableBtn.dataset.workbenchArtifact });
        return;
      }
      const card = e.target.closest('[data-artifact-type]');
      if (!card) return;
      state.artifactType = state.artifactType === card.dataset.artifactType ? '' : card.dataset.artifactType;
      state.artifactSource = '';
      state.nodeFilter = '';
      state.recordLimit = 160;
      renderArtifactExplorer();
    });
    $('sourceSearch').addEventListener('input', (e) => {
      state.sourceQuery = e.target.value;
      renderSources();
    });
    $('iocSections').addEventListener('click', (e) => {
      const btn = e.target.closest('[data-ioc-section]');
      if (!btn) return;
      state.iocSection = btn.dataset.iocSection;
      state.iocSelected = '';
      renderIOC();
    });
    $('iocSearch').addEventListener('input', (e) => {
      state.iocQuery = e.target.value;
      renderIOC();
    });
    $('iocClear').addEventListener('click', () => {
      state.iocQuery = '';
      $('iocSearch').value = '';
      renderIOC();
    });
    $('iocPublicBtn').addEventListener('click', () => {
      state.iocPublicOnly = !state.iocPublicOnly;
      renderIOC();
    });
    $('aiSearch').addEventListener('input', (e) => {
      state.aiQuery = e.target.value;
      renderAI();
    });
    $('aiFilter').addEventListener('change', (e) => {
      state.aiFilter = e.target.value;
      renderAI();
    });
    $('aiSort').addEventListener('change', (e) => {
      state.aiSort = e.target.value;
      renderAI();
    });
    $('aiClear').addEventListener('click', () => {
      state.aiQuery = '';
      state.aiFilter = 'candidates';
      state.aiSort = 'hybrid';
      $('aiSearch').value = '';
      $('aiFilter').value = 'candidates';
      $('aiSort').value = 'hybrid';
      renderAI();
    });
    $('aiView').addEventListener('click', (e) => {
      const findingBtn = e.target.closest('[data-ai-finding]');
      if (findingBtn) { renderFindingDrawer(findingBtn.dataset.aiFinding); return; }
      const recordBtn = e.target.closest('[data-ai-record]');
      if (recordBtn) { renderRecordDrawer(recordBtn.dataset.aiRecord); return; }
      const nodeBtn = e.target.closest('[data-ai-node]');
      if (nodeBtn) { renderNodeDrawer(nodeBtn.dataset.aiNode); return; }
    });
    $('iocCopy').addEventListener('click', () => {
      if (!state.iocSelected) { toast('Сначала выберите строку'); return; }
      const all = Object.values(state.iocData || {}).flat();
      const entry = all.find(e => (e.key || e.node?.id || e.value) === state.iocSelected);
      if (entry) copyText(String(entry.value || ''));
    });
    $('iocBody').addEventListener('click', (e) => {
      const jump = e.target.closest('[data-ioc-jump]');
      if (jump) {
        const dest = jump.dataset.iocJump;
        if (dest === 'mft') openWorkbench({ artifact: 'MFT', mode: 'mft' });
        else if (dest === 'artifacts') switchTab('sources');
        else switchTab(dest);
        return;
      }
      const row = e.target.closest('[data-ioc-key]');
      if (!row) return;
      const key = row.dataset.iocKey;
      const all = Object.values(state.iocData || {}).flat();
      const entry = all.find(x => (x.key || x.node?.id || x.value) === key);
      if (!entry) return;
      state.iocSelected = key;
      renderIOC();
      if (entry.node) {
        renderNodeDrawer(entry.node.id);
      } else if (entry.category === 'artifacts') {
        openWorkbench({ artifact: entry.value });
      } else if (entry.recordIds?.length) {
        openWorkbench({ rows: entry.recordIds.map(id => state.recordById.get(id)).filter(Boolean) });
      } else {
        toast('Для этого индикатора нет отдельных записей');
      }
    });
    $('sourceFiles').addEventListener('click', (e) => {
      if (e.target.closest('[data-mft-explorer]')) {
        e.stopPropagation();
        openWorkbench({ artifact: 'MFT', mode: 'mft' });
        return;
      }
      const tableBtn = e.target.closest('[data-workbench-source]');
      if (tableBtn) {
        e.stopPropagation();
        openWorkbench({ source: tableBtn.dataset.workbenchSource,
                        artifact: tableBtn.dataset.workbenchArtifact });
        return;
      }
      const openBtn = e.target.closest('[data-open-source]');
      if (openBtn) {
        e.stopPropagation();
        openSourceFile(openBtn.dataset.openSource);
        return;
      }
      const row = e.target.closest('[data-source]');
      if (!row) return;
      state.artifactSource = state.artifactSource === row.dataset.source ? '' : row.dataset.source;
      state.artifactType = '';
      state.nodeFilter = '';
      state.recordLimit = 160;
      renderArtifactExplorer();
    });
    $('fileSearch').addEventListener('input', (e) => {
      fileState.query = e.target.value;
      renderFileLines();
    });
    $('fileTextMode').addEventListener('click', () => {
      if (!fileState.path) return;
      fileState.mode = 'text';
      fileState.text = '';
      fileState.query = '';
      $('fileSearch').value = '';
      loadSource(fileState.path, 0, false, 'text');
    });
    $('fileHexMode').addEventListener('click', () => {
      if (!fileState.path) return;
      fileState.mode = 'hex';
      fileState.hex = '';
      loadSource(fileState.path, 0, false, 'hex');
    });
    $('fileCopyPath').addEventListener('click', () => copyText(fileState.path));
    $('fileMore').addEventListener('click', () => loadMoreSource());
    $('fileModal').addEventListener('click', (e) => {
      if (e.target === $('fileModal')) $('fileModal').hidden = true;
    });
    $('wbSearch').addEventListener('input', (e) => {
      state.workbench.query = e.target.value;
      if (state.workbench.mode === 'mft') {
        state.mftExplorer.treeLimit = 800;
        state.mftExplorer.listLimit = 400;
      }
      renderWorkbench();
    });
    $('wbSort').addEventListener('change', (e) => {
      state.workbench.sort = e.target.value;
      renderWorkbench();
    });
    $('wbFlagged').addEventListener('change', (e) => {
      state.workbench.flagged = e.target.checked;
      renderWorkbench();
    });
    $('wbViewSwitch').addEventListener('click', (e) => {
      const btn = e.target.closest('[data-wb-mode]');
      if (!btn || btn.hidden) return;
      const wb = state.workbench;
      const mode = btn.dataset.wbMode;
      if (!wb.modes?.[mode] || wb.mode === mode) return;
      wb.mode = mode;
      if (mode === 'mft' && !state.mftExplorer.initialized) resetMftExplorerView();
      renderWorkbench();
    });
    $('wbActiveFilters').addEventListener('click', (e) => {
      const chip = e.target.closest('[data-wb-filter-remove]');
      if (!chip) return;
      const key = chip.dataset.wbFilterRemove;
      wbRemoveFilterToken(key, Number(chip.dataset.wbFilterToken));
      renderWorkbench();
    });
    $('wbHead').addEventListener('input', (e) => {
      const input = e.target.closest('[data-wb-filter]');
      if (!input) return;
      const key = input.dataset.wbFilter;
      const prev = wbFilterState(key);
      state.workbench.filters[key] = { value: input.value, exclude: prev.exclude };
      renderWorkbenchBody();
      renderWorkbenchActiveFilters();
    });
    $('wbHead').addEventListener('change', (e) => {
      const input = e.target.closest('select[data-wb-filter]');
      if (!input) return;
      const key = input.dataset.wbFilter;
      const prev = wbFilterState(key);
      if (input.value) wbAddFilterToken(key, input.value, prev.exclude);
      renderWorkbench();
    });
    $('wbHead').addEventListener('click', (e) => {
      const modeBtn = e.target.closest('[data-wb-filter-mode]');
      if (modeBtn) {
        e.stopPropagation();
        const key = modeBtn.dataset.wbFilterMode;
        const f = wbFilterState(key);
        state.workbench.filters[key] = { value: f.value, exclude: !f.exclude };
        renderWorkbench();
        return;
      }
      if (e.target.closest('[data-wb-resize]')) return;
      const th = e.target.closest('[data-wb-sort]');
      if (!th) return;
      const key = th.dataset.wbSort;
      const cur = state.workbench.sort;
      if (key === 'timestamp' || key === 'time') {
        state.workbench.sort = cur === 'time_desc' ? 'time_asc' : 'time_desc';
      } else if (key === 'event_id') {
        state.workbench.sort = 'event_id';
      } else {
        state.workbench.sort = cur === 'risk_desc' ? 'time_desc' : 'risk_desc';
      }
      $('wbSort').value = state.workbench.sort;
      renderWorkbench();
    });
    $('wbHead').addEventListener('pointerdown', (e) => {
      const handle = e.target.closest('[data-wb-resize]');
      if (!handle) return;
      e.preventDefault();
      e.stopPropagation();
      const key = handle.dataset.wbResize;
      const col = [...$('wbCols').children].find(x => x.dataset.wbCol === key);
      if (!col) return;
      const startX = e.clientX;
      const startWidth = Number(col.style.width.replace('px', '')) || wbDefaultWidth({ key });
      const move = (ev) => {
        const width = Math.max(70, Math.round(startWidth + ev.clientX - startX));
        col.style.width = width + 'px';
      };
      const up = () => {
        state.workbench.widths[key] = Number(col.style.width.replace('px', '')) || startWidth;
        document.removeEventListener('pointermove', move);
        document.removeEventListener('pointerup', up);
        document.body.style.cursor = '';
      };
      document.body.style.cursor = 'col-resize';
      document.addEventListener('pointermove', move);
      document.addEventListener('pointerup', up);
    });
    $('wbBody').addEventListener('click', (e) => {
      const row = e.target.closest('[data-record]');
      if (!row) return;
      state.workbench.selected = row.dataset.record;
      renderWorkbenchBody();
    });
    $('wbGroups').addEventListener('change', (e) => {
      if (e.target.id !== 'wbGroupBy') return;
      state.workbench.groupBy = e.target.value;
      state.workbench.groupInitKey = '';
      renderWorkbench();
    });
    $('wbGroups').addEventListener('click', (e) => {
      const toggle = e.target.closest('[data-wb-group-toggle]');
      if (toggle) {
        const wb = state.workbench;
        const group = wb.currentGroups?.[Number(toggle.dataset.wbGroupToggle)];
        if (!group) return;
        if (wb.collapsedGroups.has(group.value)) wb.collapsedGroups.delete(group.value);
        else wb.collapsedGroups.add(group.value);
        renderWorkbench();
        return;
      }
      const row = e.target.closest('[data-record]');
      if (!row) return;
      state.workbench.selected = row.dataset.record;
      renderWorkbench();
    });
    $('wbCards').addEventListener('click', (e) => {
      const card = e.target.closest('[data-record]');
      if (!card) return;
      state.workbench.selected = card.dataset.record;
      renderWorkbench();
    });
    $('wbDetail').addEventListener('click', (e) => {
      if (e.target.closest('[data-wb-detail-close]')) {
        if (state.workbench.mode === 'mft') state.mftExplorer.selected = -1;
        else state.workbench.selected = '';
        renderWorkbench();
        return;
      }
      const mftCopy = e.target.closest('[data-mft-copy-path]');
      if (mftCopy) {
        const sel = state.mftExplorer.selected;
        if (typeof sel === 'number' && sel >= 0) copyText(mftFullPath(sel));
        return;
      }
      const mftRecord = e.target.closest('[data-mft-open-record]');
      if (mftRecord) {
        const wb = state.workbench;
        const r = state.recordById.get(mftRecord.dataset.mftOpenRecord);
        if (!r) return;
        if (!wb.rows.some(x => x.id === r.id)) wb.rows = [r, ...wb.rows];
        wb.mode = 'table';
        wb.query = '';
        wb.filters = {};
        wb.selected = r.id;
        $('wbSearch').value = '';
        renderWorkbench();
        return;
      }
      if (state.workbench.mode === 'mft') return;
      const copy = e.target.closest('[data-wb-detail-copy]');
      if (copy) {
        const r = state.recordById.get(state.workbench.selected);
        if (r) copyText(JSON.stringify(r, null, 2));
        return;
      }
      const raw = e.target.closest('[data-wb-detail-raw]');
      if (raw) {
        const r = state.recordById.get(state.workbench.selected);
        if (r) openSourceFile(r.source || state.workbench.source);
        return;
      }
      const node = e.target.closest('[data-wb-detail-node]');
      if (node) {
        pushNav();
        $('workbenchModal').hidden = true;
        renderNodeDrawer(node.dataset.wbDetailNode, { push: false });
      }
    });
    $('wbMore').addEventListener('click', () => {
      if (state.workbench.mode === 'mft') {
        state.mftExplorer.listLimit = (state.mftExplorer.listLimit || 400) + 400;
        renderWorkbench();
      } else {
        state.workbench.limit = (state.workbench.limit || 1200) + 1200;
        renderWorkbenchBody();
      }
    });
    $('wbClearFilters').addEventListener('click', () => {
      state.workbench.filters = {};
      renderWorkbench();
    });
    $('wbExport').addEventListener('click', () => {
      const rows = workbenchRows();
      if (!rows.length) return;
      exportTimelineCsv(rows, `${basename(state.workbench.source || 'artifact').replace(/\.[^.]+$/, '') || 'artifact'}_table.csv`);
      toast(`Экспортировано ${rows.length} записей`);
    });
    $('wbRaw').addEventListener('click', () => {
      if (state.workbench.source) openSourceFile(state.workbench.source);
    });
    $('mftInUse').addEventListener('change', (e) => {
      state.mftExplorer.inUseOnly = e.target.checked;
      state.mftExplorer.treeLimit = 800;
      state.mftExplorer.listLimit = 400;
      renderWorkbench();
    });
    $('mftDirs').addEventListener('change', (e) => {
      state.mftExplorer.dirsOnly = e.target.checked;
      state.mftExplorer.treeLimit = 800;
      state.mftExplorer.listLimit = 400;
      renderWorkbench();
    });
    $('mftHideSystem').addEventListener('change', (e) => {
      state.mftExplorer.hideSystem = e.target.checked;
      state.mftExplorer.treeLimit = 800;
      state.mftExplorer.listLimit = 400;
      renderWorkbench();
    });
    $('mftSort').addEventListener('change', (e) => {
      state.mftExplorer.sort = e.target.value;
      renderWorkbench();
    });
    $('mftTree').addEventListener('click', (e) => {
      const ex = state.mftExplorer;
      const caret = e.target.closest('[data-mft-toggle]');
      if (caret) {
        e.stopPropagation();
        const node = parseMftNodeKey(caret.dataset.mftToggle);
        if (ex.expanded.has(node)) ex.expanded.delete(node);
        else ex.expanded.add(node);
        ex.treeLimit = 800;
        renderWorkbench();
        return;
      }
      const btn = e.target.closest('[data-mft-select]');
      if (!btn) return;
      const node = parseMftNodeKey(btn.dataset.mftSelect);
      ex.selected = node;
      if (typeof node === 'number') {
        if (mftIsDir(state.mftIndex.rows[node])) {
          ex.currentDir = node;
          ex.expanded.add(node);
        }
      } else {
        ex.currentDir = node;
        ex.expanded.add(node);
      }
      ex.listLimit = 400;
      renderWorkbench();
    });
    $('mftList').addEventListener('click', (e) => {
      const row = e.target.closest('[data-mft-row]');
      if (!row) return;
      const i = Number(row.dataset.mftRow);
      const ex = state.mftExplorer;
      ex.selected = i;
      if (mftIsDir(state.mftIndex.rows[i])) {
        // Keep the tree in sync with drilling in the table: expand the path
        // to the selected folder instead of leaving the tree at the old root.
        if (ex.currentDir !== -1) ex.expanded.add(ex.currentDir);
        ex.currentDir = i;
        ex.expanded.add(i);
        ex.listLimit = 400;
      }
      renderWorkbench();
    });
    $('mftMore').addEventListener('click', () => {
      state.mftExplorer.listLimit = (state.mftExplorer.listLimit || 400) + 400;
      renderWorkbench();
    });
    $('workbenchModal').addEventListener('click', (e) => {
      if (e.target === $('workbenchModal')) $('workbenchModal').hidden = true;
    });

    $('severityFilters').addEventListener('click', (e) => {
      const b = e.target.closest('[data-sev]');
      if (!b) return;
      const s = b.dataset.sev;
      if (state.severityFilter.has(s)) state.severityFilter.delete(s);
      else state.severityFilter.add(s);
      renderFindings();
    });

    document.addEventListener('keydown', (e) => {
      if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'k') {
        e.preventDefault(); $('globalSearch').focus(); $('globalSearch').select();
      } else if (e.key === '/' && !['INPUT','TEXTAREA'].includes(document.activeElement.tagName)) {
        e.preventDefault(); $('globalSearch').focus();
      } else if (e.key === 'Escape') {
        $('searchResults').hidden = true;
        $('helpModal').hidden = true;
        $('fileModal').hidden = true;
        $('workbenchModal').hidden = true;
        $('exportMenu').hidden = true;
        toggleRail(false);
        if ($('drawer').classList.contains('open')) closeDrawer();
      } else if (e.key.toLowerCase() === 'f' && !['INPUT','TEXTAREA'].includes(document.activeElement.tagName)) {
        fitGraph();
      } else if (['1','2','3','4','5'].includes(e.key) && !['INPUT','TEXTAREA'].includes(document.activeElement.tagName)) {
        switchTab(['graph','findings','timeline','sources','iocs','ai'][Number(e.key) - 1]);
      }
    });

    // Delegated clicks inside the drawer.
    $('drawerContent').addEventListener('click', (e) => {
      if (e.target.closest('[data-close-drawer]')) { closeDrawer(); return; }
      const recEl = e.target.closest('[data-record]');
      if (recEl) { renderRecordDrawer(recEl.dataset.record); return; }
      const nodeEl = e.target.closest('[data-node]');
      if (nodeEl) { selectNode(nodeEl.dataset.node, true); centerOn(nodeEl.dataset.node); return; }
      const findEl = e.target.closest('[data-finding]');
      if (findEl) { renderFindingDrawer(findEl.dataset.finding); return; }
      const action = e.target.closest('[data-action]');
      if (!action) return;
      const id = action.dataset.id;
      if (action.dataset.action === 'focus') {
        state.focusId = id; state.focusDepth = 1; applyFilters({ reheat: true, fit: true });
      } else if (action.dataset.action === 'path-from') {
        setPathEndpoint('from', id);
      } else if (action.dataset.action === 'path-to') {
        setPathEndpoint('to', id);
      } else if (action.dataset.action === 'copy') {
        copyText(action.dataset.copy || '');
      } else if (action.dataset.action === 'path-clear') {
        clearPath();
      } else if (action.dataset.action === 'finding-focus') {
        const f = state.findingById.get(id);
        if (!f) return;
        const ids = (f.node_ids || []).filter(nid => state.nodeById.has(nid));
        if (!ids.length) return;
        state.focusId = null;
        state.fullGraph = false;
        state.highlightNodes = new Set(ids);
        applyFilters({ reheat: true });
        setTimeout(() => fitToIds(ids), 220);
      } else if (action.dataset.action === 'record-graph') {
        const rec = state.recordById.get(id);
        if (!rec) return;
        const ids = (rec.node_ids || []).filter(nid => state.nodeById.has(nid));
        state.highlightNodes = new Set(ids);
        state.focusId = null;
        state.fullGraph = false;
        switchTab('graph');
        applyFilters({ reheat: true });
        setTimeout(() => { fitToIds(ids); if (ids[0]) selectNode(ids[0], false); }, 240);
        toast(ids.length ? `На графе выделено объектов: ${ids.length}` : 'У записи нет объектов на графе');
      } else if (action.dataset.action === 'record-source') {
        const rec = state.recordById.get(id);
        if (!rec) return;
        openWorkbench({ source: rec.source, artifact: rec.artifact || '' });
      } else if (action.dataset.action === 'copy-record') {
        const rec = state.recordById.get(id);
        if (rec) copyText(JSON.stringify(rec, null, 2));
      } else if (action.dataset.action === 'record-csv') {
        const rec = state.recordById.get(id);
        if (!rec) return;
        const rows = state.records.filter(r => r.source === rec.source);
        exportTimelineCsv(rows, `${basename(rec.source).replace(/\.[^.]+$/, '') || 'artifact'}_timeline.csv`);
        toast(`Экспортировано ${rows.length} нормализованных записей`);
      } else if (action.dataset.action === 'source-file') {
        openSourceFile(action.dataset.source || '');
      } else if (action.dataset.action === 'node-records') {
        state.nodeFilter = id;
        state.artifactType = '';
        state.artifactHost = '';
        state.artifactAction = '';
        state.artifactSource = '';
        state.artifactQuery = '';
        state.recordLimit = 160;
        switchTab('sources');
        renderArtifactExplorer();
      }
    });

    // Findings list.
    $('findingsList').addEventListener('click', (e) => {
      const card = e.target.closest('[data-finding]');
      if (card) renderFindingDrawer(card.dataset.finding);
    });
  }

  function setPathNodes(ids) {
    state.highlightNodes = new Set(ids);
    state.path.nodes = new Set(ids);
    state.path.edges = new Set();
    state.path.active = false;
    applyFilters({ reheat: false });
    setTimeout(() => fitToIds(ids), 200);
  }

  function switchTab(tab, opts = {}) {
    if (!opts.silent) pushNav();
    state.tab = tab;
    document.querySelectorAll('.rail-tab').forEach(b => b.classList.toggle('active', b.dataset.tab === tab));
    ['graph','findings','timeline','sources','iocs','ai'].forEach(t => {
      const panel = $('panel-' + t);
      if (panel) panel.hidden = t !== tab;
    });
    const artifactMode = tab === 'sources';
    const iocMode = tab === 'iocs';
    const aiMode = tab === 'ai';
    $('stage').classList.toggle('artifact-mode', artifactMode);
    $('stage').classList.toggle('ioc-mode', iocMode);
    $('stage').classList.toggle('ai-mode', aiMode);
    $('artifactView').hidden = !artifactMode;
    $('iocView').hidden = !iocMode;
    $('aiView').hidden = !aiMode;
    $('treeTextView').hidden = artifactMode || iocMode || aiMode || state.viewMode !== 'text';
    if (artifactMode || iocMode || aiMode) {
      state.sim.active = false;
    } else if (state.viewMode === 'text') {
      renderTextTree();
    }
    if (tab === 'findings') renderFindings();
    if (tab === 'timeline') renderTimeline();
    if (tab === 'sources') {
      renderSources();
      renderArtifactExplorer();
    } else if (iocMode) {
      renderIOC();
    } else if (aiMode) {
      renderAI();
    } else {
      draw();
    }
    toggleRail(false);
  }

  function toggleRail(force) {
    const rail = $('leftRail');
    const backdrop = $('railBackdrop');
    const btn = $('railToggle');
    if (!rail) return;
    const open = force === undefined ? !rail.classList.contains('open') : !!force;
    rail.classList.toggle('open', open);
    if (backdrop) backdrop.hidden = !open;
    if (btn) btn.setAttribute('aria-expanded', open ? 'true' : 'false');
  }

  function toast(msg) {
    const el = $('toast');
    el.textContent = msg;
    el.hidden = false;
    requestAnimationFrame(() => el.classList.add('show'));
    clearTimeout(state.anim);
    state.anim = setTimeout(() => {
      el.classList.remove('show');
      setTimeout(() => { el.hidden = true; }, 260);
    }, 2400);
  }

  function copyText(text) {
    if (!text) return;
    navigator.clipboard?.writeText(text).then(() => toast('Скопировано')).catch(() => toast('Не удалось скопировать'));
  }

  function exportAs(kind) {
    if (kind === 'json') {
      download(new Blob([JSON.stringify(state.data, null, 2)], { type: 'application/json' }), `${safeName()}_graph.json`);
      toast('Граф JSON скачан');
    } else if (kind === 'findings') {
      const rows = [['severity','rule_id','title','description','count','first_seen','last_seen','nodes','mitre','methods']];
      for (const f of state.findings) {
        rows.push([f.severity, f.rule_id, f.title, f.description, f.count, f.first_seen, f.last_seen,
          (f.node_ids || []).map(id => state.nodeById.get(id)?.label || id).join('; '), (f.mitre || []).join('; '),
          (f.methods || []).join('; ')]);
      }
      const csv = '\ufeff' + rows.map(r => r.map(v => `"${String(v ?? '').replace(/"/g, '""')}"`).join(',')).join('\r\n');
      download(new Blob([csv], { type: 'text/csv;charset=utf-8' }), `${safeName()}_findings.csv`);
      toast('Находки CSV скачаны');
    } else if (kind === 'print') {
      window.print();
    }
  }

  function exportTimelineCsv(records, filename) {
    const headers = ['timestamp', 'artifact', 'action', 'title', 'host', 'user', 'event_id',
      'channel', 'path', 'path2', 'process', 'parent', 'cmdline', 'remote', 'source',
      'severity', 'evidence', 'attrs_json'];
    const quote = value => `"${String(value ?? '').replace(/"/g, '""')}"`;
    const body = records.map(r => [r.timestamp, r.artifact, r.action, r.title, r.host, r.user,
      r.event_id, r.channel, r.path, r.path2, r.process, r.parent, r.cmdline, r.remote,
      r.source, r.severity, r.evidence, JSON.stringify(r.attrs || {})]
      .map(quote).join(',')).join('\r\n');
    download(new Blob(['\ufeff' + headers.map(quote).join(',') + '\r\n' + body],
      { type: 'text/csv;charset=utf-8' }), filename);
  }

  function safeName() {
    return (state.data.meta?.case_name || 'case').replace(/[^\w.-]+/g, '_');
  }

  function download(blob, filename) {
    const a = document.createElement('a');
    a.href = URL.createObjectURL(blob);
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    setTimeout(() => { URL.revokeObjectURL(a.href); a.remove(); }, 500);
  }

  // Host chip delegation (chips are re-rendered only once).
  document.addEventListener('click', (e) => {
    const chip = e.target.closest('.host-chip[data-host]');
    if (!chip) return;
    document.querySelectorAll('.host-chip').forEach(c => c.classList.remove('active'));
    chip.classList.add('active');
    state.host = chip.dataset.host || '';
    state.focusId = null;
    state.fullGraph = false;
    state.highlightNodes = new Set();
    applyFilters({ reheat: true, fit: true });
  });

  // =====================================================================
  // Start
  // =====================================================================
  function showFatal(message) {
    $('loadingSub').textContent = message;
    $('loadingText') && ($('loadingText').textContent = 'Не удалось загрузить граф');
  }

  // Small read-only automation surface for analysts who want to script a
  // case in DevTools or in a report. It never sends data anywhere.
  window.TriageHound = {
    version: '1.7.0',
    state,
    selectNode,
    focusNode,
    pathFrom: (id) => setPathEndpoint('from', id),
    pathTo: (id) => setPathEndpoint('to', id),
    clearPath,
    fit: fitGraph,
    getGraph: () => state.data,
  };

  async function main() {
    bindUI();
    try {
      const data = await loadData();
      boot(data);
    } catch (err) {
      console.error(err);
      $('loadingSub').textContent = String(err.message || err);
      const lt = document.querySelector('.loading-text');
      if (lt) lt.textContent = 'Ошибка загрузки graph.json';
    }
  }

  main();
})();
