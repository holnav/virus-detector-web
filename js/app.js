// 메인 화면: 파일 수집 → 워커 풀로 병렬 검사 → 해시 대조 → 결과 표시/보고서
import { finalize, walk, SEV, VERDICTS } from './engine/score.js';
import { compileRules } from './engine/rules.js';
import { makeDemoFiles } from './demo.js';

const APP_VERSION = '1.0.0';
const $ = (id) => document.getElementById(id);
const DEP_RE = /(^|\/)(node_modules|\.git\/objects|venv|\.venv|__pycache__|\.tox|\.mypy_cache|\.gradle|Pods)(\/|$)/;
const LS_RULES = 'wvd.customRules';
const LS_HASHES = 'wvd.customHashes';

const state = {
  hashes: new Map(),
  customHashes: new Map(),
  customRules: [],
  ruleCount: 0,
  rulesVersion: '',
  results: [],
  scanning: false,
  cancel: null,
  filter: 'threats',
  search: '',
  sort: 'risk',
  shown: 200,
  startedAt: 0,
  endedAt: 0,
  totalFiles: 0,
  totalBytes: 0,
  doneBytes: 0,
  cancelled: false,
};

/* ───────────── DOM 도우미 (모든 동적 텍스트는 textContent 로만 넣는다) ───────────── */

function h(tag, attrs = {}, ...kids) {
  const el = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs || {})) {
    if (v == null || v === false) continue;
    if (k === 'class') el.className = v;
    else if (k.startsWith('on') && typeof v === 'function') el.addEventListener(k.slice(2), v);
    else el.setAttribute(k, v === true ? '' : String(v));
  }
  for (const c of kids.flat(Infinity)) {
    if (c == null || c === false) continue;
    el.append(c instanceof Node ? c : document.createTextNode(String(c)));
  }
  return el;
}

function svgIcon(kind) {
  const NS = 'http://www.w3.org/2000/svg';
  const svg = document.createElementNS(NS, 'svg');
  svg.setAttribute('viewBox', '0 0 24 24');
  svg.setAttribute('aria-hidden', 'true');
  const paths = {
    ok: 'M12 2 3 6v6c0 5.5 3.8 10.3 9 11.5 5.2-1.2 9-6 9-11.5V6zm-1.2 14.2-3.6-3.6 1.4-1.4 2.2 2.2 5-5 1.4 1.4z',
    warn: 'M12 2 1 21h22zm-1 7h2v6h-2zm0 8h2v2h-2z',
    bad: 'M12 2 3 6v6c0 5.5 3.8 10.3 9 11.5 5.2-1.2 9-6 9-11.5V6zm-1 5h2v7h-2zm0 9h2v2h-2z',
    scan: 'M10 2a8 8 0 0 1 6.3 12.9l5.4 5.4-1.4 1.4-5.4-5.4A8 8 0 1 1 10 2zm0 2a6 6 0 1 0 0 12 6 6 0 0 0 0-12z',
  };
  const p = document.createElementNS(NS, 'path');
  p.setAttribute('d', paths[kind]);
  p.setAttribute('fill', 'currentColor');
  svg.append(p);
  return svg;
}

function toast(msg, ms = 2600) {
  const t = h('div', { class: 'toast', role: 'status' }, msg);
  document.body.append(t);
  setTimeout(() => t.remove(), ms);
}

const fmtSize = (n) => {
  if (n == null) return '';
  if (n < 1024) return `${n} B`;
  const u = ['KB', 'MB', 'GB', 'TB'];
  let i = -1;
  do { n /= 1024; i++; } while (n >= 1024 && i < u.length - 1);
  return `${n.toFixed(n < 10 ? 1 : 0)} ${u[i]}`;
};
const fmtTime = (ms) => (ms < 1000 ? `${Math.round(ms)}ms` : ms < 60000 ? `${(ms / 1000).toFixed(1)}초` : `${Math.floor(ms / 60000)}분 ${Math.round((ms % 60000) / 1000)}초`);
const verdictOf = (lv) => VERDICTS[lv] || VERDICTS[0];

/* ───────────── 데이터베이스 ───────────── */

function parseHashList(text, map, source) {
  let n = 0;
  for (const raw of text.split(/\r?\n/)) {
    const line = raw.trim();
    if (!line || line.startsWith('#')) continue;
    const parts = line.split(/[\s,;]+/);
    const hsh = parts[0].toLowerCase();
    if (/^[0-9a-f]{64}$/.test(hsh)) {
      map.set(hsh, parts.slice(1).join(' ') || source);
      n++;
    }
  }
  return n;
}

async function loadDatabases() {
  try {
    const res = await fetch('data/hashes.txt', { cache: 'no-cache' });
    if (res.ok) parseHashList(await res.text(), state.hashes, '기본 데이터베이스');
  } catch { /* 오프라인 등 */ }
  try {
    const res = await fetch('data/rules.json', { cache: 'no-cache' });
    const json = await res.json();
    state.ruleCount = (json.rules || []).length;
    state.rulesVersion = json.version || '';
  } catch { /* 무시 */ }
  try {
    const r = localStorage.getItem(LS_RULES);
    if (r) state.customRules = JSON.parse(r);
    const hs = localStorage.getItem(LS_HASHES);
    if (hs) parseHashList(hs, state.customHashes, '사용자 해시 목록');
  } catch { /* 저장소 접근 불가 */ }
  renderDbInfo();
}

function renderDbInfo() {
  const info = $('db-info');
  info.replaceChildren(
    h('div', {}, `기본 규칙 ${state.ruleCount.toLocaleString()}개`, state.rulesVersion ? ` (버전 ${state.rulesVersion})` : '', ` · 악성 해시 ${state.hashes.size.toLocaleString()}개`),
    (state.customRules.length || state.customHashes.size)
      ? h('div', {}, `사용자 규칙 ${state.customRules.length}개 · 사용자 해시 ${state.customHashes.size.toLocaleString()}개`)
      : null,
  );
  $('foot-db').textContent = `웹 바이러스 검사기 v${APP_VERSION} · 규칙 ${state.ruleCount + state.customRules.length}개 · 해시 ${(state.hashes.size + state.customHashes.size).toLocaleString()}개`;
}

/* ───────────── 파일 수집 ───────────── */

function readEntryFile(entry) {
  return new Promise((res, rej) => entry.file(res, rej));
}
function readAllEntries(reader) {
  return new Promise((res, rej) => reader.readEntries(res, rej));
}

async function collectFromDrop(dt) {
  // DataTransfer 는 이벤트가 끝나면 비워지므로 entry 를 먼저 모두 꺼내 둔다
  const entries = [...dt.items].filter((i) => i.kind === 'file').map((i) => (i.webkitGetAsEntry ? i.webkitGetAsEntry() : null)).filter(Boolean);
  const plain = [...dt.files];
  if (!entries.length) return plain.map((f) => ({ file: f, path: f.name }));
  const out = [];
  const walkEntry = async (entry) => {
    if (entry.isFile) {
      try {
        out.push({ file: await readEntryFile(entry), path: entry.fullPath.replace(/^\//, '') });
      } catch { /* 권한 없는 파일 */ }
    } else if (entry.isDirectory) {
      const reader = entry.createReader();
      for (;;) {
        let batch;
        try { batch = await readAllEntries(reader); } catch { break; }
        if (!batch.length) break;
        for (const e of batch) await walkEntry(e);
      }
    }
  };
  for (const e of entries) await walkEntry(e);
  return out;
}

function readOptions() {
  const mb = Math.max(1, Math.min(2048, Number($('opt-maxsize').value) || 200));
  const depth = Math.max(0, Math.min(8, Number($('opt-depth').value) || 0));
  return {
    maxFileBytes: mb * 1024 * 1024,
    scanArchives: depth > 0,
    maxDepth: depth,
    skipDeps: $('opt-skipdeps').checked,
  };
}

/* ───────────── 검사 실행 ───────────── */

function spawnWorker(options) {
  return new Promise((resolve, reject) => {
    const w = new Worker(new URL('./worker.js', import.meta.url), { type: 'module' });
    const timer = setTimeout(() => { w.terminate(); reject(new Error('검사 엔진을 시작하지 못했습니다 (시간 초과)')); }, 20000);
    w.onmessage = (ev) => {
      if (ev.data.type === 'ready') {
        clearTimeout(timer);
        if (ev.data.ruleErrors?.length) console.warn('규칙 오류', ev.data.ruleErrors);
        resolve(w);
      } else if (ev.data.type === 'fatal') {
        clearTimeout(timer);
        w.terminate();
        reject(new Error(ev.data.error));
      }
    };
    w.onerror = (e) => {
      clearTimeout(timer);
      w.terminate();
      reject(new Error(e.message || '이 브라우저는 모듈 워커를 지원하지 않습니다. 최신 Chrome, Edge, Safari, Firefox 를 사용해 주세요.'));
    };
    w.postMessage({ type: 'init', options, customRules: state.customRules });
  });
}

function applyHashes(node) {
  walk(node, (n) => {
    if (!n.sha256) return;
    const src = state.customHashes.get(n.sha256) || state.hashes.get(n.sha256);
    if (src) {
      n.findings.unshift({
        id: 'HASH-MATCH', severity: 'critical', category: '알려진 악성코드',
        title: '알려진 악성코드와 지문(SHA-256)이 일치',
        description: `악성코드 데이터베이스에 등록된 파일과 정확히 같은 파일입니다. (${src})`,
      });
    }
  });
}

async function startScan(items) {
  if (state.scanning) { toast('이미 검사 중입니다.'); return; }
  const opts = readOptions();
  const all = items.length;
  if (opts.skipDeps) items = items.filter((i) => !DEP_RE.test(i.path));
  if (!items.length) { toast(all ? '의존성 폴더를 제외하니 검사할 파일이 없습니다.' : '검사할 파일이 없습니다.'); return; }

  Object.assign(state, {
    scanning: true, cancelled: false, results: [], shown: 200, filter: 'threats', search: '',
    startedAt: performance.now(), endedAt: 0, totalFiles: items.length, doneBytes: 0,
    totalBytes: items.reduce((s, i) => s + i.file.size, 0),
  });
  $('search').value = '';
  $('progress').hidden = false;
  $('results').hidden = false;
  $('intake').classList.add('busy');
  setButtons(true);
  renderProgress('');
  renderAll();
  $('progress').scrollIntoView({ behavior: 'smooth', block: 'nearest' });

  const n = Math.max(1, Math.min((navigator.hardwareConcurrency || 4) - 1, 6, items.length));
  const live = new Set();
  let next = 0;
  let finished = false;
  const finish = () => {
    if (finished) return;
    finished = true;
    for (const w of live) w.terminate();
    state.scanning = false;
    state.endedAt = performance.now();
    $('progress').hidden = true;
    $('intake').classList.remove('busy');
    setButtons(false);
    renderAll();
  };
  state.cancel = () => { state.cancelled = true; finish(); toast('검사를 중지했습니다.'); };

  const loop = async () => {
    let w = await spawnWorker(opts);
    live.add(w);
    while (!state.cancelled && next < items.length) {
      const id = next++;
      const it = items[id];
      renderProgress(it.path);
      const timeoutMs = 60000 + (it.file.size / 1048576) * 3000;
      let node = await new Promise((resolve) => {
        const timer = setTimeout(() => resolve(null), timeoutMs);
        w.onmessage = (ev) => { if (ev.data.type === 'result') { clearTimeout(timer); resolve(ev.data.node); } };
        w.onerror = (ev) => { ev.preventDefault?.(); clearTimeout(timer); resolve(null); };
        w.postMessage({ type: 'scan', id, file: it.file, path: it.path });
      });
      if (state.cancelled) return;
      if (!node) {
        // 시간 초과나 메모리 부족으로 워커가 죽은 경우: 새 워커로 교체
        live.delete(w);
        w.terminate();
        node = { name: it.file.name, path: it.path, size: it.file.size, kind: 'error', label: '검사 실패', findings: [], notes: ['검사 시간이 초과되었거나 메모리가 부족해 검사하지 못했습니다. 파일 크기 제한을 낮춰 보세요.'] };
        w = await spawnWorker(opts);
        live.add(w);
      }
      applyHashes(node);
      finalize(node);
      state.results.push(node);
      state.doneBytes += it.file.size;
      scheduleRender();
    }
  };

  try {
    await Promise.all(Array.from({ length: n }, loop));
  } catch (e) {
    state.cancelled = true;
    toast(`오류: ${e.message}`, 6000);
    console.error(e);
  }
  finish();
}

function setButtons(disabled) {
  for (const id of ['pick-folder', 'pick-files', 'demo', 'load-rules', 'load-hashes', 'clear-custom']) $(id).disabled = disabled;
}

let renderQueued = false;
let lastRender = 0;
function scheduleRender() {
  if (renderQueued) return;
  renderQueued = true;
  const wait = Math.max(0, 400 - (performance.now() - lastRender));
  setTimeout(() => requestAnimationFrame(() => {
    renderQueued = false;
    lastRender = performance.now();
    renderProgress();
    renderAll();
  }), wait);
}

function renderProgress(current) {
  const done = state.results.length;
  const pct = state.totalBytes ? (state.doneBytes / state.totalBytes) * 100 : (done / Math.max(1, state.totalFiles)) * 100;
  $('prog-bar').style.width = `${Math.min(100, pct).toFixed(1)}%`;
  $('prog-count').textContent = ` ${done.toLocaleString()} / ${state.totalFiles.toLocaleString()}개 파일 · ${fmtSize(state.doneBytes)} / ${fmtSize(state.totalBytes)}`;
  if (current != null) $('prog-file').textContent = current;
}

/* ───────────── 결과 렌더링 ───────────── */

function counts() {
  const c = { files: state.results.length, inner: 0, bytes: 0, lv: [0, 0, 0, 0, 0] };
  for (const r of state.results) {
    c.bytes += r.size || 0;
    c.lv[r.aggLevel || 0]++;
    walk(r, (_, d) => { if (d > 0) c.inner++; });
  }
  return c;
}

function renderAll() {
  const c = counts();
  renderVerdict(c);
  renderStats(c);
  renderFilters(c);
  renderList();
}

function renderVerdict(c) {
  const el = $('verdict');
  const top = c.lv[4] ? 4 : c.lv[3] ? 3 : c.lv[2] ? 2 : c.lv[1] ? 1 : 0;
  const elapsed = (state.endedAt || performance.now()) - state.startedAt;
  let title;
  let desc;
  let icon;
  if (state.scanning) {
    title = '검사 중입니다…';
    desc = `지금까지 ${c.files.toLocaleString()}개 파일을 검사했습니다.` + (c.lv[4] + c.lv[3] ? ` 위험 파일 ${c.lv[4] + c.lv[3]}개를 발견했습니다.` : '');
    icon = 'scan';
  } else if (top === 4) {
    title = `악성코드로 의심되는 파일 ${c.lv[4]}개를 발견했습니다`;
    desc = '해당 파일을 실행하거나 열지 마세요. 아래 목록에서 탐지 이유를 확인하고, 필요하면 삭제하거나 백신으로 정밀 검사하세요.';
    icon = 'bad';
  } else if (top === 3) {
    title = `위험한 파일 ${c.lv[3]}개를 발견했습니다`;
    desc = '악성 행위로 이어질 수 있는 코드나 구조가 있습니다. 출처를 확인하기 전에는 실행하지 마세요.';
    icon = 'bad';
  } else if (top === 2) {
    title = `의심스러운 파일 ${c.lv[2]}개가 있습니다`;
    desc = '정상 프로그램일 수도 있지만 확인이 필요한 요소가 있습니다.';
    icon = 'warn';
  } else if (top === 1) {
    title = '큰 위험은 발견되지 않았습니다';
    desc = `참고할 만한 특징이 있는 파일이 ${c.lv[1]}개 있습니다.`;
    icon = 'ok';
  } else {
    title = '위험 요소가 발견되지 않았습니다';
    desc = '알려진 악성코드나 의심스러운 패턴이 없습니다. (정적 분석의 한계로 100% 안전을 보장하지는 않습니다)';
    icon = 'ok';
  }
  if (state.cancelled) desc = `검사가 중간에 중지되었습니다. ${desc}`;
  el.className = `card verdict lv-${state.scanning ? 1 : top}`;
  el.replaceChildren(
    h('div', { class: 'v-icon' }, svgIcon(icon)),
    h('div', {}, h('h2', {}, title), h('p', {}, desc, state.scanning ? '' : ` · 소요 시간 ${fmtTime(elapsed)}`)),
  );
}

function renderStats(c) {
  const stat = (num, lbl, lv) => h('div', { class: `stat${lv != null ? ` lv-${lv}` : ''}` }, h('div', { class: 'num' }, num), h('div', { class: 'lbl' }, lbl));
  $('stats').replaceChildren(
    stat(c.files.toLocaleString(), c.inner ? `검사한 파일 (+내부 ${c.inner.toLocaleString()})` : '검사한 파일'),
    stat(fmtSize(c.bytes), '총 용량'),
    stat(c.lv[4], '악성', 4),
    stat(c.lv[3], '위험', 3),
    stat(c.lv[2], '의심', 2),
    stat(c.lv[1], '주의', 1),
  );
}

const FILTERS = [
  { key: 'threats', label: '위협 전체', test: (r) => r.aggLevel >= 1, count: (c) => c.lv[1] + c.lv[2] + c.lv[3] + c.lv[4] },
  { key: '4', label: '악성', test: (r) => r.aggLevel === 4, count: (c) => c.lv[4] },
  { key: '3', label: '위험', test: (r) => r.aggLevel === 3, count: (c) => c.lv[3] },
  { key: '2', label: '의심', test: (r) => r.aggLevel === 2, count: (c) => c.lv[2] },
  { key: '1', label: '주의', test: (r) => r.aggLevel === 1, count: (c) => c.lv[1] },
  { key: '0', label: '정상', test: (r) => !r.aggLevel, count: (c) => c.lv[0] },
  { key: 'all', label: '모든 파일', test: () => true, count: (c) => c.files },
];

function renderFilters(c) {
  $('filters').replaceChildren(...FILTERS.map((f) => h('button', {
    type: 'button', class: 'chip', role: 'tab', 'aria-selected': String(state.filter === f.key),
    onclick: () => { state.filter = f.key; state.shown = 200; renderFilters(counts()); renderList(); },
  }, f.label, h('span', { class: 'n' }, f.count(c).toLocaleString()))));
}

function matchesSearch(node, q) {
  if (!q) return true;
  let hit = false;
  walk(node, (n) => {
    if (hit) return;
    if (n.path.toLowerCase().includes(q)) hit = true;
    else if (n.findings.some((f) => f.title.toLowerCase().includes(q) || f.id.toLowerCase().includes(q) || (f.category || '').toLowerCase().includes(q))) hit = true;
  });
  return hit;
}

function renderList() {
  const f = FILTERS.find((x) => x.key === state.filter) || FILTERS[0];
  const q = state.search.trim().toLowerCase();
  let rows = state.results.filter((r) => f.test(r) && matchesSearch(r, q));
  if (state.sort === 'risk') rows.sort((a, b) => (b.aggLevel - a.aggLevel) || (b.aggScore - a.aggScore) || a.path.localeCompare(b.path));
  else if (state.sort === 'path') rows.sort((a, b) => a.path.localeCompare(b.path));
  else rows.sort((a, b) => (b.size || 0) - (a.size || 0));
  const list = $('list');
  if (!rows.length) {
    list.replaceChildren(h('div', { class: 'empty' }, state.scanning ? '검사 결과를 기다리는 중…' : state.results.length ? (state.filter === 'threats' ? '위협이 발견된 파일이 없습니다. "모든 파일" 을 눌러 전체 목록을 볼 수 있습니다.' : '조건에 맞는 파일이 없습니다.') : ''));
    $('list-more').hidden = true;
    return;
  }
  // 열려 있던 상세 보기는 유지
  const open = new Set([...list.querySelectorAll(':scope > .row.open')].map((r) => r.dataset.path));
  list.replaceChildren(...rows.slice(0, state.shown).map((r) => rowEl(r, open.has(r.path))));
  $('list-more').hidden = rows.length <= state.shown;
  $('more').textContent = `더 보기 (${(rows.length - state.shown).toLocaleString()}개 남음)`;
}

function summaryLine(node) {
  const parts = [node.label || node.kind];
  const fs = [...(node.findings || [])].filter((f) => f.severity !== 'info').sort((a, b) => SEV[b.severity].rank - SEV[a.severity].rank);
  if (fs.length) parts.push(fs.slice(0, 2).map((f) => f.title).join(', ') + (fs.length > 2 ? ` 외 ${fs.length - 2}건` : ''));
  if (node.children?.length) {
    let total = 0;
    let bad = 0;
    walk(node, (n, d) => { if (d > 0) { total++; if (n.level >= 2) bad++; } });
    parts.push(bad ? `내부 ${total}개 중 ${bad}개 위험` : `내부 파일 ${total}개`);
  }
  return parts.join(' · ');
}

function rowEl(node, startOpen = false) {
  const lv = node.aggLevel || 0;
  const v = verdictOf(lv);
  const head = h('div', { class: 'row-head', tabindex: '0', role: 'button', 'aria-expanded': 'false' },
    h('span', { class: `badge lv-${lv}` }, node.kind === 'error' ? '실패' : v.label),
    h('div', { class: 'row-path' },
      h('div', { class: 'p', title: node.path }, h('bdi', {}, node.path)),
      h('div', { class: 't' }, summaryLine(node))),
    h('div', { class: 'row-meta' }, fmtSize(node.size)));
  const row = h('div', { class: 'row', 'data-path': node.path }, head);
  let detail = null;
  const toggle = () => {
    const open = !row.classList.contains('open');
    row.classList.toggle('open', open);
    head.setAttribute('aria-expanded', String(open));
    if (open && !detail) { detail = detailEl(node); row.append(detail); }
    if (detail) detail.hidden = !open;
  };
  head.addEventListener('click', toggle);
  head.addEventListener('keydown', (e) => { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); toggle(); } });
  if (startOpen) toggle();
  return row;
}

const INFO_LABELS = {
  app: '문서 종류', container: '컨테이너', arch: '아키텍처', type: '종류', subsystem: '서브시스템', compiled: '컴파일 날짜', signed: '코드 서명',
  dotnet: '.NET', imports: '가져오는 라이브러리', sections: '섹션', dylibs: '연결 라이브러리', entropy: '엔트로피', macros: '매크로 모듈 수',
  streams: '내부 스트림', keywords: 'PDF 주요 키워드', pages: '페이지 수', entries: '압축 내 파일 수', permissions: '앱 권한', note: '참고',
};

function infoValue(k, v) {
  if (typeof v === 'boolean') return k === 'signed' ? (v ? '있음 (유효성은 확인하지 않음)' : '없음') : v ? '예' : '아니요';
  if (Array.isArray(v)) {
    const s = v.join(', ');
    return s.length > 600 ? `${s.slice(0, 600)}… (총 ${v.length}개)` : s;
  }
  return String(v);
}

function detailEl(node) {
  const box = h('div', { class: 'detail' });
  const kv = h('dl', { class: 'kv' });
  const add = (k, v) => kv.append(h('dt', {}, k), h('dd', {}, v));
  add('경로', node.path);
  add('형식', node.label || node.kind);
  add('크기', `${fmtSize(node.size)} (${(node.size || 0).toLocaleString()} 바이트)`);
  if (node.sha256 && /^[0-9a-f]{64}$/.test(node.sha256)) {
    add('SHA-256', h('span', {},
      h('span', { class: 'mono' }, node.sha256), ' ',
      h('a', { href: `https://www.virustotal.com/gui/file/${node.sha256}`, target: '_blank', rel: 'noopener noreferrer' }, 'VirusTotal 에서 조회'),
      ' ',
      h('a', { href: '#', onclick: (e) => { e.preventDefault(); navigator.clipboard?.writeText(node.sha256).then(() => toast('해시를 복사했습니다.')); } }, '복사')));
  }
  if (node.score != null) add('위험 점수', `${node.score} / 100 (${verdictOf(node.level).label})`);
  for (const [k, v] of Object.entries(node.info || {})) {
    if (v == null || (Array.isArray(v) && !v.length)) continue;
    add(INFO_LABELS[k] || k, infoValue(k, v));
  }
  box.append(kv);

  const fs = [...(node.findings || [])].sort((a, b) => SEV[b.severity].rank - SEV[a.severity].rank);
  if (fs.length) {
    box.append(h('div', { class: 'sub-h' }, `탐지 항목 ${fs.length}건`));
    box.append(h('ul', { class: 'findings' }, fs.map((f) => h('li', { class: `finding sev-${f.severity}` },
      h('div', { class: 'finding-head' },
        h('span', { class: `sev sev-${f.severity}` }, SEV[f.severity].label),
        h('strong', {}, f.title),
        h('span', { class: 'cat' }, f.category),
        h('span', { class: 'id' }, f.id)),
      f.description ? h('p', {}, f.description) : null,
      f.evidence?.length ? h('ul', { class: 'evidence' }, f.evidence.map((e) => h('li', {}, e.line ? h('span', { class: 'ln' }, `${e.line}행`) : null, e.text))) : null))));
  } else if (!node.children?.length) {
    box.append(h('p', { class: 'muted small' }, '이 파일에서는 탐지된 항목이 없습니다.'));
  }
  if (node.notes?.length) {
    box.append(h('div', { class: 'sub-h' }, '참고'), h('ul', { class: 'notes' }, node.notes.map((n) => h('li', {}, n))));
  }
  if (node.iocs?.length) {
    box.append(h('div', { class: 'sub-h' }, '발견된 외부 주소 (IOC)'), h('div', { class: 'iocs' }, node.iocs.map((i) => h('span', { class: 'ioc', title: i.type }, i.value))));
  }
  if (node.extracted?.text) {
    const d = h('details', {}, h('summary', { class: 'sub-h' }, `${node.extracted.label} 보기`), h('pre', { class: 'code' }, node.extracted.text));
    box.append(d);
  }
  if (node.children?.length) {
    const kids = [...node.children].sort((a, b) => (b.aggLevel - a.aggLevel) || a.path.localeCompare(b.path));
    const risky = kids.filter((k) => k.aggLevel >= 1);
    const clean = kids.filter((k) => !k.aggLevel);
    box.append(h('div', { class: 'sub-h' }, `내부 파일 ${kids.length}개`));
    const wrap = h('div', { class: 'children' }, risky.slice(0, 300).map((k) => rowEl(k)));
    if (risky.length > 300) wrap.append(h('p', { class: 'muted small' }, `…외 ${risky.length - 300}개 (JSON 결과에 모두 포함)`));
    if (clean.length) {
      const btn = h('button', { type: 'button', class: 'btn small ghost' }, `정상 파일 ${clean.length}개 보기`);
      btn.addEventListener('click', () => {
        btn.replaceWith(...clean.slice(0, 500).map((k) => rowEl(k)));
      });
      wrap.append(h('div', { class: 'list-more' }, btn));
    }
    box.append(wrap);
  }
  return box;
}

/* ───────────── 내보내기 ───────────── */

function download(name, text, type) {
  const url = URL.createObjectURL(new Blob([text], { type }));
  const a = h('a', { href: url, download: name });
  document.body.append(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 5000);
}

function stamp() {
  const d = new Date();
  const p = (n) => String(n).padStart(2, '0');
  return `${d.getFullYear()}${p(d.getMonth() + 1)}${p(d.getDate())}-${p(d.getHours())}${p(d.getMinutes())}`;
}

function exportJSON() {
  const c = counts();
  const doc = {
    tool: 'Web Virus Detector', version: APP_VERSION, rulesVersion: state.rulesVersion, generatedAt: new Date().toISOString(),
    summary: { files: c.files, innerFiles: c.inner, bytes: c.bytes, malicious: c.lv[4], dangerous: c.lv[3], suspicious: c.lv[2], notice: c.lv[1], clean: c.lv[0], cancelled: state.cancelled },
    results: state.results,
  };
  download(`scan-result-${stamp()}.json`, JSON.stringify(doc, null, 1), 'application/json');
}

const esc = (s) => String(s ?? '').replace(/[&<>"']/g, (ch) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[ch]));

function exportHTML() {
  const c = counts();
  const colors = ['#1d8a55', '#2f6fd6', '#c98a04', '#e2541b', '#c4231b'];
  const sevColor = { critical: colors[4], high: colors[3], medium: colors[2], low: colors[1], info: '#6b7280' };
  const flagged = [];
  for (const r of state.results) walk(r, (n) => { if (n.findings?.length && n.level >= 1) flagged.push(n); });
  flagged.sort((a, b) => (b.level - a.level) || (b.score - a.score));
  const rows = flagged.map((n) => `
    <section class="f" style="border-left-color:${colors[n.level]}">
      <div class="h"><span class="b" style="background:${colors[n.level]}">${esc(verdictOf(n.level).label)}</span> <code>${esc(n.path)}</code></div>
      <div class="m">${esc(n.label)} · ${esc(fmtSize(n.size))}${n.sha256 ? ` · SHA-256 <code>${esc(n.sha256)}</code>` : ''}</div>
      <ul>${[...n.findings].sort((a, b) => SEV[b.severity].rank - SEV[a.severity].rank).map((f) => `
        <li><span class="s" style="color:${sevColor[f.severity]}">[${esc(SEV[f.severity].label)}]</span> <b>${esc(f.title)}</b> <small>${esc(f.category)} · ${esc(f.id)}</small>
        ${f.description ? `<div class="d">${esc(f.description)}</div>` : ''}
        ${(f.evidence || []).map((e) => `<pre>${e.line ? `${esc(e.line)}행: ` : ''}${esc(e.text)}</pre>`).join('')}</li>`).join('')}
      </ul>
    </section>`).join('');
  const html = `<!DOCTYPE html><html lang="ko"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'">
<title>검사 보고서 ${esc(stamp())}</title><style>
body{font:14px/1.55 -apple-system,"Apple SD Gothic Neo","Noto Sans KR","Malgun Gothic",sans-serif;max-width:1000px;margin:30px auto;padding:0 20px;color:#16181d}
h1{font-size:22px}table{border-collapse:collapse}td{padding:4px 14px 4px 0}.f{border:1px solid #e3e6eb;border-left:5px solid;border-radius:10px;padding:12px 16px;margin:12px 0}
.b{color:#fff;font-weight:700;font-size:12px;padding:2px 8px;border-radius:6px}.m{color:#5d6472;font-size:12.5px;margin:4px 0;word-break:break-all}code{font-size:12.5px;word-break:break-all}
li{margin:8px 0}.d{color:#5d6472}pre{background:#f0f2f5;padding:6px 8px;border-radius:6px;white-space:pre-wrap;word-break:break-all;font-size:12px;margin:4px 0}small{color:#5d6472}
</style></head><body>
<h1>웹 바이러스 검사기 · 검사 보고서</h1>
<table><tr><td>생성 시각</td><td>${esc(new Date().toLocaleString('ko-KR'))}</td></tr>
<tr><td>검사한 파일</td><td>${c.files.toLocaleString()}개 (압축/내장 파일 ${c.inner.toLocaleString()}개 별도) · ${esc(fmtSize(c.bytes))}</td></tr>
<tr><td>판정</td><td>악성 ${c.lv[4]} · 위험 ${c.lv[3]} · 의심 ${c.lv[2]} · 주의 ${c.lv[1]} · 정상 ${c.lv[0]}${state.cancelled ? ' (중간에 중지됨)' : ''}</td></tr>
<tr><td>규칙 버전</td><td>${esc(state.rulesVersion)} · 엔진 v${APP_VERSION}</td></tr></table>
<h2>탐지된 파일 (${flagged.length})</h2>${rows || '<p>탐지된 항목이 없습니다.</p>'}
<p><small>이 보고서는 브라우저 기반 정적 분석 결과이며 상용 백신의 정밀 검사를 대체하지 않습니다.</small></p>
</body></html>`;
  download(`scan-report-${stamp()}.html`, html, 'text/html');
}

/* ───────────── 사용자 규칙/해시 ───────────── */

async function loadCustomRules(file) {
  try {
    const json = JSON.parse(await file.text());
    const list = Array.isArray(json) ? json : json.rules;
    if (!Array.isArray(list)) throw new Error('rules 배열이 없습니다');
    const { rules, errors } = compileRules(list);
    if (!rules.length) throw new Error(errors[0] || '유효한 규칙이 없습니다');
    const ids = new Set(list.map((r) => r.id));
    state.customRules = [...state.customRules.filter((r) => !ids.has(r.id)), ...list.filter((r) => rules.some((c) => c.id === r.id))];
    try { localStorage.setItem(LS_RULES, JSON.stringify(state.customRules)); } catch { /* 용량 초과 */ }
    toast(`규칙 ${rules.length}개를 추가했습니다.${errors.length ? ` (오류 ${errors.length}개 제외)` : ''}`);
    renderDbInfo();
  } catch (e) {
    toast(`규칙 파일 오류: ${e.message}`, 5000);
  }
}

async function loadCustomHashes(file) {
  const text = await file.text();
  const n = parseHashList(text, state.customHashes, file.name);
  if (!n) { toast('SHA-256 해시를 찾지 못했습니다. 한 줄에 하나씩 64자리 16진수로 적어 주세요.', 5000); return; }
  try {
    const all = [...state.customHashes.entries()].map(([k, v]) => `${k} ${v}`).join('\n');
    if (all.length < 4 * 1024 * 1024) localStorage.setItem(LS_HASHES, all);
  } catch { /* 용량 초과 */ }
  toast(`해시 ${n.toLocaleString()}개를 추가했습니다.`);
  renderDbInfo();
}

/* ───────────── 이벤트 연결 ───────────── */

function bind() {
  $('pick-folder').addEventListener('click', () => $('folder-input').click());
  $('pick-files').addEventListener('click', () => $('file-input').click());
  $('folder-input').addEventListener('change', (e) => {
    const items = [...e.target.files].map((f) => ({ file: f, path: f.webkitRelativePath || f.name }));
    e.target.value = '';
    startScan(items);
  });
  $('file-input').addEventListener('change', (e) => {
    const items = [...e.target.files].map((f) => ({ file: f, path: f.name }));
    e.target.value = '';
    startScan(items);
  });
  $('demo').addEventListener('click', () => startScan(makeDemoFiles()));
  $('cancel').addEventListener('click', () => state.cancel && state.cancel());
  $('search').addEventListener('input', (e) => { state.search = e.target.value; state.shown = 200; renderList(); });
  $('sort').addEventListener('change', (e) => { state.sort = e.target.value; renderList(); });
  $('more').addEventListener('click', () => { state.shown += 200; renderList(); });
  $('export-json').addEventListener('click', exportJSON);
  $('export-html').addEventListener('click', exportHTML);
  $('load-rules').addEventListener('click', () => $('rules-input').click());
  $('load-hashes').addEventListener('click', () => $('hashes-input').click());
  $('rules-input').addEventListener('change', (e) => { const f = e.target.files[0]; e.target.value = ''; if (f) loadCustomRules(f); });
  $('hashes-input').addEventListener('change', (e) => { const f = e.target.files[0]; e.target.value = ''; if (f) loadCustomHashes(f); });
  $('clear-custom').addEventListener('click', () => {
    state.customRules = [];
    state.customHashes.clear();
    try { localStorage.removeItem(LS_RULES); localStorage.removeItem(LS_HASHES); } catch { /* 무시 */ }
    renderDbInfo();
    toast('사용자 규칙과 해시 목록을 지웠습니다.');
  });

  // 드래그 앤 드롭 (페이지 어디에나)
  const overlay = $('drag-overlay');
  let depth = 0;
  const hasFiles = (e) => [...(e.dataTransfer?.types || [])].includes('Files');
  window.addEventListener('dragenter', (e) => { if (!hasFiles(e)) return; e.preventDefault(); depth++; overlay.hidden = false; });
  window.addEventListener('dragover', (e) => { if (!hasFiles(e)) return; e.preventDefault(); e.dataTransfer.dropEffect = 'copy'; });
  window.addEventListener('dragleave', (e) => { if (!hasFiles(e)) return; depth = Math.max(0, depth - 1); if (!depth) overlay.hidden = true; });
  window.addEventListener('drop', async (e) => {
    if (!hasFiles(e)) return;
    e.preventDefault();
    depth = 0;
    overlay.hidden = true;
    if (state.scanning) { toast('이미 검사 중입니다.'); return; }
    toast('파일 목록을 읽는 중…', 1500);
    const items = await collectFromDrop(e.dataTransfer);
    startScan(items);
  });
  $('intake').addEventListener('keydown', (e) => { if (e.target === $('intake') && (e.key === 'Enter' || e.key === ' ')) { e.preventDefault(); $('folder-input').click(); } });

  window.addEventListener('beforeunload', (e) => { if (state.scanning) { e.preventDefault(); e.returnValue = ''; } });
}

function checkSupport() {
  const missing = [];
  if (!('DecompressionStream' in window)) missing.push('압축 해제(DecompressionStream)');
  if (!window.crypto?.subtle) missing.push('해시 계산(Web Crypto — HTTPS 에서만 동작)');
  if (!('Worker' in window)) missing.push('Web Worker');
  if (missing.length) toast(`이 브라우저에서 일부 기능을 쓸 수 없습니다: ${missing.join(', ')}. 최신 Chrome·Edge·Safari·Firefox 를 사용해 주세요.`, 9000);
}

bind();
checkSupport();
loadDatabases();
