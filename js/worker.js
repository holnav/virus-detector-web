// 검사 워커: 메인 화면을 멈추지 않도록 파일 분석을 별도 스레드에서 수행
import { compileRules } from './engine/rules.js';
import { createAnalyzer } from './engine/analyze.js';

let analyzer = null;
let maxFileBytes = 200 * 1024 * 1024;

self.onmessage = async (ev) => {
  const msg = ev.data;
  if (msg.type === 'init') {
    try {
      const res = await fetch(new URL('../data/rules.json', import.meta.url), { cache: 'no-cache' });
      if (!res.ok) throw new Error(`규칙 파일을 불러오지 못했습니다 (${res.status})`);
      const base = await res.json();
      const custom = Array.isArray(msg.customRules) ? msg.customRules : [];
      const rs = compileRules([...(base.rules || []), ...custom]);
      maxFileBytes = msg.options.maxFileBytes;
      analyzer = createAnalyzer(rs, msg.options);
      self.postMessage({ type: 'ready', ruleCount: rs.rules.length, ruleErrors: rs.errors, rulesVersion: base.version });
    } catch (e) {
      self.postMessage({ type: 'fatal', error: e.message || String(e) });
    }
    return;
  }
  if (msg.type === 'scan') {
    const { id, file, path } = msg;
    const started = performance.now();
    try {
      const truncated = file.size > maxFileBytes;
      const blob = truncated ? file.slice(0, maxFileBytes) : file;
      const bytes = new Uint8Array(await blob.arrayBuffer());
      const node = await analyzer.analyze(bytes, { name: file.name, path, size: file.size, truncated });
      node.ms = Math.round(performance.now() - started);
      self.postMessage({ type: 'result', id, node });
    } catch (e) {
      self.postMessage({
        type: 'result',
        id,
        node: {
          name: file.name, path, size: file.size, kind: 'error', label: '읽기 실패', findings: [],
          notes: [`파일을 읽지 못했습니다: ${e && e.message ? e.message : e}`],
        },
      });
    }
  }
};
