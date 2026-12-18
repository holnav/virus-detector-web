// 규칙 엔진: data/rules.json 형식의 규칙을 컴파일하고 텍스트에 적용
import { clip } from './util.js';

export const SEVERITIES = ['critical', 'high', 'medium', 'low', 'info'];

export function compileRules(json) {
  const list = Array.isArray(json) ? json : json.rules || [];
  const compiled = [];
  const errors = [];
  for (const r of list) {
    try {
      if (!r.id || !r.patterns || !r.patterns.length) throw new Error('id/patterns 누락');
      const flags = (r.flags ?? 'i').replace(/[gy]/g, '') + 'g';
      const patterns = r.patterns.map((p) => {
        const src = typeof p === 'string' ? p : p.re;
        const min = typeof p === 'string' ? 1 : p.min || 1;
        return { re: new RegExp(src, flags), min };
      });
      compiled.push({
        id: r.id,
        title: r.title || r.id,
        severity: SEVERITIES.includes(r.severity) ? r.severity : 'medium',
        category: r.category || '기타',
        description: r.description || '',
        scopes: new Set(r.scopes || ['text']),
        exts: r.exts ? new Set(r.exts.map((e) => e.toLowerCase())) : null,
        excludeExts: r.excludeExts ? new Set(r.excludeExts.map((e) => e.toLowerCase())) : null,
        paths: r.paths ? new RegExp(r.paths, 'i') : null,
        match: r.match ?? 'any',
        patterns,
      });
    } catch (e) {
      errors.push(`${r.id || '(이름 없음)'}: ${e.message}`);
    }
  }
  return { rules: compiled, errors };
}

function lineIndex(text) {
  const starts = [0];
  for (let i = text.indexOf('\n'); i !== -1; i = text.indexOf('\n', i + 1)) starts.push(i + 1);
  return starts;
}

function lineOf(starts, idx) {
  let lo = 0;
  let hi = starts.length - 1;
  while (lo < hi) {
    const mid = (lo + hi + 1) >> 1;
    if (starts[mid] <= idx) lo = mid; else hi = mid - 1;
  }
  return lo;
}

function snippet(text, starts, idx, len, withLine) {
  if (withLine) {
    const ln = lineOf(starts, idx);
    const s = starts[ln];
    const e = ln + 1 < starts.length ? starts[ln + 1] - 1 : text.length;
    let from = s;
    let to = e;
    if (to - from > 220) {
      from = Math.max(s, idx - 80);
      to = Math.min(e, idx + Math.max(len, 0) + 120);
    }
    return { line: ln + 1, text: clip((from > s ? '…' : '') + text.slice(from, to).trim() + (to < e ? '…' : ''), 300) };
  }
  const from = Math.max(0, idx - 60);
  const to = Math.min(text.length, idx + len + 100);
  return { text: clip(text.slice(from, to).replace(/\s+/g, ' ').trim(), 300) };
}

/**
 * @param {string} text  검사 대상 텍스트
 * @param {string} scope 'text' | 'strings' | 'vba' | 'pdf'
 * @param {{ext:string, relPath:string}} ctx
 */
export function runRules(ruleset, text, scope, ctx) {
  const out = [];
  if (!text) return out;
  const withLine = scope === 'text' || scope === 'vba';
  let starts = null;
  for (const r of ruleset.rules) {
    if (!r.scopes.has(scope)) continue;
    if (r.exts && !r.exts.has(ctx.ext)) continue;
    if (r.excludeExts && r.excludeExts.has(ctx.ext)) continue;
    if (r.paths && !r.paths.test(ctx.relPath)) continue;

    let satisfied = 0;
    const evid = [];
    for (const p of r.patterns) {
      p.re.lastIndex = 0;
      let count = 0;
      let m;
      const local = [];
      while ((m = p.re.exec(text)) !== null) {
        if (m[0].length === 0) p.re.lastIndex++;
        count++;
        if (local.length < 2) local.push([m.index, m[0].length]);
        if (count >= p.min && local.length >= 2) break;
        if (count > 5000) break;
      }
      if (count >= p.min) {
        satisfied++;
        evid.push(...local);
      } else if (r.match === 'all') {
        break;
      }
    }
    const need = r.match === 'all' ? r.patterns.length : r.match === 'any' ? 1 : Number(r.match) || 1;
    if (satisfied >= need) {
      if (!starts && withLine) starts = lineIndex(text);
      const seen = new Set();
      const evidence = [];
      for (const [idx, len] of evid) {
        const sn = snippet(text, starts, idx, len, withLine);
        const key = sn.line ?? sn.text;
        if (seen.has(key)) continue;
        seen.add(key);
        evidence.push(sn);
        if (evidence.length >= 4) break;
      }
      out.push({ id: r.id, severity: r.severity, category: r.category, title: r.title, description: r.description, evidence });
    }
  }
  return out;
}

// 침해 지표(IOC): URL / IP 주소 수집
const URL_RE = /\b(?:https?|ftp):\/\/[^\s"'<>`)\]}\\|^{]{3,200}/gi;
const IP_RE = /(?<![\d.])(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(?![\d.])/g;
const BENIGN_HOSTS = /^(?:[a-z0-9-]+\.)*(?:w3\.org|schemas\.microsoft\.com|schemas\.openxmlformats\.org|openxmlformats\.org|purl\.org|xml\.org|apache\.org|mozilla\.org|example\.(?:com|org|net)|ns\.adobe\.com|adobe\.com|microsoft\.com|apple\.com|xmlsoap\.org|json-schema\.org|unicode\.org|ietf\.org|creativecommons\.org|opensource\.org|gnu\.org|github\.com|githubusercontent\.com|npmjs\.(?:org|com)|python\.org|digicert\.com|verisign\.com|symantec\.com|globalsign\.(?:com|net)|sectigo\.com|usertrust\.com|comodoca\.com|letsencrypt\.org|localhost)$/i;

function isPublicIp(ip) {
  const [a, b] = ip.split('.').map(Number);
  if (a === 0 || a === 10 || a === 127 || a >= 224) return false;
  if (a === 169 && b === 254) return false;
  if (a === 172 && b >= 16 && b <= 31) return false;
  if (a === 192 && b === 168) return false;
  if (a === 100 && b >= 64 && b <= 127) return false;
  return true;
}

export function extractIocs(text, limit = 25) {
  const urls = new Set();
  const ips = new Set();
  if (!text) return [];
  URL_RE.lastIndex = 0;
  let m;
  while ((m = URL_RE.exec(text)) && urls.size < limit) {
    const u = m[0].replace(/[.,;:]+$/, '');
    const host = (u.split('/')[2] || '').split(':')[0].replace(/^.*@/, '');
    if (!host || BENIGN_HOSTS.test(host)) continue;
    urls.add(u);
  }
  IP_RE.lastIndex = 0;
  while ((m = IP_RE.exec(text)) && ips.size < limit) {
    // 버전 문자열(예: "version 1.2.3.4")은 제외하기 어렵지만 공인 IP만 남겨 노이즈를 줄인다
    if (isPublicIp(m[0])) ips.add(m[0]);
  }
  return [...[...urls].map((v) => ({ type: 'URL', value: v })), ...[...ips].map((v) => ({ type: 'IP', value: v }))];
}
