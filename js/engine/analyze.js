// 분석 진입점: 파일 형식을 판별하고 알맞은 분석기를 실행한 뒤, 내장/압축된 파일을 재귀적으로 검사한다
import { sha256Hex, extOf, baseName, decodeText, extractStrings, indexOfBytes, asciiBytes, inflate, finding } from './util.js';
import { detectKind, KIND_LABEL, nameChecks } from './filetype.js';
import { runRules, extractIocs } from './rules.js';
import { analyzePE, analyzeELF, analyzeMachO } from './binaries.js';
import { analyzeOLE } from './ole.js';
import { analyzePDF, analyzeRTF, analyzeLNK, analyzeOneNote } from './docs.js';
import { listZip, readZipEntry, listTar, containerChecks } from './archives.js';

const TEXT_MAX = 20 * 1024 * 1024;
const DOS_MSG = asciiBytes('This program cannot be run in DOS mode');

export const DEFAULT_OPTIONS = {
  scanArchives: true,
  maxDepth: 4,
  maxArchiveBytes: 1024 * 1024 * 1024,
  maxEntryBytes: 200 * 1024 * 1024,
  maxEntries: 20000,
};

export function createAnalyzer(ruleset, options = {}) {
  const opts = { ...DEFAULT_OPTIONS, ...options };
  return {
    async analyze(bytes, meta) {
      const ctx = { ruleset, opts, budget: { bytes: opts.maxArchiveBytes, entries: opts.maxEntries } };
      return analyzeNode(bytes, { relPath: meta.path, ...meta }, ctx, 0);
    },
  };
}

async function analyzeNode(bytes, meta, ctx, depth) {
  const name = baseName(meta.name || meta.path);
  const kind = detectKind(bytes);
  const node = {
    name,
    path: meta.path,
    size: meta.size ?? bytes.length,
    kind,
    label: KIND_LABEL[kind] || kind,
    findings: [],
    children: [],
    iocs: [],
    info: {},
    notes: [],
  };
  if (meta.truncated) {
    node.notes.push(`파일이 커서 앞부분 ${Math.round(bytes.length / 1048576)}MB 만 검사했습니다 (해시 대조 생략).`);
  } else {
    node.sha256 = await sha256Hex(bytes);
  }
  const ext = extOf(name);
  const rctx = { ext, relPath: meta.relPath || name };
  const iocSet = new Map();
  const addRules = (text, scope) => node.findings.push(...runRules(ctx.ruleset, text, scope, rctx));
  const addIocs = (text) => {
    for (const i of extractIocs(text)) if (iocSet.size < 30) iocSet.set(i.value, i);
  };
  const embedded = []; // { name, data, truncated? }

  node.findings.push(...nameChecks(meta.relPath || name, kind, !!meta.inArchive));

  try {
    switch (kind) {
      case 'pe':
      case 'elf':
      case 'macho':
      case 'macho-fat': {
        const r = kind === 'pe' ? analyzePE(bytes) : kind === 'elf' ? analyzeELF(bytes) : analyzeMachO(bytes, kind === 'macho-fat');
        node.findings.push(...r.findings);
        node.info = r.info;
        const s = extractStrings(bytes);
        addRules(s, 'strings');
        addIocs(s);
        break;
      }
      case 'java-class':
      case 'dex':
      case 'wasm':
      case 'binary':
      case 'chm':
      case 'iso': {
        const s = extractStrings(bytes);
        addRules(s, 'strings');
        addIocs(s);
        if (kind === 'chm') node.findings.push(finding('CHM-FILE', 'low', '위험 형식', '컴파일된 HTML 도움말(CHM)', 'CHM 파일은 열면 스크립트를 실행할 수 있어 악성코드 배포에 자주 쓰입니다.'));
        if (kind === 'iso') node.notes.push('디스크 이미지 내부 파일 목록 해석은 로컬 버전에서 지원합니다. 문자열 기반 검사만 수행했습니다.');
        break;
      }
      case 'zip':
        await handleZip(bytes, node, ctx, depth, embedded);
        break;
      case 'gzip': {
        if (!ctx.opts.scanArchives || depth >= ctx.opts.maxDepth) { node.notes.push('압축 내부 검사 깊이 제한에 도달했습니다.'); break; }
        const { data, truncated } = await inflate(bytes, 'gzip', Math.min(ctx.opts.maxEntryBytes, ctx.budget.bytes));
        ctx.budget.bytes -= data.length;
        if (truncated) node.notes.push('압축 해제 크기 제한으로 일부만 검사했습니다.');
        if (data.length > 262 && detectKind(data) === 'tar') {
          for (const e of listTar(data)) embedded.push({ name: e.name, data: e.data });
        } else {
          embedded.push({ name: name.replace(/\.(gz|tgz)$/i, (m) => (m.toLowerCase() === '.tgz' ? '.tar' : '')) || 'data', data });
        }
        break;
      }
      case 'tar':
        if (ctx.opts.scanArchives && depth < ctx.opts.maxDepth) for (const e of listTar(bytes)) embedded.push({ name: e.name, data: e.data });
        break;
      case 'ole': {
        const r = analyzeOLE(bytes);
        node.findings.push(...r.findings);
        node.info = r.info;
        if (r.vba) {
          addRules(r.vba, 'vba');
          addIocs(r.vba);
          node.extracted = { label: 'VBA 매크로 소스', text: r.vba.slice(0, 64 * 1024) };
        }
        embedded.push(...r.embedded);
        break;
      }
      case 'pdf': {
        const r = await analyzePDF(bytes);
        node.findings.push(...r.findings);
        node.info = r.info;
        addRules(r.scanText, 'doc');
        addIocs(r.scanText);
        embedded.push(...r.embedded);
        break;
      }
      case 'rtf': {
        const r = analyzeRTF(bytes);
        node.findings.push(...r.findings);
        addRules(r.scanText, 'doc');
        addIocs(r.scanText);
        embedded.push(...r.embedded);
        break;
      }
      case 'lnk': {
        const r = analyzeLNK(bytes);
        node.findings.push(...r.findings);
        addRules(r.strings, 'strings');
        addIocs(r.strings);
        break;
      }
      case 'onenote': {
        const r = analyzeOneNote(bytes);
        node.findings.push(...r.findings);
        embedded.push(...r.embedded);
        break;
      }
      case 'text': {
        const slice = bytes.length > TEXT_MAX ? bytes.subarray(0, TEXT_MAX) : bytes;
        if (bytes.length > TEXT_MAX) node.notes.push('텍스트가 커서 앞부분 20MB 만 검사했습니다.');
        const text = decodeText(slice);
        addRules(text, 'text');
        addIocs(text);
        break;
      }
      case 'png':
      case 'jpeg':
      case 'gif':
      case 'webp':
      case 'bmp': {
        // 이미지 속에 숨긴 스크립트(웹셸) 탐지
        const tail = new TextDecoder('latin1').decode(bytes.subarray(0, Math.min(bytes.length, 4 * 1024 * 1024)));
        if (/<\?php|<%@?\s*(page|=)|<script[\s>]|eval\s*\(\s*(base64_decode|\$_)/i.test(tail)) {
          node.findings.push(finding('IMG-EMBEDDED-CODE', 'high', '웹셸', '이미지 안에 숨은 실행 코드', '이미지 파일 안에 PHP/JSP/스크립트 코드가 들어 있습니다. 업로드 필터를 우회하는 웹셸 수법입니다.'));
        }
        break;
      }
      case 'rar':
      case '7z':
      case 'xz':
      case 'bzip2':
        node.notes.push(`${KIND_LABEL[kind]} 형식의 내부 검사는 브라우저 버전에서 지원하지 않습니다 (로컬 버전에서 지원 예정).`);
        node.findings.push(finding('ARCHIVE-UNSUPPORTED', 'info', '정보', '내부를 검사하지 못한 압축 파일', `${KIND_LABEL[kind]} 내부 파일은 검사되지 않았습니다. 압축을 풀어 폴더째 다시 검사해 주세요.`));
        break;
      default:
        break;
    }
  } catch (e) {
    node.notes.push(`분석 중 오류: ${e && e.message ? e.message : e}`);
  }

  // 실행 파일이 아닌데 내부에 Windows 실행 파일이 숨어 있는 경우
  if (!['pe', 'zip', 'gzip', 'tar', 'ole', 'iso', 'text', 'empty'].includes(kind)) {
    const at = indexOfBytes(bytes, DOS_MSG);
    if (at > 0) {
      node.findings.push(finding('EMBEDDED-PE', 'medium', '드로퍼', `${node.label} 안에 Windows 실행 파일이 숨어 있음`,
        '실행 파일이 아닌 형식 안에 실행 파일 코드가 들어 있습니다. 페이로드를 숨겨 전달하는 수법일 수 있습니다.', [`오프셋 0x${at.toString(16)}`]));
    }
  }

  node.iocs = [...iocSet.values()];

  // 내장/압축된 파일 재귀 검사
  for (const e of embedded) {
    if (ctx.budget.entries-- <= 0) { node.notes.push('압축 내부 파일 수 제한에 도달해 나머지는 건너뛰었습니다.'); break; }
    let data = e.data;
    let truncated = e.truncated;
    if (!data && e.load) {
      try {
        ({ data, truncated } = await e.load());
      } catch (err) {
        node.notes.push(`${e.name}: ${err.message}`);
        continue;
      }
    }
    const child = await analyzeNode(data, {
      name: e.name,
      path: `${node.path} ▸ ${e.name}`,
      relPath: e.name,
      inArchive: true,
      truncated,
      size: e.size ?? data.length,
    }, ctx, depth + 1);
    node.children.push(child);
  }
  // 정리: 비어 있는 필드 제거
  if (!node.notes.length) delete node.notes;
  if (!node.children.length) delete node.children;
  if (!node.iocs.length) delete node.iocs;
  if (!Object.keys(node.info || {}).length) delete node.info;
  return node;
}

async function handleZip(bytes, node, ctx, depth, embedded) {
  const entries = listZip(bytes);
  node.info.entries = entries.filter((e) => !e.dir).length;
  const declared = entries.reduce((s, e) => s + (e.usize || 0), 0);
  const read = async (e) => (await readZipEntry(bytes, e, 32 * 1024 * 1024)).data;
  const cc = await containerChecks(entries, read);
  node.findings.push(...cc.findings);
  Object.assign(node.info, cc.info);
  if (cc.info.container) node.label = cc.info.container;

  if (declared > 10 * 1024 * 1024 * 1024 && bytes.length < declared / 1000) {
    node.findings.push(finding('ZIP-BOMB', 'high', '파괴', '압축 폭탄 의심', `압축을 풀면 ${(declared / 1073741824).toFixed(1)}GB 로 불어나는 파일입니다. 시스템을 마비시키려는 압축 폭탄일 수 있습니다.`));
    return;
  }
  if (!ctx.opts.scanArchives || depth >= ctx.opts.maxDepth) {
    node.notes.push('압축 내부 검사 깊이 제한에 도달했거나 내부 검사가 꺼져 있습니다.');
    return;
  }
  let skipped = 0;
  for (const e of entries) {
    if (e.dir || e.encrypted) continue;
    if (e.usize > ctx.opts.maxEntryBytes || e.usize > ctx.budget.bytes) { skipped++; continue; }
    if (e.csize > 0 && e.usize / e.csize > 1000 && e.usize > 50 * 1024 * 1024) {
      node.findings.push(finding('ZIP-BOMB-ENTRY', 'high', '파괴', '압축률이 비정상적인 파일 (압축 폭탄 의심)', '', [e.name]));
      continue;
    }
    embedded.push({
      name: e.name,
      size: e.usize,
      load: async () => {
        const r = await readZipEntry(bytes, e, Math.min(ctx.opts.maxEntryBytes, ctx.budget.bytes));
        ctx.budget.bytes -= r.data.length;
        return r;
      },
    });
  }
  if (skipped) node.notes.push(`크기 제한으로 내부 파일 ${skipped}개를 건너뛰었습니다.`);
}
