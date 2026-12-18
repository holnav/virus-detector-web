// OLE 복합 문서(CFB) 파서 + VBA 매크로 소스 추출 + Excel 4.0(XLM) 매크로 시트 탐지
import { u16, u32, latin1, utf16le, indexOfBytes, asciiBytes, finding } from './util.js';

const FREESECT = 0xffffffff;
const ENDOFCHAIN = 0xfffffffe;

export function parseCFB(b) {
  const sectorShift = u16(b, 30);
  const miniShift = u16(b, 32);
  const sectorSize = 1 << sectorShift;
  const miniSize = 1 << miniShift;
  const numFat = u32(b, 44);
  const firstDir = u32(b, 48);
  const cutoff = u32(b, 56) || 4096;
  const firstMiniFat = u32(b, 60);
  let difatSector = u32(b, 68);
  const numDifat = u32(b, 72);
  if (sectorShift < 7 || sectorShift > 16) throw new Error('잘못된 섹터 크기');

  const sectorOff = (n) => (n + 1) * sectorSize;
  const fatSectors = [];
  for (let i = 0; i < 109 && fatSectors.length < numFat; i++) {
    const s = u32(b, 76 + i * 4);
    if (s === FREESECT) break;
    fatSectors.push(s);
  }
  for (let d = 0; d < numDifat && difatSector < ENDOFCHAIN && fatSectors.length < numFat; d++) {
    const o = sectorOff(difatSector);
    const per = sectorSize / 4 - 1;
    for (let i = 0; i < per && fatSectors.length < numFat; i++) fatSectors.push(u32(b, o + i * 4));
    difatSector = u32(b, o + per * 4);
  }
  const per = sectorSize / 4;
  const fat = new Uint32Array(fatSectors.length * per);
  fatSectors.forEach((s, i) => {
    const o = sectorOff(s);
    for (let j = 0; j < per && o + j * 4 + 4 <= b.length; j++) fat[i * per + j] = u32(b, o + j * 4);
  });

  const chain = (start, table) => {
    const out = [];
    const seen = new Set();
    for (let s = start; s < ENDOFCHAIN && s < table.length && !seen.has(s); s = table[s]) {
      seen.add(s);
      out.push(s);
      if (out.length > 1e6) break;
    }
    return out;
  };
  const readChain = (start, size) => {
    const secs = chain(start, fat);
    const out = new Uint8Array(Math.min(size ?? secs.length * sectorSize, secs.length * sectorSize));
    let w = 0;
    for (const s of secs) {
      const o = sectorOff(s);
      const n = Math.min(sectorSize, out.length - w, Math.max(0, b.length - o));
      if (n <= 0) break;
      out.set(b.subarray(o, o + n), w);
      w += n;
    }
    return out.subarray(0, w);
  };

  // 디렉터리
  const dirData = readChain(firstDir);
  const entries = [];
  for (let o = 0; o + 128 <= dirData.length; o += 128) {
    const nameLen = u16(dirData, o + 64);
    const name = nameLen >= 2 ? utf16le(dirData.subarray(o, o + Math.min(64, nameLen) - 2)) : '';
    entries.push({
      name,
      type: dirData[o + 66],
      left: u32(dirData, o + 68),
      right: u32(dirData, o + 72),
      child: u32(dirData, o + 76),
      start: u32(dirData, o + 116),
      size: u32(dirData, o + 120),
    });
  }
  const root = entries[0];
  if (!root) throw new Error('디렉터리 없음');
  const miniStream = readChain(root.start, root.size);
  const miniFatData = firstMiniFat < ENDOFCHAIN ? readChain(firstMiniFat) : new Uint8Array(0);
  const miniFat = new Uint32Array(miniFatData.length / 4);
  for (let i = 0; i < miniFat.length; i++) miniFat[i] = u32(miniFatData, i * 4);

  const readStream = (e) => {
    if (e.size < cutoff) {
      const secs = chain(e.start, miniFat);
      const out = new Uint8Array(Math.min(e.size, secs.length * miniSize));
      let w = 0;
      for (const s of secs) {
        const o = s * miniSize;
        const n = Math.min(miniSize, out.length - w);
        if (n <= 0) break;
        out.set(miniStream.subarray(o, o + n), w);
        w += n;
      }
      return out;
    }
    return readChain(e.start, e.size);
  };

  // 트리 순회로 경로 만들기
  const streams = [];
  const visit = (idx, prefix, depth) => {
    const stack = [idx];
    const seen = new Set();
    while (stack.length) {
      const i = stack.pop();
      if (i >= entries.length || seen.has(i) || i === FREESECT) continue;
      seen.add(i);
      const e = entries[i];
      if (!e) continue;
      stack.push(e.left, e.right);
      const path = prefix ? `${prefix}/${e.name}` : e.name;
      if (e.type === 2) streams.push({ path, name: e.name, size: e.size, read: () => readStream(e) });
      else if (e.type === 1 && depth < 16 && e.child !== FREESECT) visit(e.child, path, depth + 1);
    }
  };
  if (root.child !== FREESECT) visit(root.child, '', 0);
  return streams;
}

// MS-OVBA 2.4.1 압축 해제
export function decompressVBA(buf, start) {
  if (buf[start] !== 1) return null;
  const out = [];
  let pos = start + 1;
  while (pos + 2 <= buf.length) {
    const header = u16(buf, pos);
    const chunkSize = (header & 0x0fff) + 3;
    const compressed = (header >> 15) & 1;
    const chunkEnd = Math.min(buf.length, pos + chunkSize);
    pos += 2;
    const chunkStart = out.length;
    if (!compressed) {
      for (let i = 0; i < 4096 && pos < buf.length; i++) out.push(buf[pos++]);
      continue;
    }
    while (pos < chunkEnd) {
      const flags = buf[pos++];
      for (let bit = 0; bit < 8 && pos < chunkEnd; bit++) {
        if (((flags >> bit) & 1) === 0) {
          out.push(buf[pos++]);
        } else {
          if (pos + 2 > buf.length) return Uint8Array.from(out);
          const token = u16(buf, pos);
          pos += 2;
          const d = out.length - chunkStart;
          let bitCount = 4;
          while ((1 << bitCount) < d) bitCount++;
          if (bitCount > 12) bitCount = 12;
          const lengthMask = 0xffff >> bitCount;
          const length = (token & lengthMask) + 3;
          const offset = (token >> (16 - bitCount)) + 1;
          const from = out.length - offset;
          if (from < 0) return Uint8Array.from(out);
          for (let k = 0; k < length; k++) out.push(out[from + k]);
        }
      }
    }
    if (out.length > 16 * 1024 * 1024) break;
  }
  return Uint8Array.from(out);
}

const ATTRIB = asciiBytes('\x00Attribut');

function extractVbaSource(data) {
  // 압축된 소스 컨테이너는 'Attribut' 리터럴로 시작한다 (olevba 와 같은 방식)
  const idx = indexOfBytes(data, ATTRIB);
  if (idx < 3) return null;
  const dec = decompressVBA(data, idx - 3);
  return dec && dec.length ? latin1(dec) : null;
}

/**
 * OLE 파일을 분석해서 findings, VBA 소스, 내장 객체를 돌려준다.
 */
export function analyzeOLE(b) {
  const findings = [];
  const info = {};
  const embedded = []; // { name, data }
  let vba = '';
  let streams;
  try {
    streams = parseCFB(b);
  } catch (e) {
    findings.push(finding('OLE-CORRUPT', 'low', '구조 이상', 'OLE 구조를 해석할 수 없음', `손상되었거나 변조된 문서입니다: ${e.message}`));
    return { findings, info, vba, embedded };
  }
  const names = streams.map((s) => s.path);
  info.streams = names.slice(0, 60);
  const lower = names.map((n) => n.toLowerCase());
  const has = (re) => lower.some((n) => re.test(n));

  if (has(/(^|\/)encryptedpackage$/)) {
    info.app = '암호화된 Office 문서';
    findings.push(finding('OLE-ENCRYPTED', 'low', '방어 회피', '비밀번호로 암호화된 Office 문서',
      '내용이 암호화되어 검사할 수 없습니다. 메일 본문에 비밀번호를 적어 보내는 방식은 백신 검사를 피하려는 피싱에서 자주 쓰입니다.'));
  }
  if (has(/(^|\/)worddocument$/)) info.app = 'Word 문서';
  else if (has(/(^|\/)(workbook|book)$/)) info.app = 'Excel 통합 문서';
  else if (has(/(^|\/)powerpoint document$/)) info.app = 'PowerPoint 문서';
  else if (has(/^_vba_project$|(^|\/)vba\/dir$/)) info.app = 'VBA 프로젝트';
  else if (has(/(^|\/)fileheader$/) || has(/(^|\/)bodytext\//)) info.app = '한글(HWP) 문서';

  // VBA 매크로
  const vbaStreams = streams.filter((s) => {
    const p = s.path.toLowerCase();
    return /(^|\/)vba\//.test(p) && !/\/(dir|_vba_project|projectwm|project)$/.test(p) && !/\/__srp_/.test(p);
  });
  const sources = [];
  for (const s of vbaStreams) {
    try {
      const src = extractVbaSource(s.read());
      if (src) sources.push(`' ===== 모듈: ${s.name} =====\n${src}`);
    } catch { /* 무시 */ }
  }
  if (sources.length) {
    vba = sources.join('\n\n');
    info.macros = sources.length;
    findings.push(finding('OLE-VBA-PRESENT', 'low', '매크로', `VBA 매크로 포함 (${sources.length}개 모듈)`,
      '문서에 매크로 코드가 들어 있습니다. 출처가 불분명한 문서라면 "콘텐츠 사용"을 누르지 마세요. 아래에 매크로 코드에서 발견된 위험 요소가 따로 표시됩니다.'));
  } else if (has(/(^|\/)vba\/dir$/) || has(/(^|\/)_vba_project$/)) {
    findings.push(finding('OLE-VBA-PRESENT', 'low', '매크로', 'VBA 매크로 프로젝트 포함', '매크로 프로젝트가 있지만 소스 코드를 추출하지 못했습니다 (P-code 만 있거나 손상됨 — "VBA 스톰핑" 기법일 수 있음).'));
  }

  // Excel 4.0 (XLM) 매크로 시트: BIFF BOUNDSHEET 레코드의 dt == 1
  const wb = streams.find((s) => /(^|\/)(workbook|book)$/i.test(s.path));
  if (wb) {
    try {
      const d = wb.read();
      let o = 0;
      let n = 0;
      while (o + 4 <= d.length && n++ < 200000) {
        const type = u16(d, o);
        const len = u16(d, o + 2);
        if (type === 0x0085 && len >= 8) {
          const hs = d[o + 4 + 4] & 3;
          const dt = d[o + 4 + 5];
          if (dt === 1) {
            findings.push(finding('XLM-MACROSHEET', 'high', '매크로', 'Excel 4.0 (XLM) 매크로 시트',
              '오래된 Excel 4.0 매크로는 백신을 피하려는 악성 문서에서 주로 쓰입니다.' + (hs ? ' 시트가 숨김(very hidden) 처리되어 있습니다.' : '')));
            break;
          }
          if (hs === 2) {
            findings.push(finding('XLS-VERYHIDDEN', 'medium', '위장', '"매우 숨김" 처리된 시트',
              'Excel 화면에서는 숨김 해제가 불가능한 시트가 있습니다. 악성 코드나 데이터를 숨기는 데 자주 쓰입니다.'));
          }
        }
        o += 4 + len;
      }
    } catch { /* 무시 */ }
  }

  // Equation Editor (CVE-2017-11882 / CVE-2018-0802)
  if (has(/equation native$/)) {
    findings.push(finding('OLE-EQUATION', 'critical', '익스플로잇', '수식 편집기 개체 (CVE-2017-11882 계열)',
      '오래된 수식 편집기(Equation Editor) 개체는 문서를 여는 것만으로 코드를 실행하는 유명한 취약점 공격에 쓰입니다.'));
  }

  // 내장 패키지(Ole10Native): 실제 파일이 숨어 있음
  for (const s of streams.filter((x) => /\x01ole10native$/i.test(x.name))) {
    try {
      const d = s.read();
      // [size u32][flags u16][label\0][filepath\0][u32][u32][tmp path\0][datasize u32][data]
      let o = 6;
      const readZ = () => { const st = o; while (o < d.length && d[o] !== 0) o++; const r = latin1(d, st, o); o++; return r; };
      const label = readZ();
      readZ();
      o += 8;
      readZ();
      const size = u32(d, o);
      o += 4;
      const data = d.subarray(o, Math.min(d.length, o + size));
      embedded.push({ name: label || 'ole10native.bin', data });
      findings.push(finding('OLE-PACKAGE', /\.(exe|scr|pif|com|bat|cmd|vbs|vbe|js|jse|wsf|hta|ps1|lnk|dll|cpl|jar|msi)$/i.test(label) ? 'high' : 'medium',
        '내장 개체', '문서 안에 파일이 내장됨 (OLE Package)', '더블클릭하면 실행되는 파일이 문서에 들어 있습니다.', [label]));
    } catch { /* 무시 */ }
  }
  // 일반 내장 OLE 스트림 (ObjectPool 등)
  if (has(/(^|\/)objectpool\//)) {
    findings.push(finding('OLE-OBJECTPOOL', 'low', '내장 개체', '내장된 OLE 개체 존재', '문서에 다른 프로그램의 개체가 포함되어 있습니다.'));
  }
  // vbaProject.bin 안의 다른 CFB나 HWP 스크립트 스트림
  if (has(/(^|\/)scripts\/(defaultjscript|jscriptversion)$/)) {
    findings.push(finding('HWP-SCRIPT', 'medium', '매크로', '한글(HWP) 문서 스크립트 포함', 'HWP 문서에 자바스크립트 매크로가 들어 있습니다. 악성 HWP 문서에서 쓰이는 기능입니다.'));
  }
  const eps = streams.filter((s) => /\.(eps|ps)$/i.test(s.name) || /^bindata\/.*\.(eps|ps)$/i.test(s.path));
  if (eps.length) {
    findings.push(finding('HWP-EPS', 'high', '익스플로잇', '문서 안에 PostScript(EPS) 개체',
      'HWP 문서 속 EPS 개체는 고스트스크립트 취약점을 이용한 공격에 반복적으로 사용되었습니다.', eps.map((s) => s.path)));
  }
  return { findings, info, vba, embedded, streams };
}
