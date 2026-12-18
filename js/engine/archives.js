// 압축 파일 해제: ZIP(ZIP64 포함), TAR, GZIP + Office Open XML / JAR / APK 컨테이너 검사
import { u16, u32, u64, latin1, decodeName, inflate, finding, utf8 } from './util.js';

const SIG_EOCD = 0x06054b50;
const SIG_CEN = 0x02014b50;
const SIG_LOC = 0x04034b50;

export function listZip(b) {
  // EOCD 를 뒤에서부터 찾는다
  let eocd = -1;
  for (let i = b.length - 22; i >= Math.max(0, b.length - 65557); i--) {
    if (u32(b, i) === SIG_EOCD) { eocd = i; break; }
  }
  if (eocd < 0) return scanLocalHeaders(b);
  let total = u16(b, eocd + 10);
  let cdOff = u32(b, eocd + 16);
  if ((cdOff === 0xffffffff || total === 0xffff) && eocd >= 20 && u32(b, eocd - 20) === 0x07064b50) {
    const z64 = u64(b, eocd - 20 + 8);
    if (z64 + 56 <= b.length && u32(b, z64) === 0x06064b50) {
      total = u64(b, z64 + 32);
      cdOff = u64(b, z64 + 48);
    }
  }
  // 자체 압축 해제 실행 파일 등: 앞에 데이터가 붙은 경우 오프셋 보정
  const cdSize = u32(b, eocd + 12);
  let shift = 0;
  if (u32(b, cdOff) !== SIG_CEN && cdSize < eocd) {
    const guess = eocd - cdSize;
    if (u32(b, guess) === SIG_CEN) shift = guess - cdOff;
  }
  const entries = [];
  let p = cdOff + shift;
  for (let i = 0; i < Math.min(total, 100000) && p + 46 <= b.length && u32(b, p) === SIG_CEN; i++) {
    const flags = u16(b, p + 8);
    const method = u16(b, p + 10);
    let csize = u32(b, p + 20);
    let usize = u32(b, p + 24);
    const nlen = u16(b, p + 28);
    const xlen = u16(b, p + 30);
    const clen = u16(b, p + 32);
    let lho = u32(b, p + 42);
    const name = decodeName(b.subarray(p + 46, p + 46 + nlen), (flags & 0x800) !== 0);
    // ZIP64 확장 필드
    let x = p + 46 + nlen;
    const xend = x + xlen;
    while (x + 4 <= xend) {
      const id = u16(b, x);
      const sz = u16(b, x + 2);
      if (id === 0x0001) {
        let q = x + 4;
        if (usize === 0xffffffff) { usize = u64(b, q); q += 8; }
        if (csize === 0xffffffff) { csize = u64(b, q); q += 8; }
        if (lho === 0xffffffff) { lho = u64(b, q); q += 8; }
      }
      x += 4 + sz;
    }
    entries.push({ name, flags, method, csize, usize, lho: lho + shift, encrypted: (flags & 1) !== 0, dir: name.endsWith('/') });
    p += 46 + nlen + xlen + clen;
  }
  return entries;
}

// 중앙 디렉터리가 없을 때(잘린 파일) 로컬 헤더를 순서대로 훑는다
function scanLocalHeaders(b) {
  const entries = [];
  let p = 0;
  while (p + 30 <= b.length && u32(b, p) === SIG_LOC && entries.length < 100000) {
    const flags = u16(b, p + 6);
    const method = u16(b, p + 8);
    const csize = u32(b, p + 18);
    const usize = u32(b, p + 22);
    const nlen = u16(b, p + 26);
    const xlen = u16(b, p + 28);
    const name = decodeName(b.subarray(p + 30, p + 30 + nlen), (flags & 0x800) !== 0);
    entries.push({ name, flags, method, csize, usize, lho: p, encrypted: (flags & 1) !== 0, dir: name.endsWith('/') });
    if (flags & 8 || !csize) break; // 데이터 디스크립터 사용 시 크기를 알 수 없음
    p += 30 + nlen + xlen + csize;
  }
  return entries;
}

export async function readZipEntry(b, e, maxOut) {
  if (u32(b, e.lho) !== SIG_LOC) throw new Error('로컬 헤더 손상');
  const start = e.lho + 30 + u16(b, e.lho + 26) + u16(b, e.lho + 28);
  const comp = b.subarray(start, Math.min(b.length, start + e.csize));
  if (e.method === 0) return { data: comp.subarray(0, Math.min(comp.length, maxOut)), truncated: comp.length > maxOut };
  if (e.method === 8) return inflate(comp, 'deflate-raw', maxOut);
  throw new Error(`지원하지 않는 압축 방식 (${e.method})`);
}

export function listTar(b) {
  const entries = [];
  let p = 0;
  let longName = null;
  while (p + 512 <= b.length && entries.length < 100000) {
    if (b[p] === 0) break;
    let name = latin1(b, p, p + 100).replace(/\0.*$/s, '');
    const sizeStr = latin1(b, p + 124, p + 136).replace(/\0.*$/s, '').trim();
    const size = parseInt(sizeStr, 8) || 0;
    const type = String.fromCharCode(b[p + 156] || 48);
    const prefix = latin1(b, p + 345, p + 500).replace(/\0.*$/s, '');
    if (prefix && latin1(b, p + 257, p + 262) === 'ustar') name = `${prefix}/${name}`;
    const dataStart = p + 512;
    if (type === 'L') {
      longName = utf8(b.subarray(dataStart, dataStart + size)).replace(/\0.*$/s, '');
    } else if (type === 'x' || type === 'g') {
      const pax = utf8(b.subarray(dataStart, dataStart + size));
      const mm = pax.match(/\d+ path=([^\n]*)\n/);
      if (mm) longName = mm[1];
    } else {
      if (longName) { name = longName; longName = null; }
      if (type === '0' || type === '\0' || type === '7') {
        entries.push({ name, data: b.subarray(dataStart, Math.min(b.length, dataStart + size)) });
      }
    }
    p = dataStart + Math.ceil(size / 512) * 512;
  }
  return entries;
}

/**
 * ZIP 컨테이너 수준 검사 (Office 문서, JAR, APK 등)
 * @param entries listZip 결과
 * @param read async (entry) => Uint8Array
 */
export async function containerChecks(entries, read) {
  const findings = [];
  const info = {};
  const names = entries.map((e) => e.name);
  const lower = names.map((n) => n.toLowerCase());
  const has = (re) => lower.some((n) => re.test(n));
  const textOf = async (re, max = 8) => {
    const out = [];
    for (const e of entries.filter((x) => re.test(x.name.toLowerCase())).slice(0, max)) {
      try { out.push({ name: e.name, text: utf8(await read(e)) }); } catch { /* 무시 */ }
    }
    return out;
  };

  const ooxml = has(/^\[content_types\]\.xml$/);
  if (ooxml) {
    info.container = has(/^word\//) ? 'Word 문서 (OOXML)' : has(/^xl\//) ? 'Excel 통합 문서 (OOXML)' : has(/^ppt\//) ? 'PowerPoint 문서 (OOXML)' : 'Office Open XML';
    if (has(/vbaproject\.bin$/)) info.macros = true;
    if (has(/^xl\/macrosheets\//)) {
      findings.push(finding('OOXML-XLM', 'high', '매크로', 'Excel 4.0 (XLM) 매크로 시트', '오래된 Excel 4.0 매크로는 백신을 피하려는 악성 문서에서 주로 쓰입니다.'));
    }
    if (has(/(^|\/)activex\//)) findings.push(finding('OOXML-ACTIVEX', 'medium', '내장 개체', 'ActiveX 컨트롤 포함', 'ActiveX 컨트롤은 매크로 없이도 코드를 실행하는 데 악용될 수 있습니다.'));
    if (has(/\/embeddings\/oleobject\d*\.bin$/)) findings.push(finding('OOXML-OLEOBJECT', 'low', '내장 개체', '내장된 OLE 개체', '문서에 다른 프로그램의 개체가 포함되어 있습니다. 내장 개체도 함께 검사합니다.'));

    // 외부 관계(rels): 원격 템플릿, 원격 OLE 개체, Follina(ms-msdt) 등
    for (const { name, text } of await textOf(/\.rels$/, 40)) {
      for (const rel of text.match(/<Relationship\b[^>]*>/gi) || []) {
        if (!/TargetMode\s*=\s*["']External["']/i.test(rel)) continue;
        const target = (rel.match(/Target\s*=\s*["']([^"']*)["']/i) || [])[1] || '';
        const type = ((rel.match(/Type\s*=\s*["']([^"']*)["']/i) || [])[1] || '').split('/').pop();
        if (/^hyperlink$/i.test(type)) continue;
        if (/^(mhtml:|ms-msdt:|ms-|search-ms:)/i.test(target) || /!(x-usc:)?https?:/i.test(target)) {
          findings.push(finding('OOXML-FOLLINA', 'critical', '익스플로잇', '원격 HTML/프로토콜 핸들러 호출 (Follina 계열)', '문서를 열거나 미리보기만 해도 원격 코드를 실행하는 공격(CVE-2022-30190 등)의 형태입니다.', [`${name}: ${target}`]));
        } else if (/attachedTemplate/i.test(type)) {
          findings.push(finding('OOXML-REMOTE-TEMPLATE', 'high', '다운로드/실행', '원격 템플릿 인젝션', '문서를 열 때 외부 서버에서 템플릿(주로 매크로 포함)을 내려받습니다. 매크로 탐지를 피하는 대표적인 기법입니다.', [`${name}: ${target}`]));
        } else if (/oleObject|frame|subDocument/i.test(type)) {
          findings.push(finding('OOXML-REMOTE-OBJECT', 'high', '다운로드/실행', `외부 ${type} 참조`, '문서가 외부 서버의 개체를 불러옵니다.', [`${name}: ${target}`]));
        } else if (/^(https?:|\\\\|file:)/i.test(target)) {
          findings.push(finding('OOXML-EXTERNAL-REF', 'low', '네트워크', `외부 리소스 참조 (${type})`, '문서가 열릴 때 외부 주소에 접속할 수 있습니다 (추적 픽셀, NTLM 해시 유출 등에 악용 가능).', [`${name}: ${target}`]));
        }
      }
    }
    // DDE
    for (const { name, text } of await textOf(/^word\/(document|header\d*|footer\d*)\.xml$/, 6)) {
      const plain = text.replace(/<[^>]+>/g, '');
      if (/\bDDE(AUTO)?\b/.test(plain) && /<w:(instrText|fldSimple)/.test(text)) {
        findings.push(finding('OOXML-DDE', 'high', '자동 실행', 'DDE 필드 (명령 실행)', '문서 필드로 외부 프로그램을 실행하려고 합니다.', [name]));
      }
    }
    if (has(/^xl\/externallinks\//)) {
      for (const { name, text } of await textOf(/^xl\/externallinks\/.*\.xml$/, 6)) {
        if (/<ddeLink/i.test(text)) findings.push(finding('OOXML-DDELINK', 'high', '자동 실행', 'Excel DDE 링크', '외부 프로그램을 실행하는 DDE 링크입니다.', [name]));
      }
    }
  }

  // JAR / APK
  if (has(/^meta-inf\/manifest\.mf$/) && has(/\.class$/)) info.container = 'Java 아카이브 (JAR)';
  if (has(/^androidmanifest\.xml$/) && has(/^classes\d*\.dex$/)) {
    info.container = 'Android 앱 (APK)';
    const man = entries.find((e) => e.name.toLowerCase() === 'androidmanifest.xml');
    try {
      const raw = await read(man);
      // 바이너리 XML: 문자열은 UTF-16LE 또는 UTF-8. 영숫자/마침표/밑줄만 남겨서 권한 이름을 찾는다
      const txt = (latin1(raw) + '\n' + new TextDecoder('utf-16le').decode(raw)).replace(/[^\w.\n]/g, '');
      const perms = [...new Set(txt.match(/android\.permission\.[A-Z_]+/g) || [])];
      info.permissions = perms.map((p) => p.replace('android.permission.', ''));
      const P = new Set(info.permissions);
      const acc = txt.includes('BIND_ACCESSIBILITY_SERVICE');
      const sms = P.has('READ_SMS') || P.has('RECEIVE_SMS') || P.has('SEND_SMS');
      if (acc && sms) {
        findings.push(finding('APK-BANKER', 'high', '정보 탈취', '접근성 서비스 + 문자 권한', '화면 제어(접근성)와 문자 읽기 권한을 함께 요구합니다. 금융 정보 탈취형 악성 앱(뱅킹 트로이목마)의 전형적인 조합입니다.', info.permissions));
      } else if (acc) {
        findings.push(finding('APK-ACCESSIBILITY', 'medium', '원격제어', '접근성 서비스 사용', '다른 앱의 화면을 읽고 조작할 수 있는 강력한 권한입니다.'));
      }
      if (txt.includes('BIND_DEVICE_ADMIN')) findings.push(finding('APK-DEVICE-ADMIN', 'medium', '지속성', '기기 관리자 권한 요청', '삭제를 어렵게 만들거나 화면을 잠글 수 있습니다 (랜섬웨어 앱이 사용).'));
      if (sms && P.has('SEND_SMS') && !acc) findings.push(finding('APK-SMS', 'low', '과금/유출', '문자 발송 권한', '유료 문자 발송·인증번호 탈취에 악용될 수 있습니다.'));
      if (P.has('REQUEST_INSTALL_PACKAGES')) findings.push(finding('APK-INSTALLER', 'low', '드로퍼', '다른 앱 설치 권한', '추가 악성 앱을 내려받아 설치하는 드로퍼가 자주 요청합니다.'));
    } catch { /* 무시 */ }
  }
  // 작은 압축 파일 안에 실행 가능한 스크립트/바로가기 하나만 있는 경우 (피싱 첨부)
  const files = entries.filter((e) => !e.dir);
  if (!ooxml && files.length && files.length <= 3) {
    const risky = files.filter((e) => /\.(lnk|hta|vbs|vbe|js|jse|wsf|scr|pif|cmd|bat|exe|iso|img|vhd|vhdx|ps1|msi|chm|cpl)$/i.test(e.name));
    if (risky.length) {
      findings.push(finding('ZIP-SINGLE-EXEC', 'medium', '피싱', '압축 파일에 실행 가능한 파일만 들어 있음', '파일이 몇 개 없는 압축 파일 안에 바로 실행되는 형식이 들어 있습니다. 메일 첨부 악성코드의 전형적인 형태입니다.', risky.map((e) => e.name)));
    }
  }
  const enc = entries.filter((e) => e.encrypted);
  if (enc.length) {
    const riskyEnc = enc.filter((e) => /\.(exe|scr|js|vbs|hta|lnk|bat|cmd|ps1|dll|msi|iso|jar)$/i.test(e.name));
    findings.push(finding('ZIP-ENCRYPTED', riskyEnc.length ? 'medium' : 'low', '방어 회피', `암호로 잠긴 파일 ${enc.length}개 (검사 불가)`,
      '암호가 걸린 파일은 내용을 검사할 수 없습니다. 악성코드는 백신을 피하려고 암호 압축을 자주 사용합니다.', enc.slice(0, 10).map((e) => e.name)));
  }
  return { findings, info };
}
