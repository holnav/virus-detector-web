// 문서 분석: PDF, RTF, Windows 바로가기(LNK), OneNote
import { u64, latin1, inflate, finding, indexOfBytes, extractStrings, clip } from './util.js';

/* ───────────────────────── PDF ───────────────────────── */

const PDF_KEYS = ['/JavaScript', '/JS', '/OpenAction', '/AA', '/Launch', '/EmbeddedFile', '/RichMedia', '/XFA', '/AcroForm',
  '/SubmitForm', '/GoToE', '/GoToR', '/ObjStm', '/JBIG2Decode', '/URI', '/ImportData'];

export async function analyzePDF(b) {
  const findings = [];
  const info = {};
  const embedded = [];
  const raw = latin1(b, 0, Math.min(b.length, 64 * 1024 * 1024));

  // 이름 안의 #xx 16진 인코딩(난독화) 해제
  let obfuscatedNames = 0;
  const norm = raw.replace(/\/[A-Za-z0-9#]*#[0-9A-Fa-f]{2}[A-Za-z0-9#]*/g, (m) => {
    obfuscatedNames++;
    return m.replace(/#([0-9A-Fa-f]{2})/g, (_, h) => String.fromCharCode(parseInt(h, 16)));
  });
  const counts = {};
  for (const k of PDF_KEYS) {
    const re = new RegExp(k.replace('/', '\\/') + '(?![A-Za-z])', 'g');
    counts[k] = (norm.match(re) || []).length;
  }
  info.keywords = Object.entries(counts).filter(([, v]) => v).map(([k, v]) => `${k} ×${v}`);
  info.pages = (norm.match(/\/Type\s*\/Page(?![s\w])/g) || []).length;

  const hasJS = counts['/JavaScript'] + counts['/JS'] > 0;
  const autoRun = counts['/OpenAction'] + counts['/AA'] > 0;
  if (hasJS && autoRun) {
    findings.push(finding('PDF-AUTO-JS', 'high', '자동 실행', '문서를 열면 자동 실행되는 JavaScript',
      'PDF 를 여는 순간(/OpenAction, /AA) 자바스크립트가 실행되도록 설정되어 있습니다. 악성 PDF 의 가장 전형적인 형태입니다.'));
  } else if (hasJS) {
    findings.push(finding('PDF-JS', 'medium', '스크립트', 'JavaScript 포함', '입력 양식 계산 등 정상 용도도 있지만 대부분의 PDF 공격은 자바스크립트를 사용합니다.'));
  }
  if (counts['/Launch']) {
    findings.push(finding('PDF-LAUNCH', 'high', '다운로드/실행', '외부 프로그램 실행 동작 (/Launch)', 'PDF 에서 다른 프로그램이나 명령을 실행하려고 합니다.'));
  }
  if (counts['/EmbeddedFile']) {
    findings.push(finding('PDF-EMBEDDED', 'medium', '내장 개체', '내장된 첨부 파일', 'PDF 안에 다른 파일이 첨부되어 있습니다. 내장 파일도 함께 검사합니다.'));
  }
  if (counts['/RichMedia']) findings.push(finding('PDF-RICHMEDIA', 'medium', '익스플로잇', 'Flash/RichMedia 개체', '과거 Flash 취약점 공격에 쓰인 개체입니다.'));
  if (counts['/JBIG2Decode']) findings.push(finding('PDF-JBIG2', 'low', '익스플로잇', 'JBIG2 이미지 필터', '여러 차례 원격 코드 실행 취약점이 발견된 이미지 디코더입니다.'));
  if (counts['/XFA']) findings.push(finding('PDF-XFA', 'low', '스크립트', 'XFA 양식', '동적 XML 양식은 스크립트를 실행할 수 있습니다.'));
  if (counts['/SubmitForm'] + counts['/ImportData'] && hasJS) {
    findings.push(finding('PDF-SUBMIT', 'medium', '데이터 유출', '양식 데이터를 외부로 전송', '입력한 내용을 외부 서버로 전송하는 동작이 있습니다 (피싱 양식일 수 있음).'));
  }
  if (obfuscatedNames > 0) {
    findings.push(finding('PDF-OBFUSCATED-NAMES', 'medium', '난독화', 'PDF 키워드 난독화 (#xx 인코딩)',
      `/J#61vaScript 처럼 키워드를 16진수로 감춘 부분이 ${obfuscatedNames}곳 있습니다. 정상 PDF 생성기는 거의 이렇게 만들지 않습니다.`));
  }
  if (info.pages === 1 && counts['/URI'] >= 1 && counts['/URI'] <= 3 && b.length < 300 * 1024) {
    findings.push(finding('PDF-LINK-LURE', 'info', '피싱', '링크가 있는 한 페이지짜리 PDF', '피싱 PDF 는 "문서 보기" 버튼 링크 하나만 있는 경우가 많습니다. 링크 주소를 확인하세요.'));
  }

  // FlateDecode 스트림 해제
  const streamTexts = [];
  const re = /stream\r?\n/g;
  let m;
  let n = 0;
  let outTotal = 0;
  while ((m = re.exec(raw)) && n < 400 && outTotal < 64 * 1024 * 1024) {
    const start = m.index + m[0].length;
    const end = raw.indexOf('endstream', start);
    if (end < 0) break;
    const dictStart = raw.lastIndexOf('<<', m.index);
    const dict = dictStart >= 0 && m.index - dictStart < 2048 ? norm.slice(dictStart, m.index) : '';
    re.lastIndex = end;
    n++;
    const isFile = /\/Type\s*\/EmbeddedFile/.test(dict);
    if (!/\/FlateDecode|\/Fl\b/.test(dict)) {
      if (isFile) embedded.push({ name: `embedded_${n}.bin`, data: b.subarray(start, end) });
      continue;
    }
    try {
      const { data } = await inflate(b.subarray(start, end), 'deflate', 16 * 1024 * 1024);
      outTotal += data.length;
      if (isFile) { embedded.push({ name: `embedded_${n}.bin`, data }); continue; }
      const t = latin1(data);
      if (/(app\.|this\.|eval|unescape|function|var |getAnnots|util\.|Collab|String\.fromCharCode|\/JavaScript|\/JS)/.test(t)) streamTexts.push(t);
    } catch { /* 손상된 스트림 */ }
  }
  // /F (파일 이름) 로 내장 파일 이름 보강
  const fileNames = [...norm.matchAll(/\/(?:UF|F)\s*\(([^)]{1,200})\)/g)].map((x) => x[1]);
  embedded.forEach((e, i) => { if (fileNames[i]) e.name = fileNames[i]; });
  if (fileNames.some((f) => /\.(exe|scr|js|vbs|hta|bat|cmd|ps1|lnk|jar|dll|msi|iso)$/i.test(f))) {
    findings.push(finding('PDF-EMBEDDED-EXEC', 'high', '내장 개체', 'PDF 안에 실행 가능한 파일 첨부', '', fileNames.filter((f) => /\.(exe|scr|js|vbs|hta|bat|cmd|ps1|lnk|jar|dll|msi|iso)$/i.test(f))));
  }
  // 규칙 엔진에 넘길 텍스트: 원본에서 문자열 부분 + 압축 해제된 스크립트 스트림
  const scanText = [norm.length > 8 * 1024 * 1024 ? norm.slice(0, 8 * 1024 * 1024) : norm, ...streamTexts].join('\n');
  return { findings, info, embedded, scanText };
}

/* ───────────────────────── RTF ───────────────────────── */

export function analyzeRTF(b) {
  const findings = [];
  const info = {};
  const embedded = [];
  const t = latin1(b, 0, Math.min(b.length, 64 * 1024 * 1024));
  if (!t.startsWith('{\\rtf')) {
    findings.push(finding('RTF-BAD-HEADER', 'medium', '위장', '변형된 RTF 헤더', 'Word 는 "{\\rt" 만으로도 RTF 로 열지만, 정상 문서는 "{\\rtf1" 로 시작합니다. 탐지를 피하려는 악성 RTF 에서 자주 보입니다.'));
  }
  const objdata = (t.match(/\\objdata/g) || []).length;
  if (objdata) {
    findings.push(finding('RTF-OBJECT', 'medium', '내장 개체', `내장 OLE 개체 ${objdata}개`, 'RTF 문서에 다른 프로그램 개체가 들어 있습니다. 악성 RTF 는 대부분 이 기능을 이용합니다.'));
  }
  if (/\\objupdate/.test(t)) {
    findings.push(finding('RTF-OBJUPDATE', 'high', '자동 실행', '문서를 열 때 개체 자동 갱신 (\\objupdate)', '사용자 클릭 없이 내장 개체를 불러오게 하는 설정으로, 취약점 공격 문서에서 자주 사용됩니다.'));
  }
  const hexAll = t.replace(/[^0-9a-fA-F]/g, '').toLowerCase();
  if (/4571756174696f6e2e33/i.test(hexAll) || /equation\.3/i.test(t)) {
    findings.push(finding('RTF-EQUATION', 'critical', '익스플로잇', '수식 편집기 개체 (CVE-2017-11882 계열)', '열기만 해도 코드가 실행되는 유명 취약점 공격에 쓰이는 개체입니다.'));
  }
  if (/5061636b616765/i.test(hexAll)) {
    findings.push(finding('RTF-PACKAGE', 'medium', '내장 개체', 'OLE Package 개체 (내장 파일)', '문서 안에 실행할 수 있는 파일이 들어 있을 수 있습니다.'));
  }
  if (/\\\*\\template\s+https?:/i.test(t) || /\\\*\\template\s+\\\\\\\\/.test(t)) {
    findings.push(finding('RTF-REMOTE-TEMPLATE', 'high', '다운로드/실행', '원격 템플릿 참조', '문서를 열 때 외부 서버에서 템플릿을 내려받습니다 (원격 템플릿 인젝션).'));
  }
  if (/\{\\field\{\\\*\\fldinst[^}]*\bDDE(AUTO)?\b/i.test(t)) {
    findings.push(finding('RTF-DDE', 'high', '자동 실행', 'DDE 필드', '문서 필드를 이용해 외부 명령을 실행하려는 시도입니다.'));
  }
  // 내장 개체 추출 (\objdata 다음 16진 데이터)
  const objRe = /\\objdata\b\s*([0-9a-fA-F\s]+)/g;
  let m;
  let k = 0;
  while ((m = objRe.exec(t)) && k < 10) {
    const hex = m[1].replace(/[^0-9a-fA-F]/g, '');
    if (hex.length < 64) continue;
    const bytes = new Uint8Array(hex.length >> 1);
    for (let i = 0; i < bytes.length; i++) bytes[i] = parseInt(hex.substr(i * 2, 2), 16);
    // OLE1 헤더 뒤의 CFB 시그니처를 찾는다
    const cfb = indexOfBytes(bytes, [0xd0, 0xcf, 0x11, 0xe0, 0xa1, 0xb1, 0x1a, 0xe1]);
    embedded.push({ name: `rtf_object_${++k}.bin`, data: cfb >= 0 ? bytes.subarray(cfb) : bytes });
  }
  // 규칙 엔진용: 16진으로 인코딩된 문자열을 풀어서 같이 검사
  return { findings, info, embedded, scanText: t.length > 8 * 1024 * 1024 ? t.slice(0, 8 * 1024 * 1024) : t };
}

/* ───────────────────────── LNK ───────────────────────── */

export function analyzeLNK(b) {
  const findings = [];
  const info = {};
  const strings = extractStrings(b, 3, 2 * 1024 * 1024);
  const lower = strings.toLowerCase();
  const interp = lower.match(/\b(cmd\.exe|powershell(\.exe)?|pwsh|mshta(\.exe)?|wscript(\.exe)?|cscript(\.exe)?|rundll32(\.exe)?|regsvr32(\.exe)?|msiexec(\.exe)?|certutil(\.exe)?|bitsadmin(\.exe)?|forfiles(\.exe)?|conhost(\.exe)?|curl(\.exe)?)\b/);
  if (interp) {
    findings.push(finding('LNK-INTERPRETER', 'high', '다운로드/실행', `바로가기가 ${interp[1]} 를 실행`,
      '문서 아이콘처럼 보이는 바로가기가 실제로는 명령 해석기를 실행합니다. 피싱 메일 첨부파일에서 매우 흔한 공격 방식입니다.',
      [clip(strings.split('\n').filter((s) => s.toLowerCase().includes(interp[1].replace(/\.exe$/, ''))).slice(0, 3).join(' | '), 300)]));
  }
  if (b.length > 200 * 1024) {
    findings.push(finding('LNK-LARGE', 'medium', '드로퍼', `비정상적으로 큰 바로가기 파일 (${Math.round(b.length / 1024)}KB)`,
      '정상 바로가기는 수 KB 입니다. 뒤에 숨긴 페이로드를 꺼내 쓰는 악성 LNK 일 가능성이 큽니다.'));
  }
  if (/\s{40,}/.test(strings)) {
    findings.push(finding('LNK-PADDING', 'medium', '위장', '명령줄을 공백으로 숨김', '속성 창에서 실제 명령이 보이지 않도록 긴 공백을 앞에 넣는 기법입니다.'));
  }
  return { findings, info, strings };
}

/* ───────────────────────── OneNote ───────────────────────── */

const ONE_FILE_GUID = [0xe7, 0x16, 0xe3, 0xbd, 0x65, 0x26, 0x11, 0x45, 0xa4, 0xc4, 0x8d, 0x4d, 0x0b, 0x7a, 0x9e, 0xac];

export function analyzeOneNote(b) {
  const findings = [];
  const embedded = [];
  let pos = 0;
  for (let k = 0; k < 50; k++) {
    const i = indexOfBytes(b, ONE_FILE_GUID, pos);
    if (i < 0) break;
    const size = u64(b, i + 16);
    const start = i + 36;
    if (size > 0 && start + size <= b.length) embedded.push({ name: `onenote_embedded_${k + 1}.bin`, data: b.subarray(start, start + size) });
    pos = i + 16;
  }
  if (embedded.length) {
    findings.push(finding('ONE-EMBEDDED', 'medium', '내장 개체', `OneNote 에 파일 ${embedded.length}개 내장`,
      'OneNote 문서에 파일이 숨어 있습니다. 2023년 이후 "여기를 더블클릭" 버튼 뒤에 스크립트를 숨기는 공격이 크게 늘었습니다.'));
  }
  return { findings, info: {}, embedded };
}

