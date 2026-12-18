// 실행 파일 분석: Windows PE, Linux ELF, macOS Mach-O
import { u16, u32, u64, u16be, u32be, entropy, latin1, finding, indexOfBytes, asciiBytes } from './util.js';

const cstr = (b, o, max = 256) => {
  let e = o;
  while (e < b.length && e - o < max && b[e] !== 0) e++;
  return latin1(b, o, e);
};

/* ───────────────────────── PE ───────────────────────── */

const PACKER_SECTIONS = {
  upx0: 'UPX', upx1: 'UPX', upx2: 'UPX', '.aspack': 'ASPack', '.adata': 'ASPack', '.themida': 'Themida', '.winlice': 'WinLicense',
  '.vmp0': 'VMProtect', '.vmp1': 'VMProtect', '.vmp2': 'VMProtect', mpress1: 'MPRESS', mpress2: 'MPRESS', '.petite': 'Petite',
  '.nsp0': 'NsPack', '.nsp1': 'NsPack', '.packed': '알 수 없는 패커', '.enigma1': 'Enigma', '.enigma2': 'Enigma', '.perplex': 'Perplex',
  pec1: 'PECompact', pec2: 'PECompact', '.mew': 'MEW', '.y0da': 'yoda', '.boom': 'Boomerang', '.ccg': 'CCG', '.spack': 'Simple Pack',
};

// 의심스러운 API 조합: 이름 → { all: [...], any: [...] }
const API_COMBOS = [
  {
    id: 'PE-API-INJECTION', severity: 'high', category: '코드 인젝션', title: '다른 프로세스에 코드 주입 가능 (API 조합)',
    description: '다른 프로세스의 메모리를 할당·작성하고 원격 스레드를 만드는 API 조합입니다. 악성코드의 프로세스 인젝션에 전형적으로 쓰입니다.',
    groups: [['VirtualAllocEx', 'NtAllocateVirtualMemory'], ['WriteProcessMemory', 'NtWriteVirtualMemory'], ['CreateRemoteThread', 'CreateRemoteThreadEx', 'NtCreateThreadEx', 'RtlCreateUserThread', 'QueueUserAPC', 'NtQueueApcThread']],
  },
  {
    id: 'PE-API-HOLLOWING', severity: 'high', category: '코드 인젝션', title: '프로세스 할로잉 가능 (API 조합)',
    description: '정상 프로세스의 메모리를 비우고 악성 코드로 바꿔치기하는 "프로세스 할로잉" 기법에 쓰이는 API 조합입니다.',
    groups: [['NtUnmapViewOfSection', 'ZwUnmapViewOfSection'], ['SetThreadContext', 'Wow64SetThreadContext', 'NtSetContextThread'], ['ResumeThread', 'NtResumeThread']],
  },
  {
    id: 'PE-API-KEYLOG', severity: 'medium', category: '키로깅', title: '키 입력 가로채기 가능 (API 조합)',
    description: '키보드 후킹과 키 상태 조회 API를 함께 사용합니다. 키로거의 전형적인 구성입니다.',
    groups: [['SetWindowsHookExA', 'SetWindowsHookExW'], ['GetAsyncKeyState', 'GetKeyState', 'GetKeyboardState', 'MapVirtualKeyA', 'MapVirtualKeyW'], ['GetForegroundWindow', 'GetWindowTextA', 'GetWindowTextW', 'CallNextHookEx']],
  },
  {
    id: 'PE-API-DOWNLOAD-EXEC', severity: 'medium', category: '다운로드/실행', title: '파일을 내려받아 실행 가능 (API 조합)',
    description: '인터넷에서 파일을 받고 실행하는 API를 모두 가지고 있습니다. 다운로더(드로퍼)의 전형적인 구성입니다.',
    groups: [['URLDownloadToFileA', 'URLDownloadToFileW', 'InternetOpenUrlA', 'InternetOpenUrlW', 'InternetReadFile', 'WinHttpReadData', 'HttpSendRequestA', 'HttpSendRequestW'], ['WinExec', 'ShellExecuteA', 'ShellExecuteW', 'ShellExecuteExA', 'ShellExecuteExW', 'CreateProcessA', 'CreateProcessW']],
  },
  {
    id: 'PE-API-RANSOM', severity: 'medium', category: '파괴/랜섬웨어', title: '파일 암호화 행위 가능 (API 조합)',
    description: '파일을 탐색하고 암호화한 뒤 지우거나 바꾸는 API 조합입니다. 랜섬웨어에서 자주 보입니다(백업·압축 프로그램에도 있을 수 있습니다).',
    groups: [['CryptEncrypt', 'BCryptEncrypt', 'CryptGenKey', 'BCryptGenerateSymmetricKey'], ['FindFirstFileW', 'FindFirstFileA', 'FindFirstFileExW'], ['FindNextFileW', 'FindNextFileA'], ['MoveFileExW', 'MoveFileW', 'DeleteFileW', 'SetFileAttributesW', 'WriteFile']],
  },
  {
    id: 'PE-API-CRED', severity: 'medium', category: '정보 탈취', title: '저장된 자격 증명 접근 (API 조합)',
    description: 'Windows 자격 증명 저장소나 DPAPI 로 보호된 데이터(브라우저 비밀번호 등)를 복호화하는 API를 사용합니다.',
    groups: [['CredEnumerateA', 'CredEnumerateW', 'CryptUnprotectData', 'LsaRetrievePrivateData', 'VaultEnumerateItems']],
  },
  {
    id: 'PE-API-ANTIDEBUG', severity: 'low', category: '방어 회피', title: '디버거/분석 환경 탐지',
    description: '디버거가 붙어 있는지 확인하거나 스레드를 디버거로부터 숨기는 API를 사용합니다. 분석을 피하려는 악성코드에서 흔하지만 게임 보호 솔루션 등 정상 프로그램도 사용합니다.',
    groups: [['CheckRemoteDebuggerPresent', 'NtSetInformationThread', 'ZwSetInformationThread', 'NtQueryInformationProcess']],
  },
  {
    id: 'PE-API-SHELLCODE', severity: 'high', category: '코드 인젝션', title: '쉘코드 실행 기법 (콜백 악용)',
    description: '메모리를 실행 가능하게 만든 뒤 복사하고, 콜백 함수(EnumSystemLocales, Fiber 등)를 이용해 그 메모리를 실행하는 조합입니다. 쉘코드 로더의 전형적인 수법입니다.',
    groups: [['VirtualAlloc', 'VirtualProtect', 'NtProtectVirtualMemory', 'NtAllocateVirtualMemory'], ['RtlMoveMemory', 'RtlCopyMemory'], ['EnumSystemLocalesA', 'EnumSystemLocalesW', 'CreateFiber', 'ConvertThreadToFiber', 'EnumDateFormatsA', 'CertEnumSystemStore', 'EnumChildWindows', 'EnumWindows']],
  },
  {
    id: 'PE-API-SCREEN-CLIP', severity: 'low', category: '정보 탈취', title: '화면·클립보드 수집 가능',
    description: '화면 캡처와 클립보드 읽기 API를 함께 사용합니다. 원격 제어 도구나 정보 탈취형 악성코드에서 흔합니다.',
    groups: [['BitBlt', 'GetDIBits'], ['GetClipboardData', 'OpenClipboard']],
  },
];

export function analyzePE(b) {
  const findings = [];
  const info = {};
  if (b.length < 0x40) return { findings, info };
  const peOff = u32(b, 0x3c);
  if (peOff + 24 > b.length || u32(b, peOff) !== 0x00004550) {
    info.note = 'MZ 헤더만 있고 PE 구조는 없음 (DOS 프로그램이거나 손상됨)';
    return { findings, info };
  }
  const coff = peOff + 4;
  const machine = u16(b, coff);
  const nSections = u16(b, coff + 2);
  const timestamp = u32(b, coff + 4);
  const optSize = u16(b, coff + 16);
  const characteristics = u16(b, coff + 18);
  const opt = coff + 20;
  const magic = u16(b, opt);
  const is64 = magic === 0x20b;
  info.arch = { 0x14c: 'x86', 0x8664: 'x64', 0xaa64: 'ARM64', 0x1c0: 'ARM', 0x1c4: 'ARMv7' }[machine] || `0x${machine.toString(16)}`;
  info.type = characteristics & 0x2000 ? 'DLL' : 'EXE';
  const entry = u32(b, opt + 16);
  const subsystem = u16(b, opt + 68);
  info.subsystem = { 1: '드라이버/네이티브', 2: 'GUI', 3: '콘솔', 9: 'Windows CE', 10: 'EFI' }[subsystem] || String(subsystem);
  const ddBase = opt + (is64 ? 112 : 96);
  const nDirs = Math.min(16, u32(b, opt + (is64 ? 108 : 92)));
  const dir = (i) => (i < nDirs ? { rva: u32(b, ddBase + i * 8), size: u32(b, ddBase + i * 8 + 4) } : { rva: 0, size: 0 });

  if (timestamp > 0) {
    const t = new Date(timestamp * 1000);
    info.compiled = t.toISOString().slice(0, 10);
    if (t.getTime() > Date.now() + 86400000 * 2 && timestamp < 0xf0000000) {
      findings.push(finding('PE-FUTURE-TIMESTAMP', 'low', '위장', '컴파일 시각이 미래',
        '컴파일 시각이 조작된 것으로 보입니다 (단, 재현 가능 빌드는 해시값을 넣기도 합니다).', [info.compiled]));
    }
  }

  // 섹션
  const secStart = opt + optSize;
  const sections = [];
  for (let i = 0; i < Math.min(nSections, 96); i++) {
    const o = secStart + i * 40;
    if (o + 40 > b.length) break;
    const name = cstr(b, o, 8);
    const vsize = u32(b, o + 8);
    const va = u32(b, o + 12);
    const rawSize = u32(b, o + 16);
    const rawPtr = u32(b, o + 20);
    const ch = u32(b, o + 36);
    const end = Math.min(b.length, rawPtr + rawSize);
    const ent = rawSize > 0 && rawPtr < b.length ? entropy(b, rawPtr, end) : 0;
    sections.push({ name, vsize, va, rawSize, rawPtr, ch, entropy: Math.round(ent * 100) / 100 });
  }
  info.sections = sections.map((s) => `${s.name || '(이름없음)'} (엔트로피 ${s.entropy})`);

  const rvaToOff = (rva) => {
    for (const s of sections) {
      const span = Math.max(s.vsize, s.rawSize);
      if (rva >= s.va && rva < s.va + span) return rva - s.va + s.rawPtr;
    }
    return rva < (sections[0]?.rawPtr || 0x400) ? rva : -1;
  };

  const packers = new Set();
  for (const s of sections) {
    const p = PACKER_SECTIONS[s.name.toLowerCase()];
    if (p) packers.add(p);
  }
  if (indexOfBytes(b, asciiBytes('UPX!'), 0, Math.min(b.length, 0x1000)) >= 0) packers.add('UPX');
  if (packers.size) {
    findings.push(finding('PE-PACKER', 'medium', '난독화', `실행 압축기/보호기 사용: ${[...packers].join(', ')}`,
      '코드를 압축·암호화해 내용을 숨깁니다. 정상 프로그램도 쓰지만 악성코드가 백신을 피하려고 매우 자주 사용합니다.'));
  }
  const highEnt = sections.filter((s) => s.entropy >= 7.2 && s.rawSize > 4096);
  if (highEnt.length) {
    findings.push(finding('PE-HIGH-ENTROPY', packers.size ? 'low' : 'medium', '난독화', '암호화/압축된 것으로 보이는 섹션',
      '엔트로피(무작위성)가 매우 높은 섹션이 있어 코드나 데이터가 암호화·압축되어 숨겨져 있을 가능성이 큽니다.',
      highEnt.map((s) => `${s.name || '(이름없음)'}: 엔트로피 ${s.entropy}`)));
  }
  const wx = sections.filter((s) => (s.ch & 0x80000000) && (s.ch & 0x20000000));
  if (wx.length) {
    findings.push(finding('PE-WX-SECTION', 'medium', '난독화', '쓰기와 실행이 동시에 가능한 섹션',
      '실행 중에 코드를 스스로 고쳐 쓰는(자체 복호화) 구조로, 패커·악성코드에서 흔합니다.', wx.map((s) => s.name || '(이름없음)')));
  }
  const epSec = sections.find((s) => entry >= s.va && entry < s.va + Math.max(s.vsize, s.rawSize));
  if (entry && !epSec && sections.length) {
    findings.push(finding('PE-EP-OUTSIDE', 'medium', '난독화', '진입점이 어떤 섹션에도 속하지 않음',
      '프로그램 시작 위치가 비정상적입니다. 변조되었거나 특수하게 만들어진 실행 파일일 수 있습니다.'));
  } else if (epSec && sections.length > 1 && epSec === sections[sections.length - 1] && !/^\.text|^CODE/i.test(epSec.name)) {
    findings.push(finding('PE-EP-LAST', 'low', '난독화', '진입점이 마지막 섹션에 있음',
      '패커나 파일 감염형 바이러스가 덧붙인 코드에서 자주 보이는 구조입니다.', [epSec.name]));
  }

  // 임포트
  const imports = new Map();
  const imp = dir(1);
  let importCount = 0;
  if (imp.rva) {
    let d = rvaToOff(imp.rva);
    for (let n = 0; d > 0 && d + 20 <= b.length && n < 512; n++, d += 20) {
      const oft = u32(b, d);
      const nameRva = u32(b, d + 12);
      const ft = u32(b, d + 16);
      if (!oft && !nameRva && !ft) break;
      const nOff = rvaToOff(nameRva);
      if (nOff < 0) continue;
      const dll = cstr(b, nOff).toLowerCase();
      const fns = [];
      let t = rvaToOff(oft || ft);
      for (let k = 0; t > 0 && t + 8 <= b.length && k < 4096; k++) {
        let isOrd;
        let rva;
        if (is64) {
          const lo = u32(b, t);
          const hi = u32(b, t + 4);
          if (!lo && !hi) break;
          isOrd = (hi & 0x80000000) !== 0;
          rva = lo;
          t += 8;
        } else {
          const v = u32(b, t);
          if (!v) break;
          isOrd = (v & 0x80000000) !== 0;
          rva = v;
          t += 4;
        }
        if (isOrd) { fns.push(`#${rva & 0xffff}`); continue; }
        const fo = rvaToOff(rva & 0x7fffffff);
        if (fo > 0) fns.push(cstr(b, fo + 2, 128));
      }
      importCount += fns.length;
      imports.set(dll, fns);
    }
  }
  const allFns = new Set();
  for (const fns of imports.values()) for (const f of fns) allFns.add(f);
  info.imports = [...imports.entries()].map(([d, f]) => `${d} (${f.length})`);

  for (const c of API_COMBOS) {
    const hits = c.groups.map((g) => g.filter((x) => allFns.has(x)));
    if (hits.every((h) => h.length)) {
      findings.push(finding(c.id, c.severity, c.category, c.title, c.description, [hits.flat().join(', ')]));
    }
  }
  const dotnet = dir(14).rva !== 0;
  info.dotnet = dotnet;
  if (imp.rva && !dotnet && importCount > 0 && importCount <= 6 &&
      (allFns.has('LoadLibraryA') || allFns.has('LoadLibraryW') || allFns.has('LoadLibraryExA')) && allFns.has('GetProcAddress')) {
    findings.push(finding('PE-FEW-IMPORTS', 'medium', '난독화', '임포트가 거의 없음 (동적 로딩)',
      'LoadLibrary/GetProcAddress 외에 가져오는 함수가 거의 없습니다. 실제 기능을 숨기는 패커·로더의 특징입니다.',
      [[...allFns].join(', ')]));
  } else if (!imp.rva && !dotnet && info.type === 'EXE' && subsystem !== 1 && subsystem !== 10) {
    findings.push(finding('PE-NO-IMPORTS', 'low', '난독화', '임포트 테이블 없음',
      '외부 함수를 전혀 가져오지 않는 실행 파일은 드뭅니다. 패킹되었을 수 있습니다.'));
  }
  if (allFns.has('URLDownloadToFileA') || allFns.has('URLDownloadToFileW')) {
    findings.push(finding('PE-API-URLDOWNLOAD', 'low', '다운로드/실행', 'URLDownloadToFile 사용',
      '인터넷에서 파일을 바로 디스크로 내려받는 함수입니다. 다운로더 악성코드에서 많이 쓰입니다.'));
  }

  // TLS 콜백
  if (dir(9).rva) {
    findings.push(finding('PE-TLS', 'low', '방어 회피', 'TLS 콜백 존재',
      '프로그램 진입점보다 먼저 실행되는 코드가 있습니다. 디버거 탐지·언패킹 용도로 악용되기도 합니다.'));
  }
  // 서명
  const sec = dir(4);
  info.signed = sec.size > 0 && sec.rva > 0 && sec.rva < b.length;
  if (!info.signed) {
    findings.push(finding('PE-UNSIGNED', 'info', '정보', '디지털 서명 없음',
      '실행 파일에 코드 서명(Authenticode)이 없습니다. 개인/오픈소스 프로그램은 흔히 서명이 없지만 상용 소프트웨어라면 의심해 보세요. (브라우저에서는 서명의 유효성까지는 검증하지 않습니다)'));
  }
  // 오버레이 (마지막 섹션 이후의 데이터)
  const lastRaw = sections.reduce((m, s) => Math.max(m, s.rawPtr + s.rawSize), 0);
  const overlayStart = info.signed && sec.rva >= lastRaw ? sec.rva + sec.size : lastRaw;
  if (lastRaw && b.length - overlayStart > 512 * 1024) {
    const oe = entropy(b, overlayStart, Math.min(b.length, overlayStart + 4 * 1024 * 1024));
    if (oe > 7.5) {
      findings.push(finding('PE-OVERLAY', 'low', '난독화', '파일 끝에 덧붙은 대용량 암호화/압축 데이터',
        `실행 파일 뒤에 ${(b.length - overlayStart).toLocaleString()} 바이트의 무작위 데이터가 붙어 있습니다. 설치 프로그램일 수도 있지만 드로퍼가 페이로드를 숨기는 방식이기도 합니다.`));
    }
  }
  // 내장된 또 다른 실행 파일
  const dosMsg = asciiBytes('This program cannot be run in DOS mode');
  const second = indexOfBytes(b, dosMsg, 0x200);
  if (second > 0) {
    findings.push(finding('PE-EMBEDDED-PE', 'low', '드로퍼', '내부에 또 다른 실행 파일 포함',
      '파일 안에 별도의 Windows 실행 파일이 들어 있습니다. 설치 프로그램일 수도 있고, 다른 악성코드를 떨어뜨리는 드로퍼일 수도 있습니다.', [`오프셋 0x${second.toString(16)}`]));
  }
  return { findings, info };
}

/* ───────────────────────── ELF ───────────────────────── */

export function analyzeELF(b) {
  const findings = [];
  const info = {};
  const is64 = b[4] === 2;
  const le = b[5] !== 2;
  const r16 = le ? u16 : u16be;
  const r32 = le ? u32 : u32be;
  const rAddr = (o) => (is64 ? (le ? u64(b, o) : u32be(b, o) * 4294967296 + u32be(b, o + 4)) : r32(b, o));
  info.type = { 1: '재배치 파일', 2: '실행 파일', 3: '공유 라이브러리/PIE', 4: '코어 덤프' }[r16(b, 16)] || '기타';
  info.arch = { 3: 'x86', 62: 'x86-64', 40: 'ARM', 183: 'ARM64', 8: 'MIPS', 20: 'PowerPC', 243: 'RISC-V' }[r16(b, 18)] || String(r16(b, 18));
  const phoff = rAddr(is64 ? 32 : 28);
  const phentsize = r16(b, is64 ? 54 : 42);
  const phnum = r16(b, is64 ? 56 : 44);
  const shnum = r16(b, is64 ? 60 : 48);
  for (let i = 0; i < Math.min(phnum, 128); i++) {
    const o = phoff + i * phentsize;
    if (o + 32 > b.length) break;
    const type = r32(b, o);
    const flags = is64 ? r32(b, o + 4) : r32(b, o + 24);
    if (type === 1 && (flags & 1) && (flags & 2)) {
      findings.push(finding('ELF-WX-SEGMENT', 'medium', '난독화', '쓰기와 실행이 동시에 가능한 메모리 영역',
        '자체 복호화 코드를 가진 패커·악성코드에서 흔한 구조입니다.'));
      break;
    }
  }
  if (shnum === 0 && info.type !== '코어 덤프') {
    findings.push(finding('ELF-NO-SECTIONS', 'medium', '난독화', '섹션 헤더 없음',
      '섹션 정보를 지워 분석을 어렵게 만든 실행 파일입니다. 패킹된 악성코드(봇넷, 채굴기)에서 자주 보입니다.'));
  }
  if (indexOfBytes(b, asciiBytes('UPX!'), 0, Math.min(b.length, 0x2000)) >= 0) {
    findings.push(finding('ELF-UPX', 'medium', '난독화', 'UPX 로 압축된 실행 파일',
      'Linux 악성코드(Mirai 계열 봇넷, 채굴기 등)는 UPX 압축을 매우 흔하게 사용합니다.'));
  }
  const ent = entropy(b, 0, Math.min(b.length, 8 * 1024 * 1024));
  info.entropy = Math.round(ent * 100) / 100;
  if (ent > 7.4 && b.length > 32 * 1024) {
    findings.push(finding('ELF-HIGH-ENTROPY', 'low', '난독화', '전체적으로 암호화/압축된 실행 파일', `파일 엔트로피 ${info.entropy}`));
  }
  return { findings, info };
}

/* ───────────────────────── Mach-O ───────────────────────── */

function parseMachOSlice(b, base, findings, info) {
  const m = u32(b, base);
  const le = m === 0xfeedface || m === 0xfeedfacf;
  const is64 = m === 0xfeedfacf || m === 0xcffaedfe;
  const r32 = le ? u32 : u32be;
  const cpu = r32(b, base + 4);
  const ftype = r32(b, base + 12);
  const ncmds = r32(b, base + 16);
  info.arch = (info.arch ? info.arch + ', ' : '') + ({ 7: 'x86', 0x1000007: 'x86_64', 12: 'ARM', 0x100000c: 'ARM64' }[cpu] || `cpu ${cpu}`);
  info.type = { 1: '오브젝트', 2: '실행 파일', 6: '동적 라이브러리', 8: '번들', 7: '동적 링커' }[ftype] || String(ftype);
  let o = base + (is64 ? 32 : 28);
  let signed = false;
  const dylibs = [];
  const suspiciousDylibs = [];
  for (let i = 0; i < Math.min(ncmds, 512); i++) {
    if (o + 8 > b.length) break;
    const cmd = r32(b, o);
    const size = r32(b, o + 4);
    if (size < 8) break;
    if (cmd === 0x1d) signed = true;
    if (cmd === 0xc || cmd === 0x80000018 || cmd === 0x8000001f || cmd === 0xd) {
      const nameOff = r32(b, o + 8);
      const name = cstr(b, o + nameOff, 512);
      dylibs.push(name);
      if (cmd === 0x80000018 && !/^(\/System\/|\/usr\/lib\/|@rpath\/(lib)?swift)/.test(name)) suspiciousDylibs.push(name);
      if (/^\/(tmp|private\/tmp|Users\/Shared|var\/tmp)\//.test(name)) suspiciousDylibs.push(name);
    }
    o += size;
  }
  info.signed = (info.signed ?? true) && signed;
  info.dylibs = dylibs.slice(0, 40);
  if (suspiciousDylibs.length) {
    findings.push(finding('MACHO-DYLIB-HIJACK', 'medium', '지속성', '비정상 경로의 라이브러리 로드',
      '약한 참조(weak) 라이브러리나 임시 폴더의 라이브러리를 불러옵니다. 라이브러리 하이재킹에 악용될 수 있습니다.', suspiciousDylibs));
  }
}

export function analyzeMachO(b, fat) {
  const findings = [];
  const info = {};
  if (fat) {
    const n = Math.min(u32be(b, 4), 16);
    for (let i = 0; i < n; i++) {
      const off = u32be(b, 8 + i * 20 + 8);
      if (off + 32 < b.length) parseMachOSlice(b, off, findings, info);
    }
  } else {
    parseMachOSlice(b, 0, findings, info);
  }
  if (info.signed === false && info.type === '실행 파일') {
    findings.push(finding('MACHO-UNSIGNED', 'low', '방어 회피', '코드 서명 없음',
      'macOS 실행 파일에 코드 서명이 전혀 없습니다. Apple Silicon 에서는 최소한의 서명이 필요하므로 정상 배포본에서는 드뭅니다.'));
  }
  if (indexOfBytes(b, asciiBytes('UPX!'), 0, Math.min(b.length, 0x4000)) >= 0) {
    findings.push(finding('MACHO-UPX', 'medium', '난독화', 'UPX 로 압축된 실행 파일', 'macOS 에서 실행 압축은 드물며 분석 회피 목적일 가능성이 큽니다.'));
  }
  return { findings, info };
}
