// 매직 바이트 기반 파일 형식 판별 + 파일 이름 기반 위장 탐지
import { u32, u32be, isLikelyText, extOf, baseName, finding } from './util.js';

const startsWith = (b, arr, off = 0) => arr.every((v, i) => b[off + i] === v);
const str = (s) => [...s].map((c) => c.charCodeAt(0));

export const KIND_LABEL = {
  pe: 'Windows 실행 파일 (PE)',
  elf: 'Linux 실행 파일 (ELF)',
  macho: 'macOS 실행 파일 (Mach-O)',
  'macho-fat': 'macOS 유니버설 바이너리',
  'java-class': 'Java 클래스',
  dex: 'Android DEX',
  zip: 'ZIP 압축',
  gzip: 'GZIP 압축',
  tar: 'TAR 묶음',
  ole: 'MS Office/OLE 복합 문서',
  pdf: 'PDF 문서',
  rtf: 'RTF 문서',
  lnk: 'Windows 바로가기 (LNK)',
  onenote: 'OneNote 문서',
  chm: '컴파일된 도움말 (CHM)',
  iso: '디스크 이미지 (ISO)',
  rar: 'RAR 압축',
  '7z': '7-Zip 압축',
  xz: 'XZ 압축',
  bzip2: 'BZIP2 압축',
  png: 'PNG 이미지',
  jpeg: 'JPEG 이미지',
  gif: 'GIF 이미지',
  webp: 'WebP 이미지',
  bmp: 'BMP 이미지',
  wasm: 'WebAssembly',
  sqlite: 'SQLite 데이터베이스',
  media: '미디어 파일',
  text: '텍스트',
  binary: '바이너리 데이터',
  empty: '빈 파일',
};

export function detectKind(b) {
  if (b.length === 0) return 'empty';
  if (b[0] === 0x4d && b[1] === 0x5a) return 'pe';
  if (startsWith(b, [0x7f, 0x45, 0x4c, 0x46])) return 'elf';
  if (startsWith(b, [0xce, 0xfa, 0xed, 0xfe]) || startsWith(b, [0xcf, 0xfa, 0xed, 0xfe]) ||
      startsWith(b, [0xfe, 0xed, 0xfa, 0xce]) || startsWith(b, [0xfe, 0xed, 0xfa, 0xcf])) return 'macho';
  if (startsWith(b, [0xca, 0xfe, 0xba, 0xbe])) return b.length > 8 && u32be(b, 4) < 30 ? 'macho-fat' : 'java-class';
  if (startsWith(b, str('dex\n'))) return 'dex';
  if (startsWith(b, [0x50, 0x4b, 0x03, 0x04]) || startsWith(b, [0x50, 0x4b, 0x05, 0x06])) return 'zip';
  if (b[0] === 0x1f && b[1] === 0x8b) return 'gzip';
  if (b.length > 262 && startsWith(b, str('ustar'), 257)) return 'tar';
  if (startsWith(b, [0xd0, 0xcf, 0x11, 0xe0, 0xa1, 0xb1, 0x1a, 0xe1])) return 'ole';
  if (startsWith(b, str('{\\rt'))) return 'rtf';
  if (startsWith(b, [0x4c, 0x00, 0x00, 0x00, 0x01, 0x14, 0x02, 0x00])) return 'lnk';
  if (startsWith(b, [0xe4, 0x52, 0x5c, 0x7b, 0x8c, 0xd8, 0xa7, 0x4d, 0xae, 0xb1, 0x53, 0x78, 0xd0, 0x29, 0x96, 0xd3])) return 'onenote';
  if (startsWith(b, str('ITSF'))) return 'chm';
  if (startsWith(b, str('Rar!'))) return 'rar';
  if (startsWith(b, [0x37, 0x7a, 0xbc, 0xaf, 0x27, 0x1c])) return '7z';
  if (startsWith(b, [0xfd, 0x37, 0x7a, 0x58, 0x5a, 0x00])) return 'xz';
  if (startsWith(b, str('BZh'))) return 'bzip2';
  if (startsWith(b, [0x89, 0x50, 0x4e, 0x47])) return 'png';
  if (startsWith(b, [0xff, 0xd8, 0xff])) return 'jpeg';
  if (startsWith(b, str('GIF8'))) return 'gif';
  if (startsWith(b, str('RIFF')) && startsWith(b, str('WEBP'), 8)) return 'webp';
  if (startsWith(b, [0x00, 0x61, 0x73, 0x6d])) return 'wasm';
  if (startsWith(b, str('SQLite format 3'))) return 'sqlite';
  if (startsWith(b, str('ID3')) || startsWith(b, str('ftyp'), 4) || startsWith(b, str('OggS')) || startsWith(b, str('fLaC'))) return 'media';
  if (b.length > 0x8006 && startsWith(b, str('CD001'), 0x8001)) return 'iso';
  // PDF 헤더는 앞부분 1KB 안 어디에나 있을 수 있음
  const head = Math.min(b.length, 1024);
  for (let i = 0; i < head - 4; i++) {
    if (b[i] === 0x25 && b[i + 1] === 0x50 && b[i + 2] === 0x44 && b[i + 3] === 0x46) return 'pdf';
  }
  if (b[0] === 0x42 && b[1] === 0x4d && b.length > 26 && u32(b, 2) === b.length) return 'bmp';
  if (isLikelyText(b)) return 'text';
  return 'binary';
}

const EXECUTABLE_KINDS = new Set(['pe', 'elf', 'macho', 'macho-fat']);
const DOC_IMAGE_EXTS = new Set(['.pdf', '.doc', '.docx', '.xls', '.xlsx', '.ppt', '.pptx', '.hwp', '.hwpx', '.txt', '.rtf',
  '.jpg', '.jpeg', '.png', '.gif', '.bmp', '.webp', '.svg', '.mp3', '.mp4', '.avi', '.mov', '.wav', '.csv', '.json', '.xml', '.html', '.htm', '.md']);
const WIN_EXEC_EXTS = new Set(['.exe', '.scr', '.pif', '.com', '.cpl', '.msi', '.msp', '.hta', '.js', '.jse', '.vbs', '.vbe',
  '.wsf', '.wsh', '.ps1', '.bat', '.cmd', '.lnk', '.jar', '.iso', '.img', '.vhd', '.vhdx', '.reg', '.chm', '.xll', '.dll', '.appx', '.msix', '.appinstaller', '.url', '.scf']);

// 파일 이름과 내용 형식을 함께 보고 위장 여부를 판단
export function nameChecks(name, kind, inArchive) {
  const out = [];
  const base = baseName(name);
  const ext = extOf(base);

  if (/[‪-‮⁦-⁩]/.test(base)) {
    out.push(finding('NAME-RTLO', 'high', '위장', '파일 이름에 방향 제어 문자 포함',
      '오른쪽→왼쪽(RTLO) 같은 유니코드 제어 문자를 써서 실제 확장자를 숨기는 전형적인 위장 기법입니다.', [base]));
  }
  const parts = base.toLowerCase().split('.');
  if (parts.length >= 3) {
    const prev = '.' + parts[parts.length - 2];
    if (DOC_IMAGE_EXTS.has(prev.trim()) && WIN_EXEC_EXTS.has(ext)) {
      out.push(finding('NAME-DOUBLE-EXT', 'high', '위장', '이중 확장자로 실행 파일 위장',
        `문서/이미지처럼 보이는 이름(${prev}) 뒤에 실행 가능한 확장자(${ext})가 숨어 있습니다.`, [base]));
    }
  }
  if (/\s{6,}\.[a-z0-9]{2,5}$/i.test(base)) {
    out.push(finding('NAME-PADDING', 'high', '위장', '공백으로 확장자를 밀어낸 파일 이름',
      '긴 공백을 넣어 탐색기에서 실제 확장자가 보이지 않게 하는 위장 기법입니다.', [base]));
  }
  if (EXECUTABLE_KINDS.has(kind) && DOC_IMAGE_EXTS.has(ext)) {
    out.push(finding('NAME-MISMATCH-EXEC', 'high', '위장', '문서/이미지 확장자를 가진 실행 파일',
      `확장자는 ${ext} 이지만 실제 내용은 ${KIND_LABEL[kind]} 입니다.`, [base]));
  }
  if (['.scr', '.pif'].includes(ext)) {
    out.push(finding('EXT-SCR-PIF', 'medium', '위험 형식', `${ext} 실행 파일`,
      '화면 보호기(.scr)·PIF 형식은 정상 용도가 거의 없고 악성코드 배포에 자주 쓰입니다.', [base]));
  } else if (['.hta', '.jse', '.vbe', '.wsf', '.wsh', '.cpl', '.xll', '.appinstaller', '.scf'].includes(ext)) {
    out.push(finding('EXT-RISKY', 'low', '위험 형식', `실행 가능한 위험 형식 (${ext})`,
      '이 형식은 더블클릭만으로 코드가 실행되어 피싱 공격에 자주 쓰입니다.', [base]));
  }
  if (inArchive && ['.iso', '.img', '.vhd', '.vhdx'].includes(ext)) {
    out.push(finding('EXT-DISK-IN-ARCHIVE', 'medium', '방어 회피', '압축 파일 안의 디스크 이미지',
      '디스크 이미지를 압축 파일에 넣는 방식은 Windows 보안 경고(MOTW)를 우회하는 데 자주 쓰입니다.', [base]));
  }
  if (inArchive && ['.lnk', '.hta', '.vbs', '.js', '.jse', '.wsf', '.bat', '.cmd', '.ps1', '.scr', '.exe'].includes(ext) &&
      /(invoice|payment|order|receipt|scan|document|resume|견적|송장|청구|이력서|계약|주문|결제|세금|급여|공문)/i.test(base)) {
    out.push(finding('NAME-LURE', 'medium', '위장', '문서처럼 보이는 이름의 실행 파일',
      '청구서·이력서·주문서 등 업무 문서처럼 보이게 이름 붙인 실행 파일은 피싱 메일 첨부파일의 전형적인 형태입니다.', [base]));
  }
  return out;
}
