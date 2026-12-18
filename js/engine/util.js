// 공통 유틸리티: 바이트 읽기, 엔트로피, 문자열 추출, 해시, 압축 해제

export const u8 = (b, o) => b[o];
export const u16 = (b, o) => b[o] | (b[o + 1] << 8);
export const u32 = (b, o) => (b[o] | (b[o + 1] << 8) | (b[o + 2] << 16) | (b[o + 3] << 24)) >>> 0;
export const u64 = (b, o) => u32(b, o) + u32(b, o + 4) * 4294967296;
export const u16be = (b, o) => (b[o] << 8) | b[o + 1];
export const u32be = (b, o) => ((b[o] << 24) | (b[o + 1] << 16) | (b[o + 2] << 8) | b[o + 3]) >>> 0;
export const u64be = (b, o) => u32be(b, o) * 4294967296 + u32be(b, o + 4);

const tdUtf8 = new TextDecoder('utf-8');
const tdLatin1 = new TextDecoder('windows-1252');
const tdUtf16le = new TextDecoder('utf-16le');
const tdUtf16be = new TextDecoder('utf-16be');
let tdKr = null;
try { tdKr = new TextDecoder('euc-kr', { fatal: true }); } catch { /* 미지원 브라우저 */ }

export function latin1(bytes, start = 0, end = bytes.length) {
  return tdLatin1.decode(bytes.subarray(start, end));
}

export function utf8(bytes) {
  return tdUtf8.decode(bytes);
}

export function utf16le(bytes) {
  return tdUtf16le.decode(bytes);
}

// 압축 파일 이름 등: UTF-8 이 아니면 CP949(EUC-KR) 로 시도
export function decodeName(bytes, isUtf8) {
  if (isUtf8) return tdUtf8.decode(bytes);
  try { return new TextDecoder('utf-8', { fatal: true }).decode(bytes); } catch { /* fallthrough */ }
  if (tdKr) { try { return tdKr.decode(bytes); } catch { /* fallthrough */ } }
  return tdLatin1.decode(bytes);
}

// BOM 을 보고 텍스트 디코딩
export function decodeText(bytes) {
  if (bytes[0] === 0xef && bytes[1] === 0xbb && bytes[2] === 0xbf) return tdUtf8.decode(bytes.subarray(3));
  if (bytes[0] === 0xff && bytes[1] === 0xfe) return tdUtf16le.decode(bytes.subarray(2));
  if (bytes[0] === 0xfe && bytes[1] === 0xff) return tdUtf16be.decode(bytes.subarray(2));
  return tdUtf8.decode(bytes);
}

export function isLikelyText(bytes) {
  const n = Math.min(bytes.length, 8192);
  if (n === 0) return true;
  if ((bytes[0] === 0xff && bytes[1] === 0xfe) || (bytes[0] === 0xfe && bytes[1] === 0xff)) return true;
  let ctrl = 0;
  for (let i = 0; i < n; i++) {
    const c = bytes[i];
    if (c === 0) return false;
    if (c < 9 || (c > 13 && c < 32 && c !== 27)) ctrl++;
  }
  return ctrl / n < 0.03;
}

export function entropy(bytes, start = 0, end = bytes.length) {
  const len = end - start;
  if (len <= 0) return 0;
  const counts = new Uint32Array(256);
  for (let i = start; i < end; i++) counts[bytes[i]]++;
  let h = 0;
  for (let i = 0; i < 256; i++) {
    if (counts[i]) {
      const p = counts[i] / len;
      h -= p * Math.log2(p);
    }
  }
  return h;
}

// 바이너리에서 사람이 읽을 수 있는 문자열(ASCII, UTF-16LE) 추출
export function extractStrings(bytes, min = 5, maxChars = 8 * 1024 * 1024) {
  const out = [];
  let total = 0;
  // ASCII
  let start = -1;
  for (let i = 0; i <= bytes.length; i++) {
    const c = i < bytes.length ? bytes[i] : 0;
    const printable = (c >= 0x20 && c <= 0x7e) || c === 9;
    if (printable) {
      if (start < 0) start = i;
    } else if (start >= 0) {
      if (i - start >= min) {
        const s = latin1(bytes, start, Math.min(i, start + 4096));
        out.push(s);
        total += s.length;
        if (total > maxChars) return out.join('\n');
      }
      start = -1;
    }
  }
  // UTF-16LE (두 정렬 위치 모두)
  for (let align = 0; align < 2; align++) {
    let run = [];
    for (let i = align; i <= bytes.length; i += 2) {
      const lo = i + 1 < bytes.length ? bytes[i] : 0;
      const hi = i + 1 < bytes.length ? bytes[i + 1] : 1;
      if (hi === 0 && ((lo >= 0x20 && lo <= 0x7e) || lo === 9)) {
        if (run.length < 4096) run.push(lo);
      } else {
        if (run.length >= min) {
          const s = String.fromCharCode.apply(null, run);
          out.push(s);
          total += s.length;
          if (total > maxChars) return out.join('\n');
        }
        run = [];
      }
    }
  }
  return out.join('\n');
}

export async function sha256Hex(bytes) {
  const h = new Uint8Array(await crypto.subtle.digest('SHA-256', bytes));
  let s = '';
  for (let i = 0; i < h.length; i++) s += h[i].toString(16).padStart(2, '0');
  return s;
}

// DecompressionStream 으로 압축 해제 (format: 'deflate-raw' | 'deflate' | 'gzip')
export async function inflate(bytes, format, maxOut = 256 * 1024 * 1024) {
  const ds = new DecompressionStream(format);
  const writer = ds.writable.getWriter();
  writer.write(bytes).catch(() => {});
  writer.close().catch(() => {});
  const reader = ds.readable.getReader();
  const chunks = [];
  let total = 0;
  let truncated = false;
  try {
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      total += value.length;
      if (total > maxOut) {
        truncated = true;
        chunks.push(value.subarray(0, value.length - (total - maxOut)));
        total = maxOut;
        reader.cancel().catch(() => {});
        break;
      }
      chunks.push(value);
    }
  } catch (e) {
    if (!chunks.length) throw e;
    truncated = true; // 부분 데이터는 살려서 사용
  }
  const out = new Uint8Array(total);
  let o = 0;
  for (const c of chunks) { out.set(c, o); o += c.length; }
  return { data: out, truncated };
}

export function indexOfBytes(hay, needle, from = 0, to = hay.length) {
  const first = needle[0];
  const last = to - needle.length;
  for (let i = hay.indexOf(first, from); i !== -1 && i <= last; i = hay.indexOf(first, i + 1)) {
    let ok = true;
    for (let j = 1; j < needle.length; j++) {
      if (hay[i + j] !== needle[j]) { ok = false; break; }
    }
    if (ok) return i;
  }
  return -1;
}

export function asciiBytes(str) {
  const b = new Uint8Array(str.length);
  for (let i = 0; i < str.length; i++) b[i] = str.charCodeAt(i) & 0xff;
  return b;
}

export function extOf(name) {
  const base = name.split('/').pop();
  const i = base.lastIndexOf('.');
  return i > 0 ? base.slice(i).toLowerCase() : '';
}

export function baseName(name) {
  return name.split('/').pop();
}

export function clip(str, n = 240) {
  str = String(str);
  return str.length > n ? str.slice(0, n) + '…' : str;
}

export function finding(id, severity, category, title, description, evidence) {
  const f = { id, severity, category, title, description };
  if (evidence && evidence.length) f.evidence = evidence.map((e) => (typeof e === 'string' ? { text: clip(e) } : e));
  return f;
}
