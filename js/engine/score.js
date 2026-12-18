// 위험도 점수와 판정 (메인 스레드와 워커가 함께 사용)
export const SEV = {
  critical: { w: 100, rank: 4, label: '심각' },
  high: { w: 40, rank: 3, label: '높음' },
  medium: { w: 15, rank: 2, label: '중간' },
  low: { w: 5, rank: 1, label: '낮음' },
  info: { w: 0, rank: 0, label: '정보' },
};

export const VERDICTS = [
  { rank: 0, key: 'clean', label: '정상', desc: '탐지된 위험 요소 없음' },
  { rank: 1, key: 'notice', label: '주의', desc: '참고할 만한 특징이 있음' },
  { rank: 2, key: 'suspicious', label: '의심', desc: '악성일 수 있는 요소가 있음' },
  { rank: 3, key: 'danger', label: '위험', desc: '악성 행위 가능성이 높음' },
  { rank: 4, key: 'malicious', label: '악성', desc: '악성코드로 강하게 의심됨' },
];

// 노드(파일)와 자식(압축 파일 내부 등)의 점수와 판정을 계산
export function finalize(node) {
  let score = 0;
  let maxRank = 0;
  for (const f of node.findings) {
    const s = SEV[f.severity] || SEV.medium;
    score += s.w;
    if (s.rank > maxRank) maxRank = s.rank;
  }
  score = Math.min(100, score);
  let level = maxRank;
  if (score >= 80 && level < 3) level = 3;
  else if (score >= 40 && level < 2) level = 2;
  node.score = score;
  node.level = level;
  let agg = level;
  let aggScore = score;
  for (const c of node.children || []) {
    finalize(c);
    if (c.aggLevel > agg) agg = c.aggLevel;
    if (c.aggScore > aggScore) aggScore = c.aggScore;
  }
  node.aggLevel = agg;
  node.aggScore = aggScore;
  return node;
}

export function walk(node, fn, depth = 0) {
  fn(node, depth);
  for (const c of node.children || []) walk(c, fn, depth + 1);
}
