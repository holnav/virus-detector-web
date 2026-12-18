#!/usr/bin/env python3
"""abuse.ch MalwareBazaar 에서 최근 악성코드 SHA-256 목록을 받아 data/hashes.txt 의 auto 구역을 갱신한다.

GitHub Actions(.github/workflows/update-hashes.yml) 가 매일 실행한다.
abuse.ch 가 인증 키를 요구하면 저장소 Secrets 에 ABUSE_CH_AUTH_KEY 를 등록하면 된다.
"""
import os
import sys
import urllib.request

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PATH = os.path.join(ROOT, "data", "hashes.txt")
SOURCES = [
    ("MalwareBazaar", "https://bazaar.abuse.ch/export/txt/sha256/recent/"),
]
MAX_AUTO = int(os.environ.get("MAX_AUTO_HASHES", "100000"))


def fetch(url):
    req = urllib.request.Request(url, headers={"User-Agent": "web-virus-detector-hash-updater"})
    key = os.environ.get("ABUSE_CH_AUTH_KEY")
    if key:
        req.add_header("Auth-Key", key)
    with urllib.request.urlopen(req, timeout=60) as r:
        return r.read().decode("utf-8", "replace")


def main():
    with open(PATH, encoding="utf-8") as f:
        text = f.read()
    head, sep, auto = text.partition("# ---- auto ----\n")
    if not sep:
        head, auto = text.rstrip("\n") + "\n", ""
    existing = [ln for ln in auto.splitlines() if ln and not ln.startswith("#")]

    new = []
    for name, url in SOURCES:
        try:
            body = fetch(url)
        except Exception as e:  # 네트워크 실패 시 기존 목록 유지
            print(f"[warn] {name}: {e}", file=sys.stderr)
            continue
        for ln in body.splitlines():
            h = ln.strip().split()[0].lower() if ln.strip() and not ln.startswith("#") else ""
            if len(h) == 64 and all(c in "0123456789abcdef" for c in h):
                new.append(f"{h} {name}")

    seen = set()
    merged = []
    for ln in new + existing:  # 최신 항목이 앞에 오도록
        h = ln.split()[0]
        if h not in seen:
            seen.add(h)
            merged.append(ln)
    merged = merged[:MAX_AUTO]
    with open(PATH, "w", encoding="utf-8") as f:
        f.write(head + "# ---- auto ----\n" + "\n".join(merged) + ("\n" if merged else ""))
    print(f"auto hashes: {len(merged)} (new fetched: {len(new)})")


if __name__ == "__main__":
    main()
