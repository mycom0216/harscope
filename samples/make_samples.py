"""가짜 HAR 샘플 생성기 (고정 시드). 사용법: python make_samples.py [출력폴더]

실제 서비스 데이터가 아니며, 비밀값은 마스킹 검증용 가짜 문자열이다.
"""
from __future__ import annotations

import json
import random
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

SEED = 20261202
FAKE_SECRETS = ["tok_FAKE_9f3a", "sess_FAKE_77c1", "Bearer FAKE-AUTH-123", "apikey_FAKE_55"]
BASE = datetime(2026, 12, 2, 9, 0, 0, tzinfo=timezone.utc)


def _entry(i: int, method: str, url: str, status: int, time_ms: float, size: int, mime: str,
           resp_headers=None, req_headers=None) -> dict:
    return {
        "startedDateTime": (BASE + timedelta(milliseconds=i * 150)).isoformat(),
        "time": round(time_ms, 1),
        "request": {
            "method": method, "url": url,
            "headers": [{"name": k, "value": v} for k, v in (req_headers or {}).items()],
        },
        "response": {
            "status": status,
            "headers": [{"name": k, "value": v} for k, v in (resp_headers or {}).items()],
            "content": {"size": size, "mimeType": mime},
            "bodySize": size,
        },
    }


def _har(entries: list[dict]) -> dict:
    return {"log": {"version": "1.2", "creator": {"name": "harscope-sample", "version": "0.1"}, "entries": entries}}


def build_shop(rnd: random.Random) -> dict:
    out: list[dict] = []
    auth = {"Authorization": FAKE_SECRETS[2], "Cookie": f"session={FAKE_SECRETS[1]}"}

    def add(*a, **k):
        out.append(_entry(len(out), *a, **k))

    add("GET", "https://www.shop.test/", 200, 320, 48_000, "text/html")
    exts = [("js", "application/javascript"), ("css", "text/css"), ("png", "image/png"), ("woff2", "font/woff2")]
    for n in range(30):
        ext, mime = exts[n % 4]
        cached = n >= 10  # 앞 10개는 캐시 정책 없음
        add("GET", f"https://cdn.shop.test/static/asset{n}.{ext}", 200, rnd.uniform(15, 140),
            rnd.randint(2_000, 300_000), mime,
            resp_headers={"Cache-Control": "public, max-age=31536000"} if cached else {})
    add("GET", "https://cdn.shop.test/static/hero-banner.png", 200, 900, 2_500_000, "image/png",
        resp_headers={"Cache-Control": "public, max-age=86400"})
    add("GET", "https://cdn.shop.test/static/promo-video-poster.png", 200, 1_800, 6_000_000, "image/png",
        resp_headers={"Cache-Control": "public, max-age=86400"})
    for n in range(40):
        add("GET", f"https://api.shop.test/api/products/{n}", 200, rnd.uniform(40, 600),
            rnd.randint(300, 9_000), "application/json", req_headers=auth)
    for t in (1400.0, 2600.0, 3500.0):
        add("GET", f"https://api.shop.test/api/search?q=slow{int(t)}", 200, t, 12_000, "application/json",
            req_headers=auth)
    for _ in range(12):
        add("GET", f"https://api.shop.test/api/cart?token={FAKE_SECRETS[0]}", 200, rnd.uniform(60, 220),
            1_200, "application/json", req_headers=auth)
    add("GET", "https://cdn.shop.test/static/old-logo.png", 404, 40, 0, "text/html")
    add("GET", "https://cdn.shop.test/static/missing.css", 404, 35, 0, "text/html")
    add("GET", "https://api.shop.test/api/me", 401, 55, 90, "application/json", req_headers=auth)
    add("POST", "https://api.shop.test/api/checkout", 500, 420, 150, "application/json",
        resp_headers={"Set-Cookie": f"session={FAKE_SECRETS[1]}; HttpOnly", "Content-Type": "application/json"},
        req_headers=auth)
    return _har(out)


def build_api(rnd: random.Random) -> dict:
    out: list[dict] = []
    auth = {"Authorization": FAKE_SECRETS[2], "X-Api-Key": FAKE_SECRETS[3]}

    def add(*a, **k):
        out.append(_entry(len(out), *a, **k))

    for n in range(50):
        add("GET", f"https://api.svc.test/v2/orders/{n}", 200, rnd.uniform(30, 500),
            rnd.randint(500, 20_000), "application/json", req_headers=auth)
    for _ in range(5):
        add("GET", "https://api.svc.test/v2/status", 200, rnd.uniform(20, 90), 200, "application/json",
            req_headers=auth)
    add("GET", f"https://api.svc.test/v2/export?api_key={FAKE_SECRETS[3]}&format=csv", 200, 1_700, 3_200_000,
        "text/csv", req_headers=auth)
    add("GET", "https://api.svc.test/v2/report/monthly", 200, 1_200, 40_000, "application/json", req_headers=auth)
    add("GET", "https://api.svc.test/v2/report/yearly", 200, 5_400, 90_000, "application/json", req_headers=auth)
    add("GET", "https://api.svc.test/v2/orders/9999", 404, 45, 80, "application/json", req_headers=auth)
    add("POST", "https://api.svc.test/v2/orders", 502, 3_100, 300, "text/html",
        resp_headers={"Set-Cookie": f"lb={FAKE_SECRETS[1]}"}, req_headers=auth)
    add("GET", "https://api.svc.test/v2/orders/12", 0, 0, 0, "")
    add("GET", "https://static.svc.test/docs/logo.svg", 200, 25, 4_000, "image/svg+xml")
    add("GET", "https://static.svc.test/docs/app.js", 200, 60, 180_000, "application/javascript")
    return _har(out)


def generate(out_dir: str | Path) -> list[Path]:
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    rnd = random.Random(SEED)
    paths = []
    for name, builder in (("shop.har", build_shop), ("api.har", build_api)):
        p = out / name
        p.write_text(json.dumps(builder(rnd), ensure_ascii=False, indent=1) + "\n", encoding="utf-8", newline="\n")
        paths.append(p)
    return paths


if __name__ == "__main__":
    target = sys.argv[1] if len(sys.argv) > 1 else Path(__file__).resolve().parent
    for path in generate(target):
        print(path)
