"""분석 규칙. 모든 URL/헤더는 마스킹된 뒤에만 결과에 들어간다.

HS001 느린 요청 / HS002 실패 응답 / HS003 큰 응답 / HS004 캐시 정책 없는 정적 리소스 / HS005 반복 요청
"""
from __future__ import annotations

from collections import Counter, defaultdict
from urllib.parse import urlsplit

from .mask import mask_headers, mask_url
from .parser import Entry

SEVERITY = {"LOW": 1, "MEDIUM": 2, "HIGH": 3}
STATIC_EXT = {"js", "mjs", "css", "png", "jpg", "jpeg", "gif", "svg", "webp", "ico", "woff", "woff2", "ttf"}
STATIC_MIME = ("image/", "font/", "text/css", "text/javascript", "application/javascript", "application/x-javascript")
RULES = {
    "HS001": "느린 요청",
    "HS002": "실패 응답",
    "HS003": "큰 응답",
    "HS004": "캐시 정책 없는 정적 리소스",
    "HS005": "동일 URL 반복 요청",
}


def _is_static(e: Entry) -> bool:
    path = urlsplit(e.url).path.lower()
    ext = path.rsplit(".", 1)[-1] if "." in path.rsplit("/", 1)[-1] else ""
    return ext in STATIC_EXT or e.mime.startswith(STATIC_MIME)


def _host(url: str) -> str:
    try:
        return urlsplit(url).hostname or "(unknown)"
    except ValueError:
        return "(unknown)"


def analyze(entries: list[Entry], slow_ms: float = 1000, large_bytes: int = 1_000_000,
            top: int = 10, repeat_min: int = 3) -> dict:
    """entries 를 분석해 요약·호스트 통계·규칙별 상위 top 건의 finding 을 돌려준다.

    rule_totals/severity_counts/max_severity 는 top 으로 잘리기 전 전체 기준이다.
    """
    found: dict[str, list[dict]] = {r: [] for r in RULES}

    for e in entries:
        # 판정은 시간·상태·크기 같은 모델 값을 읽고, 보고서에 넣는 주소는 마스킹된 표현만 사용한다.
        murl = mask_url(e.url)
        if e.time_ms >= slow_ms:
            sev = "HIGH" if e.time_ms >= slow_ms * 3 else "MEDIUM"
            found["HS001"].append({
                "rule": "HS001", "severity": sev, "method": e.method, "url": murl,
                "time_ms": round(e.time_ms, 1), "message": f"{e.time_ms:.0f}ms (기준 {slow_ms:.0f}ms)"})
        if e.status == 0 or e.status >= 400:
            sev = "MEDIUM" if 400 <= e.status < 500 else "HIGH"
            label = "차단/실패(status 0)" if e.status == 0 else f"HTTP {e.status}"
            found["HS002"].append({
                "rule": "HS002", "severity": sev, "method": e.method, "url": murl,
                "status": e.status, "message": label,
                "resp_headers": mask_headers(e.resp_headers)})
        if e.size >= large_bytes:
            sev = "HIGH" if e.size >= large_bytes * 5 else "MEDIUM"
            found["HS003"].append({
                "rule": "HS003", "severity": sev, "method": e.method, "url": murl,
                "bytes": e.size, "message": f"{e.size:,} bytes (기준 {large_bytes:,})"})
        if (e.status == 200 and _is_static(e) and not e.cache_control.strip() and not e.has_expires):
            found["HS004"].append({
                "rule": "HS004", "severity": "LOW", "method": e.method, "url": murl,
                "bytes": e.size, "message": "Cache-Control/Expires 없음"})

    # GET 반복은 마스킹된 URL을 기준으로 묶는다. 민감값이 다른 주소도 같은 그룹으로 집계될 수 있다.
    repeats = Counter(mask_url(e.url) for e in entries if e.method == "GET")
    for url, n in repeats.items():
        if n >= repeat_min:
            found["HS005"].append({
                "rule": "HS005", "severity": "MEDIUM" if n >= 10 else "LOW", "method": "GET",
                "url": url, "count": n, "message": f"{n}회 반복 요청"})

    keys = {
        "HS001": lambda f: -f["time_ms"],
        "HS002": lambda f: (-f["status"], f["url"]),
        "HS003": lambda f: -f["bytes"],
        "HS004": lambda f: (-f["bytes"], f["url"]),
        "HS005": lambda f: (-f["count"], f["url"]),
    }
    # 표시할 상위 건수로 자르기 전에 전체 심각도와 개수를 세므로 숨겨진 항목도 종료 기준에 포함된다.
    totals = {r: len(v) for r, v in found.items()}
    sev_counts = {"HIGH": 0, "MEDIUM": 0, "LOW": 0}
    for items in found.values():
        for f in items:
            sev_counts[f["severity"]] += 1
    findings: list[dict] = []
    for rule, items in found.items():
        items.sort(key=keys[rule])
        findings.extend(items[:top])

    # 호스트별 시간은 합계를 먼저 계산한다. 이후 요청 수로 나눠 평균을 출력한다.
    hosts: dict[str, dict] = defaultdict(lambda: {"requests": 0, "bytes": 0, "time_ms": 0.0})
    for e in entries:
        h = hosts[_host(e.url)]
        h["requests"] += 1
        h["bytes"] += e.size
        h["time_ms"] += e.time_ms
    host_rows = [
        {"host": name, "requests": h["requests"], "bytes": h["bytes"],
         "avg_ms": round(h["time_ms"] / h["requests"], 1)}
        for name, h in hosts.items()
    ]
    host_rows.sort(key=lambda r: (-r["requests"], r["host"]))

    max_sev = max((SEVERITY[s] for s, n in sev_counts.items() if n), default=0)
    return {
        "summary": {
            "requests": len(entries),
            "total_bytes": sum(e.size for e in entries),
            "total_time_ms": round(sum(e.time_ms for e in entries), 1),
            "slow_ms": slow_ms, "large_bytes": large_bytes, "top": top,
        },
        "hosts": host_rows,
        "rule_totals": totals,
        "severity_counts": sev_counts,
        "max_severity": max_sev,
        "findings": findings,
    }
