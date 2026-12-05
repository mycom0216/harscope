"""분석 결과를 마크다운/JSON 으로 출력한다."""
from __future__ import annotations

import json

from .rules import RULES


# 규칙이 완성한 결과 스냅샷만 직렬화한다. 원본 HAR 본문이나 요청을 다시 읽지 않는다.
def render_json(result: dict) -> str:
    return json.dumps(result, ensure_ascii=False, indent=2)


# 사람이 읽는 출력으로 바꾸되 심각도·호스트·규칙의 데이터 출처는 JSON과 같다.
def render_md(result: dict, source: str = "") -> str:
    s = result["summary"]
    sc = result["severity_counts"]
    lines = ["# HarScope 리포트", ""]
    if source:
        lines += [f"- 파일: `{source}`"]
    lines += [
        f"- 요청 {s['requests']}건 · 전송량 {s['total_bytes']:,} bytes · 누적 시간 {s['total_time_ms']:,.0f}ms",
        f"- 기준: 느림 ≥ {s['slow_ms']:g}ms · 큼 ≥ {s['large_bytes']:,} bytes · 규칙별 상위 {s['top']}건 표시",
        f"- 발견: HIGH {sc['HIGH']} / MEDIUM {sc['MEDIUM']} / LOW {sc['LOW']}",
        "- 민감 헤더(Authorization, Cookie, Set-Cookie 등)와 URL 의 token/key 류 값은 `***` 로 가렸습니다.",
        "",
        "## 호스트별 통계",
        "",
        "| 호스트 | 요청 | 전송량(bytes) | 평균(ms) |",
        "|---|---:|---:|---:|",
    ]
    for h in result["hosts"][: s["top"]]:
        lines.append(f"| {h['host']} | {h['requests']} | {h['bytes']:,} | {h['avg_ms']:g} |")

    for rule, title in RULES.items():
        total = result["rule_totals"][rule]
        items = [f for f in result["findings"] if f["rule"] == rule]
        lines += ["", f"## {rule} {title} ({total}건)", ""]
        if not items:
            lines.append("없음")
            continue
        lines += ["| 심각도 | 메서드 | URL | 내용 |", "|---|---|---|---|"]
        for f in items:
            lines.append(f"| {f['severity']} | {f['method']} | `{f['url']}` | {f['message']} |")
        if total > len(items):
            lines.append(f"\n… 외 {total - len(items)}건")
        if rule == "HS002":
            for f in items:
                hdr = ", ".join(f"{k}: {v}" for k, v in f["resp_headers"].items())
                if hdr:
                    lines.append(f"\n- `{f['url']}` 응답 헤더 → {hdr}")
    return "\n".join(lines) + "\n"
