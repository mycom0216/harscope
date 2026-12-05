from __future__ import annotations

import argparse
import math
import sys

from .parser import HarError, load_har
from .report import render_json, render_md
from .rules import SEVERITY, analyze


def _build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="harscope", description="HAR 성능·오류 분석기")
    sub = p.add_subparsers(dest="cmd", required=True)
    a = sub.add_parser("analyze", help="HAR 파일을 분석한다")
    a.add_argument("file")
    a.add_argument("--slow-ms", type=float, default=1000, help="느린 요청 기준(ms), 기본 1000")
    a.add_argument("--large-bytes", type=int, default=1_000_000, help="큰 응답 기준(bytes), 기본 1000000")
    a.add_argument("--top", type=int, default=10, help="규칙별 표시 건수, 기본 10")
    a.add_argument("--format", choices=["md", "json"], default="md")
    a.add_argument("--fail-on", choices=["none", "low", "medium", "high"], default="none",
                   help="이 심각도 이상이 하나라도 있으면 종료코드 1")
    return p


def main(argv: list[str] | None = None) -> int:
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(encoding="utf-8")
    args = _build_parser().parse_args(argv)
    # 유효한 표시 건수와 문턱값을 먼저 확인한다. 무한대와 NaN은 비교 결과를 왜곡할 수 있다.
    if args.top < 1 or not math.isfinite(args.slow_ms) or args.slow_ms < 0 or args.large_bytes < 0:
        print("오류: --top 은 1 이상, --slow-ms/--large-bytes 는 0 이상이어야 합니다", file=sys.stderr)
        return 2
    try:
        entries = load_har(args.file)
    except HarError as exc:
        print(f"오류: {exc}", file=sys.stderr)
        return 2
    # 분석은 로컬 HAR 기록에 한정된다. 실제 요청 재전송 없이 결과를 만들고 심각도 기준으로 종료한다.
    result = analyze(entries, slow_ms=args.slow_ms, large_bytes=args.large_bytes, top=args.top)
    print(render_json(result) if args.format == "json" else render_md(result, args.file), end="\n")
    if args.fail_on != "none" and result["max_severity"] >= SEVERITY[args.fail_on.upper()]:
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
