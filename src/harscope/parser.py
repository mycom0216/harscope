"""HAR(JSON) 파서. 분석에 필요한 필드만 뽑아 Entry로 만든다."""
from __future__ import annotations

import json
import math
from dataclasses import dataclass, field
from pathlib import Path


class HarError(Exception):
    """HAR 파일을 읽거나 해석할 수 없을 때."""


@dataclass
class Entry:
    method: str
    url: str
    status: int
    time_ms: float
    size: int
    mime: str
    cache_control: str = ""
    has_expires: bool = False
    req_headers: list = field(default_factory=list)
    resp_headers: list = field(default_factory=list)


def _object(value, where: str) -> dict:
    if value is None:
        return {}
    if not isinstance(value, dict):
        raise HarError(f"{where}: 객체여야 합니다")
    return value


def _headers(items, where: str) -> list[tuple[str, str]]:
    if items is None:
        return []
    if not isinstance(items, list):
        raise HarError(f"{where}: 목록이어야 합니다")
    out = []
    for h in items:
        if isinstance(h, dict):
            out.append((str(h.get("name", "")), str(h.get("value", ""))))
    return out


# HAR 숫자는 bool이나 유한하지 않은 값도 들어올 수 있다. 필드 부재와 표현 범위 초과는 다르게 처리한다.
def _num(value, default=0.0) -> float:
    if not isinstance(value, (int, float)) or isinstance(value, bool):
        return default
    try:
        number = float(value)
    except OverflowError:
        raise HarError("HAR 수치가 지원 범위를 벗어났습니다") from None
    if not math.isfinite(number):
        raise HarError("HAR 수치가 유한하지 않습니다")
    return number


def parse_har(data) -> list[Entry]:
    try:
        raw = data["log"]["entries"]
    except (KeyError, TypeError):
        raise HarError("HAR 형식이 아닙니다: log.entries 가 없습니다") from None
    if not isinstance(raw, list):
        raise HarError("HAR 형식이 아닙니다: log.entries 가 목록이 아닙니다")
    entries: list[Entry] = []
    for i, e in enumerate(raw):
        if not isinstance(e, dict):
            continue
        where = f"log.entries[{i}]"
        req = _object(e.get("request"), f"{where}.request")
        res = _object(e.get("response"), f"{where}.response")
        content = _object(res.get("content"), f"{where}.response.content")
        # 전송 본문 크기를 우선 쓰고 양수가 아니면 content.size를 참고한다. 크기는 음수로 저장하지 않는다.
        body = _num(res.get("bodySize"), -1)
        size = body if body > 0 else max(_num(content.get("size"), 0), 0)
        resp_headers = _headers(res.get("headers"), f"{where}.response.headers")
        # 캐시 헤더의 존재 판정에는 대소문자 정규화 맵을 사용한다. 원본 이름을 유지한 목록은 별도로 보존한다.
        lower = {k.lower(): v for k, v in resp_headers}
        entries.append(
            Entry(
                method=str(req.get("method", "GET")).upper(),
                url=str(req.get("url", "")),
                status=int(_num(res.get("status"), 0)),
                time_ms=max(_num(e.get("time"), 0.0), 0.0),
                size=int(size),
                mime=str(content.get("mimeType", "")).split(";")[0].strip().lower(),
                cache_control=lower.get("cache-control", ""),
                has_expires="expires" in lower,
                req_headers=_headers(req.get("headers"), f"{where}.request.headers"),
                resp_headers=resp_headers,
            )
        )
    return entries


def load_har(path: str | Path) -> list[Entry]:
    try:
        text = Path(path).read_text(encoding="utf-8-sig")
    except OSError as exc:
        raise HarError(f"파일을 읽을 수 없습니다: {exc.strerror or exc}") from None
    except UnicodeDecodeError:
        raise HarError("UTF-8 텍스트 파일이 아닙니다") from None
    try:
        data = json.loads(text)
    except json.JSONDecodeError as exc:
        raise HarError(f"JSON 파싱 실패: {exc.msg} (줄 {exc.lineno})") from None
    return parse_har(data)
