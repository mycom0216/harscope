"""민감값 마스킹. 리포트에는 이 모듈을 거친 값만 나가야 한다."""
from __future__ import annotations

import re
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

MASK = "***"
SENSITIVE_HEADERS = frozenset(
    {"authorization", "proxy-authorization", "cookie", "set-cookie", "x-api-key", "x-auth-token"}
)
_SENSITIVE_PARAM = re.compile(r"(token|key|secret|passw|auth|sig|session|credential|jwt)", re.I)


# HAR의 URL은 경로뿐 아니라 질의 문자열도 포함할 수 있습니다. 헤더를 가렸다고 URL까지 안전해지는 것은 아닙니다.
# 새 출력 형식을 추가할 때는 URL과 헤더를 각각 마스킹한 결과를 사용해야 합니다.
def mask_url(url: str) -> str:
    """쿼리의 민감 파라미터 값, userinfo, fragment 를 가린다."""
    try:
        # 주소 전체를 문자열 치환하지 않고 구조로 분리한다. 주소 표시에 필요 없는 fragment는 내보내지 않는다.
        parts = urlsplit(url)
        netloc = parts.netloc
        if "@" in netloc:
            netloc = MASK + "@" + netloc.rsplit("@", 1)[1]
        query = urlencode(
            [(k, MASK if _SENSITIVE_PARAM.search(k) else v)
             for k, v in parse_qsl(parts.query, keep_blank_values=True)],
            safe="*",
        )
        return urlunsplit((parts.scheme, netloc, parts.path, query, ""))
    except ValueError:
        return "(invalid-url)"


def mask_headers(headers) -> dict[str, str]:
    """헤더 목록을 {이름: 값} 으로 바꾸며 민감 헤더 값은 가린다. 같은 이름은 마지막 값."""
    out: dict[str, str] = {}
    # 헤더 이름은 대소문자를 구분하지 않아야 하므로 조회할 때만 소문자로 정규화한다.
    for name, value in headers:
        out[name] = MASK if name.lower() in SENSITIVE_HEADERS else value
    return out
