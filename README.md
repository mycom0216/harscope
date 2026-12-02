# HarScope

HAR 파일 성능·오류 분석기. 느린 요청, 실패 응답, 큰 응답, 캐시 정책 없는 정적 리소스, 반복 요청을 찾고 호스트별 통계를 낸다. **리포트에는 민감 헤더 값과 URL 의 token/key 류 값을 평문으로 출력하지 않는다.** 외부 의존성 없음(Python 3.10+ 표준 라이브러리), 네트워크 접근 없음.

## 실행
```bash
cd harscope
set PYTHONPATH=src            # PowerShell: $env:PYTHONPATH="src"
python -m harscope analyze samples/shop.har
python -m harscope analyze samples/api.har --slow-ms 500 --top 5 --format json
python -m harscope analyze samples/shop.har --fail-on high   # HIGH 발견 시 종료코드 1
python -m unittest discover -s tests
python samples/make_samples.py    # 샘플 재생성(고정 시드, 같은 결과)
```

옵션: `--slow-ms`(기본 1000) · `--large-bytes`(기본 1000000) · `--top`(기본 10) · `--format md|json` · `--fail-on none|low|medium|high`
종료코드: 0 정상 · 1 `--fail-on` 기준 이상 발견 · 2 입력/옵션 오류

## 규칙
| ID | 내용 | 심각도 |
|---|---|---|
| HS001 | 느린 요청 (`time ≥ slow-ms`) | 3배 이상 HIGH, 그 외 MEDIUM |
| HS002 | 실패 응답 (status 0 또는 ≥400) | 4xx MEDIUM, 5xx/0 HIGH |
| HS003 | 큰 응답 (`size ≥ large-bytes`) | 5배 이상 HIGH, 그 외 MEDIUM |
| HS004 | 캐시 정책 없는 정적 리소스 | LOW |
| HS005 | 동일 GET URL 3회 이상 반복 | 10회 이상 MEDIUM, 그 외 LOW |

## 구조
```
src/harscope/   parser · mask · rules · report · cli
samples/        shop.har · api.har (가짜 데이터) · make_samples.py (고정 시드 생성기)
tests/          unittest 35개
docs/           요구사항 분석서·명세서, 개발일정표, 포트폴리오, 순서도, 데이터 정의서
```

## 한계
- 마스킹 대상은 URL 쿼리·userinfo·fragment 와 지정한 헤더 6종뿐이다. 경로(path)의 토큰, 본문, 목록에 없는 비밀 헤더는 가리지 못한다.
- 파라미터 이름에 `key`, `auth` 등이 포함되면 비밀이 아니어도 값을 가린다.
- `entries[].time` 하나만 사용하며 dns/connect/wait 단계는 분석하지 않는다.
- 파일 전체를 메모리에 읽는다. 성능 수치는 합성 데이터 1회 측정이다.

문서는 [docs/](docs/) 참고:
[01 요구사항 분석서](docs/01_요구사항분석서.md) · [02 요구사항 명세서](docs/02_요구사항명세서.md) · [03 개발 일정표](docs/03_개발일정표.md) · [04 포트폴리오](docs/04_포트폴리오.md) · [05 순서도](docs/05_순서도.md) · [06 데이터 정의서](docs/06_데이터정의서.md)
