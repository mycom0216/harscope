import contextlib
import io
import json
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(ROOT / "samples"))

import make_samples  # noqa: E402
from harscope import cli  # noqa: E402
from harscope.mask import MASK, mask_headers, mask_url  # noqa: E402
from harscope.parser import Entry, HarError, load_har, parse_har  # noqa: E402
from harscope.rules import analyze  # noqa: E402

SHOP = ROOT / "samples" / "shop.har"
API = ROOT / "samples" / "api.har"


def mk(url="https://a.test/x", status=200, time=100.0, size=1000, mime="application/json",
       cc="", expires=False, method="GET", resp_headers=None):
    return Entry(method=method, url=url, status=status, time_ms=time, size=size, mime=mime,
                 cache_control=cc, has_expires=expires, resp_headers=resp_headers or [])


def run_cli(*argv):
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        code = cli.main(list(argv))
    return code, out.getvalue(), err.getvalue()


def totals(entries, **kw):
    return analyze(entries, **kw)["rule_totals"]


# HAR에 누락값 및 잘못된 자료형이 들어왔을 때 정규화와 입력 오류를 구분하는지 확인한다.
class TestParser(unittest.TestCase):
    def test_parse_basic_fields(self):
        data = {"log": {"entries": [{
            "time": 12.5,
            "request": {"method": "post", "url": "https://a.test/p", "headers": [{"name": "A", "value": "1"}]},
            "response": {"status": 201, "bodySize": 50,
                         "headers": [{"name": "Cache-Control", "value": "max-age=5"}, {"name": "Expires", "value": "x"}],
                         "content": {"size": 99, "mimeType": "Application/JSON; charset=utf-8"}}}]}}
        e = parse_har(data)[0]
        self.assertEqual((e.method, e.status, e.size, e.mime), ("POST", 201, 50, "application/json"))
        self.assertEqual(e.cache_control, "max-age=5")
        self.assertTrue(e.has_expires)

    def test_size_falls_back_to_content_size(self):
        data = {"log": {"entries": [{"request": {"url": "u"},
                                     "response": {"status": 200, "bodySize": -1, "content": {"size": 777}}}]}}
        self.assertEqual(parse_har(data)[0].size, 777)

    def test_missing_fields_use_defaults(self):
        e = parse_har({"log": {"entries": [{}]}})[0]
        self.assertEqual((e.method, e.status, e.time_ms, e.size), ("GET", 0, 0.0, 0))

    def test_invalid_structure(self):
        for bad in ({}, {"log": {}}, {"log": {"entries": "x"}}, [], None):
            with self.assertRaises(HarError):
                parse_har(bad)

    def test_bad_nested_fields_return_cli_input_error(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "bad.har"
            for entry, field in [
                ({"request": []}, "request"),
                ({"response": "not an object"}, "response"),
                ({"response": {"content": 42}}, "response.content"),
                ({"request": {"headers": 42}}, "request.headers"),
            ]:
                with self.subTest(field=field):
                    p.write_text(json.dumps({"log": {"entries": [entry]}}))
                    code, out, err = run_cli("analyze", str(p), "--format", "json")
                    self.assertEqual((code, out), (2, ""))
                    self.assertIn(f"log.entries[0].{field}:", err)

    def test_nonfinite_metrics_and_thresholds_return_input_error(self):
        with self.assertRaises(HarError):
            parse_har({"log": {"entries": [{"response": {"status": float("inf")}}]}})
        code, out, err = run_cli("analyze", str(SHOP), "--slow-ms", "nan", "--format", "json")
        self.assertEqual((code, out), (2, ""))
        self.assertIn("--slow-ms", err)

    def test_load_errors(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "bad.har"
            p.write_text("{not json", encoding="utf-8")
            with self.assertRaises(HarError):
                load_har(p)
            with self.assertRaises(HarError):
                load_har(Path(d) / "nope.har")

    def test_load_bom_file(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "bom.har"
            p.write_bytes(b"\xef\xbb\xbf" + b'{"log": {"entries": []}}')
            self.assertEqual(load_har(p), [])


class TestMask(unittest.TestCase):
    def test_query_params_masked(self):
        m = mask_url("https://a.test/p?token=abc123&page=2&API_KEY=k&sessionId=s")
        for secret in ("abc123", "=k&", "=s"):
            self.assertNotIn(secret, m)
        self.assertIn("page=2", m)
        self.assertEqual(m.count(MASK), 3)

    def test_userinfo_and_fragment_removed(self):
        m = mask_url("https://user:pw@a.test/p#access_token=zzz")
        self.assertNotIn("pw", m)
        self.assertNotIn("user", m)
        self.assertNotIn("zzz", m)
        self.assertTrue(m.startswith("https://***@a.test/p"))

    def test_invalid_url(self):
        self.assertEqual(mask_url("http://[::1"), "(invalid-url)")

    def test_plain_url_unchanged(self):
        self.assertEqual(mask_url("https://a.test/a/b?x=1&y=2"), "https://a.test/a/b?x=1&y=2")

    def test_headers_masked_case_insensitive(self):
        m = mask_headers([("AUTHORIZATION", "Bearer s"), ("cookie", "a=b"), ("Set-Cookie", "c=d"),
                          ("X-Api-Key", "k"), ("Content-Type", "text/html")])
        self.assertEqual(m["AUTHORIZATION"], MASK)
        self.assertEqual(m["cookie"], MASK)
        self.assertEqual(m["Set-Cookie"], MASK)
        self.assertEqual(m["X-Api-Key"], MASK)
        self.assertEqual(m["Content-Type"], "text/html")


class TestRules(unittest.TestCase):
    def test_slow_boundary_and_severity(self):
        r = analyze([mk(time=999.9), mk(url="https://a.test/b", time=1000),
                     mk(url="https://a.test/c", time=3000)])
        slow = [f for f in r["findings"] if f["rule"] == "HS001"]
        self.assertEqual([f["severity"] for f in slow], ["HIGH", "MEDIUM"])
        self.assertEqual(r["rule_totals"]["HS001"], 2)

    def test_failed_statuses(self):
        r = analyze([mk(url="https://a.test/1", status=399), mk(url="https://a.test/2", status=404),
                     mk(url="https://a.test/3", status=500), mk(url="https://a.test/4", status=0)])
        sev = {f["status"]: f["severity"] for f in r["findings"] if f["rule"] == "HS002"}
        self.assertEqual(sev, {404: "MEDIUM", 500: "HIGH", 0: "HIGH"})

    def test_large_boundary(self):
        r = analyze([mk(url="https://a.test/1", size=999_999), mk(url="https://a.test/2", size=1_000_000),
                     mk(url="https://a.test/3", size=5_000_000)])
        sev = [f["severity"] for f in r["findings"] if f["rule"] == "HS003"]
        self.assertEqual(sev, ["HIGH", "MEDIUM"])

    def test_cache_rule(self):
        es = [
            mk(url="https://a.test/a.js", mime="application/javascript"),            # 대상
            mk(url="https://a.test/b.png", mime=""),                                  # 확장자로 대상
            mk(url="https://a.test/c.css", mime="text/css", cc="max-age=60"),         # 정책 있음
            mk(url="https://a.test/d.css", mime="text/css", expires=True),            # Expires 있음
            mk(url="https://a.test/e", mime="application/json"),                      # 정적 아님
            mk(url="https://a.test/f.js", mime="application/javascript", status=404),  # 200 아님
            mk(url="https://a.test/g.js", mime="application/javascript", cc="   "),   # 공백은 없음
        ]
        urls = sorted(f["url"] for f in analyze(es)["findings"] if f["rule"] == "HS004")
        self.assertEqual(urls, ["https://a.test/a.js", "https://a.test/b.png", "https://a.test/g.js"])

    def test_repeat_rule(self):
        es = [mk(url="https://a.test/r")] * 3 + [mk(url="https://a.test/q")] * 2 \
            + [mk(url="https://a.test/p", method="POST")] * 5 + [mk(url="https://a.test/m")] * 10
        r = analyze(es)
        rep = {f["url"]: f for f in r["findings"] if f["rule"] == "HS005"}
        self.assertEqual(set(rep), {"https://a.test/r", "https://a.test/m"})
        self.assertEqual(rep["https://a.test/r"]["severity"], "LOW")
        self.assertEqual(rep["https://a.test/m"]["severity"], "MEDIUM")

    def test_repeat_groups_by_masked_url(self):
        es = [mk(url=f"https://a.test/c?token=t{i}") for i in range(3)]
        self.assertEqual(totals(es)["HS005"], 1)

    def test_host_stats(self):
        r = analyze([mk(url="https://a.test/1", size=100, time=10), mk(url="https://a.test/2", size=300, time=30),
                     mk(url="https://b.test/1", size=5, time=5)])
        a, b = r["hosts"]
        self.assertEqual((a["host"], a["requests"], a["bytes"], a["avg_ms"]), ("a.test", 2, 400, 20.0))
        self.assertEqual((b["host"], b["requests"]), ("b.test", 1))
        self.assertEqual(r["summary"]["total_bytes"], 405)

    def test_top_limits_listing_but_not_totals(self):
        es = [mk(url=f"https://a.test/{i}", time=1000 + i) for i in range(25)]
        r = analyze(es, top=5)
        self.assertEqual(r["rule_totals"]["HS001"], 25)
        self.assertEqual(len([f for f in r["findings"] if f["rule"] == "HS001"]), 5)
        self.assertEqual(r["severity_counts"]["MEDIUM"], 25)
        self.assertEqual(r["findings"][0]["time_ms"], 1024)  # 느린 순

    def test_empty_input(self):
        r = analyze([])
        self.assertEqual(r["max_severity"], 0)
        self.assertEqual(r["summary"]["requests"], 0)
        self.assertEqual(r["hosts"], [])

    def test_custom_thresholds(self):
        r = analyze([mk(time=500, size=2000)], slow_ms=400, large_bytes=1500)
        self.assertEqual((r["rule_totals"]["HS001"], r["rule_totals"]["HS003"]), (1, 1))


# 탐지 결과를 만들더라도 보고서에 민감값은 포함되지 않아야 한다. 출력 형식별로 이 경계를 점검한다.
class TestNoSecretsInReports(unittest.TestCase):
    def test_constructed_entry_masked_in_both_formats(self):
        e = mk(url="https://u:pw@a.test/x?token=SECRETVAL&ok=1", status=500,
               resp_headers=[("Set-Cookie", "sid=COOKIEVAL"), ("Authorization", "Bearer AUTHVAL"),
                             ("Content-Type", "text/plain")])
        data = {"log": {"entries": [{
            "time": 1, "request": {"method": "GET", "url": e.url},
            "response": {"status": 500, "headers": [{"name": k, "value": v} for k, v in e.resp_headers],
                         "content": {"size": 1, "mimeType": "text/plain"}}}]}}
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "x.har"
            p.write_text(json.dumps(data), encoding="utf-8")
            for fmt in ("md", "json"):
                code, out, _ = run_cli("analyze", str(p), "--format", fmt)
                self.assertEqual(code, 0)
                for secret in ("SECRETVAL", "COOKIEVAL", "AUTHVAL", "pw@", "u:pw"):
                    self.assertNotIn(secret, out, f"{fmt} 에 {secret} 노출")
                self.assertIn("text/plain", out)

    def test_sample_reports_have_no_fake_secrets(self):
        for sample in (SHOP, API):
            for fmt in ("md", "json"):
                _, out, _ = run_cli("analyze", str(sample), "--format", fmt, "--top", "100")
                for secret in make_samples.FAKE_SECRETS + ["FAKE_9f3a", "FAKE_77c1", "FAKE-AUTH", "FAKE_55"]:
                    self.assertNotIn(secret, out, f"{sample.name}/{fmt} 에 {secret} 노출")

    def test_samples_actually_contain_secrets(self):
        # 마스킹 테스트가 의미 있으려면 샘플 입력에는 비밀이 들어 있어야 한다.
        for sample in (SHOP, API):
            text = sample.read_text(encoding="utf-8")
            self.assertTrue(any(s in text for s in make_samples.FAKE_SECRETS))


class TestSamples(unittest.TestCase):
    def test_shop_counts(self):
        r = analyze(load_har(SHOP))
        self.assertEqual(r["summary"]["requests"], 92)
        self.assertEqual(r["rule_totals"], {"HS001": 4, "HS002": 4, "HS003": 2, "HS004": 10, "HS005": 1})
        self.assertEqual(r["severity_counts"], {"HIGH": 3, "MEDIUM": 8, "LOW": 10})

    def test_api_counts(self):
        r = analyze(load_har(API))
        self.assertEqual(r["summary"]["requests"], 63)
        self.assertEqual(r["rule_totals"], {"HS001": 4, "HS002": 3, "HS003": 1, "HS004": 2, "HS005": 1})
        self.assertEqual(r["severity_counts"], {"HIGH": 4, "MEDIUM": 4, "LOW": 3})

    def test_generator_is_reproducible(self):
        with tempfile.TemporaryDirectory() as d:
            for p in make_samples.generate(d):
                self.assertEqual(p.read_bytes(), (ROOT / "samples" / p.name).read_bytes(), p.name)


class TestCli(unittest.TestCase):
    def test_json_output_is_valid(self):
        code, out, _ = run_cli("analyze", str(SHOP), "--format", "json")
        self.assertEqual(code, 0)
        r = json.loads(out)
        self.assertEqual(set(r), {"summary", "hosts", "rule_totals", "severity_counts", "max_severity", "findings"})

    def test_markdown_has_sections(self):
        _, out, _ = run_cli("analyze", str(SHOP))
        for header in ("# HarScope 리포트", "## 호스트별 통계", "## HS001", "## HS005"):
            self.assertIn(header, out)

    def test_fail_on_levels(self):
        self.assertEqual(run_cli("analyze", str(SHOP), "--fail-on", "high")[0], 1)
        self.assertEqual(run_cli("analyze", str(SHOP), "--fail-on", "low")[0], 1)
        self.assertEqual(run_cli("analyze", str(SHOP), "--fail-on", "none")[0], 0)
        self.assertEqual(run_cli("analyze", str(SHOP))[0], 0)

    def test_fail_on_high_ignores_lower_severities(self):
        data = {"log": {"entries": [{"request": {"url": "https://a.test/a.js"},
                                     "response": {"status": 200, "content": {"size": 10, "mimeType": "text/css"}}}]}}
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "low.har"
            p.write_text(json.dumps(data), encoding="utf-8")
            self.assertEqual(run_cli("analyze", str(p), "--fail-on", "high")[0], 0)
            self.assertEqual(run_cli("analyze", str(p), "--fail-on", "medium")[0], 0)
            self.assertEqual(run_cli("analyze", str(p), "--fail-on", "low")[0], 1)

    def test_fail_on_uses_totals_not_truncated_list(self):
        # --top 1 이어도 전체 기준으로 판정
        self.assertEqual(run_cli("analyze", str(API), "--top", "1", "--fail-on", "high")[0], 1)

    def test_bad_inputs_exit_2(self):
        with tempfile.TemporaryDirectory() as d:
            bad = Path(d) / "bad.har"
            bad.write_text("nope", encoding="utf-8")
            code, _, err = run_cli("analyze", str(bad))
            self.assertEqual(code, 2)
            self.assertIn("오류", err)
            self.assertEqual(run_cli("analyze", str(Path(d) / "missing.har"))[0], 2)
        self.assertEqual(run_cli("analyze", str(SHOP), "--top", "0")[0], 2)
        self.assertEqual(run_cli("analyze", str(SHOP), "--slow-ms", "-1")[0], 2)

    def test_threshold_options(self):
        _, out, _ = run_cli("analyze", str(SHOP), "--format", "json", "--slow-ms", "5000")
        self.assertEqual(json.loads(out)["rule_totals"]["HS001"], 0)

    def test_module_entrypoint(self):
        import os
        import subprocess
        env = dict(os.environ, PYTHONPATH=str(ROOT / "src"), PYTHONIOENCODING="utf-8")
        p = subprocess.run([sys.executable, "-m", "harscope", "analyze", str(SHOP), "--format", "json"],
                           capture_output=True, env=env, timeout=30)
        self.assertEqual(p.returncode, 0, p.stderr.decode("utf-8", "replace"))
        self.assertEqual(json.loads(p.stdout.decode("utf-8"))["summary"]["requests"], 92)


if __name__ == "__main__":
    unittest.main()
