"""Responses API provider against a local fake server (never the real API)."""
import json
import os
import secrets
import tempfile
import unittest
from pathlib import Path

from fake_openai import FakeResponses, ok
from providers.openai_responses import API_PATH, BudgetExceeded, ProviderError, ResponsesProvider, read_key_file

POSIX = os.name == "posix"

class ProviderFixture(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.dir = Path(self.tmp.name)
        self.key = "sk-test-" + secrets.token_hex(20)
        self.key_file = self.dir / "openai.key"
        self.key_file.write_text(self.key + "\n")
        os.chmod(self.key_file, 0o600)
        self.replies = []
        self.fake = FakeResponses(lambda payload: self.replies.pop(0) if self.replies else ok("{}"))
        self.addCleanup(self.fake.close)
        self.sleeps = []

    def config(self, **over):
        cfg = {"type": "openai_responses", "model": "operator-chosen-model", "key_file": str(self.key_file),
               "max_output_tokens": 200, "price_input_per_mtok": 2.0, "price_output_per_mtok": 8.0,
               "max_tokens_per_call": 5000, "max_tokens_per_day": 20000, "max_usd_per_call": 0.05,
               "max_usd_per_day": 0.2, "spend_file": str(self.dir / "spend.json"), "timeout": 5, "max_retries": 2}
        cfg.update(over)
        return cfg

    def provider(self, **over):
        return ResponsesProvider(self.config(**over), sleep=self.sleeps.append, _test_endpoint=self.fake.endpoint)

class ProviderTests(ProviderFixture):
    def test_request_shape_and_usage_accounting(self):
        self.replies.append(ok('{"summary": "s"}', input_tokens=120, output_tokens=30))
        p = self.provider()
        result = p.complete("STABLE PREFIX", "variable input")
        path, headers, payload = self.fake.requests[0]
        self.assertEqual(path, API_PATH)
        self.assertEqual(payload, {"model": "operator-chosen-model", "instructions": "STABLE PREFIX",
                                   "input": "variable input", "max_output_tokens": 200, "store": False})
        self.assertEqual(headers["Authorization"], "Bearer " + self.key)
        self.assertEqual((result["text"], result["input_tokens"], result["output_tokens"]), ('{"summary": "s"}', 120, 30))
        self.assertAlmostEqual(result["usd"], 120 * 2 / 1e6 + 30 * 8 / 1e6)
        spend = json.loads((self.dir / "spend.json").read_text())
        self.assertEqual((spend["tokens"], spend["calls"]), (150, 1))
        if POSIX:
            self.assertEqual(os.stat(self.dir / "spend.json").st_mode & 0o777, 0o600)
        self.assertNotIn(self.key, repr(p))

    def test_budgets_refuse_before_any_request(self):
        with self.assertRaises(BudgetExceeded):
            self.provider(max_tokens_per_call=100).complete("x", "y")
        with self.assertRaises(BudgetExceeded):
            self.provider(max_usd_per_call=0.0001).complete("x", "y")
        self.assertEqual(self.fake.requests, [])
        p = self.provider(max_tokens_per_day=550)
        self.replies.append(ok("a", 300, 100))
        p.complete("x", "y")
        with self.assertRaises(BudgetExceeded):  # 400 spent + estimate (217) > 550
            p.complete("x", "y")
        self.assertEqual(len(self.fake.requests), 1)
        q = self.provider(max_tokens_per_day=550)  # spend persists across instances
        with self.assertRaises(BudgetExceeded):
            q.complete("x", "y")

    def test_reservation_survives_failure(self):
        self.replies += [(400, {"error": {"code": "bad_request", "message": "echo " + self.key}}, {})]
        p = self.provider()
        with self.assertRaises(ProviderError) as ctx:
            p.complete("x", "y")
        self.assertEqual(str(ctx.exception), "Provider HTTP 400 (bad_request)")
        self.assertGreater(json.loads((self.dir / "spend.json").read_text())["tokens"], 0, "over-count, never under")

    def test_retry_on_429_and_5xx_then_success(self):
        self.replies += [(429, {"error": {"type": "rate_limit"}}, {"Retry-After": "2"}), (503, b"busy", {}), ok("done")]
        self.assertEqual(self.provider().complete("x", "y")["text"], "done")
        self.assertEqual(len(self.fake.requests), 3)
        self.assertEqual(len(self.sleeps), 2)
        self.assertGreaterEqual(self.sleeps[0], 2)

    def test_retries_exhausted_and_errors_redacted(self):
        self.replies += [(500, {"error": {"message": self.key}}, {})] * 3
        with self.assertRaises(ProviderError) as ctx:
            self.provider().complete("x", "y")
        self.assertIn("HTTP 500", str(ctx.exception))
        self.assertNotIn(self.key, str(ctx.exception))
        self.assertNotIn("sk-test", str(ctx.exception))

    def test_response_size_cap_and_bad_documents(self):
        self.replies.append(ok("x" * 5000))
        with self.assertRaisesRegex(ProviderError, "too large"):
            self.provider(max_response_bytes=2048).complete("x", "y")
        self.replies.append((200, {"output": []}, {}))
        with self.assertRaisesRegex(ProviderError, "no output"):
            self.provider().complete("x", "y")
        self.replies.append((200, b"not json", {}))
        with self.assertRaisesRegex(ProviderError, "invalid JSON"):
            self.provider().complete("x", "y")

    def test_config_is_strict(self):
        for label, over in (("other url", {"url": "https://example.invalid/v1/responses"}),
                            ("http url", {"url": "http://api.openai.com/v1/responses"}),
                            ("no model", {"model": ""}),
                            ("unknown field", {"base_url": "https://x"}),
                            ("negative price", {"price_input_per_mtok": -1}),
                            ("bool tokens", {"max_output_tokens": True})):
            with self.subTest(label), self.assertRaises(ValueError):
                ResponsesProvider(self.config(**over))
        cfg = self.config()
        del cfg["model"]
        with self.assertRaises(ValueError):
            ResponsesProvider(cfg)
        with self.assertRaises(ValueError):
            ResponsesProvider(self.config(key_env="OPENAI_API_KEY"))  # both key sources
        with self.assertRaises(ValueError):
            ResponsesProvider(self.config(), _test_endpoint=("example.invalid", 443))
        ResponsesProvider(self.config(url="https://api.openai.com/v1/responses"))

    def test_key_from_env_and_key_file_checks(self):
        cfg = self.config()
        del cfg["key_file"]
        cfg["key_env"] = "OC_TEST_OPENAI_KEY"
        with self.assertRaises(ProviderError):
            ResponsesProvider(cfg, environ={})
        p = ResponsesProvider(cfg, environ={"OC_TEST_OPENAI_KEY": self.key}, _test_endpoint=self.fake.endpoint)
        self.replies.append(ok("env"))
        self.assertEqual(p.complete("x", "y")["text"], "env")
        if POSIX:
            os.chmod(self.key_file, 0o644)
            with self.assertRaises(ProviderError) as ctx:
                read_key_file(str(self.key_file))
            self.assertIn("chmod 600", str(ctx.exception))
            self.assertNotIn(self.key, str(ctx.exception))
            link = self.dir / "link.key"
            os.chmod(self.key_file, 0o600)
            link.symlink_to(self.key_file)
            with self.assertRaises(ProviderError):
                read_key_file(str(link))

if __name__ == "__main__":
    unittest.main()


def gemini_ok(text, prompt_tokens=90, completion_tokens=30, finish="stop"):
    return 200, {"id": "chat_test", "object": "chat.completion", "choices": [
        {"index": 0, "finish_reason": finish, "message": {"role": "assistant", "content": text}}],
        "usage": {"prompt_tokens": prompt_tokens, "completion_tokens": completion_tokens,
                  "total_tokens": prompt_tokens + completion_tokens}}, {}

class GeminiProviderTests(ProviderFixture):
    def gemini(self, **over):
        from providers.gemini_chat import GeminiChatProvider
        cfg = self.config(type="gemini_chat", **over)
        return GeminiChatProvider(cfg, sleep=self.sleeps.append, _test_endpoint=self.fake.endpoint)

    def test_request_shape_and_usage(self):
        from providers.gemini_chat import API_PATH as GEMINI_PATH
        self.replies.append(gemini_ok('{"verdict":"agree"}'))
        p = self.gemini(reasoning_effort="low")
        out = p.complete("RULES", "TASK DATA")
        path, headers, payload = self.fake.requests[0]
        self.assertEqual(path, GEMINI_PATH)
        self.assertEqual(headers["Authorization"], "Bearer " + self.key)
        self.assertEqual(payload, {"model": "operator-chosen-model", "max_tokens": 200, "reasoning_effort": "low",
                                   "messages": [{"role": "system", "content": "RULES"},
                                                {"role": "user", "content": "TASK DATA"}]})
        self.assertEqual((out["text"], out["input_tokens"], out["output_tokens"]), ('{"verdict":"agree"}', 90, 30))
        self.assertFalse(out["estimated"] or out["incomplete"])
        self.assertAlmostEqual(p.spend()["usd"], 90 * 2.0 / 1e6 + 30 * 8.0 / 1e6)
        self.assertIn("redacted", repr(p))
        self.assertNotIn(self.key, repr(p))

    def test_truncated_and_empty_replies(self):
        self.replies.append(gemini_ok("partial", finish="length"))
        self.assertTrue(self.gemini().complete("i", "x")["incomplete"])
        for body in ({"choices": []}, {"choices": [{"message": {"content": "  "}}]}, {"choices": "x"}):
            self.replies.append((200, body, {}))
            with self.subTest(body=body), self.assertRaises(ProviderError):
                self.gemini().complete("i", "x")

    def test_config(self):
        for over in ({"reasoning_effort": "max"}, {"url": "https://example.com/v1/chat/completions"},
                     {"url": "https://api.openai.com/v1/responses"}):
            with self.subTest(over=over), self.assertRaises(ValueError):
                self.gemini(**over)
        with self.assertRaises(BudgetExceeded):
            self.gemini(max_tokens_per_call=10).complete("i", "x" * 300)
        self.assertEqual(self.fake.requests, [])

class EgressProxyTests(ProviderFixture):
    def test_parse(self):
        from providers.openai_responses import parse_egress_proxy
        self.assertEqual(parse_egress_proxy("http://127.0.0.1:3128"), ("127.0.0.1", 3128))
        self.assertEqual(parse_egress_proxy("http://proxy.internal:8080/"), ("proxy.internal", 8080))
        for bad in ("https://127.0.0.1:3128", "http://user:pw@127.0.0.1:3128", "http://127.0.0.1",
                    "http://127.0.0.1:3128/path", "http://127.0.0.1:3128?x=1", "socks5://127.0.0.1:1080",
                    "http://127.0.0.1:99999", "", 3128):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                parse_egress_proxy(bad)

    def test_tunnel_targets_the_api_host_and_env_is_ignored(self):
        os.environ["HTTPS_PROXY"] = "http://10.9.9.9:1"
        self.addCleanup(os.environ.pop, "HTTPS_PROXY", None)
        p = ResponsesProvider(self.config(egress_proxy="http://127.0.0.1:3128"))
        conn = p._connection(5)
        self.assertEqual((conn.host, conn.port), ("127.0.0.1", 3128))
        self.assertEqual((conn._tunnel_host, conn._tunnel_port), ("api.openai.com", 443))
        direct = ResponsesProvider(self.config())._connection(5)
        self.assertEqual((direct.host, direct.port, direct._tunnel_host), ("api.openai.com", 443, None))
        from providers.gemini_chat import GeminiChatProvider
        g = GeminiChatProvider(self.config(type="gemini_chat", egress_proxy="http://127.0.0.1:3128"))._connection(5)
        self.assertEqual(g._tunnel_host, "generativelanguage.googleapis.com")
