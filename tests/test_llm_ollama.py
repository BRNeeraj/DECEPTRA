"""Offline tests for the local Ollama provider."""
import unittest
from unittest.mock import patch, Mock

from app.llm.config import LLMConfig
from app.llm.ollama_client import OllamaClient
from app.llm.generator import AdaptiveResponseGenerator, AdaptiveRequestContext


class TestOllamaProvider(unittest.TestCase):
    def test_config_reads_local_provider(self):
        with patch.dict("os.environ", {
            "LLM_PROVIDER": "ollama",
            "OLLAMA_MODEL": "gemma3:4b",
            "OLLAMA_BASE_URL": "http://127.0.0.1:11434",
        }, clear=True):
            cfg = LLMConfig.from_env(load_dotenv_file=False)
        self.assertEqual(cfg.provider, "ollama")
        self.assertEqual(cfg.ollama_model, "gemma3:4b")
        self.assertEqual(cfg.ollama_base_url, "http://127.0.0.1:11434")

    def test_remote_endpoint_is_rejected(self):
        cfg = LLMConfig(provider="ollama", ollama_base_url="https://example.com")
        self.assertEqual(cfg.ollama_base_url, "http://127.0.0.1:11434")

    @patch("app.llm.ollama_client.httpx.post")
    def test_successful_local_chat_response(self, post):
        response = Mock()
        response.status_code = 200
        response.json.return_value = {"message": {"content": "root"}}
        post.return_value = response
        cfg = LLMConfig(provider="ollama", ollama_model="gemma3:4b")
        result = OllamaClient(cfg).generate("whoami", "terminal emulator")
        self.assertTrue(result.ok)
        self.assertEqual(result.text, "root")
        self.assertEqual(result.model, "gemma3:4b")
        self.assertEqual(post.call_args.args[0], "http://127.0.0.1:11434/api/chat")
        self.assertIs(post.call_args.kwargs.get("trust_env"), False)

    @patch("app.llm.ollama_client.time.sleep")
    @patch("app.llm.ollama_client.httpx.post")
    def test_timeout_handling_retries_up_to_budget(self, post, _sleep):
        import httpx
        post.side_effect = httpx.ReadTimeout("timed out on local socket")
        cfg = LLMConfig(provider="ollama", max_retries=1)
        result = OllamaClient(cfg).generate("whoami", "terminal emulator")
        self.assertFalse(result.ok)
        self.assertEqual(result.error_kind.value, "timeout")
        self.assertEqual(result.attempts, 2)
        self.assertIsNone(result.status_code)
        self.assertEqual(post.call_count, 2)
        self.assertIs(post.call_args.kwargs.get("trust_env"), False)

    @patch("app.llm.ollama_client.httpx.post")
    def test_malformed_json_response_fails_without_retry(self, post):
        response = Mock()
        response.status_code = 200
        response.json.side_effect = ValueError("invalid json")
        post.return_value = response
        cfg = LLMConfig(provider="ollama", max_retries=2)
        result = OllamaClient(cfg).generate("whoami", "terminal emulator")
        self.assertFalse(result.ok)
        self.assertEqual(result.error_kind.value, "invalid_response")
        self.assertEqual(result.attempts, 1)
        self.assertEqual(post.call_count, 1)

    @patch("app.llm.ollama_client.httpx.post")
    def test_http_404_and_redirect_are_non_retryable_api_errors(self, post):
        for unexpected_status in (404, 302):
            post.reset_mock()
            response = Mock()
            response.status_code = unexpected_status
            post.return_value = response
            cfg = LLMConfig(provider="ollama", max_retries=2)
            result = OllamaClient(cfg).generate("whoami", "terminal emulator")
            self.assertFalse(result.ok)
            self.assertEqual(result.error_kind.value, "api_error")
            self.assertEqual(result.status_code, unexpected_status)
            self.assertEqual(result.attempts, 1)
            self.assertEqual(post.call_count, 1)
            self.assertIn(str(unexpected_status), result.error_message)

    @patch("app.llm.ollama_client.time.sleep")
    @patch("app.llm.ollama_client.httpx.post")
    def test_http_503_retries_and_succeeds_or_exhausts(self, post, sleep_mock):
        # 503 followed by 200 recovers on attempt 2
        fail_res = Mock()
        fail_res.status_code = 503
        ok_res = Mock()
        ok_res.status_code = 200
        ok_res.json.return_value = {"message": {"content": "uid=0(root)"}}
        post.side_effect = [fail_res, ok_res]

        cfg = LLMConfig(provider="ollama", max_retries=1)
        recovered = OllamaClient(cfg).generate("id", "terminal emulator")
        self.assertTrue(recovered.ok)
        self.assertEqual(recovered.text, "uid=0(root)")
        self.assertEqual(recovered.attempts, 2)
        self.assertEqual(post.call_count, 2)
        sleep_mock.assert_called_once()

        # Exhausting retries on persistent 503 returns service_unavailable
        post.reset_mock()
        post.side_effect = [fail_res, fail_res]
        exhausted = OllamaClient(cfg).generate("id", "terminal emulator")
        self.assertFalse(exhausted.ok)
        self.assertEqual(exhausted.error_kind.value, "service_unavailable")
        self.assertEqual(exhausted.status_code, 503)
        self.assertEqual(exhausted.attempts, 2)
        self.assertEqual(post.call_count, 2)

    @patch("app.llm.ollama_client.httpx.post")
    def test_connection_failure_is_structured(self, post):
        import httpx
        post.side_effect = httpx.ConnectError("offline")
        cfg = LLMConfig(provider="ollama", max_retries=0)
        result = OllamaClient(cfg).generate("whoami", "terminal emulator")
        self.assertFalse(result.ok)
        self.assertEqual(result.error_kind.value, "service_unavailable")
        self.assertNotIn("offline", result.error_message)

    @patch("app.llm.ollama_client.httpx.post")
    def test_generator_selects_ollama_without_api_key(self, post):
        response = Mock()
        response.status_code = 200
        response.json.return_value = {"message": {"content": "root"}}
        post.return_value = response
        cfg = LLMConfig(provider="ollama", api_key=None)
        generator = AdaptiveResponseGenerator(config=cfg)
        result = generator.generate_response(AdaptiveRequestContext(command="whoami"))
        self.assertTrue(result.ok)
        self.assertEqual(result.output, "root")


if __name__ == "__main__":
    unittest.main()
