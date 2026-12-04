"""Google Gemini provider for the collaboration worker (stdlib only).

Uses Gemini's OpenAI-compatible Chat Completions endpoint:
POST https://generativelanguage.googleapis.com/v1beta/openai/chat/completions.
Everything else is inherited from ResponsesProvider: one allowlisted endpoint,
no environment proxies (optional explicit ``egress_proxy``), key only from a
0600 file or a named environment variable, redacted errors, per-call and
per-day token/USD budgets reserved before the call, bounded retries and a
response size cap. Model and prices always come from the operator config.

Gemini models may "think": thinking tokens count towards ``max_output_tokens``
and are billed as output, so leave headroom. ``reasoning_effort`` (optional:
none, low, medium, high) is passed through when set.
"""
from .openai_responses import ProviderError, ResponsesProvider

API_HOST = "generativelanguage.googleapis.com"
API_PATH = "/v1beta/openai/chat/completions"
EFFORTS = ("none", "low", "medium", "high")

class GeminiChatProvider(ResponsesProvider):
    kind = "gemini_chat"
    api_host, api_path = API_HOST, API_PATH
    label = "GeminiChatProvider"

    def __init__(self, config, **kwargs):
        config = dict(config) if isinstance(config, dict) else config
        effort = config.pop("reasoning_effort", None) if isinstance(config, dict) else None
        if effort is not None and effort not in EFFORTS:
            raise ValueError("Provider config: reasoning_effort must be one of %s" % ", ".join(EFFORTS))
        self.reasoning_effort = effort
        super().__init__(config, **kwargs)

    def _payload(self, instructions, input_text):
        payload = {"model": self.model, "max_tokens": self.max_output_tokens,
                   "messages": [{"role": "system", "content": instructions},
                                {"role": "user", "content": input_text}]}
        if self.reasoning_effort is not None:
            payload["reasoning_effort"] = self.reasoning_effort
        return payload

    @staticmethod
    def _usage(data):
        usage = data.get("usage") if isinstance(data.get("usage"), dict) else {}
        return usage.get("prompt_tokens"), usage.get("completion_tokens")

    @staticmethod
    def _incomplete(data):
        choices = data.get("choices")
        return bool(choices) and isinstance(choices[0], dict) and choices[0].get("finish_reason") == "length"

    @staticmethod
    def _output_text(data):
        choices = data.get("choices")
        message = choices[0].get("message") if isinstance(choices, list) and choices and isinstance(choices[0], dict) else None
        text = message.get("content") if isinstance(message, dict) else None
        if not isinstance(text, str) or not text.strip():
            raise ProviderError("Provider returned no output text")
        return text.strip()
