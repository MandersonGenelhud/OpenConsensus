"""OpenAI Responses API provider for the collaboration worker (stdlib only).

Security properties (see docs/COLLABORATION.md, "GPT worker"):
- One allowlisted endpoint: POST https://api.openai.com/v1/responses. Any other
  URL in the configuration is refused. http.client is used directly, so
  proxy environment variables and redirects are never followed.
- The API key comes only from a 0600 key file or a named environment variable;
  it is held in a redacting wrapper and scrubbed from every error message.
- `store: false`, `max_output_tokens` and the model always come from the
  operator configuration; no model name is built in.
- Hard budgets per call and per UTC day, in estimated tokens and USD (prices
  supplied by the operator). The estimate is reserved in the spend file
  *before* the call and replaced by the reported usage afterwards, so a crash
  can over-count but never under-count spending.
- Retries on 429/5xx/connection errors with exponential backoff, bounded by a
  total deadline; response size cap.
- An operator may route the call through one explicit forward proxy
  (`egress_proxy`, http://HOST:PORT in the config file only, HTTP CONNECT,
  TLS still verified end to end against the API host). Environment proxy
  variables are still never read.
- Tests inject a loopback endpoint through the keyword-only constructor
  argument `_test_endpoint`; configuration files cannot reach it.
"""
import datetime
import http.client
import json
import math
import os
import random
import re
import ssl
import stat
import threading
import time

API_HOST = "api.openai.com"
API_PATH = "/v1/responses"
API_URL = "https://" + API_HOST + API_PATH
RETRY_STATUSES = frozenset({429, 500, 502, 503, 504})
CHARS_PER_TOKEN_ESTIMATE = 3  # conservative (non-English text tokenizes denser than 4 chars/token)

class ProviderError(RuntimeError):
    """Provider failure; the message never contains the key or response bodies."""

class BudgetExceeded(ProviderError):
    pass

class _Secret:
    __slots__ = ("_value",)
    def __init__(self, value):
        self._value = value
    def reveal(self):
        return self._value
    def __repr__(self):
        return "<redacted>"
    __str__ = __repr__
    def __reduce__(self):
        raise TypeError("key is not serializable")

REQUIRED = {"type", "model", "max_output_tokens", "price_input_per_mtok", "price_output_per_mtok",
            "max_tokens_per_call", "max_tokens_per_day", "max_usd_per_call", "max_usd_per_day", "spend_file"}
OPTIONAL = {"key_file", "key_env", "url", "timeout", "max_retries", "deadline", "max_response_bytes", "egress_proxy"}

def parse_egress_proxy(value):
    """http://HOST:PORT only: no credentials, path, query or other scheme.
    Parsed with a regular expression (urllib is deliberately not imported)."""
    m = re.fullmatch(r"http://([A-Za-z0-9](?:[A-Za-z0-9.-]{0,251}[A-Za-z0-9])?):([0-9]{1,5})/?", value) \
        if isinstance(value, str) and len(value) <= 300 else None
    if not m or not 1 <= int(m.group(2)) <= 65535:
        raise ValueError("Provider config: egress_proxy must be http://HOST:PORT")
    return m.group(1), int(m.group(2))

def _number(cfg, name, low, high, integer=False):
    value = cfg[name]
    if isinstance(value, bool) or not isinstance(value, int if integer else (int, float)) or not low <= value <= high:
        raise ValueError("Provider config: %s must be %s from %s to %s" % (name, "an integer" if integer else "a number", low, high))
    return value

def read_key_file(path):
    """The key file must be a regular file (no symlink); on POSIX owned by the
    current user with no group/other access. Errors never include the content."""
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
    try:
        if stat.S_ISLNK(os.lstat(path).st_mode):
            raise ProviderError("Key file must not be a symlink")
        fd = os.open(path, flags)
    except ProviderError:
        raise
    except OSError as exc:
        raise ProviderError("Cannot open key file (%s)" % (exc.strerror or type(exc).__name__)) from None
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ProviderError("Key file must be a regular file")
        if os.name == "posix":
            if st.st_uid != os.getuid():
                raise ProviderError("Key file must be owned by the user running the worker")
            if stat.S_IMODE(st.st_mode) & 0o077:
                raise ProviderError("Key file is accessible by group or others; run: chmod 600 PATH")
        if st.st_size > 4096:
            raise ProviderError("Key file too large")
        raw = os.read(fd, 4097)
    finally:
        os.close(fd)
    return _validate_key(raw.decode("ascii", "replace").strip())

def _validate_key(key):
    if not isinstance(key, str) or not re.fullmatch(r"[\x21-\x7e]{20,512}", key):
        raise ProviderError("Invalid API key format")
    return key

class ResponsesProvider:
    kind = "openai_responses"
    api_host, api_path = API_HOST, API_PATH
    label = "ResponsesProvider"

    def __init__(self, config, *, environ=None, clock=time.time, sleep=time.sleep, _test_endpoint=None):
        if not isinstance(config, dict) or config.get("type") != self.kind:
            raise ValueError("Provider config: type must be %r" % self.kind)
        missing = REQUIRED - set(config)
        unknown = set(config) - REQUIRED - OPTIONAL
        if missing or unknown:
            raise ValueError("Provider config: missing %s, unknown %s" % (sorted(missing), sorted(unknown)))
        api_url = "https://" + self.api_host + self.api_path
        if config.get("url", api_url) != api_url:
            raise ValueError("Provider config: only %s is allowed" % api_url)
        self._proxy = parse_egress_proxy(config["egress_proxy"]) if "egress_proxy" in config else None
        model = config["model"]
        if not isinstance(model, str) or not re.fullmatch(r"[A-Za-z0-9._:-]{1,100}", model):
            raise ValueError("Provider config: model must be set (letters, digits, . _ : -)")
        self.model = model
        self.max_output_tokens = _number(config, "max_output_tokens", 16, 100_000, True)
        self.price_in = _number(config, "price_input_per_mtok", 0, 10_000)
        self.price_out = _number(config, "price_output_per_mtok", 0, 10_000)
        self.max_tokens_call = _number(config, "max_tokens_per_call", 1, 10**7, True)
        self.max_tokens_day = _number(config, "max_tokens_per_day", 1, 10**9, True)
        self.max_usd_call = _number(config, "max_usd_per_call", 0, 10_000)
        self.max_usd_day = _number(config, "max_usd_per_day", 0, 100_000)
        cfg = dict({"timeout": 60, "max_retries": 3, "max_response_bytes": 1_000_000}, **config)
        self.timeout = _number(cfg, "timeout", 1, 600)
        self.max_retries = _number(cfg, "max_retries", 0, 8, True)
        cfg.setdefault("deadline", self.timeout * (self.max_retries + 1) + 60)
        self.deadline = _number(cfg, "deadline", 1, 3600)
        self.max_response_bytes = _number(cfg, "max_response_bytes", 1024, 8_000_000, True)
        if not isinstance(config["spend_file"], str) or not config["spend_file"]:
            raise ValueError("Provider config: spend_file must be a path")
        self.spend_file = config["spend_file"]
        if ("key_file" in config) == ("key_env" in config):
            raise ValueError("Provider config: set exactly one of key_file or key_env")
        if "key_file" in config:
            self._key = _Secret(read_key_file(config["key_file"]))
        else:
            name = config["key_env"]
            env = os.environ if environ is None else environ
            if not isinstance(name, str) or not re.fullmatch(r"[A-Z_][A-Z0-9_]{0,63}", name) or name not in env:
                raise ProviderError("API key environment variable is not set")
            self._key = _Secret(_validate_key(env[name].strip()))
        if _test_endpoint is not None:
            host, port = _test_endpoint
            if host != "127.0.0.1" or type(port) is not int or not 1 <= port <= 65535:
                raise ValueError("Test endpoint must be 127.0.0.1:PORT")
        self._endpoint = _test_endpoint
        self.clock, self.sleep = clock, sleep
        self._lock = threading.Lock()

    def __repr__(self):
        return "%s(model=%r, key=<redacted>)" % (self.label, self.model)

    @property
    def name(self):
        return "%s:%s" % (self.kind, self.model)

    # ------------------------------------------------------------- budget
    def _today(self):
        return datetime.datetime.fromtimestamp(self.clock(), datetime.timezone.utc).strftime("%Y-%m-%d")

    def spend(self):
        """Today's persisted spend: {"day", "tokens", "usd", "calls"}."""
        today = self._today()
        try:
            if os.path.islink(self.spend_file):
                raise ProviderError("Spend file must not be a symlink")
            with open(self.spend_file, encoding="utf-8") as f:
                data = json.load(f)
        except FileNotFoundError:
            data = {}
        except (OSError, ValueError):
            raise ProviderError("Spend file unreadable; refusing to call without budget accounting") from None
        if not isinstance(data, dict) or data.get("day") != today:
            return {"day": today, "tokens": 0, "usd": 0.0, "calls": 0}
        return {"day": today, "tokens": int(data.get("tokens", 0)), "usd": float(data.get("usd", 0.0)),
                "calls": int(data.get("calls", 0))}

    def _write_spend(self, data):
        tmp = "%s.tmp-%d" % (self.spend_file, os.getpid())
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0), 0o600)
        with open(fd, "w", encoding="utf-8") as f:
            json.dump(data, f)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, self.spend_file)

    def usd(self, input_tokens, output_tokens):
        return input_tokens * self.price_in / 1e6 + output_tokens * self.price_out / 1e6

    def estimate(self, instructions, input_text):
        tokens_in = math.ceil((len(instructions) + len(input_text)) / CHARS_PER_TOKEN_ESTIMATE) + 16
        return tokens_in, self.max_output_tokens

    # ------------------------------------------------------------- call
    def complete(self, instructions, input_text):
        """One model call. Returns {"text", "input_tokens", "output_tokens",
        "usd", "estimated"}. Raises BudgetExceeded before any network I/O when
        the estimate does not fit the per-call or remaining daily budget."""
        if not isinstance(instructions, str) or not isinstance(input_text, str):
            raise ValueError("Prompt must be text")
        est_in, est_out = self.estimate(instructions, input_text)
        est_tokens, est_usd = est_in + est_out, self.usd(est_in, est_out)
        with self._lock:
            if est_tokens > self.max_tokens_call or est_usd > self.max_usd_call:
                raise BudgetExceeded("Per-call budget exceeded (estimate %d tokens, %.4f USD)" % (est_tokens, est_usd))
            spent = self.spend()
            if spent["tokens"] + est_tokens > self.max_tokens_day or spent["usd"] + est_usd > self.max_usd_day:
                raise BudgetExceeded("Daily budget exhausted (%d tokens, %.4f USD spent today)" % (spent["tokens"], spent["usd"]))
            reserved = dict(spent, tokens=spent["tokens"] + est_tokens, usd=spent["usd"] + est_usd,
                            calls=spent["calls"] + 1)
            self._write_spend(reserved)  # reserve first: a crash over-counts, never under-counts
            data = self._post(self._payload(instructions, input_text))
            text = self._output_text(data)
            used_in, used_out = self._usage(data)
            estimated = not (type(used_in) is int and type(used_out) is int and used_in >= 0 and used_out >= 0)
            if estimated:
                used_in, used_out = est_in, est_out
            actual = self.spend()
            actual.update(tokens=max(0, actual["tokens"] - est_tokens) + used_in + used_out,
                          usd=max(0.0, actual["usd"] - est_usd) + self.usd(used_in, used_out))
            self._write_spend(actual)
        return {"text": text, "input_tokens": used_in, "output_tokens": used_out,
                "usd": self.usd(used_in, used_out), "estimated": estimated,
                "incomplete": self._incomplete(data)}

    # Request/response shape: overridden by providers for other APIs.
    def _payload(self, instructions, input_text):
        return {"model": self.model, "instructions": instructions, "input": input_text,
                "max_output_tokens": self.max_output_tokens, "store": False}

    @staticmethod
    def _usage(data):
        usage = data.get("usage") if isinstance(data.get("usage"), dict) else {}
        return usage.get("input_tokens"), usage.get("output_tokens")

    @staticmethod
    def _incomplete(data):
        return data.get("status") == "incomplete"

    def _connection(self, timeout):
        if self._endpoint is not None:
            return http.client.HTTPConnection(self._endpoint[0], self._endpoint[1], timeout=timeout)
        context = ssl.create_default_context()
        if self._proxy is not None:
            conn = http.client.HTTPSConnection(self._proxy[0], self._proxy[1], timeout=timeout, context=context)
            conn.set_tunnel(self.api_host, 443)  # CONNECT; TLS and hostname check against the API host
            return conn
        return http.client.HTTPSConnection(self.api_host, 443, timeout=timeout, context=context)

    def _post(self, payload):
        body = json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode()
        started = time.monotonic()
        attempt = 0
        while True:
            remaining = self.deadline - (time.monotonic() - started)
            if remaining <= 0:
                raise ProviderError("Provider deadline exceeded")
            status, retry_after, error = None, None, None
            conn = self._connection(min(self.timeout, remaining))
            try:
                conn.request("POST", self.api_path, body, {
                    "Authorization": "Bearer " + self._key.reveal(), "Content-Type": "application/json",
                    "Accept": "application/json", "User-Agent": "OpenConsensus-worker"})
                response = conn.getresponse()
                status = response.status
                retry_after = response.getheader("Retry-After")
                raw = response.read(self.max_response_bytes + 1)
            except (OSError, http.client.HTTPException) as exc:
                error = "Provider unreachable: " + type(exc).__name__
            finally:
                conn.close()
            if error is None and status == 200:
                if len(raw) > self.max_response_bytes:
                    raise ProviderError("Provider response too large")
                try:
                    data = json.loads(raw)
                except ValueError:
                    raise ProviderError("Provider returned invalid JSON") from None
                if not isinstance(data, dict):
                    raise ProviderError("Provider returned an unexpected document")
                return data
            if error is None:
                error = "Provider HTTP %d%s" % (status, self._error_code(raw))
                if status not in RETRY_STATUSES:
                    raise ProviderError(self._redact(error))
            attempt += 1
            if attempt > self.max_retries:
                raise ProviderError(self._redact(error) + " (after %d attempts)" % attempt)
            delay = min(30.0, 0.5 * 2 ** (attempt - 1)) * (0.5 + random.random() / 2)
            if retry_after and retry_after.isdigit():
                delay = max(delay, min(30.0, float(retry_after)))
            if time.monotonic() - started + delay >= self.deadline:
                raise ProviderError(self._redact(error) + " (deadline reached)")
            self.sleep(delay)

    @staticmethod
    def _error_code(raw):
        """Only a short identifier from the error object (code/type), never text."""
        try:
            err = json.loads(raw[:65536]).get("error") or {}
            code = err.get("code") or err.get("type")
        except (ValueError, AttributeError, TypeError):
            return ""
        return " (%s)" % code if isinstance(code, str) and re.fullmatch(r"[A-Za-z0-9_.-]{1,64}", code) else ""

    def _redact(self, message):
        key = self._key.reveal()
        return message.replace(key, "<redacted>") if key else message

    @staticmethod
    def _output_text(data):
        parts = []
        for item in data.get("output") or []:
            if not isinstance(item, dict):
                continue
            for content in item.get("content") or []:
                if isinstance(content, dict) and content.get("type") == "output_text" and isinstance(content.get("text"), str):
                    parts.append(content["text"])
        text = "\n".join(parts).strip()
        if not text:
            raise ProviderError("Provider returned no output text")
        return text
