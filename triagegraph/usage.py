"""
Count LLM calls, tokens, and time per alert.

Pass a tracker in the graph's config and every LLM call made by any node
is recorded (LangChain hands callbacks down to nested calls):

    tracker = UsageTracker()
    graph.invoke(inputs, {**config, "callbacks": [tracker]})
    tracker.as_dict()   # {"llm_calls": 2, "input_tokens": 1830, ...}
"""
import logging
import threading
import time

from langchain_core.callbacks import BaseCallbackHandler

log = logging.getLogger("triagegraph.llm")

INVALID_OUTPUT_EVENT = "invalid_llm_output"


class UsageTracker(BaseCallbackHandler):
    def __init__(self):
        self._lock = threading.Lock()
        self._started: dict = {}
        self.llm_calls = 0
        self.input_tokens = 0
        self.output_tokens = 0
        self.llm_seconds = 0.0
        self.invalid_outputs = 0      # answers that failed schema validation

    def on_chat_model_start(self, serialized, messages, *, run_id, **kwargs):
        self._started[run_id] = time.perf_counter()

    def on_llm_start(self, serialized, prompts, *, run_id, **kwargs):
        self._started[run_id] = time.perf_counter()

    def on_llm_end(self, response, *, run_id, **kwargs):
        seconds = time.perf_counter() - self._started.pop(run_id, time.perf_counter())
        usage = {}
        try:
            usage = response.generations[0][0].message.usage_metadata or {}
        except (AttributeError, IndexError):
            pass
        with self._lock:
            self.llm_calls += 1
            self.input_tokens += usage.get("input_tokens", 0)
            self.output_tokens += usage.get("output_tokens", 0)
            self.llm_seconds += seconds
        log.info("llm call %.1fs in=%s out=%s", seconds,
                 usage.get("input_tokens", "?"), usage.get("output_tokens", "?"))

    def on_llm_error(self, error, *, run_id, **kwargs):
        self._started.pop(run_id, None)

    def on_custom_event(self, name, data, *, run_id, **kwargs):
        if name == INVALID_OUTPUT_EVENT:     # sent by llm.invoke_structured
            with self._lock:
                self.invalid_outputs += 1

    def as_dict(self) -> dict:
        with self._lock:
            return {
                "llm_calls": self.llm_calls,
                "input_tokens": self.input_tokens,
                "output_tokens": self.output_tokens,
                "llm_seconds": round(self.llm_seconds, 2),
                "invalid_outputs": self.invalid_outputs,
            }
