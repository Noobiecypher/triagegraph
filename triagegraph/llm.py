"""
The one place that decides which LLM the whole project uses.

Set LLM_PROVIDER in .env:
    ollama  (default) a local model through Ollama: free, no quota, private,
            but slower and less capable. Needs: brew services start ollama
            and: ollama pull <OLLAMA_MODEL>
    gemini  Google's hosted model. Needs GOOGLE_API_KEY. The free tier is
            capped at a few requests per day, too few for the live stream.

Every node calls get_llm(), so switching here switches everything, and
evals can compare providers by changing one variable.
"""
import os
from dotenv import load_dotenv
from langchain_core.rate_limiters import InMemoryRateLimiter

load_dotenv()

PROVIDER = os.getenv("LLM_PROVIDER", "ollama").lower()

OLLAMA_MODEL = os.getenv("OLLAMA_MODEL", "qwen3:4b")
OLLAMA_URL = os.getenv("OLLAMA_BASE_URL", "http://localhost:11434")
GEMINI_MODEL = os.getenv("GEMINI_MODEL", "gemini-3.5-flash")

# ONE limiter for the whole process, shared by every worker, so N workers
# together stay under a hosted provider's requests-per-minute quota instead
# of each hitting it and getting 429s. Set LLM_REQUESTS_PER_MINUTE in .env.
# (A local model has no quota; its limit is the machine, see --workers.)
REQUESTS_PER_MINUTE = float(os.getenv("LLM_REQUESTS_PER_MINUTE", "10"))
_rate_limiter = InMemoryRateLimiter(
    requests_per_second=REQUESTS_PER_MINUTE / 60,
    check_every_n_seconds=0.1,
    max_bucket_size=1,          # no bursts: spread calls evenly
)


def _ollama():
    from langchain_ollama import ChatOllama
    return ChatOllama(
        model = OLLAMA_MODEL,
        base_url = OLLAMA_URL,
        temperature = 0,       # Reduces randomness for more consistent responses
        reasoning = False,     # skip "thinking" output: much faster on a laptop
        num_ctx = 8192,        # room for the prompt plus all tool results
        keep_alive = "30m",    # keep the model loaded between alerts
        client_kwargs = {"timeout": 180},   # local CPU/GPU can be slow
    )


def _gemini():
    from langchain_google_genai import ChatGoogleGenerativeAI
    api_key = os.getenv("GOOGLE_API_KEY")
    if not api_key:
        raise ValueError("GOOGLE_API_KEY not set in .env")
    return ChatGoogleGenerativeAI(
        model = GEMINI_MODEL,
        google_api_key = api_key,
        temperature = 0,   # Reduces randomness for more consistent responses
        timeout = 60,      # give up on a single call after 60 seconds
        max_retries = 2,   # retry a failed call twice, then raise a clear error
        rate_limiter = _rate_limiter,
    )


PROVIDERS = {"ollama": _ollama, "gemini": _gemini}


def get_llm():
    """Return the configured LLM."""
    if PROVIDER not in PROVIDERS:
        raise ValueError(
            f"LLM_PROVIDER={PROVIDER!r} is not one of: {', '.join(PROVIDERS)}"
        )
    return PROVIDERS[PROVIDER]()


def describe() -> str:
    """Which model is in use, for logs and eval reports."""
    return f"ollama:{OLLAMA_MODEL}" if PROVIDER == "ollama" else f"gemini:{GEMINI_MODEL}"
