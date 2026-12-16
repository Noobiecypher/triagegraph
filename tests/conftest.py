import pytest

import triagegraph.tools as tools
from tests.fakes import install_fake_llm


@pytest.fixture(autouse=True)
def isolate_live_history(monkeypatch, tmp_path):
    """Never let tests read the real data/queue.db left by a live run."""
    monkeypatch.setattr(tools, "LIVE_QUEUE_PATH", tmp_path / "no-live-queue.db")


@pytest.fixture
def fake_llm(monkeypatch):
    return install_fake_llm(monkeypatch)
