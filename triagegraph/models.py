from datetime import datetime
from typing import Literal
from pydantic import BaseModel, Field, IPvAnyAddress

# Literal means "only these exact values are allowed"
Source = Literal["ssh", "web", "firewall", "auth", "endpoint"]
Severity = Literal["low", "medium", "high", "critical"]


class Alert(BaseModel):
    """A raw security alert as it arrives from a log source."""

    id: str
    timestamp: datetime
    source: Source
    event_type: str
    source_ip: IPvAnyAddress          # rejects "not-an-ip"
    username: str | None = None       # optional field
    message: str = Field(min_length=1)
    details: dict[str, str | int | float | bool] = Field(default_factory=dict)


class Classification(BaseModel):
    """What the LLM will return on Day 3: the triage judgment."""

    severity: Severity
    category: str
    confidence: float = Field(ge=0.0, le=1.0)   # must be between 0 and 1
    reasoning: str

# The only response actions the system knows how to carry out.
# A closed list means the model cannot invent a dangerous new action.
ActionType = Literal[
    "block_ip",          # target: an IP address
    "disable_account",   # target: a username
    "reset_password",    # target: a username
    "isolate_host",      # target: an IP address of an internal host
    "escalate",          # target: who to hand it to, e.g. "soc_tier2"
    "monitor",           # target: what to keep watching
]


class ProposedAction(BaseModel):
    """A response the agent proposes. Nothing runs until a human approves it."""

    action: ActionType
    target: str = Field(min_length=1)
    rationale: str
