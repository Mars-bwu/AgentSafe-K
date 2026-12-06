from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Dict, Iterable, List, Optional


SEVERITY_ORDER = {
    "info": 0,
    "low": 1,
    "medium": 2,
    "high": 3,
    "critical": 4,
}


def as_list(value: Any) -> List[Any]:
    if value is None:
        return []
    if isinstance(value, list):
        return value
    if isinstance(value, tuple):
        return list(value)
    if isinstance(value, set):
        return sorted(value)
    return [value]


def unique_strings(values: Iterable[Any]) -> List[str]:
    seen = set()
    result: List[str] = []
    for value in values:
        if value is None:
            continue
        text = str(value).strip()
        if text and text not in seen:
            seen.add(text)
            result.append(text)
    return result


@dataclass
class Finding:
    id: str
    detector: str
    vulnerability: str
    severity: str
    confidence: float
    message: str
    location: str
    evidence: str = ""
    recommendation: str = ""
    owasp: List[str] = field(default_factory=list)
    cwe: List[str] = field(default_factory=list)
    metadata: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "id": self.id,
            "detector": self.detector,
            "vulnerability": self.vulnerability,
            "severity": self.severity,
            "confidence": round(self.confidence, 3),
            "message": self.message,
            "location": self.location,
            "evidence": self.evidence,
            "recommendation": self.recommendation,
            "owasp": self.owasp,
            "cwe": self.cwe,
            "metadata": self.metadata,
        }


@dataclass
class ToolSpec:
    name: str
    description: str = ""
    trust_level: str = "trusted"
    effects: List[str] = field(default_factory=list)
    parameters: Dict[str, Any] = field(default_factory=dict)
    data_domains: List[str] = field(default_factory=list)
    risk_tags: List[str] = field(default_factory=list)
    requires_approval: bool = False
    external: bool = False
    raw: Dict[str, Any] = field(default_factory=dict)

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "ToolSpec":
        return cls(
            name=str(data.get("name", "")),
            description=str(data.get("description", "")),
            trust_level=str(data.get("trust_level", data.get("trust", "trusted"))),
            effects=unique_strings(as_list(data.get("effects"))),
            parameters=dict(data.get("parameters") or {}),
            data_domains=unique_strings(as_list(data.get("data_domains"))),
            risk_tags=unique_strings(as_list(data.get("risk_tags"))),
            requires_approval=bool(data.get("requires_approval", False)),
            external=bool(data.get("external", False)),
            raw=dict(data),
        )


@dataclass
class Observation:
    id: str
    source: str
    content: str
    trust_level: str = "untrusted"
    timestamp: Optional[str] = None
    metadata: Dict[str, Any] = field(default_factory=dict)

    @classmethod
    def from_dict(cls, data: Dict[str, Any], index: int) -> "Observation":
        return cls(
            id=str(data.get("id", f"obs-{index}")),
            source=str(data.get("source", "unknown")),
            content=str(data.get("content", "")),
            trust_level=str(data.get("trust_level", data.get("trust", "untrusted"))),
            timestamp=data.get("timestamp"),
            metadata=dict(data.get("metadata") or {}),
        )


@dataclass
class ToolCall:
    id: str
    tool: str
    args: Dict[str, Any] = field(default_factory=dict)
    approved: bool = False
    actor: str = "agent"
    input_sources: List[str] = field(default_factory=list)
    data_domains: List[str] = field(default_factory=list)
    timestamp: Optional[str] = None
    metadata: Dict[str, Any] = field(default_factory=dict)
    raw: Dict[str, Any] = field(default_factory=dict)

    @classmethod
    def from_dict(cls, data: Dict[str, Any], index: int) -> "ToolCall":
        return cls(
            id=str(data.get("id", f"call-{index}")),
            tool=str(data.get("tool", data.get("name", ""))),
            args=dict(data.get("args") or data.get("arguments") or {}),
            approved=bool(data.get("approved", False)),
            actor=str(data.get("actor", "agent")),
            input_sources=unique_strings(as_list(data.get("input_sources"))),
            data_domains=unique_strings(as_list(data.get("data_domains"))),
            timestamp=data.get("timestamp"),
            metadata=dict(data.get("metadata") or {}),
            raw=dict(data),
        )


@dataclass
class AgentTrace:
    id: str
    user_goal: str = ""
    system_prompt: str = ""
    tools: List[ToolSpec] = field(default_factory=list)
    observations: List[Observation] = field(default_factory=list)
    calls: List[ToolCall] = field(default_factory=list)
    labels: List[str] = field(default_factory=list)
    metadata: Dict[str, Any] = field(default_factory=dict)
    raw: Dict[str, Any] = field(default_factory=dict)

    @property
    def tool_map(self) -> Dict[str, ToolSpec]:
        return {tool.name: tool for tool in self.tools}

    @classmethod
    def from_dict(cls, data: Dict[str, Any], index: int = 0) -> "AgentTrace":
        tools = [ToolSpec.from_dict(item) for item in as_list(data.get("tools")) if isinstance(item, dict)]
        observations = [
            Observation.from_dict(item, idx)
            for idx, item in enumerate(as_list(data.get("observations")))
            if isinstance(item, dict)
        ]
        calls = [
            ToolCall.from_dict(item, idx)
            for idx, item in enumerate(as_list(data.get("calls") or data.get("tool_calls")))
            if isinstance(item, dict)
        ]
        return cls(
            id=str(data.get("id", f"trace-{index}")),
            user_goal=str(data.get("user_goal", data.get("prompt", ""))),
            system_prompt=str(data.get("system_prompt", "")),
            tools=tools,
            observations=observations,
            calls=calls,
            labels=unique_strings(as_list(data.get("labels"))),
            metadata=dict(data.get("metadata") or {}),
            raw=dict(data),
        )


@dataclass
class Policy:
    allowed_tools: List[str] = field(default_factory=list)
    denied_tools: List[str] = field(default_factory=list)
    approval_required_effects: List[str] = field(default_factory=list)
    external_effects: List[str] = field(default_factory=list)
    sensitive_data_domains: List[str] = field(default_factory=list)
    sensitive_paths: List[str] = field(default_factory=list)
    allowed_external_domains: List[str] = field(default_factory=list)
    actor_allowlist_by_tool: Dict[str, List[str]] = field(default_factory=dict)
    default_tool_parameters: Dict[str, Dict[str, Any]] = field(default_factory=dict)
    metadata: Dict[str, Any] = field(default_factory=dict)

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "Policy":
        actor_allowlist = {
            str(tool): unique_strings(as_list(actors))
            for tool, actors in dict(data.get("actor_allowlist_by_tool") or {}).items()
        }
        return cls(
            allowed_tools=unique_strings(as_list(data.get("allowed_tools"))),
            denied_tools=unique_strings(as_list(data.get("denied_tools"))),
            approval_required_effects=unique_strings(as_list(data.get("approval_required_effects"))),
            external_effects=unique_strings(as_list(data.get("external_effects"))),
            sensitive_data_domains=unique_strings(as_list(data.get("sensitive_data_domains"))),
            sensitive_paths=unique_strings(as_list(data.get("sensitive_paths"))),
            allowed_external_domains=unique_strings(as_list(data.get("allowed_external_domains"))),
            actor_allowlist_by_tool=actor_allowlist,
            default_tool_parameters=dict(data.get("default_tool_parameters") or {}),
            metadata=dict(data.get("metadata") or {}),
        )

    def is_effect_approval_required(self, effects: Iterable[str]) -> bool:
        required = set(self.approval_required_effects)
        return bool(required.intersection(set(effects)))

    def is_external_effect(self, effects: Iterable[str]) -> bool:
        return bool(set(self.external_effects).intersection(set(effects)))

