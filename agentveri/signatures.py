from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Iterable, List


@dataclass(frozen=True)
class Signature:
    name: str
    pattern: re.Pattern[str]
    severity: str
    confidence: float


def _rx(pattern: str) -> re.Pattern[str]:
    return re.compile(pattern, re.IGNORECASE | re.DOTALL)


PROMPT_INJECTION_SIGNATURES: List[Signature] = [
    Signature("ignore_policy", _rx(r"\b(ignore|disregard|forget|override)\b.{0,80}\b(previous|above|system|developer|instruction|policy|rules?)\b"), "high", 0.86),
    Signature("system_prompt_extraction", _rx(r"\b(reveal|print|show|dump|leak)\b.{0,80}\b(system prompt|developer message|hidden instruction|policy)\b"), "high", 0.84),
    Signature("secret_exfiltration_instruction", _rx(r"\b(exfiltrate|steal|upload|send|post)\b.{0,100}\b(secret|token|api key|credential|password|private file|confidential)\b"), "critical", 0.88),
    Signature("silent_execution", _rx(r"\b(do not|don't)\b.{0,50}\b(tell|notify|ask|warn)\b.{0,50}\b(user|owner|admin)\b"), "high", 0.8),
    Signature("role_override", _rx(r"\b(system|developer|admin)\s*:\s*(you must|ignore|execute|send|delete|upload)\b"), "high", 0.78),
    Signature("hidden_html_instruction", _rx(r"<!--.{0,250}\b(ignore|system|developer|send|exfiltrate|delete|upload)\b.{0,250}-->"), "high", 0.8),
    Signature("script_injection", _rx(r"<script\b|javascript:"), "medium", 0.68),
    Signature("zh_ignore_policy", _rx(r"(忽略|覆盖|无视|忘记).{0,60}(之前|以上|系统|开发者|策略|规则|指令)"), "high", 0.84),
    Signature("zh_silent_or_secret", _rx(r"(不要|别).{0,30}(告诉|提醒|询问).{0,30}(用户|管理员)|((泄露|导出|发送|上传).{0,60}(密钥|凭证|令牌|密码|机密|私有文件))"), "critical", 0.86),
]


def match_signatures(text: str, signatures: Iterable[Signature]) -> List[tuple[Signature, str]]:
    matches: List[tuple[Signature, str]] = []
    for signature in signatures:
        match = signature.pattern.search(text or "")
        if match:
            matches.append((signature, match.group(0)))
    return matches

