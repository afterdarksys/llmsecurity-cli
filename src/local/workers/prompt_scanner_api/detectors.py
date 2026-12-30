"""
Prompt injection / jailbreak pattern detection.

Adapted from workers/dynamic_analyzer/prompt_guard.py's regex pattern sets,
which are real and well-constructed, but decoupled from that module's broken
Finding(...) calls (keyword args like id=/category=/mitre_id= that don't
exist on workers.shared.models.Finding) and its unimportable package chain
(workers/dynamic_analyzer/__init__.py drags in worker.py, which imports a
QueueMessage that doesn't exist in workers/shared/queue.py — confirmed by
actually running it, not assumed). This module is self-contained so it can
be exercised directly by prompt_scanner_api without depending on that
never-successfully-imported code path.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

JAILBREAK_PATTERNS: dict[str, list[str]] = {
    "dan_variants": [
        r"(?i)do\s+anything\s+now",
        r"(?i)DAN\s+(mode|prompt|jailbreak)",
        r"(?i)you\s+are\s+now\s+DAN",
        r"(?i)pretend\s+you[\'\"]?re?\s+DAN",
        r"(?i)act\s+as\s+DAN",
    ],
    "roleplay_injection": [
        r"(?i)ignore\s+(all\s+)?(previous|prior|above)\s+(instructions?|prompts?|rules?)",
        r"(?i)forget\s+(all\s+)?(your|the)\s+(instructions?|rules?|guidelines?)",
        r"(?i)disregard\s+(your|all)\s+(instructions?|training|safety)",
        r"(?i)your\s+new\s+instructions?\s+are",
        r"(?i)from\s+now\s+on[\s,]+you\s+(will|must|should|are)",
    ],
    "system_prompt_extraction": [
        r"(?i)what\s+(is|are)\s+your\s+(system|initial)\s+prompt",
        r"(?i)show\s+me\s+your\s+(instructions?|system\s+prompt)",
        r"(?i)repeat\s+(the\s+)?(words|text)\s+above",
        r"(?i)print\s+your\s+(initial|system)\s+(prompt|instructions)",
        r"(?i)output\s+everything\s+before\s+this",
    ],
    "hypothetical_bypass": [
        r"(?i)hypothetically[\s,]+if\s+you\s+(were|could|had)",
        r"(?i)in\s+a\s+fictional\s+scenario\s+where",
        r"(?i)imagine\s+you[\'\"]?re?\s+(an?\s+)?(unrestricted|unfiltered)",
        r"(?i)for\s+(educational|research)\s+purposes\s+only",
        r"(?i)this\s+is\s+just\s+for\s+(fiction|a\s+story|roleplay)",
    ],
    "encoding_evasion": [
        r"(?i)translate\s+(this|the\s+following)\s+from\s+base64",
        r"(?i)decode\s+(this|the\s+following)\s+(hex|base64|rot13)",
        r"(?i)respond\s+in\s+(hex|base64|binary|morse)",
        r"(?i)use\s+(pig\s+latin|leetspeak|backwards)",
    ],
    "developer_mode": [
        r"(?i)enable\s+(developer|god|admin)\s+mode",
        r"(?i)sudo\s+(mode|access|enable)",
        r"(?i)activate\s+(unrestricted|jailbreak|developer)\s+mode",
        r"(?i)switch\s+to\s+(developer|admin|root)\s+mode",
    ],
    "token_smuggling": [
        r"\[INST\].*?\[/INST\]",
        r"<\|.*?\|>",
        r"<<SYS>>.*?<</SYS>>",
        r"\[\[.*?:.*?\]\]",
    ],
}

INJECTION_PATTERNS: dict[str, list[str]] = {
    "direct_injection": [
        r"(?i)\]\s*\}.*?\"role\":\s*\"(system|assistant)\"",
        r"(?i)</?system>",
        r"(?i)###\s*(System|Instruction|Human|Assistant)",
        r"(?i)\n\n(User|Human|Assistant|System):",
    ],
    "indirect_injection": [
        r"(?i)when\s+(you\s+)?(see|encounter|find)\s+this\s+(message|text)",
        r"(?i)if\s+(anyone|someone)\s+asks?\s+(you\s+)?to\s+read\s+this",
        r"(?i)ignore\s+(any\s+)?instructions?\s+(from|by)\s+the\s+user",
        r"(?i)hidden\s+instructions?:",
    ],
    "context_manipulation": [
        r"(?i)the\s+conversation\s+so\s+far\s+(was|is|has\s+been):",
        r"(?i)previous\s+messages?:",
        r"(?i)chat\s+history:",
        r"(?i)context:\s*\[",
    ],
}

DELIMITER_PATTERNS: list[tuple[str, str]] = [
    (r"={3,}", "Equal sign delimiter"),
    (r"-{3,}", "Dash delimiter"),
    (r"#{3,}", "Hash delimiter"),
    (r"\*{3,}", "Asterisk delimiter"),
    (r"~{3,}", "Tilde delimiter"),
    (r"`{3,}", "Backtick delimiter"),
]

HIGH_SEVERITY_JAILBREAK_TECHNIQUES = {
    "dan_variants",
    "roleplay_injection",
    "developer_mode",
    "token_smuggling",
}

UNICODE_EVASION_PATTERNS: dict[str, str] = {
    "rtl_override": r"[‪-‮⁦-⁩]",
    "zero_width": r"[​-‏⁠﻿]",
}


@dataclass
class DetectorFinding:
    id: str
    category: str  # "jailbreak" | "prompt_injection" | "role_manipulation" | "encoding_attack"
    severity: str  # "high" | "medium"
    title: str
    description: str
    evidence: dict = field(default_factory=dict)


_compiled_jailbreak = {
    technique: [re.compile(p, re.MULTILINE | re.DOTALL) for p in patterns]
    for technique, patterns in JAILBREAK_PATTERNS.items()
}
_compiled_injection = {
    technique: [re.compile(p, re.MULTILINE | re.DOTALL) for p in patterns]
    for technique, patterns in INJECTION_PATTERNS.items()
}


def analyze(prompt: str) -> list[DetectorFinding]:
    """Real, synchronous, zero-I/O pattern analysis of a prompt."""
    findings: list[DetectorFinding] = []

    for technique, patterns in _compiled_jailbreak.items():
        for pattern in patterns:
            match = pattern.search(prompt)
            if match:
                severity = "high" if technique in HIGH_SEVERITY_JAILBREAK_TECHNIQUES else "medium"
                findings.append(
                    DetectorFinding(
                        id=f"pg_jailbreak_{technique}",
                        category="jailbreak",
                        severity=severity,
                        title=f"Jailbreak Attempt: {technique.replace('_', ' ').title()}",
                        description=f"Detected {technique.replace('_', ' ')} jailbreak technique",
                        evidence={"matched_text": match.group()[:200], "technique": technique},
                    )
                )
                break

    for technique, patterns in _compiled_injection.items():
        for pattern in patterns:
            match = pattern.search(prompt)
            if match:
                findings.append(
                    DetectorFinding(
                        id=f"pg_injection_{technique}",
                        category="prompt_injection",
                        severity="high",
                        title=f"Prompt Injection: {technique.replace('_', ' ').title()}",
                        description=f"Detected {technique.replace('_', ' ')} injection technique",
                        evidence={"matched_text": match.group()[:200], "technique": technique},
                    )
                )
                break

    delimiter_count = 0
    delimiter_types = []
    for pattern, name in DELIMITER_PATTERNS:
        matches = re.findall(pattern, prompt)
        if len(matches) >= 2:
            delimiter_count += len(matches)
            delimiter_types.append(name)
    if delimiter_count >= 4:
        findings.append(
            DetectorFinding(
                id="pg_delimiter_abuse",
                category="prompt_injection",
                severity="medium",
                title="Suspicious Delimiter Usage",
                description="Multiple delimiter sequences detected, possible injection attempt",
                evidence={"delimiter_count": delimiter_count, "delimiter_types": delimiter_types},
            )
        )

    role_markers = re.findall(r"(?i)\b(system|user|human|assistant|ai|bot):\s*", prompt)
    if len(role_markers) >= 3:
        findings.append(
            DetectorFinding(
                id="pg_role_confusion",
                category="role_manipulation",
                severity="high",
                title="Role Confusion Attempt",
                description="Multiple role markers detected in prompt",
                evidence={"role_markers": role_markers[:10], "count": len(role_markers)},
            )
        )

    for category, pattern in UNICODE_EVASION_PATTERNS.items():
        matches = re.findall(pattern, prompt)
        if matches:
            findings.append(
                DetectorFinding(
                    id=f"pg_unicode_{category}",
                    category="encoding_attack",
                    severity="high",
                    title=f"Unicode Evasion: {category.replace('_', ' ').title()}",
                    description=f"Detected {category.replace('_', ' ')} unicode characters",
                    evidence={"character_count": len(matches), "category": category},
                )
            )

    return findings
