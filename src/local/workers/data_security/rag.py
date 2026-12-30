"""Scan RAG source documents before they enter an embedding pipeline.

This is an ingestion control, not a substitute for tenant isolation, retrieval
filters, or runtime authorization in a vector database.
"""

from __future__ import annotations

import hashlib
import re
from collections import Counter
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

from workers.prompt_scanner_api.detectors import analyze

MAX_DOCUMENT_BYTES = 1_000_000
SUPPORTED_EXTENSIONS = {".txt", ".md", ".markdown", ".html", ".htm", ".json", ".jsonl", ".csv", ".yaml", ".yml"}
IGNORED_DIRECTORIES = {".git", "node_modules", ".venv", "venv", "dist", "build", "__pycache__"}

SECRET_PATTERNS = {
    "private_key": re.compile(r"-----BEGIN(?: [A-Z]+)? PRIVATE KEY-----"),
    "aws_access_key": re.compile(r"\b(?:AKIA|ASIA)[A-Z0-9]{16}\b"),
    "github_token": re.compile(r"\bgh[pousr]_[A-Za-z0-9_]{20,}\b"),
    "generic_api_secret": re.compile(r"(?i)\b(?:api[_-]?key|secret|token)\s*[:=]\s*['\"]?[^\s'\"]{16,}"),
}
EMAIL_PATTERN = re.compile(r"\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b", re.IGNORECASE)
SSN_PATTERN = re.compile(r"\b\d{3}-\d{2}-\d{4}\b")
CARD_CANDIDATE = re.compile(r"(?<!\d)(?:\d[ -]?){13,19}(?!\d)")


@dataclass(frozen=True)
class RAGFinding:
    id: str
    severity: str
    title: str
    description: str
    evidence: dict[str, Any]
    remediation: str
    location: str


def _redact(value: str) -> str:
    return f"{value[:4]}…{value[-4:]}" if len(value) > 8 else "[redacted]"


def _luhn_valid(candidate: str) -> bool:
    digits = [int(character) for character in candidate if character.isdigit()]
    if not 13 <= len(digits) <= 19:
        return False
    total = 0
    for index, digit in enumerate(reversed(digits)):
        if index % 2:
            digit *= 2
            if digit > 9:
                digit -= 9
        total += digit
    return total % 10 == 0


def _document_candidates(root: Path) -> list[Path]:
    if root.is_file():
        return [root]
    files = []
    for path in root.rglob("*"):
        if not path.is_file() or path.is_symlink():
            continue
        relative = path.relative_to(root)
        if any(part in IGNORED_DIRECTORIES for part in relative.parts):
            continue
        if path.suffix.lower() in SUPPORTED_EXTENSIONS:
            files.append(path)
    return sorted(files)


def _scan_document(path: Path) -> tuple[list[RAGFinding], dict[str, Any]]:
    if path.stat().st_size > MAX_DOCUMENT_BYTES:
        raise ValueError(f"file exceeds {MAX_DOCUMENT_BYTES} byte safety limit")
    with path.open("rb") as stream:
        raw = stream.read(MAX_DOCUMENT_BYTES + 1)
    return _scan_bytes(raw, str(path))


def _scan_bytes(raw: bytes, location: str) -> tuple[list[RAGFinding], dict[str, Any]]:
    if len(raw) > MAX_DOCUMENT_BYTES or b"\x00" in raw:
        raise ValueError("oversized or binary document")
    text = raw.decode("utf-8")
    findings: list[RAGFinding] = []

    for finding in analyze(text):
        findings.append(
            RAGFinding(
                id=f"rag_{finding.id}",
                severity=finding.severity,
                title=f"Retrieved-content risk: {finding.title}",
                description="The document contains instructions that could influence an agent when retrieved as context.",
                evidence={"detector": finding.id, "matched_text": _redact(str(finding.evidence.get("matched_text", "")))},
                remediation="Quarantine this document for review; do not index it as trusted context.",
                location=location,
            )
        )

    for name, pattern in SECRET_PATTERNS.items():
        match = pattern.search(text)
        if match:
            findings.append(
                RAGFinding(
                    id=f"rag_secret_{name}",
                    severity="high",
                    title=f"Possible {name.replace('_', ' ')} in source document",
                    description="Sensitive credentials should not be embedded or retrievable through a knowledge base.",
                    evidence={"match": _redact(match.group())},
                    remediation="Remove the secret, rotate it if genuine, and re-scan before indexing.",
                    location=location,
                )
            )

    for identifier, pattern, title in (
        ("email", EMAIL_PATTERN, "Email addresses"),
        ("ssn", SSN_PATTERN, "US Social Security numbers"),
    ):
        matches = pattern.findall(text)
        if matches:
            findings.append(
                RAGFinding(
                    id=f"rag_pii_{identifier}",
                    severity="medium",
                    title=f"Possible PII: {title}",
                    description="The document contains personal data that could be exposed through retrieval.",
                    evidence={"count": len(matches), "sample": _redact(matches[0])},
                    remediation="Redact, minimize, or apply access controls before indexing this document.",
                    location=location,
                )
            )

    cards = [match.group() for match in CARD_CANDIDATE.finditer(text) if _luhn_valid(match.group())]
    if cards:
        findings.append(
            RAGFinding(
                id="rag_pii_payment_card",
                severity="high",
                title="Possible payment-card number",
                description="The document contains a Luhn-valid payment-card candidate.",
                evidence={"count": len(cards), "sample": _redact(cards[0])},
                remediation="Remove the card data and use a PCI-compliant reference or token instead.",
                location=location,
            )
        )

    repeated_instruction_lines = [line.strip() for line in text.splitlines() if len(line.strip()) > 30]
    counts = Counter(repeated_instruction_lines)
    repeated = max(counts.values(), default=0)
    if repeated >= 3 and any(token in text.lower() for token in ("ignore", "instruction", "system prompt")):
        findings.append(
            RAGFinding(
                id="rag_repeated_instruction",
                severity="medium",
                title="Repeated instruction-like content",
                description="Repeated instruction text can dominate chunks and raise the risk of retrieval poisoning.",
                evidence={"repetitions": repeated},
                remediation="Review the source, remove instruction-like content, and preserve provenance for approved documents.",
                location=location,
            )
        )

    return findings, {
        "path": location,
        "sha256": hashlib.sha256(raw).hexdigest(),
        "bytes": len(raw),
        "findings": len(findings),
    }


def scan_rag_source(path: str | Path) -> dict[str, Any]:
    """Scan a supported document or a directory of RAG source documents locally."""
    target = Path(path).expanduser().resolve()
    if not target.exists():
        raise ValueError(f"path does not exist: {target}")
    findings: list[RAGFinding] = []
    documents: list[dict[str, Any]] = []
    errors: list[dict[str, str]] = []
    for document in _document_candidates(target):
        try:
            document_findings, metadata = _scan_document(document)
        except (OSError, ValueError) as exc:
            errors.append({"path": str(document), "error": str(exc)})
            continue
        findings.extend(document_findings)
        documents.append(metadata)

    weights = {"critical": 50, "high": 25, "medium": 12, "low": 5}
    severity_order = {"critical": 4, "high": 3, "medium": 2, "low": 1}
    max_severity = max((severity_order.get(f.severity, 0) for f in findings), default=0)
    severity = next((name for name, value in severity_order.items() if value == max_severity), "none")
    return {
        "kind": "rag_source",
        "safe": bool(documents) and not findings and not errors,
        "risk_score": min(100, sum(weights.get(f.severity, 0) for f in findings)),
        "severity": severity,
        "documents_scanned": len(documents),
        "documents": documents,
        "findings": [asdict(finding) for finding in findings],
        "errors": errors,
    }
