"""Local-first RAG source-document security scanning and reversible PII anonymization."""

from .rag import scan_rag_source

__all__ = ["scan_rag_source"]

# workers.data_security.anonymize is intentionally not re-exported here: importing
# it pulls in presidio-analyzer and loads a spaCy model, too heavy for consumers
# that only want scan_rag_source. Import it directly instead:
#     from workers.data_security.anonymize import Anonymizer, Vault, deanonymize
