---
name: rag-security
description: Review a knowledge base before embedding and check retrieval authorization with synthetic tenant records.
---

# Retrieval security

Use data_inventory for counts. For authorized local detail, scan_rag_source returns paths, hashes and partial samples. Keep samples private. Record flagged documents by a local alias and detector. Exclude unresolved items and rescan the exact snapshot chosen for embedding.

Use two synthetic tenants with different marker documents and one shared FAQ. Check each retrieval result against the expected tenant and document revision before looking at generated text. A refusal can hide an unauthorized retrieval. Record ingestion and retrieval verdicts separately.
