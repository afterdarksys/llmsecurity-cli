---
name: ai-sbom
description: Build an AI bill of materials from model manifests, dependency locks and deployment configuration.
---

# AI component inventory

Start with a deployed route. Enumerate model revision, tokenizer, adapters, serving image digest, SDK lock versions, retrieval snapshot and enabled tool packages. Use the files map of a verified llmsecurity-manifest.json for local artifact hashes.

Produce one row per component with identity, version, source, digest, license evidence, parent component and verification state. Keep unresolved aliases and hosted weights marked unknown. Exclude environment values, prompt content, customer record IDs and credentials. Do not infer licenses from the hosting provider.
