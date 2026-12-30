---
name: provider-security
description: Review a hosted AI provider route, fallback settings and API credential handling.
---

# Provider configuration review

Trace each route through base URL, model alias, region, key source, logging, retry budget and fallback destination. Record environment variable names only. Identify which prompts, attachments, metadata and tool results cross trust boundaries. Keep unverified retention claims marked unknown.

A backend target-test can send a provider credential through LLMSecurity. Use it only when that transfer is authorized. Record connectivity separately from enforcement. Compare fallback permissions and data handling against the primary before recommending failover.
