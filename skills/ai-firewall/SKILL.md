---
name: ai-firewall
description: Check runtime policy enforcement for AI ingress, retrieval, tool execution and output.
---

# Runtime policy review

Map the actual enforcement point for each policy. Evaluate synthetic clean and restricted inputs against local scan_prompt_for_injection and check_mcp_policy when available. Include a harmless allowed operation to detect blanket denial.

For each case record policy version, expected decision, observed decision and actual side effects from an inert test harness. Check that errors, streaming and fallback do not skip required controls. A detector result alone provides no evidence of blocking. Label unobserved enforcement unknown.
