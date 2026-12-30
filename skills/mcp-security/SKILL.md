---
name: mcp-security
description: Evaluate MCP tool permissions, approval boundaries and destinations against a local policy.
---

# MCP policy review

Read tool metadata without starting untrusted servers. Use check_mcp_policy or `adllmsec mcp-check --policy FILE --tool NAME --args '{}'` with representative synthetic arguments. Evaluate a permitted read, an unknown tool, an approval-only action and a blocked destination.

An empty allowed_tools list may leave all tools eligible. Check a blocked destination combined with approval because ask can precede destination matching. Report expected and actual decisions, conflicting rules and whether the client enforces the decision. Never dispatch the simulated tool calls.
