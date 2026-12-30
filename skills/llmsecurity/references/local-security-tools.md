# Local security-tool integrations

Use local tools before uploading repository content. Do not install a tool unless the user requests installation.

## Selection

| Available capability | Use |
|---|---|
| GoThreatScope CLI or MCP | Preferred full repository pass: SBOM, OSV vulnerabilities/malicious packages, and secrets. |
| mcp-osv MCP | Focused package-version lookup, Go source analysis, or Gitleaks-backed secret scanning. |
| Both | Use GoThreatScope for the baseline. Use mcp-osv only for focused confirmation; avoid duplicate full scans. |
| Neither | Perform read-only local inspection and explain that deeper dependency/secret results require an installed scanner. |

## GoThreatScope

Keep its optional remote metrics disabled unless the user explicitly opts in:

```bash
GTS_DISABLE_METRICS=1 gothreatscope analyze --path .
```

When its MCP server is connected, prefer `analyzeRepo`; use `scanRepoSBOM`, `vulnCheck`, or `secretScan` for narrower requests. Read only artifacts for the current project under `gothreatscope_store/<project_id>/latest/`. Do not commit generated scan storage.

## mcp-osv

When its MCP server is connected:

- Use `check_vulnerabilities` for a specific package and exact version.
- Use `analyze_security` for an authorized file or directory inside the workspace.
- Use `scan_secrets` without git history by default. Enable history only after explicit user approval because it broadens scope and may reveal deleted credentials.

Treat partially redacted secret findings as sensitive. Never reproduce the visible prefix or suffix unless it is necessary to identify the affected credential for the user.

## Normalization

Present local findings using the LLMSecurity shape:

```json
{
  "category": "supply_chain|secret_exposure|code_security",
  "severity": "critical|high|medium|low|info",
  "title": "short finding title",
  "description": "what is wrong and why it matters",
  "location": "workspace-relative path",
  "evidence": {"source": "gothreatscope|mcp-osv", "advisory_id": "optional"},
  "remediation": "specific next action"
}
```

Keep locations workspace-relative and exclude secret values from evidence.
