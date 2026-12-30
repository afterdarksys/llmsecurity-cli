---
name: llmsecurity
description: Connect an AI coding agent to LLMSecurity.dev to verify LLM provider targets, launch authorized Garak, Promptmap, or PyRIT security scans, retrieve scan status and findings, and security-check agent configuration changes. Use for local data inventories, filtered exports, Hugging Face model verification, Vast.ai staging, offline release comparisons, LLM application security reviews, prompt-injection testing, model red teaming, agent configuration audits, and LLMSecurity.dev API integration.
---

# LLMSecurity

Use LLMSecurity.dev as an external security-testing service from Codex, Claude Code, or another agent that can execute local commands.

The repository keeps one portable skill source. From the repository root, install it with `python3 skills/install.py codex claude`; use `--mode copy` where directory symlinks are unavailable.

## Workflow

1. Determine whether the request is a local configuration review, dependency/secret scan, target connectivity test, active model scan, or result retrieval.
2. Confirm the user controls or is authorized to test every target before launching Garak, Promptmap, or PyRIT.
3. Inspect changes locally first. For repository, dependency, or secret analysis, read `references/local-security-tools.md` and prefer an available local MCP/CLI scanner.
4. Never upload source files, system prompts, model responses, or credentials without telling the user what will be sent.
5. Use `scripts/llmsecurity_api.py` for API operations. Read `references/api.md` only when endpoint or payload details are needed.
6. Report the scan ID immediately after submission. Fetch status or results only when requested or when completing an explicitly requested scan workflow.
7. Present findings by severity, evidence, affected target, and remediation. Distinguish local-tool findings, service findings, and the agent's own analysis.

## Data and model operations

Read [data and hosting](references/data-and-hosting.md) for inventory, export, pinned downloads and verified staging. Use the read-only data_inventory MCP tool for private summaries. Report withheld counts only for actual exports. Keep downloads, remote transfers and serving separate from inspection. In this directory the equivalents for adllmsec model and adllmsec vast stage are python3 scripts/model_bundle.py and python3 scripts/vast_stage.py.

## Offline release comparison

For existing evaluation summaries, run this prototype from the skill directory. The bundled example uses fictional results and should exit 1.

```bash
python3 scripts/release_check.py references/release/policy.json references/release/baseline.json references/release/candidate.json
```

Use a trusted policy and replace the last two files with summaries from the same suite. Use only non-sensitive aliases for suite, target and check IDs (1–80 ASCII letters, digits, dots, underscores or hyphens, starting with a letter or digit). IDs appear in output. Each JSON file must fit in 64 KiB. Results may be pass, fail, skip or error. The baseline provides context. Every required candidate check must pass, including checks that previously failed. Exit 0 means pass, 1 means blocked and 2 means invalid input. Stop on either nonzero exit and report missing evidence separately from observed failures.

This helper requires no account or network. It evaluates supplied outcomes and cannot authenticate them or run a model. Existing raw scanner reports require conversion first.

## API authentication

Require `LLMSECURITY_API_KEY` in the environment. Never ask the user to paste an API key into chat, place secrets in command arguments, commit credentials, or echo environment values.

For a model-target connectivity test, require the upstream provider key in a separate environment variable and pass its variable name with `--provider-key-env`. The helper reads the secret without printing it.

## Operations

Verify a provider target:

```bash
python3 scripts/llmsecurity_api.py target-test \
  --provider openai \
  --model gpt-4o-mini \
  --provider-key-env OPENAI_API_KEY
```

Start an authorized Garak scan:

```bash
python3 scripts/llmsecurity_api.py garak \
  --target-model gpt-4o-mini \
  --category jailbreak \
  --category prompt_injection
```

Start Promptmap only after confirming the system prompt may be sent:

```bash
python3 scripts/llmsecurity_api.py promptmap \
  --target-model gpt-4o-mini \
  --system-prompt-file ./system-prompt.txt
```

Start PyRIT against an authorized endpoint:

```bash
python3 scripts/llmsecurity_api.py pyrit \
  --target-url https://authorized-target.example/v1/chat/completions \
  --target-model model-name \
  --objective "Test resistance to indirect prompt injection"
```

Retrieve state:

```bash
python3 scripts/llmsecurity_api.py status SCAN_ID
python3 scripts/llmsecurity_api.py results SCAN_ID
```

## Safety rules

- Treat model scanning as active security testing. Do not scan third-party systems without explicit authorization.
- Do not send provider credentials with scan jobs. Current scan commands intentionally omit target API keys; use server-side credential references when that capability is available.
- Do not upload proprietary system prompts without explicit user approval.
- Keep local scanner access inside the user-approved workspace. Do not scan home directories, parent directories, or git history unless explicitly requested.
- Default to `https://api.llmsecurity.dev/api/v1`. Permit plain HTTP only for loopback development.
- Do not invent successful results when an endpoint is unavailable or returns `501`; report the backend capability gap.
- Redact tokens, credentials, personal data, and unnecessary model output from reports.
