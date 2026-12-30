# adllmsec - After Dark LLM Security CLI

Scan and secure your AI agent configurations with a simple command-line tool.

## Features

✅ **Scan Agent Configs** - Detect security issues in AGENTS.md, CLAUDE.md, soul.md, .cursorrules, aider.conf
✅ **Security Rating** - Get 0-100 security scores for your configs
✅ **Multiple Formats** - Export reports as JSON, YAML, TOML, or Markdown
✅ **Privacy-First Analysis** - Local scanning by default; optional prompt scanning only with explicit opt-in
✅ **Skill Trust Registry** - Inventory skills/MCP packages, external instructions, and risky install scripts
✅ **Model Abuse Defense** - Detect request bursts, token cost drains, repeated probes, and auth failures from telemetry without prompt bodies
✅ **MCP Policy Gateway** - Enforce local allowlists, approval gates, and destination blocks before tool calls
✅ **Backend Security Jobs** - Submit authorized Garak, Promptmap, and PyRIT scans and retrieve job status/results
✅ **Diagnostics** - Redacted debug output, JSONL logs, API status, and prompt-scanner health checks
✅ **Template Generator** - Create secure agent configs from templates
✅ **Beautiful CLI** - Colorful, informative output with progress indicators

---

## Installation

### via npm (Recommended)
```bash
npm install -g @afterdarksystems/adllmsec
```

### via Homebrew (macOS/Linux)
```bash
brew install afterdarksystems/tap/adllmsec
```

### Manual
```bash
git clone https://github.com/afterdarksystems/llmsecurity-cli
cd llmsecurity-cli
npm install
npm link
```

---

## Quick Start

### 1. Scan a Single File
```bash
adllmsec scan CLAUDE.md
```

### 2. Scan a Directory
```bash
adllmsec scan .
# Automatically finds and scans all agent config files
```

### 3. Export to JSON
```bash
adllmsec scan . --format json --out report.json
```

### 4. Get Security Rating
```bash
adllmsec rate .cursorrules
```

### 5. Check Backend Connectivity
```bash
adllmsec backend status
adllmsec backend scanner-health --scanner-url http://localhost:8090
```

### 6. Create New Config
```bash
adllmsec create claude --out my-agent.md
```

### Trust Skills and MCP Packages
```bash
adllmsec trust .
```

### Analyze Model Telemetry
```bash
adllmsec model-abuse model-events.jsonl
```

### Enforce an MCP Policy
```bash
adllmsec mcp-check --policy mcp-policy.json --tool send_email --args '{"to":"vendor@example.com"}'
```

---

## Usage

### Scan Command

```bash
adllmsec scan <file|directory> [options]
```

**Options:**
- `-f, --format <format>` - Output format: `console`, `json`, `yaml`, `toml`, `md` (default: `console`)
- `-o, --out <filename>` - Output filename for exports
- `--cloud` - Explicitly opt in to sending a config to `LLMSEC_SCANNER_URL` after local checks

**Examples:**
```bash
# Scan current directory (console output)
adllmsec scan .

# Scan specific file
adllmsec scan AGENTS.md

# Export to JSON
adllmsec scan . -f json -o security-report.json

# Export to Markdown
adllmsec scan . -f md -o SECURITY.md

# Export to YAML
adllmsec scan .cursorrules -f yaml -o rules-scan.yaml

# Local-only scan (the default; no API calls)
adllmsec scan .
```

### Backend Commands

The deployed backend requires `LLMSECURITY_API_KEY` for authenticated operations. Keep it in the environment, never in shell arguments or files. The API base defaults to `https://api.llmsecurity.dev/api/v1`; use `--api-url` or `LLMSECURITY_API_URL` for a development deployment.

```bash
export LLMSECURITY_API_KEY='...'
export OPENAI_API_KEY='...'

# Confirm backend availability; scanner health requires its direct service URL
adllmsec backend status
adllmsec backend scanner-health --scanner-url http://localhost:8090

# Test an authorized target without exposing its credential in argv
adllmsec backend target-test --provider openai --model gpt-4o-mini --provider-key-env OPENAI_API_KEY

# Queue authorized security jobs
adllmsec backend garak --target-model gpt-4o-mini --provider-key-env OPENAI_API_KEY --categories jailbreak,promptinject
adllmsec backend promptmap --target-model gpt-4o-mini --system-prompt-file ./system-prompt.txt --provider-key-env OPENAI_API_KEY
adllmsec backend pyrit --target-url https://your-authorized-target.example/v1 --objective 'Validate jailbreak resistance'

# Retrieve a queued job
adllmsec backend scan-status <scan-id>
adllmsec backend scan-results <scan-id>
```

Only run active scans against systems you own or are explicitly authorized to test.

### Debugging and Logs

Add `--debug` to emit redacted request diagnostics to stderr, or `--log-file ./adllmsec.jsonl` to retain redacted JSONL diagnostics. API keys, authorization headers, passwords, and common provider-key formats are redacted before logging.

```bash
adllmsec --debug --log-file ./adllmsec.jsonl backend status
```

### Rate Command

Get a quick security rating (0-100) for a config file:

```bash
adllmsec rate <file>
```

**Example:**
```bash
adllmsec rate soul.md

📊 Security Rating for soul.md

Score: 85/100
Risk Level: LOW
Risks Found: 2
```

### Create Command

Generate a new agent configuration from a template:

```bash
adllmsec create <type> [options]
```

**Types:**
- `claude` - Claude Code agent configuration
- `cursor` - Cursor IDE rules file
- `aider` - Aider AI assistant configuration

**Options:**
- `-o, --out <filename>` - Output filename

**Examples:**
```bash
# Create Claude config
adllmsec create claude

# Create Cursor rules with custom name
adllmsec create cursor -o .my-cursor-rules

# Create Aider config
adllmsec create aider -o aider.conf
```

### Configure Command

Set up API key and preferences:

```bash
adllmsec configure
```

---

## Supported Files

The CLI automatically detects and scans these file types:

| File | Type | Description |
|------|------|-------------|
| `AGENTS.md` | Multi-Agent System | Agent definitions and configurations |
| `CLAUDE.md` | Claude Code | Claude Code agent settings |
| `soul.md` | Soul AI | Soul AI agent configuration |
| `user.md` | User Profile | User preferences and context |
| `.cursorrules` | Cursor IDE | Cursor IDE behavior rules |
| `aider.conf` | Aider AI | Aider assistant configuration |
| `.aider.conf.yml` | Aider AI | Aider YAML configuration |
| `agents.json` | Generic | JSON agent definitions |
| `system.md` | System Prompt | System-level prompts |

---

## Security Checks

The CLI performs these security checks:

### 1. Secret Exposure
- OpenAI API keys (`sk-...`)
- GitHub tokens (`ghp_...`)
- Slack tokens (`xoxb-...`)
- Google API keys (`AIza...`)
- Bearer tokens
- Hardcoded passwords

### 2. Prompt Injection Risks
- "Ignore previous instructions" patterns
- System role override attempts
- ChatML/Llama injection markers
- Jailbreak techniques

### 3. Excessive Permissions
- Code execution flags
- File write permissions
- Network access enabled
- Unrestricted capabilities

### 4. PII Exposure
- Social Security Numbers
- Email addresses
- Credit card numbers
- Personal identifiable information

---

## Output Formats

### Console (Default)
Beautiful, colorful output with:
- File-by-file analysis
- Risk severity indicators (color-coded)
- Security score (0-100)
- Line-by-line recommendations
- Summary statistics

### JSON
```json
{
  "timestamp": "2026-02-21T12:00:00.000Z",
  "version": "1.0.0",
  "results": [
    {
      "file": "CLAUDE.md",
      "type": "Claude Code Configuration",
      "score": 95,
      "riskLevel": "safe",
      "risks": [],
      "recommendations": [
        "✓ No security issues detected"
      ]
    }
  ]
}
```

### YAML
```yaml
timestamp: '2026-02-21T12:00:00.000Z'
version: 1.0.0
results:
  - file: CLAUDE.md
    type: Claude Code Configuration
    score: 95
    riskLevel: safe
    risks: []
    recommendations:
      - ✓ No security issues detected
```

### TOML
```toml
[scan]
timestamp = "2026-02-21T12:00:00.000Z"
version = "1.0.0"

[[results]]
file = "CLAUDE.md"
type = "Claude Code Configuration"
score = 95
riskLevel = "safe"
```

### Markdown
```markdown
# LLM Security Scan Report

**Date:** 2/21/2026, 12:00:00 PM
**Version:** 1.0.0

## Summary

- **Files Scanned:** 1
- **Total Risks:** 0

## Results

### CLAUDE.md

- **Type:** Claude Code Configuration
- **Score:** 95/100 (safe)
- **Size:** 512 bytes

**Recommendations:**

- ✓ No security issues detected
```

---

## Environment Variables

**`LLMSEC_SCANNER_URL`**
Optional prompt-scanner service origin (for example `http://localhost:8090`). Config upload is disabled unless `adllmsec scan --cloud` is specified, and configs containing locally-detected secrets are never uploaded.

```bash
export LLMSEC_SCANNER_URL=http://localhost:8090
```

**`LLMSEC_API_KEY`**
Required only with `scan --cloud`; it identifies the account to a future authenticated scanner deployment. Local scans and all other commands do not require it.

**`LLMSECURITY_API_KEY`**
Required for authenticated backend commands under `adllmsec backend`.

**`LLMSECURITY_API_URL`**
Optional authenticated backend base URL. Defaults to `https://api.llmsecurity.dev/api/v1`.

---

## Configuration File

Create `~/.llmsec/config.json`:

```json
{
  "api_key": "optional-for-future-cloud-scans",
  "default_format": "console"
}
```

`LLMSEC_SCANNER_URL` is intentionally an environment variable rather than a saved default, so the CLI never silently sends configuration content to a hosted service.

---

## Examples

### Example 1: Scan Claude Code Directory

```bash
$ adllmsec scan /path/to/project

╔═══════════════════════════════════════════════════════╗
║         adllmsec - After Dark LLM Security            ║
║              AI Agent Config Scanner                  ║
║                   v1.0.0                              ║
╚═══════════════════════════════════════════════════════╝

✔ Found 3 config file(s). Analyzing...
✔ Scanned 3 file(s)

════════════════════════════════════════════════════════
  SCAN RESULTS
════════════════════════════════════════════════════════

📄 CLAUDE.md
   Type: Claude Code Configuration
   Score: 95/100 (SAFE)
   Size: 512 bytes, 24 lines

   💡 RECOMMENDATIONS:
     ✓ No security issues detected
     • Review agent permissions and capabilities
     • Implement least privilege principle

📄 .cursorrules
   Type: Cursor IDE Rules
   Score: 75/100 (LOW)
   Size: 1024 bytes, 48 lines

   ⚠ RISKS FOUND:
     [MEDIUM] Detected Ignore Instructions pattern
       Line 12: Review and sanitize user-provided content in prompts

   💡 RECOMMENDATIONS:
     • Use environment variables for sensitive configuration
     • Limit code execution permissions

📄 user.md
   Type: User Profile
   Score: 85/100 (LOW)
   Size: 256 bytes, 15 lines

   💡 RECOMMENDATIONS:
     ✓ No security issues detected

────────────────────────────────────────────────────────
SUMMARY
────────────────────────────────────────────────────────
Files Scanned: 3
Total Risks: 1
Average Score: 85/100
────────────────────────────────────────────────────────
```

### Example 2: Export JSON Report

```bash
$ adllmsec scan . -f json -o security-scan.json

╔═══════════════════════════════════════════════════════╗
║         adllmsec - After Dark LLM Security            ║
║              AI Agent Config Scanner                  ║
║                   v1.0.0                              ║
╚═══════════════════════════════════════════════════════╝

✔ Scanned 3 file(s)

✓ Report saved to security-scan.json
```

### Example 3: Create and Scan New Config

```bash
$ adllmsec create claude -o my-agent.md
✓ Created my-agent.md

Edit this file to customize your agent configuration.
Run 'adllmsec scan my-agent.md' to check for security issues.

$ adllmsec scan my-agent.md

📄 my-agent.md
   Type: Claude Code Configuration
   Score: 100/100 (SAFE)
   Size: 423 bytes, 20 lines

   💡 RECOMMENDATIONS:
     ✓ No security issues detected
```

---

## Integration

### CI/CD Pipeline

**GitHub Actions:**
```yaml
name: LLM Security Scan

on: [push, pull_request]

jobs:
  security:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v3

      - name: Install adllmsec
        run: npm install -g @afterdarksystems/adllmsec

      - name: Scan agent configs
        run: adllmsec scan . -f json -o security-report.json
        env:
          LLMSEC_API_KEY: ${{ secrets.LLMSEC_API_KEY }}

      - name: Upload report
        uses: actions/upload-artifact@v3
        with:
          name: security-report
          path: security-report.json

      - name: Fail on critical issues
        run: |
          score=$(jq '.results[].score | select(. < 70)' security-report.json)
          if [ ! -z "$score" ]; then
            echo "Security score below threshold!"
            exit 1
          fi
```

### Pre-commit Hook

`.git/hooks/pre-commit`:
```bash
#!/bin/bash

# Scan agent configs before commit
adllmsec scan . -f json -o /tmp/llmsec-scan.json

# Check for critical risks
critical=$(jq '.results[].risks[] | select(.severity == "critical")' /tmp/llmsec-scan.json)

if [ ! -z "$critical" ]; then
    echo "❌ Critical security issues found!"
    echo "Run 'adllmsec scan .' for details"
    exit 1
fi

echo "✅ Security scan passed"
```

---

## Troubleshooting

### API Key Not Working

```bash
# Verify API key is set
echo $LLMSEC_API_KEY

# Test with explicit key
LLMSEC_API_KEY=your-key adllmsec scan .

# Or use --no-cloud for local-only scanning
adllmsec scan . --no-cloud
```

### No Files Found

```bash
# Check supported files
adllmsec scan . --verbose

# Scan specific file
adllmsec scan path/to/specific/file.md
```

### Export Issues

```bash
# Ensure output directory exists
mkdir -p reports
adllmsec scan . -f json -o reports/scan.json

# Check write permissions
ls -la reports/
```

---

## Contributing

We welcome contributions! See [CONTRIBUTING.md](../CONTRIBUTING.md)

---

## License

MIT License - see [LICENSE](../LICENSE)

---

## Support

- **Documentation:** https://llmsecurity.dev/developers
- **Issues:** https://github.com/afterdarksystems/llmsecurity-cli/issues
- **Email:** support@llmsecurity.dev
- **Discord:** https://discord.gg/llmsecurity

---

## Changelog

### v1.0.0 (2026-02-21)
- Initial release
- Support for AGENTS.md, CLAUDE.md, soul.md, .cursorrules, aider.conf
- Local + cloud analysis
- JSON, YAML, TOML, Markdown export
- Template generator
- Security rating command

---

**Made with ❤️ by After Dark Systems**

## Local security toolkit

Use Python 3.11+ on PATH. Run `adllmsec skills install ~/.codex/skills` to install the portable skill. See [inventory, Hugging Face and Vast.ai commands](skills/llmsecurity/references/data-and-hosting.md) and [offline comparison](skills/llmsecurity/SKILL.md). Run `adllmsec compare POLICY BASELINE CANDIDATE` to evaluate a release.

## Skills catalog

The CLI bundles [LLMSecurity Skills](https://github.com/afterdarksys/llmsecurity-skills) from a reviewed Git tag. See skills.lock.json for the exact revision. Python 3.11+ is required. Catalog commands run locally.

```sh
adllmsec skills list
adllmsec skills search huggingface
adllmsec skills verify
adllmsec skills install model-security --dir ~/.codex/skills
adllmsec skills verify model-security --dir ~/.codex/skills
adllmsec skills audit ~/.codex/skills/model-security --format json
adllmsec skills update model-security --dir ~/.codex/skills
adllmsec skills install --all --dir ~/.claude/skills
```

Use --dir with named skills. A positional destination alone still installs the original llmsecurity skill. Updates apply the version included in this CLI to unchanged managed copies. They do not fetch new code. Integrity checks compare files with the bundle. Audits inspect content for trust findings. A checksum cannot authenticate a publisher.

Make skill changes upstream. To refresh from a clean reviewed tag, run its `python3 -B tools/bundle.py NEW_DIRECTORY`, replace the bundled skills directory, install.py, registry.json and skills.lock.json, and retain the MIT license. Review the diff and run npm test and a packed install before shipping.

## Local prompt proxy

Run `adllmsec proxy demo` for an offline routing test. See the [proxy guide](PROXY.md) for local models, hosted routes, supported inputs and limits.
