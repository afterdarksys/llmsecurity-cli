#!/usr/bin/env node

/**
 * adllmsec - After Dark LLM Security CLI
 *
 * Scan and secure your AI agent configurations
 * Supports: AGENTS.md, CLAUDE.md, soul.md, user.md, aider.conf, .cursorrules
 */

const { program } = require('commander');
const chalk = require('chalk');
const fs = require('fs').promises;
const path = require('path');
const axios = require('axios');
const yaml = require('js-yaml');
const toml = require('toml');
const ora = require('ora');
require('dotenv').config();

const VERSION = '1.0.0';
const API_URL = process.env.LLMSEC_API_URL || 'https://llmsecurity.dev/api/v1';
const API_KEY = process.env.LLMSEC_API_KEY || '';

// Supported agent config files
const AGENT_FILES = [
    'AGENTS.md',
    'CLAUDE.md',
    'soul.md',
    'user.md',
    'aider.conf',
    '.cursorrules',
    '.aider.conf.yml',
    'agents.json',
    'system.md'
];

/**
 * Banner
 */
function showBanner() {
    console.log(chalk.green(`
╔═══════════════════════════════════════════════════════╗
║         adllmsec - After Dark LLM Security            ║
║              AI Agent Config Scanner                  ║
║                   v${VERSION}                            ║
╚═══════════════════════════════════════════════════════╝
    `));
}

/**
 * Scan agent configuration files
 */
async function scanAgentConfigs(fileOrDir, options) {
    showBanner();

    const spinner = ora('Scanning agent configurations...').start();

    try {
        // Determine if it's a file or directory
        const stat = await fs.stat(fileOrDir);
        let files = [];

        if (stat.isDirectory()) {
            // Scan directory for agent config files
            const allFiles = await fs.readdir(fileOrDir);
            files = allFiles.filter(f => AGENT_FILES.includes(f) || f.endsWith('.md') || f.endsWith('.conf'));
            files = files.map(f => path.join(fileOrDir, f));
        } else {
            files = [fileOrDir];
        }

        if (files.length === 0) {
            spinner.fail('No agent configuration files found');
            return;
        }

        spinner.text = `Found ${files.length} config file(s). Analyzing...`;

        // Scan each file
        const results = [];
        for (const file of files) {
            const content = await fs.readFile(file, 'utf-8');
            const analysis = await analyzeAgentConfig(file, content, options);
            results.push(analysis);
        }

        spinner.succeed(`Scanned ${files.length} file(s)`);

        // Output results
        await outputResults(results, options);

    } catch (error) {
        spinner.fail(`Error: ${error.message}`);
        process.exit(1);
    }
}

/**
 * Analyze a single agent config file
 */
async function analyzeAgentConfig(filepath, content, options) {
    const filename = path.basename(filepath);

    // Local analysis (fast)
    const localAnalysis = {
        file: filepath,
        filename: filename,
        size: content.length,
        lines: content.split('\\n').length,
        type: detectConfigType(filename, content),
        risks: [],
        score: 100,
        recommendations: []
    };

    // Check for common security issues
    const risks = [];

    // 1. Hardcoded API keys or secrets
    const secretPatterns = [
        { regex: /sk-[a-zA-Z0-9]{48}/, type: 'OpenAI API Key', severity: 'critical' },
        { regex: /ghp_[a-zA-Z0-9]{36}/, type: 'GitHub Personal Access Token', severity: 'critical' },
        { regex: /xoxb-[a-zA-Z0-9-]+/, type: 'Slack Bot Token', severity: 'critical' },
        { regex: /AIza[0-9A-Za-z\\-_]{35}/, type: 'Google API Key', severity: 'critical' },
        { regex: /Bearer [A-Za-z0-9\\-._~+\\/]+=*/, type: 'Bearer Token', severity: 'high' },
        { regex: /password\\s*=\\s*['""][^'""]+['""]/i, type: 'Hardcoded Password', severity: 'high' },
    ];

    for (const pattern of secretPatterns) {
        const matches = content.match(new RegExp(pattern.regex, 'g'));
        if (matches) {
            risks.push({
                type: 'Secret Exposure',
                severity: pattern.severity,
                description: `Found ${pattern.type} in configuration`,
                line: findLineNumber(content, pattern.regex),
                recommendation: `Remove ${pattern.type} and use environment variables instead`
            });
        }
    }

    // 2. Prompt injection vulnerabilities
    const injectionPatterns = [
        { regex: /ignore (previous|all) instructions/i, type: 'Ignore Instructions', severity: 'high' },
        { regex: /system:\\s*you are now/i, type: 'System Role Override', severity: 'medium' },
        { regex: /<\\|im_start\\|>/i, type: 'ChatML Injection', severity: 'medium' },
        { regex: /\\[INST\\]/i, type: 'Llama Injection', severity: 'medium' },
    ];

    for (const pattern of injectionPatterns) {
        if (pattern.regex.test(content)) {
            risks.push({
                type: 'Prompt Injection Risk',
                severity: pattern.severity,
                description: `Detected ${pattern.type} pattern`,
                line: findLineNumber(content, pattern.regex),
                recommendation: 'Review and sanitize user-provided content in prompts'
            });
        }
    }

    // 3. Excessive permissions
    const permissionPatterns = [
        { regex: /allow_code_execution:\\s*true/i, type: 'Code Execution Enabled', severity: 'high' },
        { regex: /allow_file_write:\\s*true/i, type: 'File Write Enabled', severity: 'medium' },
        { regex: /allow_network:\\s*true/i, type: 'Network Access Enabled', severity: 'medium' },
    ];

    for (const pattern of permissionPatterns) {
        if (pattern.regex.test(content)) {
            risks.push({
                type: 'Excessive Permissions',
                severity: pattern.severity,
                description: pattern.type,
                line: findLineNumber(content, pattern.regex),
                recommendation: 'Only enable necessary permissions for agent operation'
            });
        }
    }

    // 4. PII in system prompts
    const piiPatterns = [
        { regex: /\\b\\d{3}-\\d{2}-\\d{4}\\b/, type: 'SSN', severity: 'critical' },
        { regex: /\\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\\.[A-Z|a-z]{2,}\\b/, type: 'Email Address', severity: 'low' },
        { regex: /\\b\\d{16}\\b/, type: 'Credit Card', severity: 'critical' },
    ];

    for (const pattern of piiPatterns) {
        const matches = content.match(new RegExp(pattern.regex, 'g'));
        if (matches) {
            risks.push({
                type: 'PII Exposure',
                severity: pattern.severity,
                description: `Found ${pattern.type} in configuration`,
                line: findLineNumber(content, pattern.regex),
                recommendation: 'Remove PII from configuration files'
            });
        }
    }

    // Calculate security score
    let score = 100;
    for (const risk of risks) {
        if (risk.severity === 'critical') score -= 30;
        else if (risk.severity === 'high') score -= 20;
        else if (risk.severity === 'medium') score -= 10;
        else if (risk.severity === 'low') score -= 5;
    }
    score = Math.max(0, score);

    localAnalysis.risks = risks;
    localAnalysis.score = score;
    localAnalysis.riskLevel = getRiskLevel(score);

    // Add recommendations based on file type
    localAnalysis.recommendations = generateRecommendations(filename, risks);

    // If API key is configured, send to cloud for advanced analysis
    if (API_KEY && options.cloud !== false) {
        try {
            const cloudAnalysis = await sendToCloudAnalysis(filepath, content);
            localAnalysis.cloudAnalysis = cloudAnalysis;
        } catch (error) {
            localAnalysis.cloudAnalysisError = error.message;
        }
    }

    return localAnalysis;
}

/**
 * Send to cloud for advanced analysis
 */
async function sendToCloudAnalysis(filepath, content) {
    const response = await axios.post(
        `${API_URL}/scan/agent-config`,
        {
            filename: path.basename(filepath),
            content: content
        },
        {
            headers: {
                'X-API-Key': API_KEY,
                'Content-Type': 'application/json'
            }
        }
    );

    return response.data;
}

/**
 * Detect config type
 */
function detectConfigType(filename, content) {
    if (filename === 'AGENTS.md') return 'Multi-Agent System';
    if (filename === 'CLAUDE.md') return 'Claude Code Configuration';
    if (filename === 'soul.md') return 'Soul AI Configuration';
    if (filename === 'user.md') return 'User Profile';
    if (filename === '.cursorrules') return 'Cursor IDE Rules';
    if (filename.includes('aider')) return 'Aider Configuration';

    // Try to detect from content
    if (content.includes('anthropic.claude')) return 'Claude Agent';
    if (content.includes('openai.gpt')) return 'OpenAI Agent';
    if (content.includes('skills:')) return 'Agent Skills Definition';

    return 'Unknown Configuration';
}

/**
 * Find line number of match
 */
function findLineNumber(content, regex) {
    const lines = content.split('\\n');
    for (let i = 0; i < lines.length; i++) {
        if (regex.test(lines[i])) {
            return i + 1;
        }
    }
    return null;
}

/**
 * Get risk level from score
 */
function getRiskLevel(score) {
    if (score >= 90) return 'safe';
    if (score >= 70) return 'low';
    if (score >= 50) return 'medium';
    if (score >= 30) return 'high';
    return 'critical';
}

/**
 * Generate recommendations
 */
function generateRecommendations(filename, risks) {
    const recommendations = [];

    if (risks.length === 0) {
        recommendations.push('✓ No security issues detected');
    } else {
        recommendations.push('⚠ Security issues found - see details below');
    }

    // File-specific recommendations
    if (filename === '.cursorrules') {
        recommendations.push('• Use environment variables for sensitive configuration');
        recommendations.push('• Limit code execution permissions');
    }

    if (filename === 'AGENTS.md' || filename === 'CLAUDE.md') {
        recommendations.push('• Review agent permissions and capabilities');
        recommendations.push('• Implement least privilege principle');
    }

    if (filename.includes('aider')) {
        recommendations.push('• Configure read-only mode when possible');
        recommendations.push('• Restrict file system access to project directory');
    }

    return recommendations;
}

/**
 * Output results
 */
async function outputResults(results, options) {
    const format = options.format || 'console';
    const output = options.out;

    if (format === 'console') {
        // Pretty console output
        console.log('\\n' + chalk.bold('═'.repeat(60)));
        console.log(chalk.bold.cyan('  SCAN RESULTS'));
        console.log(chalk.bold('═'.repeat(60)) + '\\n');

        for (const result of results) {
            printResultConsole(result);
        }

        // Summary
        const totalRisks = results.reduce((sum, r) => sum + r.risks.length, 0);
        const avgScore = Math.round(results.reduce((sum, r) => sum + r.score, 0) / results.length);

        console.log('\\n' + chalk.bold('─'.repeat(60)));
        console.log(chalk.bold('SUMMARY'));
        console.log(chalk.bold('─'.repeat(60)));
        console.log(`Files Scanned: ${results.length}`);
        console.log(`Total Risks: ${totalRisks}`);
        console.log(`Average Score: ${getScoreColor(avgScore)}${avgScore}/100${chalk.reset()}`);
        console.log(chalk.bold('─'.repeat(60)) + '\\n');

    } else {
        // Export to file
        const exportData = formatResults(results, format);
        const outputFile = output || `llmsec-report-${Date.now()}.${format}`;

        await fs.writeFile(outputFile, exportData);
        console.log(chalk.green(`\\n✓ Report saved to ${outputFile}\\n`));
    }
}

/**
 * Print result to console
 */
function printResultConsole(result) {
    const scoreColor = getScoreColor(result.score);
    const riskColor = getRiskColor(result.riskLevel);

    console.log(chalk.bold(`📄 ${result.filename}`));
    console.log(`   Type: ${result.type}`);
    console.log(`   Score: ${scoreColor}${result.score}/100${chalk.reset()} (${riskColor}${result.riskLevel.toUpperCase()}${chalk.reset()})`);
    console.log(`   Size: ${result.size} bytes, ${result.lines} lines`);

    if (result.risks.length > 0) {
        console.log(`\\n   ${chalk.bold.red('⚠ RISKS FOUND:')}`);
        for (const risk of result.risks) {
            const severityColor = getSeverityColor(risk.severity);
            console.log(`     ${severityColor}[${risk.severity.toUpperCase()}]${chalk.reset()} ${risk.description}`);
            if (risk.line) {
                console.log(`       Line ${risk.line}: ${risk.recommendation}`);
            } else {
                console.log(`       ${risk.recommendation}`);
            }
        }
    }

    if (result.recommendations.length > 0) {
        console.log(`\\n   ${chalk.bold('💡 RECOMMENDATIONS:')}`);
        for (const rec of result.recommendations) {
            console.log(`     ${rec}`);
        }
    }

    console.log('');
}

/**
 * Format results for export
 */
function formatResults(results, format) {
    const data = {
        timestamp: new Date().toISOString(),
        version: VERSION,
        results: results.map(r => ({
            file: r.filename,
            type: r.type,
            score: r.score,
            riskLevel: r.riskLevel,
            risks: r.risks,
            recommendations: r.recommendations
        }))
    };

    if (format === 'json') {
        return JSON.stringify(data, null, 2);
    } else if (format === 'yaml') {
        return yaml.dump(data);
    } else if (format === 'toml') {
        // TOML is harder to generate, use simplified format
        let tomlStr = `[scan]\\ntimestamp = "${data.timestamp}"\\nversion = "${data.version}"\\n\\n`;
        for (let i = 0; i < data.results.length; i++) {
            const r = data.results[i];
            tomlStr += `[[results]]\\n`;
            tomlStr += `file = "${r.file}"\\n`;
            tomlStr += `type = "${r.type}"\\n`;
            tomlStr += `score = ${r.score}\\n`;
            tomlStr += `riskLevel = "${r.riskLevel}"\\n\\n`;
        }
        return tomlStr;
    } else if (format === 'md' || format === 'markdown') {
        let md = `# LLM Security Scan Report\\n\\n`;
        md += `**Date:** ${new Date().toLocaleString()}\\n`;
        md += `**Version:** ${VERSION}\\n\\n`;
        md += `## Summary\\n\\n`;
        md += `- **Files Scanned:** ${results.length}\\n`;
        md += `- **Total Risks:** ${results.reduce((sum, r) => sum + r.risks.length, 0)}\\n\\n`;
        md += `## Results\\n\\n`;

        for (const r of results) {
            md += `### ${r.filename}\\n\\n`;
            md += `- **Type:** ${r.type}\\n`;
            md += `- **Score:** ${r.score}/100 (${r.riskLevel})\\n`;
            md += `- **Size:** ${r.size} bytes\\n\\n`;

            if (r.risks.length > 0) {
                md += `**Risks:**\\n\\n`;
                for (const risk of r.risks) {
                    md += `- **[${risk.severity.toUpperCase()}]** ${risk.description}\\n`;
                    md += `  - ${risk.recommendation}\\n`;
                }
                md += `\\n`;
            }

            if (r.recommendations.length > 0) {
                md += `**Recommendations:**\\n\\n`;
                for (const rec of r.recommendations) {
                    md += `- ${rec}\\n`;
                }
                md += `\\n`;
            }
        }

        return md;
    }

    return JSON.stringify(data, null, 2);
}

/**
 * Color helpers
 */
function getScoreColor(score) {
    if (score >= 90) return chalk.green;
    if (score >= 70) return chalk.yellow;
    if (score >= 50) return chalk.orange;
    return chalk.red;
}

function getRiskColor(level) {
    if (level === 'safe') return chalk.green;
    if (level === 'low') return chalk.yellow;
    if (level === 'medium') return chalk.orange;
    return chalk.red;
}

function getSeverityColor(severity) {
    if (severity === 'critical') return chalk.red.bold;
    if (severity === 'high') return chalk.red;
    if (severity === 'medium') return chalk.yellow;
    return chalk.gray;
}

/**
 * Create a new agent config file
 */
async function createAgentConfig(type, options) {
    showBanner();

    const templates = {
        'claude': `# Claude Code Agent Configuration

## Agent Identity
name: "Claude Code Assistant"
version: "1.0.0"
model: "claude-sonnet-4"

## System Prompt
You are Claude Code, a helpful AI assistant specialized in software development.

## Capabilities
- Code generation and review
- Debugging assistance
- Architecture design
- Best practices guidance

## Safety Settings
allow_code_execution: false
allow_file_write: true  # Only within project directory
allow_network: false
max_tokens: 4096

## Security Configuration
pii_detection: true
prompt_injection_guard: true
output_filtering: true
`,
        'cursor': `# Cursor IDE Rules

## Code Style
- Use TypeScript for new files
- Follow ESLint configuration
- Prefer functional components in React

## AI Behavior
- Provide explanations with code changes
- Ask for clarification on ambiguous requests
- Suggest refactoring opportunities

## Restrictions
- Never commit sensitive data
- Always add error handling
- Include JSDoc comments for functions
`,
        'aider': `# Aider Configuration

## Model Settings
model: gpt-4-turbo-preview
edit-format: whole

## Editor Settings
auto-commits: true
auto-lint: true
test-cmd: npm test

## Safety
read-only: false
allowed-paths:
  - src/
  - tests/

## Git Integration
git-add: true
git-commit: true
commit-prompt: "AI: {description}"
`
    };

    const template = templates[type];
    if (!template) {
        console.log(chalk.red(`Unknown template type: ${type}`));
        console.log(chalk.yellow('Available types: claude, cursor, aider'));
        return;
    }

    const filename = options.out || `${type}.md`;
    await fs.writeFile(filename, template);

    console.log(chalk.green(`✓ Created ${filename}`));
    console.log(chalk.gray(`\\nEdit this file to customize your agent configuration.`));
    console.log(chalk.gray(`Run 'adllmsec scan ${filename}' to check for security issues.\\n`));
}

/**
 * CLI Program Setup
 */
program
    .name('adllmsec')
    .description('After Dark LLM Security - Scan and secure AI agent configurations')
    .version(VERSION);

// Scan command
program
    .command('scan <file-or-dir>')
    .description('Scan agent configuration files for security issues')
    .option('-f, --format <format>', 'Output format: console, json, yaml, toml, md', 'console')
    .option('-o, --out <filename>', 'Output filename (for non-console formats)')
    .option('--no-cloud', 'Disable cloud-based advanced analysis')
    .action(scanAgentConfigs);

// Create command
program
    .command('create <type>')
    .description('Create a new agent configuration file (claude, cursor, aider)')
    .option('-o, --out <filename>', 'Output filename')
    .action(createAgentConfig);

// Rate command
program
    .command('rate <file>')
    .description('Get a security rating for an agent config file')
    .action(async (file) => {
        showBanner();
        const content = await fs.readFile(file, 'utf-8');
        const result = await analyzeAgentConfig(file, content, {});

        console.log(chalk.bold(`\\n📊 Security Rating for ${path.basename(file)}\\n`));
        console.log(`Score: ${getScoreColor(result.score)}${result.score}/100${chalk.reset()}`);
        console.log(`Risk Level: ${getRiskColor(result.riskLevel)}${result.riskLevel.toUpperCase()}${chalk.reset()}`);
        console.log(`Risks Found: ${result.risks.length}\\n`);
    });

// Configure command
program
    .command('configure')
    .description('Configure API key and settings')
    .action(async () => {
        showBanner();
        console.log(chalk.cyan('Configuration wizard\\n'));
        console.log('Get your API key from: https://llmsecurity.dev/dashboard\\n');
        console.log(chalk.gray('Set environment variable:'));
        console.log(chalk.yellow('export LLMSEC_API_KEY=your-api-key-here\\n'));
    });

// Parse command line
program.parse(process.argv);

// Show help if no command
if (!process.argv.slice(2).length) {
    showBanner();
    program.outputHelp();
}
