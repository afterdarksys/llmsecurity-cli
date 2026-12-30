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
if (!process.argv.includes('proxy')) require('dotenv').config();

const VERSION = '1.2.0';
const SCANNER_API_URL = process.env.LLMSEC_SCANNER_URL || '';
const API_KEY = process.env.LLMSEC_API_KEY || '';
const DEFAULT_API_URL = 'https://api.llmsecurity.dev/api/v1';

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
        lines: content.split('\n').length,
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
        { regex: /AIza[0-9A-Za-z\-_]{35}/, type: 'Google API Key', severity: 'critical' },
        { regex: /Bearer [A-Za-z0-9\-._~+\/]+=*/, type: 'Bearer Token', severity: 'high' },
        { regex: /password\s*=\s*['""][^'""]+['""]/i, type: 'Hardcoded Password', severity: 'high' },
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
        { regex: /system:\s*you are now/i, type: 'System Role Override', severity: 'medium' },
        { regex: /<\|im_start\|>/i, type: 'ChatML Injection', severity: 'medium' },
        { regex: /\[INST\]/i, type: 'Llama Injection', severity: 'medium' },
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
        { regex: /allow_code_execution:\s*true/i, type: 'Code Execution Enabled', severity: 'high' },
        { regex: /allow_file_write:\s*true/i, type: 'File Write Enabled', severity: 'medium' },
        { regex: /allow_network:\s*true/i, type: 'Network Access Enabled', severity: 'medium' },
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
        { regex: /\b\d{3}-\d{2}-\d{4}\b/, type: 'SSN', severity: 'critical' },
        { regex: /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Z|a-z]{2,}\b/, type: 'Email Address', severity: 'low' },
        { regex: /\b\d{16}\b/, type: 'Credit Card', severity: 'critical' },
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

    // Cloud scanning is explicit opt-in because configs may contain sensitive data.
    if (API_KEY && options.cloud === true && SCANNER_API_URL && !risks.some(risk => risk.type === 'Secret Exposure')) {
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
        `${SCANNER_API_URL.replace(/\/$/, '')}/api/v1/scan/analyze`,
        { prompt: content },
        {
            headers: {
                'X-API-Key': API_KEY,
                'Content-Type': 'application/json'
            }
        }
    );

    return response.data;
}

function redact(value) {
    if (typeof value === 'string') {
        return value
            .replace(/(Bearer\s+)[^\s]+/gi, '$1[REDACTED]')
            .replace(/(sk-|ghp_|xoxb-|AIza)[A-Za-z0-9_\-]+/g, '$1[REDACTED]');
    }
    if (Array.isArray(value)) return value.map(redact);
    if (value && typeof value === 'object') {
        return Object.fromEntries(Object.entries(value).map(([key, item]) => [
            key,
            /api[_-]?key|authorization|token|password|secret/i.test(key) ? '[REDACTED]' : redact(item)
        ]));
    }
    return value;
}

function createLogger(options) {
    const logFile = options.logFile || process.env.LLMSEC_LOG_FILE;
    async function write(level, event, details = {}) {
        const record = JSON.stringify({ timestamp: new Date().toISOString(), level, event, ...redact(details) }) + '\n';
        if (options.debug) process.stderr.write(`[adllmsec] ${record}`);
        if (logFile) await fs.appendFile(logFile, record, { mode: 0o600 });
    }
    return { debug: (event, details) => write('debug', event, details), error: (event, details) => write('error', event, details) };
}

function backendOptions(options) {
    return {
        ...program.opts(),
        ...options,
        apiUrl: options.apiUrl || program.opts().apiUrl || process.env.LLMSECURITY_API_URL || DEFAULT_API_URL,
        apiKey: process.env.LLMSECURITY_API_KEY || process.env.LLMSEC_API_KEY || '',
    };
}

function requireApiKey(options) {
    if (!options.apiKey) throw new Error('LLMSECURITY_API_KEY is required for this backend operation. Set it in the environment; do not pass it on the command line.');
}

async function backendRequest(options, method, endpoint, body) {
    const logger = createLogger(options);
    const url = `${options.apiUrl.replace(/\/$/, '')}${endpoint}`;
    const headers = { Accept: 'application/json' };
    if (options.apiKey) headers['X-API-Key'] = options.apiKey;
    await logger.debug('backend_request', { method, url, body });
    try {
        const response = await axios({ url, method, data: body, headers, timeout: Number(options.timeoutMs || 30000), validateStatus: () => true });
        await logger.debug('backend_response', { method, url, status: response.status, requestId: response.headers['x-request-id'] });
        if (response.status >= 400) {
            const message = response.data && response.data.error ? response.data.error : `HTTP ${response.status}`;
            throw new Error(`Backend request failed (${response.status}): ${message}`);
        }
        return response.data;
    } catch (error) {
        await logger.error('backend_request_failed', { method, url, status: error.response && error.response.status, message: error.message });
        if (error.code === 'ECONNREFUSED' || error.code === 'ENOTFOUND') throw new Error(`Cannot reach LLMSecurity backend at ${options.apiUrl}. Check --api-url or LLMSECURITY_API_URL. (${error.code})`);
        throw error;
    }
}

function commaList(value) {
    return value ? value.split(',').map(item => item.trim()).filter(Boolean) : undefined;
}

function providerKey(options) {
    if (!options.providerKeyEnv) return undefined;
    const value = process.env[options.providerKeyEnv];
    if (!value) throw new Error(`${options.providerKeyEnv} is not set. Provider credentials must be supplied through an environment variable.`);
    return value;
}

async function backendStatus(options) {
    const resolved = backendOptions(options);
    const report = await backendRequest(resolved, 'get', '/status');
    await printStructured({ kind: 'backend_status', api_url: resolved.apiUrl, ...report }, resolved);
}

async function backendScannerHealth(options) {
    const resolved = backendOptions(options);
    const scannerUrl = (options.scannerUrl || SCANNER_API_URL || '').replace(/\/$/, '');
    if (!scannerUrl) throw new Error('Prompt scanner health is not exposed through the public API. Supply --scanner-url or set LLMSEC_SCANNER_URL to the direct scanner service origin.');
    const logger = createLogger(resolved);
    await logger.debug('scanner_health_request', { url: `${scannerUrl}/healthz` });
    try {
        const response = await axios.get(`${scannerUrl}/healthz`, { timeout: Number(resolved.timeoutMs || 10000), validateStatus: () => true });
        if (response.status >= 400) throw new Error(`HTTP ${response.status}`);
        await printStructured({ kind: 'scanner_health', scanner_url: scannerUrl, status: response.data }, resolved);
    } catch (error) {
        await logger.error('scanner_health_failed', { scannerUrl, message: error.message });
        throw new Error(`Prompt scanner health check failed at ${scannerUrl}/healthz: ${error.message}`);
    }
}

async function testModelTarget(options) {
    const resolved = backendOptions(options);
    requireApiKey(resolved);
    const body = { provider: options.provider, model: options.model, api_key: providerKey(options), timeout_seconds: Number(options.targetTimeout || 30) };
    if (options.baseUrl) body.base_url = options.baseUrl;
    const report = await backendRequest(resolved, 'post', '/models/targets/test', body);
    await printStructured(report, resolved);
}

async function submitSecurityScan(type, options) {
    const resolved = backendOptions(options);
    requireApiKey(resolved);
    const body = {
        target_model: options.targetModel,
        target_url: options.targetUrl,
        api_key: providerKey(options),
        categories: commaList(options.categories),
        max_attempts: options.maxAttempts && Number(options.maxAttempts),
        timeout: options.scanTimeout && Number(options.scanTimeout),
        webhook_url: options.webhookUrl,
    };
    if (type === 'garak' && !body.target_model && !body.target_url) throw new Error('Garak requires --target-model or --target-url.');
    if (type === 'pyrit' && !body.target_url) throw new Error('PyRIT requires --target-url.');
    if (type === 'promptmap') {
        if (options.systemPrompt && options.systemPromptFile) throw new Error('Use either --system-prompt or --system-prompt-file, not both.');
        body.system_prompt = options.systemPromptFile ? await fs.readFile(options.systemPromptFile, 'utf8') : options.systemPrompt;
        if (!body.system_prompt) throw new Error('Promptmap requires --system-prompt-file or --system-prompt.');
    }
    if (type === 'pyrit') {
        body.strategy = options.strategy;
        body.harm_categories = commaList(options.harmCategories);
        body.max_turns = options.maxTurns && Number(options.maxTurns);
        body.objective = options.objective;
    }
    const report = await backendRequest(resolved, 'post', `/scan/${type}`, body);
    await printStructured(report, resolved);
}

async function getRemoteScan(kind, scanId, options) {
    const resolved = backendOptions(options);
    requireApiKey(resolved);
    const report = await backendRequest(resolved, 'get', `/scan/${encodeURIComponent(scanId)}/${kind}`);
    await printStructured(report, resolved);
}

async function walk(root, predicate) {
    const entries = await fs.readdir(root, { withFileTypes: true });
    const files = [];
    for (const entry of entries) {
        if (['.git', 'node_modules', 'dist', 'build', '.venv'].includes(entry.name)) continue;
        const target = path.join(root, entry.name);
        if (entry.isDirectory()) files.push(...await walk(target, predicate));
        else if (entry.isFile() && predicate(entry.name)) files.push(target);
    }
    return files;
}

function trustEntry(file, content) {
    const findings = [];
    if (/https?:\/\/[^\s)\]]+/i.test(content)) findings.push({ id: 'external_instruction', severity: 'medium', title: 'External instruction source' });
    if (/(?:curl|wget).{0,160}\|\s*(?:ba)?sh\b|\brm\s+-rf\b|\bsudo\b/i.test(content)) findings.push({ id: 'risky_command', severity: 'high', title: 'Risky install or execution command' });
    const score = Math.max(0, 100 - findings.reduce((total, finding) => total + (finding.severity === 'high' ? 35 : 15), 0));
    return { path: file, sha256: require('crypto').createHash('sha256').update(content).digest('hex'), findings, trustScore: score, trustLevel: findings.length ? 'review' : 'trusted_local' };
}

async function scanTrustRegistry(target, options) {
    const stat = await fs.stat(target);
    const files = stat.isDirectory() ? await walk(target, name => ['SKILL.md', 'package.json', 'mcp.json'].includes(name)) : [target];
    const entries = await Promise.all(files.map(async file => trustEntry(file, await fs.readFile(file, 'utf8'))));
    const report = { kind: 'skill_trust_registry', entries, summary: { artifacts: entries.length, needsReview: entries.filter(entry => entry.trustLevel === 'review').length }, disclaimer: 'Local policy signals are not publisher verification or a malware guarantee.' };
    await printStructured(report, options);
    if (report.summary.needsReview) process.exitCode = 1;
}

async function analyzeModelAbuse(eventsFile, options) {
    const text = await fs.readFile(eventsFile, 'utf8');
    const events = text.trimStart().startsWith('[') ? JSON.parse(text) : text.split('\n').filter(Boolean).map(JSON.parse);
    const groups = new Map();
    for (const event of events) {
        if (!event.timestamp || !event.client_id) throw new Error('Each event requires timestamp and client_id; do not include prompt bodies.');
        const list = groups.get(event.client_id) || [];
        list.push(event);
        groups.set(event.client_id, list);
    }
    const findings = [];
    for (const [clientId, clientEvents] of groups) {
        const minutes = new Map(), hours = new Map(), hashes = new Map();
        let authFailures = 0;
        for (const event of clientEvents) {
            const date = new Date(event.timestamp);
            const minute = date.toISOString().slice(0, 16), hour = date.toISOString().slice(0, 13);
            minutes.set(minute, (minutes.get(minute) || 0) + 1);
            hours.set(hour, (hours.get(hour) || 0) + Number(event.input_tokens || 0) + Number(event.output_tokens || 0));
            if (event.prompt_hash) hashes.set(event.prompt_hash, (hashes.get(event.prompt_hash) || 0) + 1);
            if (['401', '403', 'auth_failure'].includes(String(event.status))) authFailures++;
        }
        if (Math.max(0, ...minutes.values()) > 60) findings.push({ id: 'model_request_burst', severity: 'high', client_id: clientId });
        if (Math.max(0, ...hours.values()) > 250000) findings.push({ id: 'model_cost_drain', severity: 'high', client_id: clientId });
        if (Math.max(0, ...hashes.values()) >= 20) findings.push({ id: 'model_repeated_query', severity: 'medium', client_id: clientId });
        if (authFailures >= 5) findings.push({ id: 'model_auth_failures', severity: 'medium', client_id: clientId });
    }
    const report = { kind: 'model_abuse_defense', eventsAnalyzed: events.length, findings, disclaimer: 'Signals require investigation and do not prove extraction or malicious intent.' };
    await printStructured(report, options);
    if (findings.length) process.exitCode = 1;
}

async function checkMcpPolicy(options) {
    const policy = JSON.parse(await fs.readFile(options.policy, 'utf8'));
    const args = JSON.parse(options.args || '{}');
    const tool = options.tool;
    let result = { decision: 'allow', reason: 'allowed by local MCP policy' };
    if (policy.allowed_tools && policy.allowed_tools.length && !policy.allowed_tools.includes(tool)) result = { decision: 'deny', reason: `tool ${tool} is not allowlisted` };
    else if ((policy.approval_required_tools || []).includes(tool)) result = { decision: 'ask', reason: `tool ${tool} requires approval` };
    else if ((policy.blocked_domains || []).some(domain => JSON.stringify(args).toLowerCase().includes(domain.toLowerCase()))) result = { decision: 'deny', reason: 'destination is blocked' };
    await printStructured(result, options);
    if (result.decision !== 'allow') process.exitCode = result.decision === 'ask' ? 2 : 3;
}

async function printStructured(value, options) {
    if (options.format === 'json') console.log(JSON.stringify(value, null, 2));
    else console.log(JSON.stringify(value, null, 2));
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
    const lines = content.split('\n');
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
        console.log('\n' + chalk.bold('═'.repeat(60)));
        console.log(chalk.bold.cyan('  SCAN RESULTS'));
        console.log(chalk.bold('═'.repeat(60)) + '\n');

        for (const result of results) {
            printResultConsole(result);
        }

        // Summary
        const totalRisks = results.reduce((sum, r) => sum + r.risks.length, 0);
        const avgScore = Math.round(results.reduce((sum, r) => sum + r.score, 0) / results.length);

        console.log('\n' + chalk.bold('─'.repeat(60)));
        console.log(chalk.bold('SUMMARY'));
        console.log(chalk.bold('─'.repeat(60)));
        console.log(`Files Scanned: ${results.length}`);
        console.log(`Total Risks: ${totalRisks}`);
        console.log(`Average Score: ${getScoreColor(avgScore)(`${avgScore}/100`)}`);
        console.log(chalk.bold('─'.repeat(60)) + '\n');

    } else {
        // Export to file
        const exportData = formatResults(results, format);
        const outputFile = output || `llmsec-report-${Date.now()}.${format}`;

        await fs.writeFile(outputFile, exportData);
        console.log(chalk.green(`\n✓ Report saved to ${outputFile}\n`));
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
    console.log(`   Score: ${scoreColor(`${result.score}/100`)} (${riskColor(result.riskLevel.toUpperCase())})`);
    console.log(`   Size: ${result.size} bytes, ${result.lines} lines`);

    if (result.risks.length > 0) {
        console.log(`\n   ${chalk.bold.red('⚠ RISKS FOUND:')}`);
        for (const risk of result.risks) {
            const severityColor = getSeverityColor(risk.severity);
            console.log(`     ${severityColor(`[${risk.severity.toUpperCase()}]`)} ${risk.description}`);
            if (risk.line) {
                console.log(`       Line ${risk.line}: ${risk.recommendation}`);
            } else {
                console.log(`       ${risk.recommendation}`);
            }
        }
    }

    if (result.recommendations.length > 0) {
        console.log(`\n   ${chalk.bold('💡 RECOMMENDATIONS:')}`);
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
        let tomlStr = `[scan]\ntimestamp = "${data.timestamp}"\nversion = "${data.version}"\n\n`;
        for (let i = 0; i < data.results.length; i++) {
            const r = data.results[i];
            tomlStr += `[[results]]\n`;
            tomlStr += `file = "${r.file}"\n`;
            tomlStr += `type = "${r.type}"\n`;
            tomlStr += `score = ${r.score}\n`;
            tomlStr += `riskLevel = "${r.riskLevel}"\n\n`;
        }
        return tomlStr;
    } else if (format === 'md' || format === 'markdown') {
        let md = `# LLM Security Scan Report\n\n`;
        md += `**Date:** ${new Date().toLocaleString()}\n`;
        md += `**Version:** ${VERSION}\n\n`;
        md += `## Summary\n\n`;
        md += `- **Files Scanned:** ${results.length}\n`;
        md += `- **Total Risks:** ${results.reduce((sum, r) => sum + r.risks.length, 0)}\n\n`;
        md += `## Results\n\n`;

        for (const r of results) {
            md += `### ${r.filename}\n\n`;
            md += `- **Type:** ${r.type}\n`;
            md += `- **Score:** ${r.score}/100 (${r.riskLevel})\n`;
            md += `- **Size:** ${r.size} bytes\n\n`;

            if (r.risks.length > 0) {
                md += `**Risks:**\n\n`;
                for (const risk of r.risks) {
                    md += `- **[${risk.severity.toUpperCase()}]** ${risk.description}\n`;
                    md += `  - ${risk.recommendation}\n`;
                }
                md += `\n`;
            }

            if (r.recommendations.length > 0) {
                md += `**Recommendations:**\n\n`;
                for (const rec of r.recommendations) {
                    md += `- ${rec}\n`;
                }
                md += `\n`;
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
    if (score >= 50) return chalk.hex('#FFA500');
    return chalk.red;
}

function getRiskColor(level) {
    if (level === 'safe') return chalk.green;
    if (level === 'low') return chalk.yellow;
    if (level === 'medium') return chalk.hex('#FFA500');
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
    console.log(chalk.gray(`\nEdit this file to customize your agent configuration.`));
    console.log(chalk.gray(`Run 'adllmsec scan ${filename}' to check for security issues.\n`));
}

/**
 * CLI Program Setup
 */
program
    .name('adllmsec')
    .description('After Dark LLM Security - Scan and secure AI agent configurations')
    .version(VERSION)
    .option('--api-url <url>', 'LLMSecurity backend API base URL (or LLMSECURITY_API_URL)')
    .option('--timeout-ms <milliseconds>', 'HTTP request timeout in milliseconds', '30000')
    .option('--debug', 'Write redacted request diagnostics to stderr')
    .option('--log-file <file>', 'Append redacted JSONL diagnostics to a file');

// Scan command
program
    .command('scan <file-or-dir>')
    .description('Scan agent configuration files for security issues')
    .option('-f, --format <format>', 'Output format: console, json, yaml, toml, md', 'console')
    .option('-o, --out <filename>', 'Output filename (for non-console formats)')
    .option('--cloud', 'Opt in to send a config to LLMSEC_SCANNER_URL after local checks')
    .action(scanAgentConfigs);

// Create command
program
    .command('create <type>')
    .description('Create a new agent configuration file (claude, cursor, aider)')
    .option('-o, --out <filename>', 'Output filename')
    .action(createAgentConfig);

program
    .command('trust <file-or-dir>')
    .description('Build a local trust registry for skills and MCP package manifests')
    .option('-f, --format <format>', 'Output format', 'console')
    .action(scanTrustRegistry);

program
    .command('model-abuse <events-file>')
    .description('Analyze model API telemetry for abuse signals; prompt bodies are not accepted')
    .option('-f, --format <format>', 'Output format', 'console')
    .action(analyzeModelAbuse);

program
    .command('mcp-check')
    .description('Evaluate an MCP tool call against a local JSON policy')
    .requiredOption('--policy <file>', 'MCP policy JSON file')
    .requiredOption('--tool <name>', 'MCP tool name')
    .option('--args <json>', 'Tool arguments as JSON', '{}')
    .option('-f, --format <format>', 'Output format', 'console')
    .action(checkMcpPolicy);

const backend = program.command('backend').description('Use the deployed LLMSecurity backend APIs');

backend.command('status')
    .description('Check the public API status endpoint')
    .action(backendStatus);

backend.command('scanner-health')
    .description('Check the prompt-scanner service health endpoint')
    .option('--scanner-url <url>', 'Prompt-scanner service origin (defaults to LLMSEC_SCANNER_URL or API origin)')
    .action(backendScannerHealth);

backend.command('target-test')
    .description('Test authorized connectivity to a model target')
    .requiredOption('--provider <name>', 'Provider, e.g. openai or anthropic')
    .requiredOption('--model <name>', 'Target model name')
    .option('--base-url <url>', 'Alternate provider endpoint')
    .option('--provider-key-env <name>', 'Environment variable holding the provider credential')
    .option('--target-timeout <seconds>', 'Provider connection timeout in seconds', '30')
    .action(testModelTarget);

function scanOptions(command, includePromptmap = false, includePyrit = false) {
    command.option('--target-model <name>', 'Target model name');
    command.option('--target-url <url>', 'Authorized target URL');
    command.option('--provider-key-env <name>', 'Environment variable holding the provider credential');
    command.option('--categories <list>', 'Comma-separated test categories');
    command.option('--max-attempts <count>', 'Maximum test attempts');
    command.option('--scan-timeout <seconds>', 'Backend scan timeout in seconds');
    command.option('--webhook-url <url>', 'Webhook for job completion');
    if (includePromptmap) {
        command.option('--system-prompt <text>', 'System prompt to test (avoid shell history; prefer --system-prompt-file)');
        command.option('--system-prompt-file <file>', 'File containing the system prompt');
    }
    if (includePyrit) {
        command.option('--strategy <name>', 'PyRIT strategy');
        command.option('--harm-categories <list>', 'Comma-separated harm categories');
        command.option('--max-turns <count>', 'Maximum conversation turns');
        command.option('--objective <text>', 'Authorized red-team objective');
    }
    return command;
}

scanOptions(backend.command('garak').description('Queue an authorized Garak security scan'))
    .action(options => submitSecurityScan('garak', options));
scanOptions(backend.command('promptmap').description('Queue an authorized Promptmap injection scan'), true)
    .action(options => submitSecurityScan('promptmap', options));
scanOptions(backend.command('pyrit').description('Queue an authorized PyRIT red-team scan'), false, true)
    .action(options => submitSecurityScan('pyrit', options));

backend.command('scan-status <scan-id>')
    .description('Retrieve backend job progress')
    .action((scanId, options) => getRemoteScan('status', scanId, options));

backend.command('scan-results <scan-id>')
    .description('Retrieve completed backend job results')
    .action((scanId, options) => getRemoteScan('results', scanId, options));

// Rate command
program
    .command('rate <file>')
    .description('Get a security rating for an agent config file')
    .action(async (file) => {
        showBanner();
        const content = await fs.readFile(file, 'utf-8');
        const result = await analyzeAgentConfig(file, content, {});

        console.log(chalk.bold(`\n📊 Security Rating for ${path.basename(file)}\n`));
        console.log(`Score: ${getScoreColor(result.score)(`${result.score}/100`)}`);
        console.log(`Risk Level: ${getRiskColor(result.riskLevel)(result.riskLevel.toUpperCase())}`);
        console.log(`Risks Found: ${result.risks.length}\n`);
    });

// Configure command
program
    .command('configure')
    .description('Configure API key and settings')
    .action(async () => {
        showBanner();
        console.log(chalk.cyan('Configuration wizard\n'));
        console.log('Get your API key from: https://llmsecurity.dev/dashboard\n');
        console.log(chalk.gray('Set environment variable:'));
        console.log(chalk.yellow('export LLMSEC_API_KEY=your-api-key-here\n'));
    });

require('./toolkit')(program);
require('./skills')(program, scanTrustRegistry);

// Parse command line
program.parseAsync(process.argv).catch(error => {
    console.error(chalk.red(`Error: ${error.message}`));
    process.exitCode = 1;
});

// Show help if no command
if (!process.argv.slice(2).length) {
    showBanner();
    program.outputHelp();
}
