const assert = require('node:assert/strict');
const { execFileSync } = require('node:child_process');
const { execFile } = require('node:child_process');
const fs = require('node:fs');
const http = require('node:http');
const { promisify } = require('node:util');
const os = require('node:os');
const path = require('node:path');
const test = require('node:test');

const cli = path.join(__dirname, '..', 'src', 'index.js');
const execFileAsync = promisify(execFile);

test('trust inventories a local skill', () => {
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'adllmsec-'));
  fs.writeFileSync(path.join(directory, 'SKILL.md'), '# Reviewed local skill');
  const output = execFileSync(process.execPath, [cli, 'trust', directory, '--format', 'json'], { encoding: 'utf8' });
  const report = JSON.parse(output);
  assert.equal(report.kind, 'skill_trust_registry');
  assert.equal(report.summary.needsReview, 0);
});

test('mcp-check denies a destination that policy blocks', () => {
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'adllmsec-'));
  const policy = path.join(directory, 'policy.json');
  fs.writeFileSync(policy, JSON.stringify({ allowed_tools: ['fetch'], blocked_domains: ['evil.test'] }));
  assert.throws(
    () => execFileSync(process.execPath, [cli, 'mcp-check', '--policy', policy, '--tool', 'fetch', '--args', '{"url":"https://evil.test"}']),
    error => error.status === 3,
  );
});

test('backend target test uses the configured backend and redacts API keys in debug logs', async () => {
  const server = http.createServer((request, response) => {
    assert.equal(request.url, '/api/v1/models/targets/test');
    assert.equal(request.headers['x-api-key'], 'test-backend-key');
    response.setHeader('content-type', 'application/json');
    response.end(JSON.stringify({ status: 'reachable', service: 'test-backend' }));
  });
  await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
  const { port } = server.address();
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'adllmsec-'));
  const logFile = path.join(directory, 'debug.jsonl');
  try {
    const result = await execFileAsync(process.execPath, [cli, '--debug', '--log-file', logFile, '--api-url', `http://127.0.0.1:${port}/api/v1`, 'backend', 'target-test', '--provider', 'openai', '--model', 'test-model', '--provider-key-env', 'PROVIDER_KEY'], {
      env: { ...process.env, LLMSECURITY_API_KEY: 'test-backend-key', PROVIDER_KEY: 'provider-secret', NO_PROXY: '127.0.0.1,localhost' },
    });
    assert.equal(JSON.parse(result.stdout).service, 'test-backend');
    const log = fs.readFileSync(logFile, 'utf8');
    assert.match(log, /\[REDACTED\]/);
    assert.doesNotMatch(log, /test-backend-key|provider-secret/);
  } finally {
    await new Promise(resolve => server.close(resolve));
  }
});

test('authenticated backend commands fail cleanly when no API key is configured', () => {
  assert.throws(
    () => execFileSync(process.execPath, [cli, 'backend', 'scan-status', 'scan-123'], { encoding: 'utf8', env: { ...process.env, LLMSECURITY_API_KEY: '', LLMSEC_API_KEY: '' }, stdio: 'pipe' }),
    error => error.status === 1 && !error.stderr.toString().includes('at backendRequest'),
  );
});
