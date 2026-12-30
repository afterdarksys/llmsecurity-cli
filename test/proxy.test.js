const test = require('node:test');
const assert = require('node:assert/strict');
const {execFileSync} = require('node:child_process');
const path = require('node:path');

test('offline proxy demo measures actual upstream requests', () => {
    const report = JSON.parse(execFileSync(process.execPath,
        [path.join(__dirname, '../src/index.js'), 'proxy', 'demo'], {encoding: 'utf8'}));
    assert.equal(report.passed, true);
    assert.equal(report.upstream_requests, 1);
    assert.deepEqual(report.cases.map(row => row.reached_upstream), [true, false, false]);
});

test('proxy protocol, streaming, credentials and refusal tests', () => {
    execFileSync('python3', ['-I', '-B', path.join(__dirname, 'proxy_test.py')]);
});
