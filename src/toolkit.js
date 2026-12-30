const { spawnSync } = require('node:child_process');
const path = require('node:path');
const fs = require('node:fs');
const skill = path.join(__dirname, '..', 'skills', 'llmsecurity');

function run(script, args) {
    const result = spawnSync('python3', ['-E', '-s', '-B', script, ...args], { stdio: 'inherit' });
    if (result.error) throw new Error('Install Python 3.11+ on PATH to use the toolkit.');
    process.exitCode = result.status ?? 2;
}

module.exports = function register(program) {
    const script = name => path.join(skill, 'scripts', name + '.py');
    program.command('data <source>')
        .description('Count flagged documents locally and optionally export only unflagged text')
        .option('--export <directory>', 'New directory outside the source')
        .action((source, opts) => run(path.join(__dirname, 'local', 'inventory_cli.py'),
            [path.resolve(source), '--summary', ...(opts.export !== undefined ? ['--export', path.resolve(opts.export)] : [])]));
    program.command('compare <policy> <baseline> <candidate>')
        .description('Check two evaluation summaries against a release policy')
        .action((policy, baseline, candidate) => run(script('release_check'), ['--', policy, baseline, candidate]));
    program.command('skills').command('install <directory>')
        .description('Copy the portable llmsecurity skill into a skills directory')
        .action(directory => {
            const target = path.resolve(directory, 'llmsecurity');
            fs.mkdirSync(directory, { recursive: true });
            fs.mkdirSync(target);
            fs.cpSync(skill, target, { recursive: true, force: false, errorOnExist: true });
            console.log(target);
        });
    const model = program.command('model').description('Inspect and verify Hugging Face safetensors bundles');
    model.command('inspect <directory>').description('Review local files without loading the model')
        .action(dir => run(script('model_bundle'), ['inspect', path.resolve(dir)]));
    model.command('plan <repo>').option('--revision <ref>', 'Branch, tag or commit', 'main')
        .action((repo, opts) => run(script('model_bundle'), ['plan', repo, '--revision', opts.revision]));
    model.command('pull <repo> <directory>').requiredOption('--revision <commit>')
        .option('--max-gib <integer>', 'Selected file size limit', '32')
        .action((repo, dir, opts) => run(script('model_bundle'),
            ['pull', repo, path.resolve(dir), '--revision', opts.revision, '--max-gib', opts.maxGib]));
    model.command('verify <directory>').option('--sha256 <digest>', 'Trusted manifest digest')
        .action((dir, opts) => run(script('model_bundle'),
            ['verify', path.resolve(dir), ...(opts.sha256 !== undefined ? ['--sha256', opts.sha256] : [])]));
    program.command('vast').command('stage <directory>').requiredOption('--sha256 <digest>')
        .option('--instance <id>', 'Existing Vast instance').option('--host <host>', 'SSH destination')
        .option('--port <number>', 'SSH port for --host', '22').option('--serve', 'Start loopback vLLM after verification')
        .action((dir, opts) => {
            if (Boolean(opts.instance) === Boolean(opts.host)) throw new Error('Choose --instance or --host');
            run(script('vast_stage'), [path.resolve(dir), '--sha256', opts.sha256,
                ...(opts.instance ? ['--instance', opts.instance] : ['--host', opts.host, '--port', opts.port]),
                ...(opts.serve ? ['--serve'] : [])]);
        });
};
