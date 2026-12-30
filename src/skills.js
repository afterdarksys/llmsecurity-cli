const fs = require('node:fs');
const path = require('node:path');
const { createHash } = require('node:crypto');
const { spawnSync } = require('node:child_process');
const root = path.resolve(__dirname, '..');

function checkedFile(name, digest) {
    const file = path.join(root, name);
    const content = fs.readFileSync(file);
    if (createHash('sha256').update(content).digest('hex') !== digest) {
        throw new Error('Skill release mismatch in ' + name);
    }
    return content;
}

module.exports = function registerSkills(program, audit) {
    const skills = program.command('skills').description('Manage offline LLMSecurity skills');
    function invoke(command, name, options = {}) {
        const pin = JSON.parse(fs.readFileSync(path.join(root, 'skills.lock.json')));
        checkedFile('install.py', pin.installer_sha256);
        const registry = JSON.parse(checkedFile('registry.json', pin.registry_sha256));
        const args = [command];
        let directory = options.dir;
        if (command === 'install' && name && !directory && !options.all &&
            !Object.prototype.hasOwnProperty.call(registry.skills, name)) {
            // Preserve the v1.2 positional destination form.
            directory = name;
            name = 'llmsecurity';
        }
        if (name && options.all) throw new Error('Choose a skill name or --all');
        if (['install', 'update'].includes(command) && !directory) {
            throw new Error('Choose a skills directory with --dir');
        }
        if (options.all) args.push('--all');
        if (directory) args.push('--dir', path.resolve(directory));
        if (name) args.push('--', name);
        const result = spawnSync('python3', ['-I', '-B', path.join(root, 'install.py'), ...args], {stdio: 'inherit'});
        if (result.error) throw new Error('Install Python 3.11+ on PATH for skills management');
        process.exitCode = result.status ?? 2;
    }
    skills.command('list').description('List bundled skills').action(() => invoke('list'));
    skills.command('search <term>').description('Search skill names and descriptions')
        .action(term => invoke('search', term));
    for (const [command, description] of [
        ['install', 'Install a skill or collection. Legacy install <directory> copies llmsecurity'],
        ['update', 'Update unchanged managed copies to the bundled release'],
        ['verify', 'Check bundle integrity or verify installed files against the bundled release'],
    ]) {
        skills.command(command + ' [name]').description(description)
            .option('--all', 'Select all bundled skills')
            .option('--dir <directory>', 'Destination skills directory')
            .action((name, opts) => invoke(command, name, opts));
    }
    skills.command('audit <path>').description('Review local skill content and package manifests')
        .option('-f, --format <format>', 'Output format', 'console')
        .action(audit);
};
