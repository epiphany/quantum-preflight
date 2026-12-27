// Puts the check in front of a project's deployment, in the files the project already uses.
// What cannot be changed safely is not touched: it comes back as an instruction with the exact lines to add.
import { execFileSync } from 'node:child_process';
import { existsSync, mkdirSync, readFileSync, readdirSync, writeFileSync } from 'node:fs';
import { dirname, join } from 'node:path';

const REPO = 'epiphany/quantum-preflight';
const MARK = '# Written by quantum-preflight setup. Run it again to update this file.';
const WORKFLOW = '.github/workflows/quantum-preflight.yml';
const GITLAB = '.gitlab/quantum-preflight.yml';
const DEPLOYS = /\bdeploy|\bwrangler\b|\bvercel\b|\bnetlify\b|\bflyctl\b|\bfirebase\b|\bheroku\b|\bkubectl\b|\bhelm\b|gh-pages|\baws s3\b|build-push-action|docker push|(?:npm|pnpm|yarn|cargo|poetry) publish|\btwine\b|gh release create|\bterraform apply\b/i;
const PINS = /(quantum-preflight\/archive\/refs\/tags\/v|quantum-preflight#v)\d+\.\d+\.\d+/g;

// A plain download, so it also works where git is not installed.
export const command = (version, options = '') => `npx --yes https://github.com/${REPO}/archive/refs/tags/v${version}.tar.gz check .${options}`;

// Actions are pinned to a commit, which nobody can move. Offline, the version tag has to do.
function commitOf(version) {
  try {
    const out = execFileSync('git', ['ls-remote', `https://github.com/${REPO}`, `refs/tags/v${version}`], { encoding: 'utf8', timeout: 10_000, stdio: ['ignore', 'pipe', 'ignore'], env: { ...process.env, GIT_TERMINAL_PROMPT: '0' } });
    return /^[0-9a-f]{40}/.exec(out)?.[0] ?? null;
  } catch { return null; }
}

// Makes every job of a workflow wait for the check. Null when the file is laid out in a way this cannot follow.
export function gateWorkflow(text) {
  const eol = text.includes('\r\n') ? '\r\n' : '\n';
  const lines = text.split(/\r?\n/);
  const start = lines.findIndex((l) => /^jobs:\s*(?:#.*)?$/.test(l));
  if (start < 0) return null;
  const blank = (l) => /^\s*(?:#.*)?$/.test(l);
  const width = (l) => /^ */.exec(l)[0].length;
  let end = lines.findIndex((l, i) => i > start && !blank(l) && width(l) === 0);
  if (end < 0) end = lines.length;
  const first = lines.slice(start + 1, end).find((l) => !blank(l));
  if (!first || lines.slice(start + 1, end).some((l) => /^ *\t/.test(l))) return null;
  const indent = width(first);
  const heads = [];
  for (let i = start + 1; i < end; i++) {
    if (blank(lines[i]) || width(lines[i]) > indent) continue;
    if (width(lines[i]) < indent || !/^ *["']?[\w-]+["']?:\s*(?:#.*)?$/.test(lines[i])) return null;
    heads.push(i);
  }
  const out = [...lines];
  for (const [n, head] of [...heads.entries()].reverse()) {
    if (/^ *["']?preflight["']?:/.test(lines[head])) return null;
    const body = lines.slice(head + 1, heads[n + 1] ?? end);
    const inner = width(body.find((l) => !blank(l)) ?? '');
    if (inner <= indent) return null;
    // A job that already waits for another is held back by that one.
    if (!body.some((l) => width(l) === inner && /^ *["']?needs["']?:/.test(l))) out.splice(head + 1, 0, `${' '.repeat(inner)}needs: preflight`);
  }
  const pad = ' '.repeat(indent);
  out.splice(start + 1, 0, `${pad}preflight:`, `${pad}  permissions:`, `${pad}    contents: read`, `${pad}  uses: ./${WORKFLOW}`);
  return out.join(eol);
}

// Changes one script and adds another, leaving the rest of package.json as it is written.
export function gateScripts(text, name, run) {
  const wanted = JSON.parse(text);
  const old = wanted.scripts[name];
  const gated = `npm run preflight && ${old}`;
  wanted.scripts[name] = gated;
  wanted.scripts.preflight = run;
  const block = /"scripts"\s*:\s*\{(\s*)/.exec(text);
  if (block) {
    const at = block.index + block[0].length;
    const rest = text.slice(at).replace(new RegExp(`("${name}"\\s*:\\s*)"(?:[^"\\\\]|\\\\.)*"`), (all, key) => `${key}${JSON.stringify(gated)}`);
    const edited = `${text.slice(0, at)}"preflight": ${JSON.stringify(run)},${block[1] || ' '}${rest}`;
    try {
      const sorted = (json) => JSON.stringify({ ...json, scripts: Object.entries(json.scripts).sort() });
      if (sorted(JSON.parse(edited)) === sorted(wanted)) return edited;
    } catch { /* Written in an unusual way: fall through. */ }
  }
  return `${JSON.stringify(wanted, null, /^[ \t]+(?=")/m.exec(text)?.[0] ?? 2)}\n`;
}

const YAML_STEP = (run) => `- run: ${run}`;
// Systems whose settings are better changed by hand. Each has the lines to add and where they go.
const BY_HAND = [
  { files: ['.circleci/config.yml'], name: 'CircleCI', where: 'under "jobs:", then list it in your workflow and give the deploy job "requires: [preflight]"', lines: (run) => ['preflight:', '  docker: [{ image: cimg/node:22.12 }]', '  steps:', '    - checkout', `    ${YAML_STEP(run)}`] },
  { files: ['azure-pipelines.yml'], name: 'Azure Pipelines', where: 'before the step that deploys', lines: (run) => ['- task: NodeTool@0', "  inputs: { versionSpec: '22.x' }", `- script: ${run}`] },
  { files: ['bitbucket-pipelines.yml'], name: 'Bitbucket Pipelines', where: 'as the first step', lines: (run) => ['- step:', '    name: Quantum Preflight', '    image: node:22', '    script:', `      - ${run}`] },
  { files: ['Jenkinsfile'], name: 'Jenkins', where: 'before your deploy stage. The agent needs Node 22 or newer', lines: (run) => [`stage('Quantum Preflight') { steps { sh '${run}' } }`] },
  { files: ['Dockerfile'], name: 'Docker', where: 'after the code is copied in, in a build stage that has Node 22 or newer', lines: (run) => [`RUN ${run}`] },
  { files: ['.pre-commit-config.yaml'], name: 'pre-commit', where: 'under "repos:"', lines: (run, version) => [`- repo: https://github.com/${REPO}`, `  rev: v${version}`, '  hooks:', '    - id: quantum-preflight'] },
];

export function setup(folder, { version, options = {}, write = true, resolveCommit = commitOf } = {}) {
  const path = (name) => join(folder, name);
  const read = (name) => (existsSync(path(name)) ? readFileSync(path(name), 'utf8') : null);
  const flags = Object.entries(options).filter(([, v]) => v !== undefined && v !== false).map(([k, v]) => ` --${k}${v === true ? '' : ` ${v}`}`).join('');
  const run = command(version, flags);
  const done = [];
  const todo = [];
  const notes = [];
  const files = [];
  const save = (name, text, what) => {
    if (read(name) === text) return void done.push(`${name}: already set up`);
    if (write) { mkdirSync(dirname(path(name)), { recursive: true }); writeFileSync(path(name), text); }
    files.push(name);
    done.push(`${name}: ${what}`);
  };
  const updated = (text) => text.replace(PINS, (all, before) => `${before}${version}`);

  // ---------- build and deploy scripts: npm, pnpm, Yarn, Bun, and hosts that build from them ----------
  const manifest = read('package.json');
  if (manifest) {
    let scripts = null;
    try { scripts = JSON.parse(manifest).scripts ?? {}; } catch { throw new Error('package.json is not valid JSON, so nothing was changed'); }
    const target = ['deploy', 'build'].find((name) => typeof scripts[name] === 'string');
    if (Object.values(scripts).some((s) => String(s).includes('quantum-preflight'))) save('package.json', updated(manifest), `now uses version ${version}`);
    else if (scripts.preflight !== undefined) todo.push({ name: 'package.json', where: 'a script called "preflight" already exists. Put this in front of your deploy or build command', lines: [`${run} && `] });
    else if (target) save('package.json', gateScripts(manifest, target, run), `"${target}" now runs the check first`);
    else todo.push({ name: 'package.json', where: 'there is no "deploy" or "build" script. Put this in front of the command that deploys', lines: [`${run} && `] });
    if (target === 'build' || (target && scripts.build)) notes.push(`Vercel, Netlify and similar hosts are covered when they run "npm run ${target}".${target === 'deploy' ? ' If yours runs "npm run build", make its build command: npm run preflight && npm run build' : ''}`);
  }

  // ---------- GitHub Actions ----------
  const folderOf = '.github/workflows';
  const workflows = existsSync(path(folderOf)) ? readdirSync(path(folderOf)).filter((f) => /\.ya?ml$/.test(f)).map((f) => `${folderOf}/${f}`) : [];
  const config = read('.git/config') ?? '';
  if (workflows.length || existsSync(path('.github')) || /github\.com/.test(config)) {
    const mine = read(WORKFLOW);
    if (mine !== null && !mine.startsWith(MARK)) notes.push(`${WORKFLOW} was not written by this command, so it was left alone.`);
    else {
      const commit = resolveCommit(version);
      const inputs = { 'fail-on': options['fail-on'] ?? 'broken', ...(options['min-grade'] ? { 'min-grade': options['min-grade'] } : {}), ...(options.advisories ? { advisories: "'true'" } : {}) };
      save(WORKFLOW, [MARK, 'name: Quantum Preflight', 'on:', '  pull_request:', '  push:', '    branches: [main, master]', '  workflow_call:', 'permissions:', '  contents: read', 'jobs:', '  preflight:', '    runs-on: ubuntu-latest', '    steps:',
        '      - uses: actions/checkout@v4', '        with:', '          persist-credentials: false', `      - uses: ${REPO}@${commit ? `${commit} # v${version}` : `v${version}`}`, '        with:', ...Object.entries(inputs).map(([k, v]) => `          ${k}: ${v}`), ''].join('\n'), 'checks every pull request, and every push to the main branch');
      if (!commit) notes.push('GitHub could not be reached, so the action is pinned to a version tag. Run this again online to pin it to a commit.');
      for (const name of workflows.filter((f) => f !== WORKFLOW)) {
        const text = read(name);
        if (/quantum-preflight/.test(text)) { done.push(`${name}: already set up`); continue; }
        if (!DEPLOYS.test(`${name}\n${text.replace(/^\s*#.*$/gm, '')}`)) continue;
        const gated = gateWorkflow(text);
        if (gated) save(name, gated, 'nothing in it starts until the check passes');
        else todo.push({ name, where: 'add this job, and "needs: preflight" to the job that deploys', lines: ['preflight:', '  permissions:', '    contents: read', `  uses: ./${WORKFLOW}`] });
        if (gated && /\balways\(\)|!\s*cancelled\(\)/.test(text)) notes.push(`${name} has a job that runs even after a failure (always). Check that it does not deploy.`);
      }
    }
  }

  // ---------- GitLab ----------
  const gitlab = read('.gitlab-ci.yml');
  if (gitlab !== null) {
    if (/quantum-preflight/.test(gitlab) && read(GITLAB) === null) save('.gitlab-ci.yml', updated(gitlab), `now uses version ${version}`);
    else {
      save(GITLAB, [MARK, 'quantum-preflight:', '  stage: .pre', '  image: node:22', '  needs: []', '  script:', `    - ${run}`, ''].join('\n'), 'runs before every other stage');
      if (gitlab.includes(GITLAB)) done.push('.gitlab-ci.yml: already set up');
      else if (/^include\s*:/m.test(gitlab)) todo.push({ name: '.gitlab-ci.yml', where: 'add this line to your "include:" list', lines: [`- local: ${GITLAB}`] });
      else save('.gitlab-ci.yml', `include:\n  - local: ${GITLAB}\n\n${gitlab}`, 'includes the check');
      if (/^\s+needs\s*:/m.test(gitlab)) notes.push('In .gitlab-ci.yml, jobs with "needs:" do not wait for earlier stages. Add "quantum-preflight" to the needs of the job that deploys.');
    }
  }

  for (const system of BY_HAND) {
    const name = system.files.find((f) => existsSync(path(f)));
    if (!name) continue;
    if (/quantum-preflight/.test(read(name))) done.push(`${name}: already set up`);
    else todo.push({ name: `${name} (${system.name})`, where: system.where, lines: system.lines(run, version) });
  }
  if (['wrangler.toml', 'wrangler.json', 'wrangler.jsonc'].some((f) => existsSync(path(f)))) notes.push(`If Cloudflare builds this project from Git, also set its build command to: ${manifest ? 'npm run preflight' : run}`);
  if (!done.length && !todo.length) todo.push({ name: 'your deployment', where: 'no known pipeline was found here. Put this in front of the command that deploys', lines: [`${run} && your-deploy-command`] });
  return { done, todo, notes, files, run };
}
