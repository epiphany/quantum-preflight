// The pre-deployment gate: decides whether a release should be stopped, and installs the git hook.
import { execFileSync } from 'node:child_process';
import { chmodSync, mkdirSync, writeFileSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { counts } from '../docs/report.js';

export const LEVELS = ['secrets', 'broken', 'warning', 'quantum'];

// Each level also includes the ones before it.
const RANK = { private: 0, broken: 1, warning: 2, vulnerable: 3 };

export function blockers(findings, level = 'broken') {
  const limit = LEVELS.indexOf(level);
  if (limit < 0) throw new Error(`--fail-on must be one of: ${LEVELS.join(', ')}`);
  return findings.filter((f) => counts(f) && (f.secret ? 0 : RANK[f.status]) <= limit);
}

// A grade is enough when it is the one asked for or better. No grade means nothing was recognised, which is not a problem.
export function gradeProblem(grade, least) {
  if (!/^[A-D]$/.test(least)) throw new Error('--min-grade must be A, B, C or D');
  return grade && grade > least ? [{ status: 'broken', confidence: 'high', area: 'grade', file: 'This project', title: `Grade ${grade}, and ${least} is needed`, detail: 'The grade follows the most serious confirmed finding.', fix: 'See every finding with: quantum-preflight repo .' }] : [];
}

export const RUN = 'npx --yes github:epiphany/quantum-preflight#v0.10.0';

export function installHook(cwd = '.') {
  const hooks = resolve(cwd, execFileSync('git', ['rev-parse', '--git-path', 'hooks'], { cwd, encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'] }).trim());
  mkdirSync(hooks, { recursive: true });
  const path = join(hooks, 'pre-push');
  try {
    // "wx" never overwrites a hook that is already there.
    writeFileSync(path, `#!/bin/sh\n# Stops a push when Quantum Preflight finds a serious problem.\ncd "$(git rev-parse --show-toplevel)" && exec ${RUN} check .\n`, { flag: 'wx' });
  } catch (error) {
    if (error.code === 'EEXIST') throw new Error(`a pre-push hook already exists. Add this line to ${path}:  ${RUN} check . || exit 1`);
    throw error;
  }
  chmodSync(path, 0o755);
  return path;
}
