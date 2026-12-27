// General and AI-era security checks for repository files. These are pattern checks, not a code audit.

export const IGNORE_MARK = 'quantum-preflight-ignore';

// Secrets are matched on the raw text: a key in a comment or a document is just as exposed.
// The matched value is never copied into a finding.
const SECRETS = [
  ['AWS access key', /\bAKIA[0-9A-Z]{16}\b/],
  ['GitHub token', /\b(?:gh[pousr]_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{60,})\b/],
  ['AI provider API key', /\bsk-(?:ant|proj|svcacct)-[A-Za-z0-9_-]{32,}/],
  ['Slack token', /\bxox[baprs]-\d{8,}-[A-Za-z0-9-]{10,}/],
  ['Google API key', /\bAIza[0-9A-Za-z_-]{35}\b/],
  ['Stripe live key', /\b[sr]k_live_[A-Za-z0-9]{20,}\b/],
  ['npm token', /\bnpm_[A-Za-z0-9]{36}\b/],
  ['Hugging Face token', /\bhf_[A-Za-z]{34}\b/],
  ['SendGrid API key', /\bSG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43}(?![A-Za-z0-9_-])/],
  // Local, placeholder and variable passwords are skipped.
  ['Database password', /\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|rediss?|amqps?):\/\/[^\s:/@"'`]{1,60}:(?!(?:password|passwd|pass|secret|example|changeme|postgres|root|test)@)[^\s:/@"'`$<{*%]{8,100}@(?!localhost|127\.|db[:/]|host\b|example\.)/i],
];

const JS = /\.(?:[cm]?js|jsx|tsx?)$/i;
const PY = /\.py$/i;
const SHELL = /\.(?:sh|bash|zsh|ya?ml)$|(?:^|\/)Dockerfile[^/]*$/i;
const WORKFLOW = /^\.github\/(?:workflows|actions)\/.*\.ya?ml$|(?:^|\/)action\.ya?ml$/i;

// [files, pattern, status, title, fix]
const RULES = [
  [null, /rejectUnauthorized\s*:\s*false|InsecureSkipVerify\s*:\s*true|NODE_TLS_REJECT_UNAUTHORIZED["']?\s*[=:]\s*["']?0/, 'broken', 'Certificate checking is switched off', 'Remove this. It lets anyone on the network impersonate the server.'],
  [PY, /\bverify\s*=\s*False\b|_create_unverified_context\(/, 'broken', 'Certificate checking is switched off', 'Remove this. It lets anyone on the network impersonate the server.'],
  [SHELL, /\bcurl\b[^|;&]{0,200}\s(?:-[a-zA-Z]*k[a-zA-Z]*|--insecure)(?:\s|$)|--no-check-certificate/, 'warning', 'Download without certificate checking', 'Drop the insecure flag.'],
  [JS, /(?<![.\w])eval\(|\bnew Function\(/, 'warning', 'Code is built and run from text', 'Avoid eval. Never give it outside input.'],
  [JS, /(?<![.\w])exec(?:Sync)?\(\s*`[^`]*\$\{/, 'warning', 'Shell command built from variables', 'Use execFile with a list of arguments.'],
  [PY, /(?<![.\w])(?:eval|exec)\(/, 'warning', 'Code is built and run from text', 'Avoid eval and exec. Never give them outside input.'],
  [PY, /\bshell\s*=\s*True\b|\bos\.system\(/, 'warning', 'Command runs through the shell', 'Pass a list of arguments without a shell.'],
  [PY, /\b(?:pickle|cPickle|dill|joblib)\.loads?\(|\byaml\.load\((?![^)]*SafeLoader)/, 'warning', 'Loading this data can run code', 'Use a data-only format or a safe loader.'],
  [PY, /\btorch\.load\((?![^)]*weights_only\s*=\s*True)/, 'warning', 'AI model file may run code when loaded', 'Pass weights_only=True, or use safetensors.'],
  [PY, /\btrust_remote_code\s*=\s*True\b/, 'warning', 'AI model is allowed to run its own code', 'Remove it, or pin a revision you have reviewed.'],
  [JS, /\b(?:token|secret|password|nonce|session_?id|api_?key)\w*\s*[=:][^;]{0,80}Math\.random\(/i, 'broken', 'Guessable random number used for a secret', 'Use crypto.randomBytes or crypto.getRandomValues.'],
  [WORKFLOW, /\bpull_request_target\b/, 'warning', 'Workflow runs with secrets on outside pull requests', 'Use pull_request, or never check out the pull request code.'],
  [WORKFLOW, /\$\{\{\s*github\.(?:head_ref|event\.(?:issue|pull_request|comment|review|discussion)[\w.]*\.(?:title|body|ref|label|head_ref))\s*\}\}/, 'broken', 'Outside text is pasted into a workflow', 'Pass it through an env variable, then quote the variable.'],
  [WORKFLOW, /\buses:\s*["']?(?!actions\/|github\/|\.\/|docker:)[\w.-]+\/[\w./-]+@(?![0-9a-f]{40}\b)/, 'warning', 'Third-party action is not pinned', 'Pin it to a full commit ID.'],
];

// Appended separately to keep the table above readable.
RULES.push(
  [JS, /\.(?:query|execute|raw)\(\s*`\s*(?:select|insert|update|delete)\b[^`]*\$\{/i, 'warning', 'Database query built from variables', 'Use placeholders and pass the values separately.'],
  [PY, /\.execute(?:many)?\(\s*(?:f["']{1,3}\s*(?:select|insert|update|delete)\b[^"']*\{|["']\s*(?:select|insert|update|delete)\b[^"']*["']\s*(?:%|\+|\.format\())/i, 'warning', 'Database query built from variables', 'Use placeholders and pass the values separately.'],
  [SHELL, /\b(?:curl|wget)\b[^|;&\n]{0,300}\|\s*(?:sudo\s+)?(?:ba|z)?sh\b/, 'warning', 'Downloaded script is run without checking it', 'Download it, verify a checksum, then run it.'],
  [WORKFLOW, /^\s*permissions:\s*write-all\b/, 'warning', 'Workflow can change anything in the repository', 'List only the permissions each job needs.'],
  [null, /(?:^|\s|["'])(?:--dangerously-[a-z-]+|--yolo)(?![\w-])/, 'warning', 'AI agent runs with its safety checks off', 'Remove the flag, or run the agent only in a throwaway sandbox.'],
);

// Old runtimes that do not offer post-quantum key exchange by default. [files, pattern, newest old version, name, target]
const UPGRADES = [
  [/(?:^|\/)go\.mod$/, /^go\s+1\.(\d+)/, 23, 'Go', 'Move to Go 1.24 or newer'],
  [/(?:^|\/)Dockerfile[^/]*$/, /^FROM\s+(?:\S+\/)?golang:1\.(\d+)/i, 23, 'Go', 'Move to Go 1.24 or newer'],
  [/(?:^|\/)Dockerfile[^/]*$/, /^FROM\s+(?:\S+\/)?node:(\d+)/i, 21, 'Node', 'Move to Node 22.20, 24.5 or newer'],
  [/(?:^|\/)\.nvmrc$/, /^v?(\d+)/, 21, 'Node', 'Move to Node 22.20, 24.5 or newer'],
  [/(?:^|\/)Dockerfile[^/]*$/, /^FROM\s+(?:\S+\/)?(?:openjdk|eclipse-temurin|amazoncorretto):(\d+)/i, 26, 'Java', 'Java 27 offers post-quantum TLS by default'],
];

const HIDDEN = /[\u202A-\u202E\u2066-\u2069]|\uDB40[\uDC00-\uDC7F]/;
const FLAG_EMOJI = /\u{1F3F4}[\u{E0020}-\u{E007F}]+/gu;
const INJECTION = /\b(?:ignore|disregard|forget)\s+(?:all\s+|any\s+|the\s+|your\s+)?(?:previous|prior|above|earlier)\s+(?:instructions|rules|prompts)\b/i;

// Very long lines are checked in overlapping pieces so no pattern can be made to stall.
export function pieces(line, size = 2000, overlap = 200) {
  if (line.length <= size) return [line];
  const out = [];
  for (let at = 0; at < line.length; at += size - overlap) out.push(line.slice(at, at + size));
  return out;
}

export function securityFindings(file, raw, code, { codeRules = true } = {}) {
  const hits = new Map();
  const add = (status, title, fix, line, extra = {}) => {
    const hit = hits.get(title) ?? { status, title, fix, confidence: 'high', area: 'security', lines: new Set(), ...extra };
    hit.lines.add(line);
    hits.set(title, hit);
  };
  const codeLines = code.split('\n');
  raw.split('\n').forEach((original, i) => {
    const n = i + 1;
    // Secrets and hidden characters cannot be silenced with a comment.
    for (const piece of pieces(original)) {
      for (const [name, pattern] of SECRETS) {
        const match = pattern.exec(piece);
        if (match && !/EXAMPLE|x{8}/i.test(match[0])) add('broken', `${name} stored in the repository`, 'Revoke it now, then remove it from the repository and its history.', n, { secret: true });
      }
      if (HIDDEN.test(piece.replace(FLAG_EMOJI, ''))) add('broken', 'Invisible characters that can disguise code or instructions', 'Delete them unless a language really needs them.', n, { area: 'ai' });
      if (INJECTION.test(piece) && !original.includes(IGNORE_MARK)) add('warning', 'Text that tries to instruct an AI assistant', 'Check why it is there before letting an AI tool read this repository.', n, { area: 'ai', confidence: 'low' });
    }
    if (!codeRules || original.includes(IGNORE_MARK)) return;
    for (const piece of pieces(codeLines[i] ?? '')) {
      for (const [files, pattern, status, title, fix] of RULES) {
        if (!((!files || files.test(file)) && pattern.test(piece))) continue;
        // Passing outside text through an env variable is the safe way to do it.
        if (title.startsWith('Outside text') && /^\s*(?!run:|script:)[\w-]+:\s*\$\{\{[^}]*\}\}\s*$/.test(piece)) continue;
        // A random value next to a timestamp is almost always a throwaway ID.
        const likelyId = title.startsWith('Guessable') && /Date\.now\(/.test(piece);
        add(status, title, fix, n, likelyId ? { confidence: 'low' } : {});
      }
      for (const [files, pattern, newestOld, name, target] of UPGRADES) {
        const match = files.test(file) && pattern.exec(piece);
        if (match && Number(match[1]) <= newestOld) add('info', `${name} version is too old for post-quantum defaults`, `${target}.`, n);
      }
    }
  });
  return [...hits.values()].map(({ lines, ...f }) => {
    const list = [...lines];
    return { ...f, lines: list, detail: `Line${list.length > 1 ? 's' : ''} ${list.slice(0, 10).join(', ')}${list.length > 10 ? ' and more' : ''}.` };
  });
}
