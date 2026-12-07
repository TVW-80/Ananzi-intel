/**
 * "When did this template land?" from a repository's own git history, in one
 * pass, instead of one GitHub API call per CVE.
 *
 * A blobless bare clone (commits and trees only, no file contents) of a public
 * repo is fetched once and updated incrementally. `git log --diff-filter=A
 * --no-renames` lists every file addition with its commit day; the earliest
 * addition of any file named for a CVE is that CVE's landing date. Using
 * --no-renames on purpose: a later folder reorganization shows up as a new
 * addition, so taking the EARLIEST date keeps the true first landing.
 *
 * parseAddLog is pure. gitRepoHistory runs git with fixed arguments (no shell,
 * no user input) and is injected into the service, so tests never touch git.
 */
import { execFile } from 'node:child_process';
import fs from 'node:fs';

const CVE_IN_PATH = /CVE-\d{4}-\d{4,7}(?!\d)/i;

/**
 * Parse `git log --format=@%cs --name-only` output into Map(CVE → 'YYYY-MM-DD'),
 * keeping the earliest day per CVE.
 */
export function parseAddLog(text) {
  const out = new Map();
  let day = '';
  for (const raw of String(text || '').split('\n')) {
    const line = raw.trim();
    if (!line) continue;
    if (line.startsWith('@')) {
      day = /^@\d{4}-\d{2}-\d{2}$/.test(line) ? line.slice(1) : '';
      continue;
    }
    if (!day || !line.toLowerCase().endsWith('.yaml')) continue;
    const m = line.match(CVE_IN_PATH);
    if (!m) continue;
    const cve = m[0].toUpperCase();
    const prev = out.get(cve);
    if (!prev || day < prev) out.set(cve, day);
  }
  return out;
}

function run(execFileImpl, args, timeout) {
  return new Promise((resolve, reject) => {
    execFileImpl(
      'git',
      args,
      { timeout, maxBuffer: 64 * 1024 * 1024, windowsHide: true },
      (err, stdout) => (err ? reject(err) : resolve(String(stdout))),
    );
  });
}

/**
 * Returns a loader: () => Promise<git log text>. Clones on first use, fetches
 * after that. Any git failure (git missing, offline) rejects, and the service
 * falls back to per-CVE GitHub lookups.
 */
export function gitRepoHistory({
  dir,
  url,
  branch = 'main',
  pathspec = '*CVE-*.yaml',
  execFileImpl = execFile,
  exists = (p) => fs.existsSync(p),
} = {}) {
  if (!dir || !/^https:\/\/github\.com\/[\w.-]+\/[\w.-]+\.git$/.test(url || ''))
    throw new Error(
      'gitRepoHistory: needs a dir and a https://github.com/…git URL',
    );
  return async function loadHistory() {
    if (!exists(dir)) {
      await run(
        execFileImpl,
        [
          'clone',
          '--quiet',
          '--bare',
          '--filter=blob:none',
          '--single-branch',
          '--branch',
          branch,
          url,
          dir,
        ],
        10 * 60_000,
      );
    } else {
      await run(
        execFileImpl,
        [
          '-C',
          dir,
          'fetch',
          '--quiet',
          '--filter=blob:none',
          'origin',
          `+${branch}:${branch}`,
        ],
        5 * 60_000,
      );
    }
    return run(
      execFileImpl,
      [
        '-C',
        dir,
        'log',
        branch,
        '--no-renames',
        '--diff-filter=A',
        '--name-only',
        '--format=@%cs',
        '--',
        pathspec,
      ],
      5 * 60_000,
    );
  };
}
