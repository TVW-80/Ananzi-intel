/**
 * Known research / attack-surface scanners (Shodan, Censys, Shadowserver,
 * Rapid7, universities…) from the MISP warning lists. These hit honeypots all
 * day, often with real exploit checks, so counting them as "attackers" inflates
 * the numbers. ARSENAL counts them separately instead of dropping them.
 *
 * Pure index + lookup; gitSparseLists fetches only the *scanning* list files
 * from the public MISP/misp-warninglists repo (fixed git args, no shell).
 */
import { execFile } from 'node:child_process';
import fs from 'node:fs';
import nodePath from 'node:path';

const ipv4ToInt = (ip) => {
  const p = String(ip || '')
    .trim()
    .split('.');
  if (p.length !== 4) return null;
  let n = 0;
  for (const x of p) {
    if (!/^\d{1,3}$/.test(x) || Number(x) > 255) return null;
    n = n * 256 + Number(x);
  }
  return n;
};

/** [{ name, list: ['1.2.3.0/24', '5.6.7.8', …] }] → sorted, searchable IPv4 ranges. */
export function buildScannerIndex(lists) {
  const ranges = [];
  for (const l of Array.isArray(lists) ? lists : []) {
    const name = String(l?.name || '').trim();
    for (const raw of Array.isArray(l?.list) ? l.list : []) {
      const [ip, bitsRaw] = String(raw).trim().split('/');
      const base = ipv4ToInt(ip);
      if (base === null) continue; // IPv6 and junk are skipped
      const bits = bitsRaw === undefined ? 32 : Number(bitsRaw);
      if (!Number.isInteger(bits) || bits < 8 || bits > 32) continue; // refuse absurdly wide ranges
      const size = 2 ** (32 - bits);
      const start = base - (base % size);
      ranges.push([start, start + size - 1, name]);
    }
  }
  ranges.sort((a, b) => a[0] - b[0] || b[1] - a[1]);
  return { ranges, lists: new Set(ranges.map((r) => r[2])).size };
}

/** The scanner list an IPv4 address falls in, or null. */
export function scannerFor(index, ip) {
  const n = ipv4ToInt(ip);
  const r = index?.ranges;
  if (n === null || !r?.length) return null;
  let lo = 0;
  let hi = r.length - 1;
  let best = -1;
  while (lo <= hi) {
    const mid = (lo + hi) >> 1;
    if (r[mid][0] <= n) {
      best = mid;
      lo = mid + 1;
    } else hi = mid - 1;
  }
  // ranges can nest: walk back over starts ≤ n (bounded) to find one that covers n
  for (let i = best, k = 0; i >= 0 && k < 64; i -= 1, k += 1)
    if (r[i][1] >= n) return r[i][2];
  return null;
}

/** Split Mirage rows into likely attackers and known research scanners. */
export function splitScanners(rows, index) {
  const attackers = [];
  const scanners = [];
  for (const row of Array.isArray(rows) ? rows : []) {
    const name = index ? scannerFor(index, row?.ip) : null;
    if (name) scanners.push({ ...row, scanner: name });
    else attackers.push(row);
  }
  return { attackers, scanners };
}

function git(execFileImpl, args, timeout = 5 * 60_000) {
  return new Promise((resolve, reject) =>
    execFileImpl(
      'git',
      args,
      { timeout, maxBuffer: 16 * 1024 * 1024, windowsHide: true },
      (err, out) => (err ? reject(err) : resolve(String(out))),
    ),
  );
}

/** Loader: () => Promise<[{name, list}]> from a sparse, shallow clone. */
export function gitSparseLists({
  dir,
  url = 'https://github.com/MISP/misp-warninglists.git',
  execFileImpl = execFile,
  fsImpl = fs,
} = {}) {
  if (!dir) throw new Error('gitSparseLists: needs a dir');
  return async function loadLists() {
    if (!fsImpl.existsSync(nodePath.join(dir, '.git'))) {
      await git(
        execFileImpl,
        [
          'clone',
          '--quiet',
          '--depth',
          '1',
          '--filter=blob:none',
          '--sparse',
          url,
          dir,
        ],
        10 * 60_000,
      );
      await git(execFileImpl, [
        '-C',
        dir,
        'sparse-checkout',
        'set',
        '--no-cone',
        '/lists/*scanning*/list.json',
        '/lists/shadowserver/list.json',
      ]);
    } else {
      await git(execFileImpl, [
        '-C',
        dir,
        'fetch',
        '--quiet',
        '--depth',
        '1',
        'origin',
        'main',
      ]);
      await git(execFileImpl, [
        '-C',
        dir,
        'reset',
        '--quiet',
        '--hard',
        'FETCH_HEAD',
      ]);
    }
    const root = nodePath.join(dir, 'lists');
    const out = [];
    for (const name of fsImpl.readdirSync(root)) {
      const file = nodePath.join(root, name, 'list.json');
      if (!fsImpl.existsSync(file)) continue;
      try {
        const j = JSON.parse(fsImpl.readFileSync(file, 'utf8'));
        if (j?.type === 'cidr' && Array.isArray(j.list))
          out.push({ name: String(j.name || name), list: j.list });
      } catch {
        /* one bad list never sinks the rest */
      }
    }
    return out;
  };
}
