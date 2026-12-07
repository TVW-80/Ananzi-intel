import test from 'node:test';
import assert from 'node:assert/strict';
import { parseAddLog, gitRepoHistory } from './repo-history.js';

const LOG = [
  '@2023-04-27',
  'http/cves/2021/CVE-2021-44228.yaml',
  'http/cves/2024/CVE-2024-34001.yaml',
  '',
  '@2021-12-12',
  'cves/2021/CVE-2021-44228.yaml',
  'README.md',
  '@2024-04-16',
  'http/cves/2024/cve-2024-3400.yaml',
  'http/cves/2024/CVE-2024-3400.json',
  '@garbage',
  'http/cves/2020/CVE-2020-0001.yaml',
].join('\n');

test('parseAddLog keeps the earliest landing per CVE', () => {
  const m = parseAddLog(LOG);
  assert.equal(
    m.get('CVE-2021-44228'),
    '2021-12-12',
    'a later reorganization does not move the date',
  );
  assert.equal(
    m.get('CVE-2024-3400'),
    '2024-04-16',
    'case-insensitive, .yaml only',
  );
  assert.equal(m.get('CVE-2024-34001'), '2023-04-27');
  assert.equal(
    m.has('CVE-2020-0001'),
    false,
    'a malformed date line drops its files',
  );
  assert.equal(parseAddLog('').size, 0);
  assert.equal(parseAddLog(null).size, 0);
});

function fakeExec(calls, { fail = null } = {}) {
  return (cmd, args, opts, cb) => {
    calls.push([cmd, ...args]);
    if (fail && args.includes(fail)) return cb(new Error(`git ${fail} failed`));
    cb(null, args.includes('log') ? LOG : '');
  };
}

test('gitRepoHistory clones once, then fetches; fixed args, no shell', async () => {
  const calls = [];
  let cloned = false;
  const load = gitRepoHistory({
    dir: '/cache/n.git',
    url: 'https://github.com/projectdiscovery/nuclei-templates.git',
    execFileImpl: (...a) => {
      if (a[1][0] === 'clone') cloned = true;
      return fakeExec(calls)(...a);
    },
    exists: () => cloned,
  });
  assert.equal(parseAddLog(await load()).get('CVE-2024-3400'), '2024-04-16');
  await load();
  assert.deepEqual(
    calls.map((c) => (c[1] === '-C' ? c[3] : c[1])),
    ['clone', 'log', 'fetch', 'log'],
  );
  assert.ok(calls[0].includes('--filter=blob:none'));
  assert.ok(calls.every((c) => c[0] === 'git'));
});

test('gitRepoHistory refuses odd URLs and surfaces git failures', async () => {
  assert.throws(() => gitRepoHistory({ dir: '/x', url: 'file:///etc' }));
  assert.throws(() =>
    gitRepoHistory({ dir: '/x', url: 'https://github.com/a/b.git; rm -rf /' }),
  );
  const load = gitRepoHistory({
    dir: '/x',
    url: 'https://github.com/a/b.git',
    execFileImpl: fakeExec([], { fail: 'clone' }),
    exists: () => false,
  });
  await assert.rejects(load(), /clone failed/);
});
