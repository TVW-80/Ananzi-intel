import test from 'node:test';
import assert from 'node:assert/strict';
import {
  buildScannerIndex,
  scannerFor,
  splitScanners,
  gitSparseLists,
} from './scanner-lists.js';

const LISTS = [
  { name: 'Shodan scanning', list: ['66.240.192.0/18', '71.6.135.131/32'] },
  {
    name: 'Censys scanning',
    list: ['162.142.125.0/24', '2602:80d:1000::/38', 'junk', '1.0.0.0/2'],
  },
  { name: 'Nested', list: ['10.0.0.0/8', '10.1.2.3/32'] },
];

test('buildScannerIndex skips IPv6, junk and absurdly wide ranges', () => {
  const idx = buildScannerIndex(LISTS);
  assert.equal(idx.ranges.length, 5);
  assert.equal(idx.lists, 3);
});

test('scannerFor: CIDR, /32, nested and misses', () => {
  const idx = buildScannerIndex(LISTS);
  assert.equal(scannerFor(idx, '66.240.200.1'), 'Shodan scanning');
  assert.equal(scannerFor(idx, '71.6.135.131'), 'Shodan scanning');
  assert.equal(scannerFor(idx, '71.6.135.132'), null);
  assert.equal(scannerFor(idx, '162.142.125.255'), 'Censys scanning');
  assert.equal(scannerFor(idx, '10.200.0.1'), 'Nested');
  assert.ok(scannerFor(idx, '10.1.2.3'));
  assert.equal(scannerFor(idx, 'not-an-ip'), null);
  assert.equal(scannerFor(null, '1.1.1.1'), null);
});

test('splitScanners keeps scanners, tagged, out of the attacker set', () => {
  const idx = buildScannerIndex(LISTS);
  const { attackers, scanners } = splitScanners(
    [{ ip: '71.6.135.131' }, { ip: '8.8.8.8' }],
    idx,
  );
  assert.deepEqual(
    attackers.map((r) => r.ip),
    ['8.8.8.8'],
  );
  assert.equal(scanners[0].scanner, 'Shodan scanning');
  assert.equal(
    splitScanners([{ ip: '71.6.135.131' }], null).attackers.length,
    1,
    'no index → nothing excluded',
  );
});

test('gitSparseLists: clone + sparse set once, then fetch + reset; reads cidr lists only', async () => {
  const calls = [];
  const files = {
    '/c/lists/shodan-scanning/list.json': JSON.stringify({
      name: 'Shodan',
      type: 'cidr',
      list: ['1.2.3.0/24'],
    }),
    '/c/lists/bad/list.json': '{nope',
    '/c/lists/hostnames-scanning/list.json': JSON.stringify({
      name: 'x',
      type: 'hostname',
      list: ['a.b'],
    }),
  };
  let cloned = false;
  const fsImpl = {
    existsSync: (p) => (p === '/c/.git' ? cloned : p in files),
    readdirSync: () => [
      'shodan-scanning',
      'bad',
      'hostnames-scanning',
      'empty',
    ],
    readFileSync: (p) => files[p],
  };
  const load = gitSparseLists({
    dir: '/c',
    fsImpl,
    execFileImpl: (cmd, args, o, cb) => {
      calls.push(args.includes('-C') ? args[2] : args[0]);
      if (args[0] === 'clone') cloned = true;
      cb(null, '');
    },
  });
  const lists = await load();
  assert.deepEqual(lists, [{ name: 'Shodan', list: ['1.2.3.0/24'] }]);
  await load();
  assert.deepEqual(calls, ['clone', 'sparse-checkout', 'fetch', 'reset']);
});
