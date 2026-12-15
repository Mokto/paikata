import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { createRequire } from 'node:module';

const npm = createRequire('/usr/local/lib/node_modules/npm/package.json');
const Arborist = npm('@npmcli/arborist');
const semver = npm('semver');
const graphs = {
  vscode: '96fb871e81ca5d30c6fe5263a3be42056b0e8237f1e18f0d6e37b27aa718b878',
  octokit: '6d111fdc3be03c86fb4d3f5599c9a0ae8399f54433065c8c0ab680900459b8ea',
  'setup-node': '3ed4a2bdfae9510d0cfd78fb07cd22b58bc37ffb4725021f13e50334ed7304a2',
  mocha: '71ed72d624a3e8637945c14a0d22235482fe9ca1e1d9fb0dc02c0a7114abb632',
  rollup: '9751847b3c4be888a95d392d2079dd18295ccb59700015a44be3f89314e8be37',
  nyc: '2f015045b70e667ca63e7503f41af8f9d2134d8749472f9b947096ffee92f722',
  cache: '4c0a7d5c6d4626532d530df0f693f5479f9251a27ddc73de8f5edc132d4364aa',
  axios: 'b061792075419b802947523ccf1ec000c0b24c88ce2bcfcf102d9e518cc01f0b',
  marked: '2b6c7b7e854fb6fb0d45095ee61cbd3140bdcfea3f9226d334e4cb1cd48a83e6',
  jasmine: 'a1462d3d21764f9ae6c010af1f7cb841bd6248df5ddf8cca9e14c63651130be9',
};

async function reference(pair) {
  const tree = await new Arborist({ path: `/pairs/${pair}`, offline: true, ignoreScripts: true, audit: false }).loadVirtual();
  const nodes = [...tree.inventory.values()].filter(n => !n.isRoot).map(node => ({
    path: node.location, name: node.name, version: node.version, bundled: node.inBundle,
    alias: node.name !== node.packageName,
    edges: [...node.edgesIn].map(({ from, spec, valid, type }) => ({
      path: from.location, parent: from.isRoot ? null : `${from.name}@${from.version}`,
      alias: !from.isRoot && from.name !== from.packageName, spec, valid, type,
    })).sort(byPath),
  })).sort(byPath);
  const hash = createHash('sha256').update(JSON.stringify(nodes)).digest('hex');
  console.error(pair, nodes.length, hash);
  assert.equal(hash, graphs[pair]);
  return nodes;
}

function byPath(a, b) {
  return a.path < b.path ? -1 : a.path > b.path ? 1 : 0;
}

function verdict(nodes, { name, installed, upgrade }) {
  const matches = nodes.filter(n => n.name === name && n.version === installed);
  const direct = matches.some(n => n.edges.some(e => e.parent === null));
  if (direct && upgrade?.blocking_parents === undefined) return 'direct';
  const result = parentVerdict(matches, installed, upgrade);
  return direct ? `direct_${result}` : result;
}

function parentVerdict(matches, installed, upgrade) {
  const edges = matches.flatMap(n => n.edges).filter(e => e.parent !== null);
  if (!matches.length || matches.some(n => n.alias || !n.edges.length)) return 'unscorable';
  if (!upgrade) return 'withheld';
  if (edges.some(e => e.alias || !e.valid || !semver.satisfies(installed, e.spec))) return 'unscorable';
  assert(semver.valid(upgrade.version));
  const excluded = edges.filter(e => !semver.satisfies(upgrade.version, e.spec));
  const expected = [...new Set(excluded.map(e => e.parent))].sort();
  const actual = upgrade.blocking_parents;
  if (actual === undefined) return expected.length ? 'unknown_blocked' : 'unknown_accepted';
  assert(Array.isArray(actual));
  if (!actual.length && expected.length) return 'missed_blocker';
  if (actual.length && !expected.length) return 'false_blocker';
  if (JSON.stringify(actual) !== JSON.stringify(expected)) return 'wrong_parents';
  return expected.length ? 'blocked' : 'accepted';
}

function score(cases) {
  const counts = {};
  for (const row of cases) {
    const result = verdict(inputs[row.pair], row);
    const group = counts[row.pair] ??= {};
    group[result] = (group[result] ?? 0) + 1;
  }
  assert.deepEqual(Object.keys(counts).sort(), Object.keys(graphs).sort());
  return counts;
}

const inputs = {};
for (const pair of Object.keys(graphs)) inputs[pair] = await reference(pair);
const original = score(['parents.json', 'parents2.json', 'parents3.json', 'parents4.json', 'parents5.json'].flatMap(file =>
  JSON.parse(readFileSync(new URL(file, import.meta.url), 'utf8'))));
assert.deepEqual(original, {
  octokit: { unscorable: 2, unknown_accepted: 22, direct: 5, withheld: 13, unknown_blocked: 4 },
  vscode: { accepted: 9, withheld: 1 },
  'setup-node': { accepted: 11, unknown_accepted: 2, direct: 1, withheld: 8 },
  mocha: { unknown_accepted: 48, unknown_blocked: 10, direct: 8, withheld: 24 },
  rollup: { unknown_accepted: 30, unknown_blocked: 4, direct: 4, withheld: 15 },
  nyc: { accepted: 15, unknown_accepted: 3, direct: 2, withheld: 10 },
  cache: { unknown_accepted: 12, withheld: 4 },
  axios: { direct: 9, accepted: 40, withheld: 34, blocked: 10, unknown_accepted: 3, unknown_blocked: 1 },
  marked: { accepted: 10, unknown_accepted: 8, withheld: 5, direct: 2, unknown_blocked: 1 },
  jasmine: { accepted: 14, withheld: 3, direct: 1 },
});

const qs = { name: 'qs', installed: '6.11.0', upgrade: { version: '6.16.1' } };
for (const [parents, result] of [
  [[], 'missed_blocker'],
  [['express@4.19.2'], 'wrong_parents'],
  [['body-parser@1.20.2', 'express@4.19.2'], 'blocked'],
]) {
  qs.upgrade.blocking_parents = parents;
  assert.equal(verdict(inputs.octokit, qs), result);
}

if (process.argv[2] === '--score') {
  console.log(JSON.stringify(score(JSON.parse(readFileSync(0, 'utf8')))));
} else {
  assert.equal(process.argv.length, 2);
  console.log(JSON.stringify(original));
}
