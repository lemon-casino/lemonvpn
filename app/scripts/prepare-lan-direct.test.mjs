import {test} from 'node:test';
import assert from 'node:assert/strict';
import {spawnSync} from 'node:child_process';
import {appendFileSync, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {dirname, join, resolve} from 'node:path';
import {fileURLToPath} from 'node:url';
import {lanDirectPatchApplied, prepareLanDirect} from './prepare-lan-direct.mjs';

const root = resolve(dirname(fileURLToPath(import.meta.url)), '../..');
const page = 'src/features/dns/Dns.tsx';
const panel = 'src/features/dns/LanDirect.tsx';
const testFile = 'src/features/dns/LanDirect.test.ts';

function checkout(t, legacy = false) {
  const directory = mkdtempSync(join(tmpdir(), 'lemonvpn-lan-direct-test-'));
  t.after(() => rmSync(directory, {recursive: true, force: true}));
  for (const dir of ['src/i18n/locales', 'src/features/dns', 'src/api']) mkdirSync(join(directory, dir), {recursive: true});
  for (const locale of ['en', 'zh-CN', 'zh-TW']) writeFileSync(join(directory, 'src/i18n/locales', locale + '.json'), '{}');
  writeFileSync(join(directory, 'src/api/client.ts'), 'dns\\/(trace|');
  writeFileSync(
    join(directory, 'src/features/dns/nav.ts'),
    "import {dnsSettingsAvailable} from '../../store/desktop';\n" +
      "type Tab = 'query' | 'policies';\n" +
      "...(offered(resources, 'dns_rules', {whileLoading: false}) ? [{id: 'policies' as const, titleKey: 'rr.policies' as const}] : []),"
  );
  writeFileSync(
    join(directory, page),
    "import {DnsListener} from './DnsListener';\n" +
      (legacy ? "import {LanDirect} from './LanDirect';\n" : '') +
      '  const vm = useDns(props);\n    policies: <DnsPolicies />,\n' +
      (legacy ? '    lanDirect: <LanDirect />,\n' : '')
  );
  return directory;
}

test('fresh install wires draft links once, including after a partial install', t => {
  const directory = checkout(t);
  prepareLanDirect(directory);
  assert.ok(lanDirectPatchApplied(directory));
  const file = join(directory, page);
  const wired = readFileSync(file, 'utf8');
  assert.match(wired, /lanDirectLink\(props\.query\)/);
  assert.match(wired, /query: lanLink\.query/);
  assert.match(wired, /<LanDirect link=\{lanLink\} go=\{props\.go\} \/>/);
  rmSync(join(directory, testFile));
  assert.ok(!lanDirectPatchApplied(directory));
  prepareLanDirect(directory);
  assert.ok(lanDirectPatchApplied(directory));
  prepareLanDirect(directory);
  assert.equal(readFileSync(file, 'utf8'), wired);
});

test('upgrade the generated blank form in an existing checkout', t => {
  const previous = spawnSync('git', ['show', '6925080:patches/doona-lemonvpn-lan-direct.patch'], {cwd: root});
  if (previous.status !== 0) return t.skip('Previous patch unavailable in shallow checkout');
  const directory = checkout(t, true);
  const apply = spawnSync('git', ['apply', '--whitespace=nowarn', '-'], {cwd: directory, input: previous.stdout});
  assert.equal(apply.status, 0, apply.stderr?.toString());
  assert.ok(!lanDirectPatchApplied(directory));
  prepareLanDirect(directory);
  assert.ok(lanDirectPatchApplied(directory));
  assert.match(readFileSync(join(directory, panel), 'utf8'), /draft\.probe_port = port/);
  const wired = readFileSync(join(directory, page), 'utf8');
  assert.equal(wired.match(/lanDirect: <LanDirect/g)?.length, 1);
  assert.equal(wired.match(/from '\.\/LanDirect'/g)?.length, 1);
  assert.doesNotMatch(wired, /<LanDirect \/>/);
});

test('a locally edited panel is left intact and no files are partially replaced', t => {
  const directory = checkout(t);
  prepareLanDirect(directory);
  appendFileSync(join(directory, panel), '// local changes\n');
  rmSync(join(directory, testFile));
  assert.throws(() => prepareLanDirect(directory), /local changes/);
  assert.ok(readFileSync(join(directory, panel), 'utf8').endsWith('// local changes\n'));
  assert.ok(!existsSync(join(directory, testFile)));
});
