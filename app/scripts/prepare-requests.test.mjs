import {test} from 'node:test';
import assert from 'node:assert/strict';
import {spawnSync} from 'node:child_process';
import {appendFileSync, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {dirname, join, resolve} from 'node:path';
import {fileURLToPath} from 'node:url';
import {prepareRequests, prepareRequestSources, requestsPatchApplied} from './prepare-requests.mjs';

const root = resolve(dirname(fileURLToPath(import.meta.url)), '../..');
const page = 'src/features/requests/Requests.tsx';
const view = 'src/features/requests/mitmView.ts';

function checkout(t) {
  const directory = mkdtempSync(join(tmpdir(), 'lemonvpn-requests-test-'));
  t.after(() => rmSync(directory, {recursive: true, force: true}));
  return directory;
}

test('a fresh install contains inspection settings and is repeatable', t => {
  const directory = checkout(t);
  assert.equal(requestsPatchApplied(directory), false);
  prepareRequestSources(directory);
  assert.equal(requestsPatchApplied(directory), true);
  const source = readFileSync(join(directory, page), 'utf8');
  assert.match(source, /validMitmStatus/);
  assert.match(source, /diagnosticPreview/);
  assert.match(source, /quickRule\.open\(selectedRow\.seed\)/);
  assert.match(source, /quickRule\.open\(programSeed\(name\)\)/);
  assert.ok(existsSync(join(directory, 'src/features/requests/ProgramRulePicker.tsx')));
  prepareRequestSources(directory);
  assert.equal(readFileSync(join(directory, page), 'utf8'), source);
});

test('recover a partially applied workbench without overwriting local edits', t => {
  const directory = checkout(t);
  const file = join(directory, page);
  mkdirSync(dirname(file), {recursive: true});
  writeFileSync(file, '// local edit\n');
  assert.throws(() => prepareRequestSources(directory), /local changes/);
  assert.equal(readFileSync(file, 'utf8'), '// local edit\n');
  assert.equal(existsSync(join(directory, view)), false);
  rmSync(file);
  prepareRequestSources(directory);
  rmSync(join(directory, view));
  prepareRequestSources(directory);
  assert.equal(requestsPatchApplied(directory), true);
  appendFileSync(file, '// local edit\n');
  assert.equal(requestsPatchApplied(directory), false);
  assert.throws(() => prepareRequestSources(directory), /local changes/);
  assert.ok(readFileSync(file, 'utf8').endsWith('// local edit\n'));
});

test('upgrade the previous plain HTTP workbench in an existing checkout', t => {
  const previous = spawnSync('git', ['show', 'a2ede94:patches/doona-lemonvpn-requests.patch'], {cwd: root});
  if (previous.status !== 0) return t.skip('Previous patch unavailable in shallow checkout');
  const directory = checkout(t);
  const apply = spawnSync('git', ['apply', '--whitespace=nowarn', '-'], {cwd: directory, input: previous.stdout});
  assert.equal(apply.status, 0, apply.stderr?.toString());
  assert.equal(requestsPatchApplied(directory), false);
  prepareRequestSources(directory);
  assert.equal(requestsPatchApplied(directory), true);
  assert.match(readFileSync(join(directory, page), 'utf8'), /validMitmStatus/);
});

test('upgrade the HTTPS workbench to pass flow addresses to both shortcuts', t => {
  const previous = spawnSync('git', ['show', '6925080:patches/doona-lemonvpn-requests.patch'], {cwd: root});
  if (previous.status !== 0) return t.skip('Previous patch unavailable in shallow checkout');
  const directory = checkout(t);
  const apply = spawnSync('git', ['apply', '--whitespace=nowarn', '-'], {cwd: directory, input: previous.stdout});
  assert.equal(apply.status, 0, apply.stderr?.toString());
  assert.equal(requestsPatchApplied(directory), false);
  prepareRequestSources(directory);
  assert.equal(requestsPatchApplied(directory), true);
  const source = readFileSync(join(directory, page), 'utf8');
  assert.match(source, /href=\{destinations\.lanDirect\}/);
  assert.match(source, /href=\{destinations\.trace\}/);
});

test('a full prepare refreshes all locales and the certificate route without duplicate edits', t => {
  const directory = checkout(t);
  const locales = ['en', 'zh-CN', 'zh-TW'];
  for (const dir of ['src/i18n/locales', 'src/features/activity', 'src/api']) mkdirSync(join(directory, dir), {recursive: true});
  for (const lang of locales) writeFileSync(join(directory, 'src/i18n/locales', lang + '.json'), JSON.stringify({'custom.label': lang}));
  writeFileSync(join(directory, 'src/features/activity/ActivityHub.tsx'), '');
  const client = join(directory, 'src/api/client.ts');
  writeFileSync(client, 'rules|flows|dns\\/\n      return data(await runtimeClient[method](path, {body, signal})) as T;');
  prepareRequests(directory);
  prepareRequests(directory);
  const src = readFileSync(client, 'utf8');
  assert.equal(src.match(/parseAs: 'text'/g)?.length, 1);
  assert.equal(src.match(/\|mitm\(/g)?.length, 1);
  for (const lang of locales) {
    const data = JSON.parse(readFileSync(join(directory, 'src/i18n/locales', lang + '.json'), 'utf8'));
    assert.equal(data['custom.label'], lang);
    assert.ok(data['req.mitmLoadFailed']);
    assert.ok(data['req.programRule']);
    assert.ok(data['req.programScope']);
    assert.ok(data['req.httpDecodeFailed']);
    assert.ok(data['req.mitmResetConfirm']);
    assert.doesNotMatch(data['req.httpBodyTruncated'], /64 KB/);
  }
});
