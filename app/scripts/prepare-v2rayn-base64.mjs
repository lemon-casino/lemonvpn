// v2rayN / v2ray Base64 paste decoding, remark sanitization, and transport display labels.
import {spawnSync} from 'node:child_process';
import {existsSync, readFileSync} from 'node:fs';
import {dirname, join, resolve} from 'node:path';
import {fileURLToPath} from 'node:url';

const patch = resolve(dirname(fileURLToPath(import.meta.url)), '../../patches/doona-lemonvpn-v2rayn-base64.patch');
const git = (directory, args) => spawnSync('git', ['apply', ...args, patch], {cwd: directory, encoding: 'utf8'});

export function v2raynBase64Applied(directory) {
  const importLinksPath = join(directory, 'src/features/nodes/importLinks.ts');
  const groupIncludesPath = join(directory, 'src/features/policies/group/groupIncludes.ts');
  const dnsWorkspacePath = join(directory, 'src/features/shared/resources/DnsWorkspace.tsx');
  if (
    existsSync(importLinksPath) &&
    readFileSync(importLinksPath, 'utf8').includes('export function expandImportLinks') &&
    existsSync(groupIncludesPath) &&
    readFileSync(groupIncludesPath, 'utf8').includes('export function recogniseScopedRegionFilter') &&
    existsSync(dnsWorkspacePath) &&
    readFileSync(dnsWorkspacePath, 'utf8').includes('const presetPolicyConditions = new Set')
  ) {
    return true;
  }
  return git(directory, ['--reverse', '--check']).status === 0;
}

export function prepareV2raynBase64(directory) {
  if (v2raynBase64Applied(directory)) return;
  const check = git(directory, ['--check']);
  if (check.error || check.status !== 0) {
    throw new Error(`Cannot apply v2rayN Base64 frontend patch.\n${check.stderr ?? ''}`);
  }
  const applied = git(directory, ['--whitespace=nowarn']);
  if (applied.error || applied.status !== 0) {
    throw new Error('v2rayN Base64 frontend patch could not be applied');
  }
}
