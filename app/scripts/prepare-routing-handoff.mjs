// Subscription/node removal replacement guidance and zero-node routing split handoff.
import {spawnSync} from 'node:child_process';
import {existsSync} from 'node:fs';
import {dirname, join, resolve} from 'node:path';
import {fileURLToPath} from 'node:url';
import {v2raynBase64Applied} from './prepare-v2rayn-base64.mjs';

const patch = resolve(dirname(fileURLToPath(import.meta.url)), '../../patches/doona-lemonvpn-routing-handoff.patch');
const git = (directory, args) => spawnSync('git', ['apply', ...args, patch], {cwd: directory, encoding: 'utf8'});

export function routingHandoffApplied(directory) {
  if (
    v2raynBase64Applied(directory) ||
    (existsSync(join(directory, 'src/features/shared/routingHandoff.ts')) &&
      existsSync(join(directory, 'src/features/shared/RoutingHandoffDialog.tsx')) &&
      existsSync(join(directory, 'src/features/nodes/SourceRemoveDialog.tsx')))
  ) {
    return true;
  }
  return git(directory, ['--reverse', '--check']).status === 0;
}

export function prepareRoutingHandoff(directory) {
  if (routingHandoffApplied(directory)) return;
  const check = git(directory, ['--check']);
  if (check.error || check.status !== 0) {
    throw new Error(`Cannot apply routing handoff frontend patch.\n${check.stderr ?? ''}`);
  }
  const applied = git(directory, ['--whitespace=nowarn']);
  if (applied.error || applied.status !== 0) {
    throw new Error('Routing handoff frontend patch could not be applied');
  }
}
