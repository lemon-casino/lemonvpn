import {spawnSync} from 'node:child_process';
import {fileURLToPath} from 'node:url';

const patch = fileURLToPath(new URL('../../patches/doona-lemonvpn-group-exclusions.patch', import.meta.url));
const apply = (directory, ...args) =>
  spawnSync('git', ['apply', '--ignore-space-change', ...args, patch], {cwd: directory, encoding: 'utf8'});

export function prepareGroupExclusions(directory) {
  if (apply(directory, '--reverse', '--check').status === 0) return;
  const result = apply(directory, '--whitespace=nowarn');
  if (result.status !== 0) throw new Error(`Cannot apply group exclusions.\n${result.stderr ?? result.error ?? ''}`);
}
