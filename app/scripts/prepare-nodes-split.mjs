// Subscriptions / Nodes page master-detail split layout, compact source rail, and stripped airport notices strip.
import {spawnSync} from 'node:child_process';
import {existsSync, readFileSync} from 'node:fs';
import {dirname, join, resolve} from 'node:path';
import {fileURLToPath} from 'node:url';

const patch = resolve(dirname(fileURLToPath(import.meta.url)), '../../patches/doona-lemonvpn-nodes-split.patch');
const git = (directory, args) => spawnSync('git', ['apply', ...args, patch], {cwd: directory, encoding: 'utf8'});

export function nodesSplitApplied(directory) {
  const cardsPath = join(directory, 'src/features/nodes/ProviderCards.tsx');
  if (
    existsSync(cardsPath) &&
    readFileSync(cardsPath, 'utf8').includes('rp-nodes-split') &&
    readFileSync(cardsPath, 'utf8').includes('rp-source-notices')
  ) {
    return true;
  }
  return git(directory, ['--reverse', '--check']).status === 0;
}

export function prepareNodesSplit(directory) {
  if (nodesSplitApplied(directory)) return;
  const check = git(directory, ['--check']);
  if (check.error || check.status !== 0) {
    throw new Error(`Cannot apply Nodes split layout frontend patch.\n${check.stderr ?? ''}`);
  }
  const applied = git(directory, ['--whitespace=nowarn']);
  if (applied.error || applied.status !== 0) {
    throw new Error('Nodes split layout frontend patch could not be applied');
  }
}
