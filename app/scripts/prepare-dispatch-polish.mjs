// Rule Dispatch UX polish: one-click overseas direct->group reassignment, batch reassign when ruleGroups is empty, and unconfigured DNS state.
import {spawnSync} from 'node:child_process';
import {existsSync, readFileSync} from 'node:fs';
import {dirname, join, resolve} from 'node:path';
import {fileURLToPath} from 'node:url';

const patch = resolve(dirname(fileURLToPath(import.meta.url)), '../../patches/doona-lemonvpn-dispatch-polish.patch');
const git = (directory, args) => spawnSync('git', ['apply', ...args, patch], {cwd: directory, encoding: 'utf8'});

export function dispatchPolishApplied(directory) {
  const dispatchPath = join(directory, 'src/features/rules/RuleDispatch.tsx');
  if (
    existsSync(dispatchPath) &&
    readFileSync(dispatchPath, 'utf8').includes('__recommended_direct__') &&
    readFileSync(dispatchPath, 'utf8').includes('hasRemoteResolvers')
  ) {
    return true;
  }
  return git(directory, ['--reverse', '--check']).status === 0;
}

export function prepareDispatchPolish(directory) {
  if (dispatchPolishApplied(directory)) return;
  const check = git(directory, ['--check']);
  if (check.error || check.status !== 0) {
    throw new Error(`Cannot apply Rule Dispatch polish frontend patch.\n${check.stderr ?? ''}`);
  }
  const applied = git(directory, ['--whitespace=nowarn']);
  if (applied.error || applied.status !== 0) {
    throw new Error('Rule Dispatch polish frontend patch could not be applied');
  }
}
