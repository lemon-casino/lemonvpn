// Outbound strategy group create/edit dialog layout redesign, mutual-exclusion scope logic, and plain-language labels.
import {spawnSync} from 'node:child_process';
import {existsSync, readFileSync} from 'node:fs';
import {dirname, join, resolve} from 'node:path';
import {fileURLToPath} from 'node:url';

const patch = resolve(dirname(fileURLToPath(import.meta.url)), '../../patches/doona-lemonvpn-group-editor.patch');
const git = (directory, args) => spawnSync('git', ['apply', ...args, patch], {cwd: directory, encoding: 'utf8'});

export function groupEditorApplied(directory) {
  const groupIncludesPath = join(directory, 'src/features/policies/group/groupIncludes.ts');
  const includesEditorPath = join(directory, 'src/features/policies/group/IncludesEditor.tsx');
  const policiesPath = join(directory, 'src/features/policies/Policies.tsx');
  const dispatchPath = join(directory, 'src/features/rules/RuleDispatch.tsx');
  const shellCssPath = join(directory, 'src/ui/styles/shell-search.css');
  if (
    existsSync(groupIncludesPath) &&
    readFileSync(groupIncludesPath, 'utf8').includes('export function switchToEveryNode') &&
    existsSync(includesEditorPath) &&
    readFileSync(includesEditorPath, 'utf8').includes('rp-group-preview') &&
    existsSync(policiesPath) &&
    readFileSync(policiesPath, 'utf8').includes('rp-active-outbound-bar') &&
    readFileSync(policiesPath, 'utf8').includes('rp-chain-summary-box') &&
    existsSync(dispatchPath) &&
    existsSync(shellCssPath) &&
    !readFileSync(shellCssPath, 'utf8').includes('max-width: 1120px')
  ) {
    return true;
  }
  return git(directory, ['--reverse', '--check']).status === 0;
}

export function prepareGroupEditor(directory) {
  if (groupEditorApplied(directory)) return;
  const check = git(directory, ['--check']);
  if (check.error || check.status !== 0) {
    throw new Error(`Cannot apply group editor frontend patch.\n${check.stderr ?? ''}`);
  }
  const applied = git(directory, ['--whitespace=nowarn']);
  if (applied.error || applied.status !== 0) {
    throw new Error('group editor frontend patch could not be applied');
  }
}
