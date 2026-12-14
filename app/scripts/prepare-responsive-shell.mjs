// Keep desktop sidebar layout down to 768px so 1080p/DPI-scaled desktop viewports match desktop instead of collapsing to mobile tabs.
import {spawnSync} from 'node:child_process';
import {existsSync, readFileSync} from 'node:fs';
import {dirname, join, resolve} from 'node:path';
import {fileURLToPath} from 'node:url';

const patch = resolve(dirname(fileURLToPath(import.meta.url)), '../../patches/doona-lemonvpn-responsive-shell.patch');
const git = (directory, args) => spawnSync('git', ['apply', ...args, patch], {cwd: directory, encoding: 'utf8'});

export function responsiveShellApplied(directory) {
  const hooksPath = join(directory, 'src/ui/hooks.ts');
  const desktopSidebarPath = join(directory, 'src/ui/styles/desktop-sidebar.css');
  const viteConfigPath = join(directory, 'vite.config.ts');
  if (
    existsSync(hooksPath) &&
    readFileSync(hooksPath, 'utf8').includes('export const sidebarQuery = `(min-width: ${breakpoints.md}px)`;') &&
    existsSync(desktopSidebarPath) &&
    readFileSync(desktopSidebarPath, 'utf8').includes('--rp-sidebar-width: 224px;') &&
    existsSync(viteConfigPath) &&
    readFileSync(viteConfigPath, 'utf8').includes("cssTarget: ['chrome100', 'safari15', 'firefox100', 'edge100']")
  ) {
    return true;
  }
  return git(directory, ['--reverse', '--check']).status === 0;
}

export function prepareResponsiveShell(directory) {
  if (responsiveShellApplied(directory)) return;
  const check = git(directory, ['--check']);
  if (check.error || check.status !== 0) {
    throw new Error(`Cannot apply responsive shell frontend patch.\n${check.stderr ?? ''}`);
  }
  const applied = git(directory, ['--whitespace=nowarn']);
  if (applied.error || applied.status !== 0) {
    throw new Error('responsive shell frontend patch could not be applied');
  }
}
