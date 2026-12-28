import {spawnSync} from 'node:child_process';
import {fileURLToPath} from 'node:url';

const patch = fileURLToPath(new URL('../../patches/doona-lemonvpn-desktop-proxy-port.patch', import.meta.url));

export function prepareDesktopProxyPort(directory) {
  const apply = (...args) => spawnSync('git', ['apply', ...args, patch], {cwd: directory, encoding: 'utf8'});
  if (apply('--reverse', '--check').status === 0) return;
  const result = apply('--whitespace=nowarn');
  if (result.status !== 0) throw new Error(`Cannot prepare desktop proxy port settings.\n${result.stderr ?? result.error ?? ''}`);
}
