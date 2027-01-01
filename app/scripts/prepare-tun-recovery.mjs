import {spawnSync} from 'node:child_process';
import {readFileSync} from 'node:fs';

const patch = readFileSync(new URL('../../patches/doona-lemonvpn-tun-recovery.patch', import.meta.url), 'utf8');
const upgradeAt = patch.indexOf('diff --git a/src/features/settings/TunSettings.test.tsx ');
const apply = (directory, input, ...args) => spawnSync('git', ['apply', ...args, '-'], {cwd: directory, input, encoding: 'utf8'});

function install(directory, input) {
  const result = apply(directory, input, '--whitespace=nowarn');
  if (result.status !== 0) throw new Error(`Cannot prepare TUN recovery controls.\n${result.stderr ?? result.error ?? ''}`);
}

export function tunRecoveryApplied(directory) {
  if (apply(directory, patch, '--reverse', '--check').status === 0) return true;
  // The earlier TUN patch already changed the proxy-port patch context. Upgrade it
  // in place before prepare.mjs considers replaying the older proxy-port layer.
  if (upgradeAt <= 0 || apply(directory, patch.slice(0, upgradeAt), '--reverse', '--check').status !== 0) return false;
  install(directory, patch.slice(upgradeAt));
  return true;
}

export function prepareTunRecovery(directory) {
  if (!tunRecoveryApplied(directory)) install(directory, patch);
}
