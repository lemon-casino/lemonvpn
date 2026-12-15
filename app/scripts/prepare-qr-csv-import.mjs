// QR code paste/image scanning, Shadowrocket HTTP/HTTPS Base64 proxy links, and CSV/delimited proxy import.
import {spawnSync} from 'node:child_process';
import {existsSync, readFileSync} from 'node:fs';
import {dirname, join, resolve} from 'node:path';
import {fileURLToPath} from 'node:url';

const patch = resolve(dirname(fileURLToPath(import.meta.url)), '../../patches/doona-lemonvpn-qr-csv-import.patch');
const git = (directory, args) => spawnSync('git', ['apply', ...args, patch], {cwd: directory, encoding: 'utf8'});

export function qrCsvImportApplied(directory) {
  const qrPath = join(directory, 'src/features/nodes/qrDecode.ts');
  const importPath = join(directory, 'src/features/nodes/importLinks.ts');
  if (
    existsSync(qrPath) &&
    existsSync(importPath) &&
    readFileSync(importPath, 'utf8').includes('parseShadowrocketHttpProxy') &&
    readFileSync(importPath, 'utf8').includes('parseDelimitedProxyLine')
  ) {
    return true;
  }
  return git(directory, ['--reverse', '--check']).status === 0;
}

export function prepareQrCsvImport(directory) {
  if (qrCsvImportApplied(directory)) return;
  const check = git(directory, ['--check']);
  if (check.error || check.status !== 0) {
    throw new Error(`Cannot apply QR/CSV import frontend patch.\n${check.stderr ?? ''}`);
  }
  const applied = git(directory, ['--whitespace=nowarn']);
  if (applied.error || applied.status !== 0) {
    throw new Error('QR/CSV import frontend patch could not be applied');
  }
}
