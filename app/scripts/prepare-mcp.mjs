// MCP Server (AI Control) settings card, API route allowlist, and Settings navigation wiring.
import {spawnSync} from 'node:child_process';
import {existsSync, readFileSync, writeFileSync} from 'node:fs';
import {dirname, join, resolve} from 'node:path';
import {fileURLToPath} from 'node:url';

const patch = resolve(dirname(fileURLToPath(import.meta.url)), '../../patches/doona-lemonvpn-mcp.patch');
const git = (directory, args) => spawnSync('git', ['apply', ...args, patch], {cwd: directory, encoding: 'utf8'});

function ensureSettingsNav(directory) {
  const navPath = join(directory, 'src/features/settings/nav.ts');
  if (!existsSync(navPath)) {
    throw new Error(`Missing settings nav file: ${navPath}`);
  }
  let text = readFileSync(navPath, 'utf8');
  let changed = false;

  if (!text.includes("import {mcpAvailable} from './McpSettings';")) {
    const anchor = "import {tunAvailable} from './tun';";
    if (!text.includes(anchor)) {
      throw new Error('Cannot locate tunAvailable import in settings/nav.ts');
    }
    text = text.replace(anchor, `${anchor}\nimport {mcpAvailable} from './McpSettings';`);
    changed = true;
  }

  if (!/\|\s*'mcp'\s*\|/.test(text) && !/\|\s*'mcp'\s*;/.test(text)) {
    const typeRegex = /(export type SettingsCardId\s*=\s*[^;]+?)\s*\|\s*'about';/;
    if (!typeRegex.test(text)) {
      throw new Error('Cannot locate SettingsCardId union in settings/nav.ts');
    }
    text = text.replace(typeRegex, "$1 | 'mcp' | 'about';");
    changed = true;
  }

  if (!text.includes("{id: 'mcp', titleKey: 'mcp.title'")) {
    const geoCard = "  {id: 'geodata', titleKey: 'settings.geodata', aliases: ['geodata', 'geoip', 'geosite']},";
    if (!text.includes(geoCard)) {
      throw new Error('Cannot locate geodata entry in settingsCards');
    }
    text = text.replace(
      geoCard,
      `${geoCard}\n  {id: 'mcp', titleKey: 'mcp.title', aliases: ['mcp', 'ai', 'claude', 'cursor', 'codex', 'agent']},`
    );
    changed = true;
  }

  if (!text.includes('mcpAvailable(resources)')) {
    const tunGate = "(card.id !== 'tun' || tunAvailable(resources))";
    if (!text.includes(tunGate)) {
      throw new Error('Cannot locate tunAvailable gate in settingsCardList');
    }
    text = text.replace(tunGate, `${tunGate} &&\n      (card.id !== 'mcp' || mcpAvailable(resources))`);
    changed = true;
  }

  if (changed) {
    writeFileSync(navPath, text, 'utf8');
  }
}

export function mcpPatchApplied(directory) {
  const mcpPath = join(directory, 'src/features/settings/McpSettings.tsx');
  const clientPath = join(directory, 'src/api/client.ts');
  if (
    existsSync(mcpPath) &&
    existsSync(clientPath) &&
    readFileSync(clientPath, 'utf8').includes('mcp\\/(settings|token\\/rotate)')
  ) {
    return true;
  }
  return git(directory, ['--reverse', '--check']).status === 0;
}

export function prepareMcp(directory) {
  if (!mcpPatchApplied(directory)) {
    const check = git(directory, ['--check']);
    if (check.error || check.status !== 0) {
      throw new Error(`Cannot apply MCP settings frontend patch.\n${check.stderr ?? ''}`);
    }
    const applied = git(directory, ['--whitespace=nowarn']);
    if (applied.error || applied.status !== 0) {
      throw new Error('MCP settings frontend patch could not be applied');
    }
  }
  ensureSettingsNav(directory);
}
