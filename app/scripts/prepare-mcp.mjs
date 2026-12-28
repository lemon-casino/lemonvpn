// MCP Server (AI Control) settings card, API route allowlist, and Settings navigation wiring.
import {spawnSync} from 'node:child_process';
import {existsSync, readFileSync, writeFileSync} from 'node:fs';
import {dirname, join, resolve} from 'node:path';
import {fileURLToPath} from 'node:url';

const patch = resolve(dirname(fileURLToPath(import.meta.url)), '../../patches/doona-lemonvpn-mcp.patch');
const portPatch = resolve(dirname(patch), 'doona-lemonvpn-mcp-port.patch');
const git = (directory, args, file = patch) => spawnSync('git', ['apply', ...args, file], {cwd: directory, encoding: 'utf8'});

function ensureClientRoute(directory) {
  const clientPath = join(directory, 'src/api/client.ts');
  if (!existsSync(clientPath)) {
    throw new Error(`Missing API client file: ${clientPath}`);
  }
  const text = readFileSync(clientPath, 'utf8');
  if (text.includes('mcp\\/(settings|token\\/rotate)')) return;
  const target = 'rules\\/runtime|dns\\/';
  if (!text.includes(target)) {
    throw new Error('Cannot locate rulesRuntime allowlist regex in src/api/client.ts');
  }
  writeFileSync(
    clientPath,
    text.replace(target, 'rules\\/runtime|mcp\\/(settings|token\\/rotate)|dns\\/'),
    'utf8'
  );
}

function ensureSettingsPage(directory) {
  const settingsPath = join(directory, 'src/features/settings/Settings.tsx');
  if (!existsSync(settingsPath)) {
    throw new Error(`Missing Settings.tsx: ${settingsPath}`);
  }
  let text = readFileSync(settingsPath, 'utf8');
  let changed = false;

  if (!text.includes("import {McpSettingsCard} from './McpSettings';")) {
    const probeImport = "import {ProbeSettingsCard} from './ProbeSettings';";
    if (!text.includes(probeImport)) {
      throw new Error('Cannot locate ProbeSettingsCard import in Settings.tsx');
    }
    text = text.replace(probeImport, `${probeImport}\nimport {McpSettingsCard} from './McpSettings';`);
    changed = true;
  }

  if (!text.includes('mcp: <McpSettingsCard />')) {
    const geoProp = '    geodata: <GeodataSettingsCard />,';
    if (!text.includes(geoProp)) {
      throw new Error('Cannot locate geodata card entry in Settings.tsx');
    }
    text = text.replace(geoProp, `${geoProp}\n    mcp: <McpSettingsCard />,`);
    changed = true;
  }

  if (changed) {
    writeFileSync(settingsPath, text, 'utf8');
  }
}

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
  const enPath = join(directory, 'src/i18n/locales/en.json');
  if (existsSync(mcpPath) && existsSync(enPath) && readFileSync(enPath, 'utf8').includes('"mcp.title":')) {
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
  if (git(directory, ['--reverse', '--check'], portPatch).status !== 0) {
    const applied = git(directory, ['--whitespace=nowarn'], portPatch);
    if (applied.error || applied.status !== 0) {
      throw new Error(`Cannot apply MCP port settings patch.\n${applied.stderr ?? ''}`);
    }
  }
  ensureClientRoute(directory);
  ensureSettingsPage(directory);
  ensureSettingsNav(directory);
}
