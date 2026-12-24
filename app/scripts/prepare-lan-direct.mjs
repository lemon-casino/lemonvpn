// Smart LAN Direct (Split-Horizon DNS + Physical NIC Probe + Automatic Hairpin Fallback)
// frontend patch, i18n messages, API allowlist, and DNS page tab wiring.
import {spawnSync} from 'node:child_process';
import {createHash} from 'node:crypto';
import {existsSync, lstatSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {dirname, join, resolve} from 'node:path';
import {fileURLToPath} from 'node:url';

const patch = resolve(dirname(fileURLToPath(import.meta.url)), '../../patches/doona-lemonvpn-lan-direct.patch');
const git = (directory, args) => spawnSync('git', ['apply', ...args, patch], {cwd: directory, encoding: 'utf8'});

const LOCALE_MESSAGES = {
  'zh-CN': {
    'lanDirect.tab': '内网直通',
    'lanDirect.title': '内网直通（智能内外网切换）',
    'lanDirect.subtitle': '针对同时部署在局域网并挂载 Cloudflare 等公网反代的服务：在家自动解析并强制直连内网 IP，离家或不可达时无感回退公网 CF 解析与原分流规则。',
    'lanDirect.enableGlobal': '启用内网直通',
    'lanDirect.loading': '正在读取内网直通配置与网卡状态…',
    'lanDirect.envNic': '物理网卡',
    'lanDirect.envLocalIp': '本机内网 IP',
    'lanDirect.envGateway': '当前网关',
    'lanDirect.envGatewayMac': '网关 MAC',
    'lanDirect.envLanDns': '局域网 DNS',
    'lanDirect.howItWorks': '探测结果按当前网络指纹自动缓存（命中 60s / 外网回退 30s），切换 Wi-Fi 或网络时即时刷新。',
    'lanDirect.probeAll': '立即检测全部',
    'lanDirect.probeOne': '检测',
    'lanDirect.editBtn': '编辑',
    'lanDirect.saveBtn': '保存',
    'lanDirect.addRule': '添加直通规则',
    'lanDirect.empty': '暂未添加内网直通规则。点击右上角「添加直通规则」配置你的 NAS 或局域网服务域名。',
    'lanDirect.subdomainsBadge': '含子域名',
    'lanDirect.statusActive': '内网直连生效中 · {ip} ({ms} ms)',
    'lanDirect.statusFallback': '已自动回退公网 / CF',
    'lanDirect.statusIdle': '待检测',
    'lanDirect.modeStaticLabel': '指定内网 IP',
    'lanDirect.modeDnsLabel': '查询内网 DNS',
    'lanDirect.dnsAuto': '自动（当前网关 / DHCP）',
    'lanDirect.probePortShort': '探测端口',
    'lanDirect.timeoutShort': '超时',
    'lanDirect.guardBoundShort': '局域网锚点',
    'lanDirect.addTitle': '添加内网直通规则',
    'lanDirect.editTitle': '编辑内网直通规则',
    'lanDirect.fieldDomain': '服务域名',
    'lanDirect.fieldName': '备注名称（可选）',
    'lanDirect.fieldNamePlaceholder': '例如：家里飞牛 NAS / 群晖',
    'lanDirect.fieldIncludeSubdomains': '同时匹配根域名与所有子域名',
    'lanDirect.fieldMode': '内网寻址方式',
    'lanDirect.modeStaticTab': '指定内网 IP（推荐，免配软路由 DNS）',
    'lanDirect.modeDnsTab': '查询局域网 DNS（OpenWrt / AdGuard）',
    'lanDirect.fieldLanIp': '内网目标 IP',
    'lanDirect.fieldOverridePort': '内网端口重写（可选）',
    'lanDirect.fieldOverridePortHint': '留空保持原访问端口，如 8443 / 5666',
    'lanDirect.fieldProbePort': '指定探测端口（可选）',
    'lanDirect.fieldProbePortHint': '留空跟随连接端口或探测 443/80',
    'lanDirect.fieldTimeout': '探测超时 (ms)',
    'lanDirect.fieldDnsServer': '局域网 DNS 服务器',
    'lanDirect.fieldRequirePrivateIp': '仅当返回私网 IP 时走内网直通（返回公网 CF IP 时交还原分流规则）',
    'lanDirect.fieldVerifyTcp': '同时探测目标内网 IP 端口可达性（防止设备关机时静态租约黑洞）',
    'lanDirect.guardTitle': '防外部同网段撞车锚点（可选）',
    'lanDirect.guardHelp': '绑定当前路由器网关 MAC 后，出门连接到其他 192.168.0.x 网络时无需等待探测即可 0ms 直接走公网 CF。',
    'lanDirect.bindCurrentBtn': '一键绑定当前网关',
    'lanDirect.clearGuardBtn': '解除绑定',
    'lanDirect.fieldGuardMac': '限定网关 MAC',
    'lanDirect.fieldGuardGwIp': '限定网关 IP',
    'lanDirect.fieldGuardSubnet': '限定本机网段 CIDR',
    'lanDirect.errDomainRequired': '请填写需要内网直通的域名',
    'lanDirect.errIpRequired': '请填写内网目标 IP（例如 192.168.0.6）',
    'lanDirect.errInvalidPort': '端口号须为 1 ~ 65535 之间的整数',
    'lanDirect.errInvalidTimeout': '探测超时须在 50 ~ 3000 ms 之间',
    'lanDirect.savedToast': '已保存内网直通规则并完成连通性检测',
    'lanDirect.deletedToast': '已删除内网直通规则',
    'lanDirect.probedToast': '已完成内网可达性检测',
    'lanDirect.enabledToast': '已启用内网直通',
    'lanDirect.disabledToast': '已暂停内网直通，所有域名恢复公网解析'
  },
  'zh-TW': {
    'lanDirect.tab': '內網直通',
    'lanDirect.title': '內網直通（智慧內外網切換）',
    'lanDirect.subtitle': '針對同時部署在區域網路並掛載 Cloudflare 等公網反代的服務：在家自動解析並強制直連內網 IP，離家或不可達時無感回退公網 CF 解析與原分流規則。',
    'lanDirect.enableGlobal': '啟用內網直通',
    'lanDirect.loading': '正在讀取內網直通設定與網卡狀態…',
    'lanDirect.envNic': '實體網卡',
    'lanDirect.envLocalIp': '本機內網 IP',
    'lanDirect.envGateway': '目前閘道',
    'lanDirect.envGatewayMac': '閘道 MAC',
    'lanDirect.envLanDns': '區域網路 DNS',
    'lanDirect.howItWorks': '探測結果按目前網路指紋自動快取（命中 60s / 外網回退 30s），切換 Wi-Fi 或網路時即時重新整理。',
    'lanDirect.probeAll': '立即檢測全部',
    'lanDirect.probeOne': '檢測',
    'lanDirect.editBtn': '編輯',
    'lanDirect.saveBtn': '儲存',
    'lanDirect.addRule': '新增直通規則',
    'lanDirect.empty': '暫未新增內網直通規則。點擊右上角「新增直通規則」設定你的 NAS 或區域網路服務網域。',
    'lanDirect.subdomainsBadge': '含子網域',
    'lanDirect.statusActive': '內網直連生效中 · {ip} ({ms} ms)',
    'lanDirect.statusFallback': '已自動回退公網 / CF',
    'lanDirect.statusIdle': '待檢測',
    'lanDirect.modeStaticLabel': '指定內網 IP',
    'lanDirect.modeDnsLabel': '查詢內網 DNS',
    'lanDirect.dnsAuto': '自動（目前閘道 / DHCP）',
    'lanDirect.probePortShort': '探測連接埠',
    'lanDirect.timeoutShort': '逾時',
    'lanDirect.guardBoundShort': '區域網路錨點',
    'lanDirect.addTitle': '新增內網直通規則',
    'lanDirect.editTitle': '編輯內網直通規則',
    'lanDirect.fieldDomain': '服務網域',
    'lanDirect.fieldName': '備註名稱（可選）',
    'lanDirect.fieldNamePlaceholder': '例如：家裡 NAS / 群暉',
    'lanDirect.fieldIncludeSubdomains': '同時比對根網域與所有子網域',
    'lanDirect.fieldMode': '內網尋址方式',
    'lanDirect.modeStaticTab': '指定內網 IP（推薦，免設軟路由 DNS）',
    'lanDirect.modeDnsTab': '查詢區域網路 DNS（OpenWrt / AdGuard）',
    'lanDirect.fieldLanIp': '內網目標 IP',
    'lanDirect.fieldOverridePort': '內網連接埠改寫（可選）',
    'lanDirect.fieldOverridePortHint': '留空保持原存取連接埠，如 8443 / 5666',
    'lanDirect.fieldProbePort': '指定探測連接埠（可選）',
    'lanDirect.fieldProbePortHint': '留空跟隨連線連接埠或探測 443/80',
    'lanDirect.fieldTimeout': '探測逾時 (ms)',
    'lanDirect.fieldDnsServer': '區域網路 DNS 伺服器',
    'lanDirect.fieldRequirePrivateIp': '僅當傳回私網 IP 時走內網直通（傳回公網 CF IP 時交還原分流規則）',
    'lanDirect.fieldVerifyTcp': '同時探測目標內網 IP 連接埠可達性（防止設備關機時靜態租約黑洞）',
    'lanDirect.guardTitle': '防外部同網段撞車錨點（可選）',
    'lanDirect.guardHelp': '綁定目前路由器閘道 MAC 後，出門連線到其他 192.168.0.x 網路時無需等待探測即可 0ms 直接走公網 CF。',
    'lanDirect.bindCurrentBtn': '一鍵綁定目前閘道',
    'lanDirect.clearGuardBtn': '解除綁定',
    'lanDirect.fieldGuardMac': '限定閘道 MAC',
    'lanDirect.fieldGuardGwIp': '限定閘道 IP',
    'lanDirect.fieldGuardSubnet': '限定本機網段 CIDR',
    'lanDirect.errDomainRequired': '請填寫需要內網直通的網域',
    'lanDirect.errIpRequired': '請填寫內網目標 IP（例如 192.168.0.6）',
    'lanDirect.errInvalidPort': '連接埠號須為 1 ~ 65535 之間的整數',
    'lanDirect.errInvalidTimeout': '探測逾時須在 50 ~ 3000 ms 之間',
    'lanDirect.savedToast': '已儲存內網直通規則並完成連通性檢測',
    'lanDirect.deletedToast': '已刪除內網直通規則',
    'lanDirect.probedToast': '已完成內網可達性檢測',
    'lanDirect.enabledToast': '已啟用內網直通',
    'lanDirect.disabledToast': '已暫停內網直通，所有網域恢復公網解析'
  },
  en: {
    'lanDirect.tab': 'LAN Direct',
    'lanDirect.title': 'Smart LAN Direct (Split-Horizon)',
    'lanDirect.subtitle': 'For local LAN services behind Cloudflare or public reverse proxies: automatically resolve and dial LAN IPs directly when at home, and fall back to public Cloudflare DNS & routing rules when away.',
    'lanDirect.enableGlobal': 'Enable LAN Direct',
    'lanDirect.loading': 'Loading LAN Direct rules and adapter status…',
    'lanDirect.envNic': 'Physical NIC',
    'lanDirect.envLocalIp': 'Local LAN IP',
    'lanDirect.envGateway': 'Gateway',
    'lanDirect.envGatewayMac': 'Gateway MAC',
    'lanDirect.envLanDns': 'LAN DNS',
    'lanDirect.howItWorks': 'Probe results are cached per network fingerprint (60s hit / 30s fallback) and refresh immediately on Wi-Fi or route changes.',
    'lanDirect.probeAll': 'Probe All Now',
    'lanDirect.probeOne': 'Probe',
    'lanDirect.editBtn': 'Edit',
    'lanDirect.saveBtn': 'Save',
    'lanDirect.addRule': 'Add LAN Rule',
    'lanDirect.empty': 'No LAN Direct rules configured yet. Add a rule for your NAS or homelab domain.',
    'lanDirect.subdomainsBadge': '+Subdomains',
    'lanDirect.statusActive': 'LAN Direct Active · {ip} ({ms} ms)',
    'lanDirect.statusFallback': 'Fallback to Public / CF',
    'lanDirect.statusIdle': 'Pending probe',
    'lanDirect.modeStaticLabel': 'Static LAN IP',
    'lanDirect.modeDnsLabel': 'LAN DNS',
    'lanDirect.dnsAuto': 'Auto (Gateway / DHCP)',
    'lanDirect.probePortShort': 'Probe Port',
    'lanDirect.timeoutShort': 'Timeout',
    'lanDirect.guardBoundShort': 'LAN Guard',
    'lanDirect.addTitle': 'Add LAN Direct Rule',
    'lanDirect.editTitle': 'Edit LAN Direct Rule',
    'lanDirect.fieldDomain': 'Service Domain',
    'lanDirect.fieldName': 'Remark (Optional)',
    'lanDirect.fieldNamePlaceholder': 'e.g. Home NAS / Homelab',
    'lanDirect.fieldIncludeSubdomains': 'Also match root domain and all subdomains',
    'lanDirect.fieldMode': 'LAN Addressing Mode',
    'lanDirect.modeStaticTab': 'Static LAN IP (Recommended)',
    'lanDirect.modeDnsTab': 'Query LAN DNS (OpenWrt / AdGuard)',
    'lanDirect.fieldLanIp': 'Target LAN IP',
    'lanDirect.fieldOverridePort': 'Override LAN Port (Optional)',
    'lanDirect.fieldOverridePortHint': 'Blank keeps original port, e.g. 8443',
    'lanDirect.fieldProbePort': 'Probe TCP Port (Optional)',
    'lanDirect.fieldProbePortHint': 'Blank follows target port or 443/80',
    'lanDirect.fieldTimeout': 'Probe Timeout (ms)',
    'lanDirect.fieldDnsServer': 'LAN DNS Server',
    'lanDirect.fieldRequirePrivateIp': 'Require private IP answer (fall back if router returns public CF IP)',
    'lanDirect.fieldVerifyTcp': 'Verify TCP reachability of resolved LAN IP',
    'lanDirect.guardTitle': 'Subnet-Collision Guard (Optional)',
    'lanDirect.guardHelp': 'Binding your home router Gateway MAC gives instant 0ms public fallback on external 192.168.0.x Wi-Fi networks.',
    'lanDirect.bindCurrentBtn': 'Bind Current Gateway',
    'lanDirect.clearGuardBtn': 'Clear Guard',
    'lanDirect.fieldGuardMac': 'Gateway MAC',
    'lanDirect.fieldGuardGwIp': 'Gateway IP',
    'lanDirect.fieldGuardSubnet': 'Local Subnet CIDR',
    'lanDirect.errDomainRequired': 'Domain is required',
    'lanDirect.errIpRequired': 'Target LAN IP is required (e.g. 192.168.0.6)',
    'lanDirect.errInvalidPort': 'Port must be an integer between 1 and 65535',
    'lanDirect.errInvalidTimeout': 'Timeout must be between 50 and 3000 ms',
    'lanDirect.savedToast': 'Saved LAN Direct rule and completed probe',
    'lanDirect.deletedToast': 'Deleted LAN Direct rule',
    'lanDirect.probedToast': 'Completed LAN reachability probe',
    'lanDirect.enabledToast': 'Enabled LAN Direct',
    'lanDirect.disabledToast': 'Paused LAN Direct; using public DNS'
  }
};

function ensureLocales(directory) {
  for (const [locale, additions] of Object.entries(LOCALE_MESSAGES)) {
    const filePath = join(directory, `src/i18n/locales/${locale}.json`);
    if (!existsSync(filePath)) {
      throw new Error(`Missing locale file: ${filePath}`);
    }
    const data = JSON.parse(readFileSync(filePath, 'utf8'));
    let changed = false;
    for (const [k, v] of Object.entries(additions)) {
      if (data[k] !== v) {
        data[k] = v;
        changed = true;
      }
    }
    if (changed) {
      writeFileSync(filePath, JSON.stringify(data, null, 2) + '\n', 'utf8');
    }
  }
}

function ensureClientRoute(directory) {
  const clientPath = join(directory, 'src/api/client.ts');
  if (!existsSync(clientPath)) {
    throw new Error(`Missing API client file: ${clientPath}`);
  }
  const text = readFileSync(clientPath, 'utf8');
  if (text.includes('lan-direct')) return;
  const anchor = 'dns\\/(trace|';
  if (!text.includes(anchor)) {
    throw new Error('Cannot locate dns allowlist regex in src/api/client.ts');
  }
  writeFileSync(
    clientPath,
    text.replace(anchor, 'dns\\/(lan-direct(?:\\/probe)?|trace|'),
    'utf8'
  );
}

function ensureDnsNav(directory) {
  const navPath = join(directory, 'src/features/dns/nav.ts');
  if (!existsSync(navPath)) {
    throw new Error(`Missing dns/nav.ts: ${navPath}`);
  }
  let text = readFileSync(navPath, 'utf8');
  let changed = false;

  if (!text.includes("import {lanDirectAvailable} from './LanDirect';")) {
    const anchor = "import {dnsSettingsAvailable} from '../../store/desktop';";
    if (!text.includes(anchor)) {
      throw new Error('Cannot locate dnsSettingsAvailable import in dns/nav.ts');
    }
    text = text.replace(anchor, `${anchor}\nimport {lanDirectAvailable} from './LanDirect';`);
    changed = true;
  }

  if (!text.includes("| 'lanDirect'")) {
    const typeAnchor = "| 'policies'";
    if (!text.includes(typeAnchor)) {
      throw new Error('Cannot locate dnsTabs union in dns/nav.ts');
    }
    text = text.replace(typeAnchor, "| 'policies' | 'lanDirect'");
    changed = true;
  }

  if (!text.includes("id: 'lanDirect'")) {
    const policyLine = "...(offered(resources, 'dns_rules', {whileLoading: false}) ? [{id: 'policies' as const, titleKey: 'rr.policies' as const}] : []),";
    if (!text.includes(policyLine)) {
      throw new Error('Cannot locate policies tab entry in dns/nav.ts');
    }
    text = text.replace(
      policyLine,
      `${policyLine}\n    ...(lanDirectAvailable(resources) ? [{id: 'lanDirect' as const, titleKey: 'lanDirect.tab' as const}] : []),`
    );
    changed = true;
  }

  if (changed) {
    writeFileSync(navPath, text, 'utf8');
  }
}

function ensureDnsPage(directory) {
  const dnsPath = join(directory, 'src/features/dns/Dns.tsx');
  if (!existsSync(dnsPath)) {
    throw new Error(`Missing Dns.tsx: ${dnsPath}`);
  }
  let text = readFileSync(dnsPath, 'utf8');
  let changed = false;

  const oldImport = "import {LanDirect} from './LanDirect';";
  const newImport = "import {LanDirect, lanDirectLink} from './LanDirect';";
  if (!text.includes(newImport)) {
    const anchor = text.includes(oldImport) ? oldImport : "import {DnsListener} from './DnsListener';";
    if (!text.includes(anchor)) {
      throw new Error('Cannot locate DnsListener import in Dns.tsx');
    }
    text = text.replace(anchor, anchor === oldImport ? newImport : `${anchor}\n${newImport}`);
    changed = true;
  }

  // A LAN draft's domain must not populate DNS lookup, trigger a query, or filter other tabs.
  const linked = 'const lanLink = useMemo(() => lanDirectLink(props.query), [props.query]);';
  if (!text.includes(linked)) {
    const anchor = 'const vm = useDns(props);';
    if (!text.includes(anchor)) throw new Error('Cannot locate useDns call in Dns.tsx');
    text = text.replace(anchor, `${linked}\n  const vm = useDns(lanLink ? {...props, query: lanLink.query} : props);`);
    changed = true;
  }

  const content = 'lanDirect: <LanDirect link={lanLink} go={props.go} />,';
  if (!text.includes(content)) {
    const legacy = 'lanDirect: <LanDirect />,';
    const anchor = '    policies: <DnsPolicies />,';
    if (text.includes(legacy)) text = text.replace(legacy, content);
    else if (text.includes(anchor) && !text.includes('lanDirect:')) text = text.replace(anchor, `${anchor}\n    ${content}`);
    else {
      throw new Error('Cannot safely wire the LAN Direct tab in Dns.tsx');
    }
    changed = true;
  }

  if (changed) {
    writeFileSync(dnsPath, text, 'utf8');
  }
}

export function lanDirectPatchApplied(directory) {
  return git(directory, ['--reverse', '--check']).status === 0;
}

// Only the original generated panel may be upgraded in place. Validate all
// existing files before writing so partial installs never overwrite local work.
function prepareLanDirectSources(directory) {
  if (lanDirectPatchApplied(directory)) return;
  const originalPanel = '26723036f87ce18c125db227f27ae5ec7d068d68765a787a75a3c1099de534b7';
  const panel = 'src/features/dns/LanDirect.tsx';
  const staging = mkdtempSync(join(tmpdir(), 'lemonvpn-lan-direct-'));
  try {
    const applied = git(staging, ['--whitespace=nowarn']);
    if (applied.error || applied.status !== 0) throw new Error(`Cannot stage LAN Direct patch.\n${applied.stderr ?? ''}`);
    const pending = [];
    for (const path of [panel, 'src/features/dns/LanDirect.test.ts', 'src/ui/styles/lan-direct.css']) {
      const target = join(directory, path);
      const source = readFileSync(join(staging, path), 'utf8').replaceAll('\r\n', '\n');
      const stat = lstatSync(target, {throwIfNoEntry: false});
      if (stat) {
        if (!stat.isFile()) throw new Error(`Not a regular file: ${path}`);
        const current = readFileSync(target, 'utf8').replaceAll('\r\n', '\n');
        if (current === source) continue;
        if (path !== panel || createHash('sha256').update(current).digest('hex') !== originalPanel) {
          throw new Error(`LAN Direct has local changes in ${path}. Merge them with ${patch} before building.`);
        }
      }
      pending.push({target, source});
    }
    for (const {target, source} of pending) {
      mkdirSync(dirname(target), {recursive: true});
      writeFileSync(target, source, 'utf8');
    }
  } finally {
    rmSync(staging, {recursive: true, force: true});
  }
}

export function prepareLanDirect(directory) {
  prepareLanDirectSources(directory);
  ensureLocales(directory);
  ensureClientRoute(directory);
  ensureDnsNav(directory);
  ensureDnsPage(directory);
}
