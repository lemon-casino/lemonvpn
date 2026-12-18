// Surge-style 3-pane Requests workbench under Activity (Overview | Requests | Connections),
// flow clear API allowlist, and Flows records unification.
import {spawnSync} from 'node:child_process';
import {existsSync, readFileSync, writeFileSync} from 'node:fs';
import {dirname, join, resolve} from 'node:path';
import {fileURLToPath} from 'node:url';

const patch = resolve(dirname(fileURLToPath(import.meta.url)), '../../patches/doona-lemonvpn-requests.patch');
const git = (directory, args) => spawnSync('git', ['apply', ...args, patch], {cwd: directory, encoding: 'utf8'});

const LOCALE_MESSAGES = {
  'zh-CN': {
    'activity.requestsTab': '请求',
    'req.sidebarLabel': '请求筛选导航',
    'req.groupMode': '聚合维度',
    'req.byClient': '按客户端',
    'req.byHost': '按主机名',
    'req.allClients': '全部客户端',
    'req.allHosts': '全部主机',
    'req.localSystem': '本机系统',
    'req.hasFailedHint': '包含失败或被拦截的请求',
    'req.searchPlaceholder': '搜索域名、进程、规则、IP 或错误…',
    'req.stateActive': '进行中',
    'req.stateDone': '已完成',
    'req.stateError': '异常/拦截',
    'req.allProtocols': '全部协议',
    'req.pause': '暂停',
    'req.resume': '继续',
    'req.clear': '清空',
    'req.clearedToast': '已清空请求记录',
    'req.loading': '正在加载请求记录…',
    'req.empty': '暂无请求记录，产生代理或直连流量后将在此实时显示。',
    'req.emptyFiltered': '没有符合当前筛选条件的请求记录。',
    'req.colTime': '时间',
    'req.colClient': '客户端',
    'req.colPolicy': '策略',
    'req.colUp': '上传',
    'req.colDown': '下载',
    'req.colDuration': '时长',
    'req.colMethod': '方法',
    'req.inspectorLabel': '请求详情检视',
    'req.tabGeneral': '通用',
    'req.tabTiming': '计时 & 诊断',
    'req.cardProtocolClient': '接入与客户端',
    'req.cardTraffic': '流量与耗时',
    'req.cardPolicyRule': '策略与命中规则',
    'req.cardRemote': '远端地址与主机',
    'req.remoteIpLabel': '远程 IP',
    'req.relayServerLabel': '代理节点地址',
    'req.hostLabel': '主机名',
    'req.blockedDiagnosisTitle': '已被分流规则拦截',
    'req.failedDiagnosisTitle': '连接拨号或转发失败',
    'req.failedNoDetail': '连接异常中断（未返回额外错误文本）',
    'req.stageDecision': '1 · 规则与 DNS 判定',
    'req.stageDial': '2 · 出站拨号握手',
    'req.stageLifecycle': '3 · 传输生命周期',
    'req.dialSkippedBlocked': '已拦截（未发起拨号）'
  },
  'zh-TW': {
    'activity.requestsTab': '請求',
    'req.sidebarLabel': '請求篩選導覽',
    'req.groupMode': '聚合維度',
    'req.byClient': '按用戶端',
    'req.byHost': '按主機名',
    'req.allClients': '全部用戶端',
    'req.allHosts': '全部主機',
    'req.localSystem': '本機系統',
    'req.hasFailedHint': '包含失敗或被攔截的請求',
    'req.searchPlaceholder': '搜尋網域、程序、規則、IP 或錯誤…',
    'req.stateActive': '進行中',
    'req.stateDone': '已完成',
    'req.stateError': '異常/攔截',
    'req.allProtocols': '全部協定',
    'req.pause': '暫停',
    'req.resume': '繼續',
    'req.clear': '清空',
    'req.clearedToast': '已清空請求記錄',
    'req.loading': '正在載入請求記錄…',
    'req.empty': '暫無請求記錄，產生代理或直連流量後將在此即時顯示。',
    'req.emptyFiltered': '沒有符合目前篩選條件的請求記錄。',
    'req.colTime': '時間',
    'req.colClient': '用戶端',
    'req.colPolicy': '策略',
    'req.colUp': '上傳',
    'req.colDown': '下載',
    'req.colDuration': '時長',
    'req.colMethod': '方法',
    'req.inspectorLabel': '請求詳情檢視',
    'req.tabGeneral': '一般',
    'req.tabTiming': '計時 & 診斷',
    'req.cardProtocolClient': '接入與用戶端',
    'req.cardTraffic': '流量與耗時',
    'req.cardPolicyRule': '策略與命中規則',
    'req.cardRemote': '遠端位址與主機',
    'req.remoteIpLabel': '遠端 IP',
    'req.relayServerLabel': '代理節點位址',
    'req.hostLabel': '主機名',
    'req.blockedDiagnosisTitle': '已被分流規則攔截',
    'req.failedDiagnosisTitle': '連線撥號或轉發失敗',
    'req.failedNoDetail': '連線異常中斷（未傳回額外錯誤文字）',
    'req.stageDecision': '1 · 規則與 DNS 判定',
    'req.stageDial': '2 · 出站撥號交握',
    'req.stageLifecycle': '3 · 傳輸生命週期',
    'req.dialSkippedBlocked': '已攔截（未發起撥號）'
  },
  en: {
    'activity.requestsTab': 'Requests',
    'req.sidebarLabel': 'Request filters',
    'req.groupMode': 'Group by',
    'req.byClient': 'By Client',
    'req.byHost': 'By Host',
    'req.allClients': 'All Clients',
    'req.allHosts': 'All Hosts',
    'req.localSystem': 'Local System',
    'req.hasFailedHint': 'Includes failed or blocked requests',
    'req.searchPlaceholder': 'Filter domain, app, rule, IP or error…',
    'req.stateActive': 'Active',
    'req.stateDone': 'Completed',
    'req.stateError': 'Failed / Blocked',
    'req.allProtocols': 'All Protocols',
    'req.pause': 'Pause',
    'req.resume': 'Resume',
    'req.clear': 'Clear',
    'req.clearedToast': 'Cleared request history',
    'req.loading': 'Loading requests…',
    'req.empty': 'No requests recorded yet. New proxied and direct requests will appear here live.',
    'req.emptyFiltered': 'No requests match the current filters.',
    'req.colTime': 'Time',
    'req.colClient': 'Client',
    'req.colPolicy': 'Policy',
    'req.colUp': 'Upload',
    'req.colDown': 'Download',
    'req.colDuration': 'Duration',
    'req.colMethod': 'Method',
    'req.inspectorLabel': 'Request inspector',
    'req.tabGeneral': 'General',
    'req.tabTiming': 'Timing & Log',
    'req.cardProtocolClient': 'Inbound & Client',
    'req.cardTraffic': 'Traffic & Duration',
    'req.cardPolicyRule': 'Policy & Matched Rule',
    'req.cardRemote': 'Remote Endpoint',
    'req.remoteIpLabel': 'Remote IP',
    'req.relayServerLabel': 'Proxy Server',
    'req.hostLabel': 'Hostname',
    'req.blockedDiagnosisTitle': 'Blocked by routing rule',
    'req.failedDiagnosisTitle': 'Dial or relay failure',
    'req.failedNoDetail': 'Connection terminated unexpectedly',
    'req.stageDecision': '1 · Rule & DNS Decision',
    'req.stageDial': '2 · Outbound Dial',
    'req.stageLifecycle': '3 · Connection Lifecycle',
    'req.dialSkippedBlocked': 'Blocked (dial skipped)'
  }
};

function ensureLocales(directory) {
  for (const [locale, additions] of Object.entries(LOCALE_MESSAGES)) {
    const filePath = join(directory, `src/i18n/locales/${locale}.json`);
    if (!existsSync(filePath)) {
      throw new Error(`Missing locale file: ${filePath}`);
    }
    const raw = readFileSync(filePath, 'utf8');
    const data = JSON.parse(raw);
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

function ensureClientFlowsRoute(directory) {
  const clientPath = join(directory, 'src/api/client.ts');
  if (!existsSync(clientPath)) {
    throw new Error(`Missing API client file: ${clientPath}`);
  }
  const text = readFileSync(clientPath, 'utf8');
  if (text.includes('|flows|dns\\/')) return;
  const anchor = '|dns\\/';
  if (!text.includes(anchor)) {
    throw new Error('Cannot locate dns allowlist anchor in src/api/client.ts');
  }
  writeFileSync(clientPath, text.replace(anchor, '|flows|dns\\/'), 'utf8');
}

function ensureActivityHub(directory) {
  const hubPath = join(directory, 'src/features/activity/ActivityHub.tsx');
  if (!existsSync(hubPath)) {
    throw new Error(`Missing ActivityHub.tsx: ${hubPath}`);
  }
  const current = readFileSync(hubPath, 'utf8');
  if (current.includes("import('../requests/Requests')")) return;

  const updated = `import {lazy, Suspense} from 'react';
import {withCatalogue, useT} from '../../i18n';
import {PageSkeleton, Tabs} from '../../ui/ui';
import {useCapabilities} from '../../store';
import type {PageProps} from '../../shell/routes';
import {within} from '../../shell/route';
import {Activity as Dashboard} from '../../shell/widgets/Dashboard';
import {RoutingHandoffBanner} from '../shared/RoutingHandoffBanner';

const Requests = lazy(withCatalogue('rest', () => import('../requests/Requests').then(module => ({default: module.Requests}))));
const Connections = lazy(withCatalogue('rest', () => import('../connections/Connections').then(module => ({default: module.Connections}))));

export function Activity(props: PageProps) {
  const t = useT();
  const capabilities = useCapabilities();
  const rawSection = new URLSearchParams(props.query).get('section');
  const requestsAvailable = capabilities.data?.resources.flows.available !== false;
  const connectionsAvailable = capabilities.data?.resources.connections.available !== false;
  const section =
    rawSection === 'requests' && requestsAvailable
      ? 'requests'
      : rawSection === 'connections' && connectionsAvailable
        ? 'connections'
        : 'dashboard';
  const items = [
    {
      id: 'dashboard',
      label: t('activity.dashboardTab'),
      content: (
        <>
          <RoutingHandoffBanner go={props.go} />
          <Dashboard {...props} />
        </>
      )
    }
  ];
  if (requestsAvailable)
    items.push({
      id: 'requests',
      label: t('activity.requestsTab'),
      content: (
        <Suspense fallback={<PageSkeleton />}>
          <Requests {...props} routeName="activity" />
        </Suspense>
      )
    });
  if (connectionsAvailable)
    items.push({
      id: 'connections',
      label: t('nav.connections'),
      content: (
        <Suspense fallback={<PageSkeleton />}>
          <Connections {...props} />
        </Suspense>
      )
    });
  return (
    <div className="rp-page rp-activity-hub">
      <Tabs
        page
        label={t('nav.activity')}
        value={section}
        onChange={next => props.go('activity', within(props.query, {section: next === 'dashboard' ? null : next, id: null}))}
        items={items}
      />
    </div>
  );
}
`;
  writeFileSync(hubPath, updated, 'utf8');
}

function ensureFlowsRecordsUnified(directory) {
  const flowsPath = join(directory, 'src/features/flows/Flows.tsx');
  if (!existsSync(flowsPath)) return;
  let text = readFileSync(flowsPath, 'utf8');
  if (text.includes("import {Requests} from '../requests/Requests';")) return;
  const targetImport = "import Tree from './Tree';";
  const targetRecord = '    records: <FlowRecords {...props} />';
  if (text.includes(targetImport) && text.includes(targetRecord)) {
    text = text
      .replace(targetImport, `${targetImport}\nimport {Requests} from '../requests/Requests';`)
      .replace(targetRecord, '    records: <Requests {...props} routeName="flows" />')
      .replace('function FlowRecords(', 'export function FlowRecords(');
    writeFileSync(flowsPath, text, 'utf8');
  }
}

function ensureConnectionsJumpToRequests(directory) {
  const connPagePath = join(directory, 'src/features/connections/useConnectionsPage.ts');
  if (!existsSync(connPagePath)) return;
  const text = readFileSync(connPagePath, 'utf8');
  const oldJump = "if (model.detail && canViewFlow) go('flows', model.detail.flowQuery);";
  if (!text.includes(oldJump)) return;
  writeFileSync(
    connPagePath,
    text.replace(
      oldJump,
      "if (model.detail && canViewFlow) go('activity', within(model.detail.flowQuery, {section: 'requests', tab: null}));"
    ),
    'utf8'
  );
}

export function requestsPatchApplied(directory) {
  return (
    existsSync(join(directory, 'src/features/requests/Requests.tsx')) &&
    existsSync(join(directory, 'src/features/requests/requestsView.ts')) &&
    existsSync(join(directory, 'src/ui/styles/requests.css'))
  );
}

export function prepareRequests(directory) {
  if (!requestsPatchApplied(directory)) {
    const check = git(directory, ['--check']);
    if (check.error || check.status !== 0) {
      throw new Error(`Cannot apply Requests workbench patch.\n${check.stderr ?? ''}`);
    }
    const applied = git(directory, ['--whitespace=nowarn']);
    if (applied.error || applied.status !== 0) {
      throw new Error('Requests workbench patch could not be applied');
    }
  }
  ensureLocales(directory);
  ensureClientFlowsRoute(directory);
  ensureActivityHub(directory);
  ensureFlowsRecordsUnified(directory);
  ensureConnectionsJumpToRequests(directory);
}
