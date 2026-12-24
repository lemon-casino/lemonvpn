// Unified Requests & Responses workbench under Flows (renamed to "请求与响应": Requests | Topology),
// Activity Hub cleanup (Overview | Connections only, redirecting legacy ?section=requests),
// virtualized scrolling, 4-tab inspector (General | Timing | DNS Reply | Req & Res),
// and flow clear API allowlist.
import {spawnSync} from 'node:child_process';
import {existsSync, readFileSync, writeFileSync} from 'node:fs';
import {dirname, join, resolve} from 'node:path';
import {fileURLToPath} from 'node:url';

const patch = resolve(dirname(fileURLToPath(import.meta.url)), '../../patches/doona-lemonvpn-requests.patch');
const git = (directory, args) => spawnSync('git', ['apply', ...args, patch], {cwd: directory, encoding: 'utf8'});

const LOCALE_MESSAGES = {
  'zh-CN': {
    'nav.flows': '请求与响应',
    'hint.flows': '实时请求与响应明细、DNS 证据与分流拓扑',
    'flow.tab.map': '拓扑',
    'flow.tab.records': '请求',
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
    'req.colStatus': '状态',
    'req.inspectorLabel': '请求详情检视',
    'req.tabGeneral': '通用',
    'req.tabTiming': '计时 & 诊断',
    'req.tabDns': 'DNS 响应',
    'req.tabHttp': '请求 & 响应',
    'req.copyJson': '复制诊断 JSON',
    'req.copiedJson': '已复制诊断 JSON',
    'req.addLanDirect': '内网直通',
    'req.modeGlobal': '全局模式',
    'req.modeDirect': '直连模式',
    'req.modeRule': '规则模式',
    'req.httpLoading': '正在读取响应与 DNS 详情…',
    'req.httpEncryptedTitle': 'HTTPS / TLS 加密传输',
    'req.httpEncryptedHint': '当前为端到端加密隧道转发，未启用根证书解密（MITM），因此无法读取加密后的状态码、Header 与响应体。你可以在上方「通用」和「DNS 响应」查看连接元数据与 DNS 应答；明文 HTTP 请求可直接在此预览。',
    'req.httpNoPayloadTitle': '暂无 HTTP 报文预览',
    'req.httpNoPayloadHint': '该协议为非明文 HTTP 流量或未经过 HTTP 代理入站（如 SOCKS5 / TUN 原始 TCP/UDP 转发），仅保留连接与路由元数据。',
    'req.httpRequestSection': '请求',
    'req.httpResponseSection': '响应',
    'req.httpBodyLabel': '响应体预览',
    'req.httpBodyBinary': '二进制内容（{bytes} 字节），已跳过文本预览。',
    'req.httpBodyTruncated': '内容过长，仅展示前 64 KB（总计 {bytes} 字节）',
    'req.httpHeadersRedacted': 'Authorization / Cookie / Set-Cookie 等敏感请求头已自动脱敏。',
    'req.dnsEmpty': '未检索到该域名的近期 DNS 查询记录（可能为直连 IP 或命中系统缓存）。',
    'req.dnsCached': '缓存',
    'req.dnsAnswers': '应答记录',
    'req.dnsNoAnswers': '无记录 (NODATA)',
    'req.recomputed': '重算',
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
    'nav.flows': '請求與回應',
    'hint.flows': '即時請求與回應明細、DNS 證據與分流拓撲',
    'flow.tab.map': '拓撲',
    'flow.tab.records': '請求',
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
    'req.colStatus': '狀態',
    'req.inspectorLabel': '請求詳情檢視',
    'req.tabGeneral': '一般',
    'req.tabTiming': '計時 & 診斷',
    'req.tabDns': 'DNS 回應',
    'req.tabHttp': '請求 & 回應',
    'req.copyJson': '複製診斷 JSON',
    'req.copiedJson': '已複製診斷 JSON',
    'req.addLanDirect': '內網直通',
    'req.modeGlobal': '全域模式',
    'req.modeDirect': '直連模式',
    'req.modeRule': '規則模式',
    'req.httpLoading': '正在讀取回應與 DNS 詳情…',
    'req.httpEncryptedTitle': 'HTTPS / TLS 加密傳輸',
    'req.httpEncryptedHint': '目前為端對端加密通道轉發，未啟用根憑證解密（MITM），因此無法讀取加密後的狀態碼、Header 與回應內容。你可在上方「一般」與「DNS 回應」查看連線中繼資料與 DNS 應答；明文 HTTP 請求可直接在此預覽。',
    'req.httpNoPayloadTitle': '暫無 HTTP 報文預覽',
    'req.httpNoPayloadHint': '該協定為非明文 HTTP 流量或未經過 HTTP 代理入站（如 SOCKS5 / TUN 原始 TCP/UDP 轉發），僅保留連線與路由中繼資料。',
    'req.httpRequestSection': '請求',
    'req.httpResponseSection': '回應',
    'req.httpBodyLabel': '回應內容預覽',
    'req.httpBodyBinary': '二進位內容（{bytes} 位元組），已略過文字預覽。',
    'req.httpBodyTruncated': '內容過長，僅顯示前 64 KB（總計 {bytes} 位元組）',
    'req.httpHeadersRedacted': 'Authorization / Cookie / Set-Cookie 等敏感標頭已自動脫敏。',
    'req.dnsEmpty': '未檢索到該網域的近期 DNS 查詢記錄（可能為直連 IP 或命中系統快取）。',
    'req.dnsCached': '快取',
    'req.dnsAnswers': '應答記錄',
    'req.dnsNoAnswers': '無記錄 (NODATA)',
    'req.recomputed': '重算',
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
    'nav.flows': 'Requests & Responses',
    'hint.flows': 'Live requests, responses, DNS evidence and routing topology',
    'flow.tab.map': 'Topology',
    'flow.tab.records': 'Requests',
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
    'req.colStatus': 'Status',
    'req.inspectorLabel': 'Request inspector',
    'req.tabGeneral': 'General',
    'req.tabTiming': 'Timing & Log',
    'req.tabDns': 'DNS Reply',
    'req.tabHttp': 'Req & Res',
    'req.copyJson': 'Copy JSON',
    'req.copiedJson': 'Copied JSON diagnostics',
    'req.addLanDirect': 'LAN Direct',
    'req.modeGlobal': 'Global',
    'req.modeDirect': 'Direct',
    'req.modeRule': 'Rule',
    'req.httpLoading': 'Loading response & DNS details…',
    'req.httpEncryptedTitle': 'HTTPS / TLS encrypted tunnel',
    'req.httpEncryptedHint': 'End-to-end encrypted traffic is tunneled without TLS MITM decryption, so status codes, headers and bodies cannot be read. Inspect connection metadata in General and DNS answers in DNS Reply. Plain HTTP requests are previewed here automatically.',
    'req.httpNoPayloadTitle': 'No HTTP payload preview',
    'req.httpNoPayloadHint': 'This flow is not plain HTTP forwarded through the HTTP proxy inbound (e.g. raw SOCKS5 or TUN TCP/UDP). Connection and routing metadata remain available.',
    'req.httpRequestSection': 'Request',
    'req.httpResponseSection': 'Response',
    'req.httpBodyLabel': 'Response body preview',
    'req.httpBodyBinary': 'Binary payload ({bytes} bytes); text preview skipped.',
    'req.httpBodyTruncated': 'Truncated to first 64 KB ({bytes} bytes total)',
    'req.httpHeadersRedacted': 'Sensitive headers (Authorization, Cookie, Set-Cookie) are redacted.',
    'req.dnsEmpty': 'No recent DNS query records found for this domain (literal IP or cached).',
    'req.dnsCached': 'Cached',
    'req.dnsAnswers': 'Answers',
    'req.dnsNoAnswers': 'No records (NODATA)',
    'req.recomputed': 'Recomputed',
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
  const updated = `import {lazy, Suspense, useEffect} from 'react';
import {withCatalogue, useT} from '../../i18n';
import {PageSkeleton, Tabs} from '../../ui/ui';
import {useCapabilities} from '../../store';
import type {PageProps} from '../../shell/routes';
import {within} from '../../shell/route';
import {Activity as Dashboard} from '../../shell/widgets/Dashboard';
import {RoutingHandoffBanner} from '../shared/RoutingHandoffBanner';

const Connections = lazy(withCatalogue('rest', () => import('../connections/Connections').then(module => ({default: module.Connections}))));

export function Activity(props: PageProps) {
  const t = useT();
  const capabilities = useCapabilities();
  const params = new URLSearchParams(props.query);
  const rawSection = params.get('section');
  const legacyRequests = rawSection === 'requests';
  useEffect(() => {
    if (legacyRequests) {
      props.go('flows', within(props.query, {section: null, tab: null}), {replace: true});
    }
  }, [legacyRequests, props]);
  const connectionsAvailable = capabilities.data?.resources.connections.available !== false;
  const section = rawSection === 'connections' && connectionsAvailable ? 'connections' : 'dashboard';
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
  if (existsSync(flowsPath)) {
    let text = readFileSync(flowsPath, 'utf8');
    if (!text.includes("import {Requests} from '../requests/Requests';")) {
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
  }

  const navPath = join(directory, 'src/features/flows/nav.ts');
  if (existsSync(navPath)) {
    const navText = `import type {Capabilities} from '../../api/model';
import {offered} from '../../api/capabilities';
import type {Key} from '../../i18n';

export type FlowTab = 'records' | 'map';
// Requests workbench opens first; routing topology map sits right beside it.
export function flowsTabs(resources: Capabilities['resources'] | undefined): Array<{id: FlowTab; titleKey: Key}> {
  const flows = offered(resources, 'flows', {whileLoading: true});
  return [
    ...(flows
      ? [
          {id: 'records' as const, titleKey: 'flow.tab.records' as const},
          {id: 'map' as const, titleKey: 'flow.tab.map' as const}
        ]
      : [])
  ];
}
`;
    writeFileSync(navPath, navText, 'utf8');
  }

  const viewPath = join(directory, 'src/features/flows/view.ts');
  if (existsSync(viewPath)) {
    const text = readFileSync(viewPath, 'utf8');
    if (text.includes("const first = tabs[0]?.id ?? 'map';")) {
      writeFileSync(viewPath, text.replace("const first = tabs[0]?.id ?? 'map';", "const first = tabs[0]?.id ?? 'records';"), 'utf8');
    }
  }

  const pagePath = join(directory, 'src/features/flows/useFlowsPage.ts');
  if (existsSync(pagePath)) {
    const text = readFileSync(pagePath, 'utf8');
    if (!text.includes('startTransition')) {
      const updated = text
        .replace(
          "import {useCapabilities, useFlowDemand} from '../../store';",
          "import {startTransition} from 'react';\nimport {useCapabilities, useFlowDemand} from '../../store';"
        )
        .replace(
          "changeTab: (tab: string) => go('flows', flowsTabQuery(query, tab, view.fallback))",
          "changeTab: (tab: string) => startTransition(() => go('flows', flowsTabQuery(query, tab, view.fallback)))"
        );
      writeFileSync(pagePath, updated, 'utf8');
    }
  }
}

function ensureConnectionsJumpToRequests(directory) {
  const connPagePath = join(directory, 'src/features/connections/useConnectionsPage.ts');
  if (!existsSync(connPagePath)) return;
  let text = readFileSync(connPagePath, 'utf8');
  const legacy1 = "if (model.detail && canViewFlow) go('flows', model.detail.flowQuery);";
  const legacy2 = "if (model.detail && canViewFlow) go('activity', within(model.detail.flowQuery, {section: 'requests', tab: null}));";
  const target = "if (model.detail && canViewFlow) go('flows', within(model.detail.flowQuery, {tab: null}));";
  if (text.includes(legacy1)) text = text.replace(legacy1, target);
  if (text.includes(legacy2)) text = text.replace(legacy2, target);
  writeFileSync(connPagePath, text, 'utf8');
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
