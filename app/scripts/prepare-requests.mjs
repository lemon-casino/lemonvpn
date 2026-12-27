// Unified Requests & Responses workbench under Flows (renamed to "通信": Requests | Topology),
// Activity Hub cleanup (Overview | Connections only, redirecting legacy ?section=requests),
// virtualized scrolling, 4-tab inspector (General | Timing | DNS Reply | Req & Res),
// and flow clear API allowlist.
import {spawnSync} from 'node:child_process';
import {createHash} from 'node:crypto';
import {existsSync, lstatSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {dirname, join, resolve} from 'node:path';
import {fileURLToPath} from 'node:url';

const patch = resolve(dirname(fileURLToPath(import.meta.url)), '../../patches/doona-lemonvpn-requests.patch');
const tracePatch = resolve(dirname(fileURLToPath(import.meta.url)), '../../patches/doona-lemonvpn-flow-trace.patch');
const git = (directory, args, file = patch) => spawnSync('git', ['apply', ...args, file], {cwd: directory, encoding: 'utf8'});

const LOCALE_MESSAGES = {
  'zh-CN': {
    'req.programRule': "按程序设置规则",
    'req.programRequest': "为所属程序设置规则",
    'req.programName': "搜索或输入可执行文件名",
    'req.programNext': "选择出站",
    'req.programBrowse': "浏览程序文件…",
    'req.programRefresh': "刷新进程列表",
    'req.programInvalid': "此文件名无法写成单个程序规则。",
    'req.programLoading': "正在读取运行中的程序…",
    'req.programLoadError': "进程列表读取失败。可以刷新、浏览文件或输入程序名。",
    'req.programBrowseError': "无法打开或读取所选程序文件，可以改为输入文件名。",
    'req.programRunning': "运行中的程序",
    'req.programEmpty': "没有匹配的进程；未启动的程序也可以按文件名添加。",
    'req.programScope': "规则按文件名匹配，不区分 PID 或安装路径，同名程序都会命中。仅对已接管且能识别所属程序的新连接生效；不使用系统代理的程序可能需要启用 TUN。",
    'flow.records': "通信记录",
    'flow.tab.map': "拓扑",
    'flow.tab.records': "请求",
    'hint.flows': "实时通信记录、请求与响应报文、DNS 应答及分流拓扑",
    'nav.flows': "通信",
    'ov.lim.h.flowsIdle': "通信记录只在查看时记录",
    'ov.lim.h.flowsModeOff': "通信记录在设置中设为关闭",
    'ov.lim.h.flowsOff': "通信记录当前关闭",
    'settings.recordFlows': "通信记录",
    'activity.requestsTab': "请求",
    'req.sidebarLabel': "请求筛选导航",
    'req.groupMode': "聚合维度",
    'req.byClient': "按客户端",
    'req.byHost': "按主机名",
    'req.allClients': "全部客户端",
    'req.allHosts': "全部主机",
    'req.hasFailedHint': "包含失败或被拦截的请求",
    'req.searchPlaceholder': "搜索域名、进程、规则、IP 或错误…",
    'req.stateActive': "进行中",
    'req.stateDone': "已完成",
    'req.stateError': "异常/拦截",
    'req.allProtocols': "全部协议",
    'req.pause': "暂停",
    'req.resume': "继续",
    'req.clear': "清空",
    'req.clearedToast': "已清空请求记录",
    'req.loading': "正在加载请求记录…",
    'req.empty': "暂无请求记录，产生代理或直连流量后将在此实时显示。",
    'req.emptyFiltered': "没有符合当前筛选条件的请求记录。",
    'req.colTime': "时间",
    'req.colClient': "客户端",
    'req.colPolicy': "策略",
    'req.colUp': "上传",
    'req.colDown': "下载",
    'req.colDuration': "时长",
    'req.colMethod': "方法",
    'req.inspectorLabel': "请求详情检视",
    'req.tabGeneral': "通用",
    'req.tabTiming': "计时 & 诊断",
    'req.tabDns': "DNS 响应",
    'req.tabHttp': "请求 & 响应",
    'req.copyJson': "复制诊断 JSON（不含正文）",
    'req.copiedJson': "已复制诊断 JSON",
    'req.addLanDirect': "内网直通",
    'req.modeGlobal': "全局模式",
    'req.modeDirect': "直连模式",
    'req.modeRule': "规则模式",
    'req.httpLoading': "正在读取响应与 DNS 详情…",
    'req.httpEncryptedTitle': "HTTPS / TLS 加密传输",
    'req.httpEncryptedHint': "当前为端到端加密隧道转发，未启用根证书解密（MITM），因此无法读取加密后的状态码、Header 与响应体。你可以在上方「通用」和「DNS 响应」查看连接元数据与 DNS 应答；明文 HTTP 请求可直接在此预览。",
    'req.httpNoPayloadTitle': "暂无 HTTP 报文预览",
    'req.httpNoPayloadHint': "该协议为非明文 HTTP 流量或未经过 HTTP 代理入站（如 SOCKS5 / TUN 原始 TCP/UDP 转发），仅保留连接与路由元数据。",
    'req.httpRequestSection': "请求",
    'req.httpResponseSection': "响应",
    'req.httpBodyLabel': "响应体预览",
    'req.httpBodyBinary': "二进制内容（{bytes} 字节），已跳过文本预览。",
    'req.httpBodyTruncated': "预览已截断（已接收 {bytes} 字节）",
    'req.httpHeadersRedacted': "Authorization / Cookie / Set-Cookie 等敏感请求头已自动脱敏。",
    'req.dnsEmpty': "未检索到该域名的近期 DNS 查询记录（可能为直连 IP 或命中系统缓存）。",
    'req.dnsCached': "缓存",
    'req.dnsAnswers': "应答记录",
    'req.dnsNoAnswers': "无记录 (NODATA)",
    'req.recomputed': "重算",
    'req.colStatus': "状态",
    'req.mitmBtn': "HTTPS 解密",
    'req.mitmActiveBtn': "解密已启用 ({n})",
    'req.mitmModalTitle': "HTTPS / TLS 解密抓包（MITM）",
    'req.mitmEnable': "启用指定域名 HTTPS 解密",
    'req.mitmEnableHint': "默认关闭。仅对白名单内域名终止并重新签发 TLS 证书，其余 HTTPS 流量保持端到端透传。",
    'req.mitmHostsLabel': "解密域名白名单（每行一个）",
    'req.mitmHostsPlaceholder': "api.example.com\n*.verydao.com\n（支持精确域名、*.通配符 或 *）",
    'req.mitmExcludeLabel': "排除域名（可选，每行一个）",
    'req.mitmExcludePlaceholder': "bank.example.com\n*.apple.com",
    'req.mitmCaptureBodies': "采集请求体与响应体预览（自动解压 gzip / deflate / zstd）",
    'req.mitmMaxBody': "单条正文上限",
    'req.mitmCaTitle': "LemonVPN 本地 CA 根证书",
    'req.mitmCaNotReady': "尚未生成可用的本地 CA 证书。",
    'req.mitmCaDownload': "下载 CA 证书 (.crt)",
    'req.mitmCaRegenerate': "重新生成 CA",
    'req.mitmCaRegenerated': "已重新生成根证书，请在系统中重新信任新证书",
    'req.mitmTrustGuide': "系统信任命令参考：",
    'req.mitmSaved': "已保存 HTTPS 解密设置",
    'req.mitmEnableDomainBtn': "开启此域名解密",
    'req.mitmDecryptedBadge': "已解密",
    'req.mitmDecompressedBadge': "已解压 ({enc})",
    'req.reqBodyLabel': "请求体预览",
    'req.copyCurl': "复制 cURL",
    'req.copiedCurl': "已复制 cURL 命令",
    'req.copyBody': "复制正文",
    'req.copiedBody': "已复制正文",
    'req.viewPretty': "格式化",
    'req.viewRaw': "原始",
    'req.saveBtn': "保存",
    'req.cardProtocolClient': "接入与客户端",
    'req.cardTraffic': "流量与耗时",
    'req.cardPolicyRule': "策略与命中规则",
    'req.cardRemote': "远端地址与主机",
    'req.remoteIpLabel': "远程 IP",
    'req.relayServerLabel': "代理节点地址",
    'req.hostLabel': "主机名",
    'req.blockedDiagnosisTitle': "已被分流规则拦截",
    'req.failedDiagnosisTitle': "连接拨号或转发失败",
    'req.failedNoDetail': "连接异常中断（未返回额外错误文本）",
    'req.stageDecision': "1 · 规则与 DNS 判定",
    'req.stageDial': "2 · 出站拨号握手",
    'req.stageLifecycle': "3 · 传输生命周期",
    'req.dialSkippedBlocked': "已拦截（未发起拨号）",
    'req.localSystem': "本机系统",
    'req.resizeInspector': "拖动调整详情面板高度（双击重置）",
    'req.httpQuicTitle': "QUIC / HTTP/3 流量",
    'req.httpQuicHint': "此 UDP 连接不提供 HTTP 正文预览。客户端是否回退到 TCP 取决于其自身实现。",
    'req.httpEncryptedNotInListHint': "当前域名不在解密白名单内。",
    'req.mitmSetupGlobalBtn': "开启全局 HTTPS 解密 (*)",
    'req.mitmInstallReminder': "需先下载并信任根证书才能解密 HTTPS 内容",
    'req.mitmStep1': "1. 点击「下载 CA 证书 (.crt)」生成并保存 LemonVPN 根证书。",
    'req.mitmStep2': "2. 双击安装或在管理员终端执行下方信任命令，将证书导入「受信任的根证书颁发机构」。",
    'req.mitmStep3': "3. 在白名单中填写获准检查的域名，开启解密并保存。设置对新连接生效。",
    'req.mitmCopyCmd': "复制命令",
    'req.mitmCmdCopied': "已复制证书信任命令",
    'req.mitmAddWildcardBtn': "添加全部 (*)",
    'req.mitmBlockQuic': "拦截匹配域名的 UDP 443 流量（客户端可能回退到 TCP）",
    'req.mitmUnconfiguredBtn': "解密未配置 (0)",
    'req.httpEncryptedPreexistingHint': "该域名已匹配当前配置，但此连接没有 HTTP 预览。请检查握手状态、客户端信任和连接建立时间。",
    'req.httpSplitView': "并排",
    'req.reqHeadersLabel': "请求标头 ({n})",
    'req.resHeadersLabel': "响应标头 ({n})",
    'req.noReqBody': "暂无请求体预览",
    'req.mitmTooMany': "每个列表最多 256 行，请精简后再保存。",
    'req.mitmBadPattern': "域名格式无效。请填写域名、*.example.com 或单独的 *，不要填写网址、IP、端口或本地域名。",
    'req.mitmLimit': "每个列表最多 256 行。*.example.com 同时匹配根域和子域，排除规则优先。",
    'req.mitmLanExcluded': "局域网共享或无法确认来自本机的连接不参与 HTTPS 解密。",
    'req.mitmUnsupportedTarget': "仅支持使用域名连接的 TCP 443。其他端口、IP 和本地域名不适用。",
    'req.mitmUnavailable': "当前引擎不支持 HTTPS 解密。",
    'req.mitmExcluded': "域名已命中排除列表，将保持加密透传。",
    'req.mitmLoadFailed': "未取得完整的解密配置，请重新读取。",
    'req.mitmLoading': "正在读取解密设置…",
    'req.mitmNeedsAttention': "检查解密设置",
    'req.mitmReset': "重置解密设置",
    'req.mitmResetConfirm': "这会覆盖损坏的解密设置，清空两个域名列表，并关闭解密、正文采集和 UDP 443 拦截。是否继续？",
    'req.mitmRegenerateConfirm': "这会替换本地根证书。只信任旧证书的客户端将无法建立新的解密连接，确定继续？",
    'req.mitmRefresh': "放弃编辑并重新读取",
    'req.mitmCaInvalid': "本地 CA 无效或丢失，请恢复文件或重新生成。",
    'req.mitmTrustUnknown': "证书文件有效，尚未验证客户端是否信任。",
    'req.httpFirstOnly': "仅显示该连接的首笔请求与响应。",
    'req.httpIncomplete': "正文尚未收齐或传输中断。",
    'req.httpBodyOmitted': "采集时已关闭正文预览。",
    'req.httpHeadersTruncated': "头部超出预览上限，仅显示部分内容。",
    'req.httpDecodeFailed': "正文解码失败，预览可能不完整。",
    'req.httpRequestTruncated': "请求正文预览已截断。",
    'req.httpRequestBinary': "二进制请求体，已跳过文本预览。",
    'req.curlSafe': "cURL 仅包含基本请求头，分享前请检查正文。",
    'req.curlUnavailable': "请求含有敏感信息、已脱敏或无法完整还原，已禁用 cURL。",
    'req.noResBody': "暂无响应体预览"
  },
  'zh-TW': {
    'req.programRule': "按程式設定規則",
    'req.programRequest': "為所屬程式設定規則",
    'req.programName': "搜尋或輸入執行檔名稱",
    'req.programNext': "選擇出站",
    'req.programBrowse': "瀏覽程式檔案…",
    'req.programRefresh': "重新整理程序清單",
    'req.programInvalid': "此檔名無法寫成單一程式規則。",
    'req.programLoading': "正在讀取執行中的程式…",
    'req.programLoadError': "無法讀取程序清單。可重新整理、瀏覽檔案或輸入程式名稱。",
    'req.programBrowseError': "無法開啟或讀取所選程式檔案，可改為輸入檔名。",
    'req.programRunning': "執行中的程式",
    'req.programEmpty': "沒有符合的程序；未啟動的程式也可按檔名新增。",
    'req.programScope': "規則按檔名比對，不區分 PID 或安裝路徑，同名程式都會符合。僅適用於已接管且能辨識所屬程式的新連線；不使用系統代理的程式可能需要啟用 TUN。",
    'flow.records': "通訊記錄",
    'flow.tab.map': "拓撲",
    'flow.tab.records': "請求",
    'hint.flows': "即時通訊記錄、請求與回應報文、DNS 應答及分流拓撲",
    'nav.flows': "通訊",
    'ov.lim.h.flowsIdle': "通訊記錄只在檢視時記錄",
    'ov.lim.h.flowsModeOff': "通訊記錄在設定中設為關閉",
    'ov.lim.h.flowsOff': "通訊記錄目前關閉",
    'settings.recordFlows': "通訊記錄",
    'activity.requestsTab': "請求",
    'req.sidebarLabel': "請求篩選導覽",
    'req.groupMode': "聚合維度",
    'req.byClient': "按用戶端",
    'req.byHost': "按主機名",
    'req.allClients': "全部用戶端",
    'req.allHosts': "全部主機",
    'req.hasFailedHint': "包含失敗或被攔截的請求",
    'req.searchPlaceholder': "搜尋網域、程序、規則、IP 或錯誤…",
    'req.stateActive': "進行中",
    'req.stateDone': "已完成",
    'req.stateError': "異常/攔截",
    'req.allProtocols': "全部協定",
    'req.pause': "暫停",
    'req.resume': "繼續",
    'req.clear': "清空",
    'req.clearedToast': "已清空請求記錄",
    'req.loading': "正在載入請求記錄…",
    'req.empty': "暫無請求記錄，產生代理或直連流量後將在此即時顯示。",
    'req.emptyFiltered': "沒有符合目前篩選條件的請求記錄。",
    'req.colTime': "時間",
    'req.colClient': "用戶端",
    'req.colPolicy': "策略",
    'req.colUp': "上傳",
    'req.colDown': "下載",
    'req.colDuration': "時長",
    'req.colMethod': "方法",
    'req.inspectorLabel': "請求詳情檢視",
    'req.tabGeneral': "一般",
    'req.tabTiming': "計時 & 診斷",
    'req.tabDns': "DNS 回應",
    'req.tabHttp': "請求 & 回應",
    'req.copyJson': "複製診斷 JSON（不含內文）",
    'req.copiedJson': "已複製診斷 JSON",
    'req.addLanDirect': "內網直通",
    'req.modeGlobal': "全域模式",
    'req.modeDirect': "直連模式",
    'req.modeRule': "規則模式",
    'req.httpLoading': "正在讀取回應與 DNS 詳情…",
    'req.httpEncryptedTitle': "HTTPS / TLS 加密傳輸",
    'req.httpEncryptedHint': "目前為端對端加密通道轉發，未啟用根憑證解密（MITM），因此無法讀取加密後的狀態碼、Header 與回應內容。你可在上方「一般」與「DNS 回應」查看連線中繼資料與 DNS 應答；明文 HTTP 請求可直接在此預覽。",
    'req.httpNoPayloadTitle': "暫無 HTTP 報文預覽",
    'req.httpNoPayloadHint': "該協定為非明文 HTTP 流量或未經過 HTTP 代理入站（如 SOCKS5 / TUN 原始 TCP/UDP 轉發），僅保留連線與路由中繼資料。",
    'req.httpRequestSection': "請求",
    'req.httpResponseSection': "回應",
    'req.httpBodyLabel': "回應內容預覽",
    'req.httpBodyBinary': "二進位內容（{bytes} 位元組），已略過文字預覽。",
    'req.httpBodyTruncated': "預覽已截斷（已接收 {bytes} 位元組）",
    'req.httpHeadersRedacted': "Authorization / Cookie / Set-Cookie 等敏感標頭已自動脫敏。",
    'req.dnsEmpty': "未檢索到該網域的近期 DNS 查詢記錄（可能為直連 IP 或命中系統快取）。",
    'req.dnsCached': "快取",
    'req.dnsAnswers': "應答記錄",
    'req.dnsNoAnswers': "無記錄 (NODATA)",
    'req.recomputed': "重算",
    'req.colStatus': "狀態",
    'req.mitmBtn': "HTTPS 解密",
    'req.mitmActiveBtn': "解密已啟用 ({n})",
    'req.mitmModalTitle': "HTTPS / TLS 解密抓包（MITM）",
    'req.mitmEnable': "啟用指定網域 HTTPS 解密",
    'req.mitmEnableHint': "預設關閉。僅對白名單內網域終止並重新簽發 TLS 憑證，其餘 HTTPS 流量保持端對端透傳。",
    'req.mitmHostsLabel': "解密網域白名單（每行一個）",
    'req.mitmHostsPlaceholder': "api.example.com\n*.verydao.com\n（支援精確網域、*.萬用字元 或 *）",
    'req.mitmExcludeLabel': "排除網域（選填，每行一個）",
    'req.mitmExcludePlaceholder': "bank.example.com\n*.apple.com",
    'req.mitmCaptureBodies': "擷取請求與回應內容預覽（自動解壓 gzip / deflate / zstd）",
    'req.mitmMaxBody': "單筆內文上限",
    'req.mitmCaTitle': "LemonVPN 本機 CA 根憑證",
    'req.mitmCaNotReady': "尚未產生可用的本機 CA 憑證。",
    'req.mitmCaDownload': "下載 CA 憑證 (.crt)",
    'req.mitmCaRegenerate': "重新產生 CA",
    'req.mitmCaRegenerated': "已重新產生根憑證，請在系統中重新信任新憑證",
    'req.mitmTrustGuide': "系統信任指令參考：",
    'req.mitmSaved': "已儲存 HTTPS 解密設定",
    'req.mitmEnableDomainBtn': "開啟此網域解密",
    'req.mitmDecryptedBadge': "已解密",
    'req.mitmDecompressedBadge': "已解壓 ({enc})",
    'req.reqBodyLabel': "請求內容預覽",
    'req.copyCurl': "複製 cURL",
    'req.copiedCurl': "已複製 cURL 指令",
    'req.copyBody': "複製內容",
    'req.copiedBody': "已複製內容",
    'req.viewPretty': "格式化",
    'req.viewRaw': "原始",
    'req.saveBtn': "儲存",
    'req.cardProtocolClient': "接入與用戶端",
    'req.cardTraffic': "流量與耗時",
    'req.cardPolicyRule': "策略與命中規則",
    'req.cardRemote': "遠端位址與主機",
    'req.remoteIpLabel': "遠端 IP",
    'req.relayServerLabel': "代理節點位址",
    'req.hostLabel': "主機名",
    'req.blockedDiagnosisTitle': "已被分流規則攔截",
    'req.failedDiagnosisTitle': "連線撥號或轉發失敗",
    'req.failedNoDetail': "連線異常中斷（未傳回額外錯誤文字）",
    'req.stageDecision': "1 · 規則與 DNS 判定",
    'req.stageDial': "2 · 出站撥號交握",
    'req.stageLifecycle': "3 · 傳輸生命週期",
    'req.dialSkippedBlocked': "已攔截（未發起撥號）",
    'req.localSystem': "本機系統",
    'req.resizeInspector': "拖曳調整詳情面板高度（連點重設）",
    'req.httpQuicTitle': "QUIC / HTTP/3 流量",
    'req.httpQuicHint': "此 UDP 連線不提供 HTTP 內文預覽。用戶端是否改用 TCP 取決於其實作。",
    'req.httpEncryptedNotInListHint': "目前網域不在解密允許清單內。",
    'req.mitmSetupGlobalBtn': "開啟全域 HTTPS 解密 (*)",
    'req.mitmInstallReminder': "需先下載並信任根憑證才能解密 HTTPS 內容",
    'req.mitmStep1': "1. 點擊「下載 CA 憑證 (.crt)」產生並儲存 LemonVPN 根憑證。",
    'req.mitmStep2': "2. 連點安裝或在管理員終端執行下方信任命令，將憑證匯入受信任的根憑證授權單位。",
    'req.mitmStep3': "3. 在允許清單填入獲准檢查的網域，開啟解密並儲存。設定對新連線生效。",
    'req.mitmCopyCmd': "複製命令",
    'req.mitmCmdCopied': "已複製憑證信任命令",
    'req.mitmAddWildcardBtn': "新增全部 (*)",
    'req.mitmBlockQuic': "攔截符合網域的 UDP 443 流量（用戶端可能改用 TCP）",
    'req.mitmUnconfiguredBtn': "解密未設定 (0)",
    'req.httpEncryptedPreexistingHint': "此網域符合目前設定，但此連線沒有 HTTP 預覽。請檢查交握狀態、用戶端信任和連線建立時間。",
    'req.httpSplitView': "並排",
    'req.reqHeadersLabel': "請求標頭 ({n})",
    'req.resHeadersLabel': "回應標頭 ({n})",
    'req.noReqBody': "暫無請求內文預覽",
    'req.mitmTooMany': "每個清單最多 256 行，請精簡後再儲存。",
    'req.mitmBadPattern': "網域格式無效。請填寫網域、*.example.com 或單獨的 *，不要填寫網址、IP、連接埠或本機網域。",
    'req.mitmLimit': "每個清單最多 256 行。*.example.com 同時符合根網域與子網域，排除規則優先。",
    'req.mitmLanExcluded': "區域網路共享或無法確認來自本機的連線不參與 HTTPS 解密。",
    'req.mitmUnsupportedTarget': "僅支援以網域連線的 TCP 443。其他連接埠、IP 和本機網域不適用。",
    'req.mitmUnavailable': "目前引擎不支援 HTTPS 解密。",
    'req.mitmExcluded': "網域已符合排除清單，將維持加密轉送。",
    'req.mitmLoadFailed': "未取得完整的解密設定，請重新讀取。",
    'req.mitmLoading': "正在讀取解密設定…",
    'req.mitmNeedsAttention': "檢查解密設定",
    'req.mitmReset': "重設解密設定",
    'req.mitmResetConfirm': "這會覆蓋損壞的解密設定，清空兩個網域清單，並關閉解密、內文擷取和 UDP 443 攔截。是否繼續？",
    'req.mitmRegenerateConfirm': "這會替換本機根憑證。只信任舊憑證的用戶端將無法建立新的解密連線，確定繼續？",
    'req.mitmRefresh': "放棄編輯並重新讀取",
    'req.mitmCaInvalid': "本機 CA 無效或遺失，請復原檔案或重新產生。",
    'req.mitmTrustUnknown': "憑證檔案有效，尚未確認用戶端是否信任。",
    'req.httpFirstOnly': "僅顯示此連線的首筆請求與回應。",
    'req.httpIncomplete': "內文尚未收齊或傳輸中斷。",
    'req.httpBodyOmitted': "擷取時已關閉內文預覽。",
    'req.httpHeadersTruncated': "標頭超出預覽上限，僅顯示部分內容。",
    'req.httpDecodeFailed': "內文解碼失敗，預覽可能不完整。",
    'req.httpRequestTruncated': "請求內文預覽已截斷。",
    'req.httpRequestBinary': "二進位請求內文，已略過文字預覽。",
    'req.curlSafe': "cURL 僅包含基本請求標頭，分享前請檢查內文。",
    'req.curlUnavailable': "請求含有敏感資訊、已遮罩或無法完整還原，已停用 cURL。",
    'req.noResBody': "暫無回應內文預覽"
  },
  en: {
    'req.programRule': "Rule by program",
    'req.programRequest': "Rule for this program",
    'req.programName': "Search or enter an executable name",
    'req.programNext': "Choose outbound",
    'req.programBrowse': "Browse for executable…",
    'req.programRefresh': "Refresh processes",
    'req.programInvalid': "This filename cannot be represented as one program rule.",
    'req.programLoading': "Reading running programs…",
    'req.programLoadError': "Could not list running programs. Refresh, browse for a file, or enter its name.",
    'req.programBrowseError': "Could not open or read the executable. Enter the filename instead.",
    'req.programRunning': "Running programs",
    'req.programEmpty': "No matching processes. You can enter a filename even if the program is not running.",
    'req.programScope': "Matches by filename, not PID or installation path, including other programs with the same name. Only new connections captured and attributed to the program are affected. Programs that ignore the system proxy may require TUN.",
    'flow.records': "Traffic records",
    'flow.tab.map': "Topology",
    'flow.tab.records': "Requests",
    'hint.flows': "Live traffic records, request/response bodies, DNS replies and topology",
    'nav.flows': "Traffic",
    'ov.lim.h.flowsIdle': "Traffic is recorded only while viewed",
    'ov.lim.h.flowsModeOff': "Traffic recording is set to Off in Settings",
    'ov.lim.h.flowsOff': "Traffic recording is off",
    'settings.recordFlows': "Traffic recording",
    'activity.requestsTab': "Requests",
    'req.sidebarLabel': "Request filters",
    'req.groupMode': "Group by",
    'req.byClient': "By Client",
    'req.byHost': "By Host",
    'req.allClients': "All Clients",
    'req.allHosts': "All Hosts",
    'req.hasFailedHint': "Includes failed or blocked requests",
    'req.searchPlaceholder': "Filter domain, app, rule, IP or error…",
    'req.stateActive': "Active",
    'req.stateDone': "Completed",
    'req.stateError': "Failed / Blocked",
    'req.allProtocols': "All Protocols",
    'req.pause': "Pause",
    'req.resume': "Resume",
    'req.clear': "Clear",
    'req.clearedToast': "Cleared request history",
    'req.loading': "Loading requests…",
    'req.empty': "No requests recorded yet. New proxied and direct requests will appear here live.",
    'req.emptyFiltered': "No requests match the current filters.",
    'req.colTime': "Time",
    'req.colClient': "Client",
    'req.colPolicy': "Policy",
    'req.colUp': "Upload",
    'req.colDown': "Download",
    'req.colDuration': "Duration",
    'req.colMethod': "Method",
    'req.inspectorLabel': "Request inspector",
    'req.tabGeneral': "General",
    'req.tabTiming': "Timing & Log",
    'req.tabDns': "DNS Reply",
    'req.tabHttp': "Req & Res",
    'req.copyJson': "Copy diagnostic JSON without bodies",
    'req.copiedJson': "Copied JSON diagnostics",
    'req.addLanDirect': "LAN Direct",
    'req.modeGlobal': "Global",
    'req.modeDirect': "Direct",
    'req.modeRule': "Rule",
    'req.httpLoading': "Loading response & DNS details…",
    'req.httpEncryptedTitle': "HTTPS / TLS encrypted tunnel",
    'req.httpEncryptedHint': "End-to-end encrypted traffic is tunneled without TLS MITM decryption, so status codes, headers and bodies cannot be read. Inspect connection metadata in General and DNS answers in DNS Reply. Plain HTTP requests are previewed here automatically.",
    'req.httpNoPayloadTitle': "No HTTP payload preview",
    'req.httpNoPayloadHint': "This flow is not plain HTTP forwarded through the HTTP proxy inbound (e.g. raw SOCKS5 or TUN TCP/UDP). Connection and routing metadata remain available.",
    'req.httpRequestSection': "Request",
    'req.httpResponseSection': "Response",
    'req.httpBodyLabel': "Response body preview",
    'req.httpBodyBinary': "Binary payload ({bytes} bytes); text preview skipped.",
    'req.httpBodyTruncated': "Preview truncated ({bytes} bytes received)",
    'req.httpHeadersRedacted': "Sensitive headers (Authorization, Cookie, Set-Cookie) are redacted.",
    'req.dnsEmpty': "No recent DNS query records found for this domain (literal IP or cached).",
    'req.dnsCached': "Cached",
    'req.dnsAnswers': "Answers",
    'req.dnsNoAnswers': "No records (NODATA)",
    'req.recomputed': "Recomputed",
    'req.colStatus': "Status",
    'req.mitmBtn': "HTTPS Decrypt",
    'req.mitmActiveBtn': "Inspection enabled ({n})",
    'req.mitmModalTitle': "HTTPS / TLS Decryption (MITM)",
    'req.mitmEnable': "Enable HTTPS decryption for allowlisted hosts",
    'req.mitmEnableHint': "Off by default. Only domains matched below are terminated with your local Root CA; all other HTTPS traffic stays end-to-end encrypted.",
    'req.mitmHostsLabel': "Decrypt host allowlist (one per line)",
    'req.mitmHostsPlaceholder': "api.example.com\n*.verydao.com\n(Supports exact host, *.wildcard or *)",
    'req.mitmExcludeLabel': "Exclude hosts (optional, one per line)",
    'req.mitmExcludePlaceholder': "bank.example.com\n*.apple.com",
    'req.mitmCaptureBodies': "Capture request & response body previews (auto gzip / deflate / zstd decode)",
    'req.mitmMaxBody': "Max body size",
    'req.mitmCaTitle': "LemonVPN Local Root CA",
    'req.mitmCaNotReady': "No local CA certificate is available yet.",
    'req.mitmCaDownload': "Download CA (.crt)",
    'req.mitmCaRegenerate': "Regenerate CA",
    'req.mitmCaRegenerated': "Root CA regenerated; trust the new certificate on your OS",
    'req.mitmTrustGuide': "OS trust commands:",
    'req.mitmSaved': "Saved HTTPS decryption settings",
    'req.mitmEnableDomainBtn': "Decrypt this host",
    'req.mitmDecryptedBadge': "Decrypted",
    'req.mitmDecompressedBadge': "Decoded ({enc})",
    'req.reqBodyLabel': "Request body preview",
    'req.copyCurl': "Copy cURL",
    'req.copiedCurl': "Copied cURL command",
    'req.copyBody': "Copy body",
    'req.copiedBody': "Copied body",
    'req.viewPretty': "Pretty",
    'req.viewRaw': "Raw",
    'req.saveBtn': "Save",
    'req.cardProtocolClient': "Inbound & Client",
    'req.cardTraffic': "Traffic & Duration",
    'req.cardPolicyRule': "Policy & Matched Rule",
    'req.cardRemote': "Remote Endpoint",
    'req.remoteIpLabel': "Remote IP",
    'req.relayServerLabel': "Proxy Server",
    'req.hostLabel': "Hostname",
    'req.blockedDiagnosisTitle': "Blocked by routing rule",
    'req.failedDiagnosisTitle': "Dial or relay failure",
    'req.failedNoDetail': "Connection terminated unexpectedly",
    'req.stageDecision': "1 · Rule & DNS Decision",
    'req.stageDial': "2 · Outbound Dial",
    'req.stageLifecycle': "3 · Connection Lifecycle",
    'req.dialSkippedBlocked': "Blocked (dial skipped)",
    'req.localSystem': "Local System",
    'req.resizeInspector': "Drag to resize inspector pane (double-click to reset)",
    'req.httpQuicTitle': "QUIC / HTTP/3 traffic",
    'req.httpQuicHint': "This UDP connection has no HTTP body preview. TCP fallback depends on the client.",
    'req.httpEncryptedNotInListHint': "The current domain is outside the inspection allowlist.",
    'req.mitmSetupGlobalBtn': "Enable global HTTPS decrypt (*)",
    'req.mitmInstallReminder': "Download and trust the Root CA before decrypting HTTPS",
    'req.mitmStep1': "1. Click \"Download CA (.crt)\" to generate and save the LemonVPN Root CA.",
    'req.mitmStep2': "2. Install and trust it in your OS root certificate store (or run the command below).",
    'req.mitmStep3': "3. List only authorized domains, enable inspection and save. Changes apply to new connections.",
    'req.mitmCopyCmd': "Copy command",
    'req.mitmCmdCopied': "Copied trust command",
    'req.mitmAddWildcardBtn': "Add all (*)",
    'req.mitmBlockQuic': "Block UDP 443 for matched domains. Clients may retry over TCP.",
    'req.mitmUnconfiguredBtn': "MITM unset (0)",
    'req.httpEncryptedPreexistingHint': "The domain matches current settings. No HTTP preview is available. Check handshake status, client trust and connection start time.",
    'req.httpSplitView': "Split",
    'req.reqHeadersLabel': "Request headers ({n})",
    'req.resHeadersLabel': "Response headers ({n})",
    'req.noReqBody': "No request body preview",
    'req.mitmTooMany': "Each list accepts up to 256 entries. Remove extra entries before saving.",
    'req.mitmBadPattern': "Use DNS names, *.example.com, or * alone. URLs, IPs, ports and local names are unsupported.",
    'req.mitmLimit': "Up to 256 entries per list. *.example.com includes the base domain and subdomains. Exclusions take priority.",
    'req.mitmLanExcluded': "LAN sharing and connections of unconfirmed local origin are excluded from HTTPS inspection.",
    'req.mitmUnsupportedTarget': "Inspection requires a DNS name on TCP port 443. Other ports, IP addresses and local names are excluded.",
    'req.mitmUnavailable': "This engine does not support HTTPS inspection.",
    'req.mitmExcluded': "This domain matches an exclusion. Traffic stays encrypted.",
    'req.mitmLoadFailed': "Could not load the complete inspection settings. Please retry.",
    'req.mitmLoading': "Loading inspection settings…",
    'req.mitmNeedsAttention': "Check inspection settings",
    'req.mitmReset': "Reset inspection settings",
    'req.mitmResetConfirm': "Overwrite the damaged configuration, clear both domain lists and disable inspection, body capture and UDP 443 blocking?",
    'req.mitmRegenerateConfirm': "Replace the local root certificate? Clients that only trust the old root will reject new inspected connections.",
    'req.mitmRefresh': "Discard edits and reload",
    'req.mitmCaInvalid': "Local CA is invalid or missing. Restore the files or regenerate it.",
    'req.mitmTrustUnknown': "The certificate files are valid. Client trust has not been checked.",
    'req.httpFirstOnly': "Only the first request and response on this connection are shown.",
    'req.httpIncomplete': "Body is still arriving or the transfer ended early.",
    'req.httpBodyOmitted': "Body capture was off for this request.",
    'req.httpHeadersTruncated': "Headers exceeded the preview limit. Only part is shown.",
    'req.httpDecodeFailed': "Body decoding failed. Preview may be incomplete.",
    'req.httpRequestTruncated': "Request body preview truncated.",
    'req.httpRequestBinary': "Binary request body. Text preview skipped.",
    'req.curlSafe': "cURL includes only basic headers. Review the body before sharing.",
    'req.curlUnavailable': "cURL unavailable for sensitive, redacted or incomplete requests.",
    'req.noResBody': "No response body preview"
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
  let text = readFileSync(clientPath, 'utf8');
  if (!text.includes('|flows|')) {
    const anchor = '|dns\\/';
    if (!text.includes(anchor)) {
      throw new Error('Cannot locate dns allowlist anchor in src/api/client.ts');
    }
    text = text.replace(anchor, '|flows|mitm(?:\\/ca(?:\\/regenerate|\\.crt))?|dns\\/');
  } else if (!text.includes('|mitm(?:\\/ca(?:\\/regenerate|\\.crt))?')) {
    text = text.replace('|flows|', '|flows|mitm(?:\\/ca(?:\\/regenerate|\\.crt))?|');
  }
  if (!text.includes("path === '/api/v1/mitm/ca.crt'")) {
    const retAnchor = '      return data(await runtimeClient[method](path, {body, signal})) as T;';
    if (!text.includes(retAnchor)) {
      throw new Error('Cannot locate rulesRuntime return anchor in src/api/client.ts');
    }
    text = text.replace(
      retAnchor,
      `      if (path === '/api/v1/mitm/ca.crt' && method === 'GET') {\n        const res = await client.GET(path as never, {signal, parseAs: 'text', headers: {Accept: 'application/x-x509-ca-cert'}} as never);\n        return data(res) as T;\n      }\n${retAnchor}`
    );
  }
  writeFileSync(clientPath, text, 'utf8');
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

// Digests of earlier generated workbenches, including the HTTPS inspector.
// Only replace a known generated file. A locally edited file must survive prepare.
const previousFiles = {
  'src/ui/styles/requests.css': [
    'eaf143d399191e305bb48f8289f2d3c0b4b33bcfd8bd30f120da982868b140ee',
    'e78239952f73ba086aa8f173459da63c4b6044599e24f725f2ffe18af9b138ef',
    'd89d3d363663b1ec62bba818891359b7ddb441fb3b8e94ffdd0030275a49078a'
  ],
  'src/features/requests/ProgramRulePicker.tsx': [
    '95a3d81e8cd281572eec2fdf9eb6616decdfd36ec928d26c76597da9d58d506e'
  ],
  'src/features/requests/requestsView.ts': [
    'b2c7fc51233fa0d78536671fc067eaa50d897fcab11e838932833ffeb9eb07cd',
    'c279f143544d7299a8e8b82ac2fc8e60f9d06b675271cab306817fb46b2a42a5',
    '64b2f071ab451c799f212958ea0c605e8c6228cecc6b0d071d8d0513fb310e50'
  ],
  'src/features/requests/requestsView.test.ts': [
    '0829703d8e7b87cd7d7d7bc4d769e80731a7981b265735b1b7ff7f668ce338cd',
    '9b997d037a75ed1a37b9d827af0c159e2263607c40760bf03ab03ac039e70ae2',
    '10bee7d057ca1c50536a76b132e313ea7aa2c828a73ad5b8478badee37bb21bf'
  ],
  'src/features/requests/Requests.tsx': [
    '9ab8cce5b789c1a1a9c5b4849ae09df19d18c6eed8d72ebdfa73d6362b639e17',
    'ba32e668c9d037409ee096f3376c6a33fb176f396c7cd6c06f76c656a5539320',
    '31c7bf5e8f07b642ce8fc871135d6146db8226c7d9abaffb0e911f893e4ea884',
    '2aacf1f07986e1c29528632b36b39005f51c4e7e8b6da6e097d63a89db01b2f6'
  ]
};

export function requestsPatchApplied(directory) {
  return git(directory, ['--reverse', '--check']).status === 0;
}

export function prepareRequestSources(directory) {
  if (requestsPatchApplied(directory)) return;
  const staging = mkdtempSync(join(tmpdir(), 'lemonvpn-requests-'));
  try {
    const applied = git(staging, ['--whitespace=nowarn']);
    if (applied.error || applied.status !== 0) throw new Error(`Cannot stage Requests workbench.\n${applied.stderr ?? ''}`);
    const pending = [];
    for (const file of [...Object.keys(previousFiles), ...['mitmView.ts', 'programRule.ts', 'programRule.test.ts'].map(name => 'src/features/requests/' + name)]) {
      const target = join(directory, file);
      const next = readFileSync(join(staging, file), 'utf8').replaceAll('\r\n', '\n');
      const stat = lstatSync(target, {throwIfNoEntry: false});
      if (stat) {
        if (!stat.isFile()) throw new Error(`Not a regular file: ${file}`);
        const existing = readFileSync(target, 'utf8').replaceAll('\r\n', '\n');
        if (next === existing) continue;
        if (!previousFiles[file]?.includes(createHash('sha256').update(existing).digest('hex'))) {
          throw new Error(`Requests workbench has local changes in ${file}. Merge them with ${patch} before building.`);
        }
      }
      pending.push({target, next});
    }
    // Validate all files before changing any part of a partially applied workbench.
    for (const {target, next} of pending) {
      mkdirSync(dirname(target), {recursive: true});
      writeFileSync(target, next, 'utf8');
    }
  } finally {
    rmSync(staging, {recursive: true, force: true});
  }
}

export function prepareRequests(directory) {
  prepareRequestSources(directory);
  const programPatch = resolve(dirname(patch), 'doona-lemonvpn-program-seed.patch');
  if (existsSync(join(directory, 'src/features/shared/rule.ts')) && git(directory, ['--reverse', '--check'], programPatch).status !== 0) {
    const result = git(directory, ['--whitespace=nowarn'], programPatch);
    if (result.status !== 0) throw new Error(`Cannot prepare program rules.\n${result.stderr}`);
  }
  // Rules and ResourceTrace already include the rules/DNS and group editor patches.
  // Apply this last layer in one git operation, preserving unrelated local edits.
  if (existsSync(join(directory, 'src/features/rules/Rules.tsx')) && git(directory, ['--reverse', '--check'], tracePatch).status !== 0) {
    const applied = git(directory, ['--whitespace=nowarn'], tracePatch);
    if (applied.error || applied.status !== 0) throw new Error(`Cannot apply the flow trace form patch.\n${applied.stderr ?? ''}`);
  }
  ensureLocales(directory);
  ensureClientFlowsRoute(directory);
  ensureActivityHub(directory);
  ensureFlowsRecordsUnified(directory);
  ensureConnectionsJumpToRequests(directory);
}
