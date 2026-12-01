//! Subscription and inline-node providers.
//!
//! The managed configuration is still `config.dae`: providers live beside it in
//! `providers.conf` and their nodes are merged into the node table at build
//! time, so groups and rules see them without rewriting the source file. Each
//! provider keeps its nodes as share links, which is also the cache: a provider
//! created with `cache: false` drops them at startup and must be refreshed.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs;
use std::path::PathBuf;
use std::sync::{Mutex, MutexGuard, OnceLock};
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use crate::base64;
use crate::config;
use crate::fetch;
use crate::json;
use crate::probes;
use crate::share::{self, Share};
use crate::state;

pub(crate) const STORE_FILE: &str = "providers.conf";
const STORE_HEADER: &str = "lemonvpn-providers 1";
const INLINE: &str = "inline";
const DEFAULT_USER_AGENT: &str = "LemonVPN/0.1";
const DEFAULT_INTERVAL: u64 = 3600;
const MAX_URL: usize = 4096;
const MAX_LINK: usize = 8192;
const MAX_SUBSCRIPTION_BYTES: usize = 8 * 1024 * 1024;
const MAX_INACTIVE_ALIASES: usize = 512;
const MAX_PAGE: usize = 100;
const MAX_INTERVAL: u64 = 31_536_000;
/// How often the automatic refresh checks whether a provider is due.
const SCHEDULER_TICK: Duration = Duration::from_secs(60);

#[derive(Clone, Debug, Default)]
pub struct Traffic {
    pub upload: Option<u64>,
    pub download: Option<u64>,
    pub total: Option<u64>,
}

#[derive(Clone, Debug)]
pub struct Provider {
    pub name: String,
    /// `subscription` or `inline`.
    pub kind: &'static str,
    pub url: Option<String>,
    pub update_interval: u64,
    pub user_agent: String,
    pub cache: bool,
    pub nodes: Vec<Share>,
    // Persist the legacy routing name against the link's identity, including while absent.
    aliases: BTreeMap<String, NodeAlias>,
    /// Legacy link exclusions apply to every occurrence of a link.
    excluded: HashSet<String>,
    /// New exclusions identify a single subscription alias.
    excluded_aliases: HashSet<String>,
    pub updated_at: Option<SystemTime>,
    pub expires_at: Option<SystemTime>,
    pub traffic: Option<Traffic>,
    /// `ok`, `stale` or `error`.
    pub status: &'static str,
    pub last_error: Option<(String, String)>,
    /// A refresh is queued or running; never persisted.
    pub refreshing: bool,
}

#[derive(Clone, Debug)]
struct NodeAlias {
    name: String,
    order: usize,
}

impl Provider {
    fn subscription(
        name: String,
        url: String,
        update_interval: u64,
        user_agent: String,
        cache: bool,
    ) -> Self {
        Provider {
            name,
            kind: "subscription",
            url: Some(url),
            update_interval,
            user_agent,
            cache,
            nodes: Vec::new(),
            aliases: BTreeMap::new(),
            excluded: HashSet::new(),
            excluded_aliases: HashSet::new(),
            updated_at: None,
            expires_at: None,
            traffic: None,
            status: "stale",
            last_error: None,
            refreshing: false,
        }
    }

    fn claim_refresh(&mut self) -> Option<RefreshRequest> {
        if self.kind != "subscription" || self.refreshing {
            return None;
        }
        let request = RefreshRequest {
            name: self.name.clone(),
            url: self.url.clone()?,
            user_agent: self.user_agent.clone(),
        };
        self.refreshing = true;
        Some(request)
    }
}

struct RefreshRequest {
    name: String,
    url: String,
    user_agent: String,
}

static STORE: OnceLock<Mutex<Vec<Provider>>> = OnceLock::new();

fn store() -> MutexGuard<'static, Vec<Provider>> {
    STORE
        .get_or_init(|| Mutex::new(load()))
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

fn store_path() -> PathBuf {
    config::data_dir().join(STORE_FILE)
}

fn load() -> Vec<Provider> {
    let Ok(text) = fs::read_to_string(store_path()) else {
        return Vec::new();
    };
    let mut providers: Vec<Provider> = Vec::new();
    for line in text.lines() {
        let fields: Vec<&str> = line.split(' ').collect();
        match fields.first() {
            Some(&"p") if fields.len() >= 14 => {
                let kind = match fields[2] {
                    "subscription" => "subscription",
                    "inline" => "inline",
                    _ => continue,
                };
                providers.push(Provider {
                    name: fields[1].to_owned(),
                    kind,
                    url: decode_field(fields[3]),
                    update_interval: fields[4].parse().unwrap_or(DEFAULT_INTERVAL),
                    user_agent: decode_field(fields[5])
                        .unwrap_or_else(|| DEFAULT_USER_AGENT.to_owned()),
                    cache: fields[6] == "1",
                    nodes: Vec::new(),
                    aliases: BTreeMap::new(),
                    excluded: HashSet::new(),
                    excluded_aliases: HashSet::new(),
                    updated_at: unix_field(fields[7]),
                    expires_at: unix_field(fields[8]),
                    status: match fields[9] {
                        "ok" => "ok",
                        "error" => "error",
                        _ => "stale",
                    },
                    last_error: decode_field(fields[10]).zip(decode_field(fields[11])),
                    traffic: Some(Traffic {
                        upload: fields[12].parse().ok(),
                        download: fields[13].parse().ok(),
                        total: fields.get(14).and_then(|value| value.parse().ok()),
                    }),
                    refreshing: false,
                });
            }
            Some(&"n") if fields.len() >= 3 => {
                let Some(link) = decode_field(fields[2]) else {
                    continue;
                };
                let Some(provider) = providers.last_mut() else {
                    continue;
                };
                let mut parsed = match share::parse_stored(&link) {
                    Ok(parsed) => parsed,
                    Err(_) => continue,
                };
                parsed.name = decode_field(fields[1]);
                provider.nodes.push(parsed);
            }
            Some(&"a")
                if fields.len() == 4
                    && fields[1].len() == 64
                    && fields[1].bytes().all(|byte| byte.is_ascii_hexdigit()) =>
            {
                if let (Some(provider), Some(name), Ok(order)) = (
                    providers.last_mut(),
                    decode_field(fields[2]),
                    fields[3].parse(),
                ) {
                    provider
                        .aliases
                        .insert(fields[1].to_owned(), NodeAlias { name, order });
                }
            }
            Some(&("x" | "xa"))
                if fields.len() == 2
                    && fields[1].len() == 64
                    && fields[1].bytes().all(|byte| byte.is_ascii_hexdigit()) =>
            {
                if let Some(provider) = providers.last_mut() {
                    let exclusions = if fields[0] == "xa" {
                        &mut provider.excluded_aliases
                    } else {
                        &mut provider.excluded
                    };
                    exclusions.insert(fields[1].to_owned());
                }
            }
            _ => {}
        }
    }
    if providers
        .iter()
        .any(|provider| !provider.nodes.is_empty() && provider.aliases.is_empty())
    {
        allocate_aliases(&mut providers, &config::saved_node_names());
    }
    if compact_aliases(&mut providers) {
        if let Err(error) = save(&providers) {
            crate::logs::warn(
                "engine::providers",
                "Could not save compacted subscription aliases.",
                Some(crate::logs::fields(&[("error", &error)])),
            );
        }
    }
    for provider in &mut providers {
        // `cache: false` keeps nothing across restarts; the provider starts
        // stale and a refresh loads it again.
        if !provider.cache {
            provider.nodes.clear();
            provider.status = "stale";
            provider.traffic = None;
        }
        if provider.nodes.is_empty() && provider.status == "ok" {
            provider.status = "stale";
        }
    }
    providers
}

fn render(providers: &[Provider]) -> String {
    let mut text = String::from(STORE_HEADER);
    text.push('\n');
    for provider in providers {
        text.push_str(&format!(
            "p {} {} {} {} {} {} {} {} {} {} {} {} {} {}\n",
            provider.name,
            provider.kind,
            encode_field(provider.url.as_deref()),
            provider.update_interval,
            encode_field(Some(&provider.user_agent)),
            u8::from(provider.cache),
            unix(provider.updated_at),
            unix(provider.expires_at),
            provider.status,
            encode_field(provider.last_error.as_ref().map(|(code, _)| code.as_str())),
            encode_field(
                provider
                    .last_error
                    .as_ref()
                    .map(|(_, message)| message.as_str())
            ),
            number(provider.traffic.as_ref().and_then(|traffic| traffic.upload)),
            number(
                provider
                    .traffic
                    .as_ref()
                    .and_then(|traffic| traffic.download)
            ),
            number(provider.traffic.as_ref().and_then(|traffic| traffic.total)),
        ));
        for node in &provider.nodes {
            text.push_str(&format!(
                "n {} {}\n",
                encode_field(node.name.as_deref()),
                encode_field(Some(&node.link)),
            ));
        }
        for (identity, alias) in &provider.aliases {
            text.push_str(&format!(
                "a {identity} {} {}\n",
                encode_field(Some(&alias.name)),
                alias.order
            ));
        }
        for (record, exclusions) in [
            ("x", &provider.excluded),
            ("xa", &provider.excluded_aliases),
        ] {
            let mut keys: Vec<_> = exclusions.iter().collect();
            keys.sort();
            for key in keys {
                text.push_str(&format!("{record} {key}\n"));
            }
        }
    }
    text
}

fn encode_field(value: Option<&str>) -> String {
    match value {
        Some(value) if !value.is_empty() => base64::encode(value.as_bytes()),
        _ => "-".to_owned(),
    }
}

fn decode_field(value: &str) -> Option<String> {
    if value == "-" || value.is_empty() {
        return None;
    }
    base64::decode(value).and_then(|bytes| String::from_utf8(bytes).ok())
}

fn unix(value: Option<SystemTime>) -> String {
    value
        .and_then(|time| time.duration_since(UNIX_EPOCH).ok())
        .map(|duration| duration.as_secs().to_string())
        .unwrap_or_else(|| "-".to_owned())
}

fn unix_field(value: &str) -> Option<SystemTime> {
    value
        .parse::<u64>()
        .ok()
        .and_then(|seconds| UNIX_EPOCH.checked_add(Duration::from_secs(seconds)))
}

fn number(value: Option<u64>) -> String {
    value
        .map(|value| value.to_string())
        .unwrap_or_else(|| "-".to_owned())
}

fn save(providers: &[Provider]) -> Result<(), String> {
    crate::storage::FileTransaction::NodeDeletion
        .require_complete(&config::data_dir())
        .map_err(|error| error.to_string())?;
    crate::storage::write_atomic(&store_path(), render(providers).as_bytes())
        .map_err(|error| format!("订阅数据保存失败：{error}"))
}

fn save_removal(
    providers: &[Provider],
    sources: &[crate::storage::FileChange<'_>],
) -> Result<(), String> {
    let original = match fs::read(store_path()) {
        Ok(bytes) => Some(bytes),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
        Err(error) => return Err(error.to_string()),
    };
    let replacement = render(providers);
    let mut changes = Vec::with_capacity(sources.len() + 1);
    changes.push(crate::storage::FileChange {
        name: STORE_FILE,
        original: original.as_deref(),
        replacement: replacement.as_bytes(),
    });
    changes.extend_from_slice(sources);
    crate::storage::FileTransaction::NodeDeletion.commit(&config::data_dir(), &changes)
}

/// Merged provider nodes, named uniquely against `existing`. Called by the
/// configuration build while its lock is held; this takes the provider lock and
/// must never call back into `config`.
pub fn nodes(existing: &[String]) -> Vec<config::Node> {
    let mut store = store();
    // Seed old stores in their original order so existing rules and selections retain their target.
    allocate_aliases(&mut store, existing);
    collect_nodes(&store, existing)
}

fn identity(provider_kind: &str, node: &Share) -> String {
    if provider_kind == "inline" {
        return crate::sha256::hex(format!("{:?}\0{}", node.name, node.link).as_bytes());
    }
    crate::sha256::hex(node.link.as_bytes())
}

fn alias_key(occurrences: &mut HashMap<String, usize>, identity: String) -> String {
    let count = occurrences.entry(identity.clone()).or_default();
    let key = if *count == 0 {
        identity
    } else {
        crate::sha256::hex(format!("{identity}:{count}").as_bytes())
    };
    *count += 1;
    key
}

fn allocate_aliases(providers: &mut [Provider], existing: &[String]) {
    let mut taken: HashSet<String> = existing.iter().cloned().collect();
    taken.extend(
        providers
            .iter()
            .flat_map(|provider| provider.aliases.values().map(|alias| alias.name.clone())),
    );
    for provider in providers {
        let mut occurrences = HashMap::new();
        let mut order = provider
            .aliases
            .values()
            .map(|alias| alias.order)
            .max()
            .map_or(0, |previous| previous.saturating_add(1));
        for (index, node) in provider.nodes.iter().enumerate() {
            let key = alias_key(&mut occurrences, identity(provider.kind, node));
            provider.aliases.entry(key).or_insert_with(|| {
                let base = node
                    .name
                    .clone()
                    .unwrap_or_else(|| format!("{}-{}", provider.name, index + 1));
                let alias = NodeAlias {
                    name: unique(&base, &mut taken),
                    order,
                };
                order = order.saturating_add(1);
                alias
            });
        }
    }
}

fn compact_aliases(providers: &mut [Provider]) -> bool {
    if !providers
        .iter()
        .any(|provider| provider.aliases.len() > MAX_INACTIVE_ALIASES)
    {
        return false;
    }
    let protected_names = config::saved_alias_references();
    let mut changed = false;
    for provider in providers {
        changed |= trim_aliases(provider, &protected_names);
    }
    changed
}

fn trim_aliases(provider: &mut Provider, protected_names: &HashSet<String>) -> bool {
    if provider.aliases.len() <= MAX_INACTIVE_ALIASES {
        return false;
    }
    let mut occurrences = HashMap::new();
    let active: HashSet<_> = provider
        .nodes
        .iter()
        .map(|node| alias_key(&mut occurrences, identity(provider.kind, node)))
        .collect();
    let mut inactive: Vec<_> = provider
        .aliases
        .iter()
        .filter(|(key, alias)| {
            !active.contains(*key)
                && !protected_names.contains(&alias.name)
                && !provider.excluded.contains(*key)
                && !provider.excluded_aliases.contains(*key)
        })
        .map(|(key, alias)| (alias.order, key))
        .collect();
    if inactive.len() <= MAX_INACTIVE_ALIASES {
        return false;
    }
    inactive.sort_unstable();
    let count = inactive.len() - MAX_INACTIVE_ALIASES;
    let expired: Vec<_> = inactive.into_iter().take(count).map(|(_, key)| key.clone()).collect();
    for key in expired {
        provider.aliases.remove(&key);
    }
    true
}

fn active_nodes(provider: &Provider) -> impl Iterator<Item = (usize, String, &NodeAlias, &Share)> {
    let mut occurrences = HashMap::new();
    provider
        .nodes
        .iter()
        .enumerate()
        .filter_map(move |(index, node)| {
            let identity = identity(provider.kind, node);
            let key = alias_key(&mut occurrences, identity.clone());
            let alias = provider.aliases.get(&key)?;
            if provider.excluded.contains(&identity) || provider.excluded_aliases.contains(&key) {
                return None;
            }
            Some((index, key, alias, node))
        })
}

fn collect_nodes(store: &[Provider], existing: &[String]) -> Vec<config::Node> {
    let mut taken: HashSet<String> = existing.iter().cloned().collect();
    let mut nodes = Vec::new();
    for provider in store.iter() {
        let mut active: Vec<_> = active_nodes(provider).collect();
        active.sort_by_key(|(_, _, alias, _)| alias.order);
        for (_, _, alias, node) in active {
            if !taken.insert(alias.name.clone()) {
                continue;
            }
            nodes.push(config::Node {
                name: alias.name.clone(),
                protocol: node.protocol.clone(),
                host: node.host.clone(),
                port: node.port,
                username: None,
                password: None,
                link: Some(node.link.clone()),
                provider: Some(provider.name.clone()),
                subscription_tag: (provider.kind == "subscription").then(|| provider.name.clone()),
            });
        }
    }
    nodes
}

fn unique(base: &str, taken: &mut HashSet<String>) -> String {
    let base = base.trim();
    let base = if base.is_empty() { "node" } else { base };
    let mut name = base.to_owned();
    let mut index = 2;
    while !taken.insert(name.clone()) {
        name = format!("{base} #{index}");
        index += 1;
    }
    name
}

/// Starts the automatic refresh loop and loads the store eagerly.
pub fn start(shutdown: crate::runtime::Shutdown) -> thread::JoinHandle<()> {
    drop(store());
    thread::spawn(move || {
        while !shutdown.wait(SCHEDULER_TICK) {
            let now = SystemTime::now();
            let mut attempted = HashSet::new();
            loop {
                if shutdown.wait(Duration::ZERO) {
                    break;
                }
                let request = store().iter_mut().find_map(|provider| {
                    let due = provider.kind == "subscription"
                        && provider.update_interval > 0
                        && !provider.refreshing
                        && provider.url.is_some()
                        && provider.updated_at.map_or(true, |updated| {
                            now.duration_since(updated)
                                .map(|age| age.as_secs() >= provider.update_interval)
                                .unwrap_or(true)
                        });
                    if !due || attempted.contains(&provider.name) {
                        return None;
                    }
                    let request = provider.claim_refresh()?;
                    attempted.insert(provider.name.clone());
                    Some(request)
                });
                let Some(request) = request else { break };
                let name = request.name.clone();
                if let Err((code, _)) = fetch_provider(request) {
                    crate::logs::warn(
                        "engine::providers",
                        "Scheduled subscription refresh failed.",
                        Some(crate::logs::fields(&[
                            ("provider", name.as_str()),
                            ("code", code.as_str()),
                        ])),
                    );
                }
            }
        }
    })
}

// --- API ------------------------------------------------------------------

pub fn capabilities_json() -> String {
    format!(
        concat!(
            r#""providers":{{"available":true,"can_refresh":true,"can_manage":true,"#,
            r#""create_options":{{"update_interval":{interval},"user_agent":"{agent}","cache":true}},"#,
            r#""max_page_size":{page}}}"#
        ),
        interval = DEFAULT_INTERVAL,
        agent = DEFAULT_USER_AGENT,
        page = MAX_PAGE,
    )
}

pub fn list(
    limit: Option<u64>,
    cursor: Option<&str>,
) -> Result<String, (u16, &'static str, String)> {
    let limit = limit.unwrap_or(MAX_PAGE as u64);
    if limit == 0 || limit > MAX_PAGE as u64 {
        return Err((
            400,
            "invalid_request",
            format!("limit 必须在 1..={MAX_PAGE}"),
        ));
    }
    let offset = match cursor {
        None | Some("") => 0,
        Some(value) => value
            .parse::<usize>()
            .map_err(|_| (400, "invalid_request", "cursor 无效".to_owned()))?,
    };
    let store = store();
    let entries: Vec<String> = store
        .iter()
        .filter(|provider| provider.kind == "subscription" || !provider.nodes.is_empty())
        .skip(offset)
        .take(limit as usize)
        .map(provider_json)
        .collect();
    let next = offset + entries.len();
    let next_cursor = if next
        < store
            .iter()
            .filter(|provider| provider.kind == "subscription" || !provider.nodes.is_empty())
            .count()
    {
        format!("\"{next}\"")
    } else {
        "null".to_owned()
    };
    Ok(format!(
        r#"{{"providers":[{}],"next_cursor":{next_cursor}}}"#,
        entries.join(",")
    ))
}

pub fn one(id: &str) -> Option<String> {
    let store = store();
    store
        .iter()
        .find(|provider| {
            provider.name == id && (provider.kind == "subscription" || !provider.nodes.is_empty())
        })
        .map(provider_json)
}

fn redact_url(raw: &str) -> Option<String> {
    let parsed = url::Url::parse(raw).ok()?;
    if !matches!(parsed.scheme(), "http" | "https") || parsed.host_str().is_none() {
        return None;
    }
    Some(format!("{}/…", parsed.origin().ascii_serialization()))
}

fn provider_json(provider: &Provider) -> String {
    let traffic = match &provider.traffic {
        Some(traffic) => format!(
            r#"{{"upload_bytes":{},"download_bytes":{},"total_bytes":{}}}"#,
            uint64(traffic.upload),
            uint64(traffic.download),
            uint64(traffic.total)
        ),
        None => r#"{"upload_bytes":null,"download_bytes":null,"total_bytes":null}"#.to_owned(),
    };
    let last_error = match &provider.last_error {
        Some((code, message)) => format!(
            r#"{{"code":"{}","message":"{}"}}"#,
            json::escape(code),
            json::escape(message)
        ),
        None => "null".to_owned(),
    };
    format!(
        concat!(
            r#"{{"id":"{}","name":"{}","kind":"{}","url_redacted":{},"node_count":{},"#,
            r#""updated_at":{},"expires_at":{},"traffic":{traffic},"status":"{}","last_error":{last_error},"x-managed":true}}"#
        ),
        json::escape(&provider.name),
        json::escape(&provider.name),
        provider.kind,
        provider
            .url
            .as_deref()
            .and_then(redact_url)
            .map(|value| json::quoted(&value))
            .unwrap_or_else(|| "null".to_owned()),
        active_nodes(provider).count(),
        timestamp(provider.updated_at.filter(|time| *time > UNIX_EPOCH)),
        timestamp(provider.expires_at),
        provider.status,
        traffic = traffic,
        last_error = last_error,
    )
}

fn uint64(value: Option<u64>) -> String {
    value
        .map(|value| format!("\"{value}\""))
        .unwrap_or_else(|| "null".to_owned())
}

fn timestamp(value: Option<SystemTime>) -> String {
    value
        .map(|value| format!("\"{}\"", state::iso8601(value)))
        .unwrap_or_else(|| "null".to_owned())
}

/// Adds a subscription provider and loads it once. `create_unfetched` is not
/// advertised, so the create reports the state the first fetch left.
pub fn create(body: &str) -> Result<(String, String), (u16, &'static str, String)> {
    let name = json::field(body, "name")
        .ok_or_else(|| (400, "invalid_request", "name 缺失".to_owned()))?;
    let kind = json::field(body, "kind")
        .ok_or_else(|| (400, "invalid_request", "kind 缺失".to_owned()))?;
    let url =
        json::field(body, "url").ok_or_else(|| (400, "invalid_request", "url 缺失".to_owned()))?;

    for key in json::keys(body) {
        if !matches!(
            key.as_str(),
            "name" | "kind" | "url" | "update_interval" | "user_agent" | "cache"
        ) {
            return Err((422, "unsupported_value", format!("不支持的字段 {key}")));
        }
    }
    static NAME: OnceLock<regex::Regex> = OnceLock::new();
    if name.is_empty()
        || name.chars().count() > 64
        || !NAME
            .get_or_init(|| regex::Regex::new(r"^[\p{L}\p{M}\p{N}_.-]+$").expect("name pattern"))
            .is_match(&name)
    {
        return Err((
            400,
            "invalid_request",
            "name 仅支持中文、字母、数字及 _.-，不超过 64 字符".to_owned(),
        ));
    }
    if kind != "subscription" {
        return Err((
            422,
            "unsupported_value",
            "只支持创建 subscription".to_owned(),
        ));
    }
    if url.len() > MAX_URL {
        return Err((400, "invalid_request", "url 超过 4096 字符".to_owned()));
    }
    if !(url.starts_with("http://") || url.starts_with("https://")) {
        return Err((422, "unsupported_value", "url 必须是 http(s)://".to_owned()));
    }
    let update_interval = match json::field(body, "update_interval") {
        Some(value) => match value.parse::<u64>() {
            Ok(value) if value <= MAX_INTERVAL => value,
            _ => {
                return Err((
                    400,
                    "invalid_request",
                    "update_interval 必须在 0..=31536000".to_owned(),
                ))
            }
        },
        None => DEFAULT_INTERVAL,
    };
    let user_agent = match json::field(body, "user_agent") {
        Some(value) => {
            if value.is_empty()
                || value.len() > 256
                || !value
                    .chars()
                    .all(|character| (' '..='~').contains(&character))
            {
                return Err((
                    400,
                    "invalid_request",
                    "user_agent 必须是 1..=256 个可打印 ASCII".to_owned(),
                ));
            }
            value
        }
        None => DEFAULT_USER_AGENT.to_owned(),
    };
    let cache = match json::bool_field(body, "cache") {
        Ok(value) => value.unwrap_or(true),
        Err(message) => return Err((400, "invalid_request", message)),
    };

    let request = {
        let mut store = store();
        if name == INLINE || store.iter().any(|provider| provider.name == name) {
            return Err((409, "state_conflict", format!("订阅 `{name}` 已存在")));
        }
        let mut provider =
            Provider::subscription(name.clone(), url, update_interval, user_agent, cache);
        let request = provider
            .claim_refresh()
            .expect("new subscription can refresh");
        store.push(provider);
        if let Err(message) = save(&store) {
            store.pop();
            return Err((500, "internal_error", message));
        }
        request
    };
    let result = fetch_provider(request);
    if let Err((_, message)) = &result {
        // The provider exists with its failure recorded; the caller still gets
        // the created provider so the UI can show why it is empty.
        let _ = message;
    }
    let body = one(&name).ok_or_else(|| (500, "internal_error", "订阅创建后不可见".to_owned()))?;
    Ok((
        body,
        format!("/api/v1/providers/{}", share::percent_encode(&name)),
    ))
}

/// Authenticated editor payload. Unlike the list, it includes the original URL.
pub fn settings(id: &str) -> Option<String> {
    store().iter().find(|provider|provider.name==id).map(|provider|serde_json::json!({
        "name":provider.name,"url":provider.url.as_deref().unwrap_or(""),"update_interval":provider.update_interval,"user_agent":provider.user_agent,"cache":provider.cache
    }).to_string())
}
pub fn update(id: &str, body: &str) -> Result<String, (u16, &'static str, String)> {
    let value: serde_json::Value = serde_json::from_str(body)
        .map_err(|_| (400, "invalid_request", "订阅设置不是 JSON".to_owned()))?;
    let object = value
        .as_object()
        .ok_or_else(|| (400, "invalid_request", "订阅设置必须是对象".to_owned()))?;
    if object.keys().any(|key| {
        !["name", "url", "update_interval", "user_agent", "cache"].contains(&key.as_str())
    }) {
        return Err((422, "unsupported_value", "订阅设置包含未知字段".to_owned()));
    }
    let mut providers = store();
    let index = providers
        .iter()
        .position(|provider| provider.name == id)
        .ok_or_else(|| (404, "resource_not_found", "订阅不存在".to_owned()))?;
    if providers[index].kind != "subscription" {
        return Err((
            422,
            "unsupported_value",
            "只有订阅可以修改设置".to_owned(),
        ));
    }
    if providers[index].refreshing {
        return Err((
            409,
            "state_conflict",
            "该订阅正在更新，请稍后保存".to_owned(),
        ));
    }
    let previous = providers[index].clone();
    let mut next = previous.clone();
    if let Some(name) = object.get("name") {
        if name.as_str() != Some(id) {
            return Err((
                422,
                "unsupported_value",
                "订阅标识用于策略组引用，不能在此修改".to_owned(),
            ));
        }
    }
    if let Some(url) = object.get("url") {
        let url = url
            .as_str()
            .filter(|url| {
                url.len() <= MAX_URL
                    && (url.starts_with("https://") || url.starts_with("http://"))
                    && !url.chars().any(char::is_control)
            })
            .ok_or_else(|| {
                (
                    400,
                    "invalid_request",
                    "url 必须是有效的 http(s) 地址".to_owned(),
                )
            })?;
        next.url = Some(url.to_owned());
        next.kind = "subscription";
    }
    if let Some(interval) = object.get("update_interval") {
        next.update_interval = interval
            .as_u64()
            .filter(|n| *n <= MAX_INTERVAL)
            .ok_or_else(|| {
                (
                    400,
                    "invalid_request",
                    "更新间隔必须在 0..=31536000 秒".to_owned(),
                )
            })?;
    }
    if let Some(agent) = object.get("user_agent") {
        next.user_agent = agent
            .as_str()
            .filter(|agent| {
                !agent.is_empty()
                    && agent.len() <= 256
                    && agent.chars().all(|c| (' '..='~').contains(&c))
            })
            .ok_or_else(|| {
                (
                    400,
                    "invalid_request",
                    "User-Agent 必须是 1..=256 个可打印 ASCII".to_owned(),
                )
            })?
            .to_owned();
    }
    if let Some(cache) = object.get("cache") {
        next.cache = cache
            .as_bool()
            .ok_or_else(|| (400, "invalid_request", "cache 必须是布尔值".to_owned()))?;
    }
    // Keep the currently usable roster until an explicit refresh successfully replaces it.
    if next.url != previous.url || next.user_agent != previous.user_agent {
        next.status = "stale";
        next.last_error = None;
    }
    providers[index] = next;
    if let Err(message) = save(&providers) {
        providers[index] = previous;
        return Err((500, "internal_error", message));
    }
    let result = provider_json(&providers[index]);
    drop(providers);
    config::reload_providers();
    Ok(result)
}

/// Delete a whole managed source under the same transaction as group cleanup.
pub(crate) fn remove_provider_checked(
    id: &str,
    expected: &[config::Node],
    existing: &[String],
    validate: impl FnOnce(Vec<config::Node>) -> Result<(), String>,
    source_changes: &[crate::storage::FileChange<'_>],
) -> Result<usize, (u16, &'static str, String)> {
    let mut store = store();
    let index = store.iter().position(|p| p.name == id).ok_or_else(|| {
        (
            404,
            "resource_not_found",
            "节点来源已不存在，请刷新列表".to_owned(),
        )
    })?;
    if store[index].refreshing {
        return Err((409, "state_conflict", "订阅正在刷新，请稍后移除".to_owned()));
    }
    let before = collect_nodes(&store, existing);
    let members = before
        .iter()
        .filter(|n| n.provider.as_deref() == Some(id))
        .collect::<Vec<_>>();
    if members.len() != expected.len()
        || members
            .iter()
            .zip(expected)
            .any(|(a, b)| a.name != b.name || a.link != b.link)
    {
        return Err((
            409,
            "state_conflict",
            "节点来源已变化，请刷新后重试".to_owned(),
        ));
    }
    let previous = store.clone();
    store.remove(index);
    let after = collect_nodes(&store, existing);
    // A duplicate title can acquire another ID when an earlier source is removed.
    // Refuse that ambiguous write rather than silently redirecting references.
    let remaining: Vec<_> = before
        .iter()
        .filter(|n| n.provider.as_deref() != Some(id))
        .collect();
    let unchanged = remaining.len() == after.len()
        && remaining
            .iter()
            .zip(&after)
            .all(|(a, b)| a.name == b.name && a.link == b.link && a.provider == b.provider);
    if !unchanged {
        *store = previous;
        return Err((
            409,
            "state_conflict",
            "其他来源有同名节点，请先更名后移除".to_owned(),
        ));
    }
    if let Err(message) = validate(after) {
        *store = previous;
        return Err((409, "state_conflict", message));
    }
    if let Err(message) = save_removal(&store, source_changes) {
        *store = previous;
        return Err((500, "source_write_failed", message));
    }
    Ok(1)
}

/// Queues a refresh; the fetch runs on its own thread and finishes the
/// operation with the provider.
pub fn refresh(id: &str) -> Result<(String, String), (u16, &'static str, String)> {
    let request = {
        let mut store = store();
        let Some(provider) = store.iter_mut().find(|provider| provider.name == id) else {
            return Err((404, "resource_not_found", "没有这个订阅".to_owned()));
        };
        if provider.kind != "subscription" {
            return Err((422, "unsupported_value", "只有订阅可以刷新".to_owned()));
        }
        if provider.refreshing {
            return Err((409, "state_conflict", "该订阅正在刷新".to_owned()));
        }
        provider
            .claim_refresh()
            .ok_or((422, "unsupported_value", "订阅没有 url".into()))?
    };
    let operation = probes::create_operation("provider_refresh");
    let accepted = probes::accepted(operation.clone(), "provider_refresh");
    let name = id.to_owned();
    let worker_id = operation.clone();
    if let Err(error) = thread::Builder::new()
        .name("subscription-refresh".into())
        .spawn(move || match fetch_provider(request) {
            Ok(provider) => probes::finish_operation(&worker_id, provider),
            Err((code, message)) => probes::fail_operation(&worker_id, &code, &message),
        })
    {
        if let Some(provider) = store().iter_mut().find(|provider| provider.name == name) {
            provider.refreshing = false;
        }
        probes::fail_operation(&operation, "internal_error", &error.to_string());
        return Err((500, "internal_error", error.to_string()));
    }
    Ok((accepted.body, accepted.location))
}

/// Fetches and stores one provider. Returns its JSON on success and the
/// `SafeError` code and message on failure, with the failure recorded either
/// way. Never called while the store lock is held.
fn fetch_provider(request: RefreshRequest) -> Result<String, (String, String)> {
    let RefreshRequest {
        name,
        url,
        user_agent,
    } = request;
    let outcome = fetch::get(&url, &user_agent, MAX_SUBSCRIPTION_BYTES).and_then(|response| {
        if response.status != 200 {
            return Err(format!("订阅服务器返回 HTTP {}", response.status));
        }
        let text = String::from_utf8_lossy(&response.body);
        let nodes = share::parse_subscription(&text)?;
        Ok((nodes, fetch::user_info(&response)))
    });

    let existing = config::configured_node_names();
    let mut store = store();
    let previous = store.clone();
    let Some(index) = store.iter().position(|provider| provider.name == name) else {
        return Err(("fetch_failed".to_owned(), "订阅已被删除".to_owned()));
    };
    let provider = &mut store[index];
    provider.refreshing = false;
    if provider.url.as_deref() != Some(&url) || provider.user_agent != user_agent {
        return Err(("state_conflict".into(), "订阅下载期间设置已变更".into()));
    }
    match outcome {
        Ok((nodes, info)) => {
            provider.nodes = nodes;
            provider.updated_at = Some(SystemTime::now());
            provider.status = "ok";
            provider.last_error = None;
            provider.traffic = info.as_ref().map(|info| Traffic {
                upload: info.upload,
                download: info.download,
                total: info.total,
            });
            provider.expires_at = info
                .as_ref()
                .and_then(|info| info.expire)
                .and_then(|seconds| UNIX_EPOCH.checked_add(Duration::from_secs(seconds)));
            allocate_aliases(&mut store, &existing);
            compact_aliases(&mut store);
            let body = provider_json(&store[index]);
            if let Err(message) = save(&store) {
                *store = previous;
                if let Some(provider) = store.iter_mut().find(|provider| provider.name == name) {
                    provider.refreshing = false;
                }
                return Err(("internal_error".to_owned(), message));
            }
            drop(store);
            config::reload_providers();
            Ok(body)
        }
        Err(message) => {
            provider.last_error = Some(("fetch_failed".to_owned(), message.clone()));
            provider.status = if provider.nodes.is_empty() {
                "error"
            } else {
                "stale"
            };
            if let Err(message) = save(&store) {
                *store = previous;
                if let Some(provider) = store.iter_mut().find(|provider| provider.name == name) {
                    provider.refreshing = false;
                }
                return Err(("internal_error".to_owned(), message));
            }
            drop(store);
            config::reload_providers();
            Err(("fetch_failed".to_owned(), message))
        }
    }
}

/// Adds an inline node from a share link.
pub fn add_node(body: &str) -> Result<(String, String), (u16, &'static str, String)> {
    let name = json::field(body, "name")
        .ok_or_else(|| (400, "invalid_request", "name 缺失".to_owned()))?;
    let link = json::field(body, "link")
        .ok_or_else(|| (400, "invalid_request", "link 缺失".to_owned()))?;
    for key in json::keys(body) {
        if key != "name" && key != "link" {
            return Err((422, "unsupported_value", format!("不支持的字段 {key}")));
        }
    }
    if name.is_empty() || name.len() > 64 {
        return Err((400, "invalid_request", "name 必须是 1..=64 字符".to_owned()));
    }
    if link.len() > MAX_LINK {
        return Err((400, "invalid_request", "link 超过 8192 字符".to_owned()));
    }
    let mut parsed = share::parse(&link).map_err(|message| (422, "unsupported_value", message))?;
    parsed.name = Some(name.clone());

    if config::node_names()
        .iter()
        .any(|existing| existing == &name)
    {
        return Err((409, "state_conflict", format!("节点 `{name}` 已存在")));
    }
    let existing = config::configured_node_names();
    {
        let mut store = store();
        if store.iter().any(|provider| {
            provider.aliases.values().any(|alias| alias.name == name)
                || provider
                    .nodes
                    .iter()
                    .any(|node| node.name.as_deref() == Some(name.as_str()))
        }) {
            return Err((409, "state_conflict", format!("节点 `{name}` 已存在")));
        }
        let previous = store.clone();
        let inline = match store.iter().position(|provider| provider.kind == "inline") {
            Some(index) => index,
            None => {
                store.push(Provider {
                    name: INLINE.to_owned(),
                    kind: "inline",
                    url: None,
                    update_interval: 0,
                    user_agent: DEFAULT_USER_AGENT.to_owned(),
                    cache: true,
                    nodes: Vec::new(),
                    aliases: BTreeMap::new(),
                    excluded: HashSet::new(),
            excluded_aliases: HashSet::new(),
                    updated_at: Some(SystemTime::now()),
                    expires_at: None,
                    traffic: None,
                    status: "ok",
                    last_error: None,
                    refreshing: false,
                });
                store.len() - 1
            }
        };
        store[inline].nodes.push(parsed);
        allocate_aliases(&mut store, &existing);
        if let Err(message) = save(&store) {
            *store = previous;
            return Err((500, "internal_error", message));
        }
    }
    config::reload_providers();
    let id = format!("node-{name}");
    let node = config::node_json(&id)
        .ok_or_else(|| (500, "internal_error", "节点创建后不可见".to_owned()))?;
    Ok((
        node,
        format!("/api/v1/nodes/{}", share::percent_encode(&id)),
    ))
}

/// Config owns the publication lock; the provider update and candidate check
/// share the provider lock, so a subscription refresh cannot resurrect a node.
pub fn delete_node(id: &str) -> Result<String, (u16, &'static str, String)> {
    config::delete_managed_node(id)
}

pub(crate) fn remove_node_checked(
    node: &config::Node,
    existing: &[String],
    validate: impl FnOnce(Vec<config::Node>) -> Result<(), String>,
    source_changes: &[crate::storage::FileChange<'_>],
) -> Result<usize, (u16, &'static str, String)> {
    let mut store = store();
    let previous = store.clone();
    let provider = store
        .iter_mut()
        .find(|provider| Some(&provider.name) == node.provider.as_ref())
        .ok_or_else(|| {
            (
                409,
                "state_conflict",
                "节点来源已变化，请刷新后重试".to_owned(),
            )
        })?;
    let (index, key) = active_nodes(provider)
        .find(|(_, _, alias, entry)| {
            alias.name == node.name && Some(&entry.link) == node.link.as_ref()
        })
        .map(|(index, key, _, _)| (index, key))
        .ok_or_else(|| {
            (
                409,
                "state_conflict",
                "订阅已更新，请刷新节点后重试".to_owned(),
            )
        })?;
    if provider.kind == "inline" {
        provider.nodes.remove(index);
    } else {
        provider.excluded_aliases.insert(key);
    }
    if let Err(message) = validate(collect_nodes(&store, existing)) {
        *store = previous;
        return Err((409, "state_conflict", message));
    }
    if let Err(message) = save_removal(&store, source_changes) {
        *store = previous;
        return Err((500, "source_write_failed", message));
    }
    Ok(1)
}

#[cfg(test)]
mod tests {
    use super::{
        active_nodes, allocate_aliases, collect_nodes, render, trim_aliases, NodeAlias, Provider,
        Traffic, MAX_INACTIVE_ALIASES,
    };
    use crate::share::parse;
    use std::collections::HashSet;
    use std::time::{Duration, UNIX_EPOCH};

    fn provider() -> Provider {
        let mut provider = Provider::subscription(
            "sub".to_owned(),
            "https://example.com/sub?token=secret".to_owned(),
            3600,
            "LemonVPN/0.1".to_owned(),
            true,
        );
        provider.nodes =
            vec![parse("vless://11111111-2222-3333-4444-555555555555@h:443#HK 01").unwrap()];
        provider.updated_at = Some(UNIX_EPOCH + Duration::from_secs(1_700_000_000));
        provider.traffic = Some(Traffic {
            upload: Some(1),
            download: Some(2),
            total: None,
        });
        provider.status = "ok";
        provider
    }

    #[test]
    fn round_trips_the_store_text() {
        let text = render(&[provider()]);
        assert!(text.starts_with("lemonvpn-providers 1\n"));
        assert!(text.contains("p sub subscription "));
        assert!(text.contains("\nn "));
        // Free-form values are Base64, so a name with a space cannot break the
        // line format.
        assert!(!text.contains("HK 01"));
    }

    #[test]
    fn subscription_alias_exclusion_only_hides_one_identical_link() {
        let mut providers = [provider()];
        let duplicate = providers[0].nodes[0].clone();
        providers[0].nodes.push(duplicate);
        allocate_aliases(&mut providers, &[]);
        let first = active_nodes(&providers[0]).next().unwrap().1;
        providers[0].excluded_aliases.insert(first.clone());
        let visible = collect_nodes(&providers, &[]);
        assert_eq!(visible.len(), 1);
        assert_eq!(visible[0].name, "HK 01 #2");
        assert!(render(&providers).contains(&format!("xa {first}\n")));

        providers[0].excluded.insert(first);
        assert!(collect_nodes(&providers, &[]).is_empty());
    }

    #[test]
    fn regression_keeps_subscription_aliases_when_same_name_nodes_reorder_or_disappear() {
        let mut provider = provider();
        let first = provider.nodes[0].clone();
        let second = parse("vless://11111111-2222-3333-4444-555555555555@other:443#HK 01").unwrap();
        provider.nodes.push(second.clone());
        let mut providers = [provider];
        allocate_aliases(&mut providers, &[]);
        providers[0].nodes.reverse();
        allocate_aliases(&mut providers, &[]);
        let nodes = collect_nodes(&providers, &[]);
        assert_eq!(
            (nodes[0].name.as_str(), nodes[0].host.as_str()),
            ("HK 01", "h")
        );
        assert_eq!(
            (nodes[1].name.as_str(), nodes[1].host.as_str()),
            ("HK 01 #2", "other")
        );

        providers[0].nodes = vec![
            second,
            parse("vless://11111111-2222-3333-4444-555555555555@new:443#HK 01").unwrap(),
        ];
        allocate_aliases(&mut providers, &[]);
        assert_eq!(collect_nodes(&providers, &[])[1].name, "HK 01 #3");
        providers[0].nodes.push(first);
        assert_eq!(collect_nodes(&providers, &[])[0].name, "HK 01");
    }

    #[test]
    fn trims_old_aliases_without_losing_active_or_referenced_names() {
        let mut providers = [provider()];
        allocate_aliases(&mut providers, &[]);
        let provider = &mut providers[0];
        let key = |order: usize| format!("{order:064x}");
        for order in 1..=MAX_INACTIVE_ALIASES + 6 {
            provider.aliases.insert(
                key(order),
                NodeAlias { name: format!("old-{order}"), order },
            );
        }
        provider.excluded_aliases.insert(key(2));
        assert!(trim_aliases(provider, &HashSet::from(["old-1".to_owned()])));
        assert_eq!(provider.aliases.len(), MAX_INACTIVE_ALIASES + 3);
        assert!(provider.aliases.contains_key(&key(1)));
        assert!(provider.aliases.contains_key(&key(2)));
        assert!(!provider.aliases.contains_key(&key(3)));
        assert!(provider.aliases.contains_key(&key(MAX_INACTIVE_ALIASES + 6)));
        assert_eq!(active_nodes(provider).next().unwrap().2.name, "HK 01");
    }
}
