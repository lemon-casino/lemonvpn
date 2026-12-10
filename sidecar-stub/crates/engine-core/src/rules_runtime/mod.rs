//! One accepted, immutable resource revision shared by routing, DNS and TUN.
pub mod model;
mod mrs;
pub mod removal;
mod set;
pub mod trace;
use crate::config::{Condition, RoutingInput};
use model::*;
use serde_json::{json, Value};
pub use set::{Pattern, SetRef};
use std::{
    cell::RefCell,
    collections::{BTreeMap, HashSet},
    fs, io,
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc, Mutex, OnceLock, RwLock,
    },
    time::{SystemTime, UNIX_EPOCH},
};

pub struct Snapshot {
    pub document: Document,
    pub revision: String,
    pub signature: String,
    pub sets: BTreeMap<String, SetRef>,
    pub policies: Vec<(Policy, Condition)>,
    pub bindings: Vec<(Binding, Condition)>,
}
static ACTIVE: OnceLock<RwLock<Arc<Snapshot>>> = OnceLock::new();
pub static APPLY: Mutex<()> = Mutex::new(());
static ERROR: Mutex<Option<String>> = Mutex::new(None);
struct UpdateJob {
    status: Value,
    cancellation: Option<Arc<AtomicBool>>,
}

static UPDATES: OnceLock<Mutex<BTreeMap<String, UpdateJob>>> = OnceLock::new();

fn update_status() -> BTreeMap<String, Value> {
    UPDATES
        .get_or_init(Default::default)
        .lock()
        .unwrap()
        .iter()
        .map(|(id, job)| (id.clone(), job.status.clone()))
        .collect()
}
static PHASE: OnceLock<Mutex<Value>> = OnceLock::new();
pub fn phase(name: &str, candidate: Option<&str>, message: Option<&str>) {
    *PHASE
        .get_or_init(|| Mutex::new(json!({"state":"idle"})))
        .lock()
        .unwrap() = json!({"state":name,"candidate_revision":candidate,"message":message});
}
pub fn apply_status() -> Value {
    json!({"active_generation":crate::config::generation(),"revision":current().revision,"operation":PHASE.get_or_init(||Mutex::new(json!({"state":"idle"}))).lock().unwrap().clone(),"kernel":serde_json::from_str::<Value>(&crate::compat::hot_apply_json()).unwrap_or(Value::Null),"diagnostics":crate::logs::journal_status()})
}
thread_local! {static CANDIDATE:RefCell<Option<Arc<Snapshot>>>=const{RefCell::new(None)};static PARSING:RefCell<Option<Arc<BTreeMap<String,SetRef>>>>=const{RefCell::new(None)};}
fn directory() -> std::path::PathBuf {
    crate::config::data_dir().join("rules-runtime")
}
pub fn current() -> Arc<Snapshot> {
    if let Some(value) = CANDIDATE.with(|s| s.borrow().clone()) {
        return value;
    }
    ACTIVE
        .get_or_init(|| {
            let loaded = (|| {
                let active = read_active()?;
                let id = active["revision"].as_str()?.to_string();
                if !digest_valid(id.trim()) {
                    return None;
                }
                let path = directory().join(format!("{}.json", id.trim()));
                if fs::metadata(&path).ok()?.len() > 32 * 1024 * 1024 {
                    return None;
                }
                let bytes = fs::read(path).ok()?;
                if bytes.len() > 32 * 1024 * 1024 || crate::sha256::hex(&bytes) != id.trim() {
                    return None;
                }
                let doc: Document = serde_json::from_slice(&bytes).ok()?;
                match compile(doc) {
                    Ok(s) => Some(s),
                    Err(e) => {
                        *ERROR.lock().unwrap() = Some(e);
                        None
                    }
                }
            })();
            RwLock::new(Arc::new(loaded.unwrap_or_else(|| {
                compile(Document::default()).expect("empty resource document")
            })))
        })
        .read()
        .unwrap_or_else(|p| p.into_inner())
        .clone()
}
pub fn with_candidate<T>(snapshot: Arc<Snapshot>, f: impl FnOnce() -> T) -> T {
    struct Reset(Option<Arc<Snapshot>>);
    impl Drop for Reset {
        fn drop(&mut self) {
            CANDIDATE.with(|s| *s.borrow_mut() = self.0.take());
        }
    }
    let prior = CANDIDATE.with(|s| s.replace(Some(snapshot)));
    let _reset = Reset(prior);
    f()
}
pub fn resolve_set(id: &str) -> Option<SetRef> {
    if let Some(sets) = PARSING.with(|s| s.borrow().clone()) {
        return sets.get(id).cloned();
    }
    current().sets.get(id).cloned()
}
pub fn install(snapshot: Arc<Snapshot>) {
    let _ = current();
    *ACTIVE
        .get()
        .unwrap()
        .write()
        .unwrap_or_else(|p| p.into_inner()) = snapshot;
}
const SOURCE_JOURNAL: &str = "source-transaction.json";

#[derive(serde::Deserialize, serde::Serialize)]
struct SourceJournal {
    next_revision: String,
    #[serde(default)]
    commit: Option<String>,
    sources: Vec<SourceBackup>,
}

#[derive(serde::Deserialize, serde::Serialize)]
struct SourceBackup {
    path: String,
    content: String,
    #[serde(default)]
    replacement_sha256: Option<String>,
}

fn read_active() -> Option<Value> {
    read_active_in(&directory()).ok().flatten()
}

fn read_active_in(directory: &Path) -> io::Result<Option<Value>> {
    let path = directory.join("active");
    match fs::metadata(&path) {
        Ok(metadata) if metadata.len() > 4096 => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "规则集活动版本记录过大",
            ));
        }
        Ok(_) => {}
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error),
    }
    let text = fs::read_to_string(path)?;
    Ok(Some(
        serde_json::from_str(&text).unwrap_or_else(|_| json!({"revision":text.trim()})),
    ))
}

pub fn persist(snapshot: &Snapshot, source_commit: Option<&str>) -> Result<(), String> {
    let directory = directory();
    if source_commit.is_none()
        && directory
            .join(SOURCE_JOURNAL)
            .try_exists()
            .map_err(|e| e.to_string())?
    {
        return Err("配置源事务需要恢复，请重新启动引擎".into());
    }
    let bytes = serde_json::to_vec(&snapshot.document).map_err(|e| e.to_string())?;
    crate::storage::write_atomic(
        &directory.join(format!("{}.json", snapshot.revision)),
        &bytes,
    )
    .map_err(|e| e.to_string())?;
    crate::storage::write_atomic(
        &directory.join("active"),
        json!({"revision":snapshot.revision,"commit":source_commit})
            .to_string()
            .as_bytes(),
    )
    .map_err(|e| e.to_string())
}

pub fn recover_sources() {
    match recover_source_journal(&crate::config::data_dir(), &directory()) {
        Ok(Some(archive)) => crate::logs::warn(
            "engine::config",
            "已保留无法自动回滚的旧版配置源事务。",
            Some(crate::logs::fields(&[(
                "backup",
                &archive.display().to_string(),
            )])),
        ),
        Ok(None) => {}
        Err(error) => {
            *ERROR.lock().unwrap() = Some(format!("未完成的资源事务无法自动恢复：{error}"));
            crate::logs::error(
                "engine::config",
                "未完成的配置源事务恢复失败。",
                Some(crate::logs::fields(&[("error", &error.to_string())])),
            );
        }
    }
}

fn recover_source_journal(root: &Path, directory: &Path) -> io::Result<Option<PathBuf>> {
    let path = directory.join(SOURCE_JOURNAL);
    match fs::metadata(&path) {
        Ok(metadata) if metadata.len() > 32 * 1024 * 1024 => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "配置源事务记录过大",
            ));
        }
        Ok(_) => {}
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error),
    }
    let bytes = fs::read(&path)?;
    let journal: SourceJournal = serde_json::from_slice(&bytes)?;
    let active = read_active_in(directory)?;
    let committed = journal.commit.as_deref().is_some_and(|commit| {
        active.as_ref().is_some_and(|active| {
            active["commit"].as_str() == Some(commit)
                && active["revision"].as_str() == Some(&journal.next_revision)
        })
    });
    if !committed {
        if journal
            .sources
            .iter()
            .any(|entry| entry.replacement_sha256.is_none())
        {
            // Older journals contain only the previous contents. Keep the
            // backup available without guessing which files the engine wrote.
            let archive = directory.join(format!(
                "source-transaction-legacy-{}.json",
                crate::sha256::hex(&bytes)
            ));
            fs::rename(&path, &archive)?;
            return Ok(Some(archive));
        }
        for entry in &journal.sources {
            if !(crate::config::source_name_valid(&entry.path)
                || entry.path == crate::geodata_updates::SETTINGS_FILE)
                || !entry
                    .replacement_sha256
                    .as_deref()
                    .is_some_and(digest_valid)
            {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "配置源事务记录无效",
                ));
            }
        }
        for entry in journal.sources {
            let target = root.join(&entry.path);
            let current = match fs::read(&target) {
                Ok(bytes) => bytes,
                Err(error) if error.kind() == io::ErrorKind::NotFound => continue,
                Err(error) => return Err(error),
            };
            if entry.replacement_sha256.as_deref() == Some(crate::sha256::hex(&current).as_str()) {
                crate::storage::write_atomic(&target, entry.content.as_bytes())?;
            }
        }
    }
    fs::remove_file(path)?;
    Ok(None)
}

pub(crate) fn source_journal(
    revision: &str,
    originals: &[(String, String)],
    replacements: &std::collections::HashMap<&str, &str>,
) -> Result<String, String> {
    let commit = crate::sha256::hex(
        format!("{revision}{:?}{}", SystemTime::now(), std::process::id()).as_bytes(),
    );
    let journal = SourceJournal {
        next_revision: revision.to_owned(),
        commit: Some(commit.clone()),
        sources: originals
            .iter()
            .map(|(path, content)| SourceBackup {
                path: path.clone(),
                content: content.clone(),
                replacement_sha256: Some(crate::sha256::hex(
                    replacements[path.as_str()].as_bytes(),
                )),
            })
            .collect(),
    };
    let bytes = serde_json::to_vec(&journal).map_err(|error| error.to_string())?;
    crate::storage::create_atomic(&directory().join(SOURCE_JOURNAL), &bytes)
        .map_err(|error| error.to_string())?;
    Ok(commit)
}

pub(crate) fn rollback_source_journal() -> io::Result<()> {
    recover_source_journal(&crate::config::data_dir(), &directory()).map(|_| ())
}

pub(crate) fn finish_source_journal() {
    if let Err(error) = fs::remove_file(directory().join(SOURCE_JOURNAL)) {
        crate::logs::warn(
            "engine::config",
            "已提交配置源事务，但未能清理事务记录。",
            Some(crate::logs::fields(&[("error", &error.to_string())])),
        );
    }
}

#[cfg(test)]
mod source_journal_tests {
    use super::*;

    #[test]
    fn recovery_restores_only_transaction_contents_and_archives_legacy_backups() {
        let root =
            std::env::temp_dir().join(format!("lemonvpn-source-recovery-{}", std::process::id()));
        let rules = root.join("rules-runtime");
        fs::create_dir_all(&rules).unwrap();
        let main = root.join("config.dae");
        let extra = root.join("extra.dae");
        let pending = rules.join(SOURCE_JOURNAL);
        let mut journal = SourceJournal {
            next_revision: "test-revision".into(),
            commit: Some("test-commit".into()),
            sources: ["config.dae", "extra.dae"]
                .into_iter()
                .map(|path| SourceBackup {
                    path: path.into(),
                    content: "old".into(),
                    replacement_sha256: Some(crate::sha256::hex(b"pending edit")),
                })
                .collect(),
        };
        fs::write(&main, b"pending edit").unwrap();
        fs::write(&extra, b"offline edit").unwrap();
        fs::write(&pending, serde_json::to_vec(&journal).unwrap()).unwrap();
        assert!(recover_source_journal(&root, &rules).unwrap().is_none());
        assert_eq!(fs::read(&main).unwrap(), b"old");
        assert_eq!(fs::read(&extra).unwrap(), b"offline edit");
        assert!(!pending.exists());

        let active = rules.join("active");
        fs::write(
            &active,
            br#"{"revision":"test-revision","commit":"test-commit"}"#,
        )
        .unwrap();
        fs::write(&main, b"pending edit").unwrap();
        fs::write(&pending, serde_json::to_vec(&journal).unwrap()).unwrap();
        assert!(recover_source_journal(&root, &rules).unwrap().is_none());
        assert_eq!(fs::read(&main).unwrap(), b"pending edit");
        assert!(!pending.exists());
        fs::remove_file(active).unwrap();

        for entry in &mut journal.sources {
            entry.replacement_sha256 = None;
        }
        let legacy = serde_json::to_vec(&journal).unwrap();
        fs::write(&pending, &legacy).unwrap();
        let archived = recover_source_journal(&root, &rules).unwrap().unwrap();
        assert_eq!(fs::read(&archived).unwrap(), legacy);
        assert_eq!(fs::read(&extra).unwrap(), b"offline edit");
        assert!(!pending.exists());

        fs::remove_file(archived).unwrap();
        fs::remove_file(main).unwrap();
        fs::remove_file(extra).unwrap();
        fs::remove_dir(rules).unwrap();
        fs::remove_dir(root).unwrap();
    }
}

fn valid_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 80
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
}
fn digest_valid(v: &str) -> bool {
    v.len() == 64 && v.bytes().all(|b| b.is_ascii_hexdigit())
}
fn unique<'a>(values: impl Iterator<Item = (&'a str, &'a str)>) -> Result<(), String> {
    let mut ids = HashSet::new();
    for (id, name) in values {
        if !valid_id(id) || !ids.insert(id) || name.trim().is_empty() || name.len() > 200 {
            return Err("名称为空、ID 无效或重复".into());
        }
    }
    Ok(())
}
pub fn compile(document: Document) -> Result<Snapshot, String> {
    if document.schema != 1
        || document.providers.len() > 64
        || document.resolvers.len() > 64
        || document.pools.len() > 32
        || document.policies.len() > 128
        || document.bindings.len() > 128
    {
        return Err("资源版本或数量超过支持范围".into());
    }
    if !(64..=20000).contains(&document.cache.capacity)
        || !(1024 * 1024..=64 * 1024 * 1024).contains(&document.cache.max_bytes)
        || document.cache.stale_seconds > 300
    {
        return Err("DNS 缓存设置超限".into());
    }
    unique(
        document
            .providers
            .iter()
            .map(|p| (p.id.as_str(), p.name.as_str())),
    )?;
    unique(
        document
            .resolvers
            .iter()
            .map(|p| (p.id.as_str(), p.name.as_str())),
    )?;
    unique(
        document
            .pools
            .iter()
            .map(|p| (p.id.as_str(), p.name.as_str())),
    )?;
    unique(
        document
            .policies
            .iter()
            .map(|p| (p.id.as_str(), p.name.as_str())),
    )?;
    unique(
        document
            .bindings
            .iter()
            .map(|p| (p.id.as_str(), p.name.as_str())),
    )?;
    let mut total_bytes = 0usize;
    let mut sets = BTreeMap::new();
    for provider in &document.providers {
        if !matches!(provider.source.as_str(), "http" | "inline" | "file")
            || !(300..=2592000).contains(&provider.interval)
        {
            return Err(format!("{}：来源或更新周期无效", provider.name));
        }
        if !provider.expected_sha256.is_empty() && !digest_valid(&provider.expected_sha256) {
            return Err("SHA256 应为 64 位十六进制".into());
        }
        if provider.source == "http" {
            let url = url::Url::parse(&provider.url).map_err(|e| e.to_string())?;
            if !matches!(url.scheme(), "https" | "http") || url.host_str().is_none() {
                return Err("规则集 URL 无效".into());
            }
        }

        let bytes = if provider.source == "inline" {
            provider.content.as_bytes().to_vec()
        } else {
            if !digest_valid(&provider.accepted_sha256) {
                return Err(format!("{} 尚未成功导入规则内容", provider.name));
            }
            let path = directory().join("assets").join(&provider.accepted_sha256);
            if fs::metadata(&path).map_err(|e| e.to_string())?.len() > 16 * 1024 * 1024 {
                return Err("规则内容超限".into());
            }
            let bytes = fs::read(path).map_err(|e| format!("{}：{e}", provider.name))?;
            if bytes.len() > 16 * 1024 * 1024
                || crate::sha256::hex(&bytes) != provider.accepted_sha256
            {
                return Err("规则内容摘要不一致".into());
            }
            bytes
        };
        total_bytes = total_bytes
            .checked_add(bytes.len())
            .filter(|n| *n <= 64 * 1024 * 1024)
            .ok_or("全部规则源合计超过 64 MiB")?;
        let hash = crate::sha256::hex(&bytes);
        if !provider.expected_sha256.is_empty()
            && !hash.eq_ignore_ascii_case(&provider.expected_sha256)
        {
            return Err(format!("{}：SHA256 校验不匹配", provider.name));
        }
        let set = Arc::new(set::compile(provider, &bytes)?);
        sets.insert(
            provider.id.clone(),
            SetRef {
                id: provider.id.clone(),
                digest: hash,
                set,
            },
        );
    }
    for resolver in &document.resolvers {
        crate::dns_transport::validate(resolver)?;
    }
    if document.bootstrap.is_empty() || document.bootstrap.len() > 8 {
        return Err("至少配置一个独立引导 DNS（最多 8 个）".into());
    }
    for value in &document.bootstrap {
        let resolver = Resolver {
            url: value.clone(),
            ..Default::default()
        };
        crate::dns_transport::validate(&resolver)?;
        let endpoint = url::Url::parse(value).map_err(|e| e.to_string())?;
        if endpoint
            .host_str()
            .unwrap_or("")
            .trim_matches(['[', ']'])
            .parse::<std::net::IpAddr>()
            .is_err()
        {
            return Err("引导 DNS 端点必须使用 IP，避免解析循环".into());
        }
    }
    for pool in &document.pools {
        let mut seen = HashSet::new();
        let mut cursor = pool;
        loop {
            if !seen.insert(&cursor.id) || seen.len() > 4 {
                return Err(format!("{}：故障回退不能成环，最多四级解析池", pool.name));
            }
            if cursor.failover.is_empty() { break; }
            cursor = document.pools.iter().find(|p| p.id == cursor.failover)
                .ok_or_else(|| format!("{}：故障回退解析池不存在", pool.name))?;
        }
        if pool.members.is_empty()
            || pool.members.len() > 8
            || !matches!(pool.strategy.as_str(), "fallback" | "race")
        {
            return Err(format!("{}：解析池成员或策略无效", pool.name));
        }
        let mut members = HashSet::new();
        let mut outbound = None;
        for id in &pool.members {
            let resolver = document
                .resolvers
                .iter()
                .find(|r| &r.id == id)
                .ok_or_else(|| format!("解析池引用了不存在的上游 {id}"))?;
            if !members.insert(id) {
                return Err("解析池成员重复".into());
            }
            if pool.strategy == "race" {
                if outbound.as_ref().is_some_and(|o| o != &resolver.outbound) {
                    return Err("竞速上游必须使用同一出站策略".into());
                }
                outbound = Some(resolver.outbound.clone());
            }
        }
    }
    struct Reset;
    impl Drop for Reset {
        fn drop(&mut self) {
            PARSING.with(|s| *s.borrow_mut() = None);
        }
    }
    PARSING.with(|s| *s.borrow_mut() = Some(Arc::new(sets.clone())));
    let _reset = Reset;
    let mut policies = Vec::new();
    let mut bindings = Vec::new();
    let mut seen_policies: HashSet<(String, String, String)> = HashSet::new();
    let mut seen_bindings: HashSet<(String, String)> = HashSet::new();
    for policy in document.policies.iter().filter(|p| p.enabled) {
        if !matches!(
            policy.address_mode.as_str(),
            "inherit" | "fake-ip" | "real-ip"
        ) {
            return Err("地址模式无效".into());
        }
        if !document.pools.iter().any(|p| p.id == policy.pool)
            && crate::dns::reply_code(&policy.pool).is_none()
        {
            return Err(format!("{} 引用了不存在的解析池", policy.name));
        }
        let condition = condition(&policy.condition)?;
        if !crate::config::dns_condition_supported(&condition, false) {
            return Err(format!("{}：DNS 请求阶段无法判断此条件", policy.name));
        }
        if policy.address_mode != "inherit" && !set::domain_only(&condition) {
            return Err("Fake-IP 策略只能使用纯域名条件".into());
        }
        if seen_policies.insert((
            policy.condition.trim().to_owned(),
            policy.pool.clone(),
            policy.address_mode.clone(),
        )) {
            policies.push((policy.clone(), condition));
        }
    }
    for binding in document.bindings.iter().filter(|p| p.enabled) {
        let condition = condition(&binding.condition)?;
        if !crate::config::routing_condition_supported(&condition) {
            return Err("路由条件不适用".into());
        }
        if seen_bindings.insert((binding.condition.trim().to_owned(), binding.outbound.clone())) {
            bindings.push((binding.clone(), condition));
        }
    }
    let revision = crate::sha256::hex(&serde_json::to_vec(&document).map_err(|e| e.to_string())?);
    let signature=crate::sha256::hex(json!({
        "sets":sets.values().map(|s|json!([s.id,s.digest,s.set.enabled,s.set.effective])).collect::<Vec<_>>(),
        "resolvers":document.resolvers.iter().map(|r|json!([r.id,r.url,r.outbound,r.bootstrap,r.tls_name,r.timeout_ms])).collect::<Vec<_>>(),
        "pools":document.pools.iter().map(|p|json!([p.id,p.members,p.strategy,p.failover])).collect::<Vec<_>>(),
        "policies":policies.iter().map(|(p,c)|json!([p.id,format!("{c:?}"),p.pool,p.address_mode])).collect::<Vec<_>>(),
        "bindings":bindings.iter().map(|(p,c)|json!([p.id,format!("{c:?}"),p.outbound])).collect::<Vec<_>>(),
        "bootstrap":document.bootstrap,"cache":document.cache,
    }).to_string().as_bytes());
    Ok(Snapshot {
        document,
        revision,
        signature,
        sets,
        policies,
        bindings,
    })
}
pub fn condition(expression: &str) -> Result<Condition, String> {
    crate::geodata::clear_error();
    crate::config::parse_condition(expression).ok_or_else(|| {
        crate::geodata::take_error().unwrap_or_else(|| format!("无法识别条件：{expression}"))
    })
}
pub fn dns_route(host: &str, kind: Option<&str>) -> Option<(String, String)> {
    let snapshot = current();
    let mut input = RoutingInput::new(host, "udp");
    input.query_type = kind;
    snapshot
        .policies
        .iter()
        .find(|(_, c)| crate::config::condition_matches_input(c, &input))
        .map(|(p, _)| (p.pool.clone(), format!("{}: {}", p.name, p.condition)))
}
pub fn status() -> Value {
    let snapshot = current();
    let sets:Vec<_>=snapshot.sets.values().map(|s|json!({"id":s.id,"sha256":s.digest,"count":s.set.entries.len(),"format":s.set.format,"behavior":s.set.behavior,"domain_only":s.set.domain_only,"ref_count":removal::references("provider",&s.id)["references"].as_array().map_or(0,Vec::len),"dns_request":s.set.dns_supported(false),"dns_response":s.set.dns_supported(true),"fakeip":s.set.can_project()})).collect();
    json!({"revision":snapshot.revision,"document":snapshot.document,"resources":sets,"generation_id":crate::config::generation(),"error":*ERROR.lock().unwrap(),"updates":update_status(),"outbounds":crate::config::outbound_seed().into_iter().map(|(id,kind)|json!({"id":id,"kind":kind})).collect::<Vec<_>>()})
}
pub fn update(body: &str) -> Result<Value, (u16, &'static str, String)> {
    #[derive(serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Request {
        revision: String,
        document: Document,
    }
    let req: Request =
        serde_json::from_str(body).map_err(|e| (422, "invalid_rules_document", e.to_string()))?;
    let _serial = APPLY.lock().unwrap_or_else(|p| p.into_inner());
    if req.revision != current().revision {
        return Err((409, "conflict", "规则资源已更新，请重新加载后保存".into()));
    }
    apply(req.document).map_err(|e| (422, "rules_apply_failed", e))?;
    Ok(status())
}
pub fn apply(document: Document) -> Result<String, String> {
    phase("validating", None, None);
    let result = (|| {
        let snapshot = Arc::new(compile(document)?);
        phase("applying", Some(&snapshot.revision), None);
        crate::config::apply_resources(snapshot)
    })();
    let generation = match result {
        Ok(value) => value,
        Err(error) => {
            phase("failed", None, Some(&error));
            *ERROR.lock().unwrap() = Some(error.clone());
            return Err(error);
        }
    };
    phase("applied", None, None);
    *ERROR.lock().unwrap() = None;
    crate::events::emit(
        "runtime.updated",
        json!({"reason":"rules_resources","generation_id":generation}).to_string(),
    );
    Ok(generation)
}
pub fn timestamp() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}
fn refresh(id: &str, cancel: &Arc<AtomicBool>) -> Result<bool, String> {
    let original = current()
        .document
        .providers
        .iter()
        .find(|provider| provider.id == id)
        .cloned()
        .ok_or("规则集不存在")?;
    if original.source != "http" {
        return Err("仅远程规则集需要更新；文件可重新导入".into());
    }
    let mut headers = original.headers.clone();
    if !original.etag.is_empty() {
        headers.insert("If-None-Match".into(), original.etag.clone());
    }
    if !original.last_modified.is_empty() {
        headers.insert("If-Modified-Since".into(), original.last_modified.clone());
    }
    let response = crate::fetch::get_via_headers_cancellable(
        &original.url,
        "LemonVPN-Rules/1",
        16 * 1024 * 1024,
        &original.outbound,
        &headers,
        Arc::clone(cancel),
    )?;
    if cancel.load(Ordering::Acquire) {
        return Err("更新已取消；原内容保持不变".into());
    }
    let next = refreshed_provider(&original, &response)?;
    let digest = next.accepted_sha256.clone();
    let changed = digest != original.accepted_sha256;
    let _serial = APPLY.lock().unwrap_or_else(|p| p.into_inner());
    let mut document = current().document.clone();
    begin_commit(id, cancel)?;
    merge_refreshed_provider(&mut document, &original, next)?;
    if response.status == 200 {
        crate::storage::write_atomic(&directory().join("assets").join(digest), &response.body)
            .map_err(|error| error.to_string())?;
    }
    apply(document)?;
    Ok(changed)
}

fn refreshed_provider(
    original: &Provider,
    response: &crate::fetch::Response,
) -> Result<Provider, String> {
    let mut next = original.clone();
    match response.status {
        200 => {
            let hash = crate::sha256::hex(&response.body);
            if !original.expected_sha256.is_empty()
                && !original.expected_sha256.eq_ignore_ascii_case(&hash)
            {
                return Err("规则集 SHA256 不匹配".into());
            }
            next.etag = response.header("etag").unwrap_or("").to_owned();
            next.last_modified = response.header("last-modified").unwrap_or("").to_owned();
            next.accepted_sha256 = hash;
        }
        304 if !original.accepted_sha256.is_empty() => {
            if let Some(value) = response.header("etag") {
                next.etag = value.to_owned();
            }
            if let Some(value) = response.header("last-modified") {
                next.last_modified = value.to_owned();
            }
        }
        status => return Err(format!("规则服务器返回 HTTP {status}")),
    }
    next.updated_at = timestamp();
    Ok(next)
}

fn merge_refreshed_provider(
    document: &mut Document,
    original: &Provider,
    updated: Provider,
) -> Result<(), String> {
    let slot = document
        .providers
        .iter_mut()
        .find(|provider| provider.id == original.id)
        .ok_or("规则集已移除")?;
    if slot != original {
        return Err("下载期间此规则集已被编辑，结果未覆盖新配置".into());
    }
    *slot = updated;
    Ok(())
}

#[cfg(test)]
mod refresh_tests {
    use super::*;

    #[test]
    fn merges_independent_provider_refreshes_and_rejects_edits_to_the_same_provider() {
        let first = Provider {
            id: "first".into(),
            ..Provider::default()
        };
        let second = Provider {
            id: "second".into(),
            ..Provider::default()
        };
        let mut document = Document {
            providers: vec![first.clone(), second.clone()],
            ..Document::default()
        };
        let refreshed_first = Provider {
            updated_at: 10,
            ..first.clone()
        };
        let refreshed_second = Provider {
            updated_at: 20,
            ..second.clone()
        };

        merge_refreshed_provider(&mut document, &first, refreshed_first.clone()).unwrap();
        merge_refreshed_provider(&mut document, &second, refreshed_second.clone()).unwrap();
        assert_eq!(document.providers, [refreshed_first, refreshed_second]);

        document.providers[0].url = "https://new.example/rules".into();
        assert!(merge_refreshed_provider(&mut document, &first, first.clone()).is_err());
        assert_eq!(document.providers[0].url, "https://new.example/rules");
    }

    #[test]
    fn keeps_the_digest_on_304_and_matches_identical_200_bodies() {
        let body = b"example.test\n".to_vec();
        let original = Provider {
            accepted_sha256: crate::sha256::hex(&body),
            etag: "\"old\"".into(),
            ..Provider::default()
        };
        let mut response = crate::fetch::Response {
            status: 304,
            headers: vec![("etag".into(), "\"new\"".into())],
            body: Vec::new(),
            download_outbound: None,
            fetched_url: String::new(),
        };
        let unchanged = refreshed_provider(&original, &response).unwrap();
        assert_eq!(unchanged.accepted_sha256, original.accepted_sha256);
        assert_eq!(unchanged.etag, "\"new\"");
        assert!(unchanged.updated_at > 0);

        response.status = 200;
        response.body = body;
        assert_eq!(
            refreshed_provider(&original, &response)
                .unwrap()
                .accepted_sha256,
            original.accepted_sha256
        );
        response.body.push(b'\n');
        assert_ne!(
            refreshed_provider(&original, &response)
                .unwrap()
                .accepted_sha256,
            original.accepted_sha256
        );
    }
}

fn begin_commit(id: &str, cancel: &Arc<AtomicBool>) -> Result<(), String> {
    let mut updates = UPDATES.get_or_init(Default::default).lock().unwrap();
    let job = updates
        .get_mut(id)
        .filter(|job| {
            job.cancellation
                .as_ref()
                .is_some_and(|flag| Arc::ptr_eq(flag, cancel))
        })
        .ok_or("规则集更新任务已结束")?;
    if cancel.load(Ordering::Acquire) || crate::runtime::stopping() {
        return Err("更新已取消；原内容保持不变".into());
    }
    job.status["state"] = json!("applying");
    Ok(())
}

pub fn cancel_refresh(id: &str) -> Result<Value, String> {
    let updates = UPDATES.get_or_init(Default::default).lock().unwrap();
    let job = updates
        .get(id)
        .filter(|job| job.status["state"] == "running")
        .ok_or("更新已进入应用阶段或已结束，请等待结果")?;
    let flag = job.cancellation.as_ref().ok_or("规则集未在更新")?;
    flag.store(true, Ordering::Release);
    Ok(json!({"cancel_requested":true}))
}

fn finish_refresh(id: &str, cancel: &Arc<AtomicBool>, status: Result<bool, &str>) -> bool {
    let mut updates = UPDATES.get_or_init(Default::default).lock().unwrap();
    if let Some(job) = updates.get_mut(id).filter(|job| {
        job.cancellation
            .as_ref()
            .is_some_and(|flag| Arc::ptr_eq(flag, cancel))
    }) {
        let cancelled = job.status["state"] == "running"
            && (cancel.load(Ordering::Acquire) || crate::runtime::stopping());
        job.status = match status {
            Ok(changed) => json!({"state":"success","at":timestamp(),"changed":changed}),
            Err(error) => json!({
                "state": if cancelled { "cancelled" } else { "failed" },
                "message": error,
                "at": timestamp(),
            }),
        };
        job.cancellation = None;
        return cancelled;
    }
    false
}

pub fn refresh_async(id: &str) -> Result<Value, String> {
    if !current()
        .document
        .providers
        .iter()
        .any(|provider| provider.id == id && provider.source == "http")
    {
        return Err("远程规则集不存在".into());
    }
    let id = id.to_owned();
    let flag = Arc::new(AtomicBool::new(false));
    let operation = {
        let mut jobs = UPDATES.get_or_init(Default::default).lock().unwrap();
        if jobs.get(&id).is_some_and(|job| job.cancellation.is_some()) {
            return Err("规则集正在更新".into());
        }
        if jobs
            .values()
            .filter(|job| job.cancellation.is_some())
            .count()
            >= 2
        {
            return Err("已有两个资源正在下载，请稍后更新".into());
        }
        let operation = crate::probes::create_operation("rule_provider_refresh");
        jobs.insert(
            id.clone(),
            UpdateJob {
                status: json!({"state":"running","operation_id":operation}),
                cancellation: Some(Arc::clone(&flag)),
            },
        );
        operation
    };
    let (worker, provider, cancel) = (operation.clone(), id.clone(), Arc::clone(&flag));
    let spawned = std::thread::Builder::new()
        .name("rules-refresh".into())
        .spawn(move || {
            match refresh(&provider, &cancel) {
                Ok(changed) => {
                    finish_refresh(&provider, &cancel, Ok(changed));
                    crate::probes::finish_operation(
                        &worker,
                        json!({"id":provider,"changed":changed}).to_string(),
                    );
                }
                Err(error) => {
                    let cancelled = finish_refresh(&provider, &cancel, Err(&error));
                    crate::probes::fail_operation(
                        &worker,
                        if cancelled {
                            "cancelled"
                        } else {
                            "rule_provider_refresh_failed"
                        },
                        &error,
                    );
                }
            }
            crate::events::emit(
                "runtime.updated",
                json!({"reason":"rule_provider_refresh","id":provider}).to_string(),
            );
        });
    if let Err(error) = spawned {
        let message = error.to_string();
        finish_refresh(&id, &flag, Err(&message));
        crate::probes::fail_operation(&operation, "rule_provider_refresh_failed", &message);
        return Err(message);
    }
    serde_json::from_str(&crate::probes::accepted(operation, "rule_provider_refresh").body)
        .map_err(|error| error.to_string())
}
pub fn start(shutdown: crate::runtime::Shutdown) -> std::thread::JoinHandle<()> {
    std::thread::spawn(move || {
        let mut retry = BTreeMap::<String, (u64, u32, u64)>::new();
        while !shutdown.wait(std::time::Duration::from_secs(30)) {
            housekeeping();
            let now = timestamp();
            let snapshot = current();
            retry.retain(|id, _| snapshot.document.providers.iter().any(|p| &p.id == id));
            for p in snapshot
                .document
                .providers
                .iter()
                .filter(|p| p.enabled && p.source == "http")
            {
                let state = retry.entry(p.id.clone()).or_insert((0, 0, p.updated_at));
                if state.2 != p.updated_at {
                    *state = (0, 0, p.updated_at)
                }
                let jitter = u64::from(p.id.bytes().fold(0u8, |a, b| a.wrapping_add(b))) % 31;
                if now
                    >= p.updated_at
                        .saturating_add(p.interval)
                        .saturating_add(jitter)
                    && now >= state.0
                {
                    if refresh_async(&p.id).is_ok() {
                        state.1 = (state.1 + 1).min(7);
                        state.0 = now + (30u64 << state.1).min(3600) + jitter;
                    }
                }
            }
        }
    })
}
pub fn entries(id: &str, offset: usize, query: &str) -> Result<Value, String> {
    let snapshot = current();
    let set = snapshot.sets.get(id).ok_or("规则集未启用或不存在")?;
    let needle = query.to_lowercase();
    let rows = set
        .set
        .entries
        .iter()
        .filter(|v| v.to_lowercase().contains(&needle))
        .skip(offset)
        .take(100)
        .cloned()
        .collect::<Vec<_>>();
    Ok(
        json!({"id":id,"total":set.set.entries.len(),"offset":offset,"entries":rows,"sha256":set.digest}),
    )
}
pub fn retarget_outbound(old: &str, replacement: Option<&str>) -> Result<Arc<Snapshot>, String> {
    let mut document = current().document.clone();
    for outbound in document
        .bindings
        .iter_mut()
        .map(|p| &mut p.outbound)
        .chain(document.resolvers.iter_mut().map(|p| &mut p.outbound))
        .chain(document.providers.iter_mut().map(|p| &mut p.outbound))
    {
        if outbound == old {
            *outbound = replacement
                .ok_or("此出站仍被分类规则、DNS 上游或规则集下载引用，请选择替换出站")?
                .to_string();
        }
    }
    Ok(Arc::new(compile(document)?))
}
pub(crate) fn references_provider_id(condition: &str, provider_id: &str) -> bool {
    let mut rest = condition;
    while let Some(pos) = rest.find("ruleset(") {
        let after = &rest[pos + "ruleset(".len()..];
        let Some(end) = after.find(')') else {
            break;
        };
        let arg = after[..end].trim().trim_matches('"').trim_matches('\'').trim();
        if arg == provider_id {
            return true;
        }
        rest = &after[end + 1..];
    }
    false
}

pub(crate) fn upsert_provider_binding(
    doc: &mut Document,
    provider_id: &str,
    provider_name: &str,
    outbound: &str,
) {
    let outbound = outbound.trim();
    if outbound.is_empty() {
        return;
    }
    if let Some(existing) = doc
        .bindings
        .iter_mut()
        .find(|b| references_provider_id(&b.condition, provider_id))
    {
        existing.outbound = outbound.to_owned();
        existing.enabled = true;
        return;
    }
    let binding = Binding {
        id: format!("route_{provider_id}"),
        name: if provider_name.trim().is_empty() {
            provider_id.to_owned()
        } else {
            provider_name.to_owned()
        },
        enabled: true,
        condition: format!("ruleset({provider_id:?})"),
        outbound: outbound.to_owned(),
    };
    if provider_id == "preset_ads" {
        doc.bindings.insert(0, binding);
    } else if provider_id != "preset_foreign_domains" {
        if let Some(idx) = doc
            .bindings
            .iter()
            .position(|b| references_provider_id(&b.condition, "preset_foreign_domains"))
        {
            doc.bindings.insert(idx, binding);
        } else {
            doc.bindings.push(binding);
        }
    } else {
        doc.bindings.push(binding);
    }
}

pub fn import(body: &str) -> Result<Value, String> {
    #[derive(serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Request {
        revision: String,
        provider: Provider,
        base64: Option<String>,
        #[serde(default)]
        route_outbound: Option<String>,
    }
    let mut req: Request = serde_json::from_str(body).map_err(|e| e.to_string())?;
    if req.provider.source == "http" {
        let response = crate::dns_transport::with_bootstrap(|| {
            crate::fetch::get_via_headers(
                &req.provider.url,
                "LemonVPN-Rules/1",
                16 * 1024 * 1024,
                &req.provider.outbound,
                &req.provider.headers,
            )
        })?;
        req.provider.etag = response
            .headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case("etag"))
            .map(|(_, v)| v.clone())
            .unwrap_or_default();
        req.provider.last_modified = response
            .headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case("last-modified"))
            .map(|(_, v)| v.clone())
            .unwrap_or_default();
        if response.status != 200 {
            return Err(format!("规则服务器返回 HTTP {}", response.status));
        }
        req.base64 = Some(crate::base64::encode(&response.body));
    }
    if let Some(encoded) = req.base64 {
        let bytes = crate::base64::decode(&encoded).ok_or("文件编码无效")?;
        set::compile(&req.provider, &bytes)?;
        let digest = crate::sha256::hex(&bytes);
        crate::storage::write_atomic(&directory().join("assets").join(&digest), &bytes)
            .map_err(|e| e.to_string())?;
        req.provider.accepted_sha256 = digest;
        req.provider.content.clear();
        if req.provider.source != "http" {
            req.provider.source = "file".into();
        }
    }
    req.provider.updated_at = timestamp();
    let _serial = APPLY.lock().unwrap_or_else(|p| p.into_inner());
    let active = current();
    if active.revision != req.revision {
        return Err("配置已更新，请重新加载".into());
    }
    let provider_id = req.provider.id.clone();
    let provider_name = req.provider.name.clone();
    let mut doc = active.document.clone();
    if let Some(slot) = doc.providers.iter_mut().find(|p| p.id == req.provider.id) {
        *slot = req.provider
    } else {
        doc.providers.push(req.provider)
    }
    if let Some(route_outbound) = req.route_outbound.as_deref() {
        upsert_provider_binding(&mut doc, &provider_id, &provider_name, route_outbound);
    }
    apply(doc)?;
    Ok(status())
}

static IMPORTS: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
pub struct ImportPermit;
impl Drop for ImportPermit {
    fn drop(&mut self) {
        IMPORTS.fetch_sub(1, std::sync::atomic::Ordering::AcqRel);
    }
}
pub fn import_permit() -> Result<ImportPermit, String> {
    if IMPORTS.fetch_add(1, std::sync::atomic::Ordering::AcqRel) >= 2 {
        IMPORTS.fetch_sub(1, std::sync::atomic::Ordering::AcqRel);
        return Err("已有两个资源正在导入".into());
    }
    Ok(ImportPermit)
}

// Keep the active revision and recent recovery points; orphan downloads age out.
fn housekeeping() {
    let Ok(_serial) = APPLY.try_lock() else {
        return;
    };
    let active = current();
    if let Some(updates) = UPDATES.get() {
        updates.lock().unwrap().retain(|id, value| {
            active.document.providers.iter().any(|p| p.id == *id)
                || value.cancellation.is_some()
        });
    }
    let mut keep = HashSet::from([active.revision.clone()]);
    let mut revisions = fs::read_dir(directory())
        .into_iter()
        .flatten()
        .filter_map(Result::ok)
        .take(5000)
        .filter_map(|entry| {
            let name = entry.file_name().to_str()?.to_owned();
            let id = name.strip_suffix(".json")?;
            if !digest_valid(id) || !entry.file_type().ok()?.is_file() {
                return None;
            }
            Some((
                entry.metadata().ok()?.modified().ok()?,
                id.to_string(),
                entry.path(),
            ))
        })
        .collect::<Vec<_>>();
    revisions.sort_by_key(|(at, _, _)| std::cmp::Reverse(*at));
    for (_, id, _) in revisions.iter().take(3) {
        keep.insert(id.clone());
    }
    let mut assets = HashSet::new();
    for (_, id, path) in &revisions {
        if keep.contains(id) {
            if fs::metadata(path)
                .ok()
                .is_some_and(|m| m.len() <= 32 * 1024 * 1024)
            {
                if let Ok(bytes) = fs::read(path) {
                    if let Ok(doc) = serde_json::from_slice::<Document>(&bytes) {
                        assets.extend(doc.providers.into_iter().map(|p| p.accepted_sha256));
                    }
                }
            }
        } else if path
            .metadata()
            .ok()
            .and_then(|m| m.modified().ok())
            .and_then(|m| m.elapsed().ok())
            .is_some_and(|age| age.as_secs() > 300)
        {
            let _ = fs::remove_file(path);
        }
    }
    assets.extend(
        active
            .document
            .providers
            .iter()
            .map(|p| p.accepted_sha256.clone()),
    );
    for entry in fs::read_dir(directory().join("assets"))
        .into_iter()
        .flatten()
        .filter_map(Result::ok)
        .take(5000)
    {
        let Some(name) = entry.file_name().to_str().map(str::to_string) else {
            continue;
        };
        if digest_valid(&name)
            && !assets.contains(&name)
            && entry.file_type().ok().is_some_and(|t| t.is_file())
            && entry
                .metadata()
                .ok()
                .and_then(|m| m.modified().ok())
                .and_then(|m| m.elapsed().ok())
                .is_some_and(|age| age.as_secs() > 300)
        {
            let _ = fs::remove_file(entry.path());
        }
    }
}
