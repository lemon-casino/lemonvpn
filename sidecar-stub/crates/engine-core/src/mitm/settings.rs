//! Only a validated configuration with an intact local CA can opt a DNS host in.
//! Changes are serialized with certificate issuance and publication of HTTP previews.
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock};
use std::time::{Duration, SystemTime};

use rcgen::{CertificateParams, DistinguishedName, DnType, KeyPair, KeyUsagePurpose, SanType};
use rustls::crypto::ring as ring_crypto;
use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::{ClientConfig, RootCertStore, ServerConfig};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::{config, sha256, state, storage};

mod ca;
#[cfg(test)]
mod tests;

const SETTINGS_FILE: &str = "mitm.json";
const MAX_LEAF_CACHE: usize = 256;
const DEFAULT_MAX_BODY_BYTES: usize = 64 * 1024;
const MAX_PATTERNS: usize = 256;

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct MitmConfig {
    pub enabled: bool,
    pub hosts: Vec<String>,
    pub exclude_hosts: Vec<String>,
    pub capture_bodies: bool,
    #[serde(default = "default_max_body")]
    pub max_body_bytes: usize,
    #[serde(default = "default_true")]
    pub block_quic: bool,
    #[serde(default, skip_serializing)]
    pub revision: Option<String>,
}

fn default_true() -> bool {
    true
}

fn default_max_body() -> usize {
    DEFAULT_MAX_BODY_BYTES
}

impl Default for MitmConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            hosts: Vec::new(),
            exclude_hosts: Vec::new(),
            capture_bodies: true,
            max_body_bytes: DEFAULT_MAX_BODY_BYTES,
            block_quic: true,
            revision: None,
        }
    }
}

// Reject address literals (including abbreviated IPv4 forms), local names and
// malformed patterns before removing the optional single DNS root dot.
fn dns_host(name: &str) -> Option<String> {
    let host = name.strip_suffix('.').unwrap_or(name).to_ascii_lowercase();
    let last = host.rsplit('.').next()?;
    if host.is_empty()
        || host.len() > 253
        || !host.is_ascii()
        || matches!(last, "localhost" | "localhost6" | "localdomain" | "local")
        || last.bytes().all(|b| b.is_ascii_digit())
        || last
            .strip_prefix("0x")
            .is_some_and(|s| s.bytes().all(|b| b.is_ascii_hexdigit()))
        || host.split('.').any(|label| {
            label.is_empty()
                || label.len() > 63
                || label.starts_with('-')
                || label.ends_with('-')
                || !label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
    {
        return None;
    }
    Some(host)
}

fn patterns(raw: Vec<String>, label: &str) -> Result<Vec<String>, String> {
    if raw.len() > MAX_PATTERNS {
        return Err(format!(
            "{label}最多允许 {MAX_PATTERNS} 行，请精简后重新保存"
        ));
    }
    let mut result = Vec::with_capacity(raw.len());
    for (i, value) in raw.iter().enumerate() {
        let value = value.trim();
        if value == "*" {
            result.push(value.to_owned());
            continue;
        }
        let suffix = value.strip_prefix("*.").or_else(|| value.strip_prefix('.'));
        let host = dns_host(suffix.unwrap_or(value)).ok_or_else(|| {
            format!(
                "{label}第 {} 行无效，请使用域名、*.example.com 或单独的 *",
                i + 1
            )
        })?;
        result.push(if suffix.is_some() {
            format!("*.{host}")
        } else {
            host
        });
    }
    result.sort();
    result.dedup();
    Ok(result)
}

fn pattern_matches(pattern: &str, host: &str) -> bool {
    if pattern == "*" {
        return true;
    }
    if let Some(base) = pattern.strip_prefix("*.") {
        return host == base
            || host
                .strip_suffix(base)
                .is_some_and(|prefix| prefix.ends_with('.'));
    }
    pattern == host
}

impl MitmConfig {
    fn validate(mut self) -> Result<Self, String> {
        self.hosts = patterns(self.hosts, "解密域名")?;
        self.exclude_hosts = patterns(self.exclude_hosts, "排除域名")?;
        if !(4096..=262_144).contains(&self.max_body_bytes) {
            return Err("单条正文上限必须在 4096 至 262144 字节之间".into());
        }
        self.revision = None;
        Ok(self)
    }

    fn matches(&self, host: &str) -> bool {
        self.enabled
            && !self
                .exclude_hosts
                .iter()
                .any(|pat| pattern_matches(pat, host))
            && self.hosts.iter().any(|pat| pattern_matches(pat, host))
    }
}

#[derive(Default)]
struct MitmState {
    loaded_dir: Option<PathBuf>,
    config: MitmConfig,
    revision: String,
    config_error: Option<String>,
    ca_error: Option<String>,
    ca: Option<Arc<ca::LoadedCa>>,
    leaf_cache: HashMap<String, Arc<ServerConfig>>,
}

static STATE: OnceLock<Mutex<MitmState>> = OnceLock::new();
static EPOCH: AtomicU64 = AtomicU64::new(0);

pub(super) fn policy_epoch() -> u64 {
    EPOCH.load(Ordering::Acquire)
}

fn state_mutex() -> MutexGuard<'static, MitmState> {
    STATE
        .get_or_init(Default::default)
        .lock()
        .unwrap_or_else(|p| p.into_inner())
}

pub(super) fn with_current_policy(epoch: u64, publish: impl FnOnce()) {
    let _guard = state_mutex();
    if policy_epoch() == epoch {
        publish();
    }
}

fn lock_state(refresh: bool) -> MutexGuard<'static, MitmState> {
    let mut guard = state_mutex();
    let dir = config::data_dir();
    if refresh || guard.loaded_dir.as_deref() != Some(dir.as_path()) {
        guard.refresh(&dir);
    }
    guard
}

fn read_config(dir: &Path) -> (String, Result<MitmConfig, String>) {
    let raw = match ca::read_file(&dir.join(SETTINGS_FILE), 1024 * 1024) {
        Ok(Some(raw)) => raw,
        Ok(None) => return ("absent".into(), Ok(MitmConfig::default())),
        Err(e) => {
            return (
                "unreadable".into(),
                Err(format!("无法读取 HTTPS 解密配置: {e}")),
            )
        }
    };
    let result = serde_json::from_slice::<MitmConfig>(&raw)
        .map_err(|_| "HTTPS 解密配置损坏，请检查 mitm.json 或显式重置设置".to_owned())
        .and_then(MitmConfig::validate);
    (sha256::hex(&raw), result)
}

impl MitmState {
    fn refresh(&mut self, dir: &Path) {
        let recovery = ca::recover(dir);
        let (revision, cfg) = read_config(dir);
        let cfg = recovery.clone().and(cfg);
        let config_error = cfg.as_ref().err().cloned();
        let cfg = cfg.unwrap_or_default();
        let loaded = recovery.and_then(|_| ca::load(dir));
        let mut ca_error = loaded.as_ref().err().cloned();
        let loaded = loaded.unwrap_or(None);
        let same_dir = self.loaded_dir.as_deref() == Some(dir);
        if ca_error.is_none()
            && loaded.is_none()
            && (cfg.enabled || (same_dir && (self.ca.is_some() || self.ca_error.is_some())))
        {
            ca_error = Some("本地 CA 文件已丢失，请恢复文件或显式重新生成".into());
        }
        if !same_dir
            || cfg != self.config
            || self.ca_error != ca_error
            || self.config_error != config_error
            || self.ca.as_ref().map(|c| &c.fingerprint_sha256)
                != loaded.as_ref().map(|c| &c.fingerprint_sha256)
        {
            self.leaf_cache.clear();
            EPOCH.fetch_add(1, Ordering::AcqRel);
        }
        self.loaded_dir = Some(dir.to_owned());
        self.config = cfg;
        self.config_error = config_error;
        self.revision = revision;
        self.ca = loaded;
        self.ca_error = ca_error;
    }

    fn matches(&self, host: &str) -> bool {
        self.ca.as_ref().is_some_and(|c| c.valid_now()) && self.config.matches(host)
    }

    fn status(&self, dir: &Path) -> Value {
        let ca = self.ca.as_ref();
        json!({
            "enabled": self.config.enabled,
            "hosts": self.config.hosts,
            "exclude_hosts": self.config.exclude_hosts,
            "capture_bodies": self.config.capture_bodies,
            "max_body_bytes": self.config.max_body_bytes,
            "block_quic": self.config.block_quic,
            "revision": self.revision,
            "config_error":self.config_error,
            "ca_error":self.ca_error,
            "ca": {
                "exists": ca.is_some(),
                "fingerprint_sha256": ca.map(|c| &c.fingerprint_sha256),
                "cert_path": ca::cert_path(dir).to_string_lossy(),
                "created_at":ca.and_then(|c| c.created_at).map(state::iso8601)
            },
        })
    }

    fn save(&mut self, dir: &Path, next: MitmConfig) -> Result<Value, String> {
        if next.revision.as_ref().is_some_and(|v| *v != self.revision) {
            return Err("HTTPS 解密配置已变化，请刷新后重试".into());
        }
        if let Some(e) = &self.config_error {
            if self.revision == "unreadable"
                || next.revision.is_none()
                || next.enabled
                || !next.hosts.is_empty()
                || !next.exclude_hosts.is_empty()
                || next.capture_bodies
                || next.block_quic
            {
                return Err(e.clone());
            }
            ca::recover(dir)?;
        }
        let next = next.validate()?;
        let data = serde_json::to_vec_pretty(&next).map_err(|e| e.to_string())?;
        if next.enabled && self.ca.is_none() {
            if let Some(error) = &self.ca_error {
                return Err(error.clone());
            }
            self.rotate(dir, Some(&data))?;
        } else if next != self.config || self.config_error.is_some() {
            storage::write_atomic(&dir.join(SETTINGS_FILE), &data)
                .map_err(|e| format!("保存 HTTPS 解密配置失败: {e}"))?;
            self.refresh(dir);
        }
        Ok(self.status(dir))
    }

    fn rotate(&mut self, dir: &Path, settings: Option<&[u8]>) -> Result<(), String> {
        let result = ca::replace(dir, settings);
        self.refresh(dir);
        result?;
        if let Some(e) = &self.ca_error {
            return Err(e.clone());
        }
        Ok(())
    }

    fn download(&mut self, dir: &Path) -> Result<String, String> {
        if let Some(e) = &self.ca_error {
            return Err(e.clone());
        }
        if self.ca.is_none() {
            if let Some(e) = &self.config_error {
                return Err(e.clone());
            }
            self.rotate(dir, None)?;
        }
        self.ca
            .as_ref()
            .map(|ca| ca.cert_pem.clone())
            .ok_or_else(|| "本地 CA 不可用".into())
    }
}

pub fn status_json() -> Value {
    lock_state(true).status(&config::data_dir())
}
pub fn update_config(next: MitmConfig) -> Result<Value, String> {
    lock_state(true).save(&config::data_dir(), next)
}
pub fn regenerate_ca() -> Result<Value, String> {
    let mut guard = lock_state(true);
    let dir = config::data_dir();
    guard.rotate(&dir, None)?;
    Ok(guard.status(&dir))
}
pub fn ca_cert_pem() -> Result<String, String> {
    lock_state(true).download(&config::data_dir())
}

pub(super) fn capture_policy(host: &str) -> Option<(u64, bool, usize)> {
    let name = dns_host(host)?;
    let guard = lock_state(false);
    guard.matches(&name).then(|| {
        (
            policy_epoch(),
            guard.config.capture_bodies,
            guard.config.max_body_bytes,
        )
    })
}

pub fn should_intercept(host: &str) -> bool {
    capture_policy(host).is_some()
}
pub fn should_block_quic(host: &str) -> bool {
    let Some(name) = dns_host(host) else {
        return false;
    };
    let guard = lock_state(false);
    guard.config.block_quic && guard.matches(&name)
}

pub(super) fn server_config_for(host: &str) -> Result<Arc<ServerConfig>, String> {
    // Keep the same lock from policy validation through cache insertion. A
    // concurrent CA rotation cannot publish a stale leaf after clearing it.
    cached_server_config(&mut lock_state(false), host)
}

fn cached_server_config(guard: &mut MitmState, host: &str) -> Result<Arc<ServerConfig>, String> {
    let key = dns_host(host).ok_or("无效的 HTTPS 域名")?;
    if !guard.matches(&key) {
        return Err("解密设置已更改或证书不可用".into());
    }
    if let Some(cfg) = guard.leaf_cache.get(&key) {
        return Ok(Arc::clone(cfg));
    }
    let ca = guard.ca.as_ref().ok_or("本地 CA 不可用")?;
    let mut params = CertificateParams::default();
    let mut dn = DistinguishedName::new();
    dn.push(DnType::CommonName, &key);
    params.distinguished_name = dn;
    params.subject_alt_names = vec![SanType::DnsName(
        key.clone().try_into().map_err(|_| "无效的 HTTPS 域名")?,
    )];
    let now = SystemTime::now();
    params.not_before = (now - Duration::from_secs(86_400)).into();
    params.not_after = (now + Duration::from_secs(365 * 86_400)).into();
    params.key_usages = vec![
        KeyUsagePurpose::DigitalSignature,
        KeyUsagePurpose::KeyEncipherment,
    ];
    params.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::ServerAuth];

    let leaf_key = KeyPair::generate().map_err(|e| format!("生成域名证书私钥失败: {e}"))?;
    let leaf_cert = params
        .signed_by(&leaf_key, &ca.cert, &ca.key)
        .map_err(|e| format!("签发域名证书失败: {e}"))?;

    let chain = vec![leaf_cert.der().clone(), ca.cert_der.clone()];
    let priv_key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(leaf_key.serialize_der()));
    let provider = Arc::new(ring_crypto::default_provider());
    let mut cfg = ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| e.to_string())?
        .with_no_client_auth()
        .with_single_cert(chain, priv_key)
        .map_err(|e| format!("构建 TLS ServerConfig 失败: {e}"))?;
    cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    let arc = Arc::new(cfg);

    if guard.leaf_cache.len() >= MAX_LEAF_CACHE {
        guard.leaf_cache.clear();
    }
    guard.leaf_cache.insert(key, Arc::clone(&arc));
    Ok(arc)
}

pub(super) fn upstream_client_config() -> &'static Arc<ClientConfig> {
    static CONFIG: OnceLock<Arc<ClientConfig>> = OnceLock::new();
    CONFIG.get_or_init(|| {
        let mut roots = RootCertStore::empty();
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        let provider = Arc::new(ring_crypto::default_provider());
        let mut cfg = ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .expect("safe TLS versions")
            .with_root_certificates(roots)
            .with_no_client_auth();
        cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
        Arc::new(cfg)
    })
}

#[cfg(test)]
pub(super) fn test_tls_configs(host: &str) -> (Arc<ServerConfig>, Arc<ClientConfig>) {
    let identity = rcgen::generate_simple_self_signed(vec![host.to_owned()]).unwrap();
    let cert = identity.cert.der().clone();
    let key = PrivateKeyDer::Pkcs8(identity.key_pair.serialize_der().into());
    let provider = Arc::new(ring_crypto::default_provider());
    let server = ServerConfig::builder_with_provider(provider.clone())
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![cert.clone()], key)
        .unwrap();
    let mut trusted = RootCertStore::empty();
    trusted.add(cert).unwrap();
    let client = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(trusted)
        .with_no_client_auth();
    (Arc::new(server), Arc::new(client))
}
