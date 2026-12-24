//! The three files retain the existing on-disk format. A private rollback
//! journal covers rotation and, when necessary, first-time activation.
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use rcgen::{
    BasicConstraints, Certificate, CertificateParams, DistinguishedName, DnType, IsCa, KeyPair,
    KeyUsagePurpose, SerialNumber,
};
use ring::signature::{UnparsedPublicKey, ECDSA_P256_SHA256_ASN1};
use rustls::pki_types::CertificateDer;
use serde::{Deserialize, Serialize};

use super::SETTINGS_FILE;
use crate::{base64, platform, sha256, storage};

const CA_DIR: &str = "mitm";
const CERT: &str = "ca.crt";
const KEY: &str = "ca.key";
const META: &str = "ca.meta.json";
const JOURNAL: &str = ".ca-rollback.json";
const BROKEN: &str = "本地 CA 证书、私钥或元数据损坏或不匹配，请恢复文件或显式重新生成";

#[derive(Serialize, Deserialize)]
struct CaMeta {
    serial: Vec<u8>,
    not_before_secs: u64,
    not_after_secs: u64,
}

pub(super) struct LoadedCa {
    pub cert: Certificate,
    pub key: KeyPair,
    pub cert_pem: String,
    pub cert_der: CertificateDer<'static>,
    pub fingerprint_sha256: String,
    pub created_at: Option<SystemTime>,
    meta: CaMeta,
}

impl LoadedCa {
    pub fn valid_now(&self) -> bool {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        (self.meta.not_before_secs..self.meta.not_after_secs).contains(&now)
    }
}

pub(super) fn cert_path(dir: &Path) -> PathBuf {
    dir.join(CA_DIR).join(CERT)
}

fn build_ca_params(meta: &CaMeta) -> CertificateParams {
    let mut params = CertificateParams::default();
    let mut dn = DistinguishedName::new();
    dn.push(DnType::CommonName, "LemonVPN Local Root CA");
    dn.push(DnType::OrganizationName, "LemonVPN");
    params.distinguished_name = dn;
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    params.serial_number = Some(SerialNumber::from_slice(&meta.serial));
    params.key_usages = vec![
        KeyUsagePurpose::KeyCertSign,
        KeyUsagePurpose::CrlSign,
        KeyUsagePurpose::DigitalSignature,
    ];
    params.not_before = (UNIX_EPOCH + Duration::from_secs(meta.not_before_secs)).into();
    params.not_after = (UNIX_EPOCH + Duration::from_secs(meta.not_after_secs)).into();
    params
}

fn format_fingerprint(der: &[u8]) -> String {
    let hex = sha256::hex(der).to_ascii_uppercase();
    hex.as_bytes()
        .chunks(2)
        .map(|c| std::str::from_utf8(c).unwrap_or(""))
        .collect::<Vec<_>>()
        .join(":")
}

// P-256 ECDSA signatures are randomized. Compare the signed data, including
// the public key, serial, validity and CA constraints, then check the actual
// signature from disk. Never substitute a synthesized certificate on failure.
fn signed_parts(der: &[u8]) -> Option<(Vec<u8>, Vec<u8>, Vec<u8>)> {
    let (data, algorithm, (signature, bits)) = yasna::parse_der(der, |reader| {
        reader.read_sequence(|seq| {
            Ok((
                seq.next().read_der()?,
                seq.next().read_der()?,
                seq.next().read_bitvec_bytes()?,
            ))
        })
    })
    .ok()?;
    (bits == signature.len() * 8).then_some((data, algorithm, signature))
}

fn decode_cert(
    pem: &str,
    expected: &Certificate,
    key: &KeyPair,
) -> Option<CertificateDer<'static>> {
    let inner = pem
        .trim()
        .strip_prefix("-----BEGIN CERTIFICATE-----")?
        .strip_suffix("-----END CERTIFICATE-----")?;
    let b64: String = inner.split_ascii_whitespace().collect();
    let der = base64::decode(&b64)?;
    if base64::encode(&der) != b64 {
        return None;
    }
    let (data, alg, sig) = signed_parts(&der)?;
    let (want, algo, _) = signed_parts(expected.der().as_ref())?;
    if data != want || alg != algo {
        return None;
    }
    UnparsedPublicKey::new(&ECDSA_P256_SHA256_ASN1, key.public_key_raw())
        .verify(&data, &sig)
        .ok()?;
    Some(CertificateDer::from(der))
}

pub(super) fn read_file(path: &Path, limit: u64) -> io::Result<Option<Vec<u8>>> {
    match fs::symlink_metadata(path) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e),
        Ok(meta) if !meta.is_file() || meta.len() > limit => {
            Err(io::Error::other("文件类型或大小异常"))
        }
        Ok(_) => fs::read(path).map(Some),
    }
}

fn private_root(dir: &Path, create: bool) -> io::Result<Option<PathBuf>> {
    let root = dir.join(CA_DIR);
    match fs::symlink_metadata(&root) {
        Err(e) if e.kind() == io::ErrorKind::NotFound && !create => return Ok(None),
        Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e),
        Ok(meta) if !meta.is_dir() => return Err(io::Error::other("CA 目录无效")),
        _ => (),
    }
    platform::managed::private_dir(&root)?;
    Ok(Some(root))
}

pub(super) fn load(dir: &Path) -> Result<Option<Arc<LoadedCa>>, String> {
    let root = dir.join(CA_DIR);
    let [cert, key, meta] = read_ca_files(&root).map_err(|e| format!("无法读取本地 CA: {e}"))?;
    if cert.is_none() && key.is_none() && meta.is_none() {
        return Ok(None);
    }
    let cert_pem = String::from_utf8(cert.ok_or(BROKEN)?).map_err(|_| BROKEN)?;
    let key_pem = String::from_utf8(key.ok_or(BROKEN)?).map_err(|_| BROKEN)?;
    let meta: CaMeta = serde_json::from_slice(&meta.ok_or(BROKEN)?).map_err(|_| BROKEN)?;
    if meta.serial.len() != 16
        || !(1..=127).contains(&meta.serial[0])
        || meta.not_before_secs >= meta.not_after_secs
        || meta.not_after_secs > 253_402_300_799
    {
        return Err(BROKEN.into());
    }
    let key = KeyPair::from_pem(&key_pem).map_err(|_| BROKEN)?;
    let cert = build_ca_params(&meta)
        .self_signed(&key)
        .map_err(|_| BROKEN)?;
    let cert_der = decode_cert(&cert_pem, &cert, &key).ok_or(BROKEN)?;
    let loaded = LoadedCa {
        fingerprint_sha256: format_fingerprint(cert_der.as_ref()),
        cert,
        key,
        cert_pem,
        cert_der,
        created_at: fs::metadata(cert_path(dir)).and_then(|m| m.modified()).ok(),
        meta,
    };
    if !loaded.valid_now() {
        return Err("本地 CA 不在有效期内，请检查系统时间或重新生成证书".into());
    }
    Ok(Some(Arc::new(loaded)))
}

type CaFiles = [Option<Vec<u8>>; 3];
fn read_ca_files(root: &Path) -> io::Result<CaFiles> {
    Ok([
        read_file(&root.join(CERT), 65536)?,
        read_file(&root.join(KEY), 65536)?,
        read_file(&root.join(META), 65536)?,
    ])
}

#[derive(Serialize, Deserialize)]
struct Backup {
    files: CaFiles,
    include_config: bool,
    config: Option<Vec<u8>>,
}

fn restore(path: &Path, previous: Option<&[u8]>) -> io::Result<()> {
    if let Some(data) = previous {
        storage::write_atomic(path, data)
    } else {
        match fs::remove_file(path) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
            result => result,
        }
    }
}

fn rollback(dir: &Path, root: &Path) -> io::Result<()> {
    let journal = root.join(JOURNAL);
    let Some(data) = read_file(&journal, 6 * 1024 * 1024)? else {
        return Ok(());
    };
    let backup: Backup =
        serde_json::from_slice(&data).map_err(|_| io::Error::other("CA 恢复文件损坏"))?;
    if backup.include_config {
        restore(&dir.join(SETTINGS_FILE), backup.config.as_deref())?;
    }
    for (name, file) in [CERT, KEY, META].into_iter().zip(&backup.files) {
        restore(&root.join(name), file.as_deref())?;
    }
    fs::remove_file(journal)
}

pub(super) fn recover(dir: &Path) -> Result<(), String> {
    let Some(root) = private_root(dir, false).map_err(|e| format!("保护 CA 目录失败: {e}"))?
    else {
        return Ok(());
    };
    rollback(dir, &root).map_err(|e| format!("恢复 CA 事务失败: {e}"))
}

pub(super) fn replace(dir: &Path, settings: Option<&[u8]>) -> Result<(), String> {
    use ring::rand::SecureRandom;
    let root = private_root(dir, true)
        .map_err(|e| format!("保护 CA 目录失败: {e}"))?
        .ok_or(BROKEN)?;
    rollback(dir, &root).map_err(|e| format!("恢复 CA 事务失败: {e}"))?;
    let mut serial = [0u8; 16];
    ring::rand::SystemRandom::new()
        .fill(&mut serial)
        .map_err(|_| "生成 CA 序列号失败".to_owned())?;
    serial[0] &= 0x7f;
    if serial[0] == 0 {
        serial[0] = 1;
    }
    let now_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let meta = CaMeta {
        serial: serial.to_vec(),
        not_before_secs: now_secs.saturating_sub(86_400),
        not_after_secs: now_secs.saturating_add(3650 * 86_400),
    };
    let params = build_ca_params(&meta);

    let key = KeyPair::generate().map_err(|e| format!("生成 CA 私钥失败: {e}"))?;
    let cert = params
        .self_signed(&key)
        .map_err(|e| format!("签发 CA 证书失败: {e}"))?;
    let cert_pem = cert.pem();
    let key_pem = key.serialize_pem();

    let journal = root.join(JOURNAL);
    let operation = || -> io::Result<()> {
        let backup = Backup {
            files: read_ca_files(&root)?,
            include_config: settings.is_some(),
            config: if settings.is_some() {
                read_file(&dir.join(SETTINGS_FILE), 1024 * 1024)?
            } else {
                None
            },
        };
        storage::write_atomic(&journal, &serde_json::to_vec(&backup)?)?;
        storage::write_atomic(&root.join(KEY), key_pem.as_bytes())?;
        storage::write_atomic(&root.join(META), &serde_json::to_vec_pretty(&meta)?)?;
        storage::write_atomic(&root.join(CERT), cert_pem.as_bytes())?;
        if let Some(data) = settings {
            storage::write_atomic(&dir.join(SETTINGS_FILE), data)?;
        }
        if !load(dir)
            .map_err(io::Error::other)?
            .is_some_and(|disk| disk.cert_der.as_ref() == cert.der().as_ref())
        {
            return Err(io::Error::other(BROKEN));
        }
        fs::remove_file(&journal)
    };
    operation().map_err(|err| match rollback(dir, &root) {
        Ok(()) => format!("保存 CA 失败: {err}"),
        Err(rollback) => format!("保存 CA 失败: {err}，恢复失败: {rollback}"),
    })
}
