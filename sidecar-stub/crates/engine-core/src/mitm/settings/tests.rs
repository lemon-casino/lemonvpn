use super::*;
use std::fs;

struct Sandbox {
    root: PathBuf,
    _guard: MutexGuard<'static, ()>,
}
impl Sandbox {
    fn new() -> Self {
        let guard = crate::control::test_settings_lock();
        let nonce = crate::platform::managed::random_secret().unwrap();
        let root = std::env::temp_dir().join(format!("lemonvpn-mitm-test-{nonce}"));
        fs::create_dir(&root).unwrap();
        Self {
            root,
            _guard: guard,
        }
    }
}
impl Drop for Sandbox {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

fn enabled() -> MitmConfig {
    MitmConfig {
        enabled: true,
        hosts: vec!["*".into()],
        exclude_hosts: vec!["*.private.test".into()],
        ..Default::default()
    }
}

#[test]
fn patterns_match_on_dns_boundaries_and_exclusions_win() {
    assert!(pattern_matches("*", "api.example.com"));
    assert!(pattern_matches("api.example.com", "api.example.com"));
    assert!(!pattern_matches("api.example.com", "sub.api.example.com"));
    for positive in ["api.example.com", "a.b.example.com", "example.com"] {
        assert!(pattern_matches("*.example.com", positive));
    }
    assert!(!pattern_matches("*.example.com", "badexample.com"));
    let mut cfg = enabled();
    cfg.exclude_hosts = vec![".PRIVATE.Test.".into()];
    let cfg = cfg.validate().unwrap();
    assert!(!cfg.matches("bank.private.test"));
    assert!(!cfg.matches("private.test"));
    assert!(cfg.matches("notprivate.test"));
    assert_eq!(
        dns_host("WWW.Example.Test.").as_deref(),
        Some("www.example.test")
    );
    assert!(MitmConfig::default().block_quic);
}

#[test]
fn invalid_targets_and_patterns_cannot_widen_capture_or_quic_blocking() {
    for invalid in [
        "*.",
        "*..",
        "..",
        ".*",
        "a..b",
        "a b",
        "example.test:443",
        "https://test.example",
        "-x.test",
        "127.0.0.1",
        "142.251.156.119",
        "0",
        "127.1",
        "0177.0.0.1",
        "0x7f000001",
        "::1",
        "[::1]",
        "localhost",
        "LOCALHOST.",
        "a.localhost",
        "printer.local",
        "localhost.localdomain",
    ] {
        assert!(dns_host(invalid).is_none(), "{invalid}");
        assert!(!should_intercept(invalid), "{invalid}");
        assert!(!should_block_quic(invalid), "{invalid}");
        assert!(patterns(vec![invalid.into()], "test").is_err(), "{invalid}");
    }
    let mut cfg = enabled();
    cfg.exclude_hosts = vec!["first.example".into(); 256];
    cfg.exclude_hosts.push("last.example".into());
    assert!(cfg.validate().is_err());
}

#[test]
fn invalid_configuration_never_saves_partial_changes_or_drops_exclusions() {
    let sandbox = Sandbox::new();
    let root = &sandbox.root;
    let mut state = MitmState::default();
    state.refresh(root);
    let initial = state.save(root, enabled()).unwrap();
    assert_eq!(initial["ca"]["exists"], true);
    let original = fs::read(root.join(SETTINGS_FILE)).unwrap();
    let epoch = policy_epoch();
    for bad in [
        MitmConfig {
            hosts: vec!["*.".into()],
            ..enabled()
        },
        MitmConfig {
            exclude_hosts: vec!["a.test".into(); 257],
            ..enabled()
        },
        MitmConfig {
            exclude_hosts: vec!["https://invalid".into()],
            ..enabled()
        },
        MitmConfig {
            revision: Some("old".into()),
            ..enabled()
        },
        MitmConfig {
            max_body_bytes: usize::MAX,
            ..enabled()
        },
    ] {
        assert!(state.save(root, bad).is_err());
        assert_eq!(fs::read(root.join(SETTINGS_FILE)).unwrap(), original);
        assert_eq!(epoch, policy_epoch());
    }
    let mut disabled = MitmConfig {
        enabled: false,
        ..enabled()
    };
    disabled.revision = Some(state.revision.clone());
    state.save(root, disabled).unwrap();
    assert_ne!(epoch, policy_epoch());
    with_current_policy(epoch, || panic!("old capture reached publication"));
    assert!(!state.matches("example.test"));
    state.refresh(root);
    assert_eq!(
        initial["ca"]["fingerprint_sha256"],
        state.status(root)["ca"]["fingerprint_sha256"]
    );
}

#[test]
fn corrupted_config_fails_closed_and_needs_an_explicit_reset() {
    let sandbox = Sandbox::new();
    let root = &sandbox.root;
    let mut state = MitmState::default();
    state.refresh(root);
    state.save(root, enabled()).unwrap();
    let mut bad = enabled();
    bad.hosts = vec!["*.".into()];
    fs::write(root.join(SETTINGS_FILE), serde_json::to_vec(&bad).unwrap()).unwrap();
    state.refresh(root);
    assert!(state.config_error.is_some());
    assert!(!state.matches("api.example.test"));
    assert!(state.save(root, enabled()).is_err());
    let reset = MitmConfig {
        revision: Some(state.revision.clone()),
        capture_bodies: false,
        block_quic: false,
        ..Default::default()
    };
    let status = state.save(root, reset).unwrap();
    assert_eq!(status["enabled"], false);
    assert!(status["config_error"].is_null());
}

#[test]
fn cert_round_trips_and_rotation_invalidates_stale_cache_and_epoch() {
    let sandbox = Sandbox::new();
    let root = &sandbox.root;
    let mut state = MitmState::default();
    state.refresh(root);
    let pem = state.download(root).unwrap();
    let ca = state.ca.as_ref().unwrap().clone();
    assert_eq!(ca.fingerprint_sha256.split(':').count(), 32);
    assert_eq!(ca.cert_pem, pem);
    let reloaded = ca::load(root).unwrap().unwrap();
    assert_eq!(reloaded.cert_der, ca.cert_der);
    assert_eq!(reloaded.fingerprint_sha256, ca.fingerprint_sha256);
    state.save(root, enabled()).unwrap();
    assert!(cached_server_config(&mut state, "bank.private.test").is_err());
    let epoch = policy_epoch();
    let first = cached_server_config(&mut state, "preview.example.test").unwrap();
    let cached = cached_server_config(&mut state, "PREVIEW.example.test.").unwrap();
    assert!(Arc::ptr_eq(&first, &cached));
    state.rotate(root, None).unwrap();
    assert_ne!(epoch, policy_epoch());
    assert_ne!(
        state.ca.as_ref().unwrap().fingerprint_sha256,
        ca.fingerprint_sha256
    );
    assert!(state.leaf_cache.is_empty());
    let next = cached_server_config(&mut state, "preview.example.test").unwrap();
    assert!(!Arc::ptr_eq(&first, &next));
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            fs::metadata(root.join("mitm"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o700
        );
        assert_eq!(
            fs::metadata(root.join("mitm/ca.key"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
    }
}

#[test]
fn bad_cert_signature_metadata_key_or_file_prevents_download_and_auto_replacement() {
    let sandbox = Sandbox::new();
    let root = &sandbox.root;
    let mut state = MitmState::default();
    state.refresh(root);
    state.save(root, enabled()).unwrap();
    let key = root.join("mitm/ca.key");
    let meta = root.join("mitm/ca.meta.json");
    let saved_key = fs::read(&key).unwrap();
    let saved_meta = fs::read(&meta).unwrap();
    let cert = ca::cert_path(root);
    let saved_cert = fs::read(&cert).unwrap();
    let mut der = state.ca.as_ref().unwrap().cert_der.as_ref().to_vec();
    *der.last_mut().unwrap() ^= 1;
    let edited = format!(
        "-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n",
        crate::base64::encode(&der)
    );
    for (path, data) in [
        (&cert, b"invalid".to_vec()),
        (&cert, edited.into_bytes()),
        (
            &meta,
            br#"{"serial":[1],"not_before_secs":0,"not_after_secs":18446744073709551615}"#.to_vec(),
        ),
        (
            &key,
            KeyPair::generate().unwrap().serialize_pem().into_bytes(),
        ),
    ] {
        fs::write(path, &data).unwrap();
        state.refresh(root);
        assert!(!state.matches("api.example.test"));
        assert!(state.ca_error.is_some());
        assert_eq!(state.status(root)["ca"]["exists"], false);
        assert!(state.download(root).is_err());
        assert!(state.save(root, enabled()).is_err());
        assert_eq!(fs::read(path).unwrap(), data);
        fs::write(&cert, &saved_cert).unwrap();
        fs::write(&key, &saved_key).unwrap();
        fs::write(&meta, &saved_meta).unwrap();
    }
    fs::remove_file(&key).unwrap();
    state.refresh(root);
    assert!(state.download(root).is_err());
    state.rotate(root, None).unwrap();
    assert!(state.download(root).is_ok());
}

#[test]
fn interrupted_rotation_rolls_back_before_reading_any_settings() {
    let sandbox = Sandbox::new();
    let root = &sandbox.root;
    let mut state = MitmState::default();
    state.refresh(root);
    state.save(root, enabled()).unwrap();
    let folder = root.join("mitm");
    let prior = state.ca.as_ref().unwrap().fingerprint_sha256.clone();
    let files =
        ["ca.crt", "ca.key", "ca.meta.json"].map(|name| fs::read(folder.join(name)).unwrap());
    let config = fs::read(root.join(SETTINGS_FILE)).unwrap();
    let journal = json!({"files":files,"include_config":true,"config":config});
    storage::write_atomic(
        &folder.join(".ca-rollback.json"),
        &serde_json::to_vec(&journal).unwrap(),
    )
    .unwrap();
    fs::write(folder.join("ca.key"), "incomplete").unwrap();
    fs::write(root.join(SETTINGS_FILE), "invalid").unwrap();
    state.refresh(root);
    assert!(state.matches("api.example.test"));
    assert_eq!(state.ca.as_ref().unwrap().fingerprint_sha256, prior);
    assert!(!folder.join(".ca-rollback.json").exists());
}

#[test]
fn failed_initial_generation_cannot_publish_or_persist_enabled_configuration() {
    let sandbox = Sandbox::new();
    let root = &sandbox.root;
    let mut state = MitmState::default();
    state.refresh(root);
    fs::write(root.join("mitm"), b"unrelated data").unwrap();
    assert!(state.save(root, enabled()).is_err());
    assert!(!root.join(SETTINGS_FILE).exists());
    assert_eq!(fs::read(root.join("mitm")).unwrap(), b"unrelated data");
    assert!(!state.matches("api.example.test"));
}
