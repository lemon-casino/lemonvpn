use super::*;

#[test]
fn snapshot_deduplicates_but_preserves_distinct_paths_and_nulls() {
    let row = |path: Option<&str>| Program {
        name: "demo".into(),
        path: path.map(str::to_owned),
    };
    let rows = normalize(vec![
        row(Some("/b/demo")),
        row(None),
        row(Some("/a/demo")),
        row(Some("/b/demo")),
    ]);
    assert_eq!(
        serde_json::to_value(rows).unwrap(),
        serde_json::json!([
            {"name":"demo","path":null}, {"name":"demo","path":"/a/demo"}, {"name":"demo","path":"/b/demo"}
        ])
    );
}

#[test]
fn selection_requires_existing_executable_file() {
    let exe = std::env::current_exe().unwrap();
    assert!(selected(exe.clone()).is_ok());
    assert!(selected(exe.parent().unwrap().into()).is_err());
    assert!(selected("relative.exe".into()).is_err());
    assert!(selected(exe.join("missing.exe")).is_err());
    assert!(selected(std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("Cargo.toml")).is_err());
}

#[test]
fn native_snapshot_contains_current_program() {
    let exe = std::env::current_exe().unwrap();
    let rows = platform::list().unwrap();
    assert!(rows
        .iter()
        .any(|p| p.path.as_deref().map(std::path::Path::new) == Some(exe.as_path())));
}
