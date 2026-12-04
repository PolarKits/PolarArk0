use std::collections::BTreeSet;
use std::error::Error;
use std::fs;
use std::path::{Path, PathBuf};

use core_vault::{
    Asset, AssetCategory, AssetKind, ConnectionConfig, EffectivePolicy, Group, GroupPolicy, Hlc,
    InheritPolicy, JumpHop, MonitorPolicy, ProxyConfig, ProxyProtocol, RecoveryArea, ResolvedField,
    SafetyTier, SpatialFormat, SpatialLocation,
};
use ts_rs::{Config, TS};

struct TempDir(PathBuf);

impl TempDir {
    fn new(label: &str) -> Result<Self, Box<dyn Error>> {
        let path =
            std::env::temp_dir().join(format!("polarark-ts-rs-{label}-{}", std::process::id()));
        if path.exists() {
            fs::remove_dir_all(&path)?;
        }
        fs::create_dir_all(&path)?;
        Ok(Self(path))
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn typescript_files(directory: &Path) -> Result<BTreeSet<String>, Box<dyn Error>> {
    let mut files = BTreeSet::new();
    for entry in fs::read_dir(directory)? {
        let entry = entry?;
        let path = entry.path();
        if !path.is_file() || path.extension().and_then(|value| value.to_str()) != Some("ts") {
            continue;
        }
        let name = path
            .file_name()
            .and_then(|value| value.to_str())
            .ok_or_else(|| "generated TypeScript file has a non-UTF-8 name".to_owned())?;
        files.insert(name.to_owned());
    }
    Ok(files)
}

fn render_index(files: &BTreeSet<String>) -> String {
    let mut output = String::new();
    for name in files {
        if name == "index.ts" {
            continue;
        }
        let stem = name.strip_suffix(".ts").unwrap_or(name);
        output.push_str(&format!("export * from \"./{stem}\";\n"));
    }
    output
}

fn normalize_typescript(bytes: &[u8]) -> Result<Vec<u8>, Box<dyn Error>> {
    let text = std::str::from_utf8(bytes)?;
    let mut normalized = String::with_capacity(text.len());
    for (index, line) in text.lines().enumerate() {
        if index > 0 {
            normalized.push('\n');
        }
        normalized.push_str(line.trim_end());
    }
    if !normalized.is_empty() {
        normalized.push('\n');
    }
    Ok(normalized.into_bytes())
}

fn compare_typescript_directories(source: &Path, generated: &Path) -> Result<(), String> {
    let expected_files = typescript_files(source).map_err(|error| error.to_string())?;
    let generated_files = typescript_files(generated).map_err(|error| error.to_string())?;
    if generated_files != expected_files {
        return Err(format!(
            "generated TypeScript file set drifted: expected {expected_files:?}, got {generated_files:?}"
        ));
    }
    for name in expected_files {
        let generated = normalize_typescript(
            &fs::read(generated.join(&name)).map_err(|error| error.to_string())?,
        )
        .map_err(|error| error.to_string())?;
        let committed_bytes = fs::read(source.join(&name)).map_err(|error| error.to_string())?;
        let committed_text =
            std::str::from_utf8(&committed_bytes).map_err(|error| error.to_string())?;
        for (index, line) in committed_text.lines().enumerate() {
            if line != line.trim_end() {
                return Err(format!(
                    "committed TypeScript has trailing whitespace: {name}:{}",
                    index + 1
                ));
            }
        }
        let committed =
            normalize_typescript(&committed_bytes).map_err(|error| error.to_string())?;
        if generated != committed {
            return Err(format!("generated TypeScript content drifted: {name}"));
        }
    }
    Ok(())
}

#[test]
fn typescript_contracts_are_up_to_date() -> Result<(), Box<dyn Error>> {
    let source_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../packages/bridge-contract/src/generated/core-vault");
    let generated = TempDir::new("core-vault")?;
    let config = Config::new()
        .with_out_dir(&generated.0)
        .with_large_int("bigint");

    Asset::export_all(&config)?;
    Group::export_all(&config)?;
    GroupPolicy::export_all(&config)?;
    InheritPolicy::<String>::export_all(&config)?;
    ResolvedField::<String>::export_all(&config)?;
    EffectivePolicy::export_all(&config)?;
    Hlc::export_all(&config)?;
    JumpHop::export_all(&config)?;
    AssetCategory::export_all(&config)?;
    AssetKind::export_all(&config)?;
    ConnectionConfig::export_all(&config)?;
    SpatialLocation::export_all(&config)?;
    SpatialFormat::export_all(&config)?;
    SafetyTier::export_all(&config)?;
    MonitorPolicy::export_all(&config)?;
    ProxyConfig::export_all(&config)?;
    ProxyProtocol::export_all(&config)?;
    RecoveryArea::export_all(&config)?;

    let generated_files = typescript_files(&generated.0)?;
    fs::write(generated.0.join("index.ts"), render_index(&generated_files))?;
    compare_typescript_directories(&source_dir, &generated.0).map_err(|error| panic!("{error}"))?;
    Ok(())
}

#[test]
fn tampered_generated_index_is_rejected() -> Result<(), Box<dyn Error>> {
    let source = TempDir::new("index-tamper-source")?;
    let generated = TempDir::new("index-tamper-generated")?;
    fs::write(
        source.0.join("Example.ts"),
        "export type Example = string;\n",
    )?;
    fs::write(
        generated.0.join("Example.ts"),
        "export type Example = string;\n",
    )?;
    fs::write(
        source.0.join("index.ts"),
        "export * from \"./Example\";\nexport * from \"./Tampered\";\n",
    )?;
    fs::write(
        generated.0.join("index.ts"),
        render_index(&BTreeSet::from(["Example.ts".to_owned()])),
    )?;
    assert!(compare_typescript_directories(&source.0, &generated.0).is_err());
    Ok(())
}
