use std::collections::BTreeSet;
use std::error::Error;
use std::fs;
use std::path::{Path, PathBuf};

use plugin_abi::bridge_dto::{
    BridgeError, BridgeOutcome, BridgeRequest, BridgeResponse, BuildProfile, CapabilityPolicy,
    ChannelManifest, DistributionChannel, ErMetadata, ErMetadataRequest, FileAccessPolicy,
    GeometryKind, GeometryRef, MobileReconnectRequest, MobileReconnectResult, MobileRecoveryAction,
    PageRequest, RemoteRuleUpdatePolicy, StreamLimits, TerminalStreamRequest, TunnelHopState,
    TunnelHopStatus, TunnelState, TunnelStateRequest, WriteRecoveryState,
};
use plugin_abi::bridge_frame::{BridgeFrame, ColumnarFrame};
use plugin_abi::memory_watchdog::{
    DeviceTier, MemoryAction, MemoryBudget, MemorySample, MemoryTransition, MemoryTransitionReason,
};
use plugin_abi::wire::BridgeFrameWire;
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
        .join("../../packages/bridge-contract/src/generated/plugin-abi");
    let generated = TempDir::new("plugin-abi")?;
    let config = Config::new()
        .with_out_dir(&generated.0)
        .with_large_int("bigint");

    BridgeFrame::export_all(&config)?;
    BridgeFrameWire::export_all(&config)?;
    ColumnarFrame::export_all(&config)?;
    BridgeRequest::<String>::export_all(&config)?;
    BridgeResponse::<String>::export_all(&config)?;
    BridgeOutcome::<String>::export_all(&config)?;
    BridgeError::export_all(&config)?;
    StreamLimits::export_all(&config)?;
    GeometryRef::export_all(&config)?;
    GeometryKind::export_all(&config)?;
    WriteRecoveryState::export_all(&config)?;
    MobileRecoveryAction::export_all(&config)?;
    BuildProfile::export_all(&config)?;
    DistributionChannel::export_all(&config)?;
    CapabilityPolicy::export_all(&config)?;
    FileAccessPolicy::export_all(&config)?;
    RemoteRuleUpdatePolicy::export_all(&config)?;
    ChannelManifest::export_all(&config)?;
    PageRequest::export_all(&config)?;
    TerminalStreamRequest::export_all(&config)?;
    TunnelHopState::export_all(&config)?;
    TunnelHopStatus::export_all(&config)?;
    TunnelState::export_all(&config)?;
    TunnelStateRequest::export_all(&config)?;
    ErMetadata::export_all(&config)?;
    ErMetadataRequest::export_all(&config)?;
    MobileReconnectResult::export_all(&config)?;
    MobileReconnectRequest::export_all(&config)?;
    MemoryTransition::export_all(&config)?;
    MemorySample::export_all(&config)?;
    MemoryBudget::export_all(&config)?;
    DeviceTier::export_all(&config)?;
    MemoryAction::export_all(&config)?;
    MemoryTransitionReason::export_all(&config)?;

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
