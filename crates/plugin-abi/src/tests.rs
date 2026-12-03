use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;
use std::future::Future;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::task::{Context, Poll, Wake, Waker};

use serde_json::Value;

use crate::CRATE_NAME;
use crate::abi_traits::{
    AuditFinding, BackupPlan, Capability, ConfigChange, ConfirmedRemediation, DataSourceDriver,
    DocumentRecord, DocumentSearchDriver, DocumentSearchHit, DocumentSearchPage,
    DocumentSearchRequest, KeyValueDriver, KeyValueEntry, KeyValueKey, KeyValuePage, KeyValueScan,
    MonitorCollector, ReadOnlyAudit, RelationalSqlDriver, RemediationConfirmation,
    RemediationDecision, RemediationPlan, RemediationRisk, RemoteDriver, RollbackPlan,
    SpatialAdapter, SqlPage, SqlQuery, TimeSeriesExt, TunnelDialer, ValidationPlan, VfsDriver,
};
use crate::bridge_dto::{
    BuildProfile, CancellationToken, CapabilityPolicy, ChannelManifest, DistributionChannel,
    FileAccessPolicy, GeometryKind, GeometryRef, MobileRecoveryAction, ProfileCapabilityMatrix,
    RemoteRuleUpdatePolicy, StreamLimits, WriteRecoveryState,
};
use crate::columnar::{
    Column, ColumnType, ColumnValue, ColumnarError, ColumnarPage, MAX_COLUMAR_PAGE_BYTES,
    MAX_VALUE_BYTES,
};
use crate::error::AbiError;
use crate::memory_watchdog::{
    DeviceTier, MemoryAction, MemoryBudget, MemorySample, MemoryTransitionReason, MemoryWatchdog,
    MemoryWatchdogState,
};
use crate::plugin_manifest::{DRAFT_PLUGIN_WORLD, PluginManifest};
use crate::rule_schema::{
    ActionSpec, CheckerSpec, ClientVersion, ClientVersionRange, MAX_TEXT_LIST_BYTES,
    MAX_TEXT_LIST_ITEMS, ParameterSpec, ResourceQuota, RuleDefinition, RuleError,
    RulePackageManifest, RuleParameter, RuleRegistry, Sha256Hex,
};

fn valid_manifest() -> Result<RulePackageManifest, RuleError> {
    let mut manifest = RulePackageManifest {
        schema_version: RulePackageManifest::SCHEMA_VERSION,
        package_id: "org.polarark.m0-baseline".into(),
        version: 1,
        key_id: "builtin-m0".into(),
        client_versions: ClientVersionRange {
            minimum: ClientVersion {
                major: 0,
                minor: 1,
                patch: 0,
            },
            maximum: ClientVersion {
                major: 0,
                minor: 1,
                patch: 99,
            },
        },
        content_sha256: Sha256Hex::default(),
        profiles: BTreeSet::from([
            BuildProfile::DesktopDirect,
            BuildProfile::DesktopStore,
            BuildProfile::MobileStore,
        ]),
        resource_quota: ResourceQuota {
            timeout_ms: 5_000,
            max_return_bytes: 1024 * 1024,
            regex_steps_limit: 100_000,
        },
        checkers: vec![RuleDefinition {
            id: "ssh.password-authentication".into(),
            parameters: BTreeMap::from([
                ("port".into(), RuleParameter::Integer(22)),
                ("require-disabled".into(), RuleParameter::Boolean(true)),
            ]),
        }],
        actions: vec![RuleDefinition {
            id: "config.set".into(),
            parameters: BTreeMap::from([
                (
                    "path".into(),
                    RuleParameter::Text("/etc/ssh/sshd_config".into()),
                ),
                (
                    "value".into(),
                    RuleParameter::Text("PasswordAuthentication no".into()),
                ),
                ("restart-required".into(), RuleParameter::Boolean(false)),
            ]),
        }],
    };
    manifest.seal_content()?;
    Ok(manifest)
}

#[test]
fn crate_identity_matches() {
    assert_eq!(CRATE_NAME, "plugin-abi");
}

#[test]
fn public_driver_traits_are_object_safe() {
    fn assert_object_safe<T: ?Sized>() {}
    assert_object_safe::<dyn DataSourceDriver>();
    assert_object_safe::<dyn RelationalSqlDriver>();
    assert_object_safe::<dyn KeyValueDriver>();
    assert_object_safe::<dyn DocumentSearchDriver>();
    assert_object_safe::<dyn TimeSeriesExt>();
    assert_object_safe::<dyn SpatialAdapter>();
    assert_object_safe::<dyn VfsDriver>();
    assert_object_safe::<dyn RemoteDriver>();
    assert_object_safe::<dyn TunnelDialer>();
    assert_object_safe::<dyn MonitorCollector>();
    assert_object_safe::<dyn ReadOnlyAudit>();
    assert_object_safe::<dyn ConfirmedRemediation>();
}

#[test]
fn closed_schema_rejects_unregistered_action() -> Result<(), Box<dyn Error>> {
    let mut manifest = valid_manifest()?;
    manifest.actions[0].id = "unregistered.action".into();
    manifest.seal_content()?;
    assert!(matches!(
        manifest.validate_schema(&RuleRegistry::m0()),
        Err(RuleError::UnknownAction(id)) if id == "unregistered.action"
    ));
    Ok(())
}

#[test]
fn closed_schema_rejects_script_wasm_sql_and_shell_fields() -> Result<(), Box<dyn Error>> {
    let manifest = valid_manifest()?;
    for field in ["script", "wasm", "sql", "shell"] {
        let mut value: Value = serde_json::from_slice(&manifest.to_json()?)?;
        value[field] = Value::String("not declarative data".into());
        let bytes = serde_json::to_vec(&value)?;
        assert!(matches!(
            RulePackageManifest::from_json(&bytes),
            Err(RuleError::InvalidJson(_))
        ));

        let mut value: Value = serde_json::from_slice(&manifest.to_json()?)?;
        value["actions"][0][field] = Value::String("not declarative data".into());
        let bytes = serde_json::to_vec(&value)?;
        assert!(matches!(
            RulePackageManifest::from_json(&bytes),
            Err(RuleError::InvalidJson(_))
        ));
    }
    Ok(())
}

#[test]
fn closed_schema_rejects_executable_parameter_names() -> Result<(), Box<dyn Error>> {
    for parameter in ["script", "wasm", "sql", "shell"] {
        let mut manifest = valid_manifest()?;
        manifest.actions[0]
            .parameters
            .insert(parameter.into(), RuleParameter::Text("payload".into()));
        manifest.seal_content()?;
        assert!(matches!(
            manifest.validate_schema(&RuleRegistry::m0()),
            Err(RuleError::UnknownParameter { .. })
        ));
    }
    Ok(())
}

#[test]
fn rule_parameters_are_strictly_typed() -> Result<(), Box<dyn Error>> {
    let mut manifest = valid_manifest()?;
    manifest.checkers[0]
        .parameters
        .insert("port".into(), RuleParameter::Text("22".into()));
    manifest.seal_content()?;
    assert!(matches!(
        manifest.validate_schema(&RuleRegistry::m0()),
        Err(RuleError::ParameterTypeMismatch { .. })
    ));
    manifest.checkers[0].parameters.remove("port");
    manifest.seal_content()?;
    assert!(matches!(
        manifest.validate_schema(&RuleRegistry::m0()),
        Err(RuleError::MissingParameter { .. })
    ));
    Ok(())
}

#[test]
fn rule_package_cannot_route_to_an_excluded_capability() -> Result<(), Box<dyn Error>> {
    let mut registry = RuleRegistry::m0();
    registry.register_action(ActionSpec {
        id: "local.shell.collect".into(),
        parameters: BTreeMap::new(),
        required_capabilities: BTreeSet::from([
            Capability::LocalShell,
            Capability::ConfirmedRemediation,
        ]),
        allowed_profiles: BTreeSet::from([
            BuildProfile::DesktopDirect,
            BuildProfile::DesktopStore,
            BuildProfile::MobileStore,
        ]),
        requires_confirmation: true,
    })?;
    let mut manifest = valid_manifest()?;
    manifest.actions = vec![RuleDefinition {
        id: "local.shell.collect".into(),
        parameters: BTreeMap::new(),
    }];
    manifest.seal_content()?;
    assert!(matches!(
        manifest.validate_for_profile(&registry, BuildProfile::DesktopStore),
        Err(RuleError::CapabilityExcluded(_, Capability::LocalShell))
    ));
    assert!(matches!(
        manifest.validate_for_profile(&registry, BuildProfile::MobileStore),
        Err(RuleError::CapabilityExcluded(_, Capability::LocalShell))
    ));
    manifest.validate_for_profile(&registry, BuildProfile::DesktopDirect)?;
    Ok(())
}

#[test]
fn rule_content_hash_and_rollback_version_are_enforced() -> Result<(), Box<dyn Error>> {
    let previous = valid_manifest()?;
    let mut manifest = previous.clone();
    manifest.verify_content_hash()?;
    manifest.version = 2;
    assert!(matches!(
        manifest.verify_content_hash(),
        Err(RuleError::HashMismatch)
    ));
    manifest.seal_content()?;
    manifest.verify_content_hash()?;
    assert!(matches!(
        manifest.validate_update(&manifest.clone()),
        Err(RuleError::RollbackVersion { previous: 2 })
    ));
    manifest.validate_update(&previous)?;

    let mut wrong_package = manifest.clone();
    wrong_package.package_id = "org.polarark.other".into();
    wrong_package.seal_content()?;
    assert!(matches!(
        manifest.validate_update(&wrong_package),
        Err(RuleError::UpdateIdentityMismatch {
            field: "package-id"
        })
    ));
    let mut wrong_key = manifest.clone();
    wrong_key.key_id = "other-key".into();
    wrong_key.seal_content()?;
    assert!(matches!(
        manifest.validate_update(&wrong_key),
        Err(RuleError::UpdateIdentityMismatch { field: "key-id" })
    ));
    let mut wrong_schema = manifest.clone();
    wrong_schema.schema_version += 1;
    wrong_schema.seal_content()?;
    assert!(matches!(
        manifest.validate_update(&wrong_schema),
        Err(RuleError::UpdateIdentityMismatch {
            field: "schema-version"
        })
    ));
    let mut invalid_previous = previous;
    invalid_previous.version = 0;
    assert!(matches!(
        manifest.validate_update(&invalid_previous),
        Err(RuleError::HashMismatch)
    ));

    assert!(manifest.client_versions.supports(ClientVersion {
        major: 0,
        minor: 1,
        patch: 0
    }));
    assert!(!manifest.client_versions.supports(ClientVersion {
        major: 0,
        minor: 2,
        patch: 0
    }));
    Ok(())
}

#[test]
fn rule_resource_quotas_are_bounded() -> Result<(), Box<dyn Error>> {
    let mut manifest = valid_manifest()?;
    manifest.resource_quota.regex_steps_limit = 0;
    assert!(manifest.validate_schema(&RuleRegistry::m0()).is_err());
    manifest.resource_quota.regex_steps_limit = ResourceQuota::MAX_REGEX_STEPS + 1;
    assert!(manifest.validate_schema(&RuleRegistry::m0()).is_err());
    Ok(())
}

#[test]
fn text_list_parameters_have_count_and_total_byte_limits() {
    let spec = ParameterSpec::text_list(1024);
    let too_many = vec!["x".to_owned(); MAX_TEXT_LIST_ITEMS + 1];
    assert!(!spec.accepts(&RuleParameter::TextList(too_many)));
    let too_large = vec!["x".repeat(1024); MAX_TEXT_LIST_BYTES / 1024 + 1];
    assert!(!spec.accepts(&RuleParameter::TextList(too_large)));
    let accepted = vec!["x".repeat(1024); MAX_TEXT_LIST_BYTES / 1024];
    assert!(spec.accepts(&RuleParameter::TextList(accepted)));
}

#[test]
fn sha256_hex_round_trips_all_byte_values() -> Result<(), Box<dyn Error>> {
    let mut bytes = [0_u8; 32];
    for (index, byte) in bytes.iter_mut().enumerate() {
        *byte = index as u8;
    }
    let encoded = Sha256Hex::from_bytes(bytes);
    assert_eq!(encoded.as_str().len(), 64);
    assert_eq!(encoded.as_bytes()?, bytes);
    Ok(())
}

#[test]
fn profile_matrix_and_all_ten_channels_are_mutually_exclusive() -> Result<(), Box<dyn Error>> {
    let channels = BTreeSet::from(DistributionChannel::ALL);
    assert_eq!(channels.len(), 10);
    for channel in DistributionChannel::ALL {
        let manifest = ChannelManifest::new(channel);
        manifest.validate()?;
        assert_eq!(manifest.profile, channel.profile());
        if channel.profile() != BuildProfile::DesktopDirect {
            assert!(!ProfileCapabilityMatrix::allows(
                channel.profile(),
                Capability::LocalShell
            ));
            assert!(!ProfileCapabilityMatrix::allows(
                channel.profile(),
                Capability::SerialUsb
            ));
            assert!(!ProfileCapabilityMatrix::allows(
                channel.profile(),
                Capability::ThirdPartyWasm
            ));
            assert_eq!(manifest.local_shell, CapabilityPolicy::CompileTimeExcluded);
            assert_eq!(manifest.serial_usb, CapabilityPolicy::CompileTimeExcluded);
            assert_eq!(manifest.third_party_wasm, CapabilityPolicy::BundledOnly);
        }
    }
    Ok(())
}

#[test]
fn channel_manifest_rejects_store_local_shell_and_serial() -> Result<(), Box<dyn Error>> {
    let mut manifest = ChannelManifest::new(DistributionChannel::MacAppStore);
    manifest.local_shell = CapabilityPolicy::Enabled;
    assert!(matches!(
        manifest.validate(),
        Err(AbiError::PermissionDenied(_))
    ));
    let mut manifest = ChannelManifest::new(DistributionChannel::AndroidPlayAndChinaStores);
    manifest.serial_usb = CapabilityPolicy::BundledOnly;
    assert!(matches!(
        manifest.validate(),
        Err(AbiError::PermissionDenied(_))
    ));

    let mut manifest = ChannelManifest::new(DistributionChannel::MacAppStore);
    manifest.file_access = FileAccessPolicy::UserSelected;
    assert!(manifest.validate().is_err());
    let mut manifest = ChannelManifest::new(DistributionChannel::WindowsStore);
    manifest.remote_rule_updates = RemoteRuleUpdatePolicy::AllowedAfterPolicyReview;
    assert!(manifest.validate().is_err());
    let mut manifest = ChannelManifest::new(DistributionChannel::SnapStoreStrict);
    manifest.review_requirements.clear();
    assert!(manifest.validate().is_err());
    Ok(())
}

#[test]
fn geometry_summary_defaults_to_zero_wkb_and_never_serializes_wkb() -> Result<(), Box<dyn Error>> {
    let mut geometry = GeometryRef::summary(Some(4326), GeometryKind::Polygon, 4096);
    assert_eq!(geometry.wkb, None);
    assert_eq!(geometry.vertex_count, None);
    geometry.vertex_count = Some(4);
    assert!(geometry.summary_label().contains("4 vertices"));
    let value = serde_json::to_value(&geometry)?;
    assert!(value.get("wkb").is_none());

    geometry.wkb = Some(vec![1, 2, 3]);
    let value = serde_json::to_value(&geometry)?;
    assert!(value.get("wkb").is_none());
    Ok(())
}

#[test]
fn mobile_unknown_outcome_never_auto_replays_writes() {
    let state = WriteRecoveryState::UnknownOutcome;
    assert_eq!(
        state.recovery_action(),
        MobileRecoveryAction::ReconcileRemoteState
    );
    assert!(state.recovery_action().is_automatic());
    assert!(!state.recovery_action().is_write_replay());
    assert!(!state.permits_automatic_write_replay());
    assert_eq!(
        WriteRecoveryState::ExplicitlyRolledBack.recovery_action(),
        MobileRecoveryAction::ExplicitUserReplay
    );
}

#[test]
fn stream_limits_and_cancellation_are_enforced() -> Result<(), Box<dyn Error>> {
    let limits = StreamLimits::default();
    limits.validate()?;
    let token = CancellationToken::new();
    limits.check_chunk(limits.max_chunk_bytes as usize, &token)?;
    token.cancel();
    assert_eq!(limits.check_chunk(1, &token), Err(AbiError::Cancelled));
    let token = CancellationToken::new();
    assert!(matches!(
        limits.check_chunk(limits.max_chunk_bytes as usize + 1, &token),
        Err(AbiError::ResourceLimit { .. })
    ));
    Ok(())
}

#[test]
fn cancellation_future_is_woken() -> Result<(), Box<dyn Error>> {
    let token = CancellationToken::new();
    let waker = Waker::noop();
    let mut context = Context::from_waker(waker);
    let mut waiting = Box::pin(token.cancelled());
    assert!(waiting.as_mut().poll(&mut context).is_pending());
    token.cancel();
    assert!(matches!(
        waiting.as_mut().poll(&mut context),
        Poll::Ready(())
    ));
    Ok(())
}

struct CountingWake(AtomicUsize);

impl Wake for CountingWake {
    fn wake(self: Arc<Self>) {
        self.0.fetch_add(1, Ordering::SeqCst);
    }

    fn wake_by_ref(self: &Arc<Self>) {
        self.0.fetch_add(1, Ordering::SeqCst);
    }
}

#[test]
fn cancellation_wakes_all_concurrent_waiters() -> Result<(), Box<dyn Error>> {
    let token = CancellationToken::new();
    let first_wake = Arc::new(CountingWake(AtomicUsize::new(0)));
    let second_wake = Arc::new(CountingWake(AtomicUsize::new(0)));
    let first_waker = Waker::from(first_wake.clone());
    let second_waker = Waker::from(second_wake.clone());
    let mut first_context = Context::from_waker(&first_waker);
    let mut second_context = Context::from_waker(&second_waker);
    let mut first = Box::pin(token.cancelled());
    let mut second = Box::pin(token.cancelled());
    assert!(first.as_mut().poll(&mut first_context).is_pending());
    assert!(second.as_mut().poll(&mut second_context).is_pending());

    token.cancel();
    assert_eq!(first_wake.0.load(Ordering::SeqCst), 1);
    assert_eq!(second_wake.0.load(Ordering::SeqCst), 1);
    assert!(matches!(
        first.as_mut().poll(&mut first_context),
        Poll::Ready(())
    ));
    assert!(matches!(
        second.as_mut().poll(&mut second_context),
        Poll::Ready(())
    ));
    Ok(())
}

fn sql_page_for_rows(rows: &[i64], request: &SqlQuery) -> Result<SqlPage, Box<dyn Error>> {
    request.validate()?;
    let start = match &request.continuation {
        Some(token) => usize::try_from(u64::from_le_bytes(token.as_slice().try_into()?))?,
        None => 0,
    };
    if start > rows.len() {
        return Err(AbiError::invalid("continuation", "offset is outside the result set").into());
    }
    let max_rows = usize::try_from(request.limits.max_rows)?;
    let end = start.saturating_add(max_rows).min(rows.len());
    let values = rows[start..end]
        .iter()
        .map(|value| ColumnValue::Int64(*value))
        .collect();
    let page = ColumnarPage::new(
        u32::try_from(end - start)?,
        vec![Column::new("id".into(), ColumnType::Int64, values)?],
    )?;
    let truncated = end < rows.len();
    let next_continuation = truncated.then(|| (end as u64).to_le_bytes().to_vec());
    let page = SqlPage {
        page,
        next_continuation,
        truncated,
    };
    page.validate()?;
    Ok(page)
}

#[test]
fn sql_max_rows_truncation_can_be_resumed_with_continuation() -> Result<(), Box<dyn Error>> {
    let rows = [1_i64, 2, 3, 4, 5];
    let mut request = SqlQuery {
        statement: "select id from items order by id".into(),
        parameters: Vec::new(),
        limits: StreamLimits {
            max_rows: 2,
            ..StreamLimits::default()
        },
        continuation: None,
        cancellation: CancellationToken::new(),
    };
    let first = sql_page_for_rows(&rows, &request)?;
    assert_eq!(first.page.row_count, 2);
    assert!(first.truncated);
    assert!(first.next_continuation.is_some());

    request.continuation = first.next_continuation;
    let second = sql_page_for_rows(&rows, &request)?;
    assert_eq!(second.page.row_count, 2);
    assert!(second.truncated);

    request.continuation = second.next_continuation;
    let third = sql_page_for_rows(&rows, &request)?;
    assert_eq!(third.page.row_count, 1);
    assert!(!third.truncated);
    assert_eq!(third.next_continuation, None);
    assert_eq!(third.page.columns[0].values, vec![ColumnValue::Int64(5)]);
    Ok(())
}

fn key_value_page_for_entries(
    entries: &[KeyValueEntry],
    request: &KeyValueScan,
) -> Result<KeyValuePage, Box<dyn Error>> {
    request.validate()?;
    let start = match &request.continuation {
        Some(token) => usize::try_from(u64::from_le_bytes(token.as_slice().try_into()?))?,
        None => 0,
    };
    if start > entries.len() {
        return Err(AbiError::invalid("continuation", "offset is outside the scan").into());
    }
    let end = start
        .saturating_add(request.max_entries as usize)
        .min(entries.len());
    let truncated = end < entries.len();
    let page = KeyValuePage {
        entries: entries[start..end].to_vec(),
        next_continuation: truncated.then(|| (end as u64).to_le_bytes().to_vec()),
        truncated,
    };
    page.validate()?;
    Ok(page)
}

#[test]
fn key_value_scan_can_resume_after_max_entries_truncation() -> Result<(), Box<dyn Error>> {
    let entries = vec![
        KeyValueEntry {
            key: KeyValueKey(b"a".to_vec()),
            value: Some(b"1".to_vec()),
            revision: "1".into(),
        },
        KeyValueEntry {
            key: KeyValueKey(b"b".to_vec()),
            value: Some(b"2".to_vec()),
            revision: "1".into(),
        },
        KeyValueEntry {
            key: KeyValueKey(b"c".to_vec()),
            value: Some(b"3".to_vec()),
            revision: "1".into(),
        },
    ];
    let mut request = KeyValueScan {
        prefix: Vec::new(),
        max_entries: 2,
        continuation: None,
    };
    let first = key_value_page_for_entries(&entries, &request)?;
    assert_eq!(first.entries.len(), 2);
    assert!(first.truncated);
    request.continuation = first.next_continuation;
    let second = key_value_page_for_entries(&entries, &request)?;
    assert_eq!(second.entries.len(), 1);
    assert!(!second.truncated);
    assert_eq!(second.entries[0].key, KeyValueKey(b"c".to_vec()));
    Ok(())
}

fn document_search_page_for_hits(
    hits: &[DocumentSearchHit],
    request: &DocumentSearchRequest,
) -> Result<DocumentSearchPage, Box<dyn Error>> {
    request.validate()?;
    let start = match &request.continuation {
        Some(token) => token.parse::<usize>()?,
        None => 0,
    };
    if start > hits.len() {
        return Err(AbiError::invalid("continuation", "offset is outside the search").into());
    }
    let end = start
        .saturating_add(request.max_hits as usize)
        .min(hits.len());
    let truncated = end < hits.len();
    let page = DocumentSearchPage {
        hits: hits[start..end].to_vec(),
        next_continuation: truncated.then(|| end.to_string()),
        truncated,
    };
    page.validate()?;
    Ok(page)
}

#[test]
fn document_search_can_resume_after_max_hits_truncation() -> Result<(), Box<dyn Error>> {
    let hits = (0..3)
        .map(|id| DocumentSearchHit {
            score: 1.0,
            document: DocumentRecord {
                id: id.to_string(),
                index: "items".into(),
                fields: BTreeMap::new(),
            },
        })
        .collect::<Vec<_>>();
    let mut request = DocumentSearchRequest {
        index: "items".into(),
        query_text: "match all".into(),
        max_hits: 2,
        continuation: None,
    };
    let first = document_search_page_for_hits(&hits, &request)?;
    assert_eq!(first.hits.len(), 2);
    assert!(first.truncated);
    request.continuation = first.next_continuation;
    let second = document_search_page_for_hits(&hits, &request)?;
    assert_eq!(second.hits.len(), 1);
    assert!(!second.truncated);
    assert_eq!(second.hits[0].document.id, "2");
    Ok(())
}

#[test]
fn columnar_page_round_trips_all_supported_value_types() -> Result<(), Box<dyn Error>> {
    let geometry = GeometryRef {
        srid: Some(4326),
        kind: GeometryKind::Point,
        bbox: Some([10.0, 20.0, 10.0, 20.0]),
        byte_len: 32,
        vertex_count: Some(1),
        wkb: None,
    };
    let page = ColumnarPage::new(
        3,
        vec![
            Column::new(
                "id".into(),
                ColumnType::Int64,
                vec![
                    ColumnValue::Int64(1),
                    ColumnValue::Null,
                    ColumnValue::Int64(3),
                ],
            )?,
            Column::new(
                "name".into(),
                ColumnType::Utf8,
                vec![
                    ColumnValue::Utf8("alpha".into()),
                    ColumnValue::Utf8("β".into()),
                    ColumnValue::Null,
                ],
            )?,
            Column::new(
                "active".into(),
                ColumnType::Boolean,
                vec![
                    ColumnValue::Boolean(true),
                    ColumnValue::Boolean(false),
                    ColumnValue::Boolean(true),
                ],
            )?,
            Column::new(
                "ratio".into(),
                ColumnType::Float64,
                vec![
                    ColumnValue::Float64(0.5),
                    ColumnValue::Float64(-1.25),
                    ColumnValue::Null,
                ],
            )?,
            Column::new(
                "payload".into(),
                ColumnType::Binary,
                vec![
                    ColumnValue::Binary(vec![0, 255, 1]),
                    ColumnValue::Binary(Vec::new()),
                    ColumnValue::Null,
                ],
            )?,
            Column::new(
                "geometry".into(),
                ColumnType::GeometrySummary,
                vec![
                    ColumnValue::GeometrySummary(geometry),
                    ColumnValue::Null,
                    ColumnValue::GeometrySummary(GeometryRef::summary(
                        None,
                        GeometryKind::Unknown,
                        0,
                    )),
                ],
            )?,
        ],
    )?;
    let encoded = page.encode()?;
    assert!(encoded.starts_with(b"PKCP"));
    let decoded = ColumnarPage::decode(&encoded)?;
    assert_eq!(decoded, page);
    Ok(())
}

#[test]
fn columnar_page_rejects_wkb_and_trailing_data() -> Result<(), Box<dyn Error>> {
    let geometry = GeometryRef {
        wkb: Some(vec![1, 2, 3]),
        ..GeometryRef::default()
    };
    let page = ColumnarPage::new(
        1,
        vec![Column::new(
            "geometry".into(),
            ColumnType::GeometrySummary,
            vec![ColumnValue::GeometrySummary(geometry)],
        )?],
    )?;
    assert_eq!(page.encode(), Err(ColumnarError::WkbNotAllowed));
    assert_eq!(
        ColumnarPage::decode(b"bad"),
        Err(ColumnarError::InvalidMagic)
    );

    let page = ColumnarPage::new(
        1,
        vec![Column::new(
            "id".into(),
            ColumnType::Int64,
            vec![ColumnValue::Int64(1)],
        )?],
    )?;
    let mut encoded = page.encode()?;
    encoded.push(0);
    assert_eq!(
        ColumnarPage::decode(&encoded),
        Err(ColumnarError::TrailingBytes(1))
    );
    Ok(())
}

fn binary_page_with_lengths(lengths: &[usize]) -> Result<ColumnarPage, ColumnarError> {
    let values = lengths
        .iter()
        .map(|length| ColumnValue::Binary(vec![0; *length]))
        .collect();
    ColumnarPage::new(
        u32::try_from(lengths.len())
            .map_err(|_| ColumnarError::LimitExceeded { limit: "max-rows" })?,
        vec![Column::new("payload".into(), ColumnType::Binary, values)?],
    )
}

#[test]
fn columnar_page_size_limit_is_checked_before_output_allocation() -> Result<(), Box<dyn Error>> {
    let probe = binary_page_with_lengths(&[0; 4])?;
    let overhead = probe.encoded_len()?;
    let data_len = MAX_COLUMAR_PAGE_BYTES - overhead;
    let last_len = data_len - 3 * MAX_VALUE_BYTES;
    let boundary =
        binary_page_with_lengths(&[MAX_VALUE_BYTES, MAX_VALUE_BYTES, MAX_VALUE_BYTES, last_len])?;
    assert_eq!(boundary.encoded_len()?, MAX_COLUMAR_PAGE_BYTES);
    drop(boundary);

    let over_limit = binary_page_with_lengths(&[
        MAX_VALUE_BYTES,
        MAX_VALUE_BYTES,
        MAX_VALUE_BYTES,
        last_len + 1,
    ])?;
    assert_eq!(
        over_limit.encoded_len(),
        Err(ColumnarError::LimitExceeded {
            limit: "max-page-bytes"
        })
    );
    assert_eq!(
        over_limit.encode(),
        Err(ColumnarError::LimitExceeded {
            limit: "max-page-bytes"
        })
    );
    Ok(())
}

#[test]
fn watchdog_warning_and_normal_hysteresis() -> Result<(), Box<dyn Error>> {
    let mut watchdog = MemoryWatchdog::new(MemoryBudget {
        warning_rss_mib: 100,
        critical_rss_mib: 200,
    })?;
    let transition = watchdog.observe(MemorySample::new(100, 50.0)?)?;
    assert_eq!(transition.to, MemoryWatchdogState::Warning);
    assert_eq!(transition.reason, MemoryTransitionReason::WarningRss);

    let transition = watchdog.observe(MemorySample::new(90, 20.0)?)?;
    assert_eq!(transition.to, MemoryWatchdogState::Warning);
    let transition = watchdog.observe(MemorySample::new(89, 20.0)?)?;
    assert_eq!(transition.to, MemoryWatchdogState::Normal);
    assert_eq!(transition.reason, MemoryTransitionReason::WarningRecovered);

    let transition = watchdog.observe(MemorySample::new(10, 14.0)?)?;
    assert_eq!(transition.to, MemoryWatchdogState::Warning);
    assert_eq!(
        transition.reason,
        MemoryTransitionReason::LowAvailableMemory
    );
    let transition = watchdog.observe(MemorySample::new(10, 19.0)?)?;
    assert_eq!(transition.to, MemoryWatchdogState::Warning);
    Ok(())
}

#[test]
fn watchdog_circuit_breaker_hysteresis_and_critical_cap() -> Result<(), Box<dyn Error>> {
    let mut watchdog = MemoryWatchdog::new(MemoryBudget {
        warning_rss_mib: 100,
        critical_rss_mib: 200,
    })?;
    let transition = watchdog.observe(MemorySample::new(200, 50.0)?)?;
    assert_eq!(transition.to, MemoryWatchdogState::CircuitBreaker);
    assert_eq!(
        transition.action,
        MemoryAction::CancelHeavyWorkAndPersistDrafts
    );

    let transition = watchdog.observe(MemorySample::new(180, 10.0)?)?;
    assert_eq!(transition.to, MemoryWatchdogState::CircuitBreaker);
    let transition = watchdog.observe(MemorySample::new(179, 10.0)?)?;
    assert_eq!(transition.to, MemoryWatchdogState::Warning);
    assert_eq!(
        transition.reason,
        MemoryTransitionReason::CircuitBreakerRecovered
    );

    watchdog.observe(MemorySample::new(200, 50.0)?)?;
    let transition = watchdog.observe(MemorySample::new(50, 9.0)?)?;
    assert_eq!(transition.to, MemoryWatchdogState::CircuitBreaker);
    let transition = watchdog.observe(MemorySample::new(u64::MAX, 100.0)?)?;
    assert_eq!(transition.to, MemoryWatchdogState::CircuitBreaker);
    assert_eq!(transition.reason, MemoryTransitionReason::CriticalRss);
    Ok(())
}

#[test]
fn watchdog_validates_budgets_samples_and_device_tiers() -> Result<(), Box<dyn Error>> {
    assert!(
        MemoryWatchdog::new(MemoryBudget {
            warning_rss_mib: 0,
            critical_rss_mib: 200,
        })
        .is_err()
    );
    assert!(
        MemoryWatchdog::new(MemoryBudget {
            warning_rss_mib: 200,
            critical_rss_mib: 200,
        })
        .is_err()
    );
    assert!(MemorySample::new(1, f64::NAN).is_err());
    assert!(MemorySample::new(1, 101.0).is_err());
    assert!(MemoryWatchdog::for_device(DeviceTier::DesktopRegular).is_ok());
    assert!(MemoryWatchdog::for_device(DeviceTier::MobileRestricted).is_ok());
    Ok(())
}

#[test]
fn watchdog_large_thresholds_do_not_overflow() -> Result<(), Box<dyn Error>> {
    let mut watchdog = MemoryWatchdog::new(MemoryBudget {
        warning_rss_mib: u64::MAX - 1,
        critical_rss_mib: u64::MAX,
    })?;
    let transition = watchdog.observe(MemorySample::new(u64::MAX - 1, 50.0)?)?;
    assert_eq!(transition.to, MemoryWatchdogState::Warning);
    let transition = watchdog.observe(MemorySample::new(u64::MAX - 2, 50.0)?)?;
    assert_eq!(transition.to, MemoryWatchdogState::Warning);
    assert_eq!(transition.reason, MemoryTransitionReason::WarningHysteresis);
    Ok(())
}

#[test]
fn wit_and_manifest_have_no_credential_fields_and_default_to_zero_permissions()
-> Result<(), Box<dyn Error>> {
    let wit = include_str!("../wit/world.wit").to_ascii_lowercase();
    let manifest = include_str!("../wit/plugin.manifest.toml").to_ascii_lowercase();
    for forbidden in [
        "password",
        "passwd",
        "secret",
        "private_key",
        "private-key",
        "database_url",
        "database-url",
        "ssh_key",
        "ssh-key",
        "credential",
    ] {
        assert!(!wit.contains(forbidden), "WIT contains `{forbidden}`");
        assert!(
            !manifest.contains(forbidden),
            "manifest contains `{forbidden}`"
        );
    }
    assert!(!wit.contains("wasi:filesystem"));
    assert!(!wit.contains("wasi:sockets"));
    assert!(!wit.contains("wasi:cli"));

    let parsed = PluginManifest::from_toml(include_str!("../wit/plugin.manifest.toml"))?;
    parsed.validate()?;
    assert_eq!(parsed.world, DRAFT_PLUGIN_WORLD);
    assert!(parsed.permissions.is_empty());

    let without_permissions =
        include_str!("../wit/plugin.manifest.toml").replace("permissions = []\n", "");
    let parsed = PluginManifest::from_toml(&without_permissions)?;
    assert!(parsed.permissions.is_empty());

    let injected = format!(
        "{}\npassword = \"not-allowed\"\n",
        include_str!("../wit/plugin.manifest.toml")
    );
    assert!(PluginManifest::from_toml(&injected).is_err());
    Ok(())
}

#[test]
fn plugin_entrypoint_rejects_unsafe_file_names() -> Result<(), Box<dyn Error>> {
    let manifest = PluginManifest::from_toml(include_str!("../wit/plugin.manifest.toml"))?;
    for entrypoint in [
        "../plugin.wasm",
        "/tmp/plugin.wasm",
        "plugins/plugin.wasm",
        "plugins\\plugin.wasm",
        ".wasm",
        ".hidden.wasm",
        "plugin..wasm",
        "plugin:evil.wasm",
        "plugin name.wasm",
        "CON.wasm",
        "LPT1.wasm",
    ] {
        let mut candidate = manifest.clone();
        candidate.entrypoint = entrypoint.into();
        assert!(candidate.validate().is_err(), "accepted `{entrypoint}`");
    }
    Ok(())
}

#[test]
fn remediation_requires_confirmation_bound_to_the_exact_plan() -> Result<(), Box<dyn Error>> {
    let mut plan = RemediationPlan {
        plan_id: "plan-1".into(),
        finding_id: "finding-1".into(),
        action_id: "config.set".into(),
        parameters: BTreeMap::new(),
        expected_changes: vec![ConfigChange {
            path: "/etc/example.conf".into(),
            before: Some("enabled=false".into()),
            after: Some("enabled=true".into()),
        }],
        risk: RemediationRisk::High,
        backup: BackupPlan {
            required: true,
            destination: "vault://backup/plan-1".into(),
            encryption_required: true,
        },
        validation: ValidationPlan {
            checks: vec!["syntax-check".into()],
        },
        rollback: RollbackPlan {
            available: true,
            steps: vec!["restore-backup".into()],
        },
        plan_sha256: [0; 32],
    };
    plan.seal()?;
    plan.validate()?;
    let mut confirmation = RemediationConfirmation {
        plan_id: plan.plan_id.clone(),
        plan_sha256: plan.plan_sha256,
        decision: RemediationDecision::Approved,
        approved_at_ms: 1,
    };
    confirmation.validate(&plan)?;

    let mut tampered_plans = Vec::new();
    let mut tampered = plan.clone();
    tampered.plan_id = "plan-2".into();
    tampered_plans.push(tampered);
    let mut tampered = plan.clone();
    tampered.finding_id = "finding-2".into();
    tampered_plans.push(tampered);
    let mut tampered = plan.clone();
    tampered.action_id = "config.restore-backup".into();
    tampered_plans.push(tampered);
    let mut tampered = plan.clone();
    tampered
        .parameters
        .insert("restart-required".into(), RuleParameter::Boolean(true));
    tampered_plans.push(tampered);
    let mut tampered = plan.clone();
    tampered.expected_changes[0].after = Some("enabled=false".into());
    tampered_plans.push(tampered);
    let mut tampered = plan.clone();
    tampered.risk = RemediationRisk::Medium;
    tampered_plans.push(tampered);
    let mut tampered = plan.clone();
    tampered.backup.destination = "vault://backup/other".into();
    tampered_plans.push(tampered);
    let mut tampered = plan.clone();
    tampered.validation.checks.push("second-check".into());
    tampered_plans.push(tampered);
    let mut tampered = plan.clone();
    tampered.rollback.steps.push("second-step".into());
    tampered_plans.push(tampered);
    let mut tampered = plan.clone();
    tampered.plan_sha256 = [9; 32];
    tampered_plans.push(tampered);
    for tampered in tampered_plans {
        assert!(confirmation.validate(&tampered).is_err());
    }

    confirmation.plan_sha256 = [8; 32];
    assert!(confirmation.validate(&plan).is_err());
    confirmation.plan_sha256 = plan.plan_sha256;
    confirmation.decision = RemediationDecision::Rejected;
    assert!(matches!(
        confirmation.validate(&plan),
        Err(AbiError::PermissionDenied(_))
    ));
    Ok(())
}

#[test]
fn audit_findings_remain_read_only_data() -> Result<(), Box<dyn Error>> {
    let finding = AuditFinding {
        finding_id: "finding-1".into(),
        checker_id: "ssh.password-authentication".into(),
        status: crate::abi_traits::AuditStatus::Fail,
        summary: "password authentication is enabled".into(),
        evidence: vec!["configuration line 42".into()],
        requires_manual_review: false,
    };
    let encoded = serde_json::to_vec(&finding)?;
    let decoded: AuditFinding = serde_json::from_slice(&encoded)?;
    assert_eq!(decoded, finding);
    assert!(matches!(
        RuleRegistry::m0().register_checker(CheckerSpec {
            id: "read.only".into(),
            parameters: BTreeMap::new(),
            required_capabilities: BTreeSet::from([Capability::ReadOnlyAudit]),
        }),
        Ok(())
    ));
    Ok(())
}
