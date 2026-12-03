use core_vault::*;

fn group(id: &str, parent: Option<&str>) -> Group {
    Group {
        id: id.into(),
        name: id.into(),
        parent: parent.map(str::to_owned),
        policy: GroupPolicy::default(),
        deleted_at: None,
        conflict_hlc: Hlc::ORIGIN,
        cycle_break_hlc: None,
    }
}

fn asset(id: &str, group: &str) -> Asset {
    Asset {
        id: id.into(),
        name: id.into(),
        kind: AssetKind::Ssh,
        group: Some(group.into()),
        connection: ConnectionConfig::Ssh {
            host: "localhost".into(),
        },
        policy: GroupPolicy::default(),
        deleted_at: None,
        conflict_hlc: Hlc::ORIGIN,
        cycle_break_hlc: None,
    }
}

fn credential(id: &str) -> Credential {
    Credential {
        id: id.into(),
        name: id.into(),
        username: "tester".into(),
        secret: Secret::new("sensitive".into()),
        deleted_at: None,
    }
}

fn monitor() -> MonitorPolicy {
    MonitorPolicy {
        interval_secs: 3,
        sample_processes: true,
    }
}

fn policy() -> GroupPolicy {
    GroupPolicy {
        jump_chain: InheritPolicy::Override(vec![
            JumpHop {
                id: "j1".into(),
                host: "one".into(),
                port: 22,
                credential_ref: "c1".into(),
            },
            JumpHop {
                id: "j2".into(),
                host: "two".into(),
                port: 2222,
                credential_ref: "c2".into(),
            },
        ]),
        credential_ref: InheritPolicy::Override("c2".into()),
        proxy: InheritPolicy::Override(ProxyConfig {
            id: "p1".into(),
            host: "proxy.example.invalid".into(),
            protocol: ProxyProtocol::Http,
            port: 8080,
        }),
        monitor_policy: InheritPolicy::Override(monitor()),
        safety_tier: InheritPolicy::Override(SafetyTier::Production),
    }
}

#[test]
fn all_six_categories_and_all_twenty_one_kinds_are_covered() {
    let categories: Vec<_> = AssetKind::ALL
        .into_iter()
        .filter_map(|kind| kind.category())
        .collect();
    for expected in [
        AssetCategory::Relational,
        AssetCategory::TimeSeries,
        AssetCategory::KeyValue,
        AssetCategory::Document,
        AssetCategory::Search,
        AssetCategory::SpatialAndTiles,
    ] {
        assert!(categories.contains(&expected));
    }
    assert_eq!(AssetKind::ALL.len(), 21);
    let mut graph = Graph::new();
    graph.add_group(group("root", None)).unwrap();
    graph.add_credential(credential("c1")).unwrap();
    for (index, kind) in AssetKind::ALL.into_iter().enumerate() {
        let mut item = asset(&format!("a{index}"), "root");
        item.kind = kind;
        item.connection = match kind {
            AssetKind::Ssh => ConnectionConfig::Ssh { host: "ssh".into() },
            AssetKind::Rdp => ConnectionConfig::Rdp { host: "rdp".into() },
            AssetKind::Vnc => ConnectionConfig::Vnc { host: "vnc".into() },
            AssetKind::Serial => ConnectionConfig::Serial {
                device: "/dev/ttyUSB0".into(),
                baud_rate: 115200,
            },
            AssetKind::Sqlite => ConnectionConfig::Sqlite {
                path: "/data/example.sqlite".into(),
            },
            AssetKind::Mysql
            | AssetKind::Mariadb
            | AssetKind::Postgresql
            | AssetKind::Oracle
            | AssetKind::SqlServer
            | AssetKind::Dm8
            | AssetKind::KingbaseEs
            | AssetKind::HighGo => ConnectionConfig::Relational {
                host: "db".into(),
                port: 5432,
                database: "main".into(),
            },
            AssetKind::Tdengine => ConnectionConfig::TimeSeries {
                host: "ts".into(),
                port: 6041,
                database: "metrics".into(),
            },
            AssetKind::Redis => ConnectionConfig::KeyValue {
                host: "kv".into(),
                port: 6379,
                database: 0,
            },
            AssetKind::Mongodb => ConnectionConfig::Document {
                host: "doc".into(),
                port: 27017,
                database: "docs".into(),
            },
            AssetKind::Elasticsearch => ConnectionConfig::Search {
                host: "search".into(),
                port: 9200,
                index: "logs".into(),
            },
            AssetKind::SpatialDataSource => ConnectionConfig::Spatial {
                format: SpatialFormat::GeoPackage,
                location: SpatialLocation::LocalPath("/data/map.gpkg".into()),
            },
            AssetKind::ErDiagram => ConnectionConfig::ErDiagram {
                database: "main".into(),
            },
            AssetKind::MarkdownNote => ConnectionConfig::Markdown,
            AssetKind::AiProvider => ConnectionConfig::AiProvider {
                endpoint: "https://example.invalid".into(),
                model: "local".into(),
            },
        };
        graph.add_asset(item).unwrap();
    }
    assert_eq!(graph.assets().len(), 21);
    graph.validate_dag().unwrap();
}

#[test]
fn thirty_two_level_inheritance_resolves_all_fields_with_sources() {
    let mut graph = Graph::new();
    let mut root = group("g0", None);
    root.policy = policy();
    graph.add_group(root).unwrap();
    graph.add_credential(credential("c1")).unwrap();
    graph.add_credential(credential("c2")).unwrap();
    for i in 1..32 {
        graph
            .add_group(group(&format!("g{i}"), Some(&format!("g{}", i - 1))))
            .unwrap();
    }
    graph.add_asset(asset("a", "g31")).unwrap();
    let effective = graph.resolve(&"a".into()).unwrap();
    assert_eq!(effective.credential_ref.value.as_deref(), Some("c2"));
    assert_eq!(effective.credential_ref.source.as_deref(), Some("g0"));
    assert_eq!(effective.jump_chain.value.unwrap().len(), 2);
    assert_eq!(effective.proxy.value.unwrap().port, 8080);
    assert_eq!(effective.monitor_policy.value.unwrap(), monitor());
    assert_eq!(effective.safety_tier.value, Some(SafetyTier::Production));
    assert_eq!(graph.ancestors(&"a".into()).unwrap().len(), 32);
}

#[test]
fn override_and_disabled_block_ancestors_independently() {
    let mut graph = Graph::new();
    let mut root = group("root", None);
    root.policy = policy();
    graph.add_group(root).unwrap();
    graph.add_credential(credential("c1")).unwrap();
    graph.add_credential(credential("c2")).unwrap();
    graph.add_credential(credential("c3")).unwrap();
    let mut middle = group("middle", Some("root"));
    middle.policy.monitor_policy = InheritPolicy::Disabled;
    graph.add_group(middle).unwrap();
    let mut local = asset("a", "middle");
    local.policy.credential_ref = InheritPolicy::Override("c3".into());
    graph.add_asset(local).unwrap();
    let effective = graph.resolve(&"a".into()).unwrap();
    assert_eq!(effective.credential_ref.source.as_deref(), Some("a"));
    assert!(effective.monitor_policy.disabled);
    assert_eq!(effective.monitor_policy.value, None);
    assert_eq!(effective.monitor_policy.source.as_deref(), Some("middle"));
    assert_eq!(effective.jump_chain.source.as_deref(), Some("root"));
    assert_eq!(effective.proxy.source.as_deref(), Some("root"));
}

#[test]
fn restored_asset_with_deleted_credential_fails_resolution() {
    let mut graph = Graph::new();
    graph.add_group(group("root", None)).unwrap();
    let mut deleted = credential("c1");
    deleted.deleted_at = Some(Hlc {
        physical_ms: 2,
        logical: 0,
    });
    graph.add_credential(deleted).unwrap();
    let mut item = asset("a", "root");
    item.policy.credential_ref = InheritPolicy::Override("c1".into());
    graph.add_asset(item).unwrap();
    graph
        .delete_asset_at(
            &"a".into(),
            Hlc {
                physical_ms: 3,
                logical: 0,
            },
        )
        .unwrap();
    graph.restore_asset(&"a".into(), "root".into()).unwrap();
    assert!(graph.credentials()["c1"].deleted_at.is_some());
    assert!(matches!(
        graph.resolve(&"a".into()),
        Err(Error::UnresolvedCredential(_))
    ));
}

#[test]
fn cycle_write_and_move_are_rejected_even_for_disabled_override_nodes() {
    let mut graph = Graph::new();
    let mut root = group("root", None);
    root.policy.credential_ref = InheritPolicy::Disabled;
    graph.add_group(root).unwrap();
    graph.add_group(group("child", Some("root"))).unwrap();
    let mut override_group = group("other", Some("child"));
    override_group.policy = policy();
    graph.add_group(override_group).unwrap();
    assert!(matches!(
        graph.move_node(&"root".into(), Some("other".into())),
        Err(Error::Cycle { .. })
    ));
    let mut cycle = group("root", Some("other"));
    cycle.policy.credential_ref = InheritPolicy::Disabled;
    assert!(matches!(
        graph.add_group(cycle),
        Err(Error::DuplicateNode(_))
    ));
    assert!(
        graph
            .move_node(&"root".into(), Some("root".into()))
            .is_err()
    );
}

#[test]
fn credential_deletion_rejects_direct_and_inherited_live_references() {
    let mut graph = Graph::new();
    let mut root = group("root", None);
    root.policy = policy();
    graph.add_group(root).unwrap();
    for id in ["c1", "c2"] {
        graph.add_credential(credential(id)).unwrap();
    }
    graph.add_asset(asset("a", "root")).unwrap();
    assert!(matches!(
        graph.delete_credential(&"c2".into(), Hlc::ORIGIN),
        Err(Error::CredentialInUse { .. })
    ));
    assert!(matches!(
        graph.delete_credential(&"c1".into(), Hlc::ORIGIN),
        Err(Error::CredentialInUse { .. })
    ));
    graph
        .delete_asset_at(
            &"a".into(),
            Hlc {
                physical_ms: 1,
                logical: 0,
            },
        )
        .unwrap();
    graph
        .set_group_policy(&"root".into(), GroupPolicy::default())
        .unwrap();
    graph
        .delete_credential(
            &"c2".into(),
            Hlc {
                physical_ms: 2,
                logical: 0,
            },
        )
        .unwrap();
    assert!(graph.credentials()["c2"].deleted_at.is_some());
    graph.restore_credential(&"c2".into()).unwrap();
    assert!(graph.purge_credential(&"c2".into()).is_err());
    graph
        .delete_credential(
            &"c2".into(),
            Hlc {
                physical_ms: 4,
                logical: 0,
            },
        )
        .unwrap();
    graph.purge_credential(&"c2".into()).unwrap();
    assert!(!graph.credentials().contains_key("c2"));
}

#[test]
fn group_and_asset_tombstones_move_to_recovered_and_restore() {
    let mut graph = Graph::new();
    graph.add_group(group("g", None)).unwrap();
    graph.add_group(group("child", Some("g"))).unwrap();
    graph.add_asset(asset("a", "child")).unwrap();
    graph.add_asset(asset("direct", "g")).unwrap();
    graph
        .delete_group_at(
            &"g".into(),
            Hlc {
                physical_ms: 10,
                logical: 1,
            },
        )
        .unwrap();
    assert!(matches!(
        graph.add_group(group("x", Some("g"))),
        Err(Error::DeletedParent(_))
    ));
    assert_eq!(
        graph.groups()["child"].parent.as_deref(),
        Some(RecoveryArea::RECOVERED)
    );
    assert_eq!(
        graph.assets()["direct"].group.as_deref(),
        Some(RecoveryArea::RECOVERED)
    );
    assert_eq!(
        graph.groups()["g"].deleted_at,
        Some(Hlc {
            physical_ms: 10,
            logical: 1
        })
    );
    graph.validate_dag().unwrap();
    graph
        .delete_asset_at(
            &"a".into(),
            Hlc {
                physical_ms: 11,
                logical: 0,
            },
        )
        .unwrap();
    graph
        .restore_asset(&"a".into(), RecoveryArea::RECOVERED.into())
        .unwrap();
    graph
        .restore_group(&"g".into(), RecoveryArea::RECOVERED.into())
        .unwrap();
    assert!(graph.credentials().is_empty());
    assert!(
        graph
            .delete_group_at(&RecoveryArea::UNASSIGNED.into(), Hlc::ORIGIN)
            .is_err()
    );
}

#[test]
fn credential_serialization_fails_closed_and_debug_redacts_secret() {
    let c = credential("c1");
    assert!(format!("{c:?}").contains("REDACTED"));
    assert!(!format!("{c:?}").contains("sensitive"));
    assert_eq!(c.secret.expose(), "sensitive");
    assert!(serde_json::to_string(&c.secret).is_err());
    assert!(serde_json::to_string(&c).is_err());
    assert!(serde_json::from_str::<Secret>("\"sensitive\"").is_err());
    assert!(
        serde_json::from_str::<Credential>(
            r#"{"id":"c1","name":"c1","username":"tester","secret":"sensitive","deleted_at":null}"#,
        )
        .is_err()
    );
}

#[test]
fn disabled_on_asset_preserves_asset_source() {
    let mut graph = Graph::new();
    let mut root = group("root", None);
    root.policy = policy();
    graph.add_group(root).unwrap();
    graph.add_credential(credential("c1")).unwrap();
    graph.add_credential(credential("c2")).unwrap();
    let mut item = asset("a", "root");
    item.policy.monitor_policy = InheritPolicy::Disabled;
    graph.add_asset(item).unwrap();
    let effective = graph.resolve(&"a".into()).unwrap();
    assert!(effective.monitor_policy.disabled);
    assert_eq!(effective.monitor_policy.source.as_deref(), Some("a"));
}

#[test]
fn purge_rejects_restored_direct_inherited_and_jump_references() {
    for reference in ["direct", "inherited", "jump"] {
        let mut graph = Graph::new();
        let mut root = group("root", None);
        match reference {
            "direct" => {}
            "inherited" => root.policy.credential_ref = InheritPolicy::Override("c1".into()),
            "jump" => {
                root.policy.jump_chain = InheritPolicy::Override(vec![JumpHop {
                    id: "j1".into(),
                    host: "jump".into(),
                    port: 22,
                    credential_ref: "c1".into(),
                }])
            }
            _ => unreachable!(),
        }
        graph.add_group(root).unwrap();
        graph.add_credential(credential("c1")).unwrap();
        let mut item = asset("a", "root");
        if reference == "direct" {
            item.policy.credential_ref = InheritPolicy::Override("c1".into());
        }
        graph.add_asset(item).unwrap();
        graph
            .set_asset_policy(&"a".into(), GroupPolicy::default())
            .unwrap();
        graph
            .delete_asset_at(
                &"a".into(),
                Hlc {
                    physical_ms: 1,
                    logical: 0,
                },
            )
            .unwrap();
        graph
            .set_group_policy(&"root".into(), GroupPolicy::default())
            .unwrap();
        graph
            .delete_group_at(
                &"root".into(),
                Hlc {
                    physical_ms: 2,
                    logical: 0,
                },
            )
            .unwrap();
        graph
            .delete_credential(
                &"c1".into(),
                Hlc {
                    physical_ms: 3,
                    logical: 0,
                },
            )
            .unwrap();
        graph
            .restore_group(&"root".into(), RecoveryArea::RECOVERED.into())
            .unwrap();
        graph.restore_asset(&"a".into(), "root".into()).unwrap();
        graph
            .set_asset_policy(
                &"a".into(),
                GroupPolicy {
                    credential_ref: InheritPolicy::Override("c1".into()),
                    jump_chain: if reference == "jump" {
                        InheritPolicy::Override(vec![JumpHop {
                            id: "j".into(),
                            host: "jump".into(),
                            port: 22,
                            credential_ref: "c1".into(),
                        }])
                    } else {
                        InheritPolicy::Inherit
                    },
                    ..GroupPolicy::default()
                },
            )
            .unwrap();
        assert!(
            matches!(
                graph.purge_credential(&"c1".into()),
                Err(Error::CredentialInUse { .. })
            ),
            "reference kind: {reference}"
        );
        assert!(graph.credentials().contains_key("c1"));
    }
}

#[test]
fn system_groups_cannot_move_restore_or_acquire_parents() {
    let mut graph = Graph::new();
    for id in [RecoveryArea::UNASSIGNED, RecoveryArea::RECOVERED] {
        assert!(matches!(
            graph.move_node(&id.to_owned(), None),
            Err(Error::ProtectedGroup(_))
        ));
        assert!(matches!(
            graph.restore_group(&id.to_owned(), RecoveryArea::RECOVERED.into()),
            Err(Error::ProtectedGroup(_))
        ));
        assert!(matches!(
            graph.add_group(group(id, Some(id))),
            Err(Error::ProtectedGroup(_))
        ));
    }
    graph.validate_dag().unwrap();
}

#[test]
fn tombstone_and_live_group_writes_validate_parent_and_cycles() {
    let mut graph = Graph::new();
    graph.add_group(group("root", None)).unwrap();
    let mut tombstone = group("old", Some("missing"));
    tombstone.deleted_at = Some(Hlc {
        physical_ms: 1,
        logical: 0,
    });
    tombstone.conflict_hlc = Hlc {
        physical_ms: 1,
        logical: 0,
    };
    assert!(matches!(
        graph.add_group(tombstone),
        Err(Error::InvalidParent(_))
    ));
    let mut self_cycle = group("self", Some("self"));
    self_cycle.deleted_at = Some(Hlc {
        physical_ms: 1,
        logical: 0,
    });
    self_cycle.conflict_hlc = Hlc {
        physical_ms: 1,
        logical: 0,
    };
    assert!(matches!(
        graph.add_group(self_cycle),
        Err(Error::DeletedParent(_))
    ));
    let mut valid = group("old", Some("root"));
    valid.deleted_at = Some(Hlc {
        physical_ms: 1,
        logical: 0,
    });
    valid.conflict_hlc = Hlc {
        physical_ms: 1,
        logical: 0,
    };
    graph.add_group(valid).unwrap();
    assert!(matches!(
        graph.move_node(&"root".into(), Some("old".into())),
        Err(Error::DeletedNode(_))
    ));
    graph.validate_dag().unwrap();
}

#[test]
fn invalid_asset_kind_connection_pairs_are_rejected() {
    let mut graph = Graph::new();
    graph.add_group(group("root", None)).unwrap();
    let mut invalid_ssh = asset("ssh", "root");
    invalid_ssh.connection = ConnectionConfig::Relational {
        host: "db".into(),
        port: 5432,
        database: "main".into(),
    };
    assert!(matches!(
        graph.add_asset(invalid_ssh),
        Err(Error::InvalidConnection { .. })
    ));
    let mut invalid_sqlite = asset("sqlite", "root");
    invalid_sqlite.kind = AssetKind::Sqlite;
    assert!(matches!(
        graph.add_asset(invalid_sqlite),
        Err(Error::InvalidConnection { .. })
    ));
    let mut relational_sqlite = asset("sqlite-relational", "root");
    relational_sqlite.kind = AssetKind::Sqlite;
    relational_sqlite.connection = ConnectionConfig::Relational {
        host: "db".into(),
        port: 5432,
        database: "main".into(),
    };
    assert!(!AssetKind::Sqlite.accepts_connection(&relational_sqlite.connection));
    assert!(matches!(
        graph.add_asset(relational_sqlite),
        Err(Error::InvalidConnection { .. })
    ));
    assert!(graph.assets().is_empty());
    graph.validate_dag().unwrap();
}

#[test]
fn tombstone_children_and_assets_move_with_deleted_parent_and_parent_can_restore() {
    let mut graph = Graph::new();
    graph.add_group(group("parent", None)).unwrap();
    let mut tombstone_group = group("old-group", Some("parent"));
    tombstone_group.deleted_at = Some(Hlc {
        physical_ms: 1,
        logical: 0,
    });
    tombstone_group.conflict_hlc = Hlc {
        physical_ms: 1,
        logical: 0,
    };
    graph.add_group(tombstone_group).unwrap();
    let mut tombstone_asset = asset("old-asset", "parent");
    tombstone_asset.deleted_at = Some(Hlc {
        physical_ms: 2,
        logical: 0,
    });
    tombstone_asset.conflict_hlc = Hlc {
        physical_ms: 2,
        logical: 0,
    };
    graph.add_asset(tombstone_asset).unwrap();
    graph.add_asset(asset("live-asset", "parent")).unwrap();
    graph
        .delete_group_at(
            &"parent".into(),
            Hlc {
                physical_ms: 3,
                logical: 0,
            },
        )
        .unwrap();
    assert_eq!(
        graph.groups()["old-group"].parent.as_deref(),
        Some(RecoveryArea::RECOVERED)
    );
    assert_eq!(
        graph.assets()["old-asset"].group.as_deref(),
        Some(RecoveryArea::RECOVERED)
    );
    assert_eq!(
        graph.assets()["live-asset"].group.as_deref(),
        Some(RecoveryArea::RECOVERED)
    );
    graph.validate_dag().unwrap();
    graph
        .restore_group(&"parent".into(), RecoveryArea::RECOVERED.into())
        .unwrap();
    graph.validate_dag().unwrap();
    graph
        .restore_group(&"old-group".into(), RecoveryArea::RECOVERED.into())
        .unwrap();
    graph
        .restore_asset(&"old-asset".into(), RecoveryArea::RECOVERED.into())
        .unwrap();
    graph.validate_dag().unwrap();
}

#[test]
fn sqlite_uses_a_local_file_config_without_network_fields() {
    let mut graph = Graph::new();
    graph.add_group(group("root", None)).unwrap();
    let mut item = asset("sqlite", "root");
    item.kind = AssetKind::Sqlite;
    item.connection = ConnectionConfig::Sqlite {
        path: "/data/local.sqlite".into(),
    };
    assert!(AssetKind::Sqlite.accepts_connection(&item.connection));
    graph.add_asset(item).unwrap();
    assert_eq!(
        graph.assets()["sqlite"].connection,
        ConnectionConfig::Sqlite {
            path: "/data/local.sqlite".into()
        }
    );
}

#[test]
fn all_spatial_formats_are_accepted() {
    let mut graph = Graph::new();
    graph.add_group(group("root", None)).unwrap();
    for (index, format) in [
        SpatialFormat::Udbx,
        SpatialFormat::GeoPackage,
        SpatialFormat::Mbtiles,
        SpatialFormat::Pmtiles,
    ]
    .into_iter()
    .enumerate()
    {
        let mut item = asset(&format!("spatial-{index}"), "root");
        item.kind = AssetKind::SpatialDataSource;
        item.connection = ConnectionConfig::Spatial {
            format,
            location: SpatialLocation::LocalPath(format!("/data/map.{format:?}")),
        };
        graph.add_asset(item).unwrap();
    }
    assert_eq!(graph.assets().len(), 4);
    graph.validate_dag().unwrap();
}

#[test]
fn newly_added_self_parent_group_is_rejected_without_mutation() {
    let mut graph = Graph::default();
    assert!(matches!(
        graph.add_group(group("self", Some("self"))),
        Err(Error::GraphCycle(_))
    ));
    assert!(!graph.groups().contains_key("self"));
    graph.validate_dag().unwrap();
}
