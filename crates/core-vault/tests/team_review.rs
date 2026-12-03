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

fn hlc(physical_ms: u64, logical: u32) -> Hlc {
    Hlc {
        physical_ms,
        logical,
    }
}

fn edge(node: &str, parent: &str, conflict_hlc: Hlc) -> ParentEdgeUpdate {
    ParentEdgeUpdate {
        node: node.into(),
        parent: parent.into(),
        conflict_hlc,
    }
}

#[test]
fn hlc_tick_and_observe_are_monotonic_and_clamp_regressions() {
    let current = hlc(100, 4);
    assert_eq!(current.tick(), hlc(100, 5));
    assert_eq!(current, hlc(100, 4));
    assert_eq!(current.observe(hlc(101, 0)), hlc(101, 0));
    assert_eq!(current.observe(hlc(100, 9)), hlc(100, 9));
    assert_eq!(current.observe(hlc(99, 99)), current);
    assert_eq!(current.observe(hlc(100, 2)), current);
    let max = hlc(7, u32::MAX);
    assert_eq!(max.tick(), hlc(8, 0));
    assert_eq!(hlc(u64::MAX, u32::MAX).tick(), hlc(u64::MAX, 0));
}

#[test]
fn public_batch_entry_repairs_multiple_independent_cycles_atomically() {
    let mut graph = Graph::new();
    for id in ["a", "b", "c", "d"] {
        graph.add_group(group(id, None)).unwrap();
    }
    let repairs = graph
        .apply_parent_edges(&[
            edge("a", "b", hlc(10, 0)),
            edge("b", "a", hlc(20, 0)),
            edge("c", "d", hlc(30, 0)),
            edge("d", "c", hlc(40, 0)),
        ])
        .unwrap();
    assert_eq!(repairs.len(), 2);
    assert!(repairs.iter().any(|m| m.node == "b"));
    assert!(repairs.iter().any(|m| m.node == "d"));
    for id in ["b", "d"] {
        assert_eq!(
            graph.groups()[id].parent.as_deref(),
            Some(RecoveryArea::UNASSIGNED)
        );
    }
    assert_eq!(graph.groups()["b"].conflict_hlc, hlc(20, 1));
    assert_eq!(graph.groups()["d"].conflict_hlc, hlc(40, 1));
    graph.validate_dag().unwrap();
}

#[test]
fn stale_public_batch_is_rejected_without_partial_changes() {
    let mut graph = Graph::new();
    graph.add_group(group("a", None)).unwrap();
    graph.add_group(group("b", None)).unwrap();
    graph
        .set_group_conflict_hlc(&"b".into(), hlc(50, 0))
        .unwrap();
    let before = graph.groups().clone();
    assert!(matches!(
        graph.apply_parent_edges(&[edge("a", "b", hlc(10, 0)), edge("b", "a", hlc(40, 0)),]),
        Err(Error::StaleHlc { .. })
    ));
    assert_eq!(graph.groups(), &before);
    assert!(matches!(
        graph.apply_parent_edges(&[edge("a", "a", hlc(1, 0)), edge("a", "b", hlc(2, 0))]),
        Err(Error::DuplicateEdgeUpdate(_))
    ));
    assert_eq!(graph.groups(), &before);
}

#[test]
fn parent_edge_hlc_is_maintained_and_stale_updates_are_rejected() {
    let mut graph = Graph::new();
    graph.add_group(group("root", None)).unwrap();
    graph.add_group(group("g", Some("root"))).unwrap();
    graph.add_asset(asset("a", "g")).unwrap();
    graph
        .move_node_at(&"g".into(), Some("root".into()), hlc(5, 0))
        .unwrap();
    assert_eq!(graph.groups()["g"].conflict_hlc, hlc(5, 0));
    assert!(matches!(
        graph.move_node_at(&"g".into(), Some("root".into()), hlc(4, 99)),
        Err(Error::StaleHlc { .. })
    ));
    graph
        .move_node_at(&"a".into(), Some("root".into()), hlc(6, 0))
        .unwrap();
    assert_eq!(graph.assets()["a"].conflict_hlc, hlc(6, 0));
    assert!(matches!(
        graph.move_node_at(&"a".into(), Some("g".into()), hlc(5, 0)),
        Err(Error::StaleHlc { .. })
    ));
    graph.delete_asset_at(&"a".into(), hlc(7, 0)).unwrap();
    assert!(matches!(
        graph.restore_asset_at(&"a".into(), "g".into(), hlc(6, 0)),
        Err(Error::StaleHlc { .. })
    ));
    graph
        .restore_asset_at(&"a".into(), "g".into(), hlc(7, 1))
        .unwrap();
    assert_eq!(graph.assets()["a"].conflict_hlc, hlc(7, 1));
    graph
        .set_group_conflict_hlc(&"g".into(), hlc(8, 0))
        .unwrap();
    graph.delete_group_at(&"g".into(), hlc(8, 0)).unwrap();
    assert_eq!(graph.assets()["a"].conflict_hlc, hlc(8, 0));
    assert!(matches!(
        graph.restore_group_at(&"g".into(), RecoveryArea::RECOVERED.into(), hlc(7, 0)),
        Err(Error::StaleHlc { .. })
    ));
    graph
        .restore_group_at(&"g".into(), RecoveryArea::RECOVERED.into(), hlc(8, 1))
        .unwrap();
    assert_eq!(graph.groups()["g"].conflict_hlc, hlc(8, 1));
}

#[test]
fn credential_protection_scans_shadowed_group_and_asset_declarations() {
    for kind in ["group", "group-jump", "asset-jump"] {
        let mut graph = Graph::new();
        let mut root = group("root", None);
        let mut target_policy = GroupPolicy::default();
        match kind {
            "group" => target_policy.credential_ref = InheritPolicy::Override("c1".into()),
            "group-jump" => {
                target_policy.jump_chain = InheritPolicy::Override(vec![JumpHop {
                    id: "j".into(),
                    host: "jump".into(),
                    port: 22,
                    credential_ref: "c1".into(),
                }])
            }
            "asset-jump" => {}
            _ => unreachable!(),
        }
        root.policy = target_policy;
        graph.add_group(root).unwrap();
        graph.add_group(group("child", Some("root"))).unwrap();
        graph.add_credential(credential("c1")).unwrap();
        graph.add_credential(credential("c2")).unwrap();
        let mut item = asset("a", "child");
        if kind == "asset-jump" {
            item.policy.jump_chain = InheritPolicy::Override(vec![JumpHop {
                id: "j".into(),
                host: "jump".into(),
                port: 22,
                credential_ref: "c1".into(),
            }]);
        }
        // Shadow every ancestor declaration at the asset.
        item.policy.credential_ref = InheritPolicy::Override("c2".into());
        item.policy.jump_chain = if kind == "asset-jump" {
            item.policy.jump_chain.clone()
        } else {
            InheritPolicy::Disabled
        };
        graph.add_asset(item).unwrap();
        assert!(
            matches!(
                graph.delete_credential(&"c1".into(), hlc(1, 0)),
                Err(Error::CredentialInUse { .. })
            ),
            "{kind}"
        );
    }
}

#[test]
fn unrelated_bad_references_do_not_block_credential_purge() {
    let mut graph = Graph::new();
    let mut root = group("root", None);
    root.policy.credential_ref = InheritPolicy::Override("missing".into());
    root.policy.jump_chain = InheritPolicy::Override(vec![JumpHop {
        id: "bad".into(),
        host: "jump".into(),
        port: 22,
        credential_ref: "also-missing".into(),
    }]);
    graph.add_group(root).unwrap();
    graph.add_asset(asset("a", "root")).unwrap();
    graph.add_credential(credential("unrelated")).unwrap();
    graph
        .delete_credential(&"unrelated".into(), hlc(1, 0))
        .unwrap();
    graph.purge_credential(&"unrelated".into()).unwrap();
    assert!(!graph.credentials().contains_key("unrelated"));
}

#[test]
fn spatial_locations_cover_local_remote_and_object_store_and_reject_empty() {
    let mut graph = Graph::new();
    graph.add_group(group("root", None)).unwrap();
    let locations = [
        SpatialLocation::LocalPath("/data/map.gpkg".into()),
        SpatialLocation::RemoteUri("https://example.invalid/map.pmtiles".into()),
        SpatialLocation::ObjectStore {
            endpoint: "https://objects.example.invalid".into(),
            bucket: "maps".into(),
            key: "tiles/map.mbtiles".into(),
        },
    ];
    for (index, location) in locations.into_iter().enumerate() {
        let mut item = asset(&format!("s{index}"), "root");
        item.kind = AssetKind::SpatialDataSource;
        item.connection = ConnectionConfig::Spatial {
            format: SpatialFormat::Udbx,
            location,
        };
        graph.add_asset(item).unwrap();
    }
    let mut invalid = asset("invalid", "root");
    invalid.kind = AssetKind::SpatialDataSource;
    invalid.connection = ConnectionConfig::Spatial {
        format: SpatialFormat::Pmtiles,
        location: SpatialLocation::LocalPath(String::new()),
    };
    assert!(matches!(
        graph.add_asset(invalid),
        Err(Error::InvalidConnection { .. })
    ));
    graph.validate_dag().unwrap();
}

#[test]
fn public_mutation_apis_validate_policy_connections_and_hlc() {
    let mut graph = Graph::new();
    graph.add_group(group("root", None)).unwrap();
    graph.add_group(group("child", Some("root"))).unwrap();
    graph.add_asset(asset("a", "child")).unwrap();
    let p = GroupPolicy {
        proxy: InheritPolicy::Override(ProxyConfig {
            id: "proxy".into(),
            host: "proxy.example.invalid".into(),
            protocol: ProxyProtocol::Socks5,
            port: 1080,
        }),
        ..GroupPolicy::default()
    };
    graph.set_group_policy(&"child".into(), p.clone()).unwrap();
    graph.set_asset_policy(&"a".into(), p.clone()).unwrap();
    let mut bad_proxy = p.clone();
    bad_proxy.proxy = InheritPolicy::Override(ProxyConfig {
        id: String::new(),
        host: String::new(),
        protocol: ProxyProtocol::Http,
        port: 0,
    });
    assert!(matches!(
        graph.set_group_policy(&"child".into(), bad_proxy),
        Err(Error::InvalidPolicy { .. })
    ));
    assert!(matches!(
        graph.set_asset_connection(&"a".into(), ConnectionConfig::Markdown),
        Err(Error::InvalidConnection { .. })
    ));
    graph
        .set_group_conflict_hlc(&"child".into(), hlc(9, 0))
        .unwrap();
    assert!(matches!(
        graph.set_group_conflict_hlc(&"child".into(), hlc(8, 0)),
        Err(Error::StaleHlc { .. })
    ));
    graph.validate_dag().unwrap();
}

#[test]
fn disabled_safety_tier_cannot_remove_production_protection() {
    let mut graph = Graph::new();
    let mut root = group("root", None);
    root.policy.safety_tier = InheritPolicy::Override(SafetyTier::Production);
    graph.add_group(root).unwrap();
    graph.add_group(group("child", Some("root"))).unwrap();
    let mut item = asset("a", "child");
    item.policy.safety_tier = InheritPolicy::Disabled;
    graph.add_asset(item).unwrap();
    assert!(matches!(
        graph.resolve(&"a".into()),
        Err(Error::SafetyTierDowngrade { .. })
    ));
    graph
        .set_asset_policy(&"a".into(), GroupPolicy::default())
        .unwrap();
    graph
        .set_group_policy(
            &"child".into(),
            GroupPolicy {
                safety_tier: InheritPolicy::Disabled,
                ..GroupPolicy::default()
            },
        )
        .unwrap();
    assert!(matches!(
        graph.resolve(&"a".into()),
        Err(Error::SafetyTierDowngrade { .. })
    ));
}

#[test]
fn deep_shared_graph_validation_and_ancestor_walk_are_linear() {
    let mut graph = Graph::new();
    graph.add_group(group("g0", None)).unwrap();
    for index in 1..512 {
        graph
            .add_group(group(
                &format!("g{index}"),
                Some(&format!("g{}", index - 1)),
            ))
            .unwrap();
    }
    for index in 0..32 {
        graph
            .add_group(group(&format!("leaf{index}"), Some("g511")))
            .unwrap();
    }
    graph.validate_dag().unwrap();
    assert_eq!(graph.ancestors(&"leaf31".into()).unwrap().len(), 512);
}
