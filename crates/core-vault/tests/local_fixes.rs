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
fn equal_hlc_recovery_migration_gets_a_new_monotonic_version() {
    let mut graph = Graph::new();
    graph.add_group(group("z-parent", None)).unwrap();
    let mut child = group("child", Some("z-parent"));
    child.conflict_hlc = hlc(5, 0);
    graph.add_group(child).unwrap();
    let mut item = asset("a", "z-parent");
    item.conflict_hlc = hlc(5, 0);
    graph.add_asset(item).unwrap();
    graph
        .delete_group_at(&"z-parent".into(), hlc(5, 0))
        .unwrap();
    for id in ["child", "a"] {
        let actual = graph
            .groups()
            .get(id)
            .map(|g| g.conflict_hlc)
            .or_else(|| graph.assets().get(id).map(|a| a.conflict_hlc))
            .unwrap();
        assert!(actual > hlc(5, 0));
    }
    assert_eq!(
        graph.groups()["child"].parent.as_deref(),
        Some(RecoveryArea::RECOVERED)
    );
    assert_eq!(
        graph.assets()["a"].group.as_deref(),
        Some(RecoveryArea::RECOVERED)
    );
    graph.validate_dag().unwrap();
}

#[test]
fn equal_hlc_restore_to_smaller_parent_advances_instead_of_tie_rejecting() {
    let mut graph = Graph::new();
    graph
        .add_groups(vec![group("a-parent", None), group("z-parent", None)])
        .unwrap();
    let mut deleted = group("g", None);
    deleted.deleted_at = Some(hlc(5, 0));
    deleted.conflict_hlc = hlc(5, 0);
    graph.add_group(deleted).unwrap();
    graph
        .restore_group_at(&"g".into(), "a-parent".into(), hlc(5, 0))
        .unwrap();
    assert_eq!(graph.groups()["g"].parent.as_deref(), Some("a-parent"));
    assert_eq!(graph.groups()["g"].conflict_hlc, hlc(5, 1));

    let mut deleted_asset = asset("a", "z-parent");
    deleted_asset.deleted_at = Some(hlc(5, 0));
    deleted_asset.conflict_hlc = hlc(5, 0);
    graph.add_asset(deleted_asset).unwrap();
    graph
        .restore_asset_at(&"a".into(), "a-parent".into(), hlc(5, 0))
        .unwrap();
    assert_eq!(graph.assets()["a"].group.as_deref(), Some("a-parent"));
    assert_eq!(graph.assets()["a"].conflict_hlc, hlc(5, 1));
}

#[test]
fn default_mutations_tick_logical_after_observing_a_future_version() {
    let mut graph = Graph::new();
    graph
        .add_groups(vec![
            group("root", None),
            group("g", Some("root")),
            group("other", None),
        ])
        .unwrap();
    let future = Hlc {
        physical_ms: Hlc::now().physical_ms + 60_000,
        logical: 7,
    };
    graph.set_group_conflict_hlc(&"g".into(), future).unwrap();
    graph.move_node(&"g".into(), Some("other".into())).unwrap();
    assert_eq!(graph.groups()["g"].conflict_hlc, future.tick());
    graph.move_node(&"g".into(), Some("root".into())).unwrap();
    assert_eq!(graph.groups()["g"].conflict_hlc, future.tick().tick());

    graph.add_asset(asset("a", "root")).unwrap();
    graph
        .apply_parent_edges(&[edge("a", "other", future)])
        .unwrap();
    graph.move_node(&"a".into(), Some("root".into())).unwrap();
    assert_eq!(graph.assets()["a"].conflict_hlc, future.tick());
    graph.delete_asset(&"a".into()).unwrap();
    assert_eq!(graph.assets()["a"].conflict_hlc, future.tick().tick());
    graph.restore_asset(&"a".into(), "root".into()).unwrap();
    assert_eq!(
        graph.assets()["a"].conflict_hlc,
        future.tick().tick().tick()
    );
}

#[test]
fn hlc_upper_bound_never_regresses_and_graph_rejects_new_versions() {
    assert_eq!(Hlc::MAX.tick(), Hlc::MAX);
    assert_eq!(Hlc::MAX.checked_tick(), None);
    assert_eq!(Hlc::MAX.observe(hlc(1, 1)), Hlc::MAX);
    assert_eq!(hlc(u64::MAX, u32::MAX - 1).tick(), Hlc::MAX);

    let mut graph = Graph::new();
    graph
        .add_groups(vec![
            group("root", None),
            group("g", Some("root")),
            group("other", None),
        ])
        .unwrap();
    graph.set_group_conflict_hlc(&"g".into(), Hlc::MAX).unwrap();
    assert!(matches!(
        graph.move_node(&"g".into(), Some("other".into())),
        Err(Error::HlcExhausted { .. })
    ));
    assert!(matches!(
        graph.apply_parent_edges(&[edge("g", "other", Hlc::MAX)]),
        Err(Error::StaleHlc { .. })
    ));
    assert_eq!(graph.groups()["g"].conflict_hlc, Hlc::MAX);
}

#[test]
fn exhausted_cycle_repair_rolls_back_the_whole_batch() {
    let mut graph = Graph::new();
    graph
        .add_groups(vec![group("a", None), group("b", None)])
        .unwrap();
    let before = graph.groups().clone();
    assert!(matches!(
        graph.apply_parent_edges(&[edge("a", "b", Hlc::MAX), edge("b", "a", Hlc::MAX)]),
        Err(Error::HlcExhausted { .. })
    ));
    assert_eq!(graph.groups(), &before);
}

#[test]
fn tombstone_import_requires_conflict_hlc_not_before_deleted_at() {
    let mut graph = Graph::new();
    let mut bad_group = group("g", None);
    bad_group.deleted_at = Some(hlc(5, 0));
    bad_group.conflict_hlc = hlc(4, 9);
    assert!(matches!(
        graph.add_group(bad_group),
        Err(Error::InvalidTombstoneVersion { .. })
    ));
    let mut bad_asset = asset("a", RecoveryArea::RECOVERED);
    bad_asset.deleted_at = Some(hlc(5, 0));
    bad_asset.conflict_hlc = hlc(4, 9);
    assert!(matches!(
        graph.add_asset(bad_asset),
        Err(Error::InvalidTombstoneVersion { .. })
    ));

    let mut valid_group = group("valid", None);
    valid_group.deleted_at = Some(hlc(5, 0));
    valid_group.conflict_hlc = hlc(5, 0);
    let mut valid_asset = asset("valid-a", RecoveryArea::RECOVERED);
    valid_asset.deleted_at = Some(hlc(5, 0));
    valid_asset.conflict_hlc = hlc(5, 0);
    graph.add_groups(vec![valid_group]).unwrap();
    graph.add_assets(vec![valid_asset]).unwrap();
    assert!(matches!(
        graph.restore_group_at(&"valid".into(), RecoveryArea::RECOVERED.into(), hlc(4, 0)),
        Err(Error::StaleHlc { .. })
    ));
    graph.validate_dag().unwrap();
}

#[test]
fn tombstone_asset_declarations_block_credential_delete_and_purge() {
    for kind in ["credential", "jump"] {
        let mut graph = Graph::new();
        graph.add_group(group("root", None)).unwrap();
        graph.add_credential(credential("c1")).unwrap();
        let mut item = asset("a", "root");
        if kind == "credential" {
            item.policy.credential_ref = InheritPolicy::Override("c1".into());
        } else {
            item.policy.jump_chain = InheritPolicy::Override(vec![JumpHop {
                id: "j".into(),
                host: "jump".into(),
                port: 22,
                credential_ref: "c1".into(),
            }]);
        }
        graph.add_asset(item).unwrap();
        graph.delete_asset_at(&"a".into(), hlc(1, 0)).unwrap();
        assert!(
            matches!(
                graph.delete_credential(&"c1".into(), hlc(2, 0)),
                Err(Error::CredentialInUse { .. })
            ),
            "{kind}"
        );
    }

    let mut graph = Graph::new();
    graph.add_group(group("root", None)).unwrap();
    let mut item = asset("a", "root");
    item.policy.credential_ref = InheritPolicy::Override("c2".into());
    graph.add_asset(item).unwrap();
    graph.delete_asset_at(&"a".into(), hlc(1, 0)).unwrap();
    let mut deleted = credential("c2");
    deleted.deleted_at = Some(hlc(2, 0));
    graph.add_credential(deleted).unwrap();
    assert!(matches!(
        graph.purge_credential(&"c2".into()),
        Err(Error::CredentialInUse { .. })
    ));
}
