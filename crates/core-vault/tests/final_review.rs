use core_vault::*;
use std::time::{SystemTime, UNIX_EPOCH};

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
fn asset_standard_override_cannot_bypass_production_ancestor() {
    let mut graph = Graph::new();
    let mut root = group("root", None);
    root.policy.safety_tier = InheritPolicy::Override(SafetyTier::Production);
    graph.add_group(root).unwrap();
    graph.add_group(group("child", Some("root"))).unwrap();
    let mut item = asset("a", "child");
    item.policy.safety_tier = InheritPolicy::Override(SafetyTier::Standard);
    graph.add_asset(item).unwrap();
    assert!(matches!(
        graph.resolve(&"a".into()),
        Err(Error::SafetyTierDowngrade { .. })
    ));
}

#[test]
fn intermediate_standard_override_cannot_bypass_production_ancestor() {
    let mut graph = Graph::new();
    let mut root = group("root", None);
    root.policy.safety_tier = InheritPolicy::Override(SafetyTier::Production);
    graph.add_group(root).unwrap();
    graph.add_group(group("middle", Some("root"))).unwrap();
    graph.add_asset(asset("a", "middle")).unwrap();
    graph
        .set_group_policy(
            &"middle".into(),
            GroupPolicy {
                safety_tier: InheritPolicy::Override(SafetyTier::Standard),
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
fn equal_hlc_parent_edges_use_parent_id_tie_break() {
    let mut graph = Graph::new();
    graph
        .add_groups(vec![
            group("a-parent", None),
            group("z-parent", None),
            group("child", None),
        ])
        .unwrap();
    graph
        .move_node_at(&"child".into(), Some("a-parent".into()), hlc(5, 0))
        .unwrap();
    graph
        .move_node_at(&"child".into(), Some("z-parent".into()), hlc(5, 0))
        .unwrap();
    assert_eq!(graph.groups()["child"].parent.as_deref(), Some("z-parent"));
    assert!(matches!(
        graph.move_node_at(&"child".into(), Some("a-parent".into()), hlc(5, 0)),
        Err(Error::StaleHlc { .. })
    ));
    graph
        .move_node_at(&"child".into(), Some("z-parent".into()), hlc(5, 0))
        .unwrap();
    graph.add_asset(asset("a", "a-parent")).unwrap();
    graph
        .apply_parent_edges(&[edge("a", "z-parent", hlc(7, 0))])
        .unwrap();
    assert_eq!(graph.assets()["a"].group.as_deref(), Some("z-parent"));
    assert!(matches!(
        graph.apply_parent_edges(&[edge("a", "a-parent", hlc(7, 0))]),
        Err(Error::StaleHlc { .. })
    ));
}

#[test]
fn cycle_repair_advances_winner_edge_and_rejects_old_replay() {
    let mut graph = Graph::new();
    graph
        .add_groups(vec![group("a", None), group("b", None)])
        .unwrap();
    graph
        .apply_parent_edges(&[edge("a", "b", hlc(10, 0)), edge("b", "a", hlc(10, 0))])
        .unwrap();
    assert_eq!(
        graph.groups()["b"].parent.as_deref(),
        Some(RecoveryArea::UNASSIGNED)
    );
    assert!(graph.groups()["b"].conflict_hlc > hlc(10, 0));
    assert_eq!(
        graph.groups()["b"].cycle_break_hlc,
        Some(graph.groups()["b"].conflict_hlc)
    );
    let before = graph.groups().clone();
    assert!(matches!(
        graph.apply_parent_edges(&[edge("b", "a", hlc(10, 0))]),
        Err(Error::StaleHlc { .. })
    ));
    assert_eq!(graph.groups(), &before);
    graph.validate_dag().unwrap();
}

#[test]
fn tombstone_group_declarations_block_credential_delete_and_purge() {
    let mut graph = Graph::new();
    let mut root = group("root", None);
    root.policy.credential_ref = InheritPolicy::Override("c1".into());
    graph.add_group(root).unwrap();
    graph.add_credential(credential("c1")).unwrap();
    graph.delete_group_at(&"root".into(), hlc(1, 0)).unwrap();
    assert!(matches!(
        graph.delete_credential(&"c1".into(), hlc(2, 0)),
        Err(Error::CredentialInUse { .. })
    ));
    graph
        .restore_group_at(&"root".into(), RecoveryArea::RECOVERED.into(), hlc(2, 0))
        .unwrap();
    assert!(matches!(
        graph.delete_credential(&"c1".into(), hlc(3, 0)),
        Err(Error::CredentialInUse { .. })
    ));

    let mut graph = Graph::new();
    let mut root = group("root", None);
    root.policy.credential_ref = InheritPolicy::Override("c2".into());
    graph.add_group(root).unwrap();
    let mut deleted = credential("c2");
    deleted.deleted_at = Some(hlc(1, 0));
    graph.add_credential(deleted).unwrap();
    graph.delete_group_at(&"root".into(), hlc(2, 0)).unwrap();
    assert!(matches!(
        graph.purge_credential(&"c2".into()),
        Err(Error::CredentialInUse { .. })
    ));
    assert!(graph.credentials().contains_key("c2"));
}

#[test]
fn group_delete_records_own_hlc_and_restore_cannot_regress() {
    let mut graph = Graph::new();
    graph.add_group(group("g", None)).unwrap();
    graph
        .set_group_conflict_hlc(&"g".into(), hlc(5, 0))
        .unwrap();
    graph.delete_group_at(&"g".into(), hlc(5, 0)).unwrap();
    assert_eq!(graph.groups()["g"].conflict_hlc, hlc(5, 0));
    assert!(matches!(
        graph.restore_group_at(&"g".into(), RecoveryArea::RECOVERED.into(), hlc(4, 0)),
        Err(Error::StaleHlc { .. })
    ));
    graph
        .restore_group_at(&"g".into(), RecoveryArea::RECOVERED.into(), hlc(5, 0))
        .unwrap();
    assert_eq!(graph.groups()["g"].conflict_hlc, hlc(5, 1));
}

#[test]
fn wall_clock_now_and_default_mutations_use_observed_time() {
    let before = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64;
    let now = Hlc::now();
    let after = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64;
    assert!(now.physical_ms >= before && now.physical_ms <= after);

    let mut graph = Graph::new();
    graph
        .add_groups(vec![group("root", None), group("g", Some("root"))])
        .unwrap();
    graph.add_asset(asset("a", "g")).unwrap();
    graph.move_node(&"g".into(), Some("root".into())).unwrap();
    assert!(graph.groups()["g"].conflict_hlc.physical_ms >= before);
    graph.delete_asset(&"a".into()).unwrap();
    graph.restore_asset(&"a".into(), "g".into()).unwrap();
    graph.delete_group(&"g".into()).unwrap();
    graph
        .restore_group(&"g".into(), RecoveryArea::RECOVERED.into())
        .unwrap();
    graph.validate_dag().unwrap();
}

#[test]
fn batch_add_is_atomic_and_supports_forward_parent_references() {
    let mut graph = Graph::new();
    graph
        .add_groups(vec![group("leaf", Some("root")), group("root", None)])
        .unwrap();
    graph
        .add_assets(vec![asset("a", "leaf"), asset("b", "root")])
        .unwrap();
    let before = graph.groups().clone();
    assert!(matches!(
        graph.add_groups(vec![group("new", None), group("leaf", None)]),
        Err(Error::DuplicateNode(_))
    ));
    assert_eq!(graph.groups(), &before);
    assert!(matches!(
        graph.add_assets(vec![asset("new", "root"), asset("a", "root")]),
        Err(Error::DuplicateNode(_))
    ));
    assert!(!graph.assets().contains_key("new"));
    graph.validate_dag().unwrap();
}

#[test]
fn deep_batch_build_avoids_per_node_full_graph_validation() {
    let mut graph = Graph::new();
    let groups: Vec<_> = (0..2048)
        .map(|index| {
            let parent = if index == 0 {
                None
            } else {
                Some(format!("g{}", index - 1))
            };
            group(&format!("g{index}"), parent.as_deref())
        })
        .collect();
    graph.add_groups(groups).unwrap();
    graph.validate_dag().unwrap();
    assert_eq!(graph.ancestors(&"g2047".into()).unwrap().len(), 2047);
}

#[test]
fn batch_parent_edges_support_assets_and_classify_missing_nodes() {
    let mut graph = Graph::new();
    graph.add_groups(vec![group("root", None)]).unwrap();
    graph.add_asset(asset("a", "root")).unwrap();
    assert!(
        graph
            .apply_parent_edges(&[edge("a", "root", hlc(1, 0))])
            .unwrap()
            .is_empty()
    );
    assert!(matches!(
        graph.apply_parent_edges(&[edge("missing", "root", hlc(1, 0))]),
        Err(Error::MissingNode(_))
    ));
    assert!(matches!(
        graph.apply_parent_edges(&[edge(RecoveryArea::UNASSIGNED, "root", hlc(1, 0))]),
        Err(Error::ProtectedGroup(_))
    ));
}
