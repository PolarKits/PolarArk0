use crate::model::*;
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet};

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error, Serialize)]
pub enum Error {
    #[error("node `{0}` already exists")]
    DuplicateNode(Id),
    #[error("node `{0}` does not exist")]
    MissingNode(Id),
    #[error("credential `{0}` does not exist")]
    MissingCredential(Id),
    #[error("group `{0}` is not a group")]
    NotAGroup(Id),
    #[error("node `{0}` is deleted")]
    DeletedNode(Id),
    #[error("parent `{0}` is deleted")]
    DeletedParent(Id),
    #[error("cycle would be created by `{node}` -> `{ancestor}`")]
    Cycle { node: Id, ancestor: Id },
    #[error("graph contains a cycle at `{0}`")]
    GraphCycle(Id),
    #[error("system recovery group `{group}` is invalid: {reason}")]
    InvalidSystemRoot { group: Id, reason: &'static str },
    #[error("stale HLC `{incoming:?}` cannot replace current `{current:?}` for node `{node}`")]
    StaleHlc {
        node: Id,
        current: Hlc,
        incoming: Hlc,
    },
    #[error("HLC exhausted for node `{node}` at `{current:?}`")]
    HlcExhausted { node: Id, current: Hlc },
    #[error(
        "tombstone `{node}` has conflict_hlc `{conflict_hlc:?}` earlier than deleted_at `{deleted_at:?}`"
    )]
    InvalidTombstoneVersion {
        node: Id,
        deleted_at: Hlc,
        conflict_hlc: Hlc,
    },
    #[error("duplicate parent-edge update for `{0}`")]
    DuplicateEdgeUpdate(Id),
    #[error("invalid policy on `{node}`: {reason}")]
    InvalidPolicy { node: Id, reason: &'static str },
    #[error("asset `{asset}` cannot disable inherited Production safety tier from `{origin}`")]
    SafetyTierDowngrade { asset: Id, origin: Id },
    #[error("credential `{credential}` is referenced by live asset `{asset}`")]
    CredentialInUse { credential: Id, asset: Id },
    #[error("node `{0}` has an invalid parent")]
    InvalidParent(Id),
    #[error("system recovery group `{0}` cannot be modified")]
    ProtectedGroup(Id),
    #[error("inherited credential `{0}` is missing or deleted")]
    UnresolvedCredential(Id),
    #[error("inherited jump hop `{hop}` references missing or deleted credential `{credential}`")]
    UnresolvedJumpCredential { hop: Id, credential: Id },
    #[error("recovery area `{0}` is not initialized")]
    MissingRecoveryArea(Id),
    #[error("invalid cycle sequence")]
    InvalidCycle,
    #[error("asset `{0}` has no group")]
    MissingAssetGroup(Id),
    #[error("jump hop `{0}` has an invalid port")]
    InvalidJumpPort(Id),
    #[error("asset `{asset}` of kind `{kind:?}` cannot use `{config}` connection config")]
    InvalidConnection {
        asset: Id,
        kind: AssetKind,
        config: &'static str,
    },
}

pub type Result<T> = std::result::Result<T, Error>;

#[derive(Debug, Clone)]
pub struct Graph {
    groups: BTreeMap<Id, Group>,
    assets: BTreeMap<Id, Asset>,
    credentials: BTreeMap<Id, Credential>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Move {
    pub node: Id,
    pub old_parent: Option<Id>,
    pub new_parent: Id,
}

/// Input for the local transaction helper `Graph::apply_parent_edges`.
/// This is not a distributed merge primitive and performs no replica delivery,
/// causal ordering, or CRDT convergence.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParentEdgeUpdate {
    pub node: Id,
    pub parent: Id,
    pub conflict_hlc: Hlc,
}

impl Graph {
    pub fn new() -> Self {
        let mut graph = Self {
            groups: BTreeMap::new(),
            assets: BTreeMap::new(),
            credentials: BTreeMap::new(),
        };
        for area in [RecoveryArea::Unassigned, RecoveryArea::Recovered] {
            let id = area.group_id();
            graph.groups.insert(
                id.clone(),
                Group {
                    id: id.clone(),
                    name: id,
                    parent: None,
                    policy: GroupPolicy::default(),
                    deleted_at: None,
                    conflict_hlc: Hlc::ORIGIN,
                    cycle_break_hlc: None,
                },
            );
        }
        graph
    }
}

impl Default for Graph {
    fn default() -> Self {
        Self::new()
    }
}

impl Graph {
    pub fn groups(&self) -> &BTreeMap<Id, Group> {
        &self.groups
    }
    pub fn assets(&self) -> &BTreeMap<Id, Asset> {
        &self.assets
    }
    pub fn credentials(&self) -> &BTreeMap<Id, Credential> {
        &self.credentials
    }

    fn ensure_free(&self, id: &str) -> Result<()> {
        if self.groups.contains_key(id) || self.assets.contains_key(id) {
            Err(Error::DuplicateNode(id.to_owned()))
        } else {
            Ok(())
        }
    }

    fn live_group(&self, id: &str) -> Result<&Group> {
        let group = self
            .groups
            .get(id)
            .ok_or_else(|| Error::MissingNode(id.to_owned()))?;
        if group.deleted_at.is_some() {
            return Err(Error::DeletedNode(id.to_owned()));
        }
        Ok(group)
    }

    fn is_system_group(id: &str) -> bool {
        id == RecoveryArea::UNASSIGNED || id == RecoveryArea::RECOVERED
    }

    fn ensure_mutable_group(&self, id: &Id) -> Result<()> {
        if Self::is_system_group(id) {
            return Err(Error::ProtectedGroup(id.clone()));
        }
        Ok(())
    }

    pub fn add_group(&mut self, group: Group) -> Result<()> {
        self.add_groups(vec![group])
    }

    /// Validate a whole batch once, then commit atomically. Parent references may
    /// point to any group in the batch, independent of input order.
    pub fn add_groups(&mut self, groups: Vec<Group>) -> Result<()> {
        self.validate_dag()?;
        let mut candidate = self.clone();
        for group in groups {
            if Self::is_system_group(&group.id) {
                return Err(Error::ProtectedGroup(group.id));
            }
            candidate.ensure_free(&group.id)?;
            validate_tombstone_version(&group.id, group.deleted_at, group.conflict_hlc)?;
            validate_policy(&group.id, &group.policy)?;
            candidate.groups.insert(group.id.clone(), group);
        }
        candidate.validate_dag()?;
        self.groups = candidate.groups;
        Ok(())
    }

    pub fn add_asset(&mut self, asset: Asset) -> Result<()> {
        self.add_assets(vec![asset])
    }

    /// Validate a whole asset batch once and commit atomically.
    pub fn add_assets(&mut self, assets: Vec<Asset>) -> Result<()> {
        self.validate_dag()?;
        let mut candidate = self.clone();
        for asset in assets {
            candidate.ensure_free(&asset.id)?;
            if !asset.kind.accepts_connection(&asset.connection) {
                return Err(Error::InvalidConnection {
                    asset: asset.id.clone(),
                    kind: asset.kind,
                    config: asset.connection.config_name(),
                });
            }
            validate_policy(&asset.id, &asset.policy)?;
            validate_tombstone_version(&asset.id, asset.deleted_at, asset.conflict_hlc)?;
            if asset.deleted_at.is_none() && asset.group.is_none() {
                return Err(Error::MissingAssetGroup(asset.id));
            }
            candidate.assets.insert(asset.id.clone(), asset);
        }
        candidate.validate_dag()?;
        self.assets = candidate.assets;
        Ok(())
    }

    pub fn set_group_policy(&mut self, id: &Id, policy: GroupPolicy) -> Result<()> {
        self.validate_dag()?;
        self.ensure_mutable_group(id)?;
        self.live_group(id)?;
        validate_policy(id, &policy)?;
        self.groups
            .get_mut(id)
            .ok_or_else(|| Error::MissingNode(id.clone()))?
            .policy = policy;
        Ok(())
    }

    pub fn set_asset_policy(&mut self, id: &Id, policy: GroupPolicy) -> Result<()> {
        self.validate_dag()?;
        let asset = self
            .assets
            .get(id)
            .ok_or_else(|| Error::MissingNode(id.clone()))?;
        if asset.deleted_at.is_some() {
            return Err(Error::DeletedNode(id.clone()));
        }
        validate_policy(id, &policy)?;
        self.assets
            .get_mut(id)
            .ok_or_else(|| Error::MissingNode(id.clone()))?
            .policy = policy;
        Ok(())
    }

    pub fn set_asset_connection(&mut self, id: &Id, connection: ConnectionConfig) -> Result<()> {
        self.validate_dag()?;
        let asset = self
            .assets
            .get(id)
            .ok_or_else(|| Error::MissingNode(id.clone()))?;
        if asset.deleted_at.is_some() {
            return Err(Error::DeletedNode(id.clone()));
        }
        if !asset.kind.accepts_connection(&connection) {
            return Err(Error::InvalidConnection {
                asset: id.clone(),
                kind: asset.kind,
                config: connection.config_name(),
            });
        }
        self.assets
            .get_mut(id)
            .ok_or_else(|| Error::MissingNode(id.clone()))?
            .connection = connection;
        Ok(())
    }

    pub fn set_group_conflict_hlc(&mut self, id: &Id, incoming: Hlc) -> Result<()> {
        self.validate_dag()?;
        self.ensure_mutable_group(id)?;
        self.live_group(id)?;
        self.check_edge_version(id, incoming)?;
        self.groups
            .get_mut(id)
            .ok_or_else(|| Error::MissingNode(id.clone()))?
            .conflict_hlc = incoming;
        Ok(())
    }

    pub fn add_credential(&mut self, credential: Credential) -> Result<()> {
        if self.credentials.contains_key(&credential.id) {
            return Err(Error::DuplicateNode(credential.id));
        }
        self.credentials.insert(credential.id.clone(), credential);
        Ok(())
    }

    /// Assign a live node's parent using wall-clock time merged with its edge HLC.
    pub fn move_node(&mut self, node: &Id, parent: Option<Id>) -> Result<Move> {
        let clock = self.next_edge_clock(node)?;
        self.move_node_at(node, parent, clock)
    }

    pub fn move_node_at(&mut self, node: &Id, parent: Option<Id>, clock: Hlc) -> Result<Move> {
        self.validate_dag()?;
        if self.groups.contains_key(node) {
            self.ensure_mutable_group(node)?;
        }
        let old_parent = if let Some(group) = self.groups.get(node) {
            if group.deleted_at.is_some() {
                return Err(Error::DeletedNode(node.clone()));
            }
            group.parent.clone()
        } else if let Some(asset) = self.assets.get(node) {
            if asset.deleted_at.is_some() {
                return Err(Error::DeletedNode(node.clone()));
            }
            asset.group.clone()
        } else {
            return Err(Error::MissingNode(node.clone()));
        };
        let parent = parent.unwrap_or_else(|| RecoveryArea::Unassigned.group_id());
        self.live_group(&parent)?;
        self.validate_new_edge(node, &parent)?;
        self.check_edge_hlc(node, clock, Some(&parent))?;
        if let Some(group) = self.groups.get_mut(node) {
            group.parent = Some(parent.clone());
            group.conflict_hlc = clock;
        } else if let Some(asset) = self.assets.get_mut(node) {
            asset.group = Some(parent.clone());
            asset.conflict_hlc = clock;
        }
        Ok(Move {
            node: node.clone(),
            old_parent,
            new_parent: parent,
        })
    }

    fn edge_hlc(&self, node: &Id) -> Result<Hlc> {
        if let Some(group) = self.groups.get(node) {
            Ok(group.conflict_hlc)
        } else if let Some(asset) = self.assets.get(node) {
            Ok(asset.conflict_hlc)
        } else {
            Err(Error::MissingNode(node.clone()))
        }
    }

    fn next_edge_clock(&self, node: &Id) -> Result<Hlc> {
        let current = self.edge_hlc(node)?;
        advance_clock(node, Hlc::now().observe(current))
    }

    fn check_edge_version(&self, node: &Id, incoming: Hlc) -> Result<()> {
        let current = self.edge_hlc(node)?;
        if incoming < current {
            return Err(Error::StaleHlc {
                node: node.clone(),
                current,
                incoming,
            });
        }
        Ok(())
    }

    /// Edge order is max(HLC, parent_id). Equal-version writes to the same parent
    /// are idempotent; a lexicographically smaller target is a stale replay.
    fn check_edge_hlc(&self, node: &Id, incoming: Hlc, parent: Option<&Id>) -> Result<()> {
        let current = self.edge_hlc(node)?;
        let current_parent = if let Some(group) = self.groups.get(node) {
            group.parent.as_ref()
        } else {
            self.assets.get(node).and_then(|asset| asset.group.as_ref())
        };
        if incoming < current
            || (current == Hlc::MAX && parent != current_parent)
            || (incoming == current
                && current_parent.is_some_and(|current| parent.is_none_or(|new| current > new)))
        {
            return Err(Error::StaleHlc {
                node: node.clone(),
                current,
                incoming,
            });
        }
        Ok(())
    }

    /// Local transaction helper: atomically apply already-resolved parent-edge
    /// updates and repair local cycles. It is not a distributed merge primitive,
    /// does not order cross-replica delivery, and provides no CRDT convergence.
    /// Returns the repair moves; stale or invalid input leaves the graph unchanged.
    pub fn apply_parent_edges(&mut self, updates: &[ParentEdgeUpdate]) -> Result<Vec<Move>> {
        let mut candidate = self.clone();
        let mut seen = BTreeSet::new();
        for update in updates {
            if !seen.insert(update.node.clone()) {
                return Err(Error::DuplicateEdgeUpdate(update.node.clone()));
            }
            if candidate.groups.contains_key(&update.node) {
                candidate.ensure_mutable_group(&update.node)?;
                candidate.live_group(&update.node)?;
            } else if let Some(asset) = candidate.assets.get(&update.node) {
                if asset.deleted_at.is_some() {
                    return Err(Error::DeletedNode(update.node.clone()));
                }
            } else {
                return Err(Error::MissingNode(update.node.clone()));
            }
            candidate.check_edge_hlc(&update.node, update.conflict_hlc, Some(&update.parent))?;
            candidate.live_group(&update.parent)?;
            if let Some(group) = candidate.groups.get_mut(&update.node) {
                group.parent = Some(update.parent.clone());
                group.conflict_hlc = update.conflict_hlc;
            } else if let Some(asset) = candidate.assets.get_mut(&update.node) {
                asset.group = Some(update.parent.clone());
                asset.conflict_hlc = update.conflict_hlc;
            }
        }
        let repairs = candidate.repair_all_cycles_in_place()?;
        self.groups = candidate.groups;
        self.assets = candidate.assets;
        Ok(repairs)
    }

    /// Atomically repair every cycle currently present in the graph.
    pub fn repair_cycles(&mut self) -> Result<Vec<Move>> {
        let mut candidate = self.clone();
        let repairs = candidate.repair_all_cycles_in_place()?;
        self.groups = candidate.groups;
        Ok(repairs)
    }

    fn repair_all_cycles_in_place(&mut self) -> Result<Vec<Move>> {
        let mut repairs = Vec::new();
        loop {
            match self.validate_dag() {
                Ok(()) => return Ok(repairs),
                Err(Error::GraphCycle(start)) => {
                    let cycle = self.find_cycle(&start)?;
                    repairs.push(self.break_one_cycle(&cycle, None)?);
                }
                Err(error) => return Err(error),
            }
        }
    }

    fn find_cycle(&self, start: &Id) -> Result<Vec<Id>> {
        let mut path = Vec::new();
        let mut positions = BTreeMap::new();
        let mut current = Some(start.clone());
        while let Some(id) = current {
            if let Some(index) = positions.get(&id) {
                return Ok(path[*index..].to_vec());
            }
            positions.insert(id.clone(), path.len());
            path.push(id.clone());
            let group = self.groups.get(&id).ok_or(Error::MissingNode(id))?;
            current = group.parent.clone();
        }
        Err(Error::InvalidCycle)
    }

    fn break_one_cycle(&mut self, cycle: &[Id], requested_clock: Option<Hlc>) -> Result<Move> {
        if cycle.is_empty() {
            return Err(Error::InvalidCycle);
        }
        let mut winner = None;
        for (index, id) in cycle.iter().enumerate() {
            self.ensure_mutable_group(id)?;
            let group = self.live_group(id)?;
            if group.parent.as_ref() != Some(&cycle[(index + 1) % cycle.len()]) {
                return Err(Error::InvalidCycle);
            }
            if winner.as_ref().is_none_or(|best: &Id| {
                (group.conflict_hlc, id) > (self.groups[best].conflict_hlc, best)
            }) {
                winner = Some(id.clone());
            }
        }
        let winner = winner.ok_or(Error::InvalidCycle)?;
        let group = self
            .groups
            .get_mut(&winner)
            .ok_or_else(|| Error::MissingNode(winner.clone()))?;
        let old_parent = group.parent.clone();
        let clock = advance_clock(
            &winner,
            requested_clock
                .unwrap_or_else(Hlc::now)
                .observe(group.conflict_hlc),
        )?;
        group.parent = Some(RecoveryArea::Unassigned.group_id());
        group.conflict_hlc = clock;
        group.cycle_break_hlc = Some(clock);
        Ok(Move {
            node: winner,
            old_parent,
            new_parent: RecoveryArea::Unassigned.group_id(),
        })
    }

    fn validate_new_edge(&self, node: &Id, parent: &Id) -> Result<()> {
        let mut current = Some(parent.clone());
        while let Some(id) = current {
            if id == *node {
                return Err(Error::Cycle {
                    node: node.clone(),
                    ancestor: id,
                });
            }
            let group = self.live_group(&id)?;
            current = group.parent.clone();
        }
        Ok(())
    }

    /// Check every parent edge in O(V + E), visiting shared ancestors only once.
    pub fn validate_dag(&self) -> Result<()> {
        for area in [RecoveryArea::UNASSIGNED, RecoveryArea::RECOVERED] {
            let group = self
                .groups
                .get(area)
                .ok_or_else(|| Error::MissingRecoveryArea(area.to_owned()))?;
            if group.deleted_at.is_some() {
                return Err(Error::InvalidSystemRoot {
                    group: group.id.clone(),
                    reason: "deleted",
                });
            }
            if group.parent.is_some() {
                return Err(Error::InvalidSystemRoot {
                    group: group.id.clone(),
                    reason: "has a parent",
                });
            }
        }
        let mut colors: BTreeMap<Id, u8> = BTreeMap::new();
        for id in self.groups.keys() {
            if colors.get(id) == Some(&2) {
                continue;
            }
            let mut stack = vec![(id.clone(), false)];
            while let Some((node, expanded)) = stack.pop() {
                if expanded {
                    colors.insert(node, 2);
                    continue;
                }
                match colors.get(&node) {
                    Some(&1) => return Err(Error::GraphCycle(node)),
                    Some(&2) => continue,
                    _ => {}
                }
                colors.insert(node.clone(), 1);
                stack.push((node.clone(), true));
                if let Some(parent) = &self.groups[&node].parent {
                    let group = self
                        .groups
                        .get(parent)
                        .ok_or_else(|| Error::InvalidParent(parent.clone()))?;
                    if group.deleted_at.is_some() {
                        return Err(Error::DeletedParent(parent.clone()));
                    }
                    if colors.get(parent) == Some(&1) {
                        return Err(Error::GraphCycle(parent.clone()));
                    }
                    if colors.get(parent) != Some(&2) {
                        stack.push((parent.clone(), false));
                    }
                }
            }
        }
        for asset in self.assets.values() {
            if let Some(parent) = &asset.group {
                let group = self
                    .groups
                    .get(parent)
                    .ok_or_else(|| Error::InvalidParent(parent.clone()))?;
                if group.deleted_at.is_some() {
                    return Err(Error::DeletedParent(parent.clone()));
                }
            }
        }
        Ok(())
    }

    /// Ordered chain from immediate parent to root.
    pub fn ancestors(&self, node: &Id) -> Result<Vec<Id>> {
        self.walk_ancestors(node, |_| Ok(()))
    }

    fn walk_ancestors(
        &self,
        node: &Id,
        mut visit: impl FnMut(&Id) -> Result<()>,
    ) -> Result<Vec<Id>> {
        let first = self
            .groups
            .get(node)
            .map(|g| g.parent.clone())
            .or_else(|| self.assets.get(node).map(|a| a.group.clone()))
            .ok_or_else(|| Error::MissingNode(node.clone()))?;
        let mut result = Vec::new();
        let mut seen = BTreeSet::from([node.clone()]);
        let mut next = first;
        while let Some(id) = next {
            if !seen.insert(id.clone()) {
                return Err(Error::GraphCycle(if self.groups.contains_key(&id) {
                    id
                } else {
                    node.clone()
                }));
            }
            let group = self
                .groups
                .get(&id)
                .ok_or_else(|| Error::InvalidParent(id.clone()))?;
            if group.deleted_at.is_some() {
                return Err(Error::DeletedParent(id));
            }
            visit(&id)?;
            result.push(id);
            next = group.parent.clone();
        }
        Ok(result)
    }

    /// Deterministically break a verified group cycle. The outgoing parent edge with
    /// the highest `(conflict_hlc, source_node_id)` wins, independent of traversal order.
    pub fn break_cycle(&mut self, cycle: &[Id], clock: Hlc) -> Result<Option<Move>> {
        let mut candidate = self.clone();
        let winner = candidate.cycle_winner(cycle)?;
        candidate.check_edge_version(&winner, clock)?;
        let moved = candidate.break_one_cycle(cycle, Some(clock))?;
        // Unified multi-cycle semantics: a valid requested cycle is repaired first,
        // then every remaining cycle is repaired in the same atomic candidate.
        candidate.repair_all_cycles_in_place()?;
        self.groups = candidate.groups;
        Ok(Some(moved))
    }

    fn cycle_winner(&self, cycle: &[Id]) -> Result<Id> {
        if cycle.is_empty() {
            return Err(Error::InvalidCycle);
        }
        for (index, id) in cycle.iter().enumerate() {
            self.ensure_mutable_group(id)?;
            let group = self.live_group(id)?;
            if group.parent.as_ref() != Some(&cycle[(index + 1) % cycle.len()]) {
                return Err(Error::InvalidCycle);
            }
        }
        cycle
            .iter()
            .max_by(|a, b| {
                (self.groups[*a].conflict_hlc, *a).cmp(&(self.groups[*b].conflict_hlc, *b))
            })
            .cloned()
            .ok_or(Error::InvalidCycle)
    }

    /// Tombstone a group and move all direct non-system children, including
    /// tombstones, into the recovered area so no node retains a deleted parent.
    pub fn delete_group(&mut self, id: &Id) -> Result<()> {
        let clock = self.next_edge_clock(id)?;
        self.delete_group_at(id, clock)
    }

    pub fn delete_group_at(&mut self, id: &Id, clock: Hlc) -> Result<()> {
        self.validate_dag()?;
        self.ensure_mutable_group(id)?;
        self.check_edge_version(id, clock)?;
        let mut candidate = self.clone();
        let group = candidate
            .groups
            .get_mut(id)
            .ok_or_else(|| Error::MissingNode(id.clone()))?;
        if group.deleted_at.is_some() {
            return Err(Error::DeletedNode(id.clone()));
        }
        let child_groups: Vec<Id> = candidate
            .groups
            .values()
            .filter(|g| g.parent.as_ref() == Some(id) && !Self::is_system_group(&g.id))
            .map(|g| g.id.clone())
            .collect();
        let child_assets: Vec<Id> = candidate
            .assets
            .values()
            .filter(|a| a.group.as_ref() == Some(id))
            .map(|a| a.id.clone())
            .collect();
        let max_child_edge = child_groups
            .iter()
            .chain(child_assets.iter())
            .map(|child| candidate.edge_hlc(child))
            .collect::<Result<Vec<_>>>()?
            .into_iter()
            .fold(clock, |current, remote| current.observe(remote));
        // Recovery migration is a new local version, not an ordinary equal-HLC
        // parent rewrite, so the parent_id tie-break does not apply.
        let migration_clock = advance_clock(id, max_child_edge)?;
        for child_id in child_groups {
            let child = candidate
                .groups
                .get_mut(&child_id)
                .ok_or_else(|| Error::MissingNode(child_id.clone()))?;
            child.parent = Some(RecoveryArea::RECOVERED.to_owned());
            child.conflict_hlc = migration_clock;
        }
        for child_id in child_assets {
            let child = candidate
                .assets
                .get_mut(&child_id)
                .ok_or_else(|| Error::MissingNode(child_id.clone()))?;
            child.group = Some(RecoveryArea::RECOVERED.to_owned());
            child.conflict_hlc = migration_clock;
        }
        let group = candidate
            .groups
            .get_mut(id)
            .ok_or_else(|| Error::MissingNode(id.clone()))?;
        group.deleted_at = Some(clock);
        group.conflict_hlc = clock;
        group.parent = None;
        candidate.validate_dag()?;
        self.groups = candidate.groups;
        self.assets = candidate.assets;
        Ok(())
    }

    pub fn delete_asset(&mut self, id: &Id) -> Result<()> {
        let clock = self.next_edge_clock(id)?;
        self.delete_asset_at(id, clock)
    }

    pub fn delete_asset_at(&mut self, id: &Id, clock: Hlc) -> Result<()> {
        self.validate_dag()?;
        let asset = self
            .assets
            .get(id)
            .ok_or_else(|| Error::MissingNode(id.clone()))?;
        if asset.deleted_at.is_some() {
            return Err(Error::DeletedNode(id.clone()));
        }
        if clock < asset.conflict_hlc {
            return Err(Error::StaleHlc {
                node: id.clone(),
                current: asset.conflict_hlc,
                incoming: clock,
            });
        }
        let asset = self
            .assets
            .get_mut(id)
            .ok_or_else(|| Error::MissingNode(id.clone()))?;
        asset.deleted_at = Some(clock);
        asset.conflict_hlc = clock;
        asset.group = None;
        Ok(())
    }

    pub fn delete_credential(&mut self, id: &Id, clock: Hlc) -> Result<()> {
        if self
            .credentials
            .get(id)
            .ok_or_else(|| Error::MissingCredential(id.clone()))?
            .deleted_at
            .is_some()
        {
            return Err(Error::DeletedNode(id.clone()));
        }
        self.ensure_credential_unreferenced(id)?;
        let deleted = self
            .credentials
            .get_mut(id)
            .ok_or_else(|| Error::MissingCredential(id.clone()))?;
        deleted.deleted_at = Some(clock);
        Ok(())
    }

    pub fn restore_group(&mut self, id: &Id, parent: Id) -> Result<()> {
        let clock = self.next_edge_clock(id)?;
        self.restore_group_at(id, parent, clock)
    }

    pub fn restore_group_at(&mut self, id: &Id, parent: Id, clock: Hlc) -> Result<()> {
        self.validate_dag()?;
        self.ensure_mutable_group(id)?;
        let group = self
            .groups
            .get(id)
            .ok_or_else(|| Error::MissingNode(id.clone()))?;
        if group.deleted_at.is_none() {
            return Err(Error::InvalidParent(id.clone()));
        }
        self.check_edge_version(id, clock)?;
        let clock = if clock == self.edge_hlc(id)? {
            advance_clock(id, clock)?
        } else {
            clock
        };
        self.live_group(&parent)?;
        self.validate_new_edge(id, &parent)?;
        let group = self
            .groups
            .get_mut(id)
            .ok_or_else(|| Error::MissingNode(id.clone()))?;
        group.deleted_at = None;
        group.parent = Some(parent);
        group.conflict_hlc = clock;
        group.cycle_break_hlc = None;
        Ok(())
    }

    pub fn restore_asset(&mut self, id: &Id, group: Id) -> Result<()> {
        let clock = self.next_edge_clock(id)?;
        self.restore_asset_at(id, group, clock)
    }

    pub fn restore_asset_at(&mut self, id: &Id, group: Id, clock: Hlc) -> Result<()> {
        self.validate_dag()?;
        let asset = self
            .assets
            .get(id)
            .ok_or_else(|| Error::MissingNode(id.clone()))?;
        if asset.deleted_at.is_none() {
            return Err(Error::InvalidParent(id.clone()));
        }
        self.check_edge_version(id, clock)?;
        let clock = if clock == self.edge_hlc(id)? {
            advance_clock(id, clock)?
        } else {
            clock
        };
        self.live_group(&group)?;
        let asset = self
            .assets
            .get_mut(id)
            .ok_or_else(|| Error::MissingNode(id.clone()))?;
        asset.deleted_at = None;
        asset.group = Some(group);
        asset.conflict_hlc = clock;
        asset.cycle_break_hlc = None;
        Ok(())
    }

    pub fn restore_credential(&mut self, id: &Id) -> Result<()> {
        let credential = self
            .credentials
            .get_mut(id)
            .ok_or_else(|| Error::MissingCredential(id.clone()))?;
        if credential.deleted_at.is_none() {
            return Err(Error::InvalidParent(id.clone()));
        }
        credential.deleted_at = None;
        Ok(())
    }

    /// Scan every group and asset declaration, including tombstones. This protects
    /// shadowed policies and cannot be blocked by unrelated bad refs.
    fn ensure_credential_unreferenced(&self, id: &Id) -> Result<()> {
        for group in self.groups.values() {
            if policy_references(&group.policy, id) {
                return Err(Error::CredentialInUse {
                    credential: id.clone(),
                    asset: group.id.clone(),
                });
            }
        }
        for asset in self.assets.values() {
            if policy_references(&asset.policy, id) {
                return Err(Error::CredentialInUse {
                    credential: id.clone(),
                    asset: asset.id.clone(),
                });
            }
        }
        Ok(())
    }

    /// Physically purge only an unreferenced tombstone.
    pub fn purge_credential(&mut self, id: &Id) -> Result<()> {
        let credential = self
            .credentials
            .get(id)
            .ok_or_else(|| Error::MissingCredential(id.clone()))?;
        if credential.deleted_at.is_none() {
            return Err(Error::InvalidParent(id.clone()));
        }
        self.ensure_credential_unreferenced(id)?;
        self.credentials.remove(id);
        Ok(())
    }
}

fn advance_clock(node: &Id, observed: Hlc) -> Result<Hlc> {
    observed.checked_tick().ok_or(Error::HlcExhausted {
        node: node.clone(),
        current: observed,
    })
}

fn validate_tombstone_version(node: &Id, deleted_at: Option<Hlc>, conflict_hlc: Hlc) -> Result<()> {
    if let Some(deleted) = deleted_at
        && conflict_hlc < deleted
    {
        return Err(Error::InvalidTombstoneVersion {
            node: node.clone(),
            deleted_at: deleted,
            conflict_hlc,
        });
    }
    Ok(())
}

fn validate_policy(node: &Id, policy: &GroupPolicy) -> Result<()> {
    if matches!(&policy.credential_ref, InheritPolicy::Override(id) if id.trim().is_empty()) {
        return Err(Error::InvalidPolicy {
            node: node.clone(),
            reason: "empty credential_ref",
        });
    }
    if let InheritPolicy::Override(hops) = &policy.jump_chain {
        for hop in hops {
            if hop.id.trim().is_empty()
                || hop.host.trim().is_empty()
                || hop.port == 0
                || hop.credential_ref.trim().is_empty()
            {
                return Err(Error::InvalidPolicy {
                    node: node.clone(),
                    reason: "invalid jump hop",
                });
            }
        }
    }
    if let InheritPolicy::Override(proxy) = &policy.proxy
        && !proxy.is_valid()
    {
        return Err(Error::InvalidPolicy {
            node: node.clone(),
            reason: "invalid proxy",
        });
    }
    Ok(())
}

fn policy_references(policy: &GroupPolicy, credential: &Id) -> bool {
    matches!(&policy.credential_ref, InheritPolicy::Override(id) if id == credential)
        || matches!(&policy.jump_chain, InheritPolicy::Override(hops)
            if hops.iter().any(|hop| &hop.credential_ref == credential))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn node(id: &str, parent: Option<&str>) -> Group {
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

    fn cyclic_graph(reverse: bool) -> Graph {
        let mut graph = Graph::new();
        if reverse {
            graph.groups.insert("a".into(), node("a", Some("b")));
            graph.groups.insert("b".into(), node("b", Some("a")));
        } else {
            graph.groups.insert("b".into(), node("b", Some("a")));
            graph.groups.insert("a".into(), node("a", Some("b")));
        }
        graph
    }

    #[test]
    fn full_graph_dag_check_finds_corrupted_ancestor_cycle() {
        let graph = cyclic_graph(false);
        assert!(matches!(graph.validate_dag(), Err(Error::GraphCycle(_))));
    }

    #[test]
    fn break_cycle_is_deterministic_across_insertion_order() {
        let clock = Hlc {
            physical_ms: 1234,
            logical: 7,
        };
        let mut first = cyclic_graph(false);
        let mut second = cyclic_graph(true);
        assert!(matches!(first.validate_dag(), Err(Error::GraphCycle(_))));
        let m1 = first
            .break_cycle(&["a".into(), "b".into()], clock)
            .unwrap()
            .unwrap();
        let m2 = second
            .break_cycle(&["b".into(), "a".into()], clock)
            .unwrap()
            .unwrap();
        assert_eq!(m1, m2);
        assert_eq!(m1.node, "b");
        assert_eq!(m1.new_parent, RecoveryArea::UNASSIGNED);
        assert_eq!(first.groups()[&m1.node].cycle_break_hlc, Some(clock.tick()));
        assert_eq!(first.groups()[&m1.node].conflict_hlc, clock.tick());
        assert_eq!(
            first.groups()[&m1.node].parent.as_deref(),
            Some(RecoveryArea::UNASSIGNED)
        );
        first.validate_dag().unwrap();
        second.validate_dag().unwrap();
    }

    #[test]
    fn break_cycle_uses_conflict_hlc_before_node_id() {
        let mut graph = cyclic_graph(false);
        graph.groups.get_mut("a").unwrap().conflict_hlc = Hlc {
            physical_ms: 100,
            logical: 2,
        };
        graph.groups.get_mut("b").unwrap().conflict_hlc = Hlc {
            physical_ms: 100,
            logical: 1,
        };
        let moved = graph
            .break_cycle(
                &["a".into(), "b".into()],
                Hlc {
                    physical_ms: 101,
                    logical: 0,
                },
            )
            .unwrap()
            .unwrap();
        assert_eq!(moved.node, "a");
        graph.validate_dag().unwrap();

        let mut graph = cyclic_graph(false);
        graph.groups.get_mut("a").unwrap().conflict_hlc = Hlc {
            physical_ms: 100,
            logical: 1,
        };
        graph.groups.get_mut("b").unwrap().conflict_hlc = Hlc {
            physical_ms: 100,
            logical: 1,
        };
        let moved = graph
            .break_cycle(
                &["a".into(), "b".into()],
                Hlc {
                    physical_ms: 101,
                    logical: 0,
                },
            )
            .unwrap()
            .unwrap();
        assert_eq!(moved.node, "b");
    }

    #[test]
    fn break_cycle_validation_failure_leaves_graph_unchanged() {
        let mut graph = cyclic_graph(false);
        graph.groups.insert("outside".into(), node("outside", None));
        graph
            .groups
            .get_mut(RecoveryArea::RECOVERED)
            .unwrap()
            .parent = Some("outside".into());
        let before = graph.groups.clone();
        assert!(matches!(
            graph.break_cycle(&["a".into(), "b".into()], Hlc::ORIGIN),
            Err(Error::InvalidSystemRoot { .. })
        ));
        assert_eq!(graph.groups, before);
    }

    #[test]
    fn break_cycle_rejects_tombstone_and_system_nodes_without_mutation() {
        let mut graph = cyclic_graph(false);
        graph.groups.get_mut("a").unwrap().deleted_at = Some(Hlc {
            physical_ms: 1,
            logical: 0,
        });
        let before = graph.groups.clone();
        assert!(matches!(
            graph.break_cycle(&["a".into(), "b".into()], Hlc::ORIGIN),
            Err(Error::DeletedNode(_))
        ));
        assert_eq!(graph.groups, before);

        let mut graph = cyclic_graph(false);
        graph.groups.get_mut("a").unwrap().id = RecoveryArea::UNASSIGNED.into();
        let system_node = graph.groups.remove("a").unwrap();
        graph
            .groups
            .insert(RecoveryArea::UNASSIGNED.into(), system_node);
        let before = graph.groups.clone();
        assert!(matches!(
            graph.break_cycle(&[RecoveryArea::UNASSIGNED.into(), "b".into()], Hlc::ORIGIN),
            Err(Error::ProtectedGroup(_))
        ));
        assert_eq!(graph.groups, before);
    }

    #[test]
    fn deleting_parent_cannot_make_system_group_its_own_parent() {
        let mut graph = Graph::new();
        graph.add_group(node("parent", None)).unwrap();
        graph
            .groups
            .get_mut(RecoveryArea::RECOVERED)
            .unwrap()
            .parent = Some("parent".into());
        // Simulate conflicting storage state where the protected group points at parent.
        assert!(matches!(
            graph.delete_group_at(&"parent".into(), Hlc::ORIGIN),
            Err(Error::InvalidSystemRoot { .. })
        ));
        assert_eq!(
            graph.groups()[RecoveryArea::RECOVERED].parent.as_deref(),
            Some("parent")
        );
    }

    #[test]
    fn repair_cycles_handles_multiple_cycles_in_one_atomic_commit() {
        let mut graph = Graph::new();
        for (id, parent) in [("a", "b"), ("b", "a"), ("c", "d"), ("d", "c")] {
            graph.groups.insert(id.into(), node(id, Some(parent)));
        }
        let repairs = graph.repair_cycles().unwrap();
        assert_eq!(repairs.len(), 2);
        graph.validate_dag().unwrap();
    }

    #[test]
    fn break_cycle_also_repairs_remaining_cycles_atomically() {
        let mut graph = Graph::new();
        for (id, parent) in [("a", "b"), ("b", "a"), ("c", "d"), ("d", "c")] {
            graph.groups.insert(id.into(), node(id, Some(parent)));
        }
        let moved = graph
            .break_cycle(&["a".into(), "b".into()], Hlc::ORIGIN)
            .unwrap()
            .unwrap();
        assert_eq!(moved.node, "b");
        graph.validate_dag().unwrap();
        assert_eq!(
            graph.groups()["d"].parent.as_deref(),
            Some(RecoveryArea::UNASSIGNED)
        );
    }

    #[test]
    fn equal_hlc_cycle_migration_to_unassigned_bypasses_parent_tie_break() {
        let mut graph = Graph::new();
        graph.add_group(node("z", None)).unwrap();
        graph.groups.insert("a".into(), node("a", Some("z")));
        graph.groups.get_mut("z").unwrap().parent = Some("a".into());
        for id in ["a", "z"] {
            graph.groups.get_mut(id).unwrap().conflict_hlc = Hlc {
                physical_ms: 5,
                logical: 0,
            };
        }
        let moved = graph
            .break_cycle(
                &["a".into(), "z".into()],
                Hlc {
                    physical_ms: 5,
                    logical: 0,
                },
            )
            .unwrap()
            .unwrap();
        assert_eq!(moved.node, "z");
        assert_eq!(
            graph.groups()["z"].conflict_hlc,
            Hlc {
                physical_ms: 5,
                logical: 1
            }
        );
        graph.validate_dag().unwrap();
    }

    #[test]
    fn break_cycle_rejects_stale_clock_without_mutation() {
        let mut graph = cyclic_graph(false);
        graph.groups.get_mut("b").unwrap().conflict_hlc = Hlc {
            physical_ms: 20,
            logical: 0,
        };
        let before = graph.groups.clone();
        assert!(matches!(
            graph.break_cycle(
                &["a".into(), "b".into()],
                Hlc {
                    physical_ms: 10,
                    logical: 0
                }
            ),
            Err(Error::StaleHlc { .. })
        ));
        assert_eq!(graph.groups, before);
    }

    #[test]
    fn system_root_corruption_has_a_specific_error() {
        let mut graph = Graph::new();
        graph
            .groups
            .get_mut(RecoveryArea::RECOVERED)
            .unwrap()
            .parent = Some("x".into());
        assert!(matches!(
            graph.validate_dag(),
            Err(Error::InvalidSystemRoot { .. })
        ));
    }

    #[test]
    fn break_cycle_rejects_non_cycle_input() {
        let mut graph = Graph::new();
        graph.add_group(node("a", None)).unwrap();
        graph.add_group(node("b", Some("a"))).unwrap();
        assert!(matches!(
            graph.break_cycle(&["a".into(), "b".into()], Hlc::ORIGIN),
            Err(Error::InvalidCycle)
        ));
    }
}
