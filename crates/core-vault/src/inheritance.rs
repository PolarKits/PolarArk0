use crate::{
    graph::{Error, Graph, Result},
    model::*,
};

#[derive(Debug, Clone, PartialEq, Eq, ts_rs::TS)]
pub struct ResolvedField<T> {
    pub value: Option<T>,
    pub source: Option<Id>,
    /// A node explicitly disabled this field; no ancestor may supply it.
    pub disabled: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, ts_rs::TS)]
pub struct EffectivePolicy {
    pub jump_chain: ResolvedField<Vec<JumpHop>>,
    pub credential_ref: ResolvedField<Id>,
    pub proxy: ResolvedField<ProxyConfig>,
    pub monitor_policy: ResolvedField<MonitorPolicy>,
    pub safety_tier: ResolvedField<SafetyTier>,
}

impl Graph {
    /// Resolve from the asset upward. The first Inherit/Override/Disabled decision wins.
    /// An unset root is simply unset; explicit Disabled is distinguishable from unset.
    pub fn resolve(&self, asset_id: &Id) -> Result<EffectivePolicy> {
        let asset = self
            .assets()
            .get(asset_id)
            .ok_or_else(|| Error::MissingNode(asset_id.clone()))?;
        if asset.deleted_at.is_some() {
            return Err(Error::DeletedNode(asset_id.clone()));
        }
        let chain = self.ancestors(asset_id)?;
        let credential_ref = resolve_field(
            self,
            &chain,
            &asset.policy,
            |p| &p.credential_ref,
            |v| v.clone(),
            asset_id,
        )?;
        let jump_chain = resolve_field(
            self,
            &chain,
            &asset.policy,
            |p| &p.jump_chain,
            |v| v.clone(),
            asset_id,
        )?;
        let proxy = resolve_field(
            self,
            &chain,
            &asset.policy,
            |p| &p.proxy,
            |v| v.clone(),
            asset_id,
        )?;
        let monitor_policy = resolve_field(
            self,
            &chain,
            &asset.policy,
            |p| &p.monitor_policy,
            |v| *v,
            asset_id,
        )?;
        let safety_tier = resolve_safety_tier(self, &chain, &asset.policy, asset_id)?;
        if let Some(id) = &credential_ref.value {
            self.live_credential(id)?;
        }
        if let Some(hops) = &jump_chain.value {
            for hop in hops {
                if hop.port == 0 {
                    return Err(Error::InvalidJumpPort(hop.id.clone()));
                }
                self.live_credential(&hop.credential_ref)?;
            }
        }
        Ok(EffectivePolicy {
            jump_chain,
            credential_ref,
            proxy,
            monitor_policy,
            safety_tier,
        })
    }

    fn live_credential(&self, id: &Id) -> Result<&Credential> {
        let credential = self
            .credentials()
            .get(id)
            .ok_or_else(|| Error::MissingCredential(id.clone()))?;
        if credential.deleted_at.is_some() {
            return Err(Error::UnresolvedCredential(id.clone()));
        }
        Ok(credential)
    }
}

fn resolve_safety_tier(
    graph: &Graph,
    chain: &[Id],
    local: &GroupPolicy,
    asset_id: &Id,
) -> Result<ResolvedField<SafetyTier>> {
    match &local.safety_tier {
        InheritPolicy::Disabled => {
            ensure_no_production_ancestor(graph, chain, asset_id)?;
            return Ok(disabled(asset_id.clone()));
        }
        InheritPolicy::Override(value) => {
            if *value == SafetyTier::Standard {
                ensure_no_production_ancestor(graph, chain, asset_id)?;
            }
            return Ok(ResolvedField {
                value: Some(*value),
                source: Some(asset_id.clone()),
                disabled: false,
            });
        }
        InheritPolicy::Inherit => {}
    }
    for (index, group) in chain.iter().enumerate() {
        let policy = &graph
            .groups()
            .get(group)
            .ok_or_else(|| Error::MissingNode(group.clone()))?
            .policy;
        match &policy.safety_tier {
            InheritPolicy::Disabled => {
                ensure_no_production_ancestor(graph, &chain[index + 1..], asset_id)?;
                return Ok(disabled(group.clone()));
            }
            InheritPolicy::Override(value) => {
                if *value == SafetyTier::Standard {
                    ensure_no_production_ancestor(graph, &chain[index + 1..], asset_id)?;
                }
                return Ok(ResolvedField {
                    value: Some(*value),
                    source: Some(group.clone()),
                    disabled: false,
                });
            }
            InheritPolicy::Inherit => {}
        }
    }
    Ok(ResolvedField {
        value: None,
        source: None,
        disabled: false,
    })
}

fn ensure_no_production_ancestor(graph: &Graph, chain: &[Id], asset_id: &Id) -> Result<()> {
    for group in chain {
        let policy = &graph
            .groups()
            .get(group)
            .ok_or_else(|| Error::MissingNode(group.clone()))?
            .policy;
        if matches!(
            policy.safety_tier,
            InheritPolicy::Override(SafetyTier::Production)
        ) {
            return Err(Error::SafetyTierDowngrade {
                asset: asset_id.clone(),
                origin: group.clone(),
            });
        }
        if matches!(policy.safety_tier, InheritPolicy::Disabled) {
            // A nearer ancestor already disabled this non-override field; fail closed
            // by retaining any older Production protection rather than silently dropping it.
            continue;
        }
    }
    Ok(())
}

fn resolve_field<T: Clone, F, G>(
    graph: &Graph,
    chain: &[Id],
    local: &GroupPolicy,
    get: F,
    clone_value: G,
    asset_id: &Id,
) -> Result<ResolvedField<T>>
where
    F: Fn(&GroupPolicy) -> &InheritPolicy<T>,
    G: Fn(&T) -> T,
{
    match get(local) {
        InheritPolicy::Disabled => return Ok(disabled(asset_id.clone())),
        InheritPolicy::Override(value) => {
            return Ok(ResolvedField {
                value: Some(clone_value(value)),
                source: Some(asset_id.clone()),
                disabled: false,
            });
        }
        InheritPolicy::Inherit => {}
    }
    for group in chain {
        let policy = &graph
            .groups()
            .get(group)
            .ok_or_else(|| Error::MissingNode(group.clone()))?
            .policy;
        match get(policy) {
            InheritPolicy::Disabled => return Ok(disabled(group.clone())),
            InheritPolicy::Override(value) => {
                return Ok(ResolvedField {
                    value: Some(clone_value(value)),
                    source: Some(group.clone()),
                    disabled: false,
                });
            }
            InheritPolicy::Inherit => {}
        }
    }
    Ok(ResolvedField {
        value: None,
        source: None,
        disabled: false,
    })
}

fn disabled<T>(source: Id) -> ResolvedField<T> {
    ResolvedField {
        value: None,
        source: Some(source),
        disabled: true,
    }
}
