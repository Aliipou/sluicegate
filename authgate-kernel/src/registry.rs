#![allow(clippy::useless_conversion)]
use std::collections::HashMap;
use std::sync::Mutex;

use pyo3::prelude::*;

use crate::entities::{AgentType, Entity, Resource, RightsClaim};

// ─── Internal pure-Rust storage (no PyObject, safe across threads) ────────────

#[derive(Clone, PartialEq, Eq, Hash, Debug)]
pub struct EntityKey {
    pub name: String,
    pub is_machine: bool,
}

#[derive(Clone, PartialEq, Eq, Hash, Debug)]
pub struct ResourceKey {
    pub name: String,
    pub rtype: String,
    pub scope: String,
    pub is_public: bool,
}

#[derive(Clone, Debug)]
pub struct ClaimEntry {
    pub holder: EntityKey,
    pub resource: ResourceKey,
    pub can_read: bool,
    pub can_write: bool,
    pub can_delegate: bool,
    pub confidence: f64,
    pub expires_at: Option<f64>,
    /// Registry-assigned identity of this claim (unique within one registry).
    pub id: u64,
    /// The delegator's claim this one was derived from (`None` for a direct grant).
    /// `revoke_cascading` follows these edges (D-24).
    pub parent: Option<u64>,
}

impl ClaimEntry {
    fn is_expired(&self) -> bool {
        use std::time::{SystemTime, UNIX_EPOCH};
        self.expires_at
            .map(|t| {
                SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .unwrap_or_default()
                    .as_secs_f64()
                    > t
            })
            .unwrap_or(false)
    }

    pub fn is_valid(&self) -> bool {
        !self.is_expired() && self.confidence > 0.0
    }

    pub fn covers(&self, op: crate::capability::Operation) -> bool {
        if !self.is_valid() {
            return false;
        }
        match op {
            crate::capability::Operation::Read => self.can_read,
            crate::capability::Operation::Write => self.can_write,
            crate::capability::Operation::Delegate => self.can_delegate,
        }
    }
}

#[derive(Clone, Debug)]
pub struct ConflictEntry {
    pub resource: ResourceKey,
    pub claimant_a: EntityKey,
    pub claimant_b: EntityKey,
    pub description: String,
}

// ─── Python-facing ConflictRecord ─────────────────────────────────────────────

#[pyclass]
#[derive(Clone, Debug)]
pub struct ConflictRecord {
    inner: ConflictEntry,
}

#[pymethods]
impl ConflictRecord {
    #[getter]
    fn resource(&self) -> Resource {
        Resource::new(
            self.inner.resource.name.clone(),
            crate::entities::ResourceType::from_static(leak_str(&self.inner.resource.rtype)),
            Some(self.inner.resource.scope.clone()),
            self.inner.resource.is_public,
            None,
        )
    }

    #[getter]
    fn claimant_a(&self, py: Python<'_>) -> Entity {
        entity_from_key(py, &self.inner.claimant_a)
    }

    #[getter]
    fn claimant_b(&self, py: Python<'_>) -> Entity {
        entity_from_key(py, &self.inner.claimant_b)
    }

    #[getter]
    fn description(&self) -> &str {
        &self.inner.description
    }
}

fn entity_from_key(py: Python<'_>, key: &EntityKey) -> Entity {
    let kind = if key.is_machine {
        AgentType::Machine
    } else {
        AgentType::Human
    };
    Entity::new(py, key.name.clone(), kind, None)
}

fn fire_conflict_hook(
    py: Python<'_>,
    conflict: Option<ConflictEntry>,
    hook: Option<PyObject>,
) -> PyResult<()> {
    if let (Some(conflict_entry), Some(hook)) = (conflict, hook) {
        let obj = Py::new(py, ConflictRecord { inner: conflict_entry })?;
        hook.call1(py, (obj,))?;
    }
    Ok(())
}

/// Leak a String to get &'static str — only used for the small set of
/// known ResourceType values that are already compile-time constants.
fn leak_str(s: &str) -> &'static str {
    match s {
        "file" => "file",
        "api_endpoint" => "api_endpoint",
        "database_table" => "database_table",
        "network_endpoint" => "network_endpoint",
        "compute_slot" => "compute_slot",
        "message_channel" => "message_channel",
        "credential" => "credential",
        "model_weights" => "model_weights",
        "dataset" => "dataset",
        "memory_region" => "memory_region",
        _ => "file",
    }
}

// ─── RegistryInner ────────────────────────────────────────────────────────────

pub struct RegistryInner {
    pub claims: Vec<ClaimEntry>,
    pub machine_owners: HashMap<EntityKey, EntityKey>,
    pub conflicts: Vec<ConflictEntry>,
    pub conflict_hook: Option<PyObject>,
    pub frozen: bool,
    /// Next value for `ClaimEntry::id`.
    pub next_claim_id: u64,
}

impl RegistryInner {
    fn new() -> Self {
        RegistryInner {
            claims: Vec::new(),
            machine_owners: HashMap::new(),
            conflicts: Vec::new(),
            conflict_hook: None,
            frozen: false,
            next_claim_id: 0,
        }
    }

    /// Assign the next claim id. Ids are never reused within a registry.
    fn alloc_claim_id(&mut self) -> u64 {
        let id = self.next_claim_id;
        self.next_claim_id = self.next_claim_id.saturating_add(1);
        id
    }

    /// Insert a direct grant (no delegator). Returns the claim's id and any conflict.
    pub fn insert_claim(&mut self, mut entry: ClaimEntry) -> (u64, Option<ConflictEntry>) {
        entry.id = self.alloc_claim_id();
        entry.parent = None;
        self.push_claim(entry)
    }

    fn push_claim(&mut self, entry: ClaimEntry) -> (u64, Option<ConflictEntry>) {
        let id = entry.id;
        let conflict = self.detect_conflict(&entry);
        if let Some(ref c) = conflict {
            self.conflicts.push(c.clone());
        }
        self.claims.push(entry);
        (id, conflict)
    }

    /// Delegate `entry` (holder = delegatee) from `delegator` under attenuation:
    /// the delegator must hold a valid, delegatable claim on the same resource, and
    /// the new claim may not exceed that claim's rights or confidence. The new claim
    /// records the delegator's claim it was derived from, so revoking the delegator
    /// cascades to it (D-24). Returns the new claim's id and any conflict.
    pub fn delegate_claim(
        &mut self,
        mut entry: ClaimEntry,
        delegator: &EntityKey,
    ) -> Result<(u64, Option<ConflictEntry>), String> {
        // Best delegatable claim of the delegator on this resource (highest confidence;
        // the fold avoids partial_cmp on f64).
        let mut best: Option<&ClaimEntry> = None;
        for c in self.claims.iter().filter(|c| {
            &c.holder == delegator && c.resource == entry.resource && c.can_delegate && c.is_valid()
        }) {
            let better = match best {
                None => true,
                Some(b) => c.confidence > b.confidence,
            };
            if better {
                best = Some(c);
            }
        }
        let Some(parent) = best else {
            return Err(format!(
                "Attenuation violation: {} holds no valid delegatable claim on {}:{}. \
                 Cannot delegate to {}.",
                delegator.name, entry.resource.rtype, entry.resource.name, entry.holder.name,
            ));
        };
        let (r, w, d, conf, parent_id) =
            (parent.can_read, parent.can_write, parent.can_delegate, parent.confidence, parent.id);
        let res = &entry.resource;
        if entry.can_read && !r {
            return Err(format!(
                "Attenuation: {} cannot delegate read on {}:{} (delegator lacks read).",
                delegator.name, res.rtype, res.name,
            ));
        }
        if entry.can_write && !w {
            return Err(format!(
                "Attenuation: {} cannot delegate write on {}:{} (delegator lacks write).",
                delegator.name, res.rtype, res.name,
            ));
        }
        if entry.can_delegate && !d {
            return Err(format!(
                "Attenuation: {} cannot sub-delegate {}:{} (delegator lacks delegate).",
                delegator.name, res.rtype, res.name,
            ));
        }
        if entry.confidence > conf + 1e-9 {
            return Err(format!(
                "Attenuation: confidence {:.2} exceeds {}'s {:.2} on {}:{}.",
                entry.confidence, delegator.name, conf, res.rtype, res.name,
            ));
        }
        entry.id = self.alloc_claim_id();
        entry.parent = Some(parent_id);
        Ok(self.push_claim(entry))
    }

    fn detect_conflict(&self, new: &ClaimEntry) -> Option<ConflictEntry> {
        for existing in &self.claims {
            if existing.resource == new.resource
                && existing.holder != new.holder
                && existing.can_write
                && new.can_write
                && existing.is_valid()
            {
                return Some(ConflictEntry {
                    resource: new.resource.clone(),
                    claimant_a: existing.holder.clone(),
                    claimant_b: new.holder.clone(),
                    description: format!(
                        "Conflicting write claims on {}:{}: {} and {}",
                        new.resource.rtype,
                        new.resource.name,
                        existing.holder.name,
                        new.holder.name,
                    ),
                });
            }
        }
        None
    }

    pub fn can_act(&self, holder: &EntityKey, resource: &ResourceKey, op: crate::capability::Operation) -> (bool, f64, String) {
        if resource.is_public && op == crate::capability::Operation::Read {
            return (true, 1.0, "public resource".to_string());
        }
        let candidates: Vec<&ClaimEntry> = self
            .claims
            .iter()
            .filter(|c| &c.holder == holder && &c.resource == resource && c.covers(op))
            .collect();

        if candidates.is_empty() {
            return (
                false,
                0.0,
                format!(
                    "{} holds no valid {} claim on {}:{}",
                    holder.name, op, resource.rtype, resource.name
                ),
            );
        }
        let best_conf = candidates
            .iter()
            .map(|c| c.confidence)
            .fold(f64::NEG_INFINITY, f64::max);
        (true, best_conf, format!("claim confidence={:.2}", best_conf))
    }

    /// Revoke all claims held by `holder` on all resources.
    /// Returns the number of claims revoked.
    pub fn revoke_all(&mut self, holder_name: &str) -> usize {
        let before = self.claims.len();
        self.claims.retain(|c| c.holder.name != holder_name);
        before - self.claims.len()
    }

    /// Revoke all claims held by `holder` on a specific resource.
    pub fn revoke_on_resource(&mut self, holder_name: &str, resource_name: &str) -> usize {
        let before = self.claims.len();
        self.claims.retain(|c| {
            !(c.holder.name == holder_name && c.resource.name == resource_name)
        });
        before - self.claims.len()
    }

    /// Cascading revocation: revoke `holder`'s claims AND every claim derived from
    /// them by delegation, transitively (D-24).
    ///
    /// Each delegated claim records the delegator's claim it came from
    /// (`ClaimEntry::parent`). Starting from all claims held by `holder`, the
    /// worklist grows with every claim whose parent is already revoked, until no
    /// new claim is found. A delegatee's claims that do NOT derive from `holder`
    /// (independent grants) are kept.
    ///
    /// Returns the total number of claims revoked.
    pub fn revoke_cascading(&mut self, holder_name: &str) -> usize {
        let mut revoked: std::collections::HashSet<u64> = self
            .claims
            .iter()
            .filter(|c| c.holder.name == holder_name)
            .map(|c| c.id)
            .collect();
        let mut worklist: Vec<u64> = revoked.iter().copied().collect();
        while let Some(parent_id) = worklist.pop() {
            for c in &self.claims {
                if c.parent == Some(parent_id) && revoked.insert(c.id) {
                    worklist.push(c.id);
                }
            }
        }
        let before = self.claims.len();
        self.claims.retain(|c| !revoked.contains(&c.id));
        before - self.claims.len()
    }

    /// Expire all claims whose expires_at has passed.
    /// Called lazily on verification; can also be called explicitly for eager cleanup.
    pub fn expire_stale(&mut self) -> usize {
        use std::time::{SystemTime, UNIX_EPOCH};
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs_f64();
        let before = self.claims.len();
        self.claims.retain(|c| {
            c.expires_at.map(|t| t > now).unwrap_or(true)
        });
        before - self.claims.len()
    }
}

// ─── Python-facing OwnershipRegistry ─────────────────────────────────────────

#[pyclass]
pub struct OwnershipRegistry {
    pub inner: Mutex<RegistryInner>,
}

pub fn entity_to_key(e: &Entity) -> EntityKey {
    EntityKey {
        name: e.name.clone(),
        is_machine: e.is_machine(),
    }
}

pub fn resource_to_key(r: &Resource) -> ResourceKey {
    ResourceKey {
        name: r.name.clone(),
        rtype: r.rtype.val.to_string(),
        scope: r.scope.clone(),
        is_public: r.is_public,
    }
}

#[pymethods]
impl OwnershipRegistry {
    #[new]
    #[allow(clippy::new_without_default)]
    pub fn new() -> Self {
        OwnershipRegistry {
            inner: Mutex::new(RegistryInner::new()),
        }
    }

    /// Return an immutable snapshot. Mutations on the snapshot raise RuntimeError.
    pub fn freeze(&self) -> PyResult<OwnershipRegistry> {
        let inner = self.inner.lock()
            .map_err(|_| pyo3::exceptions::PyRuntimeError::new_err("kernel lock poisoned"))?;
        let mut snapshot = RegistryInner::new();
        snapshot.claims = inner.claims.clone();
        snapshot.machine_owners = inner.machine_owners.clone();
        snapshot.conflicts = inner.conflicts.clone();
        snapshot.next_claim_id = inner.next_claim_id;
        snapshot.frozen = true;
        Ok(OwnershipRegistry { inner: Mutex::new(snapshot) })
    }

    pub fn set_conflict_hook(&self, hook: PyObject) {
        self.inner.lock().unwrap_or_else(|e| e.into_inner()).conflict_hook = Some(hook);
    }

    pub fn add_claim(&self, py: Python<'_>, claim: PyRef<RightsClaim>) -> PyResult<()> {
        if self.inner.lock().map_err(|_| pyo3::exceptions::PyRuntimeError::new_err("kernel lock poisoned"))?.frozen {
            return Err(pyo3::exceptions::PyRuntimeError::new_err(
                "Registry is frozen; mutations are not permitted on snapshots."
            ));
        }
        let entry = ClaimEntry {
            holder: entity_to_key(&claim.holder),
            resource: resource_to_key(&claim.resource),
            can_read: claim.can_read,
            can_write: claim.can_write,
            can_delegate: claim.can_delegate,
            confidence: claim.confidence,
            expires_at: claim.expires_at,
            id: 0,
            parent: None,
        };

        let (conflict, hook) = {
            let mut inner = self.inner.lock()
                .map_err(|_| pyo3::exceptions::PyRuntimeError::new_err("kernel lock poisoned"))?;
            let (_, conflict) = inner.insert_claim(entry);
            (conflict, inner.conflict_hook.as_ref().map(|h| h.clone_ref(py)))
        };
        fire_conflict_hook(py, conflict, hook)
    }

    pub fn register_machine(
        &self,
        machine: PyRef<Entity>,
        owner: PyRef<Entity>,
    ) -> PyResult<()> {
        if self.inner.lock()
            .map_err(|_| pyo3::exceptions::PyRuntimeError::new_err("kernel lock poisoned"))?.frozen {
            return Err(pyo3::exceptions::PyRuntimeError::new_err(
                "Registry is frozen; mutations are not permitted on snapshots."
            ));
        }
        if !machine.is_machine() {
            return Err(pyo3::exceptions::PyTypeError::new_err(format!(
                "{} is not MACHINE.",
                machine.name
            )));
        }
        if !owner.is_human() {
            return Err(pyo3::exceptions::PyTypeError::new_err(format!(
                "{} is not HUMAN.",
                owner.name
            )));
        }
        let mk = entity_to_key(&machine);
        let ok = entity_to_key(&owner);
        self.inner.lock()
            .map_err(|_| pyo3::exceptions::PyRuntimeError::new_err("kernel lock poisoned"))?
            .machine_owners.insert(mk, ok);
        Ok(())
    }

    pub fn owner_of(&self, py: Python<'_>, machine: PyRef<Entity>) -> Option<Entity> {
        let key = entity_to_key(&machine);
        let inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        inner.machine_owners.get(&key).map(|ok| {
            Entity::new(py, ok.name.clone(), AgentType::Human, None)
        })
    }

    pub fn can_act(
        &self,
        holder: PyRef<Entity>,
        resource: PyRef<Resource>,
        operation: &str,
    ) -> (bool, f64, String) {
        let hk = entity_to_key(&holder);
        let rk = resource_to_key(&resource);
        let op = match crate::capability::Operation::from_str(operation) {
            Some(op) => op,
            None => return (false, 0.0, format!("unknown operation: {}", operation)),
        };
        self.inner.lock().unwrap_or_else(|e| e.into_inner()).can_act(&hk, &rk, op)
    }

    /// Delegate a claim from `delegated_by` to `claim.holder`.
    ///
    /// Enforces attenuation: delegated_by must hold a valid, delegatable claim on
    /// claim.resource, and the new claim cannot exceed the delegator's rights or confidence.
    pub fn delegate(
        &self,
        py: Python<'_>,
        claim: PyRef<RightsClaim>,
        delegated_by: PyRef<Entity>,
    ) -> PyResult<()> {
        if self.inner.lock().unwrap_or_else(|e| e.into_inner()).frozen {
            return Err(pyo3::exceptions::PyRuntimeError::new_err(
                "Registry is frozen; mutations are not permitted on snapshots."
            ));
        }
        let delegator_key = entity_to_key(&delegated_by);
        let entry = ClaimEntry {
            holder: entity_to_key(&claim.holder),
            resource: resource_to_key(&claim.resource),
            can_read: claim.can_read,
            can_write: claim.can_write,
            can_delegate: claim.can_delegate,
            confidence: claim.confidence,
            expires_at: claim.expires_at,
            id: 0,
            parent: None,
        };
        let (conflict, hook) = {
            let mut inner = self.inner.lock()
                .map_err(|_| pyo3::exceptions::PyRuntimeError::new_err("kernel lock poisoned"))?;
            let (_, conflict) = inner
                .delegate_claim(entry, &delegator_key)
                .map_err(pyo3::exceptions::PyPermissionError::new_err)?;
            (conflict, inner.conflict_hook.as_ref().map(|h| h.clone_ref(py)))
        };
        fire_conflict_hook(py, conflict, hook)
    }

    pub fn open_conflicts(&self, py: Python<'_>) -> PyResult<Vec<PyObject>> {
        let inner = self.inner.lock()
            .map_err(|_| pyo3::exceptions::PyRuntimeError::new_err("kernel lock poisoned"))?;
        let mut result = Vec::new();
        for entry in &inner.conflicts {
            let record = ConflictRecord { inner: entry.clone() };
            result.push(Py::new(py, record)?.into_any());
        }
        Ok(result)
    }

    pub fn claims_for(
        &self,
        holder: PyRef<Entity>,
        resource: PyRef<Resource>,
    ) -> Vec<RightsClaim> {
        let hk = entity_to_key(&holder);
        let rk = resource_to_key(&resource);
        let inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        inner
            .claims
            .iter()
            .filter(|c| c.holder == hk && c.resource == rk && c.is_valid())
            .map(|c| RightsClaim::new(
                holder.clone(),
                resource.clone(),
                c.can_read,
                c.can_write,
                c.can_delegate,
                c.confidence,
                c.expires_at,
            ))
            .collect()
    }

    pub fn revoke_all(&self, holder_name: &str) -> PyResult<usize> {
        if self.inner.lock().map_err(|_| pyo3::exceptions::PyRuntimeError::new_err("lock poisoned"))?.frozen {
            return Err(pyo3::exceptions::PyRuntimeError::new_err("Registry is frozen"));
        }
        Ok(self.inner.lock().map_err(|_| pyo3::exceptions::PyRuntimeError::new_err("lock poisoned"))?.revoke_all(holder_name))
    }

    pub fn revoke_on_resource(&self, holder_name: &str, resource_name: &str) -> PyResult<usize> {
        if self.inner.lock().map_err(|_| pyo3::exceptions::PyRuntimeError::new_err("lock poisoned"))?.frozen {
            return Err(pyo3::exceptions::PyRuntimeError::new_err("Registry is frozen"));
        }
        Ok(self.inner.lock().map_err(|_| pyo3::exceptions::PyRuntimeError::new_err("lock poisoned"))?.revoke_on_resource(holder_name, resource_name))
    }

    pub fn revoke_cascading(&self, holder_name: &str) -> PyResult<usize> {
        if self.inner.lock().map_err(|_| pyo3::exceptions::PyRuntimeError::new_err("lock poisoned"))?.frozen {
            return Err(pyo3::exceptions::PyRuntimeError::new_err("Registry is frozen"));
        }
        Ok(self.inner.lock().map_err(|_| pyo3::exceptions::PyRuntimeError::new_err("lock poisoned"))?.revoke_cascading(holder_name))
    }

    pub fn expire_stale(&self) -> PyResult<usize> {
        Ok(self.inner.lock().map_err(|_| pyo3::exceptions::PyRuntimeError::new_err("lock poisoned"))?.expire_stale())
    }
}

#[cfg(test)]
#[path = "registry_tests.rs"]
mod tests;
