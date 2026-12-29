pub mod cartridges;

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use aegis_core::firewall::{SafetyPolicy, Tag, Untrusted};
use aegis_core::wiring::{ActuatorCmd, ActuatorSink, DomainPacket, FirewallGate, PdAi};

/// Stable identifier for an entity in the `WorldGraph`.
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ObjectId(pub u64);

/// Static type tag for an ontology entity (e.g., `Wallet`, `Token`, `Service`).
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ObjectKind(pub &'static str);

/// Static type tag for a directed relationship (e.g., `FUNDED_BY`, `DEPENDS_ON`).
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct LinkKind(pub &'static str);

/// Static type tag for a proposed typed action (e.g., `OrderBuy`, `ScaleService`).
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ActionKind(pub &'static str);

/// Typed property stored on an ontology `Object`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PropValue {
    Int(i64),
    Uint(u64),
    Bool(bool),
    Text(String),
}

impl PropValue {
    pub fn as_i64(&self) -> Option<i64> {
        match *self {
            Self::Int(v) => Some(v),
            _ => None,
        }
    }

    pub fn as_u64(&self) -> Option<u64> {
        match *self {
            Self::Uint(v) => Some(v),
            _ => None,
        }
    }

    pub fn as_bool(&self) -> Option<bool> {
        match *self {
            Self::Bool(v) => Some(v),
            _ => None,
        }
    }

    pub fn as_str(&self) -> Option<&str> {
        match self {
            Self::Text(s) => Some(s.as_str()),
            _ => None,
        }
    }
}

/// Entity node inside the ontology `WorldGraph`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Object {
    pub id: ObjectId,
    pub kind: ObjectKind,
    pub label: String,
    pub props: BTreeMap<String, PropValue>,
    pub version: u64,
}

impl Object {
    pub fn new(id: ObjectId, kind: ObjectKind, label: impl Into<String>) -> Self {
        Self {
            id,
            kind,
            label: label.into(),
            props: BTreeMap::new(),
            version: 1,
        }
    }

    pub fn with_prop(mut self, key: impl Into<String>, value: PropValue) -> Self {
        self.props.insert(key.into(), value);
        self
    }

    pub fn get_i64(&self, key: &str) -> Option<i64> {
        self.props.get(key).and_then(PropValue::as_i64)
    }

    pub fn get_u64(&self, key: &str) -> Option<u64> {
        self.props.get(key).and_then(PropValue::as_u64)
    }

    pub fn get_bool(&self, key: &str) -> Option<bool> {
        self.props.get(key).and_then(PropValue::as_bool)
    }

    pub fn get_str(&self, key: &str) -> Option<&str> {
        self.props.get(key).and_then(PropValue::as_str)
    }
}

/// Directed, weighted relationship edge between two ontology `Object`s.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Link {
    pub from: ObjectId,
    pub to: ObjectId,
    pub kind: LinkKind,
    pub weight: i64,
}

/// Versioned semantic world graph owned by `PD-IO` / `PD-AI`.
///
/// Safety-relevant mutations bump `epoch`, automatically invalidating any in-flight
/// AI `ActionProposal` computed against an earlier graph snapshot (`StaleEpoch`).
#[derive(Clone, Debug)]
pub struct WorldGraph {
    objects: BTreeMap<ObjectId, Object>,
    links: Vec<Link>,
    epoch: u64,
}

impl WorldGraph {
    pub fn new() -> Self {
        Self {
            objects: BTreeMap::new(),
            links: Vec::new(),
            epoch: 1,
        }
    }

    pub fn epoch(&self) -> u64 {
        self.epoch
    }

    pub fn bump_epoch(&mut self) -> u64 {
        self.epoch = self.epoch.saturating_add(1);
        self.epoch
    }

    pub fn upsert_object(&mut self, mut obj: Object, bump_epoch: bool) {
        if let Some(prev) = self.objects.get(&obj.id) {
            obj.version = prev.version.saturating_add(1);
        }
        self.objects.insert(obj.id, obj);
        if bump_epoch {
            self.bump_epoch();
        }
    }

    pub fn set_prop(
        &mut self,
        id: ObjectId,
        key: impl Into<String>,
        value: PropValue,
        bump_epoch: bool,
    ) -> bool {
        let Some(obj) = self.objects.get_mut(&id) else {
            return false;
        };
        obj.props.insert(key.into(), value);
        obj.version = obj.version.saturating_add(1);
        if bump_epoch {
            self.bump_epoch();
        }
        true
    }

    pub fn add_link(
        &mut self,
        from: ObjectId,
        to: ObjectId,
        kind: LinkKind,
        weight: i64,
        bump_epoch: bool,
    ) {
        self.links.push(Link {
            from,
            to,
            kind,
            weight,
        });
        if bump_epoch {
            self.bump_epoch();
        }
    }

    pub fn remove_links(
        &mut self,
        from: ObjectId,
        to: ObjectId,
        kind: LinkKind,
        bump_epoch: bool,
    ) -> usize {
        let before = self.links.len();
        self.links
            .retain(|l| !(l.from == from && l.to == to && l.kind == kind));
        let removed = before - self.links.len();
        if removed > 0 && bump_epoch {
            self.bump_epoch();
        }
        removed
    }

    pub fn get(&self, id: ObjectId) -> Option<&Object> {
        self.objects.get(&id)
    }

    pub fn objects_of_kind(&self, kind: ObjectKind) -> impl Iterator<Item = &Object> {
        self.objects.values().filter(move |o| o.kind == kind)
    }

    pub fn links_from(&self, from: ObjectId) -> impl Iterator<Item = &Link> {
        self.links.iter().filter(move |l| l.from == from)
    }

    pub fn links_to(&self, to: ObjectId) -> impl Iterator<Item = &Link> {
        self.links.iter().filter(move |l| l.to == to)
    }

    /// Breadth-first reachability following outgoing links (filtered by `link_kind`
    /// when `Some`) up to `max_depth` hops. Returns `(node_id, depth)` pairs excluding `start`.
    pub fn bfs_reachable(
        &self,
        start: ObjectId,
        link_kind: Option<LinkKind>,
        max_depth: usize,
    ) -> Vec<(ObjectId, usize)> {
        let mut visited = BTreeSet::new();
        visited.insert(start);
        let mut queue = VecDeque::new();
        queue.push_back((start, 0usize));
        let mut out = Vec::new();

        while let Some((cur, depth)) = queue.pop_front() {
            if depth >= max_depth {
                continue;
            }
            for link in self.links_from(cur) {
                if let Some(expected) = link_kind {
                    if link.kind != expected {
                        continue;
                    }
                }
                if visited.insert(link.to) {
                    out.push((link.to, depth + 1));
                    queue.push_back((link.to, depth + 1));
                }
            }
        }

        out
    }
}

impl Default for WorldGraph {
    fn default() -> Self {
        Self::new()
    }
}

/// Pure compiler projecting a rich `WorldGraph` into a compact `aegis_core::SafetyPolicy::State`.
pub trait EnvelopeCompiler {
    type Policy: SafetyPolicy;

    fn compile(&self, graph: &WorldGraph) -> <Self::Policy as SafetyPolicy>::State;
}

/// Typed untrusted action emitted by an AI agent against a specific `WorldGraph` epoch.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct ActionProposal<P: Copy> {
    pub kind: ActionKind,
    pub actor: ObjectId,
    pub target: ObjectId,
    pub payload: P,
    pub tag: Tag,
    pub horizon_ns: u64,
    pub expected_epoch: u64,
}

/// Immutable lineage record written back on every evaluated action.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct AuditEntry<C: Copy> {
    pub seq: u64,
    pub now_ns: u64,
    pub graph_epoch: u64,
    pub action_kind: ActionKind,
    pub actor: ObjectId,
    pub target: ObjectId,
    pub command: ActuatorCmd<C>,
}

/// Reusable base runtime fusing an ontology `WorldGraph`, an `EnvelopeCompiler`,
/// an `aegis-core` `FirewallGate`, an `ActuatorSink`, and an immutable audit log.
pub struct OntologyRuntime<Comp: EnvelopeCompiler> {
    pub graph: WorldGraph,
    pub compiler: Comp,
    gate: FirewallGate<PdAi, Comp::Policy>,
    sink: ActuatorSink<<Comp::Policy as SafetyPolicy>::Command>,
    audit_log: Vec<AuditEntry<<Comp::Policy as SafetyPolicy>::Command>>,
}

impl<Comp: EnvelopeCompiler> OntologyRuntime<Comp> {
    pub fn new(graph: WorldGraph, compiler: Comp, policy: Comp::Policy) -> Self {
        Self {
            graph,
            compiler,
            gate: FirewallGate::new(policy),
            sink: ActuatorSink::new(),
            audit_log: Vec::new(),
        }
    }

    /// Compiles the live `WorldGraph` into `Policy::State`, gates `action` through
    /// `FirewallGate<PdAi, _>` using `self.graph.epoch()`, commits to `ActuatorSink`,
    /// and appends an immutable `AuditEntry`.
    pub fn submit_action(
        &mut self,
        action: ActionProposal<<Comp::Policy as SafetyPolicy>::Proposal>,
        now_ns: u64,
    ) -> ActuatorCmd<<Comp::Policy as SafetyPolicy>::Command> {
        let state = self.compiler.compile(&self.graph);
        let graph_epoch = self.graph.epoch();
        let pkt = DomainPacket::<PdAi, _>::new(Untrusted::new(
            action.payload,
            action.tag,
            action.horizon_ns,
            action.expected_epoch,
        ));
        let cmd = self.gate.verify_packet(&pkt, &state, now_ns, graph_epoch);
        self.sink.commit(cmd);
        let seq = self.sink.commit_count();
        self.audit_log.push(AuditEntry {
            seq,
            now_ns,
            graph_epoch,
            action_kind: action.kind,
            actor: action.actor,
            target: action.target,
            command: cmd,
        });
        cmd
    }

    pub fn sink(&self) -> &ActuatorSink<<Comp::Policy as SafetyPolicy>::Command> {
        &self.sink
    }

    pub fn audit_log(&self) -> &[AuditEntry<<Comp::Policy as SafetyPolicy>::Command>] {
        &self.audit_log
    }
}
