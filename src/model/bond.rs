//! Relations between spores, and traversal of the graph they form.

use std::collections::{HashMap, HashSet, VecDeque};
use std::convert::Infallible;
use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Deserializer, Serialize, Serializer};
use serde_json::{Map, Value};

use crate::uri::CmnUri;

#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum BondRelation {
    SpawnedFrom,
    AbsorbedFrom,
    DependsOn,
    Follows,
    Extends,
    Other(String),
}

impl BondRelation {
    pub fn as_str(&self) -> &str {
        match self {
            Self::SpawnedFrom => "spawned_from",
            Self::AbsorbedFrom => "absorbed_from",
            Self::DependsOn => "depends_on",
            Self::Follows => "follows",
            Self::Extends => "extends",
            Self::Other(name) => name,
        }
    }

    /// Whether the relation records where a spore came from, not what it needs.
    pub fn is_historical(&self) -> bool {
        matches!(self, Self::SpawnedFrom | Self::AbsorbedFrom)
    }
}

impl From<&str> for BondRelation {
    fn from(name: &str) -> Self {
        match name {
            "spawned_from" => Self::SpawnedFrom,
            "absorbed_from" => Self::AbsorbedFrom,
            "depends_on" => Self::DependsOn,
            "follows" => Self::Follows,
            "extends" => Self::Extends,
            other => Self::Other(other.to_owned()),
        }
    }
}

impl FromStr for BondRelation {
    type Err = Infallible;
    fn from_str(name: &str) -> Result<Self, Infallible> {
        Ok(Self::from(name))
    }
}

impl fmt::Display for BondRelation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl Serialize for BondRelation {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.as_str())
    }
}

impl<'de> Deserialize<'de> for BondRelation {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        String::deserialize(deserializer).map(|name| Self::from(name.as_str()))
    }
}

/// A directed relation from the spore that declares it to another spore.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Bond {
    pub relation: BondRelation,
    pub uri: CmnUri,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub with: Option<Value>,
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

impl Bond {
    pub fn new(relation: BondRelation, uri: CmnUri) -> Self {
        Self {
            relation,
            uri,
            id: None,
            reason: None,
            with: None,
            extra: Map::new(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BondDirection {
    /// From a spore to what it declares.
    Outbound,
    /// From a spore to those that declare it.
    Inbound,
}

/// An edge of the bond graph, always in the direction in which it was declared.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct BondEdge<N = String> {
    pub from: N,
    pub relation: BondRelation,
    pub to: N,
    /// Distance from the start of the traversal, beginning with 1.
    pub depth: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BondTraversal<N = String> {
    pub edges: Vec<BondEdge<N>>,
    /// Whether matching edges beyond the depth or edge limit were left out.
    pub truncated: bool,
}

/// Limits and filter of one traversal.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BondQuery<N = String> {
    pub start: N,
    pub direction: BondDirection,
    /// Follow only edges with one of these relations. Empty means all.
    pub relations: Vec<BondRelation>,
    pub max_depth: u32,
    pub max_edges: usize,
}

/// State of a breadth-first traversal whose edges come from the caller.
///
/// Storage can be asynchronous: take a node with [`next`](Self::next), load its
/// declared edges, and hand them to [`visit`](Self::visit).
///
/// Nodes should be identified by content hash, so that hosts of the same content
/// are one node.
#[derive(Debug)]
pub struct BondWalk<N = String> {
    query: BondQuery<N>,
    queue: VecDeque<(N, u32)>,
    seen: HashSet<N>,
    result: BondTraversal<N>,
}

impl<N: Clone + Eq + std::hash::Hash> BondWalk<N> {
    pub fn new(query: BondQuery<N>) -> Self {
        Self {
            queue: VecDeque::from([(query.start.clone(), 0)]),
            seen: HashSet::from([query.start.clone()]),
            result: BondTraversal {
                edges: Vec::new(),
                truncated: false,
            },
            query,
        }
    }

    /// The next node whose edges are needed.
    #[allow(clippy::should_implement_trait)]
    pub fn next(&mut self) -> Option<(N, u32)> {
        self.queue.pop_front()
    }

    /// Add the edges of a node taken from [`next`](Self::next): `(relation, other end)`.
    pub fn visit(
        &mut self,
        (node, depth): (N, u32),
        edges: impl IntoIterator<Item = (BondRelation, N)>,
    ) {
        for (relation, other) in edges {
            if !self.query.relations.is_empty() && !self.query.relations.contains(&relation) {
                continue;
            }
            if depth >= self.query.max_depth || self.result.edges.len() >= self.query.max_edges {
                self.result.truncated = true;
                return;
            }
            let (from, to) = match self.query.direction {
                BondDirection::Outbound => (node.clone(), other.clone()),
                BondDirection::Inbound => (other.clone(), node.clone()),
            };
            self.result.edges.push(BondEdge {
                from,
                relation,
                to,
                depth: depth + 1,
            });
            if self.seen.insert(other.clone()) {
                self.queue.push_back((other, depth + 1));
            }
        }
    }

    pub fn finish(self) -> BondTraversal<N> {
        self.result
    }
}

/// Traverse a graph held in memory: node → declared `(relation, target)`.
pub fn traverse_bonds<N: Clone + Eq + std::hash::Hash>(
    graph: &HashMap<N, Vec<(BondRelation, N)>>,
    query: BondQuery<N>,
) -> BondTraversal<N> {
    let mut inbound: HashMap<&N, Vec<(BondRelation, N)>> = HashMap::new();
    if query.direction == BondDirection::Inbound {
        for (node, bonds) in graph {
            for (relation, target) in bonds {
                inbound
                    .entry(target)
                    .or_default()
                    .push((relation.clone(), node.clone()));
            }
        }
    }
    let direction = query.direction;
    let mut walk = BondWalk::new(query);
    while let Some(node) = walk.next() {
        let edges = match direction {
            BondDirection::Outbound => graph.get(&node.0),
            BondDirection::Inbound => inbound.get(&node.0),
        };
        walk.visit(node, edges.cloned().unwrap_or_default());
    }
    walk.finish()
}
