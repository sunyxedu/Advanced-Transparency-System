//! Live perfect peaks and lazy original left folds, shared across exact names.
use super::{h, Hash};
use std::{cell::Cell, collections::BTreeMap, rc::Rc};

#[derive(Clone, Copy)]
pub struct Term {
    pub value: Hash,
    pub shared: bool,
}

struct Peak {
    level: u32,
    tree: Term,
    previous: Option<Rc<Peak>>,
    prefix: Cell<Option<Term>>,
}

#[derive(Clone, Default)]
pub struct State {
    pub id: u64,
    tip: Option<Rc<Peak>>,
}

pub struct Combiner {
    memo: bool,
    nodes: BTreeMap<(Hash, Hash), Hash>,
}

impl Combiner {
    pub fn new(memo: bool) -> Self {
        Self {
            memo,
            nodes: BTreeMap::new(),
        }
    }

    fn join(&mut self, l: Term, r: Term) -> Term {
        // The maximum ordinal in a newly formed term is its right operand's
        // last ordinal. A singly emitted original cannot give two key trees
        // the same new term. All prior-only prefix values are already held.
        let make = || h(b"IncPost1", &[&l.value, &r.value]);
        let value = if self.memo && r.shared {
            *self.nodes.entry((l.value, r.value)).or_insert_with(make)
        } else {
            make()
        };
        Term {
            value,
            shared: r.shared,
        }
    }

    fn root(&mut self, node: &Rc<Peak>) -> Term {
        if let Some(v) = node.prefix.get() {
            return v;
        }
        let v = if let Some(left) = &node.previous {
            let a = self.root(left);
            self.join(a, node.tree)
        } else {
            node.tree
        };
        node.prefix.set(Some(v));
        v
    }

    pub fn extend(&mut self, old: &State, atoms: &[Term], id: u64) -> (State, Hash) {
        assert!(!atoms.is_empty());
        let mut tip = old.tip.clone();
        for &atom in atoms {
            let mut tree = atom;
            let mut level = 0;
            while tip.as_ref().is_some_and(|v| v.level == level) {
                let p = tip.take().unwrap();
                tree = self.join(p.tree, tree);
                level += 1;
                tip = p.previous.clone();
            }
            tip = Some(Rc::new(Peak {
                level,
                tree,
                previous: tip,
                prefix: Cell::new(None),
            }));
        }
        let root = self.root(tip.as_ref().unwrap()).value;
        (State { id, tip }, root)
    }
}
