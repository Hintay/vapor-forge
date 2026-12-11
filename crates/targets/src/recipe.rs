//! Recipes: hook targets declared as data. A target file entry carries either
//! a byte `pattern` or a `locate` recipe built from structural anchors
//! (strings, RTTI, IPC interface slots, the call graph); see [`syntax`] for
//! the grammar. Targets may name other targets of their module, so a module's
//! entries form a dependency graph, resolved in [`Table`] order.

pub mod syntax;
pub mod vocabulary;

#[cfg(any(feature = "runtime-semantic", feature = "tools"))]
mod eval;
#[cfg(test)]
mod tests;

use crate::check_params::{CheckParams, CheckSource, NO_PARAMS};
#[cfg(any(feature = "runtime-semantic", feature = "tools"))]
pub use eval::{candidates, check_copies, evaluate, receiver, Host};
pub use syntax::{Filter, Implementation, Locate, Map, Operand, Pick, Recipe, Source, StringRef};

/// One target, how it is located and the parameters of its check.
#[derive(Clone, Debug, PartialEq)]
pub struct Entry {
    pub module: String,
    pub name: String,
    pub locate: Locate,
    pub check: CheckParams,
}

/// The code a platform registers for recipes to name: shape predicates,
/// relations and decoders with the number of targets each reads.
pub struct Vocabulary {
    pub predicates: &'static [&'static str],
    pub relations: &'static [&'static str],
    pub decoders: &'static [(&'static str, usize)],
}

/// Target entries checked against a vocabulary, in dependency order: every
/// entry follows the targets it reads.
#[derive(Debug, PartialEq)]
pub struct Table {
    entries: Vec<Entry>,
}

impl Table {
    /// Check `entries` and order them. Each target is declared once; a
    /// recipe names only functions of its own module, located by a pattern
    /// or a recipe, never a decoder's target; every name it uses is in
    /// `vocabulary`; and no target depends on itself.
    pub fn new(entries: Vec<Entry>, vocabulary: &Vocabulary) -> Result<Self, String> {
        for (index, entry) in entries.iter().enumerate() {
            let label = format!("{}.{:?}", entry.module, entry.name);
            if entries[..index]
                .iter()
                .any(|other| other.module == entry.module && other.name == entry.name)
            {
                return Err(format!("{label} is declared twice"));
            }
            match &entry.locate {
                Locate::Decoder { name, inputs } => {
                    let arity = vocabulary
                        .decoders
                        .iter()
                        .find(|(known, _)| known == name)
                        .map(|&(_, arity)| arity)
                        .ok_or_else(|| format!("{label}: unknown decoder {name:?}"))?;
                    if inputs.len() != arity {
                        return Err(format!(
                            "{label}: decoder {name:?} reads {arity} targets, not {}",
                            inputs.len()
                        ));
                    }
                }
                Locate::Recipe(recipe) => {
                    check_code_names(recipe, vocabulary)
                        .map_err(|error| format!("{label}: {error}"))?;
                }
                Locate::Pattern => {}
            }
            for dependency in entry.locate.dependencies() {
                let target = entries
                    .iter()
                    .find(|other| other.module == entry.module && other.name == dependency)
                    .ok_or_else(|| {
                        format!(
                            "{label} reads {dependency:?}, which {} does not declare",
                            entry.module
                        )
                    })?;
                if matches!(target.locate, Locate::Decoder { .. })
                    && matches!(entry.locate, Locate::Recipe(_))
                {
                    return Err(format!(
                        "{label} reads {dependency:?}, which a decoder locates"
                    ));
                }
            }
        }
        Ok(Self {
            entries: dependency_order(entries)?,
        })
    }

    /// Every entry, each after the targets it reads.
    pub fn entries(&self) -> &[Entry] {
        &self.entries
    }

    pub fn get(&self, module: &str, name: &str) -> Option<&Entry> {
        self.entries
            .iter()
            .find(|entry| entry.module == module && entry.name == name)
    }
}

impl CheckSource for Table {
    fn check_params(&self, module: &str, name: &str) -> &CheckParams {
        self.get(module, name)
            .map_or(&NO_PARAMS, |entry| &entry.check)
    }
}

/// Every predicate and relation `recipe` names, nested recipes included, is
/// one `vocabulary` registers.
fn check_code_names(recipe: &Recipe, vocabulary: &Vocabulary) -> Result<(), String> {
    for filter in &recipe.filters {
        if let Filter::Predicate(name) = filter {
            if !vocabulary.predicates.contains(&name.as_str()) {
                return Err(format!("unknown predicate {name:?}"));
            }
        }
    }
    if let Some(Map::Via(name)) = &recipe.map {
        if !vocabulary.relations.contains(&name.as_str()) {
            return Err(format!("unknown relation {name:?}"));
        }
    }
    for source in &recipe.sources {
        let operands: &[Operand] = match source {
            Source::Calls(operands) => operands,
            Source::CalleeOf { operand, .. } => std::slice::from_ref(operand),
            _ => &[],
        };
        for operand in operands {
            if let Operand::Recipe(nested) = operand {
                check_code_names(nested, vocabulary)?;
            }
        }
    }
    Ok(())
}

/// `entries` ordered so each follows its dependencies, otherwise in the
/// order given; a cycle is reported by the targets on it.
fn dependency_order(entries: Vec<Entry>) -> Result<Vec<Entry>, String> {
    #[derive(Clone, Copy, PartialEq)]
    enum Mark {
        New,
        Open,
        Done,
    }
    fn visit(
        index: usize,
        entries: &[Entry],
        marks: &mut [Mark],
        path: &mut Vec<usize>,
        order: &mut Vec<usize>,
    ) -> Result<(), String> {
        match marks[index] {
            Mark::Done => return Ok(()),
            Mark::Open => {
                let start = path.iter().position(|&open| open == index).unwrap_or(0);
                let cycle: Vec<&str> = path[start..]
                    .iter()
                    .chain(std::iter::once(&index))
                    .map(|&at| entries[at].name.as_str())
                    .collect();
                return Err(format!(
                    "targets depend on each other: {}",
                    cycle.join(" -> ")
                ));
            }
            Mark::New => {}
        }
        marks[index] = Mark::Open;
        path.push(index);
        let entry = &entries[index];
        for dependency in entry.locate.dependencies() {
            if let Some(next) = entries
                .iter()
                .position(|other| other.module == entry.module && other.name == dependency)
            {
                visit(next, entries, marks, path, order)?;
            }
        }
        path.pop();
        marks[index] = Mark::Done;
        order.push(index);
        Ok(())
    }

    let mut marks = vec![Mark::New; entries.len()];
    let mut order = Vec::with_capacity(entries.len());
    for index in 0..entries.len() {
        visit(index, &entries, &mut marks, &mut Vec::new(), &mut order)?;
    }
    let mut slots: Vec<Option<Entry>> = entries.into_iter().map(Some).collect();
    Ok(order
        .into_iter()
        .filter_map(|index| slots[index].take())
        .collect())
}
