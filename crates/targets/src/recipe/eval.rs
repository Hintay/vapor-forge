//! Recipe evaluation against an [`Image`]. Sources, the map and the filters
//! each narrow a sorted candidate list; an error names the step that left no
//! candidate, or the pick that could not settle on one.

use std::collections::HashSet;

use super::syntax::{Filter, Map, Operand, Pick, Recipe, Source, StringRef};
use crate::image::{single, Image};

/// A scope name is loaded within this many bytes of the function's entry.
pub const SCOPE_WINDOW: u64 = 0x100;
/// `most_callers` needs the leader to have at least this many call sites and
/// this many times the call sites of any other candidate.
const MOST_CALLERS_MIN: usize = 16;
const MOST_CALLERS_MARGIN: usize = 4;
/// Candidate addresses listed in a pick error.
const LISTED: usize = 4;

/// What a platform supplies beyond the image: argument tracing for its ABI,
/// and the predicates and relations its recipes name.
pub trait Host<'a> {
    fn image(&self) -> &Image<'a>;
    /// Whether `function` reads each of `arguments` (0 is `this` or the
    /// first argument).
    fn reads_args(&self, function: u64, arguments: &[u8]) -> bool;
    /// Whether `function` moves `this` back by `subobject` bytes.
    fn adjusts_this(&self, function: u64, subobject: u64) -> bool;
    fn predicate(&self, name: &str, function: u64) -> bool;
    /// The functions `name` relates `function` to. `subobject` is the
    /// interface subobject offset when the recipe's source is an `impl`.
    fn relation(
        &self,
        name: &str,
        function: u64,
        subobject: Option<u64>,
    ) -> Result<Vec<u64>, String>;
}

/// The one function `recipe` locates. `resolved` gives the address of a
/// target the recipe names, or why it has none.
pub fn evaluate<'a>(
    host: &impl Host<'a>,
    recipe: &Recipe,
    resolved: &dyn Fn(&str) -> Result<u64, String>,
) -> Result<u64, String> {
    Evaluation { host, resolved }.recipe(recipe)
}

/// For a recipe that locates an interface implementation as it is, with no
/// map: the offset from the class object to the `this` that implementation
/// receives (see [`Image::implementation_receiver`]).
pub fn receiver(image: &Image<'_>, recipe: &Recipe) -> Option<u64> {
    if recipe.map.is_some() {
        return None;
    }
    recipe.sources.iter().find_map(|source| match source {
        Source::Impl(implementation) => image
            .implementation_receiver(
                &implementation.class,
                &implementation.interface,
                &implementation.method,
            )
            .ok(),
        _ => None,
    })
}

/// The candidates `recipe`'s pick settles among, ascending: what its
/// sources, map and filters leave.
pub fn candidates<'a>(
    host: &impl Host<'a>,
    recipe: &Recipe,
    resolved: &dyn Fn(&str) -> Result<u64, String>,
) -> Result<Vec<u64>, String> {
    Evaluation { host, resolved }.candidates(recipe)
}

/// For a recipe picking the lowest of interchangeable copies: the number of
/// candidates, each code-equivalent to `chosen`, or the first that is not.
/// The offline scan runs this; the runtime takes the lowest copy as it is.
pub fn check_copies<'a>(
    host: &impl Host<'a>,
    recipe: &Recipe,
    chosen: u64,
    resolved: &dyn Fn(&str) -> Result<u64, String>,
) -> Result<usize, String> {
    let candidates = candidates(host, recipe, resolved)?;
    for &other in candidates.iter().filter(|&&other| other != chosen) {
        host.image()
            .equivalent(chosen, other)
            .map_err(|difference| {
                format!("copy 0x{other:x} is not equivalent to 0x{chosen:x}: {difference}")
            })?;
    }
    Ok(candidates.len())
}

struct Evaluation<'h, H> {
    host: &'h H,
    resolved: &'h dyn Fn(&str) -> Result<u64, String>,
}

impl<'a, H: Host<'a>> Evaluation<'_, H> {
    fn image(&self) -> &Image<'a> {
        self.host.image()
    }

    fn recipe(&self, recipe: &Recipe) -> Result<u64, String> {
        let candidates = self.candidates(recipe)?;
        match recipe.pick {
            Pick::Single => match candidates[..] {
                [function] => Ok(function),
                _ => Err(format!(
                    "{}: {} candidates{}",
                    recipe.pick,
                    candidates.len(),
                    listed(&candidates)
                )),
            },
            Pick::MostCallers => self.most_callers(&candidates),
            Pick::Lowest => Ok(candidates[0]),
        }
    }

    fn candidates(&self, recipe: &Recipe) -> Result<Vec<u64>, String> {
        let mut candidates: Option<Vec<u64>> = None;
        let mut subobject = None;
        for source in &recipe.sources {
            let found = self
                .source(source, &mut subobject)
                .map_err(|error| format!("{source}: {error}"))?;
            let narrowed = match candidates {
                None => found,
                Some(previous) => previous
                    .into_iter()
                    .filter(|function| found.binary_search(function).is_ok())
                    .collect(),
            };
            if narrowed.is_empty() {
                return Err(format!("{source}: no candidate"));
            }
            candidates = Some(narrowed);
        }
        let mut candidates = candidates.unwrap_or_default();

        if let Some(map) = &recipe.map {
            let mut mapped = Vec::new();
            let mut failure = None;
            for &function in &candidates {
                match self.map(map, function, subobject) {
                    Ok(related) => mapped.extend(related),
                    Err(error) => failure = Some(error),
                }
            }
            sort(&mut mapped);
            if mapped.is_empty() {
                let reason = failure.unwrap_or_else(|| "no candidate".to_owned());
                return Err(format!("{map}: {reason}"));
            }
            candidates = mapped;
        }

        for filter in &recipe.filters {
            candidates.retain(|&function| match filter {
                Filter::ReadsArgs(arguments) => self.host.reads_args(function, arguments),
                Filter::Predicate(name) => self.host.predicate(name, function),
            });
            if candidates.is_empty() {
                return Err(format!("{filter}: no candidate"));
            }
        }
        if candidates.is_empty() {
            return Err("no candidate".to_owned());
        }
        Ok(candidates)
    }

    fn source(&self, source: &Source, subobject: &mut Option<u64>) -> Result<Vec<u64>, String> {
        let image = self.image();
        let mut found = match source {
            Source::Scope(text) => self.scope(text),
            Source::StringRef(strings) => {
                let mut common: Option<Vec<u64>> = None;
                for string in strings {
                    let addresses = match string {
                        StringRef::Text(text) => image.strings(text),
                        StringRef::Suffix(text) => image.strings_ending(text),
                    };
                    let functions = image.functions_referencing(&addresses);
                    let functions = match common {
                        None => functions,
                        Some(previous) => intersect(previous, &functions),
                    };
                    let done = functions.is_empty();
                    common = Some(functions);
                    if done {
                        break;
                    }
                }
                common.unwrap_or_default()
            }
            Source::Impl(implementation) => {
                let (function, offset) = image.implementation(
                    &implementation.class,
                    &implementation.interface,
                    &implementation.method,
                )?;
                if implementation.adjusts_this && !self.host.adjusts_this(function, offset) {
                    return Err(format!(
                        "0x{function:x} does not move this back to {}",
                        implementation.class
                    ));
                }
                *subobject = Some(offset);
                vec![function]
            }
            Source::ProxyMethod {
                interface,
                method,
                slot,
            } => {
                let layout = image.interface(interface)?;
                let entry = single(
                    layout.methods.iter().filter(|entry| entry.name == *method),
                    &format!("{interface}::{method} proxy slots"),
                )?;
                if let Some(slot) = slot.filter(|&slot| slot != entry.slot) {
                    return Err(format!("the method is slot {}, not {slot}", entry.slot));
                }
                vec![entry.wrapper]
            }
            Source::Virtuals(class) => image
                .primary_vtable(class)?
                .slots
                .iter()
                .map(|&slot| image.thunk_target(slot))
                .collect(),
            Source::VtableRef(class) => {
                image.functions_referencing(&[image.primary_vtable(class)?.address])
            }
            Source::Target(name) => vec![(self.resolved)(name)?],
            Source::Calls(operands) => {
                let mut common: Option<Vec<u64>> = None;
                for operand in operands {
                    let callers = image.callers(self.operand(operand)?);
                    let callers = match common {
                        None => callers,
                        Some(previous) => intersect(previous, &callers),
                    };
                    let done = callers.is_empty();
                    common = Some(callers);
                    if done {
                        break;
                    }
                }
                common.unwrap_or_default()
            }
            Source::CalleeOf { operand, depth } => {
                let root = self.operand(operand)?;
                let mut seen = HashSet::from([root]);
                let mut found = Vec::new();
                let mut frontier = vec![root];
                for _ in 0..*depth {
                    if frontier.is_empty() {
                        break;
                    }
                    let mut next = Vec::new();
                    for &caller in &frontier {
                        for callee in image.callees(caller) {
                            if seen.insert(callee) {
                                next.push(callee);
                            }
                        }
                    }
                    found.extend_from_slice(&next);
                    frontier = next;
                }
                found
            }
            Source::AllFunctions => image.function_entries().collect(),
        };
        sort(&mut found);
        Ok(found)
    }

    /// Functions loading `text` exactly once, within [`SCOPE_WINDOW`] of
    /// their entry.
    fn scope(&self, text: &str) -> Vec<u64> {
        let image = self.image();
        let mut by_function: Vec<(u64, Vec<u64>)> = Vec::new();
        for site in image.load_sites(&image.strings(text)) {
            let Some(function) = image.function_containing(site) else {
                continue;
            };
            match by_function.iter_mut().find(|(entry, _)| *entry == function) {
                Some((_, sites)) => sites.push(site),
                None => by_function.push((function, vec![site])),
            }
        }
        by_function
            .into_iter()
            .filter(
                |(function, sites)| matches!(sites[..], [site] if site - function < SCOPE_WINDOW),
            )
            .map(|(function, _)| function)
            .collect()
    }

    fn operand(&self, operand: &Operand) -> Result<u64, String> {
        match operand {
            Operand::Target(name) => (self.resolved)(name),
            Operand::Recipe(recipe) => self.recipe(recipe),
        }
    }

    fn map(&self, map: &Map, function: u64, subobject: Option<u64>) -> Result<Vec<u64>, String> {
        match map {
            Map::NthCall(index) => {
                let image = self.image();
                let end = image
                    .function_end(function)
                    .ok_or_else(|| format!("0x{function:x} has no bounds"))?;
                let calls = image.calls_in(function, end);
                calls
                    .get(*index)
                    .map(|&(_, target)| vec![target])
                    .ok_or_else(|| format!("0x{function:x} makes {} direct calls", calls.len()))
            }
            Map::Via(name) => self.host.relation(name, function, subobject),
        }
    }

    /// The candidate with by far the most call sites.
    fn most_callers(&self, candidates: &[u64]) -> Result<u64, String> {
        let mut counted: Vec<(usize, u64)> = candidates
            .iter()
            .map(|&function| (self.image().call_sites(function).len(), function))
            .collect();
        counted.sort_unstable_by(|a, b| b.cmp(a));
        match counted[..] {
            [(most, function), ref rest @ ..]
                if most >= MOST_CALLERS_MIN
                    && rest
                        .iter()
                        .all(|&(count, _)| count * MOST_CALLERS_MARGIN < most) =>
            {
                Ok(function)
            }
            _ => Err(format!(
                "{}: no clear leader among {} candidates{}",
                Pick::MostCallers,
                candidates.len(),
                listed(candidates)
            )),
        }
    }
}

fn sort(functions: &mut Vec<u64>) {
    functions.sort_unstable();
    functions.dedup();
}

/// The functions of sorted `left` also in sorted `right`.
fn intersect(left: Vec<u64>, right: &[u64]) -> Vec<u64> {
    left.into_iter()
        .filter(|function| right.binary_search(function).is_ok())
        .collect()
}

fn listed(candidates: &[u64]) -> String {
    let shown: Vec<String> = candidates
        .iter()
        .take(LISTED)
        .map(|function| format!("0x{function:x}"))
        .collect();
    let more = if candidates.len() > LISTED {
        ", …"
    } else {
        ""
    };
    format!(" ({}{more})", shown.join(", "))
}
