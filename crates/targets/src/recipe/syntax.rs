//! Recipe syntax: the `locate = { … }` value of a target entry, parsed from
//! one line of a target file. Only the standard library is used, so the build
//! script reads the shipped files with this same parser.
//!
//! A recipe is a set of keys, read in a fixed order whatever order they are
//! written in:
//!
//! 1. sources, each a set of functions; the candidates are the functions in
//!    every source:
//!    - `scope = "text"`: functions loading `text` once, near their entry, as
//!      Steam's profiling scopes name the function they open;
//!    - `string_ref = "text"`, `{ suffix = "text" }` or an array of those:
//!      functions loading every string;
//!    - `impl = { class, interface, method, adjusts_this? }`: `class`'s
//!      implementation of an IPC interface method, optionally required to
//!      move `this` back from the interface subobject to the class;
//!    - `proxy_method = { interface, method, slot? }`: the IPC proxy wrapper
//!      of a method, optionally required at a slot;
//!    - `virtuals = "Class"`: the functions of the primary vtable's slots;
//!    - `vtable_ref = "Class"`: functions loading the primary vtable;
//!    - `target = "Name"`: another target of the same module;
//!    - `calls = operand` or an array of operands: functions calling each;
//!    - `callee_of = operand`, with `depth = n` (default 1): functions
//!      reached from the operand by up to `n` direct calls;
//!    - `all_functions = true`: every function;
//! 2. at most one map, replacing each candidate with functions related to it:
//!    - `nth_call = n`: the target of its `n`-th direct call (from 0);
//!    - `via = "name"`: a relation implemented in code;
//! 3. filters: `reads_args = [n, …]` (the function reads these arguments)
//!    and `predicate = "name"` (a shape test implemented in code);
//! 4. `pick = "single"` (default), `"most_callers"` or `"lowest"`. `lowest`
//!    settles on the lowest address among interchangeable copies of one
//!    template, as a helper Vapor Forge calls but never hooks may have; the
//!    offline scan requires every candidate to be code-equivalent to it.
//!
//! An operand is a target name or a nested recipe that locates one function.
//! A target located by code alone names its decoder and the targets it reads:
//! `{ decoder = "name", inputs = ["Name", …] }`.

use std::fmt;

/// A parsed TOML value, as far as target files use them.
#[derive(Clone, Debug, PartialEq)]
pub enum Value {
    String(String),
    Integer(i64),
    Boolean(bool),
    Array(Vec<Value>),
    /// Keys in the order written.
    Table(Vec<(String, Value)>),
}

impl Value {
    fn kind(&self) -> &'static str {
        match self {
            Self::String(_) => "a string",
            Self::Integer(_) => "an integer",
            Self::Boolean(_) => "a boolean",
            Self::Array(_) => "an array",
            Self::Table(_) => "a table",
        }
    }
}

/// Parse `text` as exactly one TOML value: a string, integer, boolean,
/// array or inline table on one line.
pub fn parse_value(text: &str) -> Result<Value, String> {
    let mut parser = Parser {
        text: text.as_bytes(),
        at: 0,
        values: 0,
    };
    let value = parser.value(0)?;
    parser.skip_space();
    if parser.at != parser.text.len() {
        return Err(format!(
            "unexpected {:?} after the value",
            &text[parser.at..]
        ));
    }
    Ok(value)
}

/// `line` up to a `#` that is not inside a string.
pub fn strip_inline_comment(line: &str) -> &str {
    #[derive(PartialEq)]
    enum State {
        Code,
        Basic,
        BasicEscape,
        Literal,
    }
    let mut state = State::Code;
    for (index, byte) in line.bytes().enumerate() {
        state = match (state, byte) {
            (State::Code, b'#') => return &line[..index],
            (State::Code, b'"') => State::Basic,
            (State::Code, b'\'') => State::Literal,
            (State::Basic, b'\\') => State::BasicEscape,
            (State::Basic, b'"') | (State::Literal, b'\'') => State::Code,
            (State::BasicEscape, _) => State::Basic,
            (state, _) => state,
        };
    }
    line
}

/// Nesting deeper than this is refused.
const MAX_DEPTH: usize = 8;
/// Bounds on one value, so the work an entry asks for stays small.
const MAX_VALUES: usize = 64;
const MAX_ARRAY_ITEMS: usize = 16;

struct Parser<'a> {
    text: &'a [u8],
    at: usize,
    /// Values read so far, nested ones included.
    values: usize,
}

impl Parser<'_> {
    fn peek(&self) -> Option<u8> {
        self.text.get(self.at).copied()
    }

    fn skip_space(&mut self) {
        while matches!(self.peek(), Some(b' ' | b'\t')) {
            self.at += 1;
        }
    }

    fn expect(&mut self, byte: u8) -> Result<(), String> {
        self.skip_space();
        if self.peek() == Some(byte) {
            self.at += 1;
            Ok(())
        } else {
            Err(format!(
                "expected {:?} at column {}",
                byte as char,
                self.at + 1
            ))
        }
    }

    fn value(&mut self, depth: usize) -> Result<Value, String> {
        if depth > MAX_DEPTH {
            return Err("values nest too deeply".to_owned());
        }
        self.values += 1;
        if self.values > MAX_VALUES {
            return Err(format!("more than {MAX_VALUES} values"));
        }
        self.skip_space();
        match self.peek() {
            Some(b'"') => self.basic_string().map(Value::String),
            Some(b'\'') => self.literal_string().map(Value::String),
            Some(b'[') => self.array(depth),
            Some(b'{') => self.table(depth),
            Some(b't' | b'f') => self.boolean(),
            Some(b'+' | b'-' | b'0'..=b'9') => self.integer(),
            Some(other) => Err(format!(
                "unexpected {:?} at column {}",
                other as char,
                self.at + 1
            )),
            None => Err("missing value".to_owned()),
        }
    }

    fn basic_string(&mut self) -> Result<String, String> {
        self.at += 1;
        let mut out = Vec::new();
        loop {
            let byte = self.peek().ok_or("unterminated string")?;
            self.at += 1;
            match byte {
                b'"' => break,
                b'\\' => {
                    let escape = self.peek().ok_or("unterminated string")?;
                    self.at += 1;
                    match escape {
                        b'b' => out.push(0x08),
                        b't' => out.push(b'\t'),
                        b'n' => out.push(b'\n'),
                        b'f' => out.push(0x0c),
                        b'r' => out.push(b'\r'),
                        b'"' => out.push(b'"'),
                        b'\\' => out.push(b'\\'),
                        b'u' | b'U' => {
                            let digits = if escape == b'u' { 4 } else { 8 };
                            let hex = self
                                .text
                                .get(self.at..self.at + digits)
                                .and_then(|hex| std::str::from_utf8(hex).ok())
                                .ok_or("truncated unicode escape")?;
                            let character = u32::from_str_radix(hex, 16)
                                .ok()
                                .and_then(char::from_u32)
                                .ok_or_else(|| format!("invalid unicode escape {hex:?}"))?;
                            self.at += digits;
                            let mut buffer = [0u8; 4];
                            out.extend_from_slice(character.encode_utf8(&mut buffer).as_bytes());
                        }
                        other => {
                            return Err(format!("invalid escape \\{}", other as char));
                        }
                    }
                }
                other => out.push(other),
            }
        }
        String::from_utf8(out).map_err(|_| "string is not UTF-8".to_owned())
    }

    fn literal_string(&mut self) -> Result<String, String> {
        self.at += 1;
        let start = self.at;
        let length = self.text[start..]
            .iter()
            .position(|&byte| byte == b'\'')
            .ok_or("unterminated string")?;
        self.at = start + length + 1;
        String::from_utf8(self.text[start..start + length].to_vec())
            .map_err(|_| "string is not UTF-8".to_owned())
    }

    fn word(&mut self) -> &str {
        let start = self.at;
        while matches!(
            self.peek(),
            Some(b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'_' | b'-' | b'+')
        ) {
            self.at += 1;
        }
        std::str::from_utf8(&self.text[start..self.at]).unwrap_or_default()
    }

    fn boolean(&mut self) -> Result<Value, String> {
        match self.word() {
            "true" => Ok(Value::Boolean(true)),
            "false" => Ok(Value::Boolean(false)),
            other => Err(format!("invalid value {other:?}")),
        }
    }

    fn integer(&mut self) -> Result<Value, String> {
        let word = self.word().to_owned();
        let digits = word.replace('_', "");
        let (negative, digits) = match digits.as_bytes().first() {
            Some(b'-') => (true, &digits[1..]),
            Some(b'+') => (false, &digits[1..]),
            _ => (false, digits.as_str()),
        };
        let magnitude = match digits.strip_prefix("0x") {
            Some(hex) => i64::from_str_radix(hex, 16),
            None => digits.parse::<i64>(),
        }
        .map_err(|_| format!("invalid integer {word:?}"))?;
        let value = if negative {
            magnitude.checked_neg()
        } else {
            Some(magnitude)
        };
        value
            .map(Value::Integer)
            .ok_or_else(|| format!("invalid integer {word:?}"))
    }

    fn array(&mut self, depth: usize) -> Result<Value, String> {
        self.at += 1;
        let mut items = Vec::new();
        loop {
            self.skip_space();
            if self.peek() == Some(b']') {
                self.at += 1;
                return Ok(Value::Array(items));
            }
            if items.len() == MAX_ARRAY_ITEMS {
                return Err(format!("array has more than {MAX_ARRAY_ITEMS} items"));
            }
            items.push(self.value(depth + 1)?);
            self.skip_space();
            match self.peek() {
                Some(b',') => self.at += 1,
                Some(b']') => {}
                _ => return Err(format!("expected ',' or ']' at column {}", self.at + 1)),
            }
        }
    }

    fn key(&mut self) -> Result<String, String> {
        self.skip_space();
        let key = match self.peek() {
            Some(b'"') => self.basic_string()?,
            Some(b'\'') => self.literal_string()?,
            _ => {
                let start = self.at;
                while matches!(
                    self.peek(),
                    Some(b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'_' | b'-')
                ) {
                    self.at += 1;
                }
                if start == self.at {
                    return Err(format!("expected a key at column {}", self.at + 1));
                }
                String::from_utf8(self.text[start..self.at].to_vec()).unwrap_or_default()
            }
        };
        self.skip_space();
        if self.peek() == Some(b'.') {
            return Err(format!("dotted key {key:?} in an inline table"));
        }
        Ok(key)
    }

    fn table(&mut self, depth: usize) -> Result<Value, String> {
        self.at += 1;
        let mut entries: Vec<(String, Value)> = Vec::new();
        self.skip_space();
        if self.peek() == Some(b'}') {
            self.at += 1;
            return Ok(Value::Table(entries));
        }
        loop {
            let key = self.key()?;
            self.expect(b'=')?;
            let value = self.value(depth + 1)?;
            if entries.iter().any(|(existing, _)| *existing == key) {
                return Err(format!("duplicate key {key:?}"));
            }
            entries.push((key, value));
            self.skip_space();
            match self.peek() {
                Some(b',') => self.at += 1,
                Some(b'}') => {
                    self.at += 1;
                    return Ok(Value::Table(entries));
                }
                _ => return Err(format!("expected ',' or '}}' at column {}", self.at + 1)),
            }
        }
    }
}

/// How a target is located.
#[derive(Clone, Debug, PartialEq)]
pub enum Locate {
    Recipe(Recipe),
    /// Located by the named code, which reads the `inputs` targets.
    Decoder {
        name: String,
        inputs: Vec<String>,
    },
    /// Located by the byte patterns of the target's `pattern` sections.
    Pattern,
}

/// Sources narrow the candidates, a map replaces them, filters keep some,
/// and the pick settles on one function.
#[derive(Clone, Debug, PartialEq)]
pub struct Recipe {
    pub sources: Vec<Source>,
    pub map: Option<Map>,
    pub filters: Vec<Filter>,
    pub pick: Pick,
}

#[derive(Clone, Debug, PartialEq)]
pub enum Source {
    Scope(String),
    StringRef(Vec<StringRef>),
    Impl(Implementation),
    ProxyMethod {
        interface: String,
        method: String,
        slot: Option<usize>,
    },
    Virtuals(String),
    VtableRef(String),
    Target(String),
    Calls(Vec<Operand>),
    CalleeOf {
        operand: Operand,
        depth: usize,
    },
    AllFunctions,
}

#[derive(Clone, Debug, PartialEq)]
pub enum StringRef {
    Text(String),
    Suffix(String),
}

#[derive(Clone, Debug, PartialEq)]
pub struct Implementation {
    pub class: String,
    pub interface: String,
    pub method: String,
    pub adjusts_this: bool,
}

/// One function: another target, or what a nested recipe locates.
#[derive(Clone, Debug, PartialEq)]
pub enum Operand {
    Target(String),
    Recipe(Box<Recipe>),
}

#[derive(Clone, Debug, PartialEq)]
pub enum Map {
    NthCall(usize),
    Via(String),
}

#[derive(Clone, Debug, PartialEq)]
pub enum Filter {
    ReadsArgs(Vec<u8>),
    Predicate(String),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Pick {
    Single,
    /// The candidate called from the most sites, by a clear margin.
    MostCallers,
    /// The lowest-addressed candidate, of copies the scan checks are
    /// code-equivalent.
    Lowest,
}

/// A value a body check reads from its target's entry in place of a built-in
/// one.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum CheckValue {
    Integer(u64),
    List(Vec<u64>),
}

/// Parse the value of a `check` key: an inline table whose values are
/// non-negative integers or arrays of them, as
/// `check = { has_bits = 0x10, sizes = [0xC8, 0x68] }`.
pub fn parse_check(text: &str) -> Result<Vec<(String, CheckValue)>, String> {
    let Value::Table(entries) = parse_value(text)? else {
        return Err("expected an inline table".to_owned());
    };
    let integer = |key: &str, value: &Value| match value {
        Value::Integer(value) => {
            u64::try_from(*value).map_err(|_| format!("{key}: negative value {value}"))
        }
        _ => Err(format!("{key}: expected an integer")),
    };
    entries
        .iter()
        .map(|(key, value)| {
            let value = match value {
                Value::Array(items) => CheckValue::List(
                    items
                        .iter()
                        .map(|item| integer(key, item))
                        .collect::<Result<_, _>>()?,
                ),
                value => CheckValue::Integer(integer(key, value)?),
            };
            Ok((key.clone(), value))
        })
        .collect()
}

/// Parse the value of a `locate` key.
pub fn parse_locate(text: &str) -> Result<Locate, String> {
    let value = parse_value(text)?;
    let Value::Table(entries) = value else {
        return Err(format!(
            "locate must be an inline table, not {}",
            value.kind()
        ));
    };
    if entries.iter().any(|(key, _)| key == "decoder") {
        return decoder(&entries).map(|(name, inputs)| Locate::Decoder { name, inputs });
    }
    recipe(&entries).map(Locate::Recipe)
}

fn decoder(entries: &[(String, Value)]) -> Result<(String, Vec<String>), String> {
    let mut name = None;
    let mut inputs = Vec::new();
    for (key, value) in entries {
        match key.as_str() {
            "decoder" => name = Some(string(key, value)?),
            "inputs" => inputs = strings(key, value)?,
            _ => return Err(format!("{key:?} does not apply to a decoder")),
        }
    }
    let name = name.unwrap_or_default();
    if name.is_empty() {
        return Err("decoder name is empty".to_owned());
    }
    Ok((name, inputs))
}

fn recipe(entries: &[(String, Value)]) -> Result<Recipe, String> {
    let mut sources = Vec::new();
    let mut map = None;
    let mut filters = Vec::new();
    let mut pick = Pick::Single;
    let mut depth = None;
    let mut callee_of = None;
    for (key, value) in entries {
        let source = match key.as_str() {
            "scope" => Source::Scope(string(key, value)?),
            "string_ref" => Source::StringRef(match value {
                Value::Array(items) => items
                    .iter()
                    .map(|item| string_ref(key, item))
                    .collect::<Result<_, _>>()?,
                single => vec![string_ref(key, single)?],
            }),
            "impl" => Source::Impl(implementation(value)?),
            "proxy_method" => proxy_method(value)?,
            "virtuals" => Source::Virtuals(string(key, value)?),
            "vtable_ref" => Source::VtableRef(string(key, value)?),
            "target" => Source::Target(string(key, value)?),
            "calls" => Source::Calls(match value {
                Value::Array(items) => items.iter().map(operand).collect::<Result<_, _>>()?,
                single => vec![operand(single)?],
            }),
            "callee_of" => {
                callee_of = Some(operand(value)?);
                continue;
            }
            "depth" => {
                depth = Some(count(key, value)?);
                continue;
            }
            "all_functions" => match value {
                Value::Boolean(true) => Source::AllFunctions,
                _ => return Err("all_functions must be true".to_owned()),
            },
            "nth_call" | "via" => {
                let step = if key == "nth_call" {
                    Map::NthCall(count(key, value)?)
                } else {
                    Map::Via(string(key, value)?)
                };
                if map.replace(step).is_some() {
                    return Err("a recipe has at most one of nth_call and via".to_owned());
                }
                continue;
            }
            "reads_args" => {
                let Value::Array(items) = value else {
                    return Err("reads_args must be an array".to_owned());
                };
                let arguments = items
                    .iter()
                    .map(|item| {
                        count(key, item).and_then(|argument| {
                            u8::try_from(argument)
                                .map_err(|_| format!("argument {argument} is out of range"))
                        })
                    })
                    .collect::<Result<_, _>>()?;
                filters.push(Filter::ReadsArgs(arguments));
                continue;
            }
            "predicate" => {
                filters.push(Filter::Predicate(string(key, value)?));
                continue;
            }
            "pick" => {
                pick = match string(key, value)?.as_str() {
                    "single" => Pick::Single,
                    "most_callers" => Pick::MostCallers,
                    "lowest" => Pick::Lowest,
                    other => return Err(format!("unknown pick {other:?}")),
                };
                continue;
            }
            other => return Err(format!("unknown recipe key {other:?}")),
        };
        sources.push(source);
    }
    match (callee_of, depth) {
        (Some(operand), depth) => {
            let depth = depth.unwrap_or(1);
            if !(1..=MAX_CALLEE_DEPTH).contains(&depth) {
                return Err(format!("depth must be from 1 to {MAX_CALLEE_DEPTH}"));
            }
            sources.push(Source::CalleeOf { operand, depth });
        }
        (None, Some(_)) => return Err("depth applies only to callee_of".to_owned()),
        (None, None) => {}
    }
    if sources.is_empty() {
        return Err("a recipe needs a source".to_owned());
    }
    Ok(Recipe {
        sources,
        map,
        filters,
        pick,
    })
}

/// The deepest call chain `callee_of` follows.
const MAX_CALLEE_DEPTH: usize = 8;

fn string(key: &str, value: &Value) -> Result<String, String> {
    match value {
        Value::String(text) if !text.is_empty() => Ok(text.clone()),
        Value::String(_) => Err(format!("{key} is empty")),
        other => Err(format!("{key} must be a string, not {}", other.kind())),
    }
}

fn strings(key: &str, value: &Value) -> Result<Vec<String>, String> {
    match value {
        Value::Array(items) => items.iter().map(|item| string(key, item)).collect(),
        other => Err(format!("{key} must be an array, not {}", other.kind())),
    }
}

fn count(key: &str, value: &Value) -> Result<usize, String> {
    match value {
        Value::Integer(number) => {
            usize::try_from(*number).map_err(|_| format!("{key} must not be negative"))
        }
        other => Err(format!("{key} must be an integer, not {}", other.kind())),
    }
}

fn fields<'a>(
    key: &str,
    value: &'a Value,
    allowed: &[&str],
) -> Result<&'a [(String, Value)], String> {
    let Value::Table(entries) = value else {
        return Err(format!("{key} must be a table, not {}", value.kind()));
    };
    if let Some((unknown, _)) = entries
        .iter()
        .find(|(field, _)| !allowed.contains(&field.as_str()))
    {
        return Err(format!("{key} has no field {unknown:?}"));
    }
    Ok(entries)
}

fn field<'a>(entries: &'a [(String, Value)], name: &str) -> Option<&'a Value> {
    entries
        .iter()
        .find(|(field, _)| field == name)
        .map(|(_, value)| value)
}

fn required(entries: &[(String, Value)], key: &str, name: &str) -> Result<String, String> {
    let value = field(entries, name).ok_or_else(|| format!("{key} needs {name}"))?;
    string(name, value)
}

fn string_ref(key: &str, value: &Value) -> Result<StringRef, String> {
    match value {
        Value::Table(_) => {
            let entries = fields(key, value, &["suffix"])?;
            Ok(StringRef::Suffix(required(entries, key, "suffix")?))
        }
        other => Ok(StringRef::Text(string(key, other)?)),
    }
}

fn implementation(value: &Value) -> Result<Implementation, String> {
    let entries = fields(
        "impl",
        value,
        &["class", "interface", "method", "adjusts_this"],
    )?;
    let adjusts_this = match field(entries, "adjusts_this") {
        None => false,
        Some(Value::Boolean(flag)) => *flag,
        Some(other) => {
            return Err(format!(
                "adjusts_this must be a boolean, not {}",
                other.kind()
            ))
        }
    };
    Ok(Implementation {
        class: required(entries, "impl", "class")?,
        interface: required(entries, "impl", "interface")?,
        method: required(entries, "impl", "method")?,
        adjusts_this,
    })
}

fn proxy_method(value: &Value) -> Result<Source, String> {
    let entries = fields("proxy_method", value, &["interface", "method", "slot"])?;
    Ok(Source::ProxyMethod {
        interface: required(entries, "proxy_method", "interface")?,
        method: required(entries, "proxy_method", "method")?,
        slot: field(entries, "slot")
            .map(|slot| count("slot", slot))
            .transpose()?,
    })
}

fn operand(value: &Value) -> Result<Operand, String> {
    match value {
        Value::String(_) => Ok(Operand::Target(string("operand", value)?)),
        Value::Table(entries) => Ok(Operand::Recipe(Box::new(recipe(entries)?))),
        other => Err(format!(
            "an operand is a target name or a recipe, not {}",
            other.kind()
        )),
    }
}

impl Locate {
    /// Targets this entry reads, each once, in the order written.
    pub fn dependencies(&self) -> Vec<&str> {
        let mut out = Vec::new();
        match self {
            Self::Decoder { inputs, .. } => out.extend(inputs.iter().map(String::as_str)),
            Self::Recipe(recipe) => recipe.collect_dependencies(&mut out),
            Self::Pattern => {}
        }
        let mut seen = std::collections::HashSet::new();
        out.retain(|name| seen.insert(*name));
        out
    }
}

impl Recipe {
    fn collect_dependencies<'a>(&'a self, out: &mut Vec<&'a str>) {
        for source in &self.sources {
            match source {
                Source::Target(name) => out.push(name),
                Source::Calls(operands) => {
                    for operand in operands {
                        operand.collect_dependencies(out);
                    }
                }
                Source::CalleeOf { operand, .. } => operand.collect_dependencies(out),
                _ => {}
            }
        }
    }
}

impl Operand {
    fn collect_dependencies<'a>(&'a self, out: &mut Vec<&'a str>) {
        match self {
            Self::Target(name) => out.push(name),
            Self::Recipe(recipe) => recipe.collect_dependencies(out),
        }
    }
}

/// A string as a TOML basic string.
struct Quoted<'a>(&'a str);

impl fmt::Display for Quoted<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("\"")?;
        for character in self.0.chars() {
            match character {
                '"' => f.write_str("\\\"")?,
                '\\' => f.write_str("\\\\")?,
                '\n' => f.write_str("\\n")?,
                '\t' => f.write_str("\\t")?,
                other => write!(f, "{other}")?,
            }
        }
        f.write_str("\"")
    }
}

fn list<T>(f: &mut fmt::Formatter<'_>, items: &[T], one: impl Fn(&T) -> String) -> fmt::Result {
    if let [item] = items {
        return f.write_str(&one(item));
    }
    let joined: Vec<String> = items.iter().map(one).collect();
    write!(f, "[{}]", joined.join(", "))
}

impl fmt::Display for StringRef {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Text(text) => write!(f, "{}", Quoted(text)),
            Self::Suffix(text) => write!(f, "{{ suffix = {} }}", Quoted(text)),
        }
    }
}

impl fmt::Display for Operand {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Target(name) => write!(f, "{}", Quoted(name)),
            Self::Recipe(recipe) => write!(f, "{recipe}"),
        }
    }
}

impl fmt::Display for Source {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Scope(text) => write!(f, "scope = {}", Quoted(text)),
            Self::StringRef(strings) => {
                f.write_str("string_ref = ")?;
                list(f, strings, ToString::to_string)
            }
            Self::Impl(implementation) => write!(
                f,
                "impl = {{ class = {}, interface = {}, method = {}{} }}",
                Quoted(&implementation.class),
                Quoted(&implementation.interface),
                Quoted(&implementation.method),
                if implementation.adjusts_this {
                    ", adjusts_this = true"
                } else {
                    ""
                }
            ),
            Self::ProxyMethod {
                interface,
                method,
                slot,
            } => {
                write!(
                    f,
                    "proxy_method = {{ interface = {}, method = {}",
                    Quoted(interface),
                    Quoted(method)
                )?;
                if let Some(slot) = slot {
                    write!(f, ", slot = {slot}")?;
                }
                f.write_str(" }")
            }
            Self::Virtuals(class) => write!(f, "virtuals = {}", Quoted(class)),
            Self::VtableRef(class) => write!(f, "vtable_ref = {}", Quoted(class)),
            Self::Target(name) => write!(f, "target = {}", Quoted(name)),
            Self::Calls(operands) => {
                f.write_str("calls = ")?;
                list(f, operands, ToString::to_string)
            }
            Self::CalleeOf { operand, depth } => {
                write!(f, "callee_of = {operand}")?;
                if *depth != 1 {
                    write!(f, ", depth = {depth}")?;
                }
                Ok(())
            }
            Self::AllFunctions => f.write_str("all_functions = true"),
        }
    }
}

impl fmt::Display for Map {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NthCall(index) => write!(f, "nth_call = {index}"),
            Self::Via(name) => write!(f, "via = {}", Quoted(name)),
        }
    }
}

impl fmt::Display for Filter {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ReadsArgs(arguments) => {
                let listed: Vec<String> = arguments.iter().map(ToString::to_string).collect();
                write!(f, "reads_args = [{}]", listed.join(", "))
            }
            Self::Predicate(name) => write!(f, "predicate = {}", Quoted(name)),
        }
    }
}

impl fmt::Display for Pick {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Single => f.write_str("pick = \"single\""),
            Self::MostCallers => f.write_str("pick = \"most_callers\""),
            Self::Lowest => f.write_str("pick = \"lowest\""),
        }
    }
}

impl fmt::Display for Recipe {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut steps: Vec<String> = self.sources.iter().map(ToString::to_string).collect();
        steps.extend(self.map.iter().map(ToString::to_string));
        steps.extend(self.filters.iter().map(ToString::to_string));
        if self.pick != Pick::Single {
            steps.push(self.pick.to_string());
        }
        write!(f, "{{ {} }}", steps.join(", "))
    }
}
