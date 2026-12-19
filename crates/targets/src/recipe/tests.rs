//! Recipe syntax, table checks and evaluation on a synthetic x86-64 image.

use super::syntax::{parse_locate, parse_value, strip_inline_comment, Value};
use super::*;

fn recipe(text: &str) -> Recipe {
    match parse_locate(text).unwrap() {
        Locate::Recipe(recipe) => recipe,
        other => panic!("not a recipe: {other:?}"),
    }
}

mod syntax_tests {
    use super::*;

    #[test]
    fn bounds_the_size_of_one_value() {
        let items = |count: usize| format!("[{}]", vec!["1"; count].join(","));
        assert!(parse_value(&items(16)).is_ok());
        assert!(parse_value(&items(17))
            .unwrap_err()
            .contains("more than 16 items"));

        let nested = format!("[{}]", vec![items(16); 4].join(","));
        assert!(parse_value(&nested)
            .unwrap_err()
            .contains("more than 64 values"));

        assert!(parse_value("--9223372036854775808").is_err());
    }

    #[test]
    fn parses_strings_integers_arrays_and_tables() {
        assert_eq!(
            parse_value(r#""a\\b\"c\u00e9""#).unwrap(),
            Value::String("a\\b\"c\u{e9}".to_owned())
        );
        assert_eq!(
            parse_value(r"'C:\path\%u'").unwrap(),
            Value::String(r"C:\path\%u".to_owned())
        );
        assert_eq!(parse_value("0x1f").unwrap(), Value::Integer(0x1f));
        assert_eq!(parse_value("-1_000").unwrap(), Value::Integer(-1000));
        assert_eq!(
            parse_value(r#"{ a = [1, "x", { b = true }], "c d" = false }"#).unwrap(),
            Value::Table(vec![
                (
                    "a".to_owned(),
                    Value::Array(vec![
                        Value::Integer(1),
                        Value::String("x".to_owned()),
                        Value::Table(vec![("b".to_owned(), Value::Boolean(true))]),
                    ])
                ),
                ("c d".to_owned(), Value::Boolean(false)),
            ])
        );
        for bad in [
            "{ a = 1, a = 2 }",
            "{ a.b = 1 }",
            "[1 2]",
            "\"open",
            "1 2",
            "{ a = }",
        ] {
            assert!(parse_value(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn comments_end_outside_strings_only() {
        assert_eq!(
            strip_inline_comment(r#"a = "x # y" # z"#),
            r#"a = "x # y" "#
        );
        assert_eq!(
            strip_inline_comment(r#"a = 'it"s # y' # z"#),
            r#"a = 'it"s # y' "#
        );
        assert_eq!(
            strip_inline_comment(r#"a = "\" # y" # z"#),
            r#"a = "\" # y" "#
        );
    }

    #[test]
    fn reads_every_recipe_key() {
        let parsed = recipe(
            r#"{ scope = "S", string_ref = ["a", { suffix = "\\b.cpp" }], impl = { class = "C", interface = "I", method = "M", adjusts_this = true }, proxy_method = { interface = "I", method = "M", slot = 3 }, virtuals = "C", vtable_ref = "D", target = "T", calls = ["U", { scope = "V" }], callee_of = "W", depth = 2, via = "rel", reads_args = [1, 2], predicate = "p", pick = "most_callers" }"#,
        );
        assert_eq!(parsed.sources.len(), 9);
        assert_eq!(
            parsed.sources.last(),
            Some(&Source::CalleeOf {
                operand: Operand::Target("W".to_owned()),
                depth: 2
            })
        );
        assert_eq!(parsed.map, Some(Map::Via("rel".to_owned())));
        assert_eq!(
            parsed.filters,
            [
                Filter::ReadsArgs(vec![1, 2]),
                Filter::Predicate("p".to_owned())
            ]
        );
        assert_eq!(parsed.pick, Pick::MostCallers);
        assert_eq!(
            Locate::Recipe(parsed.clone()).dependencies(),
            ["T", "U", "W"]
        );
        // The display is a recipe that parses back to the same recipe.
        assert_eq!(recipe(&parsed.to_string()), parsed);
    }

    #[test]
    fn reads_the_lowest_pick() {
        let parsed = recipe(r#"{ all_functions = true, predicate = "p", pick = "lowest" }"#);
        assert_eq!(parsed.pick, Pick::Lowest);
        assert_eq!(recipe(&parsed.to_string()), parsed);
    }

    #[test]
    fn reads_a_decoder() {
        assert_eq!(
            parse_locate(r#"{ decoder = "d", inputs = ["A", "B"] }"#).unwrap(),
            Locate::Decoder {
                name: "d".to_owned(),
                inputs: vec!["A".to_owned(), "B".to_owned()]
            }
        );
    }

    #[test]
    fn rejects_malformed_recipes() {
        for (text, expected) in [
            ("{ }", "needs a source"),
            ("{ reads_args = [1] }", "needs a source"),
            (r#"{ scope = "S", sideways = 1 }"#, "unknown recipe key"),
            (
                r#"{ scope = "S", depth = 2 }"#,
                "depth applies only to callee_of",
            ),
            (r#"{ callee_of = "S", depth = 0 }"#, "from 1 to 8"),
            (
                r#"{ callee_of = "S", depth = 9223372036854775807 }"#,
                "from 1 to 8",
            ),
            (r#"{ scope = "S", nth_call = 0, via = "v" }"#, "at most one"),
            (r#"{ scope = "S", pick = "first" }"#, "unknown pick"),
            (r#"{ scope = "" }"#, "is empty"),
            (
                r#"{ impl = { class = "C", interface = "I" } }"#,
                "needs method",
            ),
            (
                r#"{ impl = { class = "C", interface = "I", method = "M", x = 1 } }"#,
                "no field",
            ),
            (r#"{ calls = [1] }"#, "an operand"),
            (
                r#"{ decoder = "d", scope = "S" }"#,
                "does not apply to a decoder",
            ),
            (r#"{ scope = "S", reads_args = [256] }"#, "out of range"),
            (r#""S""#, "must be an inline table"),
        ] {
            let error = parse_locate(text).unwrap_err();
            assert!(error.contains(expected), "{text}: {error}");
        }
    }
}

mod table_tests {
    use super::*;

    const VOCABULARY: Vocabulary = Vocabulary {
        predicates: &["shape"],
        relations: &["related"],
        decoders: &[("layout", 1)],
    };

    fn entry(module: &str, name: &str, locate: &str) -> Entry {
        Entry {
            module: module.to_owned(),
            name: name.to_owned(),
            locate: parse_locate(locate).unwrap(),
            check: Default::default(),
        }
    }

    fn table(entries: Vec<Entry>) -> Result<Table, String> {
        Table::new(entries, &VOCABULARY)
    }

    #[test]
    fn orders_targets_after_their_dependencies() {
        let ordered = table(vec![
            entry("steamclient", "C", r#"{ calls = "B", via = "related" }"#),
            entry(
                "steamclient",
                "L",
                r#"{ decoder = "layout", inputs = ["C"] }"#,
            ),
            entry(
                "steamclient",
                "B",
                r#"{ callee_of = { calls = "A" }, predicate = "shape" }"#,
            ),
            entry("steamclient", "A", r#"{ scope = "A" }"#),
            entry("steamui", "A", r#"{ scope = "A" }"#),
        ])
        .unwrap();
        let names: Vec<(&str, &str)> = ordered
            .entries()
            .iter()
            .map(|entry| (entry.module.as_str(), entry.name.as_str()))
            .collect();
        assert_eq!(
            names,
            [
                ("steamclient", "A"),
                ("steamclient", "B"),
                ("steamclient", "C"),
                ("steamclient", "L"),
                ("steamui", "A"),
            ]
        );
        assert!(ordered.get("steamui", "A").is_some());
        assert!(ordered.get("steamui", "B").is_none());
    }

    #[test]
    fn rejects_cycles_and_unknown_names() {
        for (entries, expected) in [
            (
                vec![
                    entry("steamclient", "A", r#"{ calls = "B" }"#),
                    entry("steamclient", "B", r#"{ callee_of = "C" }"#),
                    entry("steamclient", "C", r#"{ target = "A" }"#),
                ],
                "depend on each other: A -> B -> C -> A",
            ),
            (
                vec![entry("steamclient", "A", r#"{ calls = "A" }"#)],
                "depend on each other: A -> A",
            ),
            (
                vec![entry("steamclient", "A", r#"{ calls = "Missing" }"#)],
                "does not declare",
            ),
            (
                vec![
                    entry("steamui", "B", r#"{ scope = "B" }"#),
                    entry("steamclient", "A", r#"{ calls = "B" }"#),
                ],
                "does not declare",
            ),
            (
                vec![
                    entry(
                        "steamclient",
                        "L",
                        r#"{ decoder = "layout", inputs = ["A"] }"#,
                    ),
                    entry("steamclient", "A", r#"{ target = "L" }"#),
                ],
                "a decoder locates",
            ),
            (
                vec![entry(
                    "steamclient",
                    "A",
                    r#"{ scope = "A", predicate = "related" }"#,
                )],
                "unknown predicate",
            ),
            (
                vec![entry(
                    "steamclient",
                    "A",
                    r#"{ calls = { scope = "A", via = "shape" } }"#,
                )],
                "unknown relation",
            ),
            (
                vec![entry("steamclient", "L", r#"{ decoder = "other" }"#)],
                "unknown decoder",
            ),
            (
                vec![entry("steamclient", "L", r#"{ decoder = "layout" }"#)],
                "reads 1 targets, not 0",
            ),
            (
                vec![
                    entry("steamclient", "A", r#"{ scope = "A" }"#),
                    entry("steamclient", "A", r#"{ scope = "B" }"#),
                ],
                "declared twice",
            ),
        ] {
            let error = table(entries).unwrap_err();
            assert!(error.contains(expected), "{error}");
        }
    }
}

#[cfg(any(feature = "runtime-semantic", feature = "tools"))]
mod eval_tests {
    use iced_x86::code_asm::*;
    use iced_x86::BlockEncoderOptions;

    use super::*;
    use crate::image::Image;

    const BASE: u64 = 0x1000;
    /// Functions calling the popular assertion helper; enough for a clear
    /// `most_callers` leader.
    const POPULAR_CALLERS: usize = 17;

    struct Sample {
        code: Vec<u8>,
        starts: Vec<u64>,
        at: Labels,
    }

    #[derive(Clone, Copy)]
    struct Labels {
        scope: u64,
        both: u64,
        one: u64,
        deep: u64,
        leaf: u64,
        suffix: u64,
        popular: u64,
    }

    /// `scope` opens a profiling scope; `twice` loads its name twice;
    /// `both` loads two strings and calls `leaf` then `one`; `one` loads the
    /// first string and calls `deep`, which calls `leaf`; `suffix` loads a
    /// source path; `popular` and `rare` share an assertion and differ in
    /// how many functions call them.
    fn sample() -> Sample {
        /// Place `label` here and record it as a function start.
        fn begin(a: &mut CodeAssembler, label: &mut CodeLabel, functions: &mut Vec<CodeLabel>) {
            a.set_label(label).unwrap();
            functions.push(*label);
        }
        let mut a = CodeAssembler::new(64).unwrap();
        let mut functions: Vec<CodeLabel> = Vec::new();
        let [mut scope, mut twice, mut both, mut one, mut deep, mut leaf, mut suffix, mut popular, mut rare, mut strings] =
            [(); 10].map(|()| a.create_label());
        let [mut scope_name, mut twice_name, mut first, mut second, mut path, mut assertion] =
            [(); 6].map(|()| a.create_label());

        begin(&mut a, &mut scope, &mut functions);
        a.push(rbp).unwrap();
        a.lea(rax, ptr(scope_name)).unwrap();
        a.call(leaf).unwrap();
        a.pop(rbp).unwrap();
        a.ret().unwrap();

        begin(&mut a, &mut twice, &mut functions);
        a.lea(rax, ptr(twice_name)).unwrap();
        a.lea(rcx, ptr(twice_name)).unwrap();
        a.ret().unwrap();

        begin(&mut a, &mut both, &mut functions);
        a.lea(rax, ptr(first)).unwrap();
        a.lea(rcx, ptr(second)).unwrap();
        a.call(leaf).unwrap();
        a.call(one).unwrap();
        a.ret().unwrap();

        begin(&mut a, &mut one, &mut functions);
        a.lea(rax, ptr(first)).unwrap();
        a.call(deep).unwrap();
        a.ret().unwrap();

        begin(&mut a, &mut deep, &mut functions);
        a.call(leaf).unwrap();
        a.ret().unwrap();

        begin(&mut a, &mut leaf, &mut functions);
        a.ret().unwrap();

        begin(&mut a, &mut suffix, &mut functions);
        a.lea(rax, ptr(path)).unwrap();
        a.ret().unwrap();

        begin(&mut a, &mut popular, &mut functions);
        a.lea(rax, ptr(assertion)).unwrap();
        a.ret().unwrap();

        begin(&mut a, &mut rare, &mut functions);
        a.lea(rax, ptr(assertion)).unwrap();
        a.ret().unwrap();

        for target in std::iter::repeat_n(popular, POPULAR_CALLERS).chain([rare]) {
            let mut caller = a.create_label();
            begin(&mut a, &mut caller, &mut functions);
            a.call(target).unwrap();
            a.ret().unwrap();
        }

        // The strings form their own region, so no function spans them.
        begin(&mut a, &mut strings, &mut functions);
        a.int3().unwrap();
        for (label, text) in [
            (&mut scope_name, "CTest::Run"),
            (&mut twice_name, "Twice"),
            (&mut first, "first"),
            (&mut second, "second"),
            (&mut path, "src\\unit.cpp"),
            (&mut assertion, "count > 0"),
        ] {
            a.set_label(label).unwrap();
            a.db(text.as_bytes()).unwrap();
            a.db(&[0]).unwrap();
        }

        let result = a
            .assemble_options(BASE, BlockEncoderOptions::RETURN_NEW_INSTRUCTION_OFFSETS)
            .unwrap();
        let at = |label: CodeLabel| result.label_ip(&label).unwrap();
        let mut starts: Vec<u64> = functions.iter().map(|&label| at(label)).collect();
        starts.sort_unstable();
        Sample {
            starts,
            at: Labels {
                scope: at(scope),
                both: at(both),
                one: at(one),
                deep: at(deep),
                leaf: at(leaf),
                suffix: at(suffix),
                popular: at(popular),
            },
            code: result.inner.code_buffer,
        }
    }

    struct TestHost<'a> {
        image: Image<'a>,
        at: Labels,
    }

    impl<'a> Host<'a> for TestHost<'a> {
        fn image(&self) -> &Image<'a> {
            &self.image
        }

        /// `one` reads arguments 1 and 2; nothing else reads any.
        fn reads_args(&self, function: u64, arguments: &[u8]) -> bool {
            function == self.at.one && arguments.iter().all(|&argument| argument <= 2)
        }

        fn adjusts_this(&self, _: u64, _: u64) -> bool {
            false
        }

        fn predicate(&self, name: &str, function: u64) -> bool {
            name == "is_deep" && function == self.at.deep
        }

        fn relation(&self, name: &str, function: u64, _: Option<u64>) -> Result<Vec<u64>, String> {
            match name {
                "both_to_leaf" if function == self.at.both => Ok(vec![self.at.leaf]),
                "both_to_leaf" => Err(format!("0x{function:x} is not both")),
                _ => Err(format!("unknown relation {name:?}")),
            }
        }
    }

    fn evaluate_in(host: &TestHost<'_>, text: &str) -> Result<u64, String> {
        let at = host.at;
        let resolved = move |name: &str| match name {
            "Both" => Ok(at.both),
            "Leaf" => Ok(at.leaf),
            other => Err(format!("{other} is unresolved")),
        };
        evaluate(host, &recipe(text), &resolved)
    }

    fn with_host(test: impl FnOnce(&TestHost<'_>)) {
        let sample = sample();
        let host = TestHost {
            image: Image::x86_64_for_tests(&sample.code, BASE, &[], &sample.starts),
            at: sample.at,
        };
        test(&host);
    }

    #[test]
    fn sources_narrow_to_one_function() {
        with_host(|host| {
            let at = host.at;
            for (text, expected) in [
                (r#"{ scope = "CTest::Run" }"#, at.scope),
                (r#"{ string_ref = ["first", "second"] }"#, at.both),
                (r#"{ string_ref = { suffix = "\\unit.cpp" } }"#, at.suffix),
                (r#"{ string_ref = "first", calls = "Leaf" }"#, at.both),
                (
                    r#"{ calls = { scope = "CTest::Run", nth_call = 0 }, string_ref = "first" }"#,
                    at.both,
                ),
                (r#"{ target = "Both", nth_call = 1 }"#, at.one),
                (
                    r#"{ callee_of = "Both", depth = 2, predicate = "is_deep" }"#,
                    at.deep,
                ),
                (
                    r#"{ callee_of = { string_ref = ["first", "second"] }, reads_args = [1, 2] }"#,
                    at.one,
                ),
                (r#"{ string_ref = "first", via = "both_to_leaf" }"#, at.leaf),
                (
                    r#"{ string_ref = "count > 0", pick = "most_callers" }"#,
                    at.popular,
                ),
                (
                    r#"{ all_functions = true, predicate = "is_deep" }"#,
                    at.deep,
                ),
            ] {
                assert_eq!(evaluate_in(host, text), Ok(expected), "{text}");
            }
        });
    }

    #[test]
    fn lowest_takes_the_first_candidate_and_the_scan_checks_the_copies() {
        with_host(|host| {
            let at = host.at;
            let text = r#"{ string_ref = "first", pick = "lowest" }"#;
            assert_eq!(evaluate_in(host, text), Ok(at.both.min(at.one)));
            let resolved = |name: &str| Err(format!("{name} is unresolved"));
            let chosen = at.both.min(at.one);
            let error = check_copies(host, &recipe(text), chosen, &resolved).unwrap_err();
            assert!(
                error.starts_with(&format!(
                    "copy 0x{:x} is not equivalent to 0x{chosen:x}: ",
                    at.both.max(at.one)
                )),
                "{error}"
            );
            // A single candidate is its own copy.
            let single = r#"{ string_ref = ["first", "second"], pick = "lowest" }"#;
            assert_eq!(
                check_copies(host, &recipe(single), at.both, &resolved),
                Ok(1)
            );
        });
    }

    #[test]
    fn errors_name_the_failing_step() {
        with_host(|host| {
            let at = host.at;
            for (text, expected) in [
                (r#"{ scope = "Twice" }"#.to_owned(), r#"scope = "Twice": no candidate"#.to_owned()),
                (
                    r#"{ scope = "CTest::Run", string_ref = "first" }"#.to_owned(),
                    r#"string_ref = "first": no candidate"#.to_owned(),
                ),
                (
                    r#"{ string_ref = "first" }"#.to_owned(),
                    format!(
                        r#"pick = "single": 2 candidates (0x{:x}, 0x{:x})"#,
                        at.both, at.one
                    ),
                ),
                (
                    r#"{ callee_of = "Both", predicate = "is_deep" }"#.to_owned(),
                    r#"predicate = "is_deep": no candidate"#.to_owned(),
                ),
                (
                    r#"{ string_ref = "first", reads_args = [3] }"#.to_owned(),
                    "reads_args = [3]: no candidate".to_owned(),
                ),
                (
                    r#"{ calls = "Missing" }"#.to_owned(),
                    r#"calls = "Missing": Missing is unresolved"#.to_owned(),
                ),
                (
                    r#"{ target = "Leaf", nth_call = 0 }"#.to_owned(),
                    format!("nth_call = 0: 0x{:x} makes 0 direct calls", at.leaf),
                ),
                (
                    r#"{ target = "Leaf", via = "both_to_leaf" }"#.to_owned(),
                    format!(r#"via = "both_to_leaf": 0x{:x} is not both"#, at.leaf),
                ),
                (
                    r#"{ string_ref = "count > 0", calls = { target = "Leaf" }, pick = "most_callers" }"#
                        .to_owned(),
                    r#"calls = { target = "Leaf" }: no candidate"#.to_owned(),
                ),
            ] {
                assert_eq!(evaluate_in(host, &text), Err(expected), "{text}");
            }
            // Three call sites lead: too few for most_callers to choose.
            let mut candidates = [at.one, at.deep, at.leaf];
            candidates.sort_unstable();
            assert_eq!(
                evaluate_in(
                    host,
                    r#"{ callee_of = "Both", depth = 2, pick = "most_callers" }"#
                ),
                Err(format!(
                    r#"pick = "most_callers": no clear leader among 3 candidates (0x{:x}, 0x{:x}, 0x{:x})"#,
                    candidates[0], candidates[1], candidates[2]
                ))
            );
        });
    }
}
