//! Tells the ways in which JavaScript is made hard to read.
//!
//! A program that hides code leaves marks of the way it works: names that no person
//! writes, text that is put together from small pieces or written as the codes of its
//! characters, a table from which the text is taken by number, and so on. Each of these
//! ways is a technique, and each technique is told by what is counted in the words of the
//! script, not by the name of the program that made it.
//!
//! The script is read into its words (names, texts, numbers and marks) and is not run.
//! What hides code is often a small part of a large script, so a long script is looked at
//! in stretches of 2,000 words, each of which starts 1,000 words after the one before. A
//! technique is noted when one stretch shows it.

use crate::document::DocumentFeatures;
use std::collections::{HashMap, HashSet};

/// The most words that are read from one script.
const MOST_WORDS: usize = 400_000;
/// The number of words in a stretch of a long script.
const STRETCH: usize = 2_000;
/// The least signs of JavaScript in a text that was unpacked.
const SIGNS_OF_UNPACKED: usize = 3;
/// The most bytes that a pattern (`/.../`) is read for.
const LONGEST_PATTERN: usize = 4_096;
/// The number of words from which the language of a script is told.
const WORDS_FOR_LANGUAGE: usize = 20_000;
/// The number of items from which a list is long.
const LONG_LIST: usize = 30;
/// The most scripts of one page that are looked at.
const MOST_SCRIPTS: usize = 200;

/// The techniques: the name of the indicator, what it says and its weight.
///
/// The weights were set from a count in 4,192 scripts that were sent to do harm and 5,468
/// ordinary scripts, and tried on as many of each that were not looked at. A technique that
/// ordinary scripts do not have (values that are not used, text in pieces, conditional
/// compilation) counts for much. One that the scripts of ordinary web sites have as well
/// (names made by a program, parts named as text, numbers as sums, the order of steps from a
/// list) counts for little.
const TECHNIQUES: &[(&str, &str, i64)] = &[
    (
        "js_made_names",
        "The names in a script are made by a program: they are numbers written as names or letters without sense, which hides what each name is for",
        1,
    ),
    (
        "js_text_in_pieces",
        "A script puts its text together from many small pieces, which keeps the words it uses from being found",
        7,
    ),
    (
        "js_text_as_codes",
        "A script writes its text as the codes of its characters, which keeps the words it uses from being read",
        3,
    ),
    (
        "js_text_from_table",
        "A script takes its text from a table by number, which keeps the words away from the places where they are used",
        5,
    ),
    (
        "js_without_letters",
        "A script is written with brackets, exclamation marks and plus signs and has no letters or digits (as JSFuck writes it): nothing in it can be read",
        4,
    ),
    (
        "js_members_as_text",
        "A script names the parts of objects as text in brackets where a person writes a dot and a name, as the programs that hide code do",
        1,
    ),
    (
        "js_order_from_list",
        "A script takes the order of its steps from a list of numbers (control-flow flattening), which hides the order in which it does things",
        1,
    ),
    (
        "js_numbers_as_sums",
        "A script writes its numbers as sums of other numbers, which hides the numbers it uses",
        1,
    ),
    (
        "js_runs_text_often",
        "A script runs text as code in many places, which keeps the code out of the script as it is written",
        5,
    ),
    (
        "js_unused_values",
        "A script writes texts and numbers that it does not use between those that it uses, which hides the ones that count",
        8,
    ),
    (
        "js_packed",
        "A script is for the most part one block of data that it unpacks and runs",
        3,
    ),
    (
        "js_conditional_compilation",
        "A script keeps code in a comment that only the script engine of Windows reads as code (conditional compilation), which hides the code from every other reader",
        6,
    ),
];

const NAMES: usize = 0;
const PIECES: usize = 1;
const CODES: usize = 2;
const TABLE: usize = 3;
const NO_LETTERS: usize = 4;
const MEMBERS: usize = 5;
const ORDER: usize = 6;
const SUMS: usize = 7;
const RUNS: usize = 8;
const UNUSED: usize = 9;
const PACKED: usize = 10;
const CONDITIONAL: usize = 11;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum Kind {
    Name,
    Keyword,
    Text,
    Template,
    Number,
    Pattern,
    Mark,
}

/// A word of a script. The text of a `Text` is what stands between its quotation marks.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Word<'a> {
    pub(crate) kind: Kind,
    pub(crate) text: &'a str,
    /// Where the word starts in the script.
    at: usize,
    /// Whether the word is the first on its line.
    pub(crate) first: bool,
}

impl Word<'_> {
    fn is(&self, kind: Kind, text: &str) -> bool {
        self.kind == kind && self.text == text
    }

    fn is_mark(&self, text: &str) -> bool {
        self.is(Kind::Mark, text)
    }
}

const KEYWORDS: &[&str] = &[
    "break",
    "case",
    "catch",
    "class",
    "const",
    "continue",
    "debugger",
    "default",
    "delete",
    "do",
    "else",
    "export",
    "extends",
    "false",
    "finally",
    "for",
    "function",
    "if",
    "import",
    "in",
    "instanceof",
    "let",
    "new",
    "null",
    "return",
    "super",
    "switch",
    "this",
    "throw",
    "true",
    "try",
    "typeof",
    "undefined",
    "var",
    "void",
    "while",
    "with",
    "yield",
];

/// The marks of more than one character, the longest first.
const MARKS: &[&str] = &[
    ">>>=", "...", "===", "!==", "**=", "<<=", ">>=", ">>>", "=>", "==", "!=", "<=", ">=", "&&",
    "||", "??", "?.", "++", "--", "+=", "-=", "*=", "/=", "%=", "&=", "|=", "^=", "<<", ">>", "**",
];

fn starts_name(byte: u8) -> bool {
    byte.is_ascii_alphabetic() || byte == b'_' || byte == b'$' || byte >= 0x80
}

fn in_name(byte: u8) -> bool {
    starts_name(byte) || byte.is_ascii_digit()
}

/// How many bytes a number takes that starts at `at`, or zero if none starts there.
fn number_length(bytes: &[u8], at: usize) -> usize {
    let digits = |from: usize, fits: fn(&u8) -> bool| {
        bytes[from.min(bytes.len())..]
            .iter()
            .take_while(|byte| fits(byte))
            .count()
    };
    if bytes[at] == b'0' && at + 1 < bytes.len() {
        let counted = match bytes[at + 1] {
            b'x' | b'X' => digits(at + 2, u8::is_ascii_hexdigit),
            b'b' | b'B' => digits(at + 2, |byte| matches!(byte, b'0' | b'1')),
            b'o' | b'O' => digits(at + 2, |byte| (b'0'..=b'7').contains(byte)),
            _ => 0,
        };
        if counted > 0 {
            return 2 + counted;
        }
    }
    let mut end = at;
    if bytes[at].is_ascii_digit() {
        end += digits(end, u8::is_ascii_digit);
        if bytes.get(end) == Some(&b'.') {
            end += 1;
            end += digits(end, u8::is_ascii_digit);
        }
    } else if bytes[at] == b'.' && bytes.get(at + 1).is_some_and(u8::is_ascii_digit) {
        end += 1;
        end += digits(end, u8::is_ascii_digit);
    } else {
        return 0;
    }
    if matches!(bytes.get(end), Some(b'e' | b'E')) {
        let mut power = end + 1;
        if matches!(bytes.get(power), Some(b'+' | b'-')) {
            power += 1;
        }
        let counted = digits(power, u8::is_ascii_digit);
        if counted > 0 {
            end = power + counted;
        }
    }
    end - at
}

/// The words of a script. Comments are left out, but for those that the script engine of
/// Windows reads as code.
pub(crate) fn words(text: &str) -> Vec<Word<'_>> {
    words_up_to(text, MOST_WORDS)
}

/// The first words of a script, `most` of them at most.
fn words_up_to(text: &str, most: usize) -> Vec<Word<'_>> {
    let bytes = text.as_bytes();
    let size = bytes.len();
    let mut found: Vec<Word> = Vec::new();
    let mut at = 0;
    let mut first = true;
    // A cut is made only where a character starts
    let cut = |from: usize, to: usize| {
        let mut to = to.min(size);
        while !text.is_char_boundary(to) {
            to += 1;
        }
        &text[from.min(to)..to]
    };
    while at < size && found.len() < most {
        let byte = bytes[at];
        if byte == b'\n' {
            first = true;
            at += 1;
            continue;
        }
        if byte.is_ascii_whitespace() {
            at += 1;
            continue;
        }
        if byte >= 0x80 {
            let character = text[at..].chars().next().unwrap_or(' ');
            if character.is_whitespace() || character == '\u{feff}' {
                first |= matches!(character, '\u{2028}' | '\u{2029}');
                at += character.len_utf8();
                continue;
            }
        }
        let rest = &bytes[at..];
        if rest.starts_with(b"//") {
            at += rest
                .iter()
                .position(|byte| *byte == b'\n')
                .unwrap_or(rest.len());
            continue;
        }
        if rest.starts_with(b"/*") {
            // Conditional compilation: JScript reads such a comment as code
            if rest.starts_with(b"/*@cc_on") {
                at += 8;
                continue;
            }
            if rest.starts_with(b"/*@if") {
                at += 2;
                continue;
            }
            let end = text[at + 2..]
                .find("*/")
                .map_or(size, |end| at + 2 + end + 2);
            first |= bytes[at..end].contains(&b'\n');
            at = end;
            continue;
        }
        macro_rules! word {
            ($kind:expr, $from:expr, $to:expr) => {{
                found.push(Word {
                    kind: $kind,
                    text: cut($from, $to),
                    at,
                    first,
                });
                first = false;
            }};
        }
        if byte == b'"' || byte == b'\'' {
            let mut end = at + 1;
            while end < size && bytes[end] != byte && bytes[end] != b'\n' {
                end += if bytes[end] == b'\\' { 2 } else { 1 };
            }
            word!(Kind::Text, at + 1, end);
            at = end.min(size) + 1;
            continue;
        }
        if byte == b'`' {
            let mut end = at + 1;
            while end < size && bytes[end] != b'`' {
                end += if bytes[end] == b'\\' { 2 } else { 1 };
            }
            word!(Kind::Template, at + 1, end);
            at = end.min(size) + 1;
            continue;
        }
        if starts_name(byte) {
            let end = at + rest.iter().take_while(|byte| in_name(**byte)).count();
            let name = &text[at..end];
            let kind = match KEYWORDS.binary_search(&name) {
                Ok(_) => Kind::Keyword,
                Err(_) => Kind::Name,
            };
            word!(kind, at, end);
            at = end;
            continue;
        }
        let length = number_length(bytes, at);
        if length > 0 {
            word!(Kind::Number, at, at + length);
            at += length;
            continue;
        }
        if byte == b'/' {
            // A pattern stands where a value is expected. After a value the mark divides
            let after_value = found.last().is_some_and(|last| {
                matches!(
                    last.kind,
                    Kind::Name | Kind::Number | Kind::Text | Kind::Template | Kind::Pattern
                ) || matches!(last.text, ")" | "]" | "}")
                    || (last.kind == Kind::Keyword
                        && matches!(last.text, "this" | "true" | "false" | "null" | "super"))
            });
            if !after_value {
                let mut end = at + 1;
                let mut in_set = false;
                // A pattern is short. The bound keeps a line of many marks from being read
                // again and again to its end
                let last = size.min(at + LONGEST_PATTERN);
                while end < last && bytes[end] != b'\n' {
                    match bytes[end] {
                        b'\\' => end += 1,
                        b'[' => in_set = true,
                        b']' => in_set = false,
                        b'/' if !in_set => break,
                        _ => {}
                    }
                    end += 1;
                }
                if end < last && bytes[end] == b'/' {
                    end += 1;
                    end += bytes[end..]
                        .iter()
                        .take_while(|byte| byte.is_ascii_alphabetic())
                        .count();
                    word!(Kind::Pattern, at, end);
                    at = end;
                    continue;
                }
            }
        }
        if let Some(mark) = MARKS.iter().find(|mark| rest.starts_with(mark.as_bytes())) {
            word!(Kind::Mark, at, at + mark.len());
            at += mark.len();
            continue;
        }
        if b"{}()[];,<>+-*/%&|^!~?:=.@#".contains(&byte) {
            word!(Kind::Mark, at, at + 1);
        }
        at += 1;
    }
    found
}

/// How many characters of a text are written as their codes (`\x41`, `\u0041`, `\101`),
/// and how many bytes these codes take.
fn codes(text: &str) -> (usize, usize) {
    let bytes = text.as_bytes();
    let hex = |from: usize, count: usize| {
        bytes.len() >= from + count && bytes[from..from + count].iter().all(u8::is_ascii_hexdigit)
    };
    let (mut count, mut length, mut at) = (0, 0, 0);
    while at + 2 < bytes.len() {
        let taken = match (bytes[at], bytes[at + 1]) {
            (b'\\', b'x') if hex(at + 2, 2) => 4,
            (b'\\', b'u') if hex(at + 2, 4) => 6,
            (b'\\', b'0'..=b'7') => {
                let digits = bytes[at + 1..]
                    .iter()
                    .take(3)
                    .take_while(|byte| (b'0'..=b'7').contains(*byte))
                    .count();
                match digits {
                    0 | 1 => 0,
                    digits => 1 + digits,
                }
            }
            _ => 0,
        };
        if taken > 0 {
            count += 1;
            length += taken;
            at += taken;
        } else {
            at += 1;
        }
    }
    (count, length)
}

const VOWELS: &str = "aeiouAEIOU";

/// What kind of name a name is.
#[derive(Clone, Copy, Default)]
struct NameKind {
    /// A number written as a name, as `_0x3fa2`.
    number: bool,
    /// A name of characters that look the same, as `OO0O0`.
    alike: bool,
    /// A name of four or more characters that is not written in capital letters only.
    counted: bool,
    /// A name with next to no vowels.
    without_vowels: bool,
    /// A name in which small and capital letters change again and again.
    mixed: bool,
}

fn name_kind(name: &str) -> NameKind {
    let bytes = name.as_bytes();
    let all_hex = |from: usize, least: usize, small: bool| {
        let rest = &bytes[from.min(bytes.len())..];
        rest.len() >= least
            && rest.iter().all(|byte| match small {
                true => byte.is_ascii_digit() || (b'a'..=b'f').contains(byte),
                false => byte.is_ascii_hexdigit(),
            })
    };
    let start = usize::from(bytes.first() == Some(&b'_'));
    let number = match &bytes[start..] {
        [b'0', b'x', ..] => all_hex(start + 2, 3, false) || (start == 1 && all_hex(3, 1, true)),
        [b'$', b'_', ..] => all_hex(start + 2, 3, false),
        [b'$', ..] => all_hex(start + 1, 3, false),
        _ => false,
    };
    let length = name.chars().count();
    let made_of = |set: &str| name.chars().all(|character| set.contains(character));
    let alike = length >= 5 && (made_of("oO0") || made_of("lI1") || made_of("_$"));
    let has_small = name.chars().any(char::is_lowercase);
    let has_capital = name.chars().any(char::is_uppercase);
    let counted = length >= 4 && (has_small || !has_capital);
    let letters = name.chars().filter(|character| character.is_alphabetic());
    let vowels = letters
        .clone()
        .filter(|character| VOWELS.contains(*character))
        .count();
    let letters = letters.count();
    let characters: Vec<char> = name.chars().collect();
    let changes = characters
        .windows(2)
        .filter(|pair| {
            pair[0].is_alphabetic()
                && pair[1].is_alphabetic()
                && pair[0].is_lowercase() != pair[1].is_lowercase()
        })
        .count();
    NameKind {
        number,
        alike,
        counted,
        without_vowels: counted && letters >= 4 && vowels * 5 <= letters,
        mixed: counted && changes >= 3 && changes * 20 >= length * 9,
    }
}

/// Whether a text is the order of the steps of a flattened script: the numbers from zero
/// up, each once, in an order that is not theirs, with bars between them (`3|1|0|2`).
fn is_order(text: &str) -> bool {
    if text.len() > 400 || !text.contains('|') {
        return false;
    }
    let mut numbers = Vec::new();
    for part in text.split('|') {
        match part.parse::<usize>() {
            Ok(number) if !part.is_empty() && part.len() <= 3 => numbers.push(number),
            _ => return false,
        }
    }
    let mut sorted = numbers.clone();
    sorted.sort_unstable();
    numbers.len() >= 3 && sorted.iter().copied().eq(0..numbers.len()) && sorted != numbers
}

/// What is counted in a stretch of a script.
#[derive(Default)]
struct Counts<'a> {
    words: usize,
    texts: usize,
    text_bytes: usize,
    coded_texts: usize,
    code_bytes: usize,
    number_names: usize,
    alike_names: usize,
    counted_names: usize,
    odd_names: usize,
    numbers: usize,
    hex_numbers: usize,
    small_joins: usize,
    additions: usize,
    small_additions: usize,
    small_values: usize,
    name_joins: usize,
    built_members: usize,
    /// The items of all lists of 30 items or more.
    list_items: usize,
    small_returns: usize,
    unused: usize,
    /// Reads by number of a name that was given a long list.
    table_reads: usize,
    /// Calls of a plain name with one number written in hexadecimal.
    number_calls: usize,
    picked_from_list: usize,
    joined_from_table: usize,
    set_by_number: usize,
    six_marks: usize,
    members_as_text: usize,
    members_by_dot: usize,
    orders: usize,
    sums: usize,
    runs: usize,
    from_codes: usize,
    // What is shown as evidence
    names_shown: Vec<&'a str>,
    join_shown: Option<(&'a str, &'a str)>,
    coded_shown: Option<&'a str>,
    member_shown: Option<&'a str>,
    order_shown: Option<&'a str>,
    sum_shown: Option<(&'a str, &'a str, &'a str)>,
    unused_shown: Option<(&'a str, &'a str)>,
}

/// The names that are given a long list (`var table = ["...", ...]`), from which text
/// can be taken by number.
fn tables<'a>(words: &[Word<'a>]) -> HashSet<&'a str> {
    let mut found = HashSet::new();
    // For every open bracket or parenthesis: the name it is given to, and its commas
    let mut open: Vec<(Option<&str>, usize)> = Vec::new();
    for (at, word) in words.iter().enumerate() {
        if word.kind != Kind::Mark {
            continue;
        }
        match word.text {
            "[" | "(" => {
                // name = [ ... ], name = Array( ... ) and name = new Array( ... )
                let mut before = at;
                if word.text == "(" {
                    let array = at >= 1 && words[at - 1].is(Kind::Name, "Array");
                    before = match array {
                        true if at >= 2 && words[at - 2].is(Kind::Keyword, "new") => at - 2,
                        true => at - 1,
                        false => 0,
                    };
                }
                let name = (before >= 2
                    && words[before - 1].is_mark("=")
                    && words[before - 2].kind == Kind::Name)
                    .then(|| words[before - 2].text);
                open.push((name, 0));
            }
            "]" | ")" => {
                if let Some((Some(name), commas)) = open.pop() {
                    if commas + 1 >= LONG_LIST {
                        found.insert(name);
                    }
                }
            }
            "," => {
                if let Some(last) = open.last_mut() {
                    last.1 += 1;
                }
            }
            _ => {}
        }
    }
    found
}

fn counted<'a>(
    words: &[Word<'a>],
    kinds: &HashMap<&'a str, NameKind>,
    tables: &HashSet<&'a str>,
) -> Counts<'a> {
    let mut counts = Counts {
        words: words.len(),
        ..Counts::default()
    };
    let mut seen: HashSet<&str> = HashSet::new();
    // For every open bracket: whether it starts a list, and the commas in it
    let mut brackets: Vec<(bool, usize)> = Vec::new();
    // For every open parenthesis: whether it is that of `Array(`, the commas in it, and the
    // number of open brackets where it stands
    let mut parentheses: Vec<(bool, usize, usize)> = Vec::new();
    let total = words.len();
    let kind_at = |at: usize| words.get(at).map(|word| word.kind);
    let mark_at = |at: usize, mark: &str| words.get(at).is_some_and(|word| word.is_mark(mark));
    for (at, word) in words.iter().enumerate() {
        let before = at.checked_sub(1).map(|before| &words[before]);
        let before_kind = before.map(|word| word.kind);
        let after_kind = kind_at(at + 1);
        match word.kind {
            Kind::Name => {
                if seen.insert(word.text) {
                    let kind = kinds.get(word.text).copied().unwrap_or_default();
                    counts.number_names += usize::from(kind.number);
                    counts.alike_names += usize::from(kind.alike);
                    counts.counted_names += usize::from(kind.counted);
                    counts.odd_names += usize::from(kind.without_vowels) + usize::from(kind.mixed);
                    let odd = kind.number || kind.alike || kind.without_vowels || kind.mixed;
                    if odd && counts.names_shown.len() < 3 {
                        counts.names_shown.push(word.text);
                    }
                }
            }
            Kind::Text => {
                counts.texts += 1;
                counts.text_bytes += word.text.len();
                let (count, length) = codes(word.text);
                counts.code_bytes += length;
                if count >= 2 && count * 5 >= word.text.len() {
                    counts.coded_texts += 1;
                    counts.coded_shown.get_or_insert(word.text);
                }
                if is_order(word.text) {
                    counts.orders += 1;
                    counts.order_shown.get_or_insert(word.text);
                }
            }
            // { return "pie"; }: a function that is there only to hold a small piece of text
            Kind::Keyword if word.text == "return" => {
                let closes = mark_at(at + 2, "}") || (mark_at(at + 2, ";") && mark_at(at + 3, "}"));
                if before.is_some_and(|before| before.is_mark("{"))
                    && after_kind == Some(Kind::Text)
                    && words[at + 1].text.len() <= 8
                    && closes
                {
                    counts.small_returns += 1;
                }
            }
            Kind::Number => {
                counts.numbers += 1;
                let bytes = word.text.as_bytes();
                counts.hex_numbers +=
                    usize::from(bytes.len() > 2 && matches!(bytes[1], b'x' | b'X'));
            }
            _ => {}
        }
        if matches!(word.kind, Kind::Name | Kind::Keyword | Kind::Text) {
            match word.text {
                "eval" | "Function" | "execScript" => counts.runs += 1,
                "fromCharCode" => counts.from_codes += 1,
                _ => {}
            }
        }
        if word.kind != Kind::Mark {
            continue;
        }
        if word.text.bytes().all(|byte| b"[]()!+".contains(&byte)) {
            counts.six_marks += 1;
        }
        let number_between = before_kind == Some(Kind::Number) && after_kind == Some(Kind::Number);
        match word.text {
            "+" => {
                if before_kind == Some(Kind::Text) && after_kind == Some(Kind::Text) {
                    let (left, right) = (words[at - 1].text, words[at + 1].text);
                    if left.len() <= 8 && right.len() <= 8 {
                        counts.small_joins += 1;
                        counts.join_shown.get_or_insert((left, right));
                    }
                }
                if before_kind == Some(Kind::Name) && after_kind == Some(Kind::Name) {
                    counts.name_joins += 1;
                }
                // X[1] + X[2]: text that is put together from one table by numbers
                if at >= 4
                    && at + 4 < total
                    && mark_at(at - 1, "]")
                    && kind_at(at - 2) == Some(Kind::Number)
                    && mark_at(at - 3, "[")
                    && kind_at(at - 4) == Some(Kind::Name)
                    && words[at + 1].is(Kind::Name, words[at - 4].text)
                    && mark_at(at + 2, "[")
                    && kind_at(at + 3) == Some(Kind::Number)
                    && mark_at(at + 4, "]")
                {
                    counts.joined_from_table += 1;
                }
            }
            "." => {
                if matches!(after_kind, Some(Kind::Name | Kind::Keyword)) {
                    counts.members_by_dot += 1;
                }
            }
            "[" => {
                // What stands before decides: a part of an object is read, or a list starts
                let reads = before.is_some_and(|before| {
                    matches!(before.kind, Kind::Name | Kind::Text)
                        || matches!(before.text, ")" | "]")
                        || before.is(Kind::Keyword, "this")
                });
                if reads && mark_at(at + 2, "]") {
                    match after_kind {
                        Some(Kind::Text) => {
                            counts.members_as_text += 1;
                            counts.member_shown.get_or_insert(words[at + 1].text);
                        }
                        Some(Kind::Number) => {
                            let table = before.is_some_and(|before| {
                                before.kind == Kind::Name && tables.contains(before.text)
                            });
                            counts.table_reads += usize::from(table);
                        }
                        _ => {}
                    }
                }
                brackets.push((!reads, 0));
            }
            "]" => {
                if let Some((is_list, commas)) = brackets.pop() {
                    if is_list {
                        if commas + 1 >= LONG_LIST {
                            counts.list_items += commas + 1;
                        }
                        if mark_at(at + 1, "[")
                            && kind_at(at + 2) == Some(Kind::Number)
                            && mark_at(at + 3, "]")
                        {
                            counts.picked_from_list += 1;
                        }
                    }
                }
                // ["Activ" + "eXObject"]: the name of a part, written in two pieces
                if at >= 3
                    && before_kind == Some(Kind::Text)
                    && mark_at(at - 2, "+")
                    && kind_at(at - 3) == Some(Kind::Text)
                {
                    counts.built_members += 1;
                }
            }
            "(" => {
                parentheses.push((
                    before.is_some_and(|before| before.is(Kind::Name, "Array")),
                    0,
                    brackets.len(),
                ));
                // name(0x1f) and name(0x1f, "key"): text is asked for by its number
                let hexadecimal = words.get(at + 1).is_some_and(|next| {
                    next.kind == Kind::Number
                        && next.text.len() > 2
                        && next.text[..2].eq_ignore_ascii_case("0x")
                });
                let alone = mark_at(at + 2, ")")
                    || (mark_at(at + 2, ",")
                        && kind_at(at + 3) == Some(Kind::Text)
                        && mark_at(at + 4, ")"));
                if before_kind == Some(Kind::Name)
                    && !(at >= 2 && mark_at(at - 2, "."))
                    && hexadecimal
                    && alone
                {
                    counts.number_calls += 1;
                }
                // ("one", "two", used): parentheses that are not those of a call, in which
                // only the last value counts
                let groups = before.is_none_or(|before| {
                    before.kind == Kind::Mark && !matches!(before.text, ")" | "]" | "}")
                });
                let written = |kind: Option<Kind>| matches!(kind, Some(Kind::Text | Kind::Number));
                if groups && written(after_kind) && mark_at(at + 2, ",") && written(kind_at(at + 3))
                {
                    counts.unused += 1;
                    counts
                        .unused_shown
                        .get_or_insert((words[at + 1].text, words[at + 3].text));
                }
            }
            ")" => {
                if let Some((true, commas, _)) = parentheses.pop() {
                    if commas + 1 >= LONG_LIST {
                        counts.list_items += commas + 1;
                    }
                }
            }
            "," => match parentheses.last_mut() {
                Some(open) if open.2 == brackets.len() => open.1 += 1,
                _ => {
                    if let Some(open) = brackets.last_mut() {
                        open.1 += 1;
                    }
                }
            },
            "=" => {
                if before_kind == Some(Kind::Name)
                    && after_kind == Some(Kind::Text)
                    && words[at + 1].text.len() <= 8
                {
                    counts.small_values += 1;
                }
                if at >= 4
                    && mark_at(at - 1, "]")
                    && kind_at(at - 2) == Some(Kind::Number)
                    && mark_at(at - 3, "[")
                    && after_kind == Some(Kind::Text)
                    && words[at + 1].text.len() <= 4
                {
                    counts.set_by_number += 1;
                }
            }
            "+=" if after_kind == Some(Kind::Text) => {
                counts.additions += 1;
                counts.small_additions += usize::from(words[at + 1].text.len() <= 6);
            }
            _ => {}
        }
        if number_between
            && matches!(
                word.text,
                "+" | "^" | "*" | "-" | "/" | "|" | "&" | "%" | "<<" | ">>"
            )
        {
            counts.sums += 1;
            counts
                .sum_shown
                .get_or_insert((words[at - 1].text, word.text, words[at + 1].text));
        }
    }
    counts
}

/// The start of a text for the evidence.
fn shown(text: &str) -> String {
    let start: String = text.chars().take(32).collect();
    match start.len() < text.len() {
        true => format!("{start}..."),
        false => start,
    }
}

/// The techniques that a stretch of a script shows, each with what is said as evidence.
fn in_stretch(counts: &Counts, has_long_list: bool) -> Vec<(usize, String)> {
    let mut found = Vec::new();
    let words = counts.words;

    let odd_share = counts.counted_names >= 12 && counts.odd_names * 20 >= counts.counted_names * 7;
    if counts.number_names >= 5 || counts.alike_names >= 5 || odd_share {
        let many = match (counts.number_names >= 5, counts.alike_names >= 5) {
            (true, _) => format!("{} names are numbers", counts.number_names),
            (_, true) => format!(
                "{} names are made of characters that look the same",
                counts.alike_names
            ),
            _ => format!(
                "{} of {} names are letters without sense",
                counts.odd_names.min(counts.counted_names),
                counts.counted_names
            ),
        };
        found.push((
            NAMES,
            format!("{many}, such as {}", counts.names_shown.join(", ")),
        ));
    }

    if counts.small_joins >= 10 && counts.small_joins * 100 >= words {
        let example = counts
            .join_shown
            .map(|(left, right)| format!(", such as \"{}\" + \"{}\"", shown(left), shown(right)))
            .unwrap_or_default();
        found.push((
            PIECES,
            format!("{} joins of two small texts{example}", counts.small_joins),
        ));
    } else if counts.small_additions >= 20
        && counts.small_additions * 10 >= counts.additions * 7
        && counts.small_additions * 100 >= words
    {
        found.push((
            PIECES,
            format!(
                "text is added to in {} small pieces",
                counts.small_additions
            ),
        ));
    } else if counts.small_values >= 15
        && counts.name_joins >= 15
        && counts.small_values * 40 >= words
    {
        found.push((
            PIECES,
            format!(
                "{} names are given small pieces of text, and names are joined {} times",
                counts.small_values, counts.name_joins
            ),
        ));
    } else if counts.small_returns >= 15 && counts.small_returns * 40 >= words {
        found.push((
            PIECES,
            format!(
                "{} functions do nothing but give back a small piece of text",
                counts.small_returns
            ),
        ));
    } else if counts.built_members >= 3 {
        found.push((
            PIECES,
            format!(
                "the names of {} parts of objects are written in two pieces",
                counts.built_members
            ),
        ));
    }

    let many_coded = counts.coded_texts >= 5 && counts.coded_texts * 10 >= counts.texts * 3;
    if many_coded || (counts.code_bytes >= 200 && counts.code_bytes * 2 >= counts.text_bytes) {
        let example = counts
            .coded_shown
            .map(|text| format!(", such as {}", shown(text)))
            .unwrap_or_default();
        found.push((
            CODES,
            format!(
                "{} of {} texts are written as codes{example}",
                counts.coded_texts, counts.texts
            ),
        ));
    }

    let often = |count: usize| count >= 20 && count * 50 >= words;
    if often(counts.table_reads) {
        found.push((
            TABLE,
            format!(
                "a name that is given a long list is read by number {} times",
                counts.table_reads
            ),
        ));
    } else if has_long_list && often(counts.number_calls) {
        found.push((
            TABLE,
            format!(
                "the script has a long list, and text is asked for by its number {} times",
                counts.number_calls
            ),
        ));
    } else if counts.picked_from_list >= 5 && counts.picked_from_list * 300 >= words {
        found.push((
            TABLE,
            format!(
                "a text is picked by number from a list written in its place {} times",
                counts.picked_from_list
            ),
        ));
    } else if counts.joined_from_table >= 20 || counts.set_by_number >= 20 {
        found.push((
            TABLE,
            format!(
                "text is joined from the parts of one table {} times",
                counts.joined_from_table.max(counts.set_by_number)
            ),
        ));
    }

    if words >= 200 && counts.six_marks * 10 >= words * 9 {
        found.push((
            NO_LETTERS,
            format!(
                "{} of {words} words are brackets, exclamation marks and plus signs",
                counts.six_marks
            ),
        ));
    }

    if counts.members_as_text >= 15 && counts.members_as_text >= 4 * counts.members_by_dot {
        let example = counts
            .member_shown
            .map(|text| format!(", such as [\"{}\"]", shown(text)))
            .unwrap_or_default();
        found.push((
            MEMBERS,
            format!(
                "{} parts of objects are named as text and {} with a dot{example}",
                counts.members_as_text, counts.members_by_dot
            ),
        ));
    }

    if let Some(order) = counts.order_shown {
        found.push((ORDER, format!("the order {}", shown(order))));
    }

    if counts.sums >= 20 && counts.sums * 4 >= counts.numbers {
        let example = counts
            .sum_shown
            .map(|(left, mark, right)| format!(", such as {left}{mark}{right}"))
            .unwrap_or_default();
        found.push((
            SUMS,
            format!("{} sums of two written numbers{example}", counts.sums),
        ));
    }

    if counts.runs >= 8 && counts.runs * 150 >= words {
        found.push((
            RUNS,
            format!("eval or Function is named {} times", counts.runs),
        ));
    }

    if counts.unused >= 5 {
        let example = counts
            .unused_shown
            .map(|(first, second)| {
                format!(
                    ", such as (\"{}\", \"{}\", ...)",
                    shown(first),
                    shown(second)
                )
            })
            .unwrap_or_default();
        found.push((
            UNUSED,
            format!(
                "{} groups of values of which only the last is used{example}",
                counts.unused
            ),
        ));
    }
    found
}

/// The line of a script on which the byte at `at` stands.
fn line_of(text: &str, at: usize) -> usize {
    1 + text.as_bytes()[..at.min(text.len())]
        .iter()
        .filter(|byte| **byte == b'\n')
        .count()
}

/// How many characters of code a script keeps in a comment of conditional compilation.
fn conditional(text: &str) -> usize {
    let Some(start) = text.find("/*@cc_on") else {
        return 0;
    };
    let rest = &text[start + 8..];
    let end = rest.find("*/").unwrap_or(rest.len());
    rest[..end].trim_end_matches('@').trim().len()
}

/// What tells JavaScript from a script in another language, counted in the first words:
/// the signs of JavaScript, what stands against it, and whether the words are next to all
/// brackets, exclamation marks and plus signs.
///
/// A script in another language has names that stand side by side on a line (`Dim total`,
/// `End Function`, `echo off`), which JavaScript does not allow.
fn signs(words: &[Word]) -> (usize, usize, bool) {
    let start = &words[..words.len().min(WORDS_FOR_LANGUAGE)];
    let (mut signs, mut against) = (0usize, 0usize);
    for (at, word) in start.iter().enumerate() {
        let Some(next) = start.get(at + 1) else {
            break;
        };
        match word.kind {
            Kind::Keyword => {
                let named_function = next.kind == Kind::Name
                    && start.get(at + 2).is_some_and(|after| after.is_mark("("));
                signs += usize::from(match word.text {
                    "function" => next.is_mark("(") || named_function,
                    "var" | "let" | "const" | "new" => next.kind == Kind::Name,
                    "typeof" | "return" => true,
                    _ => false,
                });
            }
            Kind::Mark => {
                signs += usize::from(match word.text {
                    ")" => next.is_mark("{"),
                    ";" => next.is_mark("}"),
                    "===" | "!==" | "=>" => true,
                    _ => false,
                });
            }
            Kind::Name => {
                if matches!(word.text, "eval" | "unescape") && next.is_mark("(") {
                    signs += 1;
                }
                let allowed = matches!(
                    word.text,
                    "get" | "set" | "static" | "async" | "await" | "of" | "from" | "as"
                ) || matches!(next.text, "of" | "as" | "from");
                if !next.first
                    && !allowed
                    && matches!(next.kind, Kind::Name | Kind::Text | Kind::Number)
                {
                    against += 1;
                }
            }
            _ => {}
        }
    }
    let six = start
        .iter()
        .filter(|word| {
            word.kind == Kind::Mark && word.text.bytes().all(|byte| b"[]()!+".contains(&byte))
        })
        .count();
    (
        signs,
        against,
        start.len() >= 200 && six * 10 >= start.len() * 9,
    )
}

/// Whether a text is JavaScript, as far as it shows.
pub fn is_javascript(text: &str) -> bool {
    let (signs, against, no_letters) = signs(&words_up_to(text, WORDS_FOR_LANGUAGE));
    (signs >= 1 && signs >= 3 * against) || no_letters
}

/// The techniques that hide the code of a script: for each, its place in `TECHNIQUES` and
/// the evidence. Nothing is found in a text that is not JavaScript.
fn techniques(text: &str) -> Vec<(usize, String)> {
    techniques_with(text, 0)
}

/// The techniques that hide the code of a text that has `least` signs of JavaScript or
/// more.
fn techniques_with(text: &str, least: usize) -> Vec<(usize, String)> {
    let words = words(text);
    // A script of statements only has no sign of JavaScript and nothing against it
    let (signs, against, no_letters) = signs(&words);
    if (signs < least || signs < 3 * against) && !no_letters {
        return Vec::new();
    }
    let mut kinds: HashMap<&str, NameKind> = HashMap::new();
    for word in words.iter().filter(|word| word.kind == Kind::Name) {
        kinds
            .entry(word.text)
            .or_insert_with(|| name_kind(word.text));
    }
    let mut found: Vec<(usize, String)> = Vec::new();

    // What holds for the script as a whole
    let tables = tables(&words);
    let whole = counted(&words, &kinds, &tables);
    let has_long_list = whole.list_items > 0;
    let unpacks = whole.runs + whole.from_codes >= 1;
    if unpacks && whole.list_items >= 300 && whole.list_items * 4 >= whole.words {
        found.push((
            PACKED,
            format!(
                "long lists with {} items are most of the script, which has {} words",
                whole.list_items, whole.words
            ),
        ));
    } else if unpacks && text.len() >= 1_000 && whole.text_bytes * 5 >= text.len() * 3 {
        found.push((
            PACKED,
            format!(
                "{} of the {} characters of the script are quoted text",
                whole.text_bytes,
                text.len()
            ),
        ));
    }
    let hidden = conditional(text);
    if hidden >= 40 {
        found.push((
            CONDITIONAL,
            format!("{hidden} characters of code in the comment"),
        ));
    }

    // What holds for a stretch of it
    let mut note = |counts: &Counts, from: Option<usize>| {
        for (technique, evidence) in in_stretch(counts, has_long_list) {
            if found.iter().all(|(noted, _)| *noted != technique) {
                let evidence = match from {
                    Some(line) => format!("from line {line}: {evidence}"),
                    None => evidence,
                };
                found.push((technique, evidence));
            }
        }
    };
    if words.len() <= STRETCH * 3 / 2 {
        note(&whole, None);
    } else {
        let mut start = 0;
        while start + STRETCH / 2 < words.len() {
            let stretch = &words[start..(start + STRETCH).min(words.len())];
            note(
                &counted(stretch, &kinds, &tables),
                Some(line_of(text, stretch[0].at)),
            );
            start += STRETCH / 2;
        }
    }
    found.sort_by_key(|(technique, _)| *technique);
    found
}

/// Notes the techniques that hide the code of a script. `place` says which script it is.
pub fn checks(features: &mut DocumentFeatures, place: &str, text: &str) {
    for (technique, evidence) in techniques(text) {
        let (name, description, weight) = TECHNIQUES[technique];
        features.found(name, description, weight, &format!("{place}: {evidence}"));
    }
}

/// Notes the techniques that hide the code of a text that was unpacked. What is unpacked
/// is often data and not a script, and data is read as names without sense: the text has
/// to show that it is JavaScript.
pub fn unpacked_checks(features: &mut DocumentFeatures, place: &str, text: &str) {
    for (technique, evidence) in techniques_with(text, SIGNS_OF_UNPACKED) {
        let (name, description, weight) = TECHNIQUES[technique];
        features.found(name, description, weight, &format!("{place}: {evidence}"));
    }
}

/// The scripts that a page has in itself, each with its number on the page. A script in
/// another language than JavaScript and one that is loaded from an address are left out.
fn scripts_of(page: &str) -> Vec<(usize, &str)> {
    let lower = page.to_ascii_lowercase();
    let mut found = Vec::new();
    let (mut at, mut number) = (0, 0);
    while let Some(start) = lower[at..].find("<script").map(|start| at + start) {
        let Some(tag_end) = lower[start..].find('>').map(|end| start + end) else {
            break;
        };
        let tag = &lower[start..tag_end];
        let end = lower[tag_end..]
            .find("</script")
            .map_or(page.len(), |end| tag_end + end);
        number += 1;
        let other_language = [
            "vbscript",
            "vbs\"",
            "vbs'",
            "text/template",
            "json",
            "text/html",
        ]
        .iter()
        .any(|language| tag.contains(language));
        let body = &page[tag_end + 1..end];
        if !other_language && !body.trim().is_empty() {
            found.push((number, body));
        }
        if found.len() >= MOST_SCRIPTS {
            break;
        }
        at = end.max(tag_end + 1);
    }
    found
}

/// Notes the techniques that hide the code of the scripts of a page.
///
/// In an HTML application they have the weight that they have in a script file, as such
/// a file is run like one. In a page they are reported and add nothing to the score:
/// ordinary pages hide their scripts as often as harmful pages do.
pub fn page_checks(features: &mut DocumentFeatures, name: &str, page: &str, application: bool) {
    for (number, script) in scripts_of(page) {
        for (technique, evidence) in techniques(script) {
            let (id, description, weight) = TECHNIQUES[technique];
            features.found(
                id,
                description,
                if application { weight } else { 0 },
                &format!("{name}, script {number}: {evidence}"),
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn found(text: &str) -> Vec<&'static str> {
        techniques(text)
            .into_iter()
            .map(|(technique, _)| TECHNIQUES[technique].0)
            .collect()
    }

    fn evidence(text: &str, name: &str) -> String {
        techniques(text)
            .into_iter()
            .find(|(technique, _)| TECHNIQUES[*technique].0 == name)
            .map(|(_, evidence)| evidence)
            .unwrap_or_default()
    }

    /// Ordinary code: `count` functions with names and texts as a person writes them.
    fn ordinary(count: usize) -> String {
        (0..count)
            .map(|number| {
                format!(
                    "function showTotal{number}(order, customer) {{\n  var total = order.price * order.count;\n  if (customer.isMember === true) {{ total = total - customer.discount; }}\n  document.getElementById(\"total{number}\").innerHTML = \"Total: \" + total;\n  return total;\n}}\n"
                )
            })
            .collect()
    }

    #[test]
    fn a_script_is_read_into_its_words() {
        let read = words("var a = 'x\\'y' + 0x1F; // note\nb = a.c[\"d\"] /* e */ >>>= .5e3;");
        let texts: Vec<&str> = read.iter().map(|word| word.text).collect();
        assert_eq!(
            texts,
            [
                "var", "a", "=", "x\\'y", "+", "0x1F", ";", "b", "=", "a", ".", "c", "[", "d", "]",
                ">>>=", ".5e3", ";"
            ]
        );
        assert_eq!(read[0].kind, Kind::Keyword);
        assert_eq!(read[3].kind, Kind::Text);
        assert_eq!(read[5].kind, Kind::Number);
        assert!(read[7].first && !read[8].first);

        // A pattern is one word, and a mark that divides is not the start of one
        let read = words("var p = /a\\/[/]b/gi; var q = a / b / c;");
        let kinds: Vec<Kind> = read.iter().map(|word| word.kind).collect();
        assert_eq!(kinds[3], Kind::Pattern);
        assert_eq!(read[3].text, "/a\\/[/]b/gi");
        assert_eq!(
            kinds.iter().filter(|kind| **kind == Kind::Pattern).count(),
            1
        );

        // Text that is cut off and characters of more than one byte do no harm
        assert_eq!(words("a = \"caf\u{e9}").len(), 3);
        assert_eq!(words("x = '\\").len(), 3);
        assert_eq!(words("\u{feff}\u{a0}var \u{e9}t\u{e9} = `a${b}`;").len(), 5);
        assert!(words("").is_empty());

        // A line that is made to be read again and again is read once
        let hostile = "=/[a".repeat(40_000);
        assert!(words(&hostile).len() >= 40_000);
        assert!(techniques(&hostile).is_empty());
    }

    #[test]
    fn codes_in_a_text_are_counted() {
        assert_eq!(codes("\\x57\\x53\\u0063ri\\160t"), (4, 18));
        assert_eq!(codes("C:\\temp\\new\\x"), (0, 0));
        assert_eq!(codes("\\1 and \\x4"), (0, 0));
    }

    #[test]
    fn names_are_told_apart() {
        for name in ["_0x3fa2", "_0xabc", "$_1a2b3c", "$dead"] {
            assert!(name_kind(name).number, "{name}");
        }
        for name in ["index", "_private", "x0", "$scope", "_0x"] {
            assert!(!name_kind(name).number, "{name}");
        }
        assert!(name_kind("OO0O0").alike && name_kind("lI1lI").alike);
        assert!(!name_kind("oOo").alike && !name_kind("lollI").alike);
        assert!(name_kind("xkcdqwrt").without_vowels && !name_kind("customer").without_vowels);
        assert!(name_kind("qXrTzLmN").mixed && !name_kind("getElementById").mixed);
        assert!(KEYWORDS.windows(2).all(|pair| pair[0] < pair[1]));
        assert!(!name_kind("HTTP").counted && name_kind("http").counted);
    }

    #[test]
    fn the_order_of_steps_is_told_from_other_text() {
        assert!(is_order("3|1|0|2") && is_order("4|0|2|1|3"));
        for text in ["0|1|2", "1|2|3", "a|b|c", "0|1", "3|1|0|2|", "2|2|0|1"] {
            assert!(!is_order(text), "{text}");
        }
    }

    #[test]
    fn ordinary_code_shows_no_technique() {
        assert_eq!(found(&ordinary(3)), Vec::<&str>::new());
        assert_eq!(found(&ordinary(400)), Vec::<&str>::new());
        // Code from which a program took the spaces and the long names
        let small: String = (0..300)
            .map(|number| {
                format!("function f{number}(a,b){{var c=a.d*b.e;return c>1?a.g(c,\"px\"):b.h[\"i\"]||null}}")
            })
            .collect();
        assert_eq!(found(&small), Vec::<&str>::new());
        // A table of data is not a table of hidden text
        let data = format!(
            "var primes = [{}];\nfunction isPrime(n) {{ return primes.indexOf(n) >= 0; }}\n",
            (0..500)
                .map(|n| n.to_string())
                .collect::<Vec<_>>()
                .join(", ")
        );
        assert_eq!(found(&data), Vec::<&str>::new());
    }

    #[test]
    fn names_made_by_a_program_are_found() {
        let script: String = (0..8)
            .map(|n| format!("var _0x{:04x} = _0x1f{n}a(_0x2b{n}c, {n});\n", 0x3a10 + n))
            .collect();
        assert_eq!(found(&script), ["js_made_names"]);
        assert!(evidence(&script, "js_made_names").contains("names are numbers, such as _0x3a10"));

        let script = "function OO0O0(O0OO0, OOO00) { return O0OO0 + OOO00; }\nvar O00OO = OO0O0(1, 2); var OO00O = O00OO; var O0O0O = OO00O;";
        assert_eq!(found(script), ["js_made_names"]);

        let names = [
            "kTOAvphByj",
            "VwqZZSw",
            "nmxsrQ",
            "vPQwdrVAT",
            "OfeBJPXON",
            "dEkNHdFd",
            "RHwZq",
            "gdBtLk",
            "xQzWvKp",
            "bBxWrKBP",
            "tHOuENEF",
            "cnRseTsg",
            "lUacXw",
        ];
        let script: String = names
            .iter()
            .map(|name| format!("var {name} = parseInt({name}Xq, 16);\n"))
            .collect();
        assert_eq!(found(&script), ["js_made_names"]);
        assert!(evidence(&script, "js_made_names").contains("letters without sense"));
    }

    #[test]
    fn text_in_pieces_is_found() {
        let script: String = (0..12)
            .map(|n| format!("var s{n} = new ActiveXObject(\"WScr\" + \"ipt.S\" + \"hell\");\n"))
            .collect();
        assert_eq!(found(&script), ["js_text_in_pieces"]);
        assert!(evidence(&script, "js_text_in_pieces").contains("such as \"WScr\" + \"ipt.S\""));

        let script = format!(
            "var command = \"\";\n{}eval(command);",
            (0..25)
                .map(|n| format!("command += \"p{n}\";\n"))
                .collect::<String>()
        );
        assert_eq!(found(&script), ["js_text_in_pieces"]);

        let script = format!(
            "{}var all = {};",
            (0..20)
                .map(|n| format!("var part{n} = \"t{n}\";\n"))
                .collect::<String>(),
            (0..20)
                .map(|n| format!("part{n}"))
                .collect::<Vec<_>>()
                .join(" + ")
        );
        assert_eq!(found(&script), ["js_text_in_pieces"]);

        let script: String = (0..16)
            .map(|n| format!("function g{n}() {{ return 'tch ('; }};\n"))
            .collect();
        assert_eq!(found(&script), ["js_text_in_pieces"]);

        let script = "var shell = new this[\"Activ\" + \"eXObject\"](\"WScript.Shell\"); shell[\"Ru\" + \"n\"](command); stream[\"Wri\" + \"te\"](body);";
        assert_eq!(found(script), ["js_text_in_pieces"]);
        assert!(evidence(script, "js_text_in_pieces")
            .contains("3 parts of objects are written in two pieces"));
        // A name with a part that changes is ordinary
        let plain: String = (0..10)
            .map(|n| {
                format!(
                    "element.style[\"margin\" + side{n}] = box[prefix{n} + \"Width\"] + \"px\";\n"
                )
            })
            .collect();
        assert_eq!(found(&plain), Vec::<&str>::new());

        // A person joins a text and a value now and then
        let plain: String = (0..30)
            .map(|n| format!("log(\"Step {n} of the long work is done: \" + result{n} + \".\");\n"))
            .collect();
        assert_eq!(found(&plain), Vec::<&str>::new());
    }

    #[test]
    fn text_as_codes_is_found() {
        let script: String = (0..6)
            .map(|n| format!("var t{n} = \"\\x57\\x53\\x63\\x72\\x69\\x70\\x74\" + value{n};\n"))
            .collect();
        assert_eq!(found(&script), ["js_text_as_codes"]);
        assert!(evidence(&script, "js_text_as_codes").contains("6 of 6 texts"));
        // A text with a code or two in it is ordinary
        let plain: String = (0..6)
            .map(|n| format!("var line{n} = \"Total\\x3a \" + value{n} + \"\\u20ac\";\n"))
            .collect();
        assert_eq!(found(&plain), Vec::<&str>::new());
    }

    #[test]
    fn text_from_a_table_is_found() {
        let table = (0..40)
            .map(|n| format!("\"w{n}\""))
            .collect::<Vec<_>>()
            .join(",");
        let script = format!(
            "var words = [{table}];\n{}",
            (0..25)
                .map(|n| format!("window[words[{n}]](words[{}]);\n", n + 1))
                .collect::<String>()
        );
        assert_eq!(found(&script), ["js_text_from_table"]);

        // The table is far from where it is read, and text is asked for by its number
        let table = (0..40)
            .map(|n| format!("\"w{n}\""))
            .collect::<Vec<_>>()
            .join(",");
        let script =
            format!(
            "var _0x4b37 = [{table}];\nfunction _0x2c1e(a, b) {{ return _0x4b37[a - 0x0]; }}\n{}{}",
            ordinary(100),
            (0..25)
                .map(|n| format!("window[_0x2c1e(0x{n:x})](_0x2c1e(0x{:x}, \"k@1\"));\n", n + 1))
                .collect::<String>()
        );
        assert_eq!(found(&script), ["js_text_from_table"]);
        assert!(evidence(&script, "js_text_from_table")
            .ends_with("the script has a long list, and text is asked for by its number 50 times"));

        // Code that works with bytes has long lists and reads lists by number, but not
        // the long lists
        let constants = (0..64)
            .map(|n| format!("0x{:08x}", 0x428a_2f98u32.wrapping_mul(n + 1)))
            .collect::<Vec<_>>()
            .join(", ");
        let plain = format!(
            "var K = [{constants}];\nfunction round(state, block) {{\n{}  return state;\n}}\n",
            (0..30)
                .map(|n| format!("  state[{}] = (state[{}] + block[{}] + K[i + {n}]) | 0; out.push(0x{n:02x});\n", n % 8, (n + 1) % 8, n % 16))
                .collect::<String>()
        );
        assert_eq!(found(&plain), Vec::<&str>::new());

        let script: String = (0..6)
            .map(|n| format!("var o{n} = new ActiveXObject([\"Msxml2.XMLHTTP\", \"WScript.Shell\", \"ADODB.Stream\"][{}]);\n", n % 3))
            .collect();
        assert_eq!(found(&script), ["js_text_from_table"]);

        let script = format!(
            "var c = []; {}\nvar name = {};",
            (0..26)
                .map(|n| format!("c[{n}] = '{}';", (b'a' + n as u8) as char))
                .collect::<String>(),
            (0..22)
                .map(|n| format!("c[{n}]"))
                .collect::<Vec<_>>()
                .join(" + ")
        );
        assert_eq!(found(&script), ["js_text_from_table"]);
    }

    #[test]
    fn a_script_without_letters_is_found() {
        let script =
            "[][(![]+[])[+[]]+(![]+[])[!+[]+!+[]]+(![]+[])[+!+[]]+(!![]+[])[+[]]]".repeat(20);
        assert_eq!(found(&script), ["js_without_letters"]);
    }

    #[test]
    fn members_named_as_text_are_found() {
        let script: String = (0..16)
            .map(|n| format!("window[\"document\"][\"body\"][\"style\"][\"width\"] = size{n};\n"))
            .collect();
        assert_eq!(found(&script), ["js_members_as_text"]);
        assert!(evidence(&script, "js_members_as_text").contains("such as [\"document\"]"));
        // Where most parts are named with a dot, some in brackets are ordinary
        let plain: String = (0..16)
            .map(|n| format!("headers[\"Content-Type\"] = request.options.types.list{n}.value;\n"))
            .collect();
        assert_eq!(found(&plain), Vec::<&str>::new());
    }

    #[test]
    fn the_order_from_a_list_is_found() {
        let script = "function work() { var steps = \"3|1|0|2\".split(\"|\"), at = 0; while (true) { switch (steps[at++]) { case \"0\": a(); continue; case \"1\": b(); continue; case \"2\": c(); continue; case \"3\": d(); continue; } break; } }";
        assert_eq!(found(script), ["js_order_from_list"]);
        assert_eq!(evidence(script, "js_order_from_list"), "the order 3|1|0|2");
    }

    #[test]
    fn numbers_as_sums_are_found() {
        let script: String = (0..22)
            .map(|n| format!("var n{n} = (85129 + 759) / (671 - {n});\n"))
            .collect();
        assert_eq!(found(&script), ["js_numbers_as_sums"]);
        assert!(evidence(&script, "js_numbers_as_sums").contains("such as 85129+759"));
    }

    #[test]
    fn text_that_is_run_in_many_places_is_found() {
        let script: String = (0..9)
            .map(|n| format!("var r{n} = eval(part{n});\n"))
            .collect();
        assert_eq!(found(&script), ["js_runs_text_often"]);
    }

    #[test]
    fn values_that_are_not_used_are_found() {
        let script: String = (0..6)
            .map(|n| {
                format!("var o{n} = this[\"Activ\" + (\"elevation\", \"encore\", \"eXObject\")];\n")
            })
            .collect();
        assert_eq!(found(&script), ["js_unused_values"]);
        assert!(evidence(&script, "js_unused_values")
            .contains("such as (\"elevation\", \"encore\", ...)"));
        // The values of a call are used
        let plain: String = (0..6)
            .map(|n| format!("var o{n} = join(\"left\", \"right\") + (1, eval)(\"a\", \"b\");\n"))
            .collect();
        assert_eq!(found(&plain), Vec::<&str>::new());
    }

    #[test]
    fn a_packed_script_is_found() {
        let numbers = (0..400)
            .map(|n| (40 + n % 80).to_string())
            .collect::<Vec<_>>()
            .join(",");
        let script = format!(
            "var d = [{numbers}]; var s = \"\"; for (var i = 0; i < d.length; i++) {{ s += String.fromCharCode(d[i]); }} eval(s);"
        );
        assert_eq!(found(&script), ["js_packed"]);
        assert!(evidence(&script, "js_packed").starts_with("long lists with 400 items"));

        // The data can be in more than one list
        let lists: String = (0..8)
            .map(|n| format!("var d{n} = new Array({});\n", vec!["\"5d\""; 60].join(",")))
            .collect();
        let script =
            format!("{lists}function run(code) {{ eval(code); }} run(decode([d0, d1, d2]));");
        assert_eq!(found(&script), ["js_packed"]);

        let script = format!("eval(unescape(\"{}\"));", "%76%61%72%20%61".repeat(100));
        assert_eq!(found(&script), ["js_packed"]);
        // Much text that is not unpacked is data
        let data = format!(
            "var messages = {{ welcome: \"{}\" }};",
            "Welcome to the site. ".repeat(100)
        );
        assert_eq!(found(&data), Vec::<&str>::new());
    }

    #[test]
    fn code_in_conditional_compilation_is_found() {
        let script = "var a = 1;\n/*@cc_on @if (@_jscript_version >= 5) new ActiveXObject(\"WScript.Shell\").Run(\"calc\"); @end @*/\n";
        assert_eq!(found(script), ["js_conditional_compilation"]);
        // The old way to tell Internet Explorer from other browsers is short
        assert_eq!(
            found("var isIE = /*@cc_on!@*/false; var b = 2;"),
            Vec::<&str>::new()
        );
    }

    #[test]
    fn a_hidden_part_of_a_long_script_is_found() {
        let hidden: String = (0..40)
            .map(|n| {
                format!(
                    "var _0x{:04x} = _0x1f{n}a(\"\\x68\\x74\\x74\\x70\\x3a\\x2f\\x2f\", {n});\n",
                    0x4b00 + n
                )
            })
            .collect();
        let script = format!("{}{hidden}{}", ordinary(300), ordinary(300));
        assert_eq!(found(&script), ["js_made_names", "js_text_as_codes"]);
        let line: usize = evidence(&script, "js_made_names")
            .trim_start_matches("from line ")
            .split(':')
            .next()
            .and_then(|line| line.parse().ok())
            .unwrap_or(0);
        assert!((1400..=1801).contains(&line), "{line}");
    }

    #[test]
    fn other_languages_are_not_read_as_javascript() {
        let visual_basic = "Dim shell\r\nSet shell = CreateObject(\"WScr\" + \"ipt.S\" + \"hell\")\r\nFunction total(a, b)\r\n  total = a + b\r\nEnd Function\r\nIf total(1, 2) = 3 Then shell.Run \"calc\"\r\n".repeat(12);
        assert!(!is_javascript(&visual_basic));
        assert_eq!(found(&visual_basic), Vec::<&str>::new());
        let powershell = "$client = New-Object Net.WebClient\r\nfunction Get-Part($name) { return $name }\r\n$text = (\"Dow\" + \"nloa\" + \"dStr\" + \"ing\")\r\nif ($text -eq \"a\") { Write-Host \"same\" }\r\n".repeat(12);
        assert!(!is_javascript(&powershell));
        assert_eq!(found(&powershell), Vec::<&str>::new());
        let batch =
            "@echo off\r\nset a=po\r\nset b=wer\r\n%a%%b%shell -nop -w hidden -c \"iex 1\"\r\n";
        assert!(!is_javascript(batch));
        assert!(!is_javascript(
            "Dear customer, please find the invoice attached."
        ));
        assert!(is_javascript(&ordinary(2)));
        assert!(is_javascript("eval(unescape('%61%6c%65%72%74'))"));
        // Lines without semicolons are JavaScript all the same
        assert!(is_javascript(
            "var a = b\nc = d\nrun(a, c)\nvar e = new Thing(a)\n"
        ));
    }

    #[test]
    fn unpacked_data_is_not_read_as_a_script() {
        // Data that was unpacked: words without sense, and nothing of a script
        let data: String = (0..40)
            .map(|n| format!("xK7S8mIRLZfRpXQ{n}=LWw41ZrStWs41Z8FfZq{n};"))
            .collect();
        let mut features = DocumentFeatures::default();
        unpacked_checks(&mut features, "unpacked text (Base64)", &data);
        assert!(features.indicators.is_empty());
        // A script that was unpacked
        let script: String = (0..12)
            .map(|n| format!("var s{n} = new ActiveXObject(\"WScr\" + \"ipt.S\" + \"hell\");\n"))
            .collect();
        unpacked_checks(&mut features, "unpacked text (Base64)", &script);
        assert_eq!(features.indicators.len(), 1);
        assert!(features.indicators[0].evidence[0].starts_with("unpacked text (Base64): 24 joins"));
    }

    #[test]
    fn the_scripts_of_a_page_are_taken() {
        let page = "<html><script src=\"a.js\"></script><SCRIPT type=\"text/javascript\">var a = 1;</SCRIPT><script language=\"VBScript\">Dim a</script><script>var b = 2;</script><script>var c";
        assert_eq!(
            scripts_of(page),
            [(2, "var a = 1;"), (4, "var b = 2;"), (5, "var c")]
        );
        let mut features = DocumentFeatures::default();
        let hidden: String = (0..12)
            .map(|n| format!("var s{n} = new ActiveXObject(\"WScr\" + \"ipt.S\" + \"hell\");\n"))
            .collect();
        let page = format!("<html><script>var a = 1;</script><script>{hidden}</script></html>");
        page_checks(&mut features, "the page", &page, false);
        assert_eq!(features.indicators.len(), 1);
        assert_eq!(features.indicators[0].id, "js_text_in_pieces");
        // In a page the technique is reported without weight, in an HTML application with it
        assert_eq!(features.indicators[0].weight, 0);
        let mut application = DocumentFeatures::default();
        page_checks(&mut application, "the page", &page, true);
        assert_eq!(application.indicators[0].weight, 7);
        assert!(features.indicators[0].evidence[0].starts_with("the page, script 2: 24 joins"));
    }
}
