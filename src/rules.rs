//! Matches rules that are written in a part of the YARA language.
//!
//! The rules of the user are matched against the file as it is and against what was taken
//! out of it: embedded files, the source of macros and scripts, and text that was unpacked.
//! So a rule for a word that a macro only builds while it runs can still match.
//!
//! What is read of the language: rules with tags and `meta`, text strings with `nocase`,
//! `wide`, `ascii` and `fullword`, hex strings with wildcards, jumps and alternatives,
//! regular expressions, and conditions made of `and`, `or`, `not`, brackets, strings
//! (`$a`), counts (`#a > 2`), places (`$a at 0`, `$a in (0..100)`), sets (`any of them`,
//! `2 of ($a*)`), `filesize`, the integers at a place (`uint16(0) == 0x5A4D`) and the names
//! of rules that stand before. A rule with anything else in it, such as a module, a loop
//! or the `xor` and `base64` modifiers, is refused when the rules are loaded, with the
//! reason: no rule is taken to mean something that it does not say.

use regex::bytes::{Regex, RegexBuilder};
use std::collections::BTreeMap;
use std::path::Path;
use std::sync::OnceLock;

/// The rules that were given when the program was started.
pub static LOADED: OnceLock<Vec<Rule>> = OnceLock::new();

/// The weight of a rule that says none in its `meta`.
const WEIGHT: i64 = 5;
/// The most matches of one string that are counted.
const MOST_MATCHES: usize = 10_000;
/// The most bytes of one piece of data that rules are matched against.
const MOST_SEARCHED: usize = 64 << 20;
/// The largest program that the pattern of one string may be compiled into.
const LARGEST_PATTERN: usize = 8 << 20;

#[derive(Debug, Clone, PartialEq)]
enum Expr {
    Bool(bool),
    Number(i64),
    Filesize,
    /// A string was found. The name may end in `*`.
    Found(String),
    Count(String),
    At(String, Box<Expr>),
    In(String, Box<Expr>, Box<Expr>),
    /// How many of a set of strings have to be found, the set, and where if that is said.
    Of(Quantity, Vec<String>, Option<(Box<Expr>, Box<Expr>)>),
    /// An integer of the data: its size in bytes, whether it is signed, whether its high
    /// byte is first, and its place.
    Integer(usize, bool, bool, Box<Expr>),
    Rule(String),
    Not(Box<Expr>),
    And(Box<Expr>, Box<Expr>),
    Or(Box<Expr>, Box<Expr>),
    Compare(&'static str, Box<Expr>, Box<Expr>),
    Arithmetic(char, Box<Expr>, Box<Expr>),
}

#[derive(Debug, Clone, PartialEq)]
enum Quantity {
    Any,
    All,
    None,
    Number(Box<Expr>),
}

struct Pattern {
    name: String,
    regex: Regex,
    fullword: bool,
    /// The pattern is of two bytes a character, so the letters next to it are as well.
    wide: bool,
}

/// One rule.
pub struct Rule {
    pub name: String,
    pub tags: Vec<String>,
    pub meta: BTreeMap<String, String>,
    /// What a match adds to the score.
    pub weight: i64,
    /// A rule that only other rules use: its match is not reported.
    private: bool,
    strings: Vec<Pattern>,
    condition: Expr,
}

/// A rule that matched.
#[derive(Debug, Clone, PartialEq)]
pub struct Match {
    pub rule: String,
    pub weight: i64,
    pub description: String,
    pub tags: Vec<String>,
    /// The strings that were found, each with its first place.
    pub strings: Vec<String>,
}

#[derive(Debug, Clone, PartialEq)]
enum Token {
    Word(String),
    /// `$a`, `#a`, `@a` or `!a`, with its mark.
    Variable(char, String),
    Text(String),
    Number(i64),
    Regex(String, String),
    Hex(String),
    Mark(&'static str),
}

/// The marks of the language, the longer ones first.
const MARKS: &[&str] = &[
    "..", "==", "!=", "<=", ">=", "<<", ">>", "{", "}", "(", ")", ":", "=", "<", ">", "+", "-",
    "*", "\\", "%", ",", "[", "]", "&", "|", "^", "~", ".",
];

/// Splits the text of rules into its words and marks. A `{` after a `=` starts a hex string,
/// and a `/` where a value is expected starts a regular expression.
fn tokens(text: &str) -> Result<Vec<Token>, String> {
    let bytes = text.as_bytes();
    let mut found: Vec<Token> = Vec::new();
    let mut at = 0;
    let line = |at: usize| text[..at].matches('\n').count() + 1;
    while at < bytes.len() {
        let byte = bytes[at];
        let rest = &text[at..];
        if byte.is_ascii_whitespace() {
            at += 1;
        } else if rest.starts_with("//") {
            at += rest.find('\n').unwrap_or(rest.len());
        } else if rest.starts_with("/*") {
            at += rest
                .find("*/")
                .ok_or_else(|| format!("line {}: a comment is not closed", line(at)))?
                + 2;
        } else if byte == b'"' {
            let mut value = Vec::new();
            let mut end = at + 1;
            loop {
                match bytes.get(end) {
                    None | Some(b'\n') => {
                        return Err(format!("line {}: a text is not closed", line(at)))
                    }
                    Some(b'"') => break,
                    Some(b'\\') => {
                        let escaped = bytes.get(end + 1).copied().unwrap_or(0);
                        end += 2;
                        value.push(match escaped {
                            b'n' => b'\n',
                            b't' => b'\t',
                            b'r' => b'\r',
                            b'"' | b'\\' => escaped,
                            b'x' => {
                                let digits = text.get(end..end + 2).unwrap_or("");
                                end += 2;
                                u8::from_str_radix(digits, 16).map_err(|_| {
                                    format!("line {}: \\x needs two hex digits", line(at))
                                })?
                            }
                            _ => {
                                return Err(format!(
                                    "line {}: \\{} is not known in a text",
                                    line(at),
                                    escaped as char
                                ))
                            }
                        });
                    }
                    Some(other) => {
                        value.push(*other);
                        end += 1;
                    }
                }
            }
            at = end + 1;
            // The bytes are kept one in a character, so that \xff stays one byte
            found.push(Token::Text(
                value.iter().map(|byte| *byte as char).collect(),
            ));
        } else if byte == b'{' && found.last() == Some(&Token::Mark("=")) {
            let end = rest
                .find('}')
                .ok_or_else(|| format!("line {}: a hex string is not closed", line(at)))?;
            found.push(Token::Hex(rest[1..end].to_string()));
            at += end + 1;
        } else if byte == b'/'
            && matches!(
                found.last(),
                Some(Token::Mark("=")) | Some(Token::Word(_)) | Some(Token::Mark("("))
            )
            && !matches!(found.last(), Some(Token::Word(word)) if word == "filesize")
        {
            let mut end = at + 1;
            loop {
                match bytes.get(end) {
                    None | Some(b'\n') => {
                        return Err(format!(
                            "line {}: a regular expression is not closed",
                            line(at)
                        ))
                    }
                    Some(b'\\') => end += 2,
                    Some(b'/') => break,
                    Some(_) => end += 1,
                }
            }
            let flags: String = text[end + 1..]
                .chars()
                .take_while(char::is_ascii_alphabetic)
                .collect();
            found.push(Token::Regex(text[at + 1..end].to_string(), flags.clone()));
            at = end + 1 + flags.len();
        } else if matches!(byte, b'$' | b'#' | b'@' | b'!')
            && !(byte == b'!' && bytes.get(at + 1) == Some(&b'='))
        {
            let name: String = rest[1..]
                .chars()
                .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
                .collect();
            at += 1 + name.len();
            let starred = bytes.get(at) == Some(&b'*') && byte == b'$';
            at += starred as usize;
            found.push(Token::Variable(
                byte as char,
                match starred {
                    true => format!("{name}*"),
                    false => name,
                },
            ));
        } else if byte.is_ascii_digit() {
            let is_hex = rest.starts_with("0x") || rest.starts_with("0X");
            let digits: String = rest[if is_hex { 2 } else { 0 }..]
                .chars()
                .take_while(|c| match is_hex {
                    true => c.is_ascii_hexdigit(),
                    false => c.is_ascii_digit(),
                })
                .collect();
            at += digits.len() + if is_hex { 2 } else { 0 };
            let mut number = i64::from_str_radix(&digits, if is_hex { 16 } else { 10 })
                .map_err(|_| format!("line {}: a number is too large", line(at)))?;
            for (unit, times) in [("KB", 1 << 10), ("MB", 1 << 20)] {
                if text[at..].starts_with(unit) {
                    number = number.saturating_mul(times);
                    at += 2;
                }
            }
            if bytes.get(at) == Some(&b'.') && bytes.get(at + 1).is_some_and(u8::is_ascii_digit) {
                return Err(format!(
                    "line {}: numbers with a fraction are not read",
                    line(at)
                ));
            }
            found.push(Token::Number(number));
        } else if byte.is_ascii_alphabetic() || byte == b'_' {
            let word: String = rest
                .chars()
                .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
                .collect();
            at += word.len();
            found.push(Token::Word(word));
        } else if let Some(mark) = MARKS.iter().find(|mark| rest.starts_with(**mark)) {
            at += mark.len();
            found.push(Token::Mark(mark));
        } else {
            return Err(format!(
                "line {}: {:?} is not read",
                line(at),
                rest.chars().next().unwrap_or(' ')
            ));
        }
    }
    Ok(found)
}

/// A byte as it is written in a pattern.
fn written(byte: u8) -> String {
    format!("\\x{byte:02x}")
}

fn compiled(pattern: &str, any_case: bool, across_lines: bool) -> Result<Regex, String> {
    RegexBuilder::new(pattern)
        .unicode(false)
        .case_insensitive(any_case)
        .dot_matches_new_line(across_lines)
        .size_limit(LARGEST_PATTERN)
        .dfa_size_limit(LARGEST_PATTERN)
        .build()
        .map_err(|error| {
            let said = error.to_string();
            said.lines()
                .last()
                .unwrap_or("it is not read")
                .trim()
                .to_string()
        })
}

/// The pattern of a hex string: bytes, `??` and half bytes that may be anything, jumps
/// (`[4]`, `[2-6]`, `[2-]`) and alternatives (`(AA | BB CC)`).
fn hex_pattern(hex: &str) -> Result<String, String> {
    let mut pattern = String::new();
    let characters: Vec<char> = hex.chars().collect();
    let mut at = 0;
    let mut open = 0;
    let mut bytes = 0;
    while at < characters.len() {
        let c = characters[at];
        at += 1;
        match c {
            _ if c.is_whitespace() => {}
            '(' => {
                open += 1;
                pattern.push_str("(?:");
            }
            ')' if open > 0 => {
                open -= 1;
                pattern.push(')');
            }
            '|' if open > 0 => pattern.push('|'),
            '[' => {
                let end = characters[at..]
                    .iter()
                    .position(|c| *c == ']')
                    .ok_or("a jump is not closed")?;
                let jump: String = characters[at..at + end].iter().collect();
                at += end + 1;
                let number = |text: &str| {
                    text.trim()
                        .parse::<u32>()
                        .map_err(|_| format!("the jump [{jump}] is not read"))
                };
                pattern.push_str(&match jump.split_once('-') {
                    None => format!(".{{{}}}", number(&jump)?),
                    Some((least, most)) if most.trim().is_empty() => {
                        format!(".{{{},}}?", number(least)?)
                    }
                    Some((least, most)) => {
                        let (least, most) = (number(least)?, number(most)?);
                        if least > most {
                            return Err(format!("the jump [{jump}] is not read"));
                        }
                        format!(".{{{least},{most}}}?")
                    }
                });
            }
            _ if c.is_ascii_hexdigit() || c == '?' => {
                let low = *characters.get(at).ok_or("a hex string has half a byte")?;
                at += 1;
                bytes += 1;
                if low.is_whitespace() || matches!(low, ')' | '(' | '|' | '[') {
                    return Err("a hex string has half a byte".to_string());
                }
                let digit = |c: char| c.to_digit(16).map(|digit| digit as u8);
                pattern.push_str(&match (digit(c), digit(low)) {
                    (Some(high), Some(low)) => written(high << 4 | low),
                    (Some(high), None) if low == '?' => {
                        format!("[{}-{}]", written(high << 4), written(high << 4 | 15))
                    }
                    (None, Some(low)) if c == '?' => {
                        let all: Vec<String> =
                            (0..16u8).map(|high| written(high << 4 | low)).collect();
                        format!("[{}]", all.join(""))
                    }
                    (None, None) if c == '?' && low == '?' => ".".to_string(),
                    _ => return Err(format!("{c}{low} is no byte")),
                });
            }
            _ => return Err(format!("{c:?} is not read in a hex string")),
        }
    }
    if open != 0 || bytes == 0 {
        return Err("a hex string is empty or its brackets are not closed".to_string());
    }
    Ok(pattern)
}

/// Reads rules from tokens.
struct Parser {
    tokens: Vec<Token>,
    at: usize,
    /// The names of the rules that were read, for the conditions of those that follow.
    known: Vec<String>,
    /// How deep the brackets of a condition are.
    depth: usize,
}

/// How deep the brackets of a condition may be.
const DEEPEST: usize = 100;

impl Parser {
    fn peek(&self) -> Option<&Token> {
        self.tokens.get(self.at)
    }

    fn is_word(&self, word: &str) -> bool {
        matches!(self.peek(), Some(Token::Word(found)) if found == word)
    }

    fn take_word(&mut self, word: &str) -> bool {
        let found = self.is_word(word);
        self.at += found as usize;
        found
    }

    fn take_mark(&mut self, mark: &str) -> bool {
        let found = matches!(self.peek(), Some(Token::Mark(found)) if *found == mark);
        self.at += found as usize;
        found
    }

    fn expect_mark(&mut self, mark: &str) -> Result<(), String> {
        match self.take_mark(mark) {
            true => Ok(()),
            false => Err(format!("{mark:?} is expected, not {}", self.shown())),
        }
    }

    fn shown(&self) -> String {
        match self.peek() {
            None => "the end".to_string(),
            Some(Token::Word(word)) => format!("{word:?}"),
            Some(Token::Variable(mark, name)) => format!("{mark}{name}"),
            Some(Token::Mark(mark)) => format!("{mark:?}"),
            Some(Token::Number(number)) => number.to_string(),
            Some(Token::Text(_)) => "a text".to_string(),
            Some(Token::Regex(..)) => "a regular expression".to_string(),
            Some(Token::Hex(_)) => "a hex string".to_string(),
        }
    }

    fn rule(&mut self) -> Result<Rule, String> {
        let mut private = false;
        loop {
            if self.take_word("private") {
                private = true;
            } else if self.is_word("global") {
                return Err("global rules are not read".to_string());
            } else {
                break;
            }
        }
        if !self.take_word("rule") {
            return Err(match self.peek() {
                Some(Token::Word(word)) if word == "import" || word == "include" => {
                    format!("{word} is not read: rules that need a module or another file cannot be used")
                }
                _ => format!("a rule is expected, not {}", self.shown()),
            });
        }
        let Some(Token::Word(name)) = self.peek().cloned() else {
            return Err(format!(
                "the name of a rule is expected, not {}",
                self.shown()
            ));
        };
        self.at += 1;
        let failed = |why: String| format!("rule {name}: {why}");
        let mut tags = Vec::new();
        if self.take_mark(":") {
            while let Some(Token::Word(tag)) = self.peek().cloned() {
                tags.push(tag);
                self.at += 1;
            }
        }
        self.expect_mark("{").map_err(failed)?;

        let mut meta = BTreeMap::new();
        if self.take_word("meta") {
            self.expect_mark(":").map_err(failed)?;
            while let (Some(Token::Word(key)), Some(Token::Mark("="))) =
                (self.peek().cloned(), self.tokens.get(self.at + 1))
            {
                self.at += 2;
                let negative = self.take_mark("-");
                let value = match self.peek().cloned() {
                    Some(Token::Text(text)) => text,
                    Some(Token::Number(number)) if negative => format!("-{number}"),
                    Some(Token::Number(number)) => number.to_string(),
                    Some(Token::Word(word)) if word == "true" || word == "false" => word,
                    _ => return Err(failed(format!("the value of {key} is not read"))),
                };
                self.at += 1;
                meta.insert(key, value);
            }
        }

        let mut strings: Vec<Pattern> = Vec::new();
        if self.take_word("strings") {
            self.expect_mark(":").map_err(failed)?;
            while let Some(Token::Variable('$', string)) = self.peek().cloned() {
                self.at += 1;
                let shown = format!("${string}");
                let failed = |why: String| failed(format!("{shown}: {why}"));
                self.expect_mark("=").map_err(failed)?;
                let value = self.peek().cloned();
                self.at += 1;
                let mut modifiers = Vec::new();
                while let Some(Token::Word(word)) = self.peek().cloned() {
                    if matches!(word.as_str(), "condition" | "strings" | "meta") {
                        break;
                    }
                    if !matches!(word.as_str(), "nocase" | "wide" | "ascii" | "fullword") {
                        return Err(failed(format!("the modifier {word} is not read")));
                    }
                    self.at += 1;
                    modifiers.push(word);
                }
                let has = |modifier: &str| modifiers.iter().any(|found| found == modifier);
                if string.is_empty() || strings.iter().any(|known| known.name == string) {
                    return Err(failed("a string needs a name of its own".to_string()));
                }
                let (regex, wide) = match value {
                    Some(Token::Text(text)) => {
                        if text.is_empty() {
                            return Err(failed("the text is empty".to_string()));
                        }
                        let narrow: String = text.chars().map(|c| written(c as u8)).collect();
                        let wide: String = text
                            .chars()
                            .map(|c| format!("{}\\x00", written(c as u8)))
                            .collect();
                        let pattern = match (has("wide"), has("ascii")) {
                            (true, true) => format!("(?:{narrow}|{wide})"),
                            (true, false) => wide,
                            _ => narrow,
                        };
                        (
                            compiled(&pattern, has("nocase"), true),
                            has("wide") && !has("ascii"),
                        )
                    }
                    Some(Token::Hex(hex)) => {
                        if !modifiers.is_empty() {
                            return Err(failed("a hex string takes no modifier".to_string()));
                        }
                        (
                            hex_pattern(&hex).and_then(|pattern| compiled(&pattern, false, true)),
                            false,
                        )
                    }
                    Some(Token::Regex(pattern, flags)) => {
                        if has("wide") {
                            return Err(failed(
                                "wide is not read for a regular expression".to_string(),
                            ));
                        }
                        if flags.chars().any(|flag| !matches!(flag, 'i' | 's')) {
                            return Err(failed(format!("the flags /{flags} are not read")));
                        }
                        // What this reader of patterns takes for something else than YARA does
                        if pattern.contains("\\b") || pattern.contains("\\B") {
                            return Err(failed(
                                "\\b is not read in a regular expression: use fullword".to_string(),
                            ));
                        }
                        (
                            compiled(
                                &pattern,
                                flags.contains('i') || has("nocase"),
                                flags.contains('s'),
                            ),
                            false,
                        )
                    }
                    _ => {
                        return Err(failed(
                            "a text, a hex string or a regular expression is expected".to_string(),
                        ))
                    }
                };
                strings.push(Pattern {
                    name: string,
                    regex: regex.map_err(failed)?,
                    fullword: has("fullword"),
                    wide,
                });
            }
        }

        if !self.take_word("condition") {
            return Err(failed(format!(
                "the condition is expected, not {}",
                self.shown()
            )));
        }
        self.expect_mark(":").map_err(failed)?;
        let condition = self.or(&strings).map_err(failed)?;
        self.expect_mark("}").map_err(failed)?;
        let weight = match meta.get("weight") {
            Some(weight) => weight
                .parse::<i64>()
                .ok()
                .filter(|weight| (0..=20).contains(weight))
                .ok_or_else(|| failed("the weight has to be a number from 0 to 20".to_string()))?,
            None => WEIGHT,
        };
        self.known.push(name.clone());
        Ok(Rule {
            name,
            tags,
            meta,
            weight,
            private,
            strings,
            condition,
        })
    }

    fn named(&self, strings: &[Pattern], name: &str) -> Result<String, String> {
        let is_known = match name.strip_suffix('*') {
            Some(start) => strings.iter().any(|string| string.name.starts_with(start)),
            None => strings.iter().any(|string| string.name == name),
        };
        match is_known {
            true => Ok(name.to_string()),
            false => Err(format!("the string ${name} is not there")),
        }
    }

    fn or(&mut self, strings: &[Pattern]) -> Result<Expr, String> {
        self.depth += 1;
        if self.depth > DEEPEST {
            return Err("the condition is nested too deep".to_string());
        }
        let left = self.or_inner(strings);
        self.depth -= 1;
        left
    }

    fn or_inner(&mut self, strings: &[Pattern]) -> Result<Expr, String> {
        let mut left = self.and(strings)?;
        while self.take_word("or") {
            left = Expr::Or(Box::new(left), Box::new(self.and(strings)?));
        }
        Ok(left)
    }

    fn and(&mut self, strings: &[Pattern]) -> Result<Expr, String> {
        let mut left = self.not(strings)?;
        while self.take_word("and") {
            left = Expr::And(Box::new(left), Box::new(self.not(strings)?));
        }
        Ok(left)
    }

    fn not(&mut self, strings: &[Pattern]) -> Result<Expr, String> {
        // Any number of them, without going deeper for each
        let mut negated = false;
        while self.take_word("not") {
            negated = !negated;
        }
        let inner = self.comparison(strings)?;
        Ok(match negated {
            true => Expr::Not(Box::new(inner)),
            false => inner,
        })
    }

    fn comparison(&mut self, strings: &[Pattern]) -> Result<Expr, String> {
        let left = self.sum(strings)?;
        for sign in ["==", "!=", "<=", ">=", "<", ">"] {
            if self.take_mark(sign) {
                let right = self.sum(strings)?;
                return Ok(Expr::Compare(sign, Box::new(left), Box::new(right)));
            }
        }
        Ok(left)
    }

    fn sum(&mut self, strings: &[Pattern]) -> Result<Expr, String> {
        let mut left = self.product(strings)?;
        loop {
            let sign = match self.peek() {
                Some(Token::Mark("+")) => '+',
                Some(Token::Mark("-")) => '-',
                _ => return Ok(left),
            };
            self.at += 1;
            left = Expr::Arithmetic(sign, Box::new(left), Box::new(self.product(strings)?));
        }
    }

    fn product(&mut self, strings: &[Pattern]) -> Result<Expr, String> {
        let mut left = self.value(strings)?;
        loop {
            let sign = match self.peek() {
                Some(Token::Mark("*")) => '*',
                Some(Token::Mark("\\")) => '/',
                Some(Token::Mark("%")) => '%',
                _ => return Ok(left),
            };
            self.at += 1;
            left = Expr::Arithmetic(sign, Box::new(left), Box::new(self.value(strings)?));
        }
    }

    /// The range `(a..b)`.
    fn range(&mut self, strings: &[Pattern]) -> Result<(Box<Expr>, Box<Expr>), String> {
        self.expect_mark("(")?;
        let from = self.sum(strings)?;
        self.expect_mark("..")?;
        let to = self.sum(strings)?;
        self.expect_mark(")")?;
        Ok((Box::new(from), Box::new(to)))
    }

    /// What follows a quantity: `of them` or `of ($a, $b*)`, and `in (a..b)`.
    fn of(&mut self, quantity: Quantity, strings: &[Pattern]) -> Result<Expr, String> {
        let mut set = Vec::new();
        if self.take_word("them") {
            if strings.is_empty() {
                return Err("\"them\" needs strings".to_string());
            }
            set.push("*".to_string());
        } else {
            self.expect_mark("(")?;
            loop {
                match self.peek().cloned() {
                    Some(Token::Variable('$', name)) => {
                        self.at += 1;
                        set.push(self.named(strings, &name)?);
                    }
                    _ => {
                        return Err(format!(
                            "a string is expected in a set, not {}: sets of rules are not read",
                            self.shown()
                        ))
                    }
                }
                if !self.take_mark(",") {
                    break;
                }
            }
            self.expect_mark(")")?;
        }
        let place = match self.take_word("in") {
            true => Some(self.range(strings)?),
            false => None,
        };
        Ok(Expr::Of(quantity, set, place))
    }

    fn value(&mut self, strings: &[Pattern]) -> Result<Expr, String> {
        let token = self.peek().cloned();
        self.at += 1;
        let value = match token {
            Some(Token::Mark("(")) => {
                let inner = self.or(strings)?;
                self.expect_mark(")")?;
                inner
            }
            Some(Token::Mark("-")) => {
                if matches!(self.peek(), Some(Token::Mark("-"))) {
                    return Err("two minus signs in a row are not read".to_string());
                }
                Expr::Arithmetic('-', Box::new(Expr::Number(0)), Box::new(self.value(strings)?))
            }
            Some(Token::Number(number)) => Expr::Number(number),
            Some(Token::Variable('$', name)) => {
                let name = self.named(strings, &name)?;
                if name.ends_with('*') {
                    return Err(format!("${name} stands for several strings: say how many of them"));
                }
                if self.take_word("at") {
                    Expr::At(name, Box::new(self.sum(strings)?))
                } else if self.take_word("in") {
                    let (from, to) = self.range(strings)?;
                    Expr::In(name, from, to)
                } else {
                    Expr::Found(name)
                }
            }
            Some(Token::Variable('#', name)) => {
                if self.is_word("in") {
                    return Err("a count in a range is not read".to_string());
                }
                Expr::Count(self.named(strings, &name)?)
            }
            Some(Token::Variable(mark, _)) => {
                return Err(format!("{mark} (the place or length of a match) is not read"))
            }
            Some(Token::Word(word)) => match word.as_str() {
                "true" => Expr::Bool(true),
                "false" => Expr::Bool(false),
                "filesize" => Expr::Filesize,
                "any" => {
                    self.expect_word("of")?;
                    return self.of(Quantity::Any, strings);
                }
                "all" => {
                    self.expect_word("of")?;
                    return self.of(Quantity::All, strings);
                }
                "none" => {
                    self.expect_word("of")?;
                    return self.of(Quantity::None, strings);
                }
                "uint8" | "uint16" | "uint32" | "int8" | "int16" | "int32" | "uint16be"
                | "uint32be" | "int16be" | "int32be" | "uint8be" | "int8be" => {
                    let high_first = word.ends_with("be");
                    let kind = word.trim_end_matches("be");
                    let size = match kind.trim_start_matches(['u', 'i', 'n', 't']) {
                        "8" => 1,
                        "16" => 2,
                        _ => 4,
                    };
                    self.expect_mark("(")?;
                    let place = self.sum(strings)?;
                    self.expect_mark(")")?;
                    Expr::Integer(size, !kind.starts_with('u'), high_first, Box::new(place))
                }
                _ if self.known.contains(&word) => Expr::Rule(word),
                "for" | "entrypoint" | "matches" | "contains" | "defined" | "icontains"
                | "startswith" | "endswith" | "iequals" => {
                    return Err(format!("{word} is not read"))
                }
                _ => {
                    return Err(format!(
                        "{word:?} is not known: it is no rule that stands before, and modules are not read"
                    ))
                }
            },
            _ => {
                self.at -= 1;
                return Err(format!("a value is expected, not {}", self.shown()));
            }
        };
        // A number or a sum before "of" says how many of a set
        if self.take_word("of") {
            return self.of(Quantity::Number(Box::new(value)), strings);
        }
        if self.is_word("matches") || self.is_word("contains") {
            return Err("matches and contains are not read".to_string());
        }
        if matches!(
            self.peek(),
            Some(Token::Mark("&" | "|" | "^" | "~" | "<<" | ">>" | "." | "["))
        ) {
            return Err(format!("{} is not read in a condition", self.shown()));
        }
        Ok(value)
    }

    fn expect_word(&mut self, word: &str) -> Result<(), String> {
        match self.take_word(word) {
            true => Ok(()),
            false => Err(format!("{word:?} is expected, not {}", self.shown())),
        }
    }
}

/// Reads the rules in a text. `known` are the names of rules that were read before.
pub fn parse(text: &str, known: &[String]) -> Result<Vec<Rule>, String> {
    let mut parser = Parser {
        tokens: tokens(text)?,
        at: 0,
        known: known.to_vec(),
        depth: 0,
    };
    let mut rules = Vec::new();
    while parser.peek().is_some() {
        let rule = parser.rule()?;
        if known.contains(&rule.name) || rules.iter().any(|known: &Rule| known.name == rule.name) {
            return Err(format!("there are two rules with the name {}", rule.name));
        }
        rules.push(rule);
    }
    Ok(rules)
}

/// Reads the rules of a file, or of every `.yar` and `.yara` file of a folder.
pub fn load(path: &Path) -> Result<Vec<Rule>, String> {
    let mut files = Vec::new();
    if path.is_dir() {
        let entries =
            std::fs::read_dir(path).map_err(|error| format!("{}: {error}", path.display()))?;
        for entry in entries.flatten() {
            let file = entry.path();
            let ending = file
                .extension()
                .map(|ending| ending.to_string_lossy().to_ascii_lowercase());
            if file.is_file() && matches!(ending.as_deref(), Some("yar" | "yara")) {
                files.push(file);
            }
        }
        files.sort();
    } else {
        files.push(path.to_path_buf());
    }
    let mut rules: Vec<Rule> = Vec::new();
    for file in files {
        let text = std::fs::read(&file).map_err(|error| format!("{}: {error}", file.display()))?;
        let known: Vec<String> = rules.iter().map(|rule| rule.name.clone()).collect();
        let found = parse(&String::from_utf8_lossy(&text), &known)
            .map_err(|error| format!("{}: {error}", file.display()))?;
        rules.extend(found);
    }
    if rules.is_empty() {
        return Err(format!("{}: there are no rules", path.display()));
    }
    Ok(rules)
}

/// Where each string of a rule is in the data.
struct Places<'a> {
    data: &'a [u8],
    found: Vec<(&'a str, Vec<usize>)>,
    /// The rules that matched this data so far.
    matched: &'a [String],
}

impl Places<'_> {
    fn of(&self, name: &str) -> &[usize] {
        self.found
            .iter()
            .find(|found| found.0 == name)
            .map_or(&[], |found| found.1.as_slice())
    }

    /// The strings of a set: all of them, those with a start, or one.
    fn set(&self, names: &[String]) -> Vec<&[usize]> {
        self.found
            .iter()
            .filter(|found| {
                names.iter().any(|name| match name.strip_suffix('*') {
                    Some(start) => found.0.starts_with(start),
                    None => found.0 == name,
                })
            })
            .map(|found| found.1.as_slice())
            .collect()
    }

    fn number(&self, expr: &Expr) -> Option<i64> {
        Some(match expr {
            Expr::Number(number) => *number,
            Expr::Filesize => self.data.len() as i64,
            Expr::Count(name) => self.of(name).len() as i64,
            Expr::Integer(size, signed, high_first, place) => {
                let place = usize::try_from(self.number(place)?).ok()?;
                let bytes = self.data.get(place..place.checked_add(*size)?)?;
                let mut value = 0u64;
                for at in 0..*size {
                    let byte = match high_first {
                        true => bytes[at],
                        false => bytes[size - 1 - at],
                    };
                    value = value << 8 | byte as u64;
                }
                let bits = 8 * *size as u32;
                match *signed && value >> (bits - 1) == 1 {
                    true => value as i64 - (1i64 << bits),
                    false => value as i64,
                }
            }
            Expr::Arithmetic(sign, left, right) => {
                let (left, right) = (self.number(left)?, self.number(right)?);
                match sign {
                    '+' => left.checked_add(right)?,
                    '-' => left.checked_sub(right)?,
                    '*' => left.checked_mul(right)?,
                    '/' => left.checked_div(right)?,
                    _ => left.checked_rem(right)?,
                }
            }
            _ => return None,
        })
    }

    /// Whether a condition holds. What has no value, such as an integer at a place outside
    /// the data, makes what it is compared with not hold.
    fn holds(&self, expr: &Expr) -> bool {
        let within =
            |places: &[usize], from: &Expr, to: &Expr| match (self.number(from), self.number(to)) {
                (Some(from), Some(to)) => places
                    .iter()
                    .any(|place| (from..=to).contains(&(*place as i64))),
                _ => false,
            };
        match expr {
            Expr::Bool(value) => *value,
            Expr::Found(name) => !self.of(name).is_empty(),
            Expr::At(name, place) => self
                .number(place)
                .is_some_and(|place| self.of(name).iter().any(|found| *found as i64 == place)),
            Expr::In(name, from, to) => within(self.of(name), from, to),
            Expr::Of(quantity, names, place) => {
                let set = self.set(names);
                let found = set
                    .iter()
                    .filter(|places| match place {
                        Some((from, to)) => within(places, from, to),
                        None => !places.is_empty(),
                    })
                    .count();
                match quantity {
                    Quantity::Any => found > 0,
                    Quantity::All => found == set.len() && !set.is_empty(),
                    Quantity::None => found == 0,
                    Quantity::Number(number) => self
                        .number(number)
                        .is_some_and(|number| found as i64 >= number && number >= 0),
                }
            }
            Expr::Rule(name) => self.matched.contains(name),
            Expr::Not(inner) => !self.holds(inner),
            Expr::And(left, right) => self.holds(left) && self.holds(right),
            Expr::Or(left, right) => self.holds(left) || self.holds(right),
            Expr::Compare(sign, left, right) => match (self.number(left), self.number(right)) {
                (Some(left), Some(right)) => match *sign {
                    "==" => left == right,
                    "!=" => left != right,
                    "<=" => left <= right,
                    ">=" => left >= right,
                    "<" => left < right,
                    _ => left > right,
                },
                _ => false,
            },
            // A number alone holds if it is not zero
            other => self.number(other).is_some_and(|number| number != 0),
        }
    }
}

/// Where a pattern is in the data: every place, also of matches that overlap.
fn places(pattern: &Pattern, data: &[u8]) -> Vec<usize> {
    let is_letter = |byte: Option<&u8>| byte.is_some_and(u8::is_ascii_alphanumeric);
    let mut found = Vec::new();
    let mut from = 0;
    while from <= data.len() && found.len() < MOST_MATCHES {
        let Some(matched) = pattern.regex.find_at(data, from) else {
            break;
        };
        let (start, end) = (matched.start(), matched.end());
        from = start + 1;
        if end == start {
            continue;
        }
        let alone = match pattern.wide {
            // Before and after a text of two bytes a character stands no letter of two bytes
            true => {
                !(start >= 2 && data[start - 1] == 0 && is_letter(data.get(start - 2)))
                    && !(data.get(end + 1) == Some(&0) && is_letter(data.get(end)))
            }
            false => !(start >= 1 && is_letter(data.get(start - 1))) && !is_letter(data.get(end)),
        };
        if !pattern.fullword || alone {
            found.push(start);
        }
    }
    found
}

/// The rules that match the data.
pub fn matches(rules: &[Rule], data: &[u8]) -> Vec<Match> {
    let data = &data[..data.len().min(MOST_SEARCHED)];
    let mut matched: Vec<String> = Vec::new();
    let mut reported = Vec::new();
    for rule in rules {
        let found: Vec<(&str, Vec<usize>)> = rule
            .strings
            .iter()
            .map(|pattern| (pattern.name.as_str(), places(pattern, data)))
            .collect();
        let state = Places {
            data,
            found,
            matched: &matched,
        };
        if !state.holds(&rule.condition) {
            continue;
        }
        if !rule.private {
            reported.push(Match {
                rule: rule.name.clone(),
                weight: rule.weight,
                description: rule.meta.get("description").cloned().unwrap_or_default(),
                tags: rule.tags.clone(),
                strings: state
                    .found
                    .iter()
                    .filter(|found| !found.1.is_empty())
                    .map(|found| format!("${} at 0x{:x}", found.0, found.1[0]))
                    .collect(),
            });
        }
        matched.push(rule.name.clone());
    }
    reported
}

#[cfg(test)]
mod tests {
    use super::*;

    fn names(rules: &str, data: &[u8]) -> Vec<String> {
        let rules = parse(rules, &[]).unwrap_or_else(|error| panic!("{error}"));
        matches(&rules, data)
            .into_iter()
            .map(|found| found.rule)
            .collect()
    }

    fn holds(condition: &str, data: &[u8]) -> bool {
        let rule = format!(
            "rule r {{ strings: $a = \"abc\" $b = \"xyz\" nocase $c1 = {{ 4D 5A }} $c2 = /ab+c/ condition: {condition} }}"
        );
        names(&rule, data) == ["r"]
    }

    fn refused(rules: &str) -> String {
        match parse(rules, &[]) {
            Ok(_) => panic!("read: {rules}"),
            Err(error) => error,
        }
    }

    #[test]
    fn text_strings_and_their_modifiers_are_matched() {
        let rule = |string: &str| format!("rule r {{ strings: $a = {string} condition: $a }}");
        let wide: Vec<u8> = "cmd.exe"
            .encode_utf16()
            .flat_map(u16::to_le_bytes)
            .collect();
        assert_eq!(names(&rule("\"cmd.exe\""), b"run cmd.exe now"), ["r"]);
        // A full stop is a full stop, and the case counts
        assert!(names(&rule("\"cmd.exe\""), b"run cmdxexe, CMD.EXE").is_empty());
        assert_eq!(names(&rule("\"cmd.exe\" nocase"), b"CMD.Exe"), ["r"]);
        assert!(names(&rule("\"cmd.exe\""), &wide).is_empty());
        assert_eq!(names(&rule("\"cmd.exe\" wide"), &wide), ["r"]);
        assert!(names(&rule("\"cmd.exe\" wide"), b"cmd.exe").is_empty());
        assert_eq!(names(&rule("\"cmd.exe\" wide ascii"), b"cmd.exe"), ["r"]);
        assert_eq!(
            names(
                &rule("\"cmd.exe\" ascii wide nocase"),
                &wide.to_ascii_uppercase()
            ),
            ["r"]
        );
        assert_eq!(names(&rule("\"a\\x00\\\"\\\\\\n\""), b"a\x00\"\\\n"), ["r"]);
        assert_eq!(names(&rule("\"\\xff\\xfe\""), &[1, 0xff, 0xfe]), ["r"]);
        // A whole word
        assert_eq!(names(&rule("\"Shell\" fullword"), b"x = Shell(y)"), ["r"]);
        assert!(names(&rule("\"Shell\" fullword"), b"ShellExecute, WScriptShell").is_empty());
        assert_eq!(
            names(&rule("\"Shell\" fullword"), b"WScriptShell Shell"),
            ["r"]
        );
        let mut longer = wide.clone();
        longer.extend([b'x', 0]);
        assert!(names(&rule("\"cmd.exe\" wide fullword"), &longer).is_empty());
        assert_eq!(names(&rule("\"cmd.exe\" wide fullword"), &wide), ["r"]);
    }

    #[test]
    fn hex_strings_and_regular_expressions_are_matched() {
        let rule = |string: &str| format!("rule r {{ strings: $a = {string} condition: $a }}");
        let data = b"\x00\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1\x0a\x0b";
        assert_eq!(names(&rule("{ D0 CF 11 E0 }"), data), ["r"]);
        assert_eq!(names(&rule("{ d0cf ?? e0 a? ?1 }"), data), ["r"]);
        assert!(names(&rule("{ D0 CF 12 }"), data).is_empty());
        assert!(names(&rule("{ D0 CF ?? E0 B? }"), data).is_empty());
        assert_eq!(names(&rule("{ D0 [2] E0 [0-2] B1 }"), data), ["r"]);
        assert_eq!(names(&rule("{ D0 [1-] 0B }"), data), ["r"]);
        assert!(names(&rule("{ D0 [3] E0 }"), data).is_empty());
        assert_eq!(names(&rule("{ D0 ( 00 | CF 11 | FF ) E0 }"), data), ["r"]);
        assert!(names(&rule("{ D0 ( 00 | CF | FF ) E0 }"), data).is_empty());
        // A jump goes over line ends as over any byte
        assert_eq!(names(&rule("{ E1 [1] 0B }"), data), ["r"]);

        assert_eq!(
            names(&rule("/https?:\\/\\/[a-z.]+\\/x/"), b"see http://a.test/x"),
            ["r"]
        );
        assert!(names(&rule("/a.c/"), b"a\nc").is_empty());
        assert_eq!(names(&rule("/a.c/s"), b"a\nc"), ["r"]);
        assert_eq!(names(&rule("/powershell/i"), b"PowerShell"), ["r"]);
        assert_eq!(names(&rule("/pow/ nocase fullword"), b"a POW b"), ["r"]);
        assert_eq!(
            names(&rule("/[\\x80-\\xff]{4}/"), &[0x80, 0x90, 0xa0, 0xff]),
            ["r"]
        );
    }

    #[test]
    fn conditions_are_worked_out() {
        let data = b"MZ abc ABC xyz abc abbc";
        for (condition, expected) in [
            ("$a", true),
            ("$a and $b and not false", true),
            ("$a and not $b or false", false),
            ("not ($a or $b)", false),
            ("#a == 2 and #b >= 1 and #a != 3", true),
            ("#a > 2", false),
            ("#c2 == 3", true),
            ("$c1 at 0 and not $a at 0", true),
            ("$a at 3", true),
            ("$a at 2 + 1 and $a at 15", true),
            ("$a in (0..2)", false),
            ("$a in (10..20)", true),
            ("any of them", true),
            ("all of them", true),
            ("none of them", false),
            ("2 of them", true),
            ("5 of them", false),
            ("2 of ($c*)", true),
            ("all of ($a, $b)", true),
            ("any of ($c*) in (1..3)", true),
            ("all of ($c*) in (0..3)", true),
            ("all of ($c*) in (0..2)", false),
            ("1 of ($a, $c1) in (0..0)", true),
            (
                "filesize == 23 and filesize < 1KB and filesize > 2 * 10",
                true,
            ),
            (
                "filesize \\ 2 == 11 and filesize % 2 == 1 and filesize - 3 == 20",
                true,
            ),
            ("uint16(0) == 0x5A4D", true),
            ("uint16be(0) == 0x4D5A and uint8(1) == 0x5a", true),
            ("uint32(0) == 0x61205A4D", true),
            ("uint32(100) == 0", false),
            ("not uint32(100) == 0", true),
            ("int8(0) == 77", true),
            ("true and (false or true)", true),
            ("#a", true),
            ("-1 + 1", false),
        ] {
            assert_eq!(holds(condition, data), expected, "{condition}");
        }
        assert!(holds(
            "int16(0) == -2 and int8be(0) == -2 and uint16(0) == 0xfffe",
            &[0xfe, 0xff]
        ));
        // Matches that overlap are all counted
        let rules = "rule r { strings: $a = \"aa\" condition: #a == 3 }";
        assert_eq!(names(rules, b"aaaa"), ["r"]);
    }

    #[test]
    fn rules_use_those_before_them_and_say_what_they_are() {
        let rules = r#"
            // What comes first
            private rule is_program { condition: uint16(0) == 0x5A4D }
            /* and what
               is reported */
            rule downloader : loader office {
                meta:
                    description = "A program that names a download function"
                    author = "someone"
                    weight = 8
                    reviewed = true
                strings:
                    $api = "URLDownloadToFile" ascii wide
                condition:
                    is_program and $api
            }
            rule other { condition: not downloader and filesize > 0 }
        "#;
        let rules = parse(rules, &[]).unwrap();
        assert_eq!(rules[1].tags, ["loader", "office"]);
        assert_eq!(rules[1].meta["reviewed"], "true");
        let found = matches(&rules, b"MZ..URLDownloadToFileA");
        assert_eq!(
            found,
            [Match {
                rule: "downloader".to_string(),
                weight: 8,
                description: "A program that names a download function".to_string(),
                tags: vec!["loader".to_string(), "office".to_string()],
                strings: vec!["$api at 0x4".to_string()],
            }]
        );
        let found = matches(&rules, b"URLDownloadToFileA");
        assert_eq!(found.len(), 1);
        assert_eq!((found[0].rule.as_str(), found[0].weight), ("other", 5));
    }

    #[test]
    fn what_is_not_read_is_refused_with_the_reason() {
        for (rules, reason) in [
            (
                "import \"pe\" rule r { condition: true }",
                "import is not read",
            ),
            ("rule r { condition: pe.is_dll() }", "\"pe\" is not known"),
            (
                "rule r { strings: $a = \"x\" xor condition: $a }",
                "the modifier xor is not read",
            ),
            (
                "rule r { strings: $a = \"x\" base64 condition: $a }",
                "the modifier base64",
            ),
            (
                "rule r { strings: $a = /x/ wide condition: $a }",
                "wide is not read",
            ),
            (
                "rule r { strings: $a = /\\bx/ condition: $a }",
                "\\b is not read",
            ),
            (
                "rule r { strings: $a = /x/m condition: $a }",
                "the flags /m",
            ),
            ("rule r { strings: $a = /(x/ condition: $a }", "rule r: $a:"),
            (
                "rule r { strings: $a = \"x\" condition: for any i in (1..2) : ($a at i) }",
                "for is not read",
            ),
            (
                "rule r { strings: $a = \"x\" condition: @a[1] > 2 }",
                "the place or length",
            ),
            (
                "rule r { strings: $a = \"x\" condition: $b }",
                "the string $b is not there",
            ),
            (
                "rule r { strings: $a = \"x\" condition: $a* }",
                "several strings",
            ),
            (
                "rule r { strings: $a = { 4G } condition: $a }",
                "4G is no byte",
            ),
            (
                "rule r { strings: $a = { 4D [5-2] 5A } condition: $a }",
                "the jump [5-2]",
            ),
            (
                "rule r { strings: $a = { 4D 5 } condition: $a }",
                "half a byte",
            ),
            (
                "rule r { strings: $a = \"x\" $a = \"y\" condition: $a }",
                "a name of its own",
            ),
            ("rule r { condition: any of them }", "needs strings"),
            (
                "rule r { condition: 1 of (r*) }",
                "sets of rules are not read",
            ),
            (
                "rule r { condition: filesize & 1 == 1 }",
                "is not read in a condition",
            ),
            ("rule r { condition: uint16(0) == 1.5 }", "fraction"),
            ("rule r { meta: weight = 99 condition: true }", "the weight"),
            ("global rule r { condition: true }", "global rules"),
            (
                "rule r { condition: later } rule later { condition: true }",
                "\"later\" is not known",
            ),
            (
                "rule r { condition: true } rule r { condition: true }",
                "two rules",
            ),
            ("rule r { condition: true", "\"}\" is expected"),
            ("rule r { strings: $a = \"x", "a text is not closed"),
            ("rule { condition: true }", "the name of a rule"),
            ("rule r { condition: }", "a value is expected"),
        ] {
            let error = refused(rules);
            assert!(error.contains(reason), "{rules}\n{error}");
        }
    }

    #[test]
    fn large_and_broken_input_does_no_harm() {
        let rules = parse(
            "rule r { strings: $a = \"a\" $b = { 61 [0-2000] 61 } $c = /a*a*a*a*b/ condition: #a > 100 and ($b or $c or true) }",
            &[],
        )
        .unwrap();
        let started = std::time::Instant::now();
        assert_eq!(matches(&rules, &vec![b'a'; 2_000_000]).len(), 1);
        assert!(matches(&rules, b"").is_empty());
        assert!(started.elapsed().as_secs() < 60);
        for broken in [
            "rule",
            "rule r {",
            "rule r { strings: $",
            "$",
            "\"",
            "{",
            "/",
            "rule r { condition: ((((",
            "rule r { strings: $a = { ( } condition: $a }",
        ] {
            assert!(parse(broken, &[]).is_err(), "{broken}");
        }
        assert!(parse(&"(".repeat(100_000), &[]).is_err());
    }
}
