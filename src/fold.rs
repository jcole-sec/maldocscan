//! Works out the text that a script builds from constants.
//!
//! Scripts and macros keep an address or a command in pieces: in variables, in text with
//! filler that `Replace` takes out, in the format operator of PowerShell, in the substrings
//! of a batch variable. Here such expressions are worked out from the text in quote marks
//! and the numbers that the script itself holds. Nothing is run: a function that asks the
//! system for anything has no result, and what depends on it is left out.
//!
//! The order of a script is taken as it is written. Loops, branches and calls are not
//! followed, and a name that is given something unknown is unknown from there on.

use regex::Regex;
use std::collections::HashMap;
use std::sync::OnceLock;

/// The longest text that one expression may give.
const LONGEST: usize = 1 << 20;
/// How many steps are spent on one text in one language.
const MOST_STEPS: usize = 4_000_000;
/// How deep expressions may be nested.
const DEEPEST: usize = 40;
/// The most results that one language gives for a text.
const MOST_RESULTS: usize = 2_000;
/// The largest text that is looked at.
const LARGEST_TEXT: usize = 8 << 20;

#[derive(Debug, Clone, Copy, PartialEq)]
enum Language {
    /// VBA and VBScript.
    Basic,
    /// JavaScript and JScript.
    Java,
    PowerShell,
}

#[derive(Debug, Clone, PartialEq)]
enum Value {
    Text(String),
    Number(i64),
    List(Vec<Value>),
}

impl Value {
    fn text(&self) -> String {
        match self {
            Value::Text(text) => text.clone(),
            Value::Number(number) => number.to_string(),
            Value::List(items) => items.iter().map(Value::text).collect::<Vec<_>>().join(" "),
        }
    }

    fn number(&self) -> Option<i64> {
        match self {
            Value::Number(number) => Some(*number),
            Value::Text(text) => text.trim().parse().ok(),
            Value::List(_) => None,
        }
    }

    fn list(&self) -> Vec<Value> {
        match self {
            Value::List(items) => items.clone(),
            other => vec![other.clone()],
        }
    }
}

/// The character with a code, as a text.
fn character(code: i64) -> Option<Value> {
    char::from_u32(u32::try_from(code).ok()?).map(|found| Value::Text(found.to_string()))
}

/// Part of a text, counted in characters.
fn part(text: &str, start: i64, length: i64) -> String {
    text.chars()
        .skip(start.max(0) as usize)
        .take(length.max(0) as usize)
        .collect()
}

/// Text in which `from` is replaced, whatever its case if `any_case` is set.
fn replaced(text: &str, from: &str, to: &str, any_case: bool) -> Option<String> {
    if from.is_empty() {
        return Some(text.to_string());
    }
    if text.len() / from.len() * to.len() > LONGEST {
        return None;
    }
    if !any_case {
        return Some(text.replace(from, to));
    }
    let pattern = Regex::new(&format!("(?i){}", regex::escape(from))).ok()?;
    Some(pattern.replace_all(text, regex::NoExpand(to)).into_owned())
}

/// Whether a pattern has no character that means something else in a regular expression.
fn is_literal(pattern: &str) -> bool {
    !pattern.chars().any(|c| {
        matches!(
            c,
            '\\' | '^' | '$' | '.' | '|' | '?' | '*' | '+' | '(' | ')' | '[' | ']' | '{' | '}'
        )
    })
}

fn split(text: &str, at: &str) -> Value {
    Value::List(match at.is_empty() {
        true => text.chars().map(|c| Value::Text(c.to_string())).collect(),
        false => text.split(at).map(|p| Value::Text(p.to_string())).collect(),
    })
}

/// The names a script has given values to, and what is left of the steps.
struct State {
    language: Language,
    names: HashMap<String, Value>,
    steps: usize,
}

impl State {
    fn key(&self, name: &str) -> String {
        match self.language {
            Language::Java => name.to_string(),
            _ => name.replace(['{', '}'], "").to_ascii_lowercase(),
        }
    }
}

struct Parser<'a> {
    text: &'a [char],
    at: usize,
    state: &'a mut State,
    depth: usize,
    /// How many operators, calls and names went into the value. A text in quote marks alone
    /// is nothing that was worked out.
    worked: usize,
}

impl Parser<'_> {
    fn peek(&self) -> Option<char> {
        self.text.get(self.at).copied()
    }

    fn blanks(&mut self) {
        while self.peek().is_some_and(|c| c.is_whitespace()) {
            self.at += 1;
        }
    }

    fn take(&mut self, wanted: char) -> bool {
        self.blanks();
        let found = self.peek() == Some(wanted);
        if found {
            self.at += 1;
        }
        found
    }

    /// Takes a word of an operator, for example `-join` or `Xor`, whatever its case.
    fn word(&mut self, wanted: &str) -> bool {
        self.blanks();
        let end = self.at + wanted.len();
        let is_there = self.text.get(self.at..end).is_some_and(|found| {
            found
                .iter()
                .zip(wanted.chars())
                .all(|(a, b)| a.eq_ignore_ascii_case(&b))
        }) && !self
            .text
            .get(end)
            .is_some_and(|c| c.is_ascii_alphanumeric() || *c == '_');
        if is_there {
            self.at = end;
        }
        is_there
    }

    fn spend(&mut self, steps: usize) -> Option<()> {
        // Once the steps are used up they stay so, and nothing more is worked out
        let left = self.state.steps.checked_sub(steps);
        self.state.steps = left.unwrap_or(0);
        left.map(|_| ())
    }

    fn made(&mut self, text: String) -> Option<Value> {
        self.spend(1 + text.len() / 16)?;
        self.worked += 1;
        (text.len() <= LONGEST).then_some(Value::Text(text))
    }

    /// An expression whose operators bind at least as tight as `least`.
    fn expression(&mut self, least: u8) -> Option<Value> {
        self.spend(1)?;
        self.depth += 1;
        if self.depth > DEEPEST {
            return None;
        }
        let mut left = self.unary()?;
        loop {
            let before = self.at;
            self.blanks();
            match self.operator(least, &left) {
                Some(Some(value)) => left = value,
                // No operator, or one whose other side is not known: the value ends before it
                _ => {
                    self.at = before;
                    break;
                }
            }
        }
        self.depth -= 1;
        Some(left)
    }

    /// Takes one operator and its right side. `None` if there is no operator that is known
    /// here, `Some(None)` if there is no value.
    fn operator(&mut self, least: u8, left: &Value) -> Option<Option<Value>> {
        use Language::*;
        let language = self.state.language;
        if least == 0
            && language == PowerShell
            && self.peek() == Some('|')
            && self.text.get(self.at + 1) != Some(&'|')
        {
            self.at += 1;
            self.blanks();
            return self.for_each(left);
        }
        if least <= 1
            && (language == Basic && self.word("xor")
                || language == PowerShell && self.word("-bxor")
                || language == Java && self.take('^'))
        {
            let right = self.expression(2)?;
            self.worked += 1;
            return Some((|| Some(Value::Number(left.number()? ^ right.number()?)))());
        }
        if least <= 2 && language == Basic && self.peek() == Some('&') {
            self.at += 1;
            let right = self.expression(3)?;
            return Some(self.made(left.text() + &right.text()));
        }
        if least <= 2 && language == PowerShell {
            if self.word("-join") {
                let by = self.expression(3)?.text();
                let items: Vec<String> = left.list().iter().map(Value::text).collect();
                return Some(self.made(items.join(&by)));
            }
            if self.word("-split") || self.word("-csplit") || self.word("-isplit") {
                let by = self.expression(3)?.text();
                self.worked += 1;
                return Some(is_literal(&by).then(|| split(&left.text(), &by)));
            }
            let exact = self.word("-creplace");
            if exact || self.word("-replace") || self.word("-ireplace") {
                let from = self.expression(3)?.text();
                let to = match self.take(',') {
                    true => self.expression(3)?.text(),
                    false => String::new(),
                };
                if !is_literal(&from) || to.contains('$') {
                    return Some(None);
                }
                let text = replaced(&left.text(), &from, &to, !exact)?;
                return Some(self.made(text));
            }
        }
        if least <= 5 && language == PowerShell && self.word("-f") {
            let mut items = Vec::new();
            loop {
                match self.expression(6)? {
                    Value::List(more) => items.extend(more),
                    one => items.push(one),
                }
                if !self.take(',') {
                    break;
                }
            }
            let text = formatted(&left.text(), &items)?;
            return Some(self.made(text));
        }
        if least <= 3 && self.peek() == Some('+') {
            if matches!(self.text.get(self.at + 1), Some('+' | '=')) {
                return None;
            }
            self.at += 1;
            let right = self.expression(4)?;
            return Some(match (left, &right) {
                (Value::Number(a), Value::Number(b)) => {
                    self.worked += 1;
                    a.checked_add(*b).map(Value::Number)
                }
                (Value::List(a), b) if language == PowerShell => {
                    self.spend(a.len())?;
                    let mut items = a.clone();
                    items.extend(b.list());
                    Some(Value::List(items))
                }
                _ => self.made(left.text() + &right.text()),
            });
        }
        if least <= 3
            && self.peek() == Some('-')
            && !self
                .text
                .get(self.at + 1)
                .is_some_and(|c| language == PowerShell && c.is_ascii_alphabetic())
        {
            self.at += 1;
            let right = self.expression(4)?;
            self.worked += 1;
            return Some((|| {
                Some(Value::Number(left.number()?.checked_sub(right.number()?)?))
            })());
        }
        if least <= 4 {
            let sign = match self.peek() {
                Some('*') => '*',
                Some('/') => '/',
                Some('%') if language != Basic => '%',
                _ if language == Basic && self.word("mod") => '%',
                _ => return None,
            };
            if self.peek() == Some(sign) {
                self.at += 1;
            }
            let right = self.expression(5)?;
            self.worked += 1;
            return Some((|| {
                let (a, b) = (left.number()?, right.number()?);
                match sign {
                    '*' => a.checked_mul(b),
                    // A division with a rest has another result in each language
                    '/' => a
                        .checked_rem(b)
                        .filter(|rest| *rest == 0)
                        .and(a.checked_div(b)),
                    _ => a.checked_rem(b),
                }
                .map(Value::Number)
            })());
        }
        None
    }

    /// `| % { ... }` and `| ForEach-Object { ... }` of PowerShell: what the block gives for
    /// each item, which the block calls `$_`. `None` if another command follows the bar.
    fn for_each(&mut self, left: &Value) -> Option<Option<Value>> {
        if !self.take('%') && !self.word("foreach-object") && !self.word("foreach") {
            return None;
        }
        self.blanks();
        if self.peek() != Some('{') {
            return None;
        }
        let start = self.at + 1;
        let end = block_end(self.text, self.at)?;
        self.at = end + 1;
        let items = match left {
            Value::List(items) => items.clone(),
            other => vec![other.clone()],
        };
        let body = &self.text[start..end];
        let (it, item) = ("$_".to_string(), "$psitem".to_string());
        let before = (self.state.names.remove(&it), self.state.names.remove(&item));
        let mut made = Vec::with_capacity(items.len().min(1 << 16));
        let mut whole = true;
        let mut size = 0;
        for value in items {
            if self.spend(4).is_none() {
                whole = false;
                break;
            }
            self.state.names.insert(it.clone(), value.clone());
            self.state.names.insert(item.clone(), value);
            let mut parser = Parser {
                text: body,
                at: 0,
                state: self.state,
                depth: self.depth,
                worked: 0,
            };
            let value = parser.expression(0);
            parser.blanks();
            // A bar inside the block, or more than one statement, is not followed
            let rest = parser.text[parser.at..]
                .iter()
                .all(|c| c.is_whitespace() || *c == ';');
            match value.filter(|_| rest) {
                Some(value) => {
                    size += value_size(&value);
                    if size > LONGEST {
                        whole = false;
                        break;
                    }
                    made.push(value);
                }
                None => {
                    whole = false;
                    break;
                }
            }
        }
        for (name, value) in [(it, before.0), (item, before.1)] {
            match value {
                Some(value) => self.state.names.insert(name, value),
                None => self.state.names.remove(&name),
            };
        }
        self.worked += 1;
        Some(whole.then_some(Value::List(made)))
    }

    fn unary(&mut self) -> Option<Value> {
        self.blanks();
        let language = self.state.language;
        let value = match self.peek()? {
            '-' if language == Language::PowerShell && self.word("-join") => {
                let items = self.expression(5)?.list();
                let text: String = items.iter().map(Value::text).collect();
                return self.made(text);
            }
            '-' => {
                self.at += 1;
                Value::Number(self.unary()?.number()?.checked_neg()?)
            }
            '(' => {
                self.at += 1;
                let value = self.items(')')?;
                match value.len() {
                    1 => value.into_iter().next()?,
                    _ if language == Language::PowerShell => Value::List(value),
                    _ => return None,
                }
            }
            '@' if language == Language::PowerShell => {
                self.at += 1;
                if !self.take('(') {
                    return None;
                }
                Value::List(self.items(')')?)
            }
            '[' if language == Language::Java => {
                self.at += 1;
                Value::List(self.items(']')?)
            }
            '[' if language == Language::PowerShell => return self.typed(),
            '"' => self.quoted('"')?,
            '\'' if language != Language::Basic => self.quoted('\'')?,
            '0'..='9' => self.digits()?,
            '&' if language == Language::Basic => {
                self.at += 1;
                if !matches!(self.peek(), Some('h' | 'H')) {
                    return None;
                }
                self.at += 1;
                let number = self.radix(16)?;
                self.take('&');
                Value::Number(number)
            }
            c if c.is_alphabetic() || c == '_' || c == '$' => self.name()?,
            _ => return None,
        };
        self.after(value)
    }

    /// The values up to a closing bracket, between commas.
    fn items(&mut self, close: char) -> Option<Vec<Value>> {
        let mut items = Vec::new();
        if self.take(close) {
            return Some(items);
        }
        loop {
            items.push(self.expression(0)?);
            if self.take(close) {
                return Some(items);
            }
            if !self.take(',') {
                return None;
            }
        }
    }

    fn radix(&mut self, radix: u32) -> Option<i64> {
        let start = self.at;
        while self.peek().is_some_and(|c| c.is_digit(radix)) {
            self.at += 1;
        }
        let digits: String = self.text[start..self.at].iter().collect();
        i64::from_str_radix(&digits, radix).ok()
    }

    fn digits(&mut self) -> Option<Value> {
        let is_hex =
            self.peek() == Some('0') && matches!(self.text.get(self.at + 1), Some('x' | 'X'));
        if is_hex {
            self.at += 2;
        }
        let number = self.radix(if is_hex { 16 } else { 10 })?;
        // Numbers with a fraction are not read
        let is_fraction = self.peek() == Some('.')
            && self.text.get(self.at + 1).is_some_and(char::is_ascii_digit);
        (!is_fraction).then_some(Value::Number(number))
    }

    /// Text in quote marks.
    fn quoted(&mut self, mark: char) -> Option<Value> {
        let language = self.state.language;
        self.at += 1;
        let mut text = String::new();
        loop {
            let c = self.peek()?;
            self.at += 1;
            if self.at.is_multiple_of(16) {
                self.spend(1)?;
            }
            if c == mark {
                if language != Language::Java && self.peek() == Some(mark) {
                    self.at += 1;
                    text.push(mark);
                    continue;
                }
                break;
            }
            match (language, c) {
                (Language::Java, '\\') => {
                    let escaped = self.peek()?;
                    self.at += 1;
                    match escaped {
                        'n' => text.push('\n'),
                        'r' => text.push('\r'),
                        't' => text.push('\t'),
                        'x' | 'u' => {
                            let length = if escaped == 'x' { 2 } else { 4 };
                            let code: String =
                                self.text.get(self.at..self.at + length)?.iter().collect();
                            self.at += length;
                            text.push(char::from_u32(u32::from_str_radix(&code, 16).ok()?)?);
                            self.worked += 1;
                        }
                        other => text.push(other),
                    }
                }
                (Language::PowerShell, '`') if mark == '"' => {
                    let escaped = self.peek()?;
                    self.at += 1;
                    match escaped {
                        'n' => text.push('\n'),
                        'r' => text.push('\r'),
                        't' => text.push('\t'),
                        '0' | 'a' | 'b' | 'f' | 'v' => {}
                        other => text.push(other),
                    }
                }
                (Language::PowerShell, '$') if mark == '"' => {
                    let from = self.at;
                    let braced = self.peek() == Some('{');
                    self.at += braced as usize;
                    let name_from = self.at;
                    while self.peek().is_some_and(|c| c.is_alphanumeric() || c == '_') {
                        self.at += 1;
                    }
                    let name: String = self.text[name_from..self.at].iter().collect();
                    let closed = !braced || self.peek() == Some('}');
                    let known = self
                        .state
                        .names
                        .get(&format!("${}", name.to_ascii_lowercase()));
                    match known.filter(|_| closed) {
                        Some(value) => {
                            text.push_str(&value.text());
                            self.at += braced as usize;
                            self.worked += 1;
                        }
                        // A name that is not known stays as it is written
                        None => {
                            self.at = from;
                            text.push('$');
                        }
                    }
                }
                _ => text.push(c),
            }
            if text.len() > LONGEST {
                return None;
            }
        }
        Some(Value::Text(text))
    }

    /// `[char]65`, `[string]::Join(...)` and the other forms that start with a type.
    fn typed(&mut self) -> Option<Value> {
        let start = self.at + 1;
        let mut open = 0;
        loop {
            match self.peek()? {
                '[' => open += 1,
                ']' => open -= 1,
                c if c.is_alphanumeric() || c == '.' => {}
                _ => return None,
            }
            self.at += 1;
            if open == 0 {
                break;
            }
            // No name of a type is this long
            if self.at - start > 80 {
                return None;
            }
        }
        let name: String = self.text[start..self.at - 1].iter().collect();
        let name = name.to_ascii_lowercase();
        let name = name.trim_start_matches("system.").to_string();
        if self.text.get(self.at) == Some(&':') && self.text.get(self.at + 1) == Some(&':') {
            self.at += 2;
            let method = self.plain_name().to_ascii_lowercase();
            // [Text.Encoding]::ASCII.GetString(bytes)
            if name.ends_with("encoding") && self.take('.') {
                if !self.word("getstring") || !self.take('(') {
                    return None;
                }
                let given = self.items(')')?;
                let bytes = bytes_of(given.first()?)?;
                self.spend(bytes.len() / 4)?;
                let text = match method.as_str() {
                    "unicode" => {
                        let units: Vec<u16> = bytes
                            .as_chunks::<2>()
                            .0
                            .iter()
                            .map(|pair| u16::from_le_bytes(*pair))
                            .collect();
                        String::from_utf16_lossy(&units)
                    }
                    "bigendianunicode" => {
                        let units: Vec<u16> = bytes
                            .as_chunks::<2>()
                            .0
                            .iter()
                            .map(|pair| u16::from_be_bytes(*pair))
                            .collect();
                        String::from_utf16_lossy(&units)
                    }
                    "utf8" => String::from_utf8_lossy(&bytes).into_owned(),
                    "ascii" | "default" | "utf7" => {
                        bytes.iter().map(|byte| *byte as char).collect()
                    }
                    _ => return None,
                };
                let value = self.made(text)?;
                return self.after(value);
            }
            if !self.take('(') {
                return None;
            }
            let given = self.items(')')?;
            let value = match (name.as_str(), method.as_str()) {
                ("convert", "frombase64string") => {
                    let text = given.first()?.text();
                    // Longer texts are unpacked as Base64 where packed text is looked for
                    if text.len() > 1 << 18 {
                        return None;
                    }
                    let bytes = from_base64(&text)?;
                    self.spend(bytes.len())?;
                    self.worked += 1;
                    Value::List(
                        bytes
                            .into_iter()
                            .map(|byte| Value::Number(byte as i64))
                            .collect(),
                    )
                }
                ("string", "join") => {
                    let items: Vec<String> = match &given[..] {
                        [_, Value::List(items)] => items.iter().map(Value::text).collect(),
                        [_, rest @ ..] => rest.iter().map(Value::text).collect(),
                        [] => return None,
                    };
                    self.made(items.join(&given[0].text()))?
                }
                ("string", "concat") => {
                    let text: String = given
                        .iter()
                        .flat_map(Value::list)
                        .map(|v| v.text())
                        .collect();
                    self.made(text)?
                }
                ("string", "format") => {
                    let (form, items) = given.split_first()?;
                    let text = formatted(&form.text(), items)?;
                    self.made(text)?
                }
                ("convert", "toint32" | "toint16" | "tobyte") => {
                    let radix = given.get(1).and_then(Value::number).unwrap_or(10);
                    let radix = u32::try_from(radix).ok().filter(|r| (2..=36).contains(r))?;
                    Value::Number(i64::from_str_radix(given.first()?.text().trim(), radix).ok()?)
                }
                ("convert", "tochar") => character(given.first()?.number()?)?,
                _ => return None,
            };
            return self.after(value);
        }
        let value = self.expression(6)?;
        self.worked += 1;
        match name.as_str() {
            "char" => match &value {
                Value::Number(code) => character(*code),
                Value::Text(text) if text.chars().count() == 1 => Some(value),
                _ => None,
            },
            "char[]" => match &value {
                Value::Text(text) => Some(split(text, "")),
                Value::List(items) => items
                    .iter()
                    .map(|item| match item {
                        Value::Number(code) => character(*code),
                        other => Some(other.clone()),
                    })
                    .collect::<Option<Vec<_>>>()
                    .map(Value::List),
                Value::Number(code) => character(*code),
            },
            "string" => Some(Value::Text(value.text())),
            "int" | "int32" | "byte" => match &value {
                Value::Text(text) if text.chars().count() == 1 => {
                    text.chars().next().map(|c| Value::Number(c as i64))
                }
                other => other.number().map(Value::Number),
            },
            "array" | "string[]" | "object[]" => Some(Value::List(value.list())),
            _ => None,
        }
    }

    fn plain_name(&mut self) -> String {
        let start = self.at;
        while self.peek().is_some_and(|c| c.is_alphanumeric() || c == '_') {
            self.at += 1;
        }
        self.text[start..self.at].iter().collect()
    }

    /// A variable, or a function that is called.
    fn name(&mut self) -> Option<Value> {
        let language = self.state.language;
        let mut name = String::new();
        if self.peek() == Some('$') {
            self.at += 1;
            name.push('$');
            if self.peek() == Some('{') {
                self.at += 1;
                name += &self.plain_name();
                if !self.take('}') {
                    return None;
                }
            } else {
                name += &self.plain_name();
            }
            // $env:name and the like ask the system
            if self.peek() == Some(':') {
                self.at += 1;
                name.push(':');
                name += &self.plain_name();
            }
            if language == Language::PowerShell {
                let lower = name.to_ascii_lowercase();
                let always = ALWAYS.iter().find(|known| known.0 == lower);
                if let (Some((_, value)), false) = (
                    always,
                    self.state.names.contains_key(&self.state.key(&name)),
                ) {
                    self.worked += 1;
                    return Some(Value::Text(value.to_string()));
                }
            }
            if name.contains(':') {
                return None;
            }
        } else {
            name = self.plain_name();
        }
        if name.is_empty() {
            return None;
        }
        if let Some(value) = self.state.names.get(&self.state.key(&name)).cloned() {
            self.spend(1 + value_size(&value) / 16)?;
            self.worked += 1;
            return Some(value);
        }
        match language {
            Language::PowerShell => None,
            Language::Java => {
                if name == "String" && self.take('.') && self.word("fromcharcode") && self.take('(')
                {
                    let codes = self.items(')')?;
                    let text = codes
                        .iter()
                        .map(|code| Some(character(code.number()?)?.text()))
                        .collect::<Option<String>>()?;
                    return self.made(text);
                }
                if (name == "unescape" || name == "decodeURIComponent") && self.take('(') {
                    let given = self.items(')')?;
                    let text = unescaped(&given.first()?.text());
                    return self.made(text);
                }
                None
            }
            Language::Basic => {
                if self.peek() == Some('$') {
                    self.at += 1;
                }
                if !self.take('(') {
                    return None;
                }
                let given = self.items(')')?;
                self.basic_function(&name.to_ascii_lowercase(), &given)
            }
        }
    }

    fn basic_function(&mut self, name: &str, given: &[Value]) -> Option<Value> {
        let text = || given.first().map(Value::text);
        let number = |at: usize| given.get(at).and_then(Value::number);
        let everything = i64::MAX;
        let made = match name {
            "chr" | "chrw" | "chrb" => character(number(0)?)?.text(),
            "replace" => {
                if given.len() > 3 {
                    return None;
                }
                replaced(
                    &text()?,
                    &given.get(1)?.text(),
                    &given.get(2)?.text(),
                    false,
                )?
            }
            "strreverse" => text()?.chars().rev().collect(),
            "mid" => part(
                &text()?,
                number(1)?.checked_sub(1)?,
                number(2).unwrap_or(everything),
            ),
            "left" => part(&text()?, 0, number(1)?),
            "right" => {
                let text = text()?;
                let length = text.chars().count() as i64;
                part(&text, length.saturating_sub(number(1)?), everything)
            }
            "lcase" => text()?.to_lowercase(),
            "ucase" => text()?.to_uppercase(),
            "trim" => text()?.trim_matches(' ').to_string(),
            "ltrim" => text()?.trim_start_matches(' ').to_string(),
            "rtrim" => text()?.trim_end_matches(' ').to_string(),
            "cstr" => text()?,
            "space" => " ".repeat(usize::try_from(number(0)?).ok().filter(|n| *n < 4096)?),
            "join" => {
                let by = given.get(1).map_or(" ".to_string(), Value::text);
                let items: Vec<String> = given.first()?.list().iter().map(Value::text).collect();
                items.join(&by)
            }
            _ => {
                self.worked += 1;
                return match name {
                    "asc" | "ascw" => text()?.chars().next().map(|c| Value::Number(c as i64)),
                    "len" => Some(Value::Number(text()?.chars().count() as i64)),
                    "cint" | "clng" | "cbyte" | "val" => number(0).map(Value::Number),
                    "split" => Some(split(
                        &text()?,
                        &given.get(1).map_or(" ".to_string(), Value::text),
                    )),
                    "array" => Some(Value::List(given.to_vec())),
                    _ => None,
                };
            }
        };
        self.made(made)
    }

    /// What follows a value: an index, a method or a property.
    fn after(&mut self, mut value: Value) -> Option<Value> {
        let language = self.state.language;
        loop {
            match self.peek() {
                Some('(') if language == Language::Basic => {
                    let Value::List(items) = &value else {
                        return Some(value);
                    };
                    let items = items.clone();
                    self.at += 1;
                    let at = self.items(')')?.first()?.number()?;
                    value = items.get(usize::try_from(at).ok()?)?.clone();
                    self.worked += 1;
                }
                Some('[') if language != Language::Basic => {
                    self.at += 1;
                    let first = self.expression(0)?;
                    let mut places = vec![first.number()?];
                    let mut is_list = false;
                    self.blanks();
                    if self.text.get(self.at..self.at + 2) == Some(&['.', '.']) {
                        self.at += 2;
                        let last = self.expression(0)?.number()?;
                        let from = places[0];
                        if from.abs_diff(last) > LONGEST as u64 {
                            return None;
                        }
                        self.spend(from.abs_diff(last) as usize)?;
                        places = match from <= last {
                            true => (from..=last).collect(),
                            false => (last..=from).rev().collect(),
                        };
                        is_list = true;
                    }
                    while self.take(',') {
                        places.push(self.expression(0)?.number()?);
                        is_list = true;
                    }
                    if !self.take(']') {
                        return None;
                    }
                    let items = match &value {
                        Value::Text(text) => split(text, "").list(),
                        other => other.list(),
                    };
                    self.spend(items.len() / 16)?;
                    let picked: Vec<Value> = places
                        .iter()
                        .filter_map(|&place| {
                            let place = match place < 0 && language == Language::PowerShell {
                                true => place + items.len() as i64,
                                false => place,
                            };
                            items.get(usize::try_from(place).ok()?).cloned()
                        })
                        .collect();
                    self.worked += 1;
                    value = match is_list {
                        true => Value::List(picked),
                        false => picked.into_iter().next()?,
                    };
                }
                Some('.')
                    if language != Language::Basic
                        && self
                            .text
                            .get(self.at + 1)
                            .is_some_and(|c| c.is_alphabetic()) =>
                {
                    self.at += 1;
                    let method = self.plain_name().to_ascii_lowercase();
                    if method == "length" || method == "count" {
                        self.worked += 1;
                        value = Value::Number(match &value {
                            Value::List(items) => items.len() as i64,
                            other => other.text().chars().count() as i64,
                        });
                        continue;
                    }
                    if !self.take('(') {
                        return None;
                    }
                    value = self.method(&value, &method)?;
                }
                _ => return Some(value),
            }
        }
    }

    /// Calls a method. The opening bracket is taken already.
    fn method(&mut self, value: &Value, method: &str) -> Option<Value> {
        let is_java = self.state.language == Language::Java;
        // The regular expression of JavaScript, if it is plain text: /xx/g
        self.blanks();
        let mut plain = None;
        if is_java && self.peek() == Some('/') && matches!(method, "replace" | "split") {
            self.at += 1;
            let start = self.at;
            while self.peek()? != '/' {
                self.at += 1;
                if self.at - start > 200 {
                    return None;
                }
            }
            let pattern: String = self.text[start..self.at].iter().collect();
            self.at += 1;
            let flags = self.plain_name();
            if !is_literal(&pattern) {
                return None;
            }
            plain = Some((pattern, flags));
            if !self.take(',') && self.peek() != Some(')') {
                return None;
            }
        }
        let given = self.items(')')?;
        let text = value.text();
        let number = |at: usize| given.get(at).and_then(Value::number);
        let length = text.chars().count() as i64;
        let made = match (method, plain) {
            ("replace", Some((from, flags))) => {
                let to = given.first()?.text();
                match flags.contains('g') {
                    true => replaced(&text, &from, &to, flags.contains('i'))?,
                    false => text.replacen(&from, &to, 1),
                }
            }
            ("split", Some((at, _))) => return Some(split(&text, &at)),
            ("replace", None) => {
                let (from, to) = (given.first()?.text(), given.get(1)?.text());
                match is_java {
                    true => text.replacen(&from, &to, 1),
                    false => replaced(&text, &from, &to, false)?,
                }
            }
            ("replaceall", None) => {
                replaced(&text, &given.first()?.text(), &given.get(1)?.text(), false)?
            }
            ("split", None) => {
                self.worked += 1;
                return Some(split(&text, &given.first()?.text()));
            }
            ("join", None) if is_java => {
                let items: Vec<String> = value.list().iter().map(Value::text).collect();
                items.join(&given.first().map_or(",".to_string(), Value::text))
            }
            ("reverse", None) if is_java => {
                self.worked += 1;
                return Some(Value::List(value.list().into_iter().rev().collect()));
            }
            ("concat", None) if is_java && !matches!(value, Value::List(_)) => {
                text + &given.iter().map(Value::text).collect::<String>()
            }
            ("tochararray", None) => {
                self.worked += 1;
                return Some(split(&text, ""));
            }
            ("charat", None) => part(&text, number(0)?, 1),
            ("charcodeat", None) => {
                return part(&text, number(0)?, 1)
                    .chars()
                    .next()
                    .map(|c| Value::Number(c as i64))
            }
            ("substr", None) => part(&text, number(0)?, number(1).unwrap_or(length)),
            ("substring", None) if is_java => {
                let (a, b) = (number(0)?.max(0), number(1).unwrap_or(length).max(0));
                part(&text, a.min(b), a.abs_diff(b).min(LONGEST as u64) as i64)
            }
            ("substring", None) => part(&text, number(0)?, number(1).unwrap_or(length)),
            ("tolower" | "tolowercase", None) => text.to_lowercase(),
            ("toupper" | "touppercase", None) => text.to_uppercase(),
            ("trim", None) if given.is_empty() => text.trim().to_string(),
            ("tostring", None) if given.is_empty() => text,
            _ => return None,
        };
        self.made(made)
    }
}

/// Where the block that opens at `open` closes. Brackets in quote marks do not count.
fn block_end(text: &[char], open: usize) -> Option<usize> {
    let (opens, closes) = match text.get(open)? {
        '{' => ('{', '}'),
        '(' => ('(', ')'),
        _ => return None,
    };
    let mut depth = 0;
    let mut quote: Option<char> = None;
    let mut at = open;
    while at < text.len() {
        let c = text[at];
        match quote {
            Some(mark) => {
                if c == '`' && mark == '"' {
                    at += 1;
                } else if c == mark {
                    quote = None;
                }
            }
            None if c == '"' || c == '\'' => quote = Some(c),
            None if c == opens => depth += 1,
            None if c == closes => {
                depth -= 1;
                if depth == 0 {
                    return Some(at);
                }
            }
            None => {}
        }
        at += 1;
    }
    None
}

/// The bytes that a text in Base64 stands for.
fn from_base64(text: &str) -> Option<Vec<u8>> {
    let mut bytes = Vec::with_capacity(text.len() * 3 / 4);
    let (mut bits, mut count) = (0u32, 0);
    for c in text.bytes() {
        let value = match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'+' | b'-' => 62,
            b'/' | b'_' => 63,
            b'=' | b'\r' | b'\n' | b' ' => continue,
            _ => return None,
        };
        bits = (bits << 6) | value as u32;
        count += 1;
        if count == 4 {
            bytes.extend([(bits >> 16) as u8, (bits >> 8) as u8, bits as u8]);
            (bits, count) = (0, 0);
        }
    }
    match count {
        2 => bytes.push((bits >> 4) as u8),
        3 => bytes.extend([(bits >> 10) as u8, (bits >> 2) as u8]),
        1 => return None,
        _ => {}
    }
    Some(bytes)
}

/// The bytes that a list of numbers stands for.
fn bytes_of(value: &Value) -> Option<Vec<u8>> {
    value
        .list()
        .iter()
        .map(|item| match item {
            Value::Text(text) if text.chars().count() == 1 => {
                u8::try_from(text.chars().next()? as u32).ok()
            }
            other => u8::try_from(other.number()?).ok(),
        })
        .collect()
}

/// What the system says of itself in the same words on every computer, or nearly: scripts
/// take single letters from these to spell `iex` without writing it.
const ALWAYS: &[(&str, &str)] = &[
    ("$shellid", "Microsoft.PowerShell"),
    ("$pshome", "C:\\Windows\\System32\\WindowsPowerShell\\v1.0"),
    ("$env:comspec", "C:\\WINDOWS\\system32\\cmd.exe"),
    ("$env:public", "C:\\Users\\Public"),
    ("$verbosepreference", "SilentlyContinue"),
    ("$env:windir", "C:\\WINDOWS"),
    ("$env:systemroot", "C:\\WINDOWS"),
];

fn value_size(value: &Value) -> usize {
    match value {
        Value::Text(text) => text.len(),
        Value::Number(_) => 1,
        Value::List(items) => items.iter().map(value_size).sum(),
    }
}

/// Text with `{0}` and its kin filled in. `None` if a place has no value.
fn formatted(form: &str, items: &[Value]) -> Option<String> {
    let mut text = String::new();
    let mut rest = form;
    while let Some(open) = rest.find('{') {
        text.push_str(&rest[..open]);
        rest = &rest[open + 1..];
        if let Some(after) = rest.strip_prefix('{') {
            text.push('{');
            rest = after;
            continue;
        }
        let close = rest.find('}')?;
        text.push_str(
            &items
                .get(rest[..close].trim().parse::<usize>().ok()?)?
                .text(),
        );
        rest = &rest[close + 1..];
        if text.len() > LONGEST {
            return None;
        }
    }
    text.push_str(rest);
    Some(text)
}

/// Text with `%41` and `%u0041` put back.
fn unescaped(text: &str) -> String {
    static CODES: OnceLock<Regex> = OnceLock::new();
    let codes = CODES.get_or_init(|| {
        Regex::new(r"(?i)%u([0-9a-f]{4})|%([0-9a-f]{2})").expect("a fixed pattern")
    });
    codes
        .replace_all(text, |found: &regex::Captures| {
            let digits = found.get(1).or(found.get(2)).map_or("", |d| d.as_str());
            u32::from_str_radix(digits, 16)
                .ok()
                .and_then(char::from_u32)
                .map_or(String::new(), |c| c.to_string())
        })
        .into_owned()
}

/// The statements of a script: at the ends of lines and at the mark that parts them, outside
/// quote marks, with continued lines put together.
fn statements(text: &str, language: Language) -> Vec<Vec<char>> {
    let mut found = Vec::new();
    let mut current: Vec<char> = Vec::new();
    let mut quote: Option<char> = None;
    let mut characters = text.chars().peekable();
    while let Some(c) = characters.next() {
        let is_line_end = c == '\n';
        if let Some(mark) = quote {
            if is_line_end {
                quote = None;
            } else {
                current.push(c);
                let escapes = language == Language::Java && c == '\\'
                    || language == Language::PowerShell && c == '`' && mark == '"';
                if escapes {
                    current.extend(characters.next_if(|next| *next != '\n'));
                } else if c == mark {
                    quote = None;
                }
                continue;
            }
        }
        match c {
            '\n' => {
                let last = current.iter().rposition(|c| !c.is_whitespace());
                let goes_on = last.is_some_and(|last| match language {
                    Language::Basic => {
                        current[last] == '_' && last > 0 && current[last - 1].is_whitespace()
                    }
                    _ => matches!(current[last], '+' | ',' | '(' | '[' | '`'),
                });
                if goes_on {
                    let last = last.unwrap_or(0);
                    if matches!(current[last], '_' | '`') {
                        current.truncate(last);
                    }
                    current.push(' ');
                } else {
                    found.push(std::mem::take(&mut current));
                }
            }
            '\'' if language == Language::Basic => {
                // The rest of the line is a remark
                while characters.next_if(|next| *next != '\n').is_some() {}
            }
            '"' | '\'' => {
                quote = Some(c);
                current.push(c);
            }
            ':' if language == Language::Basic => found.push(std::mem::take(&mut current)),
            ';' if language != Language::Basic => found.push(std::mem::take(&mut current)),
            _ => current.push(c),
        }
    }
    found.push(current);
    found.retain(|statement| statement.len() >= 3);
    found
}

/// The name that a statement gives a value to, whether the value is added to what the name
/// has, and where the value starts.
fn assignment(statement: &[char], language: Language) -> Option<(String, bool, usize)> {
    let mut at = 0;
    let blanks = |at: &mut usize| {
        while statement.get(*at).is_some_and(|c| c.is_whitespace()) {
            *at += 1;
        }
    };
    let name = |at: &mut usize| {
        let start = *at;
        while statement
            .get(*at)
            .is_some_and(|c| c.is_alphanumeric() || matches!(c, '_' | '$' | '{' | '}'))
        {
            *at += 1;
        }
        statement[start..*at].iter().collect::<String>()
    };
    blanks(&mut at);
    // [string]$name = ...
    if language == Language::PowerShell && statement.get(at) == Some(&'[') {
        at += statement[at..].iter().position(|c| *c == '$')?;
    }
    // Words before the name, as in "Private Const name As String = ..."
    let mut found = name(&mut at);
    for _ in 0..4 {
        blanks(&mut at);
        let lower = found.to_ascii_lowercase();
        let is_word = match language {
            Language::Basic => matches!(
                lower.as_str(),
                "const" | "private" | "public" | "global" | "let" | "dim" | "static"
            ),
            Language::Java => matches!(lower.as_str(), "var" | "let" | "const"),
            Language::PowerShell => false,
        };
        if !is_word {
            break;
        }
        found = name(&mut at);
    }
    if language == Language::Basic {
        let mut kind = at;
        if name(&mut kind).eq_ignore_ascii_case("as") {
            blanks(&mut kind);
            name(&mut kind);
            at = kind;
            blanks(&mut at);
        } else if statement.get(at) == Some(&'$') {
            at += 1;
            blanks(&mut at);
        }
    }
    if found.is_empty() || (language == Language::PowerShell) != found.starts_with('$') {
        return None;
    }
    let added = statement.get(at) == Some(&'+');
    at += added as usize;
    if statement.get(at) != Some(&'=') || statement.get(at + 1) == Some(&'=') {
        return None;
    }
    Some((found, added, at + 1))
}

/// How often the loops of one script go round in all.
const MOST_ROUNDS: usize = 200_000;
/// How deep loops may be inside each other.
const DEEPEST_LOOPS: usize = 6;

/// Works out the constants of a script in one language.
fn resolved(text: &str, language: Language) -> Vec<String> {
    let mut state = State {
        language,
        names: HashMap::new(),
        steps: MOST_STEPS,
    };
    let mut results: Vec<String> = Vec::new();
    match language {
        Language::PowerShell => {
            let text: Vec<char> = text.chars().collect();
            let mut rounds = MOST_ROUNDS;
            block(&text, &mut state, &mut results, &mut rounds, 0);
        }
        _ => plain(text, &mut state, &mut results),
    }
    results
}

/// What a question of a loop says: two values with `-lt`, `-le`, `-gt`, `-ge`, `-eq` or
/// `-ne` between them. The two numbers that a question of a loop compares, and whether it holds.
fn sides(question: &[char], state: &mut State) -> Option<(i64, i64, bool)> {
    let mut parser = Parser {
        text: question,
        at: 0,
        state,
        depth: 0,
        worked: 0,
    };
    let left = parser.expression(1)?.number()?;
    parser.blanks();
    let signs = ["-lt", "-le", "-gt", "-ge", "-eq", "-ne"];
    let sign = signs.into_iter().find(|sign| parser.word(sign))?;
    let right = parser.expression(1)?.number()?;
    parser.blanks();
    if parser.at < question.len() {
        return None;
    }
    let holds = match sign {
        "-lt" => left < right,
        "-le" => left <= right,
        "-gt" => left > right,
        "-ge" => left >= right,
        "-eq" => left == right,
        _ => left != right,
    };
    Some((left, right, holds))
}

/// A part of a PowerShell script: its statements in their order, and its `for`, `foreach`
/// and `while` loops gone round as often as they say. A loop whose question cannot be
/// worked out is gone through once.
fn block(
    text: &[char],
    state: &mut State,
    results: &mut Vec<String>,
    rounds: &mut usize,
    depth: usize,
) {
    let mut from = 0;
    let mut at = 0;
    let mut quote: Option<char> = None;
    while at < text.len() {
        let c = text[at];
        if let Some(mark) = quote {
            if c == '`' && mark == '"' {
                at += 1;
            } else if c == mark || c == '\n' {
                quote = None;
            }
            at += 1;
            continue;
        }
        if c == '"' || c == '\'' {
            quote = Some(c);
            at += 1;
            continue;
        }
        let starts_word = !text[..at].last().is_some_and(|before| {
            before.is_alphanumeric() || matches!(before, '-' | '$' | '.' | '_' | '|' | '%')
        });
        let word = ["foreach", "for", "while"].into_iter().find(|word| {
            starts_word
                && text[at..].len() > word.len()
                && text[at..at + word.len()]
                    .iter()
                    .zip(word.chars())
                    .all(|(c, w)| c.to_ascii_lowercase() == w)
        });
        let Some(word) = word.filter(|_| depth < DEEPEST_LOOPS) else {
            at += 1;
            continue;
        };
        // The head in round brackets, then the body in curly ones
        let mut open = at + word.len();
        while text.get(open).is_some_and(|c| c.is_whitespace()) {
            open += 1;
        }
        let head_end = match text.get(open) {
            Some('(') => block_end(text, open),
            _ => None,
        };
        let body = head_end.and_then(|head_end| {
            let mut open = head_end + 1;
            while text.get(open).is_some_and(|c| c.is_whitespace()) {
                open += 1;
            }
            Some((
                open + 1,
                block_end(text, open).filter(|_| text[open] == '{')?,
            ))
        });
        let (Some(head_end), Some((body_start, body_end))) = (head_end, body) else {
            at += 1;
            continue;
        };
        let before: String = text[from..at].iter().collect();
        plain(&before, state, results);
        let head = &text[open + 1..head_end];
        let body = &text[body_start..body_end];
        let mut went = false;
        match word {
            "for" => {
                let parts: Vec<&[char]> = head.split(|c| *c == ';').collect();
                if let [start, question, step] = parts[..] {
                    plain(&start.iter().collect::<String>(), state, results);
                    let step: String = step.iter().collect();
                    let step = step.trim();
                    let mut before = None;
                    while *rounds > 0 && state.steps >= 64 {
                        let Some((left, right, true)) = sides(question, state) else {
                            break;
                        };
                        if before == Some((left, right)) {
                            break;
                        }
                        before = Some((left, right));
                        *rounds -= 1;
                        state.steps -= 8;
                        went = true;
                        block(body, state, results, rounds, depth + 1);
                        // `$i++` and `$i--`, or a statement
                        let counted = step
                            .strip_suffix("++")
                            .map(|name| (name, 1))
                            .or(step.strip_suffix("--").map(|name| (name, -1)));
                        match counted {
                            Some((name, by)) => {
                                let key = state.key(name.trim());
                                match state.names.get(&key).and_then(Value::number) {
                                    Some(now) => state.names.insert(key, Value::Number(now + by)),
                                    None => break,
                                };
                            }
                            None => plain(step, state, &mut Vec::new()),
                        }
                    }
                }
            }
            "while" => {
                while *rounds > 0 && state.steps >= 64 {
                    let Some((left, right, true)) = sides(head, state) else {
                        break;
                    };
                    *rounds -= 1;
                    state.steps -= 8;
                    went = true;
                    block(body, state, results, rounds, depth + 1);
                    // A loop that changes nothing of what it asks would never end
                    if sides(head, state).is_some_and(|now| (now.0, now.1) == (left, right)) {
                        break;
                    }
                }
            }
            _ => {
                // foreach ($item in list)
                let mut parser = Parser {
                    text: head,
                    at: 0,
                    state,
                    depth: 0,
                    worked: 0,
                };
                parser.blanks();
                let start = parser.at;
                parser.at += (parser.peek() == Some('$')) as usize;
                parser.plain_name();
                let name: String = head[start..parser.at].iter().collect();
                let items = match parser.word("in") && name.len() > 1 {
                    true => parser.expression(0).map(|value| value.list()),
                    false => None,
                };
                if let Some(items) = items {
                    let key = state.key(&name);
                    went = true;
                    for item in items {
                        if *rounds == 0 || state.steps < 64 {
                            break;
                        }
                        *rounds -= 1;
                        state.steps -= 8;
                        state.names.insert(key.clone(), item);
                        block(body, state, results, rounds, depth + 1);
                    }
                }
            }
        }
        if !went {
            block(body, state, results, rounds, depth + 1);
        }
        at = body_end + 1;
        from = at;
    }
    let rest: String = text[from..].iter().collect();
    plain(&rest, state, results);
}

/// The statements of a script in their order, without its loops.
fn plain(text: &str, state: &mut State, results: &mut Vec<String>) {
    let language = state.language;
    let counted = |statement: &[char], state: &mut State| -> bool {
        let text: String = statement.iter().collect();
        let text = text.trim();
        let (name, by) = match (text.strip_suffix("++"), text.strip_suffix("--")) {
            (Some(name), _) => (name, 1),
            (_, Some(name)) => (name, -1),
            _ => return false,
        };
        let name = name.trim();
        let is_name = !name.is_empty()
            && name
                .chars()
                .all(|c| c.is_alphanumeric() || matches!(c, '_' | '$'));
        if !is_name || language == Language::Basic {
            return false;
        }
        let key = state.key(name);
        match state.names.get(&key).and_then(Value::number) {
            Some(now) => state.names.insert(key, Value::Number(now.wrapping_add(by))),
            None => state.names.remove(&key),
        };
        true
    };
    for statement in statements(text, language) {
        if state.steps < 64 || results.len() >= MOST_RESULTS {
            break;
        }
        let mut at = 0;
        if counted(&statement, state) {
            continue;
        }
        if let Some((name, added, start)) = assignment(&statement, language) {
            let key = state.key(&name);
            let mut parser = Parser {
                text: &statement,
                at: start,
                state,
                depth: 0,
                worked: 0,
            };
            let value = parser.expression(0);
            parser.blanks();
            let is_whole = parser.at >= statement.len();
            let worked = parser.worked;
            let value = value.filter(|_| is_whole).and_then(|value| match added {
                false => Some(value),
                true => match (state.names.get(&key)?, value) {
                    (Value::Number(a), Value::Number(b)) => a.checked_add(b).map(Value::Number),
                    (before, value) => Some(Value::Text(before.text() + &value.text())),
                },
            });
            match value.filter(|value| value_size(value) <= LONGEST) {
                Some(value) => {
                    state.steps = state.steps.saturating_sub(value_size(&value) / 16);
                    if worked > 0 || added {
                        let text = value.text();
                        // Of a text that is added to piece by piece only the last stage counts
                        if results.last().is_some_and(|last| text.starts_with(last)) {
                            results.pop();
                        }
                        results.push(text);
                    }
                    state.names.insert(key, value);
                    continue;
                }
                None => {
                    state.names.remove(&key);
                }
            }
            at = start;
        }
        // The pieces of any other statement that can be worked out
        while at < statement.len() {
            let c = statement[at];
            let starts = c.is_alphanumeric()
                || matches!(c, '"' | '\'' | '(' | '[' | '$' | '_' | '&' | '-' | '@');
            if !starts {
                at += 1;
                continue;
            }
            let mut parser = Parser {
                text: &statement,
                at,
                state,
                depth: 0,
                worked: 0,
            };
            let value = parser.expression(0);
            let (end, worked) = (parser.at, parser.worked);
            match value {
                Some(value) if end > at => {
                    if worked > 0 && results.len() < MOST_RESULTS {
                        results.push(value.text());
                    }
                    at = end;
                }
                // A name is left out whole, so that its end is not read as another name
                _ if c.is_alphanumeric() || c == '_' || c == '$' => {
                    at += 1;
                    while statement
                        .get(at)
                        .is_some_and(|c| c.is_alphanumeric() || *c == '_')
                    {
                        at += 1;
                    }
                    // What an unknown function is given is not what it gives: its bracket is
                    // no start of a value
                    at += (statement.get(at) == Some(&'(')) as usize;
                }
                _ => at += 1,
            }
            if state.steps < 64 {
                break;
            }
        }
    }
}

/// The texts in quote marks of a PowerShell script that are themselves scripts which build
/// text, as a script holds them to run them later.
fn quoted_scripts(text: &str) -> Vec<String> {
    let characters: Vec<char> = text.chars().collect();
    let mut found = Vec::new();
    let mut at = 0;
    while at < characters.len() && found.len() < 20 {
        let mark = characters[at];
        at += 1;
        if mark != '"' && mark != '\'' {
            continue;
        }
        let mut inner = String::new();
        let mut closed = false;
        while at < characters.len() {
            let c = characters[at];
            at += 1;
            if c == '`' && mark == '"' {
                inner.extend(characters.get(at));
                at += 1;
            } else if c == mark && characters.get(at) == Some(&mark) {
                inner.push(mark);
                at += 1;
            } else if c == mark {
                closed = true;
                break;
            } else if c == '\n' && inner.len() > 1 << 16 {
                break;
            } else {
                inner.push(c);
            }
        }
        if closed && inner.len() >= 24 && looks_built(&inner) {
            found.push(inner);
        }
    }
    found
}

/// Whether a text that was worked out has the marks of a PowerShell script that builds text.
fn looks_built(text: &str) -> bool {
    let lower = text.to_ascii_lowercase();
    text.len() <= LARGEST_TEXT / 8
        && text.contains(['\'', '"'])
        && [
            "-f ",
            "-f'",
            "-f\"",
            "-join",
            "-replace",
            "[char]",
            "-bxor",
            "frombase64string",
            "'+'",
            "\"+\"",
        ]
        .iter()
        .any(|mark| lower.contains(mark))
}

/// The lines of a PowerShell script in which a backtick stands before letters outside quote
/// marks, where it means nothing, without them.
fn without_backticks(text: &str) -> Vec<String> {
    let mut results = Vec::new();
    for line in text.lines().filter(|line| line.contains('`')) {
        let mut plain = String::new();
        let mut quote = None;
        let mut changed = false;
        let mut characters = line.chars().peekable();
        while let Some(c) = characters.next() {
            match quote {
                Some(mark) if c == mark => quote = None,
                None if c == '"' || c == '\'' => quote = Some(c),
                None if c == '`' && characters.peek().is_some_and(|c| c.is_alphabetic()) => {
                    changed = true;
                    continue;
                }
                _ => {}
            }
            plain.push(c);
        }
        if changed && results.len() < MOST_RESULTS {
            results.push(plain);
        }
    }
    results
}

/// What Windows gives a batch file by itself, as far as it is the same everywhere. A part of
/// one of these is used to spell a command.
const GIVEN: &[(&str, &str)] = &[
    ("comspec", r"C:\Windows\system32\cmd.exe"),
    ("systemroot", r"C:\Windows"),
    ("windir", r"C:\Windows"),
    ("systemdrive", "C:"),
    ("programfiles", r"C:\Program Files"),
    ("programdata", r"C:\ProgramData"),
    ("allusersprofile", r"C:\ProgramData"),
    ("public", r"C:\Users\Public"),
    ("os", "Windows_NT"),
];
/// Names that Windows gives a value that is not known here.
const ASKED: &[&str] = &[
    "temp",
    "tmp",
    "appdata",
    "localappdata",
    "userprofile",
    "username",
    "computername",
    "path",
    "pathext",
    "homepath",
    "homedrive",
    "random",
    "date",
    "time",
    "cd",
    "errorlevel",
    "userdomain",
    "logonserver",
    "processor_architecture",
    "number_of_processors",
    "psmodulepath",
];

/// A line of a batch file with its variables filled in.
fn expanded(line: &str, names: &HashMap<String, String>) -> String {
    static VARIABLE: OnceLock<Regex> = OnceLock::new();
    let variable = VARIABLE.get_or_init(|| {
        Regex::new(r"%([A-Za-z_][\w.\-]*)(:[^%\r\n]+)?%|!([A-Za-z_][\w.\-]*)(:[^!\r\n]+)?!")
            .expect("a fixed pattern")
    });
    variable
        .replace_all(line, |found: &regex::Captures| {
            let whole = found[0].to_string();
            let name = found
                .get(1)
                .or(found.get(3))
                .map_or(String::new(), |name| name.as_str().to_ascii_lowercase());
            let change = found.get(2).or(found.get(4)).map(|c| &c.as_str()[1..]);
            if ASKED.contains(&name.as_str()) {
                return whole;
            }
            let given = GIVEN
                .iter()
                .find(|given| given.0 == name)
                .map(|given| given.1);
            let value = match (names.get(&name), given, change) {
                (Some(value), _, _) => value.clone(),
                // Without a change the name says more than the path
                (None, Some(_), None) => return whole,
                (None, Some(given), Some(_)) => given.to_string(),
                // A name without a value is nothing in a batch file
                (None, None, _) => return String::new(),
            };
            let Some(change) = change else {
                return value;
            };
            if let Some(places) = change.strip_prefix('~') {
                let mut places = places.splitn(2, ',').map(|n| n.trim().parse::<i64>());
                let length = value.chars().count() as i64;
                let from_end = |place: i64| match place < 0 {
                    true => (length + place).max(0),
                    false => place.min(length),
                };
                let Some(Ok(start)) = places.next() else {
                    return whole;
                };
                let start = from_end(start);
                let end = match places.next() {
                    None => length,
                    Some(Ok(count)) if count < 0 => from_end(count),
                    Some(Ok(count)) => start.saturating_add(count).min(length),
                    Some(Err(_)) => return whole,
                };
                return part(&value, start, end - start);
            }
            match change.split_once('=') {
                Some((from, to)) if !from.starts_with('*') => {
                    replaced(&value, from, to, true).unwrap_or(whole)
                }
                _ => whole,
            }
        })
        .into_owned()
}

/// The lines of a batch file as they are run: variables filled in, and without the carets
/// that mean nothing.
fn batch(text: &str) -> Vec<String> {
    static SET: OnceLock<Regex> = OnceLock::new();
    static CARET: OnceLock<Regex> = OnceLock::new();
    let set = SET.get_or_init(|| {
        Regex::new(r#"(?i)^[\s@(]*set\s+(?:"([^=\s"/][^="]*)=([^"]*)"|([^=\s"/][^="]*)=(.*))"#)
            .expect("a fixed pattern")
    });
    let caret = CARET.get_or_init(|| Regex::new(r"\^([^\^\r\n])").expect("a fixed pattern"));
    let has_names = text.lines().any(|line| set.is_match(line));
    let mut names: HashMap<String, String> = HashMap::new();
    let mut results = Vec::new();
    let mut size = 0;
    for line in text.lines() {
        if results.len() >= MOST_RESULTS || size > LARGEST_TEXT {
            break;
        }
        let carets = line.matches('^').count();
        if !has_names && carets < 3 {
            continue;
        }
        // Commands that follow each other in one line. A caret keeps the mark from parting
        let mut parts = vec![String::new()];
        let mut quoted = false;
        let mut before = ' ';
        for c in line.chars() {
            quoted ^= c == '"';
            match c == '&' && !quoted && before != '^' && has_names {
                true => parts.push(String::new()),
                false => parts.last_mut().expect("there is one").push(c),
            }
            before = c;
        }
        let mut run: Vec<String> = Vec::new();
        for command in parts.iter().filter(|command| !command.is_empty()) {
            let filled = match has_names {
                true => expanded(command, &names),
                false => command.clone(),
            };
            let plain = match carets > 0 {
                true => caret.replace_all(&filled, "$1").into_owned(),
                false => filled,
            };
            if plain.len() > LONGEST {
                continue;
            }
            if let Some(given) = set.captures(&plain).filter(|_| has_names) {
                let name = given
                    .get(1)
                    .or(given.get(3))
                    .map_or("", |name| name.as_str());
                let value = given
                    .get(2)
                    .or(given.get(4))
                    .map_or("", |value| value.as_str());
                names.insert(name.to_ascii_lowercase(), value.to_string());
            }
            run.push(plain);
        }
        let run = run.join("&");
        size += run.len();
        if run != line {
            results.push(run);
        }
    }
    results
}

/// The texts that can be worked out from the constants of a script, whatever language it is
/// in. A text that is part of another one is still among them.
pub fn constants(text: &str) -> Vec<String> {
    if text.len() > LARGEST_TEXT {
        return Vec::new();
    }
    let mut results = batch(text);
    for language in [Language::Basic, Language::Java, Language::PowerShell] {
        // Without its mark no variable of PowerShell is there, and no other language has any
        results.extend(resolved(text, language));
    }
    // A text that was worked out can itself be a script that builds a text, as what is
    // given to `Invoke-Expression` is. A few such layers are worked out as well
    let mut layer: Vec<String> = results.clone();
    layer.extend(quoted_scripts(text));
    for _ in 0..3 {
        let mut next = Vec::new();
        for inner in layer.iter().filter(|inner| looks_built(inner)).take(20) {
            for found in resolved(inner, Language::PowerShell) {
                if !results.contains(&found) && results.len() < MOST_RESULTS {
                    results.push(found.clone());
                    next.push(found);
                }
            }
        }
        if next.is_empty() {
            break;
        }
        layer = next;
    }
    results.extend(without_backticks(text));
    results.retain(|result| result.trim().len() >= 3);
    results.sort();
    results.dedup();
    results
}

#[cfg(test)]
mod tests {
    use super::*;

    const ADDRESS: &str = "http://one.example.test/a.bin";

    fn gives(script: &str, wanted: &str) {
        let results = constants(script);
        assert!(
            results.iter().any(|result| result.contains(wanted)),
            "{script}\n{results:?}"
        );
    }

    fn silent(script: &str, unwanted: &str) {
        let results = constants(script);
        assert!(
            !results.iter().any(|result| result.contains(unwanted)),
            "{script}\n{results:?}"
        );
    }

    #[test]
    fn basic_is_worked_out() {
        gives(
            "a = \"htt\"\nb = \"p://one.exam\"\nDim c: c = \"ple.test/a.bin\"\nx.Run a & b & c",
            ADDRESS,
        );
        gives(
            "x = Replace(\"hQZttQZp://onQZe.example.test/a.bin\", \"QZ\", \"\")",
            ADDRESS,
        );
        gives(
            "Shell StrReverse(\"nib.a/tset.elpmaxe.eno//:ptth\"), 0",
            ADDRESS,
        );
        let codes: Vec<String> = ADDRESS
            .bytes()
            .map(|b| format!("Chr({}-7)", b + 7))
            .collect();
        gives(&format!("x = {}", codes.join(" & ")), ADDRESS);
        let codes: Vec<String> = ADDRESS
            .bytes()
            .map(|b| format!("Chr({} Xor &H2A)", b ^ 0x2a))
            .collect();
        gives(&format!("x = {}", codes.join(" & _\r\n  ")), ADDRESS);
        gives("Private Const p As String = \"xxhttp:\"\ny = Mid(p, 3) & \"//one.example.test\" & Array(\"/b\", \"/a.bin\")(1)", ADDRESS);
        gives(
            "s = \"http:\"\ns = s & \"//one.exam\"\ns = s & \"ple.test/a.bin\"",
            ADDRESS,
        );
        gives(
            "x = Join(Split(\"http:#//one.#example.test#/a.bin\", \"#\"), \"\")",
            ADDRESS,
        );
    }

    #[test]
    fn java_is_worked_out() {
        gives(
            "var a=[\"ple.test/a.bin\",\"htt\",'p://one.exam'];var u=a[1]+a[2]+a[0];",
            ADDRESS,
        );
        gives(
            "u = 'hXXttp://onXXe.example.test/a.bin'.replace(/XX/g, '');",
            ADDRESS,
        );
        gives(
            "u = 'h-t-t-p-:-/-/one.example.test/a.bin'.split('-').join('');",
            ADDRESS,
        );
        gives(
            "u = 'nib.a/tset.elpmaxe.eno//:ptth'.split('').reverse().join('')",
            ADDRESS,
        );
        gives(
            "var k = 'cre' + 'ateObj' + \"\\x65ctURL\";",
            "createObjectURL",
        );
        gives(
            "var u = 'http:';\nu += '//one.example.test';\nu += '/a.bin';",
            ADDRESS,
        );
    }

    #[test]
    fn powershell_is_worked_out() {
        gives(
            "$u = \"{2}{0}{1}\" -f 'p://one.exam','ple.test/a.bin','htt'",
            ADDRESS,
        );
        gives(
            "$u = ('hZZttp://oZZne.example.test/a.bin' -replace 'zz','')",
            ADDRESS,
        );
        gives(
            "$u = 'hZZttp://oZZne.example.test/a.bin'.Replace('ZZ','')",
            ADDRESS,
        );
        gives(
            "$u = ('http!://one!.example.test/a.bin'.split('!') -join '')",
            ADDRESS,
        );
        gives(
            "$r = 'nib.a/tset.elpmaxe.eno//:ptth'; $u = -join $r[-1..-($r.Length)]",
            ADDRESS,
        );
        gives(
            "$h = 'one.example.test'; $u = \"http://${h}/a.bin\"",
            ADDRESS,
        );
        gives(
            "$u = -join [char[]](104,116,116,112,58,47,47,111)",
            "http://o",
        );
        gives("I`E`X $c", "IEX $c");
        gives(
            "$x = [string]::Join('', @('inv','oke-exp','ression'))",
            "invoke-expression",
        );
    }

    #[test]
    fn powershell_loops_bars_bytes_and_layers_are_worked_out() {
        gives("$u = -join ('123,103,103,99,41,60,60,124,125,118,61,118,107,114,126,99,127,118,61,103,118,96,103,60,114,61,113,122,125'.split(',') | ForEach-Object { [char]($_ -bxor 0x13) })", ADDRESS);
        gives("$u = -join ('68 74 74 70 3a 2f 2f 6f 6e 65 2e 65 78 61 6d 70 6c 65 2e 74 65 73 74 2f 61 2e 62 69 6e'.Split(' ') | % {[char][convert]::toint16($_,16)})", ADDRESS);
        gives("$u = [Text.Encoding]::ASCII.GetString(@(104,116,116,112,58,47,47,111,110,101,46,101,120,97,109,112,108,101,46,116,101,115,116,47,97,46,98,105,110))", ADDRESS);
        gives("$u = [Text.Encoding]::ASCII.GetString((@(123,103,103,99,41,60,60,124,125,118,61,118,107,114,126,99,127,118,61,103,118,96,103,60,114,61,113,122,125) | % { $_ -bxor 19 }))", ADDRESS);
        gives("$e = 'aHR0cDovL29u' + 'ZS5leGFtcGxlLnRlc3QvYS5iaW4='; $u = [System.Text.Encoding]::UTF8.GetString([System.Convert]::FromBase64String($e))", ADDRESS);
        gives("$e = 'aAB0AHQAcAA6AC8ALwBv'; $e += 'AG4AZQAuAGUAeABhAG0AcABsAGUALgB0AGUAcwB0AC8AYQAuAGIAaQBuAA=='; $u = [Text.Encoding]::Unicode.GetString([Convert]::FromBase64String($e))", ADDRESS);
        gives("$b=@(123,103,103,99,41,60,60,124,125,118,61,118,107,114,126,99,127,118,61,103,118,96,103,60,114,61,113,122,125); $u=''; for($i=0;$i -lt $b.Length;$i++){ $u += [char]($b[$i] -bxor 19) }", ADDRESS);
        gives("$b=@(123,103,103,99,41,60,60,124,125,118,61,118,107,114,126,99,127,118,61,103,118,96,103,60,114,61,113,122,125); $u=''; $i=0; while($i -lt $b.Count){ $u += [char]($b[$i] -bxor 0x13); $i++ }", ADDRESS);
        gives("$u=''; foreach($c in @(104,116,116,112,58,47,47,111,110,101,46,101,120,97,109,112,108,101,46,116,101,115,116,47,97,46,98,105,110)){ $u += [char]$c }", ADDRESS);
        gives("$s='hxtxtxpx:x/x/xoxnxex.xexxxaxmxpxlxex.xtxexsxtx/xax.xbxixn'; $u=''; for($i=0; $i -lt $s.Length; $i+=2){ $u += $s[$i] }", ADDRESS);
        gives("$u = -join ('iuuq;00pof/fybnqmf/uftu0b/cjo'.ToCharArray() | % { [char]([int]$_ - 1) })", ADDRESS);
        gives(
            "IEX ('$u = '+\"'{0}{1}' -f 'http://one.exam','ple.test/a.bin'\")",
            ADDRESS,
        );
        gives(
            "$x = 'I'+'EX'; & $x (\"`$u = '{0}{1}' -f 'http://one.exam','ple.test/a.bin'\")",
            ADDRESS,
        );
        // The letters of what every system says of itself spell the command
        gives("$a = $env:comspec[4,24,25]-join''", "Iex");
        gives("$b = $ShellId[1]+$ShellId[13]+'x'", "iex");
        gives("$c = $PSHome[4]+$PSHome[30]+'x'", "iex");
        gives("$d = $env:Public[13]+$env:Public[5]+'x'", "iex");
        gives("$v = $VerbosePreference.ToString()[1,3]+'x'-join''", "iex");
        // A name that the script gave another value has that value
        silent(
            "$ShellId = 'abcdefghijklmnop'; $b = $ShellId[1]+$ShellId[13]+'x'",
            "iex",
        );
        // What a block cannot say for every item is no result, and other commands after a
        // bar are not guessed
        silent(
            "$u = -join ('104,116,116,112'.split(',') | % { [char](Get-Random) })",
            "http",
        );
        silent(
            "$u = -join ('104,116,116,112'.split(',') | Sort-Object)",
            "http",
        );
        silent(
            "$u = [Text.Encoding]::ASCII.GetString(@(104,116,116,999))",
            "htt",
        );
    }

    #[test]
    fn powershell_loops_without_an_end_do_no_harm() {
        let started = std::time::Instant::now();
        for script in [
            "$i=0; while($i -lt 5){ $u += 'ab' }",
            "$i=0; $u=''; while(1 -lt 2){ $u += 'ab'; $i++ }",
            "for($i=0;$i -lt 9;$i=$i){ $u = 'a' + 'b' }",
            "for($i=0;$i -ge 0;$i++){ $u = 'a' + 'b' }",
            "$u='a'; for($i=0;$i -lt 99999999;$i++){ $u += $u }",
            "foreach($a in 1..100000){ foreach($b in 1..100000){ $u = 'a'+'b' } }",
            "$x = (1..1000000 | % { $_ | % { $_ | % { 'a'+'b' } } })",
            "for(;;){}; while(){}; foreach(){}; foreach($x in){}; for($i=0;$i -lt",
        ] {
            let results = constants(script);
            assert!(results.len() <= MOST_RESULTS * 2, "{script}");
            assert!(
                results.iter().all(|result| result.len() <= LONGEST),
                "{script}"
            );
        }
        constants(&"for($i=0;$i -lt 3;$i++){".repeat(5_000));
        constants(&"$x = 1 | % { ".repeat(5_000));
        constants(&format!("$u = \"{}\"", "`$a = 'x'+'y' -f ".repeat(20_000)));
        assert!(started.elapsed().as_secs() < 60, "{:?}", started.elapsed());
    }

    #[test]
    fn batch_is_worked_out() {
        gives(
            "@echo off\nset a=htt\nset \"b=p://one.exam\"\necho %a%%b%ple.test/a.bin",
            ADDRESS,
        );
        gives(
            "set k=hptco:\nset u=%k:~0,1%%k:~2,1%%k:~2,1%%k:~1,1%://one\necho !u!",
            "echo http://one",
        );
        gives("c^e^r^t^u^t^i^l -u^r^l^c^a^c^h^e", "certutil -urlcache");
        gives(
            "set a=pXowerXshell\n%a:X=% -w hidden",
            "powershell -w hidden",
        );
        gives("set x=1\n%nothing%pow%neither%ershell", "powershell");
        gives("set x=1\n%comspec:~-7,3% /c dir", "cmd /c dir");
        // What only the system knows stays as it is
        gives("set f=%temp%\\a.txt\necho %f%", "echo %temp%\\a.txt");
    }

    #[test]
    fn what_is_not_known_gives_nothing() {
        // A name that is given something unknown is no longer known
        silent(
            "a = \"http://one.\"\na = InputBox(\"host\")\nb = a & \"example.test\"",
            "http://one.example",
        );
        silent(
            "$a = 'http://one.'\n$a = Get-Content x\n$b = $a + 'example.test'",
            "http://one.example",
        );
        silent("x = Environ(\"TEMP\") & \"\\a.exe\"", "TEMP\\a.exe");
        // Text in quote marks alone was not worked out
        assert!(constants("x = \"http://one.example.test\"\ny = 'abc'").is_empty());
        assert!(constants("' a remark with \"a\" & \"b\" in it")
            .iter()
            .all(|r| r != "ab"));
        // A regular expression that means more than its text is not guessed
        silent("$x = 'abc' -replace '.b','http://'", "http://");
    }

    #[test]
    fn endless_and_broken_text_does_no_harm() {
        let started = std::time::Instant::now();
        let doubled = format!("x = \"ab\"\n{}", "x = x & x\n".repeat(200));
        assert!(constants(&doubled)
            .iter()
            .all(|result| result.len() <= LONGEST));
        constants(&"(".repeat(200_000));
        constants(&"[".repeat(200_000));
        constants(&"\"a\"+".repeat(100_000));
        constants(&"$x[0".repeat(50_000));
        constants("x = Chr(99999999999999999999) & Chr(-1) & Mid(\"a\", -5, -9) & \"");
        constants("$a[9223372036854775807..-9223372036854775807]; $b = 1/0; $c = 5 % 0");
        constants("\"\u{e9}\u{4e2d}\" & \"\u{1f600}\"\nset \u{e9}=1\n%a:~-9999999999,1%");
        assert!(started.elapsed().as_secs() < 30, "{:?}", started.elapsed());
    }
}
