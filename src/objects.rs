//! Reads the indirect objects of a PDF: which there are, which of them nothing refers to, which
//! are object streams and what those hold, and which objects have a URI.
//!
//! This does what the program ran `pdf-parser.py` and `peepdf` for. Like pdf-parser, it reads the
//! file from its first byte to its last and takes every `N G obj ... endobj` it meets, without
//! trusting the cross-reference table, which a file that was made to mislead may have wrong.

use crate::filters;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

/// The most embedded files that are taken out of one file.
const MOST_ATTACHMENTS: usize = 200;
/// The most bytes that one decoded stream may have.
const LARGEST_STREAM: usize = 16 << 20;
/// The most decoded bytes of all object streams of one file together.
const LARGEST_TOTAL: usize = 64 << 20;
/// How many characters of an object with a URI are kept for the report.
const LONGEST_DUMP: usize = 12_000;
/// For how many objects with a URI the text is kept.
const MOST_DUMPS: usize = 20;

#[derive(Debug, Clone, Copy, PartialEq)]
enum Class {
    Space,
    Regular,
    Delimiter,
    /// A text string, written `(...)` or `<...>`, as one token.
    Text,
}

/// A piece of the file: a run of white space, a run of regular characters, a text string or a
/// delimiter. A name with its slash and a comment up to its line end are each one delimiter
/// token.
#[derive(Debug, Clone, Copy)]
struct Token {
    class: Class,
    start: usize,
    end: usize,
}

impl Token {
    fn text<'a>(&self, data: &'a [u8]) -> &'a [u8] {
        &data[self.start..self.end]
    }

    fn is(&self, class: Class, data: &[u8], text: &[u8]) -> bool {
        self.class == class && self.text(data) == text
    }

    fn is_name(&self, data: &[u8]) -> bool {
        self.class == Class::Delimiter && self.end - self.start > 1 && data[self.start] == b'/'
    }

    /// The name without `#xx` codes, if this token is a name.
    fn name(&self, data: &[u8]) -> Option<String> {
        self.is_name(data).then(|| plain_name(self.text(data)))
    }

    fn is_numeric(&self, data: &[u8]) -> bool {
        self.class == Class::Regular && data[self.start].is_ascii_digit()
    }

    fn number(&self, data: &[u8]) -> Option<u64> {
        if self.class != Class::Regular {
            return None;
        }
        std::str::from_utf8(self.text(data)).ok()?.parse().ok()
    }
}

/// A name as it is meant: with each `#` and two hex digits replaced by the character they stand
/// for.
fn plain_name(written: &[u8]) -> String {
    let mut name = String::new();
    let mut at = 0;
    while at < written.len() {
        let code = (written[at] == b'#' && at + 2 < written.len())
            .then(|| std::str::from_utf8(&written[at + 1..at + 3]).ok())
            .flatten()
            .and_then(|digits| u8::from_str_radix(digits, 16).ok());
        match code {
            Some(byte) => {
                name.push(byte as char);
                at += 3;
            }
            None => {
                name.push(written[at] as char);
                at += 1;
            }
        }
    }
    name
}

fn class_of(byte: u8) -> Class {
    match byte {
        0 | 9 | 10 | 12 | 13 | 32 => Class::Space,
        b'(' | b')' | b'<' | b'>' | b'[' | b']' | b'{' | b'}' | b'/' | b'%' => Class::Delimiter,
        _ => Class::Regular,
    }
}

/// The most bytes of one text string that is read as one token.
const LONGEST_TEXT: usize = 8 << 20;
/// After this many opening brackets without their closing one, a bracket is a delimiter and
/// nothing more. Each such bracket costs a search to the end of the data.
const MOST_UNCLOSED: usize = 32;

/// Where the text string ends that starts with the `(` at `start`: after the bracket that
/// closes it. Brackets inside it that are in pairs belong to it, and so does any character
/// after a backslash.
fn literal_end(data: &[u8], start: usize) -> Option<usize> {
    let most = start.saturating_add(LONGEST_TEXT).min(data.len());
    let mut depth = 0usize;
    let mut at = start;
    while at < most {
        match data[at] {
            b'\\' => at += 1,
            b'(' => depth += 1,
            b')' => {
                depth -= 1;
                if depth == 0 {
                    return Some(at + 1);
                }
            }
            _ => {}
        }
        at += 1;
    }
    None
}

/// Where the text string ends that starts with the `<` at `start` and is written in hex
/// digits: after its `>`.
fn hex_end(data: &[u8], start: usize) -> Option<usize> {
    let most = start.saturating_add(LONGEST_TEXT).min(data.len());
    let close = data[start + 1..most]
        .iter()
        .position(|byte| !(byte.is_ascii_hexdigit() || class_of(*byte) == Class::Space))?;
    (data[start + 1 + close] == b'>').then_some(start + close + 2)
}

fn is_comment(token: &Token, data: &[u8]) -> bool {
    token.class == Class::Delimiter && data[token.start] == b'%'
}

/// Cuts bytes into tokens.
struct Tokens<'a> {
    data: &'a [u8],
    at: usize,
    given_back: Vec<Token>,
    /// How many opening brackets had no closing one.
    unclosed: usize,
}

impl<'a> Tokens<'a> {
    fn new(data: &'a [u8]) -> Self {
        Tokens {
            data,
            at: 0,
            given_back: Vec::new(),
            unclosed: 0,
        }
    }

    fn give_back(&mut self, token: Token) {
        self.given_back.push(token);
    }

    fn next(&mut self) -> Option<Token> {
        if let Some(token) = self.given_back.pop() {
            return Some(token);
        }
        let data = self.data;
        let start = self.at;
        let first = *data.get(start)?;
        let mut class = class_of(first);
        let mut end = start + 1;
        match class {
            Class::Space | Class::Regular => {
                while end < data.len() && class_of(data[end]) == class {
                    end += 1;
                }
            }
            Class::Text => {}
            Class::Delimiter => match first {
                b'<' | b'>' if data.get(end) == Some(&first) => end += 1,
                // A text string is one token: a `%` or a `/` inside it starts no comment and
                // no name
                b'(' if self.unclosed < MOST_UNCLOSED => match literal_end(data, start) {
                    Some(close) => {
                        end = close;
                        class = Class::Text;
                    }
                    None => self.unclosed += 1,
                },
                b'<' => {
                    if let Some(close) = hex_end(data, start) {
                        end = close;
                        class = Class::Text;
                    }
                }
                b'%' => {
                    // A comment runs to the end of its line, and takes the line end with it
                    while end < data.len() && !matches!(data[end - 1], b'\n' | b'\r') {
                        end += 1;
                    }
                    if matches!(data[end - 1], b'\n' | b'\r') && data.get(end) == Some(&b'\n') {
                        end += 1;
                    }
                }
                _ => {}
            },
        }
        self.at = end;
        Some(Token { class, start, end })
    }

    /// The next token that is neither white space nor a comment.
    fn next_significant(&mut self) -> Option<Token> {
        loop {
            let token = self.next()?;
            if token.class != Class::Space && !is_comment(&token, self.data) {
                return Some(token);
            }
        }
    }

    /// The next token, with a slash and the name after it joined into one.
    fn next_joined(&mut self, with_space: bool) -> Option<Token> {
        let token = if with_space {
            self.next()?
        } else {
            self.next_significant()?
        };
        if token.is(Class::Delimiter, self.data, b"/") {
            if let Some(after) = self.next() {
                if after.class == Class::Regular && after.start == token.end {
                    return Some(Token {
                        class: Class::Delimiter,
                        start: token.start,
                        end: after.end,
                    });
                }
                self.give_back(after);
            }
        }
        Some(token)
    }
}

/// The stream of an object: where its data is in the file, the filters it names, and what it
/// tells them.
#[derive(Debug, Clone, PartialEq)]
pub struct Stream {
    pub start: usize,
    pub end: usize,
    pub filters: Vec<String>,
    /// What `/DecodeParms` tells each filter. May be shorter than `filters`.
    pub parms: Vec<filters::Parms>,
}

/// One indirect object.
#[derive(Debug, Clone, PartialEq)]
pub struct Object {
    pub number: u64,
    pub generation: u64,
    /// Where the object is in the file, from its number to the end of `endobj`.
    pub start: usize,
    pub end: usize,
    /// The value of `/Type` in its dictionary, for example `/Catalog`.
    pub kind: Option<String>,
    /// The objects it refers to with `N G R`.
    pub references: Vec<(u64, u64)>,
    pub stream: Option<Stream>,
    /// How many `/URI` keys with a value its dictionaries have.
    pub uris: usize,
    /// `/N` and `/First` of an object stream: how many objects it holds and where they start.
    pub held: Option<(usize, usize)>,
}

/// What the file is made of.
#[derive(Debug, Default)]
pub struct Document {
    pub objects: Vec<Object>,
    /// Where each trailer is in the file.
    pub trailers: Vec<(usize, usize)>,
    /// The objects that a trailer refers to.
    pub trailer_references: Vec<(u64, u64)>,
}

/// The tokens that are neither white space nor a comment.
fn significant(data: &[u8], content: &[Token]) -> Vec<Token> {
    content
        .iter()
        .filter(|token| token.class != Class::Space && !is_comment(token, data))
        .copied()
        .collect()
}

/// The references `N G R` among tokens.
fn references(data: &[u8], tokens: &[Token]) -> Vec<(u64, u64)> {
    let mut found = Vec::new();
    for at in 2..tokens.len() {
        if tokens[at].is(Class::Regular, data, b"R") {
            if let (Some(number), Some(generation)) =
                (tokens[at - 2].number(data), tokens[at - 1].number(data))
            {
                found.push((number, generation));
            }
        }
    }
    found
}

/// The token after the key `name` in the outermost dictionary of the tokens.
fn value_of(data: &[u8], tokens: &[Token], name: &str) -> Option<usize> {
    let mut depth = 0i64;
    for (at, token) in tokens.iter().enumerate() {
        if token.is(Class::Delimiter, data, b"<<") {
            depth += 1;
        } else if token.is(Class::Delimiter, data, b">>") {
            depth -= 1;
        } else if depth == 1 && token.name(data).as_deref() == Some(name) && at + 1 < tokens.len() {
            return Some(at + 1);
        }
    }
    None
}

/// How many `/URI` keys with a value there are among tokens. In `/S /URI /URI (http://...)` the
/// first is the value of `/S` and the second is the key that counts. Names inside a text string
/// are not names.
fn uri_keys(data: &[u8], tokens: &[Token]) -> usize {
    let mut found = 0;
    let mut in_text = 0usize;
    for (at, token) in tokens.iter().enumerate() {
        if token.class == Class::Delimiter {
            let escaped = at > 0
                && tokens[at - 1].end == token.start
                && trailing_backslashes(tokens[at - 1].text(data)) % 2 == 1;
            match token.text(data) {
                b"(" if !escaped => in_text += 1,
                b")" if !escaped => in_text = in_text.saturating_sub(1),
                _ => {}
            }
        }
        if in_text > 0 || token.name(data).as_deref() != Some("/URI") {
            continue;
        }
        let is_value = at > 0 && tokens[at - 1].name(data).as_deref() == Some("/S");
        let has_value = tokens
            .get(at + 1)
            .is_some_and(|next| !next.is(Class::Delimiter, data, b">>"));
        if !is_value && has_value {
            found += 1;
        }
    }
    found
}

fn trailing_backslashes(text: &[u8]) -> usize {
    text.iter().rev().take_while(|&&byte| byte == b'\\').count()
}

fn find(data: &[u8], from: usize, to: usize, what: &[u8]) -> Option<usize> {
    data.get(from..to)?
        .windows(what.len())
        .position(|bytes| bytes == what)
        .map(|at| from + at)
}

/// Where the data of a stream is, and where the file goes on after it.
struct Extent {
    start: usize,
    end: usize,
    after: usize,
}

/// Finds the data of the stream whose word `stream` ends at `keyword_end`. `length` is what
/// the dictionary gives as `/Length`, if it is a number. Where that length leads to the word
/// `endstream` it is used, and the data may then hold the word itself. Where it does not, as
/// in many files that were made to mislead, the word is searched for, as readers do.
fn stream_extent(data: &[u8], keyword_end: usize, length: Option<usize>) -> Extent {
    // The data starts after the line end that follows the word stream. Spaces before that
    // line end are passed over
    let mut start = keyword_end;
    let spaces = data[start..]
        .iter()
        .take_while(|&&byte| matches!(byte, b' ' | b'\t' | 0 | 12))
        .count();
    if matches!(data.get(start + spaces), Some(b'\n' | b'\r')) {
        start += spaces;
    }
    if data[start..].starts_with(b"\r\n") {
        start += 2;
    } else if matches!(data.get(start), Some(b'\n' | b'\r')) {
        start += 1;
    }

    let word_after = |at: usize| {
        let space = data
            .get(at..)?
            .iter()
            .take_while(|&&byte| class_of(byte) == Class::Space)
            .count();
        data[at + space..]
            .starts_with(b"endstream")
            .then_some(at + space + b"endstream".len())
    };
    if let Some(end) = length.and_then(|length| start.checked_add(length)) {
        if let Some(after) = word_after(end) {
            return Extent { start, end, after };
        }
    }
    // The first `endstream` that `endobj` follows, or the first of all
    let mut first = None;
    let mut from = start;
    let mut chosen = None;
    for _ in 0..16 {
        let Some(at) = find(data, from, data.len(), b"endstream") else {
            break;
        };
        first.get_or_insert(at);
        let after = at + b"endstream".len();
        let space = data[after..]
            .iter()
            .take_while(|&&byte| class_of(byte) == Class::Space)
            .count();
        if data[after + space..].starts_with(b"endobj") {
            chosen = Some(at);
            break;
        }
        from = after;
    }
    match chosen.or(first) {
        Some(at) => {
            // A line end before the word endstream is not part of the data
            let mut end = at;
            if end > start && data[end - 1] == b'\n' {
                end -= 1;
            }
            if end > start && data[end - 1] == b'\r' {
                end -= 1;
            }
            Extent {
                start,
                end,
                after: at + b"endstream".len(),
            }
        }
        // No `endstream` at all: the data goes to the end of the object, or of the file
        None => {
            let end = find(data, start, data.len(), b"endobj").unwrap_or(data.len());
            Extent {
                start,
                end,
                after: end,
            }
        }
    }
}

/// Makes the object from the tokens between `obj` and `endobj`. `stream` is where the word
/// `stream` is among the tokens and where the data of the stream is.
fn object(
    data: &[u8],
    number: u64,
    generation: u64,
    start: usize,
    end: usize,
    content: &[Token],
    stream: Option<(usize, usize, usize)>,
) -> Object {
    let tokens = significant(data, content);
    // What comes before the stream is the dictionary of the object
    let before_stream = stream.map_or(tokens.len(), |(at, _, _)| {
        let offset = content[at].start;
        tokens
            .iter()
            .position(|token| token.start >= offset)
            .unwrap_or(tokens.len())
    });
    let dictionary = &tokens[..before_stream];

    let kind = value_of(data, dictionary, "/Type").and_then(|at| dictionary[at].name(data));
    let number_of = |name: &str| {
        value_of(data, dictionary, name)
            .and_then(|at| dictionary[at].number(data))
            .map(|value| value as usize)
    };
    let held = match (number_of("/N"), number_of("/First")) {
        (Some(count), Some(first)) => Some((count, first)),
        _ => None,
    };

    // The filters are read when all objects are known: a file may give them in another object
    let stream = stream.map(|(_, data_start, data_end)| Stream {
        start: data_start,
        end: data_end.max(data_start),
        filters: Vec::new(),
        parms: Vec::new(),
    });

    Object {
        number,
        generation,
        start,
        end,
        kind,
        references: references(data, &tokens),
        stream,
        uris: uri_keys(data, dictionary),
        held,
    }
}

/// The value of an object that is written in the file as `N G obj value endobj`: the bytes
/// of the value, without what is around it.
fn value_bytes(bytes: &[u8]) -> &[u8] {
    let tokens = tokens_of(bytes);
    let starts_as_object = tokens.len() >= 3
        && tokens[0].is_numeric(bytes)
        && tokens[1].is_numeric(bytes)
        && tokens[2].is(Class::Regular, bytes, b"obj");
    let from = match starts_as_object {
        true => tokens[2].end,
        false => 0,
    };
    let to = match tokens.last() {
        Some(last) if last.is(Class::Regular, bytes, b"endobj") => last.start,
        _ => bytes.len(),
    };
    &bytes[from..to.max(from)]
}

/// The number of the object that the tokens refer to at `at` with `N G R`.
fn reference_at(bytes: &[u8], tokens: &[Token], at: usize) -> Option<u64> {
    let refers =
        tokens.get(at + 2)?.is(Class::Regular, bytes, b"R") && tokens[at + 1].is_numeric(bytes);
    refers.then(|| tokens[at].number(bytes)).flatten()
}

/// The names of the filters under `/Filter`, and what `/DecodeParms` tells each of them.
/// Both may be a value, a list or a reference to another object, and a list may refer to
/// other objects as well. `direct` gives the value of an object by its number.
fn filters_of<'a>(
    bytes: &[u8],
    direct: &dyn Fn(u64) -> Option<&'a [u8]>,
) -> (Vec<String>, Vec<filters::Parms>) {
    let tokens = tokens_of(bytes);
    let mut names = Vec::new();
    if let Some(at) = value_of(bytes, &tokens, "/Filter") {
        filter_names(bytes, &tokens, at, direct, 0, &mut names);
    }
    let mut told = Vec::new();
    let at = value_of(bytes, &tokens, "/DecodeParms").or_else(|| value_of(bytes, &tokens, "/DP"));
    if let Some(at) = at {
        filter_parms(bytes, &tokens, at, direct, 0, &mut told);
    }
    (names, told)
}

fn filter_names<'a>(
    bytes: &[u8],
    tokens: &[Token],
    at: usize,
    direct: &dyn Fn(u64) -> Option<&'a [u8]>,
    depth: usize,
    names: &mut Vec<String>,
) {
    let Some(token) = tokens.get(at) else {
        return;
    };
    let follow = |number: u64, names: &mut Vec<String>| {
        if let (Some(other), true) = (direct(number), depth < 4) {
            filter_names(other, &tokens_of(other), 0, direct, depth + 1, names);
        }
    };
    if let Some(name) = token.name(bytes) {
        names.push(name);
    } else if let Some(number) = reference_at(bytes, tokens, at) {
        follow(number, names);
    } else if token.is(Class::Delimiter, bytes, b"[") {
        let mut at = at + 1;
        while let Some(token) = tokens.get(at) {
            if let Some(name) = token.name(bytes) {
                names.push(name);
                at += 1;
            } else if let Some(number) = reference_at(bytes, tokens, at) {
                follow(number, names);
                at += 3;
            } else {
                break;
            }
            if names.len() > 16 {
                break;
            }
        }
    }
}

/// What the dictionary that starts at `at` tells a filter.
fn parms_at(bytes: &[u8], tokens: &[Token], at: usize) -> (filters::Parms, usize) {
    let mut told = filters::Parms::default();
    let mut depth = 0i64;
    let mut end = at;
    for (offset, token) in tokens[at..].iter().enumerate() {
        end = at + offset + 1;
        if token.is(Class::Delimiter, bytes, b"<<") {
            depth += 1;
        } else if token.is(Class::Delimiter, bytes, b">>") {
            depth -= 1;
            if depth <= 0 {
                break;
            }
        } else if depth == 1 {
            let value = tokens
                .get(at + offset + 1)
                .and_then(|next| next.number(bytes))
                .map(|value| value as u32);
            match (token.name(bytes).as_deref(), value) {
                (Some("/Predictor"), Some(value)) => told.predictor = value,
                (Some("/Columns"), Some(value)) => told.columns = value,
                (Some("/Colors"), Some(value)) => told.colors = value,
                (Some("/BitsPerComponent"), Some(value)) => told.bits = value,
                (Some("/EarlyChange"), Some(value)) => told.early_change = Some(value),
                _ => {}
            }
        }
    }
    (told, end)
}

fn filter_parms<'a>(
    bytes: &[u8],
    tokens: &[Token],
    at: usize,
    direct: &dyn Fn(u64) -> Option<&'a [u8]>,
    depth: usize,
    told: &mut Vec<filters::Parms>,
) {
    let Some(token) = tokens.get(at) else {
        return;
    };
    let follow = |number: u64, told: &mut Vec<filters::Parms>| {
        let before = told.len();
        if let (Some(other), true) = (direct(number), depth < 4) {
            filter_parms(other, &tokens_of(other), 0, direct, depth + 1, told);
        }
        // What could not be read still takes its place in the list
        if told.len() == before {
            told.push(filters::Parms::default());
        }
    };
    if token.is(Class::Delimiter, bytes, b"<<") {
        told.push(parms_at(bytes, tokens, at).0);
    } else if let Some(number) = reference_at(bytes, tokens, at) {
        follow(number, told);
    } else if token.is(Class::Delimiter, bytes, b"[") {
        let mut at = at + 1;
        while let Some(token) = tokens.get(at) {
            if token.is(Class::Delimiter, bytes, b"<<") {
                let (one, end) = parms_at(bytes, tokens, at);
                told.push(one);
                at = end;
            } else if token.is(Class::Regular, bytes, b"null") {
                told.push(filters::Parms::default());
                at += 1;
            } else if let Some(number) = reference_at(bytes, tokens, at) {
                follow(number, told);
                at += 3;
            } else {
                break;
            }
            if told.len() > 16 {
                break;
            }
        }
    }
}

/// Reads the objects and trailers of a file.
pub fn read(data: &[u8]) -> Document {
    #[derive(PartialEq)]
    enum Inside {
        Nothing,
        Object,
        Trailer,
        Table,
    }
    let mut document = Document::default();
    let mut tokens = Tokens::new(data);
    let mut inside = Inside::Nothing;
    let mut content: Vec<Token> = Vec::new();
    let (mut number, mut generation, mut start) = (0, 0, 0);
    // Where the word `stream` is among the tokens of the object, and where its data is
    let mut stream: Option<(usize, usize, usize)> = None;

    while let Some(token) = tokens.next_joined(inside == Inside::Object) {
        if token.class != Class::Regular {
            if inside != Inside::Nothing {
                content.push(token);
            }
            continue;
        }
        let word = token.text(data);
        match inside {
            Inside::Object if word == b"endobj" => {
                document.objects.push(object(
                    data,
                    number,
                    generation,
                    start,
                    token.end,
                    &content,
                    stream.take(),
                ));
                inside = Inside::Nothing;
                content.clear();
            }
            // The data of a stream is passed over: it is no part of the structure, and it
            // may hold any word, also `endobj`
            Inside::Object
                if word == b"stream"
                    && stream.is_none()
                    && significant(data, &content)
                        .last()
                        .is_some_and(|last| last.is(Class::Delimiter, data, b">>")) =>
            {
                let dictionary = significant(data, &content);
                let length = value_of(data, &dictionary, "/Length")
                    .filter(|&at| reference_at(data, &dictionary, at).is_none())
                    .and_then(|at| dictionary[at].number(data))
                    .map(|length| length as usize);
                let extent = stream_extent(data, token.end, length);
                stream = Some((content.len(), extent.start, extent.end));
                content.push(token);
                tokens.at = extent.after.max(token.end);
            }
            // A new object starts although the last one was not ended. Readers that find the
            // objects by themselves take both
            Inside::Object if token.is_numeric(data) => {
                let second = tokens.next_significant();
                let third = match &second {
                    Some(second) if second.is_numeric(data) => tokens.next_significant(),
                    _ => None,
                };
                let starts = third
                    .as_ref()
                    .is_some_and(|third| third.is(Class::Regular, data, b"obj"));
                match (
                    starts,
                    token.number(data),
                    second.and_then(|s| s.number(data)),
                ) {
                    (true, Some(first), Some(next)) => {
                        document.objects.push(object(
                            data,
                            number,
                            generation,
                            start,
                            token.start,
                            &content,
                            stream.take(),
                        ));
                        content.clear();
                        (number, generation, start) = (first, next, token.start);
                    }
                    _ => {
                        if let Some(third) = third {
                            tokens.give_back(third);
                        }
                        if let Some(second) = second {
                            tokens.give_back(second);
                        }
                        content.push(token);
                    }
                }
            }
            Inside::Trailer if word == b"startxref" || word == b"xref" => {
                let end = content.last().map_or(start, |last| last.end);
                document.trailers.push((start, end));
                document
                    .trailer_references
                    .extend(references(data, &significant(data, &content)));
                tokens.give_back(token);
                inside = Inside::Nothing;
                content.clear();
            }
            Inside::Table if word == b"trailer" || word == b"xref" => {
                tokens.give_back(token);
                inside = Inside::Nothing;
                content.clear();
            }
            Inside::Object | Inside::Trailer | Inside::Table => content.push(token),
            Inside::Nothing if token.is_numeric(data) => {
                // An object starts with its number, its generation and the word obj
                let Some(second) = tokens.next_significant() else {
                    break;
                };
                if !second.is_numeric(data) {
                    tokens.give_back(second);
                    continue;
                }
                let Some(third) = tokens.next_significant() else {
                    break;
                };
                match (token.number(data), second.number(data)) {
                    (Some(first), Some(second)) if third.is(Class::Regular, data, b"obj") => {
                        (number, generation, start) = (first, second, token.start);
                        inside = Inside::Object;
                    }
                    _ => {
                        tokens.give_back(third);
                        tokens.give_back(second);
                    }
                }
            }
            Inside::Nothing if word == b"trailer" => {
                inside = Inside::Trailer;
                start = token.start;
                content.push(token);
            }
            Inside::Nothing if word == b"xref" => {
                inside = Inside::Table;
                content.push(token);
            }
            Inside::Nothing => {}
        }
    }
    // The file ends inside an object: the object is taken as far as it goes
    if inside == Inside::Object {
        document.objects.push(object(
            data,
            number,
            generation,
            start,
            data.len(),
            &content,
            stream.take(),
        ));
    }
    resolve_streams(data, &mut document);
    document
}

/// Reads the filters of every stream, now that all objects are known, and takes the length
/// of a stream from another object where the dictionary refers to one.
fn resolve_streams(data: &[u8], document: &mut Document) {
    // The value of every object without a stream, by its number. The last one counts
    let values: BTreeMap<u64, (usize, usize)> = document
        .objects
        .iter()
        .filter(|object| object.stream.is_none())
        .map(|object| (object.number, (object.start, object.end)))
        .collect();
    let direct = |number: u64| {
        values
            .get(&number)
            .map(|&(start, end)| value_bytes(&data[start..end]))
    };
    for object in &mut document.objects {
        let Some(stream) = &mut object.stream else {
            continue;
        };
        let whole = &data[object.start..stream.start.max(object.start)];
        let dictionary = value_bytes(whole);
        (stream.filters, stream.parms) = filters_of(dictionary, &direct);

        // `/Length N G R`: the length is in another object
        let tokens = tokens_of(dictionary);
        let length = value_of(dictionary, &tokens, "/Length")
            .and_then(|at| reference_at(dictionary, &tokens, at))
            .and_then(direct)
            .and_then(|value| {
                tokens_of(value)
                    .first()
                    .and_then(|first| first.number(value))
            });
        if let Some(end) = length.and_then(|length| stream.start.checked_add(length as usize)) {
            let follows = data.get(end..).is_some_and(|rest| {
                let space = rest
                    .iter()
                    .take_while(|&&byte| class_of(byte) == Class::Space)
                    .count();
                rest[space..].starts_with(b"endstream")
            });
            if follows {
                stream.end = end;
            }
        }
    }
}

/// What the objects of a file show.
#[derive(Debug, Default, PartialEq)]
pub struct Findings {
    /// The objects that neither another object nor a trailer refers to.
    pub unreferenced: Vec<(u64, u64)>,
    /// The numbers of the object streams.
    pub object_streams: Vec<i64>,
    /// The numbers of the objects that have a URI, also of those inside object streams.
    pub uri_objects: Vec<i64>,
    /// How many URIs those objects have together.
    pub uris: i64,
    /// The text of the first objects with a URI, by object number.
    pub uri_object_text: BTreeMap<String, String>,
    /// The decoded content of the object streams, as text to search in.
    pub decoded_text: String,
    /// What the file says about its encryption, if it is encrypted.
    pub encryption: Option<Encryption>,
    /// The files that are embedded in the file, decoded.
    pub attachments: Vec<Attachment>,
    /// The JavaScript of the file: the number of the object that names each script, and its
    /// text.
    pub scripts: Vec<(i64, String)>,
    /// Text that a script takes from elsewhere in the file and runs: what it is, and the
    /// text. Scripts keep their code in annotations and in the properties of the file.
    pub script_texts: Vec<(String, String)>,
    /// What the file says about itself: its author, the program that wrote it and the like.
    pub properties: BTreeMap<String, String>,
    /// The links that lie over a picture or over much of their page.
    pub click_targets: Vec<crate::links::ClickTarget>,
    /// What the pages show and where the links go.
    pub layout: crate::lure::Layout,
    /// What the QR codes in the pictures of the file say, with the number of the object
    /// of each picture.
    pub qr_codes: Vec<(i64, String)>,
    /// What the QR codes say that pages draw with boxes, with the number of the object of
    /// each page.
    pub qr_drawn: Vec<(i64, String)>,
    /// The file with everything decrypted, if it was encrypted and could be opened.
    pub plain: Option<Vec<u8>>,
    /// What could not be read, and why.
    pub notes: Vec<String>,
}

/// The most pictures of one file in which QR codes are looked for.
const MOST_PICTURES: usize = 60;
/// The most bytes of one picture.
const LARGEST_PICTURE: usize = 32 << 20;

/// A number that a dictionary gives for a name, for example `/Width 120`.
fn number_of(dictionary: &str, name: &str) -> Option<u32> {
    let mut from = 0;
    while let Some(at) = dictionary[from..].find(name) {
        let rest = &dictionary[from + at + name.len()..];
        from += at + name.len();
        // `/W` is not `/Width`
        if rest.starts_with(|c: char| c.is_ascii_alphanumeric()) {
            continue;
        }
        let digits: String = rest
            .trim_start()
            .chars()
            .take_while(char::is_ascii_digit)
            .collect();
        if let Ok(number) = digits.parse() {
            return Some(number);
        }
    }
    None
}

/// What the QR codes in one picture of a PDF say. `dictionary` is the dictionary of the
/// picture and `data` its stream as it is in the file.
fn picture_codes(dictionary: &str, data: &[u8], filters: &[String]) -> Vec<String> {
    // A picture that is a JPEG file inside the stream, after any filters for text
    let of_pictures = |filter: &String| {
        matches!(
            filter.as_str(),
            "/DCTDecode" | "/DCT" | "/JPXDecode" | "/JBIG2Decode" | "/CCITTFaxDecode" | "/CCF"
        )
    };
    if let Some(at) = filters.iter().position(of_pictures) {
        if !matches!(filters[at].as_str(), "/DCTDecode" | "/DCT") || at + 1 != filters.len() {
            return Vec::new();
        }
        return match filters::decode(data, &filters[..at], LARGEST_PICTURE) {
            Ok(file) => crate::qr::in_picture(&file),
            Err(_) => Vec::new(),
        };
    }
    // A picture as rows of points
    let (Some(width), Some(height)) = (
        number_of(dictionary, "/Width"),
        number_of(dictionary, "/Height"),
    ) else {
        return Vec::new();
    };
    if width == 0 || height == 0 || width > 6_000 || height > 6_000 {
        return Vec::new();
    }
    let is_mask = dictionary.contains("/ImageMask") && dictionary.contains("true");
    let bits = match is_mask {
        true => 1,
        false => number_of(dictionary, "/BitsPerComponent").unwrap_or(8),
    };
    let parts: usize = if is_mask || dictionary.contains("/Indexed") || dictionary.contains("Gray")
    {
        1
    } else if dictionary.contains("CMYK") {
        4
    } else if dictionary.contains("RGB") {
        3
    } else {
        return Vec::new();
    };
    if !matches!(bits, 1 | 8) || (bits == 1 && parts != 1) {
        return Vec::new();
    }
    let Ok(mut points) = filters::decode(data, filters, LARGEST_PICTURE) else {
        return Vec::new();
    };
    let row = match bits {
        1 => (width as usize).div_ceil(8),
        _ => width as usize * parts,
    };
    if number_of(dictionary, "/Predictor").is_some_and(|predictor| predictor >= 10) {
        let step = if bits == 1 { 1 } else { parts };
        match filters::without_differences(&points, row, step) {
            Some(plain) => points = plain,
            None => return Vec::new(),
        }
    }
    if points.len() < row * height as usize {
        return Vec::new();
    }
    let mut grey = Vec::with_capacity(width as usize * height as usize);
    // The numbers of a picture with a list of colours are taken as light and dark: a QR
    // code has two colours, and it is read both ways round
    let most = points.iter().copied().max().unwrap_or(1).max(1) as u32;
    let is_listed = dictionary.contains("/Indexed") && bits == 8;
    for line in points.chunks(row).take(height as usize) {
        for x in 0..width as usize {
            grey.push(match (bits, parts) {
                (1, _) => match line[x / 8] & (0x80 >> (x % 8)) {
                    0 => 0,
                    _ => 255,
                },
                (_, 1) if is_listed => (line[x] as u32 * 255 / most) as u8,
                (_, 1) => line[x],
                (_, 3) => {
                    let point = &line[x * 3..x * 3 + 3];
                    ((point[0] as u32 * 299 + point[1] as u32 * 587 + point[2] as u32 * 114) / 1000)
                        as u8
                }
                _ => {
                    // Cyan, magenta, yellow and black: the more ink, the darker
                    let point = &line[x * 4..x * 4 + 4];
                    let ink =
                        (point[0] as u32 + point[1] as u32 + point[2] as u32) / 3 + point[3] as u32;
                    255 - ink.min(255) as u8
                }
            });
        }
    }
    crate::qr::in_points(width, height, &grey)
}

/// The most scripts that are taken out of one file.
const MOST_SCRIPTS: usize = 100;
/// The most bytes of one script.
const LARGEST_SCRIPT: usize = 4 << 20;

/// Bytes as the text of a script: two bytes a character if they start with that mark.
fn script_text(bytes: &[u8]) -> String {
    match bytes.strip_prefix(&[0xfe, 0xff]) {
        Some(wide) => {
            let units: Vec<u16> = wide
                .chunks_exact(2)
                .map(|pair| u16::from_be_bytes([pair[0], pair[1]]))
                .collect();
            String::from_utf16_lossy(&units)
        }
        None => bytes
            .strip_prefix(&[0xef, 0xbb, 0xbf])
            .unwrap_or(bytes)
            .iter()
            .map(|&byte| byte as char)
            .collect(),
    }
}

/// The scripts that the bytes of an object name under `/JS`: a text string in place, or a
/// stream or a text string in another object that is referred to. `other` gives the script
/// in the object with a number.
///
/// The key is looked for in two ways and both results are taken. Among the tokens of the
/// object, where the key may be written with `#xx` codes and a comment may stand before its
/// value, as a reader finds it. And among the bytes as they are, which also finds a key in
/// an object that is damaged in a way a reader may still accept.
fn scripts_of(bytes: &[u8], other: &dyn Fn(u64) -> Option<String>) -> Vec<String> {
    let mut found = Vec::new();
    let tokens = tokens_of(bytes);
    for (at, token) in tokens.iter().enumerate() {
        if token.name(bytes).as_deref() != Some("/JS") {
            continue;
        }
        match tokens.get(at + 1) {
            Some(value) if value.class == Class::Text => {
                found.extend(text_string_of(bytes, value.start, LARGEST_SCRIPT));
            }
            Some(_) => {
                found.extend(reference_at(bytes, &tokens, at + 1).and_then(other));
            }
            None => {}
        }
    }

    let mut from = 0;
    while let Some(at) = find(bytes, from, bytes.len(), b"/JS") {
        from = at + 3;
        if bytes
            .get(from)
            .is_some_and(|&byte| class_of(byte) == Class::Regular)
        {
            continue; // a longer name
        }
        let value = from
            + bytes[from..]
                .iter()
                .take_while(|byte| byte.is_ascii_whitespace())
                .count();
        let script = match bytes.get(value) {
            Some(b'(' | b'<') => text_string_of(bytes, value, LARGEST_SCRIPT),
            Some(byte) if byte.is_ascii_digit() => {
                let end = (value + 40).min(bytes.len());
                let tokens = tokens_of(&bytes[value..end]);
                reference_at(&bytes[value..end], &tokens, 0).and_then(other)
            }
            _ => None,
        };
        found.extend(script.filter(|script| !found.contains(script)));
    }
    found.retain(|script| !script.trim().is_empty());
    found.dedup();
    found
}

/// The streams that hold the form that is named under `/XFA` in the bytes of an object: one
/// stream, or a list of names and streams.
fn form_streams(bytes: &[u8]) -> Vec<u64> {
    let mut from = 0;
    let at = loop {
        let Some(at) = find(bytes, from, bytes.len(), b"/XFA") else {
            return Vec::new();
        };
        from = at + 4;
        // Not a longer name
        if !bytes
            .get(from)
            .is_some_and(|&byte| class_of(byte) == Class::Regular)
        {
            break at;
        }
    };
    let rest = &bytes[at + 4..];
    let start = rest
        .iter()
        .take_while(|byte| byte.is_ascii_whitespace())
        .count();
    let value = match rest.get(start) {
        Some(b'[') => {
            let end = rest
                .iter()
                .position(|byte| *byte == b']')
                .unwrap_or(rest.len());
            &rest[start + 1..end]
        }
        _ => &rest[start..rest.len().min(start + 40)],
    };
    let tokens = tokens_of(value);
    let mut streams: Vec<u64> = references(value, &tokens)
        .into_iter()
        .map(|(number, _)| number)
        .collect();
    if rest.get(start) != Some(&b'[') {
        streams.truncate(1);
    }
    streams
}

/// The scripts in the XML of a form, with the characters that are written by name put back.
fn form_scripts(xml: &str) -> Vec<String> {
    static SCRIPT: std::sync::OnceLock<regex::Regex> = std::sync::OnceLock::new();
    let script = SCRIPT.get_or_init(|| {
        regex::Regex::new(r"(?is)<(?:\w+:)?script\b[^>]*>(.*?)</(?:\w+:)?script\s*>")
            .expect("a fixed pattern")
    });
    script
        .captures_iter(xml)
        .map(|found| {
            let text = found[1].trim();
            let text = text
                .strip_prefix("<![CDATA[")
                .and_then(|text| text.strip_suffix("]]>"))
                .map(str::to_string)
                .unwrap_or_else(|| {
                    text.replace("&lt;", "<")
                        .replace("&gt;", ">")
                        .replace("&quot;", "\"")
                        .replace("&apos;", "'")
                        .replace("&amp;", "&")
                });
            text.chars().take(LARGEST_SCRIPT).collect::<String>()
        })
        .filter(|text| !text.trim().is_empty())
        .collect()
}

fn key_name(key: &[u8]) -> String {
    String::from_utf8_lossy(&key[1..]).into_owned()
}

/// The text under a key in the bytes of an object: a text string in place, or one that is
/// referred to, as an object or as a stream.
fn text_under(
    bytes: &[u8],
    key: &[u8],
    dictionaries: &BTreeMap<u64, &[u8]>,
    stream: &dyn Fn(u64) -> Option<Vec<u8>>,
) -> Option<String> {
    let mut from = 0;
    while let Some(at) = find(bytes, from, bytes.len(), key) {
        from = at + key.len();
        if bytes
            .get(from)
            .is_some_and(|&byte| class_of(byte) == Class::Regular)
        {
            continue; // a longer name
        }
        let value = from
            + bytes[from..]
                .iter()
                .take_while(|byte| byte.is_ascii_whitespace())
                .count();
        match bytes.get(value) {
            Some(b'(' | b'<') => return text_string_of(bytes, value, LARGEST_SCRIPT),
            Some(byte) if byte.is_ascii_digit() => {
                let end = (value + 40).min(bytes.len());
                let tokens = tokens_of(&bytes[value..end]);
                if tokens.len() >= 3 && tokens[2].is(Class::Regular, &bytes[value..end], b"R") {
                    let number = tokens[0].number(&bytes[value..end])?;
                    if let Some(mut text) = stream(number) {
                        text.truncate(LARGEST_SCRIPT);
                        return Some(script_text(&text));
                    }
                    let held = dictionaries.get(&number)?;
                    let start = held.iter().position(|byte| matches!(byte, b'(' | b'<'))?;
                    return text_string_of(held, start, LARGEST_SCRIPT);
                }
            }
            _ => {}
        }
    }
    None
}

/// A file that is embedded in a PDF.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Attachment {
    pub name: String,
    pub bytes: Vec<u8>,
}

/// Reads the text string that starts at `at`, written `(...)` or `<...>`.
fn text_string(bytes: &[u8], at: usize) -> Option<String> {
    text_string_of(bytes, at, 1024)
}

/// Reads the text string that starts at `at`, up to `most` bytes of it.
fn text_string_of(bytes: &[u8], at: usize, most: usize) -> Option<String> {
    let mut raw = Vec::new();
    match bytes.get(at)? {
        b'(' => {
            let mut depth = 1;
            let mut at = at + 1;
            while let Some(&byte) = bytes.get(at) {
                at += 1;
                match byte {
                    b'\\' => {
                        let next = *bytes.get(at)?;
                        at += 1;
                        match next {
                            b'n' => raw.push(b'\n'),
                            b'r' => raw.push(b'\r'),
                            b't' => raw.push(b'\t'),
                            b'b' => raw.push(8),
                            b'f' => raw.push(12),
                            b'0'..=b'7' => {
                                let mut value = (next - b'0') as u32;
                                for _ in 0..2 {
                                    match bytes.get(at) {
                                        Some(&digit @ b'0'..=b'7') => {
                                            value = value * 8 + (digit - b'0') as u32;
                                            at += 1;
                                        }
                                        _ => break,
                                    }
                                }
                                raw.push(value as u8);
                            }
                            // A backslash at the end of a line joins the lines
                            b'\r' => {
                                if bytes.get(at) == Some(&b'\n') {
                                    at += 1;
                                }
                            }
                            b'\n' => {}
                            other => raw.push(other),
                        }
                    }
                    b'(' => {
                        depth += 1;
                        raw.push(byte);
                    }
                    b')' => {
                        depth -= 1;
                        if depth == 0 {
                            break;
                        }
                        raw.push(byte);
                    }
                    _ => raw.push(byte),
                }
                if raw.len() > most {
                    break;
                }
            }
        }
        b'<' if bytes.get(at + 1) != Some(&b'<') => {
            let digits: Vec<u8> = bytes[at + 1..]
                .iter()
                .copied()
                .take_while(|&byte| byte != b'>')
                .filter(u8::is_ascii_hexdigit)
                .take(most.saturating_mul(2))
                .collect();
            for pair in digits.chunks(2) {
                let text = std::str::from_utf8(pair).ok()?;
                // A last digit that stands alone is followed by a zero
                let value = u8::from_str_radix(text, 16).ok()?;
                raw.push(if pair.len() == 2 { value } else { value << 4 });
            }
        }
        _ => return None,
    }
    Some(match raw.strip_prefix(&[0xfe, 0xff]) {
        Some(wide) => {
            let units: Vec<u16> = wide
                .chunks_exact(2)
                .map(|pair| u16::from_be_bytes([pair[0], pair[1]]))
                .collect();
            String::from_utf16_lossy(&units)
        }
        None => match raw.strip_prefix(&[0xef, 0xbb, 0xbf]) {
            Some(text) => String::from_utf8_lossy(text).to_string(),
            None => raw.iter().map(|&byte| byte as char).collect(),
        },
    })
}

/// The text string that is the value of the key in the bytes, if the key has one.
pub fn string_of(bytes: &[u8], key: &[u8]) -> Option<String> {
    let mut from = 0;
    while let Some(at) = find(bytes, from, bytes.len(), key) {
        from = at + key.len();
        let value = from
            + bytes[from..]
                .iter()
                .take_while(|byte| byte.is_ascii_whitespace())
                .count();
        if matches!(bytes.get(value), Some(b'(' | b'<')) {
            if let Some(text) = text_string(bytes, value) {
                return Some(text);
            }
        }
    }
    None
}

/// The addresses under `/URI` in the bytes, as text. An address that is written in hex digits
/// is not found by a search of the file as it is.
fn addresses(bytes: &[u8]) -> Vec<String> {
    let mut found = Vec::new();
    let mut from = 0;
    while let Some(at) = find(bytes, from, bytes.len(), b"/URI") {
        from = at + 4;
        let value = from
            + bytes[from..]
                .iter()
                .take_while(|byte| byte.is_ascii_whitespace())
                .count();
        if bytes.get(value) == Some(&b'<') && bytes.get(value + 1) != Some(&b'<') {
            found.extend(text_string_of(bytes, value, 4096));
        }
    }
    found
}

/// The embedded file streams that the file specifications in the bytes name: the number of
/// each stream and the name of its file. A file specification has the name under `/UF` or
/// `/F` and the stream under `/EF`.
fn named_files(bytes: &[u8]) -> Vec<(u64, String)> {
    let mut found = Vec::new();
    let mut from = 0;
    while let Some(at) = find(bytes, from, bytes.len(), b"/EF") {
        from = at + 3;
        let Some(open) = find(bytes, from, (from + 16).min(bytes.len()), b"<<") else {
            continue;
        };
        let close = find(bytes, open, bytes.len(), b">>").unwrap_or(bytes.len());
        let inner = &bytes[open..close];
        // The file specification around it: from the `<<` before to the `>>` after
        let start = bytes[..at]
            .windows(2)
            .rposition(|pair| pair == b"<<")
            .unwrap_or(0);
        let end = find(bytes, close + 2, bytes.len(), b">>").map_or(bytes.len(), |at| at + 2);
        let mut around = bytes[start..at].to_vec();
        around.extend(bytes.get(close + 2..end).unwrap_or(&[]));
        let name = string_of(&around, b"/UF")
            .or_else(|| string_of(&around, b"/F"))
            .unwrap_or_default();
        for (number, _) in references(inner, &tokens_of(inner)) {
            if !found.iter().any(|(known, _)| *known == number) {
                found.push((number, name.clone()));
            }
        }
        from = close;
    }
    found
}

/// Bytes as text: what is not printable ASCII or white space becomes a dot.
fn as_text(bytes: &[u8]) -> String {
    bytes
        .iter()
        .map(|&byte| {
            if byte.is_ascii_graphic() || byte.is_ascii_whitespace() {
                byte as char
            } else {
                '.'
            }
        })
        .collect()
}

/// The objects inside the decoded data of an object stream: their numbers, and where each is.
/// The data starts with pairs of an object number and an offset from `first`.
fn held_objects(decoded: &[u8], count: usize, first: usize) -> Vec<(i64, &[u8])> {
    let Some(index) = decoded.get(..first) else {
        return Vec::new();
    };
    let numbers: Vec<usize> = index
        .split(|byte| byte.is_ascii_whitespace())
        .filter(|part| !part.is_empty())
        .map_while(|part| std::str::from_utf8(part).ok()?.parse().ok())
        .collect();
    let pairs: Vec<(usize, usize)> = numbers
        .chunks_exact(2)
        .take(count)
        .map(|pair| (pair[0], pair[1]))
        .collect();
    let body = &decoded[first..];
    let mut held = Vec::new();
    for (at, &(number, offset)) in pairs.iter().enumerate() {
        let end = pairs
            .get(at + 1)
            .map_or(body.len(), |next| next.1)
            .min(body.len());
        if let Some(bytes) = body.get(offset..end) {
            held.push((number as i64, bytes));
        }
    }
    held
}

/// What a file says about its encryption. A value that the file does not give is left out.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Encryption {
    /// `/Filter`: the security handler, usually `/Standard`.
    pub filter: Option<String>,
    /// `/V`: the version of the algorithm.
    pub version: Option<i64>,
    /// `/R`: the revision of the security handler.
    pub revision: Option<i64>,
    /// `/Length`: the length of the key in bits.
    pub key_length: Option<i64>,
    /// `/P`: the permission flags.
    pub permissions: Option<i64>,
    /// Whether the file was decrypted and read.
    #[serde(default)]
    pub opened: bool,
    /// The password that opened it. Empty: the file asks for none.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub password: Option<String>,
}

/// Where the encryption of a file is described.
struct Located {
    stated: Encryption,
    /// The bytes of the encryption dictionary.
    dictionary: Vec<u8>,
    /// The number of the object that is the dictionary, if it is one.
    own: Option<u64>,
    /// The first string of `/ID`.
    id: Vec<u8>,
}

/// All tokens of the bytes that are not white space, with names joined to their slash.
fn tokens_of(bytes: &[u8]) -> Vec<Token> {
    let mut tokens = Tokens::new(bytes);
    let mut all = Vec::new();
    while let Some(token) = tokens.next_joined(false) {
        all.push(token);
    }
    all
}

/// Reads the encryption dictionary, which is the outermost dictionary of the bytes.
fn encryption_from(bytes: &[u8]) -> Encryption {
    let tokens = tokens_of(bytes);
    let value = |name: &str| value_of(bytes, &tokens, name).map(|at| tokens[at]);
    let number = |name: &str| {
        let token = value(name).filter(|token| token.class == Class::Regular)?;
        std::str::from_utf8(token.text(bytes))
            .ok()?
            .parse::<i64>()
            .ok()
    };
    Encryption {
        filter: value("/Filter").and_then(|token| token.name(bytes)),
        version: number("/V"),
        revision: number("/R"),
        key_length: number("/Length"),
        permissions: number("/P"),
        opened: false,
        password: None,
    }
}

/// Finds the encryption dictionary. A trailer names it with `/Encrypt`, or the dictionary of a
/// cross-reference stream does, as a reference to an object or as a dictionary in place.
fn encryption(data: &[u8], document: &Document) -> Option<Located> {
    let mut places = document.trailers.clone();
    for object in &document.objects {
        if object.kind.as_deref() == Some("/XRef") {
            places.push((
                object.start,
                object
                    .stream
                    .as_ref()
                    .map_or(object.end, |stream| stream.start),
            ));
        }
    }
    for (start, end) in places {
        let bytes = &data[start..end];
        let tokens = tokens_of(bytes);
        let Some(at) = value_of(bytes, &tokens, "/Encrypt") else {
            continue;
        };
        let id = crate::pdfcrypt::first_id(bytes).unwrap_or_default();
        if tokens[at].is(Class::Delimiter, bytes, b"<<") {
            let dictionary = &bytes[tokens[at].start..];
            return Some(Located {
                stated: encryption_from(dictionary),
                dictionary: dictionary.to_vec(),
                own: None,
                id,
            });
        }
        // Of several objects with the number, the last is the one in use
        let named = tokens[at].number(bytes).and_then(|number| {
            document
                .objects
                .iter()
                .rev()
                .find(|object| object.number == number)
        });
        let dictionary = named.map_or(&[][..], |object| &data[object.start..object.end]);
        // The numbers of the object itself come before its dictionary
        let dictionary = &dictionary[find(dictionary, 0, dictionary.len(), b"<<").unwrap_or(0)..];
        return Some(Located {
            stated: match named {
                Some(_) => encryption_from(dictionary),
                None => Encryption::default(),
            },
            dictionary: dictionary.to_vec(),
            own: named.map(|object| object.number),
            id,
        });
    }
    None
}

/// Looks at the objects of a file.
pub fn examine(data: &[u8]) -> Findings {
    let document = read(data);
    let located = encryption(data, &document);
    // A file that is encrypted and opens with no password, or with one that was given, is
    // decrypted, and the decrypted copy is examined
    if let Some(located) = &located {
        let opened = crate::pdfcrypt::open(
            data,
            &document,
            &located.dictionary,
            &located.stated,
            located.own,
            &located.id,
        );
        if let Some(opened) = opened {
            let mut findings = examine_read(&opened.data, &read(&opened.data), None);
            findings.encryption = Some(Encryption {
                opened: true,
                password: Some(opened.password),
                ..located.stated.clone()
            });
            findings.plain = Some(opened.data);
            return findings;
        }
    }
    examine_read(data, &document, located.map(|located| located.stated))
}

/// Looks at the objects of a file that was read. `encryption` is what the file says about
/// its encryption, if it is encrypted and was not opened.
fn examine_read(data: &[u8], document: &Document, encryption: Option<Encryption>) -> Findings {
    let mut findings = Findings {
        encryption,
        ..Findings::default()
    };
    // The objects that are inside object streams, by their numbers
    let mut held_all: Vec<(u64, Vec<u8>)> = Vec::new();

    let mut referenced: BTreeSet<(u64, u64)> =
        document.trailer_references.iter().copied().collect();
    let mut defined = BTreeSet::new();
    for object in &document.objects {
        // Nothing refers to an object stream or to a table of objects that is a stream
        if !matches!(object.kind.as_deref(), Some("/ObjStm" | "/XRef")) {
            defined.insert((object.number, object.generation));
        }
        referenced.extend(object.references.iter().copied());
    }
    // An object stream that was not read may refer to any object
    let mut all_read = true;

    let mut uri_objects = BTreeSet::new();
    let mut texts: Vec<(i64, String)> = Vec::new();
    let mut decoded_total = 0;
    // The embedded files that file specifications name, by the number of their stream
    let mut names: Vec<(u64, String)> = Vec::new();
    let mut pictures = 0;
    for object in &document.objects {
        let dictionary_end = object
            .stream
            .as_ref()
            .map_or(object.end, |stream| stream.start);
        names.extend(named_files(&data[object.start..dictionary_end]));
        if object.uris > 0 {
            for address in addresses(&data[object.start..dictionary_end]) {
                findings.decoded_text.push_str(&address);
                findings.decoded_text.push('\n');
            }
            findings.uris += object.uris as i64;
            if uri_objects.insert(object.number as i64) {
                texts.push((
                    object.number as i64,
                    as_text(&data[object.start..object.end]),
                ));
            }
        }
        // A picture: the QR codes in it are read
        if let (Some(stream), true) = (&object.stream, pictures < MOST_PICTURES) {
            let dictionary = String::from_utf8_lossy(&data[object.start..dictionary_end]);
            let is_picture = dictionary
                .split("/Subtype")
                .skip(1)
                .any(|rest| rest.trim_start().starts_with("/Image"));
            if is_picture {
                pictures += 1;
                let said = picture_codes(
                    &dictionary,
                    &data[stream.start..stream.end],
                    &stream.filters,
                );
                findings.qr_codes.extend(
                    said.into_iter()
                        .map(|content| (object.number as i64, content)),
                );
            }
        }
        if object.kind.as_deref() != Some("/ObjStm") {
            continue;
        }
        findings.object_streams.push(object.number as i64);
        let Some(stream) = &object.stream else {
            findings
                .notes
                .push(format!("object stream {} has no stream", object.number));
            continue;
        };
        if decoded_total >= LARGEST_TOTAL {
            findings.notes.push(format!(
                "object stream {} was not decoded: the size limit is reached",
                object.number
            ));
            all_read = false;
            continue;
        }
        let decoded = match filters::decode_with(
            &data[stream.start..stream.end],
            &stream.filters,
            &stream.parms,
            LARGEST_STREAM,
        ) {
            Ok(decoded) => decoded,
            Err(error) => {
                findings.notes.push(format!(
                    "object stream {} was not decoded: {error}",
                    object.number
                ));
                all_read = false;
                continue;
            }
        };
        decoded_total += decoded.len();
        findings.decoded_text.push_str(&as_text(&decoded));
        findings.decoded_text.push('\n');

        let Some((count, first)) = object.held else {
            findings.notes.push(format!(
                "object stream {} does not say what it holds",
                object.number
            ));
            all_read = false;
            continue;
        };
        for (number, bytes) in held_objects(&decoded, count, first) {
            held_all.push((number as u64, bytes.to_vec()));
            names.extend(named_files(bytes));
            let content = tokens_of(bytes);
            referenced.extend(references(bytes, &content));
            let uris = uri_keys(bytes, &content);
            if uris > 0 {
                for address in addresses(bytes) {
                    findings.decoded_text.push_str(&address);
                    findings.decoded_text.push('\n');
                }
                findings.uris += uris as i64;
                if uri_objects.insert(number) {
                    texts.push((number, as_text(bytes)));
                }
            }
        }
    }

    // The embedded files: the streams that say they are one, and those that a file
    // specification names
    let mut taken = BTreeSet::new();
    for object in &document.objects {
        let name = names
            .iter()
            .find(|(number, _)| *number == object.number)
            .map(|(_, name)| name.clone());
        let Some(stream) = &object.stream else {
            continue;
        };
        if object.kind.as_deref() != Some("/EmbeddedFile") && name.is_none() {
            continue;
        }
        if findings.encryption.is_some() {
            findings.notes.push(format!(
                "the embedded file in object {} was not read: the file is encrypted",
                object.number
            ));
            continue;
        }
        if decoded_total >= LARGEST_TOTAL || findings.attachments.len() >= MOST_ATTACHMENTS {
            findings.notes.push(format!(
                "the embedded file in object {} was not read: the size limit is reached",
                object.number
            ));
            continue;
        }
        match filters::decode_with(
            &data[stream.start..stream.end],
            &stream.filters,
            &stream.parms,
            LARGEST_STREAM,
        ) {
            Ok(bytes) => {
                decoded_total += bytes.len();
                if taken.insert((object.number, bytes.len())) {
                    findings.attachments.push(Attachment {
                        name: name
                            .filter(|name| !name.is_empty())
                            .unwrap_or_else(|| format!("embedded file (object {})", object.number)),
                        bytes,
                    });
                }
            }
            Err(error) => findings.notes.push(format!(
                "the embedded file in object {} was not decoded: {error}",
                object.number
            )),
        }
    }

    // The objects that nothing refers to. The objects inside object streams refer to others
    // as well: where one of those streams was not read, nothing can be said
    if all_read {
        findings.unreferenced = defined.difference(&referenced).copied().collect();
    }

    // The dictionary of every object by its number. Of several with a number the last counts
    let mut dictionaries: BTreeMap<u64, &[u8]> = BTreeMap::new();
    // And every object as it is written, also those that a later one with the same number
    // takes the place of: which of them a reader uses is for the reader to say
    let mut written: Vec<(u64, &[u8])> = Vec::new();
    for (number, bytes) in &held_all {
        dictionaries.insert(*number, bytes);
        written.push((*number, bytes));
    }
    for object in &document.objects {
        let end = object
            .stream
            .as_ref()
            .map_or(object.end, |stream| stream.start);
        dictionaries.insert(object.number, &data[object.start..end]);
        written.push((object.number, &data[object.start..end]));
    }
    written.sort_by_key(|(number, _)| *number);
    // What could not be read of the streams that scripts and forms are in
    let unread: std::cell::RefCell<Vec<String>> = std::cell::RefCell::new(Vec::new());
    let stream_of = |number: u64| {
        let object = document
            .objects
            .iter()
            .rev()
            .find(|object| object.number == number && object.stream.is_some())?;
        let stream = object.stream.as_ref()?;
        match filters::decode_text(
            &data[stream.start..stream.end],
            &stream.filters,
            &stream.parms,
            LARGEST_STREAM,
        ) {
            Ok((decoded, cut)) => {
                if cut {
                    unread.borrow_mut().push(format!(
                        "the stream of object {number} unpacks to more than {LARGEST_STREAM} bytes: it was read with its long runs of one byte cut short"
                    ));
                }
                Some(decoded)
            }
            Err(error) => {
                unread.borrow_mut().push(format!(
                    "the stream of object {number} was not decoded: {error}"
                ));
                None
            }
        }
    };
    // The script in an object: its stream, or the text string that is its value
    let script_in = |number: u64| {
        if let Some(mut script) = stream_of(number) {
            script.truncate(LARGEST_SCRIPT);
            return Some(script_text(&script));
        }
        let value = value_bytes(dictionaries.get(&number)?);
        let first = tokens_of(value).into_iter().next()?;
        (first.class == Class::Text)
            .then(|| text_string_of(value, first.start, LARGEST_SCRIPT))
            .flatten()
    };

    // The JavaScript: what stands under /JS, in place or in a stream
    if findings.encryption.is_none() {
        'scripts: for (number, bytes) in &written {
            for script in scripts_of(bytes, &script_in) {
                if findings.scripts.len() >= MOST_SCRIPTS {
                    findings.notes.push(format!(
                        "the file has more than {MOST_SCRIPTS} scripts: the rest was not read"
                    ));
                    break 'scripts;
                }
                if !findings.scripts.iter().any(|(_, known)| *known == script) {
                    // The text of a script in a stream is already there
                    if !findings.decoded_text.contains(script.as_str()) {
                        findings.decoded_text.push_str(&script);
                        findings.decoded_text.push('\n');
                    }
                    findings.scripts.push((*number as i64, script));
                }
            }
        }
        // The scripts of a form (XFA), which are in the XML of the form
        let mut forms = BTreeSet::new();
        for bytes in dictionaries.values() {
            forms.extend(form_streams(bytes));
        }
        for number in forms {
            let Some(mut xml) = stream_of(number) else {
                continue;
            };
            xml.truncate(LARGEST_SCRIPT);
            let xml = script_text(&xml);
            findings.decoded_text.push_str(&xml);
            findings.decoded_text.push('\n');
            for script in form_scripts(&xml) {
                if findings.scripts.len() < MOST_SCRIPTS
                    && !findings.scripts.iter().any(|(_, known)| *known == script)
                {
                    findings.scripts.push((number as i64, script));
                }
            }
        }

        // Text that a script takes from an annotation or from the properties of the file and
        // runs: the code is kept there so that it is not found where scripts are looked for
        static TAKES: std::sync::OnceLock<[regex::Regex; 3]> = std::sync::OnceLock::new();
        let [annotation, property, runs] = TAKES.get_or_init(|| {
            [
                r"(?i)\bgetannots?\b|\bsyncannotscan\b",
                r"(?i)\binfo\s*\.\s*([a-z]\w*)",
                r"(?i)\beval\b|\bunescape\b|fromcharcode|new\s+function\b",
            ]
            .map(|pattern| regex::Regex::new(pattern).expect("a fixed pattern"))
        });
        let running: Vec<&str> = findings
            .scripts
            .iter()
            .map(|(_, script)| script.as_str())
            .filter(|script| runs.is_match(script))
            .collect();
        let mut taken: Vec<(String, String)> = Vec::new();
        if running.iter().any(|script| annotation.is_match(script)) {
            for (number, bytes) in &dictionaries {
                if find(bytes, 0, bytes.len(), b"/Annot").is_none() {
                    continue;
                }
                for key in [&b"/Subj"[..], b"/Contents"] {
                    if let Some(text) = text_under(bytes, key, &dictionaries, &stream_of) {
                        taken.push((format!("text of the annotation in object {number}"), text));
                    }
                }
            }
        }
        let mut properties = BTreeSet::new();
        for script in &running {
            for found in property.captures_iter(script) {
                properties.insert(found[1].to_string());
            }
        }
        let mut known: BTreeSet<String> = BTreeSet::new();
        for name in properties {
            // The name as the file writes it: /Title for title, or a name that the file
            // made for itself, which is written as the script writes it
            let lower = name.to_ascii_lowercase();
            let mut usual = b"/".to_vec();
            usual.extend(lower[..1].to_ascii_uppercase().bytes());
            usual.extend(lower[1..].bytes());
            let mut written = b"/".to_vec();
            written.extend(name.bytes());
            for key in [usual, written] {
                let text = dictionaries
                    .values()
                    .find_map(|bytes| text_under(bytes, &key, &dictionaries, &stream_of));
                if let Some(text) = text {
                    if known.insert(lower.clone()) {
                        taken.push((format!("property {} of the file", key_name(&key)), text));
                    }
                    break;
                }
            }
        }
        // A title or a note of a few words is no code
        taken.retain(|(_, text)| text.trim().len() >= 24);
        taken.truncate(MOST_SCRIPTS);
        findings.script_texts = taken;

        // What the file says about itself, in the dictionary that a trailer names with /Info
        let mut named: Vec<u64> = Vec::new();
        let places = document
            .trailers
            .iter()
            .filter_map(|(start, end)| data.get(*start..*end))
            .chain(dictionaries.values().copied());
        for bytes in places {
            let mut from = 0;
            while let Some(at) = find(bytes, from, bytes.len(), b"/Info") {
                from = at + 5;
                let value = &bytes[from..bytes.len().min(from + 40)];
                let tokens = tokens_of(value);
                if tokens.len() >= 3 && tokens[2].is(Class::Regular, value, b"R") {
                    named.extend(tokens[0].number(value));
                }
            }
        }
        if let Some(info) = named.last().and_then(|number| dictionaries.get(number)) {
            for (key, name) in [
                (&b"/Author"[..], "author"),
                (b"/Creator", "application"),
                (b"/Producer", "producer"),
                (b"/Title", "title"),
                (b"/Subject", "subject"),
                (b"/CreationDate", "created"),
                (b"/ModDate", "modified"),
            ] {
                if let Some(text) = text_under(info, key, &dictionaries, &stream_of) {
                    let text: String = text
                        .split_whitespace()
                        .collect::<Vec<_>>()
                        .join(" ")
                        .chars()
                        .filter(|character| !character.is_control())
                        .take(200)
                        .collect();
                    if !text.is_empty() {
                        findings.properties.insert(name.to_string(), text);
                    }
                }
            }
        }

        (findings.layout, findings.click_targets) = crate::lure::layout(&crate::links::Parts {
            dictionaries: &dictionaries,
            stream: &stream_of,
        });
        findings.qr_drawn = crate::links::drawn_codes(&crate::links::Parts {
            dictionaries: &dictionaries,
            stream: &stream_of,
        })
        .into_iter()
        .map(|(number, content)| (number as i64, content))
        .collect();
    } else if document
        .objects
        .iter()
        .any(|object| object.stream.is_some())
    {
        findings.notes.push(
            "the JavaScript and the links of the file were not read: the file is encrypted"
                .to_string(),
        );
    }

    texts.sort_by_key(|(number, _)| *number);
    for (number, text) in texts.into_iter().take(MOST_DUMPS) {
        findings.uri_object_text.insert(
            number.to_string(),
            text.chars().take(LONGEST_DUMP).collect(),
        );
    }
    findings.uri_objects = uri_objects.into_iter().collect();
    let mut unread = unread.into_inner();
    unread.dedup();
    unread.truncate(20);
    findings.notes.extend(unread);
    findings
}

#[cfg(test)]
pub mod samples {
    //! PDFs for tests, put together from their objects.

    /// A PDF with the given numbered objects, a cross-reference table and a trailer.
    pub fn pdf(objects: &[(u64, &[u8])], trailer: &str) -> Vec<u8> {
        let mut data = b"%PDF-1.4\n".to_vec();
        for (number, body) in objects {
            data.extend(format!("{number} 0 obj\n").bytes());
            data.extend(*body);
            data.extend(b"\nendobj\n");
        }
        let table = data.len();
        data.extend(format!("xref\n0 1\n0000000000 65535 f \ntrailer\n<< /Root 1 0 R {trailer}>>\nstartxref\n{table}\n%%EOF\n").bytes());
        data
    }

    /// An object with a stream.
    pub fn stream(dictionary: &str, content: &[u8]) -> Vec<u8> {
        let mut object =
            format!("<< {dictionary} /Length {} >>\nstream\n", content.len()).into_bytes();
        object.extend(content);
        object.extend(b"\nendstream");
        object
    }

    /// The content of an object stream that holds the given numbered objects, and its `/First`.
    pub fn object_stream(objects: &[(u64, &str)]) -> (Vec<u8>, usize) {
        let (mut index, mut body) = (String::new(), String::new());
        for (number, text) in objects {
            index.push_str(&format!("{number} {} ", body.len()));
            body.push_str(text);
            body.push('\n');
        }
        let first = index.len();
        (format!("{index}{body}").into_bytes(), first)
    }

    /// The bytes as hex digits, for a stream with the ASCIIHex filter.
    pub fn hex(bytes: &[u8]) -> Vec<u8> {
        let mut digits: Vec<u8> = bytes
            .iter()
            .flat_map(|byte| format!("{byte:02x}").into_bytes())
            .collect();
        digits.push(b'>');
        digits
    }
}

#[cfg(test)]
mod tests {
    use super::samples::*;
    use super::*;

    const CATALOG: &[u8] = b"<< /Type /Catalog /Pages 2 0 R >>";
    const PAGES: &[u8] = b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>";
    const PAGE: &[u8] = b"<< /Type /Page /Parent 2 0 R >>";

    #[test]
    fn objects_are_read_with_their_type_and_references() {
        let data = pdf(&[(1, CATALOG), (2, PAGES), (3, PAGE)], "");
        let document = read(&data);
        let expected = [
            (1, "/Catalog", (2, 0)),
            (2, "/Pages", (3, 0)),
            (3, "/Page", (2, 0)),
        ];
        assert_eq!(document.objects.len(), expected.len());
        for (object, (number, kind, reference)) in document.objects.iter().zip(expected) {
            assert_eq!((object.number, object.generation), (number, 0));
            assert_eq!(object.kind.as_deref(), Some(kind));
            assert_eq!(object.references, [reference]);
        }
        assert_eq!(document.trailer_references, [(1, 0)]);
        assert_eq!(document.trailers.len(), 1);
        assert_eq!(
            &data[document.objects[0].start..document.objects[0].end],
            &b"1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj"[..]
        );
    }

    #[test]
    fn objects_that_nothing_refers_to_are_found() {
        let data = pdf(
            &[
                (1, CATALOG),
                (2, PAGES),
                (3, PAGE),
                (4, b"<< /Note (alone) >>"),
                (9, b"null"),
            ],
            "",
        );
        assert_eq!(examine(&data).unreferenced, [(4, 0), (9, 0)]);
        // A reference from the trailer counts
        let data = pdf(
            &[
                (1, CATALOG),
                (2, PAGES),
                (3, PAGE),
                (4, b"<< /Title (x) >>"),
            ],
            "/Info 4 0 R ",
        );
        assert_eq!(examine(&data).unreferenced, []);
    }

    /// The scripts of a file with an action in object 4 that is written as given, and
    /// further objects.
    fn scripts_with(action: &[u8], more: &[(u64, &[u8])]) -> Vec<String> {
        let mut objects: Vec<(u64, &[u8])> = vec![
            (1, b"<< /Type /Catalog /Pages 2 0 R /OpenAction 4 0 R >>"),
            (2, PAGES),
            (3, PAGE),
            (4, action),
        ];
        objects.extend(more);
        examine(&pdf(&objects, ""))
            .scripts
            .into_iter()
            .map(|(_, script)| script)
            .collect()
    }

    fn packed(data: &[u8]) -> Vec<u8> {
        miniz_oxide::deflate::compress_to_vec_zlib(data, 6)
    }

    #[test]
    fn a_script_is_found_however_its_key_and_value_are_written() {
        let found = |action: &[u8]| scripts_with(action, &[]);
        assert_eq!(found(b"<< /S /JavaScript /JS (a\\(1\\);) >>"), ["a(1);"]);
        // The key with codes, a comment and a zero byte before the value
        assert_eq!(found(b"<< /S /J#61vaScript /#4A#53 (a;) >>"), ["a;"]);
        assert_eq!(found(b"<< /S /JavaScript /JS %c (no)\n (a;) >>"), ["a;"]);
        assert_eq!(found(b"<<\0/S\0/JavaScript\0/JS\0(a;)\0>>"), ["a;"]);
        // A `%` in a text string starts no comment, and a key in one is no key
        assert_eq!(found(b"<< /T (50% /JS \\(no\\)) /JS (a;) >>"), ["a;"]);
        // The script is the value of another object
        assert_eq!(
            scripts_with(b"<< /S /JavaScript /JS 5 0 R >>", &[(5, b"(a;)")]),
            ["a;"]
        );
        // Two objects with one number: both are read
        assert_eq!(
            scripts_with(b"<< /JS (a;) >>", &[(4, b"<< /JS (b;) >>")]),
            ["a;", "b;"]
        );
    }

    #[test]
    fn a_stream_is_read_as_a_reader_reads_it() {
        let script = b"app.alert(1); // endstream endobj";
        let found = |object: Vec<u8>, more: &[(u64, &[u8])]| {
            let mut all: Vec<(u64, &[u8])> = vec![(5, &object)];
            all.extend(more);
            scripts_with(b"<< /S /JavaScript /JS 5 0 R >>", &all)
        };
        // The length is right and the data holds the words that end a stream and an object
        assert_eq!(
            found(stream("", script), &[]),
            [String::from_utf8_lossy(script).to_string()]
        );
        // Where the length is wrong, the first of these words ends the data
        let script = b"app.alert(1); // more";
        let expected = [String::from_utf8_lossy(script).to_string()];
        let data = packed(script);
        let with = |dictionary: &str, data: &[u8]| {
            let mut object = format!("<< {dictionary} >>\nstream\n").into_bytes();
            object.extend(data);
            object.extend(b"\nendstream");
            object
        };
        let length = data.len();

        // The length is wrong, is missing, or is in another object
        for told in ["/Length 0", "/Length 99999", "", "/Length 6 0 R"] {
            let object = with(&format!("{told} /Filter /FlateDecode"), &data);
            let written = length.to_string();
            let more: &[(u64, &[u8])] = &[(6, written.as_bytes())];
            assert_eq!(found(object, more), expected, "{told}");
        }
        // Spaces after the word stream, and no word that ends the stream
        let mut object = b"<< /Filter /FlateDecode >>stream  \r\n".to_vec();
        object.extend(&data);
        assert_eq!(found(object, &[]), expected);
        // The filter is in another object, is in a list with a comment, or has a short name
        for (told, more) in [
            ("/Filter 7 0 R", &[(7u64, &b"/FlateDecode"[..])][..]),
            ("/Filter [7 0 R]", &[(7, &b"/Fl"[..])][..]),
            ("/Filter [ %c\n /FlateDecode ]", &[][..]),
            (
                "/Filter [/Crypt /Fl] /DecodeParms [<< /Name /Identity >> null]",
                &[][..],
            ),
        ] {
            let object = with(&format!("/Length {length} {told}"), &data);
            assert_eq!(found(object, more), expected, "{told}");
        }
        // The rows are written as differences to the row above
        let mut rows = Vec::new();
        let mut above = [0u8; 8];
        for row in script.chunks(8) {
            rows.push(2);
            let mut line = [0u8; 8];
            line[..row.len()].copy_from_slice(row);
            rows.extend(
                line.iter()
                    .zip(above)
                    .map(|(byte, up)| byte.wrapping_sub(up)),
            );
            above = line;
        }
        let object = with(
            "/Filter /FlateDecode /DecodeParms << /Predictor 12 /Columns 8 >>",
            &packed(&rows),
        );
        let read = found(object, &[]);
        assert_eq!(read[0].trim_end_matches('\0'), expected[0]);
    }

    #[test]
    fn an_object_is_read_without_its_end_and_with_a_comment_in_its_start() {
        let data = b"%PDF-1.4\n1 0 obj << /Type /Catalog >>\n4 0 %c\n obj << /JS (a;) >>\n5 0 obj << /JS (b;) >>";
        let document = read(data);
        let numbers: Vec<u64> = document
            .objects
            .iter()
            .map(|object| object.number)
            .collect();
        assert_eq!(numbers, [1, 4, 5]);
        let scripts: Vec<String> = examine(data)
            .scripts
            .into_iter()
            .map(|found| found.1)
            .collect();
        assert_eq!(scripts, ["a;", "b;"]);
    }

    #[test]
    fn a_script_after_much_white_space_is_read() {
        let mut script = vec![b' '; 20 << 20];
        script.extend(b"app.alert(1);");
        let data = packed(&script);
        let mut object = format!(
            "<< /Length {} /Filter /FlateDecode >>\nstream\n",
            data.len()
        )
        .into_bytes();
        object.extend(&data);
        object.extend(b"\nendstream");
        let found = examine(&pdf(
            &[
                (1, b"<< /Type /Catalog /Pages 2 0 R /OpenAction 4 0 R >>"),
                (4, b"<< /S /JavaScript /JS 5 0 R >>"),
                (5, &object),
            ],
            "",
        ));
        assert_eq!(found.scripts.len(), 1);
        assert_eq!(found.scripts[0].1.trim(), "app.alert(1);");
        assert!(found
            .notes
            .iter()
            .any(|note| note.contains("long runs of one byte cut short")));
    }

    #[test]
    fn a_file_without_a_table_is_read_from_its_objects() {
        let data = b"%PDF-1.4\n1 0 obj << /Type /Catalog /Pages 2 0 R >> endobj\n7 3 obj\n[ 1 0 R ]\nendobj\n";
        let document = read(data);
        assert_eq!(document.objects.len(), 2);
        assert_eq!(
            (document.objects[1].number, document.objects[1].generation),
            (7, 3)
        );
        assert_eq!(examine(data).unreferenced, [(7, 3)]);
        // Numbers that are not followed by obj start no object. An object without its end is
        // taken as far as the file goes, as a reader takes it that looks for the objects
        let document = read(b"%PDF-1.4\n1 0 2 0 R 5 0 obj << /Type /Catalog >>");
        assert_eq!(document.objects.len(), 1);
        assert_eq!(document.objects[0].number, 5);
        assert_eq!(document.objects[0].kind.as_deref(), Some("/Catalog"));
        assert_eq!(read(b"").objects.len(), 0);
    }

    #[test]
    fn the_type_is_that_of_the_outermost_dictionary() {
        let data = pdf(
            &[
                (1, b"<< /Parms << /Type /Inner >> /Ty#70e /Obj#53tm >>"),
                (2, b"[ /Type /NotOne ]"),
            ],
            "",
        );
        let document = read(&data);
        assert_eq!(document.objects[0].kind.as_deref(), Some("/ObjStm"));
        assert_eq!(document.objects[1].kind, None);
    }

    #[test]
    fn a_stream_and_its_filters_are_found() {
        let data = pdf(
            &[
                (
                    1,
                    &stream("/Filter /FlateDecode", b"\x00\x01 % binary ( data"),
                ),
                (
                    2,
                    &stream(
                        "/Filter [ /ASCII85Decode /Fl#61teDecode ] /DecodeParms [null null]",
                        b"x",
                    ),
                ),
                (3, &stream("", b"plain")),
                (4, b"<< /Length 3 >>\nstream\r\nabc\r\nendstream"),
            ],
            "",
        );
        let document = read(&data);
        let streams: Vec<(&[u8], Vec<&str>)> = document
            .objects
            .iter()
            .map(|object| {
                let stream = object.stream.as_ref().unwrap();
                (
                    &data[stream.start..stream.end],
                    stream.filters.iter().map(String::as_str).collect(),
                )
            })
            .collect();
        assert_eq!(
            streams,
            [
                (&b"\x00\x01 % binary ( data"[..], vec!["/FlateDecode"]),
                (&b"x"[..], vec!["/ASCII85Decode", "/FlateDecode"]),
                (&b"plain"[..], vec![]),
                (&b"abc"[..], vec![]),
            ]
        );
        assert_eq!(read(&pdf(&[(1, CATALOG)], "")).objects[0].stream, None);
    }

    #[test]
    fn objects_with_a_uri_are_found() {
        let data = pdf(
            &[
                (1, CATALOG),
                (4, b"<< /Type /Action /S /URI /URI (http://example.test/a) >>"),
                (5, b"<< /A << /S /URI /URI (http://example.test/b) >> /Next << /URI (http://example.test/c) >> >>"),
                // The value of /S alone, a key without a value and a name inside text are not URIs
                (6, b"<< /S /URI >>"),
                (7, b"<< /Other 1 /URI >>"),
                (8, b"<< /Note (see /URI \\) /URI here) >>"),
            ],
            "",
        );
        let findings = examine(&data);
        assert_eq!(findings.uri_objects, [4, 5]);
        assert_eq!(findings.uris, 3);
        let texts: Vec<&String> = findings.uri_object_text.keys().collect();
        assert_eq!(texts, ["4", "5"]);
        assert!(findings.uri_object_text["4"].starts_with("4 0 obj\n<< /Type /Action"));
        assert!(findings.uri_object_text["4"].ends_with("endobj"));
    }

    #[test]
    fn what_the_objects_in_object_streams_refer_to_is_referred_to() {
        let (content, first) = object_stream(&[(10, "<< /Type /Pages /Kids [6 0 R] >>")]);
        let dictionary = format!("/Type /ObjStm /N 1 /First {first} /Filter /ASCIIHexDecode");
        let table = stream("/Type /XRef /Root 1 0 R", b"");
        let objects: [(u64, &[u8]); 5] = [
            (1, CATALOG),
            (5, &stream(&dictionary, &hex(&content))),
            (6, b"<< /Type /Page >>"),
            (7, b"<< /Left /Alone >>"),
            (8, &table),
        ];
        // Nothing refers to the object stream or to the table either, and they are not counted
        assert_eq!(examine(&pdf(&objects, "")).unreferenced, [(7, 0)]);

        // Where an object stream is not read, nothing is said
        let damaged = format!("/Type /ObjStm /N 1 /First {first} /Filter /FlateDecode");
        let mut objects = objects;
        let unread = stream(&damaged, b"not packed");
        objects[1] = (5, &unread);
        let found = examine(&pdf(&objects, ""));
        assert_eq!(found.unreferenced, []);
        assert_eq!(found.notes.len(), 1);
    }

    #[test]
    fn object_streams_are_decoded_and_searched() {
        let (content, first) = object_stream(&[
            (
                10,
                "<< /Type /Action /S /URI /URI (http://example.test/inside) >>",
            ),
            (11, "<< /S /JavaScript /JS (app.alert\\(1\\)) >>"),
            (12, "<< /A << /URI (http://example.test/second) >> >>"),
        ]);
        let dictionary = format!("/Type /ObjStm /N 3 /First {first} /Filter /ASCIIHexDecode");
        let data = pdf(
            &[
                (1, CATALOG),
                (5, &stream(&dictionary, &hex(&content))),
                (6, b"<< /URI (http://example.test/outside) >>"),
            ],
            "",
        );
        let findings = examine(&data);
        assert_eq!(findings.object_streams, [5]);
        assert_eq!(findings.uri_objects, [6, 10, 12]);
        assert_eq!(findings.uris, 3);
        assert!(findings
            .decoded_text
            .contains("/S /JavaScript /JS (app.alert"));
        assert_eq!(
            findings.uri_object_text["10"],
            "<< /Type /Action /S /URI /URI (http://example.test/inside) >>\n"
        );
        assert_eq!(findings.notes, Vec::<String>::new());
    }

    #[test]
    fn what_cannot_be_decoded_is_noted() {
        let data = pdf(
            &[
                (
                    5,
                    &stream(
                        "/Type /ObjStm /N 1 /First 4 /Filter /FlateDecode",
                        b"not zlib",
                    ),
                ),
                (
                    6,
                    &stream("/Type /ObjStm /N 1 /First 4 /Filter /DCTDecode", b"picture"),
                ),
                (7, b"<< /Type /ObjStm >>"),
                (8, &stream("/Type /ObjStm", b"1 0 null")),
            ],
            "",
        );
        let findings = examine(&data);
        assert_eq!(findings.object_streams, [5, 6, 7, 8]);
        assert_eq!(findings.notes.len(), 4, "{:?}", findings.notes);
        assert!(
            findings.notes[0].contains("object stream 5")
                && findings.notes[0].contains("/FlateDecode")
        );
        assert!(findings.notes[1].contains("/DCTDecode"));
        assert!(findings.notes[2].contains("has no stream"));
        assert!(findings.notes[3].contains("does not say what it holds"));
    }

    #[test]
    fn a_wrong_index_of_an_object_stream_does_no_harm() {
        for dictionary in ["/N 99 /First 4", "/N 1 /First 9999", "/N 2 /First 8"] {
            let data = pdf(
                &[(
                    5,
                    &stream(
                        &format!("/Type /ObjStm {dictionary}"),
                        b"1 0 2 999 << /URI (x) >>",
                    ),
                )],
                "",
            );
            let findings = examine(&data);
            assert_eq!(findings.object_streams, [5], "{dictionary}");
        }
    }

    #[test]
    fn embedded_files_are_taken_out_with_their_names() {
        let packed = miniz_oxide::deflate::compress_to_vec_zlib(b"MZ\x90\x00 a program", 6);
        let first = stream("/Type /EmbeddedFile /Filter /FlateDecode", &packed);
        // A stream that does not say what it is, and that a file specification names
        let second = stream("/Subtype /text#2Fplain", b"WScript.Echo 1");
        let third = stream("/Type /EmbeddedFile", b"no name");
        let (held, first_at) = object_stream(&[(
            9,
            "<< /Type /Filespec /F (b.js) /EF << /F 6 0 R >> /Desc (\\(a\\) note) >>",
        )]);
        let holder = stream(&format!("/Type /ObjStm /N 1 /First {first_at}"), &held);
        let data = pdf(
            &[
                (1, b"<< /Type /Catalog /Names << /EmbeddedFiles << /Names [(a) 4 0 R (b) 9 0 R] >> >> >>"),
                (
                    4,
                    b"<< /Type /Filespec /F (old name.exe) /UF <FEFF0052006500630068006E0075006E0067002E007000640066002E006500780065> /EF << /F 5 0 R /UF 5 0 R >> >>",
                ),
                (5, &first),
                (6, &second),
                (7, &third),
                (8, &holder),
            ],
            "",
        );
        let found = examine(&data);
        assert_eq!(
            found.attachments,
            [
                Attachment {
                    name: "Rechnung.pdf.exe".to_string(),
                    bytes: b"MZ\x90\x00 a program".to_vec()
                },
                Attachment {
                    name: "b.js".to_string(),
                    bytes: b"WScript.Echo 1".to_vec()
                },
                Attachment {
                    name: "embedded file (object 7)".to_string(),
                    bytes: b"no name".to_vec()
                },
            ]
        );
        assert_eq!(found.notes, Vec::<String>::new());

        // In an encrypted file the embedded files are not readable
        let locked = pdf(
            &[(5, &first), (10, b"<< /Filter /Standard /V 2 /R 3 >>")],
            "/Encrypt 10 0 R ",
        );
        let found = examine(&locked);
        assert!(found.attachments.is_empty());
        assert_eq!(
            found.notes,
            [
                "the embedded file in object 5 was not read: the file is encrypted",
                "the JavaScript and the links of the file were not read: the file is encrypted"
            ]
        );
    }

    #[test]
    fn text_strings_are_read_as_they_are_written() {
        let read = |text: &[u8]| text_string(text, 0);
        assert_eq!(read(b"(plain)").as_deref(), Some("plain"));
        assert_eq!(
            read(b"(a \\(b\\) (c) \\101\\\\\\n)").as_deref(),
            Some("a (b) (c) A\\\n")
        );
        assert_eq!(read(b"(two\\\nlines)").as_deref(), Some("twolines"));
        assert_eq!(read(b"<41 42 4>").as_deref(), Some("AB@"));
        assert_eq!(read(b"(\xfe\xff\x00\xe4\x00b)").as_deref(), Some("\u{e4}b"));
        assert_eq!(read(b"<< /F 1 >>"), None);
        assert_eq!(read(b"(never closed"), Some("never closed".to_string()));
        assert_eq!(
            string_of(b"/Filter /FlateDecode /F (x.txt)", b"/F").as_deref(),
            Some("x.txt")
        );
        assert_eq!(string_of(b"/F 5 0 R", b"/F"), None);
    }

    #[test]
    fn the_javascript_of_a_file_is_taken_out_of_strings_and_streams() {
        let stream = stream("", b"var address = 'http://example.test/in-a-stream';");
        let file = pdf(
            &[
                (1, CATALOG),
                (4, b"<< /S /JavaScript /JS 5 0 R >>"),
                (5, &stream),
                (6, b"<< /S /JavaScript /JS (app.alert\\(1\\);) >>"),
                (7, b"<< /S /JavaScript /JS <FEFF00610070007000200031> >>"),
                (8, b"<< /S /JavaScript /JS (app.alert\\(1\\);) /JSON 3 >>"),
            ],
            "",
        );
        let found = examine(&file);
        assert_eq!(
            found.scripts,
            [
                (
                    4,
                    "var address = 'http://example.test/in-a-stream';".to_string()
                ),
                (6, "app.alert(1);".to_string()),
                (7, "app 1".to_string()),
            ]
        );
        assert!(found.decoded_text.contains("app 1"));
    }

    #[test]
    fn an_address_in_hex_digits_is_read() {
        let file = pdf(
            &[
                (1, CATALOG),
                (
                    4,
                    b"<< /S /URI /URI <687474703a2f2f6578616d706c652e746573742f686578> >>",
                ),
            ],
            "",
        );
        let found = examine(&file);
        assert!(found.decoded_text.contains("http://example.test/hex"));
        assert_eq!(found.uris, 1);
    }

    #[test]
    fn the_encryption_dictionary_is_read() {
        assert_eq!(examine(&pdf(&[(1, CATALOG)], "")).encryption, None);

        let handler = b"<< /Filter /Standard /V 2 /R 3 /Length 128 /P -3904 /O <1122> /U <3344> >>";
        let expected = Encryption {
            filter: Some("/Standard".to_string()),
            version: Some(2),
            revision: Some(3),
            key_length: Some(128),
            permissions: Some(-3904),
            ..Encryption::default()
        };
        let referred = pdf(&[(1, CATALOG), (5, handler)], "/Encrypt 5 0 R ");
        assert_eq!(examine(&referred).encryption.as_ref(), Some(&expected));

        let in_place = pdf(
            &[(1, CATALOG)],
            "/Encrypt << /Filter /Standard /V 2 /R 3 /Length 128 /P -3904 >> ",
        );
        assert_eq!(examine(&in_place).encryption.as_ref(), Some(&expected));

        // A file without a table names it in the dictionary of its cross-reference stream
        let mut data =
            b"%PDF-1.5\n5 0 obj\n<< /Filter /Standard /V 5 /R 6 /Length 256 >>\nendobj\n".to_vec();
        data.extend(b"9 0 obj\n<< /Type /XRef /Encrypt 5 0 R /Size 10 /Length 3 >>\nstream\nabc\nendstream\nendobj\n");
        let found = examine(&data).encryption.unwrap();
        assert_eq!(
            (
                found.version,
                found.revision,
                found.key_length,
                found.permissions
            ),
            (Some(5), Some(6), Some(256), None)
        );

        // The object that is named may be missing
        let missing = pdf(&[(1, CATALOG)], "/Encrypt 7 0 R ");
        assert_eq!(examine(&missing).encryption, Some(Encryption::default()));
    }

    #[test]
    fn a_comment_takes_its_line_and_names_join_their_slash() {
        let data = b"1 0 obj\n<< /A 1 % 2 0 R in a comment\n/B 3 0 R /C/D >>\nendobj\n";
        let document = read(data);
        assert_eq!(document.objects[0].references, [(3, 0)]);
        assert_eq!(plain_name(b"/A#42C"), "/ABC");
        assert_eq!(plain_name(b"/A#4"), "/A#4");
        assert_eq!(plain_name(b"/A#zz"), "/A#zz");
    }

    #[test]
    fn the_scripts_of_a_form_are_taken_out_of_its_xml() {
        let config = stream(
            "",
            b"<config xmlns=\"http://www.xfa.org/schema/xci/1.0/\"/>",
        );
        let template = stream(
            "",
            b"<template><subform><event activity=\"initialize\"><script contentType=\"application/x-javascript\">var u = &quot;http://example.test/form&quot;; if (1 &lt; 2) app.launchURL(u);</script></event><xfa:script><![CDATA[eval(a < b);]]></xfa:script><script> </script></subform></template>",
        );
        let file = pdf(
            &[
                (1, b"<< /Type /Catalog /AcroForm 4 0 R >>"),
                (
                    4,
                    b"<< /Fields [] /XFA [(config) 5 0 R (template) 6 0 R] >>",
                ),
                (5, &config),
                (6, &template),
            ],
            "",
        );
        let found = examine(&file);
        assert_eq!(
            found.scripts,
            [
                (
                    6,
                    "var u = \"http://example.test/form\"; if (1 < 2) app.launchURL(u);"
                        .to_string()
                ),
                (6, "eval(a < b);".to_string()),
            ]
        );
        assert!(found.decoded_text.contains("xfa.org/schema/xci"));
        // The form as one stream
        let file = pdf(
            &[
                (1, b"<< /AcroForm << /XFA 6 0 R /Other 5 0 R >> >>"),
                (5, &config),
                (6, &template),
            ],
            "",
        );
        assert_eq!(examine(&file).scripts.len(), 2);
        assert_eq!(
            form_streams(b"<< /XFA [(a) 5 0 R (b) 6 0 R] /Next 7 0 R >>"),
            [5, 6]
        );
        assert_eq!(form_streams(b"<< /XFA 6 0 R /Next 7 0 R >>"), [6]);
        assert!(form_streams(b"<< /XFAX 6 0 R >> /XFA").is_empty());
    }

    #[test]
    fn text_that_a_script_takes_from_elsewhere_is_found() {
        let code = stream(
            "",
            b"app.launchURL('http://example.test/from-an-annotation');",
        );
        let file = pdf(
            &[
                (1, CATALOG),
                (3, b"<< /Type /Page /Annots [4 0 R 7 0 R] >>"),
                (4, b"<< /Type /Annot /Subtype /Text /Subj 6 0 R /Contents (short) >>"),
                (5, b"<< /S /JavaScript /JS (var a = this.getAnnots\\(0\\); eval\\(unescape\\(a[0].subject\\)\\); eval\\(this.info.Title + info.author\\);) >>"),
                (6, &code),
                (7, b"<< /Type /Annot /Subtype /Text /Subject (not what is meant here, however long) >>"),
                (8, b"<< /Title (app.alert\\('kept in the title of the file'\\);) /Author (A. Writer) >>"),
            ],
            "/Info 8 0 R ",
        );
        assert_eq!(
            examine(&file).script_texts,
            [
                (
                    "text of the annotation in object 4".to_string(),
                    "app.launchURL('http://example.test/from-an-annotation');".to_string()
                ),
                (
                    "property Title of the file".to_string(),
                    "app.alert('kept in the title of the file');".to_string()
                ),
            ]
        );
        // A script that reads the title to show it takes nothing that it runs
        let file = pdf(
            &[
                (1, CATALOG),
                (5, b"<< /S /JavaScript /JS (app.alert\\(this.info.Title\\); var n = this.getAnnots\\(0\\).length;) >>"),
                (8, b"<< /Title (The yearly report of the example company for readers) >>"),
            ],
            "",
        );
        assert!(examine(&file).script_texts.is_empty());
    }

    #[test]
    fn what_a_file_says_about_itself_is_read() {
        let file = pdf(
            &[
                (1, CATALOG),
                (7, b"<< /Title (Not the one that is named) >>"),
                (8, b"<< /Title (The yearly report) /Author <FEFF0041002E> /Producer (Some Writer 1.2) /CreationDate (D:20240102030405Z) /Trapped /False >>"),
            ],
            "/Info 8 0 R ",
        );
        let said: Vec<(String, String)> = examine(&file).properties.into_iter().collect();
        let expected = [
            ("author", "A."),
            ("created", "D:20240102030405Z"),
            ("producer", "Some Writer 1.2"),
            ("title", "The yearly report"),
        ];
        assert_eq!(said.len(), expected.len());
        for ((name, value), wanted) in said.iter().zip(expected) {
            assert_eq!((name.as_str(), value.as_str()), wanted);
        }
        assert!(examine(&pdf(&[(1, CATALOG)], "")).properties.is_empty());
    }
    #[test]
    fn qr_codes_in_the_pictures_of_a_pdf_are_read() {
        use crate::qr::samples::{points, ADDRESS, JPEG};
        let (width, height, grey) = points();
        let size = format!("/Type /XObject /Subtype /Image /Width {width} /Height {height}");
        // One bit a point, eight points a byte
        let row = (width as usize).div_ceil(8);
        let mut bits = vec![0u8; row * height as usize];
        for (at, point) in grey.iter().enumerate() {
            let (x, y) = (at % width as usize, at / width as usize);
            if *point >= 128 {
                bits[y * row + x / 8] |= 0x80 >> (x % 8);
            }
        }
        // Three bytes a point, each row written as the differences to the point on the left
        let mut rows = Vec::new();
        for line in grey.chunks(width as usize) {
            rows.push(1);
            let mut before = 0u8;
            for point in line {
                rows.extend([point.wrapping_sub(before); 3]);
                before = *point;
            }
        }
        let packed = miniz_oxide::deflate::compress_to_vec_zlib(&rows, 6);
        let data = pdf(
            &[
                (1, b"<< /Type /Catalog >>"),
                (2, &stream(&format!("{size} /ColorSpace /DeviceGray /BitsPerComponent 8"), &grey)),
                (3, &stream(&format!("{size} /ImageMask true"), &bits)),
                (4, &stream(&format!("{size} /ColorSpace /DeviceRGB /BitsPerComponent 8 /Filter /FlateDecode /DecodeParms << /Predictor 15 /Colors 3 /Columns {width} >>"), &packed)),
                (5, &stream(&format!("{size} /ColorSpace /DeviceRGB /BitsPerComponent 8 /Filter [/ASCIIHexDecode /DCTDecode]"), &hex(JPEG))),
                (6, &stream(&format!("{size} /ColorSpace [/Indexed /DeviceRGB 1 <000000ffffff>] /BitsPerComponent 1"), &bits)),
                // No picture, a picture without a code, and pictures that are not as they say
                (7, &stream("/Type /XObject /Subtype /Form", &grey)),
                (8, &stream("/Type /XObject /Subtype /Image /Width 40 /Height 40 /ColorSpace /DeviceGray /BitsPerComponent 8", &[200; 1600])),
                (9, &stream(&format!("{size} /ColorSpace /DeviceGray /BitsPerComponent 8"), &grey[..500])),
                (10, &stream("/Subtype /Image /Width 4000000000 /Height 4000000000 /ColorSpace /DeviceGray /BitsPerComponent 8", &grey)),
                (11, &stream(&format!("{size} /ColorSpace /DeviceGray /BitsPerComponent 8 /Filter /JBIG2Decode"), &grey)),
                (12, &stream(&format!("{size} /ColorSpace /DeviceRGB /BitsPerComponent 8 /Filter /FlateDecode /DecodeParms << /Predictor 15 >>"), &packed[..packed.len() / 2])),
            ],
            "",
        );
        let found = examine(&data).qr_codes;
        let wanted: Vec<(i64, String)> = (2..=6)
            .map(|number| (number, ADDRESS.to_string()))
            .collect();
        assert_eq!(found, wanted);
    }
}
