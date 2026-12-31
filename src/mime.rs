//! Looks at email messages (`.eml`) and MHTML documents (`.mht`).
//!
//! Both are text in the MIME format: header lines, then a body that may be made of parts,
//! each with header lines of its own. The parts are decoded. Text is searched for URLs,
//! attachments are examined as the files they are, and an HTML attachment is searched for
//! what phishing pages do. Word opens an MHTML file that is named `.doc`, and reads macros
//! from a part that is packed in the ActiveMime format.

use crate::document::{kind_of, DocumentFeatures};
use crate::{filters, ole};
use regex::Regex;

/// How deep parts inside parts are followed.
const DEEPEST_PART: usize = 50;
/// The most parts of one message that are read.
const MOST_PARTS: usize = 10_000;
/// The largest decoded part that is unpacked further.
const LARGEST_UNPACKED: usize = 32 << 20;

/// The header lines of a message or part, and its body.
struct Part<'a> {
    /// The names in small letters, and the values with folded lines joined.
    headers: Vec<(String, String)>,
    body: &'a [u8],
    /// Whether a line of blanks stands among the header lines.
    blanks_inside: bool,
}

impl Part<'_> {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|header| header.0 == name)
            .map(|header| header.1.as_str())
    }

    /// Every value of a header that is there more than once, in the order of the lines.
    fn all(&self, name: &str) -> Vec<&str> {
        self.headers
            .iter()
            .filter(|header| header.0 == name)
            .map(|header| header.1.as_str())
            .collect()
    }
}

/// Where the line ends that starts at `at`: after its line end, which is CR LF, LF, or a CR
/// alone as old programs write it.
fn line_end(data: &[u8], at: usize) -> usize {
    match data[at..]
        .iter()
        .position(|&byte| byte == b'\n' || byte == b'\r')
    {
        Some(found) => {
            let end = at + found;
            match data[end] == b'\r' && data.get(end + 1) == Some(&b'\n') {
                true => end + 2,
                false => end + 1,
            }
        }
        None => data.len(),
    }
}

/// A line without its line end.
fn without_end(line: &[u8]) -> &[u8] {
    let line = line.strip_suffix(b"\n").unwrap_or(line);
    line.strip_suffix(b"\r").unwrap_or(line)
}

/// Splits a message or part into its header lines and its body.
fn part(data: &[u8]) -> Part<'_> {
    // The header ends at the first empty line
    let mut body_at = data.len();
    let mut blanks_inside = false;
    let mut lines: Vec<&[u8]> = Vec::new();
    let mut at = 0;
    while at < data.len() {
        let next = line_end(data, at);
        let line = without_end(&data[at..next]);
        if line.iter().all(|byte| byte.is_ascii_whitespace()) {
            // A line of blanks is no empty line: for some mail programs it ends the header,
            // for others it goes on from the line before it. Where a header line of a part
            // follows it, the header is read on. What is read too much is text that is
            // searched in any case
            let goes_on = !line.is_empty()
                && data[next..]
                    .get(..8)
                    .is_some_and(|start| start.eq_ignore_ascii_case(b"content-"));
            if !goes_on {
                body_at = next;
                break;
            }
            blanks_inside = true;
        } else {
            lines.push(line);
        }
        at = next;
    }
    let mut headers: Vec<(String, String)> = Vec::new();
    for line in lines {
        let line = String::from_utf8_lossy(line);
        if line.starts_with([' ', '\t']) {
            // A line that goes on from the one before
            if let Some(last) = headers.last_mut() {
                last.1.push(' ');
                last.1.push_str(line.trim());
                last.1 = last.1.trim().to_string();
            }
        } else if let Some((name, value)) = line.split_once(':') {
            headers.push((name.trim().to_ascii_lowercase(), value.trim().to_string()));
        }
    }
    Part {
        headers,
        body: &data[body_at..],
        blanks_inside,
    }
}

/// Whether the bytes start as an email message or an MHTML document does.
pub fn is_message(data: &[u8]) -> bool {
    let start = message_start(&data[..data.len().min(16_384)]);
    let first_line = without_end(&start[..line_end(start, 0)]);
    let is_header = first_line
        .iter()
        .position(|&byte| byte == b':')
        .is_some_and(|colon| {
            colon > 0
                && first_line[..colon]
                    .iter()
                    .all(|byte| byte.is_ascii_alphanumeric() || *byte == b'-')
        });
    if !is_header {
        return false;
    }
    let found = part(start);
    let has = |name: &str| found.header(name).is_some();
    let is_divided = found.header("content-type").is_some_and(|kind| {
        kind.to_ascii_lowercase().starts_with("multipart/") && kind.contains("boundary")
    });
    has("mime-version")
        || is_divided
        || (has("content-type") && has("content-transfer-encoding"))
        || (has("from") && (has("to") || has("subject") || has("received") || has("date")))
}

/// The message without what may be before its header lines: empty lines, and the line that a
/// mailbox file puts before every message.
fn message_start(data: &[u8]) -> &[u8] {
    let start = &data[data
        .iter()
        .position(|byte| !byte.is_ascii_whitespace())
        .unwrap_or(0)..];
    match start.starts_with(b"From ") {
        true => &start[line_end(start, 0)..],
        false => start,
    }
}

/// The parameters of a header value, as `boundary` in `multipart/mixed; boundary="x"`: each
/// name in small letters, and its value without quote marks. Comments in brackets are left
/// out, and a `;` inside quote marks divides nothing.
fn parameters(value: &str) -> Vec<(String, String)> {
    let mut pieces: Vec<String> = vec![String::new()];
    let (mut quoted, mut comment) = (false, 0usize);
    let mut characters = value.chars();
    while let Some(character) = characters.next() {
        let piece = pieces.last_mut().expect("there is always a piece");
        match character {
            '\\' if quoted => piece.extend(characters.next()),
            '"' if comment == 0 => quoted = !quoted,
            '(' if !quoted => comment += 1,
            ')' if !quoted && comment > 0 => comment -= 1,
            ';' if !quoted && comment == 0 => pieces.push(String::new()),
            _ if comment == 0 => piece.push(character),
            _ => {}
        }
    }
    pieces
        .iter()
        .skip(1)
        .filter_map(|piece| piece.split_once('='))
        .map(|(name, text)| (name.trim().to_ascii_lowercase(), text.trim().to_string()))
        .collect()
}

/// Every value that a header value gives for a parameter: as it is, in the form for other
/// character sets (`name*=utf-8''text`), and put together from pieces (`name*0`, `name*1`).
/// A header that gives a parameter twice gives two values.
fn parameter_all(value: &str, name: &str) -> Vec<String> {
    let given = parameters(value);
    let mut found: Vec<String> = Vec::new();
    for (key, text) in &given {
        if key == name {
            found.push(words(text));
        } else if *key == format!("{name}*") {
            let text = text.rsplit("''").next().unwrap_or(text);
            found.push(String::from_utf8_lossy(&percent(text)).to_string());
        }
    }
    // The pieces, in the order of their numbers
    let mut pieces: Vec<(u32, String)> = Vec::new();
    for (key, text) in &given {
        let Some(number) = key
            .strip_prefix(name)
            .and_then(|rest| rest.strip_prefix('*'))
        else {
            continue;
        };
        let coded = number.ends_with('*');
        let Ok(number) = number.trim_end_matches('*').parse::<u32>() else {
            continue;
        };
        let text = match coded {
            true => {
                let text = match number {
                    0 => text.rsplit("''").next().unwrap_or(text),
                    _ => text,
                };
                String::from_utf8_lossy(&percent(text)).to_string()
            }
            false => text.clone(),
        };
        pieces.push((number, text));
    }
    if !pieces.is_empty() {
        pieces.sort_by_key(|piece| piece.0);
        found.push(pieces.into_iter().map(|piece| piece.1).collect());
    }
    found.retain(|text| !text.is_empty());
    found.dedup();
    found
}

/// The first value that a header value gives for a parameter.
fn parameter(value: &str, name: &str) -> Option<String> {
    parameter_all(value, name).into_iter().next()
}

/// The name of a kind or of an encoding as a header gives it: in small letters, without
/// parameters, comments and quote marks.
fn plain_value(value: &str) -> String {
    let mut plain = String::new();
    let mut comment = 0usize;
    for character in value.chars() {
        match character {
            '(' => comment += 1,
            ')' if comment > 0 => comment -= 1,
            ';' if comment == 0 => break,
            '"' => {}
            _ if comment == 0 => plain.push(character),
            _ => {}
        }
    }
    plain.trim().to_ascii_lowercase()
}

/// Text with `%xx` codes turned into the bytes they stand for.
fn percent(text: &str) -> Vec<u8> {
    let bytes = text.as_bytes();
    let mut decoded = Vec::new();
    let mut at = 0;
    while at < bytes.len() {
        let code = bytes
            .get(at + 1..at + 3)
            .filter(|_| bytes[at] == b'%')
            .and_then(|digits| std::str::from_utf8(digits).ok())
            .and_then(|digits| u8::from_str_radix(digits, 16).ok());
        match code {
            Some(byte) => {
                decoded.push(byte);
                at += 3;
            }
            None => {
                decoded.push(bytes[at]);
                at += 1;
            }
        }
    }
    decoded
}

/// Header text with its encoded words (`=?utf-8?B?...?=`) written out.
fn words(text: &str) -> String {
    let mut written = String::new();
    let mut rest = text;
    while let Some(start) = rest.find("=?") {
        let fields: Vec<&str> = rest[start + 2..].splitn(3, '?').collect();
        let end = fields.get(2).and_then(|last| last.find("?="));
        let (Some(end), 3) = (end, fields.len()) else {
            break;
        };
        let bytes = match fields[1].to_ascii_lowercase().as_str() {
            "b" => base64(&fields[2].as_bytes()[..end]),
            _ => quoted_printable(fields[2][..end].replace('_', " ").as_bytes()),
        };
        written.push_str(&rest[..start]);
        written.push_str(&String::from_utf8_lossy(&bytes));
        let word_length = 2 + fields[0].len() + 1 + fields[1].len() + 1 + end + 2;
        rest = &rest[start + word_length..];
        // Blanks between two encoded words are not part of the text
        if rest.trim_start().starts_with("=?") {
            rest = rest.trim_start();
        }
    }
    written.push_str(rest);
    written
}

/// Decodes base64. Characters that are not part of it are passed over. A `=` ends a group
/// and not the data: some programs encode a file in pieces and pad each piece, and mail
/// programs read on after the padding.
pub fn base64(text: &[u8]) -> Vec<u8> {
    let mut decoded = Vec::with_capacity(text.len() / 4 * 3);
    let mut bits = 0u32;
    let mut count = 0;
    for &character in text {
        let value = match character {
            b'A'..=b'Z' => character - b'A',
            b'a'..=b'z' => character - b'a' + 26,
            b'0'..=b'9' => character - b'0' + 52,
            b'+' | b'-' => 62,
            b'/' | b'_' => 63,
            b'=' => {
                match count {
                    2 => decoded.push((bits >> 4) as u8),
                    3 => decoded.extend([(bits >> 10) as u8, (bits >> 2) as u8]),
                    _ => {}
                }
                bits = 0;
                count = 0;
                continue;
            }
            _ => continue,
        };
        bits = bits << 6 | value as u32;
        count += 1;
        if count == 4 {
            decoded.extend([(bits >> 16) as u8, (bits >> 8) as u8, bits as u8]);
            bits = 0;
            count = 0;
        }
    }
    match count {
        2 => decoded.push((bits >> 4) as u8),
        3 => decoded.extend([(bits >> 10) as u8, (bits >> 2) as u8]),
        _ => {}
    }
    decoded
}

/// Decodes quoted-printable text: `=xx` is a byte, and `=` at the end of a line joins lines.
fn quoted_printable(text: &[u8]) -> Vec<u8> {
    let mut decoded = Vec::with_capacity(text.len());
    let mut at = 0;
    while at < text.len() {
        if text[at] != b'=' {
            decoded.push(text[at]);
            at += 1;
            continue;
        }
        let code = text
            .get(at + 1..at + 3)
            .and_then(|digits| std::str::from_utf8(digits).ok())
            .and_then(|digits| u8::from_str_radix(digits, 16).ok());
        if let Some(byte) = code {
            decoded.push(byte);
            at += 3;
        } else if let Some(line_ends) = soft_end(text, at + 1) {
            at = line_ends;
        } else {
            decoded.push(b'=');
            at += 1;
        }
    }
    decoded
}

/// Where the line ends that goes on after a `=`: blanks may stand between the two. `None` if
/// something else follows.
fn soft_end(text: &[u8], at: usize) -> Option<usize> {
    let blanks = text[at..]
        .iter()
        .take_while(|&&byte| byte == b' ' || byte == b'\t')
        .count();
    match text.get(at + blanks) {
        Some(b'\n' | b'\r') => Some(line_end(text, at + blanks)),
        None => Some(text.len()),
        _ => None,
    }
}

/// The files that are written into a text in the uuencode way: a line `begin 644 name`, lines
/// of data, and a line `end`. Outlook and Thunderbird show such a file as an attachment.
fn uuencoded(text: &[u8]) -> Vec<(String, Vec<u8>)> {
    let mut found = Vec::new();
    let mut current: Option<(String, Vec<u8>)> = None;
    let mut at = 0;
    while at < text.len() && found.len() < 20 {
        let next = line_end(text, at);
        let line = without_end(&text[at..next]);
        at = next;
        match &mut current {
            None => {
                let Some(rest) = line.strip_prefix(b"begin ") else {
                    continue;
                };
                let rest = String::from_utf8_lossy(rest);
                let Some((mode, name)) = rest.trim().split_once(' ') else {
                    continue;
                };
                if (3..=4).contains(&mode.len())
                    && mode.bytes().all(|byte| (b'0'..=b'7').contains(&byte))
                {
                    current = Some((name.trim().to_string(), Vec::new()));
                }
            }
            Some((_, bytes)) => {
                let value = |byte: u8| byte.wrapping_sub(32) & 63;
                let count = line.first().map_or(0, |&first| value(first)) as usize;
                if line == b"end" || count == 0 {
                    found.extend(current.take().filter(|(_, bytes)| !bytes.is_empty()));
                    continue;
                }
                let mut decoded = Vec::with_capacity(count);
                for group in line[1..].chunks(4) {
                    let mut four = [0u8; 4];
                    for (place, &byte) in four.iter_mut().zip(group) {
                        *place = value(byte);
                    }
                    decoded.extend([
                        four[0] << 2 | four[1] >> 4,
                        four[1] << 4 | four[2] >> 2,
                        four[2] << 6 | four[3],
                    ]);
                }
                decoded.truncate(count);
                bytes.extend(decoded);
                if bytes.len() > LARGEST_UNPACKED {
                    current = None;
                }
            }
        }
    }
    found.extend(current.take().filter(|(_, bytes)| !bytes.is_empty()));
    found
}

/// Text in a character set that is not searched as it is, turned into UTF-8: UTF-16, which
/// has two bytes for each character, and UTF-7, which writes characters as `+...-` groups and
/// which Outlook reads. `None` for every other character set.
fn from_charset(bytes: &[u8], charset: &str) -> Option<Vec<u8>> {
    let wide = |bytes: &[u8], little: bool| {
        let units: Vec<u16> = bytes
            .chunks_exact(2)
            .map(|pair| match little {
                true => u16::from_le_bytes([pair[0], pair[1]]),
                false => u16::from_be_bytes([pair[0], pair[1]]),
            })
            .collect();
        String::from_utf16_lossy(&units).into_bytes()
    };
    match charset.trim().to_ascii_lowercase().as_str() {
        "utf-16le" | "utf16le" | "unicode" | "ucs-2le" => Some(wide(bytes, true)),
        "utf-16be" | "utf16be" | "unicodefffe" | "ucs-2be" => Some(wide(bytes, false)),
        "utf-16" | "utf16" | "ucs-2" => Some(match bytes {
            [0xfe, 0xff, rest @ ..] => wide(rest, false),
            [0xff, 0xfe, rest @ ..] => wide(rest, true),
            // Without a mark at the start: the byte that is zero tells the order
            _ => wide(bytes, bytes.get(1) == Some(&0)),
        }),
        "utf-7" | "utf7" | "unicode-1-1-utf-7" => {
            let mut text = Vec::with_capacity(bytes.len());
            let mut at = 0;
            while at < bytes.len() {
                if bytes[at] != b'+' {
                    text.push(bytes[at]);
                    at += 1;
                    continue;
                }
                let length = bytes[at + 1..]
                    .iter()
                    .take_while(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'+' | b'/'))
                    .count();
                let group = &bytes[at + 1..at + 1 + length];
                match group.is_empty() {
                    true => text.push(b'+'),
                    false => text.extend(wide(&base64(group), false)),
                }
                at += 1 + length;
                if bytes.get(at) == Some(&b'-') {
                    at += 1;
                }
            }
            Some(text)
        }
        _ => None,
    }
}

/// The parts of a body that is made of parts, which are divided by lines with a boundary.
/// A boundary counts at the start of a line, with `--` before it and nothing but blanks
/// after it. The line with `--` after the boundary ends the parts, and what follows it is no
/// part, but a line with the boundary after that starts one again: some mail programs read
/// on. A header may give more than one boundary, and each one divides.
fn divided<'a>(body: &'a [u8], boundaries: &[String]) -> Vec<&'a [u8]> {
    let marks = |exact: bool| {
        // Where a line with a boundary starts, where the next line starts, and whether it
        // is the line that ends the parts
        let mut marks: Vec<(usize, usize, bool)> = Vec::new();
        let mut at = 0;
        while at < body.len() && marks.len() <= MOST_PARTS {
            let next = line_end(body, at);
            let line = without_end(&body[at..next]);
            if let Some(rest) = line.strip_prefix(b"--") {
                for boundary in boundaries {
                    let Some(after) = rest.strip_prefix(boundary.as_bytes()) else {
                        continue;
                    };
                    let ends = after.starts_with(b"--");
                    let after = after.strip_prefix(b"--").unwrap_or(after);
                    if !exact || after.iter().all(|byte| byte.is_ascii_whitespace()) {
                        marks.push((at, next, ends));
                        break;
                    }
                }
            }
            at = next;
        }
        marks
    };
    // Mail programs that are less strict take a line that only starts with the boundary
    let mut found = marks(true);
    if found.is_empty() {
        found = marks(false);
    }
    let mut parts = Vec::new();
    for (index, &(_, from, ends)) in found.iter().enumerate() {
        if ends {
            continue;
        }
        let to = found.get(index + 1).map_or(body.len(), |next| next.0);
        if from <= to {
            parts.push(&body[from..to]);
        }
    }
    parts
}

/// The boundary that a body shows by itself: what its first line that starts with `--` has
/// after that, if a later line has it again. For a part made of parts that names no
/// boundary, or a wrong one.
fn guessed_boundary(body: &[u8]) -> Option<String> {
    let mut at = 0;
    while at < body.len().min(64 << 10) {
        let next = line_end(body, at);
        let line = without_end(&body[at..next]);
        if let Some(rest) = line.strip_prefix(b"--") {
            let rest = String::from_utf8_lossy(rest).trim().to_string();
            // A line that ends the parts is no start of one, and a line that is not seen
            // again divides nothing
            let is_boundary = (1..=200).contains(&rest.len())
                && rest.chars().any(|character| character != '-')
                && !rest.contains(' ')
                && !rest.ends_with("--");
            let mark = format!("--{rest}");
            let mut later = next;
            while is_boundary && later < body.len() {
                if body[later..].starts_with(mark.as_bytes()) {
                    return Some(rest);
                }
                later = line_end(body, later);
            }
        }
        at = next;
    }
    None
}

/// The body of a part as its encoding says. `encoding` is the plain name of the encoding.
fn decoded(body: &[u8], encoding: &str) -> Vec<u8> {
    match encoding {
        "base64" => base64(body),
        "quoted-printable" => quoted_printable(body),
        "x-uuencode" | "uuencode" | "x-uue" | "uue" => uuencoded(body)
            .into_iter()
            .next()
            .map_or_else(|| body.to_vec(), |(_, bytes)| bytes),
        _ => body.to_vec(),
    }
}

/// The kind of a part: the value of its `Content-Type` line. Of several such lines the one
/// for a part made of parts is taken, since that is the reading in which there is more to
/// find. The second value says whether the lines name different kinds.
fn kind_of_part<'a>(found: &'a Part) -> (&'a str, bool) {
    let kinds = found.all("content-type");
    let differ = kinds
        .iter()
        .any(|kind| plain_value(kind) != plain_value(kinds[0]));
    let kind = kinds
        .iter()
        .find(|kind| plain_value(kind).starts_with("multipart/"))
        .or(kinds.first())
        .copied()
        .unwrap_or("text/plain");
    (kind, differ)
}

/// The most text of a message in which the password of its attachments is looked for.
const MOST_TEXT: usize = 1 << 20;
/// The most words of a message that are tried as passwords.
const MOST_WORDS: usize = 300;

/// Adds the text of a part, and of the parts inside it, to `text`: what the reader of the
/// message is shown, without what is attached.
fn shown_text(data: &[u8], part_depth: usize, text: &mut String) {
    let found = part(data);
    let (kind, _) = kind_of_part(&found);
    let kind_name = plain_value(kind);
    if part_depth == 0 {
        text.push_str(&words(found.header("subject").unwrap_or("")));
        text.push('\n');
    }
    if text.len() >= MOST_TEXT || part_depth > DEEPEST_PART {
        return;
    }
    if kind_name.starts_with("multipart/") {
        let boundaries = parameter_all(kind, "boundary");
        for inner in divided(found.body, &boundaries)
            .into_iter()
            .take(MOST_PARTS)
        {
            shown_text(inner, part_depth + 1, text);
        }
        return;
    }
    let is_attached = found
        .header("content-disposition")
        .is_some_and(|value| value.to_ascii_lowercase().starts_with("attachment"));
    if !kind_name.starts_with("text/") || is_attached {
        return;
    }
    let encoding = plain_value(found.header("content-transfer-encoding").unwrap_or(""));
    let body = &found.body[..found.body.len().min(MOST_TEXT)];
    let bytes = decoded(body, &encoding);
    let bytes = parameter(kind, "charset")
        .and_then(|charset| from_charset(&bytes, &charset))
        .unwrap_or(bytes);
    let shown = String::from_utf8_lossy(&bytes);
    if kind_name != "text/html" {
        text.push_str(&shown);
        text.push('\n');
        return;
    }
    text.push_str(&without_tags(&shown));
    text.push('\n');
}

/// A page without its tags, with the characters that are written by name put back.
pub(crate) fn without_tags(page: &str) -> String {
    let mut in_tag = false;
    let mut plain = String::with_capacity(page.len());
    for character in page.chars() {
        match character {
            '<' => {
                in_tag = true;
                plain.push(' ');
            }
            '>' if in_tag => in_tag = false,
            _ if !in_tag => plain.push(character),
            _ => {}
        }
    }
    for (name, character) in [
        ("&nbsp;", " "),
        ("&lt;", "<"),
        ("&gt;", ">"),
        ("&quot;", "\""),
        ("&#39;", "'"),
        ("&amp;", "&"),
    ] {
        plain = plain.replace(name, character);
    }
    plain
}

/// The words of a text that may be a password: those that follow the word "password" in one
/// of several languages, and all of them. Each word is there as it is written and without
/// the marks around it, since a password may end with a mark of its own.
pub(crate) fn password_words(text: &str) -> (Vec<String>, Vec<String>) {
    static CALLED: std::sync::OnceLock<Regex> = std::sync::OnceLock::new();
    let called = CALLED.get_or_init(|| {
        Regex::new(
            r"(?i)pass(?:word|code|wort|phrase|e)?\b|\bpwd?\b|kennwort|contrase[n\u{f1}]a|\bclave\b|\bsenha\b|wachtwoord|\u{43f}\u{430}\u{440}\u{43e}\u{43b}|has[l\u{142}]o\b|\u{15f}ifre|\u{5bc6}\u{7801}|\u{5bc6}\u{78bc}|\u{30d1}\u{30b9}\u{30ef}\u{30fc}\u{30c9}|\bpin\b|\bcode\b",
        )
        .expect("a fixed pattern")
    });
    let forms = |word: &str, found: &mut Vec<String>| {
        let around: &[char] = &[
            '"', '\'', '(', ')', '[', ']', '{', '}', '<', '>', '*', '`', '\u{201c}', '\u{201d}',
            '\u{2018}', '\u{2019}', '\u{ab}', '\u{bb}',
        ];
        let bare = word.trim_matches(around);
        // The mark that ends the sentence may stand after the closing quote mark
        let ended = bare
            .trim_end_matches(['.', ',', ';', ':'])
            .trim_matches(around);
        let started = ended.trim_start_matches([':', '=', '-']);
        for form in [bare, ended, started, started.trim_end_matches(['!', '?'])] {
            let length = form.chars().count();
            if (3..=64).contains(&length) && !found.iter().any(|known| known == form) {
                found.push(form.to_string());
            }
        }
    };
    let mut near = Vec::new();
    for found in called.find_iter(text).take(20) {
        let after: String = text[found.end()..].chars().take(120).collect();
        for word in after.split_whitespace().take(6) {
            forms(word, &mut near);
        }
    }
    let mut all = Vec::new();
    for word in text.split_whitespace() {
        if all.len() >= MOST_WORDS {
            break;
        }
        forms(word, &mut all);
    }
    (near, all)
}

/// Reads one part, and the parts inside it.
fn read(
    features: &mut DocumentFeatures,
    data: &[u8],
    part_depth: usize,
    depth: usize,
    count: &mut usize,
) {
    let found = part(data);
    let (kind, kinds_differ) = kind_of_part(&found);
    let kind_name = plain_value(kind);
    if kinds_differ {
        ambiguity(features, "two Content-Type lines that name different kinds");
    }
    if found.blanks_inside {
        ambiguity(
            features,
            "a line of blanks among the header lines of a part",
        );
    }

    if kind_name.starts_with("multipart/") {
        if part_depth >= DEEPEST_PART {
            features.found(
                "message_not_read_in_full",
                "A message has more parts, or parts deeper inside each other, than are read: what is beyond was not examined",
                3,
                &format!("parts are more than {DEEPEST_PART} deep inside each other"),
            );
            return;
        }
        let mut boundaries = parameter_all(kind, "boundary");
        if boundaries.len() > 1 {
            ambiguity(features, "two boundaries for one part made of parts");
        }
        // The parts as they are, or packed as a whole, which is not allowed and is read by
        // some mail programs
        let encoding = plain_value(found.header("content-transfer-encoding").unwrap_or(""));
        let unpacked = (divided(found.body, &boundaries).is_empty()
            && matches!(encoding.as_str(), "base64" | "quoted-printable"))
        .then(|| decoded(found.body, &encoding));
        let body = unpacked.as_deref().unwrap_or(found.body);
        let mut pieces = divided(body, &boundaries);
        if unpacked.is_some() && !pieces.is_empty() {
            ambiguity(features, "a part made of parts is encoded as a whole");
        }
        if pieces.is_empty() {
            // The boundary is not named, or the one in the body is another one
            if let Some(guessed) = guessed_boundary(body) {
                boundaries = vec![guessed];
                pieces = divided(body, &boundaries);
            }
            match (
                pieces.is_empty(),
                parameter_all(kind, "boundary").is_empty(),
            ) {
                (false, true) => ambiguity(features, "a part made of parts names no boundary"),
                (false, false) => ambiguity(
                    features,
                    "a part made of parts names another boundary than its body has",
                ),
                _ => {}
            }
        }
        if pieces.is_empty() {
            features
                .analysis_notes
                .push("a part made of parts does not say how they are divided".to_string());
            features.search(body);
            return;
        }
        for inner in pieces {
            *count += 1;
            if *count > MOST_PARTS {
                return;
            }
            read(features, inner, part_depth + 1, depth, count);
        }
        return;
    }

    // Of several lines that name an encoding the one that packs the body is taken, and the
    // body as it is is searched as well
    let encodings: Vec<String> = found
        .all("content-transfer-encoding")
        .iter()
        .map(|value| plain_value(value))
        .collect();
    let packs = |encoding: &String| {
        matches!(
            encoding.as_str(),
            "base64" | "quoted-printable" | "x-uuencode" | "uuencode" | "x-uue" | "uue"
        )
    };
    let encoding = encodings
        .iter()
        .find(|encoding| packs(encoding))
        .or(encodings.first())
        .cloned()
        .unwrap_or_default();
    let encodings_differ = encodings.iter().any(|other| *other != encodings[0]);
    let mut bytes = decoded(found.body, &encoding);
    if encodings_differ {
        ambiguity(
            features,
            "two Content-Transfer-Encoding lines that name different encodings",
        );
        features.search(found.body);
        if let Some(inner) = ole::inside(found.body, depth) {
            features.absorb(inner, "a part, read without its encoding");
        }
    }
    let name = found
        .header("content-disposition")
        .and_then(|value| parameter(value, "filename"))
        .or_else(|| parameter(kind, "name"))
        .or_else(|| {
            // An MHTML document names its parts by where they were
            found
                .header("content-location")
                .map(|place| words(place.rsplit(['/', '\\']).next().unwrap_or(place)))
        })
        .unwrap_or_default();
    let is_attached = found
        .header("content-disposition")
        .is_some_and(|value| value.to_ascii_lowercase().starts_with("attachment"));
    let ending = name.rsplit('.').next().unwrap_or("").to_ascii_lowercase();
    let shown = match name.is_empty() {
        true => format!("part {count} ({kind_name})"),
        false => name.clone(),
    };
    features.parts.push(format!("{shown}: {kind_name}"));

    // A message inside the message
    if kind_name == "message/rfc822" && part_depth < DEEPEST_PART {
        read(features, &bytes, part_depth + 1, depth, count);
        return;
    }
    // Macros that are packed in the ActiveMime format: a header, then a packed OLE file
    if bytes.starts_with(b"ActiveMime") {
        activemime(features, &shown, &bytes, depth);
        return;
    }

    let file_kind = kind_of(&bytes);
    let is_html = matches!(ending.as_str(), "htm" | "html" | "shtml" | "xhtml" | "svg")
        || kind_name == "text/html";
    let is_text = (kind_name.starts_with("text/") || kind_name.ends_with("/xml")) && !is_attached;
    // Text in UTF-16 or UTF-7 is turned into text that can be searched
    if kind_name.starts_with("text/") || is_html {
        let converted =
            parameter(kind, "charset").and_then(|charset| from_charset(&bytes, &charset));
        if let Some(converted) = converted {
            bytes = converted;
        }
    }
    if is_text {
        // The text of the message
        features.search(&bytes);
        features.text.push_str(&String::from_utf8_lossy(&bytes));
        features.text.push('\n');
        // What a page that is attached is searched for, the page of the message itself is
        // searched for as well: it can ask for a password or tell the reader to run a command
        if kind_name == "text/html" && features.description == "Email message" {
            crate::html::checks(features, "the text of the message", &bytes, depth);
            crate::conceal::checks(
                features,
                "the text of the message",
                &String::from_utf8_lossy(&bytes),
            );
        } else if kind_name == "text/plain" {
            let text = String::from_utf8_lossy(&bytes);
            crate::qr::note_text(features, "the text of the message", &text, false);
            // A file that is written into the text in the uuencode way
            for (name, file) in uuencoded(&bytes) {
                let ending = name.rsplit('.').next().unwrap_or("").to_ascii_lowercase();
                let is_html = matches!(ending.as_str(), "htm" | "html" | "shtml" | "xhtml" | "svg");
                features
                    .parts
                    .push(format!("{name}: uuencoded in the text"));
                attached(features, &name, &name, is_html, &file, depth);
            }
        }
        return;
    }
    if file_kind == "picture" && !is_attached {
        // The pictures of the text are not listed, but a QR code in one is read
        crate::qr::note_picture(features, &shown, &bytes);
        return;
    }

    attached(features, &shown, &name, is_html, &bytes, depth);
}

/// Unpacks macros that are packed in the ActiveMime format, which is a header and then a
/// packed OLE file, and reads them. An MHTML document and a Word 2003 XML file keep their
/// macros so.
pub fn activemime(features: &mut DocumentFeatures, shown: &str, bytes: &[u8], depth: usize) {
    features.found(
        "activemime_object",
        "Macros are kept in an ActiveMime part, which Word reads and many scanners do not",
        4,
        shown,
    );
    let unpacked = bytes
        .get(50..)
        .and_then(|packed| filters::inflate(packed, LARGEST_UNPACKED, true));
    match unpacked
        .as_deref()
        .and_then(|file| ole::inside(file, depth))
    {
        Some(inner) => features.absorb(inner, shown),
        None => features.analysis_notes.push(format!(
            "{shown}: the ActiveMime part could not be unpacked"
        )),
    }
}

/// Notes that a message can be read in two ways.
fn ambiguity(features: &mut DocumentFeatures, what: &str) {
    features.found(
        "mime_ambiguity",
        "A message says two different things about one of its parts. Mail programs read such a message in different ways, and a scanner that reads it in one way does not see what the reader of the message gets",
        3,
        what,
    );
}

/// Examines a file that is attached to a message. `shown` is the name it is listed with,
/// `name` the name the message gives it, which may be empty.
fn attached(
    features: &mut DocumentFeatures,
    shown: &str,
    name: &str,
    is_html: bool,
    bytes: &[u8],
    depth: usize,
) {
    let ending = name.rsplit('.').next().unwrap_or("").to_ascii_lowercase();
    features.embed(shown, bytes);
    features.search(bytes);
    if name.contains('.') && ole::RUNNING_ENDINGS.contains(&ending.as_str()) {
        features.found(
            "risky_attachment",
            "An attachment is of a kind that runs when it is opened",
            5,
            shown,
        );
    }
    // A page that starts as one is examined as a document inside, below
    if is_html && !crate::html::is_page(bytes) {
        features.text.push_str(&String::from_utf8_lossy(bytes));
        features.text.push('\n');
        crate::html::checks(features, shown, bytes, depth);
    }
    if let Some(inner) = ole::inside_file(bytes, depth) {
        features.absorb(inner, shown);
    }
}

/// The domain of the address in the value of a header such as `From`.
fn address_domain(value: &str) -> Option<String> {
    let address = value.rsplit('<').next().unwrap_or(value);
    let domain = address.rsplit_once('@')?.1;
    let domain: String = domain
        .chars()
        .take_while(|character| character.is_ascii_alphanumeric() || ".-".contains(*character))
        .collect();
    Some(domain.trim_matches('.').to_ascii_lowercase()).filter(|domain| !domain.is_empty())
}

/// A header line with what stands in quotation marks taken out.
fn outside_quotes(value: &str) -> String {
    let mut kept = String::new();
    let (mut quoted, mut escaped) = (false, false);
    for character in value.chars() {
        match character {
            _ if escaped => escaped = false,
            '\\' if quoted => escaped = true,
            '"' => quoted = !quoted,
            _ if !quoted => kept.push(character),
            _ => {}
        }
    }
    kept
}

/// The ways in which the `From` lines of a message can be read as more than one sender
/// (Shen et al., 2021). Each is a sentence for the report.
fn sender_ambiguities(lines: &[&str]) -> Vec<String> {
    let mut found = Vec::new();
    let address = |value: &str| {
        let value = value.rsplit('<').next().unwrap_or(value);
        let end = value.find('>').unwrap_or(value.len());
        value[..end]
            .trim()
            .trim_end_matches('.')
            .to_ascii_lowercase()
    };
    // More than one line: one program takes the first and another the last
    let mut senders: Vec<String> = lines.iter().map(|line| address(&words(line))).collect();
    senders.dedup();
    if senders.len() > 1 {
        found.push(format!(
            "{} From lines that name different senders: {}",
            lines.len(),
            senders.join(" and ")
        ));
    }
    for line in lines {
        let read = words(line);
        let plain = outside_quotes(&read);
        // More than one address in a line
        let in_brackets: Vec<&str> = plain
            .split('<')
            .skip(1)
            .map(|part| part.split('>').next().unwrap_or("").trim())
            .collect();
        let bare = plain
            .split(|character: char| character.is_whitespace() || character == ',')
            .filter(|word| word.contains('@') && !word.starts_with('@'))
            .count();
        if in_brackets.len() > 1 && in_brackets.iter().any(|address| address.is_empty()) {
            found.push("an empty address before the address of the sender".to_string());
        } else if in_brackets.len() > 1 || (in_brackets.is_empty() && bare > 1) {
            found.push(format!(
                "{} addresses in one From line",
                in_brackets.len().max(bare)
            ));
        }
        // <@a.example,@b.example:user@c.example>: an old way to write a route, of which a
        // program may take the first domain
        if in_brackets
            .iter()
            .any(|address| address.starts_with('@') && address.contains(':'))
        {
            found.push("a route before the address of the sender".to_string());
        }
        if line.contains('\0') {
            found.push("a NUL character, at which some programs stop reading".to_string());
        }
        if read
            .chars()
            .any(|character| matches!(character, '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}'))
        {
            found.push("a character that turns the direction of the text".to_string());
        }
        // Characters that are not shown, between letters: a name that reads as a known one
        // and is not found as it
        let characters: Vec<char> = read.chars().collect();
        let unseen = |character: char| {
            matches!(
                character,
                '\u{ad}' | '\u{180e}' | '\u{200b}' | '\u{200c}' | '\u{2060}' | '\u{feff}'
            )
        };
        let inside = (1..characters.len().saturating_sub(1)).any(|at| {
            unseen(characters[at])
                && characters[..at]
                    .iter()
                    .rev()
                    .find(|character| !unseen(**character))
                    .is_some_and(|before| before.is_alphanumeric())
                && characters[at + 1..]
                    .iter()
                    .find(|character| !unseen(**character))
                    .is_some_and(|after| after.is_alphanumeric())
        });
        if inside {
            found.push("characters that are not shown inside the name of the sender".to_string());
        }
        // The address is there only after an encoded word is decoded
        let word = Regex::new(r"=\?[^?\s]+\?[bBqQ]\?[^?\s]*\?=").expect("a fixed pattern");
        let unread = word.replace_all(line, "");
        if !unread.contains('@') && plain.contains('@') && !line.contains('<') {
            found.push("the address of the sender is written as an encoded word".to_string());
        }
    }
    found.dedup();
    found
}

/// The last two labels of a domain, by which two domains of one owner are told to belong
/// together: `mail.example.com` and `example.com`.
fn owner(domain: &str) -> String {
    let labels: Vec<&str> = domain.rsplit('.').take(2).collect();
    labels.into_iter().rev().collect::<Vec<_>>().join(".")
}

/// What the header lines of a message say about where it came from: the results of the
/// checks that the receiving server made, and names and addresses that do not fit together.
/// Every line of a header can be written by the sender, apart from those that the servers of
/// the receiver put on top, so the first line of a kind is the one that is read.
fn header_checks(features: &mut DocumentFeatures, top: &Part) {
    // The results of SPF, DKIM and DMARC, as the receiving server noted them
    let result =
        Regex::new(r"(?i)\b(spf|dkim|dmarc|compauth)\s*=\s*([a-z]+)").expect("a fixed pattern");
    let mut results: Vec<(String, String)> = Vec::new();
    if let Some(value) = top.header("authentication-results") {
        for found in result.captures_iter(value) {
            let pair = (found[1].to_ascii_lowercase(), found[2].to_ascii_lowercase());
            if !results.iter().any(|known| known.0 == pair.0) {
                results.push(pair);
            }
        }
    }
    if let Some(value) = top.header("received-spf") {
        let word: String = value
            .chars()
            .take_while(char::is_ascii_alphabetic)
            .collect::<String>()
            .to_ascii_lowercase();
        if !word.is_empty() && !results.iter().any(|known| known.0 == "spf") {
            results.push(("spf".to_string(), word));
        }
    }
    for (check, outcome) in &results {
        let text = format!("{check}={outcome}");
        match outcome.as_str() {
            "fail" | "hardfail" => features.found(
                "authentication_failed",
                "The receiving server found that the message does not come from where it says: a check of SPF, DKIM or DMARC failed",
                3,
                &text,
            ),
            "softfail" | "permerror" => features.found(
                "authentication_weak",
                "A check of SPF, DKIM or DMARC did not pass",
                1,
                &text,
            ),
            _ => features.found(
                "authentication_results",
                "The results of the checks of SPF, DKIM and DMARC that the message carries",
                0,
                &text,
            ),
        }
    }

    for what in sender_ambiguities(&top.all("from")) {
        features.found(
            "sender_ambiguity",
            "The line that names the sender can be read in more than one way. The checks of the sender are made for one reading, and a mail program may show another",
            3,
            &what,
        );
    }
    let from = top.header("from").map(words).unwrap_or_default();
    let from_domain = address_domain(&from);
    if let Some(domain) = &from_domain {
        // The name that is shown has an address of its own, of another domain: a reader that
        // shows the name alone shows the wrong sender
        let shown = from.rsplit_once('<').map_or("", |parts| parts.0);
        let address = Regex::new(r"[A-Za-z0-9._%+-]+@([A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+)")
            .expect("a fixed pattern");
        if let Some(found) = address.captures(shown) {
            let named = found[1].to_ascii_lowercase();
            if owner(&named) != owner(domain) {
                features.found(
                    "display_name_address",
                    "The name of the sender is written as an address of another domain than the one the message is sent from",
                    3,
                    &format!("shown {}, sent from {domain}", &found[0]),
                );
            }
        }
        if domain.split('.').any(|label| label.starts_with("xn--")) {
            features.found(
                "punycode_sender",
                "The domain of the sender is written with letters of another alphabet, which can look like a known name",
                2,
                domain,
            );
        }
        // Where failed deliveries go to, which is the sender that the servers saw
        if let Some(path) = top.header("return-path").and_then(address_domain) {
            if owner(&path) != owner(domain) {
                features.found(
                    "return_path_differs",
                    "The message was handed over by another domain than the one it says it is from. Mailing services do so as well",
                    1,
                    &format!("from {domain}, return path {path}"),
                );
            }
        }
    }

    // The first server on the way, which is in the last Received line, and what the sending
    // program noted as the address of its user
    let address = Regex::new(r"\[(?:IPv6:)?([0-9A-Fa-f:.]{3,45})\]").expect("a fixed pattern");
    let first_hop = top
        .headers
        .iter()
        .rev()
        .find(|header| header.0 == "received")
        .and_then(|header| {
            address
                .captures(&header.1)
                .map(|found| found[1].to_string())
        });
    let noted = top.header("x-originating-ip").map(|value| {
        value
            .trim_matches(|character| "[] ".contains(character))
            .to_string()
    });
    for (place, value) in [("first server", first_hop), ("x-originating-ip", noted)] {
        if let Some(value) = value.filter(|value| value.parse::<std::net::IpAddr>().is_ok()) {
            features.found(
                "origin_address",
                "The address the message was first sent from, as its header lines say",
                0,
                &format!("{place}: {value}"),
            );
        }
    }
}

/// Looks at an email message or MHTML document.
pub fn examine(data: &[u8]) -> DocumentFeatures {
    examine_inside(data, 0)
}

/// Looks at an email message or MHTML document that is `depth` documents deep inside another.
pub fn examine_inside(data: &[u8], depth: usize) -> DocumentFeatures {
    let mut features = DocumentFeatures::default();
    let start = message_start(data);
    let top = part(start);
    let is_email = ["from", "to", "received", "subject", "return-path"]
        .iter()
        .any(|name| top.header(name).is_some());
    features.description = match is_email {
        true => "Email message",
        false => "MHTML document",
    }
    .to_string();

    // An answer that goes to another address than the one the message seems to come from
    let domain = |name: &str| top.header(name).and_then(address_domain);
    if let (Some(from), Some(reply)) = (domain("from"), domain("reply-to")) {
        if owner(&from) != owner(&reply) {
            features.found(
                "reply_to_differs",
                "Answers go to another domain than the one the message says it is from",
                1,
                &format!("from {from}, reply to {reply}"),
            );
        }
    }

    if is_email {
        header_checks(&mut features, &top);
    }

    // A message often names the password of what is attached to it
    let mut shown = String::new();
    shown_text(start, 0, &mut shown);
    let (near, all) = password_words(&shown);
    let _named = crate::crypt::name(near, all);

    let mut count = 0;
    read(&mut features, start, 0, depth, &mut count);
    if count > MOST_PARTS {
        features.found(
            "message_not_read_in_full",
            "A message has more parts, or parts deeper inside each other, than are read: what is beyond was not examined",
            3,
            &format!("the message has more than {MOST_PARTS} parts"),
        );
    }
    features
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ids(features: &DocumentFeatures) -> Vec<&str> {
        features
            .indicators
            .iter()
            .map(|indicator| indicator.id.as_str())
            .collect()
    }

    fn evidence<'a>(features: &'a DocumentFeatures, id: &str) -> Vec<&'a str> {
        features
            .indicators
            .iter()
            .find(|indicator| indicator.id == id)
            .map(|indicator| indicator.evidence.iter().map(String::as_str).collect())
            .unwrap_or_default()
    }

    /// Bytes as base64, in lines.
    fn to_base64(bytes: &[u8]) -> String {
        const LETTERS: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let mut text = String::new();
        for (index, three) in bytes.chunks(3).enumerate() {
            let bits = (three[0] as u32) << 16
                | (*three.get(1).unwrap_or(&0) as u32) << 8
                | *three.get(2).unwrap_or(&0) as u32;
            for place in 0..4 {
                text.push(match place <= three.len() {
                    true => LETTERS[(bits >> (18 - 6 * place) & 63) as usize] as char,
                    false => '=',
                });
            }
            if index % 19 == 18 {
                text.push_str("\r\n");
            }
        }
        text
    }

    #[test]
    fn the_codings_are_decoded() {
        assert_eq!(base64(b"aGVsbG8gd29ybGQ="), b"hello world");
        assert_eq!(base64(b"aGVs\r\nbG8gd29y bGQh"), b"hello world!");
        assert_eq!(base64(b"YQ=="), b"a");
        for length in 0..40usize {
            let bytes: Vec<u8> = (0..length)
                .map(|number| (number * 37 % 256) as u8)
                .collect();
            assert_eq!(base64(to_base64(&bytes).as_bytes()), bytes);
        }
        assert_eq!(
            quoted_printable(b"caf=C3=A9 is =\r\nopen =3D yes =\n= =zz"),
            b"caf\xc3\xa9 is open = yes = =zz"
        );
        assert_eq!(
            words("=?utf-8?B?aW52b2ljZQ==?= =?UTF-8?Q?_2026=2Epdf?="),
            "invoice 2026.pdf"
        );
        assert_eq!(words("plain =? text"), "plain =? text");
        assert_eq!(
            parameter("attachment; filename*=UTF-8''pay%20now.html", "filename").unwrap(),
            "pay now.html"
        );
        // A `;` inside quote marks divides nothing, and a comment is no part of a value
        assert_eq!(
            parameter("multipart/mixed; charset=x; boundary=\"a;b\"", "boundary"),
            Some("a;b".to_string())
        );
        assert_eq!(
            parameter_all(
                "multipart/mixed (a; b=c); Boundary = x; boundary=\"y\"",
                "boundary"
            ),
            ["x", "y"]
        );
        // A parameter in pieces, also out of order
        assert_eq!(
            parameter("x/y; name*1=\"b.txt\"; name*0=\"a\"", "name").unwrap(),
            "ab.txt"
        );
        assert_eq!(plain_value(" \"BASE64\" (as usual); x=y"), "base64");
        // Every piece of base64 that is padded by itself is read
        assert_eq!(base64(b"YQ==YmM=\r\nZGVm"), b"abcdef");
        // Blanks after the = that joins two lines, and a carriage return alone as line end
        assert_eq!(quoted_printable(b"a= \t\r\nb=\rc"), b"abc");
        // A file that is written into a text
        let found = uuencoded(b"see below\nbegin 644 a.txt\n#86)C\n`\nend\n");
        assert_eq!(found, [("a.txt".to_string(), b"abc".to_vec())]);
        // Character sets with two bytes for a character, and with characters in groups
        assert_eq!(from_charset(b"h\0i\0", "UTF-16LE").unwrap(), b"hi");
        assert_eq!(from_charset(b"\xfe\xff\0h\0i", "utf-16").unwrap(), b"hi");
        assert_eq!(
            from_charset(b"+ADw-a+AD4 1+-1", "utf-7").unwrap(),
            b"<a> 1+1"
        );
        assert_eq!(from_charset(b"hi", "utf-8"), None);
    }

    /// A message with a page attached that asks for a password, with the lines of its header
    /// and the part of the page written as given.
    fn with_page(top: &str, body: &str) -> DocumentFeatures {
        let text = format!(
            "From: a@example.test\r\nTo: b@example.test\r\nMIME-Version: 1.0\r\n{top}\r\n{body}"
        );
        examine(text.as_bytes())
    }

    const PAGE: &str = "<html><body><form><input type=\"password\"></form></body></html>";

    #[test]
    fn a_message_is_read_in_every_way_a_mail_program_reads_it() {
        let page = to_base64(PAGE.as_bytes());
        let packed = format!(
            "Content-Type: text/html\r\nContent-Transfer-Encoding: base64\r\n\r\n{page}\r\n"
        );
        let whole = |top: &str, part: &str| with_page(top, &format!("--XX\r\n{part}--XX--\r\n"));
        let plain = whole("Content-Type: multipart/mixed; boundary=XX\r\n", &packed);
        assert!(ids(&plain).contains(&"credential_form"));
        assert!(!ids(&plain).contains(&"mime_ambiguity"));

        // What the message says twice, and in which way
        for (top, part, what) in [
            (
                "Content-Type: text/plain\r\nContent-Type: multipart/mixed; boundary=XX\r\n",
                packed.clone(),
                "two Content-Type lines that name different kinds",
            ),
            (
                "Content-Type: multipart/mixed; boundary=QQ; boundary=XX\r\n",
                packed.clone(),
                "two boundaries for one part made of parts",
            ),
            (
                "Content-Type: multipart/mixed\r\n",
                packed.clone(),
                "a part made of parts names no boundary",
            ),
            (
                "Content-Type: multipart/mixed; boundary=XX\r\n",
                packed.replace(
                    "base64\r\n",
                    "7bit\r\nContent-Transfer-Encoding: base64\r\n",
                ),
                "two Content-Transfer-Encoding lines that name different encodings",
            ),
            (
                "Content-Type: multipart/mixed; boundary=XX\r\n",
                packed.replace("text/html\r\n", "text/html\r\n \r\n"),
                "a line of blanks among the header lines of a part",
            ),
        ] {
            let features = whole(top, &part);
            assert!(ids(&features).contains(&"credential_form"), "{what}");
            assert_eq!(evidence(&features, "mime_ambiguity"), [what]);
        }

        // The encoding is written in other ways, which is no ambiguity
        for encoding in [
            "BASE64",
            "\"base64\"",
            "base64 (as usual)",
            "\r\n base64",
            "base64; x=y",
        ] {
            let part = packed.replace("Encoding: base64", &format!("Encoding: {encoding}"));
            let features = whole("Content-Type: multipart/mixed; boundary=XX\r\n", &part);
            assert_eq!(ids(&features), ids(&plain), "{encoding}");
        }

        // The parts are packed as a whole
        let inner = to_base64(format!("--XX\r\n{packed}--XX--\r\n").as_bytes());
        let features = with_page(
            "Content-Type: multipart/mixed; boundary=XX\r\nContent-Transfer-Encoding: base64\r\n",
            &inner,
        );
        assert!(ids(&features).contains(&"credential_form"));
        assert_eq!(
            evidence(&features, "mime_ambiguity"),
            ["a part made of parts is encoded as a whole"]
        );
    }

    #[test]
    fn a_boundary_counts_at_the_start_of_a_line_only() {
        let body = b"--XX\r\nA: 1\r\n\r\na --XX b\r\n--XXY\r\nmore\r\n--XX--\r\nafter\r\n--XX \t\r\nC: 3\r\n\r\nlast\r\n";
        let parts = divided(body, &["XX".to_string()]);
        assert_eq!(
            parts,
            [
                &b"A: 1\r\n\r\na --XX b\r\n--XXY\r\nmore\r\n"[..],
                // What follows the line that ends the parts is no part, but a part after it is
                b"C: 3\r\n\r\nlast\r\n"
            ]
        );
        // Lines that end with a carriage return alone
        let parts = divided(b"--XX\rA: 1\r\ra\r--XX--\r", &["XX".to_string()]);
        assert_eq!(parts, [&b"A: 1\r\ra\r"[..]]);
        assert!(is_message(
            b"From: a@example.test\rTo: b@example.test\r\rhi"
        ));
        // A boundary that the header does not name is taken from the body, if a line starts
        // the parts and a later line has the same boundary
        assert_eq!(
            guessed_boundary(b"text\n--XX\nA: 1\n\na\n--XX--\n").unwrap(),
            "XX"
        );
        assert_eq!(guessed_boundary(b"text\n--XX--\n"), None);
        assert_eq!(guessed_boundary(b"-- \nsigned\n--XX\nno more\n"), None);
    }

    #[test]
    fn text_in_other_character_sets_and_files_in_the_text_are_read() {
        let wide: Vec<u8> = PAGE.encode_utf16().flat_map(u16::to_le_bytes).collect();
        let features = with_page(
            "Content-Type: text/html; charset=utf-16le\r\nContent-Transfer-Encoding: base64\r\n",
            &to_base64(&wide),
        );
        assert!(ids(&features).contains(&"credential_form"));

        let features = with_page(
            "Content-Type: text/plain\r\n",
            "see below\r\nbegin 644 run.vbs\r\n#86)C\r\n`\r\nend\r\n",
        );
        assert_eq!(features.embedded[0].name, "run.vbs");
        assert!(ids(&features).contains(&"risky_attachment"));
    }

    #[test]
    fn messages_are_told_from_other_text() {
        assert!(is_message(
            b"From MAILER-DAEMON Fri Apr 06 16:46:09 2001\nReceived: from a\nFrom: a@example.test\nTo: b\n\nhi"
        ));
        assert!(is_message(
            b"Content-Type: multipart/mixed; boundary=ABCDE\n\n--ABCDE\n\nhi\n--ABCDE--\n"
        ));
        assert!(!is_message(
            b"From here on it is plain text\nwithout: a header"
        ));
        assert!(is_message(
            b"MIME-Version: 1.0\r\nContent-Type: text/plain\r\n\r\nhello"
        ));
        assert!(is_message(
            b"\r\nReceived: from a\r\n by b\r\nFrom: a@example.test\r\nSubject: x\r\n\r\nhi"
        ));
        assert!(!is_message(
            b"Dear reader: this is a letter\r\n\r\nFrom: nobody"
        ));
        assert!(!is_message(b"%PDF-1.4\nFrom: a\nTo: b\n"));
        assert!(!is_message(b"Note: nothing else\r\n\r\n"));
        assert!(!is_message(b""));
    }

    fn message(attachments: &str) -> Vec<u8> {
        format!(
            "Received: from mail.example.test\r\n\tby mx.example.test\r\nFrom: \"Billing\" <billing@example.test>\r\nReply-To: someone@other.test\r\nTo: reader@example.test\r\nSubject: =?utf-8?Q?Invoice?=\r\nMIME-Version: 1.0\r\nContent-Type: multipart/mixed;\r\n boundary=\"outer\"\r\n\r\nThis is a message in MIME format.\r\n--outer\r\nContent-Type: multipart/alternative; boundary=inner\r\n\r\n--inner\r\nContent-Type: text/plain\r\n\r\nSee http://198.51.100.7/login for the invoice\r\n--inner\r\nContent-Type: text/html\r\nContent-Transfer-Encoding: quoted-printable\r\n\r\n<a href=3D\"https://example.test/pay=\r\nnow\">pay</a>\r\n--inner--\r\n{attachments}--outer--\r\nafter the end\r\n"
        )
        .into_bytes()
    }

    #[test]
    fn the_text_and_the_attachments_of_a_message_are_read() {
        let rels = crate::ooxml::samples::relationship(
            "attachedTemplate",
            "https://example.test/t.dotm",
            true,
        );
        let document = crate::ooxml::samples::word("", &[("word/_rels/settings.xml.rels", &rels)]);
        let attachments = format!(
            "--outer\r\nContent-Type: application/octet-stream; name=\"invoice.docx\"\r\nContent-Disposition: attachment; filename=\"invoice.docx\"\r\nContent-Transfer-Encoding: base64\r\n\r\n{}\r\n--outer\r\nContent-Type: application/x-msdownload\r\nContent-Disposition: attachment; filename=\"=?utf-8?B?{}?=\"\r\nContent-Transfer-Encoding: base64\r\n\r\n{}\r\n--outer\r\nContent-Type: image/png\r\nContent-ID: <logo>\r\nContent-Transfer-Encoding: base64\r\n\r\n{}\r\n",
            to_base64(&document),
            to_base64(b"report.pdf.exe"),
            to_base64(b"MZ\x90\x00program"),
            to_base64(b"\x89PNG\r\n\x1a\npicture"),
        );
        let features = examine(&message(&attachments));
        assert_eq!(features.description, "Email message");
        assert_eq!(
            ids(&features),
            [
                "reply_to_differs",
                "remote_template",
                "embedded_program",
                "risky_attachment"
            ]
        );
        assert_eq!(
            evidence(&features, "reply_to_differs"),
            ["from example.test, reply to other.test"]
        );
        assert_eq!(
            evidence(&features, "remote_template"),
            ["invoice.docx: word/_rels/settings.xml.rels: https://example.test/t.dotm"]
        );
        assert_eq!(evidence(&features, "risky_attachment"), ["report.pdf.exe"]);
        let names: Vec<&str> = features
            .embedded
            .iter()
            .map(|embedded| embedded.name.as_str())
            .collect();
        assert_eq!(names, ["invoice.docx", "report.pdf.exe"]);
        assert_eq!(features.embedded[1].size, 11);
        assert!(features.text.contains("http://198.51.100.7/login"));
        assert!(features.text.contains("https://example.test/paynow"));
        assert!(!features.text.contains("after the end"));
        assert_eq!(features.parts.len(), 5);
        assert!(features.analysis_notes.is_empty());
    }

    #[test]
    fn a_sender_that_can_be_read_in_two_ways_is_found() {
        let said = |from: &str| {
            let message =
                format!("{from}\r\nTo: b@receiver.test\r\nSubject: Hello\r\n\r\nText.\r\n");
            let features = examine(message.as_bytes());
            evidence(&features, "sender_ambiguity")
                .into_iter()
                .map(str::to_string)
                .collect::<Vec<_>>()
        };
        assert_eq!(
            said("From: Oscar <oscar@attack.test>\r\nFrom: Admin <admin@bank.test>"),
            ["2 From lines that name different senders: oscar@attack.test and admin@bank.test"]
        );
        assert_eq!(
            said("From: <alice@bank.test>, <oscar@attack.test>"),
            ["2 addresses in one From line"]
        );
        assert_eq!(
            said("From: alice@bank.test, oscar@attack.test"),
            ["2 addresses in one From line"]
        );
        assert_eq!(
            said("From: \"Play Now\" <><info@attack.test>"),
            ["an empty address before the address of the sender"]
        );
        assert_eq!(
            said("From: <@bank.test,@other.test:admin@attack.test>"),
            ["a route before the address of the sender"]
        );
        assert_eq!(
            said("From: =?utf-8?b?4oCubW9jLmtuYWJA4oCtYWxpY2U=?= <oscar@attack.test>"),
            ["a character that turns the direction of the text"]
        );
        assert_eq!(
            said("From: \"Pay\u{200b}Pal Ser\u{200b}vice\" <oscar@attack.test>"),
            ["characters that are not shown inside the name of the sender"]
        );
        assert_eq!(
            said("From: =?utf-8?b?YWxpY2VAYmFuay50ZXN0?="),
            ["the address of the sender is written as an encoded word"]
        );
        // What ordinary messages have
        for from in [
            "From: Alice Example <alice@bank.test>",
            "From: \"Example, Alice (Sales) <team>\" <alice@bank.test>",
            "From: alice@bank.test (Alice Example)",
            "From: =?utf-8?q?Caf=C3=A9_Example?= <alice@bank.test>",
            "From: Alice <alice@bank.test>\r\nFrom: Alice <alice@bank.test>",
            "From: Team \u{1f938}\u{200d}\u{2640}\u{fe0f} <alice@bank.test>",
            "To: someone@else.test",
        ] {
            assert_eq!(said(from), Vec::<String>::new(), "{from}");
        }
    }

    #[test]
    fn the_header_lines_are_checked() {
        let spoofed = b"Received: from mx.receiver.test (mx.receiver.test [203.0.113.9]) by inbox.receiver.test; Mon, 1 Jan 2024 10:00:02 +0000\r\nAuthentication-Results: mx.receiver.test; spf=softfail smtp.mailfrom=bounce.other.test; dkim=none; dmarc=fail (p=NONE) header.from=bank.test\r\nAuthentication-Results: forged.test; dmarc=pass; spf=pass\r\nReceived-SPF: Pass (written by the sender)\r\nReceived: from [192.0.2.44] (helo=pc) by relay.other.test; Mon, 1 Jan 2024 10:00:00 +0000\r\nReturn-Path: <bounce@mail.other.test>\r\nFrom: \"service@bank.test\" <a@xn--bnk-5ma.other.test>\r\nTo: b@receiver.test\r\nSubject: Your account\r\nX-Originating-IP: [198.51.100.20]\r\n\r\nPlease answer.\r\n";
        let features = examine(spoofed);
        assert_eq!(
            ids(&features),
            [
                "authentication_weak",
                "authentication_results",
                "authentication_failed",
                "display_name_address",
                "punycode_sender",
                "origin_address"
            ]
        );
        assert_eq!(evidence(&features, "authentication_weak"), ["spf=softfail"]);
        assert_eq!(evidence(&features, "authentication_results"), ["dkim=none"]);
        assert_eq!(evidence(&features, "authentication_failed"), ["dmarc=fail"]);
        assert_eq!(
            evidence(&features, "display_name_address"),
            ["shown service@bank.test, sent from xn--bnk-5ma.other.test"]
        );
        assert_eq!(
            evidence(&features, "origin_address"),
            [
                "first server: 192.0.2.44",
                "x-originating-ip: 198.51.100.20"
            ]
        );

        // A message of a mailing service that passed its checks
        let sound = b"Authentication-Results: mx.receiver.test; spf=pass; dkim=pass; dmarc=pass\r\nReceived: from out.mailer.test (out.mailer.test [IPv6:2001:db8::25]) by mx.receiver.test\r\nReturn-Path: <b-1@bounce.mailer.test>\r\nFrom: =?utf-8?B?U2hvcA==?= <news@mail.shop.test>\r\nReply-To: help@shop.test\r\nTo: b@receiver.test\r\n\r\nHello.\r\n";
        let features = examine(sound);
        assert_eq!(
            ids(&features),
            [
                "authentication_results",
                "return_path_differs",
                "origin_address"
            ]
        );
        assert_eq!(
            evidence(&features, "authentication_results"),
            ["spf=pass", "dkim=pass", "dmarc=pass"]
        );
        assert_eq!(
            evidence(&features, "origin_address"),
            ["first server: 2001:db8::25"]
        );
        let weight: i64 = features
            .indicators
            .iter()
            .map(|indicator| indicator.weight)
            .sum();
        assert_eq!(weight, 1);

        // The check of SPF alone, and a name with the address of the same owner
        let plain = b"Received-SPF: fail (mx.receiver.test: domain of a@shop.test does not designate 203.0.113.5)\r\nFrom: \"a@shop.test\" <a@mail.shop.test>\r\nReturn-Path: <>\r\nTo: b@receiver.test\r\n\r\nHello.\r\n";
        let features = examine(plain);
        assert_eq!(ids(&features), ["authentication_failed"]);
        assert_eq!(evidence(&features, "authentication_failed"), ["spf=fail"]);
    }

    #[test]
    fn html_attachments_are_searched() {
        let smuggling = "<html><script>var d = atob('TVqQAA=='); var b = new Blob([d]); var u = URL.createObjectURL(b);</script></html>";
        let form = "<html><form action=\"https://example.test/collect\"><input type=\"password\" name=p></form></html>";
        let packed = "<html><script>document.write(unescape('%3Cp%3E'))</script></html>";
        let attachment = |name: &str, text: &str| {
            format!("--outer\r\nContent-Type: text/html; name=\"{name}\"\r\nContent-Disposition: attachment; filename=\"{name}\"\r\n\r\n{text}\r\n")
        };
        let features = examine(&message(&format!(
            "{}{}{}",
            attachment("scan.html", smuggling),
            attachment("login.htm", form),
            attachment("page.html", packed)
        )));
        assert_eq!(
            ids(&features),
            [
                "reply_to_differs",
                // A page with a script in it is a script
                "embedded_script",
                "html_smuggling",
                "credential_form",
                "login_page_alone",
                "html_obfuscation"
            ]
        );
        assert_eq!(
            evidence(&features, "credential_form"),
            ["login.htm: the page"]
        );
        assert!(features.text.contains("https://example.test/collect"));
        assert_eq!(features.embedded.len(), 3);
    }

    #[test]
    fn macros_in_an_mhtml_document_are_unpacked() {
        let source = "Attribute VB_Name = \"ThisDocument\"\r\nSub AutoOpen()\r\n  Shell \"calc\"\r\nEnd Sub\r\n";
        let project = crate::vba::samples::project_file(&[("ThisDocument", source)]);
        let mut packed = b"ActiveMime".to_vec();
        packed.resize(50, 0);
        packed.extend(miniz_oxide::deflate::compress_to_vec_zlib(&project, 6));
        let document = format!(
            "MIME-Version: 1.0\r\nContent-Type: multipart/related; boundary=\"----=_NextPart\"\r\n\r\n------=_NextPart\r\nContent-Location: file:///C:/doc/invoice.htm\r\nContent-Type: text/html\r\n\r\n<html><body>text</body></html>\r\n------=_NextPart\r\nContent-Location: file:///C:/doc/invoice_files/editdata.mso\r\nContent-Transfer-Encoding: base64\r\nContent-Type: application/x-mso\r\n\r\n{}\r\n------=_NextPart\r\nContent-Location: file:///C:/doc/invoice_files/broken.mso\r\nContent-Type: application/x-mso\r\n\r\nActiveMime and nothing more\r\n------=_NextPart--\r\n",
            to_base64(&packed)
        );
        let features = examine(document.as_bytes());
        assert_eq!(features.description, "MHTML document");
        assert_eq!(
            ids(&features),
            [
                "activemime_object",
                "vba_macros",
                "auto_run_macro",
                "macro_runs_program"
            ]
        );
        assert_eq!(features.macros[0].name, "editdata.mso: ThisDocument");
        assert_eq!(
            features.analysis_notes,
            ["broken.mso: the ActiveMime part could not be unpacked"]
        );
    }

    #[test]
    fn broken_messages_do_no_harm() {
        let good = message("--outer\r\nContent-Type: message/rfc822\r\n\r\nFrom: a@example.test\r\nContent-Type: multipart/mixed; boundary=outer\r\n\r\n--outer\r\n\r\ninner\r\n");
        for length in (0..good.len()).step_by(3) {
            examine(&good[..length]);
        }
        // Parts that hold themselves, and a part made of parts without a boundary
        let features = examine(b"MIME-Version: 1.0\r\nContent-Type: multipart/mixed\r\n\r\nbody");
        assert_eq!(
            features.analysis_notes,
            ["a part made of parts does not say how they are divided"]
        );
        let mut nested = String::from("MIME-Version: 1.0\r\n");
        for level in 0..60 {
            nested.push_str(&format!(
                "Content-Type: multipart/mixed; boundary=b{level}x\r\n\r\n--b{level}x\r\n"
            ));
        }
        let features = examine(nested.as_bytes());
        assert_eq!(
            evidence(&features, "message_not_read_in_full"),
            ["parts are more than 50 deep inside each other"]
        );
    }

    #[test]
    fn the_words_that_may_be_a_password_are_taken_from_the_text() {
        let (near, all) = password_words(
            "Dear reader,\nthe report is attached. Password: \u{201c}Sesame42!\u{201d}. Kind regards",
        );
        assert!(near.contains(&"Sesame42!".to_string()), "{near:?}");
        assert!(near.contains(&"Sesame42".to_string()));
        assert!(all.contains(&"report".to_string()) && all.contains(&"Sesame42!".to_string()));
        assert!(!near.contains(&"report".to_string()));
        let (near, _) = password_words("Das Kennwort lautet: Fr\u{fc}hling#2024");
        assert!(near.contains(&"Fr\u{fc}hling#2024".to_string()), "{near:?}");
        let (near, all) = password_words(&"word ".repeat(100_000));
        assert!(near.is_empty() && all == ["word"]);
    }

    #[test]
    fn an_attachment_opens_with_the_password_that_the_message_names() {
        let archive = to_base64(include_bytes!("../tests/data/protected_zipcrypto.zip"));
        let mail = |text: &str| {
            format!(
                "From: a@example.test\r\nTo: b@example.test\r\nSubject: Scan\r\nMIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=outer\r\n\r\n--outer\r\nContent-Type: text/html\r\n\r\n{text}\r\n--outer\r\nContent-Type: application/zip; name=\"scan.zip\"\r\nContent-Disposition: attachment; filename=\"scan.zip\"\r\nContent-Transfer-Encoding: base64\r\n\r\n{archive}\r\n--outer--\r\n"
            )
            .into_bytes()
        };
        let features = examine(&mail("<p>The archive opens with <b>Sesame42!</b></p>"));
        assert_eq!(ids(&features), ["password_in_message"]);
        assert_eq!(
            evidence(&features, "password_in_message"),
            ["scan.zip: the archive opens with Sesame42!"]
        );
        assert!(features
            .embedded
            .iter()
            .any(|file| file.name == "scan.zip: note.txt"));

        let features = examine(&mail("<p>See the attachment.</p>"));
        assert_eq!(ids(&features), ["encrypted_archive"]);
        // The words are tried for this message only
        assert!(!crate::crypt::candidates().contains(&"Sesame42!".to_string()));
    }

    #[test]
    fn the_page_of_a_message_is_searched_like_one_that_is_attached() {
        let mail = |head: &str, page: &str| {
            format!("{head}MIME-Version: 1.0\r\nContent-Type: text/html\r\n\r\n{page}\r\n")
                .into_bytes()
        };
        let lure = "<html><script>navigator.clipboard.writeText('powershell -w hidden -c iex(1)')</script><p>Press Windows + R, then Ctrl + V</p></html>";
        let features = examine(&mail(
            "From: a@example.test\r\nTo: b@example.test\r\n",
            lure,
        ));
        assert!(
            ids(&features).contains(&"clipboard_lure"),
            "{:?}",
            ids(&features)
        );
        assert_eq!(
            evidence(&features, "clipboard_lure"),
            ["the text of the message: tells the reader to press Windows+R and paste, names powershell"]
        );
        // A page that was saved from the web is none that was sent
        let features = examine(&mail(
            "",
            "<html><script>location.href = 'https://example.test/next';</script></html>",
        ));
        assert_eq!(features.description, "MHTML document");
        assert_eq!(ids(&features), Vec::<&str>::new());
    }
    #[test]
    fn a_qr_code_in_a_picture_of_the_text_or_in_an_attached_picture_is_read() {
        use crate::qr::samples::{ADDRESS, JPEG, PNG};
        let part = |kind: &str, how: &str, name: &str, bytes: &[u8]| {
            format!(
                "--outer\r\nContent-Type: {kind}; name=\"{name}\"\r\nContent-Disposition: {how}; filename=\"{name}\"\r\nContent-ID: <{name}>\r\nContent-Transfer-Encoding: base64\r\n\r\n{}\r\n",
                to_base64(bytes)
            )
        };
        // In the text of the message, where the reader sees it at once
        let features = examine(&message(&part("image/jpeg", "inline", "code.jpg", JPEG)));
        let found = features
            .indicators
            .iter()
            .find(|indicator| indicator.id == "qr_code_url")
            .expect("the code is read");
        assert_eq!(found.evidence, [format!("code.jpg: {ADDRESS}")]);
        assert!(features.text.contains(ADDRESS));
        assert!(features.embedded.is_empty());
        // As an attachment
        let features = examine(&message(&part("image/png", "attachment", "scan.png", PNG)));
        assert!(features.has("qr_code_url"));
        assert_eq!(features.embedded.len(), 1);
        // A picture without a code
        let plain = examine(&message(&part(
            "image/png",
            "inline",
            "logo.png",
            b"\x89PNG\r\n\x1a\n",
        )));
        assert!(!plain.has("qr_code_url") && !plain.has("qr_code"));
    }
}
