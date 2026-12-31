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
const DEEPEST_PART: usize = 8;
/// The most parts of one message that are read.
const MOST_PARTS: usize = 1_000;
/// The largest decoded part that is unpacked further.
const LARGEST_UNPACKED: usize = 32 << 20;

/// The header lines of a message or part, and its body.
struct Part<'a> {
    /// The names in small letters, and the values with folded lines joined.
    headers: Vec<(String, String)>,
    body: &'a [u8],
}

impl Part<'_> {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|header| header.0 == name)
            .map(|header| header.1.as_str())
    }
}

/// Splits a message or part into its header lines and its body.
fn part(data: &[u8]) -> Part<'_> {
    // The header ends at the first empty line
    let mut end = data.len();
    let mut body_at = data.len();
    let mut at = 0;
    while at < data.len() {
        let line_end = data[at..]
            .iter()
            .position(|&byte| byte == b'\n')
            .map_or(data.len(), |found| at + found + 1);
        let line = &data[at..line_end];
        if line.iter().all(|byte| byte.is_ascii_whitespace()) {
            end = at;
            body_at = line_end;
            break;
        }
        at = line_end;
    }
    let mut headers: Vec<(String, String)> = Vec::new();
    for line in String::from_utf8_lossy(&data[..end]).lines() {
        if line.starts_with([' ', '\t']) {
            // A line that goes on from the one before
            if let Some(last) = headers.last_mut() {
                last.1.push(' ');
                last.1.push_str(line.trim());
            }
        } else if let Some((name, value)) = line.split_once(':') {
            headers.push((name.trim().to_ascii_lowercase(), value.trim().to_string()));
        }
    }
    Part {
        headers,
        body: &data[body_at..],
    }
}

/// Whether the bytes start as an email message or an MHTML document does.
pub fn is_message(data: &[u8]) -> bool {
    let start = message_start(&data[..data.len().min(16_384)]);
    let first_line = start.split(|&byte| byte == b'\n').next().unwrap_or(&[]);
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
        true => {
            let line = start.iter().position(|&byte| byte == b'\n');
            line.map_or(&[][..], |end| &start[end + 1..])
        }
        false => start,
    }
}

/// A parameter of a header value, as `boundary` in `multipart/mixed; boundary="x"`.
fn parameter(value: &str, name: &str) -> Option<String> {
    for piece in value.split(';').skip(1) {
        let Some((key, text)) = piece.split_once('=') else {
            continue;
        };
        let key = key.trim().to_ascii_lowercase();
        let text = text.trim().trim_matches('"');
        if key == name {
            return Some(words(text));
        }
        // The form for other character sets: name*=utf-8''text
        if key == format!("{name}*") || key == format!("{name}*0*") || key == format!("{name}*0") {
            let text = text.rsplit("''").next().unwrap_or(text);
            return Some(String::from_utf8_lossy(&percent(text)).to_string());
        }
    }
    None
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

/// Decodes base64. Characters that are not part of it are passed over.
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
            b'=' => break,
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
        } else if text.get(at + 1) == Some(&b'\n') {
            at += 2;
        } else if text.get(at + 1..at + 3) == Some(b"\r\n") {
            at += 3;
        } else {
            decoded.push(b'=');
            at += 1;
        }
    }
    decoded
}

/// The parts of a body that is made of parts, which are divided by lines with the boundary.
fn divided<'a>(body: &'a [u8], boundary: &str) -> Vec<&'a [u8]> {
    let mark = format!("--{boundary}").into_bytes();
    let mut marks = Vec::new();
    let mut at = 0;
    while let Some(found) = body[at..]
        .windows(mark.len())
        .position(|window| window == mark)
    {
        marks.push(at + found);
        at += found + mark.len();
        if marks.len() > MOST_PARTS {
            break;
        }
    }
    let mut parts = Vec::new();
    for (index, &start) in marks.iter().enumerate() {
        let after = start + mark.len();
        if body[after..].starts_with(b"--") {
            break; // the mark of the end
        }
        let from = body[after..]
            .iter()
            .position(|&byte| byte == b'\n')
            .map_or(body.len(), |found| after + found + 1);
        let to = marks.get(index + 1).copied().unwrap_or(body.len());
        if from <= to {
            parts.push(&body[from..to]);
        }
    }
    parts
}

/// The most text of a message in which the password of its attachments is looked for.
const MOST_TEXT: usize = 1 << 20;
/// The most words of a message that are tried as passwords.
const MOST_WORDS: usize = 300;

/// Adds the text of a part, and of the parts inside it, to `text`: what the reader of the
/// message is shown, without what is attached.
fn shown_text(data: &[u8], part_depth: usize, text: &mut String) {
    let found = part(data);
    let kind = found.header("content-type").unwrap_or("text/plain");
    let kind_name = kind
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    if part_depth == 0 {
        text.push_str(&words(found.header("subject").unwrap_or("")));
        text.push('\n');
    }
    if text.len() >= MOST_TEXT || part_depth > DEEPEST_PART {
        return;
    }
    if kind_name.starts_with("multipart/") {
        if let Some(boundary) = parameter(kind, "boundary").filter(|boundary| !boundary.is_empty())
        {
            for inner in divided(found.body, &boundary).into_iter().take(MOST_PARTS) {
                shown_text(inner, part_depth + 1, text);
            }
        }
        return;
    }
    let is_attached = found
        .header("content-disposition")
        .is_some_and(|value| value.to_ascii_lowercase().starts_with("attachment"));
    if !kind_name.starts_with("text/") || is_attached {
        return;
    }
    let encoding = found
        .header("content-transfer-encoding")
        .unwrap_or("")
        .to_ascii_lowercase();
    let body = &found.body[..found.body.len().min(MOST_TEXT)];
    let bytes = match encoding.as_str() {
        "base64" => base64(body),
        "quoted-printable" => quoted_printable(body),
        _ => body.to_vec(),
    };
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
    let kind = found.header("content-type").unwrap_or("text/plain");
    let lower_kind = kind.to_ascii_lowercase();
    let kind_name = lower_kind
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .to_string();

    if kind_name.starts_with("multipart/") {
        let Some(boundary) = parameter(kind, "boundary").filter(|boundary| !boundary.is_empty())
        else {
            features
                .analysis_notes
                .push("a part made of parts does not say how they are divided".to_string());
            return;
        };
        if part_depth >= DEEPEST_PART {
            features
                .analysis_notes
                .push("parts are nested too deep: the inner ones were not read".to_string());
            return;
        }
        for inner in divided(found.body, &boundary) {
            *count += 1;
            if *count > MOST_PARTS {
                return;
            }
            read(features, inner, part_depth + 1, depth, count);
        }
        return;
    }

    let encoding = found
        .header("content-transfer-encoding")
        .unwrap_or("")
        .to_ascii_lowercase();
    let bytes = match encoding.as_str() {
        "base64" => base64(found.body),
        "quoted-printable" => quoted_printable(found.body),
        _ => found.body.to_vec(),
    };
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
        features.found(
            "activemime_object",
            "Macros are kept in an ActiveMime part, which Word reads and many scanners do not",
            4,
            &shown,
        );
        let unpacked = bytes
            .get(50..)
            .and_then(|packed| filters::inflate(packed, LARGEST_UNPACKED, true));
        match unpacked
            .as_deref()
            .and_then(|file| ole::inside(file, depth))
        {
            Some(inner) => features.absorb(inner, &shown),
            None => features.analysis_notes.push(format!(
                "{shown}: the ActiveMime part could not be unpacked"
            )),
        }
        return;
    }

    let file_kind = kind_of(&bytes);
    let is_html = matches!(ending.as_str(), "htm" | "html" | "shtml" | "xhtml" | "svg")
        || kind_name == "text/html";
    let is_text = (kind_name.starts_with("text/") || kind_name.ends_with("/xml")) && !is_attached;
    if is_text {
        // The text of the message
        features.search(&bytes);
        features.text.push_str(&String::from_utf8_lossy(&bytes));
        features.text.push('\n');
        // What a page that is attached is searched for, the page of the message itself is
        // searched for as well: it can ask for a password or tell the reader to run a command
        if kind_name == "text/html" && features.description == "Email message" {
            crate::html::checks(features, "the text of the message", &bytes, depth);
        } else if kind_name == "text/plain" {
            let text = String::from_utf8_lossy(&bytes);
            crate::qr::note_text(features, "the text of the message", &text, false);
        }
        return;
    }
    if file_kind == "picture" && !is_attached {
        // The pictures of the text are not listed, but a QR code in one is read
        crate::qr::note_picture(features, &shown, &bytes);
        return;
    }

    features.embed(&shown, &bytes);
    features.search(&bytes);
    if name.contains('.') && ole::RUNNING_ENDINGS.contains(&ending.as_str()) {
        features.found(
            "risky_attachment",
            "An attachment is of a kind that runs when it is opened",
            5,
            &shown,
        );
    }
    // A page that starts as one is examined as a document inside, below
    if is_html && !crate::html::is_page(&bytes) {
        features.text.push_str(&String::from_utf8_lossy(&bytes));
        features.text.push('\n');
        crate::html::checks(features, &shown, &bytes, depth);
    }
    if let Some(inner) = ole::inside(&bytes, depth) {
        features.absorb(inner, &shown);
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
        features.analysis_notes.push(format!(
            "the message has more than {MOST_PARTS} parts: the rest was not read"
        ));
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
        assert_eq!(
            parameter("multipart/mixed; charset=x; boundary=\"a;b\"", "boundary"),
            Some("a".to_string())
        );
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
        for level in 0..20 {
            nested.push_str(&format!(
                "Content-Type: multipart/mixed; boundary=b{level}x\r\n\r\n--b{level}x\r\n"
            ));
        }
        let features = examine(nested.as_bytes());
        assert_eq!(
            features.analysis_notes,
            ["parts are nested too deep: the inner ones were not read"]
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
