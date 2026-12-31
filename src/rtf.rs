//! Reads RTF files: the objects that are embedded in them, what makes those load or run by
//! themselves, and the ways in which a file hides them.
//!
//! An RTF file is text made of groups in braces and control words that start with a backslash.
//! An embedded object is the group `\objdata`, whose content is the bytes of the object written
//! as hex digits. Files that were made to mislead put control words, braces and raw bytes among
//! those digits, which Word passes over. This reader passes over them in the same way.

use crate::document::DocumentFeatures;

/// The most bytes of all objects of one file together.
const LARGEST_TOTAL: usize = 64 << 20;
/// How many hex digits in a row are looked at when they are not the data of an object.
const SHORTEST_HEX_RUN: usize = 64;
/// The class identifier of the Equation Editor, as its bytes are in a file.
const EQUATION_EDITOR: [u8; 16] = [
    0x02, 0xce, 0x02, 0, 0, 0, 0, 0, 0xc0, 0, 0, 0, 0, 0, 0, 0x46,
];

/// What a group is for.
#[derive(Clone, Copy, PartialEq)]
enum Purpose {
    Other,
    /// The group collects into the piece with this number.
    Collect(usize),
}

#[derive(Clone, Copy, PartialEq)]
enum Kind {
    ObjectData,
    ObjectClass,
    FieldInstruction,
    Template,
}

/// What one group of the file collected.
struct Piece {
    kind: Kind,
    bytes: Vec<u8>,
    /// Of an object: its hex digits without those in groups inside it that a reader passes
    /// over, which are the groups that start with `\*`.
    plain: Vec<u8>,
    /// How many groups were open when the piece began.
    depth: usize,
    /// Control words, braces or raw bytes among the hex digits of an object.
    noise: usize,
    /// Where in the file the piece starts, and where the last of its bytes is.
    first: usize,
    last: usize,
}

/// What the walk through the file gives.
#[derive(Default)]
struct Walk {
    pieces: Vec<Piece>,
    words: std::collections::BTreeMap<String, usize>,
    /// Where the outermost group ends.
    end: Option<usize>,
    cut_short: bool,
}

/// Goes through the groups and control words of the file.
fn walk(data: &[u8]) -> Walk {
    let mut result = Walk::default();
    let mut groups: Vec<Purpose> = Vec::new();
    // How many groups were open when a group began that a reader passes over
    let mut aside: Option<usize> = None;
    let mut collected = 0;
    let mut at = 0;
    while at < data.len() {
        let purpose = groups.last().copied().unwrap_or(Purpose::Other);
        let byte = data[at];
        at += 1;
        match byte {
            b'{' => {
                if let Purpose::Collect(piece) = purpose {
                    if result.pieces[piece].kind == Kind::ObjectData {
                        result.pieces[piece].noise += 1;
                    }
                }
                groups.push(purpose);
            }
            b'}' => {
                groups.pop();
                if aside.is_some_and(|depth| groups.len() < depth) {
                    aside = None;
                }
                if groups.is_empty() && result.end.is_none() {
                    result.end = Some(at);
                }
            }
            b'\\' => {
                let Some(&next) = data.get(at) else { break };
                if !next.is_ascii_alphabetic() {
                    // A group inside an object that starts with \* is one to pass over
                    if let (b'*', Purpose::Collect(piece), None) = (next, purpose, aside) {
                        if groups.len() > result.pieces[piece].depth {
                            aside = Some(groups.len());
                        }
                    }
                    // A symbol: \'hh is one character as two hex digits, the others are one character
                    at += if next == b'\'' { 3 } else { 1 };
                    continue;
                }
                let start = at;
                while at < data.len() && data[at].is_ascii_alphabetic() && at - start < 32 {
                    at += 1;
                }
                let word = String::from_utf8_lossy(&data[start..at]).into_owned();
                let number_start = at;
                if data.get(at) == Some(&b'-') {
                    at += 1;
                }
                while at < data.len() && data[at].is_ascii_digit() && at - number_start < 10 {
                    at += 1;
                }
                let number: Option<i64> = std::str::from_utf8(&data[number_start..at])
                    .ok()
                    .and_then(|text| text.parse().ok());
                if data.get(at) == Some(&b' ') {
                    at += 1;
                }
                *result.words.entry(word.clone()).or_insert(0) += 1;

                let kind = match word.as_str() {
                    "objdata" => Some(Kind::ObjectData),
                    "objclass" => Some(Kind::ObjectClass),
                    "fldinst" => Some(Kind::FieldInstruction),
                    "template" => Some(Kind::Template),
                    _ => None,
                };
                let depth = groups.len();
                if let (Some(kind), Some(group)) = (kind, groups.last_mut()) {
                    result.pieces.push(Piece {
                        kind,
                        bytes: Vec::new(),
                        plain: Vec::new(),
                        depth,
                        noise: 0,
                        first: at,
                        last: at,
                    });
                    *group = Purpose::Collect(result.pieces.len() - 1);
                    continue;
                }
                let Purpose::Collect(piece) = purpose else {
                    if word == "bin" {
                        at = at
                            .saturating_add(number.unwrap_or(0).max(0) as usize)
                            .min(data.len());
                    }
                    continue;
                };
                let piece = &mut result.pieces[piece];
                if piece.kind == Kind::ObjectData {
                    piece.noise += 1;
                }
                if word == "bin" {
                    // Raw bytes, which stand in the place of hex digits
                    let end = at
                        .saturating_add(number.unwrap_or(0).max(0) as usize)
                        .min(data.len());
                    if piece.kind == Kind::ObjectData {
                        for raw in &data[at..end] {
                            piece.bytes.extend(format!("{raw:02x}").bytes());
                            if aside.is_none() {
                                piece.plain.extend(format!("{raw:02x}").bytes());
                            }
                        }
                        collected += 2 * (end - at);
                        piece.last = end;
                    }
                    at = end;
                }
            }
            _ => {
                let Purpose::Collect(piece) = purpose else {
                    continue;
                };
                let piece = &mut result.pieces[piece];
                let wanted = match piece.kind {
                    Kind::ObjectData => byte.is_ascii_hexdigit(),
                    _ => byte != b'\r' && byte != b'\n',
                };
                if wanted {
                    if aside.is_none() && piece.kind == Kind::ObjectData {
                        piece.plain.push(byte);
                    }
                    piece.bytes.push(byte);
                    piece.last = at;
                    collected += 1;
                }
            }
        }
        if collected > 2 * LARGEST_TOTAL {
            result.cut_short = true;
            break;
        }
    }
    result
}

fn from_hex(digits: &[u8]) -> Vec<u8> {
    digits
        .chunks_exact(2)
        .filter_map(|pair| {
            Some((pair[0] as char).to_digit(16)? as u8 * 16 + (pair[1] as char).to_digit(16)? as u8)
        })
        .collect()
}

/// Reads bytes of an object one value after the other.
struct Reader<'a> {
    bytes: &'a [u8],
    at: usize,
}

impl<'a> Reader<'a> {
    fn number(&mut self) -> Option<u32> {
        let bytes = self.bytes.get(self.at..self.at + 4)?;
        self.at += 4;
        Some(u32::from_le_bytes(bytes.try_into().ok()?))
    }

    fn take(&mut self, length: usize) -> Option<&'a [u8]> {
        let bytes = self.bytes.get(self.at..self.at.checked_add(length)?)?;
        self.at += length;
        Some(bytes)
    }

    /// A text with its length before it.
    fn counted_text(&mut self) -> Option<String> {
        let length = self.number()? as usize;
        if length > 1024 {
            return None;
        }
        Some(text(self.take(length)?))
    }

    /// A text that ends with a zero byte.
    fn ended_text(&mut self) -> Option<String> {
        let length = self
            .bytes
            .get(self.at..)?
            .iter()
            .take(1024)
            .position(|&byte| byte == 0)?;
        let bytes = self.take(length + 1)?;
        Some(text(bytes))
    }
}

fn text(bytes: &[u8]) -> String {
    bytes
        .iter()
        .take_while(|&&byte| byte != 0)
        .map(|&byte| {
            if byte.is_ascii_graphic() || byte == b' ' {
                byte as char
            } else {
                '.'
            }
        })
        .collect()
}

/// An object as the first version of OLE stores it: its class, and its data if it is embedded
/// and not only linked.
struct Object<'a> {
    class: String,
    data: &'a [u8],
}

/// Whether the bytes start as an object does: a format that is known and a class name of
/// letters, digits and points. Bytes that are no object can be read as one by chance, with a
/// class name of whatever bytes stand there.
fn starts_as_object(bytes: &[u8]) -> bool {
    let mut reader = Reader { bytes, at: 0 };
    let (Some(_version), Some(format)) = (reader.number(), reader.number()) else {
        return false;
    };
    let class = reader
        .number()
        .and_then(|length| reader.take((length as usize).min(65)))
        .unwrap_or_default();
    let name = class.strip_suffix(&[0]).unwrap_or(class);
    (1..=3).contains(&format)
        && (1..64).contains(&name.len())
        && name
            .iter()
            .all(|byte| byte.is_ascii_alphanumeric() || b"._- ".contains(byte))
}

fn object(bytes: &[u8]) -> Option<Object<'_>> {
    let mut reader = Reader { bytes, at: 0 };
    let _version = reader.number()?;
    let format = reader.number()?;
    let class = reader.counted_text()?;
    let _topic = reader.counted_text()?;
    let _item = reader.counted_text()?;
    let data = if format == 2 {
        let length = reader.number()? as usize;
        // A wrong length is common in files that were made to mislead: take what is there
        let rest = &bytes[reader.at..];
        &rest[..length.min(rest.len())]
    } else {
        &[]
    };
    Some(Object { class, data })
}

/// The file inside a Packager object: the name it had, and its bytes.
pub fn packaged(data: &[u8]) -> Option<(String, &[u8])> {
    let mut reader = Reader { bytes: data, at: 0 };
    reader.take(2)?;
    let label = reader.ended_text()?;
    let path = reader.ended_text()?;
    reader.take(4)?;
    let length = reader.number()? as usize;
    reader.take(length)?; // the path it is unpacked to
    let length = reader.number()? as usize;
    let rest = &data[reader.at..];
    let name = if path.is_empty() { label } else { path };
    Some((name, &rest[..length.min(rest.len())]))
}

/// The runs of hex digits in the file that are not the data of an object: where each starts,
/// and its bytes. Line ends and blanks inside a run are passed over. Pictures are written
/// this way, and so is data that a file hides outside its objects.
fn hex_runs(data: &[u8], objects: &[(usize, usize)]) -> Vec<(usize, Vec<u8>)> {
    let mut runs = Vec::new();
    let mut at = 0;
    while at < data.len() {
        if !data[at].is_ascii_hexdigit() {
            at += 1;
            continue;
        }
        let start = at;
        let mut digits = Vec::new();
        while at < data.len() && (data[at].is_ascii_hexdigit() || matches!(data[at], b'\r' | b'\n'))
        {
            if data[at].is_ascii_hexdigit() {
                digits.push(data[at]);
            }
            at += 1;
        }
        let in_object = objects
            .iter()
            .any(|(first, last)| start <= *last && *first <= at);
        if digits.len() >= SHORTEST_HEX_RUN && !in_object {
            runs.push((start, from_hex(&digits)));
        }
    }
    runs
}

fn has(bytes: &[u8], what: &[u8]) -> bool {
    bytes.windows(what.len()).any(|window| window == what)
}

/// Looks at an RTF file.
pub fn examine(data: &[u8]) -> DocumentFeatures {
    examine_inside(data, 0)
}

/// Notes what the `\\info` group of the file says about it.
fn properties(features: &mut DocumentFeatures, data: &[u8]) {
    static NAMED: std::sync::OnceLock<[regex::Regex; 2]> = std::sync::OnceLock::new();
    let [text, time] = NAMED.get_or_init(|| {
        [
            r"\{\\(author|operator|title|subject|company|manager)\s([^{}]{1,300})\}",
            r"\{\\(creatim|revtim)\\yr(\d{4})\\mo(\d{1,2})\\dy(\d{1,2})(?:\\hr(\d{1,2}))?(?:\\min(\d{1,2}))?",
        ]
        .map(|pattern| regex::Regex::new(pattern).expect("a fixed pattern"))
    });
    let start = String::from_utf8_lossy(&data[..data.len().min(256 << 10)]);
    let Some(info) = start.find("{\\info") else {
        return;
    };
    let info: String = start[info..].chars().take(8192).collect();
    for found in text.captures_iter(&info) {
        let name = match &found[1] {
            "operator" => "last_modified_by",
            other => other,
        };
        features.property(name, &found[2]);
    }
    for found in time.captures_iter(&info) {
        let name = match &found[1] {
            "creatim" => "created",
            _ => "modified",
        };
        let part = |at: usize| found.get(at).map_or("00", |part| part.as_str());
        features.property(
            name,
            &format!(
                "{}-{:0>2}-{:0>2}T{:0>2}:{:0>2}",
                part(2),
                part(3),
                part(4),
                part(5),
                part(6)
            ),
        );
    }
}

/// Looks at an RTF file that is `depth` documents deep inside another.
pub fn examine_inside(data: &[u8], depth: usize) -> DocumentFeatures {
    let mut features = DocumentFeatures::default();
    features.search(data);

    let start = &data[data
        .iter()
        .position(|byte| !byte.is_ascii_whitespace())
        .unwrap_or(0)..];
    if !start.starts_with(b"{\\rtf1") {
        features.found(
            "unusual_header",
            "The file does not start with the usual RTF header, which hides it from scanners while Word still opens it",
            2,
            &text(&start[..start.len().min(12)]),
        );
    }

    properties(&mut features, data);
    let walked = walk(data);
    if walked.cut_short {
        features.analysis_notes.push(format!(
            "the objects are larger than {LARGEST_TOTAL} bytes together: the rest was not read"
        ));
    }
    let count = |word: &str| walked.words.get(word).copied().unwrap_or(0);
    for _ in 0..count("objupdate") {
        features.found(
            "auto_update_object",
            "An object is updated when the file is opened, without the reader doing anything",
            4,
            "\\objupdate",
        );
    }
    for word in ["objlink", "objautlink"] {
        for _ in 0..count(word) {
            features.found(
                "linked_object",
                "An object is linked to a file or address outside the document",
                2,
                &format!("\\{word}"),
            );
        }
    }
    for _ in 0..count("objocx") {
        features.found(
            "activex_control",
            "An ActiveX control is embedded",
            3,
            "\\objocx",
        );
    }

    match walked.end {
        Some(end) => {
            let after = data[end..]
                .iter()
                .filter(|byte| !byte.is_ascii_whitespace() && **byte != 0)
                .count();
            if after > 0 {
                features.found(
                    "data_after_end",
                    "There is data after the end of the document",
                    2,
                    &format!("{after} bytes"),
                );
                // What the data is: a file, shellcode, or one of them under a key
                let overlay = &data[end..];
                let start = overlay
                    .iter()
                    .position(|byte| !matches!(byte, b'\r' | b'\n' | b' ' | 0))
                    .unwrap_or(0);
                // The first bytes of a program under a key can be the same as those of a line end
                let program = crate::shellcode::hidden_program(overlay);
                let wide = match program {
                    Some(_) => false,
                    None => crate::shellcode::hidden_wide(overlay).is_some(),
                };
                let start = match program {
                    Some(key) if overlay.starts_with(&[b'M' ^ key, b'Z' ^ key]) => 0,
                    _ if wide => 0,
                    _ => start,
                };
                // Text there is in the text of the file already. A program under a key can look
                // like text, as the zero bytes in it all become the same letter
                if !crate::decode::is_text(&overlay[start..]) || program.is_some() || wide {
                    crate::decode::bytes(&mut features, &overlay[start..], "data after the end");
                }
            }
        }
        None => features
            .analysis_notes
            .push("the outermost group of the file is not closed".to_string()),
    }

    // Data in hex digits that is not in an object: in a picture, a property of a shape or
    // any other group. Shellcode and files are kept there as well
    let objects: Vec<(usize, usize)> = walked
        .pieces
        .iter()
        .filter(|piece| piece.kind == Kind::ObjectData)
        .map(|piece| (piece.first, piece.last))
        .collect();
    let limit = match walked.end {
        Some(end) => end,
        None => data.len(),
    };
    for (at, bytes) in hex_runs(&data[..limit], &objects) {
        if crate::document::kind_of(&bytes) == "picture" {
            continue;
        }
        crate::decode::bytes(&mut features, &bytes, &format!("hex digits at 0x{at:x}"));
    }

    let mut number = 0; // of the object, counted from one
    for piece in &walked.pieces {
        let written = text(&piece.bytes);
        match piece.kind {
            Kind::ObjectClass => features.found(
                "object_class",
                "The class that an object states",
                0,
                &written,
            ),
            Kind::Template => {
                let lower = written.to_ascii_lowercase();
                if lower.contains("http://")
                    || lower.contains("https://")
                    || lower.contains("\\\\\\\\")
                {
                    features.found(
                        "remote_template",
                        "The template is loaded from an address when the file is opened",
                        5,
                        &written,
                    );
                }
                features.text.push_str(&written);
                features.text.push('\n');
            }
            Kind::FieldInstruction => {
                let upper = written.trim().to_ascii_uppercase();
                if upper.starts_with("DDE") {
                    features.found(
                        "dde_field",
                        "A DDE field, which can start a program when the file is opened",
                        5,
                        &written,
                    );
                } else if (upper.starts_with("INCLUDEPICTURE") || upper.starts_with("INCLUDETEXT"))
                    && upper.contains("HTTP")
                {
                    features.found(
                        "remote_include",
                        "A field loads content from an address",
                        2,
                        &written,
                    );
                }
                features.text.push_str(&written);
                features.text.push('\n');
            }
            Kind::ObjectData => {
                number += 1;
                // Readers differ in whether the digits in a group inside the object that
                // starts with \* are data. The reading that gives an object is taken, and
                // both are searched
                let whole = from_hex(&piece.bytes);
                let without = from_hex(&piece.plain);
                let bytes = match without != whole
                    && !starts_as_object(&whole)
                    && starts_as_object(&without)
                {
                    true => {
                        features.search(&whole);
                        without
                    }
                    false => whole,
                };
                if bytes.is_empty() {
                    continue;
                }
                features.search(&bytes);
                if piece.noise > 0 {
                    features.found(
                        "obfuscated_object_data",
                        "The hex digits of an object are mixed with control words, braces or raw bytes, which hides it from scanners",
                        3,
                        &format!("object {}: {} in between", number, piece.noise),
                    );
                }
                if has(&bytes, &EQUATION_EDITOR) {
                    features.found(
                        "equation_editor",
                        EQUATION,
                        6,
                        "class identifier 0002CE02-0000-0000-C000-000000000046",
                    );
                }
                let Some(object) = object(&bytes) else {
                    features.found(
                        "ole_object",
                        "An OLE object is embedded",
                        1,
                        "its start could not be read",
                    );
                    features.embed(&format!("object {}", number), &bytes);
                    continue;
                };
                features.found("ole_object", "An OLE object is embedded", 1, &object.class);
                let class = object.class.to_ascii_lowercase();
                if class.starts_with("equation") {
                    features.found("equation_editor", EQUATION, 9, &object.class);
                } else if class == "ole2link" {
                    features.found(
                        "ole_link",
                        "An OLE link object, which loads content from an address when the file is opened, as the exploit of CVE-2017-0199 does",
                        5,
                        &object.class,
                    );
                } else if class.starts_with("otkloadr") {
                    features.found(
                        "exploit_helper_object",
                        "An object that exploits load to get around memory protection",
                        5,
                        &object.class,
                    );
                } else if ["word.document", "excel.sheet", "powerpoint.s"]
                    .iter()
                    .any(|start| class.starts_with(start))
                {
                    features.found(
                        "embedded_office_document",
                        "Another Office document is embedded, which can hold macros",
                        2,
                        &object.class,
                    );
                }
                match packaged(object.data).filter(|_| class == "package") {
                    Some((name, file)) => {
                        features.found("packaged_file", "A file is embedded with the Packager, which unpacks it to the temporary folder", 4, &name);
                        features.embed(&name, file);
                    }
                    None if !object.data.is_empty() => {
                        let place = format!("object {} ({})", number, object.class);
                        features.embed(&place, object.data);
                        // An object is an OLE file most of the time: it is looked into
                        if let Some(inner) = crate::ole::inside(object.data, depth) {
                            features.absorb(inner, &place);
                        }
                    }
                    None => {}
                }
            }
        }
    }
    features
        .indicators
        .retain(|indicator| indicator.id != "object_class" || !indicator.evidence.is_empty());
    features
}

const EQUATION: &str =
    "An Equation Editor object, which the exploits of CVE-2017-11882 and CVE-2018-0802 use";

#[cfg(test)]
pub mod samples {
    //! Pieces of RTF files for tests.

    pub fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|byte| format!("{byte:02x}")).collect()
    }

    fn counted(text: &str) -> Vec<u8> {
        let mut bytes = ((text.len() + 1) as u32).to_le_bytes().to_vec();
        bytes.extend(text.bytes());
        bytes.push(0);
        bytes
    }

    /// An embedded object of the given class, as OLE stores it.
    pub fn ole_object(class: &str, data: &[u8]) -> Vec<u8> {
        let mut bytes = vec![1, 5, 0, 0, 2, 0, 0, 0];
        bytes.extend(counted(class));
        bytes.extend([0u8; 8]); // no topic and no item
        bytes.extend((data.len() as u32).to_le_bytes());
        bytes.extend(data);
        bytes
    }

    /// The data of a Packager object that holds a file.
    pub fn package(name: &str, file: &[u8]) -> Vec<u8> {
        let mut bytes = vec![2, 0];
        bytes.extend(name.bytes());
        bytes.push(0);
        bytes.extend(format!("C:\\fakepath\\{name}").bytes());
        bytes.push(0);
        bytes.extend([0, 0, 3, 0]);
        let unpacked = format!("C:\\Temp\\{name}\0");
        bytes.extend((unpacked.len() as u32).to_le_bytes());
        bytes.extend(unpacked.bytes());
        bytes.extend((file.len() as u32).to_le_bytes());
        bytes.extend(file);
        bytes
    }

    /// An RTF file with the given text between its header and its end.
    pub fn rtf(body: &str) -> Vec<u8> {
        format!(
            "{{\\rtf1\\ansi\\deff0 {{\\fonttbl{{\\f0 Arial;}}}}\\pard Some text. {body}\\par}}\n"
        )
        .into_bytes()
    }

    /// The group of an embedded object.
    pub fn object_group(class: &str, data: &[u8]) -> String {
        format!(
            "{{\\object\\objemb{{\\*\\objclass {class}}}\\objw100\\objh100{{\\*\\objdata {}}}}}",
            hex(&ole_object(class, data))
        )
    }
}

#[cfg(test)]
mod tests {
    use super::samples::*;
    use super::*;

    fn ids(features: &DocumentFeatures) -> Vec<&str> {
        features
            .indicators
            .iter()
            .map(|indicator| indicator.id.as_str())
            .collect()
    }

    #[test]
    fn a_plain_file_has_no_indicators() {
        let features = examine(&rtf(
            "Nothing {\\b special} here, see http://example.test/page for more.",
        ));
        assert_eq!(ids(&features), Vec::<&str>::new());
        assert!(features.embedded.is_empty());
        assert!(features.text.contains("http://example.test/page"));
        assert!(features.analysis_notes.is_empty());
    }

    #[test]
    fn an_embedded_object_is_read_with_its_class() {
        let features = examine(&rtf(&object_group(
            "Word.Document.8",
            b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1 document",
        )));
        assert_eq!(
            ids(&features),
            ["object_class", "ole_object", "embedded_office_document"]
        );
        assert_eq!(features.indicators[1].evidence, ["Word.Document.8"]);
        assert_eq!(features.embedded.len(), 1);
        assert_eq!(
            (
                features.embedded[0].kind.as_str(),
                features.embedded[0].size
            ),
            ("OLE file", 17)
        );
    }

    #[test]
    fn an_equation_editor_object_is_found_by_class_and_by_identifier() {
        let by_class = examine(&rtf(&object_group(
            "Equation.3",
            b"\x1c\x00\x00\x00 equation data",
        )));
        assert!(by_class.has("equation_editor"));

        // The class name is whatever the file says: the identifier in the data is what Word goes by
        let mut data = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1 ".to_vec();
        data.extend(EQUATION_EDITOR);
        let by_identifier = examine(&rtf(&object_group("Harmless.1", &data)));
        assert!(by_identifier.has("equation_editor"));
        assert!(!examine(&rtf(&object_group("Harmless.1", b"nothing"))).has("equation_editor"));
    }

    #[test]
    fn a_packaged_program_is_found_with_its_name() {
        let group = object_group("Package", &package("invoice.exe", b"MZ\x90\x00 program"));
        let features = examine(&rtf(&group));
        assert!(features.has("packaged_file") && features.has("embedded_program"));
        assert_eq!(features.embedded.len(), 1);
        assert_eq!(features.embedded[0].name, "C:\\fakepath\\invoice.exe");
        assert_eq!(
            (
                features.embedded[0].kind.as_str(),
                features.embedded[0].size
            ),
            ("Windows program", 12)
        );
    }

    #[test]
    fn a_link_object_that_updates_by_itself_is_found() {
        let wide: Vec<u8> = "http://example.test/payload.hta"
            .bytes()
            .flat_map(|byte| [byte, 0])
            .collect();
        let group = format!("{{\\object\\objautlink\\objupdate{{\\*\\objclass Word.Document.8}}{{\\*\\objdata {}}}}}", hex(&ole_object("OLE2Link", &wide)));
        let features = examine(&rtf(&group));
        assert!(
            features.has("ole_link")
                && features.has("auto_update_object")
                && features.has("linked_object")
        );
        // The address is in the object as two-byte characters
        assert!(features.text.contains("http://example.test/payload.hta"));
    }

    #[test]
    fn hex_digits_hidden_among_other_things_are_still_read() {
        let digits = hex(&ole_object("Equation.3", b"data of the equation"));
        let (first, rest) = digits.split_at(20);
        let (second, third) = rest.split_at(21);
        // A control word, a group, line ends and raw bytes in the middle of the digits
        let third_bytes = from_hex(third.as_bytes());
        let mut file = format!(
            "{{\\rtf1 {{\\object\\objemb{{\\*\\objdata {first}\\par {{\\*\\ignored}}\r\n{second}"
        )
        .into_bytes();
        file.extend(format!("\\bin{} ", third_bytes.len()).bytes());
        file.extend(&third_bytes);
        file.extend(b"}}}");
        assert_eq!(second.len() % 2, 1, "the digits of one byte are apart");
        let features = examine(&file);
        assert!(features.has("equation_editor"), "{:?}", ids(&features));
        assert!(features.has("obfuscated_object_data"));
        assert!(!examine(&rtf(&object_group("Equation.3", b"data"))).has("obfuscated_object_data"));
    }

    #[test]
    fn digits_in_a_group_that_a_reader_passes_over_are_no_data() {
        let digits = hex(&ole_object(
            "Package",
            &package("run.vbs", b"WScript.Echo 1"),
        ));
        // Readers differ in whether the digits of a group that starts with \* are data: the
        // reading that gives an object is taken
        for between in ["{\\*\\ignored 4142}", "{{\\*\\a{\\b 41}}{}}", "{\\*\\x 0}"] {
            let mut mixed = String::new();
            for (index, digit) in digits.chars().enumerate() {
                if index % 11 == 5 {
                    mixed.push_str(between);
                }
                mixed.push(digit);
            }
            let file = format!("{{\\rtf1 {{\\object\\objemb{{\\*\\objdata {mixed}}}}}}}");
            let features = examine(file.as_bytes());
            assert!(
                features.has("packaged_file"),
                "{between}: {:?}",
                ids(&features)
            );
            assert_eq!(features.embedded[0].name, "C:\\fakepath\\run.vbs");
        }
        // A group that does not start with \* is data for every reader
        let (first, rest) = digits.split_at(9);
        let file = format!("{{\\rtf1 {{\\object\\objemb{{\\*\\objdata {first}{{{rest}}}}}}}}}");
        assert!(examine(file.as_bytes()).has("packaged_file"));
        // And where the digits inside are the data, they are taken
        let file =
            format!("{{\\rtf1 {{\\object\\objemb{{\\*\\objdata {first}{{\\*\\x {rest}}}}}}}}}");
        assert!(examine(file.as_bytes()).has("packaged_file"));
    }

    #[test]
    fn fields_and_templates_that_reach_outside_are_found() {
        let dde = examine(&rtf("{\\field{\\*\\fldinst DDEAUTO c:\\\\windows\\\\system32\\\\cmd.exe \"/k calc.exe\"}{\\fldrslt x}}"));
        assert!(dde.has("dde_field"));
        assert!(dde.indicators[0].evidence[0].contains("cmd.exe"));

        let include = examine(&rtf("{\\field{\\*\\fldinst INCLUDEPICTURE \"http://example.test/p.png\" \\\\d}{\\fldrslt x}}"));
        assert_eq!(ids(&include), ["remote_include"]);
        let harmless = examine(&rtf("{\\field{\\*\\fldinst PAGE}{\\fldrslt 1}}"));
        assert_eq!(ids(&harmless), Vec::<&str>::new());

        let template = examine(&rtf("{\\*\\template http://example.test/t.dotm}"));
        assert_eq!(ids(&template), ["remote_template"]);
        assert!(template.text.contains("http://example.test/t.dotm"));
        assert_eq!(
            ids(&examine(&rtf("{\\*\\template Normal.dotm}"))),
            Vec::<&str>::new()
        );
    }

    #[test]
    fn an_unusual_header_and_data_after_the_end_are_found() {
        let features = examine(b"{\\rt\\ansi text}MZ appended program");
        assert_eq!(ids(&features), ["unusual_header", "data_after_end"]);
        assert_eq!(features.indicators[1].evidence, ["17 bytes"]);
        assert_eq!(
            ids(&examine(b"\r\n {\\rtf1 text}\r\n\x00")),
            Vec::<&str>::new()
        );
    }

    #[test]
    fn shellcode_and_text_in_hex_digits_outside_objects_are_found() {
        // The property of a shape holds machine code, and more data follows the document
        let mut code = vec![0x90u8; 40];
        code.extend([0xe8, 0, 0, 0, 0, 0x58, 0x64, 0xa1, 0x30, 0, 0, 0]);
        code.extend([0u8; 30]);
        let mut file = rtf(&format!(
            "{{\\shp{{\\sp{{\\sn pFragments}}{{\\sv 1;4;{}}}}}}} text",
            hex(&code)
        ));
        let mut program = b"MZ\x90\x00".to_vec();
        program.extend([7u8; 70]);
        program.extend(b"This program cannot be run in DOS mode.\r\n$");
        file.extend(program.iter().map(|byte| byte ^ 0x41));
        let features = examine(&file);
        assert_eq!(
            ids(&features),
            [
                "data_after_end",
                "packed_file",
                "embedded_program",
                "shellcode"
            ]
        );
        assert_eq!(
            features.indicators[1].evidence,
            ["data after the end > XOR 0x41 (Windows program, 116 bytes)"]
        );
        assert!(features.indicators[3].evidence[0].contains("GetEIP (call, pop) at 0x28"));
        assert_eq!(features.embedded.len(), 2);

        // Text in hex digits, with line ends in between
        let note = hex(b"the next step is at http://example.test/hidden, see there");
        let features = examine(&rtf(&format!(
            "{{\\info{{\\comment {}\r\n{}}}}} text",
            &note[..50],
            &note[50..]
        )));
        assert_eq!(ids(&features), ["packed_text", "hidden_url"]);
        assert!(features.text.contains("http://example.test/hidden"));

        // The hex digits of a picture and of an object are not looked at a second time
        let mut picture = b"\x89PNG\r\n\x1a\n".to_vec();
        picture.extend(code.iter());
        let features = examine(&rtf(&format!(
            "{{\\pict\\pngblip {}}}{}",
            hex(&picture),
            object_group(
                "Word.Document.8",
                b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1 document"
            )
        )));
        assert_eq!(
            ids(&features),
            ["object_class", "ole_object", "embedded_office_document"]
        );
    }

    #[test]
    fn broken_files_do_no_harm() {
        for file in [
            &b""[..],
            b"{",
            b"{\\rtf1",
            b"{\\rtf1 {\\*\\objdata 0105",
            b"{\\rtf1 \\bin999999999 x}",
            b"{\\rtf1 \\",
            b"}}}}",
            b"{\\rtf1{\\*\\objdata zz}}",
        ] {
            examine(file);
        }
        let unclosed = examine(b"{\\rtf1 {\\b text}");
        assert_eq!(
            unclosed.analysis_notes,
            ["the outermost group of the file is not closed"]
        );
        // An object whose start cannot be read is still listed
        let short = examine(&rtf("{\\object{\\*\\objdata 01050000}}"));
        assert_eq!(
            short.indicators[0].evidence,
            ["its start could not be read"]
        );
        assert_eq!(short.embedded.len(), 1);
    }

    #[test]
    fn a_program_after_the_end_is_found_under_every_key() {
        let mut program =
            b"MZ\x90\x00\x03\x00\x00\x00\x04\x00\x00\x00\xff\xff\x00\x00\xb8".to_vec();
        program.extend([0u8; 47]);
        program.extend(b"This program cannot be run in DOS mode.\r\r\n$");
        program.extend([0u8; 200]);
        for key in 1..=255u8 {
            let mut file = b"{\\rtf1 text}".to_vec();
            file.extend(program.iter().map(|byte| byte ^ key));
            assert!(
                ids(&examine(&file)).contains(&"embedded_program"),
                "key 0x{key:02x}"
            );
        }
    }

    #[test]
    fn what_the_info_group_says_is_noted() {
        let features = examine(
            b"{\\rtf1{\\info{\\title Offer}{\\author A. Writer}{\\operator Some One}{\\creatim\\yr2024\\mo1\\dy2\\hr3\\min4}{\\revtim\\yr2024\\mo11\\dy12}{\\nofpages1}}text}",
        );
        let said: Vec<(&str, &str)> = features
            .properties
            .iter()
            .map(|(name, value)| (name.as_str(), value.as_str()))
            .collect();
        assert_eq!(
            said,
            [
                ("author", "A. Writer"),
                ("created", "2024-01-02T03:04"),
                ("last_modified_by", "Some One"),
                ("modified", "2024-11-12T00:00"),
                ("title", "Offer"),
            ]
        );
        assert!(examine(b"{\\rtf1 {\\author not in an info group}}")
            .properties
            .is_empty());
    }
}
