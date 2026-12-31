//! What is found in a document that is not a PDF.
//!
//! Every reader of a document format fills in the same structure: a list of indicators, each
//! with a weight for the score, the files that are embedded in the document, and the text in
//! which URLs are searched.

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, Ordering};

/// Whether the bytes of embedded files and macros are kept, to be saved as files.
pub static KEEP_BYTES: AtomicBool = AtomicBool::new(false);

/// How many pieces of evidence are kept for one indicator.
const MOST_EVIDENCE: usize = 10;
/// How many characters one piece of evidence may have.
const LONGEST_EVIDENCE: usize = 200;

/// One thing about a document that says something on its risk.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Indicator {
    /// A short fixed name, for example `auto_update_object`.
    pub id: String,
    pub description: String,
    /// What it adds to the score, once, however often it was found.
    pub weight: i64,
    /// How often it was found.
    pub count: i64,
    /// Where or as what it was found, for the first few times.
    pub evidence: Vec<String>,
    /// The techniques of MITRE ATT&CK that it stands for.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub attack: Vec<crate::attack::Technique>,
}

/// A file or object that is embedded in a document.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Embedded {
    /// The name the document gives it, or where it is in the document.
    pub name: String,
    /// What its first bytes show it to be.
    pub kind: String,
    pub size: u64,
    pub sha256: String,
    /// The file itself, if files are to be saved. It is not part of the report.
    #[serde(skip)]
    pub bytes: Vec<u8>,
}

/// The source of one module of VBA macros.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Macro {
    /// The name of the module, after where its project is if that is inside another file.
    pub name: String,
    /// The length of the whole source.
    pub size: u64,
    /// The SHA-256 of the whole source.
    pub sha256: String,
    /// The source, or its start if it is very long.
    pub source: String,
    /// The whole source, if files are to be saved. It is not part of the report.
    #[serde(skip)]
    pub bytes: Vec<u8>,
    /// The compiled form of the module (p-code), taken apart into its instructions: if it
    /// does something that the source does not show, or if it was asked for.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub pcode: String,
}

/// What was found in one document.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct DocumentFeatures {
    /// What the document is, for example `Word document (Office Open XML)`.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub description: String,
    /// The names of the parts of a document that is made of parts.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub parts: Vec<String>,
    pub indicators: Vec<Indicator>,
    pub embedded: Vec<Embedded>,
    /// The VBA macros of the document.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub macros: Vec<Macro>,
    /// The texts that were packed in the document, unpacked.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub decoded: Vec<crate::decode::Decoded>,
    pub urls: Vec<String>,
    pub domains: Vec<String>,
    pub url_risks: BTreeMap<String, Vec<String>>,
    /// What the file says about itself: its author, who saved it last, the program that
    /// wrote it, and the like. Whoever made the file wrote these, so they say nothing on
    /// its risk and add nothing to the score, but files that were made together share them.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub properties: BTreeMap<String, String>,
    /// What of the file could not be read, and why.
    pub analysis_notes: Vec<String>,
    /// The text in which URLs are searched. It is not part of the report.
    #[serde(skip)]
    pub text: String,
}

impl DocumentFeatures {
    /// Notes an indicator. Found again, it is counted and its evidence is added. It keeps the
    /// weight with which it was first found, but for one that was found without weight.
    pub fn found(&mut self, id: &str, description: &str, weight: i64, evidence: &str) {
        let evidence: String = evidence.chars().take(LONGEST_EVIDENCE).collect();
        let at = match self
            .indicators
            .iter()
            .position(|indicator| indicator.id == id)
        {
            Some(at) => at,
            None => {
                self.indicators.push(Indicator {
                    id: id.to_string(),
                    description: description.to_string(),
                    weight,
                    count: 0,
                    evidence: Vec::new(),
                    attack: crate::attack::of(id),
                });
                self.indicators.len() - 1
            }
        };
        let indicator = &mut self.indicators[at];
        indicator.count += 1;
        // What was only reported in one place and counts in another counts
        if indicator.weight == 0 {
            indicator.weight = weight;
        }
        if !evidence.is_empty()
            && indicator.evidence.len() < MOST_EVIDENCE
            && !indicator.evidence.contains(&evidence)
        {
            indicator.evidence.push(evidence);
        }
    }

    /// Notes what the instruction of a field in a Word document says. `place` is where the
    /// field is.
    pub fn field(&mut self, place: &str, instruction: &str) {
        let upper = instruction.to_ascii_uppercase();
        let evidence = format!("{place}: {}", instruction.trim());
        // Word reads DDE and DDEAUTO also when quote marks or other fields are put between the letters
        let is_dde = upper
            .split(|character: char| !character.is_ascii_alphanumeric() && character != '_')
            .any(|word| word == "DDE" || word == "DDEAUTO");
        if is_dde {
            self.found(
                "dde_field",
                "A DDE field, which can start a program when the file is opened",
                5,
                &evidence,
            );
        }
        if (upper.contains("INCLUDEPICTURE") || upper.contains("INCLUDETEXT"))
            && (upper.contains("HTTP") || upper.contains("\\\\"))
        {
            self.found(
                "remote_include",
                "A field loads content from an address",
                2,
                &evidence,
            );
        }
        self.text.push_str(instruction);
        self.text.push('\n');
    }

    /// Notes a property of the file. Of two values for a name the first stays.
    pub fn property(&mut self, name: &str, value: &str) {
        let value: String = value
            .split_whitespace()
            .collect::<Vec<_>>()
            .join(" ")
            .chars()
            .filter(|character| !character.is_control())
            .take(LONGEST_EVIDENCE)
            .collect();
        if !value.is_empty() && self.properties.len() < 40 {
            self.properties.entry(name.to_string()).or_insert(value);
        }
    }

    /// Whether an indicator was found.
    pub fn has(&self, id: &str) -> bool {
        self.indicators.iter().any(|indicator| indicator.id == id)
    }

    /// Notes the command of a Windows settings shortcut (`.SettingContent-ms`), if the bytes
    /// are one. Windows runs the command when the file is opened, and such a file can be
    /// embedded in a document. `true` if they are one.
    pub fn setting_content(&mut self, name: &str, bytes: &[u8]) -> bool {
        let start = &bytes[..bytes.len().min(64 << 10)];
        let text = String::from_utf8_lossy(start);
        let lower = text.to_ascii_lowercase();
        let (Some(_), Some(open)) = (lower.find("<pcsettings"), lower.find("<deeplink")) else {
            return false;
        };
        let after = &text[open..];
        let from = after.find('>').map_or(after.len(), |at| at + 1);
        let to = lower[open..]
            .find("</deeplink")
            .unwrap_or(after.len())
            .max(from);
        let command: String = after[from..to]
            .split_whitespace()
            .collect::<Vec<_>>()
            .join(" ");
        self.found(
            "setting_content_command",
            "A Windows settings shortcut (SettingContent-ms) names a command, which Windows runs when the file is opened",
            6,
            &format!("{name}: {command}"),
        );
        self.text.push_str(&command);
        self.text.push('\n');
        crate::script::checks(self, name, &command);
        true
    }

    /// Notes an embedded file, and what kind of file makes it a risk.
    pub fn embed(&mut self, name: &str, bytes: &[u8]) {
        let kind = kind_of(bytes);
        self.setting_content(name, bytes);
        match kind {
            "Windows program" | "Linux program" => {
                self.found("embedded_program", "A program is embedded", 6, name)
            }
            "Windows shortcut" => self.found(
                "embedded_shortcut",
                "A Windows shortcut is embedded",
                6,
                name,
            ),
            "script" | "HTML application" => {
                self.found("embedded_script", "A script is embedded", 5, name)
            }
            // Data that is no known kind of file: machine code, or a program under a key
            "unknown" => {
                crate::shellcode::note(self, name, bytes);
            }
            "picture" => crate::qr::note_picture(self, name, bytes),
            _ => {}
        }
        self.embedded.push(Embedded {
            name: name.chars().take(LONGEST_EVIDENCE).collect(),
            kind: kind.to_string(),
            size: bytes.len() as u64,
            sha256: crate::sha256_digest(bytes),
            bytes: match KEEP_BYTES.load(Ordering::Relaxed) {
                true => bytes.to_vec(),
                false => Vec::new(),
            },
        });
    }

    /// Takes over what was found in a document that is inside this one.
    pub fn absorb(&mut self, inner: DocumentFeatures, within: &str) {
        for indicator in inner.indicators {
            for _ in 0..indicator.count.max(1) {
                self.found(&indicator.id, &indicator.description, indicator.weight, "");
            }
            for evidence in &indicator.evidence {
                self.found(
                    &indicator.id,
                    &indicator.description,
                    indicator.weight,
                    &format!("{within}: {evidence}"),
                );
            }
            // The evidence was noted with the count already
            if let Some(own) = self
                .indicators
                .iter_mut()
                .find(|own| own.id == indicator.id)
            {
                own.count -= indicator.evidence.len() as i64;
            }
        }
        for mut embedded in inner.embedded {
            embedded.name = format!("{within}: {}", embedded.name);
            self.embedded.push(embedded);
        }
        for mut module in inner.macros {
            module.name = format!("{within}: {}", module.name);
            self.macros.push(module);
        }
        for decoded in inner.decoded {
            if !self
                .decoded
                .iter()
                .any(|known| known.sha256 == decoded.sha256)
            {
                self.decoded.push(decoded);
            }
        }
        self.analysis_notes.extend(
            inner
                .analysis_notes
                .into_iter()
                .map(|note| format!("{within}: {note}")),
        );
        self.text.push_str(&inner.text);
    }

    /// Adds bytes to the text in which URLs are searched: their readable text, both as single
    /// bytes and as the two-byte characters that Windows programs write.
    pub fn search(&mut self, bytes: &[u8]) {
        self.text
            .push_str(&crate::keywords::readable_text(bytes, 6));
        self.text.push_str(&wide_text(bytes, 6));
    }
}

/// The readable text that is written with two bytes for each character (UTF-16, low byte
/// first): every run of at least `shortest` printable ASCII characters, one on each line.
pub fn wide_text(data: &[u8], shortest: usize) -> String {
    let mut text = String::new();
    let mut run = String::new();
    let mut at = 0;
    while at < data.len() {
        let printable = at + 1 < data.len()
            && data[at + 1] == 0
            && (data[at] == b'\t' || (0x20..0x7f).contains(&data[at]));
        if printable {
            run.push(data[at] as char);
            at += 2;
            continue;
        }
        if run.len() >= shortest {
            text.push_str(&run);
            text.push('\n');
        }
        run.clear();
        at += 1;
    }
    if run.len() >= shortest {
        text.push_str(&run);
        text.push('\n');
    }
    text
}

/// What the first bytes of a file show it to be.
pub fn kind_of(bytes: &[u8]) -> &'static str {
    let start = &bytes[..bytes.len().min(512)];
    let lower = String::from_utf8_lossy(start).to_ascii_lowercase();
    let text = lower.trim_start_matches(['\u{feff}', ' ', '\t', '\r', '\n']);
    let is_picture = start.starts_with(&[0x89, b'P', b'N', b'G'])
        || start.starts_with(&[0xff, 0xd8, 0xff])
        || start.starts_with(b"GIF8")
        || start.starts_with(b"II*\0")
        || start.starts_with(b"MM\0*")
        || start.starts_with(&[0xd7, 0xcd, 0xc6, 0x9a])
        || (start.starts_with(&[1, 0, 0, 0]) && start.get(40..44) == Some(b" EMF"))
        || (start.starts_with(b"RIFF") && start.get(8..12) == Some(b"WEBP"))
        || (start.starts_with(b"BM") && start.get(6..10) == Some(&[0, 0, 0, 0]));
    if is_picture {
        "picture"
    } else if start.starts_with(b"MZ") {
        "Windows program"
    } else if start.starts_with(b"\x7fELF") {
        "Linux program"
    } else if start.starts_with(&[0x4c, 0, 0, 0, 0x01, 0x14, 0x02, 0]) {
        "Windows shortcut"
    } else if start.starts_with(&[0xd0, 0xcf, 0x11, 0xe0, 0xa1, 0xb1, 0x1a, 0xe1]) {
        "OLE file"
    } else if start.starts_with(&crate::onenote::MAGIC) {
        "OneNote section"
    } else if start.starts_with(b"PK\x03\x04") {
        "ZIP file"
    } else if start.starts_with(b"%PDF") {
        "PDF"
    } else if text.starts_with("{\\rt") {
        "RTF"
    } else if text.contains("<hta:application") {
        "HTML application"
    } else if [
        "<script",
        "<?xml",
        "<html",
        "<!doctype",
        "<scriptlet",
        "<job",
    ]
    .iter()
    .any(|tag| text.starts_with(tag))
    {
        if text.contains("<script") || text.contains("<scriptlet") || text.contains("<job") {
            "script"
        } else {
            "markup text"
        }
    } else if [
        "wscript.",
        "createobject(",
        "powershell",
        "cmd /c",
        "cmd.exe",
        "function ",
        "sub ",
        "dim ",
        "var ",
        "@echo off",
        "#!/",
    ]
    .iter()
    .any(|word| text.contains(word))
    {
        "script"
    } else {
        "unknown"
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pictures_are_known_before_their_bytes_are_read_as_text() {
        let mut enhanced = vec![1u8, 0, 0, 0, 0x6c, 0, 0, 0];
        enhanced.resize(40, 0);
        enhanced.extend(b" EMF");
        assert_eq!(kind_of(&enhanced), "picture");
        assert_eq!(
            kind_of(b"BM\x36\x00\x00\x00\x00\x00\x00\x00\x36"),
            "picture"
        );
        assert_eq!(kind_of(b"II*\0\x08\0\0\0"), "picture");
        assert_eq!(kind_of(b"RIFF\x10\0\0\0WEBPVP8 "), "picture");
        // Text inside a picture does not make it a script
        assert_eq!(
            kind_of(b"\x89PNG\r\n\x1a\n tEXt function sub dim "),
            "picture"
        );
        assert_eq!(kind_of(b"BMX function test() { var a; }"), "script");
        assert_eq!(kind_of(&crate::onenote::MAGIC), "OneNote section");
    }

    #[test]
    fn an_indicator_found_again_is_counted_once_in_the_list() {
        let mut features = DocumentFeatures::default();
        features.found("thing", "A thing", 3, "first");
        features.found("thing", "A thing", 3, "second");
        features.found("thing", "A thing", 3, "first");
        features.found("other", "Another", 1, "");
        assert_eq!(features.indicators.len(), 2);
        assert_eq!(
            (features.indicators[0].count, features.indicators[0].weight),
            (3, 3)
        );
        assert_eq!(features.indicators[0].evidence, ["first", "second"]);
        assert!(features.indicators[1].evidence.is_empty());
        assert!(features.has("thing") && !features.has("missing"));
        // What was found without weight takes the weight of a later finding, and what has
        // a weight keeps it
        features.found("noted", "Only noted", 0, "in a page");
        features.found("noted", "Only noted", 2, "in a script");
        features.found("noted", "Only noted", 0, "in a page again");
        features.found("thing", "A thing", 5, "third");
        assert_eq!(
            (features.indicators[2].count, features.indicators[2].weight),
            (3, 2)
        );
        assert_eq!(features.indicators[0].weight, 3);
    }

    #[test]
    fn what_is_found_in_an_inner_document_is_taken_over() {
        let mut inner = DocumentFeatures::default();
        inner.found("thing", "A thing", 3, "first");
        inner.found("thing", "A thing", 3, "second");
        inner.found("silent", "No evidence", 1, "");
        inner.embed("a.exe", b"MZ");
        inner.analysis_notes.push("a note".to_string());
        inner.text.push_str("http://example.test/inner");

        let mut outer = DocumentFeatures::default();
        outer.found("thing", "A thing", 3, "own");
        outer.absorb(inner, "part x");
        let thing = &outer.indicators[0];
        assert_eq!(
            (thing.count, &thing.evidence),
            (
                3,
                &vec![
                    "own".to_string(),
                    "part x: first".into(),
                    "part x: second".into()
                ]
            )
        );
        let silent = outer
            .indicators
            .iter()
            .find(|indicator| indicator.id == "silent")
            .unwrap();
        assert_eq!((silent.count, silent.evidence.len()), (1, 0));
        assert!(outer.has("embedded_program"));
        assert_eq!(outer.embedded[0].name, "part x: a.exe");
        assert_eq!(outer.analysis_notes, ["part x: a note"]);
        assert!(outer.text.contains("example.test/inner"));
    }

    #[test]
    fn evidence_is_kept_short_and_few() {
        let mut features = DocumentFeatures::default();
        for number in 0..50 {
            features.found("many", "Many", 1, &format!("{number}{}", "x".repeat(500)));
        }
        assert_eq!(features.indicators[0].count, 50);
        assert_eq!(features.indicators[0].evidence.len(), MOST_EVIDENCE);
        assert!(features.indicators[0]
            .evidence
            .iter()
            .all(|evidence| evidence.len() == LONGEST_EVIDENCE));
    }

    #[test]
    fn the_kind_of_a_file_is_told_from_its_start() {
        assert_eq!(kind_of(b"MZ\x90\x00"), "Windows program");
        assert_eq!(kind_of(b"\x7fELF\x02"), "Linux program");
        assert_eq!(
            kind_of(&[0x4c, 0, 0, 0, 0x01, 0x14, 0x02, 0, 0]),
            "Windows shortcut"
        );
        assert_eq!(
            kind_of(&[0xd0, 0xcf, 0x11, 0xe0, 0xa1, 0xb1, 0x1a, 0xe1]),
            "OLE file"
        );
        assert_eq!(kind_of(b"PK\x03\x04rest"), "ZIP file");
        assert_eq!(kind_of(b"%PDF-1.7"), "PDF");
        assert_eq!(kind_of(b"{\\rtf1 text}"), "RTF");
        assert_eq!(kind_of(b"<html><HTA:APPLICATION id=x>"), "HTML application");
        assert_eq!(kind_of(b"<?XML version=\"1.0\"?><scriptlet>"), "script");
        assert_eq!(kind_of(b"<html><body>hello"), "markup text");
        assert_eq!(
            kind_of(b"Set s = CreateObject(\"WScript.Shell\")"),
            "script"
        );
        assert_eq!(kind_of(b"\x89PNG\r\n"), "picture");
        assert_eq!(kind_of(b"plain words"), "unknown");
        assert_eq!(kind_of(b""), "unknown");
    }

    #[test]
    fn embedded_files_are_listed_and_risky_kinds_are_indicators() {
        let mut features = DocumentFeatures::default();
        features.embed("a.exe", b"MZ program");
        features.embed("b.png", b"\x89PNG picture");
        features.embed("c.vbs", b"CreateObject(\"WScript.Shell\").Run \"calc\"");
        assert_eq!(features.embedded.len(), 3);
        assert_eq!(features.embedded[0].kind, "Windows program");
        assert_eq!(features.embedded[0].size, 10);
        assert_eq!(features.embedded[0].sha256.len(), 64);
        assert!(features.has("embedded_program") && features.has("embedded_script"));
        assert_eq!(features.indicators.len(), 2);
    }

    #[test]
    fn text_of_two_byte_characters_is_found() {
        let wide: Vec<u8> = "http://example.test/x"
            .bytes()
            .flat_map(|byte| [byte, 0])
            .collect();
        let mut data = vec![0xff, 0x01, 0x02];
        data.extend(&wide);
        data.extend([0x01, 0x02, b'a', 0, b'b', 0, 0xff]);
        assert_eq!(wide_text(&data, 6), "http://example.test/x\n");
        let mut features = DocumentFeatures::default();
        features.search(&data);
        assert!(features.text.contains("http://example.test/x"));
    }
}
