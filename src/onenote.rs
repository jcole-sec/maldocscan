//! Looks at OneNote section files (`.one`).
//!
//! A file that is attached to a page is kept whole inside the section, between two fixed
//! marks. Sections are sent with a script or program attached and a picture over it that asks
//! the reader to double-click. The attached files are taken out and examined, and the names
//! of attached files are searched in the text of the section.

use crate::document::{kind_of, wide_text, DocumentFeatures};
use crate::ole;
use regex::Regex;

/// The sixteen bytes a OneNote section starts with.
pub const MAGIC: [u8; 16] = [
    0xe4, 0x52, 0x5c, 0x7b, 0x8c, 0xd8, 0xa7, 0x4d, 0xae, 0xb1, 0x53, 0x78, 0xd0, 0x29, 0x96, 0xd3,
];
/// The mark before a file that is kept in the section.
const FILE_START: [u8; 16] = [
    0xe7, 0x16, 0xe3, 0xbd, 0x65, 0x26, 0x11, 0x45, 0xa4, 0xc4, 0x8d, 0x4d, 0x0b, 0x7a, 0x9e, 0xac,
];
/// The most files of one section that are taken out.
const MOST_FILES: usize = 2_000;

/// The files that are kept in the section, in the order they are in.
fn files(data: &[u8]) -> Vec<&[u8]> {
    let mut found = Vec::new();
    let mut at = 0;
    while found.len() < MOST_FILES {
        let Some(mark) = data[at..]
            .windows(FILE_START.len())
            .position(|window| window == FILE_START)
        else {
            break;
        };
        // After the mark: the length of the file, twelve bytes that are not used, the file
        let start = at + mark + 36;
        let length = data
            .get(at + mark + 16..at + mark + 24)
            .map(|bytes| u64::from_le_bytes(bytes.try_into().unwrap_or([0; 8])));
        let (Some(length), Some(rest)) = (length, data.get(start..)) else {
            break;
        };
        // A wrong length is taken as far as the section goes
        let length = length.min(rest.len() as u64) as usize;
        found.push(&rest[..length]);
        at = start + length;
    }
    found
}

/// Looks at a OneNote section.
pub fn examine(data: &[u8]) -> DocumentFeatures {
    examine_inside(data, 0)
}

/// Looks at a OneNote section that is `depth` documents deep inside another.
pub fn examine_inside(data: &[u8], depth: usize) -> DocumentFeatures {
    let mut features = DocumentFeatures {
        description: "OneNote section".to_string(),
        ..DocumentFeatures::default()
    };
    features.search(data);

    let mut number = 0;
    for file in files(data) {
        number += 1;
        let kind = kind_of(file);
        if file.is_empty() || kind == "picture" {
            continue; // the pictures of a page are kept in the same way
        }
        let name = format!("attached file {number}");
        features.found(
            "attached_file",
            "A file is attached to a page of the section. Sections are sent with a script or program attached, under a picture that asks for a double-click",
            4,
            &format!("{name} ({kind}, {} bytes)", file.len()),
        );
        features.embed(&name, file);
        if let Some(inner) = ole::inside(file, depth) {
            features.absorb(inner, &name);
        }
    }

    // The names of the attached files are in the text of the section
    let risky = Regex::new(
        r"(?i-u)[a-z0-9_ .()\[\]-]{1,80}\.(?:hta|vbs|vbe|js|jse|wsf|wsh|bat|cmd|ps1|lnk|exe|scr|chm|msi|dll|jar|cpl)\b",
    )
    .expect("a fixed pattern");
    for line in wide_text(data, 5).lines() {
        if let Some(name) = risky.find(line) {
            features.found(
                "risky_attachment",
                "An attachment is of a kind that runs when it is opened",
                5,
                name.as_str().trim(),
            );
        }
    }
    features
}

#[cfg(test)]
pub mod samples {
    //! OneNote sections for tests.

    /// A section with the given files in it, and the given text in two bytes a character.
    pub fn section(files: &[&[u8]], text: &str) -> Vec<u8> {
        let mut data = super::MAGIC.to_vec();
        data.extend([0u8; 1008]);
        data.extend(text.encode_utf16().flat_map(|unit| unit.to_le_bytes()));
        data.extend([0u8; 8]);
        for file in files {
            data.extend(super::FILE_START);
            data.extend((file.len() as u64).to_le_bytes());
            data.extend([0u8; 12]);
            data.extend(*file);
            data.resize(data.len().div_ceil(8) * 8, 0);
            // The mark after the file
            data.extend([
                0x22, 0xa7, 0xfb, 0x71, 0x79, 0x0f, 0x0b, 0x4a, 0xbb, 0x13, 0x89, 0x92, 0x56, 0x42,
                0x6b, 0x24,
            ]);
        }
        data
    }
}

#[cfg(test)]
mod tests {
    use super::samples::section;
    use super::*;

    fn ids(features: &DocumentFeatures) -> Vec<&str> {
        features
            .indicators
            .iter()
            .map(|indicator| indicator.id.as_str())
            .collect()
    }

    #[test]
    fn a_section_with_pictures_only_has_no_indicators() {
        let picture = [0x89, b'P', b'N', b'G', 0x0d, 0x0a, 0x1a, 0x0a, 1, 2, 3];
        let features = examine(&section(
            &[&picture, b""],
            "Meeting notes, see https://example.test/agenda",
        ));
        assert_eq!(features.description, "OneNote section");
        assert_eq!(ids(&features), Vec::<&str>::new());
        assert!(features.embedded.is_empty());
        assert!(features.text.contains("https://example.test/agenda"));
    }

    #[test]
    fn an_attached_script_is_taken_out() {
        let picture = [0xff, 0xd8, 0xff, 0xe0, 1, 2, 3];
        let script = b"<html><head><HTA:APPLICATION id=\"a\"/><script language=\"VBScript\">CreateObject(\"WScript.Shell\").Run \"calc\"</script></head></html>";
        let features = examine(&section(
            &[&picture, script],
            "Double click to view document\0\0invoice 2026 (copy).hta\0\0Z:\\build\\invoice 2026 (copy).hta",
        ));
        assert_eq!(
            ids(&features),
            [
                "attached_file",
                "embedded_script",
                "html_application",
                "html_runs_program",
                "risky_attachment"
            ]
        );
        assert_eq!(
            features.indicators[0].evidence,
            [format!(
                "attached file 2 (HTML application, {} bytes)",
                script.len()
            )]
        );
        assert_eq!(features.embedded.len(), 1);
        assert_eq!(features.embedded[0].name, "attached file 2");
        assert_eq!(features.embedded[0].size, script.len() as u64);
        // The name is there twice: alone and with the folder it came from
        assert_eq!(features.indicators[4].evidence, ["invoice 2026 (copy).hta"]);
        assert_eq!(features.indicators[4].count, 2);
    }

    #[test]
    fn an_attached_document_is_looked_into() {
        let rels = crate::ooxml::samples::relationship(
            "attachedTemplate",
            "https://example.test/t.dotm",
            true,
        );
        let document = crate::ooxml::samples::word("", &[("word/_rels/settings.xml.rels", &rels)]);
        let features = examine(&section(&[&document, b"MZ\x90\x00program"], ""));
        assert_eq!(
            ids(&features),
            ["attached_file", "remote_template", "embedded_program"]
        );
        assert_eq!(features.indicators[0].count, 2);
        assert_eq!(
            features.indicators[1].evidence,
            ["attached file 1: word/_rels/settings.xml.rels: https://example.test/t.dotm"]
        );
    }

    #[test]
    fn broken_sections_do_no_harm() {
        let good = section(&[b"MZ\x90\x00program", b"@echo off\r\ncalc"], "run.bat");
        for length in (0..good.len()).step_by(5) {
            examine(&good[..length]);
        }
        // A length that is larger than the section
        let mut wrong = good.clone();
        let at = wrong
            .windows(16)
            .position(|window| window == FILE_START)
            .unwrap();
        wrong[at + 16..at + 24].copy_from_slice(&u64::MAX.to_le_bytes());
        let features = examine(&wrong);
        assert_eq!(features.embedded.len(), 1);
        assert_eq!(features.embedded[0].kind, "Windows program");
    }
}
