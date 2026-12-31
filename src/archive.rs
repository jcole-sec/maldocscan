//! Looks into archives and disk images: ZIP files, gzip files and ISO images.
//!
//! Documents and programs are sent packed, often with a password that the message gives (the
//! protected files of a ZIP archive are opened with it, see `zip`), and
//! in disk images, whose files Windows opens without the mark that they came from the
//! internet. Every file inside is listed with its hash, a file of a kind that runs is an
//! indicator, and a document inside is examined as it would be on its own.

use crate::document::DocumentFeatures;
use crate::{filters, ole, zip};

/// The largest file inside that is read.
const LARGEST_FILE: usize = 32 << 20;
/// The most bytes of all files inside that are read together.
const LARGEST_TOTAL: usize = 128 << 20;
/// The most files inside that are read.
const MOST_FILES: usize = 1_000;
/// How deep the folders of a disk image are followed.
const DEEPEST_FOLDER: usize = 16;

/// Whether the bytes are an ISO 9660 disk image.
pub fn is_iso(data: &[u8]) -> bool {
    data.get(32_769..32_774) == Some(b"CD001")
}

/// What kind of archive or disk image the bytes are, if they are one. A ZIP file that is an
/// Office document is not meant here.
pub fn kind(data: &[u8]) -> Option<&'static str> {
    if data.starts_with(b"PK\x03\x04") || data.starts_with(b"PK\x05\x06") {
        Some("ZIP archive")
    } else if is_iso(data) {
        Some("ISO disk image")
    } else if data.starts_with(&[0x1f, 0x8b, 0x08]) {
        Some("gzip file")
    } else if data.starts_with(b"Rar!\x1a\x07") {
        Some("RAR archive")
    } else if data.starts_with(&[b'7', b'z', 0xbc, 0xaf, 0x27, 0x1c]) {
        Some("7-Zip archive")
    } else if data.starts_with(b"MSCF\0\0\0\0") {
        Some("Cabinet archive")
    } else if data.starts_with(b"vhdxfile") {
        Some("VHDX disk image")
    } else if data.starts_with(b"conectix")
        || data.len() >= 512 && data[data.len() - 512..].starts_with(b"conectix")
    {
        Some("VHD disk image")
    } else {
        None
    }
}

/// Notes one file of an archive or image, and looks into it.
pub fn file(features: &mut DocumentFeatures, name: &str, bytes: &[u8], depth: usize) {
    features.embed(name, bytes);
    // A document is read as what it is. The bytes of any other file are searched as they are
    match ole::inside_file(bytes, depth) {
        Some(inner) => features.absorb(inner, name),
        None => features.search(bytes),
    }
}

/// Notes a file by its name alone: one of a kind that runs when it is opened.
pub fn named(features: &mut DocumentFeatures, name: &str) {
    let last = name.rsplit('/').next().unwrap_or(name);
    let ending = last.rsplit('.').next().unwrap_or("").to_ascii_lowercase();
    if last.contains('.') && ole::RUNNING_ENDINGS.contains(&ending.as_str()) {
        features.found(
            "risky_file_inside",
            "A file inside is of a kind that runs when it is opened",
            5,
            name,
        );
    }
    // A name such as invoice.pdf.exe, or one with many blanks before its ending
    let before = last.rsplit('.').nth(1).unwrap_or("").to_ascii_lowercase();
    let looks_like_document = [
        "pdf", "doc", "docx", "xls", "xlsx", "txt", "jpg", "png", "rtf",
    ]
    .contains(&before.trim());
    if (looks_like_document && ole::RUNNING_ENDINGS.contains(&ending.as_str()))
        || last.contains("     ")
    {
        features.found(
            "misleading_name",
            "The name of a file inside is made to look like that of a document",
            3,
            name,
        );
    }
}

/// The files of a ZIP archive.
fn zip_files(features: &mut DocumentFeatures, data: &[u8], depth: usize) {
    let entries = zip::entries(data);
    if entries.is_empty() {
        features
            .analysis_notes
            .push("the list of files of the archive could not be read".to_string());
    }
    for odd in zip::oddities(data).iter().take(8) {
        features.found("archive_ambiguity", crate::ooxml::AMBIGUITY, 3, odd);
    }
    let mut read_total = 0;
    // The passwords to try on protected files: once one opens a file, it alone. If none
    // opens the first file, the others are not tried
    let mut passwords = crate::crypt::candidates();
    let mut is_open = false;
    for (number, entry) in entries.iter().enumerate() {
        if entry.name.ends_with('/') {
            continue; // a folder
        }
        features.parts.push(entry.name.clone());
        named(features, &entry.name);
        if number >= MOST_FILES || read_total >= LARGEST_TOTAL {
            features.analysis_notes.push(format!(
                "{} was not read: the limit of the archive is reached",
                entry.name
            ));
            continue;
        }
        let read = match entry.encrypted {
            false => zip::read(data, entry, LARGEST_FILE),
            true => {
                let opened = zip::read_protected(data, entry, LARGEST_FILE, &passwords);
                match opened {
                    Ok((bytes, password)) => {
                        if !is_open {
                            opened_with(features, &password);
                        }
                        is_open = true;
                        passwords = vec![password];
                        Ok(bytes)
                    }
                    Err(error) => {
                        features.found(
                            "encrypted_archive",
                            "Files of the archive are protected with a password and were not read. Archives are sent this way, with the password in the message, to get past scanners",
                            3,
                            &entry.name,
                        );
                        if !is_open {
                            passwords.clear();
                        }
                        Err(error)
                    }
                }
            }
        };
        match read {
            Ok(bytes) => {
                read_total += bytes.len();
                file(features, &entry.name, &bytes, depth);
            }
            // That a protected file was not read is said by its indicator
            Err(_) if entry.encrypted => {}
            Err(error) => features.analysis_notes.push(error),
        }
    }
}

/// Notes that the protected files of an archive were opened, and with what.
fn opened_with(features: &mut DocumentFeatures, password: &str) {
    match crate::crypt::is_named(password) {
        true => features.found(
            "password_in_message",
            "A protected file opens with a password that the message names. Files are sent this way, with the password next to them, to get past scanners. It was decrypted and read",
            4,
            &format!("the archive opens with {password}"),
        ),
        false => features.found(
            "decrypted",
            "The file is protected with a password that was given. It was decrypted and read. Files are sent this way to get past scanners",
            2,
            &format!("the archive opens with {password}"),
        ),
    }
}

/// The one file that is packed in a gzip file.
fn gzip_file(features: &mut DocumentFeatures, data: &[u8], depth: usize) {
    // The header: fixed bytes, then what its flags say is there
    let flags = data.get(3).copied().unwrap_or(0);
    let mut at = 10;
    if flags & 0x04 != 0 {
        let extra = data
            .get(at..at + 2)
            .map_or(0, |pair| u16::from_le_bytes([pair[0], pair[1]]) as usize);
        at += 2 + extra;
    }
    let mut name = String::new();
    for (flag, is_name) in [(0x08, true), (0x10, false)] {
        if flags & flag != 0 {
            let text: Vec<u8> = data
                .get(at..)
                .unwrap_or(&[])
                .iter()
                .copied()
                .take_while(|&byte| byte != 0)
                .collect();
            at += text.len() + 1;
            if is_name {
                name = String::from_utf8_lossy(&text).to_string();
            }
        }
    }
    if flags & 0x02 != 0 {
        at += 2;
    }
    let name = match name.is_empty() {
        true => "the packed file".to_string(),
        false => name,
    };
    features.parts.push(name.clone());
    named(features, &name);
    match data
        .get(at..)
        .and_then(|packed| filters::inflate(packed, LARGEST_FILE, false))
    {
        Some(bytes) => file(features, &name, &bytes, depth),
        None => features
            .analysis_notes
            .push(format!("{name} could not be unpacked")),
    }
}

/// One entry of a folder of a disk image.
struct Record {
    name: String,
    is_folder: bool,
    sector: usize,
    size: usize,
}

/// The entries of the folder of a disk image that is at `sector`.
fn records(data: &[u8], sector: usize, size: usize, is_wide: bool) -> Vec<Record> {
    let from = sector.saturating_mul(2048);
    let folder = data
        .get(from..from.saturating_add(size.min(8 << 20)))
        .or(data.get(from..))
        .unwrap_or(&[]);
    let mut found = Vec::new();
    let mut at = 0;
    while at + 34 <= folder.len() && found.len() < MOST_FILES {
        let length = folder[at] as usize;
        if length == 0 {
            // The rest of this sector is empty: the entries go on in the next one
            at = (at / 2048 + 1) * 2048;
            continue;
        }
        let Some(record) = folder.get(at..at + length).filter(|_| length >= 34) else {
            break;
        };
        at += length;
        let number = |at: usize| {
            u32::from_le_bytes([record[at], record[at + 1], record[at + 2], record[at + 3]])
                as usize
        };
        let name_length = record[32] as usize;
        let Some(name) = record.get(33..33 + name_length) else {
            continue;
        };
        if name == [0] || name == [1] {
            continue; // the folder itself and the one above it
        }
        let name = match is_wide {
            true => {
                let units: Vec<u16> = name
                    .chunks_exact(2)
                    .map(|pair| u16::from_be_bytes([pair[0], pair[1]]))
                    .collect();
                String::from_utf16_lossy(&units)
            }
            false => name.iter().map(|&byte| byte as char).collect(),
        };
        // A name ends with the number of its version
        let name = name.split(';').next().unwrap_or("").to_string();
        found.push(Record {
            name: name.trim_end_matches('.').to_string(),
            is_folder: record[25] & 0x02 != 0,
            sector: number(2),
            size: number(10),
        });
    }
    found
}

/// The files of an ISO disk image.
fn iso_files(features: &mut DocumentFeatures, data: &[u8], depth: usize) {
    // The descriptors of the image follow each other from sector 16. The one with long names
    // in two bytes a character is taken if there is one
    let mut root = None;
    for index in 16..48 {
        let Some(descriptor) = data.get(index * 2048..(index + 1) * 2048) else {
            break;
        };
        if &descriptor[1..6] != b"CD001" || descriptor[0] == 255 {
            break;
        }
        let is_wide = descriptor[0] == 2 && descriptor[88..91].starts_with(b"%/");
        if descriptor[0] == 1 && root.is_none() || is_wide {
            let number = |at: usize| {
                u32::from_le_bytes([
                    descriptor[at],
                    descriptor[at + 1],
                    descriptor[at + 2],
                    descriptor[at + 3],
                ]) as usize
            };
            root = Some((number(158), number(166), is_wide));
        }
    }
    let Some((sector, size, is_wide)) = root else {
        features
            .analysis_notes
            .push("the list of files of the disk image could not be read".to_string());
        return;
    };
    let mut waiting = vec![(String::new(), sector, size, 0usize)];
    let mut seen = vec![sector];
    let mut count = 0;
    let mut read_total = 0;
    while let Some((within, sector, size, level)) = waiting.pop() {
        for record in records(data, sector, size, is_wide) {
            let name = format!("{within}{}", record.name);
            if record.is_folder {
                if level < DEEPEST_FOLDER && !seen.contains(&record.sector) {
                    seen.push(record.sector);
                    waiting.push((format!("{name}/"), record.sector, record.size, level + 1));
                }
                continue;
            }
            count += 1;
            features.parts.push(name.clone());
            named(features, &name);
            if count > MOST_FILES || read_total >= LARGEST_TOTAL {
                features.analysis_notes.push(format!(
                    "{name} was not read: the limit of the disk image is reached"
                ));
                continue;
            }
            let from = record.sector.saturating_mul(2048);
            let rest = data.get(from..).unwrap_or(&[]);
            let bytes = &rest[..record.size.min(rest.len()).min(LARGEST_FILE)];
            if record.size > LARGEST_FILE {
                features.analysis_notes.push(format!(
                    "{name} has {} bytes: the first {LARGEST_FILE} were read",
                    record.size
                ));
            }
            read_total += bytes.len();
            file(features, &name, bytes, depth);
        }
    }
}

/// Looks into an archive or disk image.
pub fn examine(data: &[u8]) -> DocumentFeatures {
    examine_inside(data, 0)
}

/// Looks into an archive or disk image that is `depth` documents deep inside another.
pub fn examine_inside(data: &[u8], depth: usize) -> DocumentFeatures {
    let mut features = DocumentFeatures::default();
    // A ZIP file is read from its end, so it stays one with other bytes before it
    let kind = kind(data)
        .or_else(|| zip::has_directory(data).then_some("ZIP archive"))
        .unwrap_or("archive");
    features.description = kind.to_string();
    if kind.ends_with("disk image") {
        features.found(
            "disk_image",
            "A disk image. Windows opens it like a folder, and the files in it do not carry the mark that they came from the internet",
            3,
            kind,
        );
    }
    match kind {
        "ZIP archive" => zip_files(&mut features, data, depth),
        "gzip file" => gzip_file(&mut features, data, depth),
        "ISO disk image" => iso_files(&mut features, data, depth),
        _ => {
            features
                .analysis_notes
                .push(format!("a {kind} is not unpacked: its files were not read"));
            features.search(&data[..data.len().min(LARGEST_FILE)]);
        }
    }
    // A program and a shortcut or script next to each other: one starts the other
    let kinds: Vec<&str> = features
        .embedded
        .iter()
        .map(|embedded| embedded.kind.as_str())
        .collect();
    let has_program = kinds.contains(&"Windows program");
    let has_starter = kinds.contains(&"Windows shortcut") || kinds.contains(&"script");
    if has_program && has_starter && depth == 0 {
        features.found(
            "starter_with_program",
            "A shortcut or script is packed together with a program, as it is when one starts the other",
            2,
            "",
        );
    }
    features
}

#[cfg(test)]
pub mod samples {
    //! Disk images for tests.

    fn both(number: u32) -> Vec<u8> {
        let mut bytes = number.to_le_bytes().to_vec();
        bytes.extend(number.to_be_bytes());
        bytes
    }

    fn record(name: &[u8], sector: u32, size: u32, is_folder: bool) -> Vec<u8> {
        let length = 33 + name.len() + (name.len() + 1) % 2;
        let mut record = vec![length as u8, 0];
        record.extend(both(sector));
        record.extend(both(size));
        record.extend([0u8; 7]);
        record.push(if is_folder { 2 } else { 0 });
        record.extend([0u8; 6]);
        record.push(name.len() as u8);
        record.extend(name);
        record.resize(length, 0);
        record
    }

    /// An ISO image with the given files in its top folder and one folder `DOCS` below it
    /// for the names that start with `DOCS/`. With `wide`, the names are also written in the
    /// long form with two bytes a character.
    pub fn iso(files: &[(&str, &[u8])], wide: bool) -> Vec<u8> {
        let encoded = |name: &str| -> Vec<u8> {
            match wide {
                true => name
                    .encode_utf16()
                    .flat_map(|unit| unit.to_be_bytes())
                    .collect(),
                false => format!("{};1", name.to_ascii_uppercase()).into_bytes(),
            }
        };
        // Sectors: 16 and 17 the descriptors, 18 the end, 19 the top folder, 20 the folder
        // below, the files from 21
        let mut top = record(&[0], 19, 2048, true);
        top.extend(record(&[1], 19, 2048, true));
        let mut below = record(&[0], 20, 2048, true);
        below.extend(record(&[1], 19, 2048, true));
        top.extend(record(&encoded("DOCS"), 20, 2048, true));
        let mut sector = 21;
        let mut content = Vec::new();
        for (name, bytes) in files {
            match name.strip_prefix("DOCS/") {
                Some(name) => {
                    below.extend(record(&encoded(name), sector, bytes.len() as u32, false))
                }
                None => top.extend(record(&encoded(name), sector, bytes.len() as u32, false)),
            }
            content.extend(*bytes);
            content.resize(content.len().div_ceil(2048) * 2048, 0);
            sector += bytes.len().div_ceil(2048).max(1) as u32;
            if bytes.is_empty() {
                content.extend([0u8; 2048]);
            }
        }
        let descriptor = |kind: u8| {
            let mut descriptor = vec![kind];
            descriptor.extend(b"CD001\x01");
            descriptor.resize(88, 0);
            if kind == 2 {
                descriptor.extend(b"%/E");
            }
            descriptor.resize(156, 0);
            descriptor.extend(record(&[0], 19, 2048, true));
            descriptor.resize(2048, 0);
            descriptor
        };
        let mut data = vec![0u8; 16 * 2048];
        data.extend(descriptor(1));
        data.extend(descriptor(if wide { 2 } else { 1 }));
        let mut end = vec![255u8];
        end.extend(b"CD001\x01");
        end.resize(2048, 0);
        data.extend(end);
        top.resize(2048, 0);
        below.resize(2048, 0);
        data.extend(top);
        data.extend(below);
        data.extend(content);
        data
    }
}

#[cfg(test)]
mod tests {
    use super::samples::iso;
    use super::*;
    use crate::zip::samples::zip;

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

    #[test]
    fn the_files_of_a_zip_archive_are_examined() {
        let rels = crate::ooxml::samples::relationship(
            "attachedTemplate",
            "https://example.test/t.dotm",
            true,
        );
        let document = crate::ooxml::samples::word("", &[("word/_rels/settings.xml.rels", &rels)]);
        let data = zip(
            &[
                ("docs/", b""),
                ("docs/order.docx", &document),
                ("docs/notes.txt", b"see https://example.test/notes"),
                ("invoice.pdf.exe", b"MZ\x90\x00program"),
            ],
            true,
        );
        let features = examine(&data);
        assert_eq!(features.description, "ZIP archive");
        assert_eq!(
            ids(&features),
            [
                "remote_template",
                "risky_file_inside",
                "misleading_name",
                "embedded_program"
            ]
        );
        assert_eq!(
            evidence(&features, "remote_template"),
            ["docs/order.docx: word/_rels/settings.xml.rels: https://example.test/t.dotm"]
        );
        assert_eq!(
            features.parts,
            ["docs/order.docx", "docs/notes.txt", "invoice.pdf.exe"]
        );
        assert_eq!(features.embedded.len(), 3);
        assert!(features.text.contains("https://example.test/notes"));

        // A plain archive
        let plain = examine(&zip(&[("a.txt", b"hello"), ("b.csv", b"1,2")], false));
        assert_eq!(ids(&plain), Vec::<&str>::new());
    }

    #[test]
    fn protected_files_are_told_by_their_names() {
        let mut data = zip(&[("scan.js", b"secret bytes")], false);
        // The mark for a protected file, in the entry and in the list
        data[6] |= 1;
        let list = data
            .windows(4)
            .position(|bytes| bytes == b"PK\x01\x02")
            .unwrap();
        data[list + 8] |= 1;
        let features = examine(&data);
        assert_eq!(ids(&features), ["risky_file_inside", "encrypted_archive"]);
        assert!(features.embedded.is_empty());
        assert_eq!(features.parts, ["scan.js"]);
    }

    #[test]
    fn the_files_of_a_disk_image_are_examined() {
        let shortcut = crate::lnk::samples::shortcut(
            "C:\\Windows\\System32\\cmd.exe",
            "/c start payload.exe",
            "",
            7,
        );
        for wide in [false, true] {
            let data = iso(
                &[
                    ("Invoice.lnk", &shortcut),
                    ("payload.exe", b"MZ\x90\x00program"),
                    ("DOCS/readme.txt", b"hello"),
                ],
                wide,
            );
            assert!(is_iso(&data));
            let features = examine(&data);
            assert_eq!(features.description, "ISO disk image");
            assert_eq!(
                ids(&features),
                [
                    "disk_image",
                    "risky_file_inside",
                    "embedded_shortcut",
                    "lnk_runs_command",
                    "lnk_window_minimized",
                    "embedded_program",
                    "starter_with_program"
                ],
                "wide {wide}"
            );
            let mut parts = features.parts.clone();
            parts.sort();
            match wide {
                true => assert_eq!(parts, ["DOCS/readme.txt", "Invoice.lnk", "payload.exe"]),
                false => assert_eq!(parts, ["DOCS/README.TXT", "INVOICE.LNK", "PAYLOAD.EXE"]),
            }
            assert_eq!(evidence(&features, "risky_file_inside").len(), 2);
            let program = features
                .embedded
                .iter()
                .find(|embedded| embedded.kind == "Windows program")
                .unwrap();
            assert_eq!(program.size, 11);
        }
    }

    #[test]
    fn a_gzip_file_is_unpacked() {
        let mut data = vec![0x1f, 0x8b, 0x08, 0x08, 0, 0, 0, 0, 0, 3];
        data.extend(b"update.js\0");
        data.extend(miniz_oxide::deflate::compress_to_vec(
            b"var shell = new ActiveXObject('WScript.Shell');",
            6,
        ));
        data.extend([0u8; 8]);
        let features = examine(&data);
        assert_eq!(features.description, "gzip file");
        assert_eq!(
            ids(&features),
            [
                "risky_file_inside",
                "embedded_script",
                "script_runs_program"
            ]
        );
        assert_eq!(features.embedded[0].name, "update.js");
        assert_eq!(
            features.indicators[2].evidence,
            ["update.js: the script: WScript.Shell"]
        );
    }

    #[test]
    fn other_archives_are_named_and_broken_ones_do_no_harm() {
        let features = examine(b"Rar!\x1a\x07\x01\x00 and the rest");
        assert_eq!(features.description, "RAR archive");
        assert_eq!(
            features.analysis_notes,
            ["a RAR archive is not unpacked: its files were not read"]
        );
        let features = examine(b"vhdxfile and the rest");
        assert_eq!(ids(&features), ["disk_image"]);
        assert_eq!(kind(b"plain text"), None);

        let good = iso(&[("a.exe", b"MZ\x90\x00"), ("DOCS/b.txt", b"hello")], true);
        for length in (0..good.len()).step_by(211) {
            examine(&good[..length]);
        }
        for at in (16 * 2048..20 * 2048 + 200).step_by(7) {
            let mut bad = good.clone();
            bad[at] ^= 0xff;
            examine(&bad);
        }
        // A folder that holds itself
        let mut circle = good.clone();
        let top = 19 * 2048;
        let at = circle[top..]
            .windows(4)
            .position(|bytes| bytes == [0, b'D', 0, b'O'])
            .unwrap();
        circle[top + at - 31..top + at - 27].copy_from_slice(&19u32.to_le_bytes());
        examine(&circle);
    }

    #[test]
    fn a_protected_archive_opens_with_a_word_of_the_message() {
        let data: &[u8] = include_bytes!("../tests/data/protected_aes_256.zip");
        let features = examine(data);
        assert_eq!(ids(&features), ["encrypted_archive"]);
        assert!(features.embedded.is_empty());

        let _named = crate::crypt::name(vec![], vec!["open".to_string(), "Sesame42!".to_string()]);
        let features = examine(data);
        assert_eq!(ids(&features), ["password_in_message"]);
        assert_eq!(
            evidence(&features, "password_in_message"),
            ["the archive opens with Sesame42!"]
        );
        assert_eq!(features.embedded.len(), 1);
        assert_eq!(features.embedded[0].name, "note.txt");
        assert!(features.text.contains("A harmless file for the tests"));
    }
}
