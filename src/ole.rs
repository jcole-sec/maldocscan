//! Looks at the older Office files (`.doc`, `.xls`, `.ppt`) and other OLE files.
//!
//! An OLE file holds storages and streams. What is searched: VBA macros, the sheets and names
//! of a workbook, the fields of a Word document, embedded objects and their classes, the
//! attachments of an Outlook message, and documents that are inside the file.

use crate::cells::Book;
use crate::cfb;
use crate::document::{kind_of, wide_text, DocumentFeatures};
use crate::xlm::Value;
use crate::xlsb::packed_number;
use crate::{
    archive, crypt, filters, html, keywords, lnk, mime, onenote, ooxml, rtf, vba, xlm, zip,
};

/// The largest stream that is read.
const LARGEST_STREAM: usize = 32 << 20;
/// The most bytes of all streams that are read together.
const LARGEST_TOTAL: usize = 128 << 20;
/// How many storages and streams are listed in the report.
const MOST_PARTS_LISTED: usize = 500;
/// How deep documents inside documents are looked into.
const DEEPEST: usize = 3;

const EQUATION: &str =
    "An Equation Editor object, which the exploits of CVE-2017-11882 and CVE-2018-0802 use";
const LOADS_CODE: &str =
    "An object of a class that exploits use to load and run code from an address";
const ENCRYPTED: &str =
    "The file is protected with a password, so its content was not read. Files are sent this way to get past scanners";

/// Classes of objects that say something on the risk of a file: the class identifier, the
/// indicator, what it says and its weight.
const CLASSES: &[(&str, &str, &str, i64)] = &[
    (
        "0002CE02-0000-0000-C000-000000000046",
        "equation_editor",
        EQUATION,
        9,
    ),
    (
        "00000300-0000-0000-C000-000000000046",
        "ole_link",
        "An OLE link object, which loads content from an address when the file is opened, as the exploit of CVE-2017-0199 does",
        5,
    ),
    (
        "ECABB0C7-7F19-11D2-978E-0000F8757E2A",
        "exploit_moniker",
        LOADS_CODE,
        6,
    ),
    (
        "ECABAFC6-7F19-11D2-978E-0000F8757E2A",
        "exploit_moniker",
        LOADS_CODE,
        6,
    ),
    (
        "06290BD3-48AA-11D2-8432-006008C3FBFC",
        "exploit_moniker",
        LOADS_CODE,
        6,
    ),
    (
        "3050F4D8-98B5-11CF-BB82-00AA00BDCE0B",
        "exploit_moniker",
        LOADS_CODE,
        6,
    ),
    (
        "000C1084-0000-0000-C000-000000000046",
        "installer_package",
        "A Windows Installer package, which runs programs when it is opened",
        6,
    ),
];

/// Endings of attachments that run when they are opened.
pub const RUNNING_ENDINGS: &[&str] = &[
    "exe", "scr", "com", "pif", "cpl", "js", "jse", "vbs", "vbe", "wsf", "wsh", "hta", "lnk",
    "bat", "cmd", "ps1", "jar", "msi", "chm", "iso", "img", "vhd", "vhdx", "url", "reg", "dll",
];

/// Looks into a document that is inside another, `depth` documents deep. `None` if the bytes
/// are not a document that is read, or if it is too deep inside.
pub fn inside(bytes: &[u8], depth: usize) -> Option<DocumentFeatures> {
    if depth >= DEEPEST {
        return None;
    }
    match kind_of(bytes) {
        "RTF" => Some(rtf::examine_inside(bytes, depth + 1)),
        "OLE file" => Some(examine_inside(bytes, depth + 1)),
        "OneNote section" => Some(onenote::examine_inside(bytes, depth + 1)),
        "ZIP file" if ooxml::is_document(&zip::entries(bytes)) => {
            Some(ooxml::examine_inside(bytes, depth + 1))
        }
        _ if archive::kind(bytes).is_some() => Some(archive::examine_inside(bytes, depth + 1)),
        "PDF" => Some(pdf(bytes, depth)),
        "Windows shortcut" => Some(lnk::examine(bytes)),
        "HTML application" | "script" | "markup text" if html::is_page(bytes) => {
            Some(html::examine_inside(bytes, depth + 1))
        }
        _ if ooxml::is_flat(bytes) => Some(ooxml::examine_flat(bytes, depth + 1)),
        _ if mime::is_message(bytes) => Some(mime::examine_inside(bytes, depth + 1)),
        "script" | "HTML application" => Some(crate::script::examine(bytes)),
        _ => None,
    }
}

/// Looks at a file that is attached to a message or packed into an archive, as `inside`
/// does, and reads it as a ZIP file as well if it ends as one: a ZIP file is read from its
/// end, so one with other bytes before it is still one. This is for whole files only. A
/// stream of an OLE file can hold a ZIP file among other data, as the table stream of a
/// Word file holds its theme, and is no ZIP file for that.
pub fn inside_file(bytes: &[u8], depth: usize) -> Option<DocumentFeatures> {
    if let Some(found) = inside(bytes, depth) {
        return Some(found);
    }
    if depth >= DEEPEST || kind_of(bytes) == "picture" || !zip::has_directory(bytes) {
        return None;
    }
    match ooxml::is_document(&zip::entries(bytes)) {
        true => Some(ooxml::examine_inside(bytes, depth + 1)),
        false => Some(archive::examine_inside(bytes, depth + 1)),
    }
}

/// Looks at the files that are embedded in a PDF, which is `depth` documents deep inside
/// another.
pub fn pdf_attachments(
    attachments: &[crate::objects::Attachment],
    depth: usize,
) -> DocumentFeatures {
    let mut features = DocumentFeatures {
        description: "Files embedded in the PDF".to_string(),
        ..DocumentFeatures::default()
    };
    for attachment in attachments {
        features.parts.push(attachment.name.clone());
        archive::named(&mut features, &attachment.name);
        archive::file(&mut features, &attachment.name, &attachment.bytes, depth);
    }
    features
}

/// Looks at a PDF that is inside another file. What the PDF is scored as is one indicator.
pub fn pdf(bytes: &[u8], depth: usize) -> DocumentFeatures {
    let found = crate::pdf_features(bytes);
    let triage = crate::score_risk(&found);
    let mut features =
        crate::pdf_contents(&found, depth + 1).unwrap_or_else(|| pdf_attachments(&[], depth + 1));
    let weight = match triage.severity.as_str() {
        "high" => 8,
        "medium" => 4,
        "low" => 1,
        _ => 0,
    };
    if weight > 0 {
        let reasons: Vec<&str> = triage.reasons.iter().take(3).map(String::as_str).collect();
        features.found(
            "risky_pdf",
            "A PDF inside the file has indicators of its own",
            weight,
            &format!(
                "{} (score {}): {}",
                triage.severity,
                triage.score,
                reasons.join("; ")
            ),
        );
    }
    for url in &found.urls {
        features.text.push_str(url);
        features.text.push('\n');
    }
    features
}

fn u16_at(data: &[u8], at: usize) -> Option<usize> {
    Some(u16::from_le_bytes(data.get(at..at + 2)?.try_into().ok()?) as usize)
}

fn u32_at(data: &[u8], at: usize) -> Option<usize> {
    Some(u32::from_le_bytes(data.get(at..at + 4)?.try_into().ok()?) as usize)
}

/// Notes what the class of a storage says.
fn class(features: &mut DocumentFeatures, place: &str, class: &[u8; 16]) {
    let name = cfb::class_name(class);
    for known in CLASSES.iter().filter(|known| known.0 == name) {
        features.found(
            known.1,
            known.2,
            known.3,
            &format!("{place}: class identifier {name}"),
        );
    }
}

/// What the streams of the file say it is.
fn description(file: &cfb::File) -> &'static str {
    let has = |name: &str| file.stream(name).is_some();
    if has("EncryptedPackage") {
        "Office file protected with a password"
    } else if has("WordDocument") {
        "Word document (97-2003)"
    } else if has("Workbook") || has("Book") {
        "Excel workbook (97-2003)"
    } else if has("PowerPoint Document") {
        "PowerPoint presentation (97-2003)"
    } else if has("VisioDocument") {
        "Visio drawing"
    } else if has("__properties_version1.0") {
        "Outlook message"
    } else if cfb::class_name(&file.class) == "000C1084-0000-0000-C000-000000000046" {
        "Windows Installer package"
    } else if has("VBA/dir") {
        "VBA project"
    } else {
        "OLE file"
    }
}

/// The fields of a Word document. In the text a field starts with the byte 0x13, and its
/// instruction ends at 0x14 or 0x15. The text is written with one or with two bytes for a
/// character.
fn word(features: &mut DocumentFeatures, bytes: &[u8]) {
    if u16_at(bytes, 10).is_some_and(|flags| flags & 0x0100 != 0) {
        features.found("encrypted", ENCRYPTED, 2, "WordDocument");
    }
    for width in [1, 2] {
        let mut at = 0;
        while at + width <= bytes.len() {
            let character = |at: usize| match width {
                1 => bytes.get(at).map(|&byte| byte as u32),
                _ => u16_at(bytes, at).map(|unit| unit as u32),
            };
            if character(at) != Some(0x13) {
                at += 1;
                continue;
            }
            // The instruction, with the fields inside it
            let mut instruction = String::new();
            let mut depth = 0;
            let mut next = at + width;
            let mut ended = false;
            while let Some(code) = character(next).filter(|_| instruction.len() < 2000) {
                next += width;
                match code {
                    0x13 => depth += 1,
                    0x14 if depth == 0 => ended = true,
                    0x15 if depth == 0 => ended = true,
                    0x14 => {}
                    0x15 => depth -= 1,
                    0x09 | 0x0d | 0x20..=0x7e => instruction.push(code as u8 as char),
                    _ => break,
                }
                if ended {
                    break;
                }
            }
            if ended && instruction.trim().len() >= 3 {
                features.field("WordDocument", &instruction);
                at = next;
            } else {
                at += 1;
            }
        }
    }
}

/// Text of a workbook: `count` characters, with one or two bytes each as its first byte says.
fn characters(data: &[u8], count: usize, has_flags: bool) -> String {
    let (wide, data) = match has_flags {
        true => (
            data.first().is_some_and(|flags| flags & 1 != 0),
            data.get(1..).unwrap_or(&[]),
        ),
        false => (false, data),
    };
    match wide {
        true => {
            let units: Vec<u16> = data
                .chunks_exact(2)
                .take(count)
                .map(|pair| u16::from_le_bytes([pair[0], pair[1]]))
                .collect();
            String::from_utf16_lossy(&units)
        }
        false => data.iter().take(count).map(|&byte| byte as char).collect(),
    }
}

/// The properties with the given numbers in a stream of properties, as [MS-OLEPS] has them.
fn properties<'a>(stream: &[u8], names: &[(u32, &'a str)]) -> Vec<(&'a str, String)> {
    let number = |at: usize| -> Option<usize> {
        let bytes = stream.get(at..at.checked_add(4)?)?;
        Some(u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]) as usize)
    };
    let mut found = Vec::new();
    let read = || -> Option<Vec<(usize, usize)>> {
        // The first set of properties: where it is, and where each of its properties is
        let set = number(44)?;
        let count = number(set.checked_add(4)?)?.min(200);
        (0..count)
            .map(|at| {
                let entry = set + 8 + at * 8;
                Some((number(entry)?, set.checked_add(number(entry + 4)?)?))
            })
            .collect()
    };
    let Some(listed) = read() else {
        return found;
    };
    let place = |id: usize| {
        listed
            .iter()
            .find(|entry| entry.0 == id)
            .map(|entry| entry.1)
    };
    // The code page in which the texts are written
    let code_page = place(1)
        .and_then(|at| number(at + 4))
        .map_or(1252, |page| page & 0xffff);
    for (id, name) in names {
        let value = (|| {
            let at = place(*id as usize)?;
            match number(at)? & 0xffff {
                // A text of one byte or more a character
                30 => {
                    let length = number(at + 4)?.min(4096);
                    let bytes = stream.get(at + 8..(at + 8).checked_add(length)?)?;
                    let bytes = bytes.split(|byte| *byte == 0).next()?;
                    Some(match code_page {
                        65001 => String::from_utf8_lossy(bytes).into_owned(),
                        1200 => characters_wide(bytes),
                        _ => characters(bytes, bytes.len(), false),
                    })
                }
                // A text of two bytes a character
                31 => {
                    let length = number(at + 4)?.min(4096);
                    let bytes = stream.get(at + 8..(at + 8).checked_add(length * 2)?)?;
                    Some(characters_wide(bytes).trim_end_matches('\0').to_string())
                }
                // A time, in steps of 100 nanoseconds since 1601
                64 => {
                    let ticks = number(at + 4)? as u64 | (number(at + 8)? as u64) << 32;
                    let seconds = (ticks / 10_000_000) as i64 - 11_644_473_600;
                    let time = chrono::DateTime::from_timestamp(seconds, 0)?;
                    (ticks > 0).then(|| time.format("%Y-%m-%dT%H:%M:%SZ").to_string())
                }
                _ => None,
            }
        })();
        if let Some(value) = value {
            found.push((*name, value));
        }
    }
    found
}

/// Text of two bytes a character.
fn characters_wide(bytes: &[u8]) -> String {
    let units: Vec<u16> = bytes
        .chunks_exact(2)
        .map(|pair| u16::from_le_bytes([pair[0], pair[1]]))
        .collect();
    String::from_utf16_lossy(&units)
}

/// Notes that a part of the file was decrypted, and with what.
fn decrypted(features: &mut DocumentFeatures, path: &str, opened: &crypt::Opened) {
    if opened.is_default() {
        features.found(
            "default_password",
            "The file is encrypted with the password that Excel tries by itself (VelvetSweatshop): it opens without asking, while scanners see encrypted bytes. It was decrypted and read",
            4,
            path,
        );
    } else if crypt::is_named(&opened.password) {
        features.found(
            "password_in_message",
            "A protected file opens with a password that the message names. Files are sent this way, with the password next to them, to get past scanners. It was decrypted and read",
            4,
            &format!("{path} opens with {}", opened.password),
        );
    } else {
        features.found(
            "decrypted",
            "The file is protected with a password that was given. It was decrypted and read. Files are sent this way to get past scanners",
            2,
            path,
        );
    }
}

/// Looks at a workbook stream, which is decrypted first if its password is known.
fn workbook(features: &mut DocumentFeatures, path: &str, bytes: &[u8]) {
    match crypt::workbook(bytes) {
        Some(opened) => {
            decrypted(features, path, &opened);
            features.search(&opened.bytes);
            features.embed(&format!("{path} (decrypted)"), &opened.bytes);
            workbook_records(features, path, &opened.bytes, true);
        }
        None => workbook_records(features, path, bytes, false),
    }
}

/// The records of a workbook stream: its sheets, the names that start macros, DDE links.
/// `opened` says that the stream was decrypted.
fn workbook_records(features: &mut DocumentFeatures, path: &str, bytes: &[u8], opened: bool) {
    let mut at = 0;
    let mut newer = true;
    let mut sheets: Vec<String> = Vec::new();
    let mut sheet = 0;
    let mut macro_sheet: Option<String> = None;
    // The cells of all sheets, to work out what the macros build
    let mut book = Book::default();
    let mut page: Option<usize> = None;
    let mut shared: Vec<&[u8]> = Vec::new();
    let mut before = 0;
    let mut awaits_text: Option<(usize, u32, u32)> = None;
    while let (Some(id), Some(length)) = (u16_at(bytes, at), u16_at(bytes, at + 2)) {
        let Some(data) = bytes.get(at + 4..at + 4 + length) else {
            break;
        };
        // The row and the column that most records of a cell start with
        let place = page.filter(|_| newer && data.len() >= 6).map(|page| {
            (
                page,
                data[0] as u32 | (data[1] as u32) << 8,
                data[2] as u32 | (data[3] as u32) << 8,
            )
        });
        match id {
            // The texts that cells share, which go on in the records that follow
            0x00fc if newer => shared = vec![data],
            0x003c if before == 0x00fc => shared.push(data),
            // A cell with a shared text, with a text of its own, with a number
            0x00fd if data.len() >= 10 => {
                if let (Some(place), Some(number)) = (place, u32_at(data, 6)) {
                    book.shares(place, number);
                }
            }
            0x0204 if data.len() >= 9 => {
                if let Some(place) = place {
                    let count = u16_at(data, 6).unwrap_or(0);
                    book.value(place, Value::Text(characters(&data[8..], count, true)));
                }
            }
            0x0203 if data.len() >= 14 => {
                if let Some(place) = place {
                    let number = f64::from_le_bytes(data[6..14].try_into().expect("eight bytes"));
                    book.value(place, Value::Number(number));
                }
            }
            0x027e if data.len() >= 10 => {
                if let (Some(place), Some(packed)) = (place, u32_at(data, 6)) {
                    book.value(place, Value::Number(packed_number(packed as u32)));
                }
            }
            // Several numbers in one row: the first column, then a format and a number each
            0x00bd => {
                if let Some((page, row, first)) = place {
                    let numbers = data[4..data.len() - 2].chunks_exact(6);
                    for (index, number) in numbers.enumerate() {
                        let packed =
                            u32::from_le_bytes([number[2], number[3], number[4], number[5]]);
                        book.value(
                            (page, row, first + index as u32),
                            Value::Number(packed_number(packed)),
                        );
                    }
                }
            }
            // The text that the formula before it gave when the file was saved
            0x0207 if data.len() >= 3 => {
                if let Some(place) = awaits_text.take() {
                    let count = u16_at(data, 0).unwrap_or(0);
                    book.value(place, Value::Text(characters(&data[2..], count, true)));
                }
            }
            // The links to sheets: the book, the first and the last sheet of each
            0x0017 if newer => {
                for link in data.get(2..).unwrap_or(&[]).chunks_exact(6) {
                    book.link(u16::from_le_bytes([link[2], link[3]]) as usize);
                }
            }
            0x0809 if at == 0 => newer = u16_at(data, 0) == Some(0x0600),
            // The start of a sheet. The sheets follow in the order in which they are listed
            0x0809 => {
                let listed = sheets.get(sheet).cloned();
                sheet += 1;
                let is_macro = u16_at(data, 2) == Some(0x0040);
                let label = listed.clone().unwrap_or(format!("sheet {sheet}"));
                page = Some(book.sheet(&label, listed.as_deref().unwrap_or(""), is_macro, true));
                macro_sheet = match is_macro {
                    true => Some(listed.unwrap_or(format!("macro sheet {sheet}"))),
                    false => None,
                };
            }
            // The value that a formula gave when the file was saved
            0x0006 if newer && macro_sheet.is_none() && data.len() >= 22 => {
                if let Some(place) = place {
                    awaits_text = formula_value(&mut book, place, data);
                }
            }
            // A formula of an Excel 4.0 macro: where it is, its result, the tokens
            0x0006 if newer && macro_sheet.is_some() && data.len() >= 22 => {
                let length = u16_at(data, 20).unwrap_or(0);
                let tokens = data.get(22..22 + length).unwrap_or(&data[22..]);
                let label = format!(
                    "{} R{}C{}",
                    macro_sheet.as_deref().unwrap_or(""),
                    u16_at(data, 0).unwrap_or(0) + 1,
                    u16_at(data, 2).unwrap_or(0) + 1
                );
                let formula = xlm::token_formula(features, &label, tokens, false);
                if let Some(place) = place {
                    awaits_text = formula_value(&mut book, place, data);
                    if let Some(formula) = formula {
                        book.formula(place, formula);
                    }
                }
            }
            0x002f if !opened => {
                features.found("encrypted", ENCRYPTED, 2, path);
                break;
            }
            // A sheet: how it is shown, what it is, its name
            0x0085 if data.len() >= 7 => {
                let name = characters(&data[7..], data[6] as usize, newer);
                sheets.push(name.clone());
                book.list(&name, "");
                if data[5] == 1 {
                    features.found(
                        "excel4_macros",
                        "The workbook has Excel 4.0 macro sheets, an old kind of macro that scanners often miss",
                        5,
                        &name,
                    );
                }
                let state = match data[4] & 3 {
                    1 => "hidden",
                    2 => "veryHidden",
                    _ => "",
                };
                if !state.is_empty() {
                    features.found(
                        "hidden_sheet",
                        "A sheet is hidden",
                        1,
                        &format!("{name} ({state})"),
                    );
                }
            }
            // A defined name. The names that Excel knows are written as a number
            0x0018 if newer && data.len() >= 16 => {
                let built_in = data[0] & 0x20 != 0;
                let count = data[3] as usize;
                let name = match (built_in, count, data[15]) {
                    (true, 1, 1) => "auto_open".to_string(),
                    (true, 1, 2) => "auto_close".to_string(),
                    (true, 1, 10) => "auto_activate".to_string(),
                    (true, 1, 11) => "auto_deactivate".to_string(),
                    (true, ..) => String::new(),
                    (false, ..) => characters(&data[14..], count, true).to_ascii_lowercase(),
                };
                // What the name stands for is a formula after the name
                let wide = data.get(14).is_some_and(|flags| flags & 1 != 0);
                let start = 15 + count * if wide { 2 } else { 1 };
                let meaning = data
                    .get(start..start + u16_at(data, 4).unwrap_or(0))
                    .filter(|tokens| !tokens.is_empty())
                    .and_then(|tokens| {
                        xlm::token_formula(&mut DocumentFeatures::default(), "", tokens, false)
                    });
                book.name(&name, meaning);
                if [
                    "auto_open",
                    "auto_close",
                    "auto_activate",
                    "auto_deactivate",
                ]
                .iter()
                .any(|auto| name.contains(auto))
                {
                    features.found(
                        "auto_start_name",
                        "A defined name runs a macro when the workbook is opened or closed",
                        4,
                        &name,
                    );
                }
            }
            // A link to outside the workbook. A DDE link names a program and what it is told
            0x01ae if newer && data.len() >= 6 => {
                let count = u16_at(data, 2).unwrap_or(0);
                if (1..=255).contains(&count) {
                    let link = characters(&data[4..], count, true);
                    if let Some((program, topic)) = link.split_once('\u{3}') {
                        features.found(
                            "dde_link",
                            "A DDE link, which can start a program when the file is opened",
                            6,
                            &format!("{path}: {program}|{topic}"),
                        );
                    }
                }
            }
            _ => {}
        }
        if id != 0x003c {
            before = id;
        }
        at += 4 + length;
    }
    for text in shared_texts(&shared) {
        book.text(text);
    }
    book.finish(features);
}

/// Notes the value that the record of a formula gives for its cell. A value that is text
/// is in the record that follows: then the cell is given back, which awaits it.
fn formula_value(
    book: &mut Book,
    place: (usize, u32, u32),
    data: &[u8],
) -> Option<(usize, u32, u32)> {
    let value = &data[6..14];
    if value[6..] != [0xff, 0xff] {
        let number = f64::from_le_bytes(value.try_into().expect("eight bytes"));
        book.value(place, Value::Number(number));
    } else if value[0] == 1 {
        book.value(place, Value::Bool(value[2] != 0));
    } else if value[0] == 0 {
        return Some(place);
    }
    None
}

/// The texts that the cells of a workbook share. They are in one record and in those that
/// continue it. A text can go on in the next record, where its characters start anew with
/// the byte that says whether they have one or two bytes.
fn shared_texts(records: &[&[u8]]) -> Vec<String> {
    const MOST: usize = 400_000;
    let mut texts = Vec::new();
    let (mut record, mut at) = (0, 8);
    // The next bytes, which are in one record
    let bytes = |record: &mut usize, at: &mut usize, count: usize| -> Option<&[u8]> {
        if records.get(*record)?.len() <= *at {
            *record += 1;
            *at = 0;
        }
        let found = records.get(*record)?.get(*at..*at + count)?;
        *at += count;
        Some(found)
    };
    while texts.len() < MOST {
        let Some(head) = bytes(&mut record, &mut at, 3) else {
            break;
        };
        let mut left = u16::from_le_bytes([head[0], head[1]]) as usize;
        let flags = head[2];
        let mut wide = flags & 1 != 0;
        // After the head: how many runs of formats, and how much other data, follow the text
        let runs = match flags & 8 != 0 {
            true => bytes(&mut record, &mut at, 2)
                .map(|two| u16::from_le_bytes([two[0], two[1]]) as usize),
            false => Some(0),
        };
        let more = match flags & 4 != 0 {
            true => bytes(&mut record, &mut at, 4)
                .map(|four| u32::from_le_bytes([four[0], four[1], four[2], four[3]]) as usize),
            false => Some(0),
        };
        let (Some(runs), Some(more)) = (runs, more) else {
            break;
        };
        let mut units: Vec<u16> = Vec::new();
        while left > 0 {
            let Some(here) = records.get(record) else {
                return texts;
            };
            if here.len() <= at {
                // The text goes on in the next record
                record += 1;
                let Some(&flags) = records.get(record).and_then(|next| next.first()) else {
                    return texts;
                };
                wide = flags & 1 != 0;
                at = 1;
                continue;
            }
            let size = if wide { 2 } else { 1 };
            let count = left.min((here.len() - at) / size);
            if count == 0 {
                return texts;
            }
            let piece = &here[at..at + count * size];
            match wide {
                true => units.extend(
                    piece
                        .chunks_exact(2)
                        .map(|pair| u16::from_le_bytes([pair[0], pair[1]])),
                ),
                false => units.extend(piece.iter().map(|&byte| byte as u16)),
            }
            at += count * size;
            left -= count;
        }
        texts.push(String::from_utf16_lossy(&units));
        // What follows the text can go over the end of a record
        let mut skip = runs * 4 + more;
        while skip > 0 {
            let Some(here) = records.get(record) else {
                return texts;
            };
            let step = skip.min(here.len().saturating_sub(at));
            at += step;
            skip -= step;
            if skip > 0 {
                record += 1;
                at = 0;
            }
        }
    }
    texts
}

/// The objects and the VBA project of a presentation. They are OLE files that are kept packed
/// in records of the stream.
fn presentation(features: &mut DocumentFeatures, path: &str, bytes: &[u8], depth: usize) {
    let mut at = 0;
    let mut number = 0;
    while let (Some(start), Some(kind), Some(length)) = (
        u16_at(bytes, at),
        u16_at(bytes, at + 2),
        u32_at(bytes, at + 4),
    ) {
        at += 8;
        if start & 0x0f == 0x0f {
            continue; // a record that holds records: they follow
        }
        let data = bytes.get(at..at.saturating_add(length)).unwrap_or(&[]);
        at = at.saturating_add(length);
        if kind != 0x1011 {
            continue;
        }
        number += 1;
        let is_packed = start >> 4 == 1;
        let unpacked = match is_packed {
            true => data
                .get(4..)
                .and_then(|packed| filters::inflate(packed, LARGEST_STREAM, true))
                .unwrap_or_default(),
            false => data.to_vec(),
        };
        let place = format!("{path}: object {number}");
        if unpacked.is_empty() {
            features
                .analysis_notes
                .push(format!("{place} could not be unpacked"));
        } else if let Some(inner) = inside(&unpacked, depth) {
            features.absorb(inner, &place);
        }
    }
}

/// The name of the attachment of a message whose data is in the storage `storage`.
fn attachment_name(file: &cfb::File, storage: &str) -> String {
    for (property, is_wide) in [
        ("3707001F", true),
        ("3707001E", false),
        ("3704001F", true),
        ("3704001E", false),
    ] {
        let Some(entry) = file.stream(&format!("{storage}/__substg1.0_{property}")) else {
            continue;
        };
        let bytes = file.read(entry, 2048);
        let name = match is_wide {
            true => {
                let units: Vec<u16> = bytes
                    .chunks_exact(2)
                    .map(|pair| u16::from_le_bytes([pair[0], pair[1]]))
                    .collect();
                String::from_utf16_lossy(&units)
            }
            false => characters(&bytes, bytes.len(), false),
        };
        let name = name.trim_matches(['\0', ' ']).to_string();
        if !name.is_empty() {
            return name;
        }
    }
    storage.to_string()
}

/// Looks at an OLE file.
pub fn examine(data: &[u8]) -> DocumentFeatures {
    examine_inside(data, 0)
}

/// Looks at an OLE file that is `depth` documents deep inside another.
pub fn examine_inside(data: &[u8], depth: usize) -> DocumentFeatures {
    let mut features = DocumentFeatures::default();
    let Some(file) = cfb::File::open(data) else {
        features.description = "OLE file".to_string();
        features
            .analysis_notes
            .push("the OLE file could not be read: its start is broken".to_string());
        features.search(data);
        return features;
    };
    features.description = description(&file).to_string();
    features.parts = file
        .entries
        .iter()
        .take(MOST_PARTS_LISTED)
        .map(|entry| entry.path.clone())
        .collect();
    if file.entries.len() > MOST_PARTS_LISTED {
        features.analysis_notes.push(format!(
            "the file has {} storages and streams: the first {MOST_PARTS_LISTED} are listed",
            file.entries.len()
        ));
    }
    class(&mut features, "the file", &file.class);

    // What the file says about itself, in its two streams of properties
    for (stream, names) in [
        (
            "\u{5}SummaryInformation",
            &[
                (2, "title"),
                (3, "subject"),
                (4, "author"),
                (7, "template"),
                (8, "last_modified_by"),
                (9, "revision"),
                (12, "created"),
                (13, "modified"),
                (18, "application"),
            ][..],
        ),
        (
            "\u{5}DocumentSummaryInformation",
            &[(14, "manager"), (15, "company")][..],
        ),
    ] {
        if let Some(entry) = file.stream(stream) {
            for (name, value) in properties(&file.read(entry, 1 << 20), names) {
                features.property(name, &value);
            }
        }
    }

    // An Outlook message often names the password of what is attached to it: the words of
    // its subject and its text are tried on the attachments
    let mut shown = String::new();
    for (property, is_wide) in [
        ("0037001F", true),
        ("0037001E", false),
        ("1000001F", true),
        ("1000001E", false),
        ("10130102", false),
    ] {
        if let Some(entry) = file.stream(&format!("__substg1.0_{property}")) {
            let bytes = file.read(entry, 1 << 20);
            shown.push_str(&match is_wide {
                true => characters_wide(&bytes),
                false => String::from_utf8_lossy(&bytes).into_owned(),
            });
            shown.push('\n');
        }
    }
    let (near, all) = match shown.trim().is_empty() {
        true => (Vec::new(), Vec::new()),
        false => mime::password_words(&mime::without_tags(&shown)),
    };
    let _named = crypt::name(near, all);

    let mut read_total = 0;
    for entry in &file.entries {
        if !entry.is_stream {
            class(&mut features, &entry.path, &entry.class);
            continue;
        }
        let lower = entry.name.to_ascii_lowercase();
        let storage = entry.storage();
        let storage_name = storage.rsplit('/').next().unwrap_or("");

        // A VBA project: its streams are packed, and are read as macros
        if storage_name.eq_ignore_ascii_case("vba") {
            if lower == "dir" {
                vba::examine(&mut features, "", &file, storage);
            }
            continue;
        }
        if lower == "encryptedpackage" {
            // The package of a new Office file, which is read if its password is known
            let info = file
                .stream("EncryptionInfo")
                .map(|info| file.read(info, LARGEST_STREAM))
                .unwrap_or_default();
            match crypt::package(&info, &file.read(entry, LARGEST_STREAM)) {
                Some(opened) => {
                    decrypted(&mut features, &entry.path, &opened);
                    features.embed("decrypted package", &opened.bytes);
                    match inside(&opened.bytes, depth) {
                        Some(inner) => {
                            if !inner.description.is_empty() {
                                features.description =
                                    format!("{}, protected with a password", inner.description);
                            }
                            features.absorb(inner, "decrypted package");
                        }
                        None => features.search(&opened.bytes),
                    }
                }
                None => features.found("encrypted", ENCRYPTED, 2, &entry.path),
            }
            continue;
        }

        if read_total >= LARGEST_TOTAL {
            features.analysis_notes.push(format!(
                "{} was not read: the size limit is reached",
                entry.path
            ));
            continue;
        }
        if entry.size > LARGEST_STREAM as u64 {
            features.analysis_notes.push(format!(
                "{} has {} bytes: the first {LARGEST_STREAM} were read",
                entry.path, entry.size
            ));
        }
        let bytes = file.read(entry, LARGEST_STREAM);
        read_total += bytes.len();
        features.search(&bytes);

        match lower.as_str() {
            "worddocument" if storage.is_empty() => word(&mut features, &bytes),
            "workbook" | "book" => workbook(&mut features, &entry.path, &bytes),
            "powerpoint document" => presentation(&mut features, &entry.path, &bytes, depth),
            "equation native" => features.found("equation_editor", EQUATION, 9, &entry.path),
            "\u{1}compobj" => {
                // The name of the class of an object
                let names = keywords::readable_text(&bytes, 6);
                if names.to_ascii_lowercase().contains("equation") {
                    features.found("equation_editor", EQUATION, 9, &entry.path);
                }
            }
            "\u{1}ole" => {
                // What a linked object is linked to
                let links = format!(
                    "{}{}",
                    keywords::readable_text(&bytes, 6),
                    wide_text(&bytes, 6)
                );
                let outside = links.lines().find(|line| {
                    let line = line.to_ascii_lowercase();
                    ["http://", "https://", "\\\\", "script:", "mhtml:", "ftp://"]
                        .iter()
                        .any(|start| line.contains(start))
                });
                if let Some(link) = outside {
                    features.found(
                        "ole_link",
                        CLASSES[1].2,
                        5,
                        &format!("{}: {}", entry.path, link.trim()),
                    );
                }
            }
            "\u{1}ole10native" => {
                // A file that was embedded with the Packager, after the length of the data
                let native = bytes.get(4..).unwrap_or(&[]);
                match rtf::packaged(native) {
                    Some((name, packed)) if !name.is_empty() => {
                        features.found("packaged_file", "A file is embedded with the Packager, which unpacks it to the temporary folder", 4, &name);
                        features.embed(&name, packed);
                    }
                    _ => features.embed(&entry.path, native),
                }
            }
            "__substg1.0_37010102" => {
                // The data of an attachment of a message
                let name = attachment_name(&file, storage);
                let ending = name.rsplit('.').next().unwrap_or("").to_ascii_lowercase();
                if name.contains('.') && RUNNING_ENDINGS.contains(&ending.as_str()) {
                    features.found(
                        "risky_attachment",
                        "An attachment is of a kind that runs when it is opened",
                        5,
                        &name,
                    );
                }
                features.embed(&name, &bytes);
                if let Some(inner) = inside(&bytes, depth) {
                    features.absorb(inner, &name);
                }
            }
            _ => {
                // A document that is kept in a stream as it is
                if let Some(inner) = inside(&bytes, depth) {
                    features.found(
                        "embedded_object",
                        "An object or file is embedded",
                        1,
                        &entry.path,
                    );
                    features.absorb(inner, &entry.path);
                }
            }
        }
    }
    features
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cfb::samples::{ole, ole_with_classes};
    use crate::vba::samples::project;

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

    /// An OLE file with the given streams and those of a VBA project in `storage`.
    fn with_macros(streams: &[(&str, &[u8])], storage: &str, modules: &[(&str, &str)]) -> Vec<u8> {
        let project = project(storage, modules);
        let mut all: Vec<(&str, &[u8])> = streams.to_vec();
        all.extend(
            project
                .iter()
                .map(|(name, bytes)| (name.as_str(), bytes.as_slice())),
        );
        ole(&all)
    }

    fn wide(text: &str) -> Vec<u8> {
        text.encode_utf16()
            .flat_map(|unit| unit.to_le_bytes())
            .collect()
    }

    fn record(id: u16, data: &[u8]) -> Vec<u8> {
        let mut record = id.to_le_bytes().to_vec();
        record.extend((data.len() as u16).to_le_bytes());
        record.extend(data);
        record
    }

    #[test]
    fn a_zip_file_among_the_data_of_a_stream_makes_no_zip_file_of_it() {
        // The table stream of a Word file holds the theme of the document as a ZIP file
        let theme = crate::zip::samples::zip(&[("theme/theme1.xml", b"<a:theme/>")], false);
        let mut table = vec![3u8; 2000];
        table.extend(&theme);
        assert!(crate::zip::has_directory(&table));
        assert!(inside(&table, 0).is_none());
        let file = ole(&[("WordDocument", &[0u8; 64][..]), ("1Table", &table)]);
        assert_eq!(ids(&examine(&file)), Vec::<&str>::new());

        // A whole file that is attached or packed is read from its end as a ZIP file is
        let mut attached = vec![3u8; 2000];
        attached.extend(crate::zip::samples::zip(
            &[("run.vbs", b"CreateObject(\"WScript.Shell\").Run \"calc\"")],
            false,
        ));
        let found = inside_file(&attached, 0).unwrap();
        assert!(found.has("archive_ambiguity") && found.has("script_runs_program"));
        assert!(inside_file(b"nothing that is known", 0).is_none());
    }

    #[test]
    fn a_word_document_with_macros_is_read() {
        let mut text = vec![0u8; 512];
        text.extend(b"Dear reader, see http://example.test/terms for more");
        let source = "Attribute VB_Name = \"ThisDocument\"\r\nSub Document_Open()\r\n  Shell \"calc.exe\", 1\r\nEnd Sub\r\n";
        let data = with_macros(
            &[("WordDocument", &text), ("1Table", b"table")],
            "Macros/VBA",
            &[("ThisDocument", source)],
        );
        let features = examine(&data);
        assert_eq!(features.description, "Word document (97-2003)");
        assert_eq!(
            ids(&features),
            ["vba_macros", "auto_run_macro", "macro_runs_program"]
        );
        assert_eq!(evidence(&features, "vba_macros"), ["Macros/VBA"]);
        assert_eq!(
            evidence(&features, "auto_run_macro"),
            ["ThisDocument: Document_Open"]
        );
        assert_eq!(features.macros[0].name, "ThisDocument");
        assert!(features.text.contains("http://example.test/terms"));
        assert!(features.parts.contains(&"Macros/VBA/dir".to_string()));
        assert!(features.analysis_notes.is_empty());

        // A plain document
        let plain = examine(&ole(&[("WordDocument", &text)]));
        assert_eq!(ids(&plain), Vec::<&str>::new());
        assert!(plain.macros.is_empty());
    }

    #[test]
    fn the_fields_of_a_word_document_are_read() {
        let mut single = vec![0u8; 600];
        single.extend(b"text\x13 DDEAUTO c:\\\\windows\\\\system32\\\\cmd.exe \"/k calc.exe\" \x14result\x15 more");
        let features = examine(&ole(&[("WordDocument", &single)]));
        assert_eq!(ids(&features), ["dde_field"]);
        assert_eq!(
            evidence(&features, "dde_field"),
            ["WordDocument: DDEAUTO c:\\\\windows\\\\system32\\\\cmd.exe \"/k calc.exe\""]
        );

        // Two bytes for a character, and a field inside the field
        let mut double = vec![0u8; 600];
        double.extend(wide(
            "\u{13} INCLUDEPICTURE \"http://198.51.100.7/a.png\" \\d \u{14}\u{1}\u{15} \u{13} DDE \u{13} QUOTE 99 \u{14}c\u{15} x \u{15} \u{13} PAGE \u{14}1\u{15}",
        ));
        let features = examine(&ole(&[("WordDocument", &double)]));
        assert_eq!(ids(&features), ["remote_include", "dde_field"]);

        // Bytes that only look like the start of a field
        let mut noise = vec![0u8; 600];
        noise.extend(b"\x13 DDE never ends \x00\x01\x02 and \x13\x13\x13");
        assert_eq!(
            ids(&examine(&ole(&[("WordDocument", &noise)]))),
            Vec::<&str>::new()
        );

        // A document that is protected with a password
        let mut protected = vec![0u8; 600];
        protected[11] = 1;
        let features = examine(&ole(&[("WordDocument", &protected)]));
        assert_eq!(ids(&features), ["encrypted"]);
    }

    #[test]
    fn files_with_a_known_password_are_decrypted_and_read() {
        use crate::crypt::samples::{agile_file, standard_file, workbook_stream};
        use crate::crypt::DEFAULT_PASSWORD;
        let rels = crate::ooxml::samples::relationship(
            "attachedTemplate",
            "https://example.test/t.dotm",
            true,
        );
        let document = crate::ooxml::samples::word("", &[("word/_rels/settings.xml.rels", &rels)]);

        // A new Office file with the password that Excel tries by itself, in both forms
        for (info, package) in [
            standard_file(DEFAULT_PASSWORD, &document),
            agile_file(DEFAULT_PASSWORD, &document),
        ] {
            let features = examine(&ole(&[
                ("EncryptionInfo", &info),
                ("EncryptedPackage", &package),
            ]));
            assert_eq!(ids(&features), ["default_password", "remote_template"]);
            assert_eq!(
                features.description,
                "Word document (Office Open XML), protected with a password"
            );
            assert_eq!(
                evidence(&features, "remote_template"),
                ["decrypted package: word/_rels/settings.xml.rels: https://example.test/t.dotm"]
            );
            assert_eq!(features.embedded[0].name, "decrypted package");
            assert_eq!(features.embedded[0].size, document.len() as u64);
        }

        // A password that was given
        let _ = crate::crypt::GIVEN.set(vec!["letmein".to_string()]);
        let (info, package) = agile_file("letmein", &document);
        let features = examine(&ole(&[
            ("EncryptionInfo", &info),
            ("EncryptedPackage", &package),
        ]));
        assert_eq!(ids(&features), ["decrypted", "remote_template"]);

        // A password that is not known
        let (info, package) = agile_file("another", &document);
        let features = examine(&ole(&[
            ("EncryptionInfo", &info),
            ("EncryptedPackage", &package),
        ]));
        assert_eq!(ids(&features), ["encrypted"]);
        assert_eq!(
            features.description,
            "Office file protected with a password"
        );

        // An older workbook: its sheets are read after it is decrypted
        let mut sheet = vec![0, 0, 0, 0, 2, 1, 6, 0];
        sheet.extend(b"Macro1");
        let mut text = vec![0u8; 40];
        text.extend(b"http://198.51.100.7/hidden-in-a-cell");
        let records = vec![(0x0085u16, sheet), (0x00fc, text)];
        for crypto_api in [false, true] {
            let book = workbook_stream(DEFAULT_PASSWORD, &records, crypto_api);
            let features = examine(&ole(&[("Workbook", &book)]));
            assert_eq!(
                ids(&features),
                ["default_password", "excel4_macros", "hidden_sheet"]
            );
            assert_eq!(evidence(&features, "default_password"), ["Workbook"]);
            assert!(features
                .text
                .contains("http://198.51.100.7/hidden-in-a-cell"));
            let book = workbook_stream("another", &records, crypto_api);
            assert_eq!(ids(&examine(&ole(&[("Workbook", &book)]))), ["encrypted"]);
        }
    }

    #[test]
    fn the_sheets_and_names_of_a_workbook_are_read() {
        let sheet = |state: u8, kind: u8, name: &str| {
            let mut data = vec![0, 0, 0, 0, state, kind, name.len() as u8, 0];
            data.extend(name.bytes());
            record(0x0085, &data)
        };
        let mut book = record(0x0809, &[0, 6, 5, 0, 0, 0, 0, 0]);
        book.extend(sheet(0, 0, "Sheet1"));
        book.extend(sheet(2, 1, "Macro1"));
        book.extend(sheet(1, 0, "Data"));
        // The built-in name Auto_Open, and a name that is written out
        let mut name = vec![0x20, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
        book.extend(record(0x0018, &name));
        name = vec![0, 0, 0, 14, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
        name.extend(b"Auto_Close_abc");
        book.extend(record(0x0018, &name));
        // A DDE link, a link to this workbook and one to another workbook
        let mut link = vec![1, 0, 15, 0, 0];
        link.extend(b"cmd\x03/c calc.exe");
        book.extend(record(0x01ae, &link));
        book.extend(record(0x01ae, &[3, 0, 1, 4]));
        book.extend(record(
            0x01ae,
            &[1, 0, 5, 0, 0, b'b', b'.', b'x', b'l', b's'],
        ));
        book.extend(record(0x000a, &[]));
        // The sheets: a plain one whose formula is not read, and the macro sheet
        let formula = |row: u16, tokens: &[u8]| {
            let mut data = row.to_le_bytes().to_vec();
            data.extend([0u8; 18]);
            data.extend((tokens.len() as u16).to_le_bytes());
            data.extend(tokens);
            record(0x0006, &data)
        };
        let mut exec = vec![0x17, 3, 0, b'c', b'm', b'd'];
        exec.extend([0x42, 1, 110, 0]);
        book.extend(record(0x0809, &[0, 6, 0x10, 0]));
        book.extend(formula(0, &exec));
        book.extend(record(0x000a, &[]));
        book.extend(record(0x0809, &[0, 6, 0x40, 0]));
        book.extend(formula(4, &exec));
        book.extend(record(0x000a, &[]));

        let features = examine(&ole(&[("Workbook", &book)]));
        assert_eq!(features.description, "Excel workbook (97-2003)");
        assert_eq!(
            ids(&features),
            [
                "excel4_macros",
                "hidden_sheet",
                "auto_start_name",
                "dde_link",
                "xlm_runs_program"
            ]
        );
        assert_eq!(
            evidence(&features, "xlm_runs_program"),
            ["Macro1 R5C1: EXEC(\"cmd\")"]
        );
        assert_eq!(evidence(&features, "excel4_macros"), ["Macro1"]);
        assert_eq!(
            evidence(&features, "hidden_sheet"),
            ["Macro1 (veryHidden)", "Data (hidden)"]
        );
        assert_eq!(
            evidence(&features, "auto_start_name"),
            ["auto_open", "auto_close_abc"]
        );
        assert_eq!(
            evidence(&features, "dde_link"),
            ["Workbook: cmd|/c calc.exe"]
        );

        // Names with two bytes for a character
        let mut data = vec![0, 0, 0, 0, 1, 0, 2, 1];
        data.extend(wide("Zw"));
        let mut book = record(0x0809, &[0, 6, 5, 0]);
        book.extend(record(0x0085, &data));
        let features = examine(&ole(&[("Workbook", &book)]));
        assert_eq!(evidence(&features, "hidden_sheet"), ["Zw (hidden)"]);

        // A workbook that is protected with a password is not read further
        let mut book = record(0x0809, &[0, 6, 5, 0]);
        book.extend(record(0x002f, &[1, 0, 1, 0, 1, 0]));
        book.extend(sheet(2, 1, "Macro1"));
        assert_eq!(ids(&examine(&ole(&[("Workbook", &book)]))), ["encrypted"]);

        // Records that are cut off
        for length in 0..book.len() {
            examine(&ole(&[("Workbook", &book[..length])]));
        }
    }

    #[test]
    fn what_the_macros_of_a_workbook_build_is_worked_out() {
        let sheet = |kind: u8, name: &str| {
            let mut data = vec![0, 0, 0, 0, 0, kind, name.len() as u8, 0];
            data.extend(name.bytes());
            record(0x0085, &data)
        };
        let mut book = record(0x0809, &[0, 6, 5, 0, 0, 0, 0, 0]);
        book.extend(sheet(0, "Data"));
        book.extend(sheet(1, "Macro1"));
        // One link to a sheet, the first of the workbook
        book.extend(record(0x0017, &[1, 0, 0, 0, 0, 0, 0, 0]));
        // Two shared texts. The second goes on in the next record, with two bytes for a
        // character from there on
        let mut texts = vec![2, 0, 0, 0, 2, 0, 0, 0, 3, 0, 0];
        texts.extend(b"abc");
        texts.extend([20, 0, 0]);
        texts.extend(b"http://19");
        book.extend(record(0x00fc, &texts));
        let mut more = vec![1];
        more.extend(wide("8.51.100.7/"));
        book.extend(record(0x003c, &more));
        book.extend(record(0x000a, &[]));
        // The data sheet: a shared text, a packed number, two more in one record, a number
        book.extend(record(0x0809, &[0, 6, 0x10, 0]));
        book.extend(record(0x00fd, &[0, 0, 0, 0, 0, 0, 1, 0, 0, 0]));
        let packed = (97u32 << 2 | 2).to_le_bytes();
        book.extend(record(
            0x027e,
            &[1, 0, 0, 0, 0, 0, packed[0], packed[1], packed[2], packed[3]],
        ));
        let mut several = vec![2, 0, 0, 0];
        for code in [46u32, 100] {
            several.extend([0, 0]);
            several.extend((code << 2 | 2).to_le_bytes());
        }
        several.extend([1, 0]);
        book.extend(record(0x00bd, &several));
        let mut number = vec![3, 0, 0, 0, 0, 0];
        number.extend(108f64.to_le_bytes());
        book.extend(record(0x0203, &number));
        book.extend(record(0x000a, &[]));
        // The macro sheet: EXEC(Data!A1&CHAR(Data!A2)&CHAR(Data!A3)&CHAR(Data!B3)&CHAR(Data!A4)&"l")
        let mut tokens = vec![0x3a, 0, 0, 0, 0, 0, 0];
        for (row, column) in [(1, 0), (2, 0), (2, 1), (3, 0)] {
            tokens.extend([0x3a, 0, 0, row, 0, column, 0, 0x41, 111, 0, 0x08]);
        }
        tokens.extend([0x17, 1, 0, b'l', 0x08, 0x42, 1, 110, 0]);
        let mut data = vec![0u8; 20];
        data.extend((tokens.len() as u16).to_le_bytes());
        data.extend(&tokens);
        book.extend(record(0x0809, &[0, 6, 0x40, 0]));
        book.extend(record(0x0006, &data));
        book.extend(record(0x000a, &[]));

        let features = examine(&ole(&[("Workbook", &book)]));
        assert_eq!(
            evidence(&features, "xlm_worked_out"),
            ["Macro1 R1C1: EXEC(\"http://198.51.100.7/a.dll\")"]
        );
        assert_eq!(
            evidence(&features, "hidden_url"),
            ["Excel 4.0 formulas: http://198.51.100.7/a.dll"]
        );
        assert_eq!(packed_number(0x4059_0001), 1.0);
        for length in 0..book.len() {
            examine(&ole(&[("Workbook", &book[..length])]));
        }
    }

    #[test]
    fn objects_are_known_by_class_and_content() {
        let equation = [
            0x02, 0xce, 0x02, 0x00, 0, 0, 0, 0, 0xc0, 0, 0, 0, 0, 0, 0, 0x46,
        ];
        let link = [0x00, 0x03, 0, 0, 0, 0, 0, 0, 0xc0, 0, 0, 0, 0, 0, 0, 0x46];
        let mut packed = vec![0u8; 4];
        packed.extend([2, 0]);
        packed.extend(b"invoice.exe\0C:\\Users\\a\\invoice.exe\0");
        packed.extend([0, 0, 3, 0]);
        packed.extend(7u32.to_le_bytes());
        packed.extend(b"C:\\temp");
        packed.extend(4u32.to_le_bytes());
        packed.extend(b"MZ\x90\x00");
        let mut linked = vec![1, 0, 0, 2, 1, 0, 0, 0];
        linked.extend(wide("http://198.51.100.7/update.hta"));
        let data = ole_with_classes(
            &[
                ("WordDocument", &[0u8; 600]),
                ("ObjectPool/_1/Equation Native", b"data"),
                ("ObjectPool/_2/\u{1}Ole10Native", &packed),
                ("ObjectPool/_3/\u{1}Ole", &linked),
                (
                    "ObjectPool/_4/\u{1}CompObj",
                    b"\x01\x00Microsoft Equation 3.0\x00",
                ),
            ],
            &[("ObjectPool/_1", equation), ("ObjectPool/_3", link)],
        );
        let features = examine(&data);
        assert_eq!(
            ids(&features),
            [
                "equation_editor",
                "packaged_file",
                "embedded_program",
                "ole_link"
            ]
        );
        assert_eq!(
            evidence(&features, "equation_editor"),
            [
                "ObjectPool/_1: class identifier 0002CE02-0000-0000-C000-000000000046",
                "ObjectPool/_1/Equation Native",
                "ObjectPool/_4/\u{1}CompObj"
            ]
        );
        assert_eq!(
            evidence(&features, "ole_link"),
            [
                "ObjectPool/_3: class identifier 00000300-0000-0000-C000-000000000046",
                "ObjectPool/_3/\u{1}Ole: http://198.51.100.7/update.hta"
            ]
        );
        assert_eq!(features.embedded[0].name, "C:\\Users\\a\\invoice.exe");
        assert_eq!(features.embedded[0].kind, "Windows program");
        assert_eq!(features.embedded[0].size, 4);

        // A PDF and a message inside the file
        let harmful = b"%PDF-1.4\n1 0 obj\n<< /Type /Catalog /OpenAction 2 0 R >>\nendobj\n2 0 obj\n<< /S /JavaScript /JS (app.alert(1)) >>\nendobj\n3 0 obj\n<< /S /Launch /F (cmd.exe) >>\nendobj\ntrailer\n<< /Root 1 0 R >>\n%%EOF\n";
        let features = examine(&ole(&[("Attachment", harmful.as_slice())]));
        assert_eq!(ids(&features), ["embedded_object", "risky_pdf"]);
        assert!(evidence(&features, "risky_pdf")[0].starts_with("Attachment: high (score "));
        let letter = b"From: a@example.test\r\nTo: b@example.test\r\nContent-Type: text/plain\r\n\r\nsee https://example.test/inner\r\n";
        let features = examine(&ole(&[("Letter", letter.as_slice())]));
        assert_eq!(ids(&features), ["embedded_object"]);
        assert!(features.text.contains("https://example.test/inner"));

        // The class of the file itself
        let installer = [
            0x84, 0x10, 0x0c, 0x00, 0, 0, 0, 0, 0xc0, 0, 0, 0, 0, 0, 0, 0x46,
        ];
        let features = examine(&ole_with_classes(&[("Data", b"x")], &[("", installer)]));
        assert_eq!(features.description, "Windows Installer package");
        assert_eq!(ids(&features), ["installer_package"]);
    }

    #[test]
    fn the_objects_of_a_presentation_are_unpacked() {
        let source = "Attribute VB_Name = \"Module1\"\r\nSub Auto_Open()\r\nEnd Sub\r\n";
        let project = crate::vba::samples::project_file(&[("Module1", source)]);
        let mut packed = (project.len() as u32).to_le_bytes().to_vec();
        packed.extend(miniz_oxide::deflate::compress_to_vec_zlib(&project, 6));
        let atom = |start: u16, kind: u16, data: &[u8]| {
            let mut atom = start.to_le_bytes().to_vec();
            atom.extend(kind.to_le_bytes());
            atom.extend((data.len() as u32).to_le_bytes());
            atom.extend(data);
            atom
        };
        let mut stream = atom(0x000f, 0x03e8, &[]); // a record that holds the ones that follow
        stream.extend(atom(0x0000, 0x03e9, &[0u8; 20]));
        stream.extend(atom(0x0010, 0x1011, &packed));
        stream.extend(atom(0x0000, 0x1011, &project));
        stream.extend(atom(0x0010, 0x1011, b"\0\0\0\0not packed"));
        let features = examine(&ole(&[("PowerPoint Document", &stream)]));
        assert_eq!(features.description, "PowerPoint presentation (97-2003)");
        assert_eq!(ids(&features), ["vba_macros", "auto_run_macro"]);
        assert_eq!(
            evidence(&features, "auto_run_macro"),
            [
                "PowerPoint Document: object 1: Module1: Auto_Open",
                "PowerPoint Document: object 2: Module1: Auto_Open"
            ]
        );
        assert_eq!(
            features.macros[0].name,
            "PowerPoint Document: object 1: Module1"
        );
        assert_eq!(
            features.analysis_notes,
            ["PowerPoint Document: object 3 could not be unpacked"]
        );
    }

    #[test]
    fn the_attachments_of_a_message_are_read() {
        let rels = crate::ooxml::samples::relationship(
            "attachedTemplate",
            "https://example.test/t.dotm",
            true,
        );
        let document = crate::ooxml::samples::word("", &[("word/_rels/settings.xml.rels", &rels)]);
        let data = ole(&[
            ("__properties_version1.0", &[0u8; 32]),
            (
                "__substg1.0_1000001F",
                &wide("Please see https://example.test/pay today"),
            ),
            (
                "__attach_version1.0_#00000000/__substg1.0_37010102",
                &document,
            ),
            (
                "__attach_version1.0_#00000000/__substg1.0_3707001F",
                &wide("invoice.docx\0"),
            ),
            (
                "__attach_version1.0_#00000001/__substg1.0_37010102",
                b"var a = 1;",
            ),
            (
                "__attach_version1.0_#00000001/__substg1.0_3704001E",
                b"run.js\0",
            ),
            (
                "__attach_version1.0_#00000002/__substg1.0_37010102",
                b"plain",
            ),
        ]);
        let features = examine(&data);
        assert_eq!(features.description, "Outlook message");
        assert_eq!(
            ids(&features),
            ["remote_template", "risky_attachment", "embedded_script"]
        );
        assert_eq!(
            evidence(&features, "remote_template"),
            ["invoice.docx: word/_rels/settings.xml.rels: https://example.test/t.dotm"]
        );
        assert_eq!(evidence(&features, "risky_attachment"), ["run.js"]);
        let names: Vec<&str> = features
            .embedded
            .iter()
            .map(|embedded| embedded.name.as_str())
            .collect();
        assert_eq!(
            names,
            ["invoice.docx", "run.js", "__attach_version1.0_#00000002"]
        );
        assert!(features.text.contains("https://example.test/pay"));
    }

    #[test]
    fn protected_and_broken_files_are_told() {
        let features = examine(&ole(&[
            ("EncryptedPackage", &[0x55u8; 5000]),
            ("EncryptionInfo", b"info"),
        ]));
        assert_eq!(
            features.description,
            "Office file protected with a password"
        );
        assert_eq!(ids(&features), ["encrypted"]);

        let mut broken = cfb::MAGIC.to_vec();
        broken.extend([0xffu8; 600]);
        let features = examine(&broken);
        assert_eq!(features.description, "OLE file");
        assert_eq!(
            features.analysis_notes,
            ["the OLE file could not be read: its start is broken"]
        );

        // Documents inside documents are not followed without end
        let mut nested = ole(&[("WordDocument", &[0u8; 600]), ("EncryptedPackage", b"x")]);
        for _ in 0..2 {
            nested = ole(&[("Package", &nested)]);
        }
        assert_eq!(ids(&examine(&nested)), ["embedded_object", "encrypted"]);
        for _ in 0..3 {
            nested = ole(&[("Package", &nested)]);
        }
        assert_eq!(ids(&examine(&nested)), ["embedded_object"]);
    }

    #[test]
    fn an_attachment_of_an_outlook_message_opens_with_the_password_it_names() {
        let archive: &[u8] = include_bytes!("../tests/data/protected_aes_128.zip");
        let message = |text: &str| {
            ole(&[
                ("__properties_version1.0", &[0u8; 32]),
                ("__substg1.0_0037001F", &wide("Scan")),
                ("__substg1.0_1000001F", &wide(text)),
                (
                    "__attach_version1.0_#00000000/__substg1.0_37010102",
                    archive,
                ),
                (
                    "__attach_version1.0_#00000000/__substg1.0_3707001F",
                    &wide("scan.zip\0"),
                ),
            ])
        };
        let features = examine(&message("Hello, the passcode for the file is Sesame42!"));
        assert_eq!(ids(&features), ["password_in_message"]);
        assert_eq!(
            evidence(&features, "password_in_message"),
            ["scan.zip: the archive opens with Sesame42!"]
        );
        assert_eq!(ids(&examine(&message("Hello"))), ["encrypted_archive"]);
    }

    #[test]
    fn the_properties_of_a_file_are_read() {
        // A stream of properties with a code page, two texts and a time
        let text = |value: &[u8]| {
            let mut property = 30u32.to_le_bytes().to_vec();
            let padded = value.len().div_ceil(4) * 4;
            property.extend((value.len() as u32).to_le_bytes());
            property.extend(value);
            property.resize(8 + padded, 0);
            property
        };
        let mut time = 64u32.to_le_bytes().to_vec();
        // The second of January 2024, at 03:04:05
        time.extend(((1_704_164_645u64 + 11_644_473_600) * 10_000_000).to_le_bytes());
        let mut wide_text = 31u32.to_le_bytes().to_vec();
        wide_text.extend(5u32.to_le_bytes());
        wide_text.extend(wide("Some\0"));
        let mut page = 2u32.to_le_bytes().to_vec();
        page.extend(1252u32.to_le_bytes());
        let values = [
            (1u32, page),
            (4, text(b"A. Writ\xe9r\0")),
            (8, wide_text),
            (12, time),
            (18, text(b"Microsoft Office Word\0")),
        ];
        let mut set = Vec::new();
        let mut data: Vec<u8> = Vec::new();
        for (id, value) in &values {
            set.extend(id.to_le_bytes());
            set.extend((8 + values.len() as u32 * 8 + data.len() as u32).to_le_bytes());
            data.extend(value);
        }
        let mut stream = vec![0xfe, 0xff, 0, 0];
        stream.resize(24, 0);
        stream.extend(1u32.to_le_bytes());
        stream.extend([0u8; 16]);
        stream.extend(48u32.to_le_bytes());
        stream.extend((8 + set.len() as u32 + data.len() as u32).to_le_bytes());
        stream.extend((values.len() as u32).to_le_bytes());
        stream.extend(set);
        stream.extend(data);

        let features = examine(&ole(&[
            ("\u{5}SummaryInformation", &stream),
            ("WordDocument", &[0u8; 64]),
        ]));
        let said: Vec<(&str, &str)> = features
            .properties
            .iter()
            .map(|(name, value)| (name.as_str(), value.as_str()))
            .collect();
        assert_eq!(
            said,
            [
                ("application", "Microsoft Office Word"),
                ("author", "A. Writ\u{e9}r"),
                ("created", "2024-01-02T03:04:05Z"),
                ("last_modified_by", "Some"),
            ]
        );
        // Cut short anywhere, the stream does no harm
        for length in 0..stream.len() {
            properties(
                &stream[..length],
                &[(4, "author"), (12, "created"), (8, "x")],
            );
        }
        let mut broken = stream.clone();
        broken[44..48].copy_from_slice(&u32::MAX.to_le_bytes());
        assert!(properties(&broken, &[(4, "author")]).is_empty());
    }
}
