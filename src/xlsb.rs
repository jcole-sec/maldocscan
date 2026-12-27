//! Reads the binary parts of an Excel binary workbook (`.xlsb`).
//!
//! A binary workbook is a ZIP file like the other new Office files, but its workbook and its
//! sheets are rows of records in place of XML. A record is the number of its kind, its
//! length, and its data. Read here are the sheets and whether they are hidden, the defined
//! names, the links to other programs, and the formulas of Excel 4.0 macro sheets.

use crate::document::DocumentFeatures;
use crate::xlm;

/// The most records of one part that are read.
const MOST_RECORDS: usize = 2_000_000;

// The kinds of records, as [MS-XLSB] numbers them
const ROW: u32 = 0;
const FORMULA_STRING: u32 = 8;
const FORMULA_NUMBER: u32 = 9;
const FORMULA_BOOL: u32 = 10;
const FORMULA_ERROR: u32 = 11;
const NAME: u32 = 39;
const SHEET: u32 = 156;
const LINKED_BOOK: u32 = 360;

/// A number that is written in up to `most` bytes of seven bits each, the lowest first.
fn number(data: &[u8], at: &mut usize, most: usize) -> Option<u32> {
    let mut value = 0u32;
    for index in 0..most {
        let byte = *data.get(*at)?;
        *at += 1;
        value |= ((byte & 0x7f) as u32) << (7 * index);
        if byte & 0x80 == 0 {
            break;
        }
    }
    Some(value)
}

/// The records of a part: the kind and the data of each.
fn records(data: &[u8]) -> Vec<(u32, &[u8])> {
    let mut found = Vec::new();
    let mut at = 0;
    while at < data.len() && found.len() < MOST_RECORDS {
        let (Some(kind), Some(length)) = (number(data, &mut at, 2), number(data, &mut at, 4))
        else {
            break;
        };
        let Some(content) = data.get(at..at.saturating_add(length as usize)) else {
            break;
        };
        at += length as usize;
        found.push((kind, content));
    }
    found
}

fn u32_at(data: &[u8], at: usize) -> Option<u32> {
    data.get(at..at.checked_add(4)?)
        .map(|four| u32::from_le_bytes([four[0], four[1], four[2], four[3]]))
}

/// The text at `at`: the count of its characters in four bytes, and the characters in two
/// bytes each. Also given is where the text ends. A count of all ones stands for no text.
fn wide(data: &[u8], at: usize) -> Option<(String, usize)> {
    let count = u32_at(data, at)?;
    if count == u32::MAX {
        return Some((String::new(), at + 4));
    }
    let end = (at + 4).checked_add((count as usize).checked_mul(2)?)?;
    let units: Vec<u16> = data
        .get(at + 4..end)?
        .chunks_exact(2)
        .map(|pair| u16::from_le_bytes([pair[0], pair[1]]))
        .collect();
    Some((String::from_utf16_lossy(&units), end))
}

/// The functions and the texts of a formula, which is a row of tokens. The tokens are those
/// of the older files, with other lengths.
fn formula(tokens: &[u8]) -> (Vec<u16>, Vec<String>) {
    let mut functions = Vec::new();
    let mut texts = Vec::new();
    let u16_at = |at: usize| {
        tokens
            .get(at..at + 2)
            .map(|pair| u16::from_le_bytes([pair[0], pair[1]]))
    };
    let mut at = 0;
    while let Some(&token) = tokens.get(at) {
        at += 1;
        // The tokens from 0x40 on are those from 0x20 on with another kind of result
        let token = match token {
            0x40..=0x7f => token & 0x1f | 0x20,
            token => token,
        };
        let size = match token {
            0x01 | 0x02 => 4,
            0x03..=0x16 => 0,
            0x17 => {
                let Some(count) = u16_at(at) else {
                    break;
                };
                let length = count as usize * 2;
                let Some(bytes) = tokens.get(at + 2..at + 2 + length) else {
                    break;
                };
                let units: Vec<u16> = bytes
                    .chunks_exact(2)
                    .map(|pair| u16::from_le_bytes([pair[0], pair[1]]))
                    .collect();
                texts.push(String::from_utf16_lossy(&units));
                2 + length
            }
            0x19 => match (tokens.get(at), u16_at(at + 1)) {
                (Some(flags), Some(count)) if flags & 0x04 != 0 => 3 + (count as usize + 1) * 2,
                _ => 3,
            },
            0x1c | 0x1d => 1,
            0x1e => 2,
            0x1f => 8,
            0x20 => 14,
            0x21 => {
                functions.extend(u16_at(at));
                2
            }
            0x22 => {
                functions.extend(u16_at(at + 1));
                3
            }
            0x23 => 4,
            0x24 | 0x26..=0x28 | 0x2a | 0x2c | 0x39 => 6,
            0x25 | 0x2b | 0x2d => 12,
            0x29 => 2,
            0x3a | 0x3c => 8,
            0x3b | 0x3d => 14,
            _ => break, // a token that is not known: what follows cannot be told
        };
        at += size;
    }
    (functions, texts)
}

/// The letters of a column: 0 is A, 26 is AA.
fn column(mut index: u32) -> String {
    let mut letters = Vec::new();
    loop {
        letters.push(b'A' + (index % 26) as u8);
        if index < 26 {
            break;
        }
        index = index / 26 - 1;
    }
    letters.reverse();
    String::from_utf8_lossy(&letters).to_string()
}

/// Whether the part with this name, in small letters, is one of records that is read.
pub fn is_part(lower: &str) -> bool {
    lower.ends_with(".bin")
        && (lower == "xl/workbook.bin"
            || lower == "xl/sharedstrings.bin"
            || [
                "xl/worksheets/",
                "xl/macrosheets/",
                "xl/externallinks/",
                "xl/dialogsheets/",
                "xl/chartsheets/",
            ]
            .iter()
            .any(|folder| lower.starts_with(folder)))
}

/// Looks at one binary part of a workbook.
pub fn part(features: &mut DocumentFeatures, name: &str, data: &[u8]) {
    let lower = name.to_ascii_lowercase();
    let is_macro_sheet = lower.contains("/macrosheets/");
    let mut row = 0u32;
    for (kind, content) in records(data) {
        match kind {
            SHEET if lower == "xl/workbook.bin" => {
                // How it is shown, its number, the name of its relationship, its name
                let state = match u32_at(content, 0) {
                    Some(1) => "hidden",
                    Some(2) => "veryHidden",
                    _ => continue,
                };
                // Some programs write four more bytes before the two texts: the place is
                // taken at which the texts end where the record ends
                let sheet = [8, 12]
                    .iter()
                    .filter_map(|&at| {
                        let (_, end) = wide(content, at)?;
                        wide(content, end).filter(|(_, end)| *end == content.len())
                    })
                    .map(|(sheet, _)| sheet)
                    .next()
                    .unwrap_or_default();
                features.found(
                    "hidden_sheet",
                    "A sheet is hidden",
                    1,
                    &format!("{sheet} ({state})"),
                );
            }
            NAME if lower == "xl/workbook.bin" => {
                // Flags, a key, the sheet it belongs to, the name
                let Some((defined, _)) = wide(content, 9) else {
                    continue;
                };
                let defined = defined.to_ascii_lowercase();
                if [
                    "auto_open",
                    "auto_close",
                    "auto_activate",
                    "auto_deactivate",
                ]
                .iter()
                .any(|auto| defined.contains(auto))
                {
                    features.found(
                        "auto_start_name",
                        "A defined name runs a macro when the workbook is opened or closed",
                        4,
                        &defined,
                    );
                }
            }
            LINKED_BOOK => {
                // What kind of link, and for a link to a program its name and its topic
                let kind = content
                    .get(..2)
                    .map(|pair| u16::from_le_bytes([pair[0], pair[1]]));
                let texts = wide(content, 2)
                    .and_then(|(first, end)| wide(content, end).map(|(second, _)| (first, second)));
                if let (Some(1), Some((service, topic))) = (kind, texts) {
                    features.found(
                        "dde_link",
                        "A DDE link, which can start a program when the file is opened",
                        6,
                        &format!("{name}: {service}|{topic}"),
                    );
                }
            }
            ROW => row = u32_at(content, 0).unwrap_or(row),
            FORMULA_STRING | FORMULA_NUMBER | FORMULA_BOOL | FORMULA_ERROR if is_macro_sheet => {
                // The cell, the value, flags, and the formula with its length
                let value_end = match kind {
                    FORMULA_STRING => wide(content, 8).map(|(_, end)| end),
                    FORMULA_NUMBER => Some(16),
                    _ => Some(9),
                };
                let tokens = value_end.and_then(|end| {
                    let length = u32_at(content, end + 2)? as usize;
                    content.get(end + 6..(end + 6).checked_add(length)?)
                });
                let (Some(tokens), Some(at)) = (tokens, u32_at(content, 0)) else {
                    continue;
                };
                let place = format!("{name} {}{}", column(at), row.saturating_add(1));
                let (functions, texts) = formula(tokens);
                xlm::noted_tokens(features, &place, &functions, texts);
            }
            _ => {}
        }
    }
    // The text of the cells, in which URLs are searched
    features.search(data);
}

#[cfg(test)]
pub mod samples {
    //! Parts of binary workbooks for tests.

    /// One record.
    pub fn record(kind: u32, data: &[u8]) -> Vec<u8> {
        let mut record = Vec::new();
        match kind < 0x80 {
            true => record.push(kind as u8),
            false => record.extend([(kind & 0x7f) as u8 | 0x80, (kind >> 7) as u8]),
        }
        let mut length = data.len();
        loop {
            let byte = (length & 0x7f) as u8;
            length >>= 7;
            match length {
                0 => {
                    record.push(byte);
                    break;
                }
                _ => record.push(byte | 0x80),
            }
        }
        record.extend(data);
        record
    }

    /// A text with its count.
    pub fn counted(text: &str) -> Vec<u8> {
        let units: Vec<u16> = text.encode_utf16().collect();
        let mut bytes = (units.len() as u32).to_le_bytes().to_vec();
        bytes.extend(units.iter().flat_map(|unit| unit.to_le_bytes()));
        bytes
    }

    /// The record of a sheet in the workbook part.
    pub fn sheet(name: &str, state: u32, number: u32) -> Vec<u8> {
        let mut data = state.to_le_bytes().to_vec();
        data.extend(number.to_le_bytes());
        data.extend(counted(&format!("rId{number}")));
        data.extend(counted(name));
        record(156, &data)
    }

    /// The record of a defined name in the workbook part.
    pub fn name(name: &str) -> Vec<u8> {
        let mut data = vec![0u8; 5];
        data.extend(u32::MAX.to_le_bytes());
        data.extend(counted(name));
        data.extend([0u8; 8]);
        record(39, &data)
    }

    /// The records of a row and of a cell in its column `at` with a formula that has a
    /// number as its value.
    pub fn formula_cell(row: u32, at: u32, tokens: &[u8]) -> Vec<u8> {
        let mut data = row.to_le_bytes().to_vec();
        data.extend([0u8; 13]);
        let mut records = record(0, &data);
        let mut cell = at.to_le_bytes().to_vec();
        cell.extend([0u8; 4]);
        cell.extend(1f64.to_le_bytes());
        cell.extend([0u8; 2]);
        cell.extend((tokens.len() as u32).to_le_bytes());
        cell.extend(tokens);
        cell.extend(0u32.to_le_bytes());
        records.extend(record(9, &cell));
        records
    }

    /// The tokens of a text in a formula.
    pub fn text_token(text: &str) -> Vec<u8> {
        let units: Vec<u16> = text.encode_utf16().collect();
        let mut tokens = vec![0x17];
        tokens.extend((units.len() as u16).to_le_bytes());
        tokens.extend(units.iter().flat_map(|unit| unit.to_le_bytes()));
        tokens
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
    fn records_are_told_apart_by_kind_and_length() {
        let mut data = record(156, &[7; 3]);
        data.extend(record(0, &[]));
        data.extend(record(39, &[1; 200]));
        assert_eq!(&data[..3], [0x9c, 0x01, 3]);
        let found = records(&data);
        assert_eq!(found.len(), 3);
        assert_eq!(found[0], (156, &[7u8; 3][..]));
        assert_eq!(found[1], (0, &[][..]));
        assert_eq!((found[2].0, found[2].1.len()), (39, 200));
        // A record that is cut off ends the list
        assert_eq!(records(&data[..data.len() - 1]).len(), 2);
        assert_eq!(column(0), "A");
        assert_eq!(column(25), "Z");
        assert_eq!(column(26), "AA");
        assert_eq!(column(701), "ZZ");
        assert_eq!(column(702), "AAA");
    }

    #[test]
    fn hidden_sheets_and_names_that_start_macros_are_noted() {
        let mut workbook = sheet("Sheet1", 0, 1);
        workbook.extend(sheet("Macro1", 2, 2));
        workbook.extend(sheet("Data", 1, 3));
        // A record with four more bytes after how the sheet is shown
        let mut longer = 1u32.to_le_bytes().to_vec();
        longer.extend([0u8; 4]);
        longer.extend(4u32.to_le_bytes());
        longer.extend(counted("rId4"));
        longer.extend(counted("More"));
        workbook.extend(record(156, &longer));
        workbook.extend(name("_xlnm.Auto_Open"));
        workbook.extend(name("Totals"));
        let mut features = DocumentFeatures::default();
        part(&mut features, "xl/workbook.bin", &workbook);
        assert_eq!(ids(&features), ["hidden_sheet", "auto_start_name"]);
        assert_eq!(
            features.indicators[0].evidence,
            ["Macro1 (veryHidden)", "Data (hidden)", "More (hidden)"]
        );
        assert_eq!(features.indicators[1].evidence, ["_xlnm.auto_open"]);
    }

    #[test]
    fn the_formulas_of_a_macro_sheet_are_read() {
        // =EXEC("cmd /c calc") in B3: the text, then the function 110 with one argument
        let mut tokens = text_token("cmd /c calc https://example.test/a");
        tokens.extend([0x42, 1, 110, 0]);
        let mut sheet = formula_cell(2, 1, &tokens);
        // =A1*2+HALT(): a reference, a number, operators, and a function that is not noted
        sheet.extend(formula_cell(
            3,
            27,
            &[
                0x44, 0, 0, 0, 0, 0, 0xc0, 0x1e, 2, 0, 0x05, 0x21, 54, 0, 0x03,
            ],
        ));
        let mut features = DocumentFeatures::default();
        part(&mut features, "xl/macrosheets/sheet1.bin", &sheet);
        assert_eq!(ids(&features), ["xlm_runs_program"]);
        assert_eq!(
            features.indicators[0].evidence,
            ["xl/macrosheets/sheet1.bin B3: EXEC with \"cmd /c calc https://example.test/a\""]
        );
        assert!(features.text.contains("https://example.test/a"));

        // The same records in a sheet that is not a macro sheet say nothing
        let mut features = DocumentFeatures::default();
        part(&mut features, "xl/worksheets/sheet1.bin", &sheet);
        assert!(features.indicators.is_empty());
    }

    #[test]
    fn links_to_programs_are_noted() {
        let mut data = 1u16.to_le_bytes().to_vec();
        data.extend(counted("cmd"));
        data.extend(counted("/c calc"));
        let mut link = record(360, &data);
        // A link to another workbook
        let mut other = 0u16.to_le_bytes().to_vec();
        other.extend(counted("rId1"));
        other.extend(u32::MAX.to_le_bytes());
        link.extend(record(360, &other));
        let mut features = DocumentFeatures::default();
        part(&mut features, "xl/externalLinks/externalLink1.bin", &link);
        assert_eq!(ids(&features), ["dde_link"]);
        assert_eq!(
            features.indicators[0].evidence,
            ["xl/externalLinks/externalLink1.bin: cmd|/c calc"]
        );
    }

    #[test]
    fn broken_parts_do_no_harm() {
        let mut tokens = text_token("calc");
        tokens.extend([0x42, 1, 110, 0]);
        let mut good = sheet("Macro1", 2, 2);
        good.extend(name("Auto_Open"));
        good.extend(formula_cell(0, 0, &tokens));
        for name in ["xl/workbook.bin", "xl/macrosheets/sheet1.bin"] {
            for length in 0..good.len() {
                part(&mut DocumentFeatures::default(), name, &good[..length]);
            }
            for at in 0..good.len() {
                let mut bad = good.clone();
                bad[at] = 0xff;
                part(&mut DocumentFeatures::default(), name, &bad);
            }
        }
        assert!(is_part("xl/worksheets/sheet1.bin") && is_part("xl/workbook.bin"));
        assert!(!is_part("xl/printersettings/printersettings1.bin"));
        assert!(!is_part("xl/vbaproject.bin") && !is_part("xl/worksheets/sheet1.xml"));
    }
}
