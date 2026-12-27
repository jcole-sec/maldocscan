//! Reads ZIP files, which the Office Open XML formats (docx, xlsx, pptx and their kin) are.
//!
//! Only what those need is here: the list of entries from the central directory, or from the
//! entries themselves if the directory is missing or damaged, and entries that are stored or
//! deflated. The sizes that a file states are not trusted: a deflated entry is read until its
//! data ends or a limit is reached.

use crate::filters;

/// The most entries that are listed.
const MOST_ENTRIES: usize = 10_000;

/// One file inside a ZIP file.
#[derive(Debug, Clone, PartialEq)]
pub struct Entry {
    pub name: String,
    /// How it is packed: 0 is stored as it is, 8 is deflated.
    method: u16,
    /// The size of the packed data that the file states.
    packed: usize,
    /// Where its local header is.
    at: usize,
    pub encrypted: bool,
}

fn u16_at(data: &[u8], at: usize) -> Option<usize> {
    Some(u16::from_le_bytes(data.get(at..at + 2)?.try_into().ok()?) as usize)
}

fn u32_at(data: &[u8], at: usize) -> Option<usize> {
    Some(u32::from_le_bytes(data.get(at..at + 4)?.try_into().ok()?) as usize)
}

fn name(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).replace('\\', "/")
}

/// The entries that the central directory at the end of the file lists.
fn from_directory(data: &[u8]) -> Option<Vec<Entry>> {
    // The end record is in the last bytes, before a comment of at most 65535 bytes
    let earliest = data.len().saturating_sub(22 + 65_535);
    let end = (earliest..=data.len().checked_sub(22)?)
        .rev()
        .find(|&at| data[at..].starts_with(b"PK\x05\x06"))?;
    let count = u16_at(data, end + 10)?;
    let mut at = u32_at(data, end + 16)?;
    let mut entries = Vec::new();
    for _ in 0..count.min(MOST_ENTRIES) {
        if !data.get(at..)?.starts_with(b"PK\x01\x02") {
            break;
        }
        let name_length = u16_at(data, at + 28)?;
        entries.push(Entry {
            name: name(data.get(at + 46..at + 46 + name_length)?),
            method: u16_at(data, at + 10)? as u16,
            packed: u32_at(data, at + 20)?,
            at: u32_at(data, at + 42)?,
            encrypted: u16_at(data, at + 8)? & 1 == 1,
        });
        at += 46 + name_length + u16_at(data, at + 30)? + u16_at(data, at + 32)?;
    }
    (!entries.is_empty()).then_some(entries)
}

/// The entries that are found by their local headers, one after the other through the file.
fn from_headers(data: &[u8]) -> Vec<Entry> {
    let mut entries = Vec::new();
    let mut at = 0;
    while entries.len() < MOST_ENTRIES {
        let Some(found) = data
            .get(at..)
            .and_then(|rest| rest.windows(4).position(|bytes| bytes == b"PK\x03\x04"))
        else {
            break;
        };
        at += found;
        let header = (|| {
            let name_length = u16_at(data, at + 26)?;
            Some(Entry {
                name: name(data.get(at + 30..at + 30 + name_length)?),
                method: u16_at(data, at + 8)? as u16,
                packed: u32_at(data, at + 18)?,
                at,
                encrypted: u16_at(data, at + 6)? & 1 == 1,
            })
        })();
        match header {
            Some(entry) => {
                at += 30 + entry.name.len() + entry.packed;
                entries.push(entry);
            }
            None => break,
        }
    }
    entries
}

/// Lists the entries of a ZIP file. The list is empty if the file is not one.
pub fn entries(data: &[u8]) -> Vec<Entry> {
    from_directory(data).unwrap_or_else(|| from_headers(data))
}

/// Reads one entry. `limit` is the most bytes it may have.
pub fn read(data: &[u8], entry: &Entry, limit: usize) -> Result<Vec<u8>, String> {
    let failed = |why: &str| format!("{} was not read: {why}", entry.name);
    if entry.encrypted {
        return Err(failed("it is encrypted"));
    }
    let header = data
        .get(entry.at..)
        .filter(|header| header.starts_with(b"PK\x03\x04"))
        .ok_or_else(|| failed("its header is missing"))?;
    let start = (|| Some(30 + u16_at(header, 26)? + u16_at(header, 28)?))()
        .ok_or_else(|| failed("its header is cut short"))?;
    let packed = header
        .get(start..)
        .ok_or_else(|| failed("its data is missing"))?;
    let content = match entry.method {
        0 => packed[..entry.packed.min(packed.len())].to_vec(),
        8 => filters::inflate(packed, limit, false).ok_or_else(|| failed("its data is damaged"))?,
        method => return Err(failed(&format!("packing method {method} is not read"))),
    };
    if content.len() > limit {
        return Err(failed(&format!("it is larger than {limit} bytes")));
    }
    Ok(content)
}

#[cfg(test)]
pub mod samples {
    //! ZIP files for tests.

    /// A ZIP file with the given entries. An entry is deflated if `deflate` says so, and stored
    /// as it is otherwise.
    pub fn zip(files: &[(&str, &[u8])], deflate: bool) -> Vec<u8> {
        let mut data = Vec::new();
        let mut directory = Vec::new();
        for (name, content) in files {
            let packed = if deflate {
                miniz_oxide::deflate::compress_to_vec(content, 6)
            } else {
                content.to_vec()
            };
            let method: u16 = if deflate { 8 } else { 0 };
            let at = data.len() as u32;
            // What both headers share: version, flags, method, time, date, checksum, sizes, name length, extra length
            let mut shared = vec![20, 0, 0, 0];
            shared.extend(method.to_le_bytes());
            shared.extend([0u8; 8]);
            shared.extend((packed.len() as u32).to_le_bytes());
            shared.extend((content.len() as u32).to_le_bytes());
            shared.extend((name.len() as u16).to_le_bytes());
            shared.extend([0, 0]);

            data.extend(b"PK\x03\x04");
            data.extend(&shared);
            data.extend(name.bytes());
            data.extend(&packed);

            directory.extend(b"PK\x01\x02\x14\x00");
            directory.extend(&shared);
            directory.extend([0u8; 10]); // comment length, disk, attributes
            directory.extend(at.to_le_bytes());
            directory.extend(name.bytes());
        }
        let directory_at = data.len() as u32;
        data.extend(&directory);
        data.extend(b"PK\x05\x06\x00\x00\x00\x00");
        data.extend((files.len() as u16).to_le_bytes());
        data.extend((files.len() as u16).to_le_bytes());
        data.extend((directory.len() as u32).to_le_bytes());
        data.extend(directory_at.to_le_bytes());
        data.extend([0, 0]);
        data
    }
}

#[cfg(test)]
mod tests {
    use super::samples::zip;
    use super::*;

    const LIMIT: usize = 1 << 20;
    const FILES: &[(&str, &[u8])] = &[
        ("[Content_Types].xml", b"<Types/>"),
        (
            "word/document.xml",
            b"<w:document>text text text text text</w:document>",
        ),
        ("empty", b""),
    ];

    fn all(data: &[u8]) -> Vec<(String, Vec<u8>)> {
        entries(data)
            .iter()
            .map(|entry| (entry.name.clone(), read(data, entry, LIMIT).unwrap()))
            .collect()
    }

    fn expected() -> Vec<(String, Vec<u8>)> {
        FILES
            .iter()
            .map(|(name, content)| (name.to_string(), content.to_vec()))
            .collect()
    }

    #[test]
    fn stored_and_deflated_entries_are_read() {
        assert_eq!(all(&zip(FILES, false)), expected());
        assert_eq!(all(&zip(FILES, true)), expected());
    }

    #[test]
    fn a_file_without_its_directory_is_read_from_its_entries() {
        for deflate in [false, true] {
            let whole = zip(FILES, deflate);
            let cut = &whole[..whole
                .windows(4)
                .position(|bytes| bytes == b"PK\x01\x02")
                .unwrap()];
            assert_eq!(all(cut), expected());
        }
    }

    #[test]
    fn bytes_before_the_zip_and_a_comment_after_it_do_no_harm() {
        let mut data = zip(FILES, true);
        let length = data.len();
        data[length - 2] = 7; // the length of the comment
        data.extend(b"comment");
        assert_eq!(all(&data), expected());
    }

    #[test]
    fn a_wrong_size_does_not_stop_a_deflated_entry_from_being_read() {
        let mut data = zip(&[("a.xml", b"content content content content")], true);
        // The packed size in the directory and in the local header says zero
        let directory = data
            .windows(4)
            .position(|bytes| bytes == b"PK\x01\x02")
            .unwrap();
        data[directory + 20..directory + 24].fill(0);
        data[18..22].fill(0);
        assert_eq!(
            all(&data),
            [(
                "a.xml".to_string(),
                b"content content content content".to_vec()
            )]
        );
    }

    #[test]
    fn what_cannot_be_read_is_an_error() {
        let data = zip(&[("big.xml", &[b'x'; 5000])], true);
        let entry = &entries(&data)[0];
        let error = read(&data, entry, 100).unwrap_err();
        assert!(
            error.contains("big.xml") && error.contains("larger than 100"),
            "{error}"
        );

        let mut encrypted = zip(FILES, false);
        let directory = encrypted
            .windows(4)
            .position(|bytes| bytes == b"PK\x01\x02")
            .unwrap();
        encrypted[directory + 8] = 1;
        let entry = &entries(&encrypted)[0];
        assert!(
            entry.encrypted
                && read(&encrypted, entry, LIMIT)
                    .unwrap_err()
                    .contains("encrypted")
        );

        let mut unknown = zip(FILES, false);
        let directory = unknown
            .windows(4)
            .position(|bytes| bytes == b"PK\x01\x02")
            .unwrap();
        unknown[directory + 10] = 99;
        assert!(read(&unknown, &entries(&unknown)[0], LIMIT)
            .unwrap_err()
            .contains("method 99"));
    }

    #[test]
    fn what_is_not_a_zip_file_has_no_entries() {
        assert_eq!(entries(b""), []);
        assert_eq!(
            entries(b"plain text that is long enough to hold an end record"),
            []
        );
        assert_eq!(entries(b"PK\x03\x04"), []);
        // An end record that points nowhere
        let mut data = zip(FILES, false);
        let length = data.len();
        data[length - 6..length - 2].fill(0xff);
        let cut = &data[data
            .windows(4)
            .position(|bytes| bytes == b"PK\x01\x02")
            .unwrap()..];
        assert_eq!(entries(cut), []);
    }
}
