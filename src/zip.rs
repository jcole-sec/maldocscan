//! Reads ZIP files, which the Office Open XML formats (docx, xlsx, pptx and their kin) are.
//!
//! Only what those need is here: the list of entries from the central directory and from the
//! entries themselves, since programs differ in which of the two they go by, and entries that
//! are stored or deflated. The sizes that a file states are not trusted: a deflated entry is read until its
//! data ends or a limit is reached.
//!
//! Entries that are protected with a password are opened if the password is among those that
//! are tried: with the old encryption of ZIP files, and with AES as WinZip introduced it.

use crate::crypt;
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
    /// The checksum of the content that the file states.
    checksum: u32,
    /// The time of the entry, which stands in for the checksum when that is written after
    /// the data.
    time: u16,
}

/// How many passwords are tried on an entry that is encrypted with AES, where each takes a
/// thousand rounds of hashing.
const MOST_TRIED: usize = 400;

fn u16_at(data: &[u8], at: usize) -> Option<usize> {
    Some(u16::from_le_bytes(data.get(at..at + 2)?.try_into().ok()?) as usize)
}

fn u32_at(data: &[u8], at: usize) -> Option<usize> {
    Some(u32::from_le_bytes(data.get(at..at + 4)?.try_into().ok()?) as usize)
}

fn name(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).replace('\\', "/")
}

/// The entries that a central directory lists, and how far the places it gives are off.
/// `end` is where the end record of the directory is.
fn directory_at(data: &[u8], end: usize) -> Option<(Vec<Entry>, usize)> {
    let size = u32_at(data, end + 12)?;
    let stated = u32_at(data, end + 16)?;
    // The directory is where the end record says, or right before the end record if bytes
    // were put before the ZIP file and the places were not moved
    let is_directory = |at: &usize| {
        data.get(*at..end)
            .is_some_and(|rest| rest.starts_with(b"PK\x01\x02"))
    };
    let start = [Some(stated), end.checked_sub(size)]
        .into_iter()
        .flatten()
        .find(is_directory)?;
    let shift = start.checked_sub(stated)?;
    let mut at = start;
    let mut entries = Vec::new();
    // The count of the end record is not trusted: every entry that follows is taken
    while entries.len() < MOST_ENTRIES && is_directory(&at) {
        let name_length = u16_at(data, at + 28)?;
        let stated = u32_at(data, at + 42)?;
        let is_header = |at: usize| {
            data.get(at..)
                .is_some_and(|rest| rest.starts_with(b"PK\x03\x04"))
        };
        let moved = stated.saturating_add(shift);
        entries.push(Entry {
            name: name(data.get(at + 46..at + 46 + name_length)?),
            method: u16_at(data, at + 10)? as u16,
            packed: u32_at(data, at + 20)?,
            at: if is_header(moved) { moved } else { stated },
            encrypted: u16_at(data, at + 8)? & 1 == 1,
            checksum: u32_at(data, at + 16)? as u32,
            time: u16_at(data, at + 12)? as u16,
        });
        at += 46 + name_length + u16_at(data, at + 30)? + u16_at(data, at + 32)?;
    }
    (!entries.is_empty()).then_some((entries, shift))
}

/// The entries that the central directory at the end of the file lists. Of several end
/// records the last one that leads to a directory is taken: the comment of a ZIP file can
/// hold what looks like one.
fn from_directory(data: &[u8]) -> Option<(Vec<Entry>, usize)> {
    // The end record is in the last bytes, before a comment of at most 65535 bytes
    let earliest = data.len().saturating_sub(22 + 65_535);
    (earliest..=data.len().checked_sub(22)?)
        .rev()
        .filter(|&at| data[at..].starts_with(b"PK\x05\x06"))
        .take(16)
        .find_map(|end| directory_at(data, end))
}

/// Where the data of an entry starts in the file.
pub fn data_start(data: &[u8], entry: &Entry) -> Option<usize> {
    Some(entry.at + 30 + u16_at(data, entry.at + 26)? + u16_at(data, entry.at + 28)?)
}

/// Where a ZIP file that is read from its end stops: after its end record and the comment
/// of that record. `None` if the bytes have no directory.
pub fn end(data: &[u8]) -> Option<usize> {
    let earliest = data.len().saturating_sub(22 + 65_535);
    (earliest..=data.len().checked_sub(22)?)
        .rev()
        .filter(|&at| data[at..].starts_with(b"PK\x05\x06"))
        .take(16)
        .find(|&end| directory_at(data, end).is_some())
        .and_then(|end| Some(end + 22 + u16_at(data, end + 20)?))
}

/// Whether the bytes end as a ZIP file ends: with a directory that lists entries. A ZIP file
/// is read from its end, so it stays one with other bytes before it or with a first entry
/// that is damaged.
pub fn has_directory(data: &[u8]) -> bool {
    from_directory(data).is_some()
}

/// The entries that are found by their local headers, one after the other through the file.
/// `listed` says how much packed data follows a header that the directory lists: what is
/// inside that data is no entry of this file.
fn from_headers(data: &[u8], listed: &std::collections::HashMap<usize, usize>) -> Vec<Entry> {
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
                checksum: u32_at(data, at + 14)? as u32,
                time: u16_at(data, at + 10)? as u16,
            })
        })();
        let Some(entry) = header else {
            break;
        };
        let extra = u16_at(data, at + 28).unwrap_or(0);
        if let Some(&packed) = listed.get(&at) {
            at += 30 + entry.name.len() + extra + packed;
            continue;
        }
        // Four bytes of packed data can look like the start of a header by chance
        let is_entry = matches!(entry.method, 0 | 8 | 9 | 12 | 14 | 93 | 95 | 99)
            && u16_at(data, at + 4).is_some_and(|version| version & 0xff <= 63)
            && (1..=1024).contains(&entry.name.len())
            && !entry.name.chars().any(|character| character.is_control());
        if !is_entry {
            at += 4;
            continue;
        }
        at += 30 + entry.name.len() + extra + entry.packed;
        entries.push(entry);
    }
    entries
}

/// The entries of a ZIP file, and what the file has that programs read in different ways.
fn listing(data: &[u8]) -> (Vec<Entry>, Vec<String>) {
    let no_directory = std::collections::HashMap::new();
    let Some((mut entries, shift)) = from_directory(data) else {
        return (from_headers(data, &no_directory), Vec::new());
    };
    let mut odd = Vec::new();
    if shift > 0 {
        odd.push(format!(
            "the directory gives places that are {shift} bytes off"
        ));
    }
    let mut seen = std::collections::HashSet::new();
    for entry in &entries {
        if !seen.insert(entry.name.to_ascii_lowercase()) {
            odd.push(format!("{} is listed twice", entry.name));
        }
        // The name at the entry itself, which programs that do not use the directory read
        let local = u16_at(data, entry.at + 26)
            .and_then(|length| data.get(entry.at + 30..entry.at + 30 + length))
            .map(name);
        if local.as_ref().is_some_and(|local| *local != entry.name) {
            odd.push(format!(
                "{} is named {} at its data",
                entry.name,
                local.unwrap_or_default()
            ));
        }
    }
    // Entries that the directory does not list: of another ZIP file before this one, or
    // left out of the directory. A program that reads from the start shows them
    let listed = entries
        .iter()
        .map(|entry| (entry.at, entry.packed))
        .collect();
    for entry in from_headers(data, &listed) {
        if entries.len() >= MOST_ENTRIES {
            break;
        }
        odd.push(format!(
            "{} is not listed in the directory at the end",
            entry.name
        ));
        entries.push(entry);
    }
    (entries, odd)
}

/// Lists the entries of a ZIP file: those of the directory at its end, and those that are in
/// the file without being listed there. The list is empty if the file is not a ZIP file.
pub fn entries(data: &[u8]) -> Vec<Entry> {
    listing(data).0
}

/// What a ZIP file has that the programs that open it read in different ways, so that one
/// shows other files than another: entries that the directory does not list, a name that is
/// listed twice, a name at the data that is another one than in the directory, and places
/// that are off. Empty for an ordinary file.
pub fn oddities(data: &[u8]) -> Vec<String> {
    listing(data).1
}

fn checksum_table() -> &'static [u32; 256] {
    static TABLE: std::sync::OnceLock<[u32; 256]> = std::sync::OnceLock::new();
    TABLE.get_or_init(|| {
        let mut table = [0u32; 256];
        for (number, entry) in table.iter_mut().enumerate() {
            let mut value = number as u32;
            for _ in 0..8 {
                value = match value & 1 {
                    1 => 0xedb8_8320 ^ (value >> 1),
                    _ => value >> 1,
                };
            }
            *entry = value;
        }
        table
    })
}

/// The CRC-32 checksum that ZIP files have for their entries.
pub fn checksum(data: &[u8]) -> u32 {
    let table = checksum_table();
    !data.iter().fold(!0u32, |sum, byte| {
        table[((sum ^ *byte as u32) & 0xff) as usize] ^ (sum >> 8)
    })
}

/// The keys of the old encryption of ZIP files.
struct Keys([u32; 3]);

impl Keys {
    fn new(password: &[u8]) -> Keys {
        let mut keys = Keys([0x1234_5678, 0x2345_6789, 0x3456_7890]);
        for byte in password {
            keys.update(*byte);
        }
        keys
    }

    fn update(&mut self, byte: u8) {
        let table = checksum_table();
        let [first, second, third] = &mut self.0;
        *first = table[((*first ^ byte as u32) & 0xff) as usize] ^ (*first >> 8);
        *second = second
            .wrapping_add(*first & 0xff)
            .wrapping_mul(134_775_813)
            .wrapping_add(1);
        *third = table[((*third ^ (*second >> 24)) & 0xff) as usize] ^ (*third >> 8);
    }

    fn decrypt(&mut self, byte: u8) -> u8 {
        let mixed = (self.0[2] | 2) as u16;
        let plain = byte ^ (mixed.wrapping_mul(mixed ^ 1) >> 8) as u8;
        self.update(plain);
        plain
    }
}

/// What the header of an entry says about its AES encryption: the length of the key, and
/// how the content is packed.
fn aes_stated(extra: &[u8]) -> Option<(usize, u16)> {
    let mut at = 0;
    while let (Some(id), Some(size)) = (u16_at(extra, at), u16_at(extra, at + 2)) {
        let record = extra.get(at + 4..at + 4 + size)?;
        if id == 0x9901 && record.len() >= 7 {
            let strength = record[4] as usize;
            let method = u16::from_le_bytes([record[5], record[6]]);
            return (1..=3)
                .contains(&strength)
                .then_some((8 + 8 * strength, method));
        }
        at += 4 + size;
    }
    None
}

/// Unpacks the content of an entry, and checks it against the checksum if there is one.
fn unpacked(packed: &[u8], method: u16, limit: usize, wanted: Option<u32>) -> Option<Vec<u8>> {
    let content = match method {
        0 => packed.to_vec(),
        8 => filters::inflate(packed, limit, false)?,
        _ => return None,
    };
    (content.len() <= limit && wanted.is_none_or(|wanted| checksum(&content) == wanted))
        .then_some(content)
}

/// Reads one entry that is protected with a password, with the first of `passwords` that
/// opens it. Gives back the content and that password.
pub fn read_protected(
    data: &[u8],
    entry: &Entry,
    limit: usize,
    passwords: &[String],
) -> Result<(Vec<u8>, String), String> {
    let failed = |why: &str| format!("{} was not read: {why}", entry.name);
    let header = data
        .get(entry.at..)
        .filter(|header| header.starts_with(b"PK\x03\x04"))
        .ok_or_else(|| failed("its header is missing"))?;
    let cut_short = || failed("its header is cut short");
    let name_length = u16_at(header, 26).ok_or_else(cut_short)?;
    let extra_length = u16_at(header, 28).ok_or_else(cut_short)?;
    let start = 30 + name_length + extra_length;
    let extra = header.get(30 + name_length..start).ok_or_else(cut_short)?;
    let packed = header
        .get(start..)
        .map(|packed| &packed[..entry.packed.min(packed.len())])
        .ok_or_else(|| failed("its data is missing"))?;
    // The checksum is in the header, or after the data if the third flag says so. An entry
    // with the newer AES encryption has none
    let wanted = Some(entry.checksum).filter(|checksum| *checksum != 0);

    if entry.method == 99 {
        let (key_length, method) =
            aes_stated(extra).ok_or_else(|| failed("its encryption is not known"))?;
        let salt_length = key_length / 2;
        if packed.len() < salt_length + 12 {
            return Err(failed("its data is cut short"));
        }
        let (salt, rest) = packed.split_at(salt_length);
        let (check, rest) = rest.split_at(2);
        let (encrypted, code) = rest.split_at(rest.len() - 10);
        for password in passwords.iter().take(MOST_TRIED) {
            // The two bytes that tell a wrong password are in the last block of the key: that
            // block is made first, and the others only if it fits
            let hmac = crypt::HmacSha1::new(password.as_bytes());
            let last =
                crypt::pbkdf2_sha1_block(&hmac, salt, 1000, (2 * key_length / 20 + 1) as u32);
            if last[2 * key_length % 20..][..2] != *check {
                continue;
            }
            let keys = crypt::pbkdf2_sha1(password.as_bytes(), salt, 1000, 2 * key_length + 2);
            let (key, rest) = keys.split_at(key_length);
            let (signing, check_wanted) = rest.split_at(key_length);
            if check != check_wanted
                || crypt::HmacSha1::new(signing).of(&[encrypted])[..10] != *code
            {
                continue;
            }
            let mut content = encrypted.to_vec();
            crypt::Aes::new(key)
                .ok_or_else(|| failed("its key is not known"))?
                .apply_counted(&mut content);
            return unpacked(&content, method, limit, wanted)
                .map(|content| (content, password.clone()))
                .ok_or_else(|| failed("its data is damaged or too large"));
        }
        return Err(failed(
            "it is encrypted, and no password that is known opens it",
        ));
    }
    if !matches!(entry.method, 0 | 8) {
        return Err(failed(&format!(
            "packing method {} is not read",
            entry.method
        )));
    }
    if packed.len() < 12 {
        return Err(failed("its data is cut short"));
    }
    // The last of twelve bytes before the content is the high byte of the checksum, or of
    // the time. That fits one wrong password in 256, so the content is checked as well
    let checks = [(entry.checksum >> 24) as u8, (entry.time >> 8) as u8];
    for password in passwords {
        let mut keys = Keys::new(password.as_bytes());
        let mut last = 0;
        for byte in &packed[..12] {
            last = keys.decrypt(*byte);
        }
        if !checks.contains(&last) {
            continue;
        }
        let content: Vec<u8> = packed[12..]
            .iter()
            .map(|byte| keys.decrypt(*byte))
            .collect();
        // Without a checksum, content that is packed tells by unpacking whether the key fits
        if wanted.is_none() && entry.method == 0 {
            continue;
        }
        if let Some(content) = unpacked(&content, entry.method, limit, wanted) {
            return Ok((content, password.clone()));
        }
    }
    Err(failed(
        "it is encrypted, and no password that is known opens it",
    ))
}

/// The packed data of an entry, from its start to the end of the file.
fn packed_data<'a>(data: &'a [u8], entry: &Entry) -> Result<&'a [u8], &'static str> {
    // A header whose first bytes were overwritten is still one if it has the name of the
    // entry: Office offers to recover such a file
    let named = |header: &&[u8]| {
        u16_at(header, 26)
            .and_then(|length| header.get(30..30 + length))
            .is_some_and(|found| name(found) == entry.name)
    };
    let header = data
        .get(entry.at..)
        .filter(|header| header.starts_with(b"PK\x03\x04") || named(header))
        .ok_or("its header is missing")?;
    let start = (|| Some(30 + u16_at(header, 26)? + u16_at(header, 28)?))()
        .ok_or("its header is cut short")?;
    header.get(start..).ok_or("its data is missing")
}

/// The first bytes of an entry, at most `length` of them, to tell what kind of file it is
/// without unpacking all of it.
pub fn start(data: &[u8], entry: &Entry, length: usize) -> Option<Vec<u8>> {
    if entry.encrypted {
        return None;
    }
    let packed = packed_data(data, entry).ok()?;
    match entry.method {
        0 => Some(packed[..length.min(entry.packed).min(packed.len())].to_vec()),
        8 => filters::inflate(packed, length, false).map(|mut bytes| {
            bytes.truncate(length);
            bytes
        }),
        _ => None,
    }
}

/// A ZIP file with the given files, stored as they are. For parts that were found outside
/// a ZIP file and are to be read like the parts of one.
pub fn stored(files: &[(String, Vec<u8>)]) -> Vec<u8> {
    let mut data = Vec::new();
    let mut directory = Vec::new();
    for (name, content) in files {
        let at = data.len() as u32;
        // What both headers share: version, flags, method, time, date, checksum, sizes,
        // name length, extra length
        let mut shared = vec![20, 0, 0, 0, 0, 0];
        shared.extend([0u8; 4]);
        shared.extend(checksum(content).to_le_bytes());
        shared.extend((content.len() as u32).to_le_bytes());
        shared.extend((content.len() as u32).to_le_bytes());
        shared.extend((name.len() as u16).to_le_bytes());
        shared.extend([0, 0]);

        data.extend(b"PK\x03\x04");
        data.extend(&shared);
        data.extend(name.bytes());
        data.extend(content);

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

/// Reads one entry. `limit` is the most bytes it may have.
pub fn read(data: &[u8], entry: &Entry, limit: usize) -> Result<Vec<u8>, String> {
    let failed = |why: &str| format!("{} was not read: {why}", entry.name);
    if entry.encrypted {
        return Err(failed("it is encrypted"));
    }
    let packed = packed_data(data, entry).map_err(failed)?;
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

    /// Where the first of the given bytes are in the data.
    fn place(data: &[u8], mark: &[u8]) -> usize {
        data.windows(mark.len())
            .position(|bytes| bytes == mark)
            .unwrap()
    }

    #[test]
    fn a_zip_file_is_read_from_its_end() {
        // Bytes before the ZIP file, and the directory still gives the old places
        let mut data = vec![7u8; 1000];
        data.extend(zip(FILES, true));
        assert!(has_directory(&data) && !has_directory(b"PK\x03\x04 and no more"));
        assert_eq!(all(&data), expected());
        assert_eq!(
            oddities(&data),
            ["the directory gives places that are 1000 bytes off"]
        );
        assert_eq!(oddities(&zip(FILES, true)), Vec::<String>::new());

        // The end record counts fewer entries than the directory has
        let mut data = zip(FILES, false);
        let end = place(&data, b"PK\x05\x06");
        data[end + 8] = 1;
        data[end + 10] = 1;
        assert_eq!(all(&data), expected());

        // The comment holds what looks like an end record
        let mut data = zip(FILES, false);
        let length = data.len();
        data[length - 2] = 22;
        data.extend(b"PK\x05\x06");
        data.extend([0u8; 18]);
        assert_eq!(all(&data), expected());

        // The first bytes of the file were overwritten
        let mut data = zip(FILES, true);
        data[..4].fill(0);
        assert_eq!(all(&data), expected());
    }

    #[test]
    fn what_the_directory_and_the_entries_say_differently_is_noted() {
        // Two ZIP files one after the other: one program shows the first, another the last
        let mut data = zip(&[("first.txt", b"one")], false);
        let first = data.len();
        let mut second = zip(&[("second.txt", b"two")], false);
        // The places of the second one count from the start of the whole file
        let directory = place(&second, b"PK\x01\x02");
        let end = place(&second, b"PK\x05\x06");
        second[directory + 42..directory + 46].copy_from_slice(&(first as u32).to_le_bytes());
        second[end + 16..end + 20].copy_from_slice(&((first + directory) as u32).to_le_bytes());
        data.extend(second);
        assert_eq!(
            all(&data),
            [
                ("second.txt".to_string(), b"two".to_vec()),
                ("first.txt".to_string(), b"one".to_vec())
            ]
        );
        assert_eq!(
            oddities(&data),
            ["first.txt is not listed in the directory at the end"]
        );

        // A name that is listed twice, and a name at the data that is another one
        let mut data = zip(
            &[("a.txt", b"one"), ("a.txt", b"two"), ("b.txt", b"x")],
            false,
        );
        let local = place(&data, b"b.txt");
        data[local] = b'c';
        assert_eq!(
            oddities(&data),
            ["a.txt is listed twice", "b.txt is named c.txt at its data"]
        );

        // A ZIP file that is stored in a ZIP file is one entry of it, and nothing is odd
        let inner = zip(&[("inner.txt", b"text")], false);
        let outer = zip(&[("inner.zip", &inner), ("other.txt", b"x")], false);
        assert_eq!(entries(&outer).len(), 2);
        assert_eq!(oddities(&outer), Vec::<String>::new());
    }

    #[test]
    fn the_start_of_an_entry_is_read_and_files_are_put_into_a_zip_file() {
        for deflate in [false, true] {
            let data = zip(FILES, deflate);
            let found = entries(&data);
            assert_eq!(start(&data, &found[1], 11).unwrap(), b"<w:document");
            assert_eq!(start(&data, &found[2], 11).unwrap(), b"");
        }
        let files: Vec<(String, Vec<u8>)> = expected();
        assert_eq!(all(&stored(&files)), expected());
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

    const PASSWORD: &str = "Sesame42!";
    const NOTE: &[u8] = b"A harmless file for the tests of maldocscan.\n";

    #[test]
    fn the_checksum_gives_the_known_result() {
        assert_eq!(checksum(b"123456789"), 0xcbf4_3926);
        assert_eq!(checksum(b""), 0);
    }

    #[test]
    fn entries_that_another_program_protected_are_opened() {
        // Written by Info-ZIP (the old encryption) and by pyzipper (AES)
        let files: [&[u8]; 3] = [
            include_bytes!("../tests/data/protected_zipcrypto.zip"),
            include_bytes!("../tests/data/protected_aes_128.zip"),
            include_bytes!("../tests/data/protected_aes_256.zip"),
        ];
        for data in files {
            let listed = entries(data);
            assert_eq!(listed.len(), 1);
            assert!(listed[0].encrypted);
            assert!(read(data, &listed[0], 1 << 20).is_err());
            let tried = [
                "wrong".to_string(),
                "Sesame42".to_string(),
                PASSWORD.to_string(),
            ];
            let (content, password) = read_protected(data, &listed[0], 1 << 20, &tried).unwrap();
            assert_eq!((content.as_slice(), password.as_str()), (NOTE, PASSWORD));
            assert!(read_protected(data, &listed[0], 1 << 20, &tried[..2]).is_err());
            assert!(read_protected(data, &listed[0], 1 << 20, &[]).is_err());
        }
    }

    #[test]
    fn a_wrong_password_that_passes_the_first_check_opens_nothing() {
        // One wrong password in 256 fits the byte that the old encryption checks first: the
        // checksum of the content tells them apart
        let data: &[u8] = include_bytes!("../tests/data/protected_zipcrypto.zip");
        let listed = entries(data);
        let wrong: Vec<String> = (0..5000).map(|number| format!("wrong{number}")).collect();
        assert!(read_protected(data, &listed[0], 1 << 20, &wrong).is_err());
        // Cut short, it does no harm
        for length in [0, 10, 60, 100, data.len() - 30] {
            let cut = &data[..length];
            for entry in entries(cut) {
                let _ = read_protected(cut, &entry, 1 << 20, &[PASSWORD.to_string()]);
            }
        }
        let cut_entry = Entry {
            packed: 5,
            ..listed[0].clone()
        };
        assert!(read_protected(data, &cut_entry, 1 << 20, &[PASSWORD.to_string()]).is_err());
    }
}
