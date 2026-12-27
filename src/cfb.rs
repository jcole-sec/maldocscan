//! Reads OLE files, also named compound files: the container of the older Office formats.
//!
//! Such a file is a small file system: sectors that are chained through an allocation table,
//! and a directory of storages (folders) and streams (files). Small streams are kept in a
//! stream of their own with smaller sectors. Nothing the file states is trusted: every chain
//! and every walk through the directory ends after as many steps as the file has room for.

/// The eight bytes every OLE file starts with.
pub const MAGIC: [u8; 8] = [0xd0, 0xcf, 0x11, 0xe0, 0xa1, 0xb1, 0x1a, 0xe1];
/// The most directory entries that are read.
const MOST_ENTRIES: usize = 20_000;
/// The largest stream of small streams that is read.
const LARGEST_MINI_STREAM: usize = 64 << 20;
/// Sector numbers from here on are marks, not sectors.
const LAST_SECTOR: u32 = 0xffff_fffa;
const NONE: u32 = 0xffff_ffff;

/// A storage or stream of an OLE file.
#[derive(Debug, Clone, PartialEq)]
pub struct Entry {
    /// The names from the root down to this entry, with `/` in between.
    pub path: String,
    pub name: String,
    pub is_stream: bool,
    /// The class identifier of a storage, as its sixteen bytes in the file.
    pub class: [u8; 16],
    pub size: u64,
    start: u32,
}

impl Entry {
    /// The path of the storage this entry is in. It is empty for an entry of the root.
    pub fn storage(&self) -> &str {
        match self.path.rfind('/') {
            Some(at) => &self.path[..at],
            None => "",
        }
    }
}

/// An OLE file that was opened.
pub struct File<'a> {
    data: &'a [u8],
    shift: u32,
    mini_shift: u32,
    cutoff: u64,
    table: Vec<u32>,
    mini_table: Vec<u32>,
    mini_stream: Vec<u8>,
    /// The class identifier of the root, which says what made the file.
    pub class: [u8; 16],
    /// All storages and streams below the root, sorted by path.
    pub entries: Vec<Entry>,
}

fn u16_at(data: &[u8], at: usize) -> Option<u32> {
    Some(u16::from_le_bytes(data.get(at..at + 2)?.try_into().ok()?) as u32)
}

fn u32_at(data: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(data.get(at..at + 4)?.try_into().ok()?))
}

/// A class identifier as it is written, for example `0002CE02-0000-0000-C000-000000000046`.
pub fn class_name(class: &[u8; 16]) -> String {
    format!(
        "{:02X}{:02X}{:02X}{:02X}-{:02X}{:02X}-{:02X}{:02X}-{:02X}{:02X}-{:02X}{:02X}{:02X}{:02X}{:02X}{:02X}",
        class[3], class[2], class[1], class[0], class[5], class[4], class[7], class[6], class[8],
        class[9], class[10], class[11], class[12], class[13], class[14], class[15]
    )
}

/// The sectors of a chain that starts at `start`.
fn chain(table: &[u32], start: u32) -> Vec<u32> {
    let mut sectors = Vec::new();
    let mut at = start;
    while at < LAST_SECTOR && (at as usize) < table.len() && sectors.len() <= table.len() {
        sectors.push(at);
        at = table[at as usize];
    }
    sectors
}

impl<'a> File<'a> {
    /// The bytes of one sector, or what is there of it in a file that was cut off.
    fn sector(&self, number: u32) -> &'a [u8] {
        let size = 1usize << self.shift;
        let from = (number as usize + 1).saturating_mul(size);
        let to = from.saturating_add(size).min(self.data.len());
        self.data.get(from..to).unwrap_or(&[])
    }

    /// The bytes of the chain of sectors that starts at `start`, at most `limit` of them.
    fn chained(&self, start: u32, limit: usize) -> Vec<u8> {
        let mut bytes = Vec::new();
        for sector in chain(&self.table, start) {
            if bytes.len() >= limit {
                break;
            }
            bytes.extend_from_slice(self.sector(sector));
        }
        bytes.truncate(limit);
        bytes
    }

    /// Opens an OLE file. `None` if the bytes are not one, or if its start cannot be read.
    pub fn open(data: &'a [u8]) -> Option<File<'a>> {
        if !data.starts_with(&MAGIC) || data.len() < 512 {
            return None;
        }
        let shift = u16_at(data, 30)?;
        let mini_shift = u16_at(data, 32)?;
        if !(7..=16).contains(&shift) || mini_shift == 0 || mini_shift > shift {
            return None;
        }
        let mut file = File {
            data,
            shift,
            mini_shift,
            cutoff: u32_at(data, 56)? as u64,
            table: Vec::new(),
            mini_table: Vec::new(),
            mini_stream: Vec::new(),
            class: [0; 16],
            entries: Vec::new(),
        };
        let size = 1usize << shift;
        let most_sectors = data.len() / size + 1;

        // Where the sectors of the allocation table are: the first 109 are named in the header,
        // further ones in sectors that are chained
        let mut table_sectors: Vec<u32> = (0..109)
            .filter_map(|index| u32_at(data, 76 + 4 * index))
            .collect();
        let mut more = u32_at(data, 68)?;
        let mut steps = 0;
        while more < LAST_SECTOR && steps < most_sectors {
            let sector = file.sector(more);
            let numbers = size / 4 - 1;
            table_sectors.extend((0..numbers).filter_map(|index| u32_at(sector, 4 * index)));
            more = u32_at(sector, 4 * numbers).unwrap_or(NONE);
            steps += 1;
        }
        for sector in table_sectors {
            if sector >= LAST_SECTOR || file.table.len() > most_sectors + size {
                continue;
            }
            let sector = file.sector(sector);
            file.table
                .extend((0..size / 4).map(|index| u32_at(sector, 4 * index).unwrap_or(NONE)));
        }

        // The directory
        let directory = file.chained(u32_at(data, 48)?, MOST_ENTRIES * 128);
        struct Raw {
            name: String,
            kind: u8,
            left: u32,
            right: u32,
            child: u32,
            class: [u8; 16],
            start: u32,
            size: u64,
        }
        let raw: Vec<Raw> = directory
            .chunks_exact(128)
            .map(|entry| {
                let length = (u16_at(entry, 64).unwrap_or(0) as usize).min(64);
                let units: Vec<u16> = entry[..length & !1]
                    .chunks_exact(2)
                    .map(|pair| u16::from_le_bytes([pair[0], pair[1]]))
                    .take_while(|&unit| unit != 0)
                    .collect();
                let mut size = u64::from_le_bytes(entry[120..128].try_into().unwrap_or([0; 8]));
                if shift == 9 {
                    size &= 0xffff_ffff; // the high half may hold leftovers in the older version
                }
                Raw {
                    name: String::from_utf16_lossy(&units),
                    kind: entry[66],
                    left: u32_at(entry, 68).unwrap_or(NONE),
                    right: u32_at(entry, 72).unwrap_or(NONE),
                    child: u32_at(entry, 76).unwrap_or(NONE),
                    class: entry[80..96].try_into().unwrap_or([0; 16]),
                    start: u32_at(entry, 116).unwrap_or(NONE),
                    size,
                }
            })
            .collect();
        let root = raw.first()?;
        file.class = root.class;

        // The small streams are in the stream of the root, with a table of their own
        file.mini_stream = file.chained(root.start, (root.size as usize).min(LARGEST_MINI_STREAM));
        let mini_table = file.chained(u32_at(data, 60)?, data.len());
        file.mini_table = mini_table
            .chunks_exact(4)
            .map(|number| u32::from_le_bytes([number[0], number[1], number[2], number[3]]))
            .collect();

        // The entries of a storage are a tree of siblings: it is walked without trusting it
        let mut seen = vec![false; raw.len()];
        let mut waiting = vec![(root.child, String::new())];
        while let Some((index, within)) = waiting.pop() {
            let Some(entry) = raw.get(index as usize) else {
                continue;
            };
            if std::mem::replace(&mut seen[index as usize], true) {
                continue;
            }
            waiting.push((entry.left, within.clone()));
            waiting.push((entry.right, within.clone()));
            let path = match within.is_empty() {
                true => entry.name.clone(),
                false => format!("{within}/{}", entry.name),
            };
            let is_stream = entry.kind == 2;
            if !is_stream {
                waiting.push((entry.child, path.clone()));
            }
            file.entries.push(Entry {
                path,
                name: entry.name.clone(),
                is_stream,
                class: entry.class,
                size: if is_stream { entry.size } else { 0 },
                start: entry.start,
            });
        }
        file.entries.sort_by(|one, other| one.path.cmp(&other.path));
        Some(file)
    }

    /// The bytes of a stream, at most `limit` of them.
    pub fn read(&self, entry: &Entry, limit: usize) -> Vec<u8> {
        if !entry.is_stream {
            return Vec::new();
        }
        let wanted = (entry.size.min(limit as u64)) as usize;
        if entry.size >= self.cutoff {
            return self.chained(entry.start, wanted);
        }
        let size = 1usize << self.mini_shift;
        let mut bytes = Vec::new();
        for sector in chain(&self.mini_table, entry.start) {
            if bytes.len() >= wanted {
                break;
            }
            let from = (sector as usize).saturating_mul(size);
            let to = from.saturating_add(size).min(self.mini_stream.len());
            bytes.extend_from_slice(self.mini_stream.get(from..to).unwrap_or(&[]));
        }
        bytes.truncate(wanted);
        bytes
    }

    /// The stream with this path, whatever the case of its letters.
    pub fn stream(&self, path: &str) -> Option<&Entry> {
        self.entries
            .iter()
            .find(|entry| entry.is_stream && entry.path.eq_ignore_ascii_case(path))
    }
}

#[cfg(test)]
pub mod samples {
    //! OLE files for tests.

    use std::collections::BTreeMap;

    const END: u32 = 0xffff_fffe;
    const NONE: u32 = 0xffff_ffff;

    struct Made {
        name: String,
        kind: u8,
        class: [u8; 16],
        children: Vec<usize>,
        content: Vec<u8>,
    }

    /// An OLE file with the given streams. A path names the storages a stream is in, with `/`
    /// in between.
    pub fn ole(streams: &[(&str, &[u8])]) -> Vec<u8> {
        ole_with_classes(streams, &[])
    }

    /// An OLE file with the given streams, and class identifiers for storages. The root has
    /// the empty path.
    pub fn ole_with_classes(streams: &[(&str, &[u8])], classes: &[(&str, [u8; 16])]) -> Vec<u8> {
        let mut made = vec![Made {
            name: "Root Entry".to_string(),
            kind: 5,
            class: [0; 16],
            children: Vec::new(),
            content: Vec::new(),
        }];
        let mut storages: BTreeMap<String, usize> = BTreeMap::new();
        storages.insert(String::new(), 0);
        for (path, content) in streams {
            let mut within = String::new();
            let mut parent = 0;
            let names: Vec<&str> = path.split('/').collect();
            for (at, name) in names.iter().enumerate() {
                let is_stream = at + 1 == names.len();
                within = match within.is_empty() {
                    true => name.to_string(),
                    false => format!("{within}/{name}"),
                };
                if !is_stream {
                    if let Some(&index) = storages.get(&within) {
                        parent = index;
                        continue;
                    }
                }
                made.push(Made {
                    name: name.to_string(),
                    kind: if is_stream { 2 } else { 1 },
                    class: [0; 16],
                    children: Vec::new(),
                    content: if is_stream {
                        content.to_vec()
                    } else {
                        Vec::new()
                    },
                });
                let index = made.len() - 1;
                made[parent].children.push(index);
                if !is_stream {
                    storages.insert(within.clone(), index);
                    parent = index;
                }
            }
        }
        for (path, class) in classes {
            made[storages[*path]].class = *class;
        }

        // Small streams go into the stream of the root, the others into sectors of their own
        let mut mini_stream = Vec::new();
        let mut mini_table: Vec<u32> = Vec::new();
        let mut starts = vec![END; made.len()];
        for (index, entry) in made.iter().enumerate() {
            if entry.kind != 2 || entry.content.is_empty() || entry.content.len() >= 4096 {
                continue;
            }
            let first = mini_table.len() as u32;
            let sectors = entry.content.len().div_ceil(64) as u32;
            starts[index] = first;
            mini_table.extend((1..sectors).map(|step| first + step));
            mini_table.push(END);
            mini_stream.extend(&entry.content);
            mini_stream.resize(mini_table.len() * 64, 0);
        }

        let sectors_of = |length: usize| length.div_ceil(512) as u32;
        let directory_sectors = sectors_of(made.len() * 128);
        let mini_table_sectors = sectors_of(mini_table.len() * 4);
        let mini_stream_sectors = sectors_of(mini_stream.len());
        let mut next = 0;
        let mut table: Vec<u32> = Vec::new();
        let mut run = |count: u32, table: &mut Vec<u32>| -> u32 {
            if count == 0 {
                return END;
            }
            let first = next;
            table.extend((1..count).map(|step| first + step));
            table.push(END);
            next += count;
            first
        };
        let directory_at = run(directory_sectors, &mut table);
        let mini_table_at = run(mini_table_sectors, &mut table);
        let mini_stream_at = run(mini_stream_sectors, &mut table);
        let mut large = Vec::new();
        for (index, entry) in made.iter().enumerate() {
            if entry.kind == 2 && entry.content.len() >= 4096 {
                starts[index] = run(sectors_of(entry.content.len()), &mut table);
                large.push(index);
            }
        }
        let table_sectors = (table.len() as u32).div_ceil(127);
        assert!(table_sectors <= 109);
        let table_at = table.len() as u32;
        table.extend(std::iter::repeat_n(0xffff_fffd, table_sectors as usize));
        table.resize(table_sectors as usize * 128, NONE);

        let mut data = Vec::new();
        data.extend(super::MAGIC);
        data.extend([0u8; 16]);
        data.extend([0x3e, 0, 3, 0, 0xfe, 0xff, 9, 0, 6, 0]);
        data.extend([0u8; 6]);
        data.extend(0u32.to_le_bytes());
        data.extend(table_sectors.to_le_bytes());
        data.extend(directory_at.to_le_bytes());
        data.extend(0u32.to_le_bytes());
        data.extend(4096u32.to_le_bytes());
        data.extend(mini_table_at.to_le_bytes());
        data.extend(mini_table_sectors.to_le_bytes());
        data.extend(END.to_le_bytes());
        data.extend(0u32.to_le_bytes());
        for index in 0..109 {
            let sector = if index < table_sectors {
                table_at + index
            } else {
                NONE
            };
            data.extend(sector.to_le_bytes());
        }
        assert_eq!(data.len(), 512);

        // The directory: the entries of a storage are chained to the right
        let mut right = vec![NONE; made.len()];
        for entry in &made {
            for pair in entry.children.windows(2) {
                right[pair[0]] = pair[1] as u32;
            }
        }
        for (index, entry) in made.iter().enumerate() {
            let mut name: Vec<u8> = entry
                .name
                .encode_utf16()
                .flat_map(|unit| unit.to_le_bytes())
                .collect();
            let length = name.len() as u16 + 2;
            name.resize(64, 0);
            data.extend(&name);
            data.extend(length.to_le_bytes());
            data.extend([entry.kind, 1]);
            data.extend(NONE.to_le_bytes());
            data.extend(right[index].to_le_bytes());
            let child = entry.children.first().map_or(NONE, |&child| child as u32);
            data.extend(child.to_le_bytes());
            data.extend(entry.class);
            data.extend([0u8; 20]);
            let (start, size) = match index {
                0 => (mini_stream_at, mini_stream.len()),
                _ => (starts[index], entry.content.len()),
            };
            data.extend(start.to_le_bytes());
            data.extend((size as u64).to_le_bytes());
        }
        let pad = |data: &mut Vec<u8>| data.resize(data.len().div_ceil(512) * 512, 0);
        pad(&mut data);
        data.extend(mini_table.iter().flat_map(|number| number.to_le_bytes()));
        while data.len() % 512 != 0 {
            data.extend(NONE.to_le_bytes());
        }
        data.extend(&mini_stream);
        pad(&mut data);
        for index in large {
            data.extend(&made[index].content);
            pad(&mut data);
        }
        data.extend(table.iter().flat_map(|number| number.to_le_bytes()));
        data
    }
}

#[cfg(test)]
mod tests {
    use super::samples::{ole, ole_with_classes};
    use super::*;

    #[test]
    fn small_and_large_streams_in_storages_are_read() {
        let large: Vec<u8> = (0..10_000u32).map(|number| (number % 251) as u8).collect();
        let data = ole(&[
            ("WordDocument", &large),
            ("Macros/VBA/dir", b"small"),
            ("Macros/VBA/Module1", &[7u8; 200]),
            ("Macros/PROJECT", b""),
            ("\u{1}CompObj", b"class"),
        ]);
        let file = File::open(&data).unwrap();
        let paths: Vec<&str> = file
            .entries
            .iter()
            .map(|entry| entry.path.as_str())
            .collect();
        assert_eq!(
            paths,
            [
                "\u{1}CompObj",
                "Macros",
                "Macros/PROJECT",
                "Macros/VBA",
                "Macros/VBA/Module1",
                "Macros/VBA/dir",
                "WordDocument"
            ]
        );
        assert_eq!(
            file.read(file.stream("worddocument").unwrap(), usize::MAX),
            large
        );
        assert_eq!(
            file.read(file.stream("Macros/VBA/dir").unwrap(), usize::MAX),
            b"small"
        );
        let module = file.stream("macros/vba/module1").unwrap();
        assert_eq!(file.read(module, usize::MAX), [7u8; 200]);
        assert_eq!(file.read(module, 10), [7u8; 10]);
        assert_eq!(module.storage(), "Macros/VBA");
        assert_eq!(file.stream("\u{1}CompObj").unwrap().storage(), "");
        assert!(file.stream("Macros").is_none());
        assert!(file
            .read(file.stream("Macros/PROJECT").unwrap(), 10)
            .is_empty());
    }

    #[test]
    fn class_identifiers_are_read_and_written_out() {
        let equation = [
            0x02, 0xce, 0x02, 0x00, 0, 0, 0, 0, 0xc0, 0, 0, 0, 0, 0, 0, 0x46,
        ];
        let data = ole_with_classes(
            &[("ObjectPool/_1/Equation Native", b"data")],
            &[("", equation), ("ObjectPool/_1", equation)],
        );
        let file = File::open(&data).unwrap();
        assert_eq!(
            class_name(&file.class),
            "0002CE02-0000-0000-C000-000000000046"
        );
        let storage = file
            .entries
            .iter()
            .find(|entry| entry.path == "ObjectPool/_1")
            .unwrap();
        assert_eq!(storage.class, equation);
        assert!(!storage.is_stream);
    }

    #[test]
    fn broken_files_do_no_harm() {
        assert!(File::open(b"").is_none());
        assert!(File::open(&[0u8; 600]).is_none());
        let good = ole(&[("A/B", &[1u8; 5000]), ("C", b"abc")]);
        // Cut off anywhere, and with any one byte of the tables changed
        for length in (0..good.len()).step_by(37) {
            if let Some(file) = File::open(&good[..length]) {
                for entry in &file.entries {
                    file.read(entry, 1 << 20);
                }
            }
        }
        for at in (8..good.len()).step_by(3) {
            let mut bad = good.clone();
            bad[at] ^= 0xff;
            if let Some(file) = File::open(&bad) {
                for entry in &file.entries {
                    file.read(entry, 1 << 20);
                }
            }
        }
        // A chain that runs in a circle ends
        let mut circle = good.clone();
        let table_at = circle.len() - 512;
        circle[table_at..table_at + 4].copy_from_slice(&0u32.to_le_bytes());
        let file = File::open(&circle).unwrap();
        for entry in &file.entries {
            file.read(entry, 1 << 20);
        }
    }
}
