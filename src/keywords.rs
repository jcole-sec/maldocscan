//! Counts the names and words in a PDF that say what it can do, and measures the entropy of its
//! bytes.
//!
//! This does what the program ran `pdfid.py` for, and reads the file the same way: as a run of
//! bytes in which words are found, without following the structure of the PDF. A file that is
//! broken on purpose is counted like any other, and a name that hides behind `#xx` codes, as in
//! `/J#61vaScript`, is counted under its plain spelling.

use std::collections::BTreeMap;

/// The names that are counted, in the order in which they are reported.
pub const NAMES: &[&str] = &[
    "/Page",
    "/Encrypt",
    "/ObjStm",
    "/JS",
    "/JavaScript",
    "/AA",
    "/OpenAction",
    "/AcroForm",
    "/JBIG2Decode",
    "/RichMedia",
    "/Launch",
    "/EmbeddedFile",
    "/XFA",
    "/URI",
];

/// The words of the structure of a PDF that are counted.
pub const WORDS: &[&str] = &[
    "obj",
    "endobj",
    "stream",
    "endstream",
    "xref",
    "trailer",
    "startxref",
];

/// The name under which the end-of-file markers are counted.
pub const END_OF_FILE: &str = "%%EOF";

/// How far into a file its `%PDF` header may start.
const HEADER_WITHIN: usize = 1024;

/// What was counted in one file.
#[derive(Debug, Default, PartialEq)]
pub struct Counts {
    /// The header, for example `%PDF-1.7`, if the file has one near its start.
    pub header: Option<String>,
    /// How often each of [`NAMES`] is in the file.
    pub names: BTreeMap<String, i64>,
    /// How many of those were written with `#xx` codes. Only names with such a spelling are here.
    pub hidden_names: BTreeMap<String, i64>,
    /// How often each of [`WORDS`] and the end-of-file marker are in the file.
    pub words: BTreeMap<String, i64>,
    /// How many bytes follow the last end-of-file marker, if there is a marker.
    pub after_last_end_of_file: Option<u64>,
    /// The entropy in bits per byte of the whole file (`total`), of what is inside streams
    /// (`streams`, left out if there are none) and of the rest (`outside_streams`).
    pub entropy: BTreeMap<String, f64>,
}

/// Counts the bytes of the whole file and of the part inside streams.
struct Entropy {
    all: [u64; 256],
    streams: [u64; 256],
}

impl Entropy {
    fn add(&mut self, byte: u8, inside_stream: bool) {
        self.all[byte as usize] += 1;
        if inside_stream {
            self.streams[byte as usize] += 1;
        }
    }

    /// Takes the word `endstream` out of the part inside streams, of which it is the end.
    fn end_stream(&mut self) {
        for byte in b"endstream" {
            let count = &mut self.streams[*byte as usize];
            *count = count.saturating_sub(1);
        }
    }

    fn of(counts: &[u64; 256]) -> Option<f64> {
        let total: u64 = counts.iter().sum();
        if total == 0 {
            return None;
        }
        let bits: f64 = counts
            .iter()
            .filter(|&&count| count > 0)
            .map(|&count| {
                let share = count as f64 / total as f64;
                -share * share.log2()
            })
            .sum();
        Some((bits * 1_000_000.0).round() / 1_000_000.0)
    }

    fn result(&self) -> BTreeMap<String, f64> {
        let mut outside = [0u64; 256];
        for (byte, count) in outside.iter_mut().enumerate() {
            *count = self.all[byte] - self.streams[byte];
        }
        let mut result = BTreeMap::new();
        for (name, counts) in [
            ("total", &self.all),
            ("streams", &self.streams),
            ("outside_streams", &outside),
        ] {
            if let Some(entropy) = Self::of(counts) {
                result.insert(name.to_string(), entropy);
            }
        }
        result
    }
}

/// Finds the end-of-file markers: `%%EOF` followed by a line end, a space, a tab or the end of
/// the file.
#[derive(Default)]
struct EndOfFile {
    read: Vec<u8>,
    found: i64,
    bytes_after_last: u64,
}

impl EndOfFile {
    fn add(&mut self, byte: u8) {
        if self.found > 0 {
            self.bytes_after_last += 1;
        }
        let marker = END_OF_FILE.as_bytes();
        if self.read.len() < marker.len() {
            if byte == marker[self.read.len()] {
                self.read.push(byte);
            } else {
                self.read.clear();
            }
        } else if self.read == marker && matches!(byte, b'\n' | b'\r' | b' ' | b'\t') {
            self.found += 1;
            self.bytes_after_last = 0;
            if byte == b'\n' {
                self.read.clear();
            } else {
                self.read.push(byte);
            }
        } else {
            if self.read.ends_with(b"\r") && byte == b'\n' {
                self.bytes_after_last = 0;
            }
            self.read.clear();
        }
    }

    fn end(&mut self) {
        if self.read == END_OF_FILE.as_bytes() {
            self.found += 1;
            self.bytes_after_last = 0;
        }
    }
}

/// The word that is being read, and what is known when it ends.
struct Reader {
    word: Vec<u8>,
    /// The word follows a slash, so it is a name.
    name: bool,
    /// The word was written with at least one `#xx` code.
    hidden: bool,
    inside_stream: bool,
    /// How many bytes of text came one after the other up to the last byte.
    text_run: usize,
    /// How many bytes of text came right before the slash of the name.
    text_before: usize,
    counts: Counts,
    entropy: Entropy,
}

/// How many bytes of text have to stand before or after a name inside a stream for it to
/// count. The packed or encrypted data of a stream holds every short run of bytes sooner or
/// later, `/JS` and `/AA` among them, and those are no names.
const TEXT_AROUND: usize = 8;

fn is_text(byte: u8) -> bool {
    matches!(byte, 0x20..=0x7e | b'\t' | b'\r' | b'\n')
}

impl Reader {
    /// Ends the word that is being read. `rest` is the file from the byte after the word.
    fn end_word(&mut self, rest: &[u8]) {
        if self.word.is_empty() {
            return;
        }
        let word = String::from_utf8_lossy(&self.word).into_owned();
        if self.name {
            let by_chance = self.inside_stream
                && self.text_before < TEXT_AROUND
                && !(rest.len() >= TEXT_AROUND && rest[..TEXT_AROUND].iter().all(|&b| is_text(b)));
            if by_chance {
                // Bytes of a stream that happen to spell a name
            } else if let Some(count) = self.counts.names.get_mut(&format!("/{word}")) {
                *count += 1;
                if self.hidden {
                    *self
                        .counts
                        .hidden_names
                        .entry(format!("/{word}"))
                        .or_insert(0) += 1;
                }
            }
        } else {
            if let Some(count) = self.counts.words.get_mut(&word) {
                *count += 1;
            }
            if word == "stream" {
                self.inside_stream = true;
            } else if word == "endstream" {
                if self.inside_stream {
                    self.entropy.end_stream();
                }
                self.inside_stream = false;
            }
        }
        self.word.clear();
        self.hidden = false;
    }
}

/// Where the header ends and what it says, if `%PDF` is within the first bytes of the file.
fn header(data: &[u8]) -> Option<(usize, String)> {
    let start = &data[..data.len().min(HEADER_WITHIN)];
    let at = start.windows(4).position(|bytes| bytes == b"%PDF")?;
    let longest = (at + 13).min(start.len());
    let end = (at + 4..longest)
        .find(|&i| matches!(start[i], b'\n' | b'\r'))
        .unwrap_or(longest);
    let text: String = start[at..end]
        .iter()
        .take(10)
        .map(|&byte| byte as char)
        .collect();
    Some((end, text))
}

fn hex_digit(byte: Option<&u8>) -> Option<u8> {
    (*byte? as char).to_digit(16).map(|digit| digit as u8)
}

/// Counts the names and words in the bytes of a file.
pub fn count(data: &[u8]) -> Counts {
    let mut reader = Reader {
        word: Vec::new(),
        name: false,
        hidden: false,
        inside_stream: false,
        text_run: 0,
        text_before: 0,
        counts: Counts::default(),
        entropy: Entropy {
            all: [0; 256],
            streams: [0; 256],
        },
    };
    for name in NAMES {
        reader.counts.names.insert(name.to_string(), 0);
    }
    for word in WORDS {
        reader.counts.words.insert(word.to_string(), 0);
    }
    let mut end_of_file = EndOfFile::default();

    // The header is not searched for words: its version number is not one
    let mut at = 0;
    if let Some((end, text)) = header(data) {
        for &byte in &data[..end] {
            reader.entropy.add(byte, false);
        }
        reader.counts.header = Some(text);
        at = end;
    }

    while at < data.len() {
        let byte = data[at];
        if byte.is_ascii_alphanumeric() {
            reader.word.push(byte);
        } else if reader.name && byte == b'#' {
            // Inside a name, # and two hex digits stand for one character
            match (hex_digit(data.get(at + 1)), hex_digit(data.get(at + 2))) {
                (Some(high), Some(low)) => {
                    reader.word.push(high * 16 + low);
                    reader.hidden = true;
                    for &digit in &data[at + 1..at + 3] {
                        reader.entropy.add(digit, reader.inside_stream);
                        end_of_file.add(digit);
                    }
                    at += 2;
                }
                _ => reader.end_word(&data[at..]),
            }
        } else {
            reader.end_word(&data[at..]);
            reader.name = byte == b'/';
            reader.text_before = reader.text_run;
        }
        reader.text_run = match is_text(byte) {
            true => reader.text_run + 1,
            false => 0,
        };
        reader.entropy.add(byte, reader.inside_stream);
        end_of_file.add(byte);
        at += 1;
    }
    reader.end_word(&[]);
    end_of_file.end();

    let mut counts = reader.counts;
    counts
        .words
        .insert(END_OF_FILE.to_string(), end_of_file.found);
    if end_of_file.found > 0 {
        counts.after_last_end_of_file = Some(end_of_file.bytes_after_last);
    }
    counts.entropy = reader.entropy.result();
    counts
}

/// The readable text in the bytes of a file: every run of at least `shortest` printable ASCII
/// characters, one on each line. This is what the `strings` program prints.
pub fn readable_text(data: &[u8], shortest: usize) -> String {
    let mut text = String::new();
    let mut run = String::new();
    for &byte in data.iter().chain(std::iter::once(&0)) {
        if byte == b'\t' || (0x20..0x7f).contains(&byte) {
            run.push(byte as char);
            continue;
        }
        if run.len() >= shortest {
            text.push_str(&run);
            text.push('\n');
        }
        run.clear();
    }
    text
}

#[cfg(test)]
mod tests {
    use super::*;

    const SMALL: &[u8] = b"%PDF-1.4\n\
        1 0 obj\n<< /Type /Catalog /Pages 2 0 R /OpenAction 4 0 R >>\nendobj\n\
        2 0 obj\n<< /Type /Pages /Kids [3 0 R] /Count 1 >>\nendobj\n\
        3 0 obj\n<< /Type /Page /Parent 2 0 R >>\nendobj\n\
        4 0 obj\n<< /S /JavaScript /JS (app.alert\\(1\\)) >>\nendobj\n\
        5 0 obj\n<< /Length 5 >>\nstream\nhello\nendstream\nendobj\n\
        xref\n0 6\ntrailer\n<< /Root 1 0 R >>\nstartxref\n400\n%%EOF\n";

    fn names(data: &[u8]) -> Vec<(String, i64)> {
        count(data)
            .names
            .into_iter()
            .filter(|(_, count)| *count > 0)
            .collect()
    }

    fn pairs(expected: &[(&str, i64)]) -> Vec<(String, i64)> {
        expected
            .iter()
            .map(|(name, count)| (name.to_string(), *count))
            .collect()
    }

    #[test]
    fn names_and_words_are_counted() {
        let counts = count(SMALL);
        assert_eq!(counts.header.as_deref(), Some("%PDF-1.4"));
        assert_eq!(
            names(SMALL),
            pairs(&[
                ("/JS", 1),
                ("/JavaScript", 1),
                ("/OpenAction", 1),
                ("/Page", 1)
            ])
        );
        let words: Vec<(String, i64)> = counts.words.into_iter().collect();
        assert_eq!(
            words,
            pairs(&[
                ("%%EOF", 1),
                ("endobj", 5),
                ("endstream", 1),
                ("obj", 5),
                ("startxref", 1),
                ("stream", 1),
                ("trailer", 1),
                ("xref", 1)
            ])
        );
        assert_eq!(counts.after_last_end_of_file, Some(0));
        assert!(counts.hidden_names.is_empty());
    }

    #[test]
    fn every_name_is_reported_even_when_it_is_absent() {
        let counts = count(b"%PDF-1.4\n");
        assert_eq!(counts.names.len(), NAMES.len());
        assert!(counts.names.values().all(|&count| count == 0));
        assert_eq!(counts.words.len(), WORDS.len() + 1);
        assert_eq!(counts.after_last_end_of_file, None);
    }

    #[test]
    fn only_whole_names_are_counted() {
        // /Pages and /JSON are other names, and a word without a slash is not a name
        assert_eq!(names(b"%PDF-1.4\n/Pages /JSON JS /JS1 Launch"), vec![]);
        assert_eq!(names(b"%PDF-1.4\n/JS/Launch<</AA(/XFA)/URI[/URI]"), {
            pairs(&[
                ("/AA", 1),
                ("/JS", 1),
                ("/Launch", 1),
                ("/URI", 2),
                ("/XFA", 1),
            ])
        });
    }

    #[test]
    fn names_hidden_behind_hex_codes_are_counted() {
        let counts =
            count(b"%PDF-1.4\n<< /J#61vaScript 1 0 R /#4a#53 (x) /JS (y) /Open#41ction 2 0 R >>");
        let found: Vec<(String, i64)> = counts
            .names
            .into_iter()
            .filter(|(_, count)| *count > 0)
            .collect();
        assert_eq!(
            found,
            pairs(&[("/JS", 2), ("/JavaScript", 1), ("/OpenAction", 1)])
        );
        let hidden: Vec<(String, i64)> = counts.hidden_names.into_iter().collect();
        assert_eq!(
            hidden,
            pairs(&[("/JS", 1), ("/JavaScript", 1), ("/OpenAction", 1)])
        );
    }

    #[test]
    fn a_hash_that_is_not_a_hex_code_ends_the_name() {
        assert_eq!(
            names(b"%PDF-1.4\n/JS#zz /Launch#4"),
            pairs(&[("/JS", 1), ("/Launch", 1)])
        );
        // Outside a name, # is like any other character between words
        assert_eq!(count(b"%PDF-1.4\nobj#41 obj").words["obj"], 2);
    }

    #[test]
    fn a_file_without_a_header_is_still_counted() {
        let counts = count(b"garbage /JS (x) /Launch");
        assert_eq!(counts.header, None);
        assert_eq!((counts.names["/JS"], counts.names["/Launch"]), (1, 1));
    }

    #[test]
    fn the_header_may_follow_other_bytes() {
        let counts = count(b"\x00\x01junk%PDF-1.7\r\n/JS");
        assert_eq!(counts.header.as_deref(), Some("%PDF-1.7"));
        assert_eq!(counts.names["/JS"], 1);
    }

    #[test]
    fn end_of_file_markers_and_what_follows_the_last() {
        let counts = count(b"%PDF-1.4\n%%EOF\nmore\n%%EOF\r\ntrailing bytes");
        assert_eq!(counts.words[END_OF_FILE], 2);
        assert_eq!(counts.after_last_end_of_file, Some(14));
        // A marker at the very end counts without a line end, and one inside a word does not
        let counts = count(b"%PDF-1.4\n%%EOFx %%EOF");
        assert_eq!(
            (counts.words[END_OF_FILE], counts.after_last_end_of_file),
            (1, Some(0))
        );
    }

    #[test]
    fn bytes_of_a_stream_that_happen_to_spell_a_name_are_not_counted() {
        // Packed data holds every short run of bytes sooner or later
        let mut data = b"%PDF-1.4\n1 0 obj\n<< >>\nstream\n".to_vec();
        data.extend(b"\x00\x91\xfe/JS\x07\x80\xc3\x01\xff/AA\x8a\x02");
        data.extend(b"\nendstream\nendobj\n2 0 obj\n<< /AA 3 0 R >>\nendobj\n");
        let counts = count(&data);
        assert_eq!(counts.names["/JS"], 0);
        assert_eq!(counts.names["/AA"], 1);

        // Text in a stream is still read: with text before the name, or after it
        let mut data = b"%PDF-1.4\n1 0 obj\n<< >>\nstream\n".to_vec();
        data.extend(b"<< /S /JavaScript /JS (app.alert\\(1\\)) >>\x00\x91/JS 12 0 R >>");
        data.extend(b"\nendstream\nendobj\n");
        let counts = count(&data);
        assert_eq!(counts.names["/JS"], 2);
        assert_eq!(counts.names["/JavaScript"], 1);
    }

    #[test]
    fn entropy_is_measured_inside_and_outside_streams() {
        let mut data = b"%PDF-1.4\n1 0 obj\n<< >>\nstream\n".to_vec();
        data.extend((0..=255u8).cycle().take(256 * 64));
        data.extend(b"\nendstream\nendobj\n");
        let entropy = count(&data).entropy;
        assert!(entropy["streams"] > 7.99, "{entropy:?}");
        assert!(entropy["outside_streams"] < 6.0, "{entropy:?}");
        assert!(
            entropy["total"] > 7.9 && entropy["total"] <= 8.0,
            "{entropy:?}"
        );

        let entropy = count(b"%PDF-1.4\naaaaaaaa").entropy;
        assert!(!entropy.contains_key("streams"));
        assert!(entropy["total"] > 0.0 && entropy["total"] == entropy["outside_streams"]);
        assert!(count(b"").entropy.is_empty());
    }

    #[test]
    fn readable_text_is_the_runs_of_printable_characters() {
        let text = readable_text(
            b"\x00short\x01long enough\x02\ttabbed text\xff/S /URI\nlast one",
            6,
        );
        assert_eq!(text, "long enough\n\ttabbed text\n/S /URI\nlast one\n");
        assert_eq!(readable_text(b"abc", 4), "");
    }
}
