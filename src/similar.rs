//! What files have in common: fingerprints of one file, and the groups of files in a batch
//! that share one.
//!
//! Files that were made by the same hand or the same kit share things that their hashes do
//! not show: the same macro with other addresses in it, the same file inside, the same
//! address, the same author and time of creation. A fingerprint is one such thing, written
//! so that it is the same in every file that has it. A group is made of the files that are
//! joined by a fingerprint, one to the next.
//!
//! A fingerprint says that files are alike, not that they are harmful. It adds nothing to
//! the score.

use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

/// The shortest code, in words, that is compared.
const FEWEST_WORDS: usize = 40;
/// How many words in a row are one piece of code that is compared.
const WORDS_IN_A_ROW: usize = 5;
/// How many numbers the sketch of a code has.
pub const SKETCH: usize = 64;
/// How many numbers of a sketch are one key under which alike sketches are looked for.
const KEY: usize = 4;
/// How many of the numbers of two sketches must be the same for the codes to count as alike.
/// The part of the numbers that are the same is near the part of the pieces that the codes share.
const ALIKE: usize = 58;
/// The smallest embedded file that joins files.
const SMALLEST_FILE: u64 = 512;
/// The most fingerprints of one kind that one file gives.
const MOST_OF_A_KIND: usize = 200;
/// Hosts whose addresses are in files of every origin.
const COMMON_HOSTS: &[&str] = &[
    "schemas.openxmlformats.org",
    "schemas.microsoft.com",
    "purl.org",
    "purl.oclc.org",
    "www.w3.org",
    "w3.org",
    "ns.adobe.com",
    "www.adobe.com",
    "www.microsoft.com",
    "go.microsoft.com",
    "office.microsoft.com",
    "www.iec.ch",
    "www.aiim.org",
    "www.npes.org",
    "www.color.org",
    "www.apple.com",
    "www.openoffice.org",
    "openoffice.org",
    "www.google.com",
    "localhost",
];
/// Times of creation that the programs put into every new file.
const COMMON_TIMES: &[&str] = &["1996-10-14T23:33:28Z", "2006-09-16T00:00:00Z"];

/// One thing that a file can have in common with others.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct Fingerprint {
    /// What it is of: `embedded_file`, `macro`, `code_sketch`, `unpacked_text`, `url` or
    /// `author_and_creation`.
    pub kind: String,
    /// The value that is the same in every file that has it.
    pub value: String,
    /// What in this file it was taken from.
    pub of: String,
}

/// What is taken from one file to make its fingerprints.
#[derive(Debug, Default)]
pub struct Material<'a> {
    /// The embedded files: name, size and SHA-256.
    pub embedded: Vec<(&'a str, u64, &'a str)>,
    /// The macros and scripts: name and source.
    pub code: Vec<(&'a str, &'a str)>,
    /// The texts that were unpacked: how, size and SHA-256.
    pub unpacked: Vec<(&'a str, u64, &'a str)>,
    pub urls: Vec<&'a str>,
    pub properties: Vec<(&'a str, &'a str)>,
}

/// The words of a source, written so that what is changed from file to file is the same:
/// without comments, in small letters, with `"` for every text and `0` for every number.
/// Words that are one name each stay, so the names of the functions that are called count.
pub fn words(source: &str) -> Vec<String> {
    let mut words = Vec::new();
    for line in source.lines() {
        let trimmed = line.trim_start();
        let lower = trimmed.to_ascii_lowercase();
        if lower.starts_with("attribute ") || lower.starts_with("rem ") || lower == "rem" {
            continue;
        }
        let characters: Vec<char> = lower.chars().collect();
        let mut at = 0;
        while at < characters.len() {
            let character = characters[at];
            if character.is_whitespace() {
                at += 1;
            } else if character == '"' {
                // A text, with `""` for a quote mark inside it
                at += 1;
                while at < characters.len() {
                    if characters[at] == '"' {
                        if characters.get(at + 1) == Some(&'"') {
                            at += 2;
                            continue;
                        }
                        break;
                    }
                    // In the scripts of pages and PDFs a quote mark is written after `\`
                    if characters[at] == '\\' && characters.get(at + 1) == Some(&'"') {
                        at += 1;
                    }
                    at += 1;
                }
                at += 1;
                words.push("\"".to_string());
            } else if character == '\'' {
                // A comment of Basic, or a text of a script: what follows on the line says
                // nothing that stays the same
                let closes = characters[at + 1..].iter().position(|&other| other == '\'');
                match closes {
                    Some(length) => {
                        at += length + 2;
                        words.push("\"".to_string());
                    }
                    None => break,
                }
            } else if character == '/' && characters.get(at + 1) == Some(&'/') {
                break;
            } else if character.is_ascii_digit() {
                while at < characters.len()
                    && (characters[at].is_ascii_alphanumeric() || characters[at] == '.')
                {
                    at += 1;
                }
                words.push("0".to_string());
            } else if character.is_alphanumeric() || character == '_' || character == '$' {
                let from = at;
                while at < characters.len()
                    && (characters[at].is_alphanumeric()
                        || characters[at] == '_'
                        || characters[at] == '$')
                {
                    at += 1;
                }
                words.push(characters[from..at].iter().collect());
            } else {
                words.push(character.to_string());
                at += 1;
            }
        }
    }
    words
}

fn mixed(mut value: u64) -> u64 {
    value ^= value >> 33;
    value = value.wrapping_mul(0xff51_afd7_ed55_8ccd);
    value ^= value >> 33;
    value = value.wrapping_mul(0xc4ce_b9fe_1a85_ec53);
    value ^ (value >> 33)
}

/// The sketch of a list of words: for each of 64 ways to number the pieces of the list, the
/// smallest number that a piece gets. Two lists that share most of their pieces share most
/// of these numbers. `None` if the list is too short to say anything.
pub fn sketch(words: &[String]) -> Option<[u32; SKETCH]> {
    if words.len() < FEWEST_WORDS {
        return None;
    }
    let mut pieces = BTreeSet::new();
    for piece in words.windows(WORDS_IN_A_ROW) {
        let mut value = 0xcbf2_9ce4_8422_2325u64;
        for word in piece {
            for byte in word.bytes().chain([0]) {
                value = (value ^ byte as u64).wrapping_mul(0x0000_0100_0000_01b3);
            }
        }
        pieces.insert(value);
    }
    let mut smallest = [u32::MAX; SKETCH];
    for piece in pieces {
        for (way, least) in smallest.iter_mut().enumerate() {
            let number =
                (mixed(piece ^ (way as u64).wrapping_mul(0x9e37_79b9_7f4a_7c15)) >> 32) as u32;
            *least = (*least).min(number);
        }
    }
    Some(smallest)
}

fn written(sketch: &[u32; SKETCH]) -> String {
    sketch
        .iter()
        .map(|number| format!("{number:08x}"))
        .collect()
}

fn read(value: &str) -> Option<[u32; SKETCH]> {
    if value.len() != SKETCH * 8 || !value.is_ascii() {
        return None;
    }
    let mut sketch = [0u32; SKETCH];
    for (at, number) in sketch.iter_mut().enumerate() {
        *number = u32::from_str_radix(&value[at * 8..at * 8 + 8], 16).ok()?;
    }
    Some(sketch)
}

/// How many numbers two sketches share.
fn same_numbers(one: &[u32; SKETCH], other: &[u32; SKETCH]) -> usize {
    one.iter().zip(other).filter(|(a, b)| a == b).count()
}

/// The host of an address, in small letters.
fn host(url: &str) -> String {
    let after = url.split_once("://").map_or(url, |(_, after)| after);
    let host = after.split(['/', '?', '#', '\\']).next().unwrap_or("");
    let host = host.rsplit_once('@').map_or(host, |(_, host)| host);
    host.split(':').next().unwrap_or("").to_ascii_lowercase()
}

/// The fingerprints of one file.
pub fn fingerprints(material: &Material) -> Vec<Fingerprint> {
    let mut found = BTreeSet::new();
    let mut of_kind: BTreeMap<&str, usize> = BTreeMap::new();
    let mut add = |kind: &'static str, value: String, of: &str| {
        let count = of_kind.entry(kind).or_insert(0);
        if *count < MOST_OF_A_KIND {
            *count += 1;
            found.insert(Fingerprint {
                kind: kind.to_string(),
                value,
                of: of.chars().take(120).collect(),
            });
        }
    };
    for (name, size, sha256) in &material.embedded {
        if *size >= SMALLEST_FILE {
            add("embedded_file", sha256.to_string(), name);
        }
    }
    let mut all = Vec::new();
    for (name, source) in &material.code {
        let words = words(source);
        if words.len() >= FEWEST_WORDS {
            add(
                "macro",
                crate::sha256_digest(words.join(" ").as_bytes())[..32].to_string(),
                name,
            );
        }
        all.extend(words);
    }
    if let Some(sketch) = sketch(&all) {
        add("code_sketch", written(&sketch), "all macros and scripts");
    }
    for (chain, size, sha256) in &material.unpacked {
        if *size >= 64 {
            add("unpacked_text", sha256.to_string(), chain);
        }
    }
    for url in &material.urls {
        let host = host(url);
        let is_common = host.is_empty()
            || COMMON_HOSTS
                .iter()
                .any(|common| host == *common || host.ends_with(&format!(".{common}")));
        // The first page of a site is named by files that have nothing else in common
        let after = url.split_once("://").map_or(*url, |(_, after)| after);
        let path = after
            .split_once('/')
            .map_or("", |(_, path)| path)
            .trim_end_matches(['/', '\\']);
        let is_number = !host.is_empty()
            && host
                .chars()
                .all(|character| character.is_ascii_digit() || character == '.');
        // The lists of a certificate authority are named in every file that is signed
        let lower = url.to_ascii_lowercase();
        let is_of_signature = ["crl", "ocsp", "cacerts", "cert"]
            .iter()
            .any(|start| host.starts_with(start))
            || [".crl", ".crt", ".cer", ".p7c"]
                .iter()
                .any(|ending| lower.ends_with(ending));
        if !is_common && !is_of_signature && (!path.is_empty() || is_number) {
            add("url", url.to_string(), "");
        }
    }
    let property = |name: &str| {
        material
            .properties
            .iter()
            .find(|(known, _)| *known == name)
            .map(|(_, value)| value.trim())
            .filter(|value| !value.is_empty())
    };
    if let (Some(author), Some(created)) = (
        property("author").or(property("last_modified_by")),
        property("created"),
    ) {
        // A time without an hour, and the times that are in every new file, are shared by
        // files that have nothing to do with each other
        let is_common = COMMON_TIMES.contains(&created)
            || created.contains("T00:00:00")
            || !created.chars().any(|character| character == ':');
        if !is_common {
            add(
                "author_and_creation",
                format!("{author} | {created}"),
                "properties",
            );
        }
    }
    found.into_iter().collect()
}

/// A group of files that share fingerprints, one with the next.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Group {
    /// The files, by their path in the folder.
    pub files: Vec<String>,
    /// What joins them.
    pub shared: Vec<Shared>,
}

/// One thing that some files of a group share.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct Shared {
    pub kind: String,
    pub value: String,
    /// The files that have it. For `code_sketch` the two files whose code is alike, and
    /// `value` says how much of it.
    pub files: Vec<String>,
}

struct Sets(Vec<usize>);

impl Sets {
    fn of(&mut self, mut member: usize) -> usize {
        while self.0[member] != member {
            self.0[member] = self.0[self.0[member]];
            member = self.0[member];
        }
        member
    }

    fn join(&mut self, one: usize, other: usize) {
        let (one, other) = (self.of(one), self.of(other));
        // The smaller number stays, so the result does not depend on the order
        self.0[one.max(other)] = one.min(other);
    }
}

/// The groups among files, each given with its name and its fingerprints. Files that share
/// nothing are in no group. The groups with the most files come first.
pub fn groups(files: &[(String, Vec<Fingerprint>)]) -> Vec<Group> {
    let mut sets = Sets((0..files.len()).collect());
    let mut shared: Vec<(usize, Shared)> = Vec::new();

    // The same value in more than one file
    let mut with: BTreeMap<(&str, &str), BTreeSet<usize>> = BTreeMap::new();
    let mut sketches = Vec::new();
    for (number, (_, fingerprints)) in files.iter().enumerate() {
        for fingerprint in fingerprints {
            match fingerprint.kind.as_str() {
                "code_sketch" => {
                    if let Some(sketch) = read(&fingerprint.value) {
                        sketches.push((number, sketch));
                    }
                }
                kind => {
                    with.entry((kind, fingerprint.value.as_str()))
                        .or_default()
                        .insert(number);
                }
            }
        }
    }
    for ((kind, value), members) in &with {
        let mut members = members.iter();
        let first = *members.next().expect("a value is in a file");
        let mut names = vec![files[first].0.clone()];
        for &member in members {
            sets.join(first, member);
            names.push(files[member].0.clone());
        }
        if names.len() > 1 {
            shared.push((
                first,
                Shared {
                    kind: kind.to_string(),
                    value: value.to_string(),
                    files: names,
                },
            ));
        }
    }

    // Code that is alike: sketches that share a key are compared
    let mut pairs = BTreeSet::new();
    for key in 0..SKETCH / KEY {
        let mut under: BTreeMap<&[u32], Vec<usize>> = BTreeMap::new();
        for (at, (_, sketch)) in sketches.iter().enumerate() {
            under
                .entry(&sketch[key * KEY..key * KEY + KEY])
                .or_default()
                .push(at);
        }
        for alike in under.values() {
            // Of very many files with one key each is compared with the first: they are
            // joined all the same
            for (place, &one) in alike.iter().enumerate() {
                let others = match alike.len() > 200 {
                    true => &alike[..1.min(place)],
                    false => &alike[..place],
                };
                for &other in others {
                    pairs.insert((other, one));
                }
            }
        }
    }
    for (one, other) in pairs {
        let ((first, sketch), (second, other_sketch)) = (&sketches[one], &sketches[other]);
        let same = same_numbers(sketch, other_sketch);
        if first == second || same < ALIKE {
            continue;
        }
        // Files that are joined already are not listed again: of many files that are all
        // alike, each is listed with one other
        let joined = sets.of(*first) == sets.of(*second);
        sets.join(*first, *second);
        if !joined {
            shared.push((
                *first,
                Shared {
                    kind: "code_sketch".to_string(),
                    value: format!("about {}% of the code is the same", same * 100 / SKETCH),
                    files: vec![files[*first].0.clone(), files[*second].0.clone()],
                },
            ));
        }
    }

    let mut groups: BTreeMap<usize, Group> = BTreeMap::new();
    for (number, (name, _)) in files.iter().enumerate() {
        let set = sets.of(number);
        groups
            .entry(set)
            .or_insert(Group {
                files: Vec::new(),
                shared: Vec::new(),
            })
            .files
            .push(name.clone());
    }
    for (member, what) in shared {
        let set = sets.of(member);
        if let Some(group) = groups.get_mut(&set) {
            group.shared.push(what);
        }
    }
    let mut groups: Vec<Group> = groups
        .into_values()
        .filter(|group| group.files.len() > 1)
        .collect();
    for group in &mut groups {
        group.files.sort();
        group.shared.sort();
        group.shared.dedup();
    }
    groups.sort_by(|one, other| {
        other
            .files
            .len()
            .cmp(&one.files.len())
            .then(one.files.cmp(&other.files))
    });
    groups
}

#[cfg(test)]
mod tests {
    use super::*;

    const MACRO: &str = r#"Attribute VB_Name = "Module1"
' Opens the page
Sub AutoOpen()
    Dim shell As Object
    Dim address As String
    address = "http://one.example.test/a.bin"
    Set shell = CreateObject("WScript.Shell")
    For count = 1 To 3
        shell.Run "cmd /c start " & address, 0, False
    Next count
    If Len(address) > 10 Then MsgBox "done": Exit Sub
End Sub
"#;

    fn of(code: &[(&str, &str)], urls: &[&str], properties: &[(&str, &str)]) -> Vec<Fingerprint> {
        fingerprints(&Material {
            code: code.to_vec(),
            urls: urls.to_vec(),
            properties: properties.to_vec(),
            ..Material::default()
        })
    }

    fn kinds(fingerprints: &[Fingerprint]) -> Vec<&str> {
        fingerprints.iter().map(|one| one.kind.as_str()).collect()
    }

    #[test]
    fn a_source_is_written_as_its_words() {
        assert_eq!(
            words("Attribute VB_Name = \"M\"\r\nRem all\r\n x = \"a \"\"b\"\" c\" & 0x1F + 2.5 ' why\r\nCall Run_It(y)"),
            ["x", "=", "\"", "&", "0", "+", "0", "call", "run_it", "(", "y", ")"]
        );
        // A script: texts in either quote marks, and comments
        assert_eq!(
            words("var a = 'one' + \"t\\\"wo\"; // note\nrun(a);"),
            ["var", "a", "=", "\"", "+", "\"", ";", "run", "(", "a", ")", ";"]
        );
        assert!(words("").is_empty());
    }

    #[test]
    fn the_same_macro_with_other_texts_has_the_same_fingerprint() {
        let other = MACRO
            .replace(
                "http://one.example.test/a.bin",
                "https://two.example.test/b/c.dll",
            )
            .replace("1 To 3", "1 To 7")
            .replace("' Opens the page", "' Something else")
            .replace("    Dim", "\tDim");
        let (one, two) = (
            of(&[("Module1", MACRO)], &[], &[]),
            of(&[("M", &other)], &[], &[]),
        );
        assert_eq!(kinds(&one), ["code_sketch", "macro"]);
        assert_eq!(one[1].value.len(), 32);
        assert_eq!(one[0].value, two[0].value);
        assert_eq!(one[1].value, two[1].value);
        assert_eq!(one[1].of, "Module1");

        // A name that is changed gives another fingerprint
        let renamed = MACRO.replace("shell", "thing");
        assert_ne!(
            of(&[("Module1", &renamed)], &[], &[])[1].value,
            one[1].value
        );
        // Code of a few words says nothing
        assert!(of(&[("M", "Sub A()\r\nEnd Sub")], &[], &[]).is_empty());
    }

    #[test]
    fn what_every_file_has_is_no_fingerprint() {
        let found = of(
            &[],
            &[
                "http://schemas.openxmlformats.org/officeDocument/2006/relationships",
                "http://ns.adobe.com/xap/1.0/",
                "https://one.example.test",
                "https://one.example.test/",
                "http://crl3.digicert.example/Root.crl",
                "http://ocsp.example.test/status",
                "https://one.example.test/get.php?id=1",
                "http://198.51.100.7/",
            ],
            &[],
        );
        let values: Vec<&str> = found.iter().map(|one| one.value.as_str()).collect();
        assert_eq!(
            values,
            [
                "http://198.51.100.7/",
                "https://one.example.test/get.php?id=1"
            ]
        );

        let time = |created: &str| of(&[], &[], &[("author", "A"), ("created", created)]);
        assert_eq!(
            time("2026-03-01T09:21:07Z")[0].value,
            "A | 2026-03-01T09:21:07Z"
        );
        assert_eq!(time("2026-03-01T09:21:07Z")[0].kind, "author_and_creation");
        assert!(time("2006-09-16T00:00:00Z").is_empty());
        assert!(time("1996-10-14T23:33:28Z").is_empty());
        assert!(time("2026-03-01").is_empty());
        assert!(of(&[], &[], &[("created", "2026-03-01T09:21:07Z")]).is_empty());

        let files = fingerprints(&Material {
            embedded: vec![("small.bin", 100, "aa"), ("large.bin", 4096, "bb")],
            unpacked: vec![("Base64", 10, "cc"), ("Base64", 500, "dd")],
            ..Material::default()
        });
        let values: Vec<&str> = files.iter().map(|one| one.value.as_str()).collect();
        assert_eq!(values, ["bb", "dd"]);
    }

    /// A long source of many different lines, and the same with every `step`th line changed.
    fn long(changed_every: usize) -> String {
        (0..400)
            .map(
                |line| match changed_every > 0 && line % changed_every == 0 {
                    true => format!("other{line} = Mid(text{line}, {line}) + extra{line}\r\n"),
                    false => format!("value{line} = Left(name{line}, {line}) & part{line}\r\n"),
                },
            )
            .collect()
    }

    #[test]
    fn code_that_is_alike_has_sketches_that_are_alike() {
        let sketch_of = |source: &str| sketch(&words(source)).unwrap();
        let whole = sketch_of(&long(0));
        assert_eq!(same_numbers(&whole, &sketch_of(&long(0))), SKETCH);
        // One line in a hundred is changed, one in three, and all
        assert!(same_numbers(&whole, &sketch_of(&long(100))) >= ALIKE);
        assert!(same_numbers(&whole, &sketch_of(&long(3))) < ALIKE);
        assert!(same_numbers(&whole, &sketch_of(&long(1))) < 4);
        assert_eq!(read(&written(&whole)), Some(whole));
        assert_eq!(read("abc"), None);
        assert_eq!(read(&"zz".repeat(SKETCH * 4)), None);
    }

    #[test]
    fn files_that_share_a_fingerprint_are_one_group() {
        let print = |kind: &str, value: &str| Fingerprint {
            kind: kind.to_string(),
            value: value.to_string(),
            of: String::new(),
        };
        let sketch = |source: &str| {
            print(
                "code_sketch",
                &written(&super::sketch(&words(source)).unwrap()),
            )
        };
        let files = vec![
            (
                "a.doc".to_string(),
                vec![print("macro", "m1"), print("url", "u1")],
            ),
            ("b.doc".to_string(), vec![print("macro", "m1")]),
            (
                "c.doc".to_string(),
                vec![print("url", "u1"), print("embedded_file", "e1")],
            ),
            (
                "d.doc".to_string(),
                vec![print("embedded_file", "e2"), sketch(&long(0))],
            ),
            (
                "e.doc".to_string(),
                vec![print("embedded_file", "e3"), sketch(&long(100))],
            ),
            (
                "f.doc".to_string(),
                vec![print("embedded_file", "e4"), sketch(&long(3))],
            ),
            ("g.doc".to_string(), vec![]),
            // The kind is part of what is compared
            ("h.doc".to_string(), vec![print("url", "e4")]),
        ];
        let groups = groups(&files);
        assert_eq!(groups.len(), 2);
        assert_eq!(groups[0].files, ["a.doc", "b.doc", "c.doc"]);
        assert_eq!(
            groups[0].shared,
            [
                Shared {
                    kind: "macro".into(),
                    value: "m1".into(),
                    files: vec!["a.doc".into(), "b.doc".into()]
                },
                Shared {
                    kind: "url".into(),
                    value: "u1".into(),
                    files: vec!["a.doc".into(), "c.doc".into()]
                },
            ]
        );
        assert_eq!(groups[1].files, ["d.doc", "e.doc"]);
        assert_eq!(groups[1].shared.len(), 1);
        assert_eq!(groups[1].shared[0].kind, "code_sketch");
        assert!(
            groups[1].shared[0].value.starts_with("about 9"),
            "{}",
            groups[1].shared[0].value
        );

        // The order of the files changes nothing
        let mut turned = files.clone();
        turned.reverse();
        let again = super::groups(&turned);
        assert_eq!(again.len(), 2);
        assert_eq!(again[0].files, groups[0].files);
        assert_eq!(again[1].files, groups[1].files);
        assert!(super::groups(&[]).is_empty());
    }
}
