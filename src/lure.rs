//! Tells a PDF that is a lure from an ordinary document.
//!
//! A lure has no script and no program in it. It is a page that shows a picture or a short
//! letter and has a link, and all it is for is that the reader follows the link (Stivala et
//! al., 2023). What marks it is on the page: how many pages there are, where the links go,
//! how large a link is and what it lies over, and what the text asks the reader to do.
//!
//! The text of a page is read from the commands that draw it. The codes of the commands are
//! turned into characters with the table that the font brings (`/ToUnicode`), or as the
//! characters they are if the font has none.

use crate::links::{
    area, box_of, content_of, named, page_links, pictures, references, shared, value_of,
    ClickTarget, Parts, MOST_REPORTED,
};
use regex::bytes::Regex;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::OnceLock;

/// The most pages whose links are read.
const MOST_PAGES: usize = 300;
/// The most pages whose text is read.
const PAGES_OF_TEXT: usize = 2;
/// The most characters of text that are kept.
const MOST_TEXT: usize = 6000;
/// The most bytes of the commands of one page that are read for text.
const LARGEST_CONTENT: usize = 1 << 20;
/// How deep text is followed into the forms that a page draws.
const DEEPEST_FORM: usize = 3;
/// The most codes that are taken from the table of one font.
const MOST_CODES: usize = 200_000;
/// The most hosts that are listed.
const MOST_HOSTS: usize = 40;

/// The share of its page from which a link is a large one. A link on a line of text covers
/// less than a hundredth of the page.
pub const LARGE_LINK: f64 = 0.05;
/// The share of a picture from which a link is the link of that picture, and not a link on
/// a line of a scanned page.
pub const MUCH_OF_A_PICTURE: f64 = 0.5;
/// The share of its page from which a picture counts: smaller ones are bullets and rules.
pub const SMALLEST_PICTURE: f64 = 0.01;
/// The most pages of a file that is little more than its link.
const MOST_PAGES_OF_A_LURE: usize = 2;
/// The most characters of text of a page that shows little but its link.
const LITTLE_TEXT: usize = 600;
/// How many links to PDF files, on how many hosts, a file has that is made to be found by
/// search engines: Stivala et al. (2024) count 13 to 30 such links in a file.
const MANY_PDF_LINKS: usize = 10;
const MANY_PDF_HOSTS: usize = 5;

/// Hosts that make a short link of a long one. A lure hides where it leads behind one.
const SHORTENERS: &[&str] = &[
    "bit.ly",
    "ow.ly",
    "bit.do",
    "tinyurl.com",
    "goo.gl",
    "t.co",
    "is.gd",
    "v.gd",
    "cutt.ly",
    "rb.gy",
    "rebrand.ly",
    "short.gy",
    "shorturl.at",
    "tiny.cc",
    "smarturl.it",
    "go2l.ink",
    "q-r.to",
    "qrco.de",
    "t.ly",
    "s.id",
    "buff.ly",
    "x.co",
    "u.to",
    "clck.ru",
    "shorte.st",
    "adf.ly",
    "l.ead.me",
    "bl.ink",
    "soo.gd",
    "surl.li",
    "n9.cl",
    "shre.ink",
    "gg.gg",
    "kutt.it",
    "short.io",
    "lnkd.in",
];
/// The ends of the hosts of services on which anybody can put a page without paying, and of
/// the country domains that were given away for nothing.
const FREE_HOSTING: &[&str] = &[
    ".web.core.windows.net",
    ".blob.core.windows.net",
    ".pages.dev",
    ".workers.dev",
    ".r2.dev",
    ".netlify.app",
    ".vercel.app",
    ".web.app",
    ".firebaseapp.com",
    ".glitch.me",
    ".weebly.com",
    ".wixsite.com",
    ".webflow.io",
    ".godaddysites.com",
    ".github.io",
    ".herokuapp.com",
    ".000webhostapp.com",
    ".repl.co",
    ".replit.app",
    ".surge.sh",
    ".blogspot.com",
    ".square.site",
    ".framer.app",
    ".mystrikingly.com",
    ".yolasite.com",
    ".appspot.com",
    ".cf",
    ".ga",
    ".gq",
    ".ml",
    ".tk",
];

/// Whether a host is a link shortener or a free hosting service.
fn is_way_station(host: &str) -> bool {
    SHORTENERS
        .iter()
        .any(|known| host == *known || host.ends_with(&format!(".{known}")))
        || FREE_HOSTING.iter().any(|end| host.ends_with(end))
}

/// The signs of a lure that a file of one or two pages has. Each of them is found in an
/// ordinary document now and then. Two of them together were found in 1 of 10,706 ordinary
/// PDFs, and in 16 of 28 PDFs that were attached to phishing messages.
pub fn signs(layout: &Layout) -> Vec<String> {
    let mut signs = Vec::new();
    if layout.links == 0 || !(1..=MOST_PAGES_OF_A_LURE).contains(&layout.pages) {
        return signs;
    }
    let hosts = layout.link_hosts.len();
    if layout.link_over_picture >= MUCH_OF_A_PICTURE {
        signs.push("a link covers a picture".to_string());
    } else if layout.largest_link >= LARGE_LINK {
        signs.push(format!(
            "a link covers {:.0}% of its page",
            layout.largest_link * 100.0
        ));
    }
    if !layout.asks.is_empty() && hosts <= 3 {
        signs.push(format!(
            "the text asks the reader to act (\"{}\")",
            layout.asks[0]
        ));
    }
    if layout.text_length < LITTLE_TEXT && hosts <= 2 {
        signs.push(format!(
            "the file shows {} characters of text and its links go to {}",
            layout.text_length,
            layout.link_hosts.join(" and ")
        ));
    }
    if let Some(host) = layout.link_hosts.iter().find(|host| is_way_station(host)) {
        signs.push(format!(
            "a link goes through a link shortener or a free hosting service ({host})"
        ));
    }
    signs
}

/// Whether a file is made as those are that are put on the web to be found by search
/// engines (Stivala et al., 2023, 2024): its first page is a bait with a link, and it links
/// to many other PDF files on many hosts, which lifts those in the results of a search.
pub fn is_search_bait(layout: &Layout) -> bool {
    layout.bait_on_first_page
        && layout.pdf_links >= MANY_PDF_LINKS
        && layout.pdf_link_hosts >= MANY_PDF_HOSTS
}

/// What the pages of a PDF show and where its links go.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Layout {
    /// How many pages the file has.
    pub pages: usize,
    /// How many links lead out of the file. Links that write an email are not counted.
    pub links: usize,
    /// The hosts that the links lead to.
    pub link_hosts: Vec<String>,
    /// The share of its page that the largest link covers, from 0 to 1, with the address
    /// of that link.
    pub largest_link: f64,
    pub largest_link_url: String,
    /// The largest share of a picture that one link covers, for pictures that fill at
    /// least a hundredth of their page.
    pub link_over_picture: f64,
    /// The share of the first page that its pictures cover.
    pub pictures_on_first_page: f64,
    /// Whether the first page has a link that covers a twentieth of the page or half of a
    /// picture: the bait of a file that is made to be found by search engines.
    pub bait_on_first_page: bool,
    /// How many links lead to PDF files, and on how many hosts those are.
    pub pdf_links: usize,
    pub pdf_link_hosts: usize,
    /// How many characters of text the first pages show, and the start of that text.
    pub text_length: usize,
    pub text: String,
    /// What the text asks the reader to do, in its own words.
    pub asks: Vec<String>,
}

fn pattern(cell: &'static OnceLock<Regex>, text: &str) -> &'static Regex {
    cell.get_or_init(|| Regex::new(text).expect("a fixed pattern"))
}

fn number(digits: &[u8]) -> Option<u64> {
    std::str::from_utf8(digits).ok()?.parse().ok()
}

/// The pages of the file in the order in which a reader shows them: from the catalog down
/// the tree of pages. If the tree cannot be followed, the pages are taken by their numbers.
fn pages_in_order(parts: &Parts) -> Vec<u64> {
    static CATALOG: OnceLock<Regex> = OnceLock::new();
    static PAGES: OnceLock<Regex> = OnceLock::new();
    static PAGE: OnceLock<Regex> = OnceLock::new();
    static ROOT: OnceLock<Regex> = OnceLock::new();
    let is_node = |bytes: &[u8]| pattern(&PAGES, r"(?-u)/Type\s*/Pages\b").is_match(bytes);
    let is_page = |bytes: &[u8]| pattern(&PAGE, r"(?-u)/Type\s*/Page\b").is_match(bytes);
    let root = parts
        .dictionaries
        .values()
        .filter(|bytes| pattern(&CATALOG, r"(?-u)/Type\s*/Catalog\b").is_match(bytes))
        .find_map(|bytes| {
            pattern(&ROOT, r"(?-u)/Pages\s+(\d{1,10})\s+\d{1,5}\s+R\b")
                .captures(bytes)
                .and_then(|found| number(&found[1]))
        });
    let mut order = Vec::new();
    let mut seen = BTreeSet::new();
    let mut waiting: Vec<u64> = root.into_iter().collect();
    while let Some(current) = waiting.pop() {
        if order.len() >= MOST_PAGES || !seen.insert(current) || seen.len() > 20_000 {
            continue;
        }
        let Some(&bytes) = parts.dictionaries.get(&current) else {
            continue;
        };
        if is_node(bytes) || (!is_page(bytes) && value_of(parts, bytes, b"/Kids").is_some()) {
            // The kids are shown in their order: the last one waits longest
            let kids = value_of(parts, bytes, b"/Kids").map_or(Vec::new(), references);
            waiting.extend(kids.into_iter().rev());
        } else {
            order.push(current);
        }
    }
    if order.is_empty() {
        order = parts
            .dictionaries
            .iter()
            .filter(|(_, bytes)| is_page(bytes) && !is_node(bytes))
            .map(|(number, _)| *number)
            .take(MOST_PAGES)
            .collect();
    }
    order
}

/// The host of an address, in small letters. An address without `://` is read as one of
/// the web.
pub fn host_of(address: &str) -> Option<String> {
    let lower = address.trim().to_ascii_lowercase();
    if lower.starts_with("mailto:") || lower.starts_with("tel:") || lower.starts_with('#') {
        return None;
    }
    let rest = match lower.split_once("://") {
        Some((_, rest)) => rest,
        None => lower
            .strip_prefix("http:")
            .or_else(|| lower.strip_prefix("https:"))
            .unwrap_or(&lower),
    };
    let host = rest
        .split(['/', '?', '#', '\\'])
        .next()?
        .rsplit('@')
        .next()?
        .split(':')
        .next()?;
    let is_host = host.contains('.')
        && host
            .chars()
            .all(|character| character.is_ascii_alphanumeric() || ".-_".contains(character));
    is_host.then(|| host.to_string())
}

/// What a font turns the codes of a text into.
#[derive(Default)]
struct Font {
    /// Whether a code has two bytes.
    wide: bool,
    /// The characters of the codes that the font has a table for.
    characters: HashMap<u32, String>,
    /// Whether codes without a line in the table are the characters they are.
    plain: bool,
}

fn hex_bytes(digits: &[u8]) -> Vec<u8> {
    let digits: Vec<u8> = digits
        .iter()
        .filter_map(|byte| (*byte as char).to_digit(16).map(|digit| digit as u8))
        .collect();
    digits
        .chunks(2)
        .map(|pair| pair[0] * 16 + pair.get(1).copied().unwrap_or(0))
        .collect()
}

fn code_of(bytes: &[u8]) -> u32 {
    bytes
        .iter()
        .take(4)
        .fold(0, |code, byte| code << 8 | *byte as u32)
}

/// Text in UTF-16, high byte first, as a table of a font gives it.
fn wide_text(bytes: &[u8]) -> String {
    let units: Vec<u16> = bytes
        .chunks_exact(2)
        .map(|pair| u16::from_be_bytes([pair[0], pair[1]]))
        .collect();
    String::from_utf16_lossy(&units)
}

/// Reads the table of a font that says which characters its codes are (a CMap with
/// `bfchar` and `bfrange` parts).
fn table(text: &[u8], font: &mut Font) {
    static PART: OnceLock<Regex> = OnceLock::new();
    static HEX: OnceLock<Regex> = OnceLock::new();
    let parts = pattern(
        &PART,
        r"(?s-u)begin(bfchar|bfrange)(.*?)endbf(?:char|range)",
    );
    let hex = pattern(&HEX, r"(?-u)<([0-9A-Fa-f\s]*)>|(\[)|(\])");
    // A table can name the same codes over and over: the work on one table is bounded
    let mut written = 0usize;
    for part in parts.captures_iter(text).take(2000) {
        let is_range = &part[1] == b"bfrange";
        // The values in their order, with the lists in brackets kept together
        let mut values: Vec<Vec<Vec<u8>>> = Vec::new();
        let mut list: Option<Vec<Vec<u8>>> = None;
        for found in hex.captures_iter(&part[2]) {
            if found.get(2).is_some() {
                list = Some(Vec::new());
            } else if found.get(3).is_some() {
                values.extend(list.take());
            } else {
                let bytes = hex_bytes(&found[1]);
                match list.as_mut() {
                    Some(list) => list.push(bytes),
                    None => values.push(vec![bytes]),
                }
            }
        }
        let step = if is_range { 3 } else { 2 };
        for group in values.chunks_exact(step) {
            if font.characters.len() >= 70_000 || written >= MOST_CODES {
                return;
            }
            let first = &group[0][0];
            if first.len() >= 2 {
                font.wide = true;
            }
            if !is_range {
                font.characters
                    .insert(code_of(first), wide_text(&group[1][0]));
                continue;
            }
            let (from, to) = (code_of(first), code_of(&group[1][0]));
            if to < from || to - from > 65_535 {
                continue;
            }
            written += (to - from) as usize;
            match group[2].len() {
                // One value: the codes of the range count up from it
                1 => {
                    let start = &group[2][0];
                    for code in from..=to {
                        let mut bytes = start.clone();
                        if let Some(last) = bytes.len().checked_sub(2) {
                            let unit = u16::from_be_bytes([bytes[last], bytes[last + 1]])
                                .wrapping_add((code - from) as u16);
                            bytes[last..].copy_from_slice(&unit.to_be_bytes());
                        }
                        font.characters.insert(code, wide_text(&bytes));
                    }
                }
                // A list: one value for each code
                _ => {
                    for (code, bytes) in (from..=to).zip(&group[2]) {
                        font.characters.insert(code, wide_text(bytes));
                    }
                }
            }
        }
    }
}

/// What a font of the given object turns codes into.
fn font_of(parts: &Parts, object: u64) -> Font {
    static WIDE: OnceLock<Regex> = OnceLock::new();
    static TABLE: OnceLock<Regex> = OnceLock::new();
    let mut font = Font::default();
    let Some(&bytes) = parts.dictionaries.get(&object) else {
        font.plain = true;
        return font;
    };
    font.wide = pattern(&WIDE, r"(?-u)/Subtype\s*/Type0\b|/Identity-[HV]\b").is_match(bytes);
    let named = pattern(&TABLE, r"(?-u)/ToUnicode\s+(\d{1,10})\s+\d{1,5}\s+R\b")
        .captures(bytes)
        .and_then(|found| number(&found[1]));
    if let Some(text) = named.and_then(|number| (parts.stream)(number)) {
        table(&text[..text.len().min(LARGEST_CONTENT)], &mut font);
    }
    // A font of one-byte codes without a table shows the characters of its codes, as far
    // as they are letters, digits and marks
    font.plain = !font.wide;
    font
}

/// The bytes of a text in brackets that starts at `at`, and where it ends.
fn literal(content: &[u8], mut at: usize) -> (Vec<u8>, usize) {
    let mut bytes = Vec::new();
    let mut depth = 0usize;
    while at < content.len() {
        let byte = content[at];
        at += 1;
        match byte {
            b'\\' => {
                let Some(&next) = content.get(at) else { break };
                at += 1;
                match next {
                    b'n' => bytes.push(b'\n'),
                    b'r' => bytes.push(b'\r'),
                    b't' => bytes.push(b'\t'),
                    b'b' => bytes.push(8),
                    b'f' => bytes.push(12),
                    b'0'..=b'7' => {
                        let mut value = (next - b'0') as u32;
                        for _ in 0..2 {
                            match content.get(at) {
                                Some(digit @ b'0'..=b'7') => {
                                    value = value * 8 + (digit - b'0') as u32;
                                    at += 1;
                                }
                                _ => break,
                            }
                        }
                        bytes.push(value as u8);
                    }
                    b'\r' => {
                        if content.get(at) == Some(&b'\n') {
                            at += 1;
                        }
                    }
                    b'\n' => {}
                    other => bytes.push(other),
                }
            }
            b'(' => {
                depth += 1;
                if depth > 1 {
                    bytes.push(byte);
                }
            }
            b')' => {
                depth -= 1;
                if depth == 0 {
                    break;
                }
                bytes.push(byte);
            }
            _ => bytes.push(byte),
        }
    }
    (bytes, at)
}

/// Adds the characters of the codes of one text to what a page shows.
fn show(font: Option<&Font>, bytes: &[u8], shown: &mut String) {
    let plain = Font {
        plain: true,
        ..Font::default()
    };
    let font = font.unwrap_or(&plain);
    let width = if font.wide { 2 } else { 1 };
    for code in bytes.chunks(width) {
        if let Some(text) = font.characters.get(&code_of(code)) {
            shown.extend(text.chars().filter(|character| !character.is_control()));
        } else if font.plain && code.len() == 1 {
            let byte = code[0];
            // The letters, digits and marks of ASCII, and the letters of Latin-1 above them
            if byte.is_ascii_graphic() || byte == b' ' || byte >= 0xa0 {
                shown.push(byte as char);
            }
        }
    }
}

/// A new piece of text starts at another place: a blank parts it from the one before.
fn part(shown: &mut String) {
    if !shown.is_empty() && !shown.ends_with(' ') {
        shown.push(' ');
    }
}

/// Reads the text that the commands of a page or form show. `texts` are the dictionaries
/// in which the names of fonts and forms are looked up.
fn text_of(
    parts: &Parts,
    content: &[u8],
    texts: &[&[u8]],
    fonts: &mut HashMap<u64, Font>,
    depth: usize,
    shown: &mut String,
) {
    static FORM: OnceLock<Regex> = OnceLock::new();
    let mut font: Option<u64> = None;
    let mut name: &[u8] = b"";
    let mut pieces: Vec<Vec<u8>> = Vec::new();
    let mut in_list = false;
    let mut at = 0;
    while at < content.len() && shown.len() < MOST_TEXT {
        let byte = content[at];
        if byte.is_ascii_whitespace() {
            at += 1;
            continue;
        }
        match byte {
            b'(' => {
                let (bytes, end) = literal(content, at);
                at = end;
                pieces.push(bytes);
                continue;
            }
            b'<' if content.get(at + 1) != Some(&b'<') => {
                let end = content[at..]
                    .iter()
                    .position(|&byte| byte == b'>')
                    .map_or(content.len(), |end| at + end);
                pieces.push(hex_bytes(&content[at + 1..end]));
                at = end + 1;
                continue;
            }
            b'[' => {
                in_list = true;
                pieces.clear();
                at += 1;
                continue;
            }
            b']' => {
                in_list = false;
                at += 1;
                continue;
            }
            b'<' | b'>' => {
                at += 2;
                continue;
            }
            b'%' => {
                while at < content.len() && !matches!(content[at], b'\r' | b'\n') {
                    at += 1;
                }
                continue;
            }
            _ => {}
        }
        let from = at;
        at += 1;
        while at < content.len()
            && !content[at].is_ascii_whitespace()
            && !matches!(content[at], b'/' | b'(' | b'[' | b']' | b'<' | b'>')
        {
            at += 1;
        }
        let token = &content[from..at];
        if token[0] == b'/' {
            name = token;
            continue;
        }
        if let Some(value) = std::str::from_utf8(token)
            .ok()
            .and_then(|text| text.parse::<f64>().ok())
        {
            // A wide gap between the pieces of one line is a blank
            if in_list && value < -180.0 {
                pieces.push(b" ".to_vec());
            }
            continue;
        }
        match token {
            b"Tf" => {
                font = named(texts, name);
                if let Some(object) = font {
                    fonts
                        .entry(object)
                        .or_insert_with(|| font_of(parts, object));
                }
            }
            b"Tj" | b"TJ" | b"'" | b"\"" => {
                if matches!(token, b"'" | b"\"") {
                    part(shown);
                }
                let known = font.and_then(|object| fonts.get(&object));
                for piece in &pieces {
                    // A blank that stands for a gap is one in every font
                    match piece.as_slice() == b" " && known.is_some_and(|font| font.wide) {
                        true => shown.push(' '),
                        false => show(known, piece, shown),
                    }
                }
            }
            b"Td" | b"TD" | b"T*" | b"Tm" | b"ET" | b"BT" => part(shown),
            b"Do" => {
                let form = named(texts, name)
                    .and_then(|number| Some((number, *parts.dictionaries.get(&number)?)));
                if let Some((number, dictionary)) = form {
                    let is_form = pattern(&FORM, r"(?-u)/Subtype\s*/Form\b").is_match(dictionary);
                    if is_form && depth < DEEPEST_FORM {
                        if let Some(inner) = (parts.stream)(number) {
                            let mut texts = texts.to_vec();
                            texts.insert(0, dictionary);
                            if let Some(own) = value_of(parts, dictionary, b"/Resources") {
                                texts.insert(0, own);
                                texts.extend(value_of(parts, own, b"/XObject"));
                                texts.extend(value_of(parts, own, b"/Font"));
                            }
                            let inner = &inner[..inner.len().min(LARGEST_CONTENT)];
                            part(shown);
                            text_of(parts, inner, &texts, fonts, depth + 1, shown);
                        }
                    }
                }
            }
            // The data of a picture that is written into the commands: to its end
            b"ID" => {
                at = content[at..]
                    .windows(3)
                    .position(|window| window[0].is_ascii_whitespace() && &window[1..] == b"EI")
                    .map_or(content.len(), |end| at + end + 3);
            }
            _ => {}
        }
        pieces.clear();
    }
}

/// The dictionaries in which the names of a page are looked up: the page, its resources
/// with their fonts and forms, and those of the pages above it.
fn looked_up<'a>(parts: &Parts<'a>, page: &'a [u8]) -> Vec<&'a [u8]> {
    let mut texts = Vec::new();
    let mut current = Some(page);
    for _ in 0..6 {
        let Some(bytes) = current else { break };
        texts.push(bytes);
        if let Some(resources) = value_of(parts, bytes, b"/Resources") {
            texts.push(resources);
            texts.extend(value_of(parts, resources, b"/XObject"));
            texts.extend(value_of(parts, resources, b"/Font"));
        }
        current = value_of(parts, bytes, b"/Parent");
    }
    texts
}

/// What a text asks its reader to do: the phrases of a list that it has, in the order of
/// the list. The list has what a lure says to get its link followed. An ordinary document
/// says some of it as well, so the phrases count only together with what else marks a lure.
pub fn asks(text: &str) -> Vec<String> {
    const PHRASES: &[&str] = &[
        "click here",
        "click on the",
        "click the",
        "click below",
        "click to",
        "tap here",
        "view document",
        "view the document",
        "view file",
        "view pdf",
        "view online",
        "view on ",
        "view shared",
        "view now",
        "open document",
        "open the document",
        "open file",
        "open now",
        "open pdf",
        "access document",
        "access the document",
        "access below",
        "access file",
        "review document",
        "review the document",
        "review secured",
        "download document",
        "download file",
        "download pdf",
        "download now",
        "download here",
        "secured document",
        "protected document",
        "encrypted document",
        "shared with you",
        "sent you a document",
        "sent you a file",
        "sent you a secure",
        "sent you a business",
        "sign in to",
        "log in to",
        "login to",
        "verify your",
        "confirm your",
        "update your",
        "update payment",
        "validate your",
        "restore your",
        "unlock your",
        "claim your",
        "get your",
        "i'm not a robot",
        "i am not a robot",
        "continue reading",
        "press the button",
        "clique aqui",
        "haga clic",
        "haz clic",
        "cliquez ici",
        "hier klicken",
        "klicken sie",
        "clicca qui",
    ];
    // Characters without a width are put into words to keep them from being found
    let lower: String = text
        .to_lowercase()
        .replace(
            ['\u{200b}', '\u{200c}', '\u{200d}', '\u{feff}', '\u{ad}'],
            "",
        )
        .replace(['\u{2019}', '\u{2018}'], "'")
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ");
    // A page can put every word, or every piece of a word, in its own place, which leaves
    // blanks inside the words: the phrases are looked for without the blanks as well
    let close: String = lower.split(' ').collect();
    PHRASES
        .iter()
        .filter(|phrase| {
            lower.contains(*phrase) || close.contains(&phrase.trim().split(' ').collect::<String>())
        })
        .map(|phrase| phrase.trim().to_string())
        .take(8)
        .collect()
}

/// The text with one blank between its words. A page that puts every letter in its own
/// place gives letters with blanks between them, and two blanks between the words: such a
/// text is put together again.
fn tidied(text: &str) -> String {
    let words: Vec<&str> = text.split_whitespace().collect();
    let single = words
        .iter()
        .filter(|word| word.chars().count() == 1)
        .count();
    if words.len() >= 8 && single * 10 >= words.len() * 6 {
        return text
            .split("  ")
            .map(|word| word.split_whitespace().collect::<String>())
            .filter(|word| !word.is_empty())
            .collect::<Vec<_>>()
            .join(" ");
    }
    words.join(" ")
}

/// Reads what the pages of a file show and where its links go, and finds the links that
/// the reader is meant to click: those that cover much of a picture or of their page.
pub fn layout(parts: &Parts) -> (Layout, Vec<ClickTarget>) {
    let mut found = Layout::default();
    let mut targets: Vec<ClickTarget> = Vec::new();
    let order = pages_in_order(parts);
    found.pages = order.len();
    let mut hosts: BTreeMap<String, usize> = BTreeMap::new();
    let mut pdf_hosts: BTreeSet<String> = BTreeSet::new();
    let mut fonts: HashMap<u64, Font> = HashMap::new();
    for (index, page) in order.iter().enumerate() {
        let Some(&bytes) = parts.dictionaries.get(page) else {
            continue;
        };
        let links = page_links(parts, bytes);
        let reads_text = index < PAGES_OF_TEXT;
        if links.is_empty() && !reads_text {
            continue;
        }
        let texts = looked_up(parts, bytes);
        let sheet = texts
            .iter()
            .find_map(|text| box_of(text, b"/MediaBox"))
            .unwrap_or((0.0, 0.0, 612.0, 792.0));
        let whole = area(&sheet).max(1.0);
        let content = content_of(parts, bytes);
        let mut drawn = Vec::new();
        if !links.is_empty() || index == 0 {
            pictures(
                parts,
                &content[..content.len().min(4 << 20)],
                &texts,
                [1.0, 0.0, 0.0, 1.0, 0.0, 0.0],
                0,
                &mut drawn,
            );
        }
        if index == 0 {
            // Pictures can lie over each other: the share is that of the largest one, or
            // of all together if that is less
            let largest = drawn
                .iter()
                .map(|picture| shared(picture, &sheet))
                .fold(0.0, f64::max);
            let together: f64 = drawn.iter().map(|picture| shared(picture, &sheet)).sum();
            found.pictures_on_first_page = (largest.max(together.min(whole)) / whole).min(1.0);
        }
        if reads_text {
            let before = found.text.len();
            text_of(
                parts,
                &content[..content.len().min(LARGEST_CONTENT)],
                &texts,
                &mut fonts,
                0,
                &mut found.text,
            );
            if found.text.len() > before {
                part(&mut found.text);
            }
        }
        for (place, address) in links {
            let Some(host) = host_of(&address) else {
                continue;
            };
            found.links += 1;
            *hosts.entry(host.clone()).or_insert(0) += 1;
            let path = address
                .split(['?', '#'])
                .next()
                .unwrap_or("")
                .to_ascii_lowercase();
            if path.ends_with(".pdf") {
                found.pdf_links += 1;
                pdf_hosts.insert(host);
            }
            let share = shared(&place, &sheet) / whole;
            if share > found.largest_link {
                found.largest_link = share;
                found.largest_link_url = address.clone();
            }
            let mut over_picture: f64 = 0.0;
            let mut under = None;
            for picture in &drawn {
                let size = area(picture);
                if size >= whole * SMALLEST_PICTURE && shared(&place, picture) / size > over_picture
                {
                    over_picture = shared(&place, picture) / size;
                    under = Some(picture);
                }
            }
            // A link on a line of a scanned page lies over a picture as well: the link to
            // click covers much of the picture, or much of the page
            let why = match under.filter(|_| over_picture >= MUCH_OF_A_PICTURE) {
                Some(picture) => Some(format!(
                    "over a picture of {:.0} by {:.0} points",
                    picture.2 - picture.0,
                    picture.3 - picture.1
                )),
                None if share >= LARGE_LINK => {
                    Some(format!("covers {:.0}% of the page", share * 100.0))
                }
                None => None,
            };
            if let Some(why) = why {
                let is_new = !targets.iter().any(|known| known.url == address);
                if is_new && targets.len() < MOST_REPORTED {
                    targets.push(ClickTarget {
                        page: *page,
                        url: address.clone(),
                        why,
                    });
                }
            }
            found.link_over_picture = found.link_over_picture.max(over_picture);
            if index == 0 && (share >= LARGE_LINK || over_picture >= MUCH_OF_A_PICTURE) {
                found.bait_on_first_page = true;
            }
        }
    }
    found.pdf_link_hosts = pdf_hosts.len();
    found.link_hosts = hosts.into_keys().take(MOST_HOSTS).collect();
    found.text = tidied(&found.text);
    found.text_length = found.text.chars().count();
    found.asks = asks(&found.text);
    found.text = found.text.chars().take(600).collect();
    found.largest_link = (found.largest_link * 1000.0).round() / 1000.0;
    found.link_over_picture = (found.link_over_picture.min(1.0) * 1000.0).round() / 1000.0;
    found.pictures_on_first_page = (found.pictures_on_first_page * 1000.0).round() / 1000.0;
    (found, targets)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::objects::examine;
    use crate::objects::samples::{pdf, stream};

    /// A file whose pages have the given commands and links. A link is its place on the
    /// page and its address. Every page has a picture named `/I` and the fonts `/F1`, of
    /// one-byte codes, and `/F2`, of two-byte codes with a table.
    fn file(pages: &[(&str, &[(&str, &str)])]) -> Vec<u8> {
        let table = "/CIDInit /ProcSet findresource begin 12 dict begin begincmap\n1 begincodespacerange <0000> <FFFF> endcodespacerange\n2 beginbfchar\n<0003> <0020>\n<0010> <00560049>\n endbfchar\n2 beginbfrange\n<0024> <0026> <0041>\n<0030> <0031> [<0045> <0057>]\nendbfrange\nendcmap";
        let mut objects: Vec<(u64, Vec<u8>)> = vec![
            (1, b"<< /Type /Catalog /Pages 2 0 R >>".to_vec()),
            (5, stream("/Type /XObject /Subtype /Image /Width 2 /Height 2 /ColorSpace /DeviceGray /BitsPerComponent 8", b"\x80\x80\x80\x80")),
            (7, b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>".to_vec()),
            (8, b"<< /Type /Font /Subtype /Type0 /Encoding /Identity-H /ToUnicode 9 0 R >>".to_vec()),
            (9, stream("", table.as_bytes())),
        ];
        let mut kids = String::new();
        let mut next = 100;
        // The pages are numbered against their order, which the list of kids gives
        for (index, (commands, links)) in pages.iter().enumerate() {
            let page = 60 - index as u64;
            kids += &format!("{page} 0 R ");
            let mut annotations = String::new();
            for (place, address) in links.iter() {
                annotations += &format!("{next} 0 R ");
                objects.push((next, format!("<< /Type /Annot /Subtype /Link /Rect [{place}] /A << /S /URI /URI ({address}) >> >>").into_bytes()));
                next += 1;
            }
            objects.push((next, stream("", commands.as_bytes())));
            objects.push((page, format!("<< /Type /Page /Parent 2 0 R /MediaBox [0 0 600 800] /Resources << /XObject << /I 5 0 R >> /Font << /F1 7 0 R /F2 8 0 R >> >> /Contents {next} 0 R /Annots [{annotations}] >>").into_bytes()));
            next += 1;
        }
        objects.push((
            2,
            format!("<< /Type /Pages /Kids [{kids}] /Count {} >>", pages.len()).into_bytes(),
        ));
        let borrowed: Vec<(u64, &[u8])> = objects
            .iter()
            .map(|(number, body)| (*number, body.as_slice()))
            .collect();
        pdf(&borrowed, "")
    }

    const PICTURE: &str = "q 300 0 0 200 150 300 cm /I Do Q ";

    #[test]
    fn the_text_of_a_page_is_read_as_its_fonts_say() {
        // Text in brackets with its escapes, in hex digits, and in pieces with gaps
        let commands = "BT /F1 12 Tf 72 700 Td (Dear \\(customer\\),) Tj 0 -14 Td <566965772074686520> Tj [(doc) 20 (ument) -300 (now)] TJ ET";
        let found = examine(&file(&[(commands, &[])])).layout;
        assert_eq!(found.text, "Dear (customer), View the document now");
        assert_eq!((found.pages, found.links, found.text_length), (1, 0, 38));

        // Codes of two bytes, with the table of the font: single lines, a range that counts
        // up, a range with a list, and a code for two characters
        let commands = "BT /F2 12 Tf <0010003100030024002500260003003000310030> Tj ET";
        let found = examine(&file(&[(commands, &[])])).layout;
        assert_eq!(found.text, "VIW ABC EWE");

        // Every letter in its own place, with two blanks between the words
        let spaced = "BT /F1 9 Tf 1 0 0 1 10 10 Tm (C) Tj 1 0 0 1 20 10 Tm (l) Tj 1 0 0 1 30 10 Tm (i) Tj 1 0 0 1 40 10 Tm (c) Tj 1 0 0 1 50 10 Tm (k) Tj 1 0 0 1 60 10 Tm ( ) Tj 1 0 0 1 70 10 Tm (h) Tj 1 0 0 1 80 10 Tm (e) Tj 1 0 0 1 90 10 Tm (r) Tj 1 0 0 1 99 10 Tm (e) Tj ET";
        let found = examine(&file(&[(spaced, &[])])).layout;
        assert_eq!(found.text, "Click here");
        assert_eq!(found.asks, ["click here"]);

        // A table that names the same codes again and again is not followed for long
        let mut table = String::from("1 beginbfrange\n");
        table += &"<0000> <FFFF> <0041>\n".repeat(20_000);
        table += "endbfrange";
        let started = std::time::Instant::now();
        let mut font = Font::default();
        super::table(table.as_bytes(), &mut font);
        assert!(font.wide && font.characters.len() <= 65_536);
        assert!(started.elapsed().as_secs() < 10, "{:?}", started.elapsed());

        // Broken commands do no harm
        for commands in [
            "BT (never closed",
            "BT /F1 1 Tf <41 Tj",
            "[[[((( Tj",
            "BT /F9 1 Tf (x) Tj ET",
        ] {
            examine(&file(&[(commands, &[])]));
        }
    }

    #[test]
    fn what_a_text_asks_is_found_also_when_it_is_broken_up() {
        assert_eq!(
            asks("Please CLICK  HERE to view the document."),
            ["click here", "view the document"]
        );
        // Characters without a width inside the words, and blanks inside them
        assert_eq!(
            asks("Cli\u{200b}ck\u{200b} HE\u{200b}RE to unlock"),
            ["click here"]
        );
        assert_eq!(asks("V IEW DOCU MENT"), ["view document"]);
        assert_eq!(asks("The committee met in March."), Vec::<String>::new());
        assert_eq!(
            host_of("HTTPS://User@Sub.Example.TEST:8443/a?b"),
            Some("sub.example.test".to_string())
        );
        assert_eq!(
            host_of("www.example.test/a"),
            Some("www.example.test".to_string())
        );
        assert_eq!(
            host_of("http:www.example.test"),
            Some("www.example.test".to_string())
        );
        assert_eq!(host_of("mailto:a@example.test"), None);
        assert_eq!(host_of("#page=3"), None);
        assert!(is_way_station("bit.ly") && is_way_station("a.b.web.core.windows.net"));
        assert!(!is_way_station("www.example.test") && !is_way_station("rabbit.ly.example.test"));
    }

    #[test]
    fn the_signs_of_a_lure_are_counted() {
        // A picture with a link over it, and nothing else
        let lure = file(&[(
            PICTURE,
            &[("150 300 450 500", "https://landing.example.test/a")],
        )]);
        let found = examine(&lure);
        assert_eq!(
            signs(&found.layout),
            [
                "a link covers a picture",
                "the file shows 0 characters of text and its links go to landing.example.test"
            ]
        );
        assert_eq!(found.click_targets.len(), 1);
        assert!(found.layout.bait_on_first_page && found.layout.link_over_picture > 0.99);
        assert_eq!(found.layout.pictures_on_first_page, 0.125);

        // A scanned page: a picture that fills the page, with links on two of its lines.
        // The links lie over the picture and cover next to nothing of it
        let scan = "q 600 0 0 800 0 0 cm /I Do Q ";
        let long = format!(
            "{scan} BT /F1 10 Tf 50 700 Td ({}) Tj ET",
            "words of a page ".repeat(60)
        );
        let scanned = file(&[(
            &long,
            &[
                ("50 700 250 712", "https://www.example.test/a"),
                ("50 600 250 612", "https://other.example.test/b"),
            ],
        )]);
        let found = examine(&scanned);
        assert_eq!(signs(&found.layout), Vec::<String>::new());
        assert_eq!(found.click_targets, []);
        assert_eq!(found.layout.pictures_on_first_page, 1.0);

        // A file of three pages is no lure by these signs, whatever its first page shows
        let longer = file(&[
            (
                PICTURE,
                &[("150 300 450 500", "https://landing.example.test/a")],
            ),
            ("", &[]),
            ("", &[]),
        ]);
        let found = examine(&longer);
        assert_eq!(signs(&found.layout), Vec::<String>::new());
        assert_eq!((found.layout.pages, found.click_targets.len()), (3, 1));

        // A file without links has no signs
        assert_eq!(
            signs(&examine(&file(&[("BT /F1 9 Tf (Click here) Tj ET", &[])])).layout),
            Vec::<String>::new()
        );
    }

    #[test]
    fn a_file_that_is_made_to_be_found_by_search_engines_is_known() {
        // The first page is a bait, and the second lists links to PDF files on other hosts
        let addresses: Vec<String> = (0..12)
            .map(|number| {
                format!(
                    "https://host{}.example.test/files/manual-{number}.pdf",
                    number % 6
                )
            })
            .collect();
        let places: Vec<String> = (0..12)
            .map(|number| format!("50 {} 300 {}", 700 - number * 20, 712 - number * 20))
            .collect();
        let listed: Vec<(&str, &str)> = places
            .iter()
            .zip(&addresses)
            .map(|(place, address)| (place.as_str(), address.as_str()))
            .collect();
        let text = format!(
            "BT /F1 9 Tf ({}) Tj ET",
            "free manual download pdf guide template ".repeat(30)
        );
        let bait = [("150 300 450 500", "https://landing.example.test/go")];
        let made = file(&[(PICTURE, &bait), (&text, &listed), (&text, &[])]);
        let found = examine(&made).layout;
        assert!(is_search_bait(&found), "{found:?}");
        assert_eq!(
            (
                found.pages,
                found.links,
                found.pdf_links,
                found.pdf_link_hosts
            ),
            (3, 13, 12, 6)
        );
        // The pages are read in the order of the list of pages, not of their numbers
        assert_eq!(found.largest_link_url, "https://landing.example.test/go");

        // A list of references to PDF files, without a bait on the first page, is none
        let report = file(&[(&text, &[]), (&text, &listed)]);
        assert!(!is_search_bait(&examine(&report).layout));
        // Nor is a bait with a few links
        let few = file(&[(PICTURE, &bait), (&text, &listed[..4])]);
        assert!(!is_search_bait(&examine(&few).layout));
    }
}
