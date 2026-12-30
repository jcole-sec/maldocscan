//! Finds the links of a PDF that the reader is meant to click.
//!
//! A PDF that is sent as a lure shows a picture, such as a button, a blurred document or a
//! CAPTCHA, and puts a link over it. The file may hold many more links, in small print, that
//! are there for scanners and search engines. To tell the one from the others, the place of
//! every link on its page is compared with the places of the pictures on that page.

use regex::bytes::Regex;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::sync::OnceLock;

/// The most pages of one file that are looked at.
const MOST_PAGES: usize = 300;
/// The most bytes of the content of one page that are read.
const LARGEST_CONTENT: usize = 4 << 20;
/// The most links that are reported.
const MOST_REPORTED: usize = 20;
/// How deep pictures are followed into the forms that a page draws.
const DEEPEST_FORM: usize = 3;

/// A link that lies over a picture or over much of its page.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ClickTarget {
    /// The number of the object that is the page.
    pub page: u64,
    pub url: String,
    /// Why the link is taken for the one to click.
    pub why: String,
}

/// The objects of a file as they are needed here: the text of each dictionary by the number
/// of its object, and a way to get the decoded stream of an object.
pub struct Parts<'a> {
    pub dictionaries: &'a BTreeMap<u64, &'a [u8]>,
    pub stream: &'a dyn Fn(u64) -> Option<Vec<u8>>,
}

type Box4 = (f64, f64, f64, f64);
type Matrix = [f64; 6];

fn pattern(cell: &'static OnceLock<Regex>, text: &str) -> &'static Regex {
    cell.get_or_init(|| Regex::new(text).expect("a fixed pattern"))
}

fn reference() -> &'static Regex {
    static FOUND: OnceLock<Regex> = OnceLock::new();
    pattern(&FOUND, r"(?-u)(\d{1,10})\s+\d{1,5}\s+R\b")
}

fn number(digits: &[u8]) -> Option<u64> {
    std::str::from_utf8(digits).ok()?.parse().ok()
}

/// Where the value of a key starts in a dictionary. A longer name that starts like the key
/// is not the key.
fn value_at(bytes: &[u8], key: &[u8]) -> Option<usize> {
    let mut from = 0;
    while let Some(at) = bytes[from..]
        .windows(key.len())
        .position(|window| window == key)
    {
        let after = from + at + key.len();
        let next = bytes.get(after).copied().unwrap_or(b' ');
        if !next.is_ascii_alphanumeric() && next != b'#' && next != b'_' {
            return Some(
                after
                    + bytes[after..]
                        .iter()
                        .take_while(|byte| byte.is_ascii_whitespace())
                        .count(),
            );
        }
        from = after;
    }
    None
}

/// The four numbers of a box that is the value of a key.
fn box_of(bytes: &[u8], key: &[u8]) -> Option<Box4> {
    let at = value_at(bytes, key)?;
    let rest = bytes.get(at..)?.strip_prefix(b"[")?;
    let end = rest.iter().position(|&byte| byte == b']')?;
    let numbers: Vec<f64> = std::str::from_utf8(&rest[..end])
        .ok()?
        .split_whitespace()
        .filter_map(|number| number.parse().ok())
        .collect();
    match numbers[..] {
        [a, b, c, d] => Some((a.min(c), b.min(d), a.max(c), b.max(d))),
        _ => None,
    }
}

/// The value of a key as bytes: the array or dictionary that stands there, or the object
/// that is named there.
fn value_of<'a>(parts: &Parts<'a>, bytes: &'a [u8], key: &[u8]) -> Option<&'a [u8]> {
    let at = value_at(bytes, key)?;
    let rest = &bytes[at..];
    let (open, close) = match rest.first()? {
        b'[' => (&b"["[..], &b"]"[..]),
        b'<' if rest.get(1) == Some(&b'<') => (&b"<<"[..], &b">>"[..]),
        _ => {
            let found = reference().captures(&rest[..rest.len().min(40)])?;
            if found.get(0)?.start() != 0 {
                return None;
            }
            return parts.dictionaries.get(&number(&found[1])?).copied();
        }
    };
    // To the bracket that closes the first one
    let mut depth = 0usize;
    let mut at = 0;
    while at < rest.len() {
        if rest[at..].starts_with(open) {
            depth += 1;
            at += open.len();
        } else if rest[at..].starts_with(close) {
            depth -= 1;
            at += close.len();
            if depth == 0 {
                return Some(&rest[..at]);
            }
        } else {
            at += 1;
        }
    }
    Some(rest)
}

fn references(bytes: &[u8]) -> Vec<u64> {
    reference()
        .captures_iter(bytes)
        .filter_map(|found| number(&found[1]))
        .collect()
}

fn joined(first: &Matrix, second: &Matrix) -> Matrix {
    [
        first[0] * second[0] + first[1] * second[2],
        first[0] * second[1] + first[1] * second[3],
        first[2] * second[0] + first[3] * second[2],
        first[2] * second[1] + first[3] * second[3],
        first[4] * second[0] + first[5] * second[2] + second[4],
        first[4] * second[1] + first[5] * second[3] + second[5],
    ]
}

/// The dictionaries in which the names of the pictures of a page are looked up: the page,
/// its resources, and those of the pages above it.
fn resources<'a>(parts: &Parts<'a>, page: &'a [u8]) -> Vec<&'a [u8]> {
    let mut texts = Vec::new();
    let mut current = Some(page);
    for _ in 0..6 {
        let Some(bytes) = current else { break };
        texts.push(bytes);
        if let Some(resources) = value_of(parts, bytes, b"/Resources") {
            texts.push(resources);
            texts.extend(value_of(parts, resources, b"/XObject"));
        }
        current = value_of(parts, bytes, b"/Parent");
    }
    texts
}

/// The object that a name stands for in the resources.
fn named(texts: &[&[u8]], name: &[u8]) -> Option<u64> {
    let name = regex::escape(&String::from_utf8_lossy(name));
    let found = Regex::new(&format!(r"(?-u){name}\s+(\d{{1,10}})\s+\d{{1,5}}\s+R\b")).ok()?;
    texts
        .iter()
        .find_map(|text| found.captures(text).and_then(|found| number(&found[1])))
}

fn is(bytes: &[u8], cell: &'static OnceLock<Regex>, text: &str) -> bool {
    pattern(cell, text).is_match(bytes)
}

/// Goes through the drawing commands of a page or form and notes where each picture is put.
fn pictures(
    parts: &Parts,
    content: &[u8],
    texts: &[&[u8]],
    start: Matrix,
    depth: usize,
    found: &mut Vec<Box4>,
) {
    static IMAGE: OnceLock<Regex> = OnceLock::new();
    static FORM: OnceLock<Regex> = OnceLock::new();
    let mut matrix = start;
    let mut saved: Vec<Matrix> = Vec::new();
    let mut numbers: Vec<f64> = Vec::new();
    let mut name: &[u8] = b"";
    let mut at = 0;
    while at < content.len() && found.len() < 500 {
        let byte = content[at];
        if byte.is_ascii_whitespace() {
            at += 1;
            continue;
        }
        if byte == b'(' {
            // Text that is shown: to its end
            let mut depth = 0usize;
            while at < content.len() {
                match content[at] {
                    b'\\' => at += 1,
                    b'(' => depth += 1,
                    b')' => {
                        depth -= 1;
                        if depth == 0 {
                            break;
                        }
                    }
                    _ => {}
                }
                at += 1;
            }
            at += 1;
            numbers.clear();
            continue;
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
            numbers.push(value);
            continue;
        }
        match token {
            b"q" => saved.push(matrix),
            b"Q" => matrix = saved.pop().unwrap_or(matrix),
            b"cm" if numbers.len() >= 6 => {
                let last = &numbers[numbers.len() - 6..];
                matrix = joined(
                    &[last[0], last[1], last[2], last[3], last[4], last[5]],
                    &matrix,
                );
            }
            b"Do" => {
                let dictionary = named(texts, name)
                    .and_then(|number| Some((number, *parts.dictionaries.get(&number)?)));
                if let Some((number, dictionary)) = dictionary {
                    if is(dictionary, &IMAGE, r"(?-u)/Subtype\s*/Image\b") {
                        // A picture fills the square from 0 to 1, which the matrix puts in place
                        let corners =
                            [(0.0, 0.0), (1.0, 0.0), (0.0, 1.0), (1.0, 1.0)].map(|(x, y)| {
                                (
                                    matrix[0] * x + matrix[2] * y + matrix[4],
                                    matrix[1] * x + matrix[3] * y + matrix[5],
                                )
                            });
                        let xs = corners.map(|corner| corner.0);
                        let ys = corners.map(|corner| corner.1);
                        let least =
                            |values: [f64; 4]| values.iter().copied().fold(f64::MAX, f64::min);
                        let most =
                            |values: [f64; 4]| values.iter().copied().fold(f64::MIN, f64::max);
                        found.push((least(xs), least(ys), most(xs), most(ys)));
                    } else if depth < DEEPEST_FORM
                        && is(dictionary, &FORM, r"(?-u)/Subtype\s*/Form\b")
                    {
                        // A form is drawn with commands of its own, in which pictures can be
                        if let Some(inner) = (parts.stream)(number) {
                            let mut texts = texts.to_vec();
                            texts.insert(0, dictionary);
                            if let Some(own) = value_of(parts, dictionary, b"/Resources") {
                                texts.insert(0, own);
                                if let Some(objects) = value_of(parts, own, b"/XObject") {
                                    texts.insert(0, objects);
                                }
                            }
                            let inner = &inner[..inner.len().min(LARGEST_CONTENT)];
                            pictures(parts, inner, &texts, matrix, depth + 1, found);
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
        numbers.clear();
    }
}

fn area(of: &Box4) -> f64 {
    ((of.2 - of.0) * (of.3 - of.1)).max(0.0)
}

fn shared(first: &Box4, second: &Box4) -> f64 {
    let width = first.2.min(second.2) - first.0.max(second.0);
    let height = first.3.min(second.3) - first.1.max(second.1);
    match width > 0.0 && height > 0.0 {
        true => width * height,
        false => 0.0,
    }
}

/// The commands that draw a page, from the streams that its `/Contents` names.
fn content_of(parts: &Parts, bytes: &[u8]) -> Vec<u8> {
    let mut content = Vec::new();
    if let Some(at) = value_at(bytes, b"/Contents") {
        let rest = &bytes[at..];
        let named = match rest.first() {
            Some(b'[') => references(
                &rest[..rest
                    .iter()
                    .position(|&byte| byte == b']')
                    .unwrap_or(rest.len())],
            ),
            _ => references(&rest[..rest.len().min(40)])
                .into_iter()
                .take(1)
                .collect(),
        };
        for number in named {
            match (parts.stream)(number) {
                Some(stream) => content.extend(stream),
                // The object may be a list of the streams
                None => {
                    for number in parts
                        .dictionaries
                        .get(&number)
                        .map_or(Vec::new(), |list| references(list))
                    {
                        content.extend((parts.stream)(number).unwrap_or_default());
                        content.push(b'\n');
                    }
                }
            }
            content.push(b'\n');
            if content.len() >= LARGEST_CONTENT {
                break;
            }
        }
    }
    content
}

/// The most boxes of one page that are looked at.
const MOST_BOXES: usize = 60_000;

/// The dark boxes that drawing commands fill: `x y w h re` and paths of four corners, with
/// `f`, `F`, `f*`, `B` and their kin, in a colour that is dark.
fn dark_boxes(content: &[u8]) -> Vec<Box4> {
    let mut boxes: Vec<Box4> = Vec::new();
    let mut numbers: Vec<f64> = Vec::new();
    let mut waiting: Vec<Box4> = Vec::new();
    let mut corners: Vec<(f64, f64)> = Vec::new();
    let mut dark = true;
    let close = |corners: &mut Vec<(f64, f64)>, waiting: &mut Vec<Box4>| {
        if corners.len() == 4 || corners.len() == 5 {
            let xs: Vec<f64> = corners.iter().map(|corner| corner.0).collect();
            let ys: Vec<f64> = corners.iter().map(|corner| corner.1).collect();
            let (left, right) = (
                xs.iter().cloned().fold(f64::MAX, f64::min),
                xs.iter().cloned().fold(f64::MIN, f64::max),
            );
            let (low, high) = (
                ys.iter().cloned().fold(f64::MAX, f64::min),
                ys.iter().cloned().fold(f64::MIN, f64::max),
            );
            // Four corners of a box that lies straight
            let straight = corners
                .iter()
                .all(|(x, y)| (*x == left || *x == right) && (*y == low || *y == high));
            if straight && right > left && high > low {
                waiting.push((left, low, right, high));
            }
        }
        corners.clear();
    };
    for word in content
        .split(|byte| byte.is_ascii_whitespace())
        .filter(|word| !word.is_empty())
    {
        if boxes.len() + waiting.len() >= MOST_BOXES {
            break;
        }
        if let Some(number) = std::str::from_utf8(word)
            .ok()
            .and_then(|word| word.parse::<f64>().ok())
        {
            if numbers.len() < 8 {
                numbers.push(number);
            } else {
                numbers.remove(0);
                numbers.push(number);
            }
            continue;
        }
        let count = numbers.len();
        match word {
            b"re" if count >= 4 => {
                let (x, y, w, h) = (
                    numbers[count - 4],
                    numbers[count - 3],
                    numbers[count - 2],
                    numbers[count - 1],
                );
                let (left, right) = (x.min(x + w), x.max(x + w));
                let (low, high) = (y.min(y + h), y.max(y + h));
                if right > left && high > low {
                    waiting.push((left, low, right, high));
                }
            }
            b"m" if count >= 2 => {
                close(&mut corners, &mut waiting);
                corners.push((numbers[count - 2], numbers[count - 1]));
            }
            b"l" if count >= 2 => corners.push((numbers[count - 2], numbers[count - 1])),
            b"h" => close(&mut corners, &mut waiting),
            b"f" | b"F" | b"f*" | b"B" | b"B*" | b"b" | b"b*" => {
                close(&mut corners, &mut waiting);
                if dark {
                    boxes.append(&mut waiting);
                }
                waiting.clear();
            }
            // A path that is not filled
            b"n" | b"S" | b"s" => {
                corners.clear();
                waiting.clear();
            }
            b"g" if count >= 1 => dark = numbers[count - 1] < 0.5,
            b"rg" if count >= 3 => {
                dark = numbers[count - 3] * 0.299
                    + numbers[count - 2] * 0.587
                    + numbers[count - 1] * 0.114
                    < 0.5
            }
            b"k" if count >= 4 => {
                dark = numbers[count - 4]
                    .max(numbers[count - 3])
                    .max(numbers[count - 2])
                    + numbers[count - 1]
                    > 1.2
                    || numbers[count - 1] > 0.5
            }
            b"sc" | b"scn" => match count {
                1 => dark = numbers[0] < 0.5,
                3 => dark = numbers[0] * 0.299 + numbers[1] * 0.587 + numbers[2] * 0.114 < 0.5,
                _ => {}
            },
            _ => {}
        }
        numbers.clear();
    }
    boxes
}

/// The cells of a code that is drawn with boxes: the boxes that are as high or as wide as
/// the smallest of them, or a whole number of times that, laid on a grid of that size.
fn cells_of(boxes: &[Box4]) -> Option<Vec<Vec<bool>>> {
    if boxes.len() < 60 {
        return None;
    }
    // The size of one cell: the most common smaller side
    let mut sides: Vec<i64> = boxes
        .iter()
        .map(|(left, low, right, high)| (((right - left).min(high - low)) * 1000.0).round() as i64)
        .filter(|side| *side > 0)
        .collect();
    sides.sort_unstable();
    let mut cell = 0;
    let (mut most, mut at) = (0, 0);
    while at < sides.len() {
        let same = sides[at..]
            .iter()
            .take_while(|side| **side == sides[at])
            .count();
        if same > most {
            (most, cell) = (same, sides[at]);
        }
        at += same;
    }
    let cell = cell as f64 / 1000.0;
    if most < 40 || cell <= 0.0 {
        return None;
    }
    let fits = |length: f64| {
        let times = length / cell;
        times >= 0.9 && (times - times.round()).abs() < 0.15
    };
    let of_code: Vec<&Box4> = boxes
        .iter()
        .filter(|(left, low, right, high)| fits(right - left) && fits(high - low))
        .collect();
    let left = of_code.iter().map(|one| one.0).fold(f64::MAX, f64::min);
    let low = of_code.iter().map(|one| one.1).fold(f64::MAX, f64::min);
    let right = of_code.iter().map(|one| one.2).fold(f64::MIN, f64::max);
    let high = of_code.iter().map(|one| one.3).fold(f64::MIN, f64::max);
    let columns = ((right - left) / cell).round() as usize;
    let rows = ((high - low) / cell).round() as usize;
    if !(21..=200).contains(&columns) || !(21..=200).contains(&rows) {
        return None;
    }
    let mut cells = vec![vec![false; columns]; rows];
    for one in of_code {
        let from_x = ((one.0 - left) / cell).round() as usize;
        let to_x = ((one.2 - left) / cell).round() as usize;
        // The page counts upwards, the rows of the code go down
        let from_y = ((high - one.3) / cell).round() as usize;
        let to_y = ((high - one.1) / cell).round() as usize;
        for row in cells.iter_mut().take(to_y.min(rows)).skip(from_y) {
            for cell in row.iter_mut().take(to_x.min(columns)).skip(from_x) {
                *cell = true;
            }
        }
    }
    Some(cells)
}

/// What the QR codes say that the pages and forms of a file draw with boxes, with the
/// number of the object of each page or form.
pub fn drawn_codes(parts: &Parts) -> Vec<(u64, String)> {
    static PAGE: OnceLock<Regex> = OnceLock::new();
    static FORM: OnceLock<Regex> = OnceLock::new();
    let mut found: Vec<(u64, String)> = Vec::new();
    let mut looked = 0;
    for (&number, &bytes) in parts.dictionaries.iter() {
        if looked >= MOST_PAGES || found.len() >= MOST_REPORTED {
            break;
        }
        let content = if is(bytes, &PAGE, r"(?-u)/Type\s*/Page\b") {
            content_of(parts, bytes)
        } else if is(bytes, &FORM, r"(?-u)/Subtype\s*/Form\b") {
            (parts.stream)(number).unwrap_or_default()
        } else {
            continue;
        };
        looked += 1;
        // A code has hundreds of boxes: a page without many is not looked at further
        let content = &content[..content.len().min(LARGEST_CONTENT)];
        if content
            .windows(3)
            .filter(|window| {
                window == b"re\n" || window == b"re " || window == b" h\n" || window == b" h "
            })
            .take(60)
            .count()
            < 60
        {
            continue;
        }
        if let Some(cells) = cells_of(&dark_boxes(content)) {
            for content in crate::qr::in_cells(&cells) {
                if !found.iter().any(|(_, known)| *known == content) {
                    found.push((number, content));
                }
            }
        }
    }
    found
}

/// The links of a file that lie over a picture or over much of their page.
pub fn click_targets(parts: &Parts) -> Vec<ClickTarget> {
    static PAGE: OnceLock<Regex> = OnceLock::new();
    static LINK: OnceLock<Regex> = OnceLock::new();
    let mut targets: Vec<ClickTarget> = Vec::new();
    let pages = parts
        .dictionaries
        .iter()
        .filter(|(_, bytes)| is(bytes, &PAGE, r"(?-u)/Type\s*/Page\b"))
        .take(MOST_PAGES);
    for (&page, &bytes) in pages {
        // The links of the page: its annotations with a place and an address
        let Some(listed) = value_of(parts, bytes, b"/Annots") else {
            continue;
        };
        let mut annotations: Vec<&[u8]> = references(listed)
            .iter()
            .filter_map(|number| parts.dictionaries.get(number).copied())
            .collect();
        if annotations.is_empty() {
            annotations.push(listed);
        }
        let mut links: Vec<(Box4, String)> = Vec::new();
        for annotation in annotations {
            if !is(annotation, &LINK, r"(?-u)/Subtype\s*/Link\b") {
                continue;
            }
            let Some(place) = box_of(annotation, b"/Rect") else {
                continue;
            };
            let address = crate::objects::string_of(annotation, b"/URI").or_else(|| {
                let action = value_of(parts, annotation, b"/A")?;
                crate::objects::string_of(action, b"/URI")
            });
            if let Some(address) = address.filter(|address| !address.trim().is_empty()) {
                links.push((place, address.trim().to_string()));
            }
        }
        if links.is_empty() {
            continue;
        }

        // The pictures of the page, from the commands that draw it
        let texts = resources(parts, bytes);
        let content = content_of(parts, bytes);
        let mut drawn = Vec::new();
        pictures(
            parts,
            &content[..content.len().min(LARGEST_CONTENT)],
            &texts,
            [1.0, 0.0, 0.0, 1.0, 0.0, 0.0],
            0,
            &mut drawn,
        );
        let sheet = texts
            .iter()
            .find_map(|text| box_of(text, b"/MediaBox"))
            .unwrap_or((0.0, 0.0, 612.0, 792.0));

        for (place, url) in links {
            let size = area(&place);
            if size < 100.0 {
                continue;
            }
            let over = drawn.iter().find(|picture| {
                let smaller = size.min(area(picture));
                smaller > 0.0 && shared(&place, picture) >= smaller * 0.5 && area(picture) >= 400.0
            });
            let why = match over {
                Some(picture) => format!(
                    "over a picture of {:.0} by {:.0} points",
                    picture.2 - picture.0,
                    picture.3 - picture.1
                ),
                None if area(&sheet) > 0.0 && shared(&place, &sheet) >= area(&sheet) * 0.3 => {
                    format!(
                        "covers {:.0}% of the page",
                        shared(&place, &sheet) / area(&sheet) * 100.0
                    )
                }
                None => continue,
            };
            if !targets.iter().any(|known| known.url == url) && targets.len() < MOST_REPORTED {
                targets.push(ClickTarget { page, url, why });
            }
        }
    }
    targets
}

#[cfg(test)]
mod tests {
    use super::ClickTarget;
    use crate::objects::examine;
    use crate::objects::samples::{pdf, stream};

    /// A file with one page of 612 by 792 points that shows a picture of 500 by 124 points
    /// at 50, 500 and has the given link annotations.
    fn page(links: &[&str]) -> Vec<u8> {
        let picture = stream(
            "/Type /XObject /Subtype /Image /Width 2 /Height 2 /ColorSpace /DeviceGray /BitsPerComponent 8",
            b"\x80\x80\x80\x80",
        );
        let content = stream("", b"q 500 0 0 124 50 500 cm /I Do Q");
        let annotations: String = (0..links.len())
            .map(|number| format!("{} 0 R ", 10 + number))
            .collect();
        let page = format!(
            "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << /XObject << /I 5 0 R >> >> /Contents 6 0 R /Annots [{annotations}] >>"
        );
        let mut objects: Vec<(u64, Vec<u8>)> = vec![
            (1, b"<< /Type /Catalog /Pages 2 0 R >>".to_vec()),
            (2, b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>".to_vec()),
            (3, page.into_bytes()),
            (5, picture),
            (6, content),
        ];
        for (number, link) in links.iter().enumerate() {
            objects.push((10 + number as u64, link.as_bytes().to_vec()));
        }
        let borrowed: Vec<(u64, &[u8])> = objects
            .iter()
            .map(|(number, body)| (*number, body.as_slice()))
            .collect();
        pdf(&borrowed, "")
    }

    fn link(area: &str, address: &str) -> String {
        format!(
            "<< /Type /Annot /Subtype /Link /Rect [{area}] /A << /S /URI /URI ({address}) >> >>"
        )
    }

    #[test]
    fn a_link_over_a_picture_is_the_one_to_click() {
        let file = page(&[
            &link("50 500 550 624", "https://example.test/over-the-picture"),
            &link("50 40 200 52", "https://example.test/small-print"),
        ]);
        assert_eq!(
            examine(&file).click_targets,
            [ClickTarget {
                page: 3,
                url: "https://example.test/over-the-picture".to_string(),
                why: "over a picture of 500 by 124 points".to_string(),
            }]
        );
    }

    #[test]
    fn a_link_in_the_text_is_not_reported() {
        let file = page(&[&link("50 40 200 52", "https://example.test/small-print")]);
        assert_eq!(examine(&file).click_targets, []);
        // Nor one that only touches the picture
        let file = page(&[&link("40 480 80 510", "https://example.test/corner")]);
        assert_eq!(examine(&file).click_targets, []);
    }

    #[test]
    fn a_link_over_much_of_the_page_is_reported() {
        let file = page(&[&link("0 0 612 400", "https://example.test/half")]);
        let found = examine(&file).click_targets;
        assert_eq!(found.len(), 1, "{found:?}");
        assert_eq!(found[0].url, "https://example.test/half");
        assert!(found[0].why.ends_with("% of the page"), "{found:?}");
    }
    #[test]
    fn a_code_that_a_page_draws_with_boxes_is_read() {
        use crate::qr::samples::{cells, ADDRESS};
        let cells = cells();
        let boxes = |as_paths: bool, colour: &str| {
            let mut content = format!("q {colour}\n0 0 500 2 re f\n");
            for (row, line) in cells.iter().enumerate() {
                for (column, _) in line.iter().enumerate().filter(|(_, dark)| **dark) {
                    let (x, y) = (100.0 + column as f64 * 3.5, 600.0 - row as f64 * 3.5);
                    content += &match as_paths {
                        true => format!(
                            "{x} {y} m {} {y} l {} {} l {x} {} l h f\n",
                            x + 3.5,
                            x + 3.5,
                            y + 3.5,
                            y + 3.5
                        ),
                        false => format!("{x} {y} 3.5 3.5 re f\n"),
                    };
                }
            }
            content + "Q\n"
        };
        let read = |content: &str| {
            let data = pdf(
                &[
                    (1, &b"<< /Type /Catalog /Pages 2 0 R >>"[..]),
                    (2, &b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>"[..]),
                    (
                        3,
                        &b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents 4 0 R >>"
                            [..],
                    ),
                    (4, &stream("", content.as_bytes())),
                ],
                "",
            );
            crate::objects::examine(&data).qr_drawn
        };
        assert_eq!(read(&boxes(false, "0 g")), [(3, ADDRESS.to_string())]);
        assert_eq!(
            read(&boxes(true, "0.05 0.1 0.4 rg")),
            [(3, ADDRESS.to_string())]
        );
        assert_eq!(read(&boxes(false, "0 0 0 1 k")), [(3, ADDRESS.to_string())]);
        // Boxes in a light colour, boxes that are not filled, and a board of boxes
        assert!(read(&boxes(false, "1 g")).is_empty());
        assert!(read(&boxes(false, "0 g").replace(" re f", " re n")).is_empty());
        let board: String = (0..900)
            .filter(|at| (at % 30 + at / 30) % 2 == 1)
            .map(|at| format!("{} {} 5 5 re f\n", 100 + at % 30 * 5, 500 - at / 30 * 5))
            .collect();
        assert!(read(&board).is_empty());
        // Numbers that are no numbers, and very many boxes
        let started = std::time::Instant::now();
        read(&"1e308 -1e308 nan inf re f\n".repeat(50_000));
        read(&"0 0 0.0001 0.0001 re f\n".repeat(100_000));
        read(&"0 0 1 1 re f 0 0 1000000 1 re f\n".repeat(50_000));
        assert!(started.elapsed().as_secs() < 30, "{:?}", started.elapsed());
    }
}
