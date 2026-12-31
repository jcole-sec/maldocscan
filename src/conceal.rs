//! Finds text that the HTML of a message holds and does not show.
//!
//! A filter reads the text of a message, a person reads what the mail program shows. Text
//! that is in the HTML and is kept from view (`display:none`, a font of no size, text in
//! the colour of what is behind it, and so on) is there for the filter alone: letters
//! without sense that make every copy of a message another one, sentences from elsewhere
//! that make it look like an ordinary letter, and characters inside words that keep the
//! words from being found.
//!
//! An ordinary message hides text as well: a line that is shown next to the subject in
//! the list of messages, and parts that are shown on a small screen only. What is counted
//! is therefore how much is hidden and of what kind, not that something is.

use crate::document::DocumentFeatures;
use std::collections::HashMap;

/// The most bytes of a message text that are read.
const MOST_READ: usize = 8 * 1024 * 1024;
/// The most hidden text that is kept.
const MOST_KEPT: usize = 2 * 1024 * 1024;
/// The deepest that elements are followed into each other.
const DEEPEST: usize = 400;
/// The most rules of the style sheets of a message that are read.
const MOST_RULES: usize = 4_000;
/// A word of letters and digits of this length or more is no word of a language.
const LONG_WORD: usize = 30;
/// The least characters of hidden letters without sense that are reported.
const LEAST_FILLER: usize = 500;
/// The least characters of other hidden text that are reported.
const LEAST_TEXT: usize = 1_000;
/// The least hidden pieces inside words that are reported.
const LEAST_IN_WORDS: usize = 3;
/// The least characters without width inside words that are reported.
const LEAST_WITHOUT_WIDTH: usize = 10;

/// The way in which text is kept from view.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
enum Way {
    Display,
    Visibility,
    Attribute,
    Opacity,
    Size,
    Clipped,
    Indent,
    OffPage,
    Colour,
}

impl Way {
    fn name(self) -> &'static str {
        match self {
            Way::Display => "display:none",
            Way::Visibility => "visibility:hidden",
            Way::Attribute => "the attribute hidden",
            Way::Opacity => "opacity:0",
            Way::Size => "a font of no size",
            Way::Clipped => "a box of no height or width that cuts off what is in it",
            Way::Indent => "an indent that moves the text off the page",
            Way::OffPage => "a place off the page",
            Way::Colour => "the colour of what is behind it",
        }
    }
}

/// A colour, or none where what is behind shows through.
type Colour = Option<[u8; 3]>;

/// What an element hands on to what is in it.
#[derive(Clone)]
struct Element {
    tag: String,
    hidden: Option<Way>,
    /// The colour of the text, if one was given.
    text: Option<Colour>,
    /// The colour behind the text, if one was given.
    behind: Option<[u8; 3]>,
}

/// A length in points of the screen, as far as it can be told without the page.
fn length(value: &str) -> Option<f64> {
    let value = value.trim();
    let end = value
        .find(|character: char| !(character.is_ascii_digit() || matches!(character, '.' | '-')))
        .unwrap_or(value.len());
    let number: f64 = value[..end].parse().ok()?;
    Some(match value[end..].trim() {
        "pt" => number * 1.33,
        "em" | "rem" => number * 16.0,
        "%" => number * 0.16,
        _ => number,
    })
}

/// A colour that is written as a name, in hexadecimal or as `rgb()`. `Some(None)` is a
/// colour that lets through what is behind it.
fn colour(value: &str) -> Option<Colour> {
    let value: String = value
        .to_ascii_lowercase()
        .chars()
        .filter(|character| !character.is_whitespace())
        .collect();
    match value.as_str() {
        "white" => return Some(Some([255, 255, 255])),
        "black" => return Some(Some([0, 0, 0])),
        "transparent" => return Some(None),
        _ => {}
    }
    if let Some(hex) = value.strip_prefix('#') {
        let digits: Vec<u8> = hex
            .bytes()
            .take_while(u8::is_ascii_hexdigit)
            .map(|digit| (digit as char).to_digit(16).unwrap_or(0) as u8)
            .collect();
        return match digits.len() {
            3 | 4 => Some(Some([digits[0] * 17, digits[1] * 17, digits[2] * 17])),
            6 | 8 => Some(Some([
                digits[0] * 16 + digits[1],
                digits[2] * 16 + digits[3],
                digits[4] * 16 + digits[5],
            ])),
            _ => None,
        };
    }
    let inside = value
        .strip_prefix("rgba(")
        .or_else(|| value.strip_prefix("rgb("))?;
    let parts: Vec<f64> = inside
        .trim_end_matches(')')
        .split(',')
        .map_while(|part| part.trim_end_matches('%').parse().ok())
        .collect();
    match parts.len() {
        4 if parts[3] == 0.0 => Some(None),
        3 | 4 => Some(Some([
            parts[0].clamp(0.0, 255.0) as u8,
            parts[1].clamp(0.0, 255.0) as u8,
            parts[2].clamp(0.0, 255.0) as u8,
        ])),
        _ => None,
    }
}

/// Whether text of one colour on another cannot be read.
fn alike(text: [u8; 3], behind: [u8; 3]) -> bool {
    text.iter()
        .zip(behind)
        .map(|(one, other)| (i32::from(*one) - i32::from(other)).abs())
        .sum::<i32>()
        <= 24
}

/// The declarations of a style: each property with its value, in small letters.
fn declarations(style: &str) -> Vec<(String, String)> {
    style
        .split(';')
        .filter_map(|declaration| {
            let (property, value) = declaration.split_once(':')?;
            Some((
                property.trim().to_ascii_lowercase(),
                value
                    .to_ascii_lowercase()
                    .replace("!important", "")
                    .trim()
                    .to_string(),
            ))
        })
        .collect()
}

/// The rules of a style sheet that hold for every screen: for a tag (`td`), a class
/// (`.note`), a tag with a class (`td.note`) or an id (`#note`), its declarations. Rules
/// for some screens only (`@media`) are left out, as they do not say what is shown.
fn rules(sheet: &str, known: &mut HashMap<String, Vec<(String, String)>>) {
    let bytes = sheet.as_bytes();
    let mut at = 0;
    while at < bytes.len() && known.len() < MOST_RULES {
        let Some(open) = sheet[at..].find('{').map(|open| at + open) else {
            break;
        };
        let selectors = sheet[at..open].trim();
        // The end of the block, with the blocks inside it
        let (mut depth, mut end) = (1, open + 1);
        while end < bytes.len() && depth > 0 {
            match bytes[end] {
                b'{' => depth += 1,
                b'}' => depth -= 1,
                _ => {}
            }
            end += 1;
        }
        if !selectors.contains('@') {
            let body = &sheet[open + 1..end.saturating_sub(1).max(open + 1)];
            let declared = declarations(body);
            for selector in selectors.split(',') {
                let selector = selector.rsplit("*/").next().unwrap_or("").trim();
                let simple = !selector.is_empty()
                    && selector.chars().all(|character| {
                        character.is_alphanumeric() || matches!(character, '.' | '#' | '-' | '_')
                    });
                if simple {
                    known
                        .entry(selector.to_ascii_lowercase())
                        .or_default()
                        .extend(declared.iter().cloned());
                }
            }
        }
        at = end;
    }
}

/// The characters that take no room or only fill a line, with which a hidden line is
/// padded.
fn is_padding(character: char) -> bool {
    character.is_whitespace()
        || matches!(
            character,
            '\u{a0}' | '\u{ad}' | '\u{34f}' | '\u{2007}' | '\u{200b}'
                ..='\u{200f}' | '\u{202a}'
                ..='\u{202e}' | '\u{2060}' | '\u{feff}'
        )
}

/// A character without width that has no place inside a word of Latin letters.
fn is_without_width(character: char) -> bool {
    matches!(
        character,
        '\u{200b}' | '\u{200c}' | '\u{200d}' | '\u{2060}' | '\u{feff}'
    )
}

/// The character that a character reference stands for (`&amp;`, `&#8204;`, `&#x200c;`),
/// and the length of the reference.
fn reference(text: &str) -> Option<(char, usize)> {
    let end = text.bytes().take(12).position(|byte| byte == b';')?;
    let name = &text[1..end];
    let character = match name {
        "amp" => '&',
        "lt" => '<',
        "gt" => '>',
        "quot" => '"',
        "apos" => '\'',
        "nbsp" => '\u{a0}',
        "zwnj" => '\u{200c}',
        "zwj" => '\u{200d}',
        "shy" => '\u{ad}',
        "lrm" => '\u{200e}',
        "rlm" => '\u{200f}',
        "ensp" | "emsp" | "thinsp" => ' ',
        _ => {
            let number = name.strip_prefix('#')?;
            let code = match number.strip_prefix(['x', 'X']) {
                Some(hex) => u32::from_str_radix(hex, 16).ok()?,
                None => number.parse().ok()?,
            };
            char::from_u32(code)?
        }
    };
    Some((character, end + 1))
}

/// What was read from the HTML of a message.
#[derive(Default)]
struct Read {
    /// The hidden text, with what pads it taken out and its blanks made one.
    hidden: String,
    /// The characters of hidden text for each way of hiding.
    by_way: HashMap<Way, usize>,
    /// The characters of text that is shown.
    shown: usize,
    /// How many times hidden text stands between two letters of a word that is shown.
    in_words: usize,
    /// How many characters without width stand between two Latin letters.
    without_width: usize,
}

/// The attributes of a tag: each name in small letters with its value.
fn attributes(tag: &str) -> Vec<(String, String)> {
    let bytes = tag.as_bytes();
    let mut found = Vec::new();
    let mut at = 0;
    while at < bytes.len() && found.len() < 64 {
        while at < bytes.len() && (bytes[at].is_ascii_whitespace() || bytes[at] == b'/') {
            at += 1;
        }
        let start = at;
        while at < bytes.len() && !bytes[at].is_ascii_whitespace() && bytes[at] != b'=' {
            at += 1;
        }
        if at == start {
            at += 1;
            continue;
        }
        let name = tag[start..at].to_ascii_lowercase();
        while at < bytes.len() && bytes[at].is_ascii_whitespace() {
            at += 1;
        }
        let mut value = String::new();
        if at < bytes.len() && bytes[at] == b'=' {
            at += 1;
            while at < bytes.len() && bytes[at].is_ascii_whitespace() {
                at += 1;
            }
            if at < bytes.len() && (bytes[at] == b'"' || bytes[at] == b'\'') {
                let quote = bytes[at];
                let from = at + 1;
                at = from;
                while at < bytes.len() && bytes[at] != quote {
                    at += 1;
                }
                value = tag[from..at].to_string();
                at += 1;
            } else {
                let from = at;
                while at < bytes.len() && !bytes[at].is_ascii_whitespace() {
                    at += 1;
                }
                value = tag[from..at].to_string();
            }
        }
        found.push((name, value));
    }
    found
}

const NO_CONTENT: &[&str] = &[
    "area", "base", "br", "col", "embed", "hr", "img", "input", "link", "meta", "source", "track",
    "wbr",
];
const STARTS_LINE: &[&str] = &[
    "br", "div", "h1", "h2", "h3", "h4", "li", "p", "table", "td", "th", "tr",
];

/// The element that a start tag opens, from what is around it, the rules of the style
/// sheets and its own attributes.
fn opened(
    around: Option<&Element>,
    tag: &str,
    given: &[(String, String)],
    known: &HashMap<String, Vec<(String, String)>>,
) -> Element {
    let attribute = |name: &str| {
        given
            .iter()
            .find(|(given, _)| given == name)
            .map(|(_, value)| value.as_str())
    };
    // The rules for the tag, its classes and its id, and then its own style, which
    // comes last and so decides
    let mut style: Vec<(String, String)> = Vec::new();
    let mut add = |selector: String| {
        if let Some(declared) = known.get(&selector) {
            style.extend(declared.iter().cloned());
        }
    };
    if !known.is_empty() {
        add(tag.to_string());
        for class in attribute("class").unwrap_or("").split_whitespace().take(16) {
            let class = class.to_ascii_lowercase();
            add(format!(".{class}"));
            add(format!("{tag}.{class}"));
        }
        if let Some(id) = attribute("id") {
            add(format!("#{}", id.to_ascii_lowercase()));
        }
    }
    style.extend(declarations(attribute("style").unwrap_or("")));
    let value = |property: &str| {
        style
            .iter()
            .rev()
            .find(|(given, _)| given == property)
            .map(|(_, value)| value.as_str())
    };

    let mut element = Element {
        tag: tag.to_string(),
        hidden: around.and_then(|around| around.hidden),
        text: around.and_then(|around| around.text),
        behind: around.and_then(|around| around.behind),
    };
    let behind = value("background-color")
        .or(value("background"))
        .or(attribute("bgcolor"))
        .and_then(colour);
    if let Some(Some(behind)) = behind {
        element.behind = Some(behind);
    }
    let own_text = value("color")
        .or(match tag {
            "font" => attribute("color"),
            _ => None,
        })
        .and_then(colour);
    if own_text.is_some() {
        element.text = own_text;
    }
    let size = value("font-size").and_then(length);
    let nothing = |property: &str| value(property).and_then(length) == Some(0.0);
    let far = |property: &str| {
        value(property)
            .and_then(length)
            .is_some_and(|far| far <= -500.0)
    };
    let cannot_be_read = match (element.text, element.behind) {
        (Some(None), _) => true,
        (Some(Some(text)), Some(behind)) => alike(text, behind),
        _ => false,
    };
    match element.hidden {
        // A font of no size, a colour and `visibility` are undone by what is given
        // further in
        Some(Way::Size) if size.is_some_and(|size| size > 2.0) => element.hidden = None,
        Some(Way::Visibility) if value("visibility") == Some("visible") => element.hidden = None,
        Some(Way::Colour) if !cannot_be_read => element.hidden = None,
        _ => {}
    }
    if element.hidden.is_none() {
        let cuts_off = value("overflow").is_some_and(|overflow| overflow.contains("hidden"));
        element.hidden = if value("display").is_some_and(|display| display.starts_with("none")) {
            Some(Way::Display)
        } else if matches!(value("visibility"), Some("hidden" | "collapse")) {
            Some(Way::Visibility)
        } else if attribute("hidden").is_some() && tag != "input" {
            Some(Way::Attribute)
        } else if matches!(value("opacity"), Some("0" | "0.0" | "0%")) {
            Some(Way::Opacity)
        } else if size.is_some_and(|size| size <= 2.0) {
            Some(Way::Size)
        } else if cuts_off && (nothing("max-height") || nothing("height") || nothing("width")) {
            Some(Way::Clipped)
        } else if far("text-indent") {
            Some(Way::Indent)
        } else if matches!(value("position"), Some("absolute" | "fixed"))
            && (far("left") || far("top"))
        {
            Some(Way::OffPage)
        } else if cannot_be_read && (own_text.is_some() || behind.is_some()) {
            Some(Way::Colour)
        } else {
            None
        };
    }
    element
}

/// Reads the HTML of a message: what it hides and how much it shows.
fn read(html: &str) -> Read {
    let mut end = html.len().min(MOST_READ);
    while !html.is_char_boundary(end) {
        end -= 1;
    }
    let html = &html[..end];
    let lower = html.to_ascii_lowercase();
    // The style sheets come first: a rule holds for what stands before it as well
    let mut known: HashMap<String, Vec<(String, String)>> = HashMap::new();
    let mut at = 0;
    while let Some(start) = lower[at..].find("<style").map(|start| at + start) {
        let Some(from) = lower[start..].find('>').map(|from| start + from + 1) else {
            break;
        };
        let to = lower[from..]
            .find("</style")
            .map_or(html.len(), |to| from + to);
        rules(&html[from..to], &mut known);
        at = to;
    }

    let mut result = Read::default();
    let mut open: Vec<Element> = Vec::new();
    // The last character that is shown, and whether hidden text came after it
    let mut last_shown = ' ';
    let mut hidden_since = false;
    let mut without_width_since = 0usize;
    let bytes = html.as_bytes();
    let mut at = 0;
    while at < bytes.len() {
        if bytes[at] == b'<' {
            let rest = &lower[at..];
            if rest.starts_with("<!--") {
                at = rest.find("-->").map_or(bytes.len(), |end| at + end + 3);
                continue;
            }
            let Some(close) = rest.find('>').map(|close| at + close) else {
                break;
            };
            let inside = &html[at + 1..close];
            let name_end = inside
                .find(|character: char| character.is_whitespace() || character == '/')
                .unwrap_or(inside.len());
            if let Some(name) = inside.strip_prefix('/') {
                let name = name.trim().to_ascii_lowercase();
                if let Some(place) = open.iter().rposition(|element| element.tag == name) {
                    open.truncate(place);
                }
                if STARTS_LINE.contains(&name.as_str()) {
                    last_shown = ' ';
                    hidden_since = false;
                }
            } else if inside
                .chars()
                .next()
                .is_some_and(|first| first.is_ascii_alphabetic())
            {
                let tag = inside[..name_end].to_ascii_lowercase();
                if STARTS_LINE.contains(&tag.as_str()) {
                    last_shown = ' ';
                    hidden_since = false;
                }
                // What is in these is not text of the message
                if matches!(tag.as_str(), "script" | "style" | "title") {
                    let ending = format!("</{tag}");
                    at = lower[close..]
                        .find(&ending)
                        .map_or(bytes.len(), |end| close + end);
                    continue;
                }
                if !NO_CONTENT.contains(&tag.as_str())
                    && !inside.ends_with('/')
                    && open.len() < DEEPEST
                {
                    let element =
                        opened(open.last(), &tag, &attributes(&inside[name_end..]), &known);
                    open.push(element);
                }
            }
            at = close + 1;
            continue;
        }
        // Text up to the next tag
        let to = html[at..].find('<').map_or(bytes.len(), |to| at + to);
        let hidden = open.last().and_then(|element| element.hidden);
        let mut text = &html[at..to];
        while let Some(character) = text.chars().next() {
            let (character, taken) = match character {
                '&' => reference(text).unwrap_or(('&', 1)),
                other => (other, other.len_utf8()),
            };
            text = &text[taken..];
            match hidden {
                Some(way) => {
                    if is_padding(character) {
                        if !result.hidden.ends_with(' ') && !result.hidden.is_empty() {
                            result.hidden.push(' ');
                        }
                    } else {
                        *result.by_way.entry(way).or_default() += 1;
                        hidden_since |= last_shown.is_alphanumeric();
                        if result.hidden.len() < MOST_KEPT {
                            result.hidden.push(character);
                        }
                    }
                }
                None => {
                    if is_without_width(character) {
                        without_width_since += usize::from(last_shown.is_ascii_alphabetic());
                        continue;
                    }
                    if character.is_alphanumeric() && hidden_since {
                        result.in_words += 1;
                    }
                    if character.is_ascii_alphabetic() && last_shown.is_ascii_alphabetic() {
                        result.without_width += without_width_since;
                    }
                    hidden_since = false;
                    without_width_since = 0;
                    if !character.is_whitespace() {
                        result.shown += 1;
                    }
                    last_shown = character;
                }
            }
        }
        at = to;
    }
    result
}

/// How many characters of a hidden text are letters without sense: words of 30 letters and
/// digits or more, which no language has.
fn filler(hidden: &str) -> usize {
    hidden
        .split(' ')
        .filter(|word| {
            word.len() >= LONG_WORD && word.bytes().all(|byte| byte.is_ascii_alphanumeric())
        })
        .map(str::len)
        .sum()
}

/// Notes what the HTML text of a message hides. `place` says which text it is.
pub fn checks(features: &mut DocumentFeatures, place: &str, html: &str) {
    let read = read(html);
    let hidden = read.hidden.trim();
    let way = read
        .by_way
        .iter()
        .max_by_key(|(_, count)| **count)
        .map_or("", |(way, _)| way.name());
    let start: String = hidden.chars().take(48).collect();
    let without_sense = filler(hidden);
    let characters = hidden.chars().filter(|character| *character != ' ').count();
    if without_sense >= LEAST_FILLER {
        features.found(
            "hidden_filler_text",
            "The text of a message holds letters and digits without sense that are not shown: they are there for the filters, so that every copy of the message is another one",
            5,
            &format!(
                "{place}: {without_sense} characters, hidden with {way}, and {} characters are shown; the hidden text starts: {start}",
                read.shown
            ),
        );
    } else if characters >= LEAST_TEXT {
        features.found(
            "hidden_text",
            "The text of a message holds much text that is not shown. A filter reads it and the reader does not; it can also be a part for another size of screen",
            2,
            &format!(
                "{place}: {characters} characters, hidden with {way}, and {} characters are shown; the hidden text starts: {start}",
                read.shown
            ),
        );
    }
    if read.in_words >= LEAST_IN_WORDS || read.without_width >= LEAST_WITHOUT_WIDTH {
        features.found(
            "hidden_text_in_words",
            "Words of a message are broken by text that is not shown or by characters without width, which keeps the words from being found",
            3,
            &format!(
                "{place}: hidden text inside {} words, and {} characters without width between letters",
                read.in_words, read.without_width
            ),
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn found(html: &str) -> Vec<(String, String)> {
        let mut features = DocumentFeatures::default();
        checks(&mut features, "the text of the message", html);
        features
            .indicators
            .iter()
            .map(|indicator| (indicator.id.clone(), indicator.evidence[0].clone()))
            .collect()
    }

    fn ids(html: &str) -> Vec<String> {
        found(html).into_iter().map(|(id, _)| id).collect()
    }

    /// Letters and digits without sense, in one piece.
    fn noise(length: usize) -> String {
        "fnNR319tF7iAt6TuKr9pZK8dCQKcLTkKgoBx1ssjBQ"
            .chars()
            .cycle()
            .take(length)
            .collect()
    }

    const LETTER: &str =
        "<p>Dear customer, your parcel could not be delivered. Please confirm your address.</p>";

    #[test]
    fn lengths_and_colours_are_read() {
        assert_eq!(length("0"), Some(0.0));
        assert_eq!(length("1px"), Some(1.0));
        assert_eq!(length("-9999px"), Some(-9999.0));
        assert_eq!(length("1.5pt"), Some(1.5 * 1.33));
        assert_eq!(length("inherit"), None);
        assert_eq!(colour("#FFF"), Some(Some([255, 255, 255])));
        assert_eq!(colour("#fafffb"), Some(Some([250, 255, 251])));
        assert_eq!(colour("rgb(255, 0, 16)"), Some(Some([255, 0, 16])));
        assert_eq!(colour("rgba(0,0,0,0)"), Some(None));
        assert_eq!(colour("transparent"), Some(None));
        assert_eq!(colour("url(a.png)"), None);
        assert!(alike([250, 255, 251], [255, 255, 255]) && !alike([0, 0, 0], [255, 255, 255]));
        assert_eq!(reference("&#8204;x"), Some(('\u{200c}', 7)));
        assert_eq!(reference("&#x200C;"), Some(('\u{200c}', 8)));
        assert_eq!(reference("&nbsp;"), Some(('\u{a0}', 6)));
        assert_eq!(reference("& more"), None);
    }

    #[test]
    fn letters_without_sense_that_are_not_shown_are_found() {
        let html = format!(
            "<html><body><div style=\"display:none\">{}</div>{LETTER}</body></html>",
            noise(3_000)
        );
        let found = found(&html);
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].0, "hidden_filler_text");
        assert_eq!(
            found[0].1,
            "the text of the message: 3000 characters, hidden with display:none, and 68 characters are shown; the hidden text starts: fnNR319tF7iAt6TuKr9pZK8dCQKcLTkKgoBx1ssjBQfnNR31"
        );
        // Every way of hiding
        for style in [
            "visibility:hidden",
            "opacity:0",
            "font-size:0",
            "FONT-SIZE: 1px",
            "max-height:0;overflow:hidden",
            "text-indent:-9999px",
            "position:absolute;left:-5000px",
            "color:#ffffff;background-color:#fff",
            "color:transparent",
        ] {
            let html = format!(
                "<div style=\"{style}\"><span>{}</span></div>{LETTER}",
                noise(600)
            );
            assert_eq!(ids(&html), ["hidden_filler_text"], "{style}");
        }
        let html = format!("<div hidden>{}</div>{LETTER}", noise(600));
        assert_eq!(ids(&html), ["hidden_filler_text"]);
        // A rule of a style sheet hides as a style does
        let html = format!(
            "<style>.x, td.y {{ display: none !important }}</style><table><tr><td class=\"a y\">{}</td></tr></table>{LETTER}",
            noise(600)
        );
        assert_eq!(ids(&html), ["hidden_filler_text"]);
        // The same text, shown, is nothing
        let html = format!("<div>{}</div>{LETTER}", noise(3_000));
        assert_eq!(ids(&html), Vec::<String>::new());
    }

    #[test]
    fn what_an_ordinary_message_hides_is_not_reported() {
        // The line that is shown next to the subject, with what pads it
        let line = format!(
            "<div style=\"display:none;max-height:0;overflow:hidden;font-size:1px;color:#ffffff\">Your order has shipped and is on its way to you.{}</div>{LETTER}",
            "&zwnj;&nbsp;&#847;&#8199;".repeat(150)
        );
        assert_eq!(ids(&line), Vec::<String>::new());
        // A font of no size around parts that set their own size
        let layout = format!(
            "<table><tr><td style=\"font-size:0\"><div style=\"font-size:14px\">{}</div></td></tr></table>",
            "This part of the letter is shown as every other part. ".repeat(40)
        );
        assert_eq!(ids(&layout), Vec::<String>::new());
        // A part that is hidden, with a part in it that is shown all the same
        let shown_again = format!(
            "<div style=\"visibility:hidden\"><div style=\"visibility:visible\">{}</div></div>",
            "This part of the letter is shown as every other part. ".repeat(40)
        );
        assert_eq!(ids(&shown_again), Vec::<String>::new());
        // A part that is hidden on some screens only
        let screens = format!(
            "<style>@media only screen and (max-width: 600px) {{ .wide {{ display: none }} }} .wide {{ color: #333 }}</style><div class=\"wide\">{}</div>",
            "Shown on a wide screen and hidden on a small one. ".repeat(40)
        );
        assert_eq!(ids(&screens), Vec::<String>::new());
        // White text on a button, whose colour is given
        let button = format!(
            "<a style=\"background-color:#0055aa;color:#ffffff\">{}</a>",
            "Confirm your address now ".repeat(60)
        );
        assert_eq!(ids(&button), Vec::<String>::new());
        // White text where nothing says what is behind it
        let unknown = format!(
            "<td class=\"dark\"><span style=\"color:#fff\">{}</span></td>",
            noise(900)
        );
        assert_eq!(ids(&unknown), Vec::<String>::new());
        // Scripts, styles and comments are not text
        let other = format!(
            "<style>{0}</style><script>{0}</script><!-- {0} --><title>{0}</title>{LETTER}",
            noise(900)
        );
        assert_eq!(ids(&other), Vec::<String>::new());
        // Hidden addresses are long and are not letters without sense
        let addresses = format!(
            "<div style=\"display:none\">{}</div>{LETTER}",
            "https://www.example.test/legal/privacy/and/terms/of/use/2026 ".repeat(12)
        );
        assert_eq!(ids(&addresses), Vec::<String>::new());
    }

    #[test]
    fn much_hidden_text_of_words_is_reported_with_a_low_weight() {
        let html = format!(
            "<div style=\"display:none\">{}</div>{LETTER}",
            "The country has a system of schools that differs from state to state. ".repeat(20)
        );
        let mut features = DocumentFeatures::default();
        checks(&mut features, "the text of the message", &html);
        assert_eq!(features.indicators.len(), 1);
        assert_eq!(features.indicators[0].id, "hidden_text");
        assert_eq!(features.indicators[0].weight, 2);
        let evidence = &features.indicators[0].evidence[0];
        assert!(evidence.contains("characters, hidden with display:none, and "));
        assert!(evidence
            .ends_with("the hidden text starts: The country has a system of schools that differs"));
    }

    #[test]
    fn words_that_are_broken_by_hidden_text_are_found() {
        let html = "<p>Your pass<span style=\"font-size:0\">q7</span>word for Pay<span style=\"display:none\">x</span>Pal has ex<font style=\"font-size:1px\">zz</font>pired.</p>";
        let found = found(html);
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].0, "hidden_text_in_words");
        assert_eq!(
            found[0].1,
            "the text of the message: hidden text inside 3 words, and 0 characters without width between letters"
        );
        let html = format!(
            "<p>{}</p>",
            "v&#8203;e&#8204;r&zwnj;i\u{200b}f\u{2060}y y\u{feff}o\u{200d}ur ac&#x200B;co\u{200b}unt ".repeat(2)
        );
        assert_eq!(ids(&html), ["hidden_text_in_words"]);
        // Hidden text between words, and a few such characters, are ordinary
        let plain = "<p>Hello <span style=\"display:none\">there</span> friend. <span style=\"display:none\">a</span> Read on.</p><p>co\u{200b}operate re\u{200c}enter</p><p>One</p><span style=\"display:none\">x</span><p>Two</p>";
        assert_eq!(ids(plain), Vec::<String>::new());
    }

    #[test]
    fn broken_and_large_html_does_no_harm() {
        for html in [
            "",
            "<",
            "<div style=",
            "<div style=\"display:none",
            "</p></p></div>",
            "<p>&#99999999999; &#xZZ; &; &amp",
            "<style>.a{",
            "<style>}}}{{{</style>",
            "<a b=c d='e' f=\"g\" h>\u{e9}\u{e9}</a>",
        ] {
            assert_eq!(ids(html), Vec::<String>::new(), "{html}");
        }
        let deep = "<div>".repeat(50_000) + &noise(900);
        assert_eq!(ids(&deep), Vec::<String>::new());
        let deep_hidden =
            "<div style=\"display:none\">".to_string() + &"<b>".repeat(50_000) + &noise(900);
        assert_eq!(ids(&deep_hidden), ["hidden_filler_text"]);
    }
}
