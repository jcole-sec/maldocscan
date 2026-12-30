//! Reads the QR codes in pictures.
//!
//! A QR code in a message or a document leads the reader to an address that is nowhere in
//! the file as text: it is in the picture, and the reader opens it with a phone, which the
//! protection of the computer does not see. Here the pictures of a file are decoded, the QR
//! codes in them are read, and what they say is reported and searched like any other text.
//!
//! The pictures are decoded with the `image` crate and the codes are read with the `rqrr`
//! crate. A picture that is very large is not read.

use crate::document::DocumentFeatures;

/// The longest side of a picture that is read.
const LONGEST_SIDE: u32 = 6_000;
/// The most points of a picture that is read.
const MOST_POINTS: u64 = 24_000_000;
/// The most memory that decoding one picture may take.
const MOST_MEMORY: u64 = 256 << 20;
/// The most codes that are read from one picture.
const MOST_CODES: usize = 8;
/// The most of what a code says that is kept.
const LONGEST_CONTENT: usize = 2_000;

/// What the QR codes in a picture of grey points say. `grey` has one byte for each point,
/// row after row, 0 for black.
pub fn in_points(width: u32, height: u32, grey: &[u8]) -> Vec<String> {
    let points = width as u64 * height as u64;
    if width < 21
        || height < 21
        || width > LONGEST_SIDE
        || height > LONGEST_SIDE
        || points > MOST_POINTS
        || (grey.len() as u64) < points
    {
        return Vec::new();
    }
    // The reader is the work of others: if it gives up on a picture, the picture has no code
    let read = |inverted: bool| -> Vec<String> {
        std::panic::catch_unwind(|| {
            let mut prepared = rqrr::PreparedImage::prepare_from_greyscale(
                width as usize,
                height as usize,
                |x, y| {
                    let point = grey[y * width as usize + x];
                    match inverted {
                        true => 255 - point,
                        false => point,
                    }
                },
            );
            prepared
                .detect_grids()
                .iter()
                .take(MOST_CODES)
                .filter_map(|grid| grid.decode().ok())
                .map(|(_, content)| content.chars().take(LONGEST_CONTENT).collect())
                .collect()
        })
        .unwrap_or_default()
    };
    let mut found = read(false);
    // A code of light points on a dark ground
    if found.is_empty() {
        found = read(true);
    }
    found.retain(|content: &String| !content.trim().is_empty());
    found.dedup();
    found
}

/// What the QR codes in a picture file say: PNG, JPEG, GIF or BMP.
pub fn in_picture(bytes: &[u8]) -> Vec<String> {
    let decoded = std::panic::catch_unwind(|| {
        let mut reader = image::ImageReader::new(std::io::Cursor::new(bytes))
            .with_guessed_format()
            .ok()?;
        let mut limits = image::Limits::default();
        limits.max_image_width = Some(LONGEST_SIDE);
        limits.max_image_height = Some(LONGEST_SIDE);
        limits.max_alloc = Some(MOST_MEMORY);
        reader.limits(limits);
        let (width, height) = reader.into_dimensions().ok()?;
        if width as u64 * height as u64 > MOST_POINTS {
            return None;
        }
        let mut reader = image::ImageReader::new(std::io::Cursor::new(bytes))
            .with_guessed_format()
            .ok()?;
        let mut limits = image::Limits::default();
        limits.max_image_width = Some(LONGEST_SIDE);
        limits.max_image_height = Some(LONGEST_SIDE);
        limits.max_alloc = Some(MOST_MEMORY);
        reader.limits(limits);
        Some(reader.decode().ok()?.into_luma8())
    })
    .ok()
    .flatten();
    match decoded {
        Some(grey) => in_points(grey.width(), grey.height(), grey.as_raw()),
        None => Vec::new(),
    }
}

/// Whether what a code says is an address that a reader is led to.
fn is_address(content: &str) -> bool {
    let lower = content.trim().to_ascii_lowercase();
    lower.starts_with("http://") || lower.starts_with("https://") || lower.starts_with("www.")
}

/// Notes what the QR codes of a picture say. `place` says where the picture is.
pub fn note(features: &mut DocumentFeatures, place: &str, contents: &[String]) {
    for content in contents {
        let shown: String = content.chars().take(160).collect();
        match is_address(content) {
            true => features.found(
                "qr_code_url",
                "A QR code in a picture leads to an address that is not in the file as text: the reader is to open it with a phone, past the protection of the computer",
                2,
                &format!("{place}: {shown}"),
            ),
            false => features.found(
                "qr_code",
                "A QR code in a picture was read",
                0,
                &format!("{place}: {shown}"),
            ),
        }
        // What the code says is searched like the text of the file
        let address = content.trim();
        match address.to_ascii_lowercase().starts_with("www.") {
            true => features.text.push_str(&format!("http://{address}")),
            false => features.text.push_str(address),
        }
        features.text.push('\n');
    }
}

/// The most rows and columns of a code that is put together from cells.
const MOST_CELLS: usize = 400;
/// The points that one cell is drawn with.
const POINTS_A_CELL: usize = 5;

/// What the QR codes say that are given as cells, `true` for a dark cell: the cells are
/// drawn as a picture with a light edge, and the picture is read.
pub fn in_cells(rows: &[Vec<bool>]) -> Vec<String> {
    let width = rows.iter().map(Vec::len).max().unwrap_or(0);
    if rows.len() < 21 || width < 21 || rows.len() > MOST_CELLS || width > MOST_CELLS {
        return Vec::new();
    }
    let edge = 4;
    let (wide, high) = (
        (width + 2 * edge) * POINTS_A_CELL,
        (rows.len() + 2 * edge) * POINTS_A_CELL,
    );
    let mut grey = vec![255u8; wide * high];
    for (y, row) in rows.iter().enumerate() {
        for (x, _) in row.iter().enumerate().filter(|(_, dark)| **dark) {
            for dy in 0..POINTS_A_CELL {
                let start = ((y + edge) * POINTS_A_CELL + dy) * wide + (x + edge) * POINTS_A_CELL;
                grey[start..start + POINTS_A_CELL].fill(0);
            }
        }
    }
    in_points(wide as u32, high as u32, &grey)
}

/// The codes that are drawn in a text with block characters, as cells. Each character is
/// one cell wide and two cells high: `\u{2588}` is dark, `\u{2580}` dark above, `\u{2584}`
/// dark below. Given are the cells of each run of ten lines or more, and for a run without
/// half blocks also the cells with one cell a character.
fn block_cells(text: &str) -> Vec<Vec<Vec<bool>>> {
    let halves = |c: char| match c {
        '\u{2588}' | '\u{2593}' => Some((true, true)),
        '\u{2580}' => Some((true, false)),
        '\u{2584}' => Some((false, true)),
        ' ' | '\u{a0}' | '\u{2591}' | '\u{3000}' => Some((false, false)),
        _ => None,
    };
    let mut found = Vec::new();
    let mut run: Vec<Vec<(bool, bool)>> = Vec::new();
    let mut close = |run: &mut Vec<Vec<(bool, bool)>>| {
        if run.len() >= 10 && found.len() < 4 {
            let whole = run.iter().flatten().all(|(top, bottom)| top == bottom);
            let mut tall = Vec::new();
            for line in run.iter() {
                tall.push(line.iter().map(|half| half.0).collect());
                tall.push(line.iter().map(|half| half.1).collect());
            }
            found.push(tall);
            if whole {
                found.push(
                    run.iter()
                        .map(|line| line.iter().map(|half| half.0).collect())
                        .collect(),
                );
            }
        }
        run.clear();
    };
    for line in text.lines().take(100_000) {
        let line = line.trim_end_matches(['\r', ' ', '\u{a0}']);
        let cells: Vec<Option<(bool, bool)>> =
            line.chars().take(MOST_CELLS + 1).map(halves).collect();
        let blocks = cells
            .iter()
            .flatten()
            .filter(|half| half.0 || half.1)
            .count();
        let known = cells.iter().flatten().count();
        // A line of a code is made of these characters, but for a mark or two at its sides
        let fits = cells.len() >= 11
            && cells.len() <= MOST_CELLS
            && blocks >= 3
            && known + 2 >= cells.len();
        match fits {
            true => run.push(
                cells
                    .into_iter()
                    .map(|half| half.unwrap_or((false, false)))
                    .collect(),
            ),
            false => close(&mut run),
        }
    }
    close(&mut run);
    found
}

/// How dark a colour is that a page names: `#000`, `#1a1a1a`, `black`, `rgb(0,0,0)`.
fn is_dark(colour: &str) -> Option<bool> {
    let colour = colour.trim();
    let parts: Vec<u32> = if let Some(digits) = colour.strip_prefix('#') {
        let value = |text: &str| u32::from_str_radix(text, 16).ok();
        match digits.len() {
            3 => digits
                .chars()
                .map(|digit| value(&digit.to_string()).map(|number| number * 17))
                .collect::<Option<Vec<_>>>()?,
            6 | 8 if digits.is_ascii() => (0..3)
                .map(|at| value(&digits[at * 2..at * 2 + 2]))
                .collect::<Option<Vec<_>>>()?,
            _ => return None,
        }
    } else if let Some(inner) = colour.strip_prefix("rgb") {
        inner
            .trim_start_matches('a')
            .trim_matches(['(', ')', ' '])
            .split([',', ' ', '/'])
            .filter(|part| !part.is_empty())
            .take(3)
            .map(|part| part.trim().parse::<f64>().ok().map(|number| number as u32))
            .collect::<Option<Vec<_>>>()?
    } else {
        return match colour {
            "black" | "navy" | "darkblue" | "midnightblue" | "maroon" | "darkred" | "darkgreen"
            | "indigo" | "dimgray" | "dimgrey" | "darkslategray" => Some(true),
            "white" | "transparent" | "snow" | "ivory" | "whitesmoke" | "ghostwhite" | "none" => {
                Some(false)
            }
            _ => None,
        };
    };
    match parts[..] {
        [red, green, blue] => Some(red * 299 + green * 587 + blue * 114 < 128_000),
        _ => None,
    }
}

/// The codes that a page draws with the cells of a table, each cell with a dark or a light
/// ground. `page` is the page in small letters.
fn table_cells(page: &str) -> Vec<Vec<Vec<bool>>> {
    let colour_of = |cell: &str| -> Option<bool> {
        for mark in ["bgcolor", "background-color", "background"] {
            let mut from = 0;
            while let Some(at) = cell[from..].find(mark) {
                let rest = cell[from + at + mark.len()..].trim_start();
                from += at + mark.len();
                let Some(rest) = rest.strip_prefix(['=', ':']) else {
                    continue;
                };
                let rest = rest.trim_start().trim_start_matches(['"', '\'']);
                let end = match rest.starts_with("rgb") {
                    true => rest.find(')').map_or(rest.len(), |end| end + 1),
                    false => rest
                        .find(|c: char| !(c.is_ascii_alphanumeric() || c == '#'))
                        .unwrap_or(rest.len()),
                };
                if let Some(dark) = is_dark(&rest[..end]) {
                    return Some(dark);
                }
            }
        }
        None
    };
    let mut found = Vec::new();
    for table in page.split("<table").skip(1).take(50) {
        let mut rows: Vec<Vec<bool>> = Vec::new();
        let mut coloured = 0;
        for row in table.split("<tr").skip(1).take(MOST_CELLS + 1) {
            let mut cells = Vec::new();
            for cell in row.split("<td").skip(1).take(MOST_CELLS + 1) {
                // The colour of the cell, or of what is the first thing in it
                let end = cell.find("</td").unwrap_or(cell.len()).min(400);
                let mut end = end;
                while !cell.is_char_boundary(end) {
                    end -= 1;
                }
                let dark = colour_of(&cell[..end]);
                coloured += dark.is_some() as usize;
                cells.push(dark.unwrap_or(false));
            }
            if !cells.is_empty() {
                rows.push(cells);
            }
        }
        let width = rows.iter().map(Vec::len).max().unwrap_or(0);
        if rows.len() >= 21 && width >= 21 && coloured * 4 >= rows.len() * width && found.len() < 4
        {
            found.push(rows);
        }
    }
    found
}

/// The text of a page as its reader sees the lines: without tags, a new line where the
/// page starts one, and the block characters that are written as numbers as themselves.
fn lines_of(page: &str) -> String {
    let mut text = String::with_capacity(page.len());
    let mut rest = page;
    while let Some(at) = rest.find('<') {
        text.push_str(&rest[..at]);
        let tag = &rest[at..];
        let end = tag.find('>').map_or(tag.len(), |end| end + 1);
        let name = tag[1..end].trim_start_matches('/').to_ascii_lowercase();
        if ["br", "div", "p", "tr", "pre", "li"]
            .iter()
            .any(|line| name.starts_with(line))
        {
            text.push('\n');
        }
        rest = &tag[end..];
    }
    text.push_str(rest);
    for (written, character) in [
        ("&#9608;", "\u{2588}"),
        ("&#x2588;", "\u{2588}"),
        ("&block;", "\u{2588}"),
        ("&#9600;", "\u{2580}"),
        ("&#x2580;", "\u{2580}"),
        ("&uhblk;", "\u{2580}"),
        ("&#9604;", "\u{2584}"),
        ("&#x2584;", "\u{2584}"),
        ("&lhblk;", "\u{2584}"),
        ("&nbsp;", " "),
        ("&#160;", " "),
    ] {
        if text.contains(written) {
            text = text.replace(written, character);
        }
    }
    text
}

/// Reads the QR codes that a text draws with block characters, and that a page draws with
/// the cells of a table, and notes what they say. Such a code is no picture, so that a
/// search for codes in pictures does not find it.
pub fn note_text(features: &mut DocumentFeatures, place: &str, text: &str, is_page: bool) {
    if text.len() > 8 << 20 {
        return;
    }
    let mut drawn: Vec<(&str, Vec<String>)> = Vec::new();
    let has_blocks = |text: &str| text.contains(['\u{2588}', '\u{2580}', '\u{2584}']);
    let lines = match is_page {
        true if has_blocks(text)
            || text.contains("&#")
            || text.contains("blk;")
            || text.contains("&block;") =>
        {
            Some(lines_of(text))
        }
        true => None,
        false => Some(text.to_string()),
    };
    if let Some(lines) = lines.filter(|lines| has_blocks(lines)) {
        for cells in block_cells(&lines) {
            drawn.push(("block characters", in_cells(&cells)));
        }
    }
    if is_page && text.len() <= 4 << 20 {
        let lower = text.to_ascii_lowercase();
        if lower.contains("<table") {
            for cells in table_cells(&lower) {
                drawn.push(("the cells of a table", in_cells(&cells)));
            }
        }
    }
    let mut seen: Vec<String> = Vec::new();
    for (how, contents) in drawn {
        for content in contents {
            if seen.contains(&content) {
                continue;
            }
            features.found(
                "qr_code_drawn",
                "A QR code is not a picture but is drawn with characters, with the cells of a table or with boxes, which keeps it from a search for codes in pictures",
                3,
                &format!("{place}: drawn with {how}"),
            );
            note(features, place, std::slice::from_ref(&content));
            seen.push(content);
        }
    }
}

/// Reads the QR codes of a picture file and notes what they say.
pub fn note_picture(features: &mut DocumentFeatures, place: &str, bytes: &[u8]) {
    let contents = in_picture(bytes);
    note(features, place, &contents);
}

#[cfg(test)]
pub mod samples {
    //! Pictures with QR codes for tests.

    /// A QR code that says `https://login.example.test/verify?id=7391`, as a PNG file and
    /// as a JPEG file, and one that says how to join a network, as a GIF file.
    pub const PNG: &[u8] = include_bytes!("../tests/data/qr_code.png");
    pub const JPEG: &[u8] = include_bytes!("../tests/data/qr_code.jpg");
    pub const GIF: &[u8] = include_bytes!("../tests/data/qr_text.gif");
    pub const ADDRESS: &str = "https://login.example.test/verify?id=7391";

    /// The points of the PNG picture: width, height and one byte of grey for each.
    pub fn points() -> (u32, u32, Vec<u8>) {
        let grey = image::load_from_memory(PNG).unwrap().into_luma8();
        (grey.width(), grey.height(), grey.into_raw())
    }

    /// The cells of that code, `true` for a dark one, without the light edge.
    pub fn cells() -> Vec<Vec<bool>> {
        let (width, height, grey) = points();
        // One cell is four points wide, and the edge is four cells
        let side = |points: u32| (points / 4 - 8) as usize;
        (0..side(height))
            .map(|row| {
                (0..side(width))
                    .map(|column| {
                        grey[((row + 4) * 4 + 2) * width as usize + (column + 4) * 4 + 2] < 128
                    })
                    .collect()
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::samples::*;
    use super::*;

    #[test]
    fn codes_are_read_from_pictures_of_every_kind() {
        assert_eq!(in_picture(PNG), [ADDRESS]);
        assert_eq!(in_picture(JPEG), [ADDRESS]);
        assert_eq!(in_picture(GIF), ["WIFI:S:guests;T:WPA;P:example;;"]);
        // Light on dark, and inside a larger picture
        let (width, height, grey) = points();
        let turned: Vec<u8> = grey.iter().map(|point| 255 - point).collect();
        assert_eq!(in_points(width, height, &turned), [ADDRESS]);
        let (wide, high) = (width * 3, height * 2);
        let mut page = vec![255u8; (wide * high) as usize];
        for y in 0..height {
            for x in 0..width {
                page[((y + height / 2) * wide + x + width) as usize] =
                    grey[(y * width + x) as usize];
            }
        }
        assert_eq!(in_points(wide, high, &page), [ADDRESS]);
    }

    #[test]
    fn pictures_without_a_code_and_broken_pictures_give_nothing() {
        assert!(in_points(300, 300, &[200; 90_000]).is_empty());
        assert!(in_points(10, 10, &[0; 100]).is_empty());
        // Fewer points than the size says, and sizes that are too large
        assert!(in_points(300, 300, &[0; 100]).is_empty());
        assert!(in_points(100_000, 100_000, &[0; 100]).is_empty());
        assert!(in_points(u32::MAX, u32::MAX, &[]).is_empty());
        assert!(in_picture(b"").is_empty());
        assert!(in_picture(b"\x89PNG\r\n\x1a\nnot a picture").is_empty());
        // Every start of a picture, and pictures with changed bytes
        let started = std::time::Instant::now();
        for picture in [PNG, JPEG, GIF] {
            for length in (0..picture.len()).step_by(picture.len() / 60 + 1) {
                in_picture(&picture[..length]);
            }
            let mut changed = picture.to_vec();
            for at in (0..changed.len()).step_by(changed.len() / 150 + 1) {
                changed[at] = changed[at].wrapping_mul(31).wrapping_add(at as u8);
                in_picture(&changed);
            }
        }
        // A header that states a picture of 60,000 by 60,000 points
        let mut large = PNG.to_vec();
        large[16..24].copy_from_slice(&[0, 0, 0xea, 0x60, 0, 0, 0xea, 0x60]);
        assert!(in_picture(&large).is_empty());
        assert!(started.elapsed().as_secs() < 60, "{:?}", started.elapsed());
    }

    #[test]
    fn codes_that_are_drawn_with_characters_or_table_cells_are_read() {
        let cells = cells();
        assert_eq!(in_cells(&cells), [ADDRESS]);
        assert!(in_cells(&cells[..10]).is_empty());
        assert!(in_cells(&vec![vec![true; 500]; 500]).is_empty());

        let found = |text: &str, is_page: bool| {
            let mut features = DocumentFeatures::default();
            note_text(&mut features, "the text", text, is_page);
            let ids: Vec<String> = features
                .indicators
                .iter()
                .flat_map(|indicator| indicator.evidence.clone())
                .collect();
            (ids, features.text.contains(ADDRESS))
        };
        // Two characters a cell, one a cell, and half blocks with two rows a line
        let doubled: String = cells
            .iter()
            .map(|row| {
                row.iter()
                    .map(|dark| if *dark { "\u{2588}\u{2588}" } else { "  " })
                    .collect::<String>()
                    + "\n"
            })
            .collect();
        let single: String = cells
            .iter()
            .map(|row| {
                row.iter()
                    .map(|dark| if *dark { '\u{2588}' } else { ' ' })
                    .collect::<String>()
                    + "\r\n"
            })
            .collect();
        let halves: String = cells
            .chunks(2)
            .map(|pair| {
                (0..pair[0].len())
                    .map(
                        |at| match (pair[0][at], pair.get(1).is_some_and(|below| below[at])) {
                            (true, true) => '\u{2588}',
                            (true, false) => '\u{2580}',
                            (false, true) => '\u{2584}',
                            (false, false) => '\u{a0}',
                        },
                    )
                    .collect::<String>()
                    + "\n"
            })
            .collect();
        for drawn in [&doubled, &single, &halves] {
            let (evidence, searched) = found(&format!("Scan this:\n\n{drawn}\nThank you"), false);
            assert_eq!(
                evidence,
                [
                    "the text: drawn with block characters".to_string(),
                    format!("the text: {ADDRESS}")
                ]
            );
            assert!(searched);
        }
        // In a page, with the characters written as numbers and the lines as tags
        let page = format!(
            "<html><body><pre>{}</pre></body></html>",
            halves
                .replace('\u{2588}', "&#9608;")
                .replace('\u{2580}', "&#x2580;")
                .replace('\n', "<br>")
        );
        assert_eq!(found(&page, true).0.len(), 2);

        // The cells of a table, with the colour written in three ways
        let table = |dark: &str, light: &str| {
            let rows: String = cells
                .iter()
                .map(|row| {
                    let cells: String = row
                        .iter()
                        .map(|is_dark| if *is_dark { dark } else { light })
                        .collect();
                    format!("<TR>{cells}</TR>")
                })
                .collect();
            format!("<html><body><p>Scan</p><TABLE cellspacing=0>{rows}</TABLE></body></html>")
        };
        for (dark, light) in [
            (
                "<TD BGCOLOR=\"#000000\"></TD>",
                "<TD BGCOLOR=\"#FFFFFF\"></TD>",
            ),
            (
                "<td style=\"width:4px;background-color: rgb(10, 10, 30)\"></td>",
                "<td style=\"width:4px;background-color:white\"></td>",
            ),
            ("<td style='background:#123'></td>", "<td></td>"),
        ] {
            let (evidence, searched) = found(&table(dark, light), true);
            assert_eq!(evidence[0], "the text: drawn with the cells of a table");
            assert!(searched);
        }
        // A table and a text that are no code
        let board = table("<td bgcolor=#333>x</td>", "<td bgcolor=#333>x</td>");
        assert!(found(&board, true).0.is_empty());
        assert!(found(&"\u{2588}\u{2588}\u{2588}\u{2588}\u{2588}\u{2588}\u{2588}\u{2588}\u{2588}\u{2588}\u{2588}\u{2588}\n".repeat(40), false).0.is_empty());
        assert!(found("plain text\nwith lines\n", false).0.is_empty());
        // Colours
        assert_eq!(is_dark("#000"), Some(true));
        assert_eq!(is_dark("#fefefe"), Some(false));
        assert_eq!(is_dark("rgba(0, 0, 0, 0.9)"), Some(true));
        assert_eq!(is_dark("rgb(255 255 255)"), Some(false));
        assert_eq!(is_dark("black"), Some(true));
        assert_eq!(is_dark("#zz"), None);
        assert_eq!(is_dark("#\u{e9}\u{e9}\u{e9}"), None);
        assert_eq!(is_dark("url"), None);
        // Text and pages that are broken or very long
        let started = std::time::Instant::now();
        found(&"<table><tr><td bgcolor=".repeat(200_000), true);
        found(&"<td style='background:rgb(".repeat(200_000), true);
        found(&"\u{2588}".repeat(2_000_000), false);
        found(&"\u{2588}\u{2580} \n".repeat(300_000), false);
        found(&"&#9608;<br>".repeat(300_000), true);
        assert!(started.elapsed().as_secs() < 60, "{:?}", started.elapsed());
    }

    #[test]
    fn what_a_code_says_is_noted_and_searched() {
        let mut features = DocumentFeatures::default();
        note_picture(&mut features, "image1.png", PNG);
        note_picture(&mut features, "image2.gif", GIF);
        note(
            &mut features,
            "image3.png",
            &["www.example.test/a".to_string()],
        );
        let ids: Vec<(&str, i64)> = features
            .indicators
            .iter()
            .map(|indicator| (indicator.id.as_str(), indicator.weight))
            .collect();
        assert_eq!(ids, [("qr_code_url", 2), ("qr_code", 0)]);
        assert_eq!(
            features.indicators[0].evidence,
            [
                format!("image1.png: {ADDRESS}"),
                "image3.png: www.example.test/a".to_string()
            ]
        );
        assert_eq!(
            features.indicators[1].evidence,
            ["image2.gif: WIFI:S:guests;T:WPA;P:example;;"]
        );
        assert!(features.text.contains(ADDRESS));
        assert!(features.text.contains("http://www.example.test/a"));
    }
}
