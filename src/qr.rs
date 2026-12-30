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
