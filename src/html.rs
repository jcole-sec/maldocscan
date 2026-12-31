//! Looks at HTML pages, HTML applications and SVG pictures.
//!
//! Such a file is sent as an attachment to carry a file past scanners (the page puts it
//! together in the browser), to ask for a password, or to run script. What such pages do is
//! searched in their text, and data that is packed into the page is unpacked and examined.

use crate::document::{kind_of, DocumentFeatures};
use crate::{mime, ole};
use regex::Regex;

/// The most packed pieces of one page that are unpacked.
const MOST_PACKED: usize = 5;

/// Notes what a page does that harmful pages do. `name` says which page it is.
pub fn checks(features: &mut DocumentFeatures, name: &str, bytes: &[u8], depth: usize) {
    crate::qr::note_text(features, name, &String::from_utf8_lossy(bytes), true);
    let text = String::from_utf8_lossy(bytes).to_ascii_lowercase();
    crate::obfuscation::page_checks(
        features,
        name,
        &String::from_utf8_lossy(bytes),
        text.contains("<hta:application"),
    );
    let has = |words: &[&str]| words.iter().any(|word| text.contains(word));

    // Names that the page puts together from pieces, as in window["at" + "ob"]: a page has
    // no other reason to do so than to keep them from being found
    let built: Vec<String> = match text.contains("<script") || !text.contains('<') {
        true => crate::fold::constants(&String::from_utf8_lossy(bytes))
            .into_iter()
            .map(|name| name.trim().to_ascii_lowercase())
            .collect(),
        false => Vec::new(),
    };
    let builds = |names: &[&'static str]| -> Option<&'static str> {
        names
            .iter()
            .find(|name| built.iter().any(|built| built == *name))
            .copied()
    };
    let hidden_file = builds(&["createobjecturl", "mssaveoropenblob", "blob", "download"]);
    let hidden_unpack = builds(&["atob", "fromcharcode", "unescape", "decodeuricomponent"]);
    // A page that carries a file makes it from data (`new Blob`) and hands it to the browser
    // as an address or a download. A page that only has a download link is an ordinary page
    let builds_file = hidden_file.is_some()
        || (text.contains("new blob(")
            && has(&["mssaveoropenblob", "mssaveblob", "createobjecturl"]));
    let unpacks = hidden_unpack.is_some()
        || has(&["atob(", "fromcharcode", "unescape(", "decodeuricomponent("]);
    if builds_file && unpacks {
        let hidden: Vec<&str> = hidden_file.into_iter().chain(hidden_unpack).collect();
        features.found(
            "html_smuggling",
            "A page puts a file together in the browser and offers it for download, which carries the file past scanners",
            6,
            &match hidden.is_empty() {
                true => name.to_string(),
                false => format!(
                    "{name}: the page puts the names {} together from pieces",
                    hidden.join(" and ")
                ),
            },
        );
    }
    if has(&["type=\"password\"", "type='password'", "type=password"]) {
        features.found("credential_form", "A page asks for a password", 5, name);
        // What tells a copy of a login page that was made to take passwords from the login
        // page of a site: it is little more than the form, it sends what is typed to a PHP
        // script, and it has the name of a well-known service in its title
        let links = text.matches("href=").count();
        if links < MOST_LINKS_OF_A_BARE_PAGE {
            features.found(
                "login_page_alone",
                "A page that asks for a password has almost nothing else on it",
                3,
                &format!("{name}: {links} link(s)"),
            );
        }
        if let Some(script) = patterns().sent_to.captures(&text) {
            features.found(
                "login_sent_to_script",
                "What is typed into a page that asks for a password is sent to a PHP script",
                2,
                &format!("{name}: {}", &script[1]),
            );
        }
        if let Some(service) = patterns().service.captures(&text) {
            features.found(
                "login_names_service",
                "A page that asks for a password has the name of a well-known service in its title",
                3,
                &format!("{name}: {}", &service[1]),
            );
        }
    } else if unpacks && text.contains("<script") && text.contains("document.write") {
        features.found(
            "html_obfuscation",
            "A page writes itself from packed text when it is opened",
            3,
            name,
        );
    }
    if text.contains("<hta:application") {
        features.found(
            "html_application",
            "An HTML application, which runs with the rights of a program when it is opened",
            6,
            name,
        );
    }
    // The objects that start programs or write files. `ActiveXObject` alone says nothing:
    // old pages make their requests to the server with it
    if has(&[
        "wscript.shell",
        "shell.application",
        "scripting.filesystemobject",
        "adodb.stream",
        "winmgmts",
        "wscript.network",
        "schedule.service",
        "mmc20.application",
    ]) || (text.contains("<hta:application") && has(&["activexobject", "getobject("]))
    {
        features.found(
            "html_runs_program",
            "A page reaches for the scripting objects that start programs",
            6,
            name,
        );
    }
    if svg_has_script(&text) {
        features.found(
            "svg_script",
            "An SVG picture has script in it, which runs when the picture is opened in a browser",
            4,
            name,
        );
    }
    // A page that only reads where it is does not send the browser on
    if patterns().sends_on.is_match(&text) {
        features.found(
            "html_redirect",
            "A page sends the browser on to another address",
            2,
            name,
        );
    }

    // A page that puts a command on the clipboard and tells the reader to paste it into the
    // Run window of Windows: the reader then starts the command himself
    let writes_clipboard = has(&[
        "clipboard.writetext",
        "clipboard.write(",
        "execcommand('copy')",
        "execcommand(\"copy\")",
        "clipboarddata.setdata",
    ]);
    // The words of the page without its tags and blanks, so that "Windows + R" is found
    // however it is laid out
    let mut words = String::with_capacity(text.len());
    let mut in_tag = false;
    for character in text.chars() {
        match character {
            '<' => in_tag = true,
            '>' => in_tag = false,
            _ if in_tag || character.is_whitespace() => {}
            _ => words.push(character),
        }
    }
    let said = |told: &[&str]| told.iter().any(|word| words.contains(word));
    let tells_to_run = said(&[
        "windows+r",
        "win+r",
        "windowskey+r",
        "\u{229e}+r",
        "win&#43;r",
    ]) && said(&["ctrl+v", "control+v", "ctrl&#43;v", "paste"]);
    let command = Regex::new(
        r"(?i)\b(powershell(?:\.exe)?|pwsh|mshta(?:\.exe)?|cmd(?:\.exe)?\s+/c|rundll32|regsvr32|msiexec|certutil|bitsadmin|curl(?:\.exe)?\s+-|wscript|cscript|conhost(?:\.exe)?\s+--headless)",
    )
    .expect("a fixed pattern");
    let named = command.find(&text).map(|found| found.as_str().to_string());
    if writes_clipboard && (tells_to_run || named.is_some()) {
        let mut why = Vec::new();
        if tells_to_run {
            why.push("tells the reader to press Windows+R and paste".to_string());
        }
        if let Some(named) = &named {
            why.push(format!("names {named}"));
        }
        features.found(
            "clipboard_lure",
            "A page puts a command on the clipboard for the reader to paste and run (the trick known as ClickFix)",
            7,
            &format!("{name}: {}", why.join(", ")),
        );
    } else if tells_to_run {
        features.found(
            "paste_and_run_lure",
            "A page tells the reader to open the Run window of Windows and paste into it",
            4,
            name,
        );
    } else if writes_clipboard {
        features.found("clipboard_write", "A page writes to the clipboard", 1, name);
    }

    // Data that is packed into the page: what it is shows when it is unpacked
    let packed = Regex::new(r"[A-Za-z0-9+/]{2000,}={0,2}").expect("a fixed pattern");
    let source = String::from_utf8_lossy(bytes);
    for (number, found) in packed.find_iter(&source).take(MOST_PACKED).enumerate() {
        let unpacked = mime::base64(found.as_str().as_bytes());
        let kind = kind_of(&unpacked);
        if matches!(kind, "unknown" | "picture" | "markup text") {
            continue;
        }
        let place = format!("{name}: packed data {}", number + 1);
        features.found(
            "html_packed_file",
            "A file is packed into the text of a page",
            3,
            &format!("{place} ({kind}, {} bytes)", unpacked.len()),
        );
        features.embed(&place, &unpacked);
        features.search(&unpacked);
        if let Some(inner) = ole::inside(&unpacked, depth) {
            features.absorb(inner, &place);
        }
    }
}

/// The fewest links of a page that is more than a form.
const MOST_LINKS_OF_A_BARE_PAGE: usize = 8;

/// The patterns that are searched in the text of a page, in lower case.
struct Patterns {
    /// A page sends the browser on: a refresh with an address, or the place of the window is
    /// set to an address that is written out or unpacked.
    sends_on: Regex,
    /// A form sends what is typed to a PHP script.
    sent_to: Regex,
    /// The title names a service whose login pages are copied.
    service: Regex,
}

fn patterns() -> &'static Patterns {
    static PATTERNS: std::sync::OnceLock<Patterns> = std::sync::OnceLock::new();
    PATTERNS.get_or_init(|| Patterns {
        sends_on: Regex::new(concat!(
            r#"http-equiv\s*=\s*["']?refresh["']?[^>]{0,80}url\s*="#,
            r#"|location(?:\.href)?\s*=\s*(?:["'`]\s*(?:https?:|//)|(?:atob|unescape|decodeuricomponent|string\.fromcharcode)\s*\()"#,
            r#"|location\.(?:replace|assign)\(\s*(?:["'`]\s*(?:https?:|//)|(?:atob|unescape|decodeuricomponent|string\.fromcharcode)\s*\()"#,
        ))
        .expect("a fixed pattern"),
        sent_to: Regex::new(r#"action\s*=\s*["']?([^"'> ]{0,200}\.php)"#).expect("a fixed pattern"),
        service: Regex::new(concat!(
            r"<title>[^<]{0,80}?\b(paypal|microsoft|office ?365|outlook|onedrive|sharepoint|apple|icloud",
            r"|amazon|netflix|facebook|instagram|whatsapp|linkedin|dropbox|docusign|adobe|google|gmail",
            r"|yahoo|webmail|dhl|fedex|ups|chase|wells fargo|bank of america|american express)\b",
        ))
        .expect("a fixed pattern"),
    })
}

/// Whether an SVG picture in the text has script inside it. A page with a picture and a
/// script next to each other has not.
fn svg_has_script(text: &str) -> bool {
    let mut rest = text;
    while let Some(start) = rest.find("<svg") {
        let picture = &rest[start..];
        let end = picture.find("</svg").unwrap_or(picture.len());
        if picture[..end].contains("<script") {
            return true;
        }
        rest = &picture[end..];
        if end == picture.len() {
            break;
        }
    }
    false
}

/// Whether the bytes start as an HTML page or an SVG picture does.
pub fn is_page(data: &[u8]) -> bool {
    // White space and comments before the first tag, however long, are passed over: a
    // browser passes over them as well
    let mut data = data.strip_prefix(&[0xef, 0xbb, 0xbf]).unwrap_or(data);
    loop {
        let blank = data
            .iter()
            .position(|byte| !byte.is_ascii_whitespace())
            .unwrap_or(data.len());
        data = &data[blank..];
        let comment = data
            .strip_prefix(b"<!--")
            .and_then(|rest| rest.windows(3).position(|mark| mark == b"-->"));
        match comment {
            Some(length) if !data[4 + length + 3..].is_empty() => data = &data[4 + length + 3..],
            _ => break,
        }
    }
    let start = String::from_utf8_lossy(&data[..data.len().min(2048)]).to_ascii_lowercase();
    let start = start.trim_start_matches(['\u{feff}', ' ', '\t', '\r', '\n']);
    [
        "<!doctype html",
        "<html",
        "<svg",
        "<hta:",
        "<head",
        "<script",
        "<body",
    ]
    .iter()
    .any(|tag| start.starts_with(tag))
        || ((start.starts_with("<?xml") || start.starts_with("<!--"))
            && (start.contains("<svg") || start.contains("<html")))
}

/// Whether the bytes are text with tags of a page in it: a form, a link, a paragraph. For a
/// file that is named as a page and does not start as one.
pub fn has_tags(data: &[u8]) -> bool {
    let start = &data[..data.len().min(65_536)];
    let odd = start
        .iter()
        .filter(|byte| **byte < 9 || (14..32).contains(*byte))
        .count();
    let lower = start.to_ascii_lowercase();
    let has = |tag: &[u8]| lower.windows(tag.len()).any(|found| found == tag);
    odd * 50 <= start.len()
        && [
            &b"<form"[..],
            b"<a ",
            b"<p>",
            b"<div",
            b"<input",
            b"<img",
            b"<script",
            b"<iframe",
            b"<meta",
            b"<table",
        ]
        .iter()
        .any(|tag| has(tag))
}

/// Where script or an HTML application starts in bytes that are not a page from their
/// start: the place of the first `<hta:application`, `<script` or `<html` tag. The program
/// that runs HTML applications (mshta) looks for script in any file it is given, so a page
/// can stand after the bytes of a shortcut, a picture or any other file.
pub fn page_start(data: &[u8]) -> Option<usize> {
    let lower = data.to_ascii_lowercase();
    let place = |tag: &[u8]| lower.windows(tag.len()).position(|found| found == tag);
    let script = place(b"<script").filter(|_| place(b"</script").is_some());
    let application = place(b"<hta:application");
    let start = [place(b"<html"), script, application]
        .into_iter()
        .flatten()
        .min()?;
    (script.is_some() || application.is_some()).then_some(start)
}

/// Looks at an HTML page, HTML application or SVG picture.
pub fn examine(data: &[u8]) -> DocumentFeatures {
    examine_inside(data, 0)
}

/// Looks at a page that is `depth` documents deep inside another.
pub fn examine_inside(data: &[u8], depth: usize) -> DocumentFeatures {
    let mut features = DocumentFeatures::default();
    let lower = String::from_utf8_lossy(&data[..data.len().min(65_536)]).to_ascii_lowercase();
    features.description = if lower.contains("<hta:application") {
        "HTML application"
    } else if lower.contains("<svg") && !lower.contains("<html") {
        "SVG picture"
    } else {
        "HTML page"
    }
    .to_string();
    features.search(data);
    features.text.push_str(&String::from_utf8_lossy(data));
    features.text.push('\n');
    checks(&mut features, "the page", data, depth);
    features
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ids(features: &DocumentFeatures) -> Vec<&str> {
        features
            .indicators
            .iter()
            .map(|indicator| indicator.id.as_str())
            .collect()
    }

    #[test]
    fn pages_are_told_from_other_text() {
        assert!(is_page(b"\xef\xbb\xbf  <!DOCTYPE html><html></html>"));
        assert!(is_page(b"<HTML><body>x</body></HTML>"));
        assert!(is_page(
            b"<?xml version=\"1.0\"?>\n<svg xmlns=\"http://www.w3.org/2000/svg\"/>"
        ));
        assert!(is_page(b"<script>var a;</script>"));
        assert!(!is_page(b"<?xml version=\"1.0\"?><note/>"));
        assert!(!is_page(b"plain text with <html> in it"));
        assert!(!is_page(b""));
        // White space and comments before the first tag, however long
        let mut late = b"\r\n".repeat(5000);
        late.extend(b"<!-- a --> <!--");
        late.extend(b" filler".repeat(1000));
        late.extend(b"-->\n<html></html>");
        assert!(is_page(&late));
        assert!(!is_page(b"<!-- a comment and no more -->"));
        assert!(!is_page(b"<!-- a comment that does not end"));

        // Where script starts in other bytes, and text that has the tags of a page
        assert_eq!(
            page_start(b"\x00\x01junk<HTA:Application/><script>a</script>"),
            Some(6)
        );
        assert_eq!(
            page_start(b"junk <html><script>a()</script></html>"),
            Some(5)
        );
        assert_eq!(page_start(b"a <script without its end"), None);
        assert_eq!(page_start(b"junk <html><body>text</body></html>"), None);
        assert!(has_tags(
            b"<p>Sign in</p><form><input type=password></form>"
        ));
        assert!(!has_tags(b"plain text, 1 < 2"));
        assert!(!has_tags(
            b"\x00\x01\x02\x03<form>\x00\x00\x00\x00\x00\x01\x02"
        ));
    }

    #[test]
    fn a_plain_page_has_no_indicators() {
        let features = examine(b"<!DOCTYPE html><html><body><p>See <a href=\"https://example.test/a\">this</a></p><script>console.log(1)</script></body></html>");
        assert_eq!(features.description, "HTML page");
        assert_eq!(ids(&features), Vec::<&str>::new());
        assert!(features.text.contains("https://example.test/a"));
    }

    #[test]
    fn what_harmful_pages_do_is_found() {
        let application = examine(b"<html><head><HTA:APPLICATION id=\"a\"/><script language=\"VBScript\">CreateObject(\"WScript.Shell\").Run \"calc\"</script></head></html>");
        assert_eq!(application.description, "HTML application");
        assert_eq!(ids(&application), ["html_application", "html_runs_program"]);

        let picture = examine(b"<?xml version=\"1.0\"?><svg xmlns=\"http://www.w3.org/2000/svg\"><script>window.location = 'https://example.test/x'</script></svg>");
        assert_eq!(picture.description, "SVG picture");
        assert_eq!(ids(&picture), ["svg_script", "html_redirect"]);

        let form = examine(
            b"<html><form action=\"https://example.test/c\"><input type=\"password\"></form></html>",
        );
        assert_eq!(ids(&form), ["credential_form", "login_page_alone"]);
    }

    #[test]
    fn what_ordinary_pages_have_is_not_found() {
        // A picture and a script next to each other, a page that reads where it is, and an
        // old way to make a request to the server
        let page = examine(b"<html><body><svg><path d=\"M0 0\"/></svg><a href=\"/a\" download=\"a.pdf\">a</a><script>var here = window.location.href; var r = new ActiveXObject('Microsoft.XMLHTTP'); var q = decodeURIComponent(here);</script></body></html>");
        assert_eq!(ids(&page), Vec::<&str>::new());
        // A script inside the picture, and a page that sends the browser on
        let page = examine(b"<html><body><svg><script>1</script></svg><script>location.replace(atob('aHR0cHM6Ly9leGFtcGxlLnRlc3Qv'))</script></body></html>");
        assert_eq!(ids(&page), ["svg_script", "html_redirect"]);
        let page = examine(b"<html><head><meta http-equiv=\"refresh\" content=\"0; url=https://example.test/a\"></head></html>");
        assert_eq!(ids(&page), ["html_redirect"]);
    }

    #[test]
    fn a_copy_of_a_login_page_is_told_from_a_login_page() {
        let copy = examine(b"<html><head><title>Sign in to your Microsoft account</title></head><body><form method=\"post\" action=\"next.php\"><input type=\"email\"><input type=\"password\"></form></body></html>");
        assert_eq!(
            ids(&copy),
            [
                "credential_form",
                "login_page_alone",
                "login_sent_to_script",
                "login_names_service"
            ]
        );
        assert_eq!(copy.indicators[2].evidence, ["the page: next.php"]);
        assert_eq!(copy.indicators[3].evidence, ["the page: microsoft"]);
        // The login page of a site has its menus
        let mut site = String::from("<html><head><title>Members</title></head><body>");
        for at in 0..8 {
            site += &format!("<a href=\"/page{at}\">page</a>");
        }
        site += "<form action=\"/session\"><input type=\"password\"></form></body></html>";
        assert_eq!(ids(&examine(site.as_bytes())), ["credential_form"]);
    }

    #[test]
    fn a_page_that_fills_the_clipboard_with_a_command_is_found() {
        let lure = examine(b"<html><body><h3>Verification Steps</h3><ol><li>Press <b>Windows</b> + <b>R</b></li><li>Press Ctrl + V</li><li>Press Enter</li></ol><script>const t = `powershell -w 1 -c \"Get-Date\"`; navigator.clipboard.writeText(t);</script></body></html>");
        assert_eq!(ids(&lure), ["clipboard_lure"]);
        assert_eq!(
            lure.indicators[0].evidence,
            ["the page: tells the reader to press Windows+R and paste, names powershell"]
        );
        // The command can be packed: the page then names no program
        let packed = examine(b"<html><p>Press Win+R, then Ctrl+V</p><script>navigator.clipboard.writeText(atob(c));</script></html>");
        assert_eq!(ids(&packed), ["clipboard_lure"]);
        let told = examine(
            b"<html><p>To verify, press Win + R, then press Ctrl + V and Enter.</p></html>",
        );
        assert_eq!(ids(&told), ["paste_and_run_lure"]);
        // A button that copies an address is no lure
        let button = examine(b"<html><button onclick=\"navigator.clipboard.writeText(location.host)\">Copy</button></html>");
        assert_eq!(ids(&button), ["clipboard_write"]);
    }

    #[test]
    fn a_file_that_is_packed_into_a_page_is_unpacked() {
        let mut program = b"MZ\x90\x00".to_vec();
        program.extend((0..3000u32).map(|number| (number % 251) as u8));
        const LETTERS: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let mut packed = String::new();
        for three in program.chunks(3) {
            let bits = (three[0] as u32) << 16
                | (*three.get(1).unwrap_or(&0) as u32) << 8
                | *three.get(2).unwrap_or(&0) as u32;
            for place in 0..4 {
                packed.push(match place <= three.len() {
                    true => LETTERS[(bits >> (18 - 6 * place) & 63) as usize] as char,
                    false => '=',
                });
            }
        }
        let page = format!("<html><script>var d = atob('{packed}'); var b = new Blob([d]); a.href = URL.createObjectURL(b);</script></html>");
        let features = examine(page.as_bytes());
        assert_eq!(
            ids(&features),
            ["html_smuggling", "html_packed_file", "embedded_program"]
        );
        assert_eq!(features.embedded[0].size, program.len() as u64);
        assert_eq!(features.embedded[0].kind, "Windows program");
        assert_eq!(features.embedded[0].name, "the page: packed data 1");

        // Packed data that is nothing known is left alone
        let noise = format!(
            "<html><img src=\"data:image/png;base64,{}\"></html>",
            "QUJD".repeat(600)
        );
        assert_eq!(ids(&examine(noise.as_bytes())), Vec::<&str>::new());
    }

    #[test]
    fn names_that_a_page_puts_together_from_pieces_are_found() {
        let page = br#"<html><script>var w = window; var d = w["at" + "ob"]("TVqQAA=="); var b = new w["Bl" + "ob"]([d]); var k = "cre" + "ateObj" + "ectURL"; var a = document.createElement("a"); a.href = w.URL[k](b); a["down" + "load"] = "x.iso"; a.click();</script></html>"#;
        let features = examine(page);
        assert_eq!(ids(&features), ["js_text_in_pieces", "html_smuggling"]);
        assert_eq!(
            features.indicators[0].evidence,
            ["the page, script 1: the names of 3 parts of objects are written in two pieces"]
        );
        assert_eq!(
            features.indicators[1].evidence,
            ["the page: the page puts the names createobjecturl and atob together from pieces"]
        );
        // A page that joins other text builds no names
        let plain = br#"<html><script>var greeting = "Hel" + "lo"; var blobs = "many " + "blobs";</script></html>"#;
        assert_eq!(ids(&examine(plain)), Vec::<&str>::new());
    }
}
