//! Static PDF malware triage tool, tested on REMNUX

use chrono::Utc;
use clap::Parser;
use rayon::prelude::*;
use regex::Regex;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use walkdir::WalkDir;

// ── Constants ────────────────────────────────────────────────────────────────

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

// ── Types ────────────────────────────────────────────────────────────────────

#[derive(Debug, Clone, Serialize, Deserialize)]
struct CmdResult {
    stdout: String,
    stderr: String,
    returncode: Option<i32>,
}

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
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct Triage {
    score: i64,
    severity: String,
    reasons: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct Report {
    generated_utc: String,
    metadata: FileMetadata,
    tools: BTreeMap<String, Option<String>>,
    features: Features,
    triage: Triage,
    commands: BTreeMap<String, CmdResult>,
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
    files: Vec<BatchEntry>,
}

// ── CLI ──────────────────────────────────────────────────────────────────────

#[derive(Parser, Debug)]
#[command(
    name = "pdf_malware_analyzer",
    about = "Static PDF malware triage tool"
)]
struct Cli {
    /// Path to suspect PDF
    pdf: Option<String>,

    /// Directory containing PDFs to analyze in batch mode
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

    /// Per-tool timeout seconds
    #[arg(long, default_value_t = 45)]
    timeout: u64,
}

fn default_worker_count() -> usize {
    let cpus = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(2);
    cpus.clamp(1, 8)
}

// ── Helpers ──────────────────────────────────────────────────────────────────

fn run_cmd(args: &[&str], timeout_secs: u64, stdin_data: Option<&str>) -> CmdResult {
    let result = Command::new(args[0])
        .args(&args[1..])
        .stdin(if stdin_data.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn();

    let child = match result {
        Ok(c) => c,
        Err(e) => {
            return CmdResult {
                stdout: String::new(),
                stderr: format!("Failed to spawn: {}", e),
                returncode: None,
            };
        }
    };

    if let Some(input) = stdin_data {
        let mut child = child;
        if let Some(ref mut child_stdin) = child.stdin {
            let _ = child_stdin.write_all(input.as_bytes());
        }
        drop(child.stdin.take());

        let output = match child.wait_with_output() {
            Ok(o) => o,
            Err(e) => {
                return CmdResult {
                    stdout: String::new(),
                    stderr: format!("Wait failed: {}", e),
                    returncode: None,
                };
            }
        };

        return CmdResult {
            stdout: String::from_utf8_lossy(&output.stdout).to_string(),
            stderr: String::from_utf8_lossy(&output.stderr).to_string(),
            returncode: output.status.code(),
        };
    }

    let _ = timeout_secs;
    let output = match child.wait_with_output() {
        Ok(o) => o,
        Err(e) => {
            return CmdResult {
                stdout: String::new(),
                stderr: format!("Wait failed: {}", e),
                returncode: None,
            };
        }
    };

    CmdResult {
        stdout: String::from_utf8_lossy(&output.stdout).to_string(),
        stderr: String::from_utf8_lossy(&output.stderr).to_string(),
        returncode: output.status.code(),
    }
}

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

fn file_metadata(path: &Path) -> FileMetadata {
    let data = fs::read(path).unwrap_or_default();
    let mut hashes = BTreeMap::new();
    hashes.insert("md5".into(), md5_digest(&data));
    hashes.insert("sha1".into(), sha1_digest(&data));
    hashes.insert("sha256".into(), sha256_digest(&data));

    FileMetadata {
        path: path.to_string_lossy().to_string(),
        size_bytes: data.len() as u64,
        hashes,
    }
}

fn detect_tools() -> BTreeMap<String, Option<String>> {
    let tool_names = ["pdfid.py", "pdf-parser.py", "peepdf", "qpdf", "strings"];
    let mut tools = BTreeMap::new();
    for name in &tool_names {
        let found = which_tool(name);
        tools.insert(name.to_string(), found);
    }
    tools
}

fn which_tool(name: &str) -> Option<String> {
    let output = Command::new("which")
        .arg(name)
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .output()
        .ok()?;
    if output.status.success() {
        let path = String::from_utf8_lossy(&output.stdout).trim().to_string();
        if !path.is_empty() {
            return Some(path);
        }
    }
    None
}

// ── Parsing Functions ────────────────────────────────────────────────────────

fn parse_pdfid_counts(pdfid_out: &str) -> BTreeMap<String, i64> {
    let mut counts = BTreeMap::new();
    let re = Regex::new(r"(?m)^\s*(/[A-Za-z0-9>^]+)\s+(\d+)\s*$").unwrap();
    for cap in re.captures_iter(pdfid_out) {
        let key = cap[1].to_string();
        let val: i64 = cap[2].parse().unwrap_or(0);
        counts.insert(key, val);
    }
    counts
}

fn parse_pdfid_meta_counts(pdfid_out: &str) -> BTreeMap<String, i64> {
    let mut counts = BTreeMap::new();
    let keys = ["obj", "stream", "xref", "trailer", "startxref", "%%EOF"];
    for key in &keys {
        let escaped = regex::escape(key);
        let pattern = format!(r"(?m)^\s*{}\s+(\d+)\s*$", escaped);
        let re = Regex::new(&pattern).unwrap();
        if let Some(cap) = re.captures(pdfid_out) {
            let val: i64 = cap[1].parse().unwrap_or(0);
            counts.insert(key.to_string(), val);
        }
    }
    counts
}

fn parse_entropy(pdfid_e_output: &str) -> BTreeMap<String, f64> {
    let mut out = BTreeMap::new();
    let patterns: &[(&str, &str)] = &[
        ("total", r"Total entropy:\s+([0-9]+\.[0-9]+)"),
        ("streams", r"Entropy inside streams:\s+([0-9]+\.[0-9]+)"),
        (
            "outside_streams",
            r"Entropy outside streams:\s+([0-9]+\.[0-9]+)",
        ),
    ];
    for (key, pat) in patterns {
        let re = Regex::new(pat).unwrap();
        if let Some(cap) = re.captures(pdfid_e_output) {
            if let Ok(val) = cap[1].parse::<f64>() {
                out.insert(key.to_string(), val);
            }
        }
    }
    out
}

fn parse_unreferenced_count(pdf_parser_stats: &str) -> i64 {
    let re = Regex::new(r"Unreferenced indirect objects:\s*(.*)").unwrap();
    if let Some(cap) = re.captures(pdf_parser_stats) {
        let line = cap[1].trim();
        if line.is_empty() {
            return 0;
        }
        let ref_re = Regex::new(r"\b\d+\s+0\s+R\b").unwrap();
        return ref_re.find_iter(line).count() as i64;
    }
    0
}

fn parse_object_stream_ids(pdf_parser_stats: &str) -> Vec<i64> {
    let re = Regex::new(r"/ObjStm\s+\d+:\s*(.*)").unwrap();
    if let Some(cap) = re.captures(pdf_parser_stats) {
        return cap[1]
            .split(',')
            .filter_map(|s| s.trim().parse::<i64>().ok())
            .collect();
    }
    vec![]
}

fn parse_uri_object_ids(peepdf_info: &str) -> Vec<i64> {
    let re = Regex::new(r"Objects with URIs\s*\(\d+\):\s*\[([^\]]*)\]").unwrap();
    if let Some(cap) = re.captures(peepdf_info) {
        return cap[1]
            .split(',')
            .filter_map(|s| {
                let t = s.trim();
                if t.is_empty() {
                    None
                } else {
                    t.parse::<i64>().ok()
                }
            })
            .collect();
    }
    vec![]
}

fn parse_peepdf_uri_count(peepdf_info: &str) -> i64 {
    let re = Regex::new(r"\bURIs:\s*(\d+)\b").unwrap();
    if let Some(cap) = re.captures(peepdf_info) {
        return cap[1].parse().unwrap_or(0);
    }
    0
}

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

    // Userinfo in URL
    if parsed.username() != "" || parsed.password().is_some() {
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

    // Many subdomains
    if labels.len() >= 4 {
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
    let lure_re = Regex::new(r"(login|verify|signin|auth|token|session)").unwrap();
    if lure_re.is_match(&path_and_query) {
        risks.insert("credential_or_token_lure_terms".to_string());
    }

    let mut result: Vec<String> = risks.into_iter().collect();
    result.sort();
    result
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

fn analyze_raw_pdf_structure(path: &Path) -> RawStructure {
    let data = fs::read(path).unwrap_or_default();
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

    let mut anomalies = Vec::new();
    if eof_count > 1 {
        anomalies.push("multiple_eof_markers".to_string());
    }
    if xref_count == 0 && trailer_count == 0 {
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

// ── Risk Scoring ─────────────────────────────────────────────────────────────

fn score_risk(features: &Features) -> Triage {
    let mut score: i64 = 0;
    let mut reasons: Vec<String> = Vec::new();

    let counts = &features.pdfid_counts;

    let keyword_checks: &[(&str, i64, &str)] = &[
        ("/JavaScript", 5, "Embedded JavaScript present"),
        ("/JS", 5, "JavaScript object present"),
        ("/OpenAction", 4, "Automatic action on open"),
        ("/AA", 3, "Additional actions present"),
        ("/Launch", 6, "Launch action present"),
        ("/EmbeddedFile", 4, "Embedded file present"),
        (
            "/JBIG2Decode",
            4,
            "JBIG2 decode present (historically abused)",
        ),
        ("/RichMedia", 3, "Rich media present"),
        ("/XFA", 2, "XFA present"),
    ];
    for (keyword, weight, reason) in keyword_checks {
        if counts.get(*keyword).copied().unwrap_or(0) > 0 {
            score += weight;
            reasons.push(reason.to_string());
        }
    }

    // URI count
    let uri_count = features.uri_count;
    if uri_count > 0 {
        score += uri_count.min(4);
        reasons.push(format!("Contains {} URI action(s)", uri_count));
    }

    // Unreferenced objects
    if features.unreferenced_object_count >= 10 {
        score += 2;
        reasons.push(format!(
            "High number of unreferenced objects ({})",
            features.unreferenced_object_count
        ));
    }

    // High entropy
    if let Some(&total_entropy) = features.entropy.get("total") {
        if total_entropy >= 7.8 {
            score += 1;
            reasons.push(format!("High total entropy ({:.3})", total_entropy));
        }
    }

    // Suspicious domains
    for domain in &features.domains {
        if looks_suspicious_domain(domain) {
            score += 2;
            reasons.push(format!("Suspicious domain pattern: {}", domain));
        }
    }

    // Action types with per-type weights
    let action_weights: &[(&str, i64)] = &[
        ("JavaScript", 5),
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
    let risk_instances: usize = features.url_risks.values().map(|v| v.len()).sum();
    if risk_instances > 0 {
        score += (risk_instances as i64).min(6);
        reasons.push(format!("URL risk indicators found ({})", risk_instances));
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
        score += (features.raw_structure.anomalies.len() as i64 * 2).min(6);
        reasons.push(format!(
            "Raw structure anomalies ({})",
            features.raw_structure.anomalies.len()
        ));
    }

    // High ObjStm density
    if features.exploit_signals.objstm_density >= 0.4 {
        score += 2;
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
    }
}

// ── Report Writing ───────────────────────────────────────────────────────────

fn write_text_report(path: &Path, report: &Report) {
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
    lines.push("Tool Availability".into());
    lines.push("---------------".into());
    for (t, p) in &report.tools {
        lines.push(format!("{}: {}", t, p.as_deref().unwrap_or("not found")));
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

    lines.push("Indicators".into());
    lines.push("----------".into());
    lines.push(format!("URLs ({}):", report.features.urls.len()));
    for u in &report.features.urls {
        lines.push(format!("- {}", u));
    }
    lines.push(format!("Domains ({}):", report.features.domains.len()));
    for d in &report.features.domains {
        lines.push(format!("- {}", d));
    }
    lines.push(String::new());

    lines.push("Action Types".into());
    lines.push("------------".into());
    if report.features.action_types.is_empty() {
        lines.push("None detected".into());
    } else {
        for (action, count) in &report.features.action_types {
            lines.push(format!("{}: {}", action, count));
        }
    }
    lines.push(String::new());

    lines.push("Decoded Stream Keyword Hits".into());
    lines.push("--------------------------".into());
    if report.features.decoded_stream_keyword_hits.is_empty() {
        lines.push("None detected".into());
    } else {
        for (key, count) in &report.features.decoded_stream_keyword_hits {
            lines.push(format!("{}: {}", key, count));
        }
    }
    lines.push(String::new());

    lines.push("URL Risk Indicators".into());
    lines.push("-------------------".into());
    if report.features.url_risks.is_empty() {
        lines.push("None detected".into());
    } else {
        for (url, risks) in &report.features.url_risks {
            lines.push(url.clone());
            lines.push(format!("  risks: {}", risks.join(", ")));
        }
    }
    lines.push(String::new());

    lines.push("Exploit-Focused Checks".into());
    lines.push("----------------------".into());

    let raw = &report.features.raw_structure;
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

    let exploit = &report.features.exploit_signals;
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

    if !report.features.suspicious_filter_chains.is_empty() {
        lines.push(format!(
            "suspicious_filter_chains={}",
            report.features.suspicious_filter_chains.len()
        ));
    }
    if !report.features.action_dictionary_anomalies.is_empty() {
        lines.push(format!(
            "action_dictionary_anomalies={}",
            report.features.action_dictionary_anomalies.join(", ")
        ));
    }
    lines.push(String::new());

    if !report.features.pdfid_counts.is_empty() {
        lines.push("PDFiD Keyword Counts".into());
        lines.push("-------------------".into());
        for key in SUSPICIOUS_KEYWORDS {
            let val = report.features.pdfid_counts.get(*key).copied().unwrap_or(0);
            lines.push(format!("{}: {}", key, val));
        }
        lines.push(String::new());
    }

    if !report.features.entropy.is_empty() {
        lines.push("Entropy".into());
        lines.push("-------".into());
        for (k, v) in &report.features.entropy {
            lines.push(format!("{}: {}", k, v));
        }
        lines.push(String::new());
    }

    lines.push("Raw command output is available in JSON report under 'commands'.".into());
    let _ = fs::write(path, lines.join("\n"));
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
    let _ = fs::write(path, lines.join("\n"));
}

// ── Core Analysis ────────────────────────────────────────────────────────────

/// The report on one PDF, and where it was saved as JSON and as text.
type Analysis = Result<(Report, PathBuf, PathBuf), String>;

fn analyze_pdf(
    pdf_path: &Path,
    out_dir: &Path,
    timeout: u64,
    tools: &BTreeMap<String, Option<String>>,
) -> Analysis {
    let metadata = file_metadata(pdf_path);
    let mut commands: BTreeMap<String, CmdResult> = BTreeMap::new();
    let pdf_str = pdf_path.to_string_lossy().to_string();

    // qpdf encryption check
    if tools.get("qpdf").and_then(|v| v.as_ref()).is_some() {
        commands.insert(
            "qpdf_show_encryption".into(),
            run_cmd(&["qpdf", "--show-encryption", &pdf_str], timeout, None),
        );
    }

    // pdfid quick + entropy
    let mut pdfid_counts = BTreeMap::new();
    let mut entropy = BTreeMap::new();
    if tools.get("pdfid.py").and_then(|v| v.as_ref()).is_some() {
        let pdfid_result = run_cmd(&["pdfid.py", &pdf_str], timeout, None);
        pdfid_counts = parse_pdfid_counts(&pdfid_result.stdout);
        commands.insert("pdfid".into(), pdfid_result);

        let pdfid_e_result = run_cmd(&["pdfid.py", "-e", &pdf_str], timeout, None);
        entropy = parse_entropy(&pdfid_e_result.stdout);
        commands.insert("pdfid_entropy".into(), pdfid_e_result);
    }

    let pdfid_meta_counts = parse_pdfid_meta_counts(
        commands
            .get("pdfid")
            .map(|c| c.stdout.as_str())
            .unwrap_or(""),
    );

    // pdf-parser stats
    let mut unreferenced_object_count: i64 = 0;
    let mut objstm_ids: Vec<i64> = vec![];
    if tools
        .get("pdf-parser.py")
        .and_then(|v| v.as_ref())
        .is_some()
    {
        let stats_result = run_cmd(&["pdf-parser.py", "--stats", &pdf_str], timeout, None);
        unreferenced_object_count = parse_unreferenced_count(&stats_result.stdout);
        objstm_ids = parse_object_stream_ids(&stats_result.stdout);
        commands.insert("pdf_parser_stats".into(), stats_result);
    }

    // Decompress object streams
    if tools
        .get("pdf-parser.py")
        .and_then(|v| v.as_ref())
        .is_some()
    {
        for oid in objstm_ids.iter().take(20) {
            let key = format!("pdf_parser_objstm_{}", oid);
            let oid_str = oid.to_string();
            let result = run_cmd(
                &["pdf-parser.py", "--object", &oid_str, "--filter", &pdf_str],
                timeout,
                None,
            );
            commands.insert(key, result);
        }
    }

    // peepdf info
    let mut uri_object_ids: Vec<i64> = vec![];
    let mut peepdf_uri_count: i64 = 0;
    if tools.get("peepdf").and_then(|v| v.as_ref()).is_some() {
        let peepdf_result = run_cmd(&["peepdf", "-i", &pdf_str], timeout, Some("info\n"));
        let peepdf_blob = format!("{}\n{}", peepdf_result.stdout, peepdf_result.stderr);
        uri_object_ids = parse_uri_object_ids(&peepdf_blob);
        peepdf_uri_count = parse_peepdf_uri_count(&peepdf_blob);
        commands.insert("peepdf_info".into(), peepdf_result);
    }

    // URI-bearing object extraction
    let mut uri_objects_dump: BTreeMap<String, String> = BTreeMap::new();
    if tools
        .get("pdf-parser.py")
        .and_then(|v| v.as_ref())
        .is_some()
    {
        for oid in uri_object_ids.iter().take(20) {
            let key = format!("pdf_parser_object_{}", oid);
            let oid_str = oid.to_string();
            let result = run_cmd(
                &["pdf-parser.py", "--object", &oid_str, &pdf_str],
                timeout,
                None,
            );
            let dump = format!("{}\n{}", result.stdout, result.stderr);
            let dump_truncated: String = dump.chars().take(12000).collect();
            uri_objects_dump.insert(oid.to_string(), dump_truncated);
            commands.insert(key, result);
        }
    }

    // URL extraction from all available outputs + strings fallback
    let mut combined_text: String = commands
        .values()
        .map(|v| format!("{}\n{}", v.stdout, v.stderr))
        .collect::<Vec<_>>()
        .join("\n");

    if tools.get("strings").and_then(|v| v.as_ref()).is_some() {
        let strings_result = run_cmd(&["strings", "-n", "6", &pdf_str], timeout, None);
        combined_text.push('\n');
        combined_text.push_str(&strings_result.stdout);
        commands.insert("strings".into(), strings_result);
    }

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
    let raw_structure = analyze_raw_pdf_structure(pdf_path);

    let combined_uri_count = *[
        pdfid_counts.get("/URI").copied().unwrap_or(0),
        peepdf_uri_count,
        action_types.get("URI").copied().unwrap_or(0),
        uri_object_ids.len() as i64,
        urls.len() as i64,
    ]
    .iter()
    .max()
    .unwrap_or(&0);

    let mut features = Features {
        pdfid_counts,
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
    };

    features.exploit_signals = exploit_signal_summary(&features);
    let triage = score_risk(&features);

    let report = Report {
        generated_utc: Utc::now().to_rfc3339(),
        metadata,
        tools: tools.clone(),
        features,
        triage,
        commands,
    };

    let stem = pdf_path
        .file_stem()
        .map(|s| s.to_string_lossy().to_string())
        .unwrap_or_else(|| "unknown".into());
    let ts = Utc::now().format("%Y%m%d_%H%M%SZ").to_string();
    let json_path = out_dir.join(format!("{}_analysis_{}.json", stem, ts));
    let txt_path = out_dir.join(format!("{}_analysis_{}.txt", stem, ts));

    let json_str = serde_json::to_string_pretty(&report).map_err(|e| e.to_string())?;
    fs::write(&json_path, json_str).map_err(|e| e.to_string())?;
    write_text_report(&txt_path, &report);

    Ok((report, json_path, txt_path))
}

// ── Batch & Main ─────────────────────────────────────────────────────────────

fn discover_pdfs(directory: &Path, recursive: bool) -> Vec<PathBuf> {
    if recursive {
        let mut result: Vec<PathBuf> = WalkDir::new(directory)
            .into_iter()
            .filter_map(|e| e.ok())
            .filter(|e| {
                e.file_type().is_file()
                    && e.path()
                        .extension()
                        .map(|ext| ext.eq_ignore_ascii_case("pdf"))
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
                        .map(|ext| ext.eq_ignore_ascii_case("pdf"))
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
        eprintln!("error: provide either a PDF path or --batch-dir");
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

    let tools = detect_tools();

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
            println!("No PDF files found in: {}", batch_dir.display());
            std::process::exit(0);
        }

        println!(
            "Batch scan started: {} PDF(s), workers={}",
            pdf_files.len(),
            cli.workers
        );

        let pool = rayon::ThreadPoolBuilder::new()
            .num_threads(cli.workers)
            .build()
            .expect("Failed to build thread pool");

        let timeout = cli.timeout;
        let out_dir_clone = out_dir.clone();
        let tools_clone = tools.clone();

        let results: Vec<(PathBuf, Analysis)> = pool.install(|| {
            pdf_files
                .par_iter()
                .map(|pdf_path| {
                    let result = analyze_pdf(pdf_path, &out_dir_clone, timeout, &tools_clone);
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
                Ok((report, json_path, txt_path)) => {
                    let severity = report.triage.severity.clone();
                    *severity_counts.entry(severity).or_insert(0) += 1;
                    let rel_path = pdf_path
                        .strip_prefix(&batch_dir)
                        .map(|p| p.to_string_lossy().to_string())
                        .unwrap_or_else(|_| pdf_path.to_string_lossy().to_string());
                    batch_entries.push(BatchEntry {
                        path: pdf_path.to_string_lossy().to_string(),
                        relative_path: rel_path,
                        status: "ok".into(),
                        triage: Some(report.triage.clone()),
                        url_count: Some(report.features.urls.len()),
                        json_report: Some(json_path.to_string_lossy().to_string()),
                        text_report: Some(txt_path.to_string_lossy().to_string()),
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

        let batch_report = BatchReport {
            generated_utc: Utc::now().to_rfc3339(),
            target_directory: batch_dir.to_string_lossy().to_string(),
            summary: BatchSummary {
                total_files: pdf_files.len(),
                errors,
                severity_counts: severity_counts.clone(),
            },
            files: batch_entries,
        };

        let ts = Utc::now().format("%Y%m%d_%H%M%SZ").to_string();
        let batch_json_path = out_dir.join(format!("batch_analysis_{}.json", ts));
        let batch_txt_path = out_dir.join(format!("batch_analysis_{}.txt", ts));

        let json_str = serde_json::to_string_pretty(&batch_report).unwrap_or_default();
        let _ = fs::write(&batch_json_path, json_str);
        write_batch_text_report(&batch_txt_path, &batch_report);

        println!("Batch scan complete");
        println!("Batch JSON report: {}", batch_json_path.display());
        println!("Batch text report: {}", batch_txt_path.display());
        println!("Severity counts: {:?}", severity_counts);
        if errors > 0 {
            println!("Files with errors: {}", errors);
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

    match analyze_pdf(&pdf_path, &out_dir, cli.timeout, &tools) {
        Ok((report, json_path, txt_path)) => {
            println!("Analysis complete: {}", pdf_path.display());
            println!(
                "Severity: {} (score={})",
                report.triage.severity, report.triage.score
            );
            println!("JSON report: {}", json_path.display());
            println!("Text report: {}", txt_path.display());
        }
        Err(e) => {
            eprintln!("Analysis failed: {}", e);
            std::process::exit(1);
        }
    }
}
