# pdf_malware_analyzer

Fast static PDF malware triage tool written in Rust.

## What It Does

- Scans PDF files for suspicious indicators and exploit-related patterns
- Produces risk scoring and severity (`informational`, `low`, `medium`, `high`)
- Generates JSON and text reports
- Supports single-file and parallel batch scanning

## Build

```bash
cargo build --release
```

## Usage

Single file:

```bash
./target/release/pdf_malware_analyzer "suspect.pdf" -o ./reports
```

Batch:

```bash
./target/release/pdf_malware_analyzer --batch-dir /path/to/pdfs --recursive --workers 4 -o ./reports
```
