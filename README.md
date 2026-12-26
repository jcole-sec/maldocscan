# maldocscan

Fast static triage tool for malicious documents, written in Rust. Today it reads PDF files.

Up to version 0.1.1 the program was named `pdf_malware_analyzer`.

It is one program file that reads the PDF files itself, and builds on Linux, Windows and macOS. Nothing else has to be installed. Up to version 0.1.1 it ran `pdfid.py`, `pdf-parser.py`, `peepdf`, `qpdf` and `strings`, and so needed a system such as REMnux where those are installed.

## What It Does

- Scans PDF files for suspicious indicators and exploit-related patterns
- Produces risk scoring and severity (`informational`, `low`, `medium`, `high`)
- Generates JSON and text reports
- Supports single-file and parallel batch scanning

The files are only read. Nothing in them is run or opened in a viewer.

## How

```mermaid
flowchart LR
    A[PDF file] --> B[Names and words<br>counted in the bytes,<br>entropy]
    A --> C[Objects, references,<br>object streams decoded,<br>objects with URIs]
    A --> D[Readable text]
    A --> E[Structure:<br>xref, trailer, EOF markers]
    C --> F[URLs, actions,<br>keywords, filter chains]
    D --> F
    B --> G[Risk score<br>and severity]
    C --> G
    E --> G
    F --> G
    G --> H[JSON and text report]
```

| What is examined | How |
|---|---|
| Names such as `/JS`, `/JavaScript`, `/OpenAction`, `/AA`, `/Launch`, `/EmbeddedFile`, `/XFA`, `/URI` | Counted in the bytes of the file, without following its structure, so a file that is broken on purpose is counted like any other. A name hidden behind `#xx` codes, as in `/J#61vaScript`, is counted under its plain spelling and reported as hidden |
| Entropy | Of the whole file, inside streams and outside streams |
| Objects | Every `N G obj ... endobj` from the first byte to the last, without trusting the cross-reference table. Objects that nothing refers to are counted |
| Object streams | Decoded (Flate, LZW, ASCII85, ASCIIHex, run-length, also in a chain) and searched |
| URIs | Objects with a `/URI` key, also inside object streams. URLs are checked for an IP address as host, user details in the URL, punycode, many subdomains, suspicious endings, long tokens and lure words |
| Actions | `/S /JavaScript`, `/Launch`, `/SubmitForm`, `/GoToR` and others, and action dictionaries that are unusual |
| Structure | Several `%%EOF` markers, data after the last one, `startxref` values outside the file |
| Encryption | The security handler, version, revision, key length and permissions that the file states |

## Limits

- An encrypted file is not decrypted. Its names and structure are examined as they are, the report says that it is encrypted, and what is inside its strings and streams stays unseen
- Of the streams, only object streams are decoded. JavaScript in another packed stream is seen as a `/JS` or `/JavaScript` name, but its text is not searched
- A decoded stream may have at most 16 MB, and all object streams of a file together 64 MB. What was not read is listed in the report under `analysis_notes`
- The score is a help for sorting files, not a verdict. A low score does not show that a file is harmless

## Install

The [releases](https://github.com/jcole-sec/maldocscan/releases/latest) have the program for Linux and Windows. For another system, or the newest state, build it:

```bash
cargo build --release
```

## Usage

Single file:

```bash
./target/release/maldocscan "suspect.pdf" -o ./reports
```

Batch:

```bash
./target/release/maldocscan --batch-dir /path/to/pdfs --recursive --workers 4 -o ./reports
```

Options:

| Option | Meaning |
|---|---|
| `<PDF>` | Path to the suspect PDF |
| `--batch-dir <DIR>` | Analyze every `.pdf` file in a folder |
| `--recursive` | With `--batch-dir`, also the folders below it |
| `--workers <N>` | With `--batch-dir`, how many files are analyzed at the same time (default: the number of processors, at most 8) |
| `-o, --output-dir <DIR>` | Where the reports are saved (default: `pdf_analysis_reports`) |

For each file a JSON report and a text report are saved, and for a batch also a summary of all files.

## Report

The JSON report has the hashes of the file (`metadata`), what was found (`features`) and the score with its reasons (`triage`). Some names in `features` come from the tools that earlier versions ran and are kept so that existing readers of the report still work:

| Field | Content |
|---|---|
| `pdfid_counts` | How often each name is in the file |
| `pdfid_hidden_counts` | How many of those were written with `#xx` codes |
| `pdfid_meta_counts` | Counts of `obj`, `endobj`, `stream`, `endstream`, `xref`, `trailer`, `startxref`, `%%EOF` |
| `entropy` | `total`, `streams`, `outside_streams` |
| `unreferenced_object_count`, `objstm_ids` | Objects that nothing refers to, and the object streams |
| `uri_object_ids`, `uri_objects_dump`, `uri_count` | The objects with URIs, the text of the first 20, and the number of URIs |
| `urls`, `domains`, `url_risks` | URLs found, and what is unusual about them |
| `action_types`, `action_dictionary_anomalies` | Actions and what is unusual about them |
| `suspicious_filter_chains`, `raw_structure`, `exploit_signals` | Exploit-related checks |
| `encryption` | What the file states about its encryption, or `null` |
| `analysis_notes` | What could not be read, and why |

The fields `tools` and `commands` of earlier versions, which held the paths and the printed output of the outside tools, are no longer there.

## Development

```bash
cargo fmt --check
cargo clippy --all-targets
cargo test
```

The code is in `src/main.rs` (options, scoring, reports), `src/keywords.rs` (names, words, entropy, readable text), `src/objects.rs` (objects, object streams, URIs, encryption) and `src/filters.rs` (stream decoders). `tests/cli.rs` runs the program on PDFs that it puts together itself. No malware samples are in this repository.
