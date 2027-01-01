# maldocscan

maldocscan is a static triage tool for malicious documents, implemented in Rust. It analyzes PDF, RTF, and Office files, email messages, OneNote sections, Windows shortcuts, HTML pages, script files, archives, and disk images; identifies indicators of malicious content (e.g., macros, exploits, obfuscated scripts, phishing lures); and assigns each file a risk score and a severity (`informational`, `low`, `medium`, or `high`). Results are produced as JSON and text reports for a single file or for a directory processed in parallel.

Analysis is static. No content of an analyzed file is executed natively or opened in a host application (e.g., Office, a PDF reader, a script host). Where behavior can only be observed at run time, scripts and shellcode are interpreted within emulators internal to the tool, which expose no file system, network, registry, or process interface.

Indicator weights were calibrated against public corpora of malicious and benign files and validated on held-out partitions (see [Evaluation](#evaluation)). The score supports prioritization of files for analysis; it is not a verdict (see [Limitations](#limitations)).

The program builds on Linux, Windows, and macOS and requires no additional components.

> **Note.** Up to version 0.1.1 the program was named `pdf_malware_analyzer` and invoked `pdfid.py`, `pdf-parser.py`, `peepdf`, `qpdf`, and `strings`; it therefore required a system on which those tools are installed (e.g., REMnux). Current versions have no external dependencies.

## Contents

- [Overview](#overview)
- [Installation](#installation)
- [Usage](#usage)
- [Report](#report)
- [Methodology](#methodology)
- [Format-specific analysis](#format-specific-analysis)
- [Cross-format analysis](#cross-format-analysis)
- [Similarity fingerprints](#similarity-fingerprints)
- [User-defined rules](#user-defined-rules)
- [Evaluation](#evaluation)
- [Limitations](#limitations)
- [Development](#development)
- [License](#license)
- [References](#references)

## Overview

### Supported inputs

The type of a file is determined from its content, irrespective of its name (see [File-type identification and polyglot files](#file-type-identification-and-polyglot-files)). In batch mode, files are selected by the extensions listed below.

| Category | Extensions |
|---|---|
| PDF | `.pdf` |
| RTF | `.rtf` |
| Office Open XML | `.docx`, `.docm`, `.dotx`, `.dotm`, `.xlsx`, `.xlsm`, `.xltx`, `.xltm`, `.xlam`, `.xlsb`, `.pptx`, `.pptm`, `.potx`, `.potm`, `.ppsx`, `.ppsm`, `.ppam`, `.sldx`, `.sldm` |
| OLE (legacy Office and Outlook) | `.doc`, `.dot`, `.xls`, `.xlt`, `.xla`, `.xlm`, `.ppt`, `.pot`, `.pps`, `.ppa`, `.msg` |
| Email and MHTML | `.eml`, `.mht`, `.mhtml` |
| OneNote | `.one` |
| Windows shortcuts | `.lnk` |
| HTML pages, HTML applications, SVG | `.htm`, `.html`, `.hta`, `.svg` |
| Scripts | `.js`, `.jse`, `.vbs`, `.vbe`, `.wsf`, `.wsh`, `.ps1`, `.psm1`, `.bat`, `.cmd`, `.sct`, `.settingcontent-ms` |
| Archives and disk images (unpacked) | `.zip`, `.gz`, `.iso`, `.img` |
| Archives and disk images (identified only) | `.rar`, `.7z`, `.cab`, `.vhd`, `.vhdx` |

### Capabilities

- **Indicator detection.** Scans each supported format, and the files contained within archives and disk images, for suspicious indicators and exploit-related patterns.
- **Macro and script extraction.** Extracts the source of VBA macros and the JavaScript of PDFs, reports their behavior, and saves macros and embedded files on request.
- **Deobfuscation.** Decodes text encoded in layers (Base64, hexadecimal digits, character codes, gzip, single-byte XOR), resolves what scripts construct from their constants, decodes encoded scripts (`.vbe`, `.jse`), reports each layer, and searches the output for URLs, files, and shellcode.
- **Emulation.** Interprets JScript and JavaScript files and the JavaScript of PDFs in an internal interpreter, and shellcode in an internal 32-bit x86 emulator, to report behavior that the source does not show.
- **Password recovery from context.** Opens protected archives and documents with the password named in the accompanying message.
- **Excel 4.0 macros.** Resolves what Excel 4.0 macros construct from their cells at run time, and recovers URLs stored in worksheet cells as numbers or as shifted letters.
- **PDF lures.** Identifies the link of a PDF that the recipient is intended to click, and reads PDFs that are encrypted but open without a password.
- **QR codes.** Reads the QR codes in the images of messages, PDFs, and Office files, and evaluates the URLs they encode.
- **Contextualization.** Maps indicators to MITRE ATT&CK techniques and lists the properties a file states about itself (e.g., author, template, timestamps).
- **User-defined rules.** Matches rules written in a subset of the YARA language, including against decoded content.
- **Nested documents.** Analyzes documents contained within documents.
- **Content-based identification.** Determines the type of a file from its content, irrespective of its name.
- **Scoring.** Produces a risk score and a severity (`informational`, `low`, `medium`, `high`).
- **Reporting.** Generates JSON and text reports.
- **Scale.** Supports single-file and parallel batch scanning.

### Design principles

Three principles recur throughout the analyses described below.

1. **Static analysis only.** Files are read, never run. The internal emulators interpret instructions as data: no instruction of an analyzed file executes on the processor, and no operating-system function is called on its behalf.
2. **Parser-differential awareness.** A file can be constructed such that a scanner and the application that opens it interpret it differently (Jana & Shmatikov, 2012). Where interpretations are known to diverge, the program evaluates every interpretation and reports the ambiguity itself as an indicator.
3. **Measured weights.** Indicators that are at least as prevalent in benign files as in malicious files are reported without weight. Weights were set from counts in labeled corpora and validated once on a held-out partition (see [Evaluation](#evaluation)).

## Installation

The [releases](https://github.com/jcole-sec/maldocscan/releases/latest) provide the program for Linux, Windows, and macOS (Apple silicon), together with a `SHA256SUMS` file containing their checksums. For another system, or for the current development state, build from source:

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
./target/release/maldocscan --batch-dir /path/to/files --recursive --workers 4 -o ./reports
```

For each file, a JSON report and a text report are saved. For a batch, a summary of all files is saved as well, including the groups of similar files (see [Similarity fingerprints](#similarity-fingerprints)).

### Options

| Option | Meaning |
|---|---|
| `<FILE>` | Path to the suspect file |
| `--batch-dir <DIR>` | Analyze every document in a directory, selected by file extension (see [Supported inputs](#supported-inputs)) |
| `--recursive` | With `--batch-dir`, include subdirectories |
| `--workers <N>` | With `--batch-dir`, the number of files analyzed concurrently (default: the number of processors, at most 8) |
| `-o, --output-dir <DIR>` | Directory in which the reports are saved (default: `pdf_analysis_reports`) |
| `--extract` | Save the source of macros and the embedded files next to the reports (see [Extraction](#extraction)) |
| `--iocs` | Save a CSV file of hashes, URLs, domains, embedded files, macros, and indicators |
| `--json` | For a single file, print the JSON report instead of the summary |
| `--password <TEXT>` | A password to try on encrypted Office files, PDFs, and ZIP archives. May be given more than once |
| `--pcode` | Include the compiled form (p-code) of every VBA module in the JSON report, as a list of its instructions. Without this option it is included only if `vba_stomping` was found |
| `--rules <PATH>` | User-defined rules to match (see [User-defined rules](#user-defined-rules)): a file, or a directory of `.yar` and `.yara` files |
| `--fail-on <SEVERITY>` | Exit with code 3 if a file is `low`, `medium`, or `high`, or above |
| `-V, --version` | Print the version |

### Extraction

With `--extract`, the source of every macro and every embedded or attached file is saved into a directory `<name>_extracted_<time>` next to the reports. For a PDF, the embedded files, the JavaScript, and the content decoded from them are saved.

The files are named `macro_01_<module>.txt`, `file_01_<start of the SHA-256>.bin`, and `unpacked_01_<start of the SHA-256>.txt`, irrespective of their type, so that nothing can be started from the directory by mistake. `index.txt` in the directory maps each saved file to its origin, and the report names the directory in `extracted_to`.

> **Caution.** The saved files may be malicious. Handle them as the document itself is handled.

### Integration with other programs

- **`--json`** prints the report of a single file to standard output and nothing else, so that it can be piped into `jq` or another program. The reports are saved as well.
- **`--iocs`** saves `<name>_iocs_<time>.csv`, or `batch_iocs_<time>.csv` for a directory, with one line for each item that can be searched for elsewhere. The columns are `file`, `file_sha256`, `severity`, `score`, `kind`, `value`, and `detail`. The kinds are `file_hash`, `url`, `domain`, `embedded_sha256`, `macro_sha256`, `property` (the name is in `detail`), `fingerprint`, `indicator`, `attack`, and `reason`. A value that a spreadsheet could interpret as a formula is prefixed with a quote mark.
- **`--fail-on medium`** exits with code 3 if the file, or any file of the directory, is of that severity or above.

| Exit code | Meaning |
|---|---|
| 0 | The analysis completed |
| 1 | A single file could not be analyzed |
| 2 | Incorrect usage, or a rule file that was refused |
| 3 | With `--fail-on`, a file reached the given severity |

```bash
maldocscan suspect.docm --json | jq '.triage'
maldocscan --batch-dir ./incoming --iocs --fail-on high -o ./reports || echo "hold the mail"
```

## Report

### Structure

The JSON report contains the following top-level elements.

| Field | Content |
|---|---|
| `metadata` | The hashes of the file |
| `file_type` | The type of the file: `pdf`, `rtf`, `ooxml`, `ole`, `onenote`, `mime`, `lnk`, `html`, `script`, or `archive` |
| `triage` | The findings, the score with its reasons, the severity, and `attack`: the MITRE ATT&CK techniques that the indicators of the file represent, each with `id` and `name` |
| `fingerprints` | What the file may have in common with others, each with `kind`, `value`, and `of` (see [Similarity fingerprints](#similarity-fingerprints)) |
| `document` | For every file type other than PDF, the findings. For a PDF, the findings from its JavaScript and its embedded files |
| `features` | For a PDF, the findings (see [PDF features](#pdf-features)) |

`document` contains the following elements.

| Field | Content |
|---|---|
| `description` | A description of the file |
| `parts` | The parts of the file |
| `macros` | Each with `name`, `size`, `sha256`, `source`, and, for a VBA module whose compiled form is given, `pcode` |
| `indicators` | Each with `id`, `description`, `weight`, `count`, `evidence`, and, where it represents MITRE ATT&CK techniques, `attack` |
| `properties` | What the file states about itself (see [Document properties](#document-properties)) |
| `embedded` | The embedded files, each with `name`, `kind`, `size`, and `sha256` |
| `urls`, `domains`, `url_risks` | The URLs found, and what is unusual about them |
| `decoded` | The decoded text, each with `chain`, `size`, `sha256`, and `text` (see [Encoded text](#encoded-text)) |
| `analysis_notes` | What could not be read, and why |

### PDF features

Some names in `features` originate from the tools that earlier versions invoked and are retained so that existing consumers of the report continue to work. The fields `tools` and `commands` of earlier versions, which held the paths and the printed output of the external tools, are no longer present.

| Field | Content |
|---|---|
| `pdfid_counts` | The number of occurrences of each name in the file |
| `pdfid_hidden_counts` | How many of those were written with `#xx` codes |
| `pdfid_meta_counts` | Counts of `obj`, `endobj`, `stream`, `endstream`, `xref`, `trailer`, `startxref`, `%%EOF` |
| `entropy` | `total`, `streams`, `outside_streams` |
| `unreferenced_object_count`, `objstm_ids` | Unreferenced objects, and the object streams |
| `uri_object_ids`, `uri_objects_dump`, `uri_count` | The objects with URIs, the text of the first 20, and the number of URIs |
| `urls`, `domains`, `url_risks` | The URLs found, and what is unusual about them |
| `action_types`, `action_dictionary_anomalies` | Actions, and what is unusual about them |
| `suspicious_filter_chains`, `raw_structure`, `exploit_signals` | Exploit-related checks |
| `click_targets` | The links that cover an image or a large share of a page: `page`, `url`, and `why` |
| `layout` | What the pages show and where the links lead: `pages`, `links`, `link_hosts`, `largest_link` (share of its page) with `largest_link_url`, `link_over_picture`, `pictures_on_first_page`, `bait_on_first_page`, `pdf_links`, `pdf_link_hosts`, `text_length`, `text` (the first 600 characters), and `asks` (what the text asks the recipient to do) |
| `properties` | What the file states about itself in its `/Info` dictionary: `author`, `application`, `producer`, `title`, `subject`, `created`, `modified` |
| `encryption` | What the file states about its encryption, whether it was `opened` and with which `password`, or `null` |
| `analysis_notes` | What could not be read, and why |

### Scoring and severity

Each indicator carries a weight. The score of a file is the sum of the weights of the indicators found and of the URL checks. Severity is derived from the score as follows.

| Score | Severity |
|---|---|
| 10 or above | `high` |
| 5 to 9 | `medium` |
| 1 to 4 | `low` |
| 0 | `informational` |

Several indicators carry no weight and are reported for the record only (e.g., `authentication_results`, `packed_text`, `qr_code`). A PDF contained in a file of another type is scored as a PDF, and a resultant severity of `low` or above is a single indicator (`risky_pdf`) of the containing file.

### MITRE ATT&CK techniques

Most indicators represent an ATT&CK technique and name it. For example, `remote_template` is T1221 (Template Injection), `dde_field` is T1559.002 (Dynamic Data Exchange), `vba_stomping` is T1564.007, `html_smuggling` is T1027.006, `clipboard_lure` is T1204.004 (Malicious Copy and Paste), and `disk_image` is T1553.005 (Mark-of-the-Web Bypass).

The techniques of all indicators of a file are listed in `triage.attack`, in the text report, and in the IOC file. The identifiers and names are those of ATT&CK Enterprise version 20.2, against whose published data the table in `src/attack.rs` was verified. An indicator that corresponds to no technique names none, and the techniques do not contribute to the score.

### Document properties

What a file states about itself is listed in `properties`: `author`, `last_modified_by`, `title`, `subject`, `company`, `manager`, `template`, `application`, `created`, `modified`, and `revision`, as far as the file provides them. The properties are read from `docProps/core.xml` and `docProps/app.xml` of an Office Open XML file, from the property streams of an OLE file, from the `\info` group of an RTF file, and from the `/Info` dictionary of a PDF.

The properties are written by the author of the file; they therefore indicate nothing about its risk and do not contribute to the score. They are reported because files produced together often share an author, a template, or a timestamp, and can be correlated by them.

## Methodology

```mermaid
flowchart LR
    A[File] --> B{Type identified<br>from content}
    B --> C[Format parser:<br>PDF, RTF, OOXML, OLE,<br>OneNote, MIME, LNK,<br>HTML, script, archive]
    C --> D[Embedded and<br>attached files]
    D --> B
    C --> E[Macros and scripts]
    C --> F[Encoded text,<br>decoded in layers]
    E --> F
    E --> G[Emulation:<br>scripts, shellcode]
    F --> G
    C --> H[Indicators and URLs]
    E --> H
    F --> H
    G --> H
    H --> I[Score and severity]
    I --> J[JSON and text report]
```

The type of each file is identified from its content, and the file is parsed by the corresponding format parser. Embedded and attached files are extracted and analyzed recursively as files in their own right. Macros and scripts are extracted, encoded text is decoded layer by layer, and script and shellcode behavior is recovered by emulation. Each analysis contributes indicators; their weights, together with the URL checks, sum to the score.

The analyses are described in two groups: those specific to one format (see [Format-specific analysis](#format-specific-analysis)) and those applied wherever their subject occurs (see [Cross-format analysis](#cross-format-analysis)).

### File-type identification and polyglot files

The type of a file is determined from its content, irrespective of its name. However, the applications that open files do not all rely on the first bytes: a PDF reader accepts the `%PDF` marker anywhere in the first 1,024 bytes, a ZIP file (and therefore an Office document) is read from the directory at its end, and the host for HTML applications (`mshta`) searches for script in any file it is given. A single file can therefore be two types at once, or one type behind the first bytes of another, and a scanner that relies on the first bytes analyzes the benign one (Jana & Shmatikov, 2012; Koch et al., 2022).

Such a file is analyzed as each type that it is, and the findings of every interpretation are reported, prefixed with the interpretation. `file_of_two_kinds` (weight 4) indicates that the file was analyzed as a second type; the evidence names the type.

| File | Interpretation |
|---|---|
| A PDF that begins as an RTF file, an email message, an HTML page, or a ZIP file begins | As that type and as a PDF. A file that begins as a ZIP file and contains no file is a PDF only |
| A PDF followed by an Office document or an archive | As a PDF and as a ZIP file, if the ZIP file ends where the file ends. A ZIP file that a PDF or an OLE file contains as one of its own parts is analyzed as that part |
| A shortcut followed by script, which the shortcut runs with `mshta` from its own file | As a shortcut and as an HTML application |
| A file named `.hta` with script after other bytes (e.g., the start of an image) | As an HTML application |
| An HTML page after a long comment or many empty lines, a page in UTF-16, or a page named `.htm` or `.html` that lacks the opening tags of a page | As an HTML page. Text in UTF-16 that begins with a byte order mark is read as text in every file type |

An archive whose first file is a PDF stored without compression is an archive and nothing else: the PDF is analyzed as a file of the archive.

## Format-specific analysis

### PDF files

```mermaid
flowchart LR
    A[PDF file] --> B[Names and keywords<br>counted in the bytes,<br>entropy]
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

| Element examined | Method |
|---|---|
| Names such as `/JS`, `/JavaScript`, `/OpenAction`, `/AA`, `/Launch`, `/EmbeddedFile`, `/XFA`, `/URI` | Counted in the bytes of the file without following its structure, so that a deliberately malformed file is counted like any other. A name obscured with `#xx` codes (e.g., `/J#61vaScript`) is counted under its plain spelling and reported as hidden. Bytes inside a stream count as a name only with text before or after them, as compressed and encrypted data produces short names such as `/JS` and `/AA` by chance |
| Entropy | Of the whole file, inside streams, and outside streams |
| Objects | Every `N G obj ... endobj` from the first byte to the last, without relying on the cross-reference table. Unreferenced objects are counted, taking into account the references made by objects inside object streams. If an object stream could not be read, they are not counted |
| Object streams | Decoded (Flate, LZW, ASCII85, ASCIIHex, run-length, also chained, with predictor-encoded rows restored) and searched |
| URIs | Objects with a `/URI` key, also inside object streams, and URLs written in hexadecimal digits. The URL checks are described below |
| JavaScript | The content under `/JS`, as a string or in a stream that is decoded. It is reported with its source and searched. The file is read here as a PDF reader reads it (see [PDF parser differentials](#pdf-parser-differentials)) |
| Links to click | The position of every link on its page is compared with the positions of the images on that page. The link to click covers half of an image or more, or a twentieth of its page |
| Pages, links, and text | The number of pages, the hosts to which the links lead, the size of the largest link, the number of links to other PDF files, and the text of the first two pages. These distinguish a lure from a document (see [Lure PDFs](#lure-pdfs)) |
| Actions | `/S /JavaScript`, `/Launch`, `/SubmitForm`, `/GoToR`, and others, and unusual action dictionaries |
| Structure | Data after the last `%%EOF` marker, `startxref` values outside the file, and a file with neither a cross-reference table nor a cross-reference stream. The number of `%%EOF` markers is reported and does not contribute to the score: a file saved again after a change has several |
| Encryption | The security handler, version, revision, key length, and permissions that the file states. A file that opens without a password, or with one that was given, is decrypted and read |

**URL checks.** URLs are checked for an IP address as host, user details that resemble a host or contain a password, punycode, a suspicious ending, three or more subdomains, a very long host, long tokens, and lure words. The first four add 2 each, once, irrespective of how many URLs exhibit them. The others add 1 for every URL that exhibits one if the file has 20 URLs or fewer, and 1 in total if it has more: a page with dozens of URLs contains long tokens and words such as `login` by chance. The maximum contribution of URLs is 6. The same checks are applied to the URLs of every other file type.

#### Features reported without weight

Some features are reported and do not contribute to the score, because benign files exhibit them more often than malicious files. They were measured on 2,500 malicious PDFs and 10,705 benign PDFs of two public sets (CIC-Trap4Phish 2025 and Govdocs1):

- **Several `%%EOF` markers**: 78% of the benign files and 2% of the malicious files.
- **Links**: 73% of the benign files and 14% of the malicious files. Where a link leads, and whether it covers an image or a large share of a page, is scored.
- **High entropy**: a file with compressed images exhibits it.
- **An action on open** adds nothing if the file has no script, no program to launch, no embedded file, no XFA form, and no hidden name: such an action can only display a location in the file or follow a link. 861 benign files have one, and 65 malicious files.
- **JBIG2 images, many unreferenced objects, and many object streams**: each is present in more than 50 benign files and in 5 malicious files or fewer.

#### PDF score weights

The weights were set from a count of each reason in 6,578 malicious PDFs and 10,707 benign PDFs (see [PDF score calibration](#pdf-score-calibration)).

- **The presence of JavaScript is counted once**, with 5. Previously it was counted under `/JavaScript`, under `/JS`, and for each action, so that JavaScript alone yielded 15 to 30 and every form with field scripts was `high`. What a script does is scored where the script is analyzed.
- **A script that runs when the file is opened** adds 6, and **a script that obfuscates its code** adds 4 to what the script checks contribute: of the benign PDFs one has such a script, and of the malicious PDFs 5,453.
- **An XFA form** adds 8 (703 malicious files, 2 benign), and **a structure that does not conform to the format** adds 8 to 10 (376 and 22).
- **Additional actions** add 1 and **an embedded file** adds 2: both are approximately as common in benign files as in malicious files.

#### PDF parser differentials

A PDF can be written such that the application that opens it finds a script and a program that scans it does not (Carmony et al., 2016; Ehteshamifar et al., 2019; Jana & Shmatikov, 2012). The file is not malformed for the reader: it uses what the format permits, or what a reader silently corrects. The table lists what is read as a PDF reader reads it. What remains unread is listed under [Limitations](#limitations).

| Construction | Interpretation |
|---|---|
| The key `/JS` or the name of a filter is written with `#xx` codes, or a comment stands between a key and its value, in the start of an object (`1 0 % x` `obj`), or between the names of a filter chain | Names are compared in their plain spelling and comments are skipped |
| A string contains `%`, `endobj`, `stream`, or the start of an object (`(5 0 obj)`) | A literal or hexadecimal string is read as one token. Its content starts and ends nothing |
| The filter, the list of filters, their parameters, or the length is a reference to another object | The reference is followed |
| The stream is written with predictor-encoded rows (`/Predictor` 2 or 10 to 15, with `/Columns`, `/Colors`, and `/BitsPerComponent`) | The rows are restored. This is done for script streams and embedded files as it is for object streams |
| A filter that changes nothing is in the chain (`/Crypt` with the name `/Identity`) | It is passed |
| The `/Length` is wrong, or the words `endstream` and `endobj` stand in the data | The length is used when `endstream` follows the data it gives. Otherwise the data ends at the first `endstream` that `endobj` follows |
| Blanks, or a line ending of another kind, follow the word `stream` | They are skipped |
| An object has no `endobj`, or the next object starts inside it | The object ends where the next one starts, or at the end of the file |
| An object number is used twice, with a benign object after the one with the script | Every object of that number is searched |
| The script follows tens of megabytes of a single byte, more than is decompressed | The stream is read with every run of a single byte truncated to 64 bytes, and the report states so under `analysis_notes` |

#### JavaScript in a PDF

The text of every script is taken from the string or the stream that `/JS` names and listed in the report under `document`, in `macros`, with the name `JavaScript in object N`. It is searched like a script file (see [Script files](#script-files)) and analyzed for obfuscation techniques (see [JavaScript obfuscation techniques](#javascript-obfuscation-techniques)). Text encoded in it is decoded, and the findings contribute to the score of the PDF with reasons that begin with `Inside the PDF:`. With `--extract` the scripts are saved.

**Scripts in forms.** A PDF with an XFA form keeps the scripts of the form in XML, in the streams that `/XFA` names, and not under `/JS`. Those streams are decoded, the text of every `<script>` in them is extracted, and it is listed and searched like the other JavaScript of the file.

**Code stored elsewhere.** A script may contain no code of its own and take it from an annotation (`getAnnots`, `syncAnnotScan`) or from the properties of the file (`this.info.Title`), where it is not found by examining the scripts. If a script that evaluates text (`eval`, `unescape`, `fromCharCode`, `new Function`) names one of these, the text of the annotations (`/Subj`, `/Contents`) or of the property is extracted and searched like a script. The indicator is `pdf_script_takes_text`, with a weight of 5.

#### Emulation of PDF scripts

The JavaScript of a malicious PDF is seldom written as it runs. It assembles its code from digits, from an annotation on a page, or from the title of the file, and runs it with `eval` under a name that it also constructs (`app['ev' + 'al']`). The scripts of a PDF are therefore executed in the internal interpreter (see [Script emulation](#script-emulation)), all together, as one script uses the functions of another. The interpreter contains nothing of the computer or of a PDF reader, and no script is passed to a reader.

The interpreter answers as Adobe Reader 9 on Windows would (`app.viewerVersion`, `viewerType`, `platform`, `language`, the count of `app.plugIns`, the `URL` of the file), because scripts inspect these before proceeding. `getAnnots` returns the texts of the annotations and `info.<name>` the properties that the file contains. `eval`, `unescape`, and a timer (`app.setTimeOut`) on an object of the reader are those of the language, and code scheduled to run later is run at once.

| Indicator | Weight | Meaning |
|---|---|---|
| `pdf_script_runs_built_code` | 4 | The scripts ran code that is present in no script as written. The code is added to the scripts of the report (`code that the scripts of the PDF put together and run`), saved with them on request, and searched like them for URLs and encoded text |
| `pdf_script_fills_memory` | 6 | The scripts produced more text than the interpreter permits (millions of characters). A script does this to place code where a fault of the reader will run it (heap spray). The script is told that memory is exhausted, as a real reader would tell it, and the run continues at its next statement |
| `pdf_script_exploited_call` | 6 | A function of the reader that has been used to compromise the reader is called, in a call of the run, in the assembled code, or in a script as written: `Collab.collectEmailInfo` (CVE-2007-5659), `Collab.getIcon` (CVE-2009-0927), `media.newPlayer` (CVE-2009-4324), `spell.customDictionaryOpen` (CVE-2009-1493), `printSeps` (CVE-2010-4091). `util.printf` is not in the list: forms use it |

The derivation and validation of these indicators are reported under [PDF script emulation results](#pdf-script-emulation-results).

#### Lure PDFs

Most PDFs that are sent or placed on the web for malicious purposes today contain no script and no program. They show an image (e.g., a button, a blurred document, a CAPTCHA) or a short letter about an account, and they contain a link. Their sole purpose is that the recipient follows the link (Stivala et al., 2023). The checks for scripts and exploits find nothing in such a file. What characterizes it is on its pages, and that is read: the number of pages, the hosts of the links, the position and size of each link, the images, and the text.

The text of the first two pages is read from the drawing commands, with the font tables (`/ToUnicode`), also inside the forms that a page draws. It is reported under `layout`.

**A file of one or two pages that has links is examined for four signals.**

| Signal | Definition |
|---|---|
| A link covers an image, or a large share of its page | A link covers half or more of an image, or a twentieth or more of its page. A link on a line of text covers less than a hundredth of the page |
| The text asks the recipient to act | A phrase such as "click here", "view document", "verify your", or "shared with you", in English and in a few forms of other languages. Words that are split with blanks or with zero-width characters are joined first. Counted if the links lead to three hosts or fewer |
| The file is little more than its link | The first pages show fewer than 600 characters of text, and the links lead to one or two hosts |
| The link leads through an intermediary | A link shortener (`bit.ly`, `ow.ly`, and others) or a service on which anyone can host a page at no cost (`web.core.windows.net`, `pages.dev`, `weebly.com`, and others) |

One signal adds 2 to the score, two add 5, three add 8, and four add 11; two signals are therefore `medium` and four are `high`. The reason in the report names the signals: `The file is made like a lure, 3 of 4 signs: a link covers a picture; the text asks the reader to act ("view document"); ...`. A file with two signals or more is assigned the technique T1204.001 (Malicious Link). In a longer file, a link over an image or over a large share of a page is reported as before and adds 2.

The links to click are identified with the same measures.

**Files made to be found by search engines.** Stivala et al. (2023) found that most clickbait PDFs are not sent by mail. They are placed on web sites in large numbers and found through search engines. Such a file shows a bait with a link on its first page, and has 13 to 30 links to other PDF files of its kind on other hosts, which raises all of them in search results (Stivala et al., 2024). A file whose first page has a link over an image or over a large share of the page, and that has 10 or more links to PDF files on 5 or more hosts, adds 5.

The validation of the lure signals is reported under [Lure PDF results](#lure-pdf-results).

#### Encrypted PDFs

Most encrypted PDFs that are sent open without a password: the encryption serves only to prevent scanners from reading the strings and streams. Such a file is decrypted with the empty user password and read like any other, as is a file whose password was given with `--password`. RC4 with 40 to 128 bits and AES with 128 and 256 bits (revisions 2 to 6 of the standard security handler) are decrypted. The report states in `encryption` whether the file was `opened`, and with which `password`.

#### Files embedded in a PDF

A PDF can carry other files, and a reader can be made to save or open them. Every embedded file is extracted from its stream and decoded, named by its file specification (`/UF` or `/F`), and listed in the report under `document` with its size, SHA-256, and type. A document among them is analyzed as it would be on its own, a file of an executable type is an indicator, and the findings contribute to the score of the PDF with reasons that begin with `Embedded file:` (or `Inside the PDF:` if the file has JavaScript as well). With `--extract` the files are saved. In an encrypted PDF that could not be opened, the embedded files are not read.

### RTF files

| Element examined | Method |
|---|---|
| Embedded objects | The data of every `\objdata` group is read, also when its hexadecimal digits are interleaved with control words, braces, line endings, or raw `\bin` bytes to obscure it. Readers differ in whether the digits in a group inside the object that starts with `\*` are data: the interpretation that yields an object is taken, and both are searched. The class of the object and its size are reported |
| Equation Editor | An object of the class `Equation`, or one that contains the class identifier of the Equation Editor, which the exploits of CVE-2017-11882 and CVE-2018-0802 use |
| Link objects | `OLE2Link` objects, which load content from a URL as the exploit of CVE-2017-0199 does, and objects that update automatically (`\objupdate`) |
| Packaged files | A file embedded with the Packager: its name, size, SHA-256, and what its first bytes show it to be (program, script, shortcut, and others) |
| Fields and templates | DDE fields, fields that include content from a URL, and a template that is loaded from a URL |
| Structure | A header that is not `{\rtf1`, and data after the end of the document |
| Hexadecimal digits and trailing data | A run of 64 or more hexadecimal digits outside the objects and images, and data after the end of the document, are examined as data: for encoded text, for a file, and for shellcode (see [Encoded text](#encoded-text) and [Shellcode](#shellcode)) |
| URLs | In the text and inside the objects, also as two-byte characters, with the same checks as for a PDF |

### Office Open XML files

A `.docx`, `.xlsx`, or `.pptx` file, and their macro, template, and add-in variants, is a ZIP file of XML parts. The ZIP file is parsed by the program itself, and the sizes that it states are not trusted. A document stored as a single XML file is read as well: a package with its parts in it (Flat OPC), and a Word 2003 XML file, whose macros are in an ActiveMime part. Word opens both irrespective of the file name.

| Element examined | Method |
|---|---|
| Macros | The VBA project is read as described under [VBA macros](#vba-macros). It is located by its content and not by its name: Office locates the part through the relationships, so it can be named `image1.png` (`disguised_part`). Excel 4.0 macro sheets, whose formulas are read as described under [Excel 4.0 macros](#excel-40-macros), and a ribbon that runs a macro when the file is loaded |
| External content | Relationships that point outside the file: a template that is loaded from a URL (template injection), a linked OLE object, an `mhtml:` link as in the exploit of CVE-2021-40444, links to handlers such as `ms-msdt:` as in the exploit of CVE-2022-30190, frames, and imported documents. A template or object on the user's own disk is not counted as a risk |
| File shares | An image, media file, or link that points to a file share, which sends the user's Windows credentials to that server |
| Fields and formulas | DDE fields in Word, also when the field is split over several runs, DDE links and DDE formulas in Excel, and fields that include content from a URL |
| Workbooks | Names that run when the workbook is opened (`Auto_Open` and others), hidden and very hidden sheets, links to other workbooks |
| Embedded content | ActiveX controls, embedded objects with their size and SHA-256, the Equation Editor, and what the first bytes of an embedded file show it to be |
| Presentations | A shape that starts a program when it is clicked or when the pointer moves over it (`ppaction://program`), with the program that the relationship names (`ppt_runs_program`). A shape that runs a macro (`ppt_runs_macro`), and an embedded object that is opened when the pointer moves over a shape (`ppt_opens_object`) |
| Settings shortcuts | An embedded `.SettingContent-ms` file, whose `DeepLink` names a command that Windows runs when the file is opened (`setting_content_command`). Such a file is also analyzed on its own |
| Nested documents | An RTF file, an OLE object, or another Office file inside the file is analyzed in the same manner, three levels deep, and the findings are reported with the name of the containing part |
| URLs | In all parts, excluding the URLs of the XML schemas, with the same checks as for a PDF |

#### ZIP parser differentials

A ZIP file lists its files twice: in a directory at its end, and with a header before the data of each file. The two lists can disagree, and programs differ in which they rely on (Jana & Shmatikov, 2012; You et al., 2025). A file can therefore be written such that a scanner sees a benign document and Office, or the program that unpacks an archive, sees another. Both lists are read, and every file that either of them contains is analyzed.

| Construction | Interpretation |
|---|---|
| Bytes precede the ZIP file, with the offsets in the directory adjusted or not, or the first bytes of the file are overwritten. Word offers to recover such a file, and phishing messages have carried documents damaged in this manner since 2024 (ANY.RUN, 2024) | The file is read from its end. A ZIP file is identified by its directory, not by its first bytes. Reported |
| Two ZIP files stand one after the other, or a file has no entry in the directory. One unpacking program shows the first archive, another the last | The files of the directory and the files located by their headers are all read. Reported |
| A name is listed twice, or the header at the data has another name than the directory | Both files are read. Reported |
| The end record counts fewer entries than the directory has, or the comment of the file contains a second end record | Every entry of the directory is taken, and the last end record that leads to a directory |
| Sizes are written after the data, or the headers give sizes of zero | The sizes are not needed: compressed data is read until it ends |
| Part names in capital letters or with `\` for `/`, a `[content_types].xml` in lowercase, folders of other names than `word`, `xl`, and `ppt` | Names are compared case-insensitively, and a ZIP file with a list of types and relationships is an Office document |
| The macros are in a part of another name | A part that is named as an image or as other data is read if it begins as an OLE file or an executable does. Reported as `disguised_part` |

| Indicator | Meaning |
|---|---|
| `archive_ambiguity` | The directory and the entries of the ZIP file disagree. The evidence states what differs. For an Office document also: the file does not begin as a ZIP file begins |
| `disguised_part` | A part is named as an image or as other data, and is an OLE file or an executable |
| `macros_in_xml_document` | Macros are in a document that is a single XML file (Flat OPC) |
| `activemime_object` | Macros are in an ActiveMime part of a Word 2003 XML file or of an MHTML document |

#### Binary workbooks

In an `.xlsb` file the workbook and its sheets are rows of binary records in place of XML. The following are read: the sheets and whether they are hidden, the defined names that start a macro, DDE links, the formulas of Excel 4.0 macro sheets, and the text of all cells, in which URLs are searched. The relationships, the VBA project, and the embedded files of such a file are read as in the other Office files.

### OLE files

A `.doc`, `.xls`, or `.ppt` file is an OLE file: a small file system of storages and streams. So are an Outlook message (`.msg`), a Windows Installer package, an Office file that is protected with a password, and the objects that are embedded in other documents. The container is parsed by the program itself, without relying on its tables.

| Element examined | Method |
|---|---|
| Macros | Every VBA project in the file, as described under [VBA macros](#vba-macros). In a presentation the project is extracted from the records in which it is stored |
| Workbooks | Excel 4.0 macro sheets and their formulas, hidden and very hidden sheets, names that run when the workbook is opened (`Auto_Open` and others, also in the short form in which Excel writes them), DDE links |
| Word documents | DDE fields and fields that include content from a URL, in single-byte or two-byte text |
| Objects | The class of every storage: Equation Editor, OLE link objects, and the classes that exploits use to load code from a URL (as in CVE-2017-0199 and CVE-2017-8759). Files embedded with the Packager, with name, size, and SHA-256. The target of a linked object |
| Protection | A file, document, or workbook that is protected with a password is reported. If the password is the one that Excel tries automatically, or one that was given with `--password`, the file is decrypted and read |
| Messages | Every attachment of an Outlook message with its name, size, SHA-256, and type. An attachment of an executable type is an indicator, and an attachment that is a document is analyzed. The words of the subject and the body are tried as the password of protected attachments, as for an email message |
| Nested documents | A stream that contains an RTF file, an Office file, or another OLE file is analyzed in the same manner |
| URLs | In all streams, as single bytes and as two-byte characters, and in the source of the macros |

#### Password-protected files

Excel opens a file that is encrypted with the password `VelvetSweatshop` without prompting for it. Files are sent in this form because the recipient notices nothing, while a scanner sees only encrypted bytes. That password is tried on every encrypted Office file, as are the passwords given with `--password`, since a message often names the password of its attachment.

| Indicator | Meaning |
|---|---|
| `default_password` | The file is encrypted with the password that Excel tries automatically. It was decrypted and read |
| `decrypted` | The file was decrypted with a password that was given, and read |
| `password_in_message` | The file was decrypted with a word of the message to which it is attached, and read |
| `encrypted` | The file is protected with a password that is not known. Its content was not read |

The following are decrypted: the current Office files, in the standard and the agile form of encryption (AES), and the workbook of the legacy Excel files (RC4 and RC4 CryptoAPI). The findings in the decrypted file are reported as for any other file, and with `--extract` the decrypted file is saved.

### Email messages and MHTML documents

An `.eml` file and an `.mht` file are text in the MIME format: header lines, and a body of parts. Word also opens an MHTML file that is named `.doc`.

| Element examined | Method |
|---|---|
| Parts | Parts inside parts and messages inside messages are followed, up to 50 deep and 10,000 parts. Base64, quoted-printable, and uuencode are decoded, as are file names in other character sets and text in UTF-16 and UTF-7. A message that can be interpreted in two ways is read in both (see [MIME parser differentials](#mime-parser-differentials)) |
| Text | The plain and the HTML text of the message is searched for URLs |
| Attachments | Every attachment with its name, size, SHA-256, and type. An attachment of an executable type is an indicator. An attachment that is a document, a PDF, or another message is analyzed |
| Passwords | The words of the subject and of the body are tried as the password of protected attachments (see [Passwords named in the message](#passwords-named-in-the-message)) |
| The HTML body | The HTML text of an email message is searched for what an attached page is searched for: a form that requests a password, a command for the recipient to paste and run, script. The page of an MHTML document, which was saved from the web, is searched only for URLs |
| HTML attachments | A page that assembles a file in the browser (HTML smuggling), requests a password, or writes itself from encoded text |
| ActiveMime | A part in the ActiveMime format, in which an MHTML document carries its macros, is decompressed and its macros are read |
| Sender | A `Reply-To` address in another domain than the `From` address |
| Header lines | The results of SPF, DKIM, and DMARC that the receiving server recorded, a display name that is an address of another domain, a sender domain in punycode, a `Return-Path` of another domain, and the address from which the message was first sent |

Header lines are written by the sender, apart from those that the servers of the recipient add on top. Of several `Authentication-Results` lines the first is read. Two domains count as one when their last two labels are the same.

| Indicator | Meaning |
|---|---|
| `authentication_failed` | SPF, DKIM, or DMARC failed (`Authentication-Results`, `Received-SPF`) |
| `authentication_weak` | A check ended in `softfail` or `permerror` |
| `authentication_results` | The other results, for the record. No weight |
| `display_name_address` | The name of the sender is written as an address of another domain, as in `"ceo@bank.example" <x@other.example>` |
| `sender_ambiguity` | The line that names the sender can be interpreted in more than one way (Shen et al., 2021): two `From` lines with different senders, more than one address in the line, an empty address before the address, a route before the address (`<@a.example,@b.example:user@c.example>`), a NUL character, a character that reverses the direction of the text, characters that are not displayed inside the name, or an address that is present only when an encoded word is decoded. The sender checks are made for one interpretation and a mail program may display another |
| `punycode_sender` | The domain of the sender has a label that starts with `xn--` |
| `return_path_differs` | The `Return-Path` is in another domain than `From`. Mailing services do this as well, so the weight is small |
| `reply_to_differs` | Replies go to another domain |
| `origin_address` | The address in the last `Received` line and in `X-Originating-IP`. No weight |
| `mime_ambiguity` | The message states two different things about one of its parts. The evidence states which |
| `message_not_read_in_full` | The message has more than 10,000 parts, or parts nested more than 50 deep. What lies beyond was not examined |

#### Concealed text in messages

A filter reads the text of a message, and a person reads what the mail program displays. Text that is in the HTML of a message and is kept from view is present for the filter alone (Betts et al., 2024). The HTML text of a message is read with its styles, and the text that is not displayed is extracted and assessed.

| Indicator | Meaning |
|---|---|
| `hidden_filler_text` | 500 characters or more of meaningless letters and digits are hidden: words of 30 letters and digits or more, which no language has. They make every copy of a message distinct, so that a filter that knows one copy does not know the next |
| `hidden_text` | 1,000 characters or more of other text are hidden: sentences from elsewhere that make the message resemble a benign letter to a filter, or the whole text of a message that displays an image. It can also be a part for another screen size, so the weight is low |
| `hidden_text_in_words` | Hidden text stands inside 3 words or more that are displayed (`pass<span style="font-size:0">q7</span>word`), or 10 or more zero-width characters stand between Latin letters. The recipient sees the word and a filter does not find it |

Text counts as hidden if it is in an element with `display:none`, `visibility:hidden`, the attribute `hidden`, `opacity:0`, a font of 2 points or less, a box of no height or width that clips its content, an indent or a position that moves it off the page, or the colour of its background. The style can be on the element or in a style sheet of the message, for a tag, a class, or an id. Rules for some screens only (`@media`) are not counted. A font of no size, a colour, and `visibility` are overridden by a nested element that sets its own. Text in the colour of its background is counted only where the message states the background.

A benign message hides text as well; therefore not every hidden text is reported. The preview line displayed next to the subject in the message list is hidden in the message and padded with zero-width characters: it is short, and the padding is not counted. Parts for small screens are hidden by rules for those screens.

The validation of these indicators is reported under [Concealed text results](#concealed-text-results).

#### MIME parser differentials

The rules for the parts of a message leave open what a program does with a message that violates them, and mail programs differ: one takes the first of two `Content-Type` lines and another the last. A message can therefore be written such that the scanner at the gateway sees a benign text and the mail program of the recipient displays an attachment (Zhang et al., 2024). The program does not choose one interpretation. It reads every part in each way that a mail program may read it, and it reports the ambiguity itself as `mime_ambiguity`, since a benign mail program does not write such a message. The indicator alone yields a score of 3, which is `low`.

| Construction | Interpretation |
|---|---|
| Two `Content-Type` lines that name different types | The line for a multipart part is taken, as there is more to find in that interpretation. Reported |
| Two `boundary` values, a boundary in pieces (`boundary*0`, `boundary*1`) or in the form for other character sets, a parenthesized comment in the line | The parts are divided at every boundary that is named. Two boundaries are reported |
| No boundary is named, or another one than the body has | The boundary is taken from the body: the first line that starts with `--` and occurs again. Reported |
| A boundary in the middle of a line, or text after the line that ends the parts and then more parts | A boundary counts only at the start of a line. Parts after the closing line are read |
| Two `Content-Transfer-Encoding` lines | The body is decoded as the line states that encodes it, and is also searched as it is. Reported |
| The encoding is written `"base64"`, `BASE64`, `base64 (comment)`, `base64; x=y`, or on the next line | The plain name is taken |
| Base64 with `=` in the middle, where one program stops and another reads on | Every piece is decoded |
| Quoted-printable with blanks after the `=` that joins two lines, and lines that end with a carriage return alone | Read as the lenient programs read it |
| A multipart part that is encoded as a whole in Base64, which the rules forbid | Decoded and divided. Reported |
| A line of blanks among the header lines of a part, which some programs take as the end of the header and some do not | A `Content-` line after it is still taken as a header line. Reported |
| A file written into the text in the uuencode form (`begin 644 name`) | Decoded and analyzed as an attachment |
| HTML text in UTF-16 or UTF-7, which is not readable as bytes | Converted to text and searched |

#### Passwords named in the message

A protected file is sent with its password in the text of the message, so that the recipient can open it and a scanner cannot. The words of the subject and of the body of a message (`.eml` and `.msg`) are therefore tried on its attachments:

- On the protected files of a ZIP archive every word is tried, the words that follow "password" (in several languages) first. Each word is tried as written and without the surrounding punctuation. The legacy encryption of ZIP files and AES with 128, 192, and 256 bits are opened.
- On protected Office files and PDFs only the words that follow "password" are tried, as each attempt is computationally expensive.

A file that opens is read like any other, and the indicator `password_in_message` (weight 4) names the password. The words of a message are tried on its own attachments only. With `--password` the same files are opened by a password that is given (`decrypted`).

### Windows shortcuts

A `.lnk` file names a program and its arguments. Shortcuts are sent in place of documents, alone or inside archives, messages, and OneNote sections. The target is read from the path on a disk or from the path with variables (`%windir%\...`), and the whole command line is reported.

| Indicator | Meaning |
|---|---|
| `lnk_runs_command` | The target is `cmd`, `powershell`, `mshta`, `wscript`, `rundll32`, `regsvr32`, or another program that runs what it is given on its command line |
| `lnk_loads_code` | The command line has a URL, a download command, or encoded text that is decoded and run |
| `lnk_hidden_arguments` | The command line is longer than the 260 characters Windows displays, or padded with blanks |
| `lnk_document_icon` | The shortcut displays the icon of a document and starts a command line |
| `lnk_data_after_end` | Data follows the end of the shortcut, from which the command line can read it |
| `lnk_window_minimized` | The window of the program is minimized |

### HTML pages, HTML applications, and SVG images

| Indicator | Meaning |
|---|---|
| `html_smuggling` | The page decodes data, makes a file of it (`new Blob`), and hands it to the browser as a URL or a download, which carries a file past scanners. Names that the page assembles from pieces to evade detection, as in `window["at" + "ob"]`, are resolved and counted |
| `html_packed_file` | A file is encoded into the text of the page as Base64. It is decoded, reported with its SHA-256, and analyzed |
| `credential_form` | The page requests a password |
| `login_page_alone` | A page that requests a password has fewer than 8 links: it is little more than the form. The login page of a site has its menus and its footers |
| `login_sent_to_script` | What is typed into a page that requests a password is sent to a PHP script |
| `login_names_service` | A page that requests a password has the name of a well-known service in its title (e.g., PayPal, Microsoft, DHL, a webmail provider). The genuine login page of such a service does not arrive as a file |
| `html_application` | The file is an HTML application (`<hta:application>`), which runs with the privileges of a program |
| `html_runs_program` | Script accesses an object that starts programs or writes files: `WScript.Shell`, `Shell.Application`, `Scripting.FileSystemObject`, `ADODB.Stream`, `winmgmts`, and others. `ActiveXObject` alone is counted only in an HTML application: legacy pages make their requests to the server with it |
| `svg_script` | An SVG image with script inside it. A page that has an image and a script next to each other is not counted |
| `html_obfuscation`, `html_redirect` | A page that writes itself from encoded text, or sends the browser on to another URL: a refresh with a URL, or the location of the window set to a URL that is written out or decoded. A page that only reads its location is not counted |
| `clipboard_lure` | The page fills the clipboard and instructs the recipient to press Windows+R and paste ("ClickFix", fake CAPTCHA pages), or fills it with a command |
| `paste_and_run_lure` | The page instructs the recipient to press Windows+R and paste, and nothing in it is observed to fill the clipboard |
| `clipboard_write` | The page writes to the clipboard. Many benign pages do, so this has a low weight |

The same checks are made for pages that are attached to a message or contained in another file. The inline scripts of a page are analyzed for obfuscation techniques (see [JavaScript obfuscation techniques](#javascript-obfuscation-techniques)). In a page these are reported and do not contribute to the score; in an HTML application they carry their weight.

The three `login_` indicators were selected by measurement (see [Login-page indicator results](#login-page-indicator-results)).

### Script files

A file with the extension `.js`, `.jse`, `.vbs`, `.vbe`, `.wsf`, `.wsh`, `.ps1`, `.psm1`, `.bat`, `.cmd`, `.sct`, or `.SettingContent-ms` whose content is text is read as a script (`file_type`: `script`), as is a script that is inside an archive, attached to a message, or embedded in a document. The script is searched as text. A JScript or JavaScript file is additionally executed in the internal interpreter (see [Script emulation](#script-emulation)); no script is ever passed to a script host or run on the computer.

| Indicator | Meaning |
|---|---|
| `script_runs_program` | The script starts a program or runs a command (`WScript.Shell`, `Shell.Application`, `Start-Process`, `Invoke-Expression`, `eval`, and others) |
| `script_downloads` | It retrieves content from the network (`MSXML2.XMLHTTP`, `Net.WebClient`, `Invoke-WebRequest`, `bitsadmin`, `certutil -urlcache`, and others) |
| `script_injects_code` | It names what is required to run code in memory (`VirtualAlloc`, `CreateThread`, `WriteProcessMemory`, loading an assembly from bytes) |
| `script_hides` | A command hides its window, bypasses the execution policy, or takes its script as encoded text (`-EncodedCommand`) |
| `script_obfuscation` | The script decodes or assembles what it then runs (`FromBase64String`, `fromCharCode`, `eval`, `Execute`, `StrReverse`, `-bxor`), or has a very long line |
| `script_persistence` | A `Run` key, a scheduled task, the startup folder |
| `script_machine_code` | Bytes written as `%u` text, as the scripts that prepare memory for an exploit do |
| `encoded_script` | The script is in the encoded form of the Windows Script Host (`#@~^`), which conceals its text. It is decoded, in a script file and wherever else it occurs (an HTML application, a Windows Script File), listed under `decoded` with the chain `encoded script`, and searched. The report states if the checksum of the script does not match what was decoded |

### OneNote sections

A file that is attached to a page of a `.one` section is stored whole inside it. Sections are sent with a script or program attached, under an image that asks the recipient to double-click.

| Element examined | Method |
|---|---|
| Attached files | Every file stored in the section is extracted. Images are set aside. Every other file is an indicator and is reported with its size, SHA-256, and type, and a program, script, or shortcut is an indicator of its own |
| Names | The names of attached files of an executable type (`.hta`, `.vbs`, `.js`, `.bat`, `.cmd`, `.ps1`, `.lnk`, `.exe`, and others), searched in the text of the section |
| Nested documents | An attached Office, RTF, or OLE file is analyzed in the same manner |
| URLs | In the whole section, as single bytes and as two-byte characters |

### Archives and disk images

Documents and programs are sent compressed, often with a password that the message provides, and in disk images, whose files Windows opens without the mark that they originated from the internet. A ZIP archive, a gzip file, and an ISO disk image are unpacked: every contained file is listed with its size, SHA-256, and type, and a contained document is analyzed as it would be on its own, with its findings reported under the name of the file. With `--extract` the files are saved.

| Indicator | Meaning |
|---|---|
| `disk_image` | The file is a disk image (ISO, VHD, VHDX) |
| `risky_file_inside` | A contained file is of an executable type, by its name |
| `misleading_name` | A name such as `invoice.pdf.exe`, or one with a long run of blanks before its extension |
| `encrypted_archive` | Files of a ZIP archive are protected with a password that is not known. Their names are still listed |
| `password_in_message` | The protected files open with a word of the message to which the archive is attached. They were decrypted and read |
| `decrypted` | The protected files open with a password that was given. They were decrypted and read |
| `starter_with_program` | A shortcut or script is packaged together with a program |
| `archive_ambiguity` | The directory and the entries of a ZIP archive disagree (see [ZIP parser differentials](#zip-parser-differentials)) |

A ZIP archive is read from its end and from its entries, so that files of a second archive in the same file, and files that the directory does not list, are analyzed as well.

The names of an ISO image are taken from its long-name (Joliet) list when it has one. RAR, 7-Zip, and Cabinet archives and VHD and VHDX images are identified as such and not unpacked.

## Cross-format analysis

### VBA macros

The source of every module is decompressed from the VBA project and included in the JSON report under `macros`, with its length and SHA-256. Modules without a line of their own, as every sheet of a workbook has one, are omitted. If the list of modules is corrupted or was altered to mislead, the source is located by how it begins.

| Indicator | What is searched in the source |
|---|---|
| `auto_run_macro` | A procedure that runs automatically: `AutoOpen`, `Document_Open`, `Workbook_Open`, `Auto_Close`, and others |
| `macro_runs_program` | `Shell`, `WScript.Shell`, `Shell.Application`, `Win32_Process`, `powershell`, `cmd /c`, `mshta`, `rundll32`, `regsvr32`, and others |
| `macro_downloads` | `URLDownloadToFile`, `XMLHTTP`, `WinHttpRequest`, `Net.WebClient`, `ADODB.Stream`, and others |
| `macro_injects_code` | `VirtualAlloc`, `WriteProcessMemory`, `CreateThread`, and the other Windows functions used to run code in memory |
| `macro_changes_security` | The macro security settings of Office in the registry |
| `macro_persistence` | The `Run` keys of the registry, the startup folder, `RegWrite` |
| `macro_obfuscation` | Text that is assembled from many `Chr` calls, reversed with `StrReverse`, or encoded in one long run of letters. Also 20 or more pieces of one or two characters that `Mid` extracts from a text at a position written as a number, and a procedure with `Sub` or `Function` in one line and its name in the next |
| `macro_calls_windows`, `macro_writes_file` | Declared functions of Windows libraries, and writing or copying files. These indicate little alone and have almost no weight |
| `vba_stomping` | Not searched in the source: the compiled form of the macros has strings, or calls of functions such as `Shell` and `CreateObject`, that their source does not have |

**Line continuations.** A line that ends in a space and an underscore continues in the next line. The source is searched with such lines joined, as Office reads them: `Private Sub _` with `Document_Open()` in the next line is an `auto_run_macro`. The Emotet documents of 2020 are written in this manner, to keep the name out of a search that reads the source line by line.

#### VBA stomping and p-code

Next to the source, a VBA project stores a compiled form of its macros (p-code), and Office runs the compiled form when the file is opened with the version that wrote it. A file whose source was replaced with a benign one, or emptied, still runs what was compiled (VBA stomping).

The compiled form of each module is disassembled into its instructions and compared with the source of the same module:

- Every quoted string that an instruction loads must be in the source.
- A function from a list of significant ones (`Shell`, `CreateObject`, `URLDownloadToFile`, `VirtualAlloc`, and others) that an instruction calls must be in the source.
- A source that has no statement must not have a compiled form that calls procedures.

If one of these does not hold, `vba_stomping` is reported with a weight of 7, and its evidence names the module and what only the compiled form has. The instructions of every module are then included in the JSON report under `pcode` of the macro, one source line after the other, in the format of the tool pcodedmp:

```text
Line #1:
	LitStr 0x0001 "w"
	Ld ActiveCell 
	MemSt FormulaR1C1 
```

The procedures, names, and strings of the compiled form are then searched as the source is, so that the other indicators of the table above are found in a stomped file as well, with `(compiled form)` in their evidence, and its URLs are added to those of the file. With `--pcode` the instructions are in the report for every file, and `--extract` saves them as `pcode_01_<module>.txt`.

Names other than those of the list are not compared with a source that has statements. Where a name is stored in the project depends on the version of Office that wrote the file, and for some versions the names of the instructions are read from the wrong location. A string is complete inside the instruction and cannot be misread in this way.

If the compiled form cannot be disassembled to its end, it is searched for a list of significant words that the source does not have (weight 5). A name that was deleted from the source can remain in the compiled form and be found by this.

### Excel 4.0 macros

An Excel 4.0 macro is a sheet of formulas. In `.xlsm` files the formulas are text; in `.xls` and `.xlsb` files they are rows of tokens. Both are read and reported as formulas, and the text in them is searched for URLs.

| Indicator | Functions |
|---|---|
| `xlm_runs_program` | `EXEC`, `CALL`, `REGISTER`: starting a program or calling a function of a Windows library |
| `xlm_writes_file` | `FOPEN`, `FWRITE`, `FWRITELN` |
| `xlm_obfuscation` | `FORMULA` and `FORMULA.FILL`, which write formulas while the macro runs, `GET.NOTE` and `EVALUATE`, and text assembled from `CHAR` calls |
| `xlm_checks_environment` | `GET.WORKSPACE`, `GET.CELL`, `GET.DOCUMENT`, `GET.WINDOW`, `GET.WORKBOOK`, which macros use to determine whether they are being analyzed. For `GET.WORKSPACE` the report states what is queried: the size of the window (13, 14), whether there is a mouse (19), whether the computer can play sounds (42), and others |
| `xlm_hides_sheet` | `WORKBOOK.HIDE`, `HIDE`: the macro hides a sheet or a window while it runs |
| `xlm_waits` | `ON.TIME`, `WAIT`: the macro waits, or sets a time at which it continues |
| `xlm_worked_out` | Not a function: what the macro constructs while it runs was resolved (see [Resolution of formulas](#resolution-of-formulas)). No weight |
| `xlm_followed` | Not a function: the macros were followed from their entry point, and that revealed what the formulas as written do not (see [Control-flow following](#control-flow-following)). No weight |

#### Resolution of formulas

A macro seldom contains its command as it is. It joins it from single characters (`CHAR(104)&CHAR(116)...`), takes pieces of it from cells of other sheets, and writes the formulas that do the work into the sheet with `FORMULA` while it runs. The cells of all sheets are read, with the shared strings and the defined names, and the formulas of the macro sheets are resolved from them:

- `CHAR`, `CODE`, `MID`, `LEFT`, `RIGHT`, `LEN`, `UPPER`, `LOWER`, `TRIM`, `REPT`, `SUBSTITUTE`, `REPLACE`, `CONCATENATE`, `T`, `N`, `VALUE`, `INT`, `ABS`, `ROUND`, `MOD`, `SUM`, `IF`, `NOT`, `&`, the arithmetic, and the comparisons are evaluated, as are the cells and the names that they are given.
- What `FORMULA`, `FORMULA.FILL`, `FORMULA.ARRAY`, and `SET.VALUE` write into a cell, and what `SET.NAME` assigns to a name, is recorded. A text that is written and starts with `=` is read as a formula, which may write another.
- A formula that reveals more once its pieces are substituted, and every formula that was written by another, is reported under `xlm_worked_out` with its cell, for example `Macro1 R6C1, written by Macro1 R4C1: CALL("urlmon","URLDownloadToFileA",...,"http://...")`. It is searched for the functions of the table above, for URLs, and with the checks for scripts, and listed under `decoded` with the chain `Excel 4.0 formulas`.

#### Control-flow following

Before the formulas are processed one by one, the macros are followed as Excel runs them (Ruaro et al., 2022; Yang et al., 2025). The entry point is the cell of a name that Excel runs automatically (`Auto_Open`, `Auto_Close`, `Auto_Activate`), or otherwise the first formula of each macro sheet. From there the formulas are taken down the column:

- `GOTO` goes to its cell, `RUN` runs the macro at its cell and returns at `RETURN`, and `HALT`, `CLOSE`, and `QUIT` end the path.
- `IF` with two or three arguments evaluates the argument that its condition selects. `IF` with one argument starts a block: with `ELSE.IF`, `ELSE`, and `END.IF` the branch whose condition holds is entered and the others are skipped.
- `FOR` ... `NEXT` and `WHILE` ... `NEXT` iterate as often as they state, with `BREAK` to leave. A text that a loop assembles one character at a time, each from a cell or from a text with a key removed, is therefore complete when the macro uses it.
- What `FORMULA`, `SET.VALUE`, and `SET.NAME` write is written at that step, and a formula that was written is evaluated when the macro reaches its cell.

Two measures are taken where a macro queries what the file does not state:

- **Queries about the system** receive the answer of an ordinary computer on which the file was opened by a person: `GET.WORKSPACE` returns a Windows system (1), a current Excel (2), a window of 1536 by 864 (13, 14), a mouse (19), sound (42), and no single-stepping (31), and `GET.WINDOW` a window that is displayed and maximized. A macro that ends when it detects an analysis environment continues here. `ISNUMBER(SEARCH(...))`, `AND`, `OR`, `MAX`, and `MIN` are evaluated for these queries. The queries are still reported under `xlm_checks_environment`.
- **Other queries** (the date, a file, a cell of the window) have no answer. If the path of the macro depends on the answer, both branches are followed, each from the same state, up to 24 times for one entry point. The path on which the most significant functions were reached and the most was written is the one that counts.

What was written on that path remains written, and the formulas are then processed as described above, which also reports formulas that lie off the path. A call of `EXEC`, `CALL`, `REGISTER`, `FOPEN`, and the like that was reached with other arguments than the cells yield in the end is reported as it was when it was reached, with `reached from` and the entry point. `xlm_followed` states for each entry point what following added, how many paths were tried, and whether answers about the system were used.

Nothing is run. Following stops after 200,000 steps over all paths, and a loop that extends a text without end is left. Outside of following, a function that queries the time, the window, a file, or the system has no result, and what depends on it remains as written.

### Text stored in worksheet cells

Some families of malicious workbooks store their URLs in the cells of a plain sheet and assemble them in a macro. Three such encodings are reversed, in `.xls`, `.xlsx`, `.xlsm`, and `.xlsb` files:

| Encoding | Reported as |
|---|---|
| Numbers that are character codes, along a row or down a column | `numbers in cells` |
| Numbers that state where in the text the character belongs whose code is the number of their row | `the rows of numbered cells` |
| A text whose letters are shifted by the digits of another text of the same sheet | `letters shifted by digits` |

A text recovered from numbers is reported only if it has a URL that starts with `http://` or `https://`, or the name of a program that runs commands, as any run of numbers yields some text. A text recovered from shifted letters is also reported if it names hosts with paths. The indicator is `cell_packed_text`, and the text is listed under `decoded`.

### Encoded text

Macros, scripts, and pages rarely contain their URL or command as it is. It is encoded, often several times: as Base64, as two-byte characters, compressed, as numbers, or in pieces that are joined when the code runs. The text of every file is searched for such encoding, and what is found is decoded layer by layer, at most 6 deep:

| Layer | What is decoded |
|---|---|
| Joined text | Pieces joined with `&` or `+`, also over several lines, and `Chr(104) & Chr(116)`, `ChrW`, `[char]104` |
| Resolved text | What a script constructs from its own constants (see [Constant folding](#constant-folding)) |
| Base64 | Also over several lines, and directly after other letters, as in the text of a form control |
| Hexadecimal digits and numbers | `68747470`, `0x68,0x74`, `\x68\x74`, `%u7468`, `String.fromCharCode(104,116)`, lists of numbers |
| Two-byte characters | UTF-16 text, as PowerShell accepts it with `-EncodedCommand` |
| Compressed data | gzip, zlib, and deflate |
| Single-byte XOR | Where the result is an executable, shellcode, or a known pattern |
| Other keys | A Windows executable under a repeating XOR key of 2 to 16 bytes, or under a key that is added to every byte |
| Encoded script | The encoded form of the Windows Script Host (`#@~^ ... ^#~@`) |
| Reversed text | A URL written backwards |

Every result is listed in the report under `decoded` with the layers it was under (`chain`, for example `Base64 > UTF-16` or `Base64 > gzip > XOR 0x23`), its size, SHA-256, and text, and is searched for URLs and with the checks for scripts. A file that results is listed with the embedded files and analyzed. With `--extract` the results are saved as `unpacked_01_<start of the SHA-256>.txt`.

| Indicator | Meaning |
|---|---|
| `packed_text` | Text was decoded. This has no weight by itself |
| `layered_packing` | Text was encoded in two or more layers |
| `hidden_url` | A URL is in the file only as encoded text. The names of formats that encoded images and documents contain (e.g., `http://www.w3.org/2000/svg`) are not counted. Neither is a URL that a script joins from a scheme and the remainder, as pages do to load the scripts of other sites over `http` or `https`: the remainder stands in the file in the clear |
| `packed_file` | A file was decoded from text |

### Constant folding

Scripts store a URL or a command in pieces and assemble it with more than `&` and `+`. What can be resolved from the text and the numbers in the script itself is resolved, in VBA and VBScript, JavaScript, PowerShell, and batch files (Kleymenov & Thabet, 2022; Mohanta & Saldanha, 2020):

- Names that were assigned a constant value, and text that is appended to them line by line.
- `Chr`, `Asc`, `Replace`, `StrReverse`, `Mid`, `Left`, `Right`, `Split`, `Join`, `Array`, and others in VBA and VBScript, also with arithmetic and `Xor`.
- `replace`, `split`, `join`, `reverse`, `substr`, `fromCharCode`, `unescape`, and the indices of a list in JavaScript.
- `-f`, `-join`, `-split`, `-replace`, `-bxor`, `[char]`, `[string]::Join`, names inside text, indices of a text, and backticks in PowerShell, together with the PowerShell constructs listed below.
- `%name%`, `%name:~2,3%`, `%name:a=b%`, `!name!`, names without a value, and carets in batch files.

In PowerShell, which scripts and macros use most to conceal a command, the following are resolved as well (Chai et al., 2022; Xiong et al., 2022):

- **A block for each item**: `... | % { [char]($_ -bxor 0x13) }` and `| ForEach-Object { ... }`, where the block is one expression with `$_`.
- **Loops**: `for (...; ...; ...) { }`, `foreach ($x in ...) { }`, and `while (...) { }` iterate as often as they state, if their condition compares two numbers (`-lt`, `-le`, `-gt`, `-ge`, `-eq`, `-ne`). A text that a loop assembles character by character is therefore complete.
- **Bytes**: `[Convert]::FromBase64String(...)` of a text that the script joins first, and `[Text.Encoding]::ASCII`, `UTF8`, `Unicode`, and `BigEndianUnicode` with `.GetString(...)` of bytes, also of bytes that a block has changed.
- **Layers**: a text that was resolved, or that stands in quote marks, and is itself a script that constructs a text (as the argument of `Invoke-Expression` is), is resolved in turn, three layers deep.
- **Characters of system-defined values**: `$ShellId[1]+$ShellId[13]+'x'`, `$env:ComSpec[4,24,25]-join''`, `$PSHome[4]+$PSHome[30]+'x'`, and the like spell `iex` without writing it. `$ShellId`, `$PSHome`, `$env:ComSpec`, `$env:Public`, `$env:windir`, `$env:SystemRoot`, and `$VerbosePreference` have the value they have on an ordinary Windows computer, unless the script assigns them another. If `iex` or `Invoke-Expression` results and is not in the script, that is reported as `script_obfuscation`.

This analysis resolves what stands in the text of a script and runs nothing; a JScript or JavaScript file is additionally executed in the internal interpreter (see [Script emulation](#script-emulation)). The result is reported with the chain `resolved text`, and only if it reveals a host, a command, or encoded text that the file does not show otherwise. A URL on a host that the file names in the clear is added to the URLs and is no indicator.

The following bounds apply. In VBA, VBScript, JavaScript, and batch files, loops, branches, and calls are not followed; in PowerShell, `if`, `switch`, functions, and what a command other than `ForEach-Object` does after a pipe are not. What depends on the system, apart from the names above, remains unknown. All loops of a script together iterate at most 200,000 times.

### JavaScript obfuscation techniques

An obfuscator leaves characteristic marks of its method. Each method is a technique, and a script is analyzed for each of them. This is done for JavaScript and JScript: in a script file, in the JavaScript of a PDF, in the inline scripts of a page (not those it loads from a URL), and in text that was decoded. The technique is named, not the tool that produced the script, and the evidence gives what was counted and an example.

| Indicator | Meaning |
|---|---|
| `js_made_names` | The names are generated by a program: numbers written as names (`_0x3fa2`), names of visually similar characters (`OO0O0`, `lI1lI`), or meaningless letters (nearly no vowels, or lowercase and capital letters that alternate repeatedly) in 35 of 100 names or more |
| `js_text_in_pieces` | Text is assembled from many small pieces: joins of two small texts (`"WScr" + "ipt.S" + "hell"`), text that is appended to piece by piece, names that are each assigned a small piece and then joined, functions that do nothing but return a small piece, or the name of a member of an object written in two pieces (`this["Activ" + "eXObject"]`) |
| `js_text_as_codes` | Text is written as the codes of its characters (`"\x57\x53\x63"`, `"\u0057"`, `"\127"`) in 3 of 10 texts or more. A code or two in a text is unremarkable |
| `js_text_from_table` | Text is stored in a table and retrieved by index: a name that is assigned a list of 30 items or more is read by index repeatedly (`words[12]`), text is requested by its index (`_0x2c1e(0x1f)`) in a script with such a list, a text is selected from a list written in place (`["a", "b", "c"][1]`), or text is joined from the elements of one table (`c[3] + c[17] + c[8]`) |
| `js_without_letters` | 9 of 10 tokens of the script are brackets, exclamation marks, and plus signs, as JSFuck writes a script |
| `js_members_as_text` | The members of objects are named as text in brackets (`window["document"]["body"]`) four times as often as with a dot, as obfuscators write them |
| `js_order_from_list` | The order of the steps is taken from a list of numbers (`"3\|1\|0\|2".split("\|")`), which is control-flow flattening |
| `js_numbers_as_sums` | Numbers are written as sums of other numbers (`(85129+759)/671`) |
| `js_runs_text_often` | `eval` or `Function` is named in many places |
| `js_unused_values` | Values that are not used stand between those that are (`("elevation", "encore", "eXObject")`, of which only the last counts) |
| `js_packed` | The script is for the most part one block of data that it decodes and runs: long lists that are a quarter of its tokens or more, or quoted text that is 6 of 10 characters or more, with `eval`, `Function`, or `fromCharCode` |
| `js_conditional_compilation` | Code is stored in a comment that only the script engine of Windows reads as code (`/*@cc_on ... @*/`). The short form that legacy pages use to distinguish Internet Explorer from other browsers is not counted |

**Tokenization.** The script is tokenized (names, strings, numbers, punctuation) and counts are made over the tokens, so that a word in a string or in a comment is not taken for code.

**Windowing.** Obfuscated code is often a small part of a large script (e.g., a few lines added to a library on a web site). A script of more than 3,000 tokens is read in windows of 2,000 tokens, each starting 1,000 tokens after the previous one, and a technique is reported if one window exhibits it, with the line where the window starts. Every count has a minimum number and a minimum share of the window, so that a long benign script does not reach it by its length. Of one script, 400,000 tokens are read.

**Decoded text.** Text that was decoded is often data and not a script, and data reads as meaningless names. It is analyzed for the techniques only if it has three signs of JavaScript or more.

**Language identification.** Whether a script is JavaScript is determined from its tokens. JavaScript has functions, `var`, braces after parentheses, and the like. A script in another language has names that stand side by side on a line (`Dim total`, `End Function`, `echo off`, `Write-Host "text"`), which JavaScript does not permit. A script with three times as much of the first as of the second is read as JavaScript, and is called a JScript or JavaScript file in the report, also when it names `CreateObject` or a PowerShell command as scripts in other languages do. Scripts in VBScript, PowerShell, and batch are not analyzed for these techniques.

**Provenance of the techniques.** The techniques and their names follow Moog et al. (2021), who distinguished ten techniques of obfuscation and minification in scripts of the web, and Zhou et al. (2026), who list twenty. Of these, the ones that leave marks in the tokens of a script are detected. Those of the scripts that are sent as attachments were added from the scripts themselves: text in pieces and in small functions, lists that are selected from in place, unused values, and conditional compilation. The marks are counted directly; the classifiers of the papers are not used.

**Weights.** A technique that benign scripts do not exhibit carries a high weight: unused values (8), text in pieces (7), conditional compilation (6). One that the scripts of benign web sites exhibit as well carries 1: generated names, members named as text, numbers as sums, the order of steps from a list. In a page the techniques are reported and do not contribute to the score; in an HTML application, which is run like a script file, they carry their weight. The measurements behind these decisions are reported under [JavaScript obfuscation results](#javascript-obfuscation-results).

### Script emulation

A dropper keeps its behavior out of its text: the name `WScript.Shell` and the URL from which it downloads are assembled by loops, by tables of characters, and by dozens of small functions, and only then run with `eval`. What is written in such a script names no program and no URL.

A JScript or JavaScript file is therefore executed in an interpreter internal to the tool (`src/interp.rs`). The interpreter parses the script into statements and evaluates them one by one: names and values, arithmetic, strings and lists and their methods, objects and `prototype`, functions and calls, `if`, loops, `switch`, `try`, conditional compilation (`/*@cc_on`), and text that is run as code (`eval`, `Function`, `execScript`), which is run in the same interpreter.

**Isolation.** The interpreter contains nothing of the computer. It has no file, no network, no registry, and no program to start. A name that is not of the language (`WScript`, `ActiveXObject`, `GetObject`, the objects of a browser) is an external object. A call of such an object is not performed: it is recorded with its arguments, and the answer is another external object. `new ActiveXObject("WScript.Shell")` returns an object with that name, so that `Run("cmd /c ...")` on it is recorded as `WScript.Shell.Run("cmd /c ...")`. The script is not passed to Windows Script Host, to a browser, or to any other program, and none of its instructions runs on the processor as code.

**Reporting.** What was recorded, and the text that was run as code, is then analyzed by the same checks that analyze a script file. Only what the script as written does not show is reported, with the location `what the script builds and asks for when it is run` in the evidence, and only what a script does (`script_runs_program`, `script_downloads`, `script_injects_code`, `script_hides`, `script_persistence`, `script_machine_code`): that code is assembled is determined from the script as written.

**Evasion of delays.** A dropper waits, and the interpreter does not. The clock of the interpreter starts at a fixed date and advances by one second each time the script queries the time, so that a wait reaches its end. A request that was sent counts as answered (`readyState` 4, `status` 200), so that the script proceeds to what it does with the answer. A loop that continues for as long as something external permits is left after 64 iterations, and a run that makes the same query 3,000 times, with nothing new in between, is ended.

**Bounds.** A run is bounded, so that no file can stall the scanner: 20,000,000 steps, in which a long string or a pattern costs steps by its length; 10 seconds; calls 48 deep; a string of 2 million characters; approximately 200 MB for all the strings, lists, and objects held at one time; 400 calls and 8 MB of code recorded. A script that produces a longer string, or holds more, is told that memory is exhausted, as a real script host tells it. A statement that cannot be parsed or that fails is skipped, and the run continues with the next.

**Scope.** Script files are run in this manner, including those in archives and attachments, as is the JavaScript of a PDF (see [Emulation of PDF scripts](#emulation-of-pdf-scripts)). The script of a page or an HTML application, VBScript, and PowerShell are not. The interpreter implements ECMAScript 3 as JScript has it and a little more; `let` and `const` are read as `var`, and classes, arrow functions, generators, template literals, `with`, and labels are not executed: a statement with one of them is skipped, with what follows it up to the next `;`.

The calibration and validation of the interpreter, and its cost, are reported under [Script emulation results](#script-emulation-results).

### QR codes

A QR code leads the recipient to a URL that is nowhere in the file as text (Ford & Berry, 2024; Yong et al., 2019). It is in an image, and the recipient opens it with a phone, which the protections of the computer and of the mail server do not observe. The images of a file are decoded, the QR codes in them are read, and their content is searched like the text of the file: a URL is among the URLs of the report and is checked like every other.

| Location | Images read |
|---|---|
| Email messages and MHTML documents | The images in the body of the message and the attached images |
| PDFs | The images of the file (`/Subtype /Image`): JPEG images, and images that are rows of samples in grey, in red, green, and blue, in four inks, with a colour table, or with one bit per sample, also with predictor-encoded rows (`/Predictor`) |
| Office Open XML files | The PNG, JPEG, GIF, and BMP images among the parts (`word/media/` and the like) |
| Everywhere else | An image that is embedded, attached, or decoded: in an RTF or OLE file, a OneNote section, an archive, a page |

| Indicator | Meaning |
|---|---|
| `qr_code_url` | A QR code leads to a URL. The evidence names the image and the URL. Weight 2: tickets, invoices, and advertisements have QR codes as well, so the URL counts for more than the code, and the URL checks are applied to it |
| `qr_code` | A QR code encodes something that is not a URL. No weight |
| `qr_code_drawn` | A QR code is not an image but is drawn (see below). Weight 3, added to that of the URL: a ticket or an invoice has its code as an image, and a code that is drawn is made to evade a search for images |

#### Drawn codes

Senders who know that images are searched for codes draw the code without an image. Three methods are read:

| Method | Where it is read |
|---|---|
| With block characters in text: `█` for a dark cell, or the half blocks `▀` and `▄` for two rows in one line, also written as `&#9608;` and the like | The plain text and the HTML bodies of messages, attached pages, HTML files |
| With the cells of a table, each cell with a dark or a light background (`bgcolor`, `background-color`, `background`, as `#000`, `#1a1a1a`, `black`, or `rgb(...)`) | The same pages |
| With rectangles that a page of a PDF fills: `x y w h re f` for each dark cell or run of cells, or a path of four corners, in black, grey, colour, or ink | The pages and forms (`/Subtype /Form`) of a PDF |

The cells are assembled, rendered as an image, and read like one. A table or a grid of rectangles that is not a code yields nothing.

A code is read if it is dark on light or light on dark, upright or rotated, alone or somewhere in a larger image. The images are decoded with the `image` crate and the codes are read with the `rqrr` crate.

### Shellcode

Data that is not a file of a known type is searched for what shellcode begins with or requires: code that locates its own address (`call`/`pop`, `fnstenv`), the lookup of the loaded modules through the process environment block (`fs:[0x30]`, `gs:[0x60]`), the start of common loaders, and long runs of `nop`. The search is made in one pass for the data as it is and under every single-byte XOR key.

| Indicator | Meaning |
|---|---|
| `shellcode` | Patterns of shellcode were found, with the offset and, if there is one, the XOR key; or code was found by emulation (see below) |
| `hidden_program` | A Windows executable is in the data under a key: an XOR key of 1 to 16 bytes, or a key that is added to every byte. The executable is identified by the stub text that every Windows executable has near its start, and is taken from its `MZ` header on |
| `shellcode_behavior` | Emulation of the shellcode revealed its behavior: the Windows functions it calls, or that it searches for the Windows libraries to resolve functions |

#### Detection by emulation

Shellcode that no pattern marks is found by its behavior (Polychronakis et al., 2010). Shellcode for Windows must locate the libraries of the process, and the method that works on every version is to read the process environment block through the thread segment. Where no pattern is found, the data is run from each location where such a read stands (`mov`, `add`, `xor`, or `push` with the prefix `FS`, from the address 0x30 or from an address in a register) and from each of the 16 bytes before it, which set the registers. A run counts if it reads the list of loaded libraries and then the names of the functions of a library, or calls a function. Bytes that are not code do not do that. The first 24 such locations of a block of data are tried. The results are reported under [Shellcode detection results](#shellcode-detection-results).

#### Behavioral emulation

When shellcode is found, it is run in an emulator internal to the tool (`src/emulate.rs`) to determine its behavior. The emulator is an interpreter of 32-bit x86: it has the registers and a few blocks of memory, and it performs one instruction by changing them. Nothing of the computer is used, no instruction of the file is run on the processor, and no function of Windows is called. The emulator starts from each location at which a pattern was found, on the bytes as they are and under the single-byte key with which the pattern was found.

The emulator has a list of the Windows libraries that a 32-bit process has, with the names of their functions, and the structures of Windows that a program reads to locate them (the process environment block and the module list). Shellcode that locates `kernel32` through the environment block, reads the export table, and resolves functions, by their name or by a checksum of their name, therefore reaches the functions of the emulator. A call to one is not performed; it is recorded with its arguments, and answered with a value that lets the code continue. The strings among the arguments (URLs, commands, file names) are added to the text of the file, so that URLs that appear only while the code runs are found.

A decoder stub that removes the key from the remainder of the shellcode is run as well: what it reveals in the bytes is subsequently searched for URLs, files, and further shellcode. A run stops at an instruction the emulator does not implement, at memory that is not mapped, when the code ends its own process, or after a set number of steps, so that a file can never make it run without end. Because the code is interpreted and not run on the processor, the effect of each step is computed, and the arguments of a call and the bytes a decoder reveals are obtained without the shellcode ever running on the computer.

## Similarity fingerprints

Files that were produced by the same author or the same kit have features in common that their hashes do not show (Saxe & Sanders, 2018). For every file the report lists such features as `fingerprints`, each normalized such that it is identical in every file that has it:

| Kind | Definition | Shared when |
|---|---|---|
| `macro` | The source of one macro module or script, without comments, in lowercase, with every string and every number omitted | The same code with other URLs, keys, or file names in it |
| `code_sketch` | A sketch of all macros and scripts of the file: 64 numbers that are derived from its sequences of five words | Code of which approximately nine tenths are the same: lines were added, removed, or changed |
| `embedded_file` | The SHA-256 of an embedded or attached file of 512 bytes or more | The same file is inside |
| `unpacked_text` | The SHA-256 of a text that was decoded | The same encoded script or command |
| `url` | A URL with a path, or on a host that is an IP address | The same URL |
| `author_and_creation` | The author and the time of creation that the file states | The files derive from one original file that was saved repeatedly |

What files of every origin share is omitted: the URLs of the Office and PDF formats and of certificate authorities, the home page of a site, the creation times that Office puts into every new file, and code of fewer than 40 words.

With `--batch-dir`, the files that share a fingerprint are grouped in the summary, under `similar_files`. Each group has its `files` and what is `shared`: the `kind`, the `value`, and the files that have it. A file is in a group if it shares something with one file of the group, not with all, so a group can be a chain. For code that is similar and not identical, each file is listed once with one file that it resembles.

A fingerprint indicates that files are similar, not that they are malicious: the forms of one company are a group as well. It does not contribute to the score. Its utility is to analyze one file of a group and thereby characterize the remainder, and to find the files of one sender that appear benign among those that were detected.

With `--iocs` the fingerprints are in the CSV file with the kind `fingerprint`, so that files of different runs can be compared by them.

## User-defined rules

With `--rules` the program matches rules that are written in a subset of the YARA language. A rule is matched against the file as it is, and against everything that was extracted from it: embedded and attached files, the source of macros and scripts, and text that was decoded or resolved. A rule for a URL or a command therefore also matches where a macro only constructs it at run time.

```
rule names_the_host : campaign {
    meta:
        description = "Names a host that is watched"
        weight = 9
    strings:
        $host = "one.example.test" nocase ascii wide
        $ole = { D0 CF 11 E0 [4-8] ?? 00 }
        $get = /certutil\s+-urlcache/i
    condition:
        $host or ($ole at 0 and $get)
}
```

A rule that matches is an indicator with the name `rule_<name>`, the `description` of its `meta`, and as evidence where it matched and the first offset of each string. It adds the `weight` of its `meta` to the score (0 to 20), or 5 if it states none. A `private` rule is not reported.

| Element | Supported |
|---|---|
| Strings | Text with `nocase`, `wide`, `ascii`, and `fullword`. Hex strings with `??`, nibble wildcards (`4?`, `?4`), jumps (`[4]`, `[2-6]`, `[2-]`), and alternatives (`( AA \| BB CC )`). Regular expressions with the flags `i` and `s`, and `nocase` and `fullword` |
| Conditions | `and`, `or`, `not`, parentheses, `$a`, `#a` with comparisons, `$a at N`, `$a in (N..M)`, `any`/`all`/`none`/a number `of them` or `of ($a, $b*)`, also with `in (N..M)`, `filesize` (with `KB`, `MB`), `uint8`/`uint16`/`uint32`/`int8`/`int16`/`int32` and their `be` forms, arithmetic, and the names of preceding rules |

**Unsupported constructs.** Everything else is refused when the rules are loaded, with the rule and the reason, and the program exits with code 2 before any file is read: modules and `import`, `include`, `global` rules, loops (`for`), the offsets and lengths of matches (`@a`, `!a`), the `xor`, `base64`, and `private` modifiers of strings, `wide` and `\b` in regular expressions, `matches` and `contains`, and sets of rules. No rule is taken to mean something that it does not state.

**Differences from YARA.** `filesize` is the size of what the rule is matched against, which for an embedded file is that file. At most 10,000 matches of a string are counted, and at most 64 MB of one piece of data are searched. An integer at an offset outside the data makes the comparison in which it stands not hold. Regular expressions are evaluated by a different engine than that of YARA, so an unusual pattern may match differently; rules should be tested before use.

## Evaluation

Every check was measured on files that are known to be malicious or benign (Roddie et al., 2023; Saha et al., 2024; Saxe & Sanders, 2018). This section reports the corpora, the protocol, and the results for each analysis. Throughout, *malicious* and *benign* denote the labels of the source corpora.

### Datasets

| Corpus | Content used | Source |
|---|---|---|
| CIC-Trap4Phish 2025 | Malicious and benign PDFs; phishing and benign HTML pages | Nejati et al. (2026) |
| Govdocs1 | Benign PDFs and HTML pages | Garfinkel et al. (2009) |
| Phishing pot | Phishing messages and the PDFs attached to them | Hidden (n.d.) |
| SpamAssassin public mail corpus | 2,750 benign and 1,396 spam messages of 2002 to 2005 | Apache SpamAssassin (n.d.) |
| javascript-malware-collection | Malicious script attachments of 2015 and 2016 | Petrak (n.d.) |
| Scripts of web sites | Scripts collected from web sites | Zhou et al. (2026) |
| Exploit Database shellcodes | 77 public shellcodes for 32-bit Windows | OffSec (n.d.) |
| InQuest collections | Document and Office macro samples | InQuest (n.d.-a, n.d.-b) |

### Protocol

Weights and thresholds were derived on a development partition and validated on a held-out partition that was evaluated once, after the weights were fixed. For the two emulation components, acceptance criteria were additionally fixed before the held-out partition was examined. Parser-differential handling was validated with benign test files constructed for each case (see [Parser-differential test files](#parser-differential-test-files)).

### PDF score calibration

The weights were set from a count of each reason in 6,578 malicious PDFs and 10,707 benign PDFs (CIC-Trap4Phish 2025 and Govdocs1). Each set was divided in two: the weights were selected on one half, and the other half was evaluated once, after the weights were fixed. The resultant weights are listed under [PDF score weights](#pdf-score-weights).

| Held-out half | Before | After |
|---|---|---|
| 3,306 malicious PDFs: `medium` or above | 3,253 (98.4%) | 3,288 (99.5%) |
| 3,306 malicious PDFs: `high` | 3,186 (96.4%) | 3,151 (95.3%) |
| 7,709 benign PDFs: `medium` or above | 551 (7.1%) | 513 (6.7%) |
| 7,709 benign PDFs: `high` | 313 (4.1%) | 53 (0.7%) |

The change is a trade-off: 35 fewer malicious files are `high`, and 260 fewer benign files. The malicious files that remain `medium` are predominantly files with JavaScript of which the scanner finds no text, and benign files of the same form are equally numerous. The malicious set consists predominantly of older files that use scripts, so the weights fit that class best.

### PDF script emulation results

The answers of the emulated reader, the three indicators, and their weights (see [Emulation of PDF scripts](#emulation-of-pdf-scripts)) were derived on one half of the 6,578 malicious PDFs and on 2,998 benign PDFs; in that half, 2,330 of 3,272 malicious files exhibit one of the three indicators and no benign file does.

The acceptance criteria were fixed before the other half was examined, once: no more than 3 benign files with one of the indicators and no more than 3 more at `medium` or above or at `high`; at least 60% of the malicious files with one of the indicators, and none fewer at `high` or at `medium` or above; no more than 1.25 times the processing time for benign files. All criteria were met:

| Held-out half, evaluated once | Before | After |
|---|---|---|
| 3,306 malicious PDFs: one of the three indicators | | 2,361 (71.4%) |
| 3,306 malicious PDFs: `pdf_script_runs_built_code` | | 1,942 |
| 3,306 malicious PDFs: `pdf_script_fills_memory` | | 512 |
| 3,306 malicious PDFs: `pdf_script_exploited_call` | | 430 |
| 3,306 malicious PDFs: `high` | 3,151 (95.3%) | 3,169 (95.9%) |
| 3,306 malicious PDFs: `medium` or above | 3,288 (99.5%) | 3,288 (99.5%) |
| 7,709 benign PDFs (457 with scripts): one of the three indicators | | 0 |
| 7,709 benign PDFs: `medium` or above, `high` | 513, 53 | 513, 53 |

**Interpretation.** The severity of few files changes, as 95% of these malicious PDFs were `high` before. The gain is in what the report shows: the code that ultimately runs, in 1,942 of 3,306 files, where previously only the code that decodes it was shown.

**Cost.** Processing the 6,578 malicious PDFs takes four times as long (184 s against 47 s, 2 workers); the benign PDFs take the same time within measurement error (218 s against 271 s for the 7,709).

**Threats to validity.** These malicious PDFs are old, most of them attacks on Adobe Reader 8 and 9; a contemporary PDF that is a lure with a link has no such script. The interpreter answers as one version of the reader and follows one path where a script has a path for each version. Where the run stops at the text that fills memory, the call that follows it in the same function is not reached, and is found only if its name is in the code. Of the 3,165 malicious files with scripts, 804 exhibit none of the three indicators. In those that were examined on the first half to determine why, the script takes its code from an annotation that is not collected, or derives its key from a date that it asks the reader to format (`util.printd`). The scripts of a page or of an HTML application are not run.

### Lure PDF results

The measures (see [Lure PDFs](#lure-pdfs)) were set on 28 PDFs that were attached to phishing messages (Hidden, n.d.), the malicious PDFs of Trap4Phish, and 2,998 of its benign PDFs, and then validated on 6,982 benign PDFs that had not been examined.

| Set | Files | Two signals or more | One signal |
|---|---|---|---|
| PDFs attached to phishing messages | 28 | 16 (57%) | 5 |
| Trap4Phish, malicious | 6,578 | 86 | 23 |
| Trap4Phish, benign, used to set the measures | 2,998 | 0 | 15 |
| Trap4Phish, benign, not previously examined | 6,982 | 1 | 31 |
| Govdocs1 | 726 | 0 | 1 |

Of the 28 attached PDFs none scored above `low` before, and 17 are `medium` now. Five of the 28 have no link at all. Of the malicious PDFs of Trap4Phish, 96% were `high` before, for their scripts and exploits. Of the 181 that were `low` or `informational`, 85 are `medium` or `high` now. The one benign file with two signals is a page of 599 characters with "click here" and one link.

**Links to click.** Previously, a link that lay anywhere over an image was a link to click, which made a link of every URL on a scanned page: 453 of the 10,706 benign PDFs had such a link, and 26 have one now. The 16 of the 28 attached PDFs that had one still have it.

**Search-engine lures.** No file of this kind was available: the raw files of the two studies (Stivala et al., 2023, 2024) are not public. The check was constructed from what the papers describe and exercised on files made for the tests, and one benign report of 10,706 exhibits it by chance.

### Login-page indicator results

Of 5,839 phishing pages and 10,253 benign pages of two public sets (CIC-Trap4Phish 2025 and Govdocs1), the measured prevalence of each feature was as follows.

| Feature | Phishing pages | Benign pages |
|---|---|---|
| A password field | 46% | 13% |
| A password field with fewer than 8 links (`login_page_alone`) | 16% | 0.5% |
| A password field submitted to a PHP script (`login_sent_to_script`) | 28% | 2.4% |
| A password field under the name of a well-known service (`login_names_service`) | 15% | 0.7% |

### Concealed text results

The checks (see [Concealed text in messages](#concealed-text-in-messages)) were developed on 2,500 phishing messages (Hidden, n.d.) and validated on 3,000 other messages of the same collection.

| 3,000 held-out phishing messages | Count |
|---|---|
| Hidden meaningless letters (`hidden_filler_text`) | 562, of which 558 with 50,000 characters or more |
| Other hidden text (`hidden_text`) | 153 |
| Split words (`hidden_text_in_words`) | 41 |
| One of the three | 738 |
| `low` or `informational`: before, after | 1,511, 1,338 |
| `high`: before, after | 259, 579 |

None of the three indicators is found in 332 templates for benign messages of eleven public collections, in 426 benign messages, or in 2,750 benign and 1,396 spam messages of 2002 to 2005 (Apache SpamAssassin, n.d.). The spam of those years concealed text predominantly with colours (Betts et al., 2024), and in smaller amounts than are counted here.

### Sender and MIME ambiguity results

**Sender ambiguity.** Of 3,000 phishing messages that were not previously examined, 44 have a sender line that can be interpreted in more than one way, nearly all with more than one address, and of 2,750 benign messages none (Apache SpamAssassin, n.d.).

**MIME ambiguity.** Of 426 benign messages, five have such an ambiguity: old messages and test messages that violate the rules. None of 2,500 phishing messages of recent years has one: the technique serves to pass an attachment through a gateway, which those messages did not require.

### JavaScript obfuscation results

The evaluation proceeded in two stages: detection of the techniques, and subsequent calibration of their weights. Figures reported for the first stage, and for the specificity measurements that follow it, predate the weight calibration unless stated otherwise.

#### Detection of the techniques

The checks were developed on a part of the files and then validated on files that were not previously examined.

- Of 3,989 malicious script attachments of 2016 (Petrak, n.d.) that were not previously examined, 3,937 exhibit a technique. 2,095 of them were `low` or `informational` before (53 of 100) and 240 are now (6 of 100), and 680 were `high` before and 2,062 are now.
- Of the 4,192 scripts of the same collection on which the checks were developed, 62 of 100 were `low` or `informational` before and 9 of 100 are now.
- Of 6,578 malicious PDFs, 2,645 have a script with one of the techniques, and of 10,707 benign PDFs none has.

The checks were also exercised on scripts that were obfuscated with known settings of the most widely used tools (javascript-obfuscator, JSFuck, terser, and UglifyJS), 200 library files for each setting. These files were used to develop the checks.

| Tool setting | Files of 200 with the indicator |
|---|---|
| Rename every identifier to a number | 179 with `js_made_names` |
| Split every string into pieces | 197 with `js_text_in_pieces` |
| Write every string as character codes | 198 with `js_text_as_codes` |
| Store the strings in a table (plain, as Base64, under RC4) | 164, 164, and 185 with `js_text_from_table` |
| Flatten the control flow | 94 with `js_order_from_list`: every file in which the tool flattened a block |
| Write numbers as sums | 85 with `js_numbers_as_sums`, of the 94 files that have 20 sums or more |
| The default settings of the tool, and those it designates medium and high obfuscation | 199, 199, and 199 with one technique or more |
| JSFuck (5 files) | 5 with `js_without_letters` |
| None: the files as written | 3 with one technique or more |
| Minification only (terser, UglifyJS) | 1 and 1 with one technique or more |

The other files of the control-flow and number settings are small: the tool found no block in them to flatten, or they have few numbers.

#### Calibration of the weights

The weights of the techniques were set afterwards from a count in 4,192 malicious script attachments and 5,468 benign scripts, and validated once on as many of each that were not previously examined.

| Held-out scripts | Before | After |
|---|---|---|
| 3,989 malicious: `medium` or above | 3,749 (94.0%) | 3,913 (98.1%) |
| 3,989 malicious: `high` | 2,062 (51.7%) | 3,242 (81.3%) |
| 5,528 benign: `medium` or above | 323 (5.8%) | 283 (5.1%) |
| 5,528 benign: `high` | 33 (0.6%) | 31 (0.6%) |

#### Specificity

The figures in this subsection predate the weight calibration.

**Obfuscation is not maliciousness.** Moog et al. (2021) found that benign sites transform their scripts as well, most of them to minify them, and that a transformed script is no indication of malicious intent. Of 2,996 files of benign libraries, 17 exhibit a technique, and of 113 libraries that were minified by a tool, 3. Of 4,000 scripts of benign web sites that were not previously examined (Zhou et al., 2026), 412 exhibit a technique: these sites obfuscate their scripts with the same tools. Of the 4,000, 287 are `medium` and 32 `high`, where 113 and 21 were before. A script file that is obfuscated in several ways is `medium` or `high` by that alone; whether it is malicious is determined by the other indicators and by reading it.

**In a page the techniques are reported and do not contribute to the score.** Of 2,913 benign web pages (Nejati et al., 2026), 75 contain a script with one of the techniques, and of 2,143 phishing pages, 75: the techniques do not discriminate between the two sufficiently to be scored. Of 671 older pages of government sites, 3 have one.

Of 2,000 scripts that the same data set collected from malicious web sites and that were not previously examined, 1,052 exhibit a technique. 680 were `low` or `informational` before and 505 are now, and 246 were `high` before and 681 are now. Many of these files are large benign scripts to which a small part was added, and a part that is not obfuscated in one of these ways leaves no mark of these kinds.

### Script emulation results

Prior to emulation, 1,895 of 3,989 held-out droppers showed that they start a program or download, and 2,094 showed nothing of their behavior.

The language support, the handling of delays, and the bounds of the interpreter (see [Script emulation](#script-emulation)) were developed on one half of the script attachments of Petrak (n.d.) (4,192 files) and on 4,000 benign scripts of web sites, 2,996 files of benign libraries, and 113 minified libraries.

The acceptance criteria were fixed before the other half was evaluated, once: at least 85% of the droppers show their behavior, none fewer at `high` or at `medium` or above, no more than 4 more benign scripts at `medium` or above and 2 at `high`, and no more than 1.5 times the processing time for benign scripts. All four were met:

| Held-out half, evaluated once | Before | After |
|---|---|---|
| 3,989 malicious: `script_runs_program` or `script_downloads` | 1,895 (47.5%) | 3,924 (98.4%) |
| 3,989 malicious: `high` | 3,242 (81.3%) | 3,892 (97.6%) |
| 3,989 malicious: `medium` or above | 3,913 (98.1%) | 3,976 (99.7%) |
| 4,000 benign scripts of web sites: `medium` or above | 280 (7.0%) | 280 (7.0%) |
| 4,000 benign scripts of web sites: `high` | 29 (0.7%) | 30 (0.8%) |
| Time for the 4,000 benign scripts, 2 workers | 105 s | 138 s |

On the development half, 4,046 of 4,192 droppers show their behavior (1,585 before) and 3,954 are `high` (2,667 before); the benign scripts retain their counts in every severity band. The two benign scripts of the held-out half to which the run adds a finding assemble `Microsoft.XMLHTTP` from pieces, as scripts for legacy browsers did; one of them moves from `medium` to `high`.

**Cost.** Processing a dropper takes approximately three and a half times as long: the 3,989 were processed in 425 s with 2 workers, and in 120 s before.

**Threats to validity.** All these droppers are from 2015 and 2016 and of few families, and both halves are of the same collection; the figures therefore indicate how well this class is emulated, not how a contemporary dropper fares. A script that queries the computer and proceeds only with the expected answer (the name of the computer, a file that must be present, the time zone, the content of what it downloads) follows the path to which the answers of the interpreter lead, which may not be the malicious path. What a download would contain is not known, so what a script does with it is observed only as calls.

### Shellcode detection results

Of 77 public shellcodes for 32-bit Windows (OffSec, n.d.), each placed between bytes that are not code, the patterns mark 12, and 31 are found by emulation (see [Detection by emulation](#detection-by-emulation)). 37 of the others jump to fixed addresses of one version of Windows and do not search for the libraries, so that nothing distinguishes them from other bytes.

In the bytes of 3,711 benign files (1.7 GB: documents, PDFs, pages, and scripts), read as if they were such data, emulation finds nothing. Of 6,578 malicious PDFs, one has shellcode in its script that no pattern marks: emulation finds it and shows that it downloads a program and starts it.

No set of documents with exploits was available; how many more such documents are found in practice was therefore not measured.

### Parser-differential test files

Each parser-differential case listed in the corresponding table was validated with a benign file constructed to exhibit it.

| Analysis | Test files | Note |
|---|---|---|
| [Polyglot files](#file-type-identification-and-polyglot-files) | 13 | Before the handling was implemented, every one of them concealed its script, macro, or form |
| [PDF parser differentials](#pdf-parser-differentials) | 106 | Each conceals a script in the manner of one table row |
| [RTF embedded objects](#rtf-files) | 29 | Each conceals a packaged script; each is read |
| [ZIP parser differentials](#zip-parser-differentials) | 29 | Before the handling was implemented, 11 of them concealed their macro or their script |
| [MIME parser differentials](#mime-parser-differentials) | 66 | Each conceals a page with a password form |

No copy of Office, of a PDF reader, or of a mail program was available: what those applications do with a file that violates the rules is taken from the cited papers, and the program reads every interpretation they describe.

## Limitations

The score is an aid for prioritizing files, not a verdict. **A low score does not demonstrate that a file is benign.** The specific limitations of each analysis follow.

### File types

- **Unsupported types.** A file that is none of the supported types is refused. A file is read as a PDF if it is named `.pdf` or has a mark of a PDF (`%PDF` near its start, `endobj`, or `startxref`).
- **Polyglot files.** A file is analyzed as a second type only in the cases listed under [File-type identification and polyglot files](#file-type-identification-and-polyglot-files). A file that is at once two types not listed there (e.g., an image with script that another program extracts from it) is analyzed as one type.
- **Reference applications.** No copy of Office, of a PDF reader, or of a mail program was available: what those applications do with a file that violates the rules is taken from the cited papers, and the program reads every interpretation they describe.

### PDF

- **Encrypted PDFs.** An encrypted PDF that requires a password that was not given is not decrypted. Its names and structure are examined as they are, the report states that it is encrypted, and the content of its strings and streams remains unseen. Its embedded files, JavaScript, and links are not read. PDFs that are encrypted with a certificate are not decrypted.
- **Streams.** Of the streams of a PDF, the object streams, the streams with JavaScript, the embedded files, and the drawing commands of pages are decoded. Other streams are not searched.
- **Stream sizes.** A decoded stream may have at most 16 MB, and all object streams of a file together 64 MB. A script stream that decompresses to more is read with its long runs of a single byte truncated, up to 1 GB of decompressed data, and only if its last filter is Flate. What was not read is listed in the report under `analysis_notes`.
- **Stream ends and image filters.** A stream with a wrong `/Length` whose compressed data contains the words `endstream` and `endobj` in succession by design is truncated there. Readers differ in where they end such a stream, and one interpretation is taken. The image filters (DCT, JPX, CCITT, JBIG2) are not decoded, so a script behind one of them is not read; a reader does not run such a script either.
- **Forms.** Of a form in a PDF the scripts are read. What the form displays, and images that are embedded in it, are not.
- **Lures.** What an image shows is not read. A lure whose words are all in its image, with more than one or two pages and links to several hosts, has no signal that is counted. A flyer or an invoice of one page with an image and one link has the signals of a lure: two signals are `medium` and no verdict. The lists of link shorteners and of free hosting services are short and become outdated. The text of a page is read with its font tables, and a font without a table whose codes are not the characters they display yields no text.
- **Links over images.** Only links with a URL (`/URI`) are compared with images. An image that is drawn in pieces, or a page that is one image with text drawn as lines, may not be distinguished from an ordinary page.

### Deobfuscation and emulation

- **Encoded text.** Encoded text is decoded only in the forms listed under [Encoded text](#encoded-text). Text that is encrypted with a longer key, or constructed by code that must run and is not one of the forms that are followed (e.g., a loop in VBA or JavaScript, or a PowerShell text that is protected with a key as a `SecureString`), remains unseen.
- **Emulation scope.** A JScript or JavaScript file and the JavaScript of a PDF are executed only in the interpreter described under [Script emulation](#script-emulation), with its bounds and with its own answers to what the script queries; other scripts are not run. Shellcode is run only in the emulator described under [Shellcode](#shellcode).
- **Scripts in pages.** Script in a page is searched as text and not run, so what it constructs at run time remains unseen.
- **Obfuscation techniques.** The techniques are detected for JavaScript and JScript only, and only those that leave marks in the tokens of the script. Dead code, anti-debugging and anti-deobfuscation checks, and names that were shortened by a tool are not detected: a script that was only minified has none of the marks. A tool that obfuscates in a way of its own, or with counts below the minimum, is not found. A script that mixes two languages may be read as the wrong one. The line that the evidence names is where a window of 2,000 tokens starts, not where the technique is.
- **Keyed executables.** An executable that is hidden under a key is found if the key is added to every byte or is a repeating XOR key of up to 16 bytes. A key that changes from byte to byte, or one that leaves some bytes unchanged, is not found.
- **Shellcode detection.** Shellcode is found by emulation only if it reads the process environment block in one of the listed forms, in the first 24 such locations of a block of data, and as it is: not under a key, and not if a decoder that no pattern marks must run first. Shellcode that jumps to fixed addresses is not found.
- **Shellcode emulator.** The emulator implements 32-bit x86 only, not 64-bit, and the common instructions, not the floating-point instructions beyond what shellcode uses to locate itself, nor those of later extensions (SSE and the like). It has a fixed list of Windows functions; a call to a function that is not in the list is recorded by the name the code requests but answered with a value only. It does not read or write files, access the network, or retain what a call changed on the computer, so code that proceeds only if a real file or a real answer is present stops early. A run is bounded in its steps, so a decoder that requires very many iterations may not finish.

### Macros and workbooks

- **VBA p-code.** The compiled form of a macro is disassembled into instructions, not decompiled into source, and it is not run. A stomped file is found if its compiled form has a string, or a call of a function of the list, that the source does not have. A source that was replaced with one that has all the same strings and calls is not found. For some versions of Office the names in the instructions are wrong; the strings are not. Forms and the execution cache that Office maintains (`__SRP_` streams) are not read.
- **Excel 4.0 macros.** Excel 4.0 macros are not run. They are followed through `GOTO`, `RUN`, `IF`, and loops from their entry point, with the answers of an ordinary computer to what they query about the system. A value with which the macro operates and that the file does not provide (the day of the month as a key, the content of a file, a number that the user types) is not guessed: a text that is decoded with it remains unseen, as SYMBEXCEL-style solving for such values is not performed. `FOR.CELL` loops, macros that are run by a name given as text, and functions that are not in the list are skipped, and of a range that is written to only the first cell is recorded. What depends on the notes of cells (`GET.NOTE`) remains unseen. In `.xlsb` files the formulas of macro sheets are read, and of other sheets the values that the cells held when the file was saved.
- **Text in worksheet cells.** Such text is found only if it is stored in one of the three listed encodings. URLs that a text of shifted letters yields without their scheme (`host/path`) are in the report as text and not among the URLs.
- **Legacy Office files.** In the legacy Word, Excel, and PowerPoint files the text is searched as bytes. Their structure is read only as far as the tables under [OLE files](#ole-files) state.
- **OneNote.** Of a OneNote section only the attached files and the text are read, not the structure of its pages. Notebooks that are packaged into one file (`.onepkg`) are not read.

### Email

- **MIME interpretations.** A message that violates the rules is read in the ways listed under [MIME parser differentials](#mime-parser-differentials). A mail program may read it in yet another way, and what only that interpretation shows remains unseen.
- **Concealed text.** Text that a message hides is found by the listed styles. A style sheet rule with a longer selector (`div.a > p`), a style that a mail program takes from elsewhere, and text that is hidden behind an image or made unreadable in another way are not followed. No set of contemporary benign messages with their HTML is public, so the benign side was measured on templates and on old mail: how many benign newsletters hide 1,000 characters or more is not known, and `hidden_text` has a low weight for that reason.
- **Sender line.** The sender line is read for the listed constructions. The constructions of Shen et al. (2021) that require the servers (what was stated when the message was handed over, what a forwarding service signs) cannot be observed in a file. An address with two `@` is not counted.
- **Authentication.** SPF, DKIM, and DMARC are not verified by the program: it reports the results that the receiving server recorded in the header lines, and a message without those lines is not assessed. The HTML text of an Outlook message (`.msg`) is searched only for URLs.

### QR code reading

- **Unread codes.** QR codes are read from images, and from the three listed methods of drawing them. Not read is a code that a page draws with coloured `div` or `span` boxes or with styles that are named by a class, one that is light boxes on one dark box, one that a PDF draws with curves, with a pattern, or under a transform of its own for each box, a code in an SVG image, and an image in a PDF that is encoded as fax data (CCITT), JBIG2, or JPEG 2000, or a WebP, TIFF, or EMF image.
- **Bounds.** An image with a side of more than 6,000 pixels is not read, and of a PDF the first 60 images and of an Office file the first 40. Codes other than QR codes (Aztec, Data Matrix) are not read.

### Archives and encryption

- **Protected files.** A file that is protected with a password that is not known is reported as such and not read. The following are decrypted: the current Office files, the workbook stream of the legacy Excel files, PDFs, and the files of ZIP archives; the legacy Word and PowerPoint files and other archives are not.
- **Archive passwords.** Files in a ZIP archive that are protected with a password are read only if the password was given or is a word of the message to which the archive is attached. A password that the message shows in an image, or assembles from a hint, is not found.
- **Archive formats.** RAR, 7-Zip, and Cabinet archives and VHD and VHDX images are not unpacked. Of an ISO image the ISO 9660 and Joliet lists of files are read, not a UDF list alone. At most 1,000 files and 128 MB are read from one archive.
- **ZIP variants.** A ZIP file of more than 4 GB (ZIP64), entries that are compressed by a method other than Deflate, and multi-volume archives are not read.

## Development

```bash
cargo fmt --check
cargo clippy --all-targets
cargo test
```

### Source layout

| Area | Files |
|---|---|
| Options, scoring, reports | `src/main.rs` |
| PDF | `src/keywords.rs` (names, keywords, entropy, readable text), `src/objects.rs` (objects, object streams, URIs, JavaScript, encryption), `src/pdfcrypt.rs` (decryption), `src/links.rs` (links over images), `src/filters.rs` (stream decoders) |
| RTF | `src/rtf.rs` |
| Office Open XML | `src/zip.rs`, `src/ooxml.rs`, `src/xlsb.rs` |
| OLE | `src/cfb.rs`, `src/ole.rs`, `src/crypt.rs` (decryption) |
| VBA macros | `src/vba.rs`, `src/pcode.rs` (compiled form) |
| Excel 4.0 macros | `src/xlm.rs` (formulas), `src/cells.rs` (what the macros construct, and text in worksheet cells) |
| OneNote | `src/onenote.rs` |
| Email and MHTML | `src/mime.rs`, `src/conceal.rs` (concealed text) |
| Shortcuts | `src/lnk.rs` |
| HTML | `src/html.rs` |
| Scripts | `src/script.rs`, `src/obfuscation.rs` (obfuscation techniques), `src/fold.rs` (constant folding), `src/interp.rs` (JScript interpreter) |
| Encoded text | `src/decode.rs` |
| Shellcode | `src/shellcode.rs` (detection), `src/emulate.rs` (emulation) |
| Archives and disk images | `src/archive.rs` |
| QR codes | `src/qr.rs` |
| User-defined rules | `src/rules.rs` |
| MITRE ATT&CK techniques | `src/attack.rs` |
| Similarity fingerprints | `src/similar.rs` |
| Shared by all documents other than PDFs | `src/document.rs` (indicators, embedded files) |

### Tests

`tests/cli.rs` runs the program on files that it constructs itself. The test data were produced as follows:

- The encrypted PDFs in `tests/data` are benign single-page files that were encrypted with another program (pypdf), so that the decryption is verified against an independent implementation.
- `tests/data/pcode_project.bin` is the VBA project of a benign workbook from the test files of Apache POI (Apache License 2.0), which Excel compiled.
- The images `tests/data/qr_*` are QR codes that were generated for these tests with the Python package `qrcode`.

No malware samples are in this repository.

## License

The program is under the MIT license, except `src/pcode.rs`. That file is a translation of parts of [pcodedmp](https://github.com/bontchev/pcodedmp) by Vesselin Bontchev and is under the GNU General Public License, version 3 or later (see `LICENSE-GPL-3.0`). A program that is built with that file, as every build from this repository is, can be distributed only under the terms of the GNU General Public License.

## References

The techniques of this program were taken from the books and papers below, and from the public tools and data that are named with them. The table states the source of each technique. What is written in this document about how a check is kept precise is this program's own.

| Technique | Source |
|---|---|
| Constant folding in scripts | Kleymenov and Thabet (2022, Chapter 10); Mohanta and Saldanha (2020, Chapter 20); Tiepolo and Sorensen (2026, Chapter 9) |
| Actions in PowerPoint files, `.SettingContent-ms` files, encoded scripts (`.vbe`, `.jse`) | Kleymenov and Thabet (2022, Chapter 10) |
| Scripts in XFA forms of a PDF, and code stored in annotations | Kleymenov and Thabet (2022, Chapter 8); Ligh et al. (2010, Chapter 6) |
| The password of an archive that the message names, pages that fill the clipboard (ClickFix), HTML smuggling | Tiepolo and Sorensen (2026, Chapters 8 and 9) |
| Executables hidden with XOR and ADD keys, and the emulation of shellcode | Ligh et al. (2010, Chapter 6) |
| Shellcode detection by emulation | Polychronakis et al. (2010) |
| Rules in a subset of the YARA language | Ligh et al. (2010, Chapter 3); Tiepolo and Sorensen (2026, Chapter 9) |
| The compiled form of VBA macros (p-code) and VBA stomping | Kleymenov and Thabet (2022, Chapter 10); Bontchev (n.d.) |
| Similarity fingerprints | Saxe and Sanders (2018, Chapter 5) |
| MITRE ATT&CK techniques on the indicators | MITRE Corporation (n.d.) |
| MIME parser differentials | Zhang et al. (2024) |
| ZIP parser differentials, and documents with a damaged start | ANY.RUN (2024); Jana and Shmatikov (2012); You et al. (2025) |
| Polyglot files | Jana and Shmatikov (2012); Koch et al. (2022) |
| The signals of a lure PDF, and of one made to be found by search engines | Stivala et al. (2023, 2024) |
| JavaScript obfuscation techniques | Moog et al. (2021); Zhou et al. (2026) |
| Concealed text in messages | Betts et al. (2024) |
| Sender ambiguity | Shen et al. (2021) |
| PDF parser differentials, and testing the program with files that a reader and a scanner interpret differently | Carmony et al. (2016); Ehteshamifar et al. (2019); Jana and Shmatikov (2012) |
| Control-flow following of Excel 4.0 macros | Ruaro et al. (2022); Yang et al. (2025) |
| Loops, bytes, and layers in PowerShell | Chai et al. (2022); Xiong et al. (2022) |
| QR codes in images, messages, and PDFs | Ford and Berry (2024); Yong et al. (2019) |
| Measuring every check on files that are known to be malicious or benign | Roddie et al. (2023, Chapter 11); Saha et al. (2024); Saxe and Sanders (2018, Chapter 7) |
| The files on which the checks were measured | Garfinkel et al. (2009); Hidden (n.d.); InQuest (n.d.-a, n.d.-b); Nejati et al. (2026); Petrak (n.d.); Zhou et al. (2026); Apache SpamAssassin (n.d.); OffSec (n.d.) |

ANY.RUN. (2024, December). *Zero-day attack uses corrupted files to bypass detection: Technical analysis*. https://any.run/cybersecurity-blog/corrupted-files-attack/

Apache SpamAssassin. (n.d.). *SpamAssassin public mail corpus* [Data set]. Apache Software Foundation. https://spamassassin.apache.org/old/publiccorpus/

Betts, L., Biddle, R., Lottridge, D., & Russello, G. (2024). *Exploring content concealment in email*. arXiv. https://arxiv.org/abs/2410.11169

Bontchev, V. (n.d.). *pcodedmp: A VBA p-code disassembler* [Computer software]. GitHub. https://github.com/bontchev/pcodedmp

Carmony, C., Zhang, M., Hu, X., Bhaskar, A. V., & Yin, H. (2016). Extract me if you can: Abusing PDF parsers in malware detectors. In *Proceedings of the 23rd Annual Network and Distributed System Security Symposium (NDSS 2016)*. Internet Society. https://www.cs.ucr.edu/~heng/pubs/pdfmalware_ndss16.pdf

Chai, H., Ying, L., Duan, H., & Zha, D. (2022). Invoke-Deobfuscation: AST-based and semantics-preserving deobfuscation for PowerShell scripts. In *2022 52nd Annual IEEE/IFIP International Conference on Dependable Systems and Networks (DSN)* (pp. 295–306). IEEE. https://doi.org/10.1109/DSN53405.2022.00039

Ehteshamifar, S., Barresi, A., Gross, T. R., & Pradel, M. (2019). *Easy to fool? Testing the anti-evasion capabilities of PDF malware scanners*. arXiv. https://arxiv.org/abs/1901.05674

Ford, J., & Berry, H. S. (2024). Feasibility of machine learning-enhanced detection for QR code images in email-based threats. In *2024 Cyber Awareness and Research Symposium (CARS)* (pp. 1–9). IEEE. https://doi.org/10.1109/CARS61786.2024.10778732

Garfinkel, S., Farrell, P., Roussev, V., & Dinolt, G. (2009). Bringing science to digital forensics with standardized forensic corpora. *Digital Investigation, 6*(Suppl.), S2–S11. https://doi.org/10.1016/j.diin.2009.06.016

Hidden, C. (n.d.). *Phishing pot* [Data set]. GitHub. https://github.com/rf-peixoto/phishing_pot

InQuest. (n.d.-a). *malware-samples* [Data set]. GitHub. https://github.com/InQuest/malware-samples

InQuest. (n.d.-b). *microsoft-office-macro-clustering* [Data set]. GitHub. https://github.com/InQuest/microsoft-office-macro-clustering

Jana, S., & Shmatikov, V. (2012). Abusing file processing in malware detectors for fun and profit. In *2012 IEEE Symposium on Security and Privacy* (pp. 80–94). IEEE. https://doi.org/10.1109/SP.2012.15

Kleymenov, A., & Thabet, A. (2022). *Mastering malware analysis: A malware analyst's practical guide to combating malicious software, APT, cybercrime, and IoT attacks* (2nd ed.). Packt Publishing.

Koch, L., Oesch, S., Adkisson, M., Erwin, S., Weber, B., & Chaulagain, A. (2022). Toward the detection of polyglot files. In *Proceedings of the 15th Workshop on Cyber Security Experimentation and Test (CSET '22)* (pp. 120–128). Association for Computing Machinery. https://arxiv.org/abs/2203.07561

Ligh, M. H., Adair, S., Hartstein, B., & Richard, M. (2010). *Malware analyst's cookbook and DVD: Tools and techniques for fighting malicious code*. Wiley.

MITRE Corporation. (n.d.). *MITRE ATT&CK*. https://attack.mitre.org/

Mohanta, A., & Saldanha, A. (2020). *Malware analysis and detection engineering: A comprehensive approach to detect and analyze modern malware*. Apress. https://doi.org/10.1007/978-1-4842-6193-4

Moog, M., Demmel, M., Backes, M., & Fass, A. (2021). Statically detecting JavaScript obfuscation and minification techniques in the wild. In *2021 51st Annual IEEE/IFIP International Conference on Dependable Systems and Networks (DSN)*. IEEE. https://doi.org/10.1109/DSN48987.2021.00065

Nejati, F., Rabbani, M., Eskandarian, M., Mirani, M., Piya, G., Opushnyev, I., Ghorbani, A. A., & Dadkhah, S. (2026). *CIC-Trap4Phish: A unified multi-format dataset for phishing and quishing attachment detection*. arXiv. https://doi.org/10.48550/arXiv.2602.09015

OffSec. (n.d.). *Exploit Database: Shellcodes* [Data set]. https://www.exploit-db.com/shellcodes

Petrak, H. (n.d.). *javascript-malware-collection* [Data set]. GitHub. https://github.com/HynekPetrak/javascript-malware-collection

Polychronakis, M., Anagnostakis, K. G., & Markatos, E. P. (2010). Comprehensive shellcode detection using runtime heuristics. In *Proceedings of the 26th Annual Computer Security Applications Conference (ACSAC '10)* (pp. 287–296). Association for Computing Machinery. https://doi.org/10.1145/1920261.1920305

Roddie, M., Deyalsingh, J., & Katz, G. J. (2023). *Practical threat detection engineering: A hands-on guide to planning, developing, and validating detection capabilities*. Packt Publishing.

Ruaro, N., Pagani, F., Ortolani, S., Kruegel, C., & Vigna, G. (2022). SYMBEXCEL: Automated analysis and understanding of malicious Excel 4.0 macros. In *2022 IEEE Symposium on Security and Privacy (SP)* (pp. 1066–1081). IEEE. https://doi.org/10.1109/SP46214.2022.9833765

Saha, A., Blasco, J., & Lindorfer, M. (2024). Exploring the malicious document threat landscape: Towards a systematic approach to detection and analysis. In *2024 IEEE European Symposium on Security and Privacy Workshops (EuroS&PW)* (pp. 533–544). IEEE. https://doi.org/10.1109/EuroSPW61312.2024.00065

Saxe, J., & Sanders, H. (2018). *Malware data science: Attack detection and attribution*. No Starch Press.

Shen, K., Wang, C., Guo, M., Zheng, X., Lu, C., Liu, B., Zhao, Y., Hao, S., Duan, H., Pan, Q., & Yang, M. (2021). Weak links in authentication chains: A large-scale analysis of email sender spoofing attacks. In *30th USENIX Security Symposium (USENIX Security 21)*. USENIX Association. https://www.usenix.org/conference/usenixsecurity21/presentation/shen-kaiwen

Stivala, G., Abdelnabi, S., Mengascini, A., Graziano, M., Fritz, M., & Pellegrino, G. (2023). From attachments to SEO: Click here to learn more about clickbait PDFs! In *Proceedings of the Annual Computer Security Applications Conference (ACSAC '23)*. Association for Computing Machinery. https://arxiv.org/abs/2308.01273

Stivala, G., De Stefano, G., Mengascini, A., Graziano, M., & Pellegrino, G. (2024). Uncovering the role of support infrastructure in clickbait PDF campaigns. In *2024 IEEE European Symposium on Security and Privacy (EuroS&P)*. IEEE. https://arxiv.org/abs/2408.06133

Tiepolo, G., & Sorensen, D. (2026). *Advanced cyber threat intelligence and hunting: Detect APTs and zero-day attacks using CTI, behavioral analytics, and AI techniques*. Packt Publishing.

Xiong, C., Li, Z., Chen, Y., Zhu, T., Wang, J., Yang, H., & Ruan, W. (2022). Generic, efficient, and effective deobfuscation and semantic-aware attack detection for PowerShell scripts. *Frontiers of Information Technology & Electronic Engineering, 23*(3), 361–381. https://doi.org/10.1631/FITEE.2000436

Yang, X., Chen, Y., Chen, C., Yao, D., Li, C., Zhou, Y., Wang, C., Ouyang, Z., & Peng, G. (2025). XLM4Detector: Multistage deobfuscation and semantic-driven Excel 4.0 macro malware detection. *IEEE Internet of Things Journal, 12*(16), 33271–33292. https://doi.org/10.1109/JIOT.2025.3574724

Yong, K. S. C., Chiew, K. L., & Tan, C. L. (2019). A survey of the QR code phishing: The current attacks and countermeasures. In *2019 7th International Conference on Smart Computing & Communications (ICSCC)* (pp. 1–5). IEEE. https://doi.org/10.1109/ICSCC.2019.8843688

You, Y., Chen, J., Wang, Q., & Duan, H. (2025). My ZIP isn't your ZIP: Identifying and exploiting semantic gaps between ZIP parsers. In *Proceedings of the 34th USENIX Security Symposium*. USENIX Association. https://www.usenix.org/conference/usenixsecurity25/presentation/you

Zhang, J., Chen, J., Wang, Q., Zhang, H., Wang, C., Zhuge, J., & Duan, H. (2024). Inbox invasion: Exploiting MIME ambiguities to evade email attachment detectors. In *Proceedings of the 2024 ACM SIGSAC Conference on Computer and Communications Security* (pp. 467–481). Association for Computing Machinery. https://doi.org/10.1145/3658644.3670386

Zhou, D., Ying, L., Chai, H., & Wang, D. (2026). From obfuscated to obvious: A comprehensive JavaScript deobfuscation tool for security analysis. In *Network and Distributed System Security (NDSS) Symposium 2026*. Internet Society. https://doi.org/10.14722/ndss.2026.242198
