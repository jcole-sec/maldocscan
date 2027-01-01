# maldocscan

Fast static triage tool for malicious documents, written in Rust. It reads PDF, RTF, and Office files (`.doc`, `.xls`, `.ppt`, `.docx`, `.docm`, `.xlsx`, `.xlsm`, `.pptx` and their variants), Outlook messages (`.msg`), email files (`.eml`), MHTML documents (`.mht`), OneNote sections (`.one`), Windows shortcuts (`.lnk`), HTML pages (`.html`, `.hta`, `.svg`) and script files (`.js`, `.vbs`, `.ps1`, `.bat`, `.wsf` and others), it looks into ZIP archives, gzip files and ISO disk images, it extracts the VBA macros of Office files and the JavaScript of PDFs, and it unpacks text that is packed in layers.

Up to version 0.1.1 the program was named `pdf_malware_analyzer`.

The application builds on Linux, Windows and macOS with no additional component install needed. Up to version 0.1.1 it ran `pdfid.py`, `pdf-parser.py`, `peepdf`, `qpdf` and `strings`, and so needed a system such as REMnux where those are installed.

## What It Does

- Scans PDF, RTF, Office, email, MHTML, OneNote, shortcut, HTML and script files, and the files inside archives and disk images, for suspicious indicators and exploit-related patterns
- Extracts the source of VBA macros and the JavaScript of PDFs and reports what they do, and saves macros and embedded files on request
- Unpacks text that is packed in layers (Base64, hex digits, character codes, gzip, XOR with one byte), works out what scripts build from their constants, decodes encoded scripts (`.vbe`, `.jse`), reports each layer, and searches what comes out for URLs, files and shellcode
- Opens protected archives and documents with the password that the message names
- Works out what Excel 4.0 macros build from their cells while they run, and finds addresses that are kept in the cells of a sheet as numbers or as shifted letters
- Names the link of a PDF that the reader is meant to click, and reads PDFs that are encrypted but open without a password
- Reads the QR codes in the pictures of messages, PDFs and Office files, and checks the addresses they lead to
- Names the techniques of MITRE ATT&CK that its indicators stand for, and lists what a file says about itself (author, template, times)
- Matches rules of your own, in a part of the YARA language, also against what was unpacked
- Looks into documents that are inside documents
- Tells the kind of a file from its content, whatever its name says
- Produces risk scoring and severity (`informational`, `low`, `medium`, `high`)
- Generates JSON and text reports
- Supports single-file and parallel batch scanning

The files are only read. Nothing in them is run or opened in a viewer.

## How

```mermaid
flowchart LR
    A[File] --> B{Kind, told from<br>the content}
    B --> C[PDF]
    B --> D[RTF]
    B --> E[Office Open XML<br>docx, xlsx, pptx]
    B --> F[OLE<br>doc, xls, ppt, msg]
    B --> G[OneNote]
    B --> M[Email and MHTML<br>eml, mht]
    M --> H
    H --> M
    H --> C
    M --> J
    D --> H[Objects, files and<br>documents inside]
    E --> H
    F --> H
    G --> H
    H --> D
    H --> E
    H --> F
    E --> I[VBA macros]
    F --> I
    C --> J[Indicators, URLs,<br>score and severity]
    D --> J
    E --> J
    F --> J
    G --> J
    I --> J
    J --> K[JSON and text report]
```

### A file of two kinds

The kind of a file is told from its content, whatever it is named. But the programs that open files do not all go by the first bytes: a PDF reader takes the mark `%PDF` anywhere in the first 1,024 bytes, a ZIP file and so an Office document is read from the directory at its end, and the program that runs HTML applications (`mshta`) looks for script in any file it is given. One file can so be two kinds at once, or one kind behind the first bytes of another, and a scanner that goes by the first bytes reads the harmless one (Jana & Shmatikov, 2012; Koch et al., 2022). Such a file is read as each kind that it is, and what every reading finds is reported, with the reading named before it. Each line of the table was tested with harmless files, 13 in all. Before this was done, every one of them hid its script, macro or form.

| What a file is | How it is read |
|---|---|
| A PDF that starts as an RTF file, an email message, a page or a ZIP file starts | As that kind and as a PDF. What starts as a ZIP file and holds no file is a PDF only |
| A PDF with an Office document or an archive after it | As a PDF and as a ZIP file, if the ZIP file ends where the file ends. A ZIP file that a PDF or an OLE file holds as one of its own parts is read as that part |
| A shortcut with script after it, which the shortcut runs with `mshta` from its own file | As a shortcut and as an HTML application |
| A file that is named `.hta` and has script after other bytes, such as the start of a picture | As an HTML application |
| A page after a long comment or many empty lines, a page in UTF-16, a page without the tags a page starts with that is named `.htm` or `.html` | As a page. Text in UTF-16 that starts with a byte order mark is read as the text it is, in every kind of file |

`file_of_two_kinds` (4) says that the file was read as a second kind, and the evidence says as which. An archive whose first file is a PDF that is stored without packing is an archive and nothing else: the PDF is read as a file of the archive.

### PDF files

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
| Names such as `/JS`, `/JavaScript`, `/OpenAction`, `/AA`, `/Launch`, `/EmbeddedFile`, `/XFA`, `/URI` | Counted in the bytes of the file, without following its structure, so a file that is broken on purpose is counted like any other. A name hidden behind `#xx` codes, as in `/J#61vaScript`, is counted under its plain spelling and reported as hidden. Bytes inside a stream count as a name only with text before or after them, as packed and encrypted data spells short names such as `/JS` and `/AA` by chance |
| Entropy | Of the whole file, inside streams and outside streams |
| Objects | Every `N G obj ... endobj` from the first byte to the last, without trusting the cross-reference table. Objects that nothing refers to are counted, with the references that the objects inside object streams make. If an object stream could not be read, they are not counted |
| Object streams | Decoded (Flate, LZW, ASCII85, ASCIIHex, run-length, also in a chain, with rows that are written as differences put back) and searched |
| URIs | Objects with a `/URI` key, also inside object streams, and addresses that are written in hex digits. URLs are checked for an IP address as host, user details that look like a host or hold a password, punycode, a suspicious ending, three or more subdomains, a very long host, long tokens and lure words. The first four add 2 each, once, however many addresses have them. The others add 1 for every address that has one if the file has 20 addresses or fewer, and 1 together if it has more: a page with dozens of addresses has long tokens and words like `login` among them by chance. The most that URLs add is 6 |
| JavaScript | What stands under `/JS`, as a string or in a stream that is decoded. It is reported with its source and searched. The file is read here as a reader reads it, see below |
| Links to click | The place of every link on its page is compared with the places of the pictures on that page. The link to click covers half of a picture or more, or a twentieth of its page |
| Pages, links and text | How many pages the file has, which hosts its links lead to, how large the largest link is, how many links lead to other PDF files, and the text of the first two pages. This tells a lure from a document, see below |
| Actions | `/S /JavaScript`, `/Launch`, `/SubmitForm`, `/GoToR` and others, and action dictionaries that are unusual |
| Structure | Data after the last `%%EOF` marker, `startxref` values outside the file, and a file with neither a cross-reference table nor a cross-reference stream. The number of `%%EOF` markers is in the report and adds nothing to the score: a file that was saved again after a change has several |
| Encryption | The security handler, version, revision, key length and permissions that the file states. A file that opens without a password, or with one that was given, is decrypted and read |

#### What an ordinary PDF has as well

Some things are in the report and add nothing to the score, because ordinary files have them more often than harmful ones. They were measured on 2,500 malicious PDFs and 10,705 ordinary ones of two public sets (CIC-Trap4Phish 2025 and Govdocs1):

- **Several `%%EOF` markers**: 78% of the ordinary files, 2% of the malicious ones
- **Links**: 73% of the ordinary files, 14% of the malicious ones. What a link leads to, and whether it covers a picture or much of a page, is scored
- **High entropy**: a file with compressed pictures has it
- **An action on open** adds nothing if the file has no script, no program to start, no embedded file, no form of the XFA kind and no hidden name: such an action can only show a place in the file or follow a link. 861 ordinary files have one, and 65 harmful ones
- **JBIG2 pictures, many objects that nothing refers to, and many object streams**: each is in more than 50 ordinary files and in 5 harmful ones or fewer

#### How the weights of the PDF score were set

The weights were set from a count of each reason in 6,578 PDFs that do harm and 10,707 ordinary ones (CIC-Trap4Phish 2025 and Govdocs1). Each set was split in two: the weights were chosen on one half, and the other half was read once, after the weights were fixed.

- **That a file has JavaScript is counted once**, with 5. Before, it was counted under `/JavaScript`, under `/JS` and for each action, so that JavaScript alone gave 15 to 30 and every form with scripts for its fields was high. What a script does is scored where the script is read
- **A script that runs when the file is opened** adds 6, and **a script that hides its code** adds 4 to what the script checks give: of the ordinary PDFs one has such a script, and of the harmful ones 5,453
- **A form of the XFA kind** adds 8 (703 harmful files, 2 ordinary), and **a structure that is not as the format says** adds 8 to 10 (376 and 22)
- **Additional actions** add 1 and **an embedded file** adds 2: both are about as common in ordinary files as in harmful ones

| The half that was not used to set the weights | Before | After |
|---|---|---|
| 3,306 PDFs that do harm: medium or above | 3,253 (98.4%) | 3,288 (99.5%) |
| 3,306 PDFs that do harm: high | 3,186 (96.4%) | 3,151 (95.3%) |
| 7,709 ordinary PDFs: medium or above | 551 (7.1%) | 513 (6.7%) |
| 7,709 ordinary PDFs: high | 313 (4.1%) | 53 (0.7%) |

The change is a trade: 35 harmful files fewer are high, and 260 ordinary files fewer. The harmful files that stay medium are mostly files with JavaScript of which the scanner finds no text, and ordinary files of the same shape are as many. The harmful set is for the most part older files that use scripts, so the weights fit that kind best.

#### A file that a reader reads in another way than a scanner

A PDF can be written so that the program that opens it finds a script and a program that scans it does not (Carmony et al., 2016; Ehteshamifar et al., 2019; Jana & Shmatikov, 2012). The file is not broken for the reader: it uses what the format allows, or what a reader puts right without a word. The table lists what is read as a reader reads it. Each line was tested with a harmless file that hides a script in that way, 106 files in all.

| What a file does | How it is read |
|---|---|
| The key `/JS` or the name of a filter is written with `#xx` codes, or a comment stands between a key and its value, in the start of an object (`1 0 % x` `obj`) or between the names of a filter chain | Names are compared in their plain spelling and comments are passed over |
| A text holds `%`, `endobj`, `stream` or the start of an object (`(5 0 obj)`) | A text in brackets or in hex digits is read as one piece. What is inside it starts and ends nothing |
| The filter, the list of filters, their parameters or the length is a reference to another object | The reference is followed |
| The stream is written with rows of differences (`/Predictor` 2 or 10 to 15, with `/Columns`, `/Colors` and `/BitsPerComponent`) | The rows are put back. This is done for script streams and embedded files as it is for object streams |
| A filter that changes nothing is in the chain (`/Crypt` with the name `/Identity`) | It is passed |
| The `/Length` is wrong, or the words `endstream` and `endobj` stand in the data | The length is used when `endstream` follows the data it gives. Otherwise the data ends at the first `endstream` that `endobj` follows |
| Blanks, or a line end of another kind, stand after the word `stream` | They are passed over |
| An object has no `endobj`, or the next object starts inside it | The object ends where the next one starts, or at the end of the file |
| An object number is used twice, with a harmless object after the one with the script | Every object of that number is searched |
| The script stands after tens of megabytes of one byte, more than is unpacked | The stream is read with every run of one byte cut to 64 bytes, and the report says so under `analysis_notes` |

What is still not read is in Limits.

#### JavaScript in a PDF

The text of every script is taken from the string or the stream that `/JS` names and listed in the report under `document`, in `macros`, with the name `JavaScript in object N`. It is searched like a script file (see below) and read for the techniques that hide its code (see What hides the code of a script), text that is packed in it is unpacked, and what is found adds to the score of the PDF with reasons that start with `Inside the PDF:`. With `--extract` the scripts are saved.

#### Scripts in forms, and code that is kept elsewhere

A PDF with a form in the XFA format keeps the scripts of the form in XML, in the streams that `/XFA` names, and not under `/JS`. Those streams are decoded, the text of every `<script>` in them is taken out, and it is listed and searched like the other JavaScript of the file.

A script may hold no code of its own and take it from an annotation (`getAnnots`, `syncAnnotScan`) or from the properties of the file (`this.info.Title`), where it is not found by looking at the scripts. If a script that runs text (`eval`, `unescape`, `fromCharCode`, `new Function`) names one of these, the text of the annotations (`/Subj`, `/Contents`) or of the property is taken out and searched like a script. The indicator is `pdf_script_takes_text`, with a weight of 5.

#### What the scripts of a PDF do when they are run

The JavaScript of a harmful PDF is seldom written as it runs. It puts its code together from digits, from a note on a page or from the title of the file, and runs it with `eval` under a name that it builds as well (`app['ev' + 'al']`). So the scripts of a PDF are carried out in the machine for scripts (see [What a script does when it is run](#what-a-script-does-when-it-is-run)), all together, as one script uses the functions of another. Nothing of the computer or of a PDF reader is in that machine, and no script is given to a reader.

The machine answers as Adobe Reader 9 on Windows would (`app.viewerVersion`, `viewerType`, `platform`, `language`, the count of `app.plugIns`, the `URL` of the file), because scripts look at these before they go on. `getAnnots` gives the texts of the annotations and `info.<name>` the properties that the file holds. `eval`, `unescape` and a timer (`app.setTimeOut`) on a thing of the reader are those of the language, and code that is set to run later is run at once.

| Indicator | Weight | What it says |
|---|---|---|
| `pdf_script_runs_built_code` | 4 | The scripts ran code that is in no script as it is written. The code is added to the scripts of the report (`code that the scripts of the PDF put together and run`), saved with them on request, and searched like them for addresses and packed text |
| `pdf_script_fills_memory` | 6 | The scripts made more text than the machine has room for, millions of characters. A script does this to put code where a fault of the reader will run it (heap spray). The script is told that memory is full, as a real reader would tell it, and the run goes on at its next statement |
| `pdf_script_exploited_call` | 6 | A function of the reader that was used to take the reader over is called, in a call of the run, in the code that was put together, or in a script as written: `Collab.collectEmailInfo` (CVE-2007-5659), `Collab.getIcon` (CVE-2009-0927), `media.newPlayer` (CVE-2009-4324), `spell.customDictionaryOpen` (CVE-2009-1493), `printSeps` (CVE-2010-4091). `util.printf` is not in the list: forms use it |

What the reader is made to answer, the three indicators and their weights were worked out on one half of the 6,578 harmful PDFs and on 2,998 ordinary ones; in that half 2,330 of 3,272 harmful files show one of the three and no ordinary file does. The bar was set before the other half was looked at, once: no more than 3 ordinary files with one of the indicators and no more than 3 more at medium or above or at high; at least 60% of the harmful files with one of them, and none fewer at high or at medium or above; no more than 1.25 times the time for ordinary files. All were met:

| Kept apart, read once | Before | After |
|---|---|---|
| 3,306 harmful PDFs: one of the three indicators | | 2,361 (71.4%) |
| 3,306 harmful PDFs: code that was put together | | 1,942 |
| 3,306 harmful PDFs: fills memory | | 512 |
| 3,306 harmful PDFs: a call that was attacked | | 430 |
| 3,306 harmful PDFs: high | 3,151 (95.3%) | 3,169 (95.9%) |
| 3,306 harmful PDFs: medium or above | 3,288 (99.5%) | 3,288 (99.5%) |
| 7,709 ordinary PDFs (457 with scripts): one of the three indicators | | 0 |
| 7,709 ordinary PDFs: medium or above, high | 513, 53 | 513, 53 |

**What this does and does not give.** The severity of few files changes, as 95% of these harmful PDFs were high before. What is gained is what the report shows: the code that runs in the end, in 1,942 of 3,306 files, where before only the code that unpacks it was shown. Reading the 6,578 harmful PDFs takes four times as long (184 s against 47 s, 2 workers); the ordinary ones take the same time within what the clock can tell (218 s against 271 s for the 7,709). These harmful PDFs are old, most of them attacks on Adobe Reader 8 and 9; a PDF of today that is a lure with a link has no such script. The machine answers as one version of the reader and goes one way where a script has a way for each version. Where the run stops at the text that fills memory, the call that follows it in the same function is not reached, and is found only if its name is in the code. Of the 3,165 harmful files with scripts, 804 show none of the three. In those that were read on the first half to see why, the script takes its code from a note that is not collected, or works out its key from a date that it asks the reader to write (`util.printd`). The scripts of a page or of an HTML application are not run.

#### A PDF that is a lure

Most PDFs that are sent or put on the web to do harm today have no script and no program in them. They show a picture, such as a button, a blurred document or a CAPTCHA, or a short letter about an account, and they have a link. All they are for is that the reader follows the link (Stivala et al., 2023). The checks for scripts and exploits find nothing in such a file. What marks it is on its pages, and that is read: the number of pages, the hosts of the links, the place and size of each link, the pictures, and the text.

The text of the first two pages is read from the commands that draw them, with the tables of the fonts (`/ToUnicode`), also inside the forms that a page draws. It is in the report under `layout`.

**A file of one or two pages that has links is examined for four signs.**

| Sign | What it is |
|---|---|
| A link covers a picture, or much of its page | A link covers half or more of a picture, or a twentieth or more of its page. A link on a line of text covers less than a hundredth of the page |
| The text asks the reader to act | A phrase such as "click here", "view document", "verify your" or "shared with you", in English and in a few forms of other languages. Words that are broken up with blanks or with characters without a width are put together first. Counted if the links go to three hosts or fewer |
| The file is little more than its link | The first pages show fewer than 600 characters of text, and the links go to one or two hosts |
| The link goes through a way station | A link shortener (`bit.ly`, `ow.ly` and others) or a service on which anybody can put a page for nothing (`web.core.windows.net`, `pages.dev`, `weebly.com` and others) |

One sign adds 2 to the score, two add 5, three add 8 and four add 11, so two signs are medium and four are high. The reason in the report names the signs: `The file is made like a lure, 3 of 4 signs: a link covers a picture; the text asks the reader to act ("view document"); ...`. A file with two signs or more gets the technique T1204.001 (Malicious Link). In a longer file a link over a picture or over much of a page is reported as before and adds 2.

The measures were set on 28 PDFs that were attached to phishing messages (Hidden, n.d.), the malicious PDFs of Trap4Phish and 2,998 of its ordinary PDFs, and then checked on 6,982 ordinary PDFs that had not been looked at.

| Set | Files | Two signs or more | One sign |
|---|---|---|---|
| PDFs attached to phishing messages | 28 | 16 (57%) | 5 |
| Trap4Phish, malicious | 6,578 | 86 | 23 |
| Trap4Phish, ordinary, used to set the measures | 2,998 | 0 | 15 |
| Trap4Phish, ordinary, not looked at before | 6,982 | 1 | 31 |
| Govdocs1 | 726 | 0 | 1 |

Of the 28 attached PDFs none scored above low before, and 17 are medium now. Five of the 28 have no link at all. Of the malicious PDFs of Trap4Phish 96% were high before, for their scripts and exploits. Of the 181 that were low or informational, 85 are medium or high now. The one ordinary file with two signs is a page of 599 characters with "click here" and one link.

The links to click are found with the same measures. Before, a link that lay anywhere over a picture was one, which made a link of every address on a scanned page: 453 of the 10,706 ordinary PDFs had such a link, and 26 have one now. The 16 of the 28 attached PDFs that had one still have it.

**A file that is made to be found by search engines.** Stivala et al. (2023) found that most clickbait PDFs are not sent by mail. They are put on web sites in great numbers and found through search engines. Such a file shows a bait with a link on its first page, and has 13 to 30 links to other PDF files of its kind on other hosts, which lifts all of them in the results of a search (Stivala et al., 2024). A file whose first page has a link over a picture or over much of the page, and that has 10 or more links to PDF files on 5 or more hosts, adds 5. No file of this kind was at hand: the raw files of the two studies are not public. The check is made from what the papers describe and tried on files that were made for the tests, and one ordinary report of 10,706 has it by chance.

#### Encrypted PDFs

Most encrypted PDFs that are sent open without a password: the encryption only keeps scanners from reading the strings and streams. Such a file is decrypted with the empty user password and read like any other, and so is a file whose password was given with `--password`. RC4 with 40 to 128 bits and AES with 128 and 256 bits (revisions 2 to 6 of the standard security handler) are decrypted. The report says in `encryption` whether the file was `opened`, and with which `password`.

#### Files embedded in a PDF

A PDF can carry other files, and a reader can be made to save or open them. Every embedded file is taken out of its stream and decoded, named by its file specification (`/UF` or `/F`), and listed in the report under `document` with its size, SHA-256 and kind. A document among them is examined as it would be on its own, a file of a kind that runs is an indicator, and what is found adds to the score of the PDF with reasons that start with `Embedded file:` (or `Inside the PDF:` if the file has JavaScript as well). With `--extract` the files are saved. In an encrypted PDF that could not be opened the embedded files are not read.

### RTF files

| What is examined | How |
|---|---|
| Embedded objects | The data of every `\objdata` group is read, also when its hex digits are mixed with control words, braces, line ends or raw `\bin` bytes to hide it. Readers differ in whether the digits in a group inside the object that starts with `\*` are data: the reading that gives an object is taken, and both are searched. 29 harmless files that hide a packaged script in such ways were tried, and each is read. The class of the object and its size are reported |
| Equation Editor | An object of the class `Equation`, or one that holds the class identifier of the Equation Editor, which the exploits of CVE-2017-11882 and CVE-2018-0802 use |
| Link objects | `OLE2Link` objects, which load content from an address as the exploit of CVE-2017-0199 does, and objects that update by themselves (`\objupdate`) |
| Packaged files | A file embedded with the Packager: its name, size, SHA-256 and what its first bytes show it to be (program, script, shortcut and others) |
| Fields and templates | DDE fields, fields that include content from an address, and a template that is loaded from an address |
| Structure | A header that is not `{\rtf1`, and data after the end of the document |
| Hex digits and data after the end | A run of 64 or more hex digits outside the objects and pictures, and data after the end of the document, are examined as data: for text that is packed, for a file, and for shellcode (see "Packed text" and "Shellcode" below) |
| URLs | In the text and inside the objects, also as two-byte characters, with the same checks as for a PDF |

### Office Open XML files

A `.docx`, `.xlsx` or `.pptx` file, and their macro, template and add-in variants, is a ZIP file of XML parts. The ZIP file is read by the program itself, and the sizes that it states are not trusted. A document that is kept as one XML file is read as well: a package with its parts in it (Flat OPC), and a Word 2003 XML file, whose macros are in an ActiveMime part. Word opens both whatever the file is named.

| What is examined | How |
|---|---|
| Macros | The VBA project is read as described under [VBA macros](#vba-macros). It is found by what it is and not by its name: Office finds the part through the relationships, so it can be named `image1.png` (`disguised_part`). Excel 4.0 macro sheets, whose formulas are read as described under [Excel 4.0 macros](#excel-40-macros), and a ribbon that runs a macro when the file is loaded |
| Content from outside | Relationships that point outside the file: a template that is loaded from an address (template injection), a linked OLE object, an `mhtml:` link as in the exploit of CVE-2021-40444, links to handlers such as `ms-msdt:` as in the exploit of CVE-2022-30190, frames and imported documents. A template or object on the reader's own disk is not counted as a risk |
| File shares | A picture, media file or link that points to a file share, which sends the reader's Windows login to that server |
| Fields and formulas | DDE fields in Word, also when the field is split over several runs, DDE links and DDE formulas in Excel, and fields that include content from an address |
| Workbooks | Names that run when the workbook is opened (`Auto_Open` and others), hidden and very hidden sheets, links to other workbooks |
| Embedded content | ActiveX controls, embedded objects with their size and SHA-256, the Equation Editor, and what the first bytes of an embedded file show it to be |
| Presentations | A shape that starts a program when it is clicked or when the mouse moves over it (`ppaction://program`), with the program that the relationship names (`ppt_runs_program`). A shape that runs a macro (`ppt_runs_macro`), and an embedded object that is opened when the mouse moves over a shape (`ppt_opens_object`) |
| Settings shortcuts | An embedded `.SettingContent-ms` file, whose `DeepLink` names a command that Windows runs when the file is opened (`setting_content_command`). Such a file is read on its own as well |
| Documents inside | An RTF file, an OLE object or another Office file inside the file is examined in the same way, three levels deep, and what is found is reported with the name of the part it is in |
| URLs | In all parts, without the addresses of the XML schemas, with the same checks as for a PDF |

#### A ZIP file that programs read in different ways

A ZIP file lists its files twice: in a directory at its end, and with a header before the data of each file. The two lists can say different things, and programs differ in which they go by (Jana & Shmatikov, 2012; You et al., 2025). A file can so be written that a scanner sees a harmless document and Office, or the program that unpacks an archive, another one. Both lists are read, and every file that either of them has is examined. Each line of the table was tested with a harmless file, 29 files in all. Before this was done, 11 of them hid their macro or their script.

| What a file does | How it is read |
|---|---|
| Bytes stand before the ZIP file, with the places in the directory moved or not, or the first bytes of the file are overwritten. Word offers to recover such a file, and phishing messages have carried documents that were damaged in this way since 2024 (ANY.RUN, 2024) | The file is read from its end. A ZIP file is known by its directory, not by its first bytes. Reported |
| Two ZIP files stand one after the other, or a file has no line in the directory. One unpacking program shows the first archive, another the last | The files of the directory and the files that are found by their headers are all read. Reported |
| A name is listed twice, or the header at the data has another name than the directory | Both files are read. Reported |
| The end record counts fewer entries than the directory has, or the comment of the file holds a second end record | Every entry of the directory is taken, and the last end record that leads to a directory |
| Sizes are written after the data, or the headers give sizes of zero | The sizes are not needed: packed data is read until it ends |
| Part names in capital letters or with `\` for `/`, a `[content_types].xml` in small letters, folders of other names than `word`, `xl` and `ppt` | Names are compared without their case, and a ZIP file with a list of types and relationships is an Office document |
| The macros are in a part of another name | A part that is named as a picture or as other data is read if it starts as an OLE file or a program does. Reported as `disguised_part` |

| Indicator | Meaning |
| --- | --- |
| `archive_ambiguity` | The directory and the entries of the ZIP file do not say the same. The evidence says what differs. For an Office document also: the file does not start as a ZIP file starts |
| `disguised_part` | A part is named as a picture or as other data, and is an OLE file or a program |
| `macros_in_xml_document` | Macros are in a document that is one XML file (Flat OPC) |
| `activemime_object` | Macros are in an ActiveMime part, of a Word 2003 XML file or of an MHTML document |

#### Binary workbooks

In an `.xlsb` file the workbook and its sheets are rows of binary records in place of XML. Read are the sheets and whether they are hidden, the defined names that start a macro, DDE links, the formulas of Excel 4.0 macro sheets, and the text of all cells, in which URLs are searched. The relationships, the VBA project and the embedded files of such a file are read as in the other Office files.

### Older Office files and other OLE files

A `.doc`, `.xls` or `.ppt` file is an OLE file: a small file system of storages and streams. So are an Outlook message (`.msg`), a Windows Installer package, an Office file that is protected with a password, and the objects that are embedded in other documents. The container is read by the program itself, without trusting its tables.

| What is examined | How |
|---|---|
| Macros | Every VBA project in the file, as described under [VBA macros](#vba-macros). In a presentation the project is unpacked from the records it is kept in |
| Workbooks | Excel 4.0 macro sheets and their formulas, hidden and very hidden sheets, names that run when the workbook is opened (`Auto_Open` and others, also in the short form Excel writes them in), DDE links |
| Word documents | DDE fields and fields that include content from an address, in text of one or of two bytes for a character |
| Objects | The class of every storage: Equation Editor, OLE link objects and the classes that exploits use to load code from an address (as in CVE-2017-0199 and CVE-2017-8759). Files embedded with the Packager, with name, size and SHA-256. What a linked object is linked to |
| Protection | A file, document or workbook that is protected with a password is reported. If the password is the one that Excel tries by itself, or one that was given with `--password`, the file is decrypted and read |
| Messages | Every attachment of an Outlook message with its name, size, SHA-256 and kind. An attachment of a kind that runs when it is opened is an indicator, and an attachment that is a document is examined. The words of the subject and the text are tried as the password of protected attachments, as for an email message |
| Documents inside | A stream that holds an RTF file, an Office file or another OLE file is examined in the same way |
| URLs | In all streams, as single bytes and as two-byte characters, and in the source of the macros |

#### Files protected with a password

Excel opens a file that is encrypted with the password `VelvetSweatshop` without asking for it. Files are sent this way because the reader notices nothing, while a scanner sees only encrypted bytes. That password is tried on every encrypted Office file, and so are the passwords given with `--password`, as a message often names the password of its attachment.

| Indicator | Meaning |
| --- | --- |
| `default_password` | The file is encrypted with the password that Excel tries by itself. It was decrypted and read |
| `decrypted` | The file was decrypted with a password that was given, and read |
| `password_in_message` | The file was decrypted with a word of the message that it is attached to, and read |
| `encrypted` | The file is protected with a password that is not known. Its content was not read |

Decrypted are the new Office files, in the standard and the agile form of encryption (AES), and the workbook of the older Excel files (RC4 and RC4 CryptoAPI). What is found in the decrypted file is reported as for any other file, and with `--extract` the decrypted file is saved.

### Email messages and MHTML documents

An `.eml` file and an `.mht` file are text in the MIME format: header lines, and a body of parts. Word also opens an MHTML file that is named `.doc`.

| What is examined | How |
|---|---|
| Parts | Parts inside parts and messages inside messages are followed, up to 50 deep and 10,000 parts. Base64, quoted-printable and uuencode are decoded, as are file names in other character sets and text in UTF-16 and UTF-7. A message that can be read in two ways is read in both, see below |
| Text | The plain and the HTML text of the message is searched for URLs |
| Attachments | Every attachment with its name, size, SHA-256 and kind. An attachment of a kind that runs when it is opened is an indicator. An attachment that is a document, a PDF or another message is examined |
| Passwords | The words of the subject and of the text are tried as the password of protected attachments, see below |
| The page of the message | The HTML text of an email message is searched for what an attached page is searched for: a form that asks for a password, a command for the reader to paste and run, script. The page of an MHTML document, which was saved from the web, is searched only for URLs |
| HTML attachments | A page that puts a file together in the browser (HTML smuggling), asks for a password, or writes itself from packed text |
| ActiveMime | A part in the ActiveMime format, in which an MHTML document carries its macros, is unpacked and its macros are read |
| Sender | A `Reply-To` address in another domain than the `From` address |
| Header lines | The results of SPF, DKIM and DMARC that the receiving server noted, a shown name that is an address of another domain, a sender domain in punycode, a `Return-Path` of another domain, and the address the message was first sent from |

| Indicator | Meaning |
| --- | --- |
| `authentication_failed` | SPF, DKIM or DMARC failed (`Authentication-Results`, `Received-SPF`) |
| `authentication_weak` | A check ended in `softfail` or `permerror` |
| `authentication_results` | The other results, for the record. No weight |
| `display_name_address` | The name of the sender is written as an address of another domain, as in `"ceo@bank.example" <x@other.example>` |
| `sender_ambiguity` | The line that names the sender can be read in more than one way (Shen et al., 2021): two `From` lines with different senders, more than one address in the line, an empty address before the address, a route before the address (`<@a.example,@b.example:user@c.example>`), a NUL character, a character that turns the direction of the text, characters that are not shown inside the name, or an address that is there only when an encoded word is decoded. The checks of the sender are made for one reading and a mail program may show another. Of 3,000 phishing messages that were not looked at before, 44 have such a line, nearly all with more than one address, and of 2,750 ordinary messages none (Apache SpamAssassin, n.d.) |
| `punycode_sender` | The domain of the sender has a label that starts with `xn--` |
| `return_path_differs` | The `Return-Path` is in another domain than `From`. Mailing services do this as well, so the weight is small |
| `reply_to_differs` | Answers go to another domain |
| `origin_address` | The address in the last `Received` line and in `X-Originating-IP`. No weight |
| `mime_ambiguity` | The message says two different things about one of its parts. The evidence says which |
| `message_not_read_in_full` | The message has more than 10,000 parts, or parts more than 50 deep inside each other. What is beyond was not examined |

#### Text that a message holds and does not show

A filter reads the text of a message, and a person reads what the mail program shows. Text that is in the HTML of a message and is kept from view is there for the filter alone (Betts et al., 2024). The HTML text of a message is read with its styles, and the text that is not shown is taken out and judged.

| Indicator | What it says |
|---|---|
| `hidden_filler_text` | 500 characters or more of letters and digits without sense are hidden: words of 30 letters and digits or more, which no language has. They make every copy of a message another one, so that a filter that knows one copy does not know the next |
| `hidden_text` | 1,000 characters or more of other text are hidden: sentences from elsewhere that make the message look like an ordinary letter to a filter, or the whole text of a message that shows a picture. It can also be a part for another size of screen, so the weight is low |
| `hidden_text_in_words` | Hidden text stands inside 3 words or more that are shown (`pass<span style="font-size:0">q7</span>word`), or 10 or more characters without width stand between Latin letters. The reader sees the word and a filter does not find it |

Text counts as hidden if it is in an element with `display:none`, `visibility:hidden`, the attribute `hidden`, `opacity:0`, a font of 2 points or less, a box of no height or width that cuts off what is in it, an indent or a place that moves it off the page, or the colour of what is behind it. The style can be on the element or in a style sheet of the message, for a tag, a class or an id. Rules for some screens only (`@media`) are not counted. A font of no size, a colour and `visibility` are undone by an element further in that sets its own. Text in the colour of what is behind it is counted only where the message says what is behind it.

An ordinary message hides text as well, so not every hidden text is reported. The line that is shown next to the subject in the list of messages is hidden in the message and padded with characters without width: it is short, and the padding is not counted. Parts for small screens are hidden by rules for those screens.

The checks were made on 2,500 phishing messages (Hidden, n.d.) and tried on 3,000 other messages of the same collection. Of these 3,000, 562 have hidden letters without sense, 558 of them 50,000 characters or more, 153 have other hidden text and 41 have broken words: 738 messages have one of the three. 1,511 of the 3,000 were low or informational before and 1,338 are now, and 259 were high before and 579 are now. None of the three is found in 332 templates for ordinary messages of eleven public collections, in 426 ordinary messages, or in 2,750 ordinary and 1,396 spam messages of 2002 to 2005 (Apache SpamAssassin, n.d.). The spam of those years hid text mostly with colours (Betts et al., 2024), and in smaller amounts than are counted here.

#### A message that mail programs read in different ways

The rules for the parts of a message leave open what a program does with a message that breaks them, and mail programs differ: one takes the first of two `Content-Type` lines and another the last. A message can so be written that the scanner at the gateway sees a harmless text and the mail program of the reader shows an attachment (Zhang et al., 2024). The program does not choose one reading. It reads every part in each way that a mail program may read it, and it reports the ambiguity itself as `mime_ambiguity`, since an ordinary mail program does not write such a message. Each line of the table was tested with a harmless message that hides a page with a password form in that way, 66 messages in all.

| What a message does | How it is read |
|---|---|
| Two `Content-Type` lines that name different kinds | The line for a part made of parts is taken, as there is more to find in that reading. Reported |
| Two `boundary` values, a boundary in pieces (`boundary*0`, `boundary*1`) or in the form for other character sets, a comment in brackets in the line | The parts are divided at every boundary that is named. Two boundaries are reported |
| No boundary is named, or another one than the body has | The boundary is taken from the body: the first line that starts with `--` and is seen again. Reported |
| A boundary in the middle of a line, or text after the line that ends the parts and then more parts | A boundary counts only at the start of a line. Parts after the end line are read |
| Two `Content-Transfer-Encoding` lines | The body is decoded as the line says that packs it, and searched as it is as well. Reported |
| The encoding is written `"base64"`, `BASE64`, `base64 (comment)`, `base64; x=y` or on the next line | The plain name is taken |
| Base64 with `=` in the middle, where one program stops and another reads on | Every piece is decoded |
| Quoted-printable with blanks after the `=` that joins two lines, and lines that end with a carriage return alone | Read as the lenient programs read it |
| A part made of parts that is packed as a whole in base64, which the rules forbid | Unpacked and divided. Reported |
| A line of blanks among the header lines of a part, which some programs take as the end of the header and some do not | A `Content-` line after it is still taken as a header line. Reported |
| A file written into the text in the uuencode way (`begin 644 name`) | Decoded and examined as an attachment |
| HTML text in UTF-16 or UTF-7, which is not readable as bytes | Turned into text and searched |

Of 426 ordinary messages five have such an ambiguity: old messages and test messages that break the rules. The indicator alone gives a score of 3, which is low. None of 2,500 phishing messages of the last years has one: the technique is for getting an attachment past a gateway, which those messages did not need.

#### The password that the message names

A protected file is sent with its password in the text of the message, so that the reader can open it and a scanner cannot. The words of the subject and of the text of a message (`.eml` and `.msg`) are therefore tried on what is attached to it:

- On the protected files of a ZIP archive every word is tried, the words that follow "password" (in several languages) first. Each word is tried as it is written and without the marks around it. The old encryption of ZIP files and AES with 128, 192 and 256 bits are opened
- On protected Office files and PDFs only the words that follow "password" are tried, as each try takes long

A file that opens is read like any other, and the indicator `password_in_message` (weight 4) names the password. The words of a message are tried on its own attachments only. With `--password` the same files are opened by a password that is given (`decrypted`).

Header lines are written by the sender, apart from those that the servers of the receiver add on top. Of several `Authentication-Results` lines the first is read. Two domains count as one when their last two labels are the same.

A PDF inside any of these files is scored as a PDF, and a score of low or more is one indicator (`risky_pdf`) of the file it is in.

### Windows shortcuts

A `.lnk` file names a program and what it is told. Shortcuts are sent in place of documents, alone or inside archives, messages and OneNote sections.

| Indicator | What it says |
|---|---|
| `lnk_runs_command` | The target is `cmd`, `powershell`, `mshta`, `wscript`, `rundll32`, `regsvr32` or another program that runs what it is told on its command line |
| `lnk_loads_code` | The command line has an address, a download command, or packed text that is unpacked and run |
| `lnk_hidden_arguments` | The command line is longer than the 260 characters Windows shows, or padded with blanks |
| `lnk_document_icon` | The shortcut shows the icon of a document and starts a command line |
| `lnk_data_after_end` | Data follows the end of the shortcut, where the command line can read it from |
| `lnk_window_minimized` | The window of the program is minimized |

The target is read from the path on a disk or from the path with variables (`%windir%\...`), and the whole command line is in the report.

### HTML pages, HTML applications and SVG pictures

| Indicator | What it says |
|---|---|
| `html_smuggling` | The page unpacks data, makes a file of it (`new Blob`) and hands it to the browser as an address or a download, which carries a file past scanners. Names that the page puts together from pieces to keep them from being found, as in `window["at" + "ob"]`, are worked out and counted |
| `html_packed_file` | A file is packed into the text of the page as base64. It is unpacked, reported with its SHA-256 and examined |
| `credential_form` | The page asks for a password |
| `login_page_alone` | A page that asks for a password has fewer than 8 links: it is little more than the form. The login page of a site has its menus and its footers |
| `login_sent_to_script` | What is typed into a page that asks for a password is sent to a PHP script |
| `login_names_service` | A page that asks for a password has the name of a well-known service in its title, such as PayPal, Microsoft, DHL or a webmail. The real login page of such a service does not come as a file |
| `html_application` | The file is an HTML application (`<hta:application>`), which runs with the rights of a program |
| `html_runs_program` | Script reaches for an object that starts programs or writes files: `WScript.Shell`, `Shell.Application`, `Scripting.FileSystemObject`, `ADODB.Stream`, `winmgmts` and others. `ActiveXObject` alone is counted only in an HTML application: old pages make their requests to the server with it |
| `svg_script` | An SVG picture with script inside it. A page that has a picture and a script next to each other is not counted |
| `html_obfuscation`, `html_redirect` | A page that writes itself from packed text, or sends the browser on to another address: a refresh with an address, or the place of the window set to an address that is written out or unpacked. A page that only reads where it is is not counted |
| `clipboard_lure` | The page fills the clipboard and tells the reader to press Windows+R and paste ("ClickFix", fake CAPTCHA pages), or fills it with a command |
| `paste_and_run_lure` | The page tells the reader to press Windows+R and paste, and nothing in it is seen to fill the clipboard |
| `clipboard_write` | The page writes to the clipboard. Many harmless pages do, so this has a low weight |

The same checks are made for pages that are attached to a message or inside another file. The scripts that a page has in itself are read for the techniques that hide code (see What hides the code of a script). In a page these are reported and add nothing to the score, and in an HTML application they have their weight.

The three `login_` indicators were chosen by measuring. Of 5,839 phishing pages and 10,253 ordinary pages of two public sets (CIC-Trap4Phish 2025 and Govdocs1), a password field is on 46% of the phishing pages and 13% of the ordinary ones. A password field with fewer than 8 links is on 16% and 0.5%, one that is sent to a PHP script on 28% and 2.4%, and one under the name of a well-known service on 15% and 0.7%.

### Script files

A file with the ending `.js`, `.jse`, `.vbs`, `.vbe`, `.wsf`, `.wsh`, `.ps1`, `.psm1`, `.bat`, `.cmd`, `.sct` or `.SettingContent-ms` whose content is text is read as a script (`file_type`: `script`), and so is a script that is inside an archive, attached to a message or embedded in a document. The script is searched as text. A JScript or JavaScript file is also carried out in a small machine of the scanner's own, which has nothing of the computer in it (see [What a script does when it is run](#what-a-script-does-when-it-is-run)); no script is ever given to a script host or run on the computer.

| Indicator | What it says |
|---|---|
| `script_runs_program` | The script starts a program or runs a command (`WScript.Shell`, `Shell.Application`, `Start-Process`, `Invoke-Expression`, `eval` and others) |
| `script_downloads` | It fetches from the network (`MSXML2.XMLHTTP`, `Net.WebClient`, `Invoke-WebRequest`, `bitsadmin`, `certutil -urlcache` and others) |
| `script_injects_code` | It names what is needed to run code in memory (`VirtualAlloc`, `CreateThread`, `WriteProcessMemory`, loading an assembly from bytes) |
| `script_hides` | A command hides its window, passes by the execution policy, or takes its script as packed text (`-EncodedCommand`) |
| `script_obfuscation` | The script unpacks or puts together what it then runs (`FromBase64String`, `fromCharCode`, `eval`, `Execute`, `StrReverse`, `-bxor`), or has a very long line |
| `script_persistence` | A `Run` key, a scheduled task, the startup folder |
| `script_machine_code` | Bytes written as `%u` text, as the scripts that prepare memory for an exploit do |
| `encoded_script` | The script is in the encoded form of the Windows Script Host (`#@~^`), which hides its text. It is decoded, in a script file and wherever else it stands (an HTML application, a Windows Script File), listed under `decoded` with the chain `encoded script` and searched. The report says if the checksum of the script does not fit what was decoded |

#### What hides the code of a script

A program that hides the code of a script leaves the marks of the way it works. Each way is a technique, and the script is read for each of them. This is done for JavaScript and JScript: in a script file, in the JavaScript of a PDF, in the scripts that a page has in itself (not those it loads from an address), and in text that was unpacked. The technique is named, not the program that made the script, and the evidence gives what was counted and an example.

| Indicator | What it says |
|---|---|
| `js_made_names` | The names are made by a program: numbers written as names (`_0x3fa2`), names of characters that look the same (`OO0O0`, `lI1lI`), or letters without sense (next to no vowels, or small and capital letters that change again and again) in 35 of 100 names or more |
| `js_text_in_pieces` | Text is put together from many small pieces: joins of two small texts (`"WScr" + "ipt.S" + "hell"`), text that is added to piece by piece, names that are each given a small piece and then joined, functions that do nothing but give back a small piece, or the name of a part of an object written in two pieces (`this["Activ" + "eXObject"]`) |
| `js_text_as_codes` | Text is written as the codes of its characters (`"\x57\x53\x63"`, `"\u0057"`, `"\127"`) in 3 of 10 texts or more. A code or two in a text is ordinary |
| `js_text_from_table` | Text is kept in a table and taken from it by number: a name that is given a list of 30 items or more is read by number again and again (`words[12]`), text is asked for by its number (`_0x2c1e(0x1f)`) in a script with such a list, a text is picked from a list written in its place (`["a", "b", "c"][1]`), or text is joined from the parts of one table (`c[3] + c[17] + c[8]`) |
| `js_without_letters` | 9 of 10 words of the script are brackets, exclamation marks and plus signs, as JSFuck writes a script |
| `js_members_as_text` | The parts of objects are named as text in brackets (`window["document"]["body"]`) four times as often as with a dot, as the programs that hide code write them |
| `js_order_from_list` | The order of the steps is taken from a list of numbers (`"3\|1\|0\|2".split("\|")`), which is control-flow flattening |
| `js_numbers_as_sums` | Numbers are written as sums of other numbers (`(85129+759)/671`) |
| `js_runs_text_often` | `eval` or `Function` is named in many places |
| `js_unused_values` | Values that are not used stand between those that are (`("elevation", "encore", "eXObject")`, of which only the last counts) |
| `js_packed` | The script is for the most part one block of data that it unpacks and runs: long lists that are a quarter of its words or more, or quoted text that is 6 of 10 characters or more, with `eval`, `Function` or `fromCharCode` |
| `js_conditional_compilation` | Code is kept in a comment that only the script engine of Windows reads as code (`/*@cc_on ... @*/`). The short form that old pages use to tell Internet Explorer from other browsers is not counted |

The script is read into its words (names, texts, numbers, marks) and what is counted is counted in the words, so a word in a text or in a comment is not taken for code. What hides code is often a small part of a large script, such as a few lines that were added to a library on a web site. A script of more than 3,000 words is read in stretches of 2,000 words, each of which starts 1,000 words after the one before, and a technique is reported if one stretch shows it, with the line where the stretch starts. Every count has a least number and a least share of the stretch, so that a long ordinary script does not come to it by its length. Of one script 400,000 words are read.

Text that was unpacked is often data and not a script, and data reads as names without sense. It is read for the techniques only if it has three signs of JavaScript or more.

Whether a script is JavaScript is told from its words. JavaScript has functions, `var`, braces after parentheses and the like. A script in another language has names that stand side by side on a line (`Dim total`, `End Function`, `echo off`, `Write-Host "text"`), which JavaScript does not allow. A script with three times as much of the first as of the second is read as JavaScript, and is called a JScript or JavaScript file in the report, also when it names `CreateObject` or a command of PowerShell as scripts in other languages do. Scripts in VBScript, PowerShell and batch are not read for these techniques.

The techniques and the names for them follow Moog et al. (2021), who told ten techniques of obfuscation and minification apart in scripts of the web, and Zhou et al. (2026), who list twenty. Of these, the ones are told that leave marks in the words of a script. Those of the scripts that are sent as attachments were added from the scripts themselves: text in pieces and in small functions, lists that are picked from in place, values that are not used, and conditional compilation. The marks are counted directly; the classifiers of the papers are not used.

The checks were made on a part of the files and then tried on files that were not looked at before. Of 3,989 scripts of 2016 that were sent as attachments to do harm (Petrak, n.d.) and were not looked at before, 3,937 show a technique. 2,095 of them were low or informational before (53 of 100) and 240 are now (6 of 100), and 680 were high before and 2,062 are now. Of the 4,192 scripts of the same collection that the checks were made on, 62 of 100 were low or informational before and 9 of 100 are now. Of 6,578 PDFs that do harm, 2,645 have a script with one of the techniques, and of 10,707 ordinary PDFs none has.

The checks were also tried on scripts that were hidden with known settings of the tools that are used most (javascript-obfuscator, JSFuck, terser and UglifyJS), 200 files of libraries for each setting. These files were used to make the checks.

| What the tool was set to do | Files of 200 with the indicator |
|---|---|
| Give every name a number as its name | 179 with `js_made_names` |
| Split every text into pieces | 197 with `js_text_in_pieces` |
| Write every text as codes | 198 with `js_text_as_codes` |
| Keep the text in a table (as it is, as Base64, under RC4) | 164, 164 and 185 with `js_text_from_table` |
| Flatten the control flow | 94 with `js_order_from_list`: every file in which the tool flattened a block |
| Write numbers as sums | 85 with `js_numbers_as_sums`, of the 94 files that have 20 sums or more |
| The default settings of the tool, and those it calls medium and high obfuscation | 199, 199 and 199 with one technique or more |
| JSFuck (5 files) | 5 with `js_without_letters` |
| Nothing: the files as they were written | 3 with one technique or more |
| Only make the script small (terser, UglifyJS) | 1 and 1 with one technique or more |

The other files of these two settings are small: the tool found no block in them to flatten, or they have few numbers.

The weights of the techniques were set afterwards from a count in 4,192 scripts that were sent to do harm and 5,468 ordinary scripts, and tried once on as many of each that were not looked at. A technique that ordinary scripts do not have counts for much: values that are not used (8), text in pieces (7), conditional compilation (6). One that the scripts of ordinary web sites have as well counts for 1: names made by a program, parts named as text, numbers as sums, the order of steps from a list.

| Scripts that were not used to set the weights | Before | After |
|---|---|---|
| 3,989 sent to do harm: medium or above | 3,749 (94.0%) | 3,913 (98.1%) |
| 3,989 sent to do harm: high | 2,062 (51.7%) | 3,242 (81.3%) |
| 5,528 ordinary: medium or above | 323 (5.8%) | 283 (5.1%) |
| 5,528 ordinary: high | 33 (0.6%) | 31 (0.6%) |

The numbers in the text below are from before this change.

**Hidden code is not harm.** Moog et al. (2021) found that harmless sites change their scripts as well, most of them to make them small, and that a changed script is no sign of harm. Of 2,996 files of ordinary libraries, 17 show a technique, and of 113 libraries that were made small by a program, 3. Of 4,000 scripts of ordinary web sites that were not looked at before (Zhou et al., 2026), 412 show a technique: these sites hide their scripts with the same programs. Of the 4,000, 287 are medium and 32 high, where 113 and 21 were before. A script file that is hidden in several ways is medium or high by that alone; whether it does harm is told by the other indicators and by reading it.

**In a page the techniques are reported and add nothing to the score.** Of 2,913 ordinary web pages (Nejati et al., 2026), 75 have a script with one of the techniques in them, and of 2,143 phishing pages, 75: the techniques do not tell the two well enough apart to count. Of 671 older pages of government sites, 3 have one. In an HTML application, which is run like a script file, the techniques have their weight.

Of 2,000 scripts that the same data set took from web sites that do harm and that were not looked at before, 1,052 show a technique. 680 were low or informational before and 505 are now, and 246 were high before and 681 are now. Many of these files are large ordinary scripts to which a small part was added, and a part that is not hidden in one of these ways leaves no mark of these kinds.

#### What a script does when it is run

A dropper keeps what it does out of its text: the name `WScript.Shell` and the address it downloads from are put together by loops, by tables of characters and by dozens of small functions, and only then run with `eval`. What is written in such a script names no program and no address. With `main` before this part, 1,895 of 3,989 droppers that were kept apart showed that they start a program or download, and 2,094 showed nothing of what they do.

So a JScript or JavaScript file is carried out, in a machine of the scanner's own (`src/interp.rs`). The machine reads the script into statements and works them out one by one: names and values, arithmetic, text and lists and their methods, objects and `prototype`, functions and calls, `if`, loops, `switch`, `try`, conditional compilation (`/*@cc_on`), and text that is run as code (`eval`, `Function`, `execScript`), which is run in the same machine.

**Nothing of the computer is in the machine.** It has no file, no network, no registry and no program to start. A name that is not of the language (`WScript`, `ActiveXObject`, `GetObject`, what a browser has) is a thing outside the script. A call of such a thing is not carried out: it is written down with its arguments, and the answer is another thing outside. `new ActiveXObject("WScript.Shell")` gives a thing with that name, so `Run("cmd /c ...")` on it is written down as `WScript.Shell.Run("cmd /c ...")`. The script is not given to Windows Script Host, to a browser or to any other program, and none of its instructions runs on the processor as code.

What was written down, and the text that was run as code, is then read by the same checks that read a script file. Only what the script as it is written does not show is reported, with the place `what the script builds and asks for when it is run` in the evidence, and only what a script does (`script_runs_program`, `script_downloads`, `script_injects_code`, `script_hides`, `script_persistence`, `script_machine_code`): that code is put together is told from the script as written.

**A dropper waits, and the machine does not.** The clock of the machine starts at a set day and goes on by a second each time the script asks for the time, so a wait comes to its end. A request that was sent counts as answered (`readyState` 4, `status` 200), so the script goes on to what it does with the answer. A loop that goes on for as long as something outside allows is left after 64 turns, and a run that asks 3,000 times for what it asked before, with nothing new between, is ended.

**A run has bounds**, so that no file can hold the scanner: 20,000,000 steps, in which a long text or a pattern costs steps by its length; 10 seconds; calls 48 deep; a text of 2 million characters; about 200 MB for all the texts, lists and objects that are held at one time; 400 calls and 8 MB of code written down. A script that makes a longer text, or holds more, is told that memory is full, as a real script host tells it. A statement that cannot be read or that fails is passed over, and the run goes on with the next.

The language was added to, the waits were set and the bounds were chosen on one half of the script attachments of Petrak (n.d.) (4,192 files) and on 4,000 ordinary scripts of web sites, 2,996 files of ordinary libraries and 113 libraries made small. The bar was set before the other half was read, once: at least 85% of the droppers show what they do, none fewer at high or at medium or above, no more than 4 more ordinary scripts at medium or above and 2 at high, and no more than 1.5 times the time for ordinary scripts. All four were met:

| Kept apart, read once | Before | After |
|---|---|---|
| 3,989 sent to do harm: `script_runs_program` or `script_downloads` | 1,895 (47.5%) | 3,924 (98.4%) |
| 3,989 sent to do harm: high | 3,242 (81.3%) | 3,892 (97.6%) |
| 3,989 sent to do harm: medium or above | 3,913 (98.1%) | 3,976 (99.7%) |
| 4,000 ordinary scripts of web sites: medium or above | 280 (7.0%) | 280 (7.0%) |
| 4,000 ordinary scripts of web sites: high | 29 (0.7%) | 30 (0.8%) |
| Time for the 4,000 ordinary scripts, 2 workers | 105 s | 138 s |

On the half that was worked with, 4,046 of 4,192 droppers show what they do (1,585 before) and 3,954 are high (2,667 before); the ordinary scripts keep their counts in every band. The two ordinary scripts of the other half that the run adds a finding to put `Microsoft.XMLHTTP` together from pieces, as scripts for old browsers did; one of them goes from medium to high.

**What this costs and does not do.** Reading a dropper takes about three and a half times as long: the 3,989 were read in 425 s with 2 workers, and in 120 s before. All these droppers are from 2015 and 2016 and of few families, and both halves are of the same collection, so the numbers say how well this kind is run, not how a dropper of today fares. The machine knows ECMAScript 3 as JScript has it and a little more; `let` and `const` are read as `var`, and classes, arrow functions, generators, text in backticks, `with` and labels are not carried out: a statement with one of them is passed over, with what follows it up to the next `;`. A script that asks the computer a question and goes on only with the right answer (the name of the computer, a file that has to be there, the time zone, the content of what it downloads) goes the way that the answers of the machine lead, which may not be the way that does harm. What a download would hold is not known, so what a script does with it is seen only as calls. Script files are run in this way, also those in archives and attachments, and the JavaScript of a PDF (see [What the scripts of a PDF do when they are run](#what-the-scripts-of-a-pdf-do-when-they-are-run)); the script of a page or an HTML application, VBScript and PowerShell are not.

### Packed text

Macros, scripts and pages rarely hold their address or command as it is. It is packed, often several times: as Base64, as two-byte characters, compressed, as numbers, in pieces that are joined when the code runs. The text of every file is searched for such packing, and what is found is unpacked layer by layer, at most 6 deep:

| Layer | What is unpacked |
|---|---|
| Joined text | Pieces joined with `&` or `+`, also over several lines, and `Chr(104) & Chr(116)`, `ChrW`, `[char]104` |
| Resolved text | What a script builds from its own constants, see below |
| Base64 | Also over several lines, and right after other letters, as in the text of a form control |
| Hex digits and numbers | `68747470`, `0x68,0x74`, `\x68\x74`, `%u7468`, `String.fromCharCode(104,116)`, lists of numbers |
| Two-byte characters | UTF-16 text, as PowerShell takes it with `-EncodedCommand` |
| Compressed data | gzip, zlib and deflate |
| XOR with one byte | Where the result is a program, shellcode or a known pattern |
| Other keys | A Windows program under an XOR key of 2 to 16 bytes that is used over and over, or under a key that is added to every byte |
| Encoded script | The encoded form of the Windows Script Host (`#@~^ ... ^#~@`) |
| Reversed text | An address written backwards |

Every result is listed in the report under `decoded` with the layers it was under (`chain`, for example `Base64 > UTF-16` or `Base64 > gzip > XOR 0x23`), its size, SHA-256 and text, and is searched for URLs and with the checks for scripts. A file that comes out is listed with the embedded files and examined. With `--extract` the results are saved as `unpacked_01_<start of the SHA-256>.txt`.

| Indicator | What it says |
|---|---|
| `packed_text` | Text was unpacked. This has no weight by itself |
| `layered_packing` | Text was packed in two or more layers |
| `hidden_url` | An address is in the file only as packed text. The names of formats that packed pictures and documents hold, such as `http://www.w3.org/2000/svg`, are not counted. Neither is an address that a script joins from a scheme and the rest, as pages do to load the scripts of other sites over `http` or `https`: the rest stands in the file for everyone to see |
| `packed_file` | A file was unpacked from text |

#### What a script builds from its constants

Scripts keep an address or a command in pieces and put it together with more than `&` and `+`. What can be worked out from the text and the numbers in the script itself is worked out, in VBA and VBScript, JavaScript, PowerShell and batch files:

- Names that were given a constant value, and text that is added to them line by line
- `Chr`, `Asc`, `Replace`, `StrReverse`, `Mid`, `Left`, `Right`, `Split`, `Join`, `Array` and others in VBA and VBScript, also with arithmetic and `Xor`
- `replace`, `split`, `join`, `reverse`, `substr`, `fromCharCode`, `unescape` and the places of a list in JavaScript
- `-f`, `-join`, `-split`, `-replace`, `-bxor`, `[char]`, `[string]::Join`, names inside text, places of a text, and backticks in PowerShell, and more of PowerShell that is listed below
- `%name%`, `%name:~2,3%`, `%name:a=b%`, `!name!`, names without a value, and carets in batch files

In PowerShell, which scripts and macros use most to hide a command, this is worked out as well:

- **A block for each item**: `... | % { [char]($_ -bxor 0x13) }` and `| ForEach-Object { ... }`, where the block is one expression with `$_`
- **Loops**: `for (...; ...; ...) { }`, `foreach ($x in ...) { }` and `while (...) { }` go round as often as they say, if their question compares two numbers (`-lt`, `-le`, `-gt`, `-ge`, `-eq`, `-ne`). So a text that a loop puts together character by character is there in full
- **Bytes**: `[Convert]::FromBase64String(...)` of a text that the script joins first, and `[Text.Encoding]::ASCII`, `UTF8`, `Unicode` and `BigEndianUnicode` with `.GetString(...)` of bytes, also of bytes that a block has changed
- **Layers**: a text that was worked out, or that stands in quote marks, and is itself a script that builds a text, as what is given to `Invoke-Expression` is, is worked out in turn, three layers deep
- **Letters of what every system says of itself**: `$ShellId[1]+$ShellId[13]+'x'`, `$env:ComSpec[4,24,25]-join''`, `$PSHome[4]+$PSHome[30]+'x'` and the like spell `iex` without writing it. `$ShellId`, `$PSHome`, `$env:ComSpec`, `$env:Public`, `$env:windir`, `$env:SystemRoot` and `$VerbosePreference` have the value they have on an ordinary Windows computer, unless the script gives them another. If `iex` or `Invoke-Expression` comes out and is not in the script, that is reported as `script_obfuscation`

This part works out what stands in the text of a script and runs nothing; a JScript or JavaScript file is carried out as well, which is described under [What a script does when it is run](#what-a-script-does-when-it-is-run). The result is reported with the chain `resolved text`, and only if it shows a host, a command or packed text that the file does not show anyway. An address on a host that the file names in the open is added to the URLs and is no indicator. Nothing is run. In VBA, VBScript, JavaScript and batch files loops, branches and calls are not followed; in PowerShell `if`, `switch`, functions and what a command other than `ForEach-Object` does after a bar are not. What depends on the system, apart from the names above, stays unknown. All loops of a script together go round at most 200,000 times.

### QR codes in pictures

A QR code leads the reader to an address that is nowhere in the file as text. It is in a picture, and the reader opens it with a phone, which the protection of the computer and of the mail server does not see. The pictures of a file are decoded, the QR codes in them are read, and what they say is searched like the text of the file: an address is among the URLs of the report and is checked like every other.

| Where | Which pictures |
|---|---|
| Email messages and MHTML documents | The pictures in the text of the message and the attached pictures |
| PDFs | The pictures of the file (`/Subtype /Image`): JPEG pictures, and pictures that are rows of points in grey, in red, green and blue, in four inks, with a list of colours or with one bit a point, also with rows written as differences (`/Predictor`) |
| Office Open XML files | The PNG, JPEG, GIF and BMP pictures among the parts (`word/media/` and the like) |
| Everywhere else | A picture that is embedded, attached or unpacked: in an RTF or OLE file, a OneNote section, an archive, a page |

| Indicator | What it says |
|---|---|
| `qr_code_url` | A QR code leads to an address. The evidence names the picture and the address. Weight 2: tickets, invoices and adverts have QR codes as well, so the address counts for more than the code, and the checks for URLs are applied to it |
| `qr_code` | A QR code says something that is no address. No weight |
| `qr_code_drawn` | A QR code is not a picture but is drawn (see below). Weight 3, added to that of the address: a ticket or an invoice has its code as a picture, and a code that is drawn is made to pass a search for pictures |

#### Codes that are drawn

Senders that know that pictures are searched for codes draw the code without a picture. Three ways of this are read:

| How the code is drawn | Where it is read |
|---|---|
| With block characters in text: `█` for a dark cell, or the half blocks `▀` and `▄` for two rows in one line, also written as `&#9608;` and the like | The plain text and the pages of messages, pages that are attached, HTML files |
| With the cells of a table, each cell with a dark or a light ground (`bgcolor`, `background-color`, `background`, as `#000`, `#1a1a1a`, `black` or `rgb(...)`) | The same pages |
| With boxes that a page of a PDF fills: `x y w h re f` for each dark cell or run of cells, or a path of four corners, in black, grey, colour or ink | The pages and forms (`/Subtype /Form`) of a PDF |

The cells are put together, drawn as a picture and read like one. A table or a board of boxes that is no code gives nothing.

A code is read if it is dark on light or light on dark, straight or turned, alone or somewhere in a larger picture. The pictures are decoded with the `image` crate and the codes are read with the `rqrr` crate.

### Shellcode

Data that is no file of a known kind is searched for what shellcode starts with or needs: code that finds its own address (`call`/`pop`, `fnstenv`), the lookup of the loaded modules through the process environment block (`fs:[0x30]`, `gs:[0x60]`), the start of common loaders, and long runs of `nop`. The search is made in one pass for the data as it is and under every XOR key of one byte.

| Indicator | What it says |
|---|---|
| `shellcode` | Patterns of shellcode were found, with the place and, if there is one, the XOR key; or code was found by running it (see below) |
| `hidden_program` | A Windows program is in the data under a key: an XOR key of 1 to 16 bytes, or a key that is added to every byte. The program is told by the text that every Windows program has near its start, and is taken from its `MZ` header on |
| `shellcode_behavior` | Running the shellcode in a machine of its own showed what it does: the functions of Windows it calls, or that it looks for the libraries of Windows to resolve functions |

Shellcode that no pattern marks is found by what it does (Polychronakis et al., 2010). Shellcode for Windows has to find the libraries of the process, and the way that works on every version is to read the process block through the segment of the thread. Where no pattern is found, the data is run from each place where such a read stands (`mov`, `add`, `xor` or `push` with the prefix `FS`, from the address 0x30 or from an address in a register) and from each of the 16 bytes before it, which set the registers. A run counts if it reads the list of loaded libraries and then the names of the functions of a library, or calls a function. Bytes that are not code do not do that. The first 24 such places of a block of data are tried.

Of 77 shellcodes for 32-bit Windows that are public (OffSec, n.d.), each put between bytes that are not code, the patterns mark 12, and 31 are found with the runs. 37 of the others jump to fixed addresses of one version of Windows and do not look for the libraries, so that nothing tells them from other bytes. In the bytes of 3,711 ordinary files (1.7 GB: documents, PDFs, pages and scripts), read as if they were such data, the runs find nothing. Of 6,578 PDFs that do harm, one has shellcode in its script that no pattern marks: the run finds it and shows that it downloads a program and starts it. No set of documents with exploits was at hand, so how many more such documents are found in practice was not measured.

When shellcode is found, it is run in a small machine of its own (`src/emulate.rs`) to see what it does. The machine is a reader of 32-bit x86: it has the registers and a few blocks of memory, and it carries out one instruction by changing them. Nothing of the computer is used, no instruction of the file is run on the processor, and no function of Windows is called. The machine starts from each place a pattern was found, as the bytes are and under the one-byte key the pattern was found with.

The machine has a list of the libraries of Windows that a 32-bit process has, with the names of their functions, and the part of Windows that a program reads to find them (the process environment block and the module list). So shellcode that finds `kernel32` through the environment block, reads the export table and resolves functions, by their name or by the sum of their name, reaches the functions of the machine. A call to one is not carried out; it is written down with its arguments, and answered with a number that lets the code go on. The texts among the arguments — addresses, commands, names of files — are added to the text of the file, so URLs that only appear while the code runs are found.

A decoder stub that takes the key off the rest of the shellcode is run as well: what it lays bare in the bytes is read afterwards for URLs, files and more shellcode. A run stops at an instruction the machine does not know, at memory that is not there, when the code ends its own process, or after a set number of steps, so that a file can never make it run without end. Because the code is read and not run on the processor, what a step does is worked out, so the arguments of a call and the bytes a decoder lays bare are shown without the shellcode ever running on the computer.

### Archives and disk images

Documents and programs are sent packed, often with a password that the message gives, and in disk images, whose files Windows opens without the mark that they came from the internet. A ZIP archive, a gzip file and an ISO disk image are looked into: every file inside is listed with its size, SHA-256 and kind, and a document inside is examined as it would be on its own, with its findings reported under the name of the file. With `--extract` the files are saved.

| Indicator | Meaning |
| --- | --- |
| `disk_image` | The file is a disk image (ISO, VHD, VHDX) |
| `risky_file_inside` | A file inside is of a kind that runs when it is opened, by its name |
| `misleading_name` | A name such as `invoice.pdf.exe`, or one with a long run of blanks before its ending |
| `encrypted_archive` | Files of a ZIP archive are protected with a password that is not known. Their names are still listed |
| `password_in_message` | The protected files open with a word of the message that the archive is attached to. They were decrypted and read |
| `decrypted` | The protected files open with a password that was given. They were decrypted and read |
| `starter_with_program` | A shortcut or script is packed together with a program |
| `archive_ambiguity` | The directory and the entries of a ZIP archive do not say the same: see under Office Open XML files |

A ZIP archive is read from its end and from its entries, so files of a second archive in the same file, and files that the directory does not list, are examined as well.

The names of an ISO image are taken from its long-name (Joliet) list when it has one. RAR, 7-Zip and Cabinet archives and VHD and VHDX images are named as what they are and not unpacked.

### Excel 4.0 macros

An Excel 4.0 macro is a sheet of formulas. In `.xlsm` files the formulas are text, in `.xls` and `.xlsb` files they are rows of tokens. Both are read and reported as formulas, and the text in them is searched for URLs.

| Indicator | Functions |
|---|---|
| `xlm_runs_program` | `EXEC`, `CALL`, `REGISTER`: starting a program or calling a function of a Windows library |
| `xlm_writes_file` | `FOPEN`, `FWRITE`, `FWRITELN` |
| `xlm_obfuscation` | `FORMULA` and `FORMULA.FILL`, which write formulas while the macro runs, `GET.NOTE` and `EVALUATE`, and text put together from `CHAR` calls |
| `xlm_checks_environment` | `GET.WORKSPACE`, `GET.CELL`, `GET.DOCUMENT`, `GET.WINDOW`, `GET.WORKBOOK`, which macros use to find out whether they are being analyzed. For `GET.WORKSPACE` the report says what is asked: the size of the window (13, 14), whether there is a mouse (19), whether the computer can play sounds (42) and others |
| `xlm_hides_sheet` | `WORKBOOK.HIDE`, `HIDE`: the macro hides a sheet or a window while it runs |
| `xlm_waits` | `ON.TIME`, `WAIT`: the macro waits, or sets a time at which it goes on |
| `xlm_worked_out` | Not a function: what the macro builds while it runs was worked out (see below). No weight |
| `xlm_followed` | Not a function: the macros were followed from their start, and that showed what the formulas as written do not (see below). No weight |

#### What a macro builds while it runs

A macro seldom holds its command as it is. It joins it from single characters (`CHAR(104)&CHAR(116)...`), takes pieces of it from cells of other sheets, and writes the formulas that do the work into the sheet with `FORMULA` while it runs. The cells of all sheets are read, with the texts that cells share and the defined names, and the formulas of the macro sheets are worked out from them:

- `CHAR`, `CODE`, `MID`, `LEFT`, `RIGHT`, `LEN`, `UPPER`, `LOWER`, `TRIM`, `REPT`, `SUBSTITUTE`, `REPLACE`, `CONCATENATE`, `T`, `N`, `VALUE`, `INT`, `ABS`, `ROUND`, `MOD`, `SUM`, `IF`, `NOT`, `&`, the arithmetic and the comparisons are worked out, and so are the cells and the names that they are given
- What `FORMULA`, `FORMULA.FILL`, `FORMULA.ARRAY` and `SET.VALUE` write into a cell, and what `SET.NAME` gives a name to, is noted. A text that is written and starts with `=` is read as a formula, which may write another
- A formula that says more once its pieces are put in, and every formula that was written by another, is reported under `xlm_worked_out` with its cell, for example `Macro1 R6C1, written by Macro1 R4C1: CALL("urlmon","URLDownloadToFileA",...,"http://...")`. It is searched for the functions of the table above, for URLs and with the checks for scripts, and listed under `decoded` with the chain `Excel 4.0 formulas`

#### Following a macro from its start

Before the formulas are gone through one by one, the macros are followed as Excel runs them. The start is the cell of a name that Excel runs by itself (`Auto_Open`, `Auto_Close`, `Auto_Activate`), or else the first formula of each macro sheet. From there the formulas are taken down the column:

- `GOTO` goes to its cell, `RUN` runs the macro at its cell and comes back at `RETURN`, and `HALT`, `CLOSE` and `QUIT` end the way
- `IF` with two or three pieces does the piece that its question picks. `IF` with one piece starts a block: with `ELSE.IF`, `ELSE` and `END.IF` the part whose question holds is entered and the others are passed over
- `FOR` ... `NEXT` and `WHILE` ... `NEXT` go round as often as they say, with `BREAK` to leave. So a text that a loop puts together one character at a time, each from a cell or from a text with a key taken off, is there in full when the macro uses it
- What `FORMULA`, `SET.VALUE` and `SET.NAME` write is written at that step, and a formula that was written is done when the macro comes to its cell

Two things are done where a macro asks what the file does not say:

- **Questions about the system** have the answer of an ordinary computer on which the file was opened by a person: `GET.WORKSPACE` gives a Windows system (1), a current Excel (2), a window of 1536 by 864 (13, 14), a mouse (19), sound (42) and no single steps (31), and `GET.WINDOW` a window that is shown and is as large as it can be. A macro that ends when it finds itself in an analysis machine goes on here. `ISNUMBER(SEARCH(...))`, `AND`, `OR`, `MAX` and `MIN` are worked out for these questions. The questions are still reported under `xlm_checks_environment`
- **Other questions** (the day, a file, a cell of the window) have no answer. If it matters which way the macro goes, both are followed, each from the same state, up to 24 times for one start. The way on which the most telling functions were reached and the most was written is the one that counts

What was written on that way stays written, and the formulas are then gone through as described above, which also reports formulas that lie off the way. A call of `EXEC`, `CALL`, `REGISTER`, `FOPEN` and the like that was reached with other pieces than the cells give in the end is reported as it was when it was reached, with `reached from` and the start. `xlm_followed` says for each start what following added, how many ways were tried, and whether answers about the system were used.

Nothing is run. Following stops after 200,000 steps over all ways, and a loop that makes a text longer without end is left. Outside of following, a function that asks for the time, the window, a file or the system has no result, and what depends on it stays as it is written.

### Text in the cells of a sheet

Some families of malicious workbooks keep their addresses in the cells of a plain sheet and put them together in a macro. Three ways of this are undone, in `.xls`, `.xlsx`, `.xlsm` and `.xlsb` files:

| How the text is kept | What is reported |
|---|---|
| Numbers that are character codes, along a row or down a column | `numbers in cells` |
| Numbers that say where in the text the character belongs whose code is the number of their row | `the rows of numbered cells` |
| A text whose letters are shifted by the digits of another text of the same sheet | `letters shifted by digits` |

A text that comes out of numbers is reported only if it has an address that starts with `http://` or `https://`, or the name of a program that runs commands, as any run of numbers gives some text. A text that comes out of shifted letters is also reported if it names hosts with paths. The indicator is `cell_packed_text`, and the text is listed under `decoded`.

### OneNote sections

A file that is attached to a page of a `.one` section is kept whole inside it. Sections are sent with a script or program attached, under a picture that asks the reader to double-click.

| What is examined | How |
|---|---|
| Attached files | Every file that is kept in the section is taken out. Pictures are left aside. Every other file is an indicator and is reported with its size, SHA-256 and kind, and a program, script or shortcut is an indicator of its own |
| Names | The names of attached files of a kind that runs when it is opened (`.hta`, `.vbs`, `.js`, `.bat`, `.cmd`, `.ps1`, `.lnk`, `.exe` and others), searched in the text of the section |
| Documents inside | An attached Office, RTF or OLE file is examined in the same way |
| URLs | In the whole section, as single bytes and as two-byte characters |

### VBA macros

The source of every module is unpacked from the VBA project and put into the JSON report under `macros`, with its length and SHA-256. Modules without a line of their own, as every sheet of a workbook has one, are left out. If the list of modules is broken or was changed to mislead, the source is found by how it starts.

| Indicator | What is searched in the source |
|---|---|
| `auto_run_macro` | A procedure that runs by itself: `AutoOpen`, `Document_Open`, `Workbook_Open`, `Auto_Close` and others |
| `macro_runs_program` | `Shell`, `WScript.Shell`, `Shell.Application`, `Win32_Process`, `powershell`, `cmd /c`, `mshta`, `rundll32`, `regsvr32` and others |
| `macro_downloads` | `URLDownloadToFile`, `XMLHTTP`, `WinHttpRequest`, `Net.WebClient`, `ADODB.Stream` and others |
| `macro_injects_code` | `VirtualAlloc`, `WriteProcessMemory`, `CreateThread` and the other Windows functions used to run code in memory |
| `macro_changes_security` | The macro security settings of Office in the registry |
| `macro_persistence` | The `Run` keys of the registry, the startup folder, `RegWrite` |
| `macro_obfuscation` | Text that is put together from many `Chr` calls, turned around with `StrReverse`, or packed in one long run of letters. Also 20 or more pieces of one or two characters that `Mid` takes out of a text at a place written as a number, and a procedure with `Sub` or `Function` in one line and its name in the next |
| `macro_calls_windows`, `macro_writes_file` | Declared functions of Windows libraries, and writing or copying files. These say little alone and have almost no weight |
| `vba_stomping` | Not searched in the source: the compiled form of the macros has texts, or calls of functions such as `Shell` and `CreateObject`, that their source does not have |

A line that ends in a space and an underscore goes on in the next line. The source is searched with such lines put together, as Office reads them: `Private Sub _` with `Document_Open()` in the next line is an `auto_run_macro`. The Emotet documents of 2020 are written like this, to keep the name out of a search that reads the source line by line.

Next to the source a VBA project keeps a compiled form of its macros (p-code), and Office runs the compiled form when the file is opened with the version that wrote it. A file whose source was replaced with a harmless one, or emptied, still runs what was compiled (VBA stomping).

The compiled form of each module is taken apart into its instructions and compared with the source of the same module:

- Every text in quote marks that an instruction loads must be in the source
- A function from a list of telling ones (`Shell`, `CreateObject`, `URLDownloadToFile`, `VirtualAlloc` and others) that an instruction calls must be in the source
- A source that has no statement must not have a compiled form that calls procedures

If one of these does not hold, `vba_stomping` is found with a weight of 7, and its evidence names the module and what only the compiled form has. Then the instructions of every module are put into the JSON report under `pcode` of the macro, one line of the source after the other, as the tool pcodedmp writes them:

```text
Line #1:
	LitStr 0x0001 "w"
	Ld ActiveCell 
	MemSt FormulaR1C1 
```

The procedures, names and texts of the compiled form are then searched as the source is, so the other indicators of this table are found in a stomped file as well, with `(compiled form)` in their evidence, and its URLs are added to those of the file. With `--pcode` the instructions are in the report for every file, and `--extract` saves them as `pcode_01_<module>.txt`.

Other names than those of the list are not compared with a source that has statements. Where a name is kept in the project depends on the version of Office that wrote the file, and for some versions the names of the instructions are read from the wrong place. A text is whole inside the instruction and cannot be read wrongly in this way.

If the compiled form cannot be taken apart to its end, it is searched for a list of telling words that the source does not have (weight 5). A name that was deleted from the source can stay behind in the compiled form and be found by this.

Each of these is an indicator with a weight. The weights of the indicators that were found, and the URL checks, add up to the score.

## Files that are alike

Files that were made by the same hand or the same kit have things in common that their hashes do not show. For every file the report lists such things as `fingerprints`, each written so that it is the same in every file that has it:

| Kind | What it is | When files share it |
|---|---|---|
| `macro` | The source of one macro module or script, without comments, in small letters, with every text and every number left out | The same code with other addresses, keys or file names in it |
| `code_sketch` | A sketch of all macros and scripts of the file: 64 numbers that are taken from its runs of five words | Code of which about nine tenths are the same: lines were added, taken out or changed |
| `embedded_file` | The SHA-256 of an embedded or attached file of 512 bytes or more | The same file is inside |
| `unpacked_text` | The SHA-256 of a text that was unpacked | The same packed script or command |
| `url` | An address with a path, or on a host that is a number | The same address |
| `author_and_creation` | The author and the time of creation that the file states | The files come from one first file that was saved again and again |

Left out is what files of every origin share: the addresses of the Office and PDF formats and of certificate authorities, the first page of a site, the times of creation that Office puts into every new file, and code of fewer than 40 words.

With `--batch-dir`, the files that share a fingerprint are put into groups in the summary, under `similar_files`. Each group has its `files` and what is `shared`: the `kind`, the `value` and the files that have it. A file is in a group if it shares something with one file of the group, not with all, so a group can be a chain. For code that is alike and not the same, each file is listed once with one file that it is like.

A fingerprint says that files are alike, not that they are harmful: the forms of one company are a group as well. It adds nothing to the score. Its use is to work on one file of a group and know the rest, and to find the files of one sender with a harmless look among those that were found.

With `--iocs` the fingerprints are in the CSV file with the kind `fingerprint`, so files of different runs can be compared by them.

## Rules of your own

With `--rules` the program matches rules that are written in a part of the YARA language. A rule is matched against the file as it is, and against everything that was taken out of it: embedded and attached files, the source of macros and scripts, and text that was unpacked or worked out. So a rule for an address or a command also matches where a macro only builds it while it runs.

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

A rule that matches is an indicator with the name `rule_<name>`, the `description` of its `meta`, and as evidence where it matched and the first place of each string. It adds the `weight` of its `meta` to the score (0 to 20), or 5 if it states none. A `private` rule is not reported.

| What is read | |
|---|---|
| Strings | Text with `nocase`, `wide`, `ascii` and `fullword`. Hex strings with `??`, half bytes (`4?`, `?4`), jumps (`[4]`, `[2-6]`, `[2-]`) and alternatives (`( AA \| BB CC )`). Regular expressions with the flags `i` and `s`, and `nocase` and `fullword` |
| Conditions | `and`, `or`, `not`, brackets, `$a`, `#a` with comparisons, `$a at N`, `$a in (N..M)`, `any`/`all`/`none`/a number `of them` or `of ($a, $b*)`, also with `in (N..M)`, `filesize` (with `KB`, `MB`), `uint8`/`uint16`/`uint32`/`int8`/`int16`/`int32` and their `be` forms, arithmetic, and the names of rules that stand before |

Everything else is refused when the rules are loaded, with the rule and the reason, and the program ends with exit code 2 before any file is read: modules and `import`, `include`, `global` rules, loops (`for`), the places and lengths of matches (`@a`, `!a`), the `xor`, `base64` and `private` modifiers of strings, `wide` and `\b` in regular expressions, `matches` and `contains`, and sets of rules. No rule is taken to mean something that it does not say.

Where this differs from YARA: `filesize` is the size of what the rule is matched against, which for an embedded file is that file. At most 10,000 matches of a string are counted, and at most 64 MB of one piece of data are searched. An integer at a place outside the data makes the comparison it stands in not hold. Regular expressions are read by another program than YARA's, so a pattern that is unusual may match differently: test your rules.

## Limits

- An encrypted PDF that needs a password that was not given is not decrypted. Its names and structure are examined as they are, the report says that it is encrypted, and what is inside its strings and streams stays unseen. PDFs that are encrypted with a certificate are not decrypted
- Of the streams of a PDF, the object streams, the streams with JavaScript, the embedded files and the drawing commands of pages are decoded. Other streams are not searched
- What a picture shows is not read. A lure whose words are all in its picture, with more than one or two pages and links to several hosts, has no sign that is counted. A flyer or an invoice of one page with a picture and one link has the signs of a lure: two signs are medium and no verdict. The lists of link shorteners and of free hosting services are short and grow old. The text of a page is read with the tables of its fonts, and a font without a table whose codes are not the characters they show gives no text
- Only links with an address (`/URI`) are compared with pictures. A picture that is drawn in pieces, or a page that is one picture with text drawn as lines, may not be told from an ordinary page
- Packed text is unpacked only in the forms listed above. Text that is encrypted with a longer key, or built by code that has to run and is not one of the forms that are followed (a loop in VBA or JavaScript, for example, or a PowerShell text that is protected with a key as a `SecureString`), stays unseen. A JScript or JavaScript file and the JavaScript of a PDF are carried out only in the machine that is described under Script files, with its bounds and with answers of its own to what the script asks; other scripts are not run. Shellcode is run only in the machine that is described under Shellcode
- A decoded stream may have at most 16 MB, and all object streams of a file together 64 MB. A script stream that unpacks to more is read with its long runs of one byte cut short, up to 1 GB of unpacked data, and only if its last filter is Flate. What was not read is listed in the report under `analysis_notes`
- A stream with a wrong `/Length` whose packed data holds the words `endstream` and `endobj` one after the other by design is cut there. Readers differ in where they end such a stream, and one reading is taken. The image filters (DCT, JPX, CCITT, JBIG2) are not decoded, so a script behind one of them is not read; a reader does not run such a script either
- The compiled form of a macro is taken apart into instructions, not turned back into source, and it is not run. A stomped file is found if its compiled form has a text, or a call of a function of the list, that the source does not have. A source that was replaced with one that has all the same texts and calls is not found. For some versions of Office the names in the instructions are wrong, the texts are not. Forms and the cache that Office keeps for running (`__SRP_` streams) are not read
- A program that is hidden under a key is found if the key is added to every byte or is an XOR key of up to 16 bytes that is used over and over. A key that changes from byte to byte, or one that leaves some bytes as they are, is not found
- Shellcode is found by running it only if it reads the process block in one of the forms that are listed, in the first 24 such places of a block of data, and as it is: not under a key, and not if a decoder has to run first that no pattern marks. Shellcode that jumps to fixed addresses is not found
- The machine that runs the shellcode reads 32-bit x86 only, not 64-bit, and knows the common instructions, not those for numbers with a point beyond what shellcode uses to find its place, nor those of later sets (SSE and the like). It knows a set list of the functions of Windows; a call to a function that is not in the list is written down by the name the code asks for but answered with a number only. It does not read or write files, reach the network or keep what a call changed on the computer, so code that goes on only if a real file or a real answer is there stops early. A run is bounded in its steps, so a decoder that needs very many rounds may not finish
- QR codes are read from pictures, and from the three ways of drawing them that are listed. Not read is a code that a page draws with coloured `div` or `span` boxes or with styles that are named by a class, one that is light boxes on one dark box, one that a PDF draws with curves, with a pattern or under a transform of its own for each box, a code in an SVG picture, and a picture in a PDF that is packed as fax data (CCITT), JBIG2 or JPEG 2000, or a WebP, TIFF or EMF picture. A picture with a side of more than 6,000 points is not read, and of a PDF the first 60 pictures and of an Office file the first 40. Other codes than QR codes (Aztec, Data Matrix) are not read
- Of a form in a PDF the scripts are read. What the form shows, and pictures that are packed into it, are not
- A file that is protected with a password that is not known is reported as such and not read. Decrypted are the new Office files, the workbook stream of the older Excel files, PDFs and the files of ZIP archives; the older Word and PowerPoint files and other archives are not
- Excel 4.0 macros are not run. They are followed through `GOTO`, `RUN`, `IF` and loops from where they start, with the answers of an ordinary computer to what they ask about the system. A value that the macro works with and that the file does not give (the day of the month as a key, the content of a file, a number that the user types) is not guessed: a text that is decoded with it stays unseen, as SYMBEXCEL-style solving for such values is not done. `FOR.CELL` loops, macros that are run by a name given as text, and functions that are not in the list are passed over, and of an area that is written to only the first cell is noted. What depends on the notes of cells (`GET.NOTE`) stays unseen. In `.xlsb` files the formulas of macro sheets are read, and of other sheets the values that the cells held when the file was saved
- Text in the cells of a sheet is found only if it is kept in one of the three ways listed. Addresses that a text of shifted letters gives without their start (`host/path`) are in the report as text and not among the URLs
- In the older Word, Excel and PowerPoint files the text is searched as bytes. Their structure is read only as far as the tables above say
- Of a OneNote section only the attached files and the text are read, not the structure of its pages. Notebooks that are packed into one file (`.onepkg`) are not read
- A message that breaks the rules is read in the ways that are listed under Email messages. A mail program may read it in yet another way, and what only that reading shows stays unseen
- Text that a message hides is found by the styles that are listed. A style sheet rule with a longer selector (`div.a > p`), a style that a mail program takes from elsewhere, and text that is hidden behind a picture or made unreadable in another way are not followed. No set of ordinary messages of today with their HTML is public, so the ordinary side was measured on templates and on old mail: how many ordinary newsletters hide 1,000 characters or more is not known, and `hidden_text` has a low weight for that reason
- The line of the sender is read for the ways that are listed. The ways of Shen et al. (2021) that need the servers (what was said when the message was handed over, what a forwarding service signs) cannot be seen in a file. An address with two `@` is not counted
- SPF, DKIM and DMARC are not checked by the program: it reports the results that the receiving server noted in the header lines, and a message without those lines is not judged. The HTML text of an Outlook message (`.msg`) is searched only for URLs
- Script in a page is searched as text and not run, so what it builds while it runs stays unseen
- The techniques that hide the code of a script are told for JavaScript and JScript only, and only those that leave marks in the words of the script. Code that is never run, checks that keep a script from being read in a debugger or made readable again, and names that were made short by a program are not told: a script that was only made small has none of the marks. A program that hides code in a way of its own, or with numbers below the least that is counted, is not found. A script that mixes two languages may be read as the wrong one. The line that the evidence names is where a stretch of 2,000 words starts, not where the technique is
- Files in a ZIP archive that are protected with a password are read only if the password was given or is a word of the message that the archive is attached to. A password that the message shows in a picture, or puts together from a hint, is not found. RAR, 7-Zip and Cabinet archives and VHD and VHDX images are not unpacked. Of an ISO image the ISO 9660 and Joliet lists of files are read, not a UDF list alone. At most 1,000 files and 128 MB are read from one archive
- The embedded files, the JavaScript and the links of an encrypted PDF that could not be opened are not read
- A ZIP file of more than 4 GB (ZIP64), entries that are packed in another way than Deflate, and archives in several volumes are not read
- A file that is none of the kinds that are read is refused. A file is read as a PDF if it is named `.pdf` or has a mark of a PDF (`%PDF` near its start, `endobj` or `startxref`)
- A file is read as a second kind only in the ways that are listed under A file of two kinds. A file that is at once two kinds that are not listed there, such as a picture with script that another program takes from it, is read as one kind. No copy of Office, of a PDF reader or of a mail program was at hand: what those programs do with a file that breaks the rules is taken from the papers that are named, and the program reads every reading they describe
- The score is a help for sorting files, not a verdict. A low score does not show that a file is harmless

## Install

The [releases](https://github.com/jcole-sec/maldocscan/releases/latest) have the program for Linux, Windows and macOS (Apple silicon), and a file `SHA256SUMS` with their checksums. For another system, or the newest state, build it:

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
| `<FILE>` | Path to the suspect file |
| `--batch-dir <DIR>` | Analyze every document in a folder, chosen by the ending of its name (`.pdf`, `.rtf`, `.doc`, `.dot`, `.xls`, `.xlt`, `.xla`, `.xlm`, `.ppt`, `.pot`, `.pps`, `.ppa`, `.msg`, `.eml`, `.mht`, `.mhtml`, `.one`, `.lnk`, `.htm`, `.html`, `.hta`, `.svg`, `.zip`, `.iso`, `.img`, `.gz`, `.rar`, `.7z`, `.cab`, `.vhd`, `.vhdx`, `.js`, `.jse`, `.vbs`, `.vbe`, `.wsf`, `.wsh`, `.ps1`, `.psm1`, `.bat`, `.cmd`, `.sct`, `.settingcontent-ms`, `.docx`, `.docm`, `.dotx`, `.dotm`, `.xlsx`, `.xlsm`, `.xltx`, `.xltm`, `.xlam`, `.xlsb`, `.pptx`, `.pptm`, `.potx`, `.potm`, `.ppsx`, `.ppsm`, `.ppam`, `.sldx`, `.sldm`) |
| `--recursive` | With `--batch-dir`, also the folders below it |
| `--workers <N>` | With `--batch-dir`, how many files are analyzed at the same time (default: the number of processors, at most 8) |
| `-o, --output-dir <DIR>` | Where the reports are saved (default: `pdf_analysis_reports`) |
| `--extract` | Save the source of macros and the embedded files next to the reports |
| `--iocs` | Save a CSV file of hashes, URLs, domains, embedded files, macros and indicators |
| `--json` | For a single file, print the JSON report instead of the summary |
| `--password <TEXT>` | A password to try on encrypted Office files, PDFs and ZIP archives. Can be given more than once |
| `--pcode` | Put the compiled form of every VBA module into the JSON report, as a list of its instructions. Without this option it is there only if `vba_stomping` was found |
| `--rules <PATH>` | Rules of your own to match, see [Rules of your own](#rules-of-your-own): a file, or a folder of `.yar` and `.yara` files |
| `--fail-on <SEVERITY>` | End with exit code 3 if a file is `low`, `medium` or `high`, or above |
| `-V, --version` | Print the version |

For each file a JSON report and a text report are saved, and for a batch also a summary of all files, with the groups of files that are alike (see [Files that are alike](#files-that-are-alike)).

With `--extract`, the source of every macro and every embedded or attached file is saved into a folder `<name>_extracted_<time>` next to the reports. The files are named `macro_01_<module>.txt`, `file_01_<start of the SHA-256>.bin` and `unpacked_01_<start of the SHA-256>.txt`, whatever they are, so that nothing can be started from the folder by mistake. `index.txt` in the folder says which file is what, and the report names the folder in `extracted_to`. The saved files may be harmful: handle them as you handle the document itself. Of a PDF the embedded files, the JavaScript and what was unpacked from them are saved.

## Use by other programs

- `--json` prints the report of a single file to standard output and nothing else, so it can be piped into `jq` or another program. The reports are saved as well
- `--iocs` saves `<name>_iocs_<time>.csv`, or `batch_iocs_<time>.csv` for a folder, with one line for each thing that can be searched for elsewhere. The columns are `file`, `file_sha256`, `severity`, `score`, `kind`, `value`, `detail`, and the kinds are `file_hash`, `url`, `domain`, `embedded_sha256`, `macro_sha256`, `property` (the name is in `detail`), `indicator`, `attack` and `reason`. A value that a spreadsheet could read as a formula has a quote mark in front
- `--fail-on medium` ends with exit code 3 if the file, or any file of the folder, is of that severity or above. Without it the exit code is 0 when the analysis worked, 1 when a single file could not be analyzed and 2 for wrong use

```bash
maldocscan suspect.docm --json | jq '.triage'
maldocscan --batch-dir ./incoming --iocs --fail-on high -o ./reports || echo "hold the mail"
```

## Report

The JSON report has the hashes of the file (`metadata`), its kind (`file_type`: `pdf`, `rtf`, `ooxml`, `ole`, `onenote`, `mime`, `lnk`, `html`, `script` or `archive`), what was found and the score with its reasons (`triage`). `fingerprints` has what the file can have in common with others (each with `kind`, `value` and `of`). `triage` also has `attack`: the techniques of MITRE ATT&CK that the indicators of the file stand for, each with `id` and `name`.

For every kind of file but a PDF, what was found is in `document`: a `description` of the file, its `parts`, the `macros` (each with `name`, `size`, `sha256`, `source` and, for a VBA module whose compiled form is given, `pcode`), the `indicators` (each with `id`, `description`, `weight`, `count`, `evidence` and, where it stands for techniques of MITRE ATT&CK, `attack`), the `properties` that the file states about itself, the `embedded` files (`name`, `kind`, `size`, `sha256`), `urls`, `domains`, `url_risks` and `analysis_notes`, and the text that was unpacked in `decoded` (each with `chain`, `size`, `sha256` and `text`).

For a PDF, what was found is in `features`, and what was found in its JavaScript and its embedded files is in `document`. Some names in `features` come from the tools that earlier versions ran and are kept so that existing readers of the report still work:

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
| `click_targets` | The links that cover a picture or much of a page: `page`, `url` and `why` |
| `layout` | What the pages show and where the links go: `pages`, `links`, `link_hosts`, `largest_link` (share of its page) with `largest_link_url`, `link_over_picture`, `pictures_on_first_page`, `bait_on_first_page`, `pdf_links`, `pdf_link_hosts`, `text_length`, `text` (the first 600 characters) and `asks` (what the text asks the reader to do) |
| `properties` | What the file says about itself in its `/Info` dictionary: `author`, `application`, `producer`, `title`, `subject`, `created`, `modified` |
| `encryption` | What the file states about its encryption, whether it was `opened` and with which `password`, or `null` |
| `analysis_notes` | What could not be read, and why |

The fields `tools` and `commands` of earlier versions, which held the paths and the printed output of the outside tools, are no longer there.

### Techniques of MITRE ATT&CK

Most indicators stand for a technique of ATT&CK, and name it: `remote_template` is T1221 (Template Injection), `dde_field` is T1559.002 (Dynamic Data Exchange), `vba_stomping` is T1564.007, `html_smuggling` is T1027.006, `clipboard_lure` is T1204.004 (Malicious Copy and Paste), `disk_image` is T1553.005 (Mark-of-the-Web Bypass). The techniques of all indicators of a file are listed in `triage.attack`, in the text report and in the IOC file. The identifiers and names are those of ATT&CK Enterprise version 20.2, against whose published data the table in `src/attack.rs` was checked. An indicator that fits no technique well names none, and the techniques add nothing to the score.

### Properties

What a file says about itself is listed in `properties`: `author`, `last_modified_by`, `title`, `subject`, `company`, `manager`, `template`, `application`, `created`, `modified` and `revision`, as far as the file has them. They are read from `docProps/core.xml` and `docProps/app.xml` of an Office Open XML file, from the property streams of an OLE file, from the `\info` group of an RTF file and from the `/Info` dictionary of a PDF. Whoever made the file wrote them, so they say nothing on its risk and add nothing to the score. They are there because files that were made together often share an author, a template or a time, and can be found by them.

## Development

```bash
cargo fmt --check
cargo clippy --all-targets
cargo test
```

The code is in `src/main.rs` (options, scoring, reports), `src/keywords.rs` (names, words, entropy, readable text), `src/objects.rs` (objects, object streams, URIs, JavaScript, encryption), `src/pdfcrypt.rs` (decryption), `src/links.rs` (links over pictures) and `src/filters.rs` (stream decoders) for PDFs, `src/rtf.rs` for RTF files, `src/zip.rs`, `src/ooxml.rs` and `src/xlsb.rs` for Office Open XML files, `src/cfb.rs` and `src/ole.rs` for OLE files, `src/crypt.rs` for decrypting them, `src/vba.rs` for VBA macros, `src/pcode.rs` for their compiled form, `src/xlm.rs` for the formulas of Excel 4.0 macros and `src/cells.rs` for what they build and for text in the cells of a sheet, `src/onenote.rs` for OneNote sections, `src/mime.rs` for email messages and MHTML documents, `src/lnk.rs` for shortcuts, `src/html.rs` for pages, `src/script.rs` for script files, `src/obfuscation.rs` for the techniques that hide the code of a script, `src/conceal.rs` for text that a message does not show, `src/decode.rs` for packed text, `src/fold.rs` for what scripts build from their constants, `src/interp.rs` for carrying out JScript in a machine of its own, `src/shellcode.rs` for shellcode, `src/emulate.rs` for running it, `src/archive.rs` for archives and disk images, `src/rules.rs` for the rules of the user, `src/attack.rs` for the techniques of ATT&CK, `src/similar.rs` for what files have in common, `src/qr.rs` for QR codes in pictures, and `src/document.rs` (indicators, embedded files) for what all documents other than PDFs share. `tests/cli.rs` runs the program on files that it puts together itself. The encrypted PDFs in `tests/data` are harmless files of one page that were encrypted with another program (pypdf), so that the decryption is checked against work that is not its own. `tests/data/pcode_project.bin` is the VBA project of a harmless workbook from the test files of Apache POI (Apache License 2.0), which Excel compiled. The pictures `tests/data/qr_*` are QR codes that were made for these tests with the Python package `qrcode`. No malware samples are in this repository.

## License

The program is under the MIT license, except `src/pcode.rs`. That file is a translation of parts of [pcodedmp](https://github.com/bontchev/pcodedmp) by Vesselin Bontchev and is under the GNU General Public License, version 3 or later, see `LICENSE-GPL-3.0`. A program that is built with that file, as every build from this repository is, can be passed on only under the terms of the GNU General Public License.

## References

The techniques of this program were taken from the books and papers below, and from the public tools and data that are named with them. The table says which source a technique comes from. What is written there about how a check is kept exact is this program's own.

| Technique | Source |
|---|---|
| What a script builds from its constants | Kleymenov and Thabet (2022, Chapter 10); Mohanta and Saldanha (2020, Chapter 20); Tiepolo and Sorensen (2026, Chapter 9) |
| Actions in PowerPoint files, `.SettingContent-ms` files, encoded scripts (`.vbe`, `.jse`) | Kleymenov and Thabet (2022, Chapter 10) |
| Scripts in XFA forms of a PDF, and code that is kept in annotations | Kleymenov and Thabet (2022, Chapter 8); Ligh et al. (2010, Chapter 6) |
| The password of an archive that the message names, pages that fill the clipboard (ClickFix), HTML smuggling | Tiepolo and Sorensen (2026, Chapters 8 and 9) |
| Programs hidden with XOR and ADD keys, and the emulation of shellcode | Ligh et al. (2010, Chapter 6) |
| Shellcode that is found by what it does when it is run | Polychronakis et al. (2010) |
| Rules in a part of the YARA language | Ligh et al. (2010, Chapter 3); Tiepolo and Sorensen (2026, Chapter 9) |
| The compiled form of VBA macros (p-code) and VBA stomping | Kleymenov and Thabet (2022, Chapter 10); Bontchev (n.d.) |
| Files that are alike | Saxe and Sanders (2018, Chapter 5) |
| Techniques of MITRE ATT&CK on the indicators | MITRE Corporation (n.d.) |
| Reading a message in every way a mail program reads it | Zhang et al. (2024) |
| Reading a ZIP file from its directory and from its entries, and a document whose start is damaged | ANY.RUN (2024); Jana and Shmatikov (2012); You et al. (2025) |
| Reading a file as every kind of file that it is | Jana and Shmatikov (2012); Koch et al. (2022) |
| The signs of a PDF that is a lure, and of one that is made to be found by search engines | Stivala et al. (2023, 2024) |
| The techniques that hide the code of a script | Moog et al. (2021); Zhou et al. (2026) |
| Text that a message holds and does not show | Betts et al. (2024) |
| A sender that can be read in more than one way | Shen et al. (2021) |
| Reading a PDF as a reader reads it, and testing the program with files that a reader and a scanner read in different ways | Carmony et al. (2016); Ehteshamifar et al. (2019); Jana and Shmatikov (2012) |
| Following Excel 4.0 macros from their start | Ruaro et al. (2022); Yang et al. (2025) |
| Loops, bytes and layers in PowerShell | Chai et al. (2022); Xiong et al. (2022) |
| QR codes in pictures, messages and PDFs | Ford and Berry (2024); Yong et al. (2019) |
| Measuring every check on files that are known to be harmful or ordinary | Roddie et al. (2023, Chapter 11); Saha et al. (2024); Saxe and Sanders (2018, Chapter 7) |
| The files that the checks were measured on | Garfinkel et al. (2009); Hidden (n.d.); InQuest (n.d.-a, n.d.-b); Nejati et al. (2026); Petrak (n.d.); Zhou et al. (2026); Apache SpamAssassin (n.d.); OffSec (n.d.) |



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
