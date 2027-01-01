//! Looks at scripts: files of JScript, VBScript, PowerShell and batch commands, the
//! JavaScript of a PDF, and the commands that are found when packed text is unpacked.
//!
//! A script is text, and what it does is searched in that text. It is not run, so what it
//! puts together while it runs is seen only as far as the unpacking of `decode` reaches.

use crate::document::DocumentFeatures;
use regex::Regex;
use std::sync::OnceLock;

/// The endings of the names of script files.
pub const ENDINGS: &[&str] = &[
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

/// What is searched in a script: the name of the indicator, what it says, its weight and
/// the pattern.
/// The place that is named for what a script does when it is run.
const RUN: &str = "what the script builds and asks for when it is run";

const SEARCHED: &[(&str, &str, i64, &str)] = &[
    (
        "script_runs_program",
        "A script starts a program or runs a command",
        5,
        r#"(?i)(wscript\.shell|shell\.application|\bshellexecute\b|win32_process|\bstart-process\b|\binvoke-expression\b|\biex\b|\binvoke-command\b|\bpowershell(?:\.exe)?\b|\bpwsh\b|\bcmd(?:\.exe)?\s+/[ck]\b|\bmshta(?:\.exe)?\b|\brundll32(?:\.exe)?\b|\bregsvr32(?:\.exe)?\b|\bwscript(?:\.exe)?\s|\bcscript(?:\.exe)?\s|\bmsiexec(?:\.exe)?\b|\bapp\.launchurl\b|\bexportdataobject\b)"#,
    ),
    (
        "script_downloads",
        "A script loads content from the network",
        4,
        r"(?i)(net\.webclient|\bdownloadstring\b|\bdownloadfile\b|\bdownloaddata\b|\binvoke-webrequest\b|\biwr\b|\binvoke-restmethod\b|\birm\b|msxml2\.(?:server)?xmlhttp|microsoft\.xmlhttp|winhttp\.winhttprequest|adodb\.stream|\bstart-bitstransfer\b|\bbitsadmin\b|\bcertutil\b[^\r\n]{0,40}-urlcache|urldownloadtofile|\bcurl(?:\.exe)?\s|\bwget\s|net\.sockets\.tcpclient)",
    ),
    (
        "script_injects_code",
        "A script calls the Windows functions that are used to load and run code in memory",
        6,
        r"(?i)(\bvirtualalloc(?:ex)?\b|\bvirtualprotect\b|\bwriteprocessmemory\b|\bcreateremotethread\b|\bcreatethread\b|getdelegateforfunctionpointer|\bntallocatevirtualmemory\b|reflection\.assembly\]::load|\[system\.runtime\.interopservices\.marshal\]::copy)",
    ),
    (
        "script_hides",
        "A command hides its window, passes by the rules for scripts or takes its script as packed text",
        3,
        r"(?i)(-w(?:in(?:dowstyle)?)?\s+(?:hidden|1)\b|-nop(?:rofile)?\b|-e(?:p|xecutionpolicy)\s+(?:bypass|unrestricted)|-e(?:c|nc|ncodedcommand)?\s+[A-Za-z0-9+/=]{16,}|\bcreatenowindow\b|\bwindowstyle\s*=\s*(?:0|hidden))",
    ),
    (
        "script_obfuscation",
        "A script unpacks or puts together what it then runs",
        2,
        r"(?i)(\bfrombase64string\b|\bfromcharcode\b|\beval\s*\(|\bunescape\s*\(|-bxor\b|io\.compression\.(?:gzip|deflate)stream|\bexecuteglobal\b|\bexecute\s*\(|arguments\.callee|\bstrreverse\b|\[char\]\s*\(?\s*\d+|p\^o\^w|\^e\^r\^s)",
    ),
    (
        "script_persistence",
        "A script makes something start again with Windows",
        3,
        r"(?i)(currentversion\\run(?:once)?\b|\\start menu\\programs\\startup|\bschtasks\b[^\r\n]{0,40}/create|\bnew-scheduledtask|\bregister-scheduledtask\b|\.regwrite\b)",
    ),
    (
        "script_machine_code",
        "A script holds bytes written as %u text, as the scripts that prepare memory for an exploit do",
        4,
        r"(?i)((?:%u[0-9a-f]{4}){4,})",
    ),
];

/// The characters that each character from the tab to the tilde stands for in an encoded
/// script, in the three ways that the Script Encoder of Microsoft changes between.
#[rustfmt::skip]
const ENCODED: [[u8; 119]; 3] = [
    [
        0x57, 0x4a, 0x0b, 0x0c, 0x4a, 0x0e, 0x0f, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18,
        0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f, 0x2e, 0x47, 0x7a, 0x56, 0x42, 0x6a, 0x2f, 0x26, 0x49,
        0x41, 0x34, 0x32, 0x5b, 0x76, 0x72, 0x43, 0x38, 0x39, 0x70, 0x45, 0x68, 0x71, 0x4f, 0x09, 0x62,
        0x44, 0x23, 0x75, 0x4a, 0x7e, 0x4a, 0x5e, 0x40, 0x77, 0x4a, 0x61, 0x5d, 0x22, 0x4b, 0x6f, 0x4e,
        0x3b, 0x4c, 0x50, 0x67, 0x2a, 0x7d, 0x74, 0x54, 0x2b, 0x2d, 0x2c, 0x30, 0x6e, 0x6b, 0x66, 0x35,
        0x25, 0x21, 0x64, 0x4d, 0x52, 0x63, 0x3f, 0x7b, 0x78, 0x29, 0x28, 0x73, 0x59, 0x33, 0x7f, 0x6d,
        0x55, 0x53, 0x7c, 0x3a, 0x5f, 0x65, 0x46, 0x58, 0x31, 0x69, 0x6c, 0x5a, 0x48, 0x27, 0x5c, 0x3d,
        0x24, 0x79, 0x37, 0x60, 0x51, 0x20, 0x36,
    ],
    [
        0x6e, 0x4c, 0x0b, 0x0c, 0x4c, 0x0e, 0x0f, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18,
        0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f, 0x2d, 0x75, 0x52, 0x60, 0x71, 0x5e, 0x49, 0x5c, 0x62,
        0x7d, 0x29, 0x36, 0x20, 0x7c, 0x7a, 0x7f, 0x6b, 0x63, 0x33, 0x2b, 0x68, 0x51, 0x66, 0x76, 0x31,
        0x64, 0x54, 0x43, 0x4c, 0x3a, 0x4c, 0x7e, 0x4c, 0x45, 0x2c, 0x2a, 0x74, 0x27, 0x37, 0x44, 0x79,
        0x59, 0x2f, 0x6f, 0x26, 0x72, 0x6a, 0x39, 0x7b, 0x3f, 0x38, 0x77, 0x67, 0x53, 0x47, 0x34, 0x78,
        0x5d, 0x30, 0x23, 0x5a, 0x5b, 0x6c, 0x48, 0x55, 0x70, 0x69, 0x2e, 0x4c, 0x21, 0x24, 0x4e, 0x50,
        0x09, 0x56, 0x73, 0x35, 0x61, 0x4b, 0x58, 0x3b, 0x57, 0x22, 0x6d, 0x4d, 0x25, 0x28, 0x46, 0x4a,
        0x32, 0x41, 0x3d, 0x5f, 0x4f, 0x42, 0x65,
    ],
    [
        0x7b, 0x41, 0x0b, 0x0c, 0x41, 0x0e, 0x0f, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18,
        0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f, 0x32, 0x30, 0x21, 0x29, 0x5b, 0x38, 0x33, 0x3d, 0x58,
        0x3a, 0x35, 0x65, 0x39, 0x5c, 0x56, 0x73, 0x66, 0x4e, 0x45, 0x6b, 0x62, 0x59, 0x78, 0x5e, 0x7d,
        0x4a, 0x6d, 0x71, 0x41, 0x60, 0x41, 0x53, 0x40, 0x42, 0x27, 0x48, 0x72, 0x75, 0x31, 0x37, 0x4d,
        0x52, 0x22, 0x54, 0x6a, 0x47, 0x64, 0x2d, 0x20, 0x7f, 0x2e, 0x4c, 0x5d, 0x7e, 0x6c, 0x6f, 0x79,
        0x74, 0x43, 0x26, 0x76, 0x25, 0x24, 0x2b, 0x28, 0x23, 0x41, 0x34, 0x09, 0x2a, 0x44, 0x3f, 0x77,
        0x3b, 0x55, 0x69, 0x61, 0x63, 0x50, 0x67, 0x51, 0x49, 0x4f, 0x46, 0x68, 0x7c, 0x36, 0x70, 0x6e,
        0x7a, 0x2f, 0x5f, 0x4b, 0x5a, 0x2c, 0x57,
    ],
];
/// Which of the three ways is used for a character, by its place in the script.
#[rustfmt::skip]
const WHICH: [u8; 64] = [0, 1, 2, 0, 1, 2, 1, 2, 2, 1, 2, 1, 0, 2, 1, 2, 0, 2, 1, 2, 0, 0, 1, 2, 2, 1, 0, 2, 1, 2, 2, 1, 0, 0, 2, 1, 2, 1, 2, 0, 2, 0, 0, 1, 2, 0, 2, 1, 0, 2, 1, 2, 0, 0, 1, 2, 2, 0, 0, 1, 2, 0, 2, 1];

/// A number that an encoded script states: six letters of Base64 and two equals signs.
fn stated(letters: &str) -> Option<u32> {
    let bytes = crate::mime::base64(letters.as_bytes());
    (letters.len() == 8 && letters.ends_with("==") && bytes.len() == 4)
        .then(|| u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
}

/// The encoded scripts in a text (`#@~^ ... ^#~@`, as `.vbe` and `.jse` files and scripts
/// with the language `VBScript.Encode` or `JScript.Encode` have them), decoded. With each
/// is whether its checksum fits what was decoded.
pub fn decoded(text: &str) -> Vec<(String, bool)> {
    static ENCODED_SCRIPT: OnceLock<Regex> = OnceLock::new();
    let encoded = ENCODED_SCRIPT.get_or_init(|| {
        Regex::new(r"(?s)#@~\^[A-Za-z0-9+/]{6}==(.*?)([A-Za-z0-9+/]{6}==)\^#~@")
            .expect("a fixed pattern")
    });
    let mut found = Vec::new();
    for script in encoded.captures_iter(text).take(100) {
        let mut plain = String::with_capacity(script[1].len());
        let mut sum = 0u32;
        let mut place = 0usize;
        let mut characters = script[1].chars().peekable();
        while let Some(mut character) = characters.next() {
            // The characters that would end the script or its tag are written with an @
            if character == '@' {
                let stands_for = match characters.peek() {
                    Some('&') => Some('\n'),
                    Some('#') => Some('\r'),
                    Some('*') => Some('>'),
                    Some('!') => Some('<'),
                    Some('$') => Some('@'),
                    _ => None,
                };
                if let Some(meant) = stands_for {
                    characters.next();
                    character = meant;
                }
            }
            let code = character as u32;
            if code < 128 {
                let is_changed = (code == 9 || code > 31) && !matches!(character, '<' | '>' | '@');
                if is_changed {
                    character = ENCODED[WHICH[place % 64] as usize][code as usize - 9] as char;
                }
                place += 1;
            }
            sum = sum.wrapping_add(character as u32);
            plain.push(character);
        }
        if !plain.trim().is_empty() {
            found.push((plain, stated(&script[2]) == Some(sum)));
        }
    }
    found
}

fn patterns() -> &'static Vec<Regex> {
    static PATTERNS: OnceLock<Vec<Regex>> = OnceLock::new();
    PATTERNS.get_or_init(|| {
        SEARCHED
            .iter()
            .map(|searched| Regex::new(searched.3).expect("a fixed pattern"))
            .collect()
    })
}

/// Notes what the text of a script does. `place` says which script it is.
pub fn checks(features: &mut DocumentFeatures, place: &str, text: &str) {
    for (searched, pattern) in SEARCHED.iter().zip(patterns()) {
        let mut seen: Vec<String> = Vec::new();
        for captured in pattern.captures_iter(text).take(200) {
            let what = captured.get(1).map_or("", |group| group.as_str());
            let what: String = what
                .split_whitespace()
                .collect::<Vec<_>>()
                .join(" ")
                .chars()
                .take(60)
                .collect();
            let lower = what.to_ascii_lowercase();
            if seen.contains(&lower) {
                continue;
            }
            seen.push(lower);
            features.found(
                searched.0,
                searched.1,
                searched.2,
                &format!("{place}: {what}"),
            );
        }
    }
}

/// The text of a file: UTF-16 if it starts with that mark or has a zero as every second
/// byte, otherwise its bytes.
pub fn text_of(data: &[u8]) -> String {
    let wide = |bytes: &[u8], big: bool| {
        let units: Vec<u16> = bytes
            .chunks_exact(2)
            .map(|pair| match big {
                true => u16::from_be_bytes([pair[0], pair[1]]),
                false => u16::from_le_bytes([pair[0], pair[1]]),
            })
            .collect();
        String::from_utf16_lossy(&units)
    };
    if let Some(rest) = data.strip_prefix(&[0xff, 0xfe]) {
        return wide(rest, false);
    }
    if let Some(rest) = data.strip_prefix(&[0xfe, 0xff]) {
        return wide(rest, true);
    }
    let start = &data[..data.len().min(512)];
    if start.len() >= 16
        && start
            .chunks_exact(2)
            .all(|pair| pair[1] == 0 && pair[0] != 0)
    {
        return wide(data, false);
    }
    String::from_utf8_lossy(data.strip_prefix(&[0xef, 0xbb, 0xbf]).unwrap_or(data)).into_owned()
}

/// Whether the bytes are text, as a script is: no zero bytes and next to no other control
/// bytes, or UTF-16.
fn is_text(data: &[u8]) -> bool {
    if data.starts_with(&[0xff, 0xfe]) || data.starts_with(&[0xfe, 0xff]) {
        return true;
    }
    let start = &data[..data.len().min(4096)];
    if start.len() >= 16
        && start
            .chunks_exact(2)
            .all(|pair| pair[1] == 0 && pair[0] != 0)
    {
        return true;
    }
    let odd = start
        .iter()
        .filter(|byte| **byte < 9 || (14..32).contains(*byte))
        .count();
    !start.is_empty() && odd * 50 <= start.len()
}

/// Whether a file is read as a script: its name ends as that of a script and it is text.
pub fn is_script(ending: &str, data: &[u8]) -> bool {
    ENDINGS.contains(&ending) && is_text(data)
}

/// What kind of script the text is, as far as it shows.
fn description(text: &str) -> &'static str {
    let lower: String = text
        .chars()
        .take(65_536)
        .collect::<String>()
        .to_ascii_lowercase();
    let has = |words: &[&str]| words.iter().any(|word| lower.contains(word));
    if has(&["<job", "<package", "<scriptlet"]) {
        "Windows Script File"
    } else if lower.trim_start().starts_with("#@~^") {
        "Encoded script (JScript.Encode or VBScript.Encode)"
    } else if crate::obfuscation::is_javascript(text) {
        // What the words of the script show comes before the names it uses: a script in
        // JScript names `CreateObject` and the commands of PowerShell as others do
        "JScript or JavaScript file"
    } else if has(&["@echo off", "\nset ", "%comspec%", "\ngoto ", "%~"]) || lower.starts_with("@")
    {
        "Batch file"
    } else if has(&[
        "param(",
        "write-host",
        "write-output",
        "$env:",
        "[system.",
        "new-object",
        "invoke-",
        "-join",
        "$_",
    ]) {
        "PowerShell script"
    } else if has(&[
        "createobject(",
        "\ndim ",
        "end sub",
        "end function",
        "wscript.echo",
        "on error resume next",
    ]) {
        "VBScript file"
    } else if has(&[
        "function",
        "var ",
        "new activexobject",
        "=>",
        "let ",
        "const ",
    ]) {
        "JScript or JavaScript file"
    } else {
        "Script file"
    }
}

/// Looks at a script file.
pub fn examine(data: &[u8]) -> DocumentFeatures {
    let mut features = DocumentFeatures::default();
    let text = text_of(data);
    features.description = description(&text).to_string();
    if features.setting_content("the file", data) {
        features.description = "Windows settings shortcut (SettingContent-ms)".to_string();
        features.text.push_str(&text);
        features.text.push('\n');
        return features;
    }
    if text.trim_start().starts_with("#@~^") || text.contains("#@~^") && text.contains("^#~@") {
        features.found(
            "encoded_script",
            "A script is in the encoded form of the Windows Script Host, which hides its text",
            3,
            "the script",
        );
        if decoded(&text).is_empty() {
            features
                .analysis_notes
                .push("the encoded script was not decoded: its text was not searched".to_string());
        }
    }
    checks(&mut features, "the script", &text);
    crate::obfuscation::checks(&mut features, "the script", &text);
    // What the script builds and asks for when it is run in a machine of its own: text
    // that a loop puts together is not in the script as it is written
    if crate::obfuscation::is_javascript(&text) {
        let ran = crate::interp::run(&text);
        let mut built = ran.run_as_code.join("\n");
        built.push('\n');
        built.push_str(&ran.asked.join("\n"));
        if !built.trim().is_empty() {
            // Only what the script as it is written does not show already
            let mut shown = DocumentFeatures::default();
            checks(&mut shown, RUN, &built);
            for indicator in shown.indicators {
                // What the run shows is what the script does. That the code it runs
                // is put together is told from the script as it is written
                if indicator.id != "script_obfuscation" && !features.has(&indicator.id) {
                    for evidence in &indicator.evidence {
                        features.found(
                            &indicator.id,
                            &indicator.description,
                            indicator.weight,
                            evidence,
                        );
                    }
                }
            }
        }
    }
    // A script of one very long line is packed or put together by a program
    let longest = text.lines().map(str::len).max().unwrap_or(0);
    if longest >= 5_000 && text.lines().count() <= 20 {
        features.found(
            "script_obfuscation",
            "A script unpacks or puts together what it then runs",
            2,
            &format!("the script: a line of {longest} characters"),
        );
    }
    features.text.push_str(&text);
    features.text.push('\n');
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
    fn what_scripts_do_is_noted() {
        let loader = examine(
            b"var s = new ActiveXObject(\"WScript.Shell\");\r\nvar x = new ActiveXObject(\"MSXML2.XMLHTTP\");\r\neval(unescape(a));",
        );
        assert_eq!(loader.description, "JScript or JavaScript file");
        assert_eq!(
            ids(&loader),
            [
                "script_runs_program",
                "script_downloads",
                "script_obfuscation"
            ]
        );
        assert_eq!(loader.indicators[0].evidence, ["the script: WScript.Shell"]);

        let command = examine(
            b"$c = [Convert]::FromBase64String($t)\r\n$b = $va.Invoke([IntPtr]::Zero, $c.Length, 0x3000, 0x40)\r\n# VirtualAlloc\r\nNew-Object Net.WebClient\r\n",
        );
        assert_eq!(command.description, "PowerShell script");
        assert_eq!(
            ids(&command),
            [
                "script_downloads",
                "script_injects_code",
                "script_obfuscation"
            ]
        );

        let batch = examine(b"@echo off\r\npowershell -nop -w hidden -ep bypass -file a.ps1\r\n");
        assert_eq!(batch.description, "Batch file");
        assert_eq!(ids(&batch), ["script_runs_program", "script_hides"]);
        assert_eq!(
            batch.indicators[1].evidence,
            [
                "the script: -nop",
                "the script: -w hidden",
                "the script: -ep bypass"
            ]
        );
    }

    #[test]
    fn a_script_is_named_by_its_words_and_what_hides_its_code_is_noted() {
        // A script in JScript that names what scripts in other languages name
        let dropper = examine(
            b"var shell = WScript.CreateObject(\"WScript.Shell\");\r\nvar command = \"powershell -nop Invoke-Expression $env:a\";\r\nfunction start(text) { return shell.Run(text, 0); }\r\nstart(command);\r\n",
        );
        assert_eq!(dropper.description, "JScript or JavaScript file");
        let visual_basic = examine(
            b"Dim shell : Set shell = CreateObject(\"WScript.Shell\")\r\nFunction start(text)\r\n  start = shell.Run(text, 0)\r\nEnd Function\r\n",
        );
        assert_eq!(visual_basic.description, "VBScript file");

        let pieces: String = (0..12)
            .map(|n| format!("var s{n} = new ActiveXObject(\"WScr\" + \"ipt.S\" + \"hell\");\r\n"))
            .collect();
        let hidden = examine(pieces.as_bytes());
        // The pieces come together when the script is run
        assert_eq!(ids(&hidden), ["js_text_in_pieces", "script_runs_program"]);
        assert_eq!(
            hidden.indicators[1].evidence,
            ["what the script builds and asks for when it is run: WScript.Shell"]
        );
        assert_eq!(
            hidden.indicators[0].evidence,
            ["the script: 24 joins of two small texts, such as \"WScr\" + \"ipt.S\""]
        );
        // The same in VBScript is not read as JavaScript
        let pieces: String = (0..12)
            .map(|n| format!("Set s{n} = CreateObject(\"WScr\" + \"ipt.S\" + \"hell\")\r\n"))
            .collect();
        assert_eq!(ids(&examine(pieces.as_bytes())), Vec::<&str>::new());
    }

    #[test]
    fn a_harmless_script_has_no_indicators() {
        let features = examine(b"// adds two numbers\r\nfunction add(a, b) {\r\n  return a + b;\r\n}\r\nvar total = add(1, 2);\r\n");
        assert_eq!(ids(&features), Vec::<&str>::new());
        let features = examine(b"Dim total\r\ntotal = 1 + 2\r\nWScript.Echo total\r\n");
        assert_eq!(features.description, "VBScript file");
        assert_eq!(ids(&features), Vec::<&str>::new());
        // Words inside other words are not taken for them
        let mut features = DocumentFeatures::default();
        checks(
            &mut features,
            "x",
            "the firmware and the pieces, curly brackets, evaluate(1)",
        );
        assert_eq!(ids(&features), Vec::<&str>::new());
    }

    #[test]
    fn scripts_of_two_bytes_a_character_and_encoded_scripts_are_read() {
        let mut wide = vec![0xff, 0xfe];
        wide.extend(
            "Invoke-Expression $x"
                .encode_utf16()
                .flat_map(|unit| unit.to_le_bytes()),
        );
        assert!(is_script("ps1", &wide));
        assert_eq!(ids(&examine(&wide)), ["script_runs_program"]);

        let encoded = examine(b"#@~^EQAAAA==\x7fAb.YJ3mDKP`Ebb4IAAA==^#~@");
        assert_eq!(ids(&encoded), ["encoded_script"]);
        assert!(encoded.analysis_notes.is_empty());
        // One that cannot be decoded is said to be unread
        let broken = examine(b"#@~^EQAAAA==\x7fAb.YJ3mDKP`Ebb4IAAA==");
        assert_eq!(broken.analysis_notes.len(), 1);

        assert!(is_script("js", b"var a = 1;"));
        assert!(!is_script(
            "js",
            b"MZ\x90\x00\x03\x00\x00\x00\x04\x00\x00\x00"
        ));
        assert!(!is_script("txt", b"var a = 1;"));
        assert!(!is_script("js", b""));
    }

    #[test]
    fn encoded_scripts_are_decoded() {
        // A script that the Script Encoder of Microsoft wrote, from a posting of November
        // 2000 to the vuln-dev mailing list, and what it stands for. The checksum that the
        // encoder wrote fits what is decoded here
        let written = "'**Start Encode**#@~^JQAAAA==@#@&K4b/,k/,L!dY,/G:\u{7f}PdO!wk9~Y\u{7f}/Y@#@&FQsAAA==^#~@";
        assert_eq!(
            decoded(written),
            [("\r\nThis is just some stupid test\r\n".to_string(), true)]
        );
        // Changed afterwards, the checksum does not fit
        let changed = written.replace("K4b/", "K4b!");
        assert_eq!(
            decoded(&changed).first().map(|script| script.1),
            Some(false)
        );
        assert!(decoded("#@~^ nothing ^#~@ #@~^AAAAAA==AAAAAA==^#~@").is_empty());
    }
}
