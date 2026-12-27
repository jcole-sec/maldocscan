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
    "js", "jse", "vbs", "vbe", "wsf", "wsh", "ps1", "psm1", "bat", "cmd", "sct",
];

/// What is searched in a script: the name of the indicator, what it says, its weight and
/// the pattern.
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
    if text.trim_start().starts_with("#@~^") || text.contains("#@~^") && text.contains("^#~@") {
        features.found(
            "encoded_script",
            "The script is in the encoded form of the Windows Script Host, which hides its text",
            3,
            "#@~^",
        );
        features
            .analysis_notes
            .push("the encoded script was not decoded: its text was not searched".to_string());
    }
    checks(&mut features, "the script", &text);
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
        assert_eq!(encoded.analysis_notes.len(), 1);

        assert!(is_script("js", b"var a = 1;"));
        assert!(!is_script(
            "js",
            b"MZ\x90\x00\x03\x00\x00\x00\x04\x00\x00\x00"
        ));
        assert!(!is_script("txt", b"var a = 1;"));
        assert!(!is_script("js", b""));
    }
}
