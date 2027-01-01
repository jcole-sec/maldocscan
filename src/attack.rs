//! Names the techniques of MITRE ATT&CK that the indicators stand for.
//!
//! The table was checked against the data that MITRE publishes for ATT&CK Enterprise,
//! version 20.2: every identifier is one of a technique that is neither revoked nor
//! deprecated there, and has the name that is given here. An indicator that fits no
//! technique well has none.

use serde::{Deserialize, Serialize};

/// A technique of ATT&CK.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct Technique {
    pub id: String,
    pub name: String,
}

/// The techniques that are named, and their names.
const NAMES: &[(&str, &str)] = &[
    ("T1027", "Obfuscated Files or Information"),
    ("T1027.006", "HTML Smuggling"),
    ("T1027.009", "Embedded Payloads"),
    ("T1106", "Native API"),
    ("T1027.013", "Encrypted/Encoded File"),
    ("T1027.016", "Junk Code Insertion"),
    ("T1027.017", "SVG Smuggling"),
    ("T1036.007", "Double File Extension"),
    ("T1036.008", "Masquerade File Type"),
    ("T1055", "Process Injection"),
    ("T1059", "Command and Scripting Interpreter"),
    ("T1059.005", "Visual Basic"),
    ("T1059.007", "JavaScript"),
    ("T1105", "Ingress Tool Transfer"),
    ("T1112", "Modify Registry"),
    ("T1187", "Forced Authentication"),
    ("T1203", "Exploitation for Client Execution"),
    ("T1204.001", "Malicious Link"),
    ("T1204.002", "Malicious File"),
    ("T1204.004", "Malicious Copy and Paste"),
    ("T1218.005", "Mshta"),
    ("T1218.007", "Msiexec"),
    ("T1221", "Template Injection"),
    ("T1497.001", "System Checks"),
    ("T1497.003", "Time Based Checks"),
    ("T1547.001", "Registry Run Keys / Startup Folder"),
    ("T1553.005", "Mark-of-the-Web Bypass"),
    ("T1559.002", "Dynamic Data Exchange"),
    ("T1564", "Hide Artifacts"),
    ("T1564.003", "Hidden Window"),
    ("T1564.007", "VBA Stomping"),
    ("T1566.001", "Spearphishing Attachment"),
    ("T1566.002", "Spearphishing Link"),
    ("T1598.002", "Spearphishing Attachment"),
    ("T1684.002", "Email Spoofing"),
];

/// The techniques of each indicator.
const OF: &[(&str, &[&str])] = &[
    ("activemime_object", &["T1027"]),
    ("mime_ambiguity", &["T1027"]),
    ("archive_ambiguity", &["T1027"]),
    ("macros_in_xml_document", &["T1027"]),
    ("disguised_part", &["T1036.008"]),
    ("file_of_two_kinds", &["T1036.008"]),
    ("authentication_failed", &["T1684.002"]),
    ("auto_run_macro", &["T1059.005", "T1204.002"]),
    ("auto_start_name", &["T1204.002"]),
    ("cell_packed_text", &["T1027"]),
    ("clipboard_lure", &["T1204.004"]),
    ("credential_form", &["T1598.002"]),
    ("login_page_alone", &["T1598.002"]),
    ("login_sent_to_script", &["T1598.002"]),
    ("login_names_service", &["T1598.002"]),
    ("dde_field", &["T1559.002"]),
    ("dde_formula", &["T1559.002"]),
    ("dde_link", &["T1559.002"]),
    ("default_password", &["T1027.013"]),
    ("disk_image", &["T1553.005"]),
    ("display_name_address", &["T1684.002"]),
    ("embedded_program", &["T1027.009"]),
    ("embedded_script", &["T1027.009"]),
    ("embedded_shortcut", &["T1027.009"]),
    ("encoded_script", &["T1027"]),
    ("encrypted", &["T1027.013"]),
    ("encrypted_archive", &["T1027.013"]),
    ("equation_editor", &["T1203"]),
    ("excel4_macros", &["T1059"]),
    ("exploit_moniker", &["T1203"]),
    ("handler_link", &["T1203"]),
    ("hidden_filler_text", &["T1027"]),
    ("hidden_program", &["T1027.009"]),
    ("hidden_text", &["T1027"]),
    ("hidden_text_in_words", &["T1027"]),
    ("hidden_sheet", &["T1564"]),
    ("hidden_url", &["T1027"]),
    ("html_application", &["T1218.005"]),
    ("html_obfuscation", &["T1027"]),
    ("html_packed_file", &["T1027.009"]),
    ("html_runs_program", &["T1059"]),
    ("html_smuggling", &["T1027.006"]),
    ("installer_package", &["T1218.007"]),
    ("js_conditional_compilation", &["T1027"]),
    ("js_made_names", &["T1027"]),
    ("js_members_as_text", &["T1027"]),
    ("js_numbers_as_sums", &["T1027"]),
    ("js_order_from_list", &["T1027"]),
    ("js_packed", &["T1027"]),
    ("js_runs_text_often", &["T1027"]),
    ("js_unused_values", &["T1027.016"]),
    ("js_text_as_codes", &["T1027"]),
    ("js_text_from_table", &["T1027"]),
    ("js_text_in_pieces", &["T1027"]),
    ("js_without_letters", &["T1027"]),
    ("layered_packing", &["T1027"]),
    ("lnk_data_after_end", &["T1027.009"]),
    ("lnk_document_icon", &["T1036.008"]),
    ("lnk_loads_code", &["T1105"]),
    ("lnk_runs_command", &["T1204.002"]),
    ("lnk_window_minimized", &["T1564.003"]),
    ("macro_changes_security", &["T1112"]),
    ("macro_downloads", &["T1105"]),
    ("macro_injects_code", &["T1055"]),
    ("macro_obfuscation", &["T1027"]),
    ("macro_persistence", &["T1547.001"]),
    ("macro_runs_program", &["T1059"]),
    ("mhtml_link", &["T1203"]),
    ("misleading_name", &["T1036.007"]),
    ("obfuscated_object_data", &["T1027"]),
    ("ole_link", &["T1203"]),
    ("packaged_file", &["T1027.009"]),
    ("packed_file", &["T1027.009"]),
    ("password_in_message", &["T1027.013"]),
    ("paste_and_run_lure", &["T1204.004"]),
    ("pdf_script_takes_text", &["T1059.007", "T1027"]),
    ("pdf_script_runs_built_code", &["T1059.007", "T1027"]),
    ("pdf_script_fills_memory", &["T1203"]),
    ("pdf_script_exploited_call", &["T1203"]),
    ("ppt_runs_macro", &["T1059.005"]),
    ("ppt_runs_program", &["T1204.002"]),
    ("qr_code_drawn", &["T1027"]),
    ("qr_code_url", &["T1566.002", "T1204.001"]),
    ("remote_template", &["T1221"]),
    ("ribbon_auto_start", &["T1204.002"]),
    ("risky_attachment", &["T1566.001"]),
    ("risky_file_inside", &["T1204.002"]),
    ("script_downloads", &["T1105"]),
    ("script_hides", &["T1564.003"]),
    ("script_injects_code", &["T1055"]),
    ("script_obfuscation", &["T1027"]),
    ("script_persistence", &["T1547.001"]),
    ("sender_ambiguity", &["T1684.002"]),
    ("script_runs_program", &["T1059"]),
    ("setting_content_command", &["T1204.002"]),
    ("share_link", &["T1187"]),
    ("share_link_in_text", &["T1187"]),
    ("shellcode", &["T1027.009"]),
    ("shellcode_behavior", &["T1027.009", "T1106"]),
    ("starter_with_program", &["T1204.002"]),
    ("svg_script", &["T1027.017"]),
    ("unusual_header", &["T1027"]),
    ("vba_macros", &["T1059.005"]),
    ("vba_stomping", &["T1564.007"]),
    ("xlm_checks_environment", &["T1497.001"]),
    ("xlm_hides_sheet", &["T1564"]),
    ("xlm_obfuscation", &["T1027"]),
    ("xlm_runs_program", &["T1059"]),
    ("xlm_waits", &["T1497.003"]),
];

/// The technique with an identifier, if it is one of those that are named here.
pub fn technique(id: &str) -> Option<Technique> {
    NAMES
        .iter()
        .find(|known| known.0 == id)
        .map(|known| Technique {
            id: known.0.to_string(),
            name: known.1.to_string(),
        })
}

/// The techniques that an indicator stands for.
pub fn of(indicator: &str) -> Vec<Technique> {
    OF.iter()
        .find(|known| known.0 == indicator)
        .map(|known| known.1.iter().filter_map(|id| technique(id)).collect())
        .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_technique_of_an_indicator_has_a_name() {
        for (indicator, techniques) in OF {
            assert!(!techniques.is_empty(), "{indicator}");
            assert_eq!(of(indicator).len(), techniques.len(), "{indicator}");
        }
        let mut sorted: Vec<&str> = OF.iter().map(|known| known.0).collect();
        sorted.dedup();
        assert_eq!(sorted.len(), OF.len());
        assert_eq!(of("dde_field")[0].name, "Dynamic Data Exchange");
        assert!(of("packed_text").is_empty() && of("nothing").is_empty());
    }
}
