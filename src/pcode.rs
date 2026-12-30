// SPDX-License-Identifier: GPL-3.0-or-later
//
// This file is a translation into Rust of parts of pcodedmp, a disassembler of VBA p-code:
//
//     pcodedmp, Copyright (C) Vesselin Bontchev
//     https://github.com/bontchev/pcodedmp
//
// pcodedmp is free software under the GNU General Public License, version 3. The tables of
// instructions and names, the way the names of a project are found and the way the lines of
// a module are taken apart are its work. This file is therefore under the same licence, see
// LICENSE-GPL-3.0 in the root of this repository. This program is distributed in the hope
// that it will be useful, but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the GNU General Public License
// for more details.

//! Takes the compiled form of VBA macros (p-code) apart into its instructions.
//!
//! Next to the source of its macros a VBA project keeps a compiled form of them, and Office
//! runs that form when the file is opened with the version of Office that wrote it. A file
//! whose source was replaced or emptied afterwards (VBA stomping) still runs what was
//! compiled. Here the compiled form of a module is read line by line, so that what it calls
//! and the texts it holds can be compared with the source, and shown where they differ.
//!
//! Nothing is run. What cannot be read ends the reading of the module, and what was read up
//! to there is kept.

/// The most lines of one module that are taken apart.
const MOST_LINES: usize = 50_000;
/// The most instructions of one module.
const MOST_INSTRUCTIONS: usize = 400_000;
/// The most names of a project.
const MOST_NAMES: usize = 100_000;

/// The instructions of VBA 7: the name, what follows it (`n` a name, `x` a number, `i` an
/// imported name, `f` a function, `v` a variable, `r` a record, `t` a type, `c` a context),
/// and whether data of a stated length follows as well.
#[rustfmt::skip]
const INSTRUCTIONS: [(&str, &str, bool); 264] = [
    ("Imp", "", false),
    ("Eqv", "", false),
    ("Xor", "", false),
    ("Or", "", false),
    ("And", "", false),
    ("Eq", "", false),
    ("Ne", "", false),
    ("Le", "", false),
    ("Ge", "", false),
    ("Lt", "", false),
    ("Gt", "", false),
    ("Add", "", false),
    ("Sub", "", false),
    ("Mod", "", false),
    ("IDiv", "", false),
    ("Mul", "", false),
    ("Div", "", false),
    ("Concat", "", false),
    ("Like", "", false),
    ("Pwr", "", false),
    ("Is", "", false),
    ("Not", "", false),
    ("UMi", "", false),
    ("FnAbs", "", false),
    ("FnFix", "", false),
    ("FnInt", "", false),
    ("FnSgn", "", false),
    ("FnLen", "", false),
    ("FnLenB", "", false),
    ("Paren", "", false),
    ("Sharp", "", false),
    ("LdLHS", "n", false),
    ("Ld", "n", false),
    ("MemLd", "n", false),
    ("DictLd", "n", false),
    ("IndexLd", "x", false),
    ("ArgsLd", "nx", false),
    ("ArgsMemLd", "nx", false),
    ("ArgsDictLd", "nx", false),
    ("St", "n", false),
    ("MemSt", "n", false),
    ("DictSt", "n", false),
    ("IndexSt", "x", false),
    ("ArgsSt", "nx", false),
    ("ArgsMemSt", "nx", false),
    ("ArgsDictSt", "nx", false),
    ("Set", "n", false),
    ("Memset", "n", false),
    ("Dictset", "n", false),
    ("Indexset", "x", false),
    ("ArgsSet", "nx", false),
    ("ArgsMemSet", "nx", false),
    ("ArgsDictSet", "nx", false),
    ("MemLdWith", "n", false),
    ("DictLdWith", "n", false),
    ("ArgsMemLdWith", "nx", false),
    ("ArgsDictLdWith", "nx", false),
    ("MemStWith", "n", false),
    ("DictStWith", "n", false),
    ("ArgsMemStWith", "nx", false),
    ("ArgsDictStWith", "nx", false),
    ("MemSetWith", "n", false),
    ("DictSetWith", "n", false),
    ("ArgsMemSetWith", "nx", false),
    ("ArgsDictSetWith", "nx", false),
    ("ArgsCall", "nx", false),
    ("ArgsMemCall", "nx", false),
    ("ArgsMemCallWith", "nx", false),
    ("ArgsArray", "nx", false),
    ("Assert", "", false),
    ("BoS", "x", false),
    ("BoSImplicit", "", false),
    ("BoL", "", false),
    ("LdAddressOf", "n", false),
    ("MemAddressOf", "n", false),
    ("Case", "", false),
    ("CaseTo", "", false),
    ("CaseGt", "", false),
    ("CaseLt", "", false),
    ("CaseGe", "", false),
    ("CaseLe", "", false),
    ("CaseNe", "", false),
    ("CaseEq", "", false),
    ("CaseElse", "", false),
    ("CaseDone", "", false),
    ("Circle", "x", false),
    ("Close", "x", false),
    ("CloseAll", "", false),
    ("Coerce", "", false),
    ("CoerceVar", "", false),
    ("Context", "c", false),
    ("Debug", "", false),
    ("DefType", "xx", false),
    ("Dim", "", false),
    ("DimImplicit", "", false),
    ("Do", "", false),
    ("DoEvents", "", false),
    ("DoUnitil", "", false),
    ("DoWhile", "", false),
    ("Else", "", false),
    ("ElseBlock", "", false),
    ("ElseIfBlock", "", false),
    ("ElseIfTypeBlock", "i", false),
    ("End", "", false),
    ("EndContext", "", false),
    ("EndFunc", "", false),
    ("EndIf", "", false),
    ("EndIfBlock", "", false),
    ("EndImmediate", "", false),
    ("EndProp", "", false),
    ("EndSelect", "", false),
    ("EndSub", "", false),
    ("EndType", "", false),
    ("EndWith", "", false),
    ("Erase", "x", false),
    ("Error", "", false),
    ("EventDecl", "f", false),
    ("RaiseEvent", "nx", false),
    ("ArgsMemRaiseEvent", "nx", false),
    ("ArgsMemRaiseEventWith", "nx", false),
    ("ExitDo", "", false),
    ("ExitFor", "", false),
    ("ExitFunc", "", false),
    ("ExitProp", "", false),
    ("ExitSub", "", false),
    ("FnCurDir", "", false),
    ("FnDir", "", false),
    ("Empty0", "", false),
    ("Empty1", "", false),
    ("FnError", "", false),
    ("FnFormat", "", false),
    ("FnFreeFile", "", false),
    ("FnInStr", "", false),
    ("FnInStr3", "", false),
    ("FnInStr4", "", false),
    ("FnInStrB", "", false),
    ("FnInStrB3", "", false),
    ("FnInStrB4", "", false),
    ("FnLBound", "x", false),
    ("FnMid", "", false),
    ("FnMidB", "", false),
    ("FnStrComp", "", false),
    ("FnStrComp3", "", false),
    ("FnStringVar", "", false),
    ("FnStringStr", "", false),
    ("FnUBound", "x", false),
    ("For", "", false),
    ("ForEach", "", false),
    ("ForEachAs", "i", false),
    ("ForStep", "", false),
    ("FuncDefn", "f", false),
    ("FuncDefnSave", "f", false),
    ("GetRec", "", false),
    ("GoSub", "n", false),
    ("GoTo", "n", false),
    ("If", "", false),
    ("IfBlock", "", false),
    ("TypeOf", "i", false),
    ("IfTypeBlock", "i", false),
    ("Implements", "xxxx", false),
    ("Input", "", false),
    ("InputDone", "", false),
    ("InputItem", "", false),
    ("Label", "n", false),
    ("Let", "", false),
    ("Line", "x", false),
    ("LineCont", "", true),
    ("LineInput", "", false),
    ("LineNum", "n", false),
    ("LitCy", "xxxx", false),
    ("LitDate", "xxxx", false),
    ("LitDefault", "", false),
    ("LitDI2", "x", false),
    ("LitDI4", "xx", false),
    ("LitDI8", "xxxx", false),
    ("LitHI2", "x", false),
    ("LitHI4", "xx", false),
    ("LitHI8", "xxxx", false),
    ("LitNothing", "", false),
    ("LitOI2", "x", false),
    ("LitOI4", "xx", false),
    ("LitOI8", "xxxx", false),
    ("LitR4", "xx", false),
    ("LitR8", "xxxx", false),
    ("LitSmallI2", "", false),
    ("LitStr", "", true),
    ("LitVarSpecial", "", false),
    ("Lock", "", false),
    ("Loop", "", false),
    ("LoopUntil", "", false),
    ("LoopWhile", "", false),
    ("LSet", "", false),
    ("Me", "", false),
    ("MeImplicit", "", false),
    ("MemRedim", "nxt", false),
    ("MemRedimWith", "nxt", false),
    ("MemRedimAs", "nxt", false),
    ("MemRedimAsWith", "nxt", false),
    ("Mid", "", false),
    ("MidB", "", false),
    ("Name", "", false),
    ("New", "i", false),
    ("Next", "", false),
    ("NextVar", "", false),
    ("OnError", "n", false),
    ("OnGosub", "", true),
    ("OnGoto", "", true),
    ("Open", "x", false),
    ("Option", "", false),
    ("OptionBase", "", false),
    ("ParamByVal", "", false),
    ("ParamOmitted", "", false),
    ("ParamNamed", "n", false),
    ("PrintChan", "", false),
    ("PrintComma", "", false),
    ("PrintEoS", "", false),
    ("PrintItemComma", "", false),
    ("PrintItemNL", "", false),
    ("PrintItemSemi", "", false),
    ("PrintNL", "", false),
    ("PrintObj", "", false),
    ("PrintSemi", "", false),
    ("PrintSpc", "", false),
    ("PrintTab", "", false),
    ("PrintTabComma", "", false),
    ("PSet", "x", false),
    ("PutRec", "", false),
    ("QuoteRem", "x", true),
    ("Redim", "nxt", false),
    ("RedimAs", "nxt", false),
    ("Reparse", "", true),
    ("Rem", "", true),
    ("Resume", "n", false),
    ("Return", "", false),
    ("RSet", "", false),
    ("Scale", "x", false),
    ("Seek", "", false),
    ("SelectCase", "", false),
    ("SelectIs", "i", false),
    ("SelectType", "", false),
    ("SetStmt", "", false),
    ("Stack", "xx", false),
    ("Stop", "", false),
    ("Type", "r", false),
    ("Unlock", "", false),
    ("VarDefn", "v", false),
    ("Wend", "", false),
    ("While", "", false),
    ("With", "", false),
    ("WriteChan", "", false),
    ("ConstFuncExpr", "", false),
    ("LbConst", "n", false),
    ("LbIf", "", false),
    ("LbElse", "", false),
    ("LbElseIf", "", false),
    ("LbEndIf", "", false),
    ("LbMark", "", false),
    ("EndForVariable", "", false),
    ("StartForVariable", "", false),
    ("NewRedim", "", false),
    ("StartWithExpr", "", false),
    ("SetOrSt", "n", false),
    ("EndEnum", "", false),
    ("Illegal", "", false),
];

/// The names that are part of the language, by their number.
#[rustfmt::skip]
const INTERNAL_NAMES: [&str; 255] = [
    "<crash>", "0", "Abs", "Access", "AddressOf", "Alias", "And", "Any",
    "Append", "Array", "As", "Assert", "B", "Base", "BF", "Binary",
    "Boolean", "ByRef", "Byte", "ByVal", "Call", "Case", "CBool", "CByte",
    "CCur", "CDate", "CDec", "CDbl", "CDecl", "ChDir", "CInt", "Circle",
    "CLng", "Close", "Compare", "Const", "CSng", "CStr", "CurDir", "CurDir$",
    "CVar", "CVDate", "CVErr", "Currency", "Database", "Date", "Date$", "Debug",
    "Decimal", "Declare", "DefBool", "DefByte", "DefCur", "DefDate", "DefDec", "DefDbl",
    "DefInt", "DefLng", "DefObj", "DefSng", "DefStr", "DefVar", "Dim", "Dir",
    "Dir$", "Do", "DoEvents", "Double", "Each", "Else", "ElseIf", "Empty",
    "End", "EndIf", "Enum", "Eqv", "Erase", "Error", "Error$", "Event",
    "WithEvents", "Explicit", "F", "False", "Fix", "For", "Format", "Format$",
    "FreeFile", "Friend", "Function", "Get", "Global", "Go", "GoSub", "Goto",
    "If", "Imp", "Implements", "In", "Input", "Input$", "InputB", "InputB",
    "InStr", "InputB$", "Int", "InStrB", "Is", "Integer", "Left", "LBound",
    "LenB", "Len", "Lib", "Let", "Line", "Like", "Load", "Local",
    "Lock", "Long", "Loop", "LSet", "Me", "Mid", "Mid$", "MidB",
    "MidB$", "Mod", "Module", "Name", "New", "Next", "Not", "Nothing",
    "Null", "Object", "On", "Open", "Option", "Optional", "Or", "Output",
    "ParamArray", "Preserve", "Print", "Private", "Property", "PSet", "Public", "Put",
    "RaiseEvent", "Random", "Randomize", "Read", "ReDim", "Rem", "Resume", "Return",
    "RGB", "RSet", "Scale", "Seek", "Select", "Set", "Sgn", "Shared",
    "Single", "Spc", "Static", "Step", "Stop", "StrComp", "String", "String$",
    "Sub", "Tab", "Text", "Then", "To", "True", "Type", "TypeOf",
    "UBound", "Unload", "Unlock", "Unknown", "Until", "Variant", "WEnd", "While",
    "Width", "With", "Write", "Xor", "#Const", "#Else", "#ElseIf", "#End",
    "#If", "Attribute", "VB_Base", "VB_Control", "VB_Creatable", "VB_Customizable", "VB_Description", "VB_Exposed",
    "VB_Ext_Key", "VB_HelpID", "VB_Invoke_Func", "VB_Invoke_Property", "VB_Invoke_PropertyPut", "VB_Invoke_PropertyPutRef", "VB_MemberFlags", "VB_Name",
    "VB_PredecraredID", "VB_ProcData", "VB_TemplateDerived", "VB_VarDescription", "VB_VarHelpID", "VB_VarMemberFlags", "VB_VarProcData", "VB_UserMemID",
    "VB_VarUserMemID", "VB_GlobalNameSpace", ",", ".", "\"", "_", "!", "#",
    "&", "'", "(", ")", "*", "+", "-", " /",
    ":", ";", "<", "<=", "<>", "=", "=<", "=>",
    ">", "><", ">=", "?", "\\", "^", ":=",
];

/// Bytes that are read as numbers, low byte first or high byte first.
#[derive(Clone, Copy)]
struct Bytes<'a> {
    data: &'a [u8],
    high_first: bool,
}

impl<'a> Bytes<'a> {
    fn byte(&self, at: usize) -> Option<usize> {
        self.data.get(at).map(|byte| *byte as usize)
    }

    fn word(&self, at: usize) -> Option<usize> {
        let pair = self.data.get(at..at.checked_add(2)?)?;
        Some(match self.high_first {
            true => u16::from_be_bytes([pair[0], pair[1]]),
            false => u16::from_le_bytes([pair[0], pair[1]]),
        } as usize)
    }

    fn long(&self, at: usize) -> Option<usize> {
        let four = self.data.get(at..at.checked_add(4)?)?;
        let four = [four[0], four[1], four[2], four[3]];
        Some(match self.high_first {
            true => u32::from_be_bytes(four),
            false => u32::from_le_bytes(four),
        } as usize)
    }

    /// The place after a length and as many elements as it says. A length of all ones
    /// stands for nothing if `or_none` is set.
    fn skip(&self, at: usize, long: bool, size: usize, or_none: bool) -> Option<usize> {
        let (length, after, none) = match long {
            true => (self.long(at)?, at + 4, 0xffff_ffff),
            false => (self.word(at)?, at + 2, 0xffff),
        };
        match or_none && length == none {
            true => Some(after),
            false => after.checked_add(length.checked_mul(size)?),
        }
    }

    /// A part of the data, cut where the data ends.
    fn part(&self, from: usize, length: usize) -> Bytes<'a> {
        let from = from.min(self.data.len());
        let to = from.saturating_add(length).min(self.data.len());
        Bytes {
            data: &self.data[from..to],
            high_first: self.high_first,
        }
    }
}

/// Text as the bytes of a Windows code page say it: every byte is one character.
fn text(bytes: &[u8]) -> String {
    bytes.iter().map(|&byte| byte as char).collect()
}

/// The names that the macros of a project use, from its `_VBA_PROJECT` stream. What was
/// read stays if the stream cannot be read to its end.
pub fn identifiers(project: &[u8]) -> Vec<String> {
    let mut names = Vec::new();
    let _ = read_identifiers(project, &mut names);
    names
}

fn read_identifiers(project: &[u8], names: &mut Vec<String>) -> Option<()> {
    let low = Bytes {
        data: project,
        high_first: false,
    };
    if low.word(0)? != 0x61cc {
        return None;
    }
    let version = low.word(2)?;
    let other = [0x60, 0x62, 0x63].contains(&version);
    let wide_reference = version >= 0x5b && !other || version == 0x4e;
    let wide_name = version >= 0x59 && !other || version == 0x4e;
    let narrow_name = version <= 0x59 && version != 0x4e;
    let data = Bytes {
        data: project,
        high_first: low.word(5)? == 0x000e,
    };
    let mut at = 0x1e;
    let references = data.word(at)?;
    at += 4;
    for _ in 0..references {
        let length = data.word(at)?;
        at += 2;
        if length == 0 {
            at += 6;
        } else if wide_reference && length < 5 || !wide_reference && length < 3 {
            at += length;
        } else {
            let kind = data.byte(at + if wide_reference { 4 } else { 2 })?;
            at += length;
            if kind == b'C' as usize || kind == b'D' as usize {
                at = data.skip(at, false, 1, false)?;
            }
        }
        at += 10;
        let more = data.word(at)?;
        at += 2;
        if more != 0 {
            at = data.skip(at, false, 1, false)?;
            let length = data.word(at)?;
            at += 2;
            if length != 0 {
                at += 2;
            }
            at += length + 30;
        }
    }
    // The table of classes and forms, the constants of the compiler
    at = data.skip(at, false, 2, false)?;
    at = data.skip(at, false, 4, false)? + 2;
    // The type, the description and the help file of the project
    at = data.skip(at, false, 1, true)?;
    at = data.skip(at, false, 1, true)?;
    at = data.skip(at, false, 1, true)? + 0x64;
    // What is said about each module
    let modules = data.word(at)?;
    at += 2;
    for _ in 0..modules {
        let mut length = data.word(at)?;
        at += 2;
        if wide_name {
            at += length;
        }
        if narrow_name {
            if length != 0 {
                length = data.word(at)?;
                at += 2;
            }
            at += length;
        }
        at = data.skip(at, false, 1, false)?;
        at = data.skip(at, false, 1, true)? + 2;
        if version >= 0x6b {
            at = data.skip(at, false, 1, true)?;
        }
        at = data.skip(at, false, 1, true)? + 2;
        if version != 0x51 {
            at += 4;
        }
        at = data.skip(at, false, 8, false)? + 11;
    }
    at += 6;
    at = data.skip(at, true, 1, false)? + 6;
    let first = data.word(at)?;
    let count = data.word(at + 2)?;
    let second = data.word(at + 4)?;
    at += 10;
    // Names that are no longer used stand before those that are
    let unused = (count + second).checked_sub(first)?;
    let used = first.checked_sub(second)?;
    let kind_and_length = |at: usize| -> Option<(usize, usize)> {
        let (one, two) = (data.byte(at)?, data.byte(at + 1)?);
        Some(match data.high_first {
            true => (one, two),
            false => (two, one),
        })
    };
    for _ in 0..unused {
        at += 4;
        let (kind, length) = kind_and_length(at)?;
        at += 2;
        if kind > 0x7f {
            at += 6;
        }
        at += length;
    }
    for _ in 0..used.min(MOST_NAMES) {
        let mut is_keyword = false;
        let (mut kind, mut length) = kind_and_length(at)?;
        at += 2;
        if length == 0 && kind == 0 {
            at += 2;
            (kind, length) = kind_and_length(at)?;
            at += 2;
            is_keyword = true;
        }
        if kind & 0x80 != 0 {
            at += 6;
        }
        if length != 0 {
            // A name that is cut off by the end of the stream is kept as far as it goes
            let end = (at + length).min(project.len());
            names.push(text(project.get(at..end)?));
            at += length;
        }
        if !is_keyword {
            at += 4;
        }
    }
    Some(())
}

/// The number of an instruction in VBA 7, from its number in the version of the file.
fn translated(code: usize, version: u8, is_64bit: bool) -> usize {
    let moved = |steps: &[(usize, usize)], last: usize| {
        steps
            .iter()
            .find(|step| code <= step.0)
            .map_or(code + last, |step| code + step.1)
    };
    match version {
        3 => moved(
            &[
                (67, 0),
                (70, 2),
                (111, 4),
                (150, 8),
                (164, 9),
                (166, 10),
                (169, 11),
                (238, 12),
            ],
            24,
        ),
        5 => moved(
            &[
                (68, 0),
                (71, 1),
                (112, 3),
                (151, 7),
                (165, 8),
                (167, 9),
                (170, 10),
            ],
            11,
        ),
        _ if !is_64bit => moved(&[(173, 0), (175, 1), (178, 2)], 3),
        _ => code,
    }
}

/// What a module is taken apart with.
struct Project<'a> {
    names: &'a [String],
    version: u8,
    is_64bit: bool,
}

impl Project<'_> {
    /// The name with a number: one of the language, or one of the project.
    fn name(&self, code: usize) -> String {
        let unknown = || format!("id_{code:04X}");
        let mut id = (code >> 1) as i64;
        if id >= 0x100 {
            id -= 0x100;
            if self.version >= 7 {
                id -= 4;
                if self.is_64bit {
                    id -= 3;
                }
                if id > 0xbe {
                    id -= 1;
                }
            }
            // A number below the first name counts from the last, as it does in the program
            // that this was translated from
            if id < 0 {
                id += self.names.len() as i64;
            }
            usize::try_from(id)
                .ok()
                .and_then(|id| self.names.get(id).cloned())
                .unwrap_or_else(unknown)
        } else {
            if self.version >= 7 && id >= 0xc3 {
                id -= 1;
            }
            INTERNAL_NAMES
                .get(id as usize)
                .map_or_else(unknown, |name| name.to_string())
        }
    }

    fn name_at(&self, table: Bytes, at: usize) -> Option<String> {
        Some(self.name(table.word(at)?))
    }
}

const TYPES: [&str; 18] = [
    "", "Null", "Integer", "Long", "Single", "Double", "Currency", "Date", "String", "Object",
    "Error", "Boolean", "Variant", "", "Decimal", "", "", "Byte",
];

fn type_name(id: usize) -> String {
    let mut name = TYPES.get(id & !0xe0).copied().unwrap_or("").to_string();
    if id & 0x80 != 0 {
        name += "Ptr";
    }
    name
}

/// The tables of a module that its instructions point into.
struct Tables<'a> {
    module: Bytes<'a>,
    objects: Bytes<'a>,
    indirect: Bytes<'a>,
    declarations: Bytes<'a>,
}

impl Tables<'_> {
    fn type_at(&self, at: usize) -> Option<String> {
        let id = self.indirect.byte(at + 6)?;
        Some(match TYPES.get(id) {
            Some(name) => name.to_string(),
            None => format!("type_{at:08X}"),
        })
    }

    fn object(&self, project: &Project, at: usize) -> Option<String> {
        if project.is_64bit {
            return Some(String::new());
        }
        let described = self.indirect.long(at)?;
        if self.indirect.word(described)? & 0x02 != 0 {
            return self.type_at(described);
        }
        let word = self.indirect.word(described + 2)?;
        if word == 0 {
            return Some(String::new());
        }
        let at = (word >> 2) * 10;
        if at + 4 > self.objects.data.len() {
            return Some(String::new());
        }
        self.objects.word(at)?;
        Some(project.name(self.objects.word(at + 6)?))
    }

    fn variable(&self, project: &Project, at: usize) -> Option<String> {
        let has_as = self.indirect.byte(at)? & 0x20 != 0;
        let has_new = self.indirect.byte(at + 1)? & 0x20 != 0;
        let mut name = project.name_at(self.indirect, at + 2)?;
        if has_new || has_as {
            let mut kind = String::new();
            if has_new {
                kind += "New";
                if has_as {
                    kind += " ";
                }
            }
            if has_as {
                let place = at + if project.is_64bit { 16 } else { 12 };
                let type_name = match self.indirect.word(place + 2)? {
                    0xffff => type_name(self.indirect.byte(place)?),
                    _ => self.object(project, place)?,
                };
                if !type_name.is_empty() {
                    kind += &format!("As {type_name}");
                }
            }
            if !kind.is_empty() {
                name += &format!(" ({kind})");
            }
        }
        Some(name)
    }

    fn argument(&self, project: &Project, at: usize) -> Option<String> {
        let flags = self.indirect.word(at)?;
        let shift = if project.is_64bit { 4 } else { 0 };
        let mut name = project.name_at(self.indirect, at + 2)?;
        let kind = self.indirect.long(at + shift + 12)?;
        let options = self.indirect.word(at + shift + 24)?;
        for (bit, word) in [
            (0x0004, "ByVal "),
            (0x0002, "ByRef "),
            (0x0200, "Optional "),
        ] {
            if options & bit != 0 {
                name = format!("{word}{name}");
            }
        }
        if flags & 0x0020 != 0 {
            name += " As ";
            if kind & 0xffff_0000 != 0 {
                name += &type_name(kind & 0xff);
            }
        }
        Some(name)
    }

    fn function(&self, project: &Project, at: usize, kind: usize) -> Option<String> {
        let mut said = String::from("(");
        let flags = self.indirect.word(at)?;
        let name = project.name_at(self.indirect, at + 2)?;
        let mut shift = if project.version > 5 { 4 } else { 0 };
        if project.is_64bit {
            shift += 16;
        }
        let mut argument = self.indirect.long(at + shift + 36)?;
        let returned = self.indirect.long(at + shift + 40)?;
        let declared = self.indirect.word(at + shift + 44)?;
        let options = self.indirect.byte(at + shift + 54)?;
        let newer = self.indirect.byte(at + shift + 57)?;
        if project.version > 5 {
            if newer & 0x02 == 0 && !project.is_64bit {
                said += "Private ";
            }
            if newer & 0x04 != 0 {
                said += "Friend ";
            }
        } else if flags & 0x0008 == 0 {
            said += "Private ";
        }
        if kind & 0x04 != 0 {
            said += "Public ";
        }
        if flags & 0x0080 != 0 {
            said += "Static ";
        }
        let has_declare = options & 0x90 == 0 && declared != 0xffff && !project.is_64bit;
        if has_declare {
            said += "Declare ";
        }
        if project.version > 5 && newer & 0x20 != 0 {
            said += "PtrSafe ";
        }
        if flags & 0x1000 != 0 {
            said += match kind {
                2 | 6 => "Function ",
                _ => "Sub ",
            };
        } else if flags & 0x2000 != 0 {
            said += "Property Get ";
        } else if flags & 0x4000 != 0 {
            said += "Property Let ";
        } else if flags & 0x8000 != 0 {
            said += "Property Set ";
        }
        said += &name;
        if has_declare {
            let library = project.name_at(self.declarations, declared + 2)?;
            said += &format!(" Lib \"{library}\" ");
        }
        let mut arguments = Vec::new();
        while argument != 0xffff_ffff
            && argument != 0
            && argument + 26 < self.indirect.data.len()
            && arguments.len() < 1024
        {
            arguments.push(self.argument(project, argument)?);
            argument = self.indirect.long(argument + 20)?;
        }
        said += &format!("({})", arguments.join(", "));
        if flags & 0x0020 != 0 {
            said += " As ";
            said += &match returned & 0xffff_0000 == 0xffff_0000 {
                true => type_name(returned & 0xff),
                false => project.name_at(self.indirect, returned + 6)?,
            };
        }
        Some(said + ")")
    }
}

/// What the compiled form of one module says.
#[derive(Debug, Default, Clone, PartialEq)]
pub struct Module {
    /// The instructions of each line, as text.
    pub lines: Vec<Vec<String>>,
    /// The names that the instructions use.
    pub names: Vec<String>,
    /// The texts in quote marks that the instructions hold.
    pub texts: Vec<String>,
    /// Whether the module was read to its end.
    pub complete: bool,
}

impl Module {
    /// The instructions as text: a line for every line of the module, and under it its
    /// instructions.
    pub fn listing(&self) -> String {
        let mut listing = String::new();
        for (number, line) in self.lines.iter().enumerate() {
            listing += &format!("Line #{number}:\n");
            for instruction in line {
                listing += &format!("\t{instruction}\n");
            }
        }
        listing
    }
}

/// Takes one line apart. `None` if it cannot be read to its end.
fn line(
    tables: &Tables,
    project: &Project,
    start: usize,
    length: usize,
    module: &mut Module,
    count: &mut usize,
) -> Option<()> {
    let data = tables.module;
    let mut at = start;
    let end = start.checked_add(length)?;
    let mut read = Vec::new();
    let result = (|| {
        while at < end {
            *count += 1;
            if *count > MOST_INSTRUCTIONS {
                return None;
            }
            let word = data.word(at)?;
            at += 2;
            let mut kind = word >> 10;
            let Some((mnemonic, follows, has_data)) =
                INSTRUCTIONS.get(translated(word & 0x03ff, project.version, project.is_64bit))
            else {
                read.push(format!(
                    "Unrecognized opcode 0x{:04X} at offset 0x{at:08X}.",
                    word & 0x03ff
                ));
                return None;
            };
            let mut said = format!("{mnemonic} ");
            match *mnemonic {
                "Coerce" | "CoerceVar" | "DefType" => {
                    const KINDS: [&str; 13] = [
                        "Var", "?", "Int", "Lng", "Sng", "Dbl", "Cur", "Date", "Str", "Obj", "Err",
                        "Bool", "Var",
                    ];
                    said += &match (KINDS.get(kind), kind) {
                        (Some(name), _) => format!("({name}) "),
                        (None, 17) => "(Byte) ".to_string(),
                        _ => format!("({kind}) "),
                    };
                }
                "Dim" | "DimImplicit" | "Type" => {
                    let mut how = Vec::new();
                    for (bit, word) in [
                        (0x04, "Global"),
                        (0x08, "Public"),
                        (0x10, "Private"),
                        (0x20, "Static"),
                    ] {
                        if kind & bit != 0 {
                            how.push(word);
                            break;
                        }
                    }
                    if kind & 0x01 != 0 && *mnemonic != "Type" {
                        how.push("Const");
                    }
                    if !how.is_empty() {
                        said += &format!("({}) ", how.join(" "));
                    }
                }
                "LitVarSpecial" => {
                    said += &format!("({})", ["False", "True", "Null", "Empty"].get(kind)?);
                }
                "ArgsCall" | "ArgsMemCall" | "ArgsMemCallWith" => match kind < 16 {
                    true => said += "(Call) ",
                    false => kind -= 16,
                },
                "Option" => {
                    const OPTIONS: [&str; 6] = [
                        "Base 0",
                        "Base 1",
                        "Compare Text",
                        "Compare Binary",
                        "Explicit",
                        "Private Module",
                    ];
                    said += &format!(" ({})", OPTIONS.get(kind)?);
                }
                "Redim" | "RedimAs" if kind & 16 != 0 => said += "(Preserve) ",
                _ => {}
            }
            for follow in follows.chars() {
                match follow {
                    'n' => {
                        let code = data.word(at)?;
                        at += 2;
                        let mut name = project.name(code);
                        const MARKS: [&str; 14] = [
                            "", "?", "%", "&", "!", "#", "@", "?", "$", "?", "?", "?", "?", "?",
                        ];
                        let mut mark = match MARKS.get(kind) {
                            Some(mark) => *mark,
                            None => {
                                if kind == 32 {
                                    name = format!("[{name}]");
                                }
                                ""
                            }
                        };
                        let mut is_name = true;
                        match *mnemonic {
                            "OnError" => {
                                mark = "";
                                match kind {
                                    1 => name = "(Resume Next)".to_string(),
                                    2 => name = "(GoTo 0)".to_string(),
                                    _ => {}
                                }
                                is_name = !matches!(kind, 1 | 2);
                            }
                            "Resume" => {
                                mark = "";
                                match kind {
                                    0 => {}
                                    1 => name = "(Next)".to_string(),
                                    _ => name = String::new(),
                                }
                                is_name = kind == 0;
                            }
                            _ => {}
                        }
                        if is_name {
                            module.names.push(project.name(code));
                        }
                        said += &format!("{name}{mark} ");
                    }
                    'x' | 'i' => {
                        let word = data.word(at)?;
                        at += 2;
                        if *mnemonic != "Open" {
                            if follow == 'i' && tables.objects.data.len() >= word + 8 {
                                let name = project.name_at(tables.objects, word + 6)?;
                                module.names.push(name.clone());
                                said += &name;
                            } else {
                                let shown = if follow == 'i' { "imp_" } else { "0x" };
                                said += &format!("{shown}{word:04X} ");
                            }
                        } else {
                            let (mode, access, lock) = (word & 0xff, word >> 8 & 0xf, word >> 12);
                            said += "(For ";
                            said += match mode {
                                _ if mode & 0x01 != 0 => "Input",
                                _ if mode & 0x02 != 0 => "Output",
                                _ if mode & 0x04 != 0 => "Random",
                                _ if mode & 0x08 != 0 => "Append",
                                0x20 => "Binary",
                                _ => "",
                            };
                            if (1..=3).contains(&access) {
                                said += " Access ";
                                said += ["Read", "Write", "Read Write"][access - 1];
                            }
                            if lock & 0x04 != 0 {
                                said += " Shared";
                            } else if (1..=3).contains(&lock) {
                                said += " Lock ";
                                said += ["Read Write", "Write", "Read"][lock - 1];
                            }
                            said += ")";
                        }
                    }
                    _ => {
                        let long = data.long(at)?;
                        at += 4;
                        let table = tables.indirect.data.len();
                        match follow {
                            'r' if table >= long + 20 => {
                                let name = project.name_at(tables.indirect, long + 2)?;
                                if tables.indirect.word(long + 18)? & 1 == 0 {
                                    said += "(Private) ";
                                }
                                said += &name;
                            }
                            't' if table >= long + 7 => {
                                said += &format!("(As {})", tables.type_at(long)?);
                            }
                            'v' if table >= long + 16 => {
                                if kind & 0x20 != 0 {
                                    said += "(WithEvents) ";
                                }
                                said += &tables.variable(project, long)?;
                                if kind & 0x10 != 0 {
                                    said += &format!(" 0x{:04X}", data.word(at)?);
                                    at += 2;
                                }
                            }
                            'f' if table >= long + 61 => {
                                said += &tables.function(project, long, kind)?;
                            }
                            _ => {
                                let shown = match follow {
                                    'f' => "func_",
                                    'v' => "var_",
                                    'r' => "rec_",
                                    't' => "type_",
                                    _ => "context_",
                                };
                                said += &format!("{shown}{long:08X} ");
                            }
                        }
                        if project.is_64bit && follow == 'c' {
                            said += &format!("{:08X} ", data.long(at)?);
                            at += 4;
                        }
                    }
                }
            }
            if *has_data {
                let length = data.word(at)?;
                at += 2;
                let held = data.part(at, length).data;
                said += &format!("0x{length:04X} ");
                match *mnemonic {
                    "LitStr" | "QuoteRem" | "Rem" | "Reparse" => {
                        if *mnemonic == "LitStr" {
                            module.texts.push(text(held));
                        }
                        said += &format!("\"{}\"", text(held));
                    }
                    "OnGosub" | "OnGoto" => {
                        let names: Vec<String> = (0..length / 2)
                            .map(|number| project.name_at(data, at + number * 2))
                            .collect::<Option<_>>()?;
                        said += &format!("{} ", names.join(", "));
                    }
                    _ => {
                        let shown: Vec<String> =
                            held.iter().map(|byte| format!("{byte:02X}")).collect();
                        said += &shown.join(" ");
                    }
                }
                at += length + (length & 1);
            }
            read.push(said);
        }
        Some(())
    })();
    module.lines.push(read);
    result
}

/// Takes the compiled form of a module apart. `stream` is the stream of the module,
/// `project` the `_VBA_PROJECT` stream, `names` the names that were read from it, and
/// `is_64bit` whether the `dir` stream says that the project is one of 64-bit Office.
pub fn disassemble(stream: &[u8], project: &[u8], names: &[String], is_64bit: bool) -> Module {
    let mut module = Module::default();
    module.complete = read_module(stream, project, names, is_64bit, &mut module).is_some();
    module.names.sort();
    module.names.dedup();
    module
}

fn read_module(
    stream: &[u8],
    project: &[u8],
    names: &[String],
    is_64bit: bool,
    module: &mut Module,
) -> Option<()> {
    let low = Bytes {
        data: stream,
        high_first: false,
    };
    let data = Bytes {
        data: stream,
        high_first: low.word(2)? > 0xff,
    };
    let version = Bytes {
        data: project,
        high_first: data.high_first,
    }
    .word(2)?;
    let (vba, declarations, indirect, objects, mut at);
    if version >= 0x6b {
        vba = if version >= 0x97 { 7 } else { 6 };
        let (declared, table) = match is_64bit {
            true => (0x43, data.long(0x11)? + 12),
            false => (0x3f, data.long(0x11)? + 10),
        };
        declarations = data.part(declared + 4, data.long(declared)?);
        indirect = data.part(table + 4, data.long(table)?);
        let place = data.long(0x05)? + 0x8a;
        objects = data.part(place + 4, data.long(place)?);
        at = 0x19;
    } else {
        vba = 5;
        at = 11;
        declarations = data.part(at + 4, data.long(at)?);
        at = data.skip(at, true, 1, false)? + 64;
        at = data.skip(at, false, 16, false)?;
        at = data.skip(at, true, 1, false)? + 6;
        at = data.skip(at, true, 1, false)?;
        let place = data.long(at + 8)?;
        indirect = data.part(place + 14, data.long(place + 10)?);
        let place = data.long(at)? + 0x8a;
        objects = data.part(place + 4, data.long(place)?);
        at += 77;
    }
    let tables = Tables {
        module: data,
        objects,
        indirect,
        declarations,
    };
    let project = Project {
        names,
        version: vba,
        is_64bit,
    };
    at = data.long(at)? + 0x3c;
    if data.word(at)? != 0xcafe {
        return None;
    }
    let lines = data.word(at + 4)?;
    at += 6;
    let code = at + lines * 12 + 10;
    let mut count = 0;
    for _ in 0..lines.min(MOST_LINES) {
        let length = data.word(at + 4)?;
        let start = data.long(at + 8)?;
        at += 12;
        if length == 0 {
            module.lines.push(Vec::new());
            continue;
        }
        line(
            &tables,
            &project,
            code.checked_add(start)?,
            length,
            module,
            &mut count,
        )?;
    }
    Some(())
}
