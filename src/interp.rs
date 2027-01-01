//! Runs a script in JScript or JavaScript in a small machine of its own, to see what it
//! builds and what it asks of Windows.
//!
//! A script that is sent to do harm keeps its text in pieces that only come together
//! when it runs: in a table that a loop fills, under a key that a loop takes off, in
//! functions that each give back a piece. Reading the script as it is written does not
//! show that text. Here the script is carried out step by step on values that this
//! module holds. Nothing of the computer is used: there are no files, no network and no
//! programs. What the script asks for (`new ActiveXObject("WScript.Shell")`, `.Run(...)`,
//! `eval(...)`) is written down and answered with an object that does nothing.
//!
//! The machine knows the part of the language that such scripts use. A script that uses
//! more is run as far as it goes. Every run has a bound on its steps and on its memory.

use crate::obfuscation::{words, Kind, Word};
use std::cell::Cell;
use std::cell::RefCell;
use std::collections::HashMap;
use std::rc::{Rc, Weak};
use std::time::{Duration, Instant};

/// The most steps of one run.
const MOST_STEPS: u64 = 20_000_000;
/// The longest text or list that a script may build.
const LONGEST: usize = 2 << 20;
/// The most that a run may hold at one time, counted in characters of text: about 200 MB.
const MOST_HELD: usize = 48 << 20;
/// Where the machine says that a PDF is, to a script that asks.
const PLACE_OF_PDF: &str = "file:///C|/Documents/document.pdf";
/// The longest time that a run may take.
const MOST_TIME: Duration = Duration::from_secs(10);
/// The most times that a script may ask for what it asked for before, with nothing new
/// between.
const MOST_REPEATED: u32 = 3_000;
/// The most turns of a loop that goes on for as long as something outside the script
/// allows.
const MOST_TURNS_ON_OUTSIDE: u32 = 64;
/// The most characters of code that is run from text that a run writes down.
const MOST_CODE_NOTED: usize = 8 << 20;
/// The longest name of a thing outside the script.
const LONGEST_NAME: usize = 160;
/// The stack of the thread that a script is run in: expressions in expressions go deep.
const STACK: usize = 256 << 20;
/// How deep calls and `eval` may go.
const DEEPEST: usize = 48;
/// The most that is written down of what a script asks for.
const MOST_NOTED: usize = 400;
/// The largest script that is run.
const LARGEST: usize = 4 << 20;

type Text = Rc<Characters>;

thread_local! {
    /// How much the run on this thread holds, counted in characters of text. An item of
    /// a list and a part of an object count as several characters.
    static HELD: Cell<usize> = const { Cell::new(0) };
}

/// What an item of a list counts for, in characters.
const ITEM: usize = 6;
/// What a part of an object counts for, in characters.
const PART: usize = 32;
/// What a list or an object counts for with nothing in it, in characters.
const EMPTY: usize = 24;

fn hold(count: usize) {
    HELD.with(|held| held.set(held.get() + count));
}

fn release(count: usize) {
    let _ = HELD.try_with(|held| held.set(held.get().saturating_sub(count)));
}

/// The items of a list. They are counted while they are held.
struct Items(Vec<Value>);

impl Items {
    fn new(items: Vec<Value>) -> Self {
        hold(EMPTY + items.len() * ITEM);
        Items(items)
    }
}

impl Drop for Items {
    fn drop(&mut self) {
        release(EMPTY + self.0.len() * ITEM);
    }
}

impl std::ops::Deref for Items {
    type Target = Vec<Value>;

    fn deref(&self) -> &Vec<Value> {
        &self.0
    }
}

impl std::ops::DerefMut for Items {
    fn deref_mut(&mut self) -> &mut Vec<Value> {
        &mut self.0
    }
}

/// The characters of a text. They are counted while they are held, for the bound on the
/// memory of a run.
#[derive(Default)]
struct Characters(Vec<char>);

impl Characters {
    fn new(characters: Vec<char>) -> Self {
        hold(characters.len());
        Characters(characters)
    }

    fn extend(&mut self, more: &[char]) {
        hold(more.len());
        self.0.extend(more);
    }
}

impl Clone for Characters {
    fn clone(&self) -> Self {
        Characters::new(self.0.clone())
    }
}

impl Drop for Characters {
    fn drop(&mut self) {
        release(self.0.len());
    }
}

impl std::ops::Deref for Characters {
    type Target = Vec<char>;

    fn deref(&self) -> &Vec<char> {
        &self.0
    }
}

fn text_of(value: &str) -> Text {
    Rc::new(Characters::new(value.chars().collect()))
}

#[derive(Clone)]
enum Value {
    Undefined,
    Null,
    Bool(bool),
    Number(f64),
    Text(Text),
    List(Rc<RefCell<Items>>),
    Object(Rc<RefCell<Parts>>),
    Function(Rc<Function>, Rc<Scope>),
    /// A pattern with its flags.
    Pattern(Rc<(String, String)>),
    /// A part of the language itself, by its name: `String`, `Math`, `eval`.
    Built(Rc<str>),
    /// An object of Windows or of the browser, by what the script called it. It takes
    /// every call and gives back nothing of use.
    Outside(Rc<str>),
}

/// The parts of an object, in the order in which they were set. They are counted while
/// they are held.
struct Parts {
    values: HashMap<String, Value>,
    order: Vec<String>,
}

impl Default for Parts {
    fn default() -> Self {
        hold(EMPTY);
        Parts {
            values: HashMap::new(),
            order: Vec::new(),
        }
    }
}

impl Drop for Parts {
    fn drop(&mut self) {
        release(EMPTY + self.order.len() * PART);
    }
}

impl Parts {
    fn get(&self, name: &str) -> Option<&Value> {
        self.values.get(name)
    }

    fn insert(&mut self, name: String, value: Value) {
        if self.values.insert(name.clone(), value).is_none() {
            hold(PART);
            self.order.push(name);
        }
    }

    fn contains_key(&self, name: &str) -> bool {
        self.values.contains_key(name)
    }

    fn len(&self) -> usize {
        self.order.len()
    }

    /// The names that a script can see, in their order.
    fn keys(&self) -> Vec<String> {
        self.order
            .iter()
            .filter(|name| !name.starts_with(HIDDEN))
            .cloned()
            .collect()
    }

    fn clear(&mut self) {
        release(self.order.len() * PART);
        self.values.clear();
        self.order.clear();
    }
}

/// The hidden part that holds the time of a Date, in milliseconds.
const TIME: &str = "\u{1}time";
/// The time at which the clock of the machine starts: 15 June 2016, 12:00.
const START_OF_CLOCK: f64 = 1_465_992_000_000.0;

/// The days from the start of 1970 to a day. Months count from 0.
fn days_to(year: f64, month: f64, day: f64) -> f64 {
    if !(year.is_finite() && month.is_finite() && day.is_finite()) || year.abs() > 200_000.0 {
        return f64::NAN;
    }
    let year = year + (month / 12.0).floor();
    let month = month.rem_euclid(12.0);
    let year = if month < 2.0 { year - 1.0 } else { year };
    let era = (year / 400.0).floor();
    let of_era = year - era * 400.0;
    let month = (month + 10.0).rem_euclid(12.0);
    let of_year = ((153.0 * month + 2.0) / 5.0).floor() + day - 1.0;
    let of_era_days = of_era * 365.0 + (of_era / 4.0).floor() - (of_era / 100.0).floor() + of_year;
    era * 146_097.0 + of_era_days - 719_468.0
}

/// The year, the month from 0, and the day of the month of a count of days from 1970.
fn day_of(days: f64) -> (f64, f64, f64) {
    let days = days + 719_468.0;
    let era = (days / 146_097.0).floor();
    let of_era = days - era * 146_097.0;
    let year_of_era = ((of_era - (of_era / 1_460.0).floor() + (of_era / 36_524.0).floor()
        - (of_era / 146_096.0).floor())
        / 365.0)
        .floor();
    let of_year = of_era
        - (365.0 * year_of_era + (year_of_era / 4.0).floor() - (year_of_era / 100.0).floor());
    let month = ((5.0 * of_year + 2.0) / 153.0).floor();
    let day = of_year - ((153.0 * month + 2.0) / 5.0).floor() + 1.0;
    let month = (month + 2.0).rem_euclid(12.0);
    let year = year_of_era + era * 400.0 + if month < 2.0 { 1.0 } else { 0.0 };
    (year, month, day)
}

/// The start of the names of parts that the machine keeps for itself.
const HIDDEN: &str = "\u{1}";
/// The hidden part that holds the object from which an object takes what it does not have.
const FROM: &str = "\u{1}from";
/// The hidden part that says what kind of built object an object is.
const KIND: &str = "\u{1}kind";

struct Function {
    parameters: Vec<String>,
    body: Vec<Statement>,
}

struct Scope {
    names: RefCell<HashMap<String, Value>>,
    outer: Option<Rc<Scope>>,
}

#[derive(Clone)]
enum Expression {
    Number(f64),
    Text(Text),
    Name(String),
    This,
    List(Vec<Expression>),
    Object(Vec<(String, Expression)>),
    Function(Rc<Function>),
    Pattern(String, String),
    Unary(&'static str, Box<Expression>),
    /// `++` and `--`: the change, whether it stands before, and the place.
    Step(f64, bool, Box<Expression>),
    Binary(&'static str, Box<Expression>, Box<Expression>),
    Assign(&'static str, Box<Expression>, Box<Expression>),
    Choice(Box<Expression>, Box<Expression>, Box<Expression>),
    Call(Box<Expression>, Vec<Expression>),
    New(Box<Expression>, Vec<Expression>),
    Member(Box<Expression>, Box<Expression>),
    Sequence(Vec<Expression>),
}

#[derive(Clone)]
enum Statement {
    Names(Vec<(String, Option<Expression>)>),
    Expression(Expression),
    If(Expression, Box<Statement>, Option<Box<Statement>>),
    For(
        Option<Box<Statement>>,
        Option<Expression>,
        Option<Expression>,
        Box<Statement>,
    ),
    ForIn(Expression, Expression, Box<Statement>),
    While(Expression, Box<Statement>),
    DoWhile(Box<Statement>, Expression),
    Return(Option<Expression>),
    Break,
    Continue,
    Block(Vec<Statement>),
    Function(String, Rc<Function>),
    Try(
        Vec<Statement>,
        Option<String>,
        Vec<Statement>,
        Vec<Statement>,
    ),
    Throw(Expression),
    Switch(Expression, Vec<(Option<Expression>, Vec<Statement>)>),
    Empty,
}

// ---------------------------------------------------------------------------------------
// Reading a script into statements
// ---------------------------------------------------------------------------------------

struct Reader<'a> {
    words: Vec<Word<'a>>,
    at: usize,
    depth: usize,
}

const ASSIGNMENTS: &[&str] = &[
    "=", "+=", "-=", "*=", "/=", "%=", "&=", "|=", "^=", "<<=", ">>=", ">>>=",
];

/// The binary marks by how strongly they bind, the weakest first.
const LEVELS: &[&[&str]] = &[
    &["||"],
    &["&&"],
    &["|"],
    &["^"],
    &["&"],
    &["==", "!=", "===", "!=="],
    &["<", ">", "<=", ">=", "in", "instanceof"],
    &["<<", ">>", ">>>"],
    &["+", "-"],
    &["*", "/", "%"],
];

/// The text between the quotation marks of a script, with its escapes worked out.
fn unescaped(raw: &str) -> Text {
    let characters: Vec<char> = raw.chars().collect();
    let mut text = Vec::with_capacity(characters.len());
    let mut at = 0;
    let hex = |from: usize, count: usize| -> Option<char> {
        let digits: String = characters.get(from..from + count)?.iter().collect();
        char::from_u32(u32::from_str_radix(&digits, 16).ok()?)
    };
    while at < characters.len() {
        if characters[at] != '\\' || at + 1 >= characters.len() {
            text.push(characters[at]);
            at += 1;
            continue;
        }
        at += 1;
        let (character, taken) = match characters[at] {
            'n' => ('\n', 1),
            'r' => ('\r', 1),
            't' => ('\t', 1),
            'b' => ('\u{8}', 1),
            'f' => ('\u{c}', 1),
            'v' => ('\u{b}', 1),
            'x' => hex(at + 1, 2).map_or(('x', 1), |character| (character, 3)),
            'u' => hex(at + 1, 4).map_or(('u', 1), |character| (character, 5)),
            '0'..='7' => {
                let digits: String = characters[at..]
                    .iter()
                    .take(3)
                    .take_while(|digit| ('0'..='7').contains(*digit))
                    .collect();
                let code = u32::from_str_radix(&digits, 8).unwrap_or(0);
                (char::from_u32(code).unwrap_or('\0'), digits.len())
            }
            '\n' => {
                at += 1;
                continue;
            }
            other => (other, 1),
        };
        text.push(character);
        at += taken;
    }
    Rc::new(Characters::new(text))
}

fn number_of(raw: &str) -> f64 {
    let lower = raw.to_ascii_lowercase();
    let radix = |digits: &str, radix: u32| u64::from_str_radix(digits, radix).unwrap_or(0) as f64;
    match lower.get(..2) {
        Some("0x") => radix(&lower[2..], 16),
        Some("0b") => radix(&lower[2..], 2),
        Some("0o") => radix(&lower[2..], 8),
        _ => lower.parse().unwrap_or(0.0),
    }
}

impl<'a> Reader<'a> {
    fn peek(&self) -> Option<&Word<'a>> {
        self.words.get(self.at)
    }

    fn is(&self, text: &str) -> bool {
        self.peek().is_some_and(|word| {
            word.text == text && matches!(word.kind, Kind::Mark | Kind::Keyword)
        })
    }

    fn take(&mut self, text: &str) -> bool {
        let found = self.is(text);
        if found {
            self.at += 1;
        }
        found
    }

    fn need(&mut self, text: &str) -> Option<()> {
        self.take(text).then_some(())
    }

    fn name(&mut self) -> Option<String> {
        let word = self.peek()?;
        if !matches!(word.kind, Kind::Name | Kind::Keyword) {
            return None;
        }
        let name = word.text.to_string();
        self.at += 1;
        Some(name)
    }

    /// The end of a statement: a semicolon, a closing brace, the end, or a new line.
    fn end(&mut self) {
        self.take(";");
    }

    fn program(&mut self) -> Vec<Statement> {
        let mut statements = Vec::new();
        while self.at < self.words.len() {
            let before = self.at;
            match self.statement() {
                Some(statement) => statements.push(statement),
                // What cannot be read is left out up to the next semicolon
                None => {
                    self.at = self.at.max(before + 1);
                    while self.at < self.words.len() && !self.is(";") {
                        self.at += 1;
                    }
                }
            }
        }
        statements
    }

    fn block(&mut self) -> Option<Vec<Statement>> {
        self.need("{")?;
        let mut statements = Vec::new();
        while !self.is("}") {
            if self.at >= self.words.len() {
                return None;
            }
            statements.push(self.statement()?);
        }
        self.at += 1;
        Some(statements)
    }

    fn function(&mut self) -> Option<Rc<Function>> {
        self.need("(")?;
        let mut parameters = Vec::new();
        while !self.take(")") {
            parameters.push(self.name()?);
            self.take(",");
        }
        let body = self.block()?;
        Some(Rc::new(Function { parameters, body }))
    }

    fn statement(&mut self) -> Option<Statement> {
        self.depth += 1;
        let statement = if self.depth > 100 {
            None
        } else {
            self.statement_inner()
        };
        self.depth -= 1;
        statement
    }

    fn statement_inner(&mut self) -> Option<Statement> {
        let word = *self.peek()?;
        if word.kind == Kind::Mark {
            match word.text {
                ";" => {
                    self.at += 1;
                    return Some(Statement::Empty);
                }
                "{" => return self.block().map(Statement::Block),
                // What is left of conditional compilation
                "@" => {
                    self.at += 1;
                    return Some(Statement::Empty);
                }
                _ => {}
            }
        }
        if word.kind == Kind::Keyword {
            self.at += 1;
            return match word.text {
                "var" | "let" | "const" => {
                    let mut names = Vec::new();
                    loop {
                        let name = self.name()?;
                        let value = match self.take("=") {
                            true => Some(self.assignment()?),
                            false => None,
                        };
                        names.push((name, value));
                        if !self.take(",") {
                            break;
                        }
                    }
                    self.end();
                    Some(Statement::Names(names))
                }
                "function" if self.peek().is_some_and(|next| next.kind == Kind::Name) => {
                    let name = self.name()?;
                    Some(Statement::Function(name, self.function()?))
                }
                "if" => {
                    self.need("(")?;
                    let test = self.expression()?;
                    self.need(")")?;
                    let then = Box::new(self.statement()?);
                    let other = match self.take("else") {
                        true => Some(Box::new(self.statement()?)),
                        false => None,
                    };
                    Some(Statement::If(test, then, other))
                }
                "for" => {
                    self.need("(")?;
                    let start = self.at;
                    // for (name in object), with or without `var`
                    self.take("var");
                    if let Some(place) = self.unary() {
                        if self.take("in") {
                            let object = self.expression()?;
                            self.need(")")?;
                            return Some(Statement::ForIn(
                                place,
                                object,
                                Box::new(self.statement()?),
                            ));
                        }
                    }
                    self.at = start;
                    let first = match self.take(";") {
                        true => None,
                        false => Some(Box::new(self.statement()?)),
                    };
                    let test = match self.is(";") {
                        true => None,
                        false => Some(self.expression()?),
                    };
                    self.need(";")?;
                    let step = match self.is(")") {
                        true => None,
                        false => Some(self.expression()?),
                    };
                    self.need(")")?;
                    Some(Statement::For(
                        first,
                        test,
                        step,
                        Box::new(self.statement()?),
                    ))
                }
                "while" => {
                    self.need("(")?;
                    let test = self.expression()?;
                    self.need(")")?;
                    Some(Statement::While(test, Box::new(self.statement()?)))
                }
                "do" => {
                    let body = Box::new(self.statement()?);
                    self.need("while")?;
                    self.need("(")?;
                    let test = self.expression()?;
                    self.need(")")?;
                    self.end();
                    Some(Statement::DoWhile(body, test))
                }
                "return" => {
                    let value = match self.is(";")
                        || self.is("}")
                        || self.peek().is_none_or(|next| next.first)
                    {
                        true => None,
                        false => Some(self.expression()?),
                    };
                    self.end();
                    Some(Statement::Return(value))
                }
                "break" | "continue" => {
                    self.end();
                    Some(match word.text {
                        "break" => Statement::Break,
                        _ => Statement::Continue,
                    })
                }
                "try" => {
                    let body = self.block()?;
                    let mut name = None;
                    let mut handler = Vec::new();
                    if self.take("catch") {
                        if self.take("(") {
                            name = self.name();
                            self.need(")")?;
                        }
                        handler = self.block()?;
                    }
                    let last = match self.take("finally") {
                        true => self.block()?,
                        false => Vec::new(),
                    };
                    Some(Statement::Try(body, name, handler, last))
                }
                "throw" => {
                    let value = self.expression()?;
                    self.end();
                    Some(Statement::Throw(value))
                }
                "switch" => {
                    self.need("(")?;
                    let value = self.expression()?;
                    self.need(")")?;
                    self.need("{")?;
                    let mut cases = Vec::new();
                    while !self.take("}") {
                        let test = match self.take("default") {
                            true => None,
                            false => {
                                self.need("case")?;
                                Some(self.expression()?)
                            }
                        };
                        self.need(":")?;
                        let mut body = Vec::new();
                        while !self.is("case") && !self.is("default") && !self.is("}") {
                            body.push(self.statement()?);
                        }
                        cases.push((test, body));
                    }
                    Some(Statement::Switch(value, cases))
                }
                _ => {
                    self.at -= 1;
                    let value = self.expression()?;
                    self.end();
                    Some(Statement::Expression(value))
                }
            };
        }
        let value = self.expression()?;
        self.end();
        Some(Statement::Expression(value))
    }

    fn expression(&mut self) -> Option<Expression> {
        let first = self.assignment()?;
        if !self.is(",") {
            return Some(first);
        }
        let mut all = vec![first];
        while self.take(",") {
            all.push(self.assignment()?);
        }
        Some(Expression::Sequence(all))
    }

    fn assignment(&mut self) -> Option<Expression> {
        self.depth += 1;
        if self.depth > 100 {
            self.depth -= 1;
            return None;
        }
        let value = self.assignment_inner();
        self.depth -= 1;
        value
    }

    fn assignment_inner(&mut self) -> Option<Expression> {
        let left = self.binary(0)?;
        if self.take("?") {
            let then = self.assignment()?;
            self.need(":")?;
            let other = self.assignment()?;
            return Some(Expression::Choice(
                Box::new(left),
                Box::new(then),
                Box::new(other),
            ));
        }
        let mark = ASSIGNMENTS.iter().find(|mark| self.is(mark)).copied();
        match mark {
            Some(mark) => {
                self.at += 1;
                let value = self.assignment()?;
                Some(Expression::Assign(mark, Box::new(left), Box::new(value)))
            }
            None => Some(left),
        }
    }

    fn binary(&mut self, level: usize) -> Option<Expression> {
        if level == LEVELS.len() {
            return self.unary();
        }
        let mut left = self.binary(level + 1)?;
        while let Some(mark) = LEVELS[level].iter().find(|mark| self.is(mark)).copied() {
            self.at += 1;
            let right = self.binary(level + 1)?;
            left = Expression::Binary(mark, Box::new(left), Box::new(right));
        }
        Some(left)
    }

    fn unary(&mut self) -> Option<Expression> {
        const BEFORE: &[&str] = &["!", "-", "+", "~", "typeof", "void", "delete"];
        if let Some(mark) = BEFORE.iter().find(|mark| self.is(mark)).copied() {
            self.at += 1;
            return Some(Expression::Unary(mark, Box::new(self.unary()?)));
        }
        for (mark, change) in [("++", 1.0), ("--", -1.0)] {
            if self.take(mark) {
                return Some(Expression::Step(change, true, Box::new(self.unary()?)));
            }
        }
        let mut value = self.call()?;
        for (mark, change) in [("++", 1.0), ("--", -1.0)] {
            if self.is(mark) && !self.peek().is_some_and(|word| word.first) {
                self.at += 1;
                value = Expression::Step(change, false, Box::new(value));
            }
        }
        Some(value)
    }

    fn arguments(&mut self) -> Option<Vec<Expression>> {
        let mut values = Vec::new();
        while !self.take(")") {
            values.push(self.assignment()?);
            if !self.is(")") {
                self.need(",")?;
            }
        }
        Some(values)
    }

    fn call(&mut self) -> Option<Expression> {
        let mut value = if self.take("new") {
            let mut made = self.primary()?;
            // The name of what is made, with its parts, up to the arguments
            loop {
                if self.take(".") {
                    let name = self.name()?;
                    made = Expression::Member(
                        Box::new(made),
                        Box::new(Expression::Text(text_of(&name))),
                    );
                } else if self.take("[") {
                    let part = self.expression()?;
                    self.need("]")?;
                    made = Expression::Member(Box::new(made), Box::new(part));
                } else {
                    break;
                }
            }
            let given = match self.take("(") {
                true => self.arguments()?,
                false => Vec::new(),
            };
            Expression::New(Box::new(made), given)
        } else {
            self.primary()?
        };
        loop {
            if self.take(".") {
                let name = self.name()?;
                value =
                    Expression::Member(Box::new(value), Box::new(Expression::Text(text_of(&name))));
            } else if self.take("[") {
                let part = self.expression()?;
                self.need("]")?;
                value = Expression::Member(Box::new(value), Box::new(part));
            } else if self.take("(") {
                value = Expression::Call(Box::new(value), self.arguments()?);
            } else {
                return Some(value);
            }
        }
    }

    fn primary(&mut self) -> Option<Expression> {
        let word = *self.peek()?;
        self.at += 1;
        Some(match word.kind {
            Kind::Number => Expression::Number(number_of(word.text)),
            Kind::Text | Kind::Template => Expression::Text(unescaped(word.text)),
            Kind::Name => Expression::Name(word.text.to_string()),
            Kind::Pattern => {
                let end = word.text.rfind('/').unwrap_or(word.text.len());
                Expression::Pattern(
                    word.text.get(1..end).unwrap_or("").to_string(),
                    word.text.get(end + 1..).unwrap_or("").to_string(),
                )
            }
            Kind::Keyword => match word.text {
                "this" => Expression::This,
                "true" => Expression::Number(1.0).truth(true),
                "false" => Expression::Number(0.0).truth(false),
                "null" => Expression::Name("null".to_string()),
                "undefined" => Expression::Name("undefined".to_string()),
                "function" => {
                    // A name of its own is of no use here
                    if self.peek().is_some_and(|next| next.kind == Kind::Name) {
                        self.at += 1;
                    }
                    Expression::Function(self.function()?)
                }
                _ => return None,
            },
            Kind::Mark => match word.text {
                "(" => {
                    let value = self.expression()?;
                    self.need(")")?;
                    value
                }
                "[" => {
                    let mut items = Vec::new();
                    while !self.take("]") {
                        items.push(self.assignment()?);
                        if !self.is("]") {
                            self.need(",")?;
                        }
                    }
                    Expression::List(items)
                }
                "{" => {
                    let mut parts = Vec::new();
                    while !self.take("}") {
                        let key = *self.peek()?;
                        self.at += 1;
                        let name = match key.kind {
                            Kind::Text => unescaped(key.text).iter().collect(),
                            Kind::Number => shown_number(number_of(key.text)),
                            _ => key.text.to_string(),
                        };
                        self.need(":")?;
                        parts.push((name, self.assignment()?));
                        if !self.is("}") {
                            self.need(",")?;
                        }
                    }
                    Expression::Object(parts)
                }
                _ => return None,
            },
        })
    }
}

impl Expression {
    /// `true` and `false` are kept as a comparison that gives them.
    fn truth(self, value: bool) -> Expression {
        Expression::Unary(
            "!",
            Box::new(Expression::Number(if value { 0.0 } else { 1.0 })),
        )
    }
}

// ---------------------------------------------------------------------------------------
// Values
// ---------------------------------------------------------------------------------------

fn shown_number(number: f64) -> String {
    if number.is_nan() {
        "NaN".to_string()
    } else if number.is_infinite() {
        if number > 0.0 {
            "Infinity"
        } else {
            "-Infinity"
        }
        .to_string()
    } else if number == number.trunc() && number.abs() < 1e21 {
        format!("{}", number as i64)
    } else {
        format!("{number}")
    }
}

fn in_radix(number: f64, radix: u32) -> String {
    let mut left = number.abs().trunc() as u64;
    let mut digits = Vec::new();
    loop {
        digits.push(char::from_digit((left % u64::from(radix)) as u32, radix).unwrap_or('0'));
        left /= u64::from(radix);
        if left == 0 {
            break;
        }
    }
    if number < 0.0 {
        digits.push('-');
    }
    digits.iter().rev().collect()
}

impl Value {
    fn text(value: &str) -> Value {
        Value::Text(text_of(value))
    }

    fn is_true(&self) -> bool {
        match self {
            Value::Undefined | Value::Null => false,
            Value::Bool(value) => *value,
            Value::Number(number) => *number != 0.0 && !number.is_nan(),
            Value::Text(text) => !text.is_empty(),
            _ => true,
        }
    }

    fn as_text(&self) -> Text {
        match self {
            Value::Text(text) => text.clone(),
            Value::Undefined => text_of("undefined"),
            Value::Null => text_of("null"),
            Value::Bool(value) => text_of(if *value { "true" } else { "false" }),
            Value::Number(number) => text_of(&shown_number(*number)),
            Value::List(items) => {
                let mut joined = Vec::new();
                for (at, item) in items.borrow().iter().take(100_000).enumerate() {
                    if at > 0 {
                        joined.push(',');
                    }
                    if !matches!(item, Value::Undefined | Value::Null | Value::List(_)) {
                        joined.extend(item.as_text().iter());
                    }
                    if joined.len() > LONGEST {
                        break;
                    }
                }
                Rc::new(Characters::new(joined))
            }
            Value::Object(_) => text_of("[object Object]"),
            Value::Function(..) | Value::Built(_) => text_of("function () { [native code] }"),
            Value::Pattern(pattern) => text_of(&format!("/{}/{}", pattern.0, pattern.1)),
            Value::Outside(_) => text_of(""),
        }
    }

    fn as_string(&self) -> String {
        self.as_text().iter().collect()
    }

    fn as_number(&self) -> f64 {
        match self {
            Value::Number(number) => *number,
            Value::Bool(value) => f64::from(u8::from(*value)),
            Value::Null => 0.0,
            Value::Text(text) => {
                let text: String = text.iter().collect();
                let text = text.trim();
                match text.is_empty() {
                    true => 0.0,
                    false
                        if text
                            .get(..2)
                            .is_some_and(|start| start.eq_ignore_ascii_case("0x"))
                            && text.len() > 2 =>
                    {
                        u64::from_str_radix(&text[2..], 16).map_or(f64::NAN, |number| number as f64)
                    }
                    false => text.parse().unwrap_or(f64::NAN),
                }
            }
            Value::List(items) if items.borrow().len() == 1 => items.borrow()[0].as_number(),
            Value::List(items) if items.borrow().is_empty() => 0.0,
            Value::Outside(_) => 0.0,
            _ => f64::NAN,
        }
    }

    fn as_int(&self) -> i32 {
        let number = self.as_number();
        match number.is_finite() {
            true => number.trunc().rem_euclid(4_294_967_296.0) as u32 as i32,
            false => 0,
        }
    }

    fn kind(&self) -> &'static str {
        match self {
            Value::Undefined => "undefined",
            Value::Null | Value::List(_) | Value::Object(_) | Value::Pattern(_) => "object",
            Value::Bool(_) => "boolean",
            Value::Number(_) => "number",
            Value::Text(_) => "string",
            Value::Function(..) | Value::Built(_) => "function",
            Value::Outside(_) => "object",
        }
    }

    fn same(&self, other: &Value, strictly: bool) -> bool {
        match (self, other) {
            (Value::Undefined | Value::Null, Value::Undefined | Value::Null) => {
                !strictly
                    || self.kind() == other.kind()
                        && matches!(self, Value::Null) == matches!(other, Value::Null)
            }
            (Value::Text(one), Value::Text(two)) => one.0 == two.0,
            (Value::Number(one), Value::Number(two)) => one == two,
            (Value::Bool(one), Value::Bool(two)) => one == two,
            (Value::List(one), Value::List(two)) => Rc::ptr_eq(one, two),
            (Value::Object(one), Value::Object(two)) => Rc::ptr_eq(one, two),
            (Value::Outside(one), Value::Outside(two)) => one == two,
            (Value::Undefined | Value::Null, _) | (_, Value::Undefined | Value::Null) => false,
            _ if strictly => false,
            (
                Value::Number(_) | Value::Bool(_) | Value::Text(_),
                Value::Number(_) | Value::Bool(_) | Value::Text(_),
            ) => self.as_number() == other.as_number(),
            _ => false,
        }
    }

    /// How a value is written where a call is written down.
    fn written(&self) -> String {
        match self {
            Value::Text(text) => {
                let text: String = text.iter().take(2_000).collect();
                format!("\"{}\"", text.replace('\\', "\\\\").replace('"', "\\\""))
            }
            Value::Outside(name) => name.to_string(),
            Value::Function(..) => "function".to_string(),
            other => other.as_string().chars().take(200).collect(),
        }
    }
}

// ---------------------------------------------------------------------------------------
// Running
// ---------------------------------------------------------------------------------------

/// Why a run or a part of it stops.
enum Stop {
    Thrown(Value),
    /// The bound on steps or on memory was reached.
    Bound,
}

enum Flow {
    Next,
    Break,
    Continue,
    Return(Value),
}

type Done<T> = Result<T, Stop>;

/// What a run wrote down.
#[derive(Default)]
pub struct Ran {
    /// The texts that the script ran as code.
    pub run_as_code: Vec<String>,
    /// What the script asked of Windows, as calls.
    pub asked: Vec<String>,
    /// How many steps the run took.
    pub steps: u64,
    /// Whether the run ended because a bound was reached.
    pub bound: bool,
    /// Whether the script made more text, or more lists and objects, than the machine
    /// has room for.
    pub filled: bool,
}

/// What the file of a script holds that the script can ask for. A script of a PDF takes
/// text from the notes on the pages and from what the file says about itself.
#[derive(Default, Clone)]
pub struct Host {
    /// Whether the script is of a PDF, so that `app` is the reader of the PDF.
    pub pdf: bool,
    /// The texts of the annotations of the file, in the order of the file.
    pub annotations: Vec<String>,
    /// What the file says about itself, by name: title, author and so on.
    pub properties: Vec<(String, String)>,
}

struct Machine {
    host: Host,
    global: Rc<Scope>,
    steps: u64,
    depth: usize,
    ran: Ran,
    kept: Vec<Rc<Scope>>,
    /// Every list and object that was made, to empty them at the end: they can hold
    /// each other.
    lists: Vec<Weak<RefCell<Items>>>,
    objects: Vec<Weak<RefCell<Parts>>>,
    /// At how many lists and objects those that are no longer held are next let go.
    tidy_at: usize,
    /// What a script added to the kinds of the language and to its functions, by the
    /// name of the kind or the place of the function.
    added: HashMap<String, Value>,
    /// How many times the script asked for the time.
    asked_time: u64,
    /// Whether what was worked out last compared something outside the script.
    on_outside: bool,
    /// When the run started.
    started: Instant,
    /// How many times the script asked for something since it last asked for something
    /// new.
    repeated: u32,
}

fn thrown<T>(message: &str) -> Done<T> {
    Err(Stop::Thrown(Value::text(message)))
}

const BUILT: &[&str] = &[
    "String",
    "Array",
    "Math",
    "Object",
    "Date",
    "RegExp",
    "Function",
    "Number",
    "Boolean",
    "Error",
    "eval",
    "parseInt",
    "parseFloat",
    "unescape",
    "escape",
    "decodeURIComponent",
    "decodeURI",
    "encodeURIComponent",
    "isNaN",
    "isFinite",
    "execScript",
    "ActiveXObject",
    "Enumerator",
];

impl Scope {
    fn find(&self, name: &str) -> Option<Value> {
        match self.names.borrow().get(name) {
            Some(value) => Some(value.clone()),
            None => self.outer.as_ref()?.find(name),
        }
    }

    /// Gives a name a value where it is declared, or as a name of the whole script.
    fn set(&self, name: &str, value: Value) {
        let mut scope: &Scope = self;
        loop {
            match &scope.outer {
                Some(outer) if !scope.names.borrow().contains_key(name) => scope = outer,
                _ => {
                    scope.names.borrow_mut().insert(name.to_string(), value);
                    return;
                }
            }
        }
    }
}

fn percent_decoded(text: &[char], unicode: bool) -> Vec<char> {
    let mut decoded = Vec::with_capacity(text.len());
    let mut bytes: Vec<u8> = Vec::new();
    let hex = |from: usize, count: usize| -> Option<u32> {
        let digits: String = text.get(from..from + count)?.iter().collect();
        u32::from_str_radix(&digits, 16).ok()
    };
    let mut at = 0;
    while at < text.len() {
        if text[at] == '%' {
            if unicode && text.get(at + 1) == Some(&'u') {
                if let Some(code) = hex(at + 2, 4) {
                    decoded.push(char::from_u32(code).unwrap_or('?'));
                    at += 6;
                    continue;
                }
            }
            if let Some(code) = hex(at + 1, 2) {
                match unicode {
                    true => decoded.push(char::from_u32(code).unwrap_or('?')),
                    false => bytes.push(code as u8),
                }
                at += 3;
                if !unicode && text.get(at) != Some(&'%') {
                    decoded.extend(String::from_utf8_lossy(&bytes).chars());
                    bytes.clear();
                }
                continue;
            }
        }
        decoded.push(text[at]);
        at += 1;
    }
    decoded.extend(String::from_utf8_lossy(&bytes).chars());
    decoded
}

fn pattern_of(pattern: &(String, String)) -> Option<regex::Regex> {
    let flags = if pattern.1.contains('i') { "(?i)" } else { "" };
    regex::RegexBuilder::new(&format!("{flags}{}", pattern.0))
        .size_limit(1 << 20)
        .build()
        .ok()
}

impl Machine {
    /// Whether a loop is left because it goes on for as long as something outside the
    /// script allows: the machine has nothing outside that comes to an end.
    fn left(&mut self, test: &Value, turns: &mut u32) -> bool {
        if matches!(test, Value::Outside(_)) || std::mem::take(&mut self.on_outside) {
            *turns += 1;
        }
        *turns > MOST_TURNS_ON_OUTSIDE
    }

    /// Whether the run holds more than it may. What a list or an object gains counts
    /// as held at once.
    fn make(&mut self, count: usize) -> Done<()> {
        hold(count * ITEM);
        match HELD.with(Cell::get) > MOST_HELD {
            true => self.full(),
            false => Ok(()),
        }
    }

    /// The machine has no room for what the script makes: the script is told so, as a
    /// real machine tells it, and the run goes on where the script catches that or at
    /// its next statement.
    fn full<T>(&mut self) -> Done<T> {
        self.ran.filled = true;
        thrown("out of memory")
    }

    /// A text that is made costs steps by its length, and the texts that are held have
    /// a bound.
    fn make_text(&mut self, length: usize) -> Done<()> {
        self.steps += length as u64 / 64;
        match HELD.with(Cell::get) > MOST_HELD {
            true => self.full(),
            false => Ok(()),
        }
    }

    fn list(&mut self, items: Vec<Value>) -> Done<Value> {
        let list = Rc::new(RefCell::new(Items::new(items)));
        self.lists.push(Rc::downgrade(&list));
        self.tidy();
        self.make(0)?;
        Ok(Value::List(list))
    }

    fn object(&mut self, parts: Parts) -> Done<Value> {
        let object = Rc::new(RefCell::new(parts));
        self.objects.push(Rc::downgrade(&object));
        self.tidy();
        self.make(0)?;
        Ok(Value::Object(object))
    }

    /// Lets go of the lists and objects that nothing holds any more.
    fn tidy(&mut self) {
        if self.lists.len() + self.objects.len() >= self.tidy_at {
            self.lists.retain(|list| list.strong_count() > 0);
            self.objects.retain(|object| object.strong_count() > 0);
            self.tidy_at = (self.lists.len() + self.objects.len()) * 2 + 4_096;
        }
    }

    fn step(&mut self) -> Done<()> {
        self.steps += 1;
        // The clock is a second bound, for work that the count of steps does not show
        if self.steps & 0xffff == 0 && self.started.elapsed() > MOST_TIME {
            return Err(Stop::Bound);
        }
        match self.steps > MOST_STEPS {
            true => Err(Stop::Bound),
            false => Ok(()),
        }
    }

    fn note_code(&mut self, code: &str) {
        let noted: usize = self.ran.run_as_code.iter().map(String::len).sum();
        if self.ran.run_as_code.len() < MOST_NOTED && noted + code.len() <= MOST_CODE_NOTED {
            self.ran.run_as_code.push(code.to_string());
        }
    }

    fn note(&mut self, call: String) {
        if self.ran.asked.len() < MOST_NOTED && !self.ran.asked.contains(&call) {
            self.ran.asked.push(call);
            self.repeated = 0;
        }
    }

    fn outside(&mut self, name: &str, given: &[Value]) -> Value {
        // A call of what is outside costs more than a step, and is written down while
        // there is room
        self.steps += 8;
        // A script that asks the same again and again waits for an answer that the
        // machine does not give: the run ends at the next step
        self.repeated += 1;
        if self.repeated > MOST_REPEATED {
            self.steps = self.steps.max(MOST_STEPS);
        }
        if self.ran.asked.len() < MOST_NOTED {
            let written: Vec<String> = given.iter().map(Value::written).collect();
            let call = format!("{name}({})", written.join(", "));
            self.note(call);
        }
        // What makes an object gives the object that was asked for
        match given.first() {
            Some(Value::Text(asked)) if name.ends_with("CreateObject") || name == "GetObject" => {
                Value::Outside(asked.iter().collect::<String>().into())
            }
            _ => Value::Outside(name.into()),
        }
    }

    /// Keeps a scope that a function is made in, so that it can be emptied at the end: a
    /// function and the scope that holds it point at each other.
    fn keep(&mut self, scope: &Rc<Scope>) {
        let known = self.kept.last().is_some_and(|last| Rc::ptr_eq(last, scope));
        if !known && self.kept.len() < 200_000 {
            self.kept.push(scope.clone());
        }
    }

    /// Adds to a text that a name holds, in its place. Text that grows piece by piece in a
    /// loop is not copied at every step.
    fn added(&mut self, name: &str, scope: &Rc<Scope>, more: &Value) -> Done<bool> {
        let mut holder = Some(&**scope);
        while let Some(held) = holder {
            let mut names = held.names.borrow_mut();
            if let Some(Value::Text(text)) = names.get_mut(name) {
                let more = more.as_text();
                if text.len() + more.len() > LONGEST {
                    return self.full();
                }
                Rc::make_mut(text).extend(&more);
                drop(names);
                self.make_text(more.len())?;
                return Ok(true);
            }
            if names.contains_key(name) {
                return Ok(false);
            }
            drop(names);
            holder = held.outer.as_deref();
        }
        Ok(false)
    }

    /// Runs a text as code of the script, as `eval` does.
    fn run_text(&mut self, text: &Text, scope: &Rc<Scope>) -> Done<Value> {
        let code: String = text.iter().collect();
        self.note_code(&code);
        if self.depth >= DEEPEST || code.len() > LARGEST {
            return Ok(Value::Undefined);
        }
        let statements = parsed(&code);
        self.depth += 1;
        let mut last = Value::Undefined;
        self.hoist(&statements, scope);
        for statement in &statements {
            if let Statement::Expression(expression) = statement {
                match self.value(expression, scope, &Value::Undefined) {
                    Ok(value) => last = value,
                    Err(Stop::Bound) => {
                        self.depth -= 1;
                        return Err(Stop::Bound);
                    }
                    Err(Stop::Thrown(_)) => {}
                }
                continue;
            }
            match self.run(statement, scope, &Value::Undefined) {
                Err(Stop::Bound) => {
                    self.depth -= 1;
                    return Err(Stop::Bound);
                }
                Ok(Flow::Return(value)) => {
                    last = value;
                    break;
                }
                _ => {}
            }
        }
        self.depth -= 1;
        Ok(last)
    }

    fn hoist(&mut self, statements: &[Statement], scope: &Rc<Scope>) {
        for statement in statements {
            if let Statement::Function(name, function) = statement {
                self.keep(scope);
                scope.names.borrow_mut().insert(
                    name.clone(),
                    Value::Function(function.clone(), scope.clone()),
                );
            }
        }
    }

    fn run_all(&mut self, statements: &[Statement], scope: &Rc<Scope>, this: &Value) -> Done<Flow> {
        for statement in statements {
            match self.run(statement, scope, this)? {
                Flow::Next => {}
                other => return Ok(other),
            }
        }
        Ok(Flow::Next)
    }

    fn run(&mut self, statement: &Statement, scope: &Rc<Scope>, this: &Value) -> Done<Flow> {
        self.step()?;
        match statement {
            Statement::Empty | Statement::Function(..) => {}
            Statement::Names(names) => {
                for (name, value) in names {
                    let value = match value {
                        Some(value) => self.value(value, scope, this)?,
                        None if scope.names.borrow().contains_key(name) => continue,
                        None => Value::Undefined,
                    };
                    scope.names.borrow_mut().insert(name.clone(), value);
                }
            }
            Statement::Expression(expression) => {
                self.value(expression, scope, this)?;
            }
            Statement::If(test, then, other) => {
                if self.value(test, scope, this)?.is_true() {
                    return self.run(then, scope, this);
                } else if let Some(other) = other {
                    return self.run(other, scope, this);
                }
            }
            Statement::Block(statements) => return self.run_all(statements, scope, this),
            Statement::For(first, test, step, body) => {
                if let Some(first) = first {
                    self.run(first, scope, this)?;
                }
                let mut on_outside = 0;
                loop {
                    if let Some(test) = test {
                        self.on_outside = false;
                        let test = self.value(test, scope, this)?;
                        if !test.is_true() || self.left(&test, &mut on_outside) {
                            break;
                        }
                    }
                    match self.run(body, scope, this)? {
                        Flow::Break => break,
                        Flow::Return(value) => return Ok(Flow::Return(value)),
                        _ => {}
                    }
                    if let Some(step) = step {
                        self.value(step, scope, this)?;
                    }
                    self.step()?;
                }
            }
            Statement::ForIn(place, object, body) => {
                let keys: Vec<Value> = match self.value(object, scope, this)? {
                    Value::Object(parts) => {
                        let keys = parts.borrow().keys();
                        keys.iter().map(|key| Value::text(key)).collect()
                    }
                    Value::List(items) => (0..items.borrow().len())
                        .map(|at| Value::text(&at.to_string()))
                        .collect(),
                    Value::Text(text) => (0..text.len())
                        .map(|at| Value::text(&at.to_string()))
                        .collect(),
                    _ => Vec::new(),
                };
                for key in keys {
                    self.assign(place, key, scope, this)?;
                    match self.run(body, scope, this)? {
                        Flow::Break => break,
                        Flow::Return(value) => return Ok(Flow::Return(value)),
                        _ => {}
                    }
                }
            }
            Statement::While(test, body) => {
                let mut on_outside = 0;
                loop {
                    self.on_outside = false;
                    let test = self.value(test, scope, this)?;
                    if !test.is_true() || self.left(&test, &mut on_outside) {
                        break;
                    }
                    match self.run(body, scope, this)? {
                        Flow::Break => break,
                        Flow::Return(value) => return Ok(Flow::Return(value)),
                        _ => {}
                    }
                    self.step()?;
                }
            }
            Statement::DoWhile(body, test) => {
                let mut on_outside = 0;
                loop {
                    match self.run(body, scope, this)? {
                        Flow::Break => break,
                        Flow::Return(value) => return Ok(Flow::Return(value)),
                        _ => {}
                    }
                    self.on_outside = false;
                    let test = self.value(test, scope, this)?;
                    if !test.is_true() || self.left(&test, &mut on_outside) {
                        break;
                    }
                    self.step()?;
                }
            }
            Statement::Return(value) => {
                return Ok(Flow::Return(match value {
                    Some(value) => self.value(value, scope, this)?,
                    None => Value::Undefined,
                }))
            }
            Statement::Break => return Ok(Flow::Break),
            Statement::Continue => return Ok(Flow::Continue),
            Statement::Throw(value) => {
                let value = self.value(value, scope, this)?;
                return Err(Stop::Thrown(value));
            }
            Statement::Try(body, name, handler, last) => {
                let mut flow = match self.run_all(body, scope, this) {
                    Err(Stop::Thrown(value)) => {
                        if let Some(name) = name {
                            scope.names.borrow_mut().insert(name.clone(), value);
                        }
                        self.run_all(handler, scope, this)?
                    }
                    other => other?,
                };
                match self.run_all(last, scope, this)? {
                    Flow::Next => {}
                    other => flow = other,
                }
                return Ok(flow);
            }
            Statement::Switch(value, cases) => {
                let value = self.value(value, scope, this)?;
                let mut chosen = None;
                for (at, (test, _)) in cases.iter().enumerate() {
                    if let Some(test) = test {
                        if self.value(test, scope, this)?.same(&value, true) {
                            chosen = Some(at);
                            break;
                        }
                    }
                }
                let chosen = chosen.or_else(|| cases.iter().position(|(test, _)| test.is_none()));
                if let Some(chosen) = chosen {
                    for (_, body) in &cases[chosen..] {
                        match self.run_all(body, scope, this)? {
                            Flow::Next => {}
                            Flow::Break => break,
                            other => return Ok(other),
                        }
                    }
                }
            }
        }
        Ok(Flow::Next)
    }

    fn assign(
        &mut self,
        place: &Expression,
        value: Value,
        scope: &Rc<Scope>,
        this: &Value,
    ) -> Done<()> {
        match place {
            Expression::Name(name) => scope.set(name, value),
            Expression::Member(object, part) => {
                let object = self.value(object, scope, this)?;
                let part = self.value(part, scope, this)?;
                match object {
                    Value::List(items) => {
                        let at = part.as_number();
                        if at >= 0.0 && at == at.trunc() && (at as usize) < LONGEST / 8 {
                            let mut items = items.borrow_mut();
                            let at = at as usize;
                            if at >= items.len() {
                                hold((at + 1 - items.len()) * ITEM);
                                if HELD.with(Cell::get) > MOST_HELD {
                                    return self.full();
                                }
                                items.resize(at + 1, Value::Undefined);
                            }
                            items[at] = value;
                        } else if part.as_string() == "length" {
                            let length = (value.as_number().max(0.0) as usize).min(LONGEST / 8);
                            self.make(length.saturating_sub(items.borrow().len()))?;
                            items.borrow_mut().resize(length, Value::Undefined);
                        }
                    }
                    Value::Object(parts) => {
                        if parts.borrow().len() < 100_000 {
                            parts.borrow_mut().insert(part.as_string(), value);
                        }
                    }
                    Value::Built(name) if &*name == "this" => {
                        self.global
                            .names
                            .borrow_mut()
                            .insert(part.as_string(), value);
                    }
                    // What a script adds to a kind of the language: String.prototype.name
                    Value::Built(name) => {
                        let kind = name.strip_suffix(".prototype").unwrap_or(&name);
                        if self.added.len() < 10_000 {
                            self.added
                                .insert(format!("{kind}.{}", part.as_string()), value);
                        }
                    }
                    Value::Function(function, _) => {
                        if self.added.len() < 10_000 {
                            let place = format!("{:p}.{}", Rc::as_ptr(&function), part.as_string());
                            self.added.insert(place, value);
                        }
                    }
                    Value::Outside(name) => {
                        let call = format!("{name}.{} = {}", part.as_string(), value.written());
                        self.note(call);
                    }
                    _ => {}
                }
            }
            _ => {}
        }
        Ok(())
    }

    fn joined(&mut self, left: &Value, right: &Value) -> Done<Value> {
        let text_like = |value: &Value| {
            !matches!(
                value,
                Value::Number(_) | Value::Bool(_) | Value::Undefined | Value::Null
            )
        };
        if !text_like(left) && !text_like(right) {
            return Ok(Value::Number(left.as_number() + right.as_number()));
        }
        let (left, right) = (left.as_text(), right.as_text());
        if left.len() + right.len() > LONGEST {
            return self.full();
        }
        self.make_text(left.len() + right.len())?;
        let mut text = Vec::with_capacity(left.len() + right.len());
        text.extend(left.iter());
        text.extend(right.iter());
        Ok(Value::Text(Rc::new(Characters::new(text))))
    }

    fn binary(&mut self, mark: &str, left: &Value, right: &Value) -> Done<Value> {
        // A comparison with something outside the script has no answer that is known
        if matches!(mark, "==" | "!=" | "===" | "!==" | "<" | ">" | "<=" | ">=")
            && (matches!(left, Value::Outside(_)) || matches!(right, Value::Outside(_)))
        {
            self.on_outside = true;
        }
        let number = |value: f64| Ok(Value::Number(value));
        let int = |value: i32| Ok(Value::Number(f64::from(value)));
        match mark {
            "+" => self.joined(left, right),
            "-" => number(left.as_number() - right.as_number()),
            "*" => number(left.as_number() * right.as_number()),
            "/" => number(left.as_number() / right.as_number()),
            "%" => number(left.as_number() % right.as_number()),
            "&" => int(left.as_int() & right.as_int()),
            "|" => int(left.as_int() | right.as_int()),
            "^" => int(left.as_int() ^ right.as_int()),
            "<<" => int(left.as_int().wrapping_shl(right.as_int() as u32 & 31)),
            ">>" => int(left.as_int().wrapping_shr(right.as_int() as u32 & 31)),
            ">>>" => number(f64::from(
                (left.as_int() as u32).wrapping_shr(right.as_int() as u32 & 31),
            )),
            "==" => Ok(Value::Bool(left.same(right, false))),
            "!=" => Ok(Value::Bool(!left.same(right, false))),
            "===" => Ok(Value::Bool(left.same(right, true))),
            "!==" => Ok(Value::Bool(!left.same(right, true))),
            "<" | ">" | "<=" | ">=" => {
                let order = match (left, right) {
                    (Value::Text(one), Value::Text(two)) => one.partial_cmp(two),
                    _ => left.as_number().partial_cmp(&right.as_number()),
                };
                Ok(Value::Bool(order.is_some_and(|order| match mark {
                    "<" => order.is_lt(),
                    ">" => order.is_gt(),
                    "<=" => order.is_le(),
                    _ => order.is_ge(),
                })))
            }
            "in" => Ok(Value::Bool(match right {
                Value::Object(parts) => parts.borrow().contains_key(&left.as_string()),
                Value::List(items) => (left.as_number() as usize) < items.borrow().len(),
                _ => false,
            })),
            _ => Ok(Value::Bool(false)),
        }
    }

    fn part_of(&mut self, object: &Value, part: &Value) -> Value {
        // The name of a part: a long text is no name that the machine knows
        let name = match part {
            Value::Text(text) if text.len() > LONGEST_NAME => {
                text.iter().take(LONGEST_NAME).collect()
            }
            _ => part.as_string(),
        };
        match object {
            Value::Text(text) => match name.as_str() {
                "length" => Value::Number(text.len() as f64),
                _ => match name.parse::<usize>() {
                    Ok(at) => text.get(at).map_or(Value::Undefined, |character| {
                        Value::Text(Rc::new(Characters::new(vec![*character])))
                    }),
                    Err(_) => match self.added.get(&format!("String.{name}")) {
                        Some(added) => added.clone(),
                        None => Value::Built(format!("String.{name}").into()),
                    },
                },
            },
            Value::List(items) => match name.as_str() {
                "length" => Value::Number(items.borrow().len() as f64),
                _ => match name.parse::<usize>() {
                    Ok(at) => items.borrow().get(at).cloned().unwrap_or(Value::Undefined),
                    Err(_) => match self.added.get(&format!("Array.{name}")) {
                        Some(added) => added.clone(),
                        None => Value::Built(format!("Array.{name}").into()),
                    },
                },
            },
            Value::Object(parts) => {
                // The object's own part, or that of the objects it takes from
                let mut holder = parts.clone();
                for _ in 0..8 {
                    let next = {
                        let held = holder.borrow();
                        if let Some(value) = held.get(&name) {
                            return value.clone();
                        }
                        match held.get(FROM) {
                            Some(Value::Object(from)) => from.clone(),
                            _ => break,
                        }
                    };
                    holder = next;
                }
                if let Some(added) = self.added.get(&format!("Object.{name}")) {
                    return added.clone();
                }
                let kind = match parts.borrow().get(KIND) {
                    Some(Value::Text(kind)) => Some(kind.iter().collect::<String>()),
                    _ => None,
                };
                match (kind, name.as_str()) {
                    (Some(kind), _) => Value::Built(format!("{kind}.{name}").into()),
                    (None, "hasOwnProperty" | "toString" | "valueOf") => {
                        Value::Built(format!("Object.{name}").into())
                    }
                    _ => Value::Undefined,
                }
            }
            Value::Built(built) if &**built == "this" => {
                self.global.find(&name).unwrap_or_else(|| self.named(&name))
            }
            Value::Built(built) => match (&**built, name.as_str()) {
                ("Math", "PI") => Value::Number(std::f64::consts::PI),
                ("Math", "E") => Value::Number(std::f64::consts::E),
                ("Math", "LN2") => Value::Number(std::f64::consts::LN_2),
                ("Math", "LN10") => Value::Number(std::f64::consts::LN_10),
                ("Math", "SQRT2") => Value::Number(std::f64::consts::SQRT_2),
                ("Number", "MAX_VALUE") => Value::Number(f64::MAX),
                // A name that a loop makes longer at every turn stays as it is
                _ if built.len() > LONGEST_NAME => Value::Built(built.clone()),
                _ => {
                    let kind = built.strip_suffix(".prototype").unwrap_or(built);
                    match self.added.get(&format!("{kind}.{name}")) {
                        Some(added) => added.clone(),
                        None => Value::Built(format!("{built}.{name}").into()),
                    }
                }
            },
            Value::Outside(outside) => match name.as_str() {
                "length" if self.host.pdf && &**outside == "app.plugIns" => Value::Number(5.0),
                "length" | "Count" | "count" => Value::Number(0.0),
                // A request that is sent is answered, and a file has a size, so that a
                // script goes on to what it does with the answer
                "readyState" | "readystate" | "ReadyState" => Value::Number(4.0),
                "status" | "Status" => Value::Number(200.0),
                "size" | "Size" => Value::Number(150_000.0),
                // What a PDF says about itself, and what its reader says
                _ if (&**outside == "info" || outside.ends_with(".info"))
                    && self
                        .host
                        .properties
                        .iter()
                        .any(|(known, _)| known.eq_ignore_ascii_case(&name)) =>
                {
                    let text = self
                        .host
                        .properties
                        .iter()
                        .find(|(known, _)| known.eq_ignore_ascii_case(&name))
                        .map(|(_, text)| text.clone())
                        .unwrap_or_default();
                    Value::text(&text)
                }
                "URL" | "path" | "documentFileName" if self.host.pdf => Value::text(PLACE_OF_PDF),
                "viewerVersion" if self.host.pdf && &**outside == "app" => Value::Number(9.0),
                "viewerType" | "viewerVariation" if self.host.pdf && &**outside == "app" => {
                    Value::text("Reader")
                }
                "platform" if self.host.pdf && &**outside == "app" => Value::text("WIN"),
                "language" if self.host.pdf && &**outside == "app" => Value::text("ENU"),
                // A name that a loop makes longer at every turn stays as it is
                _ if outside.len() > LONGEST_NAME => Value::Outside(outside.clone()),
                _ => Value::Outside(format!("{outside}.{name}").into()),
            },
            Value::Function(function, _) => {
                let place = format!("{:p}.{name}", Rc::as_ptr(function));
                match self.added.get(&place) {
                    Some(added) => added.clone(),
                    // The object from which what the function makes takes its parts
                    None if name == "prototype" => match self.object(Parts::default()) {
                        Ok(made) => {
                            self.added.insert(place, made.clone());
                            made
                        }
                        Err(_) => Value::Undefined,
                    },
                    None => match self.added.get(&format!("Function.{name}")) {
                        Some(added) => added.clone(),
                        None => Value::Built(format!("Function.{name}").into()),
                    },
                }
            }
            Value::Number(_) | Value::Bool(_) => match self.added.get(&format!("Number.{name}")) {
                Some(added) => added.clone(),
                None => Value::Built(format!("Number.{name}").into()),
            },
            _ => Value::Undefined,
        }
    }

    /// An object that holds a time. The clock of the machine starts at a set day and
    /// goes on by a second at every time that the script asks, so that a script that
    /// waits comes to an end.
    fn time(&mut self, given: &[Value]) -> Done<Value> {
        self.asked_time += 1;
        let mut parts = Parts::default();
        parts.insert(KIND.to_string(), Value::text("Date"));
        let at = match given {
            [Value::Number(at)] => *at,
            [year, month, rest @ ..] => {
                let part =
                    |at: usize, otherwise: f64| rest.get(at).map_or(otherwise, Value::as_number);
                days_to(year.as_number(), month.as_number(), part(0, 1.0)) * 86_400_000.0
                    + part(1, 0.0) * 3_600_000.0
                    + part(2, 0.0) * 60_000.0
                    + part(3, 0.0) * 1_000.0
                    + part(4, 0.0)
            }
            _ => self.now(),
        };
        parts.insert(TIME.to_string(), Value::Number(at));
        self.object(parts)
    }

    fn now(&self) -> f64 {
        START_OF_CLOCK + self.asked_time as f64 * 1_000.0
    }

    /// A name that the script did not set: a part of the language, or something of
    /// Windows or of the browser.
    fn named(&self, name: &str) -> Value {
        match name {
            "undefined" => Value::Undefined,
            "null" => Value::Null,
            "NaN" => Value::Number(f64::NAN),
            "Infinity" => Value::Number(f64::INFINITY),
            "window" | "self" | "globalThis" => Value::Built("this".into()),
            _ if BUILT.contains(&name) => Value::Built(name.into()),
            "URL" | "path" | "documentFileName" if self.host.pdf => Value::text(PLACE_OF_PDF),
            _ => Value::Outside(name.into()),
        }
    }

    fn value(&mut self, expression: &Expression, scope: &Rc<Scope>, this: &Value) -> Done<Value> {
        self.step()?;
        Ok(match expression {
            Expression::Number(number) => Value::Number(*number),
            Expression::Text(text) => Value::Text(text.clone()),
            Expression::Name(name) => scope.find(name).unwrap_or_else(|| self.named(name)),
            Expression::This => match this {
                Value::Undefined => Value::Built("this".into()),
                other => other.clone(),
            },
            Expression::Pattern(pattern, flags) => {
                Value::Pattern(Rc::new((pattern.clone(), flags.clone())))
            }
            Expression::Function(function) => {
                self.keep(scope);
                Value::Function(function.clone(), scope.clone())
            }
            Expression::List(items) => {
                let mut values = Vec::with_capacity(items.len());
                for item in items {
                    values.push(self.value(item, scope, this)?);
                }
                self.list(values)?
            }
            Expression::Object(parts) => {
                let mut values = Parts::default();
                for (name, value) in parts {
                    values.insert(name.clone(), self.value(value, scope, this)?);
                }
                self.object(values)?
            }
            Expression::Sequence(all) => {
                let mut last = Value::Undefined;
                for one in all {
                    last = self.value(one, scope, this)?;
                }
                last
            }
            Expression::Choice(test, then, other) => match self.value(test, scope, this)?.is_true()
            {
                true => self.value(then, scope, this)?,
                false => self.value(other, scope, this)?,
            },
            Expression::Unary(mark, inner) => {
                if *mark == "typeof" {
                    if let Expression::Name(name) = &**inner {
                        if scope.find(name).is_none()
                            && matches!(self.named(name), Value::Outside(_))
                        {
                            return Ok(Value::text("undefined"));
                        }
                    }
                }
                let value = self.value(inner, scope, this)?;
                match *mark {
                    "!" => {
                        self.on_outside |= matches!(value, Value::Outside(_));
                        Value::Bool(!value.is_true())
                    }
                    "-" => Value::Number(-value.as_number()),
                    "+" => Value::Number(value.as_number()),
                    "~" => Value::Number(f64::from(!value.as_int())),
                    "typeof" => Value::text(value.kind()),
                    "delete" => Value::Bool(true),
                    _ => Value::Undefined,
                }
            }
            Expression::Step(change, before, place) => {
                let old = self.value(place, scope, this)?.as_number();
                self.assign(place, Value::Number(old + change), scope, this)?;
                Value::Number(if *before { old + change } else { old })
            }
            Expression::Binary(mark, left, right) => {
                let left = self.value(left, scope, this)?;
                match *mark {
                    "||" if left.is_true() => return Ok(left),
                    "&&" if !left.is_true() => return Ok(left),
                    "||" | "&&" => return self.value(right, scope, this),
                    _ => {}
                }
                let right = self.value(right, scope, this)?;
                self.binary(mark, &left, &right)?
            }
            Expression::Assign(mark, place, value) => {
                // name = name + more, as `+=`
                if let (Expression::Name(name), "=", Expression::Binary("+", left, right)) =
                    (&**place, *mark, &**value)
                {
                    let same = matches!(&**left, Expression::Name(left) if left == name);
                    if same && matches!(scope.find(name), Some(Value::Text(_))) {
                        let more = self.value(right, scope, this)?;
                        if self.added(name, scope, &more)? {
                            return Ok(Value::Undefined);
                        }
                    }
                }
                // name = name.concat(more), as `+=`
                if let (Expression::Name(name), "=", Expression::Call(callee, given)) =
                    (&**place, *mark, &**value)
                {
                    if let (Expression::Member(object, part), [more]) = (&**callee, &given[..]) {
                        let same = matches!(&**object, Expression::Name(object) if object == name);
                        if same && matches!(scope.find(name), Some(Value::Text(_))) {
                            let part = self.value(part, scope, this)?;
                            if part.as_string() == "concat" {
                                let more = self.value(more, scope, this)?;
                                let more = Value::Text(more.as_text());
                                if self.added(name, scope, &more)? {
                                    return Ok(Value::Undefined);
                                }
                            }
                        }
                    }
                }
                let value = self.value(value, scope, this)?;
                if *mark == "=" {
                    self.assign(place, value.clone(), scope, this)?;
                    return Ok(value);
                }
                if let (Expression::Name(name), "+=", Value::Text(_)) = (&**place, *mark, &value) {
                    if self.added(name, scope, &value)? {
                        return Ok(Value::Undefined);
                    }
                }
                let old = self.value(place, scope, this)?;
                let new = self.binary(&mark[..mark.len() - 1], &old, &value)?;
                self.assign(place, new.clone(), scope, this)?;
                new
            }
            Expression::Member(object, part) => {
                let object = self.value(object, scope, this)?;
                let part = self.value(part, scope, this)?;
                self.part_of(&object, &part)
            }
            Expression::Call(callee, given) => {
                let (function, owner) = match &**callee {
                    Expression::Member(object, part) => {
                        let object = self.value(object, scope, this)?;
                        let part = self.value(part, scope, this)?;
                        (self.part_of(&object, &part), object)
                    }
                    other => (self.value(other, scope, this)?, Value::Undefined),
                };
                let mut values = Vec::with_capacity(given.len());
                for one in given {
                    values.push(self.value(one, scope, this)?);
                }
                self.call(&function, &owner, values, scope)?
            }
            Expression::New(callee, given) => {
                let made = self.value(callee, scope, this)?;
                let mut values = Vec::with_capacity(given.len());
                for one in given {
                    values.push(self.value(one, scope, this)?);
                }
                match &made {
                    Value::Function(..) => {
                        let from = self.part_of(&made, &Value::text("prototype"));
                        let mut parts = Parts::default();
                        parts.insert(FROM.to_string(), from);
                        let object = self.object(parts)?;
                        match self.call(&made, &object, values, scope)? {
                            Value::Object(parts) => Value::Object(parts),
                            _ => object,
                        }
                    }
                    Value::Built(name) => match &**name {
                        "ActiveXObject" => {
                            let asked = values.first().map(Value::as_string).unwrap_or_default();
                            self.note(format!("new ActiveXObject(\"{asked}\")"));
                            Value::Outside(asked.into())
                        }
                        "Object" => self.object(Parts::default())?,
                        "Date" => self.time(&values)?,
                        "Enumerator" => Value::Outside("Enumerator".into()),
                        _ => self.call(&made, &Value::Undefined, values, scope)?,
                    },
                    Value::Outside(name) => {
                        let name = format!("new {name}");
                        self.outside(&name, &values)
                    }
                    _ => return thrown("not a constructor"),
                }
            }
        })
    }

    fn call(
        &mut self,
        function: &Value,
        owner: &Value,
        given: Vec<Value>,
        scope: &Rc<Scope>,
    ) -> Done<Value> {
        self.step()?;
        match function {
            Value::Function(function, home) => {
                if self.depth >= DEEPEST {
                    return thrown("too deep");
                }
                let mut names = HashMap::new();
                for (at, parameter) in function.parameters.iter().enumerate() {
                    names.insert(
                        parameter.clone(),
                        given.get(at).cloned().unwrap_or(Value::Undefined),
                    );
                }
                names.insert("arguments".to_string(), self.list(given)?);
                let inner = Rc::new(Scope {
                    names: RefCell::new(names),
                    outer: Some(home.clone()),
                });
                self.hoist(&function.body, &inner);
                self.depth += 1;
                let flow = self.run_all(&function.body, &inner, owner);
                self.depth -= 1;
                Ok(match flow? {
                    Flow::Return(value) => value,
                    _ => Value::Undefined,
                })
            }
            Value::Built(name) => self.built(&name.clone(), owner, given, scope),
            Value::Outside(name) => {
                // What the language has is the same on a thing outside: app.eval,
                // event.target.unescape
                let last = name.rsplit('.').next().unwrap_or("");
                match (last, given.first()) {
                    ("eval", _) => self.built("eval", owner, given, scope),
                    (
                        "unescape" | "escape" | "parseInt" | "parseFloat" | "decodeURIComponent"
                        | "decodeURI",
                        _,
                    ) if name.contains('.') => self.built(last, owner, given, scope),
                    ("fromCharCode", _) => self.built("String.fromCharCode", owner, given, scope),
                    // Code that is to be run later is run now
                    ("setTimeOut" | "setTimeout" | "setInterval", Some(Value::Text(_))) => {
                        self.outside(&name.clone(), &given);
                        self.built("eval", owner, given, scope)
                    }
                    ("setTimeOut" | "setTimeout" | "setInterval", Some(Value::Function(..))) => {
                        self.outside(&name.clone(), &[]);
                        let later = given[0].clone();
                        self.call(&later, &Value::Undefined, Vec::new(), scope)
                    }
                    ("getAnnots" | "getAnnot", _) if !self.host.annotations.is_empty() => {
                        self.outside(&name.clone(), &[]);
                        // A script asks for a note by its number on a page, which the
                        // machine does not know: the notes come round again
                        let mut notes = Vec::new();
                        let texts = self.host.annotations.clone();
                        for text in texts.iter().cycle().take(texts.len().max(8)) {
                            let mut parts = Parts::default();
                            for part in ["subject", "contents"] {
                                parts.insert(part.to_string(), Value::text(text));
                            }
                            notes.push(self.object(parts)?);
                        }
                        match last {
                            "getAnnot" => Ok(notes.swap_remove(0)),
                            _ => self.list(notes),
                        }
                    }
                    _ => Ok(self.outside(&name.clone(), &given)),
                }
            }
            _ => thrown("not a function"),
        }
    }

    fn built(
        &mut self,
        name: &str,
        owner: &Value,
        given: Vec<Value>,
        scope: &Rc<Scope>,
    ) -> Done<Value> {
        let first = given.first().cloned().unwrap_or(Value::Undefined);
        let number = |at: usize| given.get(at).map(Value::as_number);
        let text = |characters: Vec<char>| Value::Text(Rc::new(Characters::new(characters)));
        // A place in a text or list: negative counts from the end
        let place = |value: Option<f64>, length: usize, otherwise: usize| -> usize {
            match value {
                Some(value) if value.is_nan() => 0,
                Some(value) if value < 0.0 => (length as f64 + value).max(0.0) as usize,
                Some(value) => (value as usize).min(length),
                None => otherwise,
            }
        };
        let result = match name {
            "eval" | "execScript" | "this.eval" | "this.execScript" => match &first {
                Value::Text(code) => self.run_text(code, scope)?,
                other => other.clone(),
            },
            "Function" => {
                let body = given.last().map(Value::as_text).unwrap_or_default();
                let code: String = body.iter().collect();
                self.note_code(&code);
                let parameters = given[..given.len().saturating_sub(1)]
                    .iter()
                    .flat_map(|value| {
                        value
                            .as_string()
                            .split(',')
                            .map(|name| name.trim().to_string())
                            .collect::<Vec<_>>()
                    })
                    .collect();
                Value::Function(
                    Rc::new(Function {
                        parameters,
                        body: parsed(&code),
                    }),
                    self.global.clone(),
                )
            }
            "String.fromCharCode" => text(
                given
                    .iter()
                    .map(|code| char::from_u32(code.as_number() as u32 & 0xffff).unwrap_or('?'))
                    .collect(),
            ),
            "String" => Value::Text(first.as_text()),
            "Number" | "parseFloat" => Value::Number(match name {
                "Number" => first.as_number(),
                _ => {
                    let written = first.as_string();
                    let written = written.trim();
                    let end = written
                        .char_indices()
                        .take_while(|(at, character)| {
                            character.is_ascii_digit()
                                || *character == '.'
                                || (*at == 0 && *character == '-')
                        })
                        .count();
                    written[..end].parse().unwrap_or(f64::NAN)
                }
            }),
            "Boolean" => Value::Bool(first.is_true()),
            "parseInt" => {
                let written = first.as_string();
                let mut written = written.trim();
                let negative = written.starts_with('-');
                written = written.trim_start_matches(['-', '+']);
                let mut radix = number(1).map_or(10, |radix| radix as u32);
                let hex = written.len() > 2
                    && written
                        .get(..2)
                        .is_some_and(|start| start.eq_ignore_ascii_case("0x"));
                if hex && matches!(radix, 0 | 10 | 16) {
                    written = &written[2..];
                    radix = 16;
                }
                let radix = if (2..=36).contains(&radix) { radix } else { 10 };
                let digits: String = written
                    .chars()
                    .take_while(|digit| digit.is_digit(radix))
                    .take(16)
                    .collect();
                match u64::from_str_radix(&digits, radix) {
                    Ok(value) if negative => Value::Number(-(value as f64)),
                    Ok(value) => Value::Number(value as f64),
                    Err(_) => Value::Number(f64::NAN),
                }
            }
            "isNaN" => Value::Bool(first.as_number().is_nan()),
            "unescape" => text(percent_decoded(&first.as_text(), true)),
            "decodeURIComponent" | "decodeURI" => text(percent_decoded(&first.as_text(), false)),
            "escape" | "encodeURIComponent" => Value::Text(first.as_text()),
            "Array" => match (given.len(), &first) {
                (1, Value::Number(length)) => {
                    self.list(vec![Value::Undefined; (*length as usize).min(LONGEST / 8)])?
                }
                _ => self.list(given)?,
            },
            "Object" | "Error" => self.object(Parts::default())?,
            "RegExp" => Value::Pattern(Rc::new((
                first.as_string(),
                given.get(1).map(Value::as_string).unwrap_or_default(),
            ))),
            "Date" => {
                self.asked_time += 1;
                Value::text("Wed Jun 15 2016 12:00:00 GMT+0000")
            }
            "Date.now" => {
                self.asked_time += 1;
                Value::Number(self.now())
            }
            "Date.parse" | "Date.UTC" => Value::Number(START_OF_CLOCK),
            _ if name.starts_with("Date.") => {
                let Value::Object(own) = owner else {
                    return Ok(Value::Undefined);
                };
                let at = match own.borrow().get(TIME) {
                    Some(Value::Number(at)) => *at,
                    _ => f64::NAN,
                };
                let day = (at / 86_400_000.0).floor();
                let in_day = at - day * 86_400_000.0;
                let (year, month, date) = day_of(day);
                let parts = [
                    year,
                    month,
                    date,
                    (in_day / 3_600_000.0).floor(),
                    (in_day / 60_000.0).floor() % 60.0,
                    (in_day / 1_000.0).floor() % 60.0,
                    in_day % 1_000.0,
                ];
                let what = name[5..].replace("UTC", "");
                let which = |what: &str| {
                    [
                        "FullYear",
                        "Month",
                        "Date",
                        "Hours",
                        "Minutes",
                        "Seconds",
                        "Milliseconds",
                    ]
                    .iter()
                    .position(|part| *part == what)
                };
                match what.as_str() {
                    "getTime" | "valueOf" => Value::Number(at),
                    "getYear" => Value::Number(year - 1900.0),
                    "getDay" => Value::Number((day + 4.0).rem_euclid(7.0)),
                    "getTimezoneOffset" => Value::Number(0.0),
                    "setTime" => {
                        let at = first.as_number();
                        own.borrow_mut().insert(TIME.to_string(), Value::Number(at));
                        Value::Number(at)
                    }
                    "toString" | "toUTCString" | "toGMTString" | "toLocaleString"
                    | "toDateString" | "toISOString" | "toLocaleDateString"
                    | "toLocaleTimeString" | "toTimeString" => Value::text(&format!(
                        "{year}-{:02}-{:02}T{:02}:{:02}:{:02}Z",
                        month + 1.0,
                        date,
                        parts[3],
                        parts[4],
                        parts[5]
                    )),
                    _ => match (what.get(..3), what.get(3..).and_then(which)) {
                        (Some("get"), Some(part)) => Value::Number(parts[part]),
                        (Some("set"), Some(part)) => {
                            // The parts that are given follow one another from the part named
                            let mut parts = parts;
                            for (more, value) in given.iter().enumerate() {
                                if let Some(place) = parts.get_mut(part + more) {
                                    *place = value.as_number();
                                }
                            }
                            let at = days_to(parts[0], parts[1], parts[2]) * 86_400_000.0
                                + parts[3] * 3_600_000.0
                                + parts[4] * 60_000.0
                                + parts[5] * 1_000.0
                                + parts[6];
                            own.borrow_mut().insert(TIME.to_string(), Value::Number(at));
                            Value::Number(at)
                        }
                        _ => Value::Undefined,
                    },
                }
            }
            "Object.hasOwnProperty" => Value::Bool(match owner {
                Value::Object(own) => own.borrow().contains_key(&first.as_string()),
                _ => false,
            }),
            "Object.toString" | "Object.valueOf" => match name {
                "Object.valueOf" => owner.clone(),
                _ => Value::text("[object Object]"),
            },
            "isFinite" => Value::Bool(first.as_number().is_finite()),
            "ActiveXObject" => {
                let asked = first.as_string();
                self.note(format!("new ActiveXObject(\"{asked}\")"));
                Value::Outside(asked.into())
            }
            "Math.floor" => Value::Number(first.as_number().floor()),
            "Math.ceil" => Value::Number(first.as_number().ceil()),
            "Math.round" => Value::Number((first.as_number() + 0.5).floor()),
            "Math.abs" => Value::Number(first.as_number().abs()),
            "Math.sqrt" => Value::Number(first.as_number().sqrt()),
            "Math.sin" => Value::Number(first.as_number().sin()),
            "Math.cos" => Value::Number(first.as_number().cos()),
            "Math.tan" => Value::Number(first.as_number().tan()),
            "Math.asin" => Value::Number(first.as_number().asin()),
            "Math.acos" => Value::Number(first.as_number().acos()),
            "Math.atan" => Value::Number(first.as_number().atan()),
            "Math.atan2" => Value::Number(first.as_number().atan2(number(1).unwrap_or(f64::NAN))),
            "Math.exp" => Value::Number(first.as_number().exp()),
            "Math.log" => Value::Number(first.as_number().ln()),
            "Math.pow" => Value::Number(first.as_number().powf(number(1).unwrap_or(f64::NAN))),
            "Math.random" => Value::Number(0.5),
            "Math.min" => Value::Number(
                given
                    .iter()
                    .map(Value::as_number)
                    .fold(f64::INFINITY, f64::min),
            ),
            "Math.max" => Value::Number(
                given
                    .iter()
                    .map(Value::as_number)
                    .fold(f64::NEG_INFINITY, f64::max),
            ),
            "Function.call" => {
                let this = first;
                return self.call(owner, &this, given.into_iter().skip(1).collect(), scope);
            }
            "Function.apply" => {
                let values = match given.get(1) {
                    Some(Value::List(items)) => items.borrow().clone(),
                    _ => Vec::new(),
                };
                return self.call(owner, &first, values, scope);
            }
            "Number.toString" | "String.toString" | "Array.toString" | "String.valueOf" => {
                match (owner, number(0)) {
                    (Value::Number(value), Some(radix)) if (2.0..=36.0).contains(&radix) => {
                        Value::text(&in_radix(*value, radix as u32))
                    }
                    _ => Value::Text(owner.as_text()),
                }
            }
            _ if name.starts_with("String.") => {
                let Value::Text(own) = owner else {
                    return Ok(Value::Undefined);
                };
                let length = own.len();
                // What reads the whole of a long text costs steps by its length, and
                // more where a pattern is made and tried on it
                if !matches!(&name[7..], "charAt" | "charCodeAt") {
                    let with_pattern = given.iter().any(|one| matches!(one, Value::Pattern(_)));
                    self.steps += match with_pattern {
                        true => length as u64 / 8 + 200,
                        false => length as u64 / 64,
                    };
                }
                match &name[7..] {
                    "charAt" => own
                        .get(number(0).unwrap_or(0.0) as usize)
                        .map_or(Value::text(""), |character| text(vec![*character])),
                    "charCodeAt" => own
                        .get(number(0).unwrap_or(0.0) as usize)
                        .map_or(Value::Number(f64::NAN), |character| {
                            Value::Number(f64::from(*character as u32))
                        }),
                    "substr" => {
                        let start = place(number(0), length, 0);
                        let count = number(1).map_or(length, |count| count.max(0.0) as usize);
                        text(own[start..(start + count.min(length)).min(length)].to_vec())
                    }
                    "substring" => {
                        let clamp = |value: Option<f64>, otherwise: usize| {
                            value.map_or(otherwise, |value| (value.max(0.0) as usize).min(length))
                        };
                        let (one, two) = (clamp(number(0), 0), clamp(number(1), length));
                        text(own[one.min(two)..one.max(two)].to_vec())
                    }
                    "slice" => {
                        let (start, end) = (
                            place(number(0), length, 0),
                            place(number(1), length, length),
                        );
                        text(own[start..end.max(start)].to_vec())
                    }
                    "indexOf" | "lastIndexOf" => {
                        let needle = first.as_text();
                        let found = match needle.is_empty() || needle.len() > length {
                            true => None,
                            false if &name[7..] == "indexOf" => (place(number(1), length, 0)
                                ..=length - needle.len())
                                .find(|at| own[*at..].starts_with(&needle)),
                            false => (0..=length - needle.len())
                                .rev()
                                .find(|at| own[*at..].starts_with(&needle)),
                        };
                        Value::Number(found.map_or(-1.0, |at| at as f64))
                    }
                    "toLowerCase" => text(
                        own.iter()
                            .flat_map(|character| character.to_lowercase())
                            .collect(),
                    ),
                    "toUpperCase" => text(
                        own.iter()
                            .flat_map(|character| character.to_uppercase())
                            .collect(),
                    ),
                    "concat" => {
                        let mut joined = Value::Text(own.clone());
                        for one in &given {
                            joined = self.joined(&joined, &Value::Text(one.as_text()))?;
                        }
                        joined
                    }
                    "split" => {
                        let whole: String = own.iter().collect();
                        let pieces: Vec<Value> = match &first {
                            Value::Undefined => vec![Value::Text(own.clone())],
                            Value::Pattern(pattern) => match pattern_of(pattern) {
                                Some(pattern) => pattern.split(&whole).map(Value::text).collect(),
                                None => vec![Value::Text(own.clone())],
                            },
                            other => {
                                let at = other.as_string();
                                match at.is_empty() {
                                    true => {
                                        own.iter().map(|character| text(vec![*character])).collect()
                                    }
                                    false => whole.split(&at).map(Value::text).collect(),
                                }
                            }
                        };
                        self.steps += pieces.len() as u64 / 8;
                        self.list(pieces)?
                    }
                    "replace" => {
                        let whole: String = own.iter().collect();
                        let with = given.get(1).cloned().unwrap_or(Value::Undefined);
                        let new = |found: &str,
                                   scope: &Rc<Scope>,
                                   machine: &mut Machine|
                         -> Done<String> {
                            match &with {
                                Value::Function(..) => Ok(machine
                                    .call(
                                        &with,
                                        &Value::Undefined,
                                        vec![Value::text(found)],
                                        scope,
                                    )?
                                    .as_string()),
                                other => Ok(other.as_string().replace("$&", found)),
                            }
                        };
                        let replaced = match &first {
                            Value::Pattern(pattern) => match pattern_of(pattern) {
                                Some(compiled) => {
                                    let all = pattern.1.contains('g');
                                    let mut built = String::new();
                                    let mut last = 0;
                                    for found in compiled.find_iter(&whole).take(if all {
                                        200_000
                                    } else {
                                        1
                                    }) {
                                        built.push_str(&whole[last..found.start()]);
                                        built.push_str(&new(found.as_str(), scope, self)?);
                                        last = found.end();
                                        if found.is_empty() {
                                            break;
                                        }
                                    }
                                    built.push_str(&whole[last..]);
                                    built
                                }
                                None => whole,
                            },
                            other => {
                                let from = other.as_string();
                                match whole.find(&from) {
                                    Some(at) if !from.is_empty() => {
                                        let new = new(&from, scope, self)?;
                                        format!(
                                            "{}{new}{}",
                                            &whole[..at],
                                            &whole[at + from.len()..]
                                        )
                                    }
                                    _ => whole,
                                }
                            }
                        };
                        Value::text(&replaced)
                    }
                    "match" | "search" => {
                        let whole: String = own.iter().collect();
                        let found = match &first {
                            Value::Pattern(pattern) => pattern_of(pattern).and_then(|pattern| {
                                pattern.find(&whole).map(|found| found.as_str().to_string())
                            }),
                            other => whole
                                .contains(&other.as_string())
                                .then(|| other.as_string()),
                        };
                        match found {
                            Some(found) => self.list(vec![Value::text(&found)])?,
                            None => Value::Null,
                        }
                    }
                    "trim" => Value::text(own.iter().collect::<String>().trim()),
                    _ => Value::Undefined,
                }
            }
            _ if name.starts_with("Array.") => {
                let Value::List(own) = owner else {
                    return Ok(Value::Undefined);
                };
                let length = own.borrow().len();
                match &name[6..] {
                    "push" => {
                        if length + given.len() > LONGEST / 8 {
                            return self.full();
                        }
                        self.make(given.len())?;
                        own.borrow_mut().extend(given);
                        Value::Number(own.borrow().len() as f64)
                    }
                    "pop" => own.borrow_mut().pop().unwrap_or(Value::Undefined),
                    "shift" => match length {
                        0 => Value::Undefined,
                        _ => {
                            self.steps += length as u64 / 64;
                            own.borrow_mut().remove(0)
                        }
                    },
                    "unshift" => {
                        for (at, one) in given.into_iter().enumerate() {
                            self.make(1)?;
                            own.borrow_mut().insert(at, one);
                        }
                        Value::Number(own.borrow().len() as f64)
                    }
                    "reverse" => {
                        own.borrow_mut().reverse();
                        owner.clone()
                    }
                    "join" => {
                        let between = match &first {
                            Value::Undefined => text_of(","),
                            other => other.as_text(),
                        };
                        let mut joined = Vec::new();
                        for (at, item) in own.borrow().iter().enumerate() {
                            if at > 0 {
                                joined.extend(between.iter());
                            }
                            if !matches!(item, Value::Undefined | Value::Null) {
                                joined.extend(item.as_text().iter());
                            }
                            if joined.len() > LONGEST {
                                return self.full();
                            }
                        }
                        self.steps += length as u64 / 8;
                        text(joined)
                    }
                    "slice" => {
                        let (start, end) = (
                            place(number(0), length, 0),
                            place(number(1), length, length),
                        );
                        self.list(own.borrow()[start..end.max(start)].to_vec())?
                    }
                    "concat" => {
                        let mut all = own.borrow().clone();
                        for one in given {
                            match one {
                                Value::List(items) => all.extend(items.borrow().iter().cloned()),
                                other => all.push(other),
                            }
                        }
                        self.list(all)?
                    }
                    "indexOf" => Value::Number(
                        own.borrow()
                            .iter()
                            .position(|item| item.same(&first, true))
                            .map_or(-1.0, |at| at as f64),
                    ),
                    "splice" => {
                        let start = place(number(0), length, 0);
                        let count = number(1).map_or(length - start, |count| {
                            (count.max(0.0) as usize).min(length - start)
                        });
                        let taken: Vec<Value> =
                            own.borrow_mut().drain(start..start + count).collect();
                        self.list(taken)?
                    }
                    _ => Value::Undefined,
                }
            }
            _ if name.starts_with("this.") => {
                let function = self.named(&name[5..]);
                return self.call(&function, &Value::Undefined, given, scope);
            }
            _ => Value::Undefined,
        };
        if let Value::Text(text) = &result {
            self.make_text(text.len())?;
        }
        Ok(result)
    }
}

/// The statements of a script. The marks of conditional compilation are taken out first:
/// the script engine of Windows reads what is between them as code.
fn parsed(text: &str) -> Vec<Statement> {
    let mut plain = text.replace("/*@cc_on", " ").replace("@*/", " ");
    if plain.contains('@') {
        for mark in [
            "@end",
            "@else",
            "@_win32",
            "@_win64",
            "@_jscript_version",
            "@_jscript",
        ] {
            let with = match mark {
                "@_win32" | "@_jscript" => " 1 ",
                "@_win64" => " 0 ",
                "@_jscript_version" => " 5.8 ",
                _ => " ",
            };
            plain = plain.replace(mark, with);
        }
        // @if (test) and @elif (test): the test is left out, the code stays
        while let Some(start) = plain.find("@if").or_else(|| plain.find("@elif")) {
            let rest = &plain[start..];
            let end = rest.find(')').map_or(rest.len(), |end| end + 1);
            plain.replace_range(start..start + end, " ");
        }
    }
    let mut reader = Reader {
        words: words(&plain),
        at: 0,
        depth: 0,
    };
    // The words borrow the text: the statements hold their own
    reader.program()
}

/// Runs a script and gives what it built and what it asked for. The run has a thread of
/// its own with a deep stack, as expressions in expressions go deep.
pub fn run(script: &str) -> Ran {
    run_in(script, Host::default())
}

/// Runs a script of a file that holds what `host` says.
pub fn run_in(script: &str, host: Host) -> Ran {
    if script.len() > LARGEST {
        return Ran::default();
    }
    let script = script.to_string();
    std::thread::Builder::new()
        .stack_size(STACK)
        .spawn(move || {
            HELD.with(|held| held.set(0));
            run_here(&script, host)
        })
        .ok()
        .and_then(|thread| thread.join().ok())
        .unwrap_or_default()
}

fn run_here(script: &str, host: Host) -> Ran {
    let statements = parsed(script);
    let global = Rc::new(Scope {
        names: RefCell::new(HashMap::new()),
        outer: None,
    });
    let mut machine = Machine {
        host,
        global: global.clone(),
        steps: 0,
        depth: 0,
        ran: Ran::default(),
        kept: vec![global.clone()],
        lists: Vec::new(),
        objects: Vec::new(),
        tidy_at: 4_096,
        added: HashMap::new(),
        asked_time: 0,
        on_outside: false,
        started: Instant::now(),
        repeated: 0,
    };
    machine.hoist(&statements, &global);
    for statement in &statements {
        // A statement that fails is left, and the run goes on with the next
        if let Err(Stop::Bound) = machine.run(statement, &global, &Value::Undefined) {
            machine.ran.bound = true;
            break;
        }
    }
    for scope in &machine.kept {
        scope.names.borrow_mut().clear();
    }
    for list in machine.lists.iter().filter_map(Weak::upgrade) {
        list.borrow_mut().clear();
    }
    for object in machine.objects.iter().filter_map(Weak::upgrade) {
        object.borrow_mut().clear();
    }
    machine.added.clear();
    machine.ran.steps = machine.steps;
    machine.ran
}

#[cfg(test)]
mod tests {
    use super::*;

    fn asked(script: &str) -> Vec<String> {
        run(script).asked
    }

    fn code(script: &str) -> Vec<String> {
        run(script).run_as_code
    }

    #[test]
    fn what_a_script_asks_for_is_written_down() {
        assert_eq!(
            asked("var shell = new ActiveXObject(\"WScript.Shell\"); shell.Run(\"cmd /c calc\", 0, false);"),
            ["new ActiveXObject(\"WScript.Shell\")", "WScript.Shell.Run(\"cmd /c calc\", 0, false)"]
        );
        assert_eq!(
            asked("var x = WScript.CreateObject('MSXML2.XMLHTTP'); x.open('GET', 'http://example.test/a.exe', false); x.send();"),
            [
                "WScript.CreateObject(\"MSXML2.XMLHTTP\")",
                "MSXML2.XMLHTTP.open(\"GET\", \"http://example.test/a.exe\", false)",
                "MSXML2.XMLHTTP.send()"
            ]
        );
    }

    #[test]
    fn text_in_pieces_comes_together() {
        // Joins, a name as text, and a value that is not used
        assert_eq!(
            asked("var a = 'WScr'; var b = a + 'ipt.S' + \"hell\"; var o = new this['Activ' + ('junk', 'eXObject')](b); o['R' + 'un']('calc');"),
            ["new ActiveXObject(\"WScript.Shell\")", "WScript.Shell.Run(\"calc\")"]
        );
        // Small functions that each give back a piece
        assert_eq!(
            code("function a() { return 'WScript.Ec'; } function b() { return 'ho(1)'; } eval(a() + b());"),
            ["WScript.Echo(1)"]
        );
        assert_eq!(
            asked("function a() { return 'WScript.Ec'; } function b() { return 'ho(1)'; } eval(a() + b());"),
            ["WScript.Echo(1)"]
        );
    }

    #[test]
    fn text_under_a_key_is_worked_out_by_the_loop_of_the_script() {
        // Each character is kept as two hex digits, with 7 added
        let hidden: String = "new ActiveXObject('WScript.Shell').Run('calc')"
            .bytes()
            .map(|byte| format!("{:02x}", byte + 7))
            .collect();
        let script = format!(
            "var d = \"{hidden}\"; var s = \"\"; for (var i = 0; i < d.length; i += 2) {{ s += String.fromCharCode(parseInt(d.substr(i, 2), 16) - 7); }} eval(s);"
        );
        let ran = run(&script);
        assert_eq!(
            ran.run_as_code,
            ["new ActiveXObject('WScript.Shell').Run('calc')"]
        );
        assert_eq!(
            ran.asked,
            [
                "new ActiveXObject(\"WScript.Shell\")",
                "WScript.Shell.Run(\"calc\")"
            ]
        );
        // A table of characters that a loop fills, and a list that is turned round
        assert_eq!(
            code("var t = []; for (var i = 0; i < 128; i++) { t[i] = String.fromCharCode(i); } var w = [41, 49, 40, 111, 104, 99, 69]; var s = ''; for (var k in w) { s += t[w[k]]; } eval(s.split('').reverse().join(''));"),
            ["Echo(1)"]
        );
        // XOR with a key, character by character
        assert_eq!(
            code("var k = 'key', d = [36, 6, 17, 4, 66, 72, 66], s = ''; for (var i = 0; i < d.length; i++) s += String.fromCharCode(d[i] ^ k.charCodeAt(i % k.length)); eval(s);"),
            ["Ochoz1)".replace("Ochoz1)", &[36u8 ^ b'k', 6 ^ b'e', 17 ^ b'y', 4 ^ b'k', 66 ^ b'e', 72 ^ b'y', 66 ^ b'k'].iter().map(|byte| *byte as char).collect::<String>())]
        );
    }

    #[test]
    fn the_language_is_carried_out_as_it_is() {
        let says = |script: &str| code(&format!("eval('' + ({script}));")).remove(0);
        assert_eq!(says("1 + 2 * 3"), "7");
        assert_eq!(says("'5' + 1"), "51");
        assert_eq!(says("'5' - 1"), "4");
        assert_eq!(says("(255).toString(16)"), "ff");
        assert_eq!(
            says("parseInt('ff', 16) + parseInt('010') + parseInt('0x10')"),
            "281"
        );
        assert_eq!(says("'abcdef'.substr(1, 3) + 'abcdef'.substring(4) + 'abcdef'.slice(-2) + 'abc'.charAt(1)"), "bcdefefb");
        assert_eq!(says("'a-b-c'.split('-').join('+') + 'xaxa'.replace('a', 'o') + 'xaxa'.replace(/a/g, 'o')"), "a+b+cxoxaxoxo");
        assert_eq!(
            says("unescape('%41%u0042') + 'abc'.indexOf('c') + [1, 2, 3].length"),
            "AB23"
        );
        assert_eq!(
            says("typeof nothing + (1 < 2 ? 'y' : 'n') + (3 > 2 && 'z') + (0 || 'w')"),
            "undefinedyzw"
        );
        assert_eq!(says("(function (a, b) { var c = a; while (c < 10) { c += b; if (c == 7) continue; } return c; })(1, 3)"), "10");
        assert_eq!(says("(function () { var o = { b: 2, a: 1 }, s = ''; for (var k in o) s += k + o[k]; return s; })()"), "b2a1");
        assert_eq!(says("(function () { try { nothing.here.there(); missing(); throw 'e'; } catch (e) { return 'c' + e; } })()"), "ce");
        assert_eq!(says("(function (v) { switch (v) { case 1: return 'a'; case 2: v = 'b'; break; default: v = 'd'; } return v; })(2)"), "b");
        assert_eq!(says("(function () { var i = 0, s = ''; do { s += i++; } while (i < 3); return s + (i--) + (--i); })()"), "01231");
        assert_eq!(
            says("[3, 1, 2].reverse().concat([9]).slice(1).join('')"),
            "139"
        );
        assert_eq!(says("(5 ^ 3) + (1 << 4) + (-1 >>> 28) + (~5)"), "31");
    }

    #[test]
    fn conditional_compilation_is_read_as_code() {
        assert_eq!(
            asked("var a = 1; /*@cc_on @if (@_win32 || @_win64) new ActiveXObject('WScript.Shell'); @end @*/"),
            ["new ActiveXObject(\"WScript.Shell\")"]
        );
    }

    #[test]
    fn a_run_is_bounded() {
        let ran = run("var n = 0; while (true) { n++; }");
        assert!(ran.bound && ran.steps > MOST_STEPS);
        // A script that makes more than there is room for is told so, and the run goes
        // on at its next statement or where the script catches it
        let ran = run("var s = 'aaaaaaaaaaaaaaaa'; while (true) { s += s; } WScript.Echo(1);");
        assert!(ran.filled && !ran.bound);
        let ran = run("var s = 'aaaaaaaaaaaaaaaa'; while (true) { s += s; }\nWScript.Echo(s.length > 1000000);");
        assert_eq!(ran.asked, ["WScript.Echo(true)"]);
        let ran = run("var s = 'aaaaaaaaaaaaaaaa'; try { while (true) { s += s; } } catch (e) { WScript.Echo(e); }");
        assert_eq!(ran.asked, ["WScript.Echo(\"out of memory\")"]);
        assert!(!run("var s = ''; for (var i = 0; i < 1000; i++) { s += 'abc'; }").filled);
        let ran = run("function f() { return f(); } f(); new ActiveXObject('after');");
        assert_eq!(ran.asked, ["new ActiveXObject(\"after\")"]);
        let ran = run("var a = []; while (true) { a.push(a); }");
        assert!(ran.filled);
        // What cannot be read is passed over, and the rest is run
        assert_eq!(
            asked("var a = ; with (b) { } ; @@@ ; new ActiveXObject('after');"),
            ["new ActiveXObject(\"after\")"]
        );
        assert!(run(&"(".repeat(100_000)).asked.is_empty());
        assert!(run(&"[".repeat(100_000)).asked.is_empty());
        assert!(run(&"{".repeat(100_000)).asked.is_empty());
        assert!(run("").asked.is_empty());
    }

    #[test]
    fn a_script_of_a_pdf_gets_what_the_file_and_the_reader_hold() {
        let host = Host {
            pdf: true,
            annotations: vec!["6e-65-77-20-41-28-31-29".to_string()],
            properties: vec![("Title".to_string(), "zzzz6ezzzz65zzzz77".to_string())],
        };
        // Code in a note on a page, run by a name that is put together on `app`
        let ran = run_in(
            "var fnc = 'ev'; app.doc.syncAnnotScan(); var pr = app.doc.getAnnots({ nPage: 0 }); var sum = pr[1].subject; var buf = ''; if (app.plugIns.length > 3) { fnc += 'a'; var arr = sum.split(/-/); for (var i = 0; i < arr.length; i++) { buf += String.fromCharCode('0x' + arr[i]); } fnc += 'l'; } app[fnc](buf);",
            host.clone(),
        );
        assert_eq!(ran.run_as_code, ["new A(1)"]);
        // Code in the title, with the functions of the language on things of the reader
        let ran = run_in(
            "var t = this.info.title.replace(/zzzz/g, '%'); var th = event.target; th['ev' + 'al'](th['unes' + 'cape'](t));",
            host.clone(),
        );
        assert_eq!(ran.run_as_code, ["new"]);
        // The reader answers, and code for later is run
        let ran = run_in(
            "if (app.viewerVersion >= 8 && app['viewerTy' + 'pe'][1] == 'e' && app.doc.URL[3] == 'e') { app.setTimeOut('Collab.getIcon(\"a\")', 10); }",
            host,
        );
        assert_eq!(ran.run_as_code, ["Collab.getIcon(\"a\")"]);
        assert!(ran.asked.contains(&"Collab.getIcon(\"a\")".to_string()));
        // A script of another file is not answered as by the reader
        assert!(run("if (app.viewerVersion >= 8) { eval('1'); }")
            .run_as_code
            .is_empty());
    }

    #[test]
    fn what_a_script_adds_to_the_language_is_used() {
        let says = |script: &str| code(&format!("eval('' + ({script}));")).remove(0);
        // A method that is added to every text, with the text as `this`
        assert_eq!(
            says("(function () { String.prototype.turned = function () { return this.split('').reverse().join(''); }; return 'cba'.turned(); })()"),
            "abc"
        );
        // Objects that a function makes take the parts of its prototype, and a
        // function has parts of its own
        assert_eq!(
            says("(function () { function P(x) { this.x = x || 0; } P.prototype.twice = function () { return this.x * 2; }; P.make = function (x) { return new P(x); }; return P.make(21).twice(); })()"),
            "42"
        );
        assert_eq!(
            says("Math.round(Math.pow(Math.sin(559), 2) + Math.pow(Math.cos(559), 2) - 1) + (isFinite('15') ? 'y' : 'n')"),
            "0y"
        );
    }

    #[test]
    fn the_clock_of_the_machine_goes_on() {
        let says = |script: &str| code(&format!("eval('' + ({script}));")).remove(0);
        // A year that is set is the year that is read: a check that droppers make
        assert_eq!(
            says("(function () { var d = new Date(); d.setUTCFullYear('2003'); return d.getUTCFullYear().toString(10) == '2003'; })()"),
            "true"
        );
        assert_eq!(
            says("new Date(2016, 0, 31).getDate() + '/' + new Date(2016, 1, 29, 13).getMonth() + '/' + new Date(1465992000000).getFullYear()"),
            "31/1/2016"
        );
        // A script that waits for a time comes to the end of its wait
        let ran = run("var t = new Date().getTime(); while (new Date().getTime() < t + 5000) { } WScript.Echo('waited');");
        assert_eq!(ran.asked, ["WScript.Echo(\"waited\")"]);
        assert!(!ran.bound);
    }

    #[test]
    fn a_script_that_waits_for_what_is_outside_goes_on() {
        // A request is answered, so the script comes to what it does with the answer
        let ran = run("var x = new ActiveXObject('MSXML2.XMLHTTP'); x.open('GET', 'http://example.test/a', false); x.send(); while (x.readyState < 4) { WScript.Sleep(100); } if (x.status == 200) { new ActiveXObject('WScript.Shell').Run('a.exe'); }");
        assert_eq!(ran.asked.last().unwrap(), "WScript.Shell.Run(\"a.exe\")");
        assert!(!ran.bound);
        // A loop that goes on for as long as something outside allows is left
        let ran = run("var f = new ActiveXObject('Scripting.FileSystemObject'); while (!f.FileExists('a')) { } while (f.Drives.Item != 3) { } WScript.Echo('after');");
        assert_eq!(ran.asked.last().unwrap(), "WScript.Echo(\"after\")");
        assert!(!ran.bound && ran.steps < 10_000);
        // A script that asks the same again and again is stopped soon
        let ran = run("var n = 1; do { try { WScript.Sleep(1000); n = n + 1 - 1; } catch (e) { } } while (n);");
        assert!(ran.bound && ran.steps <= MOST_STEPS + 16);
        assert_eq!(ran.asked, ["WScript.Sleep(1000)"]);
    }

    #[test]
    fn long_work_of_a_script_stays_in_its_bounds() {
        // Text that is joined piece by piece, by `+=`, by `+` and by `concat`
        let ran = run("var a = '', b = '', c = ''; for (var i = 0; i < 40000; i++) { a += 'x'; b = b + 'y'; c = c['concat']('z'); } WScript.Echo(a.length + b.length + c.length);");
        assert_eq!(ran.asked, ["WScript.Echo(120000)"]);
        // Lists and objects that are made and let go do not count against the bound
        let ran = run("for (var i = 0; i < 100000; i++) { var o = { a: [i, i], b: [i] }; } WScript.Echo(o.a[0]);");
        assert_eq!(ran.asked, ["WScript.Echo(99999)"]);
        // Lists that are kept do
        let ran = run("var all = []; while (true) { all.push([1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16]); }");
        assert!(ran.filled);
        let ran = run("var a = []; a[100000000] = 1; var n = window; for (var i = 0; i < 50000; i++) { n = n.parentNode; n = n[n]; } WScript.Echo(a.length);");
        assert!(!ran.bound);
    }
}
