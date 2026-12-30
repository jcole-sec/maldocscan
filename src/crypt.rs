//! Opens Office files that are protected with a password that is known.
//!
//! Excel opens a file that is encrypted with the password `VelvetSweatshop` without asking
//! for it. Files are sent this way because the reader sees nothing special, while a scanner
//! sees only encrypted bytes. That password is tried here, and so are the passwords that
//! are given with `--password`, as a message often names the password of its attachment.
//!
//! Read are the new Office files (an OLE file with the streams `EncryptionInfo` and
//! `EncryptedPackage`, in the standard and in the agile form of [MS-OFFCRYPTO]) and the
//! workbook stream of the older Excel files (RC4 and RC4 CryptoAPI).

use aes::cipher::generic_array::GenericArray;
use aes::cipher::{BlockDecrypt, BlockEncrypt, KeyInit};
use std::cell::RefCell;
use std::sync::OnceLock;

/// The password that Excel tries by itself.
pub const DEFAULT_PASSWORD: &str = "VelvetSweatshop";

/// The passwords that were given when the program was started.
pub static GIVEN: OnceLock<Vec<String>> = OnceLock::new();

/// The most bytes of a decrypted package.
const LARGEST: usize = 128 << 20;
/// The most rounds of hashing that a file may ask for.
const MOST_ROUNDS: u32 = 10_000_000;
/// The most rounds for which the words of a message are tried. Office asks for 100,000.
const MOST_ROUNDS_NAMED: u32 = 200_000;

/// What was decrypted, and with which password.
pub struct Opened {
    pub bytes: Vec<u8>,
    pub password: String,
}

impl Opened {
    pub fn is_default(&self) -> bool {
        self.password == DEFAULT_PASSWORD
    }
}

/// How many of the words that a message says near the word "password" are tried on files
/// whose password takes long to try.
const MOST_NAMED: usize = 16;

thread_local! {
    /// The words of the message that is being read which may be the password of what is
    /// attached to it: those that it says near the word "password", and all of them.
    static NAMED: RefCell<(Vec<String>, Vec<String>)> = const { RefCell::new((Vec::new(), Vec::new())) };
}

/// Keeps the words of a message as passwords to try until it is dropped.
pub(crate) struct Named {
    before: (Vec<String>, Vec<String>),
}

impl Drop for Named {
    fn drop(&mut self) {
        NAMED.with(|named| *named.borrow_mut() = std::mem::take(&mut self.before));
    }
}

/// Notes the words of a message that may be the password of its attachments: `near` are
/// those it says near the word "password", `all` every word of it. They are tried as long
/// as what is given back is kept, next to those of a message that this one is inside of.
pub(crate) fn name(near: Vec<String>, all: Vec<String>) -> Named {
    NAMED.with(|named| {
        let mut named = named.borrow_mut();
        let before = named.clone();
        let (first, second) = &mut *named;
        for (known, new) in [(first, near), (second, all)] {
            for word in new {
                if !known.contains(&word) {
                    known.push(word);
                }
            }
        }
        Named { before }
    })
}

/// Whether a password is one that the message names, and was not given.
pub(crate) fn is_named(password: &str) -> bool {
    let is_given = GIVEN
        .get()
        .is_some_and(|given| given.iter().any(|given| given == password));
    !is_given
        && password != DEFAULT_PASSWORD
        && NAMED.with(|named| {
            let named = named.borrow();
            named.0.iter().chain(&named.1).any(|word| word == password)
        })
}

/// The passwords that were given, for other kinds of files as well, and the words that the
/// message says near the word "password".
pub(crate) fn given() -> Vec<String> {
    let mut all = GIVEN.get().cloned().unwrap_or_default();
    NAMED.with(|named| {
        for word in named.borrow().0.iter().take(MOST_NAMED) {
            if !all.contains(word) {
                all.push(word.clone());
            }
        }
    });
    all
}

/// The passwords to try where trying is fast: those that were given, and every word of the
/// message, those near the word "password" first.
pub(crate) fn candidates() -> Vec<String> {
    let mut all = given();
    NAMED.with(|named| {
        let named = named.borrow();
        for word in named.0.iter().chain(&named.1) {
            if !all.contains(word) {
                all.push(word.clone());
            }
        }
    });
    all
}

/// The passwords to try: the one of Excel first.
fn passwords() -> Vec<String> {
    let mut all = vec![DEFAULT_PASSWORD.to_string()];
    for given in given() {
        if !all.contains(&given) {
            all.push(given);
        }
    }
    all
}

fn utf16(text: &str) -> Vec<u8> {
    text.encode_utf16()
        .flat_map(|unit| unit.to_le_bytes())
        .collect()
}

fn u16_at(data: &[u8], at: usize) -> Option<u16> {
    data.get(at..at.checked_add(2)?)
        .map(|pair| u16::from_le_bytes([pair[0], pair[1]]))
}

fn u32_at(data: &[u8], at: usize) -> Option<u32> {
    data.get(at..at.checked_add(4)?)
        .map(|four| u32::from_le_bytes([four[0], four[1], four[2], four[3]]))
}

/// The ways of hashing that the files use.
#[derive(Clone, Copy, Debug, PartialEq)]
pub(crate) enum Hash {
    Md5,
    Sha1,
    Sha256,
    Sha384,
    Sha512,
}

impl Hash {
    fn named(name: &str) -> Option<Hash> {
        match name.to_ascii_uppercase().replace('-', "").as_str() {
            "SHA1" => Some(Hash::Sha1),
            "SHA256" => Some(Hash::Sha256),
            "SHA384" => Some(Hash::Sha384),
            "SHA512" => Some(Hash::Sha512),
            _ => None,
        }
    }

    /// The hash of the parts, one after the other.
    pub(crate) fn of(self, parts: &[&[u8]]) -> Vec<u8> {
        fn digest<D: sha2::Digest>(parts: &[&[u8]]) -> Vec<u8> {
            let mut hasher = D::new();
            for part in parts {
                hasher.update(part);
            }
            hasher.finalize().to_vec()
        }
        match self {
            Hash::Md5 => digest::<md5::Md5>(parts),
            Hash::Sha1 => digest::<sha1::Sha1>(parts),
            Hash::Sha256 => digest::<sha2::Sha256>(parts),
            Hash::Sha384 => digest::<sha2::Sha384>(parts),
            Hash::Sha512 => digest::<sha2::Sha512>(parts),
        }
    }
}

/// AES with a key of 16, 24 or 32 bytes.
pub(crate) enum Aes {
    Small(aes::Aes128),
    Middle(aes::Aes192),
    Large(aes::Aes256),
}

impl Aes {
    pub(crate) fn new(key: &[u8]) -> Option<Aes> {
        match key.len() {
            16 => aes::Aes128::new_from_slice(key).ok().map(Aes::Small),
            24 => aes::Aes192::new_from_slice(key).ok().map(Aes::Middle),
            32 => aes::Aes256::new_from_slice(key).ok().map(Aes::Large),
            _ => None,
        }
    }

    fn decrypt_block(&self, block: &mut [u8]) {
        let block = GenericArray::from_mut_slice(block);
        match self {
            Aes::Small(cipher) => cipher.decrypt_block(block),
            Aes::Middle(cipher) => cipher.decrypt_block(block),
            Aes::Large(cipher) => cipher.decrypt_block(block),
        }
    }

    fn encrypt_block(&self, block: &mut [u8]) {
        let block = GenericArray::from_mut_slice(block);
        match self {
            Aes::Small(cipher) => cipher.encrypt_block(block),
            Aes::Middle(cipher) => cipher.encrypt_block(block),
            Aes::Large(cipher) => cipher.encrypt_block(block),
        }
    }

    /// Decrypts or encrypts data in counter mode, with a counter that starts at one and is
    /// written low byte first, as the AES encryption of ZIP files has it.
    pub(crate) fn apply_counted(&self, data: &mut [u8]) {
        for (number, piece) in data.chunks_mut(16).enumerate() {
            let mut block = (number as u128 + 1).to_le_bytes();
            self.encrypt_block(&mut block);
            for (byte, mask) in piece.iter_mut().zip(block) {
                *byte ^= mask;
            }
        }
    }

    /// Decrypts whole blocks, each for itself. What is left over of the data stays as it is.
    fn decrypt_each(&self, data: &mut [u8]) {
        for block in data.chunks_exact_mut(16) {
            self.decrypt_block(block);
        }
    }

    /// Decrypts whole blocks that are chained, starting from `start`.
    pub(crate) fn decrypt_chained(&self, data: &mut [u8], start: &[u8]) {
        let mut before = [0u8; 16];
        for (to, from) in before.iter_mut().zip(start) {
            *to = *from;
        }
        for block in data.chunks_exact_mut(16) {
            let mut kept = [0u8; 16];
            kept.copy_from_slice(block);
            self.decrypt_block(block);
            for (byte, mask) in block.iter_mut().zip(before) {
                *byte ^= mask;
            }
            before = kept;
        }
    }
}

/// HMAC with SHA-1, for one key.
pub(crate) struct HmacSha1 {
    inner: sha1::Sha1,
    outer: sha1::Sha1,
}

impl HmacSha1 {
    pub(crate) fn new(key: &[u8]) -> HmacSha1 {
        use sha2::Digest;
        let mut block = [0u8; 64];
        match key.len() > 64 {
            true => block[..20].copy_from_slice(&Hash::Sha1.of(&[key])),
            false => block[..key.len()].copy_from_slice(key),
        }
        let mut inner = sha1::Sha1::new();
        inner.update(block.map(|byte| byte ^ 0x36));
        let mut outer = sha1::Sha1::new();
        outer.update(block.map(|byte| byte ^ 0x5c));
        HmacSha1 { inner, outer }
    }

    pub(crate) fn of(&self, parts: &[&[u8]]) -> Vec<u8> {
        use sha2::Digest;
        let mut inner = self.inner.clone();
        for part in parts {
            inner.update(part);
        }
        let mut outer = self.outer.clone();
        outer.update(inner.finalize());
        outer.finalize().to_vec()
    }
}

/// One block of twenty bytes of the key that PBKDF2 with HMAC-SHA-1 makes from a password.
/// The blocks are numbered from one.
pub(crate) fn pbkdf2_sha1_block(hmac: &HmacSha1, salt: &[u8], rounds: u32, number: u32) -> Vec<u8> {
    let mut last = hmac.of(&[salt, &number.to_be_bytes()]);
    let mut block = last.clone();
    for _ in 1..rounds {
        last = hmac.of(&[&last]);
        for (byte, more) in block.iter_mut().zip(&last) {
            *byte ^= more;
        }
    }
    block
}

/// PBKDF2 with HMAC-SHA-1: `length` bytes of key from a password.
pub(crate) fn pbkdf2_sha1(password: &[u8], salt: &[u8], rounds: u32, length: usize) -> Vec<u8> {
    let hmac = HmacSha1::new(password);
    let mut key = Vec::with_capacity(length + 20);
    let mut number = 1u32;
    while key.len() < length {
        key.extend(pbkdf2_sha1_block(&hmac, salt, rounds, number));
        number += 1;
    }
    key.truncate(length);
    key
}

/// The RC4 cipher.
pub(crate) struct Rc4 {
    state: [u8; 256],
    first: u8,
    second: u8,
}

impl Rc4 {
    pub(crate) fn new(key: &[u8]) -> Rc4 {
        let mut state = [0u8; 256];
        for (index, value) in state.iter_mut().enumerate() {
            *value = index as u8;
        }
        let mut other = 0u8;
        for index in 0..256 {
            other = other
                .wrapping_add(state[index])
                .wrapping_add(key[index % key.len()]);
            state.swap(index, other as usize);
        }
        Rc4 {
            state,
            first: 0,
            second: 0,
        }
    }

    fn next(&mut self) -> u8 {
        self.first = self.first.wrapping_add(1);
        self.second = self.second.wrapping_add(self.state[self.first as usize]);
        self.state.swap(self.first as usize, self.second as usize);
        let sum = self.state[self.first as usize].wrapping_add(self.state[self.second as usize]);
        self.state[sum as usize]
    }

    pub(crate) fn apply(&mut self, data: &[u8]) -> Vec<u8> {
        data.iter().map(|byte| byte ^ self.next()).collect()
    }
}

// ---- The new Office files ----

/// The key of the standard form, from the password and the salt of the file.
fn standard_key(password: &str, salt: &[u8], key_bytes: usize) -> Vec<u8> {
    let mut hash = Hash::Sha1.of(&[salt, &utf16(password)]);
    for round in 0u32..50_000 {
        hash = Hash::Sha1.of(&[&round.to_le_bytes(), &hash]);
    }
    let hash = Hash::Sha1.of(&[&hash, &0u32.to_le_bytes()]);
    let mixed = |with: u8| {
        let mut block = [with; 64];
        for (byte, value) in block.iter_mut().zip(&hash) {
            *byte ^= value;
        }
        Hash::Sha1.of(&[&block])
    };
    let mut key = mixed(0x36);
    key.extend(mixed(0x5c));
    key.truncate(key_bytes);
    key
}

/// The parts of the standard form of `EncryptionInfo` that are needed.
struct Standard<'a> {
    key_bytes: usize,
    salt: &'a [u8],
    verifier: &'a [u8],
    verifier_hash: &'a [u8],
}

fn standard(info: &[u8]) -> Option<Standard<'_>> {
    // The version, flags, the length of the header, the header, the verifier
    let header_size = u32_at(info, 8)? as usize;
    let header = info.get(12..12usize.checked_add(header_size)?)?;
    let algorithm = u32_at(header, 8)?;
    // AES with 128, 192 or 256 bits
    if !matches!(algorithm, 0x660e..=0x6610) {
        return None;
    }
    let key_bytes = u32_at(header, 16)? as usize / 8;
    let verifier = info.get(12 + header_size..)?;
    let salt_size = u32_at(verifier, 0)? as usize;
    if salt_size != 16 {
        return None;
    }
    Some(Standard {
        key_bytes,
        salt: verifier.get(4..20)?,
        verifier: verifier.get(20..36)?,
        verifier_hash: verifier.get(40..72)?,
    })
}

/// The package of a file in the standard form, if the password is the right one.
fn standard_package(info: &[u8], encrypted: &[u8], password: &str) -> Option<Vec<u8>> {
    let found = standard(info)?;
    let key = standard_key(password, found.salt, found.key_bytes);
    let cipher = Aes::new(&key)?;
    let mut verifier = found.verifier.to_vec();
    cipher.decrypt_each(&mut verifier);
    let mut hash = found.verifier_hash.to_vec();
    cipher.decrypt_each(&mut hash);
    if Hash::Sha1.of(&[&verifier])[..] != hash[..20] {
        return None;
    }
    let size = u32_at(encrypted, 0)? as usize;
    let mut bytes = encrypted.get(8..)?.to_vec();
    cipher.decrypt_each(&mut bytes);
    bytes.truncate(size);
    Some(bytes)
}

/// The value of an attribute of the first tag with this name in the XML.
fn attribute(xml: &str, tag: &str, name: &str) -> Option<String> {
    let start = xml.find(&format!("<{tag} "))?;
    let inside = &xml[start..start + xml[start..].find('>')?];
    let at = inside.find(&format!(" {name}=\""))? + name.len() + 3;
    let value = &inside[at..];
    Some(value[..value.find('"')?].to_string())
}

/// What the agile form says about one of its two keys.
struct Agile {
    hash: Hash,
    key_bytes: usize,
    block: usize,
    salt: Vec<u8>,
}

fn agile(xml: &str, tag: &str) -> Option<Agile> {
    let number = |name: &str| attribute(xml, tag, name)?.parse::<usize>().ok();
    let is_aes = attribute(xml, tag, "cipherAlgorithm")? == "AES";
    let is_chained = attribute(xml, tag, "cipherChaining")? == "ChainingModeCBC";
    if !is_aes || !is_chained || number("blockSize")? != 16 {
        return None;
    }
    Some(Agile {
        hash: Hash::named(&attribute(xml, tag, "hashAlgorithm")?)?,
        key_bytes: number("keyBits")? / 8,
        block: 16,
        salt: crate::mime::base64(attribute(xml, tag, "saltValue")?.as_bytes()),
    })
}

/// A hash made as long as a key or a block has to be: cut, or filled up with 0x36.
fn fitted(mut hash: Vec<u8>, length: usize) -> Vec<u8> {
    hash.resize(length, 0x36);
    hash
}

/// The package of a file in the agile form, if the password is the right one.
fn agile_package(info: &[u8], encrypted: &[u8], password: &str) -> Option<Vec<u8>> {
    let xml = String::from_utf8_lossy(info.get(8..)?).to_string();
    let data = agile(&xml, "keyData")?;
    let locked = agile(&xml, "p:encryptedKey")?;
    let rounds: u32 = attribute(&xml, "p:encryptedKey", "spinCount")?
        .parse()
        .ok()?;
    if rounds > MOST_ROUNDS {
        return None;
    }
    // The words of a message are many. They are not tried on a file that asks for more
    // rounds than Office does, which could be made to keep the program busy for minutes
    if rounds > MOST_ROUNDS_NAMED && is_named(password) {
        return None;
    }
    let value = |name: &str| {
        attribute(&xml, "p:encryptedKey", name).map(|text| crate::mime::base64(text.as_bytes()))
    };

    let mut hash = locked.hash.of(&[&locked.salt, &utf16(password)]);
    for round in 0..rounds {
        hash = locked.hash.of(&[&round.to_le_bytes(), &hash]);
    }
    // What is decrypted with the password, each with a key of its own
    let unlocked = |name: &str, purpose: [u8; 8]| {
        let key = fitted(locked.hash.of(&[&hash, &purpose]), locked.key_bytes);
        let mut bytes = value(name)?;
        Aes::new(&key)?.decrypt_chained(&mut bytes, &locked.salt);
        Some(bytes)
    };
    let input = unlocked(
        "encryptedVerifierHashInput",
        [0xfe, 0xa7, 0xd2, 0x76, 0x3b, 0x4b, 0x9e, 0x79],
    )?;
    let expected = unlocked(
        "encryptedVerifierHashValue",
        [0xd7, 0xaa, 0x0f, 0x6d, 0x30, 0x61, 0x34, 0x4e],
    )?;
    let input = input.get(..locked.salt.len())?;
    let made = locked.hash.of(&[input]);
    if expected.get(..made.len()) != Some(&made[..]) {
        return None;
    }
    let mut key = unlocked(
        "encryptedKeyValue",
        [0x14, 0x6e, 0x0b, 0xe7, 0xab, 0xac, 0xd0, 0xd6],
    )?;
    key.truncate(data.key_bytes);
    let cipher = Aes::new(&key)?;

    // The package is decrypted in pieces of 4096 bytes, each with a start of its own
    let size = u32_at(encrypted, 0)? as usize;
    let mut bytes = encrypted.get(8..)?.to_vec();
    for (index, piece) in bytes.chunks_mut(4096).enumerate() {
        let start = fitted(
            data.hash.of(&[&data.salt, &(index as u32).to_le_bytes()]),
            data.block,
        );
        cipher.decrypt_chained(piece, &start);
    }
    bytes.truncate(size);
    Some(bytes)
}

/// Decrypts the package of a new Office file with one of the passwords that are known.
/// `info` is the stream `EncryptionInfo` and `encrypted` the stream `EncryptedPackage`.
pub fn package(info: &[u8], encrypted: &[u8]) -> Option<Opened> {
    if encrypted.len() > LARGEST {
        return None;
    }
    let version = (u16_at(info, 0)?, u16_at(info, 2)?);
    for password in passwords() {
        let bytes = match version {
            (4, 4) => agile_package(info, encrypted, &password),
            (2..=4, 2) => standard_package(info, encrypted, &password),
            _ => None,
        };
        if let Some(bytes) = bytes {
            return Some(Opened { bytes, password });
        }
    }
    None
}

// ---- The older Excel files ----

/// The records of a workbook stream that are not encrypted: the start of a part, the
/// record of the encryption itself, and some about who has the file open.
const PLAIN_RECORDS: [u16; 7] = [0x0809, 0x002f, 0x0194, 0x0195, 0x00e1, 0x0196, 0x0138];

/// How the key of one block of 1024 bytes is made.
enum BlockKey {
    /// RC4 with MD5: the hash of the password and the salt.
    Basic(Vec<u8>),
    /// RC4 CryptoAPI with SHA-1: the hash of the salt and the password, and the length of
    /// the key in bytes.
    CryptoApi(Vec<u8>, usize),
}

impl BlockKey {
    fn cipher(&self, block: u32) -> Rc4 {
        match self {
            BlockKey::Basic(hash) => Rc4::new(&Hash::Md5.of(&[&hash[..5], &block.to_le_bytes()])),
            BlockKey::CryptoApi(hash, key_bytes) => {
                let mut key = Hash::Sha1.of(&[hash, &block.to_le_bytes()]);
                key.truncate(*key_bytes);
                // A key of 40 bits is filled up with zeros to 128 bits
                if *key_bytes == 5 {
                    key.resize(16, 0);
                }
                Rc4::new(&key)
            }
        }
    }
}

/// The key for the password, if the record of the encryption says that it is the right one.
fn workbook_key(record: &[u8], password: &str) -> Option<BlockKey> {
    if u16_at(record, 0)? != 1 {
        return None; // the older way that hides the bytes without a cipher
    }
    let version = (u16_at(record, 2)?, u16_at(record, 4)?);
    let (key, verifier, expected, hash) = match version {
        (1, 1) => {
            let salt = record.get(6..22)?;
            let first = Hash::Md5.of(&[&utf16(password)]);
            let mut repeated = Vec::new();
            for _ in 0..16 {
                repeated.extend(&first[..5]);
                repeated.extend(salt);
            }
            let key = BlockKey::Basic(Hash::Md5.of(&[&repeated]));
            (key, record.get(22..38)?, record.get(38..54)?, Hash::Md5)
        }
        (2..=4, 2) => {
            let header_size = u32_at(record, 10)? as usize;
            let header = record.get(14..14usize.checked_add(header_size)?)?;
            let key_bits = match u32_at(header, 16)? {
                0 => 40,
                bits => bits as usize,
            };
            let verifier = record.get(14 + header_size..)?;
            let salt = verifier.get(4..20)?;
            let key = BlockKey::CryptoApi(Hash::Sha1.of(&[salt, &utf16(password)]), key_bits / 8);
            (
                key,
                verifier.get(20..36)?,
                verifier.get(40..60)?,
                Hash::Sha1,
            )
        }
        _ => return None,
    };
    let mut cipher = key.cipher(0);
    let verifier = cipher.apply(verifier);
    let expected = cipher.apply(expected);
    (hash.of(&[&verifier]) == expected).then_some(key)
}

/// Decrypts the workbook stream of an older Excel file with one of the passwords that are
/// known. The record of the encryption stays in the stream.
pub fn workbook(stream: &[u8]) -> Option<Opened> {
    // The record of the encryption is one of the first
    let mut at = 0;
    let mut record = None;
    for _ in 0..16 {
        let (id, length) = (u16_at(stream, at)?, u16_at(stream, at + 2)? as usize);
        let data = stream.get(at + 4..at + 4 + length)?;
        if id == 0x002f {
            record = Some(data);
            break;
        }
        at += 4 + length;
    }
    let record = record?;
    let (key, password) = passwords()
        .into_iter()
        .find_map(|password| workbook_key(record, &password).map(|key| (key, password)))?;

    // The stream is encrypted in blocks of 1024 bytes, each with a key of its own. The
    // starts of the records are not encrypted, but count as if they were
    let mut bytes = stream.to_vec();
    let mut block = u32::MAX;
    let mut mask = Vec::new();
    let mut at = 0;
    while let (Some(id), Some(length)) = (u16_at(stream, at), u16_at(stream, at + 2)) {
        let from = at + 4;
        let to = (from + length as usize).min(stream.len());
        // Of the record of a sheet, the place of the sheet in the stream is not encrypted
        let skipped = match id {
            0x0085 => 4,
            _ => 0,
        };
        if !PLAIN_RECORDS.contains(&id) {
            for place in from + skipped..to {
                let needed = (place / 1024) as u32;
                if needed != block {
                    block = needed;
                    mask = key.cipher(block).apply(&[0u8; 1024]);
                }
                bytes[place] ^= mask[place % 1024];
            }
        }
        at = from + length as usize;
    }
    Some(Opened { bytes, password })
}

#[cfg(test)]
pub mod samples {
    //! Encrypted files for tests.

    use super::*;
    use aes::cipher::BlockEncrypt;

    fn encrypt_block(key: &[u8], block: &mut [u8]) {
        let block = GenericArray::from_mut_slice(block);
        match key.len() {
            16 => aes::Aes128::new_from_slice(key)
                .unwrap()
                .encrypt_block(block),
            24 => aes::Aes192::new_from_slice(key)
                .unwrap()
                .encrypt_block(block),
            _ => aes::Aes256::new_from_slice(key)
                .unwrap()
                .encrypt_block(block),
        }
    }

    fn padded(data: &[u8]) -> Vec<u8> {
        let mut bytes = data.to_vec();
        bytes.resize(data.len().div_ceil(16) * 16, 0);
        bytes
    }

    fn encrypt_each(key: &[u8], data: &[u8]) -> Vec<u8> {
        let mut bytes = padded(data);
        for block in bytes.chunks_exact_mut(16) {
            encrypt_block(key, block);
        }
        bytes
    }

    fn encrypt_chained(key: &[u8], data: &[u8], start: &[u8]) -> Vec<u8> {
        let mut bytes = padded(data);
        let mut before = start[..16].to_vec();
        for block in bytes.chunks_exact_mut(16) {
            for (byte, mask) in block.iter_mut().zip(&before) {
                *byte ^= mask;
            }
            encrypt_block(key, block);
            before = block.to_vec();
        }
        bytes
    }

    fn to_base64(bytes: &[u8]) -> String {
        const LETTERS: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let mut text = String::new();
        for three in bytes.chunks(3) {
            let value = (three[0] as u32) << 16
                | (*three.get(1).unwrap_or(&0) as u32) << 8
                | *three.get(2).unwrap_or(&0) as u32;
            for index in 0..4 {
                text.push(match index <= three.len() {
                    true => LETTERS[(value >> (18 - 6 * index) & 63) as usize] as char,
                    false => '=',
                });
            }
        }
        text
    }

    /// The streams `EncryptionInfo` and `EncryptedPackage` of a package in the standard
    /// form, with AES of 128 bits.
    pub fn standard_file(password: &str, package: &[u8]) -> (Vec<u8>, Vec<u8>) {
        let salt = [0x11u8; 16];
        let key = standard_key(password, &salt, 16);
        let verifier = [0x22u8; 16];
        let mut header = vec![0u8; 32];
        header[8..12].copy_from_slice(&0x660eu32.to_le_bytes());
        header[12..16].copy_from_slice(&0x8004u32.to_le_bytes());
        header[16..20].copy_from_slice(&128u32.to_le_bytes());
        let mut info = vec![3, 0, 2, 0, 0x24, 0, 0, 0];
        info.extend((header.len() as u32).to_le_bytes());
        info.extend(header);
        info.extend(16u32.to_le_bytes());
        info.extend(salt);
        info.extend(encrypt_each(&key, &verifier));
        info.extend(20u32.to_le_bytes());
        info.extend(encrypt_each(&key, &Hash::Sha1.of(&[&verifier])));
        let mut encrypted = (package.len() as u64).to_le_bytes().to_vec();
        encrypted.extend(encrypt_each(&key, package));
        (info, encrypted)
    }

    /// The two streams of a package in the agile form, with AES of 256 bits and SHA-512.
    pub fn agile_file(password: &str, package: &[u8]) -> (Vec<u8>, Vec<u8>) {
        let (data_salt, salt, secret) = ([0x33u8; 16], [0x44u8; 16], [0x55u8; 32]);
        let rounds = 1_000u32;
        let mut hash = Hash::Sha512.of(&[&salt, &utf16(password)]);
        for round in 0..rounds {
            hash = Hash::Sha512.of(&[&round.to_le_bytes(), &hash]);
        }
        let locked = |purpose: [u8; 8], value: &[u8]| {
            let key = fitted(Hash::Sha512.of(&[&hash, &purpose]), 32);
            to_base64(&encrypt_chained(&key, value, &salt))
        };
        let input = [0x66u8; 16];
        let xml = format!(
            r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?><encryption xmlns="http://schemas.microsoft.com/office/2006/encryption" xmlns:p="http://schemas.microsoft.com/office/2006/keyEncryptor/password"><keyData saltSize="16" blockSize="16" keyBits="256" hashSize="64" cipherAlgorithm="AES" cipherChaining="ChainingModeCBC" hashAlgorithm="SHA512" saltValue="{}"/><keyEncryptors><keyEncryptor uri="http://schemas.microsoft.com/office/2006/keyEncryptor/password"><p:encryptedKey spinCount="{rounds}" saltSize="16" blockSize="16" keyBits="256" hashSize="64" cipherAlgorithm="AES" cipherChaining="ChainingModeCBC" hashAlgorithm="SHA512" saltValue="{}" encryptedVerifierHashInput="{}" encryptedVerifierHashValue="{}" encryptedKeyValue="{}"/></keyEncryptor></keyEncryptors></encryption>"#,
            to_base64(&data_salt),
            to_base64(&salt),
            locked([0xfe, 0xa7, 0xd2, 0x76, 0x3b, 0x4b, 0x9e, 0x79], &input),
            locked(
                [0xd7, 0xaa, 0x0f, 0x6d, 0x30, 0x61, 0x34, 0x4e],
                &Hash::Sha512.of(&[&input])
            ),
            locked([0x14, 0x6e, 0x0b, 0xe7, 0xab, 0xac, 0xd0, 0xd6], &secret),
        );
        let mut info = vec![4, 0, 4, 0, 0x40, 0, 0, 0];
        info.extend(xml.bytes());
        let mut encrypted = (package.len() as u64).to_le_bytes().to_vec();
        for (index, piece) in package.chunks(4096).enumerate() {
            let start = Hash::Sha512.of(&[&data_salt, &(index as u32).to_le_bytes()]);
            encrypted.extend(encrypt_chained(&secret, piece, &start));
        }
        (info, encrypted)
    }

    fn record(id: u16, data: &[u8]) -> Vec<u8> {
        let mut record = id.to_le_bytes().to_vec();
        record.extend((data.len() as u16).to_le_bytes());
        record.extend(data);
        record
    }

    /// A workbook stream with the given records after its start, encrypted with RC4, or
    /// with RC4 CryptoAPI and a key of 128 bits.
    pub fn workbook_stream(
        password: &str,
        records: &[(u16, Vec<u8>)],
        crypto_api: bool,
    ) -> Vec<u8> {
        let salt = [0x77u8; 16];
        let verifier = [0x88u8; 16];
        let mut filepass = vec![1, 0];
        let key = match crypto_api {
            false => {
                let first = Hash::Md5.of(&[&utf16(password)]);
                let mut repeated = Vec::new();
                for _ in 0..16 {
                    repeated.extend(&first[..5]);
                    repeated.extend(salt);
                }
                let key = BlockKey::Basic(Hash::Md5.of(&[&repeated]));
                let mut cipher = key.cipher(0);
                filepass.extend([1, 0, 1, 0]);
                filepass.extend(salt);
                filepass.extend(cipher.apply(&verifier));
                filepass.extend(cipher.apply(&Hash::Md5.of(&[&verifier])));
                key
            }
            true => {
                let key = BlockKey::CryptoApi(Hash::Sha1.of(&[&salt, &utf16(password)]), 16);
                let mut cipher = key.cipher(0);
                let mut header = vec![0u8; 32];
                header[8..12].copy_from_slice(&0x6801u32.to_le_bytes());
                header[16..20].copy_from_slice(&128u32.to_le_bytes());
                filepass.extend([4, 0, 2, 0, 4, 0, 0, 0]);
                filepass.extend((header.len() as u32).to_le_bytes());
                filepass.extend(header);
                filepass.extend(16u32.to_le_bytes());
                filepass.extend(salt);
                filepass.extend(cipher.apply(&verifier));
                filepass.extend(20u32.to_le_bytes());
                filepass.extend(cipher.apply(&Hash::Sha1.of(&[&verifier])));
                key
            }
        };
        let mut stream = record(0x0809, &[0, 6, 5, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
        stream.extend(record(0x002f, &filepass));
        for (id, data) in records {
            let from = stream.len() + 4;
            stream.extend(record(*id, data));
            let skipped = if *id == 0x0085 { 4 } else { 0 };
            if PLAIN_RECORDS.contains(id) {
                continue;
            }
            for place in from + skipped..stream.len() {
                let mask = key.cipher((place / 1024) as u32).apply(&[0u8; 1024]);
                stream[place] ^= mask[place % 1024];
            }
        }
        stream
    }
}

#[cfg(test)]
mod tests {
    use super::samples::*;
    use super::*;

    #[test]
    fn keys_from_passwords_give_the_known_results() {
        // RFC 2202 and RFC 6070
        let hex = |bytes: &[u8]| bytes.iter().map(|b| format!("{b:02x}")).collect::<String>();
        assert_eq!(
            hex(&HmacSha1::new(b"Jefe").of(&[b"what do ya want ", b"for nothing?"])),
            "effcdf6ae5eb2fa2d27416d5f184df9c259a7c79"
        );
        assert_eq!(
            hex(&HmacSha1::new(&[0xaa; 80])
                .of(&[b"Test Using Larger Than Block-Size Key - Hash Key First"])),
            "aa4ae5e15272d00e95705637ce8a3b55ed402112"
        );
        assert_eq!(
            hex(&pbkdf2_sha1(b"password", b"salt", 2, 20)),
            "ea6c014dc72d6f8ccd1ed92ace1d41f0d8de8957"
        );
        assert_eq!(
            hex(&pbkdf2_sha1(
                b"passwordPASSWORDpassword",
                b"saltSALTsaltSALTsaltSALTsaltSALTsalt",
                4096,
                25
            )),
            "3d2eec4fe41c849b80c8d83662c0e44a8b291a964cf2f07038"
        );
        // NIST SP 800-38A, F.5.1, with its counter written as this mode writes it: the first
        // block of the key stream is the encryption of the counter
        let cipher = Aes::new(&[
            0x2b, 0x7e, 0x15, 0x16, 0x28, 0xae, 0xd2, 0xa6, 0xab, 0xf7, 0x15, 0x88, 0x09, 0xcf,
            0x4f, 0x3c,
        ])
        .unwrap();
        let mut block = *b"\x6b\xc1\xbe\xe2\x2e\x40\x9f\x96\xe9\x3d\x7e\x11\x73\x93\x17\x2a";
        cipher.encrypt_block(&mut block);
        assert_eq!(hex(&block), "3ad77bb40d7a3660a89ecaf32466ef97");
        let mut data = vec![7u8; 40];
        cipher.apply_counted(&mut data);
        cipher.apply_counted(&mut data);
        assert_eq!(data, vec![7u8; 40]);
    }

    #[test]
    fn words_of_a_message_are_tried_while_it_is_read() {
        assert!(!candidates().contains(&"Sesame42".to_string()));
        {
            let _outer = name(vec!["Sesame42".to_string()], vec!["open".to_string()]);
            let _inner = name(vec![], vec!["other".to_string()]);
            assert!(given().contains(&"Sesame42".to_string()));
            assert!(!given().contains(&"open".to_string()));
            let all = candidates();
            assert!(all.contains(&"open".to_string()) && all.contains(&"other".to_string()));
            assert!(is_named("Sesame42") && is_named("other") && !is_named("nothing"));
        }
        assert!(!candidates().contains(&"Sesame42".to_string()) && !is_named("Sesame42"));
    }

    #[test]
    fn the_ciphers_and_hashes_give_the_known_results() {
        // RC4 with the key "Key" on "Plaintext"
        assert_eq!(
            Rc4::new(b"Key").apply(b"Plaintext"),
            [0xbb, 0xf3, 0x16, 0xe8, 0xd9, 0x40, 0xaf, 0x0a, 0xd3]
        );
        // AES of 128 bits, the example of FIPS 197
        let key: Vec<u8> = (0u8..16).collect();
        let mut block = [
            0x69, 0xc4, 0xe0, 0xd8, 0x6a, 0x7b, 0x04, 0x30, 0xd8, 0xcd, 0xb7, 0x80, 0x70, 0xb4,
            0xc5, 0x5a,
        ];
        Aes::new(&key).unwrap().decrypt_each(&mut block);
        let expected: Vec<u8> = (0u8..16).map(|value| value * 0x11).collect();
        assert_eq!(block.to_vec(), expected);
        assert!(Aes::new(&[0u8; 20]).is_none());
        assert_eq!(Hash::Sha1.of(&[b"a", b"bc"]).len(), 20);
        assert_eq!(Hash::Sha384.of(&[b"abc"]).len(), 48);
        assert_eq!(Hash::named("SHA512"), Some(Hash::Sha512));
        assert_eq!(Hash::named("whirlpool"), None);
    }

    #[test]
    fn packages_with_the_password_of_excel_are_decrypted() {
        let package: Vec<u8> = (0..9000u32).map(|value| (value % 251) as u8).collect();
        for (info, encrypted) in [
            standard_file(DEFAULT_PASSWORD, &package),
            agile_file(DEFAULT_PASSWORD, &package),
        ] {
            assert!(!encrypted.windows(32).any(|window| window == &package[..32]));
            let opened = package_of(&info, &encrypted).unwrap();
            assert_eq!(opened.bytes, package);
            assert!(opened.is_default());
        }
        // Another password is not known
        let (info, encrypted) = standard_file("another", &package);
        assert!(package_of(&info, &encrypted).is_none());
        let (info, encrypted) = agile_file("another", &package);
        assert!(package_of(&info, &encrypted).is_none());
    }

    fn package_of(info: &[u8], encrypted: &[u8]) -> Option<Opened> {
        package(info, encrypted)
    }

    #[test]
    fn workbook_streams_with_the_password_of_excel_are_decrypted() {
        let long: Vec<u8> = (0..3000u32).map(|value| (value % 199) as u8).collect();
        let mut sheet = vec![0x10, 0x20, 0x30, 0x40, 0, 0, 5, 0];
        sheet.extend(b"Sheet");
        let records = vec![(0x0085u16, sheet.clone()), (0x00fc, long.clone())];
        for crypto_api in [false, true] {
            let stream = workbook_stream(DEFAULT_PASSWORD, &records, crypto_api);
            assert!(!stream.windows(5).any(|window| window == b"Sheet"));
            let opened = workbook(&stream).unwrap();
            assert!(opened.is_default());
            let at = opened
                .bytes
                .windows(4)
                .position(|window| window == [0x85, 0, sheet.len() as u8, 0])
                .unwrap();
            assert_eq!(&opened.bytes[at + 4..at + 4 + sheet.len()], &sheet[..]);
            assert!(opened.bytes.ends_with(&long));
            assert_eq!(opened.bytes.len(), stream.len());

            assert!(workbook(&workbook_stream("another", &records, crypto_api)).is_none());
        }
    }

    #[test]
    fn broken_encryption_data_does_no_harm() {
        let package = vec![7u8; 500];
        for (info, encrypted) in [
            standard_file(DEFAULT_PASSWORD, &package),
            agile_file(DEFAULT_PASSWORD, &package),
        ] {
            for length in (0..info.len()).step_by(7) {
                package_of(&info[..length], &encrypted);
            }
            for length in 0..24 {
                package_of(&info, &encrypted[..length]);
            }
        }
        let stream = workbook_stream(DEFAULT_PASSWORD, &[(0x00fc, vec![1; 40])], true);
        for length in 0..stream.len() {
            workbook(&stream[..length]);
        }
        assert!(workbook(b"").is_none());
        assert!(package_of(b"", b"").is_none());
    }
}
