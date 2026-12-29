//! What a saved copy of a running program's memory (a Windows minidump,
//! [`crate::minidump`]) says of a binary: what a variable held, what an object
//! looks like, and where a function's calls through pointers went.
//!
//! The dump is a second input beside the binary. It is read in place and
//! nothing of it is stored. The module it belongs to is found by the binary's
//! timestamp, image size and PDB, and its code is compared with the file's:
//! values of another build would be read at the wrong addresses.
//!
//! Every value is `observed`, in this process at the moment the dump was
//! written. It is no fact about the program: another run can hold another. What
//! a value is taken for (a pointer, text, an object of a class) is inferred.
//!
//! Addresses are those of the file, as in every other answer. What lies outside
//! the module (the heap, other modules) has only a `live_address`.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::Path;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, ensure};
use iced_x86::{Code, Instruction, InstructionInfoFactory, Mnemonic, OpAccess, OpKind, Register};
use serde_json::{Value, json};

use super::data_symbols::{Lookup, Reader, lookup};
use super::{Session, brief, functions_complete, hex};
use crate::analysis::{Block, FunctionGraph, decode_x86};
use crate::classes::{ClassModel, SlotTarget};
use crate::function_index::{Containing, FunctionIndex};
use crate::image::Image;
use crate::minidump::{MAX_READ, Module, Processor, Snapshot};
use crate::pe_header::{self, PeHeaderReport};
use crate::types::c::Resolver;
use crate::types::model::{DefKind, Encoding, Ty, TypeDef};
use crate::types::store::{self as type_store, Resolvers};

/// Words of eight bytes one read shows.
pub const MAX_WORDS: usize = 512;
/// Pointers followed from a value.
pub const MAX_DEPTH: usize = 4;
/// Words shown of memory that a followed pointer reaches.
const FOLLOWED_WORDS: usize = 8;
/// Rows of one answer, those behind followed pointers included.
const MAX_ROWS: usize = 1024;
/// Bytes of text shown.
const MAX_TEXT: usize = 256;
/// Fewest characters taken for text where nothing declares it.
const MIN_TEXT: usize = 4;
/// The same within one word, whose other bytes are zero.
const MIN_TEXT_IN_WORD: usize = 3;
/// Modules one `info` answer lists.
pub const MAX_LISTED_MODULES: usize = 512;
/// Windows of code compared, and the bytes of each.
const CODE_WINDOWS: u64 = 64;
const CODE_WINDOW_BYTES: usize = 4096;
/// Changed places listed.
const MAX_CHANGED_LISTED: usize = 8;
/// Below this address Windows maps nothing: a small number, no pointer.
const LOWEST_POINTER: u64 = 0x1_0000;
/// Instructions looked at behind one call, and loads in front of it.
const MAX_BACK_STEPS: usize = 512;
const MAX_NESTING: usize = 16;

/// Rows of one page of [`objects`].
pub const MAX_OBJECTS: usize = 1000;
pub const DEFAULT_OBJECTS: usize = 100;
/// Objects whose addresses one search keeps.
const MAX_KEPT_OBJECTS: usize = 1 << 20;
/// Functions named for a class that has no name.
const MAX_METHODS: usize = 4;
/// Classes derived from the one asked about.
const MAX_DERIVED: usize = 4096;
/// Time one search through the memory of a dump may take.
const MAX_SEARCH: Duration = Duration::from_secs(60);

const NOTE: &str = "Values are what this process held when the dump was written; another run can \
                    hold others. What a value is taken for is inferred.";

/// A place the caller names.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Place {
    /// An address of the file.
    File(u64),
    /// An address of the process: an object on the heap.
    Live(u64),
    Name(String),
}

impl Place {
    /// `0xADDR` (of the file), `live:0xADDR` (of the process) or a name.
    pub fn parse(text: &str) -> Result<Self> {
        super::validate_query(text)?;
        if let Some(address) = text.strip_prefix("live:") {
            return Ok(Self::Live(super::debugger::parse_hex(address)?));
        }
        if text.starts_with("0x") || text.starts_with("0X") {
            return Ok(Self::File(super::debugger::parse_hex(text)?));
        }
        Ok(Self::Name(text.to_owned()))
    }
}

/// How much is read, and as what.
#[derive(Debug, Clone)]
pub struct Shape {
    /// Words of eight bytes, one row each.
    pub words: usize,
    /// A struct or union of the binary's types: one row a field.
    pub type_name: Option<String>,
    /// Pointers followed: 1 says what a pointer reaches, 2 shows what is there.
    pub depth: usize,
}

impl Default for Shape {
    fn default() -> Self {
        Self {
            words: 1,
            type_name: None,
            depth: 1,
        }
    }
}

/// The dump, and where the binary lies in it when the caller says so.
#[derive(Debug)]
pub struct Input<'a> {
    pub path: &'a Path,
    pub snapshot: &'a Snapshot,
    /// The address its headers would be at: for a module that the process
    /// loaded by itself, which no list has.
    pub base: Option<u64>,
}

/// What the dump holds: the process, its modules and how much memory.
pub fn info(path: &Path, snapshot: &Snapshot, query: Option<&str>) -> Value {
    let query = query.map(str::to_lowercase);
    let named = |module: &&Module| {
        query
            .as_ref()
            .is_none_or(|query| module.path.to_lowercase().contains(query))
    };
    let total = snapshot.modules.iter().filter(named).count();
    let rows: Vec<Value> = snapshot
        .modules
        .iter()
        .filter(named)
        .take(MAX_LISTED_MODULES)
        .map(|module| {
            json!({
                "name": module.name(),
                "path": module.path,
                "live_address": hex(module.base),
                "size": module.size,
                "timestamp": format!("0x{:08x}", module.timestamp),
                "saved_bytes": snapshot.saved_in(module.range()),
            })
        })
        .collect();
    let (ranges, bytes) = snapshot.saved();
    let mut answer = json!({
        "status": "complete",
        "snapshot": snapshot_json(path, snapshot),
        "memory": {"ranges": ranges, "bytes": bytes},
        "modules_total": total,
        "modules": rows,
    });
    // A small crash dump leaves out most of what each module had mapped.
    let mapped: u64 = snapshot
        .modules
        .iter()
        .map(|module| u64::from(module.size))
        .sum();
    let kept: u64 = snapshot
        .modules
        .iter()
        .map(|module| snapshot.saved_in(module.range()))
        .sum();
    if kept < mapped / 2 {
        answer["memory"]["note"] = json!(
            "The dump holds little memory, as a small crash dump does: most variables and objects \
             are absent. Task Manager's \"Create memory dump file\" saves all of it."
        );
    }
    answer
}

fn snapshot_json(path: &Path, snapshot: &Snapshot) -> Value {
    json!({
        "file": path.file_name().map(|name| name.to_string_lossy()),
        "file_bytes": snapshot.file_bytes,
        "taken_unix": snapshot.taken,
        "architecture": snapshot.processor.map(Processor::name),
    })
}

/// The binary at its place in the process.
struct Live<'r, 'a> {
    snapshot: &'r Snapshot,
    image: &'r Image,
    reader: &'r Reader<'r, 'a>,
    index: &'r FunctionIndex,
    model: &'r ClassModel,
    /// Where the headers are: in the process, and in the file's addresses.
    base: u64,
    image_base: u64,
    size: u64,
}

/// What stops an answer: the reply that says why.
type Refused = Box<Value>;

fn refused(session: &Session<'_>, input: &Input<'_>, status: &str, message: String) -> Refused {
    Box::new(json!({
        "status": status,
        "binary_id": session.binary_id,
        "snapshot": snapshot_json(input.path, input.snapshot),
        "message": message,
    }))
}

/// The module of the dump that is the binary with these headers, and by what
/// it was recognised.
fn find_module<'s>(
    snapshot: &'s Snapshot,
    timestamp: u32,
    size: u32,
    pdb: Option<(&str, u32)>,
) -> std::result::Result<(&'s Module, Vec<&'static str>), String> {
    let same_pdb = |module: &Module| match (&module.pdb, pdb) {
        (Some((live, age)), Some((file, file_age))) => {
            Some(pe_header::guid(live).as_deref() == Some(file) && *age == file_age)
        }
        _ => None,
    };
    let of_build = |module: &&Module| module.timestamp == timestamp && module.size == size;
    if let Some(module) = snapshot
        .modules
        .iter()
        .find(|module| of_build(module) && same_pdb(module) != Some(false))
    {
        let mut by = vec!["timestamp", "image_size"];
        if same_pdb(module) == Some(true) {
            by.push("pdb");
        }
        return Ok((module, by));
    }
    if let Some(other) = snapshot
        .modules
        .iter()
        .find(|module| module.timestamp == timestamp || same_pdb(module) == Some(true))
    {
        return Err(format!(
            "{} in the dump resembles this file but is another build of it: timestamp 0x{:08x} \
             and {} bytes, against 0x{timestamp:08x} and {size} bytes. Its values would be read \
             at the wrong addresses. Use the file the process ran, {}.",
            other.name(),
            other.timestamp,
            other.size,
            other.path
        ));
    }
    Err(format!(
        "No module of the dump is this file (timestamp 0x{timestamp:08x}, {size} bytes). Another \
         build of it may be there under its name: `snapshot info` lists the {} modules. A module \
         that the process loaded by itself is on no list: give its address as base.",
        snapshot.modules.len()
    ))
}

/// How the code in the process compares with the file's.
#[derive(Debug, Default, PartialEq, Eq)]
struct CodeCheck {
    compared: u64,
    absent: u64,
    changed: u64,
    /// The first changed places, as addresses of the file.
    places: Vec<u64>,
}

impl CodeCheck {
    /// Most of the code is something else.
    fn differs(&self) -> bool {
        self.changed > self.compared / 4
    }

    fn json(&self) -> Value {
        let mut value = json!({
            "compared_bytes": self.compared,
            "changed_bytes": self.changed,
        });
        if self.absent != 0 {
            value["absent_bytes"] = json!(self.absent);
        }
        if !self.places.is_empty() {
            let places: Vec<String> = self.places.iter().map(|&at| hex(at)).collect();
            value["changed_at"] = json!(places);
            value["note"] = json!(
                "The process ran other code there than the file has: a patch, a hook, or code \
                 that is packed in the file."
            );
        }
        value
    }
}

/// Compare `live` with `file`, both from `address` of the file on. A word that
/// differs by `slide` is an address the loader moved with the module.
fn compare_code(check: &mut CodeCheck, address: u64, file: &[u8], live: &[u8], slide: u64) {
    let word = |bytes: &[u8], at: usize| {
        let bytes = bytes.get(at..at + 8)?;
        Some(u64::from_le_bytes(bytes.try_into().expect("eight bytes")))
    };
    let length = file.len().min(live.len());
    check.compared += length as u64;
    check.absent += (file.len() - length) as u64;
    let mut at = 0;
    let mut last = None;
    while at < length {
        if file[at] == live[at] {
            at += 1;
            continue;
        }
        let moved = (at.saturating_sub(7)..=at).find(|&start| {
            word(file, start)
                .zip(word(live, start))
                .is_some_and(|(file, live)| slide != 0 && live == file.wrapping_add(slide))
        });
        if let Some(start) = moved {
            at = start + 8;
            continue;
        }
        check.changed += 1;
        // A run of changed bytes is one place.
        if last.is_none_or(|last| at > last + 16) && check.places.len() < MAX_CHANGED_LISTED {
            check.places.push(address + at as u64);
        }
        last = Some(at);
        at += 1;
    }
}

impl Live<'_, '_> {
    fn to_file(&self, live: u64) -> Option<u64> {
        let offset = live.checked_sub(self.base)?;
        (offset < self.size).then(|| self.image_base.wrapping_add(offset))
    }

    fn to_live(&self, file: u64) -> Option<u64> {
        let offset = file.checked_sub(self.image_base)?;
        (offset < self.size).then(|| self.base.wrapping_add(offset))
    }

    fn check_code(&self) -> Result<CodeCheck> {
        let mut check = CodeCheck::default();
        let slide = self.base.wrapping_sub(self.image_base);
        let code = self.image.info.segments.iter();
        let code: Vec<_> = code
            .filter(|segment| segment.executable && segment.file_size != 0)
            .collect();
        let total: u64 = code.iter().map(|segment| segment.file_size).sum();
        let step = (total / CODE_WINDOWS).max(CODE_WINDOW_BYTES as u64);
        for segment in code {
            let length = segment.file_size.min(segment.memory_size);
            for offset in (0..length).step_by(usize::try_from(step)?) {
                let address = segment.address + offset;
                let window = (length - offset).min(CODE_WINDOW_BYTES as u64) as usize;
                let Some(live) = self.to_live(address) else {
                    continue;
                };
                let Ok(file) = self.image.read_mapped_prefix(address, window) else {
                    continue;
                };
                let live = self.snapshot.read(live, file.bytes.len())?;
                compare_code(&mut check, address, &file.bytes, &live, slide);
            }
        }
        Ok(check)
    }

    fn word(&self, live: u64) -> Result<Option<u64>> {
        let bytes = self.snapshot.read_all(live, 8)?;
        Ok(bytes.map(|bytes| u64::from_le_bytes(bytes.try_into().expect("eight bytes"))))
    }

    /// What lies at an address of the file.
    fn in_module(&self, address: u64) -> Value {
        if let Some(&table) = self.model.by_address.get(&address) {
            let mut value = json!({"kind": "vtable", "address": hex(address)});
            self.name_class(&mut value, table);
            return value;
        }
        let place = self.reader.place(address);
        if place.executable
            && let Containing::Inside(function) = self.index.containing(address)
        {
            if function.address == address {
                return json!({
                    "kind": "function",
                    "function": brief(self.index, &function),
                });
            }
            // A return address, or a function that nothing in the file showed
            // to begin here.
            return json!({
                "kind": "code",
                "address": hex(address),
                "inside": brief(self.index, &function),
                "offset": address - function.address,
            });
        }
        let mut value = json!({
            "kind": if place.executable { "code" } else { "data" },
            "address": hex(address),
        });
        if let Some(name) = self.reader.name_at(address) {
            value["name"] = json!(name.name);
        }
        if let Some(section) = place.section {
            value["section"] = json!(section);
        }
        value
    }

    /// Name the class of a vtable, or the table itself where nothing in the
    /// file names its class.
    fn name_class(&self, value: &mut Value, table: usize) {
        let table = &self.model.vtables[table];
        match table.class {
            Some(class) => value["class"] = json!(self.model.classes[class].name),
            None => value["vtable"] = json!(hex(table.address)),
        }
    }

    /// What `value` points at. `None` where it is no address of the process.
    fn reached(&self, value: u64, walk: &mut Walk) -> Result<Option<Value>> {
        if value < LOWEST_POINTER {
            return Ok(None);
        }
        let mut target = if let Some(address) = self.to_file(value) {
            let target = self.in_module(address);
            if target["kind"] != "data" {
                return Ok(Some(target));
            }
            target
        } else if let Some(module) = self.snapshot.module_at(value) {
            return Ok(Some(json!({
                "kind": "other_module",
                "module": module.name(),
                "offset": hex(value - module.base),
                "live_address": hex(value),
            })));
        } else {
            if self.snapshot.read(value, 1)?.is_empty() {
                return Ok(None);
            }
            json!({"kind": "memory", "live_address": hex(value)})
        };
        if let Some(text) = self.text(value, MIN_TEXT)? {
            target["text"] = json!(text);
            return Ok(Some(target));
        }
        // An object begins with the address of its class's table.
        if let Some(first) = self.word(value)?
            && let Some(table) = self.to_file(first)
            && let Some(&table) = self.model.by_address.get(&table)
        {
            target["kind"] = json!("object");
            self.name_class(&mut target, table);
        }
        if walk.depth > 1 && walk.seen.insert(value) {
            walk.depth -= 1;
            let words = self.words(value, FOLLOWED_WORDS, walk);
            walk.depth += 1;
            target["words"] = json!(words?.0);
        }
        Ok(Some(target))
    }

    /// The text at a live address, when at least `least` printable characters
    /// end in a zero.
    fn text(&self, live: u64, least: usize) -> Result<Option<String>> {
        let bytes = self.snapshot.read(live, MAX_TEXT)?;
        Ok(ascii(&bytes, least).or_else(|| utf16(&bytes, least)))
    }

    /// One word: the number, and what it reaches where it is an address.
    fn value(&self, value: u64, walk: &mut Walk) -> Result<Value> {
        let mut row = json!({"value": hex(value)});
        match self.reached(value, walk)? {
            Some(target) => {
                row["kind"] = json!("pointer");
                row["to"] = target;
            }
            None => {
                row["kind"] = json!("number");
                row["decimal"] = json!(value);
                // Text that lies in the word itself, as in a short name.
                let mut bytes = value.to_le_bytes().to_vec();
                bytes.push(0);
                if let Some(text) = ascii(&bytes, MIN_TEXT_IN_WORD)
                    && value >> (8 * text.len().min(7)) == 0
                {
                    row["text"] = json!(text);
                }
            }
        }
        Ok(row)
    }

    /// `count` words from a live address on, and whether the dump holds all.
    fn words(&self, live: u64, count: usize, walk: &mut Walk) -> Result<(Vec<Value>, bool)> {
        let bytes = self.snapshot.read(live, count * 8)?;
        let mut rows = Vec::new();
        for (index, word) in bytes.chunks_exact(8).enumerate() {
            if walk.rows == 0 {
                walk.cut = true;
                break;
            }
            walk.rows -= 1;
            let value = u64::from_le_bytes(word.try_into().expect("eight bytes"));
            let mut row = self.value(value, walk)?;
            row["offset"] = json!(hex(index as u64 * 8));
            rows.push(row);
        }
        Ok((rows, bytes.len() == count * 8))
    }

    /// One row a field of `def` at a live address.
    fn fields(
        &self,
        live: u64,
        def: &TypeDef,
        types: &Types<'_>,
        walk: &mut Walk,
    ) -> Result<(Vec<Value>, bool)> {
        let mut rows = type_store::layout_rows(def, &types.abi, types.resolver);
        let mut whole = true;
        for (row, field) in rows.iter_mut().zip(&def.fields) {
            if walk.rows == 0 {
                walk.cut = true;
                break;
            }
            walk.rows -= 1;
            row["offset"] = json!(hex(field.offset));
            let size = row["size"].as_u64().unwrap_or(0);
            // A bitfield states no size: its unit is read as far as needed.
            let size = match field.bits {
                Some((bit, width)) => u64::from((bit + width).div_ceil(8)).min(8),
                None => size,
            };
            let shown = usize::try_from(size).unwrap_or(MAX_TEXT).min(MAX_TEXT);
            let Some(at) = live.checked_add(field.offset) else {
                break;
            };
            let bytes = self.snapshot.read(at, shown)?;
            if bytes.len() < shown {
                row["absent"] = json!(true);
                whole = false;
                continue;
            }
            let shown = match field.bits {
                Some((bit, width)) => {
                    let mask = u64::MAX >> (64 - width.clamp(1, 64));
                    json!({"decimal": (number(&bytes) >> bit.min(63)) & mask})
                }
                None => self.field(&field.ty, &bytes, size, types, walk)?,
            };
            if let (Some(row), Value::Object(shown)) = (row.as_object_mut(), shown) {
                row.extend(shown);
            }
        }
        Ok((rows, whole))
    }

    fn field(
        &self,
        ty: &Ty,
        bytes: &[u8],
        size: u64,
        types: &Types<'_>,
        walk: &mut Walk,
    ) -> Result<Value> {
        let ty = types.resolved(ty);
        Ok(match &ty {
            Ty::Pointer { .. } if bytes.len() == 8 => self.value(number(bytes), walk)?,
            Ty::Base { encoding, .. } if matches!(bytes.len(), 1 | 2 | 4 | 8) => {
                scalar(*encoding, bytes)
            }
            Ty::Named {
                kind: DefKind::Enum,
                name,
            } if matches!(bytes.len(), 1 | 2 | 4 | 8) => {
                let value = signed(bytes);
                let named = types.resolver.lookup(DefKind::Enum, name);
                let named = named.and_then(|def| {
                    let mut constants = def.enumerators.into_iter();
                    constants.find(|&(_, constant)| constant == value)
                });
                json!({"decimal": value, "enumerator": named.map(|(name, _)| name)})
            }
            Ty::Array { of, .. }
                if matches!(
                    types.resolved(of),
                    Ty::Base {
                        encoding: Encoding::SignedChar | Encoding::UnsignedChar,
                        size: 1,
                        ..
                    }
                ) =>
            {
                match ascii(bytes, 1) {
                    Some(text) => json!({"text": text}),
                    None => json!({"bytes": crate::analysis::hex(bytes)}),
                }
            }
            _ => {
                let mut value = json!({"bytes": crate::analysis::hex(bytes)});
                if size > bytes.len() as u64 {
                    value["bytes_shown"] = json!(bytes.len());
                }
                value
            }
        })
    }
}

/// How far an answer may go on.
struct Walk {
    depth: usize,
    rows: usize,
    seen: BTreeSet<u64>,
    /// Rows were left out.
    cut: bool,
}

/// The binary's own types and the built-in ones.
struct Types<'t> {
    abi: crate::types::model::Abi,
    resolver: &'t dyn Resolver,
}

impl Types<'_> {
    /// `ty` without qualifiers and typedefs.
    fn resolved(&self, ty: &Ty) -> Ty {
        let mut ty = ty.clone();
        for _ in 0..MAX_NESTING {
            ty = match ty {
                Ty::Qualified { ty, .. } => *ty,
                Ty::Named {
                    kind: DefKind::Typedef,
                    ref name,
                } => match self
                    .resolver
                    .lookup(DefKind::Typedef, name)
                    .and_then(|def| def.target)
                {
                    Some(target) => target,
                    None => return ty,
                },
                ty => return ty,
            };
        }
        ty
    }

    /// The struct or union `name`, also behind a typedef.
    fn aggregate(&self, name: &str) -> Option<TypeDef> {
        let name = name
            .trim_start_matches("struct ")
            .trim_start_matches("union ")
            .trim();
        let of = |kind, name: &str| {
            let def = self.resolver.lookup(kind, name)?;
            (!def.declaration_only).then_some(def)
        };
        of(DefKind::Struct, name)
            .or_else(|| of(DefKind::Union, name))
            .or_else(|| {
                let ty = Ty::Named {
                    kind: DefKind::Typedef,
                    name: name.to_owned(),
                };
                match self.resolved(&ty) {
                    Ty::Named { kind, name } if kind != DefKind::Typedef => of(kind, &name),
                    _ => None,
                }
            })
    }
}

fn number(bytes: &[u8]) -> u64 {
    let mut wide = [0; 8];
    let length = bytes.len().min(8);
    wide[..length].copy_from_slice(&bytes[..length]);
    u64::from_le_bytes(wide)
}

fn signed(bytes: &[u8]) -> i64 {
    let unused = 64 - 8 * bytes.len().clamp(1, 8) as u32;
    ((number(bytes) << unused) as i64) >> unused
}

fn scalar(encoding: Encoding, bytes: &[u8]) -> Value {
    match encoding {
        Encoding::Float if bytes.len() == 4 => {
            json!({"float": f32::from_bits(number(bytes) as u32)})
        }
        Encoding::Float if bytes.len() == 8 => json!({"float": f64::from_bits(number(bytes))}),
        Encoding::Signed | Encoding::SignedChar => json!({"decimal": signed(bytes)}),
        _ => json!({"decimal": number(bytes)}),
    }
}

/// Printable ASCII up to a zero.
fn ascii(bytes: &[u8], least: usize) -> Option<String> {
    let end = bytes.iter().position(|&byte| byte == 0)?;
    let printable = |&byte: &u8| (0x20..0x7f).contains(&byte) || matches!(byte, 9 | 10 | 13);
    (end >= least && bytes[..end].iter().all(printable))
        .then(|| String::from_utf8_lossy(&bytes[..end]).into_owned())
}

/// The same as the UTF-16 of Windows, for text in Latin letters.
fn utf16(bytes: &[u8], least: usize) -> Option<String> {
    let narrow: Option<Vec<u8>> = bytes
        .chunks_exact(2)
        .map(|unit| (unit[1] == 0).then_some(unit[0]))
        .take_while(|unit| *unit != Some(0))
        .collect();
    let mut narrow = narrow?;
    if narrow.len() * 2 + 2 > bytes.len() {
        return None;
    }
    narrow.push(0);
    ascii(&narrow, least)
}

/// Find the binary in the dump and answer with it. `then` gets the binary at
/// its place and adds to the answer. `references`: the class model needs the
/// reference index, which shows the vtables of classes without RTTI.
fn with_live(
    session: &Session<'_>,
    input: &Input<'_>,
    references: bool,
    then: impl FnOnce(&Live<'_, '_>, &PeHeaderReport, &mut Value) -> Result<Option<Value>>,
) -> Result<Value> {
    let (index, model) = match crate::classes::tools::prepared(session, references)? {
        Ok(prepared) => prepared,
        Err(response) => return Ok(response),
    };
    let (path, image) = match session.kept_image()? {
        Ok((path, image)) => (path, image),
        Err(message) => return Ok(session.unsupported(message)),
    };
    let refuse = |status: &str, message: String| Ok(*refused(session, input, status, message));
    if image.info.format != "pe" || image.info.architecture != "x86_64" {
        return refuse(
            "unsupported",
            format!(
                "Memory dumps are read for 64-bit Windows programs (PE x86_64); this is {} {}.",
                image.info.format, image.info.architecture
            ),
        );
    }
    if input
        .snapshot
        .processor
        .is_some_and(|processor| processor != Processor::X86_64)
    {
        return refuse(
            "unsupported",
            "The dump is of a process that was not 64-bit x86.".to_owned(),
        );
    }
    let header = pe_header::read_light(path)?;
    let (Some(coff), Some(optional), Some(layout)) =
        (&header.coff, &header.optional, &header.layout)
    else {
        return refuse(
            "unsupported",
            "The headers of the file cannot be read.".to_owned(),
        );
    };
    let codeview = header
        .debug
        .as_ref()
        .and_then(|debug| debug.codeview.as_ref());
    let pdb = codeview.and_then(|record| Some((record.guid.as_deref()?, record.age)));
    let (base, mut module) = match input.base {
        Some(base) => (
            base,
            json!({"live_address": hex(base), "found_by": ["given"]}),
        ),
        None => match find_module(input.snapshot, coff.timestamp, optional.size_of_image, pdb) {
            Ok((module, by)) => (
                module.base,
                json!({
                    "name": module.name(),
                    "live_address": hex(module.base),
                    "found_by": by,
                }),
            ),
            Err(message) => return refuse("not_found", message),
        },
    };
    let reader = Reader::new(session, &index);
    let live = Live {
        snapshot: input.snapshot,
        image,
        reader: &reader,
        index: &index,
        model: &model,
        base,
        image_base: layout.image_base,
        size: u64::from(optional.size_of_image),
    };
    let check = live.check_code()?;
    module["code"] = check.json();
    // A module of the list is known by its headers, and its data is right also
    // where its code was packed. An address someone gave is known by nothing.
    if input.base.is_some() && (check.compared == 0 || check.differs()) {
        return refuse(
            "not_found",
            format!(
                "The memory at {} is not this file: of {} bytes of code compared, {} differ.",
                hex(base),
                check.compared,
                check.changed
            ),
        );
    }
    // The status is that of the memory: what the function index lacks only
    // leaves an address without a name.
    let mut answer = json!({
        "status": "complete",
        "binary_id": session.binary_id,
        "snapshot": snapshot_json(input.path, input.snapshot),
        "module": module,
        "note": NOTE,
    });
    if !functions_complete(&index) {
        answer["partial"] = json!(["function_index"]);
    }
    Ok(then(&live, &header, &mut answer)?.unwrap_or(answer))
}

/// What the process held at `place`.
pub fn read(
    session: &Session<'_>,
    input: &Input<'_>,
    place: &Place,
    shape: &Shape,
) -> Result<Value> {
    ensure!(
        (1..=MAX_WORDS).contains(&shape.words),
        "words must be between 1 and {MAX_WORDS}"
    );
    ensure!(
        (1..=MAX_DEPTH).contains(&shape.depth),
        "depth must be between 1 and {MAX_DEPTH}"
    );
    const { assert!(MAX_WORDS * 8 <= MAX_READ) };
    with_live(session, input, false, |live, _, answer| {
        let address = match place {
            Place::File(address) => Some(*address),
            Place::Live(address) => live.to_file(*address),
            Place::Name(name) => match lookup(live.reader, live.index, name) {
                Lookup::Found(address, _) => Some(address),
                Lookup::Response(response) => return Ok(Some(response)),
            },
        };
        let at = match (place, address) {
            (Place::Live(at), _) => *at,
            (_, Some(address)) => match live.to_live(address) {
                Some(at) => at,
                None => {
                    let message = format!(
                        "{} is no address of this file. For an address of the process, such as \
                         an object on the heap, write live:{}.",
                        hex(address),
                        hex(address)
                    );
                    return Ok(Some(*refused(session, input, "not_found", message)));
                }
            },
            (_, None) => unreachable!("a name or an address of the file has one"),
        };
        answer["live_address"] = json!(hex(at));
        if let Some(address) = address {
            answer["at"] = live.in_module(address);
        }
        let mut walk = Walk {
            depth: shape.depth,
            rows: MAX_ROWS,
            seen: BTreeSet::from([at]),
            cut: false,
        };
        let whole = match &shape.type_name {
            Some(name) => {
                let (rows, whole) = match typed(session, live, at, name, &mut walk)? {
                    Ok(rows) => rows,
                    Err(message) => {
                        return Ok(Some(*refused(session, input, "not_found", message)));
                    }
                };
                answer["type"] = json!(name);
                answer["fields"] = json!(rows);
                whole
            }
            None => {
                if let Some(text) = live.text(at, MIN_TEXT)? {
                    answer["text"] = json!(text);
                }
                let (rows, whole) = live.words(at, shape.words, &mut walk)?;
                answer["words"] = json!(rows);
                whole
            }
        };
        if !whole {
            answer["status"] = json!("partial");
            answer["absent"] = json!(
                "The dump does not hold all of this memory. What is missing is not known; it is \
                 not zero."
            );
        }
        if walk.cut {
            answer["status"] = json!("partial");
            answer["rows_cut"] = json!(MAX_ROWS);
        }
        Ok(None)
    })
}

type Rows = std::result::Result<(Vec<Value>, bool), String>;

fn typed(
    session: &Session<'_>,
    live: &Live<'_, '_>,
    at: u64,
    name: &str,
    walk: &mut Walk,
) -> Result<Rows> {
    let info = &live.image.info;
    let (abi, platform) = type_store::abi_for(&info.format, &info.architecture)
        .context("types are laid out for this image")?;
    let set = crate::annotations::load(session.root, session.binary_id)?;
    let resolvers = Resolvers::new(&set, &abi, platform);
    let types = Types {
        abi,
        resolver: &resolvers,
    };
    let Some(def) = types.aggregate(name) else {
        return Ok(Err(format!(
            "No struct or union {name:?} is known for this binary. Define it with types-define, \
             or load a PDB with types-load."
        )));
    };
    live.fields(at, &def, &types, walk).map(Ok)
}

/// Where the calls and jumps of a function that go through a pointer went, for
/// every pointer that a chain of loads finds from an address of the file.
pub fn calls(session: &Session<'_>, input: &Input<'_>, place: &Place) -> Result<Value> {
    with_live(session, input, false, |live, header, answer| {
        let address = match place {
            Place::File(address) => *address,
            Place::Live(address) => match live.to_file(*address) {
                Some(address) => address,
                None => {
                    let message = format!("{} lies outside this module.", hex(*address));
                    return Ok(Some(*refused(session, input, "not_found", message)));
                }
            },
            Place::Name(name) => match lookup(live.reader, live.index, name) {
                Lookup::Found(address, _) => address,
                Lookup::Response(response) => return Ok(Some(response)),
            },
        };
        let Containing::Inside(function) = live.index.containing(address) else {
            let message = format!("No indexed function contains {}.", hex(address));
            return Ok(Some(*refused(session, input, "not_found", message)));
        };
        let graph = match super::dataflow::function_graph(session, &function)? {
            Ok(graph) => graph,
            Err(response) => return Ok(Some(response)),
        };
        answer["function"] = brief(live.index, &function);
        let found = pointer_calls(live, header, &graph)?;
        let resolved = found.iter().filter(|call| call.get("target").is_some());
        answer["resolved"] = json!(resolved.count());
        let unset = found.iter().filter(|call| call.get("not_set").is_some());
        answer["not_set"] = json!(unset.count());
        answer["total"] = json!(found.len());
        answer["calls"] = json!(found);
        Ok(None)
    })
}

/// What [`objects`] looks for.
#[derive(Debug, Clone, Default)]
pub struct Search {
    /// A class by name, or by the address of its vtable: its objects. Without
    /// one, every class that has objects, and how many.
    pub class: Option<String>,
    /// Only classes whose name, or that of a function only they have, contains
    /// this text.
    pub query: Option<String>,
    pub offset: usize,
    pub limit: usize,
}

/// The objects of C++ classes that lay in the saved memory: every aligned word
/// that is the address of a class's first vtable begins one.
pub fn objects(session: &Session<'_>, input: &Input<'_>, search: &Search) -> Result<Value> {
    ensure!(
        (1..=MAX_OBJECTS).contains(&search.limit),
        "limit must be between 1 and {MAX_OBJECTS}"
    );
    with_live(session, input, true, |live, _, answer| {
        let model = live.model;
        // The vtables asked for, by number.
        let wanted: Option<BTreeSet<usize>> = match &search.class {
            Some(text) => {
                let address = super::debugger::parse_hex(text).ok();
                let table = address.and_then(|address| model.by_address.get(&address));
                let class = match address {
                    Some(address) => model.class_at(address),
                    None => model.class(text),
                };
                if let Some(class) = class {
                    answer["class"] = json!(model.classes[class].name);
                    let mut classes = model.descendants(class, MAX_DERIVED);
                    classes.push(class);
                    let tables = classes
                        .iter()
                        .flat_map(|&class| &model.classes[class].vtables);
                    Some(tables.copied().collect())
                } else if let Some(&table) = table {
                    // A class that nothing names is its vtable.
                    answer["vtable"] = json!(hex(model.vtables[table].address));
                    Some(BTreeSet::from([table]))
                } else {
                    let message = format!(
                        "No class of this file is named {text:?}. Without a class, objects lists \
                         those that have any."
                    );
                    let mut reply = *refused(session, input, "not_found", message);
                    reply["similar"] = json!(similar_classes(model, text));
                    return Ok(Some(reply));
                }
            }
            None => None,
        };
        let query = search.query.as_ref().map(|query| query.to_lowercase());
        let named = |number: usize| {
            query.as_ref().is_none_or(|query| {
                let class = model.vtables[number].class_name(model).to_lowercase();
                let mut methods = live.methods(number).into_iter();
                class.contains(query) || methods.any(|name| name.to_lowercase().contains(query))
            })
        };
        // The first table of an object is at its start; the others serve bases
        // further in.
        let tables: HashMap<u64, usize> = model
            .vtables
            .iter()
            .enumerate()
            .filter(|(_, table)| table.offset == 0)
            .filter(|(number, _)| match &wanted {
                Some(wanted) => wanted.contains(number),
                None => named(*number),
            })
            .filter_map(|(number, table)| Some((live.to_live(table.address)?, number)))
            .collect();
        let found = live.find_objects(&tables, wanted.is_some())?;
        let page = search.offset..search.offset.saturating_add(search.limit);
        let total = match &wanted {
            Some(_) => {
                let rows: Vec<Value> = found
                    .places
                    .iter()
                    .skip(page.start)
                    .take(search.limit)
                    .map(|&(at, table)| {
                        let mut row = json!({"live_address": hex(at)});
                        live.name_class(&mut row, table);
                        if let Some(address) = live.to_file(at) {
                            row["address"] = json!(hex(address));
                        }
                        row
                    })
                    .collect();
                answer["objects"] = json!(rows);
                found.places.len()
            }
            None => {
                let mut counts: Vec<(usize, usize)> = found.counts.into_iter().collect();
                counts.sort_by_key(|&(table, count)| (std::cmp::Reverse(count), table));
                let rows: Vec<Value> = counts
                    .iter()
                    .skip(page.start)
                    .take(search.limit)
                    .map(|&(table, count)| {
                        let address = hex(model.vtables[table].address);
                        let mut row = json!({"objects": count, "vtable": address});
                        live.name_class(&mut row, table);
                        if row.get("class").is_none() {
                            let methods = live.methods(table);
                            if !methods.is_empty() {
                                row["methods"] = json!(methods);
                            }
                        }
                        row
                    })
                    .collect();
                answer["classes"] = json!(rows);
                counts.len()
            }
        };
        answer["total"] = json!(total);
        if page.end < total {
            answer["next_offset"] = json!(page.end);
        }
        answer["searched_bytes"] = json!(found.searched);
        answer["objects_note"] = json!(
            "Found by the vtable address at their start. One that was freed, or a leftover on a \
             stack, looks the same; an object without virtual functions has none and is not found."
        );
        if found.cut {
            answer["status"] = json!("partial");
            answer["search_cut"] =
                json!("The search stopped at its limit of time or of objects: there may be more.");
        }
        Ok(None)
    })
}

/// Classes whose name contains `text`.
fn similar_classes(model: &ClassModel, text: &str) -> Vec<String> {
    let text = text.to_lowercase();
    let names = model.classes.iter().map(|class| &class.name);
    names
        .filter(|name| name.to_lowercase().contains(&text))
        .take(16)
        .cloned()
        .collect()
}

/// What a search through the memory found.
#[derive(Default)]
struct Found {
    /// Objects by the vtable at their start.
    counts: BTreeMap<usize, usize>,
    /// Each object and its vtable, when asked for.
    places: Vec<(u64, usize)>,
    searched: u64,
    cut: bool,
}

impl Live<'_, '_> {
    /// The names of a few functions that only this vtable has: what the class
    /// may be, where nothing names it. A linker makes one of functions with the
    /// same code, so a name that other tables share says nothing of the class.
    fn methods(&self, table: usize) -> Vec<&str> {
        let mut names = Vec::new();
        for slot in &self.model.vtables[table].slots {
            let SlotTarget::Code(address) = slot else {
                continue;
            };
            let shared = |uses: &Vec<(usize, usize)>| uses.iter().any(|&(other, _)| other != table);
            if self.model.slot_functions.get(address).is_some_and(shared) {
                continue;
            }
            let Some(function) = self.index.at_entry(*address) else {
                continue;
            };
            let Some(name) = self.index.function_name(&function) else {
                continue;
            };
            let name = name.detail.unwrap_or(name.name);
            if !names.contains(&name) {
                names.push(name);
            }
            if names.len() == MAX_METHODS {
                break;
            }
        }
        names
    }

    fn find_objects(&self, tables: &HashMap<u64, usize>, places: bool) -> Result<Found> {
        let mut found = Found::default();
        let (Some(&low), Some(&high)) = (tables.keys().min(), tables.keys().max()) else {
            return Ok(found);
        };
        // The file itself lists its tables where no object can lie.
        let segments = self.image.info.segments.iter();
        let fixed: Vec<_> = segments
            .filter(|segment| !segment.writable)
            .filter_map(|segment| {
                let start = self.to_live(segment.address)?;
                Some(start..start.saturating_add(segment.memory_size))
            })
            .collect();
        let end = Instant::now() + MAX_SEARCH;
        self.snapshot.scan(|start, bytes| {
            found.searched += bytes.len() as u64;
            for (index, word) in bytes.chunks_exact(8).enumerate() {
                let word = u64::from_le_bytes(word.try_into().expect("eight bytes"));
                // Nearly every word ends here.
                if word < low || word > high {
                    continue;
                }
                let Some(&table) = tables.get(&word) else {
                    continue;
                };
                let at = start + index as u64 * 8;
                if fixed.iter().any(|range| range.contains(&at)) {
                    continue;
                }
                *found.counts.entry(table).or_default() += 1;
                if places {
                    if found.places.len() == MAX_KEPT_OBJECTS {
                        found.cut = true;
                        return false;
                    }
                    found.places.push((at, table));
                }
            }
            found.cut = Instant::now() > end;
            !found.cut
        })?;
        Ok(found)
    }
}

/// The address a field of the load configuration holds.
fn guard_slot(header: &PeHeaderReport) -> [Option<u64>; 2] {
    let config = header.load_config.as_ref();
    let slot = |text: Option<&String>| super::debugger::parse_hex(text?).ok();
    [
        slot(config.and_then(|config| config.guard_cf_dispatch_function_pointer.as_ref())),
        slot(config.and_then(|config| config.guard_cf_check_function_pointer.as_ref())),
    ]
}

fn pointer_calls(
    live: &Live<'_, '_>,
    header: &PeHeaderReport,
    graph: &FunctionGraph,
) -> Result<Vec<Value>> {
    let [dispatch, check] = guard_slot(header);
    let mut rows = Vec::new();
    for (number, block) in graph.blocks.iter().enumerate() {
        for (at, record) in block.instructions.iter().enumerate() {
            if !matches!(record.flow.as_str(), "indirect_call" | "indirect_branch")
                || record.jump_table.is_some()
            {
                continue;
            }
            // The table of imports names these in every answer.
            if record.pe_import.is_some() {
                continue;
            }
            let instruction = decode_x86(64, record.bytes.as_slice(), record.address);
            let slot = (instruction.op0_kind() == OpKind::Memory
                && instruction.is_ip_rel_memory_operand())
            .then(|| instruction.ip_rel_memory_address());
            // The check returns to the caller, which calls the target itself.
            if slot.is_some() && slot == check {
                continue;
            }
            let mut trace = Trace::new(live, graph);
            let place = (number, at);
            // The dispatcher jumps to what RAX holds.
            let target = if slot.is_some() && slot == dispatch {
                trace.register(Register::RAX, place, 0)?
            } else {
                trace.operand(&instruction, 0, place, 0)?
            };
            let mut row = json!({
                "address": hex(record.address),
                "text": record.text,
            });
            match target {
                Some(0) => {
                    row["not_set"] = json!(
                        "The pointer was zero when the dump was written: this call had no target."
                    );
                    row["through"] = json!(trace.loads);
                }
                Some(target) => {
                    let mut walk = Walk {
                        depth: 1,
                        rows: MAX_ROWS,
                        seen: BTreeSet::new(),
                        cut: false,
                    };
                    row["target"] = live.reached(target, &mut walk)?.unwrap_or_else(
                        || json!({"kind": "number", "value": hex(target), "live_address": null}),
                    );
                    row["through"] = json!(trace.loads);
                }
                None => {
                    row["unresolved"] = json!(trace.reason.unwrap_or(
                        "The pointer comes from an argument, a call or a join of paths, not from \
                         an address of the file. `objects` lists the objects of a class; read \
                         one as live:0xADDR."
                    ));
                }
            }
            rows.push(row);
        }
    }
    Ok(rows)
}

/// Follows a pointer back from its use, through moves and loads, to addresses
/// of the file. Loads are answered by the dump.
struct Trace<'t, 'r, 'a> {
    live: &'t Live<'r, 'a>,
    graph: &'t FunctionGraph,
    factory: InstructionInfoFactory,
    steps: usize,
    /// The places read, in the order they were read.
    loads: Vec<Value>,
    reason: Option<&'static str>,
}

/// An instruction: its block and its place there.
type At = (usize, usize);

/// Registers a call may change under the Microsoft x64 convention.
const VOLATILE: [Register; 7] = [
    Register::RAX,
    Register::RCX,
    Register::RDX,
    Register::R8,
    Register::R9,
    Register::R10,
    Register::R11,
];

impl<'t, 'r, 'a> Trace<'t, 'r, 'a> {
    fn new(live: &'t Live<'r, 'a>, graph: &'t FunctionGraph) -> Self {
        Self {
            live,
            graph,
            factory: InstructionInfoFactory::new(),
            steps: 0,
            loads: Vec::new(),
            reason: None,
        }
    }

    /// The live value of operand `number` of `instruction`, which stands at
    /// `at`, as eight bytes.
    fn operand(
        &mut self,
        instruction: &Instruction,
        number: u32,
        at: At,
        depth: usize,
    ) -> Result<Option<u64>> {
        match instruction.op_kind(number) {
            OpKind::Register if instruction.op_register(number).is_gpr64() => {
                self.register(instruction.op_register(number), at, depth)
            }
            OpKind::Memory if instruction.memory_size().size() == 8 => {
                let Some(place) = self.address(instruction, at, depth)? else {
                    return Ok(None);
                };
                self.load(place)
            }
            _ => Ok(None),
        }
    }

    fn load(&mut self, live: u64) -> Result<Option<u64>> {
        let Some(value) = self.live.word(live)? else {
            self.reason = Some("The dump does not hold the memory the pointer is in.");
            return Ok(None);
        };
        let mut row = json!({"value": hex(value)});
        match self.live.to_file(live) {
            Some(address) => row["address"] = json!(hex(address)),
            None => row["live_address"] = json!(hex(live)),
        }
        self.loads.push(row);
        Ok(Some(value))
    }

    /// The live address a memory operand names.
    fn address(&mut self, instruction: &Instruction, at: At, depth: usize) -> Result<Option<u64>> {
        // The thread's own block, at GS.
        if matches!(instruction.segment_prefix(), Register::FS | Register::GS) {
            return Ok(None);
        }
        if instruction.is_ip_rel_memory_operand() {
            return Ok(self.live.to_live(instruction.ip_rel_memory_address()));
        }
        let base = match instruction.memory_base() {
            Register::None => return Ok(None),
            base => self.register(base, at, depth)?,
        };
        let index = match instruction.memory_index() {
            Register::None => Some(0),
            index => self.register(index, at, depth)?,
        };
        Ok(base.zip(index).map(|(base, index)| {
            base.wrapping_add(index.wrapping_mul(u64::from(instruction.memory_index_scale())))
                .wrapping_add(instruction.memory_displacement64())
        }))
    }

    /// The one block in front of `block`.
    fn only_predecessor(&self, block: usize) -> Option<usize> {
        let start = self.graph.blocks[block].start;
        if start == self.graph.entry {
            return None;
        }
        let leads = |from: &Block| from.successors.contains(&start);
        let blocks = self.graph.blocks.iter().enumerate();
        let mut before = blocks.filter(|(_, from)| leads(from));
        let (only, _) = before.next()?;
        (before.next().is_none() && only != block).then_some(only)
    }

    /// What `register` holds in front of the instruction at `at`.
    fn register(&mut self, register: Register, at: At, depth: usize) -> Result<Option<u64>> {
        if depth == MAX_NESTING || !register.is_gpr64() {
            return Ok(None);
        }
        let (mut block, mut before) = at;
        loop {
            while before > 0 {
                before -= 1;
                self.steps += 1;
                if self.steps > MAX_BACK_STEPS {
                    return Ok(None);
                }
                let record = &self.graph.blocks[block].instructions[before];
                let instruction = decode_x86(64, record.bytes.as_slice(), record.address);
                if matches!(record.flow.as_str(), "call" | "indirect_call") {
                    if VOLATILE.contains(&register) {
                        return Ok(None);
                    }
                    continue;
                }
                if self.writes(&instruction, register) {
                    return self.written(&instruction, register, (block, before), depth + 1);
                }
            }
            let Some(previous) = self.only_predecessor(block) else {
                return Ok(None);
            };
            block = previous;
            before = self.graph.blocks[block].instructions.len();
        }
    }

    fn writes(&mut self, instruction: &Instruction, register: Register) -> bool {
        let used = self.factory.info(instruction).used_registers().iter();
        used.filter(|used| used.register().full_register() == register)
            .any(|used| !matches!(used.access(), OpAccess::Read | OpAccess::CondRead))
    }

    /// What `instruction`, at `at`, leaves in `register`.
    fn written(
        &mut self,
        instruction: &Instruction,
        register: Register,
        at: At,
        depth: usize,
    ) -> Result<Option<u64>> {
        if instruction.op0_kind() != OpKind::Register || instruction.op0_register() != register {
            return Ok(None);
        }
        match instruction.mnemonic() {
            Mnemonic::Mov => self.operand(instruction, 1, at, depth),
            Mnemonic::Lea if instruction.is_ip_rel_memory_operand() => {
                Ok(self.live.to_live(instruction.ip_rel_memory_address()))
            }
            Mnemonic::Lea => self.address(instruction, at, depth),
            Mnemonic::Add | Mnemonic::Sub
                if matches!(
                    instruction.code(),
                    Code::Add_rm64_imm8
                        | Code::Add_rm64_imm32
                        | Code::Add_RAX_imm32
                        | Code::Sub_rm64_imm8
                        | Code::Sub_rm64_imm32
                        | Code::Sub_RAX_imm32
                ) =>
            {
                let change = instruction.immediate(1);
                let value = self.register(register, at, depth)?;
                Ok(value.map(|value| match instruction.mnemonic() {
                    Mnemonic::Add => value.wrapping_add(change),
                    _ => value.wrapping_sub(change),
                }))
            }
            _ => Ok(None),
        }
    }
}

#[cfg(test)]
#[path = "snapshot_tests.rs"]
mod tests;
