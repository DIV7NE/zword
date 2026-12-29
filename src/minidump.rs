//! Windows minidumps: the memory of a process as `MiniDumpWriteDump`, Task
//! Manager or a crash handler saved it, and the modules that were loaded.
//!
//! A full dump holds many gigabytes and may hold passwords and documents. It
//! is read in place, only the bytes asked for, and nothing of it goes into the
//! store. [`Snapshot::open`] reads the tables that say where things are; each
//! [`Snapshot::read`] is one seek.
//!
//! A dump is input like any other: every count and offset in it is checked
//! against the size of the file before anything is allocated for it. Memory the
//! dump leaves out is absent, never zero.
//!
//! Layout: "Minidump Files" and `minidumpapiset.h` in the Windows SDK.

use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::ops::Range;
use std::path::Path;
use std::sync::{Mutex, PoisonError};

use anyhow::{Context, Result, bail, ensure};

/// Streams read from the directory of one dump.
const MAX_STREAMS: u32 = 4096;
/// Modules of one process.
const MAX_MODULES: u32 = 16 * 1024;
/// Memory ranges of one dump. A full dump of a browser has about 10,000.
const MAX_RANGES: u64 = 1 << 20;
/// Bytes of one module path. Windows allows 32,767 characters.
const MAX_NAME_BYTES: u32 = 64 * 1024;
/// Bytes of one CodeView record: a header and the path of a PDB.
const MAX_CODEVIEW_BYTES: u32 = 64 * 1024;
/// Bytes one [`Snapshot::read`] returns.
pub const MAX_READ: usize = 1 << 20;

const MODULE_BYTES: usize = 108;

/// The processor the process ran on, as the dump's system information says.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Processor {
    I386,
    X86_64,
    Aarch64,
    Other(u16),
}

impl Processor {
    /// The name [`crate::image::ImageInfo::architecture`] has for it.
    pub fn name(self) -> &'static str {
        match self {
            Self::I386 => "i386",
            Self::X86_64 => "x86_64",
            Self::Aarch64 => "aarch64",
            Self::Other(_) => "unknown",
        }
    }
}

/// An executable or DLL that was loaded.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Module {
    /// Where its headers were mapped.
    pub base: u64,
    /// `SizeOfImage` and `TimeDateStamp` of its headers.
    pub size: u32,
    pub timestamp: u32,
    /// The path it was loaded from.
    pub path: String,
    /// The GUID and age of its PDB, as the bytes of the `RSDS` record hold
    /// them. `None` for a module without one.
    pub pdb: Option<([u8; 16], u32)>,
}

impl Module {
    /// The path behind its last separator.
    pub fn name(&self) -> &str {
        self.path.rsplit(['\\', '/']).next().unwrap_or(&self.path)
    }

    pub fn range(&self) -> Range<u64> {
        self.base..self.base.saturating_add(u64::from(self.size))
    }
}

/// Saved memory: `start..end` of the process at `offset` of the file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Saved {
    start: u64,
    end: u64,
    offset: u64,
}

/// An open dump.
#[derive(Debug)]
pub struct Snapshot {
    file: Mutex<File>,
    pub file_bytes: u64,
    /// Seconds since 1970 when the dump was written.
    pub taken: u32,
    pub processor: Option<Processor>,
    /// By base address.
    pub modules: Vec<Module>,
    /// By start, without overlaps.
    memory: Vec<Saved>,
}

fn u16_at(bytes: &[u8], at: usize) -> u16 {
    u16::from_le_bytes(bytes[at..at + 2].try_into().expect("two bytes"))
}

fn u32_at(bytes: &[u8], at: usize) -> u32 {
    u32::from_le_bytes(bytes[at..at + 4].try_into().expect("four bytes"))
}

fn u64_at(bytes: &[u8], at: usize) -> u64 {
    u64::from_le_bytes(bytes[at..at + 8].try_into().expect("eight bytes"))
}

/// The dump file while its tables are read.
struct Source<'a> {
    file: &'a mut File,
    length: u64,
}

impl Source<'_> {
    /// `length` bytes at `offset`, once they are known to lie in the file.
    fn bytes(&mut self, offset: u64, length: u64, what: &str) -> Result<Vec<u8>> {
        let end = offset.checked_add(length);
        ensure!(
            end.is_some_and(|end| end <= self.length),
            "the dump's {what} lies outside the file: it is damaged or cut off"
        );
        let mut bytes = vec![0; usize::try_from(length)?];
        self.file.seek(SeekFrom::Start(offset))?;
        self.file
            .read_exact(&mut bytes)
            .with_context(|| format!("reading the dump's {what}"))?;
        Ok(bytes)
    }

    /// The rows of a table: a count of `count_bytes`, then rows of `row` bytes.
    /// Some writers leave four bytes between the two, which the size of the
    /// stream tells.
    fn rows(&mut self, stream: Stream, row: usize, limit: u32, what: &str) -> Result<Vec<u8>> {
        let count = u32_at(&self.bytes(stream.offset, 4, what)?, 0);
        ensure!(count <= limit, "the dump's {what} has {count} rows");
        let size = u64::from(count) * row as u64;
        let gap = if u64::from(stream.size) == size + 8 {
            8
        } else {
            4
        };
        ensure!(
            size + gap <= u64::from(stream.size),
            "the dump's {what} is longer than its stream"
        );
        self.bytes(stream.offset + gap, size, what)
    }

    /// A `MINIDUMP_STRING`: a length in bytes and UTF-16 text.
    fn string(&mut self, offset: u32) -> Result<String> {
        let what = "module name";
        let length = u32_at(&self.bytes(u64::from(offset), 4, what)?, 0);
        ensure!(length <= MAX_NAME_BYTES, "a module name has {length} bytes");
        let bytes = self.bytes(u64::from(offset) + 4, u64::from(length), what)?;
        let units: Vec<u16> = bytes.chunks_exact(2).map(|unit| u16_at(unit, 0)).collect();
        Ok(String::from_utf16_lossy(&units))
    }

    /// The GUID and age of an `RSDS` record. Another kind of record, and one
    /// that does not lie in the file, is none.
    fn pdb(&mut self, size: u32, offset: u32) -> Option<([u8; 16], u32)> {
        if !(24..=MAX_CODEVIEW_BYTES).contains(&size) {
            return None;
        }
        let record = self.bytes(u64::from(offset), 24, "CodeView record").ok()?;
        (record[..4] == *b"RSDS").then(|| {
            (
                record[4..20].try_into().expect("a GUID"),
                u32_at(&record, 20),
            )
        })
    }
}

#[derive(Debug, Clone, Copy)]
struct Stream {
    kind: u32,
    size: u32,
    offset: u64,
}

const MODULE_LIST: u32 = 4;
const MEMORY_LIST: u32 = 5;
const SYSTEM_INFO: u32 = 7;
const MEMORY64_LIST: u32 = 9;

/// Whether `bytes` begin as a minidump does.
pub fn is_minidump(bytes: &[u8]) -> bool {
    bytes.starts_with(b"MDMP")
}

impl Snapshot {
    pub fn open(path: &Path) -> Result<Self> {
        let file = File::open(path).with_context(|| format!("opening {}", path.display()))?;
        Self::from_file(file).with_context(|| format!("reading {}", path.display()))
    }

    pub fn from_file(mut file: File) -> Result<Self> {
        let length = file.metadata()?.len();
        let mut source = Source {
            file: &mut file,
            length,
        };
        ensure!(
            length >= 32,
            "this is no Windows memory dump: it is too short"
        );
        let header = source.bytes(0, 32, "header")?;
        if !is_minidump(&header) {
            if header.starts_with(b"PAGEDU64") || header.starts_with(b"PAGEDUMP") {
                bail!("this is a dump of the Windows kernel; only dumps of one process are read");
            }
            bail!("this is no Windows memory dump: a .dmp file of a process begins with MDMP");
        }
        let count = u32_at(&header, 8);
        ensure!(
            count <= MAX_STREAMS,
            "the dump's directory has {count} streams"
        );
        let directory = source.bytes(
            u64::from(u32_at(&header, 12)),
            u64::from(count) * 12,
            "directory",
        )?;
        let streams: Vec<Stream> = directory
            .chunks_exact(12)
            .map(|row| Stream {
                kind: u32_at(row, 0),
                size: u32_at(row, 4),
                offset: u64::from(u32_at(row, 8)),
            })
            .collect();
        let find = |kind| streams.iter().copied().find(|stream| stream.kind == kind);
        let processor = match find(SYSTEM_INFO).filter(|stream| stream.size >= 2) {
            Some(stream) => {
                let info = source.bytes(stream.offset, 2, "system information")?;
                Some(match u16_at(&info, 0) {
                    0 => Processor::I386,
                    9 => Processor::X86_64,
                    12 => Processor::Aarch64,
                    other => Processor::Other(other),
                })
            }
            None => None,
        };
        let mut modules = Vec::new();
        if let Some(stream) = find(MODULE_LIST) {
            let rows = source.rows(stream, MODULE_BYTES, MAX_MODULES, "module list")?;
            for row in rows.chunks_exact(MODULE_BYTES) {
                modules.push(Module {
                    base: u64_at(row, 0),
                    size: u32_at(row, 8),
                    timestamp: u32_at(row, 16),
                    path: source.string(u32_at(row, 20))?,
                    pdb: source.pdb(u32_at(row, 76), u32_at(row, 80)),
                });
            }
        }
        modules.sort_by_key(|module| module.base);
        // A dump has one of the two lists, a full one the second.
        let mut memory = Vec::new();
        if let Some(stream) = find(MEMORY64_LIST) {
            let what = "memory list";
            let head = source.bytes(stream.offset, 16, what)?;
            let (count, mut offset) = (u64_at(&head, 0), u64_at(&head, 8));
            ensure!(
                count <= MAX_RANGES,
                "the dump's memory list has {count} rows"
            );
            for row in source
                .bytes(stream.offset + 16, count * 16, what)?
                .chunks_exact(16)
            {
                let (start, size) = (u64_at(row, 0), u64_at(row, 8));
                memory.push((start, size, offset));
                offset = offset
                    .checked_add(size)
                    .context("the dump's memory list runs past the largest offset")?;
            }
        }
        if let Some(stream) = find(MEMORY_LIST) {
            let rows = source.rows(stream, 16, MAX_RANGES as u32, "memory list")?;
            memory.extend(rows.chunks_exact(16).map(|row| {
                (
                    u64_at(row, 0),
                    u64::from(u32_at(row, 8)),
                    u64::from(u32_at(row, 12)),
                )
            }));
        }
        Ok(Self {
            memory: without_overlaps(memory, length),
            file: Mutex::new(file),
            file_bytes: length,
            taken: u32_at(&header, 20),
            processor,
            modules,
        })
    }

    /// Ranges of memory the dump holds, and their bytes together.
    pub fn saved(&self) -> (usize, u64) {
        let bytes = self.memory.iter().map(|saved| saved.end - saved.start);
        (self.memory.len(), bytes.sum())
    }

    /// Bytes of `range` the dump holds.
    pub fn saved_in(&self, range: Range<u64>) -> u64 {
        let first = self
            .memory
            .partition_point(|saved| saved.end <= range.start);
        self.memory[first..]
            .iter()
            .take_while(|saved| saved.start < range.end)
            .map(|saved| saved.end.min(range.end) - saved.start.max(range.start))
            .sum()
    }

    /// The module that was mapped over `address`.
    pub fn module_at(&self, address: u64) -> Option<&Module> {
        let behind = self
            .modules
            .partition_point(|module| module.base <= address);
        self.modules[..behind]
            .last()
            .filter(|module| module.range().contains(&address))
    }

    /// Up to `length` bytes from `address` on, as far as the dump holds them
    /// without a gap. Empty where it does not hold the first.
    pub fn read(&self, address: u64, length: usize) -> Result<Vec<u8>> {
        ensure!(length <= MAX_READ, "at most {MAX_READ} bytes at a time");
        let mut bytes = Vec::new();
        let mut at = address;
        let first = self.memory.partition_point(|saved| saved.end <= address);
        for saved in &self.memory[first..] {
            if saved.start > at || bytes.len() == length {
                break;
            }
            let wanted = (length - bytes.len()) as u64;
            let count = wanted.min(saved.end - at);
            let behind = bytes.len();
            bytes.resize(behind + count as usize, 0);
            let mut file = self.file.lock().unwrap_or_else(PoisonError::into_inner);
            file.seek(SeekFrom::Start(saved.offset + (at - saved.start)))?;
            file.read_exact(&mut bytes[behind..])
                .context("reading memory from the dump")?;
            at += count;
        }
        Ok(bytes)
    }

    /// Every saved byte once, in order: `visit` gets a live address, a multiple
    /// of eight, and the bytes from there on, and says whether to go on. A
    /// piece ends where the dump has a gap, or after [`MAX_READ`] bytes.
    pub fn scan(&self, mut visit: impl FnMut(u64, &[u8]) -> bool) -> Result<()> {
        for saved in &self.memory {
            let mut at = saved.start.next_multiple_of(8);
            while at < saved.end {
                let length = (saved.end - at).min(MAX_READ as u64) as usize;
                if !visit(at, &self.read(at, length)?) {
                    return Ok(());
                }
                at += length as u64;
            }
        }
        Ok(())
    }

    /// All `length` bytes at `address`, or `None` where one is absent.
    pub fn read_all(&self, address: u64, length: usize) -> Result<Option<Vec<u8>>> {
        let bytes = self.read(address, length)?;
        Ok((bytes.len() == length).then_some(bytes))
    }
}

/// The ranges `(start, size, offset)` in order, each cut to the bytes the file
/// has and to what no range before it holds. A small dump lists the page an
/// instruction pointer is in beside the stack it lies in.
fn without_overlaps(mut ranges: Vec<(u64, u64, u64)>, file_bytes: u64) -> Vec<Saved> {
    ranges.sort_unstable();
    let mut memory: Vec<Saved> = Vec::with_capacity(ranges.len());
    for (start, size, offset) in ranges {
        let size = size.min(file_bytes.saturating_sub(offset));
        let end = start.saturating_add(size);
        let from = memory.last().map_or(start, |last| start.max(last.end));
        if from < end {
            memory.push(Saved {
                start: from,
                end,
                offset: offset + (from - start),
            });
        }
    }
    memory
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::strings::fixtures;

    /// A module of a dump built here.
    pub(crate) struct Loaded<'a> {
        pub base: u64,
        pub size: u32,
        pub timestamp: u32,
        pub path: &'a str,
        pub pdb: Option<([u8; 16], u32)>,
    }

    fn module(base: u64, path: &str) -> Loaded<'_> {
        Loaded {
            base,
            size: 0x3000,
            timestamp: 0x1234_5678,
            path,
            pdb: None,
        }
    }

    /// The bytes of a dump with these modules and this memory, as a full dump
    /// (`Memory64ListStream`) or a small one (`MemoryListStream`) lists it.
    pub(crate) fn dump(modules: &[Loaded<'_>], memory: &[(u64, &[u8])], full: bool) -> Vec<u8> {
        let mut file = vec![0; 32 + 3 * 12];
        let mut directory = Vec::new();
        directory.push((SYSTEM_INFO, 56, file.len()));
        file.extend([9, 0]);
        file.resize(file.len() + 54, 0);
        // Names and PDB records first, then the rows that point at them.
        let mut rows = Vec::new();
        for module in modules {
            let name = file.len() as u32;
            let units: Vec<u8> = module
                .path
                .encode_utf16()
                .flat_map(u16::to_le_bytes)
                .collect();
            file.extend((units.len() as u32).to_le_bytes());
            file.extend(units);
            let (record, size) = match module.pdb {
                Some((guid, age)) => {
                    let at = file.len() as u32;
                    file.extend(b"RSDS");
                    file.extend(guid);
                    file.extend(age.to_le_bytes());
                    file.extend(b"a.pdb\0");
                    (at, 30)
                }
                None => (0, 0),
            };
            let mut row = [0; MODULE_BYTES];
            row[..8].copy_from_slice(&module.base.to_le_bytes());
            row[8..12].copy_from_slice(&module.size.to_le_bytes());
            row[16..20].copy_from_slice(&module.timestamp.to_le_bytes());
            row[20..24].copy_from_slice(&name.to_le_bytes());
            row[76..80].copy_from_slice(&u32::to_le_bytes(size));
            row[80..84].copy_from_slice(&record.to_le_bytes());
            rows.extend(row);
        }
        directory.push((MODULE_LIST, 4 + rows.len(), file.len()));
        file.extend((modules.len() as u32).to_le_bytes());
        file.extend(rows);
        let list = file.len();
        if full {
            let size = 16 + 16 * memory.len();
            directory.push((MEMORY64_LIST, size, list));
            file.extend((memory.len() as u64).to_le_bytes());
            file.extend(((list + size) as u64).to_le_bytes());
            for (start, bytes) in memory {
                file.extend(start.to_le_bytes());
                file.extend((bytes.len() as u64).to_le_bytes());
            }
        } else {
            let size = 4 + 16 * memory.len();
            directory.push((MEMORY_LIST, size, list));
            file.extend((memory.len() as u32).to_le_bytes());
            let mut offset = list + size;
            for (start, bytes) in memory {
                file.extend(start.to_le_bytes());
                file.extend((bytes.len() as u32).to_le_bytes());
                file.extend((offset as u32).to_le_bytes());
                offset += bytes.len();
            }
        }
        for (_, bytes) in memory {
            file.extend(*bytes);
        }
        file[..4].copy_from_slice(b"MDMP");
        file[8..12].copy_from_slice(&3_u32.to_le_bytes());
        file[12..16].copy_from_slice(&32_u32.to_le_bytes());
        file[20..24].copy_from_slice(&1_700_000_000_u32.to_le_bytes());
        for (index, (kind, size, offset)) in directory.into_iter().enumerate() {
            for (field, value) in [kind, size as u32, offset as u32].into_iter().enumerate() {
                file[32 + 12 * index + 4 * field..][..4].copy_from_slice(&value.to_le_bytes());
            }
        }
        file
    }

    fn open(name: &str, bytes: &[u8]) -> Result<Snapshot> {
        let scratch = fixtures::Scratch::new(name);
        Snapshot::open(&fixtures::write(&scratch.0, bytes))
    }

    #[test]
    fn a_dump_of_either_kind_gives_its_modules_and_memory() -> Result<()> {
        let modules = [
            Loaded {
                pdb: Some(([7; 16], 3)),
                ..module(0x7ff6_0000_0000, "C:\\app\\app.exe")
            },
            module(0x1_8000_0000, "C:\\Windows\\System32\\a.dll"),
        ];
        let memory: [(u64, &[u8]); 2] = [(0x5000, b"second"), (0x1000, b"first")];
        for (full, name) in [(true, "dump-full"), (false, "dump-small")] {
            let snapshot = open(name, &dump(&modules, &memory, full))?;
            assert_eq!(snapshot.processor, Some(Processor::X86_64));
            assert_eq!(snapshot.taken, 1_700_000_000);
            let names: Vec<&str> = snapshot.modules.iter().map(Module::name).collect();
            assert_eq!(names, ["a.dll", "app.exe"]);
            assert_eq!(snapshot.modules[0].pdb, None);
            assert_eq!(snapshot.modules[1].pdb, Some(([7; 16], 3)));
            let at = |address| snapshot.module_at(address).map(Module::name);
            assert_eq!(at(0x1_8000_2fff), Some("a.dll"));
            assert_eq!(at(0x1_8000_3000), None);
            assert_eq!(at(0x1000), None);
            assert_eq!(snapshot.saved(), (2, 11));
            assert_eq!(snapshot.read(0x5000, 6)?, b"second");
            assert_eq!(snapshot.read(0x1002, 2)?, b"rs");
        }
        Ok(())
    }

    /// What the dump leaves out is absent, not zero.
    #[test]
    fn memory_ends_at_the_first_gap() -> Result<()> {
        let memory: [(u64, &[u8]); 3] = [(0x1000, b"ab"), (0x1002, b"cd"), (0x1006, b"gh")];
        let snapshot = open("dump-gap", &dump(&[], &memory, true))?;
        assert_eq!(snapshot.read(0x1000, 8)?, b"abcd");
        assert_eq!(snapshot.read_all(0x1000, 4)?.as_deref(), Some(&b"abcd"[..]));
        assert_eq!(snapshot.read_all(0x1000, 5)?, None);
        assert!(snapshot.read(0x1004, 1)?.is_empty());
        assert!(snapshot.read(0xfff, 4)?.is_empty());
        assert_eq!(snapshot.saved_in(0x1001..0x1007), 4);
        assert!(snapshot.read(0x1000, MAX_READ + 1).is_err());
        Ok(())
    }

    #[test]
    fn a_scan_meets_every_aligned_word_once() -> Result<()> {
        let long = vec![7; MAX_READ + 16];
        let memory: [(u64, &[u8]); 3] = [
            (0x1004, b"abcdefghijkl"),
            (0x2000, b"short"),
            (0x10_0000, &long),
        ];
        let snapshot = open("dump-scan", &dump(&[], &memory, true))?;
        let mut seen = Vec::new();
        snapshot.scan(|at, bytes| {
            seen.push((at, bytes.len()));
            true
        })?;
        let far = 0x10_0000 + MAX_READ as u64;
        assert_eq!(
            seen,
            [(0x1008, 8), (0x2000, 5), (0x10_0000, MAX_READ), (far, 16)]
        );
        let mut pieces = 0;
        snapshot.scan(|_, _| {
            pieces += 1;
            false
        })?;
        assert_eq!(pieces, 1);
        Ok(())
    }

    #[test]
    fn ranges_that_overlap_are_read_once() -> Result<()> {
        let memory: [(u64, &[u8]); 3] = [(0x1000, b"abcdef"), (0x1002, b"cd"), (0x1004, b"efgh")];
        let snapshot = open("dump-overlap", &dump(&[], &memory, false))?;
        assert_eq!(snapshot.read(0x1000, 16)?, b"abcdefgh");
        assert_eq!(snapshot.saved(), (2, 8));
        Ok(())
    }

    /// Four bytes between the count and the rows, as Breakpad writes them.
    #[test]
    fn a_module_list_with_padding_is_read() -> Result<()> {
        let mut bytes = dump(&[module(0x10000, "a.dll")], &[], true);
        let list = u32_at(&bytes, 32 + 12 + 8) as usize;
        let row = bytes[list + 4..list + 4 + MODULE_BYTES].to_vec();
        let moved = bytes.len();
        bytes.extend([1, 0, 0, 0, 0, 0, 0, 0]);
        bytes.extend(row);
        bytes[32 + 12 + 4..][..4].copy_from_slice(&(8 + MODULE_BYTES as u32).to_le_bytes());
        bytes[32 + 12 + 8..][..4].copy_from_slice(&(moved as u32).to_le_bytes());
        let snapshot = open("dump-padding", &bytes)?;
        assert_eq!(snapshot.modules[0].base, 0x10000);
        assert_eq!(snapshot.modules[0].name(), "a.dll");
        Ok(())
    }

    #[test]
    fn a_file_that_is_no_dump_or_a_damaged_one_is_refused() {
        let good = dump(&[module(0x10000, "a.dll")], &[(0x1000, b"abcd")], true);
        let refused = |name: &str, bytes: &[u8]| format!("{:#}", open(name, bytes).unwrap_err());
        assert!(refused("dump-short", b"MDMP").contains("too short"));
        assert!(refused("dump-other", &[0; 64]).contains("begins with MDMP"));
        let mut kernel = good.clone();
        kernel[..8].copy_from_slice(b"PAGEDU64");
        assert!(refused("dump-kernel", &kernel).contains("kernel"));
        let put = |at: usize, value: u32| {
            let mut bytes = good.clone();
            bytes[at..at + 4].copy_from_slice(&value.to_le_bytes());
            bytes
        };
        let modules = u32_at(&good, 32 + 12 + 8) as usize;
        let memory = u32_at(&good, 32 + 24 + 8) as usize;
        for (name, bytes) in [
            ("dump-streams", put(8, u32::MAX)),
            ("dump-directory", put(12, u32::MAX)),
            ("dump-modules", put(modules, u32::MAX)),
            ("dump-more-modules", put(modules, 2)),
            ("dump-name", put(modules + 4 + 20, u32::MAX)),
            ("dump-ranges", put(memory, u32::MAX)),
        ] {
            assert!(open(name, &bytes).is_err(), "{name}");
        }
        // A dump cut off while it was written keeps what it has.
        let cut = open("dump-cut", &good[..good.len() - 2]).unwrap();
        assert_eq!(cut.read(0x1000, 4).unwrap(), b"ab");
    }

    /// No byte of a dump makes the reader panic or ask for much memory.
    #[test]
    fn a_changed_byte_is_an_error_or_another_answer() {
        let good = dump(
            &[module(0x10000, "a.dll")],
            &[(0x1000, b"abcd"), (0x2000, b"efgh")],
            true,
        );
        let scratch = fixtures::Scratch::new("dump-changed");
        for at in 0..good.len() {
            for value in [0, 0x7f, 0xff] {
                let mut bytes = good.clone();
                bytes[at] = value;
                if let Ok(snapshot) = Snapshot::open(&fixtures::write(&scratch.0, &bytes)) {
                    let _ = snapshot.read(0x1000, 64);
                    let _ = snapshot.module_at(0x10000);
                    let _ = snapshot.saved_in(0..u64::MAX);
                }
            }
        }
    }
}
