//! Questions to a dump built here, of a process that ran an image built here.

use std::path::PathBuf;

use super::*;
use crate::lookup::OpenedImage;
use crate::minidump::tests::{Loaded, dump};
use crate::onecall::Budget;
use crate::strings::{fixtures, import_fixture};

const FILE: u64 = 0x1_4000_0000;
const LIVE: u64 = 0x7ff6_1234_0000;
const HEAP: u64 = 0x5000_0000;
const TEXT: u64 = HEAP + 0x100;
const SLOT: u64 = 0x2000;
const PET: u64 = 0x2008;
const VTABLE: u64 = 0x2098;
const SIZE: usize = 0x3000;

/// | RVA    | function     | instructions                                         |
/// |--------|--------------|------------------------------------------------------|
/// | 0x1000 | entry        | calls the last three                                 |
/// | 0x1020 | bark         | mov eax, 1; ret                                      |
/// | 0x1030 | wag          | mov eax, 2; ret                                      |
/// | 0x1040 | call_slot    | call [SLOT]                                          |
/// | 0x1060 | call_virtual | mov rcx, [PET]; mov rax, [rcx]; call [rax + 8]       |
/// | 0x1080 | call_param   | mov rax, [rcx]; call [rax]                           |
fn code() -> Vec<u8> {
    let mut code = vec![0xcc; 0x90];
    let mut put = |at: usize, bytes: &[u8]| code[at..at + bytes.len()].copy_from_slice(bytes);
    put(0x00, &[0x48, 0x83, 0xec, 0x28]);
    for (at, to) in [(0x04, 0x40), (0x09, 0x60), (0x0e, 0x80)] {
        put(at, &[0xe8, to - at as u8 - 5, 0, 0, 0]);
    }
    let leave = [0x48, 0x83, 0xc4, 0x28, 0xc3];
    put(0x13, &leave);
    put(0x20, &[0xb8, 1, 0, 0, 0, 0xc3]);
    put(0x30, &[0xb8, 2, 0, 0, 0, 0xc3]);
    put(
        0x40,
        &[0x48, 0x83, 0xec, 0x28, 0xff, 0x15, 0xb6, 0x0f, 0, 0],
    );
    put(0x4a, &leave);
    put(
        0x60,
        &[0x48, 0x83, 0xec, 0x28, 0x48, 0x8b, 0x0d, 0x9d, 0x0f, 0, 0],
    );
    put(0x6b, &[0x48, 0x8b, 0x01, 0xff, 0x50, 0x08]);
    put(0x71, &leave);
    put(
        0x80,
        &[0x48, 0x83, 0xec, 0x28, 0x48, 0x8b, 0x01, 0xff, 0x10],
    );
    put(0x89, &leave);
    code
}

/// Two variables, and the RTTI and vtable of a class `Dog`, in an image at
/// `base`. The variables hold what they do before the program runs: nothing.
fn data(base: u64) -> Vec<u8> {
    let mut data = vec![0; 0xb0];
    let mut put = |rva: u64, bytes: &[u8]| {
        let at = (rva - 0x2000) as usize;
        data[at..at + bytes.len()].copy_from_slice(bytes);
    };
    let words = |words: &[u32]| {
        words
            .iter()
            .flat_map(|w| w.to_le_bytes())
            .collect::<Vec<_>>()
    };
    put(0x2010, &(base + 0x20a8).to_le_bytes());
    put(0x2020, b".?AVDog@@\0");
    put(0x2040, &words(&[0x2010, 0, 0, u32::MAX, 0, 0x40, 0x2068]));
    put(0x2060, &words(&[0x2040]));
    put(0x2068, &words(&[0, 0, 1, 0x2060]));
    put(0x2078, &words(&[1, 0, 0, 0x2010, 0x2068, 0x2078]));
    put(0x2090, &(base + 0x2078).to_le_bytes());
    put(VTABLE, &(base + 0x1020).to_le_bytes());
    put(VTABLE + 8, &(base + 0x1030).to_le_bytes());
    data
}

/// The object at [`HEAP`]: a vtable, an `int`, a `float`, a name, the address
/// of the object itself and that of a text.
fn object() -> Vec<u8> {
    let mut object = (LIVE + VTABLE).to_le_bytes().to_vec();
    object.extend(3_i32.to_le_bytes());
    object.extend(12.25_f32.to_le_bytes());
    object.extend(*b"Rex\0\0\0\0\0\0\0\0\0\0\0\0\0");
    object.extend(HEAP.to_le_bytes());
    object.extend(TEXT.to_le_bytes());
    object
}

struct Rig {
    scratch: fixtures::Scratch,
    binary_id: String,
    path: PathBuf,
}

impl Rig {
    /// The image in a store, and a dump of a process that has `code` where
    /// the image has its own.
    fn new(name: &str, code: &[u8], timestamp: u32) -> Self {
        Self::of(name, &self::code(), code, timestamp, |_| {})
    }

    /// The same of an image with the code `file`, whose data `change` edits.
    fn of(
        name: &str,
        file: &[u8],
        code: &[u8],
        timestamp: u32,
        change: impl Fn(&mut [u8]),
    ) -> Self {
        let scratch = fixtures::Scratch::new(name);
        let [mut stored, mut live] = [data(FILE), data(LIVE)];
        change(&mut stored);
        change(&mut live);
        let image = fixtures::pe64_sections(file, &stored);
        let binary_id = import_fixture(&scratch.0, &image);
        live[..8].copy_from_slice(&(LIVE + 0x1020).to_le_bytes());
        live[8..16].copy_from_slice(&HEAP.to_le_bytes());
        let module = Loaded {
            base: LIVE,
            size: SIZE as u32,
            timestamp,
            path: "C:\\app\\pets.exe",
            pdb: None,
        };
        let bytes = dump(
            &[module],
            &[
                (HEAP, &object()),
                (TEXT, b"good girl\0"),
                (LIVE + 0x1000, code),
                (LIVE + 0x2000, &live),
            ],
            true,
        );
        let path = scratch.0.join("pets.dmp");
        std::fs::write(&path, bytes).unwrap();
        Self {
            scratch,
            binary_id,
            path,
        }
    }

    /// Write a zero word over live memory in the dump.
    fn clear(&mut self, live: u64) {
        let mut bytes = std::fs::read(&self.path).unwrap();
        let word = Snapshot::open(&self.path).unwrap().read(live, 8).unwrap();
        let at = bytes.windows(8).position(|bytes| bytes == word).unwrap();
        bytes[at..at + 8].fill(0);
        std::fs::write(&self.path, bytes).unwrap();
    }

    fn ask(
        &self,
        base: Option<u64>,
        question: impl Fn(&Session<'_>, &Input<'_>) -> Result<Value>,
    ) -> Value {
        let root = &self.scratch.0;
        let open = || {
            let stored = crate::store::open_snapshot(root, &self.binary_id)?;
            let image = Image::open(&stored)?;
            Ok((stored, OpenedImage::Image(Box::new(image))))
        };
        let mut session = Session::new(root, &self.binary_id, &open);
        session.budget = Budget::unbounded();
        let snapshot = Snapshot::open(&self.path).unwrap();
        let input = Input {
            path: &self.path,
            snapshot: &snapshot,
            base,
        };
        question(&session, &input).unwrap()
    }

    fn read(&self, place: &str, shape: Shape) -> Value {
        let place = Place::parse(place).unwrap();
        self.ask(None, |session, input| read(session, input, &place, &shape))
    }

    fn calls(&self, place: &str) -> Value {
        let place = Place::parse(place).unwrap();
        self.ask(None, |session, input| calls(session, input, &place))
    }
}

#[test]
fn a_variable_shows_the_object_it_led_to() {
    let rig = Rig::new("snapshot-object", &code(), 0);
    let shape = Shape {
        depth: 2,
        ..Shape::default()
    };
    let answer = rig.read("0x140002008", shape);
    assert_eq!(answer["status"], "complete", "{answer}");
    assert_eq!(answer["module"]["name"], "pets.exe");
    assert_eq!(answer["module"]["code"]["changed_bytes"], 0);
    let to = &answer["words"][0]["to"];
    assert_eq!(
        (&to["kind"], &to["class"]),
        (&json!("object"), &json!("Dog"))
    );
    assert_eq!(to["live_address"], "0x50000000");
    let words = to["words"].as_array().unwrap();
    assert_eq!(words[0]["to"]["kind"], "vtable");
    assert_eq!(words[0]["to"]["address"], "0x140002098");
    assert_eq!(words[2]["text"], "Rex");
    // The object leads to itself: it is named, and not shown again.
    assert_eq!(words[4]["to"]["class"], "Dog");
    assert!(words[4]["to"].get("words").is_none());
    assert_eq!(words[5]["to"]["text"], "good girl");
    // The same object, asked for by its own address.
    let object = rig.read("live:0x50000000", Shape::default());
    assert_eq!(object["words"][0]["to"]["class"], "Dog", "{object}");
    assert!(object.get("at").is_none());
}

#[test]
fn a_struct_shows_its_fields() {
    use crate::types::tools::{Define, define};

    let rig = Rig::new("snapshot-fields", &code(), 0);
    let types = Define {
        c: "enum mood { calm = 0, keen = 0x786552 }; \
            typedef struct dog { void **table; int age; float weight; char name[16]; \
            struct dog *next; const char *text; } dog_t; \
            struct tail { enum mood mood; unsigned low : 3; int gone[64]; };"
            .to_owned(),
        pack: None,
        replace: false,
        check: false,
    };
    let writer = crate::annotations::tools::Writer {
        by: crate::annotations::Source::User,
        author: None,
        expected_revision: None,
    };
    let defined = rig.ask(None, |session, _| define(session, &types, &writer));
    assert_eq!(defined["status"], "applied", "{defined}");
    let typed = |name: &str, place: &str| {
        let shape = Shape {
            type_name: Some(name.to_owned()),
            ..Shape::default()
        };
        rig.read(place, shape)
    };
    for name in ["dog_t", "dog", "struct dog"] {
        let answer = typed(name, "live:0x50000000");
        assert_eq!(answer["status"], "complete", "{answer}");
        let fields = &answer["fields"];
        assert_eq!(fields[0]["to"]["class"], "Dog", "{answer}");
        assert_eq!(
            (&fields[1]["name"], &fields[1]["decimal"]),
            (&json!("age"), &json!(3))
        );
        assert_eq!(fields[2]["float"], 12.25);
        assert_eq!(
            (&fields[3]["offset"], &fields[3]["text"]),
            (&json!("0x10"), &json!("Rex"))
        );
        assert_eq!(fields[4]["to"]["class"], "Dog");
        assert_eq!(fields[5]["to"]["text"], "good girl");
    }
    // From the name on: the last field lies behind what the dump holds.
    let answer = typed("tail", "live:0x50000010");
    assert_eq!(answer["status"], "partial", "{answer}");
    assert_eq!(answer["fields"][0]["enumerator"], "keen");
    assert_eq!(answer["fields"][1]["decimal"], 0);
    assert_eq!(answer["fields"][2]["absent"], true);
    assert_eq!(typed("cat", "live:0x50000000")["status"], "not_found");
}

#[test]
fn a_call_through_memory_is_followed_to_its_function() {
    let rig = Rig::new("snapshot-calls", &code(), 0);
    let answer = rig.calls("0x140001040");
    assert_eq!(answer["resolved"], 1, "{answer}");
    let call = &answer["calls"][0];
    assert_eq!(call["address"], "0x140001044");
    let target = &call["target"];
    let address = |target: &Value| match target["kind"].as_str() {
        Some("function") => target["function"]["address"].clone(),
        _ => target["address"].clone(),
    };
    assert_eq!(address(target), "0x140001020");
    assert_eq!(call["through"][0]["address"], "0x140002000");
    // Through the variable, the object and the vtable.
    let answer = rig.calls("0x140001060");
    let call = &answer["calls"][0];
    assert_eq!(address(&call["target"]), "0x140001030", "{answer}");
    let through = call["through"].as_array().unwrap();
    assert_eq!(through.len(), 3);
    assert_eq!(through[0]["address"], "0x140002008");
    assert_eq!(through[1]["live_address"], "0x50000000");
    assert_eq!(through[2]["address"], "0x1400020a0");
    // Nothing had set the variable yet.
    let mut unset = Rig::new("snapshot-unset", &code(), 0);
    unset.clear(LIVE + SLOT);
    let answer = unset.calls("0x140001040");
    assert_eq!(
        (&answer["resolved"], &answer["not_set"]),
        (&json!(0), &json!(1))
    );
    assert!(answer["calls"][0].get("target").is_none(), "{answer}");
    // An argument is not in the dump.
    let answer = rig.calls("0x140001080");
    assert_eq!(
        (&answer["resolved"], &answer["total"]),
        (&json!(0), &json!(1))
    );
    assert!(answer["calls"][0]["unresolved"].is_string(), "{answer}");
}

#[test]
fn the_objects_of_a_class_are_found() {
    let rig = Rig::new("snapshot-objects", &code(), 0);
    let search = |class: Option<&str>, query: Option<&str>, offset| {
        let search = Search {
            class: class.map(str::to_owned),
            query: query.map(str::to_owned),
            offset,
            limit: 1,
        };
        rig.ask(None, |session, input| objects(session, input, &search))
    };
    let all = search(None, None, 0);
    assert_eq!(all["status"], "complete", "{all}");
    assert_eq!(all["total"], 1);
    let row = &all["classes"][0];
    assert_eq!((&row["class"], &row["objects"]), (&json!("Dog"), &json!(1)));
    assert_eq!(row["vtable"], "0x140002098");
    assert_eq!(search(None, Some("DOG"), 0)["total"], 1);
    assert_eq!(search(None, Some("cat"), 0)["total"], 0);
    // By name, and by the address of the vtable.
    for class in ["Dog", "0x140002098"] {
        let dogs = search(Some(class), None, 0);
        assert_eq!(dogs["total"], 1, "{dogs}");
        assert_eq!(dogs["objects"][0]["live_address"], "0x50000000");
        assert!(dogs.get("next_offset").is_none());
        assert_eq!(search(Some(class), None, 1)["objects"], json!([]));
    }
    let none = search(Some("Do"), None, 0);
    assert_eq!(none["status"], "not_found");
    assert_eq!(none["similar"], json!(["Dog"]));
}

/// Without RTTI the constructor, which writes the vtable's address into the
/// object, shows the class. It has no name.
#[test]
fn the_objects_of_a_class_without_a_name_are_found_by_its_vtable() {
    let mut code = code();
    // entry: the first call goes to the constructor in place of call_slot:
    // lea rax, [vtable]; mov [rcx], rax; ret.
    let constructor = code.len();
    code[5] = constructor as u8 - 9;
    let next = 0x1000 + constructor as u64 + 7;
    code.extend([0x48, 0x8d, 0x05]);
    code.extend(((VTABLE - next) as u32).to_le_bytes());
    code.extend([0x48, 0x89, 0x01, 0xc3]);
    let rig = Rig::of("snapshot-nameless", &code, &code, 0, |data| {
        data[0x90..0x98].fill(0);
    });
    let search = |class: Option<&str>| {
        let search = Search {
            class: class.map(str::to_owned),
            limit: 10,
            ..Search::default()
        };
        rig.ask(None, |session, input| objects(session, input, &search))
    };
    let all = search(None);
    assert_eq!(all["total"], 1, "{all}");
    assert_eq!(all["classes"][0]["vtable"], "0x140002098");
    assert!(all["classes"][0].get("class").is_none());
    let found = search(Some("0x140002098"));
    assert_eq!(found["vtable"], "0x140002098", "{found}");
    assert_eq!(found["objects"][0]["live_address"], "0x50000000");
    assert_eq!(search(Some("0x140002000"))["status"], "not_found");
}

#[test]
fn memory_that_was_not_saved_is_absent() {
    let rig = Rig::new("snapshot-absent", &code(), 0);
    let shape = Shape {
        words: 4,
        ..Shape::default()
    };
    // The section ends 0xb0 bytes in.
    let answer = rig.read("0x1400020a0", shape);
    assert_eq!(answer["status"], "partial", "{answer}");
    assert_eq!(answer["words"].as_array().unwrap().len(), 2);
    assert!(answer["absent"].is_string());
    let nothing = rig.read("live:0x60000000", Shape::default());
    assert_eq!(nothing["status"], "partial");
    assert_eq!(nothing["words"], json!([]));
}

#[test]
fn another_build_and_an_address_outside_are_refused() {
    let other = Rig::new("snapshot-build", &code(), 7);
    let answer = other.read("0x140002008", Shape::default());
    assert_eq!(answer["status"], "not_found", "{answer}");
    assert!(answer.get("words").is_none());
    let rig = Rig::new("snapshot-outside", &code(), 0);
    let answer = rig.read("0x50000000", Shape::default());
    assert_eq!(answer["status"], "not_found");
    assert!(
        answer["message"]
            .as_str()
            .unwrap()
            .contains("live:0x50000000")
    );
}

/// The code says which address is the module's where no list has it, and shows
/// what the process changed.
#[test]
fn code_is_compared_with_the_file() {
    let mut patched = code();
    patched[0x20] = 0xe9;
    let rig = Rig::new("snapshot-patched", &patched, 0);
    let answer = rig.read("0x140002008", Shape::default());
    let check = &answer["module"]["code"];
    assert_eq!(check["changed_bytes"], 1, "{answer}");
    assert_eq!(check["changed_at"], json!(["0x140001020"]));
    let place = Place::File(FILE + PET);
    let shape = Shape::default();
    let at = |base| {
        rig.ask(Some(base), |session, input| {
            read(session, input, &place, &shape)
        })
    };
    assert_eq!(at(LIVE)["words"][0]["to"]["class"], "Dog");
    assert_eq!(at(LIVE)["module"]["found_by"], json!(["given"]));
    assert_eq!(at(LIVE + 0x1000)["status"], "not_found");
    assert_eq!(at(HEAP)["status"], "not_found");
}

/// An address in the code moves with the module, and is no change.
#[test]
fn an_address_the_loader_moved_is_no_changed_code() {
    let word = |value: u64| [&[0x90; 3][..], &value.to_le_bytes(), &[0x90; 5]].concat();
    let slide = LIVE - FILE;
    let compare = |live: &[u8]| {
        let mut check = CodeCheck::default();
        compare_code(&mut check, 0x1000, &word(FILE + SLOT), live, slide);
        check
    };
    assert_eq!(compare(&word(LIVE + SLOT)).changed, 0);
    let other = compare(&word(LIVE + SLOT + 1));
    assert_ne!(other.changed, 0);
    assert_eq!(other.places.len(), 1);
    // The dump ends early.
    assert_eq!(compare(&word(LIVE + SLOT)[..11]).absent, 5);
}

#[test]
fn text_and_numbers_are_told_apart() {
    assert_eq!(ascii(b"abcd\0", 4).as_deref(), Some("abcd"));
    assert_eq!(ascii(b"abc\0", 4), None);
    assert_eq!(ascii(b"abcd", 4), None);
    assert_eq!(utf16(b"a\0b\0c\0d\0\0\0", 4).as_deref(), Some("abcd"));
    assert_eq!(utf16(b"a\0b\0c\0d\0", 4), None);
    assert_eq!(signed(&[0xf9, 0xff, 0xff, 0xff]), -7);
    assert_eq!(signed(&[0xff]), -1);
    assert_eq!(number(&[1, 2]), 0x201);
}

#[test]
fn the_modules_of_a_dump_are_listed() {
    let rig = Rig::new("snapshot-info", &code(), 0);
    let snapshot = Snapshot::open(&rig.path).unwrap();
    let all = info(&rig.path, &snapshot, None);
    assert_eq!(all["modules"][0]["name"], "pets.exe", "{all}");
    assert_eq!(all["snapshot"]["architecture"], "x86_64");
    assert_eq!(info(&rig.path, &snapshot, Some("PETS"))["modules_total"], 1);
    assert_eq!(info(&rig.path, &snapshot, Some("cats"))["modules_total"], 0);
}
