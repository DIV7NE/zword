//! The request of `read_snapshot`. The work is `zword::onecall::snapshot`.

use anyhow::{Result, bail, ensure};
use rmcp::schemars::{self, JsonSchema};
use serde::Deserialize;
use zword::onecall::debugger::parse_hex;
use zword::onecall::snapshot::{DEFAULT_OBJECTS, Place, Search, Shape};

use super::BinaryRef;

#[derive(Deserialize, JsonSchema)]
pub(super) struct ReadSnapshotRequest {
    #[serde(flatten)]
    pub binary: BinaryRef,
    /// The Windows memory dump (.dmp) of a process that ran the binary, under
    /// the same path rules as path. It is read in place and never stored.
    pub snapshot: String,
    /// read (default): what the process held at place. calls: where the calls
    /// and jumps through pointers of the function at place went. objects: the
    /// C++ objects in memory, by class. info: the modules and the memory of
    /// the dump; takes no binary.
    pub action: Option<String>,
    /// A name, 0xADDRESS of the file, or live:0xADDRESS of the process (an
    /// object on the heap, as an earlier answer gave it).
    pub place: Option<String>,
    /// read: words of eight bytes, 1 (default) to 512.
    pub words: Option<usize>,
    /// read: show the fields of this struct or union (define_types,
    /// load_debug_info) in place of words.
    pub r#type: Option<String>,
    /// read: pointers to follow, 1 (default) to 4. 1 says what a pointer
    /// reaches, 2 shows what is there.
    pub depth: Option<usize>,
    /// 0xADDRESS of the binary's headers in the process, for a module that the
    /// process loaded by itself and no list has.
    pub base: Option<String>,
    /// objects: a class by name, or 0xADDRESS of its vtable. Lists its objects
    /// and those of derived classes. Without it, every class that has objects.
    pub class: Option<String>,
    /// info: only modules whose path contains this text. objects without
    /// class: only classes whose name does.
    pub query: Option<String>,
    /// objects: first row (next_offset of the answer before).
    pub offset: Option<usize>,
    /// objects: rows, 1 to 1000 (default 100).
    pub limit: Option<usize>,
}

/// One question to a dump.
#[derive(Debug)]
pub(super) enum Question {
    Info,
    Read(Place, Shape),
    Calls(Place),
    Objects(Search),
}

impl ReadSnapshotRequest {
    pub fn question(&self) -> Result<Question> {
        let place = || match &self.place {
            Some(place) => Place::parse(place),
            None => bail!("give place: a name, 0xADDRESS of the file, or live:0xADDRESS"),
        };
        let reads = self.words.is_some() || self.r#type.is_some() || self.depth.is_some();
        let action = self.action.as_deref().unwrap_or("read");
        ensure!(
            action == "objects"
                || self.class.is_none() && self.offset.is_none() && self.limit.is_none(),
            "class, offset and limit belong to action objects"
        );
        Ok(match action {
            "objects" => {
                ensure!(
                    self.place.is_none() && !reads,
                    "action objects takes class, query, offset and limit"
                );
                ensure!(
                    self.class.is_none() || self.query.is_none(),
                    "give class or query, not both"
                );
                Question::Objects(Search {
                    class: self.class.clone(),
                    query: self.query.clone(),
                    offset: self.offset.unwrap_or(0),
                    limit: self.limit.unwrap_or(DEFAULT_OBJECTS),
                })
            }
            "read" => {
                ensure!(
                    self.words.is_none() || self.r#type.is_none(),
                    "give words or type, not both"
                );
                let default = Shape::default();
                let shape = Shape {
                    words: self.words.unwrap_or(default.words),
                    type_name: self.r#type.clone(),
                    depth: self.depth.unwrap_or(default.depth),
                };
                Question::Read(place()?, shape)
            }
            "calls" => {
                ensure!(!reads, "words, type and depth belong to action read");
                Question::Calls(place()?)
            }
            "info" => {
                ensure!(
                    self.place.is_none() && !reads,
                    "action info takes snapshot and query alone"
                );
                Question::Info
            }
            other => bail!("action {other:?} is none of read, calls, objects and info"),
        })
    }

    pub fn base(&self) -> Result<Option<u64>> {
        self.base.as_deref().map(parse_hex).transpose()
    }
}
