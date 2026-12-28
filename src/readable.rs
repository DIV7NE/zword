//! The readable text of one `decompile` answer.
//!
//! Stored pseudocode is never rewritten. An answer that asks for readable
//! text gets [`readable_floats`] and, on every line that is not a comment:
//!
//! - `&g_180123450` prints as `&CFoo::vftable /* 0x180123450 */` when RTTI
//!   or a symbol says it is the table of `CFoo`.
//! - `f(a) /* arguments inferred */` prints as `f(a)`. The answer's note says
//!   so, and `/*?*/` keeps marking a single doubtful argument.
//! - `*(uint8_t*)(p + 2 /* 8 bytes */)` prints as `*(uint8_t*)((char*)p + 8)`.
//! - `*(uint64_t*)(rsp - 0x18)` prints as `local_18`, and its address as
//!   `&local_18`: `rsp` is the value at entry. A slot that another access
//!   overlaps keeps the cast and the offset ([`Frame`]).
//! - `x = x + n;` prints as `x += n;`, and as `x++;` for 1.
//!
//! Lines are never added or removed.

use std::{
    collections::{BTreeMap, BTreeSet},
    sync::Arc,
};

use serde_json::{Value, json};

use crate::{
    classes::{ClassModel, tools},
    onecall::Session,
    readable_floats::{self, is_unit, name_at, name_before},
};

const INFERRED: &str = " /* arguments inferred */";
const NOTE: &str = "Text shortened for reading. Call arguments are inferred unless a prototype \
    is shown, and /*?*/ marks a doubtful one. Class names come from RTTI. readable false shows \
    the stored text.";

/// Rewrite the pseudocode text of a `decompile` answer. An answer of line
/// records is left as it is.
pub fn apply(session: &Session<'_>, answer: &mut Value) {
    if !answer["pseudocode"].is_string() {
        return;
    }
    readable_floats::apply(session, answer);
    let floats = answer["readable_floats"].take();
    if let Some(answer) = answer.as_object_mut() {
        answer.remove("readable_floats");
    }
    let text = answer["pseudocode"].as_str().unwrap_or_default();
    let model = (text.contains("&g_") || text.contains("vtable_"))
        .then(|| tools::prepared(session, false).ok()?.ok())
        .flatten()
        .map(|(_, model)| model);
    let shown = rewrite(text, &|address| table_name(model.as_ref()?, address));
    let changed = shown != text;
    if changed {
        answer["pseudocode"] = json!(shown);
    }
    let floats_changed = floats["rewritten"].as_u64().unwrap_or(0) > 0;
    if changed || floats_changed {
        answer["readable"] = json!({ "note": NOTE });
        if floats_changed {
            answer["readable"]["floats"] = floats["note"].clone();
        }
    }
}

/// The class of the vtable at `address`, when the image names it, and the
/// offset of the subobject the table serves.
fn table_name(model: &Arc<ClassModel>, address: u64) -> Option<(String, i64)> {
    let table = &model.vtables[*model.by_address.get(&address)?];
    let class = &model.classes[table.class?];
    (!table.source.inferred() && !class.source.inferred())
        .then(|| (class.name.clone(), table.offset))
}

type Tables<'a> = &'a dyn Fn(u64) -> Option<(String, i64)>;

fn rewrite(text: &str, table: Tables<'_>) -> String {
    let frame = Frame::read(text);
    let mut out = String::with_capacity(text.len());
    for line in text.split_inclusive('\n') {
        let body = line.trim_end_matches(['\r', '\n']);
        let named = frame.shown(body);
        let body_shown = named.as_deref().unwrap_or(body);
        if body.trim_start().starts_with("//") {
            out.push_str(&slot_of_table(body, table));
        } else {
            out.push_str(&compound(&spans(body_shown, table)));
            out.push_str(&frame.declared(body));
        }
        out.push_str(&line[body.len()..]);
    }
    out
}

/// `vtable_180123450::vfunc_3` with the name of the class.
fn slot_of_table(line: &str, table: Tables<'_>) -> String {
    const TABLE: &str = "vtable_";
    let named = line.find(TABLE).and_then(|start| {
        let name = name_at(&line[start..]);
        let address = u64::from_str_radix(&name[TABLE.len()..], 16).ok()?;
        let rest = &line[start + name.len()..];
        let (class, 0) = table(address)? else {
            return None;
        };
        rest.starts_with("::")
            .then(|| format!("{}{class}{rest}", &line[..start]))
    });
    named.unwrap_or_else(|| line.to_owned())
}

/// One `rsp - 0x18` of a line.
struct Place {
    /// Its bytes in the line. A load or store includes `*(T*)(` and `)`.
    range: std::ops::Range<usize>,
    offset: i64,
    /// The type and size it is read or written as; `None` for the address.
    access: Option<(String, i64)>,
}

impl Place {
    fn around<'a>(&self, line: &'a str) -> (&'a str, &'a str) {
        (&line[..self.range.start], &line[self.range.end..])
    }
}

/// The stack slots a text spells as offsets from `rsp`.
#[derive(Default)]
struct Frame {
    /// The first byte of each group of overlapping accesses, with its end
    /// and the type its own first byte is accessed as.
    slots: BTreeMap<i64, (i64, Option<String>)>,
}

impl Frame {
    fn read(text: &str) -> Self {
        // A text that sets `rsp` does not mean one place by one offset.
        if text.contains("rsp = ") || !text.contains("rsp ") {
            return Self::default();
        }
        let mut accesses: BTreeMap<(i64, i64), BTreeMap<String, usize>> = BTreeMap::new();
        let mut addresses = BTreeSet::new();
        for line in text.lines() {
            for place in places(line) {
                match place.access {
                    Some((ty, size)) => {
                        *accesses
                            .entry((place.offset, size))
                            .or_default()
                            .entry(ty)
                            .or_default() += 1;
                    }
                    None => {
                        let (before, after) = place.around(line);
                        if !is_argument(before, after) && !is_operand(before, after) {
                            continue;
                        }
                        addresses.insert(place.offset);
                    }
                }
            }
        }
        let mut slots: BTreeMap<i64, (i64, Option<String>)> = BTreeMap::new();
        for (&(offset, size), types) in &accesses {
            let common = types
                .iter()
                .max_by_key(|(_, count)| **count)
                .map(|(ty, _)| ty.clone());
            match slots.last_entry() {
                Some(mut group) if offset < group.get().0 => {
                    let same = *group.key() == offset;
                    let (end, ty) = group.get_mut();
                    // The widest access at the first byte names the type.
                    if same && offset + size > *end {
                        *ty = common;
                    }
                    *end = (*end).max(offset + size);
                }
                _ => {
                    slots.insert(offset, (offset + size, common));
                }
            }
        }
        for offset in addresses {
            let inside = slots
                .range(..=offset)
                .next_back()
                .is_some_and(|(_, (end, _))| offset < *end);
            if !inside {
                slots.insert(offset, (offset + 1, None));
            }
        }
        // The decompiler's own names stay its own.
        slots.retain(|&offset, _| {
            let name = slot_name(offset);
            !text
                .match_indices(&name)
                .any(|(at, _)| name_before(&text[..at]).is_empty() && name_at(&text[at..]) == name)
        });
        Self { slots }
    }

    fn shown(&self, line: &str) -> Option<String> {
        if self.slots.is_empty() || line.trim_start().starts_with("//") {
            return None;
        }
        let mut out = String::with_capacity(line.len());
        let mut last = 0;
        for place in places(line) {
            let Some((&start, (end, ty))) = self.slots.range(..=place.offset).next_back() else {
                continue;
            };
            if place.offset >= *end {
                continue;
            }
            let name = slot_name(start);
            let inner = place.offset - start;
            let address = if inner == 0 {
                format!("&{name}")
            } else {
                format!("(char*)&{name} + {inner:#x}")
            };
            let (before, after) = place.around(line);
            let shown = match &place.access {
                Some((read, _)) if inner == 0 && Some(read) == ty.as_ref() => name,
                Some((read, _)) if inner == 0 => format!("*({read}*){address}"),
                Some((read, _)) => format!("*({read}*)({address})"),
                None if is_argument(before, after) => address,
                None if is_operand(before, after) && inner == 0 => format!("(uint64_t){address}"),
                None if is_operand(before, after) => format!("(uint64_t)({address})"),
                None => continue,
            };
            out.push_str(&line[last..place.range.start]);
            out.push_str(&shown);
            last = place.range.end;
        }
        out.push_str(&line[last..]);
        Some(out)
    }

    /// The slots with their types, behind the line that opens the function.
    fn declared(&self, line: &str) -> String {
        let opens = !line.starts_with([' ', '}', '/', '#'])
            && !line.starts_with("struct s_")
            && line.ends_with(") {");
        if self.slots.is_empty() || !opens {
            return String::new();
        }
        let slots: Vec<_> = self
            .slots
            .iter()
            .map(|(&offset, (_, ty))| match ty {
                Some(ty) if ty.ends_with('*') => format!("{ty}{}", slot_name(offset)),
                Some(ty) => format!("{ty} {}", slot_name(offset)),
                None => slot_name(offset),
            })
            .collect();
        format!(" // stack: {}", slots.join(", "))
    }
}

/// The name the decompiler gives a stack object at this offset.
fn slot_name(offset: i64) -> String {
    if offset < 0 {
        format!("local_{:x}", offset.unsigned_abs())
    } else {
        format!("local_res{offset:x}")
    }
}

/// Every `rsp - 0x18` outside quotes and comments, in order.
fn places(line: &str) -> Vec<Place> {
    const BASE: &str = "rsp ";
    let mut found = Vec::new();
    for (at, byte, _) in readable_floats::code(line) {
        let rest = &line[at..];
        if byte != b'r' || !rest.starts_with(BASE) || !name_before(&line[..at]).is_empty() {
            continue;
        }
        let (sign, digits) = match rest[BASE.len()..].split_at_checked(2) {
            Some(("- ", digits)) => (-1, name_at(digits)),
            Some(("+ ", digits)) => (1, name_at(digits)),
            _ => continue,
        };
        let value = match digits.strip_prefix("0x") {
            Some(digits) => i64::from_str_radix(digits, 16),
            None => digits.parse(),
        };
        let Ok(value) = value else {
            continue;
        };
        let end = at + BASE.len() + 2 + digits.len();
        let access = line[..at].strip_suffix("*)(").and_then(|before| {
            let open = before.rfind('(')?;
            let ty = &before[open + 1..];
            // A product has a space behind its `*`.
            let start = before[..open].strip_suffix('*')?.len();
            line[end..].starts_with(')').then_some(())?;
            Some((start, ty, size_of(ty)?))
        });
        found.push(match access {
            Some((start, ty, size)) => Place {
                range: start..end + 1,
                offset: sign * value,
                access: Some((ty.to_owned(), size)),
            },
            None => Place {
                range: at..end,
                offset: sign * value,
                access: None,
            },
        });
    }
    found
}

/// The size of a type a load or store names.
fn size_of(ty: &str) -> Option<i64> {
    if ty.ends_with('*') {
        return Some(8);
    }
    Some(match ty {
        "uint8_t" | "int8_t" => 1,
        "uint16_t" | "int16_t" => 2,
        "uint32_t" | "int32_t" | "float" => 4,
        "uint64_t" | "int64_t" | "double" => 8,
        "uint128_t" => 16,
        _ => return None,
    })
}

/// Whether what stands between is a whole argument of a call or a cast.
fn is_argument(before: &str, after: &str) -> bool {
    let before = before.strip_suffix("/*?*/ ").unwrap_or(before);
    let first = before.strip_suffix('(').is_some_and(|callee| {
        callee.ends_with(')') || {
            let name = name_before(callee);
            !name.is_empty() && !matches!(name, "if" | "while" | "for" | "switch" | "return")
        }
    });
    (first || before.ends_with(", ")) && after.starts_with([')', ',']) && !after.starts_with(")[")
}

/// Whether what stands between is a whole value.
fn is_operand(before: &str, after: &str) -> bool {
    [" = ", " ? ", " : ", "return ", "("]
        .iter()
        .any(|ahead| before.ends_with(ahead))
        && [";", " :", ")"]
            .iter()
            .any(|behind| after.starts_with(behind))
}

/// The replacements inside a line. Text in quotes stays.
fn spans(line: &str, table: Tables<'_>) -> String {
    let bytes = line.as_bytes();
    let mut out = String::with_capacity(line.len());
    let (mut at, mut last) = (0, 0);
    while at < bytes.len() {
        let rest = &line[at..];
        if bytes[at] == b'"' || bytes[at] == b'\'' {
            at = quoted_end(bytes, at);
            continue;
        }
        let replaced = if rest.starts_with(INFERRED) {
            Some((at, INFERRED.len(), String::new()))
        } else if rest.starts_with("&g_") {
            named_table(rest, table).map(|(length, shown)| (at, length, shown))
        } else if rest.starts_with(" /* ") {
            let tail = &line[last..at];
            byte_offset(tail, rest).map(|(back, length, shown)| (at - back, back + length, shown))
        } else {
            None
        };
        if let Some((start, length, shown)) = replaced {
            out.push_str(&line[last..start]);
            out.push_str(&shown);
            at = start + length;
            last = at;
        } else if let Some(comment) = rest.strip_prefix("/*") {
            at += comment.find("*/").map_or(rest.len(), |end| end + 4);
        } else {
            at += rest.chars().next().map_or(1, char::len_utf8);
        }
    }
    out.push_str(&line[last..]);
    out
}

fn quoted_end(bytes: &[u8], start: usize) -> usize {
    let mut at = start + 1;
    while at < bytes.len() && bytes[at] != bytes[start] {
        at += 1 + usize::from(bytes[at] == b'\\');
    }
    // A quote that does not end is a mark, not a literal.
    if at < bytes.len() { at + 1 } else { start + 1 }
}

fn named_table(rest: &str, table: Tables<'_>) -> Option<(usize, String)> {
    let name = name_at(&rest[1..]);
    let address = u64::from_str_radix(name.strip_prefix("g_")?, 16).ok()?;
    let (class, offset) = table(address)?;
    let place = match offset {
        0 => String::new(),
        offset => format!(" for +{offset:#x}"),
    };
    let shown = format!("&{class}::vftable /* {address:#x}{place} */");
    Some((1 + name.len(), shown))
}

/// `p + 2 /* 8 bytes */` at the end of `ahead` and the start of `rest`, as
/// an argument or in parentheses of its own: how much of `ahead` it takes,
/// how much of `rest`, and the same address from a byte pointer.
fn byte_offset(ahead: &str, rest: &str) -> Option<(usize, usize, String)> {
    let end = rest.find(" bytes */")?;
    let count = &rest[" /* ".len()..end];
    let length = end + " bytes */".len();
    let digits = count.strip_prefix("0x").unwrap_or(count);
    if digits.is_empty()
        || !digits.bytes().all(|byte| byte.is_ascii_hexdigit())
        || !rest[length..].starts_with([')', ','])
    {
        return None;
    }
    let (ahead, step) = ahead.rsplit_once(' ')?;
    let (ahead, sign) = ahead.rsplit_once(' ')?;
    if !matches!(sign, "+" | "-") || step.is_empty() || name_at(step) != step {
        return None;
    }
    let pointer = name_before(ahead);
    let before = &ahead[..ahead.len() - pointer.len()];
    if pointer.is_empty()
        || pointer.starts_with(|first: char| first.is_ascii_digit())
        || !before.ends_with([' ', '('])
        || before.ends_with(' ') && !before.ends_with(", ")
    {
        return None;
    }
    let taken = pointer.len() + 1 + sign.len() + 1 + step.len();
    Some((taken, length, format!("(char*){pointer} {sign} {count}")))
}

/// `x = x + n;` as `x += n;`, also as the statement of an `if`.
fn compound(line: &str) -> String {
    let start = statement(line);
    let shown = line[start..].strip_suffix(';').and_then(|statement| {
        let (target, value) = statement.split_once(" = ")?;
        let rest = value.strip_prefix(target)?.strip_prefix(' ')?;
        let (operator, operand) = rest.split_once(' ')?;
        let known = matches!(
            operator,
            "+" | "-" | "*" | "/" | "%" | "&" | "|" | "^" | "<<" | ">>"
        );
        // A declaration has no value to read, and a target that calls or
        // steps would do it once instead of twice.
        if !known || !is_unit(operand) || !steady(target) {
            return None;
        }
        Some(match (operator, operand) {
            ("+", "1") => format!("{target}++;"),
            ("-", "1") => format!("{target}--;"),
            _ => format!("{target} {operator}= {operand};"),
        })
    });
    match shown {
        Some(shown) => format!("{}{shown}", &line[..start]),
        None => line.to_owned(),
    }
}

/// Where the statement of a line starts, after an `if (..) ` in front.
fn statement(line: &str) -> usize {
    let start = line.len() - line.trim_start().len();
    if !line[start..].starts_with("if (") {
        return start;
    }
    let mut depth = 0_usize;
    let mut at = start;
    let bytes = line.as_bytes();
    while at < bytes.len() {
        match bytes[at] {
            b'"' | b'\'' => {
                at = quoted_end(bytes, at);
                continue;
            }
            b'(' => depth += 1,
            b')' => {
                depth -= 1;
                if depth == 0 {
                    return if line[at..].starts_with(") ") {
                        at + 2
                    } else {
                        start
                    };
                }
            }
            _ => {}
        }
        at += 1;
    }
    start
}

/// Whether evaluating `target` once or twice is the same: a name, or a
/// place in memory that calls nothing.
fn steady(target: &str) -> bool {
    let called = target.match_indices('(').any(|(at, _)| {
        let name = name_before(&target[..at]);
        !name.is_empty()
    });
    is_unit(target) && !called && !target.contains("++") && !target.contains("--")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn shown(line: &str) -> String {
        rewrite(line, &|address| match address {
            0x1000 => Some(("CFoo<int>".to_owned(), 0)),
            0x1040 => Some(("CFoo<int>".to_owned(), 0x10)),
            _ => None,
        })
    }

    #[test]
    fn a_class_table_prints_its_class() {
        for (line, expected) in [
            (
                "    v1->field_0 = (uint64_t)&g_1000;",
                "    v1->field_0 = (uint64_t)&CFoo<int>::vftable /* 0x1000 */;",
            ),
            (
                "    f(&g_1040, &g_2000, g_1000);",
                "    f(&CFoo<int>::vftable /* 0x1040 for +0x10 */, &g_2000, g_1000);",
            ),
            (
                "// name: vtable_1000::vfunc_3 (inferred)",
                "// name: CFoo<int>::vfunc_3 (inferred)",
            ),
            (
                "// name: vtable_1040::vfunc_3 (inferred)",
                "// name: vtable_1040::vfunc_3 (inferred)",
            ),
            ("    puts(\"&g_1000\");", "    puts(\"&g_1000\");"),
        ] {
            assert_eq!(shown(line), expected);
        }
    }

    #[test]
    fn the_mark_of_inferred_arguments_is_left_out_of_code_only() {
        assert_eq!(
            shown(
                "    v1 = f(g(a) /* arguments inferred */, /*?*/ b) /* arguments inferred */;\r\n"
            ),
            "    v1 = f(g(a), /*?*/ b);\r\n"
        );
        let text = "    puts(\"f() /* arguments inferred */\");";
        assert_eq!(shown(text), text);
    }

    #[test]
    fn an_offset_in_other_units_counts_bytes() {
        for (line, expected) in [
            (
                "    v1 = *(uint8_t*)(rcx + 2 /* 8 bytes */);",
                "    v1 = *(uint8_t*)((char*)rcx + 8);",
            ),
            (
                "    f(rcx + 0x1e6 /* 0x798 bytes */, v1 - 1 /* 4 bytes */);",
                "    f((char*)rcx + 0x798, (char*)v1 - 4);",
            ),
        ] {
            assert_eq!(shown(line), expected);
        }
        // Another term would count in other units, a typed variable would
        // get another type, and a cast is part of the pointer.
        for line in [
            "    f(rcx + 2 /* 8 bytes */ + v3);",
            "    uint32_t *v1 = rcx + 2 /* 8 bytes */;",
            "    f((uint32_t *)rcx + 2 /* 8 bytes */);",
            "    f(rcx->p + 2 /* 8 bytes */);",
            "    f(a * b + 2 /* 8 bytes */);",
        ] {
            assert_eq!(shown(line), line);
        }
    }

    #[test]
    fn a_stack_slot_gets_a_name_where_nothing_overlaps_it() {
        let text = "\
uint64_t f(uint64_t rcx) {
    *(uint64_t*)(rsp - 0x18) = 1;
    *(uint8_t **)(rsp - 0x10) = \"rsp - 0x10\";
    f(rcx, rsp - 0x18, /*?*/ rsp + 0x10);
    v1 = *(uint32_t*)(rsp - 0x18) + v2 * *(uint32_t*)(rsp - 0x14);
    v3 = v4 ? rsp - 0x10 : 0;
    v5 = rsp - 0x40 + v3;
    return ((uint64_t *)(rsp - 0x10))[1];
}
";
        assert_eq!(
            shown(text),
            "\
uint64_t f(uint64_t rcx) { // stack: uint64_t local_18, uint8_t *local_10, local_res10
    local_18 = 1;
    local_10 = \"rsp - 0x10\";
    f(rcx, &local_18, /*?*/ &local_res10);
    v1 = *(uint32_t*)&local_18 + v2 * *(uint32_t*)((char*)&local_18 + 0x4);
    v3 = v4 ? (uint64_t)&local_10 : 0;
    v5 = rsp - 0x40 + v3;
    return ((uint64_t *)(&local_10))[1];
}
"
        );
        // Another meaning of rsp, and a name the text has already.
        for text in [
            "    rsp = rcx;\n    *(uint64_t*)(rsp - 0x18) = 1;\n",
            "    struct s local_18;\n    *(uint64_t*)(rsp - 0x18) = 1;\n",
        ] {
            assert_eq!(shown(text), text);
        }
    }

    #[test]
    fn a_value_combined_with_itself_prints_the_short_assignment() {
        for (line, expected) in [
            ("    v1 = v1 + 1;", "    v1++;"),
            ("    v1 = v1 - 1;", "    v1--;"),
            ("    v1 = v1 >> 7;", "    v1 >>= 7;"),
            ("    *v7 = *v7 | 0x80;", "    *v7 |= 0x80;"),
            (
                "    if (f(v1) != 0) rcx[4] = rcx[4] | (v2 & 3);",
                "    if (f(v1) != 0) rcx[4] |= (v2 & 3);",
            ),
            (
                "    *(uint32_t*)(rcx + 2 /* 8 bytes */) = *(uint32_t*)(rcx + 2 /* 8 bytes */) | 1;",
                "    *(uint32_t*)((char*)rcx + 8) |= 1;",
            ),
        ] {
            assert_eq!(shown(line), expected);
        }
        for line in [
            "    v1 = v1 - v2 + 3;",
            "    v1 = v10 + 1;",
            "    uint32_t v1 = v1 + 1;",
            "    *f(a) = *f(a) + 1;",
            "    v1 = v1 == 1;",
            "    for (v1 = v1 + 1; v2; ) f();",
        ] {
            assert_eq!(shown(line), line);
        }
    }
}
