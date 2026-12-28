//! Read-time spelling of x86 scalar floating-point arithmetic, for a
//! `decompile` that asks for it (`readable_floats`).
//!
//! Stored pseudocode is never rewritten: it prints an SSE instruction as an
//! intrinsic that names the MXCSR input and the whole XMM register. Here the
//! text of one answer shows the value of the register's low lane instead.
//! Lines are never added or removed.
//!
//! - `v3 = __x86_float_bits32_multiply__xmm6(mxcsr=mxcsr, xmm6=v1,
//!   src=*(uint32_t*)0x1000)` prints as `v3 = v1 * 0.45f /* 0x1000 */`: the
//!   four operations, the square root, MIN and MAX with their operand rule,
//!   and the conversions from a signed integer.
//! - A constant is read from a segment mapped without write access. Its
//!   address stays in a comment.
//! - An operand that is neither a register, a constant nor a load keeps its
//!   text in `zw_as_float` or `zw_as_double` (`include/zword.h`), because
//!   its bits are read as a number.
//! - `if (__x86_cond_a(v4))` prints as `if (v1 > 0.45f)` when `v4` is set just
//!   before it and nothing between changes what was compared. The line that
//!   set `v4` becomes a comment once every use of it does. The pair MSVC
//!   tests for equality (`p || ne`) is `!=`, which an unordered result also
//!   makes true.
//! - Elsewhere `__x86_cond_a(v4)` keeps its text and gets the comparison as a
//!   comment, with what an unordered result gives.
//!
//! A call with another MXCSR input or a visible exception flag keeps its
//! intrinsic.

use std::collections::{BTreeMap, BTreeSet};

use serde_json::{Value, json};

use crate::{image::Image, onecall::Session};

const CALL: &str = "__x86_float_bits";
const CONDITION: &str = "__x86_cond_";
/// The longest pair of operands MIN and MAX print twice.
const MAX_REPEATED: usize = 64;

const NOTE: &str = "XMM arithmetic is shown as the value of the register's low lane; other lanes \
    are not shown. Rounding follows MXCSR, and an integer conversion out of range gives the \
    sign bit alone. readable_floats false shows the exact intrinsics.";

/// Rewrite the pseudocode text of a `decompile` answer. An answer of line
/// records is left as it is.
pub fn apply(session: &Session<'_>, answer: &mut Value) {
    let Some(text) = answer["pseudocode"].as_str() else {
        return;
    };
    let constant = |address, bits| {
        let (_, image) = session.image().ok()?.as_ref().ok()?;
        read_only_bits(image, address, bits)
    };
    let (shown, count) = rewrite(text, &constant);
    if count > 0 {
        answer["pseudocode"] = json!(shown);
    }
    answer["readable_floats"] = json!({ "rewritten": count, "note": NOTE });
}

/// The `bits` stored at `address`, when no segment maps it writable.
fn read_only_bits(image: &Image, address: u64, bits: u16) -> Option<u64> {
    let size = usize::from(bits / 8);
    let (index, delta) = image
        .info
        .segments
        .iter()
        .enumerate()
        .find_map(|(index, segment)| {
            let delta = address.checked_sub(segment.address)?;
            (delta < segment.memory_size && !segment.writable).then_some((index, delta))
        })?;
    let bytes = image.read_data_chunk(index, delta, size).ok()?;
    let mut word = [0; 8];
    word[..size].copy_from_slice(bytes.get(..size)?);
    Some(u64::from_le_bytes(word))
}

fn rewrite(text: &str, constant: &dyn Fn(u64, u16) -> Option<u64>) -> (String, usize) {
    if !text.contains(CALL) {
        return (text.to_owned(), 0);
    }
    let mut page = Page::read(text, constant);
    page.place_comparisons(text);
    let mut out = String::with_capacity(text.len());
    let mut count = 0;
    for (number, line) in text.split_inclusive('\n').enumerate() {
        if let Some(shown) = page.comments.get(&number) {
            let body = line.trim_start_matches(' ');
            out.push_str(&line[..line.len() - body.len()]);
            out.push_str(shown);
            out.push_str(&line[line.trim_end_matches(['\r', '\n']).len()..]);
            count += 1;
            continue;
        }
        let mut last = 0;
        for (at, byte, _) in code(line) {
            if byte != b'_' || at < last || !name_before(&line[..at]).is_empty() {
                continue;
            }
            let placed = page
                .inline
                .get(&(number, at))
                .and_then(|(left, right)| inlined(line, at, left, right));
            let Some((start, end, shown)) = placed.or_else(|| page.replacement(line, at)) else {
                continue;
            };
            if start < last {
                continue;
            }
            out.push_str(&line[last..start]);
            out.push_str(&shown);
            last = end;
            count += 1;
        }
        out.push_str(&line[last..]);
    }
    (out, count)
}

/// What the text of one answer says about its names.
struct Page<'a> {
    /// Names that hold a whole XMM register.
    registers: BTreeSet<&'a str>,
    words: BTreeSet<&'a str>,
    quadwords: BTreeSet<&'a str>,
    /// The operands of the one comparison that sets each flags name.
    comparisons: BTreeMap<&'a str, (String, String)>,
    /// The conditions, by line and place, that print as their comparison.
    inline: BTreeMap<(usize, usize), (String, String)>,
    /// What replaces the lines whose flags no condition reads any more.
    comments: BTreeMap<usize, String>,
    constant: &'a dyn Fn(u64, u16) -> Option<u64>,
}

impl<'a> Page<'a> {
    fn read(text: &'a str, constant: &'a dyn Fn(u64, u16) -> Option<u64>) -> Self {
        let mut page = Self {
            registers: declared(text, "uint128_t"),
            words: declared(text, "uint32_t"),
            quadwords: declared(text, "uint64_t"),
            comparisons: BTreeMap::new(),
            inline: BTreeMap::new(),
            comments: BTreeMap::new(),
            constant,
        };
        let assignments = || {
            text.lines().filter_map(|line| {
                let (target, value) = line.split_once(" = ")?;
                Some((assigned_name(target)?, value))
            })
        };
        // A later page does not show the declarations.
        for (target, value) in assignments() {
            let callee = name_at(value);
            if callee == "__result_xmm0" || callee.starts_with(CALL) && callee.contains("__xmm") {
                page.registers.insert(target);
            }
        }
        let flags = declared(text, "flags_t");
        let mut set_again = BTreeSet::new();
        for (target, value) in assignments() {
            if !flags.contains(target) {
                continue;
            }
            let operands = Call::read(value).and_then(|call| page.compared(&call));
            match operands {
                Some(operands) if !page.comparisons.contains_key(target) => {
                    page.comparisons.insert(target, operands);
                }
                _ => {
                    set_again.insert(target);
                }
            }
        }
        page.comparisons
            .retain(|target, _| !set_again.contains(target));
        page
    }

    /// Find the conditions that can print the comparison itself: it reads
    /// its operands at the condition then, so nothing between the two may
    /// change them.
    fn place_comparisons(&mut self, text: &str) {
        let lines: Vec<&str> = text.lines().collect();
        // Each comparison that is a statement, with the flags it sets.
        let sets: BTreeMap<usize, (&str, String, String)> = lines
            .iter()
            .enumerate()
            .filter_map(|(number, line)| {
                let (flags, value) = flags_statement(line)?;
                let call = Call::read(value).filter(|call| value[call.end..] == *";")?;
                let (left, right) = self.compared(&call)?;
                Some((number, (flags, left, right)))
            })
            .collect();
        // The places that read each name.
        let mut uses: BTreeMap<&str, BTreeSet<(usize, usize)>> =
            sets.values().map(|set| (set.0, BTreeSet::new())).collect();
        for (number, line) in lines.iter().enumerate() {
            let target = flags_statement(line).map(|(flags, _)| flags.as_ptr());
            let mut name_end = 0;
            for (at, ..) in code(line) {
                if at < name_end {
                    continue;
                }
                let name = name_at(&line[at..]);
                name_end = at + name.len();
                // A declaration without a value reads nothing.
                if target != Some(name.as_ptr())
                    && !line.trim_start().starts_with("flags_t ")
                    && let Some(places) = uses.get_mut(name)
                {
                    places.insert((number, at));
                }
            }
        }
        let mut placed: BTreeSet<(usize, usize)> = BTreeSet::new();
        for (&set, (flags, left, right)) in &sets {
            for (number, line) in lines.iter().enumerate().skip(set + 1) {
                for &(_, at) in uses[flags].range((number, 0)..(number + 1, 0)) {
                    let Some(start) = condition_start(line, at) else {
                        continue;
                    };
                    if !reads_first(&line[..start]) {
                        continue;
                    }
                    if inlined(line, start, left, right).is_some() {
                        self.inline
                            .insert((number, start), (left.clone(), right.clone()));
                        placed.insert((number, at));
                    } else if paired_with_previous(line, start) {
                        placed.insert((number, at));
                    }
                }
                if !keeps(line, left, right)
                    || flags_statement(line).is_some_and(|(target, _)| target == *flags)
                {
                    break;
                }
            }
        }
        // A later page may still read the flags.
        if lines.last() != Some(&"}") {
            return;
        }
        for (&set, (flags, ..)) in &sets {
            // The body of an `if` without braces has to stay a statement.
            let body = set > 0 && lines[set - 1].trim_end().ends_with([')', ':']);
            if !body && !uses[flags].is_empty() && uses[flags].is_subset(&placed) {
                self.comments
                    .insert(set, format!("// {flags}: compared below"));
            }
        }
    }

    /// The range of `line` that the intrinsic at `at` takes, and its text.
    fn replacement(&self, line: &str, at: usize) -> Option<(usize, usize, String)> {
        let text = &line[at..];
        if let Some(rest) = text.strip_prefix(CONDITION) {
            let code = name_at(rest);
            let flags = name_at(rest[code.len()..].strip_prefix('(')?);
            let end = CONDITION.len() + code.len() + 1 + flags.len();
            if !text[end..].starts_with(')') {
                return None;
            }
            let (left, right) = self.comparisons.get(flags)?;
            let shown = condition(code, left, right)?;
            let end = at + end + 1;
            return Some((end, end, format!(" /* {shown} */")));
        }
        let call = Call::read(text)?;
        let end = at + call.end;
        let before = &line[..at];
        // The label of an argument or a result says how its bits are read.
        let (label, cast) = if call.width == 32 {
            ("/*float*/ ", "(uint32_t)")
        } else {
            ("/*double*/ ", "(uint64_t)")
        };
        let start = if converts_to_integer(call.operation) {
            at
        } else if before
            .strip_suffix(cast)
            .is_some_and(|before| before.ends_with(label))
        {
            at - cast.len()
        } else if before
            .strip_suffix(" = ")
            .is_some_and(|target| assigned_name(target).is_some())
            && line[end..].starts_with(';')
        {
            at
        } else {
            return None;
        };
        Some((start, end, self.expression(&call)?))
    }

    fn expression(&self, call: &Call<'_>) -> Option<String> {
        let binary = |operator: &str| {
            let left = self.operand(call.left?, call.width, true);
            let source = self.operand(call.source, call.width, true);
            Some(format!("{left} {operator} {source}"))
        };
        let (real, root) = if call.width == 32 {
            ("float", "sqrtf")
        } else {
            ("double", "sqrt")
        };
        match call.operation {
            "add" => binary("+"),
            "subtract" => binary("-"),
            "multiply" => binary("*"),
            "divide" => binary("/"),
            "minimum" | "maximum" => {
                // The source when the operands are unordered or both zero.
                let left = self.operand(call.left?, call.width, true);
                let source = self.operand(call.source, call.width, true);
                let operator = if call.operation == "minimum" {
                    "<"
                } else {
                    ">"
                };
                (left.len() + source.len() <= MAX_REPEATED)
                    .then(|| format!("{left} {operator} {source} ? {left} : {source}"))
            }
            "square_root" => Some(format!(
                "{root}({})",
                self.operand(call.source, call.width, true)
            )),
            "integer_bits32_from_signed" => {
                Some(format!("({real})(int32_t){}", grouped(call.source)))
            }
            "integer_bits64_from_signed" => {
                Some(format!("({real})(int64_t){}", grouped(call.source)))
            }
            // MSVC converts one integer with the packed instruction: the
            // source is that integer, extended to the register.
            "integer_bits32_packed_from_signed" => {
                let source = without_cast(call.source, "uint128_t")?;
                (!self.registers.contains(source)).then(|| format!("({real})(int32_t){source}"))
            }
            "widen" | "packed_widen" => {
                Some(format!("(double){}", self.operand(call.source, 32, true)))
            }
            "narrow" | "packed_narrow" => {
                Some(format!("(float){}", self.operand(call.source, 64, true)))
            }
            "integer_bits32_to_signed_truncate" => Some(format!(
                "(int32_t){}",
                self.operand(call.source, call.width, true)
            )),
            "integer_bits64_to_signed_truncate" => Some(format!(
                "(int64_t){}",
                self.operand(call.source, call.width, true)
            )),
            // They round as MXCSR says.
            "integer_bits32_to_signed" | "integer_bits64_to_signed" => {
                let (to, round) = match (call.operation, call.width) {
                    ("integer_bits32_to_signed", 32) => ("(int32_t)", "llrintf"),
                    ("integer_bits32_to_signed", _) => ("(int32_t)", "llrint"),
                    (_, 32) => ("", "llrintf"),
                    _ => ("", "llrint"),
                };
                let source = self.operand(call.source, call.width, true);
                Some(format!("{to}{round}({source})"))
            }
            _ => None,
        }
    }

    fn compared(&self, call: &Call<'_>) -> Option<(String, String)> {
        if !matches!(call.operation, "compare_ordered" | "compare_unordered") {
            return None;
        }
        let left = self.operand(call.left?, call.width, false);
        let source = self.operand(call.source, call.width, false);
        // They print inside a comment.
        (!left.contains("*/") && !source.contains("*/")).then_some((left, source))
    }

    /// The low lane `text` gives. `cite` adds the address of a constant.
    fn operand(&self, text: &str, width: u16, cite: bool) -> String {
        let (lane, real, convert, names) = if width == 32 {
            ("uint32_t", "float", "zw_as_float", &self.words)
        } else {
            ("uint64_t", "double", "zw_as_double", &self.quadwords)
        };
        let value = without_cast(text, "uint128_t").unwrap_or(text);
        // The packed conversion of two lanes names both.
        let value = (width == 32)
            .then(|| without_cast(value, "uint64_t"))
            .flatten()
            .unwrap_or(value);
        let low = without_cast(value, lane).unwrap_or(value);
        let constant = |address, shown: &str| {
            let number = literal((self.constant)(address, width)?, width)?;
            Some(if cite {
                format!("{number} /* {shown} */")
            } else {
                number
            })
        };
        let load = low
            .strip_prefix("*(")
            .and_then(|rest| rest.strip_prefix(lane))
            .and_then(|rest| rest.strip_prefix("*)"))
            .filter(|place| is_unit(place));
        let shown = if let Some(place) = load {
            integer(place)
                .and_then(|address| constant(address, place))
                .or_else(|| Some(format!("*({real}*){place}")))
        } else if let Some(bits) = integer(low) {
            literal(bits, width)
        } else if self.registers.contains(low) || is_register(low) {
            Some(low.to_owned())
        } else {
            low.strip_prefix("g_")
                .filter(|_| names.contains(low))
                .and_then(|digits| u64::from_str_radix(digits, 16).ok())
                .and_then(|address| constant(address, low))
        };
        shown.unwrap_or_else(|| format!("{convert}({value})"))
    }
}

/// One `__x86_float_bits<width>_<operation>__<result>(mxcsr=mxcsr, ..)`.
struct Call<'a> {
    width: u16,
    operation: &'a str,
    /// The register operand, when the instruction reads one.
    left: Option<&'a str>,
    source: &'a str,
    /// The length of the call.
    end: usize,
}

impl<'a> Call<'a> {
    fn read(text: &'a str) -> Option<Self> {
        let name = name_at(text);
        let rest = name.strip_prefix(CALL)?;
        let (width, rest) = match rest.strip_prefix("32_") {
            Some(rest) => (32, rest),
            None => (64, rest.strip_prefix("64_")?),
        };
        let (operation, _) = rest.rsplit_once("__")?;
        let list = &text[name.len()..];
        if !list.starts_with('(') {
            return None;
        }
        let (close, ..) = code(list).find(|&(_, byte, depth)| byte == b')' && depth == 1)?;
        let mut left = None;
        let mut source = None;
        for argument in arguments(&list[1..close]) {
            match argument.split_once('=')? {
                ("mxcsr", "mxcsr") => {}
                ("src", value) => source = Some(value),
                (register, value) if register.starts_with("xmm") => left = Some(value),
                _ => return None,
            }
        }
        Some(Self {
            width,
            operation,
            left,
            source: source?,
            end: name.len() + close + 1,
        })
    }
}

/// A conversion whose result is an integer register's value.
fn converts_to_integer(operation: &str) -> bool {
    matches!(
        operation,
        "integer_bits32_to_signed_truncate"
            | "integer_bits64_to_signed_truncate"
            | "integer_bits32_to_signed"
            | "integer_bits64_to_signed"
    )
}

/// The flags a statement sets, and what it gives them.
fn flags_statement(line: &str) -> Option<(&str, &str)> {
    let (target, value) = line.split_once(" = ")?;
    let target = target.trim_start();
    let flags = target.strip_prefix("flags_t ").unwrap_or(target);
    (!flags.is_empty() && name_at(flags) == flags).then_some((flags, value))
}

/// The condition at `at`, with a `!` in front and the second half of a
/// parity pair, as a comparison in C.
fn inlined(line: &str, at: usize, left: &str, right: &str) -> Option<(usize, usize, String)> {
    let (first, flags, length) = read_condition(&line[at..])?;
    let negated = line[..at].ends_with('!');
    let start = at - usize::from(negated);
    let mut end = at + length;
    let equal = |equal: bool| format!("{left} {} {right}", if equal { "==" } else { "!=" });
    let shown = match (first, negated) {
        // ZF is also set by unordered operands, so equality tests PF too.
        ("p", _) => {
            let rest = line[end..].strip_prefix(if negated { " && " } else { " || " })?;
            let second = rest.strip_prefix('!').unwrap_or(rest);
            let (code, other, length) = read_condition(second)?;
            let tests_equal = match code {
                "e" => rest.len() == second.len(),
                "ne" => rest.len() != second.len(),
                _ => return None,
            };
            if other != flags || tests_equal != negated {
                return None;
            }
            end = line.len() - second.len() + length;
            equal(negated)
        }
        ("a", false) | ("be", true) => format!("{left} > {right}"),
        ("ae", false) | ("b", true) => format!("{left} >= {right}"),
        ("a", true) | ("be", false) => format!("!({left} > {right})"),
        ("ae", true) | ("b", false) => format!("!({left} >= {right})"),
        _ => return None,
    };
    let before = &line[..start];
    let alone = ["if (", "while (", "|| ", "&& ", " = ", "return "]
        .iter()
        .any(|ahead| before.ends_with(ahead))
        && [")", " ||", " &&", " ?", ";"]
            .iter()
            .any(|behind| line[end..].starts_with(behind));
    let shown = if alone || shown.starts_with('!') {
        shown
    } else {
        format!("({shown})")
    };
    Some((start, end, shown))
}

/// The code, the flags name and the length of the condition `text` starts
/// with.
fn read_condition(text: &str) -> Option<(&str, &str, usize)> {
    let rest = text.strip_prefix(CONDITION)?;
    let code = name_at(rest);
    let flags = name_at(rest[code.len()..].strip_prefix('(')?);
    let end = CONDITION.len() + code.len() + 1 + flags.len();
    text[end..]
        .starts_with(')')
        .then_some((code, flags, end + 1))
}

/// The start of the condition whose flags name is at `at`.
fn condition_start(line: &str, at: usize) -> Option<usize> {
    let ahead = line[..at].strip_suffix('(')?;
    let name = name_before(ahead);
    name.starts_with(CONDITION)
        .then_some(ahead.len() - name.len())
}

/// Whether the condition at `at` is the second half of a parity pair.
fn paired_with_previous(line: &str, at: usize) -> bool {
    let Some((_, flags, _)) = read_condition(&line[at..]) else {
        return false;
    };
    let before = &line[..at];
    let before = before.strip_suffix('!').unwrap_or(before);
    let parity = format!("{CONDITION}p({flags})");
    [" || ", " && "].iter().any(|join| {
        before
            .strip_suffix(join)
            .is_some_and(|before| before.ends_with(&parity))
    })
}

/// Whether `text` calls anything but the arithmetic intrinsics.
fn calls(text: &str) -> bool {
    code(text).any(|(at, byte, _)| {
        let name = name_before(&text[..at]);
        byte == b'('
            && !name.is_empty()
            && !name.starts_with(CALL)
            && !name.starts_with(CONDITION)
            && !matches!(name, "if" | "while" | "return")
    })
}

/// Whether `line` only gives a variable neither operand names a value.
fn keeps(line: &str, left: &str, right: &str) -> bool {
    let Some((target, value)) = line.split_once(" = ") else {
        return false;
    };
    let Some(target) = assigned_name(target.trim_start()) else {
        return false;
    };
    let names = |text: &str| {
        text.match_indices(target).any(|(at, _)| {
            name_before(&text[..at]).is_empty() && name_at(&text[at..]).len() == target.len()
        })
    };
    let changes = [" = ", "++", "--", "+= ", "{", "}"];
    value.ends_with(';')
        && !changes.iter().any(|change| value.contains(change))
        && !calls(value)
        && !names(left)
        && !names(right)
}

/// Whether a condition after `before` is reached with nothing changed on its
/// line, and only once for each time its flags are set.
fn reads_first(before: &str) -> bool {
    let start = before.trim_start();
    let again = ["while (", "for (", "do ", "case ", "default"];
    let other_path = start.starts_with('}') && !start.starts_with("} while (");
    let effects = ["++", "--", "+= ", "-= ", ";", ","];
    !again.iter().any(|ahead| start.starts_with(ahead))
        && !other_path
        && !effects.iter().any(|effect| before.contains(effect))
        && before.matches(" = ").count() <= 1
        && !calls(before)
}

/// What a condition of the flags of `left` compared with `right` says. The
/// comparison sets ZF, PF and CF when the operands are unordered.
fn condition(code: &str, left: &str, right: &str) -> Option<String> {
    Some(match code {
        "a" => format!("{left} > {right}"),
        "ae" => format!("{left} >= {right}"),
        "b" => format!("!({left} >= {right})"),
        "be" => format!("!({left} > {right})"),
        "e" => format!("!({left} < {right} || {left} > {right})"),
        "ne" => format!("{left} < {right} || {left} > {right}"),
        "p" => format!("isnan({left}) || isnan({right})"),
        "np" => format!("!(isnan({left}) || isnan({right}))"),
        _ => return None,
    })
}

/// A finite number of `width` bits as a C literal that reads back the same.
fn literal(bits: u64, width: u16) -> Option<String> {
    if width == 32 {
        let value = f32::from_bits(u32::try_from(bits).ok()?);
        value.is_finite().then(|| format!("{value:?}f"))
    } else {
        let value = f64::from_bits(bits);
        value.is_finite().then(|| format!("{value:?}"))
    }
}

/// Whether `text` names an XMM register, as an undeclared one prints.
fn is_register(text: &str) -> bool {
    text.strip_prefix("xmm").is_some_and(|digits| {
        !digits.is_empty() && digits.bytes().all(|byte| byte.is_ascii_digit())
    })
}

fn integer(text: &str) -> Option<u64> {
    if let Some(digits) = text.strip_prefix("0x") {
        return u64::from_str_radix(digits, 16).ok();
    }
    text.bytes()
        .all(|byte| byte.is_ascii_digit())
        .then(|| text.parse().ok())
        .flatten()
}

/// `text` without a leading `(ty)` that covers all of it.
fn without_cast<'a>(text: &'a str, ty: &str) -> Option<&'a str> {
    text.strip_prefix('(')?
        .strip_prefix(ty)?
        .strip_prefix(')')
        .filter(|rest| is_unit(rest))
}

/// Whether `text` has no operator that binds weaker than a cast. The
/// printer puts spaces around those.
pub(crate) fn is_unit(text: &str) -> bool {
    !text.is_empty() && code(text).all(|(_, byte, depth)| depth > 0 || byte != b' ')
}

fn grouped(text: &str) -> String {
    if is_unit(text) {
        text.to_owned()
    } else {
        format!("({text})")
    }
}

/// The names `text` declares as plain `ty`: `ty a, b;`, `ty a = ..` and
/// parameters.
fn declared<'a>(text: &'a str, ty: &str) -> BTreeSet<&'a str> {
    let mut names = BTreeSet::new();
    for (at, _) in text.match_indices(ty) {
        if !name_before(&text[..at]).is_empty() {
            continue;
        }
        let mut rest = &text[at + ty.len()..];
        let mut separator = " ";
        while let Some(list) = rest.strip_prefix(separator) {
            let name = name_at(list);
            rest = &list[name.len()..];
            if name.is_empty() || !(rest.starts_with([',', ';', ')']) || rest.starts_with(" = ")) {
                break;
            }
            names.insert(name);
            separator = ", ";
        }
    }
    names
}

fn is_name(character: char) -> bool {
    character.is_ascii_alphanumeric() || character == '_'
}

pub(crate) fn name_at(text: &str) -> &str {
    let end = text.find(|c| !is_name(c)).unwrap_or(text.len());
    &text[..end]
}

pub(crate) fn name_before(text: &str) -> &str {
    let start = text.rfind(|c| !is_name(c)).map_or(0, |at| {
        at + text[at..].chars().next().map_or(0, char::len_utf8)
    });
    &text[start..]
}

/// The variable an assignment sets, from the text in front of its ` = `.
/// `None` for a store: `*(uint128_t*)rcx` or `p->field`.
fn assigned_name(target: &str) -> Option<&str> {
    let name = name_before(target);
    let ahead = &target[..target.len() - name.len()];
    (!name.is_empty() && (ahead.is_empty() || ahead.ends_with(' '))).then_some(name)
}

/// Split an argument list at its top-level commas.
fn arguments(text: &str) -> Vec<&str> {
    let mut found = Vec::new();
    let mut start = 0;
    for (at, byte, depth) in code(text) {
        if byte == b',' && depth == 0 {
            found.push(text[start..at].trim());
            start = at + 1;
        }
    }
    found.push(text[start..].trim());
    found
}

/// Every byte of `text` outside comments and string literals, with its
/// index and the parenthesis depth in front of it.
pub(crate) fn code(text: &str) -> impl Iterator<Item = (usize, u8, usize)> {
    let bytes = text.as_bytes();
    let mut at = 0;
    let mut depth = 0_usize;
    std::iter::from_fn(move || {
        loop {
            let byte = *bytes.get(at)?;
            let rest = &bytes[at..];
            if rest.starts_with(b"//") {
                return None;
            }
            if rest.starts_with(b"/*") {
                let close = rest[2..].windows(2).position(|pair| pair == b"*/");
                at += close.map_or(rest.len(), |close| close + 4);
                continue;
            }
            if byte == b'"' {
                at += 1;
                while bytes.get(at).is_some_and(|&byte| byte != b'"') {
                    at += 1 + usize::from(bytes[at] == b'\\');
                }
                at += 1;
                continue;
            }
            let found = (at, byte, depth);
            match byte {
                b'(' => depth += 1,
                b')' => depth = depth.saturating_sub(1),
                _ => {}
            }
            at += 1;
            return Some(found);
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn constant(address: u64, bits: u16) -> Option<u64> {
        match (address, bits) {
            (0x1000, 32) => Some(0x3ee6_6666),
            (0x1004, 32) => Some(0x7f80_0000),
            (0x2000, 64) => Some(0x3ff8_0000_0000_0000),
            _ => None,
        }
    }

    fn shown(text: &str) -> String {
        let (shown, count) = rewrite(text, &constant);
        assert_eq!(shown.lines().count(), text.lines().count());
        assert_eq!(count == 0, shown == text, "{shown}");
        shown
    }

    /// `name = <operation>(mxcsr, xmm6=left, src=source)` after a header
    /// that declares the names, without that header.
    fn assigned(operation: &str, left: &str, source: &str) -> String {
        let header = "uint128_t f(uint128_t xmm6, uint32_t rcx, uint64_t *rdx) {\n    \
            extern uint32_t g_1000, g_3000;\n    uint128_t v1, v2;\n    uint32_t v7 = rcx;\n";
        let left = if left.is_empty() {
            String::new()
        } else {
            format!("xmm6={left}, ")
        };
        let text = format!(
            "{header}    v2 = __x86_float_{operation}__xmm6(mxcsr=mxcsr, {left}src={source});\n"
        );
        shown(&text)[header.len()..].trim().to_owned()
    }

    #[test]
    fn arithmetic_prints_its_operator_and_its_constants() {
        for (operation, left, source, expected) in [
            (
                "bits32_multiply",
                "v1",
                "*(uint32_t*)0x1000",
                "v1 * 0.45f /* 0x1000 */",
            ),
            (
                "bits64_divide",
                "xmm6",
                "*(uint64_t*)0x2000",
                "xmm6 / 1.5 /* 0x2000 */",
            ),
            ("bits32_add", "v1", "(uint32_t)v1", "v1 + v1"),
            (
                "bits32_subtract",
                "0",
                "*(uint32_t*)(rcx + 0x2c)",
                "0.0f - *(float*)(rcx + 0x2c)",
            ),
            (
                "bits32_add",
                "(uint128_t)g_1000",
                "g_3000",
                "0.45f /* g_1000 */ + zw_as_float(g_3000)",
            ),
            // Bits of an integer, a field and an expression are not numbers.
            (
                "bits32_add",
                "(uint128_t)v7",
                "rdx->field_80",
                "zw_as_float(v7) + zw_as_float(rdx->field_80)",
            ),
            (
                "bits32_multiply",
                "v1",
                "(uint32_t)(v1 & *(uint128_t*)&g_1000)",
                "v1 * zw_as_float((uint32_t)(v1 & *(uint128_t*)&g_1000))",
            ),
            (
                "bits32_multiply",
                "(uint128_t)v7 + v1",
                "(uint32_t)v1",
                "zw_as_float((uint128_t)v7 + v1) * v1",
            ),
            // An infinity has no literal.
            (
                "bits32_add",
                "v1",
                "*(uint32_t*)0x1004",
                "v1 + *(float*)0x1004",
            ),
            (
                "bits32_maximum",
                "v1",
                "(uint32_t)xmm6",
                "v1 > xmm6 ? v1 : xmm6",
            ),
            ("bits32_square_root", "v1", "(uint32_t)v1", "sqrtf(v1)"),
            (
                "bits64_integer_bits64_from_signed",
                "v1",
                "rdx[2] + 1",
                "(double)(int64_t)(rdx[2] + 1)",
            ),
            (
                "bits32_integer_bits32_packed_from_signed",
                "",
                "(uint128_t)rdx[0x19]",
                "(float)(int32_t)rdx[0x19]",
            ),
        ] {
            assert_eq!(
                assigned(operation, left, source),
                format!("v2 = {expected};"),
                "{operation}"
            );
        }
    }

    #[test]
    fn a_labelled_result_or_argument_drops_the_cast_of_its_bits() {
        let call =
            "__x86_float_bits32_multiply__xmm0(mxcsr=mxcsr, xmm0=v1, src=*(uint32_t*)0x1000)";
        let text = format!(
            "    uint128_t v1 = __result_xmm0();\n    f(/*float*/ (uint32_t){call}, 1);\n    \
             return /*float*/ (uint32_t){call};\n"
        );
        assert_eq!(
            shown(&text),
            "    uint128_t v1 = __result_xmm0();\n    f(/*float*/ v1 * 0.45f /* 0x1000 */, 1);\n    \
             return /*float*/ v1 * 0.45f /* 0x1000 */;\n"
        );
    }

    #[test]
    fn what_the_low_lane_does_not_say_keeps_its_intrinsic() {
        let call = |name: &str, list: &str| format!("    v2 = __x86_float_{name}({list});\n");
        for text in [
            // Another control value, and a visible exception flag.
            call("bits32_add__xmm0", "mxcsr=v9, xmm0=v1, src=(uint32_t)v1"),
            call(
                "bits32_add__xmm0__mxcsr_status",
                "mxcsr=mxcsr, mxcsr_status=v8, xmm0=v1, src=(uint32_t)v1",
            ),
            // More than one integer may be converted.
            call(
                "bits32_integer_bits32_packed_from_signed__xmm0",
                "mxcsr=mxcsr, src=*(uint128_t*)rcx",
            ),
            call("bits32_add__xmm0", "mxcsr=mxcsr, xmm0=v1, src=(uint32_t)v1")
                .replace("v2 = ", "*(uint128_t*)rcx = "),
            call("bits32_add__xmm0", "mxcsr=mxcsr, xmm0=v1").replace(")", ""),
            "    puts(\"v2 = __x86_float_bits32_add__xmm0(mxcsr=mxcsr, xmm0=v1, src=v1);\");\n"
                .to_owned(),
        ] {
            assert_eq!(shown(&text), text);
        }
    }

    #[test]
    fn a_condition_names_the_one_comparison_that_set_its_flags() {
        let compare = |name: &str, left: &str, source: &str| {
            format!(
                "__x86_float_bits32_compare_ordered__flags(mxcsr=mxcsr, {name}={left}, src={source})"
            )
        };
        let first = compare("xmm0", "v1", "*(uint32_t*)0x1000");
        let text = format!(
            "    uint128_t v1 = __result_xmm0();\n    flags_t v5;\n    flags_t v4 = {first};\n    f();\n    \
             if (!__x86_cond_be(v4)) {{\n    v5 = {first};\n    v5 = {};\n    \
             if (__x86_cond_a(v5)) return;\n    if (__x86_cond_e(v4)) return;\n",
            compare("xmm1", "0", "(uint32_t)v1")
        );
        let shown = shown(&text);
        assert!(shown.contains("if (!__x86_cond_be(v4) /* !(v1 > 0.45f) */) {\n"));
        assert!(shown.contains("(__x86_cond_e(v4) /* !(v1 < 0.45f || v1 > 0.45f) */) return;"));
        // v5 is set twice: only the comparison in front of the condition counts.
        assert!(shown.contains("if (0.0f > v1) return;"), "{shown}");
        assert_eq!(shown.matches(&first).count(), 2);
    }

    /// `line` after a comparison of `v1` with a loaded constant.
    fn compared(between: &str, line: &str) -> String {
        let text = format!(
            "    uint128_t v1 = __result_xmm0();\n    uint32_t v7 = rcx;\n    flags_t v4 = \
             __x86_float_bits32_compare_ordered__flags(mxcsr=mxcsr, xmm0=v1, src=*(uint32_t*)(rcx + 4));\n\
             {between}    {line}\n}}\n"
        );
        shown(&text)
            .lines()
            .skip(2)
            .filter(|line| *line != "}")
            .map(str::trim)
            .collect::<Vec<_>>()
            .join("\n")
    }

    #[test]
    fn a_condition_right_after_its_comparison_prints_the_comparison() {
        for (condition, expected) in [
            ("__x86_cond_a(v4)", "v1 > *(float*)(rcx + 4)"),
            ("!__x86_cond_be(v4)", "v1 > *(float*)(rcx + 4)"),
            ("__x86_cond_be(v4)", "!(v1 > *(float*)(rcx + 4))"),
            ("!__x86_cond_a(v4)", "!(v1 > *(float*)(rcx + 4))"),
            ("__x86_cond_ae(v4)", "v1 >= *(float*)(rcx + 4)"),
            ("!__x86_cond_b(v4)", "v1 >= *(float*)(rcx + 4)"),
            ("__x86_cond_b(v4)", "!(v1 >= *(float*)(rcx + 4))"),
            ("!__x86_cond_ae(v4)", "!(v1 >= *(float*)(rcx + 4))"),
            // Unordered operands set ZF and PF.
            (
                "__x86_cond_p(v4) || __x86_cond_ne(v4)",
                "v1 != *(float*)(rcx + 4)",
            ),
            (
                "__x86_cond_p(v4) || !__x86_cond_e(v4)",
                "v1 != *(float*)(rcx + 4)",
            ),
            (
                "!__x86_cond_p(v4) && __x86_cond_e(v4)",
                "v1 == *(float*)(rcx + 4)",
            ),
            (
                "!__x86_cond_p(v4) && !__x86_cond_ne(v4)",
                "v1 == *(float*)(rcx + 4)",
            ),
        ] {
            let comment = "// v4: compared below";
            assert_eq!(
                compared("", &format!("if ({condition}) return;")),
                format!("{comment}\nif ({expected}) return;"),
                "{condition}"
            );
            // Nothing binds tighter than the comparison it stands for.
            let cast = compared("", &format!("v7 = (uint32_t)({condition});"));
            assert!(cast.contains(expected), "{cast}");
        }
        assert!(
            compared("", "v7 = (uint32_t)__x86_cond_a(v4);")
                .ends_with("v7 = (uint32_t)(v1 > *(float*)(rcx + 4));")
        );
        assert!(
            compared(
                "    uint32_t v8 = rdx[2];\n",
                "if (__x86_cond_a(v4)) return;"
            )
            .ends_with("if (v1 > *(float*)(rcx + 4)) return;")
        );
    }

    #[test]
    fn flags_that_are_set_again_print_the_comparison_in_front_of_each_condition() {
        let compare = |source: &str| {
            format!(
                "v4 = __x86_float_bits32_compare_ordered__flags(mxcsr=mxcsr, xmm3=(uint128_t)xmm3, src={source});"
            )
        };
        let (first, second) = (compare("0"), compare("(uint32_t)xmm7"));
        let text = |last: &str| {
            format!(
                "    flags_t v4;\n    {first}\n    if (__x86_cond_a(v4)) return;\n    {second}\n    \
                 if (__x86_cond_a(v4)) {last}\n}}\n"
            )
        };
        assert_eq!(
            shown(&text("return;")),
            "    flags_t v4;\n    // v4: compared below\n    if (xmm3 > 0.0f) return;\n    \
             // v4: compared below\n    if (xmm3 > xmm7) return;\n}\n"
        );
        // One reader that could have either value keeps both statements.
        let kept = shown(&text(
            "return;\n    f();\n    if (__x86_cond_a(v4)) return;",
        ));
        assert!(kept.contains(&first) && kept.contains(&second), "{kept}");
        assert!(kept.contains("if (xmm3 > xmm7) return;"), "{kept}");
        assert!(
            kept.ends_with("if (__x86_cond_a(v4)) return;\n}\n"),
            "{kept}"
        );
    }

    #[test]
    fn a_page_that_is_cut_keeps_the_comparison_a_later_page_may_read() {
        let text = "    uint128_t v1 = __result_xmm0();\n    flags_t v4 = \
                    __x86_float_bits32_compare_ordered__flags(mxcsr=mxcsr, xmm0=v1, src=0);\n    \
                    if (__x86_cond_a(v4)) return;\n";
        let page = shown(text);
        assert!(
            page.contains("__x86_float_bits32_compare_ordered"),
            "{page}"
        );
        assert!(page.contains("if (v1 > 0.0f) return;"), "{page}");
    }

    #[test]
    fn a_comparison_stays_where_its_operands_may_change_before_the_condition() {
        let condition = "if (__x86_cond_a(v4)) return;";
        for (between, line) in [
            ("    f(rcx);\n", condition),
            ("    uint32_t v8 = f(rcx);\n", condition),
            ("    *(uint32_t*)rcx = 1;\n", condition),
            ("    rcx = v7;\n", condition),
            ("    v1 = v2;\n", condition),
            ("    }\n", condition),
            ("loc_10:\n", condition),
            ("", "while (__x86_cond_a(v4)) f();"),
            ("", "} else if (__x86_cond_a(v4)) return;"),
            ("", "if (f(rcx) || __x86_cond_a(v4)) return;"),
            // Equality without its test for unordered operands.
            ("", "if (__x86_cond_e(v4)) return;"),
            ("", "if (__x86_cond_p(v4) || __x86_cond_e(v4)) return;"),
            ("", "if (!__x86_cond_p(v4) || !__x86_cond_ne(v4)) return;"),
        ] {
            let shown = compared(between, line);
            assert!(
                shown.contains("__x86_float_bits32_compare_ordered"),
                "{shown}"
            );
            assert!(shown.contains("(v4) /* "), "{shown}");
        }
    }

    #[test]
    fn conversions_print_as_casts_and_calls_of_the_rounding_functions() {
        for (operation, source, expected) in [
            ("bits64_widen", "(uint32_t)v1", "(double)v1"),
            (
                "bits64_packed_widen",
                "(uint64_t)v7",
                "(double)zw_as_float(v7)",
            ),
            (
                "bits32_narrow",
                "*(uint64_t*)0x2000",
                "(float)1.5 /* 0x2000 */",
            ),
            (
                "bits32_integer_bits32_to_signed_truncate",
                "(uint32_t)v1",
                "(int32_t)v1",
            ),
            (
                "bits64_integer_bits64_to_signed",
                "(uint64_t)v1",
                "llrint(v1)",
            ),
        ] {
            let left = if operation.ends_with("widen") || operation.ends_with("narrow") {
                "v1"
            } else {
                ""
            };
            assert_eq!(
                assigned(operation, left, source),
                format!("v2 = {expected};")
            );
        }
        let text = "    uint128_t v1 = __result_xmm0();\n    f((uint64_t)\
                    __x86_float_bits32_integer_bits32_to_signed_truncate__rax(mxcsr=mxcsr, src=(uint32_t)v1) + 1);\n";
        assert!(shown(text).ends_with("f((uint64_t)(int32_t)v1 + 1);\n"));
    }
}
