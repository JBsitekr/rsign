//! Load commands of an executable: list, inject, remove, rename dylibs.
//! Every slice of a fat file is changed. InjectDylib and RemoveDylibs in zsign's archo.cpp.

use crate::macho::{self, edit, rd32, wr32, Header, LC_CODE_SIGNATURE, LC_LOAD_DYLIB, LC_LOAD_WEAK_DYLIB};
use std::{collections::BTreeSet, fs::File, path::Path};

const DYLIB_COMMAND: usize = 24; // sizeof(dylib_command)

/// Dylib commands of a slice: (offset, size, name).
fn dylibs(h: &Header) -> Vec<(usize, usize, String)> {
    let of = |(p, _, size): (usize, u32, usize)| {
        let name = &h.bytes[(p + rd32(&h.bytes, p + 8) as usize).min(p + size)..p + size];
        let end = name.iter().position(|&c| c == 0).unwrap_or(name.len());
        (p, size, String::from_utf8_lossy(&name[..end]).into_owned())
    };
    h.commands().into_iter().filter(|c| matches!(c.1, LC_LOAD_DYLIB | LC_LOAD_WEAK_DYLIB)).map(of).collect()
}

/// Dylibs of every slice, in order: a fat file lists them once per slice.
pub fn list(path: &Path) -> Option<Vec<String>> {
    let all = macho::headers(&File::open(path).ok()?)?;
    Some(all.iter().flat_map(dylibs).map(|d| d.2).collect())
}

/// Adds LC_LOAD_(WEAK_)DYLIB, or switches the kind of an existing one. False if there is no room.
/// zsign writes the command even when it can't tell how much room there is; here it must fit in
/// front of the first section's data, so code is never overwritten. A file that was never signed
/// keeps the room for the command that signing adds.
pub(crate) fn add(h: &mut Header, dylib: &str, weak: bool) -> bool {
    let kind = if weak { LC_LOAD_WEAK_DYLIB } else { LC_LOAD_DYLIB };
    if let Some((p, ..)) = dylibs(h).iter().find(|d| d.2 == dylib) {
        wr32(&mut h.bytes, *p, kind);
        return true;
    }
    let size = DYLIB_COMMAND + dylib.len() + (8 - dylib.len() % 8); // zsign's padding: 1-8 zero bytes
    let end = h.end();
    let kept = if h.commands().iter().any(|c| c.1 == LC_CODE_SIGNATURE) { 0 } else { 16 };
    if h.bytes.len() < end + size + kept {
        return false;
    }
    let room = &mut h.bytes[end..end + size];
    room.fill(0);
    for (i, v) in [kind, size as u32, DYLIB_COMMAND as u32, 2].into_iter().enumerate() {
        wr32(room, 4 * i, v); // 2: timestamp
    }
    room[DYLIB_COMMAND..][..dylib.len()].copy_from_slice(dylib.as_bytes());
    h.set_end(1, end + size);
    true
}

pub fn inject(path: &Path, dylib: &str, weak: bool) -> bool {
    edit(path, |h| add(h, dylib, weak))
}

/// Drops the dylib commands whose names are in `names`; the freed space is zeroed.
pub(crate) fn take_out(h: &mut Header, names: &BTreeSet<String>) {
    let mut end = h.end();
    // last first, so that the offsets of the others stay right
    for (p, size, _) in dylibs(h).into_iter().rev().filter(|d| names.contains(&d.2)) {
        h.bytes.copy_within(p + size..end, p);
        h.bytes[end - size..end].fill(0);
        end -= size;
        h.set_end(-1, end);
    }
}

pub fn remove(path: &Path, names: &BTreeSet<String>) -> bool {
    edit(path, |h| {
        take_out(h, names);
        true
    })
}

/// Renames a dylib in place (the command keeps its size). True if every slice had it and had room;
/// slices without it stay as they are.
pub fn change(path: &Path, old: &str, new: &str) -> bool {
    let mut every = true;
    let written = edit(path, |h| {
        let found: Vec<_> = dylibs(h).into_iter().filter(|d| d.2 == old).collect();
        let room = new.len() + ((8 - new.len() % 8) % 8).max(1);
        if found.is_empty() || found.iter().any(|(_, size, _)| DYLIB_COMMAND + room > *size) {
            every = false;
            return true;
        }
        for (p, ..) in found {
            wr32(&mut h.bytes, p + 8, DYLIB_COMMAND as u32);
            let name = &mut h.bytes[p + DYLIB_COMMAND..][..room];
            name.fill(0);
            name[..new.len()].copy_from_slice(new.as_bytes());
        }
        true
    });
    written && every
}
