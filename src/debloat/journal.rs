//! `debloat.jsonl`: one line per removal batch, kept in the protected state
//! directory. Used by the Removed apps list and the History timeline.
use super::Batch;
use anyhow::{Context, Result};
use std::io::Write;
use std::path::{Path, PathBuf};

pub const FILE: &str = "debloat.jsonl";
pub const MAX_BATCHES: usize = 200;

fn default_path() -> Result<PathBuf> {
    Ok(crate::platform::app_dir()?.join(FILE))
}

pub fn load() -> Vec<Batch> {
    default_path().map(|p| load_from(&p)).unwrap_or_default()
}

pub fn upsert(batch: &Batch) -> Result<()> {
    upsert_to(&default_path()?, batch)
}

pub fn mark_restored(index: u16) -> Result<()> {
    mark_restored_in(&default_path()?, index)
}

pub fn still_removed(batches: &[Batch], catalog_len: usize) -> Vec<(u16, u64)> {
    let mut out: Vec<(u16, u64)> = Vec::new();
    for batch in batches.iter().rev() {
        for r in batch.removed.iter().filter(|r| !r.restored) {
            if (r.index as usize) < catalog_len && !out.iter().any(|(i, _)| *i == r.index) {
                out.push((r.index, batch.t));
            }
        }
    }
    out
}

pub fn load_from(path: &Path) -> Vec<Batch> {
    let Ok(bytes) = std::fs::read(path) else {
        return Vec::new();
    };
    let Ok(text) = String::from_utf8(bytes) else {
        crate::damaged::keep(path, true);
        return Vec::new();
    };
    let mut unreadable = false;
    let batches = text
        .lines()
        .filter(|line| !line.trim().is_empty())
        .filter_map(|line| {
            let batch = serde_json::from_str::<Batch>(line).ok();
            unreadable |= batch.is_none();
            batch
        })
        .collect();
    if unreadable {
        crate::damaged::keep(path, false);
    }
    batches
}

pub fn upsert_to(path: &Path, batch: &Batch) -> Result<()> {
    let mut batches = load_from(path);
    match batches.last_mut() {
        Some(last)
            if last.t == batch.t
                && last.removed.iter().all(|r| !r.restored)
                && batch.removed.starts_with(&last.removed)
                && batch.skipped.starts_with(&last.skipped)
                && batch.kept.starts_with(&last.kept)
                && batch.failed.starts_with(&last.failed) =>
        {
            *last = batch.clone();
        }
        _ => batches.push(batch.clone()),
    }
    if batches.len() > MAX_BATCHES {
        let extra = batches.len() - MAX_BATCHES;
        batches.drain(..extra);
    }
    write_all(path, &batches)
}

pub fn mark_restored_in(path: &Path, index: u16) -> Result<()> {
    let mut batches = load_from(path);
    let mut changed = false;
    for item in batches.iter_mut().flat_map(|b| b.removed.iter_mut()) {
        if item.index == index && !item.restored {
            item.restored = true;
            changed = true;
        }
    }
    if changed {
        write_all(path, &batches)?;
    }
    Ok(())
}

/// Write via a temporary file and rename so a crash never truncates history.
fn write_all(path: &Path, batches: &[Batch]) -> Result<()> {
    let tmp = path.with_extension("jsonl.tmp");
    {
        let mut file = std::fs::File::create(&tmp).context("Write the removed-apps list")?;
        for batch in batches {
            serde_json::to_writer(&mut file, batch)?;
            file.write_all(b"\n")?;
        }
        file.sync_all()?;
    }
    std::fs::rename(&tmp, path).context("Save the removed-apps list")?;
    Ok(())
}
