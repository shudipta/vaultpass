//! Chrome CSV import / export.
//!
//! Chrome's "Export passwords" file has the header `name,url,username,password[,note]`
//! (older versions lack `note`). Columns are located by header name.
//!
//! Known limitation: the `csv` crate's readers, writers and `StringRecord`s do not
//! zeroize their buffers, so password bytes can linger in freed memory after an
//! import or export. We drop records promptly and zeroize what we own, but cannot
//! wipe the crate's internal buffers.

use uuid::Uuid;
use zeroize::Zeroizing;

use crate::domain::registrable_domain;
use crate::error::{Result, VpError};
use crate::hlc::HlcClock;
use crate::model::{Entry, Field, Vault};

/// Result of an import: entries to add, and rows that were skipped.
#[derive(Debug)]
pub struct ImportReport {
    pub entries: Vec<Entry>,
    /// `(1-based data row, reason)`; the first row after the header is 1.
    pub skipped: Vec<(usize, String)>,
}

const REQUIRED: [&str; 4] = ["name", "url", "username", "password"];

/// Parse a Chrome password export.
///
/// A missing required header (`name`, `url`, `username`, `password`) or an unreadable
/// header is an error; bad rows (missing a required column, malformed, empty
/// password) are skipped and reported. Extra trailing fields are ignored and a
/// missing `note` field reads as empty. Every entry gets a fresh random id and all its fields are
/// stamped with one `clock.now(now_ms)` timestamp.
pub fn import_chrome_csv(data: &str, clock: &mut HlcClock, now_ms: u64) -> Result<ImportReport> {
    let data = data.strip_prefix('\u{feff}').unwrap_or(data);
    let mut rdr = csv::ReaderBuilder::new()
        .has_headers(true)
        .flexible(true)
        .from_reader(data.as_bytes());

    let headers = rdr
        .headers()
        .map_err(|e| VpError::Csv(format!("cannot read header: {e}")))?
        .clone();
    let find = |name: &str| {
        headers.iter().position(|h| {
            h.trim()
                .trim_start_matches('\u{feff}')
                .eq_ignore_ascii_case(name)
        })
    };
    let mut idx = [0usize; 4];
    for (slot, name) in idx.iter_mut().zip(REQUIRED) {
        *slot =
            find(name).ok_or_else(|| VpError::Csv(format!("missing required column `{name}`")))?;
    }
    let [i_name, i_url, i_user, i_pass] = idx;
    let i_note = find("note");
    // A row must reach every required column; `note` is read only if present.
    let width = i_name.max(i_url).max(i_user).max(i_pass) + 1;

    let mut report = ImportReport {
        entries: Vec::new(),
        skipped: Vec::new(),
    };
    let mut row = 0usize;
    let mut rec = csv::StringRecord::new();
    loop {
        match rdr.read_record(&mut rec) {
            Ok(true) => {}
            Ok(false) => break,
            Err(e) => {
                row += 1;
                report.skipped.push((row, format!("unreadable row: {e}")));
                if e.is_io_error() {
                    break;
                }
                continue;
            }
        }
        row += 1;
        if rec.len() < width {
            report.skipped.push((
                row,
                format!("expected at least {width} fields, found {}", rec.len()),
            ));
            continue;
        }
        let get = |i: usize| rec.get(i).unwrap_or("");
        if get(i_pass).is_empty() {
            report.skipped.push((row, "empty password".to_string()));
            continue;
        }
        let name = get(i_name);
        let url = get(i_url);
        let title = if !name.is_empty() {
            name.to_string()
        } else if let Some(d) = registrable_domain(url) {
            d
        } else if !url.is_empty() {
            url.to_string()
        } else {
            "Untitled".to_string()
        };
        let hlc = clock.now(now_ms);
        let urls = if url.is_empty() {
            Vec::new()
        } else {
            vec![url.to_string()]
        };
        report.entries.push(Entry {
            id: Uuid::new_v4(),
            title: Field::new(title, hlc),
            urls: Field::new(urls, hlc),
            username: Field::new(get(i_user).to_string(), hlc),
            password: Field::new(get(i_pass).to_string(), hlc),
            notes: Field::new(i_note.map(get).unwrap_or("").to_string(), hlc),
            created_at_ms: now_ms,
            password_history: Vec::new(),
            conflicts: Vec::new(),
        });
    }
    // `rec` (and the reader's buffers) hold the last password; drop now.
    drop(rec);
    drop(rdr);
    Ok(report)
}

/// Export live entries (not `vault.deleted`) as Chrome-format CSV
/// `name,url,username,password,note`, sorted by title then id.
///
/// Only the first URL of each entry is exported; additional URLs are dropped because
/// the format has a single `url` column.
pub fn export_csv(vault: &Vault) -> Zeroizing<String> {
    let mut entries: Vec<&Entry> = vault.entries.values().collect();
    entries.sort_by(|a, b| (&a.title.value, a.id).cmp(&(&b.title.value, b.id)));

    // Pre-size generously so the buffer rarely reallocates (a realloc would leave an
    // unzeroized copy behind).
    let cap = 64
        + entries
            .iter()
            .map(|e| {
                (e.title.value.len()
                    + e.urls.value.first().map_or(0, String::len)
                    + e.username.value.len()
                    + e.password.value.len()
                    + e.notes.value.len())
                    * 2
                    + 16
            })
            .sum::<usize>();
    let mut buf: Zeroizing<Vec<u8>> = Zeroizing::new(Vec::with_capacity(cap));
    {
        let mut w = csv::Writer::from_writer(&mut *buf);
        let _ = w.write_record(["name", "url", "username", "password", "note"]);
        for e in entries {
            let url = e.urls.value.first().map_or("", String::as_str);
            let _ = w.write_record([
                e.title.value.as_str(),
                url,
                e.username.value.as_str(),
                e.password.value.as_str(),
                e.notes.value.as_str(),
            ]);
        }
        let _ = w.flush();
    }
    let bytes = std::mem::take(&mut *buf);
    Zeroizing::new(String::from_utf8(bytes).unwrap_or_default())
}
