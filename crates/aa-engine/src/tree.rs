//! Builds the artifact tree: lists the input, measures every file, and opens containers.

use std::collections::{BTreeMap, BTreeSet};
use std::io::{Read, Write};
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::Ordering;

use aa_core::plugin::{Bytes, SinkError, Tree, Unpack, UnpackSink, Unpacker};
use aa_core::{Artifact, Coverage, InputKind, Limitation};

use crate::store::Store;
use crate::{Event, Options, ProgressSink, scan, walk};

/// Children up to this size stay in memory, while the memory budget lasts.
const KEEP_IN_MEMORY_BELOW: usize = 256 * 1024;
/// Total size of children kept in memory before everything spills to disk.
const MEMORY_BUDGET: u64 = 512 * 1024 * 1024;

#[derive(Clone)]
pub struct BuiltTree {
    pub artifacts: Vec<Artifact>,
    /// Facts about the input as a whole, filled in as analyzers run.
    pub summary: BTreeMap<String, serde_json::Value>,
    /// The name of the input, for [`Tree::input_name`].
    input: String,
    stores: BTreeMap<String, Store>,
    /// Holds spilled children; removed from disk when the last copy of the tree is dropped.
    _temp: Option<Arc<Spill>>,
}

/// The run's folder of spilled children, and the lock that says its owner is alive.
pub struct Spill {
    /// Held locked for as long as the folder is in use; see [`crate::sweep_stale`]. Declared
    /// first so that it is closed before the folder is removed.
    _lock: std::fs::File,
    dir: tempfile::TempDir,
}

/// Name of the lock file inside a spill folder.
pub const LOCK_NAME: &str = ".lock";
/// Start of every spill folder's name.
pub const SPILL_PREFIX: &str = "analyze-anything-";
/// Keep the total header snapshot budget at 2 MiB.
const MAX_FORMAT_HEADERS: usize = 256;

impl Spill {
    fn create(root: Option<&Path>) -> std::io::Result<Spill> {
        let mut builder = tempfile::Builder::new();
        builder.prefix(SPILL_PREFIX);
        let dir = match root {
            Some(root) => builder.tempdir_in(root)?,
            None => builder.tempdir()?,
        };
        let lock = std::fs::File::create(dir.path().join(LOCK_NAME))?;
        // Without the lock the folder still works; it is then only cleaned up by age.
        let _ = lock.try_lock();
        Ok(Spill { _lock: lock, dir })
    }
}

/// The bytes of a finished run's artifacts, kept readable after the report was assembled.
pub struct Reader {
    stores: BTreeMap<String, Store>,
    _temp: Option<Arc<Spill>>,
}

impl Reader {
    /// The bytes of the artifact at `path`.
    pub fn read(&self, path: &str) -> std::io::Result<Bytes> {
        match self.stores.get(path) {
            Some(store) => store.read(),
            None => Err(std::io::Error::new(std::io::ErrorKind::NotFound, format!("no artifact at {path}"))),
        }
    }
}

impl BuiltTree {
    /// Splits the finished tree into what the report takes and what keeps the bytes readable.
    pub fn into_parts(self) -> (Vec<Artifact>, BTreeMap<String, serde_json::Value>, Reader) {
        (self.artifacts, self.summary, Reader { stores: self.stores, _temp: self._temp })
    }
}

impl Tree for BuiltTree {
    fn artifacts(&self) -> &[Artifact] {
        &self.artifacts
    }

    fn summary(&self) -> &BTreeMap<String, serde_json::Value> {
        &self.summary
    }

    fn input_name(&self) -> &str {
        &self.input
    }

    fn read(&self, path: &str) -> std::io::Result<Bytes> {
        match self.stores.get(path) {
            Some(store) => store.read(),
            None => Err(std::io::Error::new(std::io::ErrorKind::NotFound, format!("no artifact at {path}"))),
        }
    }
}

pub struct Built {
    pub tree: BuiltTree,
    pub limitations: Vec<Limitation>,
    pub coverage: Coverage,
    pub format_headers: BTreeMap<String, Vec<u8>>,
}

struct Builder<'a> {
    options: &'a Options,
    unpackers: &'a [Box<dyn Unpacker>],
    sink: &'a mut dyn ProgressSink,
    artifacts: Vec<Artifact>,
    stores: BTreeMap<String, Store>,
    taken: BTreeSet<String>,
    /// ASCII case aliases of logical archive paths, independent of the host filesystem.
    archive_names: BTreeMap<String, String>,
    entry_name_changes: BTreeMap<String, EntryNameChange>,
    limitations: Vec<Limitation>,
    coverage: Coverage,
    temp: Option<Spill>,
    spilled: u64,
    in_memory: u64,
    unpacked_bytes: u64,
    /// Limit codes already recorded, so each is reported once.
    reported: BTreeSet<&'static str>,
    retain_format_headers: bool,
    format_headers: BTreeMap<String, Vec<u8>>,
}

#[derive(Default)]
struct EntryNameChange {
    normalized: bool,
    colliding: bool,
}

/// A child waiting to be measured and, perhaps, unpacked in turn.
struct Child {
    path: String,
    store: Store,
}

/// The top-level files of a run and where their bytes are.
pub enum Roots<'a> {
    /// A file or folder on disk.
    Disk { input: &'a Path, kind: InputKind, name: &'a str },
    /// A single file held in memory.
    Memory { name: &'a str, bytes: Arc<Vec<u8>> },
}

pub fn build(
    roots: Roots<'_>,
    options: &Options,
    unpackers: &[Box<dyn Unpacker>],
    retain_format_headers: bool,
    sink: &mut dyn ProgressSink,
) -> Built {
    let mut builder = Builder {
        options,
        unpackers,
        sink,
        artifacts: Vec::new(),
        stores: BTreeMap::new(),
        taken: BTreeSet::new(),
        archive_names: BTreeMap::new(),
        entry_name_changes: BTreeMap::new(),
        limitations: Vec::new(),
        coverage: Coverage::default(),
        temp: None,
        spilled: 0,
        in_memory: 0,
        unpacked_bytes: 0,
        reported: BTreeSet::new(),
        retain_format_headers,
        format_headers: BTreeMap::new(),
    };
    let input_name = match &roots {
        Roots::Memory { name, .. } | Roots::Disk { name, .. } => name.to_string(),
    };
    let mut input_listing_complete = true;
    let files: Vec<(String, Store)> = match roots {
        Roots::Memory { name, bytes } => vec![(name.to_string(), Store::Memory(bytes))],
        Roots::Disk { input, kind: InputKind::File, name } => vec![(name.to_string(), Store::Disk(input.to_path_buf()))],
        Roots::Disk { input, kind: InputKind::Directory, .. } => {
            let listing = walk::list(input, builder.options.limits.max_files);
            input_listing_complete = !listing.truncated && listing.limitations.is_empty();
            for limitation in &listing.limitations {
                builder.sink.event(Event::Warning { code: limitation.code.clone(), path: limitation.artifact.clone() });
            }
            builder.coverage.content_lost += listing.limitations.len() as u64;
            builder.limitations.extend(listing.limitations);
            builder.coverage.truncated |= listing.truncated;
            listing.entries.into_iter().map(|entry| (entry.path, Store::Disk(entry.on_disk))).collect()
        }
    };
    let total = files.len() as u64;
    builder.sink.event(Event::Listed { files: total });
    let mut disk_bytes = 0u64;
    for (position, (path, store)) in files.iter().enumerate() {
        let stop = if builder.cancelled() {
            Some("cancelled")
        } else if disk_bytes >= builder.options.limits.max_total_bytes {
            Some("limit_reached")
        } else {
            None
        };
        if let Some(code) = stop {
            input_listing_complete = false;
            let detail = format!("{} of {} files were not read", files.len() - position, files.len());
            builder.stop(code, None, Some(detail));
            break;
        }
        builder.sink.event(Event::Reading { index: position as u64 + 1, total, path: path.clone() });
        builder.taken.insert(path.clone());
        let size = builder.ingest(Child { path: path.clone(), store: store.clone() }, None, 0);
        disk_bytes += size;
    }
    builder.coverage.artifacts_total = builder.artifacts.len() as u64;
    for artifact in &mut builder.artifacts {
        if let Some(change) = builder.entry_name_changes.get(&artifact.path) {
            artifact
                .facts
                .insert("engine.entry-name".into(), serde_json::json!({"normalized": change.normalized, "colliding": change.colliding}));
        }
    }
    builder.coverage.artifacts_analyzed = builder.artifacts.iter().filter(|a| a.digests.is_some()).count() as u64;
    builder.artifacts.sort_by(|a, b| a.path.cmp(&b.path));
    Built {
        tree: BuiltTree {
            artifacts: builder.artifacts,
            summary: BTreeMap::from([("engine.input-listing".into(), serde_json::json!({"complete": input_listing_complete}))]),
            input: input_name,
            stores: builder.stores,
            _temp: builder.temp.map(Arc::new),
        },
        limitations: builder.limitations,
        coverage: builder.coverage,
        format_headers: builder.format_headers,
    }
}

impl Builder<'_> {
    fn cancelled(&self) -> bool {
        self.options.cancel.as_ref().is_some_and(|flag| flag.load(Ordering::Relaxed))
    }

    /// Records that the run is incomplete. Each code is recorded once per artifact-less case.
    fn stop(&mut self, code: &'static str, artifact: Option<&str>, detail: Option<String>) {
        self.coverage.truncated = true;
        if artifact.is_none() && !self.reported.insert(code) {
            return;
        }
        self.coverage.content_lost += 1;
        self.sink.event(Event::Warning { code: code.into(), path: artifact.map(str::to_string) });
        self.limitations.push(Limitation::new(code, artifact, detail));
    }

    /// Records content that could not be read or unpacked.
    fn warn(&mut self, code: &str, artifact: &str, detail: Option<String>) {
        self.coverage.content_lost += 1;
        self.sink.event(Event::Warning { code: code.into(), path: Some(artifact.to_string()) });
        self.limitations.push(Limitation::new(code, Some(artifact), detail));
    }

    /// Measures one artifact, adds it to the tree, and unpacks it if it is a container.
    /// Returns the artifact's size.
    fn ingest(&mut self, child: Child, parent: Option<&str>, depth: u32) -> u64 {
        let mut artifact = Artifact {
            path: child.path.clone(),
            parent: parent.map(str::to_string),
            size: 0,
            digests: None,
            detected: None,
            kind: None,
            entropy: None,
            unpacked_by: None,
            facts: BTreeMap::new(),
        };
        let bytes = match child.store.read() {
            Ok(bytes) => bytes,
            Err(error) => {
                if let Store::Disk(path) = &child.store {
                    artifact.size = std::fs::symlink_metadata(path).map(|m| m.len()).unwrap_or(0);
                }
                self.warn("read_failed", &child.path, Some(error.to_string()));
                self.artifacts.push(artifact);
                return 0;
            }
        };
        let retain_header = self.retain_format_headers && self.format_headers.len() < MAX_FORMAT_HEADERS;
        let scanned = scan::scan(&bytes, retain_header);
        artifact.size = bytes.len() as u64;
        artifact.digests = Some(scanned.digests);
        artifact.entropy = scanned.entropy;
        artifact.detected = Some(scanned.detected);
        self.coverage.bytes_analyzed += artifact.size;

        let mut children = Vec::new();
        if !bytes.is_empty() {
            let at_depth_limit = depth >= self.options.limits.max_depth;
            let unpackers = self.unpackers;
            for unpacker in unpackers {
                let deadline = std::time::Instant::now() + std::time::Duration::from_secs(self.options.limits.unpack_seconds);
                let mut sink = Sink {
                    builder: self,
                    container: &child.path,
                    deadline,
                    children: Vec::new(),
                    refuse: at_depth_limit,
                    refused: false,
                    added: 0,
                    incomplete: false,
                };
                // Unpackers lean on third-party decoders; a panic in one must not end the run.
                // Children added before the panic are kept, like after any other failure.
                let attempt = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| unpacker.unpack(&artifact, &bytes, &mut sink)));
                let outcome = attempt.unwrap_or_else(|panic| {
                    let message = panic.downcast_ref::<&str>().map(|s| s.to_string()).or_else(|| panic.downcast_ref::<String>().cloned());
                    Unpack::Failed {
                        kind: unpacker.id(),
                        detail: format!("the unpacker failed: {}", message.unwrap_or_else(|| "panic".into())),
                    }
                });
                let (found, added, incomplete) = (std::mem::take(&mut sink.children), sink.added, sink.incomplete);
                let (kind, failure) = match outcome {
                    Unpack::NotMine => continue,
                    Unpack::Done { kind } => (kind, None),
                    Unpack::Failed { kind, detail } => (kind, Some(detail)),
                };
                artifact.kind = Some(kind.to_string());
                artifact.facts.insert("engine.container-listing".into(), serde_json::json!({"complete": failure.is_none() && !incomplete}));
                if added > 0 || failure.is_none() && !at_depth_limit {
                    artifact.unpacked_by = Some(unpacker.id().to_string());
                    self.coverage.containers_unpacked += 1;
                    self.sink.event(Event::Unpacked { path: child.path.clone(), children: added });
                }
                if let Some(detail) = failure {
                    self.warn("unpack_failed", &child.path, Some(detail));
                }
                children = found;
                break;
            }
        }
        if artifact.kind.is_none()
            && let Some(header) = scanned.format_header
        {
            self.format_headers.insert(child.path.clone(), header);
        }
        drop(bytes);
        let size = artifact.size;
        self.stores.insert(child.path.clone(), child.store);
        let artifact_index = self.artifacts.len();
        self.artifacts.push(artifact);
        for grandchild in children {
            if self.cancelled() {
                if let Some(parent) = self.artifacts.get_mut(artifact_index) {
                    parent.facts.insert("engine.container-listing".into(), serde_json::json!({"complete": false}));
                }
                self.stop("cancelled", None, None);
                break;
            }
            self.ingest(grandchild, Some(&child.path), depth + 1);
        }
        size
    }

    /// Keeps a child's bytes: in memory while small and within budget, otherwise in a temporary file.
    fn keep(&mut self, bytes: Vec<u8>) -> std::io::Result<Store> {
        if bytes.len() <= KEEP_IN_MEMORY_BELOW && self.in_memory + bytes.len() as u64 <= MEMORY_BUDGET {
            self.in_memory += bytes.len() as u64;
            return Ok(Store::Memory(Arc::new(bytes)));
        }
        if self.temp.is_none() {
            self.temp = Some(Spill::create(self.options.temp_root.as_deref())?);
        }
        let Some(temp) = &self.temp else { unreachable!("the temporary folder was created above") };
        self.spilled += 1;
        let path = temp.dir.path().join(format!("{:08}", self.spilled));
        std::fs::File::create(&path)?.write_all(&bytes)?;
        Ok(Store::Disk(path))
    }
}

struct Sink<'a, 'b> {
    builder: &'a mut Builder<'b>,
    container: &'a str,
    /// When unpacking this container has taken too long. Checked each time an entry arrives.
    deadline: std::time::Instant,
    children: Vec<Child>,
    /// At the depth limit nothing is unpacked; the first entry records why.
    refuse: bool,
    refused: bool,
    added: u64,
    incomplete: bool,
}

impl UnpackSink for Sink<'_, '_> {
    fn add(&mut self, path: &str, data: &mut dyn Read) -> Result<(), SinkError> {
        if self.refuse {
            self.incomplete = true;
            if !self.refused {
                self.refused = true;
                self.builder.warn("depth_limit", self.container, None);
                self.builder.coverage.truncated = true;
            }
            return Err(SinkError::LimitReached);
        }
        if std::time::Instant::now() > self.deadline {
            self.incomplete = true;
            if !self.refused {
                self.refused = true;
                let detail = format!("stopped after {} seconds", self.builder.options.limits.unpack_seconds);
                self.builder.warn("unpack_timeout", self.container, Some(detail));
                self.builder.coverage.truncated = true;
            }
            return Err(SinkError::LimitReached);
        }
        let limits = &self.builder.options.limits;
        if self.builder.cancelled() {
            self.incomplete = true;
            self.builder.stop("cancelled", None, None);
            return Err(SinkError::LimitReached);
        }
        if (self.builder.taken.len() as u64) >= limits.max_files {
            self.incomplete = true;
            let detail = format!("only the first {} files were kept", limits.max_files);
            self.builder.stop("limit_reached", None, Some(detail));
            return Err(SinkError::LimitReached);
        }
        let Some(relative) = normalise(path) else {
            self.incomplete = true;
            self.builder.warn("unsafe_path", self.container, Some(printable(path)));
            return Ok(());
        };
        // Read one byte past the smaller limit, so "exactly at the limit" and "over it" differ.
        let budget = limits.max_unpacked_bytes.saturating_sub(self.builder.unpacked_bytes);
        let allowed = budget.min(limits.max_entry_bytes);
        let mut bytes = Vec::new();
        if let Err(error) = data.take(allowed.saturating_add(1)).read_to_end(&mut bytes) {
            self.incomplete = true;
            let full = format!("{}/{relative}", self.container);
            self.builder.warn("entry_unreadable", &full, Some(error.to_string()));
            return Err(SinkError::Read(error.to_string()));
        }
        if bytes.len() as u64 > allowed {
            self.incomplete = true;
            let full = format!("{}/{relative}", self.container);
            if allowed == budget {
                let detail = format!("more than {} bytes would be unpacked in total", limits.max_unpacked_bytes);
                self.builder.stop("limit_reached", None, Some(detail));
                return Err(SinkError::LimitReached);
            }
            let detail = format!("the entry is larger than {} bytes", limits.max_entry_bytes);
            self.builder.stop("limit_reached", Some(&full), Some(detail));
            return Ok(());
        }
        let mut full = format!("{}/{relative}", self.container);
        let mut copy = 2;
        while !self.builder.taken.insert(full.clone()) {
            full = format!("{}/{relative} ({copy})", self.container);
            copy += 1;
        }
        let requested = format!("{}/{relative}", self.container);
        let alias = requested.to_ascii_lowercase();
        let collision = self.builder.archive_names.get(&alias).cloned().or_else(|| (full != requested).then(|| requested.clone()));
        if path != relative {
            self.builder.entry_name_changes.entry(full.clone()).or_default().normalized = true;
        }
        if let Some(previous) = collision {
            self.builder.entry_name_changes.entry(previous.clone()).or_default().colliding = true;
            self.builder.entry_name_changes.entry(full.clone()).or_default().colliding = true;
            // Both byte streams are kept. This is ambiguity, not lost content.
            let code = "engine.entry-name-collision";
            let detail = serde_json::json!({ "requested": requested, "stored": full, "collides_with": previous }).to_string();
            self.builder.limitations.push(Limitation::new(code, Some(self.container), Some(detail)));
            self.builder.sink.event(Event::Warning { code: code.into(), path: Some(self.container.to_string()) });
        }
        self.builder.archive_names.entry(alias).or_insert_with(|| full.clone());
        self.builder.unpacked_bytes += bytes.len() as u64;
        match self.builder.keep(bytes) {
            Ok(store) => {
                self.children.push(Child { path: full, store });
                self.added += 1;
                Ok(())
            }
            Err(error) => {
                self.incomplete = true;
                self.builder.warn("entry_unreadable", &full, Some(error.to_string()));
                Err(SinkError::Read(error.to_string()))
            }
        }
    }

    fn limitation(&mut self, code: &str, detail: Option<String>) {
        self.incomplete = true;
        self.builder.warn(code, self.container, detail);
    }
}

/// An entry name as a safe relative path, or `None` when it points outside the container.
///
/// Both `/` and `\` separate components, since archives written on Windows use either.
fn normalise(path: &str) -> Option<String> {
    let mut parts = Vec::new();
    for part in path.split(['/', '\\']) {
        match part {
            "" | "." => {}
            ".." => return None,
            part => parts.push(printable(part)),
        }
    }
    if parts.is_empty() { None } else { Some(parts.join("/")) }
}

/// Replaces control characters, which would corrupt tables and terminals.
fn printable(text: &str) -> String {
    text.chars().map(|c| if c.is_control() { '\u{fffd}' } else { c }).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn entry_names_are_made_safe() {
        assert_eq!(normalise("a/b.txt").as_deref(), Some("a/b.txt"));
        assert_eq!(normalise("/abs//x/./y").as_deref(), Some("abs/x/y"));
        assert_eq!(normalise("C:\\dir\\file").as_deref(), Some("C:/dir/file"));
        assert_eq!(normalise("../../etc/passwd"), None);
        assert_eq!(normalise("a/../../b"), None);
        assert_eq!(normalise("a\\..\\b"), None);
        assert_eq!(normalise(""), None);
        assert_eq!(normalise("dir/"), Some("dir".to_string()));
        assert_eq!(normalise("a\nb").as_deref(), Some("a\u{fffd}b"));
    }
}
