//! The analysis engine: the one entry point the command line and the desktop app both call.
//!
//! [`analyze`] builds the artifact tree (listing the input and opening containers), runs every
//! analyzer over it, and returns a [`Report`]. It never prints, never exits the process and never
//! executes anything from the input. Progress is reported as [`Event`]s through a
//! [`ProgressSink`]; a run is stopped by setting [`Options::cancel`].

mod disk;
mod passes;
mod scan;
mod store;
mod tree;
mod walk;

pub use aa_windows::source_roots::{SourceRoot as WindowsSourceRoot, validate as validate_windows_source_roots};
pub use tree::Reader;

/// Check the platform's local-file policy before metadata access. This is a path
/// preflight, not filesystem isolation against concurrent ancestor replacement.
pub fn validate_local_input(path: &std::path::Path) -> std::io::Result<()> {
    #[cfg(windows)]
    {
        disk::check(path)
    }
    #[cfg(not(windows))]
    {
        let _ = path;
        Ok(())
    }
}

/// Checks storage placement before a supervisor creates its worker directory.
/// Scratch files must not become part of the input being listed or modify that input.
pub fn validate_scratch_root(input: &std::path::Path, scratch: &std::path::Path) -> std::io::Result<()> {
    let lexical = |path: &std::path::Path| -> std::io::Result<std::path::PathBuf> {
        let mut result = std::path::PathBuf::new();
        for part in std::path::absolute(path)?.components() {
            match part {
                std::path::Component::CurDir => {}
                std::path::Component::ParentDir => {
                    if result.file_name().is_some() {
                        result.pop();
                    }
                }
                _ => result.push(part.as_os_str()),
            }
        }
        Ok(result)
    };
    let input_absolute = lexical(input)?;
    let scratch_absolute = lexical(scratch)?;
    let overlap = scratch_absolute.starts_with(&input_absolute);
    let overlap = overlap
        || cfg!(windows)
            && std::path::Path::new(&scratch_absolute.to_string_lossy().to_lowercase())
                .starts_with(input_absolute.to_string_lossy().to_lowercase());
    if overlap {
        return Err(std::io::Error::other(
            "worker scratch storage lies inside the selected input; use an external scratch location or a narrower input",
        ));
    }
    let metadata = match disk::metadata(input) {
        Ok(metadata) => metadata,
        // Preserve the worker's existing error path for missing inputs; no input bytes exist.
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(error),
    };
    if !metadata.is_dir() {
        return Ok(());
    }
    let input = input.canonicalize()?;
    let mut ancestor = std::path::absolute(scratch)?;
    while !ancestor.exists() {
        if !ancestor.pop() {
            return Err(std::io::Error::other("scratch root has no existing ancestor"));
        }
    }
    if ancestor.canonicalize()?.starts_with(input) {
        return Err(std::io::Error::other(
            "worker scratch storage lies inside the selected input; use an external scratch location or a narrower input",
        ));
    }
    Ok(())
}

use std::collections::BTreeMap;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use aa_core::plugin::{Analyzer, Output, Rule, Tree, Unpacker};
use aa_core::{
    Confidence, Evidence, FILE_EXTENSION_FIELD, FORMAT_STRUCTURE_UNAVAILABLE, Input, InputKind, Limitation, Report, RuleText,
    SCHEMA_VERSION, Section, Severity, Tool, UNRECOGNIZED_FORMAT_RULE,
};

/// Bounds that keep a hostile or huge input from exhausting the machine.
#[derive(Debug, Clone)]
pub struct Limits {
    /// Most artifacts in the tree, unpacked ones included.
    pub max_files: u64,
    /// Most bytes read from the input on disk.
    pub max_total_bytes: u64,
    /// Most bytes unpacked from containers in total.
    pub max_unpacked_bytes: u64,
    /// Largest single entry unpacked from a container.
    pub max_entry_bytes: u64,
    /// How many containers deep unpacking goes (an archive in an archive is depth 2).
    pub max_depth: u32,
    /// Longest one analyzer may spend on one artifact, or on the tree, before it is given up on.
    pub analyzer_seconds: u64,
    /// Longest unpacking one container may take before the rest of it is left unopened.
    pub unpack_seconds: u64,
}

impl Default for Limits {
    fn default() -> Self {
        const GIB: u64 = 1024 * 1024 * 1024;
        Limits {
            max_files: 200_000,
            max_total_bytes: 16 * GIB,
            max_unpacked_bytes: 8 * GIB,
            max_entry_bytes: 2 * GIB,
            max_depth: 6,
            analyzer_seconds: 300,
            unpack_seconds: 900,
        }
    }
}

/// Settings for one run. Everything that changes the result is here, not in the environment.
#[derive(Debug, Clone, Default)]
pub struct Options {
    pub limits: Limits,
    /// Explicit logical INF/distribution-root assignments, restricted to the supplied tree.
    pub windows_source_roots: Vec<WindowsSourceRoot>,
    /// Set to `true` from another thread to stop the run. What was finished is still returned.
    pub cancel: Option<Arc<AtomicBool>>,
    /// Folder in which the run keeps large unpacked files while it works; the system's temporary
    /// folder when `None`. It does not change the report.
    pub temp_root: Option<PathBuf>,
}

/// A step of the run, for display. As JSON an event is an object whose `event` names the step.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(tag = "event", rename_all = "snake_case")]
#[non_exhaustive]
pub enum Event {
    /// The files of the input have been listed.
    Listed {
        files: u64,
    },
    /// A file of the input is about to be read. `index` starts at 1.
    Reading {
        index: u64,
        total: u64,
        path: String,
    },
    /// A container was opened into `children` artifacts.
    Unpacked {
        path: String,
        children: u64,
    },
    /// The tree is complete and analysis of its `artifacts` begins.
    Analyzing {
        artifacts: u64,
    },
    /// Every analyzer has looked at one more artifact. `index` counts finished artifacts from 1;
    /// artifacts finish in no particular order, so `path` is only the latest one.
    Analyzed {
        index: u64,
        total: u64,
        path: String,
    },
    /// The artifacts are done one by one; the analyzers now look at the tree as a whole.
    /// `index` starts at 1.
    Relating {
        index: u64,
        total: u64,
        analyzer: String,
    },
    /// Something was skipped or failed; the report records it as a limitation.
    Warning {
        code: String,
        path: Option<String>,
    },
    Finished,
}

/// Receives progress events. Implement it to draw a progress bar or update a window.
pub trait ProgressSink {
    fn event(&mut self, event: Event);
}

/// A sink that ignores every event.
pub struct NoProgress;

impl ProgressSink for NoProgress {
    fn event(&mut self, _event: Event) {}
}

/// Why a run could not start at all.
#[derive(Debug, thiserror::Error)]
pub enum EngineError {
    #[error("cannot read {path}: {source}")]
    InputUnreadable { path: PathBuf, source: std::io::Error },
    #[error("{path} is neither a file nor a folder")]
    UnsupportedInput { path: PathBuf },
}

/// The formats the engine knows: which unpackers and analyzers run, and in what order.
///
/// Unpackers are offered each artifact in order and the first that recognises it wins, so
/// specific formats come before general ones. Analyzers run in order in the tree pass.
#[derive(Default)]
pub struct Registry {
    pub unpackers: Vec<Box<dyn Unpacker>>,
    /// Shared so that a call which overruns its time can be left behind on its own thread.
    pub analyzers: Vec<Arc<dyn Analyzer>>,
}

impl Registry {
    /// Everything built into this version.
    pub fn standard() -> Self {
        let mut registry = Registry::default();
        registry.unpackers.extend(aa_apple::container_unpackers());
        registry.unpackers.extend(aa_unpack::executable_unpackers());
        registry.unpackers.extend(aa_windows::unpackers());
        registry.unpackers.extend(aa_android::unpackers());
        registry.unpackers.extend(aa_linux::unpackers());
        registry.unpackers.extend(aa_unpack::unpackers());
        registry.unpackers.extend(aa_apple::payload_unpackers());
        registry.analyzers.extend(aa_content::analyzers().into_iter().map(Arc::from));
        registry.analyzers.extend(aa_binary::analyzers().into_iter().map(Arc::from));
        registry.analyzers.extend(aa_apple::analyzers().into_iter().map(Arc::from));
        registry.analyzers.extend(aa_windows::analyzers().into_iter().map(Arc::from));
        registry.analyzers.extend(aa_android::analyzers().into_iter().map(Arc::from));
        registry.analyzers.extend(aa_linux::analyzers().into_iter().map(Arc::from));
        registry.analyzers.extend(aa_packages::analyzers().into_iter().map(Arc::from));
        registry.analyzers.extend(aa_unpack::analyzers().into_iter().map(Arc::from));
        registry.analyzers.extend(aa_correlate::analyzers().into_iter().map(Arc::from));
        registry
    }

    /// Only the unpackers: builds the tree and names containers, without analyzing anything.
    pub fn unpack_only() -> Self {
        Registry { unpackers: Self::standard().unpackers, analyzers: Vec::new() }
    }

    /// Text of every rule and limitation code, the engine's own included.
    pub fn rules(&self) -> BTreeMap<&'static str, Rule> {
        let unpackers = self.unpackers.iter().flat_map(|u| u.rules().iter());
        let analyzers = self.analyzers.iter().flat_map(|a| a.rules().iter());
        ENGINE_RULES.iter().chain(unpackers).chain(analyzers).map(|rule| (rule.id, *rule)).collect()
    }
}

/// Analyzes the file or folder at `input` with every built-in format.
///
/// Problems with individual files do not fail the run: each becomes a limitation in the report.
pub fn analyze(input: &Path, options: &Options, sink: &mut dyn ProgressSink) -> Result<Report, EngineError> {
    analyze_with(&Registry::standard(), input, options, sink)
}

/// Like [`analyze`], with a chosen set of formats.
pub fn analyze_with(registry: &Registry, input: &Path, options: &Options, sink: &mut dyn ProgressSink) -> Result<Report, EngineError> {
    let (built, name, kind) = build(registry, input, options, false, sink)?;
    Ok(run(registry, built, name, kind, options, sink))
}

/// Checks the input and builds its artifact tree.
fn build(
    registry: &Registry,
    input: &Path,
    options: &Options,
    retain_format_headers: bool,
    sink: &mut dyn ProgressSink,
) -> Result<(tree::Built, String, InputKind), EngineError> {
    let unreadable = |source| EngineError::InputUnreadable { path: input.to_path_buf(), source };
    let metadata = disk::metadata(input).map_err(unreadable)?;
    let kind = if metadata.is_dir() {
        InputKind::Directory
    } else if metadata.is_file() {
        InputKind::File
    } else {
        return Err(EngineError::UnsupportedInput { path: input.to_path_buf() });
    };
    // The name of the input as given; a path such as `.` has none, so resolve it first.
    let name = match input.file_name() {
        Some(name) => name.to_string_lossy().into_owned(),
        None => {
            let resolved = std::fs::canonicalize(input).map_err(unreadable)?;
            resolved.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_else(|| "/".into())
        }
    };
    let built = tree::build(tree::Roots::Disk { input, kind, name: &name }, options, &registry.unpackers, retain_format_headers, sink);
    Ok((built, name, kind))
}

/// A finished analysis whose artifacts can still be read: the report, and the bytes of every
/// file in its tree, unpacked ones included. Dropping the session removes what was unpacked.
pub struct Session {
    report: Report,
    reader: Reader,
    format_headers: FormatHeaders,
}

/// Bounded snapshots of headers as measured during analysis, keyed by logical artifact path.
pub type FormatHeaders = BTreeMap<String, Vec<u8>>;

/// Most bytes one [`Session::read`] returns.
pub const MAX_READ: u64 = 4 * 1024 * 1024;

impl Session {
    pub fn report(&self) -> &Report {
        &self.report
    }

    /// Ends the session, keeping only the report.
    pub fn into_report(self) -> Report {
        self.report
    }

    pub fn take_format_headers(&mut self) -> FormatHeaders {
        std::mem::take(&mut self.format_headers)
    }

    /// Up to `length` bytes of the artifact at `path`, starting at `offset`. Fewer are returned
    /// at the end of the artifact, none past it, and never more than [`MAX_READ`].
    pub fn read(&self, path: &str, offset: u64, length: u64) -> std::io::Result<Vec<u8>> {
        let bytes = self.reader.read(path)?;
        let start = usize::try_from(offset).unwrap_or(usize::MAX).min(bytes.len());
        let wanted = usize::try_from(length.min(MAX_READ)).unwrap_or(usize::MAX);
        let end = start.saturating_add(wanted).min(bytes.len());
        Ok(bytes[start..end].to_vec())
    }
}

/// Like [`analyze_with`], keeping the artifact tree readable afterwards.
pub fn analyze_session(registry: &Registry, input: &Path, options: &Options, sink: &mut dyn ProgressSink) -> Result<Session, EngineError> {
    analyze_session_with_format_headers(registry, input, options, false, sink)
}

/// Optionally retain up to 256 headers of unclassified artifacts, including unpacked entries.
/// The same saved bytes are used for the report's digest, so checks need not reopen the inputs.
pub fn analyze_session_with_format_headers(
    registry: &Registry,
    input: &Path,
    options: &Options,
    retain_format_headers: bool,
    sink: &mut dyn ProgressSink,
) -> Result<Session, EngineError> {
    let (mut built, name, kind) = build(registry, input, options, retain_format_headers, sink)?;
    let mut format_headers = std::mem::take(&mut built.format_headers);
    let (report, reader) = run_keeping(registry, built, name, kind, options, sink);
    format_headers.retain(|path, _| {
        report.artifacts.binary_search_by(|artifact| artifact.path.cmp(path)).is_ok_and(|index| unknown_binary(&report.artifacts[index]))
    });
    Ok(Session { report, reader, format_headers })
}

/// Removes the folders that earlier runs left in `root` (the system's temporary folder when
/// `None`) because their process was killed before it could clean up. A folder is left alone
/// while the process that made it is alive. Returns how many were removed.
pub fn sweep_stale(root: Option<&Path>) -> usize {
    let root = root.map(Path::to_path_buf).unwrap_or_else(std::env::temp_dir);
    let Ok(root) = root.canonicalize() else { return 0 };
    let Ok(entries) = std::fs::read_dir(&root) else { return 0 };
    let mut removed = 0;
    for entry in entries.flatten() {
        let is_ours = entry.file_name().to_string_lossy().starts_with(tree::SPILL_PREFIX);
        if !is_ours {
            continue;
        }
        let dir = entry.path();
        let Ok(metadata) = std::fs::symlink_metadata(&dir) else { continue };
        if !metadata.is_dir() || cleanup_indirect(&metadata) {
            continue;
        }
        let Ok(resolved) = dir.canonicalize() else { continue };
        if resolved.parent() != Some(root.as_path()) {
            continue;
        }
        // A shared worker root has the same prefix and may be old while its children are live.
        // Only a spill's own marker establishes ownership; age alone must not authorize removal.
        let marker = resolved.join(tree::LOCK_NAME);
        let Ok(metadata) = std::fs::symlink_metadata(&marker) else { continue };
        if !metadata.is_file() || cleanup_indirect(&metadata) {
            continue;
        }
        let Ok(lock) = std::fs::File::open(&marker) else { continue };
        if lock.try_lock().is_ok() && std::fs::remove_dir_all(&resolved).is_ok() {
            removed += 1;
        }
    }
    removed
}

fn cleanup_indirect(metadata: &std::fs::Metadata) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        metadata.file_attributes() & 0x400 != 0
    }
    #[cfg(not(windows))]
    metadata.file_type().is_symlink()
}

/// Analyzes a single file held in memory, named `name`. Nothing is read from disk.
pub fn analyze_bytes(registry: &Registry, name: &str, bytes: Vec<u8>, options: &Options, sink: &mut dyn ProgressSink) -> Report {
    // A name with separators would put the file in a folder of the tree; keep the last part.
    let name = name.rsplit(['/', '\\']).next().filter(|n| !n.is_empty()).unwrap_or("input").to_string();
    let built = tree::build(tree::Roots::Memory { name: &name, bytes: Arc::new(bytes) }, options, &registry.unpackers, false, sink);
    run(registry, built, name, InputKind::File, options, sink)
}

/// Runs the analyzers over a built tree and assembles the report.
fn run(registry: &Registry, built: tree::Built, name: String, kind: InputKind, options: &Options, sink: &mut dyn ProgressSink) -> Report {
    run_keeping(registry, built, name, kind, options, sink).0
}

/// Like [`run`], also returning what keeps the artifacts' bytes readable.
fn run_keeping(
    registry: &Registry,
    built: tree::Built,
    name: String,
    kind: InputKind,
    options: &Options,
    sink: &mut dyn ProgressSink,
) -> (Report, Reader) {
    let (mut tree, mut limitations, mut coverage) = (built.tree, built.limitations, built.coverage);
    match aa_windows::source_roots::validate(&options.windows_source_roots) {
        Ok(roots) if !roots.is_empty() => {
            tree.summary.insert("engine.windows-source-roots".into(), serde_json::json!(roots));
        }
        Err(reason) => limitations.push(aa_core::Limitation::new("engine.windows-source-roots-invalid", None, Some(reason.into()))),
        _ => {}
    }
    sink.event(Event::Analyzing { artifacts: tree.artifacts.len() as u64 });

    let cancelled = || options.cancel.as_ref().is_some_and(|flag| flag.load(Ordering::Relaxed));
    let mut findings = Vec::new();

    // File pass: every analyzer looks at every readable artifact, on several threads. Results are
    // put back in artifact and analyzer order, so the report does not depend on the scheduling.
    let timeout = Duration::from_secs(options.limits.analyzer_seconds);
    let shared = Arc::new(tree);
    let (outputs, timed_out) = passes::file_pass(&shared, &registry.analyzers, timeout, options.cancel.clone(), sink);
    // A call that overran is still running and holds the tree; work on a copy in that case.
    let mut tree = Arc::try_unwrap(shared).unwrap_or_else(|still_shared| (*still_shared).clone());
    limitations.extend(timed_out);
    // In the file pass the first analyzer to recognise an artifact names it: analyzers run in
    // registration order, most general knowledge of the format first, and cannot see each other.
    let mut named = std::collections::BTreeSet::new();
    for mut out in outputs {
        out.kinds.retain(|(path, _)| named.insert(path.clone()));
        merge(&mut tree, out, &mut findings, &mut limitations);
    }

    // Tree pass: one analyzer at a time, each seeing what the ones before it attached.
    for (position, analyzer) in registry.analyzers.iter().enumerate() {
        if cancelled() {
            break;
        }
        sink.event(Event::Relating {
            index: position as u64 + 1,
            total: registry.analyzers.len() as u64,
            analyzer: analyzer.id().to_string(),
        });
        let timeout = analyzer.tree_seconds().map_or(timeout, |seconds| timeout.max(Duration::from_secs(seconds)));
        match passes::tree_pass(&tree, analyzer, timeout) {
            Some(out) => merge(&mut tree, out, &mut findings, &mut limitations),
            None => limitations.push(Limitation::new("analyzer_timeout", None, Some(passes::timeout_detail(analyzer.id(), timeout)))),
        }
    }
    if cancelled() && !limitations.iter().any(|l| l.code == "cancelled") {
        limitations.push(Limitation::new("cancelled", None, None));
        coverage.truncated = true;
    }

    for artifact in &tree.artifacts {
        if unknown_binary(artifact) {
            let mut finding =
                aa_core::Finding::new(Section::Structure, "format", UNRECOGNIZED_FORMAT_RULE, Confidence::Derived, Severity::Info)
                    .evidence(Evidence::whole(artifact, artifact.mime()));
            if let Some((stem, extension)) = artifact.name().rsplit_once('.')
                && !stem.is_empty()
                && !extension.is_empty()
            {
                finding = finding.evidence(Evidence::field(artifact, FILE_EXTENSION_FIELD, extension.to_ascii_lowercase()));
            }
            findings.push(finding.seal());
            limitations.push(Limitation::new(FORMAT_STRUCTURE_UNAVAILABLE, Some(&artifact.path), None));
        }
    }

    // The one statement about the findings as a set. It counts; it does not judge the input.
    if let Some(first) = tree.artifacts.iter().find(|a| a.parent.is_none()) {
        let count = |severity| findings.iter().filter(|f: &&aa_core::Finding| f.severity == severity).count();
        let (high, medium, low, info) = (count(Severity::High), count(Severity::Medium), count(Severity::Low), count(Severity::Info));
        let rule = if high + medium + low > 0 { "overview.attention" } else { "overview.attention-none" };
        // The level is the highest severity present: a grading of the findings, not of the input.
        let level = if high > 0 {
            "high"
        } else if medium > 0 {
            "medium"
        } else if low > 0 {
            "low"
        } else {
            "none"
        };
        let counts = serde_json::json!({ "level": level, "high": high, "medium": medium, "low": low, "info": info });
        tree.summary.insert("overview.attention".to_string(), counts);
        findings.push(
            aa_core::Finding::new(Section::Overview, "engine", rule, Confidence::Derived, Severity::Info)
                .param("high", high)
                .param("medium", medium)
                .param("low", low)
                .param("info", info)
                .evidence(Evidence::whole(first, high + medium + low))
                .seal(),
        );
    }

    // Within a chapter: most severe first, then in the order the rules are declared, which their
    // authors chose for reading (what it is, then who made it, then the details).
    let declared: Vec<&'static str> = {
        let unpackers = registry.unpackers.iter().flat_map(|u| u.rules().iter());
        let analyzers = registry.analyzers.iter().flat_map(|a| a.rules().iter());
        analyzers.chain(unpackers).chain(ENGINE_RULES.iter()).map(|rule| rule.id).collect()
    };
    let rank: BTreeMap<&str, usize> = declared.iter().enumerate().rev().map(|(position, id)| (*id, position)).collect();
    findings.sort_by_cached_key(|f| {
        let position = rank.get(f.rule.as_str()).copied().unwrap_or(usize::MAX);
        (f.section, std::cmp::Reverse(f.severity), position, f.rule.clone(), f.evidence.first().map(|e| e.artifact.clone()), f.id.clone())
    });
    findings.dedup_by(|a, b| a.id == b.id);
    coverage.content_lost += limitations.iter().filter(|l| l.code == "analyzer_failed" || l.code == "analyzer_timeout").count() as u64;
    limitations.sort();
    limitations.dedup();

    let catalogue = registry.rules();
    let used = findings.iter().map(|f| f.rule.as_str()).chain(limitations.iter().map(|l| l.code.as_str()));
    let rules = used
        .filter_map(|id| catalogue.get(id))
        .map(|rule| {
            let text = RuleText {
                title_zh: rule.title_zh.to_string(),
                title_en: rule.title_en.to_string(),
                text_zh: rule.text_zh.to_string(),
                text_en: rule.text_en.to_string(),
            };
            (rule.id.to_string(), text)
        })
        .collect();

    let sha256 = match kind {
        InputKind::File => tree.get(&name).and_then(|a| a.digests.as_ref()).map(|d| d.sha256.clone()),
        InputKind::Directory => None,
    };
    sink.event(Event::Finished);
    let (artifacts, summary, reader) = tree.into_parts();
    let report = Report {
        schema_version: SCHEMA_VERSION,
        tool: Tool { name: "analyze-anything".into(), version: env!("CARGO_PKG_VERSION").into() },
        input: Input { name, kind, sha256 },
        summary,
        artifacts,
        findings,
        limitations,
        coverage,
        rules,
    };
    (report, reader)
}

fn unknown_binary(artifact: &aa_core::Artifact) -> bool {
    artifact.kind.is_none() && artifact.mime() == scan::UNKNOWN_MIME
}

/// Runs one analyzer call, turning a panic into a limitation instead of a crash.
pub(crate) fn guarded(analyzer: &dyn Analyzer, artifact: Option<&str>, out: &mut Output, call: impl FnOnce(&mut Output)) {
    let mut scratch = Output::default();
    match catch_unwind(AssertUnwindSafe(|| call(&mut scratch))) {
        Ok(()) => {
            out.findings.append(&mut scratch.findings);
            out.facts.append(&mut scratch.facts);
            out.kinds.append(&mut scratch.kinds);
            out.limitations.append(&mut scratch.limitations);
        }
        Err(panic) => {
            let message = panic.downcast_ref::<&str>().map(|s| s.to_string()).or_else(|| panic.downcast_ref::<String>().cloned());
            let detail = format!("{}: {}", analyzer.id(), message.unwrap_or_else(|| "panic".into()));
            out.limitations.push(Limitation::new("analyzer_failed", artifact, Some(detail)));
        }
    }
}

fn merge(tree: &mut tree::BuiltTree, out: Output, findings: &mut Vec<aa_core::Finding>, limitations: &mut Vec<Limitation>) {
    findings.extend(out.findings);
    limitations.extend(out.limitations);
    let index = |tree: &tree::BuiltTree, path: &str| tree.artifacts.binary_search_by(|a| a.path.as_str().cmp(path)).ok();
    for (path, kind) in out.kinds {
        if let Some(i) = index(tree, &path) {
            tree.artifacts[i].kind = Some(kind);
        }
    }
    for fact in out.facts {
        match fact.artifact {
            None => {
                tree.summary.insert(fact.key, fact.value);
            }
            Some(path) => {
                if let Some(i) = index(tree, &path) {
                    tree.artifacts[i].facts.insert(fact.key, fact.value);
                }
            }
        }
    }
}

/// Text for the limitation codes the engine itself records.
const ENGINE_RULES: &[Rule] = &[
    Rule {
        id: "engine.windows-source-roots-invalid",
        title_en: "Windows source-root settings were rejected",
        title_zh: "Windows 源根目录设置已拒绝",
        text_en: "The caller's logical INF/distribution-root assignments exceed the supported profile or conflict. No source-root mapping was enabled, and invalid host paths are not retained in this report.",
        text_zh: "调用方的逻辑 INF 与分发根目录关联超出支持范围或存在冲突。没有启用源根目录映射；报告不保留无效的主机路径。",
    },
    Rule {
        id: UNRECOGNIZED_FORMAT_RULE,
        title_zh: "格式未识别",
        title_en: "Unrecognized format",
        text_zh: "内置识别器未能确定此二进制文件的格式。文件名后缀可用于查找格式资料。",
        text_en: "The built-in recognizers could not identify this binary format. A filename extension can be a clue for researching it.",
    },
    Rule {
        id: FORMAT_STRUCTURE_UNAVAILABLE,
        title_zh: "无法解析格式结构",
        title_en: "Format structure unavailable",
        text_zh: "此文件仍可进行通用内容检查，但基础报告未能解析其格式结构。",
        text_en: "Generic content checks apply, but the base report could not parse this file's format structure.",
    },
    Rule {
        id: "overview.attention",
        title_zh: "需要关注的结论",
        title_en: "Findings that need attention",
        text_zh: "有 {high} 条高、{medium} 条中、{low} 条低严重度的结论，另有 {info} 条中性事实。严重度是每条规则固定的设定，用来排列阅读顺序；这些数字不是对输入是否安全的判定。",
        text_en: "There are {high} high, {medium} medium and {low} low severity findings, and {info} neutral facts. Severity is fixed per rule and orders the reading; these counts are not a verdict on whether the input is safe.",
    },
    Rule {
        id: "overview.attention-none",
        title_zh: "需要关注的结论",
        title_en: "Findings that need attention",
        text_zh: "没有低、中、高严重度的结论，只有 {info} 条中性事实。这只说明已启用的检查没有命中，不是对输入是否安全的判定。",
        text_en: "There are no low, medium or high severity findings, only {info} neutral facts. This means no enabled check matched; it is not a verdict on whether the input is safe.",
    },
    Rule {
        id: "read_failed",
        title_zh: "无法读取",
        title_en: "Could not be read",
        text_zh: "文件无法读取，因此没有分析。",
        text_en: "The file could not be read, so it was not analyzed.",
    },
    Rule {
        id: "engine.entry-name-collision",
        title_zh: "归档条目名称有歧义",
        title_en: "Archive entry names are ambiguous",
        text_zh: "归档条目的逻辑名称重复、规范化后重复或仅 ASCII 大小写不同。内容分别保留；不能假定目标系统会选择哪一个条目。",
        text_en: "Logical archive entry names repeat, normalize to the same name, or differ only in ASCII case. Their contents are kept separately; which entry a target system would choose is not assumed.",
    },
    Rule {
        id: "engine.local-content-skipped",
        title_zh: "跳过非普通本地内容",
        title_en: "Nonlocal or indirect content skipped",
        text_zh: "此路径无法在本地文件读取边界内访问，已跳过；没有读取内容或跟随重解析点。详情说明未读取的原因。",
        text_en: "This path was skipped by the local file access policy. Its content was not read and reparse points were not followed. The detail records why it was not read.",
    },
    Rule {
        id: "symlink_skipped",
        title_zh: "跳过符号链接",
        title_en: "Symbolic link skipped",
        text_zh: "这是符号链接。为避免读到输入之外的文件，分析不跟随链接。",
        text_en: "This is a symbolic link. Links are not followed, so nothing outside the input is read.",
    },
    Rule {
        id: "special_file_skipped",
        title_zh: "跳过特殊文件",
        title_en: "Special file skipped",
        text_zh: "这不是普通文件（设备、管道等），已跳过。",
        text_en: "This is not a regular file (a device, a pipe, …) and was skipped.",
    },
    Rule {
        id: "limit_reached",
        title_zh: "达到限额",
        title_en: "Limit reached",
        text_zh: "达到了大小或数量限额，超出的部分没有分析。",
        text_en: "A size or count limit was reached; what lies beyond it was not analyzed.",
    },
    Rule {
        id: "depth_limit",
        title_zh: "嵌套过深",
        title_en: "Nested too deeply",
        text_zh: "这个容器嵌套层数超过限额，没有继续解包，里面的内容没有分析。",
        text_en: "This container is nested deeper than the limit allows. It was not unpacked and its content was not analyzed.",
    },
    Rule {
        id: "cancelled",
        title_zh: "分析被取消",
        title_en: "Run cancelled",
        text_zh: "分析被中途取消，剩余部分没有分析。",
        text_en: "The run was cancelled; the rest was not analyzed.",
    },
    Rule {
        id: "unpack_failed",
        title_zh: "解包失败",
        title_en: "Could not be unpacked",
        text_zh: "识别出了容器格式，但无法完整解包。已解出的部分仍被分析，其余内容不可见。",
        text_en: "The container format was recognised but could not be unpacked in full. What was extracted was analyzed; the rest is not visible.",
    },
    Rule {
        id: "entry_unreadable",
        title_zh: "容器内的文件无法读取",
        title_en: "Entry could not be read",
        text_zh: "容器内的这个文件无法解出（可能已损坏或被加密），因此没有分析。",
        text_en: "This entry could not be extracted from its container (it may be damaged or encrypted), so it was not analyzed.",
    },
    Rule {
        id: "unsafe_path",
        title_zh: "不安全的文件名",
        title_en: "Unsafe entry name",
        text_zh: "容器内有一个文件的名字试图指向容器之外（含 ..），已跳过。正常打包工具不会产生这样的名字。",
        text_en: "An entry's name points outside its container (it contains ..) and was skipped. Ordinary packaging tools do not produce such names.",
    },
    Rule {
        id: "analyzer_timeout",
        title_zh: "分析器超时",
        title_en: "Analyzer timed out",
        text_zh: "一个分析器在这个对象上运行时间超过上限，已放弃等待，它对这个对象的结论缺失。其他分析器不受影响。",
        text_en: "An analyzer ran past its time limit here and was given up on, so its conclusions about this item are missing. Other analyzers are unaffected.",
    },
    Rule {
        id: "unpack_timeout",
        title_zh: "解包超时",
        title_en: "Unpacking timed out",
        text_zh: "解开这个容器的时间超过上限，剩余内容没有解出，也没有分析。",
        text_en: "Unpacking this container ran past its time limit; the rest of its content was not extracted or analyzed.",
    },
    Rule {
        id: "analyzer_failed",
        title_zh: "分析器出错",
        title_en: "Analyzer failed",
        text_zh: "一个分析器在处理时出错，它对这个对象的结论缺失。其他分析器不受影响。",
        text_en: "An analyzer failed here, so its conclusions about this item are missing. Other analyzers are unaffected.",
    },
];
