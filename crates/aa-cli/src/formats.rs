//! Write supplemental format research and checks beside the finished offline report.

use std::collections::BTreeMap;
use std::io::Read;
use std::path::Path;

use aa_core::{Report, UNRECOGNIZED_FORMAT_RULE};
use aa_formats::{Check, MAX_PROFILE_BYTES, Profile, ProfileSet, research_extension};
use serde::Serialize;

pub enum Mode {
    Replay(ProfileSet),
    #[cfg(feature = "ai")]
    Discover,
}

pub fn read_profiles(path: &Path) -> Result<ProfileSet, String> {
    let mut bytes = Vec::new();
    std::fs::File::open(path)
        .and_then(|file| file.take((MAX_PROFILE_BYTES + 1) as u64).read_to_end(&mut bytes))
        .map_err(|error| format!("cannot read {}: {error}", path.display()))?;
    ProfileSet::parse(&bytes).map_err(|error| format!("cannot use {}: {error}", path.display()))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
enum Status {
    NoUsableExtension,
    NoCandidate,
    HeaderLimit,
    NoMatch,
    IncompleteHeader,
    CandidateMatch,
    Ambiguous,
}

#[derive(Serialize)]
struct Attempt {
    profile_id: String,
    format: String,
    source: aa_formats::Source,
    check: Check,
}

#[derive(Serialize)]
struct ArtifactCheck<'a> {
    artifact: &'a str,
    sha256: Option<&'a str>,
    finding_id: &'a str,
    status: Status,
    attempts: Vec<Attempt>,
}

#[derive(Serialize)]
struct Checks<'a> {
    schema_version: u32,
    artifacts: Vec<ArtifactCheck<'a>>,
}

fn json<T: Serialize>(value: &T) -> Result<Vec<u8>, String> {
    let mut bytes = serde_json::to_vec_pretty(value).map_err(|error| error.to_string())?;
    bytes.push(b'\n');
    Ok(bytes)
}

fn verify<'a>(
    report: &'a Report,
    headers: &BTreeMap<String, Vec<u8>>,
    profiles: &[Profile],
    require_extension: bool,
) -> (Checks<'a>, ProfileSet) {
    let mut matches = BTreeMap::new();
    let mut candidates = Vec::<(&Profile, String)>::new();
    for profile in profiles {
        if !candidates.iter().any(|(seen, _)| (!require_extension || seen.extension == profile.extension) && seen.recipe == profile.recipe)
        {
            candidates.push((profile, profile.id()));
        }
    }

    let mut artifacts = Vec::new();
    for finding in report.findings.iter().filter(|finding| finding.rule == UNRECOGNIZED_FORMAT_RULE) {
        let Some(evidence) = finding.evidence.first() else { continue };
        let Ok(index) = report.artifacts.binary_search_by(|artifact| artifact.path.cmp(&evidence.artifact)) else { continue };
        let artifact = &report.artifacts[index];
        let extension = research_extension(finding);
        let mut attempts = Vec::new();
        let status = if require_extension && extension.is_none() {
            Status::NoUsableExtension
        } else if !candidates.iter().any(|(profile, _)| !require_extension || extension == Some(&profile.extension)) {
            Status::NoCandidate
        } else if let Some(header) = headers.get(&artifact.path) {
            let mut matched = Vec::new();
            for (profile, id) in candidates.iter().filter(|(profile, _)| !require_extension || extension == Some(&profile.extension)) {
                let check = profile.recipe.check(artifact, header);
                if matches!(check, Check::Matched { .. }) {
                    matched.push((*profile, id));
                }
                attempts.push(Attempt {
                    profile_id: id.clone(),
                    format: profile.recipe.format.clone(),
                    source: profile.source.clone(),
                    check,
                });
            }
            match matched.as_slice() {
                [(profile, id)] => {
                    matches.insert(*id, *profile);
                    Status::CandidateMatch
                }
                [] if attempts.iter().any(|attempt| matches!(attempt.check, Check::Truncated { .. })) => Status::IncompleteHeader,
                [] => Status::NoMatch,
                _ => Status::Ambiguous,
            }
        } else {
            Status::HeaderLimit
        };
        artifacts.push(ArtifactCheck {
            artifact: &artifact.path,
            sha256: evidence.sha256.as_deref(),
            finding_id: &finding.id,
            status,
            attempts,
        });
    }
    artifacts.sort_by_key(|check| check.artifact);
    (Checks { schema_version: 1, artifacts }, ProfileSet::new(matches.into_values().cloned().collect()))
}

pub fn write(report: &Report, headers: &BTreeMap<String, Vec<u8>>, mode: Mode, dir: &Path) -> Result<(), String> {
    let (checks, mut files) = match mode {
        Mode::Replay(set) => (verify(report, headers, &set.profiles, false).0, Vec::new()),
        #[cfg(feature = "ai")]
        Mode::Discover => {
            use aa_interpret::research;
            let settings = super::ai::settings(&super::AiFlags::default()).ok();
            let research = research::discover(report, settings.as_ref(), &research::Net);
            let profiles: Vec<_> = research.searches.iter().flat_map(|search| search.candidates.iter().cloned()).collect();
            let (checks, matched) = verify(report, headers, &profiles, true);
            for search in &research.searches {
                eprintln!("format discovery .{}: {:?}", search.extension, search.status);
            }
            if research.skipped_extensions > 0 {
                eprintln!("format discovery skipped {} extensions at the search limit", research.skipped_extensions);
            }
            (checks, vec![(research::JSON_NAME, json(&research)?), ("format-profiles.json", json(&matched)?)])
        }
    };
    let matched = checks.artifacts.iter().filter(|item| item.status == Status::CandidateMatch).count();
    eprintln!("format checks: {matched} candidate matches in {} unknown files", checks.artifacts.len());
    files.push(("format-check.json", json(&checks)?));
    for path in aa_app::export::add_files(dir, &files)? {
        println!("{}", path.display());
    }
    Ok(())
}
