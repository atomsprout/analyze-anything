//! Apply profiles to captured headers of a finished report.

use std::collections::BTreeMap;

use aa_core::{Report, UNRECOGNIZED_FORMAT_RULE};
use serde::Serialize;

use crate::{Check, Profile, ProfileSet, Source, research_extension};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Status {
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
    source: Source,
    check: Check,
}

#[derive(Serialize)]
pub struct ArtifactCheck<'a> {
    artifact: &'a str,
    sha256: Option<&'a str>,
    finding_id: &'a str,
    pub status: Status,
    attempts: Vec<Attempt>,
}

#[derive(Serialize)]
pub struct Checks<'a> {
    schema_version: u32,
    pub artifacts: Vec<ArtifactCheck<'a>>,
}

pub fn verify<'a>(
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
