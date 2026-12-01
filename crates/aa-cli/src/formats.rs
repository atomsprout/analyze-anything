//! Write supplemental format research and checks beside the finished offline report.

use std::collections::BTreeMap;
use std::io::Read;
use std::path::Path;

use aa_core::Report;
use aa_formats::checks::{Status, verify};
use aa_formats::{MAX_PROFILE_BYTES, ProfileSet};
use serde::Serialize;

pub enum Mode {
    Replay(ProfileSet),
    #[cfg(feature = "ai")]
    Discover {
        explicit: bool,
    },
}

pub fn read_profiles(path: &Path) -> Result<ProfileSet, String> {
    let mut bytes = Vec::new();
    std::fs::File::open(path)
        .and_then(|file| file.take((MAX_PROFILE_BYTES + 1) as u64).read_to_end(&mut bytes))
        .map_err(|error| format!("cannot read {}: {error}", path.display()))?;
    ProfileSet::parse(&bytes).map_err(|error| format!("cannot use {}: {error}", path.display()))
}

fn json<T: Serialize>(value: &T) -> Result<Vec<u8>, String> {
    let mut bytes = serde_json::to_vec_pretty(value).map_err(|error| error.to_string())?;
    bytes.push(b'\n');
    Ok(bytes)
}

pub fn write(report: &Report, headers: &BTreeMap<String, Vec<u8>>, mode: Mode, dir: &Path) -> Result<(), String> {
    let (checks, mut files) = match mode {
        Mode::Replay(set) => (verify(report, headers, &set.profiles, false).0, Vec::new()),
        #[cfg(feature = "ai")]
        Mode::Discover { explicit } => {
            use aa_interpret::research;
            let settings = super::ai::discovery_settings().ok();
            if !explicit && (research::extensions(report).is_empty() || research::available(settings.as_ref()).is_none()) {
                return Ok(());
            }
            let research = research::discover(report, settings.as_ref(), &research::Net);
            let profiles = research.profiles();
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
