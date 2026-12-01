//! Bounded, offline checks for declarative descriptions of otherwise unknown file headers.

pub mod checks;

use aa_core::{Artifact, Evidence, FILE_EXTENSION_FIELD, FORMAT_HEADER_BYTES, Location, UNRECOGNIZED_FORMAT_RULE};
use serde::{Deserialize, Serialize};

pub const SCHEMA_VERSION: u32 = 1;
pub const MAX_PROFILES: usize = 24;
pub const MAX_PROFILE_BYTES: usize = 512 * 1024;
const MAX_FIELDS: usize = 12;

/// The only part of a finding that may be sent for format research. Filenames, paths and bytes
/// stay out of the request even when they appear elsewhere in the finding.
pub fn research_extension(finding: &aa_core::Finding) -> Option<&str> {
    if finding.rule != UNRECOGNIZED_FORMAT_RULE {
        return None;
    }
    finding.evidence.iter().find_map(|item| match &item.location {
        Location::Field(field) if field == FILE_EXTENSION_FIELD => item.value.as_str().filter(|value| valid_extension(value)),
        _ => None,
    })
}

pub fn valid_extension(extension: &str) -> bool {
    (1..=16).contains(&extension.len())
        && extension.bytes().all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit())
        && extension.bytes().any(|byte| byte.is_ascii_lowercase())
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Source {
    pub url: String,
    pub title: String,
}

impl Source {
    pub fn valid(&self) -> bool {
        // A source is displayed as attribution. It never becomes a local fetch request.
        let url = self.url.strip_prefix("https://").unwrap_or_default();
        let host = url.split(['/', '?', '#']).next().unwrap_or_default();
        self.url.len() <= 2048
            && url.is_ascii()
            && !url.bytes().any(|byte| byte.is_ascii_control() || byte.is_ascii_whitespace() || matches!(byte, b'\\' | b'"' | b'<' | b'>'))
            && host.contains('.')
            && host.bytes().all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-'))
            && label(&self.title, 256)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Profile {
    pub extension: String,
    pub source: Source,
    pub recipe: Recipe,
}

impl Profile {
    pub fn validate(&self) -> Result<(), &'static str> {
        if !valid_extension(&self.extension) {
            return Err("invalid extension");
        }
        if !self.source.valid() {
            return Err("invalid source");
        }
        self.recipe.validate()
    }

    pub fn id(&self) -> String {
        aa_core::sha256_hex(aa_core::canonical_json(self).as_bytes())
    }
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProfileSet {
    pub schema_version: u32,
    pub profiles: Vec<Profile>,
}

impl ProfileSet {
    pub fn new(profiles: Vec<Profile>) -> Self {
        ProfileSet { schema_version: SCHEMA_VERSION, profiles }
    }

    pub fn parse(bytes: &[u8]) -> Result<Self, String> {
        if bytes.len() > MAX_PROFILE_BYTES {
            return Err("profile file exceeds 512 KiB".into());
        }
        let set: Self = serde_json::from_slice(bytes).map_err(|error| error.to_string())?;
        if set.schema_version != SCHEMA_VERSION {
            return Err(format!("unsupported format profile schema {}", set.schema_version));
        }
        if set.profiles.len() > MAX_PROFILES {
            return Err(format!("more than {MAX_PROFILES} profiles"));
        }
        for (index, profile) in set.profiles.iter().enumerate() {
            profile.validate().map_err(|error| format!("profile {}: {error}", index + 1))?;
        }
        Ok(set)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Recipe {
    pub format: String,
    signature: Signature,
    fields: Vec<Field>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Signature {
    offset: usize,
    hex: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Field {
    name: String,
    offset: usize,
    encoding: Encoding,
    constraint: Constraint,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Encoding {
    U8,
    U16Le,
    U16Be,
    U32Le,
    U32Be,
}

impl Encoding {
    const fn width(self) -> usize {
        match self {
            Encoding::U8 => 1,
            Encoding::U16Le | Encoding::U16Be => 2,
            Encoding::U32Le | Encoding::U32Be => 4,
        }
    }

    fn read(self, bytes: &[u8]) -> Option<u64> {
        match self {
            Encoding::U8 => bytes.first().copied().map(u64::from),
            Encoding::U16Le => bytes.try_into().ok().map(u16::from_le_bytes).map(u64::from),
            Encoding::U16Be => bytes.try_into().ok().map(u16::from_be_bytes).map(u64::from),
            Encoding::U32Le => bytes.try_into().ok().map(u32::from_le_bytes).map(u64::from),
            Encoding::U32Be => bytes.try_into().ok().map(u32::from_be_bytes).map(u64::from),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
enum Constraint {
    Any,
    Range { min: u64, max: u64 },
    OneOf { values: Vec<u64> },
    FileSize { min: u64 },
}

impl Constraint {
    fn valid(&self, encoding: Encoding) -> bool {
        let max_value = (1 << (8 * encoding.width())) - 1;
        match self {
            Constraint::Any => true,
            Constraint::Range { min, max } => min <= max && *max <= max_value && (*min != 0 || *max != max_value),
            Constraint::OneOf { values } => (1..=16).contains(&values.len()) && values.iter().all(|value| *value <= max_value),
            Constraint::FileSize { min } => *min <= max_value,
        }
    }

    fn accepts(&self, value: u64, size: u64) -> bool {
        match self {
            Constraint::Any => true,
            Constraint::Range { min, max } => (*min..=*max).contains(&value),
            Constraint::OneOf { values } => values.contains(&value),
            Constraint::FileSize { min } => (*min..=size).contains(&value),
        }
    }
}

fn label(value: &str, max: usize) -> bool {
    !value.trim().is_empty() && value.len() <= max && !value.chars().any(char::is_control)
}

fn end(offset: usize, length: usize) -> Option<usize> {
    offset.checked_add(length).filter(|end| *end <= FORMAT_HEADER_BYTES)
}

fn read(header: &[u8], offset: usize, length: usize) -> Option<&[u8]> {
    header.get(offset..end(offset, length)?)
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Observation {
    /// The field label from the candidate profile. Evidence verifies the read at that position.
    pub field: String,
    pub confidence: aa_core::Confidence,
    pub evidence: Evidence,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum Check {
    SignatureMismatch,
    Truncated { offset: usize, length: usize },
    ConstraintMismatch { field: String, offset: usize, length: usize },
    Matched { confidence: aa_core::Confidence, observations: Vec<Observation> },
}

impl Recipe {
    fn signature_bytes(&self) -> Option<Vec<u8>> {
        let hex = &self.signature.hex;
        if !(4..=64).contains(&hex.len()) {
            return None;
        }
        hex::decode(hex).ok()
    }

    fn validate(&self) -> Result<(), &'static str> {
        if !label(&self.format, 128) || !(1..=MAX_FIELDS).contains(&self.fields.len()) {
            return Err("invalid format name or field count");
        }
        let signature = self.signature_bytes().ok_or("signature must contain 2–32 hex-encoded bytes")?;
        let signature_end = end(self.signature.offset, signature.len()).ok_or("signature is outside the header")?;
        let mut ranges = vec![(self.signature.offset, signature_end)];
        let mut names = std::collections::BTreeSet::new();
        let mut constrained = false;
        for field in &self.fields {
            if !label(&field.name, 64) || !names.insert(&field.name) {
                return Err("invalid or duplicate field name");
            }
            let end = end(field.offset, field.encoding.width()).ok_or("field is outside the header")?;
            if ranges.iter().any(|&(start, stop)| field.offset < stop && start < end) {
                return Err("overlapping header positions");
            }
            if !field.constraint.valid(field.encoding) {
                return Err("invalid field constraint");
            }
            constrained |= field.constraint != Constraint::Any;
            ranges.push((field.offset, end));
        }
        if !constrained {
            return Err("at least one independent structural constraint is required");
        }
        Ok(())
    }

    pub fn check(&self, artifact: &Artifact, header: &[u8]) -> Check {
        let Some(signature) = self.signature_bytes() else { return Check::SignatureMismatch };
        let offset = self.signature.offset;
        let length = signature.len();
        let Some(actual) = read(header, offset, length) else { return Check::Truncated { offset, length } };
        if actual != signature {
            return Check::SignatureMismatch;
        }
        let mut observations = vec![Observation {
            field: "signature".into(),
            confidence: aa_core::Confidence::Verified,
            evidence: Evidence::bytes(artifact, offset as u64, length as u64, hex::encode(actual)),
        }];
        for field in &self.fields {
            let offset = field.offset;
            let length = field.encoding.width();
            let Some(value) = read(header, offset, length).and_then(|bytes| field.encoding.read(bytes)) else {
                return Check::Truncated { offset, length };
            };
            if !field.constraint.accepts(value, artifact.size) {
                return Check::ConstraintMismatch { field: field.name.clone(), offset, length };
            }
            observations.push(Observation {
                field: field.name.clone(),
                confidence: aa_core::Confidence::Verified,
                evidence: Evidence::bytes(artifact, offset as u64, length as u64, value),
            });
        }
        Check::Matched { confidence: aa_core::Confidence::Heuristic, observations }
    }
}
