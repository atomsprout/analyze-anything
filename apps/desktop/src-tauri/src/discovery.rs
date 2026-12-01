//! Guided setup and format research for an already finished report.

use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;

use aa_formats::checks;
use aa_interpret::config::{self, DiscoveryProvider, Overrides};
use aa_interpret::research;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use tauri::State;

use crate::state::{AppState, lock};

#[derive(Serialize)]
pub struct DiscoverySettings {
    provider: Option<DiscoveryProvider>,
    automatic: bool,
}

fn path() -> Result<PathBuf, String> {
    config::default_path().ok_or_else(|| "cannot tell where the home folder is".to_string())
}

fn resolved(file: Overrides) -> Result<aa_interpret::Settings, String> {
    config::resolve_discovery(file, &|name| std::env::var(name).ok())
}

#[tauri::command]
pub fn discovery_settings() -> Result<DiscoverySettings, String> {
    let file = config::read_file(&path()?).map_err(|_| "cannot read the AI configuration file")?;
    let automatic = file.discover == Some(true);
    let settings = resolved(file).ok();
    Ok(DiscoverySettings { provider: research::available(settings.as_ref()), automatic })
}

#[tauri::command]
pub fn discovery_configure(provider: DiscoveryProvider, key: String, automatic: bool) -> Result<DiscoverySettings, String> {
    let path = path()?;
    if key.trim().is_empty() {
        if discovery_settings()?.provider != Some(provider) {
            return Err("enter an API key to use this provider".into());
        }
        config::set_discovery_automatic(&path, automatic)?;
    } else {
        config::setup_discovery(&path, provider, &key, automatic)?;
    }
    discovery_settings()
}

#[derive(Serialize, Deserialize)]
pub struct ResultFiles {
    pub research: Value,
    pub check: Value,
    pub profiles: Value,
}

#[derive(Serialize)]
pub struct Plan {
    settings: DiscoverySettings,
    extensions: Vec<String>,
    live: bool,
    saved: Option<ResultFiles>,
}

fn keep_path(folder: &Path, id: &str) -> Result<PathBuf, String> {
    if id.is_empty() || !id.bytes().all(|byte| byte.is_ascii_alphanumeric() || byte == b'-') {
        return Err("no such report".into());
    }
    Ok(folder.join(format!("{id}.formats.json")))
}

fn load(folder: &Path, id: &str) -> Option<ResultFiles> {
    let bytes = std::fs::read(keep_path(folder, id).ok()?).ok()?;
    serde_json::from_slice(&bytes).ok()
}

fn json(value: &Value) -> Result<Vec<u8>, String> {
    let mut bytes = serde_json::to_vec_pretty(value).map_err(|error| error.to_string())?;
    bytes.push(b'\n');
    Ok(bytes)
}

pub fn export_files(folder: &Path, id: &str) -> Result<Vec<(&'static str, Vec<u8>)>, String> {
    let Some(files) = load(folder, id) else { return Ok(Vec::new()) };
    Ok(vec![
        (research::JSON_NAME, json(&files.research)?),
        ("format-check.json", json(&files.check)?),
        ("format-profiles.json", json(&files.profiles)?),
    ])
}

#[tauri::command]
pub fn discovery_plan(state: State<'_, AppState>, id: String) -> Result<Plan, String> {
    let report = state.report(&id)?;
    let settings = discovery_settings()?;
    let extensions = research::extensions(&report).into_iter().map(str::to_owned).collect();
    let live = lock(&state.format_headers).as_ref().is_some_and(|(report_id, headers)| report_id == &id && !headers.is_empty());
    Ok(Plan { settings, extensions, live, saved: load(&state.ai_folder, &id) })
}

struct Busy<'a>(&'a std::sync::atomic::AtomicBool);

impl Drop for Busy<'_> {
    fn drop(&mut self) {
        self.0.store(false, Ordering::SeqCst);
    }
}

#[tauri::command]
pub async fn discovery_run(state: State<'_, AppState>, id: String) -> Result<ResultFiles, String> {
    let report = state.report(&id)?;
    let target = keep_path(&state.ai_folder, &id)?;
    if research::extensions(&report).is_empty() {
        return Err("this report has no usable extensions to look up".into());
    }
    let headers = lock(&state.format_headers)
        .as_ref()
        .filter(|(report_id, headers)| report_id == &id && !headers.is_empty())
        .map(|(_, headers)| headers.clone())
        .ok_or("analyze the file again to capture its header")?;
    let settings = resolved(config::read_file(&path()?).map_err(|_| "cannot read the AI configuration file")?)?;
    if research::available(Some(&settings)).is_none() {
        return Err("set up an API key for format lookup".into());
    }
    if state.discovering.swap(true, Ordering::SeqCst) {
        return Err("format lookup is already in progress".into());
    }
    let _busy = Busy(&state.discovering);
    let files = tauri::async_runtime::spawn_blocking(move || {
        let research = research::discover(&report, Some(&settings), &research::Net);
        let (checks, profiles) = checks::verify(&report, &headers, &research.profiles(), true);
        let serialize = |err: serde_json::Error| err.to_string();
        Ok::<_, String>(ResultFiles {
            research: serde_json::to_value(research).map_err(serialize)?,
            check: serde_json::to_value(checks).map_err(serialize)?,
            profiles: serde_json::to_value(profiles).map_err(serialize)?,
        })
    })
    .await
    .map_err(|error| error.to_string())??;
    state.history.entry(&id).map_err(|error| error.to_string())?;
    std::fs::create_dir_all(&state.ai_folder).map_err(|error| error.to_string())?;
    let bytes = serde_json::to_vec(&files).map_err(|error| error.to_string())?;
    std::fs::write(target, bytes).map_err(|error| error.to_string())?;
    Ok(files)
}
