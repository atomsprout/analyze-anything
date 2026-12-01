use std::io::Write;
use std::path::Path;
use std::process::{Command, Output};

use serde_json::Value;

const CATALOG: &[u8] = include_bytes!("data/django-en-GB.mo");
const PROFILE: &[u8] = include_bytes!("data/gettext-mo-profile.json");
const ANALYZE: &str = env!("CARGO_BIN_EXE_analyze-anything");

fn success(output: Output) {
    assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
}

fn analyze(input: &Path, folder: &Path, config: &Path) -> Command {
    let mut command = Command::new(ANALYZE);
    command.arg(input).arg("-o").arg(folder).args(["--format", "json"]).env("AA_CONFIG", config);
    command
}

fn json(path: &Path) -> Value {
    serde_json::from_slice(&std::fs::read(path).expect("read result")).expect("parse result")
}

#[test]
fn checks_real_and_invalid_archive_members_against_a_saved_profile() {
    let temp = tempfile::tempdir().expect("temp folder");
    let input = temp.path().join("catalogs.zip");
    let mut archive = zip::ZipWriter::new(std::fs::File::create(&input).expect("create ZIP"));
    let mut wrong_revision = CATALOG.to_vec();
    wrong_revision[4] = 42;
    for (name, data) in [
        ("catalog.mo", CATALOG),
        ("renamed", CATALOG),
        ("wrong.mo", &[0xc9, 0x12, 0x04, 0x95, 0, 0, 0, 0][..]),
        ("truncated.mo", &CATALOG[..7]),
        ("wrong-revision.mo", wrong_revision.as_slice()),
        ("readme.txt", b"ordinary text"),
        ("empty", b""),
    ] {
        archive.start_file(name, zip::write::SimpleFileOptions::default()).expect("member");
        archive.write_all(data).expect("write member");
    }
    archive.finish().expect("finish ZIP");
    let profile = temp.path().join("saved.json");
    let ordinary = temp.path().join("ordinary");
    let checked = temp.path().join("checked");
    let again = temp.path().join("again");
    let config = temp.path().join("absent.toml");
    std::fs::write(&profile, PROFILE).expect("saved profile");

    success(analyze(&input, &ordinary, &config).output().expect("offline analysis"));
    for out in [&checked, &again] {
        success(analyze(&input, out, &config).arg("--format-profile").arg(&profile).output().expect("profile replay"));
    }
    assert_eq!(
        std::fs::read(ordinary.join("report.json")).expect("base"),
        std::fs::read(checked.join("report.json")).expect("same report")
    );
    assert_eq!(
        std::fs::read(checked.join("format-check.json")).expect("checks"),
        std::fs::read(again.join("format-check.json")).expect("repeat checks"),
    );
    success(Command::new(ANALYZE).arg("verify").arg(&checked).output().expect("verify outputs"));

    let report = json(&checked.join("report.json"));
    assert!(
        report["limitations"]
            .as_array()
            .expect("limitations")
            .iter()
            .any(|item| { item["artifact"] == "catalogs.zip/catalog.mo" && item["code"] == "format.structure-unavailable" })
    );
    let results = json(&checked.join("format-check.json"));
    let results = results["artifacts"].as_array().expect("checks");
    assert_eq!(results.len(), 5);
    let get = |name: &str| results.iter().find(|item| item["artifact"] == format!("catalogs.zip/{name}")).expect("member check");
    let correct = get("catalog.mo");
    assert_eq!(correct["status"], "candidate_match");
    assert_eq!(correct["sha256"], "8d221ee381d819fcd094fb5467cb562b6bc260cf46a822acf82c4b5119f87b5a");
    let check = &correct["attempts"][0]["check"];
    assert_eq!(check["confidence"], "heuristic");
    let count = &check["observations"][2];
    assert_eq!(count["field"], "message_count");
    assert_eq!(count["confidence"], "verified");
    assert_eq!(count["evidence"]["location"]["bytes"]["offset"], 8);
    assert_eq!(count["evidence"]["location"]["bytes"]["length"], 4);
    assert_eq!(count["evidence"]["value"], 223);
    assert_eq!(count["evidence"]["sha256"], correct["sha256"]);
    assert_eq!(get("renamed")["status"], "candidate_match");
    assert_eq!(get("wrong.mo")["attempts"][0]["check"]["status"], "signature_mismatch");
    assert_eq!(get("truncated.mo")["status"], "incomplete_header");
    assert_eq!(get("wrong-revision.mo")["attempts"][0]["check"]["status"], "constraint_mismatch");
}

#[cfg(feature = "ai")]
#[test]
fn guided_setup_is_optional_and_offline_still_works_after_setup() {
    use std::process::Stdio;

    let temp = tempfile::tempdir().expect("temp folder");
    let config = temp.path().join("config.toml");
    let run_setup = |key: &[u8]| {
        let mut child = Command::new(ANALYZE)
            .arg("setup")
            .env("AA_CONFIG", &config)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("launch setup");
        child.stdin.take().expect("setup prompt").write_all(key).expect("enter a response");
        child.wait_with_output().expect("setup completes")
    };
    success(run_setup(b"\n"));
    assert!(!config.exists());
    let setup = run_setup(b"mock-discovery-key\n");
    assert!(!String::from_utf8_lossy(&setup.stdout).contains("mock-discovery-key"));
    assert!(!String::from_utf8_lossy(&setup.stderr).contains("mock-discovery-key"));
    success(setup);
    let saved = aa_interpret::config::read_file(&config).expect("read saved settings");
    assert_eq!(saved.discover, Some(true));
    assert!(saved.discovery.is_some());

    let catalog = temp.path().join("catalog.mo");
    let text = temp.path().join("notes.txt");
    let ordinary = temp.path().join("ordinary");
    let offline = temp.path().join("offline");
    let recognized = temp.path().join("recognized");
    std::fs::write(&catalog, CATALOG).expect("catalog bytes");
    std::fs::write(&text, b"ordinary text\n").expect("plain text");
    success(analyze(&catalog, &ordinary, &temp.path().join("unconfigured")).output().expect("no setup needed"));
    success(analyze(&catalog, &offline, &config).arg("--offline").output().expect("skip configured lookup"));
    success(analyze(&text, &recognized, &config).output().expect("configured lookup skips recognized files"));
    assert_eq!(
        std::fs::read(ordinary.join("report.json")).expect("ordinary report"),
        std::fs::read(offline.join("report.json")).expect("offline report")
    );
    assert!(!offline.join("format-research.json").exists());
    assert!(!recognized.join("format-research.json").exists());
}

#[cfg(feature = "ai")]
#[test]
fn opt_in_without_credentials_keeps_the_base_report_and_records_the_reason() {
    let temp = tempfile::tempdir().expect("temp folder");
    let input = temp.path().join("catalog.MO");
    let config = temp.path().join("absent.toml");
    let ordinary = temp.path().join("plain");
    let looked_up = temp.path().join("looked-up");
    std::fs::write(&input, CATALOG).expect("catalog bytes");
    success(analyze(&input, &ordinary, &config).arg("--no-ai").output().expect("plain report"));
    let status = analyze(&input, &looked_up, &config).arg("--no-ai").arg("--discover-format").output().expect("conflicting options");
    assert!(!status.status.success());
    success(analyze(&input, &looked_up, &config).env_remove("ANTHROPIC_API_KEY").arg("--discover-format").output().expect("discovery"));

    assert_eq!(
        std::fs::read(ordinary.join("report.json")).expect("base"),
        std::fs::read(looked_up.join("report.json")).expect("same report")
    );
    let research = json(&looked_up.join("format-research.json"));
    assert_eq!(research["searches"][0]["extension"], "mo");
    assert_eq!(research["searches"][0]["status"], "not_configured");
    let checked = json(&looked_up.join("format-check.json"));
    assert_eq!(checked["artifacts"][0]["status"], "no_candidate");
    success(Command::new(ANALYZE).arg("verify").arg(looked_up).output().expect("verify outputs"));
}

#[test]
fn replay_rejects_unbounded_and_overlapping_profiles() {
    let parsed: Value = serde_json::from_slice(PROFILE).expect("profile fixture");
    for offset in [0, 8191, u64::MAX] {
        let mut bad = parsed.clone();
        bad["profiles"][0]["recipe"]["fields"][0]["offset"] = serde_json::json!(offset);
        let bytes = serde_json::to_vec(&bad).expect("profile bytes");
        assert!(aa_formats::ProfileSet::parse(&bytes).is_err(), "accepted offset {offset}");
    }
}

#[test]
fn two_distinct_matching_profiles_remain_ambiguous() {
    let temp = tempfile::tempdir().expect("temp folder");
    let input = temp.path().join("catalog.mo");
    let config = temp.path().join("absent.toml");
    let checked = temp.path().join("checked");
    let profiles = temp.path().join("profiles.json");
    let mut set: Value = serde_json::from_slice(PROFILE).expect("profile fixture");
    let mut other = set["profiles"][0].clone();
    other["recipe"]["format"] = serde_json::json!("Different candidate");
    other["recipe"]["fields"][0]["constraint"]["values"] = serde_json::json!([0, 1]);
    set["profiles"].as_array_mut().expect("profiles").push(other);
    std::fs::write(&profiles, serde_json::to_vec(&set).expect("profiles")).expect("saved profiles");
    std::fs::write(&input, CATALOG).expect("catalog bytes");
    success(analyze(&input, &checked, &config).arg("--format-profile").arg(profiles).output().expect("profile replay"));
    let checks = json(&checked.join("format-check.json"));
    assert_eq!(checks["artifacts"][0]["status"], "ambiguous");
    assert_eq!(checks["artifacts"][0]["attempts"][0]["check"]["status"], "matched");
    assert_eq!(checks["artifacts"][0]["attempts"][1]["check"]["status"], "matched");
}
