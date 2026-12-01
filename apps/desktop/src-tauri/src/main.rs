//! Analyze Anything, the desktop app: a window around the same engine as the `analyze-anything` command.
//!
//! The program has two roles. Started normally it shows the window. Started with `--worker` it
//! is a worker process (see `aa-worker`): it analyzes one input for the window that started it
//! and never opens a window itself. The window never analyzes anything in its own process.
//! Started with `mcp` it serves one report to a program that writes an AI interpretation.

// No console window next to the app on Windows.
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod ai;
mod commands;
mod discovery;
mod menu;
mod report_page;
mod selftest;
mod state;

/// The argument that makes the program a worker.
const WORKER_FLAG: &str = "--worker";

fn main() {
    let mut arguments = std::env::args_os().skip(1);
    let first = arguments.next();
    if first.as_deref().is_some_and(|argument| argument == WORKER_FLAG) {
        aa_worker::serve_process(std::io::stdin().lock(), std::io::stdout());
        return;
    }
    // Started as `mcp <report.json>`, it is the read-only tool server of an AI interpretation
    // that was handed to another program (see `ai.rs`); no window then either.
    if first.as_deref().is_some_and(|argument| argument == "mcp") {
        let rest: Vec<std::ffi::OsString> = arguments.collect();
        if let Err(error) = ai::serve(&rest) {
            eprintln!("error: {error}");
            std::process::exit(1);
        }
        return;
    }
    #[cfg(windows)]
    if tauri::webview_version().is_err() {
        let _ = rfd::MessageDialog::new()
            .set_title("Analyze Anything")
            .set_level(rfd::MessageLevel::Error)
            .set_description(
                "Microsoft Edge WebView2 Runtime is unavailable. Run the Analyze Anything offline installer to install it, then try again.",
            )
            .show();
        std::process::exit(1);
    }
    // A file or folder named on the command line is opened at once, like one dropped on the window.
    let initial = first.map(std::path::PathBuf::from).filter(|path| path.exists());
    commands::run(initial);
}
