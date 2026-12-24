//! `ct-agent topology …` and `ct-agent node …` as an operator meets them: the built binary,
//! started as a process with a scrubbed environment and an empty state directory.
//!
//! Acceptance of the scaffold: every command answers; one that is not built says so on stderr
//! and exits non-zero (69); the commands that existed before answer as they did, including
//! what the usage text says about them.

use std::path::Path;
use std::process::{Command, Output, Stdio};
use std::time::{Duration, Instant};

fn agent(args: &[&str], state: &Path) -> Output {
    let mut child = Command::new(env!("CARGO_BIN_EXE_ct-agent"))
        .args(args)
        .env_clear()
        .env("HOME", state)
        .env("CT_AGENT_STATE_DIR", state)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    // A command that waited for something would be a failure of this test, not a hang of it.
    let started = Instant::now();
    loop {
        if child.try_wait().unwrap().is_some() {
            return child.wait_with_output().unwrap();
        }
        if started.elapsed() > Duration::from_secs(20) {
            let _ = child.kill();
            panic!("ct-agent {args:?} did not finish in 20 s");
        }
        std::thread::sleep(Duration::from_millis(20));
    }
}

fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

/// `(family, command)` of every reserved command, as `--help` of the family lists them.
fn listed(family: &str, state: &Path) -> Vec<String> {
    let out = agent(&[family, "--help"], state);
    assert_eq!(out.status.code(), Some(0), "{}", text(&out.stderr));
    text(&out.stdout)
        .lines()
        .skip_while(|l| !l.starts_with("COMMANDS:"))
        .skip(1)
        .take_while(|l| l.starts_with("    "))
        // Only the commands still marked as not built: a finished one does something real.
        .filter(|l| l.contains("[not available yet]"))
        .filter_map(|l| l.split_whitespace().next().map(str::to_string))
        .collect()
}

#[test]
fn every_listed_command_answers_and_an_unfinished_one_says_so_and_fails() {
    let state = tempfile::tempdir().unwrap();
    for family in ["topology", "node"] {
        let commands = listed(family, state.path());
        let _ = &commands;
        for command in commands {
            let out = agent(&[family, &command], state.path());
            let err = text(&out.stderr);
            assert_eq!(out.status.code(), Some(69), "{family} {command}: {err}");
            assert!(err.contains("not available yet"), "{family} {command}: {err}");
            assert!(out.stdout.is_empty(), "{family} {command} wrote to stdout: {}", text(&out.stdout));
            // An argument changes nothing, and `--help` answers with exit 0.
            let with_args = agent(&[family, &command, "--whatever", "x"], state.path());
            assert_eq!(with_args.status.code(), Some(69), "{family} {command}");
            let help = agent(&[family, &command, "--help"], state.path());
            assert_eq!(help.status.code(), Some(0), "{family} {command}");
            let help_text = text(&help.stdout);
            assert!(help_text.contains("(preview)") && help_text.contains("Not available yet"), "{help_text}");
        }
    }
    // A command is never created by being run: the state directory is as empty as it was.
    assert_eq!(std::fs::read_dir(state.path()).unwrap().count(), 0, "a command left something behind");
}

#[test]
fn a_missing_or_unknown_command_is_a_usage_error_with_the_help() {
    let state = tempfile::tempdir().unwrap();
    for family in ["topology", "node"] {
        for args in [vec![family], vec![family, "no-such-command"], vec![family, "--bogus"]] {
            let out = agent(&args, state.path());
            assert_eq!(out.status.code(), Some(1), "{args:?}");
            assert!(text(&out.stderr).contains("COMMANDS:"), "{args:?}: {}", text(&out.stderr));
        }
    }
}

#[test]
fn the_top_level_help_lists_the_new_commands_as_preview_and_changes_nothing_else() {
    let state = tempfile::tempdir().unwrap();
    let out = agent(&["--help"], state.path());
    assert_eq!(out.status.code(), Some(0));
    let help = text(&out.stdout);
    let new: Vec<&str> = help.lines().filter(|l| l.contains("ct-agent topology <command>") || l.contains("ct-agent node <command>")).collect();
    assert_eq!(new.len(), 2, "{help}");
    for line in new {
        assert!(line.contains("preview") && line.contains("not usable yet"), "{line}");
    }
    // Everything else is the text that was there: the two lines out, the rest is the old help.
    let old: String = help.lines().filter(|l| !l.contains("ct-agent topology <command>") && !l.contains("ct-agent node <command>")).map(|l| format!("{l}\n")).collect();
    assert_eq!(old, include_str!("golden/usage-before-topology.txt"));
}

#[test]
fn commands_that_existed_before_answer_as_they_did() {
    let state = tempfile::tempdir().unwrap();
    // An unknown word is still a usage error with the full help, and does not start serving.
    let out = agent(&["frobnicate"], state.path());
    assert_eq!(out.status.code(), Some(1));
    assert!(text(&out.stderr).starts_with("ct-agent: unrecognized argument 'frobnicate'"), "{}", text(&out.stderr));
    // Subcommands with their own usage errors.
    let out = agent(&["manifest"], state.path());
    assert_eq!(out.status.code(), Some(1));
    assert!(text(&out.stderr).starts_with("ct-agent: `manifest` requires a subcommand"), "{}", text(&out.stderr));
    let out = agent(&["harness", "nope"], state.path());
    assert_eq!(out.status.code(), Some(1));
    // The version line.
    let out = agent(&["--version"], state.path());
    assert_eq!(out.status.code(), Some(0));
    assert!(text(&out.stdout).starts_with("ct-agent "));
    // Words that merely contain the new ones are not them.
    for word in ["topologies", "nodes", "Topology", "node-x"] {
        let out = agent(&[word], state.path());
        assert_eq!(out.status.code(), Some(1), "{word}");
        assert!(text(&out.stderr).contains("unrecognized argument"), "{word}: {}", text(&out.stderr));
    }
}
