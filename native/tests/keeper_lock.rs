//! The lock of a keeper's state, on every system the agent is released for (ci.yml, `platforms`):
//! two commands that sign at the same time would give two different objects the same number.

use ct_agent::topology::keeper::state::{take_lock, StateError};
use std::time::Duration;

#[test]
fn a_second_command_waits_and_is_refused_until_the_first_has_ended() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = std::fs::canonicalize(tmp.path()).unwrap().join("keeper").join("home"); // both are created, closed to others
    let first = take_lock(&dir, Duration::from_millis(100)).unwrap();
    assert!(matches!(take_lock(&dir, Duration::from_millis(100)), Err(StateError::Busy(_))));
    drop(first);
    take_lock(&dir, Duration::from_millis(100)).unwrap();
}
