//! Actual execution-scope accounting for the Pi controller.
//!
//! Values are read from the cgroup named by `/proc/self/cgroup`, not from the
//! service unit, SSH parent, or peak of a sibling scope. Missing files remain
//! explicitly unavailable and are never synthesized.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScopeSnapshot {
    pub cgroup: String,
    pub values: BTreeMap<String, String>,
    pub unavailable: Vec<String>,
}

pub fn read_self_scope() -> ScopeSnapshot {
    match cgroup_relative_path(Path::new("/proc/self/cgroup")) {
        Ok(relative) => read_scope(Path::new("/sys/fs/cgroup"), &relative),
        Err(detail) => ScopeSnapshot {
            cgroup: detail,
            values: BTreeMap::new(),
            unavailable: vec![
                "cgroup".to_owned(),
                "memory.current".to_owned(),
                "memory.peak".to_owned(),
                "memory.swap.current".to_owned(),
                "cpu.stat".to_owned(),
                "pids.current".to_owned(),
            ],
        },
    }
}

pub fn read_scope(root: &Path, relative: &str) -> ScopeSnapshot {
    let relative = relative.trim_start_matches('/');
    let mut cgroup = root.to_path_buf();
    for part in relative.split('/').filter(|part| !part.is_empty()) {
        if part == ".." {
            return ScopeSnapshot {
                cgroup: "<invalid>".to_owned(),
                values: BTreeMap::new(),
                unavailable: vec!["cgroup".to_owned()],
            };
        }
        cgroup.push(part);
    }
    let mut values = BTreeMap::new();
    let mut unavailable = Vec::new();
    for name in [
        "memory.high",
        "memory.max",
        "memory.swap.max",
        "cpu.max",
        "pids.max",
        "memory.current",
        "memory.peak",
        "memory.swap.current",
        "pids.current",
        "cpu.stat",
    ] {
        match fs::read_to_string(cgroup.join(name)) {
            Ok(value) => {
                values.insert(name.to_owned(), value.trim().to_owned());
            }
            Err(_) => unavailable.push(name.to_owned()),
        }
    }
    ScopeSnapshot {
        cgroup: cgroup.to_string_lossy().into_owned(),
        values,
        unavailable,
    }
}

fn cgroup_relative_path(path: &Path) -> Result<String, String> {
    let text = fs::read_to_string(path).map_err(|_| "cgroup unavailable".to_owned())?;
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix("0::") {
            if rest.starts_with('/') && !rest.split('/').any(|part| part == "..") {
                return Ok(rest.to_owned());
            }
        }
    }
    Err("cgroup v2 self path unavailable".to_owned())
}

pub fn memory_peak_bytes(snapshot: &ScopeSnapshot) -> Option<u64> {
    snapshot.values.get("memory.peak")?.parse().ok()
}

pub fn cpu_usage_usec(snapshot: &ScopeSnapshot) -> Option<u64> {
    let stat = snapshot.values.get("cpu.stat")?;
    stat.lines().find_map(|line| {
        let mut parts = line.split_whitespace();
        match (parts.next(), parts.next()) {
            (Some("usage_usec"), Some(value)) => value.parse().ok(),
            _ => None,
        }
    })
}

pub fn format_report(snapshot: &ScopeSnapshot) -> String {
    let mut lines = vec![format!("cgroup={}", snapshot.cgroup)];
    for (name, value) in &snapshot.values {
        lines.push(format!("{name}={value}"));
    }
    if !snapshot.unavailable.is_empty() {
        lines.push(format!("unavailable={}", snapshot.unavailable.join(",")));
    }
    lines.join("\n")
}

#[allow(dead_code)]
fn scope_path(root: &Path, relative: &str) -> PathBuf {
    root.join(relative.trim_start_matches('/'))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fabricated_scope_reads_actual_limits_and_leaves_missing_values_explicit() {
        let dir = tempfile::tempdir().unwrap();
        let scope = dir.path().join("user.slice/app.slice/watchdog.scope");
        fs::create_dir_all(&scope).unwrap();
        fs::write(scope.join("memory.high"), "100663296\n").unwrap();
        fs::write(scope.join("memory.max"), "167772160\n").unwrap();
        fs::write(scope.join("memory.swap.max"), "67108864\n").unwrap();
        fs::write(scope.join("cpu.max"), "25000 100000\n").unwrap();
        fs::write(scope.join("pids.max"), "64\n").unwrap();
        fs::write(scope.join("memory.current"), "1011712\n").unwrap();
        fs::write(scope.join("memory.peak"), "1765376\n").unwrap();
        fs::write(
            scope.join("cpu.stat"),
            "usage_usec 122329\nuser_usec 41941\nsystem_usec 80388\n",
        )
        .unwrap();
        let snapshot = read_scope(dir.path(), "/user.slice/app.slice/watchdog.scope");
        assert_eq!(memory_peak_bytes(&snapshot), Some(1_765_376));
        assert_eq!(cpu_usage_usec(&snapshot), Some(122_329));
        assert_eq!(snapshot.values.get("memory.high").unwrap(), "100663296");
        assert!(snapshot.unavailable.contains(&"pids.current".to_owned()));
    }

    #[test]
    fn cgroup_escape_is_rejected() {
        let snapshot = read_scope(Path::new("/tmp/fixture"), "/../../outside");
        assert_eq!(snapshot.cgroup, "<invalid>");
    }
}
