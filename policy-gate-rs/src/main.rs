//! CI/CD policy gate: fails the build when newly added code uses MD5 or SHA-1.
//! It takes the added lines from `git diff` and the findings from the Tree-sitter AST scanner,
//! so comments, strings and old untouched code do not block anyone.
//! Exit codes: 0 = pass, 1 = policy violation, 2 = the gate could not run.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::process::{exit, Command};
use std::{env, fs};

const BANNED: [&str; 2] = ["MD5", "SHA-1"];
const EXTENSIONS: [&str; 10] = ["py", "java", "go", "c", "cc", "cpp", "cxx", "h", "hpp", "js"];

type Added = BTreeMap<String, BTreeSet<u64>>;

/// Added line numbers per file, read from `git diff --unified=0`.
fn added_lines(diff: &str) -> Added {
    let mut added = Added::new();
    let mut file: Option<String> = None;
    let mut in_header = false;
    for line in diff.lines() {
        if line.starts_with("diff --git ") {
            in_header = true;
            file = None;
        } else if in_header && line.starts_with("+++ ") {
            file = line[4..].strip_prefix("b/").map(|p| p.trim_end().to_string());
        } else if line.starts_with("@@ ") {
            in_header = false;
            let Some(name) = &file else { continue };
            let Some(new) = line.split_whitespace().find(|p| p.starts_with('+')) else { continue };
            let mut parts = new[1..].split(',');
            let start: u64 = parts.next().and_then(|v| v.parse().ok()).unwrap_or(0);
            let count: u64 = parts.next().and_then(|v| v.parse().ok()).unwrap_or(1);
            added.entry(name.clone()).or_default().extend(start..start + count);
        }
    }
    added
}

fn fail(message: &str) -> ! {
    eprintln!("POLICY GATE ERROR: {message}");
    exit(2);
}

fn git(args: &[&str]) -> String {
    let out = Command::new("git").args(args).output().unwrap_or_else(|e| fail(&format!("cannot run git: {e}")));
    if !out.status.success() {
        fail(&format!("git failed: {}", String::from_utf8_lossy(&out.stderr).trim()));
    }
    String::from_utf8_lossy(&out.stdout).into_owned()
}

fn scan(scanner: &Path, file: &Path, work: &Path) -> Vec<serde_json::Value> {
    let report = work.join("findings_rust.json");
    let _ = fs::remove_file(&report);
    let out = Command::new(scanner).arg(file).current_dir(work).output()
        .unwrap_or_else(|e| fail(&format!("cannot run the scanner {}: {e}", scanner.display())));
    if !out.status.success() {
        fail(&format!("the scanner failed on {}", file.display()));
    }
    let text = fs::read_to_string(&report).unwrap_or_else(|e| fail(&format!("no scanner report: {e}")));
    serde_json::from_str(&text).unwrap_or_else(|e| fail(&format!("bad scanner report: {e}")))
}

fn main() {
    let mut base: Option<String> = None;
    let mut staged = false;
    let mut excludes: Vec<String> = Vec::new();
    let mut scanner: Option<PathBuf> = None;
    let mut args = env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--staged" => staged = true,
            "--base" => base = args.next(),
            "--exclude" => excludes.extend(args.next()),
            "--scanner" => scanner = args.next().map(PathBuf::from),
            other => fail(&format!("unknown argument {other}")),
        }
    }
    if staged == base.is_some() {
        fail("use exactly one of --staged or --base <commit or branch>");
    }

    let root = PathBuf::from(git(&["rev-parse", "--show-toplevel"]).trim());
    let exe = format!("ast-scanner-rs/target/release/ast-scanner-rs{}", env::consts::EXE_SUFFIX);
    let scanner = scanner.unwrap_or_else(|| root.join(exe));
    let scanner = fs::canonicalize(&scanner)
        .unwrap_or_else(|_| fail(&format!("scanner not found: {}", scanner.display())));

    let range = base.map(|b| format!("{b}...HEAD")).unwrap_or_else(|| "--cached".to_string());
    let diff = git(&["-c", "core.quotepath=off", "diff", "--unified=0", "--no-color", "--no-ext-diff",
        "--src-prefix=a/", "--dst-prefix=b/", "--diff-filter=AMR", &range]);

    let work = env::temp_dir().join(format!("policy-gate-{}", std::process::id()));
    fs::create_dir_all(&work).unwrap_or_else(|e| fail(&format!("no temp folder: {e}")));

    let (mut checked, mut violations) = (0, 0);
    for (name, lines) in added_lines(&diff) {
        let ext = Path::new(&name).extension().and_then(|e| e.to_str()).unwrap_or("").to_lowercase();
        if !EXTENSIONS.contains(&ext.as_str()) || excludes.iter().any(|x| name.starts_with(x.as_str())) {
            continue;
        }
        checked += 1;
        for f in scan(&scanner, &root.join(&name), &work) {
            let algo = f["algorithm"].as_str().unwrap_or("");
            let line = f["line"].as_u64().unwrap_or(0);
            if BANNED.contains(&algo) && lines.contains(&line) {
                violations += 1;
                println!("BLOCKED {name}:{line}  {algo} is not allowed, use SHA-256 or SHA-3");
            }
        }
    }
    let _ = fs::remove_dir_all(&work);

    println!("Policy gate: {checked} changed source file(s) checked, {violations} violation(s).");
    if violations > 0 {
        println!("BUILD FAILED");
        exit(1);
    }
    println!("BUILD PASSED");
}

#[cfg(test)]
mod tests {
    use super::*;

    const DIFF: &str = "diff --git a/app.py b/app.py\n--- a/app.py\n+++ b/app.py\n@@ -2,0 +3,2 @@\n+x\n+++ b/fake.py\n@@ -9 +11 @@\n-a\n+b\n";

    #[test]
    fn reads_added_line_numbers() {
        assert_eq!(added_lines(DIFF)["app.py"], BTreeSet::from([3, 4, 11]));
    }

    #[test]
    fn added_text_that_looks_like_a_header_is_not_a_file() {
        assert_eq!(added_lines(DIFF).len(), 1);
    }

    #[test]
    fn pure_deletions_add_nothing() {
        let diff = "diff --git a/a.py b/a.py\n--- a/a.py\n+++ b/a.py\n@@ -4,2 +3,0 @@\n-x\n-y\n";
        assert!(added_lines(diff)["a.py"].is_empty());
    }
}
