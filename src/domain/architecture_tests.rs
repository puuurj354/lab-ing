//! Automated Clean Architecture Dependency Rule guardrails.
//!
//! Ensures inward-only dependencies across layers:
//! - `src/domain/` never imports `crate::infra`, `crate::ui`, `crate::app`, or `egui`.
//! - `src/infra/`  never imports `crate::ui`, `crate::app`, or `egui`.
//! - `src/ui/`     never imports `crate::app`.

use std::fs;
use std::path::{Path, PathBuf};

fn collect_rs_files(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let p = entry.path();
        if p.is_dir() {
            collect_rs_files(&p, out);
        } else if p.extension().and_then(|s| s.to_str()) == Some("rs") {
            out.push(p);
        }
    }
}

fn find_forbidden_tokens(dir: &Path, forbidden: &[&str]) -> Vec<String> {
    let mut files = Vec::new();
    collect_rs_files(dir, &mut files);
    files.sort();
    let mut violations = Vec::new();
    for file in files {
        if file.ends_with("architecture_tests.rs") {
            continue;
        }
        let Ok(content) = fs::read_to_string(&file) else {
            continue;
        };
        for (line_no, line) in content.lines().enumerate() {
            let code = line.split("//").next().unwrap_or("");
            for &pat in forbidden {
                if code.contains(pat) {
                    violations.push(format!("{}:{}: forbidden '{}' in `{}`", file.display(), line_no + 1, pat, line.trim()));
                }
            }
        }
    }
    violations
}

#[test]
fn clean_architecture_dependency_rule_is_strictly_enforced() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");

    let domain_v = find_forbidden_tokens(
        &root.join("domain"),
        &["crate::infra", "crate::ui", "crate::app", "egui::", "use egui"],
    );
    assert!(
        domain_v.is_empty(),
        "Domain layer must not depend on infra, ui, app, or egui:\n{}",
        domain_v.join("\n")
    );

    let infra_v = find_forbidden_tokens(
        &root.join("infra"),
        &["crate::ui", "crate::app", "egui::", "use egui"],
    );
    assert!(
        infra_v.is_empty(),
        "Infra layer must not depend on ui, app, or egui:\n{}",
        infra_v.join("\n")
    );

    let ui_v = find_forbidden_tokens(&root.join("ui"), &["crate::app"]);
    assert!(
        ui_v.is_empty(),
        "UI layer must not depend on app orchestrator:\n{}",
        ui_v.join("\n")
    );
}
