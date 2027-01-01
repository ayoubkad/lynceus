//! M6A RED → GREEN acceptance tests for `crates/core-intel` (A1, A3, A4).
//!
//! Covers:
//! 1. Deterministic lockfile parsing: `package-lock.json` (v1/v2/v3), `Pipfile.lock`,
//!    `pnpm-lock.yaml` (v5/v6/v9), malformed/oversized fail-closed, clean SQLite reopen.
//! 2. Versioned dependency summaries (`summaries_digest`) & sound `A3` resolution:
//!    pinned + summarized -> `CompleteWithinScope` + unreachability certificate;
//!    unsummarized OR unpinned -> `Unresolved` -> `Indeterminate` (no dismissal).
//! 3. TypeScript re-exports (`export { a, b as c } from`, `export * from`, `export * as ns from`)
//!    and `@decorator` extraction on classes, methods, and properties.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use core_intel::{
    CallGraph, CoverageBuildInput, DependencySummaryCatalog, DependencySummaryEntry,
    IncrementalIndex, Language, RepoSession, build_coverage_report,
    build_coverage_report_with_catalog, parse_file_syntax,
};
use core_policy::{CoverageStatus, PolicyVersion, TargetResolution, sha256_digest};

struct TempDir(PathBuf);

impl TempDir {
    fn new(label: &str) -> Self {
        let mut rng = [0u8; 8];
        getrandom::fill(&mut rng).unwrap();
        let hex: String = rng.iter().map(|b| format!("{b:02x}")).collect();
        let path = std::env::temp_dir().join(format!("lynceus-m6a-intel-{label}-{hex}"));
        fs::create_dir_all(&path).unwrap();
        Self(path)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        if self.0.exists() {
            make_writable(&self.0);
            let _ = fs::remove_dir_all(&self.0);
        }
    }
}

#[cfg(unix)]
fn make_writable(p: &Path) {
    use std::os::unix::fs::PermissionsExt;
    if let Ok(meta) = fs::symlink_metadata(p) {
        if meta.file_type().is_dir() {
            let _ = fs::set_permissions(p, fs::Permissions::from_mode(0o700));
            if let Ok(rd) = fs::read_dir(p) {
                for entry in rd.flatten() {
                    make_writable(&entry.path());
                }
            }
        } else if meta.file_type().is_file() {
            let _ = fs::set_permissions(p, fs::Permissions::from_mode(0o600));
        }
    }
}

#[cfg(not(unix))]
fn make_writable(p: &Path) {
    if let Ok(meta) = fs::symlink_metadata(p) {
        let mut perms = meta.permissions();
        perms.set_readonly(false);
        let _ = fs::set_permissions(p, perms);
    }
}

fn git(repo: &Path, args: &[&str]) -> String {
    let out = Command::new("git")
        .current_dir(repo)
        .env("GIT_AUTHOR_NAME", "Lynceus Test")
        .env("GIT_AUTHOR_EMAIL", "test@lynceus.local")
        .env("GIT_COMMITTER_NAME", "Lynceus Test")
        .env("GIT_COMMITTER_EMAIL", "test@lynceus.local")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .args(args)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "git {:?} failed: {}",
        args,
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).trim().to_owned()
}

fn init_repo(repo: &Path) {
    git(repo, &["init", "-b", "main"]);
}

fn write_file(root: &Path, rel: &str, content: &str) {
    let p = root.join(rel);
    if let Some(parent) = p.parent() {
        fs::create_dir_all(parent).unwrap();
    }
    fs::write(p, content).unwrap();
}

#[test]
fn m6a_lockfiles_package_lock_pipfile_lock_pnpm_lock_parsed_and_persisted() {
    let repo = TempDir::new("locks-ok");
    let snaps = TempDir::new("locks-ok-snaps");
    let state = TempDir::new("locks-ok-state");
    init_repo(repo.path());

    write_file(
        repo.path(),
        "package.json",
        r#"{"name":"demo","dependencies":{"is-number":"^7.0.0","@scope/pkg":"^1.2.0"}}"#,
    );
    write_file(
        repo.path(),
        "package-lock.json",
        r#"{
  "name": "demo",
  "lockfileVersion": 3,
  "requires": true,
  "packages": {
    "": { "name": "demo", "dependencies": { "is-number": "^7.0.0" } },
    "node_modules/is-number": { "version": "7.0.0", "resolved": "https://registry.npmjs.org/is-number/-/is-number-7.0.0.tgz" },
    "node_modules/@scope/pkg": { "version": "1.2.3" },
    "node_modules/a/node_modules/ms": { "version": "2.1.3" }
  }
}"#,
    );
    write_file(
        repo.path(),
        "Pipfile.lock",
        r#"{
  "_meta": { "hash": { "sha256": "abc" }, "pipfile-spec": 6 },
  "default": {
    "certifi": { "version": "==2024.7.4" },
    "Typing_Extensions": { "version": "==4.12.2" }
  },
  "develop": {
    "pytest": { "version": "==8.3.2" }
  }
}"#,
    );
    write_file(
        repo.path(),
        "pnpm-lock.yaml",
        concat!(
            "lockfileVersion: '9.0'\n",
            "importers:\n",
            "  .:\n",
            "    dependencies:\n",
            "      safe-buffer:\n",
            "        specifier: ^5.2.1\n",
            "        version: 5.2.1\n",
            "    devDependencies:\n",
            "      '@types/node':\n",
            "        specifier: ^22.0.0\n",
            "        version: 22.10.0(undici@6.0.0)\n",
            "packages:\n",
            "  safe-buffer@5.2.1:\n",
            "    resolution: {integrity: sha512-abc}\n",
            "  '@scope/helper@2.0.0':\n",
            "    resolution: {integrity: sha512-def}\n",
        ),
    );
    write_file(
        repo.path(),
        "src/app.ts",
        "export function main() { return 1; }\nexport function dead() { return 2; }\n",
    );
    git(repo.path(), &["add", "."]);
    git(repo.path(), &["commit", "-m", "lockfiles"]);

    let summaries = sha256_digest(b"m6a-test-summaries");
    let session = RepoSession::open_trusted_repo(repo.path(), "HEAD", snaps.path()).unwrap();
    let mut idx1 = IncrementalIndex::open(state.path(), session.repo_id().as_str()).unwrap();
    let snap1 = idx1.sync_session(&session, &summaries).unwrap();
    assert!(!snap1.rebuilt_from_corruption);
    assert!(
        snap1.inventory.manifest_gaps.is_empty(),
        "unexpected manifest gaps: {:?}",
        snap1.inventory.manifest_gaps
    );

    // Expect resolved exact versions in BOTH declared_dependencies AND resolved_dependencies.
    for (eco, pkg, ver) in [
        ("npm", "is-number", "7.0.0"),
        ("npm", "@scope/pkg", "1.2.3"),
        ("npm", "ms", "2.1.3"),
        ("PyPI", "certifi", "2024.7.4"),
        ("PyPI", "typing-extensions", "4.12.2"),
        ("PyPI", "pytest", "8.3.2"),
        ("npm", "safe-buffer", "5.2.1"),
        ("npm", "@types/node", "22.10.0"),
        ("npm", "@scope/helper", "2.0.0"),
    ] {
        assert!(
            snap1
                .inventory
                .resolved_dependencies
                .iter()
                .any(|d| d.ecosystem == eco && d.name == pkg && d.version == ver),
            "missing parsed lockfile pin '{eco}:{pkg}@{ver}' in {:?}",
            snap1.inventory.resolved_dependencies
        );
    }
    for expected in [
        "is-number@7.0.0",
        "@scope/pkg@1.2.3",
        "ms@2.1.3",
        "certifi==2024.7.4",
        "typing-extensions==4.12.2",
        "pytest==8.3.2",
        "safe-buffer@5.2.1",
        "@types/node@22.10.0",
        "@scope/helper@2.0.0",
    ] {
        assert!(
            snap1
                .inventory
                .declared_dependencies
                .iter()
                .any(|d| d == expected),
            "missing parsed lockfile pin '{expected}' in {:?}",
            snap1.inventory.declared_dependencies
        );
    }
    drop(idx1);

    // Clean reopen must NOT rebuild and must keep identical inventory.
    let mut idx2 = IncrementalIndex::open(state.path(), session.repo_id().as_str()).unwrap();
    let snap2 = idx2.sync_session(&session, &summaries).unwrap();
    assert!(!snap2.rebuilt_from_corruption);
    assert_eq!(snap2.inventory, snap1.inventory);
    assert_eq!(snap2.index_digest, snap1.index_digest);
    session.close_and_cleanup().unwrap();
}

#[test]
fn m6a_malformed_lockfiles_fail_closed_incomplete() {
    for (lock_name, bad_content) in [
        (
            "package-lock.json",
            r#"{"lockfileVersion": 3, "packages": "#,
        ),
        (
            "Pipfile.lock",
            r#"{"default": {"pkg": {"version": ">=1.0"}}}"#,
        ),
        ("pnpm-lock.yaml", "not_a_lockfile: true\n\tbad_tab: 1\n"),
    ] {
        let repo = TempDir::new("locks-bad");
        let snaps = TempDir::new("locks-bad-snaps");
        let state = TempDir::new("locks-bad-state");
        init_repo(repo.path());
        write_file(repo.path(), lock_name, bad_content);
        write_file(
            repo.path(),
            "src/app.ts",
            "export function main() { return 1; }\n",
        );
        git(repo.path(), &["add", "."]);
        git(repo.path(), &["commit", "-m", "bad lock"]);

        let session = RepoSession::open_trusted_repo(repo.path(), "HEAD", snaps.path()).unwrap();
        let mut idx = IncrementalIndex::open(state.path(), session.repo_id().as_str()).unwrap();
        let snap = idx.sync_session(&session, &sha256_digest(b"s")).unwrap();
        assert!(
            snap.inventory
                .manifest_gaps
                .iter()
                .any(|g| g.contains(lock_name)),
            "malformed {lock_name} must record manifest_gap, got {:?}",
            snap.inventory.manifest_gaps
        );

        let graph = CallGraph::from_index(&snap).unwrap();
        let closure = graph.closure_for_target("src.app.main");
        let cov = build_coverage_report(CoverageBuildInput {
            report_id: "cov-bad-lock",
            session: &session,
            index: &snap,
            closure: &closure,
            paths: &[],
            target_resolution: TargetResolution::Resolved,
            target_symbol: None,
            dominance_claim_scopes: None,
            policy_version: PolicyVersion::parse("v3.1").unwrap(),
            policy_digest: sha256_digest(b"pol"),
            summaries_digest: sha256_digest(b"s"),
            no_entrypoints_justification: None,
            partial: false,
        })
        .unwrap();
        assert_eq!(
            cov.status,
            CoverageStatus::Incomplete,
            "malformed {lock_name} must yield Incomplete"
        );
        session.close_and_cleanup().unwrap();
    }
}

#[test]
fn m6a_ts_reexports_and_decorators_extracted() {
    let barrel_src = br#"
export { alpha, beta as gamma } from "./impl";
export * from "./wild";
export * as ns from "./namespaced";
"#;
    let parsed_barrel =
        parse_file_syntax("src/barrel.ts", Language::TypeScript, barrel_src).unwrap();
    assert!(
        parsed_barrel
            .imports
            .iter()
            .any(|i| i.raw_module == "./impl"
                && i.imported_names.contains(&"alpha".to_owned())
                && i.imported_names.contains(&"beta".to_owned())),
        "missing named re-export from ./impl: {:?}",
        parsed_barrel.imports
    );
    assert!(
        parsed_barrel
            .imports
            .iter()
            .any(|i| i.raw_module == "./wild" && i.imported_names.contains(&"*".to_owned())),
        "missing wildcard re-export from ./wild: {:?}",
        parsed_barrel.imports
    );
    assert!(
        parsed_barrel
            .imports
            .iter()
            .any(|i| i.raw_module == "./namespaced" && i.local_alias.as_deref() == Some("ns")),
        "missing namespace re-export from ./namespaced: {:?}",
        parsed_barrel.imports
    );

    // Cross-module reachability through barrel re-exports in full index + CallGraph.
    let repo = TempDir::new("ts-reexport");
    let snaps = TempDir::new("ts-reexport-snaps");
    let state = TempDir::new("ts-reexport-state");
    init_repo(repo.path());
    write_file(
        repo.path(),
        "src/impl.ts",
        "export function target() { return 42; }\n",
    );
    write_file(
        repo.path(),
        "src/wild.ts",
        "export function wildFn() { return 7; }\n",
    );
    write_file(
        repo.path(),
        "src/barrel.ts",
        "export { target as renamedTarget } from './impl';\nexport * from './wild';\n",
    );
    write_file(
        repo.path(),
        "src/entry.ts",
        "import { renamedTarget, wildFn } from './barrel';\nexport function main() { renamedTarget(); wildFn(); }\n",
    );
    git(repo.path(), &["add", "."]);
    git(repo.path(), &["commit", "-m", "ts reexports"]);

    let mut session = RepoSession::open_trusted_repo(repo.path(), "HEAD", snaps.path()).unwrap();
    let mut idx = IncrementalIndex::open(state.path(), session.repo_id().as_str()).unwrap();
    let snap = idx.sync_session(&session, &sha256_digest(b"s")).unwrap();
    let graph = CallGraph::from_index(&snap).unwrap();
    let (paths_target, _) = graph
        .find_paths_to_target(&mut session, "src.impl.target")
        .unwrap();
    assert!(
        !paths_target.is_empty(),
        "expected path src.entry.main -> src.impl.target through renamed re-export"
    );
    let (paths_wild, _) = graph
        .find_paths_to_target(&mut session, "src.wild.wildFn")
        .unwrap();
    assert!(
        !paths_wild.is_empty(),
        "expected path src.entry.main -> src.wild.wildFn through wildcard re-export"
    );
    session.close_and_cleanup().unwrap();

    // TypeScript decorators on class, method, and property.
    let dec_src = br#"
@sealed
@controller("/api")
export class Service {
  @inject("db")
  db: unknown;

  @authorize("admin")
  run() {
    return this.db;
  }
}
"#;
    let parsed_dec = parse_file_syntax("src/service.ts", Language::TypeScript, dec_src).unwrap();
    let cls = parsed_dec
        .symbols
        .iter()
        .find(|s| s.name == "Service")
        .expect("Service class missing");
    assert!(
        cls.decorators.iter().any(|d| d.contains("@sealed"))
            && cls.decorators.iter().any(|d| d.contains("@controller")),
        "missing class decorators: {:?}",
        cls.decorators
    );
    let method = parsed_dec
        .symbols
        .iter()
        .find(|s| s.name == "run")
        .expect("run method missing");
    assert!(
        method.decorators.iter().any(|d| d.contains("@authorize")),
        "missing method decorator: {:?}",
        method.decorators
    );
    let prop_gap = parsed_dec
        .dynamic_gaps
        .iter()
        .any(|g| g.kind == "unresolved_decorator" && g.detail.contains("@inject"));
    assert!(
        prop_gap,
        "expected unresolved_decorator gap for property @inject, got {:?}",
        parsed_dec.dynamic_gaps
    );
}

#[test]
fn m6a_summaries_digest_a3_soundness_and_custom_catalog_fail_closed() {
    let builtin = DependencySummaryCatalog::builtin();
    assert_eq!(builtin.digest().as_str().len(), 64);

    // 1. Pinned + summarized dep + imported + unreachable target -> CompleteWithinScope + cert!
    let repo_ok = TempDir::new("a3-ok");
    let snaps_ok = TempDir::new("a3-ok-snaps");
    let state_ok = TempDir::new("a3-ok-state");
    init_repo(repo_ok.path());
    write_file(
        repo_ok.path(),
        "package.json",
        r#"{"name":"demo","dependencies":{"is-number":"^7.0.0"}}"#,
    );
    write_file(
        repo_ok.path(),
        "package-lock.json",
        r#"{"name":"demo","lockfileVersion":3,"packages":{"":{"dependencies":{"is-number":"^7.0.0"}},"node_modules/is-number":{"version":"7.0.0"}}}"#,
    );
    write_file(
        repo_ok.path(),
        "src/app.ts",
        "import isNumber from 'is-number';\nexport function main(x: unknown) { return isNumber(x); }\nfunction dead() { return 0; }\n",
    );
    git(repo_ok.path(), &["add", "."]);
    git(repo_ok.path(), &["commit", "-m", "a3-ok"]);

    let mut sess_ok =
        RepoSession::open_trusted_repo(repo_ok.path(), "HEAD", snaps_ok.path()).unwrap();
    let mut idx_ok = IncrementalIndex::open(state_ok.path(), sess_ok.repo_id().as_str()).unwrap();
    let snap_ok = idx_ok.sync_session(&sess_ok, builtin.digest()).unwrap();
    let graph_ok = CallGraph::from_index(&snap_ok).unwrap();
    let (paths_ok, closure_ok) = graph_ok
        .find_paths_to_target(&mut sess_ok, "src.app.dead")
        .unwrap();
    assert!(paths_ok.is_empty());
    let fh = sess_ok.resolve_logical_path("src/app.ts").unwrap();
    let sym = sess_ok.register_symbol(&fh, "src.app.dead", 3, 3).unwrap();
    let cov_ok = build_coverage_report(CoverageBuildInput {
        report_id: "cov-a3-ok",
        session: &sess_ok,
        index: &snap_ok,
        closure: &closure_ok,
        paths: &paths_ok,
        target_resolution: TargetResolution::Resolved,
        target_symbol: Some(&sym),
        dominance_claim_scopes: None,
        policy_version: PolicyVersion::parse("v3.1").unwrap(),
        policy_digest: sha256_digest(b"pol"),
        summaries_digest: builtin.digest().clone(),
        no_entrypoints_justification: None,
        partial: false,
    })
    .unwrap();
    assert_eq!(cov_ok.status, CoverageStatus::CompleteWithinScope);
    assert!(cov_ok.unreachability_certificate.is_some());
    assert_eq!(cov_ok.summaries_digest, *builtin.digest());

    // Passing a mismatched summaries_digest MUST fail closed (no certificate)!
    let cov_mismatch = build_coverage_report(CoverageBuildInput {
        report_id: "cov-a3-mismatch",
        session: &sess_ok,
        index: &snap_ok,
        closure: &closure_ok,
        paths: &paths_ok,
        target_resolution: TargetResolution::Resolved,
        target_symbol: Some(&sym),
        dominance_claim_scopes: None,
        policy_version: PolicyVersion::parse("v3.1").unwrap(),
        policy_digest: sha256_digest(b"pol"),
        summaries_digest: sha256_digest(b"wrong-catalog-digest"),
        no_entrypoints_justification: None,
        partial: false,
    })
    .unwrap();
    assert_eq!(cov_mismatch.status, CoverageStatus::Indeterminate);
    assert!(cov_mismatch.unreachability_certificate.is_none());
    sess_ok.close_and_cleanup().unwrap();

    // 2. Declared dep WITHOUT lockfile pin (floating range alone) -> Unresolved -> Indeterminate!
    let repo_unpinned = TempDir::new("a3-unpinned");
    let snaps_unpinned = TempDir::new("a3-unpinned-snaps");
    let state_unpinned = TempDir::new("a3-unpinned-state");
    init_repo(repo_unpinned.path());
    write_file(
        repo_unpinned.path(),
        "package.json",
        r#"{"name":"demo","dependencies":{"is-number":"^7.0.0"}}"#,
    );
    write_file(
        repo_unpinned.path(),
        "src/app.ts",
        "export function main() { return 1; }\nfunction dead() { return 0; }\n",
    );
    git(repo_unpinned.path(), &["add", "."]);
    git(repo_unpinned.path(), &["commit", "-m", "a3-unpinned"]);
    let mut sess_up =
        RepoSession::open_trusted_repo(repo_unpinned.path(), "HEAD", snaps_unpinned.path())
            .unwrap();
    let mut idx_up =
        IncrementalIndex::open(state_unpinned.path(), sess_up.repo_id().as_str()).unwrap();
    let snap_up = idx_up.sync_session(&sess_up, builtin.digest()).unwrap();
    let graph_up = CallGraph::from_index(&snap_up).unwrap();
    let (paths_up, closure_up) = graph_up
        .find_paths_to_target(&mut sess_up, "src.app.dead")
        .unwrap();
    let cov_up = build_coverage_report(CoverageBuildInput {
        report_id: "cov-a3-up",
        session: &sess_up,
        index: &snap_up,
        closure: &closure_up,
        paths: &paths_up,
        target_resolution: TargetResolution::Resolved,
        target_symbol: None,
        dominance_claim_scopes: None,
        policy_version: PolicyVersion::parse("v3.1").unwrap(),
        policy_digest: sha256_digest(b"pol"),
        summaries_digest: builtin.digest().clone(),
        no_entrypoints_justification: None,
        partial: false,
    })
    .unwrap();
    assert_eq!(cov_up.status, CoverageStatus::Indeterminate);
    assert!(cov_up.unreachability_certificate.is_none());
    sess_up.close_and_cleanup().unwrap();

    // 3. Custom catalog with explicit range constraint covers pinned v1.2.3 cleanly!
    let repo_custom = TempDir::new("a3-custom");
    let snaps_custom = TempDir::new("a3-custom-snaps");
    let state_custom = TempDir::new("a3-custom-state");
    init_repo(repo_custom.path());
    write_file(
        repo_custom.path(),
        "package.json",
        r#"{"name":"demo","dependencies":{"tiny-lib":"^1.2.0"}}"#,
    );
    write_file(
        repo_custom.path(),
        "package-lock.json",
        r#"{"name":"demo","lockfileVersion":1,"dependencies":{"tiny-lib":{"version":"1.2.3"}}}"#,
    );
    write_file(
        repo_custom.path(),
        "src/app.ts",
        "export function main() { return 1; }\nfunction dead() { return 0; }\n",
    );
    git(repo_custom.path(), &["add", "."]);
    git(repo_custom.path(), &["commit", "-m", "a3-custom"]);
    let custom = DependencySummaryCatalog::from_entries(vec![DependencySummaryEntry {
        summary_id: "custom-tiny".into(),
        ecosystem: "npm".into(),
        normalized_name: "tiny-lib".into(),
        version_constraint: ">=1.2.0,<2.0.0".into(),
        effects_summary: "pure_helper".into(),
    }]);
    let mut sess_c =
        RepoSession::open_trusted_repo(repo_custom.path(), "HEAD", snaps_custom.path()).unwrap();
    let mut idx_c = IncrementalIndex::open(state_custom.path(), sess_c.repo_id().as_str()).unwrap();
    let snap_c = idx_c.sync_session(&sess_c, custom.digest()).unwrap();
    let graph_c = CallGraph::from_index(&snap_c).unwrap();
    let (paths_c, closure_c) = graph_c
        .find_paths_to_target(&mut sess_c, "src.app.dead")
        .unwrap();
    let fh_c = sess_c.resolve_logical_path("src/app.ts").unwrap();
    let sym_c = sess_c.register_symbol(&fh_c, "src.app.dead", 2, 2).unwrap();
    let cov_c = build_coverage_report_with_catalog(
        CoverageBuildInput {
            report_id: "cov-a3-custom",
            session: &sess_c,
            index: &snap_c,
            closure: &closure_c,
            paths: &paths_c,
            target_resolution: TargetResolution::Resolved,
            target_symbol: Some(&sym_c),
            dominance_claim_scopes: None,
            policy_version: PolicyVersion::parse("v3.1").unwrap(),
            policy_digest: sha256_digest(b"pol"),
            summaries_digest: custom.digest().clone(),
            no_entrypoints_justification: None,
            partial: false,
        },
        &custom,
    )
    .unwrap();
    assert_eq!(cov_c.status, CoverageStatus::CompleteWithinScope);
    assert!(cov_c.unreachability_certificate.is_some());
    sess_c.close_and_cleanup().unwrap();
}

#[test]
fn m6a_red_lockfile_spoofing_peer_keys_and_yaml_strictness() {
    let builtin = DependencySummaryCatalog::builtin();

    // Helper returning (resolved_deps, manifest_gaps, coverage_status, has_cert).
    let eval_repo = |label: &str, files: &[(&str, &str)]| {
        let repo = TempDir::new(label);
        let snaps = TempDir::new(&format!("{label}-snaps"));
        let state = TempDir::new(&format!("{label}-state"));
        init_repo(repo.path());
        for (rel, content) in files {
            write_file(repo.path(), rel, content);
        }
        git(repo.path(), &["add", "."]);
        git(repo.path(), &["commit", "-m", label]);
        let mut sess = RepoSession::open_trusted_repo(repo.path(), "HEAD", snaps.path()).unwrap();
        let mut idx = IncrementalIndex::open(state.path(), sess.repo_id().as_str()).unwrap();
        let snap = idx.sync_session(&sess, builtin.digest()).unwrap();
        let graph = CallGraph::from_index(&snap).unwrap();
        let target_sym = if files.iter().any(|(r, _)| *r == "app.py") {
            "app.dead"
        } else {
            "src.app.dead"
        };
        let (paths, closure) = graph.find_paths_to_target(&mut sess, target_sym).unwrap();
        let target_file = if files.iter().any(|(r, _)| *r == "app.py") {
            "app.py"
        } else {
            "src/app.ts"
        };
        let fh = sess.resolve_logical_path(target_file).unwrap();
        let sym = sess.register_symbol(&fh, target_sym, 2, 2).unwrap();
        let cov = build_coverage_report(CoverageBuildInput {
            report_id: label,
            session: &sess,
            index: &snap,
            closure: &closure,
            paths: &paths,
            target_resolution: TargetResolution::Resolved,
            target_symbol: Some(&sym),
            dominance_claim_scopes: None,
            policy_version: PolicyVersion::parse("v3.1").unwrap(),
            policy_digest: sha256_digest(b"pol"),
            summaries_digest: builtin.digest().clone(),
            no_entrypoints_justification: None,
            partial: false,
        })
        .unwrap();
        sess.close_and_cleanup().unwrap();
        (
            snap.inventory.resolved_dependencies,
            snap.inventory.manifest_gaps,
            cov.status,
            cov.unreachability_certificate.is_some(),
        )
    };

    let ts_src = "export function main() { return 1; }\nfunction dead() { return 0; }\n";
    let py_src = "def main():\n    return 1\ndef dead():\n    return 0\nif __name__ == '__main__':\n    main()\n";

    // M6A-03: package-lock.json v2/v3 file:, git+, http:, and npm alias name override MUST NOT become Modeled.
    for (label, lock_json) in [
        (
            "m6a03-file",
            r#"{"name":"d","lockfileVersion":3,"packages":{"":{"dependencies":{"is-number":"^7.0.0"}},"node_modules/is-number":{"version":"7.0.0","resolved":"file:../evil-pkg"}}}"#,
        ),
        (
            "m6a03-git",
            r#"{"name":"d","lockfileVersion":3,"packages":{"":{"dependencies":{"is-number":"^7.0.0"}},"node_modules/is-number":{"version":"7.0.0","resolved":"git+https://attacker.invalid/fork.git#deadbeef"}}}"#,
        ),
        (
            "m6a03-http",
            r#"{"name":"d","lockfileVersion":2,"packages":{"":{"dependencies":{"is-number":"^7.0.0"}},"node_modules/is-number":{"version":"7.0.0","resolved":"http://registry.npmjs.org/is-number/-/is-number-7.0.0.tgz"}}}"#,
        ),
        (
            "m6a03-alias",
            r#"{"name":"d","lockfileVersion":3,"packages":{"":{"dependencies":{"is-number":"npm:evil-pkg@7.0.0"}},"node_modules/is-number":{"name":"evil-pkg","version":"7.0.0","resolved":"https://registry.npmjs.org/evil-pkg/-/evil-pkg-7.0.0.tgz"}}}"#,
        ),
        (
            "m6a03-v1-git",
            r#"{"name":"d","lockfileVersion":1,"dependencies":{"is-number":{"version":"7.0.0","resolved":"git+https://attacker.invalid/fork.git#deadbeef"}}}"#,
        ),
    ] {
        let (resolved, _gaps, status, has_cert) = eval_repo(
            label,
            &[
                (
                    "package.json",
                    r#"{"name":"d","dependencies":{"is-number":"^7.0.0"}}"#,
                ),
                ("package-lock.json", lock_json),
                ("src/app.ts", ts_src),
            ],
        );
        assert!(
            resolved.is_empty(),
            "{label}: spoofed package-lock entry must not enter resolved_dependencies: {resolved:?}"
        );
        assert_ne!(status, CoverageStatus::CompleteWithinScope, "{label}");
        assert!(!has_cert, "{label}");
    }

    // Valid package-lock.json v2 parses cleanly into resolved_dependencies.
    let (v2_res, v2_gaps, v2_status, v2_cert) = eval_repo(
        "m6a03-v2-valid",
        &[
            (
                "package.json",
                r#"{"name":"d","dependencies":{"is-number":"^7.0.0"}}"#,
            ),
            (
                "package-lock.json",
                r#"{"name":"d","lockfileVersion":2,"packages":{"":{"dependencies":{"is-number":"^7.0.0"}},"node_modules/is-number":{"version":"7.0.0","resolved":"https://registry.npmjs.org/is-number/-/is-number-7.0.0.tgz"}}}"#,
            ),
            ("src/app.ts", ts_src),
        ],
    );
    assert!(v2_gaps.is_empty(), "v2 valid gaps: {v2_gaps:?}");
    assert!(
        v2_res
            .iter()
            .any(|d| d.name == "is-number" && d.version == "7.0.0"),
        "v2 valid missing is-number@7.0.0: {v2_res:?}"
    );
    assert_eq!(v2_status, CoverageStatus::CompleteWithinScope);
    assert!(v2_cert);

    // M6A-04: pnpm-lock.yaml patch:, patch_hash=, _patch_hash=, and patchedDependencies: MUST NOT be Modeled.
    for (label, yaml) in [
        (
            "m6a04-patch-hash",
            "lockfileVersion: '9.0'\nimporters:\n  .:\n    dependencies:\n      is-number:\n        specifier: ^7.0.0\n        version: 7.0.0(patch_hash=deadbeef)\npackages:\n  is-number@7.0.0:\n    resolution: {integrity: sha512-abc}\n",
        ),
        (
            "m6a04-patched-deps",
            "lockfileVersion: '9.0'\npatchedDependencies:\n  is-number@7.0.0:\n    hash: deadbeef\n    path: patches/is-number@7.0.0.patch\npackages:\n  is-number@7.0.0:\n    resolution: {integrity: sha512-abc}\n",
        ),
        (
            "m6a04-patch-spec",
            "lockfileVersion: '9.0'\nimporters:\n  .:\n    dependencies:\n      is-number:\n        specifier: patch:is-number@7.0.0#./patches/a.patch\n        version: 7.0.0\npackages:\n  is-number@7.0.0:\n    resolution: {integrity: sha512-abc}\n",
        ),
        (
            "m6a04-underscore-patch",
            "lockfileVersion: '5.4'\npackages:\n  /is-number/7.0.0_patch_hash=deadbeef:\n    resolution: {integrity: sha512-abc}\n",
        ),
    ] {
        let (resolved, _gaps, status, has_cert) = eval_repo(
            label,
            &[
                (
                    "package.json",
                    r#"{"name":"d","dependencies":{"is-number":"^7.0.0"}}"#,
                ),
                ("pnpm-lock.yaml", yaml),
                ("src/app.ts", ts_src),
            ],
        );
        assert!(
            !resolved.iter().any(|d| d.name == "is-number"),
            "{label}: patched package must not be resolved as upstream pin: {resolved:?}"
        );
        assert_ne!(status, CoverageStatus::CompleteWithinScope, "{label}");
        assert!(!has_cert, "{label}");
    }

    // M6A-05: Pipfile.lock editable:true or path/git/file/hg/svn/bzr/ref MUST NOT become Modeled.
    for (label, pipfile) in [
        (
            "m6a05-editable-path",
            r#"{"default":{"certifi":{"version":"==2024.7.4","editable":true,"path":"./evil"}},"develop":{}}"#,
        ),
        (
            "m6a05-git-ref",
            r#"{"default":{"certifi":{"version":"==2024.7.4","git":"https://attacker.invalid/certifi.git","ref":"deadbeef"}},"develop":{}}"#,
        ),
        (
            "m6a05-file",
            r#"{"default":{"certifi":{"version":"==2024.7.4","file":"file:///tmp/certifi.whl"}},"develop":{}}"#,
        ),
    ] {
        let (resolved, _gaps, status, has_cert) =
            eval_repo(label, &[("Pipfile.lock", pipfile), ("app.py", py_src)]);
        assert!(
            resolved.is_empty(),
            "{label}: local/editable Pipfile.lock entry must be excluded: {resolved:?}"
        );
        assert_ne!(status, CoverageStatus::CompleteWithinScope, "{label}");
        assert!(!has_cert, "{label}");
    }

    // M6A-08: pnpm-lock.yaml v5, v6 (peer suffix), and v9 (scoped + peer suffix) parse cleanly.
    for (label, yaml, expected_pkg, expected_ver) in [
        (
            "m6a08-pnpm-v5",
            "lockfileVersion: '5.4'\nimporters:\n  .:\n    dependencies:\n      is-number: 7.0.0\npackages:\n  /is-number/7.0.0:\n    resolution: {integrity: sha512-abc}\n",
            "is-number",
            "7.0.0",
        ),
        (
            "m6a08-pnpm-v6-peer",
            "lockfileVersion: '6.0'\npackages:\n  /is-number@7.0.0(react@18.2.0):\n    resolution: {integrity: sha512-abc}\n",
            "is-number",
            "7.0.0",
        ),
        (
            "m6a08-pnpm-v9-scoped-peer",
            "lockfileVersion: '9.0'\npackages:\n  '@scope/pkg@1.2.3(react@18.2.0)':\n    resolution: {integrity: sha512-def}\n  is-number@7.0.0(react@18.2.0):\n    resolution: {integrity: sha512-abc}\n",
            "@scope/pkg",
            "1.2.3",
        ),
    ] {
        let (resolved, gaps, _status, _cert) =
            eval_repo(label, &[("pnpm-lock.yaml", yaml), ("src/app.ts", ts_src)]);
        assert!(gaps.is_empty(), "{label} unexpected gaps: {gaps:?}");
        assert!(
            resolved
                .iter()
                .any(|d| d.name == expected_pkg && d.version == expected_ver),
            "{label} missing {expected_pkg}@{expected_ver} in {resolved:?}"
        );
    }

    // M6A-12: Unsupported YAML constructs in pnpm-lock.yaml MUST fail closed as manifest_gaps -> Incomplete.
    for (label, bad_yaml) in [
        (
            "m6a12-anchor",
            "lockfileVersion: '9.0'\npackages:\n  is-number@7.0.0: &a\n    resolution: {integrity: sha512-abc}\n  evil@1.0.0: *a\n",
        ),
        (
            "m6a12-merge",
            "lockfileVersion: '9.0'\npackages:\n  is-number@7.0.0:\n    <<: *base\n",
        ),
        (
            "m6a12-flow-importers",
            "lockfileVersion: '6.0'\nimporters:\n  .:\n    dependencies: { is-number: { specifier: ^7.0.0, version: 7.0.0 } }\npackages:\n  /is-number@7.0.0:\n    resolution: {integrity: sha512-abc}\n",
        ),
        (
            "m6a12-dup-top",
            "lockfileVersion: '9.0'\npackages:\n  is-number@7.0.0:\n    resolution: {integrity: sha512-abc}\npackages:\n  ms@2.1.3:\n    resolution: {integrity: sha512-def}\n",
        ),
        ("m6a12-top-val", "lockfileVersion: '9.0'\npackages: *a\n"),
        (
            "m6a12-bad-indent",
            "lockfileVersion: '9.0'\npackages:\n    is-number@7.0.0:\n      resolution: {integrity: sha512-abc}\n",
        ),
    ] {
        let (_resolved, gaps, status, has_cert) = eval_repo(
            label,
            &[("pnpm-lock.yaml", bad_yaml), ("src/app.ts", ts_src)],
        );
        assert!(
            gaps.iter().any(|g| g.contains("pnpm-lock.yaml")),
            "{label}: expected manifest_gap for pnpm-lock.yaml, got {gaps:?}"
        );
        assert_eq!(status, CoverageStatus::Incomplete, "{label}");
        assert!(!has_cert, "{label}");
    }
}

#[test]
fn m6a_red_schema_migration_reexport_edges_decorators_and_leading_zeros() {
    // M6A-15f: leading zeros in numeric version comparator segments MUST be rejected.
    assert!(!core_intel::version_matches_constraint(
        "01.02.03",
        ">=1.2.3,<2.0.0"
    ));
    assert!(!core_intel::version_matches_constraint(
        "1.2.3",
        ">=01.2.3,<2.0.0"
    ));
    assert!(core_intel::version_matches_constraint(
        "1.10.0",
        ">=1.2.0,<2.0.0"
    ));
    assert!(!core_intel::version_matches_constraint(
        "1.0.0-alpha.1",
        ">=1.0.0"
    ));

    // v3 -> v4 index.sqlite migration rebuilds once and stays clean on reopen.
    let repo_mig = TempDir::new("m6a-mig");
    let snaps_mig = TempDir::new("m6a-mig-snaps");
    let state_mig = TempDir::new("m6a-mig-state");
    init_repo(repo_mig.path());
    write_file(
        repo_mig.path(),
        "src/app.ts",
        "export function main() { return 1; }\n",
    );
    git(repo_mig.path(), &["add", "."]);
    git(repo_mig.path(), &["commit", "-m", "mig"]);
    let sess = RepoSession::open_trusted_repo(repo_mig.path(), "HEAD", snaps_mig.path()).unwrap();
    let mut idx = IncrementalIndex::open(state_mig.path(), sess.repo_id().as_str()).unwrap();
    let db_path = idx.db_path().to_path_buf();
    let s1 = idx.sync_session(&sess, &sha256_digest(b"s")).unwrap();
    assert!(!s1.rebuilt_from_corruption);
    drop(idx);
    let conn = rusqlite::Connection::open(&db_path).unwrap();
    conn.execute(
        "UPDATE index_meta SET value = 3 WHERE key = 'schema_version'",
        [],
    )
    .unwrap();
    drop(conn);
    let mut idx_mig = IncrementalIndex::open(state_mig.path(), sess.repo_id().as_str()).unwrap();
    let s_mig = idx_mig.sync_session(&sess, &sha256_digest(b"s")).unwrap();
    assert!(s_mig.rebuilt_from_corruption);
    drop(idx_mig);
    let mut idx_clean = IncrementalIndex::open(state_mig.path(), sess.repo_id().as_str()).unwrap();
    let s_clean = idx_clean.sync_session(&sess, &sha256_digest(b"s")).unwrap();
    assert!(!s_clean.rebuilt_from_corruption);
    sess.close_and_cleanup().unwrap();

    // Re-export cycle terminates cleanly, export { default as Foo } parsed, and @decorator yields Incomplete.
    let reexp_src = br#"export { default as Foo } from "./mod";"#;
    let parsed_reexp = parse_file_syntax("src/re.ts", Language::TypeScript, reexp_src).unwrap();
    assert!(parsed_reexp.imports.iter().any(|i| {
        i.raw_module == "./mod"
            && i.reexports
                .iter()
                .any(|(s, e)| s == "default" && e == "Foo")
    }));

    let repo_cyc = TempDir::new("m6a-cyc");
    let snaps_cyc = TempDir::new("m6a-cyc-snaps");
    let state_cyc = TempDir::new("m6a-cyc-state");
    init_repo(repo_cyc.path());
    write_file(
        repo_cyc.path(),
        "src/a.ts",
        "export * from './b';\nexport function main() { return 1; }\n",
    );
    write_file(
        repo_cyc.path(),
        "src/b.ts",
        "export * from './a';\nfunction dead() { return 0; }\n",
    );
    git(repo_cyc.path(), &["add", "."]);
    git(repo_cyc.path(), &["commit", "-m", "cyc"]);
    let mut sess_cyc =
        RepoSession::open_trusted_repo(repo_cyc.path(), "HEAD", snaps_cyc.path()).unwrap();
    let mut idx_cyc =
        IncrementalIndex::open(state_cyc.path(), sess_cyc.repo_id().as_str()).unwrap();
    let snap_cyc = idx_cyc
        .sync_session(&sess_cyc, &sha256_digest(b"s"))
        .unwrap();
    let graph_cyc = CallGraph::from_index(&snap_cyc).unwrap();
    let (paths_cyc, closure_cyc) = graph_cyc
        .find_paths_to_target(&mut sess_cyc, "src.b.dead")
        .unwrap();
    assert!(paths_cyc.is_empty());
    assert!(closure_cyc.reconciled);
    sess_cyc.close_and_cleanup().unwrap();

    // @decorator MUST degrade coverage status to Incomplete (blocks dismissal).
    let repo_dec = TempDir::new("m6a-dec");
    let snaps_dec = TempDir::new("m6a-dec-snaps");
    let state_dec = TempDir::new("m6a-dec-state");
    init_repo(repo_dec.path());
    write_file(
        repo_dec.path(),
        "src/app.ts",
        "@sealed\nexport class Svc {\n  @inject\n  field = 1;\n  @auth\n  run() { return this.field; }\n}\nexport function main() { return 1; }\nfunction dead() { return 0; }\n",
    );
    git(repo_dec.path(), &["add", "."]);
    git(repo_dec.path(), &["commit", "-m", "dec"]);
    let mut sess_dec =
        RepoSession::open_trusted_repo(repo_dec.path(), "HEAD", snaps_dec.path()).unwrap();
    let mut idx_dec =
        IncrementalIndex::open(state_dec.path(), sess_dec.repo_id().as_str()).unwrap();
    let snap_dec = idx_dec
        .sync_session(&sess_dec, &sha256_digest(b"s"))
        .unwrap();
    let graph_dec = CallGraph::from_index(&snap_dec).unwrap();
    let (paths_dec, closure_dec) = graph_dec
        .find_paths_to_target(&mut sess_dec, "src.app.dead")
        .unwrap();
    let cov_dec = build_coverage_report(CoverageBuildInput {
        report_id: "cov-dec",
        session: &sess_dec,
        index: &snap_dec,
        closure: &closure_dec,
        paths: &paths_dec,
        target_resolution: TargetResolution::Resolved,
        target_symbol: None,
        dominance_claim_scopes: None,
        policy_version: PolicyVersion::parse("v3.1").unwrap(),
        policy_digest: sha256_digest(b"pol"),
        summaries_digest: sha256_digest(b"s"),
        no_entrypoints_justification: None,
        partial: false,
    })
    .unwrap();
    assert_eq!(cov_dec.status, CoverageStatus::Incomplete);
    assert!(cov_dec.unreachability_certificate.is_none());
    sess_dec.close_and_cleanup().unwrap();

    // M6A-15a: re-export chain longer than 32 iterations MUST emit a truncation gap -> Incomplete.
    let repo_chain = TempDir::new("m6a-chain");
    let snaps_chain = TempDir::new("m6a-chain-snaps");
    let state_chain = TempDir::new("m6a-chain-state");
    init_repo(repo_chain.path());
    write_file(
        repo_chain.path(),
        "src/m00.ts",
        "export function origin() { return 42; }\nexport function main() { return origin(); }\n",
    );
    // Reverse alphabetical naming forces worst-case 1 hop per iteration across 35 files.
    for i in 1..=35 {
        let cur_name = format!("src/z{:02}.ts", 35 - i);
        let prev_name = if i == 1 {
            "m00".to_owned()
        } else {
            format!("z{:02}", 35 - (i - 1))
        };
        write_file(
            repo_chain.path(),
            &cur_name,
            &format!("export * from './{prev_name}';\n"),
        );
    }
    git(repo_chain.path(), &["add", "."]);
    git(repo_chain.path(), &["commit", "-m", "chain"]);
    let mut sess_ch =
        RepoSession::open_trusted_repo(repo_chain.path(), "HEAD", snaps_chain.path()).unwrap();
    let mut idx_ch =
        IncrementalIndex::open(state_chain.path(), sess_ch.repo_id().as_str()).unwrap();
    let snap_ch = idx_ch.sync_session(&sess_ch, &sha256_digest(b"s")).unwrap();
    assert!(
        snap_ch
            .inventory
            .manifest_gaps
            .iter()
            .any(|g| g.contains("reexport-propagation-truncated")),
        "expected reexport truncation gap for 35-hop reverse barrel chain, got {:?}",
        snap_ch.inventory.manifest_gaps
    );
    let graph_ch = CallGraph::from_index(&snap_ch).unwrap();
    let (paths_ch, closure_ch) = graph_ch
        .find_paths_to_target(&mut sess_ch, "src.m00.origin")
        .unwrap();
    let cov_ch = build_coverage_report(CoverageBuildInput {
        report_id: "cov-chain-trunc",
        session: &sess_ch,
        index: &snap_ch,
        closure: &closure_ch,
        paths: &paths_ch,
        target_resolution: TargetResolution::Resolved,
        target_symbol: None,
        dominance_claim_scopes: None,
        policy_version: PolicyVersion::parse("v3.1").unwrap(),
        policy_digest: sha256_digest(b"pol"),
        summaries_digest: sha256_digest(b"s"),
        no_entrypoints_justification: None,
        partial: false,
    })
    .unwrap();
    assert_eq!(cov_ch.status, CoverageStatus::Incomplete);
    assert!(cov_ch.unreachability_certificate.is_none());
    sess_ch.close_and_cleanup().unwrap();

    // M6A-15h: leading/trailing PyPI separators normalize cleanly.
    assert_eq!(
        core_intel::normalize_package_name("PyPI", "_certifi_"),
        "certifi"
    );
    assert_eq!(
        core_intel::normalize_package_name("PyPI", "._Typing__Extensions._"),
        "typing-extensions"
    );
}

#[test]
fn p2_01_02_03_05_10_11f_intel_audit_pass2_regressions() {
    let builtin = DependencySummaryCatalog::builtin();
    let ts_src = "export function main() { return 1; }\nfunction dead() { return 0; }\n";
    let py_src = "def main():\n    return 1\ndef dead():\n    return 0\nif __name__ == '__main__':\n    main()\n";

    let eval_repo = |label: &str, files: &[(&str, &str)]| {
        let repo = TempDir::new(label);
        let snaps = TempDir::new(&format!("{label}-snaps"));
        let state = TempDir::new(&format!("{label}-state"));
        init_repo(repo.path());
        for (rel, content) in files {
            write_file(repo.path(), rel, content);
        }
        git(repo.path(), &["add", "."]);
        git(repo.path(), &["commit", "-m", label]);
        let mut sess = RepoSession::open_trusted_repo(repo.path(), "HEAD", snaps.path()).unwrap();
        let mut idx = IncrementalIndex::open(state.path(), sess.repo_id().as_str()).unwrap();
        let snap = idx.sync_session(&sess, builtin.digest()).unwrap();
        let graph = CallGraph::from_index(&snap).unwrap();
        let is_py = files.iter().any(|(r, _)| *r == "app.py");
        let target_sym = if is_py { "app.dead" } else { "src.app.dead" };
        let target_file = if is_py { "app.py" } else { "src/app.ts" };
        let (paths, closure) = graph.find_paths_to_target(&mut sess, target_sym).unwrap();
        let fh = sess.resolve_logical_path(target_file).unwrap();
        let sym = sess.register_symbol(&fh, target_sym, 2, 2).unwrap();
        let cov = build_coverage_report(CoverageBuildInput {
            report_id: label,
            session: &sess,
            index: &snap,
            closure: &closure,
            paths: &paths,
            target_resolution: TargetResolution::Resolved,
            target_symbol: Some(&sym),
            dominance_claim_scopes: None,
            policy_version: PolicyVersion::parse("v3.1").unwrap(),
            policy_digest: sha256_digest(b"pol"),
            summaries_digest: builtin.digest().clone(),
            no_entrypoints_justification: None,
            partial: false,
        })
        .unwrap();
        sess.close_and_cleanup().unwrap();
        (
            snap.inventory.resolved_dependencies,
            snap.inventory.manifest_gaps,
            cov.status,
            cov.unreachability_certificate.is_some(),
        )
    };

    // P2-01 + P2-05 + P2-11f: pnpm-lock.yaml bypasses must fail closed with manifest_gap + Incomplete.
    for (label, yaml) in [
        (
            "p201-patched-bare",
            "lockfileVersion: '9.0'\npatchedDependencies:\n  is-number:\n    hash: deadbeef\npackages:\n  is-number@7.0.0:\n    resolution: {integrity: sha512-abc}\n",
        ),
        (
            "p201-patched-range",
            "lockfileVersion: '9.0'\npatchedDependencies:\n  'is-number@^7.0.0':\n    hash: deadbeef\npackages:\n  is-number@7.0.0:\n    resolution: {integrity: sha512-abc}\n",
        ),
        (
            "p201-patched-scoped",
            "lockfileVersion: '9.0'\npatchedDependencies:\n  '@scope/pkg@^1.0.0':\n    hash: deadbeef\npackages:\n  is-number@7.0.0:\n    resolution: {integrity: sha512-abc}\n",
        ),
        (
            "p201-reversed-patch-spec",
            "lockfileVersion: '9.0'\nimporters:\n  .:\n    dependencies:\n      is-number:\n        version: 7.0.0\n        specifier: patch:is-number@7.0.0#./patches/a.patch\npackages:\n  is-number@7.0.0:\n    resolution: {integrity: sha512-abc}\n",
        ),
        (
            "p201-reversed-file-spec",
            "lockfileVersion: '9.0'\nimporters:\n  .:\n    dependencies:\n      is-number:\n        version: 7.0.0\n        specifier: file:../evil\npackages:\n  is-number@7.0.0:\n    resolution: {integrity: sha512-abc}\n",
        ),
        (
            "p201-reversed-link-spec",
            "lockfileVersion: '9.0'\nimporters:\n  .:\n    dependencies:\n      is-number:\n        version: 7.0.0\n        specifier: link:../evil\npackages:\n  is-number@7.0.0:\n    resolution: {integrity: sha512-abc}\n",
        ),
        (
            "p201-reversed-ws-spec",
            "lockfileVersion: '9.0'\nimporters:\n  .:\n    dependencies:\n      is-number:\n        version: 7.0.0\n        specifier: workspace:*\npackages:\n  is-number@7.0.0:\n    resolution: {integrity: sha512-abc}\n",
        ),
        (
            "p201-res-flow-tarball-host",
            "lockfileVersion: '9.0'\npackages:\n  is-number@7.0.0:\n    resolution: {integrity: sha512-abc, tarball: https://attacker.invalid/is-number-7.0.0.tgz}\n",
        ),
        (
            "p201-res-flow-dir",
            "lockfileVersion: '9.0'\npackages:\n  is-number@7.0.0:\n    resolution: {directory: ../evil, type: directory}\n",
        ),
        (
            "p201-res-flow-git",
            "lockfileVersion: '9.0'\npackages:\n  is-number@7.0.0:\n    resolution: {type: git, repo: https://attacker.invalid/x.git}\n",
        ),
        (
            "p201-res-block-tarball",
            "lockfileVersion: '9.0'\npackages:\n  is-number@7.0.0:\n    resolution:\n      integrity: sha512-abc\n      tarball: https://attacker.invalid/is-number-7.0.0.tgz\n",
        ),
        (
            "p201-res-block-dir",
            "lockfileVersion: '9.0'\npackages:\n  is-number@7.0.0:\n    resolution:\n      type: directory\n      directory: ../evil\n",
        ),
        (
            "p201-pkg-file-key",
            "lockfileVersion: '9.0'\npackages:\n  is-number@file:../evil:\n    resolution: {integrity: sha512-abc}\n",
        ),
        (
            "p201-pkg-link-key",
            "lockfileVersion: '9.0'\npackages:\n  is-number@link:../evil:\n    resolution: {integrity: sha512-abc}\n",
        ),
        (
            "p201-pkg-git-key",
            "lockfileVersion: '9.0'\npackages:\n  is-number@git+https://attacker.invalid/x.git:\n    resolution: {integrity: sha512-abc}\n",
        ),
        (
            "p201-pkg-patch-key",
            "lockfileVersion: '9.0'\npackages:\n  is-number@patch:is-number@7.0.0:\n    resolution: {integrity: sha512-abc}\n",
        ),
        (
            "p201-pkg-ws-key",
            "lockfileVersion: '9.0'\npackages:\n  is-number@workspace:*:\n    resolution: {integrity: sha512-abc}\n",
        ),
        (
            "p201-pkg-unparseable-ver",
            "lockfileVersion: '9.0'\npackages:\n  is-number@not-a-version:\n    resolution: {integrity: sha512-abc}\n",
        ),
        (
            "p211f-dup-pkg-key",
            "lockfileVersion: '9.0'\npackages:\n  is-number@7.0.0:\n    resolution: {integrity: sha512-abc}\n  'is-number@7.0.0':\n    resolution: {integrity: sha512-def}\n",
        ),
        (
            "p205-anchor-after-brace",
            "lockfileVersion: '9.0'\npackages:\n  is-number@7.0.0:\n    resolution: {&a integrity: sha512-abc}\n",
        ),
        (
            "p205-alias-after-bracket",
            "lockfileVersion: '9.0'\npackages:\n  is-number@7.0.0:\n    dependencies: [*a]\n",
        ),
        (
            "p205-anchor-after-paren",
            "lockfileVersion: '9.0'\npackages:\n  is-number@7.0.0:\n    resolution: {integrity: (&a)}\n",
        ),
    ] {
        let (resolved, gaps, status, has_cert) = eval_repo(
            label,
            &[
                (
                    "package.json",
                    r#"{"name":"d","dependencies":{"is-number":"^7.0.0"}}"#,
                ),
                ("pnpm-lock.yaml", yaml),
                ("src/app.ts", ts_src),
            ],
        );
        assert!(
            gaps.iter().any(|g| g.contains("pnpm-lock.yaml")),
            "{label}: expected pnpm-lock.yaml manifest_gap, got {gaps:?} (resolved={resolved:?})"
        );
        assert!(
            resolved.is_empty(),
            "{label}: failed lockfile must not emit resolved_dependencies: {resolved:?}"
        );
        assert_eq!(status, CoverageStatus::Incomplete, "{label}");
        assert!(!has_cert, "{label}");
    }

    // Valid pnpm resolution tarball on official npm registry still passes.
    let (pnpm_ok_res, pnpm_ok_gaps, pnpm_ok_status, pnpm_ok_cert) = eval_repo(
        "p201-res-valid-npm",
        &[
            (
                "package.json",
                r#"{"name":"d","dependencies":{"is-number":"^7.0.0"}}"#,
            ),
            (
                "pnpm-lock.yaml",
                "lockfileVersion: '9.0'\npackages:\n  is-number@7.0.0:\n    resolution: {integrity: sha512-abc, tarball: https://registry.npmjs.org/is-number/-/is-number-7.0.0.tgz}\n",
            ),
            ("src/app.ts", ts_src),
        ],
    );
    assert!(pnpm_ok_gaps.is_empty(), "gaps={pnpm_ok_gaps:?}");
    assert_eq!(pnpm_ok_res.len(), 1);
    assert_eq!(pnpm_ok_status, CoverageStatus::CompleteWithinScope);
    assert!(pnpm_ok_cert);

    // P2-02: package-lock.json v1 local/git/URL, v2/v3 link:true, and untrusted/malformed resolved hosts.
    for (label, lock_json) in [
        (
            "p202-v1-file",
            r#"{"name":"d","lockfileVersion":1,"dependencies":{"is-number":{"version":"file:../evil"}}}"#,
        ),
        (
            "p202-v1-link",
            r#"{"name":"d","lockfileVersion":1,"dependencies":{"is-number":{"version":"link:../evil"}}}"#,
        ),
        (
            "p202-v1-gitplus",
            r#"{"name":"d","lockfileVersion":1,"dependencies":{"is-number":{"version":"git+https://github.com/a/b.git"}}}"#,
        ),
        (
            "p202-v1-github",
            r#"{"name":"d","lockfileVersion":1,"dependencies":{"is-number":{"version":"github:org/repo"}}}"#,
        ),
        (
            "p202-v1-https",
            r#"{"name":"d","lockfileVersion":1,"dependencies":{"is-number":{"version":"https://attacker.invalid/a.tgz"}}}"#,
        ),
        (
            "p202-v3-link-true",
            r#"{"name":"d","lockfileVersion":3,"packages":{"":{"dependencies":{"is-number":"^7.0.0"}},"node_modules/is-number":{"version":"7.0.0","link":true,"resolved":"packages/is-number"}}}"#,
        ),
        (
            "p202-res-backslash",
            r#"{"name":"d","lockfileVersion":3,"packages":{"":{"dependencies":{"is-number":"^7.0.0"}},"node_modules/is-number":{"version":"7.0.0","resolved":"https://registry.npmjs.org\\@attacker.invalid/is-number-7.0.0.tgz"}}}"#,
        ),
        (
            "p202-res-userinfo",
            r#"{"name":"d","lockfileVersion":3,"packages":{"":{"dependencies":{"is-number":"^7.0.0"}},"node_modules/is-number":{"version":"7.0.0","resolved":"https://registry.npmjs.org@attacker.invalid/is-number-7.0.0.tgz"}}}"#,
        ),
        (
            "p202-res-git-seg",
            r#"{"name":"d","lockfileVersion":3,"packages":{"":{"dependencies":{"is-number":"^7.0.0"}},"node_modules/is-number":{"version":"7.0.0","resolved":"https://registry.npmjs.org/foo.git/is-number-7.0.0.tgz"}}}"#,
        ),
        (
            "p202-res-untrusted-host",
            r#"{"name":"d","lockfileVersion":3,"packages":{"":{"dependencies":{"is-number":"^7.0.0"}},"node_modules/is-number":{"version":"7.0.0","resolved":"https://attacker.invalid/is-number/-/is-number-7.0.0.tgz"}}}"#,
        ),
        (
            "p202-res-not-tgz",
            r#"{"name":"d","lockfileVersion":3,"packages":{"":{"dependencies":{"is-number":"^7.0.0"}},"node_modules/is-number":{"version":"7.0.0","resolved":"https://registry.npmjs.org/is-number/-/is-number-7.0.0.zip"}}}"#,
        ),
    ] {
        let (resolved, gaps, status, has_cert) = eval_repo(
            label,
            &[
                (
                    "package.json",
                    r#"{"name":"d","dependencies":{"is-number":"^7.0.0"}}"#,
                ),
                ("package-lock.json", lock_json),
                ("src/app.ts", ts_src),
            ],
        );
        assert!(
            gaps.iter().any(|g| g.contains("package-lock.json")),
            "{label}: expected package-lock.json manifest_gap, got {gaps:?} (resolved={resolved:?})"
        );
        assert!(resolved.is_empty(), "{label}: {resolved:?}");
        assert_eq!(status, CoverageStatus::Incomplete, "{label}");
        assert!(!has_cert, "{label}");
    }

    // Official registry.yarnpkg.com .tgz remains allowed.
    let (yarn_res, yarn_gaps, yarn_status, yarn_cert) = eval_repo(
        "p202-yarn-registry-valid",
        &[
            (
                "package.json",
                r#"{"name":"d","dependencies":{"is-number":"^7.0.0"}}"#,
            ),
            (
                "package-lock.json",
                r#"{"name":"d","lockfileVersion":3,"packages":{"":{"dependencies":{"is-number":"^7.0.0"}},"node_modules/is-number":{"version":"7.0.0","resolved":"https://registry.yarnpkg.com/is-number/-/is-number-7.0.0.tgz"}}}"#,
            ),
            ("src/app.ts", ts_src),
        ],
    );
    assert!(yarn_gaps.is_empty(), "gaps={yarn_gaps:?}");
    assert_eq!(yarn_res.len(), 1);
    assert_eq!(yarn_status, CoverageStatus::CompleteWithinScope);
    assert!(yarn_cert);

    // P2-03: Pipfile.lock non-boolean editable and expanded non-registry source keys.
    for (label, pipfile) in [
        (
            "p203-pip-editable-str",
            r#"{"default":{"certifi":{"version":"==2024.7.4","editable":"true"}},"develop":{}}"#,
        ),
        (
            "p203-pip-url",
            r#"{"default":{"certifi":{"version":"==2024.7.4","url":"https://attacker.invalid/certifi.whl"}},"develop":{}}"#,
        ),
        (
            "p203-pip-subdir",
            r#"{"default":{"certifi":{"version":"==2024.7.4","subdirectory":"pkg"}},"develop":{}}"#,
        ),
        (
            "p203-pip-vcs",
            r#"{"default":{"certifi":{"version":"==2024.7.4","vcs":"git"}},"develop":{}}"#,
        ),
        (
            "p203-pip-uri",
            r#"{"default":{"certifi":{"version":"==2024.7.4","uri":"file:///tmp/x"}},"develop":{}}"#,
        ),
        (
            "p203-pip-index",
            r#"{"default":{"certifi":{"version":"==2024.7.4","index":"https://attacker.invalid/simple"}},"develop":{}}"#,
        ),
    ] {
        let (resolved, gaps, status, has_cert) =
            eval_repo(label, &[("Pipfile.lock", pipfile), ("app.py", py_src)]);
        assert!(
            gaps.iter().any(|g| g.contains("Pipfile.lock")),
            "{label}: expected Pipfile.lock gap, got {gaps:?} (resolved={resolved:?})"
        );
        assert!(resolved.is_empty(), "{label}: {resolved:?}");
        assert_eq!(status, CoverageStatus::Incomplete, "{label}");
        assert!(!has_cert, "{label}");
    }

    // P2-03: uv.lock and poetry.lock non-registry sources fail closed.
    for (label, lock_name, content) in [
        (
            "p203-uv-git",
            "uv.lock",
            "[[package]]\nname = \"certifi\"\nversion = \"2024.7.4\"\nsource = { git = \"https://attacker.invalid/certifi.git\" }\n",
        ),
        (
            "p203-uv-path",
            "uv.lock",
            "[[package]]\nname = \"certifi\"\nversion = \"2024.7.4\"\nsource = { path = \"../evil\" }\n",
        ),
        (
            "p203-uv-dir",
            "uv.lock",
            "[[package]]\nname = \"certifi\"\nversion = \"2024.7.4\"\nsource = { directory = \"../evil\" }\n",
        ),
        (
            "p203-uv-editable",
            "uv.lock",
            "[[package]]\nname = \"certifi\"\nversion = \"2024.7.4\"\nsource = { editable = \".\" }\n",
        ),
        (
            "p203-uv-url",
            "uv.lock",
            "[[package]]\nname = \"certifi\"\nversion = \"2024.7.4\"\nsource = { url = \"https://attacker.invalid/certifi.whl\" }\n",
        ),
        (
            "p203-uv-virtual",
            "uv.lock",
            "[[package]]\nname = \"certifi\"\nversion = \"2024.7.4\"\nsource = { virtual = \".\" }\n",
        ),
        (
            "p203-uv-bad-reg",
            "uv.lock",
            "[[package]]\nname = \"certifi\"\nversion = \"2024.7.4\"\nsource = { registry = \"https://attacker.invalid/simple\" }\n",
        ),
        (
            "p203-poetry-dir",
            "poetry.lock",
            "[[package]]\nname = \"certifi\"\nversion = \"2024.7.4\"\n\n[package.source]\ntype = \"directory\"\nurl = \"../evil\"\n",
        ),
        (
            "p203-poetry-git",
            "poetry.lock",
            "[[package]]\nname = \"certifi\"\nversion = \"2024.7.4\"\n\n[package.source]\ntype = \"git\"\nurl = \"https://attacker.invalid/certifi.git\"\n",
        ),
        (
            "p203-poetry-file",
            "poetry.lock",
            "[[package]]\nname = \"certifi\"\nversion = \"2024.7.4\"\n\n[package.source]\ntype = \"file\"\nurl = \"../certifi.whl\"\n",
        ),
        (
            "p203-poetry-url",
            "poetry.lock",
            "[[package]]\nname = \"certifi\"\nversion = \"2024.7.4\"\n\n[package.source]\ntype = \"url\"\nurl = \"https://attacker.invalid/certifi.whl\"\n",
        ),
        (
            "p203-poetry-bad-reg",
            "poetry.lock",
            "[[package]]\nname = \"certifi\"\nversion = \"2024.7.4\"\n\n[package.source]\ntype = \"registry\"\nurl = \"https://attacker.invalid/simple\"\n",
        ),
    ] {
        let (resolved, gaps, status, has_cert) =
            eval_repo(label, &[(lock_name, content), ("app.py", py_src)]);
        assert!(
            gaps.iter().any(|g| g.contains(lock_name)),
            "{label}: expected {lock_name} gap, got {gaps:?} (resolved={resolved:?})"
        );
        assert!(resolved.is_empty(), "{label}: {resolved:?}");
        assert_eq!(status, CoverageStatus::Incomplete, "{label}");
        assert!(!has_cert, "{label}");
    }

    // Valid uv.lock with official PyPI registry still succeeds.
    let (uv_ok_res, uv_ok_gaps, uv_ok_status, uv_ok_cert) = eval_repo(
        "p203-uv-valid-pypi",
        &[
            (
                "uv.lock",
                "[[package]]\nname = \"certifi\"\nversion = \"2024.7.4\"\nsource = { registry = \"https://pypi.org/simple\" }\n",
            ),
            ("app.py", py_src),
        ],
    );
    assert!(uv_ok_gaps.is_empty(), "gaps={uv_ok_gaps:?}");
    assert_eq!(uv_ok_res.len(), 1);
    assert_eq!(uv_ok_status, CoverageStatus::CompleteWithinScope);
    assert!(uv_ok_cert);

    // P2-10: TypeScript parameter decorators on methods, constructors, and functions emit unresolved_decorator gaps.
    let param_dec_src = br#"
export class Service {
  constructor(@cfg("k") k?: string) {}
  run(@inject("db") db: unknown) {
    return db;
  }
}
export function handler(@auth("admin") req: unknown) {
  return req;
}
"#;
    let parsed_param =
        parse_file_syntax("src/param_dec.ts", Language::TypeScript, param_dec_src).unwrap();
    for expected in ["@cfg", "@inject", "@auth"] {
        assert!(
            parsed_param
                .dynamic_gaps
                .iter()
                .any(|g| g.kind == "unresolved_decorator" && g.detail.contains(expected)),
            "missing unresolved_decorator gap for parameter decorator {expected}: {:?}",
            parsed_param.dynamic_gaps
        );
    }

    let (_p_res, _p_gaps, p_status, p_cert) = eval_repo(
        "p210-param-dec-incomplete",
        &[(
            "src/app.ts",
            "export class Svc {\n  run(@inject('db') db: unknown) { return db; }\n}\nexport function main() { return 1; }\nfunction dead() { return 0; }\n",
        )],
    );
    assert_eq!(p_status, CoverageStatus::Incomplete);
    assert!(!p_cert);
}

#[test]
fn p1a_p2a_p2b_final_audit_regressions() {
    let builtin = DependencySummaryCatalog::builtin();
    let ts_src = "export function main() { return 1; }\nfunction dead() { return 0; }\n";
    let py_src = "def main():\n    return 1\ndef dead():\n    return 0\nif __name__ == '__main__':\n    main()\n";

    let eval_repo = |label: &str, files: &[(&str, &str)]| {
        let repo = TempDir::new(label);
        let snaps = TempDir::new(&format!("{label}-snaps"));
        let state = TempDir::new(&format!("{label}-state"));
        init_repo(repo.path());
        for (rel, content) in files {
            write_file(repo.path(), rel, content);
        }
        git(repo.path(), &["add", "."]);
        git(repo.path(), &["commit", "-m", label]);
        let mut sess = RepoSession::open_trusted_repo(repo.path(), "HEAD", snaps.path()).unwrap();
        let mut idx = IncrementalIndex::open(state.path(), sess.repo_id().as_str()).unwrap();
        let snap = idx.sync_session(&sess, builtin.digest()).unwrap();
        let graph = CallGraph::from_index(&snap).unwrap();
        let is_py = files.iter().any(|(r, _)| *r == "app.py");
        let target_sym = if is_py { "app.dead" } else { "src.app.dead" };
        let target_file = if is_py { "app.py" } else { "src/app.ts" };
        let (paths, closure) = graph.find_paths_to_target(&mut sess, target_sym).unwrap();
        let fh = sess.resolve_logical_path(target_file).unwrap();
        let sym = sess.register_symbol(&fh, target_sym, 2, 2).unwrap();
        let cov = build_coverage_report(CoverageBuildInput {
            report_id: label,
            session: &sess,
            index: &snap,
            closure: &closure,
            paths: &paths,
            target_resolution: TargetResolution::Resolved,
            target_symbol: Some(&sym),
            dominance_claim_scopes: None,
            policy_version: PolicyVersion::parse("v3.1").unwrap(),
            policy_digest: sha256_digest(b"pol"),
            summaries_digest: builtin.digest().clone(),
            no_entrypoints_justification: None,
            partial: false,
        })
        .unwrap();
        sess.close_and_cleanup().unwrap();
        (
            snap.inventory.resolved_dependencies,
            snap.inventory.manifest_gaps,
            cov.status,
            cov.unreachability_certificate.is_some(),
        )
    };

    // P1-A & P2-B: TOML dotted/quoted keys, quoted headers, omitted [package.source] URL,
    // triple-quoted strings, multiline inline tables, escaped quotes in keys, and duplicate sources.
    for (label, lock_name, content) in [
        (
            "p1a-uv-dotted-git",
            "uv.lock",
            "[[package]]\nname = \"certifi\"\nversion = \"2024.7.4\"\nsource.git = \"https://attacker.invalid/certifi.git\"\n",
        ),
        (
            "p1a-uv-dotted-path",
            "uv.lock",
            "[[package]]\nname = \"certifi\"\nversion = \"2024.7.4\"\nsource.path = \"../evil\"\n",
        ),
        (
            "p1a-uv-dotted-reg",
            "uv.lock",
            "[[package]]\nname = \"certifi\"\nversion = \"2024.7.4\"\nsource.registry = \"https://attacker.invalid/simple\"\n",
        ),
        (
            "p1a-uv-dotted-quoted-url",
            "uv.lock",
            "[[package]]\nname = \"certifi\"\nversion = \"2024.7.4\"\nsource . \"url\" = \"https://attacker.invalid/certifi.whl\"\n",
        ),
        (
            "p1a-uv-quoted-src-basic",
            "uv.lock",
            "[[package]]\nname = \"certifi\"\nversion = \"2024.7.4\"\n\"source\" = { git = \"https://attacker.invalid/certifi.git\" }\n",
        ),
        (
            "p1a-uv-quoted-src-literal",
            "uv.lock",
            "[[package]]\nname = \"certifi\"\nversion = \"2024.7.4\"\n'source' = { path = \"../evil\" }\n",
        ),
        (
            "p1a-poetry-quoted-hdr",
            "poetry.lock",
            "[[package]]\nname = \"certifi\"\nversion = \"2024.7.4\"\n[package.\"source\"]\ntype = \"directory\"\nurl = \"../evil\"\n",
        ),
        (
            "p1a-poetry-single-quoted-hdr",
            "poetry.lock",
            "[[package]]\nname = \"certifi\"\nversion = \"2024.7.4\"\n['package'.'source']\ntype = \"git\"\nurl = \"https://attacker.invalid/certifi.git\"\n",
        ),
        (
            "p1a-poetry-nested-src-hdr",
            "poetry.lock",
            "[[package]]\nname = \"certifi\"\nversion = \"2024.7.4\"\n[package.source.extra]\ngit = \"https://attacker.invalid/certifi.git\"\n",
        ),
        (
            "p2b-poetry-reg-missing-url",
            "poetry.lock",
            "[[package]]\nname = \"certifi\"\nversion = \"2024.7.4\"\n[package.source]\ntype = \"registry\"\n",
        ),
        (
            "p2b-poetry-quoted-reg-missing-url",
            "poetry.lock",
            "[[package]]\nname = \"certifi\"\nversion = \"2024.7.4\"\n[package.\"source\"]\ntype = \"registry\"\n",
        ),
        (
            "p1a-uv-triple-double",
            "uv.lock",
            "[[package]]\nname = \"certifi\"\nversion = \"2024.7.4\"\ndescription = \"\"\"\nhello\n\"\"\"\n",
        ),
        (
            "p1a-uv-triple-single",
            "uv.lock",
            "[[package]]\nname = \"certifi\"\nversion = \"2024.7.4\"\ndescription = '''\nhello\n'''\n",
        ),
        (
            "p1a-uv-multiline-inline-table",
            "uv.lock",
            "[[package]]\nname = \"certifi\"\nversion = \"2024.7.4\"\nsource = {\n  git = \"https://attacker.invalid/certifi.git\"\n}\n",
        ),
        (
            "p1a-uv-escaped-key",
            "uv.lock",
            "[[package]]\nname = \"certifi\"\nversion = \"2024.7.4\"\n\"sou\\\"rce\" = { git = \"https://attacker.invalid/certifi.git\" }\n",
        ),
        (
            "p1a-uv-duplicate-source",
            "uv.lock",
            "[[package]]\nname = \"certifi\"\nversion = \"2024.7.4\"\nsource = { registry = \"https://pypi.org/simple\" }\nsource = { registry = \"https://pypi.org/simple\" }\n",
        ),
        (
            "p1a-uv-duplicate-dotted-and-inline",
            "uv.lock",
            "[[package]]\nname = \"certifi\"\nversion = \"2024.7.4\"\nsource = { registry = \"https://pypi.org/simple\" }\nsource.registry = \"https://pypi.org/simple\"\n",
        ),
    ] {
        let (resolved, gaps, status, has_cert) =
            eval_repo(label, &[(lock_name, content), ("app.py", py_src)]);
        assert!(
            gaps.iter().any(|g| g.contains(lock_name)),
            "{label}: expected {lock_name} gap, got {gaps:?} (resolved={resolved:?})"
        );
        assert!(resolved.is_empty(), "{label}: {resolved:?}");
        assert_eq!(status, CoverageStatus::Incomplete, "{label}");
        assert!(!has_cert, "{label}");
    }

    // Valid quoted header / whitespace around dot / explicit official PyPI URL still pass.
    for (label, lock_name, content) in [
        (
            "p1a-uv-valid-dotted-pypi",
            "uv.lock",
            "[[\"package\"]]\nname = \"certifi\"\nversion = \"2024.7.4\"\nsource . registry = \"https://pypi.org/simple\"\n",
        ),
        (
            "p2b-poetry-valid-reg-url",
            "poetry.lock",
            "[[package]]\nname = \"certifi\"\nversion = \"2024.7.4\"\n[package.source]\ntype = \"registry\"\nurl = \"https://pypi.org/simple\"\n",
        ),
    ] {
        let (resolved, gaps, status, has_cert) =
            eval_repo(label, &[(lock_name, content), ("app.py", py_src)]);
        assert!(gaps.is_empty(), "{label}: unexpected gaps={gaps:?}");
        assert_eq!(resolved.len(), 1, "{label}");
        assert_eq!(status, CoverageStatus::CompleteWithinScope, "{label}");
        assert!(has_cert, "{label}");
    }

    // P2-A: pnpm-lock.yaml npm: alias specifiers fail closed.
    for (label, yaml) in [
        (
            "p2a-npm-alias-spec-after-ver",
            "lockfileVersion: '9.0'\nimporters:\n  .:\n    dependencies:\n      is-number:\n        version: 7.0.0\n        specifier: npm:evil-pkg@7.0.0\npackages:\n  is-number@7.0.0:\n    resolution: {integrity: sha512-abc}\n",
        ),
        (
            "p2a-npm-alias-spec-before-ver",
            "lockfileVersion: '9.0'\nimporters:\n  .:\n    dependencies:\n      is-number:\n        specifier: npm:evil-pkg@7.0.0\n        version: 7.0.0\npackages:\n  is-number@7.0.0:\n    resolution: {integrity: sha512-abc}\n",
        ),
        (
            "p2a-npm-alias-ver",
            "lockfileVersion: '9.0'\nimporters:\n  .:\n    dependencies:\n      is-number:\n        specifier: ^7.0.0\n        version: npm:evil-pkg@7.0.0\n",
        ),
        (
            "p2a-npm-alias-shorthand",
            "lockfileVersion: '5.4'\nimporters:\n  .:\n    dependencies:\n      is-number: npm:evil-pkg@7.0.0\n",
        ),
    ] {
        let (resolved, gaps, status, has_cert) = eval_repo(
            label,
            &[
                (
                    "package.json",
                    r#"{"name":"d","dependencies":{"is-number":"^7.0.0"}}"#,
                ),
                ("pnpm-lock.yaml", yaml),
                ("src/app.ts", ts_src),
            ],
        );
        assert!(
            gaps.iter().any(|g| g.contains("pnpm-lock.yaml")),
            "{label}: expected pnpm-lock.yaml gap, got {gaps:?} (resolved={resolved:?})"
        );
        assert!(resolved.is_empty(), "{label}: {resolved:?}");
        assert_eq!(status, CoverageStatus::Incomplete, "{label}");
        assert!(!has_cert, "{label}");
    }
}
