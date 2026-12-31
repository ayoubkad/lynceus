//! Acceptance tests for secret redaction (F-E) and Markdown/log sanitization (X-15).
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use core_policy::{
    ArtifactId, NonEmptyString, Provenance, SecretRedactor, TrustLevel, sanitize_log,
    sanitize_markdown, sha256_digest,
};

#[test]
fn f_e_redacts_known_secrets_and_high_entropy_with_distinct_digests() {
    let redactor = SecretRedactor::default();
    let pem = "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEAtestkeymaterial1234567890\n-----END RSA PRIVATE KEY-----";
    let aws = "AKIAIOSFODNN7EXAMPLE";
    let gh = "ghp_1234567890abcdefghijklmnopqrstuvwx";
    let sk = "sk-proj-abcdefghijklmnopqrstuvwxyz123456";
    let jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.TJVA95OrM7E2cBab30RMHrHDcEfxjoYZgeFONFh7HgQ";
    let entropy = "z9Q2mK7xP4wL8vR1nB6tY3jH5cF0dG";
    let sha_fp = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
    let uuid_fp = "550e8400-e29b-41d4-a716-446655440000";

    let raw = format!(
        "pem={pem}\naws={aws}\ngh={gh}\nsk={sk}\nAuthorization: Bearer {jwt}\nrand={entropy}\npassword=\"supersecretpw\"\ndigest={sha_fp}\nuuid={uuid_fp}\n"
    );
    let result = redactor.redact(raw.as_bytes(), false, &[]);
    let out = String::from_utf8(result.redacted_bytes).unwrap();

    // Every secret must be masked.
    assert!(!out.contains("MIIEowIBAAKCAQEA"));
    assert!(!out.contains(aws));
    assert!(!out.contains(gh));
    assert!(!out.contains(sk));
    assert!(!out.contains(jwt));
    assert!(!out.contains(entropy));
    assert!(!out.contains("supersecretpw"));
    assert!(out.contains("[REDACTED]"));
    assert!(result.redaction_count >= 6);
    assert!(!result.truncated);
    assert!(!result.required_evidence_destroyed);

    // Distinct raw vs redacted digests (§3.3.5).
    assert_eq!(result.raw_digest, sha256_digest(raw.as_bytes()));
    assert_ne!(result.raw_digest, result.redacted_digest);

    // False-positive guards preserve SHA-256 hex digest and UUID intact.
    assert!(out.contains(sha_fp));
    assert!(out.contains(uuid_fp));
}

#[test]
fn f_e_fix_diff_and_required_evidence_invalidation_and_truncation() {
    let redactor = SecretRedactor::new(4.5, 24, 32);
    let diff = b"--- a/app.py\n+++ b/app.py\n-TOKEN='ghp_1234567890abcdefghijklmnopqrstuvwx'\n";
    let diff_res = redactor.redact(diff, true, &[]);
    assert!(diff_res.required_evidence_destroyed);
    assert!(diff_res.truncated);

    let redactor_large = SecretRedactor::default();
    let payload = b"secret=\"hunter22\" ok=true";
    let req_overlap = [std::ops::Range { start: 8, end: 16 }];
    let res_overlap = redactor_large.redact(payload, false, &req_overlap);
    assert!(res_overlap.required_evidence_destroyed);

    let req_safe = [std::ops::Range { start: 18, end: 25 }];
    let res_safe = redactor_large.redact(payload, false, &req_safe);
    assert!(!res_safe.required_evidence_destroyed);
}

#[test]
fn f_e_redact_with_provenance_preserves_untrusted_origins() {
    let redactor = SecretRedactor::default();
    let parent_id = ArtifactId::parse("art-raw-1").unwrap();
    let parent_prov = Provenance::new(
        [TrustLevel::UntrustedRepo, TrustLevel::UntrustedIntel],
        [],
        NonEmptyString::parse("ingest").unwrap(),
        NonEmptyString::parse("1").unwrap(),
    );
    let (res, derived) = redactor
        .redact_with_provenance(
            b"api_key=AKIAIOSFODNN7EXAMPLE",
            &parent_id,
            &parent_prov,
            false,
            &[],
            NonEmptyString::parse("1").unwrap(),
        )
        .unwrap();
    assert!(res.redaction_count >= 1);
    assert!(derived.origins().contains(&TrustLevel::UntrustedRepo));
    assert!(derived.origins().contains(&TrustLevel::UntrustedIntel));
    assert!(derived.parent_refs().contains(&parent_id));
}

#[test]
fn x_15_markdown_sanitizer_strips_active_html_images_and_unapproved_links() {
    let md = concat!(
        "Hello <script>alert(1)</script>",
        "<iframe src=\"https://evil.example\"></iframe>",
        "<img src=x onerror=alert(2)>",
        "![tracker](https://evil.example/pixel.png)",
        " [ok](https://docs.example.org/advisory)",
        " [evil](javascript:alert(3))",
        " [data](data:text/html,<script>x</script>)",
        " [local](file:///etc/passwd)",
        " [unapproved](https://attacker.invalid/p)",
        " [userinfo](https://user@docs.example.org/p)",
        " \u{202e}bidi"
    );
    let sanitized = sanitize_markdown(md, &["docs.example.org"], 1024);
    assert!(sanitized.modified);
    assert!(!sanitized.truncated);
    assert!(!sanitized.text.contains("<script"));
    assert!(!sanitized.text.contains("<iframe"));
    assert!(!sanitized.text.contains("<img"));
    assert!(!sanitized.text.contains("pixel.png"));
    assert!(!sanitized.text.contains("javascript:"));
    assert!(!sanitized.text.contains("data:"));
    assert!(!sanitized.text.contains("file://"));
    assert!(!sanitized.text.contains("attacker.invalid"));
    assert!(!sanitized.text.contains("user@docs.example.org"));
    assert!(!sanitized.text.contains('\u{202e}'));
    assert!(
        sanitized
            .text
            .contains("[ok](https://docs.example.org/advisory)")
    );
    assert!(sanitized.text.contains("evil"));
    assert!(sanitized.text.contains("unapproved"));
}

#[test]
fn x_15_log_sanitizer_neutralizes_control_ansi_bidi_and_truncates() {
    let raw = "line1\n\x1b[31mred\x1b[0m\t\x1b]0;title\x07\x00\x7f\u{202e}\u{200b}end";
    let sanitized = sanitize_log(raw, 256);
    assert!(sanitized.modified);
    assert!(!sanitized.truncated);
    assert_eq!(sanitized.text, "line1\\nred\\tend");

    let trunc = sanitize_log("héllo world", 5);
    assert!(trunc.truncated);
    assert_eq!(trunc.text, "héll");
    assert_eq!(trunc.text.len(), 5);
}

#[test]
fn x_15_markdown_sanitizer_strips_script_after_benign_prefix_tag() {
    let md = "<scripting>ok</scripting><script>alert(1)</script><imgsrc>ok</imgsrc><img src=x onerror=alert(2)>";
    let sanitized = sanitize_markdown(md, &[], 1024);
    assert!(sanitized.modified);
    assert!(
        !sanitized.text.contains("alert(1)"),
        "script block after <scripting> leaked: {}",
        sanitized.text
    );
    assert!(
        !sanitized.text.contains("onerror=alert(2)"),
        "img tag after <imgsrc> leaked: {}",
        sanitized.text
    );
}

#[test]
fn x_15_markdown_sanitizer_rejects_backslash_and_userinfo_in_url_authority() {
    let md = concat!(
        "[b1](https://evil.com\\@docs.example.org/p)",
        " [b2](https://docs.example.org\\@evil.com/p)",
        " [b3](https://docs.example.org\\evil.com/p)",
        " [b4](https://docs.example.org:\\evil.com/p)",
        " [u1](https://user@docs.example.org/p)",
        " [ok](https://docs.example.org/safe)"
    );
    let sanitized = sanitize_markdown(md, &["docs.example.org"], 1024);
    assert!(sanitized.modified);
    assert!(!sanitized.text.contains("evil.com"));
    assert!(!sanitized.text.contains("user@docs.example.org"));
    assert!(!sanitized.text.contains('\\'));
    assert_eq!(
        sanitized.text,
        "b1 b2 b3 b4 u1 [ok](https://docs.example.org/safe)"
    );
}
