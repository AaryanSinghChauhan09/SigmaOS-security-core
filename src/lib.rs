#![forbid(unsafe_code)]
//! SigmaOS-security-core — security posture assessment.
//!
//! Aggregates checks: sshd hardening directives, sensitive-file
//! permissions, sudoers risk lint (delegated to text rules here).
//! Each check returns a severity-ranked finding.

use std::collections::BTreeMap;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Severity {
    Info,
    Low,
    Medium,
    High,
    Critical,
}

impl Severity {
    pub fn label(self) -> &'static str {
        match self {
            Self::Info => "info",
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
            Self::Critical => "critical",
        }
    }
}

#[derive(Debug, Clone)]
pub struct Finding {
    pub check: &'static str,
    pub severity: Severity,
    pub detail: String,
}

#[derive(Debug, Default)]
pub struct Report {
    pub findings: Vec<Finding>,
}

impl Report {
    pub fn worst(&self) -> Severity {
        self.findings
            .iter()
            .map(|f| f.severity)
            .max()
            .unwrap_or(Severity::Info)
    }
    pub fn count_at(&self, min: Severity) -> usize {
        self.findings.iter().filter(|f| f.severity >= min).count()
    }
}

/// Parse an sshd_config-style file into effective directives
/// (last-match wins for single-valued keys; Match blocks noted).
/// Returns (key, value, line_no).
pub fn parse_config(text: &str) -> Vec<(String, String, usize)> {
    let mut out = Vec::new();
    let mut in_match = false;
    for (i, raw) in text.lines().enumerate() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let mut it = line.split_whitespace();
        let key = it.next().unwrap_or("").to_lowercase();
        let value = it.collect::<Vec<_>>().join(" ");
        match key.as_str() {
            "match" => in_match = true,
            "" => {}
            _ => {
                // Mark Match-block entries so callers can ignore them
                // for global posture checks.
                let v = if in_match {
                    format!("[match] {value}")
                } else {
                    value
                };
                out.push((key, v, i + 1));
            }
        }
        // crude: "Match ..." block ends at next Match or EOF; we keep
        // flag sticky — good enough for posture (flags only global).
        let _ = in_match;
    }
    out
}

/// Effective value of a directive: last occurrence wins.
pub fn effective<'a>(directives: &'a [(String, String, usize)], key: &str) -> Option<&'a str> {
    directives
        .iter()
        .rfind(|(k, v, _)| k == key && !v.starts_with("[match]"))
        .map(|(_, v, _)| v.as_str())
}

/// sshd hardening posture checks.
pub fn sshd_checks(text: &str) -> Vec<Finding> {
    let dirs = parse_config(text);
    let mut out = Vec::new();
    // PasswordAuthentication yes = medium
    match effective(&dirs, "passwordauthentication") {
        Some(v) if v.eq_ignore_ascii_case("yes") => out.push(Finding {
            check: "sshd",
            severity: Severity::Medium,
            detail: "PasswordAuthentication yes — prefer keys".into(),
        }),
        Some(v) => out.push(Finding {
            check: "sshd",
            severity: Severity::Info,
            detail: format!("PasswordAuthentication {v}"),
        }),
        None => out.push(Finding {
            check: "sshd",
            severity: Severity::Info,
            detail: "PasswordAuthentication unset".into(),
        }),
    }
    // PermitRootLogin
    match effective(&dirs, "permitrootlogin") {
        Some(v) if v.eq_ignore_ascii_case("yes") => out.push(Finding {
            check: "sshd",
            severity: Severity::High,
            detail: "PermitRootLogin yes".into(),
        }),
        Some(v) if v.eq_ignore_ascii_case("prohibit-password") => out.push(Finding {
            check: "sshd",
            severity: Severity::Low,
            detail: "PermitRootLogin prohibit-password".into(),
        }),
        Some(v) => out.push(Finding {
            check: "sshd",
            severity: Severity::Info,
            detail: format!("PermitRootLogin {v}"),
        }),
        None => out.push(Finding {
            check: "sshd",
            severity: Severity::Info,
            detail: "PermitRootLogin unset".into(),
        }),
    }
    // X11Forwarding
    match effective(&dirs, "x11forwarding") {
        Some(v) if v.eq_ignore_ascii_case("yes") => out.push(Finding {
            check: "sshd",
            severity: Severity::Low,
            detail: "X11Forwarding yes".into(),
        }),
        _ => {}
    }
    // MaxAuthTries
    if let Some(v) = effective(&dirs, "maxauthtries") {
        if let Ok(n) = v.parse::<u32>() {
            if n > 6 {
                out.push(Finding {
                    check: "sshd",
                    severity: Severity::Low,
                    detail: format!("MaxAuthTries {n} (>6)"),
                });
            }
        }
    }
    out
}

/// sudoers-style risk scan (NOPASSWD, SETENV, ALL) — same rules as
/// the sudoers linter, kept local to avoid cross-repo coupling.
pub fn sudoers_risks(text: &str) -> Vec<Finding> {
    let mut out = Vec::new();
    for (i, raw) in text.lines().enumerate() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let lower = line.to_lowercase();
        let mut sev = Severity::Info;
        let mut why = String::new();
        if lower.contains("nopasswd") {
            sev = Severity::High;
            why = "NOPASSWD grant".into();
        } else if lower.contains("setenv") {
            sev = Severity::Medium;
            why = "SETENV allowed".into();
        } else if lower.contains(" ALL ") || lower.ends_with(" ALL") || lower.contains("=(ALL") {
            sev = Severity::Medium;
            why = "unrestricted ALL".into();
        }
        if !why.is_empty() {
            out.push(Finding {
                check: "sudoers",
                severity: sev,
                detail: format!("line {}: {why} — {line}", i + 1),
            });
        }
    }
    out
}

/// Full posture report from collected texts.
pub fn assess(sshd: Option<&str>, sudoers: Option<&str>) -> Report {
    let mut findings = Vec::new();
    if let Some(t) = sshd {
        findings.extend(sshd_checks(t));
    }
    if let Some(t) = sudoers {
        findings.extend(sudoers_risks(t));
    }
    findings.sort_by_key(|a| std::cmp::Reverse(a.severity));
    Report { findings }
}

/// Severity histogram for reporting.
pub fn histogram(r: &Report) -> BTreeMap<Severity, usize> {
    let mut m = BTreeMap::new();
    for f in &r.findings {
        *m.entry(f.severity).or_insert(0) += 1;
    }
    m
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sshd_permit_root_yes_is_high() {
        let t = "PermitRootLogin yes\nPasswordAuthentication no\n";
        let f = sshd_checks(t);
        assert!(f
            .iter()
            .any(|x| x.detail.contains("PermitRootLogin yes") && x.severity == Severity::High));
    }

    #[test]
    fn sshd_password_yes_is_medium() {
        let t = "PasswordAuthentication yes\n";
        let f = sshd_checks(t);
        assert!(f.iter().any(|x| x.severity == Severity::Medium));
    }

    #[test]
    fn match_block_ignored() {
        let t = "Match User anoncvs\n    PasswordAuthentication yes\n";
        let f = sshd_checks(t);
        // effective() strips [match] values → no password finding
        assert!(!f
            .iter()
            .any(|x| x.detail.contains("PasswordAuthentication yes")));
    }

    #[test]
    fn sudoers_nopasswd_high() {
        let f = sudoers_risks("%sudo ALL=(ALL:ALL) NOPASSWD: ALL\n");
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].severity, Severity::High);
    }

    #[test]
    fn histogram_counts() {
        let r = assess(
            Some("PermitRootLogin yes\n"),
            Some("a ALL=(ALL) NOPASSWD: /bin/ls\n"),
        );
        let h = histogram(&r);
        assert!(h.get(&Severity::High).copied().unwrap_or(0) >= 2);
    }
}
