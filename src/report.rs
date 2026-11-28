use std::collections::BTreeMap;
use std::path::Path;
use std::sync::Arc;

use anyhow::Result;
use serde::Serialize;
use tokio::sync::Mutex;

use crate::runner;

/// Collects scan findings (text + JSON). Safe to share across tasks.
#[derive(Clone)]
pub struct Report {
    lines: Arc<Mutex<Vec<String>>>,
    json_data: Arc<Mutex<JsonReport>>,
}

/// JSON report structure for machine-readable output.
#[derive(Clone, Default, Serialize)]
pub struct JsonReport {
    pub box_name: String,
    pub ip: String,
    pub timestamp: String,
    pub os_guess: String,
    pub mode: String,
    pub ports: Vec<PortEntry>,
    pub services: BTreeMap<String, Vec<String>>,
    pub hostnames: Vec<String>,
    pub users: Vec<String>,
    pub vulnerabilities: Vec<String>,
    pub next_steps: Vec<String>,
    pub errors: Vec<String>,
}

#[derive(Clone, Serialize)]
pub struct PortEntry {
    pub port: u16,
    pub proto: String,
    pub state: String,
    pub service: String,
    pub version: String,
}

/// Write `content` to a temporary file next to `path`, then atomically rename it.
///
/// This guarantees that `path` is never in a partially-written state: readers
/// either see the old file or the new one, never a truncated intermediate.
async fn write_atomically(path: &Path, content: &[u8]) -> Result<()> {
    // pid alone isn't unique enough: overlapping writes (watch-mode rewrite vs.
    // signal-path partial write) would share one tmp file and could rename each
    // other's half-written content (REVIEW.md "Niedrig"). pid+nanos keeps every
    // in-flight write on its own file.
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let tmp = path.with_extension(format!("tmp.{}.{nanos}", std::process::id()));
    tokio::fs::write(&tmp, content).await?;
    tokio::fs::rename(&tmp, path).await?;
    Ok(())
}

impl Report {
    pub fn new() -> Self {
        Report {
            lines: Arc::new(Mutex::new(Vec::new())),
            json_data: Arc::new(Mutex::new(JsonReport::default())),
        }
    }

    pub async fn add(&self, text: &str) {
        let mut lines = self.lines.lock().await;
        lines.push(runner::redact_text(text));
    }

    /// Record a service result in both report formats at the call site, so
    /// positive findings, negative results and tool availability stay in sync.
    pub async fn add_service(&self, service: &str, text: &str) {
        self.add(text).await;
        for line in text.lines().map(str::trim).filter(|line| !line.is_empty()) {
            self.add_service_finding(service, line).await;
        }
    }

    pub async fn section(&self, title: &str) {
        let mut lines = self.lines.lock().await;
        lines.push(String::new());
        lines.push(format!(
            "\u{2501}\u{2501}\u{2501} {title} \u{2501}\u{2501}\u{2501}"
        ));
    }

    pub async fn write_to_file(&self, path: &Path) -> Result<()> {
        let lines = self.lines.lock().await;
        let content = lines.join("\n");
        write_atomically(path, content.as_bytes()).await
    }

    pub async fn json_mut(&self) -> tokio::sync::MutexGuard<'_, JsonReport> {
        self.json_data.lock().await
    }

    pub async fn write_json(&self, path: &Path) -> Result<()> {
        let data = self.json_data.lock().await;
        let json = serde_json::to_string_pretty(&*data)?;
        write_atomically(path, json.as_bytes()).await
    }

    /// Write the current report state, even if the scan was interrupted.
    ///
    /// This is a semantic alias for `write_to_file`; the write itself is atomic
    /// so a partial write can never leave a corrupt report on disk.
    pub async fn write_partial(&self, path: &Path) -> Result<()> {
        self.write_to_file(path).await
    }

    pub async fn add_port(
        &self,
        port: u16,
        proto: &str,
        state: &str,
        service: &str,
        version: &str,
    ) {
        let mut data = self.json_data.lock().await;
        // one entry per (port, proto) — a re-scan of the same port shouldn't
        // append a second row
        if data
            .ports
            .iter()
            .any(|p| p.port == port && p.proto == proto)
        {
            return;
        }
        data.ports.push(PortEntry {
            port,
            proto: proto.to_string(),
            state: state.to_string(),
            service: service.to_string(),
            version: version.to_string(),
        });
    }

    pub async fn add_service_finding(&self, service: &str, finding: &str) {
        let finding = runner::redact_text(finding);
        let mut data = self.json_data.lock().await;
        // dedup like every other field: the same finding can reach here from two
        // code paths, and it shouldn't show up twice in the JSON/summary
        let entry = data.services.entry(service.to_string()).or_default();
        if !entry.iter().any(|f| f == &finding) {
            entry.push(finding);
        }
    }

    pub async fn add_hostname(&self, hostname: &str) {
        let mut data = self.json_data.lock().await;
        if !data.hostnames.contains(&hostname.to_string()) {
            data.hostnames.push(hostname.to_string());
        }
    }

    pub async fn add_user(&self, user: &str) {
        let user = user.trim().split('@').next().unwrap_or("").trim();
        if user.is_empty() {
            return;
        }
        let mut data = self.json_data.lock().await;
        if !data
            .users
            .iter()
            .any(|existing| existing.eq_ignore_ascii_case(user))
        {
            data.users.push(user.to_string());
        }
    }

    pub async fn users(&self) -> Vec<String> {
        self.json_data.lock().await.users.clone()
    }

    pub async fn vulnerabilities(&self) -> Vec<String> {
        self.json_data.lock().await.vulnerabilities.clone()
    }

    pub async fn add_vuln(&self, vuln: &str) {
        let vuln = runner::redact_text(vuln);
        let mut data = self.json_data.lock().await;
        // distinct code paths can report the same finding (e.g. Redis flags
        // "unauthenticated access" from more than one branch) — keep it once
        if !data.vulnerabilities.iter().any(|v| v == &vuln) {
            data.vulnerabilities.push(vuln);
        }
    }

    pub async fn add_next_step(&self, step: &str) {
        let mut data = self.json_data.lock().await;
        if !data.next_steps.contains(&step.to_string()) {
            data.next_steps.push(step.to_string());
        }
    }

    pub async fn next_steps(&self) -> Vec<String> {
        self.json_data.lock().await.next_steps.clone()
    }

    /// Record a scanner/tool failure separately from a negative finding.
    pub async fn add_error(&self, component: &str, error: &str) {
        let clean = runner::redact_text(error).replace(['\r', '\n'], " ");
        let entry = format!("{component}: {clean}");
        let mut data = self.json_data.lock().await;
        if !data.errors.contains(&entry) {
            data.errors.push(entry);
        }
    }

    pub async fn errors(&self) -> Vec<String> {
        self.json_data.lock().await.errors.clone()
    }

    /// Test-only accessor for assertions on the collected text lines.
    #[cfg(test)]
    pub async fn lines(&self) -> Vec<String> {
        self.lines.lock().await.clone()
    }

    /// Fold another report's contents into this one atomically.
    ///
    /// Concurrent scans each write to their *own* `Report`; we merge those back
    /// into the main report sequentially once the task has joined. That keeps a
    /// section header and its body lines together — they can never be interleaved
    /// with another task's output, which a shared report would allow.
    ///
    /// The interrupt path can merge after aborting tasks, including reports that
    /// were already merged once. Draining the text lines makes that second merge
    /// a no-op; the JSON fields below deduplicate themselves.
    pub async fn merge_from(&self, other: &Report) {
        {
            let mut src = other.lines.lock().await;
            if !src.is_empty() {
                let mut dst = self.lines.lock().await;
                dst.append(&mut src);
            }
        }

        let src = other.json_data.lock().await;
        let mut dst = self.json_data.lock().await;
        for p in &src.ports {
            if !dst
                .ports
                .iter()
                .any(|e| e.port == p.port && e.proto == p.proto)
            {
                dst.ports.push(p.clone());
            }
        }
        for (svc, findings) in &src.services {
            let dst_findings = dst.services.entry(svc.clone()).or_default();
            for f in findings {
                if !dst_findings.contains(f) {
                    dst_findings.push(f.clone());
                }
            }
        }
        for h in &src.hostnames {
            if !dst.hostnames.contains(h) {
                dst.hostnames.push(h.clone());
            }
        }
        for user in &src.users {
            if !dst.users.contains(user) {
                dst.users.push(user.clone());
            }
        }
        for v in &src.vulnerabilities {
            if !dst.vulnerabilities.contains(v) {
                dst.vulnerabilities.push(v.clone());
            }
        }
        for step in &src.next_steps {
            if !dst.next_steps.contains(step) {
                dst.next_steps.push(step.clone());
            }
        }
        for error in &src.errors {
            if !dst.errors.contains(error) {
                dst.errors.push(error.clone());
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn service_results_reach_both_formats() {
        let r = Report::new();
        r.add_service("ftp", "  Anonymous login: YES\n  backup.zip")
            .await;
        assert_eq!(
            r.lines().await,
            vec!["  Anonymous login: YES\n  backup.zip"]
        );
        assert_eq!(
            r.json_mut().await.services["ftp"],
            vec!["Anonymous login: YES", "backup.zip"]
        );
    }

    #[tokio::test]
    async fn users_dedup_and_survive_report_merges() {
        let source = Report::new();
        source.add_user("alice").await;
        source.add_user("alice").await;
        source.add_user("bob").await;
        let main = Report::new();
        main.add_user("alice").await;
        main.merge_from(&source).await;
        assert_eq!(main.users().await, vec!["alice", "bob"]);
    }

    #[tokio::test]
    async fn users_strip_upn_suffix_and_dedup_case_insensitively() {
        let report = Report::new();
        report.add_user("svc-web").await;
        report.add_user("SVC-WEB@htb.local").await;
        report.add_user("svc-web@other.local").await;
        assert_eq!(report.users().await, vec!["svc-web"]);
    }

    #[tokio::test]
    async fn add_vuln_dedups_repeated_findings() {
        let r = Report::new();
        r.add_vuln("Redis: unauthenticated access").await;
        r.add_vuln("Redis: unauthenticated access").await;
        assert_eq!(r.json_mut().await.vulnerabilities.len(), 1);
    }

    #[tokio::test]
    async fn add_port_dedups_by_port_and_proto() {
        let r = Report::new();
        r.add_port(80, "tcp", "open", "http", "nginx").await;
        r.add_port(80, "tcp", "open", "http", "nginx 1.24").await; // same port/proto
        r.add_port(80, "udp", "open", "?", "").await; // different proto — kept
        assert_eq!(r.json_mut().await.ports.len(), 2);
    }

    #[tokio::test]
    async fn merge_from_dedups_vulns_and_ports() {
        let a = Report::new();
        a.add_vuln("V1").await;
        a.add_port(22, "tcp", "open", "ssh", "OpenSSH").await;

        let b = Report::new();
        b.add_vuln("V1").await; // duplicate of a
        b.add_vuln("V2").await; // new
        b.add_port(22, "tcp", "open", "ssh", "OpenSSH").await; // duplicate of a

        a.merge_from(&b).await;
        let data = a.json_mut().await;
        assert_eq!(data.vulnerabilities.len(), 2);
        assert_eq!(data.ports.len(), 1);
    }

    #[tokio::test]
    async fn services_are_sorted_alphabetically() {
        let r = Report::new();
        r.add_service_finding("web", "dir: /admin").await;
        r.add_service_finding("ssh", "root login").await;
        r.add_service_finding("web", "title: Login").await;

        let data = r.json_mut().await;
        let keys: Vec<String> = data.services.keys().cloned().collect();
        assert_eq!(keys, vec!["ssh", "web"]);
    }

    #[tokio::test]
    async fn add_service_finding_dedups_repeats() {
        let r = Report::new();
        r.add_service_finding("ssh", "root login").await;
        r.add_service_finding("ssh", "root login").await; // same finding again
        r.add_service_finding("ssh", "port 22 open").await;

        let data = r.json_mut().await;
        assert_eq!(data.services["ssh"], vec!["root login", "port 22 open"]);
    }
}
