use std::path::Path;
use std::sync::LazyLock;

use anyhow::{Result, bail};
use colored::Colorize;
use regex::Regex;

use crate::config::{Creds, ScanConfig, Secret};
use crate::hosts;
use crate::report::Report;
use crate::runner;
use crate::scans::{nxc_auth_args, nxc_binary, nxc_report_lines};

// The base DN from an LDAP naming-context reply, then its DC= components.
static RE_NAMING_CONTEXT: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?m)^namingContexts:\s*(.+)$").unwrap());
// OpenLDAP writes "dc=example,dc=htb" in lower case.
static RE_DC_COMPONENT: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?i)DC=([^,]+)").unwrap());
// AD names its domain NC explicitly; namingContexts lists several contexts
// and only by convention puts the domain first.
static RE_DEFAULT_NC: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?m)^defaultNamingContext:\s*(.+)$").unwrap());

fn ldap_endpoint(ip: &str, port: u16) -> String {
    let scheme = if port == 636 { "ldaps" } else { "ldap" };
    let host = if ip.parse::<std::net::Ipv6Addr>().is_ok() {
        format!("[{ip}]")
    } else {
        ip.to_string()
    };
    format!("{scheme}://{host}:{port}")
}

fn anonymous_access_denied(output: &str) -> bool {
    let lower = output.to_lowercase();
    lower.contains("invalid credentials")
        || lower.contains("insufficient access")
        || lower.contains("a successful bind must be completed")
}

/// Discover the base DN anonymously, retrying with supplied credentials when denied.
pub async fn enumerate(
    ip: &str,
    port: u16,
    scan_cfg: &ScanConfig,
    raw_dir: &Path,
    report: &Report,
) -> Result<Option<String>> {
    report.section("LDAP").await;

    let ldapsearch = scan_cfg.tool("ldapsearch");
    if !runner::command_exists(&ldapsearch).await {
        println!(
            "{} ldapsearch not found -- skipping LDAP enum",
            "[!]".yellow()
        );
        report.add("  (ldapsearch not installed)").await;
        if let Some(creds) = &scan_cfg.creds {
            if matches!(&creds.secret, Secret::NtHash(_)) {
                dump_directory_nxc(ip, scan_cfg, raw_dir, report).await;
            }
            collect_bloodhound(ip, creds, scan_cfg, report).await;
            return Ok(creds.domain.clone());
        }
        return Ok(None);
    }

    let endpoint = ldap_endpoint(ip, port);
    println!(
        "{} Anonymous bind -- querying base DN via {}...",
        "[*]".cyan(),
        endpoint.yellow()
    );
    let base_args = [
        "-x",
        "-H",
        endpoint.as_str(),
        "-o",
        "ldif-wrap=no",
        "-b",
        "",
        "-s",
        "base",
        "namingContexts",
        "defaultNamingContext",
    ];
    // HTB LDAP-over-TLS commonly uses a self-signed certificate.
    let (mut success, mut output) =
        runner::run_cmd_status_env(&ldapsearch, &base_args, &[("LDAPTLS_REQCERT", "never")], 30)
            .await?;

    let mut anonymous = true;
    if !success
        && anonymous_access_denied(&output)
        && let Some(creds) = &scan_cfg.creds
    {
        match &creds.secret {
            Secret::Password(password) => {
                let bind = creds
                    .domain
                    .as_ref()
                    .map(|domain| format!("{}@{domain}", creds.user))
                    .unwrap_or_else(|| creds.user.clone());
                let attributes = base_args.len() - 2;
                let mut args: Vec<String> = base_args[..attributes]
                    .iter()
                    .map(|arg| (*arg).to_string())
                    .collect();
                args.extend(["-D".to_string(), bind, "-w".to_string(), password.clone()]);
                args.extend(base_args[attributes..].iter().map(|arg| (*arg).to_string()));
                let arg_refs: Vec<&str> = args.iter().map(String::as_str).collect();
                (success, output) = runner::run_cmd_status_env(
                    &ldapsearch,
                    &arg_refs,
                    &[("LDAPTLS_REQCERT", "never")],
                    30,
                )
                .await?;
                anonymous = false;
            }
            Secret::NtHash(_) => {
                report
                    .add_service("ldap", "  (anonymous bind denied)")
                    .await;
                dump_directory_nxc(ip, scan_cfg, raw_dir, report).await;
                collect_bloodhound(ip, creds, scan_cfg, report).await;
                return Ok(creds.domain.clone());
            }
        }
    }

    if !success {
        if anonymous_access_denied(&output) {
            let detail = if anonymous {
                "anonymous bind denied"
            } else {
                "authenticated bind denied"
            };
            println!("{} {detail}", "[!]".yellow());
            report.add_service("ldap", &format!("  ({detail})")).await;
            return Ok(scan_cfg
                .creds
                .as_ref()
                .and_then(|creds| creds.domain.clone()));
        }
        bail!("ldapsearch failed for {endpoint}: {}", output.trim());
    }
    if output.trim().is_empty() {
        bail!("ldapsearch returned an empty response for {endpoint}");
    }

    // Prefer AD's explicit domain NC over the first of several contexts.
    let base_dn = RE_DEFAULT_NC
        .captures(&output)
        .or_else(|| RE_NAMING_CONTEXT.captures(&output))
        .map(|c| c[1].trim().to_string())
        .unwrap_or_default();

    println!(
        "{} Base DN: {}",
        "[+]".green(),
        if base_dn.is_empty() {
            "unknown"
        } else {
            &base_dn
        }
        .cyan()
    );
    println!("{output}");
    report.add(&output).await;

    // reconstruct domain from DC= components
    let mut domain = None;
    if !base_dn.is_empty() {
        let parts: Vec<String> = RE_DC_COMPONENT
            .captures_iter(&base_dn)
            .map(|c| c[1].to_string())
            .collect();
        if !parts.is_empty() {
            let dom = parts.join(".");
            println!("{} Domain: {}", "[+]".green(), dom.cyan());
            report
                .add_service("ldap", &format!("  Domain: {dom}"))
                .await;
            report.add_hostname(&dom).await;
            hosts::add_hosts(ip, std::slice::from_ref(&dom)).await?;
            domain = Some(dom);
        }
    }

    // A subtree read of person objects often exposes passwords left in
    // description/info fields; use credentials when anonymous access is denied.
    if !base_dn.is_empty() {
        dump_directory(
            ip,
            &ldapsearch,
            &endpoint,
            &base_dn,
            raw_dir,
            report,
            scan_cfg,
            domain.as_deref(),
        )
        .await;
    }
    if let Some(creds) = &scan_cfg.creds {
        collect_bloodhound(ip, creds, scan_cfg, report).await;
    }

    Ok(domain)
}

/// Pull identity and secret-bearing fields out of an ldapsearch subtree dump.
/// Returns `(users, secrets)`: `users` from sAMAccountName/userPrincipalName,
/// `secrets` the full `field: value` lines for description/info/userPassword —
/// the fields that hide credentials on HTB AD boxes.
fn parse_ldap_entries(output: &str) -> (Vec<String>, Vec<String>) {
    let mut users: Vec<String> = Vec::new();
    let mut secrets: Vec<String> = Vec::new();
    for line in output.lines() {
        let l = line.trim();
        if let Some(v) = l
            .strip_prefix("sAMAccountName:")
            .or_else(|| l.strip_prefix("userPrincipalName:"))
        {
            let v = v.trim().to_string();
            if !v.is_empty() && !users.contains(&v) {
                users.push(v);
            }
        } else if (l.starts_with("description:")
            || l.starts_with("info:")
            || l.starts_with("userPassword:"))
            && !l.to_ascii_lowercase().contains("built-in account for")
            && !l
                .to_ascii_lowercase()
                .contains("key distribution center service account")
            && !secrets.iter().any(|s| s == l)
        {
            secrets.push(l.to_string());
        }
    }
    (users, secrets)
}

async fn dump_directory_nxc(ip: &str, scan_cfg: &ScanConfig, raw_dir: &Path, report: &Report) {
    let Some(creds) = &scan_cfg.creds else {
        return;
    };
    let Some(bin) = nxc_binary(scan_cfg).await else {
        report
            .add_service(
                "ldap",
                "  (netexec/crackmapexec not installed for NT-hash LDAP query)",
            )
            .await;
        return;
    };
    let mut args = vec!["ldap".to_string(), ip.to_string()];
    args.extend(nxc_auth_args(creds));
    args.push("--users".to_string());
    let arg_refs: Vec<&str> = args.iter().map(String::as_str).collect();
    match runner::run_cmd_timeout(&bin, &arg_refs, 120).await {
        Ok(output) => {
            let path = raw_dir.join("ldap-users.txt");
            if let Err(e) = tokio::fs::write(&path, &output).await {
                report
                    .add_error("LDAP", &format!("could not write {}: {e}", path.display()))
                    .await;
            }
            for line in nxc_report_lines(&output, "LDAP") {
                report.add_service("ldap", &format!("  {line}")).await;
            }
        }
        Err(e) => {
            report
                .add_error("LDAP", &format!("authenticated query: {e}"))
                .await
        }
    }
}

async fn collect_bloodhound(ip: &str, creds: &Creds, scan_cfg: &ScanConfig, report: &Report) {
    let Some(bin) = nxc_binary(scan_cfg).await else {
        return;
    };
    println!("{} BloodHound collection...", "[*]".cyan());
    let mut args = vec!["ldap".to_string(), ip.to_string()];
    args.extend(nxc_auth_args(creds));
    args.extend([
        "--bloodhound".to_string(),
        "--collection".to_string(),
        "All".to_string(),
        "--dns-server".to_string(),
        ip.to_string(),
    ]);
    let arg_refs: Vec<&str> = args.iter().map(String::as_str).collect();
    match runner::run_cmd_timeout(&bin, &arg_refs, 300).await {
        Ok(output) => {
            for line in nxc_report_lines(&output, "LDAP") {
                if line.to_ascii_lowercase().contains("bloodhound") || line.contains(".zip") {
                    report.add_service("ldap", &format!("  {line}")).await;
                }
            }
        }
        Err(e) => {
            report
                .add_error("LDAP", &format!("BloodHound collection: {e}"))
                .await
        }
    }
}

/// Best-effort subtree dump. Never bails — a failure here is recorded and the
/// caller still returns whatever the base-DN query found.
#[allow(clippy::too_many_arguments)]
async fn dump_directory(
    ip: &str,
    ldapsearch: &str,
    endpoint: &str,
    base_dn: &str,
    raw_dir: &Path,
    report: &Report,
    scan_cfg: &ScanConfig,
    discovered_domain: Option<&str>,
) {
    if scan_cfg
        .creds
        .as_ref()
        .is_some_and(|creds| matches!(&creds.secret, Secret::NtHash(_)))
    {
        dump_directory_nxc(ip, scan_cfg, raw_dir, report).await;
        return;
    }

    let authenticated = scan_cfg.creds.is_some();
    println!(
        "{} Dumping person objects ({} subtree)...",
        "[*]".cyan(),
        if authenticated {
            "authenticated"
        } else {
            "anonymous"
        }
    );
    let mut args = vec![
        "-x".to_string(),
        "-H".to_string(),
        endpoint.to_string(),
        "-o".to_string(),
        "ldif-wrap=no".to_string(),
        "-E".to_string(),
        "pr=1000/noprompt".to_string(),
        "-b".to_string(),
        base_dn.to_string(),
    ];
    if let Some(Creds {
        user,
        secret: Secret::Password(password),
        domain,
    }) = &scan_cfg.creds
    {
        let bind = match domain.as_deref().or(discovered_domain) {
            Some(domain) => format!("{user}@{domain}"),
            None => user.clone(),
        };
        args.extend(["-D".to_string(), bind, "-w".to_string(), password.clone()]);
    }
    args.extend([
        "(objectClass=person)".to_string(),
        "sAMAccountName".to_string(),
        "userPrincipalName".to_string(),
        "description".to_string(),
        "info".to_string(),
        "memberOf".to_string(),
    ]);
    let arg_refs: Vec<&str> = args.iter().map(String::as_str).collect();
    let (success, output) = match runner::run_cmd_status_env(
        ldapsearch,
        &arg_refs,
        &[("LDAPTLS_REQCERT", "never")],
        60,
    )
    .await
    {
        Ok(v) => v,
        Err(e) => {
            println!("{} Directory dump failed: {e}", "[!]".yellow());
            report.add_error("LDAP", &e.to_string()).await;
            return;
        }
    };

    // keep the full dump so the operator can grep it later
    let path = raw_dir.join("ldap-users.txt");
    if let Err(e) = tokio::fs::write(&path, &output).await {
        report
            .add_error("LDAP", &format!("could not write {}: {e}", path.display()))
            .await;
    }

    let (users, secrets) = parse_ldap_entries(&output);
    if !success {
        // AD allows RootDSE discovery while denying the subsequent subtree
        // search. That is not evidence of an empty directory. Keep partial
        // entries from other failures (e.g. a size limit), alongside the error.
        if anonymous_access_denied(&output) {
            let detail = if authenticated {
                "authenticated directory read denied"
            } else {
                "anonymous directory read denied -- credentials required"
            };
            println!("{} {detail}", "[!]".yellow());
            report.add_service("ldap", &format!("  ({detail})")).await;
        } else {
            let detail = format!("directory search failed: {}", output.trim());
            println!("{} {detail}", "[!]".yellow());
            report.add_error("LDAP", &detail).await;
        }
        if users.is_empty() && secrets.is_empty() {
            return;
        }
    }
    if users.is_empty() && secrets.is_empty() {
        let detail = if authenticated {
            "authenticated search returned no person objects"
        } else {
            "anonymous search returned no person objects"
        };
        println!("{} {detail}", "[!]".yellow());
        report.add_service("ldap", &format!("  ({detail})")).await;
        return;
    }

    if !authenticated {
        report
            .add_vuln("LDAP: anonymous directory read permitted")
            .await;
    }

    let access = if authenticated {
        "with authenticated credentials"
    } else {
        "anonymously"
    };
    if !users.is_empty() {
        println!(
            "{} {} user object(s) readable {access}",
            "[+]".green(),
            users.len()
        );
        report.add(&format!("  Users ({}):", users.len())).await;
        for u in &users {
            report.add(&format!("    {u}")).await;
            report.add_user(u).await;
            report
                .add_service_finding("ldap", &format!("user: {u}"))
                .await;
        }
    }
    for s in &secrets {
        println!("{} Possible secret in LDAP: {}", "[+]".green(), s.yellow());
        report.add(&format!("  {s}")).await;
        report
            .add_vuln(&format!(
                "LDAP: secret-bearing field readable {access} — {s}"
            ))
            .await;
    }
    if path.exists() {
        report
            .add(&format!("  (full dump: {})", path.display()))
            .await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dc_components_are_case_insensitive() {
        let parts: Vec<String> = RE_DC_COMPONENT
            .captures_iter("dc=example,dc=htb")
            .map(|c| c[1].to_string())
            .collect();
        assert_eq!(parts, vec!["example", "htb"]);
    }

    #[test]
    fn endpoint_uses_plain_ldap_on_389() {
        assert_eq!(ldap_endpoint("10.10.10.10", 389), "ldap://10.10.10.10:389");
    }

    #[test]
    fn endpoint_uses_ldaps_and_brackets_ipv6() {
        assert_eq!(ldap_endpoint("10.10.10.10", 636), "ldaps://10.10.10.10:636");
        assert_eq!(ldap_endpoint("::1", 636), "ldaps://[::1]:636");
    }

    #[test]
    fn distinguishes_ad_bind_requirement_from_empty_search_and_other_errors() {
        let denied = "result: 1 Operations error\n\
text: 000004DC: LdapErr: DSID-0C090DAB, comment: In order to perform this opera\n\
 tion a successful bind must be completed on the connection., data 0, v65f4\n";
        assert!(anonymous_access_denied(denied));
        assert!(anonymous_access_denied("result: 50 Insufficient access"));
        assert!(!anonymous_access_denied(
            "result: 0 Success\n# numResponses: 1"
        ));
        assert!(!anonymous_access_denied(
            "result: 1 Operations error\ntext: backend unavailable"
        ));
        assert!(!anonymous_access_denied("result: 4 Size limit exceeded"));
    }

    #[tokio::test]
    async fn rootdse_access_alone_is_not_an_anonymous_read_finding() {
        use std::os::unix::fs::PermissionsExt;

        let dir = std::env::temp_dir().join(format!("pwnbox_ldap_rootdse_{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let bin = dir.join("ldapsearch-stub");
        std::fs::write(&bin, "#!/bin/sh\nprintf 'dn:\\n'\n").unwrap();
        std::fs::set_permissions(&bin, std::fs::Permissions::from_mode(0o700)).unwrap();
        let mut file_cfg = crate::config::FileConfig::default();
        file_cfg.tools.ldapsearch = bin.to_string_lossy().to_string();
        let scan_cfg = ScanConfig::new(None, &[], None, None, None, &file_cfg);
        let report = Report::new();

        enumerate("192.0.2.1", 389, &scan_cfg, &dir, &report)
            .await
            .unwrap();

        assert!(report.vulnerabilities().await.is_empty());
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[tokio::test]
    async fn anonymous_objects_create_directory_read_finding() {
        use std::os::unix::fs::PermissionsExt;

        let dir =
            std::env::temp_dir().join(format!("pwnbox_ldap_anonymous_dump_{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let bin = dir.join("ldapsearch-stub");
        std::fs::write(&bin, "#!/bin/sh\nprintf 'sAMAccountName: alice\\n'\n").unwrap();
        std::fs::set_permissions(&bin, std::fs::Permissions::from_mode(0o700)).unwrap();
        let file_cfg = crate::config::FileConfig::default();
        let scan_cfg = ScanConfig::new(None, &[], None, None, None, &file_cfg);
        let report = Report::new();

        dump_directory(
            "192.0.2.1",
            bin.to_str().unwrap(),
            "ldap://192.0.2.1:389",
            "DC=example,DC=htb",
            &dir,
            &report,
            &scan_cfg,
            Some("example.htb"),
        )
        .await;

        assert_eq!(
            report.vulnerabilities().await,
            vec!["LDAP: anonymous directory read permitted"]
        );
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[tokio::test]
    async fn authenticated_dump_is_not_labeled_anonymous() {
        use std::os::unix::fs::PermissionsExt;

        let dir = std::env::temp_dir().join(format!(
            "pwnbox_ldap_authenticated_dump_{}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let bin = dir.join("ldapsearch-stub");
        std::fs::write(
            &bin,
            "#!/bin/sh\nprintf 'sAMAccountName: alice\\ndescription: Service credential\\n'\n",
        )
        .unwrap();
        std::fs::set_permissions(&bin, std::fs::Permissions::from_mode(0o700)).unwrap();
        let file_cfg = crate::config::FileConfig::default();
        let mut scan_cfg = ScanConfig::new(None, &[], None, None, None, &file_cfg);
        scan_cfg.creds = Some(Creds {
            user: "alice".into(),
            secret: Secret::Password("secret".into()),
            domain: Some("example.htb".into()),
        });
        let report = Report::new();

        dump_directory(
            "192.0.2.1",
            bin.to_str().unwrap(),
            "ldap://192.0.2.1:389",
            "DC=example,DC=htb",
            &dir,
            &report,
            &scan_cfg,
            Some("example.htb"),
        )
        .await;

        let findings = report.vulnerabilities().await;
        assert!(
            findings
                .iter()
                .any(|finding| finding.contains("authenticated"))
        );
        assert!(!findings.iter().any(|finding| finding.contains("anonymous")));
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn parse_entries_filters_builtin_descriptions() {
        let dump = "\
description: Built-in account for administering the computer/domain
description: Key Distribution Center Service Account
description: Service account with initial password
";
        let (_, secrets) = parse_ldap_entries(dump);
        assert_eq!(
            secrets,
            vec!["description: Service account with initial password"]
        );
    }

    #[test]
    fn parse_entries_extracts_users_and_secret_fields() {
        // a trimmed-down anonymous ldapsearch dump — the classic HTB shape with
        // a password sitting in `info`
        let dump = "\
dn: CN=Guest,CN=Users,DC=htb,DC=local
sAMAccountName: guest
userPrincipalName: svc-web@htb.local
description: Service account
info: Set initial password to Welcome2024!
memberOf: CN=Domain Users,DC=htb,DC=local
";
        let (users, secrets) = parse_ldap_entries(dump);
        assert!(users.contains(&"guest".to_string()));
        assert!(users.contains(&"svc-web@htb.local".to_string()));
        assert!(secrets.iter().any(|s| s.contains("Welcome2024!")));
        assert!(secrets.iter().any(|s| s.starts_with("description:")));
        // memberOf is context, not a secret
        assert!(!secrets.iter().any(|s| s.starts_with("memberOf")));
    }
}
