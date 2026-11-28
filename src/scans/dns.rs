use anyhow::Result;
use colored::Colorize;

use crate::config::ScanConfig;
use crate::hosts;
use crate::report::Report;
use crate::runner;

/// Owner names from `dig axfr ... +noall +answer` output. A record line is
/// `<owner> <ttl> IN <type> <rdata...>`; only the owner column is a name of
/// the zone. Rdata is ignored on purpose: the SOA rname is a mailbox, and
/// NS/MX targets may live outside the zone.
fn axfr_owner_names(output: &str) -> Vec<String> {
    let mut names: Vec<String> = Vec::new();
    for line in output.lines() {
        let fields: Vec<&str> = line.split_whitespace().collect();
        // Comments and error text never carry "IN" in the third column.
        if fields.len() < 4 || fields[2] != "IN" {
            continue;
        }
        let owner = fields[0].trim_end_matches('.').to_lowercase();
        // A wildcard record still proves that its parent name exists.
        let owner = owner.strip_prefix("*.").unwrap_or(&owner).to_string();
        if hosts::is_valid_hostname(&owner) && !names.contains(&owner) {
            names.push(owner);
        }
    }
    names
}

/// Try zone transfers for `zones` + reverse DNS, return any hostnames found.
pub async fn recon(
    ip: &str,
    zones: &[String],
    scan_cfg: &ScanConfig,
    report: &Report,
) -> Result<Vec<String>> {
    let mut discovered: Vec<String> = Vec::new();

    let dig = scan_cfg.tool("dig");
    if !runner::command_exists(&dig).await {
        println!("{} dig not found -- skipping DNS recon", "[!]".yellow());
        return Ok(discovered);
    }

    // Always ask the box itself. dig's own limits keep a dead resolver from
    // costing the full runner timeout for every query.
    let server = format!("@{ip}");
    let timeout = runner::default_timeout().min(30);

    for zone in zones {
        let (success, output) = runner::run_cmd_status(
            &dig,
            &[
                "axfr",
                zone.as_str(),
                server.as_str(),
                "+noall",
                "+answer",
                "+time=3",
                "+tries=1",
            ],
            timeout,
        )
        .await?;

        if !success {
            continue; // refused/failed AXFR is an expected negative result
        }
        for name in axfr_owner_names(&output) {
            if !discovered.contains(&name) {
                discovered.push(name);
            }
        }
    }

    if !discovered.is_empty() {
        println!("{} Zone transfer successful!", "[+]".green());
        for h in &discovered {
            println!("    {}", h.cyan());
        }
        hosts::add_hosts(ip, &discovered).await?;
    } else {
        println!(
            "{} Zone transfer failed (normal -- not always enabled)",
            "[!]".yellow()
        );
    }

    // Reverse DNS lookup against the box, not the system resolver.
    let (ptr_ok, ptr_output) = runner::run_cmd_status(
        &dig,
        &["-x", ip, server.as_str(), "+short", "+time=3", "+tries=1"],
        timeout,
    )
    .await?;
    if !ptr_ok {
        report
            .add_error(
                "DNS",
                &format!("reverse lookup failed: {}", ptr_output.trim()),
            )
            .await;
    }
    let ptr_hosts: Vec<String> = if ptr_ok {
        ptr_output
            .lines()
            .map(|l| l.trim().trim_end_matches('.').to_lowercase())
            .filter(|l| hosts::is_valid_hostname(l))
            .collect()
    } else {
        Vec::new()
    };

    if !ptr_hosts.is_empty() {
        println!("{} Reverse DNS:", "[+]".green());
        for h in &ptr_hosts {
            println!("    {}", h.cyan());
        }
        hosts::add_hosts(ip, &ptr_hosts).await?;
        for h in ptr_hosts {
            if !discovered.contains(&h) {
                discovered.push(h);
            }
        }
    }

    if !discovered.is_empty() {
        report.section("DNS").await;
        for h in &discovered {
            report.add(&format!("  {h}")).await;
        }
    }

    Ok(discovered)
}

#[cfg(test)]
mod tests {
    const AXFR: &str = "\
friendzone.red.\t604800\tIN\tSOA\tlocalhost. root.localhost. 2 604800 86400 2419200 604800
friendzone.red.\t604800\tIN\tNS\tlocalhost.
administrator1.friendzone.red. 604800 IN A 127.0.0.1
hr.friendzone.red.\t604800\tIN\tA\t127.0.0.1
*.dev.friendzone.red.\t604800\tIN\tA\t127.0.0.1
_ldap._tcp.friendzone.red. 600 IN SRV 0 100 389 dc.friendzone.red.
; Transfer failed.";

    #[test]
    fn axfr_yields_owner_names_not_rdata() {
        assert_eq!(
            super::axfr_owner_names(AXFR),
            vec![
                "friendzone.red",
                "administrator1.friendzone.red",
                "hr.friendzone.red",
                "dev.friendzone.red",
            ]
        );
    }

    #[test]
    fn axfr_ignores_comments_and_plain_ip_output() {
        assert!(super::axfr_owner_names("; Transfer failed.\n10.10.10.3").is_empty());
    }
}
