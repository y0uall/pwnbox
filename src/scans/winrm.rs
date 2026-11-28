use anyhow::Result;
use colored::Colorize;

use crate::config::{Creds, ScanConfig};
use crate::report::Report;
use crate::runner;
use crate::scans::{nxc_auth_args, nxc_binary, nxc_report_lines};

async fn authenticated_check(ip: &str, creds: &Creds, scan_cfg: &ScanConfig, report: &Report) {
    let Some(bin) = nxc_binary(scan_cfg).await else {
        return;
    };
    let mut args = vec!["winrm".to_string(), ip.to_string()];
    args.extend(nxc_auth_args(creds));
    let arg_refs: Vec<&str> = args.iter().map(String::as_str).collect();
    match runner::run_cmd_timeout(&bin, &arg_refs, 60).await {
        Ok(output) => {
            for line in nxc_report_lines(&output, "WINRM") {
                report.add_service("winrm", &format!("  {line}")).await;
            }
            if output.contains("Pwn3d!") {
                report
                    .add_vuln(&format!("WinRM: administrative access as {}", creds.user))
                    .await;
            }
        }
        Err(e) => {
            report
                .add_error("WINRM", &format!("authenticated check: {e}"))
                .await
        }
    }
}

/// Poke WinRM to see if it's alive.
///
/// Probes with POST (WinRM's SOAP method): without credentials a live listener
/// answers 401, and an empty envelope gets 400/500 — all prove the endpoint
/// exists. The old GET probe turned the 404/405 of a perfectly alive
/// Microsoft-HTTPAPI listener into a false "not responding".
pub async fn check(ip: &str, port: u16, scan_cfg: &ScanConfig, report: &Report) -> Result<()> {
    report.section("WINRM").await;

    let scheme = if port == 5986 { "https" } else { "http" };
    let url = format!("{scheme}://{ip}:{port}/wsman");

    println!("{} Checking WinRM at {}...", "[*]".cyan(), url.yellow());

    let (probe_ok, output) = runner::run_cmd_status(
        &scan_cfg.tool("curl"),
        &[
            "-sk",
            "--max-time",
            "5",
            "-X",
            "POST",
            "-d",
            "",
            "-o",
            "/dev/null",
            "-w",
            "%{http_code}",
            &url,
        ],
        15,
    )
    .await?;

    if !probe_ok {
        anyhow::bail!("WinRM curl probe failed: {}", output.trim());
    }
    let status = output.trim();
    if matches!(status, "200" | "400" | "401" | "403" | "405" | "500") {
        println!("{} WinRM is active (HTTP {status})", "[+]".green());
        report
            .add_service(
                "winrm",
                &format!("  WinRM active on port {port} (HTTP {status})"),
            )
            .await;
        report
            .add_service("winrm", "  → Try: evil-winrm -i <ip> -u <user> -p <pass>")
            .await;

        if runner::command_exists("evil-winrm").await {
            println!(
                "{} evil-winrm is available — use with found creds",
                "[*]".cyan()
            );
        }
        if let Some(creds) = &scan_cfg.creds {
            authenticated_check(ip, creds, scan_cfg, report).await;
        }
    } else {
        println!("{} WinRM not responding (HTTP {status})", "[!]".yellow());
        report
            .add_service(
                "winrm",
                &format!("  WinRM port {port}: not responding (HTTP {status})"),
            )
            .await;
    }

    Ok(())
}
