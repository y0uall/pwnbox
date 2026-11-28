use std::time::Duration;

use anyhow::Result;
use colored::Colorize;
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;

use crate::config::{ScanConfig, find_wordlist};
use crate::report::Report;
use crate::runner;

/// A name that cannot exist on the target — the control sample for VRFY.
const BOGUS_USER: &str = "pwnbox-nx-7f3a9c";

/// Read one complete SMTP reply and return its code and final line. A reply
/// may span several lines ("250-..." continues, "250 ..." ends it); lines
/// that are not reply lines are skipped. `None` when the peer closed.
async fn read_reply<R: AsyncBufRead + Unpin>(reader: &mut R) -> Option<(u16, String)> {
    let mut raw = Vec::new();
    loop {
        raw.clear();
        if reader.read_until(b'\n', &mut raw).await.ok()? == 0 {
            return None;
        }
        let line = String::from_utf8_lossy(&raw);
        let line = line.trim_end();
        let b = line.as_bytes();
        if b.len() < 3 || !b[..3].iter().all(|c| c.is_ascii_digit()) {
            continue;
        }
        if matches!(b.get(3), None | Some(b' ')) {
            return line[..3].parse().ok().map(|code| (code, line.to_string()));
        }
    }
}

/// Run a lockstep SMTP dialog: read the greeting, then send each command only
/// after the previous reply has arrived. Index 0 of the result is the
/// greeting, index N the reply to the Nth command; the list is shorter when
/// the server hung up early. Blind pipelining is rejected by current Postfix
/// as "improper command pipelining".
async fn smtp_dialog(
    ip: &str,
    port: u16,
    commands: &[&str],
    timeout_secs: u64,
) -> Vec<(u16, String)> {
    let step = Duration::from_secs(timeout_secs.max(1));
    let mut replies = Vec::new();

    let Ok(Ok(stream)) = tokio::time::timeout(step, TcpStream::connect((ip, port))).await else {
        return replies;
    };
    let (read_half, mut write_half) = stream.into_split();
    let mut reader = BufReader::new(read_half);

    match tokio::time::timeout(step, read_reply(&mut reader)).await {
        Ok(Some(greeting)) => replies.push(greeting),
        _ => return replies,
    }
    for cmd in commands {
        if write_half
            .write_all(format!("{cmd}\r\n").as_bytes())
            .await
            .is_err()
        {
            break;
        }
        match tokio::time::timeout(step, read_reply(&mut reader)).await {
            Ok(Some(reply)) => replies.push(reply),
            _ => break,
        }
    }
    let _ = write_half.write_all(b"QUIT\r\n").await;
    replies
}

#[derive(Debug, PartialEq, Eq)]
enum Vrfy {
    /// Existing and unknown users are answered differently.
    Enumerable,
    /// Unknown users are rejected, but our "existing" sample was unknown too.
    Likely,
    /// Every name gets the same non-committal answer.
    NoLeak,
    /// Command switched off.
    Disabled,
    /// The dialog ended before both answers arrived.
    Unknown,
}

/// Compare the VRFY reply for a likely-existing user with the one for a name
/// that cannot exist. Postfix says 252 vs 550, Sendmail 250 vs 550 — the
/// difference is what leaks, not any particular code.
fn vrfy_verdict(existing: Option<u16>, bogus: Option<u16>) -> Vrfy {
    let (Some(a), Some(b)) = (existing, bogus) else {
        return Vrfy::Unknown;
    };
    if matches!(a, 500 | 502) || matches!(b, 500 | 502) {
        return Vrfy::Disabled;
    }
    if a != b {
        return Vrfy::Enumerable;
    }
    if (550..=553).contains(&a) {
        Vrfy::Likely
    } else {
        Vrfy::NoLeak
    }
}

/// SMTP: banner, VRFY/EXPN support, user enum, open relay check.
pub async fn check(ip: &str, port: u16, scan_cfg: &ScanConfig, report: &Report) -> Result<()> {
    println!("{} SMTP enumeration on port {port}...", "[*]".cyan());
    report.section("SMTP").await;

    // One session: greeting, HELO, VRFY for root and a bogus name, EXPN.
    let vrfy_bogus = format!("VRFY {BOGUS_USER}");
    let replies = smtp_dialog(
        ip,
        port,
        &["HELO pwnbox.local", "VRFY root", &vrfy_bogus, "EXPN root"],
        5,
    )
    .await;
    let code = |n: usize| replies.get(n).map(|(code, _)| *code);

    let Some((_, banner)) = replies.first() else {
        println!("{} No SMTP greeting on port {port}", "[!]".yellow());
        report.add_service("smtp", "  (no SMTP greeting)").await;
        return Ok(());
    };
    println!("{} Banner: {}", "[+]".green(), banner.cyan());
    report
        .add_service("smtp", &format!("  Banner: {banner}"))
        .await;

    let verdict = vrfy_verdict(code(2), code(3));
    let vrfy_line = match verdict {
        Vrfy::Enumerable => "  VRFY: user enumeration possible (known/unknown users differ)",
        Vrfy::Likely => "  VRFY: enabled, 'root' unknown -- enumeration likely with valid names",
        Vrfy::NoLeak => "  VRFY: same answer for every name (no enumeration)",
        Vrfy::Disabled => "  VRFY: disabled",
        Vrfy::Unknown => "  VRFY: no usable reply",
    };
    if matches!(verdict, Vrfy::Enumerable | Vrfy::Likely) {
        println!("{} {}", "[+]".green(), vrfy_line.trim());
    } else {
        println!("{} {}", "[!]".yellow(), vrfy_line.trim());
    }
    report.add_service("smtp", vrfy_line).await;

    if matches!(code(4), Some(250 | 251)) {
        println!("{} EXPN command supported", "[+]".green());
        report.add_service("smtp", "  EXPN: supported").await;
    }

    // Automated user enumeration is a soft failure so the relay check still runs.
    let smtp_user_enum = scan_cfg.tool("smtp-user-enum");
    if runner::command_exists(&smtp_user_enum).await
        && let Some(userlist) = find_wordlist(&scan_cfg.wordlists.usernames_short)
    {
        println!("{} Running smtp-user-enum...", "[*]".cyan());
        let (enum_ok, enum_result) = runner::run_cmd_status(
            &smtp_user_enum,
            &[
                "-M",
                "VRFY",
                "-U",
                &userlist,
                "-t",
                ip,
                "-p",
                &port.to_string(),
            ],
            60,
        )
        .await
        .unwrap_or_else(|e| (false, e.to_string()));
        if !enum_ok {
            report
                .add_error(
                    "SMTP",
                    &format!("smtp-user-enum failed: {}", enum_result.trim()),
                )
                .await;
        }

        let users: Vec<&str> = enum_result
            .lines()
            .filter(|l| l.contains("exists"))
            .collect();

        if !users.is_empty() {
            println!("{} Found {} valid user(s)!", "[+]".green(), users.len());
            report
                .add_service("smtp", &format!("  Users found: {}", users.len()))
                .await;
            for u in &users {
                println!("    {}", u.cyan());
                report.add_service("smtp", &format!("    {u}")).await;
            }
        } else {
            println!("{} No users found via VRFY", "[!]".yellow());
        }
    }

    // Open relay check: its own session. Only the RCPT TO reply (3rd command)
    // decides. No DATA is sent, so nothing is ever delivered.
    let relay = smtp_dialog(
        ip,
        port,
        &[
            "HELO pwnbox.local",
            "MAIL FROM:<test@pwnbox.local>",
            "RCPT TO:<test@example.com>",
        ],
        5,
    )
    .await;
    if relay.get(3).map(|(code, _)| *code) == Some(250) {
        println!("{} Possible OPEN RELAY detected!", "[+]".green().bold());
        report
            .add_service("smtp", "  *** OPEN RELAY DETECTED ***")
            .await;
        report.add_vuln("SMTP: possible open relay").await;
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn read_reply_collapses_multiline_replies() {
        let mut input = BufReader::new(&b"220-mail ESMTP\r\n220 ready\r\nnoise\r\n250 ok\r\n"[..]);
        assert_eq!(
            read_reply(&mut input).await,
            Some((220, "220 ready".to_string()))
        );
        assert_eq!(
            read_reply(&mut input).await,
            Some((250, "250 ok".to_string()))
        );
        assert_eq!(read_reply(&mut input).await, None);
    }

    #[test]
    fn vrfy_verdict_compares_instead_of_trusting_one_code() {
        assert_eq!(vrfy_verdict(Some(252), Some(550)), Vrfy::Enumerable);
        assert_eq!(vrfy_verdict(Some(250), Some(550)), Vrfy::Enumerable);
        assert_eq!(vrfy_verdict(Some(252), Some(252)), Vrfy::NoLeak);
        assert_eq!(vrfy_verdict(Some(550), Some(550)), Vrfy::Likely);
        assert_eq!(vrfy_verdict(Some(502), Some(502)), Vrfy::Disabled);
        assert_eq!(vrfy_verdict(Some(250), None), Vrfy::Unknown);
    }

    #[tokio::test]
    async fn dialog_waits_for_each_reply() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = tokio::spawn(async move {
            let (sock, _) = listener.accept().await.unwrap();
            let (read, mut write) = sock.into_split();
            let mut lines = BufReader::new(read).lines();
            write
                .write_all(b"220 mail ESMTP Postfix\r\n")
                .await
                .unwrap();
            while let Ok(Some(line)) = lines.next_line().await {
                let reply: &[u8] = if line.starts_with("HELO") {
                    b"250 mail\r\n"
                } else if line == "VRFY root" {
                    b"252 2.0.0 root\r\n"
                } else if line.starts_with("VRFY") {
                    b"550 5.1.1 User unknown\r\n"
                } else {
                    b"221 Bye\r\n"
                };
                if write.write_all(reply).await.is_err() {
                    break;
                }
            }
        });

        let replies =
            smtp_dialog("127.0.0.1", port, &["HELO x", "VRFY root", "VRFY nope"], 5).await;
        let codes: Vec<u16> = replies.iter().map(|(code, _)| *code).collect();
        assert_eq!(codes, vec![220, 250, 252, 550]);
        server.abort();
    }
}
