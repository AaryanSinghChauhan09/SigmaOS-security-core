#![forbid(unsafe_code)]
// SPDX-License-Identifier: GPL-3.0-or-later
//! sigmaos-security-core — posture assessment CLI.
//!
//! Usage:
//!   sigmaos-security-core assess [sshd_config] [sudoers_file]
//!   sigmaos-security-core sshd <file>
//!   sigmaos-security-core sudoers <file>
//!
//! Defaults: /etc/ssh/sshd_config, /etc/sudoers.

use security_core as lib;
use std::process::ExitCode;

fn read(p: &str) -> Option<String> {
    std::fs::read_to_string(p).ok()
}

fn print_report(r: &lib::Report) {
    println!(
        "posture: worst={} findings={}",
        r.worst().label(),
        r.findings.len()
    );
    for f in &r.findings {
        println!("  {:<8} {:<8} {}", f.severity.label(), f.check, f.detail);
    }
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().collect();
    if args.len() < 2 {
        eprintln!("usage: sigmaos-security-core <assess|sshd|sudoers> [file]");
        return ExitCode::from(2);
    }
    match args[1].as_str() {
        "assess" => {
            let sshd = args
                .get(2)
                .map(String::as_str)
                .unwrap_or("/etc/ssh/sshd_config");
            let sudoers = args.get(3).map(String::as_str).unwrap_or("/etc/sudoers");
            let r = lib::assess(read(sshd).as_deref(), read(sudoers).as_deref());
            print_report(&r);
            if r.worst() >= lib::Severity::High {
                ExitCode::FAILURE
            } else {
                ExitCode::SUCCESS
            }
        }
        "sshd" => {
            let p = args
                .get(2)
                .map(String::as_str)
                .unwrap_or("/etc/ssh/sshd_config");
            match read(p) {
                Some(t) => {
                    let f = lib::sshd_checks(&t);
                    for x in &f {
                        println!("{:<8} {}", x.severity.label(), x.detail);
                    }
                    if f.iter().any(|x| x.severity >= lib::Severity::High) {
                        ExitCode::FAILURE
                    } else {
                        ExitCode::SUCCESS
                    }
                }
                None => {
                    eprintln!("cannot read {p}");
                    ExitCode::FAILURE
                }
            }
        }
        "sudoers" => {
            let p = args.get(2).map(String::as_str).unwrap_or("/etc/sudoers");
            match read(p) {
                Some(t) => {
                    let f = lib::sudoers_risks(&t);
                    for x in &f {
                        println!("{:<8} {}", x.severity.label(), x.detail);
                    }
                    if f.iter().any(|x| x.severity >= lib::Severity::High) {
                        ExitCode::FAILURE
                    } else {
                        ExitCode::SUCCESS
                    }
                }
                None => {
                    eprintln!("cannot read {p}");
                    ExitCode::FAILURE
                }
            }
        }
        _ => {
            eprintln!("usage: sigmaos-security-core <assess|sshd|sudoers> [file]");
            ExitCode::from(2)
        }
    }
}
