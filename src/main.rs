#![forbid(unsafe_code)]

use std::io::{self, BufWriter, Write};
use std::path::Path;
use std::process::ExitCode;

use silo_occ_kernel::{
    decode_trace_spec, emit_svg_plates, read_bounded_file, run_benchmarks, run_self_check,
    run_trace, verify_fixtures_json_to_writer, write_bench_report_json, write_canonical_report,
    write_recovered_state_json, write_self_check_report, BenchBackoffKind, BenchConfig,
    BenchWorkload, ProtocolMode, WalReader, HARD_MAX_INPUT_BYTES,
};

fn write_err(msg: &str) {
    let mut stderr = io::stderr().lock();
    let _ = writeln!(stderr, "error: {msg}");
}

fn write_usage() {
    let mut stderr = io::stderr().lock();
    let _ = writeln!(
        stderr,
        "usage:\n  silo-occ-kernel run-trace <path> [--defect <mode>] [--format json]\n  silo-occ-kernel verify-fixture <fixtures.json> [--case <id>] [--format json]\n  silo-occ-kernel self-check [--format json]\n  silo-occ-kernel replay-wal <wal_path> [--checkpoint <ckpt_path>] [--strict-tail] [--format json]\n  silo-occ-kernel bench [--workload ycsb-a|ycsb-a-uniform|ycsb-b|ycsb-c|ycsb-e|all] [--threads 1,2,4,8] [--ops-per-thread N] [--keys K] [--backoff none|exp|adaptive] [--wal on|off] [--emit-plates <dir>] [--format json]"
    );
}

fn parse_args_utf8() -> Result<Vec<String>, ()> {
    let mut out = Vec::new();
    for raw in std::env::args_os() {
        match raw.into_string() {
            Ok(s) => out.push(s),
            Err(_) => {
                write_err("non-UTF-8 command-line argument");
                return Err(());
            }
        }
    }
    Ok(out)
}

fn flush_or_ignore_broken_pipe<W: Write>(w: &mut W) -> Result<(), io::Error> {
    match w.flush() {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == io::ErrorKind::BrokenPipe => Ok(()),
        Err(e) => Err(e),
    }
}

fn handle_run_trace(args: &[String]) -> ExitCode {
    if args.is_empty() {
        write_err("run-trace requires <path>");
        write_usage();
        return ExitCode::from(2);
    }
    let path = Path::new(&args[0]);
    let mut defect_override: Option<ProtocolMode> = None;
    let mut seen_format = false;
    let mut i = 1usize;
    while i < args.len() {
        match args[i].as_str() {
            "--defect" => {
                if defect_override.is_some() || i + 1 >= args.len() {
                    write_err("invalid or duplicate --defect option");
                    return ExitCode::from(2);
                }
                let val = &args[i + 1];
                let Some(mode) = ProtocolMode::from_cli_defect(val) else {
                    write_err(&format!("unknown --defect mode {val:?}"));
                    return ExitCode::from(2);
                };
                defect_override = Some(mode);
                i += 2;
            }
            "--format" => {
                if seen_format || i + 1 >= args.len() || args[i + 1] != "json" {
                    write_err("only --format json is supported");
                    return ExitCode::from(2);
                }
                seen_format = true;
                i += 2;
            }
            other => {
                write_err(&format!("unexpected argument {other:?}"));
                return ExitCode::from(2);
            }
        }
    }

    // Phase A: read and decode, then immediately drop raw bytes and JsonValue AST before Phase B.
    let spec = {
        let raw = match read_bounded_file(path, HARD_MAX_INPUT_BYTES) {
            Ok(b) => b,
            Err(e) => {
                write_err(&e.to_string());
                return ExitCode::from(2);
            }
        };
        match decode_trace_spec(&raw, defect_override) {
            Ok(s) => s,
            Err(e) => {
                write_err(&e.to_string());
                return ExitCode::from(2);
            }
        }
    };

    // Phase B: execute trace, run independent oracles, stream canonical JSON via BufWriter.
    let report = match run_trace(&spec) {
        Ok(r) => r,
        Err(e) => {
            write_err(&e.to_string());
            return ExitCode::from(2);
        }
    };

    let stdout = io::stdout().lock();
    let mut out = BufWriter::new(stdout);
    if let Err(e) = write_canonical_report(&report, &mut out).and_then(|()| out.write_all(b"\n")) {
        if e.kind() != io::ErrorKind::BrokenPipe {
            write_err(&e.to_string());
            return ExitCode::from(2);
        }
    }
    if let Err(e) = flush_or_ignore_broken_pipe(&mut out) {
        write_err(&e.to_string());
        return ExitCode::from(2);
    }
    ExitCode::from(report.cli_exit_code)
}

fn handle_verify_fixture(args: &[String]) -> ExitCode {
    if args.is_empty() {
        write_err("verify-fixture requires <fixtures.json>");
        write_usage();
        return ExitCode::from(2);
    }
    let path = Path::new(&args[0]);
    let mut case_filter: Option<&str> = None;
    let mut seen_format = false;
    let mut i = 1usize;
    while i < args.len() {
        match args[i].as_str() {
            "--case" => {
                if case_filter.is_some() || i + 1 >= args.len() {
                    write_err("invalid or duplicate --case option");
                    return ExitCode::from(2);
                }
                case_filter = Some(args[i + 1].as_str());
                i += 2;
            }
            "--format" => {
                if seen_format || i + 1 >= args.len() || args[i + 1] != "json" {
                    write_err("only --format json is supported");
                    return ExitCode::from(2);
                }
                seen_format = true;
                i += 2;
            }
            other => {
                write_err(&format!("unexpected argument {other:?}"));
                return ExitCode::from(2);
            }
        }
    }

    let raw = match read_bounded_file(path, HARD_MAX_INPUT_BYTES) {
        Ok(b) => b,
        Err(e) => {
            write_err(&e.to_string());
            return ExitCode::from(2);
        }
    };

    let stdout = io::stdout().lock();
    let mut out = BufWriter::new(stdout);
    let rc = match verify_fixtures_json_to_writer(&raw, case_filter, &mut out) {
        Ok(code) => code,
        Err(e) => {
            write_err(&e.to_string());
            return ExitCode::from(2);
        }
    };
    if let Err(e) = flush_or_ignore_broken_pipe(&mut out) {
        write_err(&e.to_string());
        return ExitCode::from(2);
    }
    ExitCode::from(rc)
}

fn handle_self_check(args: &[String]) -> ExitCode {
    let mut seen_format = false;
    let mut i = 0usize;
    while i < args.len() {
        match args[i].as_str() {
            "--format" => {
                if seen_format || i + 1 >= args.len() || args[i + 1] != "json" {
                    write_err("only --format json is supported");
                    return ExitCode::from(2);
                }
                seen_format = true;
                i += 2;
            }
            other => {
                write_err(&format!("unexpected argument {other:?}"));
                return ExitCode::from(2);
            }
        }
    }

    let report = run_self_check();
    let stdout = io::stdout().lock();
    let mut out = BufWriter::new(stdout);
    if let Err(e) = write_self_check_report(&report, &mut out) {
        if e.kind() != io::ErrorKind::BrokenPipe {
            write_err(&e.to_string());
            return ExitCode::from(2);
        }
    }
    if let Err(e) = flush_or_ignore_broken_pipe(&mut out) {
        write_err(&e.to_string());
        return ExitCode::from(2);
    }
    ExitCode::from(if report.passed { 0 } else { 1 })
}

fn handle_replay_wal(args: &[String]) -> ExitCode {
    if args.is_empty() {
        write_err("replay-wal requires <wal_path>");
        write_usage();
        return ExitCode::from(2);
    }
    let wal_path = Path::new(&args[0]);
    let mut ckpt_path: Option<&Path> = None;
    let mut strict_tail = false;
    let mut seen_format = false;
    let mut i = 1usize;
    while i < args.len() {
        match args[i].as_str() {
            "--checkpoint" => {
                if ckpt_path.is_some() || i + 1 >= args.len() {
                    write_err("invalid or duplicate --checkpoint option");
                    return ExitCode::from(2);
                }
                ckpt_path = Some(Path::new(&args[i + 1]));
                i += 2;
            }
            "--strict-tail" => {
                if strict_tail {
                    write_err("duplicate --strict-tail option");
                    return ExitCode::from(2);
                }
                strict_tail = true;
                i += 1;
            }
            "--format" => {
                if seen_format || i + 1 >= args.len() || args[i + 1] != "json" {
                    write_err("only --format json is supported");
                    return ExitCode::from(2);
                }
                seen_format = true;
                i += 2;
            }
            other => {
                write_err(&format!("unexpected argument {other:?}"));
                return ExitCode::from(2);
            }
        }
    }

    let recovered = match WalReader::recover(wal_path, ckpt_path, strict_tail) {
        Ok(r) => r,
        Err(e) => {
            write_err(&e.to_string());
            return ExitCode::from(e.replay_cli_exit_code());
        }
    };

    let stdout = io::stdout().lock();
    let mut out = BufWriter::new(stdout);
    if let Err(e) = write_recovered_state_json(&recovered, &mut out) {
        if e.kind() != io::ErrorKind::BrokenPipe {
            write_err(&e.to_string());
            return ExitCode::from(2);
        }
    }
    if let Err(e) = flush_or_ignore_broken_pipe(&mut out) {
        write_err(&e.to_string());
        return ExitCode::from(2);
    }
    ExitCode::from(0)
}

fn handle_bench(args: &[String]) -> ExitCode {
    let mut cfg = BenchConfig::default();
    let mut emit_plates_dir: Option<&Path> = None;
    let mut seen_format = false;
    let mut i = 0usize;
    while i < args.len() {
        match args[i].as_str() {
            "--workload" => {
                if i + 1 >= args.len() {
                    write_err("--workload requires a value");
                    return ExitCode::from(2);
                }
                let Some(wls) = BenchWorkload::parse_selection(&args[i + 1]) else {
                    write_err(&format!("unknown --workload {:?}", args[i + 1]));
                    return ExitCode::from(2);
                };
                cfg.workloads = wls;
                i += 2;
            }
            "--threads" => {
                if i + 1 >= args.len() {
                    write_err("--threads requires a comma-separated list");
                    return ExitCode::from(2);
                }
                let mut counts = Vec::new();
                for tok in args[i + 1].split(',') {
                    match tok.trim().parse::<usize>() {
                        Ok(n) if !counts.contains(&n) => counts.push(n),
                        _ => {
                            write_err(&format!("invalid --threads entry {tok:?}"));
                            return ExitCode::from(2);
                        }
                    }
                }
                cfg.thread_counts = counts;
                i += 2;
            }
            "--ops-per-thread" => {
                if i + 1 >= args.len() {
                    write_err("--ops-per-thread requires an integer");
                    return ExitCode::from(2);
                }
                let Ok(n) = args[i + 1].parse::<usize>() else {
                    write_err(&format!("invalid --ops-per-thread {:?}", args[i + 1]));
                    return ExitCode::from(2);
                };
                cfg.ops_per_thread = n;
                i += 2;
            }
            "--keys" => {
                if i + 1 >= args.len() {
                    write_err("--keys requires an integer");
                    return ExitCode::from(2);
                }
                let Ok(k) = args[i + 1].parse::<usize>() else {
                    write_err(&format!("invalid --keys {:?}", args[i + 1]));
                    return ExitCode::from(2);
                };
                cfg.keys = k;
                i += 2;
            }
            "--backoff" => {
                if i + 1 >= args.len() {
                    write_err("--backoff requires none|exp|adaptive");
                    return ExitCode::from(2);
                }
                let Some(b) = BenchBackoffKind::parse(&args[i + 1]) else {
                    write_err(&format!("unknown --backoff {:?}", args[i + 1]));
                    return ExitCode::from(2);
                };
                cfg.backoff = b;
                i += 2;
            }
            "--wal" => {
                if i + 1 >= args.len() {
                    write_err("--wal requires on|off");
                    return ExitCode::from(2);
                }
                match args[i + 1].as_str() {
                    "on" => cfg.wal_enabled = true,
                    "off" => cfg.wal_enabled = false,
                    other => {
                        write_err(&format!("invalid --wal {other:?} (expected on|off)"));
                        return ExitCode::from(2);
                    }
                }
                i += 2;
            }
            "--emit-plates" => {
                if emit_plates_dir.is_some() || i + 1 >= args.len() {
                    write_err("invalid or duplicate --emit-plates option");
                    return ExitCode::from(2);
                }
                emit_plates_dir = Some(Path::new(&args[i + 1]));
                i += 2;
            }
            "--format" => {
                if seen_format || i + 1 >= args.len() || args[i + 1] != "json" {
                    write_err("only --format json is supported");
                    return ExitCode::from(2);
                }
                seen_format = true;
                i += 2;
            }
            other => {
                write_err(&format!("unexpected argument {other:?}"));
                return ExitCode::from(2);
            }
        }
    }

    if let Err(e) = cfg.validate() {
        write_err(&e);
        return ExitCode::from(2);
    }

    let report = match run_benchmarks(&cfg) {
        Ok(r) => r,
        Err(e) => {
            write_err(&e);
            return ExitCode::from(2);
        }
    };

    if let Some(dir) = emit_plates_dir {
        if let Err(e) = emit_svg_plates(dir, &report) {
            write_err(&format!("emit plates failed: {e}"));
            return ExitCode::from(2);
        }
    }

    let stdout = io::stdout().lock();
    let mut out = BufWriter::new(stdout);
    if let Err(e) = write_bench_report_json(&report, &mut out) {
        if e.kind() != io::ErrorKind::BrokenPipe {
            write_err(&e.to_string());
            return ExitCode::from(2);
        }
    }
    if let Err(e) = flush_or_ignore_broken_pipe(&mut out) {
        write_err(&e.to_string());
        return ExitCode::from(2);
    }
    ExitCode::from(0)
}

fn main() -> ExitCode {
    let Ok(args) = parse_args_utf8() else {
        return ExitCode::from(2);
    };
    if args.len() < 2 {
        write_usage();
        return ExitCode::from(2);
    }
    match args[1].as_str() {
        "run-trace" => handle_run_trace(&args[2..]),
        "verify-fixture" => handle_verify_fixture(&args[2..]),
        "self-check" => handle_self_check(&args[2..]),
        "replay-wal" => handle_replay_wal(&args[2..]),
        "bench" => handle_bench(&args[2..]),
        other => {
            write_err(&format!("unknown subcommand {other:?}"));
            write_usage();
            ExitCode::from(2)
        }
    }
}
