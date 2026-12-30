//! Dedicated single-test integration binary for peak Linux RSS (VmHWM) measurement.
//!
//! Reads `/proc/self/status` `VmHWM` directly in an isolated process, keeping the production
//! CLI's single-input I/O surface completely untouched.

use std::io::{self, BufWriter, Write};

use silo_occ_kernel::{
    parse_json_bytes, run_trace_json_to_writer, HARD_MAX_INPUT_BYTES, HARD_MAX_JSON_DEPTH,
    HARD_MAX_JSON_VALUES,
};

#[cfg(target_os = "linux")]
fn read_vm_hwm_kib() -> u64 {
    let status = std::fs::read_to_string("/proc/self/status").expect("read /proc/self/status");
    for line in status.lines() {
        if let Some(rest) = line.strip_prefix("VmHWM:") {
            let kib_str = rest.split_whitespace().next().expect("VmHWM value token");
            return kib_str.parse::<u64>().expect("parse VmHWM KiB");
        }
    }
    panic!("VmHWM line not found in /proc/self/status");
}

fn build_saturating_512_writers_512_snapshots_json() -> Vec<u8> {
    let val_512: String = "v".repeat(512);
    let mut s = String::with_capacity(180_000);
    s.push_str(
        r#"{"initial_epoch":2,"limits_override":{"max_total_txs":1024,"max_trace_steps":8192,"max_value_bytes":512},"initial_records":["#,
    );
    for k in 0..8 {
        if k > 0 {
            s.push(',');
        }
        s.push_str(&format!(
            r#"{{"key":"K{k}","value":"{val_512}","tid_hex":"0x000000000000000a"}}"#
        ));
    }
    s.push_str(r#"],"commands":["#);
    let mut first = true;
    for w in 0..512 {
        if !first {
            s.push(',');
        }
        first = false;
        let k = w % 8;
        s.push_str(&format!(
            r#"{{"op":"Begin","tx":"w{w}","worker_id":{}}},{{"op":"Write","tx":"w{w}","key":"K{k}","value":"w{w}"}},{{"op":"Commit","tx":"w{w}"}}"#,
            w % 16
        ));
    }
    for sn in 0..512 {
        let k0 = sn % 8;
        let k1 = (sn + 1) % 8;
        s.push_str(&format!(
            r#",{{"op":"BeginSnapshot","tx":"s{sn}","snapshot_epoch":1}},{{"op":"Read","tx":"s{sn}","key":"K{k0}"}},{{"op":"Read","tx":"s{sn}","key":"K{k1}"}},{{"op":"Commit","tx":"s{sn}"}}"#
        ));
    }
    s.push_str("]}");
    assert!(
        s.len() <= HARD_MAX_INPUT_BYTES,
        "saturating JSON {} > {}",
        s.len(),
        HARD_MAX_INPUT_BYTES
    );
    s.into_bytes()
}

fn build_object_dense_json() -> Vec<u8> {
    let mut s = String::with_capacity(HARD_MAX_INPUT_BYTES);
    s.push('[');
    for i in 0..32_767 {
        if i > 0 {
            s.push(',');
        }
        s.push_str(r#"{"a":0}"#);
    }
    s.push(']');
    assert!(s.len() <= HARD_MAX_INPUT_BYTES);
    s.into_bytes()
}

fn build_escape_heavy_trace_json() -> Vec<u8> {
    let escaped_val: String = "\\u0001".repeat(512);
    let mut s = String::with_capacity(HARD_MAX_INPUT_BYTES);
    s.push_str(
        r#"{"initial_epoch":2,"limits_override":{"max_total_txs":1024,"max_trace_steps":8192,"max_value_bytes":512},"initial_records":["#,
    );
    for k in 0..8 {
        if k > 0 {
            s.push(',');
        }
        s.push_str(&format!(
            r#"{{"key":"{k}","value":"{escaped_val}","tid_hex":"0x000000000000000a"}}"#
        ));
    }
    s.push_str(r#"],"commands":["#);
    let mut first = true;
    for sn in 0..600 {
        if !first {
            s.push(',');
        }
        first = false;
        s.push_str(&format!(
            r#"{{"op":"BeginSnapshot","tx":"s{sn}","snapshot_epoch":1}}"#
        ));
        for k in 0..8 {
            s.push_str(&format!(r#",{{"op":"Read","tx":"s{sn}","key":"{k}"}}"#));
        }
        s.push_str(&format!(r#",{{"op":"Commit","tx":"s{sn}"}}"#));
    }
    s.push_str("]}");
    assert!(s.len() <= HARD_MAX_INPUT_BYTES);
    s.into_bytes()
}

#[test]
fn linux_vmhwm_under_24_mib() {
    const LIMIT_KIB: u64 = 24 * 1024;

    // Workload 1: Saturating CLI trace (512 writers + 512 snapshots + 512 B values)
    {
        let raw = build_saturating_512_writers_512_snapshots_json();
        let mut out = BufWriter::new(io::sink());
        let rc = run_trace_json_to_writer(&raw, None, &mut out).expect("saturating trace");
        out.flush().unwrap();
        assert_eq!(rc, 0);
    }
    #[cfg(target_os = "linux")]
    let hwm_sat = {
        let h = read_vm_hwm_kib();
        assert!(
            h < LIMIT_KIB,
            "VmHWM after saturating trace = {h} KiB (>= {LIMIT_KIB} KiB)"
        );
        h
    };

    // Workload 2: Object-dense JSON (32,767 one-member objects, 65,535 values)
    {
        let raw = build_object_dense_json();
        let val = parse_json_bytes(&raw, HARD_MAX_JSON_DEPTH, HARD_MAX_JSON_VALUES)
            .expect("parse object-dense JSON");
        assert_eq!(val.as_array().unwrap().len(), 32_767);
    }
    #[cfg(target_os = "linux")]
    let hwm_dense = {
        let h = read_vm_hwm_kib();
        assert!(
            h < LIMIT_KIB,
            "VmHWM after object-dense JSON = {h} KiB (>= {LIMIT_KIB} KiB)"
        );
        h
    };

    // Workload 3: Escape-heavy control-character trace (~14+ MiB streamed canonical JSON)
    {
        let raw = build_escape_heavy_trace_json();
        let mut out = BufWriter::new(io::sink());
        let rc = run_trace_json_to_writer(&raw, None, &mut out).expect("escape-heavy trace");
        out.flush().unwrap();
        assert_eq!(rc, 0);
    }
    #[cfg(target_os = "linux")]
    {
        let hwm_escape = read_vm_hwm_kib();
        let _ = writeln!(
            io::stderr(),
            "VmHWM (KiB): saturating={hwm_sat}, object_dense={hwm_dense}, escape_heavy={hwm_escape} (limit < {LIMIT_KIB} KiB)"
        );
        assert!(
            hwm_escape < LIMIT_KIB,
            "VmHWM after escape-heavy trace = {hwm_escape} KiB (>= {LIMIT_KIB} KiB)"
        );
    }
}
