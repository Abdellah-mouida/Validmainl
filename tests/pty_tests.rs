#![cfg(unix)]

use std::ffi::OsStr;
use std::io::{Read, Write};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::process::CommandExt;
use std::process::{Child, Command, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant};

use tempfile::tempdir;

fn bin_path() -> &'static str {
    env!("CARGO_BIN_EXE_validmail")
}

struct PtySession {
    master: OwnedFd,
    child: Child,
}

impl PtySession {
    fn spawn<I, S>(args: I, cols: u16, rows: u16, extra_env: &[(&str, &str)]) -> Self
    where
        I: IntoIterator<Item = S>,
        S: AsRef<OsStr>,
    {
        let ws = libc::winsize {
            ws_row: rows,
            ws_col: cols,
            ws_xpixel: 0,
            ws_ypixel: 0,
        };
        let mut master_raw: libc::c_int = -1;
        let mut slave_raw: libc::c_int = -1;
        // SAFETY: `master_raw`, `slave_raw`, and `ws` are valid aligned pointers on the stack.
        let rc = unsafe {
            libc::openpty(
                &mut master_raw,
                &mut slave_raw,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                &ws,
            )
        };
        assert_eq!(rc, 0, "openpty failed");

        // SAFETY: `openpty` returned 0 so both file descriptors are newly opened and owned.
        let master = unsafe { OwnedFd::from_raw_fd(master_raw) };
        // SAFETY: `slave_raw` is newly opened and owned by this process until passed to child.
        let slave = unsafe { OwnedFd::from_raw_fd(slave_raw) };
        // SAFETY: Setting `FD_CLOEXEC` prevents the child from inheriting the PTY master/slave fds.
        unsafe {
            libc::fcntl(master.as_raw_fd(), libc::F_SETFD, libc::FD_CLOEXEC);
            libc::fcntl(slave.as_raw_fd(), libc::F_SETFD, libc::FD_CLOEXEC);
        }

        let slave_in = slave.try_clone().expect("clone slave stdin");
        let slave_out = slave.try_clone().expect("clone slave stdout");
        let slave_err = slave.try_clone().expect("clone slave stderr");

        let mut cmd = Command::new(bin_path());
        cmd.args(args)
            .env("TERM", "xterm-256color")
            .env("COLORTERM", "truecolor")
            .env("LC_ALL", "C.UTF-8")
            .env_remove("NO_COLOR")
            .stdin(Stdio::from(slave_in))
            .stdout(Stdio::from(slave_out))
            .stderr(Stdio::from(slave_err));

        for (k, v) in extra_env {
            cmd.env(k, v);
        }

        // SAFETY: `pre_exec` runs in the forked child before `exec`; `setsid` and `ioctl(TIOCSCTTY)`
        // are async-signal-safe and attach the slave PTY as the controlling terminal for SIGINT/SIGWINCH.
        unsafe {
            cmd.pre_exec(|| {
                if libc::setsid() == -1 {
                    return Err(std::io::Error::last_os_error());
                }
                if libc::ioctl(0, libc::TIOCSCTTY as _, 0) == -1 {
                    return Err(std::io::Error::last_os_error());
                }
                Ok(())
            });
        }

        let child = cmd.spawn().expect("spawn validmail in pty");
        drop(cmd);
        drop(slave);
        Self { master, child }
    }

    fn resize(&self, cols: u16, rows: u16) {
        let ws = libc::winsize {
            ws_row: rows,
            ws_col: cols,
            ws_xpixel: 0,
            ws_ypixel: 0,
        };
        // SAFETY: `master` is a valid PTY master fd and `ws` is a valid `winsize` struct.
        let rc = unsafe { libc::ioctl(self.master.as_raw_fd(), libc::TIOCSWINSZ as _, &ws) };
        assert_eq!(rc, 0, "TIOCSWINSZ failed");
    }

    fn send_ctrl_c(&mut self) {
        let mut master_file =
            std::fs::File::from(self.master.try_clone().expect("clone master for write"));
        master_file.write_all(b"\x03").expect("write ctrl-c");
        master_file.flush().expect("flush ctrl-c");
        std::mem::forget(master_file);
    }

    fn spawn_reader(&self) -> (mpsc::Receiver<Vec<u8>>, std::thread::JoinHandle<()>) {
        let fd = self.master.try_clone().expect("clone master for read");
        let (tx, rx) = mpsc::channel();
        let handle = std::thread::spawn(move || {
            let mut file = std::fs::File::from(fd);
            let mut buf = [0u8; 4096];
            loop {
                match file.read(&mut buf) {
                    Ok(0) => break,
                    Ok(n) => {
                        if tx.send(buf[..n].to_vec()).is_err() {
                            break;
                        }
                    }
                    Err(err) if err.raw_os_error() == Some(libc::EIO) => break,
                    Err(err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
                    Err(_) => break,
                }
            }
        });
        (rx, handle)
    }

    fn collect_all(mut self, timeout: Duration) -> (i32, String) {
        let (rx, reader_handle) = self.spawn_reader();
        let deadline = Instant::now() + timeout;
        let mut output = Vec::new();
        while Instant::now() < deadline {
            match rx.recv_timeout(Duration::from_millis(50)) {
                Ok(chunk) => output.extend_from_slice(&chunk),
                Err(mpsc::RecvTimeoutError::Timeout) => {
                    if self.child.try_wait().expect("try_wait").is_some() {
                        break;
                    }
                }
                Err(mpsc::RecvTimeoutError::Disconnected) => break,
            }
        }
        let status = self.child.wait().expect("wait child");
        while let Ok(chunk) = rx.try_recv() {
            output.extend_from_slice(&chunk);
        }
        let _ = reader_handle.join();
        (
            status.code().unwrap_or(-1),
            String::from_utf8_lossy(&output).into_owned(),
        )
    }
}

fn strip_ansi(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut chars = input.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\x1b' {
            if chars.peek() == Some(&'[') {
                chars.next();
                for esc in chars.by_ref() {
                    if esc.is_ascii_alphabetic() {
                        break;
                    }
                }
            }
        } else if c != '\r' {
            out.push(c);
        }
    }
    out
}

#[test]
fn pty_renders_branding_truecolor_status_and_animations() {
    let dir = tempdir().expect("dir");
    let input_path = dir.path().join("invalid_bulk.txt");
    let mut bulk = String::new();
    for i in 0..8_000 {
        bulk.push_str(&format!("invalid_line_{i}\n"));
    }
    std::fs::write(&input_path, bulk).expect("write");

    let session = PtySession::spawn(
        [
            "-f",
            input_path.to_str().expect("utf8 path"),
            "--workers",
            "4",
        ],
        96,
        30,
        &[],
    );
    let (code, raw) = session.collect_all(Duration::from_secs(15));
    assert_eq!(code, 0, "bulk invalid-syntax scan failed:\n{raw}");

    let plain = strip_ansi(&raw);
    assert!(
        plain.contains("EMAIL VALIDATION ENGINE"),
        "missing subtitle in:\n{plain}"
    );
    assert!(plain.contains("Version "), "missing version in:\n{plain}");
    assert!(
        plain.contains("██╗"),
        "missing Unicode ASCII logo in 96-col PTY:\n{plain}"
    );
    assert!(
        plain.contains("SCAN COMPLETED"),
        "missing completion box in:\n{plain}"
    );
    assert!(
        plain.contains("8,000"),
        "expected 8,000 total checked in:\n{plain}"
    );

    // True-color 24-bit ANSI sequences from the ValidMail dark palette:
    assert!(raw.contains("38;2;61;139;255"), "missing accent blue");
    assert!(raw.contains("38;2;239;68;68"), "missing invalid red");
    assert!(raw.contains("38;2;34;197;94"), "missing valid green");
    assert!(raw.contains("38;2;234;179;8"), "missing unknown yellow");
    assert!(raw.contains("48;2;0;0;0"), "missing full-black background");

    // Inline terminal animation escape sequences (cursor move-up + clear down).
    assert!(
        raw.contains("\x1b[") && (raw.contains("A\x1b[J") || raw.contains("LIVE STATISTICS")),
        "expected animated inline updates in PTY output"
    );
}

#[test]
fn pty_adapts_to_narrow_terminal_and_live_resize() {
    // 1) Narrow 45-column terminal uses compact ASCII branding and fits boxes cleanly.
    let narrow = PtySession::spawn(["bad@@invalid"], 45, 20, &[]);
    let (code, raw_narrow) = narrow.collect_all(Duration::from_secs(10));
    assert_eq!(code, 0);
    let plain_narrow = strip_ansi(&raw_narrow);
    assert!(
        plain_narrow.contains("__     __"),
        "expected compact ASCII logo on 45-col terminal:\n{plain_narrow}"
    );
    assert!(
        !plain_narrow.contains("██╗   ██╗"),
        "wide 66-col Unicode banner should not render on 45-col terminal"
    );
    assert!(plain_narrow.contains("INVALID"));

    // 2) Live resize mid-run on a streaming bulk file does not crash or duplicate summaries.
    let dir = tempdir().expect("dir");
    let input_path = dir.path().join("resize_bulk.txt");
    let mut bulk = String::new();
    for i in 0..12_000 {
        bulk.push_str(&format!("malformed_{i}\n"));
    }
    std::fs::write(&input_path, bulk).expect("write");

    let session = PtySession::spawn(
        [
            "-f",
            input_path.to_str().expect("utf8 path"),
            "--workers",
            "4",
        ],
        96,
        28,
        &[],
    );
    std::thread::sleep(Duration::from_millis(60));
    session.resize(48, 18);
    std::thread::sleep(Duration::from_millis(40));
    session.resize(84, 26);

    let (code2, raw2) = session.collect_all(Duration::from_secs(15));
    assert_eq!(code2, 0);
    let plain2 = strip_ansi(&raw2);
    assert_eq!(plain2.matches("SCAN COMPLETED").count(), 1);
    assert_eq!(plain2.matches("SCAN INTERRUPTED").count(), 0);
}

#[test]
fn pty_ctrl_c_emits_single_interrupted_summary_with_exact_partial_export() {
    let dir = tempdir().expect("dir");
    let input_path = dir.path().join("ctrl_c_bulk.txt");
    let export_path = dir.path().join("partial.jsonl");

    let mut bulk = String::new();
    for i in 0..80_000 {
        bulk.push_str(&format!("malformed_entry_{i}\n"));
    }
    std::fs::write(&input_path, bulk).expect("write");

    let mut session = PtySession::spawn(
        [
            "-f",
            input_path.to_str().expect("utf8 path"),
            "--workers",
            "2",
            "-o",
            export_path.to_str().expect("utf8 export"),
        ],
        90,
        28,
        &[],
    );

    let (rx, reader_handle) = session.spawn_reader();
    let mut output = Vec::new();
    let deadline = Instant::now() + Duration::from_secs(10);
    let mut sent_sigint = false;

    while Instant::now() < deadline {
        match rx.recv_timeout(Duration::from_millis(20)) {
            Ok(chunk) => {
                output.extend_from_slice(&chunk);
                if !sent_sigint {
                    let s = String::from_utf8_lossy(&output);
                    if s.contains("Streaming email addresses") || s.contains("INVALID") {
                        session.send_ctrl_c();
                        sent_sigint = true;
                    }
                }
            }
            Err(mpsc::RecvTimeoutError::Timeout) => {
                if session.child.try_wait().expect("try_wait").is_some() {
                    break;
                }
            }
            Err(mpsc::RecvTimeoutError::Disconnected) => break,
        }
    }

    assert!(sent_sigint, "failed to trigger Ctrl+C during active scan");
    let status = session.child.wait().expect("wait child");
    while let Ok(chunk) = rx.try_recv() {
        output.extend_from_slice(&chunk);
    }
    let _ = reader_handle.join();

    // Clean shutdown path exits 0 after printing partial summary (or 130 if signal terminated).
    assert!(
        status.code() == Some(0),
        "expected clean exit after Ctrl+C summary, got {:?}",
        status.code()
    );

    let plain = strip_ansi(&String::from_utf8_lossy(&output));
    assert_eq!(
        plain.matches("SCAN INTERRUPTED (CTRL+C)").count(),
        1,
        "expected exactly one interrupted summary:\n{plain}"
    );
    assert_eq!(
        plain.matches("SCAN COMPLETED").count(),
        0,
        "must not emit SCAN COMPLETED after Ctrl+C:\n{plain}"
    );
    assert!(plain.contains("Partial scan summary written before exit."));

    let total_checked_line = plain
        .lines()
        .find(|l| l.contains("TOTAL CHECKED"))
        .expect("TOTAL CHECKED line");
    let digits: String = total_checked_line
        .chars()
        .filter(char::is_ascii_digit)
        .collect();
    let reported_checked: usize = digits.parse().expect("reported checked integer");

    let exported = std::fs::read_to_string(&export_path).expect("read partial jsonl");
    let exported_lines = exported.lines().count();
    assert_eq!(
        exported_lines, reported_checked,
        "exported JSONL line count ({exported_lines}) must match reported TOTAL CHECKED ({reported_checked})"
    );
    assert!(
        reported_checked < 80_000,
        "Ctrl+C should stop before checking all 80,000 entries"
    );
}

#[test]
fn non_tty_fallback_and_json_stdout_cleanliness() {
    // 1) Non-TTY piped stdout disables ANSI escape codes automatically.
    let out_non_tty = Command::new(bin_path())
        .arg("bad@@invalid")
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .expect("run non-tty");
    assert!(out_non_tty.status.success());
    let stdout_str = String::from_utf8(out_non_tty.stdout).expect("utf8");
    assert!(
        !stdout_str.contains('\x1b'),
        "non-TTY stdout must not contain ANSI escape sequences:\n{stdout_str}"
    );
    assert!(stdout_str.contains("EMAIL VALIDATION ENGINE"));
    assert!(stdout_str.contains("INVALID"));

    // 2) `--json` single mode keeps stdout strictly valid JSON, routing UI to stderr.
    let out_json_single = Command::new(bin_path())
        .args(["bad@@invalid", "--json"])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .expect("run json single");
    assert!(out_json_single.status.success());
    let json_stdout = String::from_utf8(out_json_single.stdout).expect("utf8");
    let json_stderr = String::from_utf8(out_json_single.stderr).expect("utf8");
    assert!(!json_stdout.contains('\x1b'));
    let parsed: serde_json::Value =
        serde_json::from_str(&json_stdout).expect("single --json stdout must parse");
    assert_eq!(parsed["status"], "INVALID");
    assert!(json_stderr.contains("EMAIL VALIDATION ENGINE"));

    // 3) `--json` bulk mode emits pure JSONL on stdout and progress/summary on stderr.
    let dir = tempdir().expect("dir");
    let input_path = dir.path().join("json_bulk.txt");
    std::fs::write(&input_path, "bad1@@\nbad2@@\n\nbad3@@\n").expect("write");

    let out_json_bulk = Command::new(bin_path())
        .args([
            "-f",
            input_path.to_str().expect("utf8"),
            "--json",
            "--workers",
            "2",
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .expect("run json bulk");
    assert!(out_json_bulk.status.success());
    let bulk_stdout = String::from_utf8(out_json_bulk.stdout).expect("utf8");
    let bulk_stderr = String::from_utf8(out_json_bulk.stderr).expect("utf8");
    assert!(!bulk_stdout.contains('\x1b'));
    let lines: Vec<&str> = bulk_stdout.lines().collect();
    assert_eq!(lines.len(), 3);
    for line in lines {
        let v: serde_json::Value = serde_json::from_str(line).expect("bulk --json line must parse");
        assert_eq!(v["status"], "INVALID");
    }
    assert!(bulk_stderr.contains("SCAN COMPLETED"));

    // 4) `--json` with piped stdout + real PTY stderr: stdout stays pure JSONL while stderr gets ANSI UI.
    let ws = libc::winsize {
        ws_row: 24,
        ws_col: 80,
        ws_xpixel: 0,
        ws_ypixel: 0,
    };
    let mut master_raw: libc::c_int = -1;
    let mut slave_raw: libc::c_int = -1;
    // SAFETY: valid stack pointers for `openpty`.
    assert_eq!(
        unsafe {
            libc::openpty(
                &mut master_raw,
                &mut slave_raw,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                &ws,
            )
        },
        0
    );
    // SAFETY: newly created file descriptors from `openpty`.
    let master = unsafe { OwnedFd::from_raw_fd(master_raw) };
    // SAFETY: newly created slave fd from `openpty`.
    let slave = unsafe { OwnedFd::from_raw_fd(slave_raw) };
    // SAFETY: Set `FD_CLOEXEC` so child does not inherit raw PTY master/slave descriptors.
    unsafe {
        libc::fcntl(master.as_raw_fd(), libc::F_SETFD, libc::FD_CLOEXEC);
        libc::fcntl(slave.as_raw_fd(), libc::F_SETFD, libc::FD_CLOEXEC);
    }
    let slave_err = slave.try_clone().expect("clone slave");
    let mut cmd = Command::new(bin_path());
    cmd.args([
        "-f",
        input_path.to_str().expect("utf8"),
        "--json",
        "--workers",
        "2",
    ])
    .env("TERM", "xterm-256color")
    .env("COLORTERM", "truecolor")
    .env_remove("NO_COLOR")
    .stdin(Stdio::null())
    .stdout(Stdio::piped())
    .stderr(Stdio::from(slave_err));
    let mut child = cmd.spawn().expect("spawn json+pty-stderr");
    drop(cmd);
    drop(slave);

    let mut stderr_reader = std::fs::File::from(master);
    let mut err_buf = Vec::new();
    let err_thread = std::thread::spawn(move || {
        let mut tmp = [0u8; 4096];
        loop {
            match stderr_reader.read(&mut tmp) {
                Ok(0) => break,
                Ok(n) => err_buf.extend_from_slice(&tmp[..n]),
                Err(e) if e.raw_os_error() == Some(libc::EIO) => break,
                Err(_) => break,
            }
        }
        err_buf
    });

    let mut child_stdout = child.stdout.take().expect("piped stdout");
    let mut out_buf = String::new();
    child_stdout
        .read_to_string(&mut out_buf)
        .expect("read stdout");
    let status = child.wait().expect("wait");
    let err_bytes = err_thread.join().expect("join stderr");
    let err_raw = String::from_utf8_lossy(&err_bytes);

    assert!(status.success());
    assert!(
        !out_buf.contains('\x1b'),
        "piped stdout must stay pure JSON"
    );
    assert_eq!(out_buf.lines().count(), 3);
    for line in out_buf.lines() {
        let _: serde_json::Value = serde_json::from_str(line).expect("valid jsonl");
    }
    assert!(
        err_raw.contains("38;2;61;139;255"),
        "PTY stderr should keep ANSI colors when stdout is piped for --json"
    );
    assert!(strip_ansi(&err_raw).contains("SCAN COMPLETED"));
}
