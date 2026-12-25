//! W-05: hidden console input for `ych secret set` on Windows (spec §12.7,
//! §12.3 "Private files and secrets").

use std::io;
use std::ptr;

use windows_sys::Win32::Foundation::{HANDLE, INVALID_HANDLE_VALUE};
use windows_sys::Win32::System::Console::{
    ENABLE_ECHO_INPUT, ENABLE_LINE_INPUT, ENABLE_PROCESSED_INPUT, ENABLE_VIRTUAL_TERMINAL_INPUT, GetConsoleMode,
    GetStdHandle, ReadConsoleW, STD_ERROR_HANDLE, STD_INPUT_HANDLE, SetConsoleMode, WriteConsoleW,
};

const MAX_UNITS: usize = 4095;
const MAX_BYTES: usize = 4095;

fn invalid_input() -> io::Error {
    io::Error::other("invalid or cancelled input")
}

#[allow(unsafe_code)]
fn console_mode(handle: HANDLE) -> io::Result<u32> {
    let mut mode = 0u32;
    // SAFETY: `handle` is a standard console handle candidate; `mode` is a
    // valid out pointer.
    let ok = unsafe { GetConsoleMode(handle, &mut mode) };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(mode)
}

/// The input and stderr handles when both are consoles, with the input
/// handle's current mode. `None` when either is redirected or not a console.
#[allow(unsafe_code)]
fn console_handles() -> Option<(HANDLE, u32, HANDLE)> {
    // SAFETY: `GetStdHandle` takes a constant and returns a handle value; it
    // reads no pointers.
    let input = unsafe { GetStdHandle(STD_INPUT_HANDLE) };
    // SAFETY: as above for the standard error handle.
    let stderr = unsafe { GetStdHandle(STD_ERROR_HANDLE) };
    if input.is_null() || stderr.is_null() || input == INVALID_HANDLE_VALUE || stderr == INVALID_HANDLE_VALUE {
        return None;
    }
    let input_mode = console_mode(input).ok()?;
    console_mode(stderr).ok()?;
    Some((input, input_mode, stderr))
}

#[allow(unsafe_code)]
fn write_console(handle: HANDLE, text: &str) -> io::Result<()> {
    let units: Vec<u16> = text.encode_utf16().collect();
    if units.is_empty() {
        return Ok(());
    }
    let mut written = 0u32;
    // SAFETY: `handle` is a console output handle verified with
    // `GetConsoleMode`; `units` is alive across the call; `written` is a valid
    // out pointer.
    let ok = unsafe { WriteConsoleW(handle, units.as_ptr(), units.len() as u32, &mut written, ptr::null()) };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// The console input mode for hidden entry: echo, line input, processed input
/// (which would make the console consume Ctrl-C as a signal instead of
/// delivering `\x03`) and virtual-terminal input are cleared; every other bit
/// is kept.
fn hidden_mode(original: u32) -> u32 {
    original & !(ENABLE_ECHO_INPUT | ENABLE_LINE_INPUT | ENABLE_PROCESSED_INPUT | ENABLE_VIRTUAL_TERMINAL_INPUT)
}

struct EchoGuard {
    handle: HANDLE,
    original: u32,
}

impl Drop for EchoGuard {
    #[allow(unsafe_code)]
    fn drop(&mut self) {
        // SAFETY: `self.handle` is the console input handle captured from
        // `GetStdHandle`; restoring its saved mode only touches the console.
        let _ = unsafe { SetConsoleMode(self.handle, self.original) };
    }
}

/// Line-editing state machine for hidden input, independent of the console:
/// `\r`/`\n` ends the line, `\x03` cancels immediately, `\x08`/`\x7f` deletes
/// the previous character (a surrogate pair as a pair), anything else is
/// appended. Past 4095 UTF-16 units the input is remembered as too long and
/// not stored, but reading continues to the end of the line.
struct HiddenInput {
    units: Vec<u16>,
    too_long: bool,
    done: bool,
    cancelled: bool,
}

impl HiddenInput {
    fn new() -> Self {
        Self { units: Vec::new(), too_long: false, done: false, cancelled: false }
    }

    fn cancel(&mut self) {
        self.cancelled = true;
        self.done = true;
    }

    /// Feed one UTF-16 unit; returns `true` once reading must stop (line
    /// terminator or Ctrl-C).
    fn push(&mut self, unit: u16) -> bool {
        if self.done {
            return true;
        }
        match unit {
            0x000d | 0x000a => {
                self.done = true;
                true
            }
            0x0003 => {
                self.cancel();
                true
            }
            0x0008 | 0x007f => {
                if !self.too_long {
                    let len = self.units.len();
                    if len >= 2
                        && (0xDC00..=0xDFFF).contains(&self.units[len - 1])
                        && (0xD800..=0xDBFF).contains(&self.units[len - 2])
                    {
                        self.units.truncate(len - 2);
                    } else if len >= 1 {
                        self.units.pop();
                    }
                }
                false
            }
            _ => {
                if !self.too_long {
                    if self.units.len() >= MAX_UNITS {
                        self.too_long = true;
                    } else {
                        self.units.push(unit);
                    }
                }
                false
            }
        }
    }

    /// Convert the collected input to UTF-8 and apply the value rules: empty,
    /// over 4095 bytes, containing NUL, too long, cancelled or invalid UTF-16
    /// (a lone surrogate) is `invalid or cancelled input`.
    fn finish(self) -> io::Result<String> {
        if self.cancelled || self.too_long {
            return Err(invalid_input());
        }
        let value = String::from_utf16(&self.units).map_err(|_| invalid_input())?;
        if value.is_empty() || value.len() > MAX_BYTES || value.contains('\0') {
            return Err(invalid_input());
        }
        Ok(value)
    }
}

/// Read one UTF-16 unit at a time from the console input handle and feed the
/// state machine until the line ends. A zero-unit read is a cancellation; a
/// failed `ReadConsoleW` returns its OS error.
#[allow(unsafe_code)]
fn read_hidden_input(input: HANDLE) -> io::Result<String> {
    let mut state = HiddenInput::new();
    while !state.done {
        let mut unit: u16 = 0;
        let mut read = 0u32;
        // SAFETY: `input` is a console input handle verified above; `unit` is
        // a one-unit buffer alive across the call; `read` is a valid out
        // pointer; no read-control structure is needed.
        let ok = unsafe { ReadConsoleW(input, (&mut unit as *mut u16).cast(), 1, &mut read, ptr::null()) };
        if ok == 0 {
            return Err(io::Error::last_os_error());
        }
        if read == 0 {
            state.cancel();
            break;
        }
        state.push(unit);
    }
    state.finish()
}

/// Print `prompt`, disable console echo and line editing, read one line
/// character by character and restore the console mode before returning.
/// Returns the line value. Non-console stdin or stderr is refused with
/// `secret set requires a local terminal`; invalid input (empty, over 4095
/// bytes, NUL, Ctrl-C, no line terminator) is `invalid or cancelled input`.
#[allow(unsafe_code)]
pub fn read_hidden_line(prompt: &str) -> io::Result<String> {
    let Some((input, mode, stderr)) = console_handles() else {
        return Err(io::Error::other("secret set requires a local terminal"));
    };
    // SAFETY: `input` is a console input handle as verified above.
    let ok = unsafe { SetConsoleMode(input, hidden_mode(mode)) };
    if ok == 0 {
        return Err(io::Error::other(format!("cannot disable echo: {}", io::Error::last_os_error())));
    }
    let guard = EchoGuard { handle: input, original: mode };
    let result = write_console(stderr, prompt).and_then(|()| read_hidden_input(input));
    drop(guard);
    let _ = write_console(stderr, "\r\n");
    result
}

#[cfg(all(test, windows))]
mod tests {
    use std::io;
    use std::os::windows::process::CommandExt;
    use std::process::{Command, Stdio};
    use std::ptr;
    use std::time::{Duration, Instant};

    use windows_sys::Win32::Foundation::{HANDLE, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::Storage::FileSystem::{
        CreateFileW, FILE_ATTRIBUTE_NORMAL, FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING,
    };
    use windows_sys::Win32::System::Console::{
        ENABLE_ECHO_INPUT, ENABLE_EXTENDED_FLAGS, ENABLE_INSERT_MODE, ENABLE_LINE_INPUT, ENABLE_MOUSE_INPUT,
        ENABLE_PROCESSED_INPUT, ENABLE_QUICK_EDIT_MODE, ENABLE_VIRTUAL_TERMINAL_INPUT, ENABLE_WINDOW_INPUT,
        INPUT_RECORD, INPUT_RECORD_0, KEY_EVENT, KEY_EVENT_RECORD, KEY_EVENT_RECORD_0, STD_ERROR_HANDLE,
        STD_INPUT_HANDLE, SetStdHandle, WriteConsoleInputW,
    };
    use windows_sys::Win32::System::Threading::CREATE_NO_WINDOW;

    use super::{HiddenInput, console_handles, console_mode, hidden_mode, read_hidden_line};

    const HELPER_ENV: &str = "YCH_TEST_HIDDEN_LINE_HELPER";

    fn feed(units: &[u16]) -> io::Result<String> {
        let mut state = HiddenInput::new();
        for &unit in units {
            if state.push(unit) {
                break;
            }
        }
        state.finish()
    }

    fn feed_str(text: &str) -> io::Result<String> {
        let units: Vec<u16> = text.encode_utf16().collect();
        feed(&units)
    }

    fn assert_invalid(result: io::Result<String>) {
        let err = result.expect_err("input must be refused");
        assert_eq!(err.to_string(), "invalid or cancelled input");
    }

    /// Spec §12.7 §12.3 "Private files and secrets": `ych secret set` needs a
    /// local terminal; with stdin or stderr redirected, `read_hidden_line`
    /// refuses before reading.
    #[test]
    fn non_console_is_refused() {
        if console_handles().is_some() {
            eprintln!("non_console_is_refused: skipped (test runs attached to a console)");
            return;
        }
        let err = read_hidden_line("Secret: ").expect_err("redirected stdio must be refused");
        assert_eq!(err.to_string(), "secret set requires a local terminal");
    }

    /// PR #82 M2: the hidden input mode clears echo, line input, processed
    /// input and virtual-terminal input and keeps every other bit.
    #[test]
    fn hidden_mode_clears_only_the_four_bits() {
        let cleared = ENABLE_ECHO_INPUT | ENABLE_LINE_INPUT | ENABLE_PROCESSED_INPUT | ENABLE_VIRTUAL_TERMINAL_INPUT;
        let original = ENABLE_PROCESSED_INPUT
            | ENABLE_LINE_INPUT
            | ENABLE_ECHO_INPUT
            | ENABLE_WINDOW_INPUT
            | ENABLE_MOUSE_INPUT
            | ENABLE_INSERT_MODE
            | ENABLE_QUICK_EDIT_MODE
            | ENABLE_EXTENDED_FLAGS
            | ENABLE_VIRTUAL_TERMINAL_INPUT
            | 0x8000_0000;
        let hidden = hidden_mode(original);
        assert_eq!(hidden & cleared, 0, "the four hidden-input bits must be cleared");
        assert_eq!(hidden, original & !cleared, "no other bit may change");
        assert_eq!(hidden_mode(0), 0);
    }

    /// PR #82 M2: the state machine accepts normal input ending in CR or LF.
    #[test]
    fn state_machine_normal_input() {
        assert_eq!(feed_str("abc\r").expect("valid input"), "abc");
        assert_eq!(feed_str("abc\n").expect("valid input"), "abc");
        assert_eq!(feed_str("hello world\r").expect("valid input"), "hello world");
    }

    /// PR #82 M2: backspace deletes the previous character, a surrogate pair
    /// as a pair, and is ignored on an empty buffer.
    #[test]
    fn state_machine_backspace() {
        assert_eq!(feed_str("ab\x08c\r").expect("valid input"), "ac");
        assert_eq!(feed_str("ab\x7fc\r").expect("valid input"), "ac");
        assert_eq!(feed_str("\x08a\r").expect("valid input"), "a");
        assert_eq!(feed_str("ab\x08\x08\x08\x08c\r").expect("valid input"), "c");

        // "x" + U+1F600 (a surrogate pair) + backspace + CR => "x".
        let pair = [b'x' as u16, 0xD83D, 0xDE00, 0x08, b'\r' as u16];
        assert_eq!(feed(&pair).expect("valid input"), "x");
        // Backspace deletes the whole pair: the line becomes empty.
        let pair_only = [0xD83D, 0xDE00, 0x08, b'\r' as u16];
        assert_invalid(feed(&pair_only));
        // After deleting the pair the next character starts a fresh value.
        let pair_then_y = [0xD83D, 0xDE00, 0x08, b'y' as u16, b'\r' as u16];
        assert_eq!(feed(&pair_then_y).expect("valid input"), "y");
    }

    /// PR #82 M2: Ctrl-C cancels immediately without waiting for Enter.
    #[test]
    fn state_machine_ctrl_c_cancels_immediately() {
        let mut state = HiddenInput::new();
        assert!(!state.push(b'a' as u16));
        assert!(state.push(0x03), "Ctrl-C must stop reading at once");
        assert!(state.done);
        assert_invalid(state.finish());

        assert_invalid(feed_str("ab\x03"));
        let mut state = HiddenInput::new();
        assert!(state.push(0x03));
        assert_invalid(state.finish());
    }

    /// PR #82 M2: NUL and an empty line are refused; a zero-unit read (EOF)
    /// cancels.
    #[test]
    fn state_machine_nul_empty_and_eof() {
        assert_invalid(feed_str("a\0b\r"));
        assert_invalid(feed_str("\r"));
        assert_invalid(feed_str("\n"));
        assert_invalid(feed(&[]));
        let mut state = HiddenInput::new();
        state.cancel();
        assert_invalid(state.finish());
    }

    /// PR #82 M2: 4095 bytes is accepted; 4096 UTF-16 units is too long, keeps
    /// reading to the end of the line and is refused; the byte limit is 4095
    /// bytes after UTF-8 conversion.
    #[test]
    fn state_machine_length_limits() {
        let ok = feed_str(&format!("{}\r", "a".repeat(4095))).expect("valid input");
        assert_eq!(ok.len(), 4095);

        assert_invalid(feed_str(&format!("{}\r", "a".repeat(4096))));

        let mut state = HiddenInput::new();
        for _ in 0..4096 {
            assert!(!state.push(b'a' as u16), "reading must continue until the end of the line");
        }
        assert!(state.too_long, "the 4096th unit must mark the input too long");
        for _ in 0..10 {
            assert!(!state.push(b'b' as u16), "extra input must still be consumed until the line ends");
        }
        assert!(state.push(b'\r' as u16), "the line terminator stops reading");
        assert_invalid(state.finish());

        let ok = feed_str(&format!("{}\r", "中".repeat(1365))).expect("valid input");
        assert_eq!(ok.len(), 4095);
        assert_invalid(feed_str(&format!("{}\r", "中".repeat(1366))));
        assert_invalid(feed_str(&format!("{}\r", "é".repeat(2048))));
    }

    /// PR #82 M2: an unpaired surrogate cannot be converted to UTF-8 and is
    /// refused.
    #[test]
    fn state_machine_invalid_surrogate_refused() {
        assert_invalid(feed(&[0xD800, b'\r' as u16]));
        assert_invalid(feed(&[0xDC00, b'\r' as u16]));
        assert_invalid(feed(&[0xD800, b'a' as u16, b'\r' as u16]));
    }

    #[allow(unsafe_code)]
    fn open_console(name: &str) -> io::Result<HANDLE> {
        let wide: Vec<u16> = name.encode_utf16().chain(std::iter::once(0)).collect();
        // SAFETY: `wide` is a NUL-terminated UTF-16 name alive across the
        // call; null security attributes and template handle are allowed.
        let handle = unsafe {
            CreateFileW(
                wide.as_ptr(),
                windows_sys::Win32::Foundation::GENERIC_READ | windows_sys::Win32::Foundation::GENERIC_WRITE,
                FILE_SHARE_READ | FILE_SHARE_WRITE,
                ptr::null(),
                OPEN_EXISTING,
                FILE_ATTRIBUTE_NORMAL,
                ptr::null_mut(),
            )
        };
        if handle == INVALID_HANDLE_VALUE || handle.is_null() {
            return Err(io::Error::last_os_error());
        }
        Ok(handle)
    }

    fn key_record(unit: u16) -> INPUT_RECORD {
        let key = KEY_EVENT_RECORD {
            bKeyDown: 1,
            wRepeatCount: 1,
            uChar: KEY_EVENT_RECORD_0 { UnicodeChar: unit },
            ..Default::default()
        };
        INPUT_RECORD { EventType: KEY_EVENT as u16, Event: INPUT_RECORD_0 { KeyEvent: key } }
    }

    #[allow(unsafe_code)]
    fn write_keys(console: HANDLE, units: &[u16]) -> io::Result<()> {
        let records: Vec<INPUT_RECORD> = units.iter().map(|&unit| key_record(unit)).collect();
        let mut written = 0u32;
        // SAFETY: `console` is the CONIN$ handle; `records` is alive across the
        // call; `written` is a valid out pointer.
        let ok = unsafe { WriteConsoleInputW(console, records.as_ptr(), records.len() as u32, &mut written) };
        if ok == 0 {
            return Err(io::Error::last_os_error());
        }
        if written as usize != records.len() {
            return Err(io::Error::other(format!("wrote {written} of {} key events", records.len())));
        }
        Ok(())
    }

    fn describe(result: &io::Result<String>) -> String {
        match result {
            Ok(value) => format!("ok:{value}"),
            Err(err) => format!("err:{err}"),
        }
    }

    /// Helper process for [`hidden_line_on_real_console`]. Does nothing unless
    /// `YCH_TEST_HIDDEN_LINE_HELPER` names the report file. It attaches to its
    /// own (windowless) console through `CONIN$` / `CONOUT$`, makes them the
    /// standard input and error handles, injects key events and records the
    /// result and the console mode before and after each call.
    #[allow(unsafe_code)]
    #[test]
    fn hidden_line_helper() {
        let Ok(out_path) = std::env::var(HELPER_ENV) else {
            return;
        };
        let run = || -> io::Result<()> {
            let conin = open_console("CONIN$")?;
            let conout = open_console("CONOUT$")?;
            // SAFETY: both handles are live console handles opened above.
            let in_set = unsafe { SetStdHandle(STD_INPUT_HANDLE, conin) };
            // SAFETY: as above for the standard error handle.
            let err_set = unsafe { SetStdHandle(STD_ERROR_HANDLE, conout) };
            if in_set == 0 || err_set == 0 {
                return Err(io::Error::last_os_error());
            }
            let mut report = String::new();
            // Scenario 1: `a b backspace c enter` => "ac".
            let before = console_mode(conin)?;
            write_keys(conin, &[b'a' as u16, b'b' as u16, 0x08, b'c' as u16, b'\r' as u16])?;
            let result = read_hidden_line("Secret: ");
            let after = console_mode(conin)?;
            report.push_str(&format!("scenario1_result={}\n", describe(&result)));
            report.push_str(&format!("scenario1_before={before}\nscenario1_after={after}\n"));
            // Scenario 2: `a b Ctrl-C` with no Enter => cancelled at once.
            let before = console_mode(conin)?;
            write_keys(conin, &[b'a' as u16, b'b' as u16, 0x03])?;
            let result = read_hidden_line("Secret: ");
            let after = console_mode(conin)?;
            report.push_str(&format!("scenario2_result={}\n", describe(&result)));
            report.push_str(&format!("scenario2_before={before}\nscenario2_after={after}\n"));
            std::fs::write(&out_path, report)?;
            Ok(())
        };
        if let Err(err) = run() {
            let _ = std::fs::write(&out_path, format!("helper_error={err}\n"));
            panic!("hidden-line helper failed: {err}");
        }
    }

    /// PR #82 M2: end-to-end hidden input on a real console. A windowless
    /// helper process feeds key events with `WriteConsoleInputW`: backspace
    /// edits the line (`a b <BS> c <CR>` => `ac`), and Ctrl-C cancels without
    /// an Enter; the console input mode is restored after both calls.
    #[test]
    fn hidden_line_on_real_console() -> io::Result<()> {
        let out = std::env::temp_dir().join(format!("ych-hidden-line-{}.txt", std::process::id()));
        let _ = std::fs::remove_file(&out);
        let exe = std::env::current_exe()?;
        let mut child = Command::new(exe)
            .args(["--exact", "windows::console::tests::hidden_line_helper"])
            .env(HELPER_ENV, &out)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .creation_flags(CREATE_NO_WINDOW)
            .spawn()?;
        let deadline = Instant::now() + Duration::from_secs(20);
        let status = loop {
            match child.try_wait()? {
                Some(status) => break status,
                None if Instant::now() >= deadline => {
                    let _ = child.kill();
                    let _ = child.wait();
                    let _ = std::fs::remove_file(&out);
                    panic!("hidden-line helper did not finish within 20 s");
                }
                None => std::thread::sleep(Duration::from_millis(20)),
            }
        };
        let report = std::fs::read_to_string(&out).unwrap_or_default();
        let _ = std::fs::remove_file(&out);
        assert!(status.success(), "helper exited with {status}; report: {report}");
        let field = |name: &str| -> String {
            report
                .lines()
                .find_map(|line| line.strip_prefix(&format!("{name}=")))
                .unwrap_or_else(|| panic!("missing {name} in helper report: {report}"))
                .to_owned()
        };
        assert_eq!(field("scenario1_result"), "ok:ac", "backspace must delete the previous character");
        assert_eq!(
            field("scenario2_result"),
            "err:invalid or cancelled input",
            "Ctrl-C must cancel without waiting for Enter"
        );
        for scenario in ["scenario1", "scenario2"] {
            assert_eq!(
                field(&format!("{scenario}_before")),
                field(&format!("{scenario}_after")),
                "{scenario}: console input mode must be restored"
            );
        }
        Ok(())
    }
}
