//! The running key's hidraw node: finding it, and exchanging reports with it.

use std::{
    fs::{self, File, OpenOptions},
    io::{self, Read, Write},
    os::fd::AsFd,
    path::{Path, PathBuf},
    thread,
    time::{Duration, Instant},
};

use nix::{
    errno::Errno,
    poll::{PollFd, PollFlags, PollTimeout, poll},
};

use super::seat::Held;
use crate::client::ctaphid::{Report, ReportLink};
use crate::transport::CTAPHID_FRAME_LEN;

const SYS_HIDRAW: &str = "/sys/class/hidraw";
const DEV: &str = "/dev";

/// The hidraw node of the HID device whose unique identifier is `uniq`
/// (`HID_UNIQ` in its uevent), with sysfs's `class/hidraw` at `sys_hidraw`
/// and the nodes in `dev`.
pub fn find_node(sys_hidraw: &Path, dev: &Path, uniq: &str) -> io::Result<Option<PathBuf>> {
    let entries = match fs::read_dir(sys_hidraw) {
        Ok(entries) => entries,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(err) => return Err(err),
    };
    for entry in entries.flatten() {
        let Ok(uevent) = fs::read_to_string(entry.path().join("device").join("uevent")) else {
            continue;
        };
        if uevent
            .lines()
            .any(|line| line.strip_prefix("HID_UNIQ=") == Some(uniq))
        {
            return Ok(Some(dev.join(entry.file_name())));
        }
    }
    Ok(None)
}

/// [`find_node`] in the system's sysfs and `/dev`.
pub fn find_system_node(uniq: &str) -> io::Result<Option<PathBuf>> {
    find_node(SYS_HIDRAW.as_ref(), DEV.as_ref(), uniq)
}

/// Reports through a hidraw node.
pub struct Hidraw {
    file: File,
}

impl Hidraw {
    pub(crate) fn open(path: &Path) -> io::Result<Self> {
        Ok(Self {
            file: OpenOptions::new().read(true).write(true).open(path)?,
        })
    }
}

impl ReportLink for Hidraw {
    fn send(&mut self, report: &Report) -> io::Result<()> {
        // The report descriptor has no report IDs, so hidraw takes a zero
        // first byte in front of the report.
        let mut buffer = [0u8; CTAPHID_FRAME_LEN + 1];
        buffer[1..].copy_from_slice(report);
        self.file.write_all(&buffer)
    }

    fn receive(&mut self, timeout: Duration) -> io::Result<Option<Report>> {
        let deadline = Instant::now() + timeout;
        loop {
            let left = deadline.saturating_duration_since(Instant::now());
            let mut fds = [PollFd::new(self.file.as_fd(), PollFlags::POLLIN)];
            match poll(
                &mut fds,
                PollTimeout::try_from(left).unwrap_or(PollTimeout::MAX),
            ) {
                Ok(0) => return Ok(None),
                Ok(_) => break,
                // A signal, such as the Ctrl-C that cancels a request, ends
                // the wait early; it goes on for the time left.
                Err(Errno::EINTR) => {}
                Err(err) => return Err(err.into()),
            }
        }
        let mut report = [0u8; CTAPHID_FRAME_LEN];
        let read = loop {
            match self.file.read(&mut report) {
                Err(err) if err.kind() == io::ErrorKind::Interrupted => {}
                other => break other?,
            }
        };
        if read != CTAPHID_FRAME_LEN {
            return Err(io::Error::other(format!("a {read}-byte report")));
        }
        Ok(Some(report))
    }
}

fn open_node(
    sys_hidraw: &Path,
    dev: &Path,
    uniq: &str,
    wait: Duration,
) -> io::Result<(PathBuf, Hidraw)> {
    let pid = uniq.strip_prefix("pqkey-").unwrap_or(uniq);
    let deadline = Instant::now() + wait;
    loop {
        let waited = Instant::now() >= deadline;
        match find_node(sys_hidraw, dev, uniq)? {
            Some(path) => match Hidraw::open(&path) {
                Ok(link) => return Ok((path, link)),
                // The kernel lists a device before it makes its node, and udev
                // grants access after that.
                Err(err)
                    if !waited
                        && matches!(
                            err.kind(),
                            io::ErrorKind::NotFound | io::ErrorKind::PermissionDenied
                        ) => {}
                Err(err) => {
                    return Err(io::Error::new(
                        err.kind(),
                        format!(
                            "cannot open the key's device {}: {err}; `pqkey status` shows why",
                            path.display()
                        ),
                    ));
                }
            },
            None if waited => {
                return Err(io::Error::new(
                    io::ErrorKind::NotFound,
                    missing_device(pid, seat0_held()),
                ));
            }
            None => {}
        }
        thread::sleep(Duration::from_millis(50));
    }
}

/// Open the daemon's client device, returning its display label and reports.
pub fn open_client(uniq: &str, wait: Duration) -> io::Result<(String, Hidraw)> {
    open_node(SYS_HIDRAW.as_ref(), DEV.as_ref(), uniq, wait)
        .map(|(path, link)| (path.display().to_string(), link))
}

/// Why logind's record of seat0, where the key's device is unless udev put it
/// on another seat, may keep the device unplugged.
fn seat0_held() -> Option<Held> {
    super::seat::seat0_held(nix::unistd::getuid().as_raw())
}

/// That the key `pid` runs without a device, and why that may be.
fn missing_device(pid: impl std::fmt::Display, held: Option<Held>) -> String {
    match held {
        Some(Held::ByAnotherUser) => format!(
            "the key runs (pid {pid}), but its device is missing, and another user's session is \
             active on seat0: the key keeps its device unplugged while one is active on its seat"
        ),
        Some(Held::Unreadable) => format!(
            "the key runs (pid {pid}), but its device is missing, and logind's record of seat0 \
             cannot be read or understood: the key keeps its device unplugged until it can tell \
             whose session is active there"
        ),
        Some(Held::Missing) => format!(
            "the key runs (pid {pid}), but its device is missing, and /run/systemd/seats has no \
             record of seat0: where logind runs, a key that has seen the record since it started \
             keeps its device unplugged until the record is back"
        ),
        None => format!("the key runs (pid {pid}), but its device is missing"),
    }
}

/// What to do about a missing device. A restart does not help while the
/// seat holds the device back, since the restarted key waits too. While
/// logind runs and seat0's record is missing, a restarted key would take that
/// for a seat that no one is active on and plug its device in, so the fix
/// says not to restart. Without logind, nothing writes the record into the
/// empty directory that systemd-tmpfiles makes, so the key has not seen one,
/// and the fix is that for any missing device.
fn missing_device_fix(held: Option<Held>) -> &'static str {
    match held {
        Some(Held::ByAnotherUser) => {
            "use the key from your own session, where it plugs its device in again; if it is \
             still missing there, run `pqkey stop && pqkey start`"
        }
        Some(Held::Unreadable) => {
            "once logind saves seat0's record again, as when a session on the seat starts or \
             ends, the key plugs its device in while your session, or none, is active"
        }
        Some(Held::Missing) => {
            "where logind runs (`loginctl` works) and /run is full (`df /run`), free space there; \
             once logind saves seat0's record again, as when a session on the seat starts or \
             ends, the key plugs its device in while your session, or none, is active. Do not \
             restart the key for this while logind runs: a key that starts without the record \
             takes the seat for one that no one is active on. Without logind, run \
             `pqkey stop && pqkey start`"
        }
        None => "run `pqkey stop && pqkey start`",
    }
}

pub(crate) fn device_problems(
    system: &super::checks::System,
    pid: nix::unistd::Pid,
    wait: Duration,
) -> Vec<super::checks::Problem> {
    use super::checks::Problem;
    let uniq = crate::service::device_uniq(pid.as_raw().unsigned_abs());
    let mut problems = Vec::new();
    match open_node(SYS_HIDRAW.as_ref(), DEV.as_ref(), &uniq, wait) {
        Ok((node, _)) => problems.extend(super::checks::browser_problems(system, &node, &Ok(()))),
        Err(err) => match find_system_node(&uniq) {
            Ok(Some(node)) => {
                problems.extend(super::checks::browser_problems(system, &node, &Err(err)));
            }
            _ => {
                let held = seat0_held();
                problems.push(Problem {
                    what: missing_device(pid, held),
                    fix: missing_device_fix(held).into(),
                });
            }
        },
    }
    problems
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::TempDir;
    use std::{
        sync::{Arc, atomic::AtomicBool},
        thread,
    };

    /// A signal while the client waits for the key, such as the Ctrl-C that
    /// cancels a request, does not end the wait: the cancellation still has
    /// to reach the key, and its answer to come back.
    #[test]
    fn a_signal_does_not_end_the_wait_for_a_report() {
        use nix::sys::{pthread, signal::Signal, stat::Mode};
        let _serialized = crate::test_support::lock_signal_handlers();
        let dir = TempDir::new("hidraw-eintr");
        // A FIFO stands in for the node: opened for reading and writing, it
        // blocks reads until a report is written.
        let node = dir.path().join("hidraw0");
        nix::unistd::mkfifo(&node, Mode::S_IRUSR | Mode::S_IWUSR).unwrap();
        let mut link = Hidraw::open(&node).unwrap();
        let handler =
            signal_hook::flag::register(Signal::SIGUSR2 as i32, Arc::new(AtomicBool::new(false)))
                .unwrap();
        let waiting = pthread::pthread_self();
        let key = thread::spawn(move || {
            thread::sleep(Duration::from_millis(100));
            pthread::pthread_kill(waiting, Signal::SIGUSR2).unwrap();
            thread::sleep(Duration::from_millis(100));
            OpenOptions::new()
                .write(true)
                .open(&node)
                .unwrap()
                .write_all(&[0x42; CTAPHID_FRAME_LEN])
                .unwrap();
        });
        let report = link.receive(Duration::from_secs(10));
        key.join().unwrap();
        signal_hook::low_level::unregister(handler);
        assert_eq!(report.unwrap(), Some([0x42; CTAPHID_FRAME_LEN]));
    }

    /// A missing device is explained by another user's session on seat0,
    /// when there is one, or by a record of seat0 the key cannot read, or by
    /// a missing one. For a record, a restart is not the advice, except for a
    /// missing one without logind, whose seats directory systemd-tmpfiles
    /// makes too.
    #[test]
    fn a_missing_device_names_another_users_session() {
        // The key, that its device is missing, then why.
        let named = |text: &str, why: &[&str]| {
            let missing = ["(pid 42)", "its device is missing"];
            crate::test_support::assert_names(text, &[&missing[..], why].concat());
        };
        let unexplained = missing_device(42, None);
        named(&unexplained, &[]);
        assert!(!unexplained.contains("seat0"), "{unexplained}");
        assert_eq!(missing_device_fix(None), "run `pqkey stop && pqkey start`");
        let explained = missing_device(42, Some(Held::ByAnotherUser));
        named(&explained, &["another user's session", "active on seat0"]);
        assert!(
            missing_device_fix(Some(Held::ByAnotherUser))
                .starts_with("use the key from your own session")
        );
        let unreadable = missing_device(42, Some(Held::Unreadable));
        named(&unreadable, &["logind's record of seat0", "cannot be read"]);
        assert!(!unreadable.contains("another user"), "{unreadable}");
        let fix = missing_device_fix(Some(Held::Unreadable));
        assert!(!fix.contains("pqkey stop"), "{fix}");
        let missing = missing_device(42, Some(Held::Missing));
        named(
            &missing,
            &[
                "/run/systemd/seats",
                "no record of seat0",
                "seen the record",
            ],
        );
        let fix = missing_device_fix(Some(Held::Missing));
        let (with_logind, without_logind) = fix
            .split_once("Without logind")
            .unwrap_or_else(|| panic!("{fix}"));
        assert!(
            with_logind.starts_with("where logind runs (`loginctl` works)"),
            "{fix}"
        );
        assert!(with_logind.contains("df /run"), "{fix}");
        assert!(with_logind.contains("Do not restart the key"), "{fix}");
        assert!(!with_logind.contains("pqkey stop"), "{fix}");
        assert_eq!(without_logind, ", run `pqkey stop && pqkey start`");
    }

    #[test]
    fn the_node_is_found_by_its_unique_identifier() {
        let dir = TempDir::new("hidraw-uniq");
        let sys = dir.path().join("sys");
        for (name, uniq) in [
            ("hidraw1", "pqkey-41"),
            ("hidraw2", "pqkey-42"),
            ("hidraw3", ""),
        ] {
            let device = sys.join(name).join("device");
            fs::create_dir_all(&device).unwrap();
            fs::write(
                device.join("uevent"),
                format!("HID_ID=0003:00001209:00000001\nHID_UNIQ={uniq}\n"),
            )
            .unwrap();
        }
        let dev = dir.path().join("dev");
        assert_eq!(
            find_node(&sys, &dev, "pqkey-42").unwrap(),
            Some(dev.join("hidraw2"))
        );
        assert_eq!(find_node(&sys, &dev, "pqkey-4").unwrap(), None);
        assert_eq!(
            find_node(&dir.path().join("absent"), &dev, "pqkey-42").unwrap(),
            None
        );
    }

    /// The kernel lists a device in sysfs a moment before its node exists:
    /// opening the key waits for the node, but no longer than allowed.
    #[test]
    fn opening_the_key_waits_for_a_node_that_is_not_there_yet() {
        use nix::sys::stat::Mode;
        let dir = TempDir::new("hidraw-late");
        let (sys, dev) = (dir.path().join("sys"), dir.path().join("dev"));
        let device = sys.join("hidraw0").join("device");
        fs::create_dir_all(&device).unwrap();
        fs::write(device.join("uevent"), "HID_UNIQ=pqkey-42\n").unwrap();
        fs::create_dir(&dev).unwrap();
        let node = dev.join("hidraw0");
        let err = open_node(&sys, &dev, "pqkey-42", Duration::ZERO)
            .err()
            .unwrap();
        assert_eq!(err.kind(), io::ErrorKind::NotFound);
        crate::test_support::assert_names(&err.to_string(), &["cannot open", "hidraw0"]);
        let late = node.clone();
        let kernel = thread::spawn(move || {
            thread::sleep(Duration::from_millis(100));
            nix::unistd::mkfifo(&late, Mode::S_IRUSR | Mode::S_IWUSR).unwrap();
        });
        let opened = open_node(&sys, &dev, "pqkey-42", Duration::from_secs(10));
        kernel.join().unwrap();
        assert_eq!(opened.map(|(path, _)| path).unwrap(), node);
    }
}
