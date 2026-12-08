//! Process hardening shared by the crypto worker and whatever launches it.
//!
//! The worker holds private keys and passphrases in memory. A core dump of it would write
//! them to disk in the clear, outside the keystore's encryption, so core dumps are switched
//! off: by the launcher before it starts the worker (the limit is inherited, so it holds
//! from the worker's first instruction) and again by the worker itself (so it holds whoever
//! launched it).

/// Forbids core dumps of this process and of every process it starts from now on: the soft
/// and the hard `RLIMIT_CORE` are set to 0, which is what `ulimit -c 0` does in a shell. A
/// hard limit of 0 cannot be raised again without privilege. Fails if the limit cannot be
/// set or does not read back as 0; callers must then not go on to handle key material.
#[cfg(unix)]
pub fn disable_core_dumps() -> std::io::Result<()> {
    use rustix::process::{Resource, Rlimit, getrlimit, setrlimit};
    let none = Rlimit {
        current: Some(0),
        maximum: Some(0),
    };
    setrlimit(Resource::Core, none)?;
    if getrlimit(Resource::Core) != none {
        return Err(std::io::Error::other(
            "the core dump limit did not take effect",
        ));
    }
    Ok(())
}

/// There is no worker for other platforms; refusing keeps the rule "no limit, no keys".
#[cfg(not(unix))]
pub fn disable_core_dumps() -> std::io::Result<()> {
    Err(std::io::Error::new(
        std::io::ErrorKind::Unsupported,
        "core dumps cannot be switched off on this platform",
    ))
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use rustix::process::{Resource, getrlimit};
    use std::process::Command;

    #[test]
    fn core_dumps_are_off_for_this_process_and_its_children() {
        disable_core_dumps().unwrap();
        let limit = getrlimit(Resource::Core);
        assert_eq!((limit.current, limit.maximum), (Some(0), Some(0)));
        // What a process started afterwards sees: the worker is started the same way.
        for which in ["-S", "-H"] {
            let seen = Command::new("sh")
                .args(["-c", &format!("ulimit {which} -c")])
                .output()
                .unwrap();
            assert_eq!(
                String::from_utf8_lossy(&seen.stdout).trim(),
                "0",
                "ulimit {which} -c"
            );
        }
        // The hard limit is 0, so the limit cannot be raised again.
        let raised = Command::new("sh")
            .args(["-c", "ulimit -c 1024 2>/dev/null; ulimit -c"])
            .output()
            .unwrap();
        assert_eq!(String::from_utf8_lossy(&raised.stdout).trim(), "0");
        // Calling it again is fine.
        disable_core_dumps().unwrap();
    }
}
