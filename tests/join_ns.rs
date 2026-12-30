use std::os::unix::io::AsRawFd;
use std::os::unix::process::CommandExt;
use std::process::{Child, Command, Stdio};

/// Kills and reaps the process on drop, so that no process is left behind if the test panics.
struct ProcessGuard(i32);
impl Drop for ProcessGuard {
    fn drop(&mut self) {
        unsafe {
            libc::kill(self.0, libc::SIGKILL);
            libc::waitpid(self.0, std::ptr::null_mut(), 0);
        }
    }
}

/// Run sleep in new IPC and UTS namespaces, and in a new session so that CRIU
/// can dump it without --shell-job.
fn spawn_in_new_namespaces() -> Child {
    unsafe {
        Command::new("sleep")
            .arg("1000")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .pre_exec(|| {
                if libc::setsid() < 0 || libc::unshare(libc::CLONE_NEWIPC | libc::CLONE_NEWUTS) != 0
                {
                    return Err(std::io::Error::last_os_error());
                }
                Ok(())
            })
            .spawn()
    }
    .unwrap_or_else(|e| panic!("spawn sleep failed: {:#?}", e))
}

/// Return the namespace of a process, for example `uts:[4026531838]`.
fn namespace_of(pid: i32, ns: &str) -> String {
    let path = format!("/proc/{}/ns/{}", pid, ns);
    std::fs::read_link(&path)
        .unwrap_or_else(|e| panic!("read_link {} failed: {:#?}", path, e))
        .to_string_lossy()
        .into_owned()
}

/// join_ns test: dump a process that has its own IPC and UTS namespaces, then
/// restore it into the namespaces of another process. Container runtimes rely
/// on this to restore a container into the namespaces of a pod.
/// Skipped unless root.
fn join_ns_test(criu_bin_path: &str) {
    if unsafe { libc::geteuid() } != 0 {
        println!("join_ns_test: skip (not root)");
        return;
    }

    println!("Running join_ns_test");

    let img_dir = "test/join_ns_images";
    if let Err(e) = std::fs::create_dir(img_dir) {
        if e.kind() != std::io::ErrorKind::AlreadyExists {
            panic!("create_dir {} failed: {:#?}", img_dir, e);
        }
    }
    let directory = std::fs::File::open(img_dir).unwrap();

    // The process whose namespaces are joined on restore.
    let target = ProcessGuard(spawn_in_new_namespaces().id() as i32);
    let target_ipc = namespace_of(target.0, "ipc");
    let target_uts = namespace_of(target.0, "uts");

    let dumped = ProcessGuard(spawn_in_new_namespaces().id() as i32);
    let pid = dumped.0;
    assert_ne!(namespace_of(pid, "ipc"), target_ipc);
    assert_ne!(namespace_of(pid, "uts"), target_uts);

    let mut criu = rust_criu::Criu::new_with_criu_path(criu_bin_path.to_string()).unwrap();
    criu.set_pid(pid);
    criu.set_images_dir_fd(directory.as_raw_fd());
    criu.set_log_file("dump.log".to_string());
    criu.set_log_level(4);
    println!("Dumping PID {}", pid);
    if let Err(e) = criu.dump() {
        panic!("join_ns dump failed: {:#?}", e);
    }
    // CRIU killed the process. Reap it, because the restore uses the same PID.
    drop(dumped);

    criu.set_images_dir_fd(directory.as_raw_fd());
    criu.set_log_file("restore.log".to_string());
    criu.set_log_level(4);
    criu.set_rst_sibling(true);
    for ns in ["ipc", "uts"] {
        criu.add_join_ns(
            ns.to_string(),
            format!("/proc/{}/ns/{}", target.0, ns),
            None,
        );
    }

    println!("Restoring into {} and {}", target_ipc, target_uts);
    if let Err(e) = criu.restore() {
        panic!("join_ns restore failed: {:#?}", e);
    }
    let restored = ProcessGuard(pid);

    assert_eq!(
        namespace_of(restored.0, "ipc"),
        target_ipc,
        "restored process is not in the IPC namespace set with add_join_ns"
    );
    assert_eq!(
        namespace_of(restored.0, "uts"),
        target_uts,
        "restored process is not in the UTS namespace set with add_join_ns"
    );
    println!("Verified: restored process is in the joined namespaces");

    println!("Cleaning up");
    if let Err(e) = std::fs::remove_dir_all(img_dir) {
        panic!("remove_dir_all {} failed: {:#?}", img_dir, e);
    }
}

#[test]
fn join_ns() {
    let criu_bin_path =
        std::env::var("CRIU_BINARY").expect("CRIU_BINARY must be set to run integration tests");
    join_ns_test(&criu_bin_path);
}
