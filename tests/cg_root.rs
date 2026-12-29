use std::os::unix::io::AsRawFd;
use std::os::unix::process::CommandExt;
use std::path::Path;

const CGROUP_ROOT: &str = "/sys/fs/cgroup";

/// Return the cgroup v2 path of a process.
fn cgroup_of(pid: i32) -> String {
    let cgroups = std::fs::read_to_string(format!("/proc/{}/cgroup", pid)).unwrap();
    cgroups
        .lines()
        .find_map(|line| line.strip_prefix("0::"))
        .unwrap_or_else(|| panic!("PID {} has no cgroup v2: {}", pid, cgroups))
        .to_string()
}

fn kill_and_reap(pid: i32) {
    unsafe {
        libc::kill(pid, libc::SIGKILL);
        libc::waitpid(pid, std::ptr::null_mut(), 0);
    }
}

/// cg_root test: dump a process, then restore it with another cgroup as the
/// cg_root, and check that it is in that cgroup and not in the one from the
/// image. Container runtimes rely on this to restore a container into a
/// different cgroup.
/// Skipped unless root and on a cgroup v2 host.
fn cg_root_test(criu_bin_path: &str) {
    if unsafe { libc::geteuid() } != 0 {
        println!("cg_root_test: skip (not root)");
        return;
    }
    if !Path::new(CGROUP_ROOT).join("cgroup.controllers").exists() {
        println!("cg_root_test: skip (no cgroup v2)");
        return;
    }

    println!("Running cg_root_test");

    let img_dir = "test/cg_root_images";
    if let Err(e) = std::fs::create_dir(img_dir) {
        if e.kind() != std::io::ErrorKind::AlreadyExists {
            panic!("create_dir {} failed: {:#?}", img_dir, e);
        }
    }

    let old_cgroup = format!("/rust-criu-cg-root-{}-old", std::process::id());
    let new_cgroup = format!("/rust-criu-cg-root-{}-new", std::process::id());
    let old_dir = format!("{}{}", CGROUP_ROOT, old_cgroup);
    let new_dir = format!("{}{}", CGROUP_ROOT, new_cgroup);

    // Run it in a new session so that CRIU can dump it without --shell-job.
    let mut child = unsafe {
        std::process::Command::new("sleep")
            .arg("1000")
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .pre_exec(|| {
                if libc::setsid() < 0 {
                    return Err(std::io::Error::last_os_error());
                }
                Ok(())
            })
            .spawn()
    }
    .unwrap_or_else(|e| panic!("spawn sleep failed: {:#?}", e));
    let pid = child.id() as i32;

    if let Err(e) = std::fs::create_dir(&old_dir)
        .and_then(|_| std::fs::write(format!("{}/cgroup.procs", old_dir), pid.to_string()))
    {
        kill_and_reap(pid);
        let _ = std::fs::remove_dir(&old_dir);
        panic!("moving PID {} to {} failed: {:#?}", pid, old_dir, e);
    }

    let directory = std::fs::File::open(img_dir).unwrap();
    let mut criu = rust_criu::Criu::new_with_criu_path(criu_bin_path.to_string()).unwrap();
    criu.set_pid(pid);
    criu.set_images_dir_fd(directory.as_raw_fd());
    criu.set_log_file("dump.log".to_string());
    criu.set_log_level(4);
    criu.set_manage_cgroups(true);
    criu.cgroups_mode(rust_criu::CgMode::SOFT);

    println!("Dumping PID {} in cgroup {}", pid, old_cgroup);
    if let Err(e) = criu.dump() {
        kill_and_reap(pid);
        let _ = std::fs::remove_dir(&old_dir);
        panic!("cg_root dump failed: {:#?}", e);
    }
    let _ = child.wait();
    std::fs::remove_dir(&old_dir)
        .unwrap_or_else(|e| panic!("remove_dir {} failed: {:#?}", old_dir, e));

    criu.set_images_dir_fd(directory.as_raw_fd());
    criu.set_log_file("restore.log".to_string());
    criu.set_log_level(4);
    criu.set_rst_sibling(true);
    criu.set_manage_cgroups(true);
    criu.cgroups_mode(rust_criu::CgMode::SOFT);
    // The name of the cgroup v2 controller is empty.
    criu.add_cg_root(Some(String::new()), new_cgroup.clone());

    println!("Restoring into cgroup {}", new_cgroup);
    if let Err(e) = criu.restore() {
        let _ = std::fs::remove_dir(&old_dir);
        let _ = std::fs::remove_dir(&new_dir);
        panic!("cg_root restore failed: {:#?}", e);
    }

    let restored_cgroup = cgroup_of(pid);
    let old_exists = Path::new(&old_dir).exists();

    println!("Cleaning up");
    kill_and_reap(pid);
    let _ = std::fs::remove_dir(&old_dir);
    let _ = std::fs::remove_dir(&new_dir);

    assert_eq!(
        restored_cgroup, new_cgroup,
        "restored process is not in the cgroup set with add_cg_root"
    );
    assert!(!old_exists, "CRIU recreated the cgroup from the image");
    println!("Verified: restored process is in {}", restored_cgroup);

    if let Err(e) = std::fs::remove_dir_all(img_dir) {
        panic!("remove_dir_all {} failed: {:#?}", img_dir, e);
    }
}

#[test]
fn cg_root() {
    let criu_bin_path =
        std::env::var("CRIU_BINARY").expect("CRIU_BINARY must be set to run integration tests");
    cg_root_test(&criu_bin_path);
}
