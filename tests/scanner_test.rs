use agentsec::backend::ClientBackend;
use agentsec::config::AppConfig;
use agentsec::scanner::scan_paths;
use std::fs;
use std::io::Write;
use std::path::PathBuf;
use std::process::{Command, Stdio};

const TEST_SECRET: &str = "super_secret_scan_test_token_98765";
const TEST_NS: &str = "repo:scan-test";

struct TempFixture {
    root: PathBuf,
    config_dir: PathBuf,
    workspace: PathBuf,
}

impl TempFixture {
    fn new(label: &str) -> Self {
        let root =
            std::env::temp_dir().join(format!("agentsec-scan-{}-{}", label, rand::random::<u64>()));
        let config_dir = root.join("config");
        let workspace = root.join("workspace");
        fs::create_dir_all(&config_dir).unwrap();
        fs::create_dir_all(&workspace).unwrap();
        Self {
            root,
            config_dir,
            workspace,
        }
    }

    fn bin(&self) -> Command {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_agentsec"));
        cmd.current_dir(&self.workspace)
            .arg("-D")
            .arg("-c")
            .arg(&self.config_dir);
        cmd
    }
}

impl Drop for TempFixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

async fn setup_direct_client(config_dir: PathBuf, seed_secret: bool) -> ClientBackend {
    let config = AppConfig::load(Some(config_dir), Some(0)).unwrap();
    let backend = ClientBackend::connect(&config, true, false).await.unwrap();
    if seed_secret {
        backend
            .set_secret(TEST_NS, "SCAN_TOKEN", TEST_SECRET, None, vec![], None)
            .await
            .unwrap();
    }
    backend
}

#[tokio::test]
async fn scan_paths_checks_only_selected_files() {
    let fx = TempFixture::new("selected");
    let client = setup_direct_client(fx.config_dir.clone(), true).await;

    let clean = fx.workspace.join("clean.rs");
    let leaky = fx.workspace.join("leaky.rs");
    fs::write(&clean, "fn main() {}\n").unwrap();
    fs::write(&leaky, format!("const K: &str = \"{}\";\n", TEST_SECRET)).unwrap();

    // Unselected leaking sibling file must not trigger a leak.
    let leaks = scan_paths(&client, TEST_NS, vec![clean.clone()])
        .await
        .unwrap();
    assert_eq!(leaks, 0);

    let leaks = scan_paths(&client, TEST_NS, vec![clean, leaky])
        .await
        .unwrap();
    assert_eq!(leaks, 1);
}

#[tokio::test]
async fn scan_paths_deduplicates_files_and_parent_dirs() {
    let fx = TempFixture::new("dedupe");
    let client = setup_direct_client(fx.config_dir.clone(), true).await;

    let leaky = fx.workspace.join("leaky.txt");
    fs::write(&leaky, format!("token={}\n", TEST_SECRET)).unwrap();

    let leaks = scan_paths(
        &client,
        TEST_NS,
        vec![leaky.clone(), leaky.clone(), fx.workspace.clone()],
    )
    .await
    .unwrap();
    assert_eq!(leaks, 1);
}

#[tokio::test]
async fn scan_paths_scans_explicit_file_inside_ignored_directory() {
    let fx = TempFixture::new("ignored-dir");
    let client = setup_direct_client(fx.config_dir.clone(), true).await;

    let dist_dir = fx.workspace.join("dist");
    fs::create_dir_all(&dist_dir).unwrap();
    let bundle = dist_dir.join("bundle.js");
    fs::write(&bundle, format!("const key = '{}';\n", TEST_SECRET)).unwrap();

    // Scanning the workspace root still skips dist/.
    let dir_leaks = scan_paths(&client, TEST_NS, vec![fx.workspace.clone()])
        .await
        .unwrap();
    assert_eq!(dir_leaks, 0);

    // Explicitly passing the file inside dist/ scans it directly.
    let file_leaks = scan_paths(&client, TEST_NS, vec![bundle]).await.unwrap();
    assert_eq!(file_leaks, 1);
}

#[tokio::test]
async fn scan_paths_validates_missing_targets_and_handles_empty_list() {
    let fx = TempFixture::new("validation");
    let empty_client = setup_direct_client(fx.config_dir.clone(), false).await;
    let missing = fx.workspace.join("does-not-exist.txt");

    // Empty namespace must still fail on a nonexistent explicit path.
    assert!(scan_paths(&empty_client, TEST_NS, vec![missing.clone()])
        .await
        .is_err());

    // Namespace with secrets must also fail on a nonexistent explicit path.
    empty_client
        .set_secret(TEST_NS, "SCAN_TOKEN", TEST_SECRET, None, vec![], None)
        .await
        .unwrap();
    assert!(scan_paths(&empty_client, TEST_NS, vec![missing])
        .await
        .is_err());

    // Empty explicit target list succeeds with 0 leaks.
    let leaks = scan_paths(&empty_client, TEST_NS, vec![]).await.unwrap();
    assert_eq!(leaks, 0);
}

#[test]
fn cli_scan_supports_positional_lists_and_files_from() {
    let fx = TempFixture::new("cli");

    let mut set_child = Command::new(env!("CARGO_BIN_EXE_agentsec"))
        .current_dir(&fx.workspace)
        .args(["-D", "-c"])
        .arg(&fx.config_dir)
        .args(["set", "-n", TEST_NS, "SCAN_TOKEN"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    set_child
        .stdin
        .as_mut()
        .unwrap()
        .write_all(TEST_SECRET.as_bytes())
        .unwrap();
    assert!(set_child.wait().unwrap().success());

    fs::write(fx.workspace.join("clean.txt"), "nothing sensitive here\n").unwrap();
    fs::write(fx.workspace.join("leak.txt"), format!("{}\n", TEST_SECRET)).unwrap();
    let spaced = "dir with spaces/my leak.txt";
    fs::create_dir_all(fx.workspace.join("dir with spaces")).unwrap();
    fs::write(fx.workspace.join(spaced), format!("val={}\n", TEST_SECRET)).unwrap();

    // Positional clean file -> exit 0 even though leak.txt exists in workspace.
    let out = fx
        .bin()
        .args(["scan", "-n", TEST_NS, "clean.txt"])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    // Positional file list including leak -> exit 1.
    let out = fx
        .bin()
        .args(["scan", "-n", TEST_NS, "clean.txt", "leak.txt"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1));

    // --files-from - with clean file -> exit 0.
    let mut child = Command::new(env!("CARGO_BIN_EXE_agentsec"))
        .current_dir(&fx.workspace)
        .args(["-D", "-c"])
        .arg(&fx.config_dir)
        .args(["scan", "-n", TEST_NS, "--files-from", "-"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .as_mut()
        .unwrap()
        .write_all(b"clean.txt\n")
        .unwrap();
    assert!(child.wait_with_output().unwrap().status.success());

    // --files-from - with leaking file -> exit 1.
    let mut child = Command::new(env!("CARGO_BIN_EXE_agentsec"))
        .current_dir(&fx.workspace)
        .args(["-D", "-c"])
        .arg(&fx.config_dir)
        .args(["scan", "-n", TEST_NS, "--files-from", "-"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .as_mut()
        .unwrap()
        .write_all(b"clean.txt\nleak.txt\n")
        .unwrap();
    assert_eq!(child.wait_with_output().unwrap().status.code(), Some(1));

    // Empty --files-from - must NOT fall back to scanning '.' (which contains leak.txt).
    let mut child = Command::new(env!("CARGO_BIN_EXE_agentsec"))
        .current_dir(&fx.workspace)
        .args(["-D", "-c"])
        .arg(&fx.config_dir)
        .args(["scan", "-n", TEST_NS, "--files-from", "-"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    drop(child.stdin.take());
    assert!(child.wait_with_output().unwrap().status.success());

    // --files-from - --null with spaces in path -> exit 1.
    let mut child = Command::new(env!("CARGO_BIN_EXE_agentsec"))
        .current_dir(&fx.workspace)
        .args(["-D", "-c"])
        .arg(&fx.config_dir)
        .args(["scan", "-n", TEST_NS, "--files-from", "-", "--null"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .as_mut()
        .unwrap()
        .write_all(format!("clean.txt\0{}\0", spaced).as_bytes())
        .unwrap();
    assert_eq!(child.wait_with_output().unwrap().status.code(), Some(1));

    // --files-from <list_file> -> exit 1.
    let list_file = fx.workspace.join("files.txt");
    fs::write(&list_file, format!("clean.txt\n{}\n", spaced)).unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_agentsec"))
        .current_dir(&fx.workspace)
        .args(["-D", "-c"])
        .arg(&fx.config_dir)
        .args(["scan", "-n", TEST_NS, "--files-from"])
        .arg(&list_file)
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1));

    // Missing explicit file -> non-zero exit with error message.
    let out = Command::new(env!("CARGO_BIN_EXE_agentsec"))
        .current_dir(&fx.workspace)
        .args(["-D", "-c"])
        .arg(&fx.config_dir)
        .args(["scan", "-n", TEST_NS, "missing-file.txt"])
        .output()
        .unwrap();
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("Cannot access scan target"),
        "unexpected stderr: {}",
        stderr
    );
}
