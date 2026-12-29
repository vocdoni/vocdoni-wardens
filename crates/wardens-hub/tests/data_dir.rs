//! The hub data directory holds private delivery ciphertexts (SPEC.md "Secrets and backups"):
//! the hub creates it, or sets an existing one, to mode 0700 before its database opens, whatever
//! the umask, and refuses to start when it cannot.
mod common;

use std::os::unix::fs::PermissionsExt;
use std::path::Path;

use common::*;

/// Set in the child process, to the directory it starts its hubs in.
const CHILD: &str = "WARDENS_HUB_DATA_DIR_CHILD";

fn mode(p: &Path) -> u32 {
    std::fs::metadata(p).unwrap().permissions().mode() & 0o7777
}

/// The child: a hub on a new nested data dir and one on an existing 0755 dir, then a plain
/// `create_dir_all` under the same umask.
async fn child(root: &Path) {
    for dir in [root.join("new").join("data"), root.join("old")] {
        wardens_hub::run(hub_config(&dir, 1))
            .await
            .unwrap()
            .shutdown()
            .await;
    }
    std::fs::create_dir_all(root.join("plain")).unwrap();
}

#[tokio::test]
async fn the_data_dir_is_private_under_umask_022() {
    if let Some(root) = std::env::var_os(CHILD) {
        return child(Path::new(&root)).await;
    }
    let root = tmpdir("data_dir_umask");
    std::fs::create_dir(root.join("old")).unwrap();
    std::fs::set_permissions(root.join("old"), std::fs::Permissions::from_mode(0o755)).unwrap();
    let status = std::process::Command::new("sh")
        .args(["-c", r#"umask 022 && exec "$0" "$@""#])
        .arg(std::env::current_exe().unwrap())
        .args(["--exact", "the_data_dir_is_private_under_umask_022"])
        .args(["--test-threads=1", "--nocapture"])
        .env(CHILD, &root)
        .status()
        .unwrap();
    assert!(status.success(), "child: {status}");
    for dir in [
        root.join("new"),
        root.join("new").join("data"),
        root.join("old"),
    ] {
        assert_eq!(mode(&dir), 0o700, "{}", dir.display());
    }
    for dir in [root.join("new").join("data"), root.join("old")] {
        assert!(dir.join("hub.db").is_file(), "{}", dir.display());
    }
    // Kill counterpart: without the restriction the same umask leaves the directory 0755.
    assert_eq!(mode(&root.join("plain")), 0o755);
}

#[tokio::test]
async fn a_data_dir_that_cannot_be_made_private_is_refused() {
    let root = tmpdir("data_dir_refused");
    std::fs::write(root.join("file"), b"").unwrap();
    let Err(err) = wardens_hub::run(hub_config(&root.join("file").join("data"), 1)).await else {
        panic!("a hub started without a private data dir");
    };
    assert!(err.to_string().contains("private"), "{err}");
    assert!(!root.join("file").join("data").join("hub.db").exists());
}
