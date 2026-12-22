//! `--json` must answer with JSON on every path, driven against a fake daemon.
#![cfg(all(target_os = "linux", feature = "desktop"))]

use std::os::unix::fs::PermissionsExt;

use ray_proto::ipc::{self, IpcMessage};
use tokio::net::UnixListener;
use tokio::process::Command;

/// Run `ray <args> --json` against a daemon that answers each request with
/// `reply`, and parse what it printed.
async fn json_output(args: &[&str], reply: fn(IpcMessage) -> IpcMessage) -> serde_json::Value {
    let directory = tempfile::tempdir().unwrap();
    let runtime = directory.path().join("run");
    std::fs::create_dir(&runtime).unwrap();
    std::fs::set_permissions(&runtime, std::fs::Permissions::from_mode(0o700)).unwrap();
    let listener = UnixListener::bind(runtime.join("rayfish.sock")).unwrap();
    let daemon = tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let mut framed = ipc::framed(stream);
            while let Ok(request) = ipc::recv(&mut framed).await {
                ipc::send(&mut framed, reply(request)).await.unwrap();
            }
        }
    });
    let out = Command::new(env!("CARGO_BIN_EXE_ray"))
        .env("RAYFISH_ROOTLESS_DIR", directory.path())
        .env_remove("RAYFISH_CONFIG_DIR")
        .arg("--rootless")
        .args(args)
        .arg("--json")
        .kill_on_drop(true)
        .output()
        .await
        .unwrap();
    daemon.abort();
    serde_json::from_slice(&out.stdout).unwrap_or_else(|error| {
        panic!(
            "{args:?}: {error}: stdout {:?}, stderr {:?}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        )
    })
}

fn joined(_: IpcMessage) -> IpcMessage {
    IpcMessage::Joined {
        name: "mesh".into(),
        my_ipv6: "200::1".parse().unwrap(),
    }
}

#[tokio::test]
async fn exit_node_none_with_nothing_to_clear() {
    let value = json_output(&["exit-node", "none"], |_| IpcMessage::ExitNodeState {
        networks: Vec::new(),
    })
    .await;
    assert_eq!(value["message"], "no exit node in use");
}

#[tokio::test]
async fn connect_that_joins_at_once() {
    let value = json_output(&["connect", "abc123"], joined).await;
    assert_eq!(value["network"], "mesh");
    assert_eq!(value["ipv6"], "200::1");
}

#[tokio::test]
async fn accepted_invitation() {
    let value = json_output(&["invitations", "accept", "abc123"], joined).await;
    assert_eq!(value["network"], "mesh");
}
