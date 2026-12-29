//! `ray v4-bridge` only reads the bridge's state and never changes it.
//!
//! `ray v4-bridge`: what the IPv4 listener bridge is doing (see
//! `crate::v4bridge`). It is turned on and off with `ray config set v4-bridge`.

use crate::*;

#[derive(serde::Serialize)]
#[serde(transparent)]
struct V4BridgeOutput<'a>(&'a ipc::V4BridgeView);

pub(crate) async fn ipc_v4_bridge() -> Result<()> {
    match ipc_request(ipc::IpcMessage::V4BridgeShow).await? {
        ipc::IpcMessage::V4BridgeState(view) => printout(&V4BridgeOutput(&view)),
        other => fail_reply("v4-bridge", other),
    }
}

impl DisplayOut for V4BridgeOutput<'_> {
    fn print_human(&self) {
        print!("{}", render(self.0));
    }
}

fn render(view: &ipc::V4BridgeView) -> String {
    let state = match (view.enabled, view.running) {
        (true, true) => "on, running",
        (true, false) => "on, not running",
        (false, true) => "off, still running",
        (false, false) => "off",
    };
    let (source, ports) = if view.in_app_helper {
        let unknown = "unknown (the Rayfish app's helper runs the bridge)".to_string();
        (unknown.clone(), unknown)
    } else {
        let source = view
            .host_v4
            .map_or_else(|| "none".to_string(), |addr| addr.to_string());
        let ports = match view.ports.as_slice() {
            [] => "none".to_string(),
            ports => ports
                .iter()
                .map(u16::to_string)
                .collect::<Vec<_>>()
                .join(", "),
        };
        (source, ports)
    };
    format!("v4-bridge: {state}\nsource ip: {source}\nports:     {ports}\n")
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    fn view() -> ipc::V4BridgeView {
        ipc::V4BridgeView {
            enabled: true,
            running: true,
            host_v4: Some(Ipv4Addr::new(192, 168, 1, 10)),
            ports: vec![80, 5432],
            in_app_helper: false,
        }
    }

    #[test]
    fn a_running_bridge_shows_its_source_address_and_ports() {
        assert_eq!(
            render(&view()),
            "v4-bridge: on, running\nsource ip: 192.168.1.10\nports:     80, 5432\n"
        );
    }

    #[test]
    fn a_stopped_bridge_shows_none() {
        let view = ipc::V4BridgeView {
            running: false,
            host_v4: None,
            ports: Vec::new(),
            ..view()
        };
        assert_eq!(
            render(&view),
            "v4-bridge: on, not running\nsource ip: none\nports:     none\n"
        );
    }

    #[test]
    fn json_keeps_the_ipc_field_names() {
        let json = serde_json::to_value(V4BridgeOutput(&view())).expect("serialize");
        assert_eq!(
            json,
            serde_json::json!({
                "enabled": true,
                "running": true,
                "host_v4": "192.168.1.10",
                "ports": [80, 5432],
                "in_app_helper": false,
            })
        );
        let none = ipc::V4BridgeView {
            host_v4: None,
            ..view()
        };
        let json = serde_json::to_value(V4BridgeOutput(&none)).expect("serialize");
        assert_eq!(json["host_v4"], serde_json::Value::Null);
    }
}
