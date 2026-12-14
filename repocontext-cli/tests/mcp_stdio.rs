use std::fs;

use assert_cmd::Command;
use serde_json::{Value, json};

fn request(id: u64, method: &str, params: Value) -> String {
    json!({ "jsonrpc": "2.0", "id": id, "method": method, "params": params }).to_string()
}

#[test]
fn mcp_stdio_handshake_lists_tools_and_exposes_opaque_roots() {
    let repo = tempfile::tempdir().unwrap();
    fs::write(repo.path().join("main.rs"), "fn main() {}\n").unwrap();

    let input = [
        request(
            1,
            "initialize",
            json!({
                "protocolVersion": "2024-11-05",
                "capabilities": {},
                "clientInfo": { "name": "repocontext-e2e", "version": "1.0" }
            }),
        ),
        json!({ "jsonrpc": "2.0", "method": "notifications/initialized", "params": {} })
            .to_string(),
        request(2, "tools/list", json!({})),
        request(
            3,
            "tools/call",
            json!({ "name": "list_roots", "arguments": {} }),
        ),
    ]
    .join("\n")
        + "\n";

    let assert = Command::cargo_bin("repocontext")
        .unwrap()
        .args(["mcp", "--allow-root"])
        .arg(repo.path())
        .write_stdin(input)
        .assert()
        .success();
    let output = assert.get_output();
    let stdout = String::from_utf8(output.stdout.clone()).unwrap();
    let responses: Vec<Value> = stdout
        .lines()
        .filter(|line| !line.trim().is_empty())
        .map(|line| {
            serde_json::from_str(line)
                .unwrap_or_else(|err| panic!("non JSON-RPC stdout line ({err}): {line}"))
        })
        .collect();

    let init = responses
        .iter()
        .find(|value| value["id"] == 1)
        .expect("initialize response");
    assert_eq!(init["result"]["serverInfo"]["name"], "repocontext");

    let tools = responses
        .iter()
        .find(|value| value["id"] == 2)
        .expect("tools/list response");
    let names: Vec<&str> = tools["result"]["tools"]
        .as_array()
        .expect("tools array")
        .iter()
        .filter_map(|tool| tool["name"].as_str())
        .collect();
    for expected in [
        "pack_repository",
        "list_roots",
        "read_filtered_file",
        "read_files",
        "search_repository",
    ] {
        assert!(names.contains(&expected), "missing MCP tool {expected}");
    }

    let roots = responses
        .iter()
        .find(|value| value["id"] == 3)
        .expect("list_roots response");
    assert_eq!(roots["result"]["isError"], false);
    let root = &roots["result"]["structuredContent"]["roots"][0];
    let root_id = root["root_id"].as_str().expect("opaque root_id");
    assert!(!root_id.is_empty());
    assert!(root.get("path").is_none(), "root path must not be exposed");

    let serialized = serde_json::to_string(roots).unwrap();
    let absolute = repo.path().to_string_lossy().into_owned();
    assert!(
        !serialized.contains(&absolute),
        "absolute root leaked to MCP client: {serialized}"
    );
}
