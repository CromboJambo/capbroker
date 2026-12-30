//! Threaded mock-daemon integration tests (D8): canned JSON-RPC responses
//! over a real Unix socket, exercising envelope parsing and error mapping
//! without the real broker.

use std::io::{BufRead, BufReader, Write};
use std::os::unix::net::UnixListener;
use std::path::Path;
use std::sync::mpsc;
use std::time::Duration;

use capbroker_client::*;
use serde_json::json;

fn spawn_mock(socket_path: &Path, responses: Vec<String>) -> mpsc::Receiver<()> {
    let path = socket_path.to_path_buf();
    let wait_path = path.clone();
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        let _ = std::fs::remove_file(&path);
        let listener = UnixListener::bind(&path).unwrap();
        if let Ok((mut stream, _)) = listener.accept() {
            let mut reader = BufReader::new(stream.try_clone().unwrap());
            for response in responses {
                let mut line = String::new();
                if reader.read_line(&mut line).unwrap_or(0) == 0 {
                    break;
                }
                assert!(
                    serde_json::from_str::<serde_json::Value>(line.trim()).is_ok(),
                    "mock received a non-JSON request line"
                );
                stream.write_all(response.as_bytes()).unwrap();
                stream.flush().unwrap();
            }
        }
        let _ = tx.send(());
    });
    // Wait for the socket to appear.
    for _ in 0..100 {
        if wait_path.exists() {
            break;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    rx
}

fn ok_envelope(id: u64, result: serde_json::Value) -> String {
    let mut s = serde_json::to_string(&json!({
        "jsonrpc": "2.0", "id": id, "result": result
    }))
    .unwrap();
    s.push('\n');
    s
}

fn err_envelope(id: u64, code: i32, message: &str) -> String {
    let mut s = serde_json::to_string(&json!({
        "jsonrpc": "2.0", "id": id, "error": { "code": code, "message": message }
    }))
    .unwrap();
    s.push('\n');
    s
}

#[test]
fn typed_calls_parse_and_round_trip() {
    let dir = tempfile::tempdir().unwrap();
    let socket = dir.path().join("mock.sock");
    let responses = vec![
        ok_envelope(
            1,
            json!({
                "version": "0.1.0",
                "uptime_secs": 42,
                "sessions_active": 1,
                "ledger_seq": 7,
            }),
        ),
        ok_envelope(
            2,
            json!({
                "challenge_hex": "ab".repeat(32),
                "expires_at": "2026-12-30T00:01:00+00:00",
            }),
        ),
        ok_envelope(
            3,
            json!({
                "session_token": "tok-abc",
                "session_id": "11111111-2222-3333-4444-555555555555",
                "expires_at": "2026-12-30T01:00:00+00:00",
            }),
        ),
    ];
    let done = spawn_mock(&socket, responses);

    let mut client = CapbrokerClient::connect(&socket).unwrap();
    let status = client.system_status().unwrap();
    assert_eq!(status.version, "0.1.0");
    assert_eq!(status.uptime_secs, 42);
    assert_eq!(status.ledger_seq, 7);

    let challenge = client.session_challenge("agent-1").unwrap();
    assert_eq!(challenge.challenge_hex.len(), 64);

    let session = client.session_open("agent-1", "deadbeef", None).unwrap();
    assert_eq!(session.session_token, "tok-abc");

    drop(client);
    done.recv_timeout(Duration::from_secs(5)).unwrap();
}

#[test]
fn rpc_errors_map_to_client_error() {
    let dir = tempfile::tempdir().unwrap();
    let socket = dir.path().join("mock.sock");
    let responses = vec![
        err_envelope(
            1,
            CODE_SESSION_INVALID,
            "session not found, expired, or revoked",
        ),
        err_envelope(2, -32601, "unknown method: bogus.method"),
        err_envelope(3, CODE_PEER_MISMATCH, "peer credential binding failed"),
    ];
    let done = spawn_mock(&socket, responses);

    let mut client = CapbrokerClient::connect(&socket).unwrap();

    let err = client.raw_call("capability.invoke", json!({})).unwrap_err();
    match err {
        ClientError::Rpc { code, message } => {
            assert_eq!(code, CODE_SESSION_INVALID);
            assert!(message.contains("session not found"));
        }
        other => panic!("expected Rpc error, got {other:?}"),
    }

    let err = client.raw_call("bogus.method", json!({})).unwrap_err();
    assert_eq!(err.code(), Some(-32601));

    let err = client.raw_call("capability.invoke", json!({})).unwrap_err();
    assert_eq!(err.code(), Some(CODE_PEER_MISMATCH));

    drop(client);
    done.recv_timeout(Duration::from_secs(5)).unwrap();
}

#[test]
fn declare_denied_result_parses_without_capability_id() {
    let dir = tempfile::tempdir().unwrap();
    let socket = dir.path().join("mock.sock");
    // Denied declares omit capability_id entirely (skip_serializing_if).
    let responses = vec![ok_envelope(
        1,
        json!({ "status": "denied", "reason": "input schema violation" }),
    )];
    let done = spawn_mock(&socket, responses);

    let mut client = CapbrokerClient::connect(&socket).unwrap();
    let decl = client
        .capability_declare(
            "tok",
            &OpId::VaultProve {
                secret_name: "x".into(),
            },
            None,
            None,
            None,
        )
        .unwrap();
    assert_eq!(decl.status, "denied");
    assert!(decl.capability_id.is_none());
    assert_eq!(decl.reason.as_deref(), Some("input schema violation"));

    drop(client);
    done.recv_timeout(Duration::from_secs(5)).unwrap();
}

#[test]
fn malformed_response_is_bad_envelope_not_panic() {
    let dir = tempfile::tempdir().unwrap();
    let socket = dir.path().join("mock.sock");
    let responses = vec![String::from("this is not json\n")];
    let done = spawn_mock(&socket, responses);

    let mut client = CapbrokerClient::connect(&socket).unwrap();
    let err = client.raw_call("system.status", json!({})).unwrap_err();
    assert!(matches!(err, ClientError::Json(_)), "got {err:?}");

    drop(client);
    let _ = done.recv_timeout(Duration::from_secs(5));
}
