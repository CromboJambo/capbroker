//! Live smoke test against a running capbroker daemon (D8).
//!
//! Usage:
//!   cargo run -p capbroker-client --example live_smoke -- <socket-path> [agent-id]
//!
//! Without an agent id: pings system.status only. With one: also exercises
//! session.challenge (handshake initiation — no signing key needed).

use capbroker_client::CapbrokerClient;

fn main() {
    let mut args = std::env::args().skip(1);
    let socket = args
        .next()
        .expect("usage: live_smoke <socket-path> [agent-id]");
    let agent_id = args.next();

    let mut client = CapbrokerClient::connect(&socket).unwrap_or_else(|e| {
        eprintln!("connect {socket}: {e}");
        std::process::exit(1);
    });

    match client.system_status() {
        Ok(status) => println!(
            "status: version={} uptime={}s sessions={} ledger_seq={}",
            status.version, status.uptime_secs, status.sessions_active, status.ledger_seq
        ),
        Err(e) => {
            eprintln!("system.status failed: {e}");
            std::process::exit(1);
        }
    }

    if let Some(agent) = agent_id {
        match client.session_challenge(&agent) {
            Ok(challenge) => println!(
                "challenge for '{agent}': {}… expires {}",
                &challenge.challenge_hex[..16],
                challenge.expires_at
            ),
            Err(e) => {
                eprintln!("session.challenge failed: {e}");
                std::process::exit(1);
            }
        }
    }

    println!("SMOKE_OK");
}
