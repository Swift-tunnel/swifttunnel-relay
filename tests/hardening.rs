//! Local-only end-to-end integration tests for control frames, replay
//! rejection, public `/health` mio HTTP server, and v1/v2 parity.
mod common;

use common::{api, authenticated_client, hello, ping, start};
use ring::signature::Ed25519KeyPair;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::time::Duration;

fn raw_http(port: u16, req: &str) -> String {
    let mut stream = TcpStream::connect_timeout(
        &format!("127.0.0.1:{port}").parse().unwrap(),
        Duration::from_secs(1),
    )
    .unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    stream.write_all(req.as_bytes()).unwrap();
    let mut out = String::new();
    let _ = stream.read_to_string(&mut out);
    out
}

#[test]
fn both_datapaths_have_identical_control_plane_and_health_behavior() {
    let key = Ed25519KeyPair::from_seed_unchecked(&[13; 32]).unwrap();

    for datapath in ["v1", "v2"] {
        let health_port = TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        let health_port_str = health_port.to_string();

        let (_relay, port, stats_port) = start(
            datapath,
            &key,
            &[("RELAY_HEALTH_PORT", health_port_str.as_str())],
        );

        // 1. Public /health served by single-thread mio HTTP server.
        let health = raw_http(health_port, "GET /health?t=99 HTTP/1.1\r\nHost: x\r\n\r\n");
        assert!(health.contains("HTTP/1.1 200 OK"), "{datapath}: {health}");
        assert!(health.contains("\"status\":\"ok\""), "{datapath}: {health}");
        assert!(
            raw_http(health_port, "GET /healthcheck HTTP/1.1\r\n\r\n")
                .contains("HTTP/1.1 404 Not Found"),
            "{datapath}"
        );
        assert!(
            raw_http(health_port, "POST /health HTTP/1.1\r\n\r\n")
                .contains("HTTP/1.1 405 Method Not Allowed"),
            "{datapath}"
        );

        // 2. Authenticate session 1, then verify replaying the exact same ticket returns status 7.
        let client = authenticated_client(port, &key);
        client.send_to(&hello(&key), ("127.0.0.1", port)).unwrap();
        let mut ack = [0u8; 64];
        let n = client.recv(&mut ack).expect("replay ack");
        assert_eq!(n, 10, "{datapath}");
        assert_eq!(ack[8], 0xa2, "{datapath}");
        assert_eq!(ack[9], 7, "{datapath}: expected replay status 7");

        // 3. Ping/pong (`0xA3` -> `0xA4`).
        client.send_to(&ping(), ("127.0.0.1", port)).unwrap();
        let mut pong = [0u8; 64];
        let n = client.recv(&mut pong).expect("pong");
        assert_eq!(n, 29, "{datapath}");
        assert_eq!(pong[8], 0xa4, "{datapath}");

        // 4. RTT report (`0xA5`) updates `/v1/connections`.
        let mut rtt_frame = 1u64.to_be_bytes().to_vec();
        rtt_frame.push(0xa5);
        rtt_frame.extend_from_slice(&12_345u32.to_be_bytes());
        client.send_to(&rtt_frame, ("127.0.0.1", port)).unwrap();

        // 5. Resolve request (`0xA6`) with 0 allowed hosts returns immediate `0xA7` (offline-safe).
        let mut resolve_req = 1u64.to_be_bytes().to_vec();
        resolve_req.push(0xa6);
        resolve_req.extend_from_slice(&0x4242u16.to_be_bytes()); // request_id
        resolve_req.push(1); // 1 host (non-Roblox -> filtered out -> 0 answers)
        let host = b"example.invalid";
        resolve_req.push(host.len() as u8);
        resolve_req.extend_from_slice(host);
        client.send_to(&resolve_req, ("127.0.0.1", port)).unwrap();

        let mut resolve_resp = [0u8; 128];
        let n = client.recv(&mut resolve_resp).expect("resolve response");
        assert_eq!(n, 12, "{datapath}");
        assert_eq!(resolve_resp[8], 0xa7, "{datapath}");
        assert_eq!(
            u16::from_be_bytes([resolve_resp[9], resolve_resp[10]]),
            0x4242,
            "{datapath}"
        );
        assert_eq!(resolve_resp[11], 0, "{datapath}");

        // Verify RTT report arrived in the cached /v1/connections snapshot.
        let mut rtt_seen = serde_json::Value::Null;
        for _ in 0..100 {
            let conns = api(stats_port, "/v1/connections").unwrap();
            if let Some(first) = conns["connections"].as_array().and_then(|a| a.first()) {
                if first["rtt_us"] == 12_345 {
                    rtt_seen = first["rtt_us"].clone();
                    break;
                }
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        assert_eq!(rtt_seen, 12_345, "{datapath}: rtt_us not recorded");
    }
}
