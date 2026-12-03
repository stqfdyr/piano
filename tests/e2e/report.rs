//! Playback reports: answered by the relay and written into the access log line.

use piano_e2e::client::{Proto, client, connect, read_head, stamp};
use piano_e2e::origin::Origin;
use piano_e2e::pki::Ca;
use piano_e2e::relay::{ACCESS_LOG, Relay, RelaySetup};
use piano_e2e::{ORIGIN_HOST, SITE_HOST};
use tokio::io::AsyncWriteExt;

struct World {
    ca: Ca,
    _origin: Origin,
    relay: Relay,
}

async fn world() -> World {
    let ca = Ca::new("piano e2e");
    let origin = Origin::start(&ca.leaf(&[ORIGIN_HOST])).await;
    let roots = [ca.cert_pem()];
    let relay = Relay::start(&RelaySetup::new(
        &ca.leaf(&[SITE_HOST]),
        &roots,
        origin.addr.port(),
    ));
    World {
        ca,
        _origin: origin,
        relay,
    }
}

impl World {
    async fn post(&self, proto: Proto, body: &str) -> reqwest::Response {
        let url = format!(
            "https://{SITE_HOST}:{}/__piano/report",
            self.relay.addr.port()
        );
        client(self.ca.cert_der(), SITE_HOST, self.relay.addr, proto)
            .post(url)
            .header("content-type", "application/json")
            .body(body.to_owned())
            .send()
            .await
            .unwrap()
    }
}

const STALL: &str = r#"{"v":1,"kind":"stall","rid":"6b10c8dd0000000d","item":"123","ms":6200,"pos":1234,"cause":"buffer","kbps":180,"flags":["gave_up"],"later":1}"#;

#[tokio::test]
async fn a_report_is_answered_here_and_logged() {
    let w = world().await;
    for proto in [Proto::H1, Proto::H2] {
        let res = w.post(proto, STALL).await;
        assert_eq!(res.status(), 204, "{proto:?}");
        let h = res.headers();
        assert!(h.get("content-length").is_none(), "{proto:?}: {h:?}");
        assert_eq!(
            h["strict-transport-security"],
            "max-age=31536000; includeSubDomains"
        );
        stamp(h);
    }
    let lines = w.relay.access_lines(ACCESS_LOG, 2).await;
    for l in &lines {
        assert_eq!(l["class"], "local");
        assert_eq!(l["status"], 204);
        assert!(l["up"].as_array().unwrap().is_empty(), "never relayed: {l}");
        assert_eq!(
            l["report"],
            serde_json::json!({"v":1,"kind":"stall","rid":"6b10c8dd0000000d","item":"123","ms":6200,
                "pos":1234,"cause":"buffer","kbps":180,"flags":["gave_up"]})
        );
    }
}

#[tokio::test]
async fn the_connection_stays_open_after_a_report() {
    let w = world().await;
    let c = client(w.ca.cert_der(), SITE_HOST, w.relay.addr, Proto::H1);
    let url = |p: &str| format!("https://{SITE_HOST}:{}{p}", w.relay.addr.port());
    let first = c
        .post(url("/__piano/report"))
        .body(STALL)
        .send()
        .await
        .unwrap();
    assert_eq!(first.status(), 204);
    let bad = c
        .post(url("/__piano/report"))
        .body("{}")
        .send()
        .await
        .unwrap();
    assert_eq!(bad.status(), 400);
    assert_eq!(c.get(url("/__info")).send().await.unwrap().status(), 200);
    let lines = w.relay.access_lines(ACCESS_LOG, 3).await;
    let cids: Vec<_> = lines.iter().map(|l| l["cid"].clone()).collect();
    assert!(
        cids.iter().all(|c| *c == cids[0]),
        "one connection: {cids:?}"
    );
    assert_eq!(lines[1]["report"], serde_json::Value::Null);
}

#[tokio::test]
async fn oversized_and_misdirected_reports_are_refused() {
    let w = world().await;
    let big = format!(
        r#"{{"v":1,"kind":"fail","rid":"6b10c8dd0000000d","why":"x","pad":"{}"}}"#,
        "x".repeat(2000)
    );
    for proto in [Proto::H1, Proto::H2] {
        assert_eq!(w.post(proto, &big).await.status(), 413, "{proto:?}");
    }
    let url = format!("https://{SITE_HOST}:{}/__piano/report", w.relay.addr.port());
    let get = client(w.ca.cert_der(), SITE_HOST, w.relay.addr, Proto::H2)
        .get(url)
        .send()
        .await
        .unwrap();
    assert_eq!(get.status(), 405);
    assert_eq!(get.headers()["allow"], "POST");
    // No declared length: refused once what arrived passes the limit.
    let mut io = connect(w.ca.cert_der(), SITE_HOST, w.relay.addr, Proto::H1).await;
    let chunk = "x".repeat(600);
    let req = format!(
        "POST /__piano/report HTTP/1.1\r\nhost: {SITE_HOST}\r\ntransfer-encoding: chunked\r\n\r\n\
         {n:x}\r\n{chunk}\r\n{n:x}\r\n{chunk}\r\n0\r\n\r\n",
        n = chunk.len()
    );
    io.write_all(req.as_bytes()).await.unwrap();
    let head = read_head(&mut io).await;
    assert!(
        head.starts_with("HTTP/1.1 413"),
        "{head}\n{:?}",
        w.relay
            .access_lines(ACCESS_LOG, 4)
            .await
            .last()
            .map(|l| l["err"].clone())
    );
    let lines = w.relay.access_lines(ACCESS_LOG, 4).await;
    assert!(
        lines
            .iter()
            .all(|l| l["report"].is_null() && l["up"].as_array().unwrap().is_empty())
    );
}
