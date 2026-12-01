//! Upstream attempts repeated before the response starts: only when no upstream answered.

use piano_e2e::client::{Proto, client};
use piano_e2e::origin::{Origin, PROBE_PASSWORD, PROBE_USER};
use piano_e2e::pki::Ca;
use piano_e2e::relay::{ACCESS_LOG, Relay, RelaySetup};
use piano_e2e::{ORIGIN_HOST, SITE_HOST};
use std::net::IpAddr;

struct World {
    ca: Ca,
    _origin: Origin,
    relay: Relay,
}

/// The origin listens on 127.0.0.1 only; the relay resolves its name to `ips`.
async fn world(ips: &[IpAddr]) -> World {
    let ca = Ca::new("piano e2e");
    let origin = Origin::start(&ca.leaf(&[ORIGIN_HOST])).await;
    let roots = [ca.cert_pem()];
    let relay = Relay::start(&RelaySetup {
        origin_ips: ips,
        ..RelaySetup::new(&ca.leaf(&[SITE_HOST]), &roots, origin.addr.port())
    });
    World {
        ca,
        _origin: origin,
        relay,
    }
}

impl World {
    async fn send(&self, proto: Proto, method: &str, path: &str) -> (u16, String) {
        let url = format!("https://{SITE_HOST}:{}{path}", self.relay.addr.port());
        let res = client(self.ca.cert_der(), SITE_HOST, self.relay.addr, proto)
            .request(method.parse().unwrap(), url)
            .send()
            .await
            .unwrap();
        (res.status().as_u16(), res.text().await.unwrap())
    }
}

fn ip(last: u8) -> IpAddr {
    IpAddr::from([127, 0, 0, last])
}

/// A pooled connection the upstream resets before answering is retried on a new one,
/// except for a request that is not idempotent: the upstream may have acted on it.
#[tokio::test]
async fn only_idempotent_requests_are_retried_after_a_pooled_connection_resets() {
    let ca = Ca::new("piano e2e");
    let origin = Origin::start(&ca.leaf(&[ORIGIN_HOST])).await;
    let roots = [ca.cert_pem()];
    let relay = Relay::start(&RelaySetup {
        site_toml: "h2 = false",
        ..RelaySetup::new(&ca.leaf(&[SITE_HOST]), &roots, origin.addr.port())
    });
    let w = World {
        ca,
        _origin: origin,
        relay,
    };
    // The retry lands on a new connection, which the origin resets too.
    for (i, (method, key, tries)) in [("GET", "get", 2), ("POST", "post", 1)]
        .into_iter()
        .enumerate()
    {
        // Leaves a connection in the pool for the next request.
        assert_eq!(w.send(Proto::H1, "GET", "/__info").await.0, 200);
        let (status, _) = w.send(Proto::H1, method, &format!("/__drop/{key}")).await;
        assert_eq!(status, 502, "{method}");
        assert_eq!(w._origin.dropped(key), tries, "{method}");
        let l = &w.relay.access_lines(ACCESS_LOG, 2 * i + 2).await[2 * i + 1];
        let reused: Vec<_> = l["up"]
            .as_array()
            .unwrap()
            .iter()
            .map(|u| u["reused"].clone())
            .collect();
        let want = if tries == 2 {
            vec![true, false]
        } else {
            vec![true]
        };
        assert_eq!(reused, want, "{l}");
        assert_eq!(l["end"], "upstream_closed", "{l}");
    }
}

/// A certificate the relay does not trust fails the same way on every address of the
/// host, so the next address is not tried.
#[tokio::test]
async fn an_untrusted_certificate_is_not_retried_on_another_address() {
    let ca = Ca::new("piano e2e");
    let origin = Origin::start(&ca.leaf(&[ORIGIN_HOST])).await;
    // Nothing listens on 127.0.0.2.
    let relay = Relay::start(&RelaySetup {
        origin_ips: &[ip(1), ip(2)],
        ..RelaySetup::new(&ca.leaf(&[SITE_HOST]), &[], origin.addr.port())
    });
    let w = World {
        ca,
        _origin: origin,
        relay,
    };
    assert_eq!(w.send(Proto::H1, "GET", "/__info").await.0, 502);
    let l = &w.relay.access_lines(ACCESS_LOG, 1).await[0];
    assert_eq!(l["up"].as_array().unwrap().len(), 1, "{l}");
    assert_eq!(w._origin.requests(), 0);
}

#[tokio::test]
async fn upstream_error_statuses_are_passed_on_without_retrying() {
    let w = world(&[]).await;
    for proto in [Proto::H1, Proto::H2] {
        for code in [500, 502, 503, 504] {
            let path = format!("/__seq/{proto:?}-{code}/{code},200");
            assert_eq!(w.send(proto, "GET", &path).await, (code, "1".into()));
        }
    }
}

#[tokio::test]
async fn refused_connection_moves_to_the_next_address() {
    // Nothing listens on 127.0.0.2 or 127.0.0.3.
    let w = world(&[ip(2), ip(3), ip(1)]).await;
    for i in 1..=3 {
        let path = format!("/__seq/next-{i}/200");
        assert_eq!(w.send(Proto::H1, "GET", &path).await, (200, "1".into()));
    }
    let l = &w.relay.access_lines(ACCESS_LOG, 1).await[0];
    let port = w._origin.addr.port();
    let up: Vec<(String, Option<&str>, Option<u64>)> = l["up"]
        .as_array()
        .unwrap()
        .iter()
        .map(|a| {
            let addr = a["addr"].as_str().unwrap().to_owned();
            (addr, a["error"].as_str(), a["status"].as_u64())
        })
        .collect();
    let want = [
        (format!("127.0.0.2:{port}"), Some("ConnectRefused"), None),
        (format!("127.0.0.3:{port}"), Some("ConnectRefused"), None),
        (format!("127.0.0.1:{port}"), None, Some(200)),
    ];
    assert_eq!(up, want, "{l}");
    assert_eq!(l["end"], "ok", "{l}");
}

#[tokio::test]
async fn connection_retries_are_bounded_and_the_working_address_is_kept() {
    let w = world(&[ip(2), ip(3), ip(4), ip(1)]).await;
    // Two retries reach 127.0.0.4 at most; the request fails, but the next one
    // starts from 127.0.0.1 and so does every one after it.
    let (code, _) = w.send(Proto::H1, "GET", "/__seq/bounded-0/200").await;
    assert_eq!(code, 502);
    let l = &w.relay.access_lines(ACCESS_LOG, 1).await[0];
    assert_eq!(l["end"], "connect_failed", "{l}");
    assert_eq!(l["status"], 502, "{l}");
    assert_eq!(l["up"].as_array().unwrap().len(), 3, "{l}");
    for i in 1..=3 {
        let path = format!("/__seq/bounded-{i}/200");
        assert_eq!(w.send(Proto::H2, "GET", &path).await, (200, "1".into()));
    }
}

#[tokio::test]
async fn an_address_that_failed_is_not_tried_again_for_the_same_request() {
    let w = world(&[ip(2), ip(3)]).await;
    let (code, _) = w.send(Proto::H1, "GET", "/__seq/twice/200").await;
    assert_eq!(code, 502);
    let l = &w.relay.access_lines(ACCESS_LOG, 1).await[0];
    let port = w._origin.addr.port();
    let addrs: Vec<&str> = l["up"]
        .as_array()
        .unwrap()
        .iter()
        .map(|a| a["addr"].as_str().unwrap())
        .collect();
    assert_eq!(
        addrs,
        [format!("127.0.0.2:{port}"), format!("127.0.0.3:{port}")],
        "{l}"
    );
}

#[tokio::test]
async fn image_fetches_move_to_the_next_address() {
    let w = world(&[ip(2), ip(3), ip(1)]).await;
    assert_eq!(
        w.send(Proto::H1, "GET", "/Items/n1/Images/Primary").await,
        (200, "image n1".into())
    );
    let l = &w.relay.access_lines(ACCESS_LOG, 1).await[0];
    assert_eq!(l["cache"], "fetched");
    assert_eq!(l["up"].as_array().unwrap().len(), 3, "{l}");
}

#[tokio::test]
async fn post_is_retried_after_a_refused_connection() {
    let w = world(&[ip(2), ip(1)]).await;
    assert_eq!(
        w.send(Proto::H1, "POST", "/__seq/post-connect/200").await,
        (200, "1".into())
    );
    // The body reaches the next address whole: the login only succeeds with it.
    for proto in [Proto::H1, Proto::H2] {
        let url = format!(
            "https://{SITE_HOST}:{}/emby/Users/AuthenticateByName",
            w.relay.addr.port()
        );
        let res = client(w.ca.cert_der(), SITE_HOST, w.relay.addr, proto)
            .post(url)
            .header("content-type", "application/json")
            .body(format!(
                "{{\"Username\":\"{PROBE_USER}\",\"Pw\":\"{PROBE_PASSWORD}\"}}"
            ))
            .send()
            .await
            .unwrap();
        assert_eq!(res.status(), 200, "{proto:?}");
    }
}

#[tokio::test]
async fn a_media_stream_moves_to_the_next_address_a_bounded_number_of_times() {
    // The media engine connects on its own; the same rules hold. Two retries reach
    // 127.0.0.4 at most, and an address that failed is not tried again.
    for (ips, want) in [
        (&[ip(2), ip(1)][..], Some(200)),
        (&[ip(2), ip(3), ip(4), ip(1)][..], None),
        (&[ip(2), ip(3)][..], None),
    ] {
        let w = world(ips).await;
        let (code, _) = w
            .send(Proto::H1, "GET", "/videos/next/stream.mkv?len=1000")
            .await;
        let l = &w.relay.access_lines(ACCESS_LOG, 1).await[0];
        let up = l["up"].as_array().unwrap();
        match want {
            Some(status) => {
                assert_eq!((code, &l["bytes_out"]), (200, &1000.into()), "{l}");
                assert_eq!(up.len(), 2, "{l}");
                assert_eq!(up[1]["status"], status, "{l}");
            }
            None => {
                assert_eq!(code, 502, "{l}");
                assert_eq!(up.len(), ips.len().min(3), "{l}");
            }
        }
    }
}
