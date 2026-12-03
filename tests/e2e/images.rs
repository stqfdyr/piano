//! Images: remembered redirects and misses and the upstream request budget. Bodies are
//! relayed as they come, not kept.

use piano_ctl::proto::{CacheStats, PurgeReply};
use piano_e2e::client::{Proto, client, stamp};
use piano_e2e::origin::Origin;
use piano_e2e::pki::Ca;
use piano_e2e::relay::{ACCESS_LOG, Relay, RelaySetup};
use piano_e2e::{ORIGIN_HOST, SITE_HOST};
use std::task::Poll;
use std::time::{Duration, Instant};

struct World {
    ca: Ca,
    origin: Origin,
    relay: Relay,
}

async fn world_with(site_toml: &str, control: bool) -> World {
    let ca = Ca::new("piano e2e");
    let origin = Origin::start(&ca.leaf(&[ORIGIN_HOST])).await;
    let roots = [ca.cert_pem()];
    let relay = Relay::start(&RelaySetup {
        site_toml,
        control,
        ..RelaySetup::new(&ca.leaf(&[SITE_HOST]), &roots, origin.addr.port())
    });
    World { ca, origin, relay }
}

async fn world() -> World {
    world_with("", false).await
}

struct Got {
    status: u16,
    headers: reqwest::header::HeaderMap,
    body: String,
}

impl World {
    async fn get_with(&self, path: &str, headers: &[(&str, &str)]) -> Got {
        let url = format!("https://{SITE_HOST}:{}{path}", self.relay.addr.port());
        let mut req = client(self.ca.cert_der(), SITE_HOST, self.relay.addr, Proto::H2).get(url);
        for (k, v) in headers {
            req = req.header(*k, *v);
        }
        let res = req.send().await.unwrap();
        Got {
            status: res.status().as_u16(),
            headers: res.headers().clone(),
            body: res.text().await.unwrap(),
        }
    }

    async fn get(&self, path: &str) -> Got {
        self.get_with(path, &[]).await
    }

    async fn cache_fields(&self, n: usize) -> Vec<String> {
        self.relay
            .access_lines(ACCESS_LOG, n)
            .await
            .iter()
            .map(|l| l["cache"].as_str().unwrap_or("-").to_owned())
            .collect()
    }
}

#[tokio::test]
async fn every_image_request_reaches_the_upstream() {
    let w = world().await;
    for key in ["one", "two"] {
        let got = w
            .get(&format!(
                "/emby/Items/a1/Images/Primary?tag=1&api_key={key}"
            ))
            .await;
        assert_eq!((got.status, got.body.as_str()), (200, "image a1"));
        assert_eq!(got.headers["content-type"], "image/jpeg");
        assert_eq!(got.headers["etag"], "\"a1\"");
        assert!(got.headers.contains_key("strict-transport-security"));
        assert!(!got.headers.contains_key("age"), "{:?}", got.headers);
    }
    assert_eq!(w.origin.hits("/emby/Items/a1/Images/Primary"), 2);
    assert_eq!(w.cache_fields(2).await, ["fetched", "fetched"]);
}

#[tokio::test]
async fn each_request_gets_the_format_its_accept_chose() {
    let w = world().await;
    let path = "/emby/Items/v1/Images/Primary?tag=1&negotiate=1&delay_ms=300";
    let webp = [("accept", "image/avif,image/webp,image/*,*/*;q=0.8")];
    let jpeg = [("accept", "image/*")];
    let (a, b) = tokio::join!(w.get_with(path, &webp), w.get_with(path, &jpeg));
    assert_eq!((a.status, a.body.as_str()), (200, "webp v1"));
    assert_eq!(a.headers["content-type"], "image/webp");
    assert_eq!((b.status, b.body.as_str()), (200, "image v1"));
    assert_eq!(w.origin.hits("/emby/Items/v1/Images/Primary"), 2);
}

#[tokio::test]
async fn a_client_holding_the_image_gets_304() {
    let w = world().await;
    let again = w
        .get_with("/Items/c1/Images/Primary", &[("if-none-match", "\"c1\"")])
        .await;
    assert_eq!(again.status, 304);
    assert_eq!(again.headers["etag"], "\"c1\"");
    assert_eq!(w.origin.hits("/Items/c1/Images/Primary"), 1);
}

#[tokio::test]
async fn permanent_redirects_are_remembered() {
    // Every request goes upstream; only the first asks where.
    let w = world().await;
    for _ in 0..3 {
        let got = w.get("/Items/r1/Images/Primary?moved=1").await;
        assert_eq!((got.status, got.body.as_str()), (200, "image r1"));
    }
    assert_eq!(w.origin.hits("/Items/r1/Images/Primary"), 1);
    assert_eq!(w.origin.hits("/img/r1"), 3);
    let lines = w.relay.access_lines(ACCESS_LOG, 3).await;
    assert_eq!(lines[0]["up"].as_array().unwrap().len(), 2);
    assert_eq!(lines[2]["up"].as_array().unwrap().len(), 1);
    assert_eq!(w.cache_fields(3).await, ["fetched", "moved", "moved"]);
}

#[tokio::test]
async fn redirects_chosen_by_accept_are_not_remembered() {
    let w = world().await;
    for _ in 0..2 {
        let got = w.get("/Items/r2/Images/Primary?moved=1&negotiate=1").await;
        assert_eq!((got.status, got.body.as_str()), (200, "image r2"));
    }
    assert_eq!(w.origin.hits("/Items/r2/Images/Primary"), 2);
}

#[tokio::test]
async fn missing_images_are_remembered() {
    let w = world().await;
    for _ in 0..3 {
        assert_eq!(w.get("/Items/n1/Images/Logo?codes=404").await.status, 404);
    }
    assert_eq!(w.origin.hits("/Items/n1/Images/Logo"), 1);
    assert_eq!(w.cache_fields(3).await, ["fetched", "missing", "missing"]);
}

/// Runs `fs` concurrently and returns their outputs in order.
async fn join_all<F: Future>(fs: impl IntoIterator<Item = F>) -> Vec<F::Output> {
    let mut fs: Vec<_> = fs.into_iter().map(Box::pin).collect();
    let mut out: Vec<Option<F::Output>> = fs.iter().map(|_| None).collect();
    std::future::poll_fn(|cx| {
        let mut done = true;
        for (f, o) in fs.iter_mut().zip(out.iter_mut()) {
            if o.is_none() {
                match f.as_mut().poll(cx) {
                    Poll::Ready(v) => *o = Some(v),
                    Poll::Pending => done = false,
                }
            }
        }
        if done { Poll::Ready(()) } else { Poll::Pending }
    })
    .await;
    out.into_iter().map(Option::unwrap).collect()
}

#[tokio::test]
async fn an_upstream_429_pauses_image_requests_only() {
    let w = world().await;
    let limited = w.get("/Items/l1/Images/Primary?codes=429&retry=30").await;
    assert_eq!(limited.status, 429);
    // The pause outlasts the longest wait: answered here, without asking the upstream.
    let started = Instant::now();
    let shed = w.get("/Items/l2/Images/Primary").await;
    assert_eq!(shed.status, 429);
    assert!(started.elapsed() < Duration::from_secs(2));
    let after: u64 = shed.headers["retry-after"]
        .to_str()
        .unwrap()
        .parse()
        .unwrap();
    assert!((25..=31).contains(&after), "{after}");
    stamp(&shed.headers);
    assert_eq!(w.origin.hits("/Items/l2/Images/Primary"), 0);
    // Browsing still reaches the upstream.
    assert_eq!(w.get("/__info").await.status, 200);
    assert_eq!(w.cache_fields(3).await, ["fetched", "shed", "-"]);
}

#[tokio::test]
async fn a_short_pause_is_waited_out() {
    let w = world().await;
    assert_eq!(
        w.get("/Items/p1/Images/Primary?codes=429&retry=1")
            .await
            .status,
        429
    );
    let started = Instant::now();
    let got = w.get("/Items/p2/Images/Primary").await;
    assert_eq!(got.status, 200);
    assert!(
        started.elapsed() >= Duration::from_millis(800),
        "{:?}",
        started.elapsed()
    );
}

#[tokio::test]
async fn images_queue_for_the_upstream_limit() {
    // Burst 4 with a quarter reserved: three images go at once, then one per 200 ms.
    let w = world_with("upstream_limit = { burst = 4, per_sec = 5 }\n", false).await;
    let started = Instant::now();
    let paths: Vec<String> = (0..8)
        .map(|i| format!("/Items/q{i}/Images/Primary"))
        .collect();
    for got in join_all(paths.iter().map(|p| w.get(p))).await {
        assert_eq!(got.status, 200);
    }
    let took = started.elapsed();
    assert!(took >= Duration::from_millis(900), "{took:?}");
    assert!(took < Duration::from_secs(5), "{took:?}");
}

/// The budget counts what reaches the upstream itself: an image once however many hops it
/// takes, a remembered target not at all, any other request every time.
#[tokio::test]
async fn an_image_costs_one_request_of_the_budget() {
    let w = world_with("upstream_limit = { burst = 10, per_sec = 0.001 }\n", true).await;
    let socket = w.relay.control_socket();
    let tokens = || {
        let socket = socket.clone();
        async move {
            tokio::task::spawn_blocking(move || {
                let s: CacheStats = serde_json::from_value(
                    piano_ctl::call(&socket, "cache", Duration::from_secs(10)).unwrap(),
                )
                .unwrap();
                s.upstreams[0].tokens.floor()
            })
            .await
            .unwrap()
        }
    };
    let path = "/Items/u1/Images/Primary?moved=1";
    assert_eq!(w.get(path).await.status, 200);
    assert_eq!(tokens().await, 9.0);
    assert_eq!(w.get(path).await.status, 200);
    assert_eq!(tokens().await, 9.0);
    assert_eq!(w.get("/__info").await.status, 200);
    assert_eq!(tokens().await, 8.0);
}

#[tokio::test]
async fn stats_and_purge() {
    let w = world_with("", true).await;
    w.get("/Items/k1/Images/Primary?moved=1").await;
    w.get("/Items/k1/Images/Primary?moved=1").await;
    w.get("/Items/k2/Images/Primary?codes=404").await;
    let socket = w.relay.control_socket();
    let ask = |cmd: &'static str| {
        let socket = socket.clone();
        tokio::task::spawn_blocking(move || {
            piano_ctl::call(&socket, cmd, Duration::from_secs(10)).unwrap()
        })
    };
    let s: CacheStats = serde_json::from_value(ask("cache").await.unwrap()).unwrap();
    assert_eq!((s.missing, s.redirects), (1, 1));
    assert_eq!((s.fetched, s.missing_hits, s.redirect_hits), (2, 0, 1));
    assert_eq!(s.upstreams.len(), 1);
    assert_eq!(s.upstreams[0].burst, None);
    let p: PurgeReply = serde_json::from_value(ask("cache purge").await.unwrap()).unwrap();
    assert_eq!((p.missing, p.redirects), (1, 1));
    let s: CacheStats = serde_json::from_value(ask("cache").await.unwrap()).unwrap();
    assert_eq!((s.missing, s.redirects), (0, 0));
}

#[tokio::test]
async fn partial_requests_are_admitted_too() {
    let w = world().await;
    let got = w
        .get_with("/Items/g1/Images/Primary", &[("range", "bytes=0-1")])
        .await;
    assert_eq!(got.status, 200);
    w.get("/Items/g1/Images/Primary").await;
    assert_eq!(w.cache_fields(2).await, ["fetched", "fetched"]);
}

#[tokio::test]
async fn a_remembered_target_that_is_gone_is_asked_for_again() {
    let w = world().await;
    let query = "moved=1&codes=200,200,404,200";
    // Requests for the target itself are relayed as they are and count with it.
    assert_eq!(w.get(&format!("/img/t1?{query}")).await.status, 200);
    let path = format!("/Items/t1/Images/Primary?{query}");
    assert_eq!(w.get(&path).await.status, 200);
    // The remembered target answers 404: the upstream is asked where the image is now.
    let got = w.get(&path).await;
    assert_eq!((got.status, got.body.as_str()), (200, "image t1"));
    assert_eq!(w.origin.hits("/Items/t1/Images/Primary"), 2);
    assert_eq!(w.origin.hits("/img/t1"), 4);
}

#[tokio::test]
async fn a_remembered_target_that_is_gone_is_forgotten() {
    let w = world_with("", true).await;
    // The target goes away, and the upstream no longer redirects either.
    let path = "/Items/f1/Images/Primary?moved=1&codes=200,404";
    assert_eq!(w.get(path).await.status, 200);
    assert_eq!(w.get(path).await.status, 404);
    let lines = w.relay.access_lines(ACCESS_LOG, 2).await;
    let up: Vec<_> = lines[1]["up"]
        .as_array()
        .unwrap()
        .iter()
        .map(|a| a["status"].as_u64())
        .collect();
    assert_eq!(up, [Some(404), Some(404)]);
    assert_eq!(lines[1]["cache"], "fetched");
    let socket = w.relay.control_socket();
    let s: CacheStats = tokio::task::spawn_blocking(move || {
        serde_json::from_value(piano_ctl::call(&socket, "cache", Duration::from_secs(10)).unwrap())
            .unwrap()
    })
    .await
    .unwrap();
    assert_eq!((s.redirects, s.missing), (0, 1));
}

#[tokio::test]
async fn a_remembered_target_that_is_gone_during_a_pause_is_not_asked_for_again() {
    let w = world().await;
    let path = "/Items/p9/Images/Primary?moved=1&codes=200,404&delay_ms=300";
    assert_eq!(w.get(path).await.status, 200);
    // While the target takes its time to answer 404, the upstream asks for a pause.
    let (gone, limited) = tokio::join!(w.get(path), async {
        tokio::time::sleep(Duration::from_millis(100)).await;
        w.get("/Items/l9/Images/Primary?codes=429&retry=30").await
    });
    assert_eq!((gone.status, limited.status), (404, 429));
    assert_eq!(w.origin.hits("/Items/p9/Images/Primary"), 1);
}

/// Only image GETs meet the memories: an upload to an image path reaches the upstream
/// even while a 404 for it is remembered.
#[tokio::test]
async fn uploads_pass_the_memories_by() {
    let w = world().await;
    let path = "/Items/w1/Images/Primary?codes=404,200";
    assert_eq!(w.get(path).await.status, 404);
    let url = format!("https://{SITE_HOST}:{}{path}", w.relay.addr.port());
    let res = client(w.ca.cert_der(), SITE_HOST, w.relay.addr, Proto::H2)
        .post(url)
        .body("image bytes")
        .send()
        .await
        .unwrap();
    assert_eq!(res.status().as_u16(), 200);
    assert_eq!(w.origin.hits("/Items/w1/Images/Primary"), 2);
    assert_eq!(w.cache_fields(2).await, ["fetched", "-"]);
}

#[tokio::test]
async fn temporary_redirects_are_not_remembered() {
    let w = world().await;
    for _ in 0..2 {
        let got = w.get("/Items/r2/Images/Primary?moved=302").await;
        assert_eq!((got.status, got.body.as_str()), (200, "image r2"));
    }
    assert_eq!(w.origin.hits("/Items/r2/Images/Primary"), 2);
}

#[tokio::test]
async fn images_of_many_chunks_are_relayed_whole() {
    let w = world().await;
    for _ in 0..2 {
        let got = w.get("/Items/b1/Images/Primary?size=1000000").await;
        assert_eq!((got.status, got.body.len()), (200, 1_000_000));
    }
    assert_eq!(w.cache_fields(2).await, ["fetched", "fetched"]);
}

/// A reload may point the site at another upstream: nothing learned from the previous
/// one is used afterwards.
#[tokio::test]
async fn a_reload_forgets_what_the_previous_upstream_answered() {
    let w = world().await;
    let moved = "/Items/z1/Images/Primary?moved=1";
    let gone = "/Items/z2/Images/Primary?codes=404";
    for _ in 0..2 {
        assert_eq!(w.get(moved).await.status, 200);
        assert_eq!(w.get(gone).await.status, 404);
    }
    assert_eq!(w.origin.hits("/Items/z2/Images/Primary"), 1);
    let other = Origin::start(&w.ca.leaf(&[ORIGIN_HOST])).await;
    let roots = [w.ca.cert_pem()];
    w.relay
        .reload(&RelaySetup::new(
            &w.ca.leaf(&[SITE_HOST]),
            &roots,
            other.addr.port(),
        ))
        .unwrap();
    let got = w.get(moved).await;
    assert_eq!((got.status, got.body.as_str()), (200, "image z1"));
    assert_eq!(w.get(gone).await.status, 404);
    assert_eq!(w.origin.hits("/img/z1"), 2);
    assert_eq!(other.hits("/Items/z1/Images/Primary"), 1);
    assert_eq!(other.hits("/img/z1"), 1);
    assert_eq!(other.hits("/Items/z2/Images/Primary"), 1);
    assert_eq!(w.cache_fields(6).await[4..], ["fetched", "fetched"]);
}

#[tokio::test]
async fn a_remembered_target_that_fails_is_forgotten() {
    let w = world().await;
    let path = "/Items/e1/Images/Primary?moved=1&codes=200,200,500,200";
    assert_eq!(w.get(path).await.status, 200);
    assert_eq!(w.get(path).await.status, 200);
    assert_eq!(w.get(path).await.status, 500);
    // The upstream is asked where the image is again.
    assert_eq!(w.get(path).await.status, 200);
    assert_eq!(w.origin.hits("/Items/e1/Images/Primary"), 2);
    assert_eq!(
        w.cache_fields(4).await,
        ["fetched", "moved", "moved", "fetched"]
    );
}

#[tokio::test]
async fn a_remembered_target_that_cannot_be_reached_is_forgotten() {
    let World { ca, origin, relay } = world_with("", true).await;
    let url = format!(
        "https://{SITE_HOST}:{}/Items/u2/Images/Primary?moved=1",
        relay.addr.port()
    );
    let get = || {
        client(ca.cert_der(), SITE_HOST, relay.addr, Proto::H2)
            .get(&url)
            .send()
    };
    assert_eq!(get().await.unwrap().status(), 200);
    drop(origin);
    assert_eq!(get().await.unwrap().status(), 502);
    let socket = relay.control_socket();
    let s: CacheStats = tokio::task::spawn_blocking(move || {
        serde_json::from_value(piano_ctl::call(&socket, "cache", Duration::from_secs(10)).unwrap())
            .unwrap()
    })
    .await
    .unwrap();
    assert_eq!(s.redirects, 0);
}
