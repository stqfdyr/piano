//! Request and response header policy.

use piano_e2e::client::{Proto, client, stamp};
use piano_e2e::origin::Origin;
use piano_e2e::pki::Ca;
use piano_e2e::relay::{ACCESS_LOG, Relay, RelaySetup};
use piano_e2e::{ORIGIN_HOST, SITE_HOST};

const SITE_TOML: &str = r#"[[site.ua]]
match = '^$|(?i)^curl/'
set = "EmbyMini/0.1.0"
"#;

struct World {
    ca: Ca,
    _origin: Origin,
    relay: Relay,
}

async fn world() -> World {
    let ca = Ca::new("piano e2e");
    let origin = Origin::start(&ca.leaf(&[ORIGIN_HOST])).await;
    let relay = Relay::start(&RelaySetup {
        site: &ca.leaf(&[SITE_HOST]),
        extra_roots: &[ca.cert_pem()],
        origin_port: origin.addr.port(),
        allow: &["127.0.0.1"],
        hosts: &[SITE_HOST],
        block: &[],
        site_toml: SITE_TOML,
        names: &[],
        origin_ips: &[],
        access_log: ACCESS_LOG,
        limits: "",
        read_timeout: std::time::Duration::from_secs(5),
        control: false,
    });
    World {
        ca,
        _origin: origin,
        relay,
    }
}

fn url(w: &World, path: &str) -> String {
    format!("https://{SITE_HOST}:{}{path}", w.relay.addr.port())
}

/// The header lines the origin saw, lowercased names.
async fn echo(w: &World, proto: Proto, headers: &[(&str, &str)]) -> Vec<String> {
    let mut req = client(w.ca.cert_der(), SITE_HOST, w.relay.addr, proto).get(url(w, "/__echo"));
    for (k, v) in headers {
        req = req.header(*k, *v);
    }
    let body = req.send().await.unwrap().text().await.unwrap();
    body.lines().skip(1).map(str::to_owned).collect()
}

#[tokio::test]
async fn request_policy_hides_the_client_and_applies_site_rules() {
    let w = world().await;
    for proto in [Proto::H1, Proto::H2] {
        let lines = echo(
            &w,
            proto,
            &[
                ("x-forwarded-for", "192.0.2.1"),
                ("x-real-ip", "192.0.2.1"),
                ("cf-connecting-ip", "192.0.2.1"),
                ("forwarded", "for=192.0.2.1"),
                ("cookie", "a=1; b=2"),
                ("cookie", "c=3"),
                ("user-agent", "curl/8.5.0"),
            ],
        )
        .await;
        assert!(
            !lines.iter().any(|l| l.contains("192.0.2.1")),
            "{proto:?}: {lines:?}"
        );
        assert!(
            lines
                .iter()
                .filter(|l| l.starts_with("cookie:"))
                .eq(["cookie: a=1; b=2; c=3"].iter()),
            "{proto:?}: {lines:?}"
        );
        assert!(
            lines.contains(&"user-agent: EmbyMini/0.1.0".to_owned()),
            "{proto:?}: {lines:?}"
        );
    }
    let lines = echo(&w, Proto::H2, &[("user-agent", "SenPlayer/5.1")]).await;
    assert!(
        lines.contains(&"user-agent: SenPlayer/5.1".to_owned()),
        "{lines:?}"
    );
}

#[tokio::test]
async fn response_policy_hides_reporting_and_moves_cookies() {
    let w = world().await;
    for proto in [Proto::H1, Proto::H2] {
        let c = client(w.ca.cert_der(), SITE_HOST, w.relay.addr, proto);
        let res = c.get(url(&w, "/__cdn")).send().await.unwrap();
        let h = res.headers();
        for hidden in [
            "alt-svc",
            "nel",
            "report-to",
            "reporting-endpoints",
            "speculation-rules",
        ] {
            assert!(h.get(hidden).is_none(), "{proto:?}: {hidden}");
        }
        for (name, value) in [
            ("server", "cloudflare"),
            ("cf-ray", "0123456789abcdef-LAX"),
            ("via", "1.1 cdn"),
            ("x-frame-options", "DENY"),
        ] {
            assert_eq!(h[name], value, "{proto:?}: {name}");
        }
        assert_eq!(
            h["strict-transport-security"],
            "max-age=31536000; includeSubDomains"
        );
        let cookies: Vec<_> = h.get_all("set-cookie").iter().collect();
        assert_eq!(
            cookies,
            [
                format!("s=1; Path=/; Domain={SITE_HOST}").as_str(),
                "t=2; Path=/"
            ],
            "{proto:?}"
        );
    }
}

#[tokio::test]
async fn responses_name_their_request_and_the_relay_time() {
    let w = world().await;
    let mut ids = Vec::new();
    for proto in [Proto::H1, Proto::H2] {
        let c = client(w.ca.cert_der(), SITE_HOST, w.relay.addr, proto);
        let res = c.get(url(&w, "/__cdn")).send().await.unwrap();
        let h = res.headers();
        let (id, ms) = stamp(h);
        assert!((0.0..5000.0).contains(&ms), "{proto:?}: {ms}");
        // The upstream's own metrics stay; its request id gives way to the relay's.
        assert!(
            h.get_all("server-timing")
                .iter()
                .any(|v| v == "cfL4;desc=\"?rtt=1\""),
            "{proto:?}: {h:?}"
        );
        assert_eq!(h.get_all("x-request-id").iter().count(), 1, "{proto:?}");
        ids.push(id);
    }
    let lines = w.relay.access_lines(ACCESS_LOG, 2).await;
    let mut logged: Vec<String> = lines
        .iter()
        .map(|l| l["rid"].as_str().unwrap().to_owned())
        .collect();
    logged.sort();
    ids.sort();
    assert_eq!(logged, ids);
}

#[tokio::test]
async fn local_answers_and_error_pages_carry_the_request_id() {
    let w = world().await;
    let c = client(w.ca.cert_der(), SITE_HOST, w.relay.addr, Proto::H1);
    let health = c.get(url(&w, "/__piano/health")).send().await.unwrap();
    assert_eq!(health.status(), 200);
    // A Host the relay does not serve gets pingora's error page.
    let misdirected = c
        .get(url(&w, "/emby/System/Info"))
        .header("host", "other.example.com")
        .send()
        .await
        .unwrap();
    assert_eq!(misdirected.status(), 421);
    assert_eq!(
        health.headers()["strict-transport-security"],
        "max-age=31536000; includeSubDomains"
    );
    // That Host is no site of ours: its transport policy is not ours to set.
    assert!(
        misdirected
            .headers()
            .get("strict-transport-security")
            .is_none()
    );
    for res in [&health, &misdirected] {
        stamp(res.headers());
    }
}
