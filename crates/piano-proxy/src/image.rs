//! The image engine: spends the upstream's request limit carefully on image requests.
//!
//! Upstreams rate-limit per client address, and the relay is one address for all its
//! clients. A client opening a poster wall asks for a few hundred images within
//! seconds, so before the plain proxy sends an image request, the engine (1) sends it
//! straight to where a permanent redirect for the image led, since one upstream answers
//! every image with a 301 that it does not let be cached and that costs a request
//! against its limit, while the redirect target is served by its CDN; (2) answers 404
//! for images the upstream does not have; and (3) waits for the site's request budget
//! ([`Budget`]) instead of running into 429, which would also fail browsing requests.
//! The plain proxy fetches and relays the image; bodies are not kept, clients keep
//! their own copies.

use crate::follow::{Target, TargetKind};
use crate::reach::Hop;
use crate::relay::Ctx;
use crate::{Relay, Site, Sites, headers};
use http::header::{CONTENT_LENGTH, RETRY_AFTER, VARY};
use http::{HeaderValue, Method};
use piano_cache::{Budget, BudgetState, Lru, Wait, Weigh, image_key};
use pingora_error::{Error, ErrorType, Result};
use pingora_http::ResponseHeader;
use pingora_proxy::Session;
use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, Weak};
use std::time::{Duration, Instant};

/// How long a 404 for an image is remembered. Clients ask again for images an item
/// lists but the upstream lacks, up to hundreds of times an hour; an image added
/// upstream shows up after this long.
const MISSING_TTL: Duration = Duration::from_secs(600);

/// How long a permanent redirect of an image is remembered. Its target names the image
/// by item and kind and the key includes the image tag, so the target changes only when
/// the upstream reorganises its paths; a day bounds that.
const MOVED_TTL: Duration = Duration::from_secs(86_400);

/// Memory for remembered redirects and missing images: about 300 bytes each with the
/// key, so thousands to tens of thousands of entries, more than the distinct images seen
/// at a relay in two months.
const MOVED_MEMORY: usize = 8 * 1024 * 1024;
const MISSING_MEMORY: usize = 2 * 1024 * 1024;

/// Longest an image request waits for the budget before it is answered 429 itself.
/// Clients give up on a request after 10–14 s; an answer before that lets them retry
/// on their own schedule instead of piling up.
const MAX_WAIT: Duration = Duration::from_secs(10);

/// Pause after an upstream 429 without a usable Retry-After: when one upstream's limit
/// is used up, requests 7 s later still fail and requests 14 s later pass.
const DEFAULT_PAUSE: Duration = Duration::from_secs(10);
/// Longest pause honoured; image requests during a pause are answered locally.
const MAX_PAUSE: Duration = Duration::from_secs(60);

#[derive(Debug)]
struct Missing {
    until: Instant,
    /// The site table it was learned under; see [`learned_under`].
    sites: Weak<Sites>,
}

impl Weigh for Missing {
    fn weight(&self) -> usize {
        64
    }
}

#[derive(Debug)]
struct Moved {
    target: Target,
    until: Instant,
    /// The site table it was learned under; see [`learned_under`].
    sites: Weak<Sites>,
}

impl Weigh for Moved {
    fn weight(&self) -> usize {
        self.target.host.len() + self.target.path.len() + 96
    }
}

#[derive(Debug)]
struct State {
    missing: Lru<Missing>,
    moved: Lru<Moved>,
}

/// Counters since start.
#[derive(Debug, Default)]
struct Counters {
    fetched: AtomicU64,
    missing: AtomicU64,
    shed: AtomicU64,
    moved: AtomicU64,
}

/// A snapshot of the image engine for status output.
#[derive(Debug, Clone)]
pub struct ImageStats {
    pub missing: u64,
    pub moved: u64,
    pub fetched: u64,
    pub missing_hits: u64,
    pub shed: u64,
    pub moved_hits: u64,
    /// Budget per upstream `host:port`.
    pub budgets: Vec<(String, BudgetState)>,
}

/// What a purge removed.
#[derive(Debug, Clone, Copy)]
pub struct Purged {
    pub missing: u64,
    pub moved: u64,
}

/// Remembered redirects and misses and the request budget of each upstream, shared by
/// all requests. The budgets are kept across reloads; what was remembered holds only
/// under the site table it was learned with.
#[derive(Debug)]
pub struct Images {
    state: Mutex<State>,
    budgets: Mutex<HashMap<String, Arc<Budget>>>,
    counters: Counters,
}

/// An image request on its way through the plain proxy.
#[derive(Debug)]
pub(crate) struct Fetch {
    key: String,
    /// The remembered redirect target it was sent to.
    memo: Option<Target>,
    /// Where the request goes without the memory: a mounted host, or the site's
    /// upstream when `None`.
    start: Option<Hop>,
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    // Each critical section leaves the data consistent before anything can panic.
    m.lock().unwrap_or_else(|e| e.into_inner())
}

impl Default for Images {
    fn default() -> Self {
        Self::new()
    }
}

impl Images {
    pub fn new() -> Self {
        Self {
            state: Mutex::new(State {
                missing: Lru::new(MISSING_MEMORY),
                moved: Lru::new(MOVED_MEMORY),
            }),
            budgets: Mutex::new(HashMap::new()),
            counters: Counters::default(),
        }
    }

    /// The request budget of `site`'s upstream, with the site's configured rate.
    pub(crate) fn budget(&self, site: &Site) -> Arc<Budget> {
        let rate = site.policy.upstream_limit;
        let now = Instant::now();
        let key = site.origin.authority();
        let b = Arc::clone(
            lock(&self.budgets)
                .entry(key)
                .or_insert_with(|| Arc::new(Budget::new(rate, now))),
        );
        b.set_rate(rate, now);
        b
    }

    /// Forgets remembered redirects and misses.
    pub fn purge(&self) -> Purged {
        let mut s = lock(&self.state);
        Purged {
            missing: s.missing.clear() as u64,
            moved: s.moved.clear() as u64,
        }
    }

    pub fn stats(&self) -> ImageStats {
        let now = Instant::now();
        let (missing, moved) = {
            let s = lock(&self.state);
            (s.missing.len() as u64, s.moved.len() as u64)
        };
        let mut budgets: Vec<(String, BudgetState)> = lock(&self.budgets)
            .iter()
            .map(|(k, b)| (k.clone(), b.state(now)))
            .collect();
        budgets.sort_by(|a, b| a.0.cmp(&b.0));
        let c = &self.counters;
        let n = |a: &AtomicU64| a.load(Ordering::Relaxed);
        ImageStats {
            missing,
            moved,
            fetched: n(&c.fetched),
            missing_hits: n(&c.missing),
            shed: n(&c.shed),
            moved_hits: n(&c.moved),
            budgets,
        }
    }

    /// Whether image `key` is remembered as missing under `sites`.
    fn is_missing(&self, key: &str, sites: &Arc<Sites>, now: Instant) -> bool {
        let mut s = lock(&self.state);
        let Some(m) = s.missing.get(key) else {
            return false;
        };
        if m.until > now && learned_under(&m.sites, sites) {
            return true;
        }
        s.missing.remove(key);
        false
    }

    fn moved(&self, key: &str, sites: &Arc<Sites>, now: Instant) -> Option<Target> {
        let mut s = lock(&self.state);
        let m = s.moved.get(key)?;
        if m.until > now && learned_under(&m.sites, sites) {
            return Some(m.target.clone());
        }
        s.moved.remove(key);
        None
    }

    fn remember_moved(&self, key: &str, target: Target, sites: &Arc<Sites>, now: Instant) {
        lock(&self.state).moved.insert(
            key.to_owned(),
            Moved {
                target,
                until: now + MOVED_TTL,
                sites: Arc::downgrade(sites),
            },
        );
    }

    /// Forgets `used` as the redirect target of `key`; a newer one another request stored
    /// meanwhile stays.
    fn forget_moved(&self, key: &str, used: &Target) {
        let mut s = lock(&self.state);
        if s.moved.get(key).is_some_and(|m| m.target == *used) {
            s.moved.remove(key);
        }
    }

    fn remember_missing(&self, key: &str, sites: &Arc<Sites>, now: Instant) {
        lock(&self.state).missing.insert(
            key.to_owned(),
            Missing {
                until: now + MISSING_TTL,
                sites: Arc::downgrade(sites),
            },
        );
    }

    /// Notes a redirect the upstream answered the image request in `ctx` with, before
    /// the relay follows it to `next`: a first permanent redirect to the upstream
    /// service is remembered, unless it was chosen by `Accept` and would send other
    /// clients to another format.
    pub(crate) fn redirected(&self, ctx: &Ctx, resp: &ResponseHeader, next: &Hop) {
        let (Some(f), Some(sites)) = (&ctx.image, &ctx.sites) else {
            return;
        };
        let permanent = matches!(resp.status.as_u16(), 301 | 308);
        if f.memo.is_none()
            && ctx.hops == 0
            && permanent
            && !names_accept(resp.headers.get_all(VARY))
            && next.kind == TargetKind::Upstream
        {
            self.remember_moved(&f.key, next.target.clone(), sites, Instant::now());
        }
    }

    /// Notes the final status of the image request in `ctx`. A 404 from a remembered
    /// target means the image moved on: the memory is dropped and, when the budget allows
    /// a request now, `ctx` points back where the request started and `true` asks the
    /// relay for another attempt; otherwise the 404 goes to the client, which asks again
    /// later. Any other 404 is remembered. A remembered target that fails with 5xx is
    /// forgotten, so that the next request asks the upstream again.
    pub(crate) fn answered(&self, ctx: &mut Ctx, status: u16) -> Result<bool> {
        let Some(f) = ctx.image.as_mut() else {
            return Ok(false);
        };
        if let Some(used) = f.memo.as_ref().filter(|_| status >= 500) {
            self.forget_moved(&f.key, used);
            return Ok(false);
        }
        if status != 404 {
            return Ok(false);
        }
        let Some(used) = f.memo.take() else {
            if let Some(sites) = &ctx.sites {
                self.remember_missing(&f.key, sites, Instant::now());
            }
            return Ok(false);
        };
        self.forget_moved(&f.key, &used);
        let start = f.start.clone();
        let site = ctx.site()?;
        // No waiting here: the client is already waiting for this answer.
        let allowed = if at_origin(site, start.as_ref()) {
            self.budget(site).admit(Instant::now()) == Wait::Go
        } else {
            self.budget(site).paused_for(Instant::now()).is_none()
        };
        if !allowed {
            return Ok(false);
        }
        self.counters.moved.fetch_sub(1, Ordering::Relaxed);
        self.counters.fetched.fetch_add(1, Ordering::Relaxed);
        // Redirects followed so far still count, so the attempts stay within the
        // relay's limit.
        ctx.hop = start;
        ctx.cache = Some("fetched");
        Ok(true)
    }

    /// Notes that the image request in `ctx` failed on the upstream side: a remembered
    /// target that sent no response head, as when it cannot be reached, is forgotten. One
    /// that broke off a response it had started is kept.
    pub(crate) fn failed(&self, ctx: &Ctx) {
        let answered = ctx.attempts.last().is_some_and(|a| a.status.is_some());
        if let Some(f) = &ctx.image
            && let Some(used) = &f.memo
            && !answered
        {
            self.forget_moved(&f.key, used);
        }
    }
}

/// Whether a memory learned under `learned` applies under `sites`: a reload replaces
/// the site table, and with it what the upstreams were, so nothing learned before holds.
/// The weak reference keeps the old table's address from being reused.
fn learned_under(learned: &Weak<Sites>, sites: &Arc<Sites>) -> bool {
    std::ptr::eq(learned.as_ptr(), Arc::as_ptr(sites))
}

/// Whether `Vary` field lines name `Accept`.
fn names_accept<'a>(vary: impl IntoIterator<Item = &'a HeaderValue>) -> bool {
    vary.into_iter().any(|v| {
        v.as_bytes()
            .split(|&b| b == b',')
            .any(|t| t.trim_ascii().eq_ignore_ascii_case(b"accept"))
    })
}

/// Whether the engine sees this request before the plain proxy sends it.
pub(crate) fn takes(session: &Session) -> bool {
    session.req_header().method == Method::GET
}

/// Decides the image request in `session`: a remembered miss is answered 404 and a
/// request the budget does not allow in time 429, both here (`Ok(true)`); otherwise
/// the request is pointed at a remembered redirect target, if any, and left to the plain
/// proxy, which counts it against the budget only through this admission.
pub(crate) async fn admit(relay: &Relay, session: &mut Session, ctx: &mut Ctx) -> Result<bool> {
    let images = &relay.images;
    let site = ctx.site()?;
    let key = image_key(&site.name, session.req_header().raw_path());
    let now = Instant::now();
    let sites = ctx
        .sites
        .clone()
        .ok_or_else(|| Error::explain(ErrorType::InternalError, "no sites"))?;
    if images.is_missing(&key, &sites, now) {
        images.counters.missing.fetch_add(1, Ordering::Relaxed);
        ctx.cache = Some("missing");
        respond_status(session, ctx, 404, None).await?;
        return Ok(true);
    }
    let budget = images.budget(site);
    let target = images.moved(&key, &sites, now);
    // Only requests to the upstream server itself spend its budget; see `wait`.
    let free = target.is_some() || !at_origin(site, ctx.hop.as_ref());
    if let Err(after) = wait(&budget, free).await {
        images.counters.shed.fetch_add(1, Ordering::Relaxed);
        ctx.cache = Some("shed");
        respond_status(session, ctx, 429, Some(after)).await?;
        return Ok(true);
    }
    let start = ctx.hop.clone();
    let memo = target.clone();
    if let Some(target) = target {
        images.counters.moved.fetch_add(1, Ordering::Relaxed);
        ctx.cache = Some("moved");
        ctx.hop = Some(Hop {
            target,
            kind: TargetKind::Upstream,
        });
    } else {
        images.counters.fetched.fetch_add(1, Ordering::Relaxed);
        ctx.cache = Some("fetched");
    }
    ctx.image = Some(Fetch { key, memo, start });
    Ok(false)
}

/// Waits until the budget lets an image request go, or says when to retry. A request
/// to a remembered redirect target or to a mounted host only waits out pauses: the
/// target is served by a CDN, the mounted host is not the upstream server, and neither
/// costs the upstream anything.
async fn wait(budget: &Budget, free: bool) -> std::result::Result<(), Duration> {
    let deadline = Instant::now() + MAX_WAIT;
    let mut queued = None;
    loop {
        let now = Instant::now();
        let wait = if free {
            budget.paused_for(now).map_or(Wait::Go, Wait::For)
        } else {
            budget.admit(now)
        };
        match wait {
            Wait::Go => return Ok(()),
            Wait::For(d) if now + d > deadline => return Err(d),
            Wait::For(d) => {
                queued.get_or_insert_with(|| budget.queue());
                tokio::time::sleep(d).await;
            }
        }
    }
}

/// The delay an upstream 429 asks for.
fn pause_of(resp: &ResponseHeader) -> Duration {
    resp.headers
        .get(RETRY_AFTER)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.trim().parse::<u64>().ok())
        .map_or(DEFAULT_PAUSE, Duration::from_secs)
        .min(MAX_PAUSE)
}

/// Whether a request towards `hop` reaches the site's upstream server itself.
pub(crate) fn at_origin(site: &Site, hop: Option<&Hop>) -> bool {
    hop.is_none_or(|h| h.target.host == site.origin.host && h.target.port == site.origin.port)
}

/// Notes an upstream response that counts against the site's budget.
pub(crate) fn note_upstream(budget: &Budget, resp: &ResponseHeader) {
    if resp.status.as_u16() == 429 {
        budget.pause(Instant::now(), pause_of(resp));
    }
}

/// A local answer without a body: a remembered 404, or a 429 while the budget is spent.
async fn respond_status(
    session: &mut Session,
    ctx: &mut Ctx,
    status: u16,
    retry_after: Option<Duration>,
) -> Result<()> {
    let mut resp = ResponseHeader::build(status, Some(3))?;
    resp.insert_header(CONTENT_LENGTH, 0)?;
    if let Some(d) = retry_after {
        resp.insert_header(RETRY_AFTER, d.as_secs().saturating_add(1))?;
    }
    headers::add_hsts(&mut resp)?;
    headers::stamp(&mut resp, ctx.rid, ctx.start)?;
    ctx.ttfb = ctx.start.map(|t| t.elapsed());
    session
        .write_response_header(Box::new(resp), true)
        .await
        .map_err(|e| e.into_down())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn resp(status: u16, h: &[(&str, &str)]) -> ResponseHeader {
        let mut r = ResponseHeader::build(status, None).unwrap();
        for (k, v) in h {
            r.append_header(k.to_string(), *v).unwrap();
        }
        r
    }

    #[test]
    fn vary_naming_accept() {
        let names = |h: &[(&str, &str)]| names_accept(resp(301, h).headers.get_all(VARY));
        assert!(names(&[("vary", "Accept")]));
        assert!(names(&[("vary", "Accept-Encoding"), ("vary", " accept ")]));
        assert!(names(&[("vary", "Cookie, ACCEPT")]));
        assert!(!names(&[("vary", "Accept-Encoding, Accept-Language")]));
        assert!(!names(&[("vary", "*")]));
        assert!(!names(&[]));
    }

    #[test]
    fn retry_after_is_bounded() {
        let r = |v: &[(&str, &str)]| pause_of(&resp(429, v));
        assert_eq!(r(&[("retry-after", "3")]), Duration::from_secs(3));
        assert_eq!(r(&[("retry-after", "3600")]), MAX_PAUSE);
        assert_eq!(r(&[]), DEFAULT_PAUSE);
        assert_eq!(
            r(&[("retry-after", "Wed, 21 Oct 2015 07:28:00 GMT")]),
            DEFAULT_PAUSE
        );
    }

    fn sites() -> Arc<Sites> {
        Arc::new(Sites::default())
    }

    #[test]
    fn memories_are_bounded() {
        let images = Images::new();
        let (now, sites) = (Instant::now(), sites());
        for i in 0..40_000 {
            let k = format!("{i:05}");
            images.remember_missing(&k, &sites, now);
        }
        assert_eq!(
            images.stats().missing as usize,
            MISSING_MEMORY / (64 + 5 + piano_cache::ENTRY)
        );
        let target = |i: usize| Target {
            host: "img.example.com".into(),
            port: 443,
            path: format!("/img/{i:04}").into_bytes(),
        };
        for i in 0..100_000 {
            images.remember_moved(&format!("{i:06}"), target(i % 10_000), &sites, now);
        }
        let per = "img.example.com".len() + "/img/0000".len() + 96 + 6 + piano_cache::ENTRY;
        assert_eq!(images.stats().moved as usize, MOVED_MEMORY / per);
    }

    #[test]
    fn memories_expire() {
        let images = Images::new();
        let (now, sites) = (Instant::now(), sites());
        let target = Target {
            host: "img.example.com".into(),
            port: 443,
            path: b"/img/1".to_vec(),
        };
        images.remember_missing("a", &sites, now);
        images.remember_moved("b", target.clone(), &sites, now);
        let before = |ttl| now + ttl - Duration::from_secs(1);
        assert!(images.is_missing("a", &sites, before(MISSING_TTL)));
        assert!(!images.is_missing("a", &sites, now + MISSING_TTL));
        assert_eq!(images.moved("b", &sites, before(MOVED_TTL)), Some(target));
        assert_eq!(images.moved("b", &sites, now + MOVED_TTL), None);
        // Expired entries are dropped when found.
        assert_eq!((images.stats().missing, images.stats().moved), (0, 0));
    }

    #[test]
    fn memories_hold_only_under_the_site_table_they_were_learned_with() {
        let images = Images::new();
        let (now, old, new) = (Instant::now(), sites(), sites());
        let target = Target {
            host: "img.example.com".into(),
            port: 443,
            path: b"/img/1".to_vec(),
        };
        images.remember_missing("a", &old, now);
        images.remember_moved("b", target.clone(), &old, now);
        assert!(images.is_missing("a", &old, now));
        assert_eq!(images.moved("b", &old, now), Some(target));
        // After a reload: neither applies, and both are dropped when found.
        assert!(!images.is_missing("a", &new, now));
        assert_eq!(images.moved("b", &new, now), None);
        assert_eq!((images.stats().missing, images.stats().moved), (0, 0));
    }
}
