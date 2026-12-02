//! Text output of the management commands.

use chrono::{Days, FixedOffset, NaiveDate};
use piano::traffic::{Record, SiteBytes, sum_since};
use piano_ctl::proto::{
    CacheStats, Counts, Latency, Level, ReloadReply, Status, Stream, UpgradeReply,
};
use piano_telemetry::Kind;
use piano_telemetry::metrics::End;
use std::borrow::Cow;
use std::collections::BTreeMap;
use std::fmt::Write;
use std::io::IsTerminal;
use std::net::IpAddr;
use std::time::{Duration, UNIX_EPOCH};

/// Whether text output uses ANSI colours.
#[derive(Debug, Clone, Copy)]
pub struct Color(bool);

/// A logged UTC timestamp in local time as `format` writes it; `None` when it is no
/// RFC 3339 time. Text for people shows local time; JSON keeps UTC.
pub fn local_time(ts: &str, format: &str) -> Option<String> {
    time_in(ts, &chrono::Local, format)
}

fn time_in<Tz: chrono::TimeZone>(ts: &str, tz: &Tz, format: &str) -> Option<String>
where
    Tz::Offset: std::fmt::Display,
{
    let t = chrono::DateTime::parse_from_rfc3339(ts).ok()?;
    Some(t.with_timezone(tz).format(format).to_string())
}

pub fn color(no_color: bool) -> Color {
    Color(!no_color && std::env::var_os("NO_COLOR").is_none() && std::io::stdout().is_terminal())
}

impl Color {
    fn paint(self, code: &str, s: &str) -> String {
        if self.0 {
            format!("\x1b[{code}m{s}\x1b[0m")
        } else {
            s.to_owned()
        }
    }

    pub fn red(self, s: &str) -> String {
        self.paint("31", s)
    }

    pub fn yellow(self, s: &str) -> String {
        self.paint("33", s)
    }

    fn level(self, level: Level, s: &str) -> String {
        match level {
            Level::Warn => self.paint("33", s),
            Level::Error => self.paint("31", s),
        }
    }
}

/// `3d 4h`, `2h 5m`, `5m`, `40s`.
pub fn duration(secs: u64) -> String {
    let (d, h, m) = (secs / 86_400, secs / 3600 % 24, secs / 60 % 60);
    match () {
        () if d > 0 => format!("{d}d {h}h"),
        () if h > 0 => format!("{h}h {m}m"),
        () if m > 0 => format!("{m}m"),
        () => format!("{secs}s"),
    }
}

fn ago(now: u64, then: u64) -> String {
    duration(now.saturating_sub(then))
}

/// `812 B`, `3.4 KiB` … `1.24 TiB`.
pub fn size(bytes: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KiB", "MiB", "GiB", "TiB"];
    let mut v = bytes as f64;
    let mut unit = 0;
    while v >= 1024.0 && unit < UNITS.len() - 1 {
        v /= 1024.0;
        unit += 1;
    }
    match unit {
        0 => format!("{bytes} B"),
        _ if v < 10.0 => format!("{v:.2} {}", UNITS[unit]),
        _ => format!("{v:.1} {}", UNITS[unit]),
    }
}

/// `85ms`, `1.3s`, `12s`.
pub fn millis(v: f64) -> String {
    match v {
        v if v < 1000.0 => format!("{v:.0}ms"),
        v if v < 10_000.0 => format!("{:.1}s", v / 1000.0),
        v => format!("{:.0}s", v / 1000.0),
    }
}

/// `piano doctor`: checks under their group, problems coloured.
pub fn doctor(r: &piano::doctor::Report, color: Color) -> String {
    use piano::doctor::Level;
    let mut out = String::new();
    let mut group = "";
    for c in &r.checks {
        if c.group != group {
            if !group.is_empty() {
                out.push('\n');
            }
            let _ = writeln!(out, "{}", c.group);
            group = c.group;
        }
        let tag = match c.level {
            Level::Ok => "ok".to_owned(),
            Level::Skip => "skip".to_owned(),
            Level::Warn => color.yellow("warn"),
            Level::Error => color.red("error"),
        };
        // Pad the plain word so colour codes do not shift the columns.
        let pad = " ".repeat(6usize.saturating_sub(match c.level {
            Level::Ok => 2,
            Level::Skip => 4,
            Level::Warn => 4,
            Level::Error => 5,
        }));
        let line = if c.detail.is_empty() {
            format!("  {tag}{pad}{}", c.what)
        } else {
            format!("  {tag}{pad}{}  {}", c.what, c.detail)
        };
        let _ = writeln!(out, "{}", line.trim_end());
    }
    let count = |l: Level| r.checks.iter().filter(|c| c.level == l).count();
    let (errors, warnings) = (count(Level::Error), count(Level::Warn));
    let _ = writeln!(out);
    match (errors, warnings) {
        (0, 0) => {
            let _ = writeln!(out, "no problems found");
        }
        (0, w) => {
            let _ = writeln!(
                out,
                "{}",
                color.yellow(&format!("{w} warning{}", plural(w)))
            );
        }
        (e, w) => {
            let _ = writeln!(
                out,
                "{}",
                color.red(&format!("{e} error{}, {w} warning{}", plural(e), plural(w)))
            );
        }
    }
    out
}

/// `piano probe`: one line per step, grouped by User-Agent when there are several.
pub fn probe(r: &piano::probe::Report, color: Color) -> String {
    let mut out = format!(
        "{} via {} {} ({})\n",
        r.site, r.via, r.address, r.server_name
    );
    let several = r
        .steps
        .iter()
        .any(|s| s.user_agent != r.steps[0].user_agent);
    let mut current: Option<&str> = None;
    for s in &r.steps {
        if several && current != Some(s.user_agent.as_str()) {
            let _ = writeln!(out, "\n  {}", s.user_agent);
            current = Some(&s.user_agent);
        }
        let status = s.status.map_or_else(|| "-".to_owned(), |c| c.to_string());
        let first = s
            .first_byte_ms
            .map_or_else(|| "-".to_owned(), |v| millis(v as f64));
        let total = if s.status.is_some() || s.total_ms > 0 {
            millis(s.total_ms as f64)
        } else {
            "-".to_owned()
        };
        let line = format!(
            "  {:<9} {:>4} {:>10} {:>7} {:>7}  {}",
            s.name,
            status,
            if s.status.is_some() {
                size(s.bytes)
            } else {
                "-".to_owned()
            },
            first,
            total,
            printable(&s.note)
        );
        let line = line.trim_end();
        if s.ok {
            let _ = writeln!(out, "{line}");
        } else {
            let _ = writeln!(out, "{}", color.red(line));
        }
    }
    let failed = r.steps.iter().filter(|s| !s.ok).count();
    if failed == 0 {
        let _ = writeln!(out, "\nall {} steps ok", r.steps.len());
    } else {
        let _ = writeln!(
            out,
            "\n{}",
            color.red(&format!("{failed} of {} steps failed", r.steps.len()))
        );
    }
    out
}

fn mib(bytes: u64) -> String {
    format!("{:.1} MiB", bytes as f64 / (1024.0 * 1024.0))
}

fn date(unix: i64) -> String {
    let t = UNIX_EPOCH + Duration::from_secs(u64::try_from(unix).unwrap_or(0));
    let mut s = piano_telemetry::logger::utc_timestamp(t);
    s.truncate(10);
    s
}

fn opt(v: Option<u64>) -> String {
    v.map_or_else(|| "?".to_owned(), |v| v.to_string())
}

/// Requests that failed on the upstream side or inside piano.
pub fn failed(c: &Counts) -> u64 {
    End::ALL
        .iter()
        .filter(|e| e.is_upstream_failure() || **e == End::Internal)
        .map(|e| c.end(e.as_str()))
        .sum()
}

fn reuse(c: &Counts) -> String {
    match c.upstream_attempts {
        0 => "-".to_owned(),
        n => format!("{}%", c.reused * 100 / n),
    }
}

pub fn status(s: &Status, color: Color) -> String {
    let now = s.started + s.uptime_secs;
    let errors = s
        .findings
        .iter()
        .filter(|f| f.level == Level::Error)
        .count();
    let warnings = s.findings.len() - errors;
    let health = match (errors, warnings) {
        (0, 0) => color.paint("32", "● healthy"),
        (0, w) => color.level(Level::Warn, &format!("● {w} warning{}", plural(w))),
        (e, _) => color.level(Level::Error, &format!("● {e} error{}", plural(e))),
    };
    let mut o = String::new();
    let _ = writeln!(
        o,
        "piano {} · up {} · pid {}   {health}",
        s.version,
        duration(s.uptime_secs),
        s.pid
    );
    let mut config = format!(
        "{} · loaded {} ago",
        s.config.path,
        ago(now, s.config.loaded)
    );
    if let Some(r) = s.config.last_reload.as_ref().filter(|r| !r.ok) {
        let _ = write!(config, " · last reload failed {} ago", ago(now, r.at));
    }
    let _ = writeln!(o, "  config   {config}");
    let p = &s.process;
    let _ = writeln!(
        o,
        "  process  RSS {} · {} threads · fd {}/{}",
        p.rss_bytes.map_or_else(|| "?".to_owned(), mib),
        opt(p.threads),
        opt(p.open_files),
        opt(p.max_open_files)
    );
    let c = &s.connections;
    let _ = writeln!(
        o,
        "  conns    {} open of {} · {} in handshake · {} media streams · since start: {} \
         denied, {} handshake timeouts, {} handshake errors, {} closed at limit",
        c.open,
        c.limit,
        c.handshaking,
        c.media_streams,
        c.denied,
        c.handshake_timeouts,
        c.handshake_errors,
        c.closed_at_limit
    );
    let cert = &s.certificate;
    let names = match cert.names.as_slice() {
        [] => "?".to_owned(),
        [one] => one.clone(),
        [first, rest @ ..] => format!("{first} +{}", rest.len()),
    };
    let expiry = cert.not_after.map_or_else(
        || "expiry unknown".to_owned(),
        |t| {
            let days = (t - i64::try_from(now).unwrap_or(i64::MAX)).div_euclid(86_400);
            format!("expires {} ({days} days)", date(t))
        },
    );
    let _ = writeln!(o, "  cert     {names} · {expiry}");
    let log = &s.access_log;
    let _ = writeln!(
        o,
        "  log      {}{}",
        log.path.as_deref().unwrap_or("off"),
        if log.dropped > 0 {
            format!(" · {} lines dropped", log.dropped)
        } else {
            String::new()
        }
    );

    let total: u64 = s
        .sites
        .iter()
        .map(|x| x.traffic.total.requests)
        .sum::<u64>()
        + s.unrouted.total.requests;
    let _ = writeln!(
        o,
        "\n  last {}, {total} requests since start",
        duration(s.recent_secs.max(1))
    );
    let mut rows: Vec<(&str, &Counts, String)> = s
        .sites
        .iter()
        .map(|x| {
            let ip = x
                .address
                .as_deref()
                .map_or("unresolved", |a| a.rsplit_once(':').map_or(a, |(ip, _)| ip));
            (
                x.name.as_str(),
                &x.traffic.recent,
                format!("{} → {ip}", x.upstream),
            )
        })
        .collect();
    if s.unrouted.recent.requests > 0 {
        rows.push(("(other)", &s.unrouted.recent, "host is no site".to_owned()));
    }
    let w = rows.iter().map(|r| r.0.len()).max().unwrap_or(0).max(4);
    let _ = writeln!(
        o,
        "  {:<w$} {:>8} {:>6} {:>6} {:>6} {:>6} {:>6} {:>5} {:>10} {:>10}  upstream",
        "site", "requests", "2xx", "3xx", "4xx", "5xx", "failed", "reuse", "sent", "fetched"
    );
    for (name, r, upstream) in rows {
        let _ = writeln!(
            o,
            "  {name:<w$} {:>8} {:>6} {:>6} {:>6} {:>6} {:>6} {:>5} {:>10} {:>10}  {upstream}",
            r.requests,
            r.status("2xx"),
            r.status("3xx"),
            r.status("4xx"),
            r.status("5xx"),
            failed(r),
            reuse(r),
            size(r.bytes_sent),
            size(r.bytes_fetched),
        );
    }
    // Media requests whose client gave up before the head are not in the percentiles.
    let gave_up = s.sites.iter().any(|x| x.traffic.recent.media_gave_up > 0);
    let timed = s.sites.iter().any(|x| x.ttfb.values().any(|l| l.count > 0));
    if timed || gave_up {
        let _ = writeln!(
            o,
            "\n  time to first byte, p50 / p95, last {}",
            duration(s.ttfb_secs.max(1))
        );
        let _ = write!(
            o,
            "  {:<w$} {:>15} {:>15} {:>15}",
            "site", "browse", "image", "media"
        );
        let _ = writeln!(o, "{}", if gave_up { "  gave up" } else { "" });
        for x in &s.sites {
            let cell = |k: &str| match x.ttfb.get(k) {
                Some(Latency {
                    p50_ms: Some(a),
                    p95_ms: Some(b),
                    ..
                }) => format!("{} / {}", millis(*a), millis(*b)),
                _ => "-".to_owned(),
            };
            let _ = write!(
                o,
                "  {:<w$} {:>15} {:>15} {:>15}",
                x.name,
                cell("browse"),
                cell("image"),
                cell("media")
            );
            let n = x.traffic.recent.media_gave_up;
            let _ = writeln!(
                o,
                "{}",
                if gave_up {
                    format!("  {n:>7}")
                } else {
                    String::new()
                }
            );
        }
    }
    if !s.streams.is_empty() {
        streams(&mut o, &s.streams, color);
    }
    if !s.findings.is_empty() {
        o.push('\n');
    }
    for f in &s.findings {
        let mark = match f.level {
            Level::Warn => "!",
            Level::Error => "x",
        };
        let _ = writeln!(o, "  {} {}", color.level(f.level, mark), f.message);
        if let Some(h) = &f.hint {
            let _ = writeln!(o, "    → {h}");
        }
    }
    o
}

/// Without body bytes this long a stream counts as stalled: when the media engine asks
/// the upstream a second time.
const STALL_MS: u64 = piano_proxy::HEDGE_AFTER.as_millis() as u64;
/// A stall this long is an error.
const LONG_STALL_MS: u64 = 15_000;

/// The media streams of `piano status`, one line each.
fn streams(o: &mut String, streams: &[Stream], color: Color) {
    let _ = writeln!(o, "\n  media streams now");
    let rows: Vec<([String; 7], Option<Level>, String)> = streams
        .iter()
        .map(|x| {
            let (state, level) = stream_state(x);
            let position = match (x.position, x.size) {
                (Some(p), Some(n)) if n > 0 => {
                    format!(
                        "{} / {} {:>3}%",
                        size(p),
                        size(n),
                        p.saturating_mul(100) / n
                    )
                }
                (Some(p), _) => size(p),
                _ => "-".to_owned(),
            };
            let cells = [
                x.site.clone(),
                x.client.as_deref().map_or_else(|| "-".to_owned(), mask),
                item(&x.path),
                position,
                size(x.sent),
                x.ttfb_ms
                    .map_or_else(|| "-".to_owned(), |t| millis(t as f64)),
                format!("{} · {}", x.hedges, x.resumes),
            ];
            (cells, level, state)
        })
        .collect();
    let head = [
        "site", "client", "item", "position", "sent", "ttfb", "retries",
    ];
    let w: Vec<usize> = (0..head.len())
        .map(|i| {
            rows.iter()
                .map(|r| r.0[i].chars().count())
                .chain([head[i].len()])
                .max()
                .unwrap_or(0)
        })
        .collect();
    let sw = rows
        .iter()
        .map(|r| r.2.chars().count())
        .chain(["state".len()])
        .max()
        .unwrap_or(0);
    let line = |c: [&str; 7], state: &str| {
        format!(
            "  {:<w0$} {:<w1$} {:<w2$} {state} {:>w3$} {:>w4$} {:>w5$} {:>w6$}",
            c[0],
            c[1],
            c[2],
            c[3],
            c[4],
            c[5],
            c[6],
            w0 = w[0],
            w1 = w[1],
            w2 = w[2],
            w3 = w[3],
            w4 = w[4],
            w5 = w[5],
            w6 = w[6],
        )
    };
    let _ = writeln!(o, "{}  upstream", line(head, &format!("{:<sw$}", "state")));
    for ((cells, level, state), x) in rows.iter().zip(streams) {
        let padded = format!("{state:<sw$}");
        let state = level.map_or_else(|| padded.clone(), |l| color.level(l, &padded));
        let c = cells.each_ref().map(String::as_str);
        let _ = writeln!(
            o,
            "{}  {}",
            line(c, &state),
            x.upstream.as_deref().unwrap_or("-")
        );
    }
}

/// What a stream is doing, and whether that needs attention.
fn stream_state(s: &Stream) -> (String, Option<Level>) {
    let secs = |ms: u64| ms / 1000;
    match s.ttfb_ms {
        None => {
            // A player that gave up and asked again for the same bytes has waited since
            // its first try.
            let tries = if s.attempt > 1 {
                format!(" · try {}", s.attempt)
            } else {
                String::new()
            };
            let ms = s.waited_ms.max(s.age_ms);
            (format!("waiting {}s{tries}", secs(ms)), Some(Level::Warn))
        }
        Some(_) if s.idle_ms < STALL_MS => ("playing".to_owned(), None),
        // A paused player or a slow link: nothing for the relay to fix.
        Some(_) if s.client_holds => (format!("held by client {}s", secs(s.idle_ms)), None),
        Some(_) => {
            let hedging = if s.in_flight >= 2 { " · hedging" } else { "" };
            let level = if s.idle_ms >= LONG_STALL_MS {
                Level::Error
            } else {
                Level::Warn
            };
            (
                format!("stalled {}s{hedging}", secs(s.idle_ms)),
                Some(level),
            )
        }
    }
}

/// The item a media path is about: the id after `videos`, `audio` or `items`, else
/// the last path segment, with [`unsafe_char`]s replaced: the path is the client's.
fn item(path: &str) -> String {
    let path = path.split('?').next().unwrap_or(path);
    let segs: Vec<&str> = path.split('/').filter(|s| !s.is_empty()).collect();
    for w in segs.windows(2) {
        if ["videos", "audio", "items"]
            .iter()
            .any(|k| w[0].eq_ignore_ascii_case(k))
        {
            return printable(w[1]).into_owned();
        }
    }
    segs.last()
        .map_or_else(String::new, |s| printable(s).into_owned())
}

/// A client address with only its network part: `203.0.*.*`, `2001:db8:…`; --json has
/// the whole address.
fn mask(addr: &str) -> String {
    match addr.parse::<IpAddr>() {
        Ok(IpAddr::V4(a)) => {
            let o = a.octets();
            format!("{}.{}.*.*", o[0], o[1])
        }
        Ok(IpAddr::V6(a)) => {
            let s = a.segments();
            format!("{:x}:{:x}:…", s[0], s[1])
        }
        Err(_) => addr.to_owned(),
    }
}

/// Characters a terminal acts on or that reorder the text around them; text from
/// clients and upstreams can carry them.
pub fn unsafe_char(c: char) -> bool {
    c.is_control()
        || matches!(c, '\u{61c}' | '\u{200e}' | '\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
}

/// `s` with [`unsafe_char`]s replaced, for text output.
pub fn printable(s: &str) -> Cow<'_, str> {
    if s.contains(unsafe_char) {
        Cow::Owned(
            s.chars()
                .map(|c| if unsafe_char(c) { '\u{fffd}' } else { c })
                .collect(),
        )
    } else {
        Cow::Borrowed(s)
    }
}

pub fn plural(n: usize) -> &'static str {
    if n == 1 { "" } else { "s" }
}

pub fn cache(c: &CacheStats) -> String {
    let mut o = String::new();
    let _ = writeln!(
        o,
        "images   {} misses and {} redirects remembered",
        c.missing, c.redirects
    );
    let answered = c.fetched + c.redirect_hits + c.missing_hits + c.shed;
    let _ = writeln!(
        o,
        "since start  {answered} requests · upstream {} · via remembered redirect {} · \
         remembered 404 {} · shed 429 {}",
        c.fetched, c.redirect_hits, c.missing_hits, c.shed
    );
    for u in &c.upstreams {
        let limit = match (u.burst, u.per_sec) {
            (Some(b), Some(r)) => format!("limit {b} + {r}/s, {:.0} left", u.tokens),
            _ => "no limit set".to_owned(),
        };
        let paused = u
            .paused_secs
            .map_or_else(String::new, |s| format!(" · paused {s:.0}s"));
        let _ = writeln!(
            o,
            "upstream {} · {limit} · {} × 429 since start{paused}",
            u.upstream, u.limited
        );
    }
    o
}

/// `piano traffic`: today, the last 7 and 30 days per site, the last 30 days by kind,
/// and the last `days` days one by one. `now` is Unix seconds.
pub fn traffic(
    record: &Record,
    path: &str,
    today: NaiveDate,
    offset: FixedOffset,
    now: u64,
    days: usize,
) -> String {
    let mut o = String::new();
    let _ = writeln!(
        o,
        "{path} · updated {} ago · local days; this host is now at UTC{offset}",
        ago(now, record.updated)
    );
    o.push_str(
        "response bodies only; the network interface also carries headers, TLS and TCP \
         overhead and other traffic of the machine\n",
    );
    let back = |n: u64| today.checked_sub_days(Days::new(n)).unwrap_or(today);
    let spans = [
        ("today", sum_since(record, today)),
        ("last 7 days", sum_since(record, back(6))),
        ("last 30 days", sum_since(record, back(29))),
    ];
    let mut names: Vec<&String> = spans[2].1.keys().collect();
    names.sort_by_key(|n| std::cmp::Reverse(spans[2].1[*n].sent.total()));
    let w = names.iter().map(|n| n.len()).max().unwrap_or(0).max(5);
    let _ = writeln!(
        o,
        "\n  {:<w$} {:>21}  {:>21}  {:>21}",
        "", spans[0].0, spans[1].0, spans[2].0
    );
    let _ = writeln!(
        o,
        "  {:<w$} {:>10} {:>10}  {:>10} {:>10}  {:>10} {:>10}",
        "site", "sent", "fetched", "sent", "fetched", "sent", "fetched"
    );
    let total = |m: &BTreeMap<String, SiteBytes>| {
        let mut t = SiteBytes::default();
        for b in m.values() {
            t.add(b);
        }
        t
    };
    let mut row = |name: &str, cells: [SiteBytes; 3]| {
        let _ = writeln!(
            o,
            "  {name:<w$} {:>10} {:>10}  {:>10} {:>10}  {:>10} {:>10}",
            size(cells[0].sent.total()),
            size(cells[0].fetched.total()),
            size(cells[1].sent.total()),
            size(cells[1].fetched.total()),
            size(cells[2].sent.total()),
            size(cells[2].fetched.total()),
        );
    };
    for name in &names {
        row(
            name,
            spans
                .each_ref()
                .map(|(_, m)| m.get(*name).copied().unwrap_or_default()),
        );
    }
    if names.len() > 1 {
        row("total", spans.each_ref().map(|(_, m)| total(m)));
    }

    let _ = writeln!(o, "\n  last 30 days by kind, sent / fetched");
    let _ = write!(o, "  {:<w$}", "site");
    for k in Kind::ALL {
        let _ = write!(o, " {:>21}", k.as_str());
    }
    o.push('\n');
    for name in &names {
        let b = spans[2].1[*name];
        let _ = write!(o, "  {name:<w$}");
        for k in Kind::ALL {
            let _ = write!(
                o,
                " {:>21}",
                format!("{} / {}", size(b.sent.get(k)), size(b.fetched.get(k)))
            );
        }
        o.push('\n');
    }

    if days > 0 {
        let _ = writeln!(
            o,
            "\n  {:<10}  {:<w$} {:>10} {:>10}",
            "date", "site", "sent", "fetched"
        );
        for (date, sites) in record.days.iter().rev().take(days) {
            let mut first = true;
            for (name, b) in sites {
                let d = if first { date.as_str() } else { "" };
                first = false;
                let _ = writeln!(
                    o,
                    "  {d:<10}  {name:<w$} {:>10} {:>10}",
                    size(b.sent.total()),
                    size(b.fetched.total())
                );
            }
        }
    }
    o
}

pub fn upgrade(r: &UpgradeReply) -> String {
    let mut o = String::new();
    if r.ok {
        let _ = writeln!(
            o,
            "upgraded to {}: pid {} serves (ready after {} ms)",
            r.version.as_deref().unwrap_or("?"),
            r.new_pid.unwrap_or_default(),
            r.ready_ms.unwrap_or_default()
        );
        let _ = writeln!(
            o,
            "pid {} keeps {} media streams until they end, {} at most",
            r.old_pid,
            r.draining_streams,
            duration(r.drain_limit_secs)
        );
    } else {
        let _ = writeln!(
            o,
            "upgrade failed; pid {} still serves:
{}",
            r.old_pid,
            r.error.as_deref().unwrap_or("unknown error")
        );
    }
    o
}

pub fn reload(r: &ReloadReply) -> String {
    let mut o = String::new();
    if r.ok {
        o.push_str("reloaded\n");
        for w in &r.warnings {
            let _ = writeln!(o, "warning: {w}");
        }
        if !r.restart_needed.is_empty() {
            let _ = writeln!(o, "restart needed for: {}", r.restart_needed.join(", "));
            let _ = writeln!(o, "  → {}", piano::restart_hint(&r.restart_needed));
        }
    } else {
        let _ = writeln!(
            o,
            "reload failed; the running configuration is unchanged:\n{}",
            r.error.as_deref().unwrap_or("unknown error")
        );
    }
    o
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn logged_times_in_another_zone() {
        let east8 = FixedOffset::east_opt(8 * 3600).unwrap();
        let ts = "2026-11-20T20:01:02.345Z";
        assert_eq!(
            time_in(ts, &east8, "%m-%d %H:%M:%S").as_deref(),
            Some("11-21 04:01:02")
        );
        assert_eq!(time_in("garbled", &east8, "%H:%M:%S"), None);
    }

    #[test]
    fn durations() {
        assert_eq!(duration(40), "40s");
        assert_eq!(duration(300), "5m");
        assert_eq!(duration(7500), "2h 5m");
        assert_eq!(duration(3 * 86_400 + 4 * 3600 + 59), "3d 4h");
        assert_eq!(date(0), "1970-01-01");
    }

    #[test]
    fn traffic_spans_and_kinds() {
        use piano::traffic::{ByteKinds, Record};
        let bytes = |media, other| SiteBytes {
            sent: ByteKinds {
                media,
                other,
                ..ByteKinds::default()
            },
            fetched: ByteKinds {
                media,
                other,
                ..ByteKinds::default()
            },
        };
        let mut r = Record {
            updated: 1000,
            ..Record::default()
        };
        for (d, n) in [
            ("2026-11-20", 1),
            ("2026-11-15", 10),
            ("2026-10-25", 100),
            ("2026-10-01", 1000),
        ] {
            r.days.insert(
                d.into(),
                [
                    ("alpha".to_owned(), bytes(n, 1)),
                    ("beta".to_owned(), bytes(0, n)),
                ]
                .into(),
            );
        }
        let today = NaiveDate::from_ymd_opt(2026, 11, 20).unwrap();
        let offset = FixedOffset::east_opt(8 * 3600).unwrap();
        let out = traffic(&r, "/x/traffic.json", today, offset, 1060, 2);
        let line = |name: &str| {
            out.lines()
                .find(|l| l.trim_start().starts_with(name))
                .unwrap_or_else(|| panic!("{out}"))
                .split_whitespace()
                .collect::<Vec<_>>()
                .join(" ")
        };
        assert!(
            out.starts_with(
                "/x/traffic.json · updated 1m ago · local days; this host is now at UTC+08:00"
            ),
            "{out}"
        );
        // today / 7 days / 30 days; 2026-10-01 is outside all of them.
        assert_eq!(
            line("alpha"),
            "alpha 2 B 2 B 13 B 13 B 114 B 114 B",
            "{out}"
        );
        assert_eq!(line("total"), "total 3 B 3 B 24 B 24 B 225 B 225 B");
        assert!(out.contains("2026-11-20  alpha"), "{out}");
        assert!(!out.contains("2026-10-25  "), "{out}");
    }

    #[test]
    fn probe_notes_from_upstreams_are_printable() {
        let r = piano::probe::Report {
            schema: piano::probe::PROBE_SCHEMA,
            site: "media".into(),
            via: "relay",
            address: "127.0.0.1:443".into(),
            server_name: "media.example.com".into(),
            steps: vec![piano::probe::Step {
                user_agent: "piano/0".into(),
                name: "public",
                ok: true,
                status: Some(200),
                bytes: 10,
                first_byte_ms: Some(1),
                total_ms: 1,
                note: "Emby \u{1b}[2J4.9\u{9b}1m \u{202e}x".into(),
            }],
        };
        let out = probe(&r, Color(false));
        assert!(
            out.contains("Emby \u{fffd}[2J4.9\u{fffd}1m \u{fffd}x"),
            "{out:?}"
        );
    }

    #[test]
    fn sizes() {
        assert_eq!(size(812), "812 B");
        assert_eq!(size(3500), "3.42 KiB");
        assert_eq!(
            size(41 * 1024 * 1024 * 1024 + 300 * 1024 * 1024),
            "41.3 GiB"
        );
        assert_eq!(size(1 << 50), "1024.0 TiB");
    }
    fn stream(ttfb_ms: Option<u64>, idle_ms: u64) -> Stream {
        Stream {
            rid: "r".into(),
            site: "media".into(),
            client: Some("203.0.113.9".into()),
            path: "/emby/Videos/424242/stream.mkv?api_key=x".into(),
            range: Some("bytes=0-".into()),
            age_ms: 20_000,
            sent: 1 << 20,
            position: Some(1 << 30),
            size: Some(4 << 30),
            ttfb_ms,
            idle_ms,
            requests: 1,
            hedges: 0,
            resumes: 0,
            in_flight: 1,
            client_holds: false,
            upstream: Some("files.example.net".into()),
            attempt: 1,
            waited_ms: 20_000,
        }
    }

    #[test]
    fn stream_states() {
        let state = |s: &Stream| stream_state(s);
        assert_eq!(state(&stream(Some(180), 100)), ("playing".into(), None));
        let mut s = stream(Some(180), 5000);
        assert_eq!(state(&s), ("stalled 5s".into(), Some(Level::Warn)));
        s.in_flight = 2;
        assert_eq!(
            state(&s),
            ("stalled 5s · hedging".into(), Some(Level::Warn))
        );
        s.idle_ms = LONG_STALL_MS;
        assert_eq!(state(&s).1, Some(Level::Error));
        s.client_holds = true;
        assert_eq!(state(&s), ("held by client 15s".into(), None));
        s.ttfb_ms = None;
        assert_eq!(state(&s), ("waiting 20s".into(), Some(Level::Warn)));
        // A later try counts from the first one.
        (s.attempt, s.waited_ms) = (3, 31_000);
        assert_eq!(state(&s), ("waiting 31s · try 3".into(), Some(Level::Warn)));
    }

    #[test]
    fn items_and_masks() {
        assert_eq!(item("/emby/Videos/42/stream.mkv?api_key=x"), "42");
        assert_eq!(item("/Audio/7/universal"), "7");
        assert_eq!(item("/__cdn/play/abc.mp4"), "abc.mp4");
        // The path is the client's: a C1 control would reach the terminal.
        assert_eq!(item("/videos/k\u{9b}2J/stream.mkv"), "k\u{fffd}2J");
        assert_eq!(mask("203.0.113.9"), "203.0.*.*");
        assert_eq!(mask("2001:db8::1"), "2001:db8:…");
        assert_eq!(mask("bogus"), "bogus");
    }

    #[test]
    fn streams_are_one_line_each() {
        let mut o = String::new();
        streams(
            &mut o,
            &[stream(Some(180), 100), stream(None, 0)],
            Color(false),
        );
        let lines: Vec<&str> = o.lines().collect();
        assert_eq!(lines[1], "  media streams now");
        assert!(lines[2].starts_with("  site "), "{o}");
        for l in &lines[3..] {
            assert!(l.contains("203.0.*.*") && l.contains(" 424242 "), "{l}");
            assert!(l.contains("1.00 GiB / 4.00 GiB  25%"), "{l}");
            assert!(l.ends_with("  files.example.net"), "{l}");
        }
        assert!(lines[3].contains(" playing "), "{o}");
        assert!(lines[4].contains(" waiting 20s "), "{o}");
        assert_eq!(lines.len(), 5, "{o}");
    }
}
