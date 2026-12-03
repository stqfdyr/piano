//! Playback reports from clients: what the viewer saw (time to start, stalls, failed
//! fetches). A client's own log stays on the viewer's machine; the relay is the one
//! place where it meets the relay's view of the same requests. Answered here, never
//! relayed, and written into the access log line of the report request.

use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Where clients post reports, answered on every site.
pub const PATH: &str = "/__piano/report";
/// Longest report body; a report is a few short fields.
pub const MAX_BODY: usize = 1024;
/// Longest wait for a report body: a few hundred bytes are not slow to send.
pub const READ_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);

const MAX_MS: u64 = 86_400_000;
const MAX_POS: u64 = 7 * 86_400;
const MAX_KBPS: u64 = 10_000_000;
const MAX_VERSION: u64 = 1000;
const MAX_ITEM: usize = 64;
const MAX_WHY: usize = 80;
const FLAGS: [&str; 3] = ["seeked", "paused", "gave_up"];

#[derive(Debug, Error, PartialEq, Eq)]
pub enum ReportError {
    /// The serde text is not kept: it quotes what the client sent.
    #[error("not a report object")]
    Json,
    #[error("{0} is missing")]
    Missing(&'static str),
    #[error("{0} is not valid")]
    Invalid(&'static str),
}

/// The posted object. Unknown members are ignored, so a newer client is not refused.
#[derive(Deserialize)]
struct Posted {
    v: u64,
    kind: String,
    rid: String,
    item: Option<String>,
    /// Numbers may come with a fraction (player clocks are floats); they are rounded.
    ms: Option<f64>,
    pos: Option<f64>,
    cause: Option<String>,
    kbps: Option<f64>,
    #[serde(default)]
    flags: Vec<String>,
    why: Option<String>,
}

/// A checked report: every string is short visible ASCII, every number capped.
#[derive(Debug, Serialize, PartialEq, Eq)]
pub struct Report {
    v: u64,
    kind: &'static str,
    rid: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    item: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    ms: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pos: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    cause: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    kbps: Option<u64>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    flags: Vec<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    why: Option<String>,
}

impl Report {
    /// The report as one JSON object, for the access log.
    pub fn json(&self) -> String {
        serde_json::to_string(self).unwrap_or_else(|_| "null".to_owned())
    }
}

/// Checks a posted body. Members a kind does not use are dropped; those it needs must be
/// there: `ms` for `start` and `stall`, `cause` for `stall`, `why` for `fail`.
pub fn parse(body: &[u8]) -> Result<Report, ReportError> {
    let p: Posted = serde_json::from_slice(body).map_err(|_| ReportError::Json)?;
    if p.v == 0 || p.v > MAX_VERSION {
        return Err(ReportError::Invalid("v"));
    }
    let kind = match p.kind.as_str() {
        "start" => "start",
        "stall" => "stall",
        "fail" => "fail",
        _ => return Err(ReportError::Invalid("kind")),
    };
    if p.rid.len() != 16 || !p.rid.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(ReportError::Invalid("rid"));
    }
    let item = p.item.map(|s| text(s, MAX_ITEM, "item")).transpose()?;
    let mut r = Report {
        v: p.v,
        kind,
        rid: p.rid.to_ascii_lowercase(),
        item,
        ms: None,
        pos: p.pos.map(|n| count(n, MAX_POS, "pos")).transpose()?,
        cause: None,
        kbps: None,
        flags: Vec::new(),
        why: None,
    };
    match kind {
        "start" => {
            r.ms = Some(count(
                p.ms.ok_or(ReportError::Missing("ms"))?,
                MAX_MS,
                "ms",
            )?)
        }
        "stall" => {
            r.ms = Some(count(
                p.ms.ok_or(ReportError::Missing("ms"))?,
                MAX_MS,
                "ms",
            )?);
            r.cause = Some(match p.cause.as_deref() {
                Some("buffer") => "buffer",
                Some("seek") => "seek",
                Some(_) => return Err(ReportError::Invalid("cause")),
                None => return Err(ReportError::Missing("cause")),
            });
            r.kbps = p.kbps.map(|n| count(n, MAX_KBPS, "kbps")).transpose()?;
            for f in &p.flags {
                let known = FLAGS
                    .iter()
                    .find(|k| *k == f)
                    .ok_or(ReportError::Invalid("flags"))?;
                if !r.flags.contains(known) {
                    r.flags.push(known);
                }
            }
        }
        _ => {
            let why = p.why.ok_or(ReportError::Missing("why"))?;
            r.why = Some(text(why, MAX_WHY, "why")?);
        }
    }
    Ok(r)
}

/// A non-negative number, rounded and capped at `max`.
fn count(n: f64, max: u64, field: &'static str) -> Result<u64, ReportError> {
    if !n.is_finite() || n < 0.0 {
        return Err(ReportError::Invalid(field));
    }
    // Saturating: anything past u64 is past `max` too.
    Ok((n.round() as u64).min(max))
}

/// `s` when it is 1 to `max` bytes of visible ASCII or spaces.
fn text(s: String, max: usize, field: &'static str) -> Result<String, ReportError> {
    let ok =
        !s.is_empty() && s.len() <= max && s.bytes().all(|b| b == b' ' || b.is_ascii_graphic());
    if ok {
        Ok(s)
    } else {
        Err(ReportError::Invalid(field))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const RID: &str = "6b10c8dd0000000d";

    fn json(body: &str) -> Result<String, ReportError> {
        parse(body.as_bytes()).map(|r| r.json())
    }

    #[test]
    fn each_kind_keeps_only_its_members() {
        assert_eq!(
            json(
                r#"{"v":1,"kind":"start","rid":"6B10C8DD0000000D","item":"123","ms":2400,"pos":0,"cause":"seek","why":"x","new":true}"#
            ),
            Ok(format!(
                r#"{{"v":1,"kind":"start","rid":"{RID}","item":"123","ms":2400,"pos":0}}"#
            ))
        );
        assert_eq!(
            json(&format!(
                r#"{{"v":1,"kind":"stall","rid":"{RID}","ms":6200,"pos":1234,"cause":"buffer","kbps":180,"flags":["paused","gave_up","paused"]}}"#
            )),
            Ok(format!(
                r#"{{"v":1,"kind":"stall","rid":"{RID}","ms":6200,"pos":1234,"cause":"buffer","kbps":180,"flags":["paused","gave_up"]}}"#
            ))
        );
        assert_eq!(
            json(&format!(
                r#"{{"v":1,"kind":"fail","rid":"{RID}","why":"HTTP 502","ms":5}}"#
            )),
            Ok(format!(
                r#"{{"v":1,"kind":"fail","rid":"{RID}","why":"HTTP 502"}}"#
            ))
        );
    }

    #[test]
    fn numbers_are_capped() {
        let r = parse(format!(r#"{{"v":1,"kind":"stall","rid":"{RID}","ms":99999999999,"pos":1e300,"cause":"seek","kbps":99999999999}}"#).as_bytes()).unwrap();
        assert_eq!(
            (r.ms, r.pos, r.kbps),
            (Some(MAX_MS), Some(MAX_POS), Some(MAX_KBPS))
        );
        let r = parse(
            format!(
                r#"{{"v":1,"kind":"stall","rid":"{RID}","ms":6200.4,"pos":1234.56,"cause":"seek"}}"#
            )
            .as_bytes(),
        )
        .unwrap();
        assert_eq!(
            (r.ms, r.pos),
            (Some(6200), Some(1235)),
            "fractions are rounded"
        );
    }

    #[test]
    fn bad_reports_are_refused() {
        let cases = [
            ("[]", "not a report"),
            (
                r#"{"kind":"start","rid":"6b10c8dd0000000d","ms":1}"#,
                "not a report",
            ),
            (
                r#"{"v":0,"kind":"start","rid":"6b10c8dd0000000d","ms":1}"#,
                "v is not",
            ),
            (
                r#"{"v":1,"kind":"other","rid":"6b10c8dd0000000d"}"#,
                "kind is not",
            ),
            (r#"{"v":1,"kind":"start","rid":"6b10"}"#, "rid is not"),
            (
                r#"{"v":1,"kind":"start","rid":"6b10c8dd0000000d"}"#,
                "ms is missing",
            ),
            (
                r#"{"v":1,"kind":"stall","rid":"6b10c8dd0000000d","ms":1}"#,
                "cause is missing",
            ),
            (
                r#"{"v":1,"kind":"stall","rid":"6b10c8dd0000000d","ms":1,"cause":"x"}"#,
                "cause is not",
            ),
            (
                r#"{"v":1,"kind":"stall","rid":"6b10c8dd0000000d","ms":1,"cause":"seek","flags":["x"]}"#,
                "flags is not",
            ),
            (
                r#"{"v":1,"kind":"fail","rid":"6b10c8dd0000000d"}"#,
                "why is missing",
            ),
            (
                r#"{"v":1,"kind":"fail","rid":"6b10c8dd0000000d","why":"a\nb"}"#,
                "why is not",
            ),
            (
                r#"{"v":1,"kind":"start","rid":"6b10c8dd0000000d","ms":1,"item":""}"#,
                "item is not",
            ),
            (
                r#"{"v":1,"kind":"start","rid":"6b10c8dd0000000d","ms":-1}"#,
                "ms is not",
            ),
            (
                r#"{"v":"secret text","kind":"start","rid":"6b10c8dd0000000d","ms":1}"#,
                "not a report object",
            ),
        ];
        for (body, want) in cases {
            let e = parse(body.as_bytes()).unwrap_err().to_string();
            assert!(e.starts_with(want), "{body}: {e}");
        }
    }
}
