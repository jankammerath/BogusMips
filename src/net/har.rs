//! HAR 1.2 (HTTP Archive) serialization for captured network flows.

use std::sync::Arc;
use std::time::SystemTime;

use time::OffsetDateTime;

use super::capture::Flow;
use super::http::Headers;
use crate::agent::json::JsonValue;

/// Serializes one or more captured flows into a HAR 1.2 JSON document.
pub fn flows_to_har(flows: &[Arc<Flow>]) -> String {
    let entries: Vec<JsonValue> = flows.iter().map(|f| flow_to_entry(f)).collect();
    let har = JsonValue::obj([(
        "log",
        JsonValue::obj([
            ("version", JsonValue::str("1.2")),
            (
                "creator",
                JsonValue::obj([
                    ("name", JsonValue::str("BogusMips")),
                    ("version", JsonValue::str(env!("CARGO_PKG_VERSION"))),
                ]),
            ),
            ("entries", JsonValue::Array(entries)),
        ]),
    )]);
    har.to_json_string()
}

/// Suggests a default filename when exporting one or more flows into a single `.har` file.
pub fn suggested_single_filename(flows: &[Arc<Flow>]) -> String {
    if let [only] = flows {
        suggested_flow_filename(only)
    } else {
        format!("bogusmips-{}-requests.har", flows.len())
    }
}

/// Suggests a unique, filesystem-safe `.har` filename for a single flow.
pub fn suggested_flow_filename(flow: &Flow) -> String {
    let method = safe_slug(&flow.method, 12);
    let host = safe_slug(&flow.host, 40);
    let path_part = flow
        .path
        .split('?')
        .next()
        .unwrap_or("")
        .trim_matches('/');
    let tail = path_part
        .rsplit('/')
        .find(|s| !s.is_empty())
        .map(|s| safe_slug(s, 32))
        .unwrap_or_default();
    if tail.is_empty() {
        format!("{:04}-{method}-{host}.har", flow.id)
    } else {
        format!("{:04}-{method}-{host}-{tail}.har", flow.id)
    }
}

fn safe_slug(raw: &str, max_len: usize) -> String {
    let mut out = String::new();
    let mut last_dash = false;
    for ch in raw.chars() {
        if out.len() >= max_len {
            break;
        }
        if ch.is_ascii_alphanumeric() || ch == '.' || ch == '_' || ch == '-' {
            out.push(ch);
            last_dash = false;
        } else if !last_dash && !out.is_empty() {
            out.push('-');
            last_dash = true;
        }
    }
    let trimmed = out.trim_matches(|c| c == '-' || c == '.');
    if trimmed.is_empty() {
        "item".to_owned()
    } else {
        trimmed.to_owned()
    }
}

fn flow_to_entry(flow: &Flow) -> JsonValue {
    let time_ms = flow
        .duration
        .map_or(0.0, |d| (d.as_secs_f64() * 1000.0 * 100.0).round() / 100.0);

    let mut entry_fields = vec![
        (
            "startedDateTime".to_owned(),
            JsonValue::str(format_iso8601(flow.started_at)),
        ),
        ("time".to_owned(), JsonValue::Number(time_ms)),
        ("request".to_owned(), request_to_json(flow)),
        ("response".to_owned(), response_to_json(flow)),
        ("cache".to_owned(), JsonValue::Object(Vec::new())),
        (
            "timings".to_owned(),
            JsonValue::obj([
                ("send", JsonValue::Number(0.0)),
                ("wait", JsonValue::Number(time_ms)),
                ("receive", JsonValue::Number(0.0)),
            ]),
        ),
    ];
    if let Some(err) = &flow.error {
        entry_fields.push(("comment".to_owned(), JsonValue::str(err)));
    }
    JsonValue::Object(entry_fields)
}

fn request_to_json(flow: &Flow) -> JsonValue {
    let url = flow.url();
    let query_string = parse_query_string(&flow.path);
    let cookies = parse_request_cookies(&flow.req_headers);
    let headers = headers_to_json(&flow.req_headers);

    let mut fields = vec![
        ("method".to_owned(), JsonValue::str(&flow.method)),
        ("url".to_owned(), JsonValue::str(url)),
        ("httpVersion".to_owned(), JsonValue::str("HTTP/1.1")),
        ("cookies".to_owned(), JsonValue::Array(cookies)),
        ("headers".to_owned(), JsonValue::Array(headers)),
        ("queryString".to_owned(), JsonValue::Array(query_string)),
        ("headersSize".to_owned(), JsonValue::Number(-1.0)),
        ("bodySize".to_owned(), JsonValue::Number(flow.req_body.len() as f64)),
    ];

    if !flow.req_body.is_empty() {
        let mime = flow
            .req_headers
            .get("content-type")
            .unwrap_or("application/octet-stream");
        let (decoded, _) = flow.decoded_request();
        let text = match std::str::from_utf8(&decoded) {
            Ok(s) => s.to_owned(),
            Err(_) => base64_encode(&decoded),
        };
        fields.push((
            "postData".to_owned(),
            JsonValue::obj([
                ("mimeType", JsonValue::str(mime)),
                ("text", JsonValue::str(text)),
            ]),
        ));
    }

    JsonValue::Object(fields)
}

fn response_to_json(flow: &Flow) -> JsonValue {
    let status = flow.status.unwrap_or(0);
    let status_text = if flow.status.is_some() {
        flow.reason.as_str()
    } else {
        flow.error.as_deref().unwrap_or("")
    };
    let cookies = parse_response_cookies(&flow.resp_headers);
    let headers = headers_to_json(&flow.resp_headers);
    let redirect_url = flow.resp_headers.get("location").unwrap_or("");
    let mime = flow
        .resp_headers
        .get("content-type")
        .unwrap_or("application/octet-stream");

    let (decoded, _) = flow.decoded_response();
    let mut content_fields = vec![
        ("size".to_owned(), JsonValue::Number(decoded.len() as f64)),
        ("mimeType".to_owned(), JsonValue::str(mime)),
    ];
    if !decoded.is_empty() {
        match std::str::from_utf8(&decoded) {
            Ok(text) => {
                content_fields.push(("text".to_owned(), JsonValue::str(text)));
            }
            Err(_) => {
                content_fields.push(("text".to_owned(), JsonValue::str(base64_encode(&decoded))));
                content_fields.push(("encoding".to_owned(), JsonValue::str("base64")));
            }
        }
    }

    JsonValue::obj([
        ("status", JsonValue::Number(f64::from(status))),
        ("statusText", JsonValue::str(status_text)),
        ("httpVersion", JsonValue::str("HTTP/1.1")),
        ("cookies", JsonValue::Array(cookies)),
        ("headers", JsonValue::Array(headers)),
        ("content", JsonValue::Object(content_fields)),
        ("redirectURL", JsonValue::str(redirect_url)),
        ("headersSize", JsonValue::Number(-1.0)),
        ("bodySize", JsonValue::Number(flow.resp_body.len() as f64)),
    ])
}

fn headers_to_json(headers: &Headers) -> Vec<JsonValue> {
    headers
        .0
        .iter()
        .map(|(name, value)| {
            JsonValue::obj([
                ("name", JsonValue::str(name)),
                ("value", JsonValue::str(value)),
            ])
        })
        .collect()
}

fn parse_query_string(path: &str) -> Vec<JsonValue> {
    let Some((_, query)) = path.split_once('?') else {
        return Vec::new();
    };
    let query = query.split('#').next().unwrap_or(query);
    if query.is_empty() {
        return Vec::new();
    }
    query
        .split('&')
        .filter(|pair| !pair.is_empty())
        .map(|pair| {
            let (name, value) = pair.split_once('=').unwrap_or((pair, ""));
            JsonValue::obj([
                ("name", JsonValue::str(percent_decode(name))),
                ("value", JsonValue::str(percent_decode(value))),
            ])
        })
        .collect()
}

fn parse_request_cookies(headers: &Headers) -> Vec<JsonValue> {
    let mut cookies = Vec::new();
    for (name, value) in &headers.0 {
        if !name.eq_ignore_ascii_case("cookie") {
            continue;
        }
        for pair in value.split(';') {
            let pair = pair.trim();
            if pair.is_empty() {
                continue;
            }
            let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
            cookies.push(JsonValue::obj([
                ("name", JsonValue::str(k.trim())),
                ("value", JsonValue::str(v.trim())),
            ]));
        }
    }
    cookies
}

fn parse_response_cookies(headers: &Headers) -> Vec<JsonValue> {
    let mut cookies = Vec::new();
    for (name, value) in &headers.0 {
        if !name.eq_ignore_ascii_case("set-cookie") {
            continue;
        }
        let first = value.split(';').next().unwrap_or("").trim();
        if let Some((k, v)) = first.split_once('=') {
            cookies.push(JsonValue::obj([
                ("name", JsonValue::str(k.trim())),
                ("value", JsonValue::str(v.trim())),
            ]));
        }
    }
    cookies
}

fn format_iso8601(ts: SystemTime) -> String {
    let dt = OffsetDateTime::from(ts);
    format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}.{:03}Z",
        dt.year(),
        u8::from(dt.month()),
        dt.day(),
        dt.hour(),
        dt.minute(),
        dt.second(),
        dt.millisecond()
    )
}

fn percent_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            b'%' if i + 2 < bytes.len() => {
                if let (Some(hi), Some(lo)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2])) {
                    out.push((hi << 4) | lo);
                    i += 3;
                    continue;
                }
                out.push(b'%');
                i += 1;
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn base64_encode(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = chunk[0];
        let b1 = chunk.get(1).copied().unwrap_or(0);
        let b2 = chunk.get(2).copied().unwrap_or(0);
        let n = (u32::from(b0) << 16) | (u32::from(b1) << 8) | u32::from(b2);
        out.push(TABLE[((n >> 18) & 0x3f) as usize] as char);
        out.push(TABLE[((n >> 12) & 0x3f) as usize] as char);
        if chunk.len() > 1 {
            out.push(TABLE[((n >> 6) & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(TABLE[(n & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::net::capture::{Capture, RequestInfo, Scheme};
    use crate::net::http::{Request, Response};
    use std::io::BufReader;

    fn sample_flows() -> Vec<Arc<Flow>> {
        let cap = Capture::new();

        let req1 = Request::read(&mut BufReader::new(
            &b"POST /v1/login?lang=en&q=hello+world HTTP/1.1\r\nHost: api.example\r\nCookie: sid=abc; theme=dark\r\nContent-Type: application/json\r\nContent-Length: 10\r\n\r\n{\"u\":\"me\"}"[..],
        ))
        .unwrap()
        .unwrap();
        let p1 = cap.start(&RequestInfo::from_request(
            Scheme::Https,
            "api.example:443",
            &req1,
            120,
        ));
        let resp1 = Response::read(
            &mut BufReader::new(
                &b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nSet-Cookie: tok=xyz; Path=/\r\nContent-Length: 11\r\n\r\n{\"ok\":true}"[..],
            ),
            "POST",
        )
        .unwrap();
        cap.finish_response(&p1, &resp1, 80);

        let req2 = Request::read(&mut BufReader::new(
            &b"GET /img/logo.png HTTP/1.1\r\nHost: cdn.example\r\n\r\n"[..],
        ))
        .unwrap()
        .unwrap();
        let p2 = cap.start(&RequestInfo::from_request(
            Scheme::Https,
            "cdn.example:443",
            &req2,
            40,
        ));
        let mut raw_resp2 =
            b"HTTP/1.1 200 OK\r\nContent-Type: image/png\r\nContent-Length: 4\r\n\r\n".to_vec();
        raw_resp2.extend_from_slice(&[0x89, 0x50, 0x4e, 0x47]);
        let resp2 = Response::read(&mut BufReader::new(&raw_resp2[..]), "GET").unwrap();
        cap.finish_response(&p2, &resp2, 60);

        cap.snapshot()
    }

    #[test]
    fn serializes_valid_har_with_text_and_binary_responses() {
        let flows = sample_flows();
        let har_str = flows_to_har(&flows);
        let parsed = JsonValue::parse(&har_str).expect("valid HAR JSON");

        let log = parsed.get("log").unwrap();
        assert_eq!(log.get("version").and_then(JsonValue::as_str), Some("1.2"));
        let entries = log.get("entries").and_then(JsonValue::as_array).unwrap();
        assert_eq!(entries.len(), 2);

        // First entry: JSON POST with query string and cookies.
        let req0 = entries[0].get("request").unwrap();
        assert_eq!(req0.get("method").and_then(JsonValue::as_str), Some("POST"));
        assert_eq!(
            req0.get("url").and_then(JsonValue::as_str),
            Some("https://api.example/v1/login?lang=en&q=hello+world")
        );
        let qs = req0.get("queryString").and_then(JsonValue::as_array).unwrap();
        assert_eq!(qs.len(), 2);
        assert_eq!(qs[1].get("value").and_then(JsonValue::as_str), Some("hello world"));
        assert_eq!(
            req0.get("postData")
                .and_then(|p| p.get("text"))
                .and_then(JsonValue::as_str),
            Some("{\"u\":\"me\"}")
        );
        let resp0 = entries[0].get("response").unwrap();
        assert_eq!(resp0.get("status").and_then(JsonValue::as_u64), Some(200));
        assert_eq!(
            resp0
                .get("content")
                .and_then(|c| c.get("text"))
                .and_then(JsonValue::as_str),
            Some("{\"ok\":true}")
        );

        // Second entry: binary PNG response encoded as base64.
        let content1 = entries[1].get("response").unwrap().get("content").unwrap();
        assert_eq!(
            content1.get("encoding").and_then(JsonValue::as_str),
            Some("base64")
        );
        assert_eq!(
            content1.get("text").and_then(JsonValue::as_str),
            Some("iVBORw==")
        );
    }

    #[test]
    fn generates_safe_har_filenames() {
        let flows = sample_flows();
        assert_eq!(
            suggested_flow_filename(&flows[0]),
            "0000-POST-api.example-login.har"
        );
        assert_eq!(
            suggested_single_filename(&flows),
            "bogusmips-2-requests.har"
        );
    }
}
