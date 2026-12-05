//! JSON exactly as PHP's `json_encode` writes it with no flags (what Laravel's `JsonResponse`
//! sends): compact, `/` escaped as `\/`, every non-ASCII character as a `\uXXXX` UTF-16 escape.
//! The package's responses go through it so the bytes match the PHP twin's.

use std::fmt::Write;

use laravel::axum::body::Body;
use laravel::http::Response;
use laravel::http::header::{CACHE_CONTROL, CONTENT_TYPE, HeaderValue, PRAGMA, RETRY_AFTER};
use serde_json::Value;

/// `value` encoded as PHP encodes it.
#[must_use]
pub fn encode(value: &Value) -> String {
    let mut out = String::new();
    write_value(&mut out, value);
    out
}

fn write_value(out: &mut String, value: &Value) {
    match value {
        Value::Null => out.push_str("null"),
        Value::Bool(flag) => out.push_str(if *flag { "true" } else { "false" }),
        Value::Number(number) => {
            let _ = write!(out, "{number}");
        }
        Value::String(text) => write_string(out, text),
        Value::Array(items) => {
            out.push('[');
            for (index, item) in items.iter().enumerate() {
                if index > 0 {
                    out.push(',');
                }
                write_value(out, item);
            }
            out.push(']');
        }
        Value::Object(map) => {
            // PHP encodes an empty array as `[]`, never `{}`.
            if map.is_empty() {
                out.push_str("[]");
                return;
            }
            out.push('{');
            for (index, (key, item)) in map.iter().enumerate() {
                if index > 0 {
                    out.push(',');
                }
                write_string(out, key);
                out.push(':');
                write_value(out, item);
            }
            out.push('}');
        }
    }
}

fn write_string(out: &mut String, text: &str) {
    out.push('"');
    for character in text.chars() {
        match character {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '/' => out.push_str("\\/"),
            '\u{08}' => out.push_str("\\b"),
            '\u{0c}' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            character if (character as u32) < 0x20 || (character as u32) > 0x7f => {
                let mut units = [0_u16; 2];
                for unit in character.encode_utf16(&mut units) {
                    let _ = write!(out, "\\u{unit:04x}");
                }
            }
            character => out.push(character),
        }
    }
    out.push('"');
}

/// A JSON response with PHP's bytes, `status` and Laravel's default `Cache-Control`.
pub fn response(status: u16, value: &Value) -> Response {
    let mut response = http_response(status, encode(value));
    response
        .headers_mut()
        .insert(CACHE_CONTROL, HeaderValue::from_static("no-cache, private"));
    response
}

/// A JSON error response: PHP's bytes, `no-store` caching and an optional `Retry-After`.
pub fn error_response(status: u16, value: &Value, retry_after: Option<u64>) -> Response {
    let mut response = http_response(status, encode(value));
    let headers = response.headers_mut();
    headers.insert(CACHE_CONTROL, HeaderValue::from_static("no-store, private"));
    headers.insert(PRAGMA, HeaderValue::from_static("no-cache"));
    if let Some(seconds) = retry_after {
        headers.insert(RETRY_AFTER, HeaderValue::from(seconds));
    }
    response
}

fn http_response(status: u16, body: String) -> Response {
    let mut response = Response::from_http(laravel::axum::http::Response::new(Body::from(body)));
    *response.status_mut() =
        laravel::http::StatusCode::from_u16(status).unwrap_or(laravel::http::StatusCode::INTERNAL_SERVER_ERROR);
    response
        .headers_mut()
        .insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
    response
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn it_encodes_like_php() {
        assert_eq!(
            encode(&json!({"a": "x/y", "b": "č€😀", "c": [], "d": {}, "e": null, "f": [1, true]})),
            r#"{"a":"x\/y","b":"\u010d\u20ac\ud83d\ude00","c":[],"d":[],"e":null,"f":[1,true]}"#
        );
        assert_eq!(encode(&json!("\u{1}\u{7f}")), "\"\\u0001\u{7f}\"");
    }
}
