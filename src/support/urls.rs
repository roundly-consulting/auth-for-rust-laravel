//! Frontend links (PHP `UrlTemplate`): `{frontend}`, `{app}`, `{guard}`, `{email}` and `{token}`,
//! the last three `rawurlencode`d.

use std::fmt::Write;

/// RFC 3986 encoding as PHP's `rawurlencode`: everything but `A-Za-z0-9-_.~` as `%XX`.
pub(crate) fn rawurlencode(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for byte in value.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~') {
            out.push(char::from(byte));
        } else {
            let _ = write!(out, "%{byte:02X}");
        }
    }
    out
}

/// PHP's `strtr($template, $pairs)`: one pass, the longest key at each position wins, replaced
/// text is never scanned again.
pub(crate) fn strtr(template: &str, pairs: &[(&str, String)]) -> String {
    let mut out = String::with_capacity(template.len());
    let mut rest = template;
    'scan: while !rest.is_empty() {
        let mut best: Option<(&str, &String)> = None;
        for (key, value) in pairs {
            if !key.is_empty() && rest.starts_with(key) && best.is_none_or(|(found, _)| key.len() > found.len()) {
                best = Some((key, value));
            }
        }
        if let Some((key, value)) = best {
            out.push_str(value);
            rest = &rest[key.len()..];
            continue 'scan;
        }
        let mut chars = rest.chars();
        if let Some(character) = chars.next() {
            out.push(character);
        }
        rest = chars.as_str();
    }
    out
}

/// The application URL without a trailing slash (`http://localhost` when unset).
pub(crate) fn app_url() -> String {
    let url = laravel::context::Context::current()
        .map(|_| laravel::config().app.url.clone())
        .filter(|url| !url.is_empty())
        .unwrap_or_else(|| "http://localhost".to_owned());
    url.trim_end_matches('/').to_owned()
}

/// Renders `template` for `guard`.
pub(crate) fn render(template: &str, frontend: Option<&str>, guard: &str, token: &str, email: Option<&str>) -> String {
    let app = app_url();
    let frontend = frontend
        .filter(|url| !url.trim().is_empty())
        .map_or_else(|| app.clone(), |url| url.trim_end_matches('/').to_owned());
    strtr(
        template,
        &[
            ("{frontend}", frontend),
            ("{app}", app),
            ("{guard}", rawurlencode(guard)),
            ("{email}", rawurlencode(email.unwrap_or(""))),
            ("{token}", rawurlencode(token)),
        ],
    )
}
