//! `Accept-Language` negotiation (PHP `AcceptLanguage`).

use std::sync::LazyLock;

use regex::Regex;

static TAG: LazyLock<Option<Regex>> = LazyLock::new(|| Regex::new(r"^[A-Za-z]{2,3}([_-][A-Za-z0-9]{2,8})*$").ok());

const MAX_ENTRIES: usize = 20;
const MAX_BYTES: usize = 1024;

/// Whether `tag` looks like a language tag (`en`, `sk-SK`, `pt_BR`).
pub(crate) fn is_tag(tag: &str) -> bool {
    TAG.as_ref().is_some_and(|pattern| pattern.is_match(tag))
}

/// PHP's `is_numeric` for a quality value.
fn php_number(value: &str) -> Option<f64> {
    let value = value
        .trim_start_matches([' ', '\t', '\n', '\r', '\x0B', '\x0C'])
        .trim_end_matches([' ', '\t', '\n', '\r', '\x0B', '\x0C']);
    let digits = value.strip_prefix(['+', '-']).unwrap_or(value);
    if digits.is_empty()
        || !digits
            .bytes()
            .all(|byte| byte.is_ascii_digit() || matches!(byte, b'.' | b'e' | b'E' | b'+' | b'-'))
    {
        return None;
    }
    value.parse().ok()
}

/// The tags of a header by quality, then position (PHP `AcceptLanguage::parse`).
pub(crate) fn parse(header: &str) -> Vec<String> {
    let mut end = header.len().min(MAX_BYTES);
    while !header.is_char_boundary(end) {
        end -= 1;
    }
    let mut entries: Vec<(String, f64, usize)> = Vec::new();
    for (position, part) in header[..end].split(',').take(MAX_ENTRIES).enumerate() {
        let mut pieces = super::php_trim(part).split(';');
        let tag = super::php_trim(pieces.next().unwrap_or("")).to_owned();
        let mut quality = 1.0_f64;
        for parameter in pieces {
            let parameter = super::php_trim(parameter);
            if let Some(value) = parameter.strip_prefix("q=")
                && let Some(number) = php_number(value)
            {
                quality = number;
            }
        }
        if quality <= 0.0 || (tag != "*" && !is_tag(&tag)) {
            continue;
        }
        entries.push((tag, quality, position));
    }
    entries.sort_by(|a, b| b.1.total_cmp(&a.1).then(a.2.cmp(&b.2)));
    entries.into_iter().map(|(tag, _, _)| tag).collect()
}

fn normalize(tag: &str) -> String {
    tag.replace('_', "-").to_lowercase()
}

/// The supported locale `tag` names, exactly or by its language (PHP `AcceptLanguage::match`).
pub(crate) fn matching(tag: &str, supported: &[String]) -> Option<String> {
    if !is_tag(tag) {
        return None;
    }
    let normalized = normalize(tag);
    if let Some(found) = supported.iter().find(|locale| normalize(locale) == normalized) {
        return Some(found.clone());
    }
    let language = normalized.split('-').next().unwrap_or("");
    supported.iter().find(|locale| normalize(locale) == language).cloned()
}

/// The locale a request asks for: the guard's explicit header, then `Accept-Language`.
pub(crate) fn negotiate(explicit: Option<&str>, accept: Option<&str>, supported: &[String]) -> Option<String> {
    if let Some(explicit) = explicit
        && let Some(found) = matching(super::php_trim(explicit), supported)
    {
        return Some(found);
    }
    let accept = accept.filter(|accept| !accept.is_empty())?;
    for tag in parse(accept) {
        if tag == "*" {
            return supported.first().cloned();
        }
        if let Some(found) = matching(&tag, supported) {
            return Some(found);
        }
    }
    None
}
