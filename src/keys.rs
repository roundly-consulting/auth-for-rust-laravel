//! The key type of every account (the PHP twin's `authentication.key_type`), chosen at build time
//! because a model's field type can't follow runtime config.
//!
//! The default build keys accounts by integer (`AUTHENTICATION_KEY_TYPE=bigint`). The `uuid-keys`
//! feature keys them by UUID (`uuid`), the `ulid-keys` feature by ULID (`ulid`); both switch
//! refresh-tokens and passkeys to the same owner type, because the morph columns are shared.
//! `AUTHENTICATION_KEY_TYPE` must name the build's type or the boot stops.

use package_toolkit_for_rust_laravel::reference::RefKey;

#[cfg(all(feature = "ulid-keys", feature = "uuid-keys"))]
compile_error!("enable one of the `ulid-keys` and `uuid-keys` features, not both");

/// An account's key: an integer by default.
#[cfg(not(any(feature = "ulid-keys", feature = "uuid-keys")))]
pub type AccountKey = i64;
/// An account's key (the `ulid-keys` feature): bound, stored and printed lower case, as PHP's
/// `HasUlids` stores it.
#[cfg(feature = "ulid-keys")]
pub type AccountKey = package_toolkit_for_rust_laravel::ulid::LowerUlid;
/// An account's key (the `uuid-keys` feature).
#[cfg(feature = "uuid-keys")]
pub type AccountKey = laravel::str::Uuid;

/// The account key type this build stores (`bigint`, `ulid` or `uuid`): what
/// `AUTHENTICATION_KEY_TYPE` must say.
#[must_use]
pub const fn account_key_type() -> &'static str {
    if cfg!(feature = "ulid-keys") {
        "ulid"
    } else if cfg!(feature = "uuid-keys") {
        "uuid"
    } else {
        "bigint"
    }
}

/// The key type in an error message: `integer`, `ULID` or `UUID`.
#[must_use]
pub(crate) const fn described() -> &'static str {
    if cfg!(feature = "ulid-keys") {
        "ULID"
    } else if cfg!(feature = "uuid-keys") {
        "UUID"
    } else {
        "integer"
    }
}

/// `key` as this build's account key, only in its canonical spelling, so one account never answers
/// to two keys: an integer as `5` or `"5"` (never `"05"`, `"+5"` or `" 5"`); a UUID in its
/// lowercase hyphenated form; a ULID in its 26 characters, all lower case (as PHP's `HasUlids`
/// stores it and this build writes it) or all upper case (as `laravel::str::Ulid` prints it), never
/// mixed.
#[must_use]
pub(crate) fn parse(key: &RefKey) -> Option<AccountKey> {
    #[cfg(not(any(feature = "ulid-keys", feature = "uuid-keys")))]
    {
        key.as_int()
    }
    #[cfg(feature = "uuid-keys")]
    {
        let RefKey::String(text) = key else {
            return None;
        };
        text.parse::<AccountKey>().ok().filter(|uuid| uuid.to_string() == *text)
    }
    #[cfg(feature = "ulid-keys")]
    {
        let RefKey::String(text) = key else {
            return None;
        };
        // `LowerUlid` reads either case and refuses a mixed one.
        text.parse::<AccountKey>().ok()
    }
}

/// [`parse`] for a key in a string (a token's `sub`, a command argument).
#[must_use]
pub(crate) fn parse_str(key: &str) -> Option<AccountKey> {
    parse(&RefKey::String(key.to_owned()))
}

/// An account key as the reference key a model carries.
#[must_use]
#[allow(clippy::trivially_copy_pass_by_ref)] // `AccountKey` is `Copy` in every build; one signature for all
pub(crate) fn to_ref(id: &AccountKey) -> RefKey {
    RefKey::from(*id)
}

/// Checks `AUTHENTICATION_KEY_TYPE` (trimmed, any case; blank means `bigint`) against this build:
/// the problem, naming the key, when it doesn't match.
pub(crate) fn problem(raw: &str) -> Option<String> {
    let key_type = raw.trim().to_ascii_lowercase();
    let key_type = if key_type.is_empty() {
        "bigint".to_owned()
    } else {
        key_type
    };
    if !matches!(key_type.as_str(), "bigint" | "uuid" | "ulid") {
        return Some(format!(
            "authentication.key_type [AUTHENTICATION_KEY_TYPE] must be one of bigint, uuid, ulid; [{raw}] given."
        ));
    }
    (key_type != account_key_type()).then(|| {
        format!(
            "authentication.key_type [AUTHENTICATION_KEY_TYPE] is {key_type}, but this build stores {} account keys (enable the `uuid-keys` or `ulid-keys` feature for another).",
            account_key_type()
        )
    })
}

/// A new random key of this build's type, for factories.
#[must_use]
pub(crate) fn fake(fake: &mut laravel::model::Faker) -> AccountKey {
    #[cfg(not(any(feature = "ulid-keys", feature = "uuid-keys")))]
    {
        fake.number(1_i64..=100_000)
    }
    #[cfg(feature = "uuid-keys")]
    {
        let _ = fake;
        laravel::str::uuid7()
    }
    #[cfg(feature = "ulid-keys")]
    {
        let _ = fake;
        AccountKey::generate()
    }
}

/// A fresh key for a new account row (PHP's `HasUuids` / `HasUlids`); integer keys come from the
/// database.
#[cfg(any(feature = "ulid-keys", feature = "uuid-keys"))]
#[must_use]
pub(crate) fn new_key() -> AccountKey {
    #[cfg(feature = "uuid-keys")]
    {
        laravel::str::uuid7()
    }
    #[cfg(feature = "ulid-keys")]
    {
        AccountKey::generate()
    }
}

/// Adds the `{name}_type` / `{name}_id` morph columns typed for this build.
pub(crate) fn account_morphs(table: &mut laravel::db::schema::Blueprint, name: &str, nullable: bool) {
    #[cfg(not(any(feature = "ulid-keys", feature = "uuid-keys")))]
    if nullable {
        table.nullable_morphs(name);
    } else {
        table.morphs(name);
    }
    #[cfg(feature = "uuid-keys")]
    if nullable {
        table.nullable_uuid_morphs(name);
    } else {
        table.uuid_morphs(name);
    }
    #[cfg(feature = "ulid-keys")]
    if nullable {
        table.nullable_ulid_morphs(name);
    } else {
        table.ulid_morphs(name);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_setting_must_name_the_build() {
        assert_eq!(problem(account_key_type()), None);
        assert_eq!(problem(&format!(" {} ", account_key_type().to_uppercase())), None);
        assert!(problem("foo").is_some_and(|problem| problem.contains("AUTHENTICATION_KEY_TYPE")));
        let other = if account_key_type() == "uuid" { "ulid" } else { "uuid" };
        assert!(problem(other).is_some_and(|problem| problem.contains("this build stores")));
        assert_eq!(problem("").is_none(), account_key_type() == "bigint");
    }

    #[cfg(not(any(feature = "ulid-keys", feature = "uuid-keys")))]
    #[test]
    fn integer_keys_are_canonical() {
        assert_eq!(parse(&RefKey::Int(7)), Some(7));
        assert_eq!(parse_str("7"), Some(7));
        for spelling in ["05", "+5", " 5", "abc", "9223372036854775808"] {
            assert_eq!(parse_str(spelling), None, "{spelling}");
        }
        assert_eq!(to_ref(&7), RefKey::Int(7));
        assert_eq!((account_key_type(), described()), ("bigint", "integer"));
    }

    #[cfg(feature = "uuid-keys")]
    #[test]
    fn uuid_keys_are_lowercase_hyphenated() {
        let key = laravel::str::uuid7();
        assert_eq!(parse_str(&key.to_string()), Some(key));
        assert_eq!(parse_str(&key.to_string().to_uppercase()), None);
        assert_eq!(parse_str(&key.simple().to_string()), None);
        assert_eq!(parse(&RefKey::Int(5)), None);
        assert_eq!(parse(&to_ref(&key)), Some(key));
        assert_eq!((account_key_type(), described()), ("uuid", "UUID"));
        assert_ne!(new_key(), new_key());
    }

    #[cfg(feature = "ulid-keys")]
    #[test]
    fn ulid_keys_are_upper_or_lower_case() {
        let key = AccountKey::generate();
        let lower = key.to_string();
        assert_eq!(lower, lower.to_lowercase(), "PHP's `HasUlids` spelling");
        let upper = lower.to_uppercase();
        assert_eq!(parse_str(&lower), Some(key));
        assert_eq!(parse_str(&upper), Some(key));
        let mixed = format!("{}{}", &upper[..13], upper[13..].to_lowercase());
        assert_eq!(parse_str(&mixed), None);
        assert_eq!(parse(&RefKey::Int(5)), None);
        assert_eq!(parse(&to_ref(&key)), Some(key));
        assert_eq!((account_key_type(), described()), ("ulid", "ULID"));
        assert_ne!(new_key(), new_key());
    }
}
