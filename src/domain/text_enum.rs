/*
 * chrono-ikepass
 * text_enum.rs
 *
 * Created by Kimiharu Miyakoshi on 2026/12/15.
 * Copyright © 2003-2026 Chronosystem Co., Ltd.
 * SPDX-License-Identifier: MIT OR Apache-2.0
 */

//! A closed set of values stored and exchanged as fixed lowercase text.

/// Error for a string outside a closed set. The set is named so a log line says which one.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("unknown {set} value")]
pub struct UnknownValue {
    pub set: &'static str,
}

/// Defines an enum whose variants have fixed spellings (the database, JSON and URL form).
///
/// Generates `ALL`, `as_str`, `Display`, `FromStr`, and serde impls that use the same spellings.
macro_rules! text_enum {
    (
        $(#[$meta:meta])*
        $vis:vis enum $name:ident {
            $($(#[$vmeta:meta])* $variant:ident = $text:literal),+ $(,)?
        }
    ) => {
        $(#[$meta])*
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
        $vis enum $name {
            $($(#[$vmeta])* $variant),+
        }

        impl $name {
            /// Every variant, in declaration order.
            pub const ALL: &'static [$name] = &[$($name::$variant),+];

            /// The stored and serialized spelling.
            #[must_use]
            pub const fn as_str(self) -> &'static str {
                match self {
                    $($name::$variant => $text),+
                }
            }
        }

        impl ::std::fmt::Display for $name {
            fn fmt(&self, f: &mut ::std::fmt::Formatter<'_>) -> ::std::fmt::Result {
                f.pad(self.as_str())
            }
        }

        impl ::std::str::FromStr for $name {
            type Err = $crate::domain::text_enum::UnknownValue;

            fn from_str(s: &str) -> Result<Self, Self::Err> {
                match s {
                    $($text => Ok($name::$variant),)+
                    _ => Err($crate::domain::text_enum::UnknownValue { set: stringify!($name) }),
                }
            }
        }

        impl ::serde::Serialize for $name {
            fn serialize<S: ::serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
                s.serialize_str(self.as_str())
            }
        }

        impl<'de> ::serde::Deserialize<'de> for $name {
            fn deserialize<D: ::serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
                let s = <::std::borrow::Cow<'de, str> as ::serde::Deserialize>::deserialize(d)?;
                s.parse().map_err(::serde::de::Error::custom)
            }
        }
    };
}

pub(crate) use text_enum;

/// The quoted values of the last `CHECK (<column> IN (...))` in a migration, for the spelling tests.
#[cfg(test)]
pub(crate) fn check_values(sql: &str, column: &str) -> Vec<String> {
    let open = format!("CHECK ({column} IN (");
    let start = sql.rfind(&open).expect("no CHECK for the column") + open.len();
    let end = start + sql[start..].find(')').expect("unclosed CHECK");
    let mut values: Vec<String> = sql[start..end]
        .split(',')
        .map(|v| v.trim().trim_matches('\'').to_owned())
        .collect();
    values.sort();
    values
}

/// The spellings of a closed set, sorted like `check_values`.
#[cfg(test)]
pub(crate) fn spellings<T: std::fmt::Display>(all: &[T]) -> Vec<String> {
    let mut values: Vec<String> = all.iter().map(ToString::to_string).collect();
    values.sort();
    values
}
