//! Users as seen through the IdP (design §5.1, §5.4).

use sqlx::SqliteConnection;
use uuid::Uuid;

use crate::config::{ClassRule, Locale};
use crate::domain::login::LoginBase;
use crate::storage::now_ms;

/// Design §5.4: rules are checked top to bottom; the first group match wins, then
/// `default_class`. `None` means device issuance must be refused.
pub fn map_class(groups: &[String], rules: &[ClassRule], default_class: &str) -> Option<String> {
    rules
        .iter()
        .find(|r| groups.iter().any(|g| g == &r.idp_group))
        .map(|r| r.class.clone())
        .or_else(|| (!default_class.is_empty()).then(|| default_class.to_owned()))
}

#[derive(Debug, thiserror::Error)]
pub enum UserError {
    #[error("no usable login name could be derived from the IdP claims")]
    NoLoginBase,
    #[error("login name {0:?} already belongs to another IdP account")]
    LoginBaseTaken(String),
    #[error("database: {0}")]
    Db(#[from] sqlx::Error),
}

/// Profile values taken from a validated login.
#[derive(Debug, Clone)]
pub struct Profile<'a> {
    pub iss: &'a str,
    pub sub: &'a str,
    pub username: Option<&'a str>,
    pub email: Option<&'a str>,
    pub display_name: Option<&'a str>,
    pub groups: &'a [String],
    pub vpn_class: Option<&'a str>,
    /// UI language at sign-in: the language of later notifications.
    pub locale: Option<Locale>,
}

#[derive(Debug, Clone)]
pub struct User {
    pub id: Uuid,
    pub login_base: String,
    pub email: Option<String>,
    pub display_name: Option<String>,
    pub vpn_class: Option<String>,
    pub locale: Option<Locale>,
}

/// Inserts or refreshes the user row. An existing user keeps its `login_base`
/// so device login names never change underneath the user.
pub async fn upsert(conn: &mut SqliteConnection, p: &Profile<'_>) -> Result<User, UserError> {
    let now = now_ms();
    let groups = serde_json::to_string(p.groups).unwrap_or_else(|_| "[]".into());
    let existing: Option<(Uuid, String)> =
        sqlx::query_as("SELECT id, login_base FROM users WHERE iss = ?1 AND sub = ?2")
            .bind(p.iss)
            .bind(p.sub)
            .fetch_optional(&mut *conn)
            .await?;
    let (id, login_base) = match existing {
        Some((id, base)) => {
            sqlx::query(
                "UPDATE users SET email = ?2, display_name = ?3, groups = ?4, vpn_class = ?5, \
                 updated_at = ?6, last_login_at = ?6, locale = COALESCE(?7, locale) WHERE id = ?1",
            )
            .bind(id)
            .bind(p.email)
            .bind(p.display_name)
            .bind(&groups)
            .bind(p.vpn_class)
            .bind(now)
            .bind(p.locale.map(Locale::as_str))
            .execute(&mut *conn)
            .await?;
            (id, base)
        }
        None => {
            let base = p
                .username
                .and_then(|u| LoginBase::normalize(u).ok())
                .or_else(|| p.email.and_then(|e| LoginBase::normalize(e).ok()))
                .ok_or(UserError::NoLoginBase)?;
            let taken: Option<i64> = sqlx::query_scalar("SELECT 1 FROM users WHERE login_base = ?1")
                .bind(base.as_str())
                .fetch_optional(&mut *conn)
                .await?;
            if taken.is_some() {
                // Design N-7: an administrator resolves collisions. No silent renaming.
                return Err(UserError::LoginBaseTaken(base.as_str().to_owned()));
            }
            let id = Uuid::now_v7();
            sqlx::query(
                "INSERT INTO users (id, iss, sub, login_base, email, display_name, groups, vpn_class, \
                 created_at, updated_at, last_login_at, locale) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?9, ?9, ?10)",
            )
            .bind(id)
            .bind(p.iss)
            .bind(p.sub)
            .bind(base.as_str())
            .bind(p.email)
            .bind(p.display_name)
            .bind(&groups)
            .bind(p.vpn_class)
            .bind(now)
            .bind(p.locale.map(Locale::as_str))
            .execute(&mut *conn)
            .await?;
            (id, base.as_str().to_owned())
        }
    };
    Ok(User {
        id,
        login_base,
        email: p.email.map(str::to_owned),
        display_name: p.display_name.map(str::to_owned),
        vpn_class: p.vpn_class.map(str::to_owned),
        locale: p.locale,
    })
}

pub async fn get(conn: &mut SqliteConnection, id: Uuid) -> Result<Option<User>, sqlx::Error> {
    type Row = (
        Uuid,
        String,
        Option<String>,
        Option<String>,
        Option<String>,
        Option<String>,
    );
    let row: Option<Row> = sqlx::query_as(
        "SELECT id, login_base, email, display_name, vpn_class, locale FROM users WHERE id = ?1",
    )
    .bind(id)
    .fetch_optional(&mut *conn)
    .await?;
    Ok(
        row.map(|(id, login_base, email, display_name, vpn_class, locale)| User {
            id,
            login_base,
            email,
            display_name,
            vpn_class,
            locale: locale.as_deref().and_then(crate::i18n::parse_tag),
        }),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rules() -> Vec<ClassRule> {
        [
            ("vpn-admins", "vg:admin"),
            ("staff", "vg:staff"),
            ("contractors", "vg:contractor"),
        ]
        .into_iter()
        .map(|(g, c)| ClassRule {
            idp_group: g.into(),
            class: c.into(),
        })
        .collect()
    }

    fn g(list: &[&str]) -> Vec<String> {
        list.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn first_rule_wins_in_config_order() {
        // Group order in the token does not matter; rule order does.
        assert_eq!(
            map_class(&g(&["staff", "vpn-admins"]), &rules(), ""),
            Some("vg:admin".into())
        );
        assert_eq!(
            map_class(&g(&["contractors"]), &rules(), ""),
            Some("vg:contractor".into())
        );
    }

    #[test]
    fn default_class_and_refusal() {
        assert_eq!(
            map_class(&g(&["other"]), &rules(), "vg:default"),
            Some("vg:default".into())
        );
        assert_eq!(map_class(&g(&["other"]), &rules(), ""), None);
        assert_eq!(map_class(&[], &[], ""), None);
        // Exact, case-sensitive match.
        assert_eq!(map_class(&g(&["Staff"]), &rules(), ""), None);
    }
}
