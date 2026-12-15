/*
 * chrono-ikepass
 * purpose.rs
 *
 * Created by Kimiharu Miyakoshi on 2026/12/15.
 * Copyright © 2003-2026 Chronosystem Co., Ltd.
 * SPDX-License-Identifier: MIT OR Apache-2.0
 */

//! Why a sign-in was started (design §2.4, §2.5, §4.3). The spellings are the `oidc_flows.purpose`
//! CHECK values, the `/login?purpose=` query and the audit details.

use super::text_enum::text_enum;

text_enum! {
    /// What a sign-in is for. `Issue` and `Approve` are step-ups.
    pub enum Purpose {
        Login = "login",
        Issue = "issue",
        Approve = "approve",
    }
}

impl Purpose {
    /// Issuance and approval ask for a fresh sign-in.
    #[must_use]
    pub const fn is_step_up(self) -> bool {
        matches!(self, Self::Issue | Self::Approve)
    }

    /// `/login` with this purpose, as the redirect target of a stale session.
    #[must_use]
    pub const fn login_path(self) -> &'static str {
        match self {
            Self::Login => "/login",
            Self::Issue => "/login?purpose=issue",
            Self::Approve => "/login?purpose=approve",
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn spellings_and_paths_agree() {
        for p in Purpose::ALL {
            assert_eq!(p.as_str().parse::<Purpose>(), Ok(*p));
            if *p != Purpose::Login {
                assert_eq!(p.login_path(), format!("/login?purpose={p}"));
            }
        }
        assert!("Issue".parse::<Purpose>().is_err());
        assert_eq!(Purpose::ALL.iter().filter(|p| p.is_step_up()).count(), 2);
    }

    #[test]
    fn spellings_match_the_database_check() {
        use crate::domain::text_enum::{check_values, spellings};
        let sql = include_str!("../../migrations/sqlite/0003_approval_dae.sql");
        assert_eq!(check_values(sql, "purpose"), spellings(Purpose::ALL));
    }
}
