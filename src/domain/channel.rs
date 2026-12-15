//! Where a notification is delivered. The spellings are the `outbox.channel` CHECK values and
//! the `channel` metric label.

use super::text_enum::text_enum;

text_enum! {
    /// A delivery channel.
    pub enum Channel {
        Email = "email",
        Webhook = "webhook",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn spellings_match_the_database_check() {
        use crate::domain::text_enum::{check_values, spellings};
        let sql = include_str!("../../migrations/sqlite/0001_init.sql");
        assert_eq!(check_values(sql, "channel"), spellings(Channel::ALL));
        assert!("sms".parse::<Channel>().is_err());
    }
}
