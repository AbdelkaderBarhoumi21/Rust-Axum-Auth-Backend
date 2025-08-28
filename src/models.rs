use chrono::prelude::*;
use serde::{Deserialize, Serialize};
#[derive(Debug, Deserialize, Serialize, Clone, Copy, sqlx::Type, PartialEq)]
#[sqlx(type_name = "user_role", rename_all = "lowercase")]
//sqlx::Type: Tells SQLx how to encode/decode this value when talking to the database.
//rename_all = "lowercase": Maps Rust variants to lowercase labels in Postgres
//type_name = "user_role": The name of the type in PostgreSQL. You must have an enum type on the DB side called user_role.
//sqlx::Type + attributes ensure proper mapping to the Postgres user_role enum ('admin','user').
pub enum UserRole {
    Admin,
    User,
}

impl UserRole {
    pub fn to_str(&self) -> &str {
        match self {
            UserRole::Admin => "admin",
            UserRole::User => "user",
        }
    }
}

#[derive(Debug, Deserialize, Serialize, sqlx::FromRow, sqlx::Type, Clone)]
pub struct User {
    pub id: uuid::Uuid,
    pub name: String,
    pub email: String,
    pub password: String,
    pub role: UserRole,
    pub verified: bool,
    pub verification_token: Option<String>,
    pub token_expires_at: Option<DateTime<Utc>>,
    #[serde(rename = "createAt")]
    pub created_at: Option<DateTime<Utc>>,
    #[serde(rename = "updateAt")]
    pub updated_at: Option<DateTime<Utc>>,
}
