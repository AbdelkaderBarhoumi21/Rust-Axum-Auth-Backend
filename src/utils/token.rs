use axum::http::StatusCode;
use chrono::{Duration, Utc};
use jsonwebtoken::{decode, encode, Algorithm, DecodingKey, EncodingKey, Header, Validation};
use serde::{Deserialize, Serialize};

use crate::error::{ErrorMessage, HttpError};

/// The payload (claims) we embed inside the JWT.
/// - `sub`: subject (typically the user ID)
/// - `iat`: issued-at timestamp (seconds since Unix epoch)
/// - `exp`: expiration timestamp (seconds since Unix epoch)
#[derive(Debug, Serialize, Deserialize)]
pub struct TokenClaims {
    pub sub: String,
    pub iat: usize,
    pub exp: usize,
}

/// Create (sign) a JWT for a given user.
///
/// Arguments:
/// - `user_id`: the subject of the token (who the token belongs to)
/// - `secret`: the symmetric secret used to sign the token (HS256)
/// - `expires_in_seconds`: how long the token should live (in **seconds**)
///
/// Returns:
/// - `Ok(String)`: the compact JWT string
/// - `Err(jsonwebtoken::errors::Error)`: if encoding fails or input is invalid
pub fn create_token(
    user_id: &str,
    secret: &[u8],
    expires_in_seconds: i64,
) -> Result<String, jsonwebtoken::errors::Error> {
    // Basic guard: do not create a token with an empty subject
    if user_id.is_empty() {
        return Err(jsonwebtoken::errors::ErrorKind::InvalidSubject.into());
    }

    // Current time in UTC (chrono)
    let now = Utc::now();

    // iat (issued at) as a Unix timestamp (seconds)
    let iat = now.timestamp() as usize;

    // ⚠️ Likely bug here:
    // You named the parameter `expires_in_seconds`, but you're adding it as **minutes**.
    // If the caller passes 3600 (expecting 1 hour in seconds), this will make it 3600 minutes (60 hours).
    // Recommended fix:
    //   let exp = (now + Duration::seconds(expires_in_seconds)).timestamp() as usize;
    let exp = (now + Duration::minutes(expires_in_seconds)).timestamp() as usize;

    // Build the token claims payload
    let claims = TokenClaims {
        sub: user_id.to_string(),
        iat,
        exp,
    };

    // Create the JWT:
    // - Header::default() uses HS256 by default
    // - claims is the payload
    // - EncodingKey::from_secret(secret) signs using the provided symmetric key
    encode(
        &Header::default(),
        &claims,
        &EncodingKey::from_secret(secret),
    )
}

/// Decode and validate a JWT, then return the `sub` (user id) if valid.
///
/// Arguments:
/// - `token`: the JWT string (accepts &str or String due to `Into<String>`)
/// - `secret`: the same symmetric secret used to sign (HS256)
///
/// Returns:
/// - `Ok(String)`: the `sub` (user id) extracted from the token
/// - `Err(HttpError)`: wrapped as a 401 Unauthorized on any validation failure
pub fn decode_token<T: Into<String>>(token: T, secret: &[u8]) -> Result<String, HttpError> {
    // Attempt to decode/validate the token:
    // - Type parameter `TokenClaims` tells the decoder how to deserialize the payload.
    // - Validation::new(Algorithm::HS256) ensures we only accept HS256 tokens.
    //   (It also validates `exp` by default; expired tokens will fail here.)
    let decode = decode::<TokenClaims>(
        &token.into(),
        &DecodingKey::from_secret(secret),
        &Validation::new(Algorithm::HS256),
    );

    // Map the jsonwebtoken result to our application-level result:
    // - On success: return the subject (user id).
    // - On failure: convert to our HttpError with 401 Unauthorized.
    match decode {
        Ok(token) => Ok(token.claims.sub),
        Err(_) => Err(HttpError::new(
            ErrorMessage::InvalidToken.to_string(),
            StatusCode::UNAUTHORIZED,
        )),
    }
}
