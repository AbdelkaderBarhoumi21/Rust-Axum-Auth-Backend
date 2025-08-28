use std::sync::Arc;

use axum::{
    Extension, Json, Router,
    extract::Query,
    http::{HeaderMap, StatusCode, header},
    response::{IntoResponse, Redirect},
    routing::{get, post},
};
use axum_extra::extract::cookie::Cookie;
use chrono::{Duration, Utc};
use validator::Validate;

use crate::{
    AppState,
    db::UserExt,
    dtos::{
        ForgotPasswordRequestDto, LoginUserDto, RegisterUserDto, ResetPasswordRequestDto, Response,
        UserLoginResponseDto, VerifyEmailQueryDto,
    },
    error::{ErrorMessage, HttpError},
    mail::mails::{send_forgot_password_email, send_verification_email, send_welcome_email},
    utils::{password, token},
};

pub fn auth_handler() -> Router {
    Router::new()
        .route("/register", post(register))
        .route("/login", post(login))
        .route("/verify", get(verify_email))
        .route("/forgot-password", post(forgot_password))
        .route("/reset-password", post(reset_password))
}

/// Handler for user registration
pub async fn register(
    // Extract the shared application state (DB client, config, etc.)
    Extension(app_state): Extension<Arc<AppState>>,
    // Extract and parse the incoming JSON body into a RegisterUserDto struct
    Json(body): Json<RegisterUserDto>,
) -> Result<impl IntoResponse, HttpError> {
    // ✅ Step 1: Validate the request body (using validator crate rules on RegisterUserDto).
    // If validation fails, return 400 Bad Request with the validation error.
    body.validate()
        .map_err(|e| HttpError::bad_request(e.to_string()))?;

    // ✅ Step 2: Generate a verification token (UUID) for email verification.
    let verification_token = uuid::Uuid::new_v4().to_string();

    // The verification token will expire in 24 hours from now.
    let expires_at = Utc::now() + Duration::hours(24);

    // ✅ Step 3: Hash the user's password securely using Argon2 before saving it to DB.
    // If hashing fails, return 500 Internal Server Error.
    let hash_password =
        password::hash(&body.password).map_err(|e| HttpError::server_error(e.to_string()))?;

    // ✅ Step 4: Save the new user in the database with:
    // - name, email
    // - hashed password
    // - verification token + expiration time
    let result = app_state
        .db_client
        .save_user(
            &body.name,
            &body.email,
            &hash_password,
            &verification_token,
            expires_at,
        )
        .await;

    // ✅ Step 5: Handle the result of the DB insert
    match result {
        // Case A: User successfully created
        Ok(_user) => {
            // Try to send the verification email
            let send_email_result =
                send_verification_email(&body.email, &body.name, &verification_token).await;

            // If sending email fails, log it (but still continue registration)
            if let Err(e) = send_email_result {
                eprintln!("Failed to send verification email: {}", e);
            }

            // Return 201 Created + JSON response
            Ok((
                StatusCode::CREATED, // HTTP 201
                Json(Response {
                    status: "success",
                    message:
                        "Registration successful! Please check your email to verify your account."
                            .to_string(),
                }),
            ))
        }
        // Case B: Database error (for example duplicate email)
        Err(sqlx::Error::Database(db_err)) => {
            // If the error is "unique violation" → Email already exists
            if db_err.is_unique_violation() {
                Err(HttpError::unique_constraint_violation(
                    ErrorMessage::EmailExist.to_string(),
                ))
            } else {
                // Other DB errors → return 500
                Err(HttpError::server_error(db_err.to_string()))
            }
        }
        // Case C: Any other unexpected error
        Err(e) => Err(HttpError::server_error(e.to_string())),
    }
}

pub async fn login(
    Extension(app_state): Extension<Arc<AppState>>,
    Json(body): Json<LoginUserDto>,
) -> Result<impl IntoResponse, HttpError> {
    body.validate()
        .map_err(|e| HttpError::bad_request(e.to_string()))?;

    let result = app_state
        .db_client
        .get_user(None, None, Some(&body.email), None)
        .await
        .map_err(|e| HttpError::server_error(e.to_string()))?;

    let user = result.ok_or(HttpError::bad_request(
        ErrorMessage::WrongCredentials.to_string(),
    ))?;

    let password_matched = password::compare(&body.password, &user.password)
        .map_err(|_| HttpError::bad_request(ErrorMessage::WrongCredentials.to_string()))?;

    if password_matched {
        let token = token::create_token(
            &user.id.to_string(),
            &app_state.env.jwt_secret.as_bytes(),
            app_state.env.jwt_maxage,
        )
        .map_err(|e| HttpError::server_error(e.to_string()))?;

        let cookie_duration = time::Duration::minutes(app_state.env.jwt_maxage * 60);
        let cookie = Cookie::build(("token", token.clone()))
            .path("/")
            .max_age(cookie_duration)
            .http_only(true)
            .build();

        let response = axum::response::Json(UserLoginResponseDto {
            status: "success".to_string(),
            token,
        });

        let mut headers = HeaderMap::new();

        headers.append(header::SET_COOKIE, cookie.to_string().parse().unwrap());

        let mut response = response.into_response();
        response.headers_mut().extend(headers);

        Ok(response)
    } else {
        Err(HttpError::bad_request(
            ErrorMessage::WrongCredentials.to_string(),
        ))
    }
}

pub async fn verify_email(
    // Extract query params from the URL (?token=123) into VerifyEmailQueryDto
    Query(query_params): Query<VerifyEmailQueryDto>,
    // Extract shared application state (database client, config, etc.)
    Extension(app_state): Extension<Arc<AppState>>,
) -> Result<impl IntoResponse, HttpError> {
    // ✅ 1. Validate the query parameters (e.g., token must not be empty).
    query_params
        .validate()
        .map_err(|e| HttpError::bad_request(e.to_string()))?;

    // ✅ 2. Try to find a user in the database by verification token.
    let result = app_state
        .db_client
        .get_user(None, None, None, Some(&query_params.token))
        .await
        .map_err(|e| HttpError::server_error(e.to_string()))?;

    // ✅ 3. If no user found, return 401 Unauthorized (invalid token).
    let user = result.ok_or(HttpError::unauthorized(
        ErrorMessage::InvalidToken.to_string(),
    ))?;

    // ✅ 4. Check if the verification token has expired.
    if let Some(expires_at) = user.token_expires_at {
        if Utc::now() > expires_at {
            return Err(HttpError::bad_request(
                "Verification token has expired".to_string(),
            ))?;
        }
    } else {
        // If user has no expiration date, it's an invalid token.
        return Err(HttpError::bad_request(
            "Invalid verification token".to_string(),
        ))?;
    }

    // ✅ 5. Mark the user as verified in the database:
    // set verified = true, clear token and expiration date.
    app_state
        .db_client
        .verified_token(&query_params.token)
        .await
        .map_err(|e| HttpError::server_error(e.to_string()))?;

    // ✅ 6. Try to send a welcome email (non-critical, failure only logged).
    let send_welcome_email_result = send_welcome_email(&user.email, &user.name).await;

    if let Err(e) = send_welcome_email_result {
        eprintln!("Failed to send welcome email: {}", e);
    }

    // ✅ 7. Create a new JWT so the user is automatically logged in.
    let token = token::create_token(
        &user.id.to_string(),
        app_state.env.jwt_secret.as_bytes(),
        app_state.env.jwt_maxage,
    )
    .map_err(|e| HttpError::server_error(e.to_string()))?;

    // ✅ 8. Build an authentication cookie containing the JWT.
    let cookie_duration = time::Duration::minutes(app_state.env.jwt_maxage * 60);
    let cookie = Cookie::build(("token", token.clone()))
        .path("/") // cookie valid for all routes
        .max_age(cookie_duration)
        .http_only(true) // not accessible from JS (XSS protection)
        .build();

    // ✅ 9. Prepare headers with Set-Cookie to store the JWT in the browser.
    let mut headers = HeaderMap::new();
    headers.append(header::SET_COOKIE, cookie.to_string().parse().unwrap());

    // ✅ 10. Define the frontend URL to redirect the user after verification.
    let frontend_url = format!("http://localhost:5173/settings");

    // ✅ 11. Build a redirect response to the frontend.
    let redirect = Redirect::to(&frontend_url);

    // ✅ 12. Convert redirect into an HTTP response and attach headers.
    let mut response = redirect.into_response();
    response.headers_mut().extend(headers);

    // ✅ 13. Return final response → user is redirected AND logged in.
    Ok(response)
}

pub async fn forgot_password(
    // Extract the shared application state (DB + config) from Axum extensions
    Extension(app_state): Extension<Arc<AppState>>,
    // Extract and parse the incoming JSON body into ForgotPasswordRequestDto { email }
    Json(body): Json<ForgotPasswordRequestDto>,
) -> Result<impl IntoResponse, HttpError> {
    // ✅ 1. Validate the request body (ensure email is provided and valid).
    body.validate()
        .map_err(|e| HttpError::bad_request(e.to_string()))?;

    // ✅ 2. Look up the user by email in the database.
    let result = app_state
        .db_client
        .get_user(None, None, Some(&body.email), None)
        .await
        .map_err(|e| HttpError::server_error(e.to_string()))?;

    // If no user found → return 400 "Email not found!"
    let user = result.ok_or(HttpError::bad_request("Email not found!".to_string()))?;

    // ✅ 3. Generate a new verification/reset token (UUID).
    let verification_token = uuid::Uuid::new_v4().to_string();
    // Token expires in 30 minutes.
    let expires_at = Utc::now() + Duration::minutes(30);

    // Parse the user.id string into a real UUID type.
    let user_id = uuid::Uuid::parse_str(&user.id.to_string()).unwrap();

    // ✅ 4. Save the reset token + expiration time into the database.
    // This overrides any previous token stored for this user.
    app_state
        .db_client
        .add_verified_token(user_id, &verification_token, expires_at)
        .await
        .map_err(|e| HttpError::server_error(e.to_string()))?;

    // ✅ 5. Build the reset password link that will be sent to the user.
    // Example: http://localhost:5173/reset-password?token=abc123
    let reset_link = format!(
        "http://localhost:5173/reset-password?token={}",
        &verification_token
    );

    // ✅ 6. Send a password reset email to the user containing the reset link.
    let email_sent = send_forgot_password_email(&user.email, &reset_link, &user.name).await;

    // If sending the email fails → return 500 Internal Server Error.
    if let Err(e) = email_sent {
        eprintln!("Failed to send forgot password email: {}", e);
        return Err(HttpError::server_error("Failed to send email".to_string()));
    }

    // ✅ 7. Build a success response to return to the frontend.
    let response = Response {
        message: "Password reset link has been sent to your email.".to_string(),
        status: "success",
    };

    // ✅ 8. Return the JSON response { status: "success", message: "..." }
    Ok(Json(response))
}

pub async fn reset_password(
    // Extract shared application state (DB client, config) from Axum's extensions
    Extension(app_state): Extension<Arc<AppState>>,
    // Parse the incoming JSON body into ResetPasswordRequestDto
    Json(body): Json<ResetPasswordRequestDto>,
) -> Result<impl IntoResponse, HttpError> {
    // 1) Validate request payload (e.g., token present, passwords match, min length, etc.)
    body.validate()
        .map_err(|e| HttpError::bad_request(e.to_string()))?;

    // 2) Fetch the user by the reset/verification token from the database
    let result = app_state
        .db_client
        .get_user(None, None, None, Some(&body.token))
        .await
        .map_err(|e| HttpError::server_error(e.to_string()))?;

    // 3) If no user is associated with this token → return 400 Bad Request
    let user = result.ok_or(HttpError::bad_request(
        "Invalid or expired token".to_string(),
    ))?;

    // 4) Check token expiration. If expired or missing, reject the request.
    if let Some(expires_at) = user.token_expires_at {
        if Utc::now() > expires_at {
            // Token exists but is expired
            return Err(HttpError::bad_request(
                "Verification token has expired".to_string(),
            ))?;
        }
    } else {
        // No expiration stored → treat as invalid token
        return Err(HttpError::bad_request(
            "Invalid verification token".to_string(),
        ))?;
    }

    // 5) Parse the user's id string to a UUID (used in update queries)
    let user_id = uuid::Uuid::parse_str(&user.id.to_string()).unwrap();

    // 6) Hash the new password using Argon2 (never store plaintext)
    let hash_password =
        password::hash(&body.new_password).map_err(|e| HttpError::server_error(e.to_string()))?;

    // 7) Update the user's password in the database (and bump updated_at)
    app_state
        .db_client
        .update_user_password(user_id.clone(), hash_password)
        .await
        .map_err(|e| HttpError::server_error(e.to_string()))?;

    // 8) Invalidate/clear the token after successful reset
    //    (so the link can't be reused)
    app_state
        .db_client
        .verified_token(&body.token)
        .await
        .map_err(|e| HttpError::server_error(e.to_string()))?;

    // 9) Build a success JSON response for the client
    let response = Response {
        message: "¨Password has been succesfully resrt".to_string(), // ← message shown to client
        status: "success",
    };

    // 10) Return 200 OK with JSON body
    Ok(Json(response))
}
