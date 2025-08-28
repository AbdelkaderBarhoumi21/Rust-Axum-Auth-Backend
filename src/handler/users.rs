use std::sync::Arc;

use axum::{
    Extension, Json, Router,
    extract::Query,
    middleware,
    response::IntoResponse,
    routing::{get, put},
};
use validator::Validate;

use crate::{
    AppState,
    db::UserExt,
    dtos::{
        FilterUserDto, NameUpdateDto, RequestQueryDto, Response, RoleUpdateDto, UserData,
        UserListResponseDto, UserPasswordUpdateDto, UserResponseDto,
    },
    error::{ErrorMessage, HttpError},
    middleware::{JWTAuthMiddleware, role_check},
    models::UserRole,
    utils::password,
};

/// Define all routes related to "users"
pub fn users_handler() -> Router {
    Router::new()
        // GET /me → get current authenticated user info
        .route("/me", get(get_me))
        .layer(middleware::from_fn(|state, req, next| {
            role_check(state, req, next, vec![UserRole::Admin, UserRole::User])
        }))
        // GET /users → get all users (only Admin is allowed)
        .route(
            "/users",
            get(get_users).layer(middleware::from_fn(|state, req, next| {
                role_check(state, req, next, vec![UserRole::Admin])
            })),
        )
        // PUT /name → update current user’s name
        .route("/name", put(update_user_name))
        // PUT /role → update current user’s role (⚠️ should be protected for Admin only)
        .route("/role", put(update_user_role))
        // PUT /password → update current user’s password
        .route("/password", put(update_user_password))
}

/// Return the authenticated user profile
pub async fn get_me(
    Extension(_app_state): Extension<Arc<AppState>>, // Application state (not used here)
    Extension(user): Extension<JWTAuthMiddleware>, // Current authenticated user (injected by middleware)
) -> Result<impl IntoResponse, HttpError> {
    // Convert DB user into a filtered DTO (hide sensitive info like password)
    let filtered_user = FilterUserDto::filter_user(&user.user);

    let response_data = UserResponseDto {
        status: "success".to_string(),
        data: UserData {
            user: filtered_user,
        },
    };

    Ok(Json(response_data))
}

/// Return a paginated list of users (Admin only)
pub async fn get_users(
    Query(query_params): Query<RequestQueryDto>, // Extract ?page= and ?limit= query parameters
    Extension(app_state): Extension<Arc<AppState>>, // Application state
) -> Result<impl IntoResponse, HttpError> {
    // Validate query parameters (page ≥ 1, limit ≤ 50)
    query_params
        .validate()
        .map_err(|e| HttpError::bad_request(e.to_string()))?;

    // Default values if not provided
    let page = query_params.page.unwrap_or(1);
    let limit = query_params.limit.unwrap_or(10);

    // Fetch users from the database with pagination
    let users = app_state
        .db_client
        .get_users(page as u32, limit)
        .await
        .map_err(|e| HttpError::server_error(e.to_string()))?;

    // Fetch total user count (for frontend pagination UI)
    let user_count = app_state
        .db_client
        .get_user_count()
        .await
        .map_err(|e| HttpError::server_error(e.to_string()))?;

    // Build response
    let response = UserListResponseDto {
        status: "success".to_string(),
        users: FilterUserDto::filter_users(&users), // Convert DB users to filtered DTOs
        results: user_count,                        // Total number of users
    };

    Ok(Json(response))
}

/// Update the current user's name
pub async fn update_user_name(
    Extension(app_state): Extension<Arc<AppState>>,
    Extension(user): Extension<JWTAuthMiddleware>,
    Json(body): Json<NameUpdateDto>, // Extract JSON body { "name": "..." }
) -> Result<impl IntoResponse, HttpError> {
    // Validate request body
    body.validate()
        .map_err(|e| HttpError::bad_request(e.to_string()))?;

    let user = &user.user;

    // Convert user id string to UUID
    let user_id = uuid::Uuid::parse_str(&user.id.to_string()).unwrap();

    // Update the user's name in DB
    let result = app_state
        .db_client
        .update_user_name(user_id.clone(), &body.name)
        .await
        .map_err(|e| HttpError::server_error(e.to_string()))?;

    // Build filtered response
    let filtered_user = FilterUserDto::filter_user(&result);

    let response = UserResponseDto {
        data: UserData {
            user: filtered_user,
        },
        status: "success".to_string(),
    };

    Ok(Json(response))
}

/// Update the current user's role (⚠️ should be restricted to Admin)
pub async fn update_user_role(
    Extension(app_state): Extension<Arc<AppState>>,
    Extension(user): Extension<JWTAuthMiddleware>,
    Json(body): Json<RoleUpdateDto>, // Extract JSON body { "role": "Admin" }
) -> Result<impl IntoResponse, HttpError> {
    // Validate body (role must be valid)
    body.validate()
        .map_err(|e| HttpError::bad_request(e.to_string()))?;

    let user = &user.user;

    let user_id = uuid::Uuid::parse_str(&user.id.to_string()).unwrap();

    // Update role in DB
    let result = app_state
        .db_client
        .update_user_role(user_id.clone(), body.role)
        .await
        .map_err(|e| HttpError::server_error(e.to_string()))?;

    // Return filtered user
    let filtered_user = FilterUserDto::filter_user(&result);

    let response = UserResponseDto {
        data: UserData {
            user: filtered_user,
        },
        status: "success".to_string(),
    };

    Ok(Json(response))
}

/// Update the current user's password
pub async fn update_user_password(
    Extension(app_state): Extension<Arc<AppState>>,
    Extension(user): Extension<JWTAuthMiddleware>,
    Json(body): Json<UserPasswordUpdateDto>, // Extract JSON { old_password, new_password, new_password_confirm }
) -> Result<impl IntoResponse, HttpError> {
    // Validate input
    body.validate()
        .map_err(|e| HttpError::bad_request(e.to_string()))?;

    let user = &user.user;

    let user_id = uuid::Uuid::parse_str(&user.id.to_string()).unwrap();

    // Fetch user from DB (to compare password hash)
    let result = app_state
        .db_client
        .get_user(Some(user_id.clone()), None, None, None)
        .await
        .map_err(|e| HttpError::server_error(e.to_string()))?;

    // If no user found, return Unauthorized
    let user = result.ok_or(HttpError::unauthorized(
        ErrorMessage::InvalidToken.to_string(),
    ))?;

    // Compare old password with stored hash
    let password_match = password::compare(&body.old_password, &user.password)
        .map_err(|e| HttpError::server_error(e.to_string()))?;

    // If old password is wrong → return error
    if !password_match {
        return Err(HttpError::bad_request(
            "Old password is incorrect".to_string(),
        ));
    }

    // Hash new password
    let hash_password =
        password::hash(&body.new_password).map_err(|e| HttpError::server_error(e.to_string()))?;

    // Update password in DB
    app_state
        .db_client
        .update_user_password(user_id.clone(), hash_password)
        .await
        .map_err(|e| HttpError::server_error(e.to_string()))?;

    // Return success response
    let response = Response {
        message: "Password updated Successfully".to_string(),
        status: "success",
    };

    Ok(Json(response))
}
