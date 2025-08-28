use std::sync::Arc;

use axum::{middleware, Extension, Router};
use tower_http::trace::TraceLayer;

use crate::{
    handler::{auth::auth_handler, users::users_handler},
    middleware::auth,
    AppState,
};

/// Build the application's main router (routing tree).
/// - Mounts /api/auth and /api/users sub-routers
/// - Applies tracing logs to all /api requests
/// - Injects shared AppState into all /api handlers
pub fn create_router(app_state: Arc<AppState>) -> Router {
    // Create a sub-router that will live under the "/api" prefix
    let api_route = Router::new()
        // Mount all authentication routes under /auth
        // e.g. /api/auth/register, /api/auth/login, /api/auth/verify, ...
        .nest("/auth", auth_handler())
        // Mount all user-related routes under /users
        // e.g. /api/users/me, /api/users/password, ...
        // Attach the auth middleware ONLY to the /users subtree:
        // - Every request to /api/users/** must pass through `auth`
        // - `auth` typically validates a JWT and injects the current user into request extensions
        .nest("/users", users_handler().layer(middleware::from_fn(auth)))
        // Add HTTP request/response tracing (method, path, status, latency) for everything under /api
        .layer(TraceLayer::new_for_http())
        // Make the shared AppState (config, DB client, etc.) available to all handlers under /api
        // Handlers can extract it with `Extension<Arc<AppState>>`
        .layer(Extension(app_state));

    // Create the root router and mount the whole API under the "/api" prefix
    // Final paths look like:
    //   /api/auth/...
    //   /api/users/...
    Router::new().nest("/api", api_route)
}
