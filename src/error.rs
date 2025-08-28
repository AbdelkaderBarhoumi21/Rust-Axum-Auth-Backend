// axum::Json : Utilisé pour sérialiser des données en JSON pour les réponses HTTP.
use axum::{
    http::StatusCode,
    response::{IntoResponse, Response},
    Json,
};
use serde::{Deserialize, Serialize};
//std::fmt : Fournit des outils pour formater et afficher des structures (comme Display).
use std::fmt;
#[derive(Debug, Serialize, Deserialize)]
pub struct ErrorResponse {
    pub status: String,
    pub message: String,
}
//fmt::Display : Cela permet de définir comment afficher un ErrorResponse sous forme de texte.
// Ici, il est converti en une chaîne JSON avec serde_json::to_string()
//le paramètre f est un référence mutable à un fmt::Formatter.
//Ce paramètre est essentiel pour formater une structure en texte (chaîne de caractères) dans Rust.
impl fmt::Display for ErrorResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", serde_json::to_string(&self).unwrap())
    }
}
#[derive(Debug, PartialEq)]
pub enum ErrorMessage {
    EmptyPassword,
    ExceededMaxPasswordLength(usize),
    InvalidHashFormat,
    HashingError,
    InvalidToken,
    ServerError,
    WrongCredentials,
    EmailExist,
    UserNoLongerExist,
    TokenNotProvided,
    PermissionDenied,
    UserNotAuthenticated,
}
//ToString A trait for converting a value to a String.
//ToString : Implémente la méthode to_string() pour convertir une valeur de type ErrorMessage en une chaîne de caractères lisible. du trait ToString
impl ToString for ErrorMessage {
    fn to_string(&self) -> String {
        self.to_str().to_owned()
    }
}
//to_str() est une fonction interne qui retourne une chaîne de texte descriptive pour chaque type d'erreur.
//to_owned() : Crée une version possédée (en String) de la chaîne de caractères retournée.
//to_str() : Retourne un message d'erreur sous forme de String pour chaque type d'erreur
impl ErrorMessage {
    fn to_str(&self) -> String {
        match self {
            ErrorMessage::ServerError => "Server Error. Please try again later".to_string(),
            ErrorMessage::WrongCredentials => "Email or password is wrong".to_string(),
            ErrorMessage::EmailExist => "A user with this email already exists".to_string(),
            ErrorMessage::UserNoLongerExist => {
                "User belonging to this token no longer exists".to_string()
            }
            ErrorMessage::EmptyPassword => "Password cannot be empty".to_string(),
            ErrorMessage::HashingError => "Error while hashing password".to_string(),
            ErrorMessage::InvalidHashFormat => "Invalid password hash format".to_string(),
            ErrorMessage::ExceededMaxPasswordLength(max_length) => {
                format!("Password must not be more than {} characters", max_length)
            }
            ErrorMessage::InvalidToken => "Authentication token is invalid or expired".to_string(),
            ErrorMessage::TokenNotProvided => {
                "You are not logged in, please provide a token".to_string()
            }
            ErrorMessage::PermissionDenied => {
                "You are not allowed to perform this action".to_string()
            }
            ErrorMessage::UserNotAuthenticated => {
                "Authentication required. Please log in.".to_string()
            }
        }
    }
}
#[derive(Debug, Clone)]
pub struct HttpError {
    pub message: String,
    pub status: StatusCode,
}

impl HttpError {
    pub fn new(message: impl Into<String>, status: StatusCode) -> Self {
        HttpError {
            message: message.into(),
            status,
        }
    }

    pub fn server_error(message: impl Into<String>) -> Self {
        HttpError {
            message: message.into(),
            status: StatusCode::INTERNAL_SERVER_ERROR,
        }
    }

    pub fn bad_request(message: impl Into<String>) -> Self {
        HttpError {
            message: message.into(),
            status: StatusCode::BAD_REQUEST,
        }
    }

    pub fn unique_constraint_violation(message: impl Into<String>) -> Self {
        HttpError {
            message: message.into(),
            status: StatusCode::CONFLICT,
        }
    }

    pub fn unauthorized(message: impl Into<String>) -> Self {
        HttpError {
            message: message.into(),
            status: StatusCode::UNAUTHORIZED,
        }
    }
    pub fn into_http_reponse(self) -> Response {
        let json_reponse = Json(ErrorResponse {
            status: "fail".to_string(),
            message: self.message.clone(),
        });
        (self.status, json_reponse).into_response()
        //Create a response. =>into_response
    }
}
impl fmt::Display for HttpError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "Http Error Message : {},status : {}",
            self.message, self.status
        )
    }
}
//std::error::Error est un trait standard de Rust qui représente toutes les erreurs dans le langage
//Lorsque tu implémente ce trait pour une structure (comme HttpError ici), tu dis à Rust que HttpError peut être traitée comme une erreur dans ton programme.
//Rust de standardiser la gestion des erreurs et d'utiliser des méthodes comme ?
//par exmpale fn my_function() -> Result<(), HttpError> {
impl std::error::Error for HttpError {}
impl IntoResponse for HttpError {
    fn into_response(self) -> Response {
        self.into_http_reponse()
    }
}
