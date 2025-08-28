// Importation des modules nécessaires
use chrono::{DateTime, Utc}; // Pour gérer les dates et heures
use core::str;
use serde::{Deserialize, Serialize}; // Pour la sérialisation et la désérialisation des structures en JSON
use validator::Validate; // Pour la validation des données

use crate::models::{User, UserRole}; // Importation des modèles User et UserRole

// DTO pour l'enregistrement d'un utilisateur (avec des validations)
#[derive(Validate, Debug, Default, Clone, Serialize, Deserialize)]
pub struct RegisterUserDto {
    // Validation pour le nom : doit être au moins 1 caractère
    #[validate(length(min = 1, message = "Name is required"))]
    pub name: String,

    // Validation pour l'email : doit être valide et non vide
    #[validate(
        length(min = 1, message = "Email is required"),
        email(message = "Email is invalid")
    )]
    pub email: String,

    // Validation pour le mot de passe : doit être au moins 6 caractères
    #[validate(
        length(min = 1, message = "Password is required"),
        length(min = 6, message = "Password must be at least 6 characters")
    )]
    pub password: String,

    // Validation pour la confirmation du mot de passe : doit correspondre au mot de passe
    #[validate(
        length(min = 1, message = "Confirm Password is required"),
        must_match(other = "password", message = "passwords do not match")
    )]
    #[serde(rename = "passwordConfirm")] // Renommer le champ en "passwordConfirm" dans le JSON
    pub password_confirm: String,
}

// DTO pour la connexion de l'utilisateur
#[derive(Validate, Debug, Default, Clone, Serialize, Deserialize)]
pub struct LoginUserDto {
    // Validation pour l'email : doit être valide et non vide
    #[validate(
        length(min = 1, message = "Email is required"),
        email(message = "Email is invalid")
    )]
    pub email: String,

    // Validation pour le mot de passe : doit être au moins 6 caractères
    #[validate(
        length(min = 1, message = "Password is required"),
        length(min = 6, message = "Password must be at least 6 characters")
    )]
    pub password: String,
}

// DTO pour la pagination des requêtes (page et limit)
#[derive(Serialize, Deserialize, Validate)]
pub struct RequestQueryDto {
    // Validation pour la page : doit être supérieur ou égal à 1
    #[validate(range(min = 1))]
    pub page: Option<usize>,

    // Validation pour le limit : doit être entre 1 et 50
    #[validate(range(min = 1, max = 50))]
    pub limit: Option<usize>,
}

// DTO pour filtrer et représenter un utilisateur
#[derive(Debug, Serialize, Deserialize)]
pub struct FilterUserDto {
    pub id: String,
    pub name: String,
    pub email: String,
    pub role: String,   // Le rôle sous forme de chaîne de caractères
    pub verified: bool, // Vérification de l'utilisateur (true/false)

    // Champs pour les dates de création et de mise à jour
    #[serde(rename = "createdAt")]
    pub created_at: DateTime<Utc>,
    #[serde(rename = "updatedAt")]
    pub updated_at: DateTime<Utc>,
}

// Méthodes pour filtrer un utilisateur et une liste d'utilisateurs
impl FilterUserDto {
    pub fn filter_user(user: &User) -> Self {
        FilterUserDto {
            id: user.id.to_string(),
            name: user.name.to_owned(),
            email: user.email.to_owned(),
            verified: user.verified,
            role: user.role.to_str().to_string(),
            created_at: user.created_at.unwrap(),
            updated_at: user.updated_at.unwrap(),
        }
    }

    pub fn filter_users(user: &[User]) -> Vec<FilterUserDto> {
        user.iter().map(FilterUserDto::filter_user).collect()
    }
}

// DTO pour l'objet utilisateur dans la réponse
#[derive(Debug, Serialize, Deserialize)]
pub struct UserData {
    pub user: FilterUserDto,
}

// DTO pour la réponse d'un utilisateur
#[derive(Debug, Serialize, Deserialize)]
pub struct UserResponseDto {
    pub status: String, // Statut de la réponse
    pub data: UserData, // Données de l'utilisateur
}

// DTO pour la réponse d'une liste d'utilisateurs
#[derive(Debug, Serialize, Deserialize)]
pub struct UserListResponseDto {
    pub status: String,            // Statut de la réponse
    pub users: Vec<FilterUserDto>, // Liste des utilisateurs filtrés
    pub results: i64,              // Nombre total de résultats
}

// DTO pour la réponse de connexion d'un utilisateur
#[derive(Debug, Serialize, Deserialize)]
pub struct UserLoginResponseDto {
    pub status: String, // Statut de la réponse
    pub token: String,  // Token d'authentification pour l'utilisateur
}

// DTO pour une réponse générique avec un statut et un message
#[derive(Serialize, Deserialize)]
pub struct Response {
    pub status: &'static str, // Statut de la réponse (par exemple, "success" ou "error")
    pub message: String,      // Message explicatif de la réponse
}

// DTO pour mettre à jour le nom de l'utilisateur
#[derive(Validate, Debug, Default, Clone, Serialize, Deserialize)]
pub struct NameUpdateDto {
    #[validate(length(min = 1, message = "Name is required"))]
    pub name: String, // Nouveau nom de l'utilisateur
}

// DTO pour mettre à jour le rôle de l'utilisateur
#[derive(Debug, Clone, Serialize, Deserialize, Validate)]
pub struct RoleUpdateDto {
    #[validate(custom = "validate_user_role")] // Validation personnalisée pour le rôle
    pub role: UserRole, // Nouveau rôle (Admin ou User)
}

// Fonction de validation personnalisée pour le rôle de l'utilisateur
fn validate_user_role(role: &UserRole) -> Result<(), validator::ValidationError> {
    match role {
        UserRole::Admin | UserRole::User => Ok(()), // Les rôles valides sont Admin et User
        _ => Err(validator::ValidationError::new("invalid_role")), // Si le rôle est invalide, retourner une erreur
    }
}

// DTO pour mettre à jour le mot de passe de l'utilisateur
#[derive(Debug, Validate, Default, Clone, Serialize, Deserialize)]
pub struct UserPasswordUpdateDto {
    #[validate(
        length(min = 1, message = "New password is required."),
        length(min = 6, message = "new password must be at least 6 characters")
    )]
    pub new_password: String, // Nouveau mot de passe

    #[validate(
        length(min = 1, message = "New password confirm is required."),
        length(
            min = 6,
            message = "new password confirm must be at least 6 characters"
        ),
        must_match(other = "new_password", message = "new passwords do not match")
    )]
    pub new_password_confirm: String, // Confirmation du nouveau mot de passe

    #[validate(
        length(min = 1, message = "Old password is required."),
        length(min = 6, message = "Old password must be at least 6 characters")
    )]
    pub old_password: String, // Ancien mot de passe
}

// DTO pour vérifier l'email avec un token
#[derive(Serialize, Deserialize, Validate)]
pub struct VerifyEmailQueryDto {
    #[validate(length(min = 1, message = "Token is required."))]
    pub token: String, // Token pour vérifier l'email
}

// DTO pour la demande de mot de passe oublié
#[derive(Deserialize, Serialize, Validate, Debug, Clone)]
pub struct ForgotPasswordRequestDto {
    #[validate(
        length(min = 1, message = "Email is required"),
        email(message = "Email is invalid")
    )]
    pub email: String, // Email de l'utilisateur pour la réinitialisation
}

// DTO pour réinitialiser le mot de passe avec un token
#[derive(Debug, Serialize, Deserialize, Validate, Clone)]
pub struct ResetPasswordRequestDto {
    #[validate(length(min = 1, message = "Token is required."))]
    pub token: String, // Token pour réinitialiser le mot de passe

    #[validate(
        length(min = 1, message = "New password is required."),
        length(min = 6, message = "new password must be at least 6 characters")
    )]
    pub new_password: String, // Nouveau mot de passe

    #[validate(
        length(min = 1, message = "New password confirm is required."),
        length(
            min = 6,
            message = "new password confirm must be at least 6 characters"
        ),
        must_match(other = "new_password", message = "new passwords do not match")
    )]
    pub new_password_confirm: String, // Confirmation du nouveau mot de passe
}
