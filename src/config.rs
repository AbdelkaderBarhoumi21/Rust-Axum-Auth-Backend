use std::env;
#[derive(Debug, Clone)]
pub struct Config {
    pub database_url: String,
    pub jwt_secret: String,
    pub jwt_maxage: i64,
    pub port: u16,
}
impl Config {
    pub fn init() -> Config {
        let database_url = env::var("DATABASE_URL").expect("Failed to get database url");
        let jwt_secret = env::var("JWT_SECRET_KEY").expect("Failed to get jwt secret key");
        let jwt_maxage = env::var("JWT_MAXAGE").expect("Failed to get jwt maxage");
        Config {
            database_url,
            jwt_secret,
            jwt_maxage: jwt_maxage.parse::<i64>().unwrap(),
            port: 8000,
        }
    }
}
