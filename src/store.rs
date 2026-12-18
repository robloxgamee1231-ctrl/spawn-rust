use argon2::password_hash::{
    rand_core::{OsRng, RngCore},
    PasswordHash, PasswordHasher, PasswordVerifier, SaltString,
};
use argon2::Argon2;
use serde::{Deserialize, Serialize};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};
use tokio::sync::Mutex;
use tokio_postgres::NoTls;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct User {
    pub id: i64,
    pub username: String,
    pub pass_hash: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Game {
    pub id: i64,
    pub slug: String,
    pub title: String,
    pub description: String,
    pub html: String,
    pub author: String,
    pub created_at: String,
}

pub fn hash_password(password: &str) -> Result<String, String> {
    let salt = SaltString::generate(&mut OsRng);
    Argon2::default()
        .hash_password(password.as_bytes(), &salt)
        .map(|h| h.to_string())
        .map_err(|e| e.to_string())
}

pub fn verify_password(password: &str, hash: &str) -> bool {
    PasswordHash::new(hash)
        .map(|h| Argon2::default().verify_password(password.as_bytes(), &h).is_ok())
        .unwrap_or(false)
}

pub fn new_token() -> String {
    let mut bytes = [0u8; 32];
    OsRng.fill_bytes(&mut bytes);
    bytes.iter().map(|b| format!("{:02x}", b)).collect()
}

#[derive(Clone)]
pub struct Store {
    inner: Inner,
}

#[derive(Clone)]
enum Inner {
    Pg(Arc<String>),
    File(Arc<PathBuf>, Arc<Mutex<()>>),
}

#[derive(Default, Serialize, Deserialize)]
struct FileData {
    users: Vec<User>,
    sessions: Vec<FileSession>,
    games: Vec<FileGame>,
    next_user: i64,
    next_game: i64,
}

#[derive(Serialize, Deserialize, Clone)]
struct FileSession {
    token: String,
    user_id: i64,
    expires_at: u64,
}

#[derive(Serialize, Deserialize, Clone)]
struct FileGame {
    id: i64,
    slug: String,
    user_id: i64,
    title: String,
    description: String,
    html: String,
    author: String,
    created_at: String,
}

fn now_epoch() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

impl Store {
    pub async fn new(database_url: Option<String>, data_file: PathBuf) -> Store {
        if let Some(url) = database_url.filter(|u| !u.trim().is_empty()) {
            let store = Store {
                inner: Inner::Pg(Arc::new(url.trim().to_string())),
            };
            match store.init_pg().await {
                Ok(()) => {
                    eprintln!("store: using postgres");
                    return store;
                }
                Err(e) => eprintln!("store: postgres init failed ({e}); using local file"),
            }
        }
        eprintln!("store: using local file {}", data_file.display());
        Store {
            inner: Inner::File(Arc::new(data_file), Arc::new(Mutex::new(()))),
        }
    }

    async fn pg(&self) -> Result<tokio_postgres::Client, String> {
        let url = match &self.inner {
            Inner::Pg(u) => u.as_str(),
            Inner::File(..) => return Err("not postgres".into()),
        };
        let (client, connection) = tokio_postgres::connect(url, NoTls)
            .await
            .map_err(|e| e.to_string())?;
        tokio::spawn(async move {
            let _ = connection.await;
        });
        Ok(client)
    }

    async fn init_pg(&self) -> Result<(), String> {
        let client = self.pg().await?;
        client
            .batch_execute(
                "CREATE TABLE IF NOT EXISTS users (
                    id BIGSERIAL PRIMARY KEY,
                    username TEXT UNIQUE NOT NULL,
                    pass_hash TEXT NOT NULL,
                    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
                );
                CREATE TABLE IF NOT EXISTS sessions (
                    token TEXT PRIMARY KEY,
                    user_id BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                    expires_at TIMESTAMPTZ NOT NULL
                );
                CREATE TABLE IF NOT EXISTS games (
                    id BIGSERIAL PRIMARY KEY,
                    slug TEXT UNIQUE NOT NULL,
                    user_id BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                    title TEXT NOT NULL,
                    description TEXT NOT NULL DEFAULT '',
                    html TEXT NOT NULL,
                    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
                );",
            )
            .await
            .map_err(|e| e.to_string())
    }

    fn read_file(&self, path: &PathBuf) -> FileData {
        std::fs::read_to_string(path)
            .ok()
            .and_then(|s| serde_json::from_str(&s).ok())
            .unwrap_or_default()
    }

    fn write_file(&self, path: &PathBuf, data: &FileData) -> Result<(), String> {
        let text = serde_json::to_string(data).map_err(|e| e.to_string())?;
        std::fs::write(path, text).map_err(|e| e.to_string())
    }

    pub async fn create_user(&self, username: &str, pass_hash: &str) -> Result<User, String> {
        match &self.inner {
            Inner::Pg(_) => {
                let client = self.pg().await?;
                let res = client
                    .query_one(
                        "INSERT INTO users (username, pass_hash) VALUES ($1, $2) RETURNING id, username, pass_hash",
                        &[&username, &pass_hash],
                    )
                    .await;
                match res {
                    Ok(row) => Ok(User {
                        id: row.get(0),
                        username: row.get(1),
                        pass_hash: row.get(2),
                    }),
                    Err(e) => {
                        if e.code() == Some(&tokio_postgres::error::SqlState::UNIQUE_VIOLATION) {
                            Err("username_taken".into())
                        } else {
                            Err(e.to_string())
                        }
                    }
                }
            }
            Inner::File(path, lock) => {
                let _guard = lock.lock().await;
                let mut data = self.read_file(path);
                if data
                    .users
                    .iter()
                    .any(|u| u.username.eq_ignore_ascii_case(username))
                {
                    return Err("username_taken".into());
                }
                data.next_user += 1;
                let user = User {
                    id: data.next_user,
                    username: username.to_string(),
                    pass_hash: pass_hash.to_string(),
                };
                data.users.push(user.clone());
                self.write_file(path, &data)?;
                Ok(user)
            }
        }
    }

    pub async fn find_user_by_name(&self, username: &str) -> Result<Option<User>, String> {
        match &self.inner {
            Inner::Pg(_) => {
                let client = self.pg().await?;
                let rows = client
                    .query(
                        "SELECT id, username, pass_hash FROM users WHERE lower(username) = lower($1)",
                        &[&username],
                    )
                    .await
                    .map_err(|e| e.to_string())?;
                Ok(rows.into_iter().next().map(|row| User {
                    id: row.get(0),
                    username: row.get(1),
                    pass_hash: row.get(2),
                }))
            }
            Inner::File(path, lock) => {
                let _guard = lock.lock().await;
                let data = self.read_file(path);
                Ok(data
                    .users
                    .into_iter()
                    .find(|u| u.username.eq_ignore_ascii_case(username)))
            }
        }
    }

    pub async fn create_session(&self, token: &str, user_id: i64) -> Result<(), String> {
        match &self.inner {
            Inner::Pg(_) => {
                let client = self.pg().await?;
                client
                    .execute(
                        "INSERT INTO sessions (token, user_id, expires_at) VALUES ($1, $2, now() + interval '30 days')",
                        &[&token, &user_id],
                    )
                    .await
                    .map_err(|e| e.to_string())?;
                Ok(())
            }
            Inner::File(path, lock) => {
                let _guard = lock.lock().await;
                let mut data = self.read_file(path);
                data.sessions.push(FileSession {
                    token: token.to_string(),
                    user_id,
                    expires_at: now_epoch() + 30 * 24 * 3600,
                });
                self.write_file(path, &data)
            }
        }
    }

    pub async fn user_by_session(&self, token: &str) -> Result<Option<User>, String> {
        match &self.inner {
            Inner::Pg(_) => {
                let client = self.pg().await?;
                let rows = client
                    .query(
                        "SELECT u.id, u.username, u.pass_hash FROM sessions s JOIN users u ON u.id = s.user_id WHERE s.token = $1 AND s.expires_at > now()",
                        &[&token],
                    )
                    .await
                    .map_err(|e| e.to_string())?;
                Ok(rows.into_iter().next().map(|row| User {
                    id: row.get(0),
                    username: row.get(1),
                    pass_hash: row.get(2),
                }))
            }
            Inner::File(path, lock) => {
                let _guard = lock.lock().await;
                let data = self.read_file(path);
                let now = now_epoch();
                let Some(session) = data
                    .sessions
                    .iter()
                    .find(|s| s.token == token && s.expires_at > now)
                else {
                    return Ok(None);
                };
                Ok(data.users.into_iter().find(|u| u.id == session.user_id))
            }
        }
    }

    pub async fn delete_session(&self, token: &str) -> Result<(), String> {
        match &self.inner {
            Inner::Pg(_) => {
                let client = self.pg().await?;
                client
                    .execute("DELETE FROM sessions WHERE token = $1", &[&token])
                    .await
                    .map_err(|e| e.to_string())?;
                Ok(())
            }
            Inner::File(path, lock) => {
                let _guard = lock.lock().await;
                let mut data = self.read_file(path);
                data.sessions.retain(|s| s.token != token);
                self.write_file(path, &data)
            }
        }
    }

    pub async fn create_game(
        &self,
        user_id: i64,
        username: &str,
        slug: &str,
        title: &str,
        description: &str,
        html: &str,
    ) -> Result<Game, String> {
        match &self.inner {
            Inner::Pg(_) => {
                let client = self.pg().await?;
                let row = client
                    .query_one(
                        "INSERT INTO games (slug, user_id, title, description, html) VALUES ($1, $2, $3, $4, $5) RETURNING id, created_at::date::text",
                        &[&slug, &user_id, &title, &description, &html],
                    )
                    .await
                    .map_err(|e| {
                        if e.code() == Some(&tokio_postgres::error::SqlState::UNIQUE_VIOLATION) {
                            "slug_taken".to_string()
                        } else {
                            e.to_string()
                        }
                    })?;
                Ok(Game {
                    id: row.get(0),
                    slug: slug.to_string(),
                    title: title.to_string(),
                    description: description.to_string(),
                    html: html.to_string(),
                    author: username.to_string(),
                    created_at: row.get(1),
                })
            }
            Inner::File(path, lock) => {
                let _guard = lock.lock().await;
                let mut data = self.read_file(path);
                if data.games.iter().any(|g| g.slug == slug) {
                    return Err("slug_taken".into());
                }
                data.next_game += 1;
                let created_at = {
                    let secs = now_epoch();
                    format!("{}", secs)
                };
                let fg = FileGame {
                    id: data.next_game,
                    slug: slug.to_string(),
                    user_id,
                    title: title.to_string(),
                    description: description.to_string(),
                    html: html.to_string(),
                    author: username.to_string(),
                    created_at: created_at.clone(),
                };
                data.games.push(fg);
                self.write_file(path, &data)?;
                Ok(Game {
                    id: data.next_game,
                    slug: slug.to_string(),
                    title: title.to_string(),
                    description: description.to_string(),
                    html: html.to_string(),
                    author: username.to_string(),
                    created_at: format!("day {}", data.next_game),
                })
            }
        }
    }

    pub async fn list_games(&self) -> Result<Vec<Game>, String> {
        match &self.inner {
            Inner::Pg(_) => {
                let client = self.pg().await?;
                let rows = client
                    .query(
                        "SELECT g.id, g.slug, g.title, g.description, u.username, g.created_at::date::text
                         FROM games g JOIN users u ON u.id = g.user_id
                         ORDER BY g.id DESC LIMIT 100",
                        &[],
                    )
                    .await
                    .map_err(|e| e.to_string())?;
                Ok(rows
                    .into_iter()
                    .map(|row| Game {
                        id: row.get(0),
                        slug: row.get(1),
                        title: row.get(2),
                        description: row.get(3),
                        html: String::new(),
                        author: row.get(4),
                        created_at: row.get(5),
                    })
                    .collect())
            }
            Inner::File(path, lock) => {
                let _guard = lock.lock().await;
                let data = self.read_file(path);
                let mut games: Vec<Game> = data
                    .games
                    .into_iter()
                    .rev()
                    .take(100)
                    .map(|g| Game {
                        id: g.id,
                        slug: g.slug,
                        title: g.title,
                        description: g.description,
                        html: String::new(),
                        author: g.author,
                        created_at: format!("day {}", g.id),
                    })
                    .collect();
                games.reverse();
                Ok(games)
            }
        }
    }

    pub async fn get_game(&self, slug: &str) -> Result<Option<Game>, String> {
        match &self.inner {
            Inner::Pg(_) => {
                let client = self.pg().await?;
                let rows = client
                    .query(
                        "SELECT g.id, g.slug, g.title, g.description, g.html, u.username, g.created_at::date::text
                         FROM games g JOIN users u ON u.id = g.user_id WHERE g.slug = $1",
                        &[&slug],
                    )
                    .await
                    .map_err(|e| e.to_string())?;
                Ok(rows.into_iter().next().map(|row| Game {
                    id: row.get(0),
                    slug: row.get(1),
                    title: row.get(2),
                    description: row.get(3),
                    html: row.get(4),
                    author: row.get(5),
                    created_at: row.get(6),
                }))
            }
            Inner::File(path, lock) => {
                let _guard = lock.lock().await;
                let data = self.read_file(path);
                Ok(data.games.into_iter().find(|g| g.slug == slug).map(|g| Game {
                    id: g.id,
                    slug: g.slug,
                    title: g.title,
                    description: g.description,
                    html: g.html,
                    author: g.author,
                    created_at: format!("day {}", g.id),
                }))
            }
        }
    }
}
