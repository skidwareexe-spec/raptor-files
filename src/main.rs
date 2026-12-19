use axum::{
    body::Body,
    extract::{DefaultBodyLimit, Multipart, Path, Query, State},
    http::{header, HeaderMap, HeaderValue, StatusCode},
    response::{Html, IntoResponse, Redirect, Response},
    routing::{get, post},
    Json, Router,
};
use oauth2::{
    basic::BasicClient, AuthUrl, AuthorizationCode, ClientId, ClientSecret, CsrfToken,
    PkceCodeChallenge, PkceCodeVerifier, RedirectUrl, Scope, TokenResponse, TokenUrl,
};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::{net::SocketAddr, path::PathBuf, sync::Arc};
use tokio::{
    fs::{self, File},
    io::AsyncWriteExt,
};
use tokio_util::io::ReaderStream;
use tower_http::cors::CorsLayer;
use tower_sessions::{MemoryStore, Session, SessionManagerLayer};
use uuid::Uuid;

#[derive(Clone)]
struct AppState {
    data_dir: PathBuf,
    public_url: String,
    discord_client_id: String,
    discord_client_secret: String,
    discord_redirect_uri: String,
    admin_discord_ids: Vec<String>,
    http: reqwest::Client,
}

impl AppState {
    fn oauth_configured(&self) -> bool {
        !self.discord_client_id.is_empty() && !self.discord_client_secret.is_empty()
    }
}

#[derive(Serialize, Deserialize, Clone)]
struct FileMeta {
    id: String,
    original_name: String,
    size: u64,
    content_type: String,
    uploaded_at: u64,
}

#[allow(dead_code)]
#[derive(Serialize, Deserialize, Clone, Default)]
struct UserSession {
    discord_id: String,
    username: String,
    avatar: Option<String>,
    is_admin: bool,
}

type ApiError = (StatusCode, Json<serde_json::Value>);

fn err(status: StatusCode, msg: impl Into<String>) -> ApiError {
    (status, Json(json!({ "error": msg.into() })))
}

fn now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

fn base_url(_headers: &HeaderMap, state: &AppState) -> String {
    state.public_url.trim_end_matches('/').to_string()
}

async fn save_meta(state: &AppState, meta: &FileMeta) -> std::io::Result<()> {
    let path = state.data_dir.join(format!("{}.json", meta.id));
    let bytes = serde_json::to_vec_pretty(meta).unwrap();
    fs::write(path, bytes).await
}

async fn load_meta(state: &AppState, id: &str) -> Option<FileMeta> {
    let path = state.data_dir.join(format!("{}.json", id));
    let bytes = fs::read(path).await.ok()?;
    serde_json::from_slice(&bytes).ok()
}

async fn list_metas(state: &AppState) -> Vec<FileMeta> {
    let mut out = Vec::new();
    if let Ok(mut rd) = fs::read_dir(&state.data_dir).await {
        while let Ok(Some(entry)) = rd.next_entry().await {
            let path = entry.path();
            if path.extension().and_then(|s| s.to_str()) == Some("json") {
                if let Ok(bytes) = fs::read(&path).await {
                    if let Ok(meta) = serde_json::from_slice::<FileMeta>(&bytes) {
                        out.push(meta);
                    }
                }
            }
        }
    }
    out.sort_by(|a, b| b.uploaded_at.cmp(&a.uploaded_at));
    out
}

async fn current_user(session: &Session) -> Option<UserSession> {
    session.get("user").await.unwrap_or(None)
}

async fn require_login(session: &Session) -> Result<UserSession, Redirect> {
    current_user(session)
        .await
        .ok_or_else(|| Redirect::to("/login"))
}

async fn require_admin(session: &Session) -> Result<UserSession, Response> {
    let user = current_user(session).await;
    match user {
        Some(u) if u.is_admin => Ok(u),
        Some(_) => Err((
            StatusCode::FORBIDDEN,
            Html(
                r#"<!doctype html><html><body style="background:#0b0d12;color:#e6e8ee;font-family:system-ui;display:flex;align-items:center;justify-content:center;min-height:100vh;margin:0">
                <div style="text-align:center">
                <h1>403 — Not allowed</h1>
                <p>Your Discord account is not an admin on this site.</p>
                <a href="/" style="color:#7fb0ff">Back to site</a>
                </div></body></html>"#,
            ),
        )
            .into_response()),
        None => Err(Redirect::to("/login").into_response()),
    }
}

async fn index(session: Session) -> Result<Html<String>, Redirect> {
    let user = require_login(&session).await?;
    let admin_link = if user.is_admin {
        r#"<a href="/admin" class="text-sm text-indigo-400 hover:text-indigo-300">Open admin panel →</a>"#
    } else {
        ""
    };
    let html = INDEX_HTML
        .replace("__USERNAME__", &html_escape(&user.username))
        .replace("__ADMIN_LINK__", admin_link);
    Ok(Html(html))
}

#[derive(Deserialize, Default)]
struct LoginQuery {
    error: Option<String>,
}

async fn login_page(
    State(state): State<Arc<AppState>>,
    session: Session,
    Query(q): Query<LoginQuery>,
) -> Result<Response, Redirect> {
    if current_user(&session).await.is_some() {
        return Err(Redirect::to("/"));
    }

    let config_warn = if state.oauth_configured() {
        ""
    } else {
        r#"<div class="mb-6 rounded-lg border border-amber-700 bg-amber-950/40 p-4 text-left text-xs text-amber-300">
        <div class="font-semibold mb-1">Missing Discord OAuth configuration</div>
        Add <code>DISCORD_CLIENT_ID</code> and <code>DISCORD_CLIENT_SECRET</code> in the Altare console under Variables, then redeploy.
        </div>"#
    };

    let err_msg = match q.error.as_deref() {
        Some("not_admin") => {
            r#"<p class="mt-4 text-sm text-rose-400">Your Discord account is not allowed to access that page.</p>"#
        }
        Some("missing_config") => {
            r#"<p class="mt-4 text-sm text-rose-400">Discord login is not configured on the server yet.</p>"#
        }
        _ => "",
    };

    let html = LOGIN_HTML
        .replace("__CONFIG_WARN__", config_warn)
        .replace("__ERR__", err_msg);
    Ok(Html(html).into_response())
}

async fn upload(
    State(state): State<Arc<AppState>>,
    session: Session,
    headers: HeaderMap,
    mut multipart: Multipart,
) -> Result<Response, Response> {
    if let Err(r) = require_login(&session).await {
        return Err(r.into_response());
    }

    while let Some(mut field) = match multipart.next_field().await {
        Ok(f) => f,
        Err(e) => {
            return Err(
                err(StatusCode::BAD_REQUEST, format!("Multipart error: {e}")).into_response(),
            )
        }
    } {
        let field_name = field.name().unwrap_or("").to_string();

        if field_name == "file" {
            let original_name = field.file_name().unwrap_or("file.bin").to_string();
            let content_type = field
                .content_type()
                .map(|s| s.to_string())
                .unwrap_or_else(|| {
                    mime_guess::from_path(&original_name)
                        .first_or_octet_stream()
                        .to_string()
                });

            let id = Uuid::new_v4().simple().to_string();
            let file_path = state.data_dir.join(&id);

            let mut file = match File::create(&file_path).await {
                Ok(f) => f,
                Err(e) => {
                    return Err(err(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        format!("Create file: {e}"),
                    )
                    .into_response())
                }
            };

            let mut size: u64 = 0;

            loop {
                match field.chunk().await {
                    Ok(Some(chunk)) => {
                        if let Err(e) = file.write_all(&chunk).await {
                            let _ = fs::remove_file(&file_path).await;
                            return Err(err(
                                StatusCode::INTERNAL_SERVER_ERROR,
                                format!("Write error: {e}"),
                            )
                            .into_response());
                        }
                        size += chunk.len() as u64;
                    }
                    Ok(None) => break,
                    Err(e) => {
                        let _ = fs::remove_file(&file_path).await;
                        return Err(err(
                            StatusCode::BAD_REQUEST,
                            format!("Upload interrupted: {e}"),
                        )
                        .into_response());
                    }
                }
            }

            if let Err(e) = file.flush().await {
                let _ = fs::remove_file(&file_path).await;
                return Err(err(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    format!("Flush error: {e}"),
                )
                .into_response());
            }
            drop(file);

            let meta = FileMeta {
                id: id.clone(),
                original_name,
                size,
                content_type,
                uploaded_at: now_secs(),
            };

            if let Err(e) = save_meta(&state, &meta).await {
                return Err(err(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    format!("Save meta: {e}"),
                )
                .into_response());
            }

            let base = base_url(&headers, &state);
            let page_url = format!("{}/d/{}", base, id);
            let direct_url = format!("{}/dl/{}", base, id);

            return Ok(Json(json!({
                "id": id,
                "page": page_url,
                "direct": direct_url,
                "size": size,
                "name": meta.original_name
            }))
            .into_response());
        }
    }

    Err(err(StatusCode::BAD_REQUEST, "No 'file' field found").into_response())
}

async fn download_page(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> Result<Html<String>, (StatusCode, Html<&'static str>)> {
    let meta = load_meta(&state, &id)
        .await
        .ok_or((StatusCode::NOT_FOUND, Html("Not found")))?;

    let base = base_url(&headers, &state);
    let direct = format!("{}/dl/{}", base, meta.id);

    let html = DOWNLOAD_HTML
        .replace("__NAME__", &html_escape(&meta.original_name))
        .replace("__SIZE__", &meta.size.to_string())
        .replace("__TS__", &meta.uploaded_at.to_string())
        .replace("__DIRECT__", &html_escape(&direct));

    Ok(Html(html))
}

fn html_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

fn safe_disposition_filename(name: &str) -> String {
    let cleaned: String = name
        .chars()
        .map(|c| match c {
            '"' | '\r' | '\n' | '\\' | '/' => '_',
            c if c.is_ascii() && !c.is_ascii_control() => c,
            _ => '_',
        })
        .collect();
    if cleaned.is_empty() {
        "file.bin".to_string()
    } else {
        cleaned
    }
}

async fn download(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
) -> Result<Response, ApiError> {
    let meta = load_meta(&state, &id)
        .await
        .ok_or_else(|| err(StatusCode::NOT_FOUND, "Not found"))?;

    let file_path = state.data_dir.join(&id);
    let file = File::open(&file_path)
        .await
        .map_err(|_| err(StatusCode::NOT_FOUND, "File missing"))?;

    let stream = ReaderStream::new(file);
    let body = Body::from_stream(stream);

    let filename = safe_disposition_filename(&meta.original_name);
    let disposition = format!("attachment; filename=\"{}\"", filename);

    let mut response = Response::new(body);
    response.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_str(&meta.content_type)
            .unwrap_or_else(|_| HeaderValue::from_static("application/octet-stream")),
    );
    response.headers_mut().insert(
        header::CONTENT_DISPOSITION,
        HeaderValue::from_str(&disposition)
            .unwrap_or_else(|_| HeaderValue::from_static("attachment; filename=\"file.bin\"")),
    );
    response.headers_mut().insert(
        header::CONTENT_LENGTH,
        HeaderValue::from_str(&meta.size.to_string()).unwrap(),
    );

    Ok(response)
}

async fn fallback_404() -> impl IntoResponse {
    (StatusCode::NOT_FOUND, "Not found")
}

// --- Discord OAuth (website login only, no bot) ---

fn build_oauth_client(state: &AppState) -> Option<BasicClient> {
    if !state.oauth_configured() {
        return None;
    }
    Some(
        BasicClient::new(ClientId::new(state.discord_client_id.clone()))
            .set_client_secret(ClientSecret::new(state.discord_client_secret.clone()))
            .set_auth_uri(
                AuthUrl::new("https://discord.com/api/oauth2/authorize".to_string()).unwrap(),
            )
            .set_token_uri(
                TokenUrl::new("https://discord.com/api/oauth2/token".to_string()).unwrap(),
            )
            .set_redirect_uri(RedirectUrl::new(state.discord_redirect_uri.clone()).unwrap()),
    )
}

async fn auth_discord(
    State(state): State<Arc<AppState>>,
    session: Session,
) -> Result<Redirect, ApiError> {
    let oauth_client = match build_oauth_client(&state) {
        Some(c) => c,
        None => return Ok(Redirect::to("/login?error=missing_config")),
    };

    let (pkce_challenge, pkce_verifier) = PkceCodeChallenge::new_random_sha256();

    let (auth_url, csrf_token) = oauth_client
        .authorize_url(CsrfToken::new_random)
        .add_scope(Scope::new("identify".to_string()))
        .set_pkce_challenge(pkce_challenge)
        .url();

    session
        .insert("oauth_state", csrf_token.secret().to_string())
        .await
        .map_err(|e| err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    session
        .insert("oauth_pkce", pkce_verifier.secret().to_string())
        .await
        .map_err(|e| err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;

    Ok(Redirect::to(auth_url.as_str()))
}

#[derive(Deserialize)]
struct AuthCallback {
    code: String,
    state: String,
}

async fn auth_discord_callback(
    State(state): State<Arc<AppState>>,
    session: Session,
    Query(params): Query<AuthCallback>,
) -> Result<Redirect, ApiError> {
    let saved_state: Option<String> = session.get("oauth_state").await.unwrap_or(None);
    let saved_verifier: Option<String> = session.get("oauth_pkce").await.unwrap_or(None);

    let saved_state = saved_state.ok_or_else(|| err(StatusCode::BAD_REQUEST, "Missing state"))?;
    let saved_verifier =
        saved_verifier.ok_or_else(|| err(StatusCode::BAD_REQUEST, "Missing PKCE verifier"))?;

    if saved_state != params.state {
        return Err(err(StatusCode::BAD_REQUEST, "Invalid state"));
    }

    let oauth_client = match build_oauth_client(&state) {
        Some(c) => c,
        None => return Ok(Redirect::to("/login?error=missing_config")),
    };

    let token = oauth_client
        .exchange_code(AuthorizationCode::new(params.code))
        .set_pkce_verifier(PkceCodeVerifier::new(saved_verifier))
        .request_async(&state.http)
        .await
        .map_err(|e| err(StatusCode::BAD_REQUEST, format!("Token exchange failed: {e}")))?;

    let user_info: serde_json::Value = state
        .http
        .get("https://discord.com/api/users/@me")
        .bearer_auth(token.access_token().secret())
        .send()
        .await
        .map_err(|e| err(StatusCode::BAD_REQUEST, format!("User fetch failed: {e}")))?
        .json()
        .await
        .map_err(|e| err(StatusCode::BAD_REQUEST, format!("User parse failed: {e}")))?;

    let discord_id = user_info
        .get("id")
        .and_then(|v| v.as_str())
        .unwrap_or_default()
        .to_string();

    let username = user_info
        .get("username")
        .and_then(|v| v.as_str())
        .unwrap_or("unknown")
        .to_string();

    let avatar = user_info
        .get("avatar")
        .and_then(|v| v.as_str())
        .map(|s| s.to_string());

    let is_admin = state.admin_discord_ids.iter().any(|id| id == &discord_id);

    let user = UserSession {
        discord_id,
        username,
        avatar,
        is_admin,
    };

    session
        .insert("user", &user)
        .await
        .map_err(|e| err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;

    if is_admin {
        Ok(Redirect::to("/admin"))
    } else {
        Ok(Redirect::to("/"))
    }
}

async fn logout(session: Session) -> Redirect {
    let _ = session.clear().await;
    Redirect::to("/login")
}

// --- Admin routes ---

async fn admin_dashboard(
    State(state): State<Arc<AppState>>,
    session: Session,
) -> Result<Response, Response> {
    let user = require_admin(&session).await?;
    let files = list_metas(&state).await;

    let total_size: u64 = files.iter().map(|f| f.size).sum();

    let rows: String = if files.is_empty() {
        r#"<tr><td colspan="4" class="px-4 py-6 text-center text-slate-500">No files uploaded yet.</td></tr>"#.to_string()
    } else {
        files
            .iter()
            .map(|f| {
                format!(
                    r#"<tr class="border-b border-slate-800 hover:bg-slate-900/60">
                        <td class="px-4 py-3 text-sm text-slate-200 break-all">{name}</td>
                        <td class="px-4 py-3 text-sm text-slate-400">{size}</td>
                        <td class="px-4 py-3 text-sm text-slate-400">{ts}</td>
                        <td class="px-4 py-3 text-sm space-x-3">
                            <a href="/d/{id}" target="_blank" class="text-blue-400 hover:text-blue-300">Page</a>
                            <a href="/dl/{id}" class="text-emerald-400 hover:text-emerald-300">Download</a>
                            <button onclick="del('{id}')" class="text-rose-400 hover:text-rose-300">Delete</button>
                        </td>
                    </tr>"#,
                    name = html_escape(&f.original_name),
                    size = human_size(f.size),
                    ts = f.uploaded_at,
                    id = f.id,
                )
            })
            .collect()
    };

    let html = ADMIN_HTML
        .replace("__USERNAME__", &html_escape(&user.username))
        .replace("__FILE_COUNT__", &files.len().to_string())
        .replace("__TOTAL_SIZE__", &human_size(total_size))
        .replace("__PUBLIC_URL__", &html_escape(&state.public_url))
        .replace("__ROWS__", &rows);

    Ok(Html(html).into_response())
}

async fn admin_files_json(
    State(state): State<Arc<AppState>>,
    session: Session,
) -> Result<Response, Response> {
    if let Err(r) = require_admin(&session).await {
        return Err(r);
    }
    let files = list_metas(&state).await;
    Ok(Json(files).into_response())
}

async fn admin_delete(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
    session: Session,
) -> Result<Response, Response> {
    if let Err(r) = require_admin(&session).await {
        return Err(r);
    }

    let file_path = state.data_dir.join(&id);
    let meta_path = state.data_dir.join(format!("{}.json", id));

    if file_path.exists() {
        let _ = fs::remove_file(&file_path).await;
    }
    if meta_path.exists() {
        let _ = fs::remove_file(&meta_path).await;
    }

    Ok(Json(json!({ "ok": true })).into_response())
}

fn human_size(bytes: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KB", "MB", "GB", "TB"];
    let mut size = bytes as f64;
    let mut unit = 0;
    while size >= 1024.0 && unit < UNITS.len() - 1 {
        size /= 1024.0;
        unit += 1;
    }
    if unit == 0 {
        format!("{} {}", bytes, UNITS[0])
    } else {
        format!("{:.1} {}", size, UNITS[unit])
    }
}

#[tokio::main]
async fn main() {
    let port: u16 = std::env::var("PORT")
        .ok()
        .and_then(|p| p.parse().ok())
        .unwrap_or(8080);

    let data_dir = PathBuf::from(std::env::var("DATA_DIR").unwrap_or_else(|_| "./data".into()));
    tokio::fs::create_dir_all(&data_dir).await.unwrap();

    let public_url = std::env::var("PUBLIC_URL")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| "https://raptor-files.go.altare.global".to_string());

    let discord_client_id = std::env::var("DISCORD_CLIENT_ID")
        .unwrap_or_default()
        .trim()
        .to_string();

    let discord_client_secret = std::env::var("DISCORD_CLIENT_SECRET")
        .unwrap_or_default()
        .trim()
        .to_string();

    let discord_redirect_uri = std::env::var("DISCORD_REDIRECT_URI")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| "https://raptor-files.go.altare.global/auth/discord/callback".to_string());

    let mut admin_discord_ids: Vec<String> = std::env::var("ADMIN_DISCORD_IDS")
        .ok()
        .map(|s| {
            s.split(',')
                .map(|x| x.trim().to_string())
                .filter(|x| !x.is_empty())
                .collect::<Vec<_>>()
        })
        .filter(|v| !v.is_empty())
        .unwrap_or_else(|| {
            vec![
                "1293505572313894953".to_string(),
                "1397914359216209944".to_string(),
            ]
        });

    if let Ok(single) = std::env::var("ADMIN_DISCORD_ID") {
        let single = single.trim().to_string();
        if !single.is_empty() && !admin_discord_ids.contains(&single) {
            admin_discord_ids.push(single);
        }
    }

    let http = reqwest::Client::new();

    let state = Arc::new(AppState {
        data_dir,
        public_url: public_url.clone(),
        discord_client_id: discord_client_id.clone(),
        discord_client_secret: discord_client_secret.clone(),
        discord_redirect_uri,
        admin_discord_ids: admin_discord_ids.clone(),
        http,
    });

    let secure_cookies = public_url.starts_with("https://");
    let session_layer =
        SessionManagerLayer::new(MemoryStore::default()).with_secure(secure_cookies);

    let app = Router::new()
        .route("/", get(index))
        .route("/login", get(login_page))
        .route("/upload", post(upload).layer(DefaultBodyLimit::disable()))
        .route("/d/:id", get(download_page))
        .route("/dl/:id", get(download))
        .route("/auth/discord", get(auth_discord))
        .route("/auth/discord/callback", get(auth_discord_callback))
        .route("/auth/logout", get(logout))
        .route("/admin", get(admin_dashboard))
        .route("/admin/files", get(admin_files_json))
        .route("/admin/delete/:id", post(admin_delete))
        .fallback(fallback_404)
        .layer(session_layer)
        .layer(CorsLayer::permissive())
        .with_state(state);

    let addr = SocketAddr::from(([0, 0, 0, 0], port));

    println!("Public URL: {}", public_url);
    println!("Admin Discord IDs: {:?}", admin_discord_ids);
    if discord_client_id.is_empty() || discord_client_secret.is_empty() {
        println!("WARNING: DISCORD_CLIENT_ID or DISCORD_CLIENT_SECRET is missing. Add them in Altare console -> Variables.");
    } else {
        println!("Discord OAuth: configured");
    }
    println!("Raptor Files listening on http://0.0.0.0:{}", port);

    match tokio::net::TcpListener::bind(addr).await {
        Ok(listener) => {
            if let Err(e) = axum::serve(listener, app).await {
                eprintln!("Server error: {e}");
            }
        }
        Err(e) => {
            eprintln!("Failed to bind port {}: {e}", port);
        }
    }
}

// --- HTML templates ---

const INDEX_HTML: &str = r#"<!doctype html>
<html>
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Raptor Files</title>
<script src="https://cdn.tailwindcss.com"></script>
</head>
<body class="bg-slate-950 text-slate-100 min-h-screen">
<header class="border-b border-slate-800 bg-slate-900/60">
  <div class="max-w-5xl mx-auto px-6 py-4 flex items-center justify-between">
    <div class="flex items-center gap-3">
      <span class="text-2xl">📦</span>
      <h1 class="text-lg font-semibold">Raptor Files</h1>
    </div>
    <div class="flex items-center gap-4 text-sm">
      <span class="text-slate-400">Signed in as <span class="text-slate-200 font-medium">__USERNAME__</span></span>
      <a href="/auth/logout" class="rounded-lg border border-slate-700 px-3 py-1.5 text-slate-300 hover:border-slate-500 hover:text-white transition">Logout</a>
    </div>
  </div>
</header>

<main class="max-w-xl mx-auto px-6 py-16">
  <div class="rounded-2xl border border-slate-800 bg-slate-900/70 p-8 shadow-xl">
    <h2 class="text-xl font-semibold mb-1">Upload a file</h2>
    <p class="text-sm text-slate-400 mb-6">Fast self-hosted file drop.</p>
    <input id="file" type="file" class="block w-full text-sm text-slate-300 file:mr-4 file:rounded-lg file:border-0 file:bg-blue-600 file:px-4 file:py-2 file:text-sm file:font-semibold file:text-white hover:file:bg-blue-500 mb-4">
    <button id="btn" onclick="send()" class="w-full rounded-lg bg-blue-600 px-4 py-2.5 text-sm font-semibold text-white hover:bg-blue-500 disabled:opacity-60">Upload</button>
    <div id="out" class="mt-5 text-sm text-slate-300 break-all"></div>
    <div class="mt-6 text-right">__ADMIN_LINK__</div>
  </div>
</main>
<script>
async function send() {
  const f = document.getElementById('file').files[0];
  if (!f) { document.getElementById('out').textContent = '❌ Choose a file first'; return; }
  const btn = document.getElementById('btn');
  const out = document.getElementById('out');
  btn.disabled = true;
  out.textContent = 'Uploading...';
  const fd = new FormData();
  fd.append('file', f);
  try {
    const res = await fetch('/upload', { method: 'POST', body: fd });
    const text = await res.text();
    let data; try { data = JSON.parse(text); } catch { data = { error: text || ('HTTP ' + res.status) }; }
    if (!res.ok) throw new Error(data.error || ('HTTP ' + res.status));
    out.innerHTML = '✅ Uploaded<br>Page: <a class="text-blue-400 underline" href="' + data.page + '" target="_blank">' + data.page + '</a><br>Direct: <a class="text-blue-400 underline" href="' + data.direct + '" target="_blank">' + data.direct + '</a>';
  } catch (e) {
    out.textContent = '❌ ' + e.message;
  } finally {
    btn.disabled = false;
  }
}
</script>
</body>
</html>"#;

const DOWNLOAD_HTML: &str = r#"<!doctype html>
<html>
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>__NAME__ — Raptor Files</title>
<style>
body { background:#0b0d12; color:#e6e8ee; font-family:system-ui,sans-serif; display:flex; align-items:center; justify-content:center; min-height:100vh; margin:0; }
.card { background:#151923; border:1px solid #262c3a; border-radius:14px; padding:28px; max-width:560px; width:92%; }
h1 { font-size:18px; margin:0 0 8px; word-break:break-all; }
.meta { color:#8b93a7; font-size:13px; margin-bottom:20px; }
a.btn { display:inline-block; background:#3b82f6; color:#fff; text-decoration:none; padding:12px 18px; border-radius:10px; font-weight:600; }
a.btn:hover { background:#2563eb; }
code { color:#a7b0c4; font-size:12px; word-break:break-all; display:block; background:#0f131b; padding:10px; border-radius:8px; margin-top:14px; }
</style>
</head>
<body>
<div class="card">
<h1>__NAME__</h1>
<div class="meta">__SIZE__ bytes • uploaded __TS__</div>
<a class="btn" href="__DIRECT__">Download</a>
<code>__DIRECT__</code>
</div>
</body>
</html>"#;

const ADMIN_HTML: &str = r#"<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Admin — Raptor Files</title>
<script src="https://cdn.tailwindcss.com"></script>
</head>
<body class="bg-slate-950 text-slate-100 min-h-screen">
<header class="border-b border-slate-800 bg-slate-900/60 backdrop-blur">
  <div class="max-w-6xl mx-auto px-6 py-4 flex items-center justify-between">
    <div class="flex items-center gap-3">
      <span class="text-2xl">📦</span>
      <h1 class="text-xl font-semibold tracking-tight">Raptor Files Admin</h1>
    </div>
    <div class="flex items-center gap-4 text-sm">
      <span class="text-slate-400">Signed in as <span class="text-slate-200 font-medium">__USERNAME__</span></span>
      <a href="/" class="text-slate-300 hover:text-white">Upload page</a>
      <a href="/auth/logout" class="rounded-lg border border-slate-700 px-3 py-1.5 text-slate-300 hover:border-slate-500 hover:text-white transition">Logout</a>
    </div>
  </div>
</header>
<main class="max-w-6xl mx-auto px-6 py-10 space-y-8">
  <section class="grid gap-4 sm:grid-cols-3">
    <div class="rounded-xl border border-slate-800 bg-slate-900/50 p-5">
      <div class="text-xs uppercase tracking-wide text-slate-500">Total files</div>
      <div class="mt-2 text-3xl font-semibold">__FILE_COUNT__</div>
    </div>
    <div class="rounded-xl border border-slate-800 bg-slate-900/50 p-5">
      <div class="text-xs uppercase tracking-wide text-slate-500">Total size</div>
      <div class="mt-2 text-3xl font-semibold">__TOTAL_SIZE__</div>
    </div>
    <div class="rounded-xl border border-slate-800 bg-slate-900/50 p-5">
      <div class="text-xs uppercase tracking-wide text-slate-500">Public URL</div>
      <div class="mt-2 text-sm text-slate-300 break-all">__PUBLIC_URL__</div>
    </div>
  </section>

  <section class="rounded-xl border border-slate-800 bg-slate-900/40 overflow-hidden">
    <div class="px-5 py-4 border-b border-slate-800 flex items-center justify-between">
      <h2 class="font-semibold">Uploaded files</h2>
    </div>
    <div class="overflow-x-auto">
      <table class="w-full text-left">
        <thead class="text-xs uppercase tracking-wide text-slate-500 bg-slate-950/60">
          <tr>
            <th class="px-4 py-3">Name</th>
            <th class="px-4 py-3">Size</th>
            <th class="px-4 py-3">Uploaded</th>
            <th class="px-4 py-3">Actions</th>
          </tr>
        </thead>
        <tbody>
          __ROWS__
        </tbody>
      </table>
    </div>
  </section>
</main>
<script>
async function del(id) {
  if (!confirm('Delete this file permanently?')) return;
  const res = await fetch('/admin/delete/' + id, { method: 'POST' });
  if (res.ok) location.reload();
  else alert('Delete failed');
}
</script>
</body>
</html>"#;

const LOGIN_HTML: &str = r#"<!doctype html>
<html>
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Login — Raptor Files</title>
<script src="https://cdn.tailwindcss.com"></script>
</head>
<body class="bg-slate-950 text-slate-100 min-h-screen flex items-center justify-center">
<div class="w-full max-w-md rounded-2xl border border-slate-800 bg-slate-900/70 p-8 shadow-xl text-center">
  <div class="text-4xl mb-4">🔐</div>
  <h1 class="text-2xl font-semibold mb-2">Sign in to Raptor Files</h1>
  <p class="text-sm text-slate-400 mb-8">Use your Discord account to access this website.</p>
  __CONFIG_WARN__
  <a href="/auth/discord" class="inline-flex items-center justify-center gap-2 w-full rounded-lg bg-indigo-600 px-5 py-3 text-sm font-semibold text-white hover:bg-indigo-500 transition">
    Login with Discord
  </a>
  __ERR__
</div>
</body>
</html>"#;
