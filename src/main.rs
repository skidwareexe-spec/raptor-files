use axum::{
    body::Body,
    extract::{DefaultBodyLimit, Multipart, Path, Query, State},
    http::{header, HeaderMap, HeaderValue, StatusCode},
    response::{Html, IntoResponse, Response},
    routing::{get, post},
    Json, Router,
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
use uuid::Uuid;

#[derive(Clone)]
struct AppState {
    data_dir: PathBuf,
    public_url: Option<String>,
}

#[derive(Serialize, Deserialize, Clone)]
struct FileMeta {
    id: String,
    original_name: String,
    size: u64,
    content_type: String,
    uploaded_at: u64,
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

fn base_url(headers: &HeaderMap, state: &AppState) -> String {
    if let Some(u) = &state.public_url {
        return u.trim_end_matches('/').to_string();
    }
    let proto = headers
        .get("x-forwarded-proto")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("http");
    let host = headers
        .get(header::HOST)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("127.0.0.1:8080");
    format!("{}://{}", proto, host)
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

async fn index() -> Html<&'static str> {
    Html(INDEX_HTML)
}

#[derive(Deserialize, Default)]
struct KeyQuery {
    key: Option<String>,
}

async fn upload(
    State(state): State<Arc<AppState>>,
    _query: Query<KeyQuery>,
    headers: HeaderMap,
    mut multipart: Multipart,
) -> Result<impl IntoResponse, ApiError> {
    while let Some(mut field) = multipart
        .next_field()
        .await
        .map_err(|e| err(StatusCode::BAD_REQUEST, format!("Multipart error: {e}")))?
    {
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

            let mut file = File::create(&file_path)
                .await
                .map_err(|e| err(StatusCode::INTERNAL_SERVER_ERROR, format!("Create file: {e}")))?;

            let mut size: u64 = 0;

            loop {
                match field.chunk().await {
                    Ok(Some(chunk)) => {
                        if let Err(e) = file.write_all(&chunk).await {
                            let _ = fs::remove_file(&file_path).await;
                            return Err(err(
                                StatusCode::INTERNAL_SERVER_ERROR,
                                format!("Write error: {e}"),
                            ));
                        }
                        size += chunk.len() as u64;
                    }
                    Ok(None) => break,
                    Err(e) => {
                        let _ = fs::remove_file(&file_path).await;
                        return Err(err(
                            StatusCode::BAD_REQUEST,
                            format!("Upload interrupted: {e}"),
                        ));
                    }
                }
            }

            if let Err(e) = file.flush().await {
                let _ = fs::remove_file(&file_path).await;
                return Err(err(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    format!("Flush error: {e}"),
                ));
            }
            drop(file);

            let meta = FileMeta {
                id: id.clone(),
                original_name,
                size,
                content_type,
                uploaded_at: now_secs(),
            };

            save_meta(&state, &meta)
                .await
                .map_err(|e| err(StatusCode::INTERNAL_SERVER_ERROR, format!("Save meta: {e}")))?;

            let base = base_url(&headers, &state);
            let page_url = format!("{}/d/{}", base, id);
            let direct_url = format!("{}/dl/{}", base, id);

            return Ok(Json(json!({
                "id": id,
                "page": page_url,
                "direct": direct_url,
                "size": size,
                "name": meta.original_name
            })));
        }
    }

    Err(err(StatusCode::BAD_REQUEST, "No 'file' field found"))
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

    let html = format!(
        r#"<!doctype html>
<html>
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>{name} — Raptor Files</title>
<style>
body {{ background:#0b0d12; color:#e6e8ee; font-family:system-ui,sans-serif; display:flex; align-items:center; justify-content:center; min-height:100vh; margin:0; }}
.card {{ background:#151923; border:1px solid #262c3a; border-radius:14px; padding:28px; max-width:560px; width:92%; }}
h1 {{ font-size:18px; margin:0 0 8px; word-break:break-all; }}
.meta {{ color:#8b93a7; font-size:13px; margin-bottom:20px; }}
a.btn {{ display:inline-block; background:#3b82f6; color:#fff; text-decoration:none; padding:12px 18px; border-radius:10px; font-weight:600; }}
a.btn:hover {{ background:#2563eb; }}
code {{ color:#a7b0c4; font-size:12px; word-break:break-all; display:block; background:#0f131b; padding:10px; border-radius:8px; margin-top:14px; }}
</style>
</head>
<body>
<div class="card">
<h1>{name}</h1>
<div class="meta">{size} bytes • uploaded {ts}</div>
<a class="btn" href="{direct}">Download</a>
<code>{direct}</code>
</div>
</body>
</html>"#,
        name = html_escape(&meta.original_name),
        size = meta.size,
        ts = meta.uploaded_at,
        direct = direct,
    );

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
        .filter(|s| !s.is_empty());

    let state = Arc::new(AppState {
        data_dir,
        public_url,
    });

    let app = Router::new()
        .route("/", get(index))
        .route(
            "/upload",
            post(upload).layer(DefaultBodyLimit::disable()),
        )
        .route("/d/:id", get(download_page))
        .route("/dl/:id", get(download))
        .fallback(fallback_404)
        .layer(CorsLayer::permissive())
        .with_state(state);

    let addr = SocketAddr::from(([0, 0, 0, 0], port));
    println!("Raptor Files listening on http://127.0.0.1:{}", port);

    let listener = tokio::net::TcpListener::bind(addr).await.unwrap();
    axum::serve(listener, app).await.unwrap();
}

const INDEX_HTML: &str = r#"<!doctype html>
<html>
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Raptor Files</title>
<style>
body { background:#0b0d12; color:#e6e8ee; font-family:system-ui,sans-serif; display:flex; align-items:center; justify-content:center; min-height:100vh; margin:0; }
.card { background:#151923; border:1px solid #262c3a; border-radius:14px; padding:28px; max-width:600px; width:92%; }
h1 { font-size:20px; margin:0 0 6px; }
p { color:#8b93a7; font-size:14px; }
input[type=file] { color:#e6e8ee; margin:6px 0 14px; display:block; }
button { background:#3b82f6; color:#fff; border:0; padding:12px 18px; border-radius:10px; font-weight:600; cursor:pointer; }
button:disabled { opacity:0.6; cursor:not-allowed; }
button:hover:not(:disabled) { background:#2563eb; }
#out { margin-top:18px; font-size:14px; word-break:break-all; }
a { color:#7fb0ff; }
.urlbox { background:#0f131b; padding:10px; border-radius:8px; margin-top:8px; font-size:12px; color:#a7b0c4; }
</style>
</head>
<body>
<div class="card">
<h1>📦 Raptor Files</h1>
<p>Fast self-hosted file drop.</p>
<input id="file" type="file">
<button id="btn" onclick="send()">Upload</button>
<div id="out"></div>
</div>
<script>
async function send() {
  const f = document.getElementById('file').files[0];
  if (!f) {
    document.getElementById('out').textContent = '❌ Choose a file first';
    return;
  }
  const btn = document.getElementById('btn');
  const out = document.getElementById('out');
  btn.disabled = true;
  out.textContent = 'Uploading...';
  const fd = new FormData();
  fd.append('file', f);
  try {
    const res = await fetch('/upload', { method: 'POST', body: fd });
    const text = await res.text();
    let data;
    try { data = JSON.parse(text); } catch { data = { error: text || ('HTTP ' + res.status) }; }
    if (!res.ok) throw new Error(data.error || ('HTTP ' + res.status));
    out.innerHTML =
      '✅ Uploaded<br>' +
      'Page: <a href="' + data.page + '" target="_blank">' + data.page + '</a><br>' +
      'Direct: <a href="' + data.direct + '" target="_blank">' + data.direct + '</a>' +
      '<div class="urlbox">' + data.direct + '</div>';
  } catch (e) {
    out.textContent = '❌ ' + e.message;
  } finally {
    btn.disabled = false;
  }
}
</script>
</body>
</html>"#;