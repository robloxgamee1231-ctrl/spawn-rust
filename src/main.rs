use axum::{
    body::{Body, Bytes},
    extract::{Path, State},
    http::header::HeaderValue,
    http::HeaderMap,
    http::Method,
    http::StatusCode,
    response::Response,
    routing::{any, get, post},
    Json, Router,
};
use hyper::upgrade::OnUpgrade;
use reqwest::Client as HttpClient;
use rustls::ClientConfig;
use serde_json::{json, Value};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio_rustls::TlsConnector;

mod store;
use store::{hash_password, new_token, verify_password, Store, User};

const SPAWN_HOST: &str = "www.spawn.co";
const SPAWN_SCHEME: &str = "https";
const SESSION_COOKIE: &str = "spawn_sid";
// Public address of this site. OAuth redirects are sent back here.
const PUBLIC_ORIGIN: &str = "https://spawn-rust.onrender.com";
// Spawn's page scripts only allow sign-in on spawn.co. The proxy adds this
// site's host names to that allow-list in the patched script text.
const EXTRA_ALLOWED_HOSTS: [&str; 3] = [
    "spawn-rust.onrender.com",
    "spawn-rust-h8rqq2.freebuff.site",
    "spawn-rust-h8rqq2-preview.freebuff.site",
];

fn spawn_url(path: &str) -> String {
    format!("{}://{}{}", SPAWN_SCHEME, SPAWN_HOST, path)
}

#[derive(Clone)]
struct SpawnProxy {
    client: HttpClient,
    store: Store,
}

impl SpawnProxy {
    async fn fetch(
        &self,
        method: &Method,
        path: &str,
        headers: &HeaderMap,
        body: Bytes,
    ) -> Result<Response, String> {
        let url = spawn_url(path);
        let mut req = self.client.request(method.clone(), &url);
        let mut upstream_referer: Option<String> = None;
        let mut upstream_cookie: Option<String> = None;

        for (name, value) in headers.iter() {
            let name_str = name.as_str().to_lowercase();
            if name_str == "referer" {
                if let Ok(v) = value.to_str() {
                    upstream_referer = Some(map_referer(v));
                }
                continue;
            }
            // Pass the browser's spawn.co cookies to spawn.co, but never send
            // this site's own login cookie (spawn_sid) to another site.
            if name_str == "cookie" {
                if let Ok(v) = value.to_str() {
                    let kept: Vec<&str> = v
                        .split(';')
                        .map(|p| p.trim())
                        .filter(|p| !p.is_empty() && !p.starts_with("spawn_sid="))
                        .collect();
                    if !kept.is_empty() {
                        upstream_cookie = Some(kept.join("; "));
                    }
                }
                continue;
            }
            // Drop hop-by-hop headers and proxy/CDN headers that come from our own
            // edge (Cloudflare/freebuff preview). If they reach spawn.co, Cloudflare
            // rejects the request with a DNS/error 1000 page.
            let skip = matches!(
                name_str.as_str(),
                "host" | "connection" | "content-length" | "accept-encoding" |
                "origin" | "cookie" | "sec-fetch-site" | "sec-fetch-mode" |
                "sec-fetch-dest" | "sec-fetch-storage-access" | "upgrade-insecure-requests" |
                "x-real-ip" | "cdn-loop" | "forwarded" | "true-client-ip" | "via"
            ) || name_str.starts_with("cf-")
                || name_str.starts_with("x-forwarded-")
                || name_str.starts_with("x-vercel-")
                || name_str.starts_with("x-agent37-")
                || name_str.starts_with("x-freebuff-");
            if skip {
                continue;
            }
            if let Ok(v) = value.to_str() {
                req = req.header(name, v);
            }
        }
        // spawn.co needs a spawn.co Referer for /core/<worldId> (without it, it
        // answers 307 to the game page and the game never gets its room data).
        req = req.header(
            "referer",
            upstream_referer.unwrap_or_else(|| format!("{}://{}/", SPAWN_SCHEME, SPAWN_HOST)),
        );
        // spawn.co checks the Origin header on its API routes (sign-in, session,
        // Savi). The browser sends this site's origin, so send spawn.co's own.
        req = req.header("origin", format!("{}://{}", SPAWN_SCHEME, SPAWN_HOST));
        if let Some(c) = upstream_cookie {
            req = req.header("cookie", c);
        }
        if !body.is_empty() || !matches!(method, &Method::GET | &Method::HEAD) {
            req = req.body(body);
        }
        req = req.header("accept-encoding", "gzip, deflate, br");
        req = req.timeout(Duration::from_secs(30));
        // Force HTTP/1.1 to avoid HTTP/2 early hint issues
        req = req.version(axum::http::Version::HTTP_11);

        match req.send().await {
            Ok(resp) => {
                eprintln!("DEBUG: got response for {}, status={}", url, resp.status());
                let status = resp.status();
                let mut out_headers = HeaderMap::new();
                let mut out_cookies: Vec<String> = Vec::new();
                for (name, value) in resp.headers().iter() {
                    let name_lower = name.as_str().to_lowercase();
                    // Pass spawn.co cookies to the browser so sign-in and Savi
                    // sessions stick on this site's domain.
                    if name_lower == "set-cookie" {
                        if let Ok(v) = value.to_str() {
                            if let Some(c) = rewrite_set_cookie(v) {
                                out_cookies.push(c);
                            }
                        }
                        continue;
                    }
                    if matches!(
                        name_lower.as_str(),
                        "content-security-policy" | "content-security-policy-report-only" |
                        "x-frame-options" | "strict-transport-security" |
                        "cross-origin-embedder-policy" | "cross-origin-opener-policy" |
                        "cross-origin-resource-policy" | "origin-agent-cluster" |
                        "reporting-endpoints" | "report-to" | "nel" | "alt-svc" |
                        "content-encoding" | "transfer-encoding" | "content-length" |
                        "content-type" | "connection" | "keep-alive" | "set-cookie"
                    ) {
                        continue;
                    }
                    if name_lower == "location" {
                        let loc = value.to_str().unwrap_or("");
                        let mapped = map_location(loc);
                        out_headers.insert(name, HeaderValue::from_str(&mapped).unwrap_or_else(|_| {
                            HeaderValue::from_static("https://www.spawn.co/")
                        }));
                    } else if let Ok(v) = value.to_str() {
                        out_headers.insert(name, HeaderValue::from_str(v).unwrap_or_else(|_| {
                            HeaderValue::from_static("")
                        }));
                    }
                }
                let content_type = {
                    let headers = resp.headers().clone();
                    headers.get("content-type").and_then(|v| v.to_str().ok()).unwrap_or("application/octet-stream").to_string()
                };
                let body = resp.bytes().await.map_err(|e| e.to_string())?;
                eprintln!("DEBUG: body len={}, content_type={}", body.len(), content_type);

                // For textual content, rewrite URLs in the text
                if is_textual(&content_type) {
                    if let Ok(text) = String::from_utf8(body.to_vec()) {
                        let rewritten = rewrite_text(&text);
                        let buf = rewritten.into_bytes();
                        // Patched text must not stay in browser caches.
                        out_headers.remove("cache-control");
                        out_headers.remove("etag");
                        out_headers.remove("last-modified");
                        out_headers.remove("expires");
                        out_headers.remove("age");
                        let mut builder = Response::builder()
                            .status(status)
                            .header("content-length", HeaderValue::from(buf.len()))
                            .header("cache-control", "no-store");
                        // Add content-type header
                        if let Ok(ct) = content_type.parse::<HeaderValue>() {
                            builder = builder.header("content-type", ct);
                        }
                        for (name, value) in out_headers.iter() {
                            builder = builder.header(name, value);
                        }
                        for c in out_cookies.iter() {
                            builder = builder.header("set-cookie", c.as_str());
                        }
                        return builder
                            .body(Body::from(buf))
                            .map_err(|e| e.to_string());
                    }
                    // If not valid UTF-8, fall through to binary handling
                }

                // Binary content (images etc.): keep upstream cache headers.
                let mut builder = Response::builder()
                    .status(status)
                    .header("content-length", HeaderValue::from(body.len()));
                // Add content-type header
                if let Ok(ct) = content_type.parse::<HeaderValue>() {
                    builder = builder.header("content-type", ct);
                }
                for (name, value) in out_headers.iter() {
                    builder = builder.header(name, value);
                }
                for c in out_cookies.iter() {
                    builder = builder.header("set-cookie", c.as_str());
                }
                builder.body(Body::from(body)).map_err(|e| e.to_string())
            }
            Err(e) => Err(format!("request failed: {}", e)),
        }
    }
}

fn map_referer(referer: &str) -> String {
    // The browser sends a referer on our own host, e.g.
    // https://<preview-host>/@retro/underground-warfare. Map its path to
    // spawn.co so the upstream sees the game page as the referer.
    let home = format!("{}://{}/", SPAWN_SCHEME, SPAWN_HOST);
    let rest = match referer
        .strip_prefix("https://")
        .or_else(|| referer.strip_prefix("http://"))
    {
        Some(r) => r,
        None => return home,
    };
    let slash = match rest.find('/') {
        Some(i) => i,
        None => return home,
    };
    let host = &rest[..slash];
    let path = &rest[slash..];
    if host == "spawn.co" || host.ends_with(".spawn.co") {
        return referer.to_string();
    }
    if path == "/" || path.starts_with("/hub") {
        return home;
    }
    format!("{}://{}{}", SPAWN_SCHEME, SPAWN_HOST, path)
}

fn encode_component(s: &str) -> String {
    let mut out = String::new();
    for b in s.bytes() {
        let c = b as char;
        if c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | '~') {
            out.push(c);
        } else {
            out.push_str(&format!("%{:02X}", b));
        }
    }
    out
}

// Remove the Domain attribute so the browser stores spawn.co cookies for this
// site's host name. Other attributes (Secure, HttpOnly, Path, SameSite) stay.
fn rewrite_set_cookie(raw: &str) -> Option<String> {
    let mut parts: Vec<String> = Vec::new();
    for (i, part) in raw.split(';').enumerate() {
        let p = part.trim();
        if p.is_empty() {
            continue;
        }
        if i > 0 && p.to_ascii_lowercase().starts_with("domain=") {
            continue;
        }
        parts.push(p.to_string());
    }
    if parts.is_empty() {
        None
    } else {
        Some(parts.join("; "))
    }
}

fn rewrite_redirect_to(loc: &str) -> String {
    let encoded = encode_component(PUBLIC_ORIGIN);
    let mut s = loc.to_string();
    for prefix in [
        "redirect_to=https%3A%2F%2Fwww.spawn.co",
        "redirect_to=https%3A%2F%2Fspawn.co",
        "redirect_to=https://www.spawn.co",
        "redirect_to=https://spawn.co",
    ] {
        if s.contains(prefix) {
            s = s.replace(prefix, &format!("redirect_to={}", encoded));
        }
    }
    s
}

fn split_host_path(url: &str) -> Option<(&str, &str)> {
    let rest = url
        .strip_prefix("https://")
        .or_else(|| url.strip_prefix("http://"))?;
    match rest.find('/') {
        Some(i) => Some((&rest[..i], &rest[i..])),
        None => Some((rest, "/")),
    }
}

fn map_location(loc: &str) -> String {
    let with_redirect = rewrite_redirect_to(loc);
    let Some((host, _)) = split_host_path(loc) else {
        return with_redirect;
    };
    let host_lower = host.to_ascii_lowercase();
    let Some((_, path)) = split_host_path(&with_redirect) else {
        return with_redirect;
    };
    if host_lower == SPAWN_HOST || host_lower == "spawn.co" {
        return path.to_string();
    }
    if host_lower == "wall.spawn.co" {
        return format!("/__wall{}", path);
    }
    if host_lower.ends_with(".spawn.co") {
        return format!("/__h/{}{}", host_lower, path);
    }
    with_redirect
}

fn is_textual(content_type: &str) -> bool {
    let ct = content_type.to_lowercase();
    if ct.contains("text/event-stream") {
        return false;
    }
    ct.starts_with("text/") ||
    ct.contains("javascript") ||
    ct.contains("json") ||
    ct.contains("xml") ||
    ct.contains("x-component") ||
    ct.contains("manifest")
}

fn rewrite_text(text: &str) -> String {
    if text.is_empty() {
        return text.to_string();
    }
    let origin = format!("{}://{}", SPAWN_SCHEME, SPAWN_HOST);
    let mut s = text.to_string();

    s = s.replace("https://www.spawn.co", &origin);
    s = s.replace("https://spawn.co", &origin);
    s = s.replace("https://wall.spawn.co", &format!("{}//__wall", origin));
    s = s.replace("https://play.spawn.co", &format!("{}//__h/play.spawn.co", origin));

    // Spawn's sign-in door refuses to open on host names other than spawn.co.
    // Add this site's host names to that allow-list in that patched script text.
    let extra: Vec<String> = EXTRA_ALLOWED_HOSTS
        .iter()
        .map(|h| format!("\"{}\"", h))
        .collect();
    s = s.replace(
        "=[\"spawn.co\"]",
        &format!("=[\"spawn.co\",{}]", extra.join(",")),
    );

    s
}

fn ws_upstream(path: &str) -> (String, String) {
    if path.starts_with("/__wall") {
        let rest = path.strip_prefix("/__wall").unwrap_or("/");
        let (p, q) = match rest.find('?') {
            Some(i) => (&rest[..i], &rest[i..]),
            None => (rest, ""),
        };
        let p = if p.is_empty() { "/" } else { p };
        return ("wall.spawn.co".to_string(), format!("{}{}", p, q));
    }
    if path.starts_with("/__h/") {
        let rest = path.strip_prefix("/__h/").unwrap_or("/");
        let (rest_no_q, q) = match rest.find('?') {
            Some(i) => (&rest[..i], &rest[i..]),
            None => (rest, ""),
        };
        let slash = rest_no_q.find('/').unwrap_or(rest_no_q.len());
        let host = &rest_no_q[..slash];
        let sub = if slash < rest_no_q.len() {
            &rest_no_q[slash..]
        } else {
            "/"
        };
        return (host.to_string(), format!("{}{}", sub, q));
    }
    (SPAWN_HOST.to_string(), path.to_string())
}

async fn tunnel_websocket(
    upgraded: hyper::upgrade::Upgraded,
    host: String,
    path: String,
    headers: HeaderMap,
) {
    let tcp = match tokio::net::TcpStream::connect(format!("{}:443", host)).await {
        Ok(t) => t,
        Err(_) => return,
    };
    let mut root_store = rustls::RootCertStore::empty();
    root_store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let config = ClientConfig::builder()
        .with_root_certificates(root_store)
        .with_no_client_auth();
    let connector = TlsConnector::from(Arc::new(config));
    let server_name = match rustls::pki_types::ServerName::try_from(host.clone()) {
        Ok(s) => s,
        Err(_) => return,
    };
    let mut upstream = match connector.connect(server_name, tcp).await {
        Ok(s) => s,
        Err(_) => return,
    };

    let mut lines: Vec<String> = Vec::new();
    lines.push(format!("GET {} HTTP/1.1", path));
    let mut has_host = false;
    let mut has_connection = false;
    let mut has_upgrade = false;
    for (name, value) in headers.iter() {
        let n = name.as_str();
        let lower = n.to_lowercase();
        if lower == "host" {
            has_host = true;
        }
        if lower == "connection" {
            has_connection = true;
        }
        if lower == "upgrade" {
            has_upgrade = true;
        }
        if lower == "content-length" {
            continue;
        }
        let Ok(v) = value.to_str() else { continue };
        let mapped = if lower == "origin" {
            if v.contains("spawn-rust") || v.contains("freebuff.site") {
                format!("https://{}", host)
            } else {
                v.to_string()
            }
        } else if lower == "referer" {
            map_referer(v)
        } else {
            v.to_string()
        };
        lines.push(format!("{}: {}", n, mapped));
    }
    if !has_host {
        // insert Host after request line
        lines.insert(1, format!("Host: {}", host));
    }
    if !has_connection {
        lines.push("Connection: Upgrade".to_string());
    }
    if !has_upgrade {
        lines.push("Upgrade: websocket".to_string());
    }
    lines.push(String::new());
    lines.push(String::new());
    if upstream.write_all(lines.join("\r\n").as_bytes()).await.is_err() {
        return;
    }

    // Read upstream response headers.
    let mut buf = [0u8; 4096];
    let mut collected: Vec<u8> = Vec::new();
    loop {
        match upstream.read(&mut buf).await {
            Ok(0) => break,
            Ok(n) => {
                collected.extend_from_slice(&buf[..n]);
                if collected.windows(4).any(|w| w == b"\r\n\r\n") {
                    break;
                }
                if collected.len() > 65536 {
                    break;
                }
            }
            Err(_) => return,
        }
    }
    let header_end = collected
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .map(|i| i + 4)
        .unwrap_or(collected.len());
    let leftover = collected[header_end..].to_vec();

    let client = hyper_util::rt::TokioIo::new(upgraded);
    let (mut client_read, mut client_write) = tokio::io::split(client);
    let (mut up_read, mut up_write) = tokio::io::split(upstream);
    if !leftover.is_empty() {
        let _ = client_write.write_all(&leftover).await;
    }
    let c2u = tokio::io::copy(&mut client_read, &mut up_write);
    let u2c = tokio::io::copy(&mut up_read, &mut client_write);
    let _ = tokio::join!(c2u, u2c);
}

async fn health_handler() -> Response {
    Response::builder()
        .status(StatusCode::OK)
        .header("content-type", "text/plain; charset=utf-8")
        .body(Body::from("ok"))
        .unwrap()
}

async fn hub_handler() -> Response {
    let html = include_str!("hub.html");
    Response::builder()
        .status(StatusCode::OK)
        .header("content-type", "text/html; charset=utf-8")
        .header("content-length", html.len())
        .body(Body::from(html))
        .unwrap()
}

async fn studio_handler() -> Response {
    let html = include_str!("studio.html");
    Response::builder()
        .status(StatusCode::OK)
        .header("content-type", "text/html; charset=utf-8")
        .header("content-length", html.len())
        .body(Body::from(html))
        .unwrap()
}

fn json_response(status: StatusCode, body: Value, cookie: Option<String>) -> Response {
    let text = serde_json::to_string(&body).unwrap_or_else(|_| "{}".to_string());
    let mut builder = Response::builder()
        .status(status)
        .header("content-type", "application/json; charset=utf-8")
        .header("content-length", text.len())
        .header("cache-control", "no-store");
    if let Some(c) = cookie {
        builder = builder.header("set-cookie", c);
    }
    builder.body(Body::from(text)).unwrap()
}

fn cookie_token(headers: &HeaderMap) -> Option<String> {
    for value in headers.get_all("cookie").iter() {
        let Ok(text) = value.to_str() else { continue };
        for part in text.split(';') {
            let part = part.trim();
            if let Some(tok) = part.strip_prefix("spawn_sid=") {
                if !tok.is_empty() {
                    return Some(tok.to_string());
                }
            }
        }
    }
    None
}

fn secure_cookies(headers: &HeaderMap) -> bool {
    let proto = headers
        .get("x-forwarded-proto")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    if proto.eq_ignore_ascii_case("https") {
        return true;
    }
    let host = headers
        .get("host")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    !(host.starts_with("localhost") || host.starts_with("127.0.0.1"))
}

fn session_cookie(token: &str, headers: &HeaderMap) -> String {
    let secure = if secure_cookies(headers) { "; Secure" } else { "" };
    format!(
        "{}={}; Path=/; HttpOnly; SameSite=Lax; Max-Age=2592000{}",
        SESSION_COOKIE, token, secure
    )
}

fn clear_cookie(headers: &HeaderMap) -> String {
    let secure = if secure_cookies(headers) { "; Secure" } else { "" };
    format!(
        "{}={}; Path=/; HttpOnly; SameSite=Lax; Max-Age=0{}",
        SESSION_COOKIE, "", secure
    )
}

async fn current_user(state: &SpawnProxy, headers: &HeaderMap) -> Option<User> {
    let token = cookie_token(headers)?;
    state.store.user_by_session(&token).await.ok().flatten()
}

fn bad_request(error: &str) -> Response {
    json_response(StatusCode::BAD_REQUEST, json!({ "error": error }), None)
}

async fn signup_api(
    State(state): State<SpawnProxy>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> Response {
    let username = body.get("username").and_then(|v| v.as_str()).unwrap_or("").trim().to_string();
    let password = body.get("password").and_then(|v| v.as_str()).unwrap_or("");
    let ok_name = (3..=20).contains(&username.len())
        && username.chars().all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-');
    if !ok_name {
        return bad_request("bad_username");
    }
    if !(6..=200).contains(&password.len()) {
        return bad_request("bad_password");
    }
    let hash = match hash_password(password) {
        Ok(h) => h,
        Err(e) => return json_response(StatusCode::INTERNAL_SERVER_ERROR, json!({ "error": e }), None),
    };
    let user = match state.store.create_user(&username, &hash).await {
        Ok(u) => u,
        Err(e) if e == "username_taken" => {
            return json_response(StatusCode::CONFLICT, json!({ "error": "username_taken" }), None)
        }
        Err(e) => return json_response(StatusCode::INTERNAL_SERVER_ERROR, json!({ "error": e }), None),
    };
    let token = new_token();
    if let Err(e) = state.store.create_session(&token, user.id).await {
        return json_response(StatusCode::INTERNAL_SERVER_ERROR, json!({ "error": e }), None);
    }
    json_response(
        StatusCode::OK,
        json!({ "user": { "id": user.id, "username": user.username } }),
        Some(session_cookie(&token, &headers)),
    )
}

async fn login_api(
    State(state): State<SpawnProxy>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> Response {
    let username = body.get("username").and_then(|v| v.as_str()).unwrap_or("").trim().to_string();
    let password = body.get("password").and_then(|v| v.as_str()).unwrap_or("");
    if username.is_empty() || password.is_empty() {
        return json_response(StatusCode::BAD_REQUEST, json!({ "error": "missing_fields" }), None);
    }
    let user = match state.store.find_user_by_name(&username).await {
        Ok(Some(u)) => u,
        Ok(None) => {
            return json_response(
                StatusCode::UNAUTHORIZED,
                json!({ "error": "wrong_username_or_password" }),
                None,
            )
        }
        Err(e) => return json_response(StatusCode::INTERNAL_SERVER_ERROR, json!({ "error": e }), None),
    };
    if !verify_password(password, &user.pass_hash) {
        return json_response(
            StatusCode::UNAUTHORIZED,
            json!({ "error": "wrong_username_or_password" }),
            None,
        );
    }
    let token = new_token();
    if let Err(e) = state.store.create_session(&token, user.id).await {
        return json_response(StatusCode::INTERNAL_SERVER_ERROR, json!({ "error": e }), None);
    }
    json_response(
        StatusCode::OK,
        json!({ "user": { "id": user.id, "username": user.username } }),
        Some(session_cookie(&token, &headers)),
    )
}

async fn logout_api(State(state): State<SpawnProxy>, headers: HeaderMap) -> Response {
    if let Some(token) = cookie_token(&headers) {
        let _ = state.store.delete_session(&token).await;
    }
    json_response(StatusCode::OK, json!({ "ok": true }), Some(clear_cookie(&headers)))
}

async fn me_api(State(state): State<SpawnProxy>, headers: HeaderMap) -> Response {
    match current_user(&state, &headers).await {
        Some(u) => json_response(
            StatusCode::OK,
            json!({ "user": { "id": u.id, "username": u.username } }),
            None,
        ),
        None => json_response(StatusCode::OK, json!({ "user": null }), None),
    }
}

async fn games_list_api(State(state): State<SpawnProxy>) -> Response {
    match state.store.list_games().await {
        Ok(games) => {
            let items: Vec<Value> = games
                .into_iter()
                .map(|g| {
                    json!({
                        "slug": g.slug,
                        "title": g.title,
                        "description": g.description,
                        "author": g.author,
                        "created_at": g.created_at,
                        "play": format!("/play/{}", g.slug)
                    })
                })
                .collect();
            json_response(StatusCode::OK, json!({ "games": items }), None)
        }
        Err(e) => json_response(StatusCode::INTERNAL_SERVER_ERROR, json!({ "error": e }), None),
    }
}

fn slugify(title: &str) -> String {
    let mut slug = String::new();
    let mut last_dash = false;
    for c in title.chars() {
        if c.is_ascii_alphanumeric() {
            slug.push(c.to_ascii_lowercase());
            last_dash = false;
        } else if !last_dash && !slug.is_empty() {
            slug.push('-');
            last_dash = true;
        }
    }
    let trimmed = slug.trim_matches('-').to_string();
    let base: String = trimmed.chars().take(40).collect();
    if base.is_empty() { "game".to_string() } else { base }
}

async fn games_create_api(
    State(state): State<SpawnProxy>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> Response {
    let Some(user) = current_user(&state, &headers).await else {
        return json_response(
            StatusCode::UNAUTHORIZED,
            json!({ "error": "please_log_in_first" }),
            None,
        );
    };
    let title = body.get("title").and_then(|v| v.as_str()).unwrap_or("").trim().to_string();
    let description = body.get("description").and_then(|v| v.as_str()).unwrap_or("").trim().to_string();
    let html = body.get("html").and_then(|v| v.as_str()).unwrap_or("").to_string();
    if title.is_empty() || title.len() > 60 {
        return bad_request("bad_title");
    }
    if description.len() > 300 {
        return bad_request("bad_description");
    }
    if html.trim().len() < 20 || html.len() > 500_000 {
        return bad_request("bad_game_code");
    }
    let base = slugify(&title);
    let suffix = new_token();
    let mut last_err = String::new();
    for attempt in 0..3 {
        let slug = if attempt == 0 {
            format!("{}-{}", base, &suffix[..6])
        } else {
            format!("{}-{}", base, &new_token()[..8])
        };
        match state
            .store
            .create_game(user.id, &user.username, &slug, &title, &description, &html)
            .await
        {
            Ok(game) => {
                return json_response(
                    StatusCode::OK,
                    json!({ "game": {
                        "slug": game.slug,
                        "title": game.title,
                        "description": game.description,
                        "author": game.author,
                        "play": format!("/play/{}", game.slug)
                    }}),
                    None,
                )
            }
            Err(e) if e == "slug_taken" => {
                last_err = e;
                continue;
            }
            Err(e) => {
                return json_response(StatusCode::INTERNAL_SERVER_ERROR, json!({ "error": e }), None)
            }
        }
    }
    json_response(
        StatusCode::INTERNAL_SERVER_ERROR,
        json!({ "error": if last_err.is_empty() { "could_not_create_game".to_string() } else { last_err } }),
        None,
    )
}

async fn play_handler(State(state): State<SpawnProxy>, Path(slug): Path<String>) -> Response {
    match state.store.get_game(&slug).await {
        Ok(Some(game)) => Response::builder()
            .status(StatusCode::OK)
            .header("content-type", "text/html; charset=utf-8")
            .header("content-length", game.html.len())
            .header("cache-control", "no-store")
            .header(
                "content-security-policy",
                "sandbox allow-scripts allow-forms allow-modals allow-pointer-lock allow-popups allow-downloads allow-presentation",
            )
            .body(Body::from(game.html))
            .unwrap(),
        Ok(None) => Response::builder()
            .status(StatusCode::NOT_FOUND)
            .header("content-type", "text/html; charset=utf-8")
            .body(Body::from(
                "<!doctype html><body style=\"font-family:sans-serif;padding:24px\"><h1>Game not found</h1><p><a href=\"/hub\">Back to the hub</a></p></body>",
            ))
            .unwrap(),
        Err(e) => Response::builder()
            .status(StatusCode::INTERNAL_SERVER_ERROR)
            .header("content-type", "text/plain; charset=utf-8")
            .body(Body::from(format!("Could not load game: {}", e)))
            .unwrap(),
    }
}

async fn proxy_handler(
    State(state): State<SpawnProxy>,
    mut req: axum::extract::Request,
) -> Result<Response, (StatusCode, String)> {
    let method = req.method().clone();
    // Keep the query string: /_next/image?url=... and /api/share/card-word?link=... need it.
    let path = req
        .uri()
        .path_and_query()
        .map(|pq| pq.as_str().to_string())
        .unwrap_or_else(|| "/".to_string());
    let headers = req.headers().clone();

    // Tunnel WebSocket upgrades to the matching Spawn host.
    let is_ws = headers
        .get("upgrade")
        .and_then(|v| v.to_str().ok())
        .map(|v| v.eq_ignore_ascii_case("websocket"))
        .unwrap_or(false);
    if is_ws {
        if let Some(on_upgrade) = req.extensions_mut().remove::<OnUpgrade>() {
            let (host, ws_path) = ws_upstream(&path);
            let headers = headers.clone();
            let state = state.clone();
            tokio::spawn(async move {
                let _ = state;
                match on_upgrade.await {
                    Ok(upgraded) => tunnel_websocket(upgraded, host, ws_path, headers).await,
                    Err(_) => {}
                }
            });
            return Ok(Response::builder()
                .status(StatusCode::SWITCHING_PROTOCOLS)
                .header("upgrade", "websocket")
                .header("connection", "Upgrade")
                .body(Body::empty())
                .unwrap());
        }
    }

    let body = axum::body::to_bytes(req.into_body(), 32 * 1024 * 1024)
        .await
        .map_err(|e| (StatusCode::BAD_REQUEST, e.to_string()))?;
    if path.starts_with("/__wall") {
        let wall_path = path.strip_prefix("/__wall").unwrap_or("/");
        let url = format!("https://wall.spawn.co{}", wall_path);
        match state.client.get(&url).send().await {
            Ok(resp) => {
                let status = resp.status();
                let body = resp.bytes().await.map_err(|e| (StatusCode::BAD_GATEWAY, e.to_string()))?;
                Ok(Response::builder()
                    .status(status)
                    .header("content-type", "text/html; charset=utf-8")
                    .body(Body::from(body))
                    .unwrap())
            }
            Err(e) => Err((StatusCode::BAD_GATEWAY, e.to_string())),
        }
    } else if path.starts_with("/__h/") {
        let rest = path.strip_prefix("/__h/").unwrap_or("/");
        let slash_pos = rest.find('/').unwrap_or(rest.len());
        let host = &rest[..slash_pos];
        let sub_path = if slash_pos < rest.len() { &rest[slash_pos..] } else { "/" };
        let url = format!("https://{}{}", host, sub_path);
        match state.client.get(&url).send().await {
            Ok(resp) => {
                let status = resp.status();
                let ct = resp.headers().get("content-type").and_then(|v| v.to_str().ok()).unwrap_or("application/octet-stream").to_string();
                let body = resp.bytes().await.map_err(|e| (StatusCode::BAD_GATEWAY, e.to_string()))?;
                Ok(Response::builder()
                    .status(status)
                    .header("content-type", ct)
                    .body(Body::from(body))
                    .unwrap())
            }
            Err(e) => Err((StatusCode::BAD_GATEWAY, e.to_string())),
        }
    } else {
        state
            .fetch(&method, &path, &headers, body)
            .await
            .map_err(|e| (StatusCode::BAD_GATEWAY, e))
    }
}

#[tokio::main]
async fn main() {
    let client = HttpClient::builder()
        .timeout(Duration::from_secs(30))
        // Hand redirects (sign-in, OAuth) to the browser so it follows them.
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap();

    let data_file = std::env::var("DATA_FILE")
        .map(PathBuf::from)
        .unwrap_or_else(|_| PathBuf::from("spawn-data.json"));
    let store = Store::new(std::env::var("DATABASE_URL").ok(), data_file).await;

    let proxy = SpawnProxy { client, store };

    let app = Router::new()
        .route("/healthz", get(health_handler))
        .route("/hub", get(hub_handler))
        .route("/hub/", get(hub_handler))
        .route("/studio", get(studio_handler))
        .route("/studio/", get(studio_handler))
        .route("/play/{slug}", get(play_handler))
        .route("/api/account/signup", post(signup_api))
        .route("/api/account/login", post(login_api))
        .route("/api/account/logout", post(logout_api))
        .route("/api/account/me", get(me_api))
        .route("/api/games", get(games_list_api))
        .route("/api/games", post(games_create_api))
        .route("/", any(proxy_handler))
        .fallback(any(proxy_handler))
        .with_state(proxy);

    let port: u16 = std::env::var("PORT")
        .ok()
        .and_then(|p| p.parse().ok())
        .unwrap_or(3000);
    let addr = format!("0.0.0.0:{}", port);
    let listener = tokio::net::TcpListener::bind(&addr).await.unwrap();
    println!("spawn-rust listening on http://{}", addr);
    axum::serve(listener, app).await.unwrap();
}
