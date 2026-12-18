use axum::{
    body::{Body, Bytes},
    extract::State,
    http::header::HeaderValue,
    http::HeaderMap,
    http::Method,
    response::Response,
    routing::{any, get},
    Router,
};
use reqwest::Client as HttpClient;
use std::time::Duration;

const SPAWN_HOST: &str = "www.spawn.co";
const SPAWN_SCHEME: &str = "https";

fn spawn_url(path: &str) -> String {
    format!("{}://{}{}", SPAWN_SCHEME, SPAWN_HOST, path)
}

#[derive(Clone)]
struct SpawnProxy {
    client: HttpClient,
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

        for (name, value) in headers.iter() {
            let name_str = name.as_str().to_lowercase();
            if name_str == "referer" {
                if let Ok(v) = value.to_str() {
                    upstream_referer = Some(map_referer(v));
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
                for (name, value) in resp.headers().iter() {
                    let name_lower = name.as_str().to_lowercase();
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
                        let mut builder = Response::builder()
                            .status(status)
                            .header("content-length", HeaderValue::from(buf.len()));
                        // Add content-type header
                        if let Ok(ct) = content_type.parse::<HeaderValue>() {
                            builder = builder.header("content-type", ct);
                        }
                        for (name, value) in out_headers.iter() {
                            builder = builder.header(name, value);
                        }
                        return builder
                            .body(Body::from(buf))
                            .map_err(|e| e.to_string());
                    }
                    // If not valid UTF-8, fall through to binary handling
                }

                // Binary content: just forward as-is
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

fn map_location(loc: &str) -> String {
    let o = format!("{}://{}", SPAWN_SCHEME, SPAWN_HOST);
    let mut s = loc.to_string();
    s = s.replace("https://www.spawn.co", &o);
    s = s.replace("https://spawn.co", &o);
    s = s.replace("https://wall.spawn.co", &format!("{}//__wall", o));
    s = s.replace("https://play.spawn.co", &format!("{}//__h/play.spawn.co", o));
    s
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

    s
}

async fn health_handler() -> Response {
    Response::builder()
        .status(axum::http::StatusCode::OK)
        .header("content-type", "text/plain; charset=utf-8")
        .body(Body::from("ok"))
        .unwrap()
}

async fn hub_handler() -> Response {
    let html = include_str!("hub.html");
    Response::builder()
        .status(axum::http::StatusCode::OK)
        .header("content-type", "text/html; charset=utf-8")
        .header("content-length", html.len())
        .body(Body::from(html))
        .unwrap()
}

async fn proxy_handler(
    State(state): State<SpawnProxy>,
    req: axum::extract::Request,
) -> Result<Response, (axum::http::StatusCode, String)> {
    let method = req.method().clone();
    // Keep the query string: /_next/image?url=... and /api/share/card-word?link=... need it.
    let path = req
        .uri()
        .path_and_query()
        .map(|pq| pq.as_str().to_string())
        .unwrap_or_else(|| "/".to_string());
    let headers = req.headers().clone();
    let body = axum::body::to_bytes(req.into_body(), 32 * 1024 * 1024)
        .await
        .map_err(|e| (axum::http::StatusCode::BAD_REQUEST, e.to_string()))?;
    if path.starts_with("/__wall") {
        let wall_path = path.strip_prefix("/__wall").unwrap_or("/");
        let url = format!("https://wall.spawn.co{}", wall_path);
        match state.client.get(&url).send().await {
            Ok(resp) => {
                let status = resp.status();
                let body = resp.bytes().await.map_err(|e| (axum::http::StatusCode::BAD_GATEWAY, e.to_string()))?;
                Ok(Response::builder()
                    .status(status)
                    .header("content-type", "text/html; charset=utf-8")
                    .body(Body::from(body))
                    .unwrap())
            }
            Err(e) => Err((axum::http::StatusCode::BAD_GATEWAY, e.to_string())),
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
                let body = resp.bytes().await.map_err(|e| (axum::http::StatusCode::BAD_GATEWAY, e.to_string()))?;
                Ok(Response::builder()
                    .status(status)
                    .header("content-type", ct)
                    .body(Body::from(body))
                    .unwrap())
            }
            Err(e) => Err((axum::http::StatusCode::BAD_GATEWAY, e.to_string())),
        }
    } else {
        state
            .fetch(&method, &path, &headers, body)
            .await
            .map_err(|e| (axum::http::StatusCode::BAD_GATEWAY, e))
    }
}

#[tokio::main]
async fn main() {
    let client = HttpClient::builder()
        .timeout(Duration::from_secs(30))
        .build()
        .unwrap();

    let proxy = SpawnProxy { client };

    let app = Router::new()
        .route("/healthz", get(health_handler))
        .route("/hub", get(hub_handler))
        .route("/hub/", get(hub_handler))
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
