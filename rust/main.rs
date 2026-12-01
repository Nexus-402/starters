//! A complete Nexus402 creator endpoint for Rust.
//!
//! Set four environment variables, put it behind HTTPS, and publish its URL.
//! `../starters_test.go` builds this kit from an empty directory, exactly as a
//! creator downloads it, and drives it with the gateway's REAL signer.
//!
//! The gateway answers `initialize`, `tools/list` and notifications itself,
//! from the description and input schema you publish; only `tools/call`
//! reaches you, already charged.
//!
//!   PORT                    where to listen (default 8080)
//!   NEXUS_REGISTERED_HOST   the host you published, e.g. mcp.acme.example
//!   NEXUS_CREATOR_KEY       your nx_crt_ key, shown once when you claimed a handle
//!   NEXUS_PUBLIC_KEY        the gateway's Ed25519 key(s), base64, comma-separated
//!                           (GET https://api.nexus402.dev/v1/signing-key lists them)

mod verify;

use http_body_util::{BodyExt, Full};
use hyper::body::{Bytes, Incoming};
use hyper::header::{HeaderMap, HeaderValue, ALLOW, CONTENT_TYPE};
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::{Method, Request, Response, StatusCode};
use hyper_util::rt::{TokioIo, TokioTimer};
use serde_json::{json, Value};
use std::convert::Infallible;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Semaphore;
use tokio::time::{sleep, timeout};
use verify::Endpoint;

/// The gateway's own cap on a request body. Anything larger did not come from it.
const MAX_BODY_BYTES: usize = 10 * 1024 * 1024;

// A stranger can open a connection and send bytes before anything is verified.
// So only this many connections are served at once (the next one waits), and
// each has DEADLINES, which a slow trickle of bytes does not extend. The
// gateway opens at most 64 connections to you and gives a call 120 seconds.
const MAX_CONNECTIONS: usize = 100;
const HEADERS_DEADLINE: Duration = Duration::from_secs(10);
const BODY_DEADLINE: Duration = Duration::from_secs(30);
/// The whole connection, your tool and the answer included.
const CONNECTION_DEADLINE: Duration = Duration::from_secs(180);

/// YOUR TOOLS. `tool` is the last segment of the published name
/// (`acme/text@v2/word_count` arrives as `word_count`).
///
/// Return the status and the bare MCP result. The gateway wraps the result in
/// the JSON-RPC envelope, so your own envelope would nest. `isError: true` is
/// still a CHARGED call: use it only when the caller's input made your tool fail
/// after it did work. When your tool itself fails, return a 5xx; when the
/// request is wrong before any work, a 4xx. Both refund the caller.
fn run_tool(tool: &str, args: &Value) -> (u16, Value) {
    match tool {
        "word_count" => {
            let text = args.get("text").and_then(Value::as_str).unwrap_or("");
            let words = text.split_whitespace().count();
            (200, json!({ "content": [{ "type": "text", "text": words.to_string() }] }))
        }
        _ => (404, json!({ "error": format!("unknown tool {tool}") })),
    }
}

fn required(name: &str) -> String {
    let value = std::env::var(name).unwrap_or_default().trim().to_string();
    if value.is_empty() {
        eprintln!("{name} is not set");
        std::process::exit(1);
    }
    value
}

type Answer = Response<Full<Bytes>>;

fn header<'a>(headers: &'a HeaderMap, name: &str) -> &'a str {
    headers.get(name).and_then(|value| value.to_str().ok()).unwrap_or("")
}

/// The answer to a request that is NOT verified, so it carries no proof.
fn refuse(status: StatusCode, body: &'static str) -> Answer {
    let mut answer = Response::new(Full::from(body));
    *answer.status_mut() = status;
    answer
}

/// The proof goes on EVERY answer to a verified request, errors included.
fn answer(status: u16, proof: &str, body: Option<&Value>) -> Answer {
    let bytes = body.map(|b| b.to_string().into_bytes()).unwrap_or_default();
    Response::builder()
        .status(StatusCode::from_u16(status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR))
        .header(CONTENT_TYPE, "application/json")
        .header("X-Nexus-Proof", proof)
        .body(Full::from(bytes))
        .expect("the proof is ASCII")
}

/// Reads the body into ONE buffer, counting as it goes. It never holds more
/// than the limit, whatever length the request claims and however small the
/// pieces it arrives in.
async fn read_body(mut body: Incoming) -> Result<Vec<u8>, StatusCode> {
    let mut raw_body = Vec::new();
    while let Some(frame) = body.frame().await {
        let frame = frame.map_err(|_| StatusCode::BAD_REQUEST)?;
        if let Some(data) = frame.data_ref() {
            if raw_body.len() + data.len() > MAX_BODY_BYTES {
                return Err(StatusCode::PAYLOAD_TOO_LARGE);
            }
            raw_body.extend_from_slice(data);
        }
    }
    Ok(raw_body)
}

async fn handle(request: Request<Incoming>, endpoints: &[Endpoint]) -> Answer {
    if request.method() != Method::POST {
        let mut not_allowed = refuse(StatusCode::METHOD_NOT_ALLOWED, "");
        not_allowed.headers_mut().insert(ALLOW, HeaderValue::from_static("POST"));
        return not_allowed;
    }
    let (head, body) = request.into_parts();
    let raw_body = match timeout(BODY_DEADLINE, read_body(body)).await {
        Ok(Ok(raw_body)) => raw_body,
        Ok(Err(status)) => return refuse(status, ""),
        Err(_) => return refuse(StatusCode::REQUEST_TIMEOUT, ""),
    };

    let inbound = verify::Request {
        creator_key_header: header(&head.headers, "X-Nexus-Creator-Key"),
        signature_header: header(&head.headers, "X-Nexus-Signature"),
        timestamp_header: header(&head.headers, "X-Nexus-Timestamp"),
        correlation_id: header(&head.headers, "X-Correlation-ID"),
        raw_body: &raw_body,
        method: head.method.as_str(),
        // The request target exactly as sent: path plus query.
        path_with_query: head.uri.path_and_query().map_or("/", |target| target.as_str()),
    };
    let now = SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or(0);
    let mut verdict = Err("no public key".to_string());
    for endpoint in endpoints {
        verdict = endpoint.verify(&inbound, now);
        if verdict.is_ok() {
            break;
        }
    }
    let proof = match verdict {
        Ok(proof) => proof,
        Err(reason) => {
            // No detail in the body: a reason tells a prober how close they are.
            eprintln!("refused: {reason}");
            return refuse(StatusCode::UNAUTHORIZED, "unauthorized");
        }
    };

    // THE HELLO: the signed, empty-body check sent when you publish.
    // Answer with the proof and run nothing.
    if raw_body.is_empty() {
        return answer(200, &proof, None);
    }

    let Ok(call) = serde_json::from_slice::<Value>(&raw_body) else {
        return answer(400, &proof, Some(&json!({ "error": "body is not JSON" })));
    };
    // run_tool may block, so it runs on a thread of its own, never on one that
    // serves connections.
    let ran = tokio::task::spawn_blocking(move || {
        let params = call.get("params").cloned().unwrap_or(Value::Null);
        let name = params.get("name").and_then(Value::as_str).unwrap_or("");
        let tool = name.rsplit('/').next().unwrap_or("");
        let args = params.get("arguments").cloned().unwrap_or_else(|| json!({}));
        run_tool(tool, &args)
    });
    match ran.await {
        Ok((status, result)) => answer(status, &proof, Some(&result)),
        // run_tool panicked: your tool's failure, so the caller is refunded.
        Err(_) => answer(500, &proof, Some(&json!({ "error": "the tool failed" }))),
    }
}

async fn serve(stream: TcpStream, endpoints: Arc<Vec<Endpoint>>) {
    let service = service_fn(|request| async { Ok::<_, Infallible>(handle(request, &endpoints).await) });
    let connection = http1::Builder::new()
        .timer(TokioTimer::new())
        .header_read_timeout(HEADERS_DEADLINE)
        // One request per connection, so an idle one does not keep its place.
        .keep_alive(false)
        .serve_connection(TokioIo::new(stream), service);
    // An error here is the connection itself failing: there is no one to tell.
    let _ = timeout(CONNECTION_DEADLINE, connection).await;
}

#[tokio::main]
async fn main() {
    let port = std::env::var("PORT").unwrap_or_else(|_| "8080".into());
    let registered_host = required("NEXUS_REGISTERED_HOST");
    let creator_key = required("NEXUS_CREATOR_KEY");
    // More than one while the gateway rotates its key: accept any of them.
    let endpoints: Vec<Endpoint> = required("NEXUS_PUBLIC_KEY")
        .split(',')
        .map(|key| Endpoint {
            registered_host: registered_host.clone(),
            creator_key: creator_key.clone(),
            public_key_base64: key.trim().to_string(),
        })
        .collect();
    let endpoints = Arc::new(endpoints);

    let listener = TcpListener::bind(format!("0.0.0.0:{port}")).await.expect("listen");
    println!("listening on :{port} for {registered_host}");

    let places = Arc::new(Semaphore::new(MAX_CONNECTIONS));
    loop {
        // Take a place BEFORE accepting; it is given back when the connection ends.
        let place = Arc::clone(&places).acquire_owned().await.expect("never closed");
        match listener.accept().await {
            Ok((stream, _)) => {
                let endpoints = Arc::clone(&endpoints);
                tokio::spawn(async move {
                    serve(stream, endpoints).await;
                    drop(place);
                });
            }
            Err(error) => {
                // Too many open files, for example: let some close first.
                eprintln!("accept: {error}");
                sleep(Duration::from_millis(100)).await;
            }
        }
    }
}
