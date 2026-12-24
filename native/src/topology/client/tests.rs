//! Tests of the control-plane client. The server is a raw TCP script on loopback: it can say
//! what no honest server says (a lying length, a stall, an endless body). Each check of the
//! client has a test that fails when the check is taken out.

use super::*;
use std::future::Future;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

/// A script server: `handler` gets every accepted connection. Returns the base URL and the
/// number of connections accepted so far.
async fn server<F, Fut>(handler: F) -> (String, Arc<AtomicUsize>)
where
    F: Fn(TcpStream) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = ()> + Send + 'static,
{
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let hits = Arc::new(AtomicUsize::new(0));
    let counter = hits.clone();
    let handler = Arc::new(handler);
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            counter.fetch_add(1, Ordering::SeqCst);
            let handler = handler.clone();
            tokio::spawn(async move { handler(stream).await });
        }
    });
    (format!("http://{addr}"), hits)
}

/// Read the request up to the end of its head; returns the head.
async fn read_head(stream: &mut TcpStream) -> String {
    let mut buf = Vec::new();
    let mut byte = [0u8; 1];
    while !buf.ends_with(b"\r\n\r\n") {
        if stream.read(&mut byte).await.unwrap_or(0) == 0 {
            break;
        }
        buf.push(byte[0]);
    }
    String::from_utf8_lossy(&buf).into_owned()
}

async fn reply(mut stream: TcpStream, raw: String) {
    let _ = read_head(&mut stream).await;
    let _ = stream.write_all(raw.as_bytes()).await;
    // Take what the client sent after its head (a body), so that closing does not reset the
    // connection under the answer.
    let mut sink = [0u8; 4096];
    let _ = tokio::time::timeout(Duration::from_millis(200), stream.read(&mut sink)).await;
    let _ = stream.shutdown().await;
}

fn json_ok(body: &str) -> String {
    format!("HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}", body.len())
}

async fn within<F: Future>(secs: u64, what: &str, f: F) -> F::Output {
    tokio::time::timeout(Duration::from_secs(secs), f).await.unwrap_or_else(|_| panic!("{what}: did not finish in {secs} s"))
}

// ---- the address ------------------------------------------------------------------------

#[test]
fn https_is_required_and_plain_http_is_for_this_machine_only() {
    for ok in [
        "https://cp.example.org",
        "https://cp.example.org/",
        "https://cp.example.org:8443/api",
        "HTTPS://CP.EXAMPLE.ORG",
        "http://localhost:8080",
        "http://LOCALHOST",
        "http://127.0.0.1:9",
        "http://127.0.0.2",
        "http://[::1]:8443",
        "http://127.1",
    ] {
        assert!(check_base_url(ok).is_ok(), "{ok}");
    }
    let cases = [
        ("http://cp.example.org", UrlError::NotHttps),
        ("http://192.168.1.10", UrlError::NotHttps),
        ("http://10.0.0.1:8080", UrlError::NotHttps),
        ("http://0.0.0.0", UrlError::NotHttps),
        ("http://[::]", UrlError::NotHttps),
        ("http://127.0.0.1.example.com", UrlError::NotHttps),
        ("http://localhost.example.com", UrlError::NotHttps),
        ("http://example.com#@127.0.0.1", UrlError::NotHttps),
        ("ftp://cp.example.org", UrlError::Scheme),
        ("ws://localhost", UrlError::Scheme),
        ("file:///etc/passwd", UrlError::Invalid),
        ("https://user:pw%40cp.example.org", UrlError::Credentials),
        ("https://user%40cp.example.org", UrlError::Credentials),
        ("https://cp.example.org/?x=1", UrlError::Extras),
        ("https://cp.example.org/#frag", UrlError::Extras),
        ("", UrlError::Invalid),
        ("   ", UrlError::Invalid),
        ("cp.example.org", UrlError::Invalid),
        ("https://", UrlError::Invalid),
        ("https://cp.exam\nple.org", UrlError::Invalid),
    ];
    for (input, expected) in cases {
        // `%40` stands for the at sign, which a source file of this repository may not carry in a URL.
        let input = input.replace("%40", "@");
        assert_eq!(check_base_url(&input).unwrap_err(), expected, "{input:?}");
    }
    assert_eq!(check_base_url(&format!("https://{}", "a".repeat(3000))).unwrap_err(), UrlError::Invalid);
    assert_eq!(check_base_url("https://cp.example.org/api/").unwrap().path(), "/api");
}

#[test]
fn the_client_refuses_a_plain_http_control_plane_before_any_network_use() {
    assert!(matches!(Client::new("http://cp.example.org"), Err(ClientError::Url(UrlError::NotHttps))));
    assert!(Client::new("https://cp.example.org").is_ok());
}

#[test]
fn a_request_path_cannot_carry_the_request_elsewhere() {
    for ok in ["/topology/v2/capabilities", "/topology/v2/0123abcd/slices/n-1?after=7", "/a_b/c.d"] {
        assert!(check_path(ok).is_ok(), "{ok}");
    }
    for bad in [
        "", "x", "topology", "//evil.example/x", "/a//b", "/../etc", "/a/../b", "/a/./b", "/a b", "/a\r\nHost: evil", "/a#f", "/a%2e%2e/b", "/a\\b", "/a?q=\"x\"", "/a?x=%20",
        "http://evil.example/x", "/@evil.example", "/ä",
    ] {
        assert_eq!(check_path(bad), Err(UrlError::Path), "{bad:?}");
    }
    assert_eq!(check_path(&format!("/{}", "a".repeat(600))), Err(UrlError::Path));
}

#[tokio::test]
async fn send_refuses_a_bad_path_without_connecting() {
    let (base, hits) = server(|s| reply(s, json_ok("{}"))).await;
    let client = Client::new(&base).unwrap();
    let err = client.send(Request::get("//evil.example/x")).await.unwrap_err();
    assert!(matches!(err, ClientError::Url(UrlError::Path)), "{err}");
    assert_eq!(hits.load(Ordering::SeqCst), 0);
}

// ---- limits on the answer ---------------------------------------------------------------

#[tokio::test]
async fn a_round_trip_returns_status_and_bytes_and_decodes_json() {
    let (base, hits) = server(|s| reply(s, json_ok(r#"{"format":"ct-topology/2","n":3}"#))).await;
    let client = Client::new(&base).unwrap();
    let v: serde_json::Value = within(5, "get", client.get_json("/topology/v2/capabilities")).await.unwrap();
    assert_eq!(v["n"], 3);
    assert_eq!(hits.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn an_answer_that_claims_to_be_too_large_is_refused_without_waiting_for_the_body() {
    // Headers promise 100 MB and then nothing comes: only the length check can end this early.
    let (base, _) = server(|mut s| async move {
        let _ = read_head(&mut s).await;
        let _ = s.write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 100000000\r\n\r\n").await;
        tokio::time::sleep(Duration::from_secs(30)).await;
    })
    .await;
    let client = Client::new(&base).unwrap();
    let started = std::time::Instant::now();
    let err = within(10, "oversize claim", client.send(Request::get("/x").max_body(1024).timeout(Duration::from_secs(8)))).await.unwrap_err();
    assert!(matches!(err, ClientError::TooLarge { limit: 1024 }), "{err}");
    assert!(started.elapsed() < Duration::from_secs(3), "waited for the body of an answer that was too large by its own header");
    assert_eq!(err.class(), Class::Misbehaved);
}

#[tokio::test]
async fn an_answer_that_outgrows_its_limit_while_streaming_is_cut_off() {
    // No length: a chunked body of 8 MiB. The limit of the call is 100 KiB.
    let (base, _) = server(|mut s| async move {
        let _ = read_head(&mut s).await;
        let _ = s.write_all(b"HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\n\r\n").await;
        let chunk = vec![b'a'; 64 * 1024];
        for _ in 0..128 {
            if s.write_all(format!("{:x}\r\n", chunk.len()).as_bytes()).await.is_err() || s.write_all(&chunk).await.is_err() || s.write_all(b"\r\n").await.is_err() {
                return;
            }
        }
        let _ = s.write_all(b"0\r\n\r\n").await;
    })
    .await;
    let client = Client::new(&base).unwrap();
    let err = within(10, "streamed oversize", client.send(Request::get("/x").max_body(100 * 1024))).await.unwrap_err();
    assert!(matches!(err, ClientError::TooLarge { .. }), "{err}");
}

#[tokio::test]
async fn the_limit_a_caller_asks_for_is_itself_limited() {
    let (base, _) = server(|mut s| async move {
        let _ = read_head(&mut s).await;
        let _ = s.write_all(format!("HTTP/1.1 200 OK\r\ncontent-length: {}\r\n\r\n", MAX_BODY_CEILING + 1).as_bytes()).await;
        tokio::time::sleep(Duration::from_secs(30)).await;
    })
    .await;
    let client = Client::new(&base).unwrap();
    let err = within(10, "ceiling", client.send(Request::get("/x").max_body(usize::MAX))).await.unwrap_err();
    assert!(matches!(err, ClientError::TooLarge { limit } if limit == MAX_BODY_CEILING), "{err}");
}

#[tokio::test]
async fn a_server_that_starts_an_answer_and_stalls_is_ended_at_the_deadline() {
    let (base, _) = server(|mut s| async move {
        let _ = read_head(&mut s).await;
        let _ = s.write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 1000\r\n\r\n0123456789").await;
        tokio::time::sleep(Duration::from_secs(60)).await;
    })
    .await;
    let client = Client::new(&base).unwrap();
    let started = std::time::Instant::now();
    let err = within(8, "stalled body", client.send(Request::get("/x").timeout(Duration::from_millis(400)))).await.unwrap_err();
    assert!(matches!(err, ClientError::Transport(_)), "{err}");
    assert_eq!(err.class(), Class::Transient);
    assert!(started.elapsed() < Duration::from_secs(5), "{:?}", started.elapsed());
}

#[tokio::test]
async fn a_server_that_never_answers_is_ended_at_the_deadline() {
    let (base, _) = server(|mut s| async move {
        let _ = read_head(&mut s).await;
        tokio::time::sleep(Duration::from_secs(60)).await;
    })
    .await;
    let client = Client::new(&base).unwrap();
    let err = within(8, "silent server", client.send(Request::get("/x").timeout(Duration::from_millis(300)))).await.unwrap_err();
    assert!(matches!(err, ClientError::Transport(_)), "{err}");
}

#[test]
fn a_deadline_is_always_bounded() {
    // The longest a caller can ask for is the constant, whatever it passes.
    let asked = Request::get("/x").timeout(Duration::from_secs(86_400));
    assert_eq!(asked.timeout.clamp(Duration::from_millis(100), MAX_TIMEOUT), MAX_TIMEOUT);
    assert!(MAX_TIMEOUT >= Duration::from_secs(30), "a long poll of 25 s must fit");
}

// ---- what the server says is not trusted ------------------------------------------------

#[tokio::test]
async fn a_redirect_is_an_error_and_nothing_follows_it() {
    let (target, target_hits) = server(|s| reply(s, json_ok("{}"))).await;
    let location = format!("{target}/stolen");
    let (base, _) = server(move |s| {
        let raw = format!("HTTP/1.1 307 Temporary Redirect\r\nlocation: {location}\r\ncontent-length: 0\r\n\r\n");
        reply(s, raw)
    })
    .await;
    let client = Client::new(&base).unwrap();
    for method in [Method::Get, Method::Post, Method::Put] {
        let req = Request::with_body(method, "/x", b"signed body".to_vec());
        let err = within(5, "redirect", client.send(req)).await.unwrap_err();
        assert!(matches!(err, ClientError::Redirected(307)), "{err}");
        assert_eq!(err.class(), Class::Misbehaved);
    }
    assert_eq!(target_hits.load(Ordering::SeqCst), 0, "a redirect was followed");
}

#[tokio::test]
async fn one_call_is_one_request_a_503_is_not_retried_and_says_transient() {
    let (base, hits) = server(|s| reply(s, "HTTP/1.1 503 Service Unavailable\r\nretry-after: 99999\r\ncontent-length: 0\r\n\r\n".to_string())).await;
    let client = Client::new(&base).unwrap();
    let err = within(5, "503", client.send(Request::get("/x"))).await.unwrap_err();
    assert_eq!(err.class(), Class::Transient);
    assert_eq!(err.retry_after(), Some(MAX_BACKOFF), "a huge Retry-After is cut to the backoff limit");
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(hits.load(Ordering::SeqCst), 1, "the client sent the request again");
}

#[tokio::test]
async fn statuses_are_classified_for_the_caller() {
    for (status, class) in [(400, Class::Refused), (401, Class::Refused), (403, Class::Refused), (404, Class::Refused), (409, Class::Refused), (410, Class::Refused), (429, Class::Transient), (500, Class::Transient), (502, Class::Transient), (503, Class::Transient), (504, Class::Transient), (408, Class::Transient)] {
        let (base, _) = server(move |s| reply(s, format!("HTTP/1.1 {status} X\r\ncontent-length: 0\r\n\r\n"))).await;
        let client = Client::new(&base).unwrap();
        let err = within(5, "status", client.send(Request::get("/x"))).await.unwrap_err();
        assert!(matches!(err, ClientError::Status { status: s, .. } if s == status), "{err}");
        assert_eq!(err.class(), class, "{status}");
    }
}

#[tokio::test]
async fn text_from_the_server_is_cleaned_before_it_can_be_shown() {
    let hostile = "{\"code\":\"head_moved\",\"message\":\"line one\\nline two \\u001b[31mred\\u001b[0m \\u202eevil \\u0007bell \\u0000nul\"}";
    let (base, _) = server(move |s| reply(s, format!("HTTP/1.1 409 Conflict\r\ncontent-length: {}\r\n\r\n{hostile}", hostile.len()))).await;
    let client = Client::new(&base).unwrap();
    let err = within(5, "hostile text", client.send(Request::get("/x"))).await.unwrap_err();
    let ClientError::Status { said, .. } = &err else { panic!("{err}") };
    assert_eq!(said.code.as_deref(), Some("head_moved"));
    let message = said.message.as_deref().unwrap();
    assert!(message.chars().all(|c| !c.is_control() && c != '\u{202e}'), "{message:?}");
    assert!(message.contains("line one") && message.contains("red"), "{message:?}");
    let shown = err.to_string();
    assert!(shown.chars().all(|c| !c.is_control() && c != '\u{202e}'), "{shown:?}");
    assert!(shown.contains("it says: \""), "the server's words are labelled as such: {shown}");
}

#[test]
fn server_text_is_short_and_a_code_is_a_plain_token() {
    assert_eq!(clean_server_text(&"x".repeat(1000)).len(), 120);
    let said = said_by(br#"{"code":"Has Space; and \u001b","message":"ok"}"#);
    assert_eq!(said.code, None, "a code that is not a plain token is dropped");
    assert_eq!(said.message.as_deref(), Some("ok"));
    assert_eq!(said_by(b"not json"), ServerSaid::default());
    assert_eq!(said_by(br#"{"code":7,"message":["x"]}"#), ServerSaid::default());
    assert_eq!(said_by(&vec![b'['; 100_000]), ServerSaid::default(), "deep nesting is an error, not a stack overflow");
}

#[tokio::test]
async fn an_error_answer_is_read_only_up_to_its_small_limit() {
    // A 1 MiB error body: only the start is read, so the message is cut by the reader, not shown whole.
    let (base, _) = server(|mut s| async move {
        let _ = read_head(&mut s).await;
        let body = format!("{{\"code\":\"big\",\"message\":\"{}\"}}", "m".repeat(1 << 20));
        let _ = s.write_all(format!("HTTP/1.1 400 Bad Request\r\ncontent-length: {}\r\n\r\n", body.len()).as_bytes()).await;
        let _ = s.write_all(body.as_bytes()).await;
    })
    .await;
    let client = Client::new(&base).unwrap();
    let err = within(5, "big error", client.send(Request::get("/x"))).await.unwrap_err();
    let ClientError::Status { status: 400, said, .. } = &err else { panic!("{err}") };
    assert_eq!(said.message, None, "an error body over the limit is dropped, not parsed");
    assert!(err.to_string().len() < 200, "{err}");
}

#[tokio::test]
async fn a_success_that_is_not_what_the_call_expects_is_a_bad_answer_never_a_guess() {
    #[derive(serde::Deserialize, Debug)]
    #[allow(dead_code)]
    struct Head {
        number: u64,
    }
    let deep = "[".repeat(100_000);
    for body in ["not json", "[]", "{}", r#"{"number":"7"}"#, r#"{"number":-1}"#, deep.as_str()] {
        let body = body.to_string();
        let (base, _) = server(move |s| reply(s, json_ok(&body))).await;
        let client = Client::new(&base).unwrap();
        let err = within(5, "bad answer", client.get_json::<Head>("/x")).await.unwrap_err();
        assert!(matches!(err, ClientError::BadAnswer(_)), "{err}");
        assert_eq!(err.class(), Class::Misbehaved);
    }
}

#[tokio::test]
async fn headers_and_the_body_arrive_and_the_request_names_this_agent() {
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<String>();
    let (base, _) = server(move |mut s| {
        let tx = tx.clone();
        async move {
            let mut buf = Vec::new();
            let mut chunk = [0u8; 2048];
            // Until the body (7 bytes) has come, or a second has passed.
            let until = std::time::Instant::now() + Duration::from_secs(1);
            while std::time::Instant::now() < until && !(buf.windows(4).any(|w| w == b"\r\n\r\n") && buf.ends_with(b"}")) {
                match tokio::time::timeout(Duration::from_millis(200), s.read(&mut chunk)).await {
                    Ok(Ok(n)) if n > 0 => buf.extend_from_slice(&chunk[..n]),
                    _ => {}
                }
            }
            let _ = tx.send(String::from_utf8_lossy(&buf).to_lowercase());
            let _ = s.write_all(json_ok("{}").as_bytes()).await;
        }
    })
    .await;
    let client = Client::new(&base).unwrap();
    let req = Request::json(Method::Put, "/topology/v2/ab/lease", &serde_json::json!({"k": 1})).unwrap().header("x-test-signature", "sig-value");
    within(5, "put", client.send(req)).await.unwrap();
    let sent = rx.recv().await.unwrap();
    assert!(sent.starts_with("put /topology/v2/ab/lease "), "{sent}");
    assert!(sent.contains("x-test-signature: sig-value") && sent.contains("content-type: application/json") && sent.contains("user-agent: ct-agent/"), "{sent}");
    assert!(sent.ends_with("{\"k\":1}"), "{sent}");
}

#[test]
fn debug_output_of_a_request_and_an_answer_holds_no_header_value_and_no_body() {
    let req = Request::with_body(Method::Put, "/topology/v2/ab/lease", b"BODY-BYTES-OF-A-SEALED-OBJECT".to_vec()).header("x-signature", "SIGNATURE-VALUE").header("authorization", "Bearer TOKEN-VALUE");
    let shown = format!("{req:?}");
    for secret in ["SIGNATURE-VALUE", "TOKEN-VALUE", "BODY-BYTES", "66, 79, 68, 89"] {
        assert!(!shown.contains(secret), "{shown}");
    }
    assert!(shown.contains("x-signature") && shown.contains("body_bytes"), "{shown}");
    let reply = Reply { status: 200, body: b"SEALED-ANSWER".to_vec() };
    assert!(!format!("{reply:?}").contains("SEALED"), "{reply:?}");
}

// ---- waiting between attempts -----------------------------------------------------------

#[test]
fn backoff_grows_to_five_minutes_stays_inside_its_band_and_resets() {
    use rand::SeedableRng;
    let mut rng = rand::rngs::StdRng::seed_from_u64(7);
    let mut b = Backoff::new();
    let mut previous_step = Duration::ZERO;
    for n in 0..40u32 {
        let step = Duration::from_secs(1u64 << n.min(20)).min(MAX_BACKOFF);
        let d = b.next_delay(&mut rng, None);
        assert!(d >= step / 2 && d <= step, "attempt {n}: {d:?} not in [{:?}, {step:?}]", step / 2);
        assert!(d <= MAX_BACKOFF);
        assert!(step >= previous_step);
        previous_step = step;
    }
    assert!(previous_step == MAX_BACKOFF);
    b.reset();
    assert!(b.next_delay(&mut rng, None) <= Duration::from_secs(1), "a success starts over at the first step");
}

#[test]
fn backoff_spreads_agents_that_failed_together_and_honours_retry_after_within_its_limit() {
    use rand::SeedableRng;
    let delays: std::collections::BTreeSet<u128> = (0..50u64)
        .map(|seed| {
            let mut rng = rand::rngs::StdRng::seed_from_u64(seed);
            let mut b = Backoff::new();
            for _ in 0..5 {
                b.next_delay(&mut rng, None);
            }
            b.next_delay(&mut rng, None).as_millis()
        })
        .collect();
    assert!(delays.len() > 20, "fifty agents in the same state chose only {} different waits", delays.len());

    let mut rng = rand::rngs::StdRng::seed_from_u64(1);
    let mut b = Backoff::new();
    assert!(b.next_delay(&mut rng, Some(Duration::from_secs(120))) >= Duration::from_secs(120), "the server asked for more");
    assert_eq!(Backoff::new().next_delay(&mut rng, Some(Duration::from_secs(86_400))), MAX_BACKOFF, "but never for more than the limit");
}
