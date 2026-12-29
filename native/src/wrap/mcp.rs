//! MCP over a ct-wrap channel: the tools a channel offers (`ct-agent channel open`) and the
//! connection a member uses to call them (`ct-agent mcp`, `ct-agent channel call`).
//!
//! The service is built in ([`super::policy::BUILTIN_MCP`]): the provider's forwarding engine
//! hands a member's stream to [`serve`] instead of dialling an address, and the member's side
//! opens its stream from inside its own process ([`super::fwd::OpenRequest::Local`]). Neither
//! side opens a port for it, so no other local process can reach the tools or the channel
//! through it. The caller every tool sees ([`CallContext::peer`]) is the holder key of the
//! member's grant, authenticated by the channel's handshake — not anything the member says.
//!
//! On the stream, messages are JSON-RPC 2.0, one per line (the MCP stdio framing). A line
//! longer than [`MAX_MESSAGE`] ends the stream.
//!
//! What a channel offers is fixed and small: `ping` and `chat` (an inert message, rate-limited
//! per member, shown to the provider and never acted on). No tool runs a command, reads a
//! file or reaches a host.

use std::io;
use std::sync::Arc;
use std::time::Duration;

use ct_common::mcp::{CallContext, ToolRegistry};
use serde_json::{json, Value};
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader, DuplexStream, ReadHalf, WriteHalf};
use tokio::sync::{mpsc, Mutex};

use super::fwd::OpenRequest;

/// The name members ask for.
pub const SERVICE: &str = "mcp";
/// The longest message on the stream: the largest tool input ct-common accepts (4 MiB) and its
/// envelope.
pub const MAX_MESSAGE: usize = 4 * 1024 * 1024 + 64 * 1024;
/// Messages one member may send through `chat` per minute.
const CHAT_PER_MINUTE: u32 = 30;
/// How long one request waits for its answer.
const REQUEST_TIMEOUT: Duration = Duration::from_secs(30);
/// The buffer of one in-process stream, each way.
const DUPLEX: usize = 256 * 1024;

/// The tools a channel opened with `ct-agent channel open` offers.
pub fn channel_registry() -> ToolRegistry {
    let mut reg = ct_common::mcp::default_registry();
    ct_common::mcp::register_chat_tool(&mut reg, crate::codec::now_unix, CHAT_PER_MINUTE, 60, |peer, message| {
        let from: String = peer[..8].iter().map(|b| format!("{b:02x}")).collect();
        // The member's own text: escaped, so it cannot forge log lines or drive this terminal.
        eprintln!("ct-agent channel: message from member {from}: {}", crate::events::escape_control(message));
    });
    reg
}

/// Serve the tools of `registry` on a new in-process stream for the member `holder`; the
/// returned end goes to the forwarding engine. The task ends with the stream.
pub fn serve(registry: Arc<ToolRegistry>, holder: [u8; 32]) -> DuplexStream {
    let (ours, theirs) = tokio::io::duplex(DUPLEX);
    tokio::spawn(async move {
        let ctx = CallContext { peer: Some(holder) };
        let (rd, mut wr) = tokio::io::split(ours);
        let mut rd = BufReader::new(rd);
        while let Ok(Some(message)) = read_message(&mut rd, MAX_MESSAGE).await {
            if let Some(mut answer) = registry.dispatch_message(&ctx, &message) {
                answer.push(b'\n');
                if wr.write_all(&answer).await.is_err() {
                    break;
                }
            }
        }
        let _ = wr.shutdown().await;
    });
    theirs
}

/// The next message: one line without its end, skipping empty lines. `None` at the end of the
/// stream; an error for a line longer than `max`.
pub async fn read_message<R: AsyncBufRead + Unpin>(reader: &mut R, max: usize) -> io::Result<Option<Vec<u8>>> {
    loop {
        let mut line = Vec::new();
        let mut limited = (&mut *reader).take(max as u64 + 1);
        let n = limited.read_until(b'\n', &mut line).await?;
        if n == 0 {
            return Ok(None);
        }
        if line.len() > max {
            return Err(io::Error::new(io::ErrorKind::InvalidData, format!("a message longer than {max} bytes")));
        }
        while matches!(line.last(), Some(b'\n' | b'\r')) {
            line.pop();
        }
        if !line.is_empty() {
            return Ok(Some(line));
        }
    }
}


struct Conn {
    rd: BufReader<ReadHalf<DuplexStream>>,
    wr: WriteHalf<DuplexStream>,
}

/// A member's connection to the tools of one channel. Requests go one at a time over one
/// stream, opened on first use and opened again after it failed.
pub struct Peer {
    queue: mpsc::Sender<OpenRequest>,
    conn: Mutex<Option<Conn>>,
    next_id: std::sync::atomic::AtomicU64,
}

impl Peer {
    /// A connection whose streams are opened through `queue` (the entrances' queue of a running
    /// member session).
    pub fn new(queue: mpsc::Sender<OpenRequest>) -> Self {
        Self { queue, conn: Mutex::new(None), next_id: std::sync::atomic::AtomicU64::new(1) }
    }

    /// Send `method` with `params` and return its `result`, or the error the peer answered.
    pub async fn request(&self, method: &str, params: Value) -> Result<Value, String> {
        let mut guard = self.conn.lock().await;
        // One new stream after a broken one; a second failure is the answer.
        for attempt in 0..2 {
            let conn = match guard.as_mut() {
                Some(conn) => conn,
                None => guard.insert(self.open().await?),
            };
            match tokio::time::timeout(REQUEST_TIMEOUT, self.exchange(conn, method, &params)).await {
                Ok(Ok(answer)) => return answer,
                Ok(Err(e)) if attempt == 0 => {
                    eprintln!("ct-agent mcp: the stream to the channel broke ({e}); opening a new one");
                    *guard = None;
                }
                Ok(Err(e)) => {
                    *guard = None;
                    return Err(format!("the channel did not answer: {e}"));
                }
                Err(_) => {
                    *guard = None;
                    return Err(format!("the channel did not answer within {} s", REQUEST_TIMEOUT.as_secs()));
                }
            }
        }
        Err("the channel did not answer".to_string())
    }

    async fn open(&self) -> Result<Conn, String> {
        let (ours, theirs) = tokio::io::duplex(DUPLEX);
        self.queue
            .send(OpenRequest::Local { service: SERVICE.to_string(), stream: theirs })
            .await
            .map_err(|_| "the channel session has ended".to_string())?;
        let (rd, wr) = tokio::io::split(ours);
        let mut conn = Conn { rd: BufReader::new(rd), wr };
        let hello = json!({
            "protocolVersion": ct_common::mcp::MCP_PROTOCOL_VERSIONS[0],
            "capabilities": {},
            "clientInfo": { "name": "ct-agent", "version": env!("CARGO_PKG_VERSION") },
        });
        match tokio::time::timeout(REQUEST_TIMEOUT, self.exchange(&mut conn, "initialize", &hello)).await {
            Ok(Ok(Ok(_))) => {}
            Ok(Ok(Err(e))) => return Err(format!("the channel refused the MCP handshake: {e}")),
            Ok(Err(e)) => return Err(format!("the channel did not open the MCP stream: {e}")),
            Err(_) => return Err("the channel did not open the MCP stream in time (is `ct-agent channel open` running?)".to_string()),
        }
        let note = json!({ "jsonrpc": "2.0", "method": "notifications/initialized" });
        write_line(&mut conn.wr, &note).await.map_err(|e| e.to_string())?;
        Ok(conn)
    }

    /// One request and its response. The outer error is the stream's, the inner one the peer's.
    async fn exchange(&self, conn: &mut Conn, method: &str, params: &Value) -> io::Result<Result<Value, String>> {
        let id = self.next_id.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        write_line(&mut conn.wr, &json!({ "jsonrpc": "2.0", "id": id, "method": method, "params": params })).await?;
        loop {
            let Some(line) = read_message(&mut conn.rd, MAX_MESSAGE).await? else {
                return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "the stream ended"));
            };
            let answer: Value = serde_json::from_slice(&line).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
            // Anything that is not the answer to this request (a notification of the peer) is
            // read past.
            if answer.get("id").and_then(Value::as_u64) != Some(id) {
                continue;
            }
            if let Some(err) = answer.get("error") {
                let code = err.get("code").and_then(Value::as_i64).unwrap_or(0);
                let message = err.get("message").and_then(Value::as_str).unwrap_or("");
                return Ok(Err(format!("{} ({code})", crate::events::escape_control(message))));
            }
            return Ok(Ok(answer.get("result").cloned().unwrap_or(Value::Null)));
        }
    }
}

async fn write_line(wr: &mut WriteHalf<DuplexStream>, value: &Value) -> io::Result<()> {
    let mut bytes = serde_json::to_vec(value).map_err(io::Error::other)?;
    bytes.push(b'\n');
    wr.write_all(&bytes).await?;
    wr.flush().await
}

#[cfg(test)]
mod tests {
    use super::*;

    async fn ask(stream: &mut BufReader<DuplexStream>, request: Value) -> Value {
        let mut line = serde_json::to_vec(&request).unwrap();
        line.push(b'\n');
        stream.get_mut().write_all(&line).await.unwrap();
        let answer = read_message(stream, MAX_MESSAGE).await.unwrap().unwrap();
        serde_json::from_slice(&answer).unwrap()
    }

    #[tokio::test]
    async fn the_channel_serves_ping_and_chat_with_the_members_key_as_caller() {
        let mut stream = BufReader::new(serve(Arc::new(channel_registry()), [7u8; 32]));
        let init = ask(&mut stream, json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18"}})).await;
        assert_eq!(init["result"]["protocolVersion"], "2025-06-18");
        // A notification gets no answer: the next line read is the answer to the list.
        stream.get_mut().write_all(b"{\"jsonrpc\":\"2.0\",\"method\":\"notifications/initialized\"}\n").await.unwrap();
        let list = ask(&mut stream, json!({"jsonrpc":"2.0","id":2,"method":"tools/list"})).await;
        let names: Vec<&str> = list["result"]["tools"].as_array().unwrap().iter().map(|t| t["name"].as_str().unwrap()).collect();
        assert_eq!(names, ["chat", "ping"], "exactly the fixed set");
        for tool in list["result"]["tools"].as_array().unwrap() {
            assert_eq!(tool["inputSchema"]["type"], "object");
        }
        let chat = ask(&mut stream, json!({"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"chat","arguments":{"message":"hi"}}})).await;
        assert_eq!(chat["result"]["ack"], true, "{chat}");
        let bad = ask(&mut stream, json!({"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"chat","arguments":{"text":"hi"}}})).await;
        assert_eq!(bad["error"]["code"], -32602, "{bad}");
    }

    #[tokio::test]
    async fn an_overlong_line_ends_the_stream() {
        let stream = serve(Arc::new(channel_registry()), [7u8; 32]);
        let (rd, mut wr) = tokio::io::split(stream);
        let writer = tokio::spawn(async move {
            let chunk = vec![b'x'; 64 * 1024];
            for _ in 0..(MAX_MESSAGE / chunk.len() + 2) {
                if wr.write_all(&chunk).await.is_err() {
                    return;
                }
            }
        });
        let mut rd = BufReader::new(rd);
        let end = tokio::time::timeout(Duration::from_secs(10), read_message(&mut rd, MAX_MESSAGE)).await.unwrap();
        assert!(matches!(end, Ok(None)), "the server ended the stream without answering: {end:?}");
        writer.abort();
    }

    #[tokio::test]
    async fn read_message_skips_empty_lines_and_refuses_long_ones() {
        let mut r = BufReader::new(&b"\n\r\n{\"a\":1}\r\nrest"[..]);
        assert_eq!(read_message(&mut r, 64).await.unwrap().unwrap(), b"{\"a\":1}");
        assert_eq!(read_message(&mut r, 64).await.unwrap().unwrap(), b"rest");
        assert!(read_message(&mut r, 64).await.unwrap().is_none());
        let mut long = BufReader::new(&b"0123456789\n"[..]);
        assert!(read_message(&mut long, 4).await.is_err());
    }
}
