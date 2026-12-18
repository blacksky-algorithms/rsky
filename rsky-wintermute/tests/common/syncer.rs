//! A fake syncer that serves `getStatus` over HTTP and the stream over a websocket on one port.

use futures::{SinkExt, StreamExt};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::tungstenite::handshake::server::{Request, Response};

const PROTOCOL: &str = "sec-websocket-protocol";

#[derive(Clone)]
pub struct Script {
    /// The status code and body of every `getStatus` response.
    pub status: (u16, String),
    /// The frames sent to each subscriber, or `None` to refuse the stream.
    pub frames: Option<Vec<String>>,
    /// Whether the stream closes after its frames instead of staying open and silent.
    pub closes: bool,
    /// Whether a stream request is dropped without a response.
    pub hangs_up: bool,
    /// The archive that `getStatus` names from the second request on.
    pub moved: Option<String>,
}

impl Script {
    /// A syncer that serves `frames` from `archive` and then closes.
    pub fn of(archive: &str, frames: Vec<String>) -> Self {
        Self {
            status: (200, format!("{{\"archiveId\":\"{archive}\"}}")),
            frames: Some(frames),
            closes: true,
            hangs_up: false,
            moved: None,
        }
    }
}

pub struct Syncer {
    /// Its `http://` address, usable as the `host` part of `did@host`.
    pub host: String,
    asked: Arc<Mutex<Vec<String>>>,
    task: tokio::task::JoinHandle<()>,
}

impl Syncer {
    pub async fn start(script: Script) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let host = format!("http://127.0.0.1:{}", listener.local_addr().unwrap().port());
        let asked = Arc::new(Mutex::new(Vec::new()));
        let heads = Arc::clone(&asked);
        let task = tokio::spawn(async move {
            while let Ok((tcp, _)) = listener.accept().await {
                tokio::spawn(answer(tcp, script.clone(), Arc::clone(&heads)));
            }
        });
        Self { host, asked, task }
    }

    /// The head of every request so far, in the order they came.
    pub fn asked(&self) -> Vec<String> {
        self.asked.lock().unwrap().clone()
    }
}

impl Drop for Syncer {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// The value of the header `name` in the head of a request.
pub fn header(head: &str, name: &str) -> Option<String> {
    head.lines().find_map(|line| {
        let (key, value) = line.split_once(':')?;
        key.eq_ignore_ascii_case(name)
            .then(|| value.trim().to_owned())
    })
}

/// Peeks at the head of the incoming request without consuming it.
async fn head(tcp: &TcpStream) -> Option<String> {
    let mut buffer = vec![0; 16384];
    loop {
        let read = tcp.peek(&mut buffer).await.ok().filter(|read| *read > 0)?;
        let text = String::from_utf8_lossy(&buffer[..read]);
        if let Some(end) = text.find("\r\n\r\n") {
            return Some(text[..end + 4].to_owned());
        }
        tokio::time::sleep(Duration::from_millis(1)).await;
    }
}

async fn answer(mut tcp: TcpStream, script: Script, asked: Arc<Mutex<Vec<String>>>) {
    let Some(head) = head(&tcp).await else {
        return;
    };
    let is_status = head.contains("getStatus");
    let again = {
        let mut asked = asked.lock().unwrap();
        asked.push(head.clone());
        asked
            .iter()
            .filter(|head| head.contains("getStatus"))
            .count()
            > 1
    };
    if script.hangs_up && !is_status {
        return;
    }
    let Some(frames) = script.frames.filter(|_| !is_status) else {
        let (code, body) = if let Some(archive) = script.moved.filter(|_| is_status && again) {
            (200, format!("{{\"archiveId\":\"{archive}\"}}"))
        } else if is_status {
            script.status
        } else {
            (401, "{\"error\":\"AuthenticationRequired\"}".to_owned())
        };
        let mut read = vec![0; head.len()];
        let answer = format!(
            "HTTP/1.1 {code} Answer\r\ncontent-type: application/json\r\n\
             content-length: {}\r\nconnection: close\r\n\r\n{body}",
            body.len()
        );
        if tcp.read_exact(&mut read).await.is_ok() {
            drop(tcp.write_all(answer.as_bytes()).await);
        }
        return;
    };
    let agree = |request: &Request, mut response: Response| {
        if let Some(protocol) = request.headers().get(PROTOCOL) {
            response.headers_mut().insert(PROTOCOL, protocol.clone());
        }
        Ok(response)
    };
    let Ok(mut stream) = tokio_tungstenite::accept_hdr_async(tcp, agree).await else {
        return;
    };
    for frame in frames {
        if stream.send(Message::Text(frame)).await.is_err() {
            return;
        }
    }
    if script.closes {
        drop(stream.close(None).await);
    }
    while stream.next().await.is_some() {}
}
