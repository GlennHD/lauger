//! A stand-in for Elasticsearch, for tests.

use crate::Elastic;
use serde_json::Value;
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

/// `answer` gets the path and body of each request, and returns a status and a
/// reply. The body is an array if there are several lines, or none.
pub async fn fake<F>(answer: F) -> Elastic
where
    F: Fn(&str, &Value) -> (u16, Value) + Send + Sync + 'static,
{
    fake_with_auth(move |_, path, body| answer(path, body)).await
}

/// The same, but `answer` gets the Authorization header first.
pub async fn fake_with_auth<F>(answer: F) -> Elastic
where
    F: Fn(&str, &str, &Value) -> (u16, Value) + Send + Sync + 'static,
{
    fake_text(move |auth, path, body| {
        // _msearch sends one JSON value per line
        let mut lines: Vec<Value> = body.lines().map(|line| serde_json::from_str(line).unwrap_or_default()).collect();
        answer(auth, path, &if lines.len() == 1 { lines.remove(0) } else { lines.into() })
    })
    .await
}

/// The same, with the body as text.
pub async fn fake_text<F>(answer: F) -> Elastic
where
    F: Fn(&str, &str, &str) -> (u16, Value) + Send + Sync + 'static,
{
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let answer = Arc::new(answer);
    tokio::spawn(async move {
        loop {
            let (mut socket, _) = listener.accept().await.unwrap();
            let answer = answer.clone();
            tokio::spawn(async move {
                let mut data = Vec::new();
                let (head, body_start, length) = loop {
                    let mut buffer = [0; 4096];
                    let n = socket.read(&mut buffer).await.unwrap();
                    if n == 0 {
                        return;
                    }
                    data.extend_from_slice(&buffer[..n]);
                    if let Some(end) = data.windows(4).position(|w| w == b"\r\n\r\n") {
                        let head = String::from_utf8(data[..end].to_vec()).unwrap();
                        let length = head
                            .lines()
                            .find_map(|line| {
                                line.to_lowercase().strip_prefix("content-length:").map(|n| n.trim().parse().unwrap())
                            })
                            .unwrap_or(0);
                        break (head, end + 4, length);
                    }
                };
                while data.len() < body_start + length {
                    let mut buffer = [0; 4096];
                    let n = socket.read(&mut buffer).await.unwrap();
                    data.extend_from_slice(&buffer[..n]);
                }
                let body = String::from_utf8_lossy(&data[body_start..]);
                let path = head.split(' ').nth(1).unwrap();
                let mut headers = head.lines().filter_map(|line| line.split_once(": "));
                let auth = headers.find(|(name, _)| name.eq_ignore_ascii_case("authorization")).map(|(_, value)| value);
                let (status, reply) = answer(auth.unwrap_or_default(), path, &body);
                let reply = reply.to_string();
                let text = format!(
                    "HTTP/1.1 {status} X\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{reply}",
                    reply.len()
                );
                socket.write_all(text.as_bytes()).await.unwrap();
            });
        }
    });
    Elastic::new(
        reqwest::Client::new(),
        &url,
        "test".into(),
        std::time::Duration::from_millis(1),
        crate::queue::Queue::start(4, 4),
    )
}
