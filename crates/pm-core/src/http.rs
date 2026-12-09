//! Outbound HTTP shared by every network integration (cloud sync, Duo
//! enrollment and push, breach checks): one client policy and one
//! size-bounded body reader, so they cannot drift apart.
use std::{sync::OnceLock, time::Duration};
use zeroize::Zeroizing;

/// Identifies this application to services that need no other identity.
/// Duo requests replace it per request with the mobile protocol's form.
pub(crate) const USER_AGENT: &str = concat!("password-manager/", env!("CARGO_PKG_VERSION"));

/// The shared client policy: never follow redirects (a redirect could carry a
/// credential-bearing request elsewhere), bound connection setup, and
/// identify the application. HTTPS is required unless the caller opts out for
/// loopback testing, as cloud sync does.
pub(crate) fn client(https_only: bool) -> reqwest::ClientBuilder {
    reqwest::Client::builder()
        .user_agent(USER_AGENT)
        .https_only(https_only)
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(Duration::from_secs(10))
}

/// One connection pool per integration, built on first use. Clients hold no
/// credentials; requests attach their own authorization.
pub(crate) fn pooled(
    pool: &'static OnceLock<reqwest::Client>,
    build: impl FnOnce() -> reqwest::ClientBuilder,
) -> Result<reqwest::Client, reqwest::Error> {
    if let Some(client) = pool.get() {
        return Ok(client.clone());
    }
    let client = build().build()?;
    Ok(pool.get_or_init(|| client).clone())
}

/// Why a response body could not be read in full.
#[derive(Debug)]
pub(crate) enum BodyError {
    /// The connection failed while reading.
    Read(reqwest::Error),
    /// The body (or its declared length) exceeded the caller's limit.
    TooLarge,
    /// No data arrived within the idle limit.
    Idle,
}

/// Reads a whole body of at most `limit` bytes, rejecting a larger declared
/// length before reading. With `idle`, each chunk must arrive within it.
/// Bodies are wiped on drop: Duo responses carry enrollment secrets.
pub(crate) async fn read_limited(
    response: &mut reqwest::Response,
    limit: u64,
    idle: Option<Duration>,
) -> Result<Zeroizing<Vec<u8>>, BodyError> {
    if response
        .content_length()
        .is_some_and(|length| length > limit)
    {
        return Err(BodyError::TooLarge);
    }
    let mut body = Zeroizing::new(Vec::new());
    loop {
        let chunk = match idle {
            Some(limit) => tokio::time::timeout(limit, response.chunk())
                .await
                .map_err(|_| BodyError::Idle)?,
            None => response.chunk().await,
        }
        .map_err(BodyError::Read)?;
        let Some(chunk) = chunk else {
            return Ok(body);
        };
        if chunk.len() as u64 > limit.saturating_sub(body.len() as u64) {
            return Err(BodyError::TooLarge);
        }
        body.extend_from_slice(&chunk);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    async fn serve(response: Vec<u8>) -> reqwest::Response {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut request = [0u8; 1024];
            let _ = socket.read(&mut request).await;
            // The client may stop reading an oversized body.
            let _ = socket.write_all(&response).await;
        });
        client(false)
            .no_proxy()
            .build()
            .unwrap()
            .get(format!("http://{address}/"))
            .send()
            .await
            .unwrap()
    }

    #[tokio::test]
    async fn bodies_within_the_limit_are_read_and_larger_ones_rejected() {
        let ok = b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\nConnection: close\r\n\r\nbody".to_vec();
        let mut response = serve(ok.clone()).await;
        assert_eq!(
            &read_limited(&mut response, 4, None).await.unwrap()[..],
            b"body"
        );
        let mut response = serve(ok).await;
        assert!(matches!(
            read_limited(&mut response, 3, None).await,
            Err(BodyError::TooLarge)
        ));
        // Without a declared length the limit applies to the bytes received.
        let chunked = b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\nlonger body".to_vec();
        let mut response = serve(chunked).await;
        assert!(matches!(
            read_limited(&mut response, 5, Some(Duration::from_secs(5))).await,
            Err(BodyError::TooLarge)
        ));
    }

    #[test]
    fn the_shared_policy_identifies_this_release() {
        assert!(USER_AGENT.ends_with(env!("CARGO_PKG_VERSION")));
    }
}
