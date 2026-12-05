//! Browser passkey requests waiting for the person to confirm, in the desktop
//! app or CLI, that it is them. A confirmed request yields a one-time token
//! bound to the site and unlock session; redeeming it is the only way a
//! passkey response reports user verification.
use std::time::{Duration, Instant};

use super::approvals::{Approvals, Prompt, Unanswered};
use crate::protocol::PasskeyRequest;

/// How long a request waits for an answer. Shorter than the browser's
/// passkey window and the native host's request timeout.
const DECISION_WAIT: Duration = Duration::from_secs(90);
/// How long a granted token stays redeemable.
const TOKEN_LIFETIME: Duration = Duration::from_secs(60);

/// A confirmed request is answered with a one-time token; `None` refuses it.
impl Prompt for PasskeyRequest {
    type Answer = Option<String>;
    const LIMIT: usize = 8;
    const WAIT: Duration = DECISION_WAIT;
}

struct Granted {
    token: String,
    origin: String,
    session: String,
    expires: Instant,
}

#[derive(Default)]
pub(super) struct PasskeyApprovals {
    requests: Approvals<PasskeyRequest>,
    granted: std::sync::Mutex<Vec<Granted>>,
}

impl PasskeyApprovals {
    /// Requests still waiting from this unlock session; none while locked.
    pub(super) fn list_for(&self, session: Option<&str>) -> Vec<PasskeyRequest> {
        self.requests.list_for(session)
    }

    /// Changes whenever a request is added, answered, or withdrawn.
    pub(super) fn subscribe(&self) -> tokio::sync::watch::Receiver<u64> {
        self.requests.subscribe()
    }

    /// Waits for the person's answer. `Ok(token)` when confirmed. The wait
    /// ends with a refusal once `ended` (the session ending) resolves.
    pub(super) async fn ask(
        &self,
        origin: String,
        session: String,
        ended: impl std::future::Future<Output = ()>,
    ) -> Result<String, String> {
        let site = origin;
        match self
            .requests
            .ask(session, |id| PasskeyRequest { id, site }, ended)
            .await
        {
            Ok(Some(token)) => Ok(token),
            Ok(None) => Err("Refused in the desktop app.".into()),
            Err(Unanswered::Full) => Err("Too many passkey requests are waiting.".into()),
            Err(Unanswered::TimedOut) => {
                Err("Nobody confirmed the passkey request in time.".into())
            }
            Err(Unanswered::SessionEnded) => {
                Err("The vault locked; try the passkey request again".into())
            }
        }
    }

    /// Whether request `id` is waiting in this unlock session.
    pub(super) fn waiting(&self, id: &str, session: Option<&str>) -> bool {
        self.requests.waiting(id, session)
    }

    /// Answers a request waiting in this unlock session: confirmed creates a
    /// token. False if it is no longer waiting there.
    pub(super) fn decide(&self, id: &str, session: Option<&str>, confirmed: bool) -> bool {
        self.requests.decide(id, session, |request, session| {
            confirmed.then(|| {
                let token = hex::encode(rand::random::<[u8; 32]>());
                let mut granted = guard(&self.granted);
                let now = Instant::now();
                granted.retain(|grant| grant.expires > now);
                granted.push(Granted {
                    token: token.clone(),
                    origin: request.site.clone(),
                    session: session.to_owned(),
                    expires: now + TOKEN_LIFETIME,
                });
                token
            })
        })
    }

    /// Consumes a token for this site and session; true only once.
    pub(super) fn redeem(&self, token: &str, origin: &str, session: Option<&str>) -> bool {
        let mut granted = guard(&self.granted);
        let now = Instant::now();
        granted.retain(|grant| grant.expires > now);
        let Some(index) = granted.iter().position(|grant| {
            bool::from(subtle::ConstantTimeEq::ct_eq(
                grant.token.as_bytes(),
                token.as_bytes(),
            ))
        }) else {
            return false;
        };
        let grant = granted.remove(index);
        grant.origin == origin && Some(grant.session.as_str()) == session
    }
}

fn guard<T>(mutex: &std::sync::Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(|e| e.into_inner())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    /// Starts a request for example.com in session `s1` and returns its id
    /// with the pending answer.
    async fn asked(
        approvals: &Arc<PasskeyApprovals>,
    ) -> (String, tokio::task::JoinHandle<Result<String, String>>) {
        let waiting = {
            let approvals = Arc::clone(approvals);
            tokio::spawn(async move {
                approvals
                    .ask(
                        "https://example.com".into(),
                        "s1".into(),
                        std::future::pending(),
                    )
                    .await
            })
        };
        loop {
            if let Some(request) = approvals.list_for(Some("s1")).into_iter().next() {
                return (request.id, waiting);
            }
            tokio::task::yield_now().await;
        }
    }

    #[tokio::test]
    async fn confirmed_requests_yield_one_time_tokens_for_their_site_and_session() {
        let approvals = Arc::new(PasskeyApprovals::default());
        let (id, waiting) = asked(&approvals).await;
        assert!(approvals.waiting(&id, Some("s1")));
        assert!(!approvals.decide(&id, Some("s2"), true), "other session");
        assert_eq!(approvals.list_for(Some("s1")).len(), 1);
        assert!(
            approvals.list_for(Some("s2")).is_empty(),
            "other sessions see nothing"
        );
        assert!(approvals.list_for(None).is_empty(), "nothing while locked");
        assert!(approvals.decide(&id, Some("s1"), true));
        assert!(!approvals.decide(&id, Some("s1"), true), "answered once");
        let token = waiting.await.unwrap().unwrap();
        // A token offered for another site is spent, not reusable.
        assert!(!approvals.redeem(&token, "https://other.test", Some("s1")));
        assert!(
            !approvals.redeem(&token, "https://example.com", Some("s1")),
            "spent"
        );

        let (id, waiting) = asked(&approvals).await;
        approvals.decide(&id, Some("s1"), true);
        let token = waiting.await.unwrap().unwrap();
        assert!(
            !approvals.redeem(&token, "https://example.com", Some("s2")),
            "other session"
        );
        assert!(!approvals.redeem("not-a-token", "https://example.com", Some("s1")));

        let (id, waiting) = asked(&approvals).await;
        approvals.decide(&id, Some("s1"), false);
        assert!(waiting.await.unwrap().unwrap_err().contains("Refused"));
        assert!(approvals.list_for(Some("s1")).is_empty());
    }
}
