//! Requests waiting for the person's decision in the desktop app or CLI: SSH
//! signatures and browser passkey confirmations. Each request belongs to the
//! unlock session it was asked in. It is listed and answerable only in that
//! session, and its wait ends as soon as that session ends.
use std::{future::Future, time::Duration};

use tokio::sync::{oneshot, watch};

/// A kind of request: what it shows, what answers it, and its bounds.
pub(super) trait Prompt: Clone + Send + 'static {
    type Answer: Send + 'static;
    /// How many requests of this kind may wait at once.
    const LIMIT: usize;
    /// How long a request waits before it counts as refused.
    const WAIT: Duration;
}

/// Why a request ended without an answer.
#[derive(Debug, PartialEq, Eq)]
pub(super) enum Unanswered {
    /// Too many requests were already waiting.
    Full,
    /// Nobody answered within [`Prompt::WAIT`].
    TimedOut,
    /// The unlock session it was asked in ended.
    SessionEnded,
}

struct Pending<R: Prompt> {
    id: String,
    request: R,
    session: String,
    answer: oneshot::Sender<R::Answer>,
}

pub(super) struct Approvals<R: Prompt> {
    pending: std::sync::Mutex<Vec<Pending<R>>>,
    /// Counts changes to the list so status subscribers show them at once.
    changed: watch::Sender<u64>,
}

impl<R: Prompt> Default for Approvals<R> {
    fn default() -> Self {
        Self {
            pending: std::sync::Mutex::default(),
            changed: watch::Sender::new(0),
        }
    }
}

/// Removes a request however its wait ends, including when the asker goes away.
struct Withdraw<'a, R: Prompt> {
    approvals: &'a Approvals<R>,
    id: &'a str,
}

impl<R: Prompt> Drop for Withdraw<'_, R> {
    fn drop(&mut self) {
        let removed = {
            let mut pending = self.approvals.guard();
            let before = pending.len();
            pending.retain(|pending| pending.id != self.id);
            pending.len() != before
        };
        if removed {
            self.approvals.touch();
        }
    }
}

impl<R: Prompt> Approvals<R> {
    fn guard(&self) -> std::sync::MutexGuard<'_, Vec<Pending<R>>> {
        self.pending.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn touch(&self) {
        self.changed
            .send_modify(|count| *count = count.wrapping_add(1));
    }

    /// Changes whenever a request is added, answered, or withdrawn.
    pub(super) fn subscribe(&self) -> watch::Receiver<u64> {
        self.changed.subscribe()
    }

    /// Requests waiting in this unlock session; none while locked.
    pub(super) fn list_for(&self, session: Option<&str>) -> Vec<R> {
        self.guard()
            .iter()
            .filter(|pending| {
                !pending.answer.is_closed() && Some(pending.session.as_str()) == session
            })
            .map(|pending| pending.request.clone())
            .collect()
    }

    /// Whether request `id` is waiting in this unlock session.
    pub(super) fn waiting(&self, id: &str, session: Option<&str>) -> bool {
        self.guard().iter().any(|pending| {
            pending.id == id
                && !pending.answer.is_closed()
                && Some(pending.session.as_str()) == session
        })
    }

    /// Shows a request built from its new id and waits for its answer, for at
    /// most [`Prompt::WAIT`], or until `ended` (the session ending) resolves.
    pub(super) async fn ask(
        &self,
        session: String,
        request: impl FnOnce(String) -> R,
        ended: impl Future<Output = ()>,
    ) -> Result<R::Answer, Unanswered> {
        let id = hex::encode(rand::random::<[u8; 6]>());
        let (send, receive) = oneshot::channel();
        {
            let mut pending = self.guard();
            pending.retain(|pending| !pending.answer.is_closed());
            if pending.len() >= R::LIMIT {
                return Err(Unanswered::Full);
            }
            pending.push(Pending {
                id: id.clone(),
                request: request(id.clone()),
                session,
                answer: send,
            });
        }
        let _withdraw = Withdraw {
            approvals: self,
            id: &id,
        };
        self.touch();
        tokio::select! {
            biased;
            () = ended => Err(Unanswered::SessionEnded),
            answer = tokio::time::timeout(R::WAIT, receive) => {
                answer.ok().and_then(Result::ok).ok_or(Unanswered::TimedOut)
            }
        }
    }

    /// Answers request `id` if it is waiting in this unlock session. `answer`
    /// sees the request and its session. False if no such request is waiting.
    pub(super) fn decide(
        &self,
        id: &str,
        session: Option<&str>,
        answer: impl FnOnce(&R, &str) -> R::Answer,
    ) -> bool {
        let Some(pending) = ({
            let mut pending = self.guard();
            pending
                .iter()
                .position(|pending| pending.id == id && Some(pending.session.as_str()) == session)
                .map(|index| pending.remove(index))
        }) else {
            return false;
        };
        self.touch();
        let answer = answer(&pending.request, &pending.session);
        pending.answer.send(answer).is_ok()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    #[derive(Clone, Debug, PartialEq)]
    struct Ask(String);
    impl Prompt for Ask {
        type Answer = bool;
        const LIMIT: usize = 2;
        const WAIT: Duration = Duration::from_secs(30);
    }

    async fn asked(
        approvals: &Arc<Approvals<Ask>>,
        session: &str,
        ended: tokio::sync::oneshot::Receiver<()>,
    ) -> (String, tokio::task::JoinHandle<Result<bool, Unanswered>>) {
        let before = approvals.list_for(Some(session)).len();
        let waiting = {
            let approvals = Arc::clone(approvals);
            let session = session.to_owned();
            tokio::spawn(async move {
                approvals
                    .ask(session, Ask, async {
                        let _ = ended.await;
                    })
                    .await
            })
        };
        loop {
            let listed = approvals.list_for(Some(session));
            if listed.len() > before {
                return (listed.last().unwrap().0.clone(), waiting);
            }
            tokio::task::yield_now().await;
        }
    }

    #[tokio::test]
    async fn requests_belong_to_their_session_and_end_with_it() {
        let approvals = Arc::new(Approvals::<Ask>::default());
        let mut changes = approvals.subscribe();
        let (_keep, ended) = tokio::sync::oneshot::channel();
        let (id, waiting) = asked(&approvals, "s1", ended).await;
        assert!(changes.has_changed().unwrap(), "a new request is signalled");
        changes.mark_unchanged();
        assert!(approvals.list_for(None).is_empty(), "nothing while locked");
        assert!(approvals.list_for(Some("s2")).is_empty());
        assert!(approvals.waiting(&id, Some("s1")));
        assert!(!approvals.waiting(&id, Some("s2")));
        assert!(
            !approvals.decide(&id, Some("s2"), |_, _| true),
            "another session cannot answer"
        );
        assert!(
            !approvals.decide(&id, None, |_, _| true),
            "nor a locked vault"
        );
        assert!(approvals.decide(&id, Some("s1"), |request, session| {
            request.0 == id && session == "s1"
        }));
        assert!(
            !approvals.decide(&id, Some("s1"), |_, _| true),
            "answered once"
        );
        assert_eq!(waiting.await.unwrap(), Ok(true));
        assert!(changes.has_changed().unwrap(), "the answer is signalled");

        let (end, ended) = tokio::sync::oneshot::channel();
        let (id, waiting) = asked(&approvals, "s1", ended).await;
        end.send(()).unwrap();
        assert_eq!(waiting.await.unwrap(), Err(Unanswered::SessionEnded));
        assert!(approvals.list_for(Some("s1")).is_empty(), "withdrawn");
        assert!(!approvals.decide(&id, Some("s1"), |_, _| true));
    }

    #[tokio::test]
    async fn waiting_requests_are_bounded_and_withdrawn_when_the_asker_leaves() {
        let approvals = Arc::new(Approvals::<Ask>::default());
        let (_a, first) = tokio::sync::oneshot::channel();
        let (_b, second) = tokio::sync::oneshot::channel();
        let (_, one) = asked(&approvals, "s1", first).await;
        let (_, two) = asked(&approvals, "s1", second).await;
        let full = approvals
            .ask("s1".into(), Ask, std::future::pending())
            .await;
        assert_eq!(full, Err(Unanswered::Full));
        one.abort();
        two.abort();
        let _ = one.await;
        let _ = two.await;
        assert!(approvals.guard().is_empty(), "abandoned asks are removed");
    }

    #[derive(Clone)]
    struct Quick;
    impl Prompt for Quick {
        type Answer = bool;
        const LIMIT: usize = 1;
        const WAIT: Duration = Duration::from_millis(10);
    }

    #[tokio::test]
    async fn unanswered_requests_time_out() {
        let approvals = Approvals::<Quick>::default();
        let result = approvals
            .ask("s1".into(), |_| Quick, std::future::pending())
            .await;
        assert_eq!(result, Err(Unanswered::TimedOut));
        assert!(approvals.list_for(Some("s1")).is_empty());
    }
}
