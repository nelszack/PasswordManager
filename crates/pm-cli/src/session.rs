use pm_service::{
    client::AuthenticatedClient,
    protocol::{RequestEnvelope, ResponsePayload},
    types::ServerCommand,
};

/// Keep polling and decisions attached to the unlock that supplied their data.
pub(super) struct SessionClient<'a> {
    client: &'a AuthenticatedClient,
    session_id: Option<String>,
}

impl<'a> SessionClient<'a> {
    pub fn new(client: &'a AuthenticatedClient) -> Self {
        Self {
            client,
            session_id: None,
        }
    }

    pub fn request(&mut self, command: ServerCommand) -> Result<ResponsePayload, String> {
        let mut envelope = RequestEnvelope::new(command);
        envelope.expected_session = self.session_id.clone();
        let operation_id = envelope.operation_id.clone();
        let envelope = zeroize::Zeroizing::new(envelope);
        let response = super::send(self.client, &envelope)
            .map_err(|error| error.describe(operation_id.as_deref()))?;
        if response.code != 0 {
            return Err(response.error_message());
        }
        let session_id = response
            .session_id
            .filter(|id| id.len() == 64 && id.bytes().all(|byte| byte.is_ascii_hexdigit()));
        let Some(session_id) = session_id else {
            return Err("server response is missing a valid unlock session".into());
        };
        // Current servers refuse a request whose expected session ended, so
        // this only guards against older daemons that ignore that field.
        if self
            .session_id
            .as_ref()
            .is_some_and(|expected| expected != &session_id)
        {
            return Err("Unlock session changed; restart the command before continuing".into());
        }
        self.session_id = Some(session_id);
        Ok(response.payload)
    }
}

/// A local service for tests that see each request the CLI sends.
#[cfg(all(test, unix))]
pub(super) mod fake {
    use pm_service::{
        client::AuthenticatedClient,
        protocol::{
            FRAME_HEADER_LEN, PREFACE, RequestEnvelope, RpcResponse, decode_request, frame_length,
            hello, response_frame,
        },
    };
    use std::{
        io::{Read, Write},
        os::unix::net::UnixListener,
        time::Duration,
    };
    use zeroize::Zeroizing;

    pub fn service() -> (tempfile::TempDir, UnixListener, AuthenticatedClient) {
        // Clients refuse an endpoint whose directory others can open.
        let root = tempfile::tempdir().unwrap();
        let directory = root.path().join("run");
        pm_service::endpoint::prepare_private_dir(&directory).unwrap();
        let endpoint = directory.join("pm.sock");
        let listener = UnixListener::bind(&endpoint).unwrap();
        let client = AuthenticatedClient {
            endpoint,
            connect_timeout: Duration::from_secs(2),
            io_timeout: Duration::from_secs(2),
            max_response: 1024 * 1024,
            breach_timeout: Duration::from_secs(2),
            persistent: Default::default(),
        };
        (root, listener, client)
    }

    /// Answer one request with what `reply` makes of it.
    pub fn answer(listener: &UnixListener, reply: impl FnOnce(&RequestEnvelope) -> RpcResponse) {
        let (mut stream, _) = listener.accept().unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        let mut preface = [0; PREFACE.len()];
        stream.read_exact(&mut preface).unwrap();
        assert_eq!(&preface, PREFACE);
        stream.write_all(&hello()).unwrap();
        let mut header = [0; FRAME_HEADER_LEN];
        stream.read_exact(&mut header).unwrap();
        let mut body = Zeroizing::new(vec![0; frame_length(header)]);
        stream.read_exact(&mut body).unwrap();
        let envelope = decode_request(&body).unwrap();
        envelope.validate().unwrap();
        let mut response = reply(&envelope);
        response.request_id = Some(envelope.request_id.clone());
        stream
            .write_all(&response_frame(&response).unwrap())
            .unwrap();
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use pm_service::{
        protocol::{ResponseCode, RpcResponse},
        types::{DuoCommand, Target, TotpCommand},
    };
    use std::thread;

    #[test]
    fn polls_copies_and_decisions_stay_bound_to_the_original_unlock() {
        let original = "ab".repeat(32);
        let changed = "cd".repeat(32);
        for duo in [false, true] {
            for (returned_session, code, accepted) in [
                (Some(original.clone()), ResponseCode::Success, true),
                (Some(changed.clone()), ResponseCode::Success, false),
                (None, ResponseCode::Success, false),
                (Some("invalid".into()), ResponseCode::Success, false),
                (Some(original.clone()), ResponseCode::Conflict, false),
            ] {
                let (_root, listener, client) = fake::service();
                let expected = original.clone();
                let server = thread::spawn(move || {
                    for second in [false, true] {
                        fake::answer(&listener, |envelope| {
                            assert_eq!(
                                envelope.expected_session.as_ref(),
                                second.then_some(&expected)
                            );
                            assert_eq!(envelope.command.is_mutation(), second);
                            let mut response = RpcResponse::message(
                                if second { code } else { ResponseCode::Success },
                                "reply",
                            );
                            response.session_id = if second {
                                returned_session.clone()
                            } else {
                                Some(expected.clone())
                            };
                            response
                        });
                    }
                });
                let mut bound = SessionClient::new(&client);
                let poll = if duo {
                    ServerCommand::Duo(DuoCommand::Requests {
                        target: Target::Id(1),
                    })
                } else {
                    ServerCommand::Totp(TotpCommand::Watch {
                        target: Target::Id(1),
                        copy_timeout: None,
                    })
                };
                assert!(bound.request(poll).is_ok());
                let effect = if duo {
                    ServerCommand::Duo(DuoCommand::Respond {
                        target: Target::Id(1),
                        request_id: "reviewed-request".into(),
                        fingerprint: "reviewed-fingerprint".into(),
                        approve: false,
                        code: "".into(),
                    })
                } else {
                    ServerCommand::Totp(TotpCommand::Watch {
                        target: Target::Id(1),
                        copy_timeout: Some(15),
                    })
                };
                assert_eq!(bound.request(effect).is_ok(), accepted);
                server.join().unwrap();
            }
        }
    }
}
