//! One request to another module that only wants to be delivered, such as a
//! notice. It uses the vault client's transport with a connection and a route
//! of its own, so it can't hold up a sign-in.

use super::*;

/// Why a request wasn't delivered.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Undelivered {
    /// The module answered no. Asking again gives the same answer.
    Refused,
    /// There's no such module now, or no answer.
    Unavailable,
}

pub(crate) struct PostRoute(Arc<ClientState>);

impl PostRoute {
    pub(crate) fn new(target: &'static str, path: PathBuf, claims: Option<ClaimMinter>) -> Self {
        let mut state = ClientState::new(path);
        state.claims = claims;
        state.target_module = target;
        // The receiver admits modules by the identity that the daemon attests.
        state.require_identity = true;
        // The caller logs one line per request that wasn't delivered, so the
        // transport's own line about a missing module would be a second one.
        state.module_absence_logged = AtomicBool::new(true);
        Self(Arc::new(state))
    }

    #[cfg(test)]
    fn without_identity(target: &'static str, path: PathBuf) -> Self {
        let mut state = ClientState::new(path);
        state.target_module = target;
        Self(Arc::new(state))
    }

    pub(crate) async fn post(&self, method: &str, params: &Value) -> Result<(), Undelivered> {
        let body = serde_json::json!({"method": method, "params": params});
        let body = serde_json::to_vec(&body).map_err(|_| Undelivered::Refused)?;
        let reply = self.0.call(body).await.map_err(|failure| match failure {
            ClientFailure::Classified(_)
            | ClientFailure::Protocol
            | ClientFailure::UnknownRouteCode => Undelivered::Refused,
            _ => Undelivered::Unavailable,
        })?;
        match serde_json::from_slice::<Value>(&reply.body) {
            Ok(reply) if reply.get("error").is_none() => Ok(()),
            _ => Err(Undelivered::Refused),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::super::tests::{accept_authenticated, loopback_listener};
    use super::*;

    /// The route goes to the named module, and the request is what was given.
    /// A refusal, as an error frame or in the reply, isn't delivery.
    #[tokio::test]
    async fn a_request_goes_to_the_named_module_and_a_refusal_is_not_delivery() {
        for (ty, answer, expected) in [
            (
                FrameType::Response,
                r#"{"result":{"id":1,"outcome":"created"}}"#,
                Ok(()),
            ),
            (
                FrameType::Error,
                r#"{"code":"notice.module_principal_refused","message":"no"}"#,
                Err(Undelivered::Refused),
            ),
            (
                FrameType::Response,
                r#"{"error":{"code":"notice.module_principal_refused"}}"#,
                Err(Undelivered::Refused),
            ),
        ] {
            let (listener, path, key, daemon_id, _dir) = loopback_listener("notice").await;
            let server = tokio::spawn(async move {
                let mut stream = accept_authenticated(&listener, &key, &daemon_id).await;
                let open = read_frame(&mut stream).await.unwrap().unwrap();
                let opened = Frame::build(
                    FrameType::Response,
                    Flags::new(false, Priority::Passive, false),
                    0,
                    0,
                    open.header.corr,
                    br#"{"route_channel":7,"route_epoch":3}"#.to_vec(),
                );
                write_frame(&mut stream, &opened.unwrap()).await.unwrap();
                let request = read_frame(&mut stream).await.unwrap().unwrap();
                let reply = Frame::build(
                    ty,
                    Flags::new(false, Priority::Interactive, false),
                    request.header.channel,
                    request.header.epoch,
                    request.header.corr,
                    answer.as_bytes().to_vec(),
                );
                write_frame(&mut stream, &reply.unwrap()).await.unwrap();
                let body = |frame: Frame| serde_json::from_slice::<Value>(&frame.body).unwrap();
                (body(open), body(request))
            });
            let route = PostRoute::without_identity("prefrontal", path);
            let params = serde_json::json!({"title": "t"});
            assert_eq!(route.post("notice.post", &params).await, expected);
            let (open, request) = server.await.unwrap();
            assert!(open.to_string().contains(r#""prefrontal""#), "{open}");
            assert_eq!(
                request,
                serde_json::json!({"method": "notice.post", "params": {"title": "t"}})
            );
            assert!(route.0.warnings.lock().unwrap().is_empty());
        }
    }
}
