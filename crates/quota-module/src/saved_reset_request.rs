//! `usage.request_saved_reset`: AI Model Routing asks insula to use a saved
//! reset because work would stop. Routing asks, insula decides.

use super::*;
use quota_core::saved_resets::Question;

pub(super) const REQUEST_SAVED_RESET_OP: &str = "usage.request_saved_reset";

/// Whether the daemon attests that the route belongs to AI Model Routing.
/// Nothing that a caller sends can stand in for it.
pub(super) fn is_routing(principal: Option<&subc_protocol::Principal>) -> bool {
    matches!(principal, Some(subc_protocol::Principal::Reserved { module_id }) if module_id == ids::ROUTING_MODULE_ID)
}

/// The routes, by channel and epoch, that belong to routing.
#[derive(Debug, Default)]
pub(super) struct RoutingRoutes(Mutex<std::collections::HashSet<(u16, u32)>>);

impl RoutingRoutes {
    fn lock(&self) -> std::sync::MutexGuard<'_, std::collections::HashSet<(u16, u32)>> {
        self.0.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// A bind replaces whatever its channel was before.
    pub(super) fn bind(&self, channel: u16, epoch: u32, routing: bool) {
        let mut routes = self.lock();
        routes.retain(|(bound, _)| *bound != channel);
        if routing {
            routes.insert((channel, epoch));
        }
    }

    pub(super) fn close(&self, channel: u16, epoch: u32) {
        self.lock().remove(&(channel, epoch));
    }

    pub(super) fn contains(&self, channel: u16, epoch: u32) -> bool {
        self.lock().contains(&(channel, epoch))
    }
}

/// Answer the question. The caller is checked before its parameters are read.
pub(super) async fn answer(
    request: &UsageRequest,
    routing: bool,
    writer: &mpsc::Sender<Frame>,
    registry: &Arc<Registry>,
    serve: &Arc<ServeCounters>,
    reply: RouteReply,
) -> Result<(), ModuleError> {
    if !routing {
        let message = format!(
            "{REQUEST_SAVED_RESET_OP} requires reserved:{}",
            ids::ROUTING_MODULE_ID
        );
        return send_route_error(writer, serve, reply, "forbidden", &message).await;
    }
    let params: serde_json::Value = match request.params() {
        Ok(params) => params,
        Err(error) => return send_undecodable(writer, serve, reply, error).await,
    };
    let question = match Question::from_params(&params) {
        Ok(question) => question,
        Err(message) => {
            return send_route_error(writer, serve, reply, "invalid_request", &message).await
        }
    };
    let answer = registry.request_saved_reset(question).await;
    let response = Frame::build_with_version(
        reply.ver,
        FrameType::Response,
        Flags::new(false, Priority::Interactive, false),
        reply.channel,
        reply.epoch,
        reply.corr,
        serde_json::to_vec(&answer.to_reply()).map_err(ModuleError::Json)?,
    )
    .map_err(|e| ModuleError::Message(e.to_string()))?;
    serve.record_served();
    send(writer, response).await
}
