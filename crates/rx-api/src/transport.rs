use std::sync::Arc;

use rx_ir::AgentFault;

use crate::{
    async_ext::{BoxFuture, BoxStream, MaybeSend, MaybeSync},
    cancel::CancelToken,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DeliveryCertainty {
    DefinitelyNotSent,
    HeadersSentBodyUnknown,
    StreamStarted { received_events: u32 },
    TerminalStopReceived,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AttemptEvidence {
    pub certainty: DeliveryCertainty,
    pub http_status: Option<u16>,
    pub request_id: Option<Arc<str>>,
}

/// Fault tuple pairing a structured `AgentFault` with verified delivery-certainty evidence.
pub type TransportFault = (AgentFault, AttemptEvidence);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HttpMethod {
    Get,
    Post,
    Put,
    Delete,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HttpHeader {
    pub name: Arc<str>,
    pub value: Arc<str>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HttpRequest {
    pub method: HttpMethod,
    pub url: Arc<str>,
    pub headers: Vec<HttpHeader>,
    pub body: Vec<u8>,
}

pub struct HttpResponse {
    pub status: u16,
    pub headers: Vec<HttpHeader>,
    pub body: BoxStream<'static, Result<Vec<u8>, TransportFault>>,
}

impl core::fmt::Debug for HttpResponse {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("HttpResponse")
            .field("status", &self.status)
            .field("headers", &self.headers)
            .finish_non_exhaustive()
    }
}

pub trait HttpTransport: MaybeSend + MaybeSync {
    fn execute(
        &self,
        req: HttpRequest,
        cancel: CancelToken,
    ) -> BoxFuture<'static, Result<HttpResponse, TransportFault>>;
}
