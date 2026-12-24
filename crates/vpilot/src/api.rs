// SPDX-License-Identifier: AGPL-3.0-only
//! Error answers of VPILOT's settings and reads: an HTTP status (which VSERV passes on to the Web
//! UI) and a message.

pub use tonic::codegen::http::StatusCode;

#[derive(Debug)]
pub struct ApiError(pub StatusCode, pub String);

impl<E: Into<anyhow::Error>> From<E> for ApiError {
    fn from(e: E) -> Self {
        let e: anyhow::Error = e.into();
        tracing::error!(target: "api", error = %format!("{e:#}"), "internal error");
        ApiError(StatusCode::INTERNAL_SERVER_ERROR, "internal error".into())
    }
}

pub fn err(code: StatusCode, msg: impl Into<String>) -> ApiError {
    ApiError(code, msg.into())
}

pub type ApiResult<T> = Result<T, ApiError>;
