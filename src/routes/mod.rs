// When adding a route, update metrics::ROUTES.
pub mod handlers;

use crate::auth::{self, AppState};
use crate::health;
use axum::middleware;
use axum::routing::{get, post, put};
use axum::Router;

pub fn sgx_router(state: AppState) -> Router<AppState> {
    let admin = Router::new()
        .route("/platforms", get(handlers::get_platforms))
        .route("/platformcollateral", put(handlers::put_platform_collateral))
        .route("/refresh", get(handlers::refresh).post(handlers::refresh))
        .route("/appraisalpolicy", put(handlers::put_appraisal_policy))
        .route_layer(middleware::from_fn_with_state(state.clone(), auth::require_admin));

    let user = Router::new()
        .route("/platforms", post(handlers::post_platforms))
        .route_layer(middleware::from_fn_with_state(state.clone(), auth::require_user));

    Router::new()
        .merge(admin)
        .merge(user)
        .route("/pckcert", get(handlers::get_pckcert))
        .route("/pckcrl", get(handlers::get_pckcrl))
        .route("/tcb", get(handlers::get_sgx_tcb))
        .route("/qe/identity", get(handlers::get_qe_identity))
        .route("/qve/identity", get(handlers::get_qve_identity))
        .route("/rootcacrl", get(handlers::get_rootcacrl))
        .route("/crl", get(handlers::get_crl))
        .route("/appraisalpolicy", get(handlers::get_appraisal_policy))
}

pub fn tdx_router() -> Router<AppState> {
    Router::new()
        .route("/tcb", get(handlers::get_tdx_tcb))
        .route("/qe/identity", get(handlers::get_tdqe_identity))
}

/// Health probe routes, mounted at `/healthz`. Unauthenticated. Liveness and
/// startup check process state only; readiness performs a lightweight DB check.
pub fn healthz_router() -> Router<AppState> {
    Router::new()
        .route("/live", get(health::liveness))
        .route("/ready", get(health::readiness))
        .route("/startup", get(health::startup))
}

pub fn amd_kds_router() -> Router<AppState> {
    Router::new()
        .route("/vcek/{*rest}", get(handlers::get_amd_kds))
        .route("/vlek/{*rest}", get(handlers::get_amd_kds))
}

pub fn nvidia_rim_router() -> Router<AppState> {
    Router::new().route("/v1/rim/{*rest}", get(handlers::get_nvidia_rim))
}

pub fn nvidia_ocsp_router() -> Router<AppState> {
    Router::new().route("/ocsp", post(handlers::post_nvidia_ocsp))
}

pub fn nvidia_nras_router() -> Router<AppState> {
    Router::new()
        .route("/attest/gpu", post(handlers::post_nvidia_nras_attest_gpu))
        .route("/v4/attest/gpu", post(handlers::post_nvidia_nras_v4_attest_gpu))
}
