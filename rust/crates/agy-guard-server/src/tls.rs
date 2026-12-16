//! Optional TLS 1.2+ server acceptor using `rustls` (`ring`) and `tokio-rustls`.
//!
//! Author: Professor Ash (ash@keyexchange.org)
//! License: Apache-2.0

use axum::extract::ConnectInfo;
use axum::Router;
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use hyper_util::server::conn::auto::Builder as AutoBuilder;
use hyper_util::server::graceful::GracefulShutdown;
use hyper_util::service::TowerToHyperService;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::version::{TLS12, TLS13};
use std::future::Future;
use std::net::SocketAddr;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, OwnedSemaphorePermit, Semaphore};
use tokio_rustls::server::TlsStream;
use tokio_rustls::TlsAcceptor;
use tower::ServiceExt;

const TLS_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const HTTP1_HEADER_READ_TIMEOUT: Duration = Duration::from_secs(15);
const MAX_TLS_CONNECTIONS: usize = 256;
const GRACEFUL_DRAIN_TIMEOUT: Duration = Duration::from_secs(10);

/// Load a PEM certificate chain and private key into a TLS 1.2/1.3 `rustls::ServerConfig`.
pub fn load_tls_config(
    cert_path: &Path,
    key_path: &Path,
) -> Result<Arc<rustls::ServerConfig>, String> {
    let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_file_iter(cert_path)
        .map_err(|e| format!("Could not open TLS certificate: {e}"))?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| format!("Invalid TLS certificate PEM: {e}"))?;
    if certs.is_empty() {
        return Err("TLS certificate file contains no certificates".to_string());
    }
    let key = PrivateKeyDer::from_pem_file(key_path)
        .map_err(|e| format!("Could not read TLS private key: {e}"))?;

    // TODO(security): Migrate from `ring` to a post-quantum-capable provider
    // (such as `aws-lc-rs`) when hybrid PQ key exchange is required.
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut cfg = rustls::ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&TLS13, &TLS12])
        .map_err(|e| format!("TLS protocol configuration failed: {e}"))?
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .map_err(|e| format!("TLS certificate/key mismatch: {e}"))?;
    cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    Ok(Arc::new(cfg))
}

/// Serve an `axum::Router` over TLS 1.2+ with bounded concurrency, handshake and
/// HTTP/1 header-read timeouts, and graceful connection draining on shutdown.
pub async fn serve_tls<F>(
    listener: TcpListener,
    app: Router,
    tls_config: Arc<rustls::ServerConfig>,
    shutdown: F,
) -> Result<(), String>
where
    F: Future<Output = ()> + Send,
{
    let acceptor = TlsAcceptor::from(tls_config);
    let semaphore = Arc::new(Semaphore::new(MAX_TLS_CONNECTIONS));
    let graceful = GracefulShutdown::new();
    let (hs_tx, mut hs_rx) =
        mpsc::channel::<(TlsStream<TcpStream>, SocketAddr, OwnedSemaphorePermit)>(
            MAX_TLS_CONNECTIONS,
        );
    let mut builder = AutoBuilder::new(TokioExecutor::new());
    builder
        .http1()
        .timer(TokioTimer::new())
        .header_read_timeout(HTTP1_HEADER_READ_TIMEOUT);

    tokio::pin!(shutdown);
    loop {
        let sem = Arc::clone(&semaphore);
        tokio::select! {
            biased;
            _ = &mut shutdown => break,
            Some((tls_stream, peer_addr, permit)) = hs_rx.recv() => {
                let svc = app.clone().map_request(move |mut req: http::Request<hyper::body::Incoming>| {
                    req.extensions_mut().insert(ConnectInfo::<SocketAddr>(peer_addr));
                    req
                });
                let hyper_svc = TowerToHyperService::new(svc);
                let io = TokioIo::new(tls_stream);
                let conn = builder.serve_connection_with_upgrades(io, hyper_svc).into_owned();
                let watched = graceful.watch(conn);
                tokio::spawn(async move {
                    let _permit = permit;
                    let _ = watched.await;
                });
            }
            accepted = async {
                let permit = sem.acquire_owned().await.ok()?;
                Some((listener.accept().await, permit))
            } => {
                let Some((res, permit)) = accepted else {
                    break;
                };
                let (stream, peer_addr) = match res {
                    Ok(v) => v,
                    Err(e) => {
                        tracing::warn!("TLS accept error: {e}");
                        continue;
                    }
                };
                let acceptor = acceptor.clone();
                let tx = hs_tx.clone();
                tokio::spawn(async move {
                    let Ok(Ok(tls_stream)) =
                        tokio::time::timeout(TLS_HANDSHAKE_TIMEOUT, acceptor.accept(stream)).await
                    else {
                        return;
                    };
                    let _ = tx.send((tls_stream, peer_addr, permit)).await;
                });
            }
        }
    }
    drop(hs_tx);
    hs_rx.close();
    if tokio::time::timeout(GRACEFUL_DRAIN_TIMEOUT, graceful.shutdown())
        .await
        .is_err()
    {
        tracing::warn!("TLS graceful shutdown timed out after {GRACEFUL_DRAIN_TIMEOUT:?}");
    }
    Ok(())
}
