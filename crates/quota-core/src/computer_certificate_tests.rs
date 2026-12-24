//! Provider clients accept what the computer's own certificate list knows, and
//! nothing else.

use std::sync::Arc;

use rustls::pki_types::{pem::PemObject, CertificateDer, PrivateKeyDer};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use crate::http::{self, JsonRequest};

const LIST: &str = "SSL_CERT_FILE";
const CHILD: &str = "INSULA_TEST_COMPUTER_CERTIFICATES";

/// An HTTPS server on this computer with a certificate from a made-up authority, as a
/// program that inspects connections presents one. Returns its address and the
/// authority's certificate.
async fn inspected_server() -> (String, String) {
    let ca_key = rcgen::KeyPair::generate().unwrap();
    let mut ca = rcgen::CertificateParams::new(Vec::new()).unwrap();
    // Two authorities of one name would fail on the signature instead.
    let name = uuid::Uuid::new_v4().to_string();
    ca.distinguished_name.push(rcgen::DnType::CommonName, name);
    ca.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    ca.key_usages = vec![rcgen::KeyUsagePurpose::KeyCertSign];
    let ca_pem = ca.self_signed(&ca_key).unwrap().pem();
    let issuer = rcgen::Issuer::new(ca, ca_key);
    let key = rcgen::KeyPair::generate().unwrap();
    let certificate = rcgen::CertificateParams::new(vec!["localhost".to_string()])
        .unwrap()
        .signed_by(&key, &issuer)
        .unwrap();

    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut config = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![CertificateDer::from_pem_slice(certificate.pem().as_bytes()).unwrap()],
            PrivateKeyDer::from_pem_slice(key.serialize_pem().as_bytes()).unwrap(),
        )
        .unwrap();
    // A client that announces no protocol, or only another one, doesn't get in.
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
    let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
        .await
        .unwrap();
    let address = format!(
        "https://localhost:{}/",
        listener.local_addr().unwrap().port()
    );
    tokio::spawn(async move {
        loop {
            let (stream, _) = listener.accept().await.unwrap();
            let acceptor = acceptor.clone();
            tokio::spawn(async move {
                let Ok(mut stream) = acceptor.accept(stream).await else {
                    return;
                };
                assert_eq!(stream.get_ref().1.alpn_protocol(), Some(&b"http/1.1"[..]));
                let mut request = [0; 4096];
                let _ = stream.read(&mut request).await;
                let _ = stream
                    .write_all(
                        b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\nconnection: close\r\n\r\n{}",
                    )
                    .await;
                let _ = stream.shutdown().await;
            });
        }
    });
    (address, ca_pem)
}

/// The list belongs to the whole process, so each case runs in one of its own.
#[tokio::test]
async fn a_provider_is_reached_only_when_the_computer_knows_the_certificate() {
    let test = "computer_certificate_tests::a_provider_is_reached_only_when_the_computer_knows_the_certificate";
    if let Ok(address) = std::env::var(CHILD) {
        let known = std::env::var("INSULA_TEST_KNOWN").is_ok();
        assert!(!http::connections_are_inspected());
        for client in [
            http::provider_client(),
            http::provider_client_without_redirects().unwrap(),
        ] {
            let answer = JsonRequest::get(&address).send(&client).await;
            if known {
                assert_eq!(answer.unwrap(), b"{}");
            } else {
                let error = answer.unwrap_err();
                assert_eq!(error.error_class(), "upstream_failed");
                assert!(error.to_string().contains("UnknownIssuer"), "{error}");
            }
        }
        assert_eq!(http::connections_are_inspected(), known);
        return;
    }

    let (address, known) = inspected_server().await;
    let (_, stranger) = inspected_server().await;
    let folder = crate::tests::ResetTempDir::with_prefix("insula-tls", "lists");
    for (list, authority) in [("known", known), ("stranger", stranger)] {
        let file = folder.path().join(list);
        std::fs::write(&file, authority).unwrap();
        let mut child = tokio::process::Command::new(std::env::current_exe().unwrap());
        child
            .args(["--exact", test, "--nocapture"])
            .env(LIST, &file)
            .env_remove("SSL_CERT_DIR")
            .env(CHILD, &address);
        if list == "known" {
            child.env("INSULA_TEST_KNOWN", "1");
        }
        let output = child.output().await.unwrap();
        assert!(
            output.status.success(),
            "{list}: {}{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
    }
}
