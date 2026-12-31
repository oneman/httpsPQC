// Copyright 2026 Richards American Defense Company, Commercial and Government Entity (CAGE) Code 9MY38
// SPDX-License-Identifier: Apache-2.0
//! Interop peer for run_interop_tests.py: rustls restricted to ML-KEM-1024.
//!
//!   client ca.pem PORT             print the response
//!   server cert.pem key.pem PORT   answer every connection with 200
use rustls::crypto::aws_lc_rs;
use rustls::pki_types::{pem::PemObject, CertificateDer, PrivateKeyDer};
use std::error::Error;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::Arc;

type Res<T> = Result<T, Box<dyn Error>>;

fn provider() -> Arc<rustls::crypto::CryptoProvider> {
    let mut p = aws_lc_rs::default_provider();
    p.kx_groups = vec![aws_lc_rs::kx_group::MLKEM1024];
    Arc::new(p)
}

fn client(ca: &str, port: &str) -> Res<()> {
    let mut roots = rustls::RootCertStore::empty();
    for c in CertificateDer::pem_file_iter(ca)? {
        roots.add(c?)?;
    }
    let cfg = rustls::ClientConfig::builder_with_provider(provider())
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_root_certificates(roots)
        .with_no_client_auth();
    let conn = rustls::ClientConnection::new(Arc::new(cfg), "localhost".try_into()?)?;
    let tcp = TcpStream::connect(format!("127.0.0.1:{port}"))?;
    let mut tls = rustls::StreamOwned::new(conn, tcp);
    tls.write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")?;
    let mut out = String::new();
    tls.read_to_string(&mut out)?;
    print!("{out}");
    Ok(())
}

fn answer(cfg: Arc<rustls::ServerConfig>, tcp: TcpStream) -> Res<()> {
    let mut tls = rustls::StreamOwned::new(rustls::ServerConnection::new(cfg)?, tcp);
    let mut head = Vec::new();
    let mut buf = [0u8; 1024];
    while !head.ends_with(b"\r\n\r\n") {
        let n = tls.read(&mut buf)?;
        if n == 0 {
            return Ok(());
        }
        head.extend_from_slice(&buf[..n]);
    }
    tls.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 18\r\nConnection: close\r\n\r\nhello from rustls\n")?;
    tls.conn.send_close_notify();
    tls.flush()?;
    Ok(())
}

fn server(cert: &str, key: &str, port: &str) -> Res<()> {
    let chain = CertificateDer::pem_file_iter(cert)?.collect::<Result<Vec<_>, _>>()?;
    let cfg = Arc::new(
        rustls::ServerConfig::builder_with_provider(provider())
            .with_protocol_versions(&[&rustls::version::TLS13])?
            .with_no_client_auth()
            .with_single_cert(chain, PrivateKeyDer::from_pem_file(key)?)?,
    );
    for tcp in TcpListener::bind(format!("127.0.0.1:{port}"))?.incoming() {
        if let Err(e) = answer(cfg.clone(), tcp?) {
            eprintln!("connection: {e}");
        }
    }
    Ok(())
}

fn main() -> Res<()> {
    let a: Vec<String> = std::env::args().collect();
    let a: Vec<&str> = a.iter().map(String::as_str).collect();
    match a[1..] {
        ["client", ca, port] => client(ca, port),
        ["server", cert, key, port] => server(cert, key, port),
        _ => Err("usage: client CA PORT | server CERT KEY PORT".into()),
    }
}
