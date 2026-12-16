// SPDX-License-Identifier: MIT
//! Local Root CA generation, wildcard `*.rsl.local` TLS certificate management,
//! RenkuOS trust store installation, and pure-Rust `rustls` TLS termination for
//! Auto-HTTPS (`https://*.rsl.local`).

use std::fs::{self, OpenOptions};
use std::io::{self, Read, Write};
use std::net::TcpStream;
use std::os::fd::AsRawFd;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};
use rustls::ServerConnection;
use rustls_pki_types::pem::PemObject;
use rustls_pki_types::{CertificateDer, PrivateKeyDer};

const TLS_IDLE_TIMEOUT: Duration = Duration::from_secs(60);
const RENKU_NON_PACKAGED_CERTS_DIR: &str = "/boot/system/non-packaged/data/ssl/certs";
const RENKU_HOME_CERTS_DIR: &str = "/boot/home/config/non-packaged/data/ssl/certs";
const RENKU_SYSTEM_CA_BUNDLE: &str = "/boot/system/data/ssl/CARootCertificates.pem";
const RENKU_USER_SETUP_ENV: &str = "/boot/home/config/settings/boot/UserSetupEnvironment";
const CA_ENV_BEGIN: &str = "# BEGIN RSL CA";
const CA_ENV_END: &str = "# END RSL CA";

/// Paths to the local RSL Root CA and wildcard `*.rsl.local` leaf certificate.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TlsCertPaths {
    pub ca_cert: PathBuf,
    pub ca_key: PathBuf,
    pub leaf_cert: PathBuf,
    pub leaf_key: PathBuf,
}

impl TlsCertPaths {
    #[must_use]
    pub fn in_config_dir(config_dir: &Path) -> Self {
        let dir = config_dir.join("certs");
        Self {
            ca_cert: dir.join("rsl-ca.crt"),
            ca_key: dir.join("rsl-ca.key"),
            leaf_cert: dir.join("rsl-wildcard.crt"),
            leaf_key: dir.join("rsl-wildcard.key"),
        }
    }

    #[must_use]
    pub fn all_exist(&self) -> bool {
        self.ca_cert.is_file()
            && self.ca_key.is_file()
            && self.leaf_cert.is_file()
            && self.leaf_key.is_file()
    }
}

fn run_openssl(args: &[&str]) -> Result<String> {
    let out = Command::new("openssl")
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .context("failed to execute `openssl` CLI")?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        bail!("openssl {:?} failed: {}", args, stderr.trim());
    }
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

fn chmod_0600(path: &Path) {
    let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o600));
}

/// Ensure a local Root CA and wildcard `*.rsl.local` certificate exist under `<config_dir>/certs/`.
pub fn ensure_local_tls_certs(config_dir: &Path) -> Result<TlsCertPaths> {
    let paths = TlsCertPaths::in_config_dir(config_dir);
    if paths.all_exist() {
        return Ok(paths);
    }

    let cert_dir = paths
        .ca_cert
        .parent()
        .ok_or_else(|| anyhow::anyhow!("invalid cert dir"))?;
    fs::create_dir_all(cert_dir)
        .with_context(|| format!("failed to create '{}'", cert_dir.display()))?;
    let _ = fs::set_permissions(cert_dir, fs::Permissions::from_mode(0o700));

    let pid = std::process::id();
    let ca_ext = cert_dir.join(format!(".rsl-ca-{pid}.cnf"));
    let leaf_ext = cert_dir.join(format!(".rsl-leaf-{pid}.cnf"));
    let leaf_csr = cert_dir.join(format!(".rsl-leaf-{pid}.csr"));
    let ca_srl = cert_dir.join("rsl-ca.srl");

    let ca_cfg = "\
[req]
distinguished_name = dn
x509_extensions = v3_ca
prompt = no
[dn]
CN = RSL Local Development CA
O = RenkuOS
[v3_ca]
basicConstraints = critical,CA:TRUE,pathlen:0
keyUsage = critical,keyCertSign,cRLSign
subjectKeyIdentifier = hash
";
    let leaf_cfg = "\
[req]
distinguished_name = dn
req_extensions = v3_req
prompt = no
[dn]
CN = *.rsl.local
O = RenkuOS
[v3_req]
basicConstraints = CA:FALSE
keyUsage = critical,digitalSignature,keyEncipherment
extendedKeyUsage = serverAuth
subjectAltName = DNS:rsl.local,DNS:*.rsl.local,DNS:*.*.rsl.local
";

    let res = (|| -> Result<()> {
        fs::write(&ca_ext, ca_cfg)?;
        fs::write(&leaf_ext, leaf_cfg)?;

        // 1. Generate Root CA key + self-signed certificate (ECDSA P-256, 10 years).
        if !paths.ca_cert.is_file() || !paths.ca_key.is_file() {
            let ca_key_s = paths.ca_key.to_string_lossy().into_owned();
            let ca_cert_s = paths.ca_cert.to_string_lossy().into_owned();
            let ca_ext_s = ca_ext.to_string_lossy().into_owned();
            run_openssl(&[
                "ecparam",
                "-name",
                "prime256v1",
                "-genkey",
                "-noout",
                "-out",
                &ca_key_s,
            ])?;
            chmod_0600(&paths.ca_key);
            run_openssl(&[
                "req",
                "-x509",
                "-new",
                "-key",
                &ca_key_s,
                "-sha256",
                "-days",
                "3650",
                "-config",
                &ca_ext_s,
                "-out",
                &ca_cert_s,
            ])?;
        }

        // 2. Generate wildcard leaf key + CSR and sign with our Root CA (825 days).
        let leaf_key_s = paths.leaf_key.to_string_lossy().into_owned();
        let leaf_csr_s = leaf_csr.to_string_lossy().into_owned();
        let leaf_cert_s = paths.leaf_cert.to_string_lossy().into_owned();
        let leaf_ext_s = leaf_ext.to_string_lossy().into_owned();
        let ca_cert_s = paths.ca_cert.to_string_lossy().into_owned();
        let ca_key_s = paths.ca_key.to_string_lossy().into_owned();
        let ca_srl_s = ca_srl.to_string_lossy().into_owned();

        run_openssl(&[
            "ecparam",
            "-name",
            "prime256v1",
            "-genkey",
            "-noout",
            "-out",
            &leaf_key_s,
        ])?;
        chmod_0600(&paths.leaf_key);
        run_openssl(&[
            "req",
            "-new",
            "-key",
            &leaf_key_s,
            "-config",
            &leaf_ext_s,
            "-out",
            &leaf_csr_s,
        ])?;
        run_openssl(&[
            "x509",
            "-req",
            "-in",
            &leaf_csr_s,
            "-CA",
            &ca_cert_s,
            "-CAkey",
            &ca_key_s,
            "-CAcreateserial",
            "-CAserial",
            &ca_srl_s,
            "-days",
            "825",
            "-sha256",
            "-extfile",
            &leaf_ext_s,
            "-extensions",
            "v3_req",
            "-out",
            &leaf_cert_s,
        ])?;
        Ok(())
    })();

    let _ = fs::remove_file(&ca_ext);
    let _ = fs::remove_file(&leaf_ext);
    let _ = fs::remove_file(&leaf_csr);
    res?;
    Ok(paths)
}

/// Build a pure-Rust `rustls::ServerConfig` serving the wildcard `*.rsl.local` certificate chain.
pub fn build_server_config(paths: &TlsCertPaths) -> Result<Arc<rustls::ServerConfig>> {
    let mut certs: Vec<CertificateDer<'static>> =
        CertificateDer::pem_file_iter(&paths.leaf_cert)
            .with_context(|| format!("failed reading '{}'", paths.leaf_cert.display()))?
            .collect::<std::result::Result<Vec<_>, _>>()
            .context("invalid PEM in leaf certificate")?;
    let ca_certs: Vec<CertificateDer<'static>> = CertificateDer::pem_file_iter(&paths.ca_cert)
        .with_context(|| format!("failed reading '{}'", paths.ca_cert.display()))?
        .collect::<std::result::Result<Vec<_>, _>>()
        .context("invalid PEM in CA certificate")?;
    certs.extend(ca_certs);

    let key = PrivateKeyDer::from_pem_file(&paths.leaf_key)
        .with_context(|| format!("failed reading '{}'", paths.leaf_key.display()))?;

    let mut cfg =
        rustls::ServerConfig::builder_with_provider(Arc::new(rustls_rustcrypto::provider()))
            .with_safe_default_protocol_versions()
            .context("failed configuring rustls protocol versions")?
            .with_no_client_auth()
            .with_single_cert(certs, key)
            .context("failed loading RSL wildcard TLS certificate/key")?;
    cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(Arc::new(cfg))
}

/// Install `ca_cert` into the RenkuOS OpenSSL trust store directory (`<subject_hash>.0`),
/// generate a combined `ca-bundle.pem` (system roots + RSL CA) for `libcurl` / WebPositive,
/// and export `CURL_CA_BUNDLE` / `SSL_CERT_FILE` in `UserSetupEnvironment`.
pub fn install_ca_in_renku_trust_store(ca_cert: &Path) -> Result<PathBuf> {
    let ca_s = ca_cert.to_string_lossy().into_owned();
    let hash = run_openssl(&["x509", "-noout", "-subject_hash", "-in", &ca_s])?;
    let hash = hash.trim();
    if hash.is_empty() || !hash.bytes().all(|b| b.is_ascii_hexdigit()) {
        bail!("unexpected openssl subject_hash output: '{hash}'");
    }

    let pem = fs::read(ca_cert)
        .with_context(|| format!("failed to read CA cert '{}'", ca_cert.display()))?;

    // Build combined CA bundle (system CARootCertificates.pem + RSL CA) for libcurl / WebPositive.
    if let Some(cert_dir) = ca_cert.parent() {
        let bundle_path = cert_dir.join("ca-bundle.pem");
        let mut combined = fs::read(RENKU_SYSTEM_CA_BUNDLE).unwrap_or_default();
        if !combined.is_empty() && !combined.ends_with(b"\n") {
            combined.push(b'\n');
        }
        combined.extend_from_slice(&pem);
        let _ = fs::write(&bundle_path, &combined);
        let _ = update_user_setup_env_ca_bundle(Path::new(RENKU_USER_SETUP_ENV), &bundle_path);
    }

    let mut last_err = None;
    for dir_str in [RENKU_NON_PACKAGED_CERTS_DIR, RENKU_HOME_CERTS_DIR] {
        let dir = Path::new(dir_str);
        if let Err(e) = fs::create_dir_all(dir) {
            last_err = Some(e);
            continue;
        }
        let dst = dir.join(format!("{hash}.0"));
        match OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .open(&dst)
            .and_then(|mut f| f.write_all(&pem))
        {
            Ok(()) => return Ok(dst),
            Err(e) => last_err = Some(e),
        }
    }
    Err(anyhow::anyhow!(
        "failed to install CA into RenkuOS trust store: {:?}",
        last_err
    ))
}

fn update_user_setup_env_ca_bundle(env_path: &Path, bundle_path: &Path) -> io::Result<()> {
    if let Some(parent) = env_path.parent() {
        fs::create_dir_all(parent)?;
    }
    let existing = fs::read_to_string(env_path).unwrap_or_default();
    let mut kept = Vec::new();
    let mut in_block = false;
    for line in existing.lines() {
        if line.trim() == CA_ENV_BEGIN {
            in_block = true;
            continue;
        }
        if line.trim() == CA_ENV_END {
            in_block = false;
            continue;
        }
        if !in_block {
            kept.push(line);
        }
    }
    let mut out = kept.join("\n");
    if !out.is_empty() && !out.ends_with('\n') {
        out.push('\n');
    }
    let b = bundle_path.display();
    out.push_str(&format!(
        "{CA_ENV_BEGIN}\nexport CURL_CA_BUNDLE=\"{b}\"\nexport SSL_CERT_FILE=\"{b}\"\n{CA_ENV_END}\n"
    ));
    fs::write(env_path, out)
}

fn set_fd_nonblocking(fd: libc::c_int) {
    unsafe {
        let flags = libc::fcntl(fd, libc::F_GETFL);
        if flags >= 0 {
            let _ = libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK);
        }
    }
}

/// Terminate TLS on `client` using `tls_cfg` and bidirectionally splice plaintext bytes
/// with `upstream` using a single non-blocking `poll(2)` loop.
pub fn splice_tls_stream<T: Read + Write + AsRawFd>(
    mut client: TcpStream,
    mut upstream: T,
    tls_cfg: Arc<rustls::ServerConfig>,
) {
    let Ok(mut conn) = ServerConnection::new(tls_cfg) else {
        return;
    };
    let _ = client.set_nonblocking(true);
    let _ = client.set_nodelay(true);
    set_fd_nonblocking(upstream.as_raw_fd());

    let mut to_upstream: Vec<u8> = Vec::new();
    let mut to_upstream_off: usize = 0;
    let mut client_eof = false;
    let mut upstream_eof = false;
    let mut sent_close_notify = false;
    let mut tmp = [0u8; 16_384];
    let mut last_activity = Instant::now();

    loop {
        if last_activity.elapsed() >= TLS_IDLE_TIMEOUT {
            break;
        }

        // 1. Flush any encrypted TLS bytes queued for the client.
        while conn.wants_write() {
            match conn.write_tls(&mut client) {
                Ok(0) => {
                    client_eof = true;
                    break;
                }
                Ok(_) => {
                    last_activity = Instant::now();
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                Err(_) => return,
            }
        }

        // 2. Flush any decrypted client bytes queued for upstream.
        while to_upstream_off < to_upstream.len() {
            match upstream.write(&to_upstream[to_upstream_off..]) {
                Ok(0) => {
                    upstream_eof = true;
                    break;
                }
                Ok(n) => {
                    to_upstream_off += n;
                    last_activity = Instant::now();
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                Err(_) => return,
            }
        }
        if to_upstream_off == to_upstream.len() {
            to_upstream.clear();
            to_upstream_off = 0;
        }

        if upstream_eof && !sent_close_notify {
            conn.send_close_notify();
            sent_close_notify = true;
            while conn.wants_write() {
                match conn.write_tls(&mut client) {
                    Ok(0) => break,
                    Ok(_) => {}
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                    Err(_) => return,
                }
            }
        }

        if (client_eof && to_upstream.is_empty()) || (upstream_eof && !conn.wants_write()) {
            break;
        }

        // 3. Poll both fds until readable or writable as needed.
        let mut client_ev: i16 = 0;
        if !client_eof && to_upstream.len() < 65_536 {
            client_ev |= libc::POLLIN;
        }
        if conn.wants_write() {
            client_ev |= libc::POLLOUT;
        }
        let mut up_ev: i16 = 0;
        if !upstream_eof && !conn.is_handshaking() {
            up_ev |= libc::POLLIN;
        }
        if !to_upstream.is_empty() {
            up_ev |= libc::POLLOUT;
        }

        let mut pfds = [
            libc::pollfd {
                fd: client.as_raw_fd(),
                events: client_ev,
                revents: 0,
            },
            libc::pollfd {
                fd: upstream.as_raw_fd(),
                events: up_ev,
                revents: 0,
            },
        ];
        let prc = unsafe { libc::poll(pfds.as_mut_ptr(), 2, 250) };
        if prc < 0 {
            if io::Error::last_os_error().kind() == io::ErrorKind::Interrupted {
                continue;
            }
            break;
        }
        if prc == 0 {
            continue;
        }

        // 4. Read TLS records from client and decrypt into `to_upstream`.
        if (pfds[0].revents & (libc::POLLIN | libc::POLLHUP | libc::POLLERR)) != 0 && !client_eof {
            match conn.read_tls(&mut client) {
                Ok(0) => {
                    client_eof = true;
                }
                Ok(_) => {
                    last_activity = Instant::now();
                    if conn.process_new_packets().is_err() {
                        break;
                    }
                    loop {
                        match conn.reader().read(&mut tmp) {
                            Ok(0) => {
                                client_eof = true;
                                break;
                            }
                            Ok(n) => to_upstream.extend_from_slice(&tmp[..n]),
                            Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                            Err(_) => {
                                client_eof = true;
                                break;
                            }
                        }
                    }
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
                Err(_) => break,
            }
        }

        // 5. Read plaintext from upstream and encrypt into `conn.writer()`.
        if (pfds[1].revents & (libc::POLLIN | libc::POLLHUP | libc::POLLERR)) != 0
            && !upstream_eof
            && !conn.is_handshaking()
        {
            match upstream.read(&mut tmp) {
                Ok(0) => {
                    upstream_eof = true;
                }
                Ok(n) => {
                    last_activity = Instant::now();
                    if conn.writer().write_all(&tmp[..n]).is_err() {
                        break;
                    }
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
                Err(_) => {
                    upstream_eof = true;
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustls::RootCertStore;
    use rustls_pki_types::ServerName;
    use std::net::TcpListener;
    use std::thread;

    #[test]
    fn test_local_ca_wildcard_cert_and_tls_splice_roundtrip() {
        let dir = std::env::temp_dir().join(format!("rsl-tls-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        let paths = ensure_local_tls_certs(&dir).unwrap();
        assert!(paths.all_exist());
        // Calling a second time is idempotent.
        let paths2 = ensure_local_tls_certs(&dir).unwrap();
        assert_eq!(paths, paths2);

        let srv_cfg = build_server_config(&paths).unwrap();

        // Start mock HTTP backend
        let backend = TcpListener::bind("127.0.0.1:0").unwrap();
        let backend_addr = backend.local_addr().unwrap();
        let backend_thr = thread::spawn(move || {
            let (mut s, _) = backend.accept().unwrap();
            let mut buf = [0u8; 64];
            let n = s.read(&mut buf).unwrap();
            assert!(String::from_utf8_lossy(&buf[..n]).starts_with("GET / HTTP/1.1"));
            s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nOK")
                .unwrap();
        });

        // Start TLS terminator forwarding to mock HTTP backend
        let tls_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let tls_addr = tls_listener.local_addr().unwrap();
        let tls_thr = thread::spawn(move || {
            let (client, _) = tls_listener.accept().unwrap();
            let up = TcpStream::connect(backend_addr).unwrap();
            splice_tls_stream(client, up, srv_cfg);
        });

        // Connect as a TLS client trusting ONLY our generated Root CA for `web1.rsl.local`
        let mut roots = RootCertStore::empty();
        for cert in CertificateDer::pem_file_iter(&paths.ca_cert).unwrap() {
            roots.add(cert.unwrap()).unwrap();
        }
        let client_cfg = Arc::new(
            rustls::ClientConfig::builder_with_provider(Arc::new(rustls_rustcrypto::provider()))
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_root_certificates(roots)
                .with_no_client_auth(),
        );
        let sni = ServerName::try_from("web1.rsl.local").unwrap();
        let conn = rustls::ClientConnection::new(client_cfg, sni).unwrap();
        let sock = TcpStream::connect(tls_addr).unwrap();
        let mut tls_stream = rustls::StreamOwned::new(conn, sock);
        tls_stream
            .write_all(b"GET / HTTP/1.1\r\nHost: web1.rsl.local\r\n\r\n")
            .unwrap();
        tls_stream.flush().unwrap();

        let mut resp = Vec::new();
        let _ = tls_stream.read_to_end(&mut resp);
        let resp_s = String::from_utf8_lossy(&resp);
        assert!(resp_s.contains("200 OK"), "unexpected TLS response: {resp_s}");
        assert!(resp_s.ends_with("OK"));

        backend_thr.join().unwrap();
        tls_thr.join().unwrap();
        let _ = fs::remove_dir_all(&dir);
    }
}
