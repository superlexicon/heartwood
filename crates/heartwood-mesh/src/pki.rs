use std::net::{IpAddr, Ipv4Addr};
use std::path::Path;

use anyhow::Result;
use rcgen::{BasicConstraints, Certificate, CertificateParams, DnType, IsCa, KeyPair, SanType};
use tonic::transport::{Certificate as TonicCert, ClientTlsConfig, Identity, ServerTlsConfig};

pub const MESH_TLS_DOMAIN: &str = "cluster.internal";

/// Ensures `rustls` has its process-wide `ring` crypto provider installed.
#[allow(deprecated)]
pub fn ensure_rustls_crypto_provider() {
    let _ = rustls::crypto::ring::default_provider().install_default();
}

/// Per-platform Root Certificate Authority enforcing strict cryptographic blast-radius isolation.
/// Nodes from an unrelated platform possess a different Root CA and fail mTLS handshake immediately.
pub struct PlatformRootCa {
    platform_name: String,
    ca_key: KeyPair,
    ca_cert: Certificate,
    ca_pem: String,
}

#[derive(Debug, Clone)]
pub struct NodeMtlsIdentity {
    pub platform_name: String,
    pub node_id: u64,
    pub ca_pem: String,
    pub cert_pem: String,
    pub key_pem: String,
}

/// SPIFFE X.509 mTLS client identity issued to a registered superadmin (`spiffe://<platform>/admin/<label>`)
/// for authenticating against the node's TLS 1.3 mTLS `admin_listen` port.
#[derive(Debug, Clone)]
pub struct AdminClientMtlsIdentity {
    pub platform_name: String,
    pub admin_label: String,
    pub ca_pem: String,
    pub cert_pem: String,
    pub key_pem: String,
}

fn write_private_pem_0600(path: &Path, pem: &str) -> Result<()> {
    let mut opts = std::fs::OpenOptions::new();
    opts.create(true).write(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    use std::io::Write;
    let mut f = opts.open(path)?;
    f.write_all(pem.as_bytes())?;
    f.sync_all()?;
    Ok(())
}

impl PlatformRootCa {
    pub fn generate(platform_name: impl Into<String>) -> Result<Self> {
        ensure_rustls_crypto_provider();
        let platform_name = platform_name.into();
        let ca_key = KeyPair::generate()?;
        let mut params = CertificateParams::default();
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        params
            .distinguished_name
            .push(DnType::CommonName, format!("{platform_name}-root-ca"));
        let ca_cert = params.self_signed(&ca_key)?;
        let ca_pem = ca_cert.pem();

        Ok(Self {
            platform_name,
            ca_key,
            ca_cert,
            ca_pem,
        })
    }

    pub fn ca_pem(&self) -> &str {
        &self.ca_pem
    }

    pub fn ca_key_pem(&self) -> String {
        self.ca_key.serialize_pem()
    }

    /// Exports the Root CA private key to an air-gapped `0600` PEM file (`offline_root_ca.key`)
    /// so operators can issue Day-2 validator / Elastic Standby / admin SPIFFE mTLS certificates
    /// months or years after `hwood init` without re-keying `ca.crt`.
    pub fn export_offline_ca_key_0600(&self, key_path: impl AsRef<Path>) -> Result<()> {
        let mut pem = self.ca_key.serialize_pem();
        let res = write_private_pem_0600(key_path.as_ref(), &pem);
        for b in unsafe { pem.as_bytes_mut() } {
            unsafe { std::ptr::write_volatile(b, 0) };
        }
        std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
        res
    }

    /// Reloads an existing `PlatformRootCa` from `ca.crt` and air-gapped `offline_root_ca.key`
    /// for Day-2 `hwood issue-node-cert` / `hwood issue-admin-cert` ceremonies.
    pub fn from_pem(
        platform_name: impl Into<String>,
        ca_cert_pem: &str,
        ca_key_pem: &str,
    ) -> Result<Self> {
        ensure_rustls_crypto_provider();
        let platform_name = platform_name.into();
        let ca_key = KeyPair::from_pem(ca_key_pem)?;
        let mut params = CertificateParams::default();
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        params
            .distinguished_name
            .push(DnType::CommonName, format!("{platform_name}-root-ca"));
        let ca_cert = params.self_signed(&ca_key)?;
        Ok(Self {
            platform_name,
            ca_key,
            ca_cert,
            ca_pem: ca_cert_pem.to_string(),
        })
    }

    /// Issues a SPIFFE-tagged X.509 certificate for a Core API node (`spiffe://<platform>/node/<id>`).
    pub fn issue_node_identity(
        &self,
        node_id: u64,
        extra_dns_sans: &[String],
    ) -> Result<NodeMtlsIdentity> {
        ensure_rustls_crypto_provider();
        let mut dns_names = vec![
            MESH_TLS_DOMAIN.to_string(),
            "localhost".to_string(),
            format!("node-{node_id}.{MESH_TLS_DOMAIN}"),
        ];
        for s in extra_dns_sans {
            if !dns_names.contains(s) {
                dns_names.push(s.clone());
            }
        }

        let node_key = KeyPair::generate()?;
        let mut params = CertificateParams::new(dns_names)?;
        params
            .subject_alt_names
            .push(SanType::IpAddress(IpAddr::V4(Ipv4Addr::LOCALHOST)));
        params.distinguished_name.push(
            DnType::CommonName,
            format!("spiffe://{}/node/{node_id}", self.platform_name),
        );

        let cert = params.signed_by(&node_key, &self.ca_cert, &self.ca_key)?;
        Ok(NodeMtlsIdentity {
            platform_name: self.platform_name.clone(),
            node_id,
            ca_pem: self.ca_pem.clone(),
            cert_pem: cert.pem(),
            key_pem: node_key.serialize_pem(),
        })
    }

    /// Issues a SPIFFE-tagged X.509 client certificate for a superadmin (`spiffe://<platform>/admin/<label>`)
    /// required to connect to the node's mTLS-protected `admin_listen` port.
    pub fn issue_admin_client_identity(&self, admin_label: &str) -> Result<AdminClientMtlsIdentity> {
        ensure_rustls_crypto_provider();
        let clean = admin_label.trim();
        let dns_names = vec![
            MESH_TLS_DOMAIN.to_string(),
            format!("admin-{clean}.{MESH_TLS_DOMAIN}"),
        ];
        let admin_key = KeyPair::generate()?;
        let mut params = CertificateParams::new(dns_names)?;
        params.distinguished_name.push(
            DnType::CommonName,
            format!("spiffe://{}/admin/{clean}", self.platform_name),
        );
        let cert = params.signed_by(&admin_key, &self.ca_cert, &self.ca_key)?;
        Ok(AdminClientMtlsIdentity {
            platform_name: self.platform_name.clone(),
            admin_label: clean.to_string(),
            ca_pem: self.ca_pem.clone(),
            cert_pem: cert.pem(),
            key_pem: admin_key.serialize_pem(),
        })
    }

    pub fn export_admin_client_pem(
        &self,
        out_dir: impl AsRef<Path>,
        admin_label: &str,
    ) -> Result<AdminClientMtlsIdentity> {
        let dir = out_dir.as_ref();
        std::fs::create_dir_all(dir)?;
        let ident = self.issue_admin_client_identity(admin_label)?;
        std::fs::write(dir.join(format!("{admin_label}.tls.crt")), &ident.cert_pem)?;
        write_private_pem_0600(&dir.join(format!("{admin_label}.tls.key")), &ident.key_pem)?;
        Ok(ident)
    }

    /// Writes `ca.crt` and a single node's `node_<id>.crt` / `0600` `node_<id>.key` with extra DNS/IP SANs.
    pub fn export_node_pem(
        &self,
        certs_dir: impl AsRef<Path>,
        node_id: u64,
        extra_sans: &[String],
    ) -> Result<NodeMtlsIdentity> {
        let dir = certs_dir.as_ref();
        std::fs::create_dir_all(dir)?;
        let ca_path = dir.join("ca.crt");
        if !ca_path.exists() {
            std::fs::write(&ca_path, &self.ca_pem)?;
        }
        let ident = self.issue_node_identity(node_id, extra_sans)?;
        std::fs::write(dir.join(format!("node_{node_id}.crt")), &ident.cert_pem)?;
        write_private_pem_0600(&dir.join(format!("node_{node_id}.key")), &ident.key_pem)?;
        Ok(ident)
    }

    /// Writes `ca.crt` and pre-issued `node_<id>.crt` / `0600` `node_<id>.key` files for multi-process deployments.
    pub fn export_cluster_pem_dir(
        &self,
        certs_dir: impl AsRef<Path>,
        max_nodes: u64,
    ) -> Result<()> {
        let dir = certs_dir.as_ref();
        std::fs::create_dir_all(dir)?;
        std::fs::write(dir.join("ca.crt"), &self.ca_pem)?;
        for id in 1..=max_nodes {
            let ident = self.issue_node_identity(id, &[])?;
            std::fs::write(dir.join(format!("node_{id}.crt")), ident.cert_pem)?;
            write_private_pem_0600(&dir.join(format!("node_{id}.key")), &ident.key_pem)?;
        }
        Ok(())
    }
}

impl NodeMtlsIdentity {
    pub fn load_from_pem_dir(
        platform_name: impl Into<String>,
        node_id: u64,
        certs_dir: impl AsRef<Path>,
    ) -> Result<Self> {
        ensure_rustls_crypto_provider();
        let dir = certs_dir.as_ref();
        let ca_pem = std::fs::read_to_string(dir.join("ca.crt"))?;
        let cert_pem = std::fs::read_to_string(dir.join(format!("node_{node_id}.crt")))?;
        let key_pem = std::fs::read_to_string(dir.join(format!("node_{node_id}.key")))?;
        Ok(Self {
            platform_name: platform_name.into(),
            node_id,
            ca_pem,
            cert_pem,
            key_pem,
        })
    }

    pub fn server_tls_config(&self) -> ServerTlsConfig {
        ensure_rustls_crypto_provider();
        ServerTlsConfig::new()
            .identity(Identity::from_pem(&self.cert_pem, &self.key_pem))
            .client_ca_root(TonicCert::from_pem(&self.ca_pem))
    }

    pub fn client_tls_config(&self) -> ClientTlsConfig {
        ensure_rustls_crypto_provider();
        ClientTlsConfig::new()
            .domain_name(MESH_TLS_DOMAIN)
            .ca_certificate(TonicCert::from_pem(&self.ca_pem))
            .identity(Identity::from_pem(&self.cert_pem, &self.key_pem))
    }
}
