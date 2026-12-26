//! How endpoints of the bunker and its clients talk to each other.

use std::sync::Arc;

use iroh::endpoint::{Builder, Endpoint, presets::Preset};
use rustls::crypto::aws_lc_rs::{self, kx_group};

/// A builder for an endpoint that prefers a post-quantum key exchange.
///
/// Every endpoint of this crate should start from here instead of
/// [`Endpoint::builder`].
pub fn endpoint_builder(preset: impl Preset) -> Builder {
    // The order is set here because the provider only puts the hybrid
    // group first when rustls is built with `prefer-post-quantum`. The
    // classical groups stay for peers and relays that lack the hybrid one.
    let mut provider = aws_lc_rs::default_provider();
    provider.kx_groups = vec![
        kx_group::X25519MLKEM768,
        kx_group::X25519,
        kx_group::SECP256R1,
        kx_group::SECP384R1,
    ];
    Endpoint::builder(preset).crypto_provider(Arc::new(provider))
}

#[cfg(test)]
mod tests {
    use iroh::endpoint::{Connection, presets};
    use rustls::NamedGroup;

    use super::*;

    const ALPN: &[u8] = b"bunker-test/transport";

    fn key_exchange(conn: &Connection) -> NamedGroup {
        conn.handshake_data()
            .unwrap()
            .downcast::<noq::crypto::rustls::HandshakeData>()
            .unwrap()
            .negotiated_key_exchange_group
            .unwrap()
    }

    async fn connect(client: Builder) -> NamedGroup {
        let server = endpoint_builder(presets::Minimal)
            .alpns(vec![ALPN.to_vec()])
            .bind()
            .await
            .unwrap();
        let client = client.bind().await.unwrap();
        let accept = tokio::spawn({
            let server = server.clone();
            async move { server.accept().await.unwrap().await.unwrap() }
        });
        let conn = client.connect(server.addr(), ALPN).await.unwrap();
        let group = key_exchange(&conn);
        assert_eq!(key_exchange(&accept.await.unwrap()), group);
        group
    }

    #[tokio::test]
    async fn key_exchange_is_post_quantum() {
        let group = connect(endpoint_builder(presets::Minimal)).await;
        assert_eq!(group, NamedGroup::X25519MLKEM768);
    }

    #[tokio::test]
    async fn classical_client_still_connects() {
        let mut provider = aws_lc_rs::default_provider();
        provider.kx_groups = vec![kx_group::X25519];
        let client = Endpoint::builder(presets::Minimal).crypto_provider(provider.into());
        assert_eq!(connect(client).await, NamedGroup::X25519);
    }
}
