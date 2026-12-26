//! Client: connects to a bunker by EndpointId and issues requests.

use std::time::Duration;

use anyhow::{Context, Result, bail};
use iroh::endpoint::presets;
use iroh::{Endpoint, EndpointAddr, SecretKey};
use iroh_mdns_address_lookup::MdnsAddressLookup;
use tokio::time::timeout;
use zeroize::Zeroize;

use crate::proto::{self, Request, Response};

const CLOSE_TIMEOUT: Duration = Duration::from_millis(100);

pub struct Client {
    // Dropping the endpoint would take the connection with it.
    _endpoint: Endpoint,
    conn: iroh::endpoint::Connection,
}

impl Client {
    /// Connect using the n0 preset (relays + DNS/pkarr lookup, so a bare
    /// EndpointId works across NATs) plus mDNS lookup (resolve-only) for
    /// bunkers on the local network with no internet at all.
    pub async fn connect(secret: SecretKey, addr: impl Into<EndpointAddr>) -> Result<Self> {
        let endpoint = crate::transport::endpoint_builder(presets::N0)
            .secret_key(secret)
            .address_lookup(MdnsAddressLookup::builder().advertise(false))
            .bind()
            .await
            .context("binding client endpoint")?;
        Self::with_endpoint(endpoint, addr).await
    }

    /// Connect over an existing endpoint (used by tests and embedders).
    pub async fn with_endpoint(endpoint: Endpoint, addr: impl Into<EndpointAddr>) -> Result<Self> {
        let conn = endpoint
            .connect(addr, proto::ALPN)
            .await
            .context("connecting to bunker")?;
        Ok(Client {
            _endpoint: endpoint,
            conn,
        })
    }

    /// One request per bidirectional stream. The encode/decode buffers may
    /// carry secret plaintext (Put and Secret), so they are scrubbed once
    /// used.
    pub async fn request(&self, req: &Request) -> Result<Response> {
        let (mut send, mut recv) = self
            .conn
            .open_bi()
            .await
            .context("opening request stream")?;
        let mut encoded = proto::encode(req)?;
        let sent = send.write_all(&encoded).await;
        encoded.zeroize();
        sent.context("sending request")?;
        send.finish().context("finishing request stream")?;
        let mut bytes = recv
            .read_to_end(proto::MAX_MSG)
            .await
            .context("reading response")?;
        let response = proto::decode(&bytes).context("decoding response");
        bytes.zeroize();
        response
    }

    /// Sends many requests in few round trips. The replies come in the
    /// order of the requests.
    pub async fn batch(&self, requests: &[Request]) -> Result<Vec<Response>> {
        let mut responses = Vec::with_capacity(requests.len());
        for chunk in requests.chunks(proto::MAX_BATCH) {
            match self.request(&Request::Batch(chunk.to_vec())).await? {
                Response::Batch(replies) if replies.len() == chunk.len() => {
                    responses.extend(replies);
                }
                _ => bail!("batch: unexpected reply from the bunker (is it too old?)"),
            }
        }
        Ok(responses)
    }

    /// Tells the bunker that the client is done. The endpoint is dropped
    /// without a graceful close, which suits a command that then exits.
    pub async fn close(self) {
        let sent = self.conn.stats().udp_tx.datagrams;
        self.conn.close(0u32.into(), b"done");
        // All replies are in, so the close only lets the bunker free the
        // connection early, and it is enough that the close frame has left.
        // `Endpoint::close` would also wait until the bunker and every
        // relay that the endpoint probes have answered, which a command
        // that runs once should not spend.
        let left = async {
            while self.conn.stats().udp_tx.datagrams == sent {
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        };
        let _ = timeout(CLOSE_TIMEOUT, left).await;
    }
}

#[cfg(test)]
mod tests {
    use std::net::UdpSocket;
    use std::time::Instant;

    use iroh::TransportAddr;
    use iroh::endpoint::{ConnectionError, presets};

    use super::*;

    /// A client also talks to relays, which answer late or not at all.
    #[tokio::test]
    async fn close_tells_the_bunker_without_waiting_for_other_peers() {
        let server = Endpoint::builder(presets::Minimal)
            .alpns(vec![proto::ALPN.to_vec()])
            .bind()
            .await
            .unwrap();
        let closed = tokio::spawn({
            let server = server.clone();
            async move {
                let conn = server.accept().await.unwrap().await.unwrap();
                conn.closed().await
            }
        });

        let endpoint = Endpoint::bind(presets::Minimal).await.unwrap();
        let silent = UdpSocket::bind("127.0.0.1:0").unwrap();
        let silent_addr = EndpointAddr::from_parts(
            SecretKey::generate().public(),
            [TransportAddr::Ip(silent.local_addr().unwrap())],
        );
        tokio::spawn({
            let endpoint = endpoint.clone();
            async move { endpoint.connect(silent_addr, proto::ALPN).await }
        });
        let client = Client::with_endpoint(endpoint, server.addr())
            .await
            .unwrap();

        let start = Instant::now();
        client.close().await;
        let took = start.elapsed();

        let reason = timeout(Duration::from_secs(5), closed).await.unwrap();
        assert!(
            matches!(reason.unwrap(), ConnectionError::ApplicationClosed(_)),
            "the bunker did not hear of the close"
        );
        assert!(took < Duration::from_millis(50), "close took {took:?}");
    }
}
