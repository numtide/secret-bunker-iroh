//! The socket that systemd connects to for `LoadCredential=`.
//!
//! systemd binds its end to an abstract address that contains the unit
//! and credential name, connects, and reads until EOF. Whatever it reads
//! is the credential. The protocol has no way to report an error, and an
//! empty answer would start the unit with an empty credential. A request
//! we cannot serve is therefore left unanswered until the secret arrives
//! or the unit runs into its start timeout.
//!
//! Closing the connection counts as an empty answer too, and that is
//! what would happen to waiting requests when the daemon restarts. They
//! are therefore handed to systemd's file descriptor store, and the next
//! daemon gets them back.

use std::future::{Future, pending};
use std::io;
use std::os::fd::AsFd as _;
#[cfg(target_os = "linux")]
use std::os::linux::net::SocketAddrExt as _;
use std::os::unix::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use anyhow::Result;
use sd_notify::NotifyState;
use secret_bunker_iroh::replica::Replica;
use tokio::io::{AsyncWriteExt as _, Interest};
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::broadcast::error::RecvError;
use tokio::task::JoinSet;
use tokio::time::sleep;
use zeroize::Zeroizing;

use crate::convention::{self, Peer, SecretPath};
use crate::lookup::{self, Delivered, UnitGroups};

/// systemd fails a unit that gets a credential larger than this.
const MAX_CREDENTIAL: usize = 1024 * 1024;

/// How long to wait before a failed read from the mirror is tried again.
const READ_RETRY: Duration = Duration::from_secs(2);

/// How often to check whether a waiting unit has given up.
const HANGUP_POLL: Duration = Duration::from_millis(500);

/// The name under which waiting requests are kept in the file descriptor
/// store. systemd drops a stored connection when its other end closes,
/// so we never have to remove one ourselves.
pub const REQUEST_FD_NAME: &str = "request";

#[derive(Default)]
pub struct Stats {
    pub served: AtomicU64,
    /// Requests that are waiting for their secret right now.
    pub waiting: AtomicU64,
}

/// A secret that was read for a request, and what the request is
/// recorded with once the unit has the value.
struct Found {
    value: Zeroizing<Vec<u8>>,
    peer: Peer,
    secret: SecretPath,
    version: u64,
}

pub struct Server<U> {
    pub mirror: Arc<Replica>,
    /// Asked which group a unit reads. Without it every unit reads the
    /// group that is named after it.
    pub units: Option<U>,
    pub host: String,
    /// Requests from other users are refused. This is 0 in production,
    /// because systemd connects as root.
    pub trust_uid: u32,
    pub stats: Arc<Stats>,
    pub delivered: Arc<Delivered>,
}

impl<U: UnitGroups> Server<U> {
    /// Serves requests until `stop` completes. `restored` are the
    /// requests that an earlier daemon left waiting.
    pub async fn serve(
        self,
        listener: UnixListener,
        restored: Vec<UnixStream>,
        stop: impl Future<Output = ()>,
    ) -> io::Result<()> {
        let this = Arc::new(self);
        let mut requests = JoinSet::new();
        for stream in restored {
            let this = this.clone();
            requests.spawn(async move { this.handle(stream).await });
        }
        tokio::pin!(stop);
        loop {
            tokio::select! {
                accepted = listener.accept() => {
                    let (stream, _) = accepted?;
                    let this = this.clone();
                    requests.spawn(async move { this.handle(stream).await });
                }
                Some(_) = requests.join_next() => {}
                () = &mut stop => {
                    requests.shutdown().await;
                    return Ok(());
                }
            }
        }
    }

    async fn handle(&self, mut stream: UnixStream) {
        let Some(peer) = self.trusted_peer(&stream) else {
            return;
        };
        self.stats.waiting.fetch_add(1, Ordering::Relaxed);
        let found = tokio::select! {
            found = self.wait_for_secret(&peer, &stream) => Some(found),
            () = closed(&stream) => None,
        };
        self.stats.waiting.fetch_sub(1, Ordering::Relaxed);
        let Some(found) = found else {
            tracing::warn!(
                unit = peer.unit(),
                credential = peer.cred(),
                "the unit gave up waiting for its credential"
            );
            return;
        };
        self.stats.served.fetch_add(1, Ordering::Relaxed);
        match stream.write_all(&found.value).await {
            // Not before the write: a unit that gave up while its request
            // was still in the queue of the socket gets nothing, and must
            // stay outdated so that it is started again.
            Ok(()) => self
                .delivered
                .record(found.peer, found.secret, found.version),
            Err(err) => tracing::warn!(%err, "writing credential"),
        }
        if let Err(err) = stream.shutdown().await {
            tracing::debug!(%err, "closing the credential connection");
        }
    }

    fn trusted_peer(&self, stream: &UnixStream) -> Option<Peer> {
        let uid = match stream.peer_cred() {
            Ok(cred) => cred.uid(),
            Err(err) => {
                tracing::warn!(%err, "refusing credential request: cannot tell who asks");
                return None;
            }
        };
        if uid != self.trust_uid {
            tracing::warn!(uid, "refusing credential request: peer is not trusted");
            return None;
        }
        let peer = peer_of(stream);
        if peer.is_none() {
            tracing::warn!("refusing credential request: peer address is not systemd's");
        }
        peer
    }

    /// Reads the secret for a request, if the mirror has it.
    fn read(&self, peer: &Peer) -> Result<Option<Found>> {
        let candidates = convention::candidates(&self.host, peer);
        // The version is read before the value. If the secret changes in
        // between, the unit is restarted once more than necessary, which
        // is the safe direction.
        let Some((candidate, version)) = lookup::locate(&*self.mirror, &candidates)? else {
            return Ok(None);
        };
        let value = self.mirror.get(&candidate.group, &candidate.name)?;
        let (unit, credential) = (peer.unit(), peer.cred());
        tracing::info!(
            unit,
            credential,
            bunker_group = candidate.group,
            bunker_secret = candidate.name,
            "served credential"
        );
        // We send it anyway. systemd then fails the unit at once, which
        // is easier to notice than a unit that waits.
        if value.len() > MAX_CREDENTIAL {
            tracing::warn!(
                unit,
                credential,
                bytes = value.len(),
                "credential exceeds systemd's limit of 1 MiB, the unit will fail"
            );
        }
        Ok(Some(Found {
            value,
            peer: peer.clone(),
            secret: candidate,
            version,
        }))
    }

    /// Returns the request with the group that its unit reads.
    async fn placed(&self, peer: &Peer) -> Result<Peer> {
        let group = match &self.units {
            Some(units) => units.group(peer.unit()).await?,
            None => None,
        };
        Ok(peer.clone().in_group(group))
    }

    async fn wait_for_secret(&self, peer: &Peer, stream: &UnixStream) -> Found {
        // Subscribed before the first look into the mirror, so that no
        // change is missed in between.
        let mut events = self.mirror.subscribe();
        let mut reported = false;
        let mut placed = None;
        loop {
            let read = match &placed {
                Some(peer) => self.read(peer),
                None => match self.placed(peer).await {
                    Ok(peer) => {
                        let read = self.read(&peer);
                        placed = Some(peer);
                        read
                    }
                    Err(err) => Err(err.context("asking systemd for the unit's group")),
                },
            };
            let (reason, read_failed) = match read {
                Ok(Some(found)) => return found,
                Ok(None) => ("no such secret in the mirror".to_owned(), false),
                Err(err) => (format!("{err:#}"), true),
            };
            if !reported {
                let (unit, credential) = (peer.unit(), peer.cred());
                tracing::warn!(unit, credential, reason, "waiting for credential");
                reported = true;
                let store = [NotifyState::FdStore, NotifyState::FdName(REQUEST_FD_NAME)];
                if let Err(err) = sd_notify::notify_with_fds(&store, &[stream.as_fd()]) {
                    tracing::warn!(%err, "the request will not survive a restart of the daemon");
                }
            }
            tokio::select! {
                // Any change in the mirror is a reason to look again.
                event = events.recv() => if let Err(RecvError::Closed) = event {
                    // The mirror is shutting down, and so is this task.
                    pending::<()>().await;
                },
                // A read can fail while the mirror is in the middle of a
                // key rotation. No event says when that is over.
                () = sleep(READ_RETRY), if read_failed => {}
            }
        }
    }
}

/// Returns when the other end has closed the connection. systemd does
/// that when the unit runs into its start timeout.
///
/// systemd shuts down its sending side right after it connects, so the
/// connection looks readable from the start and tells us nothing. What
/// is left is to ask now and then whether writing is still possible.
async fn closed(stream: &UnixStream) {
    loop {
        match stream.ready(Interest::WRITABLE).await {
            Ok(ready) if !ready.is_write_closed() => sleep(HANGUP_POLL).await,
            Ok(_) | Err(_) => return,
        }
    }
}

/// systemd names the unit and the credential in the abstract address it
/// connects from. Only Linux has such addresses.
fn peer_of(stream: &UnixStream) -> Option<Peer> {
    let addr: SocketAddr = stream.peer_addr().ok()?.into();
    #[cfg(target_os = "linux")]
    let name = addr.as_abstract_name();
    #[cfg(not(target_os = "linux"))]
    let name = addr.as_pathname().and(None::<&[u8]>);
    convention::parse_peer(name?)
}
