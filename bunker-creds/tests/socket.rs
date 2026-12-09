//! Tests the credential socket with a real bunker and replica. The test
//! client connects from the same kind of abstract address as systemd.

use std::future::pending;
use std::io::Read as _;
use std::os::unix::net::{UnixListener as StdUnixListener, UnixStream as StdUnixStream};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use age::x25519::Identity;
use anyhow::Result;
use bunker_creds::convention::{Peer, SecretPath};
use bunker_creds::lookup::{Delivered, UnitGroups};
use bunker_creds::server::{Server, Stats};
use iroh::address_lookup::MemoryLookup;
use iroh::endpoint::presets;
use iroh::protocol::Router;
use iroh::{Endpoint, SecretKey};
use rustix::net::{AddressFamily, SocketAddrUnix, SocketType, bind, connect, socket};
use rustix::process::getuid;
use secret_bunker_iroh::client::Client;
use secret_bunker_iroh::proto::{ALPN, Request, Response};
use secret_bunker_iroh::replica::Replica;
use secret_bunker_iroh::server::Bunker;
use secret_bunker_iroh::store::Store;
use secret_bunker_iroh::sync::SYNC_ALPN;
use tokio::net::{UnixListener, UnixStream};
use tokio::task::{JoinHandle, spawn_blocking};
use tokio::time::{Instant, sleep, timeout};

struct Fixture {
    _dir: tempfile::TempDir,
    router: Router,
    admin: Client,
    replica: Arc<Replica>,
    socket: PathBuf,
    stats: Arc<Stats>,
    delivered: Arc<Delivered>,
}

async fn ok(client: &Client, req: Request) {
    assert_eq!(client.request(&req).await.unwrap(), Response::Ok);
}

async fn put(client: &Client, group: &str, name: &str, value: &[u8]) {
    let res = client
        .request(&Request::Put {
            group: group.into(),
            name: name.into(),
            value: value.to_vec(),
            expected_version: 0,
        })
        .await
        .unwrap();
    assert_eq!(res, Response::Version { version: 1 });
}

async fn until(what: &str, mut cond: impl FnMut() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(30);
    while !cond() {
        assert!(Instant::now() < deadline, "timed out: {what}");
        sleep(Duration::from_millis(20)).await;
    }
}

/// A systemd in which `foo-setup.service` reads the group of `foo.service`.
struct FakeSystemd;

impl UnitGroups for FakeSystemd {
    async fn group(&self, unit: &str) -> Result<Option<String>> {
        Ok((unit == "foo-setup.service").then(|| "foo".into()))
    }
}

/// Starts a bunker with the groups `host-web1` and `foo`, a replica that
/// can read both, and a credential socket that accepts `trust_uid`.
async fn fixture(trust_uid: u32) -> Fixture {
    fixture_with(trust_uid, Vec::new()).await
}

async fn fixture_with(trust_uid: u32, restored: Vec<UnixStream>) -> Fixture {
    let dir = tempfile::tempdir().unwrap();
    let op = Identity::generate();
    let backup = Identity::generate();
    let admin_key = SecretKey::generate();
    let host_key = SecretKey::generate();

    let mut store = Store::open(&dir.path().join("bunker.sqlite")).unwrap();
    store
        .init(
            &op.to_public().to_string(),
            &backup.to_public().to_string(),
            &admin_key.public().to_string(),
            "admin",
        )
        .unwrap();
    let bunker = Bunker::new(store, op).unwrap();
    let endpoint = Endpoint::bind(presets::Minimal).await.unwrap();
    let router = Router::builder(endpoint)
        .accept(ALPN, bunker.clone())
        .accept(SYNC_ALPN, bunker.sync_handler())
        .spawn();
    let addr = router.endpoint().addr();

    let admin_ep = Endpoint::builder(presets::Minimal)
        .secret_key(admin_key)
        .bind()
        .await
        .unwrap();
    let admin = Client::with_endpoint(admin_ep, addr.clone()).await.unwrap();
    ok(
        &admin,
        Request::AddIdentity {
            name: "web1".into(),
            endpoint_id: host_key.public().to_string(),
            service_admin: false,
        },
    )
    .await;
    for group in ["host-web1", "foo"] {
        ok(&admin, Request::CreateGroup { name: group.into() }).await;
        ok(
            &admin,
            Request::Grant {
                group: group.into(),
                identity: "web1".into(),
                perms: 1,
            },
        )
        .await;
    }

    let replica_ep = Endpoint::builder(presets::Minimal)
        .secret_key(host_key.clone())
        .address_lookup(MemoryLookup::from_endpoint_info([addr.clone()]))
        .bind()
        .await
        .unwrap();
    let replica = Arc::new(
        Replica::builder()
            .store_path(dir.path().join("mirror.sqlite"))
            .secret_key(host_key)
            .authoritative(addr.id)
            .endpoint(replica_ep)
            .spawn()
            .await
            .unwrap(),
    );

    let socket = dir.path().join("creds.sock");
    let listener = UnixListener::bind(&socket).unwrap();
    let stats = Arc::new(Stats::default());
    let delivered = Arc::<Delivered>::default();
    let server = Server {
        mirror: replica.clone(),
        units: Some(FakeSystemd),
        host: "web1".into(),
        trust_uid,
        stats: stats.clone(),
        delivered: delivered.clone(),
    };
    tokio::spawn(server.serve(listener, restored, pending()));

    Fixture {
        _dir: dir,
        router,
        admin,
        replica,
        socket,
        stats,
        delivered,
    }
}

impl Fixture {
    async fn mirrored(&self, group: &str, name: &str) {
        let mut events = self.replica.subscribe();
        while self.replica.get(group, name).is_err() {
            let event = timeout(Duration::from_secs(30), events.recv()).await;
            event.expect("timed out: secret mirrored").unwrap();
        }
    }

    async fn load(&self, peer: &'static str) -> Vec<u8> {
        self.request(peer).await.await.unwrap()
    }

    /// Sends a request and waits until the server has it. The returned
    /// task finishes when the server answers.
    async fn request(&self, peer: &'static str) -> JoinHandle<Vec<u8>> {
        let waiting = self.stats.waiting.load(Ordering::Relaxed);
        let served = self.stats.served.load(Ordering::Relaxed);
        let mut stream = request_credential(&self.socket, peer.as_bytes());
        let reply = spawn_blocking(move || {
            let mut out = Vec::new();
            stream.read_to_end(&mut out).unwrap();
            out
        });
        until("request received", || {
            reply.is_finished()
                || self.stats.waiting.load(Ordering::Relaxed) > waiting
                || self.stats.served.load(Ordering::Relaxed) > served
        })
        .await;
        reply
    }

    async fn waiting(&self, count: u64) {
        until("number of waiting requests", || {
            self.stats.waiting.load(Ordering::Relaxed) == count
        })
        .await;
    }
}

/// Requests a credential the way systemd does for
/// `LoadCredential=<cred>:<socket>`.
fn request_credential(socket_path: &Path, abstract_name: &[u8]) -> StdUnixStream {
    let fd = socket(AddressFamily::UNIX, SocketType::STREAM, None).unwrap();
    if !abstract_name.is_empty() {
        bind(
            &fd,
            &SocketAddrUnix::new_abstract_name(abstract_name).unwrap(),
        )
        .unwrap();
    }
    connect(&fd, &SocketAddrUnix::new(socket_path).unwrap()).unwrap();
    StdUnixStream::from(fd)
}

fn own_uid() -> u32 {
    getuid().as_raw()
}

#[tokio::test(flavor = "multi_thread")]
async fn serves_by_convention() {
    let f = fixture(own_uid()).await;
    put(&f.admin, "foo", "pw", b"app").await;
    put(&f.admin, "foo", "token", b"shared").await;
    put(&f.admin, "host-web1", "foo.service/pw", b"host").await;
    f.mirrored("foo", "token").await;
    f.mirrored("host-web1", "foo.service/pw").await;

    assert_eq!(f.load("a1/unit/foo.service/pw").await, b"host");
    assert_eq!(f.load("a2/unit/foo@x.service/pw").await, b"app");
    assert_eq!(f.load("a3/unit/foo.service/token").await, b"shared");
    assert_eq!(f.load("a4/unit/foo-setup.service/token").await, b"shared");
    assert_eq!(f.stats.served.load(Ordering::Relaxed), 4);

    assert_eq!(f.load("not-systemd").await, b"");
    assert_eq!(f.load("").await, b"");
    assert_eq!(f.stats.served.load(Ordering::Relaxed), 4);

    f.router.shutdown().await.unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn waits_for_a_secret_that_does_not_exist_yet() {
    let f = fixture(own_uid()).await;
    let absent = f.request("d1/unit/foo.service/pw").await;
    let not_granted = f.request("d2/unit/bar.service/pw").await;
    f.waiting(2).await;

    put(&f.admin, "foo", "pw", b"app").await;
    assert_eq!(absent.await.unwrap(), b"app");
    f.waiting(1).await;
    assert!(!not_granted.is_finished());

    f.router.shutdown().await.unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn continues_requests_from_before_a_restart() {
    let dir = tempfile::tempdir().unwrap();
    let socket = dir.path().join("old.sock");
    let old = StdUnixListener::bind(&socket).unwrap();
    let mut unit = request_credential(&socket, b"f1/unit/foo.service/pw");
    let (request, _) = old.accept().unwrap();
    request.set_nonblocking(true).unwrap();
    let request = UnixStream::from_std(request).unwrap();

    let f = fixture_with(own_uid(), vec![request]).await;
    f.waiting(1).await;
    put(&f.admin, "foo", "pw", b"app").await;
    let reply = spawn_blocking(move || {
        let mut out = Vec::new();
        unit.read_to_end(&mut out).unwrap();
        out
    });
    assert_eq!(reply.await.unwrap(), b"app");

    f.router.shutdown().await.unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn forgets_a_request_when_the_unit_gives_up() {
    let f = fixture(own_uid()).await;
    let stream = request_credential(&f.socket, b"e1/unit/foo.service/pw");
    f.waiting(1).await;
    drop(stream);
    f.waiting(0).await;

    f.router.shutdown().await.unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn a_unit_that_gave_up_before_the_write_got_nothing() {
    let f = fixture(own_uid()).await;
    let peer = Peer::new("foo.service", "pw").unwrap();
    let secret = SecretPath {
        group: "foo".into(),
        name: "pw".into(),
    };

    // The secret arrives after the unit closed its request and before
    // the server looks at the connection again.
    let stream = request_credential(&f.socket, b"g1/unit/foo.service/pw");
    f.waiting(1).await;
    drop(stream);
    put(&f.admin, "foo", "pw", b"app").await;
    f.waiting(0).await;
    assert!(!f.delivered.has(&peer, &secret, 1));

    assert_eq!(f.load("g2/unit/foo.service/pw").await, b"app");
    assert!(f.delivered.has(&peer, &secret, 1));

    f.router.shutdown().await.unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn revoked_group_is_no_longer_served() {
    let f = fixture(own_uid()).await;
    put(&f.admin, "foo", "pw", b"app").await;
    f.mirrored("foo", "pw").await;
    assert_eq!(f.load("b1/unit/foo.service/pw").await, b"app");

    ok(
        &f.admin,
        Request::Grant {
            group: "foo".into(),
            identity: "web1".into(),
            perms: 0,
        },
    )
    .await;
    until("group dropped from mirror", || {
        !f.replica.groups().unwrap().contains(&"foo".to_string())
    })
    .await;
    let revoked = f.request("b2/unit/foo.service/pw").await;
    f.waiting(1).await;
    assert!(!revoked.is_finished());

    f.router.shutdown().await.unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn untrusted_uid_gets_nothing() {
    let f = fixture(own_uid().wrapping_add(1)).await;
    put(&f.admin, "foo", "pw", b"app").await;
    f.mirrored("foo", "pw").await;
    assert_eq!(f.load("c1/unit/foo.service/pw").await, b"");
    f.router.shutdown().await.unwrap();
}
