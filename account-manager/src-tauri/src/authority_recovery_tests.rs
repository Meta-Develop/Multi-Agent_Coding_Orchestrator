use super::*;
use std::sync::atomic::AtomicUsize;

#[test]
fn discovery_failures_remain_retryable_and_success_is_lifetime_bound() {
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("accounts.json");
    let calls = Arc::new(AtomicUsize::new(0));
    let observed = calls.clone();
    let loader = DeferredAuthority::new(move || match observed.fetch_add(1, Ordering::SeqCst) {
        0 => Err(unavailable(
            "setup-required",
            "missing managed connection record",
        )),
        1 => Err(unavailable(
            "invalid-configuration",
            "invalid connection binding",
        )),
        2 => Err(unavailable(
            "unavailable",
            "failed to connect to authority socket",
        )),
        3 => Ok(AccountAuthority::InProcess(StoredAccountRegistry::new(
            &path,
        ))),
        _ => panic!("a successful binding must never be rediscovered"),
    });
    assert_eq!(calls.load(Ordering::SeqCst), 0, "construction is lazy");
    for state in ["setup-required", "invalid-configuration", "unavailable"] {
        let error = loader.resolve().err().expect("unavailable");
        let json = serde_json::to_value(&error).unwrap();
        assert_eq!(json["code"], "account-authority-unavailable");
        assert_eq!(json["state"], state);
        assert!(json["message"].as_str().unwrap().contains("Settings"));
        assert_eq!(std::fs::read_dir(root.path()).unwrap().count(), 0);
    }
    let first = loader.resolve().unwrap();
    let retry = loader.resolve().unwrap();
    assert_eq!(
        first.in_process_registry().unwrap().metadata_path(),
        retry.in_process_registry().unwrap().metadata_path()
    );
    assert_eq!(calls.load(Ordering::SeqCst), 4);
    assert_eq!(
        std::fs::read_dir(root.path()).unwrap().count(),
        0,
        "discovery never writes account data"
    );
}

#[cfg(unix)]
#[test]
fn unreachable_remote_can_recover_but_replacement_identity_is_refused() {
    use std::os::unix::{fs::PermissionsExt, net::UnixListener};
    use std::time::Instant;
    let root = tempfile::tempdir().unwrap();
    let root_path = root.path().canonicalize().unwrap();
    std::fs::set_permissions(&root_path, std::fs::Permissions::from_mode(0o700)).unwrap();
    let path = root_path.join("authority.sock");
    let configured = path.clone();
    let calls = Arc::new(AtomicUsize::new(0));
    let seen = calls.clone();
    let service = DeferredAuthority::new(move || {
        seen.fetch_add(1, Ordering::SeqCst);
        Ok(AccountAuthority::Remote(AuthorityClient::connect(
            &configured,
        )?))
    });
    assert!(matches!(
        service.resolve(),
        Err(Error::AccountAuthorityUnavailable { .. })
    ));
    let listener = UnixListener::bind(&path).unwrap();
    let peer = std::thread::spawn(move || {
        for identity in ["original", "replacement"] {
            let (mut stream, _) = listener.accept().unwrap();
            let deadline = Instant::now() + REQUEST_IO_DEADLINE;
            let request: Value = serde_json::from_slice(
                &read_framed(&mut stream, MAX_REQUEST_BYTES, deadline).unwrap(),
            )
            .unwrap();
            assert_eq!(request["operation"], "authority.describe");
            let reply = serde_json::to_vec(&json!({"protocolVersion":1, "requestId":request["requestId"], "result":{"authorityId":identity}})).unwrap();
            write_framed(&mut stream, &reply, deadline).unwrap();
        }
    });
    let AccountAuthority::Remote(original) = service.resolve().unwrap() else {
        panic!("no native fallback")
    };
    assert_eq!(original.authority_id().unwrap(), "original");
    let AccountAuthority::Remote(retry) = service.resolve().unwrap() else {
        panic!("no native fallback")
    };
    assert!(retry.check_identity().is_err());
    assert_eq!(retry.authority_id().unwrap(), "original");
    assert_eq!(
        calls.load(Ordering::SeqCst),
        2,
        "no replacement config lookup"
    );
    peer.join().unwrap();
}
