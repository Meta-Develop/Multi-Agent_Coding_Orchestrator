use super::*;
use tempfile::TempDir;

#[cfg(target_os = "linux")]
#[test]
fn unsupported_noreplace_quarantines_and_removes_nested_payloads() -> Result<()> {
    let temp = TempDir::new()?;
    let root = SafeRoot::open_or_create(temp.path().join("private"))?;
    let child = root.reserve_direct_child_directory("source")?;
    let nested = SafeRoot::open_existing(child.path())?;
    let inner = nested.reserve_direct_child_directory("nested")?;
    AtomicStateWriter::write_direct(&SafeRoot::open_existing(inner.path())?, "data", b"payload")?;
    let _errno = inject_rename_noreplace_errno(libc::EINVAL);
    quarantine_direct_child_directory(&root, "source", "quarantine", child.identity())?;
    assert!(!root.direct_child_exists("source")?);
    let slot = open_container(
        &root,
        OsStr::new("quarantine"),
        Some(OsStr::new("source")),
        child.identity(),
    )?;
    assert!(slot.payload.is_some());
    quarantine_direct_child_directory(&root, "source", "quarantine", child.identity())?;
    assert!(restore_quarantined_direct_child_directory(
        &root,
        "source",
        "quarantine",
        child.identity()
    )
    .is_err());
    assert!(remove_quarantined_direct_child_tree(
        &root,
        "quarantine",
        child.identity(),
        TreeLinkPolicy::RejectLinksAndSpecialFiles
    )?);
    assert!(!remove_quarantined_direct_child_tree(
        &root,
        "quarantine",
        child.identity(),
        TreeLinkPolicy::RejectLinksAndSpecialFiles
    )?);
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn tree_deletion_accepts_entry_quarantine_filename_collisions() -> Result<()> {
    for fallback in [false, true] {
        let temp = TempDir::new()?;
        let root = SafeRoot::open_or_create(temp.path().join("private"))?;
        let child = root.reserve_direct_child_directory("source")?;
        let payload = SafeRoot::open_existing(child.path())?;
        AtomicStateWriter::write_direct(
            &payload,
            ".mars-entry-quarantine-report.txt",
            b"ordinary artifact",
        )?;
        let directory = payload.reserve_direct_child_directory(".mars-entry-quarantine-user")?;
        AtomicStateWriter::write_direct(
            &SafeRoot::open_existing(directory.path())?,
            "data",
            b"ordinary directory",
        )?;
        // Canonical-looking names also remain ordinary directories when their
        // contents do not bind the encoded payload identity.
        for contents in ["extra", "mismatched-payload", "multiple"] {
            let name = entry_quarantine_name(OsStr::new(contents), child.identity());
            let directory = payload.reserve_direct_child_directory(name)?;
            let directory = SafeRoot::open_existing(directory.path())?;
            AtomicStateWriter::write_direct(&directory, "payload", b"ordinary payload")?;
            if contents != "mismatched-payload" {
                AtomicStateWriter::write_direct(&directory, "extra", b"ordinary entry")?;
            }
            if contents == "extra" {
                fs::remove_file(directory.path().join("payload"))?;
            }
        }
        let _errno = fallback.then(|| inject_rename_noreplace_errno(libc::EINVAL));
        quarantine_direct_child_directory(&root, "source", "quarantine", child.identity())?;
        assert!(remove_quarantined_direct_child_tree(
            &root,
            "quarantine",
            child.identity(),
            TreeLinkPolicy::RejectLinksAndSpecialFiles,
        )?);
        assert!(root.direct_child_names_bounded(1)?.is_empty());
    }
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn tree_deletion_bounds_verified_isolation_wrappers() -> Result<()> {
    for (distributed, count, failure) in [
        (false, 2, Some("duplicate")),
        (true, MAX_ISOLATION_WRAPPERS, None),
        (
            true,
            MAX_ISOLATION_WRAPPERS + 1,
            Some("tree-wide isolation wrapper limit"),
        ),
    ] {
        let temp = TempDir::new()?;
        let root = SafeRoot::open_or_create(temp.path().join("private"))?;
        let child = root.reserve_direct_child_directory("source")?;
        let payload = SafeRoot::open_existing(child.path())?;
        for index in 0..count {
            let parent = if distributed {
                let directory = payload.reserve_direct_child_directory(format!("child-{index}"))?;
                SafeRoot::open_existing(directory.path())?
            } else {
                SafeRoot::open_existing(child.path())?
            };
            let name =
                entry_quarantine_name(OsStr::new(&format!("entry-{index}")), child.identity());
            parent.reserve_direct_child_directory(name)?;
        }
        let result = remove_tree_at_name_linux(
            &root,
            OsStr::new("source"),
            child.identity(),
            TreeLinkPolicy::RejectLinksAndSpecialFiles,
        );
        if let Some(message) = failure {
            let error = result.expect_err("wrapper limits must fail before deletion");
            assert!(format!("{error:#}").contains(message));
            assert_eq!(payload.direct_child_names_bounded(count)?.len(), count);
        } else {
            result?;
            assert!(root.direct_child_names_bounded(1)?.is_empty());
        }
    }
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn prepared_quarantine_ignores_missing_and_ordinary_directories() -> Result<()> {
    for mode in [None, Some(0o755), Some(0o700)] {
        let temp = TempDir::new()?;
        let root = SafeRoot::open_or_create(temp.path().join("private"))?;
        let source = root.reserve_direct_child_directory("source")?;
        let quarantine = root.path().join("quarantine");
        if let Some(mode) = mode {
            fs::create_dir(&quarantine)?;
            fs::set_permissions(&quarantine, fs::Permissions::from_mode(mode))?;
        }
        let before = root.direct_child_names_bounded(2)?;
        assert!(!prepared_directory_quarantine(
            &root,
            OsStr::new("source"),
            OsStr::new("quarantine"),
            source.identity(),
        )?);
        assert_eq!(root.direct_child_names_bounded(2)?, before);
        if let Some(mode) = mode {
            assert_eq!(
                fs::metadata(&quarantine)?.permissions().mode() & 0o777,
                mode
            );
            assert_eq!(fs::read_dir(&quarantine)?.count(), 0);
        }
    }
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn prepared_quarantine_requires_exact_sentinel_binding_and_no_payload() -> Result<()> {
    for conflict in [
        "empty",
        "source",
        "identity",
        "container",
        "extra",
        "payload",
        "file",
        "symlink",
    ] {
        let temp = TempDir::new()?;
        let root = SafeRoot::open_or_create(temp.path().join("private"))?;
        let child = root.reserve_direct_child_directory("source")?;
        if conflict == "file" {
            AtomicStateWriter::write_direct(&root, "quarantine", b"foreign")?;
        } else if conflict == "symlink" {
            std::os::unix::fs::symlink(child.path(), root.path().join("quarantine"))?;
        } else if conflict == "empty" {
            root.reserve_direct_child_directory("quarantine")?;
        } else {
            let wrong = FileIdentity {
                device: child.identity().device,
                file: child.identity().file.wrapping_add(1),
            };
            let slot = prepare_container(
                &root,
                OsStr::new("quarantine"),
                OsStr::new(if conflict == "source" {
                    "foreign"
                } else {
                    "source"
                }),
                if conflict == "identity" {
                    &wrong
                } else {
                    child.identity()
                },
            )?;
            if conflict == "extra" {
                AtomicStateWriter::write_direct(&slot.root, "extra", b"unbound")?;
            }
            if conflict == "payload" {
                slot.root
                    .reserve_direct_child_directory(PAYLOAD_ENTRY_NAME)?;
            }
            if conflict == "container" {
                let mut sentinel = slot.sentinel;
                sentinel.container.file = sentinel.container.file.wrapping_add(1);
                sentinel.checksum = sentinel.checksum()?;
                AtomicStateWriter::write_direct(
                    &slot.root,
                    QUARANTINE_SENTINEL,
                    &serde_json::to_vec(&sentinel)?,
                )?;
            }
        }
        let prepared = prepared_directory_quarantine(
            &root,
            OsStr::new("source"),
            OsStr::new("quarantine"),
            child.identity(),
        );
        if matches!(conflict, "empty" | "file" | "symlink") {
            assert!(!prepared?, "{conflict}");
        } else {
            assert!(prepared.is_err(), "{conflict}");
        }
        let _errno = inject_rename_noreplace_errno(libc::EINVAL);
        assert!(
            quarantine_direct_child_directory(&root, "source", "quarantine", child.identity())
                .is_err(),
            "{conflict}"
        );
        assert_eq!(identity_for_path(child.path())?, *child.identity());
    }
    let temp = TempDir::new()?;
    let root = SafeRoot::open_or_create(temp.path().join("private"))?;
    let child = root.reserve_direct_child_directory("source")?;
    prepare_container(
        &root,
        OsStr::new("quarantine"),
        OsStr::new("source"),
        child.identity(),
    )?;
    let _errno = inject_rename_noreplace_errno(libc::ENOSYS);
    assert!(prepared_directory_quarantine(
        &root,
        OsStr::new("source"),
        OsStr::new("quarantine"),
        child.identity()
    )?);
    quarantine_direct_child_directory(&root, "source", "quarantine", child.identity())?;
    assert!(remove_quarantined_direct_child_tree(
        &root,
        "quarantine",
        child.identity(),
        TreeLinkPolicy::UnlinkLinks
    )?);
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn cleanup_resumes_after_payload_transfer_and_after_payload_unlink() -> Result<()> {
    for after_unlink in [false, true] {
        let temp = TempDir::new()?;
        let root = SafeRoot::open_or_create(temp.path().join("private"))?;
        let child = root.reserve_direct_child_directory("source")?;
        let _errno = inject_rename_noreplace_errno(libc::EINVAL);
        quarantine_direct_child_directory(&root, "source", "quarantine", child.identity())?;
        let old = open_container(
            &root,
            OsStr::new("quarantine"),
            Some(OsStr::new("source")),
            child.identity(),
        )?;
        let cleanup = quarantined_direct_child_cleanup_name("quarantine", child.identity())?;
        let new = prepare_container(&root, &cleanup, OsStr::new("quarantine"), child.identity())?;
        move_into_container(
            &old.root,
            OsStr::new(PAYLOAD_ENTRY_NAME),
            &new,
            child.identity(),
            true,
        )?;
        if after_unlink {
            remove_empty_container(&root, OsStr::new("quarantine"), old)?;
            remove_tree_at_name_linux(
                &new.root,
                OsStr::new(PAYLOAD_ENTRY_NAME),
                child.identity(),
                TreeLinkPolicy::UnlinkLinks,
            )?;
        }
        assert!(remove_quarantined_direct_child_tree(
            &root,
            "quarantine",
            child.identity(),
            TreeLinkPolicy::UnlinkLinks
        )?);
        assert!(!root.direct_child_exists("quarantine")?);
        assert!(!root.direct_child_exists(&cleanup)?);
    }
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn temp_container_scavenging_recovers_prepared_and_moved_regular_files() -> Result<()> {
    for prepared in [false, true] {
        let temp = TempDir::new()?;
        let root = SafeRoot::open_or_create(temp.path().join("private"))?;
        let target = OsStr::new("state.json");
        let source = OsStr::new(".state.json.123-456.tmp");
        AtomicStateWriter::write_direct(&root, source, b"partial")?;
        let identity = identity_for_path(root.path().join(source))?;
        let quarantine = temp_quarantine_name(target, source, &identity);
        let _errno = inject_rename_noreplace_errno(libc::EINVAL);
        if prepared {
            prepare_container(&root, &quarantine, source, &identity)?;
        } else {
            quarantine_regular_file(&root, source, &quarantine, &identity)?;
        }
        assert_eq!(AtomicStateWriter::scavenge_direct_temps(&root, target)?, 1);
        assert!(!root.direct_child_exists(&quarantine)?);
        assert!(!root.direct_child_exists(source)?);
    }
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn quarantine_fallback_is_never_entered_for_other_errno() -> Result<()> {
    for errno in [libc::EACCES, libc::EEXIST, libc::ENOENT, libc::EXDEV] {
        let temp = TempDir::new()?;
        let root = SafeRoot::open_or_create(temp.path().join("private"))?;
        let child = root.reserve_direct_child_directory("source")?;
        let _errno = inject_rename_noreplace_errno(errno);
        assert!(
            quarantine_direct_child_directory(&root, "source", "quarantine", child.identity())
                .is_err()
        );
        assert!(root.direct_child_exists("source")?);
        assert!(!root.direct_child_exists("quarantine")?);
    }
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn regular_temp_container_recovers_after_move_and_after_payload_unlink() -> Result<()> {
    for after_unlink in [false, true] {
        let temp = TempDir::new()?;
        let root = SafeRoot::open_or_create(temp.path().join("private"))?;
        let target = OsStr::new("state.json");
        AtomicStateWriter::write_direct(&root, ".state.json.1-2.tmp", b"partial")?;
        let _errno = inject_rename_noreplace_errno(libc::EINVAL);
        set_temp_scavenge_after_quarantine_fault();
        assert!(AtomicStateWriter::scavenge_direct_temps(&root, target).is_err());
        let entry = fs::read_dir(root.path())?
            .next()
            .context("quarantine residue")??
            .file_name();
        let binding = canonical_temp_quarantine_binding(&entry)?.context("temp binding")?;
        if after_unlink {
            let slot = open_container(&root, &entry, None, &binding.identity)?;
            fs::remove_file(slot.root.path().join(PAYLOAD_ENTRY_NAME))?;
            slot.root.sync_directory_fenced()?;
        }
        assert_eq!(AtomicStateWriter::scavenge_direct_temps(&root, target)?, 1);
        assert!(fs::read_dir(root.path())?.next().is_none());
    }
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn repository_reader_enosys_preserves_no_follow_and_escape_refusals() {
    use std::os::unix::fs::symlink;
    let _error = LinuxOpenat2Error::force(libc::ENOSYS).with_statx_enosys();
    let temp = TempDir::new().unwrap();
    let root = temp.path().join("root");
    fs::create_dir_all(root.join("nested")).unwrap();
    fs::write(root.join("nested/file"), "observed").unwrap();
    let outside = temp.path().join("outside");
    fs::write(&outside, "outside").unwrap();
    symlink(&outside, root.join("leaf")).unwrap();
    symlink(temp.path(), root.join("ancestor")).unwrap();
    fs::hard_link(&outside, root.join("hardlink")).unwrap();
    let fifo = c_string(root.join("fifo").as_os_str()).unwrap();
    // SAFETY: the NUL-terminated path is inside this test's private fixture.
    assert_eq!(unsafe { libc::mkfifo(fifo.as_ptr(), 0o600) }, 0);
    let binding = DirectoryBindingGuard::bind(&root).unwrap();
    assert_eq!(
        binding.read_relative(Path::new("nested/file"), 64).unwrap(),
        b"observed"
    );
    assert!(binding
        .read_relative_optional(Path::new("missing"), 64)
        .unwrap()
        .is_none());
    assert!(binding
        .read_relative_optional(Path::new("nested"), 64)
        .unwrap()
        .is_none());
    for relative in [
        Path::new("leaf"),
        Path::new("ancestor/outside"),
        Path::new("../outside"),
        outside.as_path(),
        Path::new("hardlink"),
        Path::new("fifo"),
    ] {
        assert!(
            binding.read_relative(relative, 64).is_err(),
            "{}",
            relative.display()
        );
        assert!(
            binding.read_relative_optional(relative, 64).is_err(),
            "{}",
            relative.display()
        );
    }
    assert_eq!(fs::read_to_string(outside).unwrap(), "outside");
}

#[cfg(target_os = "linux")]
#[test]
fn repository_reader_enosys_refuses_device_and_same_device_mount_crossings() {
    for statx_enosys in [false, true] {
        let mut error = LinuxOpenat2Error::force(libc::ENOSYS);
        if statx_enosys {
            error = error.with_statx_enosys();
        }
        let _error = error;
        let root = open_unix_directory(Path::new("/")).unwrap();
        let error = open_repository_relative_linux_fd(root.as_raw_fd(), Path::new("proc/version"))
            .unwrap_err();
        assert_eq!(
            error
                .downcast_ref::<std::io::Error>()
                .unwrap()
                .raw_os_error(),
            Some(libc::EXDEV)
        );
        // The journal policy deliberately admits the same real mount crossing.
        assert!(open_relative_no_follow_linux(
            root.as_raw_fd(),
            Path::new("proc/version"),
            libc::O_RDONLY,
            false
        )
        .is_ok());

        let temp = TempDir::new().unwrap();
        fs::write(temp.path().join("file"), "content").unwrap();
        let root = open_unix_directory(temp.path()).unwrap();
        // The descriptor's actual st_dev matches; inject only a different mount
        // ID, as with a same-filesystem bind mount. The real comparison refuses.
        inject_next_linux_mount_mismatch("component walk");
        let error =
            open_repository_relative_linux_fd(root.as_raw_fd(), Path::new("file")).unwrap_err();
        assert_eq!(
            error
                .downcast_ref::<std::io::Error>()
                .unwrap()
                .raw_os_error(),
            Some(libc::EXDEV)
        );
    }
}

#[cfg(target_os = "linux")]
#[test]
fn repository_reader_fallback_only_retries_enosys() {
    let temp = TempDir::new().unwrap();
    fs::write(temp.path().join("file"), "content").unwrap();
    let binding = DirectoryBindingGuard::bind(temp.path()).unwrap();
    for errno in [
        libc::EPERM,
        libc::EACCES,
        libc::EINVAL,
        libc::ELOOP,
        libc::EXDEV,
    ] {
        let _error = LinuxOpenat2Error::force(errno);
        let error = binding.read_relative(Path::new("file"), 64).unwrap_err();
        assert_eq!(
            error
                .downcast_ref::<std::io::Error>()
                .unwrap()
                .raw_os_error(),
            Some(errno)
        );
    }
}

#[test]
fn signed_and_unsigned_device_id_bits_are_preserved() {
    let negative_one = device_id_bits_to_u64(-1);
    let negative_two = device_id_bits_to_u64(-2);
    let unsigned_high_bit = device_id_bits_to_u64(u64::MAX as i64);

    assert_eq!(negative_one, u64::MAX);
    assert_eq!(negative_two, u64::MAX - 1);
    assert_ne!(negative_one, negative_two);
    assert_eq!(unsigned_high_bit, u64::MAX);
}

#[cfg(unix)]
#[test]
fn stat_device_conversion_matches_metadata_ext() {
    let temp = TempDir::new().expect("tempdir");
    let path = temp.path().join("device-identity");
    fs::write(&path, b"identity").expect("write fixture");
    let file = File::open(&path).expect("open fixture");
    let stat = fstat(file.as_raw_fd()).expect("fstat fixture");

    assert_eq!(
        device_id_to_u64(stat.st_dev),
        file.metadata().expect("metadata").dev()
    );
}

#[cfg(unix)]
#[test]
fn inventory_entry_size_conversion_rejects_negative_values() {
    assert_eq!(inventory_entry_size_bytes(0).expect("zero size"), 0);
    assert!(inventory_entry_size_bytes(-1).is_err());
}

#[cfg(target_os = "linux")]
#[test]
fn quarantined_direct_child_unlink_refuses_reappeared_source_without_deleting_replacement() {
    let temp = TempDir::new().expect("tempdir");
    let root = SafeRoot::open_or_create(temp.path().join("state")).expect("safe root");
    let source = root.path().join("created.lock");
    fs::write(&source, b"original").expect("original source");
    fs::set_permissions(&source, fs::Permissions::from_mode(0o600)).expect("owner-private source");
    let identity = identity_for_path(&source).expect("source identity");
    let binding = root
        .bind_owned_direct_child(
            "created.lock",
            &identity,
            DirectChildType::SingleLinkRegularFile,
        )
        .expect("direct child binding");
    set_direct_child_before_quarantine_unlink_hook({
        let source = source.clone();
        move || {
            fs::write(&source, b"replacement").expect("replacement source");
            fs::set_permissions(&source, fs::Permissions::from_mode(0o600))
                .expect("replacement mode");
        }
    });

    let error = binding
        .unlink_fenced(&root)
        .expect_err("reappeared source must refuse unlink");

    assert!(error.to_string().contains("reappeared"));
    assert_eq!(
        fs::read(&source).expect("replacement remains"),
        b"replacement"
    );
    let quarantine = root
        .path()
        .join(entry_quarantine_name(OsStr::new("created.lock"), &identity));
    assert_eq!(
        fs::read(quarantine).expect("original quarantine"),
        b"original"
    );
}

#[test]
fn atomic_writer_uses_private_regular_files_and_preserves_lock_inode() {
    let temp = TempDir::new().expect("tempdir");
    let state = temp.path().join("state").join("claims.json");
    AtomicStateWriter::write(&state, b"first\n").expect("first write");
    AtomicStateWriter::write(&state, b"second\n").expect("second write");
    assert_eq!(
        BoundedRegularReader::read_utf8(&state, 32).expect("read"),
        "second\n"
    );

    let lock_path = state.parent().expect("parent").join("claims.lock");
    let first_identity = {
        let lock = KernelStateLock::acquire(&lock_path).expect("lock");
        let identity = identity_for_path(lock.path()).expect("identity");
        drop(lock);
        identity
    };
    let second = KernelStateLock::acquire(&lock_path).expect("relock");
    assert_eq!(
        identity_for_path(second.path()).expect("second identity"),
        first_identity
    );
}

#[cfg(unix)]
#[test]
fn bounded_reader_rejects_symlink_hardlink_fifo_and_large_file() {
    use std::os::unix::fs::symlink;

    let temp = TempDir::new().expect("tempdir");
    let root = temp.path().join("root");
    fs::create_dir(&root).expect("root");
    let regular = root.join("regular");
    fs::write(&regular, b"0123456789").expect("write regular");

    let link = root.join("link");
    symlink(&regular, &link).expect("symlink");
    assert!(BoundedRegularReader::read(&link, 32).is_err());

    let hard = root.join("hard");
    fs::hard_link(&regular, &hard).expect("hard link");
    assert!(BoundedRegularReader::read(&regular, 32).is_err());

    fs::remove_file(&hard).expect("remove hard");
    assert!(BoundedRegularReader::read(&regular, 4).is_err());

    let fifo = root.join("fifo");
    let fifo_name = c_string(fifo.as_os_str()).expect("fifo path");
    assert_eq!(unsafe { libc::mkfifo(fifo_name.as_ptr(), 0o600) }, 0);
    let fifo_started = Instant::now();
    assert!(BoundedRegularReader::read(&fifo, 32).is_err());
    assert!(
        fifo_started.elapsed() < Duration::from_secs(1),
        "no-writer FIFO open must fail without blocking"
    );
}

#[cfg(windows)]
#[test]
fn bounded_reader_rejects_windows_hard_links_and_accepts_single_link_files() {
    let temp = TempDir::new().expect("tempdir");
    let root = temp.path().join("root");
    fs::create_dir(&root).expect("root");
    let regular = root.join("regular");
    fs::write(&regular, b"single link").expect("write regular");

    assert_eq!(
        BoundedRegularReader::read(&regular, 32).expect("read single-link file"),
        b"single link"
    );
    assert_eq!(
        BoundedRegularReader::read_relative(&root, "regular", 32)
            .expect("read repository-relative single-link file"),
        b"single link"
    );

    fs::hard_link(&regular, root.join("hardlink")).expect("create hard link");

    assert!(BoundedRegularReader::read(&regular, 32).is_err());
    assert!(BoundedRegularReader::read_relative(&root, "regular", 32).is_err());
    assert!(BoundedRegularReader::read_relative_optional(&root, "hardlink", 32).is_err());
}

#[cfg(target_os = "linux")]
#[test]
fn repository_relative_reader_refuses_mount_boundary() {
    let error = BoundedRegularReader::read_relative("/", "proc/self/status", 64 * 1024)
        .expect_err("repository-relative reader must not cross into procfs");

    assert!(format!("{error:#}").contains("mount-confined"));
}

#[test]
fn repository_relative_reader_reads_regular_utf8_and_preserves_directory_scopes() {
    let temp = TempDir::new().expect("tempdir");
    let root = temp.path().join("repo");
    fs::create_dir_all(root.join("src")).expect("create source directory");
    fs::write(root.join("src/lib.rs"), "hello\n").expect("write source");

    assert_eq!(
        BoundedRegularReader::read_relative_utf8(&root, "src/lib.rs", 64).expect("read source"),
        "hello\n"
    );
    assert_eq!(
        BoundedRegularReader::read_relative_optional_utf8(&root, "missing.rs", 64)
            .expect("missing file"),
        None
    );
    assert_eq!(
        BoundedRegularReader::read_relative_optional_utf8(&root, "src", 64)
            .expect("directory scope"),
        None
    );

    let binding = DirectoryBindingGuard::bind(&root).expect("bind repository root");
    assert_eq!(
        binding
            .read_relative(Path::new("src/lib.rs"), 64)
            .expect("bound relative read"),
        b"hello\n"
    );
    binding.verify().expect("directory binding remains stable");
}

#[cfg(target_os = "linux")]
#[test]
fn statx_mount_identity_distinguishes_procfs_boundary() {
    let root = open_unix_directory(Path::new("/")).expect("open filesystem root");
    let root_mount = linux_mount_identity_for_fd(root.as_raw_fd()).expect("root mount identity");
    let proc_name = c"proc";
    let proc_stat =
        fstatat_no_follow(root.as_raw_fd(), proc_name).expect("inspect proc mountpoint");
    let proc_mount = linux_mount_identity_at(root.as_raw_fd(), proc_name, &proc_stat)
        .expect("proc mount identity");

    assert_ne!(root_mount, proc_mount);
    assert!(
        require_linux_mount_id(root_mount.mount_id, proc_mount.mount_id, "procfs fixture",)
            .is_err()
    );
}

#[cfg(target_os = "linux")]
#[test]
fn safe_root_mount_identity_rechecks_path_and_direct_child() {
    let temp = TempDir::new().expect("tempdir");
    let root = SafeRoot::open_or_create(temp.path().join("root")).expect("safe root");
    fs::write(root.path().join("child"), b"bound").expect("child");
    let mount_id = root.linux_mount_id().expect("root mount id");

    root.verify_linux_mount_id(mount_id)
        .expect("stable root mount");
    assert_eq!(
        root.direct_child_linux_mount_id("child")
            .expect("child mount id"),
        Some(mount_id)
    );
    assert!(root
        .verify_linux_mount_id(mount_id.saturating_add(1))
        .is_err());
}

#[cfg(unix)]
#[test]
fn directory_binding_guard_rejects_pathname_replacement() {
    let temp = tempfile::tempdir().expect("tempdir");
    let bound = temp.path().join("bound");
    let displaced = temp.path().join("displaced");
    fs::create_dir(&bound).expect("create bound directory");
    let guard = DirectoryBindingGuard::bind(&bound).expect("bind directory");
    fs::rename(&bound, &displaced).expect("displace bound directory");
    fs::create_dir(&bound).expect("create replacement directory");

    let error = guard
        .verify()
        .expect_err("replacement directory must fail binding verification");

    assert!(error.to_string().contains("binding changed"));
}

#[test]
fn directory_binding_guard_allows_child_entry_churn() {
    let temp = tempfile::tempdir().expect("tempdir");
    let bound = temp.path().join("bound");
    fs::create_dir(&bound).expect("create bound directory");
    let guard = DirectoryBindingGuard::bind(&bound).expect("bind directory");

    let child = bound.join("first-child");
    fs::write(&child, b"entry churn").expect("create child");
    fs::remove_file(&child).expect("remove child");
    fs::create_dir(bound.join("second-child")).expect("create replacement child entry");

    guard
        .verify()
        .expect("stable directory identity and pathname remain bound");
}

#[cfg(unix)]
#[test]
fn bounded_reader_rejects_same_inode_generation_change_and_truncation() {
    use std::os::unix::fs::PermissionsExt;

    let temp = TempDir::new().expect("tempdir");
    let path = temp.path().join("changing-input");
    fs::write(&path, b"original").expect("write input");

    let mut changing = open_regular_no_follow(&path, false).expect("open changing input");
    let changed = read_bounded_file_with_hook(&mut changing, &path, 32, || {
        fs::write(&path, b"replaced").expect("replace same-length contents");
        fs::set_permissions(&path, fs::Permissions::from_mode(0o400))
            .expect("change input generation");
    })
    .expect_err("same-inode generation change must fail");
    assert!(changed.to_string().contains("changed"));

    fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).expect("restore permissions");
    fs::write(&path, b"original").expect("restore input");
    let mut truncating = open_regular_no_follow(&path, false).expect("open truncating input");
    let truncated = read_bounded_file_with_hook(&mut truncating, &path, 32, || {
        OpenOptions::new()
            .write(true)
            .open(&path)
            .expect("open for truncate")
            .set_len(3)
            .expect("truncate input");
    })
    .expect_err("truncation during read must fail");
    assert!(truncated.to_string().contains("truncated"));
}

#[cfg(unix)]
#[test]
fn bounded_reader_metadata_validator_is_bound_to_the_open_descriptor_generation() {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};

    let temp = TempDir::new().expect("tempdir");
    let path = temp.path().join("validated-input");
    fs::write(&path, b"reviewed").expect("write input");
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).expect("private input mode");
    let validator = |metadata: &fs::Metadata| -> Result<()> {
        if metadata.uid() != unsafe { libc::geteuid() } || metadata.mode() & 0o022 != 0 {
            bail!("unsafe descriptor metadata");
        }
        Ok(())
    };
    assert_eq!(
        BoundedRegularReader::read_tree_no_follow_validated(&path, 32, validator)
            .expect("validated read"),
        b"reviewed"
    );

    let mut opened = open_regular_no_follow(&path, false).expect("open validated input");
    let mut validator = |metadata: &fs::Metadata| -> Result<()> {
        if metadata.uid() != unsafe { libc::geteuid() } || metadata.mode() & 0o022 != 0 {
            bail!("unsafe descriptor metadata");
        }
        Ok(())
    };
    let changed = read_bounded_file_with_validator_and_hook(
        &mut opened,
        &path,
        32,
        &mut validator,
        || {
            fs::set_permissions(&path, fs::Permissions::from_mode(0o622))
                .expect("make descriptor unsafe");
        },
        || open_regular_no_follow(&path, false),
    )
    .expect_err("permission change on the opened descriptor must fail");
    assert!(changed.to_string().contains("metadata policy"));
}

#[cfg(unix)]
#[test]
fn bounded_reader_rejects_path_replacement_during_read() {
    let temp = TempDir::new().expect("tempdir");
    let path = temp.path().join("replaceable-input");
    let displaced = temp.path().join("displaced-input");
    fs::write(&path, b"original").expect("write original input");

    let mut opened = open_regular_no_follow(&path, false).expect("open original input");
    let replaced = read_bounded_file_with_hook(&mut opened, &path, 32, || {
        fs::rename(&path, &displaced).expect("displace original path");
        fs::write(&path, b"attacker").expect("replace input path");
    })
    .expect_err("path replacement must fail closed");

    assert!(replaced.to_string().contains("identity changed"));
    assert_eq!(fs::read(&path).expect("read replacement"), b"attacker");
}

#[cfg(target_os = "linux")]
#[test]
fn bounded_reader_revalidates_relative_to_a_retained_directory_handle() {
    let temp = TempDir::new().expect("tempdir");
    let root = temp.path().join("bound");
    let moved = temp.path().join("moved");
    fs::create_dir(&root).expect("create root");
    fs::write(root.join("input"), b"original").expect("write original input");
    let binding = DirectoryBindingGuard::bind(&root).expect("bind root");
    fs::rename(&root, &moved).expect("move root");
    fs::create_dir(&root).expect("create substitute root");
    fs::write(root.join("input"), b"attacker").expect("write substitute input");

    let relative = Path::new("input");
    assert_eq!(
        binding.read_relative(relative, 32).expect("bound read"),
        b"original"
    );
    assert_eq!(
        binding
            .read_relative_optional(relative, 32)
            .expect("optional bound read"),
        Some(b"original".to_vec())
    );
    assert!(
        binding.verify().is_err(),
        "pathname verification remains separate"
    );

    let reopen = || open_repository_relative_linux_fd(binding.directory.as_raw_fd(), relative);
    let mut opened = reopen().expect("open bound input");
    let error = read_bounded_file_with_validator_and_hook(
        &mut opened,
        &root.join(relative),
        32,
        &mut |_| Ok(()),
        || {
            fs::rename(moved.join(relative), moved.join("displaced")).expect("move bound input");
            fs::write(moved.join(relative), b"replacement").expect("replace bound input");
        },
        reopen,
    )
    .expect_err("replacement under the retained handle must fail");
    assert!(error.to_string().contains("identity changed"));
}

#[cfg(unix)]
#[test]
fn strict_tree_delete_rejects_link_without_touching_external_target() {
    use std::os::unix::fs::symlink;

    let temp = TempDir::new().expect("tempdir");
    let root = SafeRoot::open_or_create(temp.path().join("runs")).expect("safe root");
    let external = temp.path().join("external");
    fs::create_dir(&external).expect("external");
    fs::write(external.join("keep"), "keep").expect("external file");
    let run = root.path().join("run-a");
    fs::create_dir(&run).expect("run");
    symlink(&external, run.join("escape")).expect("escape link");
    let identity = identity_for_path(&run).expect("run identity");

    let error = remove_direct_child_tree(
        &root,
        "run-a",
        Some(&identity),
        TreeLinkPolicy::RejectLinksAndSpecialFiles,
    )
    .expect_err("strict delete must refuse link");
    assert!(error.to_string().contains("symbolic link"));
    assert!(external.join("keep").exists());
    assert!(!run.exists());
    let quarantine = root
        .path()
        .join(deletion_quarantine_name(OsStr::new("run-a"), &identity));
    assert_eq!(
        identity_for_path(&quarantine).expect("quarantined identity"),
        identity
    );
}

#[cfg(target_os = "linux")]
#[test]
fn existing_managed_root_accepts_0755_but_strict_state_root_does_not_chmod_it() {
    let temp = TempDir::new().expect("tempdir");
    let root = temp.path().join("managed");
    fs::create_dir(&root).expect("root");
    fs::set_permissions(&root, fs::Permissions::from_mode(0o755)).expect("mode");

    let error = SafeRoot::open_or_create(&root).expect_err("strict root must refuse 0755");
    assert!(error.to_string().contains("owner-private"));
    assert_eq!(
        fs::symlink_metadata(&root)
            .expect("metadata")
            .permissions()
            .mode()
            & 0o777,
        0o755
    );
    SafeRoot::open_or_create_managed(&root).expect("managed root accepts 0755");
}

#[cfg(target_os = "linux")]
struct RestoreUnixMode {
    path: PathBuf,
    mode: u32,
}

#[cfg(target_os = "linux")]
impl Drop for RestoreUnixMode {
    fn drop(&mut self) {
        let _ = fs::set_permissions(&self.path, fs::Permissions::from_mode(self.mode));
    }
}

#[cfg(target_os = "linux")]
#[test]
fn safe_root_accepts_execute_only_non_world_traversable_ancestor() {
    // Owner-execute-only (0100) is the unit-test stand-in for a 0711 ancestor
    // the caller does not own: both are traversable but not listable.
    let temp = TempDir::new().expect("tempdir");
    let ancestor = temp.path().join("restricted");
    let writable = ancestor.join("writable");
    let leaf = writable.join("state");
    fs::create_dir_all(&writable).expect("tree");
    fs::set_permissions(&writable, fs::Permissions::from_mode(0o700)).expect("writable mode");
    let _restore = RestoreUnixMode {
        path: ancestor.clone(),
        mode: 0o700,
    };
    fs::set_permissions(&ancestor, fs::Permissions::from_mode(0o100))
        .expect("execute-only ancestor");

    let created = SafeRoot::open_or_create(&leaf).expect("create through execute-only ancestor");
    created.verify().expect("verify created root");
    let existing = SafeRoot::open_existing(&leaf).expect("reopen through execute-only ancestor");
    existing.verify().expect("verify existing root");
    assert_eq!(created.identity(), existing.identity());
    assert_eq!(
        fs::symlink_metadata(&ancestor)
            .expect("ancestor metadata")
            .permissions()
            .mode()
            & 0o777,
        0o100
    );
}

#[cfg(target_os = "linux")]
#[test]
fn safe_root_refuses_non_searchable_ancestor_and_names_a_path() {
    let temp = TempDir::new().expect("tempdir");
    let ancestor = temp.path().join("blocked");
    let leaf = ancestor.join("state");
    fs::create_dir(&ancestor).expect("ancestor");
    let _restore = RestoreUnixMode {
        path: ancestor.clone(),
        mode: 0o700,
    };
    fs::set_permissions(&ancestor, fs::Permissions::from_mode(0o000))
        .expect("non-searchable ancestor");

    let error = SafeRoot::open_or_create(&leaf).expect_err("non-searchable ancestor must fail");
    let rendered = format!("{error:#}");
    assert!(
        rendered.contains(&ancestor.display().to_string())
            || rendered.contains(&leaf.display().to_string()),
        "error must name the failing path: {rendered}"
    );
}

#[cfg(unix)]
#[test]
fn safe_root_refuses_symlink_ancestor_and_names_the_failing_path() {
    use std::os::unix::fs::symlink;

    let temp = TempDir::new().expect("tempdir");
    let real = temp.path().join("real");
    let link = temp.path().join("link");
    fs::create_dir(&real).expect("real");
    symlink(&real, &link).expect("symlink ancestor");
    let error = SafeRoot::open_or_create(link.join("state"))
        .expect_err("symlink ancestor must fail closed");
    let rendered = format!("{error:#}");
    assert!(
        rendered.contains(&link.display().to_string()),
        "error must name the failing path: {rendered}"
    );
}

#[cfg(unix)]
#[test]
fn safe_root_refuses_non_directory_ancestor_and_names_the_failing_path() {
    let temp = TempDir::new().expect("tempdir");
    let file = temp.path().join("not-a-dir");
    fs::write(&file, b"nope").expect("file ancestor");
    let error =
        SafeRoot::open_or_create(file.join("state")).expect_err("file ancestor must fail closed");
    let rendered = format!("{error:#}");
    assert!(
        rendered.contains(&file.display().to_string()),
        "error must name the failing path: {rendered}"
    );
}

#[cfg(unix)]
#[test]
fn tree_delete_refuses_renamed_substitute_identity() {
    let temp = TempDir::new().expect("tempdir");
    let root = SafeRoot::open_or_create_managed(temp.path().join("root")).expect("root");
    let child = root.path().join("child");
    fs::create_dir(&child).expect("child");
    fs::write(child.join("original"), "keep").expect("original");
    let expected = identity_for_path(&child).expect("identity");
    let moved = root.path().join("moved");
    fs::rename(&child, &moved).expect("rename original");
    fs::create_dir(&child).expect("substitute");

    let error =
        remove_direct_child_tree(&root, "child", Some(&expected), TreeLinkPolicy::UnlinkLinks)
            .expect_err("substitute must not be removed");
    assert!(!error.to_string().is_empty());
    assert!(child.exists());
    assert!(moved.join("original").exists());
}

#[cfg(target_os = "linux")]
#[test]
fn directory_quarantine_adopts_only_one_matching_binding() {
    let temp = TempDir::new().expect("tempdir");
    let root = SafeRoot::open_or_create_managed(temp.path().join("root")).expect("root");
    let source = root.path().join("source");
    let quarantine = root.path().join("quarantine");
    fs::create_dir(&source).expect("source");
    let expected = identity_for_path(&source).expect("identity");

    quarantine_direct_child_directory(&root, "source", "quarantine", &expected)
        .expect("initial quarantine");
    assert!(!source.exists());
    assert_eq!(
        identity_for_path(&quarantine).expect("quarantine identity"),
        expected
    );
    assert_eq!(
        fs::symlink_metadata(&quarantine)
            .expect("quarantine metadata")
            .permissions()
            .mode()
            & 0o777,
        0o700
    );
    quarantine_direct_child_directory(&root, "source", "quarantine", &expected)
        .expect("adopt prior rename");

    fs::create_dir(&source).expect("ambiguous source");
    let error = quarantine_direct_child_directory(&root, "source", "quarantine", &expected)
        .expect_err("both-present state must fail closed");
    assert!(error.to_string().contains("both exist"));
    assert!(source.exists());
    assert!(quarantine.exists());
}

#[cfg(target_os = "linux")]
#[test]
fn directory_quarantine_restore_is_identity_bound_and_no_replace() {
    let temp = TempDir::new().expect("tempdir");
    let root = SafeRoot::open_or_create_managed(temp.path().join("root")).expect("root");
    let source = root.path().join("source");
    let quarantine = root.path().join("quarantine");
    fs::create_dir(&source).expect("source");
    fs::write(source.join("valuable"), "keep").expect("valuable file");
    let expected = identity_for_path(&source).expect("identity");

    quarantine_direct_child_directory(&root, "source", "quarantine", &expected)
        .expect("quarantine");
    restore_quarantined_direct_child_directory(&root, "source", "quarantine", &expected)
        .expect("restore");
    assert_eq!(
        identity_for_path(&source).expect("restored identity"),
        expected
    );
    assert_eq!(
        fs::read_to_string(source.join("valuable")).expect("restored content"),
        "keep"
    );
    assert!(!quarantine.exists());
    restore_quarantined_direct_child_directory(&root, "source", "quarantine", &expected)
        .expect("idempotent restore");

    quarantine_direct_child_directory(&root, "source", "quarantine", &expected)
        .expect("quarantine again");
    fs::create_dir(&source).expect("replacement source");
    let error =
        restore_quarantined_direct_child_directory(&root, "source", "quarantine", &expected)
            .expect_err("replacement must block restore");
    assert!(error.to_string().contains("both exist"));
    assert!(source.exists());
    assert!(quarantine.join("valuable").exists());
}

#[cfg(target_os = "linux")]
#[test]
fn quarantined_tree_cleanup_resumes_after_entry_rename_and_partial_delete() {
    let temp = TempDir::new().expect("tempdir");
    let root = SafeRoot::open_or_create_managed(temp.path().join("root")).expect("root");
    let source = root.path().join("source");
    fs::create_dir(&source).expect("source");
    fs::write(source.join("first"), "first").expect("first");
    fs::write(source.join("second"), "second").expect("second");
    let expected = identity_for_path(&source).expect("source identity");
    quarantine_direct_child_directory(&root, "source", "quarantine", &expected)
        .expect("durable quarantine");
    let quarantine = root.path().join("quarantine");
    fs::remove_file(quarantine.join("first")).expect("simulate partial cleanup");
    let second = quarantine.join("second");
    let second_identity = identity_for_path(&second).expect("second identity");
    let entry_quarantine = entry_quarantine_name(OsStr::new("second"), &second_identity);
    fs::rename(&second, quarantine.join(&entry_quarantine))
        .expect("simulate crash after child quarantine rename");
    let cleanup_name =
        quarantined_direct_child_cleanup_name("quarantine", &expected).expect("cleanup name");
    fs::rename(&quarantine, root.path().join(&cleanup_name))
        .expect("simulate crash after top-level cleanup rename");

    assert!(remove_quarantined_direct_child_tree(
        &root,
        "quarantine",
        &expected,
        TreeLinkPolicy::UnlinkLinks,
    )
    .expect("resume cleanup"));
    assert!(!quarantine.exists());
    assert!(!root.path().join(cleanup_name).exists());
    assert!(!remove_quarantined_direct_child_tree(
        &root,
        "quarantine",
        &expected,
        TreeLinkPolicy::UnlinkLinks,
    )
    .expect("idempotent completed cleanup"));
}

#[cfg(target_os = "linux")]
#[test]
fn quarantined_tree_cleanup_refuses_nested_mount_mismatch_without_removal() {
    let temp = TempDir::new().expect("tempdir");
    let root = SafeRoot::open_or_create_managed(temp.path().join("root")).expect("root");
    let source = root.path().join("source");
    fs::create_dir(&source).expect("source");
    fs::write(source.join("valuable"), "keep").expect("valuable file");
    let expected = identity_for_path(&source).expect("source identity");
    quarantine_direct_child_directory(&root, "source", "quarantine", &expected)
        .expect("durable quarantine");
    let cleanup_name =
        quarantined_direct_child_cleanup_name("quarantine", &expected).expect("cleanup name");

    // Unprivileged test environments cannot create a same-device bind mount. Inject the
    // otherwise statx-backed mismatch at the first nested audit entry instead.
    inject_next_linux_mount_mismatch("quarantine tree entry during deletion audit");
    let error = remove_quarantined_direct_child_tree(
        &root,
        "quarantine",
        &expected,
        TreeLinkPolicy::UnlinkLinks,
    )
    .expect_err("nested mount mismatch must fail closed");

    assert!(error.to_string().contains("mount crossing"));
    assert!(!root.path().join(cleanup_name).exists());
    assert_eq!(
        fs::read_to_string(root.path().join("quarantine").join("valuable"))
            .expect("quarantined content survives"),
        "keep"
    );
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
#[test]
fn supported_unix_errno_abi_can_be_cleared_explicitly() {
    clear_thread_errno().expect("supported errno ABI");
    assert_eq!(std::io::Error::last_os_error().raw_os_error(), Some(0));
}

#[cfg(unix)]
#[test]
fn empty_coordination_lock_accepts_synthesized_0755_without_weakening_private_locks() {
    let temp = TempDir::new().expect("tempdir");
    let root = SafeRoot::open_or_create_managed(temp.path().join("claims")).expect("managed root");
    let lock_path = root.path().join("board.lock");
    fs::write(&lock_path, "").expect("empty lock");
    fs::set_permissions(&lock_path, fs::Permissions::from_mode(0o755)).expect("synthesized mode");

    let lock = KernelStateLock::acquire_direct_empty_coordination(&root, "board.lock")
        .expect("empty 0755 coordination lock");
    lock.verify_direct_binding(&root)
        .expect("0755 empty coordination lock stays bound");
    drop(lock);

    let error = KernelStateLock::acquire_direct(&root, "board.lock")
        .expect_err("strict private locks must still reject 0755");
    let message = error.to_string();
    assert!(
        message.contains("unsafe mode") || message.contains("owner-private"),
        "strict lock error should mention the private-mode contract: {message}"
    );
    assert_eq!(
        fs::symlink_metadata(&lock_path)
            .expect("metadata")
            .permissions()
            .mode()
            & 0o777,
        0o755
    );
}

#[cfg(unix)]
#[test]
fn empty_coordination_lock_rejects_group_write_and_nonempty_payload() {
    let temp = TempDir::new().expect("tempdir");
    let root = SafeRoot::open_or_create_managed(temp.path().join("claims")).expect("managed root");

    let writable = root.path().join("writable.lock");
    fs::write(&writable, "").expect("empty lock");
    fs::set_permissions(&writable, fs::Permissions::from_mode(0o775)).expect("group write");
    let writable_error = KernelStateLock::acquire_direct_empty_coordination(&root, "writable.lock")
        .expect_err("group-writable coordination lock must fail");
    assert!(
        writable_error.to_string().contains("group/world write"),
        "{}",
        writable_error
    );

    let nonempty = root.path().join("nonempty.lock");
    fs::write(&nonempty, b"payload").expect("nonempty lock");
    fs::set_permissions(&nonempty, fs::Permissions::from_mode(0o755)).expect("synthesized mode");
    let nonempty_error = KernelStateLock::acquire_direct_empty_coordination(&root, "nonempty.lock")
        .expect_err("nonempty coordination lock must fail");
    assert!(
        nonempty_error.to_string().contains("must remain empty"),
        "{}",
        nonempty_error
    );
}

#[cfg(unix)]
#[test]
fn empty_coordination_lock_verify_accepts_mode_0755_after_create() {
    let temp = TempDir::new().expect("tempdir");
    let root = SafeRoot::open_or_create_managed(temp.path().join("claims")).expect("managed root");
    let lock = KernelStateLock::acquire_direct_empty_coordination(&root, "board.lock")
        .expect("create coordination lock");
    fs::set_permissions(lock.path(), fs::Permissions::from_mode(0o755)).expect("synthesize 0755");
    lock.verify_direct_binding(&root)
        .expect("verify must accept synthesized 0755 on an empty coordination lock");
}

#[cfg(unix)]
#[test]
fn stable_lock_refuses_unsafe_existing_mode_without_changing_it() {
    let temp = TempDir::new().expect("tempdir");
    let root = SafeRoot::open_or_create(temp.path().join("state")).expect("state root");
    let lock_path = root.path().join("state.lock");
    fs::write(&lock_path, "").expect("lock file");
    fs::set_permissions(&lock_path, fs::Permissions::from_mode(0o644)).expect("unsafe mode");

    let error = KernelStateLock::acquire(&lock_path).expect_err("unsafe lock must fail");
    assert!(error.to_string().contains("unsafe mode"));
    assert_eq!(
        fs::symlink_metadata(&lock_path)
            .expect("metadata")
            .permissions()
            .mode()
            & 0o777,
        0o644
    );
}

#[cfg(unix)]
#[test]
fn stable_lock_rejects_path_replacement_after_flock() {
    let temp = TempDir::new().expect("tempdir");
    let root = SafeRoot::open_or_create(temp.path().join("state")).expect("state root");
    let lock_path = root.path().join("state.lock");
    let moved_path = root.path().join("state.lock.original");
    set_kernel_lock_after_flock_hook({
        let moved_path = moved_path.clone();
        move |path| {
            fs::rename(path, &moved_path).expect("move acquired lock inode");
            fs::write(path, b"").expect("create replacement lock inode");
            fs::set_permissions(path, fs::Permissions::from_mode(0o600))
                .expect("private replacement mode");
            true
        }
    });

    let error = KernelStateLock::acquire(&lock_path)
        .expect_err("post-flock pathname replacement must fail closed");
    assert!(
        error
            .to_string()
            .contains("does not name its opened descriptor")
            || error.to_string().contains("was rebound"),
        "unexpected error: {error:#}"
    );
    assert!(lock_path.exists());
    assert!(moved_path.exists());
    assert_ne!(
        identity_for_path(&lock_path).expect("replacement identity"),
        identity_for_path(&moved_path).expect("original identity")
    );
}

#[cfg(target_os = "linux")]
#[test]
fn locked_writer_scavenges_only_safe_matching_crash_temps() {
    let temp = TempDir::new().expect("tempdir");
    let root = SafeRoot::open_or_create(temp.path().join("state")).expect("state root");
    let _lock = KernelStateLock::acquire_direct(&root, "claims.lock").expect("lock");
    let residue_name = random_temp_name(OsStr::new("claims.json"));
    let residue = root.path().join(&residue_name);
    fs::write(&residue, "partial").expect("residue");
    fs::set_permissions(&residue, fs::Permissions::from_mode(0o600)).expect("private mode");
    let expected = BoundedRegularReader::identity(&residue).expect("residue identity");
    let quarantine = temp_quarantine_name(OsStr::new("claims.json"), &residue_name, &expected);
    quarantine_regular_file(&root, &residue_name, &quarantine, &expected)
        .expect("simulate crash after temp quarantine rename");
    assert!(!residue.exists());
    assert!(root.path().join(&quarantine).exists());

    assert_eq!(
        AtomicStateWriter::scavenge_direct_temps(&root, "claims.json").expect("scavenge"),
        1
    );
    assert!(!residue.exists());
    AtomicStateWriter::write_direct(&root, "claims.json", b"complete\n").expect("durable write");
    assert_eq!(
        BoundedRegularReader::read_direct(&root, "claims.json", 32).expect("read"),
        b"complete\n"
    );
}

#[cfg(target_os = "linux")]
#[test]
fn root_wide_temp_scavenge_recovers_interrupted_quarantine_and_live_temp() {
    let temp = TempDir::new().expect("tempdir");
    let root = SafeRoot::open_or_create(temp.path().join("state")).expect("state root");
    let _lock = KernelStateLock::acquire_direct(&root, "root.lock").expect("lock");
    let quarantined_target = OsString::from("locator-a.json");
    let quarantined_source = random_temp_name(&quarantined_target);
    let quarantined_path = root.path().join(&quarantined_source);
    fs::write(&quarantined_path, b"partial-a").expect("quarantined source");
    fs::set_permissions(&quarantined_path, fs::Permissions::from_mode(0o600))
        .expect("private quarantine source");
    let identity = BoundedRegularReader::identity(&quarantined_path).expect("source identity");
    let quarantine = temp_quarantine_name(&quarantined_target, &quarantined_source, &identity);
    quarantine_regular_file(&root, &quarantined_source, &quarantine, &identity)
        .expect("simulate interrupted quarantine cleanup");

    let live_target = OsString::from("locator-b.json");
    let live_source = random_temp_name(&live_target);
    let live_path = root.path().join(&live_source);
    fs::write(&live_path, b"partial-b").expect("live source");
    fs::set_permissions(&live_path, fs::Permissions::from_mode(0o600))
        .expect("private live source");

    let foreign_target = OsString::from("foreign.json");
    let foreign_source = random_temp_name(&foreign_target);
    let foreign_path = root.path().join(&foreign_source);
    fs::write(&foreign_path, b"foreign").expect("foreign source");
    fs::set_permissions(&foreign_path, fs::Permissions::from_mode(0o600))
        .expect("private foreign source");

    let removed = AtomicStateWriter::scavenge_direct_temp_namespaces_bounded(&root, 8, |_| {
        Ok(BTreeSet::from([
            quarantined_target.clone(),
            live_target.clone(),
        ]))
    })
    .expect("root-wide recovery");

    assert_eq!(removed, 2);
    assert!(!root.path().join(quarantine).exists());
    assert!(!live_path.exists());
    assert!(foreign_path.exists());
}

#[cfg(target_os = "linux")]
#[test]
fn root_wide_temp_scavenge_rejects_rebound_quarantine_identity() {
    let temp = TempDir::new().expect("tempdir");
    let root = SafeRoot::open_or_create(temp.path().join("state")).expect("state root");
    let _lock = KernelStateLock::acquire_direct(&root, "root.lock").expect("lock");
    let target = OsString::from("locator.json");
    let source = random_temp_name(&target);
    let source_path = root.path().join(&source);
    fs::write(&source_path, b"partial").expect("source");
    fs::set_permissions(&source_path, fs::Permissions::from_mode(0o600)).expect("private source");
    let identity = BoundedRegularReader::identity(&source_path).expect("source identity");
    let forged_identity = FileIdentity {
        device: identity.device,
        file: identity.file.wrapping_add(1),
    };
    let forged = temp_quarantine_name(&target, &source, &forged_identity);
    fs::rename(&source_path, root.path().join(&forged)).expect("forge rebound quarantine");

    let error = AtomicStateWriter::scavenge_direct_temp_namespaces_bounded(&root, 4, |_| {
        Ok(BTreeSet::from([target.clone()]))
    })
    .expect_err("encoded quarantine identity must bind its inode");

    assert!(error
        .to_string()
        .contains("identity is malformed or changed"));
    assert!(root.path().join(forged).exists());
}

#[cfg(target_os = "linux")]
#[test]
fn root_wide_temp_scavenge_rejects_legacy_quarantine_format() {
    let temp = TempDir::new().expect("tempdir");
    let root = SafeRoot::open_or_create(temp.path().join("state")).expect("state root");
    let _lock = KernelStateLock::acquire_direct(&root, "root.lock").expect("lock");
    let target = OsString::from("locator.json");
    let source = random_temp_name(&target);
    let legacy = OsString::from(format!(
        "{TEMP_QUARANTINE_PREFIX}{}-{}-0000000000000001-0000000000000001",
        component_checksum(&target),
        component_checksum(&source)
    ));
    let legacy_path = root.path().join(&legacy);
    fs::write(&legacy_path, b"legacy").expect("legacy quarantine");
    fs::set_permissions(&legacy_path, fs::Permissions::from_mode(0o600))
        .expect("private legacy quarantine");

    let error = AtomicStateWriter::scavenge_direct_temp_namespaces_bounded(&root, 4, |_| {
        Ok(BTreeSet::from([target.clone()]))
    })
    .expect_err("unreleased legacy quarantine format must fail closed");

    assert!(error.to_string().contains("version is unsupported"));
    assert!(legacy_path.exists());
}

#[cfg(target_os = "linux")]
#[test]
fn caller_bounded_temp_scavenge_can_cover_a_large_finite_namespace() {
    let temp = TempDir::new().expect("tempdir");
    let root = SafeRoot::open_or_create(temp.path().join("large-state")).expect("state root");
    for index in 0..=4096_u32 {
        fs::write(root.path().join(format!("filler-{index:04}")), b"").expect("filler entry");
    }
    let residue = root
        .path()
        .join(random_temp_name(OsStr::new("locator.json")));
    fs::write(&residue, b"partial").expect("temp residue");
    fs::set_permissions(&residue, fs::Permissions::from_mode(0o600)).expect("private temp");

    let legacy_error = AtomicStateWriter::scavenge_direct_temps(&root, "locator.json")
        .expect_err("legacy scan budget is intentionally too small");
    assert!(legacy_error.to_string().contains("entry budget"));
    assert_eq!(
        AtomicStateWriter::scavenge_direct_temps_bounded(&root, "locator.json", 4_100)
            .expect("caller capacity covers complete root"),
        1
    );
    assert!(!residue.exists());
}

#[cfg(target_os = "linux")]
#[test]
fn forged_or_legacy_deletion_quarantine_is_never_removed() {
    let temp = TempDir::new().expect("tempdir");
    let root = SafeRoot::open_or_create(temp.path().join("residues")).expect("root");
    let _lock = KernelStateLock::acquire_direct(&root, "bounded-status.lock").expect("lock");
    let residue = root
        .reserve_random_direct_child_directory("git-status")
        .expect("residue");
    let source = residue
        .path()
        .file_name()
        .expect("source name")
        .to_os_string();
    fs::write(residue.path().join("sentinel"), b"keep").expect("sentinel");
    fs::set_permissions(
        residue.path().join("sentinel"),
        fs::Permissions::from_mode(0o600),
    )
    .expect("sentinel mode");
    let mut forged = deletion_quarantine_name(&source, residue.identity())
        .as_bytes()
        .to_vec();
    let tag_start = forged.len().checked_sub(66).expect("tag position");
    forged[tag_start] = if forged[tag_start] == b'a' {
        b'b'
    } else {
        b'a'
    };
    let forged = OsString::from_vec(forged);
    fs::rename(residue.path(), root.path().join(&forged)).expect("forge quarantine name");

    let error = scavenge_private_random_directories(
        &root,
        "bounded-status.lock",
        "git-status",
        PrivateDirectoryScavengeLimits {
            max_root_entries: 8,
            max_directories: 4,
            max_tree_entries: 16,
            max_total_bytes: 1024,
            max_duration: Duration::from_secs(5),
        },
    )
    .expect_err("forged quarantine must fail closed");
    assert!(format!("{error:#}").contains("authentication tag"));
    assert!(root.path().join(&forged).join("sentinel").exists());

    let forged_legacy = forged.to_str().expect("ASCII quarantine name").replacen(
        ".mars-delete-v2-",
        ".maco-delete-v2-",
        1,
    );
    assert!(deletion_quarantine_binding(OsStr::new(&forged_legacy))
        .expect_err("forged legacy quarantine must be rejected")
        .to_string()
        .contains("authentication tag"));

    for name in [
        ".mars-delete-maco-v1-deadbeef-0000000000000001-0000000000000002",
        ".maco-delete-v3-unsupported",
    ] {
        assert!(deletion_quarantine_binding(OsStr::new(name))
            .expect_err("unsupported quarantine version must be rejected")
            .to_string()
            .contains("version is unsupported"));
    }
    assert!(
        deletion_quarantine_binding(OsStr::new(".maco-delete-v2-truncated"))
            .expect_err("malformed legacy v2 quarantine must be rejected")
            .to_string()
            .contains("name is malformed")
    );
}

#[cfg(target_os = "linux")]
#[test]
fn scavenge_resumes_legacy_v2_deletion_quarantine() -> Result<()> {
    let temp = TempDir::new()?;
    let root = SafeRoot::open_or_create(temp.path().join("residues"))?;
    let _lock = KernelStateLock::acquire_direct(&root, "bounded-status.lock")?;
    let residue = root.reserve_random_direct_child_directory("git-status")?;
    let source = residue.path().file_name().context("residue name")?;
    let live_name = deletion_quarantine_name(source, residue.identity());
    let body = live_name
        .to_str()
        .and_then(|name| name.strip_prefix(".mars-delete-v2-"))
        .context("current producer must use the MARS prefix")?;
    let old_name = format!(".maco-delete-v2-{body}");
    let old_path = root.path().join(old_name);
    fs::rename(residue.path(), &old_path)?;
    let payload = SafeRoot::open_existing(&old_path)?;
    let entry = payload.reserve_direct_child_directory("nested")?;
    let current = entry_quarantine_name(OsStr::new("nested"), entry.identity());
    let body = current
        .to_str()
        .and_then(|name| name.strip_prefix(".mars-entry-quarantine-"))
        .context("current entry isolation prefix")?;
    let wrapper =
        payload.reserve_direct_child_directory(format!(".maco-entry-quarantine-{body}"))?;
    fs::rename(entry.path(), wrapper.path().join("payload"))?;

    assert_eq!(
        scavenge_private_random_directories(
            &root,
            "bounded-status.lock",
            "git-status",
            PrivateDirectoryScavengeLimits {
                max_root_entries: 8,
                max_directories: 4,
                max_tree_entries: 1,
                max_total_bytes: 1024,
                max_duration: Duration::from_secs(5),
            },
        )?,
        1
    );
    assert!(!old_path.try_exists()?);
    Ok(())
}

#[test]
fn scavenge_deadline_hook_is_cleared_when_guard_unwinds() {
    let panic = std::panic::catch_unwind(|| {
        let _guard = set_scavenge_deadline_hook(|_| true);
        panic!("injected panic before hook triggers");
    });
    assert!(panic.is_err());
    ensure_before_deadline(None, "after hook guard unwinds")
        .expect("untriggered hook must not leak into later scavenging");
}

#[cfg(target_os = "linux")]
#[test]
fn deadline_interrupted_scavenge_resumes_from_authenticated_quarantine() {
    let temp = TempDir::new().expect("tempdir");
    let root = SafeRoot::open_or_create(temp.path().join("residues")).expect("root");
    let _lock = KernelStateLock::acquire_direct(&root, "bounded-status.lock").expect("lock");
    let residue = root
        .reserve_random_direct_child_directory("git-status")
        .expect("residue");
    for name in ["first", "second"] {
        fs::write(residue.path().join(name), name).expect("residue file");
        fs::set_permissions(residue.path().join(name), fs::Permissions::from_mode(0o600))
            .expect("private residue file");
    }
    let limits = PrivateDirectoryScavengeLimits {
        max_root_entries: 8,
        max_directories: 4,
        max_tree_entries: 16,
        max_total_bytes: 1024,
        max_duration: Duration::from_secs(5),
    };
    let mut child_quarantines = 0usize;
    let _hook_guard = set_scavenge_deadline_hook(move |phase| {
        if phase == "before child quarantine" {
            child_quarantines = child_quarantines.saturating_add(1);
        }
        child_quarantines == 2
    });

    let error =
        scavenge_private_random_directories(&root, "bounded-status.lock", "git-status", limits)
            .expect_err("forced deadline must interrupt cleanup");
    assert!(format!("{error:#}").contains("time budget"));
    assert!(!residue.path().exists());

    assert_eq!(
        scavenge_private_random_directories(&root, "bounded-status.lock", "git-status", limits,)
            .expect("resume authenticated cleanup"),
        1
    );
    let entries = fs::read_dir(root.path())
        .expect("root entries")
        .map(|entry| entry.expect("entry").file_name())
        .collect::<Vec<_>>();
    assert_eq!(entries, vec![OsString::from("bounded-status.lock")]);
}

#[cfg(any(unix, windows))]
fn inventory_limits(max_entries: usize) -> BoundedTreeWalkLimits {
    BoundedTreeWalkLimits {
        max_depth: 16,
        max_entries,
        max_path_bytes: 4096,
        max_total_path_bytes: 64 * 1024,
        max_duration: Duration::from_secs(5),
        same_device: true,
    }
}

#[cfg(any(unix, windows))]
fn walk_inventory_with_budget_for_test<F>(
    binding: &DirectoryBindingGuard,
    limits: BoundedTreeWalkLimits,
    budget: &mut InventoryBudget,
    mut action: F,
) -> Result<()>
where
    F: FnMut(&BoundedTreeEntry) -> Result<BoundedTreeWalkAction>,
{
    let mut entries = Vec::new();
    let mut boundaries = Vec::new();
    #[cfg(unix)]
    {
        let root_stat = fstat(binding.directory.as_raw_fd())?;
        #[cfg(target_os = "linux")]
        let root_mount_id = if limits.same_device {
            Some(linux_mount_identity_for_fd(binding.directory.as_raw_fd())?.mount_id)
        } else {
            None
        };
        InventoryWalkState {
            root_device: root_stat.st_dev,
            #[cfg(target_os = "linux")]
            root_mount_id,
            limits,
            options: BoundedTreeWalkOptions::default(),
            budget,
            action: &mut action,
            entries: &mut entries,
            nested_repository_boundaries: &mut boundaries,
        }
        .walk(binding.directory.as_raw_fd(), Path::new(""), 0)
    }
    #[cfg(windows)]
    {
        walk_bound_windows_dir(
            binding,
            Path::new(""),
            0,
            binding.identity.device,
            limits,
            BoundedTreeWalkOptions::default(),
            budget,
            &mut action,
            &mut entries,
            &mut boundaries,
        )
    }
}

#[cfg(any(unix, windows))]
#[test]
fn inventory_timeout_reports_context_without_counting_enumeration_as_inspection() {
    let mut budget = InventoryBudget::new(inventory_limits(2)).expect("inventory budget");
    budget.current_relative_directory = PathBuf::from("vendor/sdk");
    budget.consume_entry().expect("first enumerated name");
    budget.consume_entry().expect("second enumerated name");
    budget.started_at = Instant::now()
        .checked_sub(Duration::from_millis(50))
        .expect("earlier start");
    budget.deadline = Instant::now();

    let error = budget
        .ensure_before_deadline("before directory stream open")
        .expect_err("expired inventory must fail closed");
    let message = format!("{error:#}");
    assert!(message.contains("time limit before directory stream open"));
    assert!(message.contains("failure_class=inventory_timeout"));
    assert!(message.contains("relative_directory=\"vendor/sdk\""));
    assert!(message.contains("entries_inspected=0"));
    let elapsed_ms = message
        .split("elapsed_ms=")
        .nth(1)
        .and_then(|value| value.split_whitespace().next())
        .expect("elapsed milliseconds")
        .parse::<u128>()
        .expect("numeric elapsed milliseconds");
    assert!(elapsed_ms >= 50);
}

#[cfg(any(unix, windows))]
#[test]
fn inventory_diagnostics_count_inspections_and_restore_parent_directory() {
    let temp = TempDir::new().expect("tempdir");
    let root = temp.path().join("repo");
    fs::create_dir_all(root.join("a-dir")).expect("child directory");
    fs::write(root.join("a-dir/leaf.txt"), "leaf\n").expect("child file");
    fs::write(root.join("z.txt"), "last\n").expect("root file");
    let binding = DirectoryBindingGuard::bind(&root).expect("bind repository root");
    let limits = inventory_limits(3);
    let mut budget = InventoryBudget::new(limits).expect("inventory budget");
    walk_inventory_with_budget_for_test(&binding, limits, &mut budget, |entry| {
        Ok(if entry.kind == BoundedTreeEntryKind::Directory {
            BoundedTreeWalkAction::RecordAndDescend
        } else {
            BoundedTreeWalkAction::Record
        })
    })
    .expect("inspect child and later root entries");

    assert_eq!(budget.remaining_entries, 0);
    assert_eq!(budget.entries_inspected, 3);
    assert!(budget.current_relative_directory.as_os_str().is_empty());
    budget.deadline = Instant::now();
    let message = format!(
        "{:#}",
        budget
            .ensure_before_deadline("after repository traversal")
            .expect_err("completed traversal still obeys its deadline")
    );
    assert!(message.contains("relative_directory=\".\""));
    assert!(message.contains("entries_inspected=3"));
    assert!(!message.contains(&format!("{:?}", root)));
}

#[cfg(any(unix, windows))]
#[test]
fn inventory_diagnostics_count_the_entry_before_a_callback_failure() {
    let temp = TempDir::new().expect("tempdir");
    fs::write(temp.path().join("a.txt"), "first\n").expect("first file");
    fs::write(temp.path().join("z.txt"), "last\n").expect("last file");
    let binding = DirectoryBindingGuard::bind(temp.path()).expect("bind repository root");
    let limits = inventory_limits(2);
    let mut budget = InventoryBudget::new(limits).expect("inventory budget");
    let error = walk_inventory_with_budget_for_test(&binding, limits, &mut budget, |_| {
        bail!("callback failure sentinel")
    })
    .expect_err("callback error must stop traversal");

    assert!(format!("{error:#}").contains("callback failure sentinel"));
    assert_eq!(budget.remaining_entries, 0);
    assert_eq!(budget.entries_inspected, 1);
}

#[cfg(any(unix, windows))]
fn nested_repository_options() -> BoundedTreeWalkOptions {
    BoundedTreeWalkOptions {
        stop_at_nested_repositories: true,
    }
}

#[cfg(any(unix, windows))]
#[test]
fn bounded_tree_walk_stops_at_nested_repository_markers_and_keeps_root_traversal() {
    let temp = TempDir::new().expect("tempdir");
    let root = temp.path().join("repo");
    fs::create_dir_all(root.join(".git")).expect("root marker directory");
    fs::write(root.join(".git/root-metadata"), "root metadata\n").expect("root metadata");
    fs::write(root.join("outer.txt"), "outer\n").expect("outer file");
    fs::create_dir_all(root.join("vendor/sdk/.git")).expect("nested marker directory");
    fs::write(root.join("vendor/sdk/.git/config"), "nested config\n").expect("nested config");
    fs::write(root.join("vendor/sdk/payload.bin"), "nested payload\n").expect("nested payload");
    fs::create_dir_all(root.join("vendor/peer/.git")).expect("sibling marker directory");
    fs::write(root.join("vendor/peer/peer.bin"), "sibling payload\n").expect("sibling payload");
    fs::create_dir_all(root.join("a/b/c")).expect("deep nested repository");
    fs::write(root.join("a/b/c/.git"), "gitdir: elsewhere\n").expect("nested marker file");
    fs::write(root.join("a/b/c/deep.bin"), "deep payload\n").expect("deep payload");
    fs::write(root.join("a/b/sibling.txt"), "visible sibling\n").expect("visible sibling");

    let binding = DirectoryBindingGuard::bind(&root).expect("bind repository root");
    let result = BoundedTreeWalker::walk_bound_with_options_detailed(
        &binding,
        inventory_limits(64),
        nested_repository_options(),
        |entry| {
            Ok(if entry.kind == BoundedTreeEntryKind::Directory {
                BoundedTreeWalkAction::RecordAndDescend
            } else {
                BoundedTreeWalkAction::Record
            })
        },
    )
    .expect("bounded nested-repository inventory");
    assert_eq!(
        result.nested_repository_boundaries,
        vec![
            PathBuf::from("a/b/c"),
            PathBuf::from("vendor/peer"),
            PathBuf::from("vendor/sdk"),
        ]
    );
    let paths = result
        .entries
        .iter()
        .map(|entry| entry.relative_path.as_path())
        .collect::<Vec<_>>();

    for expected in [
        Path::new("outer.txt"),
        Path::new(".git"),
        Path::new(".git/root-metadata"),
        Path::new("vendor/sdk"),
        Path::new("vendor/peer"),
        Path::new("a/b/c"),
        Path::new("a/b/sibling.txt"),
    ] {
        assert!(paths.contains(&expected), "missing {}", expected.display());
    }
    for excluded in [
        Path::new("vendor/sdk/.git"),
        Path::new("vendor/sdk/.git/config"),
        Path::new("vendor/sdk/payload.bin"),
        Path::new("vendor/peer/.git"),
        Path::new("vendor/peer/peer.bin"),
        Path::new("a/b/c/.git"),
        Path::new("a/b/c/deep.bin"),
    ] {
        assert!(
            !paths.contains(&excluded),
            "unexpected nested path {}",
            excluded.display()
        );
    }
}

#[cfg(any(unix, windows))]
#[test]
fn bounded_tree_walk_default_still_descends_into_nested_repositories() {
    let temp = TempDir::new().expect("tempdir");
    let root = temp.path().join("repo");
    fs::create_dir_all(root.join("vendor/sdk/.git")).expect("nested marker directory");
    fs::write(root.join("vendor/sdk/.git/config"), "nested config\n").expect("nested config");
    fs::write(root.join("vendor/sdk/payload.bin"), "nested payload\n").expect("nested payload");

    let entries =
        BoundedTreeWalker::walk(&root, inventory_limits(16)).expect("default bounded inventory");

    assert!(entries
        .iter()
        .any(|entry| entry.relative_path == Path::new("vendor/sdk/.git/config")));
    assert!(entries
        .iter()
        .any(|entry| entry.relative_path == Path::new("vendor/sdk/payload.bin")));
}

#[cfg(any(unix, windows))]
#[test]
fn bounded_tree_walk_nested_boundaries_do_not_spend_content_budgets() {
    let temp = TempDir::new().expect("tempdir");
    let root = temp.path().join("repo");
    let nested = root.join("vendor/sdk");
    fs::create_dir_all(&nested).expect("nested repository directory");
    fs::write(nested.join(".git"), "gitdir: elsewhere\n").expect("nested marker file");
    for index in 0..32 {
        fs::write(
            nested.join(format!("payload-{index:02}.bin")),
            "nested payload\n",
        )
        .expect("nested payload");
    }

    let binding = DirectoryBindingGuard::bind(&root).expect("bind repository root");
    let entry_limits = inventory_limits(2);
    let entry_result = BoundedTreeWalker::walk_bound_with_options_detailed(
        &binding,
        entry_limits,
        nested_repository_options(),
        |entry| {
            Ok(if entry.kind == BoundedTreeEntryKind::Directory {
                BoundedTreeWalkAction::RecordAndDescend
            } else {
                BoundedTreeWalkAction::Record
            })
        },
    )
    .expect("nested content must not spend the remaining entry budget");
    assert_eq!(
        entry_result.nested_repository_boundaries,
        vec![PathBuf::from("vendor/sdk")]
    );
    let default_entry_error = BoundedTreeWalker::walk(&root, entry_limits)
        .expect_err("default traversal must retain ordinary entry accounting");
    assert!(format!("{default_entry_error:#}").contains("entry limit"));

    let outer = PathBuf::from("vendor");
    let boundary = outer.join("sdk");
    let outer_path_bytes = outer
        .as_os_str()
        .len()
        .saturating_add(boundary.as_os_str().len());
    let mut path_limits = inventory_limits(64);
    path_limits.max_total_path_bytes = outer_path_bytes;
    let path_result = BoundedTreeWalker::walk_bound_with_options_detailed(
        &binding,
        path_limits,
        nested_repository_options(),
        |entry| {
            Ok(if entry.kind == BoundedTreeEntryKind::Directory {
                BoundedTreeWalkAction::RecordAndDescend
            } else {
                BoundedTreeWalkAction::Record
            })
        },
    )
    .expect("nested content must not spend the remaining path-byte budget");
    assert_eq!(
        path_result.nested_repository_boundaries,
        vec![PathBuf::from("vendor/sdk")]
    );
    let default_path_error = BoundedTreeWalker::walk(&root, path_limits)
        .expect_err("default traversal must retain ordinary path-byte accounting");
    assert!(format!("{default_path_error:#}").contains("aggregate"));
}

#[cfg(any(unix, windows))]
#[test]
fn bounded_tree_walk_probes_nested_boundary_before_enforcing_descent_depth() {
    let temp = TempDir::new().expect("tempdir");
    let boundary_root = temp.path().join("boundary-root");
    fs::create_dir_all(boundary_root.join("nested/.git")).expect("boundary at maximum depth");
    let mut limits = inventory_limits(8);
    limits.max_depth = 1;
    let binding = DirectoryBindingGuard::bind(&boundary_root).expect("bind boundary root");
    let result = BoundedTreeWalker::walk_bound_with_options_detailed(
        &binding,
        limits,
        nested_repository_options(),
        |entry| {
            Ok(if entry.kind == BoundedTreeEntryKind::Directory {
                BoundedTreeWalkAction::RecordAndDescend
            } else {
                BoundedTreeWalkAction::Record
            })
        },
    )
    .expect("boundary exactly at maximum depth must terminate successfully");
    assert_eq!(
        result.nested_repository_boundaries,
        vec![PathBuf::from("nested")]
    );

    let ordinary_root = temp.path().join("ordinary-root");
    fs::create_dir_all(ordinary_root.join("ordinary")).expect("ordinary maximum-depth directory");
    let ordinary_binding = DirectoryBindingGuard::bind(&ordinary_root).expect("bind ordinary root");
    let error = BoundedTreeWalker::walk_bound_with_options_detailed(
        &ordinary_binding,
        limits,
        nested_repository_options(),
        |entry| {
            Ok(if entry.kind == BoundedTreeEntryKind::Directory {
                BoundedTreeWalkAction::RecordAndDescend
            } else {
                BoundedTreeWalkAction::Record
            })
        },
    )
    .expect_err("ordinary descent at the maximum depth must still fail closed");
    assert!(format!("{error:#}").contains("depth"));
}

#[cfg(unix)]
#[test]
fn bounded_tree_walk_records_but_never_follows_unsafe_entries() {
    use std::os::unix::fs::{symlink, FileTypeExt};

    let temp = TempDir::new().expect("tempdir");
    let root = temp.path().join("repo");
    let outside = temp.path().join("outside");
    fs::create_dir_all(root.join("src")).expect("repo tree");
    fs::create_dir_all(&outside).expect("outside tree");
    fs::write(root.join("src/lib.rs"), "pub fn ok() {}\n").expect("source");
    fs::write(outside.join("secret"), "outside\n").expect("outside secret");
    fs::hard_link(root.join("src/lib.rs"), root.join("hardlink.rs")).expect("hardlink");
    symlink(&outside, root.join("outside-link")).expect("outside symlink");
    let socket_path = root.join("socket");
    let _socket = crate::test_support::bind_test_unix_socket(&socket_path).expect("unix socket");
    assert!(
        fs::symlink_metadata(&socket_path)
            .expect("socket metadata")
            .file_type()
            .is_socket(),
        "fixture socket must remain a socket entry"
    );

    let entries = BoundedTreeWalker::walk(&root, inventory_limits(32)).expect("inventory");
    assert!(entries.iter().any(|entry| {
        entry.relative_path == Path::new("outside-link")
            && entry.kind == BoundedTreeEntryKind::Symlink
    }));
    assert!(entries.iter().any(|entry| {
        entry.relative_path == Path::new("socket") && entry.kind == BoundedTreeEntryKind::Special
    }));
    assert!(!entries
        .iter()
        .any(|entry| entry.relative_path == Path::new("outside-link/secret")));
    assert!(entries
        .iter()
        .filter(|entry| entry.kind == BoundedTreeEntryKind::RegularFile)
        .all(|entry| entry.hard_link_count == 2 && !entry.is_safe_regular_file()));
}

#[cfg(unix)]
#[test]
fn bounded_tree_walk_enforces_entry_depth_and_path_budgets() {
    let temp = TempDir::new().expect("tempdir");
    let root = temp.path().join("repo");
    fs::create_dir_all(root.join("a/b")).expect("repo tree");
    fs::write(root.join("a/b/file"), "data").expect("file");

    let error = BoundedTreeWalker::walk(&root, inventory_limits(1))
        .expect_err("entry limit must fail closed");
    assert!(format!("{error:#}").contains("entry limit"));

    let mut limits = inventory_limits(16);
    limits.max_depth = 2;
    let error = BoundedTreeWalker::walk(&root, limits).expect_err("depth limit must fail closed");
    assert!(format!("{error:#}").contains("depth"));

    limits = inventory_limits(16);
    limits.max_total_path_bytes = 2;
    let error =
        BoundedTreeWalker::walk(&root, limits).expect_err("path aggregate must fail closed");
    assert!(format!("{error:#}").contains("aggregate"));
}

#[cfg(unix)]
#[test]
fn bounded_tree_walk_checks_deadline_after_callback() {
    let root = tempfile::tempdir().expect("tempdir");
    fs::write(root.path().join("entry"), "data").expect("write entry");
    let limits = BoundedTreeWalkLimits {
        max_depth: 8,
        max_entries: 8,
        max_path_bytes: 128,
        max_total_path_bytes: 1024,
        max_duration: Duration::from_millis(1),
        same_device: true,
    };

    let error = BoundedTreeWalker::walk_with(root.path(), limits, |_entry| {
        std::thread::sleep(Duration::from_millis(5));
        Ok(BoundedTreeWalkAction::Record)
    })
    .expect_err("callback overrun must fail the hard deadline check");

    assert!(error.to_string().contains("time limit"));
}

#[cfg(unix)]
#[test]
fn optional_relative_reader_preserves_scopes_and_rejects_unsafe_files() {
    use std::os::unix::fs::{symlink, FileTypeExt};

    let temp = TempDir::new().expect("tempdir");
    let root = temp.path().join("repo");
    fs::create_dir_all(root.join("src")).expect("repo tree");
    fs::write(root.join("src/lib.rs"), "source\n").expect("source");
    fs::hard_link(root.join("src/lib.rs"), root.join("hardlink.rs")).expect("hardlink");
    symlink("src/lib.rs", root.join("link.rs")).expect("symlink");
    let socket_path = root.join("socket");
    let _socket = crate::test_support::bind_test_unix_socket(&socket_path).expect("unix socket");
    assert!(
        fs::symlink_metadata(&socket_path)
            .expect("socket metadata")
            .file_type()
            .is_socket(),
        "fixture socket must remain a socket entry"
    );

    assert_eq!(
        BoundedRegularReader::read_relative_optional_utf8(&root, "missing.rs", 64)
            .expect("missing scope"),
        None
    );
    assert_eq!(
        BoundedRegularReader::read_relative_optional_utf8(&root, "src", 64)
            .expect("directory scope"),
        None
    );
    for path in ["src/lib.rs", "hardlink.rs", "link.rs", "socket"] {
        assert!(BoundedRegularReader::read_relative_optional_utf8(&root, path, 64).is_err());
    }
}

#[cfg(target_os = "linux")]
#[test]
fn private_scavenging_recovers_fallback_containers_with_payload_budgets() -> Result<()> {
    for prepared in [false, true] {
        let temp = TempDir::new()?;
        let root = SafeRoot::open_or_create(temp.path().join("residues"))?;
        let _lock = KernelStateLock::acquire_direct(&root, "bounded-status.lock")?;
        let residue = root.reserve_random_direct_child_directory("git-status")?;
        let payload = SafeRoot::open_existing(residue.path())?;
        let sub = payload.reserve_direct_child_directory("sub")?;
        AtomicStateWriter::write_direct(&SafeRoot::open_existing(sub.path())?, "data", b"payload")?;
        let _errno = inject_rename_noreplace_errno(libc::EINVAL);
        let limits = PrivateDirectoryScavengeLimits {
            max_root_entries: 16,
            max_directories: 4,
            max_tree_entries: 32,
            max_total_bytes: 8192,
            max_duration: Duration::from_secs(5),
        };
        if prepared {
            interrupt_after_quarantine_container_prepare();
        }
        let deadline_guard = set_scavenge_deadline_hook(move |phase| {
            !prepared && phase == "before opening quarantined tree"
        });
        assert!(scavenge_private_random_directories(
            &root,
            "bounded-status.lock",
            "git-status",
            limits
        )
        .is_err());
        drop(deadline_guard);
        let mut too_small = limits;
        too_small.max_total_bytes = 6; // The seven-byte payload exceeds the limit.
        let error = scavenge_private_random_directories(
            &root,
            "bounded-status.lock",
            "git-status",
            too_small,
        )
        .expect_err("payload must exceed the byte budget");
        assert!(format!("{error:#}").contains("byte cleanup budget"));
        too_small = limits;
        too_small.max_tree_entries = 1; // The subdirectory and file need two entries.
        let error = scavenge_private_random_directories(
            &root,
            "bounded-status.lock",
            "git-status",
            too_small,
        )
        .expect_err("payload must exceed the tree entry budget");
        assert!(format!("{error:#}").contains("global entry budget"));
        let exact = PrivateDirectoryScavengeLimits {
            max_tree_entries: 2,
            max_total_bytes: 7,
            ..limits
        };
        scavenge_private_random_directories(&root, "bounded-status.lock", "git-status", exact)?;
        assert_eq!(
            root.direct_child_names_bounded(16)?,
            vec![OsString::from("bounded-status.lock")]
        );
    }
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn private_scavenging_retries_nested_isolation_with_exact_payload_limits() -> Result<()> {
    let temp = TempDir::new()?;
    let root = SafeRoot::open_or_create(temp.path().join("residues"))?;
    let _lock = KernelStateLock::acquire_direct(&root, "status.lock")?;
    let residue = root.reserve_random_direct_child_directory("git-status")?;
    let payload = SafeRoot::open_existing(residue.path())?;
    let sub = payload.reserve_direct_child_directory("sub")?;
    AtomicStateWriter::write_direct(&SafeRoot::open_existing(sub.path())?, "data", b"payload")?;
    let limits = PrivateDirectoryScavengeLimits {
        max_root_entries: 2,
        max_directories: 1,
        max_tree_entries: 2,
        max_total_bytes: 7,
        max_duration: Duration::from_secs(5),
    };
    let _errno = inject_rename_noreplace_errno(libc::EINVAL);
    let deadline = set_scavenge_deadline_hook(|phase| phase == "before child unlink");
    let error = scavenge_private_random_directories(&root, "status.lock", "git-status", limits)
        .expect_err("interrupt after the nested entry has been isolated");
    assert!(format!("{error:#}").contains("before child unlink"));
    drop(deadline);
    let quarantine = deletion_quarantine_name(&residue.name, residue.identity());
    let payload = quarantined_payload_root(&root, &quarantine, residue.identity())?
        .context("interrupted private payload")?;
    let names = payload.direct_child_names_bounded(1)?;
    assert_eq!(names.len(), 1);
    assert!(entry_quarantine_identity(&names[0])?.is_some());
    let sub = SafeRoot::open_existing(payload.path().join(&names[0]).join("payload"))?;
    let nested_names = sub.direct_child_names_bounded(1)?;
    assert_eq!(nested_names.len(), 1);
    assert!(entry_quarantine_identity(&nested_names[0])?.is_some());
    assert_eq!(
        fs::read(sub.path().join(&nested_names[0]).join("payload"))?,
        b"payload"
    );
    for (too_small, message) in [
        (
            PrivateDirectoryScavengeLimits {
                max_tree_entries: 1,
                ..limits
            },
            "global entry budget",
        ),
        (
            PrivateDirectoryScavengeLimits {
                max_total_bytes: 6,
                ..limits
            },
            "byte cleanup budget",
        ),
    ] {
        let error =
            scavenge_private_random_directories(&root, "status.lock", "git-status", too_small)
                .expect_err("payload must exceed the selected budget");
        assert!(format!("{error:#}").contains(message));
        assert_eq!(payload.direct_child_names_bounded(1)?, names);
        assert_eq!(sub.direct_child_names_bounded(1)?, nested_names);
    }
    scavenge_private_random_directories(&root, "status.lock", "git-status", limits)?;
    assert_eq!(
        root.direct_child_names_bounded(4)?,
        vec![OsString::from("status.lock")]
    );
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn private_scavenging_recovers_interrupted_isolation_at_maximum_depth() -> Result<()> {
    let temp = TempDir::new()?;
    let root = SafeRoot::open_or_create(temp.path().join("residues"))?;
    let _lock = KernelStateLock::acquire_direct(&root, "status.lock")?;
    let residue = root.reserve_random_direct_child_directory("git-status")?;
    let mut payload = SafeRoot::open_existing(residue.path())?;
    for _ in 0..MAX_TREE_DEPTH {
        let directory = payload.reserve_direct_child_directory("d")?;
        payload = SafeRoot::open_existing(directory.path())?;
    }
    AtomicStateWriter::write_direct(&payload, "data", b"payload")?;
    let limits = PrivateDirectoryScavengeLimits {
        max_root_entries: 2,
        max_directories: 1,
        max_tree_entries: MAX_TREE_DEPTH + 1, // Nested directories and one file.
        max_total_bytes: 7,
        max_duration: Duration::from_secs(5),
    };
    let _errno = inject_rename_noreplace_errno(libc::EINVAL);
    let deadline = set_scavenge_deadline_hook(|phase| phase == "before child unlink");
    let error = scavenge_private_random_directories(&root, "status.lock", "git-status", limits)
        .expect_err("interrupt at the leaf after isolating the maximum logical directory depth");
    assert!(format!("{error:#}").contains("before child unlink"));
    drop(deadline);
    scavenge_private_random_directories(&root, "status.lock", "git-status", limits)?;
    assert_eq!(
        root.direct_child_names_bounded(2)?,
        vec![OsString::from("status.lock")]
    );
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn private_scavenging_resumes_nested_isolation_after_two_interruptions() -> Result<()> {
    let temp = TempDir::new()?;
    let root = SafeRoot::open_or_create(temp.path().join("residues"))?;
    let _lock = KernelStateLock::acquire_direct(&root, "status.lock")?;
    let residue = root.reserve_random_direct_child_directory("git-status")?;
    let payload = SafeRoot::open_existing(residue.path())?;
    AtomicStateWriter::write_direct(&payload, "data", b"payload")?;
    let limits = PrivateDirectoryScavengeLimits {
        max_root_entries: 2,
        max_directories: 1,
        max_tree_entries: 1,
        max_total_bytes: 7,
        max_duration: Duration::from_secs(5),
    };
    let _errno = inject_rename_noreplace_errno(libc::EINVAL);
    let quarantine = deletion_quarantine_name(&residue.name, residue.identity());
    let mut previous_wrapper = None;
    for _ in 0..2 {
        let deadline = set_scavenge_deadline_hook(|phase| phase == "before child unlink");
        let error = scavenge_private_random_directories(&root, "status.lock", "git-status", limits)
            .expect_err("interrupt before unlink on each of two consecutive attempts");
        assert!(format!("{error:#}").contains("before child unlink"));
        drop(deadline);
        let payload = quarantined_payload_root(&root, &quarantine, residue.identity())?
            .context("interrupted private payload")?;
        let names = payload.direct_child_names_bounded(1)?;
        assert_eq!(names.len(), 1);
        assert!(entry_quarantine_identity(&names[0])?.is_some());
        let wrapper = payload.bind_existing_direct_child_directory(&names[0])?;
        let binding = (names[0].clone(), wrapper.identity().clone());
        if let Some(previous) = &previous_wrapper {
            assert_eq!(&binding, previous);
        }
        previous_wrapper = Some(binding);
        assert_eq!(fs::read(wrapper.path().join("payload"))?, b"payload");
    }
    scavenge_private_random_directories(&root, "status.lock", "git-status", limits)?;
    assert_eq!(
        root.direct_child_names_bounded(4)?,
        vec![OsString::from("status.lock")]
    );
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn private_scavenging_recovers_earlier_siblings_after_two_interruptions() -> Result<()> {
    let temp = TempDir::new()?;
    let root = SafeRoot::open_or_create(temp.path().join("residues"))?;
    let _lock = KernelStateLock::acquire_direct(&root, "status.lock")?;
    let residue = root.reserve_random_direct_child_directory("git-status")?;
    let payload = SafeRoot::open_existing(residue.path())?;
    for name in [".a", ".b"] {
        AtomicStateWriter::write_direct(&payload, name, b"payload")?;
    }
    let limits = PrivateDirectoryScavengeLimits {
        max_root_entries: 2,
        max_directories: 1,
        max_tree_entries: 2,
        max_total_bytes: 14,
        max_duration: Duration::from_secs(5),
    };
    let _errno = inject_rename_noreplace_errno(libc::EINVAL);
    let quarantine = deletion_quarantine_name(&residue.name, residue.identity());
    let mut previous_wrapper = None;
    for _ in 0..2 {
        let deadline = set_scavenge_deadline_hook(|phase| phase == "before child unlink");
        let error = scavenge_private_random_directories(&root, "status.lock", "git-status", limits)
            .expect_err("interrupt before unlink on each of two consecutive attempts");
        assert!(format!("{error:#}").contains("before child unlink"));
        drop(deadline);
        let payload = quarantined_payload_root(&root, &quarantine, residue.identity())?
            .context("interrupted private payload")?;
        let names = payload.direct_child_names_bounded(2)?;
        assert_eq!(names.len(), 2);
        assert_eq!(names[0], OsStr::new(".b"));
        assert!(entry_quarantine_identity(&names[1])?.is_some());
        let wrapper = payload.bind_existing_direct_child_directory(&names[1])?;
        let binding = (names[1].clone(), wrapper.identity().clone());
        if let Some(previous) = &previous_wrapper {
            assert_eq!(&binding, previous);
        }
        previous_wrapper = Some(binding);
        assert_eq!(fs::read(wrapper.path().join("payload"))?, b"payload");
        assert_eq!(fs::read(payload.path().join(".b"))?, b"payload");
    }
    scavenge_private_random_directories(&root, "status.lock", "git-status", limits)?;
    assert_eq!(
        root.direct_child_names_bounded(2)?,
        vec![OsString::from("status.lock")]
    );
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn private_scavenging_rejects_duplicate_and_mismatched_isolation_wrappers() -> Result<()> {
    for duplicate in [false, true] {
        let temp = TempDir::new()?;
        let root = SafeRoot::open_or_create(temp.path().join("residues"))?;
        let _lock = KernelStateLock::acquire_direct(&root, "status.lock")?;
        let residue = root.reserve_random_direct_child_directory("git-status")?;
        let payload = SafeRoot::open_existing(residue.path())?;
        let names: &[&str] = if duplicate {
            &["first", "second"]
        } else {
            &["first"]
        };
        for &name in names {
            AtomicStateWriter::write_direct(&payload, name, b"payload")?;
            let mut expected = identity_for_path(payload.path().join(name))?;
            if !duplicate {
                expected.file ^= 1_u64 << 63;
            }
            let wrapper = entry_quarantine_name(OsStr::new(name), &expected);
            let slot = payload.reserve_direct_child_directory(&wrapper)?;
            assert_ne!(slot.identity(), &expected);
            fs::rename(payload.path().join(name), slot.path().join("payload"))?;
        }
        let before = payload.direct_child_names_bounded(4)?;
        let limits = PrivateDirectoryScavengeLimits {
            max_root_entries: 2,
            max_directories: 1,
            max_tree_entries: 16,
            max_total_bytes: 32,
            max_duration: Duration::from_secs(5),
        };
        let _errno = inject_rename_noreplace_errno(libc::EINVAL);
        let error = scavenge_private_random_directories(&root, "status.lock", "git-status", limits)
            .expect_err("unverified isolation headroom must fail closed");
        assert!(format!("{error:#}").contains(if duplicate {
            "duplicate"
        } else {
            "binding mismatch"
        }));
        assert_eq!(payload.direct_child_names_bounded(4)?, before);
        assert!(root.direct_child_exists(&residue.name)?);
        for wrapper in before {
            assert_eq!(
                fs::read(payload.path().join(wrapper).join("payload"))?,
                b"payload"
            );
        }
    }
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn private_scavenging_caps_isolation_headroom_across_the_entire_tree() -> Result<()> {
    let temp = TempDir::new()?;
    let root = SafeRoot::open_or_create(temp.path().join("residues"))?;
    let _lock = KernelStateLock::acquire_direct(&root, "status.lock")?;
    let residue = root.reserve_random_direct_child_directory("git-status")?;
    let payload = SafeRoot::open_existing(residue.path())?;
    let wrapper = entry_quarantine_name(OsStr::new("unlinked"), payload.identity());
    for index in 0..=MAX_ISOLATION_WRAPPERS {
        let directory = payload.reserve_direct_child_directory(format!("child-{index}"))?;
        SafeRoot::open_existing(directory.path())?.reserve_direct_child_directory(&wrapper)?;
    }
    let limits = PrivateDirectoryScavengeLimits {
        max_root_entries: 2,
        max_directories: 1,
        max_tree_entries: MAX_ISOLATION_WRAPPERS + 1,
        max_total_bytes: 1,
        max_duration: Duration::from_secs(5),
    };
    let error = scavenge_private_random_directories(&root, "status.lock", "git-status", limits)
        .expect_err("one wrapper per directory cannot bypass the tree-wide cap");
    assert!(format!("{error:#}").contains("tree-wide isolation wrapper limit"));
    assert!(root.direct_child_exists(&residue.name)?);
    assert_eq!(
        payload
            .direct_child_names_bounded(MAX_ISOLATION_WRAPPERS + 1)?
            .len(),
        MAX_ISOLATION_WRAPPERS + 1
    );
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn recovered_cleanup_proof_is_synced_before_sentinel_unlink() -> Result<()> {
    let temp = TempDir::new()?;
    let root = SafeRoot::open_or_create(temp.path().join("private"))?;
    let child = root.reserve_direct_child_directory("source")?;
    let _errno = inject_rename_noreplace_errno(libc::EINVAL);
    quarantine_direct_child_directory(&root, "source", "quarantine", child.identity())?;
    let slot = open_container(&root, OsStr::new("quarantine"), None, child.identity())?;
    remove_tree_at_name_linux(
        &slot.root,
        OsStr::new(PAYLOAD_ENTRY_NAME),
        child.identity(),
        TreeLinkPolicy::UnlinkLinks,
    )?;
    for phase in ["after proof link", "after proof sync"] {
        SAFE_STATE_TEST_CONTAINER_CLEANUP_CHECKPOINT.with(|slot| slot.set(Some(phase)));
        let slot = open_container(&root, OsStr::new("quarantine"), None, child.identity())?;
        let error = remove_empty_container(&root, OsStr::new("quarantine"), slot)
            .expect_err("interrupt cleanup before sentinel unlink");
        assert!(format!("{error:#}").contains(phase));
        let entries = root.direct_child_names_bounded(4)?;
        assert_eq!(entries.len(), 2);
        let slot = open_container(&root, OsStr::new("quarantine"), None, child.identity())?;
        assert!(slot.cleanup_authorized);
        assert!(slot.root.direct_child_exists(QUARANTINE_SENTINEL)?);
        let proof_name = empty_container_proof_name(OsStr::new("quarantine"), &slot.sentinel);
        assert!(is_empty_container_cleanup_proof(&root, &proof_name)?);
    }
    remove_quarantined_direct_child_tree(
        &root,
        "quarantine",
        child.identity(),
        TreeLinkPolicy::UnlinkLinks,
    )?;
    assert!(root.is_empty()?);
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn direct_temp_recovery_fits_exact_root_budget() -> Result<()> {
    for phase in [
        "after proof creation",
        "partial proof",
        "after authorization",
        "after mkdir",
        "partial sentinel",
        "prepared",
        "cleanup",
        "removed",
    ] {
        let temp = TempDir::new()?;
        let root = SafeRoot::open_or_create(temp.path().join("state"))?;
        AtomicStateWriter::write_direct(&root, ".state.json.1-2.tmp", b"residue")?;
        let _errno = inject_rename_noreplace_errno(libc::EINVAL);
        match phase {
            "prepared" => interrupt_after_quarantine_container_prepare(),
            "cleanup" | "removed" => interrupt_quarantine_container_cleanup(phase == "removed"),
            _ => interrupt_quarantine_container_preparation(phase),
        }
        assert!(AtomicStateWriter::scavenge_direct_temps_bounded(&root, "state.json", 1).is_err());
        assert_eq!(
            AtomicStateWriter::scavenge_direct_temps_bounded(&root, "state.json", 1)?,
            1,
            "{phase}"
        );
        assert!(root.is_empty()?, "{phase}");
    }
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn direct_temp_headroom_rejects_extra_entries_and_multiple_pairs_before_mutation() -> Result<()> {
    for kind in [
        "root budget",
        "multiple pairs",
        "unverified wrapper",
        "invalid proof",
    ] {
        let temp = TempDir::new()?;
        let root = SafeRoot::open_or_create(temp.path().join("state"))?;
        let first = OsStr::new(".state.json.1-2.tmp");
        AtomicStateWriter::write_direct(&root, first, b"first")?;
        let identity = identity_for_path(root.path().join(first))?;
        let container = temp_quarantine_name(OsStr::new("state.json"), first, &identity);
        if kind == "unverified wrapper" {
            root.reserve_direct_child_directory(&container)?;
        } else if kind == "invalid proof" {
            AtomicStateWriter::write_direct(&root, preparation_proof_name(&container), b"invalid")?;
        } else {
            let second = OsStr::new(".state.json.3-4.tmp");
            AtomicStateWriter::write_direct(&root, second, b"second")?;
            if kind == "multiple pairs" {
                prepare_container(&root, &container, first, &identity)?;
                let identity = identity_for_path(root.path().join(second))?;
                let container = temp_quarantine_name(OsStr::new("state.json"), second, &identity);
                prepare_container(&root, &container, second, &identity)?;
            }
        }
        let before = root.direct_child_names_bounded(8)?;
        let budget = if kind == "multiple pairs" { 2 } else { 1 };
        assert!(
            AtomicStateWriter::scavenge_direct_temps_bounded(&root, "state.json", budget).is_err()
        );
        assert_eq!(root.direct_child_names_bounded(8)?, before, "{kind}");
        assert_eq!(fs::read(root.path().join(first))?, b"first");
    }
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn private_fallback_cleanup_fits_exact_payload_limits_at_every_recovery_boundary() -> Result<()> {
    for phase in [
        "fresh",
        "after proof creation",
        "partial proof",
        "after authorization",
        "after mkdir",
        "partial sentinel",
        "prepared",
        "cleanup",
        "removed",
    ] {
        let temp = TempDir::new()?;
        let root = SafeRoot::open_or_create(temp.path().join("residues"))?;
        let _lock = KernelStateLock::acquire_direct(&root, "status.lock")?;
        let residue = root.reserve_random_direct_child_directory("git-status")?;
        let payload = SafeRoot::open_existing(residue.path())?;
        AtomicStateWriter::write_direct(&payload, "data", b"payload")?;
        let limits = PrivateDirectoryScavengeLimits {
            max_root_entries: 2,
            max_directories: 1,
            max_tree_entries: 1,
            max_total_bytes: 7,
            max_duration: Duration::from_secs(5),
        };
        let _errno = inject_rename_noreplace_errno(libc::EINVAL);
        if phase != "fresh" {
            match phase {
                "prepared" => interrupt_after_quarantine_container_prepare(),
                "cleanup" | "removed" => interrupt_quarantine_container_cleanup(phase == "removed"),
                _ => interrupt_quarantine_container_preparation(phase),
            }
            assert!(scavenge_private_random_directories(
                &root,
                "status.lock",
                "git-status",
                limits
            )
            .is_err());
        }
        scavenge_private_random_directories(&root, "status.lock", "git-status", limits)?;
        assert_eq!(
            root.direct_child_names_bounded(8)?,
            vec![OsString::from("status.lock")],
            "{phase}"
        );
    }
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn empty_container_cleanup_recovers_before_and_after_rmdir_without_accepting_unknown_empty_slots(
) -> Result<()> {
    for after_rmdir in [false, true] {
        let temp = TempDir::new()?;
        let root = SafeRoot::open_or_create(temp.path().join("private"))?;
        let child = root.reserve_direct_child_directory("source")?;
        let _errno = inject_rename_noreplace_errno(libc::EINVAL);
        quarantine_direct_child_directory(&root, "source", "quarantine", child.identity())?;
        SAFE_STATE_TEST_CONTAINER_CLEANUP_CRASH.with(|fault| fault.set(Some(after_rmdir)));
        assert!(remove_quarantined_direct_child_tree(
            &root,
            "quarantine",
            child.identity(),
            TreeLinkPolicy::UnlinkLinks
        )
        .is_err());
        let entries = root.direct_child_names_bounded(16)?;
        let proofs = entries
            .iter()
            .filter(|name| {
                name.as_bytes()
                    .starts_with(EMPTY_CONTAINER_PROOF_PREFIX.as_bytes())
            })
            .collect::<Vec<_>>();
        assert_eq!(proofs.len(), 1);
        assert!(is_empty_container_cleanup_proof(&root, proofs[0])?);
        if !after_rmdir {
            let proof =
                inspect_empty_container_proof(&root, proofs[0], &entries)?.context("proof")?;
            let name = proof.container_name.context("empty slot")?;
            assert!(inspect_quarantine_payload_root(&root, &name)?.is_none());
            assert!(!SafeRoot::open_existing(root.path().join(name))?
                .direct_child_exists(QUARANTINE_SENTINEL)?);
        }
        remove_quarantined_direct_child_tree(
            &root,
            "quarantine",
            child.identity(),
            TreeLinkPolicy::UnlinkLinks,
        )?;
        assert!(root.is_empty()?);
        root.reserve_direct_child_directory("unproven")?;
        assert!(open_container(&root, OsStr::new("unproven"), None, child.identity()).is_err());
        assert!(root.direct_child_exists("unproven")?);
    }
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn private_and_regular_scavengers_recognize_empty_container_cleanup_proofs() -> Result<()> {
    for regular in [false, true] {
        for after_rmdir in [false, true] {
            let temp = TempDir::new()?;
            let root = SafeRoot::open_or_create(temp.path().join("private"))?;
            let _lock = KernelStateLock::acquire_direct(&root, "bounded-status.lock")?;
            let _errno = inject_rename_noreplace_errno(libc::EINVAL);
            if regular {
                AtomicStateWriter::write_direct(&root, ".state.json.1-2.tmp", b"residue")?;
                SAFE_STATE_TEST_CONTAINER_CLEANUP_CRASH.with(|fault| fault.set(Some(after_rmdir)));
                assert!(AtomicStateWriter::scavenge_direct_temps(&root, "state.json").is_err());
                AtomicStateWriter::scavenge_direct_temps(&root, "state.json")?;
            } else {
                root.reserve_random_direct_child_directory("git-status")?;
                let limits = PrivateDirectoryScavengeLimits {
                    max_root_entries: 16,
                    max_directories: 4,
                    max_tree_entries: 32,
                    max_total_bytes: 8192,
                    max_duration: Duration::from_secs(5),
                };
                SAFE_STATE_TEST_CONTAINER_CLEANUP_CRASH.with(|fault| fault.set(Some(after_rmdir)));
                assert!(scavenge_private_random_directories(
                    &root,
                    "bounded-status.lock",
                    "git-status",
                    limits
                )
                .is_err());
                scavenge_private_random_directories(
                    &root,
                    "bounded-status.lock",
                    "git-status",
                    limits,
                )?;
            }
            assert_eq!(
                root.direct_child_names_bounded(16)?,
                vec![OsString::from("bounded-status.lock")]
            );
        }
    }
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn read_only_quarantine_inspection_never_tightens_container_or_payload_permissions() -> Result<()> {
    for container_mode in [true, false] {
        let temp = TempDir::new()?;
        let root = SafeRoot::open_or_create(temp.path().join("private"))?;
        let child = root.reserve_direct_child_directory("source")?;
        let _errno = inject_rename_noreplace_errno(libc::EINVAL);
        quarantine_direct_child_directory(&root, "source", "quarantine", child.identity())?;
        let path = if container_mode {
            root.path().join("quarantine")
        } else {
            root.path().join("quarantine/payload")
        };
        fs::set_permissions(&path, fs::Permissions::from_mode(0o755))?;
        assert!(inspect_quarantine_payload_root(&root, OsStr::new("quarantine")).is_err());
        assert_eq!(fs::metadata(&path)?.permissions().mode() & 0o777, 0o755);
    }
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn empty_container_cleanup_proofs_refuse_replacement_extra_entries_and_corruption() -> Result<()> {
    for tamper in ["replacement", "extra", "proof"] {
        let temp = TempDir::new()?;
        let root = SafeRoot::open_or_create(temp.path().join("private"))?;
        let child = root.reserve_direct_child_directory("source")?;
        let slot = prepare_container(
            &root,
            OsStr::new("quarantine"),
            OsStr::new("source"),
            child.identity(),
        )?;
        interrupt_quarantine_container_cleanup(false);
        assert!(remove_empty_container(&root, OsStr::new("quarantine"), slot).is_err());
        let proof = root
            .direct_child_names_bounded(16)?
            .into_iter()
            .find(|name| {
                name.as_bytes()
                    .starts_with(EMPTY_CONTAINER_PROOF_PREFIX.as_bytes())
            })
            .context("cleanup proof")?;
        match tamper {
            "replacement" => {
                fs::rename(
                    root.path().join("quarantine"),
                    root.path().join("retained-container"),
                )?;
                root.reserve_direct_child_directory("quarantine")?;
            }
            "extra" => {
                AtomicStateWriter::write_direct(
                    &SafeRoot::open_existing(root.path().join("quarantine"))?,
                    "unexpected",
                    b"keep",
                )?;
            }
            _ => {
                fs::write(root.path().join(&proof), b"corrupt")?;
            }
        }
        assert!(
            is_empty_container_cleanup_proof(&root, &proof).is_err(),
            "{tamper}"
        );
        assert!(
            remove_empty_container_proof(&root, &proof, &root.direct_child_names_bounded(16)?)
                .is_err(),
            "{tamper}"
        );
        assert!(root.direct_child_exists("quarantine")?);
        assert!(root.direct_child_exists(&proof)?);
        assert_eq!(identity_for_path(child.path())?, *child.identity());
    }
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn preparation_authorization_recovers_every_sentinel_write_boundary() -> Result<()> {
    for phase in [
        "after proof creation",
        "partial proof",
        "after authorization",
        "after mkdir",
        "after sentinel creation",
        "partial sentinel",
        "after sentinel sync",
    ] {
        for kind in ["directory", "regular", "private"] {
            let temp = TempDir::new()?;
            let root = SafeRoot::open_or_create(temp.path().join("state"))?;
            let _errno = inject_rename_noreplace_errno(libc::EINVAL);
            interrupt_quarantine_container_preparation(phase);
            match kind {
                "regular" => {
                    AtomicStateWriter::write_direct(&root, ".state.json.1-2.tmp", b"residue")?;
                    assert!(
                        AtomicStateWriter::scavenge_direct_temps(&root, "state.json").is_err(),
                        "{phase}"
                    );
                    AtomicStateWriter::scavenge_direct_temps(&root, "state.json")?;
                    assert!(root.is_empty()?, "{phase}");
                }
                "private" => {
                    let _lock = KernelStateLock::acquire_direct(&root, "status.lock")?;
                    root.reserve_random_direct_child_directory("git-status")?;
                    let limits = PrivateDirectoryScavengeLimits {
                        max_root_entries: 32,
                        max_directories: 8,
                        max_tree_entries: 64,
                        max_total_bytes: 16384,
                        max_duration: Duration::from_secs(5),
                    };
                    assert!(
                        scavenge_private_random_directories(
                            &root,
                            "status.lock",
                            "git-status",
                            limits
                        )
                        .is_err(),
                        "{phase}"
                    );
                    scavenge_private_random_directories(
                        &root,
                        "status.lock",
                        "git-status",
                        limits,
                    )?;
                    assert_eq!(
                        root.direct_child_names_bounded(32)?,
                        vec![OsString::from("status.lock")],
                        "{phase}"
                    );
                }
                _ => {
                    let source = root.reserve_direct_child_directory("source")?;
                    assert!(
                        quarantine_direct_child_directory(
                            &root,
                            "source",
                            "quarantine",
                            source.identity()
                        )
                        .is_err(),
                        "{phase}"
                    );
                    quarantine_direct_child_directory(
                        &root,
                        "source",
                        "quarantine",
                        source.identity(),
                    )?;
                    let payload = quarantined_payload_root(
                        &root,
                        OsStr::new("quarantine"),
                        source.identity(),
                    )?
                    .context("recovered payload")?;
                    assert_eq!(payload.identity(), source.identity());
                    assert!(!root
                        .direct_child_exists(preparation_proof_name(OsStr::new("quarantine")))?);
                    remove_quarantined_direct_child_tree(
                        &root,
                        "quarantine",
                        source.identity(),
                        TreeLinkPolicy::UnlinkLinks,
                    )?;
                    assert!(root.is_empty()?);
                }
            }
        }
    }
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn partial_preparation_proofs_recover_only_the_selected_temp_namespace() -> Result<()> {
    for phase in ["after proof creation", "partial proof"] {
        let temp = TempDir::new()?;
        let root = SafeRoot::open_or_create(temp.path().join("state"))?;
        let _errno = inject_rename_noreplace_errno(libc::EINVAL);
        let mut proofs = Vec::new();
        for target in ["state.json", "foreign.json"] {
            let source = OsString::from(format!(".{target}.1-2.tmp"));
            AtomicStateWriter::write_direct(&root, &source, b"residue")?;
            let identity = identity_for_path(root.path().join(&source))?;
            let container = temp_quarantine_name(OsStr::new(target), &source, &identity);
            interrupt_quarantine_container_preparation(phase);
            assert!(AtomicStateWriter::scavenge_direct_temps_bounded(&root, target, 16).is_err());
            let proof = preparation_proof_name(&container);
            let bytes = fs::read(root.path().join(&proof))?;
            assert_eq!(bytes.is_empty(), phase == "after proof creation");
            assert_eq!(
                AtomicStateWriter::canonical_direct_temp_target_in(&root, &proof)?,
                Some(OsString::from(target))
            );
            assert!(!root.direct_child_exists(&container)?);
            proofs.push((proof, bytes, source));
        }
        // Namespace derivation must receive live temp coordinates, even when
        // the corresponding proof has no JSON fields yet.
        assert_eq!(
            AtomicStateWriter::scavenge_direct_temp_namespaces_bounded(&root, 16, |entries| {
                assert!(entries
                    .iter()
                    .all(|name| canonical_random_temp_target(name).is_some()));
                Ok(BTreeSet::from([OsString::from("state.json")]))
            })?,
            1
        );
        assert!(!root.direct_child_exists(&proofs[0].0)?);
        assert!(!root.direct_child_exists(&proofs[0].2)?);
        assert_eq!(fs::read(root.path().join(&proofs[1].0))?, proofs[1].1);
        assert_eq!(fs::read(root.path().join(&proofs[1].2))?, b"residue");
        assert_eq!(
            AtomicStateWriter::scavenge_direct_temps_bounded(&root, "foreign.json", 16)?,
            1
        );
        assert!(root.is_empty()?);
    }
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn partial_preparation_proofs_reject_existing_containers_and_invalid_metadata() -> Result<()> {
    for phase in ["after proof creation", "partial proof"] {
        for regular in [false, true] {
            for tamper in ["container", "prefix", "mode", "special mode", "link"] {
                let temp = TempDir::new()?;
                let root = SafeRoot::open_or_create(temp.path().join("state"))?;
                let source = OsStr::new(".state.json.1-2.tmp");
                let identity = if regular {
                    AtomicStateWriter::write_direct(&root, source, b"residue")?;
                    identity_for_path(root.path().join(source))?
                } else {
                    root.reserve_direct_child_directory(source)?
                        .identity()
                        .clone()
                };
                let container = if regular {
                    temp_quarantine_name(OsStr::new("state.json"), source, &identity)
                } else {
                    OsString::from("quarantine")
                };
                let _errno = inject_rename_noreplace_errno(libc::EINVAL);
                interrupt_quarantine_container_preparation(phase);
                assert!(prepare_container(&root, &container, source, &identity).is_err());
                let proof = preparation_proof_name(&container);
                match tamper {
                    "container" => {
                        root.reserve_direct_child_directory(&container)?;
                    }
                    "prefix" => fs::write(root.path().join(&proof), b"foreign")?,
                    "mode" => fs::set_permissions(
                        root.path().join(&proof),
                        fs::Permissions::from_mode(0o644),
                    )?,
                    "special mode" => fs::set_permissions(
                        root.path().join(&proof),
                        fs::Permissions::from_mode(0o4600),
                    )?,
                    _ => fs::hard_link(root.path().join(&proof), root.path().join("linked"))?,
                }
                let bytes = fs::read(root.path().join(&proof))?;
                let names = root.direct_child_names_bounded(16)?;
                if regular {
                    assert!(
                        AtomicStateWriter::scavenge_direct_temps_bounded(&root, "state.json", 16)
                            .is_err(),
                        "{phase}/{tamper}"
                    );
                } else {
                    assert!(
                        quarantine_direct_child_directory(&root, source, &container, &identity)
                            .is_err(),
                        "{phase}/{tamper}"
                    );
                }
                assert_eq!(root.direct_child_names_bounded(16)?, names);
                assert_eq!(fs::read(root.path().join(&proof))?, bytes);
                assert_eq!(identity_for_path(root.path().join(source))?, identity);
            }
        }
    }
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn private_residue_preparation_recovers_at_exact_inventory_limits() -> Result<()> {
    const COUNT: usize = 4;
    for phase in [
        "after proof creation",
        "partial proof",
        "after authorization",
        "after mkdir",
        "prepared",
    ] {
        let temp = TempDir::new()?;
        let root = SafeRoot::open_or_create(temp.path().join("state"))?;
        let _lock = KernelStateLock::acquire_direct(&root, "status.lock")?;
        for _ in 0..COUNT {
            root.reserve_random_direct_child_directory("git-status")?;
        }
        let limits = PrivateDirectoryScavengeLimits {
            max_root_entries: COUNT + 1,
            max_directories: COUNT,
            max_tree_entries: 64,
            max_total_bytes: 16384,
            max_duration: Duration::from_secs(5),
        };
        let _errno = inject_rename_noreplace_errno(libc::EINVAL);
        if phase == "prepared" {
            interrupt_after_quarantine_container_prepare();
        } else {
            interrupt_quarantine_container_preparation(phase);
        }
        assert!(
            scavenge_private_random_directories(&root, "status.lock", "git-status", limits)
                .is_err(),
            "{phase}"
        );
        assert_eq!(
            root.direct_child_names_bounded(16)?.len(),
            COUNT + 1 + if phase == "after mkdir" { 2 } else { 1 }
        );
        assert_eq!(
            scavenge_private_random_directories(&root, "status.lock", "git-status", limits)?,
            COUNT,
            "{phase}"
        );
        assert_eq!(
            root.direct_child_names_bounded(16)?,
            vec![OsString::from("status.lock")]
        );
    }
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn private_residue_resumes_legacy_preparation_at_its_original_coordinate() -> Result<()> {
    for phase in [
        "partial proof",
        "after mkdir",
        "partial sentinel",
        "prepared",
    ] {
        let temp = TempDir::new()?;
        let root = SafeRoot::open_or_create(temp.path().join("state"))?;
        let _lock = KernelStateLock::acquire_direct(&root, "status.lock")?;
        let source = root.reserve_random_direct_child_directory("git-status")?;
        let container = deletion_quarantine_name_with_prefix(
            ".maco-delete-v2-",
            &source.name,
            source.identity(),
        );
        let proof = preparation_proof_name(&container);
        assert!(proof.as_bytes().starts_with(b".maco-prepare-container-v1."));
        if phase == "prepared" {
            interrupt_after_quarantine_container_prepare();
        } else {
            interrupt_quarantine_container_preparation(phase);
        }
        assert!(prepare_container(&root, &container, &source.name, source.identity()).is_err());
        assert_eq!(root.direct_child_exists(&proof)?, phase != "prepared");
        if phase == "prepared" {
            let slot = SafeRoot::open_existing(root.path().join(&container))?;
            assert!(slot.direct_child_exists(".maco-quarantine-container-v1")?);
        }
        let limits = PrivateDirectoryScavengeLimits {
            max_root_entries: 2,
            max_directories: 1,
            max_tree_entries: 8,
            max_total_bytes: 4096,
            max_duration: Duration::from_secs(5),
        };
        assert_eq!(
            scavenge_private_random_directories(&root, "status.lock", "git-status", limits)?,
            1,
            "{phase}"
        );
        assert_eq!(
            root.direct_child_names_bounded(8)?,
            [OsString::from("status.lock")]
        );
    }
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn private_residue_rejects_conflicting_current_and_legacy_preparations() -> Result<()> {
    let temp = TempDir::new()?;
    let root = SafeRoot::open_or_create(temp.path().join("state"))?;
    let _lock = KernelStateLock::acquire_direct(&root, "status.lock")?;
    let source = root.reserve_random_direct_child_directory("git-status")?;
    let coordinates = deletion_quarantine_coordinates(&source.name, source.identity());
    for container in &coordinates {
        interrupt_quarantine_container_preparation("after authorization");
        assert!(prepare_container(&root, container, &source.name, source.identity()).is_err());
    }
    let limits = PrivateDirectoryScavengeLimits {
        max_root_entries: 2,
        max_directories: 1,
        max_tree_entries: 8,
        max_total_bytes: 4096,
        max_duration: Duration::from_secs(5),
    };
    let error = scavenge_private_random_directories(&root, "status.lock", "git-status", limits)
        .expect_err("two coordinates must not authorize cleanup");
    assert!(error
        .to_string()
        .contains("conflicting deletion coordinates"));
    assert!(root.direct_child_exists(&source.name)?);
    for container in &coordinates {
        assert!(root.direct_child_exists(preparation_proof_name(container))?);
        assert!(!root.direct_child_exists(container)?);
    }
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn legacy_retention_cleanup_replays_an_identity_bound_legacy_proof() -> Result<()> {
    for after_rmdir in [false, true] {
        let temp = TempDir::new()?;
        let root = SafeRoot::open_or_create(temp.path().join("state"))?;
        let source = format!(
            ".maco-quarantine-v1-{:016x}-{}",
            1,
            stable_checksum(b"victim")
        );
        let child = root.reserve_direct_child_directory(&source)?;
        let expected = child.identity();
        let cleanup =
            deletion_quarantine_name_with_prefix(".maco-delete-v2-", OsStr::new(&source), expected);
        assert_eq!(
            quarantined_direct_child_cleanup_name(&source, expected)?,
            cleanup
        );
        assert!(
            quarantined_direct_child_cleanup_name(format!("{source}-extra"), expected)?
                .as_bytes()
                .starts_with(b".mars-delete-v2-")
        );
        let _errno = inject_rename_noreplace_errno(libc::EINVAL);
        quarantine_direct_child_directory(&root, &source, &cleanup, expected)?;
        interrupt_quarantine_container_cleanup(after_rmdir);
        assert!(remove_quarantined_direct_child_tree(
            &root,
            &source,
            expected,
            TreeLinkPolicy::UnlinkLinks
        )
        .is_err());
        assert!(root
            .direct_child_names_bounded(4)?
            .iter()
            .any(|name| name.as_bytes().starts_with(b".maco-empty-container-v1.")));
        assert!(remove_quarantined_direct_child_tree(
            &root,
            &source,
            expected,
            TreeLinkPolicy::UnlinkLinks
        )?);
        assert!(root.is_empty()?);
    }
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn private_residue_scavenge_replays_legacy_empty_container_proofs() -> Result<()> {
    for after_rmdir in [false, true] {
        let temp = TempDir::new()?;
        let root = SafeRoot::open_or_create(temp.path().join("state"))?;
        let _lock = KernelStateLock::acquire_direct(&root, "status.lock")?;
        let child = root.reserve_random_direct_child_directory("git-status")?;
        let cleanup =
            deletion_quarantine_name_with_prefix(".maco-delete-v2-", &child.name, child.identity());
        let _errno = inject_rename_noreplace_errno(libc::EINVAL);
        quarantine_direct_child_directory(&root, &child.name, &cleanup, child.identity())?;
        interrupt_quarantine_container_cleanup(after_rmdir);
        assert!(remove_tree_at_name_linux(
            &root,
            &cleanup,
            child.identity(),
            TreeLinkPolicy::UnlinkLinks
        )
        .is_err());
        assert!(root
            .direct_child_names_bounded(4)?
            .iter()
            .any(|name| name.as_bytes().starts_with(b".maco-empty-container-v1.")));
        let limits = PrivateDirectoryScavengeLimits {
            max_root_entries: 2,
            max_directories: 1,
            max_tree_entries: 1,
            max_total_bytes: 4096,
            max_duration: Duration::from_secs(5),
        };
        scavenge_private_random_directories(&root, "status.lock", "git-status", limits)?;
        assert_eq!(
            root.direct_child_names_bounded(4)?,
            [OsString::from("status.lock")]
        );
    }
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn bootstrap_classification_recovers_direct_protocol_proofs() -> Result<()> {
    let key = "repository-state-binding-v1.key";
    for phase in [
        "after proof creation",
        "partial proof",
        "after authorization",
        "after mkdir",
        "cleanup",
        "removed",
    ] {
        let temp = TempDir::new()?;
        let root = SafeRoot::open_or_create(temp.path().join("state"))?;
        let _lock = KernelStateLock::acquire_direct(&root, "registry.lock")?;
        let source = OsString::from(format!(".{key}.1-2.tmp"));
        AtomicStateWriter::write_direct(&root, &source, b"residue")?;
        let _errno = inject_rename_noreplace_errno(libc::EINVAL);
        if matches!(phase, "cleanup" | "removed") {
            interrupt_quarantine_container_cleanup(phase == "removed");
        } else {
            interrupt_quarantine_container_preparation(phase);
        }
        assert!(AtomicStateWriter::scavenge_direct_temps_bounded(&root, key, 16).is_err());
        assert!(
            crate::artifacts::state_auth::RepositoryBindingAuthenticator::is_interrupted_bootstrap(
                &root,
                "registry.lock"
            )?,
            "{phase}"
        );
        AtomicStateWriter::scavenge_direct_temps_bounded(&root, key, 16)?;
        assert_eq!(
            root.direct_child_names_bounded(16)?,
            vec![OsString::from("registry.lock")]
        );
    }
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn bootstrap_recovers_legacy_temp_residue_at_its_original_coordinate() -> Result<()> {
    let key = "repository-state-binding-v1.key";
    let source = OsString::from(format!(".{key}.1-2.tmp"));
    for phase in [
        "renamed",
        "partial proof",
        "partial sentinel",
        "payload",
        "re-isolated",
        "cleanup",
        "removed",
    ] {
        let temp = TempDir::new()?;
        let root = SafeRoot::open_or_create(temp.path().join("state"))?;
        let _lock = KernelStateLock::acquire_direct(&root, "registry.lock")?;
        AtomicStateWriter::write_direct(&root, &source, b"unpublished key")?;
        let identity = BoundedRegularReader::identity(root.path().join(&source))?;
        let container = temp_quarantine_name_with_prefix(
            LEGACY_TEMP_QUARANTINE_V2_PREFIX,
            OsStr::new(key),
            &source,
            &identity,
        );
        if matches!(phase, "renamed" | "re-isolated") {
            fs::rename(root.path().join(&source), root.path().join(&container))?;
            if phase == "re-isolated" {
                let _errno = inject_rename_noreplace_errno(libc::EINVAL);
                let nested = temp_quarantine_name_with_prefix(
                    LEGACY_TEMP_QUARANTINE_V2_PREFIX,
                    OsStr::new(key),
                    &container,
                    &identity,
                );
                interrupt_after_quarantine_container_prepare();
                assert!(quarantine_regular_file(&root, &container, &nested, &identity).is_err());
            }
        } else {
            let _errno = inject_rename_noreplace_errno(libc::EINVAL);
            if matches!(phase, "partial proof" | "partial sentinel") {
                interrupt_quarantine_container_preparation(phase);
                assert!(quarantine_regular_file(&root, &source, &container, &identity).is_err());
            } else {
                quarantine_regular_file(&root, &source, &container, &identity)?;
                let slot = SafeRoot::open_existing(root.path().join(&container))?;
                assert!(slot.direct_child_exists(".maco-quarantine-container-v1")?);
                if matches!(phase, "cleanup" | "removed") {
                    interrupt_quarantine_container_cleanup(phase == "removed");
                    assert!(unlink_quarantined_regular(&root, &container, &identity).is_err());
                }
            }
        }
        let before = root.direct_child_names_bounded(16)?;
        assert!(
            crate::artifacts::state_auth::RepositoryBindingAuthenticator::is_interrupted_bootstrap(
                &root,
                "registry.lock",
            )?,
            "{phase}",
        );
        assert_eq!(root.direct_child_names_bounded(16)?, before);
        AtomicStateWriter::scavenge_direct_temps(&root, key)?;
        assert_eq!(
            root.direct_child_names_bounded(16)?,
            [OsString::from("registry.lock")],
            "{phase}",
        );
    }
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn bootstrap_rejects_malformed_or_forged_legacy_temp_residue() -> Result<()> {
    let key = OsStr::new("repository-state-binding-v1.key");
    let source = OsStr::new(".repository-state-binding-v1.key.1-2.tmp");
    for kind in [
        "version",
        "checksum",
        "inode",
        "sentinel source",
        "proof namespace",
    ] {
        let temp = TempDir::new()?;
        let root = SafeRoot::open_or_create(temp.path().join("state"))?;
        let _lock = KernelStateLock::acquire_direct(&root, "registry.lock")?;
        AtomicStateWriter::write_direct(&root, source, b"unpublished key")?;
        let identity = BoundedRegularReader::identity(root.path().join(source))?;
        let canonical = temp_quarantine_name_with_prefix(
            LEGACY_TEMP_QUARANTINE_V2_PREFIX,
            key,
            source,
            &identity,
        );
        if matches!(kind, "sentinel source" | "proof namespace") {
            let _errno = inject_rename_noreplace_errno(libc::EINVAL);
            if kind == "sentinel source" {
                let wrong_source = OsStr::new(".foreign.key.1-2.tmp");
                fs::rename(root.path().join(source), root.path().join(wrong_source))?;
                quarantine_regular_file(&root, wrong_source, &canonical, &identity)?;
            } else {
                quarantine_regular_file(&root, source, &canonical, &identity)?;
                let slot = open_container(&root, &canonical, Some(source), &identity)?;
                let legacy = empty_container_proof_name(&canonical, &slot.sentinel);
                let current = empty_container_proof_name(
                    &temp_quarantine_name(key, source, &identity),
                    &slot.sentinel,
                );
                interrupt_quarantine_container_cleanup(true);
                assert!(unlink_quarantined_regular(&root, &canonical, &identity).is_err());
                // Preserve the legacy coordinate digest and change only its prefix.
                let forged = legacy.to_str().unwrap().replacen(".maco-", ".mars-", 1);
                assert_ne!(OsStr::new(&forged), current.as_os_str());
                fs::rename(root.path().join(legacy), root.path().join(forged))?;
            }
        } else {
            let name = match kind {
                "version" => {
                    OsString::from(canonical.to_str().unwrap().replacen("-v2-", "-v1-", 1))
                }
                "checksum" => {
                    let mut name = canonical.into_vec();
                    let binding_start = name.len() - 34 - 32;
                    name[binding_start] = if name[binding_start] == b'0' {
                        b'1'
                    } else {
                        b'0'
                    };
                    OsString::from_vec(name)
                }
                _ => temp_quarantine_name_with_prefix(
                    LEGACY_TEMP_QUARANTINE_V2_PREFIX,
                    key,
                    source,
                    &FileIdentity {
                        device: identity.device,
                        file: identity.file ^ 1,
                    },
                ),
            };
            fs::rename(root.path().join(source), root.path().join(name))?;
        }
        let before = root.direct_child_names_bounded(16)?;
        assert!(
            crate::artifacts::state_auth::RepositoryBindingAuthenticator::is_interrupted_bootstrap(
                &root,
                "registry.lock",
            )
            .is_err(),
            "{kind}",
        );
        assert!(
            AtomicStateWriter::scavenge_direct_temps(&root, key).is_err(),
            "{kind}"
        );
        assert_eq!(root.direct_child_names_bounded(16)?, before);
    }
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn private_residue_recovery_headroom_rejects_extra_entries_and_multiple_pairs() -> Result<()> {
    for kind in [
        "root budget",
        "directory budget",
        "multiple pairs",
        "unverified container",
    ] {
        let temp = TempDir::new()?;
        let root = SafeRoot::open_or_create(temp.path().join("state"))?;
        let _lock = KernelStateLock::acquire_direct(&root, "status.lock")?;
        let _errno = inject_rename_noreplace_errno(libc::EINVAL);
        let first = root.reserve_random_direct_child_directory("git-status")?;
        let second = root.reserve_random_direct_child_directory("git-status")?;
        if kind == "multiple pairs" {
            for source in [&first, &second] {
                let container = deletion_quarantine_name(&source.name, source.identity());
                prepare_container(&root, &container, &source.name, source.identity())?;
            }
        } else if kind == "unverified container" {
            let container = deletion_quarantine_name(&first.name, first.identity());
            root.reserve_direct_child_directory(&container)?;
        }
        let names = root.direct_child_names_bounded(16)?;
        let limits = PrivateDirectoryScavengeLimits {
            max_root_entries: if kind == "root budget" { 2 } else { 3 },
            max_directories: if kind == "directory budget" { 1 } else { 2 },
            max_tree_entries: 64,
            max_total_bytes: 16384,
            max_duration: Duration::from_secs(5),
        };
        assert!(
            scavenge_private_random_directories(&root, "status.lock", "git-status", limits)
                .is_err(),
            "{kind}"
        );
        assert_eq!(root.direct_child_names_bounded(16)?, names, "{kind}");
        assert_eq!(identity_for_path(first.path())?, *first.identity());
        assert_eq!(identity_for_path(second.path())?, *second.identity());
    }
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn restore_removes_bound_pre_mkdir_preparation_proof() -> Result<()> {
    for phase in [
        "after proof creation",
        "partial proof",
        "after authorization",
    ] {
        for mismatch in [false, true] {
            let temp = TempDir::new()?;
            let root = SafeRoot::open_or_create(temp.path().join("state"))?;
            let source = root.reserve_direct_child_directory("source")?;
            let _errno = inject_rename_noreplace_errno(libc::EINVAL);
            interrupt_quarantine_container_preparation(phase);
            assert!(quarantine_direct_child_directory(
                &root,
                "source",
                "quarantine",
                source.identity()
            )
            .is_err());
            let proof = preparation_proof_name(OsStr::new("quarantine"));
            if mismatch {
                fs::write(root.path().join(&proof), b"foreign")?;
            }
            let restored = restore_quarantined_direct_child_directory(
                &root,
                "source",
                "quarantine",
                source.identity(),
            );
            if mismatch {
                assert!(restored.is_err(), "{phase}");
                assert_eq!(fs::read(root.path().join(&proof))?, b"foreign");
            } else {
                assert_eq!(restored?, *source.identity());
                assert_eq!(
                    root.direct_child_names_bounded(8)?,
                    vec![OsString::from("source")]
                );
            }
            assert_eq!(identity_for_path(source.path())?, *source.identity());
        }
    }
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn preparation_recovery_requires_exact_authorization_and_an_unpopulated_slot() -> Result<()> {
    for tamper in [
        "missing proof",
        "checksum",
        "source",
        "identity",
        "name",
        "sentinel",
        "payload",
        "extra",
        "mode",
    ] {
        let temp = TempDir::new()?;
        let root = SafeRoot::open_or_create(temp.path().join("state"))?;
        let source = root.reserve_direct_child_directory("source")?;
        let _errno = inject_rename_noreplace_errno(libc::EINVAL);
        interrupt_quarantine_container_preparation("partial sentinel");
        assert!(quarantine_direct_child_directory(
            &root,
            "source",
            "quarantine",
            source.identity()
        )
        .is_err());
        let proof_name = preparation_proof_name(OsStr::new("quarantine"));
        let slot = SafeRoot::open_existing(root.path().join("quarantine"))?;
        match tamper {
            "missing proof" => fs::remove_file(root.path().join(&proof_name))?,
            "checksum" => fs::write(root.path().join(&proof_name), b"{}")?,
            "source" | "identity" | "name" => {
                let mut proof = inspect_preparation_proof(&root, &proof_name)?.context("proof")?;
                match tamper {
                    "source" => proof.source = b"other".to_vec(),
                    "identity" => proof.expected.file ^= 1,
                    _ => proof.container = b"other".to_vec(),
                }
                proof.checksum = proof.checksum()?;
                fs::write(root.path().join(&proof_name), serde_json::to_vec(&proof)?)?;
            }
            "sentinel" => fs::write(slot.path().join(QUARANTINE_SENTINEL), b"foreign")?,
            "mode" => fs::set_permissions(slot.path(), fs::Permissions::from_mode(0o755))?,
            entry => AtomicStateWriter::write_direct(&slot, entry, b"preserve")?,
        }
        assert!(
            quarantine_direct_child_directory(&root, "source", "quarantine", source.identity())
                .is_err(),
            "{tamper}"
        );
        assert_eq!(
            identity_for_path(source.path())?,
            *source.identity(),
            "{tamper}"
        );
        assert!(root.direct_child_exists("quarantine")?, "{tamper}");
    }
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn direct_deletion_recovers_orphan_authorization_with_or_without_expected_identity() -> Result<()> {
    for explicit_identity in [false, true] {
        let temp = TempDir::new()?;
        let root = SafeRoot::open_or_create(temp.path().join("state"))?;
        let source = root.reserve_direct_child_directory("source")?;
        let _errno = inject_rename_noreplace_errno(libc::EINVAL);
        interrupt_quarantine_container_cleanup(true);
        assert!(remove_direct_child_tree(
            &root,
            "source",
            Some(source.identity()),
            TreeLinkPolicy::UnlinkLinks
        )
        .is_err());
        assert!(!root.direct_child_exists("source")?);
        assert_eq!(root.direct_child_names_bounded(8)?.len(), 1);
        remove_direct_child_tree(
            &root,
            "source",
            explicit_identity.then_some(source.identity()),
            TreeLinkPolicy::UnlinkLinks,
        )?;
        assert!(root.is_empty()?);
        assert!(remove_direct_child_tree(
            &root,
            "missing",
            Some(source.identity()),
            TreeLinkPolicy::UnlinkLinks
        )
        .is_err());
    }
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn direct_deletion_resumes_legacy_assignment_files_quarantine() -> Result<()> {
    for (phase, explicit_identity) in [
        ("prepared", false),
        ("renamed", false),
        ("payload", false),
        ("cleanup", false),
        ("removed", false),
        ("removed", true),
    ] {
        let temp = TempDir::new()?;
        let root = SafeRoot::open_or_create(temp.path().join("state"))?;
        let source = root.reserve_direct_child_directory("files")?;
        let identity = source.identity();
        let [current, legacy] = deletion_quarantine_coordinates(&source.name, identity);
        if phase == "renamed" {
            fs::rename(source.path(), root.path().join(&legacy))?;
        } else {
            let _errno = inject_rename_noreplace_errno(libc::EINVAL);
            if phase == "prepared" {
                interrupt_quarantine_container_preparation("after authorization");
                assert!(prepare_container(&root, &legacy, &source.name, identity).is_err());
            } else {
                quarantine_direct_child_directory(&root, &source.name, &legacy, identity)?;
                if matches!(phase, "cleanup" | "removed") {
                    interrupt_quarantine_container_cleanup(phase == "removed");
                    assert!(remove_tree_at_name_linux(
                        &root,
                        &legacy,
                        identity,
                        TreeLinkPolicy::RejectLinksAndSpecialFiles,
                    )
                    .is_err());
                }
            }
        }
        assert!(!root.direct_child_exists(&current)?);
        if explicit_identity {
            remove_direct_child_tree(
                &root,
                "files",
                Some(identity),
                TreeLinkPolicy::RejectLinksAndSpecialFiles,
            )?;
        } else {
            remove_direct_child_tree_with_max_depth(
                &root,
                "files",
                TreeLinkPolicy::RejectLinksAndSpecialFiles,
                512,
            )?;
        }
        assert!(root.is_empty()?, "{phase}");
        remove_direct_child_tree_with_max_depth(
            &root,
            "files",
            TreeLinkPolicy::RejectLinksAndSpecialFiles,
            512,
        )?;
    }
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn direct_deletion_rejects_ambiguous_or_unbound_legacy_assignment_files_evidence() -> Result<()> {
    for kind in [
        "dual coordinates",
        "wrong sentinel source",
        "wrong expected identity",
        "wrong orphan namespace",
    ] {
        let temp = TempDir::new()?;
        let root = SafeRoot::open_or_create(temp.path().join("state"))?;
        let source = root.reserve_direct_child_directory("other")?;
        let identity = source.identity();
        let [current, legacy] = deletion_quarantine_coordinates(OsStr::new("files"), identity);
        if matches!(kind, "wrong sentinel source" | "wrong orphan namespace") {
            let _errno = inject_rename_noreplace_errno(libc::EINVAL);
            if kind == "wrong sentinel source" {
                quarantine_direct_child_directory(&root, "other", &legacy, identity)?;
            } else {
                fs::rename(source.path(), root.path().join("files"))?;
                quarantine_direct_child_directory(&root, "files", &legacy, identity)?;
                let slot = open_container(&root, &legacy, Some(OsStr::new("files")), identity)?;
                let proof = empty_container_proof_name(&legacy, &slot.sentinel);
                interrupt_quarantine_container_cleanup(true);
                assert!(remove_tree_at_name_linux(
                    &root,
                    &legacy,
                    identity,
                    TreeLinkPolicy::RejectLinksAndSpecialFiles,
                )
                .is_err());
                let forged = proof.to_str().unwrap().replacen(".maco-", ".mars-", 1);
                fs::rename(root.path().join(proof), root.path().join(forged))?;
            }
        } else {
            fs::rename(source.path(), root.path().join(&legacy))?;
            if kind == "dual coordinates" {
                root.reserve_direct_child_directory(&current)?;
            }
        }
        let before = root.direct_child_names_bounded(8)?;
        let result = if kind == "wrong expected identity" {
            let mismatched = FileIdentity {
                device: identity.device,
                file: identity.file ^ 1,
            };
            remove_direct_child_tree(
                &root,
                "files",
                Some(&mismatched),
                TreeLinkPolicy::RejectLinksAndSpecialFiles,
            )
        } else {
            remove_direct_child_tree_with_max_depth(
                &root,
                "files",
                TreeLinkPolicy::RejectLinksAndSpecialFiles,
                512,
            )
        };
        assert!(result.is_err(), "{kind}");
        assert_eq!(root.direct_child_names_bounded(8)?, before);
    }
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn caller_bounded_temp_scavenge_reuses_large_scan_for_empty_container_proofs() -> Result<()> {
    for after_rmdir in [false, true] {
        let temp = TempDir::new()?;
        let root = SafeRoot::open_or_create(temp.path().join("state"))?;
        AtomicStateWriter::write_direct(&root, ".state.json.1-2.tmp", b"residue")?;
        let _errno = inject_rename_noreplace_errno(libc::EINVAL);
        interrupt_quarantine_container_cleanup(after_rmdir);
        assert!(AtomicStateWriter::scavenge_direct_temps(&root, "state.json").is_err());
        for index in 0..4097 {
            fs::write(root.path().join(format!("unrelated-{index}")), b"")?;
        }
        AtomicStateWriter::scavenge_direct_temps_bounded(&root, "state.json", 8192)?;
        let entries = root.direct_child_names_bounded(8192)?;
        assert_eq!(entries.len(), 4097);
        assert!(entries
            .iter()
            .all(|name| name.to_string_lossy().starts_with("unrelated-")));
    }
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn quarantined_deletion_recovers_proof_after_both_coordinates_are_removed() -> Result<()> {
    let temp = TempDir::new()?;
    let root = SafeRoot::open_or_create(temp.path().join("state"))?;
    let source = root.reserve_direct_child_directory("quarantine")?;
    let cleanup = quarantined_direct_child_cleanup_name("quarantine", source.identity())?;
    let _errno = inject_rename_noreplace_errno(libc::EINVAL);
    quarantine_direct_child_directory(&root, "quarantine", &cleanup, source.identity())?;
    interrupt_quarantine_container_cleanup(true);
    assert!(remove_quarantined_direct_child_tree(
        &root,
        "quarantine",
        source.identity(),
        TreeLinkPolicy::UnlinkLinks
    )
    .is_err());
    assert!(!root.direct_child_exists("quarantine")?);
    assert!(!root.direct_child_exists(&cleanup)?);
    assert_eq!(root.direct_child_names_bounded(8)?.len(), 1);
    assert!(remove_quarantined_direct_child_tree(
        &root,
        "quarantine",
        source.identity(),
        TreeLinkPolicy::UnlinkLinks
    )?);
    assert!(root.is_empty()?);
    Ok(())
}
