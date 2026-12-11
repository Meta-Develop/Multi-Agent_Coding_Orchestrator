//! Small, read-only native host observations. Resource counters never prove idle activity.
use super::*;
use crate::safe_state::BoundedRegularReader;
use std::path::Path;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CapacitySource {
    Local,
    /// Explicit offline contract evaluation, never authenticated host evidence.
    Snapshot,
    PairedSsh,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostResourceObservation {
    pub available_cpu_slots: Option<u32>,
    pub available_memory_bytes: Option<u64>,
    pub available_disk_bytes: Option<u64>,
}

/// One exact, independently proven runtime/role pair. Numeric evidence references
/// belong to the operator's qualification store, never to a provider credential.
/// This is evidence for inspection; coordinator-owned qualification is still
/// required before placement. A remote assertion cannot qualify itself.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RuntimeRoleEvidence {
    pub runtime: RuntimeId,
    pub role_category: RoleCategory,
    pub evidence_id: u64,
    pub proven: bool,
    pub qualified_at_unix_secs: u64,
    pub expires_at_unix_secs: u64,
}

impl RuntimeRoleEvidence {
    pub fn is_valid_at(&self, now: u64, max_age_secs: u64) -> bool {
        self.proven
            && self.evidence_id != 0
            && self.runtime != RuntimeId::Fake
            && max_age_secs != 0
            && self.qualified_at_unix_secs != 0
            && self.qualified_at_unix_secs <= now
            && now - self.qualified_at_unix_secs <= max_age_secs.min(MAX_CAPACITY_TTL_SECS)
            && self.expires_at_unix_secs > now
            && self.expires_at_unix_secs > self.qualified_at_unix_secs
    }
}

/// Explicit operator-owned evidence, read afresh on every query. The snapshot's
/// resource values are allocation ceilings and are capped by native observations.
/// Activity coverage must be affirmative; counters/process absence cannot supply it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LocalCapacityEvidence {
    pub schema_version: u32,
    pub host_name: String,
    pub mars_version: String,
    pub snapshot: PeerCapacitySnapshot,
    #[serde(deserialize_with = "super::bounded_vec")]
    pub qualifications: Vec<RuntimeRoleEvidence>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CapacityReport {
    pub source: CapacitySource,
    pub host_name: Option<String>,
    pub mars_version: String,
    pub resources: HostResourceObservation,
    pub advertisement: PeerCapacityAdvertisement,
    pub dispatch: DispatchDecision,
    #[serde(deserialize_with = "super::bounded_vec")]
    pub qualifications: Vec<RuntimeRoleEvidence>,
}

impl CapacityReport {
    /// Re-evaluate both the sample and exact pair evidence at the coordinator.
    /// This function never authenticates a host or replaces placement admission.
    pub fn checked_at(mut self, now: u64, max_age_secs: u64) -> Self {
        if self.mars_version != self.advertisement.mars_version()
            || self
                .host_name
                .as_deref()
                .is_none_or(|name| !valid_host_name(name))
            || self
                .resources
                .available_cpu_slots
                .is_none_or(|n| n < self.advertisement.capacity().free_cpu_cores)
            || self
                .resources
                .available_memory_bytes
                .is_none_or(|n| n < self.advertisement.capacity().free_memory_bytes)
            || self
                .resources
                .available_disk_bytes
                .is_none_or(|n| n < self.advertisement.capacity().free_disk_bytes)
            || self.qualifications.is_empty()
            || !self
                .qualifications
                .iter()
                .all(|q| q.is_valid_at(now, max_age_secs))
            || self
                .advertisement
                .capacity()
                .qualified_runtimes
                .iter()
                .any(|r| !self.qualifications.iter().any(|q| q.runtime == *r))
            || self
                .advertisement
                .capacity()
                .qualified_role_categories
                .iter()
                .any(|r| !self.qualifications.iter().any(|q| q.role_category == *r))
        {
            self.advertisement.data.reason = self
                .advertisement
                .data
                .reason
                .or(Some(ZeroCapacityReason::UnprovenQualification));
            self.advertisement.data.capacity = PeerCapacity::default();
        }
        self.advertisement = self.advertisement.checked_at(now, max_age_secs);
        self.dispatch = evaluate_for_dispatch(&self.advertisement, now, max_age_secs);
        self
    }

    pub fn supports_pair(
        &self,
        runtime: RuntimeId,
        role: RoleCategory,
        now: u64,
        max_age: u64,
    ) -> bool {
        self.source != CapacitySource::Snapshot
            && evaluate_for_dispatch(&self.advertisement, now, max_age).is_admissible()
            && self
                .advertisement
                .capacity()
                .qualified_runtimes
                .contains(&runtime)
            && self
                .advertisement
                .capacity()
                .qualified_role_categories
                .contains(&role)
            && self.qualifications.iter().any(|q| {
                q.runtime == runtime && q.role_category == role && q.is_valid_at(now, max_age)
            })
    }

    /// Offline evaluation is deliberately labelled and cannot be used as a local
    /// or paired SSH probe result. It is useful for inspecting captured fixtures.
    pub fn from_snapshot(snapshot: PeerCapacitySnapshot, input: PeerCapacityQueryInput) -> Self {
        let resources = HostResourceObservation {
            available_cpu_slots: snapshot.free_cpu_cores,
            available_memory_bytes: snapshot.free_memory_bytes,
            available_disk_bytes: snapshot.free_disk_bytes,
        };
        let advertisement = query_capacity(&SnapshotCapacityProbe::new(snapshot), input);
        let dispatch = evaluate_for_dispatch(&advertisement, input.now_unix_secs, input.ttl_secs);
        Self {
            source: CapacitySource::Snapshot,
            host_name: None,
            mars_version: env!("CARGO_PKG_VERSION").into(),
            resources,
            advertisement,
            dispatch,
            qualifications: Vec::new(),
        }
    }
}

/// Bounded no-follow JSON read. Diagnostics never include input contents or paths.
pub fn read_capacity_json<T: serde::de::DeserializeOwned>(
    path: &Path,
) -> Result<T, CapacityProbeError> {
    let bytes = BoundedRegularReader::read(path, MAX_CAPACITY_BYTES as u64)
        .map_err(|_| CapacityProbeError)?;
    serde_json::from_slice(&bytes).map_err(|_| CapacityProbeError)
}

/// Owns observations only; never discovers credentials or launches runtimes.
pub struct LocalHostProbe {
    snapshot: PeerCapacitySnapshot,
}

impl LocalHostProbe {
    /// Public deterministic seam for host adapters and tests. The host identity,
    /// measurements and trusted operator evidence must be captured independently.
    pub fn from_observations(
        host_name: Option<&str>,
        resources: &HostResourceObservation,
        evidence: Option<&LocalCapacityEvidence>,
        input: PeerCapacityQueryInput,
    ) -> Self {
        let Some(evidence) = evidence.filter(|e| {
            e.schema_version == 1
                && Some(e.host_name.as_str()) == host_name
                && valid_host_name(&e.host_name)
                && e.mars_version == env!("CARGO_PKG_VERSION")
                && !e.qualifications.is_empty()
                && e.qualifications.len() <= MAX_QUALIFICATION_PAIRS
                && e.qualifications
                    .iter()
                    .all(|q| q.is_valid_at(input.now_unix_secs, input.ttl_secs))
        }) else {
            return Self {
                snapshot: PeerCapacitySnapshot::default(),
            };
        };
        let mut snapshot = evidence.snapshot.clone();
        snapshot.free_cpu_cores = snapshot
            .free_cpu_cores
            .zip(resources.available_cpu_slots)
            .map(|(ceiling, measured)| ceiling.min(measured));
        snapshot.free_memory_bytes = snapshot
            .free_memory_bytes
            .zip(resources.available_memory_bytes)
            .map(|(ceiling, measured)| ceiling.min(measured));
        snapshot.free_disk_bytes = snapshot
            .free_disk_bytes
            .zip(resources.available_disk_bytes)
            .map(|(ceiling, measured)| ceiling.min(measured));
        // Replace unpaired independent sets with the evidence projections. Consumers
        // still use supports_pair, never their Cartesian product.
        let mut runtimes = Vec::new();
        let mut roles = Vec::new();
        for q in &evidence.qualifications {
            if !runtimes.contains(&q.runtime) {
                runtimes.push(q.runtime);
            }
            if !roles.contains(&q.role_category) {
                roles.push(q.role_category);
            }
        }
        snapshot.qualified_runtimes = Some(runtimes);
        snapshot.qualified_role_categories = Some(roles);
        Self { snapshot }
    }
}

impl CapacityProbe for LocalHostProbe {
    fn snapshot(&self) -> Result<PeerCapacitySnapshot, CapacityProbeError> {
        Ok(self.snapshot.clone())
    }
}

pub(super) fn valid_host_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 253
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b".-_".contains(&b))
}

/// No evidence file is a normal zero-capacity result, not a reason to scan for
/// activity or manufacture qualifications. Unix files must be owner-private;
/// other platforms refuse evidence until equivalent ACL validation is available.
fn read_private_evidence(path: &Path) -> Result<LocalCapacityEvidence, CapacityProbeError> {
    #[cfg(unix)]
    {
        use std::{io::Read, os::unix::fs::MetadataExt};
        let absolute = if path.is_absolute() {
            path.to_owned()
        } else {
            std::env::current_dir()
                .map_err(|_| CapacityProbeError)?
                .join(path)
        };
        let root = std::fs::File::open("/").map_err(|_| CapacityProbeError)?;
        let mut opened = crate::safe_state::open_relative_regular_no_follow_allow_mounts(
            &root,
            absolute.strip_prefix("/").map_err(|_| CapacityProbeError)?,
            false,
        )
        .map_err(|_| CapacityProbeError)?;
        // Validate permissions on the same no-follow descriptor that is read.
        let file = opened.metadata().map_err(|_| CapacityProbeError)?;
        // SAFETY: querying the effective UID has no side effects.
        if !file.is_file()
            || file.nlink() != 1
            || file.uid() != unsafe { libc::geteuid() }
            || file.mode() & 0o077 != 0
        {
            return Err(CapacityProbeError);
        }
        if file.len() > MAX_CAPACITY_BYTES as u64 {
            return Err(CapacityProbeError);
        }
        let mut bytes = Vec::new();
        (&mut opened)
            .take(MAX_CAPACITY_BYTES as u64 + 1)
            .read_to_end(&mut bytes)
            .map_err(|_| CapacityProbeError)?;
        let after = opened.metadata().map_err(|_| CapacityProbeError)?;
        if bytes.len() > MAX_CAPACITY_BYTES
            || file.len() != bytes.len() as u64
            || after.uid() != file.uid()
            || after.mode() != file.mode()
            || after.nlink() != 1
            || after.len() != file.len()
            || after.mtime() != file.mtime()
            || after.mtime_nsec() != file.mtime_nsec()
            || after.ctime() != file.ctime()
            || after.ctime_nsec() != file.ctime_nsec()
        {
            return Err(CapacityProbeError);
        }
        serde_json::from_slice(&bytes).map_err(|_| CapacityProbeError)
    }
    #[cfg(not(unix))]
    {
        let _ = path;
        Err(CapacityProbeError)
    }
}

pub fn probe_local_capacity(
    disk_path: &Path,
    evidence_path: Option<&Path>,
    input: PeerCapacityQueryInput,
) -> CapacityReport {
    let (host_name, resources) = native_observation(disk_path);
    let evidence = evidence_path.and_then(|p| read_private_evidence(p).ok());
    let probe = LocalHostProbe::from_observations(
        host_name.as_deref(),
        &resources,
        evidence.as_ref(),
        input,
    );
    let advertisement = query_capacity(&probe, input);
    CapacityReport {
        source: CapacitySource::Local,
        host_name,
        mars_version: env!("CARGO_PKG_VERSION").into(),
        resources,
        dispatch: evaluate_for_dispatch(&advertisement, input.now_unix_secs, input.ttl_secs),
        advertisement,
        qualifications: evidence.map(|e| e.qualifications).unwrap_or_default(),
    }
    .checked_at(input.now_unix_secs, input.ttl_secs)
}

#[cfg(target_os = "linux")]
fn native_observation(disk_path: &Path) -> (Option<String>, HostResourceObservation) {
    use crate::safe_state::unsigned_to_u64;
    use std::{ffi::CString, io::Read, os::unix::ffi::OsStrExt};
    // Kernel virtual files have length zero, so read through a fixed byte cap.
    let kernel_text = |path| -> Option<String> {
        let mut bytes = Vec::new();
        std::fs::File::open(path)
            .ok()?
            .take(64 * 1024 + 1)
            .read_to_end(&mut bytes)
            .ok()?;
        if bytes.len() > 64 * 1024 {
            return None;
        }
        String::from_utf8(bytes).ok()
    };
    let host = kernel_text("/proc/sys/kernel/hostname")
        .map(|s| s.trim().to_owned())
        .filter(|s| valid_host_name(s));
    let cpu = std::thread::available_parallelism()
        .ok()
        .and_then(|n| u32::try_from(n.get()).ok());
    let load =
        kernel_text("/proc/loadavg").and_then(|s| s.split_whitespace().next()?.parse::<f64>().ok());
    let available_cpu_slots = cpu.zip(load).and_then(|(cpu, load)| {
        (load.is_finite() && load >= 0.0)
            .then(|| cpu.saturating_sub(load.ceil().min(u32::MAX as f64) as u32))
    });
    let available_memory_bytes = kernel_text("/proc/meminfo").and_then(|text| {
        let mut fields = text
            .lines()
            .find(|s| s.starts_with("MemAvailable:"))?
            .split_whitespace();
        fields.next()?;
        let value = fields.next()?.parse::<u64>().ok()?;
        (fields.next()? == "kB")
            .then(|| value.checked_mul(1024))
            .flatten()
    });
    let available_disk_bytes = CString::new(disk_path.as_os_str().as_bytes())
        .ok()
        .and_then(|path| {
            let mut stat = std::mem::MaybeUninit::<libc::statvfs>::uninit();
            // SAFETY: path is NUL terminated and stat is valid writable storage.
            if unsafe { libc::statvfs(path.as_ptr(), stat.as_mut_ptr()) } != 0 {
                return None;
            }
            // SAFETY: successful statvfs initialized every field.
            let stat = unsafe { stat.assume_init() };
            unsigned_to_u64(stat.f_bavail).checked_mul(unsigned_to_u64(stat.f_frsize))
        });
    (
        host,
        HostResourceObservation {
            available_cpu_slots,
            available_memory_bytes,
            available_disk_bytes,
        },
    )
}

#[cfg(windows)]
fn native_observation(disk_path: &Path) -> (Option<String>, HostResourceObservation) {
    use std::os::windows::ffi::OsStrExt;
    #[repr(C)]
    struct MemoryStatus {
        length: u32,
        load: u32,
        total: u64,
        available: u64,
        page: u64,
        page_available: u64,
        virtual_total: u64,
        virtual_available: u64,
        extended: u64,
    }
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn GlobalMemoryStatusEx(status: *mut MemoryStatus) -> i32;
        fn GetDiskFreeSpaceExW(
            path: *const u16,
            available: *mut u64,
            total: *mut u64,
            free: *mut u64,
        ) -> i32;
        fn GetComputerNameW(name: *mut u16, length: *mut u32) -> i32;
        fn GetSystemTimes(idle: *mut u64, kernel: *mut u64, user: *mut u64) -> i32;
    }
    let mut memory = MemoryStatus {
        length: std::mem::size_of::<MemoryStatus>() as u32,
        load: 0,
        total: 0,
        available: 0,
        page: 0,
        page_available: 0,
        virtual_total: 0,
        virtual_available: 0,
        extended: 0,
    };
    // SAFETY: correctly sized and initialized writable native structure.
    let available_memory_bytes =
        (unsafe { GlobalMemoryStatusEx(&mut memory) } != 0).then_some(memory.available);
    let mut name = [0u16; 256];
    let mut length = name.len() as u32;
    // SAFETY: length describes the writable name buffer.
    let host = (unsafe { GetComputerNameW(name.as_mut_ptr(), &mut length) } != 0)
        .then(|| String::from_utf16(&name[..length as usize]).ok())
        .flatten()
        .filter(|s| valid_host_name(s));
    let mut path: Vec<u16> = disk_path.as_os_str().encode_wide().collect();
    let mut available = 0;
    let available_disk_bytes = if path.contains(&0) {
        None
    } else {
        path.push(0);
        // SAFETY: NUL terminated path and valid available storage; totals are optional.
        (unsafe {
            GetDiskFreeSpaceExW(
                path.as_ptr(),
                &mut available,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
            )
        } != 0)
            .then_some(available)
    };
    let times = || {
        let (mut idle, mut kernel, mut user) = (0u64, 0u64, 0u64);
        // SAFETY: each FILETIME output points to eight aligned writable bytes.
        (unsafe { GetSystemTimes(&mut idle, &mut kernel, &mut user) } != 0)
            .then_some((idle, kernel, user))
    };
    let before = times();
    std::thread::sleep(std::time::Duration::from_millis(25));
    let available_cpu_slots = before.zip(times()).and_then(|(a, b)| {
        let idle = b.0.checked_sub(a.0)?;
        let total = b.1.checked_sub(a.1)?.checked_add(b.2.checked_sub(a.2)?)?;
        if total == 0 || idle > total {
            return None;
        }
        let cores = std::thread::available_parallelism().ok()?.get() as u128;
        u32::try_from(cores * u128::from(idle) / u128::from(total)).ok()
    });
    (
        host,
        HostResourceObservation {
            available_cpu_slots,
            available_memory_bytes,
            available_disk_bytes,
        },
    )
}

#[cfg(not(any(target_os = "linux", windows)))]
fn native_observation(_: &Path) -> (Option<String>, HostResourceObservation) {
    (None, HostResourceObservation::default())
}

#[cfg(test)]
mod tests {
    use super::*;
    const NOW: u64 = 10_000;

    fn input() -> PeerCapacityQueryInput {
        PeerCapacityQueryInput {
            now_unix_secs: NOW,
            ttl_secs: 30,
        }
    }
    fn resources() -> HostResourceObservation {
        HostResourceObservation {
            available_cpu_slots: Some(8),
            available_memory_bytes: Some(1000),
            available_disk_bytes: Some(2000),
        }
    }
    fn evidence() -> LocalCapacityEvidence {
        LocalCapacityEvidence {
            schema_version: 1,
            host_name: "fixture-host".into(),
            mars_version: env!("CARGO_PKG_VERSION").into(),
            snapshot: PeerCapacitySnapshot {
                free_cpu_cores: Some(4),
                free_memory_bytes: Some(1500),
                free_disk_bytes: Some(500),
                qualified_runtimes: None,
                qualified_role_categories: None,
                sampled_at_unix_secs: Some(NOW),
                activity_state: HostActivityState::Idle,
                protected_activity: ActivityProbeStatus::Clear,
                other_work: ActivityProbeStatus::Clear,
            },
            qualifications: vec![RuntimeRoleEvidence {
                runtime: RuntimeId::Codex,
                role_category: RoleCategory::NonDelegatingTerminalWorker,
                evidence_id: 1,
                proven: true,
                qualified_at_unix_secs: NOW - 1,
                expires_at_unix_secs: NOW + 30,
            }],
        }
    }
    fn report(evidence: &LocalCapacityEvidence) -> CapacityReport {
        let resources = resources();
        let probe = LocalHostProbe::from_observations(
            Some("fixture-host"),
            &resources,
            Some(evidence),
            input(),
        );
        let advertisement = query_capacity(&probe, input());
        CapacityReport {
            source: CapacitySource::Local,
            host_name: Some("fixture-host".into()),
            mars_version: env!("CARGO_PKG_VERSION").into(),
            resources,
            dispatch: evaluate_for_dispatch(&advertisement, NOW, 30),
            advertisement,
            qualifications: evidence.qualifications.clone(),
        }
        .checked_at(NOW, 30)
    }

    #[test]
    fn healthy_host_caps_measured_resources_and_preserves_exact_pair_evidence() {
        let report = report(&evidence());
        assert_eq!(report.advertisement.effective_capacity(), 4);
        assert_eq!(report.advertisement.capacity().free_memory_bytes, 1000);
        assert_eq!(report.advertisement.capacity().free_disk_bytes, 500);
        assert!(report.supports_pair(
            RuntimeId::Codex,
            RoleCategory::NonDelegatingTerminalWorker,
            NOW,
            30
        ));
        assert!(!report.supports_pair(
            RuntimeId::Codex,
            RoleCategory::DelegatingCoordinator,
            NOW,
            30
        ));
        assert_eq!(report.qualifications[0].evidence_id, 1);
        let wire = serde_json::to_vec(&report).unwrap();
        assert_eq!(
            serde_json::from_slice::<CapacityReport>(&wire).unwrap(),
            report
        );
    }

    #[test]
    fn free_resources_never_manufacture_activity_or_qualification() {
        let probe =
            LocalHostProbe::from_observations(Some("fixture-host"), &resources(), None, input());
        assert_eq!(query_capacity(&probe, input()).effective_capacity(), 0);
        for field in 0..11 {
            let mut e = evidence();
            match field {
                0 => e.snapshot.protected_activity = ActivityProbeStatus::Missing,
                1 => e.snapshot.other_work = ActivityProbeStatus::Uncertain,
                2 => e.snapshot.protected_activity = ActivityProbeStatus::Active,
                3 => e.snapshot.other_work = ActivityProbeStatus::Active,
                4 => e.snapshot.sampled_at_unix_secs = Some(NOW - 31),
                5 => e.qualifications[0].proven = false,
                6 => e.qualifications[0].expires_at_unix_secs = NOW,
                7 => e.qualifications[0].qualified_at_unix_secs = NOW + 1,
                8 => e.host_name = "different-host".into(),
                9 => e.mars_version = "unqualified-version".into(),
                _ => e.qualifications[0].runtime = RuntimeId::Fake,
            }
            let r = report(&e);
            assert_eq!(r.advertisement.effective_capacity(), 0, "field {field}");
            assert!(!r.dispatch.is_admissible());
            assert_eq!(r.resources, resources());
        }
    }

    #[test]
    fn role_projection_does_not_create_cross_product_authority() {
        let mut e = evidence();
        e.qualifications.push(RuntimeRoleEvidence {
            runtime: RuntimeId::Grok,
            role_category: RoleCategory::ReadOnlyResearcher,
            evidence_id: 2,
            ..e.qualifications[0].clone()
        });
        let r = report(&e);
        assert!(r.supports_pair(RuntimeId::Grok, RoleCategory::ReadOnlyResearcher, NOW, 30));
        assert!(!r.supports_pair(RuntimeId::Codex, RoleCategory::ReadOnlyResearcher, NOW, 30));
        assert!(!r.supports_pair(
            RuntimeId::Grok,
            RoleCategory::NonDelegatingTerminalWorker,
            NOW,
            30
        ));
        let later = r.checked_at(NOW + 31, 30);
        assert_eq!(later.advertisement.effective_capacity(), 0);
        assert_eq!(later.advertisement.sampled_at_unix_secs(), NOW);
    }

    #[test]
    fn snapshot_mode_is_never_exact_pair_admission_evidence() {
        let e = evidence();
        let probe = LocalHostProbe::from_observations(
            Some("fixture-host"),
            &resources(),
            Some(&e),
            input(),
        );
        let r = CapacityReport::from_snapshot(probe.snapshot().unwrap(), input());
        assert_eq!(r.source, CapacitySource::Snapshot);
        assert!(!r.supports_pair(
            RuntimeId::Codex,
            RoleCategory::NonDelegatingTerminalWorker,
            NOW,
            30
        ));
    }

    #[test]
    fn closed_evidence_schema_and_bounded_arrays_refuse_contamination() {
        let mut wire = serde_json::to_value(evidence()).unwrap();
        wire["access_token"] = serde_json::json!("secret-sentinel");
        assert!(serde_json::from_value::<LocalCapacityEvidence>(wire).is_err());
        let mut wire = serde_json::to_value(evidence()).unwrap();
        wire["qualifications"] = serde_json::json!(vec![evidence().qualifications[0].clone(); 33]);
        assert!(serde_json::from_value::<LocalCapacityEvidence>(wire).is_err());
        let mut wire = serde_json::to_value(evidence()).unwrap();
        wire["snapshot"]["qualified_runtimes"] = serde_json::json!(vec![RuntimeId::Codex; 33]);
        assert!(serde_json::from_value::<LocalCapacityEvidence>(wire).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn private_evidence_reader_rejects_links_shared_permissions_and_oversize() {
        use std::{
            fs,
            os::unix::fs::{symlink, PermissionsExt},
        };
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().canonicalize().unwrap().join("evidence.json");
        fs::write(&path, serde_json::to_vec(&evidence()).unwrap()).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        assert_eq!(read_private_evidence(&path).unwrap(), evidence());
        let link = dir.path().join("link");
        symlink(&path, &link).unwrap();
        assert!(read_private_evidence(&link).is_err());
        let hardlink = dir.path().join("hardlink");
        fs::hard_link(&path, &hardlink).unwrap();
        assert!(read_private_evidence(&path).is_err());
        fs::remove_file(hardlink).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
        assert!(read_private_evidence(&path).is_err());
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        fs::write(&path, vec![b' '; MAX_CAPACITY_BYTES + 1]).unwrap();
        assert!(read_private_evidence(&path).is_err());
    }
}
