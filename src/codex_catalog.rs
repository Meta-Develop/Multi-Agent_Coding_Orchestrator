//! Read-only cache diagnostics and run-scoped catalog provenance.

use std::path::Path;

use crate::doctor::{check, Check, Status};

const REMEDY: &str = "stop supervise runs, then run cam-codex-setup refresh-models ACCOUNT_ID";

pub(crate) fn metadata_check(
    fetched_at: Option<&str>,
    client_version: Option<&str>,
    trusted_version: Option<&str>,
) -> Check {
    let version_status = match (client_version, trusted_version) {
        (Some(cached), Some(trusted)) if cached == trusted => "matched",
        (Some(_), Some(_)) => "stale_or_mismatched",
        _ => "unknown",
    };
    check(
        "catalogs",
        if version_status == "matched" && fetched_at.is_some() { Status::Pass } else { Status::Warn },
        &format!(
            "managed Codex catalog: fetched_at={}; client_version={}; trusted_client_version={}; client_version_status={version_status}; cache advertisement does not establish access or plan eligibility",
            fetched_at.unwrap_or("unknown"), client_version.unwrap_or("unknown"), trusted_version.unwrap_or("unknown"),
        ),
        REMEDY,
    )
}

pub(crate) fn trusted_version(repo: &Path) -> Option<String> {
    crate::external_agent::observe_trusted_codex_client_version(repo)
}

#[cfg(target_os = "linux")]
thread_local! {
    static RUN_CLIENT_VERSION: std::cell::RefCell<Option<String>> = const { std::cell::RefCell::new(None) };
}

#[cfg(target_os = "linux")]
pub(crate) struct RunCatalogGuard {
    _lease: coding_agent_manager_lib::account_authority::ModelCatalogLease,
    previous: Option<String>,
    _thread_affine: std::marker::PhantomData<std::rc::Rc<()>>,
}

#[cfg(target_os = "linux")]
impl RunCatalogGuard {
    pub(crate) fn acquire(
        data_dir: &Path,
        repo: &Path,
        observe_client: bool,
    ) -> anyhow::Result<Self> {
        let lease = coding_agent_manager_lib::account_authority::ModelCatalogLease::for_supervise(
            data_dir,
        )?;
        let version = if observe_client {
            trusted_version(repo)
        } else {
            None
        };
        Ok(Self {
            _lease: lease,
            previous: RUN_CLIENT_VERSION.with(|slot| slot.replace(version)),
            _thread_affine: std::marker::PhantomData,
        })
    }
}

#[cfg(target_os = "linux")]
impl Drop for RunCatalogGuard {
    fn drop(&mut self) {
        RUN_CLIENT_VERSION.with(|slot| {
            *slot.borrow_mut() = self.previous.take();
        });
    }
}

/// The existing revision field is retained by normalized input and revision
/// provenance. Explicit metadata avoids changing any strict report contract.
#[cfg(target_os = "linux")]
pub(crate) fn revision_metadata(fetched_at: Option<&str>, client_version: Option<&str>) -> String {
    format!(
        ";fetched_at={};client_version={}",
        fetched_at.unwrap_or("unknown"),
        client_version.unwrap_or("unknown")
    )
}

pub(crate) fn current_trusted_version() -> Option<String> {
    #[cfg(target_os = "linux")]
    {
        RUN_CLIENT_VERSION.with(|slot| slot.borrow().clone())
    }
    #[cfg(not(target_os = "linux"))]
    {
        None
    }
}

pub(crate) fn revision_check(revision: &str, trusted: Option<&str>) -> Option<Check> {
    let (_, metadata) = revision.split_once(";fetched_at=")?;
    let (fetched, client) = metadata.split_once(";client_version=")?;
    fn known(value: &str) -> Option<&str> {
        (value != "unknown").then_some(value)
    }
    Some(metadata_check(
        known(fetched),
        known(client),
        trusted.and_then(known),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cache_version_diagnostics_distinguish_match_mismatch_and_unknown() {
        let fetched = Some("2026-12-03T00:00:00Z");
        for (cached, trusted, status, label) in [
            (Some("0.200.0"), Some("0.200.0"), Status::Pass, "matched"),
            (
                Some("0.162.0"),
                Some("0.200.0"),
                Status::Warn,
                "stale_or_mismatched",
            ),
            (
                Some("0.200.0"),
                Some("0.162.0"),
                Status::Warn,
                "stale_or_mismatched",
            ),
            (None, Some("0.200.0"), Status::Warn, "unknown"),
            (Some("0.200.0"), None, Status::Warn, "unknown"),
        ] {
            let result = metadata_check(fetched, cached, trusted);
            assert_eq!(result.status, status);
            assert!(result
                .reason
                .contains(&format!("client_version_status={label}")));
            assert!(result.reason.contains("fetched_at=2026-12-03T00:00:00Z"));
        }
        assert_eq!(
            metadata_check(None, Some("0.200.0"), Some("0.200.0")).status,
            Status::Warn
        );
    }

    #[test]
    fn frozen_revision_and_current_version_comparisons_are_explicit() {
        let revision =
            "account-observe-sha256:abc;fetched_at=2026-12-03T00:00:00Z;client_version=0.162.0";
        assert_eq!(revision_check(revision, None).unwrap().status, Status::Warn);
        assert_eq!(
            revision_check(revision, Some("0.162.0")).unwrap().status,
            Status::Pass
        );
        let current = revision_check(revision, Some("0.200.0")).unwrap();
        assert_eq!(current.status, Status::Warn);
        assert!(current.reason.contains("trusted_client_version=0.200.0"));
        assert!(revision_check("legacy-revision", None).is_none());
    }
}
