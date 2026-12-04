use anyhow::{bail, Context, Result};
use std::path::Path;

/// Compute a Git link relative to the directory containing the link file.
///
/// Inputs must already be absolute and contain no `.` or `..` components. This
/// is deliberately lexical: resolving the paths here would require the target
/// to exist and could hide an invalid component before validation.
pub(crate) fn compute_relative_git_path(from_directory: &Path, target: &Path) -> Result<String> {
    if !from_directory.is_absolute() || !target.is_absolute() {
        bail!("relative worktree link inputs must be absolute paths");
    }
    let from_directory = from_directory
        .to_str()
        .context("relative worktree link source path is not valid Unicode")?;
    let target = target
        .to_str()
        .context("relative worktree link target path is not valid Unicode")?;
    compute_relative_git_path_text(from_directory, target)
}

pub(crate) fn format_worktree_git_file(relative_git_dir: &str) -> Result<Vec<u8>> {
    validate_relative_git_path(relative_git_dir)?;
    Ok(format!("gitdir: {relative_git_dir}\n").into_bytes())
}

pub(crate) fn format_metadata_gitdir_file(relative_worktree_git_file: &str) -> Result<Vec<u8>> {
    validate_relative_git_path(relative_worktree_git_file)?;
    Ok(format!("{relative_worktree_git_file}\n").into_bytes())
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum GitPathRoot {
    Posix,
    WindowsDrive(u8),
}

struct AbsoluteGitPath<'a> {
    root: GitPathRoot,
    components: Vec<&'a str>,
}

// Parse Windows roots independently of the host OS so drive and prefix handling
// has the same tests on Unix and Windows. The public entrypoint additionally
// requires native absolute paths.
fn compute_relative_git_path_text(from_directory: &str, target: &str) -> Result<String> {
    let from_directory = parse_absolute_git_path_text(from_directory)?;
    let target = parse_absolute_git_path_text(target)?;
    match (from_directory.root, target.root) {
        (GitPathRoot::WindowsDrive(from), GitPathRoot::WindowsDrive(to)) if from != to => {
            bail!("cross-drive relative worktree links are unsupported");
        }
        (from, to) if from != to => {
            bail!("relative worktree link inputs have incompatible path roots");
        }
        _ => {}
    }

    let shared_components = from_directory
        .components
        .iter()
        .zip(&target.components)
        .take_while(|(from, to)| from == to)
        .count();
    let mut components = vec![".."; from_directory.components.len() - shared_components];
    components.extend_from_slice(&target.components[shared_components..]);
    let relative = components.join("/");
    if relative.is_empty() {
        bail!("relative worktree link source and target paths must differ");
    }
    validate_relative_git_path(&relative)?;
    Ok(relative)
}

fn parse_absolute_git_path_text(path: &str) -> Result<AbsoluteGitPath<'_>> {
    if path.chars().any(char::is_control) {
        bail!("relative worktree link paths must not contain control characters");
    }

    // Canonical Windows paths commonly use this prefix. Other namespace and
    // network prefixes cannot be represented by a supported relative link.
    let (path, verbatim) = match path.strip_prefix(r"\\?\") {
        Some(path) => (path, true),
        None => (path, false),
    };
    let bytes = path.as_bytes();
    let (root, remainder) = if has_windows_drive_prefix(path) {
        if !matches!(bytes.get(2), Some(b'/' | b'\\')) {
            bail!("relative worktree link inputs must be absolute paths");
        }
        if verbatim && path.contains('/') {
            bail!("unsupported verbatim Windows path separator in relative worktree link");
        }
        (
            GitPathRoot::WindowsDrive(bytes[0].to_ascii_uppercase()),
            &path[3..],
        )
    } else if verbatim || path.starts_with(r"\\") || path.starts_with("//") {
        bail!("unsupported Windows path prefix in relative worktree link");
    } else if let Some(remainder) = path.strip_prefix('/') {
        if path.contains('\\') {
            bail!("backslashes in path components cannot be represented in relative Git links");
        }
        (GitPathRoot::Posix, remainder)
    } else {
        bail!("relative worktree link inputs must be absolute paths");
    };

    let mut components = Vec::new();
    for component in remainder.split(|character| {
        character == '/' || (matches!(root, GitPathRoot::WindowsDrive(_)) && character == '\\')
    }) {
        if component.is_empty() {
            continue;
        }
        if matches!(component, "." | "..") {
            bail!("relative worktree link inputs must not contain dot components");
        }
        if matches!(root, GitPathRoot::WindowsDrive(_)) {
            validate_windows_component(component)?;
        }
        components.push(component);
    }
    Ok(AbsoluteGitPath { root, components })
}

fn validate_windows_component(component: &str) -> Result<()> {
    if component.ends_with(['.', ' '])
        || component
            .chars()
            .any(|character| matches!(character, ':' | '*' | '?' | '"' | '<' | '>' | '|'))
    {
        bail!("Windows path component cannot be preserved in a relative Git link");
    }
    // Removing a verbatim prefix must not turn a literal filename into a DOS
    // device name when Git resolves the relative link.
    let stem = component.split('.').next().unwrap_or_default();
    let upper_stem = stem.to_ascii_uppercase();
    let reserved = matches!(
        upper_stem.as_str(),
        "CON" | "PRN" | "AUX" | "NUL" | "CONIN$" | "CONOUT$"
    ) || ["COM", "LPT"].iter().any(|prefix| {
        upper_stem.strip_prefix(*prefix).is_some_and(|suffix| {
            matches!(suffix.as_bytes(), [b'1'..=b'9']) || matches!(suffix, "¹" | "²" | "³")
        })
    });
    if reserved {
        bail!("Windows device names cannot be represented in relative Git links");
    }
    Ok(())
}

fn has_windows_drive_prefix(path: &str) -> bool {
    let bytes = path.as_bytes();
    bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':'
}

fn validate_relative_git_path(path: &str) -> Result<()> {
    if path.is_empty() {
        bail!("relative Git link paths must not be empty");
    }
    if path.chars().any(char::is_control) {
        bail!("relative Git link paths must not contain control characters");
    }
    if path.starts_with('/') || path.contains('\\') || has_windows_drive_prefix(path) {
        bail!("Git link paths must be relative and use forward slashes");
    }
    if path
        .split('/')
        .any(|component| component.is_empty() || component == ".")
    {
        bail!("relative Git link paths must not contain empty or current-directory components");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nested_worktree_and_metadata_links_have_the_expected_direction() -> Result<()> {
        let worktree = "/checkout/.maco/worktrees/repo/worker";
        let metadata = "/checkout/.git/worktrees/worker";
        assert_eq!(
            compute_relative_git_path_text(worktree, metadata)?,
            "../../../../.git/worktrees/worker"
        );
        assert_eq!(
            compute_relative_git_path_text(metadata, &format!("{worktree}/.git"))?,
            "../../../.maco/worktrees/repo/worker/.git"
        );
        Ok(())
    }

    #[test]
    fn spaces_and_unicode_survive_computation_and_both_formats() -> Result<()> {
        let relative = compute_relative_git_path_text(
            "/checkout/.maco/worktrees/repo/worker",
            "/checkout/.git/worktrees/作業 ワークツリー",
        )?;
        assert_eq!(relative, "../../../../.git/worktrees/作業 ワークツリー");
        assert_eq!(
            format_worktree_git_file(&relative)?,
            "gitdir: ../../../../.git/worktrees/作業 ワークツリー\n".as_bytes()
        );
        assert_eq!(
            compute_relative_git_path_text("/checkout/source", "/checkout/作業/ワークツリー")?,
            "../作業/ワークツリー"
        );
        assert_eq!(
            format_metadata_gitdir_file("../../../作業/ワークツリー/.git")?,
            "../../../作業/ワークツリー/.git\n".as_bytes()
        );
        Ok(())
    }

    #[test]
    fn windows_drive_paths_are_exercised_on_every_platform() -> Result<()> {
        assert_eq!(
            compute_relative_git_path_text(
                r"C:\checkout\.maco\worktrees\repo\worker",
                r"c:\checkout\.git\worktrees\worker",
            )?,
            "../../../../.git/worktrees/worker"
        );
        assert_eq!(
            compute_relative_git_path_text(
                r"C:\checkout\.git\worktrees\worker",
                r"C:\checkout\.maco\worktrees\repo\worker\.git",
            )?,
            "../../../.maco/worktrees/repo/worker/.git"
        );
        assert_eq!(
            compute_relative_git_path_text(
                r"\\?\C:\checkout\作業 area\worker",
                "C:/checkout/.git/worktrees/ワークツリー",
            )?,
            "../../.git/worktrees/ワークツリー"
        );
        Ok(())
    }

    #[test]
    fn cross_drive_error_is_stable_on_every_platform() {
        let error = compute_relative_git_path_text(r"C:\checkout\worker", r"I:\metadata\worker")
            .expect_err("different Windows drives must fail closed");
        assert_eq!(
            error.to_string(),
            "cross-drive relative worktree links are unsupported"
        );
    }

    #[test]
    fn equal_paths_and_roots_are_rejected() {
        for (from, target) in [
            ("/checkout/worker", "/checkout/worker"),
            ("/", "/"),
            (r"C:\checkout\worker", r"c:\checkout\worker"),
            (r"C:\", r"\\?\C:\"),
        ] {
            assert!(compute_relative_git_path_text(from, target).is_err());
        }
    }

    #[test]
    fn roots_can_be_sources_or_targets() -> Result<()> {
        assert_eq!(compute_relative_git_path_text("/", "/target")?, "target");
        assert_eq!(compute_relative_git_path_text("/source", "/")?, "..");
        assert_eq!(
            compute_relative_git_path_text(r"C:\", r"C:\target")?,
            "target"
        );
        assert_eq!(compute_relative_git_path_text(r"C:\source", r"C:\")?, "..");
        Ok(())
    }

    #[test]
    fn lexical_dot_components_are_rejected_before_normalization() {
        for invalid in [
            "/checkout/./worker",
            "/checkout/worker/.",
            "/checkout/../worker",
            r"C:\checkout\.\worker",
            r"C:\checkout\worker\.",
            r"C:\checkout\..\worker",
            "C:/checkout/./worker",
        ] {
            assert!(
                parse_absolute_git_path_text(invalid).is_err(),
                "{invalid:?}"
            );
            assert!(compute_relative_git_path_text(invalid, "/target").is_err());
            assert!(compute_relative_git_path_text("/source", invalid).is_err());
        }
    }

    #[test]
    fn unsupported_or_unrepresentable_absolute_paths_are_rejected() {
        for invalid in [
            "",
            "checkout/worker",
            "C:checkout/worker",
            r"\checkout\worker",
            r"\\server\share\worker",
            r"\\?\UNC\server\share\worker",
            r"\\.\C:\checkout\worker",
            r"\\?\C:\checkout/worker",
            r"/checkout/back\slash",
            r"C:\checkout\alternate:stream",
            r"C:\checkout\trailing.",
            r"C:\checkout\trailing ",
            r"\\?\C:\checkout\NUL.txt",
            r"C:\checkout\LPT1",
        ] {
            assert!(
                parse_absolute_git_path_text(invalid).is_err(),
                "{invalid:?}"
            );
        }
        assert!(compute_relative_git_path_text("/source", r"C:\target").is_err());
        assert!(compute_relative_git_path_text("/checkout", "/checkout/C:target").is_err());
    }

    #[test]
    fn control_characters_are_rejected_in_inputs_and_formats() {
        for control in ['\0', '\r', '\n', '\t', '\u{007f}', '\u{0085}'] {
            let absolute = format!("/checkout/invalid{control}name");
            assert!(compute_relative_git_path_text(&absolute, "/target").is_err());
            assert!(compute_relative_git_path_text("/source", &absolute).is_err());
            let relative = format!("../invalid{control}name");
            assert!(format_worktree_git_file(&relative).is_err());
            assert!(format_metadata_gitdir_file(&relative).is_err());
        }
    }

    #[test]
    fn formats_reject_empty_absolute_or_ambiguous_paths() {
        for invalid in [
            "",
            ".",
            "./worker",
            "worker/./.git",
            "/checkout",
            "C:/checkout",
            "C:checkout",
            r"C:\checkout",
            r"\\server\share",
            "worker//.git",
            "worker/",
        ] {
            assert!(format_worktree_git_file(invalid).is_err(), "{invalid:?}");
            assert!(format_metadata_gitdir_file(invalid).is_err(), "{invalid:?}");
        }
    }

    #[cfg(unix)]
    #[test]
    fn native_unix_paths_retain_raw_dot_components_and_reject_non_unicode() -> Result<()> {
        use std::{ffi::OsString, os::unix::ffi::OsStringExt, path::PathBuf};

        assert_eq!(
            compute_relative_git_path(Path::new("/checkout/worker"), Path::new("/checkout/.git"),)?,
            "../.git"
        );
        assert!(compute_relative_git_path(
            Path::new("/checkout/./worker"),
            Path::new("/checkout/.git"),
        )
        .is_err());
        let invalid = PathBuf::from(OsString::from_vec(b"/checkout/\xff".to_vec()));
        assert!(compute_relative_git_path(&invalid, Path::new("/checkout/.git")).is_err());
        assert!(compute_relative_git_path(Path::new("/checkout"), &invalid).is_err());
        assert!(compute_relative_git_path(Path::new("checkout"), Path::new("/target")).is_err());
        Ok(())
    }

    #[cfg(windows)]
    #[test]
    fn native_windows_paths_use_forward_slashes_and_reject_cross_drive() -> Result<()> {
        assert_eq!(
            compute_relative_git_path(
                Path::new(r"C:\checkout\.maco\worktrees\repo\worker"),
                Path::new(r"C:\checkout\.git\worktrees\作業 ワークツリー"),
            )?,
            "../../../../.git/worktrees/作業 ワークツリー"
        );
        assert_eq!(
            compute_relative_git_path(
                Path::new(r"\\?\C:\checkout\worker"),
                Path::new(r"C:\checkout\.git"),
            )?,
            "../.git"
        );
        let error = compute_relative_git_path(
            Path::new(r"C:\checkout\worker"),
            Path::new(r"I:\metadata\worker"),
        )
        .expect_err("native cross-drive paths must be rejected");
        assert_eq!(
            error.to_string(),
            "cross-drive relative worktree links are unsupported"
        );
        assert!(compute_relative_git_path(
            Path::new(r"C:\checkout\.\worker"),
            Path::new(r"C:\checkout\.git"),
        )
        .is_err());
        assert!(
            compute_relative_git_path(Path::new(r"\checkout"), Path::new(r"C:\target")).is_err()
        );
        Ok(())
    }

    #[cfg(windows)]
    #[test]
    fn native_windows_paths_reject_unpaired_surrogates() {
        use std::{ffi::OsString, os::windows::ffi::OsStringExt, path::PathBuf};

        let invalid = PathBuf::from(OsString::from_wide(&[
            b'C' as u16,
            b':' as u16,
            b'\\' as u16,
            0xd800,
        ]));
        assert!(compute_relative_git_path(&invalid, Path::new(r"C:\target")).is_err());
        assert!(compute_relative_git_path(Path::new(r"C:\source"), &invalid).is_err());
    }
}
