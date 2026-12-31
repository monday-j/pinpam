use landlock::{
    path_beneath_rules, Access, AccessFs, AccessNet, Ruleset, RulesetAttr, RulesetCreatedAttr,
    RulesetError, RulesetStatus, ABI,
};
use log::{debug, warn};
use pinpam_core::pinconstants::MASTER_KEY_SEALED_DIR;
use std::ffi::{OsStr, OsString};
use std::path::Path;

pub fn pinutil_sandbox() -> Result<(), RulesetError> {
    let abi = ABI::V6;
    let real_root = pinpam_core::util::get_uid() == 0;
    let sealed_dir_exists = Path::new(MASTER_KEY_SEALED_DIR).is_dir();
    let status = Ruleset::default()
        .handle_access(AccessFs::from_write(abi))?
        .handle_access(AccessNet::from_all(abi))?
        .create()?
        // Allow TPM device writes and master-key sealed recovery blob writes.
        .add_rules(path_beneath_rules(
            &writable_paths(real_root, sealed_dir_exists),
            AccessFs::from_write(abi),
        ))?
        .restrict_self()?;
    match status.ruleset {
        // The FullyEnforced case must be tested by the developer.
        RulesetStatus::FullyEnforced => debug!("Fully sandboxed."),
        RulesetStatus::PartiallyEnforced => debug!("Partially sandboxed."),
        // Users should be warned that they are not protected.
        RulesetStatus::NotEnforced => {
            warn!("Not sandboxed! Please update your kernel or enable landlock.")
        }
    }
    Ok(())
}

/// Directories a `pinutil` run is allowed to write to.
///
/// `/dev` is always needed for the TPM device. The master-key sealed recovery
/// blob lives under `MASTER_KEY_SEALED_DIR`, but only when the process really
/// is uid 0 (the master-key subcommands require it) and that directory already
/// exists, since `master-key init` is what creates it. Landlock rules need an
/// existing directory, so fall back to `/var` when the sealed dir is missing.
fn writable_paths(real_root: bool, sealed_dir_exists: bool) -> Vec<&'static str> {
    let mut paths = vec!["/dev"];
    if real_root {
        if sealed_dir_exists {
            paths.push(MASTER_KEY_SEALED_DIR);
        } else {
            paths.push("/var");
        }
    }
    paths
}

/// Remove every `TSS2_*` variable from the environment.
///
/// tpm2-tss reads its `TSS2_*` settings with plain `getenv`, even in
/// setuid/setgid programs, so the caller's values must not reach it.
pub fn scrub_tss_env() {
    // Collect first: `vars_os()` borrows the environment, and removing while
    // iterating would be a problem. Names are `OsString`, so a non-UTF-8 name
    // must not panic here.
    let names: Vec<OsString> = std::env::vars_os()
        .map(|(name, _)| name)
        .filter(|name| is_tss_var(name))
        .collect();
    for name in names {
        // SAFETY: `pinutil` is single-threaded at this point, so mutating the
        // environment cannot race with another thread reading it.
        unsafe {
            std::env::remove_var(&name);
        }
    }
}

/// True when the variable name starts with the `TSS2_` prefix.
///
/// `to_string_lossy` keeps any ASCII prefix intact, so a non-UTF-8 name can
/// neither panic nor be misclassified.
fn is_tss_var(name: &OsStr) -> bool {
    name.to_string_lossy().starts_with("TSS2_")
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::ffi::OsStringExt;

    #[test]
    fn non_root_needs_only_dev() {
        assert_eq!(writable_paths(false, false), vec!["/dev"]);
        assert_eq!(writable_paths(false, true), vec!["/dev"]);
    }

    #[test]
    fn root_with_sealed_dir_gets_sealed_dir() {
        assert_eq!(
            writable_paths(true, true),
            vec!["/dev", MASTER_KEY_SEALED_DIR]
        );
    }

    #[test]
    fn root_without_sealed_dir_gets_var() {
        assert_eq!(writable_paths(true, false), vec!["/dev", "/var"]);
    }

    #[test]
    fn is_tss_var_matches_only_the_prefix() {
        assert!(is_tss_var(OsStr::new("TSS2_")));
        assert!(is_tss_var(OsStr::new("TSS2_LOG")));
        assert!(is_tss_var(OsStr::new("TSS2_SYS_CONTEXT")));
        assert!(!is_tss_var(OsStr::new("RUST_LOG")));
        assert!(!is_tss_var(OsStr::new("XTSS2_LOG")));
        assert!(!is_tss_var(OsStr::new("tss2_log")));
        assert!(!is_tss_var(OsStr::new("TSS2")));
        assert!(!is_tss_var(OsStr::new("")));
    }

    #[test]
    fn is_tss_var_does_not_panic_on_non_utf8() {
        assert!(!is_tss_var(&OsString::from_vec(b"\x80TSS2_".to_vec())));
        assert!(is_tss_var(&OsString::from_vec(b"TSS2_\xC3".to_vec())));
    }

    #[test]
    fn scrub_removes_only_tss_vars() {
        std::env::set_var("TSS2_PINUTIL_SCRUB_TEST", "1");
        std::env::set_var("PINUTIL_SCRUB_TEST_KEEP", "1");
        scrub_tss_env();
        assert!(std::env::var_os("TSS2_PINUTIL_SCRUB_TEST").is_none());
        assert!(std::env::var_os("PINUTIL_SCRUB_TEST_KEEP").is_some());
    }
}
