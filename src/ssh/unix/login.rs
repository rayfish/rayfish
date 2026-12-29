//! An account's groups are looked up once, at login, so a later privilege drop
//! never waits on a name service.
//!
//! Local-account lookup for mesh SSH sessions.

use std::ffi::{CStr, CString};
use std::path::PathBuf;

use anyhow::{Context, Result};
use uzers::os::unix::UserExt;

/// The resolved local account every channel on one SSH connection runs as.
pub(super) struct LoginInfo {
    pub(super) uid: u32,
    pub(super) gid: u32,
    pub(super) home: PathBuf,
    pub(super) shell: PathBuf,
    pub(super) name: String,
    /// Supplementary groups, primary first, resolved once here so dropping
    /// privileges later never waits on NSS.
    pub(super) groups: Vec<libc::gid_t>,
}

pub(super) fn resolve_login(login_user: &str) -> Result<LoginInfo> {
    let user = uzers::get_user_by_name(login_user)
        .with_context(|| format!("no such local user: {login_user}"))?;
    let c_name = CString::new(user.name().as_encoded_bytes()).context("user name contains NUL")?;
    let groups = group_list(&c_name, user.primary_group_id())?;
    Ok(LoginInfo {
        groups,
        uid: user.uid(),
        gid: user.primary_group_id(),
        home: user.home_dir().to_path_buf(),
        shell: user.shell().to_path_buf(),
        name: user.name().to_string_lossy().to_string(),
    })
}

/// The user's group list (primary group included), as `initgroups` would set.
fn group_list(name: &CStr, gid: u32) -> Result<Vec<libc::gid_t>> {
    // The kernel's NGROUPS_MAX on Linux; far beyond any real account.
    const MAX_GROUPS: usize = 65_536;
    let mut capacity = 64usize;
    loop {
        let mut count = capacity as libc::c_int;
        #[cfg(target_os = "macos")]
        let (result, mut groups) = {
            let mut groups = vec![0 as libc::c_int; capacity];
            // SAFETY: `groups` holds `count` entries and outlives the call.
            let result = unsafe {
                libc::getgrouplist(
                    name.as_ptr(),
                    gid as libc::c_int,
                    groups.as_mut_ptr(),
                    &mut count,
                )
            };
            let groups: Vec<libc::gid_t> = groups.into_iter().map(|g| g as libc::gid_t).collect();
            (result, groups)
        };
        #[cfg(not(target_os = "macos"))]
        let (result, mut groups) = {
            let mut groups = vec![0 as libc::gid_t; capacity];
            // SAFETY: `groups` holds `count` entries and outlives the call.
            let result =
                unsafe { libc::getgrouplist(name.as_ptr(), gid, groups.as_mut_ptr(), &mut count) };
            (result, groups)
        };
        if result >= 0 {
            groups.truncate(count.max(0) as usize);
            // macOS setgroups rejects more than NGROUPS_MAX (16) entries;
            // initgroups truncates the same way. The primary group is first.
            #[cfg(target_os = "macos")]
            groups.truncate(16);
            return Ok(groups);
        }
        drop(groups);
        anyhow::ensure!(
            capacity < MAX_GROUPS,
            "user is in more than {MAX_GROUPS} groups"
        );
        // glibc reports the size it needs; other libcs only say "too small".
        capacity = (count.max(0) as usize).max(capacity * 2).min(MAX_GROUPS);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn groups_are_resolved_once_at_login() {
        // Every helper and session drops to these groups; looking them up per
        // call puts an NSS round trip (sssd, LDAP) outside any deadline.
        let name = uzers::get_current_username().expect("a passwd entry");
        let info = resolve_login(&name.to_string_lossy()).expect("login");
        assert!(info.groups.contains(&info.gid), "groups: {:?}", info.groups);
    }

    #[test]
    fn group_list_includes_the_primary_group() {
        let name = uzers::get_current_username().expect("test runs as a named user");
        let name = CString::new(name.into_encoded_bytes()).expect("user names have no NUL");
        let gid = uzers::get_current_gid();
        let groups = group_list(&name, gid).expect("group lookup succeeds");
        assert!(groups.contains(&gid));
    }
}
