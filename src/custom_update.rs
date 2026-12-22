//! Automatic updates of a custom build from its own GitHub releases.
//!
//! Enabled when the build sets `UPDATE_REPO` ("owner/name") and `UPDATE_PUBLIC_KEY`
//! (base64 Ed25519 public key). Each release then carries one signed metadata file per
//! edition, `rustdesk-update-<UPDATE_CHANNEL>.json` and its `.sig`, so a client build only
//! ever installs the client edition and a technician build the technician edition.

use hbb_common::{anyhow::anyhow, ResultType};

pub(crate) const KEY_ID: &str = "custom-build-update";
const DEFAULT_CHANNEL: &str = "client";

fn configured_repo() -> Option<&'static str> {
    option_env!("UPDATE_REPO").filter(|s| s.split('/').count() == 2 && !s.contains(' '))
}

/// Public key of the custom update channel, if this build updates from its own releases.
pub(crate) fn public_key() -> Option<[u8; 32]> {
    configured_repo()?;
    let key = crate::decode64(option_env!("UPDATE_PUBLIC_KEY")?.trim()).ok()?;
    key.try_into().ok()
}

/// "owner/name" of the GitHub repository this build updates from.
pub(crate) fn repo() -> Option<&'static str> {
    public_key()?;
    configured_repo()
}

pub(crate) fn is_repo(owner: &str, name: &str) -> bool {
    repo() == Some(format!("{owner}/{name}").as_str())
}

pub(crate) fn channel() -> &'static str {
    option_env!("UPDATE_CHANNEL")
        .filter(|s| !s.is_empty())
        .unwrap_or(DEFAULT_CHANNEL)
}

/// Version of a custom release tag: the RustDesk version the build is based on, then the
/// build number, e.g. `1.5.3-2`. `get_version_number` leaves room for one build digit and a
/// two-digit patch: `1.5.3-10` would compare equal to `1.5.4`, `1.5.100` to `1.6.0`.
/// The build number is required, so a tag of the old numbering (`1.5.301`, which would sort
/// above every `1.5.3-N`) is never taken for an update.
pub(crate) fn version_from_release_id(release_id: &str) -> Option<&str> {
    let (base, build) = release_id.split_once('-')?;
    let segments = base.split('.').collect::<Vec<_>>();
    let base_is_valid = segments.len() == 3
        && segments.iter().zip([999, 999, 99]).all(|(segment, max)| {
            !segment.is_empty()
                && segment.bytes().all(|b| b.is_ascii_digit())
                && segment.parse::<u16>().map_or(false, |n| n <= max)
        });
    let build_is_valid = matches!(build.as_bytes(), [b'1'..=b'9']);
    (base_is_valid && build_is_valid).then_some(release_id)
}

pub(crate) fn metadata_file_name() -> String {
    if repo().is_some() {
        format!("rustdesk-update-{}.json", channel())
    } else {
        "rustdesk-update.json".to_owned()
    }
}

/// Release page URL of the latest published release, e.g.
/// `https://github.com/owner/name/releases/tag/1.5.3-2`.
pub(crate) async fn latest_release_page_url(repo: &str) -> ResultType<String> {
    let url = format!("https://api.github.com/repos/{repo}/releases/latest");
    let client = crate::hbbs_http::create_http_client_async(
        hbb_common::tls::TlsType::Rustls,
        false,
    );
    let response = client
        .get(&url)
        .header("User-Agent", "custom-build-updater")
        .header("Accept", "application/vnd.github+json")
        .send()
        .await?;
    if !response.status().is_success() {
        return Err(anyhow!(
            "Custom update check failed with HTTP status: {}",
            response.status()
        ));
    }
    let release: serde_json::Value = serde_json::from_slice(&response.bytes().await?)?;
    release["html_url"]
        .as_str()
        .map(str::to_owned)
        .ok_or_else(|| anyhow!("Latest release has no html_url"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use hbb_common::get_version_number;

    #[test]
    fn release_ids_carry_one_build_digit() {
        for release_id in ["1.5.3-1", "1.5.3-9", "1.10.0-2", "1.5.99-1"] {
            assert_eq!(version_from_release_id(release_id), Some(release_id));
        }
        for release_id in [
            "1.5.3", "1.5.301", "1.5.100-1", "1.5.3-0", "1.5.3-10", "1.5.3-", "1.5.3-a",
            "1.5.3-1-2", "1.5-1", "1.5.3.1", "v1.5.3-1", "1.5.301x", "1..3-1", "1.5.70000-1",
            "",
        ] {
            assert_eq!(version_from_release_id(release_id), None, "{release_id}");
        }
    }

    #[test]
    fn builds_sort_between_rustdesk_versions() {
        let n = get_version_number;
        assert!(n("1.5.3") < n("1.5.3-1"));
        assert!(n("1.5.3-1") < n("1.5.3-2"));
        assert!(n("1.5.3-9") < n("1.5.4"));
        assert!(n("1.5.4") < n("1.5.4-1"));
        assert!(n("1.5.99-9") < n("1.6.0-1"));
    }
}
