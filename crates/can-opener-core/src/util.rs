//! Small shared helpers

use std::io::Write as _;
use std::path::Path;

/// Current UTC time as RFC 3339, truncated to whole seconds
pub fn now_rfc3339() -> String {
    format_rfc3339(time::OffsetDateTime::now_utc())
}

/// `at` in UTC as RFC 3339, truncated to whole seconds, for example `2026-12-17T15:30:05Z`
pub fn format_rfc3339(at: time::OffsetDateTime) -> String {
    let at = at.to_offset(time::UtcOffset::UTC);
    format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z",
        at.year(),
        u8::from(at.month()),
        at.day(),
        at.hour(),
        at.minute(),
        at.second()
    )
}

/// `at` in UTC as a run id timestamp, for example `20261217-153005`
pub fn format_run_stamp(at: time::OffsetDateTime) -> String {
    let at = at.to_offset(time::UtcOffset::UTC);
    format!(
        "{:04}{:02}{:02}-{:02}{:02}{:02}",
        at.year(),
        u8::from(at.month()),
        at.day(),
        at.hour(),
        at.minute(),
        at.second()
    )
}

/// Lowercase hex SHA-256 of `bytes`
pub fn sha256_hex(bytes: &[u8]) -> String {
    use sha2::Digest as _;
    use std::fmt::Write as _;

    sha2::Sha256::digest(bytes)
        .iter()
        .fold(String::with_capacity(64), |mut hex, byte| {
            let _ = write!(hex, "{byte:02x}");
            hex
        })
}

/// Serialize `value` as pretty JSON to `path` atomically
///
/// Writes a uniquely named temp file in the same folder, fsyncs it, renames it over `path`, then
/// fsyncs the folder (on unix) so the rename survives a crash. The temp file is removed on failure
pub fn write_json_atomic<T: serde::Serialize>(path: &Path, value: &T) -> crate::Result<()> {
    let parent = match path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent,
        _ => Path::new("."),
    };

    // `NamedTempFile` opens with `create_new` and deletes itself when dropped before `persist`
    let mut tmp = tempfile::NamedTempFile::new_in(parent)?;
    serde_json::to_writer_pretty(&mut tmp, value)?;
    tmp.write_all(b"\n")?;
    tmp.as_file().sync_all()?;
    tmp.persist(path).map_err(|err| err.error)?;

    #[cfg(unix)]
    std::fs::File::open(parent)?.sync_all()?;

    Ok(())
}

/// Write `bytes` to `path` atomically, with the same guarantees as [`write_json_atomic`]
///
/// The rename replaces `path` itself, so a symlink at `path` is replaced rather than followed. On
/// unix the file gets mode 0644
pub fn write_bytes_atomic(path: &Path, bytes: &[u8]) -> crate::Result<()> {
    let parent = match path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent,
        _ => Path::new("."),
    };

    let mut tmp = tempfile::NamedTempFile::new_in(parent)?;
    tmp.write_all(bytes)?;

    // The temp file is private (0600); published files get normal modes. Set before the rename so
    // the final path never shows the private mode
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;

        tmp.as_file()
            .set_permissions(std::fs::Permissions::from_mode(0o644))?;
    }

    tmp.as_file().sync_all()?;
    tmp.persist(path).map_err(|err| err.error)?;

    #[cfg(unix)]
    std::fs::File::open(parent)?.sync_all()?;

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{now_rfc3339, sha256_hex, write_bytes_atomic, write_json_atomic};

    #[test]
    fn sha256_hex_matches_known_vector() {
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn now_is_rfc3339_utc() {
        let now = now_rfc3339();

        time::OffsetDateTime::parse(&now, &time::format_description::well_known::Rfc3339).unwrap();
        assert!(now.ends_with('Z'), "{now}");
    }

    fn entries(dir: &std::path::Path) -> Vec<String> {
        let mut names: Vec<String> = std::fs::read_dir(dir)
            .unwrap()
            .map(|entry| entry.unwrap().file_name().into_string().unwrap())
            .collect();
        names.sort();
        names
    }

    #[test]
    fn atomic_write_leaves_only_the_target_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("value.json");

        write_json_atomic(&path, &serde_json::json!({ "a": 1 })).unwrap();
        write_json_atomic(&path, &serde_json::json!({ "a": 2 })).unwrap();

        assert_eq!(entries(dir.path()), ["value.json"]);
        let stored: serde_json::Value =
            serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
        assert_eq!(stored, serde_json::json!({ "a": 2 }));
    }

    #[test]
    fn failed_atomic_write_removes_temp_and_keeps_old_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("value.json");
        write_json_atomic(&path, &serde_json::json!({ "a": 1 })).unwrap();
        // JSON object keys must be strings, so a byte-vector key fails to serialize
        let unserializable = std::collections::BTreeMap::from([(vec![1_u8], 1_u8)]);

        assert!(write_json_atomic(&path, &unserializable).is_err());

        assert_eq!(entries(dir.path()), ["value.json"]);
        let stored: serde_json::Value =
            serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
        assert_eq!(stored, serde_json::json!({ "a": 1 }));
    }

    #[test]
    fn timestamps_share_one_clock_read() {
        let at = time::Date::from_calendar_date(2026, time::Month::December, 17)
            .unwrap()
            .with_hms_nano(15, 30, 5, 123)
            .unwrap()
            .assume_utc();

        assert_eq!(super::format_rfc3339(at), "2026-12-17T15:30:05Z");
        assert_eq!(super::format_run_stamp(at), "20261217-153005");
    }

    #[cfg(unix)]
    #[test]
    fn written_bytes_get_normal_modes() {
        use std::os::unix::fs::PermissionsExt as _;

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("file.txt");

        write_bytes_atomic(&path, b"hello").unwrap();

        let mode = std::fs::metadata(&path).unwrap().permissions().mode();

        assert_eq!(mode & 0o777, 0o644);
    }

    #[cfg(unix)]
    #[test]
    fn atomic_write_replaces_a_symlink_instead_of_following_it() {
        let dir = tempfile::tempdir().unwrap();
        let outside = dir.path().join("outside.txt");
        let path = dir.path().join("link.txt");

        std::fs::write(&outside, "keep").unwrap();
        std::os::unix::fs::symlink(&outside, &path).unwrap();
        write_bytes_atomic(&path, b"new").unwrap();

        assert_eq!(std::fs::read_to_string(&outside).unwrap(), "keep");
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "new");
        assert!(!path.symlink_metadata().unwrap().file_type().is_symlink());
    }
}
