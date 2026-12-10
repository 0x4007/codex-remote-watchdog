//! Hash-guarded atomic credential promotion.

use super::inspect::{
    file_sha256_or_none, prepare_private_dir, read_regular_optional, unique_suffix,
    write_new_private,
};
use super::{account_hash, account_id_of, sha256_hex};
use crate::host::ProfileId;
use serde::Serialize;
use std::fs;
use std::io;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use time::format_description::well_known::Rfc3339;
use time::OffsetDateTime;

const BACKUP_LIMIT: usize = 5;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum PromoteCode {
    Promoted,
    CasMismatch,
    SymlinkRejected,
    PayloadInvalid,
    AccountMismatch,
    WriteFailed,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PromoteResult {
    pub code: PromoteCode,
    pub sha256: Option<String>,
    pub previous_sha256: Option<String>,
    pub backup: Option<String>,
    pub detail: Option<String>,
}

fn result(
    code: PromoteCode,
    sha256: Option<String>,
    previous_sha256: Option<String>,
    backup: Option<String>,
    detail: impl Into<Option<String>>,
) -> PromoteResult {
    PromoteResult {
        code,
        sha256,
        previous_sha256,
        backup,
        detail: detail.into(),
    }
}

pub fn promote_bytes(
    base_dir: &Path,
    profile: ProfileId,
    destination_path: &Path,
    expect_sha256: Option<&str>,
    expected_account_id_hash: &str,
    bytes: &[u8],
) -> PromoteResult {
    let Some(account_id) = account_id_of(bytes) else {
        return result(
            PromoteCode::PayloadInvalid,
            None,
            None,
            None,
            Some("candidate is not a readable Codex auth store".to_owned()),
        );
    };
    if account_hash(&account_id) != expected_account_id_hash {
        return result(
            PromoteCode::AccountMismatch,
            None,
            None,
            None,
            Some("candidate account differs from the selected account".to_owned()),
        );
    }
    if fs::symlink_metadata(destination_path)
        .map(|metadata| metadata.file_type().is_symlink())
        .unwrap_or(false)
    {
        return result(
            PromoteCode::SymlinkRejected,
            None,
            None,
            None,
            Some("destination is a symlink".to_owned()),
        );
    }
    let current = file_sha256_or_none(destination_path);
    if expect_sha256.is_none() && current.is_some() {
        return result(
            PromoteCode::CasMismatch,
            current.clone(),
            current,
            None,
            Some("destination appeared after observation".to_owned()),
        );
    }
    if let Some(expected) = expect_sha256 {
        if current.as_deref() != Some(expected) {
            return result(
                PromoteCode::CasMismatch,
                current.clone(),
                current,
                None,
                Some("destination changed after observation".to_owned()),
            );
        }
    }
    let backup = current.as_deref().and_then(|_| {
        create_backup(base_dir, profile, destination_path)
            .ok()
            .flatten()
    });
    let destination_dir = destination_path.parent().unwrap_or(Path::new("."));
    match prepare_promotion_dir(destination_dir) {
        Ok(()) => {}
        Err(error) if error.kind() == io::ErrorKind::InvalidInput => {
            return result(
                PromoteCode::SymlinkRejected,
                None,
                current,
                backup,
                Some("destination directory is a symlink".to_owned()),
            );
        }
        Err(_) => {
            return result(
                PromoteCode::WriteFailed,
                None,
                current,
                backup,
                Some("destination directory is not writable".to_owned()),
            );
        }
    }
    let temp = destination_dir.join(format!(".watchdog-{profile}-{}.tmp", unique_suffix()));
    if write_new_private(&temp, bytes).is_err() {
        return result(
            PromoteCode::WriteFailed,
            None,
            current,
            backup,
            Some("temporary credential write failed".to_owned()),
        );
    }
    let after = file_sha256_or_none(destination_path);
    let symlink = fs::symlink_metadata(destination_path)
        .map(|metadata| metadata.file_type().is_symlink())
        .unwrap_or(false);
    if after != current || symlink {
        let _ = fs::remove_file(&temp);
        return result(
            PromoteCode::CasMismatch,
            None,
            current,
            backup,
            Some("destination changed before commit".to_owned()),
        );
    }
    if let Err(error) = fs::rename(&temp, destination_path) {
        let _ = fs::remove_file(&temp);
        return result(
            PromoteCode::WriteFailed,
            None,
            current,
            backup,
            Some(error.kind().to_string()),
        );
    }
    let _ = fs::set_permissions(destination_path, fs::Permissions::from_mode(0o600));
    let promoted = match read_regular_optional(destination_path) {
        Ok(Some(value)) if value == bytes => sha256_hex(&value),
        _ => {
            return result(
                PromoteCode::WriteFailed,
                None,
                current,
                backup,
                Some("promoted bytes did not read back".to_owned()),
            );
        }
    };
    result(PromoteCode::Promoted, Some(promoted), current, backup, None)
}

fn prepare_promotion_dir(directory: &Path) -> io::Result<()> {
    match fs::symlink_metadata(directory) {
        Ok(metadata) if metadata.file_type().is_symlink() => Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "directory is a symlink",
        )),
        Ok(metadata) if !metadata.is_dir() => Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "directory is not a directory",
        )),
        Ok(_) => Ok(()),
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            fs::create_dir(directory)?;
            fs::set_permissions(directory, fs::Permissions::from_mode(0o700))
        }
        Err(error) => Err(error),
    }
}

fn create_backup(
    base_dir: &Path,
    profile: ProfileId,
    destination: &Path,
) -> io::Result<Option<String>> {
    let backup_dir = base_dir.join("backups");
    prepare_private_dir(&backup_dir)?;
    let stamp = OffsetDateTime::now_utc()
        .format(&Rfc3339)
        .unwrap_or_else(|_| "backup".to_owned())
        .replace([':', '.'], "-");
    let backup = backup_dir.join(format!("{profile}-{stamp}.json"));
    let bytes = match read_regular_optional(destination) {
        Ok(Some(bytes)) => bytes,
        _ => return Ok(None),
    };
    write_new_private(&backup, &bytes)?;
    prune_backups(&backup_dir, profile);
    Ok(Some(backup.to_string_lossy().into_owned()))
}

fn prune_backups(directory: &Path, profile: ProfileId) {
    let prefix = format!("{profile}-");
    let Ok(entries) = fs::read_dir(directory) else {
        return;
    };
    let mut paths: Vec<PathBuf> = entries
        .flatten()
        .filter(|entry| entry.file_name().to_string_lossy().starts_with(&prefix))
        .map(|entry| entry.path())
        .collect();
    paths.sort();
    while paths.len() > BACKUP_LIMIT {
        if let Some(victim) = paths.first().cloned() {
            let _ = fs::remove_file(victim);
            paths.remove(0);
        } else {
            break;
        }
    }
}
