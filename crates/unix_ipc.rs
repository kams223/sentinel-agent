use std::fs::{self, DirBuilder};
use std::io;
use std::os::unix::fs::{DirBuilderExt, MetadataExt};
use std::path::{Path, PathBuf};

use super::effective_uid;

pub fn check_private_runtime(path: &Path) -> io::Result<()> {
    check_directory(path, true)
}

fn check_directory(path: &Path, private: bool) -> io::Result<()> {
    let metadata = fs::symlink_metadata(path)?;
    let mode = metadata.mode() & 0o777;
    if metadata.is_dir()
        && metadata.uid() == effective_uid()
        && if private {
            mode == 0o700
        } else {
            mode & 0o022 == 0
        }
    {
        return Ok(());
    }
    Err(io::Error::new(
        io::ErrorKind::PermissionDenied,
        "IPC runtime directory is not private and owner-controlled",
    ))
}

fn create_directory(path: &Path) -> io::Result<()> {
    match DirBuilder::new().mode(0o700).create(path) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => Ok(()),
        Err(error) => Err(error),
    }
}

pub fn local_socket_path(home: Option<PathBuf>, create: bool) -> io::Result<PathBuf> {
    if let Some(runtime) = std::env::var_os("XDG_RUNTIME_DIR")
        .map(PathBuf::from)
        .filter(|runtime| runtime.is_absolute() && check_private_runtime(runtime).is_ok())
    {
        return Ok(runtime.join("sentinel-agent.sock"));
    }
    let home = home.filter(|home| home.is_absolute()).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::NotFound,
            "no absolute home directory for Sentinel IPC",
        )
    })?;
    let base = home.join(".sentinel");
    let runtime = base.join("run");
    if create {
        create_directory(&base)?;
    }
    check_directory(&base, false)?;
    if create {
        create_directory(&runtime)?;
    }
    check_private_runtime(&runtime)?;
    Ok(runtime.join("sentinel-agent.sock"))
}

pub fn restrict_database_file(path: &Path) -> io::Result<()> {
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};

    if path == Path::new(":memory:") {
        return Ok(());
    }
    let file = fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .custom_flags(nix::libc::O_NOFOLLOW | nix::libc::O_NONBLOCK)
        .open(path)?;
    let metadata = file.metadata()?;
    if !metadata.is_file() || metadata.uid() != effective_uid() || metadata.nlink() != 1 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "Sentinel database must be an owner-controlled regular file",
        ));
    }
    file.set_permissions(fs::Permissions::from_mode(0o600))
}

pub fn protect_license_file(path: &Path) -> io::Result<()> {
    let directory = path
        .parent()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "missing license directory"))?;
    check_directory(directory, false)?;
    restrict_database_file(path)
}
