use std::ffi::OsStr;
use std::io;
use std::os::windows::ffi::OsStrExt;
use std::path::Path;
use std::ptr::null;

use windows_sys::Win32::Foundation::ERROR_SUCCESS;
use windows_sys::Win32::Storage::FileSystem::{
    GetFileAttributesW, SetFileAttributesW, FILE_ATTRIBUTE_HIDDEN, FILE_ATTRIBUTE_NORMAL,
    INVALID_FILE_ATTRIBUTES,
};
use windows_sys::Win32::System::RestartManager::{
    RmEndSession, RmGetList, RmRegisterResources, RmStartSession, CCH_RM_SESSION_KEY,
    RM_PROCESS_INFO,
};

struct Session(u32);

impl Drop for Session {
    fn drop(&mut self) {
        // SAFETY: The session was opened successfully and is owned by this guard.
        unsafe { RmEndSession(self.0) };
    }
}

fn wide(path: &OsStr) -> Option<Vec<u16>> {
    let mut name: Vec<_> = path.encode_wide().collect();
    if name.contains(&0) {
        return None;
    }
    name.push(0);
    Some(name)
}

pub fn find(path: &Path) -> Option<u32> {
    let name = wide(path.as_os_str())?;
    let (mut handle, mut key) = (0, [0_u16; CCH_RM_SESSION_KEY as usize + 1]);
    // SAFETY: The output buffer includes space for the terminator and handle.
    if unsafe { RmStartSession(&mut handle, 0, key.as_mut_ptr()) } != ERROR_SUCCESS {
        return None;
    }
    let session = Session(handle);
    let files = [name.as_ptr()];
    // SAFETY: The array and its terminated UTF-16 string live through this call.
    if unsafe { RmRegisterResources(session.0, 1, files.as_ptr(), 0, null(), 0, null()) }
        != ERROR_SUCCESS
    {
        return None;
    }
    let (mut needed, mut count, mut reasons) = (0, 1, 0);
    let mut entry = RM_PROCESS_INFO::default();
    // SAFETY: Entry has capacity for one process. ERROR_MORE_DATA means the lookup is ambiguous.
    if unsafe { RmGetList(session.0, &mut needed, &mut count, &mut entry, &mut reasons) }
        != ERROR_SUCCESS
        || count != 1
    {
        return None;
    }
    let pid = entry.Process.dwProcessId;
    (pid != 0 && pid != std::process::id()).then_some(pid)
}

pub fn mark_hidden(path: &Path) -> io::Result<()> {
    let name = wide(path.as_os_str()).ok_or(io::ErrorKind::InvalidInput)?;
    // SAFETY: Both calls receive a live terminated UTF-16 path.
    let flags = unsafe { GetFileAttributesW(name.as_ptr()) };
    if flags == INVALID_FILE_ATTRIBUTES {
        return Err(io::Error::last_os_error());
    }
    if flags & FILE_ATTRIBUTE_HIDDEN == 0
        && unsafe {
            SetFileAttributesW(
                name.as_ptr(),
                (flags & !FILE_ATTRIBUTE_NORMAL) | FILE_ATTRIBUTE_HIDDEN,
            )
        } == 0
    {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}
