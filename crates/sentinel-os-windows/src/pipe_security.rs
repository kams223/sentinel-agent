use std::{io, mem, ptr};

use tokio::net::windows::named_pipe::{NamedPipeServer, ServerOptions};
use windows_sys::Win32::Foundation::LocalFree;
use windows_sys::Win32::Security::Authorization::ConvertStringSecurityDescriptorToSecurityDescriptorW;
use windows_sys::Win32::Security::{PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES};

use windows_sys::Win32::Security::Authorization::ConvertSidToStringSidW;
use windows_sys::Win32::Security::{GetTokenInformation, TokenUser, TOKEN_QUERY, TOKEN_USER};
use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

use crate::ProcessHandle;

fn current_user_sid() -> io::Result<String> {
    let mut token = ptr::null_mut();
    // SAFETY: The current process pseudo-handle is valid and token is writable.
    if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) } == 0 {
        return Err(io::Error::last_os_error());
    }
    let token = ProcessHandle(token);
    let mut size = 0;
    // SAFETY: An empty output buffer requests the required length.
    unsafe { GetTokenInformation(token.0, TokenUser, ptr::null_mut(), 0, &mut size) };
    if size == 0 {
        return Err(io::Error::last_os_error());
    }
    let mut storage = vec![0_usize; (size as usize).div_ceil(mem::size_of::<usize>())];
    // SAFETY: The aligned storage is writable and has at least size bytes.
    if unsafe {
        GetTokenInformation(
            token.0,
            TokenUser,
            storage.as_mut_ptr().cast(),
            size,
            &mut size,
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: The API returned a TOKEN_USER whose SID points into storage.
    let user = unsafe { &*storage.as_ptr().cast::<TOKEN_USER>() };
    let mut sid = ptr::null_mut();
    // SAFETY: User.Sid is live and the out-pointer is writable.
    if unsafe { ConvertSidToStringSidW(user.User.Sid, &mut sid) } == 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: The API allocated a NUL-terminated wide SID string.
    let string = unsafe {
        let length = (0..).take_while(|&index| *sid.add(index) != 0).count();
        let string = String::from_utf16_lossy(std::slice::from_raw_parts(sid, length));
        LocalFree(sid.cast());
        string
    };
    Ok(string)
}

fn pipe_sddl() -> io::Result<String> {
    Ok(format!(
        "D:P(A;;GA;;;{})(A;;GA;;;BA)(A;;GA;;;SY)",
        current_user_sid()?
    ))
}

fn local_pipe_options(first: bool) -> ServerOptions {
    let mut options = ServerOptions::new();
    options
        .first_pipe_instance(first)
        .reject_remote_clients(true);
    options
}

pub fn create_private_pipe(name: &str, first: bool) -> io::Result<NamedPipeServer> {
    let options = local_pipe_options(first);
    let sddl: Vec<u16> = pipe_sddl()?.encode_utf16().chain([0]).collect();
    let mut descriptor: PSECURITY_DESCRIPTOR = ptr::null_mut();
    // SAFETY: The UTF-16 input is NUL-terminated and the out-pointer is writable.
    if unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl.as_ptr(),
            1,
            &mut descriptor,
            ptr::null_mut(),
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }

    let mut attributes = SECURITY_ATTRIBUTES {
        nLength: mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: descriptor,
        bInheritHandle: 0,
    };
    // SAFETY: Both the attributes and descriptor remain live throughout creation.
    let result = unsafe {
        options.create_with_security_attributes_raw(
            name,
            (&mut attributes as *mut SECURITY_ATTRIBUTES).cast(),
        )
    };
    // SAFETY: The descriptor was allocated by the conversion API and is no longer needed.
    unsafe { LocalFree(descriptor) };
    result
}

pub fn protect_license_file(path: &std::path::Path) -> io::Result<()> {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Security::Authorization::{SetNamedSecurityInfoW, SE_FILE_OBJECT};
    use windows_sys::Win32::Security::{
        GetSecurityDescriptorDacl, DACL_SECURITY_INFORMATION, PROTECTED_DACL_SECURITY_INFORMATION,
    };

    let sddl: Vec<u16> = format!("D:P(A;;GA;;;{})", current_user_sid()?)
        .encode_utf16()
        .chain([0])
        .collect();
    let mut descriptor: PSECURITY_DESCRIPTOR = ptr::null_mut();
    // SAFETY: The input is NUL-terminated and the output is writable.
    if unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl.as_ptr(),
            1,
            &mut descriptor,
            ptr::null_mut(),
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    let mut dacl = ptr::null_mut();
    let mut present = 0;
    let mut defaulted = 0;
    // SAFETY: The descriptor is valid and all outputs are writable.
    let result = if unsafe {
        GetSecurityDescriptorDacl(descriptor, &mut present, &mut dacl, &mut defaulted)
    } == 0
    {
        Err(io::Error::last_os_error())
    } else if present == 0 || dacl.is_null() {
        Err(io::Error::other(
            "license file security descriptor has no DACL",
        ))
    } else {
        let filename: Vec<u16> = path.as_os_str().encode_wide().chain([0]).collect();
        // SAFETY: The path is NUL-terminated and the DACL stays live until the call returns.
        let code = unsafe {
            SetNamedSecurityInfoW(
                filename.as_ptr(),
                SE_FILE_OBJECT,
                DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                ptr::null_mut(),
                ptr::null_mut(),
                dacl,
                ptr::null_mut(),
            )
        };
        if code == 0 {
            Ok(())
        } else {
            Err(io::Error::from_raw_os_error(code as i32))
        }
    };
    // SAFETY: The descriptor is owned here and no borrowed DACL is used after this point.
    unsafe { LocalFree(descriptor) };
    result
}
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pipe_descriptor_only_allows_current_user_admins_and_system() -> io::Result<()> {
        let sddl = pipe_sddl()?;
        assert!(sddl.starts_with("D:P(A;;GA;;;S-1-"));
        assert!(sddl.ends_with(")(A;;GA;;;BA)(A;;GA;;;SY)"));
        assert_eq!(sddl.matches("(A;").count(), 3);
        for first in [true, false] {
            assert!(
                format!("{:?}", local_pipe_options(first)).contains("reject_remote_clients: true")
            );
        }
        Ok(())
    }
}
