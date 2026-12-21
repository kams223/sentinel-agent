use std::collections::BTreeMap;
use std::io;

use windows::core::Interface;
use windows::Win32::System::Com::{
    CoCreateInstance, CoInitializeEx, CoUninitialize, IPersistStream, CLSCTX_INPROC_SERVER,
    COINIT_MULTITHREADED,
};
use windows::Win32::UI::Shell::{IShellLinkW, SHCreateMemStream, ShellLink, SLGP_RAWPATH};
use winreg::enums::{HKEY_CURRENT_USER, KEY_READ, REG_EXPAND_SZ, REG_SZ};
use winreg::types::FromRegValue;
use winreg::RegKey;

pub fn startup_registry_commands() -> io::Result<BTreeMap<String, String>> {
    let key = match RegKey::predef(HKEY_CURRENT_USER)
        .open_subkey_with_flags(r"Software\Microsoft\Windows\CurrentVersion\Run", KEY_READ)
    {
        Ok(key) => key,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(BTreeMap::new()),
        Err(error) => return Err(error),
    };
    let mut commands = BTreeMap::new();
    for value in key.enum_values() {
        let (name, value) = value?;
        if matches!(value.vtype, REG_SZ | REG_EXPAND_SZ) {
            commands.insert(name, String::from_reg_value(&value)?);
        }
    }
    Ok(commands)
}

pub(crate) struct ComApartment;

impl ComApartment {
    pub(crate) fn enter() -> windows::core::Result<Self> {
        // SAFETY: Initializes COM on the calling thread. Drop balances the call.
        unsafe { CoInitializeEx(None, COINIT_MULTITHREADED).ok()? };
        Ok(Self)
    }
}

impl Drop for ComApartment {
    fn drop(&mut self) {
        // SAFETY: Balanced with successful initialization on this same thread.
        unsafe { CoUninitialize() };
    }
}

/// Parses an in-memory Shell Link and reads the stored path and arguments.
pub fn startup_shortcut_command(bytes: &[u8]) -> Option<String> {
    // SAFETY: COM is initialized on this thread and all objects are dropped before it.
    unsafe {
        let _apartment = ComApartment::enter().ok()?;
        let stream = SHCreateMemStream(Some(bytes))?;
        let shortcut: IShellLinkW =
            CoCreateInstance(&ShellLink, None, CLSCTX_INPROC_SERVER).ok()?;
        let reader: IPersistStream = shortcut.cast().ok()?;
        reader.Load(&stream).ok()?;
        let mut path = vec![0; 32_768];
        let mut args = vec![0; 32_768];
        // The raw path is read without calling Resolve or opening the target.
        shortcut
            .GetPath(&mut path, std::ptr::null_mut(), SLGP_RAWPATH.0 as u32)
            .ok()?;
        shortcut.GetArguments(&mut args).ok()?;
        let path = from_wide(&path);
        if path.is_empty() {
            return None;
        }
        let args = from_wide(&args);
        Some(if args.is_empty() {
            format!("\"{path}\"")
        } else {
            format!("\"{path}\" {args}")
        })
    }
}

fn from_wide(value: &[u16]) -> String {
    let end = value
        .iter()
        .position(|&unit| unit == 0)
        .unwrap_or(value.len());
    String::from_utf16_lossy(&value[..end])
}
