use std::net::Ipv4Addr;
use std::sync::LazyLock;

use goblin::{elf, mach, pe};
use regex::Regex;
use serde::{Deserialize, Serialize};
use url::{Host, Url};

const MAX_BINARY_BYTES: usize = 10 * 1024 * 1024;
const MAX_FAT_SLICES: usize = 8;
const MAX_SECTIONS: usize = 96;
const MAX_IOCS: usize = 24;
const MAX_IOC_BYTES: usize = 256;
const SCAN_WINDOW: usize = 4096;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BinaryCapability {
    ProcessInjection,
    RansomwareEncryption,
    NetworkC2,
    PersistenceRegistry,
    CredentialAccess,
    AntiAnalysis,
    PackedSection,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReverseEngineeringReport {
    pub binary_format: String,
    pub architecture: String,
    /// PE stores an RVA. ELF and Mach-O use the entry address reported by Goblin.
    pub entry_point: u64,
    pub sections: Vec<String>,
    pub suspicious_imports: Vec<String>,
    pub detected_capabilities: Vec<BinaryCapability>,
    pub extracted_iocs: Vec<String>,
}

impl ReverseEngineeringReport {
    fn new(binary_format: &str, architecture: &str, entry_point: u64) -> Self {
        Self {
            binary_format: binary_format.into(),
            architecture: architecture.into(),
            entry_point,
            sections: Vec::new(),
            suspicious_imports: Vec::new(),
            detected_capabilities: Vec::new(),
            extracted_iocs: Vec::new(),
        }
    }

    fn section(&mut self, name: &str) {
        let lowered = name.to_ascii_lowercase();
        if matches!(
            lowered.trim_start_matches(['.', '_']),
            "upx" | "upx0" | "upx1" | "upx2" | "vmp" | "vmp0" | "vmp1" | "themida" | "enigma"
        ) {
            push_unique(
                &mut self.detected_capabilities,
                BinaryCapability::PackedSection,
            );
        }
        if self.sections.len() < MAX_SECTIONS
            && !name.is_empty()
            && name.len() <= 64
            && name.bytes().all(|byte| byte.is_ascii_graphic())
        {
            push_unique(&mut self.sections, name.to_owned());
        }
    }

    fn import(&mut self, name: &str) {
        // Strip Mach-O's leading underscore and PE32 stdcall decoration.
        let name = name.trim_start_matches('_');
        let name = name.split_once('@').map_or(name, |(base, _)| base);
        for (capability, names) in IMPORT_RULES {
            if let Some(&canonical) = names.iter().find(|known| known.eq_ignore_ascii_case(name)) {
                push_unique(&mut self.suspicious_imports, canonical.into());
                push_unique(&mut self.detected_capabilities, *capability);
                break;
            }
        }
    }
}

use BinaryCapability::*;

const IMPORT_RULES: &[(BinaryCapability, &[&str])] = &[
    (
        ProcessInjection,
        &[
            "VirtualAllocEx",
            "WriteProcessMemory",
            "CreateRemoteThread",
            "CreateRemoteThreadEx",
            "NtCreateThreadEx",
            "process_vm_writev",
            "mach_vm_write",
            "task_for_pid",
        ],
    ),
    (
        RansomwareEncryption,
        &[
            "CryptEncrypt",
            "CryptGenKey",
            "BCryptEncrypt",
            "EVP_EncryptInit_ex",
        ],
    ),
    (
        NetworkC2,
        &[
            "InternetOpenA",
            "InternetOpenW",
            "InternetConnectA",
            "InternetConnectW",
            "WinHttpConnect",
            "WSAStartup",
            "curl_easy_perform",
        ],
    ),
    (
        PersistenceRegistry,
        &[
            "RegSetValueExA",
            "RegSetValueExW",
            "RegCreateKeyExA",
            "RegCreateKeyExW",
        ],
    ),
    (
        CredentialAccess,
        &[
            "CredEnumerateA",
            "CredEnumerateW",
            "CredReadA",
            "CredReadW",
            "MiniDumpWriteDump",
        ],
    ),
    (
        AntiAnalysis,
        &["IsDebuggerPresent", "CheckRemoteDebuggerPresent", "ptrace"],
    ),
];

fn push_unique<T: PartialEq>(items: &mut Vec<T>, item: T) {
    if !items.contains(&item) {
        items.push(item);
    }
}

/// Analyzes a bounded input buffer. This never loads or executes the artifact.
pub fn reverse_engineer_bytes(bytes: &[u8]) -> Option<ReverseEngineeringReport> {
    if bytes.len() > MAX_BINARY_BYTES {
        return None;
    }

    let mut report = match bytes.get(..4)? {
        b"\x7fELF" => parse_elf(bytes),
        [b'M', b'Z', ..] => parse_pe(bytes),
        [0xca, 0xfe, 0xba, 0xbe] => parse_universal(bytes),
        _ if mach_endian(bytes).is_some() => parse_mach(bytes),
        _ => None,
    }?;
    report.extracted_iocs = extract_iocs(bytes);
    Some(report)
}

fn parse_pe(bytes: &[u8]) -> Option<ReverseEngineeringReport> {
    use pe::header::*;

    let header = Header::parse(bytes).ok()?;
    let optional = header.optional_header?;
    let thunk_width = match optional.standard_fields.magic {
        pe::optional_header::MAGIC_32 => 4,
        pe::optional_header::MAGIC_64 => 8,
        _ => return None,
    };
    if header.coff_header.number_of_sections > 512 {
        return None;
    }
    let mut section_offset = usize::try_from(header.dos_header.pe_pointer)
        .ok()?
        .checked_add(SIZEOF_PE_MAGIC + SIZEOF_COFF_HEADER)?
        .checked_add(usize::from(header.coff_header.size_of_optional_header))?;
    let sections = header
        .coff_header
        .sections(bytes, &mut section_offset)
        .ok()?;
    let architecture = match header.coff_header.machine {
        COFF_MACHINE_X86 => "x86",
        COFF_MACHINE_X86_64 => "x86-64",
        COFF_MACHINE_ARM | COFF_MACHINE_ARMNT => "ARM",
        COFF_MACHINE_ARM64 => "AArch64",
        machine => machine_to_str(machine),
    };
    let mut report = ReverseEngineeringReport::new(
        "PE",
        architecture,
        u64::from(optional.standard_fields.address_of_entry_point),
    );
    for name in sections.iter().filter_map(|section| section.name().ok()) {
        report.section(name);
    }
    if let Some(directory) = optional.data_directories.get_import_table() {
        let rva = |address| {
            pe_rva(
                bytes,
                &sections,
                optional.windows_fields.size_of_headers,
                address,
            )
        };
        if let Some(table) = rva(directory.virtual_address) {
            let size = table.len().min(directory.size as usize);
            scan_pe_imports(&table[..size], thunk_width, rva, &mut report);
        }
    }
    Some(report)
}

fn pe_rva<'a>(
    bytes: &'a [u8],
    sections: &[pe::section_table::SectionTable],
    header_size: u32,
    rva: u32,
) -> Option<&'a [u8]> {
    if rva < header_size {
        return bytes.get(rva as usize..bytes.len().min(header_size as usize));
    }
    sections.iter().find_map(|section| {
        let delta = rva.checked_sub(section.virtual_address)?;
        if delta >= section.size_of_raw_data {
            return None;
        }
        let start = section.pointer_to_raw_data.checked_add(delta)? as usize;
        let end = section
            .pointer_to_raw_data
            .checked_add(section.size_of_raw_data)? as usize;
        bytes.get(start..bytes.len().min(end))
    })
}

fn scan_pe_imports<'a>(
    directory: &[u8],
    thunk_width: usize,
    rva: impl Fn(u32) -> Option<&'a [u8]>,
    report: &mut ReverseEngineeringReport,
) {
    // Read only the bounded named-import tables. Certificates, resources,
    // runtime data and all executable instructions are outside this parser.
    let mut remaining = 8192;
    for descriptor in directory.as_chunks::<20>().0.iter().take(256) {
        let Ok(first) = descriptor[..4].try_into() else {
            break;
        };
        let Ok(last) = descriptor[16..20].try_into() else {
            break;
        };
        let lookup = u32::from_le_bytes(first);
        let table = if lookup != 0 {
            lookup
        } else {
            u32::from_le_bytes(last)
        };
        if table == 0 || remaining == 0 {
            break;
        }
        let Some(thunks) = rva(table) else { continue };
        for thunk in thunks.chunks_exact(thunk_width).take(remaining) {
            remaining -= 1;
            let mut value = [0; 8];
            value[..thunk_width].copy_from_slice(thunk);
            let address = u64::from_le_bytes(value);
            if address == 0 {
                break;
            }
            // The high bit denotes an ordinal instead of a name RVA.
            if address & (1 << (thunk_width * 8 - 1)) != 0 {
                continue;
            }
            if let Some(name) = u32::try_from(address)
                .ok()
                .and_then(&rva)
                .and_then(pe_import_name)
            {
                report.import(name);
            }
        }
    }
}

fn pe_import_name(hint_and_name: &[u8]) -> Option<&str> {
    let name = hint_and_name.get(2..)?;
    let end = name.iter().take(129).position(|&byte| byte == 0)?;
    std::str::from_utf8(&name[..end]).ok()
}

fn parse_elf(bytes: &[u8]) -> Option<ReverseEngineeringReport> {
    let image = elf::Elf::parse(bytes).ok()?;
    use elf::header::*;
    if !matches!(image.header.e_type, ET_EXEC | ET_DYN) {
        return None;
    }
    let architecture = match image.header.e_machine {
        EM_386 => "x86",
        EM_X86_64 => "x86-64",
        EM_ARM => "ARM",
        EM_AARCH64 => "AArch64",
        EM_RISCV => "RISC-V",
        machine => machine_to_str(machine),
    };
    let mut report = ReverseEngineeringReport::new("ELF", architecture, image.entry);
    for header in &image.section_headers {
        if let Some(name) = image.shdr_strtab.get_at(header.sh_name) {
            report.section(name);
        }
    }
    for symbol in image.dynsyms.iter().filter(|symbol| symbol.st_shndx == 0) {
        if let Some(name) = image.dynstrtab.get_at(symbol.st_name) {
            report.import(name);
        }
    }
    Some(report)
}

fn mach_endian(bytes: &[u8]) -> Option<bool> {
    match bytes.get(..4)? {
        [0xce | 0xcf, 0xfa, 0xed, 0xfe] => Some(true),
        [0xfe, 0xed, 0xfa, 0xce | 0xcf] => Some(false),
        _ => None,
    }
}

fn parse_mach(bytes: &[u8]) -> Option<ReverseEngineeringReport> {
    let count = bytes.get(16..20)?.try_into().ok()?;
    let count = if mach_endian(bytes)? {
        u32::from_le_bytes(count)
    } else {
        u32::from_be_bytes(count)
    };
    if count > 4096 {
        return None;
    }
    let image = mach::MachO::parse(bytes, 0).ok()?;
    use mach::header::{MH_BUNDLE, MH_DYLIB, MH_EXECUTE};
    if !matches!(image.header.filetype, MH_EXECUTE | MH_DYLIB | MH_BUNDLE) {
        return None;
    }
    use mach::constants::cputype::*;
    let architecture = match image.header.cputype {
        CPU_TYPE_X86 => "x86",
        CPU_TYPE_X86_64 => "x86-64",
        CPU_TYPE_ARM => "ARM",
        CPU_TYPE_ARM64 => "AArch64",
        CPU_TYPE_ARM64_32 => "AArch64 ILP32",
        CPU_TYPE_POWERPC => "PowerPC",
        CPU_TYPE_POWERPC64 => "PowerPC64",
        _ => "Unknown",
    };
    let mut report = ReverseEngineeringReport::new("Mach-O", architecture, image.entry);
    for (section, _) in image
        .segments
        .sections()
        .flat_map(|sections| sections.map_while(Result::ok))
        .take(4096)
    {
        if let Ok(name) = section.name() {
            report.section(name);
        }
    }
    // Undefined symbols can be read directly, without expanding the bind opcode stream.
    for (name, symbol) in image.symbols().map_while(Result::ok).take(100_000) {
        if symbol.is_undefined() {
            report.import(name);
        }
    }
    Some(report)
}

fn parse_universal(bytes: &[u8]) -> Option<ReverseEngineeringReport> {
    let image = mach::MultiArch::new(bytes).ok()?;
    if image.narches == 0 || image.narches > MAX_FAT_SLICES {
        return None;
    }
    let mut reports = image
        .iter_arches()
        .filter_map(Result::ok)
        .filter_map(|arch| parse_mach(arch.slice(bytes)));
    let mut report = reports.next()?;
    report.binary_format = "Mach-O (universal)".into();
    let mut architectures = vec![report.architecture.clone()];
    for slice in reports {
        push_unique(&mut architectures, slice.architecture);
        for section in slice.sections {
            report.section(&section);
        }
        for import in slice.suspicious_imports {
            report.import(&import);
        }
        for capability in slice.detected_capabilities {
            push_unique(&mut report.detected_capabilities, capability);
        }
    }
    report.architecture = architectures.join(", ");
    Some(report)
}

static IOC: LazyLock<Option<Regex>> = LazyLock::new(|| {
    Regex::new(r#"(?i)https?://[^\s<>"']+|\b(?:HKEY_(?:LOCAL_MACHINE|CURRENT_USER|CLASSES_ROOT|USERS|CURRENT_CONFIG)|HKLM|HKCU|HKCR|HKU|HKCC)\\[^"'<>|]+|\b(?:[0-9]{1,3}\.){3}[0-9]{1,3}\b"#).ok()
});

fn extract_iocs(bytes: &[u8]) -> Vec<String> {
    let Some(pattern) = IOC.as_ref() else {
        return Vec::new();
    };
    let mut found = Vec::new();
    for run in bytes
        .split(|&byte| !printable(byte))
        .filter(|run| run.len() >= 7)
    {
        // Every byte in a run is ASCII and the overlapping windows preserve boundary matches.
        if let Ok(text) = std::str::from_utf8(run) {
            for start in (0..text.len()).step_by(SCAN_WINDOW - MAX_IOC_BYTES) {
                scan_iocs(
                    &text[start..text.len().min(start + SCAN_WINDOW)],
                    pattern,
                    &mut found,
                );
                if found.len() == MAX_IOCS {
                    return found;
                }
            }
        }
    }

    // PE frequently stores long-lived strings as UTF-16LE. Read printable ASCII code
    // units at either alignment and reuse a bounded buffer without transcribing the file.
    let mut text = String::with_capacity(SCAN_WINDOW);
    for offset in 0..2 {
        for pair in bytes[offset..].as_chunks::<2>().0 {
            if pair[1] == 0 && printable(pair[0]) {
                text.push(char::from(pair[0]));
                if text.len() < SCAN_WINDOW {
                    continue;
                }
                scan_iocs(&text, pattern, &mut found);
                text.drain(..SCAN_WINDOW - MAX_IOC_BYTES);
            } else if !text.is_empty() {
                if text.len() >= 7 {
                    scan_iocs(&text, pattern, &mut found);
                }
                text.clear();
            }
            if found.len() == MAX_IOCS {
                return found;
            }
        }
        scan_iocs(&text, pattern, &mut found);
        text.clear();
    }
    found
}

fn printable(byte: u8) -> bool {
    byte.is_ascii_graphic() || byte == b' '
}

fn scan_iocs(text: &str, pattern: &Regex, found: &mut Vec<String>) {
    for candidate in pattern.find_iter(text) {
        if found.len() == MAX_IOCS {
            break;
        }
        let candidate = candidate
            .as_str()
            .trim_end_matches([' ', ',', ';', ')', '.']);
        if candidate.len() > MAX_IOC_BYTES {
            continue;
        }
        if candidate
            .get(..4)
            .is_some_and(|prefix| prefix.eq_ignore_ascii_case("http"))
        {
            if let Ok(mut url) = Url::parse(candidate) {
                let _ = url.set_username("");
                let _ = url.set_password(None);
                url.set_query(None);
                url.set_fragment(None);
                if let Some(Host::Ipv4(ip)) = url.host() {
                    push_unique(found, ip.to_string());
                }
                if found.len() < MAX_IOCS {
                    push_unique(found, url.to_string());
                }
            }
        } else if candidate.contains('\\') {
            push_unique(found, candidate.to_owned());
        } else if let Ok(ip) = candidate.parse::<Ipv4Addr>() {
            push_unique(found, ip.to_string());
        }
    }
}

#[cfg(test)]
mod tests;
