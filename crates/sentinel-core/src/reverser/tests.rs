use anyhow::Context;

use super::*;

fn pe_fixture() -> Vec<u8> {
    let mut bytes = vec![0; 0x600];
    bytes[..2].copy_from_slice(b"MZ");
    put32(&mut bytes, 0x3c, 0x80);
    bytes[0x80..0x84].copy_from_slice(b"PE\0\0");
    put16(&mut bytes, 0x84, 0x8664);
    put16(&mut bytes, 0x86, 1);
    put16(&mut bytes, 0x94, 0xf0);
    put16(&mut bytes, 0x96, 0x2022);
    let optional = 0x98;
    put16(&mut bytes, optional, 0x20b);
    put32(&mut bytes, optional + 16, 0x1000);
    put32(&mut bytes, optional + 20, 0x1000);
    put64(&mut bytes, optional + 24, 0x1_4000_0000);
    put32(&mut bytes, optional + 32, 0x1000);
    put32(&mut bytes, optional + 36, 0x200);
    put32(&mut bytes, optional + 56, 0x2000);
    put32(&mut bytes, optional + 60, 0x200);
    put32(&mut bytes, optional + 108, 16);
    put32(&mut bytes, optional + 120, 0x1000);
    put32(&mut bytes, optional + 124, 40);

    let section = 0x188;
    bytes[section..section + 4].copy_from_slice(b".upx");
    put32(&mut bytes, section + 8, 0x400);
    put32(&mut bytes, section + 12, 0x1000);
    put32(&mut bytes, section + 16, 0x400);
    put32(&mut bytes, section + 20, 0x200);
    // Read-only data section. There are no executable instructions in this fixture.
    put32(&mut bytes, section + 36, 0x4000_0040);

    put32(&mut bytes, 0x200, 0x1060);
    put32(&mut bytes, 0x20c, 0x1050);
    put32(&mut bytes, 0x210, 0x1080);
    bytes[0x250..0x25c].copy_from_slice(b"fixture.dll\0");
    put64(&mut bytes, 0x260, 0x10a0);
    put64(&mut bytes, 0x268, 0x10c0);
    put64(&mut bytes, 0x280, 0x10a0);
    put64(&mut bytes, 0x288, 0x10c0);
    bytes[0x2a2..0x2b1].copy_from_slice(b"VirtualAllocEx\0");
    bytes[0x2c2..0x2cf].copy_from_slice(b"CryptEncrypt\0");
    let url = b"https://test-user:private@example.test/path?secret=value";
    bytes[0x300..0x300 + url.len()].copy_from_slice(url);
    let registry = "HKCU\\Software\\Fixture";
    for (index, unit) in registry.encode_utf16().enumerate() {
        put16(&mut bytes, 0x400 + index * 2, unit);
    }
    bytes[0x500..0x50d].copy_from_slice(b"198.51.100.42");
    bytes
}

fn put16(bytes: &mut [u8], offset: usize, value: u16) {
    bytes[offset..offset + 2].copy_from_slice(&value.to_le_bytes());
}

fn put32(bytes: &mut [u8], offset: usize, value: u32) {
    bytes[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
}

fn put64(bytes: &mut [u8], offset: usize, value: u64) {
    bytes[offset..offset + 8].copy_from_slice(&value.to_le_bytes());
}

#[test]
fn detects_pe_import_capabilities_packing_and_static_iocs() -> anyhow::Result<()> {
    let bytes = pe_fixture();
    let report = reverse_engineer_bytes(&bytes).context("could not parse PE fixture")?;
    assert_eq!(
        (report.binary_format.as_str(), report.architecture.as_str()),
        ("PE", "x86-64")
    );
    assert_eq!(report.entry_point, 0x1000);
    assert_eq!(report.sections, [".upx"]);
    assert_eq!(
        report.suspicious_imports,
        ["VirtualAllocEx", "CryptEncrypt"]
    );
    for capability in [ProcessInjection, RansomwareEncryption, PackedSection] {
        assert!(report.detected_capabilities.contains(&capability));
    }
    for ioc in [
        "https://example.test/path",
        "HKCU\\Software\\Fixture",
        "198.51.100.42",
    ] {
        assert!(report.extracted_iocs.iter().any(|entry| entry == ioc));
    }
    assert!(!report
        .extracted_iocs
        .iter()
        .any(|ioc| ioc.contains("private") || ioc.contains("secret=")));
    let directory = tempfile::tempdir()?;
    let path = directory.path().join("fixture.dll");
    std::fs::write(&path, bytes)?;
    let inspection = crate::inspect_file(&path)?;
    assert!(inspection.reverse_engineering.is_some());
    assert!(inspection.risk_score >= 60);
    Ok(())
}

#[test]
fn recognizes_header_only_elf_and_macho_without_inventing_capabilities() {
    let mut elf = [0; 64];
    elf[..7].copy_from_slice(b"\x7fELF\x02\x01\x01");
    put16(&mut elf, 16, 2);
    put16(&mut elf, 18, 62);
    put32(&mut elf, 20, 1);
    put64(&mut elf, 24, 0x401000);
    put16(&mut elf, 52, 64);
    let elf = reverse_engineer_bytes(&elf).expect("valid minimal ELF");
    assert_eq!(
        (elf.binary_format.as_str(), elf.entry_point),
        ("ELF", 0x401000)
    );
    assert!(elf.detected_capabilities.is_empty());

    let mut mach = [0; 32];
    put32(&mut mach, 0, 0xfeedfacf);
    put32(&mut mach, 4, 0x0100_000c);
    put32(&mut mach, 12, 6);
    let mach = reverse_engineer_bytes(&mach).expect("valid minimal Mach-O dylib");
    assert_eq!(
        (mach.binary_format.as_str(), mach.architecture.as_str()),
        ("Mach-O", "AArch64")
    );
    assert!(mach.detected_capabilities.is_empty());
}

#[test]
fn ignores_nonbinary_text_and_truncated_headers() {
    for text in [
        b"VirtualAllocEx CryptEncrypt .upx".as_slice(),
        b"MZ\0\0",
        b"\x7fELF\0\0\0",
    ] {
        assert!(reverse_engineer_bytes(text).is_none());
    }
    let mut truncated = pe_fixture();
    truncated.truncate(0x130);
    assert!(reverse_engineer_bytes(&truncated).is_none());
}
