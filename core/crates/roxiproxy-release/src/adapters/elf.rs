/// Conservative ELF64 little-endian x86-64 executable/PIE header and program-table check.
/// This is not a substitute for executing a trusted build on the target distribution.
pub fn is_linux_x86_64_executable(bytes: &[u8]) -> bool {
    if bytes.len() < 64
        || &bytes[..4] != b"\x7fELF"
        || bytes[4..7] != [2, 1, 1]
        || !matches!(bytes[7], 0 | 3)
    {
        return false;
    }
    let u16_at = |i| u16::from_le_bytes(bytes[i..i + 2].try_into().unwrap());
    let u32_at = |i| u32::from_le_bytes(bytes[i..i + 4].try_into().unwrap());
    let u64_at = |i| u64::from_le_bytes(bytes[i..i + 8].try_into().unwrap());
    if !matches!(u16_at(16), 2 | 3)
        || u16_at(18) != 62
        || u32_at(20) != 1
        || u16_at(52) != 64
        || u16_at(54) != 56
        || u16_at(56) == 0
        || u16_at(56) == 65535
    {
        return false;
    }
    let entry = u64_at(24);
    let Ok(start) = usize::try_from(u64_at(32)) else {
        return false;
    };
    let Some(end) = start.checked_add(56 * usize::from(u16_at(56))) else {
        return false;
    };
    if start < 64 || end > bytes.len() || entry == 0 {
        return false;
    }
    // Require a file-backed executable PT_LOAD containing the declared entry point.
    bytes[start..end].as_chunks::<56>().0.iter().any(|p| {
        let u32p = |i| u32::from_le_bytes(p[i..i + 4].try_into().unwrap());
        let u64p = |i| u64::from_le_bytes(p[i..i + 8].try_into().unwrap());
        let offset = u64p(8);
        let vaddr = u64p(16);
        let filesz = u64p(32);
        u32p(0) == 1
            && u32p(4) & 1 != 0
            && filesz > 0
            && filesz <= u64p(40)
            && offset
                .checked_add(filesz)
                .is_some_and(|e| e <= bytes.len() as u64)
            && entry.checked_sub(vaddr).is_some_and(|d| d < filesz)
    })
}
