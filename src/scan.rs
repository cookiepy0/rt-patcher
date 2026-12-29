//! Scan de instruções com o `objdump`.

use std::collections::BTreeMap;
use std::process::Command;

#[derive(Clone, Debug)]
pub struct Insn {
    pub addr: u64,
    pub mnemonic: String,
    pub operands: String,
    pub text: String,
}

#[derive(Clone, Debug, Default)]
pub struct Unsupported {
    pub need: u8,
    pub count: usize,
    pub example: String,
}

#[derive(Clone, Debug, Default)]
pub struct Scan {
    pub scanned: bool,
    pub unsupported: BTreeMap<String, Unsupported>,
    pub total: usize,
    pub reason: String,
}

const V2_MNEMONICS: &[&str] = &[
    "popcnt", "crc32", "pcmpeqq", "packusdw", "pmuldq", "ptest", "pmovsxbw",
    "pmovsxbd", "pmovsxbq", "pmovsxwd", "pmovsxwq", "pmovsxdq", "pmovzxbw",
    "pmovzxbd", "pmovzxbq", "pmovzxwd", "pmovzxwq", "pmovzxdq", "pinsrb",
    "pinsrd", "pinsrq", "pextrb", "pextrd", "pextrq", "extractps", "insertps",
    "roundps", "roundpd", "roundss", "roundsd", "blendps", "blendpd",
    "blendvps", "blendvpd", "pblendw", "pblendvb", "dpps", "dppd", "mpsadbw",
    "phminposuw", "pcmpestri", "pcmpestrm", "pcmpistri", "pcmpistrm",
    "pcmpgtq", "movntdqa",
];

const V3_MNEMONICS: &[&str] = &[
    "lzcnt", "movbe", "tzcnt", "bextr", "blsi", "blsr", "blsmsk", "bzhi",
    "mulx", "pdep", "pext", "rorx", "sarx", "shlx", "shrx", "andn",
    "vcvtph2ps", "vcvtps2ph",
];

const EXTRA_ABOVE_BASELINE: &[&str] = &[
    "aesenc", "aesdec", "aesenclast", "aesdeclast", "aesimc", "aeskeygenassist",
    "pclmulqdq", "vpclmulqdq", "adcx", "adox", "rdpid", "rdrand", "rdseed",
    "sha1rnds4", "sha1nexte", "sha1msg1", "sha1msg2", "sha256rnds2",
    "sha256msg1", "sha256msg2",
];

const AVX_PREFIXES: &[&str] = &[
    "vmov", "vadd", "vsub", "vmul", "vdiv", "vsqrt", "vcvt", "vperm",
    "vinsert", "vextract", "vbroadcast", "vshuffle", "vblend", "vround",
    "vdpps", "vdppd", "vmpsadbw", "vptest", "vpmovsx", "vpmovzx", "vpinsr",
    "vpextr", "vexpand", "vcompress", "vgather", "vfmadd", "vfmsub",
    "vfnmadd", "vfnmsub", "vrcp", "vrsq", "vxor", "vand", "vor", "vpcmpeq",
    "vpackus", "vpmuldq", "vpermil", "vpblend", "vzeroall", "vzeroupper",
];

const VEX_EXEMPT: &[&str] = &[
    "verr", "verw", "vmcall", "vmlaunch", "vmresume", "vmxoff", "vmxon",
    "vmmcall",
];

fn has_k_mask(operands: &str) -> bool {
    let bytes = operands.as_bytes();
    for i in 0..bytes.len() {
        if bytes[i] == b'%' && bytes.get(i + 1) == Some(&b'k') {
            if let Some(c) = bytes.get(i + 2) {
                if c.is_ascii_digit() {
                    return true;
                }
            }
        }
    }
    false
}

pub fn required_level(mnemonic: &str, operands: &str) -> u8 {
    if operands.contains("%zmm") || has_k_mask(operands) {
        return 4;
    }
    if V3_MNEMONICS.contains(&mnemonic) {
        return 3;
    }
    if AVX_PREFIXES.iter().any(|p| mnemonic.starts_with(p)) || operands.contains("%ymm") {
        return 3;
    }
    if V2_MNEMONICS.contains(&mnemonic) || EXTRA_ABOVE_BASELINE.contains(&mnemonic) {
        return 2;
    }
    if mnemonic.starts_with('v') && !VEX_EXEMPT.contains(&mnemonic) {
        return 3;
    }
    1
}

/// Quebra uma linha do objdump: "  401000:\tvmovsd %xmm0,%xmm1\t# ..."
fn parse_line(line: &str) -> Option<Insn> {
    let trimmed = line.trim_start();
    let (addr_text, rest) = trimmed.split_once(':')?;
    let addr = u64::from_str_radix(addr_text.trim(), 16).ok()?;
    let rest = rest.trim();
    let (mnemonic, operands) = match rest.split_once(char::is_whitespace) {
        Some((m, o)) => (m.trim(), o.trim()),
        None => (rest, ""),
    };
    if mnemonic.is_empty() {
        return None;
    }
    Some(Insn {
        addr,
        mnemonic: mnemonic.to_string(),
        operands: operands.to_string(),
        text: line.trim().to_string(),
    })
}

pub fn objdump_insns(path: &str) -> Option<Vec<Insn>> {
    let output = Command::new("objdump")
        .args(["-d", "--no-show-raw-insn", path])
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    let text = String::from_utf8_lossy(&output.stdout);
    let mut insns = Vec::new();
    for line in text.lines() {
        if let Some(insn) = parse_line(line) {
            insns.push(insn);
        }
    }
    Some(insns)
}

pub fn scan_instructions(path: &str, host_level: u8) -> Scan {
    let insns = match objdump_insns(path) {
        Some(v) => v,
        None => {
            return Scan {
                scanned: false,
                unsupported: BTreeMap::new(),
                total: 0,
                reason: "objdump não encontrado ou falhou".to_string(),
            }
        }
    };
    let mut unsupported: BTreeMap<String, Unsupported> = BTreeMap::new();
    for insn in &insns {
        let need = required_level(&insn.mnemonic, &insn.operands);
        if need > host_level {
            let entry = unsupported
                .entry(insn.mnemonic.clone())
                .or_insert_with(|| Unsupported {
                    need,
                    count: 0,
                    example: insn.text.clone(),
                });
            entry.count += 1;
        }
    }
    Scan {
        scanned: true,
        unsupported,
        total: insns.len(),
        reason: String::new(),
    }
}
