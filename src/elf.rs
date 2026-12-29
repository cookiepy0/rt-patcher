//! Leitura do ELF: seções, segmentos e a nota `.note.gnu.property`.

use crate::util::*;

pub const GNU_PROPERTY_X86_ISA_1_NEEDED: u32 = 0xC000_8002;
pub const EM_X86_64: u16 = 62;

#[derive(Clone, Default, Debug)]
pub struct Section {
    pub name: String,
    pub stype: u32,
    pub addr: u64,
    pub offset: u64,
    pub size: u64,
    pub flags: u64,
}

#[derive(Clone, Default, Debug)]
pub struct Segment {
    pub index: usize,
    pub ptype: u32,
    pub flags: u32,
    pub offset: u64,
    pub vaddr: u64,
    pub filesz: u64,
    pub memsz: u64,
    pub align: u64,
}

#[derive(Clone, Default, Debug)]
pub struct Prop {
    pub ptype: u32,
    pub datasz: u32,
    pub data_offset: usize,
    pub value: Option<u32>,
}

#[derive(Clone, Default, Debug)]
pub struct ElfInfo {
    pub e_phoff: u64,
    pub e_phentsize: u16,
    pub sections: Vec<Section>,
    pub segments: Vec<Segment>,
    pub isa_needed: Option<Prop>,
}

impl ElfInfo {
    pub fn isa_needed_mask(&self) -> Option<u32> {
        self.isa_needed.as_ref().and_then(|p| p.value)
    }

    pub fn isa_needed_level(&self) -> Option<u8> {
        self.isa_needed_mask().map(mask_to_level)
    }

    pub fn vaddr_to_offset(&self, addr: u64) -> Option<usize> {
        for s in &self.sections {
            if s.addr != 0 && (s.flags & 0x4) != 0 && s.addr <= addr && addr < s.addr + s.size {
                return Some((s.offset + (addr - s.addr)) as usize);
            }
        }
        None
    }

    pub fn offset_to_vaddr(&self, off: u64) -> Option<u64> {
        for s in &self.sections {
            if s.addr != 0 && s.offset <= off && off < s.offset + s.size {
                return Some(s.addr + (off - s.offset));
            }
        }
        None
    }
}

fn parse_notes(data: &[u8], start: usize, end: usize, props: &mut Vec<Prop>) {
    let mut pos = start;
    while pos + 12 <= end {
        let namesz = rd32(data, pos).unwrap_or(0) as usize;
        let descsz = rd32(data, pos + 4).unwrap_or(0) as usize;
        let ntype = rd32(data, pos + 8).unwrap_or(0);
        let desc_start = pos + 12 + align(namesz, 4);
        let desc_end = desc_start + descsz;
        if desc_end > end || namesz == 0 {
            break;
        }
        let name = &data[pos + 12..pos + 12 + namesz];
        let name = name
            .iter()
            .copied()
            .take_while(|b| *b != 0)
            .collect::<Vec<u8>>();
        if ntype == 5 && name == b"GNU" {
            let mut p = desc_start;
            while p + 8 <= desc_end {
                let pr_type = rd32(data, p).unwrap_or(0);
                let pr_datasz = rd32(data, p + 4).unwrap_or(0) as usize;
                let data_off = p + 8;
                let mut value = None;
                if pr_datasz >= 4 && data_off + 4 <= data.len() {
                    value = rd32(data, data_off);
                }
                props.push(Prop {
                    ptype: pr_type,
                    datasz: pr_datasz as u32,
                    data_offset: data_off,
                    value,
                });
                p = data_off + align(pr_datasz, 8);
            }
        }
        pos = desc_start + align(descsz, 8);
    }
}

pub fn parse_elf(data: &[u8], path: &str) -> Result<ElfInfo, String> {
    if data.len() < 64 || &data[..4] != b"\x7fELF" {
        return Err(format!("não é um binário ELF: {path}"));
    }
    if data[4] != 2 {
        return Err(format!(
            "apenas ELF 64 bits é suportado (classe={}): {path}",
            data[4]
        ));
    }
    if data[5] != 1 {
        return Err(format!("apenas ELF little-endian é suportado: {path}"));
    }
    let machine = rd16(data, 18).unwrap_or(0);
    if machine != EM_X86_64 {
        return Err(format!(
            "arquitetura não é x86-64 (e_machine={machine}); nada a patchear: {path}"
        ));
    }
    let e_phoff = rd64(data, 32).unwrap_or(0);
    let e_shoff = rd64(data, 40).unwrap_or(0);
    let e_phentsize = rd16(data, 54).unwrap_or(0);
    let e_phnum = rd16(data, 56).unwrap_or(0);
    let e_shentsize = rd16(data, 58).unwrap_or(0);
    let e_shnum = rd16(data, 60).unwrap_or(0);
    let e_shstrndx = rd16(data, 62).unwrap_or(0);

    let mut segments: Vec<Segment> = Vec::new();
    if e_phoff != 0 && e_phnum != 0 && e_phentsize >= 56 {
        for i in 0..e_phnum as usize {
            let off = e_phoff as usize + i * e_phentsize as usize;
            if off + 56 > data.len() {
                break;
            }
            segments.push(Segment {
                index: i,
                ptype: rd32(data, off).unwrap_or(0),
                flags: rd32(data, off + 4).unwrap_or(0),
                offset: rd64(data, off + 8).unwrap_or(0),
                vaddr: rd64(data, off + 16).unwrap_or(0),
                filesz: rd64(data, off + 32).unwrap_or(0),
                memsz: rd64(data, off + 40).unwrap_or(0),
                align: rd64(data, off + 48).unwrap_or(0),
            });
        }
    }

    let mut props: Vec<Prop> = Vec::new();
    let mut sections: Vec<Section> = Vec::new();
    let mut note_sections: Vec<(usize, usize)> = Vec::new();

    let section_header = |i: usize| -> Option<(u64, u64, u32, u64, u64)> {
        let off = e_shoff as usize + i * e_shentsize as usize;
        if e_shentsize < 64 || off + 64 > data.len() {
            return None;
        }
        Some((
            rd64(data, off + 24)?,
            rd64(data, off + 32)?,
            rd32(data, off + 4)?,
            rd64(data, off + 16)?,
            rd64(data, off + 8)?,
        ))
    };

    if e_shoff != 0 && e_shnum != 0 && e_shstrndx < e_shnum {
        if let Some((str_off, str_size, _, _, _)) = section_header(e_shstrndx as usize) {
            let strtab = data
                .get(str_off as usize..(str_off + str_size) as usize)
                .unwrap_or(&[]);
            for i in 0..e_shnum as usize {
                let name_off = rd32(data, e_shoff as usize + i * e_shentsize as usize)
                    .unwrap_or(0) as usize;
                let sname = if name_off < strtab.len() {
                    let end = strtab[name_off..]
                        .iter()
                        .position(|b| *b == 0)
                        .map(|p| p + name_off)
                        .unwrap_or(strtab.len());
                    String::from_utf8_lossy(&strtab[name_off..end]).to_string()
                } else {
                    String::new()
                };
                if let Some((s_off, s_size, s_type, s_addr, s_flags)) = section_header(i) {
                    sections.push(Section {
                        name: sname.clone(),
                        stype: s_type,
                        addr: s_addr,
                        offset: s_off,
                        size: s_size,
                        flags: s_flags,
                    });
                    if sname == ".note.gnu.property" {
                        note_sections.push((s_off as usize, (s_off + s_size) as usize));
                    }
                }
            }
        }
    }
    if !note_sections.is_empty() {
        for (s, e) in note_sections {
            parse_notes(data, s, e, &mut props);
        }
    } else if e_phoff != 0 && e_phnum != 0 {
        for seg in &segments {
            if seg.ptype == 4 {
                parse_notes(
                    data,
                    seg.offset as usize,
                    (seg.offset + seg.filesz) as usize,
                    &mut props,
                );
            }
        }
    }

    let isa_needed = props
        .iter()
        .find(|p| p.ptype == GNU_PROPERTY_X86_ISA_1_NEEDED && p.value.is_some())
        .cloned();

    Ok(ElfInfo {
        e_phoff,
        e_phentsize,
        sections,
        segments,
        isa_needed,
    })
}
