//! RX trampoline cave for VEX instructions that need more than their slot.

use crate::elf::{ElfInfo, Segment};
use crate::translate::Translation;

const PT_LOAD: u32 = 1;
const PT_NOTE: u32 = 4;
const PAGE_SIZE: u64 = 4096;

fn align_page(value: u64) -> Result<u64, String> {
    value
        .checked_add(PAGE_SIZE - 1)
        .map(|v| v & !(PAGE_SIZE - 1))
        .ok_or_else(|| "overflow ao alinhar cave executável".to_string())
}

fn relative32(from_next: u64, target: u64) -> Result<[u8; 4], String> {
    let delta = target as i128 - from_next as i128;
    let delta = i32::try_from(delta).map_err(|_| "alvo do trampolim fora do alcance rel32")?;
    Ok(delta.to_le_bytes())
}

fn build_id_segment(data: &[u8], segments: &[Segment]) -> Option<usize> {
    segments.iter().find_map(|segment| {
        if segment.ptype != PT_NOTE {
            return None;
        }
        let start = usize::try_from(segment.offset).ok()?;
        let end = start.checked_add(16)?;
        let note = data.get(start..end)?;
        let namesz = u32::from_le_bytes(note[0..4].try_into().ok()?) as usize;
        let descsz = u32::from_le_bytes(note[4..8].try_into().ok()?);
        let ntype = u32::from_le_bytes(note[8..12].try_into().ok()?);
        (namesz == 4 && descsz == 20 && ntype == 3 && &note[12..16] == b"GNU\0")
            .then_some(segment.index)
    })
}

fn emit_movaps(dest: u8, src: u8) -> Vec<u8> {
    let rex_r = (dest >> 3) & 1;
    let rex_b = (src >> 3) & 1;
    let rex = 0x40 | (rex_r << 2) | rex_b;
    let mut bytes = Vec::with_capacity(4);
    if rex != 0x40 {
        bytes.push(rex);
    }
    bytes.extend_from_slice(&[0x0f, 0x28, 0xc0 | ((dest & 7) << 3) | (src & 7)]);
    bytes
}

pub fn apply(
    data: &mut Vec<u8>,
    elf: &ElfInfo,
    translations: &[Translation],
) -> Result<usize, String> {
    let trampolines = translations
        .iter()
        .filter(|plan| plan.trampoline.is_some())
        .collect::<Vec<_>>();
    if trampolines.is_empty() {
        return Ok(0);
    }
    let trampoline_count = trampolines.len();
    let phdr_index = build_id_segment(data, &elf.segments)
        .ok_or_else(|| "sem PT_NOTE com GNU build-id reaproveitável".to_string())?;
    if elf.e_phentsize < 56 {
        return Err("cabeçalho de segmentos ELF inválido".to_string());
    }
    let max_load_end = elf
        .segments
        .iter()
        .filter(|segment| segment.ptype == PT_LOAD)
        .try_fold(None, |max_end: Option<u64>, segment| {
            let end = segment
                .vaddr
                .checked_add(segment.memsz)
                .ok_or_else(|| "segmento PT_LOAD excede o espaço de endereços".to_string())?;
            Ok::<_, String>(Some(max_end.map_or(end, |current| current.max(end))))
        })?
        .ok_or_else(|| "sem segmento PT_LOAD para mapear a cave".to_string())?;
    let cave_va = align_page(max_load_end)?;
    let file_off = align_page(
        u64::try_from(data.len()).map_err(|_| "arquivo ELF grande demais".to_string())?,
    )?;
    let file_off_usize =
        usize::try_from(file_off).map_err(|_| "offset de cave não cabe no host".to_string())?;

    let mut code = Vec::new();
    let mut site_patches = Vec::with_capacity(trampolines.len());
    for translation in trampolines {
        let spec = translation
            .trampoline
            .as_ref()
            .ok_or_else(|| "plano sem dados de trampolim".to_string())?;
        let trampoline_va = cave_va
            .checked_add(code.len() as u64)
            .ok_or_else(|| "endereço de trampolim inválido".to_string())?;
        let mut body = Vec::new();
        if let Some(raw_body) = &spec.body {
            body.extend_from_slice(raw_body);
        } else {
            match (spec.dest, spec.src1) {
                (Some(dest), Some(src1)) => body.extend_from_slice(&emit_movaps(dest, src1)),
                (None, None) => {}
                _ => return Err("registradores de cópia incompletos no trampolim".to_string()),
            }
            let op_va = trampoline_va
                .checked_add(body.len() as u64)
                .ok_or_else(|| "endereço de operação no trampolim inválido".to_string())?;
            let mut op = spec.op_bytes.clone();
            if let (Some(target), Some(disp_off)) = (spec.rip_target, spec.rip_disp_offset) {
                let next_rip = op_va
                    .checked_add(op.len() as u64)
                    .ok_or_else(|| "endereço RIP do trampolim inválido".to_string())?;
                let displacement = relative32(next_rip, target)?;
                let slot = op
                    .get_mut(disp_off..disp_off + 4)
                    .ok_or_else(|| "deslocamento RIP fora da instrução do trampolim".to_string())?;
                slot.copy_from_slice(&displacement);
            }
            body.extend_from_slice(&op);
        }

        let jump_back_va = trampoline_va
            .checked_add(body.len() as u64)
            .ok_or_else(|| "endereço de retorno do trampolim inválido".to_string())?;
        let return_va = translation
            .addr
            .checked_add(translation.orig_len as u64)
            .ok_or_else(|| "endereço de retorno original inválido".to_string())?;
        body.push(0xe9);
        body.extend_from_slice(&relative32(
            jump_back_va
                .checked_add(5)
                .ok_or_else(|| "endereço rel32 inválido".to_string())?,
            return_va,
        )?);
        code.extend_from_slice(&body);

        let mut site = Vec::with_capacity(translation.orig_len);
        site.push(0xe9);
        site.extend_from_slice(&relative32(
            translation
                .addr
                .checked_add(5)
                .ok_or_else(|| "endereço de patch inválido".to_string())?,
            trampoline_va,
        )?);
        if translation.orig_len < site.len() {
            return Err("slot de instrução pequeno demais para rel32".to_string());
        }
        site.resize(translation.orig_len, 0x90);
        site_patches.push((translation.offset, site));
    }
    if code.is_empty() {
        return Err("cave RX sem código".to_string());
    }

    for (offset, patch) in site_patches {
        let end = offset
            .checked_add(patch.len())
            .ok_or_else(|| "offset de patch inválido".to_string())?;
        data.get_mut(offset..end)
            .ok_or_else(|| "site de trampoline fora do arquivo".to_string())?
            .copy_from_slice(&patch);
    }
    data.resize(file_off_usize, 0);
    let code_len =
        u64::try_from(code.len()).map_err(|_| "cave executável grande demais".to_string())?;
    data.extend_from_slice(&code);

    let phoff = usize::try_from(elf.e_phoff)
        .map_err(|_| "offset da tabela de segmentos não cabe no host".to_string())?;
    let phdr_offset = phoff
        .checked_add(
            phdr_index
                .checked_mul(elf.e_phentsize as usize)
                .ok_or_else(|| "índice do cabeçalho ELF inválido".to_string())?,
        )
        .ok_or_else(|| "offset do cabeçalho ELF inválido".to_string())?;
    let phdr_end = phdr_offset
        .checked_add(56)
        .ok_or_else(|| "cabeçalho ELF inválido".to_string())?;
    let phdr = data
        .get_mut(phdr_offset..phdr_end)
        .ok_or_else(|| "cabeçalho ELF truncado".to_string())?;
    phdr[0..4].copy_from_slice(&PT_LOAD.to_le_bytes());
    phdr[4..8].copy_from_slice(&5u32.to_le_bytes());
    phdr[8..16].copy_from_slice(&file_off.to_le_bytes());
    phdr[16..24].copy_from_slice(&cave_va.to_le_bytes());
    phdr[24..32].copy_from_slice(&cave_va.to_le_bytes());
    phdr[32..40].copy_from_slice(&code_len.to_le_bytes());
    phdr[40..48].copy_from_slice(&code_len.to_le_bytes());
    phdr[48..56].copy_from_slice(&PAGE_SIZE.to_le_bytes());
    Ok(trampoline_count)
}

#[cfg(test)]
mod tests {
    use super::{emit_movaps, relative32};

    #[test]
    fn emits_extended_xmm_register_copy() {
        assert_eq!(emit_movaps(9, 12), [0x45, 0x0f, 0x28, 0xcc]);
    }

    #[test]
    fn checks_relative_jump_range() {
        assert_eq!(relative32(0x1005, 0x1010).unwrap(), [0x0b, 0, 0, 0]);
        assert!(relative32(0, u64::MAX).is_err());
    }
}
