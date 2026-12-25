//! Safe fixed-size call boundary for the experimental OpenVM opcode.
#![no_std]
pub type Block = [u32; 32];

/// Write BlockMix(left XOR right) for r=1. One call performs two Salsa20/8 cores.
#[cfg(target_os = "zkvm")]
#[inline(always)]
pub fn mix_into(dst: &mut Block, left: &Block, right: &Block) {
    // The adapter reads both inputs in full before writing the result.
    // The arguments ensure word alignment, size and lifetime. This instruction
    // consumes three pointers and does not overwrite the rd register.
    openvm_custom_insn::custom_insn_r!(
        opcode = 0x5b, funct3 = 0, funct7 = 1,
        rd = In dst.as_mut_ptr(), rs1 = In left.as_ptr(), rs2 = In right.as_ptr()
    );
}

/// The destination may alias the left input. This form avoids a guest memcpy.
#[cfg(target_os = "zkvm")]
#[inline(always)]
pub fn mix_assign(x: &mut Block, right: &Block) {
    let ptr = x.as_mut_ptr();
    openvm_custom_insn::custom_insn_r!(
        opcode = 0x5b, funct3 = 0, funct7 = 1,
        rd = In ptr, rs1 = In ptr, rs2 = In right.as_ptr()
    );
}

pub type Half = [u32; 16];

/// The narrower alternative processes one pair of 64-byte operands.
#[cfg(target_os = "zkvm")]
#[inline(always)]
pub fn salsa_into(dst: &mut Half, left: &Half, right: &Half) {
    openvm_custom_insn::custom_insn_r!(
        opcode = 0x5b, funct3 = 0, funct7 = 2,
        rd = In dst.as_mut_ptr(), rs1 = In left.as_ptr(), rs2 = In right.as_ptr()
    );
}

#[cfg(target_os = "zkvm")]
#[inline(always)]
pub fn salsa_assign(left: &mut Half, right: &Half) {
    let ptr = left.as_mut_ptr();
    openvm_custom_insn::custom_insn_r!(
        opcode = 0x5b, funct3 = 0, funct7 = 2,
        rd = In ptr, rs1 = In ptr, rs2 = In right.as_ptr()
    );
}

/// Optional comparison using OpenVM's existing 256-bit bitwise instructions.
/// Each pointer refers to eight aligned words. Reads precede the write.
#[cfg(all(target_os = "zkvm", feature = "wide-xor"))]
#[inline(always)]
pub fn xor256_assign(left: &mut [u32; 8], right: &[u32; 8]) {
    use openvm_bigint_guest::{INT256_FUNCT3, Int256Funct7, OPCODE};
    let ptr = left.as_mut_ptr();
    openvm_custom_insn::custom_insn_r!(
        opcode = OPCODE, funct3 = INT256_FUNCT3, funct7 = Int256Funct7::Xor as u8,
        rd = In ptr, rs1 = In ptr, rs2 = In right.as_ptr()
    );
}

/// Apply a four-round Salsa permutation followed by 16 independent
/// wrapping u32 additions. Use a zero addend for intermediate invocations.
#[cfg(target_os = "zkvm")]
#[inline(always)]
pub fn salsa4_add(dst: &mut Half, state: &Half, addend: &Half) {
    openvm_custom_insn::custom_insn_r!(
        opcode = 0x5b, funct3 = 0, funct7 = 3,
        rd = In dst.as_mut_ptr(), rs1 = In state.as_ptr(), rs2 = In addend.as_ptr()
    );
}

#[cfg(all(target_os = "zkvm", feature = "wide-xor"))]
#[inline(always)]
pub fn xor256_into(dst: &mut [u32; 8], left: &[u32; 8], right: &[u32; 8]) {
    use openvm_bigint_guest::{INT256_FUNCT3, Int256Funct7, OPCODE};
    openvm_custom_insn::custom_insn_r!(
        opcode = OPCODE, funct3 = INT256_FUNCT3, funct7 = Int256Funct7::Xor as u8,
        rd = In dst.as_mut_ptr(), rs1 = In left.as_ptr(), rs2 = In right.as_ptr()
    );
}

/// In-place version with rd == rs2.
#[cfg(target_os = "zkvm")]
#[inline(always)]
pub fn salsa4_add_into_addend(addend: &mut Half, state: &Half) {
    let ptr = addend.as_mut_ptr();
    openvm_custom_insn::custom_insn_r!(
        opcode = 0x5b, funct3 = 0, funct7 = 3,
        rd = In ptr, rs1 = In state.as_ptr(), rs2 = In ptr
    );
}

/// Fixed N=1024, r=1 ROMix. The heap adapter reads one full 128-byte
/// input before writing the output, so the same pointer is valid for both.
#[cfg(target_os = "zkvm")]
#[inline(always)]
pub fn romix_1024(x: &mut Block) {
    let ptr = x.as_mut_ptr();
    openvm_custom_insn::custom_insn_r!(
        opcode = 0x5b, funct3 = 0, funct7 = 4,
        rd = In ptr, rs1 = In ptr, rs2 = Const "x0"
    );
}

/// Fixed 80-byte proof-of-work header to 32 digest bytes, using a single
/// instruction. Copy into aligned words, even if the original header is packed.
#[cfg(target_os = "zkvm")]
#[inline(always)]
pub fn scrypt_1024_1_1(header: &[u8; 80]) -> [u8; 32] {
    let input: [u32; 20] =
        core::array::from_fn(|i| u32::from_le_bytes(header[4 * i..4 * i + 4].try_into().unwrap()));
    let mut out = [0u32; 8];
    openvm_custom_insn::custom_insn_r!(
        opcode = 0x5b, funct3 = 0, funct7 = 5,
        rd = In out.as_mut_ptr(), rs1 = In input.as_ptr(), rs2 = Const "x0"
    );
    out.map(u32::to_le_bytes).as_flattened().try_into().unwrap()
}
