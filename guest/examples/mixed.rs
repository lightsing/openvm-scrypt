//! RFC 7914 §9, split around a runtime Dogecoin header. Both instructions
//! must feed one physical Salsa chip, even when interleaved in one segment.
#![forbid(unsafe_code)]
use openvm::io::{read_vec, reveal_bytes32};
use scrypt_intrinsic::{Half, salsa_assign, salsa_into, scrypt_1024_1_1};
use {openvm_verify_stark_guest as _, rdoge_openvm as _};
#[cfg(target_os = "zkvm")]
openvm::init!();

const B0: Half = [
    0x650bcef7, 0xa4722d3d, 0xabf58c10, 0xddff12e9, 0xdb167677, 0x0ea727bb, 0xaef30482, 0xad6f0f2d,
    0x488ff689, 0x7be8d111, 0x40d73bcc, 0x29fd9f0a, 0x84014f09, 0xf3749563, 0x31a1e59a, 0xd7bc1752,
];
const B1: Half = [
    0x44914989, 0x22bb1372, 0x4db5256c, 0xfb7063a8, 0x804398cd, 0xbb664637, 0xbfb5fc8f, 0xb054c240,
    0x517cd267, 0xfed54ace, 0x0bc929d8, 0x1b575a50, 0xad1c4d7f, 0xda3c526a, 0xbc670e77, 0x897eafea,
];
const Y0: Half = [
    0x9c851fa4, 0x99cc0866, 0xcbca813b, 0x05ef0c02, 0x81214b04, 0x7d33fda2, 0x631c7bfd, 0x292f6896,
    0x683139b4, 0xbce6c9e3, 0xb7c56bfe, 0xba966da0, 0x10cc24e4, 0x5c74912c, 0x3d67ad24, 0x818f61c7,
];
const Y1: Half = [
    0x75c9ed20, 0xa8813832, 0x4cf64005, 0x3ccd2d16, 0xfe7c0721, 0xe25f8d5f, 0x8f16a4b1, 0xb7783695,
    0x803d3b7d, 0xabe4603b, 0xe5960992, 0xb6534d9b, 0x58222a5d, 0xf5edd577, 0xf1b92c84, 0x25e4ef4e,
];

fn main() {
    let bytes = read_vec();
    let header: &[u8; 80] = bytes.as_slice().try_into().expect("one header");
    let mut y = [0; 16];
    salsa_into(&mut y, &B0, &B1);
    assert_eq!(y, Y0);
    let digest = scrypt_1024_1_1(header);
    salsa_assign(&mut y, &B1);
    assert_eq!(y, Y1);
    reveal_bytes32(digest);
}
