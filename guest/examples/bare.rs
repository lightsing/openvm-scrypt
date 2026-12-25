//! Minimal streaming boundary for the fixed Dogecoin instruction.
//! No software ROMix scratch buffer is needed in this guest.
#![forbid(unsafe_code)]
use openvm::io::{read_vec, reveal_bytes32};
use scrypt_intrinsic::scrypt_1024_1_1;
use {openvm_verify_stark_guest as _, rdoge_openvm as _};
#[cfg(target_os = "zkvm")]
openvm::init!();

fn main() {
    let bytes = read_vec();
    let header: &[u8; 80] = bytes.as_slice().try_into().expect("one header");
    reveal_bytes32(scrypt_1024_1_1(header));
}
