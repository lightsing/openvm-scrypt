//! Keep the sibling rdoge checkout's exact behavior outside the PoW digest.
use super::upstream::GuestCrypto;
use rdoge_interfaces::{Crypto, EcdsaSignature, PublicKey, ScryptScratch};

pub(super) struct Accelerated;
impl Crypto for Accelerated {
    fn sha256(&self, data: &[u8]) -> [u8; 32] {
        GuestCrypto.sha256(data)
    }
    fn sha256d(&self, data: &[u8]) -> [u8; 32] {
        GuestCrypto.sha256d(data)
    }
    fn sha256_compress(&self, state: &mut [u32; 8], block: &[u8; 64]) {
        GuestCrypto.sha256_compress(state, block)
    }
    fn ripemd160(&self, data: &[u8]) -> [u8; 20] {
        GuestCrypto.ripemd160(data)
    }
    fn sha1(&self, data: &[u8]) -> [u8; 20] {
        GuestCrypto.sha1(data)
    }
    fn hash160(&self, data: &[u8]) -> [u8; 20] {
        GuestCrypto.hash160(data)
    }
    fn ecdsa_verify(&self, hash: &[u8; 32], sig: &EcdsaSignature, key: &PublicKey) -> bool {
        GuestCrypto.ecdsa_verify(hash, sig, key)
    }
    fn scrypt_1024_1_1_256(&self, header: &[u8; 80], scratch: &mut ScryptScratch<'_>) -> [u8; 32] {
        super::pow::digest(header, scratch)
    }
}
