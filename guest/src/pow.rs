//! Only the fixed 80-byte Dogecoin PoW instance of RFC 7914.
use openvm_sha2::Sha256;
use rdoge_interfaces::ScryptScratch;
type Block = [u32; 32];

/// PBKDF2 has exactly one HMAC iteration per output block at both sites.
/// Reuse the inner and outer keyed SHA states. The 80-byte key must be hashed first.
pub fn digest(header: &[u8; 80], scratch: &mut ScryptScratch<'_>) -> [u8; 32] {
    let mut key = Sha256::new();
    key.update(header);
    let key = key.finalize();
    let pad = |byte: u8| {
        let mut block = [byte; 64];
        for (b, k) in block.iter_mut().zip(key) {
            *b ^= k;
        }
        let mut h = Sha256::new();
        h.update(&block);
        h
    };
    let inner = pad(0x36);
    let outer = pad(0x5c);
    let finish = |mut salted: Sha256, index: u32| {
        salted.update(&index.to_be_bytes());
        let mut out = outer.clone();
        out.update(&salted.finalize());
        out.finalize()
    };
    let mut initial = inner.clone();
    initial.update(header);
    let mut x = [0; 32];
    for (i, chunk) in x.chunks_exact_mut(8).enumerate() {
        let bytes = finish(initial.clone(), i as u32 + 1);
        for (word, b) in chunk.iter_mut().zip(bytes.as_chunks::<4>().0) {
            *word = u32::from_le_bytes(*b);
        }
    }
    romix(&mut x, scratch.words());
    let mut final_inner = inner;
    let bytes = x.map(u32::to_le_bytes);
    final_inner.update(bytes.as_flattened());
    finish(final_inner, 1)
}

#[cfg(feature = "blockmix")]
fn romix(x: &mut Block, scratch: &mut [u32; 32768]) {
    use scrypt_intrinsic::{mix_assign, mix_into};
    const ZERO: Block = [0; 32];
    let (v, _) = scratch.as_chunks_mut::<32>();
    // V[i] stores the state BEFORE step i. Write V[i+1] directly, and
    // keep X_1024 separate so every old entry remains available for reads.
    v[0] = *x;
    for i in 1..1024 {
        let (prev, next) = v.split_at_mut(i);
        mix_into(&mut next[0], &prev[i - 1], &ZERO);
    }
    mix_into(x, &v[1023], &ZERO);
    for _ in 0..1024 {
        let j = (x[16] & 1023) as usize;
        mix_assign(x, &v[j]);
    }
}

// The public rdoge scratch argument remains part of the interface. This
// configuration proves the table internally, without using the caller's words.
#[cfg(feature = "romix")]
fn romix(x: &mut Block, _: &mut [u32; 32768]) {
    scrypt_intrinsic::romix_1024(x);
}

// Control arm using the same RustCrypto Salsa20/8 implementation as rdoge.
#[cfg(not(any(feature = "blockmix", feature = "salsa", feature = "romix")))]
fn romix(x: &mut Block, scratch: &mut [u32; 32768]) {
    let (v, _) = scratch.as_chunks_mut::<32>();
    for entry in &mut *v {
        *entry = *x;
        block_mix(x);
    }
    for _ in 0..1024 {
        let j = (x[16] & 1023) as usize;
        for (a, b) in x.iter_mut().zip(&v[j]) {
            *a ^= b;
        }
        block_mix(x);
    }
}

#[cfg(not(any(feature = "blockmix", feature = "salsa", feature = "romix")))]
#[inline(never)]
fn block_mix(x: &mut Block) {
    use salsa20::{
        SalsaCore,
        cipher::{StreamCipherCore, typenum::U4},
    };
    let (halves, _) = x.as_chunks_mut::<16>();
    let mut state = halves[1];
    for half in halves {
        for (s, b) in state.iter_mut().zip(half.iter()) {
            *s ^= b;
        }
        let mut bytes = Default::default();
        SalsaCore::<U4>::from_raw_state(state).write_keystream_block(&mut bytes);
        for (s, b) in state.iter_mut().zip(bytes.as_chunks::<4>().0) {
            *s = u32::from_le_bytes(*b);
        }
        *half = state;
    }
}

#[cfg(all(feature = "salsa", feature = "blockmix"))]
compile_error!("choose exactly one precompile");

/// All Salsa kernels operate on pairs of 64-byte inputs. Only the four-round
/// implementation needs a temporary. Reuse it throughout ROMix so the guest
/// never clears scratch for each of the 4,096 invocations.
#[cfg(feature = "salsa")]
#[derive(Default)]
struct Salsa {
    #[cfg(feature = "perm4")]
    tmp: [u32; 16],
}

#[cfg(all(feature = "salsa", not(feature = "perm4")))]
impl Salsa {
    #[inline(always)]
    fn xor_into(&mut self, dst: &mut [u32; 16], a: &[u32; 16], b: &[u32; 16]) {
        scrypt_intrinsic::salsa_into(dst, a, b);
    }
    #[inline(always)]
    fn xor_assign(&mut self, a: &mut [u32; 16], b: &[u32; 16]) {
        scrypt_intrinsic::salsa_assign(a, b);
    }
}

#[cfg(feature = "perm4")]
impl Salsa {
    #[inline(always)]
    fn finish(&mut self, x: &mut [u32; 16]) {
        // The first four rounds omit feed-forward. The second invocation
        // adds back the original X, as required by Salsa20/8.
        const ZERO: [u32; 16] = [0; 16];
        scrypt_intrinsic::salsa4_add(&mut self.tmp, x, &ZERO);
        scrypt_intrinsic::salsa4_add_into_addend(x, &self.tmp);
    }

    #[inline(always)]
    fn xor_into(&mut self, dst: &mut [u32; 16], a: &[u32; 16], b: &[u32; 16]) {
        for ((out, x), y) in dst
            .as_chunks_mut::<8>()
            .0
            .iter_mut()
            .zip(a.as_chunks::<8>().0)
            .zip(b.as_chunks::<8>().0)
        {
            scrypt_intrinsic::xor256_into(out, x, y);
        }
        self.finish(dst);
    }

    #[inline(always)]
    fn xor_assign(&mut self, a: &mut [u32; 16], b: &[u32; 16]) {
        for (out, y) in a
            .as_chunks_mut::<8>()
            .0
            .iter_mut()
            .zip(b.as_chunks::<8>().0)
        {
            scrypt_intrinsic::xor256_assign(out, y);
        }
        self.finish(a);
    }
}

#[cfg(feature = "salsa")]
impl Salsa {
    #[inline(always)]
    fn next(&mut self, dst: &mut Block, prev: &Block) {
        let (src, _) = prev.as_chunks::<16>();
        let (d, _) = dst.as_chunks_mut::<16>();
        let [a, b] = d else { unreachable!() };
        self.xor_into(a, &src[0], &src[1]);
        self.xor_into(b, &src[1], a);
    }
}

#[cfg(all(feature = "salsa", not(feature = "blockmix")))]
fn romix(x: &mut Block, scratch: &mut [u32; 32768]) {
    let mut salsa = Salsa::default();
    let (v, _) = scratch.as_chunks_mut::<32>();
    v[0] = *x;
    for i in 1..1024 {
        let (prev, dst) = v.split_at_mut(i);
        salsa.next(&mut dst[0], &prev[i - 1]);
    }
    salsa.next(x, &v[1023]);
    for _ in 0..1024 {
        let j = (x[16] & 1023) as usize;
        #[cfg(feature = "wide")]
        for (a, b) in x
            .as_chunks_mut::<8>()
            .0
            .iter_mut()
            .zip(v[j].as_chunks::<8>().0)
        {
            scrypt_intrinsic::xor256_assign(a, b);
        }
        #[cfg(not(feature = "wide"))]
        for (a, b) in x.iter_mut().zip(&v[j]) {
            *a ^= b;
        }
        let [a, b] = x.as_chunks_mut::<16>().0 else {
            unreachable!()
        };
        salsa.xor_assign(a, b);
        salsa.xor_assign(b, a);
    }
}
