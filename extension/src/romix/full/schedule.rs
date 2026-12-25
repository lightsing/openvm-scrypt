//! This schedule is evaluated both on concrete bytes and on AIR expressions.
//! Compression states are little-endian words, digests and padding are big-endian.
use std::array::from_fn;

const IV: [u32; 8] = [
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
];

pub(super) trait Backend {
    type Byte: Clone;
    fn byte(b: u8) -> Self::Byte;
    fn compress(&mut self, state: [Self::Byte; 32], msg: [Self::Byte; 64]) -> [Self::Byte; 32];
    fn key_pad(&mut self, key: &[Self::Byte; 32], mask: u8) -> [Self::Byte; 32];
    fn romix(&mut self, x: [Self::Byte; 128]) -> [Self::Byte; 128];
}
fn digest<T: Clone>(state: &[T; 32]) -> [T; 32] {
    from_fn(|i| state[i ^ 3].clone())
}

fn padded<B: Backend>(full_blocks: usize, tail: &[B::Byte]) -> [B::Byte; 64] {
    assert!(tail.len() <= 55);
    let size = ((full_blocks * 64 + tail.len()) as u64 * 8).to_be_bytes();
    from_fn(|i| {
        if let Some(v) = tail.get(i) {
            v.clone()
        } else if i == tail.len() {
            B::byte(0x80)
        } else if i >= 56 {
            B::byte(size[i - 56])
        } else {
            B::byte(0)
        }
    })
}
pub(super) fn scrypt<B: Backend>(b: &mut B, header: [B::Byte; 80]) -> [B::Byte; 32] {
    let iv = IV.map(u32::to_le_bytes);
    let initial: [B::Byte; 32] = from_fn(|i| B::byte(iv.as_flattened()[i]));
    let prefix: [B::Byte; 64] = from_fn(|i| header[i].clone());
    let state = b.compress(initial.clone(), prefix.clone());
    let key = digest(&b.compress(state, padded::<B>(1, &header[64..])));
    let mut keyed = |mask| {
        let left = b.key_pad(&key, mask);
        let msg = from_fn(|i| {
            if i < 32 {
                left[i].clone()
            } else {
                B::byte(mask)
            }
        });
        b.compress(initial.clone(), msg)
    };
    let inner = keyed(0x36);
    let outer = keyed(0x5c);
    let salt = b.compress(inner.clone(), prefix);
    let finish = |b: &mut B, state: &[B::Byte; 32]| {
        digest(&b.compress(outer.clone(), padded::<B>(1, &digest(state))))
    };
    let initial_blocks: [[B::Byte; 32]; 4] = from_fn(|i| {
        let mut tail = header[64..].to_vec();
        tail.extend((i as u32 + 1).to_be_bytes().map(B::byte));
        let mac = b.compress(salt.clone(), padded::<B>(2, &tail));
        finish(b, &mac)
    });
    let mixed = b.romix(from_fn(|i| initial_blocks.as_flattened()[i].clone()));
    let mut salted = inner;
    for half in mixed.as_chunks::<64>().0 {
        salted = b.compress(salted, half.clone());
    }
    let mac = b.compress(salted, padded::<B>(3, &1u32.to_be_bytes().map(B::byte)));
    finish(b, &mac)
}

pub(super) struct Compression {
    pub prev: [u8; 32],
    pub msg: [u8; 64],
    pub out: [u8; 32],
}
#[derive(Default)]
pub(super) struct Witness {
    pub states: Vec<Compression>,
    pub keyed: Vec<[u8; 32]>,
    pub input: super::Block,
    pub mixed: super::Block,
}
impl Backend for Witness {
    type Byte = u8;
    fn byte(b: u8) -> u8 {
        b
    }
    fn compress(&mut self, prev: [u8; 32], msg: [u8; 64]) -> [u8; 32] {
        let mut words: [u32; 8] =
            from_fn(|i| u32::from_le_bytes(prev[4 * i..4 * i + 4].try_into().unwrap()));
        sha2::compress256(&mut words, &[msg.into()]);
        let out = from_fn(|i| words[i / 4].to_le_bytes()[i % 4]);
        self.states.push(Compression { prev, msg, out });
        out
    }
    fn key_pad(&mut self, key: &[u8; 32], mask: u8) -> [u8; 32] {
        let value = key.map(|x| x ^ mask);
        self.keyed.push(value);
        value
    }
    fn romix(&mut self, x: [u8; 128]) -> [u8; 128] {
        self.input = x.as_chunks::<4>().0.try_into().unwrap();
        self.mixed = super::super::trace::run::<false>(self.input, 0).0;
        *self.mixed.as_flattened().first_chunk().unwrap()
    }
}

pub(super) fn execute(header: [[u8; 4]; 20]) -> ([[u8; 4]; 8], Witness) {
    let mut w = Witness::default();
    let d = scrypt(&mut w, *header.as_flattened().first_chunk().unwrap());
    assert_eq!(w.states.len(), super::SHA_COUNT);
    assert_eq!(w.keyed.len(), 2);
    (d.as_chunks::<4>().0.try_into().unwrap(), w)
}
