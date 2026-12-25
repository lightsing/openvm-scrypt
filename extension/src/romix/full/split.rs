//! Alternative ROMix layout for exactly the same SCRYPT opcode and guest ELF.
//! Two rows per BlockMix. Each proves one ordinary Salsa20/8(left XOR right).
//! The existing permutation bus carries the intermediate pair under a disjoint
//! step number. Only the first row reads the V table or records an entry.
use super::super::{HEIGHT, N, trace::run};
use super::{
    controller::packed,
    steps::{ScryptStepsAir, Step, StepsChip},
};
use crate::{AdapterFiller, F, air, mix};
use openvm_circuit::arch::VmCoreAir;
use openvm_circuit_primitives::{AlignedBorrow, utils::next_power_of_two_or_zero};
use openvm_stark_backend::{
    interaction::InteractionBuilder,
    p3_field::{Field, PrimeCharacteristicRing},
    p3_matrix::dense::RowMajorMatrix,
};
use std::{
    array::from_fn,
    borrow::{Borrow, BorrowMut},
};

#[repr(C)]
#[derive(AlignedBorrow)]
pub(super) struct Meta<T> {
    pub step: Step<T>,
    pub second: T,
    pub raw: [[[T; 4]; 32]; 2],
}
pub(super) type State<T> = air::Cols<T, 16, 16, 128>;
pub(super) const WIDTH: usize = Meta::<u8>::width() + State::<u8>::width();

pub(super) fn eval<AB: InteractionBuilder>(air: &ScryptStepsAir, b: &mut AB, row: &[AB::Var]) {
    let (meta, data) = row.split_at(Meta::<u8>::width());
    let h: &Meta<AB::Var> = meta.borrow();
    let m = &h.step;
    let c: &State<AB::Var> = data.borrow();
    let bitwise = air.core.bitwise;
    let range = air.core.range;
    let ctx = air::SalsaAir::<16, 16, 128> { bitwise, range }.eval(b, data, m.id);
    let active = c.active;
    // The three disjoint active cases are store, read and second.
    b.assert_bool(h.second);
    b.assert_bool(m.reading);
    b.assert_zero(h.second * (AB::Expr::ONE - active));
    let first = active - h.second;
    b.assert_zero(m.reading * (AB::Expr::ONE - first.clone()));
    let storing = first.clone() - m.reading;
    b.assert_zero(m.uses * (AB::Expr::ONE - storing.clone()));

    // Steps 0..=2048 are block boundaries. 2049..=4096 carry (Y0, B1).
    range.range_check(m.i, 10).eval(b, first.clone());
    range.range_check(m.i, 11).eval(b, h.second);
    let i = m.i + m.reading * AB::F::from_usize(N);
    let middle = i.clone() + AB::Expr::from_usize(HEIGHT + 1);
    let id: AB::Expr = m.id.into();
    let input = from_fn(|j| h.raw[0][j / 4][j % 4].into());
    let rhs = from_fn(|j| h.raw[1][j / 4][j % 4].into());
    for j in 0..128 {
        let x = h.raw[0][j / 4][j % 4];
        let v = h.raw[1][j / 4][j % 4];
        b.assert_zero(storing.clone() * v);
        bitwise
            .send_xor(x, v, c.input[j / 64][(j / 4) % 16][j % 4])
            .eval(b, first.clone());
    }
    air.table.add_key_with_lookups(
        b,
        [id.clone(), m.i.into()]
            .into_iter()
            .chain(packed(input.clone())),
        m.uses,
    );
    let high = (h.raw[0][16][1] - m.index_lo) * AB::F::from_u32(4).inverse();
    range.range_check(m.index_lo, 2).eval(b, m.reading);
    range.range_check(high, 6).eval(b, m.reading);
    let j = h.raw[0][16][0] + m.index_lo * AB::F::from_u32(256);
    air.table
        .lookup_key(b, [id.clone(), j].into_iter().chain(packed(rhs)), m.reading);

    let left = |j: usize| ctx.reads[0][j / 4][j % 4].clone();
    let right = |j: usize| ctx.reads[1][j / 4][j % 4].clone();
    let out = |j: usize| ctx.writes[j / 4][j % 4].clone();
    let pair = |a: &dyn Fn(usize) -> AB::Expr, d: &dyn Fn(usize) -> AB::Expr| {
        from_fn::<_, 128, _>(|j| if j < 64 { a(j) } else { d(j - 64) })
    };
    // X_i -> (Y0, B1) where B = X_i XOR V[j], with a zero V in pass one.
    air.chain.receive(
        b,
        [id.clone(), i.clone()].into_iter().chain(packed(input)),
        first.clone(),
    );
    air.chain.send(
        b,
        [id.clone(), middle.clone()]
            .into_iter()
            .chain(packed(pair(&out, &right))),
        first,
    );
    // (Y0, B1) -> X_{i+1} = (Y0, Salsa20/8(Y0 XOR B1)).
    air.chain.receive(
        b,
        [id.clone(), middle]
            .into_iter()
            .chain(packed(pair(&left, &right))),
        h.second,
    );
    air.chain.send(
        b,
        [id, i + AB::Expr::ONE]
            .into_iter()
            .chain(packed(pair(&left, &out))),
        h.second,
    );
}

pub(super) fn matrix(chip: &StepsChip) -> RowMajorMatrix<F> {
    let inputs = std::mem::take(&mut *chip.inputs.lock().unwrap());
    let height = next_power_of_two_or_zero(inputs.len() * 2 * HEIGHT);
    let mut data = F::zero_vec(WIDTH * height);
    let core = mix::Filler::<16, 16, 128> {
        adapter: AdapterFiller::new(29, chip.bitwise.clone()),
        bitwise: chip.bitwise.clone(),
        range: chip.range.clone(),
    };
    for (id, input) in inputs.into_iter().enumerate() {
        let (_, records) = run::<true>(input, id as u32);
        for (i, r) in records.iter().enumerate() {
            let offset = (id * HEIGHT + i) * 2 * WIDTH;
            let [x, v] = r.data;
            let mixed: mix::Words<32> = from_fn(|k| {
                from_fn(|j| {
                    chip.bitwise.request_xor(x[k][j] as u32, v[k][j] as u32);
                    x[k][j] ^ v[k][j]
                })
            });
            let next = records
                .get(i + 1)
                .map_or(&records[0].result, |r| &r.data[0]);
            for half in 0..2 {
                let pos = offset + half * WIDTH;
                let (header, inner) = data[pos..pos + WIDTH].split_at_mut(Meta::<u8>::width());
                let h: &mut Meta<F> = header.borrow_mut();
                h.step.id = F::from_usize(id);
                h.second = F::from_usize(half);
                let lo = if half == 0 {
                    h.raw = r.data.map(|block| block.map(|word| word.map(F::from_u8)));
                    h.step.reading = F::from_bool(i >= N);
                    h.step.uses = F::from_u32(r.reads);
                    h.step.i = F::from_usize(i % N);
                    chip.range.add_count((i % N) as u32, 10);
                    if i >= N {
                        let byte = u32::from(x[16][1]);
                        h.step.index_lo = F::from_u32(byte & 3);
                        chip.range.add_count(byte & 3, 2);
                        chip.range.add_count(byte >> 2, 6);
                    }
                    &mixed[..16]
                } else {
                    h.step.i = F::from_usize(i);
                    chip.range.add_count(i as u32, 11);
                    &next[..16]
                };
                let inputs = [lo.try_into().unwrap(), mixed[16..].try_into().unwrap()];
                core.fill(mix::Record { inputs }, inner.borrow_mut());
            }
        }
    }
    RowMajorMatrix::new(data, WIDTH)
}
