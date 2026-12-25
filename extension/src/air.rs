//! Each adapter row constrains a fixed Salsa schedule and its feed-forward.
//! All working words use four little-endian bytes. Carry checks never pack
//! an entire u32 into one BabyBear field element.
use crate::{
    mix::{QUARTERS, ROT},
    opcode,
};
use openvm_circuit::arch::{
    AdapterAirContext, MinimalInstruction, VecHeapAdapterInterface, VmCoreAir,
};
use openvm_circuit_primitives::{
    AlignedBorrow, ColumnsAir, bitwise_op_lookup::BitwiseOperationLookupBus,
    var_range::VariableRangeCheckerBus,
};
use openvm_stark_backend::{
    BaseAirWithPublicValues,
    interaction::InteractionBuilder,
    p3_air::BaseAir,
    p3_field::{Field, PrimeCharacteristicRing},
};
use std::{array::from_fn, borrow::Borrow};

type Word<T> = [T; 4];
type Port<T, const N: usize> = VecHeapAdapterInterface<T, 2, N, N, 4, 4>;

#[repr(C)]
pub(crate) struct Step<T> {
    pub rot: Word<T>,
    pub low: [T; 2],
    pub out: Word<T>,
}

#[repr(C)]
#[derive(AlignedBorrow)]
pub(crate) struct Cols<T, const N: usize, const M: usize, const S: usize> {
    pub active: T,
    pub input: [[Word<T>; N]; 2],
    pub pre: [Word<T>; M],
    pub steps: [Step<T>; S],
    pub out: [Word<T>; N],
}

#[derive(Clone, Copy)]
pub struct SalsaAir<const N: usize, const M: usize, const S: usize> {
    pub(crate) bitwise: BitwiseOperationLookupBus,
    pub(crate) range: VariableRangeCheckerBus,
}

impl<const N: usize, const M: usize, const S: usize> ColumnsAir for SalsaAir<N, M, S> {}
impl<F: Field, const N: usize, const M: usize, const S: usize> BaseAir<F> for SalsaAir<N, M, S> {
    fn width(&self) -> usize {
        Cols::<u8, N, M, S>::width()
    }
}
impl<F: Field, const N: usize, const M: usize, const S: usize> BaseAirWithPublicValues<F>
    for SalsaAir<N, M, S>
{
}

fn halves<AB: InteractionBuilder>(w: Word<AB::Var>) -> [AB::Expr; 2] {
    from_fn(|h| w[2 * h] + w[2 * h + 1] * AB::F::from_u32(256))
}

/// With bounded halves the only solutions to c(c-1)=0 implement the
/// unique low carry and high overflow of wrapping addition, respectively.
fn add<AB: InteractionBuilder>(b: &mut AB, x: Word<AB::Var>, y: Word<AB::Var>, z: [AB::Expr; 2]) {
    let x = halves::<AB>(x);
    let y = halves::<AB>(y);
    let inv = AB::F::from_u32(65536).inverse();
    let mut carry = AB::Expr::ZERO;
    for ((a, d), s) in x.into_iter().zip(y).zip(z) {
        carry = (a + d + carry - s) * inv;
        b.assert_bool(carry.clone());
    }
}
impl<const N: usize, const M: usize, const S: usize> SalsaAir<N, M, S> {
    fn xor<AB: InteractionBuilder>(
        &self,
        b: &mut AB,
        flag: AB::Var,
        x: Word<AB::Var>,
        y: Word<AB::Var>,
        z: Word<AB::Var>,
    ) {
        for j in 0..4 {
            self.bitwise.send_xor(x[j], y[j], z[j]).eval(b, flag);
        }
    }
    /// Recover the two 16-bit halves before rotation. Split only the two
    /// bytes straddling half-word boundaries. Both parts are range-checked.
    fn unrotate<AB: InteractionBuilder>(
        &self,
        b: &mut AB,
        flag: AB::Var,
        step: &Step<AB::Var>,
        k: u32,
    ) -> [AB::Expr; 2] {
        let n = (k % 8) as usize;
        let offset = k as usize / 8;
        let scale = AB::F::from_usize(1 << n).inverse();
        from_fn(|h| {
            let pos = offset + 2 * h;
            let lo = step.low[h];
            let hi = (step.rot[pos % 4] - lo) * scale;
            self.range.range_check(lo, n).eval(b, flag);
            self.range.range_check(hi.clone(), 8 - n).eval(b, flag);
            hi + step.rot[(pos + 1) % 4] * AB::F::from_usize(1 << (8 - n))
                + step.low[1 - h] * AB::F::from_usize(1 << (16 - n))
        })
    }
}

impl<AB: InteractionBuilder, const N: usize, const M: usize, const S: usize>
    VmCoreAir<AB, Port<AB::Expr, N>> for SalsaAir<N, M, S>
{
    fn start_offset(&self) -> usize {
        opcode(S)
    }
    fn eval(
        &self,
        b: &mut AB,
        local: &[AB::Var],
        _pc: AB::Var,
    ) -> AdapterAirContext<AB::Expr, Port<AB::Expr, N>> {
        assert!(matches!(
            (N, M, S),
            (32, 64, 256) | (16, 16, 128) | (16, 0, 64)
        ));
        let c: &Cols<AB::Var, N, M, S> = local.borrow();
        let flag = c.active;
        b.assert_bool(flag);
        for i in 0..N {
            if S == 64 {
                // P4 never uses an input XOR, so explicitly check both byte vectors.
                for operand in &c.input {
                    for h in [0, 2] {
                        self.bitwise
                            .send_range(operand[i][h], operand[i][h + 1])
                            .eval(b, flag);
                    }
                }
            } else {
                self.xor(b, flag, c.input[0][i], c.input[1][i], c.pre[i]);
            }
        }
        let mut steps = c.steps.iter();
        for part in 0..N / 16 {
            let base = 16 * part;
            let start: [Word<AB::Var>; 16] = from_fn(|i| {
                if S == 64 {
                    return c.input[0][i];
                }
                if N == 16 {
                    return c.pre[i];
                }
                let other = if part == 0 { c.pre[16 + i] } else { c.out[i] };
                self.xor(b, flag, c.pre[base + i], other, c.pre[32 + base + i]);
                c.pre[32 + base + i]
            });
            let mut y = start;
            for _ in 0..if S == 64 { 2 } else { 4 } {
                for q in QUARTERS {
                    for (i, k) in ROT.into_iter().enumerate() {
                        let step = steps.next().unwrap();
                        let sum = self.unrotate(b, flag, step, k);
                        add(b, y[q[i]], y[q[(i + 3) % 4]], sum);
                        let dst = q[(i + 1) % 4];
                        self.xor(b, flag, y[dst], step.rot, step.out);
                        y[dst] = step.out;
                    }
                }
            }
            for (i, word) in y.into_iter().enumerate() {
                let out = c.out[base + i];
                for h in [0, 2] {
                    self.bitwise.send_range(out[h], out[h + 1]).eval(b, flag);
                }
                let addend = if S == 64 { c.input[1][i] } else { start[i] };
                add(b, addend, word, halves::<AB>(out));
            }
        }
        AdapterAirContext {
            to_pc: None,
            reads: c.input.map(|v| v.map(|w| w.map(Into::into))),
            writes: c.out.map(|w| w.map(Into::into)),
            instruction: MinimalInstruction {
                is_valid: flag.into(),
                opcode: AB::Expr::from_usize(opcode(S)),
            },
        }
    }
}
