//! The ZPAQL virtual machine. libzpaq's x86 JIT is not ported (no `unsafe`); instead the
//! program is decoded once at every byte offset (so that a jump into the middle of an
//! instruction still runs exactly what the byte-code interpreter would) and laid out as
//! straight runs of operations with resolved operands and jump targets, common sequences
//! fused, fuel charged once per run (see [`Ins`]). Array accesses are masked to the
//! array sizes, as the specification requires.

use baler_core::{Error, Result};

use crate::NAME;

/// Instructions granted per call of [`Vm::run`]; unused fuel carries over, so a program
/// may do a lot of work once (an inverse BWT at the end of a block) but not without bound.
const FUEL_PER_RUN: u64 = 1 << 14;
const FUEL_START: u64 = 1 << 24;

/// An operand: A B C D *B *C *D, or an immediate byte.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Src {
    A,
    B,
    C,
    D,
    MB,
    MC,
    HD,
    Imm(u32),
}

impl Src {
    fn reg(n: u8) -> Self {
        match n & 7 {
            0 => Self::A,
            1 => Self::B,
            2 => Self::C,
            3 => Self::D,
            4 => Self::MB,
            5 => Self::MC,
            _ => Self::HD,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Alu {
    Add,
    Sub,
    Mul,
    Div,
    Mod,
    And,
    AndNot,
    Or,
    Xor,
    Shl,
    Shr,
    Eq,
    Lt,
    Gt,
}

/// A decoded instruction.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Op {
    Halt,
    Out,
    HashA,
    HashD,
    Swap(Src),
    Inc(Src),
    Dec(Src),
    Not(Src),
    Zero(Src),
    LoadR(Src, u8),
    StoreR(u8),
    Mov(Src, Src),
    Alu(Alu, Src),
    /// Jump if F is set (`jt`), clear (`jf`) or always; the target is an op index, or
    /// `None` when it lies before the program (an error once taken).
    Jt(Option<u32>),
    Jf(Option<u32>),
    Jmp(Option<u32>),
    /// `lj`: the target is checked when taken.
    Lj(u32),
    /// An invalid opcode, or one whose operands run past the end.
    Fail,
}

/// An operation and the index of the next one.
#[derive(Debug, Clone, Copy)]
struct Step {
    op: Op,
    next: u32,
}

fn decode(code: &[u8], pc: usize) -> Step {
    let fail = Step {
        op: Op::Fail,
        next: pc as u32 + 1,
    };
    let op = code[pc];
    let byte = |k: usize| code.get(pc + k).copied();
    // The operand byte of a two-byte instruction, and the index after it.
    let Some(n) = byte(1) else {
        // Only one-byte instructions can end the code.
        let short = match op {
            0..=63 => !needs_operand(op),
            64..=119 | 128..=239 => op & 7 != 7,
            _ => false,
        };
        return if short { one(op, pc) } else { fail };
    };
    if needs_operand(op) || ((64..=119).contains(&op) || (128..=239).contains(&op)) && op & 7 == 7 {
        let next = pc + 2;
        let rel = |n: u8| {
            let to = i64::try_from(next).ok()? + i64::from(i8::from_ne_bytes([n]));
            u32::try_from(to).ok()
        };
        let reg = op >> 3;
        let op = match op {
            63 => Op::Jmp(rel(n)),
            0..=63 => match (reg, op & 7) {
                (0..=3, 7) => Op::LoadR(Src::reg(reg), n),
                (4, 7) => Op::Jt(rel(n)),
                (5, 7) => Op::Jf(rel(n)),
                (6, 7) => Op::StoreR(n),
                _ => Op::Fail,
            },
            64..=119 => Op::Mov(Src::reg((op - 64) >> 3), Src::Imm(u32::from(n))),
            128..=239 => Op::Alu(alu(op), Src::Imm(u32::from(n))),
            _ => Op::Fail,
        };
        return Step {
            op,
            next: next as u32,
        };
    }
    if op == 255 {
        return match byte(2) {
            Some(hi) => Step {
                op: Op::Lj(u32::from(n) | u32::from(hi) << 8),
                next: pc as u32 + 3,
            },
            None => fail,
        };
    }
    one(op, pc)
}

/// Opcodes 0..=63 with an operand byte: `x=R n` (x = A..D), `jt`, `jf`, `r=a`, `jmp`.
fn needs_operand(op: u8) -> bool {
    op < 64 && op & 7 == 7
}

fn alu(op: u8) -> Alu {
    match (op - 128) >> 3 {
        0 => Alu::Add,
        1 => Alu::Sub,
        2 => Alu::Mul,
        3 => Alu::Div,
        4 => Alu::Mod,
        5 => Alu::And,
        6 => Alu::AndNot,
        7 => Alu::Or,
        8 => Alu::Xor,
        9 => Alu::Shl,
        10 => Alu::Shr,
        11 => Alu::Eq,
        12 => Alu::Lt,
        _ => Alu::Gt,
    }
}

/// A one-byte instruction.
fn one(op: u8, pc: usize) -> Step {
    let reg = op >> 3;
    let op = match op {
        0..=63 => match (reg, op & 7) {
            (7, 0) => Op::Halt,
            (7, 1) => Op::Out,
            (7, 3) => Op::HashA,
            (7, 4) => Op::HashD,
            (0, 0) | (7, _) | (_, 5..=7) => Op::Fail,
            (_, 0) => Op::Swap(Src::reg(reg)),
            (_, 1) => Op::Inc(Src::reg(reg)),
            (_, 2) => Op::Dec(Src::reg(reg)),
            (_, 3) => Op::Not(Src::reg(reg)),
            _ => Op::Zero(Src::reg(reg)),
        },
        64..=119 => Op::Mov(Src::reg((op - 64) >> 3), Src::reg(op)),
        128..=239 => Op::Alu(alu(op), Src::reg(op)),
        _ => Op::Fail,
    };
    Step {
        op,
        next: pc as u32 + 1,
    }
}

/// A compiled instruction (8 bytes). The program is laid out as straight runs of these,
/// entered at offset 0 and at each jump target and following the byte code from there, so
/// a jump into the middle of an instruction still runs exactly what the byte-code
/// interpreter would. Fuel is charged once per run, on entering it, from a table of each
/// position's cost to the end of its run. Registers are A..D as 0..3.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
enum Ins {
    Halt,
    /// An invalid opcode, running off the end, or a jump outside the program.
    Fail,
    Out,
    HashA,
    HashD,
    /// Jumps to a position: `jmp`, `lj`, or a link to code already laid out.
    Jmp(u32),
    Jt(u32),
    Jf(u32),
    /// A general form, by its index in the side table (rare shapes).
    Gen(u32),
    IncR(Reg),
    DecR(Reg),
    ZeroR(Reg),
    ZeroHd,
    MovRR(Reg, Reg),
    MovRI(Reg, u32),
    MovRHd(Reg),
    MovRMb(Reg),
    MovRMc(Reg),
    MovHdR(Reg),
    MovMcR(Reg),
    MovMbR(Reg),
    AddI(u32),
    SubI(u32),
    MulI(u32),
    AndI(u32),
    ShlI(u32),
    ShrI(u32),
    LtI(u32),
    EqI(u32),
    GtI(u32),
    AddMb,
    AddMc,
    /// `x=R n` for a register.
    LoadR(Reg, u8),
    StoreR(u8),
    /// An operation on A with a register.
    AluR(Alu, Reg),
    // Common sequences, fused (see `FUSED`); the instructions they cover stay in place
    // after them for jumps into the middle.
    /// `d=n *d=0`
    SetDZero(u32),
    /// `d++ hash b++ *d=a`
    IncDHashIncBSt,
    /// `d++ hash *d=a`
    IncDHashSt,
    /// `hash *d=a b-- d++`
    HashStDecBIncD,
    /// `hash *d=a`
    HashSt,
    /// `*d=a d=n`
    StSetD(u32),
    /// `d=n b=c a=*d`
    SetDBcLoad(u32),
    /// `a=*d d++`
    LoadIncD,
    /// `*d=a d=n *d=0`
    StSetDZero(u32),
    /// `a=c a&=n hashd`
    CAndHashD(u32),
    /// `b=c`, `b++` n times, `a=*b hashd`
    BcAddLoadHashD(u32),
}

/// One of A..D, as an index into the registers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
enum Reg {
    A,
    B,
    C,
    D,
}

impl Reg {
    /// The index into the registers (masked, so it needs no bounds check).
    #[inline]
    fn at(self) -> usize {
        self as usize & 3
    }
}

/// The register an operand names, if it is one of A..D.
fn reg_no(s: Src) -> Option<Reg> {
    match s {
        Src::A => Some(Reg::A),
        Src::B => Some(Reg::B),
        Src::C => Some(Reg::C),
        Src::D => Some(Reg::D),
        _ => None,
    }
}

/// The instruction for a non-control operation, in its most specific form; general forms
/// go to `side`.
fn lower(op: Op, side: &mut Vec<Op>) -> Ins {
    let mut general = || {
        side.push(op);
        Ins::Gen(side.len() as u32 - 1)
    };
    match op {
        Op::Halt => Ins::Halt,
        Op::Out => Ins::Out,
        Op::HashA => Ins::HashA,
        Op::HashD => Ins::HashD,
        Op::Inc(s) => reg_no(s).map_or_else(general, Ins::IncR),
        Op::Dec(s) => reg_no(s).map_or_else(general, Ins::DecR),
        Op::Zero(Src::HD) => Ins::ZeroHd,
        Op::Zero(s) => reg_no(s).map_or_else(general, Ins::ZeroR),
        Op::Mov(dst, src) => match (reg_no(dst), reg_no(src), src, dst) {
            (Some(d), Some(r), ..) => Ins::MovRR(d, r),
            (Some(d), None, Src::Imm(v), _) => Ins::MovRI(d, v),
            (Some(d), None, Src::HD, _) => Ins::MovRHd(d),
            (Some(d), None, Src::MB, _) => Ins::MovRMb(d),
            (Some(d), None, Src::MC, _) => Ins::MovRMc(d),
            (None, Some(r), _, Src::HD) => Ins::MovHdR(r),
            (None, Some(r), _, Src::MC) => Ins::MovMcR(r),
            (None, Some(r), _, Src::MB) => Ins::MovMbR(r),
            _ => general(),
        },
        Op::Alu(alu, Src::Imm(v)) => match alu {
            Alu::Add => Ins::AddI(v),
            Alu::Sub => Ins::SubI(v),
            Alu::Mul => Ins::MulI(v),
            Alu::And => Ins::AndI(v),
            Alu::Shl => Ins::ShlI(v & 31),
            Alu::Shr => Ins::ShrI(v & 31),
            Alu::Lt => Ins::LtI(v),
            Alu::Eq => Ins::EqI(v),
            Alu::Gt => Ins::GtI(v),
            _ => general(),
        },
        Op::Alu(Alu::Add, Src::MB) => Ins::AddMb,
        Op::Alu(Alu::Add, Src::MC) => Ins::AddMc,
        Op::Alu(alu, s) => reg_no(s).map_or_else(general, |r| Ins::AluR(alu, r)),
        Op::LoadR(s, n) => reg_no(s).map_or_else(general, |r| Ins::LoadR(r, n)),
        Op::StoreR(n) => Ins::StoreR(n),
        Op::Jt(_) | Op::Jf(_) | Op::Jmp(_) | Op::Lj(_) | Op::Fail => Ins::Fail,
        _ => general(),
    }
}

/// The fused instruction for the sequence starting at `code[0]`, if any, and how many
/// instructions it covers.
fn fuse(code: &[Ins]) -> Option<(Ins, usize)> {
    use Ins::{AndI, DecR, HashA, HashD, IncR, MovHdR, MovRHd, MovRI, MovRMb, MovRR, ZeroHd};
    use Reg::{A, B, C, D};
    if let [MovRR(B, C), rest @ ..] = code {
        let n = rest.iter().take(8).take_while(|&&i| i == IncR(B)).count();
        if let [MovRMb(A), HashD, ..] = rest[n..] {
            return Some((Ins::BcAddLoadHashD(n as u32), n + 3));
        }
    }
    match code {
        [MovHdR(A), MovRI(D, n), ZeroHd, ..] => Some((Ins::StSetDZero(*n), 3)),
        [MovRR(A, C), AndI(n), HashD, ..] => Some((Ins::CAndHashD(*n), 3)),
        [IncR(D), HashA, IncR(B), MovHdR(A), ..] => Some((Ins::IncDHashIncBSt, 4)),
        [HashA, MovHdR(A), DecR(B), IncR(D), ..] => Some((Ins::HashStDecBIncD, 4)),
        [IncR(D), HashA, MovHdR(A), ..] => Some((Ins::IncDHashSt, 3)),
        [MovRI(D, n), MovRR(B, C), MovRHd(A), ..] => Some((Ins::SetDBcLoad(*n), 3)),
        [MovRI(D, n), ZeroHd, ..] => Some((Ins::SetDZero(*n), 2)),
        [HashA, MovHdR(A), ..] => Some((Ins::HashSt, 2)),
        [MovHdR(A), MovRI(D, n), ..] => Some((Ins::StSetD(*n), 2)),
        [MovRHd(A), IncR(D), ..] => Some((Ins::LoadIncD, 2)),
        _ => None,
    }
}

/// Position of the shared failing instruction that bad jumps lead to.
const FAIL_AT: u32 = 0;
const UNSET: u32 = u32::MAX;

/// The program laid out as runs (see [`Ins`]).
#[derive(Debug, Clone)]
struct Compiled {
    code: Vec<Ins>,
    /// Fuel from each position to the end of its run (original instructions).
    cost: Vec<u32>,
    /// The general forms.
    side: Vec<Op>,
    /// The position of offset 0.
    entry: u32,
}

fn compile(steps: &[Step]) -> Compiled {
    let n = steps.len();
    let mut pos = vec![UNSET; n];
    let mut code = vec![Ins::Fail];
    let mut side = Vec::new();
    // Jumps whose target is still a byte offset, by position.
    let mut fix: Vec<usize> = Vec::new();
    let mut work = vec![0usize];
    let target = |t: Option<u32>, work: &mut Vec<usize>| match t {
        Some(t) if (t as usize) < n => {
            work.push(t as usize);
            t
        }
        _ => UNSET,
    };
    while let Some(start) = work.pop() {
        if start >= n || pos[start] != UNSET {
            continue;
        }
        let mut pc = start;
        loop {
            if pc >= n {
                code.push(Ins::Fail);
                break;
            }
            if pos[pc] != UNSET {
                code.push(Ins::Jmp(pos[pc]));
                break;
            }
            pos[pc] = code.len() as u32;
            let step = steps[pc];
            match step.op {
                Op::Jt(t) => {
                    fix.push(code.len());
                    code.push(Ins::Jt(target(t, &mut work)));
                }
                Op::Jf(t) => {
                    fix.push(code.len());
                    code.push(Ins::Jf(target(t, &mut work)));
                }
                Op::Jmp(t) => {
                    fix.push(code.len());
                    code.push(Ins::Jmp(target(t, &mut work)));
                    break;
                }
                Op::Lj(t) => {
                    fix.push(code.len());
                    code.push(Ins::Jmp(target(Some(t), &mut work)));
                    break;
                }
                Op::Halt | Op::Fail => {
                    code.push(lower(step.op, &mut side));
                    break;
                }
                op => code.push(lower(op, &mut side)),
            }
            pc = step.next as usize;
        }
    }
    let mut real_jump = vec![false; code.len()];
    let resolve = |t: u32| {
        if t == UNSET { FAIL_AT } else { pos[t as usize] }
    };
    for &at in &fix {
        real_jump[at] = true;
        code[at] = match code[at] {
            Ins::Jt(t) => Ins::Jt(resolve(t)),
            Ins::Jf(t) => Ins::Jf(resolve(t)),
            Ins::Jmp(t) => Ins::Jmp(resolve(t)),
            other => other,
        };
    }
    // One per instruction; a link to other code costs nothing itself (the run it enters
    // is charged when it is taken).
    let mut cost = vec![0u32; code.len() + 1];
    for i in (0..code.len()).rev() {
        cost[i] = match code[i] {
            Ins::Halt | Ins::Fail | Ins::Jt(_) | Ins::Jf(_) => 1,
            Ins::Jmp(_) => u32::from(real_jump[i]),
            _ => cost[i + 1].saturating_add(1),
        };
    }
    cost.pop();
    let code = (0..code.len())
        .map(|i| fuse(&code[i..]).map_or(code[i], |(f, _)| f))
        .collect();
    Compiled {
        code,
        cost,
        side,
        entry: if n == 0 { FAIL_AT } else { pos[0] },
    }
}

#[derive(Debug, Clone)]
pub(crate) struct Vm {
    prog: Compiled,
    h: Vec<u32>,
    h_mask: usize,
    m: Vec<u8>,
    m_mask: usize,
    r: Box<[u32; 256]>,
    /// A, B, C, D.
    regs: [u32; 4],
    f: bool,
    fuel: u64,
    /// Bytes written by `OUT`.
    pub(crate) out: Vec<u8>,
}

fn fail() -> Error {
    Error::corrupt(NAME, "ZPAQL execution error")
}

fn too_long() -> Error {
    Error::corrupt(NAME, "ZPAQL program runs too long")
}

/// The machine's arrays and registers, borrowed for one general instruction.
struct State<'a> {
    h: &'a mut [u32],
    h_mask: usize,
    m: &'a mut [u8],
    m_mask: usize,
    x: &'a mut [u32; 4],
    f: &'a mut bool,
    r: &'a mut [u32; 256],
}

impl State<'_> {
    fn get(&self, s: Src) -> u32 {
        match s {
            Src::A => self.x[0],
            Src::B => self.x[1],
            Src::C => self.x[2],
            Src::D => self.x[3],
            Src::MB => u32::from(self.m[self.x[1] as usize & self.m_mask]),
            Src::MC => u32::from(self.m[self.x[2] as usize & self.m_mask]),
            Src::HD => self.h[self.x[3] as usize & self.h_mask],
            Src::Imm(v) => v,
        }
    }

    fn set(&mut self, s: Src, v: u32) {
        match s {
            Src::A => self.x[0] = v,
            Src::B => self.x[1] = v,
            Src::C => self.x[2] = v,
            Src::D => self.x[3] = v,
            Src::MB => self.m[self.x[1] as usize & self.m_mask] = v as u8,
            Src::MC => self.m[self.x[2] as usize & self.m_mask] = v as u8,
            Src::HD => self.h[self.x[3] as usize & self.h_mask] = v,
            Src::Imm(_) => {}
        }
    }

    fn alu(&mut self, op: Alu, x: u32) {
        apply(op, &mut self.x[0], self.f, x);
    }

    /// Runs one of the general (rarely used) forms, kept out of the dispatch loop.
    #[inline(never)]
    fn general(&mut self, op: Op) {
        match op {
            Op::Swap(s) => {
                // X<>A; for *B and *C only the low byte of A is exchanged.
                let x = self.get(s);
                let a = self.x[0];
                self.x[0] = if matches!(s, Src::MB | Src::MC) {
                    (a & !0xff) | x
                } else {
                    x
                };
                self.set(s, a);
            }
            Op::Inc(s) => {
                let x = self.get(s).wrapping_add(1);
                self.set(s, x);
            }
            Op::Dec(s) => {
                let x = self.get(s).wrapping_sub(1);
                self.set(s, x);
            }
            Op::Not(s) => {
                let x = !self.get(s);
                self.set(s, x);
            }
            Op::Zero(s) => self.set(s, 0),
            Op::LoadR(s, n) => {
                let v = self.r[usize::from(n)];
                self.set(s, v);
            }
            Op::StoreR(n) => self.r[usize::from(n)] = self.x[0],
            Op::Mov(dst, src) => {
                let v = self.get(src);
                self.set(dst, v);
            }
            Op::Alu(op, src) => {
                let x = self.get(src);
                self.alu(op, x);
            }
            _ => {}
        }
    }
}

/// `A op= x`, or a comparison into F.
#[inline]
fn apply(op: Alu, a: &mut u32, f: &mut bool, x: u32) {
    match op {
        Alu::Add => *a = a.wrapping_add(x),
        Alu::Sub => *a = a.wrapping_sub(x),
        Alu::Mul => *a = a.wrapping_mul(x),
        Alu::Div => *a = a.checked_div(x).unwrap_or(0),
        Alu::Mod => *a = a.checked_rem(x).unwrap_or(0),
        Alu::And => *a &= x,
        Alu::AndNot => *a &= !x,
        Alu::Or => *a |= x,
        Alu::Xor => *a ^= x,
        Alu::Shl => *a <<= x & 31,
        Alu::Shr => *a >>= x & 31,
        Alu::Eq => *f = *a == x,
        Alu::Lt => *f = *a < x,
        Alu::Gt => *f = *a > x,
    }
}

#[inline]
fn hash(a: u32, x: u32) -> u32 {
    a.wrapping_add(x).wrapping_add(512).wrapping_mul(773)
}

impl Vm {
    /// `hbits`/`mbits` must already be checked against the memory cap.
    pub(crate) fn new(code: &[u8], hbits: u8, mbits: u8) -> Self {
        let steps: Vec<Step> = (0..code.len()).map(|pc| decode(code, pc)).collect();
        Self {
            prog: compile(&steps),
            h: vec![0; 1 << hbits],
            h_mask: (1usize << hbits) - 1,
            m: vec![0; 1 << mbits],
            m_mask: (1usize << mbits) - 1,
            r: Box::new([0; 256]),
            regs: [0; 4],
            f: false,
            fuel: FUEL_START,
            out: Vec::new(),
        }
    }

    /// Element `i` of H (masked), as the predictor reads it after each byte.
    pub(crate) fn h(&self, i: usize) -> u32 {
        self.h[i & self.h_mask]
    }

    /// Runs the program once with `input` in A (`u32::MAX` marks the end of a segment).
    // One interpreter loop, with the machine's own names (H, M, R, F, registers X).
    #[allow(clippy::too_many_lines, clippy::many_single_char_names)]
    pub(crate) fn run(&mut self, input: u32) -> Result<()> {
        let mut left = self.fuel.saturating_add(FUEL_PER_RUN);
        let h = &mut self.h[..];
        let hm = self.h_mask;
        let m = &mut self.m[..];
        let mm = self.m_mask;
        let mut x = self.regs;
        let mut f = self.f;
        x[0] = input;
        let code = &self.prog.code[..];
        let cost = &self.prog.cost[..];
        let side = &self.prog.side[..];
        let r = &mut *self.r;
        let out = &mut self.out;
        let mut pc = self.prog.entry as usize;
        let result = loop {
            // Entering a run: charge its fuel.
            let c = u64::from(cost.get(pc).copied().unwrap_or(1));
            if left < c {
                break Err(too_long());
            }
            left -= c;
            // The run, to its jump (or end).
            let stop = loop {
                let Some(&ins) = code.get(pc) else {
                    break Some(Err(fail()));
                };
                pc += 1;
                match ins {
                    Ins::Halt => break Some(Ok(())),
                    Ins::Fail => break Some(Err(fail())),
                    Ins::Out => out.push(x[0] as u8),
                    Ins::HashA => x[0] = hash(x[0], u32::from(m[x[1] as usize & mm])),
                    Ins::HashD => {
                        let i = x[3] as usize & hm;
                        h[i] = hash(h[i], x[0]);
                    }
                    Ins::Jmp(t) => {
                        pc = t as usize;
                        break None;
                    }
                    Ins::Jt(t) => {
                        if f {
                            pc = t as usize;
                        }
                        break None;
                    }
                    Ins::Jf(t) => {
                        if !f {
                            pc = t as usize;
                        }
                        break None;
                    }
                    Ins::Gen(i) => {
                        let op = side[i as usize];
                        State {
                            h,
                            h_mask: hm,
                            m,
                            m_mask: mm,
                            x: &mut x,
                            f: &mut f,
                            r,
                        }
                        .general(op);
                    }
                    Ins::IncR(r) => x[r.at()] = x[r.at()].wrapping_add(1),
                    Ins::DecR(r) => x[r.at()] = x[r.at()].wrapping_sub(1),
                    Ins::ZeroR(r) => x[r.at()] = 0,
                    Ins::ZeroHd => h[x[3] as usize & hm] = 0,
                    Ins::MovRR(d, r) => x[d.at()] = x[r.at()],
                    Ins::MovRI(d, v) => x[d.at()] = v,
                    Ins::MovRHd(d) => x[d.at()] = h[x[3] as usize & hm],
                    Ins::MovRMb(d) => x[d.at()] = u32::from(m[x[1] as usize & mm]),
                    Ins::MovRMc(d) => x[d.at()] = u32::from(m[x[2] as usize & mm]),
                    Ins::MovHdR(r) => h[x[3] as usize & hm] = x[r.at()],
                    Ins::MovMcR(r) => m[x[2] as usize & mm] = x[r.at()] as u8,
                    Ins::MovMbR(r) => m[x[1] as usize & mm] = x[r.at()] as u8,
                    Ins::AddI(v) => x[0] = x[0].wrapping_add(v),
                    Ins::SubI(v) => x[0] = x[0].wrapping_sub(v),
                    Ins::MulI(v) => x[0] = x[0].wrapping_mul(v),
                    Ins::AndI(v) => x[0] &= v,
                    Ins::ShlI(v) => x[0] <<= v & 31,
                    Ins::ShrI(v) => x[0] >>= v & 31,
                    Ins::LtI(v) => f = x[0] < v,
                    Ins::EqI(v) => f = x[0] == v,
                    Ins::GtI(v) => f = x[0] > v,
                    Ins::AddMb => x[0] = x[0].wrapping_add(u32::from(m[x[1] as usize & mm])),
                    Ins::AddMc => x[0] = x[0].wrapping_add(u32::from(m[x[2] as usize & mm])),
                    Ins::LoadR(d, n) => x[d.at()] = r[usize::from(n)],
                    Ins::StoreR(n) => r[usize::from(n)] = x[0],
                    Ins::AluR(op, s) => {
                        let v = x[s.at()];
                        apply(op, &mut x[0], &mut f, v);
                    }
                    Ins::SetDZero(n) => {
                        x[3] = n;
                        h[n as usize & hm] = 0;
                        pc += 1;
                    }
                    Ins::IncDHashIncBSt => {
                        x[3] = x[3].wrapping_add(1);
                        x[0] = hash(x[0], u32::from(m[x[1] as usize & mm]));
                        x[1] = x[1].wrapping_add(1);
                        h[x[3] as usize & hm] = x[0];
                        pc += 3;
                    }
                    Ins::IncDHashSt => {
                        x[3] = x[3].wrapping_add(1);
                        x[0] = hash(x[0], u32::from(m[x[1] as usize & mm]));
                        h[x[3] as usize & hm] = x[0];
                        pc += 2;
                    }
                    Ins::HashStDecBIncD => {
                        x[0] = hash(x[0], u32::from(m[x[1] as usize & mm]));
                        h[x[3] as usize & hm] = x[0];
                        x[1] = x[1].wrapping_sub(1);
                        x[3] = x[3].wrapping_add(1);
                        pc += 3;
                    }
                    Ins::HashSt => {
                        x[0] = hash(x[0], u32::from(m[x[1] as usize & mm]));
                        h[x[3] as usize & hm] = x[0];
                        pc += 1;
                    }
                    Ins::StSetD(n) => {
                        h[x[3] as usize & hm] = x[0];
                        x[3] = n;
                        pc += 1;
                    }
                    Ins::SetDBcLoad(n) => {
                        x[3] = n;
                        x[1] = x[2];
                        x[0] = h[n as usize & hm];
                        pc += 2;
                    }
                    Ins::LoadIncD => {
                        x[0] = h[x[3] as usize & hm];
                        x[3] = x[3].wrapping_add(1);
                        pc += 1;
                    }
                    Ins::StSetDZero(n) => {
                        h[x[3] as usize & hm] = x[0];
                        x[3] = n;
                        h[n as usize & hm] = 0;
                        pc += 2;
                    }
                    Ins::CAndHashD(n) => {
                        x[0] = x[2] & n;
                        let i = x[3] as usize & hm;
                        h[i] = hash(h[i], x[0]);
                        pc += 2;
                    }
                    Ins::BcAddLoadHashD(n) => {
                        x[1] = x[2].wrapping_add(n);
                        x[0] = u32::from(m[x[1] as usize & mm]);
                        let i = x[3] as usize & hm;
                        h[i] = hash(h[i], x[0]);
                        pc += n as usize + 2;
                    }
                }
            };
            if let Some(result) = stop {
                break result;
            }
        };
        self.regs = x;
        self.f = f;
        self.fuel = left;
        result
    }
}

#[cfg(test)]
mod tests {
    use super::Vm;

    fn run(code: &[u8], input: u32) -> (bool, Vec<u8>) {
        let mut vm = Vm::new(code, 4, 4);
        let ok = vm.run(input).is_ok();
        (ok, vm.out)
    }

    #[test]
    fn loops_and_compares() {
        // a=0; L: a++; a<10; jt L; out; halt
        assert_eq!(run(&[4, 1, 231, 10, 39, 0xfb, 57, 56], 0), (true, vec![10]));
    }

    #[test]
    fn jumps_into_an_operand() {
        // jmp +1 lands on the operand of `a= 57`, which is `out`: A keeps the input.
        assert_eq!(run(&[63, 1, 71, 57, 56], 42), (true, vec![42]));
        // Straight through, the same bytes set A to 57.
        assert_eq!(run(&[71, 57, 57, 56], 42), (true, vec![57]));
    }

    #[test]
    fn fused_sequences_match_their_parts() {
        // M[0] = 7, M[1] = 8, C = -1; then `b=c b++ b++ a=*b hashd` (one fused
        // instruction) unless `jt` enters it at `a=*b` with B still 0; then out(*D).
        let prefix = [104, 17, 1, 104, 18, 18];
        let body = [39, 3, 74, 9, 9, 68, 60, 70, 57, 56];
        let straight: Vec<u8> = prefix.iter().chain(&body).copied().collect();
        let taken: Vec<u8> = prefix
            .iter()
            .chain(&[223, 8])
            .chain(&body)
            .copied()
            .collect();
        let h = |x: u32| ((x + 512) * 773) as u8;
        assert_eq!(run(&straight, 7), (true, vec![h(8)]));
        assert_eq!(run(&taken, 7), (true, vec![h(7)]));
    }

    #[test]
    fn bad_jumps_and_endless_loops_fail() {
        assert!(!run(&[255, 0xff, 0x00, 56], 0).0); // lj past the end
        assert!(!run(&[63, 0x80, 56], 0).0); // jmp before the start
        assert!(!run(&[63, 0xfe], 0).0); // jmp to itself until the fuel runs out
        assert!(!run(&[1, 2], 0).0); // runs off the end
    }
}
