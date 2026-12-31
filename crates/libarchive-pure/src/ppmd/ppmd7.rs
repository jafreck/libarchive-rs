//! Safe, index-addressed PPMd7 (PPMd var.H) statistical model and range coders
//! for both 7zip and RAR4 streams.
//!
//! Ported from libarchive's `archive_ppmd7.c` / `archive_ppmd7_private.h`
//! (Igor Pavlov / Dmitry Shkarin, public domain) using a `Vec<u8>` arena with
//! `u32` byte-offset addressing and zero `unsafe` code.

use crate::ppmd::common::{
    init_ns2bs_indx, init_unit_tables, ppmd_update_prob_0, ppmd_update_prob_1, u2b, ByteIn,
    ByteOut, PpmdError, PpmdRangeDecoder, PpmdSee, PpmdState, DEFAULT_MAX_MEM_SIZE, K_INIT_BIN_ESC,
    K_TOP_VALUE, MAX_FREQ, PPMD_BIN_SCALE, PPMD_K_EXP_ESCAPE, PPMD_NUM_INDEXES, PPMD_PERIOD_BITS,
    STATE_SIZE_U32, UNIT_SIZE, UNIT_SIZE_U32,
};

/// Minimum valid PPMd7 model order.
pub const PPMD7_MIN_ORDER: u32 = 2;

/// Maximum valid PPMd7 model order.
pub const PPMD7_MAX_ORDER: u32 = 64;

/// Minimum valid PPMd7 arena memory size in bytes (`1 << 11` = 2048).
pub const PPMD7_MIN_MEM_SIZE: u32 = 1 << 11;

/// Theoretical maximum PPMd7 arena memory size (`0xFFFF_FFFF - 36`).
pub const PPMD7_MAX_MEM_SIZE: u32 = 0xFFFF_FFFF - UNIT_SIZE_U32 * 3;

/// Default 7zip PPMd7 model order.
pub const PPMD7_DEFAULT_ORDER: u32 = 6;

/// Default 7zip PPMd7 memory size (16 MiB).
pub const PPMD7_DEFAULT_MEM_SIZE: u32 = 1 << 24;

/// RAR4 carryless range decoder bottom threshold (`0x8000`).
const RAR_RANGE_BOTTOM: u32 = 0x8000;

/// 7zip PPMd7 range decoder (`CPpmd7z_RangeDec` with 7z vtable).
#[derive(Clone, Debug)]
pub struct Ppmd7zRangeDec {
    range: u32,
    code: u32,
}

impl Default for Ppmd7zRangeDec {
    fn default() -> Self {
        Self::new()
    }
}

impl Ppmd7zRangeDec {
    /// Creates an uninitialized 7zip PPMd7 range decoder.
    #[inline]
    pub const fn new() -> Self {
        Self { range: 0, code: 0 }
    }

    /// Initializes the 7zip range decoder by reading the leading zero byte and
    /// 4 initial code bytes (`Ppmd7z_RangeDec_Init`).
    pub fn init<R: ByteIn>(&mut self, reader: &mut R) -> Result<(), PpmdError> {
        if reader.read_byte() != 0 {
            return Err(PpmdError::RangeDecoderInitFailed);
        }
        self.range = 0xFFFF_FFFF;
        self.code = 0;
        for _ in 0..4 {
            self.code = (self.code << 8) | u32::from(reader.read_byte());
        }
        if self.code < 0xFFFF_FFFF {
            Ok(())
        } else {
            Err(PpmdError::RangeDecoderInitFailed)
        }
    }

    /// Returns `true` if the range decoder finished cleanly (`Ppmd7z_RangeDec_IsFinishedOK`).
    #[inline]
    pub const fn is_finished_ok(&self) -> bool {
        self.code == 0
    }

    /// Returns the current range register.
    #[inline]
    pub const fn range(&self) -> u32 {
        self.range
    }

    /// Returns the current code register.
    #[inline]
    pub const fn code(&self) -> u32 {
        self.code
    }

    #[inline(always)]
    fn normalize<R: ByteIn>(&mut self, reader: &mut R) {
        while self.range < K_TOP_VALUE && self.range != 0 {
            self.code = (self.code << 8) | u32::from(reader.read_byte());
            self.range <<= 8;
        }
    }
}

impl PpmdRangeDecoder for Ppmd7zRangeDec {
    #[inline(always)]
    fn get_threshold(&mut self, total: u32) -> Option<u32> {
        if total == 0 {
            return None;
        }
        self.range /= total;
        if self.range == 0 {
            return None;
        }
        Some(self.code / self.range)
    }

    #[inline(always)]
    fn decode<R: ByteIn>(&mut self, reader: &mut R, start: u32, size: u32) {
        self.code = self.code.wrapping_sub(start.wrapping_mul(self.range));
        self.range = self.range.wrapping_mul(size);
        self.normalize(reader);
    }

    #[inline(always)]
    fn decode_bit<R: ByteIn>(&mut self, reader: &mut R, size0: u32) -> Result<u32, PpmdError> {
        if self.range == 0 {
            return Err(PpmdError::CorruptStream);
        }
        let new_bound = (self.range >> 14).wrapping_mul(size0);
        let symbol;
        if self.code < new_bound {
            symbol = 0;
            self.range = new_bound;
        } else {
            symbol = 1;
            self.code = self.code.wrapping_sub(new_bound);
            self.range = self.range.wrapping_sub(new_bound);
        }
        self.normalize(reader);
        Ok(symbol)
    }
}

/// RAR4 PPMd7 carryless range decoder (`CPpmd7z_RangeDec` with RAR vtable).
#[derive(Clone, Debug)]
pub struct Ppmd7RarRangeDec {
    range: u32,
    code: u32,
    low: u32,
    bottom: u32,
}

impl Default for Ppmd7RarRangeDec {
    fn default() -> Self {
        Self::new()
    }
}

impl Ppmd7RarRangeDec {
    /// Creates an uninitialized RAR4 PPMd7 range decoder.
    #[inline]
    pub const fn new() -> Self {
        Self {
            range: 0,
            code: 0,
            low: 0,
            bottom: 0,
        }
    }

    /// Initializes the RAR4 carryless range decoder by reading 4 initial code
    /// bytes (`PpmdRAR_RangeDec_Init`).
    pub fn init<R: ByteIn>(&mut self, reader: &mut R) -> Result<(), PpmdError> {
        self.low = 0;
        self.bottom = 0;
        self.range = 0xFFFF_FFFF;
        self.code = 0;
        for _ in 0..4 {
            self.code = (self.code << 8) | u32::from(reader.read_byte());
        }
        if self.code == 0xFFFF_FFFF {
            return Err(PpmdError::RangeDecoderInitFailed);
        }
        self.bottom = RAR_RANGE_BOTTOM;
        Ok(())
    }

    /// Returns the current range register.
    #[inline]
    pub const fn range(&self) -> u32 {
        self.range
    }

    /// Returns the current code register.
    #[inline]
    pub const fn code(&self) -> u32 {
        self.code
    }

    /// Returns the current low register.
    #[inline]
    pub const fn low(&self) -> u32 {
        self.low
    }

    #[inline]
    fn normalize<R: ByteIn>(&mut self, reader: &mut R) {
        while self.range != 0 {
            if (self.low ^ self.low.wrapping_add(self.range)) >= K_TOP_VALUE {
                if self.range >= self.bottom {
                    break;
                }
                self.range = self.low.wrapping_neg() & self.bottom.wrapping_sub(1);
                if self.range == 0 {
                    break;
                }
            }
            self.code = (self.code << 8) | u32::from(reader.read_byte());
            self.range <<= 8;
            self.low <<= 8;
        }
    }
}

impl PpmdRangeDecoder for Ppmd7RarRangeDec {
    #[inline]
    fn get_threshold(&mut self, total: u32) -> Option<u32> {
        if total == 0 {
            return None;
        }
        self.range /= total;
        if self.range == 0 {
            return None;
        }
        Some(self.code.wrapping_sub(self.low) / self.range)
    }

    #[inline]
    fn decode<R: ByteIn>(&mut self, reader: &mut R, start: u32, size: u32) {
        self.low = self.low.wrapping_add(start.wrapping_mul(self.range));
        self.range = self.range.wrapping_mul(size);
        self.normalize(reader);
    }

    #[inline]
    fn decode_bit<R: ByteIn>(&mut self, reader: &mut R, size0: u32) -> Result<u32, PpmdError> {
        let value = self
            .get_threshold(PPMD_BIN_SCALE)
            .ok_or(PpmdError::CorruptStream)?;
        if value < size0 {
            self.decode(reader, 0, size0);
            Ok(0)
        } else {
            self.decode(reader, size0, PPMD_BIN_SCALE.saturating_sub(size0));
            Ok(1)
        }
    }
}

/// 7zip PPMd7 range encoder (`CPpmd7z_RangeEnc`).
#[derive(Clone, Debug)]
pub struct Ppmd7zRangeEnc {
    low: u64,
    range: u32,
    cache: u8,
    cache_size: u64,
}

impl Default for Ppmd7zRangeEnc {
    fn default() -> Self {
        Self::new()
    }
}

impl Ppmd7zRangeEnc {
    /// Creates an initialized 7zip PPMd7 range encoder.
    #[inline]
    pub const fn new() -> Self {
        Self {
            low: 0,
            range: 0xFFFF_FFFF,
            cache: 0,
            cache_size: 1,
        }
    }

    /// Resets the range encoder to its initial state (`Ppmd7z_RangeEnc_Init`).
    #[inline]
    pub fn init(&mut self) {
        self.low = 0;
        self.range = 0xFFFF_FFFF;
        self.cache = 0;
        self.cache_size = 1;
    }

    #[inline(always)]
    fn shift_low<W: ByteOut>(&mut self, writer: &mut W) {
        let low32 = self.low as u32;
        let carry = (self.low >> 32) as u8;
        if low32 < 0xFF00_0000 || carry != 0 {
            let mut temp = self.cache;
            loop {
                writer.write_byte(temp.wrapping_add(carry));
                temp = 0xFF;
                self.cache_size = self.cache_size.wrapping_sub(1);
                if self.cache_size == 0 {
                    break;
                }
            }
            self.cache = (low32 >> 24) as u8;
        }
        self.cache_size = self.cache_size.wrapping_add(1);
        self.low = u64::from(low32.wrapping_shl(8));
    }

    /// Encodes a symbol occupying `[start, start + size)` out of `total`.
    #[inline(always)]
    pub fn encode<W: ByteOut>(&mut self, writer: &mut W, start: u32, size: u32, total: u32) {
        debug_assert!(total > 0 && size > 0);
        self.range /= total;
        self.low = self
            .low
            .wrapping_add(u64::from(start).wrapping_mul(u64::from(self.range)));
        self.range = self.range.wrapping_mul(size);
        while self.range < K_TOP_VALUE && self.range != 0 {
            self.range <<= 8;
            self.shift_low(writer);
        }
    }

    /// Encodes binary bit `0` with zero-probability `size0` out of `PPMD_BIN_SCALE`.
    #[inline]
    pub fn encode_bit_0<W: ByteOut>(&mut self, writer: &mut W, size0: u32) {
        self.range = (self.range >> 14).wrapping_mul(size0);
        while self.range < K_TOP_VALUE && self.range != 0 {
            self.range <<= 8;
            self.shift_low(writer);
        }
    }

    /// Encodes binary bit `1` with zero-probability `size0` out of `PPMD_BIN_SCALE`.
    #[inline]
    pub fn encode_bit_1<W: ByteOut>(&mut self, writer: &mut W, size0: u32) {
        let new_bound = (self.range >> 14).wrapping_mul(size0);
        self.low = self.low.wrapping_add(u64::from(new_bound));
        self.range = self.range.wrapping_sub(new_bound);
        while self.range < K_TOP_VALUE && self.range != 0 {
            self.range <<= 8;
            self.shift_low(writer);
        }
    }

    /// Flushes the final 5 bytes of range-coder state (`Ppmd7z_RangeEnc_FlushData`).
    pub fn flush_data<W: ByteOut>(&mut self, writer: &mut W) {
        for _ in 0..5 {
            self.shift_low(writer);
        }
    }
}

/// SEE context reference returned by `make_esc_freq`.
#[derive(Clone, Copy)]
enum SeeRef {
    Table(usize, usize),
    Dummy,
}

/// Safe, index-addressed PPMd7 (PPMd var.H) statistical model (`CPpmd7`).
///
/// All internal context, state, text, and free-list references are stored as
/// `u32` byte offsets into the owned `Vec<u8>` arena.
pub struct Ppmd7 {
    min_context: u32,
    max_context: u32,
    found_state: u32,
    order_fall: u32,
    init_esc: u32,
    prev_success: u32,
    max_order: u32,
    hi_bits_flag: u32,
    run_length: i32,
    init_rl: i32,

    size: u32,
    glue_count: u32,
    mem: Vec<u8>,
    lo_unit: u32,
    hi_unit: u32,
    text: u32,
    units_start: u32,
    align_offset: u32,
    initialized: bool,

    indx2units: [u8; PPMD_NUM_INDEXES],
    units2indx: [u8; 128],
    free_list: [u32; PPMD_NUM_INDEXES],
    ns2indx: [u8; 256],
    ns2bs_indx: [u8; 256],
    hb2_flag: [u8; 256],
    dummy_see: PpmdSee,
    see: [[PpmdSee; 16]; 32],
    bin_summ: [[u16; 64]; 128],
    char_mask: [u8; 256],
    char_mask_gen: u8,
    ps: [u32; 256],
    ps_freq: [u8; 256],
    succ_ps: [u32; PPMD7_MAX_ORDER as usize + 1],
}

impl Default for Ppmd7 {
    fn default() -> Self {
        Self::construct()
    }
}

impl Ppmd7 {
    /// Constructs an unallocated PPMd7 model with lookup tables initialized
    /// (`Ppmd7_Construct`).
    pub fn construct() -> Self {
        let mut indx2units = [0u8; PPMD_NUM_INDEXES];
        let mut units2indx = [0u8; 128];
        init_unit_tables(&mut indx2units, &mut units2indx);

        let mut ns2bs_indx = [0u8; 256];
        init_ns2bs_indx(&mut ns2bs_indx);

        let mut ns2indx = [0u8; 256];
        ns2indx[0] = 0;
        ns2indx[1] = 1;
        ns2indx[2] = 2;
        let mut m: u8 = 3;
        let mut k: u8 = 1;
        for slot in &mut ns2indx[3..] {
            *slot = m;
            k -= 1;
            if k == 0 {
                m += 1;
                k = m - 2;
            }
        }

        let mut hb2_flag = [0u8; 256];
        hb2_flag[0x40..].fill(8);

        Self {
            min_context: 0,
            max_context: 0,
            found_state: 0,
            order_fall: 0,
            init_esc: 0,
            prev_success: 0,
            max_order: 0,
            hi_bits_flag: 0,
            run_length: 0,
            init_rl: 0,
            size: 0,
            glue_count: 0,
            mem: Vec::new(),
            lo_unit: 0,
            hi_unit: 0,
            text: 0,
            units_start: 0,
            align_offset: 0,
            initialized: false,
            indx2units,
            units2indx,
            free_list: [0; PPMD_NUM_INDEXES],
            ns2indx,
            ns2bs_indx,
            hb2_flag,
            dummy_see: PpmdSee::default(),
            see: [[PpmdSee::default(); 16]; 32],
            bin_summ: [[0; 64]; 128],
            char_mask: [0; 256],
            char_mask_gen: 0,
            ps: [0; 256],
            ps_freq: [0; 256],
            succ_ps: [0; PPMD7_MAX_ORDER as usize + 1],
        }
    }

    /// Convenience constructor: constructs, allocates (up to
    /// [`DEFAULT_MAX_MEM_SIZE`]), and initializes a PPMd7 model.
    pub fn new(max_order: u32, mem_size: u32) -> Result<Self, PpmdError> {
        Self::new_with_limit(max_order, mem_size, DEFAULT_MAX_MEM_SIZE)
    }

    /// Convenience constructor with an explicit maximum arena memory limit.
    pub fn new_with_limit(
        max_order: u32,
        mem_size: u32,
        max_mem_size: u32,
    ) -> Result<Self, PpmdError> {
        if !(PPMD7_MIN_ORDER..=PPMD7_MAX_ORDER).contains(&max_order) {
            return Err(PpmdError::InvalidOrder {
                order: max_order,
                min: PPMD7_MIN_ORDER,
                max: PPMD7_MAX_ORDER,
            });
        }
        let mut model = Self::construct();
        model.alloc_with_limit(mem_size, max_mem_size)?;
        model.init(max_order)?;
        Ok(model)
    }

    /// Allocates the model arena with the default memory limit
    /// ([`DEFAULT_MAX_MEM_SIZE`]).
    pub fn alloc(&mut self, size: u32) -> Result<(), PpmdError> {
        self.alloc_with_limit(size, DEFAULT_MAX_MEM_SIZE)
    }

    /// Allocates the model arena enforcing `PPMD7_MIN_MEM_SIZE <= size <= max_mem_size`
    /// (`Ppmd7_Alloc`).
    pub fn alloc_with_limit(&mut self, size: u32, max_mem_size: u32) -> Result<(), PpmdError> {
        let effective_max = max_mem_size.min(PPMD7_MAX_MEM_SIZE);
        if size < PPMD7_MIN_MEM_SIZE || size > effective_max {
            return Err(PpmdError::InvalidMemorySize {
                size,
                min: PPMD7_MIN_MEM_SIZE,
                max: effective_max,
            });
        }

        if self.mem.is_empty() || self.size != size {
            self.free();
            // Non-32-bit C layout: align_offset in 1..=4 ensures offset 0 is never a valid address,
            // and the trailing UNIT_SIZE holds the sentinel head node for GlueFreeBlocks.
            let align_offset = 4 - (size & 3);
            let total_len = usize::try_from(
                u64::from(align_offset) + u64::from(size) + u64::from(UNIT_SIZE_U32),
            )
            .map_err(|_| PpmdError::OutOfMemory)?;
            let mut mem = Vec::new();
            mem.try_reserve_exact(total_len)
                .map_err(|_| PpmdError::OutOfMemory)?;
            mem.resize(total_len, 0);
            self.align_offset = align_offset;
            self.size = size;
            self.mem = mem;
        }
        Ok(())
    }

    /// Releases arena memory (`Ppmd7_Free`).
    pub fn free(&mut self) {
        self.mem = Vec::new();
        self.size = 0;
        self.align_offset = 0;
        self.initialized = false;
    }

    /// Returns `true` if arena memory is currently allocated (`Ppmd7_WasAllocated`).
    #[inline]
    pub fn was_allocated(&self) -> bool {
        !self.mem.is_empty()
    }

    /// Returns the allocated arena size in bytes (excluding alignment/sentinel padding).
    #[inline]
    pub const fn mem_size(&self) -> u32 {
        self.size
    }

    /// Returns the configured model order.
    #[inline]
    pub const fn max_order(&self) -> u32 {
        self.max_order
    }

    /// Sets `InitEsc` explicitly (used by RAR4 block headers).
    #[inline]
    pub fn set_init_esc(&mut self, init_esc: u32) {
        self.init_esc = init_esc;
    }

    /// Initializes the statistical model for `max_order` (`Ppmd7_Init`).
    pub fn init(&mut self, max_order: u32) -> Result<(), PpmdError> {
        if !(PPMD7_MIN_ORDER..=PPMD7_MAX_ORDER).contains(&max_order) {
            return Err(PpmdError::InvalidOrder {
                order: max_order,
                min: PPMD7_MIN_ORDER,
                max: PPMD7_MAX_ORDER,
            });
        }
        if self.mem.is_empty() {
            return Err(PpmdError::NotInitialized);
        }
        self.max_order = max_order;
        self.restart_model();
        self.dummy_see = PpmdSee {
            shift: PPMD_PERIOD_BITS as u8,
            summ: 0,
            count: 64,
        };
        self.initialized = true;
        Ok(())
    }

    // ---- Low-level safe arena accessors ----

    #[inline(always)]
    fn next_char_mask_gen(&mut self) -> u8 {
        let next = self.char_mask_gen.wrapping_add(1);
        if next == 0 {
            self.char_mask.fill(0);
            self.char_mask_gen = 1;
            1
        } else {
            self.char_mask_gen = next;
            next
        }
    }

    #[inline(always)]
    fn read_u16(&self, off: u32) -> u16 {
        let i = off as usize;
        let bytes: [u8; 2] = self.mem[i..i + 2].try_into().unwrap();
        u16::from_le_bytes(bytes)
    }

    #[inline(always)]
    fn write_u16(&mut self, off: u32, val: u16) {
        let i = off as usize;
        self.mem[i..i + 2].copy_from_slice(&val.to_le_bytes());
    }

    #[inline(always)]
    fn read_u32(&self, off: u32) -> u32 {
        let i = off as usize;
        let bytes: [u8; 4] = self.mem[i..i + 4].try_into().unwrap();
        u32::from_le_bytes(bytes)
    }

    #[inline(always)]
    fn write_u32(&mut self, off: u32, val: u32) {
        let i = off as usize;
        self.mem[i..i + 4].copy_from_slice(&val.to_le_bytes());
    }

    // CPpmd7_Context layout (12 bytes):
    //   0..2: NumStats: u16
    //   2..4: SummFreq: u16     (overlaps OneState.Symbol, OneState.Freq)
    //   4..8: Stats: u32        (overlaps OneState.Successor)
    //   8..12: Suffix: u32

    #[inline(always)]
    fn read_ctx_header(&self, ctx: u32) -> (u16, u16, u32, u32) {
        let i = ctx as usize;
        let b: [u8; 12] = self.mem[i..i + 12].try_into().unwrap();
        (
            u16::from_le_bytes([b[0], b[1]]),
            u16::from_le_bytes([b[2], b[3]]),
            u32::from_le_bytes([b[4], b[5], b[6], b[7]]),
            u32::from_le_bytes([b[8], b[9], b[10], b[11]]),
        )
    }

    #[inline(always)]
    fn ctx_num_stats(&self, ctx: u32) -> u16 {
        self.read_u16(ctx)
    }

    #[inline(always)]
    fn ctx_set_num_stats(&mut self, ctx: u32, v: u16) {
        self.write_u16(ctx, v);
    }

    #[inline(always)]
    fn ctx_summ_freq(&self, ctx: u32) -> u16 {
        self.read_u16(ctx + 2)
    }

    #[inline(always)]
    fn ctx_set_summ_freq(&mut self, ctx: u32, v: u16) {
        self.write_u16(ctx + 2, v);
    }

    #[inline(always)]
    fn ctx_stats(&self, ctx: u32) -> u32 {
        self.read_u32(ctx + 4)
    }

    #[inline(always)]
    fn ctx_set_stats(&mut self, ctx: u32, v: u32) {
        self.write_u32(ctx + 4, v);
    }

    #[inline(always)]
    fn ctx_suffix(&self, ctx: u32) -> u32 {
        self.read_u32(ctx + 8)
    }

    #[inline(always)]
    fn ctx_set_suffix(&mut self, ctx: u32, v: u32) {
        self.write_u32(ctx + 8, v);
    }

    #[inline(always)]
    const fn ctx_one_state_ref(ctx: u32) -> u32 {
        ctx + 2
    }

    // CPpmd_State layout (6 bytes):
    //   0: Symbol: u8
    //   1: Freq: u8
    //   2..6: Successor: u32 (SuccessorLow | SuccessorHigh << 16 in LE)

    #[inline(always)]
    fn state_symbol(&self, st: u32) -> u8 {
        self.mem[st as usize]
    }

    #[inline(always)]
    fn state_freq(&self, st: u32) -> u8 {
        self.mem[st as usize + 1]
    }

    #[inline(always)]
    fn state_set_freq(&mut self, st: u32, freq: u8) {
        self.mem[st as usize + 1] = freq;
    }

    #[inline(always)]
    fn state_successor(&self, st: u32) -> u32 {
        self.read_u32(st + 2)
    }

    #[inline(always)]
    fn state_set_successor(&mut self, st: u32, v: u32) {
        self.write_u32(st + 2, v);
    }

    #[inline(always)]
    fn read_state(&self, st: u32) -> PpmdState {
        let i = st as usize;
        let b: [u8; 6] = self.mem[i..i + 6].try_into().unwrap();
        PpmdState {
            symbol: b[0],
            freq: b[1],
            successor: u32::from_le_bytes([b[2], b[3], b[4], b[5]]),
        }
    }

    #[inline(always)]
    fn write_state(&mut self, st: u32, val: PpmdState) {
        let i = st as usize;
        let s = val.successor.to_le_bytes();
        self.mem[i..i + 6].copy_from_slice(&[val.symbol, val.freq, s[0], s[1], s[2], s[3]]);
    }

    #[inline(always)]
    fn swap_states(&mut self, s1: u32, s2: u32) {
        let t1 = self.read_state(s1);
        let t2 = self.read_state(s2);
        self.write_state(s1, t2);
        self.write_state(s2, t1);
    }

    // CPpmd7_Node layout (12 bytes):
    //   0..2: Stamp: u16
    //   2..4: NU: u16
    //   4..8: Next: u32
    //   8..12: Prev: u32

    #[inline]
    fn node_stamp(&self, node: u32) -> u16 {
        self.read_u16(node)
    }

    #[inline]
    fn node_set_stamp(&mut self, node: u32, v: u16) {
        self.write_u16(node, v);
    }

    #[inline]
    fn node_nu(&self, node: u32) -> u16 {
        self.read_u16(node + 2)
    }

    #[inline]
    fn node_set_nu(&mut self, node: u32, v: u16) {
        self.write_u16(node + 2, v);
    }

    #[inline]
    fn node_next(&self, node: u32) -> u32 {
        self.read_u32(node + 4)
    }

    #[inline]
    fn node_set_next(&mut self, node: u32, v: u32) {
        self.write_u32(node + 4, v);
    }

    #[inline]
    fn node_prev(&self, node: u32) -> u32 {
        self.read_u32(node + 8)
    }

    #[inline]
    fn node_set_prev(&mut self, node: u32, v: u32) {
        self.write_u32(node + 8, v);
    }

    #[inline]
    fn copy_units(&mut self, dest: u32, src: u32, num_units: usize) {
        let len = num_units * UNIT_SIZE;
        let s = src as usize;
        let d = dest as usize;
        self.mem.copy_within(s..s + len, d);
    }

    #[inline(always)]
    fn u2i(&self, nu: usize) -> usize {
        usize::from(self.units2indx[nu.wrapping_sub(1) & 127])
    }

    #[inline]
    fn i2u(&self, indx: usize) -> usize {
        usize::from(self.indx2units[indx])
    }

    // ---- Sub-allocator ----

    #[inline]
    fn insert_node(&mut self, node: u32, indx: usize) {
        let prev_head = self.free_list[indx];
        self.write_u32(node, prev_head);
        self.free_list[indx] = node;
    }

    #[inline]
    fn remove_node(&mut self, indx: usize) -> u32 {
        let node = self.free_list[indx];
        self.free_list[indx] = self.read_u32(node);
        node
    }

    fn split_block(&mut self, ptr: u32, old_indx: usize, new_indx: usize) {
        let nu = self.i2u(old_indx) - self.i2u(new_indx);
        let ptr = ptr + u2b(self.i2u(new_indx) as u32);
        let mut i = self.u2i(nu);
        if self.i2u(i) != nu {
            i -= 1;
            let k = self.i2u(i);
            self.insert_node(ptr + u2b(k as u32), nu - k - 1);
        }
        self.insert_node(ptr, i);
    }

    fn glue_free_blocks(&mut self) {
        let head = self.align_offset + self.size;
        let mut n = head;

        self.glue_count = 255;

        // Build doubly-linked list of all free blocks.
        for i in 0..PPMD_NUM_INDEXES {
            let nu = self.i2u(i) as u16;
            let mut next = self.free_list[i];
            self.free_list[i] = 0;
            while next != 0 {
                let node = next;
                let next_free = self.read_u32(node);
                self.node_set_next(node, n);
                self.node_set_prev(n, node);
                n = node;
                next = next_free;
                self.node_set_stamp(node, 0);
                self.node_set_nu(node, nu);
            }
        }
        self.node_set_stamp(head, 1);
        self.node_set_next(head, n);
        self.node_set_prev(n, head);
        if self.lo_unit != self.hi_unit {
            self.node_set_stamp(self.lo_unit, 1);
        }

        // Coalesce physically adjacent free blocks.
        while n != head {
            let mut nu = u32::from(self.node_nu(n));
            loop {
                let node2 = n + u2b(nu);
                nu += u32::from(self.node_nu(node2));
                if self.node_stamp(node2) != 0 || nu >= 0x10000 {
                    break;
                }
                let prev2 = self.node_prev(node2);
                let next2 = self.node_next(node2);
                self.node_set_next(prev2, next2);
                self.node_set_prev(next2, prev2);
                self.node_set_nu(n, nu as u16);
            }
            n = self.node_next(n);
        }

        // Re-populate segregated free lists.
        let mut cur = self.node_next(head);
        while cur != head {
            let next = self.node_next(cur);
            let mut node = cur;
            let mut nu = usize::from(self.node_nu(cur));
            while nu > 128 {
                self.insert_node(node, PPMD_NUM_INDEXES - 1);
                nu -= 128;
                node += u2b(128);
            }
            let mut i = self.u2i(nu);
            if self.i2u(i) != nu {
                i -= 1;
                let k = self.i2u(i);
                self.insert_node(node + u2b(k as u32), nu - k - 1);
            }
            self.insert_node(node, i);
            cur = next;
        }
    }

    fn alloc_units_rare(&mut self, indx: usize) -> Option<u32> {
        if self.glue_count == 0 {
            self.glue_free_blocks();
            if self.free_list[indx] != 0 {
                return Some(self.remove_node(indx));
            }
        }
        let mut i = indx;
        loop {
            i += 1;
            if i == PPMD_NUM_INDEXES {
                let num_bytes = u2b(self.i2u(indx) as u32);
                self.glue_count -= 1;
                if self.units_start - self.text > num_bytes {
                    self.units_start -= num_bytes;
                    return Some(self.units_start);
                }
                return None;
            }
            if self.free_list[i] != 0 {
                break;
            }
        }
        let ret_val = self.remove_node(i);
        self.split_block(ret_val, i, indx);
        Some(ret_val)
    }

    #[inline]
    fn alloc_units(&mut self, indx: usize) -> Option<u32> {
        if self.free_list[indx] != 0 {
            return Some(self.remove_node(indx));
        }
        let num_bytes = u2b(self.i2u(indx) as u32);
        if num_bytes <= self.hi_unit - self.lo_unit {
            let ret_val = self.lo_unit;
            self.lo_unit += num_bytes;
            return Some(ret_val);
        }
        self.alloc_units_rare(indx)
    }

    fn shrink_units(&mut self, old_ptr: u32, old_nu: usize, new_nu: usize) -> u32 {
        let i0 = self.u2i(old_nu);
        let i1 = self.u2i(new_nu);
        if i0 == i1 {
            return old_ptr;
        }
        if self.free_list[i1] != 0 {
            let ptr = self.remove_node(i1);
            self.copy_units(ptr, old_ptr, new_nu);
            self.insert_node(old_ptr, i0);
            return ptr;
        }
        self.split_block(old_ptr, i0, i1);
        old_ptr
    }

    // ---- Model lifecycle & updates ----

    fn restart_model(&mut self) {
        self.free_list.fill(0);
        self.text = self.align_offset;
        self.hi_unit = self.text + self.size;
        self.units_start = self.hi_unit - (self.size / 8 / UNIT_SIZE_U32) * 7 * UNIT_SIZE_U32;
        self.lo_unit = self.units_start;
        self.glue_count = 0;

        self.order_fall = self.max_order;
        self.init_rl = -(self.max_order.min(12) as i32) - 1;
        self.run_length = self.init_rl;
        self.prev_success = 0;

        self.hi_unit -= UNIT_SIZE_U32;
        self.min_context = self.hi_unit;
        self.max_context = self.hi_unit;
        self.ctx_set_suffix(self.min_context, 0);
        self.ctx_set_num_stats(self.min_context, 256);
        self.ctx_set_summ_freq(self.min_context, 256 + 1);

        self.found_state = self.lo_unit;
        self.lo_unit += u2b(256 / 2);
        self.ctx_set_stats(self.min_context, self.found_state);
        for i in 0u32..256 {
            self.write_state(
                self.found_state + i * STATE_SIZE_U32,
                PpmdState {
                    symbol: i as u8,
                    freq: 1,
                    successor: 0,
                },
            );
        }

        for (i, bin_row) in self.bin_summ.iter_mut().enumerate() {
            for (k, &esc) in K_INIT_BIN_ESC.iter().enumerate() {
                let val = (PPMD_BIN_SCALE - u32::from(esc) / (i as u32 + 2)) as u16;
                for m in (0..64).step_by(8) {
                    bin_row[k + m] = val;
                }
            }
        }

        for (i, see_row) in self.see[..25].iter_mut().enumerate() {
            let shift = (PPMD_PERIOD_BITS - 4) as u8;
            let summ = ((5 * i + 10) << shift) as u16;
            see_row.fill(PpmdSee {
                summ,
                shift,
                count: 4,
            });
        }
    }

    fn create_successors(&mut self, skip: bool) -> Option<u32> {
        let mut c = self.min_context;
        let up_branch = self.state_successor(self.found_state);
        let found_sym = self.state_symbol(self.found_state);
        let mut num_ps = 0usize;

        if !skip {
            self.succ_ps[num_ps] = self.found_state;
            num_ps += 1;
        }

        loop {
            let suffix = self.ctx_suffix(c);
            if suffix == 0 {
                break;
            }
            c = suffix;
            let (c_ns, _, c_stats, _) = self.read_ctx_header(c);
            let s = if c_ns != 1 {
                let base_off = c_stats as usize;
                let (chunks, _) =
                    self.mem[base_off..base_off + usize::from(c_ns) * 6].as_chunks::<6>();
                let mut found_idx = 0usize;
                for (idx, chunk) in chunks.iter().enumerate() {
                    if chunk[0] == found_sym {
                        found_idx = idx;
                        break;
                    }
                }
                c_stats + (found_idx as u32) * STATE_SIZE_U32
            } else {
                Self::ctx_one_state_ref(c)
            };
            let successor = self.state_successor(s);
            if successor != up_branch {
                c = successor;
                if num_ps == 0 {
                    return Some(c);
                }
                break;
            }
            self.succ_ps[num_ps] = s;
            num_ps += 1;
        }

        let up_symbol = self.mem[up_branch as usize];
        let (c_ns, c_summ, c_stats, _) = self.read_ctx_header(c);
        let up_freq = if c_ns == 1 {
            self.state_freq(Self::ctx_one_state_ref(c))
        } else {
            let base_off = c_stats as usize;
            let (chunks, _) = self.mem[base_off..base_off + usize::from(c_ns) * 6].as_chunks::<6>();
            let mut found_freq = 1u8;
            for chunk in chunks {
                if chunk[0] == up_symbol {
                    found_freq = chunk[1];
                    break;
                }
            }
            let cf = u32::from(found_freq) - 1;
            let s0 = u32::from(c_summ) - u32::from(c_ns) - cf;
            let extra = if 2 * cf <= s0 {
                u32::from(5 * cf > s0)
            } else {
                (2 * cf + 3 * s0 - 1) / (2 * s0)
            };
            (1 + extra) as u8
        };

        let up_state = PpmdState {
            symbol: up_symbol,
            freq: up_freq,
            successor: up_branch + 1,
        };

        while num_ps != 0 {
            let c1 = if self.hi_unit != self.lo_unit {
                self.hi_unit -= UNIT_SIZE_U32;
                self.hi_unit
            } else if self.free_list[0] != 0 {
                self.remove_node(0)
            } else {
                self.alloc_units_rare(0)?
            };
            self.ctx_set_num_stats(c1, 1);
            self.write_state(Self::ctx_one_state_ref(c1), up_state);
            self.ctx_set_suffix(c1, c);
            num_ps -= 1;
            let ps_state = self.succ_ps[num_ps];
            self.state_set_successor(ps_state, c1);
            c = c1;
        }

        Some(c)
    }

    fn update_model(&mut self) {
        let found_st = self.read_state(self.found_state);
        let mut f_successor = found_st.successor;
        let found_sym = found_st.symbol;
        let found_freq_initial = found_st.freq;

        let min_suffix = self.ctx_suffix(self.min_context);
        if found_freq_initial < MAX_FREQ / 4 && min_suffix != 0 {
            let c = min_suffix;
            let (c_ns, c_summ, c_stats, _) = self.read_ctx_header(c);
            if c_ns == 1 {
                let s = Self::ctx_one_state_ref(c);
                let freq = self.state_freq(s);
                if freq < 32 {
                    self.state_set_freq(s, freq + 1);
                }
            } else {
                let base_off = c_stats as usize;
                let (chunks, _) =
                    self.mem[base_off..base_off + usize::from(c_ns) * 6].as_chunks::<6>();
                let mut found_idx = 0usize;
                for (idx, chunk) in chunks.iter().enumerate() {
                    if chunk[0] == found_sym {
                        found_idx = idx;
                        break;
                    }
                }
                let mut s = c_stats + (found_idx as u32) * STATE_SIZE_U32;
                let mut freq = chunks[found_idx][1];
                if found_idx != 0 {
                    let prev = s - STATE_SIZE_U32;
                    if freq >= chunks[found_idx - 1][1] {
                        self.swap_states(s, prev);
                        s = prev;
                        freq = self.state_freq(s);
                    }
                }
                if freq < MAX_FREQ - 9 {
                    self.state_set_freq(s, freq + 2);
                    self.ctx_set_summ_freq(c, c_summ.wrapping_add(2));
                }
            }
        }

        if self.order_fall == 0 {
            let Some(cs) = self.create_successors(true) else {
                self.restart_model();
                return;
            };
            self.min_context = cs;
            self.max_context = cs;
            self.state_set_successor(self.found_state, cs);
            return;
        }

        self.mem[self.text as usize] = found_sym;
        self.text += 1;
        let mut successor = self.text;
        if self.text >= self.units_start {
            self.restart_model();
            return;
        }

        if f_successor != 0 {
            if f_successor <= successor {
                let Some(cs) = self.create_successors(false) else {
                    self.restart_model();
                    return;
                };
                f_successor = cs;
            }
            self.order_fall -= 1;
            if self.order_fall == 0 {
                successor = f_successor;
                if self.max_context != self.min_context {
                    self.text -= 1;
                }
            }
        } else {
            self.state_set_successor(self.found_state, successor);
            f_successor = self.min_context;
        }

        if self.max_context != self.min_context {
            let (min_ns_u16, min_summ, _, _) = self.read_ctx_header(self.min_context);
            let ns = usize::from(min_ns_u16);
            let found_freq = u32::from(self.state_freq(self.found_state));
            let s0 = u32::from(min_summ) - (ns as u32) - (found_freq - 1);

            let mut c = self.max_context;
            while c != self.min_context {
                let (ns1_u16, mut summ, mut c_stats, c_suffix) = self.read_ctx_header(c);
                let ns1 = usize::from(ns1_u16);
                if ns1 != 1 {
                    if (ns1 & 1) == 0 {
                        let old_nu = ns1 >> 1;
                        let i = self.u2i(old_nu);
                        if i != self.u2i(old_nu + 1) {
                            let Some(ptr) = self.alloc_units(i + 1) else {
                                self.restart_model();
                                return;
                            };
                            self.copy_units(ptr, c_stats, old_nu);
                            self.insert_node(c_stats, i);
                            self.ctx_set_stats(c, ptr);
                            c_stats = ptr;
                        }
                    }
                    let add1 = u16::from(2 * ns1 < ns);
                    let add2 = 2 * u16::from((4 * ns1 <= ns) && (usize::from(summ) <= 8 * ns1));
                    summ = summ.wrapping_add(add1).wrapping_add(add2);
                } else {
                    let Some(s) = self.alloc_units(0) else {
                        self.restart_model();
                        return;
                    };
                    let mut st = self.read_state(Self::ctx_one_state_ref(c));
                    self.ctx_set_stats(c, s);
                    c_stats = s;
                    if st.freq < MAX_FREQ / 4 - 1 {
                        st.freq <<= 1;
                    } else {
                        st.freq = MAX_FREQ - 4;
                    }
                    self.write_state(s, st);
                    summ = u16::from(st.freq)
                        .wrapping_add(self.init_esc as u16)
                        .wrapping_add(u16::from(ns > 3));
                }

                let c_summ = u32::from(summ);
                let mut cf = 2 * found_freq * (c_summ + 6);
                let sf = s0 + c_summ;
                let final_summ = if cf < 6 * sf {
                    cf = 1 + u32::from(cf > sf) + u32::from(cf >= 4 * sf);
                    summ.wrapping_add(3)
                } else {
                    cf = 4
                        + u32::from(cf >= 9 * sf)
                        + u32::from(cf >= 12 * sf)
                        + u32::from(cf >= 15 * sf);
                    summ.wrapping_add(cf as u16)
                };
                self.ctx_set_summ_freq(c, final_summ);

                let s = c_stats + (ns1 as u32) * STATE_SIZE_U32;
                self.write_state(
                    s,
                    PpmdState {
                        symbol: found_sym,
                        freq: cf as u8,
                        successor,
                    },
                );
                self.ctx_set_num_stats(c, (ns1 + 1) as u16);

                c = c_suffix;
            }
        }

        self.max_context = f_successor;
        self.min_context = f_successor;
    }

    fn rescale(&mut self) {
        let stats = self.ctx_stats(self.min_context);
        let mut s = self.found_state;
        let tmp = self.read_state(s);
        while s != stats {
            let prev = self.read_state(s - STATE_SIZE_U32);
            self.write_state(s, prev);
            s -= STATE_SIZE_U32;
        }
        self.write_state(stats, tmp);

        let mut esc_freq =
            u32::from(self.ctx_summ_freq(self.min_context)).wrapping_sub(u32::from(tmp.freq));
        let adder = u32::from(self.order_fall != 0);
        let new_first_freq = ((u32::from(tmp.freq) + 4 + adder) >> 1) as u8;
        self.state_set_freq(stats, new_first_freq);
        let mut sum_freq = u32::from(new_first_freq);

        let num_stats = usize::from(self.ctx_num_stats(self.min_context));
        let mut i = num_stats - 1;
        s = stats;
        while i != 0 {
            s += STATE_SIZE_U32;
            let orig_freq = self.state_freq(s);
            esc_freq = esc_freq.wrapping_sub(u32::from(orig_freq));
            let new_freq = ((u32::from(orig_freq) + adder) >> 1) as u8;
            self.state_set_freq(s, new_freq);
            sum_freq += u32::from(new_freq);
            if new_freq > self.state_freq(s - STATE_SIZE_U32) {
                let mut s1 = s;
                let cur = self.read_state(s1);
                loop {
                    let prev = self.read_state(s1 - STATE_SIZE_U32);
                    self.write_state(s1, prev);
                    s1 -= STATE_SIZE_U32;
                    if s1 == stats || cur.freq <= self.state_freq(s1 - STATE_SIZE_U32) {
                        break;
                    }
                }
                self.write_state(s1, cur);
            }
            i -= 1;
        }

        if self.state_freq(s) == 0 {
            let mut zero_count = 0usize;
            loop {
                zero_count += 1;
                s -= STATE_SIZE_U32;
                if self.state_freq(s) != 0 {
                    break;
                }
            }
            esc_freq += zero_count as u32;
            let new_num_stats = num_stats - zero_count;
            self.ctx_set_num_stats(self.min_context, new_num_stats as u16);
            if new_num_stats == 1 {
                let mut sole = self.read_state(stats);
                loop {
                    sole.freq -= sole.freq >> 1;
                    esc_freq >>= 1;
                    if esc_freq <= 1 {
                        break;
                    }
                }
                let indx = self.u2i((num_stats + 1) >> 1);
                self.insert_node(stats, indx);
                let one_ref = Self::ctx_one_state_ref(self.min_context);
                self.found_state = one_ref;
                self.write_state(one_ref, sole);
                return;
            }
            let n0 = (num_stats + 1) >> 1;
            let n1 = (new_num_stats + 1) >> 1;
            if n0 != n1 {
                let shrunk = self.shrink_units(stats, n0, n1);
                self.ctx_set_stats(self.min_context, shrunk);
            }
        }
        let final_summ = (sum_freq + esc_freq - (esc_freq >> 1)) as u16;
        self.ctx_set_summ_freq(self.min_context, final_summ);
        self.found_state = self.ctx_stats(self.min_context);
    }

    #[inline(always)]
    fn make_esc_freq(&mut self, num_masked: usize) -> (SeeRef, u32) {
        let (min_ns_u16, min_summ, _, suffix) = self.read_ctx_header(self.min_context);
        let min_num_stats = usize::from(min_ns_u16);
        let non_masked = min_num_stats - num_masked;
        if min_num_stats != 256 {
            let suffix_num_stats = usize::from(self.ctx_num_stats(suffix));
            let row = usize::from(self.ns2indx[non_masked.wrapping_sub(1) & 255]) & 31;
            let col = (usize::from(non_masked < suffix_num_stats.saturating_sub(min_num_stats))
                + 2 * usize::from(usize::from(min_summ) < 11 * min_num_stats)
                + 4 * usize::from(num_masked > non_masked)
                + self.hi_bits_flag as usize)
                & 15;
            let see = &mut self.see[row][col];
            let r = u32::from(see.summ >> see.shift);
            see.summ = see.summ.wrapping_sub(r as u16);
            let esc_freq = r + u32::from(r == 0);
            (SeeRef::Table(row, col), esc_freq)
        } else {
            (SeeRef::Dummy, 1)
        }
    }

    #[inline(always)]
    fn see_mut(&mut self, r: SeeRef) -> &mut PpmdSee {
        match r {
            SeeRef::Table(row, col) => &mut self.see[row & 31][col & 15],
            SeeRef::Dummy => &mut self.dummy_see,
        }
    }

    #[inline(always)]
    fn bin_summ_indices(&mut self) -> (usize, usize) {
        let (_, one_sym_freq, _, suffix) = self.read_ctx_header(self.min_context);
        let one_sym = one_sym_freq as u8;
        let one_freq = (one_sym_freq >> 8) as u8;
        let found_sym = self.state_symbol(self.found_state);
        let suffix_num_stats = usize::from(self.ctx_num_stats(suffix));

        self.hi_bits_flag = u32::from(self.hb2_flag[usize::from(found_sym)]);
        let row = usize::from(one_freq.wrapping_sub(1)) & 127;
        let col = (self.prev_success as usize
            + usize::from(self.ns2bs_indx[suffix_num_stats.wrapping_sub(1) & 255])
            + self.hi_bits_flag as usize
            + 2 * usize::from(self.hb2_flag[usize::from(one_sym)])
            + (((self.run_length as u32) >> 26) & 0x20) as usize)
            & 63;
        (row, col)
    }

    #[inline(always)]
    fn next_context(&mut self) {
        let c = self.state_successor(self.found_state);
        if self.order_fall == 0 && c > self.text {
            self.min_context = c;
            self.max_context = c;
        } else {
            self.update_model();
        }
    }

    #[inline(always)]
    fn update1(&mut self) {
        let mut s = self.found_state;
        let new_freq = self.state_freq(s) + 4;
        self.state_set_freq(s, new_freq);
        let summ = self.ctx_summ_freq(self.min_context);
        self.ctx_set_summ_freq(self.min_context, summ.wrapping_add(4));
        let prev = s - STATE_SIZE_U32;
        if new_freq > self.state_freq(prev) {
            self.swap_states(s, prev);
            s = prev;
            self.found_state = s;
            if new_freq > MAX_FREQ {
                self.rescale();
            }
        }
        self.next_context();
    }

    #[inline]
    fn update1_0(&mut self) {
        let freq = self.state_freq(self.found_state);
        let summ = self.ctx_summ_freq(self.min_context);
        self.prev_success = u32::from(2 * u32::from(freq) > u32::from(summ));
        self.run_length = self.run_length.wrapping_add(self.prev_success as i32);
        self.ctx_set_summ_freq(self.min_context, summ.wrapping_add(4));
        let new_freq = freq + 4;
        self.state_set_freq(self.found_state, new_freq);
        if new_freq > MAX_FREQ {
            self.rescale();
        }
        self.next_context();
    }

    #[inline]
    fn update_bin(&mut self) {
        let freq = self.state_freq(self.found_state);
        if freq < 128 {
            self.state_set_freq(self.found_state, freq + 1);
        }
        self.prev_success = 1;
        self.run_length = self.run_length.wrapping_add(1);
        self.next_context();
    }

    #[inline]
    fn update2(&mut self) {
        let summ = self.ctx_summ_freq(self.min_context);
        self.ctx_set_summ_freq(self.min_context, summ.wrapping_add(4));
        let new_freq = self.state_freq(self.found_state) + 4;
        self.state_set_freq(self.found_state, new_freq);
        if new_freq > MAX_FREQ {
            self.rescale();
        }
        self.run_length = self.init_rl;
        self.update_model();
    }

    // ---- Decoding & Encoding ----

    /// Decodes one symbol using `rc` and `reader` (`Ppmd7_DecodeSymbol`).
    ///
    /// Returns:
    /// - `Ok(Some(byte))` for a decoded byte (`0..=255`).
    /// - `Ok(None)` when the PPMd7 end-of-stream marker (`-1`) is decoded.
    /// - `Err(PpmdError::CorruptStream)` when range-coder counts are out of range (`-2`).
    #[inline]
    pub fn decode_symbol<D: PpmdRangeDecoder, R: ByteIn>(
        &mut self,
        rc: &mut D,
        reader: &mut R,
    ) -> Result<Option<u8>, PpmdError> {
        if !self.initialized || self.mem.is_empty() {
            return Err(PpmdError::NotInitialized);
        }
        self.decode_symbol_inner(rc, reader)
    }

    /// Decodes up to `out.len()` bytes into `out`, returning `(bytes_written, hit_eof)`.
    pub fn decode_bytes<D: PpmdRangeDecoder, R: ByteIn>(
        &mut self,
        rc: &mut D,
        reader: &mut R,
        out: &mut [u8],
    ) -> Result<(usize, bool), PpmdError> {
        if !self.initialized || self.mem.is_empty() {
            return Err(PpmdError::NotInitialized);
        }
        let mut produced = 0usize;
        for slot in out.iter_mut() {
            match self.decode_symbol_inner(rc, reader)? {
                Some(sym) => {
                    *slot = sym;
                    produced += 1;
                }
                None => return Ok((produced, true)),
            }
        }
        Ok((produced, false))
    }

    #[inline(always)]
    fn decode_symbol_inner<D: PpmdRangeDecoder, R: ByteIn>(
        &mut self,
        rc: &mut D,
        reader: &mut R,
    ) -> Result<Option<u8>, PpmdError> {
        let min_ctx = self.min_context;
        let (min_ns_u16, min_summ, base_stats, _) = self.read_ctx_header(min_ctx);
        let min_num_stats = usize::from(min_ns_u16);

        let mask_gen = if min_num_stats != 1 {
            let summ_freq = u32::from(min_summ);
            let count = rc
                .get_threshold(summ_freq)
                .ok_or(PpmdError::CorruptStream)?;
            let base_off = base_stats as usize;
            let states_bytes = &self.mem[base_off..base_off + min_num_stats * 6];
            let (chunks, _) = states_bytes.as_chunks::<6>();
            let first_freq = u32::from(chunks[0][1]);
            if count < first_freq {
                let symbol = chunks[0][0];
                rc.decode(reader, 0, first_freq);
                self.found_state = base_stats;
                self.update1_0();
                return Ok(Some(symbol));
            }
            self.prev_success = 0;
            let mut hi_cnt = first_freq;
            let mut hit: Option<(usize, u32, u8)> = None;
            for (idx, chunk) in chunks[1..].iter().enumerate() {
                let freq = u32::from(chunk[1]);
                hi_cnt += freq;
                if hi_cnt > count {
                    hit = Some((idx + 1, freq, chunk[0]));
                    break;
                }
            }
            if let Some((idx, freq, symbol)) = hit {
                rc.decode(reader, hi_cnt - freq, freq);
                self.found_state = base_stats + (idx as u32) * STATE_SIZE_U32;
                self.update1();
                return Ok(Some(symbol));
            }
            if count >= summ_freq || hi_cnt >= summ_freq {
                return Err(PpmdError::CorruptStream);
            }
            self.hi_bits_flag =
                u32::from(self.hb2_flag[usize::from(self.state_symbol(self.found_state))]);
            rc.decode(reader, hi_cnt, summ_freq - hi_cnt);

            let gen = self.next_char_mask_gen();
            let states_bytes = &self.mem[base_off..base_off + min_num_stats * 6];
            let (chunks, _) = states_bytes.as_chunks::<6>();
            for chunk in chunks {
                self.char_mask[usize::from(chunk[0])] = gen;
            }
            gen
        } else {
            let (row, col) = self.bin_summ_indices();
            let prob = self.bin_summ[row & 127][col & 63];
            let one_sym = min_summ as u8;
            if rc.decode_bit(reader, u32::from(prob))? == 0 {
                self.bin_summ[row & 127][col & 63] = ppmd_update_prob_0(prob);
                self.found_state = Self::ctx_one_state_ref(min_ctx);
                self.update_bin();
                return Ok(Some(one_sym));
            }
            let updated = ppmd_update_prob_1(prob);
            self.bin_summ[row & 127][col & 63] = updated;
            self.init_esc = u32::from(PPMD_K_EXP_ESCAPE[usize::from(updated >> 10)]);
            let gen = self.next_char_mask_gen();
            self.char_mask[usize::from(one_sym)] = gen;
            self.prev_success = 0;
            gen
        };

        self.decode_symbol_escape(rc, reader, mask_gen)
    }

    fn decode_symbol_escape<D: PpmdRangeDecoder, R: ByteIn>(
        &mut self,
        rc: &mut D,
        reader: &mut R,
        mask_gen: u8,
    ) -> Result<Option<u8>, PpmdError> {
        loop {
            let num_masked = usize::from(self.ctx_num_stats(self.min_context));
            let cur_num_stats = loop {
                self.order_fall += 1;
                let suffix = self.ctx_suffix(self.min_context);
                if suffix == 0 {
                    return Ok(None);
                }
                self.min_context = suffix;
                let ns = usize::from(self.ctx_num_stats(self.min_context));
                if ns != num_masked {
                    break ns;
                }
            };

            let num = cur_num_stats
                .checked_sub(num_masked)
                .ok_or(PpmdError::CorruptStream)?;
            let mut hi_cnt = 0u32;
            let base_stats = self.ctx_stats(self.min_context);
            let base_off = base_stats as usize;
            let states_bytes = &self.mem[base_off..base_off + cur_num_stats * 6];
            let (chunks, _) = states_bytes.as_chunks::<6>();
            let mut i = 0usize;
            for (idx, chunk) in chunks.iter().enumerate() {
                let sym = chunk[0];
                let freq = chunk[1];
                let unmasked = u32::from(self.char_mask[usize::from(sym)] != mask_gen);
                let mask = 0u32.wrapping_sub(unmasked);
                hi_cnt += u32::from(freq) & mask;
                let slot = i & 255;
                self.ps[slot] = base_stats + (idx as u32) * STATE_SIZE_U32;
                self.ps_freq[slot] = freq;
                i += unmasked as usize;
                if i == num {
                    break;
                }
            }
            if i != num {
                return Err(PpmdError::CorruptStream);
            }

            let (see_ref, esc_freq) = self.make_esc_freq(num_masked);
            let freq_sum = esc_freq + hi_cnt;
            let count = rc.get_threshold(freq_sum).ok_or(PpmdError::CorruptStream)?;

            if count < hi_cnt {
                let mut acc = 0u32;
                let mut picked_idx = 0usize;
                for (idx, &f_u8) in self.ps_freq[..num].iter().enumerate() {
                    acc += u32::from(f_u8);
                    if acc > count {
                        picked_idx = idx;
                        break;
                    }
                }
                let picked = self.ps[picked_idx & 255];
                let picked_freq = u32::from(self.ps_freq[picked_idx & 255]);
                rc.decode(reader, acc - picked_freq, picked_freq);
                self.see_mut(see_ref).update();
                self.found_state = picked;
                let symbol = self.state_symbol(picked);
                self.update2();
                return Ok(Some(symbol));
            }
            if count >= freq_sum {
                return Err(PpmdError::CorruptStream);
            }
            rc.decode(reader, hi_cnt, freq_sum - hi_cnt);
            let see = self.see_mut(see_ref);
            see.summ = see.summ.wrapping_add(freq_sum as u16);
            for idx in 0..i {
                let sym = self.state_symbol(self.ps[idx]);
                self.char_mask[usize::from(sym)] = mask_gen;
            }
        }
    }

    /// Encodes a single byte using the 7zip range encoder (`Ppmd7_EncodeSymbol`).
    #[inline]
    pub fn encode_symbol<W: ByteOut>(
        &mut self,
        rc: &mut Ppmd7zRangeEnc,
        writer: &mut W,
        symbol: u8,
    ) -> Result<(), PpmdError> {
        if !self.initialized || self.mem.is_empty() {
            return Err(PpmdError::NotInitialized);
        }
        self.encode_symbol_byte(rc, writer, symbol);
        Ok(())
    }

    /// Encodes a slice of bytes using the 7zip range encoder.
    pub fn encode_bytes<W: ByteOut>(
        &mut self,
        rc: &mut Ppmd7zRangeEnc,
        writer: &mut W,
        data: &[u8],
    ) -> Result<(), PpmdError> {
        if !self.initialized || self.mem.is_empty() {
            return Err(PpmdError::NotInitialized);
        }
        for &b in data {
            self.encode_symbol_byte(rc, writer, b);
        }
        Ok(())
    }

    /// Encodes the PPMd7 end-of-stream marker (`symbol = -1`).
    #[inline]
    pub fn encode_end_marker<W: ByteOut>(
        &mut self,
        rc: &mut Ppmd7zRangeEnc,
        writer: &mut W,
    ) -> Result<(), PpmdError> {
        self.encode_symbol_opt(rc, writer, None)
    }

    #[inline(always)]
    fn encode_symbol_byte<W: ByteOut>(
        &mut self,
        rc: &mut Ppmd7zRangeEnc,
        writer: &mut W,
        target: u8,
    ) {
        let min_ctx = self.min_context;
        let (min_ns_u16, min_summ, base_stats, _) = self.read_ctx_header(min_ctx);
        let min_num_stats = usize::from(min_ns_u16);

        let mask_gen = if min_num_stats != 1 {
            let summ_freq = u32::from(min_summ);
            let base_off = base_stats as usize;
            let states_bytes = &self.mem[base_off..base_off + min_num_stats * 6];
            let (chunks, _) = states_bytes.as_chunks::<6>();
            let first_freq = u32::from(chunks[0][1]);
            if chunks[0][0] == target {
                rc.encode(writer, 0, first_freq, summ_freq);
                self.found_state = base_stats;
                self.update1_0();
                return;
            }
            self.prev_success = 0;
            let mut sum = first_freq;
            let mut hit: Option<(usize, u32)> = None;
            for (idx, chunk) in chunks[1..].iter().enumerate() {
                let freq = u32::from(chunk[1]);
                if chunk[0] == target {
                    hit = Some((idx + 1, freq));
                    break;
                }
                sum += freq;
            }
            if let Some((idx, freq)) = hit {
                rc.encode(writer, sum, freq, summ_freq);
                self.found_state = base_stats + (idx as u32) * STATE_SIZE_U32;
                self.update1();
                return;
            }

            self.hi_bits_flag =
                u32::from(self.hb2_flag[usize::from(self.state_symbol(self.found_state))]);
            let gen = self.next_char_mask_gen();
            let states_bytes = &self.mem[base_off..base_off + min_num_stats * 6];
            let (chunks, _) = states_bytes.as_chunks::<6>();
            for chunk in chunks {
                self.char_mask[usize::from(chunk[0])] = gen;
            }
            rc.encode(writer, sum, summ_freq - sum, summ_freq);
            gen
        } else {
            let (row, col) = self.bin_summ_indices();
            let prob = self.bin_summ[row & 127][col & 63];
            let one_sym = min_summ as u8;
            if one_sym == target {
                rc.encode_bit_0(writer, u32::from(prob));
                self.bin_summ[row & 127][col & 63] = ppmd_update_prob_0(prob);
                self.found_state = Self::ctx_one_state_ref(min_ctx);
                self.update_bin();
                return;
            }
            rc.encode_bit_1(writer, u32::from(prob));
            let updated = ppmd_update_prob_1(prob);
            self.bin_summ[row & 127][col & 63] = updated;
            self.init_esc = u32::from(PPMD_K_EXP_ESCAPE[usize::from(updated >> 10)]);
            let gen = self.next_char_mask_gen();
            self.char_mask[usize::from(one_sym)] = gen;
            self.prev_success = 0;
            gen
        };

        self.encode_symbol_escape(rc, writer, Some(target), mask_gen);
    }

    fn encode_symbol_opt<W: ByteOut>(
        &mut self,
        rc: &mut Ppmd7zRangeEnc,
        writer: &mut W,
        symbol: Option<u8>,
    ) -> Result<(), PpmdError> {
        if !self.initialized || self.mem.is_empty() {
            return Err(PpmdError::NotInitialized);
        }
        if let Some(b) = symbol {
            self.encode_symbol_byte(rc, writer, b);
            return Ok(());
        }

        let min_ctx = self.min_context;
        let min_num_stats = usize::from(self.ctx_num_stats(min_ctx));

        let mask_gen = if min_num_stats != 1 {
            let base_stats = self.ctx_stats(min_ctx);
            let summ_freq = u32::from(self.ctx_summ_freq(min_ctx));
            self.prev_success = 0;
            let base_off = base_stats as usize;
            let gen = self.next_char_mask_gen();
            let mut sum = 0u32;
            let states_bytes = &self.mem[base_off..base_off + min_num_stats * 6];
            let (chunks, _) = states_bytes.as_chunks::<6>();
            for chunk in chunks {
                sum += u32::from(chunk[1]);
                self.char_mask[usize::from(chunk[0])] = gen;
            }
            self.hi_bits_flag =
                u32::from(self.hb2_flag[usize::from(self.state_symbol(self.found_state))]);
            rc.encode(writer, sum, summ_freq - sum, summ_freq);
            gen
        } else {
            let (row, col) = self.bin_summ_indices();
            let prob = self.bin_summ[row][col];
            let one_ref = Self::ctx_one_state_ref(min_ctx);
            let one_sym = self.state_symbol(one_ref);
            rc.encode_bit_1(writer, u32::from(prob));
            let updated = ppmd_update_prob_1(prob);
            self.bin_summ[row][col] = updated;
            self.init_esc = u32::from(PPMD_K_EXP_ESCAPE[usize::from(updated >> 10)]);
            let gen = self.next_char_mask_gen();
            self.char_mask[usize::from(one_sym)] = gen;
            self.prev_success = 0;
            gen
        };

        self.encode_symbol_escape(rc, writer, None, mask_gen);
        Ok(())
    }

    fn encode_symbol_escape<W: ByteOut>(
        &mut self,
        rc: &mut Ppmd7zRangeEnc,
        writer: &mut W,
        target: Option<u8>,
        mask_gen: u8,
    ) {
        loop {
            let num_masked = usize::from(self.ctx_num_stats(self.min_context));
            let cur_num_stats = loop {
                self.order_fall += 1;
                let suffix = self.ctx_suffix(self.min_context);
                if suffix == 0 {
                    return; // EndMarker (symbol = -1)
                }
                self.min_context = suffix;
                let ns = usize::from(self.ctx_num_stats(self.min_context));
                if ns != num_masked {
                    break ns;
                }
            };

            let (see_ref, esc_freq) = self.make_esc_freq(num_masked);
            let base_stats = self.ctx_stats(self.min_context);
            let base_off = base_stats as usize;
            let states_bytes = &self.mem[base_off..base_off + cur_num_stats * 6];
            let (chunks, _) = states_bytes.as_chunks::<6>();
            let mut sum = 0u32;

            if let Some(target_b) = target {
                let mut found: Option<(usize, u32, u32)> = None;
                for (idx, chunk) in chunks.iter().enumerate() {
                    let cur = chunk[0];
                    if cur == target_b {
                        let low = sum;
                        let s1_freq = u32::from(chunk[1]);
                        for tail in &chunks[idx..] {
                            let unmasked =
                                u32::from(self.char_mask[usize::from(tail[0])] != mask_gen);
                            sum += u32::from(tail[1]) & 0u32.wrapping_sub(unmasked);
                        }
                        found = Some((idx, low, s1_freq));
                        break;
                    }
                    let unmasked = u32::from(self.char_mask[usize::from(cur)] != mask_gen);
                    sum += u32::from(chunk[1]) & 0u32.wrapping_sub(unmasked);
                    self.char_mask[usize::from(cur)] = mask_gen;
                }
                if let Some((idx, low, s1_freq)) = found {
                    rc.encode(writer, low, s1_freq, sum + esc_freq);
                    self.see_mut(see_ref).update();
                    self.found_state = base_stats + (idx as u32) * STATE_SIZE_U32;
                    self.update2();
                    return;
                }
            } else {
                for chunk in chunks {
                    let cur = chunk[0];
                    let unmasked = u32::from(self.char_mask[usize::from(cur)] != mask_gen);
                    sum += u32::from(chunk[1]) & 0u32.wrapping_sub(unmasked);
                    self.char_mask[usize::from(cur)] = mask_gen;
                }
            }

            rc.encode(writer, sum, esc_freq, sum + esc_freq);
            let see = self.see_mut(see_ref);
            see.summ = see.summ.wrapping_add((sum + esc_freq) as u16);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ppmd::common::SliceByteIn;

    fn encode_7z(data: &[u8], order: u32, mem_size: u32, with_end_marker: bool) -> Vec<u8> {
        let mut model = Ppmd7::new(order, mem_size).expect("create encoder model");
        let mut rc = Ppmd7zRangeEnc::new();
        let mut out = Vec::new();
        for &b in data {
            model
                .encode_symbol(&mut rc, &mut out, b)
                .expect("encode byte");
        }
        if with_end_marker {
            model
                .encode_end_marker(&mut rc, &mut out)
                .expect("encode end marker");
        }
        rc.flush_data(&mut out);
        out
    }

    fn decode_7z_exact_len(
        encoded: &[u8],
        expected_len: usize,
        order: u32,
        mem_size: u32,
    ) -> Vec<u8> {
        let mut model = Ppmd7::new(order, mem_size).expect("create decoder model");
        let mut rc = Ppmd7zRangeDec::new();
        let mut reader = SliceByteIn::new(encoded);
        rc.init(&mut reader).expect("init 7z range decoder");
        let mut out = Vec::with_capacity(expected_len);
        for _ in 0..expected_len {
            let b = model
                .decode_symbol(&mut rc, &mut reader)
                .expect("decode byte")
                .expect("unexpected end marker");
            out.push(b);
        }
        assert!(
            !reader.overconsumed(),
            "7z decoder unexpectedly overconsumed input"
        );
        out
    }

    fn decode_7z_until_end_marker(encoded: &[u8], order: u32, mem_size: u32) -> (Vec<u8>, bool) {
        let mut model = Ppmd7::new(order, mem_size).expect("create decoder model");
        let mut rc = Ppmd7zRangeDec::new();
        let mut reader = SliceByteIn::new(encoded);
        rc.init(&mut reader).expect("init 7z range decoder");
        let mut out = Vec::new();
        while let Some(b) = model
            .decode_symbol(&mut rc, &mut reader)
            .expect("decode symbol")
        {
            out.push(b);
        }
        (out, rc.is_finished_ok())
    }

    /// Minimal carryless RAR4 range encoder for testing `Ppmd7RarRangeDec`.
    struct TestRarRangeEnc {
        low: u32,
        range: u32,
    }

    impl TestRarRangeEnc {
        fn new() -> Self {
            Self {
                low: 0,
                range: 0xFFFF_FFFF,
            }
        }

        fn normalize(&mut self, out: &mut Vec<u8>) {
            loop {
                if (self.low ^ self.low.wrapping_add(self.range)) >= K_TOP_VALUE {
                    if self.range >= RAR_RANGE_BOTTOM {
                        break;
                    }
                    self.range = self.low.wrapping_neg() & (RAR_RANGE_BOTTOM - 1);
                }
                out.push((self.low >> 24) as u8);
                self.range <<= 8;
                self.low <<= 8;
            }
        }

        fn encode(&mut self, out: &mut Vec<u8>, start: u32, size: u32, total: u32) {
            self.range /= total;
            self.low = self.low.wrapping_add(start.wrapping_mul(self.range));
            self.range = self.range.wrapping_mul(size);
            self.normalize(out);
        }

        fn flush(&mut self, out: &mut Vec<u8>) {
            for _ in 0..4 {
                out.push((self.low >> 24) as u8);
                self.low <<= 8;
            }
        }
    }

    /// Encodes `data` with a `Ppmd7` model driving the RAR4 carryless range coder.
    fn encode_rar(data: &[u8], order: u32, mem_size: u32) -> Vec<u8> {
        let mut model = Ppmd7::new(order, mem_size).expect("create rar model");
        let mut rc = TestRarRangeEnc::new();
        let mut out = Vec::new();
        for &symbol in data {
            let mut char_mask = [true; 256];
            let min_num_stats = usize::from(model.ctx_num_stats(model.min_context));
            if min_num_stats != 1 {
                let mut s = model.ctx_stats(model.min_context);
                let summ_freq = u32::from(model.ctx_summ_freq(model.min_context));
                let first_freq = u32::from(model.state_freq(s));
                if model.state_symbol(s) == symbol {
                    rc.encode(&mut out, 0, first_freq, summ_freq);
                    model.found_state = s;
                    model.update1_0();
                    continue;
                }
                model.prev_success = 0;
                let mut sum = first_freq;
                let mut found = false;
                for _ in 0..(min_num_stats - 1) {
                    s += STATE_SIZE_U32;
                    let freq = u32::from(model.state_freq(s));
                    if model.state_symbol(s) == symbol {
                        rc.encode(&mut out, sum, freq, summ_freq);
                        model.found_state = s;
                        model.update1();
                        found = true;
                        break;
                    }
                    sum += freq;
                }
                if found {
                    continue;
                }
                model.hi_bits_flag =
                    u32::from(model.hb2_flag[usize::from(model.state_symbol(model.found_state))]);
                let base_stats = model.ctx_stats(model.min_context);
                for idx in 0..min_num_stats {
                    let sym = model.state_symbol(base_stats + (idx as u32) * STATE_SIZE_U32);
                    char_mask[usize::from(sym)] = false;
                }
                rc.encode(&mut out, sum, summ_freq - sum, summ_freq);
            } else {
                let (row, col) = model.bin_summ_indices();
                let prob = model.bin_summ[row][col];
                let one_ref = Ppmd7::ctx_one_state_ref(model.min_context);
                let one_sym = model.state_symbol(one_ref);
                if one_sym == symbol {
                    rc.encode(&mut out, 0, u32::from(prob), PPMD_BIN_SCALE);
                    model.bin_summ[row][col] = ppmd_update_prob_0(prob);
                    model.found_state = one_ref;
                    model.update_bin();
                    continue;
                }
                rc.encode(
                    &mut out,
                    u32::from(prob),
                    PPMD_BIN_SCALE - u32::from(prob),
                    PPMD_BIN_SCALE,
                );
                let updated = ppmd_update_prob_1(prob);
                model.bin_summ[row][col] = updated;
                model.init_esc = u32::from(PPMD_K_EXP_ESCAPE[usize::from(updated >> 10)]);
                char_mask[usize::from(one_sym)] = false;
                model.prev_success = 0;
            }

            loop {
                let num_masked = usize::from(model.ctx_num_stats(model.min_context));
                let cur_num_stats = loop {
                    model.order_fall += 1;
                    let suffix = model.ctx_suffix(model.min_context);
                    assert_ne!(suffix, 0);
                    model.min_context = suffix;
                    let ns = usize::from(model.ctx_num_stats(model.min_context));
                    if ns != num_masked {
                        break ns;
                    }
                };
                let (see_ref, esc_freq) = model.make_esc_freq(num_masked);
                let mut s = model.ctx_stats(model.min_context);
                let mut sum = 0u32;
                let mut remaining = cur_num_stats;
                let mut matched = false;
                while remaining != 0 {
                    let cur = model.state_symbol(s);
                    if cur == symbol {
                        let low = sum;
                        let s1 = s;
                        let s1_freq = u32::from(model.state_freq(s1));
                        while remaining != 0 {
                            let sym = model.state_symbol(s);
                            if char_mask[usize::from(sym)] {
                                sum += u32::from(model.state_freq(s));
                            }
                            s += STATE_SIZE_U32;
                            remaining -= 1;
                        }
                        rc.encode(&mut out, low, s1_freq, sum + esc_freq);
                        model.see_mut(see_ref).update();
                        model.found_state = s1;
                        model.update2();
                        matched = true;
                        break;
                    }
                    if char_mask[usize::from(cur)] {
                        sum += u32::from(model.state_freq(s));
                    }
                    char_mask[usize::from(cur)] = false;
                    s += STATE_SIZE_U32;
                    remaining -= 1;
                }
                if matched {
                    break;
                }
                rc.encode(&mut out, sum, esc_freq, sum + esc_freq);
                let see = model.see_mut(see_ref);
                see.summ = see.summ.wrapping_add((sum + esc_freq) as u16);
            }
        }
        rc.flush(&mut out);
        out
    }

    #[test]
    fn roundtrip_7z_basic_and_end_marker() {
        let samples: &[&[u8]] = &[
            b"",
            b"a",
            b"\x00",
            b"\xff",
            b"Hello, PPMd7 world! Hello, PPMd7 world! Hello, PPMd7 world!",
            b"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        ];
        for &sample in samples {
            let enc = encode_7z(sample, 6, 1 << 16, false);
            assert_eq!(enc[0], 0, "7z range encoder must emit leading 0x00 byte");
            let dec = decode_7z_exact_len(&enc, sample.len(), 6, 1 << 16);
            assert_eq!(dec, sample);

            let enc_em = encode_7z(sample, 6, 1 << 16, true);
            let (dec_em, finished_ok) = decode_7z_until_end_marker(&enc_em, 6, 1 << 16);
            assert_eq!(dec_em, sample);
            assert!(finished_ok, "expected RangeDec::is_finished_ok() == true");
        }
    }

    #[test]
    fn roundtrip_7z_all_byte_values_and_orders() {
        let mut payload = Vec::with_capacity(4096);
        for rep in 0..16u8 {
            for b in 0..=255u8 {
                payload.push(b.wrapping_add(rep));
            }
        }
        for &order in &[PPMD7_MIN_ORDER, 3, 6, 12, 16, 32, PPMD7_MAX_ORDER] {
            let enc = encode_7z(&payload, order, 1 << 16, true);
            let (dec, finished_ok) = decode_7z_until_end_marker(&enc, order, 1 << 16);
            assert_eq!(dec, payload, "mismatch for order={order}");
            assert!(
                finished_ok,
                "range decoder did not finish cleanly for order={order}"
            );
        }
    }

    #[test]
    fn roundtrip_7z_min_memory_stresses_glue_shrink_and_restart() {
        // Minimum memory (2048 bytes) with 64 KiB of mixed structured + pseudo-random
        // data forces repeated GlueFreeBlocks, ShrinkUnits, SplitBlock, and RestartModel.
        let mut data = Vec::with_capacity(65536);
        let mut state: u64 = 0x9E37_79B9_7F4A_7C15;
        for i in 0..65536usize {
            let b = match (i / 1024) % 4 {
                0 => b"The quick brown fox jumps over the lazy dog.\n"[i % 45],
                1 => (i % 13) as u8,
                2 => {
                    state = state
                        .wrapping_mul(6364136223846793005)
                        .wrapping_add(1442695040888963407);
                    (state >> 33) as u8
                }
                _ => {
                    if i % 7 == 0 {
                        0xFF
                    } else {
                        0x41 + ((i / 7) % 4) as u8
                    }
                }
            };
            data.push(b);
        }

        for &(order, mem_size) in &[
            (2, PPMD7_MIN_MEM_SIZE),
            (6, PPMD7_MIN_MEM_SIZE),
            (16, 4096),
            (6, 4099), // non-4-byte-aligned size to test AlignOffset
            (6, 4101),
            (6, 4102),
            (6, 4103),
        ] {
            let enc = encode_7z(&data, order, mem_size, true);
            let (dec, finished_ok) = decode_7z_until_end_marker(&enc, order, mem_size);
            assert_eq!(
                dec, data,
                "stress roundtrip failed for order={order}, mem={mem_size}"
            );
            assert!(finished_ok);
        }
    }

    #[test]
    fn roundtrip_7z_compression_actually_compresses_text() {
        let text =
            b"libarchive safe pure-Rust PPMd7 statistical compressor test text. ".repeat(200);
        let enc = encode_7z(&text, PPMD7_DEFAULT_ORDER, 1 << 20, true);
        assert!(
            enc.len() < text.len() / 10,
            "expected strong compression, got {} -> {} bytes",
            text.len(),
            enc.len()
        );
        let (dec, finished_ok) = decode_7z_until_end_marker(&enc, PPMD7_DEFAULT_ORDER, 1 << 20);
        assert_eq!(dec, text);
        assert!(finished_ok);
    }

    fn fnv1a64(bytes: &[u8]) -> u64 {
        let mut h: u64 = 14695981039346656037;
        for &b in bytes {
            h ^= u64::from(b);
            h = h.wrapping_mul(1099511628211);
        }
        h
    }

    #[test]
    fn bit_exact_parity_with_c_libarchive_ppmd7() {
        // Exact reference bytes produced by libarchive's archive_ppmd7.c
        let hello = b"Hello, PPMd7 world! Hello, PPMd7 world! Hello, PPMd7 world!";
        let expected_hello: &[u8] = &[
            0x00, 0x48, 0x1f, 0x4c, 0x17, 0x08, 0x37, 0x31, 0xb7, 0x6b, 0x86, 0x01, 0xbc, 0xf6,
            0x4a, 0x1e, 0xfe, 0xb9, 0x26, 0x73, 0x15, 0x5b, 0x2b, 0xac, 0xa0, 0xe7, 0x00,
        ];
        let enc_hello = encode_7z(hello, 6, 1 << 16, true);
        assert_eq!(enc_hello, expected_hello);
        assert_eq!(fnv1a64(&enc_hello), 0xa32f_3103_4b1b_9dac);
        let (dec_hello, ok) = decode_7z_until_end_marker(expected_hello, 6, 1 << 16);
        assert_eq!(dec_hello, hello);
        assert!(ok);

        // 64 KiB stress payload exercising GlueFreeBlocks, ShrinkUnits, SplitBlock, RestartModel,
        // and non-4-byte-aligned memory sizes — verified bit-for-bit against archive_ppmd7.c.
        let mut data = Vec::with_capacity(65536);
        let mut state: u64 = 0x9E37_79B9_7F4A_7C15;
        for i in 0..65536usize {
            let b = match (i / 1024) % 4 {
                0 => b"The quick brown fox jumps over the lazy dog.\n"[i % 45],
                1 => (i % 13) as u8,
                2 => {
                    state = state
                        .wrapping_mul(6364136223846793005)
                        .wrapping_add(1442695040888963407);
                    (state >> 33) as u8
                }
                _ => {
                    if i % 7 == 0 {
                        0xFF
                    } else {
                        0x41 + ((i / 7) % 4) as u8
                    }
                }
            };
            data.push(b);
        }

        let cases = [
            (6u32, 2048u32, 49162usize, 0x77f6_0dee_76d0_da08u64),
            (16, 4096, 34392, 0x5189_5fc5_4dd6_12cb),
            (6, 4099, 27587, 0xf32d_5a32_e274_ea4d),
        ];
        for (order, mem, exp_len, exp_hash) in cases {
            let enc = encode_7z(&data, order, mem, true);
            assert_eq!(
                enc.len(),
                exp_len,
                "length mismatch for order={order}, mem={mem}"
            );
            assert_eq!(
                fnv1a64(&enc),
                exp_hash,
                "FNV-1a mismatch against C archive_ppmd7.c for order={order}, mem={mem}"
            );
        }
    }

    #[test]
    fn roundtrip_rar4_range_decoder_small_and_large_payloads() {
        let mut data = Vec::with_capacity(32768);
        let mut state: u64 = 0x1234_5678_9ABC_DEF0;
        for i in 0..32768usize {
            let b = match (i / 512) % 3 {
                0 => b"RAR4 PPMd7 carryless range coder verification block!\n"[i % 53],
                1 => (i & 3) as u8,
                _ => {
                    state = state
                        .wrapping_mul(2862933555777941757)
                        .wrapping_add(3037000493);
                    (state >> 24) as u8
                }
            };
            data.push(b);
        }

        for &(order, mem_size) in &[
            (2, PPMD7_MIN_MEM_SIZE),
            (6, 4096),
            (16, 1 << 16),
            (32, 1 << 16),
        ] {
            let encoded = encode_rar(&data, order, mem_size);
            let mut model = Ppmd7::new(order, mem_size).expect("create rar decoder");
            let mut rc = Ppmd7RarRangeDec::new();
            let mut reader = SliceByteIn::new(&encoded);
            rc.init(&mut reader).expect("init rar range decoder");

            let mut decoded = Vec::with_capacity(data.len());
            for _ in 0..data.len() {
                let sym = model
                    .decode_symbol(&mut rc, &mut reader)
                    .expect("decode rar symbol")
                    .expect("unexpected end marker");
                decoded.push(sym);
            }
            assert_eq!(
                decoded, data,
                "RAR4 roundtrip failed for order={order}, mem={mem_size}"
            );
        }
    }

    #[test]
    fn streaming_chunked_decoding_matches_full_slice() {
        let data =
            b"Streaming chunk-by-chunk decoding check across range-coder refills! ".repeat(50);
        let encoded = encode_7z(&data, 6, 1 << 16, true);

        let mut model = Ppmd7::new(6, 1 << 16).unwrap();
        let mut rc = Ppmd7zRangeDec::new();

        // Feed the stream 1 byte at a time via a stateful cursor.
        struct OneByOne<'a> {
            buf: &'a [u8],
            pos: usize,
        }
        impl ByteIn for OneByOne<'_> {
            fn read_byte(&mut self) -> u8 {
                if self.pos < self.buf.len() {
                    let b = self.buf[self.pos];
                    self.pos += 1;
                    b
                } else {
                    0
                }
            }
        }

        let mut reader = OneByOne {
            buf: &encoded,
            pos: 0,
        };
        rc.init(&mut reader).unwrap();
        let mut out = Vec::new();
        while let Some(b) = model.decode_symbol(&mut rc, &mut reader).unwrap() {
            out.push(b);
        }
        assert_eq!(out, data);
        assert!(rc.is_finished_ok());
    }

    #[test]
    fn parameter_and_allocation_bounds_are_enforced() {
        assert_eq!(
            Ppmd7::new(1, PPMD7_MIN_MEM_SIZE).err(),
            Some(PpmdError::InvalidOrder {
                order: 1,
                min: PPMD7_MIN_ORDER,
                max: PPMD7_MAX_ORDER,
            })
        );
        assert_eq!(
            Ppmd7::new(65, PPMD7_MIN_MEM_SIZE).err(),
            Some(PpmdError::InvalidOrder {
                order: 65,
                min: PPMD7_MIN_ORDER,
                max: PPMD7_MAX_ORDER,
            })
        );
        assert_eq!(
            Ppmd7::new(6, PPMD7_MIN_MEM_SIZE - 1).err(),
            Some(PpmdError::InvalidMemorySize {
                size: PPMD7_MIN_MEM_SIZE - 1,
                min: PPMD7_MIN_MEM_SIZE,
                max: DEFAULT_MAX_MEM_SIZE,
            })
        );
        assert_eq!(
            Ppmd7::new(6, DEFAULT_MAX_MEM_SIZE + 1).err(),
            Some(PpmdError::InvalidMemorySize {
                size: DEFAULT_MAX_MEM_SIZE + 1,
                min: PPMD7_MIN_MEM_SIZE,
                max: DEFAULT_MAX_MEM_SIZE,
            })
        );
        assert_eq!(
            Ppmd7::new_with_limit(6, 16384, 8192).err(),
            Some(PpmdError::InvalidMemorySize {
                size: 16384,
                min: PPMD7_MIN_MEM_SIZE,
                max: 8192,
            })
        );

        let mut model = Ppmd7::construct();
        assert!(!model.was_allocated());
        assert_eq!(model.init(6), Err(PpmdError::NotInitialized));

        let mut rc = Ppmd7zRangeEnc::new();
        let mut out = Vec::new();
        assert_eq!(
            model.encode_symbol(&mut rc, &mut out, b'x'),
            Err(PpmdError::NotInitialized)
        );

        model.alloc(4096).unwrap();
        assert!(model.was_allocated());
        assert_eq!(model.mem_size(), 4096);
        model.init(6).unwrap();
        model.set_init_esc(2);
        model.free();
        assert!(!model.was_allocated());
        assert_eq!(model.mem_size(), 0);
    }

    #[test]
    fn range_decoder_rejects_invalid_headers_and_handles_corrupt_streams_without_panicking() {
        let mut rc7z = Ppmd7zRangeDec::new();
        let mut bad_lead = SliceByteIn::new(&[1, 0, 0, 0, 0]);
        assert_eq!(
            rc7z.init(&mut bad_lead),
            Err(PpmdError::RangeDecoderInitFailed)
        );

        let mut all_ff_7z = SliceByteIn::new(&[0, 0xFF, 0xFF, 0xFF, 0xFF]);
        assert_eq!(
            rc7z.init(&mut all_ff_7z),
            Err(PpmdError::RangeDecoderInitFailed)
        );

        let mut rcrar = Ppmd7RarRangeDec::new();
        let mut all_ff_rar = SliceByteIn::new(&[0xFF, 0xFF, 0xFF, 0xFF]);
        assert_eq!(
            rcrar.init(&mut all_ff_rar),
            Err(PpmdError::RangeDecoderInitFailed)
        );

        // Feed arbitrary/corrupt inputs to both 7z and RAR decoders: must never panic or hang.
        let corrupt_inputs: &[&[u8]] = &[
            &[0, 0, 0, 0, 0],
            &[0, 0xFE, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF],
            &[0, 0x12, 0x34, 0x56, 0x78, 0x9A, 0xBC, 0xDE, 0xF0],
            &[0, 0x80, 0x00, 0x80, 0x00, 0xFF, 0x00, 0xFF, 0x00],
        ];
        for &inp in corrupt_inputs {
            let mut m = Ppmd7::new(6, PPMD7_MIN_MEM_SIZE).unwrap();
            let mut rc = Ppmd7zRangeDec::new();
            let mut r = SliceByteIn::new(inp);
            if rc.init(&mut r).is_ok() {
                for _ in 0..256 {
                    match m.decode_symbol(&mut rc, &mut r) {
                        Ok(Some(_)) => {}
                        Ok(None) | Err(_) => break,
                    }
                }
            }

            let mut m2 = Ppmd7::new(6, PPMD7_MIN_MEM_SIZE).unwrap();
            let mut rc2 = Ppmd7RarRangeDec::new();
            let mut r2 = SliceByteIn::new(&inp[1..]);
            if rc2.init(&mut r2).is_ok() {
                for _ in 0..256 {
                    match m2.decode_symbol(&mut rc2, &mut r2) {
                        Ok(Some(_)) => {}
                        Ok(None) | Err(_) => break,
                    }
                }
            }
        }
    }
}
