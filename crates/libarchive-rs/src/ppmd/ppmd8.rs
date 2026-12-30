//! Safe, index-addressed PPMd8 (PPMd var.I) statistical model and range decoder
//! for ZIP compression method 98.
//!
//! Ported from libarchive's `archive_ppmd8.c` / `archive_ppmd8_private.h`
//! (Igor Pavlov / Dmitry Shkarin, public domain) using a `Vec<u8>` arena with
//! `u32` byte-offset addressing and zero `unsafe` code.

use crate::ppmd::common::{
    init_ns2bs_indx, init_unit_tables, ppmd_update_prob_0, ppmd_update_prob_1, u2b, ByteIn,
    PpmdError, PpmdSee, PpmdState, DEFAULT_MAX_MEM_SIZE, K_INIT_BIN_ESC, K_TOP_VALUE, MAX_FREQ,
    PPMD_BIN_SCALE, PPMD_K_EXP_ESCAPE, PPMD_NUM_INDEXES, PPMD_PERIOD_BITS, STATE_SIZE_U32,
    UNIT_SIZE, UNIT_SIZE_U32,
};

/// Minimum valid PPMd8 model order.
pub const PPMD8_MIN_ORDER: u32 = 2;

/// Maximum valid PPMd8 model order.
pub const PPMD8_MAX_ORDER: u32 = 16;

/// Minimum valid PPMd8 arena memory size in bytes (`1 << 11` = 2048).
pub const PPMD8_MIN_MEM_SIZE: u32 = 1 << 11;

/// Theoretical maximum PPMd8 arena memory size (`0xFFFF_FFFF - 36`).
pub const PPMD8_MAX_MEM_SIZE: u32 = 0xFFFF_FFFF - UNIT_SIZE_U32 * 3;

/// Restore method 0: restart model from scratch when memory is exhausted.
pub const PPMD8_RESTORE_METHOD_RESTART: u32 = 0;

/// Restore method 1: prune low-utility contexts when memory is exhausted.
pub const PPMD8_RESTORE_METHOD_CUT_OFF: u32 = 1;

/// Range decoder bottom normalization threshold (`1 << 15`).
const K_BOT_VALUE: u32 = 1 << 15;

/// Sentinel stamp written to free-list nodes in the arena.
const EMPTY_NODE: u32 = 0xFFFF_FFFF;

/// Decoded 2-byte ZIP method 98 (PPMd version I, Rev 1) stream parameters.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Ppmd8ZipParams {
    /// Maximum model order (`2..=16`).
    pub max_order: u32,
    /// Arena memory size in bytes (`1 MiB ..= 256 MiB`).
    pub mem_size: u32,
    /// Model restoration method (`0` = Restart, `1` = CutOff).
    pub restore_method: u32,
}

impl Ppmd8ZipParams {
    /// Parses the 2-byte little-endian header at the start of a ZIP method 98
    /// compressed stream.
    pub fn from_le_bytes(header: [u8; 2]) -> Result<Self, PpmdError> {
        let val = u32::from(u16::from_le_bytes(header));
        let max_order = (val & 0x0F) + 1;
        let mem_mb = ((val >> 4) & 0xFF) + 1;
        let restore_method = val >> 12;

        if !(PPMD8_MIN_ORDER..=PPMD8_MAX_ORDER).contains(&max_order) {
            return Err(PpmdError::InvalidOrder {
                order: max_order,
                min: PPMD8_MIN_ORDER,
                max: PPMD8_MAX_ORDER,
            });
        }
        if restore_method > PPMD8_RESTORE_METHOD_CUT_OFF {
            return Err(PpmdError::InvalidRestoreMethod(restore_method));
        }

        Ok(Self {
            max_order,
            mem_size: mem_mb << 20,
            restore_method,
        })
    }
}

/// SEE context reference returned by `make_esc_freq`.
#[derive(Clone, Copy)]
enum SeeRef {
    Table(usize, usize),
    Dummy,
}

/// Safe, index-addressed PPMd8 (PPMd var.I) statistical model and carryless
/// range decoder (`CPpmd8`).
///
/// All internal context, state, text, and free-list references are stored as
/// `u32` byte offsets into the owned `Vec<u8>` arena.
pub struct Ppmd8 {
    min_context: u32,
    max_context: u32,
    found_state: u32,
    order_fall: u32,
    init_esc: u32,
    prev_success: u32,
    max_order: u32,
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
    restore_method: u32,
    initialized: bool,
    range_initialized: bool,

    // Carryless range decoder registers
    range: u32,
    code: u32,
    low: u32,

    indx2units: [u8; PPMD_NUM_INDEXES],
    units2indx: [u8; 128],
    free_list: [u32; PPMD_NUM_INDEXES],
    stamps: [u32; PPMD_NUM_INDEXES],

    ns2bs_indx: [u8; 256],
    ns2indx: [u8; 260],
    dummy_see: PpmdSee,
    see: [[PpmdSee; 32]; 24],
    bin_summ: [[u16; 64]; 25],
}

impl Default for Ppmd8 {
    fn default() -> Self {
        Self::construct()
    }
}

impl Ppmd8 {
    /// Constructs an unallocated PPMd8 model with lookup tables initialized
    /// (`Ppmd8_Construct`).
    pub fn construct() -> Self {
        let mut indx2units = [0u8; PPMD_NUM_INDEXES];
        let mut units2indx = [0u8; 128];
        init_unit_tables(&mut indx2units, &mut units2indx);

        let mut ns2bs_indx = [0u8; 256];
        init_ns2bs_indx(&mut ns2bs_indx);

        let mut ns2indx = [0u8; 260];
        for (i, slot) in ns2indx.iter_mut().take(5).enumerate() {
            *slot = i as u8;
        }
        let mut m: u8 = 5;
        let mut k: u8 = 1;
        for slot in &mut ns2indx[5..] {
            *slot = m;
            k -= 1;
            if k == 0 {
                m += 1;
                k = m - 4;
            }
        }

        Self {
            min_context: 0,
            max_context: 0,
            found_state: 0,
            order_fall: 0,
            init_esc: 0,
            prev_success: 0,
            max_order: 0,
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
            restore_method: PPMD8_RESTORE_METHOD_RESTART,
            initialized: false,
            range_initialized: false,
            range: 0,
            code: 0,
            low: 0,
            indx2units,
            units2indx,
            free_list: [0; PPMD_NUM_INDEXES],
            stamps: [0; PPMD_NUM_INDEXES],
            ns2bs_indx,
            ns2indx,
            dummy_see: PpmdSee::default(),
            see: [[PpmdSee::default(); 32]; 24],
            bin_summ: [[0; 64]; 25],
        }
    }

    /// Convenience constructor: constructs, allocates (up to
    /// [`DEFAULT_MAX_MEM_SIZE`]), and initializes a PPMd8 model.
    pub fn new(max_order: u32, mem_size: u32, restore_method: u32) -> Result<Self, PpmdError> {
        Self::new_with_limit(max_order, mem_size, restore_method, DEFAULT_MAX_MEM_SIZE)
    }

    /// Convenience constructor with an explicit maximum arena memory limit.
    pub fn new_with_limit(
        max_order: u32,
        mem_size: u32,
        restore_method: u32,
        max_mem_size: u32,
    ) -> Result<Self, PpmdError> {
        if !(PPMD8_MIN_ORDER..=PPMD8_MAX_ORDER).contains(&max_order) {
            return Err(PpmdError::InvalidOrder {
                order: max_order,
                min: PPMD8_MIN_ORDER,
                max: PPMD8_MAX_ORDER,
            });
        }
        if restore_method > PPMD8_RESTORE_METHOD_CUT_OFF {
            return Err(PpmdError::InvalidRestoreMethod(restore_method));
        }
        let mut model = Self::construct();
        model.alloc_with_limit(mem_size, max_mem_size)?;
        model.init(max_order, restore_method)?;
        Ok(model)
    }

    /// Constructs, allocates, initializes the range decoder from `reader`, and
    /// initializes the PPMd8 model from a 2-byte ZIP method 98 header using
    /// [`DEFAULT_MAX_MEM_SIZE`].
    pub fn from_zip_header<R: ByteIn>(header: [u8; 2], reader: &mut R) -> Result<Self, PpmdError> {
        Self::from_zip_header_with_limit(header, reader, DEFAULT_MAX_MEM_SIZE)
    }

    /// Same as [`Self::from_zip_header`] with an explicit maximum arena memory limit.
    pub fn from_zip_header_with_limit<R: ByteIn>(
        header: [u8; 2],
        reader: &mut R,
        max_mem_size: u32,
    ) -> Result<Self, PpmdError> {
        let params = Ppmd8ZipParams::from_le_bytes(header)?;
        let mut model = Self::construct();
        model.alloc_with_limit(params.mem_size, max_mem_size)?;
        model.range_dec_init(reader)?;
        model.init(params.max_order, params.restore_method)?;
        Ok(model)
    }

    /// Allocates the model arena with the default memory limit
    /// ([`DEFAULT_MAX_MEM_SIZE`]).
    pub fn alloc(&mut self, size: u32) -> Result<(), PpmdError> {
        self.alloc_with_limit(size, DEFAULT_MAX_MEM_SIZE)
    }

    /// Allocates the model arena enforcing `PPMD8_MIN_MEM_SIZE <= size <= max_mem_size`
    /// (`Ppmd8_Alloc`).
    pub fn alloc_with_limit(&mut self, size: u32, max_mem_size: u32) -> Result<(), PpmdError> {
        let effective_max = max_mem_size.min(PPMD8_MAX_MEM_SIZE);
        if size < PPMD8_MIN_MEM_SIZE || size > effective_max {
            return Err(PpmdError::InvalidMemorySize {
                size,
                min: PPMD8_MIN_MEM_SIZE,
                max: effective_max,
            });
        }

        if self.mem.is_empty() || self.size != size {
            self.free();
            // Non-32-bit C layout: align_offset in 1..=4 guarantees offset 0 is never a valid ref.
            let align_offset = 4 - (size & 3);
            let total_len = usize::try_from(u64::from(align_offset) + u64::from(size))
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

    /// Releases arena memory (`Ppmd8_Free`).
    pub fn free(&mut self) {
        self.mem = Vec::new();
        self.size = 0;
        self.align_offset = 0;
        self.initialized = false;
        self.range_initialized = false;
    }

    /// Returns `true` if arena memory is currently allocated.
    #[inline]
    pub fn was_allocated(&self) -> bool {
        !self.mem.is_empty()
    }

    /// Returns the allocated arena size in bytes (excluding alignment padding).
    #[inline]
    pub const fn mem_size(&self) -> u32 {
        self.size
    }

    /// Returns the configured model order.
    #[inline]
    pub const fn max_order(&self) -> u32 {
        self.max_order
    }

    /// Returns the configured restore method.
    #[inline]
    pub const fn restore_method(&self) -> u32 {
        self.restore_method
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

    /// Initializes the statistical model (`Ppmd8_Init`).
    ///
    /// Preserves any already-initialized range-decoder state so callers may
    /// invoke `range_dec_init` either before or after `init` (matching
    /// libarchive's ZIP method 98 initialization sequence).
    pub fn init(&mut self, max_order: u32, restore_method: u32) -> Result<(), PpmdError> {
        if !(PPMD8_MIN_ORDER..=PPMD8_MAX_ORDER).contains(&max_order) {
            return Err(PpmdError::InvalidOrder {
                order: max_order,
                min: PPMD8_MIN_ORDER,
                max: PPMD8_MAX_ORDER,
            });
        }
        if restore_method > PPMD8_RESTORE_METHOD_CUT_OFF {
            return Err(PpmdError::InvalidRestoreMethod(restore_method));
        }
        if self.mem.is_empty() {
            return Err(PpmdError::NotInitialized);
        }
        self.max_order = max_order;
        self.restore_method = restore_method;
        self.restart_model();
        self.dummy_see = PpmdSee {
            shift: PPMD_PERIOD_BITS as u8,
            summ: 0,
            count: 64,
        };
        self.initialized = true;
        Ok(())
    }

    /// Initializes the carryless range decoder by reading 4 initial code bytes
    /// (`Ppmd8_RangeDec_Init`).
    pub fn range_dec_init<R: ByteIn>(&mut self, reader: &mut R) -> Result<(), PpmdError> {
        self.low = 0;
        self.range = 0xFFFF_FFFF;
        self.code = 0;
        for _ in 0..4 {
            self.code = (self.code << 8) | u32::from(reader.read_byte());
        }
        if self.code < 0xFFFF_FFFF {
            self.range_initialized = true;
            Ok(())
        } else {
            self.range_initialized = false;
            Err(PpmdError::RangeDecoderInitFailed)
        }
    }

    // ---- Low-level safe arena accessors ----

    #[inline]
    fn arena_end(&self) -> u32 {
        self.align_offset + self.size
    }

    #[inline]
    fn read_u16(&self, off: u32) -> u16 {
        let i = off as usize;
        u16::from_le_bytes([self.mem[i], self.mem[i + 1]])
    }

    #[inline]
    fn write_u16(&mut self, off: u32, val: u16) {
        let i = off as usize;
        self.mem[i..i + 2].copy_from_slice(&val.to_le_bytes());
    }

    #[inline]
    fn read_u32(&self, off: u32) -> u32 {
        let i = off as usize;
        u32::from_le_bytes([
            self.mem[i],
            self.mem[i + 1],
            self.mem[i + 2],
            self.mem[i + 3],
        ])
    }

    #[inline]
    fn write_u32(&mut self, off: u32, val: u32) {
        let i = off as usize;
        self.mem[i..i + 4].copy_from_slice(&val.to_le_bytes());
    }

    // CPpmd8_Context layout (12 bytes):
    //   0: NumStats: u8
    //   1: Flags: u8
    //   2..4: SummFreq: u16    (overlaps OneState.Symbol, OneState.Freq)
    //   4..8: Stats: u32       (overlaps OneState.Successor)
    //   8..12: Suffix: u32

    #[inline]
    fn ctx_num_stats(&self, ctx: u32) -> u8 {
        self.mem[ctx as usize]
    }

    #[inline]
    fn ctx_set_num_stats(&mut self, ctx: u32, v: u8) {
        self.mem[ctx as usize] = v;
    }

    #[inline]
    fn ctx_flags(&self, ctx: u32) -> u8 {
        self.mem[ctx as usize + 1]
    }

    #[inline]
    fn ctx_set_flags(&mut self, ctx: u32, v: u8) {
        self.mem[ctx as usize + 1] = v;
    }

    #[inline]
    fn ctx_summ_freq(&self, ctx: u32) -> u16 {
        self.read_u16(ctx + 2)
    }

    #[inline]
    fn ctx_set_summ_freq(&mut self, ctx: u32, v: u16) {
        self.write_u16(ctx + 2, v);
    }

    #[inline]
    fn ctx_stats(&self, ctx: u32) -> u32 {
        self.read_u32(ctx + 4)
    }

    #[inline]
    fn ctx_set_stats(&mut self, ctx: u32, v: u32) {
        self.write_u32(ctx + 4, v);
    }

    #[inline]
    fn ctx_suffix(&self, ctx: u32) -> u32 {
        self.read_u32(ctx + 8)
    }

    #[inline]
    fn ctx_set_suffix(&mut self, ctx: u32, v: u32) {
        self.write_u32(ctx + 8, v);
    }

    #[inline]
    const fn ctx_one_state_ref(ctx: u32) -> u32 {
        ctx + 2
    }

    // CPpmd_State layout (6 bytes):
    //   0: Symbol: u8
    //   1: Freq: u8
    //   2..6: Successor: u32 (SuccessorLow | SuccessorHigh << 16 in LE)

    #[inline]
    fn state_symbol(&self, st: u32) -> u8 {
        self.mem[st as usize]
    }

    #[inline]
    fn state_set_symbol(&mut self, st: u32, sym: u8) {
        self.mem[st as usize] = sym;
    }

    #[inline]
    fn state_freq(&self, st: u32) -> u8 {
        self.mem[st as usize + 1]
    }

    #[inline]
    fn state_set_freq(&mut self, st: u32, freq: u8) {
        self.mem[st as usize + 1] = freq;
    }

    #[inline]
    fn state_successor(&self, st: u32) -> u32 {
        self.read_u32(st + 2)
    }

    #[inline]
    fn state_set_successor(&mut self, st: u32, v: u32) {
        self.write_u32(st + 2, v);
    }

    #[inline]
    fn read_state(&self, st: u32) -> PpmdState {
        let i = st as usize;
        PpmdState {
            symbol: self.mem[i],
            freq: self.mem[i + 1],
            successor: u32::from_le_bytes([
                self.mem[i + 2],
                self.mem[i + 3],
                self.mem[i + 4],
                self.mem[i + 5],
            ]),
        }
    }

    #[inline]
    fn write_state(&mut self, st: u32, val: PpmdState) {
        let i = st as usize;
        self.mem[i] = val.symbol;
        self.mem[i + 1] = val.freq;
        self.mem[i + 2..i + 6].copy_from_slice(&val.successor.to_le_bytes());
    }

    #[inline]
    fn swap_states(&mut self, s1: u32, s2: u32) {
        let t1 = self.read_state(s1);
        let t2 = self.read_state(s2);
        self.write_state(s1, t2);
        self.write_state(s2, t1);
    }

    // CPpmd8_Node layout (12 bytes):
    //   0..4: Stamp: u32
    //   4..8: Next: u32
    //   8..12: NU: u32

    #[inline]
    fn node_stamp(&self, node: u32) -> u32 {
        self.read_u32(node)
    }

    #[inline]
    fn node_set_stamp(&mut self, node: u32, v: u32) {
        self.write_u32(node, v);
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
    fn node_nu(&self, node: u32) -> u32 {
        self.read_u32(node + 8)
    }

    #[inline]
    fn node_set_nu(&mut self, node: u32, v: u32) {
        self.write_u32(node + 8, v);
    }

    #[inline]
    fn copy_units(&mut self, dest: u32, src: u32, num_units: usize) {
        let len = num_units * UNIT_SIZE;
        let s = src as usize;
        let d = dest as usize;
        self.mem.copy_within(s..s + len, d);
    }

    #[inline]
    fn u2i(&self, nu: usize) -> usize {
        usize::from(self.units2indx[nu - 1])
    }

    #[inline]
    fn i2u(&self, indx: usize) -> usize {
        usize::from(self.indx2units[indx])
    }

    // ---- Sub-allocator ----

    #[inline]
    fn insert_node(&mut self, node: u32, indx: usize) {
        self.node_set_stamp(node, EMPTY_NODE);
        self.node_set_next(node, self.free_list[indx]);
        self.node_set_nu(node, self.i2u(indx) as u32);
        self.free_list[indx] = node;
        self.stamps[indx] += 1;
    }

    #[inline]
    fn remove_node(&mut self, indx: usize) -> u32 {
        let node = self.free_list[indx];
        self.free_list[indx] = self.node_next(node);
        self.stamps[indx] -= 1;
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
        let mut head: u32 = 0;
        let mut tail: u32 = 0;
        let arena_end = self.arena_end();

        self.glue_count = 1 << 13;
        self.stamps = [0; PPMD_NUM_INDEXES];

        // Order-0 context is always at the top unit (never EMPTY_NODE), so we only
        // need a guard node at LoUnit when LoUnit != HiUnit.
        if self.lo_unit != self.hi_unit {
            self.node_set_stamp(self.lo_unit, 0);
        }

        // Coalesce physically adjacent free blocks.
        for i in 0..PPMD_NUM_INDEXES {
            let mut next = self.free_list[i];
            self.free_list[i] = 0;
            while next != 0 {
                let node = next;
                let orig_next = self.node_next(node);
                let mut nu = self.node_nu(node);
                if nu != 0 {
                    if tail == 0 {
                        head = node;
                    } else {
                        self.node_set_next(tail, node);
                    }
                    tail = node;
                    loop {
                        let node2 = node.wrapping_add(u2b(nu));
                        if node2.saturating_add(UNIT_SIZE_U32) > arena_end {
                            break;
                        }
                        if self.node_stamp(node2) != EMPTY_NODE {
                            break;
                        }
                        let nu2 = self.node_nu(node2);
                        if nu2 == 0 {
                            break;
                        }
                        nu += nu2;
                        self.node_set_nu(node, nu);
                        self.node_set_nu(node2, 0);
                    }
                }
                next = orig_next;
            }
        }
        if tail != 0 {
            self.node_set_next(tail, 0);
        }

        // Re-populate segregated free lists.
        while head != 0 {
            let mut node = head;
            head = self.node_next(node);
            let mut nu = self.node_nu(node) as usize;
            if nu == 0 {
                continue;
            }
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

    #[inline]
    fn free_units(&mut self, ptr: u32, nu: usize) {
        self.insert_node(ptr, self.u2i(nu));
    }

    #[inline]
    fn special_free_unit(&mut self, ptr: u32) {
        if ptr != self.units_start {
            self.insert_node(ptr, 0);
        } else {
            self.units_start += UNIT_SIZE_U32;
        }
    }

    fn move_units_up(&mut self, old_ptr: u32, nu: usize) -> u32 {
        let indx = self.u2i(nu);
        if old_ptr > self.units_start.saturating_add(16 * 1024) || old_ptr > self.free_list[indx] {
            return old_ptr;
        }
        let ptr = self.remove_node(indx);
        self.copy_units(ptr, old_ptr, nu);
        if old_ptr != self.units_start {
            self.insert_node(old_ptr, indx);
        } else {
            self.units_start += u2b(self.i2u(indx) as u32);
        }
        ptr
    }

    fn expand_text_area(&mut self) {
        let mut count = [0u32; PPMD_NUM_INDEXES];
        let arena_end = self.arena_end();
        if self.lo_unit != self.hi_unit {
            self.node_set_stamp(self.lo_unit, 0);
        }

        let mut node = self.units_start;
        while node.saturating_add(UNIT_SIZE_U32) <= arena_end && self.node_stamp(node) == EMPTY_NODE
        {
            self.node_set_stamp(node, 0);
            let nu = self.node_nu(node) as usize;
            if nu == 0 || nu > 128 {
                break;
            }
            count[self.u2i(nu)] += 1;
            node += u2b(nu as u32);
        }
        self.units_start = node;

        for (i, &cnt) in count.iter().enumerate() {
            let mut remaining = cnt;
            let mut prev_node: u32 = 0;
            while remaining != 0 {
                let mut cur = if prev_node == 0 {
                    self.free_list[i]
                } else {
                    self.node_next(prev_node)
                };
                while cur != 0 && self.node_stamp(cur) == 0 {
                    cur = self.node_next(cur);
                    if prev_node == 0 {
                        self.free_list[i] = cur;
                    } else {
                        self.node_set_next(prev_node, cur);
                    }
                    self.stamps[i] -= 1;
                    remaining -= 1;
                    if remaining == 0 {
                        break;
                    }
                }
                if cur == 0 {
                    break;
                }
                prev_node = cur;
            }
        }
    }

    // ---- Statistical model ----

    fn restart_model(&mut self) {
        self.free_list = [0; PPMD_NUM_INDEXES];
        self.stamps = [0; PPMD_NUM_INDEXES];
        self.text = self.align_offset;
        self.hi_unit = self.text + self.size;
        self.units_start = self.hi_unit - (self.size / 8 / UNIT_SIZE_U32 * 7 * UNIT_SIZE_U32);
        self.lo_unit = self.units_start;
        self.glue_count = 0;

        self.order_fall = self.max_order;
        let rl_order = self.max_order.min(12) as i32;
        self.init_rl = -rl_order - 1;
        self.run_length = self.init_rl;
        self.prev_success = 0;

        self.hi_unit -= UNIT_SIZE_U32;
        let root = self.hi_unit;
        self.min_context = root;
        self.max_context = root;
        self.ctx_set_suffix(root, 0);
        self.ctx_set_num_stats(root, 255);
        self.ctx_set_flags(root, 0);
        self.ctx_set_summ_freq(root, 256 + 1);

        let stats = self.lo_unit;
        self.found_state = stats;
        self.lo_unit += u2b(256 / 2);
        self.ctx_set_stats(root, stats);
        for i in 0..256u32 {
            let s = stats + i * STATE_SIZE_U32;
            self.write_state(
                s,
                PpmdState {
                    symbol: i as u8,
                    freq: 1,
                    successor: 0,
                },
            );
        }

        let mut i = 0usize;
        for m in 0..25u8 {
            while self.ns2indx[i] == m {
                i += 1;
            }
            for k in 0..8usize {
                let val = (PPMD_BIN_SCALE - u32::from(K_INIT_BIN_ESC[k]) / (i as u32 + 1)) as u16;
                for r in (0..64usize).step_by(8) {
                    self.bin_summ[usize::from(m)][k + r] = val;
                }
            }
        }

        let mut i = 0usize;
        for m in 0..24u8 {
            while self.ns2indx[i + 3] == m + 3 {
                i += 1;
            }
            let shift = (PPMD_PERIOD_BITS - 4) as u8;
            let summ = ((2 * i as u32 + 5) << shift) as u16;
            self.see[usize::from(m)].fill(PpmdSee {
                summ,
                shift,
                count: 7,
            });
        }
    }

    fn refresh(&mut self, ctx: u32, old_nu: usize, scale: u32) {
        let num_stats = usize::from(self.ctx_num_stats(ctx));
        let mut s = self.shrink_units(self.ctx_stats(ctx), old_nu, (num_stats + 2) >> 1);
        self.ctx_set_stats(ctx, s);

        let first_sym = self.state_symbol(s);
        let first_freq = u32::from(self.state_freq(s));
        let mut flags = (u32::from(self.ctx_flags(ctx)) & (0x10 + 0x04 * scale))
            + if first_sym >= 0x40 { 0x08 } else { 0 };
        let mut esc_freq = u32::from(self.ctx_summ_freq(ctx)).wrapping_sub(first_freq);
        let new_first = ((first_freq + scale) >> scale) as u8;
        self.state_set_freq(s, new_first);
        let mut sum_freq = u32::from(new_first);

        for _ in 0..num_stats {
            s += STATE_SIZE_U32;
            let sym = self.state_symbol(s);
            let freq = u32::from(self.state_freq(s));
            esc_freq = esc_freq.wrapping_sub(freq);
            let nf = ((freq + scale) >> scale) as u8;
            self.state_set_freq(s, nf);
            sum_freq += u32::from(nf);
            if sym >= 0x40 {
                flags |= 0x08;
            }
        }

        self.ctx_set_summ_freq(ctx, (sum_freq + ((esc_freq + scale) >> scale)) as u16);
        self.ctx_set_flags(ctx, flags as u8);
    }

    fn cut_off(&mut self, ctx: u32, order: u32) -> u32 {
        let num_stats = usize::from(self.ctx_num_stats(ctx));
        if num_stats == 0 {
            let s = Self::ctx_one_state_ref(ctx);
            let succ = self.state_successor(s);
            if succ >= self.units_start {
                let new_succ = if order < self.max_order {
                    self.cut_off(succ, order + 1)
                } else {
                    0
                };
                self.state_set_successor(s, new_succ);
                if new_succ != 0 || order <= 9 {
                    return ctx;
                }
            }
            self.special_free_unit(ctx);
            return 0;
        }

        let tmp = (num_stats + 2) >> 1;
        let stats = self.move_units_up(self.ctx_stats(ctx), tmp);
        self.ctx_set_stats(ctx, stats);

        let mut i = num_stats as i32;
        for idx in (0..=num_stats).rev() {
            let s = stats + (idx as u32) * STATE_SIZE_U32;
            let succ = self.state_successor(s);
            if succ < self.units_start {
                let s2 = stats + (i as u32) * STATE_SIZE_U32;
                i -= 1;
                self.state_set_successor(s, 0);
                self.swap_states(s, s2);
            } else if order < self.max_order {
                let new_succ = self.cut_off(succ, order + 1);
                self.state_set_successor(s, new_succ);
            } else {
                self.state_set_successor(s, 0);
            }
        }

        if i != num_stats as i32 && order != 0 {
            self.ctx_set_num_stats(ctx, i as u8);
            let s = self.ctx_stats(ctx);
            if i < 0 {
                self.free_units(s, tmp);
                self.special_free_unit(ctx);
                return 0;
            }
            if i == 0 {
                let first = self.read_state(s);
                let flags =
                    (self.ctx_flags(ctx) & 0x10) + if first.symbol >= 0x40 { 0x08 } else { 0 };
                self.ctx_set_flags(ctx, flags);
                let one = Self::ctx_one_state_ref(ctx);
                self.write_state(one, first);
                self.free_units(s, tmp);
                let new_freq = ((u32::from(first.freq) + 11) >> 3) as u8;
                self.state_set_freq(one, new_freq);
            } else {
                let scale = u32::from(u32::from(self.ctx_summ_freq(ctx)) > 16 * (i as u32));
                self.refresh(ctx, tmp, scale);
            }
        }
        ctx
    }

    fn get_used_memory(&self) -> u32 {
        let mut v = 0u32;
        for i in 0..PPMD_NUM_INDEXES {
            v = v.wrapping_add(self.stamps[i].wrapping_mul(self.i2u(i) as u32));
        }
        self.size
            .wrapping_sub(self.hi_unit - self.lo_unit)
            .wrapping_sub(self.units_start - self.text)
            .wrapping_sub(u2b(v))
    }

    fn restore_model(&mut self, c1: u32) {
        self.text = self.align_offset;

        let mut c = self.max_context;
        while c != c1 {
            let new_ns = self.ctx_num_stats(c).wrapping_sub(1);
            self.ctx_set_num_stats(c, new_ns);
            if new_ns == 0 {
                let s = self.ctx_stats(c);
                let first = self.read_state(s);
                let flags =
                    (self.ctx_flags(c) & 0x10) + if first.symbol >= 0x40 { 0x08 } else { 0 };
                self.ctx_set_flags(c, flags);
                let one = Self::ctx_one_state_ref(c);
                self.write_state(one, first);
                self.special_free_unit(s);
                let new_freq = ((u32::from(first.freq) + 11) >> 3) as u8;
                self.state_set_freq(one, new_freq);
            } else {
                self.refresh(c, (usize::from(new_ns) + 3) >> 1, 0);
            }
            c = self.ctx_suffix(c);
        }

        while c != self.min_context {
            let ns = self.ctx_num_stats(c);
            if ns == 0 {
                let one = Self::ctx_one_state_ref(c);
                let freq = self.state_freq(one);
                self.state_set_freq(one, freq - (freq >> 1));
            } else {
                let new_sf = self.ctx_summ_freq(c).wrapping_add(4);
                self.ctx_set_summ_freq(c, new_sf);
                if u32::from(new_sf) > 128 + 4 * u32::from(ns) {
                    self.refresh(c, (usize::from(ns) + 2) >> 1, 1);
                }
            }
            c = self.ctx_suffix(c);
        }

        if self.restore_method == PPMD8_RESTORE_METHOD_RESTART
            || self.get_used_memory() < (self.size >> 1)
        {
            self.restart_model();
        } else {
            while self.ctx_suffix(self.max_context) != 0 {
                self.max_context = self.ctx_suffix(self.max_context);
            }
            let threshold = 3 * (self.size >> 2);
            let mut passes = 0u32;
            loop {
                let root = self.max_context;
                self.cut_off(root, 0);
                self.expand_text_area();
                if self.get_used_memory() <= threshold {
                    break;
                }
                passes += 1;
                if passes >= self.max_order + 4 {
                    // Only reachable if arena size is too small to hold order-0 below 75% (< 2064 B).
                    self.restart_model();
                    return;
                }
            }
            self.glue_count = 0;
            self.order_fall = self.max_order;
        }
    }

    fn find_state_in_ctx(&self, ctx: u32, symbol: u8) -> u32 {
        let mut s = self.ctx_stats(ctx);
        let ns = usize::from(self.ctx_num_stats(ctx));
        for _ in 0..=ns {
            if self.state_symbol(s) == symbol {
                return s;
            }
            s += STATE_SIZE_U32;
        }
        // Unreachable in a consistent PPMd8 model; return last valid state to avoid OOB.
        self.ctx_stats(ctx) + (ns as u32) * STATE_SIZE_U32
    }

    fn create_successors(&mut self, skip: bool, mut s1: u32, mut c: u32) -> Option<u32> {
        let up_branch = self.state_successor(self.found_state);
        let found_sym = self.state_symbol(self.found_state);
        let mut ps = [0u32; PPMD8_MAX_ORDER as usize + 1];
        let mut num_ps = 0usize;

        if !skip {
            ps[num_ps] = self.found_state;
            num_ps += 1;
        }

        while self.ctx_suffix(c) != 0 {
            c = self.ctx_suffix(c);
            let s;
            if s1 != 0 {
                s = s1;
                s1 = 0;
            } else if self.ctx_num_stats(c) != 0 {
                s = self.find_state_in_ctx(c, found_sym);
                let freq = self.state_freq(s);
                if freq < MAX_FREQ - 9 {
                    self.state_set_freq(s, freq + 1);
                    let sf = self.ctx_summ_freq(c);
                    self.ctx_set_summ_freq(c, sf.wrapping_add(1));
                }
            } else {
                s = Self::ctx_one_state_ref(c);
                let freq = self.state_freq(s);
                let suffix_ns = self.ctx_num_stats(self.ctx_suffix(c));
                if suffix_ns == 0 && freq < 24 {
                    self.state_set_freq(s, freq + 1);
                }
            }

            let successor = self.state_successor(s);
            if successor != up_branch {
                c = successor;
                if num_ps == 0 {
                    return Some(c);
                }
                break;
            }
            ps[num_ps] = s;
            num_ps += 1;
        }

        let up_sym = self.mem[up_branch as usize];
        let flags =
            if found_sym >= 0x40 { 0x10 } else { 0 } + if up_sym >= 0x40 { 0x08 } else { 0 };

        let up_freq = if self.ctx_num_stats(c) == 0 {
            self.state_freq(Self::ctx_one_state_ref(c))
        } else {
            let s = self.find_state_in_ctx(c, up_sym);
            let cf = u32::from(self.state_freq(s)).saturating_sub(1);
            let s0 = u32::from(self.ctx_summ_freq(c))
                .wrapping_sub(u32::from(self.ctx_num_stats(c)))
                .wrapping_sub(cf);
            let f = 1 + if 2 * cf <= s0 {
                u32::from(5 * cf > s0)
            } else {
                (cf + 2 * s0 - 3) / s0.max(1)
            };
            f as u8
        };

        let up_state = PpmdState {
            symbol: up_sym,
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
            self.ctx_set_num_stats(c1, 0);
            self.ctx_set_flags(c1, flags);
            self.write_state(Self::ctx_one_state_ref(c1), up_state);
            self.ctx_set_suffix(c1, c);
            num_ps -= 1;
            self.state_set_successor(ps[num_ps], c1);
            c = c1;
        }

        Some(c)
    }

    fn reduce_order(&mut self, mut s1: u32, mut c: u32) -> Option<u32> {
        let c1 = c;
        let up_branch = self.text;
        let found_sym = self.state_symbol(self.found_state);

        self.state_set_successor(self.found_state, up_branch);
        self.order_fall += 1;

        let s = loop {
            let s;
            if s1 != 0 {
                c = self.ctx_suffix(c);
                s = s1;
                s1 = 0;
            } else {
                let suffix = self.ctx_suffix(c);
                if suffix == 0 {
                    return Some(c);
                }
                c = suffix;
                if self.ctx_num_stats(c) != 0 {
                    s = self.find_state_in_ctx(c, found_sym);
                    let freq = self.state_freq(s);
                    if freq < MAX_FREQ - 9 {
                        self.state_set_freq(s, freq + 2);
                        let sf = self.ctx_summ_freq(c);
                        self.ctx_set_summ_freq(c, sf.wrapping_add(2));
                    }
                } else {
                    s = Self::ctx_one_state_ref(c);
                    let freq = self.state_freq(s);
                    if freq < 32 {
                        self.state_set_freq(s, freq + 1);
                    }
                }
            }
            if self.state_successor(s) != 0 {
                break s;
            }
            self.state_set_successor(s, up_branch);
            self.order_fall += 1;
        };

        if self.state_successor(s) <= up_branch {
            let s2 = self.found_state;
            self.found_state = s;
            let successor = self.create_successors(false, 0, c);
            self.state_set_successor(s, successor.unwrap_or(0));
            self.found_state = s2;
        }

        if self.order_fall == 1 && c1 == self.max_context {
            let succ = self.state_successor(s);
            self.state_set_successor(self.found_state, succ);
            self.text -= 1;
        }

        let succ = self.state_successor(s);
        if succ == 0 {
            None
        } else {
            Some(succ)
        }
    }

    fn update_model(&mut self) {
        let mut f_successor = self.state_successor(self.found_state);
        let f_freq = u32::from(self.state_freq(self.found_state));
        let f_symbol = self.state_symbol(self.found_state);
        let mut s: u32 = 0;

        if f_freq < u32::from(MAX_FREQ / 4) && self.ctx_suffix(self.min_context) != 0 {
            let c = self.ctx_suffix(self.min_context);
            if self.ctx_num_stats(c) == 0 {
                s = Self::ctx_one_state_ref(c);
                let freq = self.state_freq(s);
                if freq < 32 {
                    self.state_set_freq(s, freq + 1);
                }
            } else {
                let stats = self.ctx_stats(c);
                s = stats;
                if self.state_symbol(s) != f_symbol {
                    s = self.find_state_in_ctx(c, f_symbol);
                    if s > stats && self.state_freq(s) >= self.state_freq(s - STATE_SIZE_U32) {
                        self.swap_states(s, s - STATE_SIZE_U32);
                        s -= STATE_SIZE_U32;
                    }
                }
                let freq = self.state_freq(s);
                if freq < MAX_FREQ - 9 {
                    self.state_set_freq(s, freq + 2);
                    let sf = self.ctx_summ_freq(c);
                    self.ctx_set_summ_freq(c, sf.wrapping_add(2));
                }
            }
        }

        let mut c = self.max_context;
        if self.order_fall == 0 && f_successor != 0 {
            match self.create_successors(true, s, self.min_context) {
                None => {
                    self.state_set_successor(self.found_state, 0);
                    self.restore_model(c);
                }
                Some(cs) => {
                    self.state_set_successor(self.found_state, cs);
                    self.max_context = cs;
                }
            }
            return;
        }

        self.mem[self.text as usize] = f_symbol;
        self.text += 1;
        let mut successor = self.text;
        if self.text >= self.units_start {
            self.restore_model(c);
            return;
        }

        if f_successor == 0 {
            match self.reduce_order(s, self.min_context) {
                None => {
                    self.restore_model(c);
                    return;
                }
                Some(cs) => f_successor = cs,
            }
        } else if f_successor < self.units_start {
            match self.create_successors(false, s, self.min_context) {
                None => {
                    self.restore_model(c);
                    return;
                }
                Some(cs) => f_successor = cs,
            }
        }

        self.order_fall -= 1;
        if self.order_fall == 0 {
            successor = f_successor;
            if self.max_context != self.min_context {
                self.text -= 1;
            }
        }

        let ns = u32::from(self.ctx_num_stats(self.min_context));
        let s0 = u32::from(self.ctx_summ_freq(self.min_context))
            .wrapping_sub(ns)
            .wrapping_sub(f_freq);
        let flag: u8 = if f_symbol >= 0x40 { 0x08 } else { 0 };

        while c != self.min_context {
            let ns1 = u32::from(self.ctx_num_stats(c));
            if ns1 != 0 {
                if (ns1 & 1) != 0 {
                    let old_nu = ((ns1 + 1) >> 1) as usize;
                    let i = self.u2i(old_nu);
                    if i != self.u2i(old_nu + 1) {
                        let Some(ptr) = self.alloc_units(i + 1) else {
                            self.restore_model(c);
                            return;
                        };
                        let old_ptr = self.ctx_stats(c);
                        self.copy_units(ptr, old_ptr, old_nu);
                        self.insert_node(old_ptr, i);
                        self.ctx_set_stats(c, ptr);
                    }
                }
                let sf = self.ctx_summ_freq(c);
                let inc = u16::from(3 * ns1 + 1 < ns);
                self.ctx_set_summ_freq(c, sf.wrapping_add(inc));
            } else {
                let Some(s2) = self.alloc_units(0) else {
                    self.restore_model(c);
                    return;
                };
                let mut one = self.read_state(Self::ctx_one_state_ref(c));
                if one.freq < MAX_FREQ / 4 - 1 {
                    one.freq <<= 1;
                } else {
                    one.freq = MAX_FREQ - 4;
                }
                self.write_state(s2, one);
                self.ctx_set_stats(c, s2);
                let sf = u32::from(one.freq) + self.init_esc + u32::from(ns > 2);
                self.ctx_set_summ_freq(c, sf as u16);
            }

            let cur_sf = u32::from(self.ctx_summ_freq(c));
            let mut cf = 2 * f_freq * (cur_sf + 6);
            let sf = s0.wrapping_add(cur_sf);
            if cf < 6 * sf {
                cf = 1 + u32::from(cf > sf) + u32::from(cf >= 4 * sf);
                self.ctx_set_summ_freq(c, (cur_sf + 4) as u16);
            } else {
                cf = 4 + u32::from(cf > 9 * sf) + u32::from(cf > 12 * sf) + u32::from(cf > 15 * sf);
                self.ctx_set_summ_freq(c, (cur_sf + cf) as u16);
            }

            let s2 = self.ctx_stats(c) + (ns1 + 1) * STATE_SIZE_U32;
            self.state_set_successor(s2, successor);
            self.state_set_symbol(s2, f_symbol);
            self.state_set_freq(s2, cf as u8);
            let new_flags = self.ctx_flags(c) | flag;
            self.ctx_set_flags(c, new_flags);
            self.ctx_set_num_stats(c, (ns1 + 1) as u8);

            c = self.ctx_suffix(c);
        }

        self.max_context = f_successor;
        self.min_context = f_successor;
    }

    fn rescale(&mut self) {
        let min_ctx = self.min_context;
        let stats = self.ctx_stats(min_ctx);
        let mut s = self.found_state;

        let tmp = self.read_state(s);
        while s != stats {
            let prev = self.read_state(s - STATE_SIZE_U32);
            self.write_state(s, prev);
            s -= STATE_SIZE_U32;
        }
        self.write_state(s, tmp);

        let first_freq = u32::from(self.state_freq(s));
        let mut esc_freq = u32::from(self.ctx_summ_freq(min_ctx)).wrapping_sub(first_freq);
        let adder = u32::from(self.order_fall != 0);
        let new_first = ((first_freq + 4 + adder) >> 1) as u8;
        self.state_set_freq(s, new_first);
        let mut sum_freq = u32::from(new_first);

        let num_stats = usize::from(self.ctx_num_stats(min_ctx));
        for _ in 0..num_stats {
            s += STATE_SIZE_U32;
            let freq = u32::from(self.state_freq(s));
            esc_freq = esc_freq.wrapping_sub(freq);
            let nf = ((freq + adder) >> 1) as u8;
            self.state_set_freq(s, nf);
            sum_freq += u32::from(nf);
            if nf > self.state_freq(s - STATE_SIZE_U32) {
                let mut s1 = s;
                let moved = self.read_state(s1);
                loop {
                    let prev = self.read_state(s1 - STATE_SIZE_U32);
                    self.write_state(s1, prev);
                    s1 -= STATE_SIZE_U32;
                    if s1 == stats || moved.freq <= self.state_freq(s1 - STATE_SIZE_U32) {
                        break;
                    }
                }
                self.write_state(s1, moved);
            }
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
            esc_freq = esc_freq.wrapping_add(zero_count as u32);
            let new_num_stats = num_stats - zero_count;
            self.ctx_set_num_stats(min_ctx, new_num_stats as u8);
            if new_num_stats == 0 {
                let mut only = self.read_state(stats);
                let mut f = (2 * u32::from(only.freq) + esc_freq - 1) / esc_freq.max(1);
                if f > u32::from(MAX_FREQ / 3) {
                    f = u32::from(MAX_FREQ / 3);
                }
                only.freq = f as u8;
                self.insert_node(stats, self.u2i((num_stats + 2) >> 1));
                let flags =
                    (self.ctx_flags(min_ctx) & 0x10) + if only.symbol >= 0x40 { 0x08 } else { 0 };
                self.ctx_set_flags(min_ctx, flags);
                let one = Self::ctx_one_state_ref(min_ctx);
                self.found_state = one;
                self.write_state(one, only);
                return;
            }
            let n0 = (num_stats + 2) >> 1;
            let n1 = (new_num_stats + 2) >> 1;
            if n0 != n1 {
                let shrunk = self.shrink_units(stats, n0, n1);
                self.ctx_set_stats(min_ctx, shrunk);
            }
            let mut flags = self.ctx_flags(min_ctx) & !0x08;
            let mut cur = self.ctx_stats(min_ctx);
            for _ in 0..=new_num_stats {
                if self.state_symbol(cur) >= 0x40 {
                    flags |= 0x08;
                }
                cur += STATE_SIZE_U32;
            }
            self.ctx_set_flags(min_ctx, flags);
        }

        let new_sf = sum_freq.wrapping_add(esc_freq).wrapping_sub(esc_freq >> 1);
        self.ctx_set_summ_freq(min_ctx, new_sf as u16);
        let flags = self.ctx_flags(min_ctx) | 0x04;
        self.ctx_set_flags(min_ctx, flags);
        self.found_state = self.ctx_stats(min_ctx);
    }

    fn make_esc_freq(&mut self, num_masked1: usize) -> (SeeRef, u32) {
        let min_ctx = self.min_context;
        let num_stats = self.ctx_num_stats(min_ctx);
        if num_stats != 0xFF {
            let row = usize::from(self.ns2indx[usize::from(num_stats) + 2]) - 3;
            let summ_freq = u32::from(self.ctx_summ_freq(min_ctx));
            let ns = u32::from(num_stats);
            let suffix_ns = u32::from(self.ctx_num_stats(self.ctx_suffix(min_ctx)));
            let col = usize::from(summ_freq > 11 * (ns + 1))
                + 2 * usize::from(2 * ns < suffix_ns + num_masked1 as u32)
                + usize::from(self.ctx_flags(min_ctx));
            let see = &mut self.see[row][col];
            let r = u32::from(see.summ >> see.shift);
            see.summ = see.summ.wrapping_sub(r as u16);
            let esc_freq = r + u32::from(r == 0);
            (SeeRef::Table(row, col), esc_freq)
        } else {
            (SeeRef::Dummy, 1)
        }
    }

    #[inline]
    fn see_mut(&mut self, see_ref: SeeRef) -> &mut PpmdSee {
        match see_ref {
            SeeRef::Table(row, col) => &mut self.see[row][col],
            SeeRef::Dummy => &mut self.dummy_see,
        }
    }

    #[inline]
    fn bin_summ_indices(&self) -> (usize, usize) {
        let min_ctx = self.min_context;
        let one_freq = self.state_freq(Self::ctx_one_state_ref(min_ctx));
        let row = usize::from(self.ns2indx[usize::from(one_freq.saturating_sub(1))]);
        let suffix_ns = usize::from(self.ctx_num_stats(self.ctx_suffix(min_ctx)));
        let col = usize::from(self.ns2bs_indx[suffix_ns])
            + self.prev_success as usize
            + usize::from(self.ctx_flags(min_ctx))
            + (((self.run_length >> 26) & 0x20) as usize);
        (row, col)
    }

    #[inline]
    fn next_context(&mut self) {
        let c = self.state_successor(self.found_state);
        if self.order_fall == 0 && c >= self.units_start {
            self.min_context = c;
            self.max_context = c;
        } else {
            self.update_model();
            self.min_context = self.max_context;
        }
    }

    fn update1(&mut self) {
        let s = self.found_state;
        let new_freq = self.state_freq(s).wrapping_add(4);
        self.state_set_freq(s, new_freq);
        let min_ctx = self.min_context;
        let sf = self.ctx_summ_freq(min_ctx);
        self.ctx_set_summ_freq(min_ctx, sf.wrapping_add(4));
        if new_freq > self.state_freq(s - STATE_SIZE_U32) {
            self.swap_states(s, s - STATE_SIZE_U32);
            let moved = s - STATE_SIZE_U32;
            self.found_state = moved;
            if new_freq > MAX_FREQ {
                self.rescale();
            }
        }
        self.next_context();
    }

    fn update1_0(&mut self) {
        let min_ctx = self.min_context;
        let freq = self.state_freq(self.found_state);
        let sf = self.ctx_summ_freq(min_ctx);
        self.prev_success = u32::from(2 * u32::from(freq) >= u32::from(sf));
        self.run_length += self.prev_success as i32;
        self.ctx_set_summ_freq(min_ctx, sf.wrapping_add(4));
        let new_freq = freq.wrapping_add(4);
        self.state_set_freq(self.found_state, new_freq);
        if new_freq > MAX_FREQ {
            self.rescale();
        }
        self.next_context();
    }

    fn update_bin(&mut self) {
        let freq = self.state_freq(self.found_state);
        if freq < 196 {
            self.state_set_freq(self.found_state, freq + 1);
        }
        self.prev_success = 1;
        self.run_length += 1;
        self.next_context();
    }

    fn update2(&mut self) {
        let min_ctx = self.min_context;
        let sf = self.ctx_summ_freq(min_ctx);
        self.ctx_set_summ_freq(min_ctx, sf.wrapping_add(4));
        let new_freq = self.state_freq(self.found_state).wrapping_add(4);
        self.state_set_freq(self.found_state, new_freq);
        if new_freq > MAX_FREQ {
            self.rescale();
        }
        self.run_length = self.init_rl;
        self.update_model();
        self.min_context = self.max_context;
    }

    // ---- Carryless range decoder helpers ----

    #[inline]
    fn range_dec_get_threshold(&mut self, total: u32) -> Option<u32> {
        if total == 0 {
            return None;
        }
        self.range /= total;
        if self.range == 0 {
            return None;
        }
        Some(self.code / self.range)
    }

    #[inline]
    fn range_dec_decode<R: ByteIn>(&mut self, reader: &mut R, start: u32, size: u32) {
        let delta = start.wrapping_mul(self.range);
        self.low = self.low.wrapping_add(delta);
        self.code = self.code.wrapping_sub(delta);
        self.range = self.range.wrapping_mul(size);

        while self.range != 0 {
            if (self.low ^ self.low.wrapping_add(self.range)) >= K_TOP_VALUE {
                if self.range >= K_BOT_VALUE {
                    break;
                }
                self.range = self.low.wrapping_neg() & (K_BOT_VALUE - 1);
                if self.range == 0 {
                    break;
                }
            }
            self.code = (self.code << 8) | u32::from(reader.read_byte());
            self.range <<= 8;
            self.low <<= 8;
        }
    }

    /// Decodes one symbol from the stream (`Ppmd8_DecodeSymbol`).
    ///
    /// Returns:
    /// - `Ok(Some(byte))` for a decoded uncompressed byte,
    /// - `Ok(None)` for the PPMd8 end-of-stream marker (`-1` in C),
    /// - `Err(PpmdError::CorruptStream)` on range-coder inconsistency (`-2` in C),
    /// - `Err(PpmdError::NotInitialized)` if `init` or `range_dec_init` was not called.
    pub fn decode_symbol<R: ByteIn>(&mut self, reader: &mut R) -> Result<Option<u8>, PpmdError> {
        if !self.initialized || !self.range_initialized {
            return Err(PpmdError::NotInitialized);
        }

        let mut char_mask = [true; 256];
        let min_num_stats = usize::from(self.ctx_num_stats(self.min_context));

        if min_num_stats != 0 {
            let mut s = self.ctx_stats(self.min_context);
            let summ_freq = u32::from(self.ctx_summ_freq(self.min_context));
            let count = self
                .range_dec_get_threshold(summ_freq)
                .ok_or(PpmdError::CorruptStream)?;
            let mut hi_cnt = u32::from(self.state_freq(s));
            if count < hi_cnt {
                self.range_dec_decode(reader, 0, hi_cnt);
                self.found_state = s;
                let symbol = self.state_symbol(s);
                self.update1_0();
                return Ok(Some(symbol));
            }
            self.prev_success = 0;
            for _ in 0..min_num_stats {
                s += STATE_SIZE_U32;
                let freq = u32::from(self.state_freq(s));
                hi_cnt += freq;
                if hi_cnt > count {
                    self.range_dec_decode(reader, hi_cnt - freq, freq);
                    self.found_state = s;
                    let symbol = self.state_symbol(s);
                    self.update1();
                    return Ok(Some(symbol));
                }
            }
            if count >= summ_freq || hi_cnt >= summ_freq {
                return Err(PpmdError::CorruptStream);
            }
            self.range_dec_decode(reader, hi_cnt, summ_freq - hi_cnt);
            let base = self.ctx_stats(self.min_context);
            for idx in 0..=min_num_stats {
                let sym = self.state_symbol(base + (idx as u32) * STATE_SIZE_U32);
                char_mask[usize::from(sym)] = false;
            }
        } else {
            let (row, col) = self.bin_summ_indices();
            let prob = self.bin_summ[row][col];
            self.range >>= 14;
            if self.range == 0 {
                return Err(PpmdError::CorruptStream);
            }
            if (self.code / self.range) < u32::from(prob) {
                self.range_dec_decode(reader, 0, u32::from(prob));
                self.bin_summ[row][col] = ppmd_update_prob_0(prob);
                let one = Self::ctx_one_state_ref(self.min_context);
                self.found_state = one;
                let symbol = self.state_symbol(one);
                self.update_bin();
                return Ok(Some(symbol));
            }
            let esc_prob = PPMD_BIN_SCALE.saturating_sub(u32::from(prob));
            if esc_prob == 0 {
                return Err(PpmdError::CorruptStream);
            }
            self.range_dec_decode(reader, u32::from(prob), esc_prob);
            let updated = ppmd_update_prob_1(prob);
            self.bin_summ[row][col] = updated;
            self.init_esc = u32::from(PPMD_K_EXP_ESCAPE[usize::from(updated >> 10)]);
            let one_sym = self.state_symbol(Self::ctx_one_state_ref(self.min_context));
            char_mask[usize::from(one_sym)] = false;
            self.prev_success = 0;
        }

        loop {
            let mut ps = [0u32; 256];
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

            if cur_num_stats < num_masked {
                return Err(PpmdError::CorruptStream);
            }

            let mut hi_cnt = 0u32;
            let mut s = self.ctx_stats(self.min_context);
            let mut count_unmasked = 0usize;
            let num_expected = cur_num_stats - num_masked;
            for _ in 0..=cur_num_stats {
                let sym = self.state_symbol(s);
                if char_mask[usize::from(sym)] {
                    hi_cnt += u32::from(self.state_freq(s));
                    ps[count_unmasked] = s;
                    count_unmasked += 1;
                    if count_unmasked == num_expected {
                        break;
                    }
                }
                s += STATE_SIZE_U32;
            }
            if count_unmasked != num_expected {
                return Err(PpmdError::CorruptStream);
            }

            let (see_ref, esc_freq) = self.make_esc_freq(num_masked);
            let freq_sum = esc_freq + hi_cnt;
            let count = self
                .range_dec_get_threshold(freq_sum)
                .ok_or(PpmdError::CorruptStream)?;

            if count < hi_cnt {
                let mut acc = 0u32;
                let mut matched_state = 0u32;
                let mut matched_freq = 0u32;
                for &st in &ps[..count_unmasked] {
                    let freq = u32::from(self.state_freq(st));
                    acc += freq;
                    if acc > count {
                        matched_state = st;
                        matched_freq = freq;
                        break;
                    }
                }
                if matched_state == 0 {
                    return Err(PpmdError::CorruptStream);
                }
                self.range_dec_decode(reader, acc - matched_freq, matched_freq);
                self.see_mut(see_ref).update();
                self.found_state = matched_state;
                let symbol = self.state_symbol(matched_state);
                self.update2();
                return Ok(Some(symbol));
            }

            if count >= freq_sum || hi_cnt >= freq_sum {
                return Err(PpmdError::CorruptStream);
            }
            self.range_dec_decode(reader, hi_cnt, freq_sum - hi_cnt);
            let see = self.see_mut(see_ref);
            see.summ = see.summ.wrapping_add(freq_sum as u16);

            for &st in &ps[..count_unmasked] {
                let sym = self.state_symbol(st);
                char_mask[usize::from(sym)] = false;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ppmd::common::SliceByteIn;

    /// Test-only PPMd8 carryless range encoder matching Igor Pavlov's `Ppmd8Enc.c`
    /// (public domain) for roundtrip and C-parity verification.
    struct TestPpmd8Encoder {
        model: Ppmd8,
        low: u32,
        range: u32,
    }

    impl TestPpmd8Encoder {
        fn new(order: u32, mem_size: u32, restore_method: u32) -> Self {
            let model = Ppmd8::new(order, mem_size, restore_method).expect("create ppmd8 model");
            Self {
                model,
                low: 0,
                range: 0xFFFF_FFFF,
            }
        }

        fn normalize(&mut self, out: &mut Vec<u8>) {
            loop {
                if (self.low ^ self.low.wrapping_add(self.range)) >= K_TOP_VALUE {
                    if self.range >= K_BOT_VALUE {
                        break;
                    }
                    self.range = self.low.wrapping_neg() & (K_BOT_VALUE - 1);
                }
                out.push((self.low >> 24) as u8);
                self.range <<= 8;
                self.low <<= 8;
            }
        }

        fn range_encode(&mut self, out: &mut Vec<u8>, start: u32, size: u32, total: u32) {
            self.range /= total;
            self.low = self.low.wrapping_add(start.wrapping_mul(self.range));
            self.range = self.range.wrapping_mul(size);
            self.normalize(out);
        }

        fn range_encode_bit_0(&mut self, out: &mut Vec<u8>, size0: u32) {
            self.range >>= 14;
            self.range = self.range.wrapping_mul(size0);
            self.normalize(out);
        }

        fn range_encode_bit_1(&mut self, out: &mut Vec<u8>, size0: u32) {
            self.range >>= 14;
            self.low = self.low.wrapping_add(size0.wrapping_mul(self.range));
            self.range = self.range.wrapping_mul(PPMD_BIN_SCALE - size0);
            self.normalize(out);
        }

        fn flush(&mut self, out: &mut Vec<u8>) {
            for _ in 0..4 {
                out.push((self.low >> 24) as u8);
                self.low <<= 8;
            }
        }

        /// Encodes a byte (`Some(b)`) or the PPMd8 end-of-stream marker (`None`).
        fn encode_symbol(&mut self, out: &mut Vec<u8>, symbol: Option<u8>) {
            let mut char_mask = [true; 256];
            let min_num_stats = usize::from(self.model.ctx_num_stats(self.model.min_context));

            if min_num_stats != 0 {
                let mut s = self.model.ctx_stats(self.model.min_context);
                let summ_freq = u32::from(self.model.ctx_summ_freq(self.model.min_context));
                let first_freq = u32::from(self.model.state_freq(s));
                if symbol == Some(self.model.state_symbol(s)) {
                    self.range_encode(out, 0, first_freq, summ_freq);
                    self.model.found_state = s;
                    self.model.update1_0();
                    return;
                }
                self.model.prev_success = 0;
                let mut sum = first_freq;
                for _ in 0..min_num_stats {
                    s += STATE_SIZE_U32;
                    let freq = u32::from(self.model.state_freq(s));
                    if symbol == Some(self.model.state_symbol(s)) {
                        self.range_encode(out, sum, freq, summ_freq);
                        self.model.found_state = s;
                        self.model.update1();
                        return;
                    }
                    sum += freq;
                }
                self.range_encode(out, sum, summ_freq - sum, summ_freq);
                let base = self.model.ctx_stats(self.model.min_context);
                for idx in 0..=min_num_stats {
                    let sym = self
                        .model
                        .state_symbol(base + (idx as u32) * STATE_SIZE_U32);
                    char_mask[usize::from(sym)] = false;
                }
            } else {
                let (row, col) = self.model.bin_summ_indices();
                let prob = self.model.bin_summ[row][col];
                let one = Ppmd8::ctx_one_state_ref(self.model.min_context);
                let one_sym = self.model.state_symbol(one);
                if symbol == Some(one_sym) {
                    self.range_encode_bit_0(out, u32::from(prob));
                    self.model.bin_summ[row][col] = ppmd_update_prob_0(prob);
                    self.model.found_state = one;
                    self.model.update_bin();
                    return;
                }
                self.range_encode_bit_1(out, u32::from(prob));
                let updated = ppmd_update_prob_1(prob);
                self.model.bin_summ[row][col] = updated;
                self.model.init_esc = u32::from(PPMD_K_EXP_ESCAPE[usize::from(updated >> 10)]);
                char_mask[usize::from(one_sym)] = false;
                self.model.prev_success = 0;
            }

            loop {
                let num_masked = usize::from(self.model.ctx_num_stats(self.model.min_context));
                let cur_num_stats = loop {
                    self.model.order_fall += 1;
                    let suffix = self.model.ctx_suffix(self.model.min_context);
                    if suffix == 0 {
                        assert!(symbol.is_none());
                        return;
                    }
                    self.model.min_context = suffix;
                    let ns = usize::from(self.model.ctx_num_stats(self.model.min_context));
                    if ns != num_masked {
                        break ns;
                    }
                };

                let (see_ref, esc_freq) = self.model.make_esc_freq(num_masked);
                let mut s = self.model.ctx_stats(self.model.min_context);
                let mut sum = 0u32;
                let mut remaining = cur_num_stats + 1;
                while remaining != 0 {
                    let cur = self.model.state_symbol(s);
                    if symbol == Some(cur) {
                        let low = sum;
                        let s1 = s;
                        let s1_freq = u32::from(self.model.state_freq(s1));
                        while remaining != 0 {
                            let sym = self.model.state_symbol(s);
                            if char_mask[usize::from(sym)] {
                                sum += u32::from(self.model.state_freq(s));
                            }
                            s += STATE_SIZE_U32;
                            remaining -= 1;
                        }
                        self.range_encode(out, low, s1_freq, sum + esc_freq);
                        self.model.see_mut(see_ref).update();
                        self.model.found_state = s1;
                        self.model.update2();
                        return;
                    }
                    if char_mask[usize::from(cur)] {
                        sum += u32::from(self.model.state_freq(s));
                        char_mask[usize::from(cur)] = false;
                    }
                    s += STATE_SIZE_U32;
                    remaining -= 1;
                }

                self.range_encode(out, sum, esc_freq, sum + esc_freq);
                let see = self.model.see_mut(see_ref);
                see.summ = see.summ.wrapping_add((sum + esc_freq) as u16);
            }
        }
    }

    fn encode_ppmd8(
        data: &[u8],
        order: u32,
        mem_size: u32,
        restore_method: u32,
        with_end_marker: bool,
    ) -> Vec<u8> {
        let mut enc = TestPpmd8Encoder::new(order, mem_size, restore_method);
        let mut out = Vec::new();
        for &b in data {
            enc.encode_symbol(&mut out, Some(b));
        }
        if with_end_marker {
            enc.encode_symbol(&mut out, None);
        }
        enc.flush(&mut out);
        out
    }

    fn decode_ppmd8_until_end(
        encoded: &[u8],
        order: u32,
        mem_size: u32,
        restore_method: u32,
    ) -> Vec<u8> {
        let mut model = Ppmd8::construct();
        model.alloc(mem_size).expect("alloc ppmd8");
        let mut reader = SliceByteIn::new(encoded);
        // Match libarchive's ZIP sequence: RangeDec_Init before Ppmd8_Init.
        model.range_dec_init(&mut reader).expect("range_dec_init");
        model.init(order, restore_method).expect("init ppmd8");
        let mut out = Vec::new();
        while let Some(b) = model.decode_symbol(&mut reader).expect("decode symbol") {
            out.push(b);
        }
        out
    }

    fn build_stress_payload(len: usize) -> Vec<u8> {
        let mut data = Vec::with_capacity(len);
        let mut state: u64 = 0x9E37_79B9_7F4A_7C15;
        for i in 0..len {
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
        data
    }

    #[test]
    fn roundtrip_basic_samples_both_restore_methods() {
        let samples: &[&[u8]] = &[
            b"",
            b"a",
            b"\x00",
            b"\xff",
            b"Hello, PPMd8 ZIP method 98! Hello, PPMd8 ZIP method 98!",
            b"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        ];
        for &restore in &[PPMD8_RESTORE_METHOD_RESTART, PPMD8_RESTORE_METHOD_CUT_OFF] {
            for &sample in samples {
                let enc = encode_ppmd8(sample, 6, 1 << 16, restore, true);
                let dec = decode_ppmd8_until_end(&enc, 6, 1 << 16, restore);
                assert_eq!(dec, sample, "mismatch for restore={restore}");
            }
        }
    }

    #[test]
    fn roundtrip_all_byte_values_and_orders() {
        let mut payload = Vec::with_capacity(4096);
        for rep in 0..16u8 {
            for b in 0..=255u8 {
                payload.push(b.wrapping_add(rep));
            }
        }
        for &restore in &[PPMD8_RESTORE_METHOD_RESTART, PPMD8_RESTORE_METHOD_CUT_OFF] {
            for &order in &[PPMD8_MIN_ORDER, 3, 6, 8, 12, PPMD8_MAX_ORDER] {
                let enc = encode_ppmd8(&payload, order, 1 << 16, restore, true);
                let dec = decode_ppmd8_until_end(&enc, order, 1 << 16, restore);
                assert_eq!(
                    dec, payload,
                    "mismatch for order={order}, restore={restore}"
                );
            }
        }
    }

    #[test]
    fn roundtrip_small_memory_stresses_restart_cutoff_glue_and_alignment() {
        let data = build_stress_payload(65536);
        let cases = [
            (2, 4096, PPMD8_RESTORE_METHOD_RESTART),
            (6, 4096, PPMD8_RESTORE_METHOD_RESTART),
            (16, 4096, PPMD8_RESTORE_METHOD_RESTART),
            (2, 4096, PPMD8_RESTORE_METHOD_CUT_OFF),
            (6, 4096, PPMD8_RESTORE_METHOD_CUT_OFF),
            (16, 4096, PPMD8_RESTORE_METHOD_CUT_OFF),
            // Non-4-byte-aligned memory sizes to exercise AlignOffset (1..=4).
            (6, 4099, PPMD8_RESTORE_METHOD_RESTART),
            (6, 4101, PPMD8_RESTORE_METHOD_CUT_OFF),
            (6, 4102, PPMD8_RESTORE_METHOD_CUT_OFF),
            (6, 4103, PPMD8_RESTORE_METHOD_RESTART),
            // Minimum memory size (2048 B) with both restore modes.
            (6, PPMD8_MIN_MEM_SIZE, PPMD8_RESTORE_METHOD_RESTART),
            (6, PPMD8_MIN_MEM_SIZE, PPMD8_RESTORE_METHOD_CUT_OFF),
        ];

        for (order, mem_size, restore) in cases {
            let enc = encode_ppmd8(&data, order, mem_size, restore, true);
            let dec = decode_ppmd8_until_end(&enc, order, mem_size, restore);
            assert_eq!(
                dec, data,
                "stress roundtrip failed for order={order}, mem={mem_size}, restore={restore}"
            );
        }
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
    fn bit_exact_parity_with_c_libarchive_ppmd8() {
        // Exact compressed bytes cross-verified with libarchive's C archive_ppmd8.c
        // (__archive_ppmd8_functions.Ppmd8_DecodeSymbol).
        let hello = b"Hello, PPMd8 ZIP method 98! Hello, PPMd8 ZIP method 98!";
        let expected_hello: &[u8] = &[
            0x48, 0x1f, 0x4b, 0xec, 0xd7, 0x48, 0x6a, 0x69, 0x3b, 0xa7, 0x9f, 0xf6, 0x81, 0x17,
            0xf4, 0xe3, 0x98, 0x5d, 0x8e, 0xab, 0x51, 0xcd, 0x25, 0x3d, 0xb1, 0x2a, 0x85, 0xca,
            0xf8, 0xe1, 0x5f, 0x26, 0x00,
        ];
        for &restore in &[PPMD8_RESTORE_METHOD_RESTART, PPMD8_RESTORE_METHOD_CUT_OFF] {
            let dec = decode_ppmd8_until_end(expected_hello, 6, 1 << 16, restore);
            assert_eq!(dec, hello);
            let enc = encode_ppmd8(hello, 6, 1 << 16, restore, true);
            assert_eq!(enc, expected_hello);
            assert_eq!(fnv1a64(&enc), 0xeb37_4537_132c_313f);
        }

        // 64 KiB stress streams verified bit-for-bit against C archive_ppmd8.c
        // across Restart, CutOff, GlueFreeBlocks, MoveUnitsUp, ExpandTextArea, and AlignOffset.
        let data = build_stress_payload(65536);
        let c_verified_cases = [
            (
                6u32,
                4096u32,
                PPMD8_RESTORE_METHOD_RESTART,
                27571usize,
                0xe74f_0a7d_8aaa_5a71u64,
            ),
            (
                6,
                4096,
                PPMD8_RESTORE_METHOD_CUT_OFF,
                21275,
                0x8f3f_e1e5_b45d_ed72,
            ),
            (
                16,
                4096,
                PPMD8_RESTORE_METHOD_CUT_OFF,
                24086,
                0xe951_efa6_b70d_2fdd,
            ),
            (
                6,
                4099,
                PPMD8_RESTORE_METHOD_RESTART,
                27575,
                0x5a10_0ed1_5e6e_081b,
            ),
            (
                6,
                4101,
                PPMD8_RESTORE_METHOD_CUT_OFF,
                21230,
                0xbfde_a305_5eb3_687f,
            ),
            (
                6,
                4102,
                PPMD8_RESTORE_METHOD_CUT_OFF,
                21260,
                0x839c_7e79_eaef_1ffa,
            ),
            (
                6,
                2048,
                PPMD8_RESTORE_METHOD_RESTART,
                49102,
                0x1d8c_afdb_9571_6225,
            ),
        ];
        for (order, mem, restore, exp_len, exp_hash) in c_verified_cases {
            let enc = encode_ppmd8(&data, order, mem, restore, true);
            assert_eq!(
                enc.len(),
                exp_len,
                "length mismatch for order={order}, mem={mem}, restore={restore}"
            );
            assert_eq!(
                fnv1a64(&enc),
                exp_hash,
                "FNV-1a mismatch against C archive_ppmd8.c for order={order}, mem={mem}, restore={restore}"
            );
            let dec = decode_ppmd8_until_end(&enc, order, mem, restore);
            assert_eq!(dec, data);
        }
    }

    #[test]
    fn streaming_byte_by_byte_decoding_matches_full_slice() {
        let data = b"Streaming byte-by-byte PPMd8 ZIP method 98 check! ".repeat(60);
        let encoded = encode_ppmd8(&data, 6, 1 << 16, PPMD8_RESTORE_METHOD_CUT_OFF, true);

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
        let mut model = Ppmd8::new(6, 1 << 16, PPMD8_RESTORE_METHOD_CUT_OFF).unwrap();
        model.range_dec_init(&mut reader).unwrap();
        let mut out = Vec::new();
        while let Some(b) = model.decode_symbol(&mut reader).unwrap() {
            out.push(b);
        }
        assert_eq!(out, data);
        assert_eq!(reader.pos, encoded.len());
    }

    #[test]
    fn zip_header_parsing_and_stream_initialization() {
        // Order 8 -> (8 - 1) = 7; Mem 2 MiB -> (2 - 1) = 1 << 4 = 0x10; Restore CutOff -> 1 << 12
        let hdr = ((8u16 - 1) | ((2u16 - 1) << 4) | (1u16 << 12)).to_le_bytes();
        let params = Ppmd8ZipParams::from_le_bytes(hdr).expect("parse valid header");
        assert_eq!(params.max_order, 8);
        assert_eq!(params.mem_size, 2 << 20);
        assert_eq!(params.restore_method, PPMD8_RESTORE_METHOD_CUT_OFF);

        // End-to-end ZIP method 98 stream decode via from_zip_header.
        let text = b"ZIP method 98 PPMd version I Rev 1 test payload! ".repeat(80);
        let payload = encode_ppmd8(&text, 8, 1 << 20, PPMD8_RESTORE_METHOD_CUT_OFF, true);
        let hdr_1m = ((8u16 - 1) | (1u16 << 12)).to_le_bytes();
        let mut reader = SliceByteIn::new(&payload);
        let mut dec = Ppmd8::from_zip_header(hdr_1m, &mut reader).expect("from_zip_header");
        assert_eq!(dec.max_order(), 8);
        assert_eq!(dec.mem_size(), 1 << 20);
        assert_eq!(dec.restore_method(), PPMD8_RESTORE_METHOD_CUT_OFF);

        let mut out = Vec::new();
        while let Some(b) = dec.decode_symbol(&mut reader).expect("decode") {
            out.push(b);
        }
        assert_eq!(out, text);

        // Order 1 (encoded as 0) is rejected.
        let bad_order = 0u16.to_le_bytes();
        assert_eq!(
            Ppmd8ZipParams::from_le_bytes(bad_order),
            Err(PpmdError::InvalidOrder {
                order: 1,
                min: PPMD8_MIN_ORDER,
                max: PPMD8_MAX_ORDER,
            })
        );

        // Restore method 2 (unsupported Freeze) and 3 are rejected.
        let bad_restore = ((6u16 - 1) | (2u16 << 12)).to_le_bytes();
        assert_eq!(
            Ppmd8ZipParams::from_le_bytes(bad_restore),
            Err(PpmdError::InvalidRestoreMethod(2))
        );
    }

    #[test]
    fn parameter_and_allocation_bounds_are_enforced() {
        assert_eq!(
            Ppmd8::new(1, PPMD8_MIN_MEM_SIZE, PPMD8_RESTORE_METHOD_RESTART).err(),
            Some(PpmdError::InvalidOrder {
                order: 1,
                min: PPMD8_MIN_ORDER,
                max: PPMD8_MAX_ORDER,
            })
        );
        assert_eq!(
            Ppmd8::new(17, PPMD8_MIN_MEM_SIZE, PPMD8_RESTORE_METHOD_RESTART).err(),
            Some(PpmdError::InvalidOrder {
                order: 17,
                min: PPMD8_MIN_ORDER,
                max: PPMD8_MAX_ORDER,
            })
        );
        assert_eq!(
            Ppmd8::new(6, PPMD8_MIN_MEM_SIZE, 2).err(),
            Some(PpmdError::InvalidRestoreMethod(2))
        );
        assert_eq!(
            Ppmd8::new(6, PPMD8_MIN_MEM_SIZE - 1, PPMD8_RESTORE_METHOD_RESTART).err(),
            Some(PpmdError::InvalidMemorySize {
                size: PPMD8_MIN_MEM_SIZE - 1,
                min: PPMD8_MIN_MEM_SIZE,
                max: DEFAULT_MAX_MEM_SIZE,
            })
        );
        assert_eq!(
            Ppmd8::new(6, DEFAULT_MAX_MEM_SIZE + 1, PPMD8_RESTORE_METHOD_RESTART).err(),
            Some(PpmdError::InvalidMemorySize {
                size: DEFAULT_MAX_MEM_SIZE + 1,
                min: PPMD8_MIN_MEM_SIZE,
                max: DEFAULT_MAX_MEM_SIZE,
            })
        );
        assert_eq!(
            Ppmd8::new_with_limit(6, 16384, PPMD8_RESTORE_METHOD_RESTART, 8192).err(),
            Some(PpmdError::InvalidMemorySize {
                size: 16384,
                min: PPMD8_MIN_MEM_SIZE,
                max: 8192,
            })
        );

        let mut model = Ppmd8::construct();
        assert!(!model.was_allocated());
        assert_eq!(
            model.init(6, PPMD8_RESTORE_METHOD_RESTART),
            Err(PpmdError::NotInitialized)
        );

        let mut reader = SliceByteIn::new(&[0, 0, 0, 0]);
        assert_eq!(
            model.decode_symbol(&mut reader),
            Err(PpmdError::NotInitialized)
        );

        model.alloc(4096).unwrap();
        assert!(model.was_allocated());
        assert_eq!(model.mem_size(), 4096);
        model.init(6, PPMD8_RESTORE_METHOD_CUT_OFF).unwrap();
        // Range decoder not initialized yet.
        assert_eq!(
            model.decode_symbol(&mut reader),
            Err(PpmdError::NotInitialized)
        );
        model.free();
        assert!(!model.was_allocated());
        assert_eq!(model.mem_size(), 0);
    }

    #[test]
    fn corrupt_streams_and_bad_headers_never_panic_or_hang() {
        let mut model = Ppmd8::new(6, 4096, PPMD8_RESTORE_METHOD_RESTART).unwrap();
        let mut all_ff = SliceByteIn::new(&[0xFF, 0xFF, 0xFF, 0xFF]);
        assert_eq!(
            model.range_dec_init(&mut all_ff),
            Err(PpmdError::RangeDecoderInitFailed)
        );

        let corrupt_inputs: &[&[u8]] = &[
            &[0, 0, 0, 0],
            &[0xFE, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF],
            &[0x12, 0x34, 0x56, 0x78, 0x9A, 0xBC, 0xDE, 0xF0],
            &[0x80, 0x00, 0x80, 0x00, 0xFF, 0x00, 0xFF, 0x00],
            &[0xFF, 0x00, 0x00, 0x00, 0xFF, 0xFF, 0xFF, 0xFF],
        ];
        for &restore in &[PPMD8_RESTORE_METHOD_RESTART, PPMD8_RESTORE_METHOD_CUT_OFF] {
            for &inp in corrupt_inputs {
                let mut m = Ppmd8::new(6, 4096, restore).unwrap();
                let mut r = SliceByteIn::new(inp);
                if m.range_dec_init(&mut r).is_ok() {
                    for _ in 0..512 {
                        match m.decode_symbol(&mut r) {
                            Ok(Some(_)) => {}
                            Ok(None) | Err(_) => break,
                        }
                    }
                }
            }
        }
    }
}
