//! Mtree v2 and v1 (classic) archive writer matching
//! `libarchive/archive_write_set_format_mtree.c`.
//!
//! Supports classic and v2 output, indentation (`indent`), `/set` and `/unset`
//! global defaults (`use-set`), directory-only mode (`dironly`), full keyword
//! selection (`all`, `!all`, individual keywords), POSIX 1003.2 `cksum`, and
//! streaming MD5/RIPEMD-160/SHA-1/SHA-256/SHA-384/SHA-512 digests in 100% safe
//! Rust (`#![forbid(unsafe_code)]`).

use std::borrow::Cow;
use std::collections::BTreeMap;
use std::io::Write as _;
use std::time::SystemTime;

use libarchive_core::codes::FormatCode;
use libarchive_core::error::{ArchiveError, ArchiveResult, ArchiveStatus, ARCHIVE_ERRNO_MISC};
use libarchive_core::options::OptionOutcome;
use libarchive_crypto::digest::{
    Md5Hasher, Rmd160Hasher, Sha1Hasher, Sha256Hasher, Sha384Hasher, Sha512Hasher, MD5_DIGEST_LEN,
    RMD160_DIGEST_LEN, SHA1_DIGEST_LEN, SHA256_DIGEST_LEN, SHA384_DIGEST_LEN, SHA512_DIGEST_LEN,
};
use libarchive_engine::write::{WriteContext, WriteFormat, WriteFormatFactory};
use libarchive_entry::entry::{
    ArchiveEntry, DigestType, AE_IFBLK, AE_IFCHR, AE_IFDIR, AE_IFIFO, AE_IFLNK, AE_IFREG, AE_IFSOCK,
};
use libarchive_entry::stat::system_time_to_unix;

// ---------------------------------------------------------------------------
// Formatting constants & keyword bitmasks (matching C)
// ---------------------------------------------------------------------------

const INDENTNAMELEN: usize = 15;
const MAXLINELEN: usize = 80;
const FLUSH_THRESHOLD: usize = 32_768;

const F_CKSUM: u32 = 0x0000_0001;
const F_DEV: u32 = 0x0000_0002;
const F_FLAGS: u32 = 0x0000_0008;
const F_GID: u32 = 0x0000_0010;
const F_GNAME: u32 = 0x0000_0020;
const F_MD5: u32 = 0x0000_0100;
const F_MODE: u32 = 0x0000_0200;
const F_NLINK: u32 = 0x0000_0400;
const F_RMD160: u32 = 0x0000_2000;
const F_SHA1: u32 = 0x0000_4000;
const F_SIZE: u32 = 0x0000_8000;
const F_SLINK: u32 = 0x0001_0000;
const F_TIME: u32 = 0x0004_0000;
const F_TYPE: u32 = 0x0008_0000;
const F_UID: u32 = 0x0010_0000;
const F_UNAME: u32 = 0x0020_0000;
const F_SHA256: u32 = 0x0080_0000;
const F_SHA384: u32 = 0x0100_0000;
const F_SHA512: u32 = 0x0200_0000;
const F_INO: u32 = 0x0400_0000;
const F_RESDEV: u32 = 0x0800_0000;

const SET_KEYS: u32 = F_FLAGS | F_GID | F_GNAME | F_MODE | F_TYPE | F_UID | F_UNAME;

const DEFAULT_KEYS: u32 = F_DEV
    | F_FLAGS
    | F_GID
    | F_GNAME
    | F_SLINK
    | F_MODE
    | F_NLINK
    | F_SIZE
    | F_TIME
    | F_TYPE
    | F_UID
    | F_UNAME;

/// POSIX 1003.2 CRC-32 lookup table (exact copy of `crctab[]` in C).
const CRCTAB: [u32; 256] = [
    0x0000_0000,
    0x04c1_1db7,
    0x0982_3b6e,
    0x0d43_26d9,
    0x1304_76dc,
    0x17c5_6b6b,
    0x1a86_4db2,
    0x1e47_5005,
    0x2608_edb8,
    0x22c9_f00f,
    0x2f8a_d6d6,
    0x2b4b_cb61,
    0x350c_9b64,
    0x31cd_86d3,
    0x3c8e_a00a,
    0x384f_bdbd,
    0x4c11_db70,
    0x48d0_c6c7,
    0x4593_e01e,
    0x4152_fda9,
    0x5f15_adac,
    0x5bd4_b01b,
    0x5697_96c2,
    0x5256_8b75,
    0x6a19_36c8,
    0x6ed8_2b7f,
    0x639b_0da6,
    0x675a_1011,
    0x791d_4014,
    0x7ddc_5da3,
    0x709f_7b7a,
    0x745e_66cd,
    0x9823_b6e0,
    0x9ce2_ab57,
    0x91a1_8d8e,
    0x9560_9039,
    0x8b27_c03c,
    0x8fe6_dd8b,
    0x82a5_fb52,
    0x8664_e6e5,
    0xbe2b_5b58,
    0xbaea_46ef,
    0xb7a9_6036,
    0xb368_7d81,
    0xad2f_2d84,
    0xa9ee_3033,
    0xa4ad_16ea,
    0xa06c_0b5d,
    0xd432_6d90,
    0xd0f3_7027,
    0xddb0_56fe,
    0xd971_4b49,
    0xc736_1b4c,
    0xc3f7_06fb,
    0xceb4_2022,
    0xca75_3d95,
    0xf23a_8028,
    0xf6fb_9d9f,
    0xfbb8_bb46,
    0xff79_a6f1,
    0xe13e_f6f4,
    0xe5ff_eb43,
    0xe8bc_cd9a,
    0xec7d_d02d,
    0x3486_7077,
    0x3047_6dc0,
    0x3d04_4b19,
    0x39c5_56ae,
    0x2782_06ab,
    0x2343_1b1c,
    0x2e00_3dc5,
    0x2ac1_2072,
    0x128e_9dcf,
    0x164f_8078,
    0x1b0c_a6a1,
    0x1fcd_bb16,
    0x018a_eb13,
    0x054b_f6a4,
    0x0808_d07d,
    0x0cc9_cdca,
    0x7897_ab07,
    0x7c56_b6b0,
    0x7115_9069,
    0x75d4_8dde,
    0x6b93_dddb,
    0x6f52_c06c,
    0x6211_e6b5,
    0x66d0_fb02,
    0x5e9f_46bf,
    0x5a5e_5b08,
    0x571d_7dd1,
    0x53dc_6066,
    0x4d9b_3063,
    0x495a_2dd4,
    0x4419_0b0d,
    0x40d8_16ba,
    0xaca5_c697,
    0xa864_db20,
    0xa527_fdf9,
    0xa1e6_e04e,
    0xbfa1_b04b,
    0xbb60_adfc,
    0xb623_8b25,
    0xb2e2_9692,
    0x8aad_2b2f,
    0x8e6c_3698,
    0x832f_1041,
    0x87ee_0df6,
    0x99a9_5df3,
    0x9d68_4044,
    0x902b_669d,
    0x94ea_7b2a,
    0xe0b4_1de7,
    0xe475_0050,
    0xe936_2689,
    0xedf7_3b3e,
    0xf3b0_6b3b,
    0xf771_768c,
    0xfa32_5055,
    0xfef3_4de2,
    0xc6bc_f05f,
    0xc27d_ede8,
    0xcf3e_cb31,
    0xcbff_d686,
    0xd5b8_8683,
    0xd179_9b34,
    0xdc3a_bded,
    0xd8fb_a05a,
    0x690c_e0ee,
    0x6dcd_fd59,
    0x608e_db80,
    0x644f_c637,
    0x7a08_9632,
    0x7ec9_8b85,
    0x738a_ad5c,
    0x774b_b0eb,
    0x4f04_0d56,
    0x4bc5_10e1,
    0x4686_3638,
    0x4247_2b8f,
    0x5c00_7b8a,
    0x58c1_663d,
    0x5582_40e4,
    0x5143_5d53,
    0x251d_3b9e,
    0x21dc_2629,
    0x2c9f_00f0,
    0x285e_1d47,
    0x3619_4d42,
    0x32d8_50f5,
    0x3f9b_762c,
    0x3b5a_6b9b,
    0x0315_d626,
    0x07d4_cb91,
    0x0a97_ed48,
    0x0e56_f0ff,
    0x1011_a0fa,
    0x14d0_bd4d,
    0x1993_9b94,
    0x1d52_8623,
    0xf12f_560e,
    0xf5ee_4bb9,
    0xf8ad_6d60,
    0xfc6c_70d7,
    0xe22b_20d2,
    0xe6ea_3d65,
    0xeba9_1bbc,
    0xef68_060b,
    0xd727_bbb6,
    0xd3e6_a601,
    0xdea5_80d8,
    0xda64_9d6f,
    0xc423_cd6a,
    0xc0e2_d0dd,
    0xcda1_f604,
    0xc960_ebb3,
    0xbd3e_8d7e,
    0xb9ff_90c9,
    0xb4bc_b610,
    0xb07d_aba7,
    0xae3a_fba2,
    0xaafb_e615,
    0xa7b8_c0cc,
    0xa379_dd7b,
    0x9b36_60c6,
    0x9ff7_7d71,
    0x92b4_5ba8,
    0x9675_461f,
    0x8832_161a,
    0x8cf3_0bad,
    0x81b0_2d74,
    0x8571_30c3,
    0x5d8a_9099,
    0x594b_8d2e,
    0x5408_abf7,
    0x50c9_b640,
    0x4e8e_e645,
    0x4a4f_fbf2,
    0x470c_dd2b,
    0x43cd_c09c,
    0x7b82_7d21,
    0x7f43_6096,
    0x7200_464f,
    0x76c1_5bf8,
    0x6886_0bfd,
    0x6c47_164a,
    0x6104_3093,
    0x65c5_2d24,
    0x119b_4be9,
    0x155a_565e,
    0x1819_7087,
    0x1cd8_6d30,
    0x029f_3d35,
    0x065e_2082,
    0x0b1d_065b,
    0x0fdc_1bec,
    0x3793_a651,
    0x3352_bbe6,
    0x3e11_9d3f,
    0x3ad0_8088,
    0x2497_d08d,
    0x2056_cd3a,
    0x2d15_ebe3,
    0x29d4_f654,
    0xc5a9_2679,
    0xc168_3bce,
    0xcc2b_1d17,
    0xc8ea_00a0,
    0xd6ad_50a5,
    0xd26c_4d12,
    0xdf2f_6bcb,
    0xdbee_767c,
    0xe3a1_cbc1,
    0xe760_d676,
    0xea23_f0af,
    0xeee2_ed18,
    0xf0a5_bd1d,
    0xf464_a0aa,
    0xf927_8673,
    0xfde6_9bc4,
    0x89b8_fd09,
    0x8d79_e0be,
    0x803a_c667,
    0x84fb_dbd0,
    0x9abc_8bd5,
    0x9e7d_9662,
    0x933e_b0bb,
    0x97ff_ad0c,
    0xafb0_10b1,
    0xab71_0d06,
    0xa632_2bdf,
    0xa2f3_3668,
    0xbcb4_666d,
    0xb875_7bda,
    0xb536_5d03,
    0xb1f7_40b4,
];

/// Safe unquoted bytes for mtree output (exact copy of `safe_char[256]` in C).
const WRITE_SAFE_CHAR: [u8; 256] = [
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, // 00 - 0F
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, // 10 - 1F
    // !"$%&'()+,-./  EXCLUSION: ' ' (0x20), '#' (0x23), '*' (0x2A)
    0, 1, 1, 0, 1, 1, 1, 1, 1, 1, 0, 1, 1, 1, 1, 1, // 20 - 2F
    // 0123456789:;<>  EXCLUSION: '=' (0x3D), '?' (0x3F)
    1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 0, 1, 0, // 30 - 3F
    // @ABCDEFGHIJKLMNO
    1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, // 40 - 4F
    // PQRSTUVWXYZ]^_  EXCLUSION: '[' (0x5B), '\' (0x5C)
    1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 0, 0, 1, 1, 1, // 50 - 5F
    // `abcdefghijklmno
    1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, // 60 - 6F
    // pqrstuvwxyz{|}~  EXCLUSION: DEL (0x7F)
    1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 0, // 70 - 7F
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, // 80 - 8F
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, // 90 - 9F
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, // A0 - AF
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, // B0 - BF
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, // C0 - CF
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, // D0 - DF
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, // E0 - EF
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, // F0 - FF
];

#[inline]
const fn compute_crc(crc: u32, ch: u8) -> u32 {
    (crc << 8) ^ CRCTAB[((crc >> 24) as u8 ^ ch) as usize]
}

type NodeId = usize;

#[derive(Debug, Default)]
struct DirInfo {
    /// Child entries ordered ascending by basename bytes (matches `ARCHIVE_RB_TREE_FOREACH`).
    children: BTreeMap<Vec<u8>, NodeId>,
    /// True if this directory was synthesized automatically as a missing parent.
    is_virtual: bool,
}

#[derive(Debug, Clone)]
struct RegInfo {
    compute_sum: u32,
    crc: u32,
    preset_digest_mask: u32,
    md5: [u8; MD5_DIGEST_LEN],
    rmd160: [u8; RMD160_DIGEST_LEN],
    sha1: [u8; SHA1_DIGEST_LEN],
    sha256: [u8; SHA256_DIGEST_LEN],
    sha384: [u8; SHA384_DIGEST_LEN],
    sha512: [u8; SHA512_DIGEST_LEN],
}

impl Default for RegInfo {
    fn default() -> Self {
        Self {
            compute_sum: 0,
            crc: 0,
            preset_digest_mask: 0,
            md5: [0u8; MD5_DIGEST_LEN],
            rmd160: [0u8; RMD160_DIGEST_LEN],
            sha1: [0u8; SHA1_DIGEST_LEN],
            sha256: [0u8; SHA256_DIGEST_LEN],
            sha384: [0u8; SHA384_DIGEST_LEN],
            sha512: [0u8; SHA512_DIGEST_LEN],
        }
    }
}

#[derive(Debug)]
struct MtreeNode {
    parent: NodeId,
    dir_info: Option<DirInfo>,
    reg_info: Option<RegInfo>,

    parentdir: Vec<u8>,
    basename: Vec<u8>,
    pathname: Vec<u8>,
    symlink: Vec<u8>,
    uname: Vec<u8>,
    gname: Vec<u8>,
    fflags_text: Vec<u8>,

    nlink: u32,
    filetype: u32,
    mode: u32,
    size: i64,
    uid: i64,
    gid: i64,
    mtime: i64,
    mtime_nsec: u32,
    fflags_set: u64,
    fflags_clear: u64,
    rdevmajor: u32,
    rdevminor: u32,
    devmajor: u32,
    devminor: u32,
    ino: i64,
}

#[derive(Debug, Default)]
struct GlobalSetState {
    processing: bool,
    filetype: u32,
    keys: u32,
    uid: i64,
    gid: i64,
    mode: u32,
    fflags_set: u64,
    fflags_clear: u64,
}

#[derive(Debug, Clone, Copy)]
struct AttrCount {
    node: NodeId,
    count: usize,
}

#[derive(Debug, Default)]
struct AttrCounterSet {
    uid_list: Vec<AttrCount>,
    gid_list: Vec<AttrCount>,
    mode_list: Vec<AttrCount>,
    flags_list: Vec<AttrCount>,
}

impl AttrCounterSet {
    fn clear(&mut self) {
        self.uid_list.clear();
        self.gid_list.clear();
        self.mode_list.clear();
        self.flags_list.clear();
    }

    /// Increment matching entry or append a new one, preserving exact
    /// C `attr_counter_inc` promotion/tie-breaking order.
    fn record<F>(list: &mut Vec<AttrCount>, node: NodeId, mut matches: F)
    where
        F: FnMut(NodeId) -> bool,
    {
        if let Some(pos) = list.iter().position(|ac| matches(ac.node)) {
            list[pos].count += 1;
            let new_count = list[pos].count;
            let mut idx = pos;
            while idx > 0 && list[idx - 1].count < new_count {
                list.swap(idx, idx - 1);
                idx -= 1;
            }
        } else {
            list.push(AttrCount { node, count: 1 });
        }
    }

    fn collect(&mut self, nodes: &[MtreeNode], keys: u32, node_id: NodeId) {
        let me = &nodes[node_id];
        if (keys & (F_UNAME | F_UID)) != 0 {
            let uid = me.uid;
            Self::record(&mut self.uid_list, node_id, |id| nodes[id].uid == uid);
        }
        if (keys & (F_GNAME | F_GID)) != 0 {
            let gid = me.gid;
            Self::record(&mut self.gid_list, node_id, |id| nodes[id].gid == gid);
        }
        if (keys & F_MODE) != 0 {
            let mode = me.mode;
            Self::record(&mut self.mode_list, node_id, |id| nodes[id].mode == mode);
        }
        if (keys & F_FLAGS) != 0 {
            let fset = me.fflags_set;
            let fclr = me.fflags_clear;
            Self::record(&mut self.flags_list, node_id, |id| {
                nodes[id].fflags_set == fset && nodes[id].fflags_clear == fclr
            });
        }
    }
}

#[derive(Debug, Default)]
struct ActiveDigests {
    compute_sum: u32,
    crc: u32,
    crc_len: u64,
    md5: Option<Md5Hasher>,
    rmd160: Option<Rmd160Hasher>,
    sha1: Option<Sha1Hasher>,
    sha256: Option<Sha256Hasher>,
    sha384: Option<Sha384Hasher>,
    sha512: Option<Sha512Hasher>,
}

/// Mtree v2 and v1 (classic) [`WriteFormat`] implementation.
#[derive(Debug)]
pub struct MtreeWriteFormat {
    nodes: Vec<MtreeNode>,
    root: Option<NodeId>,
    current_entry: Option<NodeId>,
    cur_dirent: Option<NodeId>,
    cur_dirstr: Vec<u8>,

    ebuf: Vec<u8>,
    buf: Vec<u8>,
    first: bool,
    entry_bytes_remaining: u64,

    set: GlobalSetState,
    acs: AttrCounterSet,
    classic: bool,
    depth: usize,

    digests: ActiveDigests,
    keys: u32,
    dironly: bool,
    indent: bool,
    output_global_set: bool,
}

impl Default for MtreeWriteFormat {
    #[inline]
    fn default() -> Self {
        Self::new()
    }
}

impl MtreeWriteFormat {
    /// Construct a new Mtree v2 writer (`archive_write_set_format_mtree`).
    #[must_use]
    pub fn new() -> Self {
        Self {
            nodes: Vec::new(),
            root: None,
            current_entry: None,
            cur_dirent: None,
            cur_dirstr: Vec::new(),
            ebuf: Vec::new(),
            buf: Vec::new(),
            first: true,
            entry_bytes_remaining: 0,
            set: GlobalSetState::default(),
            acs: AttrCounterSet::default(),
            classic: false,
            depth: 0,
            digests: ActiveDigests::default(),
            keys: DEFAULT_KEYS,
            dironly: false,
            indent: false,
            output_global_set: false,
        }
    }

    /// Construct a new Mtree v1 classic writer (`archive_write_set_format_mtree_classic`).
    #[must_use]
    pub fn classic() -> Self {
        let mut fmt = Self::new();
        fmt.classic = true;
        fmt.output_global_set = true;
        fmt
    }

    fn alloc_node(&mut self, mut node: MtreeNode) -> NodeId {
        let id = self.nodes.len();
        if node.parent == usize::MAX {
            node.parent = id;
        }
        self.nodes.push(node);
        id
    }

    fn build_node(entry: &ArchiveEntry) -> MtreeNode {
        let pathname = entry.pathname_bytes().unwrap_or(b"").to_vec();
        let (parentdir, basename) = canonicalize_pathname(&pathname);

        let filetype = entry.filetype();
        let symlink = match entry.symlink_bytes() {
            Some(s) => s.to_vec(),
            None => Vec::new(),
        };
        let uname = entry.uname_bytes().unwrap_or(b"").to_vec();
        let gname = entry.gname_bytes().unwrap_or(b"").to_vec();
        let fflags_text = entry
            .fflags_text_lossy()
            .map(|c| c.as_bytes().to_vec())
            .unwrap_or_default();
        let (fflags_set, fflags_clear) = entry.fflags();

        let dir_info = if filetype == AE_IFDIR {
            Some(DirInfo::default())
        } else {
            None
        };
        let reg_info = if filetype == AE_IFREG {
            Some(RegInfo::default())
        } else {
            None
        };

        MtreeNode {
            parent: usize::MAX,
            dir_info,
            reg_info,
            parentdir,
            basename,
            pathname,
            symlink,
            uname,
            gname,
            fflags_text,
            nlink: entry.nlink(),
            filetype,
            mode: entry.mode() & 0o7777,
            size: entry.size(),
            uid: entry.uid(),
            gid: entry.gid(),
            mtime: entry.mtime(),
            mtime_nsec: entry.mtime_nsec(),
            fflags_set,
            fflags_clear,
            rdevmajor: entry.rdevmajor(),
            rdevminor: entry.rdevminor(),
            devmajor: entry.devmajor(),
            devminor: entry.devminor(),
            ino: entry.ino64(),
        }
    }

    fn create_virtual_dir(&mut self, pathname: &[u8]) -> NodeId {
        let mut entry = ArchiveEntry::new();
        entry.set_pathname_bytes(pathname);
        entry.set_mode(AE_IFDIR | 0o755);
        let (sec, _nsec) = system_time_to_unix(SystemTime::now());
        entry.set_mtime(sec, 0);

        let mut node = Self::build_node(&entry);
        if let Some(ref mut di) = node.dir_info {
            di.is_virtual = true;
        }
        self.alloc_node(node)
    }

    fn exchange_same_entry(
        &mut self,
        existing_id: NodeId,
        incoming: MtreeNode,
    ) -> ArchiveResult<NodeId> {
        let existing = &mut self.nodes[existing_id];
        if existing.filetype != incoming.filetype {
            let path_str = String::from_utf8_lossy(&existing.pathname);
            return Err(ArchiveError::failed(
                ARCHIVE_ERRNO_MISC,
                format!("Found duplicate entries for `{path_str}' with differing file types"),
            ));
        }

        existing.symlink = incoming.symlink;
        existing.uname = incoming.uname;
        existing.gname = incoming.gname;
        existing.fflags_text = incoming.fflags_text;
        existing.nlink = incoming.nlink;
        existing.filetype = incoming.filetype;
        existing.mode = incoming.mode;
        existing.size = incoming.size;
        existing.uid = incoming.uid;
        existing.gid = incoming.gid;
        existing.fflags_set = incoming.fflags_set;
        existing.fflags_clear = incoming.fflags_clear;
        existing.mtime = incoming.mtime;
        existing.mtime_nsec = incoming.mtime_nsec;
        existing.rdevmajor = incoming.rdevmajor;
        existing.rdevminor = incoming.rdevminor;
        existing.devmajor = incoming.devmajor;
        existing.devminor = incoming.devminor;
        existing.ino = incoming.ino;

        if let Some(ref mut di) = existing.dir_info {
            di.is_virtual = false;
        }

        Ok(existing_id)
    }

    fn tree_add(&mut self, node: MtreeNode) -> ArchiveResult<NodeId> {
        if node.parentdir.is_empty() && node.basename == b"." {
            if node.filetype != AE_IFDIR {
                return Err(ArchiveError::failed(
                    ARCHIVE_ERRNO_MISC,
                    "Root entry '.' must be a directory",
                ));
            }
            if let Some(root_id) = self.root {
                return self.exchange_same_entry(root_id, node);
            }
            let id = self.alloc_node(node);
            self.nodes[id].parent = id;
            self.root = Some(id);
            return Ok(id);
        }

        if node.parentdir.is_empty() {
            let path_str = String::from_utf8_lossy(&node.pathname);
            return Err(ArchiveError::failed(
                ARCHIVE_ERRNO_MISC,
                format!("Internal programming error in generating canonical name for {path_str}"),
            ));
        }

        // Fast path: parent directory matches cached `cur_dirent`.
        if let Some(cur_id) = self.cur_dirent {
            if self.cur_dirstr == node.parentdir {
                let existing = self.nodes[cur_id]
                    .dir_info
                    .as_ref()
                    .and_then(|di| di.children.get(&node.basename).copied());
                if let Some(existing_id) = existing {
                    return self.exchange_same_entry(existing_id, node);
                }
                let basename = node.basename.clone();
                let id = self.alloc_node(node);
                self.nodes[id].parent = cur_id;
                if let Some(ref mut di) = self.nodes[cur_id].dir_info {
                    di.children.insert(basename, id);
                }
                return Ok(id);
            }
        }

        // Traverse parentdir components, synthesizing virtual parent directories as needed.
        let parentdir = node.parentdir.clone();
        let mut dent: Option<NodeId> = self.root;
        let mut pos = 0usize;

        while pos < parentdir.len() {
            let next_slash = parentdir[pos..]
                .iter()
                .position(|&b| b == b'/')
                .map(|rel| pos + rel);
            let comp_end = next_slash.unwrap_or(parentdir.len());
            let comp = &parentdir[pos..comp_end];
            if comp.is_empty() {
                break;
            }

            if comp == b"." && dent.is_some() && dent == self.root {
                pos = match next_slash {
                    Some(s) => s + 1,
                    None => parentdir.len(),
                };
                continue;
            }

            let found = dent.and_then(|d_id| {
                self.nodes[d_id]
                    .dir_info
                    .as_ref()
                    .and_then(|di| di.children.get(comp).copied())
            });

            if let Some(child_id) = found {
                if self.nodes[child_id].dir_info.is_none() {
                    let existing_path = String::from_utf8_lossy(&self.nodes[child_id].pathname);
                    let incoming_path = String::from_utf8_lossy(&node.pathname);
                    return Err(ArchiveError::failed(
                        ARCHIVE_ERRNO_MISC,
                        format!(
                            "`{existing_path}' is not a directory, we cannot insert `{incoming_path}' "
                        ),
                    ));
                }
                dent = Some(child_id);
                pos = match next_slash {
                    Some(s) => s + 1,
                    None => parentdir.len(),
                };
            } else {
                // Create virtual directory for `parentdir[..comp_end]`.
                let vpath = &parentdir[..comp_end];
                let vp_id = self.create_virtual_dir(vpath);
                if self.nodes[vp_id].pathname == b"." {
                    self.nodes[vp_id].parent = vp_id;
                    self.root = Some(vp_id);
                } else if let Some(d_id) = dent {
                    let vp_base = self.nodes[vp_id].basename.clone();
                    self.nodes[vp_id].parent = d_id;
                    if let Some(ref mut di) = self.nodes[d_id].dir_info {
                        di.children.insert(vp_base, vp_id);
                    }
                }
                dent = Some(vp_id);
                pos = match next_slash {
                    Some(s) => s + 1,
                    None => parentdir.len(),
                };
            }
        }

        let Some(parent_id) = dent else {
            return Err(ArchiveError::failed(
                ARCHIVE_ERRNO_MISC,
                "Internal error: missing parent directory node",
            ));
        };

        // Update cached current directory.
        self.cur_dirent = Some(parent_id);
        self.cur_dirstr.clear();
        let p_parent = &self.nodes[parent_id].parentdir;
        let p_base = &self.nodes[parent_id].basename;
        if !p_parent.is_empty() {
            self.cur_dirstr.extend_from_slice(p_parent);
            self.cur_dirstr.push(b'/');
        }
        self.cur_dirstr.extend_from_slice(p_base);

        // Insert node into parent's children map.
        let existing = self.nodes[parent_id]
            .dir_info
            .as_ref()
            .and_then(|di| di.children.get(&node.basename).copied());
        if let Some(existing_id) = existing {
            return self.exchange_same_entry(existing_id, node);
        }

        let basename = node.basename.clone();
        let id = self.alloc_node(node);
        self.nodes[id].parent = parent_id;
        if let Some(ref mut di) = self.nodes[parent_id].dir_info {
            di.children.insert(basename, id);
        }
        Ok(id)
    }

    fn sum_init(&mut self) {
        self.digests.compute_sum = 0;
        self.digests.md5 = None;
        self.digests.rmd160 = None;
        self.digests.sha1 = None;
        self.digests.sha256 = None;
        self.digests.sha384 = None;
        self.digests.sha512 = None;

        if (self.keys & F_CKSUM) != 0 {
            self.digests.compute_sum |= F_CKSUM;
            self.digests.crc = 0;
            self.digests.crc_len = 0;
        }
        if (self.keys & F_MD5) != 0 {
            self.digests.md5 = Some(Md5Hasher::new());
            self.digests.compute_sum |= F_MD5;
        }
        if (self.keys & F_RMD160) != 0 {
            self.digests.rmd160 = Some(Rmd160Hasher::new());
            self.digests.compute_sum |= F_RMD160;
        }
        if (self.keys & F_SHA1) != 0 {
            self.digests.sha1 = Some(Sha1Hasher::new());
            self.digests.compute_sum |= F_SHA1;
        }
        if (self.keys & F_SHA256) != 0 {
            self.digests.sha256 = Some(Sha256Hasher::new());
            self.digests.compute_sum |= F_SHA256;
        }
        if (self.keys & F_SHA384) != 0 {
            self.digests.sha384 = Some(Sha384Hasher::new());
            self.digests.compute_sum |= F_SHA384;
        }
        if (self.keys & F_SHA512) != 0 {
            self.digests.sha512 = Some(Sha512Hasher::new());
            self.digests.compute_sum |= F_SHA512;
        }
    }

    fn copy_preset_digests(reg: &mut RegInfo, entry: &ArchiveEntry, compute_sum: u32) {
        reg.compute_sum = compute_sum;
        reg.preset_digest_mask = 0;

        if (compute_sum & F_MD5) != 0 {
            if let Some(d) = entry.digest(DigestType::Md5) {
                reg.md5.copy_from_slice(d);
                reg.preset_digest_mask |= F_MD5;
            }
        }
        if (compute_sum & F_RMD160) != 0 {
            if let Some(d) = entry.digest(DigestType::Rmd160) {
                reg.rmd160.copy_from_slice(d);
                reg.preset_digest_mask |= F_RMD160;
            }
        }
        if (compute_sum & F_SHA1) != 0 {
            if let Some(d) = entry.digest(DigestType::Sha1) {
                reg.sha1.copy_from_slice(d);
                reg.preset_digest_mask |= F_SHA1;
            }
        }
        if (compute_sum & F_SHA256) != 0 {
            if let Some(d) = entry.digest(DigestType::Sha256) {
                reg.sha256.copy_from_slice(d);
                reg.preset_digest_mask |= F_SHA256;
            }
        }
        if (compute_sum & F_SHA384) != 0 {
            if let Some(d) = entry.digest(DigestType::Sha384) {
                reg.sha384.copy_from_slice(d);
                reg.preset_digest_mask |= F_SHA384;
            }
        }
        if (compute_sum & F_SHA512) != 0 {
            if let Some(d) = entry.digest(DigestType::Sha512) {
                reg.sha512.copy_from_slice(d);
                reg.preset_digest_mask |= F_SHA512;
            }
        }
    }

    fn sum_update(&mut self, node_id: NodeId, data: &[u8]) {
        if (self.digests.compute_sum & F_CKSUM) != 0 {
            for &b in data {
                self.digests.crc = compute_crc(self.digests.crc, b);
            }
            self.digests.crc_len = self.digests.crc_len.saturating_add(data.len() as u64);
        }

        if let Some(ref mut h) = self.digests.md5 {
            h.update(data);
        }
        if let Some(ref mut h) = self.digests.rmd160 {
            h.update(data);
        }
        if let Some(ref mut h) = self.digests.sha1 {
            h.update(data);
        }
        if let Some(ref mut h) = self.digests.sha256 {
            h.update(data);
        }
        if let Some(ref mut h) = self.digests.sha384 {
            h.update(data);
        }
        if let Some(ref mut h) = self.digests.sha512 {
            h.update(data);
        }

        if let Some(r) = self.nodes[node_id].reg_info.as_mut() {
            r.preset_digest_mask &= !(self.digests.compute_sum
                & (F_MD5 | F_RMD160 | F_SHA1 | F_SHA256 | F_SHA384 | F_SHA512));
        }
    }

    fn sum_final(&mut self, node_id: NodeId) {
        let compute_sum = self.digests.compute_sum;

        let crc_val = if (compute_sum & F_CKSUM) != 0 {
            let mut crc = self.digests.crc;
            let mut len = self.digests.crc_len;
            while len != 0 {
                crc = compute_crc(crc, (len & 0xff) as u8);
                len >>= 8;
            }
            !crc
        } else {
            0
        };

        let md5 = self.digests.md5.take().map(Md5Hasher::finalize);
        let rmd160 = self.digests.rmd160.take().map(Rmd160Hasher::finalize);
        let sha1 = self.digests.sha1.take().map(Sha1Hasher::finalize);
        let sha256 = self.digests.sha256.take().map(Sha256Hasher::finalize);
        let sha384 = self.digests.sha384.take().map(Sha384Hasher::finalize);
        let sha512 = self.digests.sha512.take().map(Sha512Hasher::finalize);

        if let Some(reg) = self.nodes[node_id].reg_info.as_mut() {
            if (compute_sum & F_CKSUM) != 0 {
                reg.crc = crc_val;
            }
            if let Some(d) = md5 {
                if (reg.preset_digest_mask & F_MD5) == 0 {
                    reg.md5 = d;
                }
            }
            if let Some(d) = rmd160 {
                if (reg.preset_digest_mask & F_RMD160) == 0 {
                    reg.rmd160 = d;
                }
            }
            if let Some(d) = sha1 {
                if (reg.preset_digest_mask & F_SHA1) == 0 {
                    reg.sha1 = d;
                }
            }
            if let Some(d) = sha256 {
                if (reg.preset_digest_mask & F_SHA256) == 0 {
                    reg.sha256 = d;
                }
            }
            if let Some(d) = sha384 {
                if (reg.preset_digest_mask & F_SHA384) == 0 {
                    reg.sha384 = d;
                }
            }
            if let Some(d) = sha512 {
                if (reg.preset_digest_mask & F_SHA512) == 0 {
                    reg.sha512 = d;
                }
            }
            reg.compute_sum = compute_sum;
        }
    }

    /// Emit `/unset` and `/set` lines based on the frequency table collected
    /// for the current directory's children (exact match to C `write_global`).
    fn write_global(&mut self) {
        let mut setstr: Vec<u8> = Vec::new();
        let mut unsetstr: Vec<u8> = Vec::new();

        let mut keys = self.keys & SET_KEYS;
        let oldkeys = self.set.keys;
        let mut effkeys = keys;

        let uid_top = self.acs.uid_list.first().copied();
        let gid_top = self.acs.gid_list.first().copied();
        let mode_top = self.acs.mode_list.first().copied();
        let flags_top = self.acs.flags_list.first().copied();

        if self.set.processing {
            effkeys &= !F_TYPE;
            match uid_top {
                None => effkeys &= !(F_UNAME | F_UID),
                Some(top)
                    if (oldkeys & (F_UNAME | F_UID)) != 0
                        && (top.count < 2 || self.set.uid == self.nodes[top.node].uid) =>
                {
                    effkeys &= !(F_UNAME | F_UID);
                }
                _ => {}
            }
            match gid_top {
                None => effkeys &= !(F_GNAME | F_GID),
                Some(top)
                    if (oldkeys & (F_GNAME | F_GID)) != 0
                        && (top.count < 2 || self.set.gid == self.nodes[top.node].gid) =>
                {
                    effkeys &= !(F_GNAME | F_GID);
                }
                _ => {}
            }
            match mode_top {
                None => effkeys &= !F_MODE,
                Some(top)
                    if (oldkeys & F_MODE) != 0
                        && (top.count < 2 || self.set.mode == self.nodes[top.node].mode) =>
                {
                    effkeys &= !F_MODE;
                }
                _ => {}
            }
            match flags_top {
                None => effkeys &= !F_FLAGS,
                Some(top) if (oldkeys & F_FLAGS) != 0 => {
                    let node = &self.nodes[top.node];
                    if top.count < 2
                        || (node.fflags_set == self.set.fflags_set
                            && node.fflags_clear == self.set.fflags_clear)
                    {
                        effkeys &= !F_FLAGS;
                    }
                }
                _ => {}
            }
        } else {
            if uid_top.is_none() {
                keys &= !(F_UNAME | F_UID);
            }
            if gid_top.is_none() {
                keys &= !(F_GNAME | F_GID);
            }
            if mode_top.is_none() {
                keys &= !F_MODE;
            }
            if flags_top.is_none() {
                keys &= !F_FLAGS;
            }
        }

        if (keys & effkeys & F_TYPE) != 0 {
            if self.dironly {
                setstr.extend_from_slice(b" type=dir");
                self.set.filetype = AE_IFDIR;
            } else {
                setstr.extend_from_slice(b" type=file");
                self.set.filetype = AE_IFREG;
            }
        }
        if (keys & effkeys & F_UNAME) != 0 {
            if let Some(top) = uid_top {
                if !self.nodes[top.node].uname.is_empty() {
                    setstr.extend_from_slice(b" uname=");
                    mtree_quote(&mut setstr, &self.nodes[top.node].uname);
                } else {
                    keys &= !F_UNAME;
                    if (oldkeys & F_UNAME) != 0 {
                        unsetstr.extend_from_slice(b" uname");
                    }
                }
            }
        }
        if (keys & effkeys & F_UID) != 0 {
            if let Some(top) = uid_top {
                self.set.uid = self.nodes[top.node].uid;
                let _ = write!(setstr, " uid={}", self.set.uid);
            }
        }
        if (keys & effkeys & F_GNAME) != 0 {
            if let Some(top) = gid_top {
                if !self.nodes[top.node].gname.is_empty() {
                    setstr.extend_from_slice(b" gname=");
                    mtree_quote(&mut setstr, &self.nodes[top.node].gname);
                } else {
                    keys &= !F_GNAME;
                    if (oldkeys & F_GNAME) != 0 {
                        unsetstr.extend_from_slice(b" gname");
                    }
                }
            }
        }
        if (keys & effkeys & F_GID) != 0 {
            if let Some(top) = gid_top {
                self.set.gid = self.nodes[top.node].gid;
                let _ = write!(setstr, " gid={}", self.set.gid);
            }
        }
        if (keys & effkeys & F_MODE) != 0 {
            if let Some(top) = mode_top {
                self.set.mode = self.nodes[top.node].mode;
                let _ = write!(setstr, " mode={:o}", self.set.mode);
            }
        }
        if (keys & effkeys & F_FLAGS) != 0 {
            if let Some(top) = flags_top {
                let node = &self.nodes[top.node];
                if !node.fflags_text.is_empty() {
                    setstr.extend_from_slice(b" flags=");
                    mtree_quote(&mut setstr, &node.fflags_text);
                    self.set.fflags_set = node.fflags_set;
                    self.set.fflags_clear = node.fflags_clear;
                } else {
                    keys &= !F_FLAGS;
                    if (oldkeys & F_FLAGS) != 0 {
                        unsetstr.extend_from_slice(b" flags");
                    }
                }
            }
        }

        if !unsetstr.is_empty() {
            self.buf.extend_from_slice(b"/unset");
            self.buf.extend_from_slice(&unsetstr);
            self.buf.push(b'\n');
        }
        if !setstr.is_empty() {
            self.buf.extend_from_slice(b"/set");
            self.buf.extend_from_slice(&setstr);
            self.buf.push(b'\n');
        }

        self.set.keys = keys;
        self.set.processing = true;
    }

    fn get_global_set_keys(&self, node_id: NodeId) -> u32 {
        let mut keys = self.keys;
        if self.set.keys == 0 {
            return keys;
        }
        let me = &self.nodes[node_id];

        if (self.set.keys & (F_GNAME | F_GID)) != 0 && self.set.gid == me.gid {
            keys &= !(F_GNAME | F_GID);
        }
        if (self.set.keys & (F_UNAME | F_UID)) != 0 && self.set.uid == me.uid {
            keys &= !(F_UNAME | F_UID);
        }
        if (self.set.keys & F_FLAGS) != 0
            && self.set.fflags_set == me.fflags_set
            && self.set.fflags_clear == me.fflags_clear
        {
            keys &= !F_FLAGS;
        }
        if (self.set.keys & F_MODE) != 0 && self.set.mode == me.mode {
            keys &= !F_MODE;
        }

        match me.filetype {
            AE_IFLNK | AE_IFSOCK | AE_IFCHR | AE_IFBLK | AE_IFIFO => {}
            AE_IFDIR => {
                if (self.set.keys & F_TYPE) != 0 && self.set.filetype == AE_IFDIR {
                    keys &= !F_TYPE;
                }
            }
            _ => {
                if (self.set.keys & F_TYPE) != 0 && self.set.filetype == AE_IFREG {
                    keys &= !F_TYPE;
                }
            }
        }

        keys
    }

    fn mtree_indent(&mut self) {
        let (nd, pd) = if self.classic {
            if self.indent {
                (0usize, self.depth * 4)
            } else {
                (if self.depth > 0 { 4 } else { 0 }, 0usize)
            }
        } else {
            (0usize, 0usize)
        };

        let ebuf = std::mem::take(&mut self.ebuf);
        let mut fn_first = true;
        let mut s = 0usize;
        let mut r = 0usize;
        let mut x: Option<usize> = None;

        while r < ebuf.len() && ebuf[r] == b' ' {
            r += 1;
        }

        while let Some(rel) = ebuf[r..].iter().position(|&b| b == b' ') {
            let sp = r + rel;
            if fn_first {
                fn_first = false;
                push_spaces(&mut self.buf, nd + pd);
                self.buf.extend_from_slice(&ebuf[s..sp]);
                if nd + (sp - s) > INDENTNAMELEN {
                    self.buf.extend_from_slice(b" \\\n");
                    push_spaces(&mut self.buf, INDENTNAMELEN + 1 + pd);
                } else {
                    let cur = (sp - s) + nd;
                    if cur < INDENTNAMELEN + 1 {
                        push_spaces(&mut self.buf, (INDENTNAMELEN + 1) - cur);
                    }
                }
                r = sp + 1;
                s = r;
                x = None;
                continue;
            }
            if pd + (sp - s) <= MAXLINELEN - 3 - INDENTNAMELEN {
                x = Some(sp);
                r = sp + 1;
            } else {
                let cut = x.unwrap_or(sp);
                self.buf.extend_from_slice(&ebuf[s..cut]);
                self.buf.extend_from_slice(b" \\\n");
                push_spaces(&mut self.buf, INDENTNAMELEN + 1 + pd);
                r = cut + 1;
                s = r;
                x = None;
            }
        }

        if fn_first {
            push_spaces(&mut self.buf, nd + pd);
            self.buf.extend_from_slice(&ebuf[s..]);
            s = ebuf.len();
        }
        if let Some(cut) = x {
            if pd + (ebuf.len() - s) > MAXLINELEN - 3 - INDENTNAMELEN {
                self.buf.extend_from_slice(&ebuf[s..cut]);
                self.buf.extend_from_slice(b" \\\n");
                push_spaces(&mut self.buf, INDENTNAMELEN + 1 + pd);
                s = cut + 1;
            }
        }
        self.buf.extend_from_slice(&ebuf[s..]);
        self.ebuf = ebuf;
        self.ebuf.clear();
    }

    fn flush_if_needed(&mut self, ctx: &mut WriteContext<'_>) -> ArchiveResult<()> {
        if self.buf.len() > FLUSH_THRESHOLD {
            ctx.write_output(&self.buf)?;
            self.buf.clear();
        }
        Ok(())
    }

    fn write_mtree_entry(
        &mut self,
        ctx: &mut WriteContext<'_>,
        node_id: NodeId,
    ) -> ArchiveResult<()> {
        if self.nodes[node_id].dir_info.is_some() {
            if self.classic {
                if !self.dironly {
                    self.buf.push(b'\n');
                }
                self.buf.extend_from_slice(b"# ");
                if !self.nodes[node_id].parentdir.is_empty() {
                    self.buf.extend_from_slice(&self.nodes[node_id].parentdir);
                    self.buf.push(b'/');
                }
                self.buf.extend_from_slice(&self.nodes[node_id].basename);
                self.buf.push(b'\n');
            }
            if self.output_global_set {
                self.write_global();
            }
        }

        let keys = self.get_global_set_keys(node_id);
        let use_ebuf = self.indent || self.classic;
        self.ebuf.clear();

        let me = &self.nodes[node_id];
        let out: &mut Vec<u8> = if use_ebuf {
            &mut self.ebuf
        } else {
            &mut self.buf
        };

        if !self.classic && !me.parentdir.is_empty() {
            mtree_quote(out, &me.parentdir);
            if me.basename != b"." {
                out.push(b'/');
            }
        }
        mtree_quote(out, &me.basename);

        if (keys & F_NLINK) != 0 && me.nlink != 0 && me.nlink != 1 && me.filetype != AE_IFDIR {
            let _ = write!(out, " nlink={}", me.nlink);
        }
        if (keys & F_GNAME) != 0 && !me.gname.is_empty() {
            out.extend_from_slice(b" gname=");
            mtree_quote(out, &me.gname);
        }
        if (keys & F_UNAME) != 0 && !me.uname.is_empty() {
            out.extend_from_slice(b" uname=");
            mtree_quote(out, &me.uname);
        }
        if (keys & F_FLAGS) != 0 {
            if !me.fflags_text.is_empty() {
                out.extend_from_slice(b" flags=");
                mtree_quote(out, &me.fflags_text);
            } else if self.set.processing && (self.set.keys & F_FLAGS) != 0 {
                out.extend_from_slice(b" flags=none");
            }
        }
        if (keys & F_TIME) != 0 {
            let _ = write!(out, " time={}.{}", me.mtime, me.mtime_nsec);
        }
        if (keys & F_MODE) != 0 {
            let _ = write!(out, " mode={:o}", me.mode);
        }
        if (keys & F_GID) != 0 {
            let _ = write!(out, " gid={}", me.gid);
        }
        if (keys & F_UID) != 0 {
            let _ = write!(out, " uid={}", me.uid);
        }
        if (keys & F_INO) != 0 {
            let _ = write!(out, " inode={}", me.ino);
        }
        if (keys & F_RESDEV) != 0 {
            let _ = write!(out, " resdevice=native,{},{}", me.devmajor, me.devminor);
        }

        match me.filetype {
            AE_IFLNK => {
                if (keys & F_TYPE) != 0 {
                    out.extend_from_slice(b" type=link");
                }
                if (keys & F_SLINK) != 0 {
                    out.extend_from_slice(b" link=");
                    mtree_quote(out, &me.symlink);
                }
            }
            AE_IFSOCK => {
                if (keys & F_TYPE) != 0 {
                    out.extend_from_slice(b" type=socket");
                }
            }
            AE_IFCHR => {
                if (keys & F_TYPE) != 0 {
                    out.extend_from_slice(b" type=char");
                }
                if (keys & F_DEV) != 0 {
                    let _ = write!(out, " device=native,{},{}", me.rdevmajor, me.rdevminor);
                }
            }
            AE_IFBLK => {
                if (keys & F_TYPE) != 0 {
                    out.extend_from_slice(b" type=block");
                }
                if (keys & F_DEV) != 0 {
                    let _ = write!(out, " device=native,{},{}", me.rdevmajor, me.rdevminor);
                }
            }
            AE_IFDIR => {
                if (keys & F_TYPE) != 0 {
                    out.extend_from_slice(b" type=dir");
                }
            }
            AE_IFIFO => {
                if (keys & F_TYPE) != 0 {
                    out.extend_from_slice(b" type=fifo");
                }
            }
            _ => {
                if (keys & F_TYPE) != 0 {
                    out.extend_from_slice(b" type=file");
                }
                if (keys & F_SIZE) != 0 {
                    let _ = write!(out, " size={}", me.size);
                }
            }
        }

        if let Some(ref reg) = me.reg_info {
            sum_write(out, reg);
        }

        out.push(b'\n');

        if use_ebuf {
            self.mtree_indent();
        }

        self.flush_if_needed(ctx)
    }

    fn write_dot_dot_entry(
        &mut self,
        ctx: &mut WriteContext<'_>,
        node_id: NodeId,
    ) -> ArchiveResult<()> {
        if !self.nodes[node_id].parentdir.is_empty() {
            if self.indent {
                push_spaces(&mut self.buf, self.depth * 4);
            }
            self.buf.extend_from_slice(b"# ");
            self.buf.extend_from_slice(&self.nodes[node_id].parentdir);
            self.buf.push(b'/');
            self.buf.extend_from_slice(&self.nodes[node_id].basename);
            self.buf.push(b'\n');
        }

        let dots: &[u8] = if self.dironly { b"..\n" } else { b"..\n\n" };
        if self.indent {
            self.ebuf.clear();
            self.ebuf.extend_from_slice(dots);
            self.mtree_indent();
        } else {
            self.buf.extend_from_slice(dots);
        }

        self.flush_if_needed(ctx)
    }

    /// Iterative depth-first traversal emitting all buffered entries in exact
    /// C `write_mtree_entry_tree` order (files in sorted order, then subdirectories).
    fn write_mtree_entry_tree(&mut self, ctx: &mut WriteContext<'_>) -> ArchiveResult<()> {
        let Some(root_id) = self.root else {
            return Ok(());
        };
        if self.nodes[root_id].dir_info.is_none() {
            return Ok(());
        }

        struct Frame {
            dir_id: NodeId,
            subdirs: Vec<NodeId>,
            next_subdir: usize,
        }

        let mut stack: Vec<Frame> = Vec::new();
        let mut current = root_id;

        loop {
            let children: Vec<NodeId> = self.nodes[current]
                .dir_info
                .as_ref()
                .map(|di| di.children.values().copied().collect())
                .unwrap_or_default();

            if self.output_global_set {
                self.acs.clear();
                for &child_id in &children {
                    self.acs.collect(&self.nodes, self.keys, child_id);
                }
            }

            let is_virtual = self.nodes[current]
                .dir_info
                .as_ref()
                .is_some_and(|di| di.is_virtual);
            if !is_virtual || self.classic {
                self.write_mtree_entry(ctx, current)?;
            } else if self.output_global_set {
                self.write_global();
            }

            // Emit non-directory children first, collecting subdirectories in sorted order.
            let mut subdirs = Vec::new();
            self.depth += 1;
            for child_id in children {
                if self.nodes[child_id].dir_info.is_some() {
                    subdirs.push(child_id);
                } else {
                    self.write_mtree_entry(ctx, child_id)?;
                }
            }
            self.depth -= 1;

            if !subdirs.is_empty() {
                let first_sub = subdirs[0];
                stack.push(Frame {
                    dir_id: current,
                    subdirs,
                    next_subdir: 1,
                });
                current = first_sub;
                if self.indent {
                    self.depth += 1;
                }
                continue;
            }

            if self.classic {
                self.write_dot_dot_entry(ctx, current)?;
            }

            // Ascend until we find a parent with another sibling subdirectory.
            let mut next_target = None;
            while let Some(frame) = stack.last_mut() {
                if frame.next_subdir < frame.subdirs.len() {
                    let next_sub = frame.subdirs[frame.next_subdir];
                    frame.next_subdir += 1;
                    next_target = Some(next_sub);
                    break;
                }
                let parent_id = frame.dir_id;
                stack.pop();
                if self.indent {
                    self.depth = self.depth.saturating_sub(1);
                }
                if self.classic {
                    self.write_dot_dot_entry(ctx, parent_id)?;
                }
            }

            match next_target {
                Some(next_id) => current = next_id,
                None => break,
            }
        }

        Ok(())
    }
}

impl WriteFormat for MtreeWriteFormat {
    fn name(&self) -> &str {
        "mtree"
    }

    fn format_code(&self) -> FormatCode {
        FormatCode::MTREE
    }

    fn format_display_name(&self) -> Cow<'static, str> {
        Cow::Borrowed("mtree")
    }

    fn set_option(&mut self, key: &str, value: Option<&str>) -> ArchiveResult<OptionOutcome> {
        let keybit: u32 = match key {
            "all" => !0u32,
            "cksum" => F_CKSUM,
            "device" => F_DEV,
            "dironly" => {
                self.dironly = value.is_some();
                return Ok(OptionOutcome::Ok);
            }
            "flags" => F_FLAGS,
            "gid" => F_GID,
            "gname" => F_GNAME,
            "indent" => {
                self.indent = value.is_some();
                return Ok(OptionOutcome::Ok);
            }
            "inode" => F_INO,
            "link" => F_SLINK,
            "md5" | "md5digest" => F_MD5,
            "mode" => F_MODE,
            "nlink" => F_NLINK,
            "resdevice" => F_RESDEV,
            "ripemd160digest" | "rmd160" | "rmd160digest" => F_RMD160,
            "sha1" | "sha1digest" => F_SHA1,
            "sha256" | "sha256digest" => F_SHA256,
            "sha384" | "sha384digest" => F_SHA384,
            "sha512" | "sha512digest" => F_SHA512,
            "size" => F_SIZE,
            "time" => F_TIME,
            "type" => F_TYPE,
            "uid" => F_UID,
            "uname" => F_UNAME,
            "use-set" => {
                self.output_global_set = value.is_some();
                return Ok(OptionOutcome::Ok);
            }
            _ => return Ok(OptionOutcome::UnknownOption),
        };

        if value.is_some() {
            self.keys |= keybit;
        } else {
            self.keys &= !keybit;
        }
        Ok(OptionOutcome::Ok)
    }

    fn write_header(
        &mut self,
        _ctx: &mut WriteContext<'_>,
        entry: &ArchiveEntry,
    ) -> ArchiveResult<ArchiveStatus> {
        if self.first {
            self.first = false;
            self.buf.extend_from_slice(b"#mtree\n");
            if (self.keys & SET_KEYS) == 0 {
                self.output_global_set = false;
            }
        }

        self.entry_bytes_remaining = entry.size().max(0) as u64;

        if self.dironly && entry.filetype() != AE_IFDIR {
            self.current_entry = None;
            return Ok(ArchiveStatus::Ok);
        }

        let node = Self::build_node(entry);
        let node_id = self.tree_add(node)?;
        self.current_entry = Some(node_id);

        if self.nodes[node_id].reg_info.is_some() {
            self.sum_init();
            let compute_sum = self.digests.compute_sum;
            if let Some(ref mut reg) = self.nodes[node_id].reg_info {
                Self::copy_preset_digests(reg, entry, compute_sum);
            }
        }

        Ok(ArchiveStatus::Ok)
    }

    fn write_data(&mut self, _ctx: &mut WriteContext<'_>, data: &[u8]) -> ArchiveResult<usize> {
        let to_take = (data.len() as u64).min(self.entry_bytes_remaining) as usize;
        self.entry_bytes_remaining -= to_take as u64;

        if let Some(node_id) = self.current_entry {
            if self.nodes[node_id].filetype == AE_IFREG {
                self.sum_update(node_id, &data[..to_take]);
            }
        }

        Ok(to_take)
    }

    fn finish_entry(&mut self, _ctx: &mut WriteContext<'_>) -> ArchiveResult<ArchiveStatus> {
        let Some(node_id) = self.current_entry.take() else {
            return Ok(ArchiveStatus::Ok);
        };
        if self.nodes[node_id].reg_info.is_some() {
            self.sum_final(node_id);
        }
        Ok(ArchiveStatus::Ok)
    }

    fn close(&mut self, ctx: &mut WriteContext<'_>) -> ArchiveResult<ArchiveStatus> {
        if self.root.is_some() {
            self.write_mtree_entry_tree(ctx)?;
        }
        ctx.set_bytes_in_last_block(1);
        if !self.buf.is_empty() {
            ctx.write_output(&self.buf)?;
            self.buf.clear();
        }
        Ok(ArchiveStatus::Ok)
    }

    fn cleanup(&mut self) -> ArchiveResult<()> {
        self.nodes.clear();
        self.root = None;
        self.current_entry = None;
        self.cur_dirent = None;
        self.cur_dirstr.clear();
        self.ebuf.clear();
        self.buf.clear();
        self.acs.clear();
        Ok(())
    }
}

/// Stateless factory for Mtree v2 ([`MtreeWriteFormat::new`]).
#[derive(Debug, Default, Clone, Copy)]
pub struct MtreeWriteFormatFactory;

impl WriteFormatFactory for MtreeWriteFormatFactory {
    fn name(&self) -> &'static str {
        "mtree"
    }

    fn format_code(&self) -> FormatCode {
        FormatCode::MTREE
    }

    fn create(&self) -> Box<dyn WriteFormat> {
        Box::new(MtreeWriteFormat::new())
    }
}

/// Stateless factory for Mtree v1 classic ([`MtreeWriteFormat::classic`]).
#[derive(Debug, Default, Clone, Copy)]
pub struct MtreeClassicWriteFormatFactory;

impl WriteFormatFactory for MtreeClassicWriteFormatFactory {
    fn name(&self) -> &'static str {
        "mtree-classic"
    }

    fn format_code(&self) -> FormatCode {
        FormatCode::MTREE
    }

    fn create(&self) -> Box<dyn WriteFormat> {
        Box::new(MtreeWriteFormat::classic())
    }
}

// ---------------------------------------------------------------------------
// Quoting, path canonicalization, and checksum formatting helpers
// ---------------------------------------------------------------------------

/// Escape unsafe bytes in `input` using 3-digit octal `\OOO` escapes
/// (exact match to C `mtree_quote`).
pub(crate) fn mtree_quote(out: &mut Vec<u8>, input: &[u8]) {
    let mut start = 0usize;
    for (idx, &b) in input.iter().enumerate() {
        if WRITE_SAFE_CHAR[usize::from(b)] != 0 {
            continue;
        }
        if start < idx {
            out.extend_from_slice(&input[start..idx]);
        }
        out.push(b'\\');
        out.push((b / 64) + b'0');
        out.push(((b / 8) % 8) + b'0');
        out.push((b % 8) + b'0');
        start = idx + 1;
    }
    if start < input.len() {
        out.extend_from_slice(&input[start..]);
    }
}

fn push_spaces(out: &mut Vec<u8>, count: usize) {
    out.resize(out.len() + count, b' ');
}

fn append_hex(out: &mut Vec<u8>, bytes: &[u8]) {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    out.reserve(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[usize::from(b >> 4)]);
        out.push(HEX[usize::from(b & 0x0f)]);
    }
}

fn sum_write(out: &mut Vec<u8>, reg: &RegInfo) {
    if (reg.compute_sum & F_CKSUM) != 0 {
        let _ = write!(out, " cksum={}", reg.crc);
    }
    if (reg.compute_sum & F_MD5) != 0 {
        out.extend_from_slice(b" md5digest=");
        append_hex(out, &reg.md5);
    }
    if (reg.compute_sum & F_RMD160) != 0 {
        out.extend_from_slice(b" rmd160digest=");
        append_hex(out, &reg.rmd160);
    }
    if (reg.compute_sum & F_SHA1) != 0 {
        out.extend_from_slice(b" sha1digest=");
        append_hex(out, &reg.sha1);
    }
    if (reg.compute_sum & F_SHA256) != 0 {
        out.extend_from_slice(b" sha256digest=");
        append_hex(out, &reg.sha256);
    }
    if (reg.compute_sum & F_SHA384) != 0 {
        out.extend_from_slice(b" sha384digest=");
        append_hex(out, &reg.sha384);
    }
    if (reg.compute_sum & F_SHA512) != 0 {
        out.extend_from_slice(b" sha512digest=");
        append_hex(out, &reg.sha512);
    }
}

/// Canonicalize an entry pathname into `(parentdir, basename)` matching
/// `mtree_entry_setup_filenames` in C.
fn canonicalize_pathname(pathname: &[u8]) -> (Vec<u8>, Vec<u8>) {
    if pathname == b"." {
        return (Vec::new(), b".".to_vec());
    }

    // 1. Strip leading '/' and '../' elements.
    let mut start = 0usize;
    while start < pathname.len() {
        if pathname[start] == b'/' {
            start += 1;
        } else if pathname[start..].starts_with(b"../") {
            start += 3;
        } else {
            break;
        }
    }

    // 2. Strip trailing '/', '/.', and '/..' elements.
    let mut end = pathname.len();
    while end > start {
        let before = end;
        if end > start && pathname[end - 1] == b'/' {
            end -= 1;
        }
        if end - start >= 2 && pathname[end - 2] == b'/' && pathname[end - 1] == b'.' {
            end -= 2;
        }
        if end - start >= 3
            && pathname[end - 3] == b'/'
            && pathname[end - 2] == b'.'
            && pathname[end - 1] == b'.'
        {
            end -= 3;
        }
        if end == before {
            break;
        }
    }

    // 3. Collapse internal '//', '/./', and '/../*' segments.
    let mut p = pathname[start..end].to_vec();
    let mut i = 0usize;
    while i < p.len() {
        if p[i] == b'/' {
            if p.get(i + 1) == Some(&b'/') {
                p.remove(i);
            } else if p[i..].starts_with(b"/./") {
                p.drain(i..i + 2);
            } else if p[i..].starts_with(b"/../") {
                let mut off = i + 4;
                while off < p.len() && p[off] == b'/' {
                    off += 1;
                }
                let prev_slash = if i > 0 {
                    p[..i].iter().rposition(|&b| b == b'/')
                } else {
                    None
                };
                match prev_slash {
                    Some(rp) if rp > 0 => {
                        p.drain(rp + 1..off);
                        i = rp;
                    }
                    _ => {
                        p.drain(0..off);
                        i = 0;
                    }
                }
            } else {
                i += 1;
            }
        } else if i == 0 && p.starts_with(b"../") {
            let mut off = 3usize;
            while off < p.len() && p[off] == b'/' {
                off += 1;
            }
            p.drain(0..off);
            i = 0;
        } else {
            i += 1;
        }
    }

    // 4. Add "./" prefix unless path is "." or already starts with "./".
    if p != b"." && !p.starts_with(b"./") {
        let mut prefixed = Vec::with_capacity(p.len() + 2);
        prefixed.extend_from_slice(b"./");
        prefixed.extend_from_slice(&p);
        p = prefixed;
    }

    // 5. Split at last '/'.
    match p.iter().rposition(|&b| b == b'/') {
        Some(slash) => {
            let basename = p[slash + 1..].to_vec();
            p.truncate(slash);
            (p, basename)
        }
        None => (Vec::new(), p),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mtree_read::MtreeReadFormat;
    use libarchive_crypto::digest::{md5, rmd160, sha1, sha256, sha384, sha512, to_hex_lower};
    use libarchive_engine::read::ArchiveReader;
    use libarchive_engine::write::ArchiveWriter;
    use libarchive_entry::entry::{AE_IFBLK, AE_IFCHR, AE_IFDIR, AE_IFIFO, AE_IFLNK, AE_IFREG};

    fn read_back(data: &[u8]) -> Vec<ArchiveEntry> {
        let mut reader = ArchiveReader::new();
        reader.support_filter_none().unwrap();
        reader
            .register_format(Box::new(MtreeReadFormat::new()))
            .unwrap();
        reader.open_memory(data).unwrap();
        let mut out = Vec::new();
        loop {
            let mut entry = ArchiveEntry::new();
            match reader.next_header_into(&mut entry).unwrap() {
                ArchiveStatus::Eof => break,
                ArchiveStatus::Ok | ArchiveStatus::Warn => out.push(entry),
                other => panic!("unexpected status: {other:?}"),
            }
        }
        out
    }

    fn make_reg(path: &str, mode: u32, uid: i64, gid: i64, size: i64) -> ArchiveEntry {
        let mut e = ArchiveEntry::new();
        e.set_pathname(path);
        e.set_filetype(AE_IFREG);
        e.set_perm(mode);
        e.set_uid(uid);
        e.set_gid(gid);
        e.set_uname("alice");
        e.set_gname("staff");
        e.set_size(size);
        e.set_mtime(1_700_000_000, 123_456);
        e.set_nlink(1);
        e
    }

    fn make_dir(path: &str, mode: u32, uid: i64, gid: i64) -> ArchiveEntry {
        let mut e = ArchiveEntry::new();
        e.set_pathname(path);
        e.set_filetype(AE_IFDIR);
        e.set_perm(mode);
        e.set_uid(uid);
        e.set_gid(gid);
        e.set_uname("alice");
        e.set_gname("staff");
        e.set_mtime(1_700_000_000, 0);
        e
    }

    #[test]
    fn canonicalize_pathname_cases() {
        assert_eq!(canonicalize_pathname(b"."), (vec![], b".".to_vec()));
        assert_eq!(
            canonicalize_pathname(b"foo.txt"),
            (b".".to_vec(), b"foo.txt".to_vec())
        );
        assert_eq!(
            canonicalize_pathname(b"/a//b/./c/../d/"),
            (b"./a/b".to_vec(), b"d".to_vec())
        );
        assert_eq!(
            canonicalize_pathname(b"../../../x/y/."),
            (b"./x".to_vec(), b"y".to_vec())
        );
        assert_eq!(
            canonicalize_pathname(b"./sub/file"),
            (b"./sub".to_vec(), b"file".to_vec())
        );
    }

    #[test]
    fn quote_escapes_special_and_non_ascii_bytes() {
        let mut out = Vec::new();
        mtree_quote(&mut out, b"a b#c*d=e?f[g\\h\x7f\xff");
        assert_eq!(
            String::from_utf8(out).unwrap(),
            r"a\040b\043c\052d\075e\077f\133g\134h\177\377"
        );
    }

    #[test]
    fn write_v2_and_roundtrip_all_filetypes_and_digests() {
        let mut out = Vec::new();
        let payload = b"hello world!\n";

        {
            let mut writer = ArchiveWriter::new();
            writer
                .set_format_from_factory(&MtreeWriteFormatFactory)
                .unwrap();
            writer
                .set_options(Some(
                    "cksum,md5,rmd160,sha1,sha256,sha384,sha512,inode,resdevice",
                ))
                .unwrap();
            writer.open_vec(&mut out).unwrap();

            let dir = make_dir("./sub", 0o755, 1000, 100);
            writer.write_header(&dir).unwrap();

            let mut file = make_reg(
                "sub/file with #space.txt",
                0o644,
                1000,
                100,
                payload.len() as i64,
            );
            file.set_nlink(2);
            file.set_ino(4242);
            file.set_devmajor(1);
            file.set_devminor(2);
            writer.write_header(&file).unwrap();
            writer.write_data(&payload[..5]).unwrap();
            writer.write_data(&payload[5..]).unwrap();
            writer.finish_entry().unwrap();

            let mut sym = ArchiveEntry::new();
            sym.set_pathname("sub/link1");
            sym.set_filetype(AE_IFLNK);
            sym.set_perm(0o777);
            sym.set_symlink("target file");
            sym.set_mtime(1_700_000_001, 0);
            writer.write_header(&sym).unwrap();

            let mut chr = ArchiveEntry::new();
            chr.set_pathname("sub/null");
            chr.set_filetype(AE_IFCHR);
            chr.set_perm(0o666);
            chr.set_rdevmajor(3);
            chr.set_rdevminor(2);
            writer.write_header(&chr).unwrap();

            let mut blk = ArchiveEntry::new();
            blk.set_pathname("sub/disk0");
            blk.set_filetype(AE_IFBLK);
            blk.set_perm(0o660);
            blk.set_rdevmajor(1);
            blk.set_rdevminor(0);
            writer.write_header(&blk).unwrap();

            let mut fifo = ArchiveEntry::new();
            fifo.set_pathname("sub/pipe0");
            fifo.set_filetype(AE_IFIFO);
            fifo.set_perm(0o600);
            writer.write_header(&fifo).unwrap();

            writer.close().unwrap();
        }

        let text = String::from_utf8(out.clone()).unwrap();
        assert!(text.starts_with("#mtree\n"));
        assert!(text.contains(&format!("md5digest={}", to_hex_lower(&md5(payload)))));
        assert!(text.contains(&format!("rmd160digest={}", to_hex_lower(&rmd160(payload)))));
        assert!(text.contains(&format!("sha1digest={}", to_hex_lower(&sha1(payload)))));
        assert!(text.contains(&format!("sha256digest={}", to_hex_lower(&sha256(payload)))));
        assert!(text.contains(&format!("sha384digest={}", to_hex_lower(&sha384(payload)))));
        assert!(text.contains(&format!("sha512digest={}", to_hex_lower(&sha512(payload)))));
        assert!(text.contains("cksum="));
        assert!(text.contains(r"./sub/file\040with\040\043space.txt"));

        // Round-trip through MtreeReadFormat
        let entries = read_back(&out);
        assert_eq!(entries.len(), 6);

        let f = entries
            .iter()
            .find(|e| e.pathname() == Some("./sub/file with #space.txt"))
            .expect("escaped regular file");
        assert_eq!(f.filetype(), AE_IFREG);
        assert_eq!(f.perm(), 0o644);
        assert_eq!(f.size(), payload.len() as i64);
        assert_eq!(f.nlink(), 2);
        assert_eq!(f.ino64(), 4242);
        assert_eq!(f.devmajor(), 1);
        assert_eq!(f.devminor(), 2);
        assert_eq!(f.uid(), 1000);
        assert_eq!(f.gid(), 100);
        assert_eq!(f.uname(), Some("alice"));
        assert_eq!(f.gname(), Some("staff"));
        assert_eq!(f.mtime(), 1_700_000_000);
        assert_eq!(f.mtime_nsec(), 123_456);
        assert_eq!(f.digest(DigestType::Md5), Some(md5(payload).as_slice()));
        assert_eq!(
            f.digest(DigestType::Rmd160),
            Some(rmd160(payload).as_slice())
        );
        assert_eq!(f.digest(DigestType::Sha1), Some(sha1(payload).as_slice()));
        assert_eq!(
            f.digest(DigestType::Sha256),
            Some(sha256(payload).as_slice())
        );
        assert_eq!(
            f.digest(DigestType::Sha384),
            Some(sha384(payload).as_slice())
        );
        assert_eq!(
            f.digest(DigestType::Sha512),
            Some(sha512(payload).as_slice())
        );

        let s = entries
            .iter()
            .find(|e| e.pathname() == Some("./sub/link1"))
            .unwrap();
        assert_eq!(s.filetype(), AE_IFLNK);
        assert_eq!(s.symlink(), Some("target file"));

        let c = entries
            .iter()
            .find(|e| e.pathname() == Some("./sub/null"))
            .unwrap();
        assert_eq!(c.filetype(), AE_IFCHR);
        assert_eq!(c.rdevmajor(), 3);
        assert_eq!(c.rdevminor(), 2);

        let b = entries
            .iter()
            .find(|e| e.pathname() == Some("./sub/disk0"))
            .unwrap();
        assert_eq!(b.filetype(), AE_IFBLK);
        assert_eq!(b.rdevmajor(), 1);
        assert_eq!(b.rdevminor(), 0);

        let p = entries
            .iter()
            .find(|e| e.pathname() == Some("./sub/pipe0"))
            .unwrap();
        assert_eq!(p.filetype(), AE_IFIFO);
    }

    #[test]
    fn posix_cksum_known_answers() {
        // POSIX 1003.2 cksum vectors:
        // ""          -> 4294967295
        // "123456789" -> 930766865
        let cases: &[(&[u8], u32)] = &[(b"", 4_294_967_295), (b"123456789", 930_766_865)];

        for &(data, expected_crc) in cases {
            let mut out = Vec::new();
            {
                let mut writer = ArchiveWriter::new();
                writer
                    .set_format(Box::new(MtreeWriteFormat::new()))
                    .unwrap();
                writer.set_options(Some("!all,type,cksum")).unwrap();
                writer.open_vec(&mut out).unwrap();

                let mut e = ArchiveEntry::new();
                e.set_pathname("test.bin");
                e.set_filetype(AE_IFREG);
                e.set_size(data.len() as i64);
                writer.write_header(&e).unwrap();
                if !data.is_empty() {
                    writer.write_data(data).unwrap();
                }
                writer.finish_entry().unwrap();
                writer.close().unwrap();
            }
            let text = String::from_utf8(out).unwrap();
            assert!(
                text.contains(&format!("cksum={expected_crc}")),
                "expected cksum={expected_crc} in:\n{text}"
            );
        }
    }

    #[test]
    fn preset_digests_preserved_without_write_data_and_overwritten_with_write_data() {
        let preset = sha256(b"preset content");
        let actual = sha256(b"streamed content");
        let mut out = Vec::new();
        {
            let mut writer = ArchiveWriter::new();
            writer
                .set_format(Box::new(MtreeWriteFormat::new()))
                .unwrap();
            writer.set_options(Some("!all,type,sha256")).unwrap();
            writer.open_vec(&mut out).unwrap();

            // Entry 1: preset digest, no write_data call -> preserved
            let mut e1 = ArchiveEntry::new();
            e1.set_pathname("preset.txt");
            e1.set_filetype(AE_IFREG);
            e1.set_size(14);
            e1.set_digest(DigestType::Sha256, &preset).unwrap();
            writer.write_header(&e1).unwrap();
            writer.finish_entry().unwrap();

            // Entry 2: preset digest, but write_data IS called -> recomputed
            let mut e2 = ArchiveEntry::new();
            e2.set_pathname("streamed.txt");
            e2.set_filetype(AE_IFREG);
            e2.set_size(16);
            e2.set_digest(DigestType::Sha256, &preset).unwrap();
            writer.write_header(&e2).unwrap();
            writer.write_data(b"streamed content").unwrap();
            writer.finish_entry().unwrap();

            writer.close().unwrap();
        }

        let entries = read_back(&out);
        let r1 = entries
            .iter()
            .find(|e| e.pathname() == Some("./preset.txt"))
            .unwrap();
        assert_eq!(r1.digest(DigestType::Sha256), Some(preset.as_slice()));

        let r2 = entries
            .iter()
            .find(|e| e.pathname() == Some("./streamed.txt"))
            .unwrap();
        assert_eq!(r2.digest(DigestType::Sha256), Some(actual.as_slice()));
    }

    #[test]
    fn write_classic_and_indented_roundtrip() {
        for indent in [false, true] {
            let mut out = Vec::new();
            {
                let mut writer = ArchiveWriter::new();
                writer
                    .set_format_from_factory(&MtreeClassicWriteFormatFactory)
                    .unwrap();
                if indent {
                    writer.set_options(Some("indent")).unwrap();
                }
                writer.open_vec(&mut out).unwrap();

                // Write child before parent to also exercise virtual dir replacement
                let f1 = make_reg("dir1/a.txt", 0o644, 1000, 100, 10);
                let f2 = make_reg("dir1/b.txt", 0o644, 1000, 100, 20);
                let f3 = make_reg("dir1/deep/c.txt", 0o600, 1000, 100, 30);
                let d1 = make_dir("dir1", 0o755, 1000, 100);
                let root = make_dir(".", 0o755, 1000, 100);

                writer.write_header(&f1).unwrap();
                writer.write_header(&f2).unwrap();
                writer.write_header(&f3).unwrap();
                writer.write_header(&d1).unwrap();
                writer.write_header(&root).unwrap();
                writer.close().unwrap();
            }

            let text = String::from_utf8(out.clone()).unwrap();
            assert!(text.starts_with("#mtree\n"));
            assert!(text.contains("/set "));
            assert!(text.contains("..\n"));

            let entries = read_back(&out);
            let paths: Vec<String> = entries
                .iter()
                .map(|e| e.pathname().unwrap().to_owned())
                .collect();
            assert!(paths.contains(&".".to_owned()));
            assert!(paths.contains(&"dir1".to_owned()));
            assert!(paths.contains(&"dir1/a.txt".to_owned()));
            assert!(paths.contains(&"dir1/b.txt".to_owned()));
            assert!(paths.contains(&"dir1/deep".to_owned()));
            assert!(paths.contains(&"dir1/deep/c.txt".to_owned()));

            let a = entries
                .iter()
                .find(|e| e.pathname() == Some("dir1/a.txt"))
                .unwrap();
            assert_eq!(a.perm(), 0o644);
            assert_eq!(a.size(), 10);
            assert_eq!(a.uid(), 1000);

            let c = entries
                .iter()
                .find(|e| e.pathname() == Some("dir1/deep/c.txt"))
                .unwrap();
            assert_eq!(c.perm(), 0o600);
            assert_eq!(c.size(), 30);
        }
    }

    #[test]
    fn write_v2_use_set_and_unset_and_dironly() {
        // Test use-set + /unset when switching from named user/group/flags to unnamed
        let mut out = Vec::new();
        {
            let mut writer = ArchiveWriter::new();
            writer
                .set_format(Box::new(MtreeWriteFormat::new()))
                .unwrap();
            writer.set_options(Some("use-set,indent")).unwrap();
            writer.open_vec(&mut out).unwrap();

            let mut a = make_reg("a.txt", 0o644, 1000, 100, 1);
            a.copy_fflags_text("nodump");
            let mut b = make_reg("b.txt", 0o644, 1000, 100, 2);
            b.copy_fflags_text("nodump");
            let c = make_reg("c.txt", 0o644, 1000, 100, 3); // no flags -> flags=none

            let mut sub1 = ArchiveEntry::new();
            sub1.set_pathname("sub/x.txt");
            sub1.set_filetype(AE_IFREG);
            sub1.set_perm(0o600);
            sub1.set_uid(2000);
            sub1.set_gid(200);
            sub1.set_size(4);

            let mut sub2 = ArchiveEntry::new();
            sub2.set_pathname("sub/y.txt");
            sub2.set_filetype(AE_IFREG);
            sub2.set_perm(0o600);
            sub2.set_uid(2000);
            sub2.set_gid(200);
            sub2.set_size(5);

            writer.write_header(&a).unwrap();
            writer.write_header(&b).unwrap();
            writer.write_header(&c).unwrap();
            writer.write_header(&sub1).unwrap();
            writer.write_header(&sub2).unwrap();
            writer.close().unwrap();
        }

        let text = String::from_utf8(out.clone()).unwrap();
        assert!(text.contains("/set "));
        assert!(text.contains("flags=none"));
        assert!(text.contains("/unset "));

        let entries = read_back(&out);
        let rc = entries
            .iter()
            .find(|e| e.pathname() == Some("./c.txt"))
            .unwrap();
        assert_eq!(rc.fflags_text_lossy().as_deref(), Some("none"));

        let rx = entries
            .iter()
            .find(|e| e.pathname() == Some("./sub/x.txt"))
            .unwrap();
        assert_eq!(rx.uid(), 2000);
        assert_eq!(rx.gid(), 200);
        assert_eq!(rx.perm(), 0o600);
        assert_eq!(rx.uname(), None);

        // Test dironly
        let mut dir_out = Vec::new();
        {
            let mut writer = ArchiveWriter::new();
            writer
                .set_format(Box::new(MtreeWriteFormat::new()))
                .unwrap();
            writer.set_options(Some("dironly,use-set")).unwrap();
            writer.open_vec(&mut dir_out).unwrap();

            writer
                .write_header(&make_dir("onlydir", 0o755, 0, 0))
                .unwrap();
            writer
                .write_header(&make_reg("onlydir/ignored.txt", 0o644, 0, 0, 5))
                .unwrap();
            writer.close().unwrap();
        }
        let dir_text = String::from_utf8(dir_out).unwrap();
        assert!(dir_text.contains("type=dir"));
        assert!(dir_text.contains("onlydir"));
        assert!(!dir_text.contains("ignored.txt"));
    }

    #[test]
    fn duplicate_conflicting_types_and_invalid_root_rejected() {
        let mut out = Vec::new();
        let mut writer = ArchiveWriter::new();
        writer
            .set_format(Box::new(MtreeWriteFormat::new()))
            .unwrap();
        writer.open_vec(&mut out).unwrap();

        // Root '.' as regular file must fail
        let bad_root = make_reg(".", 0o644, 0, 0, 0);
        assert!(writer.write_header(&bad_root).is_err());

        // Inserting child under a regular file must fail
        let reg = make_reg("notadir", 0o644, 0, 0, 0);
        writer.write_header(&reg).unwrap();
        let child = make_reg("notadir/child", 0o644, 0, 0, 0);
        assert!(writer.write_header(&child).is_err());

        // Duplicate entry with different filetype must fail
        let dir_dup = make_dir("notadir", 0o755, 0, 0);
        assert!(writer.write_header(&dir_dup).is_err());
    }
}
