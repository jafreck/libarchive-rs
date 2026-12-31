//! Unicode NFC/NFD composition, decomposition, and Canonical Combining Class (CCC)
//! tables matching libarchive 3.8.12 (`archive_string_composition.h`, Unicode 18.0.0)
//! with macOS/HFS+ normalization compatibility.

/// Minimum code point with a non-zero Canonical Combining Class.
pub const CANONICAL_CLASS_MIN: u32 = 0x0300;
/// Maximum code point with a non-zero Canonical Combining Class.
pub const CANONICAL_CLASS_MAX: u32 = 0x1E94A;

/// Maximum number of following decomposable characters buffered in one cluster
/// (matches `FDC_MAX` in `archive_string.c`).
pub const FDC_MAX: usize = 10;

/// Hangul syllable base (`U+AC00`) from Unicode Standard Annex #15.
pub const HC_SBASE: u32 = 0xAC00;
/// Hangul leading jamo base (`U+1100`).
pub const HC_LBASE: u32 = 0x1100;
/// Hangul vowel jamo base (`U+1161`).
pub const HC_VBASE: u32 = 0x1161;
/// Hangul trailing jamo base (`U+11A7`, one before first trailing jamo `U+11A8`).
pub const HC_TBASE: u32 = 0x11A7;
/// Number of Hangul leading jamo consonants.
pub const HC_LCOUNT: u32 = 19;
/// Number of Hangul vowel jamo.
pub const HC_VCOUNT: u32 = 21;
/// Number of Hangul trailing jamo slots (including none).
pub const HC_TCOUNT: u32 = 28;
/// Number of Hangul syllables per leading consonant (`HC_VCOUNT * HC_TCOUNT`).
pub const HC_NCOUNT: u32 = HC_VCOUNT * HC_TCOUNT;
/// Total number of precomposed Hangul syllables (`HC_LCOUNT * HC_NCOUNT`).
pub const HC_SCOUNT: u32 = HC_LCOUNT * HC_NCOUNT;

/// Canonical composition pair `(cp1, cp2) -> nfc`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CompositionEntry {
    /// First code point.
    pub cp1: u32,
    /// Second code point.
    pub cp2: u32,
    /// Composed NFC code point.
    pub nfc: u32,
}

/// Canonical decomposition mapping `nfc -> (cp1, cp2)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DecompositionEntry {
    /// Precomposed NFC code point.
    pub nfc: u32,
    /// First decomposed code point.
    pub cp1: u32,
    /// Second decomposed code point.
    pub cp2: u32,
}

/// Returns `true` if `uc` lies in a Unicode block containing decomposable or
/// combining characters (`IS_DECOMPOSABLE_BLOCK` in `archive_string_composition.h`).
#[inline]
pub fn is_decomposable_block(uc: u32) -> bool {
    let page = (uc >> 8) as usize;
    page < DECOMPOSABLE_BLOCKS.len() && DECOMPOSABLE_BLOCKS[page] != 0
}

/// Returns the Unicode Canonical Combining Class (CCC) of `uc`
/// (`CCC` in `archive_string_composition.h`).
#[inline]
pub fn canonical_combining_class(uc: u32) -> u8 {
    if uc > CANONICAL_CLASS_MAX {
        return 0;
    }
    let page = (uc >> 8) as usize;
    let idx1 = CCC_INDEX[page] as usize;
    let idx2 = CCC_VAL_INDEX[idx1][((uc >> 4) & 0x0F) as usize] as usize;
    CCC_VAL[idx2][(uc & 0x0F) as usize]
}

/// Returns `true` if `uc` is excluded from NFD decomposition on macOS/HFS+
/// (matching `get_nfd` in `archive_string.c` and Apple TN1150).
#[inline]
pub const fn is_hfs_nfd_excluded(uc: u32) -> bool {
    (uc >= 0x2000 && uc <= 0x2FFF)
        || (uc >= 0xF900 && uc <= 0xFAFF)
        || (uc >= 0x2F800 && uc <= 0x2FAFF)
        || uc == 0x1109A
        || uc == 0x1109C
        || uc == 0x110AB
}

/// Look up the canonical NFC composition for `(cp1, cp2)` via binary search
/// (`get_nfc` in `archive_string.c`).
#[inline]
pub fn lookup_nfc(cp1: u32, cp2: u32) -> Option<u32> {
    COMPOSITION_TABLE
        .binary_search_by(|entry| entry.cp1.cmp(&cp1).then_with(|| entry.cp2.cmp(&cp2)))
        .ok()
        .map(|idx| COMPOSITION_TABLE[idx].nfc)
}

/// Look up the canonical NFD decomposition for `uc`, respecting macOS/HFS+
/// exclusions (`get_nfd` in `archive_string.c`).
#[inline]
pub fn lookup_nfd(uc: u32) -> Option<(u32, u32)> {
    if is_hfs_nfd_excluded(uc) {
        return None;
    }
    lookup_nfd_unfiltered(uc)
}

/// Look up the canonical NFD decomposition for `uc` without HFS+ exclusions.
#[inline]
pub fn lookup_nfd_unfiltered(uc: u32) -> Option<(u32, u32)> {
    DECOMPOSITION_TABLE
        .binary_search_by_key(&uc, |entry| entry.nfc)
        .ok()
        .map(|idx| {
            let entry = DECOMPOSITION_TABLE[idx];
            (entry.cp1, entry.cp2)
        })
}

/// Normalize a slice of Unicode scalar values to NFC, matching libarchive's
/// `archive_string_normalize_C` algorithm (including Hangul composition and
/// `FDC_MAX` combining-mark buffering).
///
/// Returns `(normalized_codepoints, had_combining_overflow)`.
pub fn normalize_nfc_codepoints(input: &[u32]) -> (Vec<u32>, bool) {
    let mut out = Vec::with_capacity(input.len());
    let mut had_overflow = false;
    let mut idx = 0usize;

    while idx < input.len() {
        let mut uc = input[idx];
        idx += 1;
        let mut uc_pending = true;

        while idx < input.len() {
            let uc2 = input[idx];
            idx += 1;

            if !is_decomposable_block(uc2) {
                out.push(uc);
                uc = uc2;
                continue;
            }

            // Hangul composition: L + V -> LV.
            if (HC_LBASE..HC_LBASE + HC_LCOUNT).contains(&uc) {
                if (HC_VBASE..HC_VBASE + HC_VCOUNT).contains(&uc2) {
                    let l_index = uc - HC_LBASE;
                    let v_index = uc2 - HC_VBASE;
                    uc = HC_SBASE + (l_index * HC_VCOUNT + v_index) * HC_TCOUNT;
                } else {
                    out.push(uc);
                    uc = uc2;
                }
                continue;
            }

            // Hangul composition: LV + T -> LVT.
            if (HC_SBASE..HC_SBASE + HC_SCOUNT).contains(&uc)
                && (uc - HC_SBASE).is_multiple_of(HC_TCOUNT)
            {
                if (HC_TBASE + 1..HC_TBASE + HC_TCOUNT).contains(&uc2) {
                    let t_index = uc2 - HC_TBASE;
                    uc += t_index;
                } else {
                    out.push(uc);
                    uc = uc2;
                }
                continue;
            }

            // Direct composition pair.
            if let Some(nfc) = lookup_nfc(uc, uc2) {
                uc = nfc;
                continue;
            }

            let mut cl = canonical_combining_class(uc2);
            if cl == 0 {
                out.push(uc);
                uc = uc2;
                continue;
            }

            // Collect following non-blocking combining marks.
            let mut ucx = [0u32; FDC_MAX];
            let mut ccx = [0u8; FDC_MAX];
            ucx[0] = uc2;
            ccx[0] = cl;
            let mut ucx_size = 1usize;
            let mut cx = 0u8;
            let mut has_blocked_next = false;

            collect_cps(
                input,
                &mut idx,
                &mut ucx,
                &mut ccx,
                &mut ucx_size,
                &mut cl,
                &mut cx,
                &mut has_blocked_next,
                &mut had_overflow,
            );

            // Try composing `uc` with collected marks.
            let mut i = 1usize;
            while i < ucx_size {
                let Some(nfc) = lookup_nfc(uc, ucx[i]) else {
                    i += 1;
                    continue;
                };

                uc = nfc;
                for j in i..ucx_size - 1 {
                    ucx[j] = ucx[j + 1];
                    ccx[j] = ccx[j + 1];
                }
                ucx_size -= 1;

                if ucx_size > 0 && i == ucx_size && has_blocked_next && cx == cl {
                    cl = ccx[ucx_size - 1];
                    collect_cps(
                        input,
                        &mut idx,
                        &mut ucx,
                        &mut ccx,
                        &mut ucx_size,
                        &mut cl,
                        &mut cx,
                        &mut has_blocked_next,
                        &mut had_overflow,
                    );
                }
                i = 0;
            }

            out.push(uc);
            out.extend_from_slice(&ucx[..ucx_size]);
            uc_pending = false;

            // Flush remaining canonical combining marks with non-decreasing CCC.
            if has_blocked_next && cx == cl {
                while idx < input.len() {
                    let next_uc = input[idx];
                    let next_cx = canonical_combining_class(next_uc);
                    if next_cx == 0 || cl > next_cx {
                        break;
                    }
                    idx += 1;
                    cl = next_cx;
                    out.push(next_uc);
                }
            }
            break;
        }

        if uc_pending {
            out.push(uc);
        }
    }

    (out, had_overflow)
}

#[allow(clippy::too_many_arguments)]
fn collect_cps(
    input: &[u32],
    idx: &mut usize,
    ucx: &mut [u32; FDC_MAX],
    ccx: &mut [u8; FDC_MAX],
    ucx_size: &mut usize,
    cl: &mut u8,
    cx: &mut u8,
    has_blocked_next: &mut bool,
    had_overflow: &mut bool,
) {
    *has_blocked_next = false;
    while *ucx_size < FDC_MAX && *idx < input.len() {
        let next_uc = input[*idx];
        let next_cx = canonical_combining_class(next_uc);
        *cx = next_cx;
        if next_cx == 0 || (*cl >= next_cx && *cl != 228 && next_cx != 228) {
            *has_blocked_next = next_cx != 0;
            return;
        }
        *idx += 1;
        *cl = next_cx;
        ucx[*ucx_size] = next_uc;
        ccx[*ucx_size] = next_cx;
        *ucx_size += 1;
    }
    if *ucx_size >= FDC_MAX && *idx < input.len() {
        let next_cx = canonical_combining_class(input[*idx]);
        if next_cx != 0 && !(*cl >= next_cx && *cl != 228 && next_cx != 228) {
            *had_overflow = true;
        }
    }
}

/// Normalize a slice of Unicode scalar values to NFD (with macOS/HFS+ exclusions),
/// matching libarchive's `archive_string_normalize_D` algorithm.
pub fn normalize_nfd_codepoints(input: &[u32]) -> Vec<u32> {
    let mut out = Vec::with_capacity(input.len());
    let mut idx = 0usize;

    while idx < input.len() {
        let mut uc = input[idx];
        idx += 1;

        // Hangul decomposition: S -> L, V [, T].
        if (HC_SBASE..HC_SBASE + HC_SCOUNT).contains(&uc) {
            let s_index = uc - HC_SBASE;
            let l = HC_LBASE + s_index / HC_NCOUNT;
            let v = HC_VBASE + (s_index % HC_NCOUNT) / HC_TCOUNT;
            let t = HC_TBASE + s_index % HC_TCOUNT;
            out.push(l);
            out.push(v);
            if t != HC_TBASE {
                out.push(t);
            }
            continue;
        }

        if is_decomposable_block(uc) && canonical_combining_class(uc) != 0 {
            out.push(uc);
            continue;
        }

        let mut fdc = [(0u32, 0u8); FDC_MAX];
        let mut fdi = 0usize;

        while fdi < FDC_MAX {
            let Some((cp1, cp2)) = lookup_nfd(uc) else {
                break;
            };
            for k in (1..=fdi).rev() {
                fdc[k] = fdc[k - 1];
            }
            fdc[0] = (cp2, canonical_combining_class(cp2));
            fdi += 1;
            uc = cp1;
        }

        // Read following combining marks and insertion-sort stably by CCC.
        while idx < input.len() && fdi < FDC_MAX {
            let uc2 = input[idx];
            let ccc = canonical_combining_class(uc2);
            if ccc == 0 {
                break;
            }
            idx += 1;
            let mut j = 0usize;
            while j < fdi && fdc[j].1 <= ccc {
                j += 1;
            }
            for k in (j + 1..=fdi).rev() {
                fdc[k] = fdc[k - 1];
            }
            fdc[j] = (uc2, ccc);
            fdi += 1;
        }

        out.push(uc);
        for &(cp, _) in &fdc[..fdi] {
            out.push(cp);
        }
    }

    out
}

/// Normalize a valid UTF-8 `&str` to NFC.
pub fn normalize_nfc_str(s: &str) -> String {
    let cps: Vec<u32> = s.chars().map(u32::from).collect();
    let (norm, _) = normalize_nfc_codepoints(&cps);
    norm.into_iter()
        .map(|cp| char::from_u32(cp).unwrap_or('\u{FFFD}'))
        .collect()
}

/// Normalize a valid UTF-8 `&str` to macOS/HFS+ NFD.
pub fn normalize_nfd_str(s: &str) -> String {
    let cps: Vec<u32> = s.chars().map(u32::from).collect();
    let norm = normalize_nfd_codepoints(&cps);
    norm.into_iter()
        .map(|cp| char::from_u32(cp).unwrap_or('\u{FFFD}'))
        .collect()
}

/// Sorted canonical composition table (`u_composition_table` in `archive_string_composition.h`).
pub const COMPOSITION_TABLE: &[CompositionEntry] = &[
    CompositionEntry {
        cp1: 0x0003C,
        cp2: 0x00338,
        nfc: 0x0226E,
    },
    CompositionEntry {
        cp1: 0x0003D,
        cp2: 0x00338,
        nfc: 0x02260,
    },
    CompositionEntry {
        cp1: 0x0003E,
        cp2: 0x00338,
        nfc: 0x0226F,
    },
    CompositionEntry {
        cp1: 0x00041,
        cp2: 0x00300,
        nfc: 0x000C0,
    },
    CompositionEntry {
        cp1: 0x00041,
        cp2: 0x00301,
        nfc: 0x000C1,
    },
    CompositionEntry {
        cp1: 0x00041,
        cp2: 0x00302,
        nfc: 0x000C2,
    },
    CompositionEntry {
        cp1: 0x00041,
        cp2: 0x00303,
        nfc: 0x000C3,
    },
    CompositionEntry {
        cp1: 0x00041,
        cp2: 0x00304,
        nfc: 0x00100,
    },
    CompositionEntry {
        cp1: 0x00041,
        cp2: 0x00306,
        nfc: 0x00102,
    },
    CompositionEntry {
        cp1: 0x00041,
        cp2: 0x00307,
        nfc: 0x00226,
    },
    CompositionEntry {
        cp1: 0x00041,
        cp2: 0x00308,
        nfc: 0x000C4,
    },
    CompositionEntry {
        cp1: 0x00041,
        cp2: 0x00309,
        nfc: 0x01EA2,
    },
    CompositionEntry {
        cp1: 0x00041,
        cp2: 0x0030A,
        nfc: 0x000C5,
    },
    CompositionEntry {
        cp1: 0x00041,
        cp2: 0x0030C,
        nfc: 0x001CD,
    },
    CompositionEntry {
        cp1: 0x00041,
        cp2: 0x0030F,
        nfc: 0x00200,
    },
    CompositionEntry {
        cp1: 0x00041,
        cp2: 0x00311,
        nfc: 0x00202,
    },
    CompositionEntry {
        cp1: 0x00041,
        cp2: 0x00323,
        nfc: 0x01EA0,
    },
    CompositionEntry {
        cp1: 0x00041,
        cp2: 0x00325,
        nfc: 0x01E00,
    },
    CompositionEntry {
        cp1: 0x00041,
        cp2: 0x00328,
        nfc: 0x00104,
    },
    CompositionEntry {
        cp1: 0x00042,
        cp2: 0x00307,
        nfc: 0x01E02,
    },
    CompositionEntry {
        cp1: 0x00042,
        cp2: 0x00323,
        nfc: 0x01E04,
    },
    CompositionEntry {
        cp1: 0x00042,
        cp2: 0x00331,
        nfc: 0x01E06,
    },
    CompositionEntry {
        cp1: 0x00043,
        cp2: 0x00301,
        nfc: 0x00106,
    },
    CompositionEntry {
        cp1: 0x00043,
        cp2: 0x00302,
        nfc: 0x00108,
    },
    CompositionEntry {
        cp1: 0x00043,
        cp2: 0x00307,
        nfc: 0x0010A,
    },
    CompositionEntry {
        cp1: 0x00043,
        cp2: 0x0030C,
        nfc: 0x0010C,
    },
    CompositionEntry {
        cp1: 0x00043,
        cp2: 0x00327,
        nfc: 0x000C7,
    },
    CompositionEntry {
        cp1: 0x00044,
        cp2: 0x00307,
        nfc: 0x01E0A,
    },
    CompositionEntry {
        cp1: 0x00044,
        cp2: 0x0030C,
        nfc: 0x0010E,
    },
    CompositionEntry {
        cp1: 0x00044,
        cp2: 0x00323,
        nfc: 0x01E0C,
    },
    CompositionEntry {
        cp1: 0x00044,
        cp2: 0x00327,
        nfc: 0x01E10,
    },
    CompositionEntry {
        cp1: 0x00044,
        cp2: 0x0032D,
        nfc: 0x01E12,
    },
    CompositionEntry {
        cp1: 0x00044,
        cp2: 0x00331,
        nfc: 0x01E0E,
    },
    CompositionEntry {
        cp1: 0x00045,
        cp2: 0x00300,
        nfc: 0x000C8,
    },
    CompositionEntry {
        cp1: 0x00045,
        cp2: 0x00301,
        nfc: 0x000C9,
    },
    CompositionEntry {
        cp1: 0x00045,
        cp2: 0x00302,
        nfc: 0x000CA,
    },
    CompositionEntry {
        cp1: 0x00045,
        cp2: 0x00303,
        nfc: 0x01EBC,
    },
    CompositionEntry {
        cp1: 0x00045,
        cp2: 0x00304,
        nfc: 0x00112,
    },
    CompositionEntry {
        cp1: 0x00045,
        cp2: 0x00306,
        nfc: 0x00114,
    },
    CompositionEntry {
        cp1: 0x00045,
        cp2: 0x00307,
        nfc: 0x00116,
    },
    CompositionEntry {
        cp1: 0x00045,
        cp2: 0x00308,
        nfc: 0x000CB,
    },
    CompositionEntry {
        cp1: 0x00045,
        cp2: 0x00309,
        nfc: 0x01EBA,
    },
    CompositionEntry {
        cp1: 0x00045,
        cp2: 0x0030C,
        nfc: 0x0011A,
    },
    CompositionEntry {
        cp1: 0x00045,
        cp2: 0x0030F,
        nfc: 0x00204,
    },
    CompositionEntry {
        cp1: 0x00045,
        cp2: 0x00311,
        nfc: 0x00206,
    },
    CompositionEntry {
        cp1: 0x00045,
        cp2: 0x00323,
        nfc: 0x01EB8,
    },
    CompositionEntry {
        cp1: 0x00045,
        cp2: 0x00327,
        nfc: 0x00228,
    },
    CompositionEntry {
        cp1: 0x00045,
        cp2: 0x00328,
        nfc: 0x00118,
    },
    CompositionEntry {
        cp1: 0x00045,
        cp2: 0x0032D,
        nfc: 0x01E18,
    },
    CompositionEntry {
        cp1: 0x00045,
        cp2: 0x00330,
        nfc: 0x01E1A,
    },
    CompositionEntry {
        cp1: 0x00046,
        cp2: 0x00307,
        nfc: 0x01E1E,
    },
    CompositionEntry {
        cp1: 0x00047,
        cp2: 0x00301,
        nfc: 0x001F4,
    },
    CompositionEntry {
        cp1: 0x00047,
        cp2: 0x00302,
        nfc: 0x0011C,
    },
    CompositionEntry {
        cp1: 0x00047,
        cp2: 0x00304,
        nfc: 0x01E20,
    },
    CompositionEntry {
        cp1: 0x00047,
        cp2: 0x00306,
        nfc: 0x0011E,
    },
    CompositionEntry {
        cp1: 0x00047,
        cp2: 0x00307,
        nfc: 0x00120,
    },
    CompositionEntry {
        cp1: 0x00047,
        cp2: 0x0030C,
        nfc: 0x001E6,
    },
    CompositionEntry {
        cp1: 0x00047,
        cp2: 0x00327,
        nfc: 0x00122,
    },
    CompositionEntry {
        cp1: 0x00048,
        cp2: 0x00302,
        nfc: 0x00124,
    },
    CompositionEntry {
        cp1: 0x00048,
        cp2: 0x00307,
        nfc: 0x01E22,
    },
    CompositionEntry {
        cp1: 0x00048,
        cp2: 0x00308,
        nfc: 0x01E26,
    },
    CompositionEntry {
        cp1: 0x00048,
        cp2: 0x0030C,
        nfc: 0x0021E,
    },
    CompositionEntry {
        cp1: 0x00048,
        cp2: 0x00323,
        nfc: 0x01E24,
    },
    CompositionEntry {
        cp1: 0x00048,
        cp2: 0x00327,
        nfc: 0x01E28,
    },
    CompositionEntry {
        cp1: 0x00048,
        cp2: 0x0032E,
        nfc: 0x01E2A,
    },
    CompositionEntry {
        cp1: 0x00049,
        cp2: 0x00300,
        nfc: 0x000CC,
    },
    CompositionEntry {
        cp1: 0x00049,
        cp2: 0x00301,
        nfc: 0x000CD,
    },
    CompositionEntry {
        cp1: 0x00049,
        cp2: 0x00302,
        nfc: 0x000CE,
    },
    CompositionEntry {
        cp1: 0x00049,
        cp2: 0x00303,
        nfc: 0x00128,
    },
    CompositionEntry {
        cp1: 0x00049,
        cp2: 0x00304,
        nfc: 0x0012A,
    },
    CompositionEntry {
        cp1: 0x00049,
        cp2: 0x00306,
        nfc: 0x0012C,
    },
    CompositionEntry {
        cp1: 0x00049,
        cp2: 0x00307,
        nfc: 0x00130,
    },
    CompositionEntry {
        cp1: 0x00049,
        cp2: 0x00308,
        nfc: 0x000CF,
    },
    CompositionEntry {
        cp1: 0x00049,
        cp2: 0x00309,
        nfc: 0x01EC8,
    },
    CompositionEntry {
        cp1: 0x00049,
        cp2: 0x0030C,
        nfc: 0x001CF,
    },
    CompositionEntry {
        cp1: 0x00049,
        cp2: 0x0030F,
        nfc: 0x00208,
    },
    CompositionEntry {
        cp1: 0x00049,
        cp2: 0x00311,
        nfc: 0x0020A,
    },
    CompositionEntry {
        cp1: 0x00049,
        cp2: 0x00323,
        nfc: 0x01ECA,
    },
    CompositionEntry {
        cp1: 0x00049,
        cp2: 0x00328,
        nfc: 0x0012E,
    },
    CompositionEntry {
        cp1: 0x00049,
        cp2: 0x00330,
        nfc: 0x01E2C,
    },
    CompositionEntry {
        cp1: 0x0004A,
        cp2: 0x00302,
        nfc: 0x00134,
    },
    CompositionEntry {
        cp1: 0x0004B,
        cp2: 0x00301,
        nfc: 0x01E30,
    },
    CompositionEntry {
        cp1: 0x0004B,
        cp2: 0x0030C,
        nfc: 0x001E8,
    },
    CompositionEntry {
        cp1: 0x0004B,
        cp2: 0x00323,
        nfc: 0x01E32,
    },
    CompositionEntry {
        cp1: 0x0004B,
        cp2: 0x00327,
        nfc: 0x00136,
    },
    CompositionEntry {
        cp1: 0x0004B,
        cp2: 0x00331,
        nfc: 0x01E34,
    },
    CompositionEntry {
        cp1: 0x0004C,
        cp2: 0x00301,
        nfc: 0x00139,
    },
    CompositionEntry {
        cp1: 0x0004C,
        cp2: 0x0030C,
        nfc: 0x0013D,
    },
    CompositionEntry {
        cp1: 0x0004C,
        cp2: 0x00323,
        nfc: 0x01E36,
    },
    CompositionEntry {
        cp1: 0x0004C,
        cp2: 0x00327,
        nfc: 0x0013B,
    },
    CompositionEntry {
        cp1: 0x0004C,
        cp2: 0x0032D,
        nfc: 0x01E3C,
    },
    CompositionEntry {
        cp1: 0x0004C,
        cp2: 0x00331,
        nfc: 0x01E3A,
    },
    CompositionEntry {
        cp1: 0x0004D,
        cp2: 0x00301,
        nfc: 0x01E3E,
    },
    CompositionEntry {
        cp1: 0x0004D,
        cp2: 0x00307,
        nfc: 0x01E40,
    },
    CompositionEntry {
        cp1: 0x0004D,
        cp2: 0x00323,
        nfc: 0x01E42,
    },
    CompositionEntry {
        cp1: 0x0004E,
        cp2: 0x00300,
        nfc: 0x001F8,
    },
    CompositionEntry {
        cp1: 0x0004E,
        cp2: 0x00301,
        nfc: 0x00143,
    },
    CompositionEntry {
        cp1: 0x0004E,
        cp2: 0x00303,
        nfc: 0x000D1,
    },
    CompositionEntry {
        cp1: 0x0004E,
        cp2: 0x00307,
        nfc: 0x01E44,
    },
    CompositionEntry {
        cp1: 0x0004E,
        cp2: 0x0030C,
        nfc: 0x00147,
    },
    CompositionEntry {
        cp1: 0x0004E,
        cp2: 0x00323,
        nfc: 0x01E46,
    },
    CompositionEntry {
        cp1: 0x0004E,
        cp2: 0x00327,
        nfc: 0x00145,
    },
    CompositionEntry {
        cp1: 0x0004E,
        cp2: 0x0032D,
        nfc: 0x01E4A,
    },
    CompositionEntry {
        cp1: 0x0004E,
        cp2: 0x00331,
        nfc: 0x01E48,
    },
    CompositionEntry {
        cp1: 0x0004F,
        cp2: 0x00300,
        nfc: 0x000D2,
    },
    CompositionEntry {
        cp1: 0x0004F,
        cp2: 0x00301,
        nfc: 0x000D3,
    },
    CompositionEntry {
        cp1: 0x0004F,
        cp2: 0x00302,
        nfc: 0x000D4,
    },
    CompositionEntry {
        cp1: 0x0004F,
        cp2: 0x00303,
        nfc: 0x000D5,
    },
    CompositionEntry {
        cp1: 0x0004F,
        cp2: 0x00304,
        nfc: 0x0014C,
    },
    CompositionEntry {
        cp1: 0x0004F,
        cp2: 0x00306,
        nfc: 0x0014E,
    },
    CompositionEntry {
        cp1: 0x0004F,
        cp2: 0x00307,
        nfc: 0x0022E,
    },
    CompositionEntry {
        cp1: 0x0004F,
        cp2: 0x00308,
        nfc: 0x000D6,
    },
    CompositionEntry {
        cp1: 0x0004F,
        cp2: 0x00309,
        nfc: 0x01ECE,
    },
    CompositionEntry {
        cp1: 0x0004F,
        cp2: 0x0030B,
        nfc: 0x00150,
    },
    CompositionEntry {
        cp1: 0x0004F,
        cp2: 0x0030C,
        nfc: 0x001D1,
    },
    CompositionEntry {
        cp1: 0x0004F,
        cp2: 0x0030F,
        nfc: 0x0020C,
    },
    CompositionEntry {
        cp1: 0x0004F,
        cp2: 0x00311,
        nfc: 0x0020E,
    },
    CompositionEntry {
        cp1: 0x0004F,
        cp2: 0x0031B,
        nfc: 0x001A0,
    },
    CompositionEntry {
        cp1: 0x0004F,
        cp2: 0x00323,
        nfc: 0x01ECC,
    },
    CompositionEntry {
        cp1: 0x0004F,
        cp2: 0x00328,
        nfc: 0x001EA,
    },
    CompositionEntry {
        cp1: 0x00050,
        cp2: 0x00301,
        nfc: 0x01E54,
    },
    CompositionEntry {
        cp1: 0x00050,
        cp2: 0x00307,
        nfc: 0x01E56,
    },
    CompositionEntry {
        cp1: 0x00052,
        cp2: 0x00301,
        nfc: 0x00154,
    },
    CompositionEntry {
        cp1: 0x00052,
        cp2: 0x00307,
        nfc: 0x01E58,
    },
    CompositionEntry {
        cp1: 0x00052,
        cp2: 0x0030C,
        nfc: 0x00158,
    },
    CompositionEntry {
        cp1: 0x00052,
        cp2: 0x0030F,
        nfc: 0x00210,
    },
    CompositionEntry {
        cp1: 0x00052,
        cp2: 0x00311,
        nfc: 0x00212,
    },
    CompositionEntry {
        cp1: 0x00052,
        cp2: 0x00323,
        nfc: 0x01E5A,
    },
    CompositionEntry {
        cp1: 0x00052,
        cp2: 0x00327,
        nfc: 0x00156,
    },
    CompositionEntry {
        cp1: 0x00052,
        cp2: 0x00331,
        nfc: 0x01E5E,
    },
    CompositionEntry {
        cp1: 0x00053,
        cp2: 0x00301,
        nfc: 0x0015A,
    },
    CompositionEntry {
        cp1: 0x00053,
        cp2: 0x00302,
        nfc: 0x0015C,
    },
    CompositionEntry {
        cp1: 0x00053,
        cp2: 0x00307,
        nfc: 0x01E60,
    },
    CompositionEntry {
        cp1: 0x00053,
        cp2: 0x0030C,
        nfc: 0x00160,
    },
    CompositionEntry {
        cp1: 0x00053,
        cp2: 0x00323,
        nfc: 0x01E62,
    },
    CompositionEntry {
        cp1: 0x00053,
        cp2: 0x00326,
        nfc: 0x00218,
    },
    CompositionEntry {
        cp1: 0x00053,
        cp2: 0x00327,
        nfc: 0x0015E,
    },
    CompositionEntry {
        cp1: 0x00054,
        cp2: 0x00307,
        nfc: 0x01E6A,
    },
    CompositionEntry {
        cp1: 0x00054,
        cp2: 0x0030C,
        nfc: 0x00164,
    },
    CompositionEntry {
        cp1: 0x00054,
        cp2: 0x00323,
        nfc: 0x01E6C,
    },
    CompositionEntry {
        cp1: 0x00054,
        cp2: 0x00326,
        nfc: 0x0021A,
    },
    CompositionEntry {
        cp1: 0x00054,
        cp2: 0x00327,
        nfc: 0x00162,
    },
    CompositionEntry {
        cp1: 0x00054,
        cp2: 0x0032D,
        nfc: 0x01E70,
    },
    CompositionEntry {
        cp1: 0x00054,
        cp2: 0x00331,
        nfc: 0x01E6E,
    },
    CompositionEntry {
        cp1: 0x00055,
        cp2: 0x00300,
        nfc: 0x000D9,
    },
    CompositionEntry {
        cp1: 0x00055,
        cp2: 0x00301,
        nfc: 0x000DA,
    },
    CompositionEntry {
        cp1: 0x00055,
        cp2: 0x00302,
        nfc: 0x000DB,
    },
    CompositionEntry {
        cp1: 0x00055,
        cp2: 0x00303,
        nfc: 0x00168,
    },
    CompositionEntry {
        cp1: 0x00055,
        cp2: 0x00304,
        nfc: 0x0016A,
    },
    CompositionEntry {
        cp1: 0x00055,
        cp2: 0x00306,
        nfc: 0x0016C,
    },
    CompositionEntry {
        cp1: 0x00055,
        cp2: 0x00308,
        nfc: 0x000DC,
    },
    CompositionEntry {
        cp1: 0x00055,
        cp2: 0x00309,
        nfc: 0x01EE6,
    },
    CompositionEntry {
        cp1: 0x00055,
        cp2: 0x0030A,
        nfc: 0x0016E,
    },
    CompositionEntry {
        cp1: 0x00055,
        cp2: 0x0030B,
        nfc: 0x00170,
    },
    CompositionEntry {
        cp1: 0x00055,
        cp2: 0x0030C,
        nfc: 0x001D3,
    },
    CompositionEntry {
        cp1: 0x00055,
        cp2: 0x0030F,
        nfc: 0x00214,
    },
    CompositionEntry {
        cp1: 0x00055,
        cp2: 0x00311,
        nfc: 0x00216,
    },
    CompositionEntry {
        cp1: 0x00055,
        cp2: 0x0031B,
        nfc: 0x001AF,
    },
    CompositionEntry {
        cp1: 0x00055,
        cp2: 0x00323,
        nfc: 0x01EE4,
    },
    CompositionEntry {
        cp1: 0x00055,
        cp2: 0x00324,
        nfc: 0x01E72,
    },
    CompositionEntry {
        cp1: 0x00055,
        cp2: 0x00328,
        nfc: 0x00172,
    },
    CompositionEntry {
        cp1: 0x00055,
        cp2: 0x0032D,
        nfc: 0x01E76,
    },
    CompositionEntry {
        cp1: 0x00055,
        cp2: 0x00330,
        nfc: 0x01E74,
    },
    CompositionEntry {
        cp1: 0x00056,
        cp2: 0x00303,
        nfc: 0x01E7C,
    },
    CompositionEntry {
        cp1: 0x00056,
        cp2: 0x00323,
        nfc: 0x01E7E,
    },
    CompositionEntry {
        cp1: 0x00057,
        cp2: 0x00300,
        nfc: 0x01E80,
    },
    CompositionEntry {
        cp1: 0x00057,
        cp2: 0x00301,
        nfc: 0x01E82,
    },
    CompositionEntry {
        cp1: 0x00057,
        cp2: 0x00302,
        nfc: 0x00174,
    },
    CompositionEntry {
        cp1: 0x00057,
        cp2: 0x00307,
        nfc: 0x01E86,
    },
    CompositionEntry {
        cp1: 0x00057,
        cp2: 0x00308,
        nfc: 0x01E84,
    },
    CompositionEntry {
        cp1: 0x00057,
        cp2: 0x00323,
        nfc: 0x01E88,
    },
    CompositionEntry {
        cp1: 0x00058,
        cp2: 0x00307,
        nfc: 0x01E8A,
    },
    CompositionEntry {
        cp1: 0x00058,
        cp2: 0x00308,
        nfc: 0x01E8C,
    },
    CompositionEntry {
        cp1: 0x00059,
        cp2: 0x00300,
        nfc: 0x01EF2,
    },
    CompositionEntry {
        cp1: 0x00059,
        cp2: 0x00301,
        nfc: 0x000DD,
    },
    CompositionEntry {
        cp1: 0x00059,
        cp2: 0x00302,
        nfc: 0x00176,
    },
    CompositionEntry {
        cp1: 0x00059,
        cp2: 0x00303,
        nfc: 0x01EF8,
    },
    CompositionEntry {
        cp1: 0x00059,
        cp2: 0x00304,
        nfc: 0x00232,
    },
    CompositionEntry {
        cp1: 0x00059,
        cp2: 0x00307,
        nfc: 0x01E8E,
    },
    CompositionEntry {
        cp1: 0x00059,
        cp2: 0x00308,
        nfc: 0x00178,
    },
    CompositionEntry {
        cp1: 0x00059,
        cp2: 0x00309,
        nfc: 0x01EF6,
    },
    CompositionEntry {
        cp1: 0x00059,
        cp2: 0x00323,
        nfc: 0x01EF4,
    },
    CompositionEntry {
        cp1: 0x0005A,
        cp2: 0x00301,
        nfc: 0x00179,
    },
    CompositionEntry {
        cp1: 0x0005A,
        cp2: 0x00302,
        nfc: 0x01E90,
    },
    CompositionEntry {
        cp1: 0x0005A,
        cp2: 0x00307,
        nfc: 0x0017B,
    },
    CompositionEntry {
        cp1: 0x0005A,
        cp2: 0x0030C,
        nfc: 0x0017D,
    },
    CompositionEntry {
        cp1: 0x0005A,
        cp2: 0x00323,
        nfc: 0x01E92,
    },
    CompositionEntry {
        cp1: 0x0005A,
        cp2: 0x00331,
        nfc: 0x01E94,
    },
    CompositionEntry {
        cp1: 0x00061,
        cp2: 0x00300,
        nfc: 0x000E0,
    },
    CompositionEntry {
        cp1: 0x00061,
        cp2: 0x00301,
        nfc: 0x000E1,
    },
    CompositionEntry {
        cp1: 0x00061,
        cp2: 0x00302,
        nfc: 0x000E2,
    },
    CompositionEntry {
        cp1: 0x00061,
        cp2: 0x00303,
        nfc: 0x000E3,
    },
    CompositionEntry {
        cp1: 0x00061,
        cp2: 0x00304,
        nfc: 0x00101,
    },
    CompositionEntry {
        cp1: 0x00061,
        cp2: 0x00306,
        nfc: 0x00103,
    },
    CompositionEntry {
        cp1: 0x00061,
        cp2: 0x00307,
        nfc: 0x00227,
    },
    CompositionEntry {
        cp1: 0x00061,
        cp2: 0x00308,
        nfc: 0x000E4,
    },
    CompositionEntry {
        cp1: 0x00061,
        cp2: 0x00309,
        nfc: 0x01EA3,
    },
    CompositionEntry {
        cp1: 0x00061,
        cp2: 0x0030A,
        nfc: 0x000E5,
    },
    CompositionEntry {
        cp1: 0x00061,
        cp2: 0x0030C,
        nfc: 0x001CE,
    },
    CompositionEntry {
        cp1: 0x00061,
        cp2: 0x0030F,
        nfc: 0x00201,
    },
    CompositionEntry {
        cp1: 0x00061,
        cp2: 0x00311,
        nfc: 0x00203,
    },
    CompositionEntry {
        cp1: 0x00061,
        cp2: 0x00323,
        nfc: 0x01EA1,
    },
    CompositionEntry {
        cp1: 0x00061,
        cp2: 0x00325,
        nfc: 0x01E01,
    },
    CompositionEntry {
        cp1: 0x00061,
        cp2: 0x00328,
        nfc: 0x00105,
    },
    CompositionEntry {
        cp1: 0x00062,
        cp2: 0x00307,
        nfc: 0x01E03,
    },
    CompositionEntry {
        cp1: 0x00062,
        cp2: 0x00323,
        nfc: 0x01E05,
    },
    CompositionEntry {
        cp1: 0x00062,
        cp2: 0x00331,
        nfc: 0x01E07,
    },
    CompositionEntry {
        cp1: 0x00063,
        cp2: 0x00301,
        nfc: 0x00107,
    },
    CompositionEntry {
        cp1: 0x00063,
        cp2: 0x00302,
        nfc: 0x00109,
    },
    CompositionEntry {
        cp1: 0x00063,
        cp2: 0x00307,
        nfc: 0x0010B,
    },
    CompositionEntry {
        cp1: 0x00063,
        cp2: 0x0030C,
        nfc: 0x0010D,
    },
    CompositionEntry {
        cp1: 0x00063,
        cp2: 0x00327,
        nfc: 0x000E7,
    },
    CompositionEntry {
        cp1: 0x00064,
        cp2: 0x00307,
        nfc: 0x01E0B,
    },
    CompositionEntry {
        cp1: 0x00064,
        cp2: 0x0030C,
        nfc: 0x0010F,
    },
    CompositionEntry {
        cp1: 0x00064,
        cp2: 0x00323,
        nfc: 0x01E0D,
    },
    CompositionEntry {
        cp1: 0x00064,
        cp2: 0x00327,
        nfc: 0x01E11,
    },
    CompositionEntry {
        cp1: 0x00064,
        cp2: 0x0032D,
        nfc: 0x01E13,
    },
    CompositionEntry {
        cp1: 0x00064,
        cp2: 0x00331,
        nfc: 0x01E0F,
    },
    CompositionEntry {
        cp1: 0x00065,
        cp2: 0x00300,
        nfc: 0x000E8,
    },
    CompositionEntry {
        cp1: 0x00065,
        cp2: 0x00301,
        nfc: 0x000E9,
    },
    CompositionEntry {
        cp1: 0x00065,
        cp2: 0x00302,
        nfc: 0x000EA,
    },
    CompositionEntry {
        cp1: 0x00065,
        cp2: 0x00303,
        nfc: 0x01EBD,
    },
    CompositionEntry {
        cp1: 0x00065,
        cp2: 0x00304,
        nfc: 0x00113,
    },
    CompositionEntry {
        cp1: 0x00065,
        cp2: 0x00306,
        nfc: 0x00115,
    },
    CompositionEntry {
        cp1: 0x00065,
        cp2: 0x00307,
        nfc: 0x00117,
    },
    CompositionEntry {
        cp1: 0x00065,
        cp2: 0x00308,
        nfc: 0x000EB,
    },
    CompositionEntry {
        cp1: 0x00065,
        cp2: 0x00309,
        nfc: 0x01EBB,
    },
    CompositionEntry {
        cp1: 0x00065,
        cp2: 0x0030C,
        nfc: 0x0011B,
    },
    CompositionEntry {
        cp1: 0x00065,
        cp2: 0x0030F,
        nfc: 0x00205,
    },
    CompositionEntry {
        cp1: 0x00065,
        cp2: 0x00311,
        nfc: 0x00207,
    },
    CompositionEntry {
        cp1: 0x00065,
        cp2: 0x00323,
        nfc: 0x01EB9,
    },
    CompositionEntry {
        cp1: 0x00065,
        cp2: 0x00327,
        nfc: 0x00229,
    },
    CompositionEntry {
        cp1: 0x00065,
        cp2: 0x00328,
        nfc: 0x00119,
    },
    CompositionEntry {
        cp1: 0x00065,
        cp2: 0x0032D,
        nfc: 0x01E19,
    },
    CompositionEntry {
        cp1: 0x00065,
        cp2: 0x00330,
        nfc: 0x01E1B,
    },
    CompositionEntry {
        cp1: 0x00066,
        cp2: 0x00307,
        nfc: 0x01E1F,
    },
    CompositionEntry {
        cp1: 0x00067,
        cp2: 0x00301,
        nfc: 0x001F5,
    },
    CompositionEntry {
        cp1: 0x00067,
        cp2: 0x00302,
        nfc: 0x0011D,
    },
    CompositionEntry {
        cp1: 0x00067,
        cp2: 0x00304,
        nfc: 0x01E21,
    },
    CompositionEntry {
        cp1: 0x00067,
        cp2: 0x00306,
        nfc: 0x0011F,
    },
    CompositionEntry {
        cp1: 0x00067,
        cp2: 0x00307,
        nfc: 0x00121,
    },
    CompositionEntry {
        cp1: 0x00067,
        cp2: 0x0030C,
        nfc: 0x001E7,
    },
    CompositionEntry {
        cp1: 0x00067,
        cp2: 0x00327,
        nfc: 0x00123,
    },
    CompositionEntry {
        cp1: 0x00068,
        cp2: 0x00302,
        nfc: 0x00125,
    },
    CompositionEntry {
        cp1: 0x00068,
        cp2: 0x00307,
        nfc: 0x01E23,
    },
    CompositionEntry {
        cp1: 0x00068,
        cp2: 0x00308,
        nfc: 0x01E27,
    },
    CompositionEntry {
        cp1: 0x00068,
        cp2: 0x0030C,
        nfc: 0x0021F,
    },
    CompositionEntry {
        cp1: 0x00068,
        cp2: 0x00323,
        nfc: 0x01E25,
    },
    CompositionEntry {
        cp1: 0x00068,
        cp2: 0x00327,
        nfc: 0x01E29,
    },
    CompositionEntry {
        cp1: 0x00068,
        cp2: 0x0032E,
        nfc: 0x01E2B,
    },
    CompositionEntry {
        cp1: 0x00068,
        cp2: 0x00331,
        nfc: 0x01E96,
    },
    CompositionEntry {
        cp1: 0x00069,
        cp2: 0x00300,
        nfc: 0x000EC,
    },
    CompositionEntry {
        cp1: 0x00069,
        cp2: 0x00301,
        nfc: 0x000ED,
    },
    CompositionEntry {
        cp1: 0x00069,
        cp2: 0x00302,
        nfc: 0x000EE,
    },
    CompositionEntry {
        cp1: 0x00069,
        cp2: 0x00303,
        nfc: 0x00129,
    },
    CompositionEntry {
        cp1: 0x00069,
        cp2: 0x00304,
        nfc: 0x0012B,
    },
    CompositionEntry {
        cp1: 0x00069,
        cp2: 0x00306,
        nfc: 0x0012D,
    },
    CompositionEntry {
        cp1: 0x00069,
        cp2: 0x00308,
        nfc: 0x000EF,
    },
    CompositionEntry {
        cp1: 0x00069,
        cp2: 0x00309,
        nfc: 0x01EC9,
    },
    CompositionEntry {
        cp1: 0x00069,
        cp2: 0x0030C,
        nfc: 0x001D0,
    },
    CompositionEntry {
        cp1: 0x00069,
        cp2: 0x0030F,
        nfc: 0x00209,
    },
    CompositionEntry {
        cp1: 0x00069,
        cp2: 0x00311,
        nfc: 0x0020B,
    },
    CompositionEntry {
        cp1: 0x00069,
        cp2: 0x00323,
        nfc: 0x01ECB,
    },
    CompositionEntry {
        cp1: 0x00069,
        cp2: 0x00328,
        nfc: 0x0012F,
    },
    CompositionEntry {
        cp1: 0x00069,
        cp2: 0x00330,
        nfc: 0x01E2D,
    },
    CompositionEntry {
        cp1: 0x0006A,
        cp2: 0x00302,
        nfc: 0x00135,
    },
    CompositionEntry {
        cp1: 0x0006A,
        cp2: 0x0030C,
        nfc: 0x001F0,
    },
    CompositionEntry {
        cp1: 0x0006B,
        cp2: 0x00301,
        nfc: 0x01E31,
    },
    CompositionEntry {
        cp1: 0x0006B,
        cp2: 0x0030C,
        nfc: 0x001E9,
    },
    CompositionEntry {
        cp1: 0x0006B,
        cp2: 0x00323,
        nfc: 0x01E33,
    },
    CompositionEntry {
        cp1: 0x0006B,
        cp2: 0x00327,
        nfc: 0x00137,
    },
    CompositionEntry {
        cp1: 0x0006B,
        cp2: 0x00331,
        nfc: 0x01E35,
    },
    CompositionEntry {
        cp1: 0x0006C,
        cp2: 0x00301,
        nfc: 0x0013A,
    },
    CompositionEntry {
        cp1: 0x0006C,
        cp2: 0x0030C,
        nfc: 0x0013E,
    },
    CompositionEntry {
        cp1: 0x0006C,
        cp2: 0x00323,
        nfc: 0x01E37,
    },
    CompositionEntry {
        cp1: 0x0006C,
        cp2: 0x00327,
        nfc: 0x0013C,
    },
    CompositionEntry {
        cp1: 0x0006C,
        cp2: 0x0032D,
        nfc: 0x01E3D,
    },
    CompositionEntry {
        cp1: 0x0006C,
        cp2: 0x00331,
        nfc: 0x01E3B,
    },
    CompositionEntry {
        cp1: 0x0006D,
        cp2: 0x00301,
        nfc: 0x01E3F,
    },
    CompositionEntry {
        cp1: 0x0006D,
        cp2: 0x00307,
        nfc: 0x01E41,
    },
    CompositionEntry {
        cp1: 0x0006D,
        cp2: 0x00323,
        nfc: 0x01E43,
    },
    CompositionEntry {
        cp1: 0x0006E,
        cp2: 0x00300,
        nfc: 0x001F9,
    },
    CompositionEntry {
        cp1: 0x0006E,
        cp2: 0x00301,
        nfc: 0x00144,
    },
    CompositionEntry {
        cp1: 0x0006E,
        cp2: 0x00303,
        nfc: 0x000F1,
    },
    CompositionEntry {
        cp1: 0x0006E,
        cp2: 0x00307,
        nfc: 0x01E45,
    },
    CompositionEntry {
        cp1: 0x0006E,
        cp2: 0x0030C,
        nfc: 0x00148,
    },
    CompositionEntry {
        cp1: 0x0006E,
        cp2: 0x00323,
        nfc: 0x01E47,
    },
    CompositionEntry {
        cp1: 0x0006E,
        cp2: 0x00327,
        nfc: 0x00146,
    },
    CompositionEntry {
        cp1: 0x0006E,
        cp2: 0x0032D,
        nfc: 0x01E4B,
    },
    CompositionEntry {
        cp1: 0x0006E,
        cp2: 0x00331,
        nfc: 0x01E49,
    },
    CompositionEntry {
        cp1: 0x0006F,
        cp2: 0x00300,
        nfc: 0x000F2,
    },
    CompositionEntry {
        cp1: 0x0006F,
        cp2: 0x00301,
        nfc: 0x000F3,
    },
    CompositionEntry {
        cp1: 0x0006F,
        cp2: 0x00302,
        nfc: 0x000F4,
    },
    CompositionEntry {
        cp1: 0x0006F,
        cp2: 0x00303,
        nfc: 0x000F5,
    },
    CompositionEntry {
        cp1: 0x0006F,
        cp2: 0x00304,
        nfc: 0x0014D,
    },
    CompositionEntry {
        cp1: 0x0006F,
        cp2: 0x00306,
        nfc: 0x0014F,
    },
    CompositionEntry {
        cp1: 0x0006F,
        cp2: 0x00307,
        nfc: 0x0022F,
    },
    CompositionEntry {
        cp1: 0x0006F,
        cp2: 0x00308,
        nfc: 0x000F6,
    },
    CompositionEntry {
        cp1: 0x0006F,
        cp2: 0x00309,
        nfc: 0x01ECF,
    },
    CompositionEntry {
        cp1: 0x0006F,
        cp2: 0x0030B,
        nfc: 0x00151,
    },
    CompositionEntry {
        cp1: 0x0006F,
        cp2: 0x0030C,
        nfc: 0x001D2,
    },
    CompositionEntry {
        cp1: 0x0006F,
        cp2: 0x0030F,
        nfc: 0x0020D,
    },
    CompositionEntry {
        cp1: 0x0006F,
        cp2: 0x00311,
        nfc: 0x0020F,
    },
    CompositionEntry {
        cp1: 0x0006F,
        cp2: 0x0031B,
        nfc: 0x001A1,
    },
    CompositionEntry {
        cp1: 0x0006F,
        cp2: 0x00323,
        nfc: 0x01ECD,
    },
    CompositionEntry {
        cp1: 0x0006F,
        cp2: 0x00328,
        nfc: 0x001EB,
    },
    CompositionEntry {
        cp1: 0x00070,
        cp2: 0x00301,
        nfc: 0x01E55,
    },
    CompositionEntry {
        cp1: 0x00070,
        cp2: 0x00307,
        nfc: 0x01E57,
    },
    CompositionEntry {
        cp1: 0x00072,
        cp2: 0x00301,
        nfc: 0x00155,
    },
    CompositionEntry {
        cp1: 0x00072,
        cp2: 0x00307,
        nfc: 0x01E59,
    },
    CompositionEntry {
        cp1: 0x00072,
        cp2: 0x0030C,
        nfc: 0x00159,
    },
    CompositionEntry {
        cp1: 0x00072,
        cp2: 0x0030F,
        nfc: 0x00211,
    },
    CompositionEntry {
        cp1: 0x00072,
        cp2: 0x00311,
        nfc: 0x00213,
    },
    CompositionEntry {
        cp1: 0x00072,
        cp2: 0x00323,
        nfc: 0x01E5B,
    },
    CompositionEntry {
        cp1: 0x00072,
        cp2: 0x00327,
        nfc: 0x00157,
    },
    CompositionEntry {
        cp1: 0x00072,
        cp2: 0x00331,
        nfc: 0x01E5F,
    },
    CompositionEntry {
        cp1: 0x00073,
        cp2: 0x00301,
        nfc: 0x0015B,
    },
    CompositionEntry {
        cp1: 0x00073,
        cp2: 0x00302,
        nfc: 0x0015D,
    },
    CompositionEntry {
        cp1: 0x00073,
        cp2: 0x00307,
        nfc: 0x01E61,
    },
    CompositionEntry {
        cp1: 0x00073,
        cp2: 0x0030C,
        nfc: 0x00161,
    },
    CompositionEntry {
        cp1: 0x00073,
        cp2: 0x00323,
        nfc: 0x01E63,
    },
    CompositionEntry {
        cp1: 0x00073,
        cp2: 0x00326,
        nfc: 0x00219,
    },
    CompositionEntry {
        cp1: 0x00073,
        cp2: 0x00327,
        nfc: 0x0015F,
    },
    CompositionEntry {
        cp1: 0x00074,
        cp2: 0x00307,
        nfc: 0x01E6B,
    },
    CompositionEntry {
        cp1: 0x00074,
        cp2: 0x00308,
        nfc: 0x01E97,
    },
    CompositionEntry {
        cp1: 0x00074,
        cp2: 0x0030C,
        nfc: 0x00165,
    },
    CompositionEntry {
        cp1: 0x00074,
        cp2: 0x00323,
        nfc: 0x01E6D,
    },
    CompositionEntry {
        cp1: 0x00074,
        cp2: 0x00326,
        nfc: 0x0021B,
    },
    CompositionEntry {
        cp1: 0x00074,
        cp2: 0x00327,
        nfc: 0x00163,
    },
    CompositionEntry {
        cp1: 0x00074,
        cp2: 0x0032D,
        nfc: 0x01E71,
    },
    CompositionEntry {
        cp1: 0x00074,
        cp2: 0x00331,
        nfc: 0x01E6F,
    },
    CompositionEntry {
        cp1: 0x00075,
        cp2: 0x00300,
        nfc: 0x000F9,
    },
    CompositionEntry {
        cp1: 0x00075,
        cp2: 0x00301,
        nfc: 0x000FA,
    },
    CompositionEntry {
        cp1: 0x00075,
        cp2: 0x00302,
        nfc: 0x000FB,
    },
    CompositionEntry {
        cp1: 0x00075,
        cp2: 0x00303,
        nfc: 0x00169,
    },
    CompositionEntry {
        cp1: 0x00075,
        cp2: 0x00304,
        nfc: 0x0016B,
    },
    CompositionEntry {
        cp1: 0x00075,
        cp2: 0x00306,
        nfc: 0x0016D,
    },
    CompositionEntry {
        cp1: 0x00075,
        cp2: 0x00308,
        nfc: 0x000FC,
    },
    CompositionEntry {
        cp1: 0x00075,
        cp2: 0x00309,
        nfc: 0x01EE7,
    },
    CompositionEntry {
        cp1: 0x00075,
        cp2: 0x0030A,
        nfc: 0x0016F,
    },
    CompositionEntry {
        cp1: 0x00075,
        cp2: 0x0030B,
        nfc: 0x00171,
    },
    CompositionEntry {
        cp1: 0x00075,
        cp2: 0x0030C,
        nfc: 0x001D4,
    },
    CompositionEntry {
        cp1: 0x00075,
        cp2: 0x0030F,
        nfc: 0x00215,
    },
    CompositionEntry {
        cp1: 0x00075,
        cp2: 0x00311,
        nfc: 0x00217,
    },
    CompositionEntry {
        cp1: 0x00075,
        cp2: 0x0031B,
        nfc: 0x001B0,
    },
    CompositionEntry {
        cp1: 0x00075,
        cp2: 0x00323,
        nfc: 0x01EE5,
    },
    CompositionEntry {
        cp1: 0x00075,
        cp2: 0x00324,
        nfc: 0x01E73,
    },
    CompositionEntry {
        cp1: 0x00075,
        cp2: 0x00328,
        nfc: 0x00173,
    },
    CompositionEntry {
        cp1: 0x00075,
        cp2: 0x0032D,
        nfc: 0x01E77,
    },
    CompositionEntry {
        cp1: 0x00075,
        cp2: 0x00330,
        nfc: 0x01E75,
    },
    CompositionEntry {
        cp1: 0x00076,
        cp2: 0x00303,
        nfc: 0x01E7D,
    },
    CompositionEntry {
        cp1: 0x00076,
        cp2: 0x00323,
        nfc: 0x01E7F,
    },
    CompositionEntry {
        cp1: 0x00077,
        cp2: 0x00300,
        nfc: 0x01E81,
    },
    CompositionEntry {
        cp1: 0x00077,
        cp2: 0x00301,
        nfc: 0x01E83,
    },
    CompositionEntry {
        cp1: 0x00077,
        cp2: 0x00302,
        nfc: 0x00175,
    },
    CompositionEntry {
        cp1: 0x00077,
        cp2: 0x00307,
        nfc: 0x01E87,
    },
    CompositionEntry {
        cp1: 0x00077,
        cp2: 0x00308,
        nfc: 0x01E85,
    },
    CompositionEntry {
        cp1: 0x00077,
        cp2: 0x0030A,
        nfc: 0x01E98,
    },
    CompositionEntry {
        cp1: 0x00077,
        cp2: 0x00323,
        nfc: 0x01E89,
    },
    CompositionEntry {
        cp1: 0x00078,
        cp2: 0x00307,
        nfc: 0x01E8B,
    },
    CompositionEntry {
        cp1: 0x00078,
        cp2: 0x00308,
        nfc: 0x01E8D,
    },
    CompositionEntry {
        cp1: 0x00079,
        cp2: 0x00300,
        nfc: 0x01EF3,
    },
    CompositionEntry {
        cp1: 0x00079,
        cp2: 0x00301,
        nfc: 0x000FD,
    },
    CompositionEntry {
        cp1: 0x00079,
        cp2: 0x00302,
        nfc: 0x00177,
    },
    CompositionEntry {
        cp1: 0x00079,
        cp2: 0x00303,
        nfc: 0x01EF9,
    },
    CompositionEntry {
        cp1: 0x00079,
        cp2: 0x00304,
        nfc: 0x00233,
    },
    CompositionEntry {
        cp1: 0x00079,
        cp2: 0x00307,
        nfc: 0x01E8F,
    },
    CompositionEntry {
        cp1: 0x00079,
        cp2: 0x00308,
        nfc: 0x000FF,
    },
    CompositionEntry {
        cp1: 0x00079,
        cp2: 0x00309,
        nfc: 0x01EF7,
    },
    CompositionEntry {
        cp1: 0x00079,
        cp2: 0x0030A,
        nfc: 0x01E99,
    },
    CompositionEntry {
        cp1: 0x00079,
        cp2: 0x00323,
        nfc: 0x01EF5,
    },
    CompositionEntry {
        cp1: 0x0007A,
        cp2: 0x00301,
        nfc: 0x0017A,
    },
    CompositionEntry {
        cp1: 0x0007A,
        cp2: 0x00302,
        nfc: 0x01E91,
    },
    CompositionEntry {
        cp1: 0x0007A,
        cp2: 0x00307,
        nfc: 0x0017C,
    },
    CompositionEntry {
        cp1: 0x0007A,
        cp2: 0x0030C,
        nfc: 0x0017E,
    },
    CompositionEntry {
        cp1: 0x0007A,
        cp2: 0x00323,
        nfc: 0x01E93,
    },
    CompositionEntry {
        cp1: 0x0007A,
        cp2: 0x00331,
        nfc: 0x01E95,
    },
    CompositionEntry {
        cp1: 0x000A8,
        cp2: 0x00300,
        nfc: 0x01FED,
    },
    CompositionEntry {
        cp1: 0x000A8,
        cp2: 0x00301,
        nfc: 0x00385,
    },
    CompositionEntry {
        cp1: 0x000A8,
        cp2: 0x00342,
        nfc: 0x01FC1,
    },
    CompositionEntry {
        cp1: 0x000C2,
        cp2: 0x00300,
        nfc: 0x01EA6,
    },
    CompositionEntry {
        cp1: 0x000C2,
        cp2: 0x00301,
        nfc: 0x01EA4,
    },
    CompositionEntry {
        cp1: 0x000C2,
        cp2: 0x00303,
        nfc: 0x01EAA,
    },
    CompositionEntry {
        cp1: 0x000C2,
        cp2: 0x00309,
        nfc: 0x01EA8,
    },
    CompositionEntry {
        cp1: 0x000C4,
        cp2: 0x00304,
        nfc: 0x001DE,
    },
    CompositionEntry {
        cp1: 0x000C5,
        cp2: 0x00301,
        nfc: 0x001FA,
    },
    CompositionEntry {
        cp1: 0x000C6,
        cp2: 0x00301,
        nfc: 0x001FC,
    },
    CompositionEntry {
        cp1: 0x000C6,
        cp2: 0x00304,
        nfc: 0x001E2,
    },
    CompositionEntry {
        cp1: 0x000C7,
        cp2: 0x00301,
        nfc: 0x01E08,
    },
    CompositionEntry {
        cp1: 0x000CA,
        cp2: 0x00300,
        nfc: 0x01EC0,
    },
    CompositionEntry {
        cp1: 0x000CA,
        cp2: 0x00301,
        nfc: 0x01EBE,
    },
    CompositionEntry {
        cp1: 0x000CA,
        cp2: 0x00303,
        nfc: 0x01EC4,
    },
    CompositionEntry {
        cp1: 0x000CA,
        cp2: 0x00309,
        nfc: 0x01EC2,
    },
    CompositionEntry {
        cp1: 0x000CF,
        cp2: 0x00301,
        nfc: 0x01E2E,
    },
    CompositionEntry {
        cp1: 0x000D4,
        cp2: 0x00300,
        nfc: 0x01ED2,
    },
    CompositionEntry {
        cp1: 0x000D4,
        cp2: 0x00301,
        nfc: 0x01ED0,
    },
    CompositionEntry {
        cp1: 0x000D4,
        cp2: 0x00303,
        nfc: 0x01ED6,
    },
    CompositionEntry {
        cp1: 0x000D4,
        cp2: 0x00309,
        nfc: 0x01ED4,
    },
    CompositionEntry {
        cp1: 0x000D5,
        cp2: 0x00301,
        nfc: 0x01E4C,
    },
    CompositionEntry {
        cp1: 0x000D5,
        cp2: 0x00304,
        nfc: 0x0022C,
    },
    CompositionEntry {
        cp1: 0x000D5,
        cp2: 0x00308,
        nfc: 0x01E4E,
    },
    CompositionEntry {
        cp1: 0x000D6,
        cp2: 0x00304,
        nfc: 0x0022A,
    },
    CompositionEntry {
        cp1: 0x000D8,
        cp2: 0x00301,
        nfc: 0x001FE,
    },
    CompositionEntry {
        cp1: 0x000DC,
        cp2: 0x00300,
        nfc: 0x001DB,
    },
    CompositionEntry {
        cp1: 0x000DC,
        cp2: 0x00301,
        nfc: 0x001D7,
    },
    CompositionEntry {
        cp1: 0x000DC,
        cp2: 0x00304,
        nfc: 0x001D5,
    },
    CompositionEntry {
        cp1: 0x000DC,
        cp2: 0x0030C,
        nfc: 0x001D9,
    },
    CompositionEntry {
        cp1: 0x000E2,
        cp2: 0x00300,
        nfc: 0x01EA7,
    },
    CompositionEntry {
        cp1: 0x000E2,
        cp2: 0x00301,
        nfc: 0x01EA5,
    },
    CompositionEntry {
        cp1: 0x000E2,
        cp2: 0x00303,
        nfc: 0x01EAB,
    },
    CompositionEntry {
        cp1: 0x000E2,
        cp2: 0x00309,
        nfc: 0x01EA9,
    },
    CompositionEntry {
        cp1: 0x000E4,
        cp2: 0x00304,
        nfc: 0x001DF,
    },
    CompositionEntry {
        cp1: 0x000E5,
        cp2: 0x00301,
        nfc: 0x001FB,
    },
    CompositionEntry {
        cp1: 0x000E6,
        cp2: 0x00301,
        nfc: 0x001FD,
    },
    CompositionEntry {
        cp1: 0x000E6,
        cp2: 0x00304,
        nfc: 0x001E3,
    },
    CompositionEntry {
        cp1: 0x000E7,
        cp2: 0x00301,
        nfc: 0x01E09,
    },
    CompositionEntry {
        cp1: 0x000EA,
        cp2: 0x00300,
        nfc: 0x01EC1,
    },
    CompositionEntry {
        cp1: 0x000EA,
        cp2: 0x00301,
        nfc: 0x01EBF,
    },
    CompositionEntry {
        cp1: 0x000EA,
        cp2: 0x00303,
        nfc: 0x01EC5,
    },
    CompositionEntry {
        cp1: 0x000EA,
        cp2: 0x00309,
        nfc: 0x01EC3,
    },
    CompositionEntry {
        cp1: 0x000EF,
        cp2: 0x00301,
        nfc: 0x01E2F,
    },
    CompositionEntry {
        cp1: 0x000F4,
        cp2: 0x00300,
        nfc: 0x01ED3,
    },
    CompositionEntry {
        cp1: 0x000F4,
        cp2: 0x00301,
        nfc: 0x01ED1,
    },
    CompositionEntry {
        cp1: 0x000F4,
        cp2: 0x00303,
        nfc: 0x01ED7,
    },
    CompositionEntry {
        cp1: 0x000F4,
        cp2: 0x00309,
        nfc: 0x01ED5,
    },
    CompositionEntry {
        cp1: 0x000F5,
        cp2: 0x00301,
        nfc: 0x01E4D,
    },
    CompositionEntry {
        cp1: 0x000F5,
        cp2: 0x00304,
        nfc: 0x0022D,
    },
    CompositionEntry {
        cp1: 0x000F5,
        cp2: 0x00308,
        nfc: 0x01E4F,
    },
    CompositionEntry {
        cp1: 0x000F6,
        cp2: 0x00304,
        nfc: 0x0022B,
    },
    CompositionEntry {
        cp1: 0x000F8,
        cp2: 0x00301,
        nfc: 0x001FF,
    },
    CompositionEntry {
        cp1: 0x000FC,
        cp2: 0x00300,
        nfc: 0x001DC,
    },
    CompositionEntry {
        cp1: 0x000FC,
        cp2: 0x00301,
        nfc: 0x001D8,
    },
    CompositionEntry {
        cp1: 0x000FC,
        cp2: 0x00304,
        nfc: 0x001D6,
    },
    CompositionEntry {
        cp1: 0x000FC,
        cp2: 0x0030C,
        nfc: 0x001DA,
    },
    CompositionEntry {
        cp1: 0x00102,
        cp2: 0x00300,
        nfc: 0x01EB0,
    },
    CompositionEntry {
        cp1: 0x00102,
        cp2: 0x00301,
        nfc: 0x01EAE,
    },
    CompositionEntry {
        cp1: 0x00102,
        cp2: 0x00303,
        nfc: 0x01EB4,
    },
    CompositionEntry {
        cp1: 0x00102,
        cp2: 0x00309,
        nfc: 0x01EB2,
    },
    CompositionEntry {
        cp1: 0x00103,
        cp2: 0x00300,
        nfc: 0x01EB1,
    },
    CompositionEntry {
        cp1: 0x00103,
        cp2: 0x00301,
        nfc: 0x01EAF,
    },
    CompositionEntry {
        cp1: 0x00103,
        cp2: 0x00303,
        nfc: 0x01EB5,
    },
    CompositionEntry {
        cp1: 0x00103,
        cp2: 0x00309,
        nfc: 0x01EB3,
    },
    CompositionEntry {
        cp1: 0x00112,
        cp2: 0x00300,
        nfc: 0x01E14,
    },
    CompositionEntry {
        cp1: 0x00112,
        cp2: 0x00301,
        nfc: 0x01E16,
    },
    CompositionEntry {
        cp1: 0x00113,
        cp2: 0x00300,
        nfc: 0x01E15,
    },
    CompositionEntry {
        cp1: 0x00113,
        cp2: 0x00301,
        nfc: 0x01E17,
    },
    CompositionEntry {
        cp1: 0x0014C,
        cp2: 0x00300,
        nfc: 0x01E50,
    },
    CompositionEntry {
        cp1: 0x0014C,
        cp2: 0x00301,
        nfc: 0x01E52,
    },
    CompositionEntry {
        cp1: 0x0014D,
        cp2: 0x00300,
        nfc: 0x01E51,
    },
    CompositionEntry {
        cp1: 0x0014D,
        cp2: 0x00301,
        nfc: 0x01E53,
    },
    CompositionEntry {
        cp1: 0x0015A,
        cp2: 0x00307,
        nfc: 0x01E64,
    },
    CompositionEntry {
        cp1: 0x0015B,
        cp2: 0x00307,
        nfc: 0x01E65,
    },
    CompositionEntry {
        cp1: 0x00160,
        cp2: 0x00307,
        nfc: 0x01E66,
    },
    CompositionEntry {
        cp1: 0x00161,
        cp2: 0x00307,
        nfc: 0x01E67,
    },
    CompositionEntry {
        cp1: 0x00168,
        cp2: 0x00301,
        nfc: 0x01E78,
    },
    CompositionEntry {
        cp1: 0x00169,
        cp2: 0x00301,
        nfc: 0x01E79,
    },
    CompositionEntry {
        cp1: 0x0016A,
        cp2: 0x00308,
        nfc: 0x01E7A,
    },
    CompositionEntry {
        cp1: 0x0016B,
        cp2: 0x00308,
        nfc: 0x01E7B,
    },
    CompositionEntry {
        cp1: 0x0017F,
        cp2: 0x00307,
        nfc: 0x01E9B,
    },
    CompositionEntry {
        cp1: 0x001A0,
        cp2: 0x00300,
        nfc: 0x01EDC,
    },
    CompositionEntry {
        cp1: 0x001A0,
        cp2: 0x00301,
        nfc: 0x01EDA,
    },
    CompositionEntry {
        cp1: 0x001A0,
        cp2: 0x00303,
        nfc: 0x01EE0,
    },
    CompositionEntry {
        cp1: 0x001A0,
        cp2: 0x00309,
        nfc: 0x01EDE,
    },
    CompositionEntry {
        cp1: 0x001A0,
        cp2: 0x00323,
        nfc: 0x01EE2,
    },
    CompositionEntry {
        cp1: 0x001A1,
        cp2: 0x00300,
        nfc: 0x01EDD,
    },
    CompositionEntry {
        cp1: 0x001A1,
        cp2: 0x00301,
        nfc: 0x01EDB,
    },
    CompositionEntry {
        cp1: 0x001A1,
        cp2: 0x00303,
        nfc: 0x01EE1,
    },
    CompositionEntry {
        cp1: 0x001A1,
        cp2: 0x00309,
        nfc: 0x01EDF,
    },
    CompositionEntry {
        cp1: 0x001A1,
        cp2: 0x00323,
        nfc: 0x01EE3,
    },
    CompositionEntry {
        cp1: 0x001AF,
        cp2: 0x00300,
        nfc: 0x01EEA,
    },
    CompositionEntry {
        cp1: 0x001AF,
        cp2: 0x00301,
        nfc: 0x01EE8,
    },
    CompositionEntry {
        cp1: 0x001AF,
        cp2: 0x00303,
        nfc: 0x01EEE,
    },
    CompositionEntry {
        cp1: 0x001AF,
        cp2: 0x00309,
        nfc: 0x01EEC,
    },
    CompositionEntry {
        cp1: 0x001AF,
        cp2: 0x00323,
        nfc: 0x01EF0,
    },
    CompositionEntry {
        cp1: 0x001B0,
        cp2: 0x00300,
        nfc: 0x01EEB,
    },
    CompositionEntry {
        cp1: 0x001B0,
        cp2: 0x00301,
        nfc: 0x01EE9,
    },
    CompositionEntry {
        cp1: 0x001B0,
        cp2: 0x00303,
        nfc: 0x01EEF,
    },
    CompositionEntry {
        cp1: 0x001B0,
        cp2: 0x00309,
        nfc: 0x01EED,
    },
    CompositionEntry {
        cp1: 0x001B0,
        cp2: 0x00323,
        nfc: 0x01EF1,
    },
    CompositionEntry {
        cp1: 0x001B7,
        cp2: 0x0030C,
        nfc: 0x001EE,
    },
    CompositionEntry {
        cp1: 0x001EA,
        cp2: 0x00304,
        nfc: 0x001EC,
    },
    CompositionEntry {
        cp1: 0x001EB,
        cp2: 0x00304,
        nfc: 0x001ED,
    },
    CompositionEntry {
        cp1: 0x00226,
        cp2: 0x00304,
        nfc: 0x001E0,
    },
    CompositionEntry {
        cp1: 0x00227,
        cp2: 0x00304,
        nfc: 0x001E1,
    },
    CompositionEntry {
        cp1: 0x00228,
        cp2: 0x00306,
        nfc: 0x01E1C,
    },
    CompositionEntry {
        cp1: 0x00229,
        cp2: 0x00306,
        nfc: 0x01E1D,
    },
    CompositionEntry {
        cp1: 0x0022E,
        cp2: 0x00304,
        nfc: 0x00230,
    },
    CompositionEntry {
        cp1: 0x0022F,
        cp2: 0x00304,
        nfc: 0x00231,
    },
    CompositionEntry {
        cp1: 0x00292,
        cp2: 0x0030C,
        nfc: 0x001EF,
    },
    CompositionEntry {
        cp1: 0x00391,
        cp2: 0x00300,
        nfc: 0x01FBA,
    },
    CompositionEntry {
        cp1: 0x00391,
        cp2: 0x00301,
        nfc: 0x00386,
    },
    CompositionEntry {
        cp1: 0x00391,
        cp2: 0x00304,
        nfc: 0x01FB9,
    },
    CompositionEntry {
        cp1: 0x00391,
        cp2: 0x00306,
        nfc: 0x01FB8,
    },
    CompositionEntry {
        cp1: 0x00391,
        cp2: 0x00313,
        nfc: 0x01F08,
    },
    CompositionEntry {
        cp1: 0x00391,
        cp2: 0x00314,
        nfc: 0x01F09,
    },
    CompositionEntry {
        cp1: 0x00391,
        cp2: 0x00345,
        nfc: 0x01FBC,
    },
    CompositionEntry {
        cp1: 0x00395,
        cp2: 0x00300,
        nfc: 0x01FC8,
    },
    CompositionEntry {
        cp1: 0x00395,
        cp2: 0x00301,
        nfc: 0x00388,
    },
    CompositionEntry {
        cp1: 0x00395,
        cp2: 0x00313,
        nfc: 0x01F18,
    },
    CompositionEntry {
        cp1: 0x00395,
        cp2: 0x00314,
        nfc: 0x01F19,
    },
    CompositionEntry {
        cp1: 0x00397,
        cp2: 0x00300,
        nfc: 0x01FCA,
    },
    CompositionEntry {
        cp1: 0x00397,
        cp2: 0x00301,
        nfc: 0x00389,
    },
    CompositionEntry {
        cp1: 0x00397,
        cp2: 0x00313,
        nfc: 0x01F28,
    },
    CompositionEntry {
        cp1: 0x00397,
        cp2: 0x00314,
        nfc: 0x01F29,
    },
    CompositionEntry {
        cp1: 0x00397,
        cp2: 0x00345,
        nfc: 0x01FCC,
    },
    CompositionEntry {
        cp1: 0x00399,
        cp2: 0x00300,
        nfc: 0x01FDA,
    },
    CompositionEntry {
        cp1: 0x00399,
        cp2: 0x00301,
        nfc: 0x0038A,
    },
    CompositionEntry {
        cp1: 0x00399,
        cp2: 0x00304,
        nfc: 0x01FD9,
    },
    CompositionEntry {
        cp1: 0x00399,
        cp2: 0x00306,
        nfc: 0x01FD8,
    },
    CompositionEntry {
        cp1: 0x00399,
        cp2: 0x00308,
        nfc: 0x003AA,
    },
    CompositionEntry {
        cp1: 0x00399,
        cp2: 0x00313,
        nfc: 0x01F38,
    },
    CompositionEntry {
        cp1: 0x00399,
        cp2: 0x00314,
        nfc: 0x01F39,
    },
    CompositionEntry {
        cp1: 0x0039F,
        cp2: 0x00300,
        nfc: 0x01FF8,
    },
    CompositionEntry {
        cp1: 0x0039F,
        cp2: 0x00301,
        nfc: 0x0038C,
    },
    CompositionEntry {
        cp1: 0x0039F,
        cp2: 0x00313,
        nfc: 0x01F48,
    },
    CompositionEntry {
        cp1: 0x0039F,
        cp2: 0x00314,
        nfc: 0x01F49,
    },
    CompositionEntry {
        cp1: 0x003A1,
        cp2: 0x00314,
        nfc: 0x01FEC,
    },
    CompositionEntry {
        cp1: 0x003A5,
        cp2: 0x00300,
        nfc: 0x01FEA,
    },
    CompositionEntry {
        cp1: 0x003A5,
        cp2: 0x00301,
        nfc: 0x0038E,
    },
    CompositionEntry {
        cp1: 0x003A5,
        cp2: 0x00304,
        nfc: 0x01FE9,
    },
    CompositionEntry {
        cp1: 0x003A5,
        cp2: 0x00306,
        nfc: 0x01FE8,
    },
    CompositionEntry {
        cp1: 0x003A5,
        cp2: 0x00308,
        nfc: 0x003AB,
    },
    CompositionEntry {
        cp1: 0x003A5,
        cp2: 0x00314,
        nfc: 0x01F59,
    },
    CompositionEntry {
        cp1: 0x003A9,
        cp2: 0x00300,
        nfc: 0x01FFA,
    },
    CompositionEntry {
        cp1: 0x003A9,
        cp2: 0x00301,
        nfc: 0x0038F,
    },
    CompositionEntry {
        cp1: 0x003A9,
        cp2: 0x00313,
        nfc: 0x01F68,
    },
    CompositionEntry {
        cp1: 0x003A9,
        cp2: 0x00314,
        nfc: 0x01F69,
    },
    CompositionEntry {
        cp1: 0x003A9,
        cp2: 0x00345,
        nfc: 0x01FFC,
    },
    CompositionEntry {
        cp1: 0x003AC,
        cp2: 0x00345,
        nfc: 0x01FB4,
    },
    CompositionEntry {
        cp1: 0x003AE,
        cp2: 0x00345,
        nfc: 0x01FC4,
    },
    CompositionEntry {
        cp1: 0x003B1,
        cp2: 0x00300,
        nfc: 0x01F70,
    },
    CompositionEntry {
        cp1: 0x003B1,
        cp2: 0x00301,
        nfc: 0x003AC,
    },
    CompositionEntry {
        cp1: 0x003B1,
        cp2: 0x00304,
        nfc: 0x01FB1,
    },
    CompositionEntry {
        cp1: 0x003B1,
        cp2: 0x00306,
        nfc: 0x01FB0,
    },
    CompositionEntry {
        cp1: 0x003B1,
        cp2: 0x00313,
        nfc: 0x01F00,
    },
    CompositionEntry {
        cp1: 0x003B1,
        cp2: 0x00314,
        nfc: 0x01F01,
    },
    CompositionEntry {
        cp1: 0x003B1,
        cp2: 0x00342,
        nfc: 0x01FB6,
    },
    CompositionEntry {
        cp1: 0x003B1,
        cp2: 0x00345,
        nfc: 0x01FB3,
    },
    CompositionEntry {
        cp1: 0x003B5,
        cp2: 0x00300,
        nfc: 0x01F72,
    },
    CompositionEntry {
        cp1: 0x003B5,
        cp2: 0x00301,
        nfc: 0x003AD,
    },
    CompositionEntry {
        cp1: 0x003B5,
        cp2: 0x00313,
        nfc: 0x01F10,
    },
    CompositionEntry {
        cp1: 0x003B5,
        cp2: 0x00314,
        nfc: 0x01F11,
    },
    CompositionEntry {
        cp1: 0x003B7,
        cp2: 0x00300,
        nfc: 0x01F74,
    },
    CompositionEntry {
        cp1: 0x003B7,
        cp2: 0x00301,
        nfc: 0x003AE,
    },
    CompositionEntry {
        cp1: 0x003B7,
        cp2: 0x00313,
        nfc: 0x01F20,
    },
    CompositionEntry {
        cp1: 0x003B7,
        cp2: 0x00314,
        nfc: 0x01F21,
    },
    CompositionEntry {
        cp1: 0x003B7,
        cp2: 0x00342,
        nfc: 0x01FC6,
    },
    CompositionEntry {
        cp1: 0x003B7,
        cp2: 0x00345,
        nfc: 0x01FC3,
    },
    CompositionEntry {
        cp1: 0x003B9,
        cp2: 0x00300,
        nfc: 0x01F76,
    },
    CompositionEntry {
        cp1: 0x003B9,
        cp2: 0x00301,
        nfc: 0x003AF,
    },
    CompositionEntry {
        cp1: 0x003B9,
        cp2: 0x00304,
        nfc: 0x01FD1,
    },
    CompositionEntry {
        cp1: 0x003B9,
        cp2: 0x00306,
        nfc: 0x01FD0,
    },
    CompositionEntry {
        cp1: 0x003B9,
        cp2: 0x00308,
        nfc: 0x003CA,
    },
    CompositionEntry {
        cp1: 0x003B9,
        cp2: 0x00313,
        nfc: 0x01F30,
    },
    CompositionEntry {
        cp1: 0x003B9,
        cp2: 0x00314,
        nfc: 0x01F31,
    },
    CompositionEntry {
        cp1: 0x003B9,
        cp2: 0x00342,
        nfc: 0x01FD6,
    },
    CompositionEntry {
        cp1: 0x003BF,
        cp2: 0x00300,
        nfc: 0x01F78,
    },
    CompositionEntry {
        cp1: 0x003BF,
        cp2: 0x00301,
        nfc: 0x003CC,
    },
    CompositionEntry {
        cp1: 0x003BF,
        cp2: 0x00313,
        nfc: 0x01F40,
    },
    CompositionEntry {
        cp1: 0x003BF,
        cp2: 0x00314,
        nfc: 0x01F41,
    },
    CompositionEntry {
        cp1: 0x003C1,
        cp2: 0x00313,
        nfc: 0x01FE4,
    },
    CompositionEntry {
        cp1: 0x003C1,
        cp2: 0x00314,
        nfc: 0x01FE5,
    },
    CompositionEntry {
        cp1: 0x003C5,
        cp2: 0x00300,
        nfc: 0x01F7A,
    },
    CompositionEntry {
        cp1: 0x003C5,
        cp2: 0x00301,
        nfc: 0x003CD,
    },
    CompositionEntry {
        cp1: 0x003C5,
        cp2: 0x00304,
        nfc: 0x01FE1,
    },
    CompositionEntry {
        cp1: 0x003C5,
        cp2: 0x00306,
        nfc: 0x01FE0,
    },
    CompositionEntry {
        cp1: 0x003C5,
        cp2: 0x00308,
        nfc: 0x003CB,
    },
    CompositionEntry {
        cp1: 0x003C5,
        cp2: 0x00313,
        nfc: 0x01F50,
    },
    CompositionEntry {
        cp1: 0x003C5,
        cp2: 0x00314,
        nfc: 0x01F51,
    },
    CompositionEntry {
        cp1: 0x003C5,
        cp2: 0x00342,
        nfc: 0x01FE6,
    },
    CompositionEntry {
        cp1: 0x003C9,
        cp2: 0x00300,
        nfc: 0x01F7C,
    },
    CompositionEntry {
        cp1: 0x003C9,
        cp2: 0x00301,
        nfc: 0x003CE,
    },
    CompositionEntry {
        cp1: 0x003C9,
        cp2: 0x00313,
        nfc: 0x01F60,
    },
    CompositionEntry {
        cp1: 0x003C9,
        cp2: 0x00314,
        nfc: 0x01F61,
    },
    CompositionEntry {
        cp1: 0x003C9,
        cp2: 0x00342,
        nfc: 0x01FF6,
    },
    CompositionEntry {
        cp1: 0x003C9,
        cp2: 0x00345,
        nfc: 0x01FF3,
    },
    CompositionEntry {
        cp1: 0x003CA,
        cp2: 0x00300,
        nfc: 0x01FD2,
    },
    CompositionEntry {
        cp1: 0x003CA,
        cp2: 0x00301,
        nfc: 0x00390,
    },
    CompositionEntry {
        cp1: 0x003CA,
        cp2: 0x00342,
        nfc: 0x01FD7,
    },
    CompositionEntry {
        cp1: 0x003CB,
        cp2: 0x00300,
        nfc: 0x01FE2,
    },
    CompositionEntry {
        cp1: 0x003CB,
        cp2: 0x00301,
        nfc: 0x003B0,
    },
    CompositionEntry {
        cp1: 0x003CB,
        cp2: 0x00342,
        nfc: 0x01FE7,
    },
    CompositionEntry {
        cp1: 0x003CE,
        cp2: 0x00345,
        nfc: 0x01FF4,
    },
    CompositionEntry {
        cp1: 0x003D2,
        cp2: 0x00301,
        nfc: 0x003D3,
    },
    CompositionEntry {
        cp1: 0x003D2,
        cp2: 0x00308,
        nfc: 0x003D4,
    },
    CompositionEntry {
        cp1: 0x00406,
        cp2: 0x00308,
        nfc: 0x00407,
    },
    CompositionEntry {
        cp1: 0x00410,
        cp2: 0x00306,
        nfc: 0x004D0,
    },
    CompositionEntry {
        cp1: 0x00410,
        cp2: 0x00308,
        nfc: 0x004D2,
    },
    CompositionEntry {
        cp1: 0x00413,
        cp2: 0x00301,
        nfc: 0x00403,
    },
    CompositionEntry {
        cp1: 0x00415,
        cp2: 0x00300,
        nfc: 0x00400,
    },
    CompositionEntry {
        cp1: 0x00415,
        cp2: 0x00306,
        nfc: 0x004D6,
    },
    CompositionEntry {
        cp1: 0x00415,
        cp2: 0x00308,
        nfc: 0x00401,
    },
    CompositionEntry {
        cp1: 0x00416,
        cp2: 0x00306,
        nfc: 0x004C1,
    },
    CompositionEntry {
        cp1: 0x00416,
        cp2: 0x00308,
        nfc: 0x004DC,
    },
    CompositionEntry {
        cp1: 0x00417,
        cp2: 0x00308,
        nfc: 0x004DE,
    },
    CompositionEntry {
        cp1: 0x00418,
        cp2: 0x00300,
        nfc: 0x0040D,
    },
    CompositionEntry {
        cp1: 0x00418,
        cp2: 0x00304,
        nfc: 0x004E2,
    },
    CompositionEntry {
        cp1: 0x00418,
        cp2: 0x00306,
        nfc: 0x00419,
    },
    CompositionEntry {
        cp1: 0x00418,
        cp2: 0x00308,
        nfc: 0x004E4,
    },
    CompositionEntry {
        cp1: 0x0041A,
        cp2: 0x00301,
        nfc: 0x0040C,
    },
    CompositionEntry {
        cp1: 0x0041E,
        cp2: 0x00308,
        nfc: 0x004E6,
    },
    CompositionEntry {
        cp1: 0x00423,
        cp2: 0x00304,
        nfc: 0x004EE,
    },
    CompositionEntry {
        cp1: 0x00423,
        cp2: 0x00306,
        nfc: 0x0040E,
    },
    CompositionEntry {
        cp1: 0x00423,
        cp2: 0x00308,
        nfc: 0x004F0,
    },
    CompositionEntry {
        cp1: 0x00423,
        cp2: 0x0030B,
        nfc: 0x004F2,
    },
    CompositionEntry {
        cp1: 0x00427,
        cp2: 0x00308,
        nfc: 0x004F4,
    },
    CompositionEntry {
        cp1: 0x0042B,
        cp2: 0x00308,
        nfc: 0x004F8,
    },
    CompositionEntry {
        cp1: 0x0042D,
        cp2: 0x00308,
        nfc: 0x004EC,
    },
    CompositionEntry {
        cp1: 0x00430,
        cp2: 0x00306,
        nfc: 0x004D1,
    },
    CompositionEntry {
        cp1: 0x00430,
        cp2: 0x00308,
        nfc: 0x004D3,
    },
    CompositionEntry {
        cp1: 0x00433,
        cp2: 0x00301,
        nfc: 0x00453,
    },
    CompositionEntry {
        cp1: 0x00435,
        cp2: 0x00300,
        nfc: 0x00450,
    },
    CompositionEntry {
        cp1: 0x00435,
        cp2: 0x00306,
        nfc: 0x004D7,
    },
    CompositionEntry {
        cp1: 0x00435,
        cp2: 0x00308,
        nfc: 0x00451,
    },
    CompositionEntry {
        cp1: 0x00436,
        cp2: 0x00306,
        nfc: 0x004C2,
    },
    CompositionEntry {
        cp1: 0x00436,
        cp2: 0x00308,
        nfc: 0x004DD,
    },
    CompositionEntry {
        cp1: 0x00437,
        cp2: 0x00308,
        nfc: 0x004DF,
    },
    CompositionEntry {
        cp1: 0x00438,
        cp2: 0x00300,
        nfc: 0x0045D,
    },
    CompositionEntry {
        cp1: 0x00438,
        cp2: 0x00304,
        nfc: 0x004E3,
    },
    CompositionEntry {
        cp1: 0x00438,
        cp2: 0x00306,
        nfc: 0x00439,
    },
    CompositionEntry {
        cp1: 0x00438,
        cp2: 0x00308,
        nfc: 0x004E5,
    },
    CompositionEntry {
        cp1: 0x0043A,
        cp2: 0x00301,
        nfc: 0x0045C,
    },
    CompositionEntry {
        cp1: 0x0043E,
        cp2: 0x00308,
        nfc: 0x004E7,
    },
    CompositionEntry {
        cp1: 0x00443,
        cp2: 0x00304,
        nfc: 0x004EF,
    },
    CompositionEntry {
        cp1: 0x00443,
        cp2: 0x00306,
        nfc: 0x0045E,
    },
    CompositionEntry {
        cp1: 0x00443,
        cp2: 0x00308,
        nfc: 0x004F1,
    },
    CompositionEntry {
        cp1: 0x00443,
        cp2: 0x0030B,
        nfc: 0x004F3,
    },
    CompositionEntry {
        cp1: 0x00447,
        cp2: 0x00308,
        nfc: 0x004F5,
    },
    CompositionEntry {
        cp1: 0x0044B,
        cp2: 0x00308,
        nfc: 0x004F9,
    },
    CompositionEntry {
        cp1: 0x0044D,
        cp2: 0x00308,
        nfc: 0x004ED,
    },
    CompositionEntry {
        cp1: 0x00456,
        cp2: 0x00308,
        nfc: 0x00457,
    },
    CompositionEntry {
        cp1: 0x00474,
        cp2: 0x0030F,
        nfc: 0x00476,
    },
    CompositionEntry {
        cp1: 0x00475,
        cp2: 0x0030F,
        nfc: 0x00477,
    },
    CompositionEntry {
        cp1: 0x004D8,
        cp2: 0x00308,
        nfc: 0x004DA,
    },
    CompositionEntry {
        cp1: 0x004D9,
        cp2: 0x00308,
        nfc: 0x004DB,
    },
    CompositionEntry {
        cp1: 0x004E8,
        cp2: 0x00308,
        nfc: 0x004EA,
    },
    CompositionEntry {
        cp1: 0x004E9,
        cp2: 0x00308,
        nfc: 0x004EB,
    },
    CompositionEntry {
        cp1: 0x00627,
        cp2: 0x00653,
        nfc: 0x00622,
    },
    CompositionEntry {
        cp1: 0x00627,
        cp2: 0x00654,
        nfc: 0x00623,
    },
    CompositionEntry {
        cp1: 0x00627,
        cp2: 0x00655,
        nfc: 0x00625,
    },
    CompositionEntry {
        cp1: 0x00648,
        cp2: 0x00654,
        nfc: 0x00624,
    },
    CompositionEntry {
        cp1: 0x0064A,
        cp2: 0x00654,
        nfc: 0x00626,
    },
    CompositionEntry {
        cp1: 0x006C1,
        cp2: 0x00654,
        nfc: 0x006C2,
    },
    CompositionEntry {
        cp1: 0x006D2,
        cp2: 0x00654,
        nfc: 0x006D3,
    },
    CompositionEntry {
        cp1: 0x006D5,
        cp2: 0x00654,
        nfc: 0x006C0,
    },
    CompositionEntry {
        cp1: 0x00928,
        cp2: 0x0093C,
        nfc: 0x00929,
    },
    CompositionEntry {
        cp1: 0x00930,
        cp2: 0x0093C,
        nfc: 0x00931,
    },
    CompositionEntry {
        cp1: 0x00933,
        cp2: 0x0093C,
        nfc: 0x00934,
    },
    CompositionEntry {
        cp1: 0x009C7,
        cp2: 0x009BE,
        nfc: 0x009CB,
    },
    CompositionEntry {
        cp1: 0x009C7,
        cp2: 0x009D7,
        nfc: 0x009CC,
    },
    CompositionEntry {
        cp1: 0x00B47,
        cp2: 0x00B3E,
        nfc: 0x00B4B,
    },
    CompositionEntry {
        cp1: 0x00B47,
        cp2: 0x00B56,
        nfc: 0x00B48,
    },
    CompositionEntry {
        cp1: 0x00B47,
        cp2: 0x00B57,
        nfc: 0x00B4C,
    },
    CompositionEntry {
        cp1: 0x00B92,
        cp2: 0x00BD7,
        nfc: 0x00B94,
    },
    CompositionEntry {
        cp1: 0x00BC6,
        cp2: 0x00BBE,
        nfc: 0x00BCA,
    },
    CompositionEntry {
        cp1: 0x00BC6,
        cp2: 0x00BD7,
        nfc: 0x00BCC,
    },
    CompositionEntry {
        cp1: 0x00BC7,
        cp2: 0x00BBE,
        nfc: 0x00BCB,
    },
    CompositionEntry {
        cp1: 0x00C46,
        cp2: 0x00C56,
        nfc: 0x00C48,
    },
    CompositionEntry {
        cp1: 0x00CBF,
        cp2: 0x00CD5,
        nfc: 0x00CC0,
    },
    CompositionEntry {
        cp1: 0x00CC6,
        cp2: 0x00CC2,
        nfc: 0x00CCA,
    },
    CompositionEntry {
        cp1: 0x00CC6,
        cp2: 0x00CD5,
        nfc: 0x00CC7,
    },
    CompositionEntry {
        cp1: 0x00CC6,
        cp2: 0x00CD6,
        nfc: 0x00CC8,
    },
    CompositionEntry {
        cp1: 0x00CCA,
        cp2: 0x00CD5,
        nfc: 0x00CCB,
    },
    CompositionEntry {
        cp1: 0x00D46,
        cp2: 0x00D3E,
        nfc: 0x00D4A,
    },
    CompositionEntry {
        cp1: 0x00D46,
        cp2: 0x00D57,
        nfc: 0x00D4C,
    },
    CompositionEntry {
        cp1: 0x00D47,
        cp2: 0x00D3E,
        nfc: 0x00D4B,
    },
    CompositionEntry {
        cp1: 0x00DD9,
        cp2: 0x00DCA,
        nfc: 0x00DDA,
    },
    CompositionEntry {
        cp1: 0x00DD9,
        cp2: 0x00DCF,
        nfc: 0x00DDC,
    },
    CompositionEntry {
        cp1: 0x00DD9,
        cp2: 0x00DDF,
        nfc: 0x00DDE,
    },
    CompositionEntry {
        cp1: 0x00DDC,
        cp2: 0x00DCA,
        nfc: 0x00DDD,
    },
    CompositionEntry {
        cp1: 0x01025,
        cp2: 0x0102E,
        nfc: 0x01026,
    },
    CompositionEntry {
        cp1: 0x01B05,
        cp2: 0x01B35,
        nfc: 0x01B06,
    },
    CompositionEntry {
        cp1: 0x01B07,
        cp2: 0x01B35,
        nfc: 0x01B08,
    },
    CompositionEntry {
        cp1: 0x01B09,
        cp2: 0x01B35,
        nfc: 0x01B0A,
    },
    CompositionEntry {
        cp1: 0x01B0B,
        cp2: 0x01B35,
        nfc: 0x01B0C,
    },
    CompositionEntry {
        cp1: 0x01B0D,
        cp2: 0x01B35,
        nfc: 0x01B0E,
    },
    CompositionEntry {
        cp1: 0x01B11,
        cp2: 0x01B35,
        nfc: 0x01B12,
    },
    CompositionEntry {
        cp1: 0x01B3A,
        cp2: 0x01B35,
        nfc: 0x01B3B,
    },
    CompositionEntry {
        cp1: 0x01B3C,
        cp2: 0x01B35,
        nfc: 0x01B3D,
    },
    CompositionEntry {
        cp1: 0x01B3E,
        cp2: 0x01B35,
        nfc: 0x01B40,
    },
    CompositionEntry {
        cp1: 0x01B3F,
        cp2: 0x01B35,
        nfc: 0x01B41,
    },
    CompositionEntry {
        cp1: 0x01B42,
        cp2: 0x01B35,
        nfc: 0x01B43,
    },
    CompositionEntry {
        cp1: 0x01E36,
        cp2: 0x00304,
        nfc: 0x01E38,
    },
    CompositionEntry {
        cp1: 0x01E37,
        cp2: 0x00304,
        nfc: 0x01E39,
    },
    CompositionEntry {
        cp1: 0x01E5A,
        cp2: 0x00304,
        nfc: 0x01E5C,
    },
    CompositionEntry {
        cp1: 0x01E5B,
        cp2: 0x00304,
        nfc: 0x01E5D,
    },
    CompositionEntry {
        cp1: 0x01E62,
        cp2: 0x00307,
        nfc: 0x01E68,
    },
    CompositionEntry {
        cp1: 0x01E63,
        cp2: 0x00307,
        nfc: 0x01E69,
    },
    CompositionEntry {
        cp1: 0x01EA0,
        cp2: 0x00302,
        nfc: 0x01EAC,
    },
    CompositionEntry {
        cp1: 0x01EA0,
        cp2: 0x00306,
        nfc: 0x01EB6,
    },
    CompositionEntry {
        cp1: 0x01EA1,
        cp2: 0x00302,
        nfc: 0x01EAD,
    },
    CompositionEntry {
        cp1: 0x01EA1,
        cp2: 0x00306,
        nfc: 0x01EB7,
    },
    CompositionEntry {
        cp1: 0x01EB8,
        cp2: 0x00302,
        nfc: 0x01EC6,
    },
    CompositionEntry {
        cp1: 0x01EB9,
        cp2: 0x00302,
        nfc: 0x01EC7,
    },
    CompositionEntry {
        cp1: 0x01ECC,
        cp2: 0x00302,
        nfc: 0x01ED8,
    },
    CompositionEntry {
        cp1: 0x01ECD,
        cp2: 0x00302,
        nfc: 0x01ED9,
    },
    CompositionEntry {
        cp1: 0x01F00,
        cp2: 0x00300,
        nfc: 0x01F02,
    },
    CompositionEntry {
        cp1: 0x01F00,
        cp2: 0x00301,
        nfc: 0x01F04,
    },
    CompositionEntry {
        cp1: 0x01F00,
        cp2: 0x00342,
        nfc: 0x01F06,
    },
    CompositionEntry {
        cp1: 0x01F00,
        cp2: 0x00345,
        nfc: 0x01F80,
    },
    CompositionEntry {
        cp1: 0x01F01,
        cp2: 0x00300,
        nfc: 0x01F03,
    },
    CompositionEntry {
        cp1: 0x01F01,
        cp2: 0x00301,
        nfc: 0x01F05,
    },
    CompositionEntry {
        cp1: 0x01F01,
        cp2: 0x00342,
        nfc: 0x01F07,
    },
    CompositionEntry {
        cp1: 0x01F01,
        cp2: 0x00345,
        nfc: 0x01F81,
    },
    CompositionEntry {
        cp1: 0x01F02,
        cp2: 0x00345,
        nfc: 0x01F82,
    },
    CompositionEntry {
        cp1: 0x01F03,
        cp2: 0x00345,
        nfc: 0x01F83,
    },
    CompositionEntry {
        cp1: 0x01F04,
        cp2: 0x00345,
        nfc: 0x01F84,
    },
    CompositionEntry {
        cp1: 0x01F05,
        cp2: 0x00345,
        nfc: 0x01F85,
    },
    CompositionEntry {
        cp1: 0x01F06,
        cp2: 0x00345,
        nfc: 0x01F86,
    },
    CompositionEntry {
        cp1: 0x01F07,
        cp2: 0x00345,
        nfc: 0x01F87,
    },
    CompositionEntry {
        cp1: 0x01F08,
        cp2: 0x00300,
        nfc: 0x01F0A,
    },
    CompositionEntry {
        cp1: 0x01F08,
        cp2: 0x00301,
        nfc: 0x01F0C,
    },
    CompositionEntry {
        cp1: 0x01F08,
        cp2: 0x00342,
        nfc: 0x01F0E,
    },
    CompositionEntry {
        cp1: 0x01F08,
        cp2: 0x00345,
        nfc: 0x01F88,
    },
    CompositionEntry {
        cp1: 0x01F09,
        cp2: 0x00300,
        nfc: 0x01F0B,
    },
    CompositionEntry {
        cp1: 0x01F09,
        cp2: 0x00301,
        nfc: 0x01F0D,
    },
    CompositionEntry {
        cp1: 0x01F09,
        cp2: 0x00342,
        nfc: 0x01F0F,
    },
    CompositionEntry {
        cp1: 0x01F09,
        cp2: 0x00345,
        nfc: 0x01F89,
    },
    CompositionEntry {
        cp1: 0x01F0A,
        cp2: 0x00345,
        nfc: 0x01F8A,
    },
    CompositionEntry {
        cp1: 0x01F0B,
        cp2: 0x00345,
        nfc: 0x01F8B,
    },
    CompositionEntry {
        cp1: 0x01F0C,
        cp2: 0x00345,
        nfc: 0x01F8C,
    },
    CompositionEntry {
        cp1: 0x01F0D,
        cp2: 0x00345,
        nfc: 0x01F8D,
    },
    CompositionEntry {
        cp1: 0x01F0E,
        cp2: 0x00345,
        nfc: 0x01F8E,
    },
    CompositionEntry {
        cp1: 0x01F0F,
        cp2: 0x00345,
        nfc: 0x01F8F,
    },
    CompositionEntry {
        cp1: 0x01F10,
        cp2: 0x00300,
        nfc: 0x01F12,
    },
    CompositionEntry {
        cp1: 0x01F10,
        cp2: 0x00301,
        nfc: 0x01F14,
    },
    CompositionEntry {
        cp1: 0x01F11,
        cp2: 0x00300,
        nfc: 0x01F13,
    },
    CompositionEntry {
        cp1: 0x01F11,
        cp2: 0x00301,
        nfc: 0x01F15,
    },
    CompositionEntry {
        cp1: 0x01F18,
        cp2: 0x00300,
        nfc: 0x01F1A,
    },
    CompositionEntry {
        cp1: 0x01F18,
        cp2: 0x00301,
        nfc: 0x01F1C,
    },
    CompositionEntry {
        cp1: 0x01F19,
        cp2: 0x00300,
        nfc: 0x01F1B,
    },
    CompositionEntry {
        cp1: 0x01F19,
        cp2: 0x00301,
        nfc: 0x01F1D,
    },
    CompositionEntry {
        cp1: 0x01F20,
        cp2: 0x00300,
        nfc: 0x01F22,
    },
    CompositionEntry {
        cp1: 0x01F20,
        cp2: 0x00301,
        nfc: 0x01F24,
    },
    CompositionEntry {
        cp1: 0x01F20,
        cp2: 0x00342,
        nfc: 0x01F26,
    },
    CompositionEntry {
        cp1: 0x01F20,
        cp2: 0x00345,
        nfc: 0x01F90,
    },
    CompositionEntry {
        cp1: 0x01F21,
        cp2: 0x00300,
        nfc: 0x01F23,
    },
    CompositionEntry {
        cp1: 0x01F21,
        cp2: 0x00301,
        nfc: 0x01F25,
    },
    CompositionEntry {
        cp1: 0x01F21,
        cp2: 0x00342,
        nfc: 0x01F27,
    },
    CompositionEntry {
        cp1: 0x01F21,
        cp2: 0x00345,
        nfc: 0x01F91,
    },
    CompositionEntry {
        cp1: 0x01F22,
        cp2: 0x00345,
        nfc: 0x01F92,
    },
    CompositionEntry {
        cp1: 0x01F23,
        cp2: 0x00345,
        nfc: 0x01F93,
    },
    CompositionEntry {
        cp1: 0x01F24,
        cp2: 0x00345,
        nfc: 0x01F94,
    },
    CompositionEntry {
        cp1: 0x01F25,
        cp2: 0x00345,
        nfc: 0x01F95,
    },
    CompositionEntry {
        cp1: 0x01F26,
        cp2: 0x00345,
        nfc: 0x01F96,
    },
    CompositionEntry {
        cp1: 0x01F27,
        cp2: 0x00345,
        nfc: 0x01F97,
    },
    CompositionEntry {
        cp1: 0x01F28,
        cp2: 0x00300,
        nfc: 0x01F2A,
    },
    CompositionEntry {
        cp1: 0x01F28,
        cp2: 0x00301,
        nfc: 0x01F2C,
    },
    CompositionEntry {
        cp1: 0x01F28,
        cp2: 0x00342,
        nfc: 0x01F2E,
    },
    CompositionEntry {
        cp1: 0x01F28,
        cp2: 0x00345,
        nfc: 0x01F98,
    },
    CompositionEntry {
        cp1: 0x01F29,
        cp2: 0x00300,
        nfc: 0x01F2B,
    },
    CompositionEntry {
        cp1: 0x01F29,
        cp2: 0x00301,
        nfc: 0x01F2D,
    },
    CompositionEntry {
        cp1: 0x01F29,
        cp2: 0x00342,
        nfc: 0x01F2F,
    },
    CompositionEntry {
        cp1: 0x01F29,
        cp2: 0x00345,
        nfc: 0x01F99,
    },
    CompositionEntry {
        cp1: 0x01F2A,
        cp2: 0x00345,
        nfc: 0x01F9A,
    },
    CompositionEntry {
        cp1: 0x01F2B,
        cp2: 0x00345,
        nfc: 0x01F9B,
    },
    CompositionEntry {
        cp1: 0x01F2C,
        cp2: 0x00345,
        nfc: 0x01F9C,
    },
    CompositionEntry {
        cp1: 0x01F2D,
        cp2: 0x00345,
        nfc: 0x01F9D,
    },
    CompositionEntry {
        cp1: 0x01F2E,
        cp2: 0x00345,
        nfc: 0x01F9E,
    },
    CompositionEntry {
        cp1: 0x01F2F,
        cp2: 0x00345,
        nfc: 0x01F9F,
    },
    CompositionEntry {
        cp1: 0x01F30,
        cp2: 0x00300,
        nfc: 0x01F32,
    },
    CompositionEntry {
        cp1: 0x01F30,
        cp2: 0x00301,
        nfc: 0x01F34,
    },
    CompositionEntry {
        cp1: 0x01F30,
        cp2: 0x00342,
        nfc: 0x01F36,
    },
    CompositionEntry {
        cp1: 0x01F31,
        cp2: 0x00300,
        nfc: 0x01F33,
    },
    CompositionEntry {
        cp1: 0x01F31,
        cp2: 0x00301,
        nfc: 0x01F35,
    },
    CompositionEntry {
        cp1: 0x01F31,
        cp2: 0x00342,
        nfc: 0x01F37,
    },
    CompositionEntry {
        cp1: 0x01F38,
        cp2: 0x00300,
        nfc: 0x01F3A,
    },
    CompositionEntry {
        cp1: 0x01F38,
        cp2: 0x00301,
        nfc: 0x01F3C,
    },
    CompositionEntry {
        cp1: 0x01F38,
        cp2: 0x00342,
        nfc: 0x01F3E,
    },
    CompositionEntry {
        cp1: 0x01F39,
        cp2: 0x00300,
        nfc: 0x01F3B,
    },
    CompositionEntry {
        cp1: 0x01F39,
        cp2: 0x00301,
        nfc: 0x01F3D,
    },
    CompositionEntry {
        cp1: 0x01F39,
        cp2: 0x00342,
        nfc: 0x01F3F,
    },
    CompositionEntry {
        cp1: 0x01F40,
        cp2: 0x00300,
        nfc: 0x01F42,
    },
    CompositionEntry {
        cp1: 0x01F40,
        cp2: 0x00301,
        nfc: 0x01F44,
    },
    CompositionEntry {
        cp1: 0x01F41,
        cp2: 0x00300,
        nfc: 0x01F43,
    },
    CompositionEntry {
        cp1: 0x01F41,
        cp2: 0x00301,
        nfc: 0x01F45,
    },
    CompositionEntry {
        cp1: 0x01F48,
        cp2: 0x00300,
        nfc: 0x01F4A,
    },
    CompositionEntry {
        cp1: 0x01F48,
        cp2: 0x00301,
        nfc: 0x01F4C,
    },
    CompositionEntry {
        cp1: 0x01F49,
        cp2: 0x00300,
        nfc: 0x01F4B,
    },
    CompositionEntry {
        cp1: 0x01F49,
        cp2: 0x00301,
        nfc: 0x01F4D,
    },
    CompositionEntry {
        cp1: 0x01F50,
        cp2: 0x00300,
        nfc: 0x01F52,
    },
    CompositionEntry {
        cp1: 0x01F50,
        cp2: 0x00301,
        nfc: 0x01F54,
    },
    CompositionEntry {
        cp1: 0x01F50,
        cp2: 0x00342,
        nfc: 0x01F56,
    },
    CompositionEntry {
        cp1: 0x01F51,
        cp2: 0x00300,
        nfc: 0x01F53,
    },
    CompositionEntry {
        cp1: 0x01F51,
        cp2: 0x00301,
        nfc: 0x01F55,
    },
    CompositionEntry {
        cp1: 0x01F51,
        cp2: 0x00342,
        nfc: 0x01F57,
    },
    CompositionEntry {
        cp1: 0x01F59,
        cp2: 0x00300,
        nfc: 0x01F5B,
    },
    CompositionEntry {
        cp1: 0x01F59,
        cp2: 0x00301,
        nfc: 0x01F5D,
    },
    CompositionEntry {
        cp1: 0x01F59,
        cp2: 0x00342,
        nfc: 0x01F5F,
    },
    CompositionEntry {
        cp1: 0x01F60,
        cp2: 0x00300,
        nfc: 0x01F62,
    },
    CompositionEntry {
        cp1: 0x01F60,
        cp2: 0x00301,
        nfc: 0x01F64,
    },
    CompositionEntry {
        cp1: 0x01F60,
        cp2: 0x00342,
        nfc: 0x01F66,
    },
    CompositionEntry {
        cp1: 0x01F60,
        cp2: 0x00345,
        nfc: 0x01FA0,
    },
    CompositionEntry {
        cp1: 0x01F61,
        cp2: 0x00300,
        nfc: 0x01F63,
    },
    CompositionEntry {
        cp1: 0x01F61,
        cp2: 0x00301,
        nfc: 0x01F65,
    },
    CompositionEntry {
        cp1: 0x01F61,
        cp2: 0x00342,
        nfc: 0x01F67,
    },
    CompositionEntry {
        cp1: 0x01F61,
        cp2: 0x00345,
        nfc: 0x01FA1,
    },
    CompositionEntry {
        cp1: 0x01F62,
        cp2: 0x00345,
        nfc: 0x01FA2,
    },
    CompositionEntry {
        cp1: 0x01F63,
        cp2: 0x00345,
        nfc: 0x01FA3,
    },
    CompositionEntry {
        cp1: 0x01F64,
        cp2: 0x00345,
        nfc: 0x01FA4,
    },
    CompositionEntry {
        cp1: 0x01F65,
        cp2: 0x00345,
        nfc: 0x01FA5,
    },
    CompositionEntry {
        cp1: 0x01F66,
        cp2: 0x00345,
        nfc: 0x01FA6,
    },
    CompositionEntry {
        cp1: 0x01F67,
        cp2: 0x00345,
        nfc: 0x01FA7,
    },
    CompositionEntry {
        cp1: 0x01F68,
        cp2: 0x00300,
        nfc: 0x01F6A,
    },
    CompositionEntry {
        cp1: 0x01F68,
        cp2: 0x00301,
        nfc: 0x01F6C,
    },
    CompositionEntry {
        cp1: 0x01F68,
        cp2: 0x00342,
        nfc: 0x01F6E,
    },
    CompositionEntry {
        cp1: 0x01F68,
        cp2: 0x00345,
        nfc: 0x01FA8,
    },
    CompositionEntry {
        cp1: 0x01F69,
        cp2: 0x00300,
        nfc: 0x01F6B,
    },
    CompositionEntry {
        cp1: 0x01F69,
        cp2: 0x00301,
        nfc: 0x01F6D,
    },
    CompositionEntry {
        cp1: 0x01F69,
        cp2: 0x00342,
        nfc: 0x01F6F,
    },
    CompositionEntry {
        cp1: 0x01F69,
        cp2: 0x00345,
        nfc: 0x01FA9,
    },
    CompositionEntry {
        cp1: 0x01F6A,
        cp2: 0x00345,
        nfc: 0x01FAA,
    },
    CompositionEntry {
        cp1: 0x01F6B,
        cp2: 0x00345,
        nfc: 0x01FAB,
    },
    CompositionEntry {
        cp1: 0x01F6C,
        cp2: 0x00345,
        nfc: 0x01FAC,
    },
    CompositionEntry {
        cp1: 0x01F6D,
        cp2: 0x00345,
        nfc: 0x01FAD,
    },
    CompositionEntry {
        cp1: 0x01F6E,
        cp2: 0x00345,
        nfc: 0x01FAE,
    },
    CompositionEntry {
        cp1: 0x01F6F,
        cp2: 0x00345,
        nfc: 0x01FAF,
    },
    CompositionEntry {
        cp1: 0x01F70,
        cp2: 0x00345,
        nfc: 0x01FB2,
    },
    CompositionEntry {
        cp1: 0x01F74,
        cp2: 0x00345,
        nfc: 0x01FC2,
    },
    CompositionEntry {
        cp1: 0x01F7C,
        cp2: 0x00345,
        nfc: 0x01FF2,
    },
    CompositionEntry {
        cp1: 0x01FB6,
        cp2: 0x00345,
        nfc: 0x01FB7,
    },
    CompositionEntry {
        cp1: 0x01FBF,
        cp2: 0x00300,
        nfc: 0x01FCD,
    },
    CompositionEntry {
        cp1: 0x01FBF,
        cp2: 0x00301,
        nfc: 0x01FCE,
    },
    CompositionEntry {
        cp1: 0x01FBF,
        cp2: 0x00342,
        nfc: 0x01FCF,
    },
    CompositionEntry {
        cp1: 0x01FC6,
        cp2: 0x00345,
        nfc: 0x01FC7,
    },
    CompositionEntry {
        cp1: 0x01FF6,
        cp2: 0x00345,
        nfc: 0x01FF7,
    },
    CompositionEntry {
        cp1: 0x01FFE,
        cp2: 0x00300,
        nfc: 0x01FDD,
    },
    CompositionEntry {
        cp1: 0x01FFE,
        cp2: 0x00301,
        nfc: 0x01FDE,
    },
    CompositionEntry {
        cp1: 0x01FFE,
        cp2: 0x00342,
        nfc: 0x01FDF,
    },
    CompositionEntry {
        cp1: 0x02190,
        cp2: 0x00338,
        nfc: 0x0219A,
    },
    CompositionEntry {
        cp1: 0x02192,
        cp2: 0x00338,
        nfc: 0x0219B,
    },
    CompositionEntry {
        cp1: 0x02194,
        cp2: 0x00338,
        nfc: 0x021AE,
    },
    CompositionEntry {
        cp1: 0x021D0,
        cp2: 0x00338,
        nfc: 0x021CD,
    },
    CompositionEntry {
        cp1: 0x021D2,
        cp2: 0x00338,
        nfc: 0x021CF,
    },
    CompositionEntry {
        cp1: 0x021D4,
        cp2: 0x00338,
        nfc: 0x021CE,
    },
    CompositionEntry {
        cp1: 0x02203,
        cp2: 0x00338,
        nfc: 0x02204,
    },
    CompositionEntry {
        cp1: 0x02208,
        cp2: 0x00338,
        nfc: 0x02209,
    },
    CompositionEntry {
        cp1: 0x0220B,
        cp2: 0x00338,
        nfc: 0x0220C,
    },
    CompositionEntry {
        cp1: 0x02223,
        cp2: 0x00338,
        nfc: 0x02224,
    },
    CompositionEntry {
        cp1: 0x02225,
        cp2: 0x00338,
        nfc: 0x02226,
    },
    CompositionEntry {
        cp1: 0x0223C,
        cp2: 0x00338,
        nfc: 0x02241,
    },
    CompositionEntry {
        cp1: 0x02243,
        cp2: 0x00338,
        nfc: 0x02244,
    },
    CompositionEntry {
        cp1: 0x02245,
        cp2: 0x00338,
        nfc: 0x02247,
    },
    CompositionEntry {
        cp1: 0x02248,
        cp2: 0x00338,
        nfc: 0x02249,
    },
    CompositionEntry {
        cp1: 0x0224D,
        cp2: 0x00338,
        nfc: 0x0226D,
    },
    CompositionEntry {
        cp1: 0x02261,
        cp2: 0x00338,
        nfc: 0x02262,
    },
    CompositionEntry {
        cp1: 0x02264,
        cp2: 0x00338,
        nfc: 0x02270,
    },
    CompositionEntry {
        cp1: 0x02265,
        cp2: 0x00338,
        nfc: 0x02271,
    },
    CompositionEntry {
        cp1: 0x02272,
        cp2: 0x00338,
        nfc: 0x02274,
    },
    CompositionEntry {
        cp1: 0x02273,
        cp2: 0x00338,
        nfc: 0x02275,
    },
    CompositionEntry {
        cp1: 0x02276,
        cp2: 0x00338,
        nfc: 0x02278,
    },
    CompositionEntry {
        cp1: 0x02277,
        cp2: 0x00338,
        nfc: 0x02279,
    },
    CompositionEntry {
        cp1: 0x0227A,
        cp2: 0x00338,
        nfc: 0x02280,
    },
    CompositionEntry {
        cp1: 0x0227B,
        cp2: 0x00338,
        nfc: 0x02281,
    },
    CompositionEntry {
        cp1: 0x0227C,
        cp2: 0x00338,
        nfc: 0x022E0,
    },
    CompositionEntry {
        cp1: 0x0227D,
        cp2: 0x00338,
        nfc: 0x022E1,
    },
    CompositionEntry {
        cp1: 0x02282,
        cp2: 0x00338,
        nfc: 0x02284,
    },
    CompositionEntry {
        cp1: 0x02283,
        cp2: 0x00338,
        nfc: 0x02285,
    },
    CompositionEntry {
        cp1: 0x02286,
        cp2: 0x00338,
        nfc: 0x02288,
    },
    CompositionEntry {
        cp1: 0x02287,
        cp2: 0x00338,
        nfc: 0x02289,
    },
    CompositionEntry {
        cp1: 0x02291,
        cp2: 0x00338,
        nfc: 0x022E2,
    },
    CompositionEntry {
        cp1: 0x02292,
        cp2: 0x00338,
        nfc: 0x022E3,
    },
    CompositionEntry {
        cp1: 0x022A2,
        cp2: 0x00338,
        nfc: 0x022AC,
    },
    CompositionEntry {
        cp1: 0x022A8,
        cp2: 0x00338,
        nfc: 0x022AD,
    },
    CompositionEntry {
        cp1: 0x022A9,
        cp2: 0x00338,
        nfc: 0x022AE,
    },
    CompositionEntry {
        cp1: 0x022AB,
        cp2: 0x00338,
        nfc: 0x022AF,
    },
    CompositionEntry {
        cp1: 0x022B2,
        cp2: 0x00338,
        nfc: 0x022EA,
    },
    CompositionEntry {
        cp1: 0x022B3,
        cp2: 0x00338,
        nfc: 0x022EB,
    },
    CompositionEntry {
        cp1: 0x022B4,
        cp2: 0x00338,
        nfc: 0x022EC,
    },
    CompositionEntry {
        cp1: 0x022B5,
        cp2: 0x00338,
        nfc: 0x022ED,
    },
    CompositionEntry {
        cp1: 0x03046,
        cp2: 0x03099,
        nfc: 0x03094,
    },
    CompositionEntry {
        cp1: 0x0304B,
        cp2: 0x03099,
        nfc: 0x0304C,
    },
    CompositionEntry {
        cp1: 0x0304D,
        cp2: 0x03099,
        nfc: 0x0304E,
    },
    CompositionEntry {
        cp1: 0x0304F,
        cp2: 0x03099,
        nfc: 0x03050,
    },
    CompositionEntry {
        cp1: 0x03051,
        cp2: 0x03099,
        nfc: 0x03052,
    },
    CompositionEntry {
        cp1: 0x03053,
        cp2: 0x03099,
        nfc: 0x03054,
    },
    CompositionEntry {
        cp1: 0x03055,
        cp2: 0x03099,
        nfc: 0x03056,
    },
    CompositionEntry {
        cp1: 0x03057,
        cp2: 0x03099,
        nfc: 0x03058,
    },
    CompositionEntry {
        cp1: 0x03059,
        cp2: 0x03099,
        nfc: 0x0305A,
    },
    CompositionEntry {
        cp1: 0x0305B,
        cp2: 0x03099,
        nfc: 0x0305C,
    },
    CompositionEntry {
        cp1: 0x0305D,
        cp2: 0x03099,
        nfc: 0x0305E,
    },
    CompositionEntry {
        cp1: 0x0305F,
        cp2: 0x03099,
        nfc: 0x03060,
    },
    CompositionEntry {
        cp1: 0x03061,
        cp2: 0x03099,
        nfc: 0x03062,
    },
    CompositionEntry {
        cp1: 0x03064,
        cp2: 0x03099,
        nfc: 0x03065,
    },
    CompositionEntry {
        cp1: 0x03066,
        cp2: 0x03099,
        nfc: 0x03067,
    },
    CompositionEntry {
        cp1: 0x03068,
        cp2: 0x03099,
        nfc: 0x03069,
    },
    CompositionEntry {
        cp1: 0x0306F,
        cp2: 0x03099,
        nfc: 0x03070,
    },
    CompositionEntry {
        cp1: 0x0306F,
        cp2: 0x0309A,
        nfc: 0x03071,
    },
    CompositionEntry {
        cp1: 0x03072,
        cp2: 0x03099,
        nfc: 0x03073,
    },
    CompositionEntry {
        cp1: 0x03072,
        cp2: 0x0309A,
        nfc: 0x03074,
    },
    CompositionEntry {
        cp1: 0x03075,
        cp2: 0x03099,
        nfc: 0x03076,
    },
    CompositionEntry {
        cp1: 0x03075,
        cp2: 0x0309A,
        nfc: 0x03077,
    },
    CompositionEntry {
        cp1: 0x03078,
        cp2: 0x03099,
        nfc: 0x03079,
    },
    CompositionEntry {
        cp1: 0x03078,
        cp2: 0x0309A,
        nfc: 0x0307A,
    },
    CompositionEntry {
        cp1: 0x0307B,
        cp2: 0x03099,
        nfc: 0x0307C,
    },
    CompositionEntry {
        cp1: 0x0307B,
        cp2: 0x0309A,
        nfc: 0x0307D,
    },
    CompositionEntry {
        cp1: 0x0309D,
        cp2: 0x03099,
        nfc: 0x0309E,
    },
    CompositionEntry {
        cp1: 0x030A6,
        cp2: 0x03099,
        nfc: 0x030F4,
    },
    CompositionEntry {
        cp1: 0x030AB,
        cp2: 0x03099,
        nfc: 0x030AC,
    },
    CompositionEntry {
        cp1: 0x030AD,
        cp2: 0x03099,
        nfc: 0x030AE,
    },
    CompositionEntry {
        cp1: 0x030AF,
        cp2: 0x03099,
        nfc: 0x030B0,
    },
    CompositionEntry {
        cp1: 0x030B1,
        cp2: 0x03099,
        nfc: 0x030B2,
    },
    CompositionEntry {
        cp1: 0x030B3,
        cp2: 0x03099,
        nfc: 0x030B4,
    },
    CompositionEntry {
        cp1: 0x030B5,
        cp2: 0x03099,
        nfc: 0x030B6,
    },
    CompositionEntry {
        cp1: 0x030B7,
        cp2: 0x03099,
        nfc: 0x030B8,
    },
    CompositionEntry {
        cp1: 0x030B9,
        cp2: 0x03099,
        nfc: 0x030BA,
    },
    CompositionEntry {
        cp1: 0x030BB,
        cp2: 0x03099,
        nfc: 0x030BC,
    },
    CompositionEntry {
        cp1: 0x030BD,
        cp2: 0x03099,
        nfc: 0x030BE,
    },
    CompositionEntry {
        cp1: 0x030BF,
        cp2: 0x03099,
        nfc: 0x030C0,
    },
    CompositionEntry {
        cp1: 0x030C1,
        cp2: 0x03099,
        nfc: 0x030C2,
    },
    CompositionEntry {
        cp1: 0x030C4,
        cp2: 0x03099,
        nfc: 0x030C5,
    },
    CompositionEntry {
        cp1: 0x030C6,
        cp2: 0x03099,
        nfc: 0x030C7,
    },
    CompositionEntry {
        cp1: 0x030C8,
        cp2: 0x03099,
        nfc: 0x030C9,
    },
    CompositionEntry {
        cp1: 0x030CF,
        cp2: 0x03099,
        nfc: 0x030D0,
    },
    CompositionEntry {
        cp1: 0x030CF,
        cp2: 0x0309A,
        nfc: 0x030D1,
    },
    CompositionEntry {
        cp1: 0x030D2,
        cp2: 0x03099,
        nfc: 0x030D3,
    },
    CompositionEntry {
        cp1: 0x030D2,
        cp2: 0x0309A,
        nfc: 0x030D4,
    },
    CompositionEntry {
        cp1: 0x030D5,
        cp2: 0x03099,
        nfc: 0x030D6,
    },
    CompositionEntry {
        cp1: 0x030D5,
        cp2: 0x0309A,
        nfc: 0x030D7,
    },
    CompositionEntry {
        cp1: 0x030D8,
        cp2: 0x03099,
        nfc: 0x030D9,
    },
    CompositionEntry {
        cp1: 0x030D8,
        cp2: 0x0309A,
        nfc: 0x030DA,
    },
    CompositionEntry {
        cp1: 0x030DB,
        cp2: 0x03099,
        nfc: 0x030DC,
    },
    CompositionEntry {
        cp1: 0x030DB,
        cp2: 0x0309A,
        nfc: 0x030DD,
    },
    CompositionEntry {
        cp1: 0x030EF,
        cp2: 0x03099,
        nfc: 0x030F7,
    },
    CompositionEntry {
        cp1: 0x030F0,
        cp2: 0x03099,
        nfc: 0x030F8,
    },
    CompositionEntry {
        cp1: 0x030F1,
        cp2: 0x03099,
        nfc: 0x030F9,
    },
    CompositionEntry {
        cp1: 0x030F2,
        cp2: 0x03099,
        nfc: 0x030FA,
    },
    CompositionEntry {
        cp1: 0x030FD,
        cp2: 0x03099,
        nfc: 0x030FE,
    },
    CompositionEntry {
        cp1: 0x105D2,
        cp2: 0x0307,
        nfc: 0x105C9,
    },
    CompositionEntry {
        cp1: 0x105DA,
        cp2: 0x0307,
        nfc: 0x105E4,
    },
    CompositionEntry {
        cp1: 0x11099,
        cp2: 0x110BA,
        nfc: 0x1109A,
    },
    CompositionEntry {
        cp1: 0x1109B,
        cp2: 0x110BA,
        nfc: 0x1109C,
    },
    CompositionEntry {
        cp1: 0x110A5,
        cp2: 0x110BA,
        nfc: 0x110AB,
    },
    CompositionEntry {
        cp1: 0x11131,
        cp2: 0x11127,
        nfc: 0x1112E,
    },
    CompositionEntry {
        cp1: 0x11132,
        cp2: 0x11127,
        nfc: 0x1112F,
    },
    CompositionEntry {
        cp1: 0x11347,
        cp2: 0x1133E,
        nfc: 0x1134B,
    },
    CompositionEntry {
        cp1: 0x11347,
        cp2: 0x11357,
        nfc: 0x1134C,
    },
    CompositionEntry {
        cp1: 0x11382,
        cp2: 0x113C9,
        nfc: 0x11383,
    },
    CompositionEntry {
        cp1: 0x11384,
        cp2: 0x113BB,
        nfc: 0x11385,
    },
    CompositionEntry {
        cp1: 0x1138B,
        cp2: 0x113C2,
        nfc: 0x1138E,
    },
    CompositionEntry {
        cp1: 0x11390,
        cp2: 0x113C9,
        nfc: 0x11391,
    },
    CompositionEntry {
        cp1: 0x113C2,
        cp2: 0x113B8,
        nfc: 0x113C7,
    },
    CompositionEntry {
        cp1: 0x113C2,
        cp2: 0x113C2,
        nfc: 0x113C5,
    },
    CompositionEntry {
        cp1: 0x113C2,
        cp2: 0x113C9,
        nfc: 0x113C8,
    },
    CompositionEntry {
        cp1: 0x114B9,
        cp2: 0x114B0,
        nfc: 0x114BC,
    },
    CompositionEntry {
        cp1: 0x114B9,
        cp2: 0x114BA,
        nfc: 0x114BB,
    },
    CompositionEntry {
        cp1: 0x114B9,
        cp2: 0x114BD,
        nfc: 0x114BE,
    },
    CompositionEntry {
        cp1: 0x115B8,
        cp2: 0x115AF,
        nfc: 0x115BA,
    },
    CompositionEntry {
        cp1: 0x115B9,
        cp2: 0x115AF,
        nfc: 0x115BB,
    },
    CompositionEntry {
        cp1: 0x11935,
        cp2: 0x11930,
        nfc: 0x11938,
    },
    CompositionEntry {
        cp1: 0x1611E,
        cp2: 0x1611E,
        nfc: 0x16121,
    },
    CompositionEntry {
        cp1: 0x1611E,
        cp2: 0x1611F,
        nfc: 0x16123,
    },
    CompositionEntry {
        cp1: 0x1611E,
        cp2: 0x16120,
        nfc: 0x16125,
    },
    CompositionEntry {
        cp1: 0x1611E,
        cp2: 0x16129,
        nfc: 0x16122,
    },
    CompositionEntry {
        cp1: 0x16121,
        cp2: 0x1611F,
        nfc: 0x16126,
    },
    CompositionEntry {
        cp1: 0x16121,
        cp2: 0x16120,
        nfc: 0x16128,
    },
    CompositionEntry {
        cp1: 0x16122,
        cp2: 0x1611F,
        nfc: 0x16127,
    },
    CompositionEntry {
        cp1: 0x16129,
        cp2: 0x1611F,
        nfc: 0x16124,
    },
    CompositionEntry {
        cp1: 0x16D63,
        cp2: 0x16D67,
        nfc: 0x16D69,
    },
    CompositionEntry {
        cp1: 0x16D67,
        cp2: 0x16D67,
        nfc: 0x16D68,
    },
    CompositionEntry {
        cp1: 0x16D69,
        cp2: 0x16D67,
        nfc: 0x16D6A,
    },
];

const DECOMPOSABLE_BLOCKS: [u8; 0x1E9 + 1] = [
    0, 0, 0, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 0, 1, 0, 0, 0, 1, 1, 1, 1, 1, 1, 1, 0, 0,
    1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 1, 0, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1,
    1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 1, 0,
    0, 1, 1, 1, 0, 0, 0, 0, 0, 0, 1, 0, 0, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 0, 1, 1, 0, 1,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    1, 1, 1, 0, 1, 1, 1, 0, 1, 1,
];

const CCC_VAL: [[u8; 16]; 196] = [
    [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
    [
        230, 230, 230, 230, 230, 230, 230, 230, 230, 230, 230, 230, 230, 230, 230, 230,
    ],
    [
        230, 230, 230, 230, 230, 232, 220, 220, 220, 220, 232, 216, 220, 220, 220, 220,
    ],
    [
        220, 202, 202, 220, 220, 220, 220, 202, 202, 220, 220, 220, 220, 220, 220, 220,
    ],
    [
        220, 220, 220, 220, 1, 1, 1, 1, 1, 220, 220, 220, 220, 230, 230, 230,
    ],
    [
        230, 230, 230, 230, 230, 240, 230, 220, 220, 220, 230, 230, 230, 220, 220, 0,
    ],
    [
        230, 230, 230, 220, 220, 220, 220, 230, 232, 220, 220, 230, 233, 234, 234, 233,
    ],
    [
        234, 234, 233, 230, 230, 230, 230, 230, 230, 230, 230, 230, 230, 230, 230, 230,
    ],
    [0, 0, 0, 230, 230, 230, 230, 230, 0, 0, 0, 0, 0, 0, 0, 0],
    [
        0, 220, 230, 230, 230, 230, 220, 230, 230, 230, 222, 220, 230, 230, 230, 230,
    ],
    [
        230, 230, 220, 220, 220, 220, 220, 220, 230, 230, 220, 230, 230, 222, 228, 230,
    ],
    [
        10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 19, 20, 21, 22, 0, 23,
    ],
    [0, 24, 25, 0, 230, 220, 0, 18, 10, 21, 0, 0, 0, 0, 0, 0],
    [
        230, 230, 230, 230, 230, 230, 230, 230, 30, 31, 32, 0, 0, 0, 0, 0,
    ],
    [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 27, 28, 29, 30, 31],
    [
        32, 33, 34, 230, 230, 220, 220, 230, 230, 230, 230, 230, 220, 230, 230, 220,
    ],
    [35, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
    [
        0, 0, 0, 0, 0, 0, 230, 230, 230, 230, 230, 230, 230, 0, 0, 230,
    ],
    [
        230, 230, 230, 220, 230, 0, 0, 230, 230, 0, 220, 230, 230, 220, 0, 0,
    ],
    [0, 36, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
    [
        230, 220, 230, 230, 220, 230, 230, 220, 220, 220, 230, 220, 220, 230, 220, 230,
    ],
    [
        230, 230, 220, 230, 220, 230, 220, 230, 220, 230, 230, 0, 0, 0, 0, 0,
    ],
    [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 230, 230, 230, 230, 230],
    [230, 230, 220, 230, 0, 0, 0, 0, 0, 0, 0, 0, 0, 220, 0, 0],
    [
        0, 0, 0, 0, 0, 0, 230, 230, 230, 230, 0, 230, 230, 230, 230, 230,
    ],
    [
        230, 230, 230, 230, 0, 230, 230, 230, 0, 230, 230, 230, 230, 230, 0, 0,
    ],
    [0, 0, 0, 0, 0, 0, 0, 0, 0, 220, 220, 220, 0, 0, 0, 0],
    [
        0, 0, 0, 0, 0, 0, 0, 230, 230, 220, 220, 220, 230, 230, 230, 230,
    ],
    [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 230, 230, 230, 230, 230, 220],
    [
        220, 220, 220, 220, 230, 230, 230, 230, 230, 230, 230, 230, 230, 230, 230, 230,
    ],
    [
        230, 230, 0, 220, 230, 230, 220, 230, 230, 220, 230, 230, 230, 220, 220, 220,
    ],
    [
        27, 28, 29, 230, 230, 230, 220, 230, 230, 220, 220, 230, 230, 230, 230, 230,
    ],
    [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 7, 0, 0, 0],
    [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 9, 0, 0],
    [0, 230, 220, 230, 230, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
    [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 7, 0, 0, 0],
    [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 9, 0, 0],
    [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 230, 0],
    [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 7, 0, 0, 0],
    [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 9, 0, 0],
    [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 7, 0, 0, 0],
    [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 9, 0, 0],
    [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 7, 0, 0, 0],
    [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 9, 0, 0],
    [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 9, 0, 0],
    [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 7, 0, 0, 0],
    [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 9, 0, 0],
    [0, 0, 0, 0, 0, 84, 91, 0, 0, 0, 0, 0, 0, 0, 0, 0],
    [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 7, 0, 0, 0],
    [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 9, 0, 0],
    [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 9, 9, 0, 0, 0],
    [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 9, 0, 0],
    [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 9, 0, 0, 0, 0, 0],
    [0, 0, 0, 0, 0, 0, 0, 0, 103, 103, 9, 0, 0, 0, 0, 0],
    [0, 0, 0, 0, 0, 0, 0, 0, 107, 107, 107, 107, 0, 0, 0, 0],
    [0, 0, 0, 0, 0, 0, 0, 0, 118, 118, 9, 0, 0, 0, 0, 0],
    [0, 0, 0, 0, 0, 0, 0, 0, 122, 122, 122, 122, 0, 0, 0, 0],
    [0, 0, 0, 0, 0, 0, 0, 0, 220, 220, 0, 0, 0, 0, 0, 0],
    [0, 0, 0, 0, 0, 220, 0, 220, 0, 216, 0, 0, 0, 0, 0, 0],
    [0, 129, 130, 0, 132, 0, 0, 0, 0, 0, 130, 130, 130, 130, 0, 0],
    [130, 0, 230, 230, 9, 0, 230, 230, 0, 0, 0, 0, 0, 0, 0, 0],
    [0, 0, 0, 0, 0, 0, 220, 0, 0, 0, 0, 0, 0, 0, 0, 0],
    [0, 0, 0, 0, 0, 0, 0, 7, 0, 9, 9, 0, 0, 0, 0, 0],
    [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 220, 0, 0],
    [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 230, 230, 230],
    [0, 0, 0, 0, 9, 9, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
    [0, 0, 0, 0, 9, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
    [0, 0, 9, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 230, 0, 0],
    [0, 0, 0, 0, 0, 0, 0, 0, 0, 228, 0, 0, 0, 0, 0, 0],
    [0, 0, 0, 0, 0, 0, 0, 0, 0, 222, 230, 220, 0, 0, 0, 0],
    [0, 0, 0, 0, 0, 0, 0, 230, 220, 0, 0, 0, 0, 0, 0, 0],
    [9, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
    [
        0, 0, 0, 0, 0, 230, 230, 230, 230, 230, 230, 230, 230, 0, 0, 220,
    ],
    [
        230, 230, 230, 230, 230, 220, 220, 220, 220, 220, 220, 230, 230, 220, 0, 220,
    ],
    [
        220, 230, 230, 220, 220, 230, 230, 230, 230, 230, 220, 230, 230, 230, 230, 230,
    ],
    [
        230, 230, 230, 230, 230, 230, 230, 230, 230, 230, 230, 230, 230, 220, 230, 230,
    ],
    [
        230, 230, 230, 230, 230, 230, 220, 230, 230, 230, 230, 234, 230, 230, 220, 220,
    ],
    [230, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
    [0, 0, 0, 0, 7, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
    [0, 0, 0, 0, 9, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
    [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 230, 220, 230, 230, 230],
    [230, 230, 230, 230, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
    [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 9, 9, 0, 0, 0, 0],
    [0, 0, 0, 0, 0, 0, 7, 0, 0, 0, 0, 0, 0, 0, 0, 0],
    [0, 0, 9, 9, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
    [0, 0, 0, 0, 0, 0, 0, 7, 0, 0, 0, 0, 0, 0, 0, 0],
    [
        230, 230, 230, 0, 1, 220, 220, 220, 220, 220, 230, 230, 220, 220, 220, 220,
    ],
    [230, 0, 1, 1, 1, 1, 1, 1, 1, 0, 0, 0, 0, 220, 0, 0],
    [0, 0, 0, 0, 230, 0, 0, 0, 230, 230, 0, 0, 0, 0, 0, 0],
    [
        230, 230, 220, 230, 230, 230, 230, 230, 230, 230, 220, 230, 230, 234, 214, 220,
    ],
    [
        202, 230, 230, 230, 230, 230, 230, 230, 230, 230, 230, 230, 230, 230, 230, 230,
    ],
    [
        230, 230, 230, 230, 230, 230, 230, 230, 230, 230, 230, 230, 230, 230, 230, 230,
    ],
    [
        230, 230, 230, 230, 230, 230, 232, 228, 228, 220, 218, 230, 233, 220, 230, 220,
    ],
    [
        230, 230, 1, 1, 230, 230, 230, 230, 1, 1, 1, 230, 230, 0, 0, 0,
    ],
    [
        0, 230, 0, 0, 0, 1, 1, 230, 220, 230, 1, 1, 220, 220, 220, 220,
    ],
    [230, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
    [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 230],
    [230, 230, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
    [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 9],
    [
        230, 230, 230, 230, 230, 230, 230, 230, 230, 230, 230, 230, 230, 230, 230, 230,
    ],
    [
        230, 230, 230, 230, 230, 230, 230, 230, 230, 230, 230, 230, 230, 230, 230, 230,
    ],
    [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 218, 228, 232, 222, 224, 224],
    [0, 0, 0, 0, 0, 0, 0, 0, 0, 8, 8, 0, 0, 0, 0, 0],
    [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 230],
    [
        0, 0, 0, 0, 230, 230, 230, 230, 230, 230, 230, 230, 230, 230, 0, 0,
    ],
    [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 230, 230],
    [230, 230, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
    [0, 0, 0, 0, 0, 0, 9, 0, 0, 0, 0, 0, 0, 0, 0, 0],
    [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 9, 0, 0, 0],
    [0, 0, 0, 0, 9, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
    [
        230, 230, 230, 230, 230, 230, 230, 230, 230, 230, 230, 230, 230, 230, 230, 230,
    ],
    [230, 230, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
    [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 220, 220, 220, 0, 0],
    [0, 0, 0, 9, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
    [0, 0, 0, 7, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
    [9, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
    [
        230, 0, 230, 230, 220, 0, 0, 230, 230, 0, 0, 0, 0, 0, 230, 230,
    ],
    [0, 230, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
    [0, 0, 0, 0, 0, 0, 9, 0, 0, 0, 0, 0, 0, 0, 0, 0],
    [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 9, 0, 0],
    [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 26, 0],
    [
        230, 230, 230, 230, 230, 230, 230, 220, 220, 220, 220, 220, 220, 220, 230, 230,
    ],
    [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 220, 0, 0],
    [220, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
    [0, 0, 0, 0, 0, 0, 230, 230, 230, 230, 230, 0, 0, 0, 0, 0],
    [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 220, 0, 230],
    [0, 0, 0, 0, 0, 0, 0, 0, 230, 1, 220, 0, 0, 0, 0, 9],
    [0, 0, 0, 0, 0, 230, 220, 0, 0, 0, 0, 0, 0, 0, 0, 0],
    [0, 0, 0, 0, 230, 230, 230, 230, 0, 0, 0, 0, 0, 0, 0, 0],
    [0, 0, 0, 0, 0, 0, 0, 0, 0, 230, 230, 230, 230, 230, 0, 0],
    [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 230, 230, 0, 0, 0],
    [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 230, 220, 220, 230, 230],
    [
        220, 220, 220, 230, 220, 230, 220, 230, 230, 230, 220, 220, 0, 220, 220, 220,
    ],
    [
        0, 0, 0, 0, 0, 0, 220, 220, 230, 230, 230, 220, 230, 220, 220, 220,
    ],
    [220, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
    [0, 0, 230, 220, 230, 220, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
    [0, 0, 0, 0, 0, 0, 9, 0, 0, 0, 0, 0, 0, 0, 0, 0],
    [9, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 9],
    [0, 0, 0, 0, 0, 0, 0, 0, 0, 9, 7, 0, 0, 0, 0, 0],
    [230, 230, 230, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
    [0, 0, 0, 9, 9, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
    [0, 0, 0, 7, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
    [9, 0, 0, 0, 0, 0, 0, 0, 0, 0, 7, 0, 0, 0, 0, 0],
    [0, 0, 0, 0, 0, 9, 7, 0, 0, 0, 0, 0, 0, 0, 0, 0],
    [0, 0, 0, 0, 0, 0, 0, 0, 0, 7, 9, 0, 0, 0, 0, 0],
    [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 7, 7, 0, 0, 0],
    [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 9, 0, 0],
    [0, 0, 0, 0, 0, 0, 230, 230, 230, 230, 230, 230, 230, 0, 0, 0],
    [230, 230, 230, 230, 230, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
    [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 9, 9],
    [9, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
    [0, 0, 9, 0, 0, 0, 7, 0, 0, 0, 0, 0, 0, 0, 0, 0],
    [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 230, 0],
    [0, 0, 9, 7, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
    [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 9],
    [7, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
    [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 9],
    [0, 0, 0, 0, 0, 0, 9, 7, 0, 0, 0, 0, 0, 0, 0, 0],
    [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 9, 0, 0, 0, 0],
    [0, 0, 0, 0, 0, 0, 0, 0, 0, 9, 7, 0, 0, 0, 0, 0],
    [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 9, 9, 0],
    [0, 0, 0, 7, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
    [9, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
    [0, 0, 0, 0, 9, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
    [0, 0, 0, 0, 0, 0, 0, 9, 0, 0, 0, 0, 0, 0, 0, 0],
    [0, 0, 0, 0, 0, 0, 0, 0, 0, 9, 0, 0, 0, 0, 0, 0],
    [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 9],
    [0, 0, 7, 0, 9, 9, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
    [0, 0, 0, 0, 0, 0, 0, 9, 0, 0, 0, 0, 0, 0, 0, 0],
    [0, 9, 9, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
    [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 9],
    [1, 1, 1, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
    [230, 230, 230, 230, 230, 230, 230, 0, 0, 0, 0, 0, 0, 0, 0, 0],
    [6, 6, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
    [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0],
    [0, 0, 0, 0, 0, 0, 0, 220, 220, 0, 0, 0, 0, 0, 0, 0],
    [0, 0, 0, 0, 0, 216, 216, 1, 1, 1, 0, 0, 0, 226, 216, 216],
    [
        216, 216, 216, 0, 0, 0, 0, 0, 0, 0, 0, 220, 220, 220, 220, 220,
    ],
    [
        220, 220, 220, 0, 0, 230, 230, 230, 230, 230, 220, 220, 0, 0, 0, 0,
    ],
    [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 230, 230, 230, 230, 0, 0],
    [0, 0, 230, 230, 230, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
    [216, 216, 216, 0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 0, 0, 216],
    [216, 216, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
    [
        230, 230, 230, 230, 230, 230, 230, 0, 230, 230, 230, 230, 230, 230, 230, 230,
    ],
    [
        230, 230, 230, 230, 230, 230, 230, 230, 230, 0, 0, 230, 230, 230, 230, 230,
    ],
    [
        230, 230, 0, 230, 230, 0, 230, 230, 230, 230, 230, 0, 0, 0, 0, 0,
    ],
    [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 230],
    [230, 230, 230, 230, 230, 230, 230, 0, 0, 0, 0, 0, 0, 0, 0, 0],
    [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 230, 0],
    [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 230, 230, 230, 230],
    [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 232, 232, 220, 230],
    [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 230, 220],
    [0, 0, 0, 230, 0, 0, 230, 0, 0, 0, 0, 0, 0, 0, 230, 230],
    [0, 0, 0, 0, 0, 230, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
    [220, 220, 220, 220, 220, 220, 220, 0, 0, 0, 0, 0, 0, 0, 0, 0],
    [0, 0, 0, 0, 230, 230, 230, 230, 230, 230, 7, 0, 0, 0, 0, 0],
];

const CCC_VAL_INDEX: [[u8; 16]; 70] = [
    [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
    [1, 2, 3, 4, 5, 6, 7, 0, 0, 0, 0, 0, 0, 0, 0, 0],
    [0, 0, 0, 0, 0, 0, 0, 0, 8, 0, 0, 0, 0, 0, 0, 0],
    [0, 0, 0, 0, 0, 0, 0, 0, 0, 9, 10, 11, 12, 0, 0, 0],
    [0, 13, 0, 0, 14, 15, 0, 16, 0, 0, 0, 0, 0, 17, 18, 0],
    [0, 19, 0, 20, 21, 0, 0, 0, 0, 0, 0, 0, 0, 0, 22, 23],
    [0, 24, 25, 0, 0, 26, 0, 0, 0, 27, 0, 0, 28, 29, 30, 31],
    [0, 0, 0, 32, 33, 34, 0, 0, 0, 0, 0, 35, 36, 0, 0, 37],
    [0, 0, 0, 38, 39, 0, 0, 0, 0, 0, 0, 40, 41, 0, 0, 0],
    [0, 0, 0, 42, 43, 0, 0, 0, 0, 0, 0, 0, 44, 0, 0, 0],
    [0, 0, 0, 45, 46, 47, 0, 0, 0, 0, 0, 48, 49, 0, 0, 0],
    [0, 0, 0, 50, 51, 0, 0, 0, 0, 0, 0, 0, 52, 0, 0, 0],
    [0, 0, 0, 53, 54, 0, 0, 0, 0, 0, 0, 55, 56, 0, 0, 0],
    [0, 57, 0, 58, 0, 0, 0, 59, 60, 0, 0, 0, 61, 0, 0, 0],
    [0, 0, 0, 62, 0, 0, 0, 0, 63, 0, 0, 0, 0, 0, 0, 0],
    [0, 0, 0, 0, 0, 64, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
    [0, 65, 0, 66, 0, 0, 0, 0, 0, 0, 0, 0, 0, 67, 0, 0],
    [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 68, 0, 0, 0, 0, 0],
    [0, 0, 0, 69, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
    [0, 70, 0, 0, 0, 0, 71, 72, 0, 0, 0, 73, 74, 75, 76, 77],
    [0, 0, 0, 78, 79, 0, 80, 81, 0, 0, 82, 0, 0, 0, 83, 84],
    [0, 0, 0, 85, 0, 0, 0, 0, 0, 0, 0, 0, 0, 86, 87, 88],
    [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 89, 90, 91, 92],
    [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 93, 94, 95],
    [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 96, 97],
    [0, 0, 0, 0, 0, 0, 0, 98, 0, 0, 0, 0, 0, 0, 99, 100],
    [0, 0, 101, 0, 0, 0, 0, 0, 0, 102, 0, 0, 0, 0, 0, 0],
    [0, 0, 0, 0, 0, 0, 103, 104, 0, 105, 0, 0, 0, 0, 0, 106],
    [107, 0, 108, 0, 0, 0, 0, 0, 0, 0, 0, 0, 109, 0, 110, 111],
    [0, 0, 112, 0, 0, 113, 0, 0, 0, 0, 0, 114, 115, 0, 0, 0],
    [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 116, 117, 0, 0, 118],
    [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 119, 0],
    [0, 120, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
    [0, 0, 121, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
    [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 122],
    [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 123, 0],
    [0, 0, 0, 0, 0, 0, 0, 124, 0, 0, 0, 0, 0, 0, 0, 0],
    [125, 0, 0, 126, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 127, 0],
    [0, 0, 128, 0, 0, 0, 129, 0, 0, 0, 0, 0, 0, 0, 0, 0],
    [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 130, 0, 131, 0, 0, 132],
    [0, 0, 0, 0, 133, 134, 0, 0, 135, 0, 0, 0, 0, 0, 0, 0],
    [0, 0, 0, 0, 136, 0, 0, 137, 0, 0, 0, 138, 0, 0, 0, 0],
    [139, 0, 0, 140, 0, 0, 0, 141, 0, 0, 0, 0, 142, 0, 0, 0],
    [0, 0, 0, 143, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 144, 0],
    [0, 0, 0, 145, 146, 0, 147, 148, 0, 0, 0, 0, 149, 150, 0, 0],
    [0, 0, 0, 0, 151, 152, 0, 0, 0, 0, 0, 0, 153, 0, 0, 0],
    [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 154, 155, 0, 0, 0],
    [0, 0, 0, 156, 0, 0, 0, 0, 0, 0, 0, 157, 0, 0, 0, 0],
    [0, 0, 158, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
    [0, 0, 0, 159, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
    [0, 0, 0, 160, 161, 0, 0, 0, 0, 0, 0, 0, 0, 0, 162, 0],
    [0, 0, 0, 163, 164, 0, 0, 0, 0, 165, 0, 0, 0, 0, 0, 0],
    [0, 0, 0, 166, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
    [0, 0, 0, 0, 167, 0, 0, 0, 0, 168, 0, 0, 0, 0, 0, 0],
    [0, 0, 0, 0, 169, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
    [0, 0, 170, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
    [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 171],
    [0, 0, 0, 172, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
    [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 173],
    [0, 0, 0, 0, 0, 0, 0, 0, 0, 174, 0, 0, 0, 0, 0, 0],
    [0, 0, 175, 0, 0, 0, 176, 177, 178, 0, 179, 0, 0, 0, 0, 0],
    [0, 0, 0, 0, 180, 181, 0, 0, 182, 0, 0, 0, 0, 0, 0, 0],
    [183, 184, 185, 0, 0, 0, 0, 0, 186, 0, 0, 0, 0, 0, 0, 0],
    [0, 0, 0, 187, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
    [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 188, 0, 0, 0, 189, 0],
    [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 190, 0],
    [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 191, 0],
    [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 192, 193],
    [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 194, 0, 0],
    [0, 0, 0, 0, 195, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
];

const CCC_INDEX: [u8; 0x1E9 + 1] = [
    0, 0, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 0, 0, 15, 0, 0, 0, 16, 17, 18, 19, 20,
    21, 22, 0, 0, 23, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 24, 25, 0, 0, 26, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 27, 0, 28, 29, 30, 31, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 32, 0, 0, 33, 0, 0, 34, 35, 36, 0, 0, 0, 0, 0, 0, 37, 0, 0, 38, 39, 40, 41, 42, 43,
    44, 45, 46, 47, 48, 49, 50, 51, 0, 52, 53, 0, 54, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 55, 0, 0, 0, 0, 0, 0, 0, 0, 56, 57, 0, 0,
    0, 58, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 59, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 60, 61, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 62, 63, 64, 0, 65, 66, 67, 0, 68,
    69,
];

/// Sorted canonical decomposition table (`u_decomposition_table` in `archive_string_composition.h`).
pub const DECOMPOSITION_TABLE: &[DecompositionEntry] = &[
    DecompositionEntry {
        nfc: 0x000C0,
        cp1: 0x00041,
        cp2: 0x00300,
    },
    DecompositionEntry {
        nfc: 0x000C1,
        cp1: 0x00041,
        cp2: 0x00301,
    },
    DecompositionEntry {
        nfc: 0x000C2,
        cp1: 0x00041,
        cp2: 0x00302,
    },
    DecompositionEntry {
        nfc: 0x000C3,
        cp1: 0x00041,
        cp2: 0x00303,
    },
    DecompositionEntry {
        nfc: 0x000C4,
        cp1: 0x00041,
        cp2: 0x00308,
    },
    DecompositionEntry {
        nfc: 0x000C5,
        cp1: 0x00041,
        cp2: 0x0030A,
    },
    DecompositionEntry {
        nfc: 0x000C7,
        cp1: 0x00043,
        cp2: 0x00327,
    },
    DecompositionEntry {
        nfc: 0x000C8,
        cp1: 0x00045,
        cp2: 0x00300,
    },
    DecompositionEntry {
        nfc: 0x000C9,
        cp1: 0x00045,
        cp2: 0x00301,
    },
    DecompositionEntry {
        nfc: 0x000CA,
        cp1: 0x00045,
        cp2: 0x00302,
    },
    DecompositionEntry {
        nfc: 0x000CB,
        cp1: 0x00045,
        cp2: 0x00308,
    },
    DecompositionEntry {
        nfc: 0x000CC,
        cp1: 0x00049,
        cp2: 0x00300,
    },
    DecompositionEntry {
        nfc: 0x000CD,
        cp1: 0x00049,
        cp2: 0x00301,
    },
    DecompositionEntry {
        nfc: 0x000CE,
        cp1: 0x00049,
        cp2: 0x00302,
    },
    DecompositionEntry {
        nfc: 0x000CF,
        cp1: 0x00049,
        cp2: 0x00308,
    },
    DecompositionEntry {
        nfc: 0x000D1,
        cp1: 0x0004E,
        cp2: 0x00303,
    },
    DecompositionEntry {
        nfc: 0x000D2,
        cp1: 0x0004F,
        cp2: 0x00300,
    },
    DecompositionEntry {
        nfc: 0x000D3,
        cp1: 0x0004F,
        cp2: 0x00301,
    },
    DecompositionEntry {
        nfc: 0x000D4,
        cp1: 0x0004F,
        cp2: 0x00302,
    },
    DecompositionEntry {
        nfc: 0x000D5,
        cp1: 0x0004F,
        cp2: 0x00303,
    },
    DecompositionEntry {
        nfc: 0x000D6,
        cp1: 0x0004F,
        cp2: 0x00308,
    },
    DecompositionEntry {
        nfc: 0x000D9,
        cp1: 0x00055,
        cp2: 0x00300,
    },
    DecompositionEntry {
        nfc: 0x000DA,
        cp1: 0x00055,
        cp2: 0x00301,
    },
    DecompositionEntry {
        nfc: 0x000DB,
        cp1: 0x00055,
        cp2: 0x00302,
    },
    DecompositionEntry {
        nfc: 0x000DC,
        cp1: 0x00055,
        cp2: 0x00308,
    },
    DecompositionEntry {
        nfc: 0x000DD,
        cp1: 0x00059,
        cp2: 0x00301,
    },
    DecompositionEntry {
        nfc: 0x000E0,
        cp1: 0x00061,
        cp2: 0x00300,
    },
    DecompositionEntry {
        nfc: 0x000E1,
        cp1: 0x00061,
        cp2: 0x00301,
    },
    DecompositionEntry {
        nfc: 0x000E2,
        cp1: 0x00061,
        cp2: 0x00302,
    },
    DecompositionEntry {
        nfc: 0x000E3,
        cp1: 0x00061,
        cp2: 0x00303,
    },
    DecompositionEntry {
        nfc: 0x000E4,
        cp1: 0x00061,
        cp2: 0x00308,
    },
    DecompositionEntry {
        nfc: 0x000E5,
        cp1: 0x00061,
        cp2: 0x0030A,
    },
    DecompositionEntry {
        nfc: 0x000E7,
        cp1: 0x00063,
        cp2: 0x00327,
    },
    DecompositionEntry {
        nfc: 0x000E8,
        cp1: 0x00065,
        cp2: 0x00300,
    },
    DecompositionEntry {
        nfc: 0x000E9,
        cp1: 0x00065,
        cp2: 0x00301,
    },
    DecompositionEntry {
        nfc: 0x000EA,
        cp1: 0x00065,
        cp2: 0x00302,
    },
    DecompositionEntry {
        nfc: 0x000EB,
        cp1: 0x00065,
        cp2: 0x00308,
    },
    DecompositionEntry {
        nfc: 0x000EC,
        cp1: 0x00069,
        cp2: 0x00300,
    },
    DecompositionEntry {
        nfc: 0x000ED,
        cp1: 0x00069,
        cp2: 0x00301,
    },
    DecompositionEntry {
        nfc: 0x000EE,
        cp1: 0x00069,
        cp2: 0x00302,
    },
    DecompositionEntry {
        nfc: 0x000EF,
        cp1: 0x00069,
        cp2: 0x00308,
    },
    DecompositionEntry {
        nfc: 0x000F1,
        cp1: 0x0006E,
        cp2: 0x00303,
    },
    DecompositionEntry {
        nfc: 0x000F2,
        cp1: 0x0006F,
        cp2: 0x00300,
    },
    DecompositionEntry {
        nfc: 0x000F3,
        cp1: 0x0006F,
        cp2: 0x00301,
    },
    DecompositionEntry {
        nfc: 0x000F4,
        cp1: 0x0006F,
        cp2: 0x00302,
    },
    DecompositionEntry {
        nfc: 0x000F5,
        cp1: 0x0006F,
        cp2: 0x00303,
    },
    DecompositionEntry {
        nfc: 0x000F6,
        cp1: 0x0006F,
        cp2: 0x00308,
    },
    DecompositionEntry {
        nfc: 0x000F9,
        cp1: 0x00075,
        cp2: 0x00300,
    },
    DecompositionEntry {
        nfc: 0x000FA,
        cp1: 0x00075,
        cp2: 0x00301,
    },
    DecompositionEntry {
        nfc: 0x000FB,
        cp1: 0x00075,
        cp2: 0x00302,
    },
    DecompositionEntry {
        nfc: 0x000FC,
        cp1: 0x00075,
        cp2: 0x00308,
    },
    DecompositionEntry {
        nfc: 0x000FD,
        cp1: 0x00079,
        cp2: 0x00301,
    },
    DecompositionEntry {
        nfc: 0x000FF,
        cp1: 0x00079,
        cp2: 0x00308,
    },
    DecompositionEntry {
        nfc: 0x00100,
        cp1: 0x00041,
        cp2: 0x00304,
    },
    DecompositionEntry {
        nfc: 0x00101,
        cp1: 0x00061,
        cp2: 0x00304,
    },
    DecompositionEntry {
        nfc: 0x00102,
        cp1: 0x00041,
        cp2: 0x00306,
    },
    DecompositionEntry {
        nfc: 0x00103,
        cp1: 0x00061,
        cp2: 0x00306,
    },
    DecompositionEntry {
        nfc: 0x00104,
        cp1: 0x00041,
        cp2: 0x00328,
    },
    DecompositionEntry {
        nfc: 0x00105,
        cp1: 0x00061,
        cp2: 0x00328,
    },
    DecompositionEntry {
        nfc: 0x00106,
        cp1: 0x00043,
        cp2: 0x00301,
    },
    DecompositionEntry {
        nfc: 0x00107,
        cp1: 0x00063,
        cp2: 0x00301,
    },
    DecompositionEntry {
        nfc: 0x00108,
        cp1: 0x00043,
        cp2: 0x00302,
    },
    DecompositionEntry {
        nfc: 0x00109,
        cp1: 0x00063,
        cp2: 0x00302,
    },
    DecompositionEntry {
        nfc: 0x0010A,
        cp1: 0x00043,
        cp2: 0x00307,
    },
    DecompositionEntry {
        nfc: 0x0010B,
        cp1: 0x00063,
        cp2: 0x00307,
    },
    DecompositionEntry {
        nfc: 0x0010C,
        cp1: 0x00043,
        cp2: 0x0030C,
    },
    DecompositionEntry {
        nfc: 0x0010D,
        cp1: 0x00063,
        cp2: 0x0030C,
    },
    DecompositionEntry {
        nfc: 0x0010E,
        cp1: 0x00044,
        cp2: 0x0030C,
    },
    DecompositionEntry {
        nfc: 0x0010F,
        cp1: 0x00064,
        cp2: 0x0030C,
    },
    DecompositionEntry {
        nfc: 0x00112,
        cp1: 0x00045,
        cp2: 0x00304,
    },
    DecompositionEntry {
        nfc: 0x00113,
        cp1: 0x00065,
        cp2: 0x00304,
    },
    DecompositionEntry {
        nfc: 0x00114,
        cp1: 0x00045,
        cp2: 0x00306,
    },
    DecompositionEntry {
        nfc: 0x00115,
        cp1: 0x00065,
        cp2: 0x00306,
    },
    DecompositionEntry {
        nfc: 0x00116,
        cp1: 0x00045,
        cp2: 0x00307,
    },
    DecompositionEntry {
        nfc: 0x00117,
        cp1: 0x00065,
        cp2: 0x00307,
    },
    DecompositionEntry {
        nfc: 0x00118,
        cp1: 0x00045,
        cp2: 0x00328,
    },
    DecompositionEntry {
        nfc: 0x00119,
        cp1: 0x00065,
        cp2: 0x00328,
    },
    DecompositionEntry {
        nfc: 0x0011A,
        cp1: 0x00045,
        cp2: 0x0030C,
    },
    DecompositionEntry {
        nfc: 0x0011B,
        cp1: 0x00065,
        cp2: 0x0030C,
    },
    DecompositionEntry {
        nfc: 0x0011C,
        cp1: 0x00047,
        cp2: 0x00302,
    },
    DecompositionEntry {
        nfc: 0x0011D,
        cp1: 0x00067,
        cp2: 0x00302,
    },
    DecompositionEntry {
        nfc: 0x0011E,
        cp1: 0x00047,
        cp2: 0x00306,
    },
    DecompositionEntry {
        nfc: 0x0011F,
        cp1: 0x00067,
        cp2: 0x00306,
    },
    DecompositionEntry {
        nfc: 0x00120,
        cp1: 0x00047,
        cp2: 0x00307,
    },
    DecompositionEntry {
        nfc: 0x00121,
        cp1: 0x00067,
        cp2: 0x00307,
    },
    DecompositionEntry {
        nfc: 0x00122,
        cp1: 0x00047,
        cp2: 0x00327,
    },
    DecompositionEntry {
        nfc: 0x00123,
        cp1: 0x00067,
        cp2: 0x00327,
    },
    DecompositionEntry {
        nfc: 0x00124,
        cp1: 0x00048,
        cp2: 0x00302,
    },
    DecompositionEntry {
        nfc: 0x00125,
        cp1: 0x00068,
        cp2: 0x00302,
    },
    DecompositionEntry {
        nfc: 0x00128,
        cp1: 0x00049,
        cp2: 0x00303,
    },
    DecompositionEntry {
        nfc: 0x00129,
        cp1: 0x00069,
        cp2: 0x00303,
    },
    DecompositionEntry {
        nfc: 0x0012A,
        cp1: 0x00049,
        cp2: 0x00304,
    },
    DecompositionEntry {
        nfc: 0x0012B,
        cp1: 0x00069,
        cp2: 0x00304,
    },
    DecompositionEntry {
        nfc: 0x0012C,
        cp1: 0x00049,
        cp2: 0x00306,
    },
    DecompositionEntry {
        nfc: 0x0012D,
        cp1: 0x00069,
        cp2: 0x00306,
    },
    DecompositionEntry {
        nfc: 0x0012E,
        cp1: 0x00049,
        cp2: 0x00328,
    },
    DecompositionEntry {
        nfc: 0x0012F,
        cp1: 0x00069,
        cp2: 0x00328,
    },
    DecompositionEntry {
        nfc: 0x00130,
        cp1: 0x00049,
        cp2: 0x00307,
    },
    DecompositionEntry {
        nfc: 0x00134,
        cp1: 0x0004A,
        cp2: 0x00302,
    },
    DecompositionEntry {
        nfc: 0x00135,
        cp1: 0x0006A,
        cp2: 0x00302,
    },
    DecompositionEntry {
        nfc: 0x00136,
        cp1: 0x0004B,
        cp2: 0x00327,
    },
    DecompositionEntry {
        nfc: 0x00137,
        cp1: 0x0006B,
        cp2: 0x00327,
    },
    DecompositionEntry {
        nfc: 0x00139,
        cp1: 0x0004C,
        cp2: 0x00301,
    },
    DecompositionEntry {
        nfc: 0x0013A,
        cp1: 0x0006C,
        cp2: 0x00301,
    },
    DecompositionEntry {
        nfc: 0x0013B,
        cp1: 0x0004C,
        cp2: 0x00327,
    },
    DecompositionEntry {
        nfc: 0x0013C,
        cp1: 0x0006C,
        cp2: 0x00327,
    },
    DecompositionEntry {
        nfc: 0x0013D,
        cp1: 0x0004C,
        cp2: 0x0030C,
    },
    DecompositionEntry {
        nfc: 0x0013E,
        cp1: 0x0006C,
        cp2: 0x0030C,
    },
    DecompositionEntry {
        nfc: 0x00143,
        cp1: 0x0004E,
        cp2: 0x00301,
    },
    DecompositionEntry {
        nfc: 0x00144,
        cp1: 0x0006E,
        cp2: 0x00301,
    },
    DecompositionEntry {
        nfc: 0x00145,
        cp1: 0x0004E,
        cp2: 0x00327,
    },
    DecompositionEntry {
        nfc: 0x00146,
        cp1: 0x0006E,
        cp2: 0x00327,
    },
    DecompositionEntry {
        nfc: 0x00147,
        cp1: 0x0004E,
        cp2: 0x0030C,
    },
    DecompositionEntry {
        nfc: 0x00148,
        cp1: 0x0006E,
        cp2: 0x0030C,
    },
    DecompositionEntry {
        nfc: 0x0014C,
        cp1: 0x0004F,
        cp2: 0x00304,
    },
    DecompositionEntry {
        nfc: 0x0014D,
        cp1: 0x0006F,
        cp2: 0x00304,
    },
    DecompositionEntry {
        nfc: 0x0014E,
        cp1: 0x0004F,
        cp2: 0x00306,
    },
    DecompositionEntry {
        nfc: 0x0014F,
        cp1: 0x0006F,
        cp2: 0x00306,
    },
    DecompositionEntry {
        nfc: 0x00150,
        cp1: 0x0004F,
        cp2: 0x0030B,
    },
    DecompositionEntry {
        nfc: 0x00151,
        cp1: 0x0006F,
        cp2: 0x0030B,
    },
    DecompositionEntry {
        nfc: 0x00154,
        cp1: 0x00052,
        cp2: 0x00301,
    },
    DecompositionEntry {
        nfc: 0x00155,
        cp1: 0x00072,
        cp2: 0x00301,
    },
    DecompositionEntry {
        nfc: 0x00156,
        cp1: 0x00052,
        cp2: 0x00327,
    },
    DecompositionEntry {
        nfc: 0x00157,
        cp1: 0x00072,
        cp2: 0x00327,
    },
    DecompositionEntry {
        nfc: 0x00158,
        cp1: 0x00052,
        cp2: 0x0030C,
    },
    DecompositionEntry {
        nfc: 0x00159,
        cp1: 0x00072,
        cp2: 0x0030C,
    },
    DecompositionEntry {
        nfc: 0x0015A,
        cp1: 0x00053,
        cp2: 0x00301,
    },
    DecompositionEntry {
        nfc: 0x0015B,
        cp1: 0x00073,
        cp2: 0x00301,
    },
    DecompositionEntry {
        nfc: 0x0015C,
        cp1: 0x00053,
        cp2: 0x00302,
    },
    DecompositionEntry {
        nfc: 0x0015D,
        cp1: 0x00073,
        cp2: 0x00302,
    },
    DecompositionEntry {
        nfc: 0x0015E,
        cp1: 0x00053,
        cp2: 0x00327,
    },
    DecompositionEntry {
        nfc: 0x0015F,
        cp1: 0x00073,
        cp2: 0x00327,
    },
    DecompositionEntry {
        nfc: 0x00160,
        cp1: 0x00053,
        cp2: 0x0030C,
    },
    DecompositionEntry {
        nfc: 0x00161,
        cp1: 0x00073,
        cp2: 0x0030C,
    },
    DecompositionEntry {
        nfc: 0x00162,
        cp1: 0x00054,
        cp2: 0x00327,
    },
    DecompositionEntry {
        nfc: 0x00163,
        cp1: 0x00074,
        cp2: 0x00327,
    },
    DecompositionEntry {
        nfc: 0x00164,
        cp1: 0x00054,
        cp2: 0x0030C,
    },
    DecompositionEntry {
        nfc: 0x00165,
        cp1: 0x00074,
        cp2: 0x0030C,
    },
    DecompositionEntry {
        nfc: 0x00168,
        cp1: 0x00055,
        cp2: 0x00303,
    },
    DecompositionEntry {
        nfc: 0x00169,
        cp1: 0x00075,
        cp2: 0x00303,
    },
    DecompositionEntry {
        nfc: 0x0016A,
        cp1: 0x00055,
        cp2: 0x00304,
    },
    DecompositionEntry {
        nfc: 0x0016B,
        cp1: 0x00075,
        cp2: 0x00304,
    },
    DecompositionEntry {
        nfc: 0x0016C,
        cp1: 0x00055,
        cp2: 0x00306,
    },
    DecompositionEntry {
        nfc: 0x0016D,
        cp1: 0x00075,
        cp2: 0x00306,
    },
    DecompositionEntry {
        nfc: 0x0016E,
        cp1: 0x00055,
        cp2: 0x0030A,
    },
    DecompositionEntry {
        nfc: 0x0016F,
        cp1: 0x00075,
        cp2: 0x0030A,
    },
    DecompositionEntry {
        nfc: 0x00170,
        cp1: 0x00055,
        cp2: 0x0030B,
    },
    DecompositionEntry {
        nfc: 0x00171,
        cp1: 0x00075,
        cp2: 0x0030B,
    },
    DecompositionEntry {
        nfc: 0x00172,
        cp1: 0x00055,
        cp2: 0x00328,
    },
    DecompositionEntry {
        nfc: 0x00173,
        cp1: 0x00075,
        cp2: 0x00328,
    },
    DecompositionEntry {
        nfc: 0x00174,
        cp1: 0x00057,
        cp2: 0x00302,
    },
    DecompositionEntry {
        nfc: 0x00175,
        cp1: 0x00077,
        cp2: 0x00302,
    },
    DecompositionEntry {
        nfc: 0x00176,
        cp1: 0x00059,
        cp2: 0x00302,
    },
    DecompositionEntry {
        nfc: 0x00177,
        cp1: 0x00079,
        cp2: 0x00302,
    },
    DecompositionEntry {
        nfc: 0x00178,
        cp1: 0x00059,
        cp2: 0x00308,
    },
    DecompositionEntry {
        nfc: 0x00179,
        cp1: 0x0005A,
        cp2: 0x00301,
    },
    DecompositionEntry {
        nfc: 0x0017A,
        cp1: 0x0007A,
        cp2: 0x00301,
    },
    DecompositionEntry {
        nfc: 0x0017B,
        cp1: 0x0005A,
        cp2: 0x00307,
    },
    DecompositionEntry {
        nfc: 0x0017C,
        cp1: 0x0007A,
        cp2: 0x00307,
    },
    DecompositionEntry {
        nfc: 0x0017D,
        cp1: 0x0005A,
        cp2: 0x0030C,
    },
    DecompositionEntry {
        nfc: 0x0017E,
        cp1: 0x0007A,
        cp2: 0x0030C,
    },
    DecompositionEntry {
        nfc: 0x001A0,
        cp1: 0x0004F,
        cp2: 0x0031B,
    },
    DecompositionEntry {
        nfc: 0x001A1,
        cp1: 0x0006F,
        cp2: 0x0031B,
    },
    DecompositionEntry {
        nfc: 0x001AF,
        cp1: 0x00055,
        cp2: 0x0031B,
    },
    DecompositionEntry {
        nfc: 0x001B0,
        cp1: 0x00075,
        cp2: 0x0031B,
    },
    DecompositionEntry {
        nfc: 0x001CD,
        cp1: 0x00041,
        cp2: 0x0030C,
    },
    DecompositionEntry {
        nfc: 0x001CE,
        cp1: 0x00061,
        cp2: 0x0030C,
    },
    DecompositionEntry {
        nfc: 0x001CF,
        cp1: 0x00049,
        cp2: 0x0030C,
    },
    DecompositionEntry {
        nfc: 0x001D0,
        cp1: 0x00069,
        cp2: 0x0030C,
    },
    DecompositionEntry {
        nfc: 0x001D1,
        cp1: 0x0004F,
        cp2: 0x0030C,
    },
    DecompositionEntry {
        nfc: 0x001D2,
        cp1: 0x0006F,
        cp2: 0x0030C,
    },
    DecompositionEntry {
        nfc: 0x001D3,
        cp1: 0x00055,
        cp2: 0x0030C,
    },
    DecompositionEntry {
        nfc: 0x001D4,
        cp1: 0x00075,
        cp2: 0x0030C,
    },
    DecompositionEntry {
        nfc: 0x001D5,
        cp1: 0x000DC,
        cp2: 0x00304,
    },
    DecompositionEntry {
        nfc: 0x001D6,
        cp1: 0x000FC,
        cp2: 0x00304,
    },
    DecompositionEntry {
        nfc: 0x001D7,
        cp1: 0x000DC,
        cp2: 0x00301,
    },
    DecompositionEntry {
        nfc: 0x001D8,
        cp1: 0x000FC,
        cp2: 0x00301,
    },
    DecompositionEntry {
        nfc: 0x001D9,
        cp1: 0x000DC,
        cp2: 0x0030C,
    },
    DecompositionEntry {
        nfc: 0x001DA,
        cp1: 0x000FC,
        cp2: 0x0030C,
    },
    DecompositionEntry {
        nfc: 0x001DB,
        cp1: 0x000DC,
        cp2: 0x00300,
    },
    DecompositionEntry {
        nfc: 0x001DC,
        cp1: 0x000FC,
        cp2: 0x00300,
    },
    DecompositionEntry {
        nfc: 0x001DE,
        cp1: 0x000C4,
        cp2: 0x00304,
    },
    DecompositionEntry {
        nfc: 0x001DF,
        cp1: 0x000E4,
        cp2: 0x00304,
    },
    DecompositionEntry {
        nfc: 0x001E0,
        cp1: 0x00226,
        cp2: 0x00304,
    },
    DecompositionEntry {
        nfc: 0x001E1,
        cp1: 0x00227,
        cp2: 0x00304,
    },
    DecompositionEntry {
        nfc: 0x001E2,
        cp1: 0x000C6,
        cp2: 0x00304,
    },
    DecompositionEntry {
        nfc: 0x001E3,
        cp1: 0x000E6,
        cp2: 0x00304,
    },
    DecompositionEntry {
        nfc: 0x001E6,
        cp1: 0x00047,
        cp2: 0x0030C,
    },
    DecompositionEntry {
        nfc: 0x001E7,
        cp1: 0x00067,
        cp2: 0x0030C,
    },
    DecompositionEntry {
        nfc: 0x001E8,
        cp1: 0x0004B,
        cp2: 0x0030C,
    },
    DecompositionEntry {
        nfc: 0x001E9,
        cp1: 0x0006B,
        cp2: 0x0030C,
    },
    DecompositionEntry {
        nfc: 0x001EA,
        cp1: 0x0004F,
        cp2: 0x00328,
    },
    DecompositionEntry {
        nfc: 0x001EB,
        cp1: 0x0006F,
        cp2: 0x00328,
    },
    DecompositionEntry {
        nfc: 0x001EC,
        cp1: 0x001EA,
        cp2: 0x00304,
    },
    DecompositionEntry {
        nfc: 0x001ED,
        cp1: 0x001EB,
        cp2: 0x00304,
    },
    DecompositionEntry {
        nfc: 0x001EE,
        cp1: 0x001B7,
        cp2: 0x0030C,
    },
    DecompositionEntry {
        nfc: 0x001EF,
        cp1: 0x00292,
        cp2: 0x0030C,
    },
    DecompositionEntry {
        nfc: 0x001F0,
        cp1: 0x0006A,
        cp2: 0x0030C,
    },
    DecompositionEntry {
        nfc: 0x001F4,
        cp1: 0x00047,
        cp2: 0x00301,
    },
    DecompositionEntry {
        nfc: 0x001F5,
        cp1: 0x00067,
        cp2: 0x00301,
    },
    DecompositionEntry {
        nfc: 0x001F8,
        cp1: 0x0004E,
        cp2: 0x00300,
    },
    DecompositionEntry {
        nfc: 0x001F9,
        cp1: 0x0006E,
        cp2: 0x00300,
    },
    DecompositionEntry {
        nfc: 0x001FA,
        cp1: 0x000C5,
        cp2: 0x00301,
    },
    DecompositionEntry {
        nfc: 0x001FB,
        cp1: 0x000E5,
        cp2: 0x00301,
    },
    DecompositionEntry {
        nfc: 0x001FC,
        cp1: 0x000C6,
        cp2: 0x00301,
    },
    DecompositionEntry {
        nfc: 0x001FD,
        cp1: 0x000E6,
        cp2: 0x00301,
    },
    DecompositionEntry {
        nfc: 0x001FE,
        cp1: 0x000D8,
        cp2: 0x00301,
    },
    DecompositionEntry {
        nfc: 0x001FF,
        cp1: 0x000F8,
        cp2: 0x00301,
    },
    DecompositionEntry {
        nfc: 0x00200,
        cp1: 0x00041,
        cp2: 0x0030F,
    },
    DecompositionEntry {
        nfc: 0x00201,
        cp1: 0x00061,
        cp2: 0x0030F,
    },
    DecompositionEntry {
        nfc: 0x00202,
        cp1: 0x00041,
        cp2: 0x00311,
    },
    DecompositionEntry {
        nfc: 0x00203,
        cp1: 0x00061,
        cp2: 0x00311,
    },
    DecompositionEntry {
        nfc: 0x00204,
        cp1: 0x00045,
        cp2: 0x0030F,
    },
    DecompositionEntry {
        nfc: 0x00205,
        cp1: 0x00065,
        cp2: 0x0030F,
    },
    DecompositionEntry {
        nfc: 0x00206,
        cp1: 0x00045,
        cp2: 0x00311,
    },
    DecompositionEntry {
        nfc: 0x00207,
        cp1: 0x00065,
        cp2: 0x00311,
    },
    DecompositionEntry {
        nfc: 0x00208,
        cp1: 0x00049,
        cp2: 0x0030F,
    },
    DecompositionEntry {
        nfc: 0x00209,
        cp1: 0x00069,
        cp2: 0x0030F,
    },
    DecompositionEntry {
        nfc: 0x0020A,
        cp1: 0x00049,
        cp2: 0x00311,
    },
    DecompositionEntry {
        nfc: 0x0020B,
        cp1: 0x00069,
        cp2: 0x00311,
    },
    DecompositionEntry {
        nfc: 0x0020C,
        cp1: 0x0004F,
        cp2: 0x0030F,
    },
    DecompositionEntry {
        nfc: 0x0020D,
        cp1: 0x0006F,
        cp2: 0x0030F,
    },
    DecompositionEntry {
        nfc: 0x0020E,
        cp1: 0x0004F,
        cp2: 0x00311,
    },
    DecompositionEntry {
        nfc: 0x0020F,
        cp1: 0x0006F,
        cp2: 0x00311,
    },
    DecompositionEntry {
        nfc: 0x00210,
        cp1: 0x00052,
        cp2: 0x0030F,
    },
    DecompositionEntry {
        nfc: 0x00211,
        cp1: 0x00072,
        cp2: 0x0030F,
    },
    DecompositionEntry {
        nfc: 0x00212,
        cp1: 0x00052,
        cp2: 0x00311,
    },
    DecompositionEntry {
        nfc: 0x00213,
        cp1: 0x00072,
        cp2: 0x00311,
    },
    DecompositionEntry {
        nfc: 0x00214,
        cp1: 0x00055,
        cp2: 0x0030F,
    },
    DecompositionEntry {
        nfc: 0x00215,
        cp1: 0x00075,
        cp2: 0x0030F,
    },
    DecompositionEntry {
        nfc: 0x00216,
        cp1: 0x00055,
        cp2: 0x00311,
    },
    DecompositionEntry {
        nfc: 0x00217,
        cp1: 0x00075,
        cp2: 0x00311,
    },
    DecompositionEntry {
        nfc: 0x00218,
        cp1: 0x00053,
        cp2: 0x00326,
    },
    DecompositionEntry {
        nfc: 0x00219,
        cp1: 0x00073,
        cp2: 0x00326,
    },
    DecompositionEntry {
        nfc: 0x0021A,
        cp1: 0x00054,
        cp2: 0x00326,
    },
    DecompositionEntry {
        nfc: 0x0021B,
        cp1: 0x00074,
        cp2: 0x00326,
    },
    DecompositionEntry {
        nfc: 0x0021E,
        cp1: 0x00048,
        cp2: 0x0030C,
    },
    DecompositionEntry {
        nfc: 0x0021F,
        cp1: 0x00068,
        cp2: 0x0030C,
    },
    DecompositionEntry {
        nfc: 0x00226,
        cp1: 0x00041,
        cp2: 0x00307,
    },
    DecompositionEntry {
        nfc: 0x00227,
        cp1: 0x00061,
        cp2: 0x00307,
    },
    DecompositionEntry {
        nfc: 0x00228,
        cp1: 0x00045,
        cp2: 0x00327,
    },
    DecompositionEntry {
        nfc: 0x00229,
        cp1: 0x00065,
        cp2: 0x00327,
    },
    DecompositionEntry {
        nfc: 0x0022A,
        cp1: 0x000D6,
        cp2: 0x00304,
    },
    DecompositionEntry {
        nfc: 0x0022B,
        cp1: 0x000F6,
        cp2: 0x00304,
    },
    DecompositionEntry {
        nfc: 0x0022C,
        cp1: 0x000D5,
        cp2: 0x00304,
    },
    DecompositionEntry {
        nfc: 0x0022D,
        cp1: 0x000F5,
        cp2: 0x00304,
    },
    DecompositionEntry {
        nfc: 0x0022E,
        cp1: 0x0004F,
        cp2: 0x00307,
    },
    DecompositionEntry {
        nfc: 0x0022F,
        cp1: 0x0006F,
        cp2: 0x00307,
    },
    DecompositionEntry {
        nfc: 0x00230,
        cp1: 0x0022E,
        cp2: 0x00304,
    },
    DecompositionEntry {
        nfc: 0x00231,
        cp1: 0x0022F,
        cp2: 0x00304,
    },
    DecompositionEntry {
        nfc: 0x00232,
        cp1: 0x00059,
        cp2: 0x00304,
    },
    DecompositionEntry {
        nfc: 0x00233,
        cp1: 0x00079,
        cp2: 0x00304,
    },
    DecompositionEntry {
        nfc: 0x00385,
        cp1: 0x000A8,
        cp2: 0x00301,
    },
    DecompositionEntry {
        nfc: 0x00386,
        cp1: 0x00391,
        cp2: 0x00301,
    },
    DecompositionEntry {
        nfc: 0x00388,
        cp1: 0x00395,
        cp2: 0x00301,
    },
    DecompositionEntry {
        nfc: 0x00389,
        cp1: 0x00397,
        cp2: 0x00301,
    },
    DecompositionEntry {
        nfc: 0x0038A,
        cp1: 0x00399,
        cp2: 0x00301,
    },
    DecompositionEntry {
        nfc: 0x0038C,
        cp1: 0x0039F,
        cp2: 0x00301,
    },
    DecompositionEntry {
        nfc: 0x0038E,
        cp1: 0x003A5,
        cp2: 0x00301,
    },
    DecompositionEntry {
        nfc: 0x0038F,
        cp1: 0x003A9,
        cp2: 0x00301,
    },
    DecompositionEntry {
        nfc: 0x00390,
        cp1: 0x003CA,
        cp2: 0x00301,
    },
    DecompositionEntry {
        nfc: 0x003AA,
        cp1: 0x00399,
        cp2: 0x00308,
    },
    DecompositionEntry {
        nfc: 0x003AB,
        cp1: 0x003A5,
        cp2: 0x00308,
    },
    DecompositionEntry {
        nfc: 0x003AC,
        cp1: 0x003B1,
        cp2: 0x00301,
    },
    DecompositionEntry {
        nfc: 0x003AD,
        cp1: 0x003B5,
        cp2: 0x00301,
    },
    DecompositionEntry {
        nfc: 0x003AE,
        cp1: 0x003B7,
        cp2: 0x00301,
    },
    DecompositionEntry {
        nfc: 0x003AF,
        cp1: 0x003B9,
        cp2: 0x00301,
    },
    DecompositionEntry {
        nfc: 0x003B0,
        cp1: 0x003CB,
        cp2: 0x00301,
    },
    DecompositionEntry {
        nfc: 0x003CA,
        cp1: 0x003B9,
        cp2: 0x00308,
    },
    DecompositionEntry {
        nfc: 0x003CB,
        cp1: 0x003C5,
        cp2: 0x00308,
    },
    DecompositionEntry {
        nfc: 0x003CC,
        cp1: 0x003BF,
        cp2: 0x00301,
    },
    DecompositionEntry {
        nfc: 0x003CD,
        cp1: 0x003C5,
        cp2: 0x00301,
    },
    DecompositionEntry {
        nfc: 0x003CE,
        cp1: 0x003C9,
        cp2: 0x00301,
    },
    DecompositionEntry {
        nfc: 0x003D3,
        cp1: 0x003D2,
        cp2: 0x00301,
    },
    DecompositionEntry {
        nfc: 0x003D4,
        cp1: 0x003D2,
        cp2: 0x00308,
    },
    DecompositionEntry {
        nfc: 0x00400,
        cp1: 0x00415,
        cp2: 0x00300,
    },
    DecompositionEntry {
        nfc: 0x00401,
        cp1: 0x00415,
        cp2: 0x00308,
    },
    DecompositionEntry {
        nfc: 0x00403,
        cp1: 0x00413,
        cp2: 0x00301,
    },
    DecompositionEntry {
        nfc: 0x00407,
        cp1: 0x00406,
        cp2: 0x00308,
    },
    DecompositionEntry {
        nfc: 0x0040C,
        cp1: 0x0041A,
        cp2: 0x00301,
    },
    DecompositionEntry {
        nfc: 0x0040D,
        cp1: 0x00418,
        cp2: 0x00300,
    },
    DecompositionEntry {
        nfc: 0x0040E,
        cp1: 0x00423,
        cp2: 0x00306,
    },
    DecompositionEntry {
        nfc: 0x00419,
        cp1: 0x00418,
        cp2: 0x00306,
    },
    DecompositionEntry {
        nfc: 0x00439,
        cp1: 0x00438,
        cp2: 0x00306,
    },
    DecompositionEntry {
        nfc: 0x00450,
        cp1: 0x00435,
        cp2: 0x00300,
    },
    DecompositionEntry {
        nfc: 0x00451,
        cp1: 0x00435,
        cp2: 0x00308,
    },
    DecompositionEntry {
        nfc: 0x00453,
        cp1: 0x00433,
        cp2: 0x00301,
    },
    DecompositionEntry {
        nfc: 0x00457,
        cp1: 0x00456,
        cp2: 0x00308,
    },
    DecompositionEntry {
        nfc: 0x0045C,
        cp1: 0x0043A,
        cp2: 0x00301,
    },
    DecompositionEntry {
        nfc: 0x0045D,
        cp1: 0x00438,
        cp2: 0x00300,
    },
    DecompositionEntry {
        nfc: 0x0045E,
        cp1: 0x00443,
        cp2: 0x00306,
    },
    DecompositionEntry {
        nfc: 0x00476,
        cp1: 0x00474,
        cp2: 0x0030F,
    },
    DecompositionEntry {
        nfc: 0x00477,
        cp1: 0x00475,
        cp2: 0x0030F,
    },
    DecompositionEntry {
        nfc: 0x004C1,
        cp1: 0x00416,
        cp2: 0x00306,
    },
    DecompositionEntry {
        nfc: 0x004C2,
        cp1: 0x00436,
        cp2: 0x00306,
    },
    DecompositionEntry {
        nfc: 0x004D0,
        cp1: 0x00410,
        cp2: 0x00306,
    },
    DecompositionEntry {
        nfc: 0x004D1,
        cp1: 0x00430,
        cp2: 0x00306,
    },
    DecompositionEntry {
        nfc: 0x004D2,
        cp1: 0x00410,
        cp2: 0x00308,
    },
    DecompositionEntry {
        nfc: 0x004D3,
        cp1: 0x00430,
        cp2: 0x00308,
    },
    DecompositionEntry {
        nfc: 0x004D6,
        cp1: 0x00415,
        cp2: 0x00306,
    },
    DecompositionEntry {
        nfc: 0x004D7,
        cp1: 0x00435,
        cp2: 0x00306,
    },
    DecompositionEntry {
        nfc: 0x004DA,
        cp1: 0x004D8,
        cp2: 0x00308,
    },
    DecompositionEntry {
        nfc: 0x004DB,
        cp1: 0x004D9,
        cp2: 0x00308,
    },
    DecompositionEntry {
        nfc: 0x004DC,
        cp1: 0x00416,
        cp2: 0x00308,
    },
    DecompositionEntry {
        nfc: 0x004DD,
        cp1: 0x00436,
        cp2: 0x00308,
    },
    DecompositionEntry {
        nfc: 0x004DE,
        cp1: 0x00417,
        cp2: 0x00308,
    },
    DecompositionEntry {
        nfc: 0x004DF,
        cp1: 0x00437,
        cp2: 0x00308,
    },
    DecompositionEntry {
        nfc: 0x004E2,
        cp1: 0x00418,
        cp2: 0x00304,
    },
    DecompositionEntry {
        nfc: 0x004E3,
        cp1: 0x00438,
        cp2: 0x00304,
    },
    DecompositionEntry {
        nfc: 0x004E4,
        cp1: 0x00418,
        cp2: 0x00308,
    },
    DecompositionEntry {
        nfc: 0x004E5,
        cp1: 0x00438,
        cp2: 0x00308,
    },
    DecompositionEntry {
        nfc: 0x004E6,
        cp1: 0x0041E,
        cp2: 0x00308,
    },
    DecompositionEntry {
        nfc: 0x004E7,
        cp1: 0x0043E,
        cp2: 0x00308,
    },
    DecompositionEntry {
        nfc: 0x004EA,
        cp1: 0x004E8,
        cp2: 0x00308,
    },
    DecompositionEntry {
        nfc: 0x004EB,
        cp1: 0x004E9,
        cp2: 0x00308,
    },
    DecompositionEntry {
        nfc: 0x004EC,
        cp1: 0x0042D,
        cp2: 0x00308,
    },
    DecompositionEntry {
        nfc: 0x004ED,
        cp1: 0x0044D,
        cp2: 0x00308,
    },
    DecompositionEntry {
        nfc: 0x004EE,
        cp1: 0x00423,
        cp2: 0x00304,
    },
    DecompositionEntry {
        nfc: 0x004EF,
        cp1: 0x00443,
        cp2: 0x00304,
    },
    DecompositionEntry {
        nfc: 0x004F0,
        cp1: 0x00423,
        cp2: 0x00308,
    },
    DecompositionEntry {
        nfc: 0x004F1,
        cp1: 0x00443,
        cp2: 0x00308,
    },
    DecompositionEntry {
        nfc: 0x004F2,
        cp1: 0x00423,
        cp2: 0x0030B,
    },
    DecompositionEntry {
        nfc: 0x004F3,
        cp1: 0x00443,
        cp2: 0x0030B,
    },
    DecompositionEntry {
        nfc: 0x004F4,
        cp1: 0x00427,
        cp2: 0x00308,
    },
    DecompositionEntry {
        nfc: 0x004F5,
        cp1: 0x00447,
        cp2: 0x00308,
    },
    DecompositionEntry {
        nfc: 0x004F8,
        cp1: 0x0042B,
        cp2: 0x00308,
    },
    DecompositionEntry {
        nfc: 0x004F9,
        cp1: 0x0044B,
        cp2: 0x00308,
    },
    DecompositionEntry {
        nfc: 0x00622,
        cp1: 0x00627,
        cp2: 0x00653,
    },
    DecompositionEntry {
        nfc: 0x00623,
        cp1: 0x00627,
        cp2: 0x00654,
    },
    DecompositionEntry {
        nfc: 0x00624,
        cp1: 0x00648,
        cp2: 0x00654,
    },
    DecompositionEntry {
        nfc: 0x00625,
        cp1: 0x00627,
        cp2: 0x00655,
    },
    DecompositionEntry {
        nfc: 0x00626,
        cp1: 0x0064A,
        cp2: 0x00654,
    },
    DecompositionEntry {
        nfc: 0x006C0,
        cp1: 0x006D5,
        cp2: 0x00654,
    },
    DecompositionEntry {
        nfc: 0x006C2,
        cp1: 0x006C1,
        cp2: 0x00654,
    },
    DecompositionEntry {
        nfc: 0x006D3,
        cp1: 0x006D2,
        cp2: 0x00654,
    },
    DecompositionEntry {
        nfc: 0x00929,
        cp1: 0x00928,
        cp2: 0x0093C,
    },
    DecompositionEntry {
        nfc: 0x00931,
        cp1: 0x00930,
        cp2: 0x0093C,
    },
    DecompositionEntry {
        nfc: 0x00934,
        cp1: 0x00933,
        cp2: 0x0093C,
    },
    DecompositionEntry {
        nfc: 0x009CB,
        cp1: 0x009C7,
        cp2: 0x009BE,
    },
    DecompositionEntry {
        nfc: 0x009CC,
        cp1: 0x009C7,
        cp2: 0x009D7,
    },
    DecompositionEntry {
        nfc: 0x00B48,
        cp1: 0x00B47,
        cp2: 0x00B56,
    },
    DecompositionEntry {
        nfc: 0x00B4B,
        cp1: 0x00B47,
        cp2: 0x00B3E,
    },
    DecompositionEntry {
        nfc: 0x00B4C,
        cp1: 0x00B47,
        cp2: 0x00B57,
    },
    DecompositionEntry {
        nfc: 0x00B94,
        cp1: 0x00B92,
        cp2: 0x00BD7,
    },
    DecompositionEntry {
        nfc: 0x00BCA,
        cp1: 0x00BC6,
        cp2: 0x00BBE,
    },
    DecompositionEntry {
        nfc: 0x00BCB,
        cp1: 0x00BC7,
        cp2: 0x00BBE,
    },
    DecompositionEntry {
        nfc: 0x00BCC,
        cp1: 0x00BC6,
        cp2: 0x00BD7,
    },
    DecompositionEntry {
        nfc: 0x00C48,
        cp1: 0x00C46,
        cp2: 0x00C56,
    },
    DecompositionEntry {
        nfc: 0x00CC0,
        cp1: 0x00CBF,
        cp2: 0x00CD5,
    },
    DecompositionEntry {
        nfc: 0x00CC7,
        cp1: 0x00CC6,
        cp2: 0x00CD5,
    },
    DecompositionEntry {
        nfc: 0x00CC8,
        cp1: 0x00CC6,
        cp2: 0x00CD6,
    },
    DecompositionEntry {
        nfc: 0x00CCA,
        cp1: 0x00CC6,
        cp2: 0x00CC2,
    },
    DecompositionEntry {
        nfc: 0x00CCB,
        cp1: 0x00CCA,
        cp2: 0x00CD5,
    },
    DecompositionEntry {
        nfc: 0x00D4A,
        cp1: 0x00D46,
        cp2: 0x00D3E,
    },
    DecompositionEntry {
        nfc: 0x00D4B,
        cp1: 0x00D47,
        cp2: 0x00D3E,
    },
    DecompositionEntry {
        nfc: 0x00D4C,
        cp1: 0x00D46,
        cp2: 0x00D57,
    },
    DecompositionEntry {
        nfc: 0x00DDA,
        cp1: 0x00DD9,
        cp2: 0x00DCA,
    },
    DecompositionEntry {
        nfc: 0x00DDC,
        cp1: 0x00DD9,
        cp2: 0x00DCF,
    },
    DecompositionEntry {
        nfc: 0x00DDD,
        cp1: 0x00DDC,
        cp2: 0x00DCA,
    },
    DecompositionEntry {
        nfc: 0x00DDE,
        cp1: 0x00DD9,
        cp2: 0x00DDF,
    },
    DecompositionEntry {
        nfc: 0x01026,
        cp1: 0x01025,
        cp2: 0x0102E,
    },
    DecompositionEntry {
        nfc: 0x01B06,
        cp1: 0x01B05,
        cp2: 0x01B35,
    },
    DecompositionEntry {
        nfc: 0x01B08,
        cp1: 0x01B07,
        cp2: 0x01B35,
    },
    DecompositionEntry {
        nfc: 0x01B0A,
        cp1: 0x01B09,
        cp2: 0x01B35,
    },
    DecompositionEntry {
        nfc: 0x01B0C,
        cp1: 0x01B0B,
        cp2: 0x01B35,
    },
    DecompositionEntry {
        nfc: 0x01B0E,
        cp1: 0x01B0D,
        cp2: 0x01B35,
    },
    DecompositionEntry {
        nfc: 0x01B12,
        cp1: 0x01B11,
        cp2: 0x01B35,
    },
    DecompositionEntry {
        nfc: 0x01B3B,
        cp1: 0x01B3A,
        cp2: 0x01B35,
    },
    DecompositionEntry {
        nfc: 0x01B3D,
        cp1: 0x01B3C,
        cp2: 0x01B35,
    },
    DecompositionEntry {
        nfc: 0x01B40,
        cp1: 0x01B3E,
        cp2: 0x01B35,
    },
    DecompositionEntry {
        nfc: 0x01B41,
        cp1: 0x01B3F,
        cp2: 0x01B35,
    },
    DecompositionEntry {
        nfc: 0x01B43,
        cp1: 0x01B42,
        cp2: 0x01B35,
    },
    DecompositionEntry {
        nfc: 0x01E00,
        cp1: 0x00041,
        cp2: 0x00325,
    },
    DecompositionEntry {
        nfc: 0x01E01,
        cp1: 0x00061,
        cp2: 0x00325,
    },
    DecompositionEntry {
        nfc: 0x01E02,
        cp1: 0x00042,
        cp2: 0x00307,
    },
    DecompositionEntry {
        nfc: 0x01E03,
        cp1: 0x00062,
        cp2: 0x00307,
    },
    DecompositionEntry {
        nfc: 0x01E04,
        cp1: 0x00042,
        cp2: 0x00323,
    },
    DecompositionEntry {
        nfc: 0x01E05,
        cp1: 0x00062,
        cp2: 0x00323,
    },
    DecompositionEntry {
        nfc: 0x01E06,
        cp1: 0x00042,
        cp2: 0x00331,
    },
    DecompositionEntry {
        nfc: 0x01E07,
        cp1: 0x00062,
        cp2: 0x00331,
    },
    DecompositionEntry {
        nfc: 0x01E08,
        cp1: 0x000C7,
        cp2: 0x00301,
    },
    DecompositionEntry {
        nfc: 0x01E09,
        cp1: 0x000E7,
        cp2: 0x00301,
    },
    DecompositionEntry {
        nfc: 0x01E0A,
        cp1: 0x00044,
        cp2: 0x00307,
    },
    DecompositionEntry {
        nfc: 0x01E0B,
        cp1: 0x00064,
        cp2: 0x00307,
    },
    DecompositionEntry {
        nfc: 0x01E0C,
        cp1: 0x00044,
        cp2: 0x00323,
    },
    DecompositionEntry {
        nfc: 0x01E0D,
        cp1: 0x00064,
        cp2: 0x00323,
    },
    DecompositionEntry {
        nfc: 0x01E0E,
        cp1: 0x00044,
        cp2: 0x00331,
    },
    DecompositionEntry {
        nfc: 0x01E0F,
        cp1: 0x00064,
        cp2: 0x00331,
    },
    DecompositionEntry {
        nfc: 0x01E10,
        cp1: 0x00044,
        cp2: 0x00327,
    },
    DecompositionEntry {
        nfc: 0x01E11,
        cp1: 0x00064,
        cp2: 0x00327,
    },
    DecompositionEntry {
        nfc: 0x01E12,
        cp1: 0x00044,
        cp2: 0x0032D,
    },
    DecompositionEntry {
        nfc: 0x01E13,
        cp1: 0x00064,
        cp2: 0x0032D,
    },
    DecompositionEntry {
        nfc: 0x01E14,
        cp1: 0x00112,
        cp2: 0x00300,
    },
    DecompositionEntry {
        nfc: 0x01E15,
        cp1: 0x00113,
        cp2: 0x00300,
    },
    DecompositionEntry {
        nfc: 0x01E16,
        cp1: 0x00112,
        cp2: 0x00301,
    },
    DecompositionEntry {
        nfc: 0x01E17,
        cp1: 0x00113,
        cp2: 0x00301,
    },
    DecompositionEntry {
        nfc: 0x01E18,
        cp1: 0x00045,
        cp2: 0x0032D,
    },
    DecompositionEntry {
        nfc: 0x01E19,
        cp1: 0x00065,
        cp2: 0x0032D,
    },
    DecompositionEntry {
        nfc: 0x01E1A,
        cp1: 0x00045,
        cp2: 0x00330,
    },
    DecompositionEntry {
        nfc: 0x01E1B,
        cp1: 0x00065,
        cp2: 0x00330,
    },
    DecompositionEntry {
        nfc: 0x01E1C,
        cp1: 0x00228,
        cp2: 0x00306,
    },
    DecompositionEntry {
        nfc: 0x01E1D,
        cp1: 0x00229,
        cp2: 0x00306,
    },
    DecompositionEntry {
        nfc: 0x01E1E,
        cp1: 0x00046,
        cp2: 0x00307,
    },
    DecompositionEntry {
        nfc: 0x01E1F,
        cp1: 0x00066,
        cp2: 0x00307,
    },
    DecompositionEntry {
        nfc: 0x01E20,
        cp1: 0x00047,
        cp2: 0x00304,
    },
    DecompositionEntry {
        nfc: 0x01E21,
        cp1: 0x00067,
        cp2: 0x00304,
    },
    DecompositionEntry {
        nfc: 0x01E22,
        cp1: 0x00048,
        cp2: 0x00307,
    },
    DecompositionEntry {
        nfc: 0x01E23,
        cp1: 0x00068,
        cp2: 0x00307,
    },
    DecompositionEntry {
        nfc: 0x01E24,
        cp1: 0x00048,
        cp2: 0x00323,
    },
    DecompositionEntry {
        nfc: 0x01E25,
        cp1: 0x00068,
        cp2: 0x00323,
    },
    DecompositionEntry {
        nfc: 0x01E26,
        cp1: 0x00048,
        cp2: 0x00308,
    },
    DecompositionEntry {
        nfc: 0x01E27,
        cp1: 0x00068,
        cp2: 0x00308,
    },
    DecompositionEntry {
        nfc: 0x01E28,
        cp1: 0x00048,
        cp2: 0x00327,
    },
    DecompositionEntry {
        nfc: 0x01E29,
        cp1: 0x00068,
        cp2: 0x00327,
    },
    DecompositionEntry {
        nfc: 0x01E2A,
        cp1: 0x00048,
        cp2: 0x0032E,
    },
    DecompositionEntry {
        nfc: 0x01E2B,
        cp1: 0x00068,
        cp2: 0x0032E,
    },
    DecompositionEntry {
        nfc: 0x01E2C,
        cp1: 0x00049,
        cp2: 0x00330,
    },
    DecompositionEntry {
        nfc: 0x01E2D,
        cp1: 0x00069,
        cp2: 0x00330,
    },
    DecompositionEntry {
        nfc: 0x01E2E,
        cp1: 0x000CF,
        cp2: 0x00301,
    },
    DecompositionEntry {
        nfc: 0x01E2F,
        cp1: 0x000EF,
        cp2: 0x00301,
    },
    DecompositionEntry {
        nfc: 0x01E30,
        cp1: 0x0004B,
        cp2: 0x00301,
    },
    DecompositionEntry {
        nfc: 0x01E31,
        cp1: 0x0006B,
        cp2: 0x00301,
    },
    DecompositionEntry {
        nfc: 0x01E32,
        cp1: 0x0004B,
        cp2: 0x00323,
    },
    DecompositionEntry {
        nfc: 0x01E33,
        cp1: 0x0006B,
        cp2: 0x00323,
    },
    DecompositionEntry {
        nfc: 0x01E34,
        cp1: 0x0004B,
        cp2: 0x00331,
    },
    DecompositionEntry {
        nfc: 0x01E35,
        cp1: 0x0006B,
        cp2: 0x00331,
    },
    DecompositionEntry {
        nfc: 0x01E36,
        cp1: 0x0004C,
        cp2: 0x00323,
    },
    DecompositionEntry {
        nfc: 0x01E37,
        cp1: 0x0006C,
        cp2: 0x00323,
    },
    DecompositionEntry {
        nfc: 0x01E38,
        cp1: 0x01E36,
        cp2: 0x00304,
    },
    DecompositionEntry {
        nfc: 0x01E39,
        cp1: 0x01E37,
        cp2: 0x00304,
    },
    DecompositionEntry {
        nfc: 0x01E3A,
        cp1: 0x0004C,
        cp2: 0x00331,
    },
    DecompositionEntry {
        nfc: 0x01E3B,
        cp1: 0x0006C,
        cp2: 0x00331,
    },
    DecompositionEntry {
        nfc: 0x01E3C,
        cp1: 0x0004C,
        cp2: 0x0032D,
    },
    DecompositionEntry {
        nfc: 0x01E3D,
        cp1: 0x0006C,
        cp2: 0x0032D,
    },
    DecompositionEntry {
        nfc: 0x01E3E,
        cp1: 0x0004D,
        cp2: 0x00301,
    },
    DecompositionEntry {
        nfc: 0x01E3F,
        cp1: 0x0006D,
        cp2: 0x00301,
    },
    DecompositionEntry {
        nfc: 0x01E40,
        cp1: 0x0004D,
        cp2: 0x00307,
    },
    DecompositionEntry {
        nfc: 0x01E41,
        cp1: 0x0006D,
        cp2: 0x00307,
    },
    DecompositionEntry {
        nfc: 0x01E42,
        cp1: 0x0004D,
        cp2: 0x00323,
    },
    DecompositionEntry {
        nfc: 0x01E43,
        cp1: 0x0006D,
        cp2: 0x00323,
    },
    DecompositionEntry {
        nfc: 0x01E44,
        cp1: 0x0004E,
        cp2: 0x00307,
    },
    DecompositionEntry {
        nfc: 0x01E45,
        cp1: 0x0006E,
        cp2: 0x00307,
    },
    DecompositionEntry {
        nfc: 0x01E46,
        cp1: 0x0004E,
        cp2: 0x00323,
    },
    DecompositionEntry {
        nfc: 0x01E47,
        cp1: 0x0006E,
        cp2: 0x00323,
    },
    DecompositionEntry {
        nfc: 0x01E48,
        cp1: 0x0004E,
        cp2: 0x00331,
    },
    DecompositionEntry {
        nfc: 0x01E49,
        cp1: 0x0006E,
        cp2: 0x00331,
    },
    DecompositionEntry {
        nfc: 0x01E4A,
        cp1: 0x0004E,
        cp2: 0x0032D,
    },
    DecompositionEntry {
        nfc: 0x01E4B,
        cp1: 0x0006E,
        cp2: 0x0032D,
    },
    DecompositionEntry {
        nfc: 0x01E4C,
        cp1: 0x000D5,
        cp2: 0x00301,
    },
    DecompositionEntry {
        nfc: 0x01E4D,
        cp1: 0x000F5,
        cp2: 0x00301,
    },
    DecompositionEntry {
        nfc: 0x01E4E,
        cp1: 0x000D5,
        cp2: 0x00308,
    },
    DecompositionEntry {
        nfc: 0x01E4F,
        cp1: 0x000F5,
        cp2: 0x00308,
    },
    DecompositionEntry {
        nfc: 0x01E50,
        cp1: 0x0014C,
        cp2: 0x00300,
    },
    DecompositionEntry {
        nfc: 0x01E51,
        cp1: 0x0014D,
        cp2: 0x00300,
    },
    DecompositionEntry {
        nfc: 0x01E52,
        cp1: 0x0014C,
        cp2: 0x00301,
    },
    DecompositionEntry {
        nfc: 0x01E53,
        cp1: 0x0014D,
        cp2: 0x00301,
    },
    DecompositionEntry {
        nfc: 0x01E54,
        cp1: 0x00050,
        cp2: 0x00301,
    },
    DecompositionEntry {
        nfc: 0x01E55,
        cp1: 0x00070,
        cp2: 0x00301,
    },
    DecompositionEntry {
        nfc: 0x01E56,
        cp1: 0x00050,
        cp2: 0x00307,
    },
    DecompositionEntry {
        nfc: 0x01E57,
        cp1: 0x00070,
        cp2: 0x00307,
    },
    DecompositionEntry {
        nfc: 0x01E58,
        cp1: 0x00052,
        cp2: 0x00307,
    },
    DecompositionEntry {
        nfc: 0x01E59,
        cp1: 0x00072,
        cp2: 0x00307,
    },
    DecompositionEntry {
        nfc: 0x01E5A,
        cp1: 0x00052,
        cp2: 0x00323,
    },
    DecompositionEntry {
        nfc: 0x01E5B,
        cp1: 0x00072,
        cp2: 0x00323,
    },
    DecompositionEntry {
        nfc: 0x01E5C,
        cp1: 0x01E5A,
        cp2: 0x00304,
    },
    DecompositionEntry {
        nfc: 0x01E5D,
        cp1: 0x01E5B,
        cp2: 0x00304,
    },
    DecompositionEntry {
        nfc: 0x01E5E,
        cp1: 0x00052,
        cp2: 0x00331,
    },
    DecompositionEntry {
        nfc: 0x01E5F,
        cp1: 0x00072,
        cp2: 0x00331,
    },
    DecompositionEntry {
        nfc: 0x01E60,
        cp1: 0x00053,
        cp2: 0x00307,
    },
    DecompositionEntry {
        nfc: 0x01E61,
        cp1: 0x00073,
        cp2: 0x00307,
    },
    DecompositionEntry {
        nfc: 0x01E62,
        cp1: 0x00053,
        cp2: 0x00323,
    },
    DecompositionEntry {
        nfc: 0x01E63,
        cp1: 0x00073,
        cp2: 0x00323,
    },
    DecompositionEntry {
        nfc: 0x01E64,
        cp1: 0x0015A,
        cp2: 0x00307,
    },
    DecompositionEntry {
        nfc: 0x01E65,
        cp1: 0x0015B,
        cp2: 0x00307,
    },
    DecompositionEntry {
        nfc: 0x01E66,
        cp1: 0x00160,
        cp2: 0x00307,
    },
    DecompositionEntry {
        nfc: 0x01E67,
        cp1: 0x00161,
        cp2: 0x00307,
    },
    DecompositionEntry {
        nfc: 0x01E68,
        cp1: 0x01E62,
        cp2: 0x00307,
    },
    DecompositionEntry {
        nfc: 0x01E69,
        cp1: 0x01E63,
        cp2: 0x00307,
    },
    DecompositionEntry {
        nfc: 0x01E6A,
        cp1: 0x00054,
        cp2: 0x00307,
    },
    DecompositionEntry {
        nfc: 0x01E6B,
        cp1: 0x00074,
        cp2: 0x00307,
    },
    DecompositionEntry {
        nfc: 0x01E6C,
        cp1: 0x00054,
        cp2: 0x00323,
    },
    DecompositionEntry {
        nfc: 0x01E6D,
        cp1: 0x00074,
        cp2: 0x00323,
    },
    DecompositionEntry {
        nfc: 0x01E6E,
        cp1: 0x00054,
        cp2: 0x00331,
    },
    DecompositionEntry {
        nfc: 0x01E6F,
        cp1: 0x00074,
        cp2: 0x00331,
    },
    DecompositionEntry {
        nfc: 0x01E70,
        cp1: 0x00054,
        cp2: 0x0032D,
    },
    DecompositionEntry {
        nfc: 0x01E71,
        cp1: 0x00074,
        cp2: 0x0032D,
    },
    DecompositionEntry {
        nfc: 0x01E72,
        cp1: 0x00055,
        cp2: 0x00324,
    },
    DecompositionEntry {
        nfc: 0x01E73,
        cp1: 0x00075,
        cp2: 0x00324,
    },
    DecompositionEntry {
        nfc: 0x01E74,
        cp1: 0x00055,
        cp2: 0x00330,
    },
    DecompositionEntry {
        nfc: 0x01E75,
        cp1: 0x00075,
        cp2: 0x00330,
    },
    DecompositionEntry {
        nfc: 0x01E76,
        cp1: 0x00055,
        cp2: 0x0032D,
    },
    DecompositionEntry {
        nfc: 0x01E77,
        cp1: 0x00075,
        cp2: 0x0032D,
    },
    DecompositionEntry {
        nfc: 0x01E78,
        cp1: 0x00168,
        cp2: 0x00301,
    },
    DecompositionEntry {
        nfc: 0x01E79,
        cp1: 0x00169,
        cp2: 0x00301,
    },
    DecompositionEntry {
        nfc: 0x01E7A,
        cp1: 0x0016A,
        cp2: 0x00308,
    },
    DecompositionEntry {
        nfc: 0x01E7B,
        cp1: 0x0016B,
        cp2: 0x00308,
    },
    DecompositionEntry {
        nfc: 0x01E7C,
        cp1: 0x00056,
        cp2: 0x00303,
    },
    DecompositionEntry {
        nfc: 0x01E7D,
        cp1: 0x00076,
        cp2: 0x00303,
    },
    DecompositionEntry {
        nfc: 0x01E7E,
        cp1: 0x00056,
        cp2: 0x00323,
    },
    DecompositionEntry {
        nfc: 0x01E7F,
        cp1: 0x00076,
        cp2: 0x00323,
    },
    DecompositionEntry {
        nfc: 0x01E80,
        cp1: 0x00057,
        cp2: 0x00300,
    },
    DecompositionEntry {
        nfc: 0x01E81,
        cp1: 0x00077,
        cp2: 0x00300,
    },
    DecompositionEntry {
        nfc: 0x01E82,
        cp1: 0x00057,
        cp2: 0x00301,
    },
    DecompositionEntry {
        nfc: 0x01E83,
        cp1: 0x00077,
        cp2: 0x00301,
    },
    DecompositionEntry {
        nfc: 0x01E84,
        cp1: 0x00057,
        cp2: 0x00308,
    },
    DecompositionEntry {
        nfc: 0x01E85,
        cp1: 0x00077,
        cp2: 0x00308,
    },
    DecompositionEntry {
        nfc: 0x01E86,
        cp1: 0x00057,
        cp2: 0x00307,
    },
    DecompositionEntry {
        nfc: 0x01E87,
        cp1: 0x00077,
        cp2: 0x00307,
    },
    DecompositionEntry {
        nfc: 0x01E88,
        cp1: 0x00057,
        cp2: 0x00323,
    },
    DecompositionEntry {
        nfc: 0x01E89,
        cp1: 0x00077,
        cp2: 0x00323,
    },
    DecompositionEntry {
        nfc: 0x01E8A,
        cp1: 0x00058,
        cp2: 0x00307,
    },
    DecompositionEntry {
        nfc: 0x01E8B,
        cp1: 0x00078,
        cp2: 0x00307,
    },
    DecompositionEntry {
        nfc: 0x01E8C,
        cp1: 0x00058,
        cp2: 0x00308,
    },
    DecompositionEntry {
        nfc: 0x01E8D,
        cp1: 0x00078,
        cp2: 0x00308,
    },
    DecompositionEntry {
        nfc: 0x01E8E,
        cp1: 0x00059,
        cp2: 0x00307,
    },
    DecompositionEntry {
        nfc: 0x01E8F,
        cp1: 0x00079,
        cp2: 0x00307,
    },
    DecompositionEntry {
        nfc: 0x01E90,
        cp1: 0x0005A,
        cp2: 0x00302,
    },
    DecompositionEntry {
        nfc: 0x01E91,
        cp1: 0x0007A,
        cp2: 0x00302,
    },
    DecompositionEntry {
        nfc: 0x01E92,
        cp1: 0x0005A,
        cp2: 0x00323,
    },
    DecompositionEntry {
        nfc: 0x01E93,
        cp1: 0x0007A,
        cp2: 0x00323,
    },
    DecompositionEntry {
        nfc: 0x01E94,
        cp1: 0x0005A,
        cp2: 0x00331,
    },
    DecompositionEntry {
        nfc: 0x01E95,
        cp1: 0x0007A,
        cp2: 0x00331,
    },
    DecompositionEntry {
        nfc: 0x01E96,
        cp1: 0x00068,
        cp2: 0x00331,
    },
    DecompositionEntry {
        nfc: 0x01E97,
        cp1: 0x00074,
        cp2: 0x00308,
    },
    DecompositionEntry {
        nfc: 0x01E98,
        cp1: 0x00077,
        cp2: 0x0030A,
    },
    DecompositionEntry {
        nfc: 0x01E99,
        cp1: 0x00079,
        cp2: 0x0030A,
    },
    DecompositionEntry {
        nfc: 0x01E9B,
        cp1: 0x0017F,
        cp2: 0x00307,
    },
    DecompositionEntry {
        nfc: 0x01EA0,
        cp1: 0x00041,
        cp2: 0x00323,
    },
    DecompositionEntry {
        nfc: 0x01EA1,
        cp1: 0x00061,
        cp2: 0x00323,
    },
    DecompositionEntry {
        nfc: 0x01EA2,
        cp1: 0x00041,
        cp2: 0x00309,
    },
    DecompositionEntry {
        nfc: 0x01EA3,
        cp1: 0x00061,
        cp2: 0x00309,
    },
    DecompositionEntry {
        nfc: 0x01EA4,
        cp1: 0x000C2,
        cp2: 0x00301,
    },
    DecompositionEntry {
        nfc: 0x01EA5,
        cp1: 0x000E2,
        cp2: 0x00301,
    },
    DecompositionEntry {
        nfc: 0x01EA6,
        cp1: 0x000C2,
        cp2: 0x00300,
    },
    DecompositionEntry {
        nfc: 0x01EA7,
        cp1: 0x000E2,
        cp2: 0x00300,
    },
    DecompositionEntry {
        nfc: 0x01EA8,
        cp1: 0x000C2,
        cp2: 0x00309,
    },
    DecompositionEntry {
        nfc: 0x01EA9,
        cp1: 0x000E2,
        cp2: 0x00309,
    },
    DecompositionEntry {
        nfc: 0x01EAA,
        cp1: 0x000C2,
        cp2: 0x00303,
    },
    DecompositionEntry {
        nfc: 0x01EAB,
        cp1: 0x000E2,
        cp2: 0x00303,
    },
    DecompositionEntry {
        nfc: 0x01EAC,
        cp1: 0x01EA0,
        cp2: 0x00302,
    },
    DecompositionEntry {
        nfc: 0x01EAD,
        cp1: 0x01EA1,
        cp2: 0x00302,
    },
    DecompositionEntry {
        nfc: 0x01EAE,
        cp1: 0x00102,
        cp2: 0x00301,
    },
    DecompositionEntry {
        nfc: 0x01EAF,
        cp1: 0x00103,
        cp2: 0x00301,
    },
    DecompositionEntry {
        nfc: 0x01EB0,
        cp1: 0x00102,
        cp2: 0x00300,
    },
    DecompositionEntry {
        nfc: 0x01EB1,
        cp1: 0x00103,
        cp2: 0x00300,
    },
    DecompositionEntry {
        nfc: 0x01EB2,
        cp1: 0x00102,
        cp2: 0x00309,
    },
    DecompositionEntry {
        nfc: 0x01EB3,
        cp1: 0x00103,
        cp2: 0x00309,
    },
    DecompositionEntry {
        nfc: 0x01EB4,
        cp1: 0x00102,
        cp2: 0x00303,
    },
    DecompositionEntry {
        nfc: 0x01EB5,
        cp1: 0x00103,
        cp2: 0x00303,
    },
    DecompositionEntry {
        nfc: 0x01EB6,
        cp1: 0x01EA0,
        cp2: 0x00306,
    },
    DecompositionEntry {
        nfc: 0x01EB7,
        cp1: 0x01EA1,
        cp2: 0x00306,
    },
    DecompositionEntry {
        nfc: 0x01EB8,
        cp1: 0x00045,
        cp2: 0x00323,
    },
    DecompositionEntry {
        nfc: 0x01EB9,
        cp1: 0x00065,
        cp2: 0x00323,
    },
    DecompositionEntry {
        nfc: 0x01EBA,
        cp1: 0x00045,
        cp2: 0x00309,
    },
    DecompositionEntry {
        nfc: 0x01EBB,
        cp1: 0x00065,
        cp2: 0x00309,
    },
    DecompositionEntry {
        nfc: 0x01EBC,
        cp1: 0x00045,
        cp2: 0x00303,
    },
    DecompositionEntry {
        nfc: 0x01EBD,
        cp1: 0x00065,
        cp2: 0x00303,
    },
    DecompositionEntry {
        nfc: 0x01EBE,
        cp1: 0x000CA,
        cp2: 0x00301,
    },
    DecompositionEntry {
        nfc: 0x01EBF,
        cp1: 0x000EA,
        cp2: 0x00301,
    },
    DecompositionEntry {
        nfc: 0x01EC0,
        cp1: 0x000CA,
        cp2: 0x00300,
    },
    DecompositionEntry {
        nfc: 0x01EC1,
        cp1: 0x000EA,
        cp2: 0x00300,
    },
    DecompositionEntry {
        nfc: 0x01EC2,
        cp1: 0x000CA,
        cp2: 0x00309,
    },
    DecompositionEntry {
        nfc: 0x01EC3,
        cp1: 0x000EA,
        cp2: 0x00309,
    },
    DecompositionEntry {
        nfc: 0x01EC4,
        cp1: 0x000CA,
        cp2: 0x00303,
    },
    DecompositionEntry {
        nfc: 0x01EC5,
        cp1: 0x000EA,
        cp2: 0x00303,
    },
    DecompositionEntry {
        nfc: 0x01EC6,
        cp1: 0x01EB8,
        cp2: 0x00302,
    },
    DecompositionEntry {
        nfc: 0x01EC7,
        cp1: 0x01EB9,
        cp2: 0x00302,
    },
    DecompositionEntry {
        nfc: 0x01EC8,
        cp1: 0x00049,
        cp2: 0x00309,
    },
    DecompositionEntry {
        nfc: 0x01EC9,
        cp1: 0x00069,
        cp2: 0x00309,
    },
    DecompositionEntry {
        nfc: 0x01ECA,
        cp1: 0x00049,
        cp2: 0x00323,
    },
    DecompositionEntry {
        nfc: 0x01ECB,
        cp1: 0x00069,
        cp2: 0x00323,
    },
    DecompositionEntry {
        nfc: 0x01ECC,
        cp1: 0x0004F,
        cp2: 0x00323,
    },
    DecompositionEntry {
        nfc: 0x01ECD,
        cp1: 0x0006F,
        cp2: 0x00323,
    },
    DecompositionEntry {
        nfc: 0x01ECE,
        cp1: 0x0004F,
        cp2: 0x00309,
    },
    DecompositionEntry {
        nfc: 0x01ECF,
        cp1: 0x0006F,
        cp2: 0x00309,
    },
    DecompositionEntry {
        nfc: 0x01ED0,
        cp1: 0x000D4,
        cp2: 0x00301,
    },
    DecompositionEntry {
        nfc: 0x01ED1,
        cp1: 0x000F4,
        cp2: 0x00301,
    },
    DecompositionEntry {
        nfc: 0x01ED2,
        cp1: 0x000D4,
        cp2: 0x00300,
    },
    DecompositionEntry {
        nfc: 0x01ED3,
        cp1: 0x000F4,
        cp2: 0x00300,
    },
    DecompositionEntry {
        nfc: 0x01ED4,
        cp1: 0x000D4,
        cp2: 0x00309,
    },
    DecompositionEntry {
        nfc: 0x01ED5,
        cp1: 0x000F4,
        cp2: 0x00309,
    },
    DecompositionEntry {
        nfc: 0x01ED6,
        cp1: 0x000D4,
        cp2: 0x00303,
    },
    DecompositionEntry {
        nfc: 0x01ED7,
        cp1: 0x000F4,
        cp2: 0x00303,
    },
    DecompositionEntry {
        nfc: 0x01ED8,
        cp1: 0x01ECC,
        cp2: 0x00302,
    },
    DecompositionEntry {
        nfc: 0x01ED9,
        cp1: 0x01ECD,
        cp2: 0x00302,
    },
    DecompositionEntry {
        nfc: 0x01EDA,
        cp1: 0x001A0,
        cp2: 0x00301,
    },
    DecompositionEntry {
        nfc: 0x01EDB,
        cp1: 0x001A1,
        cp2: 0x00301,
    },
    DecompositionEntry {
        nfc: 0x01EDC,
        cp1: 0x001A0,
        cp2: 0x00300,
    },
    DecompositionEntry {
        nfc: 0x01EDD,
        cp1: 0x001A1,
        cp2: 0x00300,
    },
    DecompositionEntry {
        nfc: 0x01EDE,
        cp1: 0x001A0,
        cp2: 0x00309,
    },
    DecompositionEntry {
        nfc: 0x01EDF,
        cp1: 0x001A1,
        cp2: 0x00309,
    },
    DecompositionEntry {
        nfc: 0x01EE0,
        cp1: 0x001A0,
        cp2: 0x00303,
    },
    DecompositionEntry {
        nfc: 0x01EE1,
        cp1: 0x001A1,
        cp2: 0x00303,
    },
    DecompositionEntry {
        nfc: 0x01EE2,
        cp1: 0x001A0,
        cp2: 0x00323,
    },
    DecompositionEntry {
        nfc: 0x01EE3,
        cp1: 0x001A1,
        cp2: 0x00323,
    },
    DecompositionEntry {
        nfc: 0x01EE4,
        cp1: 0x00055,
        cp2: 0x00323,
    },
    DecompositionEntry {
        nfc: 0x01EE5,
        cp1: 0x00075,
        cp2: 0x00323,
    },
    DecompositionEntry {
        nfc: 0x01EE6,
        cp1: 0x00055,
        cp2: 0x00309,
    },
    DecompositionEntry {
        nfc: 0x01EE7,
        cp1: 0x00075,
        cp2: 0x00309,
    },
    DecompositionEntry {
        nfc: 0x01EE8,
        cp1: 0x001AF,
        cp2: 0x00301,
    },
    DecompositionEntry {
        nfc: 0x01EE9,
        cp1: 0x001B0,
        cp2: 0x00301,
    },
    DecompositionEntry {
        nfc: 0x01EEA,
        cp1: 0x001AF,
        cp2: 0x00300,
    },
    DecompositionEntry {
        nfc: 0x01EEB,
        cp1: 0x001B0,
        cp2: 0x00300,
    },
    DecompositionEntry {
        nfc: 0x01EEC,
        cp1: 0x001AF,
        cp2: 0x00309,
    },
    DecompositionEntry {
        nfc: 0x01EED,
        cp1: 0x001B0,
        cp2: 0x00309,
    },
    DecompositionEntry {
        nfc: 0x01EEE,
        cp1: 0x001AF,
        cp2: 0x00303,
    },
    DecompositionEntry {
        nfc: 0x01EEF,
        cp1: 0x001B0,
        cp2: 0x00303,
    },
    DecompositionEntry {
        nfc: 0x01EF0,
        cp1: 0x001AF,
        cp2: 0x00323,
    },
    DecompositionEntry {
        nfc: 0x01EF1,
        cp1: 0x001B0,
        cp2: 0x00323,
    },
    DecompositionEntry {
        nfc: 0x01EF2,
        cp1: 0x00059,
        cp2: 0x00300,
    },
    DecompositionEntry {
        nfc: 0x01EF3,
        cp1: 0x00079,
        cp2: 0x00300,
    },
    DecompositionEntry {
        nfc: 0x01EF4,
        cp1: 0x00059,
        cp2: 0x00323,
    },
    DecompositionEntry {
        nfc: 0x01EF5,
        cp1: 0x00079,
        cp2: 0x00323,
    },
    DecompositionEntry {
        nfc: 0x01EF6,
        cp1: 0x00059,
        cp2: 0x00309,
    },
    DecompositionEntry {
        nfc: 0x01EF7,
        cp1: 0x00079,
        cp2: 0x00309,
    },
    DecompositionEntry {
        nfc: 0x01EF8,
        cp1: 0x00059,
        cp2: 0x00303,
    },
    DecompositionEntry {
        nfc: 0x01EF9,
        cp1: 0x00079,
        cp2: 0x00303,
    },
    DecompositionEntry {
        nfc: 0x01F00,
        cp1: 0x003B1,
        cp2: 0x00313,
    },
    DecompositionEntry {
        nfc: 0x01F01,
        cp1: 0x003B1,
        cp2: 0x00314,
    },
    DecompositionEntry {
        nfc: 0x01F02,
        cp1: 0x01F00,
        cp2: 0x00300,
    },
    DecompositionEntry {
        nfc: 0x01F03,
        cp1: 0x01F01,
        cp2: 0x00300,
    },
    DecompositionEntry {
        nfc: 0x01F04,
        cp1: 0x01F00,
        cp2: 0x00301,
    },
    DecompositionEntry {
        nfc: 0x01F05,
        cp1: 0x01F01,
        cp2: 0x00301,
    },
    DecompositionEntry {
        nfc: 0x01F06,
        cp1: 0x01F00,
        cp2: 0x00342,
    },
    DecompositionEntry {
        nfc: 0x01F07,
        cp1: 0x01F01,
        cp2: 0x00342,
    },
    DecompositionEntry {
        nfc: 0x01F08,
        cp1: 0x00391,
        cp2: 0x00313,
    },
    DecompositionEntry {
        nfc: 0x01F09,
        cp1: 0x00391,
        cp2: 0x00314,
    },
    DecompositionEntry {
        nfc: 0x01F0A,
        cp1: 0x01F08,
        cp2: 0x00300,
    },
    DecompositionEntry {
        nfc: 0x01F0B,
        cp1: 0x01F09,
        cp2: 0x00300,
    },
    DecompositionEntry {
        nfc: 0x01F0C,
        cp1: 0x01F08,
        cp2: 0x00301,
    },
    DecompositionEntry {
        nfc: 0x01F0D,
        cp1: 0x01F09,
        cp2: 0x00301,
    },
    DecompositionEntry {
        nfc: 0x01F0E,
        cp1: 0x01F08,
        cp2: 0x00342,
    },
    DecompositionEntry {
        nfc: 0x01F0F,
        cp1: 0x01F09,
        cp2: 0x00342,
    },
    DecompositionEntry {
        nfc: 0x01F10,
        cp1: 0x003B5,
        cp2: 0x00313,
    },
    DecompositionEntry {
        nfc: 0x01F11,
        cp1: 0x003B5,
        cp2: 0x00314,
    },
    DecompositionEntry {
        nfc: 0x01F12,
        cp1: 0x01F10,
        cp2: 0x00300,
    },
    DecompositionEntry {
        nfc: 0x01F13,
        cp1: 0x01F11,
        cp2: 0x00300,
    },
    DecompositionEntry {
        nfc: 0x01F14,
        cp1: 0x01F10,
        cp2: 0x00301,
    },
    DecompositionEntry {
        nfc: 0x01F15,
        cp1: 0x01F11,
        cp2: 0x00301,
    },
    DecompositionEntry {
        nfc: 0x01F18,
        cp1: 0x00395,
        cp2: 0x00313,
    },
    DecompositionEntry {
        nfc: 0x01F19,
        cp1: 0x00395,
        cp2: 0x00314,
    },
    DecompositionEntry {
        nfc: 0x01F1A,
        cp1: 0x01F18,
        cp2: 0x00300,
    },
    DecompositionEntry {
        nfc: 0x01F1B,
        cp1: 0x01F19,
        cp2: 0x00300,
    },
    DecompositionEntry {
        nfc: 0x01F1C,
        cp1: 0x01F18,
        cp2: 0x00301,
    },
    DecompositionEntry {
        nfc: 0x01F1D,
        cp1: 0x01F19,
        cp2: 0x00301,
    },
    DecompositionEntry {
        nfc: 0x01F20,
        cp1: 0x003B7,
        cp2: 0x00313,
    },
    DecompositionEntry {
        nfc: 0x01F21,
        cp1: 0x003B7,
        cp2: 0x00314,
    },
    DecompositionEntry {
        nfc: 0x01F22,
        cp1: 0x01F20,
        cp2: 0x00300,
    },
    DecompositionEntry {
        nfc: 0x01F23,
        cp1: 0x01F21,
        cp2: 0x00300,
    },
    DecompositionEntry {
        nfc: 0x01F24,
        cp1: 0x01F20,
        cp2: 0x00301,
    },
    DecompositionEntry {
        nfc: 0x01F25,
        cp1: 0x01F21,
        cp2: 0x00301,
    },
    DecompositionEntry {
        nfc: 0x01F26,
        cp1: 0x01F20,
        cp2: 0x00342,
    },
    DecompositionEntry {
        nfc: 0x01F27,
        cp1: 0x01F21,
        cp2: 0x00342,
    },
    DecompositionEntry {
        nfc: 0x01F28,
        cp1: 0x00397,
        cp2: 0x00313,
    },
    DecompositionEntry {
        nfc: 0x01F29,
        cp1: 0x00397,
        cp2: 0x00314,
    },
    DecompositionEntry {
        nfc: 0x01F2A,
        cp1: 0x01F28,
        cp2: 0x00300,
    },
    DecompositionEntry {
        nfc: 0x01F2B,
        cp1: 0x01F29,
        cp2: 0x00300,
    },
    DecompositionEntry {
        nfc: 0x01F2C,
        cp1: 0x01F28,
        cp2: 0x00301,
    },
    DecompositionEntry {
        nfc: 0x01F2D,
        cp1: 0x01F29,
        cp2: 0x00301,
    },
    DecompositionEntry {
        nfc: 0x01F2E,
        cp1: 0x01F28,
        cp2: 0x00342,
    },
    DecompositionEntry {
        nfc: 0x01F2F,
        cp1: 0x01F29,
        cp2: 0x00342,
    },
    DecompositionEntry {
        nfc: 0x01F30,
        cp1: 0x003B9,
        cp2: 0x00313,
    },
    DecompositionEntry {
        nfc: 0x01F31,
        cp1: 0x003B9,
        cp2: 0x00314,
    },
    DecompositionEntry {
        nfc: 0x01F32,
        cp1: 0x01F30,
        cp2: 0x00300,
    },
    DecompositionEntry {
        nfc: 0x01F33,
        cp1: 0x01F31,
        cp2: 0x00300,
    },
    DecompositionEntry {
        nfc: 0x01F34,
        cp1: 0x01F30,
        cp2: 0x00301,
    },
    DecompositionEntry {
        nfc: 0x01F35,
        cp1: 0x01F31,
        cp2: 0x00301,
    },
    DecompositionEntry {
        nfc: 0x01F36,
        cp1: 0x01F30,
        cp2: 0x00342,
    },
    DecompositionEntry {
        nfc: 0x01F37,
        cp1: 0x01F31,
        cp2: 0x00342,
    },
    DecompositionEntry {
        nfc: 0x01F38,
        cp1: 0x00399,
        cp2: 0x00313,
    },
    DecompositionEntry {
        nfc: 0x01F39,
        cp1: 0x00399,
        cp2: 0x00314,
    },
    DecompositionEntry {
        nfc: 0x01F3A,
        cp1: 0x01F38,
        cp2: 0x00300,
    },
    DecompositionEntry {
        nfc: 0x01F3B,
        cp1: 0x01F39,
        cp2: 0x00300,
    },
    DecompositionEntry {
        nfc: 0x01F3C,
        cp1: 0x01F38,
        cp2: 0x00301,
    },
    DecompositionEntry {
        nfc: 0x01F3D,
        cp1: 0x01F39,
        cp2: 0x00301,
    },
    DecompositionEntry {
        nfc: 0x01F3E,
        cp1: 0x01F38,
        cp2: 0x00342,
    },
    DecompositionEntry {
        nfc: 0x01F3F,
        cp1: 0x01F39,
        cp2: 0x00342,
    },
    DecompositionEntry {
        nfc: 0x01F40,
        cp1: 0x003BF,
        cp2: 0x00313,
    },
    DecompositionEntry {
        nfc: 0x01F41,
        cp1: 0x003BF,
        cp2: 0x00314,
    },
    DecompositionEntry {
        nfc: 0x01F42,
        cp1: 0x01F40,
        cp2: 0x00300,
    },
    DecompositionEntry {
        nfc: 0x01F43,
        cp1: 0x01F41,
        cp2: 0x00300,
    },
    DecompositionEntry {
        nfc: 0x01F44,
        cp1: 0x01F40,
        cp2: 0x00301,
    },
    DecompositionEntry {
        nfc: 0x01F45,
        cp1: 0x01F41,
        cp2: 0x00301,
    },
    DecompositionEntry {
        nfc: 0x01F48,
        cp1: 0x0039F,
        cp2: 0x00313,
    },
    DecompositionEntry {
        nfc: 0x01F49,
        cp1: 0x0039F,
        cp2: 0x00314,
    },
    DecompositionEntry {
        nfc: 0x01F4A,
        cp1: 0x01F48,
        cp2: 0x00300,
    },
    DecompositionEntry {
        nfc: 0x01F4B,
        cp1: 0x01F49,
        cp2: 0x00300,
    },
    DecompositionEntry {
        nfc: 0x01F4C,
        cp1: 0x01F48,
        cp2: 0x00301,
    },
    DecompositionEntry {
        nfc: 0x01F4D,
        cp1: 0x01F49,
        cp2: 0x00301,
    },
    DecompositionEntry {
        nfc: 0x01F50,
        cp1: 0x003C5,
        cp2: 0x00313,
    },
    DecompositionEntry {
        nfc: 0x01F51,
        cp1: 0x003C5,
        cp2: 0x00314,
    },
    DecompositionEntry {
        nfc: 0x01F52,
        cp1: 0x01F50,
        cp2: 0x00300,
    },
    DecompositionEntry {
        nfc: 0x01F53,
        cp1: 0x01F51,
        cp2: 0x00300,
    },
    DecompositionEntry {
        nfc: 0x01F54,
        cp1: 0x01F50,
        cp2: 0x00301,
    },
    DecompositionEntry {
        nfc: 0x01F55,
        cp1: 0x01F51,
        cp2: 0x00301,
    },
    DecompositionEntry {
        nfc: 0x01F56,
        cp1: 0x01F50,
        cp2: 0x00342,
    },
    DecompositionEntry {
        nfc: 0x01F57,
        cp1: 0x01F51,
        cp2: 0x00342,
    },
    DecompositionEntry {
        nfc: 0x01F59,
        cp1: 0x003A5,
        cp2: 0x00314,
    },
    DecompositionEntry {
        nfc: 0x01F5B,
        cp1: 0x01F59,
        cp2: 0x00300,
    },
    DecompositionEntry {
        nfc: 0x01F5D,
        cp1: 0x01F59,
        cp2: 0x00301,
    },
    DecompositionEntry {
        nfc: 0x01F5F,
        cp1: 0x01F59,
        cp2: 0x00342,
    },
    DecompositionEntry {
        nfc: 0x01F60,
        cp1: 0x003C9,
        cp2: 0x00313,
    },
    DecompositionEntry {
        nfc: 0x01F61,
        cp1: 0x003C9,
        cp2: 0x00314,
    },
    DecompositionEntry {
        nfc: 0x01F62,
        cp1: 0x01F60,
        cp2: 0x00300,
    },
    DecompositionEntry {
        nfc: 0x01F63,
        cp1: 0x01F61,
        cp2: 0x00300,
    },
    DecompositionEntry {
        nfc: 0x01F64,
        cp1: 0x01F60,
        cp2: 0x00301,
    },
    DecompositionEntry {
        nfc: 0x01F65,
        cp1: 0x01F61,
        cp2: 0x00301,
    },
    DecompositionEntry {
        nfc: 0x01F66,
        cp1: 0x01F60,
        cp2: 0x00342,
    },
    DecompositionEntry {
        nfc: 0x01F67,
        cp1: 0x01F61,
        cp2: 0x00342,
    },
    DecompositionEntry {
        nfc: 0x01F68,
        cp1: 0x003A9,
        cp2: 0x00313,
    },
    DecompositionEntry {
        nfc: 0x01F69,
        cp1: 0x003A9,
        cp2: 0x00314,
    },
    DecompositionEntry {
        nfc: 0x01F6A,
        cp1: 0x01F68,
        cp2: 0x00300,
    },
    DecompositionEntry {
        nfc: 0x01F6B,
        cp1: 0x01F69,
        cp2: 0x00300,
    },
    DecompositionEntry {
        nfc: 0x01F6C,
        cp1: 0x01F68,
        cp2: 0x00301,
    },
    DecompositionEntry {
        nfc: 0x01F6D,
        cp1: 0x01F69,
        cp2: 0x00301,
    },
    DecompositionEntry {
        nfc: 0x01F6E,
        cp1: 0x01F68,
        cp2: 0x00342,
    },
    DecompositionEntry {
        nfc: 0x01F6F,
        cp1: 0x01F69,
        cp2: 0x00342,
    },
    DecompositionEntry {
        nfc: 0x01F70,
        cp1: 0x003B1,
        cp2: 0x00300,
    },
    DecompositionEntry {
        nfc: 0x01F72,
        cp1: 0x003B5,
        cp2: 0x00300,
    },
    DecompositionEntry {
        nfc: 0x01F74,
        cp1: 0x003B7,
        cp2: 0x00300,
    },
    DecompositionEntry {
        nfc: 0x01F76,
        cp1: 0x003B9,
        cp2: 0x00300,
    },
    DecompositionEntry {
        nfc: 0x01F78,
        cp1: 0x003BF,
        cp2: 0x00300,
    },
    DecompositionEntry {
        nfc: 0x01F7A,
        cp1: 0x003C5,
        cp2: 0x00300,
    },
    DecompositionEntry {
        nfc: 0x01F7C,
        cp1: 0x003C9,
        cp2: 0x00300,
    },
    DecompositionEntry {
        nfc: 0x01F80,
        cp1: 0x01F00,
        cp2: 0x00345,
    },
    DecompositionEntry {
        nfc: 0x01F81,
        cp1: 0x01F01,
        cp2: 0x00345,
    },
    DecompositionEntry {
        nfc: 0x01F82,
        cp1: 0x01F02,
        cp2: 0x00345,
    },
    DecompositionEntry {
        nfc: 0x01F83,
        cp1: 0x01F03,
        cp2: 0x00345,
    },
    DecompositionEntry {
        nfc: 0x01F84,
        cp1: 0x01F04,
        cp2: 0x00345,
    },
    DecompositionEntry {
        nfc: 0x01F85,
        cp1: 0x01F05,
        cp2: 0x00345,
    },
    DecompositionEntry {
        nfc: 0x01F86,
        cp1: 0x01F06,
        cp2: 0x00345,
    },
    DecompositionEntry {
        nfc: 0x01F87,
        cp1: 0x01F07,
        cp2: 0x00345,
    },
    DecompositionEntry {
        nfc: 0x01F88,
        cp1: 0x01F08,
        cp2: 0x00345,
    },
    DecompositionEntry {
        nfc: 0x01F89,
        cp1: 0x01F09,
        cp2: 0x00345,
    },
    DecompositionEntry {
        nfc: 0x01F8A,
        cp1: 0x01F0A,
        cp2: 0x00345,
    },
    DecompositionEntry {
        nfc: 0x01F8B,
        cp1: 0x01F0B,
        cp2: 0x00345,
    },
    DecompositionEntry {
        nfc: 0x01F8C,
        cp1: 0x01F0C,
        cp2: 0x00345,
    },
    DecompositionEntry {
        nfc: 0x01F8D,
        cp1: 0x01F0D,
        cp2: 0x00345,
    },
    DecompositionEntry {
        nfc: 0x01F8E,
        cp1: 0x01F0E,
        cp2: 0x00345,
    },
    DecompositionEntry {
        nfc: 0x01F8F,
        cp1: 0x01F0F,
        cp2: 0x00345,
    },
    DecompositionEntry {
        nfc: 0x01F90,
        cp1: 0x01F20,
        cp2: 0x00345,
    },
    DecompositionEntry {
        nfc: 0x01F91,
        cp1: 0x01F21,
        cp2: 0x00345,
    },
    DecompositionEntry {
        nfc: 0x01F92,
        cp1: 0x01F22,
        cp2: 0x00345,
    },
    DecompositionEntry {
        nfc: 0x01F93,
        cp1: 0x01F23,
        cp2: 0x00345,
    },
    DecompositionEntry {
        nfc: 0x01F94,
        cp1: 0x01F24,
        cp2: 0x00345,
    },
    DecompositionEntry {
        nfc: 0x01F95,
        cp1: 0x01F25,
        cp2: 0x00345,
    },
    DecompositionEntry {
        nfc: 0x01F96,
        cp1: 0x01F26,
        cp2: 0x00345,
    },
    DecompositionEntry {
        nfc: 0x01F97,
        cp1: 0x01F27,
        cp2: 0x00345,
    },
    DecompositionEntry {
        nfc: 0x01F98,
        cp1: 0x01F28,
        cp2: 0x00345,
    },
    DecompositionEntry {
        nfc: 0x01F99,
        cp1: 0x01F29,
        cp2: 0x00345,
    },
    DecompositionEntry {
        nfc: 0x01F9A,
        cp1: 0x01F2A,
        cp2: 0x00345,
    },
    DecompositionEntry {
        nfc: 0x01F9B,
        cp1: 0x01F2B,
        cp2: 0x00345,
    },
    DecompositionEntry {
        nfc: 0x01F9C,
        cp1: 0x01F2C,
        cp2: 0x00345,
    },
    DecompositionEntry {
        nfc: 0x01F9D,
        cp1: 0x01F2D,
        cp2: 0x00345,
    },
    DecompositionEntry {
        nfc: 0x01F9E,
        cp1: 0x01F2E,
        cp2: 0x00345,
    },
    DecompositionEntry {
        nfc: 0x01F9F,
        cp1: 0x01F2F,
        cp2: 0x00345,
    },
    DecompositionEntry {
        nfc: 0x01FA0,
        cp1: 0x01F60,
        cp2: 0x00345,
    },
    DecompositionEntry {
        nfc: 0x01FA1,
        cp1: 0x01F61,
        cp2: 0x00345,
    },
    DecompositionEntry {
        nfc: 0x01FA2,
        cp1: 0x01F62,
        cp2: 0x00345,
    },
    DecompositionEntry {
        nfc: 0x01FA3,
        cp1: 0x01F63,
        cp2: 0x00345,
    },
    DecompositionEntry {
        nfc: 0x01FA4,
        cp1: 0x01F64,
        cp2: 0x00345,
    },
    DecompositionEntry {
        nfc: 0x01FA5,
        cp1: 0x01F65,
        cp2: 0x00345,
    },
    DecompositionEntry {
        nfc: 0x01FA6,
        cp1: 0x01F66,
        cp2: 0x00345,
    },
    DecompositionEntry {
        nfc: 0x01FA7,
        cp1: 0x01F67,
        cp2: 0x00345,
    },
    DecompositionEntry {
        nfc: 0x01FA8,
        cp1: 0x01F68,
        cp2: 0x00345,
    },
    DecompositionEntry {
        nfc: 0x01FA9,
        cp1: 0x01F69,
        cp2: 0x00345,
    },
    DecompositionEntry {
        nfc: 0x01FAA,
        cp1: 0x01F6A,
        cp2: 0x00345,
    },
    DecompositionEntry {
        nfc: 0x01FAB,
        cp1: 0x01F6B,
        cp2: 0x00345,
    },
    DecompositionEntry {
        nfc: 0x01FAC,
        cp1: 0x01F6C,
        cp2: 0x00345,
    },
    DecompositionEntry {
        nfc: 0x01FAD,
        cp1: 0x01F6D,
        cp2: 0x00345,
    },
    DecompositionEntry {
        nfc: 0x01FAE,
        cp1: 0x01F6E,
        cp2: 0x00345,
    },
    DecompositionEntry {
        nfc: 0x01FAF,
        cp1: 0x01F6F,
        cp2: 0x00345,
    },
    DecompositionEntry {
        nfc: 0x01FB0,
        cp1: 0x003B1,
        cp2: 0x00306,
    },
    DecompositionEntry {
        nfc: 0x01FB1,
        cp1: 0x003B1,
        cp2: 0x00304,
    },
    DecompositionEntry {
        nfc: 0x01FB2,
        cp1: 0x01F70,
        cp2: 0x00345,
    },
    DecompositionEntry {
        nfc: 0x01FB3,
        cp1: 0x003B1,
        cp2: 0x00345,
    },
    DecompositionEntry {
        nfc: 0x01FB4,
        cp1: 0x003AC,
        cp2: 0x00345,
    },
    DecompositionEntry {
        nfc: 0x01FB6,
        cp1: 0x003B1,
        cp2: 0x00342,
    },
    DecompositionEntry {
        nfc: 0x01FB7,
        cp1: 0x01FB6,
        cp2: 0x00345,
    },
    DecompositionEntry {
        nfc: 0x01FB8,
        cp1: 0x00391,
        cp2: 0x00306,
    },
    DecompositionEntry {
        nfc: 0x01FB9,
        cp1: 0x00391,
        cp2: 0x00304,
    },
    DecompositionEntry {
        nfc: 0x01FBA,
        cp1: 0x00391,
        cp2: 0x00300,
    },
    DecompositionEntry {
        nfc: 0x01FBC,
        cp1: 0x00391,
        cp2: 0x00345,
    },
    DecompositionEntry {
        nfc: 0x01FC1,
        cp1: 0x000A8,
        cp2: 0x00342,
    },
    DecompositionEntry {
        nfc: 0x01FC2,
        cp1: 0x01F74,
        cp2: 0x00345,
    },
    DecompositionEntry {
        nfc: 0x01FC3,
        cp1: 0x003B7,
        cp2: 0x00345,
    },
    DecompositionEntry {
        nfc: 0x01FC4,
        cp1: 0x003AE,
        cp2: 0x00345,
    },
    DecompositionEntry {
        nfc: 0x01FC6,
        cp1: 0x003B7,
        cp2: 0x00342,
    },
    DecompositionEntry {
        nfc: 0x01FC7,
        cp1: 0x01FC6,
        cp2: 0x00345,
    },
    DecompositionEntry {
        nfc: 0x01FC8,
        cp1: 0x00395,
        cp2: 0x00300,
    },
    DecompositionEntry {
        nfc: 0x01FCA,
        cp1: 0x00397,
        cp2: 0x00300,
    },
    DecompositionEntry {
        nfc: 0x01FCC,
        cp1: 0x00397,
        cp2: 0x00345,
    },
    DecompositionEntry {
        nfc: 0x01FCD,
        cp1: 0x01FBF,
        cp2: 0x00300,
    },
    DecompositionEntry {
        nfc: 0x01FCE,
        cp1: 0x01FBF,
        cp2: 0x00301,
    },
    DecompositionEntry {
        nfc: 0x01FCF,
        cp1: 0x01FBF,
        cp2: 0x00342,
    },
    DecompositionEntry {
        nfc: 0x01FD0,
        cp1: 0x003B9,
        cp2: 0x00306,
    },
    DecompositionEntry {
        nfc: 0x01FD1,
        cp1: 0x003B9,
        cp2: 0x00304,
    },
    DecompositionEntry {
        nfc: 0x01FD2,
        cp1: 0x003CA,
        cp2: 0x00300,
    },
    DecompositionEntry {
        nfc: 0x01FD6,
        cp1: 0x003B9,
        cp2: 0x00342,
    },
    DecompositionEntry {
        nfc: 0x01FD7,
        cp1: 0x003CA,
        cp2: 0x00342,
    },
    DecompositionEntry {
        nfc: 0x01FD8,
        cp1: 0x00399,
        cp2: 0x00306,
    },
    DecompositionEntry {
        nfc: 0x01FD9,
        cp1: 0x00399,
        cp2: 0x00304,
    },
    DecompositionEntry {
        nfc: 0x01FDA,
        cp1: 0x00399,
        cp2: 0x00300,
    },
    DecompositionEntry {
        nfc: 0x01FDD,
        cp1: 0x01FFE,
        cp2: 0x00300,
    },
    DecompositionEntry {
        nfc: 0x01FDE,
        cp1: 0x01FFE,
        cp2: 0x00301,
    },
    DecompositionEntry {
        nfc: 0x01FDF,
        cp1: 0x01FFE,
        cp2: 0x00342,
    },
    DecompositionEntry {
        nfc: 0x01FE0,
        cp1: 0x003C5,
        cp2: 0x00306,
    },
    DecompositionEntry {
        nfc: 0x01FE1,
        cp1: 0x003C5,
        cp2: 0x00304,
    },
    DecompositionEntry {
        nfc: 0x01FE2,
        cp1: 0x003CB,
        cp2: 0x00300,
    },
    DecompositionEntry {
        nfc: 0x01FE4,
        cp1: 0x003C1,
        cp2: 0x00313,
    },
    DecompositionEntry {
        nfc: 0x01FE5,
        cp1: 0x003C1,
        cp2: 0x00314,
    },
    DecompositionEntry {
        nfc: 0x01FE6,
        cp1: 0x003C5,
        cp2: 0x00342,
    },
    DecompositionEntry {
        nfc: 0x01FE7,
        cp1: 0x003CB,
        cp2: 0x00342,
    },
    DecompositionEntry {
        nfc: 0x01FE8,
        cp1: 0x003A5,
        cp2: 0x00306,
    },
    DecompositionEntry {
        nfc: 0x01FE9,
        cp1: 0x003A5,
        cp2: 0x00304,
    },
    DecompositionEntry {
        nfc: 0x01FEA,
        cp1: 0x003A5,
        cp2: 0x00300,
    },
    DecompositionEntry {
        nfc: 0x01FEC,
        cp1: 0x003A1,
        cp2: 0x00314,
    },
    DecompositionEntry {
        nfc: 0x01FED,
        cp1: 0x000A8,
        cp2: 0x00300,
    },
    DecompositionEntry {
        nfc: 0x01FF2,
        cp1: 0x01F7C,
        cp2: 0x00345,
    },
    DecompositionEntry {
        nfc: 0x01FF3,
        cp1: 0x003C9,
        cp2: 0x00345,
    },
    DecompositionEntry {
        nfc: 0x01FF4,
        cp1: 0x003CE,
        cp2: 0x00345,
    },
    DecompositionEntry {
        nfc: 0x01FF6,
        cp1: 0x003C9,
        cp2: 0x00342,
    },
    DecompositionEntry {
        nfc: 0x01FF7,
        cp1: 0x01FF6,
        cp2: 0x00345,
    },
    DecompositionEntry {
        nfc: 0x01FF8,
        cp1: 0x0039F,
        cp2: 0x00300,
    },
    DecompositionEntry {
        nfc: 0x01FFA,
        cp1: 0x003A9,
        cp2: 0x00300,
    },
    DecompositionEntry {
        nfc: 0x01FFC,
        cp1: 0x003A9,
        cp2: 0x00345,
    },
    DecompositionEntry {
        nfc: 0x0219A,
        cp1: 0x02190,
        cp2: 0x00338,
    },
    DecompositionEntry {
        nfc: 0x0219B,
        cp1: 0x02192,
        cp2: 0x00338,
    },
    DecompositionEntry {
        nfc: 0x021AE,
        cp1: 0x02194,
        cp2: 0x00338,
    },
    DecompositionEntry {
        nfc: 0x021CD,
        cp1: 0x021D0,
        cp2: 0x00338,
    },
    DecompositionEntry {
        nfc: 0x021CE,
        cp1: 0x021D4,
        cp2: 0x00338,
    },
    DecompositionEntry {
        nfc: 0x021CF,
        cp1: 0x021D2,
        cp2: 0x00338,
    },
    DecompositionEntry {
        nfc: 0x02204,
        cp1: 0x02203,
        cp2: 0x00338,
    },
    DecompositionEntry {
        nfc: 0x02209,
        cp1: 0x02208,
        cp2: 0x00338,
    },
    DecompositionEntry {
        nfc: 0x0220C,
        cp1: 0x0220B,
        cp2: 0x00338,
    },
    DecompositionEntry {
        nfc: 0x02224,
        cp1: 0x02223,
        cp2: 0x00338,
    },
    DecompositionEntry {
        nfc: 0x02226,
        cp1: 0x02225,
        cp2: 0x00338,
    },
    DecompositionEntry {
        nfc: 0x02241,
        cp1: 0x0223C,
        cp2: 0x00338,
    },
    DecompositionEntry {
        nfc: 0x02244,
        cp1: 0x02243,
        cp2: 0x00338,
    },
    DecompositionEntry {
        nfc: 0x02247,
        cp1: 0x02245,
        cp2: 0x00338,
    },
    DecompositionEntry {
        nfc: 0x02249,
        cp1: 0x02248,
        cp2: 0x00338,
    },
    DecompositionEntry {
        nfc: 0x02260,
        cp1: 0x0003D,
        cp2: 0x00338,
    },
    DecompositionEntry {
        nfc: 0x02262,
        cp1: 0x02261,
        cp2: 0x00338,
    },
    DecompositionEntry {
        nfc: 0x0226D,
        cp1: 0x0224D,
        cp2: 0x00338,
    },
    DecompositionEntry {
        nfc: 0x0226E,
        cp1: 0x0003C,
        cp2: 0x00338,
    },
    DecompositionEntry {
        nfc: 0x0226F,
        cp1: 0x0003E,
        cp2: 0x00338,
    },
    DecompositionEntry {
        nfc: 0x02270,
        cp1: 0x02264,
        cp2: 0x00338,
    },
    DecompositionEntry {
        nfc: 0x02271,
        cp1: 0x02265,
        cp2: 0x00338,
    },
    DecompositionEntry {
        nfc: 0x02274,
        cp1: 0x02272,
        cp2: 0x00338,
    },
    DecompositionEntry {
        nfc: 0x02275,
        cp1: 0x02273,
        cp2: 0x00338,
    },
    DecompositionEntry {
        nfc: 0x02278,
        cp1: 0x02276,
        cp2: 0x00338,
    },
    DecompositionEntry {
        nfc: 0x02279,
        cp1: 0x02277,
        cp2: 0x00338,
    },
    DecompositionEntry {
        nfc: 0x02280,
        cp1: 0x0227A,
        cp2: 0x00338,
    },
    DecompositionEntry {
        nfc: 0x02281,
        cp1: 0x0227B,
        cp2: 0x00338,
    },
    DecompositionEntry {
        nfc: 0x02284,
        cp1: 0x02282,
        cp2: 0x00338,
    },
    DecompositionEntry {
        nfc: 0x02285,
        cp1: 0x02283,
        cp2: 0x00338,
    },
    DecompositionEntry {
        nfc: 0x02288,
        cp1: 0x02286,
        cp2: 0x00338,
    },
    DecompositionEntry {
        nfc: 0x02289,
        cp1: 0x02287,
        cp2: 0x00338,
    },
    DecompositionEntry {
        nfc: 0x022AC,
        cp1: 0x022A2,
        cp2: 0x00338,
    },
    DecompositionEntry {
        nfc: 0x022AD,
        cp1: 0x022A8,
        cp2: 0x00338,
    },
    DecompositionEntry {
        nfc: 0x022AE,
        cp1: 0x022A9,
        cp2: 0x00338,
    },
    DecompositionEntry {
        nfc: 0x022AF,
        cp1: 0x022AB,
        cp2: 0x00338,
    },
    DecompositionEntry {
        nfc: 0x022E0,
        cp1: 0x0227C,
        cp2: 0x00338,
    },
    DecompositionEntry {
        nfc: 0x022E1,
        cp1: 0x0227D,
        cp2: 0x00338,
    },
    DecompositionEntry {
        nfc: 0x022E2,
        cp1: 0x02291,
        cp2: 0x00338,
    },
    DecompositionEntry {
        nfc: 0x022E3,
        cp1: 0x02292,
        cp2: 0x00338,
    },
    DecompositionEntry {
        nfc: 0x022EA,
        cp1: 0x022B2,
        cp2: 0x00338,
    },
    DecompositionEntry {
        nfc: 0x022EB,
        cp1: 0x022B3,
        cp2: 0x00338,
    },
    DecompositionEntry {
        nfc: 0x022EC,
        cp1: 0x022B4,
        cp2: 0x00338,
    },
    DecompositionEntry {
        nfc: 0x022ED,
        cp1: 0x022B5,
        cp2: 0x00338,
    },
    DecompositionEntry {
        nfc: 0x0304C,
        cp1: 0x0304B,
        cp2: 0x03099,
    },
    DecompositionEntry {
        nfc: 0x0304E,
        cp1: 0x0304D,
        cp2: 0x03099,
    },
    DecompositionEntry {
        nfc: 0x03050,
        cp1: 0x0304F,
        cp2: 0x03099,
    },
    DecompositionEntry {
        nfc: 0x03052,
        cp1: 0x03051,
        cp2: 0x03099,
    },
    DecompositionEntry {
        nfc: 0x03054,
        cp1: 0x03053,
        cp2: 0x03099,
    },
    DecompositionEntry {
        nfc: 0x03056,
        cp1: 0x03055,
        cp2: 0x03099,
    },
    DecompositionEntry {
        nfc: 0x03058,
        cp1: 0x03057,
        cp2: 0x03099,
    },
    DecompositionEntry {
        nfc: 0x0305A,
        cp1: 0x03059,
        cp2: 0x03099,
    },
    DecompositionEntry {
        nfc: 0x0305C,
        cp1: 0x0305B,
        cp2: 0x03099,
    },
    DecompositionEntry {
        nfc: 0x0305E,
        cp1: 0x0305D,
        cp2: 0x03099,
    },
    DecompositionEntry {
        nfc: 0x03060,
        cp1: 0x0305F,
        cp2: 0x03099,
    },
    DecompositionEntry {
        nfc: 0x03062,
        cp1: 0x03061,
        cp2: 0x03099,
    },
    DecompositionEntry {
        nfc: 0x03065,
        cp1: 0x03064,
        cp2: 0x03099,
    },
    DecompositionEntry {
        nfc: 0x03067,
        cp1: 0x03066,
        cp2: 0x03099,
    },
    DecompositionEntry {
        nfc: 0x03069,
        cp1: 0x03068,
        cp2: 0x03099,
    },
    DecompositionEntry {
        nfc: 0x03070,
        cp1: 0x0306F,
        cp2: 0x03099,
    },
    DecompositionEntry {
        nfc: 0x03071,
        cp1: 0x0306F,
        cp2: 0x0309A,
    },
    DecompositionEntry {
        nfc: 0x03073,
        cp1: 0x03072,
        cp2: 0x03099,
    },
    DecompositionEntry {
        nfc: 0x03074,
        cp1: 0x03072,
        cp2: 0x0309A,
    },
    DecompositionEntry {
        nfc: 0x03076,
        cp1: 0x03075,
        cp2: 0x03099,
    },
    DecompositionEntry {
        nfc: 0x03077,
        cp1: 0x03075,
        cp2: 0x0309A,
    },
    DecompositionEntry {
        nfc: 0x03079,
        cp1: 0x03078,
        cp2: 0x03099,
    },
    DecompositionEntry {
        nfc: 0x0307A,
        cp1: 0x03078,
        cp2: 0x0309A,
    },
    DecompositionEntry {
        nfc: 0x0307C,
        cp1: 0x0307B,
        cp2: 0x03099,
    },
    DecompositionEntry {
        nfc: 0x0307D,
        cp1: 0x0307B,
        cp2: 0x0309A,
    },
    DecompositionEntry {
        nfc: 0x03094,
        cp1: 0x03046,
        cp2: 0x03099,
    },
    DecompositionEntry {
        nfc: 0x0309E,
        cp1: 0x0309D,
        cp2: 0x03099,
    },
    DecompositionEntry {
        nfc: 0x030AC,
        cp1: 0x030AB,
        cp2: 0x03099,
    },
    DecompositionEntry {
        nfc: 0x030AE,
        cp1: 0x030AD,
        cp2: 0x03099,
    },
    DecompositionEntry {
        nfc: 0x030B0,
        cp1: 0x030AF,
        cp2: 0x03099,
    },
    DecompositionEntry {
        nfc: 0x030B2,
        cp1: 0x030B1,
        cp2: 0x03099,
    },
    DecompositionEntry {
        nfc: 0x030B4,
        cp1: 0x030B3,
        cp2: 0x03099,
    },
    DecompositionEntry {
        nfc: 0x030B6,
        cp1: 0x030B5,
        cp2: 0x03099,
    },
    DecompositionEntry {
        nfc: 0x030B8,
        cp1: 0x030B7,
        cp2: 0x03099,
    },
    DecompositionEntry {
        nfc: 0x030BA,
        cp1: 0x030B9,
        cp2: 0x03099,
    },
    DecompositionEntry {
        nfc: 0x030BC,
        cp1: 0x030BB,
        cp2: 0x03099,
    },
    DecompositionEntry {
        nfc: 0x030BE,
        cp1: 0x030BD,
        cp2: 0x03099,
    },
    DecompositionEntry {
        nfc: 0x030C0,
        cp1: 0x030BF,
        cp2: 0x03099,
    },
    DecompositionEntry {
        nfc: 0x030C2,
        cp1: 0x030C1,
        cp2: 0x03099,
    },
    DecompositionEntry {
        nfc: 0x030C5,
        cp1: 0x030C4,
        cp2: 0x03099,
    },
    DecompositionEntry {
        nfc: 0x030C7,
        cp1: 0x030C6,
        cp2: 0x03099,
    },
    DecompositionEntry {
        nfc: 0x030C9,
        cp1: 0x030C8,
        cp2: 0x03099,
    },
    DecompositionEntry {
        nfc: 0x030D0,
        cp1: 0x030CF,
        cp2: 0x03099,
    },
    DecompositionEntry {
        nfc: 0x030D1,
        cp1: 0x030CF,
        cp2: 0x0309A,
    },
    DecompositionEntry {
        nfc: 0x030D3,
        cp1: 0x030D2,
        cp2: 0x03099,
    },
    DecompositionEntry {
        nfc: 0x030D4,
        cp1: 0x030D2,
        cp2: 0x0309A,
    },
    DecompositionEntry {
        nfc: 0x030D6,
        cp1: 0x030D5,
        cp2: 0x03099,
    },
    DecompositionEntry {
        nfc: 0x030D7,
        cp1: 0x030D5,
        cp2: 0x0309A,
    },
    DecompositionEntry {
        nfc: 0x030D9,
        cp1: 0x030D8,
        cp2: 0x03099,
    },
    DecompositionEntry {
        nfc: 0x030DA,
        cp1: 0x030D8,
        cp2: 0x0309A,
    },
    DecompositionEntry {
        nfc: 0x030DC,
        cp1: 0x030DB,
        cp2: 0x03099,
    },
    DecompositionEntry {
        nfc: 0x030DD,
        cp1: 0x030DB,
        cp2: 0x0309A,
    },
    DecompositionEntry {
        nfc: 0x030F4,
        cp1: 0x030A6,
        cp2: 0x03099,
    },
    DecompositionEntry {
        nfc: 0x030F7,
        cp1: 0x030EF,
        cp2: 0x03099,
    },
    DecompositionEntry {
        nfc: 0x030F8,
        cp1: 0x030F0,
        cp2: 0x03099,
    },
    DecompositionEntry {
        nfc: 0x030F9,
        cp1: 0x030F1,
        cp2: 0x03099,
    },
    DecompositionEntry {
        nfc: 0x030FA,
        cp1: 0x030F2,
        cp2: 0x03099,
    },
    DecompositionEntry {
        nfc: 0x030FE,
        cp1: 0x030FD,
        cp2: 0x03099,
    },
    DecompositionEntry {
        nfc: 0x105C9,
        cp1: 0x105D2,
        cp2: 0x0307,
    },
    DecompositionEntry {
        nfc: 0x105E4,
        cp1: 0x105DA,
        cp2: 0x0307,
    },
    DecompositionEntry {
        nfc: 0x1109A,
        cp1: 0x11099,
        cp2: 0x110BA,
    },
    DecompositionEntry {
        nfc: 0x1109C,
        cp1: 0x1109B,
        cp2: 0x110BA,
    },
    DecompositionEntry {
        nfc: 0x110AB,
        cp1: 0x110A5,
        cp2: 0x110BA,
    },
    DecompositionEntry {
        nfc: 0x1112E,
        cp1: 0x11131,
        cp2: 0x11127,
    },
    DecompositionEntry {
        nfc: 0x1112F,
        cp1: 0x11132,
        cp2: 0x11127,
    },
    DecompositionEntry {
        nfc: 0x1134B,
        cp1: 0x11347,
        cp2: 0x1133E,
    },
    DecompositionEntry {
        nfc: 0x1134C,
        cp1: 0x11347,
        cp2: 0x11357,
    },
    DecompositionEntry {
        nfc: 0x11383,
        cp1: 0x11382,
        cp2: 0x113C9,
    },
    DecompositionEntry {
        nfc: 0x11385,
        cp1: 0x11384,
        cp2: 0x113BB,
    },
    DecompositionEntry {
        nfc: 0x1138E,
        cp1: 0x1138B,
        cp2: 0x113C2,
    },
    DecompositionEntry {
        nfc: 0x11391,
        cp1: 0x11390,
        cp2: 0x113C9,
    },
    DecompositionEntry {
        nfc: 0x113C5,
        cp1: 0x113C2,
        cp2: 0x113C2,
    },
    DecompositionEntry {
        nfc: 0x113C7,
        cp1: 0x113C2,
        cp2: 0x113B8,
    },
    DecompositionEntry {
        nfc: 0x113C8,
        cp1: 0x113C2,
        cp2: 0x113C9,
    },
    DecompositionEntry {
        nfc: 0x114BB,
        cp1: 0x114B9,
        cp2: 0x114BA,
    },
    DecompositionEntry {
        nfc: 0x114BC,
        cp1: 0x114B9,
        cp2: 0x114B0,
    },
    DecompositionEntry {
        nfc: 0x114BE,
        cp1: 0x114B9,
        cp2: 0x114BD,
    },
    DecompositionEntry {
        nfc: 0x115BA,
        cp1: 0x115B8,
        cp2: 0x115AF,
    },
    DecompositionEntry {
        nfc: 0x115BB,
        cp1: 0x115B9,
        cp2: 0x115AF,
    },
    DecompositionEntry {
        nfc: 0x11938,
        cp1: 0x11935,
        cp2: 0x11930,
    },
    DecompositionEntry {
        nfc: 0x16121,
        cp1: 0x1611E,
        cp2: 0x1611E,
    },
    DecompositionEntry {
        nfc: 0x16122,
        cp1: 0x1611E,
        cp2: 0x16129,
    },
    DecompositionEntry {
        nfc: 0x16123,
        cp1: 0x1611E,
        cp2: 0x1611F,
    },
    DecompositionEntry {
        nfc: 0x16124,
        cp1: 0x16129,
        cp2: 0x1611F,
    },
    DecompositionEntry {
        nfc: 0x16125,
        cp1: 0x1611E,
        cp2: 0x16120,
    },
    DecompositionEntry {
        nfc: 0x16126,
        cp1: 0x16121,
        cp2: 0x1611F,
    },
    DecompositionEntry {
        nfc: 0x16127,
        cp1: 0x16122,
        cp2: 0x1611F,
    },
    DecompositionEntry {
        nfc: 0x16128,
        cp1: 0x16121,
        cp2: 0x16120,
    },
    DecompositionEntry {
        nfc: 0x16D68,
        cp1: 0x16D67,
        cp2: 0x16D67,
    },
    DecompositionEntry {
        nfc: 0x16D69,
        cp1: 0x16D63,
        cp2: 0x16D67,
    },
    DecompositionEntry {
        nfc: 0x16D6A,
        cp1: 0x16D69,
        cp2: 0x16D67,
    },
];

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tables_are_strictly_sorted() {
        for w in COMPOSITION_TABLE.windows(2) {
            assert!((w[0].cp1, w[0].cp2) < (w[1].cp1, w[1].cp2));
        }
        for w in DECOMPOSITION_TABLE.windows(2) {
            assert!(w[0].nfc < w[1].nfc);
        }
    }

    #[test]
    fn lookup_nfc_and_nfd_basic() {
        assert_eq!(lookup_nfc(0x0065, 0x0301), Some(0x00E9));
        assert_eq!(lookup_nfd(0x00E9), Some((0x0065, 0x0301)));
        assert_eq!(lookup_nfc(0x0041, 0x030A), Some(0x00C5));
        assert_eq!(lookup_nfd(0x00C5), Some((0x0041, 0x030A)));
        assert_eq!(lookup_nfc(0x0061, 0x0062), None);
        assert_eq!(lookup_nfd(0x0041), None);
    }

    #[test]
    fn hfs_nfd_exclusions_preserved() {
        assert!(is_hfs_nfd_excluded(0x212B));
        assert!(is_hfs_nfd_excluded(0x2260));
        assert_eq!(lookup_nfd(0x2260), None);
        assert_eq!(lookup_nfd_unfiltered(0x2260), Some((0x003D, 0x0338)));
        assert_eq!(lookup_nfd(0x1109A), None);
        assert_eq!(lookup_nfd_unfiltered(0x1109A), Some((0x11099, 0x110BA)));
        assert_eq!(lookup_nfd(0x1109C), None);
        assert_eq!(lookup_nfd(0x110AB), None);
    }

    #[test]
    fn ccc_and_decomposable_blocks() {
        assert_eq!(canonical_combining_class(0x0041), 0);
        assert_eq!(canonical_combining_class(0x0301), 230);
        assert_eq!(canonical_combining_class(0x0323), 220);
        assert_eq!(canonical_combining_class(0x0327), 202);
        assert_eq!(canonical_combining_class(0x3099), 8);
        assert_eq!(canonical_combining_class(0x1E94A), 7);
        assert_eq!(canonical_combining_class(0x1E94B), 0);
        assert_eq!(canonical_combining_class(0x10FFFF), 0);
        assert!(is_decomposable_block(0x0301));
        assert!(!is_decomposable_block(0x0041));
        assert!(!is_decomposable_block(0x10FFFF));
    }

    #[test]
    fn normalize_latin_and_vietnamese_roundtrip() {
        let nfc = "caf\u{00E9}";
        let nfd = "cafe\u{0301}";
        assert_eq!(normalize_nfd_str(nfc), nfd);
        assert_eq!(normalize_nfc_str(nfd), nfc);

        let e_circ_acute = "\u{1EBF}";
        let decomposed = "e\u{0302}\u{0301}";
        assert_eq!(normalize_nfd_str(e_circ_acute), decomposed);
        assert_eq!(normalize_nfc_str(decomposed), e_circ_acute);

        let unordered = "e\u{0301}\u{0323}";
        assert_eq!(normalize_nfd_str(unordered), "e\u{0323}\u{0301}");

        assert_eq!(normalize_nfc_str("a\u{0327}\u{0301}"), "\u{00E1}\u{0327}");
    }

    #[test]
    fn normalize_hangul_and_japanese() {
        assert_eq!(normalize_nfd_str("\u{AC00}"), "\u{1100}\u{1161}");
        assert_eq!(normalize_nfc_str("\u{1100}\u{1161}"), "\u{AC00}");
        assert_eq!(normalize_nfd_str("\u{D55C}"), "\u{1112}\u{1161}\u{11AB}");
        assert_eq!(normalize_nfc_str("\u{1112}\u{1161}\u{11AB}"), "\u{D55C}");

        assert_eq!(normalize_nfd_str("\u{304C}"), "\u{304B}\u{3099}");
        assert_eq!(normalize_nfc_str("\u{304B}\u{3099}"), "\u{304C}");
    }

    #[test]
    fn hfs_nfd_exclusion_and_combining_overflow_safety() {
        // U+2260 (NOT EQUAL TO) is excluded on HFS+ NFD and stays composed.
        assert_eq!(normalize_nfd_str("\u{2260}"), "\u{2260}");
        // Starter after CCC=228 mark is not swallowed into the preceding starter.
        let input = "a\u{05AE}e\u{0301}";
        assert_eq!(normalize_nfc_str(input), "a\u{05AE}\u{00E9}");

        // Over FDC_MAX combining marks must not panic in NFC or NFD.
        let mut many_marks = vec![u32::from('a')];
        for ccc_mark in [
            0x0334u32, 0x093C, 0x3099, 0x094D, 0x05B0, 0x05B1, 0x05B2, 0x05B3, 0x05B4, 0x05B5,
            0x05B6, 0x05B7, 0x0327, 0x0323, 0x0301,
        ] {
            many_marks.push(ccc_mark);
        }
        let (nfc_out, overflow) = normalize_nfc_codepoints(&many_marks);
        assert!(overflow);
        assert!(!nfc_out.is_empty());

        let nfd_out = normalize_nfd_codepoints(&many_marks);
        assert_eq!(nfd_out.len(), many_marks.len());
    }
}
