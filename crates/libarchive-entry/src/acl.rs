//! Complete in-memory POSIX.1e (access/default) and NFSv4 ACL representation,
//! permission/flag bitmasks, canonical text serialization, and text parsing
//! matching libarchive v3.8.12 (`archive_acl.c`, `archive_acl_private.h`).

use libarchive_core::error::{
    ArchiveError, ArchiveResult, ArchiveStatus, ARCHIVE_ERRNO_FILE_FORMAT, ARCHIVE_ERRNO_MISC,
};
use libarchive_core::string::{ArchiveMString, StringConv};

/// Maximum ACL entries permitted per archive entry (`ARCHIVE_ACL_MAX_ENTRIES`).
pub const ARCHIVE_ACL_MAX_ENTRIES: usize = 16_384;

// Permission bits
pub const ARCHIVE_ENTRY_ACL_EXECUTE: i32 = 0x0000_0001;
pub const ARCHIVE_ENTRY_ACL_WRITE: i32 = 0x0000_0002;
pub const ARCHIVE_ENTRY_ACL_READ: i32 = 0x0000_0004;
pub const ARCHIVE_ENTRY_ACL_READ_DATA: i32 = 0x0000_0008;
pub const ARCHIVE_ENTRY_ACL_LIST_DIRECTORY: i32 = 0x0000_0008;
pub const ARCHIVE_ENTRY_ACL_WRITE_DATA: i32 = 0x0000_0010;
pub const ARCHIVE_ENTRY_ACL_ADD_FILE: i32 = 0x0000_0010;
pub const ARCHIVE_ENTRY_ACL_APPEND_DATA: i32 = 0x0000_0020;
pub const ARCHIVE_ENTRY_ACL_ADD_SUBDIRECTORY: i32 = 0x0000_0020;
pub const ARCHIVE_ENTRY_ACL_READ_NAMED_ATTRS: i32 = 0x0000_0040;
pub const ARCHIVE_ENTRY_ACL_WRITE_NAMED_ATTRS: i32 = 0x0000_0080;
pub const ARCHIVE_ENTRY_ACL_DELETE_CHILD: i32 = 0x0000_0100;
pub const ARCHIVE_ENTRY_ACL_READ_ATTRIBUTES: i32 = 0x0000_0200;
pub const ARCHIVE_ENTRY_ACL_WRITE_ATTRIBUTES: i32 = 0x0000_0400;
pub const ARCHIVE_ENTRY_ACL_DELETE: i32 = 0x0000_0800;
pub const ARCHIVE_ENTRY_ACL_READ_ACL: i32 = 0x0000_1000;
pub const ARCHIVE_ENTRY_ACL_WRITE_ACL: i32 = 0x0000_2000;
pub const ARCHIVE_ENTRY_ACL_WRITE_OWNER: i32 = 0x0000_4000;
pub const ARCHIVE_ENTRY_ACL_SYNCHRONIZE: i32 = 0x0000_8000;

pub const ARCHIVE_ENTRY_ACL_PERMS_POSIX1E: i32 =
    ARCHIVE_ENTRY_ACL_EXECUTE | ARCHIVE_ENTRY_ACL_WRITE | ARCHIVE_ENTRY_ACL_READ;

pub const ARCHIVE_ENTRY_ACL_PERMS_NFS4: i32 = ARCHIVE_ENTRY_ACL_EXECUTE
    | ARCHIVE_ENTRY_ACL_READ_DATA
    | ARCHIVE_ENTRY_ACL_LIST_DIRECTORY
    | ARCHIVE_ENTRY_ACL_WRITE_DATA
    | ARCHIVE_ENTRY_ACL_ADD_FILE
    | ARCHIVE_ENTRY_ACL_APPEND_DATA
    | ARCHIVE_ENTRY_ACL_ADD_SUBDIRECTORY
    | ARCHIVE_ENTRY_ACL_READ_NAMED_ATTRS
    | ARCHIVE_ENTRY_ACL_WRITE_NAMED_ATTRS
    | ARCHIVE_ENTRY_ACL_DELETE_CHILD
    | ARCHIVE_ENTRY_ACL_READ_ATTRIBUTES
    | ARCHIVE_ENTRY_ACL_WRITE_ATTRIBUTES
    | ARCHIVE_ENTRY_ACL_DELETE
    | ARCHIVE_ENTRY_ACL_READ_ACL
    | ARCHIVE_ENTRY_ACL_WRITE_ACL
    | ARCHIVE_ENTRY_ACL_WRITE_OWNER
    | ARCHIVE_ENTRY_ACL_SYNCHRONIZE;

// Inheritance flags (NFSv4)
pub const ARCHIVE_ENTRY_ACL_ENTRY_INHERITED: i32 = 0x0100_0000;
pub const ARCHIVE_ENTRY_ACL_ENTRY_FILE_INHERIT: i32 = 0x0200_0000;
pub const ARCHIVE_ENTRY_ACL_ENTRY_DIRECTORY_INHERIT: i32 = 0x0400_0000;
pub const ARCHIVE_ENTRY_ACL_ENTRY_NO_PROPAGATE_INHERIT: i32 = 0x0800_0000;
pub const ARCHIVE_ENTRY_ACL_ENTRY_INHERIT_ONLY: i32 = 0x1000_0000;
pub const ARCHIVE_ENTRY_ACL_ENTRY_SUCCESSFUL_ACCESS: i32 = 0x2000_0000;
pub const ARCHIVE_ENTRY_ACL_ENTRY_FAILED_ACCESS: i32 = 0x4000_0000;

pub const ARCHIVE_ENTRY_ACL_INHERITANCE_NFS4: i32 = ARCHIVE_ENTRY_ACL_ENTRY_FILE_INHERIT
    | ARCHIVE_ENTRY_ACL_ENTRY_DIRECTORY_INHERIT
    | ARCHIVE_ENTRY_ACL_ENTRY_NO_PROPAGATE_INHERIT
    | ARCHIVE_ENTRY_ACL_ENTRY_INHERIT_ONLY
    | ARCHIVE_ENTRY_ACL_ENTRY_SUCCESSFUL_ACCESS
    | ARCHIVE_ENTRY_ACL_ENTRY_FAILED_ACCESS
    | ARCHIVE_ENTRY_ACL_ENTRY_INHERITED;

// ACL types
pub const ARCHIVE_ENTRY_ACL_TYPE_ACCESS: i32 = 0x0000_0100;
pub const ARCHIVE_ENTRY_ACL_TYPE_DEFAULT: i32 = 0x0000_0200;
pub const ARCHIVE_ENTRY_ACL_TYPE_ALLOW: i32 = 0x0000_0400;
pub const ARCHIVE_ENTRY_ACL_TYPE_DENY: i32 = 0x0000_0800;
pub const ARCHIVE_ENTRY_ACL_TYPE_AUDIT: i32 = 0x0000_1000;
pub const ARCHIVE_ENTRY_ACL_TYPE_ALARM: i32 = 0x0000_2000;
pub const ARCHIVE_ENTRY_ACL_TYPE_POSIX1E: i32 =
    ARCHIVE_ENTRY_ACL_TYPE_ACCESS | ARCHIVE_ENTRY_ACL_TYPE_DEFAULT;
pub const ARCHIVE_ENTRY_ACL_TYPE_NFS4: i32 = ARCHIVE_ENTRY_ACL_TYPE_ALLOW
    | ARCHIVE_ENTRY_ACL_TYPE_DENY
    | ARCHIVE_ENTRY_ACL_TYPE_AUDIT
    | ARCHIVE_ENTRY_ACL_TYPE_ALARM;

// ACL tags
pub const ARCHIVE_ENTRY_ACL_USER: i32 = 10_001;
pub const ARCHIVE_ENTRY_ACL_USER_OBJ: i32 = 10_002;
pub const ARCHIVE_ENTRY_ACL_GROUP: i32 = 10_003;
pub const ARCHIVE_ENTRY_ACL_GROUP_OBJ: i32 = 10_004;
pub const ARCHIVE_ENTRY_ACL_MASK: i32 = 10_005;
pub const ARCHIVE_ENTRY_ACL_OTHER: i32 = 10_006;
pub const ARCHIVE_ENTRY_ACL_EVERYONE: i32 = 10_107;

// ACL text rendering styles
pub const ARCHIVE_ENTRY_ACL_STYLE_EXTRA_ID: i32 = 0x0000_0001;
pub const ARCHIVE_ENTRY_ACL_STYLE_MARK_DEFAULT: i32 = 0x0000_0002;
pub const ARCHIVE_ENTRY_ACL_STYLE_SOLARIS: i32 = 0x0000_0004;
pub const ARCHIVE_ENTRY_ACL_STYLE_SEPARATOR_COMMA: i32 = 0x0000_0008;
pub const ARCHIVE_ENTRY_ACL_STYLE_COMPACT: i32 = 0x0000_0010;

// Deprecated style flags kept for compatibility
pub const OLD_ARCHIVE_ENTRY_ACL_STYLE_EXTRA_ID: i32 = 1024;
pub const OLD_ARCHIVE_ENTRY_ACL_STYLE_MARK_DEFAULT: i32 = 2048;

/// Canonical NFSv4 permission bit-to-character ordering (`nfsv4_acl_perm_map`).
const NFSV4_ACL_PERM_MAP: &[(i32, u8, char)] = &[
    (
        ARCHIVE_ENTRY_ACL_READ_DATA | ARCHIVE_ENTRY_ACL_LIST_DIRECTORY,
        b'r',
        'r',
    ),
    (
        ARCHIVE_ENTRY_ACL_WRITE_DATA | ARCHIVE_ENTRY_ACL_ADD_FILE,
        b'w',
        'w',
    ),
    (ARCHIVE_ENTRY_ACL_EXECUTE, b'x', 'x'),
    (
        ARCHIVE_ENTRY_ACL_APPEND_DATA | ARCHIVE_ENTRY_ACL_ADD_SUBDIRECTORY,
        b'p',
        'p',
    ),
    (ARCHIVE_ENTRY_ACL_DELETE, b'd', 'd'),
    (ARCHIVE_ENTRY_ACL_DELETE_CHILD, b'D', 'D'),
    (ARCHIVE_ENTRY_ACL_READ_ATTRIBUTES, b'a', 'a'),
    (ARCHIVE_ENTRY_ACL_WRITE_ATTRIBUTES, b'A', 'A'),
    (ARCHIVE_ENTRY_ACL_READ_NAMED_ATTRS, b'R', 'R'),
    (ARCHIVE_ENTRY_ACL_WRITE_NAMED_ATTRS, b'W', 'W'),
    (ARCHIVE_ENTRY_ACL_READ_ACL, b'c', 'c'),
    (ARCHIVE_ENTRY_ACL_WRITE_ACL, b'C', 'C'),
    (ARCHIVE_ENTRY_ACL_WRITE_OWNER, b'o', 'o'),
    (ARCHIVE_ENTRY_ACL_SYNCHRONIZE, b's', 's'),
];

/// Canonical NFSv4 inheritance flag bit-to-character ordering (`nfsv4_acl_flag_map`).
const NFSV4_ACL_FLAG_MAP: &[(i32, u8, char)] = &[
    (ARCHIVE_ENTRY_ACL_ENTRY_FILE_INHERIT, b'f', 'f'),
    (ARCHIVE_ENTRY_ACL_ENTRY_DIRECTORY_INHERIT, b'd', 'd'),
    (ARCHIVE_ENTRY_ACL_ENTRY_INHERIT_ONLY, b'i', 'i'),
    (ARCHIVE_ENTRY_ACL_ENTRY_NO_PROPAGATE_INHERIT, b'n', 'n'),
    (ARCHIVE_ENTRY_ACL_ENTRY_SUCCESSFUL_ACCESS, b'S', 'S'),
    (ARCHIVE_ENTRY_ACL_ENTRY_FAILED_ACCESS, b'F', 'F'),
    (ARCHIVE_ENTRY_ACL_ENTRY_INHERITED, b'I', 'I'),
];

/// A single POSIX.1e or NFSv4 ACL entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AclEntry {
    /// Entry type (`ARCHIVE_ENTRY_ACL_TYPE_*`).
    pub acl_type: i32,
    /// Tag (`ARCHIVE_ENTRY_ACL_USER`, `ARCHIVE_ENTRY_ACL_GROUP`, etc.).
    pub tag: i32,
    /// Permission and NFSv4 inheritance bitmask.
    pub permset: i32,
    /// Numeric uid/gid qualifier (`-1` when unset).
    pub id: i32,
    /// Principal username or groupname.
    pub name: ArchiveMString,
}

/// In-memory ACL list associated with an [`crate::entry::ArchiveEntry`].
#[derive(Debug, Default, Clone)]
pub struct ArchiveAcl {
    /// Entry mode (kept in sync with `ArchiveEntry` so POSIX.1e base entries can
    /// be synthesized from mode bits).
    pub mode: u32,
    entries: Vec<AclEntry>,
    cursor: usize,
    /// Iteration state matching `acl->acl_state` in `archive_acl.c`:
    /// `0` = not iterating / finished, `-1` = reading stored entries, or one of
    /// `USER_OBJ` / `GROUP_OBJ` / `OTHER` when emitting mode-derived POSIX.1e
    /// access entries.
    acl_state: i32,
    acl_types: i32,
    /// Scratch slot for returning synthetic POSIX.1e mode-derived entries by
    /// reference from [`Self::next_entry`].
    synthetic_entry: Option<AclEntry>,
}

impl PartialEq for ArchiveAcl {
    fn eq(&self, other: &Self) -> bool {
        self.mode == other.mode
            && self.entries == other.entries
            && self.acl_types == other.acl_types
    }
}

impl Eq for ArchiveAcl {}

impl ArchiveAcl {
    /// Create an empty ACL structure with mode `0`.
    #[inline]
    pub const fn new() -> Self {
        Self {
            mode: 0,
            entries: Vec::new(),
            cursor: 0,
            acl_state: 0,
            acl_types: 0,
            synthetic_entry: None,
        }
    }

    /// Clear all ACL entries and flags while preserving `self.mode`
    /// (`archive_acl_clear`).
    pub fn clear(&mut self) {
        self.entries.clear();
        self.cursor = 0;
        self.acl_state = 0;
        self.acl_types = 0;
        self.synthetic_entry = None;
    }

    /// Replace `self` with a deep copy of `src` (`archive_acl_copy`).
    pub fn copy_from(&mut self, src: &Self) {
        self.clear();
        self.mode = src.mode;
        for ap in &src.entries {
            if let Some(idx) = self.acl_new_entry(ap.acl_type, ap.permset, ap.tag, ap.id) {
                self.entries[idx].name = ap.name.clone();
            }
        }
    }

    /// Return the bitmask of ACL types currently present (`archive_acl_types`).
    #[inline]
    pub const fn types(&self) -> i32 {
        self.acl_types
    }

    /// Return the number of ACL entries matching `want_type` (`archive_acl_count`).
    ///
    /// Matches libarchive semantics: when `want_type` includes
    /// [`ARCHIVE_ENTRY_ACL_TYPE_ACCESS`] and at least one stored entry matches
    /// `want_type`, the 3 standard mode-derived POSIX.1e access entries
    /// (`USER_OBJ`, `GROUP_OBJ`, `OTHER`) are included in the count.
    pub fn count(&self, want_type: i32) -> usize {
        let mut count = self
            .entries
            .iter()
            .filter(|e| (e.acl_type & want_type) != 0)
            .count();
        if count > 0 && (want_type & ARCHIVE_ENTRY_ACL_TYPE_ACCESS) != 0 {
            count += 3;
        }
        count
    }

    /// If this ACL entry is one of the 3 standard POSIX.1e access entries
    /// (`USER_OBJ`, `GROUP_OBJ`, `OTHER`) with valid `0..=7` permissions, update
    /// `self.mode` directly and return `true` (`acl_special`).
    fn acl_special(&mut self, acl_type: i32, permset: i32, tag: i32) -> bool {
        if acl_type == ARCHIVE_ENTRY_ACL_TYPE_ACCESS && (permset & !0o007) == 0 {
            let bits = (permset & 0o7) as u32;
            match tag {
                ARCHIVE_ENTRY_ACL_USER_OBJ => {
                    self.mode = (self.mode & !0o700) | (bits << 6);
                    return true;
                }
                ARCHIVE_ENTRY_ACL_GROUP_OBJ => {
                    self.mode = (self.mode & !0o070) | (bits << 3);
                    return true;
                }
                ARCHIVE_ENTRY_ACL_OTHER => {
                    self.mode = (self.mode & !0o007) | bits;
                    return true;
                }
                _ => {}
            }
        }
        false
    }

    /// Validate and allocate/overwrite an ACL entry without populating its name
    /// (`acl_new_entry`).
    fn acl_new_entry(&mut self, acl_type: i32, permset: i32, tag: i32, id: i32) -> Option<usize> {
        // Reject invalid type.
        match acl_type {
            ARCHIVE_ENTRY_ACL_TYPE_ACCESS
            | ARCHIVE_ENTRY_ACL_TYPE_DEFAULT
            | ARCHIVE_ENTRY_ACL_TYPE_ALLOW
            | ARCHIVE_ENTRY_ACL_TYPE_DENY
            | ARCHIVE_ENTRY_ACL_TYPE_AUDIT
            | ARCHIVE_ENTRY_ACL_TYPE_ALARM => {}
            _ => return None,
        }

        // Type must agree with existing entries and permset must be compatible.
        if (acl_type & ARCHIVE_ENTRY_ACL_TYPE_NFS4) != 0 {
            if (self.acl_types & !ARCHIVE_ENTRY_ACL_TYPE_NFS4) != 0 {
                return None;
            }
            if (permset & !(ARCHIVE_ENTRY_ACL_PERMS_NFS4 | ARCHIVE_ENTRY_ACL_INHERITANCE_NFS4)) != 0
            {
                return None;
            }
        } else if (acl_type & ARCHIVE_ENTRY_ACL_TYPE_POSIX1E) != 0 {
            if (self.acl_types & !ARCHIVE_ENTRY_ACL_TYPE_POSIX1E) != 0 {
                return None;
            }
            if (permset & !ARCHIVE_ENTRY_ACL_PERMS_POSIX1E) != 0 {
                return None;
            }
        } else {
            return None;
        }

        // Verify tag validity and compatibility with POSIX.1e vs NFSv4.
        match tag {
            ARCHIVE_ENTRY_ACL_USER
            | ARCHIVE_ENTRY_ACL_USER_OBJ
            | ARCHIVE_ENTRY_ACL_GROUP
            | ARCHIVE_ENTRY_ACL_GROUP_OBJ => {}
            ARCHIVE_ENTRY_ACL_MASK | ARCHIVE_ENTRY_ACL_OTHER => {
                if (acl_type & !ARCHIVE_ENTRY_ACL_TYPE_POSIX1E) != 0 {
                    return None;
                }
            }
            ARCHIVE_ENTRY_ACL_EVERYONE => {
                if (acl_type & !ARCHIVE_ENTRY_ACL_TYPE_NFS4) != 0 {
                    return None;
                }
            }
            _ => return None,
        }

        // If a matching POSIX.1e entry already exists, overwrite its permset.
        // NFSv4 entries may be repeated and are never overwritten.
        if (acl_type & ARCHIVE_ENTRY_ACL_TYPE_NFS4) == 0
            && (id != -1 || (tag != ARCHIVE_ENTRY_ACL_USER && tag != ARCHIVE_ENTRY_ACL_GROUP))
        {
            for (idx, existing) in self.entries.iter_mut().enumerate() {
                if existing.acl_type == acl_type && existing.tag == tag && existing.id == id {
                    existing.permset = permset;
                    return Some(idx);
                }
            }
        }

        // Enforce maximum entry count.
        if self.entries.len() >= ARCHIVE_ACL_MAX_ENTRIES {
            return None;
        }

        let idx = self.entries.len();
        self.entries.push(AclEntry {
            acl_type,
            tag,
            permset,
            id,
            name: ArchiveMString::new(),
        });
        self.acl_types |= acl_type;
        Some(idx)
    }

    /// Add a single ACL entry with an optional UTF-8 principal name
    /// (`archive_acl_add_entry`).
    pub fn add_entry(
        &mut self,
        acl_type: i32,
        permset: i32,
        tag: i32,
        id: i32,
        name: Option<&str>,
    ) -> ArchiveResult<()> {
        if self.acl_special(acl_type, permset, tag) {
            return Ok(());
        }
        let idx = self
            .acl_new_entry(acl_type, permset, tag, id)
            .ok_or_else(|| {
                ArchiveError::failed(ARCHIVE_ERRNO_MISC, "Invalid or incompatible ACL entry")
            })?;
        match name {
            Some(s) if !s.is_empty() && !s.starts_with('\0') => {
                self.entries[idx].name.copy_utf8(Some(s));
            }
            _ => {
                self.entries[idx].name.clean();
            }
        }
        Ok(())
    }

    /// Add a single ACL entry with an optional raw byte principal name
    /// (`archive_acl_add_entry_len`).
    pub fn add_entry_bytes(
        &mut self,
        acl_type: i32,
        permset: i32,
        tag: i32,
        id: i32,
        name: Option<&[u8]>,
    ) -> ArchiveResult<()> {
        self.add_entry_len_l(acl_type, permset, tag, id, name, None)
    }

    /// Add a single ACL entry with an optional byte principal name converted via
    /// `sconv` (`archive_acl_add_entry_len_l`).
    pub fn add_entry_len_l(
        &mut self,
        acl_type: i32,
        permset: i32,
        tag: i32,
        id: i32,
        name: Option<&[u8]>,
        sconv: Option<&StringConv>,
    ) -> ArchiveResult<()> {
        if self.acl_special(acl_type, permset, tag) {
            return Ok(());
        }
        let idx = self
            .acl_new_entry(acl_type, permset, tag, id)
            .ok_or_else(|| {
                ArchiveError::failed(ARCHIVE_ERRNO_MISC, "Invalid or incompatible ACL entry")
            })?;
        match name {
            Some(b) if !b.is_empty() && b[0] != 0 => {
                let clean = self.entries[idx].name.copy_mbs_len_l(b, sconv)?;
                if !clean {
                    return Err(ArchiveError::warn(
                        ARCHIVE_ERRNO_MISC,
                        "Cannot convert ACL entry name",
                    ));
                }
            }
            _ => {
                self.entries[idx].name.clean();
            }
        }
        Ok(())
    }

    /// Add a single ACL entry with an optional wide-character principal name
    /// (`archive_acl_add_entry_w_len`).
    pub fn add_entry_w(
        &mut self,
        acl_type: i32,
        permset: i32,
        tag: i32,
        id: i32,
        name: Option<&[char]>,
    ) -> ArchiveResult<()> {
        if self.acl_special(acl_type, permset, tag) {
            return Ok(());
        }
        let idx = self
            .acl_new_entry(acl_type, permset, tag, id)
            .ok_or_else(|| {
                ArchiveError::failed(ARCHIVE_ERRNO_MISC, "Invalid or incompatible ACL entry")
            })?;
        match name {
            Some(w) if !w.is_empty() && w[0] != '\0' => {
                self.entries[idx].name.copy_wcs_len(w, w.len());
            }
            _ => {
                self.entries[idx].name.clean();
            }
        }
        Ok(())
    }

    /// Prepare for reading ACL entries matching `want_type` (`archive_acl_reset`).
    ///
    /// Returns the number of matching entries (including the 3 mode-derived
    /// POSIX.1e access entries when applicable), or `0` if there are no
    /// non-standard entries of that type.
    pub fn reset(&mut self, want_type: i32) -> usize {
        let count = self.count(want_type);
        let cutoff = if (want_type & ARCHIVE_ENTRY_ACL_TYPE_ACCESS) != 0 {
            3
        } else {
            0
        };
        if count > cutoff {
            self.acl_state = ARCHIVE_ENTRY_ACL_USER_OBJ;
        } else {
            self.acl_state = 0;
        }
        self.cursor = 0;
        self.synthetic_entry = None;
        count
    }

    /// Advance and return the next matching ACL entry together with its
    /// libarchive status (`ArchiveStatus::Ok`, `ArchiveStatus::Eof`, or
    /// `ArchiveStatus::Warn` if iteration was not initialized via [`Self::reset`]).
    pub fn next_status(&mut self, want_type: i32) -> (ArchiveStatus, Option<&AclEntry>) {
        if self.acl_state == 0 {
            return (ArchiveStatus::Warn, None);
        }

        if (want_type & ARCHIVE_ENTRY_ACL_TYPE_ACCESS) != 0 {
            match self.acl_state {
                ARCHIVE_ENTRY_ACL_USER_OBJ => {
                    self.acl_state = ARCHIVE_ENTRY_ACL_GROUP_OBJ;
                    self.synthetic_entry = Some(AclEntry {
                        acl_type: ARCHIVE_ENTRY_ACL_TYPE_ACCESS,
                        tag: ARCHIVE_ENTRY_ACL_USER_OBJ,
                        permset: ((self.mode >> 6) & 7) as i32,
                        id: -1,
                        name: ArchiveMString::new(),
                    });
                    return (ArchiveStatus::Ok, self.synthetic_entry.as_ref());
                }
                ARCHIVE_ENTRY_ACL_GROUP_OBJ => {
                    self.acl_state = ARCHIVE_ENTRY_ACL_OTHER;
                    self.synthetic_entry = Some(AclEntry {
                        acl_type: ARCHIVE_ENTRY_ACL_TYPE_ACCESS,
                        tag: ARCHIVE_ENTRY_ACL_GROUP_OBJ,
                        permset: ((self.mode >> 3) & 7) as i32,
                        id: -1,
                        name: ArchiveMString::new(),
                    });
                    return (ArchiveStatus::Ok, self.synthetic_entry.as_ref());
                }
                ARCHIVE_ENTRY_ACL_OTHER => {
                    self.acl_state = -1;
                    self.cursor = 0;
                    self.synthetic_entry = Some(AclEntry {
                        acl_type: ARCHIVE_ENTRY_ACL_TYPE_ACCESS,
                        tag: ARCHIVE_ENTRY_ACL_OTHER,
                        permset: (self.mode & 7) as i32,
                        id: -1,
                        name: ArchiveMString::new(),
                    });
                    return (ArchiveStatus::Ok, self.synthetic_entry.as_ref());
                }
                _ => {}
            }
        }

        while self.cursor < self.entries.len()
            && (self.entries[self.cursor].acl_type & want_type) == 0
        {
            self.cursor += 1;
        }
        if self.cursor >= self.entries.len() {
            self.acl_state = 0;
            return (ArchiveStatus::Eof, None);
        }
        let idx = self.cursor;
        self.cursor += 1;
        (ArchiveStatus::Ok, Some(&self.entries[idx]))
    }

    /// Advance and return the next matching ACL entry (`archive_acl_next`).
    ///
    /// Synthesizes the 3 standard POSIX.1e access entries (`USER_OBJ`,
    /// `GROUP_OBJ`, `OTHER`) from `self.mode` before yielding stored entries
    /// when `want_type` includes [`ARCHIVE_ENTRY_ACL_TYPE_ACCESS`].
    pub fn next_entry(&mut self, want_type: i32) -> Option<&AclEntry> {
        self.next_status(want_type).1
    }

    /// Return all raw stored ACL entries (excluding synthetic mode-derived
    /// POSIX.1e access entries).
    #[inline]
    pub fn entries(&self) -> &[AclEntry] {
        &self.entries
    }

    /// Determine which ACL type mask should be serialized for `flags`
    /// (`archive_acl_text_want_type`).
    fn text_want_type(&self, flags: i32) -> i32 {
        if (self.acl_types & ARCHIVE_ENTRY_ACL_TYPE_NFS4) != 0 {
            if (self.acl_types & ARCHIVE_ENTRY_ACL_TYPE_POSIX1E) != 0 {
                return 0;
            }
            return ARCHIVE_ENTRY_ACL_TYPE_NFS4;
        }

        let mut want_type = 0;
        if (flags & ARCHIVE_ENTRY_ACL_TYPE_ACCESS) != 0 {
            want_type |= ARCHIVE_ENTRY_ACL_TYPE_ACCESS;
        }
        if (flags & ARCHIVE_ENTRY_ACL_TYPE_DEFAULT) != 0 {
            want_type |= ARCHIVE_ENTRY_ACL_TYPE_DEFAULT;
        }
        if want_type == 0 {
            return ARCHIVE_ENTRY_ACL_TYPE_POSIX1E;
        }
        want_type
    }

    /// Return `true` if rendering `want_type` would produce no ACL text
    /// (`archive_acl_text_empty`).
    fn text_empty(&self, want_type: i32) -> bool {
        for ap in &self.entries {
            if (ap.acl_type & want_type) == 0 {
                continue;
            }
            if ap.acl_type == ARCHIVE_ENTRY_ACL_TYPE_ACCESS
                && matches!(
                    ap.tag,
                    ARCHIVE_ENTRY_ACL_USER_OBJ
                        | ARCHIVE_ENTRY_ACL_GROUP_OBJ
                        | ARCHIVE_ENTRY_ACL_OTHER
                )
            {
                continue;
            }
            return false;
        }
        true
    }

    /// Render the ACL to a byte buffer using an optional charset converter
    /// (`archive_acl_to_text_l`).
    pub fn to_text_bytes_l(
        &self,
        mut flags: i32,
        sconv: Option<&StringConv>,
    ) -> ArchiveResult<Option<Vec<u8>>> {
        let want_type = self.text_want_type(flags);
        if want_type == 0 {
            return Ok(None);
        }
        if want_type == ARCHIVE_ENTRY_ACL_TYPE_POSIX1E {
            flags |= ARCHIVE_ENTRY_ACL_STYLE_MARK_DEFAULT;
        }
        if self.text_empty(want_type) {
            return Ok(None);
        }

        let separator = if (flags & ARCHIVE_ENTRY_ACL_STYLE_SEPARATOR_COMMA) != 0 {
            b','
        } else {
            b'\n'
        };

        let mut out = Vec::new();

        if (want_type & ARCHIVE_ENTRY_ACL_TYPE_ACCESS) != 0 {
            append_entry_bytes(
                &mut out,
                None,
                ARCHIVE_ENTRY_ACL_TYPE_ACCESS,
                ARCHIVE_ENTRY_ACL_USER_OBJ,
                flags,
                None,
                (self.mode & 0o700) as i32,
                -1,
            );
            out.push(separator);
            append_entry_bytes(
                &mut out,
                None,
                ARCHIVE_ENTRY_ACL_TYPE_ACCESS,
                ARCHIVE_ENTRY_ACL_GROUP_OBJ,
                flags,
                None,
                (self.mode & 0o070) as i32,
                -1,
            );
            out.push(separator);
            append_entry_bytes(
                &mut out,
                None,
                ARCHIVE_ENTRY_ACL_TYPE_ACCESS,
                ARCHIVE_ENTRY_ACL_OTHER,
                flags,
                None,
                (self.mode & 0o007) as i32,
                -1,
            );
        }

        for ap in &self.entries {
            if (ap.acl_type & want_type) == 0 {
                continue;
            }
            if ap.acl_type == ARCHIVE_ENTRY_ACL_TYPE_ACCESS
                && matches!(
                    ap.tag,
                    ARCHIVE_ENTRY_ACL_USER_OBJ
                        | ARCHIVE_ENTRY_ACL_GROUP_OBJ
                        | ARCHIVE_ENTRY_ACL_OTHER
                )
            {
                continue;
            }
            let prefix = if ap.acl_type == ARCHIVE_ENTRY_ACL_TYPE_DEFAULT
                && (flags & ARCHIVE_ENTRY_ACL_STYLE_MARK_DEFAULT) != 0
            {
                Some(b"default:".as_slice())
            } else {
                None
            };

            let converted_name: Option<Vec<u8>> = if ap.name.is_set() {
                let mut tmp = ap.name.clone();
                match tmp.get_mbs_l(sconv)? {
                    Some((bytes, true)) => Some(bytes.to_vec()),
                    Some((_, false)) => {
                        return Err(ArchiveError::warn(
                            ARCHIVE_ERRNO_FILE_FORMAT,
                            "Cannot convert ACL entry name to target charset",
                        ));
                    }
                    None => None,
                }
            } else {
                None
            };

            if !out.is_empty() {
                out.push(separator);
            }
            let id = if converted_name.is_none() || (flags & ARCHIVE_ENTRY_ACL_STYLE_EXTRA_ID) != 0
            {
                ap.id
            } else {
                -1
            };
            append_entry_bytes(
                &mut out,
                prefix,
                ap.acl_type,
                ap.tag,
                flags,
                converted_name.as_deref(),
                ap.permset,
                id,
            );
        }

        Ok(Some(out))
    }

    /// Render the ACL to a UTF-8 `String` (`archive_acl_to_text`).
    pub fn to_text(&self, flags: i32) -> ArchiveResult<Option<String>> {
        self.to_text_l(flags, None)
    }

    /// Render the ACL to a UTF-8 `String` using an optional charset converter
    /// (`archive_acl_to_text_l`).
    pub fn to_text_l(
        &self,
        flags: i32,
        sconv: Option<&StringConv>,
    ) -> ArchiveResult<Option<String>> {
        let Some(bytes) = self.to_text_bytes_l(flags, sconv)? else {
            return Ok(None);
        };
        let text = String::from_utf8(bytes).map_err(|_| {
            ArchiveError::warn(
                ARCHIVE_ERRNO_FILE_FORMAT,
                "ACL text contains invalid UTF-8 bytes",
            )
        })?;
        Ok(Some(text))
    }

    /// Render the ACL to wide characters (`archive_acl_to_text_w`).
    pub fn to_text_w(&self, mut flags: i32) -> ArchiveResult<Option<Vec<char>>> {
        let want_type = self.text_want_type(flags);
        if want_type == 0 {
            return Ok(None);
        }
        if want_type == ARCHIVE_ENTRY_ACL_TYPE_POSIX1E {
            flags |= ARCHIVE_ENTRY_ACL_STYLE_MARK_DEFAULT;
        }
        if self.text_empty(want_type) {
            return Ok(None);
        }

        let separator = if (flags & ARCHIVE_ENTRY_ACL_STYLE_SEPARATOR_COMMA) != 0 {
            ','
        } else {
            '\n'
        };

        let mut out = Vec::new();

        if (want_type & ARCHIVE_ENTRY_ACL_TYPE_ACCESS) != 0 {
            append_entry_w(
                &mut out,
                None,
                ARCHIVE_ENTRY_ACL_TYPE_ACCESS,
                ARCHIVE_ENTRY_ACL_USER_OBJ,
                flags,
                None,
                (self.mode & 0o700) as i32,
                -1,
            );
            out.push(separator);
            append_entry_w(
                &mut out,
                None,
                ARCHIVE_ENTRY_ACL_TYPE_ACCESS,
                ARCHIVE_ENTRY_ACL_GROUP_OBJ,
                flags,
                None,
                (self.mode & 0o070) as i32,
                -1,
            );
            out.push(separator);
            append_entry_w(
                &mut out,
                None,
                ARCHIVE_ENTRY_ACL_TYPE_ACCESS,
                ARCHIVE_ENTRY_ACL_OTHER,
                flags,
                None,
                (self.mode & 0o007) as i32,
                -1,
            );
        }

        for ap in &self.entries {
            if (ap.acl_type & want_type) == 0 {
                continue;
            }
            if ap.acl_type == ARCHIVE_ENTRY_ACL_TYPE_ACCESS
                && matches!(
                    ap.tag,
                    ARCHIVE_ENTRY_ACL_USER_OBJ
                        | ARCHIVE_ENTRY_ACL_GROUP_OBJ
                        | ARCHIVE_ENTRY_ACL_OTHER
                )
            {
                continue;
            }
            let prefix = if ap.acl_type == ARCHIVE_ENTRY_ACL_TYPE_DEFAULT
                && (flags & ARCHIVE_ENTRY_ACL_STYLE_MARK_DEFAULT) != 0
            {
                Some("default:")
            } else {
                None
            };

            let wname: Option<Vec<char>> = if ap.name.is_set() {
                let mut tmp = ap.name.clone();
                match tmp.get_wcs() {
                    Ok(Some(chars)) => Some(chars.to_vec()),
                    Ok(None) => None,
                    Err(e) if e.is_fatal() => return Err(e),
                    // Matches archive_acl_to_text_w: skip entry on non-ENOMEM wcs error.
                    Err(_) => continue,
                }
            } else {
                None
            };

            if !out.is_empty() {
                out.push(separator);
            }
            let id = if (flags & ARCHIVE_ENTRY_ACL_STYLE_EXTRA_ID) != 0 || wname.is_none() {
                ap.id
            } else {
                -1
            };
            append_entry_w(
                &mut out,
                prefix,
                ap.acl_type,
                ap.tag,
                flags,
                wname.as_deref(),
                ap.permset,
                id,
            );
        }

        Ok(Some(out))
    }

    /// Deprecated compatibility wrapper matching `archive_entry_acl_text_l` /
    /// `archive_entry_acl_text_compat`.
    pub fn to_text_compat_l(
        &self,
        mut flags: i32,
        sconv: Option<&StringConv>,
    ) -> ArchiveResult<Option<String>> {
        if !apply_compat_flags(&mut flags) {
            return Ok(None);
        }
        self.to_text_l(flags, sconv)
    }

    /// Deprecated wide compatibility wrapper matching `archive_entry_acl_text_w`.
    pub fn to_text_compat_w(&self, mut flags: i32) -> ArchiveResult<Option<Vec<char>>> {
        if !apply_compat_flags(&mut flags) {
            return Ok(None);
        }
        self.to_text_w(flags)
    }

    /// Parse ACL text into ACL entries (`archive_acl_from_text`).
    pub fn from_text(&mut self, text: &str, want_type: i32) -> ArchiveResult<()> {
        self.from_text_l(text, want_type, None)
    }

    /// Parse ACL text into ACL entries with an optional charset converter
    /// (`archive_acl_from_text_l`).
    pub fn from_text_l(
        &mut self,
        text: &str,
        want_type: i32,
        sconv: Option<&StringConv>,
    ) -> ArchiveResult<()> {
        self.from_text_bytes_l(text.as_bytes(), want_type, sconv)
    }

    /// Parse raw-byte ACL text into ACL entries (`archive_acl_from_text_nl`).
    ///
    /// `want_type` must be one of [`ARCHIVE_ENTRY_ACL_TYPE_POSIX1E`],
    /// [`ARCHIVE_ENTRY_ACL_TYPE_ACCESS`], [`ARCHIVE_ENTRY_ACL_TYPE_DEFAULT`], or
    /// [`ARCHIVE_ENTRY_ACL_TYPE_NFS4`]. Invalid `want_type` returns a fatal
    /// error. Malformed entries are skipped while valid entries continue to be
    /// parsed, returning a warning error (`ArchiveStatus::Warn`) at the end.
    pub fn from_text_bytes_l(
        &mut self,
        text: &[u8],
        want_type: i32,
        sconv: Option<&StringConv>,
    ) -> ArchiveResult<()> {
        let (want_type, numfields) = match want_type {
            ARCHIVE_ENTRY_ACL_TYPE_POSIX1E | ARCHIVE_ENTRY_ACL_TYPE_ACCESS => {
                (ARCHIVE_ENTRY_ACL_TYPE_ACCESS, 5usize)
            }
            ARCHIVE_ENTRY_ACL_TYPE_DEFAULT => (ARCHIVE_ENTRY_ACL_TYPE_DEFAULT, 5usize),
            ARCHIVE_ENTRY_ACL_TYPE_NFS4 => (ARCHIVE_ENTRY_ACL_TYPE_NFS4, 6usize),
            _ => {
                return Err(ArchiveError::fatal(
                    ARCHIVE_ERRNO_MISC,
                    "Invalid ACL want_type",
                ));
            }
        };

        let mut had_warn = false;
        let mut types = 0i32;
        let mut pos = 0usize;
        let text_len = text.len();

        while pos < text_len && text[pos] != 0 {
            let mut field = [(0usize, 0usize); 6];
            let mut fields = 0usize;
            loop {
                let (start, end, sep) = next_field_bytes(text, &mut pos);
                if fields < numfields {
                    field[fields] = (start, end);
                }
                fields += 1;
                if sep != b':' {
                    break;
                }
            }
            for slot in field.iter_mut().take(numfields).skip(fields) {
                *slot = (0, 0);
            }

            if field[0].0 == text_len {
                // Empty trailing entry (consumed only separators/whitespace).
                had_warn = true;
                continue;
            }
            if text[field[0].0] == b'#' {
                // Comment line; skip without warning.
                continue;
            }

            let mut n = 0usize;
            let mut sol = 0usize;
            let mut id = -1i32;
            let mut permset = 0i32;
            let mut name_span: Option<(usize, usize)> = None;
            let entry_type: i32;
            let mut tag: i32;

            if want_type != ARCHIVE_ENTRY_ACL_TYPE_NFS4 {
                // POSIX.1e ACLs.
                let (s0, e0) = field[0];
                let len0 = e0 - s0;
                if len0 > 0
                    && text[s0] == b'd'
                    && (len0 == 1 || (len0 >= 7 && &text[s0 + 1..s0 + 7] == b"efault"))
                {
                    entry_type = ARCHIVE_ENTRY_ACL_TYPE_DEFAULT;
                    if len0 > 7 {
                        field[0].0 += 7;
                    } else {
                        n = 1;
                    }
                } else {
                    entry_type = want_type;
                }

                // Check for a numeric ID in field n+1 or optional field n+3.
                match parse_int_bytes(&text[field[n + 1].0..field[n + 1].1]) {
                    ParsedInt::Value(v) => id = v,
                    ParsedInt::NotInt => {}
                    ParsedInt::Overflow => {
                        had_warn = true;
                        continue;
                    }
                }
                if id == -1 && fields > (n + 3) {
                    match parse_int_bytes(&text[field[n + 3].0..field[n + 3].1]) {
                        ParsedInt::Value(v) => id = v,
                        ParsedInt::NotInt => {}
                        ParsedInt::Overflow => {
                            had_warn = true;
                            continue;
                        }
                    }
                }

                let tag_slice = &text[field[n].0..field[n].1];
                if tag_slice.is_empty() {
                    had_warn = true;
                    continue;
                }
                tag = match tag_slice {
                    b"u" | b"user" => ARCHIVE_ENTRY_ACL_USER_OBJ,
                    b"g" | b"group" => ARCHIVE_ENTRY_ACL_GROUP_OBJ,
                    b"o" | b"other" => ARCHIVE_ENTRY_ACL_OTHER,
                    b"m" | b"mask" => ARCHIVE_ENTRY_ACL_MASK,
                    _ => 0,
                };

                match tag {
                    ARCHIVE_ENTRY_ACL_OTHER | ARCHIVE_ENTRY_ACL_MASK => {
                        let f_next = &text[field[n + 1].0..field[n + 1].1];
                        if fields == (n + 2)
                            && !f_next.is_empty()
                            && parse_mode_bytes(f_next, &mut permset)
                        {
                            // Solaris-style "other:rwx" / "mask:r-x"
                            sol = 1;
                        } else if fields == (n + 3) && !f_next.is_empty() {
                            had_warn = true;
                            continue;
                        }
                    }
                    ARCHIVE_ENTRY_ACL_USER_OBJ | ARCHIVE_ENTRY_ACL_GROUP_OBJ => {
                        if id != -1 || field[n + 1].0 < field[n + 1].1 {
                            name_span = Some(field[n + 1]);
                            tag = if tag == ARCHIVE_ENTRY_ACL_USER_OBJ {
                                ARCHIVE_ENTRY_ACL_USER
                            } else {
                                ARCHIVE_ENTRY_ACL_GROUP
                            };
                        }
                    }
                    _ => {
                        had_warn = true;
                        continue;
                    }
                }

                let mode_idx = n + 2 - sol;
                if permset == 0
                    && !parse_mode_bytes(&text[field[mode_idx].0..field[mode_idx].1], &mut permset)
                {
                    had_warn = true;
                    continue;
                }
            } else {
                // NFSv4 ACLs.
                let tag_slice = &text[field[0].0..field[0].1];
                tag = match tag_slice {
                    b"user" => ARCHIVE_ENTRY_ACL_USER,
                    b"group" => ARCHIVE_ENTRY_ACL_GROUP,
                    b"owner@" => ARCHIVE_ENTRY_ACL_USER_OBJ,
                    b"group@" => ARCHIVE_ENTRY_ACL_GROUP_OBJ,
                    b"everyone@" => ARCHIVE_ENTRY_ACL_EVERYONE,
                    _ => 0,
                };
                if tag == 0 {
                    had_warn = true;
                    continue;
                } else if tag == ARCHIVE_ENTRY_ACL_USER || tag == ARCHIVE_ENTRY_ACL_GROUP {
                    n = 1;
                    name_span = Some(field[1]);
                    match parse_int_bytes(&text[field[1].0..field[1].1]) {
                        ParsedInt::Value(v) => id = v,
                        ParsedInt::NotInt => {}
                        ParsedInt::Overflow => {
                            had_warn = true;
                            continue;
                        }
                    }
                } else {
                    n = 0;
                }

                if !parse_nfs4_perms_bytes(&text[field[1 + n].0..field[1 + n].1], &mut permset) {
                    had_warn = true;
                    continue;
                }
                if !parse_nfs4_flags_bytes(&text[field[2 + n].0..field[2 + n].1], &mut permset) {
                    had_warn = true;
                    continue;
                }
                entry_type = match &text[field[3 + n].0..field[3 + n].1] {
                    b"deny" => ARCHIVE_ENTRY_ACL_TYPE_DENY,
                    b"allow" => ARCHIVE_ENTRY_ACL_TYPE_ALLOW,
                    b"audit" => ARCHIVE_ENTRY_ACL_TYPE_AUDIT,
                    b"alarm" => ARCHIVE_ENTRY_ACL_TYPE_ALARM,
                    _ => 0,
                };
                if entry_type == 0 {
                    had_warn = true;
                    continue;
                }
                match parse_int_bytes(&text[field[4 + n].0..field[4 + n].1]) {
                    ParsedInt::Value(v) => id = v,
                    ParsedInt::NotInt => {}
                    ParsedInt::Overflow => {
                        had_warn = true;
                        continue;
                    }
                }
            }

            if self.entries.len() >= ARCHIVE_ACL_MAX_ENTRIES {
                had_warn = true;
                break;
            }

            let name_bytes = name_span.filter(|&(s, e)| s < e).map(|(s, e)| &text[s..e]);

            match self.add_entry_len_l(entry_type, permset, tag, id, name_bytes, sconv) {
                Ok(()) => {}
                Err(e) if e.status().code() < ArchiveStatus::Warn.code() => return Err(e),
                Err(_) => had_warn = true,
            }
            types |= entry_type;
        }

        self.reset(types);
        if had_warn {
            Err(ArchiveError::warn(
                ARCHIVE_ERRNO_MISC,
                "ACL text contains invalid or ignored entries",
            ))
        } else {
            Ok(())
        }
    }

    /// Parse wide-character ACL text into ACL entries (`archive_acl_from_text_w`).
    pub fn from_text_w(&mut self, text: &[char], want_type: i32) -> ArchiveResult<()> {
        let (want_type, numfields) = match want_type {
            ARCHIVE_ENTRY_ACL_TYPE_POSIX1E | ARCHIVE_ENTRY_ACL_TYPE_ACCESS => {
                (ARCHIVE_ENTRY_ACL_TYPE_ACCESS, 5usize)
            }
            ARCHIVE_ENTRY_ACL_TYPE_DEFAULT => (ARCHIVE_ENTRY_ACL_TYPE_DEFAULT, 5usize),
            ARCHIVE_ENTRY_ACL_TYPE_NFS4 => (ARCHIVE_ENTRY_ACL_TYPE_NFS4, 6usize),
            _ => {
                return Err(ArchiveError::fatal(
                    ARCHIVE_ERRNO_MISC,
                    "Invalid ACL want_type",
                ));
            }
        };

        let mut had_warn = false;
        let mut types = 0i32;
        let mut pos = 0usize;
        let text_len = text.len();

        while pos < text_len && text[pos] != '\0' {
            let mut field = [(0usize, 0usize); 6];
            let mut fields = 0usize;
            loop {
                let (start, end, sep) = next_field_w(text, &mut pos);
                if fields < numfields {
                    field[fields] = (start, end);
                }
                fields += 1;
                if sep != ':' {
                    break;
                }
            }
            for slot in field.iter_mut().take(numfields).skip(fields) {
                *slot = (0, 0);
            }

            if field[0].0 == text_len || text[field[0].0] == '\0' {
                had_warn = true;
                continue;
            }
            if text[field[0].0] == '#' {
                continue;
            }

            let mut n = 0usize;
            let mut sol = 0usize;
            let mut id = -1i32;
            let mut permset = 0i32;
            let mut name_span: Option<(usize, usize)> = None;
            let entry_type: i32;
            let mut tag: i32;

            if want_type != ARCHIVE_ENTRY_ACL_TYPE_NFS4 {
                let (s0, e0) = field[0];
                let len0 = e0 - s0;
                if len0 > 0
                    && text[s0] == 'd'
                    && (len0 == 1
                        || (len0 >= 7 && text[s0 + 1..s0 + 7] == ['e', 'f', 'a', 'u', 'l', 't']))
                {
                    entry_type = ARCHIVE_ENTRY_ACL_TYPE_DEFAULT;
                    if len0 > 7 {
                        field[0].0 += 7;
                    } else {
                        n = 1;
                    }
                } else {
                    entry_type = want_type;
                }

                match parse_int_w(&text[field[n + 1].0..field[n + 1].1]) {
                    ParsedInt::Value(v) => id = v,
                    ParsedInt::NotInt => {}
                    ParsedInt::Overflow => {
                        had_warn = true;
                        continue;
                    }
                }
                if id == -1 && fields > (n + 3) {
                    match parse_int_w(&text[field[n + 3].0..field[n + 3].1]) {
                        ParsedInt::Value(v) => id = v,
                        ParsedInt::NotInt => {}
                        ParsedInt::Overflow => {
                            had_warn = true;
                            continue;
                        }
                    }
                }

                let tag_slice = &text[field[n].0..field[n].1];
                if tag_slice.is_empty() {
                    had_warn = true;
                    continue;
                }
                tag = match tag_slice {
                    ['u'] | ['u', 's', 'e', 'r'] => ARCHIVE_ENTRY_ACL_USER_OBJ,
                    ['g'] | ['g', 'r', 'o', 'u', 'p'] => ARCHIVE_ENTRY_ACL_GROUP_OBJ,
                    ['o'] | ['o', 't', 'h', 'e', 'r'] => ARCHIVE_ENTRY_ACL_OTHER,
                    ['m'] | ['m', 'a', 's', 'k'] => ARCHIVE_ENTRY_ACL_MASK,
                    _ => 0,
                };

                match tag {
                    ARCHIVE_ENTRY_ACL_OTHER | ARCHIVE_ENTRY_ACL_MASK => {
                        let f_next = &text[field[n + 1].0..field[n + 1].1];
                        if fields == (n + 2)
                            && !f_next.is_empty()
                            && parse_mode_w(f_next, &mut permset)
                        {
                            sol = 1;
                        } else if fields == (n + 3) && !f_next.is_empty() {
                            had_warn = true;
                            continue;
                        }
                    }
                    ARCHIVE_ENTRY_ACL_USER_OBJ | ARCHIVE_ENTRY_ACL_GROUP_OBJ => {
                        if id != -1 || field[n + 1].0 < field[n + 1].1 {
                            name_span = Some(field[n + 1]);
                            tag = if tag == ARCHIVE_ENTRY_ACL_USER_OBJ {
                                ARCHIVE_ENTRY_ACL_USER
                            } else {
                                ARCHIVE_ENTRY_ACL_GROUP
                            };
                        }
                    }
                    _ => {
                        had_warn = true;
                        continue;
                    }
                }

                let mode_idx = n + 2 - sol;
                if permset == 0
                    && !parse_mode_w(&text[field[mode_idx].0..field[mode_idx].1], &mut permset)
                {
                    had_warn = true;
                    continue;
                }
            } else {
                let tag_slice = &text[field[0].0..field[0].1];
                tag = match tag_slice {
                    ['u', 's', 'e', 'r'] => ARCHIVE_ENTRY_ACL_USER,
                    ['g', 'r', 'o', 'u', 'p'] => ARCHIVE_ENTRY_ACL_GROUP,
                    ['o', 'w', 'n', 'e', 'r', '@'] => ARCHIVE_ENTRY_ACL_USER_OBJ,
                    ['g', 'r', 'o', 'u', 'p', '@'] => ARCHIVE_ENTRY_ACL_GROUP_OBJ,
                    ['e', 'v', 'e', 'r', 'y', 'o', 'n', 'e', '@'] => ARCHIVE_ENTRY_ACL_EVERYONE,
                    _ => 0,
                };
                if tag == 0 {
                    had_warn = true;
                    continue;
                } else if tag == ARCHIVE_ENTRY_ACL_USER || tag == ARCHIVE_ENTRY_ACL_GROUP {
                    n = 1;
                    name_span = Some(field[1]);
                    match parse_int_w(&text[field[1].0..field[1].1]) {
                        ParsedInt::Value(v) => id = v,
                        ParsedInt::NotInt => {}
                        ParsedInt::Overflow => {
                            had_warn = true;
                            continue;
                        }
                    }
                } else {
                    n = 0;
                }

                if !parse_nfs4_perms_w(&text[field[1 + n].0..field[1 + n].1], &mut permset) {
                    had_warn = true;
                    continue;
                }
                if !parse_nfs4_flags_w(&text[field[2 + n].0..field[2 + n].1], &mut permset) {
                    had_warn = true;
                    continue;
                }
                entry_type = match &text[field[3 + n].0..field[3 + n].1] {
                    ['d', 'e', 'n', 'y'] => ARCHIVE_ENTRY_ACL_TYPE_DENY,
                    ['a', 'l', 'l', 'o', 'w'] => ARCHIVE_ENTRY_ACL_TYPE_ALLOW,
                    ['a', 'u', 'd', 'i', 't'] => ARCHIVE_ENTRY_ACL_TYPE_AUDIT,
                    ['a', 'l', 'a', 'r', 'm'] => ARCHIVE_ENTRY_ACL_TYPE_ALARM,
                    _ => 0,
                };
                if entry_type == 0 {
                    had_warn = true;
                    continue;
                }
                match parse_int_w(&text[field[4 + n].0..field[4 + n].1]) {
                    ParsedInt::Value(v) => id = v,
                    ParsedInt::NotInt => {}
                    ParsedInt::Overflow => {
                        had_warn = true;
                        continue;
                    }
                }
            }

            if self.entries.len() >= ARCHIVE_ACL_MAX_ENTRIES {
                had_warn = true;
                break;
            }

            let name_chars = name_span.filter(|&(s, e)| s < e).map(|(s, e)| &text[s..e]);

            match self.add_entry_w(entry_type, permset, tag, id, name_chars) {
                Ok(()) => {}
                Err(e) if e.status().code() < ArchiveStatus::Warn.code() => return Err(e),
                Err(_) => had_warn = true,
            }
            types |= entry_type;
        }

        self.reset(types);
        if had_warn {
            Err(ArchiveError::warn(
                ARCHIVE_ERRNO_MISC,
                "ACL text contains invalid or ignored entries",
            ))
        } else {
            Ok(())
        }
    }
}

/// Apply deprecated `archive_entry_acl_text_compat` flag mapping.
fn apply_compat_flags(flags: &mut i32) -> bool {
    if (*flags & ARCHIVE_ENTRY_ACL_TYPE_POSIX1E) == 0 {
        return false;
    }
    if (*flags & OLD_ARCHIVE_ENTRY_ACL_STYLE_EXTRA_ID) != 0 {
        *flags |= ARCHIVE_ENTRY_ACL_STYLE_EXTRA_ID;
    }
    if (*flags & OLD_ARCHIVE_ENTRY_ACL_STYLE_MARK_DEFAULT) != 0 {
        *flags |= ARCHIVE_ENTRY_ACL_STYLE_MARK_DEFAULT;
    }
    *flags |= ARCHIVE_ENTRY_ACL_STYLE_SEPARATOR_COMMA;
    true
}

/// Append a non-negative decimal ID (clamping negative IDs to `0`, matching `append_id`).
fn append_id_bytes(out: &mut Vec<u8>, id: i32) {
    let val = if id < 0 { 0u32 } else { id as u32 };
    let mut buf = [0u8; 10];
    let mut n = val;
    let mut idx = buf.len();
    loop {
        idx -= 1;
        buf[idx] = b'0' + (n % 10) as u8;
        n /= 10;
        if n == 0 {
            break;
        }
    }
    out.extend_from_slice(&buf[idx..]);
}

/// Append a non-negative decimal ID to a `Vec<char>` (matching `append_id_w`).
fn append_id_w(out: &mut Vec<char>, id: i32) {
    let val = if id < 0 { 0u32 } else { id as u32 };
    let mut buf = ['0'; 10];
    let mut n = val;
    let mut idx = buf.len();
    loop {
        idx -= 1;
        buf[idx] = (b'0' + (n % 10) as u8) as char;
        n /= 10;
        if n == 0 {
            break;
        }
    }
    out.extend_from_slice(&buf[idx..]);
}

/// Format a single ACL entry to bytes (`append_entry`).
#[allow(clippy::too_many_arguments)]
fn append_entry_bytes(
    out: &mut Vec<u8>,
    prefix: Option<&[u8]>,
    acl_type: i32,
    tag: i32,
    flags: i32,
    mut name: Option<&[u8]>,
    perm: i32,
    mut id: i32,
) {
    if let Some(p) = prefix {
        out.extend_from_slice(p);
    }
    match tag {
        ARCHIVE_ENTRY_ACL_USER_OBJ => {
            name = None;
            id = -1;
            if (acl_type & ARCHIVE_ENTRY_ACL_TYPE_NFS4) != 0 {
                out.extend_from_slice(b"owner@");
            } else {
                out.extend_from_slice(b"user");
            }
        }
        ARCHIVE_ENTRY_ACL_USER => {
            out.extend_from_slice(b"user");
        }
        ARCHIVE_ENTRY_ACL_GROUP_OBJ => {
            name = None;
            id = -1;
            if (acl_type & ARCHIVE_ENTRY_ACL_TYPE_NFS4) != 0 {
                out.extend_from_slice(b"group@");
            } else {
                out.extend_from_slice(b"group");
            }
        }
        ARCHIVE_ENTRY_ACL_GROUP => {
            out.extend_from_slice(b"group");
        }
        ARCHIVE_ENTRY_ACL_MASK => {
            out.extend_from_slice(b"mask");
            name = None;
            id = -1;
        }
        ARCHIVE_ENTRY_ACL_OTHER => {
            out.extend_from_slice(b"other");
            name = None;
            id = -1;
        }
        ARCHIVE_ENTRY_ACL_EVERYONE => {
            out.extend_from_slice(b"everyone@");
            name = None;
            id = -1;
        }
        _ => {}
    }
    out.push(b':');

    if (acl_type & ARCHIVE_ENTRY_ACL_TYPE_POSIX1E) != 0
        || tag == ARCHIVE_ENTRY_ACL_USER
        || tag == ARCHIVE_ENTRY_ACL_GROUP
    {
        if let Some(n) = name {
            out.extend_from_slice(n);
        } else if tag == ARCHIVE_ENTRY_ACL_USER || tag == ARCHIVE_ENTRY_ACL_GROUP {
            append_id_bytes(out, id);
            if (acl_type & ARCHIVE_ENTRY_ACL_TYPE_NFS4) == 0 {
                id = -1;
            }
        }
        // Solaris style omits the second colon after `other` and `mask`.
        if (flags & ARCHIVE_ENTRY_ACL_STYLE_SOLARIS) == 0
            || (tag != ARCHIVE_ENTRY_ACL_OTHER && tag != ARCHIVE_ENTRY_ACL_MASK)
        {
            out.push(b':');
        }
    }

    if (acl_type & ARCHIVE_ENTRY_ACL_TYPE_POSIX1E) != 0 {
        out.push(if (perm & 0o444) != 0 { b'r' } else { b'-' });
        out.push(if (perm & 0o222) != 0 { b'w' } else { b'-' });
        out.push(if (perm & 0o111) != 0 { b'x' } else { b'-' });
    } else {
        let compact = (flags & ARCHIVE_ENTRY_ACL_STYLE_COMPACT) != 0;
        for &(bit, ch, _) in NFSV4_ACL_PERM_MAP {
            if (perm & bit) != 0 {
                out.push(ch);
            } else if !compact {
                out.push(b'-');
            }
        }
        out.push(b':');
        for &(bit, ch, _) in NFSV4_ACL_FLAG_MAP {
            if (perm & bit) != 0 {
                out.push(ch);
            } else if !compact {
                out.push(b'-');
            }
        }
        out.push(b':');
        match acl_type {
            ARCHIVE_ENTRY_ACL_TYPE_ALLOW => out.extend_from_slice(b"allow"),
            ARCHIVE_ENTRY_ACL_TYPE_DENY => out.extend_from_slice(b"deny"),
            ARCHIVE_ENTRY_ACL_TYPE_AUDIT => out.extend_from_slice(b"audit"),
            ARCHIVE_ENTRY_ACL_TYPE_ALARM => out.extend_from_slice(b"alarm"),
            _ => {}
        }
    }

    if id != -1 {
        out.push(b':');
        append_id_bytes(out, id);
    }
}

/// Format a single ACL entry to wide characters (`append_entry_w`).
#[allow(clippy::too_many_arguments)]
fn append_entry_w(
    out: &mut Vec<char>,
    prefix: Option<&str>,
    acl_type: i32,
    tag: i32,
    flags: i32,
    mut name: Option<&[char]>,
    perm: i32,
    mut id: i32,
) {
    if let Some(p) = prefix {
        out.extend(p.chars());
    }
    match tag {
        ARCHIVE_ENTRY_ACL_USER_OBJ => {
            name = None;
            id = -1;
            if (acl_type & ARCHIVE_ENTRY_ACL_TYPE_NFS4) != 0 {
                out.extend("owner@".chars());
            } else {
                out.extend("user".chars());
            }
        }
        ARCHIVE_ENTRY_ACL_USER => {
            out.extend("user".chars());
        }
        ARCHIVE_ENTRY_ACL_GROUP_OBJ => {
            name = None;
            id = -1;
            if (acl_type & ARCHIVE_ENTRY_ACL_TYPE_NFS4) != 0 {
                out.extend("group@".chars());
            } else {
                out.extend("group".chars());
            }
        }
        ARCHIVE_ENTRY_ACL_GROUP => {
            out.extend("group".chars());
        }
        ARCHIVE_ENTRY_ACL_MASK => {
            out.extend("mask".chars());
            name = None;
            id = -1;
        }
        ARCHIVE_ENTRY_ACL_OTHER => {
            out.extend("other".chars());
            name = None;
            id = -1;
        }
        ARCHIVE_ENTRY_ACL_EVERYONE => {
            out.extend("everyone@".chars());
            name = None;
            id = -1;
        }
        _ => {}
    }
    out.push(':');

    if (acl_type & ARCHIVE_ENTRY_ACL_TYPE_POSIX1E) != 0
        || tag == ARCHIVE_ENTRY_ACL_USER
        || tag == ARCHIVE_ENTRY_ACL_GROUP
    {
        if let Some(n) = name {
            out.extend_from_slice(n);
        } else if tag == ARCHIVE_ENTRY_ACL_USER || tag == ARCHIVE_ENTRY_ACL_GROUP {
            append_id_w(out, id);
            if (acl_type & ARCHIVE_ENTRY_ACL_TYPE_NFS4) == 0 {
                id = -1;
            }
        }
        if (flags & ARCHIVE_ENTRY_ACL_STYLE_SOLARIS) == 0
            || (tag != ARCHIVE_ENTRY_ACL_OTHER && tag != ARCHIVE_ENTRY_ACL_MASK)
        {
            out.push(':');
        }
    }

    if (acl_type & ARCHIVE_ENTRY_ACL_TYPE_POSIX1E) != 0 {
        out.push(if (perm & 0o444) != 0 { 'r' } else { '-' });
        out.push(if (perm & 0o222) != 0 { 'w' } else { '-' });
        out.push(if (perm & 0o111) != 0 { 'x' } else { '-' });
    } else {
        let compact = (flags & ARCHIVE_ENTRY_ACL_STYLE_COMPACT) != 0;
        for &(bit, _, ch) in NFSV4_ACL_PERM_MAP {
            if (perm & bit) != 0 {
                out.push(ch);
            } else if !compact {
                out.push('-');
            }
        }
        out.push(':');
        for &(bit, _, ch) in NFSV4_ACL_FLAG_MAP {
            if (perm & bit) != 0 {
                out.push(ch);
            } else if !compact {
                out.push('-');
            }
        }
        out.push(':');
        match acl_type {
            ARCHIVE_ENTRY_ACL_TYPE_ALLOW => out.extend("allow".chars()),
            ARCHIVE_ENTRY_ACL_TYPE_DENY => out.extend("deny".chars()),
            ARCHIVE_ENTRY_ACL_TYPE_AUDIT => out.extend("audit".chars()),
            ARCHIVE_ENTRY_ACL_TYPE_ALARM => out.extend("alarm".chars()),
            _ => {}
        }
    }

    if id != -1 {
        out.push(':');
        append_id_w(out, id);
    }
}

/// Result of parsing a non-negative decimal integer field (`isint` / `isint_w`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ParsedInt {
    /// Empty or contains non-digit characters (`return 0`).
    NotInt,
    /// Valid decimal integer (`return 1`).
    Value(i32),
    /// Overflowed libarchive's `isint` limit (`return -1`).
    Overflow,
}

fn parse_int_bytes(slice: &[u8]) -> ParsedInt {
    if slice.is_empty() {
        return ParsedInt::NotInt;
    }
    let mut n: i32 = 0;
    for &b in slice {
        if !b.is_ascii_digit() {
            return ParsedInt::NotInt;
        }
        let d = i32::from(b - b'0');
        // Exact libarchive boundary: rejects >= INT_MAX (max accepted is INT_MAX - 1).
        if n > (i32::MAX / 10) || (n == i32::MAX / 10 && d >= i32::MAX % 10) {
            return ParsedInt::Overflow;
        }
        n = n * 10 + d;
    }
    ParsedInt::Value(n)
}

fn parse_int_w(slice: &[char]) -> ParsedInt {
    if slice.is_empty() {
        return ParsedInt::NotInt;
    }
    let mut n: i32 = 0;
    for &c in slice {
        if !c.is_ascii_digit() {
            return ParsedInt::NotInt;
        }
        let d = (c as u32 - '0' as u32) as i32;
        if n > (i32::MAX / 10) || (n == i32::MAX / 10 && d >= i32::MAX % 10) {
            return ParsedInt::Overflow;
        }
        n = n * 10 + d;
    }
    ParsedInt::Value(n)
}

/// Parse a POSIX.1e mode field (`ismode`).
fn parse_mode_bytes(slice: &[u8], permset: &mut i32) -> bool {
    if slice.is_empty() {
        return false;
    }
    *permset = 0;
    for &b in slice {
        match b {
            b'r' | b'R' => *permset |= ARCHIVE_ENTRY_ACL_READ,
            b'w' | b'W' => *permset |= ARCHIVE_ENTRY_ACL_WRITE,
            b'x' | b'X' => *permset |= ARCHIVE_ENTRY_ACL_EXECUTE,
            b'-' => {}
            _ => return false,
        }
    }
    true
}

/// Parse a wide-character POSIX.1e mode field (`ismode_w`).
fn parse_mode_w(slice: &[char], permset: &mut i32) -> bool {
    if slice.is_empty() {
        return false;
    }
    *permset = 0;
    for &c in slice {
        match c {
            'r' | 'R' => *permset |= ARCHIVE_ENTRY_ACL_READ,
            'w' | 'W' => *permset |= ARCHIVE_ENTRY_ACL_WRITE,
            'x' | 'X' => *permset |= ARCHIVE_ENTRY_ACL_EXECUTE,
            '-' => {}
            _ => return false,
        }
    }
    true
}

/// Parse an NFSv4 permission field (`is_nfs4_perms`).
fn parse_nfs4_perms_bytes(slice: &[u8], permset: &mut i32) -> bool {
    for &b in slice {
        match b {
            b'r' => *permset |= ARCHIVE_ENTRY_ACL_READ_DATA,
            b'w' => *permset |= ARCHIVE_ENTRY_ACL_WRITE_DATA,
            b'x' => *permset |= ARCHIVE_ENTRY_ACL_EXECUTE,
            b'p' => *permset |= ARCHIVE_ENTRY_ACL_APPEND_DATA,
            b'D' => *permset |= ARCHIVE_ENTRY_ACL_DELETE_CHILD,
            b'd' => *permset |= ARCHIVE_ENTRY_ACL_DELETE,
            b'a' => *permset |= ARCHIVE_ENTRY_ACL_READ_ATTRIBUTES,
            b'A' => *permset |= ARCHIVE_ENTRY_ACL_WRITE_ATTRIBUTES,
            b'R' => *permset |= ARCHIVE_ENTRY_ACL_READ_NAMED_ATTRS,
            b'W' => *permset |= ARCHIVE_ENTRY_ACL_WRITE_NAMED_ATTRS,
            b'c' => *permset |= ARCHIVE_ENTRY_ACL_READ_ACL,
            b'C' => *permset |= ARCHIVE_ENTRY_ACL_WRITE_ACL,
            b'o' => *permset |= ARCHIVE_ENTRY_ACL_WRITE_OWNER,
            b's' => *permset |= ARCHIVE_ENTRY_ACL_SYNCHRONIZE,
            b'-' => {}
            _ => return false,
        }
    }
    true
}

/// Parse a wide-character NFSv4 permission field (`is_nfs4_perms_w`).
fn parse_nfs4_perms_w(slice: &[char], permset: &mut i32) -> bool {
    for &c in slice {
        match c {
            'r' => *permset |= ARCHIVE_ENTRY_ACL_READ_DATA,
            'w' => *permset |= ARCHIVE_ENTRY_ACL_WRITE_DATA,
            'x' => *permset |= ARCHIVE_ENTRY_ACL_EXECUTE,
            'p' => *permset |= ARCHIVE_ENTRY_ACL_APPEND_DATA,
            'D' => *permset |= ARCHIVE_ENTRY_ACL_DELETE_CHILD,
            'd' => *permset |= ARCHIVE_ENTRY_ACL_DELETE,
            'a' => *permset |= ARCHIVE_ENTRY_ACL_READ_ATTRIBUTES,
            'A' => *permset |= ARCHIVE_ENTRY_ACL_WRITE_ATTRIBUTES,
            'R' => *permset |= ARCHIVE_ENTRY_ACL_READ_NAMED_ATTRS,
            'W' => *permset |= ARCHIVE_ENTRY_ACL_WRITE_NAMED_ATTRS,
            'c' => *permset |= ARCHIVE_ENTRY_ACL_READ_ACL,
            'C' => *permset |= ARCHIVE_ENTRY_ACL_WRITE_ACL,
            'o' => *permset |= ARCHIVE_ENTRY_ACL_WRITE_OWNER,
            's' => *permset |= ARCHIVE_ENTRY_ACL_SYNCHRONIZE,
            '-' => {}
            _ => return false,
        }
    }
    true
}

/// Parse an NFSv4 inheritance flags field (`is_nfs4_flags`).
fn parse_nfs4_flags_bytes(slice: &[u8], permset: &mut i32) -> bool {
    for &b in slice {
        match b {
            b'f' => *permset |= ARCHIVE_ENTRY_ACL_ENTRY_FILE_INHERIT,
            b'd' => *permset |= ARCHIVE_ENTRY_ACL_ENTRY_DIRECTORY_INHERIT,
            b'i' => *permset |= ARCHIVE_ENTRY_ACL_ENTRY_INHERIT_ONLY,
            b'n' => *permset |= ARCHIVE_ENTRY_ACL_ENTRY_NO_PROPAGATE_INHERIT,
            b'S' => *permset |= ARCHIVE_ENTRY_ACL_ENTRY_SUCCESSFUL_ACCESS,
            b'F' => *permset |= ARCHIVE_ENTRY_ACL_ENTRY_FAILED_ACCESS,
            b'I' => *permset |= ARCHIVE_ENTRY_ACL_ENTRY_INHERITED,
            b'-' => {}
            _ => return false,
        }
    }
    true
}

/// Parse a wide-character NFSv4 inheritance flags field (`is_nfs4_flags_w`).
fn parse_nfs4_flags_w(slice: &[char], permset: &mut i32) -> bool {
    for &c in slice {
        match c {
            'f' => *permset |= ARCHIVE_ENTRY_ACL_ENTRY_FILE_INHERIT,
            'd' => *permset |= ARCHIVE_ENTRY_ACL_ENTRY_DIRECTORY_INHERIT,
            'i' => *permset |= ARCHIVE_ENTRY_ACL_ENTRY_INHERIT_ONLY,
            'n' => *permset |= ARCHIVE_ENTRY_ACL_ENTRY_NO_PROPAGATE_INHERIT,
            'S' => *permset |= ARCHIVE_ENTRY_ACL_ENTRY_SUCCESSFUL_ACCESS,
            'F' => *permset |= ARCHIVE_ENTRY_ACL_ENTRY_FAILED_ACCESS,
            'I' => *permset |= ARCHIVE_ENTRY_ACL_ENTRY_INHERITED,
            '-' => {}
            _ => return false,
        }
    }
    true
}

/// Scan the next field from byte input (`next_field` in `archive_acl.c`).
fn next_field_bytes(text: &[u8], pos: &mut usize) -> (usize, usize, u8) {
    let len = text.len();

    // Skip leading whitespace.
    while *pos < len && matches!(text[*pos], b' ' | b'\t' | b'\n') {
        *pos += 1;
    }
    let start = *pos;

    // Locate end of field token.
    while *pos < len && !matches!(text[*pos], b' ' | b'\t' | b'\n' | b',' | b':' | b'#') {
        *pos += 1;
    }
    let end = *pos;

    // Scan to separator.
    while *pos < len && !matches!(text[*pos], b',' | b':' | b'\n' | b'#') {
        *pos += 1;
    }
    let mut sep = if *pos < len { text[*pos] } else { 0 };

    // Handle in-field comments.
    if sep == b'#' {
        while *pos < len && !matches!(text[*pos], b',' | b'\n') {
            *pos += 1;
        }
        sep = if *pos < len { text[*pos] } else { 0 };
    }

    // Consume separator.
    if *pos < len {
        *pos += 1;
    }

    (start, end, sep)
}

/// Scan the next field from wide-character input (`next_field_w` in `archive_acl.c`).
fn next_field_w(text: &[char], pos: &mut usize) -> (usize, usize, char) {
    let len = text.len();

    // Skip leading whitespace.
    while *pos < len && matches!(text[*pos], ' ' | '\t' | '\n') {
        *pos += 1;
    }
    let start = *pos;

    // Scan for separator or NUL.
    while *pos < len && !matches!(text[*pos], '\0' | ',' | ':' | '\n' | '#') {
        *pos += 1;
    }
    let mut sep = if *pos < len { text[*pos] } else { '\0' };

    // Trim trailing whitespace from field body.
    let mut end = *pos;
    while end > start && matches!(text[end - 1], ' ' | '\t' | '\n') {
        end -= 1;
    }

    // Handle in-field comments.
    if sep == '#' {
        while *pos < len && !matches!(text[*pos], '\0' | ',' | '\n') {
            *pos += 1;
        }
        sep = if *pos < len { text[*pos] } else { '\0' };
    }

    // Advance past separator (if not NUL/end).
    if *pos < len && text[*pos] != '\0' {
        *pos += 1;
    }

    (start, end, sep)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn acl_special_updates_mode_without_adding_entries() {
        let mut acl = ArchiveAcl::new();
        acl.mode = 0o104_000; // regular file + setuid bit

        acl.add_entry(
            ARCHIVE_ENTRY_ACL_TYPE_ACCESS,
            ARCHIVE_ENTRY_ACL_READ | ARCHIVE_ENTRY_ACL_WRITE | ARCHIVE_ENTRY_ACL_EXECUTE,
            ARCHIVE_ENTRY_ACL_USER_OBJ,
            -1,
            None,
        )
        .unwrap();
        acl.add_entry(
            ARCHIVE_ENTRY_ACL_TYPE_ACCESS,
            ARCHIVE_ENTRY_ACL_READ | ARCHIVE_ENTRY_ACL_EXECUTE,
            ARCHIVE_ENTRY_ACL_GROUP_OBJ,
            -1,
            None,
        )
        .unwrap();
        acl.add_entry(
            ARCHIVE_ENTRY_ACL_TYPE_ACCESS,
            ARCHIVE_ENTRY_ACL_READ,
            ARCHIVE_ENTRY_ACL_OTHER,
            -1,
            None,
        )
        .unwrap();

        assert_eq!(acl.mode, 0o104_754);
        assert_eq!(acl.types(), 0);
        assert_eq!(acl.count(ARCHIVE_ENTRY_ACL_TYPE_ACCESS), 0);
        assert_eq!(acl.reset(ARCHIVE_ENTRY_ACL_TYPE_ACCESS), 0);
        assert_eq!(acl.next_entry(ARCHIVE_ENTRY_ACL_TYPE_ACCESS), None);
        assert_eq!(acl.to_text(ARCHIVE_ENTRY_ACL_TYPE_ACCESS).unwrap(), None);

        // Invalid perm bits on USER_OBJ are rejected rather than absorbed.
        let err = acl
            .add_entry(
                ARCHIVE_ENTRY_ACL_TYPE_ACCESS,
                ARCHIVE_ENTRY_ACL_READ_DATA,
                ARCHIVE_ENTRY_ACL_USER_OBJ,
                -1,
                None,
            )
            .unwrap_err();
        assert_eq!(err.status(), ArchiveStatus::Failed);
    }

    #[test]
    fn posix1e_count_reset_next_synthesizes_base_entries() {
        let mut acl = ArchiveAcl::new();
        acl.mode = 0o100_640;

        acl.add_entry(
            ARCHIVE_ENTRY_ACL_TYPE_ACCESS,
            ARCHIVE_ENTRY_ACL_READ | ARCHIVE_ENTRY_ACL_WRITE,
            ARCHIVE_ENTRY_ACL_USER,
            1000,
            Some("alice"),
        )
        .unwrap();
        acl.add_entry(
            ARCHIVE_ENTRY_ACL_TYPE_ACCESS,
            ARCHIVE_ENTRY_ACL_READ | ARCHIVE_ENTRY_ACL_WRITE,
            ARCHIVE_ENTRY_ACL_MASK,
            -1,
            None,
        )
        .unwrap();

        assert_eq!(acl.types(), ARCHIVE_ENTRY_ACL_TYPE_ACCESS);
        assert_eq!(acl.count(ARCHIVE_ENTRY_ACL_TYPE_ACCESS), 5);
        assert_eq!(acl.count(ARCHIVE_ENTRY_ACL_TYPE_DEFAULT), 0);

        // Calling next_status before reset yields Warn.
        assert_eq!(
            acl.next_status(ARCHIVE_ENTRY_ACL_TYPE_ACCESS),
            (ArchiveStatus::Warn, None)
        );

        assert_eq!(acl.reset(ARCHIVE_ENTRY_ACL_TYPE_ACCESS), 5);
        let mut collected = Vec::new();
        while let Some(e) = acl.next_entry(ARCHIVE_ENTRY_ACL_TYPE_ACCESS) {
            collected.push((
                e.acl_type,
                e.tag,
                e.permset,
                e.id,
                e.name.to_utf8_lossy().map(|s| s.into_owned()),
            ));
        }
        assert_eq!(
            collected,
            vec![
                (
                    ARCHIVE_ENTRY_ACL_TYPE_ACCESS,
                    ARCHIVE_ENTRY_ACL_USER_OBJ,
                    6,
                    -1,
                    None
                ),
                (
                    ARCHIVE_ENTRY_ACL_TYPE_ACCESS,
                    ARCHIVE_ENTRY_ACL_GROUP_OBJ,
                    4,
                    -1,
                    None
                ),
                (
                    ARCHIVE_ENTRY_ACL_TYPE_ACCESS,
                    ARCHIVE_ENTRY_ACL_OTHER,
                    0,
                    -1,
                    None
                ),
                (
                    ARCHIVE_ENTRY_ACL_TYPE_ACCESS,
                    ARCHIVE_ENTRY_ACL_USER,
                    6,
                    1000,
                    Some("alice".to_owned())
                ),
                (
                    ARCHIVE_ENTRY_ACL_TYPE_ACCESS,
                    ARCHIVE_ENTRY_ACL_MASK,
                    6,
                    -1,
                    None
                ),
            ]
        );
        // After EOF, state is 0 again -> Warn.
        assert_eq!(
            acl.next_status(ARCHIVE_ENTRY_ACL_TYPE_ACCESS),
            (ArchiveStatus::Warn, None)
        );
    }

    #[test]
    fn default_only_acl_count_and_iteration() {
        let mut acl = ArchiveAcl::new();
        acl.mode = 0o040_755;

        acl.add_entry(
            ARCHIVE_ENTRY_ACL_TYPE_DEFAULT,
            ARCHIVE_ENTRY_ACL_READ | ARCHIVE_ENTRY_ACL_WRITE | ARCHIVE_ENTRY_ACL_EXECUTE,
            ARCHIVE_ENTRY_ACL_USER_OBJ,
            -1,
            None,
        )
        .unwrap();

        assert_eq!(acl.types(), ARCHIVE_ENTRY_ACL_TYPE_DEFAULT);
        assert_eq!(acl.count(ARCHIVE_ENTRY_ACL_TYPE_ACCESS), 0);
        assert_eq!(acl.count(ARCHIVE_ENTRY_ACL_TYPE_DEFAULT), 1);
        assert_eq!(acl.count(ARCHIVE_ENTRY_ACL_TYPE_POSIX1E), 4);

        // Iterating DEFAULT only yields no synthetic access entries.
        assert_eq!(acl.reset(ARCHIVE_ENTRY_ACL_TYPE_DEFAULT), 1);
        let first = acl.next_entry(ARCHIVE_ENTRY_ACL_TYPE_DEFAULT).unwrap();
        assert_eq!(first.acl_type, ARCHIVE_ENTRY_ACL_TYPE_DEFAULT);
        assert_eq!(first.tag, ARCHIVE_ENTRY_ACL_USER_OBJ);
        assert_eq!(first.permset, 7);
        assert_eq!(acl.next_entry(ARCHIVE_ENTRY_ACL_TYPE_DEFAULT), None);

        // Iterating POSIX1E yields 3 synthetic ACCESS + 1 DEFAULT entry.
        assert_eq!(acl.reset(ARCHIVE_ENTRY_ACL_TYPE_POSIX1E), 4);
        let mut tags = Vec::new();
        while let Some(e) = acl.next_entry(ARCHIVE_ENTRY_ACL_TYPE_POSIX1E) {
            tags.push((e.acl_type, e.tag, e.permset));
        }
        assert_eq!(
            tags,
            vec![
                (ARCHIVE_ENTRY_ACL_TYPE_ACCESS, ARCHIVE_ENTRY_ACL_USER_OBJ, 7),
                (
                    ARCHIVE_ENTRY_ACL_TYPE_ACCESS,
                    ARCHIVE_ENTRY_ACL_GROUP_OBJ,
                    5
                ),
                (ARCHIVE_ENTRY_ACL_TYPE_ACCESS, ARCHIVE_ENTRY_ACL_OTHER, 5),
                (
                    ARCHIVE_ENTRY_ACL_TYPE_DEFAULT,
                    ARCHIVE_ENTRY_ACL_USER_OBJ,
                    7
                ),
            ]
        );
    }

    #[test]
    fn validation_prevents_mixing_and_invalid_tags_or_perms() {
        let mut acl = ArchiveAcl::new();

        // Invalid type.
        assert_eq!(
            acl.add_entry(0, 0, ARCHIVE_ENTRY_ACL_USER, 1, Some("a"))
                .unwrap_err()
                .status(),
            ArchiveStatus::Failed
        );
        // Combined type bitmask rejected by add_entry.
        assert_eq!(
            acl.add_entry(
                ARCHIVE_ENTRY_ACL_TYPE_POSIX1E,
                ARCHIVE_ENTRY_ACL_READ,
                ARCHIVE_ENTRY_ACL_USER,
                1,
                Some("a")
            )
            .unwrap_err()
            .status(),
            ArchiveStatus::Failed
        );
        // EVERYONE invalid in POSIX.1e.
        assert_eq!(
            acl.add_entry(
                ARCHIVE_ENTRY_ACL_TYPE_ACCESS,
                ARCHIVE_ENTRY_ACL_READ,
                ARCHIVE_ENTRY_ACL_EVERYONE,
                -1,
                None
            )
            .unwrap_err()
            .status(),
            ArchiveStatus::Failed
        );
        // MASK and OTHER invalid in NFSv4.
        assert_eq!(
            acl.add_entry(
                ARCHIVE_ENTRY_ACL_TYPE_ALLOW,
                ARCHIVE_ENTRY_ACL_READ_DATA,
                ARCHIVE_ENTRY_ACL_MASK,
                -1,
                None
            )
            .unwrap_err()
            .status(),
            ArchiveStatus::Failed
        );
        assert_eq!(
            acl.add_entry(
                ARCHIVE_ENTRY_ACL_TYPE_ALLOW,
                ARCHIVE_ENTRY_ACL_READ_DATA,
                ARCHIVE_ENTRY_ACL_OTHER,
                -1,
                None
            )
            .unwrap_err()
            .status(),
            ArchiveStatus::Failed
        );
        // POSIX.1e perm bit READ invalid in NFSv4.
        assert_eq!(
            acl.add_entry(
                ARCHIVE_ENTRY_ACL_TYPE_ALLOW,
                ARCHIVE_ENTRY_ACL_READ,
                ARCHIVE_ENTRY_ACL_EVERYONE,
                -1,
                None
            )
            .unwrap_err()
            .status(),
            ArchiveStatus::Failed
        );

        // Add valid POSIX.1e entry, then attempt NFSv4 -> rejected.
        acl.add_entry(
            ARCHIVE_ENTRY_ACL_TYPE_ACCESS,
            ARCHIVE_ENTRY_ACL_READ,
            ARCHIVE_ENTRY_ACL_USER,
            500,
            Some("u1"),
        )
        .unwrap();
        assert_eq!(
            acl.add_entry(
                ARCHIVE_ENTRY_ACL_TYPE_ALLOW,
                ARCHIVE_ENTRY_ACL_READ_DATA,
                ARCHIVE_ENTRY_ACL_EVERYONE,
                -1,
                None
            )
            .unwrap_err()
            .status(),
            ArchiveStatus::Failed
        );

        // Clear and add NFSv4, then attempt POSIX.1e -> rejected.
        acl.clear();
        acl.add_entry(
            ARCHIVE_ENTRY_ACL_TYPE_ALLOW,
            ARCHIVE_ENTRY_ACL_READ_DATA,
            ARCHIVE_ENTRY_ACL_EVERYONE,
            -1,
            None,
        )
        .unwrap();
        assert_eq!(
            acl.add_entry(
                ARCHIVE_ENTRY_ACL_TYPE_ACCESS,
                ARCHIVE_ENTRY_ACL_READ,
                ARCHIVE_ENTRY_ACL_USER,
                500,
                Some("u1"),
            )
            .unwrap_err()
            .status(),
            ArchiveStatus::Failed
        );
    }

    #[test]
    fn posix1e_dedup_vs_nfsv4_duplicates() {
        let mut acl = ArchiveAcl::new();

        // Same POSIX.1e (type, tag, id) with id != -1 overwrites.
        acl.add_entry(
            ARCHIVE_ENTRY_ACL_TYPE_ACCESS,
            ARCHIVE_ENTRY_ACL_READ,
            ARCHIVE_ENTRY_ACL_USER,
            1000,
            Some("alice"),
        )
        .unwrap();
        acl.add_entry(
            ARCHIVE_ENTRY_ACL_TYPE_ACCESS,
            ARCHIVE_ENTRY_ACL_READ | ARCHIVE_ENTRY_ACL_WRITE,
            ARCHIVE_ENTRY_ACL_USER,
            1000,
            Some("alice2"),
        )
        .unwrap();
        assert_eq!(acl.entries().len(), 1);
        assert_eq!(acl.entries()[0].permset, 6);
        assert_eq!(
            acl.entries()[0].name.to_utf8_lossy().as_deref(),
            Some("alice2")
        );

        // Multiple named POSIX.1e users with id == -1 are NOT deduplicated.
        acl.add_entry(
            ARCHIVE_ENTRY_ACL_TYPE_ACCESS,
            ARCHIVE_ENTRY_ACL_READ,
            ARCHIVE_ENTRY_ACL_USER,
            -1,
            Some("bob"),
        )
        .unwrap();
        acl.add_entry(
            ARCHIVE_ENTRY_ACL_TYPE_ACCESS,
            ARCHIVE_ENTRY_ACL_WRITE,
            ARCHIVE_ENTRY_ACL_USER,
            -1,
            Some("carol"),
        )
        .unwrap();
        assert_eq!(acl.entries().len(), 3);

        // MASK with id == -1 IS deduplicated (tag != USER && tag != GROUP).
        acl.add_entry(
            ARCHIVE_ENTRY_ACL_TYPE_ACCESS,
            ARCHIVE_ENTRY_ACL_READ,
            ARCHIVE_ENTRY_ACL_MASK,
            -1,
            None,
        )
        .unwrap();
        acl.add_entry(
            ARCHIVE_ENTRY_ACL_TYPE_ACCESS,
            ARCHIVE_ENTRY_ACL_READ | ARCHIVE_ENTRY_ACL_EXECUTE,
            ARCHIVE_ENTRY_ACL_MASK,
            -1,
            None,
        )
        .unwrap();
        assert_eq!(acl.entries().len(), 4);
        assert_eq!(acl.entries()[3].permset, 5);

        // NFSv4 allows repeated identical entries.
        acl.clear();
        for _ in 0..3 {
            acl.add_entry(
                ARCHIVE_ENTRY_ACL_TYPE_ALLOW,
                ARCHIVE_ENTRY_ACL_READ_DATA,
                ARCHIVE_ENTRY_ACL_USER,
                1000,
                Some("alice"),
            )
            .unwrap();
        }
        assert_eq!(acl.entries().len(), 3);
        assert_eq!(acl.count(ARCHIVE_ENTRY_ACL_TYPE_NFS4), 3);
    }

    #[test]
    fn posix1e_to_text_styles_and_compat() {
        let mut acl = ArchiveAcl::new();
        acl.mode = 0o040_750;
        acl.add_entry(
            ARCHIVE_ENTRY_ACL_TYPE_ACCESS,
            ARCHIVE_ENTRY_ACL_READ | ARCHIVE_ENTRY_ACL_WRITE,
            ARCHIVE_ENTRY_ACL_USER,
            1000,
            Some("alice"),
        )
        .unwrap();
        acl.add_entry(
            ARCHIVE_ENTRY_ACL_TYPE_ACCESS,
            ARCHIVE_ENTRY_ACL_READ,
            ARCHIVE_ENTRY_ACL_GROUP,
            20,
            None,
        )
        .unwrap();
        acl.add_entry(
            ARCHIVE_ENTRY_ACL_TYPE_ACCESS,
            ARCHIVE_ENTRY_ACL_READ | ARCHIVE_ENTRY_ACL_WRITE | ARCHIVE_ENTRY_ACL_EXECUTE,
            ARCHIVE_ENTRY_ACL_MASK,
            -1,
            None,
        )
        .unwrap();
        acl.add_entry(
            ARCHIVE_ENTRY_ACL_TYPE_DEFAULT,
            ARCHIVE_ENTRY_ACL_READ | ARCHIVE_ENTRY_ACL_WRITE | ARCHIVE_ENTRY_ACL_EXECUTE,
            ARCHIVE_ENTRY_ACL_USER_OBJ,
            -1,
            None,
        )
        .unwrap();
        acl.add_entry(
            ARCHIVE_ENTRY_ACL_TYPE_DEFAULT,
            ARCHIVE_ENTRY_ACL_READ,
            ARCHIVE_ENTRY_ACL_OTHER,
            -1,
            None,
        )
        .unwrap();

        // Default flags (0) -> both ACCESS and DEFAULT, auto MARK_DEFAULT, newline separator.
        assert_eq!(
            acl.to_text(0).unwrap().as_deref(),
            Some(
                "user::rwx\n\
                 group::r-x\n\
                 other::---\n\
                 user:alice:rw-\n\
                 group:20:r--\n\
                 mask::rwx\n\
                 default:user::rwx\n\
                 default:other::r--"
            )
        );

        // ACCESS only + EXTRA_ID + COMMA.
        // Note: unnamed `group:20:r--` does NOT emit `:20` twice for POSIX.1e.
        assert_eq!(
            acl.to_text(
                ARCHIVE_ENTRY_ACL_TYPE_ACCESS
                    | ARCHIVE_ENTRY_ACL_STYLE_EXTRA_ID
                    | ARCHIVE_ENTRY_ACL_STYLE_SEPARATOR_COMMA
            )
            .unwrap()
            .as_deref(),
            Some("user::rwx,group::r-x,other::---,user:alice:rw-:1000,group:20:r--,mask::rwx")
        );

        // SOLARIS style omits second colon on other and mask only.
        assert_eq!(
            acl.to_text(
                ARCHIVE_ENTRY_ACL_TYPE_ACCESS
                    | ARCHIVE_ENTRY_ACL_STYLE_SOLARIS
                    | ARCHIVE_ENTRY_ACL_STYLE_SEPARATOR_COMMA
            )
            .unwrap()
            .as_deref(),
            Some("user::rwx,group::r-x,other:---,user:alice:rw-,group:20:r--,mask:rwx")
        );

        // DEFAULT only without MARK_DEFAULT.
        assert_eq!(
            acl.to_text(ARCHIVE_ENTRY_ACL_TYPE_DEFAULT)
                .unwrap()
                .as_deref(),
            Some("user::rwx\nother::r--")
        );

        // Deprecated compat wrapper maps OLD flags and forces comma separator.
        assert_eq!(
            acl.to_text_compat_l(
                ARCHIVE_ENTRY_ACL_TYPE_ACCESS | OLD_ARCHIVE_ENTRY_ACL_STYLE_EXTRA_ID,
                None
            )
            .unwrap()
            .as_deref(),
            Some("user::rwx,group::r-x,other::---,user:alice:rw-:1000,group:20:r--,mask::rwx")
        );
        // Compat wrapper returns None when no POSIX.1e type flag is given.
        assert_eq!(acl.to_text_compat_l(0, None).unwrap(), None);
    }

    #[test]
    fn nfsv4_to_text_full_compact_and_extra_id() {
        let mut acl = ArchiveAcl::new();
        acl.add_entry(
            ARCHIVE_ENTRY_ACL_TYPE_ALLOW,
            ARCHIVE_ENTRY_ACL_PERMS_NFS4 | ARCHIVE_ENTRY_ACL_INHERITANCE_NFS4,
            ARCHIVE_ENTRY_ACL_USER_OBJ,
            -1,
            None,
        )
        .unwrap();
        acl.add_entry(
            ARCHIVE_ENTRY_ACL_TYPE_DENY,
            ARCHIVE_ENTRY_ACL_WRITE_DATA | ARCHIVE_ENTRY_ACL_APPEND_DATA,
            ARCHIVE_ENTRY_ACL_GROUP_OBJ,
            -1,
            None,
        )
        .unwrap();
        acl.add_entry(
            ARCHIVE_ENTRY_ACL_TYPE_AUDIT,
            ARCHIVE_ENTRY_ACL_READ_DATA
                | ARCHIVE_ENTRY_ACL_ENTRY_SUCCESSFUL_ACCESS
                | ARCHIVE_ENTRY_ACL_ENTRY_FAILED_ACCESS,
            ARCHIVE_ENTRY_ACL_EVERYONE,
            -1,
            None,
        )
        .unwrap();
        acl.add_entry(
            ARCHIVE_ENTRY_ACL_TYPE_ALARM,
            ARCHIVE_ENTRY_ACL_DELETE | ARCHIVE_ENTRY_ACL_ENTRY_FILE_INHERIT,
            ARCHIVE_ENTRY_ACL_USER,
            1001,
            Some("bob"),
        )
        .unwrap();
        acl.add_entry(
            ARCHIVE_ENTRY_ACL_TYPE_ALLOW,
            ARCHIVE_ENTRY_ACL_EXECUTE,
            ARCHIVE_ENTRY_ACL_GROUP,
            42,
            None,
        )
        .unwrap();

        assert_eq!(
            acl.to_text(0).unwrap().as_deref(),
            Some(
                "owner@:rwxpdDaARWcCos:fdinSFI:allow\n\
                 group@:-w-p----------:-------:deny\n\
                 everyone@:r-------------:----SF-:audit\n\
                 user:bob:----d---------:f------:alarm\n\
                 group:42:--x-----------:-------:allow:42"
            )
        );

        assert_eq!(
            acl.to_text(
                ARCHIVE_ENTRY_ACL_STYLE_COMPACT
                    | ARCHIVE_ENTRY_ACL_STYLE_EXTRA_ID
                    | ARCHIVE_ENTRY_ACL_STYLE_SEPARATOR_COMMA
            )
            .unwrap()
            .as_deref(),
            Some(
                "owner@:rwxpdDaARWcCos:fdinSFI:allow,\
                 group@:wp::deny,\
                 everyone@:r:SF:audit,\
                 user:bob:d:f:alarm:1001,\
                 group:42:x::allow:42"
            )
        );
    }

    #[test]
    fn posix1e_from_text_all_variants_and_roundtrip() {
        let input = "\
# leading comment
user::rwx # inline comment
group::r-x
other:r--
u:alice:RW-:1000
g:100:r-x
u::r--:2000
mask:rwx
default:user::rwx
defaultgroup::r-x
defaultother:---
d:u:bob:r-x:1001
d:m:r-x
";
        let mut acl = ArchiveAcl::new();
        acl.from_text(input, ARCHIVE_ENTRY_ACL_TYPE_POSIX1E)
            .unwrap();

        assert_eq!(acl.mode & 0o777, 0o754);
        assert_eq!(acl.types(), ARCHIVE_ENTRY_ACL_TYPE_POSIX1E);

        let rendered = acl
            .to_text(ARCHIVE_ENTRY_ACL_TYPE_POSIX1E | ARCHIVE_ENTRY_ACL_STYLE_EXTRA_ID)
            .unwrap()
            .unwrap();
        assert_eq!(
            rendered,
            "user::rwx\n\
             group::r-x\n\
             other::r--\n\
             user:alice:rw-:1000\n\
             group:100:r-x:100\n\
             user:2000:r--\n\
             mask::rwx\n\
             default:user::rwx\n\
             default:group::r-x\n\
             default:other::---\n\
             default:user:bob:r-x:1001\n\
             default:mask::r-x"
        );

        // Roundtrip rendered text into a fresh ACL.
        let mut acl2 = ArchiveAcl::new();
        acl2.from_text(&rendered, ARCHIVE_ENTRY_ACL_TYPE_POSIX1E)
            .unwrap();
        assert_eq!(
            acl2.to_text(ARCHIVE_ENTRY_ACL_TYPE_POSIX1E | ARCHIVE_ENTRY_ACL_STYLE_EXTRA_ID)
                .unwrap()
                .unwrap(),
            "user::rwx\n\
             group::r-x\n\
             other::r--\n\
             user:alice:rw-:1000\n\
             group:100:r-x:100\n\
             user:2000:r--:2000\n\
             mask::rwx\n\
             default:user::rwx\n\
             default:group::r-x\n\
             default:other::---\n\
             default:user:bob:r-x:1001\n\
             default:mask::r-x"
        );
    }

    #[test]
    fn nfsv4_from_text_full_compact_and_roundtrip() {
        let input = "\
# NFSv4 ACL
owner@:rwxpdDaARWcCos:fdinSFI:allow
group@:wp::deny
everyone@:::allow
user:alice:rwx:fd:allow:1000
group:20:r-x---a-R-c--s:-------:audit # comment
user:501:d:I:alarm
";
        let mut acl = ArchiveAcl::new();
        acl.from_text(input, ARCHIVE_ENTRY_ACL_TYPE_NFS4).unwrap();

        assert_eq!(acl.count(ARCHIVE_ENTRY_ACL_TYPE_NFS4), 6);
        let rendered = acl
            .to_text(ARCHIVE_ENTRY_ACL_STYLE_EXTRA_ID)
            .unwrap()
            .unwrap();
        assert_eq!(
            rendered,
            "owner@:rwxpdDaARWcCos:fdinSFI:allow\n\
             group@:-w-p----------:-------:deny\n\
             everyone@:--------------:-------:allow\n\
             user:alice:rwx-----------:fd-----:allow:1000\n\
             group:20:r-x---a-R-c--s:-------:audit:20\n\
             user:501:----d---------:------I:alarm:501"
        );

        // Roundtrip through wide-character parser & renderer too.
        let wide: Vec<char> = rendered.chars().collect();
        let mut acl_w = ArchiveAcl::new();
        acl_w
            .from_text_w(&wide, ARCHIVE_ENTRY_ACL_TYPE_NFS4)
            .unwrap();
        let wide_out: String = acl_w
            .to_text_w(ARCHIVE_ENTRY_ACL_STYLE_EXTRA_ID)
            .unwrap()
            .unwrap()
            .into_iter()
            .collect();
        assert_eq!(wide_out, rendered);
    }

    #[test]
    fn from_text_malformed_overflow_and_errors() {
        let mut acl = ArchiveAcl::new();

        // Invalid want_type -> Fatal.
        let err = acl.from_text("user::rwx", 0).unwrap_err();
        assert_eq!(err.status(), ArchiveStatus::Fatal);
        let err = acl
            .from_text("owner@:r::allow", ARCHIVE_ENTRY_ACL_TYPE_ALLOW)
            .unwrap_err();
        assert_eq!(err.status(), ArchiveStatus::Fatal);

        // Malformed entries emit Warn but valid entries are still parsed.
        let err = acl
            .from_text(
                "bogus:alice:rwx\n\
                 user:alice:rwx:2147483647\n\
                 user:bob:r-x:2147483646\n\
                 other:invalid:rwx\n\
                 user:carol:zzz\n",
                ARCHIVE_ENTRY_ACL_TYPE_ACCESS,
            )
            .unwrap_err();
        assert_eq!(err.status(), ArchiveStatus::Warn);
        // Only `user:bob:r-x:2147483646` should have been accepted.
        assert_eq!(acl.entries().len(), 1);
        assert_eq!(acl.entries()[0].id, 2_147_483_646);
        assert_eq!(acl.entries()[0].permset, 5);

        // Mixing NFSv4 into existing POSIX.1e via from_text -> Failed.
        let err = acl
            .from_text("owner@:r::allow", ARCHIVE_ENTRY_ACL_TYPE_NFS4)
            .unwrap_err();
        assert_eq!(err.status(), ArchiveStatus::Failed);

        // Trailing whitespace after newline triggers Warn (matches archive_acl.c).
        let mut acl2 = ArchiveAcl::new();
        let err = acl2
            .from_text("user:alice:rwx\n   ", ARCHIVE_ENTRY_ACL_TYPE_ACCESS)
            .unwrap_err();
        assert_eq!(err.status(), ArchiveStatus::Warn);
        assert_eq!(acl2.entries().len(), 1);

        // Embedded NUL stops parsing cleanly.
        let mut acl3 = ArchiveAcl::new();
        acl3.from_text_bytes_l(
            b"user:alice:rwx\n\0invalid:garbage",
            ARCHIVE_ENTRY_ACL_TYPE_ACCESS,
            None,
        )
        .unwrap();
        assert_eq!(acl3.entries().len(), 1);
    }

    #[test]
    fn max_entries_cap_enforced_in_add_and_from_text() {
        let mut acl = ArchiveAcl::new();
        for i in 0..ARCHIVE_ACL_MAX_ENTRIES {
            acl.add_entry(
                ARCHIVE_ENTRY_ACL_TYPE_ALLOW,
                ARCHIVE_ENTRY_ACL_READ_DATA,
                ARCHIVE_ENTRY_ACL_USER,
                i as i32,
                None,
            )
            .unwrap();
        }
        assert_eq!(acl.entries().len(), ARCHIVE_ACL_MAX_ENTRIES);

        // Adding one more via add_entry fails.
        let err = acl
            .add_entry(
                ARCHIVE_ENTRY_ACL_TYPE_ALLOW,
                ARCHIVE_ENTRY_ACL_READ_DATA,
                ARCHIVE_ENTRY_ACL_EVERYONE,
                -1,
                None,
            )
            .unwrap_err();
        assert_eq!(err.status(), ArchiveStatus::Failed);

        // Parsing more via from_text stops with Warn.
        let err = acl
            .from_text("everyone@:r::allow", ARCHIVE_ENTRY_ACL_TYPE_NFS4)
            .unwrap_err();
        assert_eq!(err.status(), ArchiveStatus::Warn);
        assert_eq!(acl.entries().len(), ARCHIVE_ACL_MAX_ENTRIES);
    }

    #[test]
    fn charset_conversion_in_from_text_and_to_text() {
        // ISO-8859-1 -> UTF-8 on parse, then UTF-8 -> ISO-8859-1 on render.
        let from_latin1 = StringConv::between("ISO-8859-1", "UTF-8", false).unwrap();
        let to_latin1 = StringConv::between("UTF-8", "ISO-8859-1", false).unwrap();

        let mut acl = ArchiveAcl::new();
        // "user:caf\xe9:rwx" in ISO-8859-1.
        acl.from_text_bytes_l(
            b"user:caf\xe9:rwx",
            ARCHIVE_ENTRY_ACL_TYPE_ACCESS,
            Some(&from_latin1),
        )
        .unwrap();

        assert_eq!(
            acl.to_text(ARCHIVE_ENTRY_ACL_TYPE_ACCESS)
                .unwrap()
                .as_deref(),
            Some("user::---\ngroup::---\nother::---\nuser:café:rwx")
        );

        let latin1_bytes = acl
            .to_text_bytes_l(ARCHIVE_ENTRY_ACL_TYPE_ACCESS, Some(&to_latin1))
            .unwrap()
            .unwrap();
        assert_eq!(
            latin1_bytes,
            b"user::---\ngroup::---\nother::---\nuser:caf\xe9:rwx"
        );

        // Unconvertible character to ASCII fails with Warn.
        let to_ascii = StringConv::between("UTF-8", "ASCII", false).unwrap();
        let err = acl
            .to_text_bytes_l(ARCHIVE_ENTRY_ACL_TYPE_ACCESS, Some(&to_ascii))
            .unwrap_err();
        assert_eq!(err.status(), ArchiveStatus::Warn);
    }

    #[test]
    fn copy_from_and_clear_semantics() {
        let mut src = ArchiveAcl::new();
        src.mode = 0o100_751;
        src.from_text(
            "user:alice:rwx:501\nmask::rwx",
            ARCHIVE_ENTRY_ACL_TYPE_ACCESS,
        )
        .unwrap();

        let mut dst = ArchiveAcl::new();
        dst.copy_from(&src);
        assert_eq!(dst, src);
        assert_eq!(dst.mode, 0o100_751);
        assert_eq!(dst.count(ARCHIVE_ENTRY_ACL_TYPE_ACCESS), 5);

        dst.clear();
        assert_eq!(dst.mode, 0o100_751); // clear preserves mode
        assert_eq!(dst.types(), 0);
        assert_eq!(dst.entries().len(), 0);
    }
}
