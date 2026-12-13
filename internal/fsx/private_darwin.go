package fsx

import (
	"encoding/binary"
	"unsafe"

	"golang.org/x/sys/unix"
)

const (
	attrBitMapCount       = 5
	attrCmnextPrivateSize = 0x00000008 // bytes that a delete frees: blocks shared with APFS clones are not counted
	fsoptNoFollow         = 0x00000001
	fsoptAttrCmnExtended  = 0x00000020
)

// PrivateSize asks APFS how many bytes deleting this file would free. ok is false when the volume cannot say.
func PrivateSize(path string) (int64, bool) {
	p, err := unix.BytePtrFromString(path)
	if err != nil {
		return 0, false
	}
	al := unix.Attrlist{Bitmapcount: attrBitMapCount, Forkattr: attrCmnextPrivateSize}
	var buf [32]byte
	_, _, e := unix.Syscall6(unix.SYS_GETATTRLIST, uintptr(unsafe.Pointer(p)), uintptr(unsafe.Pointer(&al)),
		uintptr(unsafe.Pointer(&buf[0])), uintptr(len(buf)), fsoptNoFollow|fsoptAttrCmnExtended, 0)
	if e != 0 {
		return 0, false
	}
	if binary.LittleEndian.Uint32(buf[0:4]) < 12 {
		return 0, false
	}
	return int64(binary.LittleEndian.Uint64(buf[4:12])), true
}

// SetLowPriority lowers CPU priority so background scans stay out of the user's way.
func SetLowPriority() {
	_ = unix.Setpriority(unix.PRIO_PROCESS, 0, 10)
}

// SetNoCache asks macOS not to cache reads from fd, so hashing large files does not evict hot RAM.
func SetNoCache(fd uintptr) {
	_, _ = unix.FcntlInt(fd, unix.F_NOCACHE, 1)
}

// StatFS reads volume totals directly without spawning df.
func StatFS(path string) (total, used, available int64, ok bool) {
	var st unix.Statfs_t
	if unix.Statfs(path, &st) != nil || st.Bsize <= 0 || st.Blocks == 0 {
		return 0, 0, 0, false
	}
	bs := int64(st.Bsize)
	total = int64(st.Blocks) * bs
	available = int64(st.Bavail) * bs
	used = int64(st.Blocks-st.Bfree) * bs
	return total, used, available, true
}
