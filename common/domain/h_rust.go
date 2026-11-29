package domain

/*
#cgo CFLAGS: -I${SRCDIR}/../../../../rust/include
#cgo darwin,!ios,arm64 LDFLAGS: ${SRCDIR}/../../../../rust/target/aarch64-apple-darwin/release/libhiddify_rs.a -framework Security
#cgo darwin,!ios,amd64 LDFLAGS: ${SRCDIR}/../../../../rust/target/x86_64-apple-darwin/release/libhiddify_rs.a -framework Security
#cgo ios,arm64,!iossimulator LDFLAGS: ${SRCDIR}/../../../../rust/target/aarch64-apple-ios/release/libhiddify_rs.a -framework Security
#cgo ios,arm64,iossimulator LDFLAGS: ${SRCDIR}/../../../../rust/target/aarch64-apple-ios-sim/release/libhiddify_rs.a -framework Security
#cgo ios,amd64 LDFLAGS: ${SRCDIR}/../../../../rust/target/x86_64-apple-ios/release/libhiddify_rs.a -framework Security
#cgo linux,amd64 LDFLAGS: ${SRCDIR}/../../../../rust/target/x86_64-unknown-linux-gnu/release/libhiddify_rs.a -lm -ldl -lpthread
#cgo linux,arm64 LDFLAGS: ${SRCDIR}/../../../../rust/target/aarch64-unknown-linux-gnu/release/libhiddify_rs.a -lm -ldl -lpthread
#cgo windows,amd64 LDFLAGS: ${SRCDIR}/../../../../rust/target/x86_64-pc-windows-gnu/release/libhiddify_rs.a -lws2_32 -lbcrypt -luserenv -lntdll
#include "hiddify_rs.h"
*/
import "C"

import (
	"encoding/binary"
	"errors"
	"runtime"
	"unsafe"

	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/varbin"
)

// The LOUDS succinct set behind Matcher and AdGuardMatcher (build, validation, lookup, dump and
// serialization) runs in Rust (libhiddify_rs, crate hiddify-srs, module domain). The wire format
// of Write/ReadMatcher and the Mmap layout are unchanged.

type Mmap struct {
	Leaves      []uint64
	LabelBitmap []uint64
	Labels      []byte
	Ranks       []int32
	Selects     []int32
	Storage     any
}

const (
	kindDomain  = 0
	kindAdGuard = 1
)

// matcherOwner owns the Rust matcher. For a matcher made from an Mmap, Rust keeps pointers into
// that memory, so backing holds the Mmap (and its Storage) for as long as the matcher lives.
type matcherOwner struct {
	handle   C.uintptr_t
	kind     int
	borrowed bool
	backing  Mmap
}

func freeMatcher(arg [2]uintptr) {
	if arg[1] == kindAdGuard {
		C.hiddify_adguard_matcher_free(C.uintptr_t(arg[0]))
	} else {
		C.hiddify_domain_matcher_free(C.uintptr_t(arg[0]))
	}
}

func newOwner(handle C.uintptr_t, kind int) *matcherOwner {
	owner := &matcherOwner{handle: handle, kind: kind}
	runtime.AddCleanup(owner, freeMatcher, [2]uintptr{uintptr(handle), uintptr(kind)})
	return owner
}

func takeBytes(buf C.HiddifyBuf) []byte {
	if buf.ptr == nil || buf.len == 0 {
		return nil
	}
	defer C.hiddify_rs_buf_free(buf)
	return C.GoBytes(unsafe.Pointer(buf.ptr), C.int(buf.len))
}

func takeError(buf C.HiddifyBuf, fallback string) error {
	msg := string(takeBytes(buf))
	if msg == "" {
		msg = fallback
	}
	return E.New(msg)
}

func stringPtr(s string) (*C.uint8_t, C.size_t) {
	if len(s) == 0 {
		return nil, 0
	}
	return (*C.uint8_t)(unsafe.Pointer(unsafe.StringData(s))), C.size_t(len(s))
}

func packStrings(items []string) []byte {
	size := 4
	for _, s := range items {
		size += 4 + len(s)
	}
	packed := make([]byte, 0, size)
	packed = binary.NativeEndian.AppendUint32(packed, uint32(len(items)))
	for _, s := range items {
		packed = binary.NativeEndian.AppendUint32(packed, uint32(len(s)))
		packed = append(packed, s...)
	}
	return packed
}

func unpackStrings(raw []byte) []string {
	if len(raw) < 4 {
		return nil
	}
	n := int(binary.NativeEndian.Uint32(raw))
	raw = raw[4:]
	if n == 0 {
		return nil
	}
	out := make([]string, 0, n)
	for i := 0; i < n && len(raw) >= 4; i++ {
		size := int(binary.NativeEndian.Uint32(raw))
		out = append(out, string(raw[4:4+size]))
		raw = raw[4+size:]
	}
	return out
}

func bytesPtr(b []byte) (*C.uint8_t, C.size_t) {
	if len(b) == 0 {
		return nil, 0
	}
	return (*C.uint8_t)(unsafe.Pointer(&b[0])), C.size_t(len(b))
}

func u64Ptr(b []uint64) (*C.uint64_t, C.size_t) {
	if len(b) == 0 {
		return nil, 0
	}
	return (*C.uint64_t)(unsafe.Pointer(&b[0])), C.size_t(len(b))
}

func i32Ptr(b []int32) (*C.int32_t, C.size_t) {
	if len(b) == 0 {
		return nil, 0
	}
	return (*C.int32_t)(unsafe.Pointer(&b[0])), C.size_t(len(b))
}

func cMmap(data Mmap) C.CDomainMmapSlices {
	var raw C.CDomainMmapSlices
	raw.leaves_ptr, raw.leaves_len = u64Ptr(data.Leaves)
	raw.bitmap_ptr, raw.bitmap_len = u64Ptr(data.LabelBitmap)
	lp, ll := bytesPtr(data.Labels)
	raw.labels_ptr, raw.labels_len = lp, ll
	raw.ranks_ptr, raw.ranks_len = i32Ptr(data.Ranks)
	raw.selects_ptr, raw.selects_len = i32Ptr(data.Selects)
	raw.is_borrowed = 1
	return raw
}

// goMmap views a Rust-owned set; Storage keeps the owner, and so the Rust memory, alive.
func goMmap(raw C.CDomainMmapSlices, owner *matcherOwner) Mmap {
	if owner.borrowed {
		return owner.backing
	}
	m := Mmap{Storage: owner}
	if raw.leaves_len > 0 {
		m.Leaves = unsafe.Slice((*uint64)(unsafe.Pointer(raw.leaves_ptr)), int(raw.leaves_len))
	}
	if raw.bitmap_len > 0 {
		m.LabelBitmap = unsafe.Slice((*uint64)(unsafe.Pointer(raw.bitmap_ptr)), int(raw.bitmap_len))
	}
	if raw.labels_len > 0 {
		m.Labels = unsafe.Slice((*byte)(unsafe.Pointer(raw.labels_ptr)), int(raw.labels_len))
	}
	if raw.ranks_len > 0 {
		m.Ranks = unsafe.Slice((*int32)(unsafe.Pointer(raw.ranks_ptr)), int(raw.ranks_len))
	}
	if raw.selects_len > 0 {
		m.Selects = unsafe.Slice((*int32)(unsafe.Pointer(raw.selects_ptr)), int(raw.selects_len))
	}
	return m
}

// readSuccinctSetParts reads exactly one serialized set from reader, as the Go reader did, so
// the stream is never read past the set.
func readSuccinctSetParts(reader varbin.Reader) (leaves, labelBitmap []uint64, labels []byte, err error) {
	if _, err = reader.ReadByte(); err != nil {
		return
	}
	if leaves, err = varbin.ReadSlice[uint64](reader, binary.BigEndian); err != nil {
		return
	}
	if labelBitmap, err = varbin.ReadSlice[uint64](reader, binary.BigEndian); err != nil {
		return
	}
	labels, err = varbin.ReadSlice[byte](reader, binary.BigEndian)
	return
}

func writeAll(writer varbin.Writer, data []byte) error {
	_, err := writer.Write(data)
	return err
}

var errNilMatcher = errors.New("domain: nil matcher")

// --- Matcher ---

const (
	prefixLabel = '\r'
	rootLabel   = '\n'
)

type Matcher struct {
	owner *matcherOwner
}

func NewMatcher(domains []string, domainSuffix []string, generateLegacy bool) *Matcher {
	dp := packStrings(domains)
	sp := packStrings(domainSuffix)
	dptr, dlen := bytesPtr(dp)
	sptr, slen := bytesPtr(sp)
	var legacy C.uint8_t
	if generateLegacy {
		legacy = 1
	}
	var handle C.uintptr_t
	C.hiddify_domain_matcher_new(dptr, dlen, sptr, slen, legacy, &handle)
	return &Matcher{owner: newOwner(handle, kindDomain)}
}

func ReadMatcher(reader varbin.Reader) (*Matcher, error) {
	leaves, labelBitmap, labels, err := readSuccinctSetParts(reader)
	if err != nil {
		return nil, err
	}
	lp, ll := u64Ptr(leaves)
	bp, bl := u64Ptr(labelBitmap)
	tp, tl := bytesPtr(labels)
	var handle C.uintptr_t
	var oErr C.HiddifyBuf
	if C.hiddify_domain_matcher_from_parts(lp, ll, bp, bl, tp, tl, &handle, &oErr) != 0 {
		return nil, takeError(oErr, "domain: malformed succinct set")
	}
	return &Matcher{owner: newOwner(handle, kindDomain)}, nil
}

func NewMatcherFromMmap(data Mmap) (*Matcher, error) {
	var handle C.uintptr_t
	var oErr C.HiddifyBuf
	if C.hiddify_domain_matcher_from_mmap(cMmap(data), &handle, &oErr) != 0 {
		return nil, takeError(oErr, "domain: malformed succinct set")
	}
	owner := newOwner(handle, kindDomain)
	owner.borrowed = true
	owner.backing = data
	return &Matcher{owner: owner}, nil
}

func (m *Matcher) Mmap() Mmap {
	var raw C.CDomainMmapSlices
	C.hiddify_domain_matcher_mmap(m.owner.handle, &raw)
	result := goMmap(raw, m.owner)
	runtime.KeepAlive(m)
	return result
}

func (m *Matcher) Write(writer varbin.Writer) error {
	if m == nil || m.owner == nil {
		return errNilMatcher
	}
	var oBuf C.HiddifyBuf
	C.hiddify_domain_matcher_write(m.owner.handle, &oBuf)
	data := takeBytes(oBuf)
	runtime.KeepAlive(m)
	return writeAll(writer, data)
}

func (m *Matcher) Match(domain string) bool {
	p, l := stringPtr(domain)
	matched := C.hiddify_domain_matcher_match(m.owner.handle, p, l) != 0
	runtime.KeepAlive(m)
	return matched
}

func (m *Matcher) Dump() (domainList []string, prefixList []string) {
	var oDomains, oSuffix C.HiddifyBuf
	C.hiddify_domain_matcher_dump(m.owner.handle, &oDomains, &oSuffix)
	domainList = unpackStrings(takeBytes(oDomains))
	prefixList = unpackStrings(takeBytes(oSuffix))
	runtime.KeepAlive(m)
	return
}

// --- AdGuardMatcher ---

const (
	anyLabel    = '*'
	suffixLabel = '\b'
)

type AdGuardMatcher struct {
	owner *matcherOwner
}

func NewAdGuardMatcher(ruleLines []string) *AdGuardMatcher {
	rp := packStrings(ruleLines)
	ptr, l := bytesPtr(rp)
	var handle C.uintptr_t
	C.hiddify_adguard_matcher_new(ptr, l, &handle)
	return &AdGuardMatcher{owner: newOwner(handle, kindAdGuard)}
}

func ReadAdGuardMatcher(reader varbin.Reader) (*AdGuardMatcher, error) {
	leaves, labelBitmap, labels, err := readSuccinctSetParts(reader)
	if err != nil {
		return nil, err
	}
	lp, ll := u64Ptr(leaves)
	bp, bl := u64Ptr(labelBitmap)
	tp, tl := bytesPtr(labels)
	var handle C.uintptr_t
	var oErr C.HiddifyBuf
	if C.hiddify_adguard_matcher_from_parts(lp, ll, bp, bl, tp, tl, &handle, &oErr) != 0 {
		return nil, takeError(oErr, "domain: malformed succinct set")
	}
	return &AdGuardMatcher{owner: newOwner(handle, kindAdGuard)}, nil
}

func NewAdGuardMatcherFromMmap(data Mmap) (*AdGuardMatcher, error) {
	var handle C.uintptr_t
	var oErr C.HiddifyBuf
	if C.hiddify_adguard_matcher_from_mmap(cMmap(data), &handle, &oErr) != 0 {
		return nil, takeError(oErr, "domain: malformed succinct set")
	}
	owner := newOwner(handle, kindAdGuard)
	owner.borrowed = true
	owner.backing = data
	return &AdGuardMatcher{owner: owner}, nil
}

func (m *AdGuardMatcher) Mmap() Mmap {
	var raw C.CDomainMmapSlices
	C.hiddify_adguard_matcher_mmap(m.owner.handle, &raw)
	result := goMmap(raw, m.owner)
	runtime.KeepAlive(m)
	return result
}

func (m *AdGuardMatcher) Write(writer varbin.Writer) error {
	if m == nil || m.owner == nil {
		return errNilMatcher
	}
	var oBuf C.HiddifyBuf
	C.hiddify_adguard_matcher_write(m.owner.handle, &oBuf)
	data := takeBytes(oBuf)
	runtime.KeepAlive(m)
	return writeAll(writer, data)
}

func (m *AdGuardMatcher) Match(domain string) bool {
	p, l := stringPtr(domain)
	matched := C.hiddify_adguard_matcher_match(m.owner.handle, p, l) != 0
	runtime.KeepAlive(m)
	return matched
}

func (m *AdGuardMatcher) Dump() (ruleLines []string) {
	var oRules C.HiddifyBuf
	C.hiddify_adguard_matcher_dump(m.owner.handle, &oRules)
	ruleLines = unpackStrings(takeBytes(oRules))
	runtime.KeepAlive(m)
	return
}
