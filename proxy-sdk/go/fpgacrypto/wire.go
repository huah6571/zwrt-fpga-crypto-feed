// SPDX-License-Identifier: MIT
// Exact wire encoder/decoder for G7615 FPGA Mode B (0x88B5) & mgmt (0x88B6).
package fpgacrypto

import (
	"encoding/binary"
	"errors"
	"net"
)

const (
	EtherTypeModeB uint16 = 0x88B5
	EtherTypeCtrl  uint16 = 0x88B6
	MagicVer       uint16 = 0xF701

	CtrlOpRead  uint8 = 0x01
	CtrlOpWrite uint8 = 0x02

	AlgAES128GCM uint8 = 0
	AlgAES256GCM uint8 = 1
	AlgChaCha20  uint8 = 2

	FlagResponse uint8 = 0x80

	StatusOK       uint8 = 0x00
	StatusAuthFail uint8 = 0x01
	StatusBadParam uint8 = 0x02

	EthHdrLen      = 14
	BatchHdrLen    = 8
	JobHdrLen      = 24
	TagLen         = 16
	NonceLen       = 12
	MinFrameLen    = 60
	MaxFrameLen    = 1966
	MaxBatchJobs   = 32
	MaxKeySlots    = 512
	MaxFieldLen    = 1860
	DefaultMaxRing = 4
)

// Control register addresses (M3).
const (
	RegMagicVer   uint16 = 0x0000
	RegCtrl       uint16 = 0x0004
	RegStatus     uint16 = 0x0008
	RegMBRxFrames uint16 = 0x000C
	RegCryptoCap  uint16 = 0x0030
	RegMBTxFrames  uint16 = 0x0034
	RegMBOpsDone   uint16 = 0x0038
	RegMBDrops     uint16 = 0x003C
	RegMAEncPkts   uint16 = 0x0040
	RegMADecPkts   uint16 = 0x0044
	RegMAAuthDrops uint16 = 0x0048
	RegMARplDrops  uint16 = 0x004C
	RegMAPrtDrops  uint16 = 0x0050
	RegMAPeerMask  uint16 = 0x0054
	RegKeyBuf0     uint16 = 0x0100
	RegKeyMeta     uint16 = 0x0120
	RegPeerBuf0    uint16 = 0x0300
	RegPeerCtrl    uint16 = 0x0340

	ExpectedMagicM3 uint32 = 0xA7E50003
	ExpectedMagicM4 uint32 = 0xA7E50004
)

var (
	ErrFrameTooShort = errors.New("fpgacrypto: frame too short")
	ErrFrameTooLong  = errors.New("fpgacrypto: frame exceeds 1966B")
	ErrBadMagic      = errors.New("fpgacrypto: bad ethertype or magic")
	ErrBadJobCount   = errors.New("fpgacrypto: job_count must be 1..32")
	ErrBadParam      = errors.New("fpgacrypto: invalid job parameter")
	ErrAuthFailed    = errors.New("fpgacrypto: cipher: message authentication failed")
	ErrTruncated     = errors.New("fpgacrypto: truncated job payload")
)

// Job represents one AEAD encrypt/decrypt item inside a 0x88B5 batch frame.
type Job struct {
	KeyID   uint16
	Alg     uint8
	Decrypt bool
	Status  uint8
	Nonce   [NonceLen]byte
	Ctx     uint32
	AAD     []byte
	Data    []byte
	Tag     [TagLen]byte
}

// WireSize returns the 8-byte-aligned serialized byte size of this job.
func (j *Job) WireSize() int {
	return JobWireSize(len(j.AAD), len(j.Data))
}

// JobWireSize returns the serialized size of one job record.
func JobWireSize(aadLen, dataLen int) int {
	pad := (-(aadLen + dataLen)) & 7
	return JobHdrLen + aadLen + dataLen + TagLen + pad
}

// EncodeCtrlFrame builds a 60B 0x88B6 read/write management frame.
func EncodeCtrlFrame(dst, src net.HardwareAddr, op uint8, addr uint16, wval uint32) []byte {
	f := make([]byte, MinFrameLen)
	copy(f[0:6], dst)
	copy(f[6:12], src)
	binary.BigEndian.PutUint16(f[12:14], EtherTypeCtrl)
	binary.BigEndian.PutUint16(f[14:16], MagicVer)
	f[16] = op
	f[17] = 0
	binary.BigEndian.PutUint16(f[18:20], addr)
	binary.BigEndian.PutUint32(f[20:24], wval)
	return f
}

// DecodeCtrlFrame parses a 0x88B6 frame.
func DecodeCtrlFrame(f []byte) (op uint8, addr uint16, val uint32, err error) {
	if len(f) < 24 {
		return 0, 0, 0, ErrFrameTooShort
	}
	if binary.BigEndian.Uint16(f[12:14]) != EtherTypeCtrl ||
		binary.BigEndian.Uint16(f[14:16]) != MagicVer {
		return 0, 0, 0, ErrBadMagic
	}
	return f[16], binary.BigEndian.Uint16(f[18:20]), binary.BigEndian.Uint32(f[20:24]), nil
}

// EncodeBatchFrame encodes 1..32 jobs into a single <=1966B 0x88B5 frame.
func EncodeBatchFrame(dst, src net.HardwareAddr, batchID uint16, flags uint8, reserved uint16, jobs []Job) ([]byte, error) {
	if len(jobs) < 1 || len(jobs) > MaxBatchJobs {
		return nil, ErrBadJobCount
	}
	total := EthHdrLen + BatchHdrLen
	for i := range jobs {
		if len(jobs[i].AAD) > MaxFieldLen || len(jobs[i].Data) > MaxFieldLen {
			return nil, ErrBadParam
		}
		total += jobs[i].WireSize()
	}
	if total > MaxFrameLen {
		return nil, ErrFrameTooLong
	}
	buf := make([]byte, total)
	copy(buf[0:6], dst)
	copy(buf[6:12], src)
	binary.BigEndian.PutUint16(buf[12:14], EtherTypeModeB)
	binary.BigEndian.PutUint16(buf[14:16], MagicVer)
	binary.BigEndian.PutUint16(buf[16:18], batchID)
	buf[18] = uint8(len(jobs))
	buf[19] = flags
	binary.BigEndian.PutUint16(buf[20:22], reserved)

	off := EthHdrLen + BatchHdrLen
	for i := range jobs {
		j := &jobs[i]
		var op uint8 = j.Alg & 0x0F
		if j.Decrypt {
			op |= 0x80
		}
		binary.BigEndian.PutUint16(buf[off:off+2], j.KeyID)
		buf[off+2] = op
		buf[off+3] = j.Status
		binary.BigEndian.PutUint16(buf[off+4:off+6], uint16(len(j.AAD)))
		binary.BigEndian.PutUint16(buf[off+6:off+8], uint16(len(j.Data)))
		copy(buf[off+8:off+20], j.Nonce[:])
		binary.BigEndian.PutUint32(buf[off+20:off+24], j.Ctx)
		off += JobHdrLen
		copy(buf[off:off+len(j.AAD)], j.AAD)
		off += len(j.AAD)
		copy(buf[off:off+len(j.Data)], j.Data)
		off += len(j.Data)
		copy(buf[off:off+TagLen], j.Tag[:])
		off += TagLen
		pad := (-(len(j.AAD) + len(j.Data))) & 7
		off += pad // zero-initialized by make
	}
	return buf, nil
}

// DecodedBatch represents a parsed 0x88B5 frame.
type DecodedBatch struct {
	Dst      net.HardwareAddr
	Src      net.HardwareAddr
	BatchID  uint16
	Flags    uint8
	Reserved uint16
	Jobs     []Job
}

// DecodeBatchFrame parses a 0x88B5 Mode B frame.
func DecodeBatchFrame(f []byte) (*DecodedBatch, error) {
	if len(f) < MinFrameLen {
		return nil, ErrFrameTooShort
	}
	if len(f) > MaxFrameLen {
		return nil, ErrFrameTooLong
	}
	if binary.BigEndian.Uint16(f[12:14]) != EtherTypeModeB ||
		binary.BigEndian.Uint16(f[14:16]) != MagicVer {
		return nil, ErrBadMagic
	}
	jcnt := int(f[18])
	if jcnt < 1 || jcnt > MaxBatchJobs {
		return nil, ErrBadJobCount
	}
	out := &DecodedBatch{
		Dst:      append(net.HardwareAddr(nil), f[0:6]...),
		Src:      append(net.HardwareAddr(nil), f[6:12]...),
		BatchID:  binary.BigEndian.Uint16(f[16:18]),
		Flags:    f[19],
		Reserved: binary.BigEndian.Uint16(f[20:22]),
		Jobs:     make([]Job, 0, jcnt),
	}
	off := EthHdrLen + BatchHdrLen
	for i := 0; i < jcnt; i++ {
		if off+JobHdrLen+TagLen > len(f) {
			return nil, ErrTruncated
		}
		keyID := binary.BigEndian.Uint16(f[off : off+2])
		op := f[off+2]
		status := f[off+3]
		aadLen := int(binary.BigEndian.Uint16(f[off+4 : off+6]))
		dataLen := int(binary.BigEndian.Uint16(f[off+6 : off+8]))
		if aadLen > MaxFieldLen || dataLen > MaxFieldLen {
			return nil, ErrTruncated
		}
		recLen := JobWireSize(aadLen, dataLen)
		if off+recLen > len(f) {
			return nil, ErrTruncated
		}
		var j Job
		j.KeyID = keyID
		j.Alg = op & 0x0F
		j.Decrypt = (op & 0x80) != 0
		j.Status = status
		copy(j.Nonce[:], f[off+8:off+20])
		j.Ctx = binary.BigEndian.Uint32(f[off+20 : off+24])
		p := off + JobHdrLen
		if aadLen > 0 {
			j.AAD = append([]byte(nil), f[p:p+aadLen]...)
			p += aadLen
		}
		if dataLen > 0 {
			j.Data = append([]byte(nil), f[p:p+dataLen]...)
			p += dataLen
		}
		copy(j.Tag[:], f[p:p+TagLen])
		out.Jobs = append(out.Jobs, j)
		off += recLen
	}
	return out, nil
}
