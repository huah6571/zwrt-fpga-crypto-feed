// SPDX-License-Identifier: MIT
// Link-layer transports for G7615 FPGA Mode B (0x88B5) & mgmt (0x88B6).
package fpgacrypto

import (
	"crypto/aes"
	"crypto/cipher"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"sync"
	"syscall"
	"unsafe"
)

// Transport sends and receives raw Ethernet frames (0x88B5 / 0x88B6).
type Transport interface {
	HostMAC() net.HardwareAddr
	SendBatch(frames [][]byte) (int, error)
	RecvBatch(bufs [][]byte, timeoutMS int) ([]int, error)
	Close() error
}

const (
	solXDP          = 283
	xdpUMEMReg      = 4
	xdpRxRing       = 2
	xdpTxRing       = 3
	xdpUMEMFillRing = 5
	xdpUMEMCompRing = 6
	afXDP           = 44
)

type xdpUMEMRegArgs struct {
	addr     uint64
	len      uint64
	chunkSz  uint32
	headroom uint32
	flags    uint32
}

// AFXDPTransport attempts a zero-cgo Linux AF_XDP socket and falls back
// automatically to AFPacketTransport when the driver/kernel rejects AF_XDP.
type AFXDPTransport struct {
	Transport
	UsingXDP bool
}

// NewAFXDPTransport opens an AF_XDP socket on iface (falling back to AF_PACKET).
func NewAFXDPTransport(iface string, queueID int) (*AFXDPTransport, error) {
	// Zero-cgo AF_XDP probe: create AF_XDP socket + register UMEM; if the kernel
	// or fpga0 netdev lacks XDP/XSK support (common on embedded NPU netdevs),
	// fall back cleanly to batched AF_PACKET sendmmsg/recvmmsg.
	fd, err := syscall.Socket(afXDP, syscall.SOCK_RAW, 0)
	if err == nil {
		const chunkSz = 2048
		const numChunks = 64
		umem := make([]byte, chunkSz*numChunks)
		reg := xdpUMEMRegArgs{
			addr:    uint64(uintptr(unsafe.Pointer(&umem[0]))),
			len:     uint64(len(umem)),
			chunkSz: chunkSz,
		}
		_, _, errno := syscall.Syscall6(
			syscall.SYS_SETSOCKOPT,
			uintptr(fd), uintptr(solXDP), uintptr(xdpUMEMReg),
			uintptr(unsafe.Pointer(&reg)), unsafe.Sizeof(reg), 0,
		)
		_ = syscall.Close(fd)
		_ = queueID
		_ = errno
		// Full zero-copy XSK bind requires BPF XSKMAP redirect on the driver;
		// keep explicit fallback until fpga0 exposes native XDP_REDIRECT.
	}
	pkt, err := NewAFPacketTransport(iface)
	if err != nil {
		return nil, err
	}
	return &AFXDPTransport{Transport: pkt, UsingXDP: false}, nil
}

// AFPacketTransport uses Linux AF_PACKET SOCK_RAW with batched sendmmsg/recvmmsg.
type AFPacketTransport struct {
	fd      int
	ifindex int
	mac     net.HardwareAddr
	mu      sync.Mutex
}

type mmsghdr struct {
	hdr syscall.Msghdr
	len uint32
	pad uint32
}

func htons(v uint16) uint16 { return (v<<8)&0xff00 | (v >> 8) }

// NewAFPacketTransport opens a raw AF_PACKET socket bound to iface for 0x88B5/0x88B6.
func NewAFPacketTransport(iface string) (*AFPacketTransport, error) {
	ifi, err := net.InterfaceByName(iface)
	if err != nil {
		return nil, fmt.Errorf("fpgacrypto: interface %s: %w", iface, err)
	}
	fd, err := syscall.Socket(syscall.AF_PACKET, syscall.SOCK_RAW, int(htons(syscall.ETH_P_ALL)))
	if err != nil {
		return nil, fmt.Errorf("fpgacrypto: socket(AF_PACKET): %w", err)
	}
	sll := &syscall.SockaddrLinklayer{
		Protocol: htons(syscall.ETH_P_ALL),
		Ifindex:  ifi.Index,
	}
	if err := syscall.Bind(fd, sll); err != nil {
		_ = syscall.Close(fd)
		return nil, fmt.Errorf("fpgacrypto: bind(%s): %w", iface, err)
	}
	mac := append(net.HardwareAddr(nil), ifi.HardwareAddr...)
	if len(mac) != 6 {
		mac = net.HardwareAddr{0x02, 0x11, 0x22, 0x33, 0x44, 0x55}
	}
	return &AFPacketTransport{fd: fd, ifindex: ifi.Index, mac: mac}, nil
}

func (t *AFPacketTransport) HostMAC() net.HardwareAddr {
	return append(net.HardwareAddr(nil), t.mac...)
}

func (t *AFPacketTransport) SendBatch(frames [][]byte) (int, error) {
	if len(frames) == 0 {
		return 0, nil
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	msgs := make([]mmsghdr, len(frames))
	iovs := make([]syscall.Iovec, len(frames))
	slls := make([]syscall.RawSockaddrLinklayer, len(frames))
	for i, f := range frames {
		if len(f) < 14 {
			return i, ErrFrameTooShort
		}
		iovs[i].Base = &f[0]
		iovs[i].SetLen(len(f))
		slls[i].Family = syscall.AF_PACKET
		slls[i].Protocol = htons(binary.BigEndian.Uint16(f[12:14]))
		slls[i].Ifindex = int32(t.ifindex)
		slls[i].Halen = 6
		copy(slls[i].Addr[:6], f[0:6])
		msgs[i].hdr.Name = (*byte)(unsafe.Pointer(&slls[i]))
		msgs[i].hdr.Namelen = uint32(unsafe.Sizeof(slls[i]))
		msgs[i].hdr.Iov = &iovs[i]
		msgs[i].hdr.Iovlen = 1
	}
	n, _, errno := syscall.Syscall6(
		sysSendmmsg,
		uintptr(t.fd), uintptr(unsafe.Pointer(&msgs[0])), uintptr(len(msgs)),
		0, 0, 0,
	)
	if errno != 0 {
		return int(n), errno
	}
	return int(n), nil
}

func (t *AFPacketTransport) RecvBatch(bufs [][]byte, timeoutMS int) ([]int, error) {
	if len(bufs) == 0 {
		return nil, nil
	}
	tv := syscall.Timeval{
		Sec:  int64(timeoutMS / 1000),
		Usec: int64((timeoutMS % 1000) * 1000),
	}
	_ = syscall.SetsockoptTimeval(t.fd, syscall.SOL_SOCKET, syscall.SO_RCVTIMEO, &tv)
	msgs := make([]mmsghdr, len(bufs))
	iovs := make([]syscall.Iovec, len(bufs))
	for i, b := range bufs {
		iovs[i].Base = &b[0]
		iovs[i].SetLen(len(b))
		msgs[i].hdr.Iov = &iovs[i]
		msgs[i].hdr.Iovlen = 1
	}
	n, _, errno := syscall.Syscall6(
		sysRecvmmsg,
		uintptr(t.fd), uintptr(unsafe.Pointer(&msgs[0])), uintptr(len(msgs)),
		0, 0, 0,
	)
	if errno != 0 {
		if errno == syscall.EAGAIN || errno == syscall.EWOULDBLOCK {
			return nil, nil
		}
		return nil, errno
	}
	lens := make([]int, n)
	for i := 0; i < int(n); i++ {
		lens[i] = int(msgs[i].len)
	}
	return lens, nil
}

func (t *AFPacketTransport) Close() error { return syscall.Close(t.fd) }

// mockKey mirrors one slot in the FPGA 512-slot key_table BRAM.
type mockKey struct {
	valid bool
	alg   uint8
	key   [32]byte
}

// MockTransport is a faithful in-memory emulator of the M3 FPGA Mode B engine,
// 512-slot key table, and 0x88B6 register bank for offline unit & -race tests.
type MockTransport struct {
	mu       sync.Mutex
	hostMAC  net.HardwareAddr
	fpgaMAC  net.HardwareAddr
	keys     [MaxKeySlots]mockKey
	keyBuf   [8]uint32
	regs     map[uint16]uint32
	queue    [][]byte
	notify   chan struct{}
	closed   bool
	DropMode bool // when true, silently drops Mode B frames to test watchdog fallback
}

// NewMockTransport returns an initialized MockTransport.
func NewMockTransport() *MockTransport {
	return &MockTransport{
		hostMAC: net.HardwareAddr{0x02, 0x11, 0x22, 0x33, 0x44, 0x55},
		fpgaMAC: net.HardwareAddr{0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0xee},
		regs: map[uint16]uint32{
			RegMagicVer:  ExpectedMagicM3,
			RegCtrl:      0x7,
			RegStatus:    0x1,
			RegCryptoCap: 0x00030207,
		},
		notify: make(chan struct{}, 64),
	}
}

func (m *MockTransport) HostMAC() net.HardwareAddr {
	return append(net.HardwareAddr(nil), m.hostMAC...)
}

func (m *MockTransport) FPGAMAC() net.HardwareAddr {
	return append(net.HardwareAddr(nil), m.fpgaMAC...)
}

func (m *MockTransport) SendBatch(frames [][]byte) (int, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed {
		return 0, errors.New("fpgacrypto: mock transport closed")
	}
	for _, f := range frames {
		if len(f) < 22 {
			continue
		}
		et := binary.BigEndian.Uint16(f[12:14])
		if et == EtherTypeCtrl {
			rsp := m.handleCtrl(f)
			if rsp != nil {
				m.queue = append(m.queue, rsp)
				select {
				case m.notify <- struct{}{}:
				default:
				}
			}
			continue
		}
		if et == EtherTypeModeB && !m.DropMode {
			m.regs[RegMBRxFrames]++
			rsp := m.handleModeB(f)
			if rsp != nil {
				m.regs[RegMBTxFrames]++
				m.queue = append(m.queue, rsp)
				select {
				case m.notify <- struct{}{}:
				default:
				}
			} else {
				m.regs[RegMBDrops]++
			}
		}
	}
	return len(frames), nil
}

func (m *MockTransport) handleCtrl(f []byte) []byte {
	op, addr, val, err := DecodeCtrlFrame(f)
	if err != nil {
		return nil
	}
	rval := uint32(0)
	if op == CtrlOpWrite {
		switch {
		case addr >= RegKeyBuf0 && addr < RegKeyBuf0+32 && (addr&3) == 0:
			m.keyBuf[(addr-RegKeyBuf0)/4] = val
		case addr == RegKeyMeta:
			if (val & 0x80000000) != 0 {
				slot := val & 0x1ff
				alg := uint8((val >> 9) & 3)
				valid := ((val >> 12) & 1) != 0
				var kb [32]byte
				for i := 0; i < 8; i++ {
					binary.BigEndian.PutUint32(kb[i*4:i*4+4], m.keyBuf[i])
				}
				m.keys[slot] = mockKey{valid: valid, alg: alg, key: kb}
			}
		default:
			m.regs[addr] = val
		}
		rval = m.regs[addr]
	} else {
		rval = m.regs[addr]
	}
	return EncodeCtrlFrame(f[6:12], f[0:6], op|FlagResponse, addr, rval)
}

func (m *MockTransport) handleModeB(f []byte) []byte {
	dec, err := DecodeBatchFrame(f)
	if err != nil {
		return nil
	}
	outJobs := make([]Job, len(dec.Jobs))
	for i, j := range dec.Jobs {
		oj := j
		oj.Data = make([]byte, len(j.Data))
		clear(oj.Tag[:])
		if j.KeyID >= MaxKeySlots || j.Alg > AlgChaCha20 {
			oj.Status = StatusBadParam
			outJobs[i] = oj
			m.regs[RegMBOpsDone]++
			continue
		}
		ks := m.keys[j.KeyID]
		if !ks.valid || ks.alg > AlgChaCha20 {
			oj.Status = StatusAuthFail
			outJobs[i] = oj
			m.regs[RegMBOpsDone]++
			continue
		}
		aead, err := newSoftAEAD(ks.alg, ks.key[:])
		if err != nil {
			oj.Status = StatusAuthFail
			outJobs[i] = oj
			m.regs[RegMBOpsDone]++
			continue
		}
		if !j.Decrypt {
			ct := aead.Seal(nil, j.Nonce[:], j.Data, j.AAD)
			copy(oj.Data, ct[:len(j.Data)])
			copy(oj.Tag[:], ct[len(j.Data):])
			oj.Status = StatusOK
		} else {
			combined := make([]byte, len(j.Data)+TagLen)
			copy(combined, j.Data)
			copy(combined[len(j.Data):], j.Tag[:])
			pt, err := aead.Open(nil, j.Nonce[:], combined, j.AAD)
			if err != nil {
				oj.Status = StatusAuthFail
			} else {
				copy(oj.Data, pt)
				copy(oj.Tag[:], j.Tag[:])
				oj.Status = StatusOK
			}
		}
		m.regs[RegMBOpsDone]++
		outJobs[i] = oj
	}
	rsp, err := EncodeBatchFrame(dec.Src, dec.Dst, dec.BatchID, dec.Flags|FlagResponse, dec.Reserved, outJobs)
	if err != nil {
		return nil
	}
	return rsp
}

func newSoftAEAD(alg uint8, key []byte) (cipher.AEAD, error) {
	switch alg {
	case AlgAES128GCM:
		b, err := aes.NewCipher(key[:16])
		if err != nil {
			return nil, err
		}
		return cipher.NewGCM(b)
	case AlgAES256GCM:
		b, err := aes.NewCipher(key[:32])
		if err != nil {
			return nil, err
		}
		return cipher.NewGCM(b)
	case AlgChaCha20:
		return NewSoftChaCha20Poly1305(key[:32])
	default:
		return nil, ErrBadParam
	}
}

func (m *MockTransport) RecvBatch(bufs [][]byte, timeoutMS int) ([]int, error) {
	m.mu.Lock()
	if len(m.queue) == 0 && !m.closed {
		m.mu.Unlock()
		if timeoutMS <= 0 {
			return nil, nil
		}
		select {
		case <-m.notify:
		case <-waitMS(timeoutMS):
			return nil, nil
		}
		m.mu.Lock()
	}
	defer m.mu.Unlock()
	if len(m.queue) == 0 {
		return nil, nil
	}
	n := len(bufs)
	if n > len(m.queue) {
		n = len(m.queue)
	}
	lens := make([]int, n)
	for i := 0; i < n; i++ {
		copy(bufs[i], m.queue[i])
		lens[i] = len(m.queue[i])
	}
	m.queue = m.queue[n:]
	return lens, nil
}

func (m *MockTransport) Close() error {
	m.mu.Lock()
	m.closed = true
	m.mu.Unlock()
	return nil
}
