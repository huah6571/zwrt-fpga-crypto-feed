// SPDX-License-Identifier: MIT
// Milestone 4 Mode A (4-VLAN NPU Zero-CPU WireGuard / SS-2022 Hardware Tunnel)
// Go control-plane API for mihomo / sing-box integration over EtherType 0x88B6.
package fpgacrypto

import (
	"encoding/binary"
	"fmt"
	"net"
	"net/netip"
)

const (
	TunnelProtoWireGuard uint8 = 0
	TunnelProtoSS2022    uint8 = 1
	MaxModeAPeers              = 4
)

// PeerConfig describes one of the 4 concurrent Mode A hardware NPU tunnel sessions.
type PeerConfig struct {
	PeerID      uint8
	Proto       uint8
	Pad16       bool
	AntiReplay  bool
	EncKeySlot  uint16
	DecKeySlot  uint16
	EncInVID    uint16
	EncOutVID   uint16
	DecInVID    uint16
	DecOutVID   uint16
	WANDstMAC   net.HardwareAddr
	LANNextMAC  net.HardwareAddr
	SrcAddrPort netip.AddrPort
	DstAddrPort netip.AddrPort
	TxSessionID uint64
	RxSessionID uint64
	NoncePrefix uint32
	InitCounter uint32
}

// ProbeMagic verifies M3 (0xA7E50003) or M4 (0xA7E50004) FPGA firmware identity.
func (e *Engine) ProbeMagic() (magic uint32, cap uint32, err error) {
	magic, err = e.ReadReg(RegMagicVer)
	if err != nil {
		return 0, 0, err
	}
	if magic != ExpectedMagicM3 && magic != ExpectedMagicM4 {
		return magic, 0, fmt.Errorf("fpgacrypto: unexpected MAGIC_VER 0x%08x", magic)
	}
	cap, err = e.ReadReg(RegCryptoCap)
	return magic, cap, err
}

// ConfigurePeer installs or updates a Mode A hardware tunnel peer (0..3) over 0x88B6.
func (e *Engine) ConfigurePeer(p PeerConfig) error {
	if p.PeerID >= MaxModeAPeers || p.EncKeySlot >= MaxKeySlots || p.DecKeySlot >= MaxKeySlots {
		return ErrBadParam
	}
	if !p.SrcAddrPort.Addr().Is4() || !p.DstAddrPort.Addr().Is4() {
		return ErrBadParam
	}
	var wanMAC, fpgaMAC, lanMAC [6]byte
	copy(wanMAC[:], p.WANDstMAC)
	copy(fpgaMAC[:], e.cfg.FPGAMAC)
	copy(lanMAC[:], p.LANNextMAC)
	sip4 := p.SrcAddrPort.Addr().As4()
	dip4 := p.DstAddrPort.Addr().As4()
	var w [16]uint32
	w[0] = binary.BigEndian.Uint32(wanMAC[0:4])
	w[1] = (uint32(wanMAC[4]) << 24) | (uint32(wanMAC[5]) << 16) | (uint32(fpgaMAC[0]) << 8) | uint32(fpgaMAC[1])
	w[2] = binary.BigEndian.Uint32(fpgaMAC[2:6])
	w[3] = binary.BigEndian.Uint32(lanMAC[0:4])
	w[4] = (uint32(lanMAC[4]) << 24) | (uint32(lanMAC[5]) << 16)
	w[5] = binary.BigEndian.Uint32(sip4[:])
	w[6] = binary.BigEndian.Uint32(dip4[:])
	w[7] = (uint32(p.SrcAddrPort.Port()) << 16) | uint32(p.DstAddrPort.Port())
	w[8] = ((uint32(p.EncInVID) & 0xfff) << 16) | (uint32(p.EncOutVID) & 0xfff)
	w[9] = ((uint32(p.DecInVID) & 0xfff) << 16) | (uint32(p.DecOutVID) & 0xfff)
	w[10] = uint32(p.TxSessionID >> 32)
	w[11] = uint32(p.TxSessionID)
	w[12] = uint32(p.RxSessionID >> 32)
	w[13] = uint32(p.RxSessionID)
	w[14] = p.NoncePrefix
	w[15] = p.InitCounter & 0x03ffffff
	for i := 0; i < 16; i++ {
		if _, err := e.WriteReg(RegPeerBuf0+uint16(i*4), w[i]); err != nil {
			return err
		}
	}
	ctrl := uint32(0x80000000) | (uint32(p.DecKeySlot&0x1ff) << 17) | (uint32(p.EncKeySlot&0x1ff) << 8) | (1 << 2) | uint32(p.PeerID&0x3)
	if p.Proto != 0 {
		ctrl |= 1 << 3
	}
	if p.Pad16 {
		ctrl |= 1 << 4
	}
	if p.AntiReplay {
		ctrl |= 1 << 5
	}
	_, err := e.WriteReg(RegPeerCtrl, ctrl)
	return err
}
