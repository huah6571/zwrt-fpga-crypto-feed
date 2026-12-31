// SPDX-License-Identifier: MIT
package fpgacrypto

import (
	"net"
	"net/netip"
	"testing"
)

func TestModeAPeerConfigureAndProbeM4(t *testing.T) {
	mock := NewMockTransport()
	mock.regs[RegMagicVer] = ExpectedMagicM4
	mock.regs[RegCryptoCap] = 0x0004020F
	eng := NewEngine(mock, Config{FPGAMAC: mock.FPGAMAC()})
	defer eng.Close()

	magic, capReg, err := eng.ProbeMagic()
	if err != nil || magic != ExpectedMagicM4 || capReg != 0x0004020F {
		t.Fatalf("ProbeMagic failed: magic=0x%08x cap=0x%08x err=%v", magic, capReg, err)
	}
	err = eng.ConfigurePeer(PeerConfig{
		PeerID:      1,
		Proto:       TunnelProtoSS2022,
		Pad16:       false,
		AntiReplay:  true,
		EncKeySlot:  7,
		DecKeySlot:  8,
		EncInVID:    110,
		EncOutVID:   102,
		DecInVID:    101,
		DecOutVID:   103,
		WANDstMAC:   net.HardwareAddr{0x02, 0x66, 0x77, 0x88, 0x99, 0xaa},
		LANNextMAC:  net.HardwareAddr{0x02, 0xbb, 0xcc, 0xdd, 0xee, 0xff},
		SrcAddrPort: netip.MustParseAddrPort("10.0.0.2:8388"),
		DstAddrPort: netip.MustParseAddrPort("203.0.113.88:8388"),
		TxSessionID: 0x5522012800000001,
		RxSessionID: 0x5522012800000002,
		NoncePrefix: 0xA1B2C3D4,
		InitCounter: 10,
	})
	if err != nil {
		t.Fatalf("ConfigurePeer failed: %v", err)
	}
	if got := mock.regs[RegPeerBuf0+8*4]; got != ((110 << 16) | 102) {
		t.Fatalf("VIDs0 reg mismatch: got 0x%08x", got)
	}
	expCtrl := uint32(0x80000000) | (8 << 17) | (7 << 8) | (1 << 5) | (1 << 3) | (1 << 2) | 1
	if got := mock.regs[RegPeerCtrl]; got != expCtrl {
		t.Fatalf("RegPeerCtrl mismatch: got 0x%08x want 0x%08x", got, expCtrl)
	}
}
