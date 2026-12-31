// SPDX-License-Identifier: MIT
// CLI demo & selftest for G7615 FPGA Mode B Go cipher.AEAD SDK.
package main

import (
	"bytes"
	"flag"
	"fmt"
	"net"
	"os"
	"time"

	"github.com/g7615-fpga/fpgacrypto"
)

func main() {
	iface := flag.String("iface", "mock", "network interface (e.g. fpga0) or 'mock'")
	dstMAC := flag.String("dst-mac", "02:a7:e5:00:00:01", "FPGA destination MAC")
	minOff := flag.Int("min-bytes", 256, "minimum payload bytes for FPGA offload")
	flag.Parse()

	var tr fpgacrypto.Transport
	var hwMAC net.HardwareAddr
	if *iface == "mock" {
		m := fpgacrypto.NewMockTransport()
		tr = m
		hwMAC = m.FPGAMAC()
	} else {
		var err error
		hwMAC, err = net.ParseMAC(*dstMAC)
		if err != nil {
			fmt.Fprintf(os.Stderr, "invalid dst-mac: %v\n", err)
			os.Exit(2)
		}
		xt, err := fpgacrypto.NewAFXDPTransport(*iface, 0)
		if err != nil {
			fmt.Fprintf(os.Stderr, "open transport %s: %v\n", *iface, err)
			os.Exit(1)
		}
		fmt.Printf("transport: iface=%s using_xdp=%v\n", *iface, xt.UsingXDP)
		tr = xt
	}

	eng := fpgacrypto.NewEngine(tr, fpgacrypto.Config{
		FPGAMAC:         hwMAC,
		MaxBatchJobs:    16,
		FlushDelay:      150 * time.Microsecond,
		OpTimeout:       50 * time.Millisecond,
		MinOffloadBytes: *minOff,
	})
	defer eng.Close()

	ver, err := eng.ReadReg(fpgacrypto.RegMagicVer)
	if err != nil {
		fmt.Fprintf(os.Stderr, "read MAGIC_VER: %v\n", err)
		os.Exit(1)
	}
	fmt.Printf("MAGIC_VER=0x%08x\n", ver)

	k256 := bytes.Repeat([]byte{0x42}, 32)
	aead, err := fpgacrypto.NewAESGCM(eng, k256)
	if err != nil {
		fmt.Fprintf(os.Stderr, "NewAESGCM: %v\n", err)
		os.Exit(1)
	}
	defer aead.Close()

	nonce := make([]byte, 12)
	pt := bytes.Repeat([]byte{0x5a}, 1440)
	ct := aead.Seal(nil, nonce, pt, []byte("tls13"))
	out, err := aead.Open(nil, nonce, ct, []byte("tls13"))
	if err != nil || !bytes.Equal(out, pt) {
		fmt.Fprintf(os.Stderr, "roundtrip FAIL: err=%v\n", err)
		os.Exit(1)
	}
	fmt.Printf("AES-256-GCM 1440B roundtrip OK (stats=%+v)\n", eng.Stats())
}
