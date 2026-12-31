// SPDX-License-Identifier: MIT
package fpgacrypto

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func mustHex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(strings.ReplaceAll(s, " ", ""))
	if err != nil {
		t.Fatalf("bad hex: %v", err)
	}
	return b
}

func readHexFile(t *testing.T, path string) []byte {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	clean := strings.ReplaceAll(strings.ReplaceAll(string(raw), "\n", ""), "\r", "")
	clean = strings.ReplaceAll(clean, " ", "")
	b, err := hex.DecodeString(clean)
	if err != nil {
		t.Fatalf("decode %s: %v", path, err)
	}
	return b
}

func TestRFC8439ChaCha20Poly1305KAT(t *testing.T) {
	// RFC 8439 Section 2.8.2 test vector
	key := mustHex(t, "808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f")
	nonce := mustHex(t, "070000004041424344454647")
	aad := mustHex(t, "50515253c0c1c2c3c4c5c6c7")
	pt := []byte("Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.")
	expTag := mustHex(t, "1ae10b594f09e26a7e902ecbd0600691")

	a, err := NewSoftChaCha20Poly1305(key)
	if err != nil {
		t.Fatal(err)
	}
	ct := a.Seal(nil, nonce, pt, aad)
	if !bytes.Equal(ct[len(pt):], expTag) {
		t.Fatalf("tag mismatch: got %x want %x", ct[len(pt):], expTag)
	}
	got, err := a.Open(nil, nonce, ct, aad)
	if err != nil || !bytes.Equal(got, pt) {
		t.Fatalf("open mismatch: err=%v", err)
	}
}

func TestWireVectorsMatchPythonM3(t *testing.T) {
	katDir := filepath.Join("..", "..", "..", "sim", "kats")
	if _, err := os.Stat(filepath.Join(katDir, "m3_batch8_req.hex")); err != nil {
		t.Skip("sim/kats/ not generated yet")
	}
	mock := NewMockTransport()
	eng := NewEngine(mock, Config{
		FPGAMAC:         mock.FPGAMAC(),
		MaxBatchJobs:    16,
		FlushDelay:      50 * time.Microsecond,
		OpTimeout:       200 * time.Millisecond,
		MinOffloadBytes: 0,
	})
	defer eng.Close()

	k128 := mustHex(t, "feffe9928665731c6d6a8f9467308308")
	k256 := mustHex(t, "feffe9928665731c6d6a8f9467308308112233445566778899aabbccddeeff00")
	kcc := mustHex(t, "808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f")
	if _, err := eng.AllocKeySlot(AlgAES128GCM, k128); err != nil {
		t.Fatal(err)
	}
	if _, err := eng.AllocKeySlot(AlgAES256GCM, k256); err != nil {
		t.Fatal(err)
	}
	if _, err := eng.AllocKeySlot(AlgChaCha20, kcc); err != nil {
		t.Fatal(err)
	}

	files := []string{
		"m3_a0_c0_enc", "m3_a0_c6_enc", "m3_a0_c7_dec",
		"m3_a1_c3_enc", "m3_a2_c5_dec", "m3_neg_tag",
		"m3_neg_ct", "m3_neg_key", "m3_neg_param", "m3_batch8",
	}
	for _, name := range files {
		req := readHexFile(t, filepath.Join(katDir, name+"_req.hex"))
		expRsp := readHexFile(t, filepath.Join(katDir, name+"_rsp.hex"))

		// Verify wire encoder roundtrip reproduces exact Python frame bytes
		decReq, err := DecodeBatchFrame(req)
		if err != nil {
			t.Fatalf("%s decode req: %v", name, err)
		}
		reenc, err := EncodeBatchFrame(decReq.Dst, decReq.Src, decReq.BatchID, decReq.Flags, decReq.Reserved, decReq.Jobs)
		if err != nil || !bytes.Equal(reenc, req) {
			t.Fatalf("%s re-encode mismatch (err=%v len=%d/%d)", name, err, len(reenc), len(req))
		}

		// Verify MockTransport produces exact byte-for-byte FPGA M3 response
		gotRsp := mock.handleModeB(req)
		if !bytes.Equal(gotRsp, expRsp) {
			t.Fatalf("%s mock rsp mismatch len=%d/%d", name, len(gotRsp), len(expRsp))
		}
	}
}

func TestAEADLengthsAndNegative(t *testing.T) {
	mock := NewMockTransport()
	eng := NewEngine(mock, Config{
		FPGAMAC:         mock.FPGAMAC(),
		MinOffloadBytes: 0,
		FlushDelay:      50 * time.Microsecond,
		OpTimeout:       200 * time.Millisecond,
	})
	defer eng.Close()

	ver, err := eng.ReadReg(RegMagicVer)
	if err != nil || ver != ExpectedMagicM3 {
		t.Fatalf("MAGIC_VER=%#x err=%v", ver, err)
	}

	k128 := mustHex(t, "feffe9928665731c6d6a8f9467308308")
	k256 := mustHex(t, "feffe9928665731c6d6a8f9467308308112233445566778899aabbccddeeff00")
	kcc := mustHex(t, "808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f")

	a0, err := NewAESGCM(eng, k128)
	if err != nil {
		t.Fatal(err)
	}
	defer a0.Close()
	a1, err := NewAESGCM(eng, k256)
	if err != nil {
		t.Fatal(err)
	}
	defer a1.Close()
	a2, err := NewChaCha20Poly1305(eng, kcc)
	if err != nil {
		t.Fatal(err)
	}
	defer a2.Close()

	// Cross-check against stdlib AES-GCM & soft ChaCha20 across lengths 0..1850B
	b0, _ := aes.NewCipher(k128)
	ref0, _ := cipher.NewGCM(b0)
	b1, _ := aes.NewCipher(k256)
	ref1, _ := cipher.NewGCM(b1)
	ref2, _ := NewSoftChaCha20Poly1305(kcc)

	pairs := []struct {
		name string
		hw   cipher.AEAD
		sw   cipher.AEAD
	}{
		{"aes128", a0, ref0},
		{"aes256", a1, ref1},
		{"chacha20", a2, ref2},
	}
	lengths := []int{0, 1, 15, 16, 17, 64, 256, 1440, 1850}
	nonce := make([]byte, 12)
	aad := []byte("hdr13")
	for _, p := range pairs {
		for _, n := range lengths {
			pt := bytes.Repeat([]byte{byte(n ^ 0x5a)}, n)
			ctHW := p.hw.Seal(nil, nonce, pt, aad)
			ctSW := p.sw.Seal(nil, nonce, pt, aad)
			if !bytes.Equal(ctHW, ctSW) {
				t.Fatalf("%s len=%d seal mismatch", p.name, n)
			}
			got, err := p.hw.Open(nil, nonce, ctHW, aad)
			if err != nil || !bytes.Equal(got, pt) {
				t.Fatalf("%s len=%d open mismatch err=%v", p.name, n, err)
			}
			// Tamper tag
			bad := append([]byte(nil), ctHW...)
			bad[len(bad)-1] ^= 1
			if _, err := p.hw.Open(nil, nonce, bad, aad); !errors.Is(err, ErrAuthFailed) {
				t.Fatalf("%s len=%d expected ErrAuthFailed got %v", p.name, n, err)
			}
		}
	}
	// Oversized payload (>1860B) transparently falls back to software
	big := bytes.Repeat([]byte{0x33}, 2048)
	ctBig := a1.Seal(nil, nonce, big, aad)
	ptBig, err := a1.Open(nil, nonce, ctBig, aad)
	if err != nil || !bytes.Equal(ptBig, big) {
		t.Fatalf("oversized fallback failed: err=%v", err)
	}
	if eng.Stats().FallbackOps < 2 {
		t.Fatalf("expected oversized fallback ops >= 2, got %+v", eng.Stats())
	}
}

func TestBatchCoalescingRace32Goroutines(t *testing.T) {
	mock := NewMockTransport()
	eng := NewEngine(mock, Config{
		FPGAMAC:         mock.FPGAMAC(),
		MaxBatchJobs:    8,
		FlushDelay:      200 * time.Microsecond,
		OpTimeout:       500 * time.Millisecond,
		MinOffloadBytes: 64,
	})
	defer eng.Close()

	key := mustHex(t, "feffe9928665731c6d6a8f9467308308")
	aead, err := NewAESGCM(eng, key)
	if err != nil {
		t.Fatal(err)
	}
	defer aead.Close()

	var wg sync.WaitGroup
	const goroutines = 32
	const iters = 10
	for g := 0; g < goroutines; g++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			nonce := make([]byte, 12)
			nonce[0] = byte(id)
			pt := bytes.Repeat([]byte{byte(id + 1)}, 160)
			for i := 0; i < iters; i++ {
				nonce[11] = byte(i)
				ct := aead.Seal(nil, nonce, pt, []byte("aad"))
				got, err := aead.Open(nil, nonce, ct, []byte("aad"))
				if err != nil || !bytes.Equal(got, pt) {
					t.Errorf("g=%d i=%d err=%v", id, i, err)
					return
				}
			}
		}(g)
	}
	wg.Wait()
	st := eng.Stats()
	if st.OffloadOps != goroutines*iters*2 {
		t.Fatalf("expected %d offload ops, got %+v", goroutines*iters*2, st)
	}
	if st.BatchesSent >= st.OffloadOps {
		t.Fatalf("expected coalescing (batches < ops), got %+v", st)
	}
	t.Logf("32-goroutine coalescing: ops=%d batches=%d (avg %.1f jobs/batch)",
		st.OffloadOps, st.BatchesSent, float64(st.OffloadOps)/float64(st.BatchesSent))
}

func TestWatchdogSoftwareFallback(t *testing.T) {
	mock := NewMockTransport()
	eng := NewEngine(mock, Config{
		FPGAMAC:         mock.FPGAMAC(),
		MinOffloadBytes: 0,
		FlushDelay:      50 * time.Microsecond,
		OpTimeout:       15 * time.Millisecond,
	})
	defer eng.Close()

	key := mustHex(t, "feffe9928665731c6d6a8f9467308308")
	aead, err := NewAESGCM(eng, key)
	if err != nil {
		t.Fatal(err)
	}
	defer aead.Close()

	mock.DropMode = true
	nonce := make([]byte, 12)
	pt := bytes.Repeat([]byte{0x77}, 512)
	ct := aead.Seal(nil, nonce, pt, []byte("wd"))
	got, err := aead.Open(nil, nonce, ct, []byte("wd"))
	if err != nil || !bytes.Equal(got, pt) {
		t.Fatalf("watchdog fallback failed: err=%v", err)
	}
	st := eng.Stats()
	if st.FallbackTimeout < 2 || st.FallbackOps < 2 {
		t.Fatalf("expected watchdog timeout fallback, got %+v", st)
	}
}
