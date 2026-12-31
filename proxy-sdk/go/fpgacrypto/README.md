# `fpgacrypto` — G7615 FPGA Mode B (`0x88B5`) Go `cipher.AEAD` SDK

Zero-external-dependency Go 1.22 SDK providing drop-in `crypto/cipher.AEAD` acceleration over the ZTE G7615 V1 Artix-7 (`XC7A100T`) Mode B interface (`EtherType 0x88B5`, magic `0xF701`, 512-slot key BRAM over `0x88B6`).

## Features
- Pure-Go, zero-CGO (`CGO_ENABLED=0 GOOS=linux GOARCH=arm64` static builds cleanly).
- `AFXDPTransport` probes Linux `AF_XDP` and falls back automatically to batched `AF_PACKET` (`sendmmsg`/`recvmmsg`).
- Background batch coalescer packs concurrent `Seal`/`Open` calls into `<= 1966B` `0x88B5` frames (`<= 32` jobs/frame, `<= 4` in-flight batches matching the 4-slot FPGA RX ring).
- Transparent software fallback for payloads `< MinOffloadBytes` (default `256B`), `> 1860B`, or on watchdog timeout/link-down.
- Zero plaintext leak on `AUTH_FAIL` / `BAD_PARAM`.

## `mihomo-zte` / `sing-box-zte` Integration Hook
```go
tr, err := fpgacrypto.NewAFXDPTransport("fpga0", 0)
eng := fpgacrypto.NewEngine(tr, fpgacrypto.Config{
    FPGAMAC:         net.HardwareAddr{0x02, 0xa7, 0xe5, 0x00, 0x00, 0x01},
    MinOffloadBytes: 256,
})
// Replace cipher.NewGCM(block) or chacha20poly1305.New(key):
aead, err := fpgacrypto.NewAESGCM(eng, key)             // AES-128/256-GCM
defer aead.Close()                                       // frees 512-slot key entry
// Or:
cc, err := fpgacrypto.NewChaCha20Poly1305(eng, key)      // RFC 8439
defer cc.Close()
```
