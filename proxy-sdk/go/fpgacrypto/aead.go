// SPDX-License-Identifier: MIT
// Drop-in crypto/cipher.AEAD backed by G7615 FPGA Mode B with transparent
// software fallback for tiny payloads (< MinOffloadBytes), oversized (>1860B),
// or FPGA timeout/link-down.
package fpgacrypto

import (
	"crypto/aes"
	"crypto/cipher"
	"errors"
	"sync"
)

// AEAD implements crypto/cipher.AEAD plus Close() to release the FPGA key slot.
type AEAD struct {
	eng  *Engine
	slot uint16
	alg  uint8
	soft cipher.AEAD
	once sync.Once
}

// NewAESGCM creates a hardware-accelerated AES-128-GCM or AES-256-GCM AEAD.
func NewAESGCM(eng *Engine, key []byte) (*AEAD, error) {
	var alg uint8
	switch len(key) {
	case 16:
		alg = AlgAES128GCM
	case 32:
		alg = AlgAES256GCM
	default:
		return nil, aes.KeySizeError(len(key))
	}
	blk, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	soft, err := cipher.NewGCM(blk)
	if err != nil {
		return nil, err
	}
	slot, err := eng.AllocKeySlot(alg, key)
	if err != nil {
		return nil, err
	}
	return &AEAD{eng: eng, slot: slot, alg: alg, soft: soft}, nil
}

// NewChaCha20Poly1305 creates a hardware-accelerated RFC 8439 AEAD.
func NewChaCha20Poly1305(eng *Engine, key []byte) (*AEAD, error) {
	if len(key) != 32 {
		return nil, errors.New("fpgacrypto: bad chacha20poly1305 key size")
	}
	soft, err := NewSoftChaCha20Poly1305(key)
	if err != nil {
		return nil, err
	}
	slot, err := eng.AllocKeySlot(AlgChaCha20, key)
	if err != nil {
		return nil, err
	}
	return &AEAD{eng: eng, slot: slot, alg: AlgChaCha20, soft: soft}, nil
}

func (a *AEAD) NonceSize() int { return NonceLen }
func (a *AEAD) Overhead() int  { return TagLen }
func (a *AEAD) Slot() uint16   { return a.slot }

// Close frees the underlying FPGA 512-slot key BRAM entry.
func (a *AEAD) Close() {
	a.once.Do(func() { a.eng.FreeKeySlot(a.slot) })
}

func (a *AEAD) Seal(dst, nonce, plaintext, additionalData []byte) []byte {
	if len(nonce) != NonceLen {
		panic("fpgacrypto: incorrect nonce length")
	}
	if len(plaintext) < a.eng.cfg.MinOffloadBytes ||
		len(plaintext) > MaxFieldLen ||
		len(additionalData) > MaxFieldLen ||
		EthHdrLen+BatchHdrLen+JobWireSize(len(additionalData), len(plaintext)) > MaxFrameLen {
		a.eng.fallbackOps.Add(1)
		return a.soft.Seal(dst, nonce, plaintext, additionalData)
	}
	var j Job
	j.KeyID = a.slot
	j.Alg = a.alg
	j.Decrypt = false
	copy(j.Nonce[:], nonce)
	j.AAD = additionalData
	j.Data = plaintext
	rsp, err := a.eng.submit(j)
	if err != nil {
		a.eng.fallbackOps.Add(1)
		return a.soft.Seal(dst, nonce, plaintext, additionalData)
	}
	ret, out := sliceForAppend(dst, len(plaintext)+TagLen)
	copy(out[:len(plaintext)], rsp.Data)
	copy(out[len(plaintext):], rsp.Tag[:])
	return ret
}

func (a *AEAD) Open(dst, nonce, ciphertext, additionalData []byte) ([]byte, error) {
	if len(nonce) != NonceLen {
		panic("fpgacrypto: incorrect nonce length")
	}
	if len(ciphertext) < TagLen {
		return nil, ErrAuthFailed
	}
	ctLen := len(ciphertext) - TagLen
	if ctLen < a.eng.cfg.MinOffloadBytes ||
		ctLen > MaxFieldLen ||
		len(additionalData) > MaxFieldLen ||
		EthHdrLen+BatchHdrLen+JobWireSize(len(additionalData), ctLen) > MaxFrameLen {
		a.eng.fallbackOps.Add(1)
		return a.soft.Open(dst, nonce, ciphertext, additionalData)
	}
	var j Job
	j.KeyID = a.slot
	j.Alg = a.alg
	j.Decrypt = true
	copy(j.Nonce[:], nonce)
	j.AAD = additionalData
	j.Data = ciphertext[:ctLen]
	copy(j.Tag[:], ciphertext[ctLen:])
	rsp, err := a.eng.submit(j)
	if errors.Is(err, ErrAuthFailed) {
		return nil, ErrAuthFailed
	}
	if err != nil {
		a.eng.fallbackOps.Add(1)
		return a.soft.Open(dst, nonce, ciphertext, additionalData)
	}
	ret, out := sliceForAppend(dst, ctLen)
	copy(out, rsp.Data)
	return ret, nil
}
