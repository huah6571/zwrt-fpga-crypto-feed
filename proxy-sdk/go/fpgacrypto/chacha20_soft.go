// SPDX-License-Identifier: MIT
// Pure-Go RFC 8439 ChaCha20-Poly1305 cipher.AEAD (zero external dependencies)
// used for software fallback on tiny/oversized packets and in MockTransport.
package fpgacrypto

import (
	"crypto/cipher"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"math/big"
	"math/bits"
)

var (
	polyPrime = new(big.Int).Sub(new(big.Int).Lsh(big.NewInt(1), 130), big.NewInt(5))
	polyMask  = new(big.Int).Sub(new(big.Int).Lsh(big.NewInt(1), 128), big.NewInt(1))
)

type softChaChaPoly struct {
	key [32]byte
}

// NewSoftChaCha20Poly1305 returns a pure-Go RFC 8439 cipher.AEAD.
func NewSoftChaCha20Poly1305(key []byte) (cipher.AEAD, error) {
	if len(key) != 32 {
		return nil, errors.New("fpgacrypto: bad chacha20 key size")
	}
	a := &softChaChaPoly{}
	copy(a.key[:], key)
	return a, nil
}

func (a *softChaChaPoly) NonceSize() int { return NonceLen }
func (a *softChaChaPoly) Overhead() int  { return TagLen }

func qr(s *[16]uint32, a, b, c, d int) {
	s[a] += s[b]
	s[d] = bits.RotateLeft32(s[d]^s[a], 16)
	s[c] += s[d]
	s[b] = bits.RotateLeft32(s[b]^s[c], 12)
	s[a] += s[b]
	s[d] = bits.RotateLeft32(s[d]^s[a], 8)
	s[c] += s[d]
	s[b] = bits.RotateLeft32(s[b]^s[c], 7)
}

func chacha20Block(key [32]byte, counter uint32, nonce [12]byte, out *[64]byte) {
	init := [16]uint32{
		0x61707865, 0x3320646e, 0x79622d32, 0x6b206574,
		binary.LittleEndian.Uint32(key[0:4]),
		binary.LittleEndian.Uint32(key[4:8]),
		binary.LittleEndian.Uint32(key[8:12]),
		binary.LittleEndian.Uint32(key[12:16]),
		binary.LittleEndian.Uint32(key[16:20]),
		binary.LittleEndian.Uint32(key[20:24]),
		binary.LittleEndian.Uint32(key[24:28]),
		binary.LittleEndian.Uint32(key[28:32]),
		counter,
		binary.LittleEndian.Uint32(nonce[0:4]),
		binary.LittleEndian.Uint32(nonce[4:8]),
		binary.LittleEndian.Uint32(nonce[8:12]),
	}
	w := init
	for i := 0; i < 10; i++ {
		qr(&w, 0, 4, 8, 12)
		qr(&w, 1, 5, 9, 13)
		qr(&w, 2, 6, 10, 14)
		qr(&w, 3, 7, 11, 15)
		qr(&w, 0, 5, 10, 15)
		qr(&w, 1, 6, 11, 12)
		qr(&w, 2, 7, 8, 13)
		qr(&w, 3, 4, 9, 14)
	}
	for i := 0; i < 16; i++ {
		binary.LittleEndian.PutUint32(out[i*4:i*4+4], w[i]+init[i])
	}
}

func chacha20XOR(dst, src []byte, key [32]byte, nonce [12]byte, ctr uint32) {
	var blk [64]byte
	for off := 0; off < len(src); off += 64 {
		chacha20Block(key, ctr, nonce, &blk)
		ctr++
		n := len(src) - off
		if n > 64 {
			n = 64
		}
		for i := 0; i < n; i++ {
			dst[off+i] = src[off+i] ^ blk[i]
		}
	}
}

func leToBig(b []byte) *big.Int {
	rev := make([]byte, len(b))
	for i := range b {
		rev[len(b)-1-i] = b[i]
	}
	return new(big.Int).SetBytes(rev)
}

func poly1305Tag(otk [32]byte, aad, ct []byte) [16]byte {
	var rBytes [16]byte
	copy(rBytes[:], otk[0:16])
	rBytes[3] &= 15
	rBytes[7] &= 15
	rBytes[11] &= 15
	rBytes[15] &= 15
	rBytes[4] &= 252
	rBytes[8] &= 252
	rBytes[12] &= 252
	r := leToBig(rBytes[:])
	s := leToBig(otk[16:32])
	acc := new(big.Int)

	feedPadded := func(data []byte) {
		var blk [17]byte
		for off := 0; off < len(data); off += 16 {
			n := len(data) - off
			if n >= 16 {
				copy(blk[:16], data[off:off+16])
				blk[16] = 1
			} else {
				clear(blk[:])
				copy(blk[:n], data[off:off+n])
				blk[16] = 1
			}
			acc.Add(acc, leToBig(blk[:]))
			acc.Mul(acc, r)
			acc.Mod(acc, polyPrime)
		}
	}
	feedPadded(aad)
	feedPadded(ct)
	var lens [17]byte
	binary.LittleEndian.PutUint64(lens[0:8], uint64(len(aad)))
	binary.LittleEndian.PutUint64(lens[8:16], uint64(len(ct)))
	lens[16] = 1
	acc.Add(acc, leToBig(lens[:]))
	acc.Mul(acc, r)
	acc.Mod(acc, polyPrime)

	acc.Add(acc, s)
	acc.And(acc, polyMask)
	b := acc.Bytes()
	var tag [16]byte
	for i := 0; i < len(b) && i < 16; i++ {
		tag[i] = b[len(b)-1-i]
	}
	return tag
}

func sliceForAppend(in []byte, n int) (head, tail []byte) {
	if total := len(in) + n; cap(in) >= total {
		head = in[:total]
	} else {
		head = make([]byte, total)
		copy(head, in)
	}
	tail = head[len(in):]
	return
}

func (a *softChaChaPoly) Seal(dst, nonce, plaintext, additionalData []byte) []byte {
	if len(nonce) != NonceLen {
		panic("fpgacrypto: incorrect nonce length")
	}
	var n [12]byte
	copy(n[:], nonce)
	var otkBlk [64]byte
	chacha20Block(a.key, 0, n, &otkBlk)
	var otk [32]byte
	copy(otk[:], otkBlk[:32])

	ret, out := sliceForAppend(dst, len(plaintext)+TagLen)
	chacha20XOR(out[:len(plaintext)], plaintext, a.key, n, 1)
	tag := poly1305Tag(otk, additionalData, out[:len(plaintext)])
	copy(out[len(plaintext):], tag[:])
	return ret
}

func (a *softChaChaPoly) Open(dst, nonce, ciphertext, additionalData []byte) ([]byte, error) {
	if len(nonce) != NonceLen {
		panic("fpgacrypto: incorrect nonce length")
	}
	if len(ciphertext) < TagLen {
		return nil, ErrAuthFailed
	}
	ctLen := len(ciphertext) - TagLen
	ct := ciphertext[:ctLen]
	var n [12]byte
	copy(n[:], nonce)
	var otkBlk [64]byte
	chacha20Block(a.key, 0, n, &otkBlk)
	var otk [32]byte
	copy(otk[:], otkBlk[:32])
	tag := poly1305Tag(otk, additionalData, ct)
	if subtle.ConstantTimeCompare(tag[:], ciphertext[ctLen:]) != 1 {
		return nil, ErrAuthFailed
	}
	ret, out := sliceForAppend(dst, ctLen)
	chacha20XOR(out, ct, a.key, n, 1)
	return ret, nil
}
