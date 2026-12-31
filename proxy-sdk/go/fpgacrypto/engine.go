// SPDX-License-Identifier: MIT
// G7615 FPGA Mode B Engine: 512-slot key allocator, batch coalescer,
// <=4 in-flight pipelined ring matcher, and watchdog software fallback.
package fpgacrypto

import (
	"encoding/binary"
	"errors"
	"net"
	"sync"
	"sync/atomic"
	"time"
)

func waitMS(ms int) <-chan time.Time {
	return time.After(time.Duration(ms) * time.Millisecond)
}

// Config configures the FPGA crypto Engine.
type Config struct {
	FPGAMAC         net.HardwareAddr
	MaxBatchJobs    int           // 1..32 (default 16)
	FlushDelay      time.Duration // coalescer wait (default 150us)
	OpTimeout       time.Duration // per-batch watchdog (default 5ms)
	MinOffloadBytes int           // payloads smaller than this use SW AEAD (default 256)
}

type pendingOp struct {
	job  Job
	done chan opResult
}

type opResult struct {
	job Job
	err error
}

// Stats exposes runtime counters for diagnostics.
type Stats struct {
	OffloadOps      uint64
	FallbackOps     uint64
	FallbackTimeout uint64
	BatchesSent     uint64
	AuthFailures    uint64
}

// Engine manages one Transport, 512 key slots, and batch coalescing.
type Engine struct {
	tr  Transport
	cfg Config

	ctrlMu  sync.Mutex
	ctrlCh  chan []byte
	slotUse [MaxKeySlots]bool

	reqCh   chan *pendingOp
	closeCh chan struct{}
	wg      sync.WaitGroup
	closed  atomic.Bool

	inflightMu sync.Mutex
	inflight   map[uint32]*pendingOp
	nextBatch  atomic.Uint32
	nextCtx    atomic.Uint32
	ringSem    chan struct{}

	offloadOps      atomic.Uint64
	fallbackOps     atomic.Uint64
	fallbackTimeout atomic.Uint64
	batchesSent     atomic.Uint64
	authFailures    atomic.Uint64
}

// NewEngine starts the batch coalescer & RX dispatcher goroutines.
func NewEngine(tr Transport, cfg Config) *Engine {
	if len(cfg.FPGAMAC) != 6 {
		cfg.FPGAMAC = net.HardwareAddr{0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0xee}
	}
	if cfg.MaxBatchJobs <= 0 || cfg.MaxBatchJobs > MaxBatchJobs {
		cfg.MaxBatchJobs = 16
	}
	if cfg.FlushDelay <= 0 {
		cfg.FlushDelay = 150 * time.Microsecond
	}
	if cfg.OpTimeout <= 0 {
		cfg.OpTimeout = 5 * time.Millisecond
	}
	if cfg.MinOffloadBytes < 0 {
		cfg.MinOffloadBytes = 256
	}
	e := &Engine{
		tr:       tr,
		cfg:      cfg,
		ctrlCh:   make(chan []byte, 16),
		reqCh:    make(chan *pendingOp, 128),
		closeCh:  make(chan struct{}),
		inflight: make(map[uint32]*pendingOp),
		ringSem:  make(chan struct{}, DefaultMaxRing),
	}
	e.wg.Add(2)
	go e.txLoop()
	go e.rxLoop()
	return e
}

// Stats returns a snapshot of engine counters.
func (e *Engine) Stats() Stats {
	return Stats{
		OffloadOps:      e.offloadOps.Load(),
		FallbackOps:     e.fallbackOps.Load(),
		FallbackTimeout: e.fallbackTimeout.Load(),
		BatchesSent:     e.batchesSent.Load(),
		AuthFailures:    e.authFailures.Load(),
	}
}

func (e *Engine) ctrlXfer(op uint8, addr uint16, wval uint32) (uint32, error) {
	e.ctrlMu.Lock()
	defer e.ctrlMu.Unlock()
	frame := EncodeCtrlFrame(e.cfg.FPGAMAC, e.tr.HostMAC(), op, addr, wval)
	if _, err := e.tr.SendBatch([][]byte{frame}); err != nil {
		return 0, err
	}
	timer := time.NewTimer(500 * time.Millisecond)
	defer timer.Stop()
	for {
		select {
		case rsp := <-e.ctrlCh:
			rop, raddr, rval, derr := DecodeCtrlFrame(rsp)
			if derr == nil && rop == (op|FlagResponse) && raddr == addr {
				return rval, nil
			}
		case <-timer.C:
			return 0, errors.New("fpgacrypto: 0x88B6 control timeout")
		case <-e.closeCh:
			return 0, errWatchdog
		}
	}
}

// ReadReg reads a 32-bit FPGA register over 0x88B6.
func (e *Engine) ReadReg(addr uint16) (uint32, error) {
	return e.ctrlXfer(CtrlOpRead, addr, 0)
}

// WriteReg writes a 32-bit FPGA register over 0x88B6.
func (e *Engine) WriteReg(addr uint16, val uint32) (uint32, error) {
	return e.ctrlXfer(CtrlOpWrite, addr, val)
}

// AllocKeySlot reserves a slot in the 512-slot BRAM and programs key via 0x88B6.
func (e *Engine) AllocKeySlot(alg uint8, key []byte) (uint16, error) {
	if alg > AlgChaCha20 || len(key) > 32 {
		return 0, ErrBadParam
	}
	var slot int = -1
	e.ctrlMu.Lock()
	for i := 0; i < MaxKeySlots; i++ {
		if !e.slotUse[i] {
			e.slotUse[i] = true
			slot = i
			break
		}
	}
	e.ctrlMu.Unlock()
	if slot < 0 {
		return 0, errors.New("fpgacrypto: key table full (512 slots)")
	}
	if err := e.programKey(uint16(slot), alg, true, key); err != nil {
		e.FreeKeySlot(uint16(slot))
		return 0, err
	}
	return uint16(slot), nil
}

// FreeKeySlot clears and releases a key slot.
func (e *Engine) FreeKeySlot(slot uint16) {
	if slot >= MaxKeySlots {
		return
	}
	_ = e.programKey(slot, 0, false, nil)
	e.ctrlMu.Lock()
	e.slotUse[slot] = false
	e.ctrlMu.Unlock()
}

func (e *Engine) programKey(slot uint16, alg uint8, valid bool, key []byte) error {
	var kbuf [32]byte
	copy(kbuf[:], key)
	for i := 0; i < 8; i++ {
		w := binary.BigEndian.Uint32(kbuf[i*4 : i*4+4])
		if _, err := e.ctrlXfer(CtrlOpWrite, RegKeyBuf0+uint16(i*4), w); err != nil {
			return err
		}
	}
	var meta uint32 = 0x80000000 | (uint32(alg) << 9) | uint32(slot&0x1ff)
	if valid {
		meta |= 1 << 12
	}
	_, err := e.ctrlXfer(CtrlOpWrite, RegKeyMeta, meta)
	return err
}

var errWatchdog = errors.New("fpgacrypto: fpga watchdog timeout")

func (e *Engine) submit(j Job) (Job, error) {
	if e.closed.Load() {
		return Job{}, errWatchdog
	}
	op := &pendingOp{job: j, done: make(chan opResult, 1)}
	select {
	case e.reqCh <- op:
	case <-e.closeCh:
		return Job{}, errWatchdog
	}
	timer := time.NewTimer(e.cfg.OpTimeout)
	defer timer.Stop()
	select {
	case res := <-op.done:
		return res.job, res.err
	case <-timer.C:
		e.fallbackTimeout.Add(1)
		return Job{}, errWatchdog
	case <-e.closeCh:
		return Job{}, errWatchdog
	}
}

func (e *Engine) txLoop() {
	defer e.wg.Done()
	for {
		var first *pendingOp
		select {
		case first = <-e.reqCh:
		case <-e.closeCh:
			return
		}
		batch := []*pendingOp{first}
		bytesUsed := EthHdrLen + BatchHdrLen + first.job.WireSize()
		timer := time.NewTimer(e.cfg.FlushDelay)
	coalesce:
		for len(batch) < e.cfg.MaxBatchJobs {
			select {
			case next := <-e.reqCh:
				sz := next.job.WireSize()
				if bytesUsed+sz > MaxFrameLen {
					// Flush current batch first, then start next with 'next'
					e.dispatchBatch(batch)
					batch = []*pendingOp{next}
					bytesUsed = EthHdrLen + BatchHdrLen + sz
					continue
				}
				batch = append(batch, next)
				bytesUsed += sz
			case <-timer.C:
				break coalesce
			case <-e.closeCh:
				timer.Stop()
				return
			}
		}
		timer.Stop()
		e.dispatchBatch(batch)
	}
}

func (e *Engine) dispatchBatch(batch []*pendingOp) {
	// Acquire 1 of the 4 FPGA RX ring slots (released on RX or timeout sweep)
	select {
	case e.ringSem <- struct{}{}:
	case <-time.After(e.cfg.OpTimeout):
		for _, op := range batch {
			op.done <- opResult{err: errWatchdog}
		}
		return
	case <-e.closeCh:
		return
	}
	bid := uint16(e.nextBatch.Add(1))
	jobs := make([]Job, len(batch))
	e.inflightMu.Lock()
	for i, op := range batch {
		ctx := e.nextCtx.Add(1)
		op.job.Ctx = ctx
		jobs[i] = op.job
		e.inflight[ctx] = op
	}
	e.inflightMu.Unlock()

	frame, err := EncodeBatchFrame(e.cfg.FPGAMAC, e.tr.HostMAC(), bid, 0, 0, jobs)
	if err != nil {
		e.inflightMu.Lock()
		for _, op := range batch {
			delete(e.inflight, op.job.Ctx)
			op.done <- opResult{err: err}
		}
		e.inflightMu.Unlock()
		<-e.ringSem
		return
	}
	if _, err := e.tr.SendBatch([][]byte{frame}); err != nil {
		e.inflightMu.Lock()
		for _, op := range batch {
			delete(e.inflight, op.job.Ctx)
			op.done <- opResult{err: err}
		}
		e.inflightMu.Unlock()
		<-e.ringSem
		return
	}
	e.batchesSent.Add(1)
	// Safety release if FPGA silently drops frame so ringSem never deadlocks
	time.AfterFunc(e.cfg.OpTimeout, func() {
		e.inflightMu.Lock()
		leaked := false
		for _, op := range batch {
			if _, ok := e.inflight[op.job.Ctx]; ok {
				delete(e.inflight, op.job.Ctx)
				leaked = true
			}
		}
		e.inflightMu.Unlock()
		if leaked {
			select {
			case <-e.ringSem:
			default:
			}
		}
	})
}

func (e *Engine) rxLoop() {
	defer e.wg.Done()
	bufs := make([][]byte, DefaultMaxRing)
	for i := range bufs {
		bufs[i] = make([]byte, 2048)
	}
	for {
		select {
		case <-e.closeCh:
			return
		default:
		}
		lens, err := e.tr.RecvBatch(bufs, 2)
		if err != nil || len(lens) == 0 {
			continue
		}
		for i, n := range lens {
			if n < 24 {
				continue
			}
			if binary.BigEndian.Uint16(bufs[i][12:14]) == EtherTypeCtrl {
				cp := append([]byte(nil), bufs[i][:n]...)
				select {
				case e.ctrlCh <- cp:
				default:
				}
				continue
			}
			if n < MinFrameLen {
				continue
			}
			dec, derr := DecodeBatchFrame(bufs[i][:n])
			if derr != nil || (dec.Flags&FlagResponse) == 0 {
				continue
			}
			matched := false
			e.inflightMu.Lock()
			for _, j := range dec.Jobs {
				op, ok := e.inflight[j.Ctx]
				if !ok {
					continue
				}
				delete(e.inflight, j.Ctx)
				matched = true
				switch j.Status {
				case StatusOK:
					e.offloadOps.Add(1)
					op.done <- opResult{job: j}
				case StatusAuthFail:
					e.authFailures.Add(1)
					op.done <- opResult{job: j, err: ErrAuthFailed}
				default:
					op.done <- opResult{job: j, err: ErrBadParam}
				}
			}
			e.inflightMu.Unlock()
			if matched {
				select {
				case <-e.ringSem:
				default:
				}
			}
		}
	}
}

// Close shuts down the coalescer/RX loops and closes the transport.
func (e *Engine) Close() error {
	if e.closed.Swap(true) {
		return nil
	}
	close(e.closeCh)
	e.wg.Wait()
	return e.tr.Close()
}
