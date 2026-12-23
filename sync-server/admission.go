package main

import (
	"fmt"
	"io"
	"net/http"
	"os"
	"time"
)

// Requests get a short deadline. Vault transfers instead get a budget from
// their size: requestTimeout to get going, then at least minTransferRate on
// average, and never longer than transferIdle without progress. A client
// that trickles bytes therefore holds a transfer slot for about
// requestTimeout, not until a size-based cap for the largest vault.
// Variables only so tests can shorten them.
var (
	requestTimeout  = 60 * time.Second
	transferIdle    = 60 * time.Second
	minTransferRate = int64(32 << 10) // Bytes per second.
)

// Admission limits. Transfer slots bound concurrent storage work across the
// server; a device (one credential) may hold only a few of them, and only a
// few event long-polls, so one misbehaving or stolen credential cannot
// starve the others. Excess requests are refused, never queued.
const (
	transferSlots   = 16
	deviceTransfers = 2
	deviceWaits     = 2
)

// transferDeadline bounds a transfer of size bytes that starts now.
func transferDeadline(size int64) time.Time {
	return time.Now().Add(requestTimeout + time.Duration(size)*time.Second/time.Duration(minTransferRate))
}

// rateReader enforces an upload's transfer budget on its request body: each
// read must finish within transferIdle and before the average rate since
// start drops below minTransferRate (after the requestTimeout grace). With
// the size declared up front, the whole body takes at most
// transferDeadline(size).
type rateReader struct {
	body  io.Reader
	rc    *http.ResponseController
	start time.Time
	read  int64
}

func (r *rateReader) Read(p []byte) (int, error) {
	now := time.Now()
	deadline := r.start.Add(requestTimeout + time.Duration(r.read)*time.Second/time.Duration(minTransferRate))
	if idle := now.Add(transferIdle); idle.Before(deadline) {
		deadline = idle
	}
	if !deadline.After(now) {
		return 0, fmt.Errorf("upload slower than %d bytes/s: %w", minTransferRate, os.ErrDeadlineExceeded)
	}
	// Errors mean the writer does not support deadlines (as in tests).
	_ = r.rc.SetReadDeadline(deadline)
	n, err := r.body.Read(p)
	r.read += int64(n)
	return n, err
}

// deviceUse counts what one device credential holds; entries exist only
// while nonzero.
type deviceUse struct{ transfers, waits int }

// admitDevice takes one of a device's transfer slots (or, with wait, one of
// its event long-polls). It returns nil, and the status to refuse with, when
// the device or the server is at its limit.
func (s *server) admitDevice(device string, wait bool) (release func(), status int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	use := s.devices[device]
	if use == nil {
		use = &deviceUse{}
	}
	if wait {
		if use.waits >= s.deviceWaits {
			return nil, http.StatusTooManyRequests
		}
		use.waits++
	} else {
		if use.transfers >= s.deviceTransfers {
			return nil, http.StatusTooManyRequests
		}
		select {
		case s.slots <- struct{}{}:
		default:
			return nil, http.StatusServiceUnavailable
		}
		use.transfers++
	}
	s.devices[device] = use
	released := false
	return func() {
		s.mu.Lock()
		defer s.mu.Unlock()
		if released {
			return
		}
		released = true
		if wait {
			use.waits--
		} else {
			use.transfers--
			<-s.slots
		}
		if use.waits == 0 && use.transfers == 0 {
			delete(s.devices, device)
		}
	}, 0
}

// refuse answers a request admitDevice turned away.
func refuse(w http.ResponseWriter, status int) {
	if status == http.StatusTooManyRequests {
		w.Header().Set("Retry-After", "5")
		http.Error(w, "too many concurrent requests for this device", status)
		return
	}
	http.Error(w, "busy", status)
}
