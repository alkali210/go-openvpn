// SPDX-License-Identifier: AGPL-3.0-or-later

package session

import (
	"context"
	"errors"
	"log/slog"
	"testing"
	"time"

	"github.com/n0madic/go-openvpn/internal/transport"
	"github.com/n0madic/go-openvpn/internal/workers"
)

func TestScheduledRekeyRemainsDueAfterCollision(t *testing.T) {
	t.Parallel()
	log := slog.New(slog.DiscardHandler)
	mgr := workers.NewManager(t.Context(), log)
	// A scheduled attempt that reaches the exchange will fail promptly
	// when it tries to start the new layer's workers.
	mgr.Shutdown()
	s := &Session{
		cfg:     Config{Reneg: time.Hour},
		workers: mgr,
		log:     log,
		layers:  newLayerTable(),
		slots:   newSlotTable(),
	}
	m := newRekeyManager(s, 0)
	m.keyInstalledAt = time.Now().Add(-s.cfg.Reneg - time.Second)
	due := m.keyInstalledAt.Add(s.cfg.Reneg)
	if err := m.performSoftReset(t.Context(), due.Add(-time.Nanosecond)); err != nil {
		t.Fatalf("attempted rekey before the interval elapsed: %v", err)
	}
	m.inProgress = true
	if err := m.performSoftReset(t.Context(), due); !errors.Is(err, ErrRekeyInProgress) {
		t.Fatalf("rekey during a concurrent exchange returned %v", err)
	}
	// The concurrent exchange ended without an install. The watchdog is
	// still due on the next tick, and a failed retry leaves it due too.
	m.inProgress = false
	for i := 1; i <= 2; i++ {
		if err := m.performSoftReset(t.Context(), due.Add(time.Duration(i)*time.Second)); !errors.Is(err, ErrClosed) {
			t.Fatalf("tick %d did not retry the overdue key: %v", i, err)
		}
	}
}

func TestSoftResetRetiresLayerAfterWorkersShutdown(t *testing.T) {
	t.Parallel()
	log := slog.New(slog.DiscardHandler)
	client, server := transport.MemoryPair()
	defer func() { _ = client.Close(); _ = server.Close() }()
	mgr := workers.NewManager(context.Background(), log)
	mgr.Shutdown()
	s := &Session{
		workers:   mgr,
		log:       log,
		transport: client,
		layers:    newLayerTable(),
		slots:     newSlotTable(),
	}
	// Model shutdown winning after PerformSoftReset's initial closed check.
	err := newRekeyManager(s, 0).PerformSoftReset(t.Context())
	if !errors.Is(err, ErrClosed) {
		t.Errorf("soft reset returned %v, want %v", err, ErrClosed)
	}
	if layer := s.layers.Get(nextKeyID(s.slots.ActiveKID())); layer != nil {
		t.Error("soft reset left a layer installed without workers")
	}
}
