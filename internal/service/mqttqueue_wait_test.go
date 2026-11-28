package service

import (
	"context"
	"errors"
	"log/slog"
	"strings"
	"testing"
	"time"
)

func TestMqttQueue_WaitConnected(t *testing.T) {
	tests := []struct {
		name         string
		connectAfter time.Duration // 0 = before waiting, <0 = never
		timeout      time.Duration
		wantErr      bool
	}{
		{name: "already connected", connectAfter: 0, timeout: 200 * time.Millisecond},
		{name: "connects while waiting", connectAfter: 80 * time.Millisecond, timeout: 2 * time.Second},
		{name: "never connects", connectAfter: -1, timeout: 120 * time.Millisecond, wantErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			q := &MqttQueue{
				BaseWorker:         NewBaseWorker("mqttqueue"),
				clientFactory:      func(context.Context) (mqttClient, error) { return &fakeMQTTClient{}, nil },
				queryInterval:      time.Hour,
				pollInterval:       5 * time.Millisecond,
				currentPrinterStat: -1,
				log:                slog.Default(),
			}
			q.BindHooks(q)
			defer q.WorkerStop()

			switch {
			case tt.connectAfter == 0:
				if err := q.WorkerStart(); err != nil {
					t.Fatalf("WorkerStart: %v", err)
				}
			case tt.connectAfter > 0:
				// Like Borrow: the worker connects in the background.
				go func() {
					time.Sleep(tt.connectAfter)
					_ = q.WorkerStart()
				}()
			}

			ctx, cancel := context.WithTimeout(context.Background(), tt.timeout)
			defer cancel()
			err := q.WaitConnected(ctx)

			if !tt.wantErr {
				if err != nil {
					t.Fatalf("WaitConnected: %v", err)
				}
				return
			}
			if err == nil {
				t.Fatal("WaitConnected succeeded without a client")
			}
			if !errors.Is(err, context.DeadlineExceeded) || !strings.Contains(err.Error(), "not connected") {
				t.Fatalf("err = %v, want a 'not connected' error wrapping context.DeadlineExceeded", err)
			}
		})
	}
}
