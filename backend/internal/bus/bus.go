// Package bus moves raw events from the API to the processor without losing
// them when a service restarts.
package bus

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"sync"
	"time"

	"github.com/nats-io/nats.go"

	"github.com/Emperor07-cyber/alertmind/backend/internal/domain"
)

// ErrBusy means the local queue is full.
var ErrBusy = errors.New("event queue is full")

// Bus is the event transport contract.
type Bus interface {
	Publish(ctx context.Context, ev domain.Event) error
	Consume(ctx context.Context, fn func(domain.Event) error) error
	Name() string
	Close() error
}

const (
	streamName    = "ALERTMIND_EVENTS"
	subject       = "alertmind.events.raw"
	consumerGroup = "processor"
)

// NATS publishes to a JetStream stream. Messages stay on disk until the
// processor acknowledges them, so a restart does not drop events.
type NATS struct {
	conn *nats.Conn
	js   nats.JetStreamContext
}

// ConnectNATS dials NATS and prepares the stream and durable consumer.
func ConnectNATS(url string) (*NATS, error) {
	conn, err := nats.Connect(url,
		nats.Name("alertmind-ingest"),
		nats.MaxReconnects(-1),
		nats.ReconnectWait(2*time.Second),
		nats.Timeout(10*time.Second),
	)
	if err != nil {
		return nil, err
	}
	js, err := conn.JetStream(nats.PublishAsyncMaxPending(256))
	if err != nil {
		conn.Close()
		return nil, err
	}
	if _, err := js.StreamInfo(streamName); err != nil {
		if _, err := js.AddStream(&nats.StreamConfig{
			Name:      streamName,
			Subjects:  []string{subject},
			Storage:   nats.FileStorage,
			Retention: nats.LimitsPolicy,
			MaxAge:    24 * time.Hour,
			MaxMsgs:   5_000_000,
		}); err != nil {
			conn.Close()
			return nil, fmt.Errorf("create stream: %w", err)
		}
	}
	if _, err := js.ConsumerInfo(streamName, consumerGroup); err != nil {
		if _, err := js.AddConsumer(streamName, &nats.ConsumerConfig{
			Durable:       consumerGroup,
			AckPolicy:     nats.AckExplicitPolicy,
			AckWait:       30 * time.Second,
			MaxAckPending: 4000,
			MaxDeliver:    -1,
		}); err != nil {
			conn.Close()
			return nil, fmt.Errorf("create consumer: %w", err)
		}
	}
	return &NATS{conn: conn, js: js}, nil
}

func (b *NATS) Name() string { return "nats-jetstream" }

func (b *NATS) Publish(_ context.Context, ev domain.Event) error {
	data, err := json.Marshal(ev)
	if err != nil {
		return err
	}
	// The event id is the deduplication key: a retried publish cannot create a
	// second copy inside the dedupe window.
	_, err = b.js.Publish(subject, data, nats.MsgId(ev.ID), nats.AckWait(5*time.Second))
	return err
}

func (b *NATS) Consume(ctx context.Context, fn func(domain.Event) error) error {
	sub, err := b.js.PullSubscribe(subject, consumerGroup, nats.BindStream(streamName))
	if err != nil {
		return fmt.Errorf("pull subscribe: %w", err)
	}
	for {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		// Only one wait mechanism is allowed: MaxWait. The loop checks ctx on
		// every round, so shutdown still happens within two seconds.
		msgs, err := sub.Fetch(64, nats.MaxWait(2*time.Second))
		if err != nil {
			if errors.Is(err, nats.ErrTimeout) || errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) {
				continue
			}
			// A repeated fetch failure is a real outage, not an empty queue.
			slog.Warn("nats fetch failed", "subject", subject, "error", err)
			time.Sleep(time.Second)
			continue
		}
		for _, msg := range msgs {
			var ev domain.Event
			if err := json.Unmarshal(msg.Data, &ev); err != nil {
				_ = msg.Term() // poison message: drop it, never block the stream
				continue
			}
			if err := fn(ev); err != nil {
				// Leave the message unacknowledged so it is redelivered.
				slog.Warn("event processing failed, message will be redelivered", "event", ev.ID, "error", err)
				_ = msg.Nak()
				continue
			}
			_ = msg.Ack()
		}
	}
}

func (b *NATS) Close() error {
	b.conn.Drain()
	b.conn.Close()
	return nil
}

// Local is an in-process queue. It is used for local runs without NATS.
type Local struct {
	mu sync.Mutex
	ch chan domain.Event
}

// NewLocal creates a queue with the given capacity.
func NewLocal(capacity int) *Local {
	if capacity <= 0 {
		capacity = 20000
	}
	return &Local{ch: make(chan domain.Event, capacity)}
}

func (b *Local) Name() string { return "in-process" }

func (b *Local) Publish(ctx context.Context, ev domain.Event) error {
	select {
	case b.ch <- ev:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	default:
		return ErrBusy
	}
}

func (b *Local) Consume(ctx context.Context, fn func(domain.Event) error) error {
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case ev := <-b.ch:
			_ = fn(ev)
		}
	}
}

func (b *Local) Close() error {
	b.mu.Lock()
	defer b.mu.Unlock()
	return nil
}
