package engine

import (
	"context"

	"github.com/qunerve/qunerve/internal/ports"
)

// Event is a delivered pub/sub message.
type Event struct {
	ID       string
	Topic    string
	Payload  []byte
	Metadata map[string]string
}

// Publish writes an event to the durable stream and returns its message ID.
func (e *engineImpl) Publish(ctx context.Context, topic string, payload []byte, metadata map[string]string) (string, error) {
	if err := validTopic(topic); err != nil {
		return "", err
	}
	msg := &ports.BrokerMessage{Payload: payload, Metadata: metadata}
	if err := e.broker.Publish(ctx, topic, msg); err != nil {
		return "", err
	}
	return msg.ID, nil
}

// Subscribe streams events for a topic to deliver. Returning a non-nil error
// from deliver leaves the message unacknowledged for redelivery —
// at-least-once, handlers must be idempotent.
func (e *engineImpl) Subscribe(ctx context.Context, topic, consumerGroup string, deliver func(Event) error) (ports.Subscription, error) {
	if err := validTopic(topic); err != nil {
		return nil, err
	}
	return e.broker.Subscribe(ctx, topic, consumerGroup, func(m *ports.BrokerMessage) error {
		return deliver(Event{
			ID:       m.ID,
			Topic:    m.Topic,
			Payload:  m.Payload,
			Metadata: m.Metadata,
		})
	})
}
