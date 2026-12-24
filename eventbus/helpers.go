package eventbus

import (
	"encoding/json"
	"time"
)

// NewEvent creates an Event with the payload marshaled to JSON.
func NewEvent(topic string, tenantID int64, source string, payload any) (Event, error) {
	data, err := json.Marshal(payload)
	if err != nil {
		return Event{}, err
	}
	return Event{
		Topic:     topic,
		TenantID:  tenantID,
		Timestamp: time.Now(),
		Source:    source,
		Payload:   data,
	}, nil
}

// MustNewEvent creates an Event or panics. Intended for tests only.
func MustNewEvent(topic string, tenantID int64, source string, payload any) Event {
	e, err := NewEvent(topic, tenantID, source, payload)
	if err != nil {
		panic(err)
	}
	return e
}
