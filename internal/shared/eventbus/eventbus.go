// Package eventbus provides an in-process event bus for publishing and subscribing to domain events.
package eventbus

import "sync"

// Event is the interface that all domain events must implement.
type Event interface {
	EventName() string
}

// Handler is a function that handles a domain event.
type Handler func(event Event)

// EventBus is a simple in-process publish/subscribe event bus.
// It is safe for concurrent use.
type EventBus struct {
	mu       sync.RWMutex
	handlers map[string][]Handler
}

// New creates a new EventBus instance.
func New() *EventBus {
	return &EventBus{
		handlers: make(map[string][]Handler),
	}
}

// Subscribe registers a handler for a specific event name.
func (b *EventBus) Subscribe(eventName string, handler Handler) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.handlers[eventName] = append(b.handlers[eventName], handler)
}

// Publish dispatches an event to all registered handlers for that event name.
// Handlers are called synchronously in the order they were registered.
func (b *EventBus) Publish(event Event) {
	b.mu.RLock()
	handlers := make([]Handler, len(b.handlers[event.EventName()]))
	copy(handlers, b.handlers[event.EventName()])
	b.mu.RUnlock()

	for _, h := range handlers {
		h(event)
	}
}

// PublishAsync dispatches an event to all registered handlers asynchronously.
// Each handler is invoked in its own goroutine.
func (b *EventBus) PublishAsync(event Event) {
	b.mu.RLock()
	handlers := make([]Handler, len(b.handlers[event.EventName()]))
	copy(handlers, b.handlers[event.EventName()])
	b.mu.RUnlock()

	for _, h := range handlers {
		go h(event)
	}
}

// Reset removes all registered handlers. Useful for testing.
func (b *EventBus) Reset() {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.handlers = make(map[string][]Handler)
}
