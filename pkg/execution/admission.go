package execution

import "context"

// ResourceAdmission is a trusted host authority. Reserve must atomically charge
// every requested resource and return a held owner handle before backend work.
// Implementations must bound waiting and must not expire running reservations.
type ResourceAdmission interface {
	Reserve(context.Context, TaskSpec) (ResourceReservation, error)
}

// ResourceReservation survives controller death in durable implementations.
// BindEnvironment must commit the exact identity before Create can be called.
// ConfirmEnvironment records an exact successful Create before any Start.
// Release is permitted only before Create or after verified destruction. Close
// drops the owner handle without freeing a retained durable reservation.
type ResourceReservation interface {
	BindEnvironment(context.Context, ExecutionEnvironment) error
	ConfirmEnvironment(context.Context) error
	Release(context.Context) error
	Close() error
}

// FencedEnvironmentBackend is required for durable admission. Success must
// destroy the exact environment and prevent every already-issued runtime control
// from creating/starting resource-bearing work later. Ordinary Destroy or one
// absence observation does not establish this guarantee. Implement only after
// runtime qualification; unsupported or uncertain cleanup must return an error.
type FencedEnvironmentBackend interface {
	DestroyFenced(context.Context, ExecutionEnvironment) error
}
