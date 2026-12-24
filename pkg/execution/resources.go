package execution

import (
	"errors"
	"fmt"
	"sync"
)

// ErrCapacity is backpressure, not policy authorization. The caller's existing
// bounded queue may retry after a reservation is released; this pool owns no queue.
var ErrCapacity = errors.New("execution capacity unavailable")

// Capacity is an operator-provided reservation ceiling for one execution host.
// Memory and workspace are MiB; CPUs are logical CPU reservations, not utilization.
// It must leave headroom for the OS and services. It is not an OS measurement.
type Capacity struct {
	CPUs         int `json:"cpus"`
	MemoryMiB    int `json:"memory_mib"`
	WorkspaceMiB int `json:"workspace_mib"`
	Tasks        int `json:"tasks"`
}

// ResourcePool is shared by managers on the same trusted execution host. It
// reserves aggregate resources atomically, without polling or waiting goroutines.
// It complements backend/cgroup enforcement; it does not replace it or coordinate
// independent processes/hosts. Remote admission requires authenticated host wiring.
type ResourcePool struct {
	mu        sync.Mutex
	max, used Capacity
}

func NewResourcePool(max Capacity) (*ResourcePool, error) {
	if max.CPUs < 1 || max.CPUs > 65536 || max.MemoryMiB < 64 || max.MemoryMiB > 1<<30 ||
		max.WorkspaceMiB < 1 || max.WorkspaceMiB > 1<<30 || max.Tasks < 1 || max.Tasks > 4096 {
		return nil, fmt.Errorf("invalid execution capacity")
	}
	return &ResourcePool{max: max}, nil
}

func (p *ResourcePool) Available() Capacity {
	p.mu.Lock()
	defer p.mu.Unlock()
	return Capacity{CPUs: p.max.CPUs - p.used.CPUs, MemoryMiB: p.max.MemoryMiB - p.used.MemoryMiB,
		WorkspaceMiB: p.max.WorkspaceMiB - p.used.WorkspaceMiB, Tasks: p.max.Tasks - p.used.Tasks}
}

func (p *ResourcePool) reserve(l Limits) (func(), error) {
	if err := validateLimits(l); err != nil {
		return nil, err
	}
	p.mu.Lock()
	if l.CPUs > p.max.CPUs-p.used.CPUs || l.MemoryMiB > p.max.MemoryMiB-p.used.MemoryMiB ||
		l.WorkspaceMiB > p.max.WorkspaceMiB-p.used.WorkspaceMiB || p.used.Tasks >= p.max.Tasks {
		p.mu.Unlock()
		return nil, ErrCapacity
	}
	p.used.CPUs += l.CPUs
	p.used.MemoryMiB += l.MemoryMiB
	p.used.WorkspaceMiB += l.WorkspaceMiB
	p.used.Tasks++
	p.mu.Unlock()
	var once sync.Once
	return func() {
		once.Do(func() {
			p.mu.Lock()
			defer p.mu.Unlock()
			p.used.CPUs -= l.CPUs
			p.used.MemoryMiB -= l.MemoryMiB
			p.used.WorkspaceMiB -= l.WorkspaceMiB
			p.used.Tasks--
		})
	}, nil
}
