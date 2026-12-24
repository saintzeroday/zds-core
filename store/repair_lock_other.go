//go:build !linux

package store

import (
	"context"
	"fmt"
)

func (db *DB) LockRepairRun(context.Context, int64, string) (func(), error) {
	return nil, fmt.Errorf("repair execution currently requires linux process locking and isolation")
}
