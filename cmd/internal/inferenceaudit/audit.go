// Package inferenceaudit connects CLI inference to Core's existing audit store.
package inferenceaudit

import (
	"context"
	"fmt"

	"github.com/saintzeroday/zds-core/pkg/modelrouter"
	"github.com/saintzeroday/zds-core/store"
)

// Open is opt-in: an omitted path preserves ephemeral CLI operation. An explicit
// path or tenant that cannot be opened fails before model dispatch.
func Open(ctx context.Context, path, tenant string) (context.Context, modelrouter.InferenceRecorder, func(), error) {
	if path == "" {
		return ctx, nil, func() {}, nil
	}
	db, err := store.Open(path)
	if err != nil {
		return ctx, nil, func() {}, fmt.Errorf("cannot open inference audit database")
	}
	recorder, err := db.InferenceRecorderForTenant(tenant)
	if err != nil {
		db.Close()
		return ctx, nil, func() {}, err
	}
	metadata := modelrouter.InferenceMetadataFromContext(ctx)
	metadata.TenantID = recorder.TenantID()
	return modelrouter.WithInferenceMetadata(ctx, metadata), recorder, func() { _ = db.Close() }, nil
}
