package scanners

import (
	"context"

	"github.com/marcus/gosentinel/internal/models"
)

type Scanner interface {
	Name() string
	IsActive() bool
	Scan(ctx context.Context, target models.Target) ([]models.Finding, error)
}
