package compliance

import (
	"context"
	"errors"
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

// cutTx answers the settings' query with none and every other query with rows that give one row and then fail.
type cutTx struct {
	pgx.Tx  // nil: a method not stubbed here panics
	queries int
}

type noRow struct{}

func (noRow) Scan(...any) error { return pgx.ErrNoRows }

func (t *cutTx) QueryRow(context.Context, string, ...any) pgx.Row { return noRow{} }

func (t *cutTx) Query(context.Context, string, ...any) (pgx.Rows, error) {
	t.queries++
	return &cutRows{}, nil
}

var errCut = errors.New("connection reset")

// cutRows gives one row of two strings, then ends with errCut (as a read cut short does).
type cutRows struct {
	pgx.Rows
	given int
}

func (r *cutRows) Next() bool {
	r.given++
	return r.given == 1
}

func (r *cutRows) Scan(dest ...any) error {
	*dest[0].(*string), *dest[1].(*string) = "pc", "{A}"
	return nil
}

func (r *cutRows) Err() error                    { return errCut }
func (r *cutRows) Close()                        {}
func (r *cutRows) CommandTag() pgconn.CommandTag { return pgconn.CommandTag{} }

// The keys' read cut short is the report's error: not a report where the computers past it hold no key.
func TestOfKeysReadCut(t *testing.T) {
	tx := &cutTx{}
	if _, err := of(context.Background(), tx, "company", nil, now); !errors.Is(err, errCut) {
		t.Fatalf("of: %v, want the keys' read error", err)
	}
	if tx.queries != 1 {
		t.Errorf("%d queries: the report went on past the keys' failed read", tx.queries)
	}
}
