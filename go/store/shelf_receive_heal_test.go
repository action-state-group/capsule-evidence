// SPDX-License-Identifier: Apache-2.0

package store

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// healingProfile is the test profile that names the held row a record given
// again heals, as heals decides.
type healingProfile struct {
	*testReceiveProfile
	heals func(ctx context.Context, r ReceivedRecord, record []byte) (*HeldRecord, error)
}

func (p *healingProfile) Heals(ctx context.Context, r ReceivedRecord, record []byte) (*HeldRecord, error) {
	return p.heals(ctx, r, record)
}

// newHealingFixture is a shelf whose profile names the row held under name,
// where that row is no longer as given; "" names none.
func newHealingFixture(t *testing.T) (*receiveFixture, *Shelf, *string) {
	t.Helper()
	f := &receiveFixture{shelfFixture: newShelfFixture(t), profile: newTestReceiveProfile("alice")}
	var s *Shelf
	var name string
	p := &healingProfile{testReceiveProfile: f.profile}
	p.heals = func(ctx context.Context, _ ReceivedRecord, _ []byte) (*HeldRecord, error) {
		if name == "" {
			return nil, nil
		}
		held, err := s.ReceivedRecordOf(ctx, name)
		return &held, err
	}
	f.cfg.Receive = ReceiveConfig{Profile: p}
	s = f.open(t)
	return f, s, &name
}

func rowOf(t *testing.T, s *Shelf, digest string) (id int64, at string) {
	t.Helper()
	require.NoError(t, s.db.QueryRow(`SELECT rowid, received_at FROM shelf_received WHERE digest = ?`, digest).Scan(&id, &at))
	return id, at
}

func TestReceiveHealsARecordFromItsOriginal(t *testing.T) {
	testHealing(t, map[string]healingDamage{
		"its bytes": {`record = x'00'`, dg("b")},
		"its id":    {`digest = '` + dg("x") + `'`, dg("x")},
	})
}

// healingDamage is what was set on the held record b, and the id it then has.
type healingDamage struct{ set, digest string }

// testHealing damages the record b in the middle of a chain as each case says,
// and has it put back from its original.
func testHealing(t *testing.T, cases map[string]healingDamage) {
	t.Helper()
	ctx := context.Background()
	one := chainRecord(t, "alice", "log", "deal-1", 1, "a", "")
	two := chainRecord(t, "alice", "log", "deal-1", 2, "b", "a")
	three := chainRecord(t, "alice", "log", "deal-1", 3, "c", "b")
	for name, damage := range cases {
		t.Run(name, func(t *testing.T) {
			_, s, held := newHealingFixture(t)
			for _, r := range [][]byte{one, two, three} {
				mustReceive(t, s, r, nil)
			}
			id, at := rowOf(t, s, dg("b"))
			_, err := s.db.Exec(`UPDATE shelf_received SET ` + damage.set + ` WHERE rowid = ` + fmt.Sprint(id))
			require.NoError(t, err)
			*held = damage.digest
			got := mustReceive(t, s, two, nil)
			assert.Equal(t, &RecordOutcome{Digest: dg("b"), DealID: "deal-1", Replaced: true, Counted: true}, got.Record)
			h, err := s.ReceivedRecordOf(ctx, dg("b"))
			require.NoError(t, err)
			assert.Equal(t, ReceivedRecord{Digest: dg("b"), SenderKey: "alice", LogID: "log", Position: 2, Prev: dg("a"), DealID: "deal-1"}, h.ReceivedRecord)
			assert.Equal(t, two, h.Record)
			newID, newAt := rowOf(t, s, dg("b"))
			assert.Equal(t, id, newID)
			assert.Equal(t, at, newAt, "the time it was first received stays")
			assert.Equal(t, 3, receivedCount(t, s))
			assert.EqualValues(t, 3, prefixOf(t, s, "alice", "log").Size)
			evidence, err := s.Evidence(ctx)
			require.NoError(t, err)
			assert.Empty(t, evidence)
			// Whole again, it is a duplicate, whatever the profile names.
			*held = dg("b")
			assert.True(t, mustReceive(t, s, two, nil).Record.Duplicate)
		})
	}
}

// What the profile doesn't name is handled as without Heals.
func TestReceiveHealsNothingTheProfileDoesNotName(t *testing.T) {
	ctx := context.Background()
	_, s, _ := newHealingFixture(t)
	one := chainRecord(t, "alice", "log", "deal-1", 1, "a", "")
	mustReceive(t, s, one, nil)
	assert.True(t, mustReceive(t, s, one, nil).Record.Duplicate)
	_, err := s.db.Exec(`UPDATE shelf_received SET record = x'00'`)
	require.NoError(t, err)
	_, err = s.Receive(ctx, one, nil)
	assert.ErrorIs(t, err, ErrInvalid)
}

// A row that isn't exactly the one judged, or isn't alone, is left as it is.
func TestReceiveHealsOnlyTheRowThatWasJudged(t *testing.T) {
	ctx := context.Background()
	one := chainRecord(t, "alice", "log", "deal-1", 1, "a", "")
	two := chainRecord(t, "alice", "log", "deal-1", 2, "b", "a")
	setup := func(t *testing.T) (*Shelf, *healingProfile) {
		f, s, _ := newHealingFixture(t)
		mustReceive(t, s, one, nil)
		mustReceive(t, s, two, nil)
		return s, f.cfg.Receive.Profile.(*healingProfile)
	}
	exec := func(t *testing.T, s *Shelf, q string, args ...any) {
		t.Helper()
		_, err := s.db.Exec(q, args...)
		require.NoError(t, err)
	}
	for name, c := range map[string]func(t *testing.T, s *Shelf) *HeldRecord{
		"changed again after it was judged": func(t *testing.T, s *Shelf) *HeldRecord {
			h, err := s.ReceivedRecordOf(ctx, dg("b"))
			require.NoError(t, err)
			exec(t, s, `UPDATE shelf_received SET record = x'01' WHERE digest = ?`, dg("b"))
			return &h
		},
		"another row holds its bytes": func(t *testing.T, s *Shelf) *HeldRecord {
			h, err := s.ReceivedRecordOf(ctx, dg("b"))
			require.NoError(t, err)
			exec(t, s, `UPDATE shelf_received SET record = ? WHERE digest = ?`, two, dg("a"))
			return &h
		},
		"its time changed after it was judged": func(t *testing.T, s *Shelf) *HeldRecord {
			h, err := s.ReceivedRecordOf(ctx, dg("b"))
			require.NoError(t, err)
			h.ReceivedAt = h.ReceivedAt.Add(-time.Hour)
			return &h
		},
		"another row than the record's": func(t *testing.T, s *Shelf) *HeldRecord {
			h, err := s.ReceivedRecordOf(ctx, dg("a"))
			require.NoError(t, err)
			return &h
		},
	} {
		t.Run(name, func(t *testing.T) {
			s, p := setup(t)
			exec(t, s, `UPDATE shelf_received SET record = x'00' WHERE digest = ?`, dg("b"))
			p.heals = func(context.Context, ReceivedRecord, []byte) (*HeldRecord, error) { return c(t, s), nil }
			before := receivedCount(t, s)
			got, err := s.Receive(ctx, two, nil)
			assert.ErrorIs(t, err, ErrRefused)
			assert.False(t, got.Record.Replaced)
			assert.Equal(t, before, receivedCount(t, s))
		})
	}
	t.Run("the profile refuses", func(t *testing.T) {
		s, p := setup(t)
		p.heals = func(context.Context, ReceivedRecord, []byte) (*HeldRecord, error) {
			return nil, fmt.Errorf("%w: two records qualify", ErrRefused)
		}
		got, err := s.Receive(ctx, two, nil)
		assert.ErrorIs(t, err, ErrRefused)
		assert.ErrorIs(t, got.Record.Refused, ErrRefused)
	})
	t.Run("the profile fails", func(t *testing.T) {
		s, p := setup(t)
		failed := errors.New("no disk")
		p.heals = func(context.Context, ReceivedRecord, []byte) (*HeldRecord, error) { return nil, failed }
		got, err := s.Receive(ctx, two, nil)
		assert.ErrorIs(t, err, failed)
		assert.Nil(t, got.Record)
	})
}

// The mark of an answered offer stays.
func TestReceiveHealsAnAnsweredOfferAsAnswered(t *testing.T) {
	ctx := context.Background()
	_, s, held := newHealingFixture(t)
	o := offer(t, "carol", "o", 0)
	mustReceive(t, s, o, nil)
	_, err := s.db.Exec(`UPDATE shelf_received SET offer = 0, record = x'00'`)
	require.NoError(t, err)
	var digest string
	require.NoError(t, s.db.QueryRow(`SELECT digest FROM shelf_received`).Scan(&digest))
	*held = digest
	assert.True(t, mustReceive(t, s, o, nil).Record.Replaced)
	h, err := s.ReceivedRecordOf(ctx, digest)
	require.NoError(t, err)
	assert.False(t, h.Offer)
}
