package august

import "testing"

func TestNormalizeStatuses(t *testing.T) {
	if got := normalizeLockStatus("kAugLockState_Locked"); got != "locked" {
		t.Fatalf("expected locked, got %q", got)
	}
	if got := normalizeLockStatus("kAugLockState_Unlocked"); got != "unlocked" {
		t.Fatalf("expected unlocked, got %q", got)
	}
	if got := normalizeDoorState("kAugLockDoorState_Closed"); got != "closed" {
		t.Fatalf("expected closed, got %q", got)
	}
	if got := normalizeDoorState("kAugDoorState_Open"); got != "open" {
		t.Fatalf("expected open, got %q", got)
	}
}

func TestMatchLocksSafety(t *testing.T) {
	locks := []LockInfo{
		{ID: "1", Name: "Front Door", Slug: "front-door"},
		{ID: "2", Name: "Back Door", Slug: "back-door"},
	}
	if m := matchLocks(locks, ""); len(m) != 0 {
		t.Fatalf("empty query matched %+v", m)
	}
	if m := matchLocks(locks, "---"); len(m) != 0 {
		t.Fatalf("punctuation query matched %+v", m)
	}
	if m := matchLocks(locks, "door"); len(m) != 2 {
		t.Fatalf("expected 2 locks for ambiguous query 'door', got %d", len(m))
	}
	if m := matchLocks(locks, "front-door"); len(m) != 1 || m[0].ID != "1" {
		t.Fatalf("exact slug failed: %+v", m)
	}
}
