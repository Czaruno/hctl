package messana

import (
	"testing"
	"time"
)

func TestBuildMonthChunks(t *testing.T) {
	loc := time.FixedZone("PST", -8*3600)
	from := time.Date(2026, 11, 28, 10, 0, 0, 0, loc)
	to := time.Date(2026, 12, 31, 5, 30, 0, 0, loc)
	chunks := buildMonthChunks(from, to, []string{"RTU_RMS_015_OpTemp"}, []string{"2026-10", "2026-11", "2026-12"})
	if len(chunks) != 2 {
		t.Fatalf("expected 2 month chunks, got %d: %+v", len(chunks), chunks)
	}
	if chunks[0].DateFrom != "2026-11-28 10:00:00" || chunks[0].DateTo != "2026-11-30 23:59:59" {
		t.Fatalf("unexpected chunk 0: %+v", chunks[0])
	}
	if chunks[1].DateFrom != "2026-12-01 00:00:00" || chunks[1].DateTo != "2026-12-31 05:30:00" {
		t.Fatalf("unexpected chunk 1: %+v", chunks[1])
	}
}

func TestAnalyzeNativeZoneTimeWeighted(t *testing.T) {
	base := time.Date(2026, 12, 30, 0, 0, 0, 0, time.UTC).Unix()
	fromTS := base
	toTS := base + 4*3600 // 4 hours

	// 2h at 70° (calling), 2h at 74° (idle); setpoint steady at 72°.
	op := []timedVal{{ts: base - 600, val: 70}, {ts: base + 2*3600, val: 74}}
	sp := []timedVal{{ts: base - 600, val: 72}}
	hum := []timedVal{{ts: base - 600, val: 45}, {ts: base + 2*3600, val: 55}}
	th := []timedVal{{ts: base - 600, val: 2}, {ts: base + 2*3600, val: 0}}

	za := analyzeNativeZone(Zone{ID: 15, Slug: "living-room", Name: "Living Room"}, fromTS, toTS, op, sp, hum, nil, th, nil, true, 5)
	if za.MinTemp != 70 || za.MaxTemp != 74 || za.AvgTemp != 72 {
		t.Fatalf("unexpected temps: min=%.1f avg=%.1f max=%.1f", za.MinTemp, za.AvgTemp, za.MaxTemp)
	}
	if za.DutyPct != 50 || za.ActiveHours != 2 {
		t.Fatalf("unexpected duty: pct=%.1f hrs=%.2f", za.DutyPct, za.ActiveHours)
	}
	if za.AvgDelta != 0 || za.MaxOvershoot != 2 || za.MaxUndershoot != 2 {
		t.Fatalf("unexpected delta: avg=%.2f over=%.1f under=%.1f", za.AvgDelta, za.MaxOvershoot, za.MaxUndershoot)
	}
	if len(za.Points) != 5 {
		t.Fatalf("expected 5 grid points, got %d", len(za.Points))
	}
}
