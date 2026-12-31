package messana

import (
	"bytes"
	"context"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"
)

const sqliteTimeLayout = "2006-01-02 15:04:05"

// SeriesPoint is one aligned point along a zone's time series from Messana's native SQLite history.
type SeriesPoint struct {
	TS       int64    `json:"ts"`
	Temp     float64  `json:"t"`
	Setpoint float64  `json:"sp"`
	Humidity *float64 `json:"h,omitempty"`
	DewPoint *float64 `json:"dp,omitempty"`
	Active   bool     `json:"a,omitempty"`
	Buffer   *float64 `json:"buf,omitempty"`
}

// ZoneAnalysis summarizes time-weighted thermal performance for a zone over the queried window.
type ZoneAnalysis struct {
	ID            int           `json:"id"`
	Slug          string        `json:"slug"`
	Name          string        `json:"name"`
	Samples       int           `json:"samples"`
	CurTemp       float64       `json:"cur_temp"`
	CurSetpoint   float64       `json:"cur_setpoint"`
	MinTemp       float64       `json:"min_temp"`
	AvgTemp       float64       `json:"avg_temp"`
	MaxTemp       float64       `json:"max_temp"`
	AvgHumidity   *float64      `json:"avg_humidity,omitempty"`
	MinHumidity   *float64      `json:"min_humidity,omitempty"`
	MaxHumidity   *float64      `json:"max_humidity,omitempty"`
	DutyPct       float64       `json:"duty_pct"`
	ActiveHours   float64       `json:"active_hours"`
	AvgDelta      float64       `json:"avg_delta"` // time-weighted avg (temp - setpoint)
	MaxOvershoot  float64       `json:"max_overshoot"`
	MaxUndershoot float64       `json:"max_undershoot"`
	Points        []SeriesPoint `json:"points,omitempty"`
}

type HistoryResponse struct {
	Source      string         `json:"source"`
	Range       string         `json:"range"`
	From        int64          `json:"from"`
	To          int64          `json:"to"`
	Databases   []string       `json:"databases,omitempty"`
	SampleCount int            `json:"sample_count"`
	Series      []ZoneAnalysis `json:"series"`
	Summary     []ZoneAnalysis `json:"summary"`
}

type rawSQLitePoint struct {
	TS    string  `json:"ts"`
	Value float64 `json:"Value"`
}

type timedVal struct {
	ts  int64
	val float64
}

type sqliteMonthQuery struct {
	DateFrom   string   `json:"dateFrom"`
	DateTo     string   `json:"dateTo"`
	ListTables []string `json:"listTables"`
}

// ParseHistoryRange maps human range strings (6h, 24h, 7d, 30d, 90d) to duration and canonical label.
func ParseHistoryRange(raw string) (time.Duration, string) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "1h":
		return time.Hour, "1h"
	case "6h":
		return 6 * time.Hour, "6h"
	case "12h":
		return 12 * time.Hour, "12h"
	case "7d", "1w":
		return 7 * 24 * time.Hour, "7d"
	case "14d", "2w":
		return 14 * 24 * time.Hour, "14d"
	case "30d", "1m":
		return 30 * 24 * time.Hour, "30d"
	case "90d", "3m":
		return 90 * 24 * time.Hour, "90d"
	default:
		return 24 * time.Hour, "24h"
	}
}

func (c *Client) sqliteHTTP(ctx context.Context, method, path string, body []byte) ([]byte, error) {
	if err := c.ensureBearer(ctx); err != nil {
		return nil, err
	}
	client := &http.Client{
		Timeout:   25 * time.Second,
		Transport: c.http.Transport,
	}
	for attempt := 0; attempt < 2; attempt++ {
		tok := c.getToken()
		var rdr io.Reader
		if body != nil {
			rdr = bytes.NewReader(body)
		}
		req, err := http.NewRequestWithContext(ctx, method, c.baseURL+path, rdr)
		if err != nil {
			return nil, err
		}
		req.Header.Set("Authorization", "Bearer "+tok)
		if body != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		resp, err := client.Do(req)
		if err != nil {
			return nil, err
		}
		raw, rerr := io.ReadAll(io.LimitReader(resp.Body, 32<<20))
		resp.Body.Close()
		if rerr != nil {
			return nil, rerr
		}
		if (resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden) && attempt == 0 && c.cfg.APIKey == "" && c.cfg.Username != "" {
			if err := c.loginLocal(ctx, tok); err != nil {
				return nil, err
			}
			continue
		}
		if resp.StatusCode != http.StatusOK {
			return nil, fmt.Errorf("messana %s %s: http %d: %s", method, path, resp.StatusCode, strings.TrimSpace(string(raw)))
		}
		return raw, nil
	}
	return nil, fmt.Errorf("messana %s %s: unauthorized", method, path)
}

func (c *Client) listSQLiteDatabases(ctx context.Context) ([]string, error) {
	raw, err := c.sqliteHTTP(ctx, http.MethodGet, "/sqlite/alldatabases", nil)
	if err != nil {
		return nil, err
	}
	var dbs []string
	if err := json.Unmarshal(raw, &dbs); err != nil {
		return nil, err
	}
	return dbs, nil
}

// buildMonthChunks splits [from, to] into per-YYYY-MM sub-ranges matching Messana's monthly SQLite DBs.
func buildMonthChunks(from, to time.Time, tables []string, available []string) []sqliteMonthQuery {
	avail := map[string]bool{}
	for _, db := range available {
		avail[strings.TrimSpace(db)] = true
	}
	loc := from.Location()
	cur := time.Date(from.Year(), from.Month(), 1, 0, 0, 0, 0, loc)
	endMonth := time.Date(to.Year(), to.Month(), 1, 0, 0, 0, 0, loc)

	var chunks []sqliteMonthQuery
	for !cur.After(endMonth) {
		ym := cur.Format("2006-01")
		nextMonth := cur.AddDate(0, 1, 0)
		if len(avail) == 0 || avail[ym] {
			segStart := cur
			if from.After(segStart) {
				segStart = from
			}
			segEnd := nextMonth.Add(-time.Second)
			if to.Before(segEnd) {
				segEnd = to
			}
			if !segEnd.Before(segStart) {
				chunks = append(chunks, sqliteMonthQuery{
					DateFrom:   segStart.Format(sqliteTimeLayout),
					DateTo:     segEnd.Format(sqliteTimeLayout),
					ListTables: tables,
				})
			}
		}
		cur = nextMonth
	}
	return chunks
}

func (c *Client) fetchSQLiteTables(ctx context.Context, from, to time.Time, tables []string, available []string) (map[string][]timedVal, error) {
	if len(tables) == 0 {
		return map[string][]timedVal{}, nil
	}
	chunks := buildMonthChunks(from, to, tables, available)
	if len(chunks) == 0 {
		return map[string][]timedVal{}, nil
	}

	var path string
	var payload []byte
	var err error
	if len(chunks) == 1 {
		path = "/sqlite/single/"
		payload, err = json.Marshal(chunks[0])
	} else {
		path = "/sqlite/multi/"
		payload, err = json.Marshal(chunks)
	}
	if err != nil {
		return nil, err
	}

	raw, err := c.sqliteHTTP(ctx, http.MethodPost, path, payload)
	if err != nil {
		return nil, err
	}

	var resp []map[string][]rawSQLitePoint
	if err := json.Unmarshal(raw, &resp); err != nil {
		return nil, fmt.Errorf("decode messana sqlite response: %w", err)
	}

	loc := from.Location()
	merged := make(map[string][]timedVal, len(tables))
	for _, entry := range resp {
		for tbl, pts := range entry {
			for _, p := range pts {
				// Filter Messana sentinel NaN values (-32768 / -3276.8).
				if p.Value <= -30000 {
					continue
				}
				t, err := time.ParseInLocation(sqliteTimeLayout, p.TS, loc)
				if err != nil {
					continue
				}
				merged[tbl] = append(merged[tbl], timedVal{ts: t.Unix(), val: p.Value})
			}
		}
	}
	for tbl, pts := range merged {
		sort.Slice(pts, func(i, j int) bool { return pts[i].ts < pts[j].ts })
		merged[tbl] = pts
	}
	return merged, nil
}

// QueryHistory fetches native Messana mBox SQLite history for the requested zones (plus all-zone summary).
func QueryHistory(ctx context.Context, zoneQueries []string, rangeStr string, maxPoints int) (*HistoryResponse, error) {
	client, err := mustClient()
	if err != nil {
		return nil, err
	}
	return client.FetchHistory(ctx, zoneQueries, rangeStr, maxPoints)
}

func (c *Client) FetchHistory(ctx context.Context, zoneQueries []string, rangeStr string, maxPoints int) (*HistoryResponse, error) {
	dur, label := ParseHistoryRange(rangeStr)
	if maxPoints <= 0 {
		maxPoints = 220
	}

	// Load zone metadata from cache (or live status if cache is empty).
	var zones []Zone
	if cache, err := LoadCache(); err == nil && len(cache.Zones) > 0 {
		zones = cache.Zones
	} else {
		st, err := c.FetchStatus(ctx)
		if err != nil {
			return nil, err
		}
		zones = st.Zones
	}
	if len(zones) == 0 {
		return nil, fmt.Errorf("no Messana zones found")
	}

	bySlug := make(map[string]Zone, len(zones))
	for _, z := range zones {
		bySlug[z.Slug] = z
	}

	// Resolve requested primary/compare zones.
	var selected []Zone
	seenSel := map[string]bool{}
	for _, q := range zoneQueries {
		q = strings.TrimSpace(q)
		if q == "" {
			continue
		}
		if strings.EqualFold(q, "all") {
			selected = append([]Zone(nil), zones...)
			break
		}
		matches, err := resolveZones(zones, q)
		if err == nil {
			for _, m := range matches {
				if !seenSel[m.Slug] {
					seenSel[m.Slug] = true
					selected = append(selected, m)
				}
			}
		}
	}
	if len(selected) == 0 {
		if lr, ok := bySlug["living-room"]; ok {
			selected = []Zone{lr}
		} else {
			selected = []Zone{zones[0]}
		}
	}

	dbs, _ := c.listSQLiteDatabases(ctx)

	now := time.Now()
	from := now.Add(-dur)
	// Query 2h earlier than 'from' so change-of-value logs have exact initial carry-forward state at 'from'.
	queryFrom := from.Add(-2 * time.Hour)

	// Build full table list: OpTemp, SetTemp, Hum, ThermOn for all zones + DewPoint for selected zones + Buffer tank.
	selSet := map[int]bool{}
	for _, z := range selected {
		selSet[z.ID] = true
	}
	tables := make([]string, 0, len(zones)*4+len(selected)+1)
	for _, z := range zones {
		idx := fmt.Sprintf("%03d", z.ID)
		tables = append(tables,
			"RTU_RMS_"+idx+"_OpTemp",
			"RTU_RMS_"+idx+"_SetTemp",
			"RTU_RMS_"+idx+"_Hum",
			"RTU_RMS_"+idx+"_ThermOn",
		)
		if selSet[z.ID] {
			tables = append(tables, "RTU_RMS_"+idx+"_DewPoint")
		}
	}
	tables = append(tables, "RTU_TNK_000_Temp")

	data, err := c.fetchSQLiteTables(ctx, queryFrom, now, tables, dbs)
	if err != nil {
		return nil, err
	}

	bufRaw := scaleSeries(data["RTU_TNK_000_Temp"], 0.1)
	fromTS, toTS := from.Unix(), now.Unix()

	summary := make([]ZoneAnalysis, 0, len(zones))
	totalPts := 0
	for _, z := range zones {
		idx := fmt.Sprintf("%03d", z.ID)
		op := scaleSeries(data["RTU_RMS_"+idx+"_OpTemp"], 0.1)
		sp := scaleSeries(data["RTU_RMS_"+idx+"_SetTemp"], 0.1)
		hum := scaleSeries(data["RTU_RMS_"+idx+"_Hum"], 0.1)
		th := data["RTU_RMS_"+idx+"_ThermOn"]
		za := analyzeNativeZone(z, fromTS, toTS, op, sp, hum, nil, th, nil, false, maxPoints)
		summary = append(summary, za)
		if selSet[z.ID] {
			totalPts += len(op) + len(sp) + len(hum) + len(th)
		}
	}

	series := make([]ZoneAnalysis, 0, len(selected))
	for _, z := range selected {
		idx := fmt.Sprintf("%03d", z.ID)
		op := scaleSeries(data["RTU_RMS_"+idx+"_OpTemp"], 0.1)
		sp := scaleSeries(data["RTU_RMS_"+idx+"_SetTemp"], 0.1)
		hum := scaleSeries(data["RTU_RMS_"+idx+"_Hum"], 0.1)
		dp := scaleSeries(data["RTU_RMS_"+idx+"_DewPoint"], 0.1)
		th := data["RTU_RMS_"+idx+"_ThermOn"]
		za := analyzeNativeZone(z, fromTS, toTS, op, sp, hum, dp, th, bufRaw, true, maxPoints)
		series = append(series, za)
	}

	return &HistoryResponse{
		Source:      "messana-mbox-sqlite",
		Range:       label,
		From:        fromTS,
		To:          toTS,
		Databases:   dbs,
		SampleCount: totalPts,
		Series:      series,
		Summary:     summary,
	}, nil
}

func scaleSeries(in []timedVal, mult float64) []timedVal {
	if len(in) == 0 {
		return nil
	}
	out := make([]timedVal, len(in))
	for i, p := range in {
		out[i] = timedVal{ts: p.ts, val: round1(p.val * mult)}
	}
	return out
}

// valueAt returns the latest carry-forward value at or before ts (binary search).
func valueAt(series []timedVal, ts int64) (float64, bool) {
	if len(series) == 0 {
		return 0, false
	}
	i := sort.Search(len(series), func(k int) bool { return series[k].ts > ts }) - 1
	if i < 0 {
		// Fall back to first point if within 2 hours of window start.
		if series[0].ts-ts <= 7200 {
			return series[0].val, true
		}
		return 0, false
	}
	return series[i].val, true
}

// analyzeNativeZone computes exact time-weighted statistics over [fromTS, toTS] from event-logged SQLite series
// and optionally emits a clean grid of aligned SeriesPoints for graphing.
func analyzeNativeZone(z Zone, fromTS, toTS int64, op, sp, hum, dp, th, buf []timedVal, includePoints bool, maxPoints int) ZoneAnalysis {
	za := ZoneAnalysis{ID: z.ID, Slug: z.Slug, Name: z.Name}
	if len(op) == 0 || toTS <= fromTS {
		return za
	}

	// Build sorted union of change timestamps inside [fromTS, toTS] for exact time-weighted integration.
	tsSet := map[int64]struct{}{fromTS: {}, toTS: {}}
	for _, list := range [][]timedVal{op, sp, hum, th} {
		for _, p := range list {
			if p.ts > fromTS && p.ts < toTS {
				tsSet[p.ts] = struct{}{}
			}
		}
	}
	edges := make([]int64, 0, len(tsSet))
	for t := range tsSet {
		edges = append(edges, t)
	}
	sort.Slice(edges, func(i, j int) bool { return edges[i] < edges[j] })

	var tempDur, tempSum float64
	var humDur, humSum float64
	var deltaDur, deltaSum float64
	var activeDur, totalThermDur float64
	var minTemp, maxTemp float64
	var minHum, maxHum float64
	hasTemp, hasHum := false, false

	for i := 0; i < len(edges)-1; i++ {
		t0, t1 := edges[i], edges[i+1]
		dt := float64(t1 - t0)
		if dt <= 0 {
			continue
		}
		tv, okT := valueAt(op, t0)
		if okT {
			if !hasTemp {
				minTemp, maxTemp = tv, tv
				hasTemp = true
			} else {
				if tv < minTemp {
					minTemp = tv
				}
				if tv > maxTemp {
					maxTemp = tv
				}
			}
			tempSum += tv * dt
			tempDur += dt
			za.CurTemp = tv
		}
		sv, okS := valueAt(sp, t0)
		if okS && sv > 0 {
			za.CurSetpoint = sv
			if okT {
				delta := tv - sv
				deltaSum += delta * dt
				deltaDur += dt
				if delta > za.MaxOvershoot {
					za.MaxOvershoot = round1(delta)
				}
				if delta < 0 && -delta > za.MaxUndershoot {
					za.MaxUndershoot = round1(-delta)
				}
			}
		}
		if hv, okH := valueAt(hum, t0); okH {
			if !hasHum {
				minHum, maxHum = hv, hv
				hasHum = true
			} else {
				if hv < minHum {
					minHum = hv
				}
				if hv > maxHum {
					maxHum = hv
				}
			}
			humSum += hv * dt
			humDur += dt
		}
		if thv, okTh := valueAt(th, t0); okTh {
			totalThermDur += dt
			if thv > 0 {
				activeDur += dt
			}
		}
	}

	// Capture final state at toTS.
	if tv, ok := valueAt(op, toTS); ok {
		za.CurTemp = tv
		if !hasTemp || tv < minTemp {
			minTemp = tv
		}
		if !hasTemp || tv > maxTemp {
			maxTemp = tv
		}
		hasTemp = true
	}
	if sv, ok := valueAt(sp, toTS); ok && sv > 0 {
		za.CurSetpoint = sv
	}

	za.Samples = len(op)
	if hasTemp && tempDur > 0 {
		za.MinTemp = round1(minTemp)
		za.MaxTemp = round1(maxTemp)
		za.AvgTemp = round1(tempSum / tempDur)
	}
	if hasHum && humDur > 0 {
		avgH, minH, maxH := round1(humSum/humDur), round1(minHum), round1(maxHum)
		za.AvgHumidity = &avgH
		za.MinHumidity = &minH
		za.MaxHumidity = &maxH
	}
	if deltaDur > 0 {
		za.AvgDelta = round2(deltaSum / deltaDur)
	}
	if totalThermDur > 0 {
		za.DutyPct = round1(activeDur * 100.0 / totalThermDur)
		za.ActiveHours = round2(activeDur / 3600.0)
	}

	if includePoints && maxPoints > 1 {
		step := float64(toTS-fromTS) / float64(maxPoints-1)
		pts := make([]SeriesPoint, 0, maxPoints)
		for i := 0; i < maxPoints; i++ {
			ts := fromTS + int64(math.Round(float64(i)*step))
			if ts > toTS {
				ts = toTS
			}
			tv, okT := valueAt(op, ts)
			if !okT {
				continue
			}
			p := SeriesPoint{TS: ts, Temp: tv}
			if sv, okS := valueAt(sp, ts); okS {
				p.Setpoint = sv
			}
			if hv, okH := valueAt(hum, ts); okH {
				v := hv
				p.Humidity = &v
			}
			if dv, okD := valueAt(dp, ts); okD {
				v := dv
				p.DewPoint = &v
			}
			if thv, okTh := valueAt(th, ts); okTh && thv > 0 {
				p.Active = true
			}
			if bv, okB := valueAt(buf, ts); okB {
				v := bv
				p.Buffer = &v
			}
			pts = append(pts, p)
		}
		za.Points = pts
	}
	return za
}

// WriteHistoryCSV writes native Messana mBox history points in CSV format.
func WriteHistoryCSV(ctx context.Context, w io.Writer, zoneQueries []string, rangeStr string) error {
	resp, err := QueryHistory(ctx, zoneQueries, rangeStr, 360)
	if err != nil {
		return err
	}
	cw := csv.NewWriter(w)
	_ = cw.Write([]string{"timestamp", "zone", "temp_f", "setpoint_f", "humidity_pct", "dew_point_f", "calling", "buffer_tank_f"})
	for _, s := range resp.Series {
		for _, p := range s.Points {
			humStr, dpStr, bufStr := "", "", ""
			if p.Humidity != nil {
				humStr = fmt.Sprintf("%.1f", *p.Humidity)
			}
			if p.DewPoint != nil {
				dpStr = fmt.Sprintf("%.1f", *p.DewPoint)
			}
			if p.Buffer != nil {
				bufStr = fmt.Sprintf("%.1f", *p.Buffer)
			}
			_ = cw.Write([]string{
				time.Unix(p.TS, 0).Format(time.RFC3339),
				s.Slug,
				fmt.Sprintf("%.1f", p.Temp),
				fmt.Sprintf("%.1f", p.Setpoint),
				humStr,
				dpStr,
				strconv.FormatBool(p.Active),
				bufStr,
			})
		}
	}
	cw.Flush()
	return cw.Error()
}

func round1(v float64) float64 { return math.Round(v*10) / 10 }
func round2(v float64) float64 { return math.Round(v*100) / 100 }
