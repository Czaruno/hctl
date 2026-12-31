package lutron

import (
	"context"
	"encoding/xml"
	"fmt"
	"io"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/dhh/hctl/internal/config"
	"github.com/dhh/hctl/internal/output"
)

const dbCacheFile = "lutron-db.xml"

type Topology struct {
	Project string
	Rooms   []Room
	Outputs []Output
	Keypads []Keypad
}

type Room struct {
	ID         int    `json:"id"`
	Name       string `json:"name"`
	Path       string `json:"path"`
	Slug       string `json:"slug"`
	LightCount int    `json:"lights"`
	ShadeCount int    `json:"shades"`
	CCOCount   int    `json:"ccos"`
}

type Output struct {
	ID       int      `json:"id"`
	Name     string   `json:"name"`
	Kind     string   `json:"kind"` // light, shade, cco
	RawType  string   `json:"output_type"`
	RoomID   int      `json:"room_id"`
	Room     string   `json:"room"`
	RoomPath string   `json:"room_path"`
	Slug     string   `json:"slug"`
	Level    *float64 `json:"level,omitempty"`
}

type Button struct {
	Number int    `json:"number"`
	Name   string `json:"name"`
}

type Keypad struct {
	ID       int      `json:"id"`
	Name     string   `json:"name"`
	Type     string   `json:"type"`
	Room     string   `json:"room"`
	RoomPath string   `json:"room_path"`
	Slug     string   `json:"slug"`
	Buttons  []Button `json:"buttons,omitempty"`
}

// XML structs for Lutron DbXmlInfo.xml
type xmlProject struct {
	ProjectName struct {
		Name string `xml:"ProjectName,attr"`
	} `xml:"ProjectName"`
	Areas struct {
		Areas []xmlArea `xml:"Area"`
	} `xml:"Areas"`
}

type xmlArea struct {
	Name          string `xml:"Name,attr"`
	IntegrationID int    `xml:"IntegrationID,attr"`
	Outputs       struct {
		Items []xmlOutput `xml:"Output"`
	} `xml:"Outputs"`
	Devices struct {
		Items []xmlDevice `xml:"Device"`
	} `xml:"Devices"`
	DeviceGroups struct {
		Groups []xmlDeviceGroup `xml:"DeviceGroup"`
	} `xml:"DeviceGroups"`
	Areas struct {
		Items []xmlArea `xml:"Area"`
	} `xml:"Areas"`
}

type xmlDeviceGroup struct {
	Name    string `xml:"Name,attr"`
	Devices struct {
		Items []xmlDevice `xml:"Device"`
	} `xml:"Devices"`
}

type xmlOutput struct {
	Name          string `xml:"Name,attr"`
	IntegrationID int    `xml:"IntegrationID,attr"`
	OutputType    string `xml:"OutputType,attr"`
}

type xmlDevice struct {
	Name          string `xml:"Name,attr"`
	IntegrationID int    `xml:"IntegrationID,attr"`
	DeviceType    string `xml:"DeviceType,attr"`
	Components    struct {
		Items []xmlComponent `xml:"Component"`
	} `xml:"Components"`
}

type xmlComponent struct {
	Number int `xml:"ComponentNumber,attr"`
	Button *struct {
		Name      string `xml:"Name,attr"`
		Engraving string `xml:"Engraving,attr"`
	} `xml:"Button"`
}

func FetchDB(ctx context.Context, host string) ([]byte, error) {
	url := fmt.Sprintf("http://%s/DbXmlInfo.xml", strings.TrimPrefix(strings.TrimPrefix(host, "http://"), "https://"))
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	client := &http.Client{Timeout: 60 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("fetch DbXmlInfo.xml from %s: %w", host, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("fetch DbXmlInfo.xml: http %d", resp.StatusCode)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, 16<<20))
	if err != nil {
		return nil, err
	}
	if _, err := ParseDB(data); err != nil {
		return nil, err
	}
	if err := config.SaveCacheBytes(dbCacheFile, data); err != nil {
		return nil, err
	}
	return data, nil
}

func LoadCachedTopology() (*Topology, error) {
	data, err := config.LoadCacheBytes(dbCacheFile)
	if err != nil {
		return nil, err
	}
	return ParseDB(data)
}

func ParseDB(data []byte) (*Topology, error) {
	var proj xmlProject
	if err := xml.Unmarshal(data, &proj); err != nil {
		return nil, fmt.Errorf("parse DbXmlInfo.xml: %w", err)
	}
	top := &Topology{Project: proj.ProjectName.Name}

	var walk func(a xmlArea, parentPath string)
	walk = func(a xmlArea, parentPath string) {
		path := a.Name
		if parentPath != "" {
			path = parentPath + "/" + a.Name
		}
		roomSlug := output.Slug(a.Name)
		room := Room{
			ID:   a.IntegrationID,
			Name: a.Name,
			Path: path,
			Slug: roomSlug,
		}
		for _, o := range a.Outputs.Items {
			kind := classifyOutputType(o.OutputType)
			switch kind {
			case "shade":
				room.ShadeCount++
			case "cco":
				room.CCOCount++
			default:
				room.LightCount++
			}
			outSlug := roomSlug + "/" + output.Slug(o.Name)
			if kind == "cco" {
				outSlug = output.Slug(o.Name)
			}
			top.Outputs = append(top.Outputs, Output{
				ID:       o.IntegrationID,
				Name:     o.Name,
				Kind:     kind,
				RawType:  o.OutputType,
				RoomID:   a.IntegrationID,
				Room:     a.Name,
				RoomPath: path,
				Slug:     outSlug,
			})
		}
		addDevice := func(d xmlDevice, groupName string) {
			var btns []Button
			for _, c := range d.Components.Items {
				if c.Button == nil {
					continue
				}
				label := output.SanitizeLabel(c.Button.Engraving)
				if label == "" {
					label = output.SanitizeLabel(c.Button.Name)
				}
				if label != "" {
					btns = append(btns, Button{Number: c.Number, Name: label})
				}
			}
			devName := strings.TrimSpace(groupName)
			if devName == "" {
				devName = d.Name
			} else if d.Name != "" && !strings.HasPrefix(strings.ToUpper(d.Name), "CSD ") {
				devName = groupName + " " + d.Name
			}
			top.Keypads = append(top.Keypads, Keypad{
				ID:       d.IntegrationID,
				Name:     devName,
				Type:     d.DeviceType,
				Room:     a.Name,
				RoomPath: path,
				Slug:     roomSlug + "/" + output.Slug(devName),
				Buttons:  btns,
			})
		}
		for _, d := range a.Devices.Items {
			addDevice(d, "")
		}
		for _, dg := range a.DeviceGroups.Groups {
			for _, d := range dg.Devices.Items {
				addDevice(d, dg.Name)
			}
		}
		if room.LightCount+room.ShadeCount+room.CCOCount > 0 {
			top.Rooms = append(top.Rooms, room)
		}
		for _, sub := range a.Areas.Items {
			walk(sub, path)
		}
	}

	for _, a := range proj.Areas.Areas {
		walk(a, "")
	}

	sort.Slice(top.Rooms, func(i, j int) bool { return top.Rooms[i].Path < top.Rooms[j].Path })
	sort.Slice(top.Outputs, func(i, j int) bool {
		if top.Outputs[i].RoomPath != top.Outputs[j].RoomPath {
			return top.Outputs[i].RoomPath < top.Outputs[j].RoomPath
		}
		return top.Outputs[i].Name < top.Outputs[j].Name
	})
	return top, nil
}

func classifyOutputType(raw string) string {
	u := strings.ToUpper(raw)
	switch {
	case strings.Contains(u, "SHADE") || strings.Contains(u, "MOTOR") || strings.Contains(u, "VENETIAN"):
		return "shade"
	case strings.Contains(u, "CCO"):
		return "cco"
	default:
		return "light"
	}
}

// MatchOutputs resolves either a numeric IntegrationID, an exact slug (room/name or cco name),
// an exact room slug (returning all outputs of that kind in the room), or a fuzzy query.
func (t *Topology) MatchOutputs(kindFilter, query string) []Output {
	pool := t.Outputs
	if kindFilter != "" {
		var filtered []Output
		for _, o := range t.Outputs {
			if o.Kind == kindFilter {
				filtered = append(filtered, o)
			}
		}
		pool = filtered
	}

	qRaw := strings.ToLower(strings.TrimSpace(query))
	if qRaw == "" {
		return nil
	}

	// 1. Numeric IntegrationID
	if id, err := strconv.Atoi(qRaw); err == nil {
		for _, o := range pool {
			if o.ID == id {
				return []Output{o}
			}
		}
		return nil
	}

	qSlug := output.Slug(query)
	if qSlug == "" {
		return nil
	}

	// 2. Exact output slug (e.g. "master-bedroom/shade-1" or "garage-door")
	var exact []Output
	for _, o := range pool {
		if strings.ToLower(o.Slug) == qRaw || output.Slug(o.Slug) == qSlug || output.Slug(o.Name) == qSlug {
			exact = append(exact, o)
		}
	}
	if len(exact) > 0 {
		return exact
	}

	// 3. Exact room slug (e.g. "master-bedroom" -> all matching outputs in Master Bedroom)
	var byRoom []Output
	for _, o := range pool {
		if output.Slug(o.Room) == qSlug {
			byRoom = append(byRoom, o)
		}
	}
	if len(byRoom) > 0 {
		return byRoom
	}

	// 4. Fuzzy token match across room + output name
	var fuzzy []Output
	for _, o := range pool {
		if output.MatchesQuery(query, o.Slug, o.Room, o.Name, o.RoomPath) {
			fuzzy = append(fuzzy, o)
		}
	}
	return fuzzy
}

func (t *Topology) MatchKeypads(query string) []Keypad {
	qRaw := strings.ToLower(strings.TrimSpace(query))
	if qRaw == "" {
		return nil
	}
	if id, err := strconv.Atoi(qRaw); err == nil {
		for _, k := range t.Keypads {
			if k.ID == id {
				return []Keypad{k}
			}
		}
		return nil
	}
	qSlug := output.Slug(query)
	if qSlug == "" {
		return nil
	}
	var exact []Keypad
	for _, k := range t.Keypads {
		if strings.ToLower(k.Slug) == qRaw || output.Slug(k.Slug) == qSlug {
			exact = append(exact, k)
		}
	}
	if len(exact) > 0 {
		return exact
	}
	var out []Keypad
	for _, k := range t.Keypads {
		if output.MatchesQuery(query, k.Slug, k.Room, k.Name) {
			out = append(out, k)
		}
	}
	return out
}
