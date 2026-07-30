package templates

import (
	"math"
	"sort"
	"strings"

	"github.com/tass-security/tass/internal/storage"
)

// BlastRadiusGraph holds pre-computed layout data for the hub-and-spoke SVG.
type BlastRadiusGraph struct {
	SVGWidth  int
	SVGHeight int
	RepoNodes []BRNode // inner ring — repositories
	CapNodes  []BRNode // outer ring — capability categories
	Edges     []BREdge
	Empty     bool
}

// BRNode is a labelled circle in the SVG.
type BRNode struct {
	ID         string
	Label      string
	X, Y       int
	Color      string
	Count      int
	R          int    // circle radius in px
	TextAnchor string // "start" | "end" | "middle"
	LabelX     int
	LabelY     int
}

// BREdge is a quadratic bezier arc from a repo node to a category node.
type BREdge struct {
	X1, Y1   int
	X2, Y2   int
	CPX, CPY int // bezier control point
	Color    string
	Width    int
}

// categoryColor maps a capability category to its design-system hex colour.
func categoryColor(cat string) string {
	switch strings.ToLower(cat) {
	case "external_dependency":
		return "#7c3aed"
	case "network_access", "external_api":
		return "#2563eb"
	case "llm_execution":
		return "#0E9981"
	case "database_operation":
		return "#d97706"
	case "filesystem_operation":
		return "#16a34a"
	case "privilege_pattern":
		return "#dc2626"
	default:
		return "#6b7280"
	}
}

// MitRowID converts a capability ID into a stable CSS-safe element ID.
func MitRowID(capID string) string {
	var b strings.Builder
	prev := false
	for _, r := range strings.ToLower(capID) {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') {
			b.WriteRune(r)
			prev = false
		} else if !prev {
			b.WriteRune('-')
			prev = true
		}
	}
	s := strings.Trim(b.String(), "-")
	if s == "" {
		s = "cap"
	}
	return "mit-" + s
}

// truncate shortens s to at most n runes with a "…" suffix.
func truncate(s string, n int) string {
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return string(r[:n-1]) + "…"
}

func iround(f float64) int { return int(math.Round(f)) }

// BuildBlastRadius constructs a BlastRadiusGraph using a hub-and-spoke radial
// layout: capability categories on the outer ring, repositories on the inner
// ring, quadratic bezier arcs curving through the centre.
// All positions are server-computed — no JavaScript required.
func BuildBlastRadius(caps []storage.ConfirmedCapability) BlastRadiusGraph {
	if len(caps) == 0 {
		return BlastRadiusGraph{Empty: true, SVGWidth: 800, SVGHeight: 560}
	}

	const (
		svgW      = 800
		svgH      = 560
		cx        = 400.0
		cy        = 280.0
		catRing   = 228.0 // outer ring radius (category nodes)
		repoRing  = 112.0 // inner ring radius (repo nodes)
		catCircR  = 26    // category circle radius
		repoCircR = 15    // repo circle radius
	)

	// --- Category hub nodes on the outer ring ---
	type catDef struct{ key, label string }
	catDefs := []catDef{
		{"external_dependency", "Dependencies"},
		{"network_access", "Network"},
		{"external_api", "External API"},
		{"database_operation", "Database"},
		{"filesystem_operation", "Filesystem"},
		{"privilege_pattern", "Privilege"},
		{"llm_execution", "LLM"},
	}
	nc := len(catDefs)
	catAngle := make(map[string]float64, nc)
	catPos := make(map[string][2]float64, nc)
	catNodes := make([]BRNode, nc)
	catTotalCnt := map[string]int{}

	for i, cd := range catDefs {
		a := -math.Pi/2 + float64(i)*2*math.Pi/float64(nc)
		x := cx + catRing*math.Cos(a)
		y := cy + catRing*math.Sin(a)
		catAngle[cd.key] = a
		catPos[cd.key] = [2]float64{x, y}

		cosA, sinA := math.Cos(a), math.Sin(a)
		pad := float64(catCircR + 10)
		var anchor string
		var lx, ly float64
		switch {
		case cosA > 0.3:
			anchor, lx, ly = "start", x+pad, y+4
		case cosA < -0.3:
			anchor, lx, ly = "end", x-pad, y+4
		default:
			anchor = "middle"
			lx = x
			if sinA < 0 {
				ly = y - pad
			} else {
				ly = y + pad + 10
			}
		}
		catNodes[i] = BRNode{
			ID:         cd.key,
			Label:      cd.label,
			X:          iround(x),
			Y:          iround(y),
			Color:      categoryColor(cd.key),
			R:          catCircR,
			TextAnchor: anchor,
			LabelX:     iround(lx),
			LabelY:     iround(ly),
		}
	}

	// --- Collect repos and per-category counts ---
	repoOrder := []string{}
	repoSeen := map[string]bool{}
	repoCatCnt := map[string]map[string]int{}

	for _, c := range caps {
		if !repoSeen[c.RepoFullName] {
			repoSeen[c.RepoFullName] = true
			repoOrder = append(repoOrder, c.RepoFullName)
			repoCatCnt[c.RepoFullName] = map[string]int{}
		}
		repoCatCnt[c.RepoFullName][c.Category]++
		catTotalCnt[c.Category]++
	}
	sort.Strings(repoOrder)

	// --- Compute repo angles: weighted centroid of connected category angles ---
	type repoAngle struct {
		name  string
		angle float64
	}
	ras := make([]repoAngle, len(repoOrder))
	for i, name := range repoOrder {
		cats := repoCatCnt[name]
		total := 0
		for _, cnt := range cats {
			total += cnt
		}
		var sumSin, sumCos float64
		for cat, cnt := range cats {
			a := catAngle[cat]
			w := float64(cnt) / float64(total)
			sumSin += w * math.Sin(a)
			sumCos += w * math.Cos(a)
		}
		ras[i] = repoAngle{name, math.Atan2(sumSin, sumCos)}
	}
	sort.Slice(ras, func(i, j int) bool { return ras[i].angle < ras[j].angle })

	// Spread repos that are angularly too close (3 relaxation passes).
	const minGap = 18.0 * math.Pi / 180
	for range [3]struct{}{} {
		for i := 1; i < len(ras); i++ {
			if diff := ras[i].angle - ras[i-1].angle; diff < minGap {
				push := (minGap - diff) / 2
				ras[i-1].angle -= push
				ras[i].angle += push
			}
		}
	}

	repoNodes := make([]BRNode, len(ras))
	repoPos := map[string][2]float64{}

	for i, r := range ras {
		a := r.angle
		x := cx + repoRing*math.Cos(a)
		y := cy + repoRing*math.Sin(a)
		repoPos[r.name] = [2]float64{x, y}

		label := truncate(r.name, 24)

		// Labels point inward (toward centre) so they don't crowd the outer ring.
		cosA, sinA := math.Cos(a), math.Sin(a)
		pad := float64(repoCircR + 7)
		var anchor string
		var lx, ly float64
		switch {
		case cosA > 0.2:
			anchor, lx, ly = "end", x-pad, y+4
		case cosA < -0.2:
			anchor, lx, ly = "start", x+pad, y+4
		default:
			anchor = "middle"
			lx = x
			if sinA < 0 {
				ly = y + pad + 4
			} else {
				ly = y - pad
			}
		}

		totalCaps := 0
		for _, cnt := range repoCatCnt[r.name] {
			totalCaps += cnt
		}
		repoNodes[i] = BRNode{
			ID:         r.name,
			Label:      label,
			X:          iround(x),
			Y:          iround(y),
			Color:      "#334155",
			Count:      totalCaps,
			R:          repoCircR,
			TextAnchor: anchor,
			LabelX:     iround(lx),
			LabelY:     iround(ly),
		}
	}

	// --- Edges: one per (repo, category) pair; bezier curves through centre ---
	type edgeKey struct{ repo, cat string }
	edgeSeen := map[edgeKey]bool{}
	var edges []BREdge

	for _, c := range caps {
		ek := edgeKey{c.RepoFullName, c.Category}
		if edgeSeen[ek] {
			continue
		}
		edgeSeen[ek] = true

		rp := repoPos[c.RepoFullName]
		cp := catPos[c.Category]

		// Control point at centre — arcs curve through the hub.
		cpx := cx
		cpy := cy

		cnt := repoCatCnt[c.RepoFullName][c.Category]
		w := 1
		if cnt > 5 {
			w = 2
		}
		if cnt > 15 {
			w = 3
		}
		edges = append(edges, BREdge{
			X1: iround(rp[0]), Y1: iround(rp[1]),
			X2: iround(cp[0]), Y2: iround(cp[1]),
			CPX: iround(cpx), CPY: iround(cpy),
			Color: categoryColor(c.Category),
			Width: w,
		})
	}

	// Back-fill category totals.
	for i, cn := range catNodes {
		catNodes[i].Count = catTotalCnt[cn.ID]
	}

	return BlastRadiusGraph{
		SVGWidth:  svgW,
		SVGHeight: svgH,
		RepoNodes: repoNodes,
		CapNodes:  catNodes,
		Edges:     edges,
	}
}
