// Package frankrepo loads the declarations the console reads from the
// derio-net/frank repository: versions/*.yaml, versions/support-matrix.yaml,
// update-policy.yaml, smoke/*.yaml and the Omni env template.
//
// Loading is tolerant by design: a missing or malformed file is recorded in
// Declarations.Missing / Errors and the rest still loads, so one bad file
// never blanks the console.
package frankrepo

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/derio-net/cluster-update-fr/internal/live"
	"gopkg.in/yaml.v3"
)

// Update paths (spec Part 1).
const (
	PathAutoMerge       = "auto-merge"
	PathBatchApprove    = "batch-approve"
	PathSession         = "session"
	PathOperatorRunbook = "operator-runbook"
	PathUnclassified    = "unclassified"
)

// ValidPath reports whether p is one of the four paths.
func ValidPath(p string) bool {
	switch p {
	case PathAutoMerge, PathBatchApprove, PathSession, PathOperatorRunbook:
		return true
	}
	return false
}

// ClusterVersions is versions/<cluster>.yaml.
type ClusterVersions struct {
	Talos      string `yaml:"talos"`
	Kubernetes string `yaml:"kubernetes"`
	ManagedBy  string `yaml:"managed_by"`
}

// Matrix maps a Talos minor to the Kubernetes minors it supports.
type Matrix struct {
	Talos map[string][]string
}

// Kubernetes returns the supported Kubernetes minors for a Talos minor.
func (m Matrix) Kubernetes(talosMinor string) []string { return m.Talos[talosMinor] }

// UnmarshalYAML accepts both `"1.13": [..]` and `"1.13": {kubernetes: [..]}`.
func (m *Matrix) UnmarshalYAML(n *yaml.Node) error {
	var raw struct {
		Talos map[string]yaml.Node `yaml:"talos"`
	}
	if err := n.Decode(&raw); err != nil {
		return err
	}
	m.Talos = map[string][]string{}
	for minor, v := range raw.Talos {
		var list []string
		if v.Kind == yaml.SequenceNode {
			if err := v.Decode(&list); err != nil {
				return err
			}
		} else {
			var obj struct {
				Kubernetes []string `yaml:"kubernetes"`
			}
			if err := v.Decode(&obj); err != nil {
				return err
			}
			list = obj.Kubernetes
		}
		m.Talos[minor] = list
	}
	return nil
}

// StatusCodes accepts Frank's scalar and list forms of expect.status.
type StatusCodes []int

func (codes *StatusCodes) UnmarshalYAML(n *yaml.Node) error {
	var values []int
	if n.Kind == yaml.ScalarNode {
		var status int
		if err := n.Decode(&status); err != nil {
			return err
		}
		values = []int{status}
	} else if err := n.Decode(&values); err != nil {
		return err
	}
	if len(values) == 0 {
		return errors.New("empty smoke status list")
	}
	for _, status := range values {
		if status < 100 || status > 599 {
			return fmt.Errorf("invalid smoke status %d", status)
		}
	}
	*codes = values
	return nil
}

// Check is one smoke check.
type Check struct {
	Kind    string         `yaml:"kind"` // http | tcp | exec-probe | functional
	Target  string         `yaml:"target"`
	Reason  string         `yaml:"reason"`
	Public  bool           `yaml:"public"`
	Auth    map[string]any `yaml:"auth"`
	Request map[string]any `yaml:"request"`
	Expect  struct {
		Status        StatusCodes       `yaml:"status"`
		Headers       map[string]string `yaml:"headers"`
		JSONMinKeys   int               `yaml:"json_min_keys"`
		JSONMinLength int               `yaml:"json_min_length"`
		Other         map[string]any    `yaml:",inline"`
		Body          string            `yaml:"body"` // regular expression
	} `yaml:"expect"`
}

// Smoke is smoke/<app>.yaml.
type Smoke struct {
	App     string  `yaml:"app"`
	Cluster string  `yaml:"cluster"`
	Checks  []Check `yaml:"checks"`
}

// Rule is one policy rule; every set match field must match.
type Rule struct {
	Match struct {
		App   string `yaml:"app"`
		Image string `yaml:"image"`
		Chart string `yaml:"chart"`
		Dep   string `yaml:"dep"`
	} `yaml:"match"`
	UpdateTypes []string `yaml:"update"`
	Path        string   `yaml:"path"`
	Reason      string   `yaml:"reason"`
}

// Policy is update-policy.yaml.
type Policy struct {
	Version           int               `yaml:"version"`
	Defaults          map[string]string `yaml:"defaults"`
	Rules             []Rule            `yaml:"rules"`
	MergeWindowRaw    string            `yaml:"merge_window"`
	ReleaseAgeRaw     string            `yaml:"minimum_release_age"`
	MergeWindow       time.Duration     `yaml:"-"`
	MinimumReleaseAge time.Duration     `yaml:"-"`
	// RequiredCIContexts are the GitHub status contexts that must ALL be
	// green before anything merges (exact names, or "prefix*"); empty =
	// every gitea-actions/* context (c1s-r3).
	RequiredCIContexts []string `yaml:"required_ci_contexts"`
	// CISource is where this repo's CI signal comes from (p4-r2):
	// "github-checks" (GitHub Actions check-runs; frank) or
	// "gitea-statuses" (bridged Gitea statuses, RequiredCIContexts). Unset
	// or anything else: nothing passes CI.
	CISource string `yaml:"ci_source"`
	// RequiredCIChecks are the (workflow path, check name) pairs that must
	// ALL succeed on the head SHA (github-checks, p4-r2b); empty, or any
	// entry not of that shape (e.g. a bare name) = nothing passes.
	RequiredCIChecks []RequiredCheck     `yaml:"required_ci_checks"`
	owners           map[string][]string // dependency kind/name -> cluster/app keys
}

// RequiredCheck is one required GitHub Actions check: the check-run Name
// produced by the workflow file at Workflow (.github/workflows/<file>.yml).
// Invalid marks an entry of any other shape; it never passes.
type RequiredCheck struct {
	Workflow string
	Name     string
	Invalid  bool
}

// UnmarshalYAML accepts only {workflow, name} mappings; anything else (the
// old bare-name list, extra keys, empty values) decodes as Invalid rather
// than failing the whole policy.
func (c *RequiredCheck) UnmarshalYAML(n *yaml.Node) error {
	*c = RequiredCheck{Invalid: true}
	if n.Kind != yaml.MappingNode {
		return nil
	}
	var raw struct {
		Workflow string `yaml:"workflow"`
		Name     string `yaml:"name"`
	}
	if err := n.Decode(&raw); err != nil {
		return nil
	}
	for i := 0; i+1 < len(n.Content); i += 2 {
		if k := n.Content[i].Value; k != "workflow" && k != "name" {
			return nil
		}
	}
	c.Workflow, c.Name = strings.TrimSpace(raw.Workflow), strings.TrimSpace(raw.Name)
	c.Invalid = c.Workflow == "" || c.Name == ""
	return nil
}

// Dep identifies a dependency for policy resolution.
type Dep struct {
	Cluster    string
	App        string
	Kind       string // image | chart | talos | kubernetes | omni
	Name       string // image repository, chart name, or the kind for OS deps
	UpdateType string // patch | minor | major | digest
}

// Resolve returns the dependency's path and the reason (rule or default).
// A dependency nothing covers is PathUnclassified, never a guess.
func (p Policy) Resolve(d Dep) (string, string) {
	result, reason := p.Defaults[d.UpdateType], "default for "+d.UpdateType
	if !ValidPath(result) {
		result, reason = PathUnclassified, "no rule or default"
	}
	if d.Kind == "talos" || d.Kind == "kubernetes" || d.Kind == "omni" {
		key := d.Kind
		if d.Kind != "omni" {
			key += ":" + d.Cluster
		}
		if r := p.first("dep", key, d.UpdateType); r != nil {
			return r.Path, r.Reason
		}
		return PathUnclassified, "no rule for " + key
	}

	// Frank takes the first match per selector, then the strictest path
	// across the dependency and every owner (including offline apps).
	owners := p.owners[ownerKey(d.Kind, d.Name)]
	explicit := p.first(d.Kind, d.Name, d.UpdateType)
	have := false
	consider := func(candidate, why string) {
		if !have || rank(candidate) > rank(result) {
			result, reason = candidate, why
		}
		have = true
	}
	def, defReason := result, reason
	owner := func(key string) {
		if r := p.first("app", key, d.UpdateType); r != nil {
			consider(r.Path, r.Reason)
		} else {
			consider(def, defReason)
		}
	}
	for _, key := range owners {
		owner(key)
	}
	if d.App != "" && d.Cluster != "" {
		owner(d.Cluster + "/" + d.App)
	}
	if explicit != nil {
		consider(explicit.Path, explicit.Reason)
	}
	if !have && p.owners != nil {
		return PathUnclassified, "dependency not in application facts or inventory"
	}
	return result, reason
}

func rank(p string) int {
	return slices.Index([]string{PathAutoMerge, PathBatchApprove, PathSession, PathOperatorRunbook, PathUnclassified}, p)
}

func (p Policy) first(kind, value, update string) *Rule {
	for i := range p.Rules {
		r := &p.Rules[i]
		var pattern string
		switch kind {
		case "image":
			pattern = r.Match.Image
		case "chart":
			pattern = r.Match.Chart
		case "dep":
			pattern = r.Match.Dep
		case "app":
			pattern = r.Match.App
		}
		if pattern == "" || (r.UpdateTypes != nil && !slices.Contains(r.UpdateTypes, update)) {
			continue
		}
		if ok, _ := path.Match(pattern, value); ok {
			return r
		}
	}
	return nil
}

type appFacts struct {
	Apps map[string]struct {
		Images, Charts    []string
		Stateful, Rollout bool
	}
}

func ownerKey(kind, name string) string {
	if kind == "image" {
		name, _ = live.SplitImage(live.NormalizeImage(name))
	}
	return kind + "/" + name
}

func (p *Policy) prepare(facts appFacts) error {
	p.MergeWindow = parseDuration(p.MergeWindowRaw)
	p.MinimumReleaseAge = parseDuration(p.ReleaseAgeRaw)
	if p.Version != 1 || (p.MergeWindowRaw != "" && p.MergeWindow <= 0) {
		return errors.New("unsupported policy version or invalid merge_window")
	}
	for _, t := range []string{"patch", "minor", "major"} {
		if !ValidPath(p.Defaults[t]) {
			return fmt.Errorf("invalid default for %s", t)
		}
	}
	for i, r := range p.Rules {
		m := r.Match
		keys := 0
		for _, pat := range []string{m.App, m.Image, m.Chart, m.Dep} {
			if pat != "" {
				keys++
				if _, err := path.Match(pat, ""); err != nil {
					return fmt.Errorf("rule %d: %w", i, err)
				}
			}
		}
		if keys != 1 || !ValidPath(r.Path) || (m.App != "" && !strings.Contains(m.App, "/")) ||
			(m.Dep != "" && !slices.Contains([]string{"talos:frank", "talos:hop", "kubernetes:frank", "kubernetes:hop", "omni"}, m.Dep)) ||
			(r.UpdateTypes != nil && len(r.UpdateTypes) == 0) {
			return fmt.Errorf("invalid rule %d", i)
		}
		for _, t := range r.UpdateTypes {
			if !ValidPath(p.Defaults[t]) {
				return fmt.Errorf("rule %d: unsupported update %q", i, t)
			}
		}
	}
	if len(facts.Apps) == 0 {
		return errors.New("application facts unavailable")
	}
	p.owners = make(map[string][]string)
	for key, app := range facts.Apps {
		cluster, name, _ := strings.Cut(key, "/")
		if (cluster != "frank" && cluster != "hop") || name == "" || app.Images == nil || app.Charts == nil {
			return fmt.Errorf("invalid application facts for %q", key)
		}
		if app.Stateful || app.Rollout {
			r := p.first("app", key, "patch")
			if r == nil || r.Path != PathSession || r.UpdateTypes != nil {
				return fmt.Errorf("%s requires an unrestricted session rule", key)
			}
		}
		for _, image := range app.Images {
			k := ownerKey("image", image)
			p.owners[k] = append(p.owners[k], key)
		}
		for _, chart := range app.Charts {
			k := ownerKey("chart", chart)
			p.owners[k] = append(p.owners[k], key)
		}
	}
	return nil
}

// Declarations is everything loaded from the repo.
type Declarations struct {
	Frank, Hop  ClusterVersions
	OmniVersion string
	Matrix      Matrix
	Policy      Policy
	Smoke       map[string]Smoke
	Missing     []string          // paths not present (not declared)
	Errors      map[string]string // path -> parse error
}

// Paths read by Load.
const (
	FrankVersionsPath = "versions/frank.yaml"
	HopVersionsPath   = "versions/hop.yaml"
	MatrixPath        = "versions/support-matrix.yaml"
	PolicyPath        = "update-policy.yaml"
	FactsPath         = "scripts/tests/fixtures/life/app-facts.yaml"
	SmokeDir          = "smoke"
	OmniEnvPath       = "omni/omni/omni.env.template"
)

var omniRe = regexp.MustCompile(`(?m)^\s*OMNI_VERSION=(v?\d+\.\d+\.\d+\S*)\s*$`)

// Load reads every declaration from src. It returns an error only when the
// context is done or the source is unreachable for every file.
func Load(ctx context.Context, src Source) (*Declarations, error) {
	d := &Declarations{Smoke: map[string]Smoke{}, Errors: map[string]string{}}
	reachable := false
	read := func(p string, out any) {
		b, err := src.Read(ctx, p)
		switch {
		case errors.Is(err, ErrNotFound):
			reachable = true
			d.Missing = append(d.Missing, p)
			return
		case err != nil:
			d.Errors[p] = err.Error()
			return
		}
		reachable = true
		dec := yaml.NewDecoder(bytes.NewReader(b))
		dec.KnownFields(p == PolicyPath)
		if err := dec.Decode(out); err != nil {
			d.Errors[p] = err.Error()
		} else if err := dec.Decode(new(any)); err != io.EOF {
			d.Errors[p] = "expected one YAML document"
		}
	}
	read(FrankVersionsPath, &d.Frank)
	read(HopVersionsPath, &d.Hop)
	read(MatrixPath, &d.Matrix)
	read(PolicyPath, &d.Policy)
	var facts appFacts
	read(FactsPath, &facts)
	if d.Errors[PolicyPath] == "" {
		if err := d.Policy.prepare(facts); err != nil {
			d.Errors[PolicyPath] = err.Error()
		}
	}
	if d.Errors[PolicyPath] != "" || d.Errors[FactsPath] != "" {
		d.Policy = Policy{}
	}

	if b, err := src.Read(ctx, OmniEnvPath); err == nil {
		reachable = true
		if m := omniRe.FindSubmatch(b); m != nil {
			d.OmniVersion = string(m[1])
		}
	} else if errors.Is(err, ErrNotFound) {
		reachable = true
		d.Missing = append(d.Missing, OmniEnvPath)
	} else {
		d.Errors[OmniEnvPath] = err.Error()
	}

	for _, cluster := range []string{"frank", "hop"} {
		dir := SmokeDir + "/" + cluster
		names, err := src.List(ctx, dir)
		switch {
		case errors.Is(err, ErrNotFound):
			reachable = true
			d.Missing = append(d.Missing, dir+"/")
		case err != nil:
			d.Errors[dir] = err.Error()
		default:
			reachable = true
			for _, n := range names {
				var s Smoke
				file := dir + "/" + n
				read(file, &s)
				if d.Errors[file] != "" {
					continue
				}
				if s.Cluster != cluster || s.App == "" || s.App+".yaml" != n || len(s.Checks) == 0 {
					d.Errors[file] = "expected matching cluster, application and nonempty checks"
					continue
				}
				d.Smoke[cluster+"/"+s.App] = s
			}
		}
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if !reachable {
		return d, fmt.Errorf("frankrepo: source unreachable: %v", d.Errors)
	}
	return d, nil
}

// parseDuration accepts Go durations plus a "d" (days) suffix; "" or bad = 0.
func parseDuration(s string) time.Duration {
	s = strings.TrimSpace(s)
	if s == "" {
		return 0
	}
	if strings.HasSuffix(s, "d") {
		n, err := strconv.Atoi(strings.TrimSuffix(s, "d"))
		if err != nil {
			return 0
		}
		return time.Duration(n) * 24 * time.Hour
	}
	v, err := time.ParseDuration(s)
	if err != nil {
		return 0
	}
	return v
}
