// Package app runs the console's cycle — read the repo, the clusters and the
// forges; rebuild the inventory; merge what is due; verify; alarm; report;
// reconcile — and serves the actions behind the console's buttons.
package app

import (
	"context"
	"errors"
	"fmt"
	"log"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/derio-net/cluster-update-fr/internal/alarm"
	"github.com/derio-net/cluster-update-fr/internal/cidiag"
	"github.com/derio-net/cluster-update-fr/internal/config"
	"github.com/derio-net/cluster-update-fr/internal/engine"
	"github.com/derio-net/cluster-update-fr/internal/forge"
	"github.com/derio-net/cluster-update-fr/internal/frankrepo"
	"github.com/derio-net/cluster-update-fr/internal/inventory"
	"github.com/derio-net/cluster-update-fr/internal/live"
	"github.com/derio-net/cluster-update-fr/internal/metrics"
	"github.com/derio-net/cluster-update-fr/internal/renovate"
	"github.com/derio-net/cluster-update-fr/internal/scrub"
	"github.com/derio-net/cluster-update-fr/internal/session"
	"github.com/derio-net/cluster-update-fr/internal/store"
	"github.com/derio-net/cluster-update-fr/internal/tracks"
	"github.com/derio-net/cluster-update-fr/internal/trust"
	"github.com/derio-net/cluster-update-fr/internal/verify"
)

// GitHubAPI is the GitHub surface the app uses (forge.GitHub implements it).
type GitHubAPI interface {
	engine.Forge
	OpenPRs(ctx context.Context) ([]forge.PR, error)
	PR(ctx context.Context, n int) (forge.PR, error)
	Statuses(ctx context.Context, sha string) ([]forge.Status, error)
	Releases(ctx context.Context, ownerRepo string) ([]string, error)
	PRCommits(ctx context.Context, n int) ([]forge.Commit, error)
	PRFiles(ctx context.Context, n int) ([]string, error)
	Compare(ctx context.Context, base, head string) ([]forge.ChangedFile, error)
	FileAt(ctx context.Context, path, ref string) ([]byte, bool, error)
	Branches(ctx context.Context, prefix string) ([]string, error)
	HasOpenPR(ctx context.Context, branch string) (bool, error)
	DeleteBranch(ctx context.Context, branch string) error
	LastPush(ctx context.Context, branch string) (forge.Push, error)
	CreateStatus(ctx context.Context, sha string, s forge.Status) error
	// GitHub Actions CI (ci_source: github-checks): read check-runs and
	// workflow runs, re-run failed jobs, tick Renovate's rebase box.
	CheckRuns(ctx context.Context, sha string) ([]forge.CheckRun, error)
	WorkflowRuns(ctx context.Context, sha string) ([]forge.WorkflowRun, error)
	RerunFailedJobs(ctx context.Context, run int64) error
	UpdatePRBody(ctx context.Context, n int, body string) error
}

// guardedForge routes every merge through the trust guard (re-verify, pin
// the head SHA); everything else goes straight to GitHub.
type guardedForge struct {
	GitHubAPI
	guard *trust.Guard
}

func (g guardedForge) Merge(ctx context.Context, n int, sha string) (string, error) {
	return g.guard.MergePR(ctx, n, sha)
}

// UntrustedPR is an update-looking PR the console refuses to act on.
type UntrustedPR struct {
	Number int
	Title  string
	Author string
	Reason string
}

// Sender posts to the #security topic.
type Sender interface {
	Send(ctx context.Context, text string) error
}

// App is the console.
type App struct {
	Cfg      *config.Config
	Repo     frankrepo.Source
	Frank    live.Getter
	Hop      live.Getter // nil: no Hop kubeconfig configured
	HopScan  func(ctx context.Context) ([]live.Report, error)
	GitHub   GitHubAPI
	Diag     cidiag.Forges // nil: CI recovery unavailable
	Store    *store.Store
	Launcher *session.Launcher
	Telegram Sender
	Smoke    func(ctx context.Context, s frankrepo.Smoke) verify.SmokeResult
	Ancestry verify.Ancestry
	Now      func() time.Time
	Log      *log.Logger

	once          sync.Once
	wireOnce      sync.Once
	outboxMu      sync.Mutex // serialises outbox flushes (sends happen outside the store lock)
	engine        *engine.Engine
	guard         *trust.Guard
	mu            sync.RWMutex
	view          View
	currentPolicy frankrepo.Policy // most recent scan, including the one in progress
	smoke         map[string]verify.SmokeResult
}

// GuidedStep is an OS step shown under Guided upgrades.
type GuidedStep struct {
	tracks.Step
	Session  *session.Record
	Rollback string
}

// RolloutView is a paused/aborted rollout with its cluster.
type RolloutView struct {
	Cluster string
	live.Rollout
	UpgradeID string
}

// View is the last cycle's result, rendered by the pages.
type View struct {
	Built      time.Time
	Decl       *frankrepo.Declarations
	Inventory  *inventory.Inventory
	Items      []engine.Item
	Untrusted  []UntrustedPR
	Suggested  []engine.Item
	Rollouts   []RolloutView
	Guided     []GuidedStep
	Omni       *inventory.Dependency
	Sessions   []session.Record
	Stranded   []session.Stranded // session pods with no record after a state reset (c1d-r9)
	SessionPRs []SessionPR        // session PRs waiting for the operator's merge
	// DeclRevision is the frank commit the declarations were read at ("" =
	// unknown); declOK says they loaded without error.
	DeclRevision string
	declOK       bool
	Alarms       []alarm.Record
	Updates      []store.Update
	History      []store.Event
	Errors       []string
	Warnings     []string
	LastScan     time.Time
	LastReport   time.Time
	ReportHour   int
}

const (
	blobAlarms = "alarms"
	blobReport = "report"
)

type reportState struct {
	LastReport time.Time `json:"last_report"`
	LastScan   time.Time `json:"last_scan"`
	LastItems  []string  `json:"last_items"`
}

func (a *App) now() time.Time {
	if a.Now == nil {
		return time.Now()
	}
	return a.Now()
}

func (a *App) logf(format string, args ...any) {
	if a.Log != nil {
		a.Log.Printf(format, args...)
	}
}

func (a *App) eng(policy frankrepo.Policy) *engine.Engine {
	a.wire()
	a.once.Do(func() {
		a.guard = &trust.Guard{Cfg: a.trustConfig()}
		var f engine.Forge
		if a.GitHub != nil {
			a.guard.API, a.guard.Merge = a.GitHub, a.GitHub.Merge
			// frank's main ruleset requires cluster-update/approved from the
			// console App: posted by the guard only after every merge-time
			// check passed, on the exact SHA the merge is then pinned to.
			gh := a.GitHub
			a.guard.Approve = func(ctx context.Context, sha string) error {
				return gh.CreateStatus(ctx, sha, forge.Status{Context: trust.ApprovedContext, State: "success",
					Description: "verified by cluster-update-fr at this SHA"})
			}
			// The approval is CI-gated too (p4-r2): the required CI of the
			// repo's declared ci_source must pass on exactly this head, read
			// again at merge time; anything else is no approval and no merge.
			a.guard.CIPassed = func(ctx context.Context, pr forge.PR) error {
				v, why := a.evaluateCI(ctx, pr, a.ciRequirement(a.enginePolicy()), pr.CreatedAt, a.now(), newCICache())
				if v != cidiag.Passed {
					return fmt.Errorf("required CI has not passed on %.8s: %s", pr.HeadSHA, why)
				}
				return nil
			}
			f = guardedForge{GitHubAPI: a.GitHub, guard: a.guard}
		}
		a.engine = &engine.Engine{Forge: f, Ledger: a.Store, Now: a.now, BaseBranch: a.Cfg.FrankRef}
		if a.Diag != nil || a.GitHub != nil {
			web := a.Cfg.GiteaURL
			a.engine.Diagnose = func(ctx context.Context, pr forge.PR) cidiag.Diagnosis {
				req := a.ciRequirement(a.enginePolicy())
				switch {
				case req.Source == cidiag.SourceGitHubChecks && a.GitHub != nil:
					return cidiag.DiagnoseChecks(ctx, a.GitHub, pr, req, a.Cfg.FrankRepo)
				case req.Source == cidiag.SourceGiteaStatuses && a.Diag != nil:
					return cidiag.Diagnose(ctx, a.Diag, pr, web)
				}
				return cidiag.Diagnosis{Cause: cidiag.Unknown, Detail: "no CI recovery for ci_source " + strconv.Quote(req.Source)}
			}
			a.engine.Act = func(ctx context.Context, pr forge.PR, d cidiag.Diagnosis) (cidiag.Action, error) {
				switch src := a.enginePolicy().CISource; {
				case src == cidiag.SourceGitHubChecks && a.GitHub != nil:
					return cidiag.RecoverChecks(ctx, a.GitHub, pr, d)
				case src == cidiag.SourceGiteaStatuses && a.Diag != nil:
					return cidiag.Recover(ctx, a.Diag, pr, d, web)
				}
				return cidiag.Action{}, cidiag.ErrNeedsOperator
			}
		}
	})
	// Scans install local inventory and diff callbacks. Button clicks must
	// not mutate that engine or replace the scan's merge-time CI policy.
	e := *a.engine
	e.Policy = policy
	return &e
}

// wire connects the launcher's end hook once: whatever ends a session
// (operator, lifecycle, finish, reconciler) drops its merge requests.
func (a *App) wire() {
	a.wireOnce.Do(func() {
		if a.Launcher != nil {
			a.Launcher.SetOnEnd(a.clearSessionPRs)
		}
	})
}

func (a *App) trustConfig() trust.Config {
	return trust.Config{Repo: a.Cfg.FrankRepo, RenovateBot: a.Cfg.RenovateBot, ConsoleBot: a.Cfg.ConsoleBot, Committers: a.Cfg.TrustedCommitters,
		BaseBranch: a.Cfg.FrankRef, SessionBot: a.Cfg.SessionBot}
}

// headPushedAt is when the PR's CURRENT head was pushed (the repository
// activity API), which is when CI should start — not the PR's updated_at,
// which any comment or label moves (c1c-r9). Unreadable, or a record for
// another SHA: the PR's creation time, which errs toward "held — CI",
// never toward waiting forever.
func (a *App) headPushedAt(ctx context.Context, p forge.PR, cache map[string]time.Time) time.Time {
	if t, ok := cache[p.HeadSHA]; ok {
		return t
	}
	at := p.CreatedAt
	if a.GitHub != nil {
		if push, err := a.GitHub.LastPush(ctx, p.HeadRef); err == nil && push.After == p.HeadSHA && !push.At.IsZero() {
			at = push.At
		}
	}
	cache[p.HeadSHA] = at
	return at
}

// ciRequirement: the contexts frank's update-policy.yaml declares as
// required (default: every bridge context), posted only by the status
// bridge (STATUS_CREATOR_LOGINS; unset = nothing passes). Statuses created by
// the console's own bot never count (c1d-r12), even if it is listed: the
// console must never satisfy its own CI gate (its re-forwards are only a
// visible copy for the PR page).
func (a *App) ciRequirement(p frankrepo.Policy) cidiag.Requirement {
	req := cidiag.Requirement{Source: p.CISource, Contexts: p.RequiredCIContexts, Creators: append([]string(nil), a.Cfg.StatusCreators...)}
	for _, c := range p.RequiredCIChecks {
		req.Checks = append(req.Checks, cidiag.CheckRef{Workflow: c.Workflow, Name: c.Name, Invalid: c.Invalid})
	}
	if a.Cfg.ConsoleBot != "" {
		req.Excluded = []string{a.Cfg.ConsoleBot}
	}
	return req
}

// withWorkflowFiles names, on each workflow-change item, the .github/ files
// its head changes (shown with the PR link under Needs action).
func withWorkflowFiles(items []engine.Item, c *ciCache) []engine.Item {
	for i := range items {
		if items[i].OperatorMerge() {
			items[i].WorkflowFiles = c.workflow[items[i].PR.HeadSHA]
		}
	}
	return items
}

func (a *App) enginePolicy() frankrepo.Policy {
	a.mu.RLock()
	defer a.mu.RUnlock()
	return a.currentPolicy
}

type ciCache struct {
	statuses map[string][]forge.Status
	checks   map[string]cidiag.Evidence
	workflow map[string][]string // head SHA → changed .github/ files
}

func newCICache() *ciCache {
	return &ciCache{statuses: map[string][]forge.Status{}, checks: map[string]cidiag.Evidence{}, workflow: map[string][]string{}}
}

// evaluateCI is the CI verdict for PR p's head under req, by the repo's
// declared ci_source (p4-r2): github-checks reads GitHub Actions check-runs,
// gitea-statuses reads the bridged commit statuses. An unknown or unset
// source, or an unreadable forge, never passes.
func (a *App) evaluateCI(ctx context.Context, p forge.PR, req cidiag.Requirement, headAt, now time.Time, c *ciCache) (cidiag.Verdict, string) {
	if !cidiag.KnownSource(req.Source) {
		return cidiag.Pending, "ci_source " + strconv.Quote(req.Source) + " is not github-checks or gitea-statuses: nothing passes"
	}
	if a.GitHub == nil {
		return cidiag.Pending, "GitHub unavailable: CI unknown"
	}
	st, ok := c.statuses[p.HeadSHA]
	if !ok {
		var err error
		if st, err = a.GitHub.Statuses(ctx, p.HeadSHA); err != nil {
			return cidiag.Pending, "statuses unreadable"
		}
		c.statuses[p.HeadSHA] = st
	}
	if req.Source == cidiag.SourceGiteaStatuses {
		return cidiag.Evaluate(st, headAt, now, a.Cfg.CITimeout, req)
	}
	// The workflow that ran must be the base branch's (p4-r2b): a head that
	// changes anything under .github/ ran CI it wrote itself, so none of its
	// results count. That is not a CI failure: the item becomes "needs
	// operator merge — workflow change" (never merged, retried or alarmed).
	wf, ok := c.workflow[p.HeadSHA]
	if !ok {
		base := p.BaseRef
		if base == "" {
			base = a.Cfg.FrankRef
		}
		changed, err := a.GitHub.Compare(ctx, base, p.HeadSHA)
		if err != nil {
			return cidiag.Pending, "diff unreadable: cannot tell whether the PR changes its own CI"
		}
		wf = []string{}
		for _, f := range changed {
			for _, n := range []string{f.Name, f.Previous} {
				if strings.HasPrefix(n, ".github/") {
					wf = append(wf, n)
				}
			}
		}
		c.workflow[p.HeadSHA] = wf
	}
	if len(wf) > 0 {
		return cidiag.WorkflowChange, "changes " + strings.Join(wf, ", ") + ": needs operator merge on GitHub — the console never merges a PR that changes its own CI"
	}
	ev, ok := c.checks[p.HeadSHA]
	if !ok {
		var err error
		ev = cidiag.Evidence{SHA: p.HeadSHA, Repo: a.Cfg.FrankRepo, Statuses: st}
		if ev.CheckRuns, err = a.GitHub.CheckRuns(ctx, p.HeadSHA); err != nil {
			return cidiag.Pending, "check-runs unreadable"
		}
		if ev.Workflows, err = a.GitHub.WorkflowRuns(ctx, p.HeadSHA); err != nil {
			return cidiag.Pending, "workflow runs unreadable"
		}
		c.checks[p.HeadSHA] = ev
	}
	return cidiag.EvaluateChecks(ev, headAt, now, a.Cfg.CITimeout, req)
}

// trusted keeps the items whose PR passes every trust condition, lists the
// rest as untrusted, and hands the verified scopes to the merge guard.
func (a *App) trusted(ctx context.Context, items []engine.Item, cache map[string]error) ([]engine.Item, []UntrustedPR) {
	if a.GitHub == nil {
		return nil, nil
	}
	cfg := a.trustConfig()
	scopes := map[int]trust.Scope{}
	check := func(it engine.Item, scope trust.Scope) error {
		key := fmt.Sprintf("%d@%s", it.PR.Number, it.PR.HeadSHA)
		if err, ok := cache[key]; ok {
			return err
		}
		err := cfg.Check(ctx, a.GitHub, it.PR, scope)
		cache[key] = err
		return err
	}
	var kept []engine.Item
	var bad []UntrustedPR
	refuse := func(it engine.Item, err error) {
		bad = append(bad, UntrustedPR{Number: it.PR.Number, Title: trust.Title(it.PR.Title), Author: trust.Title(it.PR.Author), Reason: scrub.String(err.Error())})
	}
	for _, it := range items {
		if it.Batch {
			continue
		}
		scope := trust.ScopeFor(it)
		if it.OperatorMerge() {
			// A PR changing .github/ is shown for the operator to merge on
			// GitHub only if every other trust condition holds (author,
			// signatures, push actor, base, no fork, files otherwise in
			// scope). Its scope is never handed to the merge guard, so the
			// console cannot merge it (and its CI gate refuses it too).
			scope.Known = true
			scope.Sensitive = append(scope.Sensitive, ".github/")
			if err := check(it, scope); err != nil {
				refuse(it, err)
				continue
			}
			kept = append(kept, it)
			continue
		}
		if err := check(it, scope); err != nil {
			refuse(it, err)
			continue
		}
		scopes[it.PR.Number] = scope
		kept = append(kept, it)
	}
	for _, it := range items {
		if !it.Batch {
			continue
		}
		var member []trust.Scope
		var err error
		for _, n := range engine.BatchMembers(it.PR.Body) {
			sc, ok := scopes[n]
			if !ok {
				err = fmt.Errorf("batch member #%d is not an open, trusted Renovate PR", n)
				break
			}
			member = append(member, sc)
		}
		if err == nil && len(member) == 0 {
			err = errors.New("batch PR lists no members")
		}
		scope := trust.Union(member...)
		if err == nil {
			err = check(it, scope)
		}
		if err != nil {
			refuse(it, err)
			continue
		}
		scopes[it.PR.Number] = scope
		kept = append(kept, it)
	}
	a.guard.SetScopes(scopes)
	return kept, bad
}

// View returns the last cycle's view.
func (a *App) View() View {
	a.mu.RLock()
	v := a.view
	a.mu.RUnlock()
	if a.Store != nil {
		v.SessionPRs = a.sessionPRs() // live: a request shows at once
	}
	return v
}

// Cycle runs one full pass. Every source fails alone: what cannot be read
// shows as unknown and the rest of the cycle still runs.
func (a *App) Cycle(ctx context.Context) View {
	a.wire()
	now := a.now()
	v := View{Built: now, ReportHour: a.Cfg.ReportHour}
	fail := func(what string, err error) {
		v.Errors = append(v.Errors, what+": "+scrub.String(err.Error()))
	}

	// Pin the repo to one commit when the source can, so the declarations
	// are known to come from exactly that revision (sec2-8).
	src, declRev := a.Repo, ""
	if p, ok := a.Repo.(frankrepo.Pinner); ok {
		if ps, rev, perr := p.Pin(ctx); perr != nil {
			fail("frank repo revision", perr)
		} else {
			src, declRev = ps, rev
		}
	}
	decl, err := frankrepo.Load(ctx, src)
	declOK := err == nil
	if err != nil {
		fail("frank repo", err)
	}
	if decl == nil {
		decl = &frankrepo.Declarations{}
	}
	if decl.Errors[frankrepo.FrankVersionsPath] != "" || decl.Errors[frankrepo.HopVersionsPath] != "" {
		declOK = false
	}
	v.DeclRevision, v.declOK = declRev, declOK
	for p, e := range decl.Errors {
		v.Errors = append(v.Errors, p+": "+e)
	}
	v.Decl = decl

	var frank, hop *live.Snapshot
	if a.Frank != nil {
		frank = live.Read(ctx, a.Frank, "frank", live.Options{Rollouts: true, Vulns: true})
		for s, e := range frank.Errors {
			v.Errors = append(v.Errors, "frank "+s+": "+e)
		}
	}
	hopScanned := false
	if a.Hop != nil {
		hop = live.Read(ctx, a.Hop, "hop", live.Options{Rollouts: true})
		for s, e := range hop.Errors {
			v.Errors = append(v.Errors, "hop "+s+": "+e)
		}
		if !hop.OK("nodes") {
			hop = nil
		}
	}
	if hop != nil && a.HopScan != nil {
		if reps, err := a.HopScan(ctx); err != nil {
			fail("hop scan", err)
		} else {
			hop.Vulns, hopScanned = reps, len(reps) > 0
		}
	}
	omniRunning, omniErr := "", ""
	if a.Cfg.OmniStatusFile != "" {
		if ov, err := live.OmniVersion(a.Cfg.OmniStatusFile); err != nil {
			omniErr = scrub.String(err.Error())
		} else {
			omniRunning = ov
		}
	}

	var prs []forge.PR
	prsOK := false // the open-PR list is complete: only then may "missing" mean "closed"
	if a.GitHub != nil {
		if prs, err = a.GitHub.OpenPRs(ctx); err != nil {
			fail("github pull requests", err)
			prs = nil
		} else {
			prsOK = true
		}
	}
	rel := a.releases(ctx, &v)
	latest := map[string]string{}
	if t := tracks.Sorted(rel.Talos); len(t) > 0 {
		latest[inventory.KindTalos] = strings.TrimPrefix(t[len(t)-1], "v")
	}
	if k := tracks.Sorted(rel.Kubernetes); len(k) > 0 {
		latest[inventory.KindKubernetes] = strings.TrimPrefix(k[len(k)-1], "v")
	}
	if o := tracks.Sorted(rel.Omni); len(o) > 0 {
		latest[inventory.KindOmni] = o[len(o)-1]
	}
	a.mu.Lock()
	a.currentPolicy = decl.Policy
	a.mu.Unlock()
	e := a.eng(decl.Policy)
	inv := inventory.Build(inventory.Input{Decl: decl, Frank: frank, Hop: hop, OmniRunning: omniRunning, OmniErr: omniErr,
		Latest: latestFromPRs(prs, latest), SessionNamespace: a.Cfg.SessionNamespace})
	v.Inventory = inv
	for i := range inv.Deps {
		if inv.Deps[i].Kind == inventory.KindOmni {
			v.Omni = &inv.Deps[i]
		}
	}
	e.Inventory = func() *inventory.Inventory { return inv }
	// The update type comes from the diff at the head SHA, never the PR
	// body, which anyone with pull-requests:write can edit (c1d-r3).
	diffTypes := map[string][2]string{}
	e.DiffType = func(p forge.PR) (string, string) {
		if r, ok := diffTypes[p.HeadSHA]; ok {
			return r[0], r[1]
		}
		t, why := "", "diff unreadable"
		if a.GitHub != nil {
			if changed, err := a.GitHub.Compare(ctx, p.BaseRef, p.HeadSHA); err == nil {
				var patches []string
				for _, c := range changed {
					patches = append(patches, c.Patch)
				}
				t, why = renovate.DiffUpdateType(patches)
			} else {
				why = "diff unreadable: " + scrub.String(err.Error())
			}
		}
		diffTypes[p.HeadSHA] = [2]string{t, why}
		return t, why
	}

	ci := newCICache()
	pushes := map[string]time.Time{}
	verdict := func(p forge.PR) (cidiag.Verdict, string) {
		// Without the policy, the required CI contexts are unknown: CI
		// cannot pass (sec2-10) rather than falling back to a weaker default.
		if !v.declOK || decl.Errors[frankrepo.PolicyPath] != "" {
			return cidiag.Pending, "update policy unreadable: required CI unknown, nothing merges"
		}
		req := a.ciRequirement(decl.Policy)
		id := engine.ItemID(p.Number)
		if strings.HasPrefix(p.HeadRef, engine.BatchBranchPrefix) {
			id = engine.BatchID(p.Number)
		}
		req.Since = a.Store.RetriedAt(id) // after a retry, only newer results count
		return a.evaluateCI(ctx, p, req, a.headPushedAt(ctx, p, pushes), now, ci)
	}
	trustCache := map[string]error{}
	items, untrusted := a.trusted(ctx, withWorkflowFiles(e.Build(prs, verdict), ci), trustCache)
	v.Untrusted = untrusted
	for _, it := range items {
		u := store.Update{ID: it.ID, Title: it.PR.Title, Cluster: it.Cluster, Kind: it.Kind, Name: it.Name, From: it.From, To: it.To,
			Path: it.Path, PR: it.PR.Number, Rollback: it.Rollback, OperatorMerge: it.OperatorMerge()}
		if it.App != "" {
			u.Apps = []string{it.App}
		}
		if it.Batch {
			u.Kind = "batch"
		}
		a.Store.Track(u)
	}
	if err := e.Tick(ctx, items); err != nil {
		fail("merge", err)
	}
	items, _ = a.trusted(ctx, withWorkflowFiles(e.Build(prs, verdict), ci), trustCache) // states after this tick's merges/holds
	v.Items = items
	v.Suggested = engine.SuggestBatch(items)

	a.verify(ctx, decl, frank, hop, &v)
	a.rollouts(frank, hop, &v)
	v.Guided = a.guided(decl, rel)

	a.alarms(ctx, inv, frank, hop, hopScanned, &v)
	a.reconcile(ctx, prs, prsOK, frank, &v)
	if a.Launcher != nil {
		for _, end := range a.Launcher.Tick(ctx) {
			a.logf("session %s ended: %s", end.ID, end.Outcome)
			a.sessionOutcome(end.ID, truncateRunes(end.Outcome, 300))
		}
		v.Warnings = append(v.Warnings, a.sessionAlarms(ctx)...)
		// Routine lifetime warnings are console-only (c1c-r19): only the hard
		// ceiling / step caps alarm in #security (sessionAlarms above). The
		// warning is shown every cycle while it holds, not once.
		_ = a.Launcher.Warnings()
		v.Sessions = a.Launcher.Sessions()
		v.Stranded = a.Launcher.Stranded()
		for _, s := range v.Sessions {
			if s.Warned && s.StepRunning {
				v.Warnings = append(v.Warnings, fmt.Sprintf("session %s passed its %s maximum lifetime while step %q is running; it ends after the step (hard ceiling %s)",
					s.ID, a.Launcher.MaxLifetime, trust.Title(s.StepName), a.Launcher.HardCeiling))
			}
		}
	}
	rs := reportState{}
	a.Store.GetBlob(blobReport, &rs)
	// last_scan = the vulnerability reports were READ (c1c-r14); a pod read
	// says nothing about the scanner, and frank's dead-man rule keys on it.
	if frank != nil && frank.OK("vulnerabilityreports") {
		rs.LastScan = now
	}
	a.report(ctx, items, &v, &rs)
	_ = a.Store.PutBlob(blobReport, rs)
	v.LastScan, v.LastReport = rs.LastScan, rs.LastReport

	v.Updates = a.Store.Updates()
	v.History = a.Store.History("")
	if len(v.History) > 200 {
		v.History = v.History[:200]
	}
	if a.Store.Warning != "" {
		v.Warnings = append(v.Warnings, a.Store.Warning)
	}
	if err := a.Store.Save(); err != nil {
		fail("state save", err)
	}
	sort.Strings(v.Errors)
	a.mu.Lock()
	a.view = v
	a.mu.Unlock()
	return v
}

type releaseSet struct{ Talos, Kubernetes, Omni []string }

func (a *App) releases(ctx context.Context, v *View) releaseSet {
	var r releaseSet
	if a.GitHub == nil {
		return r
	}
	for _, x := range []struct {
		repo string
		dst  *[]string
	}{{"siderolabs/talos", &r.Talos}, {"kubernetes/kubernetes", &r.Kubernetes}, {"siderolabs/omni", &r.Omni}} {
		tags, err := a.GitHub.Releases(ctx, x.repo)
		if err != nil {
			v.Errors = append(v.Errors, "releases "+x.repo+": "+scrub.String(err.Error()))
			continue
		}
		*x.dst = tags
	}
	return r
}

// latestFromPRs adds each open Renovate update's target as the dependency's
// latest known version.
func latestFromPRs(prs []forge.PR, base map[string]string) map[string]string {
	out := map[string]string{}
	for k, v := range base {
		out[k] = v
	}
	for _, p := range prs {
		for _, d := range parseDeps(p) {
			name := d.Name
			if strings.Contains(name, "/") || strings.Contains(name, ".") {
				name, _ = live.SplitImage(live.NormalizeImage(d.Name))
			}
			if _, ok := out[name]; !ok {
				out[name] = d.To
			}
		}
	}
	return out
}

// verify advances merged/applied updates (R16).
func (a *App) verify(ctx context.Context, decl *frankrepo.Declarations, frank, hop *live.Snapshot, v *View) {
	if a.smoke == nil {
		a.smoke = map[string]verify.SmokeResult{}
	}
	for _, u := range a.Store.Updates() {
		if u.RevertSHA != "" && u.State != store.RolledBack {
			a.verifyRevert(ctx, decl, frank, hop, u, v)
			continue
		}
		if u.State != store.Merged && u.State != store.Applied {
			continue
		}
		var out verify.Outcome
		switch u.Kind {
		case inventory.KindTalos, inventory.KindKubernetes:
			snap, cv := frank, decl.Frank
			if u.Cluster == "hop" {
				snap, cv = hop, decl.Hop
			}
			if why := a.osDeclared(ctx, cv, u, v); why != "" {
				_ = a.Store.Edit(u.ID, func(x *store.Update) { x.Verification = why })
				continue
			}
			out = verify.OS(cv, snap, a.clusterSmoke(ctx, decl, u.Cluster))
		case inventory.KindOmni:
			continue // operator runbook: tracked, not verified here
		case "batch":
			out = batchOutcome(a.Store, u)
		default:
			snap := frank
			if u.Cluster == "hop" {
				snap = hop
			}
			var res map[string]verify.SmokeResult
			if u.State == store.Applied {
				res = a.workloadSmoke(ctx, decl, u)
			}
			if len(u.Apps) == 0 {
				continue // batch / unattributed: shown as rolled out, unverified
			}
			out = verify.Workload(ctx, verify.WorkloadInput{Apps: u.Apps, MergeSHA: u.MergeSHA, Repo: a.Cfg.FrankRepo,
				Snapshot: snap, Ancestry: a.Ancestry, Smoke: res})
		}
		set := func(x *store.Update) {
			if out.Rollout != "" {
				x.Rollout = out.Rollout
			}
			if out.To == verify.OutcomeVerified || out.To == verify.OutcomeFailed {
				x.Verification = out.Reason
			}
		}
		switch out.To {
		case verify.OutcomeApplied:
			if u.State == store.Merged {
				_ = a.Store.Transition(u.ID, store.Applied, "verifier", "", set)
			}
		case verify.OutcomeVerified:
			if u.State == store.Merged {
				_ = a.Store.Transition(u.ID, store.Applied, "verifier", "", set)
			}
			_ = a.Store.Transition(u.ID, store.Verified, "verifier", "", set)
		case verify.OutcomeFailed:
			if u.State == store.Merged {
				_ = a.Store.Transition(u.ID, store.Applied, "verifier", "", set)
			}
			_ = a.Store.Transition(u.ID, store.Failed, "verifier", out.Reason, set)
		}
	}
}

// verifyRevert: an update is ROLLED BACK only once its revert PR is merged
// and the revert is applied and verified like any update (c1c-r12): for
// workloads ArgoCD's last sync operation contains the revert commit and the
// smoke checks pass; for OS steps the nodes run the (reverted) declared
// version. Until then the update keeps its state and says so.
func (a *App) verifyRevert(ctx context.Context, decl *frankrepo.Declarations, frank, hop *live.Snapshot, u store.Update, v *View) {
	snap, cv := frank, decl.Frank
	if u.Cluster == "hop" {
		snap, cv = hop, decl.Hop
	}
	var out verify.Outcome
	switch u.Kind {
	case inventory.KindTalos, inventory.KindKubernetes:
		if why := a.osDeclared(ctx, cv, u, v); why != "" {
			out = verify.Outcome{To: verify.OutcomeWaiting, Reason: why}
			break
		}
		out = verify.OS(cv, snap, a.clusterSmoke(ctx, decl, u.Cluster))
	default:
		check := func(member store.Update) verify.Outcome {
			if len(member.Apps) == 0 {
				return verify.Outcome{To: verify.OutcomeWaiting, Reason: "no recorded applications for " + member.ID}
			}
			snapshot := frank
			if member.Cluster == "hop" {
				snapshot = hop
			}
			return verify.Workload(ctx, verify.WorkloadInput{Apps: member.Apps, MergeSHA: u.RevertSHA, Repo: a.Cfg.FrankRepo,
				Snapshot: snapshot, Ancestry: a.Ancestry, Smoke: a.workloadSmoke(ctx, decl, member)})
		}
		if len(u.Members) == 0 {
			out = check(u)
		}
		for _, id := range u.Members {
			member, ok := a.Store.Get(id)
			if !ok {
				out = verify.Outcome{To: verify.OutcomeWaiting, Reason: "missing batch member " + id}
				break
			}
			out = check(member)
			if out.To != verify.OutcomeVerified {
				break
			}
		}
	}
	if out.To == verify.OutcomeVerified {
		_ = a.Store.Transition(u.ID, store.RolledBack, "verifier", fmt.Sprintf("revert PR #%d merged and verified", u.RevertPR), func(x *store.Update) {
			x.Rollout, x.Verification = out.Rollout, "revert verified: "+out.Reason
		})
		return
	}
	_ = a.Store.Edit(u.ID, func(x *store.Update) { x.Verification = "revert merged, not yet verified: " + out.Reason })
}

func (a *App) workloadSmoke(ctx context.Context, decl *frankrepo.Declarations, u store.Update) map[string]verify.SmokeResult {
	res := make(map[string]verify.SmokeResult, len(u.Apps))
	for _, app := range u.Apps {
		if s, ok := decl.Smoke[u.Cluster+"/"+app]; ok && a.Smoke != nil {
			res[app] = a.Smoke(ctx, s)
		} else {
			res[app] = verify.SmokeResult{App: app}
		}
	}
	return res
}

// Verify against the exact declaration commit or a descendant, never a
// pre-merge snapshot or a later step that superseded the intended version.
func (a *App) osDeclared(ctx context.Context, cv frankrepo.ClusterVersions, u store.Update, v *View) string {
	sha, version := u.MergeSHA, cv.Talos
	if u.Kind == inventory.KindKubernetes {
		version = cv.Kubernetes
	}
	if u.RevertSHA != "" {
		sha = u.RevertSHA
	}
	same := strings.TrimPrefix(version, "v") == strings.TrimPrefix(u.To, "v")
	switch {
	case !v.declOK:
		return "declarations did not load cleanly"
	case v.DeclRevision == "":
		return "declarations were not read at a known commit"
	case cv.Talos == "" || cv.Kubernetes == "":
		return "the cluster's versions are not declared"
	case sha == "" || u.To == "" || (u.Cluster != "frank" && u.Cluster != "hop"):
		return "unknown OS step, cluster or merge commit"
	case u.RevertSHA == "" && !same:
		return "the declared version does not match the step target " + u.To
	case u.RevertSHA != "" && same:
		return "the declared version is still the reverted one (" + u.To + ")"
	}
	if v.DeclRevision != sha {
		if a.Ancestry == nil {
			return "cannot check that the declarations contain the merge"
		}
		ok, err := a.Ancestry.Contains(ctx, sha, v.DeclRevision)
		if err != nil || !ok {
			return fmt.Sprintf("declarations at %.8s do not contain the merge %.8s yet", v.DeclRevision, sha)
		}
	}
	return ""
}

// batchOutcome verifies a batch through its members, each verified on its
// own app and cluster (c1c-r3): verified when every member is, failed when
// any member failed (naming it), else still rolling out.
func batchOutcome(st *store.Store, b store.Update) verify.Outcome {
	if len(b.Members) == 0 {
		return verify.Outcome{To: verify.OutcomeWaiting, Reason: "batch has no recorded members"}
	}
	done, applied := 0, 0
	var summaries []string
	for _, id := range b.Members {
		m, ok := st.Get(id)
		switch {
		case !ok:
			return verify.Outcome{To: verify.OutcomeWaiting, Reason: "member " + id + " unknown"}
		case m.State == store.Failed || m.State == store.RolledBack:
			return verify.Outcome{To: verify.OutcomeFailed, Reason: fmt.Sprintf("member %s (%s) %s: %s", id, m.Title, m.State, m.Reason)}
		case m.State == store.Verified:
			done++
			applied++
			summaries = append(summaries, id+": "+m.Verification)
		case m.State == store.Applied:
			applied++
		}
	}
	switch {
	case done == len(b.Members):
		return verify.Outcome{To: verify.OutcomeVerified, Rollout: fmt.Sprintf("%d members applied", applied), Reason: strings.Join(summaries, "; ")}
	case applied == len(b.Members):
		return verify.Outcome{To: verify.OutcomeApplied, Rollout: fmt.Sprintf("%d members applied", applied)}
	}
	return verify.Outcome{To: verify.OutcomeWaiting, Reason: fmt.Sprintf("%d of %d members verified", done, len(b.Members))}
}

func (a *App) clusterSmoke(ctx context.Context, decl *frankrepo.Declarations, cluster string) []verify.SmokeResult {
	var out []verify.SmokeResult
	if a.Smoke == nil {
		return out
	}
	dir := frankrepo.SmokeDir + "/" + cluster
	for p := range decl.Errors {
		if p == dir || strings.HasPrefix(p, dir+"/") {
			return nil
		}
	}
	for _, p := range decl.Missing {
		if strings.HasPrefix(p, dir+"/") {
			return nil
		}
	}
	names := make([]string, 0, len(decl.Smoke))
	for n := range decl.Smoke {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		if s := decl.Smoke[n]; s.Cluster == cluster {
			out = append(out, a.Smoke(ctx, s))
		}
	}
	return out
}

func (a *App) rollouts(frank, hop *live.Snapshot, v *View) {
	for _, c := range []struct {
		name string
		snap *live.Snapshot
	}{{"frank", frank}, {"hop", hop}} {
		for _, r := range verify.RolloutDecisions(c.snap) {
			v.Rollouts = append(v.Rollouts, RolloutView{Cluster: c.name, Rollout: r, UpgradeID: rolloutID(c.name, r)})
		}
	}
}

func rolloutID(cluster string, r live.Rollout) string {
	id := "rollout-" + cluster + "-" + r.Namespace + "-" + r.Name
	if len(id) > 63 {
		id = strings.TrimRight(id[:63], "-.")
	}
	return id
}

func (a *App) guided(decl *frankrepo.Declarations, rel releaseSet) []GuidedStep {
	var out []GuidedStep
	for _, c := range []struct {
		name string
		cv   frankrepo.ClusterVersions
	}{{"frank", decl.Frank}, {"hop", decl.Hop}} {
		for _, s := range tracks.Next(c.name, c.cv, tracks.Releases{Talos: rel.Talos, Kubernetes: rel.Kubernetes}, decl.Matrix) {
			g := GuidedStep{Step: s, Rollback: engine.Rollback(engine.Item{Kind: s.Kind, Cluster: s.Cluster, Path: frankrepo.PathSession,
				UpdateType: map[bool]string{true: "minor", false: "patch"}[s.OneWay]})}
			if a.Launcher != nil {
				if r, ok := a.Launcher.Get(s.ID); ok {
					g.Session = &r
				}
			}
			out = append(out, g)
		}
	}
	return out
}

// --- alarms and report ------------------------------------------------------

func (a *App) alarms(ctx context.Context, inv *inventory.Inventory, frank, hop *live.Snapshot, hopScanned bool, v *View) {
	var findings []alarm.Finding
	for _, d := range inv.Deps {
		for _, vu := range d.Vulns {
			findings = append(findings, alarm.Finding{Cluster: d.Cluster, Component: d.ID, Image: d.Name + ":" + d.Running, Vuln: vu})
		}
	}
	complete := func(s *live.Snapshot) bool {
		return s != nil && s.OK("applications") && s.OK("pods")
	}
	scanned := map[string]bool{
		"frank": complete(frank) && frank.OK("vulnerabilityreports"),
		"hop":   complete(hop) && hopScanned,
	}
	prev := map[string]alarm.Record{}
	a.Store.GetBlob(blobAlarms, &prev)
	next, fired := alarm.Evaluate(prev, findings, scanned, a.now())
	_ = a.Store.PutBlob(blobAlarms, next)

	var texts []string
	for _, f := range fired {
		texts = append(texts, alarm.FormatAlarm(f, a.Cfg.ConsoleURL))
	}
	a.enqueue(true, texts...)
	a.flushOutbox(ctx)
	for _, r := range next {
		if r.State != alarm.StateResolved {
			v.Alarms = append(v.Alarms, r)
		}
	}
	sort.Slice(v.Alarms, func(i, j int) bool {
		if live.SeverityRank(v.Alarms[i].Severity) != live.SeverityRank(v.Alarms[j].Severity) {
			return live.SeverityRank(v.Alarms[i].Severity) > live.SeverityRank(v.Alarms[j].Severity)
		}
		return v.Alarms[i].VulnID < v.Alarms[j].VulnID
	})
}

// sessionAlarms sends the launcher's security alarms (a session ended at the
// hard ceiling or step cap, a foreign object under a session's name) to
// #security. One that cannot be sent goes to the alarm outbox and is retried
// with the vulnerability alarms; none is ever dropped silently.
func (a *App) sessionAlarms(ctx context.Context) []string {
	if a.Launcher == nil {
		return nil
	}
	// The launcher queued each alarm in the outbox together with its de-dup
	// key (c1d-r7); here they are only logged, shown and flushed.
	msgs := a.Launcher.Alarms()
	for _, m := range msgs {
		a.logf("security alarm: %s", m)
	}
	a.flushOutbox(ctx)
	return msgs
}

func (a *App) sendErr(ctx context.Context, text string) error {
	if a.Telegram == nil {
		return errors.New("telegram: not configured")
	}
	return a.Telegram.Send(ctx, text)
}

func (a *App) send(ctx context.Context, text string) {
	if err := a.sendErr(ctx, text); err != nil {
		a.logf("telegram: %v", err)
	}
}

func (a *App) report(ctx context.Context, items []engine.Item, v *View, rs *reportState) {
	if !alarm.Due(rs.LastReport, a.now(), a.Cfg.ReportHour) {
		return
	}
	s := alarm.Summary{Rollouts: len(v.Rollouts)}
	prev := map[string]bool{}
	for _, id := range rs.LastItems {
		prev[id] = true
	}
	var ids []string
	for _, it := range items {
		ids = append(ids, it.ID)
		if !prev[it.ID] {
			s.NewSinceLast++
			if len(s.Lines) < 5 {
				s.Lines = append(s.Lines, fmt.Sprintf("%s %s → %s (%s)", it.Name, it.From, it.To, it.Path))
			}
		}
		switch {
		case it.Security:
			s.Security++
		case it.State == engine.StateHeldCI || it.State == engine.StateFailedCI:
			s.HeldCI++
		case it.State == engine.StateBatch:
			s.Batch++
		case it.State == engine.StateCountdown || it.State == engine.StateReady:
			s.Countdowns++
		case it.Path == frankrepo.PathSession || it.Path == frankrepo.PathOperatorRunbook:
			s.Guided++
		}
	}
	s.Guided += len(v.Guided)
	s.Total = s.Security + s.Batch + s.Countdowns + s.Guided + s.HeldCI + s.Rollouts
	if err := a.sendErr(ctx, alarm.FormatReport(s, a.Cfg.ConsoleURL)); err != nil {
		a.logf("daily report not sent: %v", err)
		return // last-report stays old: frank's dead-man rule sees it
	}
	rs.LastReport, rs.LastItems = a.now(), ids
}

func (a *App) reconcile(ctx context.Context, prs []forge.PR, prsOK bool, frank *live.Snapshot, v *View) {
	if a.GitHub == nil {
		return
	}
	open := map[int]bool{}
	for _, p := range prs {
		open[p.Number] = true
	}
	// Fail closed: a PR is "closed" only when GitHub itself said so for that
	// PR just now. An unreadable list or PR leaves the update as it is.
	merged := map[int]string{}
	closed := map[int]bool{}
	for _, u := range a.Store.Updates() {
		if prsOK && (u.State == store.Pending || u.State == store.Approved || u.State == store.Held) && u.PR > 0 && !open[u.PR] {
			if p, err := a.GitHub.PR(ctx, u.PR); err == nil && p.Number == u.PR {
				switch {
				case p.Merged:
					merged[u.PR] = p.MergeCommitSHA
				case p.State == "closed":
					closed[u.PR] = true
				}
			}
		}
		// A revert PR merged outside the console still has to be verified.
		if prsOK && u.RevertPR > 0 && u.RevertSHA == "" && !open[u.RevertPR] {
			if p, err := a.GitHub.PR(ctx, u.RevertPR); err == nil && p.Number == u.RevertPR {
				switch {
				case p.Merged:
					_ = a.Store.MarkRevertMerged(u.ID, p.MergeCommitSHA, "reconciler")
				case p.State == "closed": // closed unmerged: a new revert may be opened (sec2-9)
					_ = a.Store.ClearRevert(u.ID, "reconciler", fmt.Sprintf("revert PR #%d was closed without merging", u.RevertPR))
				}
			}
		}
	}
	var pods []live.Pod
	if frank != nil && frank.OK("pods") {
		for _, p := range frank.Pods {
			if p.Namespace == a.Cfg.SessionNamespace && p.Labels[session.LabelRunID] != "" {
				pods = append(pods, p)
			}
		}
	}
	var stale []string
	if prsOK { // never delete a branch on an incomplete picture of the open PRs
		var err error
		if stale, err = a.staleBranches(ctx, prs); err != nil {
			v.Errors = append(v.Errors, "branches: "+scrub.String(err.Error()))
			stale = nil
		}
	}
	cleanups, errs := a.Store.Reconcile(store.ReconcileInput{OpenPRs: open, MergedPRs: merged, ClosedPRs: closed, SessionPods: pods, StaleBranches: stale})
	for _, err := range errs {
		a.logf("%v", err)
		v.Errors = append(v.Errors, scrub.String(err.Error()))
	}
	for _, c := range cleanups {
		switch c.Kind {
		case store.CleanupPod:
			if a.Launcher != nil {
				if err := a.Launcher.CleanupPod(ctx, c.Target, c.Reason); err != nil {
					v.Errors = append(v.Errors, "cleanup "+c.Target+": "+scrub.String(err.Error()))
					continue
				}
				a.Store.AddEvent(store.Event{Update: c.Target, Action: "cleanup", Reason: c.Reason})
			}
		case store.CleanupBranch:
			// Re-check with GitHub right before deleting: any open PR on the
			// branch, or an unreadable answer, and it stays.
			if inUse, err := a.GitHub.HasOpenPR(ctx, c.Target); err != nil || inUse {
				continue
			}
			if err := a.GitHub.DeleteBranch(ctx, c.Target); err != nil && !errors.Is(err, forge.ErrNotFound) {
				v.Errors = append(v.Errors, "cleanup "+c.Target+": "+scrub.String(err.Error()))
				continue
			}
			a.Store.AddEvent(store.Event{Update: c.Target, Action: "cleanup", Reason: c.Reason})
		}
	}
	// Session objects and locks no session record accounts for (c1c-r16).
	if a.Launcher != nil {
		if _, err := a.Launcher.ReconcileOrphans(ctx); err != nil {
			v.Errors = append(v.Errors, "session leftovers: "+scrub.String(err.Error()))
		}
	}
}

// staleBranchAge: a console branch younger than this may still be about to
// get its PR (ApproveBatch / Revert create the branch first).
const staleBranchAge = time.Hour

// staleBranches lists the console's own batch and revert branches that no
// open PR uses and that are older than staleBranchAge (their name carries
// the creation time, UTC 20060102-150405).
func (a *App) staleBranches(ctx context.Context, prs []forge.PR) ([]string, error) {
	inUse := map[string]bool{}
	for _, p := range prs {
		inUse[p.HeadRef] = true
	}
	var out []string
	for _, prefix := range []string{engine.BatchBranchPrefix, engine.RevertBranchPrefix} {
		names, err := a.GitHub.Branches(ctx, prefix)
		if err != nil {
			return out, err
		}
		for _, b := range names {
			if inUse[b] || len(b) < 15 {
				continue
			}
			made, err := time.Parse("20060102-150405", b[len(b)-15:])
			if err != nil || a.now().Sub(made) < staleBranchAge {
				continue
			}
			out = append(out, b)
		}
	}
	return out, nil
}

// Metrics renders the exported state.
func (a *App) Metrics() string {
	v := a.View()
	s := metrics.Snapshot{LastReport: v.LastReport, LastScan: v.LastScan, Updates: map[string]int{}, VulnsOpen: map[string]map[string]int{}}
	for st, n := range a.Store.CountByState() {
		s.Updates[string(st)] = n
	}
	prev := map[string]alarm.Record{}
	a.Store.GetBlob(blobAlarms, &prev)
	s.Alarms = alarm.Counts(prev, a.now())
	if v.Inventory != nil {
		for _, d := range v.Inventory.Deps {
			if d.Gap != "" {
				s.VersionsBehind = append(s.VersionsBehind, metrics.Behind{Cluster: d.Cluster, Component: d.Service + "/" + d.Name, Value: d.Behind})
			}
			for sev, n := range d.VulnCounts {
				if s.VulnsOpen[d.Cluster] == nil {
					s.VulnsOpen[d.Cluster] = map[string]int{}
				}
				s.VulnsOpen[d.Cluster][sev] += n
			}
		}
	}
	s.TelegramReady = a.Cfg.Telegram.Configured()
	return metrics.Render(s)
}

func escape(s string) string {
	return strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;").Replace(s)
}
