package main

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"text/tabwriter"

	"github.com/wadahiro/agent-sandbox/internal/wt"
)

// Rule sends the traffic for a host name arriving on the router's port 80 or 443 to a compose project. Which
// container and port that is gets looked up each time the router is synced, so the rule survives re-created
// containers and may be added before the project runs.
type Rule struct {
	Host    string `json:"host"`              // "app.example.com" or "*.example.com"
	Port    int    `json:"port"`              // 443 (TLS passed through by SNI) or 80 (HTTP by Host)
	Project string `json:"project"`           // compose project name
	Service string `json:"service,omitempty"` // optional: the service, else the one that exposes Port
	Target  int    `json:"target,omitempty"`  // optional: the container port, else Port
}

func (r Rule) key() string { return fmt.Sprintf("%s:%d", r.Host, r.Port) }

func (t *target) rulesFile() string { return filepath.Join(t.stateDir(), "rules.json") }

func (t *target) loadRules() ([]Rule, error) {
	b, err := os.ReadFile(t.rulesFile())
	if os.IsNotExist(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var rs []Rule
	if err := json.Unmarshal(b, &rs); err != nil {
		return nil, fmt.Errorf("%s is corrupt: %w", t.rulesFile(), err)
	}
	return rs, nil
}

func (t *target) saveRules(rs []Rule) error {
	sort.Slice(rs, func(i, j int) bool { return rs[i].key() < rs[j].key() })
	b, _ := json.MarshalIndent(rs, "", "  ")
	if err := os.MkdirAll(t.stateDir(), 0o700); err != nil {
		return err
	}
	tmp := t.rulesFile() + ".tmp"
	if err := os.WriteFile(tmp, append(b, '\n'), 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, t.rulesFile())
}

// parseRule reads "HOST:PORT PROJECT[/SERVICE][:TARGET]".
func parseRule(from, to string) (Rule, error) {
	var r Rule
	i := strings.LastIndex(from, ":")
	if i < 0 {
		return r, fmt.Errorf("%q: use HOST:PORT (443 or 80), e.g. app.example.com:443", from)
	}
	port, err := strconv.Atoi(from[i+1:])
	if err != nil || (port != 443 && port != 80) {
		return r, fmt.Errorf("%q: the router port must be 443 or 80", from)
	}
	r.Host, r.Port = strings.ToLower(from[:i]), port
	if !wt.ValidHost(r.Host) {
		return r, fmt.Errorf("%q is not a valid host name (a name like app.example.com or a wildcard like *.example.com)", r.Host)
	}
	if j := strings.LastIndex(to, ":"); j >= 0 {
		n, err := strconv.Atoi(to[j+1:])
		if err != nil || n < 1 || n > 65535 {
			return r, fmt.Errorf("%q: the target port after ':' is not a port number", to)
		}
		r.Target, to = n, to[:j]
	}
	if k := strings.Index(to, "/"); k >= 0 {
		r.Project, r.Service = to[:k], to[k+1:]
	} else {
		r.Project = to
	}
	if !wt.SafeName(r.Project) || (r.Service != "" && !wt.SafeName(r.Service)) {
		return r, fmt.Errorf("%q: use PROJECT or PROJECT/SERVICE (letters, digits, '-', '_', '.')", to)
	}
	return r, nil
}

// pending is returned (as the error) when a rule cannot be resolved yet.
type pending struct{ why string }

func (p pending) Error() string { return p.why }

type containerInfo struct {
	Name     string
	Service  string
	Ports    []int
	Networks []string
}

// listContainers asks docker for the running containers of a compose project. The values come from docker and, in a
// VM, may have been chosen by whatever runs there, so anything with an unusual character is dropped.
func (t *target) listContainers(project string) ([]containerInfo, error) {
	out, err := t.Exec(t.pre() + `ids=$(docker ps -q --filter label=com.docker.compose.project=` + shq(project) + `)
[ -z "$ids" ] && exit 0
docker inspect --format '{{.Name}}|{{index .Config.Labels "com.docker.compose.service"}}|{{range $k, $v := .Config.ExposedPorts}}{{$k}},{{end}}|{{range $k, $v := .NetworkSettings.Networks}}{{$k}},{{end}}' $ids`)
	if err != nil {
		return nil, fmt.Errorf("docker: %w\n%s", err, tailLines(out, 10))
	}
	var cs []containerInfo
	for _, l := range strings.Split(strings.TrimSpace(out), "\n") {
		f := strings.Split(l, "|")
		if len(f) != 4 {
			continue
		}
		c := containerInfo{Name: strings.TrimPrefix(f[0], "/"), Service: f[1]}
		if !wt.SafeName(c.Name) || !wt.SafeName(c.Service) {
			continue
		}
		for _, p := range strings.Split(f[2], ",") {
			if n, err := strconv.Atoi(strings.TrimSuffix(p, "/tcp")); err == nil && strings.HasSuffix(p, "/tcp") {
				c.Ports = append(c.Ports, n)
			}
		}
		for _, n := range strings.Split(f[3], ",") {
			if wt.SafeName(n) {
				c.Networks = append(c.Networks, n)
			}
		}
		cs = append(cs, c)
	}
	return cs, nil
}

// resolve finds the container a rule points to. A rule without a matching running container is pending; one that
// matches several, or whose port nothing exposes while something else is running, is an error that says what to do.
func (t *target) resolve(r Rule) (wt.Registration, error) {
	cs, err := t.listContainers(r.Project)
	if err != nil {
		return wt.Registration{}, err
	}
	if len(cs) == 0 {
		return wt.Registration{}, pending{"no running container in project " + r.Project}
	}
	want := r.Target
	if want == 0 {
		want = r.Port
	}
	var match []containerInfo
	var seen []string
	for _, c := range cs {
		if r.Service != "" && c.Service != r.Service {
			continue
		}
		var ps []string
		for _, p := range c.Ports {
			ps = append(ps, strconv.Itoa(p))
			if p == want {
				match = append(match, c)
			}
		}
		seen = append(seen, fmt.Sprintf("%s (%s)", c.Service, strings.Join(ps, ", ")))
	}
	sort.Strings(seen)
	switch {
	case len(match) == 0 && r.Service != "" && len(seen) == 0:
		return wt.Registration{}, pending{fmt.Sprintf("service %s of %s is not running", r.Service, r.Project)}
	case len(match) == 0:
		return wt.Registration{}, fmt.Errorf("no service in %q exposes container port %d; running: %s; name one, e.g. %s/SERVICE:PORT", r.Project, want, strings.Join(seen, ", "), r.Project)
	case len(match) > 1:
		var names []string
		for _, c := range match {
			names = append(names, c.Service)
		}
		return wt.Registration{}, fmt.Errorf("several services in %q expose container port %d (%s); name one, e.g. %s/%s", r.Project, want, strings.Join(names, ", "), r.Project, names[0])
	}
	c := match[0]
	reg := wt.Registration{ID: wt.RuleID(r.Host, r.Port), Host: r.Host, Project: r.Project, Container: c.Name, Networks: c.Networks}
	if r.Port == 443 {
		reg.HTTPS = want
	} else {
		reg.HTTP = want
	}
	return reg, nil
}

func cmdEdge(args []string) error {
	t, rest, err := resolveTarget(args)
	if err != nil {
		return err
	}
	if len(rest) == 0 {
		return fmt.Errorf("usage: asb edge [-vm NAME] add HOST:PORT PROJECT[/SERVICE][:PORT] | rm HOST:PORT | ls | sync | watch")
	}
	if err := t.ensureStateDirs(); err != nil {
		return err
	}
	switch rest[0] {
	case "add":
		if len(rest) != 3 {
			return fmt.Errorf("usage: asb edge %sadd HOST:PORT PROJECT[/SERVICE][:PORT]", t.hint())
		}
		r, err := parseRule(rest[1], rest[2])
		if err != nil {
			return err
		}
		return edgeAdd(t, r)
	case "rm":
		if len(rest) != 2 {
			return fmt.Errorf("usage: asb edge %srm HOST:PORT", t.hint())
		}
		return edgeRm(t, strings.ToLower(rest[1]))
	case "ls":
		return edgeLs(t)
	case "sync":
		return syncEdge(t)
	case "watch":
		return edgeWatch(t)
	}
	return fmt.Errorf("unknown edge command %q (add, rm, ls, sync, watch)", rest[0])
}

func edgeAdd(t *target, r Rule) error {
	unlock, err := t.lockEdge()
	if err != nil {
		return err
	}
	rs, err := t.loadRules()
	if err != nil {
		unlock()
		return err
	}
	for _, o := range rs {
		if o.key() == r.key() {
			unlock()
			if o.Project == r.Project && o.Service == r.Service && o.Target == r.Target {
				fmt.Printf("%s -> %s (already set)\n", r.key(), r.Project) // so that a start script can run it every time
				return nil
			}
			return fmt.Errorf("%s already points to %s; remove it first (asb edge %srm %s)", r.key(), o.Project, t.hint(), r.key())
		}
	}
	// An error other than "not running yet" (ambiguous, wrong port) is refused now rather than left to fail silently.
	if _, err := t.resolve(r); err != nil {
		if _, ok := err.(pending); !ok {
			unlock()
			return err
		}
		fmt.Printf("note: %v; the rule is kept as pending and applies once the project runs\n", err)
	}
	if err := t.saveRules(append(rs, r)); err != nil {
		unlock()
		return err
	}
	unlock()
	if err := syncEdge(t); err != nil {
		return err
	}
	fmt.Printf("%s -> %s\n", r.key(), r.Project)
	return nil
}

func edgeRm(t *target, key string) error {
	unlock, err := t.lockEdge()
	if err != nil {
		return err
	}
	rs, err := t.loadRules()
	if err != nil {
		unlock()
		return err
	}
	var keep []Rule
	for _, o := range rs {
		if o.key() != key {
			keep = append(keep, o)
		}
	}
	if len(keep) == len(rs) {
		unlock()
		return fmt.Errorf("no rule %q (see: asb edge %sls)", key, t.hint())
	}
	if err := t.saveRules(keep); err != nil {
		unlock()
		return err
	}
	unlock()
	return syncEdge(t)
}

func edgeLs(t *target) error {
	rs, err := t.loadRules()
	if err != nil {
		return err
	}
	tw := tabwriter.NewWriter(os.Stdout, 2, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "HOST:PORT\tPROJECT\tSTATE")
	for _, r := range rs {
		state := ""
		if reg, err := t.resolve(r); err != nil {
			state = err.Error()
			if _, ok := err.(pending); ok {
				state = "pending: " + state
			} else {
				state = "error: " + state
			}
		} else {
			state = "ok -> " + reg.Container
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\n", r.key(), r.Project, state)
	}
	regs, _ := readRegistrations(t)
	for _, g := range regs {
		fmt.Fprintf(tw, "*.%s:443,80\t%s\tworktree\n", g.Domain, g.Project)
	}
	return tw.Flush()
}
