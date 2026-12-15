package main

import (
	"fmt"
	"os"
	"sort"
	"strings"

	"github.com/wadahiro/agent-sandbox/internal/keeper"
	"github.com/wadahiro/agent-sandbox/internal/lima"
	"github.com/wadahiro/agent-sandbox/internal/vm"
)

// wrapperMarker is the second line of every wrapper asb writes, so that asb removes only its own files when a
// provider disappears from asb.yaml.
const wrapperMarker = "# asb-claude-wrapper"

// claudeWrapperName is the command that starts Claude Code with one provider's settings: claude-saas, claude-litellm.
func claudeWrapperName(provider string) string { return "claude-" + provider }

// claudeConfigDir is where a provider's Claude Code keeps its login state, settings and conversations. SaaS keeps
// the original directory; every gateway gets its own, so that a session on one cannot pick up the other's
// credentials or resume its conversations (thinking-block signatures differ between providers).
func claudeConfigDir(provider string) string {
	if provider == vm.SaaS {
		return "$HOME/.asb/claude"
	}
	return "$HOME/.asb/claude-" + provider
}

// claudeWrapper returns the script behind claude-PROVIDER. It is the single place that decides the environment a
// session gets, used both by "asb run" and by a person who types the command inside the VM. pv is nil for SaaS.
// dummy is the key the VM holds for the gateway (the proxy swaps it; it is not a secret). autonomy is the VM's
// setting (asb.yaml); it is applied here, so that a person who types the command inside the VM gets the same
// permission flags as with "asb run" (which sets ASB_AUTONOMY_APPLIED because it passes its own).
func claudeWrapper(vmName, provider string, pv *vm.Provider, dummy, autonomy string) string {
	var b strings.Builder
	b.WriteString("#!/usr/bin/env bash\n" + wrapperMarker + ": written by asb, edits are overwritten.\n")
	fmt.Fprintf(&b, "export ASB_PROJECT=%s\n", shq(vmName))
	fmt.Fprintf(&b, "export CLAUDE_CONFIG_DIR=\"%s\" NODE_EXTRA_CA_CERTS=\"$HOME/.asb/ca.pem\" DISABLE_AUTOUPDATER=1\n", claudeConfigDir(provider))
	b.WriteString("mkdir -p \"$CLAUDE_CONFIG_DIR\"\n")
	b.WriteString("export PATH=\"$HOME/.local/share/mise/shims:$PATH\"\n")
	b.WriteString("[ -x \"$HOME/.local/bin/asb-wt-env\" ] && eval \"$(\"$HOME/.local/bin/asb-wt-env\")\"\n")
	if pv != nil {
		// ANTHROPIC_AUTH_TOKEN makes Claude Code send "Authorization: Bearer", which is what the proxy swaps.
		// ANTHROPIC_API_KEY would send x-api-key, which the proxy does not touch, so it must not be set.
		b.WriteString("unset ANTHROPIC_API_KEY\n")
		fmt.Fprintf(&b, "export ANTHROPIC_BASE_URL=%s ANTHROPIC_AUTH_TOKEN=%s CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC=1\n", shq(pv.BaseURL), shq(dummy))
		for _, k := range sortedKeys(pv.Env) {
			fmt.Fprintf(&b, "export %s=%s\n", k, shq(pv.Env[k]))
		}
	}
	b.WriteString(autonomyShell(autonomy))
	b.WriteString("exec \"$HOME/.local/bin/claude\" \"$@\"\n")
	return b.String()
}

// autonomyShell is the part of a wrapper that appends the permission flags of the VM's autonomy level. Flags the
// person typed win, as in "asb run", and the flags go last because --allowedTools takes a variable number of values.
func autonomyShell(level string) string {
	if level == "" {
		level = "ask"
	}
	flags := autonomyArgsClaude(level, nil)
	if len(flags) == 0 {
		return ""
	}
	quoted := make([]string, len(flags))
	for i, f := range flags {
		quoted[i] = shq(f)
	}
	return `if [ -z "${ASB_AUTONOMY_APPLIED:-}" ]; then
  asb_own=0
  for a in "$@"; do
    case $a in --permission-mode|--permission-mode=*|--dangerously-skip-permissions|--dangerously-skip-permissions=*|--allowedTools|--allowedTools=*|--allowed-tools|--allowed-tools=*) asb_own=1;; esac
  done
  [ "$asb_own" = 1 ] || set -- "$@" ` + strings.Join(quoted, " ") + `
fi
`
}

// providerKeyProblem says what is wrong with a provider's key file on the host, or returns nil.
func providerKeyProblem(pv vm.Provider) error {
	info, err := os.Stat(pv.KeyFile)
	if err != nil {
		return fmt.Errorf("the key file %s cannot be read: %w (put the gateway's key in it; it never goes into the VM)", pv.KeyFile, err)
	}
	if info.IsDir() || info.Size() == 0 {
		return fmt.Errorf("the key file %s is empty or a directory", pv.KeyFile)
	}
	return nil
}

// warnLooseKeyFile reminds that other users of this Mac could read the key.
func warnLooseKeyFile(name string, pv vm.Provider) {
	if info, err := os.Stat(pv.KeyFile); err == nil && info.Mode().Perm()&0o077 != 0 {
		fmt.Fprintf(os.Stderr, "asb: provider %s: %s is readable by other users (mode %o); run: chmod 600 %s\n", name, pv.KeyFile, info.Mode().Perm(), pv.KeyFile)
	}
}

func sortedKeys(m map[string]string) []string {
	var ks []string
	for k := range m {
		ks = append(ks, k)
	}
	sort.Strings(ks)
	return ks
}

func providerNames(spec vm.Spec) []string {
	var names []string
	for n := range spec.Providers {
		names = append(names, n)
	}
	sort.Strings(names)
	return names
}

// ensureProviderDummies creates the dummy key of every provider, which the proxy profile refers to.
func ensureProviderDummies(spec vm.Spec) error {
	for _, n := range providerNames(spec) {
		if _, err := keeper.EnsureProviderDummy(spec.Name, n); err != nil {
			return fmt.Errorf("provider %s: %w", n, err)
		}
	}
	return nil
}

// syncProviders writes the provider directories and the claude-PROVIDER commands into the VM and removes the ones of
// providers that asb.yaml no longer declares.
func syncProviders(spec vm.Spec) error {
	instance := spec.Instance()
	keep := []string{claudeWrapperName(vm.SaaS)}
	scripts := map[string]string{claudeWrapperName(vm.SaaS): claudeWrapper(spec.Name, vm.SaaS, nil, "", spec.Autonomy)}
	for _, n := range providerNames(spec) {
		pv := spec.Providers[n]
		dummy, err := keeper.EnsureProviderDummy(spec.Name, n)
		if err != nil {
			return fmt.Errorf("provider %s: %w", n, err)
		}
		scripts[claudeWrapperName(n)] = claudeWrapper(spec.Name, n, &pv, dummy, spec.Autonomy)
		keep = append(keep, claudeWrapperName(n))
		// Everything except the login state and the settings is shared with SaaS: one CLAUDE.md, the same agents,
		// skills and hooks. A name that is already a real file or directory is the person's own and stays.
		if _, err := lima.Exec(instance, fmt.Sprintf(`set -e
D="$HOME/.asb/claude-%s"; mkdir -p "$D"
for i in CLAUDE.md agents skills hooks asb; do
  if [ -L "$D/$i" ] || [ ! -e "$D/$i" ]; then ln -sfn "../claude/$i" "$D/$i"; fi
done`, n)); err != nil {
			return err
		}
		if _, err := lima.Pipe(instance, settingsDefaults, "python3", "-c", mergeSettingsPy, "~/.asb/claude-"+n+"/settings.json"); err != nil {
			return err
		}
		if err := applyClaudeSettings(spec, "~/.asb/claude-"+n+"/settings.json"); err != nil {
			return err
		}
	}
	names := make([]string, 0, len(scripts))
	for n := range scripts {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		if err := putVMFile(instance, "$HOME/.local/bin/"+n, "0755", []byte(scripts[n])); err != nil {
			return err
		}
	}
	// Remove wrappers of providers that are gone. Only files carrying asb's marker are touched.
	_, err := lima.Exec(instance, fmt.Sprintf(`for f in "$HOME"/.local/bin/claude-*; do
  case "$f" in *.*) continue;; esac  # a file another asb run is still writing
  [ -f "$f" ] && grep -q '^%s' "$f" || continue
  case " %s " in *" $(basename "$f") "*) ;; *) rm -f "$f";; esac
done`, wrapperMarker, strings.Join(keep, " ")))
	return err
}

// prepareClaudeCommands puts the claude-PROVIDER commands (and the CA they trust) into a running VM, so that they work
// when typed inside it, not only through "asb run". A failure is reported and does not stop the caller: "asb run"
// writes them again.
func prepareClaudeCommands(spec vm.Spec) {
	if !spec.Agents["claude"].Installed {
		return
	}
	for _, step := range []func() error{
		func() error { return ensureProviderDummies(spec) },
		func() error { return ensureCA(spec.Instance()) },
		func() error { return (&target{spec: &spec}).syncWtEnv() },
		func() error { return syncClaudeConfig(spec) },
	} {
		if err := step(); err != nil {
			fmt.Fprintf(os.Stderr, "asb: could not prepare the claude commands in the VM (asb run retries): %v\n", err)
			return
		}
	}
}

// putVMFile writes data to a path inside the VM (path may use $HOME) so that a process reading it at any moment sees
// the old or the new content, never half of it: two terminals start sessions at the same time, and each "asb run"
// refreshes these files. The new content goes to a temporary file in the same directory and replaces the target
// with one rename; a file that already has this content is left alone.
func putVMFile(instance, path, mode string, data []byte) error {
	script := fmt.Sprintf(`set -e
f="%s"; mkdir -p "$(dirname "$f")"
t=$(mktemp "$f.XXXXXX"); trap 'rm -f "$t"' EXIT
cat > "$t"; chmod %s "$t"
if [ -f "$f" ] && cmp -s "$t" "$f"; then exit 0; fi
mv -f "$t" "$f"`, path, mode)
	_, err := lima.Pipe(instance, data, "bash", "-c", script)
	return err
}
