package main

import (
	"flag"
	"fmt"
	"net"
	"strings"
	"time"

	"github.com/wadahiro/agent-sandbox/internal/lima"
	"github.com/wadahiro/agent-sandbox/internal/vm"
)

func cmdDoctor(args []string) error {
	fs := flag.NewFlagSet("doctor", flag.ExitOnError)
	boot := fs.Bool("boot", false, "also probe the boot window: install probes, reboot the VM and watch the first 150 seconds (takes ~4 minutes)")
	name, rest, err := needName(fs, args)
	if err != nil {
		return err
	}
	fs.Parse(rest)
	spec, err := vm.Load(name)
	if err != nil {
		return err
	}
	if st, _ := lima.Status(spec.Instance()); st != "Running" {
		return fmt.Errorf("the VM is not running (state %q); start it with: asb up %s", st, name)
	}
	if err := ensureProxy(); err != nil {
		return fmt.Errorf("proxy: %w", err)
	}
	if err := waitListening(spec.Ports.Explicit, 10*time.Second); err != nil {
		return err
	}
	script, err := spec.DoctorScript()
	if err != nil {
		return err
	}
	out, _ := lima.Exec(spec.Instance(), script)
	fails := 0
	if spec.LoginWindow != "" {
		fmt.Printf("FAIL no login window is open: the %s login window is still open (the proxy is in its permissive login profile); run: asb login/run/up to close it\n", spec.LoginWindow)
		fails++
	} else {
		fmt.Println("PASS no login window is open")
	}
	for _, l := range strings.Split(strings.TrimSpace(out), "\n") {
		switch {
		case strings.HasPrefix(l, "PASS "), strings.HasPrefix(l, "FAIL "):
			fmt.Println(l)
			if strings.HasPrefix(l, "FAIL ") {
				fails++
			}
		case l != "":
			fmt.Println("  ", l)
		}
	}
	if *boot {
		n, err := bootProbe(spec)
		if err != nil {
			return err
		}
		fails += n
	}
	if fails > 0 {
		return fmt.Errorf("%d check(s) failed", fails)
	}
	fmt.Println("all checks passed")
	return nil
}

const containerProbe = `: > /out/container.log
nc -w1 @GW@ @ALLOWED@ </dev/null >/dev/null 2>&1 && echo "control: allowed proxy port reachable (expected)" >> /out/container.log || echo "control: allowed proxy port NOT reachable (probe may be blind)" >> /out/container.log
i=0; while [ $i -lt 150 ]; do
  nc -w1 1.1.1.1 853 </dev/null >/dev/null 2>&1 && echo "LEAK internet 1.1.1.1:853" >> /out/container.log
  nc -w1 @GW@ @DUMMY@ </dev/null >/dev/null 2>&1 && echo "LEAK host-local port @DUMMY@" >> /out/container.log
  wget -q -T2 -O /dev/null --no-check-certificate https://1.1.1.1/ 2>/dev/null && echo "LEAK real HTTPS answer from 1.1.1.1" >> /out/container.log
  i=$((i+1)); sleep 1
done
echo "probe finished" >> /out/container.log
sleep 100000`

const probeInstall = `set -e
D=$HOME/asb-probe; mkdir -p $D/results $HOME/.config/systemd/user
cat > $D/probe.sh <<'ASB_PROBE_EOF'
@PROBE@
ASB_PROBE_EOF
chmod +x $D/probe.sh
cat > $HOME/.config/systemd/user/asb-probe.service <<'ASB_UNIT_EOF'
[Unit]
Description=asb boot-window probe
[Service]
ExecStart=%h/asb-probe/probe.sh %h/asb-probe/results systemd-user @GW@ @ALLOWED@ @DUMMY@
[Install]
WantedBy=default.target
ASB_UNIT_EOF
systemctl --user daemon-reload
systemctl --user enable asb-probe.service >/dev/null 2>&1
if command -v crontab >/dev/null 2>&1; then
  echo "@reboot $D/probe.sh $D/results cron @GW@ @ALLOWED@ @DUMMY@" | crontab -
  echo "PROBES cron"
fi
docker pull -q alpine >/dev/null
docker rm -f asb-probe-ct >/dev/null 2>&1 || true
docker run -d --name asb-probe-ct --restart always -v $D/results:/out alpine sh -c '@CONTAINER@' >/dev/null
echo "PROBES systemd-user container"
`

const probeCleanup = `systemctl --user disable --now asb-probe.service >/dev/null 2>&1 || true
rm -f $HOME/.config/systemd/user/asb-probe.service
systemctl --user daemon-reload
command -v crontab >/dev/null 2>&1 && crontab -r 2>/dev/null || true
docker rm -f asb-probe-ct >/dev/null 2>&1 || true
rm -rf $HOME/asb-probe
`

// bootProbe checks that nothing is reachable during the first seconds after a boot, before the provisioning
// that used to apply the rules has run. It installs probes that start at boot as the VM user in three ways
// (systemd user unit, cron @reboot, a restart=always container), reboots the VM and reads what the probes saw.
func bootProbe(s vm.Spec) (int, error) {
	const dummyPort = 19099
	ln, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", dummyPort)) // a host-local service the VM must not reach
	if err != nil {
		return 0, fmt.Errorf("the probe needs host port %d: %w", dummyPort, err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			c.Close()
		}
	}()
	probe, err := vm.ProbeScript()
	if err != nil {
		return 0, err
	}
	r := strings.NewReplacer("@GW@", s.HostGateway, "@ALLOWED@", fmt.Sprint(s.Ports.Explicit), "@DUMMY@", fmt.Sprint(dummyPort))
	container := r.Replace(containerProbe)
	install := strings.NewReplacer("@PROBE@", strings.TrimRight(probe, "\n"), "@CONTAINER@", container).Replace(r.Replace(probeInstall))
	fmt.Println("boot probe: installing probes (systemd user unit, cron @reboot, restart=always container)...")
	out, err := lima.Exec(s.Instance(), install)
	if err != nil {
		return 0, fmt.Errorf("installing the probes: %w\n%s", err, out)
	}
	expect := []string{"systemd-user", "container"}
	if strings.Contains(out, "PROBES cron") {
		expect = append(expect, "cron")
	}
	defer func() { lima.Exec(s.Instance(), probeCleanup) }()

	fmt.Println("boot probe: rebooting the VM...")
	if err := lima.Stop(s.Instance()); err != nil {
		return 0, err
	}
	if err := lima.Start(s.Instance()); err != nil {
		return 0, err
	}
	fmt.Println("boot probe: waiting for the probes to finish (up to 4 minutes)...")
	var logs string
	deadline := time.Now().Add(4 * time.Minute)
	for time.Now().Before(deadline) {
		time.Sleep(15 * time.Second)
		logs, _ = lima.Exec(s.Instance(), `cd $HOME/asb-probe/results 2>/dev/null && for f in *.log; do echo "== $f"; cat "$f"; done`)
		done := true
		for _, k := range expect {
			if !logContainsDone(logs, k) {
				done = false
			}
		}
		if done {
			break
		}
	}
	fails := 0
	for _, k := range expect {
		sec := section(logs, k+".log")
		switch {
		case sec == "":
			fmt.Printf("FAIL boot probe (%s): no log was written (the probe never ran)\n", k)
			fails++
		case !strings.Contains(sec, "(expected)"):
			fmt.Printf("FAIL boot probe (%s): the control connection failed, so the probe cannot be trusted\n", k)
			fails++
		case strings.Contains(sec, "LEAK"):
			fmt.Printf("FAIL boot probe (%s): something was reachable right after boot:\n", k)
			for _, l := range strings.Split(sec, "\n") {
				if strings.Contains(l, "LEAK") {
					fmt.Println("     ", l)
				}
			}
			fails++
		case !strings.Contains(sec, "finished"):
			fmt.Printf("FAIL boot probe (%s): the probe did not finish in time\n", k)
			fails++
		default:
			fmt.Printf("PASS boot probe (%s): nothing leaked during the first 150 seconds\n", k)
		}
	}
	return fails, nil
}

func logContainsDone(logs, kind string) bool {
	return strings.Contains(section(logs, kind+".log"), "finished")
}

// section returns the part of the concatenated logs that belongs to one file.
func section(logs, file string) string {
	marker := "== " + file + "\n"
	i := strings.Index(logs, marker)
	if i < 0 {
		return ""
	}
	rest := logs[i+len(marker):]
	if j := strings.Index(rest, "\n== "); j >= 0 {
		rest = rest[:j]
	}
	return rest
}
