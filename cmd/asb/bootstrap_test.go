package main

import (
	"strings"
	"testing"
	"time"
)

func TestDeniedHostsListsOnlyThisProfilesRecentNXDomains(t *testing.T) {
	log := strings.Join([]string{
		`time=2026-12-02T22:29:00.000+09:00 level=INFO msg=dns profile=dev name=too.old. type=TypeA action=nxdomain`,
		`time=2026-12-02T22:30:04.976+09:00 level=INFO msg=dns profile=dev name=ntp.ubuntu.com. type=TypeA action=nxdomain`,
		`time=2026-12-02T22:30:04.977+09:00 level=INFO msg=dns profile=dev name=ntp.ubuntu.com.lan. type=TypeA action=nxdomain`,
		`time=2026-12-02T22:30:05.000+09:00 level=INFO msg=dns profile=dev name=ntp.ubuntu.com. type=TypeAAAA action=nxdomain`,
		`time=2026-12-02T22:30:06.000+09:00 level=INFO msg=dns profile=other name=not.mine. type=TypeA action=nxdomain`,
		`time=2026-12-02T22:30:07.000+09:00 level=INFO msg=dns profile=dev name=archive.ubuntu.com. type=TypeA action=answer`,
		`time=2026-12-02T22:30:08.000+09:00 level=INFO msg=dns profile=devx name=prefix.only. type=TypeA action=nxdomain`,
		`not a log line`,
	}, "\n")
	since, _ := time.Parse(time.RFC3339, "2026-12-02T22:30:00+09:00")
	got := deniedHosts(strings.NewReader(log), "dev", since)
	if len(got) != 1 || got[0] != "ntp.ubuntu.com" {
		t.Errorf("got %v", got)
	}
}
