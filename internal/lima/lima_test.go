package lima

import (
	"errors"
	"strings"
	"testing"
)

const limactlSudoersMessage = "time=\"2026-12-02T22:16:17+09:00\" level=fatal msg=\"sudoers file `/private/etc/sudoers.d/lima` is out of sync and must be regenerated (Hint: run `limactl sudoers ...`)\""

func TestSudoersProblemIsRecognisedFromLimactlOutput(t *testing.T) {
	if !IsSudoersProblem(limactlSudoersMessage) {
		t.Error("the message limactl prints must be recognised")
	}
	for _, other := range []string{"", "instance already exists", "sudoers file does not exist", "limactl start: exit status 1"} {
		if IsSudoersProblem(other) {
			t.Errorf("%q is not the out-of-sync problem", other)
		}
	}
}

func TestExplainStartErrorReplacesOnlyTheSudoersMessage(t *testing.T) {
	got := ExplainStartError(errors.New("limactl start --tty=false asb-dev: exit status 1\n" + limactlSudoersMessage))
	if got == nil || got.Error() != SudoersHint {
		t.Fatalf("not replaced: %v", got)
	}
	if !strings.Contains(SudoersHint, "limactl sudoers") || !strings.Contains(SudoersHint, "not of asb") {
		t.Error("the hint must give the command and say whose setting it is")
	}
	other := errors.New("disk full")
	if ExplainStartError(other) != other {
		t.Error("other errors must pass through unchanged")
	}
	if ExplainStartError(nil) != nil {
		t.Error("nil stays nil")
	}
}
