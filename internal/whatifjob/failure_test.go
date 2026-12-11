package whatifjob

import "testing"

// Every failure class the replay helper emits is kept as that class.
func TestHelperFailureClassesIncludeUnsupportedProfile(t *testing.T) {
	for _, code := range []string{"unsupported_profile", "signing_unavailable", "env_exhausted", "reservation_unavailable", "timing_unavailable", "answer_limit", "input_gap", "timer_policy", "replay_error"} {
		if !helperFailure(code) {
			t.Error(code)
		}
	}
	if helperFailure("") || helperFailure("unknown") {
		t.Fatal("unclassified failure accepted")
	}
}
