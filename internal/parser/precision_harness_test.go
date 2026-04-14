package parser

import "testing"

func TestPromotionScorePolicyReasonCodes(t *testing.T) {
	t.Setenv("VULSCAN_CONFIDENCE_WEIGHT", "0.35")
	got := scorePromotionSignals(promotionSignals{
		hasVulscan:     true,
		hasNmapService: true,
		hasIntelHTTPX:  true,
	})
	if got.Value < confirmationThreshold() {
		t.Fatalf("score=%0.2f threshold=%0.2f", got.Value, confirmationThreshold())
	}
	if len(got.Reasons) != 3 {
		t.Fatalf("reasons=%v want 3 reasons", got.Reasons)
	}
}

func TestPrecisionHarnessPromotionPolicy(t *testing.T) {
	t.Setenv("VULSCAN_CONFIDENCE_WEIGHT", "0.35")
	fixtures := []struct {
		name     string
		sig      promotionSignals
		expected bool
	}{
		{name: "all_three_signals_confirm", sig: promotionSignals{hasVulscan: true, hasNmapService: true, hasIntelHTTPX: true}, expected: true},
		{name: "ports_only_context", sig: promotionSignals{}, expected: false},
		{name: "nmap_only_context", sig: promotionSignals{hasNmapService: true}, expected: false},
		{name: "vulscan_only_context", sig: promotionSignals{hasVulscan: true}, expected: false},
		{name: "httpx_only_context", sig: promotionSignals{hasIntelHTTPX: true}, expected: false},
		{name: "vulscan_plus_nmap_context", sig: promotionSignals{hasVulscan: true, hasNmapService: true}, expected: false},
		{name: "vulscan_plus_httpx_context", sig: promotionSignals{hasVulscan: true, hasIntelHTTPX: true}, expected: false},
		{name: "nmap_plus_httpx_context", sig: promotionSignals{hasNmapService: true, hasIntelHTTPX: true}, expected: false},
		{name: "false_positive_guard_1", sig: promotionSignals{hasVulscan: true}, expected: false},
		{name: "false_positive_guard_2", sig: promotionSignals{hasNmapService: true}, expected: false},
	}

	correct := 0
	for _, fx := range fixtures {
		scored := scorePromotionSignals(fx.sig)
		confirmed := scored.Value >= confirmationThreshold()
		if confirmed == fx.expected {
			correct++
		} else {
			t.Errorf("%s: confirmed=%v expected=%v score=%0.2f", fx.name, confirmed, fx.expected, scored.Value)
		}
	}

	precision := float64(correct) / float64(len(fixtures))
	if precision < 0.90 {
		t.Fatalf("precision=%0.2f want >=0.90", precision)
	}
}
