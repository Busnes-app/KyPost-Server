package classifier

// resetWarmupState clears cached warmup readiness so the next classify/warmup
// re-runs model pull/readiness initialization.
func resetWarmupState() {
	warmupStatesMu.Lock()
	defer warmupStatesMu.Unlock()
	warmupStates = map[string]*warmupState{}
}
