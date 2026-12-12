package transform

import "github.com/kyleseneker/tinybpf/internal/suggest"

const maxSuggestDistance = 3

// closestHelper returns the Go name of the helper closest to name, a helper's Go name, ignoring case and underscores as
// helper lookup does, or "" if none is within maxSuggestDistance edits.
func closestHelper(name string) string {
	key := helperKey(name)
	best, bestDist := "", maxSuggestDistance+1
	for id, kernelName := range bpfHelperNames {
		if kernelName == "" {
			continue
		}
		goName := helperGoName(id)
		if d := suggest.Distance(key, helperKey(goName)); d < bestDist {
			best, bestDist = goName, d
		}
	}
	return best
}
