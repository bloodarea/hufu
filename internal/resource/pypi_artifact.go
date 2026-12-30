// Same-origin artifact storage may be separate from the simple index.
package resource

import "strings"

func pypiPackageArtifact(segments []string) (Resource, bool) {
	if len(segments) != 2 && len(segments) != 5 {
		return "", false
	}
	if len(segments) == 5 {
		for i, n := range []int{2, 2, 60} {
			segment := segments[i+1]
			if len(segment) != n || strings.ContainsFunc(segment, func(c rune) bool {
				return !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f')
			}) {
				return "", false
			}
		}
	}
	filename := strings.TrimSuffix(segments[len(segments)-1], ".metadata")
	prefix, _, ok := strings.Cut(filename, "-")
	project, found := pypiProject(prefix)
	if !ok || !found || !pypiProjectDistribution(project, filename) {
		return "", false
	}
	return Resource(project), true
}
