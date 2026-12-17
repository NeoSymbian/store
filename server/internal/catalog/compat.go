// SPDX-License-Identifier: Apache-2.0

package catalog

import (
	"errors"
	"regexp"
	"slices"
	"strings"
	"unicode/utf8"
)

// Compat is a classic release's grade from its Pixel run (NS24).
type Compat struct {
	Grade       string   `json:"grade"`
	Issues      []string `json:"issues"`
	TestedBuild string   `json:"tested_build,omitempty"`
	TestedAt    string   `json:"tested_at,omitempty"`
	Device      string   `json:"device,omitempty"`
}

// Grades: A works well, B works with issues, C starts but is unusable, D fails at start.
var Grades = []string{"A", "B", "C", "D", "untested"}

var datePattern = regexp.MustCompile(`^[0-9]{4}-[0-9]{2}-[0-9]{2}$`)

// StableGrade reports whether a release with this grade may be on the Stable channel (NS24: A and B only).
func StableGrade(grade string) bool { return grade == "A" || grade == "B" }

func (c Compat) Validate() error {
	if !slices.Contains(Grades, c.Grade) {
		return errors.New("compat grade must be A, B, C, D or untested")
	}
	if len(c.Issues) > 20 {
		return errors.New("compat takes at most 20 issues")
	}
	for _, text := range append(slices.Clone(c.Issues), c.TestedBuild, c.Device) {
		if len(text) > 300 || !utf8.ValidString(text) || strings.ContainsRune(text, 0) {
			return errors.New("compat texts must be UTF-8 without NUL, at most 300 bytes")
		}
	}
	if c.TestedAt != "" && !datePattern.MatchString(c.TestedAt) {
		return errors.New("compat tested_at must be YYYY-MM-DD")
	}
	return nil
}
