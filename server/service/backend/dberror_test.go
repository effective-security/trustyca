package backend

import "github.com/lib/pq"

// uniqueViolation returns the error of the driver for a row that the unique
// constraint refuses: a conflict is told by the type of the error and its
// constraint, never by a text
func uniqueViolation(constraint string) error {
	return &pq.Error{
		Code:       uniqueViolationCode,
		Constraint: constraint,
		Message:    `duplicate key value violates unique constraint "` + constraint + `"`,
	}
}
