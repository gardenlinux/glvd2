package triagebot

import (
	"errors"
	"fmt"
	"strings"

	"github.com/gardenlinux/glvd2/internal/assessment"
)

// Command changes one manual decision in an existing assessment.
// A rejected command leaves the record unchanged.
type Command interface {
	Apply(rec *assessment.Record) error
}

// Prepare resolved operations without mutating the assessment.
type parsedCommand interface {
	Command
	prepare(rec *assessment.Record) (operation, error)
}

func applyCommand(rec *assessment.Record, cmd parsedCommand) error {
	change, err := cmd.prepare(rec)
	if err != nil {
		return err
	}

	if !change.matches(rec) {
		change.apply(rec)
	}

	return nil
}

func validateMutation(rec *assessment.Record, reason string) error {
	if err := validateRecord(rec); err != nil {
		return err
	}

	return validateReason(reason)
}

func validateRecord(rec *assessment.Record) error {
	if rec == nil {
		return errors.New("assessment is required")
	}

	if err := assessment.ValidateCVEID(rec.ID); err != nil {
		return fmt.Errorf("invalid assessment identity: %w", err)
	}

	if err := rec.ValidateManual(); err != nil {
		return fmt.Errorf("invalid manual input in assessment: %w", err)
	}

	return nil
}

func validateReason(reason string) error {
	if strings.TrimSpace(reason) == "" {
		return errors.New("a reason is required")
	}

	return nil
}
