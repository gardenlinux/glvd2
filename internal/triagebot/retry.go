package triagebot

import (
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"

	gogithub "github.com/google/go-github/v93/github"
)

func responseDecodingFailed(resp *gogithub.Response, err error) bool {
	if resp == nil || resp.Response == nil ||
		resp.StatusCode < http.StatusOK || resp.StatusCode >= http.StatusMultipleChoices {
		return false
	}

	var syntaxErr *json.SyntaxError
	var typeErr *json.UnmarshalTypeError

	return errors.As(err, &syntaxErr) || errors.As(err, &typeErr)
}

func retryableFailure(err error) bool {
	if errors.Is(err, ErrAssessmentConflict) || errors.Is(err, ErrAssessmentWriteUnconfirmed) ||
		errors.Is(err, ErrAcknowledgementUnconfirmed) || errors.Is(err, ErrIssueSearchIncomplete) ||
		errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
		return true
	}

	var apiErr *gogithub.ErrorResponse
	if errors.As(err, &apiErr) && apiErr.Response != nil {
		status := apiErr.Response.StatusCode

		return status == http.StatusRequestTimeout || status >= http.StatusInternalServerError
	}

	// Rate limits need their own reset window, not the short transient-failure retry.
	var rateErr *gogithub.RateLimitError
	var abuseErr *gogithub.AbuseRateLimitError
	if errors.As(err, &rateErr) || errors.As(err, &abuseErr) {
		return false
	}

	var networkErr net.Error

	return errors.As(err, &networkErr)
}
