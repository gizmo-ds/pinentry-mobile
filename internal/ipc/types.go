package ipc

import "time"

type CreateRequest struct {
	Type           string       `json:"type"`
	Mode           string       `json:"mode"`
	VerifiedInfo   VerifiedInfo `json:"verified_info"`
	BestEffortProc ProcInfo     `json:"best_effort_proc"`
	VaultKeyID     string       `json:"vault_key_id,omitempty"`
	ErrorMsg       string       `json:"error_msg,omitempty"`
	CreatedAt      time.Time    `json:"created_at,omitempty"`
}

type VerifiedInfo struct {
	Description string `json:"description,omitempty"`
	Prompt      string `json:"prompt,omitempty"`
	Title       string `json:"title,omitempty"`
	KeyInfo     string `json:"key_info,omitempty"`
	Keygrip     string `json:"keygrip,omitempty"`
}

type ProcInfo struct {
	PID       int    `json:"pid,omitempty"`
	Command   string `json:"command,omitempty"`
	Directory string `json:"directory,omitempty"`
}

type Session struct {
	ID        string `json:"id"`
	AttemptNo int    `json:"attempt_no"`
}

type WaitRequest struct {
	AttemptNo int `json:"attempt_no"`
}

type WaitResult struct {
	Status    string `json:"status"`
	AttemptNo int    `json:"attempt_no"`
	PIN       []byte `json:"pin,omitempty"`
}

type RetryRequest struct {
	AttemptNo int    `json:"attempt_no"`
	ErrorMsg  string `json:"error_msg"`
}

type SessionStatus struct {
	State     string    `json:"state"`
	AttemptNo int       `json:"attempt_no"`
	ErrorMsg  string    `json:"error_msg,omitempty"`
	ExpiresAt time.Time `json:"expires_at,omitempty"`
}

type Health struct {
	Version            string `json:"version"`
	Running            bool   `json:"running"`
	DeviceCount        int    `json:"device_count"`
	PublicBaseURL      string `json:"public_base_url,omitempty"`
	NotifierConfigured bool   `json:"notifier_configured,omitempty"`
}

// DeviceSummary is the non-secret device view exposed to administrators.
type DeviceSummary struct {
	DeviceID  string    `json:"device_id"`
	Name      string    `json:"name"`
	CreatedAt time.Time `json:"created_at"`
}

type PairRequest struct {
	Name string `json:"name"`
}

type PairTicket struct {
	PairID    string    `json:"pair_id"`
	URL       string    `json:"url"`
	ExpiresAt time.Time `json:"expires_at"`
}

const (
	StatusApproved = "approved"
	StatusRejected = "rejected"
	StatusExpired  = "expired"
	StatusClosed   = "closed"
)
