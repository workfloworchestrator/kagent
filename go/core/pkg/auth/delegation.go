package auth

// NOTE: SURF fork patch (surf/v1.0.1) — hardening of the Planeo peer delegation
// (core/internal/runtimeauth/delegation.go).

// DelegatedTargetClaim marks a principal created for a peer call: its value is the target Agent
// "<namespace>/<name>". Such a principal may only send messages to that Agent's A2A endpoint.
const DelegatedTargetClaim = "kagent.surf.net/delegated-target"
