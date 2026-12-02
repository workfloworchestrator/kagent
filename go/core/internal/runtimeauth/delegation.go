package runtimeauth

// NOTE: Planeo fork patch — upstream defers agentRef
// (https://github.com/kagent-dev/kagent/pull/3007: "Deferred until Dedicated subagents can create and invoke
// their own Session"); remove when upstream ships Dedicated subagents. Carried on planeodev/kagent
// planeo/v1.0.0-alpha17; contract in planeodev/planeo-infra
// knowledge/decisions/agent-to-agent-on-kagent-1-0-templateref-vs-declared-agentref.md.
//
// Stock alpha17 lets an actor reach only its OWN Agent through the controller (Authorizer.Check), and Substrate
// swaps the actor's JWT into the authorization header of requests to the controller origin, so one Agent can never
// call another. (SURF note: Substrate replaces an EXISTING header only; the compiled peer remote agents therefore
// carry a placeholder, adkconfig/dedicated.go. Without one the call arrives as the forwarded user.) This
// file adds exactly one exception: an actor calling the A2A gateway for a DIFFERENT Agent that is
//   1. in the actor's own namespace, and
//   2. declared by the caller — annotation AgentRefsAnnotation on the caller's Agent or on its referenced
//      AgentTemplate (the CRD-free form of the deferred `subAgent.agentRef`),
// is served on behalf of the actor session's owner (the Session creator), with the calling Agent and Session
// recorded on the principal. Everything else is left exactly as upstream: undeclared or cross-namespace targets
// stay actor requests and are denied by Authorizer.Check.

import (
	"context"
	"fmt"
	"strings"

	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/kagent-dev/kagent/go/api/v1alpha3"
	"github.com/kagent-dev/kagent/go/core/pkg/auth"
)

// AgentRefsAnnotation lists, comma-separated, the names of same-namespace Agents the annotated Agent (or every
// Agent of the annotated AgentTemplate) may invoke over A2A.
const AgentRefsAnnotation = "kagent.planeo.dev/agent-refs"

// DelegatedFromSessionClaim records, on a delegated principal, the actor Session that made the call.
const DelegatedFromSessionClaim = "kagent.planeo.dev/delegated-from-session"

// AllowedCallersAnnotation (SURF patch) lists, comma-separated, the same-namespace Agents that may call the
// annotated peer Agent over A2A. The peer opts in: a declaration by the caller alone is not enough.
const AllowedCallersAnnotation = "kagent.surf.net/allowed-callers"

// DelegatedOwnerClaim (SURF patch) records, on a delegated principal, the user the call is made for.
const DelegatedOwnerClaim = "kagent.surf.net/delegated-owner"

// PeerDelegator turns an actor's call to a declared peer Agent into a call on behalf of its session owner.
type PeerDelegator struct {
	kube  client.Reader
	store SessionStore
}

// NewPeerDelegator returns a delegator that reads declarations through kube and the calling Agent through store.
func NewPeerDelegator(kube client.Reader, store SessionStore) *PeerDelegator {
	return &PeerDelegator{kube: kube, store: store}
}

// DelegatePeer returns ctx with a delegated session when the authenticated actor may invoke target, and ctx
// unchanged otherwise (the caller is not an actor, the target is its own Agent, or nothing declares it — the
// regular authorization then decides, and denies an actor).
func (d *PeerDelegator) DelegatePeer(ctx context.Context, target types.NamespacedName) (context.Context, error) {
	if d == nil {
		return ctx, nil
	}
	authSession, ok := auth.AuthSessionFrom(ctx)
	if !ok {
		return ctx, nil
	}
	actor, ok := authSession.(runtimeSession)
	if !ok || actor.owner == "" {
		return ctx, nil
	}
	// 1.0.0: the actor no longer carries its Agent; resolve it from the recorded Session.
	session, err := Session(ctx, d.store)
	if err != nil {
		return ctx, nil
	}
	callerNamespace, callerName := session.GetAgent().GetRef().GetNamespace(), session.GetAgent().GetRef().GetName()
	if callerNamespace == "" || callerName == "" {
		return ctx, nil
	}
	if target.Namespace != callerNamespace || target.Name == "" || target.Name == callerName {
		return ctx, nil
	}
	declared, err := d.declares(ctx, types.NamespacedName{Namespace: callerNamespace, Name: callerName}, target.Name)
	if err != nil {
		return ctx, err
	}
	if !declared {
		return ctx, nil
	}
	optedIn, err := d.allowsCaller(ctx, target, callerName)
	if err != nil {
		return ctx, err
	}
	if !optedIn {
		return ctx, nil
	}
	return auth.AuthSessionTo(ctx, delegatedSession{
		owner: actor.owner, agent: callerNamespace + "/" + callerName, sessionID: actor.sessionID,
		target: target.Namespace + "/" + target.Name,
	}), nil
}

// allowsCaller reports whether the peer Agent opts in to caller through AllowedCallersAnnotation (SURF patch):
// the caller's declaration is written by the caller's author, so the peer must agree to be called.
func (d *PeerDelegator) allowsCaller(ctx context.Context, peer types.NamespacedName, caller string) (bool, error) {
	var agent v1alpha3.Agent
	if err := d.kube.Get(ctx, peer, &agent); err != nil {
		return false, client.IgnoreNotFound(err)
	}
	return listed(agent.GetAnnotations()[AllowedCallersAnnotation], caller), nil
}

// declares reports whether the caller Agent, or the AgentTemplate it references, declares peer: either in
// AgentRefsAnnotation or as a Dedicated subAgent.agentRef tool binding of its effective template.
func (d *PeerDelegator) declares(ctx context.Context, caller types.NamespacedName, peer string) (bool, error) {
	var agent v1alpha3.Agent
	if err := d.kube.Get(ctx, caller, &agent); err != nil {
		return false, client.IgnoreNotFound(err)
	}
	if listed(agent.GetAnnotations()[AgentRefsAnnotation], peer) || bindsAgentRef(agent.Spec.Template.Inline, peer) {
		return true, nil
	}
	ref := agent.Spec.Template.Ref
	if ref == nil || ref.Name == "" {
		return false, nil
	}
	var template v1alpha3.AgentTemplate
	if err := d.kube.Get(ctx, types.NamespacedName{Namespace: caller.Namespace, Name: ref.Name}, &template); err != nil {
		if client.IgnoreNotFound(err) == nil {
			return false, nil
		}
		return false, fmt.Errorf("read AgentTemplate %s/%s: %w", caller.Namespace, ref.Name, err)
	}
	return listed(template.GetAnnotations()[AgentRefsAnnotation], peer) || bindsAgentRef(&template.Spec, peer), nil
}

// bindsAgentRef reports whether the template has a Dedicated subagent tool that references peer.
func bindsAgentRef(template *v1alpha3.AgentTemplateSpec, peer string) bool {
	if template == nil {
		return false
	}
	for _, tool := range template.Tools {
		if tool.SubAgent != nil && tool.SubAgent.AgentRef != nil && tool.SubAgent.AgentRef.Name == peer {
			return true
		}
	}
	return false
}

func listed(value, name string) bool {
	for _, entry := range strings.Split(value, ",") {
		if strings.TrimSpace(entry) == name {
			return true
		}
	}
	return false
}

// delegatedSession is a user principal acting for a declared, opted-in peer call. It is not an actor: the user
// authorizer decides, and upstream dials send its ID as X-User-Id without any bearer.
//
// SURF patch: its ID is the owner VIA the calling Agent ("<owner>#via:<ns>/<caller>"), not the owner. Sessions the
// owner opened with the peer directly therefore belong to someone else, and a prompt-injected caller cannot list,
// read or cancel them; the gateway also lets it only send messages (auth.DelegatedTargetClaim).
//
// Accepted residual risks (security review of the SURF patch, 2026-12-02):
//   - The identity is per owner and caller Agent, not per caller Session, so peer memory stays per user and
//     planner. A caller injected in one of the owner's conversations can continue a peer conversation that the
//     same caller opened from another one, but only with its contextId/taskId: listing is refused.
//   - Delegated peer conversations belong to no human principal: the owner does not see them in their own
//     Session list, and per-user cleanup by creator misses them.
//   - Peer conversations created before this patch belong to the owner and are no longer reachable by the caller.
//   - The peer's opt-in is as strong as write access to Agents; with the default no-op user authorizer any API
//     user can edit annotations, so Agents are managed through GitOps.
type delegatedSession struct{ owner, agent, sessionID, target string }

func (s delegatedSession) Principal() auth.Principal {
	return auth.Principal{
		ID: s.owner + "#via:" + s.agent,
		Claims: map[string]any{
			DelegatedFromSessionClaim:                s.sessionID,
			"kagent.planeo.dev/delegated-from-agent": s.agent,
			DelegatedOwnerClaim:                      s.owner,
			auth.DelegatedTargetClaim:                s.target,
		},
	}
}
