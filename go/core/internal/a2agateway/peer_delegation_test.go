package a2agateway

// Planeo fork patch tests: the HTTP handler hands /agents/<ns>/<name> to the PeerDelegator (runtimeauth/delegation.go)
// before routing, never for share-token requests, and keeps upstream behaviour without a delegator.

import (
	"context"
	"iter"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	a2atype "github.com/a2aproject/a2a-go/v2/a2a"
	"github.com/a2aproject/a2a-go/v2/a2asrv"
	"github.com/stretchr/testify/require"
	"k8s.io/apimachinery/pkg/types"

	"github.com/kagent-dev/kagent/go/core/pkg/auth"
)

type cardOnlyGateway struct {
	a2asrv.RequestHandler
	seen auth.Principal
}

func (g *cardOnlyGateway) GetExtendedAgentCard(ctx context.Context, _ *a2atype.GetExtendedAgentCardRequest) (*a2atype.AgentCard, error) {
	session, _ := auth.AuthSessionFrom(ctx)
	g.seen = session.Principal()
	return &a2atype.AgentCard{Name: "peer"}, nil
}

// insecureForTest authenticates every request with an empty principal (no Actor) and forwards nothing.
type insecureForTest struct{}

func (insecureForTest) Authenticate(context.Context, http.Header, url.Values) (auth.Session, error) {
	return auth.ControlPlaneSession{}, nil
}

func (insecureForTest) UpstreamAuth(*http.Request, auth.Session, string) error { return nil }

type recordingDelegator struct {
	targets []types.NamespacedName
}

type delegatedPrincipal struct{}

func (delegatedPrincipal) Principal() auth.Principal {
	return auth.Principal{ID: "owner"}
}

func (d *recordingDelegator) DelegatePeer(ctx context.Context, target types.NamespacedName) (context.Context, error) {
	d.targets = append(d.targets, target)
	return auth.AuthSessionTo(ctx, delegatedPrincipal{}), nil
}

func TestAgentFromPath(t *testing.T) {
	for path, want := range map[string]types.NamespacedName{
		"/agents/team-a/peer":                             {Namespace: "team-a", Name: "peer"},
		"/agents/team-a/peer/":                            {Namespace: "team-a", Name: "peer"},
		"/agents/team-a/peer/.well-known/agent-card.json": {Namespace: "team-a", Name: "peer"},
	} {
		got, ok := agentFromPath(path)
		require.True(t, ok, path)
		require.Equal(t, want, got, path)
	}
	for _, path := range []string{"/agents/", "/agents/team-a", "/agents//peer", "/mcp"} {
		_, ok := agentFromPath(path)
		require.False(t, ok, path)
	}
}

func TestHTTPHandlerDelegatesDeclaredPeersBeforeRouting(t *testing.T) {
	gateway := &cardOnlyGateway{}
	delegator := &recordingDelegator{}
	handler := NewHTTPHandler(gateway, insecureForTest{}, nil, delegator)
	request := httptest.NewRequest(http.MethodGet, "/agents/team-a/peer/.well-known/agent-card.json", nil)
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	require.Equal(t, http.StatusOK, response.Code)
	require.Equal(t, []types.NamespacedName{{Namespace: "team-a", Name: "peer"}}, delegator.targets)
	require.Equal(t, "owner", gateway.seen.ID, "the gateway sees the delegated principal")
}

func TestHTTPHandlerWithoutDelegatorKeepsUpstreamBehaviour(t *testing.T) {
	gateway := &cardOnlyGateway{}
	handler := NewHTTPHandler(gateway, insecureForTest{}, nil)
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/agents/team-a/peer/.well-known/agent-card.json", nil))
	require.Equal(t, http.StatusOK, response.Code)
	require.Equal(t, "", gateway.seen.ID)
}

// SURF patch: a delegated principal (auth.DelegatedTargetClaim) may only send messages to the peer; listing,
// reading, cancelling and push configs are refused before the gateway runs, so a prompt-injected caller cannot
// reach other conversations of the owner on that peer.
type sendOnlyGateway struct {
	a2asrv.RequestHandler
	calls []string
}

func (g *sendOnlyGateway) SendMessage(context.Context, *a2atype.SendMessageRequest) (a2atype.SendMessageResult, error) {
	g.calls = append(g.calls, "SendMessage")
	return a2atype.NewMessage(a2atype.MessageRoleAgent, a2atype.NewTextPart("ok")), nil
}

func (g *sendOnlyGateway) SendStreamingMessage(context.Context, *a2atype.SendMessageRequest) iter.Seq2[a2atype.Event, error] {
	g.calls = append(g.calls, "SendStreamingMessage")
	return func(yield func(a2atype.Event, error) bool) {
		yield(a2atype.NewMessage(a2atype.MessageRoleAgent, a2atype.NewTextPart("ok")), nil)
	}
}

func (g *sendOnlyGateway) ListTasks(context.Context, *a2atype.ListTasksRequest) (*a2atype.ListTasksResponse, error) {
	g.calls = append(g.calls, "ListTasks")
	return &a2atype.ListTasksResponse{}, nil
}

func (g *sendOnlyGateway) GetTask(context.Context, *a2atype.GetTaskRequest) (*a2atype.Task, error) {
	g.calls = append(g.calls, "GetTask")
	return &a2atype.Task{}, nil
}

func (g *sendOnlyGateway) CancelTask(context.Context, *a2atype.CancelTaskRequest) (*a2atype.Task, error) {
	g.calls = append(g.calls, "CancelTask")
	return &a2atype.Task{}, nil
}

type claimingDelegator struct{ claims map[string]any }

type claimedPrincipal struct{ claims map[string]any }

func (p claimedPrincipal) Principal() auth.Principal {
	return auth.Principal{ID: "owner#via:team-a/agent", Claims: p.claims}
}

func (d claimingDelegator) DelegatePeer(ctx context.Context, _ types.NamespacedName) (context.Context, error) {
	return auth.AuthSessionTo(ctx, claimedPrincipal{claims: d.claims}), nil
}

func rpcCall(t *testing.T, handler http.Handler, method, params string) string {
	t.Helper()
	body := `{"jsonrpc":"2.0","id":"1","method":"` + method + `","params":` + params + `}`
	request := httptest.NewRequest(http.MethodPost, "/agents/team-a/peer", strings.NewReader(body))
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("A2A-Version", "1.0")
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	return response.Body.String()
}

func TestDelegatedCallsMayOnlySendMessages(t *testing.T) {
	message := `{"message":{"messageId":"m-1","role":"ROLE_USER","parts":[{"text":"hi"}]}}`
	pushConfig := `{"taskId":"task-of-the-owner","id":"cfg-1"}`
	for _, test := range []struct {
		name, method, params, target string
		allowed                      bool
	}{
		{"send a message", "SendMessage", message, "team-a/peer", true},
		{"stream a message", "SendStreamingMessage", message, "team-a/peer", true},
		{"list the owner's tasks", "ListTasks", `{}`, "team-a/peer", false},
		{"read a task", "GetTask", `{"id":"task-of-the-owner"}`, "team-a/peer", false},
		{"cancel a task", "CancelTask", `{"id":"task-of-the-owner"}`, "team-a/peer", false},
		{"subscribe to a task", "SubscribeToTask", `{"id":"task-of-the-owner"}`, "team-a/peer", false},
		{"read a push config", "GetTaskPushNotificationConfig", pushConfig, "team-a/peer", false},
		{"create a push config", "CreateTaskPushNotificationConfig", pushConfig, "team-a/peer", false},
		{"list push configs", "ListTaskPushNotificationConfigs", `{"taskId":"task-of-the-owner"}`, "team-a/peer", false},
		{"delete a push config", "DeleteTaskPushNotificationConfig", pushConfig, "team-a/peer", false},
		{"send to another Agent than delegated", "SendMessage", message, "team-a/other", false},
	} {
		t.Run(test.name, func(t *testing.T) {
			gateway := &sendOnlyGateway{}
			delegated := claimingDelegator{claims: map[string]any{auth.DelegatedTargetClaim: test.target}}
			body := rpcCall(t, NewHTTPHandler(gateway, insecureForTest{}, nil, delegated), test.method, test.params)
			if test.allowed {
				require.Equal(t, []string{test.method}, gateway.calls, body)
				require.NotContains(t, body, `"error"`)
				return
			}
			require.Empty(t, gateway.calls, "refused before the gateway runs")
			require.Contains(t, body, `"error"`)
		})
	}
}

func TestUndelegatedCallsKeepEveryMethod(t *testing.T) {
	gateway := &sendOnlyGateway{}
	plain := claimingDelegator{claims: nil}
	rpcCall(t, NewHTTPHandler(gateway, insecureForTest{}, nil, plain), "ListTasks", `{}`)
	require.Equal(t, []string{"ListTasks"}, gateway.calls, "only delegated principals are restricted")
}
