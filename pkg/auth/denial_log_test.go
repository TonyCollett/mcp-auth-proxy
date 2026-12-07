package auth

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gin-contrib/sessions"
	"github.com/gin-contrib/sessions/memstore"
	"github.com/gin-gonic/gin"
	"github.com/gobwas/glob"
	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"
	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"
	"go.uber.org/zap/zaptest/observer"
	"golang.org/x/oauth2"
)

// explainingProvider is a mock provider that also explains denials.
type explainingProvider struct {
	*MockProvider
}

func (explainingProvider) DenialFields(userInfo map[string]any) []zap.Field {
	return []zap.Field{zap.Any("received_attributes", map[string]any{"/groups": userInfo["groups"]})}
}

func TestCallbackDenialIsLogged(t *testing.T) {
	ctrl := gomock.NewController(t)
	defer ctrl.Finish()

	userInfo := map[string]any{"email": "user@example.com", "groups": []any{"mcp_users"}}
	token := &oauth2.Token{AccessToken: "test-token"}
	mock := NewMockProvider(ctrl)
	mock.EXPECT().Name().Return("PocketID").AnyTimes()
	mock.EXPECT().AuthURL().Return("/.auth/test").AnyTimes()
	mock.EXPECT().RedirectURL().Return("/.auth/test/callback").AnyTimes()
	var state string
	mock.EXPECT().AuthCodeURL(gomock.Any()).DoAndReturn(func(s string) (string, error) {
		state = s
		return "https://example.com/oauth", nil
	})
	mock.EXPECT().Exchange(gomock.Any(), gomock.Any()).Return(token, nil)
	mock.EXPECT().Authorization(gomock.Any(), token).Return(false, "user@example.com", userInfo, nil)

	core, logs := observer.New(zapcore.WarnLevel)
	authRouter, err := NewAuthRouter(zap.New(core), nil, false, nil, NewFlowCookies([]byte("test-secret"), false), explainingProvider{mock})
	require.NoError(t, err)

	router := gin.New()
	router.Use(sessions.Sessions("session", memstore.NewStore([]byte("test-secret"))))
	authRouter.SetupRoutes(router)
	server := httptest.NewServer(router)
	defer server.Close()
	client := setupClient()

	resp, err := client.Get(server.URL + "/.auth/test")
	require.NoError(t, err)
	resp.Body.Close()

	resp, err = client.Get(server.URL + "/.auth/test/callback?state=" + state)
	require.NoError(t, err)
	resp.Body.Close()
	require.Equal(t, http.StatusForbidden, resp.StatusCode)

	entries := logs.FilterMessage("user authenticated but not authorized").All()
	require.Len(t, entries, 1)
	fields := entries[0].ContextMap()
	require.Equal(t, "PocketID", fields["provider"])
	require.Equal(t, "user@example.com", fields["user"])
	require.Equal(t, map[string]any{"/groups": []any{"mcp_users"}}, fields["received_attributes"])
}

func TestOIDCDenialFields(t *testing.T) {
	p := &oidcProvider{
		allowedAttributes:     map[string][]string{"/groups": {"mcp-users"}},
		allowedAttributesGlob: map[string][]glob.Glob{"/email": {glob.MustCompile("*@example.com")}},
	}
	userInfo := map[string]any{
		"email":  "user@other.com",
		"groups": []any{"mcp_users"},
		"name":   "Not Logged",
	}

	enc := zapcore.NewMapObjectEncoder()
	for _, f := range p.DenialFields(userInfo) {
		f.AddTo(enc)
	}

	require.Equal(t, int64(0), enc.Fields["allowed_users_rules"])
	require.Equal(t, map[string]any{"/groups": []any{"mcp_users"}, "/email": "user@other.com"}, enc.Fields["received_attributes"])
	require.Equal(t, map[string][]string{"/groups": {"mcp-users"}}, enc.Fields["required_attributes"])
	require.NotContains(t, enc.Fields, "name", "only checked attributes may be logged")

	t.Run("missing attribute is reported as nil", func(t *testing.T) {
		enc := zapcore.NewMapObjectEncoder()
		for _, f := range p.DenialFields(map[string]any{"email": "user@example.com"}) {
			f.AddTo(enc)
		}
		received := enc.Fields["received_attributes"].(map[string]any)
		require.Contains(t, received, "/groups")
		require.Nil(t, received["/groups"])
	})
}
