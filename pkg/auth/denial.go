package auth

import "go.uber.org/zap"

// DenialExplainer is implemented by providers that can say why
// Authorization refused a user. The auth router logs the fields it returns
// next to the user and provider, so an operator can see which rule failed.
// Return only the values the provider's rules checked, not the whole
// userinfo document.
type DenialExplainer interface {
	DenialFields(userInfo map[string]any) []zap.Field
}
