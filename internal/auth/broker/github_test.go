package broker

import (
	"context"
	"io"
	"net/http"
	"strings"
	"testing"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) {
	return f(r)
}

func jsonHTTPResponse(status int, body string) *http.Response {
	return &http.Response{
		StatusCode: status,
		Header:     http.Header{"Content-Type": []string{"application/json"}},
		Body:       io.NopCloser(strings.NewReader(body)),
	}
}

func TestGitHubProvider_Exchange_EmailVerification(t *testing.T) {
	t.Run("Rejects unverified public profile email when /user/emails has no verified address", func(t *testing.T) {
		client := &http.Client{
			Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
				switch r.URL.Path {
				case "/login/oauth/access_token":
					return jsonHTTPResponse(http.StatusOK, `{"access_token":"gho_test","token_type":"bearer"}`), nil
				case "/user":
					return jsonHTTPResponse(http.StatusOK, `{"id":12345,"login":"attacker","name":"Attacker","email":"victim@example.com"}`), nil
				case "/user/emails":
					return jsonHTTPResponse(http.StatusOK, `[{"email":"victim@example.com","primary":true,"verified":false}]`), nil
				default:
					return jsonHTTPResponse(http.StatusNotFound, `{}`), nil
				}
			}),
		}

		p := NewGitHubProvider("cid", "csec", "https://auth.example.com/callback", client)
		profile, err := p.Exchange(context.Background(), "valid-code")
		if err == nil {
			t.Fatalf("expected error for unverified GitHub email, got profile: %+v", profile)
		}
	})

	t.Run("Rejects login when /user/emails endpoint fails even if /user has public email", func(t *testing.T) {
		client := &http.Client{
			Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
				switch r.URL.Path {
				case "/login/oauth/access_token":
					return jsonHTTPResponse(http.StatusOK, `{"access_token":"gho_test","token_type":"bearer"}`), nil
				case "/user":
					return jsonHTTPResponse(http.StatusOK, `{"id":12345,"login":"attacker","email":"victim@example.com"}`), nil
				case "/user/emails":
					return jsonHTTPResponse(http.StatusInternalServerError, `{"message":"server error"}`), nil
				default:
					return jsonHTTPResponse(http.StatusNotFound, `{}`), nil
				}
			}),
		}

		p := NewGitHubProvider("cid", "csec", "https://auth.example.com/callback", client)
		profile, err := p.Exchange(context.Background(), "valid-code")
		if err == nil {
			t.Fatalf("expected error when /user/emails fails, got profile: %+v", profile)
		}
	})

	t.Run("Accepts verified secondary email and ignores unverified public profile email", func(t *testing.T) {
		client := &http.Client{
			Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
				switch r.URL.Path {
				case "/login/oauth/access_token":
					return jsonHTTPResponse(http.StatusOK, `{"access_token":"gho_test","token_type":"bearer"}`), nil
				case "/user":
					return jsonHTTPResponse(http.StatusOK, `{"id":999,"login":"legit","name":"Ada Lovelace","email":"unverified@example.com"}`), nil
				case "/user/emails":
					return jsonHTTPResponse(http.StatusOK, `[
						{"email":"unverified@example.com","primary":true,"verified":false},
						{"email":"verified@example.com","primary":false,"verified":true}
					]`), nil
				default:
					return jsonHTTPResponse(http.StatusNotFound, `{}`), nil
				}
			}),
		}

		p := NewGitHubProvider("cid", "csec", "https://auth.example.com/callback", client)
		profile, err := p.Exchange(context.Background(), "valid-code")
		if err != nil {
			t.Fatalf("expected success with verified email, got error: %v", err)
		}
		if profile.Email != "verified@example.com" {
			t.Errorf("expected verified@example.com, got %q", profile.Email)
		}
	})
}
