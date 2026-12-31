package signature_test

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/edaywalid/whook/internal/signature"
)

func hmacRaw(secret, message []byte) []byte {
	mac := hmac.New(sha256.New, secret)
	mac.Write(message)
	return mac.Sum(nil)
}

func hmacHex(secret, message []byte) string {
	return hex.EncodeToString(hmacRaw(secret, message))
}

func TestStripeVerify(t *testing.T) {
	secret := []byte("whsec_test")
	body := []byte(`{"id":"evt_1","type":"payment.succeeded"}`)
	ts := "1700000000"
	good := hmacHex(secret, []byte(ts+"."+string(body)))

	tests := []struct {
		name    string
		sig     string
		body    []byte
		wantErr bool
	}{
		{name: "valid signature", sig: "t=" + ts + ",v1=" + good, body: body},
		{name: "modified body rejected", sig: "t=" + ts + ",v1=" + good, body: []byte(`{"tampered":true}`), wantErr: true},
		{name: "missing header rejected", sig: "", body: body, wantErr: true},
		{name: "malformed header rejected", sig: "garbage", body: body, wantErr: true},
		{name: "wrong signature rejected", sig: "t=" + ts + ",v1=deadbeef", body: body, wantErr: true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			req := signature.Request{
				Headers: map[string][]string{"Stripe-Signature": {tt.sig}},
				Body:    tt.body,
			}
			if tt.sig == "" {
				req.Headers = map[string][]string{}
			}
			err := signature.Stripe{}.Verify(secret, req)
			assertErr(t, err, tt.wantErr)
		})
	}
}

func TestGitHubVerify(t *testing.T) {
	secret := []byte("ghsecret")
	body := []byte(`{"action":"opened"}`)
	good := "sha256=" + hmacHex(secret, body)

	tests := []struct {
		name    string
		sig     string
		body    []byte
		wantErr bool
	}{
		{name: "valid signature", sig: good, body: body},
		{name: "modified body rejected", sig: good, body: []byte(`{"action":"closed"}`), wantErr: true},
		{name: "missing prefix rejected", sig: hmacHex(secret, body), body: body, wantErr: true},
		{name: "empty signature rejected", sig: "", body: body, wantErr: true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			req := signature.Request{
				Headers: map[string][]string{"X-Hub-Signature-256": {tt.sig}},
				Body:    tt.body,
			}
			err := signature.GitHub{}.Verify(secret, req)
			assertErr(t, err, tt.wantErr)
		})
	}
}

func TestShopifyVerify(t *testing.T) {
	secret := []byte("shpss_test")
	body := []byte(`{"id":12345,"email":"a@b.com"}`)
	good := base64.StdEncoding.EncodeToString(hmacRaw(secret, body))

	tests := []struct {
		name    string
		sig     string
		body    []byte
		wantErr bool
	}{
		{name: "valid signature", sig: good, body: body},
		{name: "modified body rejected", sig: good, body: []byte(`{"id":99}`), wantErr: true},
		{name: "hex instead of base64 rejected", sig: hmacHex(secret, body), body: body, wantErr: true},
		{name: "empty signature rejected", sig: "", body: body, wantErr: true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			req := signature.Request{
				Headers: map[string][]string{"X-Shopify-Hmac-Sha256": {tt.sig}},
				Body:    tt.body,
			}
			err := signature.Shopify{}.Verify(secret, req)
			assertErr(t, err, tt.wantErr)
		})
	}
}

func TestSlackVerify(t *testing.T) {
	secret := []byte("slack_signing_secret")
	body := []byte(`token=abc&team_id=T1&command=/weather`)
	ts := "1700000000"
	good := "v0=" + hmacHex(secret, []byte("v0:"+ts+":"+string(body)))

	tests := []struct {
		name    string
		sig     string
		ts      string
		body    []byte
		wantErr bool
	}{
		{name: "valid signature", sig: good, ts: ts, body: body},
		{name: "modified body rejected", sig: good, ts: ts, body: []byte("tampered"), wantErr: true},
		{name: "wrong timestamp rejected", sig: good, ts: "1700000001", body: body, wantErr: true},
		{name: "missing timestamp rejected", sig: good, ts: "", body: body, wantErr: true},
		{name: "missing prefix rejected", sig: hmacHex(secret, body), ts: ts, body: body, wantErr: true},
		{name: "empty signature rejected", sig: "", ts: ts, body: body, wantErr: true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			headers := map[string][]string{}
			if tt.sig != "" {
				headers["X-Slack-Signature"] = []string{tt.sig}
			}
			if tt.ts != "" {
				headers["X-Slack-Request-Timestamp"] = []string{tt.ts}
			}
			err := signature.Slack{}.Verify(secret, signature.Request{Headers: headers, Body: tt.body})
			assertErr(t, err, tt.wantErr)
		})
	}
}

func TestLinearVerify(t *testing.T) {
	secret := []byte("lin_wh_secret")
	body := []byte(`{"action":"create","type":"Issue"}`)
	good := hmacHex(secret, body)

	tests := []struct {
		name    string
		sig     string
		body    []byte
		wantErr bool
	}{
		{name: "valid signature", sig: good, body: body},
		{name: "modified body rejected", sig: good, body: []byte(`{"action":"remove"}`), wantErr: true},
		{name: "empty signature rejected", sig: "", body: body, wantErr: true},
		{name: "malformed hex rejected", sig: "zzzz", body: body, wantErr: true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			req := signature.Request{
				Headers: map[string][]string{"Linear-Signature": {tt.sig}},
				Body:    tt.body,
			}
			err := signature.Linear{}.Verify(secret, req)
			assertErr(t, err, tt.wantErr)
		})
	}
}

func resendSign(secret, id, ts string, body []byte) string {
	key, _ := base64.StdEncoding.DecodeString(strings.TrimPrefix(secret, "whsec_"))
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte(id + "." + ts + "."))
	mac.Write(body)
	return "v1," + base64.StdEncoding.EncodeToString(mac.Sum(nil))
}

func TestResendVerify(t *testing.T) {
	secret := "whsec_plJ3nmyCDGBKInavdOK15jsl"
	body := []byte(`{"event_type":"ping","data":{"success":true}}`)
	id := "msg_loFOjxBNrRLzqYUf"
	now := strconv.FormatInt(time.Now().Unix(), 10)
	good := resendSign(secret, id, now, body)

	// Official Svix example: HMAC is correct, but the timestamp is historical
	// and must fail the freshness check.
	officialTS := "1731705121"
	officialSig := "v1,rAvfW3dJ/X/qxhsaXPOyyCGmRKsaKWcsNccKXlIktD0="
	if got := resendSign(secret, id, officialTS, body); got != officialSig {
		t.Fatalf("official Svix vector mismatch: got %s", got)
	}

	stale := strconv.FormatInt(time.Now().Add(-10*time.Minute).Unix(), 10)
	future := strconv.FormatInt(time.Now().Add(10*time.Minute).Unix(), 10)
	staleSig := resendSign(secret, id, stale, body)
	futureSig := resendSign(secret, id, future, body)

	tests := []struct {
		name    string
		secret  []byte
		headers map[string][]string
		body    []byte
		wantErr bool
	}{
		{
			name:   "valid signature",
			secret: []byte(secret),
			headers: map[string][]string{
				"svix-id":        {id},
				"svix-timestamp": {now},
				"svix-signature": {good},
			},
			body: body,
		},
		{
			name:   "standard webhooks headers accepted",
			secret: []byte(secret),
			headers: map[string][]string{
				"webhook-id":        {id},
				"webhook-timestamp": {now},
				"webhook-signature": {good},
			},
			body: body,
		},
		{
			name:   "secret without prefix accepted",
			secret: []byte("plJ3nmyCDGBKInavdOK15jsl"),
			headers: map[string][]string{
				"svix-id":        {id},
				"svix-timestamp": {now},
				"svix-signature": {good},
			},
			body: body,
		},
		{
			name:   "second v1 signature accepted",
			secret: []byte(secret),
			headers: map[string][]string{
				"svix-id":        {id},
				"svix-timestamp": {now},
				"svix-signature": {"v1,AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA= " + good},
			},
			body: body,
		},
		{
			name:   "modified body rejected",
			secret: []byte(secret),
			headers: map[string][]string{
				"svix-id":        {id},
				"svix-timestamp": {now},
				"svix-signature": {good},
			},
			body:    []byte(`{"tampered":true}`),
			wantErr: true,
		},
		{
			name:   "missing headers rejected",
			secret: []byte(secret),
			headers: map[string][]string{
				"svix-id": {id},
			},
			body:    body,
			wantErr: true,
		},
		{
			name:   "stale timestamp rejected",
			secret: []byte(secret),
			headers: map[string][]string{
				"svix-id":        {id},
				"svix-timestamp": {stale},
				"svix-signature": {staleSig},
			},
			body:    body,
			wantErr: true,
		},
		{
			name:   "future timestamp rejected",
			secret: []byte(secret),
			headers: map[string][]string{
				"svix-id":        {id},
				"svix-timestamp": {future},
				"svix-signature": {futureSig},
			},
			body:    body,
			wantErr: true,
		},
		{
			name:   "official historical vector rejected as stale",
			secret: []byte(secret),
			headers: map[string][]string{
				"svix-id":        {id},
				"svix-timestamp": {officialTS},
				"svix-signature": {officialSig},
			},
			body:    body,
			wantErr: true,
		},
		{
			name:   "unknown signature version rejected",
			secret: []byte(secret),
			headers: map[string][]string{
				"svix-id":        {id},
				"svix-timestamp": {now},
				"svix-signature": {"v2," + good[3:]},
			},
			body:    body,
			wantErr: true,
		},
		{
			name:   "invalid secret rejected",
			secret: []byte("not-base64"),
			headers: map[string][]string{
				"svix-id":        {id},
				"svix-timestamp": {now},
				"svix-signature": {good},
			},
			body:    body,
			wantErr: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := signature.Resend{}.Verify(tt.secret, signature.Request{Headers: tt.headers, Body: tt.body})
			assertErr(t, err, tt.wantErr)
		})
	}
}

func TestRegistry(t *testing.T) {
	reg := signature.NewRegistry()

	t.Run("empty provider accepts", func(t *testing.T) {
		if err := reg.Verify("", nil, signature.Request{}); err != nil {
			t.Fatalf("expected nil, got %v", err)
		}
	})

	t.Run("unknown provider errors", func(t *testing.T) {
		err := reg.Verify("twilio", nil, signature.Request{})
		if !errors.Is(err, signature.ErrUnknownProvider) {
			t.Fatalf("expected ErrUnknownProvider, got %v", err)
		}
	})

	t.Run("resend is registered", func(t *testing.T) {
		if !reg.Has("resend") {
			t.Fatal("expected resend verifier to be registered")
		}
	})
}

func assertErr(t *testing.T, err error, wantErr bool) {
	t.Helper()
	if wantErr && err == nil {
		t.Fatal("expected an error, got nil")
	}
	if !wantErr && err != nil {
		t.Fatalf("expected nil, got %v", err)
	}
}
