package main

import (
	"context"
	"crypto/x509"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"time"

	"github.com/spiffe/go-spiffe/v2/spiffeid"
	"github.com/spiffe/go-spiffe/v2/spiffetls/tlsconfig"
	"github.com/spiffe/go-spiffe/v2/svid/jwtsvid"
	"github.com/spiffe/go-spiffe/v2/workloadapi"
)

func main() {
	log.SetFlags(log.LstdFlags | log.Lshortfile)
	log.Println("=== Service A (mTLS Client + JWT Bearer) starting ===")

	serviceBAddr := getEnv("SERVICE_B_ADDR", "service-b:8443")
	trustDomain := getEnv("TRUST_DOMAIN", "lazy-rabbit-studio.top")

	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt)
	defer cancel()

	// ─── Connect to SPIRE Agent via Workload API ───
	log.Println("Connecting to SPIRE Agent Workload API...")
	x509Source, err := workloadapi.NewX509Source(ctx)
	if err != nil {
		log.Fatalf("Failed to create X509Source: %v", err)
	}
	defer x509Source.Close()

	// Print X509-SVID info
	svid, err := x509Source.GetX509SVID()
	if err != nil {
		log.Fatalf("Failed to get X509-SVID: %v", err)
	}
	log.Printf("✅ Got X509-SVID:")
	log.Printf("   SPIFFE ID : %s", svid.ID)
	log.Printf("   Issuer    : %s", svid.Certificates[0].Issuer)
	log.Printf("   NotBefore : %s", svid.Certificates[0].NotBefore)
	log.Printf("   NotAfter  : %s", svid.Certificates[0].NotAfter)
	log.Printf("   Serial    : %s", svid.Certificates[0].SerialNumber)

	// ─── Create JWT Source ───
	jwtSource, err := workloadapi.NewJWTSource(ctx)
	if err != nil {
		log.Fatalf("Failed to create JWTSource: %v", err)
	}
	defer jwtSource.Close()
	log.Println("✅ JWT Source created")

	// ─── Build mTLS client ───
	td, err := spiffeid.TrustDomainFromString(trustDomain)
	if err != nil {
		log.Fatalf("Invalid trust domain: %v", err)
	}

	tlsCfg := tlsconfig.MTLSClientConfig(x509Source, x509Source,
		tlsconfig.AuthorizeMemberOf(td),
	)

	client := &http.Client{
		Transport: &http.Transport{
			TLSClientConfig: tlsCfg,
		},
		Timeout: 10 * time.Second,
	}

	// ─── Periodically call Service B ───
	ticker := time.NewTicker(10 * time.Second)
	defer ticker.Stop()

	// First call immediately
	callServiceBData(client, serviceBAddr)
	callServiceBWithJWT(ctx, client, jwtSource, serviceBAddr, td)

	for {
		select {
		case <-ctx.Done():
			log.Println("Service A shutting down")
			return
		case <-ticker.C:
			// Demo 1: mTLS call (X509-SVID)
			callServiceBData(client, serviceBAddr)

			// Demo 2: JWT-SVID bearer token call
			callServiceBWithJWT(ctx, client, jwtSource, serviceBAddr, td)

			// Print current SVID rotation status
			svid, err := x509Source.GetX509SVID()
			if err != nil {
				log.Printf("⚠️  Failed to refresh SVID: %v", err)
			} else {
				log.Printf("🔄 Current X509-SVID expires at: %s (in %s)",
					svid.Certificates[0].NotAfter,
					time.Until(svid.Certificates[0].NotAfter).Round(time.Second))
			}
		}
	}
}

// callServiceBData makes an mTLS call to Service B's /api/data endpoint
func callServiceBData(client *http.Client, addr string) {
	url := fmt.Sprintf("https://%s/api/data", addr)
	log.Printf("━━━ [mTLS] Calling Service B: GET %s ━━━", url)

	resp, err := client.Get(url)
	if err != nil {
		log.Printf("✗ [mTLS] Failed: %v", err)
		return
	}
	defer resp.Body.Close()

	body, _ := io.ReadAll(resp.Body)
	log.Printf("✓ [mTLS] Response: status=%d body=%s", resp.StatusCode, string(body))

	if resp.TLS != nil && len(resp.TLS.PeerCertificates) > 0 {
		peer := resp.TLS.PeerCertificates[0]
		log.Printf("  [mTLS] Peer SPIFFE ID: %s", extractSpiffeId(peer))
	}
}

// callServiceBWithJWT fetches a JWT-SVID and calls Service B's /api/secure-data endpoint
func callServiceBWithJWT(ctx context.Context, client *http.Client, jwtSource *workloadapi.JWTSource, addr string, td spiffeid.TrustDomain) {
	log.Println("━━━ [JWT-SVID] Fetching JWT-SVID from SPIRE Agent ━━━")

	// The audience is Service B's SPIFFE ID — this tells SPIRE who the token is intended for
	audience := fmt.Sprintf("spiffe://%s/service/service-b", td.Name())

	jwtSVID, err := jwtSource.FetchJWTSVID(ctx, jwtsvid.Params{
		Audience: audience,
	})
	if err != nil {
		log.Printf("✗ [JWT-SVID] Failed to fetch: %v", err)
		return
	}

	token := jwtSVID.Marshal()
	log.Printf("✅ [JWT-SVID] Got JWT-SVID:")
	log.Printf("   SPIFFE ID : %s", jwtSVID.ID)
	log.Printf("   Audience  : %v", jwtSVID.Audience)
	log.Printf("   Expiry    : %s (in %s)", jwtSVID.Expiry, time.Until(jwtSVID.Expiry).Round(time.Second))
	if len(token) > 60 {
		log.Printf("   Token     : %s...%s", token[:40], token[len(token)-20:])
	}

	// Call Service B's /api/secure-data with JWT-SVID as Bearer token
	url := fmt.Sprintf("https://%s/api/secure-data", addr)
	log.Printf("→ [JWT-SVID] Calling Service B: GET %s", url)

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		log.Printf("✗ [JWT-SVID] Failed to create request: %v", err)
		return
	}
	req.Header.Set("Authorization", "Bearer "+token)

	resp, err := client.Do(req)
	if err != nil {
		log.Printf("✗ [JWT-SVID] Failed to call: %v", err)
		return
	}
	defer resp.Body.Close()

	body, _ := io.ReadAll(resp.Body)
	log.Printf("✓ [JWT-SVID] Response: status=%d body=%s", resp.StatusCode, string(body))

	// Also demo: POST /api/send-message with JWT-SVID
	callServiceBSendMessage(ctx, client, addr, token)
}

// callServiceBSendMessage sends a message to Service B with JWT-SVID authentication
func callServiceBSendMessage(ctx context.Context, client *http.Client, addr string, jwtToken string) {
	url := fmt.Sprintf("https://%s/api/send-message", addr)
	log.Printf("→ [JWT-SVID] Sending message to Service B: POST %s", url)

	payload := `{"from":"service-a","content":"Hello from Service A! This message is authenticated with JWT-SVID.","timestamp":"` + time.Now().UTC().Format(time.RFC3339) + `"}`

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, strings.NewReader(payload))
	if err != nil {
		log.Printf("✗ [JWT-SVID] Failed to create request: %v", err)
		return
	}
	req.Header.Set("Authorization", "Bearer "+jwtToken)
	req.Header.Set("Content-Type", "application/json")

	resp, err := client.Do(req)
	if err != nil {
		log.Printf("✗ [JWT-SVID] Failed to send message: %v", err)
		return
	}
	defer resp.Body.Close()

	body, _ := io.ReadAll(resp.Body)
	log.Printf("✓ [JWT-SVID] Message response: status=%d body=%s", resp.StatusCode, string(body))
}

func extractSpiffeId(cert *x509.Certificate) string {
	for _, uri := range cert.URIs {
		if uri.Scheme == "spiffe" {
			return uri.String()
		}
	}
	return "(none)"
}

func getEnv(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}
