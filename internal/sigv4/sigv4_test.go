package sigv4

import (
	"net/http"
	"strings"
	"testing"
	"time"
)

func TestAWSOfficialS3GetVectorAndTamperRejection(t *testing.T) {
	// Official AWS S3 SigV4 GET Object test vector:
	// https://docs.aws.amazon.com/AmazonS3/latest/API/sig-v4-header-based-auth.html
	dt := time.Date(2013, 5, 24, 0, 0, 0, 0, time.UTC)
	req, err := http.NewRequest(http.MethodGet, "https://examplebucket.s3.amazonaws.com/test.txt", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Range", "bytes=0-9")

	SignRequest(
		req,
		"AKIAIOSFODNN7EXAMPLE",
		"wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
		"",
		"us-east-1",
		"s3",
		dt,
	)

	auth := req.Header.Get("Authorization")
	const expectedSig = "f0e8bdb87c964420e857bd35b5d6ed310bd44f0170aba48dd91039c6036bdb41"
	if !strings.Contains(auth, "Signature="+expectedSig) {
		t.Fatalf("signature mismatch:\ngot:  %s\nwant: %s", auth, expectedSig)
	}

	parsed, err := ParseAuthorization(auth)
	if err != nil {
		t.Fatalf("parse auth: %v", err)
	}
	if err := VerifyRequest(req, parsed, "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY", dt, 900); err != nil {
		t.Fatalf("expected valid signature to verify: %v", err)
	}

	// Tampering with URL path must fail verification.
	req.URL.Path = "/other.txt"
	if err := VerifyRequest(req, parsed, "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY", dt, 900); err == nil {
		t.Fatal("expected tampered path to fail SigV4 verification")
	}

	// Excessive clock skew must fail verification.
	req.URL.Path = "/test.txt"
	if err := VerifyRequest(req, parsed, "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY", dt.Add(30*time.Minute), 900); err == nil {
		t.Fatal("expected >15m clock skew to fail SigV4 verification")
	}
}
