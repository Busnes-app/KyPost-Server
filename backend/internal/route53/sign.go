package route53

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"time"
)

// region is where Route 53, a global service, is signed for.
const region = "us-east-1"

// sign adds an AWS Signature Version 4. The query must be sorted and encoded already.
// ponytail: the signer of ky-primitives/s3 is private and signs S3's headers; share one there
// when a third service needs it.
func sign(req *http.Request, body []byte, service, accessKey, secretKey string, now time.Time) {
	now = now.UTC()
	date, stamp := now.Format("20060102"), now.Format("20060102T150405Z")
	req.Header.Set("X-Amz-Date", stamp)
	headers, signed := "", ""
	if t := req.Header.Get("Content-Type"); t != "" {
		headers, signed = "content-type:"+t+"\n", "content-type;"
	}
	headers += "host:" + req.URL.Host + "\nx-amz-date:" + stamp + "\n"
	signed += "host;x-amz-date"
	payload := sha256.Sum256(body)
	canonical := sha256.Sum256([]byte(req.Method + "\n" + req.URL.EscapedPath() + "\n" + req.URL.RawQuery + "\n" + headers + "\n" + signed + "\n" + hex.EncodeToString(payload[:])))
	scope := date + "/" + region + "/" + service + "/aws4_request"
	key := []byte("AWS4" + secretKey)
	for _, part := range []string{date, region, service, "aws4_request"} {
		key = mac(key, part)
	}
	signature := mac(key, "AWS4-HMAC-SHA256\n"+stamp+"\n"+scope+"\n"+hex.EncodeToString(canonical[:]))
	req.Header.Set("Authorization", "AWS4-HMAC-SHA256 Credential="+accessKey+"/"+scope+", SignedHeaders="+signed+", Signature="+hex.EncodeToString(signature))
}

func mac(key []byte, text string) []byte {
	h := hmac.New(sha256.New, key)
	_, _ = h.Write([]byte(text))
	return h.Sum(nil)
}
