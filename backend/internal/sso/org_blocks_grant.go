package sso

import (
	"context"
	"crypto/rsa"
	"errors"
	"regexp"
	"time"

	jose "github.com/go-jose/go-jose/v4"
	josejson "github.com/go-jose/go-jose/v4/json"
)

var errOrgBlocksGrant = errors.New("invalid KyIdentity org sender-block grant")
var grantUUIDv4 = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`)

type OrgBlocksGrant struct {
	Issuer   string `json:"iss"`
	Subject  string `json:"sub"`
	Org      string `json:"org_id"`
	Cell     string `json:"home_region"`
	ID       string `json:"jti"`
	Audience string `json:"aud"`
	Use      string `json:"token_use"`
	Issued   int64  `json:"iat"`
	Expires  int64  `json:"exp"`
}

func (p *Provider) VerifyOrgBlocksGrant(ctx context.Context, raw string) (OrgBlocksGrant, error) {
	var grant OrgBlocksGrant
	if p.orgBlocksKeys == nil || len(raw) > 8192 {
		return grant, errOrgBlocksGrant
	}
	jws, err := jose.ParseSignedCompact(raw, []jose.SignatureAlgorithm{jose.RS256})
	if err != nil || len(jws.Signatures) != 1 {
		return grant, errOrgBlocksGrant
	}
	h := jws.Signatures[0].Protected
	if h.KeyID == "" || h.JSONWebKey != nil || len(h.ExtraHeaders) != 1 || h.ExtraHeaders["typ"] != "ky-org-blocks+jwt" {
		return grant, errOrgBlocksGrant
	}
	verify := func(keys []jose.JSONWebKey) ([]byte, error) {
		var key *jose.JSONWebKey
		for i := range keys {
			if keys[i].KeyID == h.KeyID {
				if key != nil {
					return nil, errOrgBlocksGrant
				}
				key = &keys[i]
			}
		}
		if key == nil || key.Algorithm != "RS256" || key.Use != "sig" {
			return nil, errOrgBlocksGrant
		}
		pub, ok := key.Key.(*rsa.PublicKey)
		if !ok || pub.N.BitLen() < 2048 {
			return nil, errOrgBlocksGrant
		}
		return jws.Verify(pub)
	}
	keys, at, expired := p.orgBlocksKeys.snapshot()
	var payload []byte
	if !expired {
		payload, _ = verify(keys)
	}
	if payload == nil {
		keys, err = p.orgBlocksKeys.refresh(ctx, at)
		if err != nil {
			return grant, errOrgBlocksGrant
		}
		payload, err = verify(keys)
		if err != nil {
			return grant, errOrgBlocksGrant
		}
	}
	now := time.Now().Unix()
	if err := josejson.Unmarshal(payload, &grant); err != nil || grant.Issuer != p.issuer || grant.Audience != "kypost:org_blocks" || grant.Use != "org_blocks_grant" ||
		grant.Subject == "" || grant.Org == "" || grant.Cell == "" || !grantUUIDv4.MatchString(grant.ID) ||
		grant.Issued <= 0 || grant.Issued > now || grant.Expires <= now || grant.Expires-grant.Issued != 60 {
		return OrgBlocksGrant{}, errOrgBlocksGrant
	}
	return grant, nil
}
