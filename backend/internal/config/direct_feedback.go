package config

import (
	"fmt"
	"os"

	"github.com/Busnes-app/kypost-server/backend/internal/directfeedback"
)

const DirectReportersEnv = "KYPOST_DIRECT_REPORTERS"

func DirectReporters() ([]directfeedback.Reporter, error) {
	reporters, err := directfeedback.ParseReporters(os.Getenv(DirectReportersEnv))
	if err != nil {
		return nil, fmt.Errorf("%s must be a JSON array of exact signer, from, recipientDomain and kind (hard or complaint) enrollment rules", DirectReportersEnv)
	}
	return reporters, nil
}
