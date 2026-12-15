package client

import "crypto/tls"

// ruleid: go-disabled-tls-check
var insecure = &tls.Config{InsecureSkipVerify: true}

// ok: go-disabled-tls-check
var verified = &tls.Config{InsecureSkipVerify: false}

// ruleid: go-legacy-tls-minimum
var legacy = tls.Config{MinVersion: tls.VersionTLS11}

// ok: go-legacy-tls-minimum
var modern = tls.Config{MinVersion: tls.VersionTLS12}
