module github.com/Diniboy1123/connect-ip-go

go 1.26.0

require (
	github.com/dunglas/httpsfv v1.1.0
	github.com/quic-go/quic-go v0.66.0
	github.com/stretchr/testify v1.12.1
	github.com/yosida95/uritemplate/v3 v3.0.2
	golang.org/x/net v0.56.0
)

require (
	github.com/quic-go/qpack v0.6.0 // indirect
	github.com/tailscale/wireguard-go v0.0.0-20261204003109-5d2f71d36889 // indirect
	go.yaml.in/yaml/v3 v3.0.5 // indirect
	golang.org/x/crypto v0.54.0 // indirect
	golang.org/x/sys v0.47.0 // indirect
	golang.org/x/text v0.40.0 // indirect
)

replace github.com/quic-go/quic-go => ../quic-go
