// Package deploy embeds the systemd unit files installed by `public-ingress install`.
package deploy

import "embed"

// SystemdUnits holds the systemd socket, service, and updater unit files.
//
//go:embed systemd/public-ingress.socket systemd/public-ingress.service systemd/public-ingress-updater.path systemd/public-ingress-updater.service
var SystemdUnits embed.FS
