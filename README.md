# boot-stack-manager
A small, password-protected web UI that replaces hand-written systemd boot scripts. For each Docker Compose stack it creates a `.service` + `.timer` pair on the **host**, so the stack starts a chosen number of minutes after boot.
