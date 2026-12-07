# CYBER 201 Interview 2: automated cloud incident response lab (no AWS needed)

Runs in GitHub Codespaces (free) or anywhere with Docker.

    ./setup.sh            build and start everything (ports 8080 = website, 8081 = security console)
    ./status.sh           before/after view
    ./attacker.sh         simulated attacker uses a stolen key -> detector -> key disabled automatically
    ./infect.sh           simulated malware phones home -> detector -> server quarantined automatically
    ./timeline.sh         the incident timeline
    ./mode.sh approve     switch to analyst-approval mode (./approve.sh latest to act)
    ./simulate-finding.sh container|key   backup: labelled [DEMO] finding through the same path
    ./ssh-login.sh        key-only SSH proof      ./least-privilege.sh   responder can't touch admin key
    ./reset.sh            lab only: back to "before the incident"
    ./cleanup.sh --release-hold   delete everything

Everything is simulated and self-contained. The "malware" only sends harmless HTTP requests
to another container in the lab, and the "stolen key" only works against the lab's own fake API.
