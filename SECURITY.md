# Security policy

## What reconkit is for

reconkit is a reconnaissance tool for **authorised** testing: your own systems, a lab,
a CTF challenge, a bug bounty program's in-scope targets, or a client engagement with
written permission. Running it against systems you do not own or have permission to test
may be illegal where you live, and it is not what the tool is for.

The scan phases are deliberately limited: GET requests only, nothing is written,
uploaded, executed or submitted, no credentials are ever tried, and every phase stops
when a host answers 403/429/503 or starts throttling.

## Reporting a problem in the tool

If you find a bug in reconkit itself - a way it could damage a target, leak a secret it
found, or do something outside the limits above - open an issue with the steps to
reproduce, or email the maintainer through the address on the GitHub profile. Please do
not open a public issue for anything that could be used to attack someone.

## Secrets

Header and cookie values passed with `-H`/`--cookie` are never printed in the summary,
the report or the JSON, and secrets found in JavaScript are masked before they are
shown. If you find a path where a secret is printed in full, that is a security bug:
report it.
