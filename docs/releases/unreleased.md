**Unreleased.**

- `ych join CODE --proxy URL` connects through an HTTP or SOCKS proxy and keeps
  it for later calls. For sandboxes that reach the tailnet only through one.
- `proxy_auth_env = "NAME"` in a host entry (`ych join … --proxy-auth-env NAME`)
  takes the user name and password for the proxy from that environment variable
  at every run. For sandboxes that get new proxy credentials in each session.
- A proxy that refuses the credentials is reported at once, not after 85 s.
- A job that is still running when the client's time is up is now reported as
  `running` (exit 75) also when the last answer from the host comes too late.
  Before, `ych x`, `ych sh` and `ych wait` could end with a timeout (exit 255).
