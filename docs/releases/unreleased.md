- `ych up` works on Windows, with the same options as on Linux: `up` (Tailscale or the local
  network), `up --addr`, `up --url` and `up --relay`. Windows asks once for administrator
  rights and never for a password. Before it prints the letter, it connects as a test client and
  runs a command; if that fails, it says why and makes no code.
