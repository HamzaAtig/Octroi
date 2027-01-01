# Fixtures for the third-party bench

These files are written for the Octroi lab. Each one is a deliberately weak setting, mounted read-only
into a stock product image by `third.py`, so the scanner meets a known weakness and we can check it sees
it. Nothing here is a real credential, and nothing here is attack content: these are the target, not the
tool.

- `apache/httpd.conf`: Apache with its version shown, TRACE left on, directory listing on, and an open
  server-status page.
- `apache/dotenv.fixture`: a stand-in secret file (mounted into the document root as `.env`), invented values.
- `network/`: a compose file and an nginx config for a small network with a defect. The front is meant
  to be the only way in; the application and the data store behind it are also published straight to
  this machine, so the front can be stepped around. `third.py` starts and stops it.
- `waf/`: a compose file with the OWASP Core Rule Set (ModSecurity) in front of the same weak Apache.
  It answers the question whether a WAF hides the backend's weaknesses from the scanner. It does not
  hide a benign leak like the banner, because the scanner sends no payload; it blocks the attack-like
  reads, which are then reported as limits, not as a posture that held. `third.py` starts and stops it.
