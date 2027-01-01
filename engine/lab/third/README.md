# Fixtures for the third-party bench

These files are written for the Octroi lab. Each one is a deliberately weak setting, mounted read-only
into a stock product image by `third.py`, so the scanner meets a known weakness and we can check it sees
it. Nothing here is a real credential, and nothing here is attack content: these are the target, not the
tool.

- `apache/httpd.conf`: Apache with its version shown, TRACE left on, directory listing on, and an open
  server-status page.
- `apache/dotenv.fixture`: a stand-in secret file (mounted into the document root as `.env`), invented values.
- `tomcat/`: empty for now; the stock image already serves its management application.
