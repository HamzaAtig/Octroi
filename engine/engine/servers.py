"""Server layer: what it reads from the target before its checks. Its checks on an answer are data,
in packs/02-server.json: headers read from one answer, TRACE sent once, a default management path
read once. Its check on the transport is in transport.py. No request of this layer changes the target."""
import re

from .core import prepare, lines

LAYER = "server"


def join(base, path):
    return path if re.match(r"https?://", path) else base.rstrip("/") + "/" + path.lstrip("/")


@prepare(LAYER)
def read_base(run):
    """The address the server checks read: the same base the survey used, or the declared base."""
    if not run.known.get("base"):
        bases = lines(run.target.get("apiBase")) + lines(run.target.get("appUrls"))
        if bases:
            paths = lines(run.target.get("probePath"))
            run.known["base"] = join(bases[0], paths[0]) if paths else bases[0]
            run.known["root"] = bases[0]
    # The first https address the person declared: what the transport check reads.
    secure = [line for line in lines(run.target.get("apiBase")) + lines(run.target.get("appUrls")) if line.lower().startswith("https://")]
    if secure:
        run.known["secure"] = secure[0]
