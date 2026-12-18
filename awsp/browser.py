"""Browser host integration for isolated public reads. No page-provided credentials."""
from dataclasses import dataclass
from urllib.parse import urlsplit

from .config import Route
from .errors import Denied
from .models import Proposal, Signed
from .sdk import Client, deliver_https, dispatch


@dataclass(frozen=True)
class BrowserHost:
    """Install in a trusted backend. Page scripts never get access to the signer."""
    gateway: Client
    routes: tuple[Route, ...]

    def fetch(self, target: str, proposal: Signed[Proposal], page_text: str,
              *, transport=deliver_https):
        url = urlsplit(target)
        candidates = [r for r in self.routes if r.action == "read" and
                      target == r.origin+r.path and url.scheme == "https"]
        if len(candidates) != 1:
            raise Denied("browser_target_denied")
        return dispatch(self.gateway, candidates[0], proposal, {}, "web", None, transport,
                        excerpts=[page_text])
