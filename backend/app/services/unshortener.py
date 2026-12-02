"""Safe URL Unshortener & HTTP Redirect Resolver.
Traces redirect chains (bit.ly, s.id, etc.) using HTTP HEAD requests only.
Zero response body downloading to maintain security and prevent malware egress.
"""
from __future__ import annotations
import urllib.parse
from typing import Any
import httpx
from .feature_extraction import _load_indicators

class SafeUnshortener:
    """Safe redirect resolver that traces Location headers via HEAD requests."""

    def __init__(self, max_hops: int = 4, timeout_sec: float = 2.5) -> None:
        self.max_hops = max_hops
        self.timeout_sec = timeout_sec

    def is_known_shortener(self, url: str) -> bool:
        """Determines if the URL domain matches a known shortening service."""
        try:
            parsed = urllib.parse.urlsplit(url if "://" in url else f"//{url}")
            host = (parsed.hostname or "").casefold()
            shorteners = _load_indicators().get("url_shorteners", [])
            return any(host == s or host.endswith("." + s) for s in shorteners)
        except Exception:
            return False

    def _probe_redirect_location(self, client: httpx.Client, url: str) -> tuple[int, str | None]:
        """Inspect status and Location header using HEAD, falling back to zero-body streamed GET if rejected."""
        headers = {
            "User-Agent": "PhishGuard-SafeRedirectAudit/1.0",
            "Accept": "*/*"
        }
        resp = client.head(url, headers=headers)
        if resp.status_code in (405, 501) or (resp.status_code == 403 and self.is_known_shortener(url)):
            with client.stream("GET", url, headers=headers) as get_resp:
                return get_resp.status_code, get_resp.headers.get("Location")
        return resp.status_code, resp.headers.get("Location")

    def resolve(self, initial_url: str) -> dict[str, Any]:
        """Traces the redirect chain safely without downloading response bodies.
        Returns trace metadata including hops, intermediate URLs, and final destination.
        """
        current_url = initial_url.strip()
        if not current_url.startswith("http://") and not current_url.startswith("https://"):
            current_url = "https://" + current_url

        chain: list[str] = [current_url]
        was_shortened = self.is_known_shortener(current_url)

        try:
            with httpx.Client(timeout=self.timeout_sec, follow_redirects=False) as client:
                for _ in range(self.max_hops):
                    parsed = urllib.parse.urlsplit(current_url)
                    if parsed.scheme.lower() not in ("http", "https"):
                        break

                    try:
                        status_code, next_url = self._probe_redirect_location(client, current_url)
                        if 300 <= status_code < 400 and next_url:
                            next_url = urllib.parse.urljoin(current_url, next_url)
                            if next_url != current_url and next_url not in chain:
                                chain.append(next_url)
                                current_url = next_url
                                continue
                        break
                    except Exception:
                        # On network timeout, unreachable host, or DNS failure, fail safely
                        break
        except Exception:
            pass

        final_url = chain[-1]
        has_redirected = len(chain) > 1

        return {
            "initial_url": initial_url,
            "resolved_url": final_url,
            "is_shortened_service": was_shortened or self.is_known_shortener(final_url),
            "redirect_occurred": has_redirected,
            "hop_count": len(chain) - 1,
            "redirect_chain": chain,
        }
