"""OSV ecosystem mapping for detected products (ADR-008/ADR-021, pure data).

OSV queries require an ecosystem. Servers (nginx/Apache/IIS/...) and
third-party services have no OSV package ecosystem; they fall through to the
NVD keyword fallback, which still returns CVE records.
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Final

_ECOSYSTEMS: Final[Mapping[str, str]] = {
    # CMS / PHP
    "wordpress": "WordPress",
    "joomla": "Joomla",
    "drupal": "Drupal",
    "shopify": "Packagist",
    "magento": "Packagist",
    "woocommerce": "Packagist",
    "laravel": "Packagist",
    # JavaScript / front-end (npm)
    "express": "npm",
    "next.js": "npm",
    "nuxt": "npm",
    "angular": "npm",
    "react": "npm",
    "vue.js": "npm",
    "jquery": "npm",
    "bootstrap": "npm",
    "tailwind css": "npm",
    "moment.js": "npm",
    "font awesome": "npm",
    "htmx": "npm",
    "alpine.js": "npm",
    "astro": "npm",
    "graphql": "npm",
    # Python
    "django": "PyPI",
    "flask": "PyPI",
    # Ruby / JVM / .NET
    "ruby on rails": "RubyGems",
    "spring boot": "Maven",
    "asp.net": "NuGet",
}


def ecosystem_for(product: str) -> str | None:
    """Return the OSV ecosystem for a product, or None if it has no package DB."""
    return _ECOSYSTEMS.get(product.strip().lower())
