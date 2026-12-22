"""Fingerprint rules as data (ADR-010 / ADR-016).

Each rule is a regex applied to one source blob (header values, cookies, HTML/JS
body, URL path, or favicon hash). A match yields a :class:`TechMatch`; the
version group, when present, drives the CVE lookup (spec §4).

Hash rules are intentionally empty in v0.1: publishing a favicon-hash mapping
requires a verified Shodan-compatible dataset, and an unverified table would
create false positives. The hash source is still computed and exposed on
:class:`~webprobe.models.TechResult.favicon_hash` so verified data can be added
without touching stage code.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Final, Literal

from webprobe.models import TechCategory

Source = Literal["header", "cookie", "body", "path", "hash"]


@dataclass(frozen=True, slots=True)
class FingerprintRule:
    """One embedded detection rule (pure data, no logic)."""

    rule_id: str
    product: str
    category: TechCategory
    source: Source
    pattern: str
    version_group: str | None = None


# ---- server / headers -------------------------------------------------------

RULES: Final[tuple[FingerprintRule, ...]] = (
    FingerprintRule(
        "server-nginx", "nginx", TechCategory.SERVER, "header", r"nginx(?:/?(?P<version>[\d.]+))?"
    ),
    FingerprintRule(
        "server-apache", "Apache", TechCategory.SERVER, "header", r"Apache/(?P<version>[\d.]+)"
    ),
    FingerprintRule("server-apache-http2", "Apache", TechCategory.SERVER, "header", r"Apache/2\.4"),
    FingerprintRule(
        "server-iis",
        "Microsoft IIS",
        TechCategory.SERVER,
        "header",
        r"Microsoft-IIS/(?P<version>[\d.]+)",
    ),
    FingerprintRule(
        "server-litespeed",
        "LiteSpeed",
        TechCategory.SERVER,
        "header",
        r"LiteSpeed/(?P<version>[\d.]+)",
    ),
    FingerprintRule(
        "server-tomcat",
        "Apache Tomcat",
        TechCategory.SERVER,
        "header",
        r"Apache-Coyote/1\.1|Apache Tomcat/(?P<version>[\d.]+)",
    ),
    FingerprintRule(
        "server-jetty", "Jetty", TechCategory.SERVER, "header", r"Jetty/(?P<version>[\d.]+)"
    ),
    FingerprintRule(
        "server-weblogic", "WebLogic Server", TechCategory.SERVER, "header", r"WebLogic Server"
    ),
    FingerprintRule("server-varnish", "Varnish", TechCategory.SERVER, "header", r"Varnish"),
    FingerprintRule(
        "server-cloudflare", "Cloudflare", TechCategory.CDN_WAF, "header", r"cloudflare|cf-ray"
    ),
    FingerprintRule(
        "server-akamai", "Akamai", TechCategory.CDN_WAF, "header", r"akamai|^Edge-Cache|akamaized"
    ),
    FingerprintRule(
        "server-cloudfront",
        "Amazon CloudFront",
        TechCategory.CDN_WAF,
        "header",
        r"x-amz-cf-id|x-amz-cf-pop",
    ),
    FingerprintRule(
        "server-fastly",
        "Fastly",
        TechCategory.CDN_WAF,
        "header",
        r"x-fastly-request-id|x-served-by",
    ),
    FingerprintRule(
        "server-vercel", "Vercel", TechCategory.CDN_WAF, "header", r"x-vercel-id|x-vercel-cache"
    ),
    FingerprintRule(
        "server-netlify", "Netlify", TechCategory.CDN_WAF, "header", r"x-nf-request-id"
    ),
    FingerprintRule(
        "server-github-pages", "GitHub Pages", TechCategory.CDN_WAF, "header", r"^github\.com$"
    ),
    FingerprintRule(
        "server-heroku", "Heroku", TechCategory.CDN_WAF, "header", r"x-heroku-request-id"
    ),
    FingerprintRule(
        "server-azure",
        "Microsoft Azure",
        TechCategory.CDN_WAF,
        "header",
        r"x-msedge-ref|x-azure-ref",
    ),
    FingerprintRule(
        "server-gcp",
        "Google Cloud",
        TechCategory.CDN_WAF,
        "header",
        r"x-cloud-trace-context|x-goog-",
    ),
    FingerprintRule(
        "php-x-powered-by", "PHP", TechCategory.LANGUAGE, "header", r"^PHP/(?P<version>[\d.]+)"
    ),
    FingerprintRule(
        "aspnet-x-powered-by", "ASP.NET", TechCategory.LANGUAGE, "header", r"^ASP\.NET"
    ),
    FingerprintRule(
        "express-x-powered-by", "Express", TechCategory.FRAMEWORK, "header", r"^Express"
    ),
    FingerprintRule(
        "nextjs-x-powered-by", "Next.js", TechCategory.FRAMEWORK, "header", r"^Next\.js"
    ),
    FingerprintRule(
        "x-aspnet-version",
        "ASP.NET",
        TechCategory.LANGUAGE,
        "header",
        r"^X-AspNet-Version:(?P<version>[\d.]+)",
    ),
    FingerprintRule(
        "x-aspnetmvc-version",
        "ASP.NET MVC",
        TechCategory.FRAMEWORK,
        "header",
        r"^X-AspNetMvc-Version:(?P<version>[\d.]+)",
    ),
    FingerprintRule(
        "x-github-engine", "GitHub", TechCategory.MISC, "header", r"^X-GitHub-Engine:github\.com"
    ),
    FingerprintRule(
        "x-rocket-cache", "Rocket Cache", TechCategory.CACHING, "header", r"^X-Rocket-Cache"
    ),
    FingerprintRule("x-drupal-cache", "Drupal", TechCategory.CMS, "header", r"^X-Drupal-Cache"),
    FingerprintRule("x-jenkins", "Jenkins", TechCategory.MISC, "header", r"^X-Jenkins-"),
    FingerprintRule("x-gitlab", "GitLab", TechCategory.MISC, "header", r"^X-GitLab-"),
    FingerprintRule(
        "x-elastic",
        "Elasticsearch",
        TechCategory.MISC,
        "header",
        r"^X-Elastic-Product: Elasticsearch",
    ),
    FingerprintRule(
        "via-varnish", "Varnish", TechCategory.CACHING, "header", r"^Via: 1\.1 varnish"
    ),
    FingerprintRule(
        "x-cache-cloudflare", "Cloudflare", TechCategory.CDN_WAF, "header", r"^X-Cache:.*cloudflare"
    ),
    # ---- cookies ------------------------------------------------------------
    FingerprintRule(
        "cookie-wordpress-test", "WordPress", TechCategory.CMS, "cookie", r"wordpress_test_cookie"
    ),
    FingerprintRule(
        "cookie-wordpress-settings", "WordPress", TechCategory.CMS, "cookie", r"wp-settings-?\d*="
    ),
    FingerprintRule(
        "cookie-php-sessid", "PHP", TechCategory.LANGUAGE, "cookie", r"(?:^|;)PHPSESSID="
    ),
    FingerprintRule(
        "cookie-jsessionid", "Java EE", TechCategory.LANGUAGE, "cookie", r"(?:^|;)JSESSIONID="
    ),
    FingerprintRule(
        "cookie-aspnet-session",
        "ASP.NET",
        TechCategory.LANGUAGE,
        "cookie",
        r"(?:^|;)ASP\.NET_SessionId=",
    ),
    FingerprintRule(
        "cookie-rails-session",
        "Ruby on Rails",
        TechCategory.FRAMEWORK,
        "cookie",
        r"(?:^|;)_rails_session=",
    ),
    FingerprintRule(
        "cookie-django-session", "Django", TechCategory.FRAMEWORK, "cookie", r"(?:^|;)sessionid="
    ),
    FingerprintRule(
        "cookie-django-csrftoken", "Django", TechCategory.FRAMEWORK, "cookie", r"(?:^|;)csrftoken="
    ),
    FingerprintRule(
        "cookie-laravel-session",
        "Laravel",
        TechCategory.FRAMEWORK,
        "cookie",
        r"(?:^|;)laravel_session=",
    ),
    FingerprintRule(
        "cookie-laravel-xsrf", "Laravel", TechCategory.FRAMEWORK, "cookie", r"(?:^|;)XSRF-TOKEN="
    ),
    FingerprintRule(
        "cookie-ci-session", "CodeIgniter", TechCategory.FRAMEWORK, "cookie", r"(?:^|;)ci_session="
    ),
    FingerprintRule(
        "cookie-cfuvid", "Cloudflare", TechCategory.CDN_WAF, "cookie", r"(?:^|;)_cfuvid="
    ),
    FingerprintRule(
        "cookie-incap-ses",
        "Imperva Incapsula",
        TechCategory.CDN_WAF,
        "cookie",
        r"(?:^|;)incap_ses=",
    ),
    FingerprintRule(
        "cookie-sucuri", "Sucuri", TechCategory.CDN_WAF, "cookie", r"(?:^|;)sucuri_cloudproxy_uuid"
    ),
    FingerprintRule(
        "cookie-wf-wordfence", "Wordfence", TechCategory.MISC, "cookie", r"(?:^|;)wf-wordfence"
    ),
    # ---- HTML/JS body --------------------------------------------------------
    FingerprintRule(
        "body-wordpress-generator",
        "WordPress",
        TechCategory.CMS,
        "body",
        r"<meta[^>]+name=[\"']generator[\"'][^>]+content=[\"']WordPress(?:[ /](?P<version>[\d.]+))?",
    ),
    FingerprintRule(
        "body-wordpress-content",
        "WordPress",
        TechCategory.CMS,
        "body",
        r"wp-content/|wp-includes/|wp-login\.php",
    ),
    FingerprintRule(
        "body-joomla-generator",
        "Joomla",
        TechCategory.CMS,
        "body",
        r"<meta[^>]+name=[\"']generator[\"'][^>]+content=[\"']Joomla!(?P<version>[\d.]*)",
    ),
    FingerprintRule(
        "body-joomla-ui", "Joomla", TechCategory.CMS, "body", r"/media/jui/|com_joomla"
    ),
    FingerprintRule(
        "body-drupal-generator",
        "Drupal",
        TechCategory.CMS,
        "body",
        r"<meta[^>]+name=[\"']generator[\"'][^>]+content=[\"']Drupal",
    ),
    FingerprintRule(
        "body-drupal-files",
        "Drupal",
        TechCategory.CMS,
        "body",
        r"sites/default/files|/core/modules/|/sites/all/modules/",
    ),
    FingerprintRule("body-shopify", "Shopify", TechCategory.CMS, "body", r"cdn\.shopify\.com"),
    FingerprintRule(
        "body-magento", "Magento", TechCategory.CMS, "body", r"Magento|mage/(cookies|dropdown|js)"
    ),
    FingerprintRule(
        "body-woocommerce", "WooCommerce", TechCategory.CMS, "body", r"woocommerce-(css|js|assets)"
    ),
    FingerprintRule("body-next-data", "Next.js", TechCategory.FRAMEWORK, "body", r"__NEXT_DATA__"),
    FingerprintRule("body-nuxt", "Nuxt", TechCategory.FRAMEWORK, "body", r"__NUXT__"),
    FingerprintRule("body-sveltekit", "SvelteKit", TechCategory.FRAMEWORK, "body", r"__sveltekit"),
    FingerprintRule(
        "body-angular",
        "Angular",
        TechCategory.FRAMEWORK,
        "body",
        r"ng-version|angular\.(?:min|\.js)",
    ),
    FingerprintRule(
        "body-react",
        "React",
        TechCategory.JS_LIB,
        "body",
        r"react(?:\.production|\.development)?\.min\.js|data-reactroot|ReactDOM",
    ),
    FingerprintRule(
        "body-vue",
        "Vue.js",
        TechCategory.JS_LIB,
        "body",
        r"vue(?:\.runtime)?(?:\.prod|\.dev)?\.js|data-v-",
    ),
    FingerprintRule(
        "body-jquery", "jQuery", TechCategory.JS_LIB, "body", r"jquery(?:-[\d.]+)?(?:\.min)?\.js"
    ),
    FingerprintRule(
        "body-bootstrap",
        "Bootstrap",
        TechCategory.JS_LIB,
        "body",
        r"bootstrap(?:-[\d.]+)?(?:\.min)?\.(?:css|js)",
    ),
    FingerprintRule(
        "body-tailwind",
        "Tailwind CSS",
        TechCategory.JS_LIB,
        "body",
        r"tailwindcss|data-tailwind-tailwind",
    ),
    FingerprintRule(
        "body-moment", "Moment.js", TechCategory.JS_LIB, "body", r"moment(?:\.min)?\.js"
    ),
    FingerprintRule(
        "body-fontawesome", "Font Awesome", TechCategory.JS_LIB, "body", r"fontawesome|font-awesome"
    ),
    FingerprintRule("body-htmx", "htmx", TechCategory.JS_LIB, "body", r"htmx"),
    FingerprintRule("body-alpine", "Alpine.js", TechCategory.JS_LIB, "body", r"alpinejs|x-data="),
    FingerprintRule(
        "body-laravel",
        "Laravel",
        TechCategory.FRAMEWORK,
        "body",
        r"laravel|_token\"?\s*:\s*[\"'][^'\"]{10,}",
    ),
    FingerprintRule(
        "body-django-csrf", "Django", TechCategory.FRAMEWORK, "body", r"csrfmiddlewaretoken"
    ),
    FingerprintRule(
        "body-rails-csrf",
        "Ruby on Rails",
        TechCategory.FRAMEWORK,
        "body",
        r"name=[\"']csrf-token[\"']|csrf_meta",
    ),
    FingerprintRule(
        "body-viewstate", "ASP.NET", TechCategory.LANGUAGE, "body", r"__VIEWSTATE|__EVENTVALIDATION"
    ),
    FingerprintRule("body-flask", "Flask", TechCategory.LANGUAGE, "body", r"Flask|Werkzeug"),
    FingerprintRule(
        "body-astro", "Astro", TechCategory.FRAMEWORK, "body", r"astro-island|data-astro-cid"
    ),
    FingerprintRule("body-graphql", "GraphQL", TechCategory.MISC, "body", r"graphql|/graphql"),
    # ---- analytics / third-party --------------------------------------------
    FingerprintRule(
        "body-google-analytics",
        "Google Analytics",
        TechCategory.ANALYTICS,
        "body",
        r"gtag\(|^https://(?:www\.)?googletagmanager\.com|analytics\.js",
    ),
    FingerprintRule(
        "body-google-tag-manager",
        "Google Tag Manager",
        TechCategory.ANALYTICS,
        "body",
        r"GTM-[A-Z0-9]+",
    ),
    FingerprintRule(
        "body-facebook-pixel",
        "Facebook Pixel",
        TechCategory.ANALYTICS,
        "body",
        r"connect\.facebook\.net/fbevents|fbq\(",
    ),
    FingerprintRule("body-hotjar", "Hotjar", TechCategory.ANALYTICS, "body", r"hotjar"),
    FingerprintRule("body-intercom", "Intercom", TechCategory.ANALYTICS, "body", r"intercom"),
    FingerprintRule("body-stripe", "Stripe", TechCategory.MISC, "body", r"stripe\.com|Stripe-"),
    FingerprintRule(
        "body-recaptcha", "reCAPTCHA", TechCategory.MISC, "body", r"recaptcha/api\.js|grecaptcha"
    ),
    # ---- panels / admin ------------------------------------------------------
    FingerprintRule("body-phpmyadmin", "phpMyAdmin", TechCategory.PANEL, "body", r"phpmyadmin"),
    FingerprintRule("body-adminer", "Adminer", TechCategory.PANEL, "body", r"Adminer"),
    # ---- URL paths -----------------------------------------------------------
    FingerprintRule(
        "path-wordpress-login", "WordPress", TechCategory.CMS, "path", r"/wp-login\.php$"
    ),
    FingerprintRule("path-wordpress-admin", "WordPress", TechCategory.CMS, "path", r"/wp-admin/"),
    FingerprintRule("path-wordpress-json", "WordPress", TechCategory.CMS, "path", r"/wp-json/"),
    FingerprintRule(
        "path-wordpress-xmlrpc", "WordPress", TechCategory.CMS, "path", r"/xmlrpc\.php$"
    ),
    FingerprintRule("path-joomla-option", "Joomla", TechCategory.CMS, "path", r"option=com_"),
    FingerprintRule("path-drupal-user", "Drupal", TechCategory.CMS, "path", r"/user/login$"),
    FingerprintRule("path-phpmyadmin", "phpMyAdmin", TechCategory.PANEL, "path", r"/phpmyadmin/?"),
    FingerprintRule("path-pma", "phpMyAdmin", TechCategory.PANEL, "path", r"/pma/?$"),
    FingerprintRule("path-adminer", "Adminer", TechCategory.PANEL, "path", r"/adminer\.php$"),
    FingerprintRule(
        "path-server-status", "Apache", TechCategory.SERVER, "path", r"/server-status$"
    ),
    FingerprintRule(
        "path-web-config", "Microsoft IIS", TechCategory.SERVER, "path", r"/web\.config$"
    ),
    FingerprintRule("path-graphql", "GraphQL", TechCategory.MISC, "path", r"/graphql$"),
    FingerprintRule(
        "path-actuator",
        "Spring Boot",
        TechCategory.FRAMEWORK,
        "path",
        r"/actuator/(env|health|beans)$",
    ),
)

#: Hash-backed rules (ADR-017/ADR-016 data slot). Deliberately empty until a
#: verified Shodan-compatible dataset is vendored; see module docstring.
HASH_RULES: Final[tuple[FingerprintRule, ...]] = ()

ALL_RULES: Final[tuple[FingerprintRule, ...]] = RULES + HASH_RULES
