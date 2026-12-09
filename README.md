# WP Security Headers in One Click

Add the standard browser security headers to WordPress in one click — safe defaults, an honest built-in checker, and no upsells.

![License: GPL-2.0-or-later](https://img.shields.io/badge/license-GPL--2.0--or--later-blue)

## What it does

Enables, with checkboxes under Settings → Security Headers:

| Header | Default | Why |
|---|---|---|
| `X-Content-Type-Options: nosniff` | On | Stops browsers guessing file types |
| `X-Frame-Options: SAMEORIGIN` | On | Stops clickjacking; your own site can still embed itself |
| `Referrer-Policy: strict-origin-when-cross-origin` | On | Shares only your domain, not full URLs, with other sites |
| `Permissions-Policy: camera=(), microphone=(), geolocation=()` | On | Turns off device features your site doesn't use |
| `Strict-Transport-Security` (HSTS) | **Off** | Dangerous if any part of your site/subdomains is not HTTPS — enable only when fully HTTPS. Never sent over plain HTTP by this plugin. |

## Built-in checker

The settings page makes a loopback request to your home page and shows which of these headers your site is **actually** sending right now — including ones your server, theme, or another plugin already provides.

## Honest limits

- Headers are one layer, not a security strategy. Keep WordPress, plugins and PHP updated first.
- If your server already sends a header, don't double-configure blindly — check the table first.

## Installation

1. Clone/download into `wp-content/plugins/wp-security-headers-one-click/`
2. Activate in WordPress → Plugins
3. Settings → Security Headers: review, enable, save

## Author

Md Rashedul Islam Siraji — [GitHub @himel2017](https://github.com/himel2017) · [WordPress.org](https://profiles.wordpress.org/siraji2017/)
Founder of [Turbo Addons](https://turbo-addons.com).

## License

GPL-2.0-or-later — see [LICENSE](LICENSE).
